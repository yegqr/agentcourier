//! `agentcourier a2a`: an A2A 1.0 server (JSON-RPC binding) in front of chosen local agents.
//! It is a client of the node like any agent session: it sends as `a2a` and reads replies from the `a2a` inbox.
pub mod a2a;

use crate::config;
use crate::ipc::Client;
use crate::node::ct_eq;
use a2a::{RpcError, Tasks, err};
use anyhow::{Result, bail};
use axum::Router;
use axum::body::Bytes;
use axum::extract::{RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

pub const DEFAULT_LISTEN: &str = "127.0.0.1:7330";
/// The courier name the bridge sends and receives as.
const NAME: &str = "a2a";
const MAX_TASKS: usize = 1000;
const TASK_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long a blocking SendMessage waits for the agent's reply before it returns the task as it stands.
const BLOCK_LIMIT: Duration = Duration::from_secs(300);
const INBOX_WAIT: u64 = 30;

pub struct Options {
    pub listen: String,
    pub agents: Vec<String>,
    pub token_file: Option<String>,
    pub public_url: Option<String>,
    pub allow_remote: bool,
}

struct Shared {
    agents: Vec<String>,
    token: String,
    card: Value,
    tasks: Mutex<Tasks>,
    /// Woken whenever a task changes, for blocking SendMessage calls.
    changed: Notify,
    node: Mutex<Arc<Client>>,
}

async fn connect(autostart: bool) -> Result<Client> {
    let c = Client::connect(NAME, "pull", true, None, Some("A2A bridge"), None, autostart).await?;
    if c.agent != NAME {
        bail!("{NAME} is in use; is another agentcourier a2a running?");
    }
    Ok(c)
}

/// The token from `--token-file`, else from <home>/a2a.token, made (mode 0600) and printed on first use.
fn token(file: Option<&str>) -> Result<String> {
    if let Some(f) = file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f)?.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                bail!("{f} is open to other users (mode {mode:o}); make it private with: chmod 600 {f}");
            }
        }
        let t = std::fs::read_to_string(f)?.trim().to_string();
        if t.is_empty() {
            bail!("{f} is empty");
        }
        return Ok(t);
    }
    let path = config::home().join("a2a.token");
    if let Ok(t) = std::fs::read_to_string(&path)
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_string());
    }
    let t = config::random_hex(32);
    config::write_private(&path, t.as_bytes())?;
    eprintln!("agentcourier a2a: new bearer token (saved in {}): {t}", path.display());
    Ok(t)
}

pub async fn run(o: Options) -> Result<()> {
    if o.agents.is_empty() {
        bail!("name at least one agent: agentcourier a2a --agent <name>");
    }
    for a in &o.agents {
        if !config::valid_name(a) || a == NAME {
            bail!("invalid agent name {a:?} (a local agent: letters, digits, - _ . up to 64, not {NAME})");
        }
    }
    let addr: SocketAddr = o.listen.parse().map_err(|_| anyhow::anyhow!("--listen needs an address like {DEFAULT_LISTEN}"))?;
    if !addr.ip().is_loopback() && !o.allow_remote {
        bail!("refusing to listen on {addr}: only loopback addresses unless --allow-remote is given");
    }
    let token = token(o.token_file.as_deref())?;
    let node = connect(true).await?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let url = o.public_url.unwrap_or_else(|| format!("http://{local}/"));
    let s = Arc::new(Shared {
        card: a2a::card(&o.agents, &url),
        agents: o.agents,
        token,
        tasks: Mutex::new(Tasks::new(MAX_TASKS, TASK_TTL)),
        changed: Notify::new(),
        node: Mutex::new(Arc::new(node)),
    });
    tokio::spawn(replies(s.clone()));
    eprintln!("agentcourier a2a: listening on http://{local}/ for {}", s.agents.join(", "));
    let app = Router::new().route("/.well-known/agent-card.json", get(card)).route("/", post(rpc)).with_state(s);
    axum::serve(listener, app).await?;
    Ok(())
}

/// Reads the bridge's inbox; a reply on a task's thread from that task's agent completes the task.
async fn replies(s: Arc<Shared>) {
    loop {
        let c = s.node.lock().unwrap().clone();
        match c.call(json!({"op": "inbox", "wait": INBOX_WAIT})).await {
            Ok(v) => {
                for m in v["messages"].as_array().into_iter().flatten() {
                    let f = |k: &str| m[k].as_str().unwrap_or("");
                    if s.tasks.lock().unwrap().reply(f("from"), f("thread"), f("id"), f("body")) {
                        s.changed.notify_waiters();
                    } else {
                        eprintln!("agentcourier a2a: ignored a message from {} that answers no open task", f("from"));
                    }
                }
            }
            Err(e) if c.alive() => {
                eprintln!("agentcourier a2a: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                eprintln!("agentcourier a2a: lost the node ({e}); reconnecting");
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    if let Ok(n) = connect(false).await {
                        *s.node.lock().unwrap() = Arc::new(n);
                        break;
                    }
                }
            }
        }
    }
}

async fn card(State(s): State<Arc<Shared>>) -> Response {
    ([(header::CACHE_CONTROL, "max-age=300")], axum::Json(s.card.clone())).into_response()
}

async fn rpc(State(s): State<Arc<Shared>>, RawQuery(query): RawQuery, headers: HeaderMap, body: Bytes) -> Response {
    // The auth scheme name is case-insensitive (RFC 9110 section 11.1).
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"));
    if !bearer.is_some_and(|(_, t)| ct_eq(t.trim(), &s.token)) {
        return (StatusCode::UNAUTHORIZED, [(header::WWW_AUTHENTICATE, "Bearer")]).into_response();
    }
    // A2A spec 3.6.1: the version comes in the A2A-Version header or as a request parameter of that name.
    let version = headers
        .get("a2a-version")
        .and_then(|v| v.to_str().ok())
        .or_else(|| query.as_deref().and_then(|q| q.split('&').find_map(|p| p.strip_prefix("A2A-Version="))));
    let resp = match serde_json::from_slice::<Value>(&body) {
        Err(_) => a2a::error_response(&Value::Null, &err(a2a::PARSE, "Invalid JSON payload")),
        Ok(req) => {
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            let r = match (req["jsonrpc"].as_str(), req["method"].as_str()) {
                (Some("2.0"), Some(m)) => match a2a::check_version(version) {
                    Ok(()) => call(&s, m, &req["params"]).await,
                    Err(e) => Err(e),
                },
                _ => Err(err(a2a::INVALID_REQUEST, "Request payload validation error")),
            };
            match r {
                Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
                Err(e) => a2a::error_response(&id, &e),
            }
        }
    };
    axum::Json(resp).into_response()
}

async fn call(s: &Arc<Shared>, method: &str, params: &Value) -> Result<Value, RpcError> {
    let task_id = || params["id"].as_str().ok_or_else(|| err(a2a::INVALID_PARAMS, "id is required"));
    match method {
        "SendMessage" => send_message(s, params).await,
        "GetTask" => {
            let id = task_id()?;
            let h = params["historyLength"].as_u64().map(|n| n as usize);
            s.tasks.lock().unwrap().get(id).map(|t| t.to_json(h)).ok_or_else(|| err(a2a::TASK_NOT_FOUND, "Task not found"))
        }
        "CancelTask" => {
            let t = s.tasks.lock().unwrap().cancel(task_id()?)?;
            s.changed.notify_waiters();
            Ok(t)
        }
        "SendStreamingMessage" | "SubscribeToTask" | "ListTasks" => Err(err(a2a::UNSUPPORTED, format!("{method} is not supported by this agent"))),
        m if m.contains("PushNotificationConfig") => Err(err(a2a::PUSH_NOT_SUPPORTED, "Push notifications are not supported")),
        "GetExtendedAgentCard" => Err(err(a2a::NO_EXTENDED_CARD, "There is no extended agent card")),
        _ => Err(err(a2a::METHOD_NOT_FOUND, "Method not found")),
    }
}

async fn send_message(s: &Arc<Shared>, params: &Value) -> Result<Value, RpcError> {
    let (id, agent, text) = s.tasks.lock().unwrap().begin(params, &s.agents, || config::random_hex(16))?;
    let node = s.node.lock().unwrap().clone();
    match node.call(json!({"op": "send", "to": agent, "text": text, "thread": id})).await {
        Ok(r) => {
            let status = r["status"].as_str().unwrap_or("");
            s.tasks.lock().unwrap().sent(&id, !(status.starts_with("held") || status.starts_with("queued")));
        }
        Err(e) => {
            s.tasks.lock().unwrap().fail(&id);
            s.changed.notify_waiters();
            return Err(err(a2a::INTERNAL, format!("could not send to {agent}: {e}")));
        }
    }
    let config = &params["configuration"];
    if config["returnImmediately"].as_bool() != Some(true) {
        let deadline = tokio::time::Instant::now() + BLOCK_LIMIT;
        loop {
            let changed = s.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if s.tasks.lock().unwrap().get(&id).is_none_or(|t| t.state.terminal()) {
                break;
            }
            if tokio::time::timeout_at(deadline, changed).await.is_err() {
                break;
            }
        }
    }
    let h = config["historyLength"].as_u64().map(|n| n as usize);
    let task = s.tasks.lock().unwrap().get(&id).map(|t| t.to_json(h)).ok_or_else(|| err(a2a::TASK_NOT_FOUND, "Task not found"))?;
    Ok(json!({"task": task}))
}
