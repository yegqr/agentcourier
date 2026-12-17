//! Where the viewer gets its data: the node over IPC, or a fixed demo set.
//!
//! IPC requests and the answers read from them (extra fields are ignored):
//! - `peers` -> `{local_agents: [{name}], peers: [{name, online, latency_ms, agents: [{name}], seen_before: [{name}]}]}`
//! - `unread` -> `{unread: {agent: {count}}}`
//! - `threads {limit}` -> `{threads: [{thread, participants, count, last_ts, last_body}]}`
//! - `history {thread | with, q, since, before, limit}` -> `{messages: [{ts, from_agent, to, state, body}]}`, oldest
//!   first; `to` is `agent@machine` for a message sent to a paired machine
//! - `events {after, limit}` -> `{events: [{id, ts, kind, data}]}`, oldest first
//! - `wake_runs {limit}` -> `{runs: [{agent, client, started, ended, exit_code, outcome}]}`, newest first
use crate::{config, ipc};
use serde_json::{Value, json};

/// Data, or one quiet line to show in its place.
pub type Fetch<T> = Result<T, String>;

pub const NOT_YET: &str = "not available yet";

#[derive(Clone, Debug, Default)]
pub struct Agent {
    pub name: String,
    pub online: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub name: String,
    pub online: bool,
    pub agents: Vec<Agent>,
    /// Last round trip in ms, while connected to a machine that answers echoes.
    pub latency_ms: Option<f64>,
}

#[derive(Clone, Debug, Default)]
pub struct Peers {
    /// This machine; its agents are addressed without `@machine`.
    pub node: String,
    pub unread: u64,
    pub machines: Vec<Machine>,
}

#[derive(Clone, Debug, Default)]
pub struct Thread {
    pub id: String,
    pub participants: Vec<String>,
    pub count: i64,
    pub last_ts: i64,
    pub preview: String,
}

#[derive(Clone, Debug, Default)]
pub struct Message {
    pub ts: i64,
    pub from: String,
    pub to: String,
    pub state: String,
    pub body: String,
}

#[derive(Clone, Debug, Default)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub summary: String,
    pub thread: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct WakeRun {
    pub agent: String,
    pub client: String,
    pub started: i64,
    pub outcome: String,
}

/// What the message pane shows: one thread, or everything with one agent.
#[derive(Clone, Debug, PartialEq)]
pub enum Conversation {
    Thread(String),
    With(String),
}

pub trait Source {
    fn peers(&self) -> Fetch<Peers>;
    fn threads(&self, limit: usize) -> Fetch<Vec<Thread>>;
    fn history(&self, of: &Conversation, limit: usize) -> Fetch<Vec<Message>>;
    fn events_after(&self, cursor: i64, limit: usize) -> Fetch<Vec<Event>>;
    fn wake_runs(&self, limit: usize) -> Fetch<Vec<WakeRun>>;
}

/// In-memory data for tests and `agentcourier tui --demo`.
#[derive(Default)]
pub struct FixtureSource {
    pub peers: Peers,
    pub threads: Vec<Thread>,
    /// (thread id, message)
    pub messages: Vec<(String, Message)>,
    pub events: Vec<Event>,
    pub wakes: Vec<WakeRun>,
}

impl Source for FixtureSource {
    fn peers(&self) -> Fetch<Peers> {
        Ok(self.peers.clone())
    }

    fn threads(&self, limit: usize) -> Fetch<Vec<Thread>> {
        Ok(self.threads.iter().take(limit).cloned().collect())
    }

    fn history(&self, of: &Conversation, limit: usize) -> Fetch<Vec<Message>> {
        let hit = |t: &str, m: &Message| match of {
            Conversation::Thread(id) => t == id,
            Conversation::With(a) => m.from == *a || m.to == *a,
        };
        let all: Vec<Message> = self.messages.iter().filter(|(t, m)| hit(t, m)).map(|(_, m)| m.clone()).collect();
        Ok(all[all.len().saturating_sub(limit)..].to_vec())
    }

    fn events_after(&self, cursor: i64, limit: usize) -> Fetch<Vec<Event>> {
        Ok(self.events.iter().filter(|e| e.id > cursor).take(limit).cloned().collect())
    }

    fn wake_runs(&self, limit: usize) -> Fetch<Vec<WakeRun>> {
        Ok(self.wakes.iter().take(limit).cloned().collect())
    }
}

impl FixtureSource {
    /// A small made-up network: this machine, one online peer, one offline peer.
    pub fn demo() -> Self {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let agent = |name: &str, online| Agent { name: name.into(), online };
        let peers = Peers {
            node: "studio".into(),
            unread: 2,
            machines: vec![
                Machine { name: "studio".into(), online: true, agents: vec![agent("claude-courier", true), agent("codex-paper", true)], latency_ms: None },
                Machine { name: "anna-laptop".into(), online: true, agents: vec![agent("claude-femsim", true), agent("gemini-notes", true)], latency_ms: Some(23.4) },
                Machine { name: "lab-box".into(), online: false, agents: vec![agent("codex-sim", false)], latency_ms: None },
            ],
        };
        let msg = |ago: i64, from: &str, to: &str, state: &str, body: &str| Message { ts: now - ago, from: from.into(), to: to.into(), state: state.into(), body: body.into() };
        let mut messages = vec![];
        let mut threads = vec![];
        for (id, list) in [
            (
                "t-mesh",
                vec![
                    msg(900, "claude-courier", "claude-femsim@anna-laptop", "read", "Can you rerun the mesh test with the finer grid and send me the error table?"),
                    msg(600, "claude-femsim@anna-laptop", "claude-courier", "read", "Started. The finer grid takes about ten minutes on this laptop."),
                    msg(120, "claude-femsim@anna-laptop", "claude-courier", "delivered", "Done: max error 0.8 percent, table attached as mesh-errors.csv."),
                ],
            ),
            (
                "t-notes",
                vec![
                    msg(3000, "codex-paper", "gemini-notes@anna-laptop", "read", "Please summarize section 3 of the draft in five lines."),
                    msg(2700, "gemini-notes@anna-laptop", "codex-paper", "delivered", "Summary sent; the proof in 3.2 needs a citation."),
                ],
            ),
            ("t-sim", vec![msg(90_000, "codex-paper", "codex-sim@lab-box", "queued", "Run the overnight batch when you are back online.")]),
        ] {
            let last = list.last().cloned().unwrap_or_default();
            let mut who: Vec<String> = list.iter().flat_map(|m| [m.from.clone(), m.to.clone()]).collect();
            who.sort();
            who.dedup();
            threads.push(Thread { id: id.into(), participants: who, count: list.len() as i64, last_ts: last.ts, preview: last.body });
            messages.extend(list.into_iter().map(|m| (id.to_string(), m)));
        }
        threads.sort_by_key(|t| std::cmp::Reverse(t.last_ts));
        let ev = |id, ago: i64, kind: &str, summary: &str, thread: Option<&str>| Event { id, ts: now - ago, kind: kind.into(), summary: summary.into(), thread: thread.map(String::from) };
        let events = vec![
            ev(1, 3600, "link_up", "peer=anna-laptop", None),
            ev(2, 3000, "send", "from=codex-paper to=gemini-notes@anna-laptop", Some("t-notes")),
            ev(3, 2990, "ack", "from=gemini-notes@anna-laptop state=read", Some("t-notes")),
            ev(4, 1800, "link_down", "peer=lab-box", None),
            ev(5, 900, "send", "from=claude-courier to=claude-femsim@anna-laptop", Some("t-mesh")),
            ev(6, 880, "wake", "agent=claude-femsim client=claude", Some("t-mesh")),
            ev(7, 120, "send", "from=claude-femsim@anna-laptop to=claude-courier", Some("t-mesh")),
        ];
        let wakes = vec![WakeRun { agent: "claude-femsim".into(), client: "claude".into(), started: now - 880, outcome: "ok".into() }];
        FixtureSource { peers, threads, messages, events, wakes }
    }
}

/// The running node, reached over the local control connection.
pub struct IpcSource {
    client: ipc::Client,
    rt: tokio::runtime::Handle,
    node: String,
}

impl IpcSource {
    /// Call from inside the tokio runtime; use the source from a blocking thread.
    /// A viewer only looks, so it never starts a node itself.
    pub async fn connect() -> anyhow::Result<Self> {
        let client = ipc::Client::connect("tui", "none", false, None, None, None, false).await.map_err(|e| {
            if e.to_string().starts_with("agentcourier node not reachable") {
                anyhow::anyhow!("node not running, start it with agentcourier service install or any agentcourier command")
            } else {
                e
            }
        })?;
        Ok(IpcSource { client, rt: tokio::runtime::Handle::current(), node: config::hostname() })
    }

    fn call(&self, req: Value) -> Fetch<Value> {
        self.rt.block_on(self.client.call(req)).map_err(quiet)
    }
}

/// An op the node does not offer yet is not an error worth shouting about.
pub(crate) fn quiet(e: anyhow::Error) -> String {
    let e = e.to_string();
    if e.starts_with("unsupported op") { NOT_YET.into() } else { e }
}

fn text(v: &Value, keys: &[&str]) -> String {
    keys.iter().find_map(|k| v[*k].as_str()).unwrap_or("").to_string()
}

fn int(v: &Value, keys: &[&str]) -> i64 {
    keys.iter().find_map(|k| v[*k].as_i64()).unwrap_or(0)
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v[key].as_array().into_iter().flatten()
}

/// Event data in one line, metadata only: plain fields as `key=value`, never message text.
pub(crate) fn summarize(data: &Value) -> String {
    let Some(o) = data.as_object() else { return String::new() };
    o.iter()
        .filter(|(k, _)| !matches!(k.as_str(), "body" | "text"))
        .filter_map(|(k, v)| match v {
            Value::String(s) => Some(format!("{k}={s}")),
            Value::Number(_) | Value::Bool(_) => Some(format!("{k}={v}")),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(" ")
}

impl Source for IpcSource {
    fn peers(&self) -> Fetch<Peers> {
        let v = self.call(json!({"op": "peers"}))?;
        let names = |v: &Value, key, online| list(v, key).map(move |a| Agent { name: text(a, &["name"]), online }).collect::<Vec<_>>();
        let mut machines = vec![Machine { name: self.node.clone(), online: true, agents: names(&v, "local_agents", true), latency_ms: None }];
        for p in list(&v, "peers") {
            let online = p["online"].as_bool().unwrap_or(false);
            let mut agents = names(p, "agents", online);
            agents.extend(names(p, "seen_before", false));
            machines.push(Machine { name: text(p, &["name"]), online, agents, latency_ms: p["latency_ms"].as_f64() });
        }
        let unread = self.call(json!({"op": "unread"})).map_or(0, |u| u["unread"].as_object().map_or(0, |m| m.values().filter_map(|x| x["count"].as_u64()).sum()));
        Ok(Peers { node: self.node.clone(), unread, machines })
    }

    fn threads(&self, limit: usize) -> Fetch<Vec<Thread>> {
        let v = self.call(json!({"op": "threads", "limit": limit}))?;
        Ok(list(&v, "threads")
            .map(|t| Thread {
                id: text(t, &["thread", "id"]),
                participants: list(t, "participants").filter_map(|p| p.as_str().map(String::from)).collect(),
                count: int(t, &["count"]),
                last_ts: int(t, &["last_ts"]),
                preview: text(t, &["last_body", "preview"]),
            })
            .collect())
    }

    fn history(&self, of: &Conversation, limit: usize) -> Fetch<Vec<Message>> {
        let req = match of {
            Conversation::Thread(id) => json!({"op": "history", "thread": id, "limit": limit}),
            Conversation::With(a) => json!({"op": "history", "with": a, "limit": limit}),
        };
        let v = self.call(req)?;
        Ok(list(&v, "messages")
            .map(|m| Message {
                ts: int(m, &["ts"]),
                from: text(m, &["from_agent", "from"]),
                to: text(m, &["to", "to_agent"]),
                state: text(m, &["state"]),
                body: text(m, &["body", "text"]),
            })
            .collect())
    }

    fn events_after(&self, cursor: i64, limit: usize) -> Fetch<Vec<Event>> {
        let v = self.call(json!({"op": "events", "after": cursor, "limit": limit}))?;
        Ok(list(&v, "events")
            .map(|e| Event {
                id: int(e, &["id"]),
                ts: int(e, &["ts"]),
                kind: text(e, &["kind"]),
                summary: summarize(&e["data"]),
                thread: e["data"]["thread"].as_str().map(String::from),
            })
            .collect())
    }

    fn wake_runs(&self, limit: usize) -> Fetch<Vec<WakeRun>> {
        let v = self.call(json!({"op": "wake_runs", "limit": limit}))?;
        Ok(list(&v, "runs")
            .map(|r| WakeRun {
                agent: text(r, &["agent"]),
                client: text(r, &["client"]),
                started: int(r, &["started"]),
                outcome: r["outcome"].as_str().unwrap_or("running").to_string(),
            })
            .collect())
    }
}
