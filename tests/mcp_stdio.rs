//! The stdio MCP server end to end: `agentcourier mcp` against a real node, each test with its own home and ports.
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Relative homes keep the node's socket path short (see tests/local_node.rs).
const DIR: &str = env!("CARGO_TARGET_TMPDIR");
const META: &str = "_meta";

struct Node(&'static str);

impl Node {
    fn start(tag: &'static str) -> Node {
        let home = Path::new(DIR).join(tag);
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let (listen, ipc) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
        drop((a, b));
        std::fs::write(home.join("config.toml"), format!("listen = \"127.0.0.1:{listen}\"\nipc_port = {ipc}\nnotify = false\n")).unwrap();
        let n = Node(tag);
        n.json(&["status"]);
        n
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentcourier"));
        c.args(args).current_dir(DIR).env("AGENTCOURIER_HOME", self.0).env_remove("AGENTCOURIER_NAME").stdin(Stdio::null());
        c
    }

    fn json(&self, args: &[&str]) -> Value {
        let out = self.cmd(args).output().unwrap();
        assert!(out.status.success(), "agentcourier {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn agents(&self) -> Vec<String> {
        let st = self.json(&["status"]);
        st["local_agents"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().to_string()).collect()
    }

    fn mcp(&self, args: &[&str]) -> Mcp {
        let mut child = self.cmd(&[&["mcp"], args].concat()).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let (tx, rx) = channel();
        let stdout = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(serde_json::from_str::<Value>(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        Mcp { stdin: child.stdin.take().unwrap(), child, rx }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.cmd(&["stop"]).output();
    }
}

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    rx: Receiver<Value>,
}

impl Mcp {
    fn send(&mut self, v: Value) {
        writeln!(self.stdin, "{v}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Sends a request and returns the whole response (result or error).
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        self.wait_for(|m| m["id"] == id && m.get("method").is_none(), Duration::from_secs(15)).unwrap_or_else(|| panic!("no answer to {method}"))
    }

    fn wait_for(&mut self, want: impl Fn(&Value) -> bool, limit: Duration) -> Option<Value> {
        let deadline = Instant::now() + limit;
        loop {
            match self.rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(m) if want(&m) => return Some(m),
                Ok(_) => continue,
                Err(RecvTimeoutError::Timeout) => return None,
                Err(e) => panic!("mcp server output ended: {e}"),
            }
        }
    }

    /// Calls a tool and parses the JSON text it returns.
    fn tool(&mut self, id: u64, name: &str, args: Value) -> Value {
        let r = self.request(id, "tools/call", json!({"name": name, "arguments": args}));
        let text = r["result"]["content"][0]["text"].as_str().unwrap_or_else(|| panic!("{name}: {r}"));
        serde_json::from_str(text).unwrap_or_else(|_| panic!("{name}: {text}"))
    }

    fn initialize(&mut self, client: &str, capabilities: Value) {
        let r = self.request(0, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": capabilities, "clientInfo": {"name": client, "version": "1"}}));
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    }

    /// Waits for the server's roots/list request and answers it with one folder.
    fn answer_roots(&mut self, uri: &str) {
        let q = self.wait_for(|m| m["method"] == "roots/list", Duration::from_secs(10)).expect("no roots/list request");
        self.send(json!({"jsonrpc": "2.0", "id": q["id"], "result": {"roots": [{"uri": uri, "name": "p"}]}}));
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn modern_meta() -> Value {
    json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {},
           "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1"}})
}

#[test]
fn classic_handshake_and_tools() {
    let n = Node::start("mcp-a");
    let mut m = n.mcp(&["--name", "t1"]);
    // An unknown revision is never echoed: the answer is our newest classic one.
    let r = m.request(9, "initialize", json!({"protocolVersion": "1999-01-01", "capabilities": {}, "clientInfo": {"name": "x"}}));
    assert_eq!(r["result"]["protocolVersion"], "2025-11-25");
    m.initialize("test-client", json!({}));
    let r = m.request(1, "tools/list", json!({}));
    let tools = r["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["courier_send", "courier_send_file", "courier_send_repo", "courier_inbox", "courier_peers", "courier_set_name", "courier_history"]);
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"] == true, t["name"] == "courier_peers" || t["name"] == "courier_history", "{t}");
    }
    assert!(r["result"].get("resultType").is_none() && r["result"].get("ttlMs").is_none());
    assert_eq!(m.tool(2, "courier_peers", json!({}))["you"], "t1");
}

#[test]
fn stateless_discover_and_versions() {
    let n = Node::start("mcp-b");
    let mut m = n.mcp(&["--name", "t1"]);
    let r = m.request(1, "server/discover", json!({META: modern_meta()}))["result"].clone();
    assert_eq!(r["resultType"], "complete");
    assert!(r["supportedVersions"].as_array().unwrap().contains(&json!("2026-07-28")), "{r}");
    assert!(r["ttlMs"].is_u64() && r["cacheScope"].is_string(), "{r}");
    assert_eq!(r[META]["io.modelcontextprotocol/serverInfo"]["name"], "agentcourier");
    let r = m.request(2, "tools/list", json!({META: modern_meta()}))["result"].clone();
    assert_eq!(r["resultType"], "complete");
    assert!(r["ttlMs"].is_u64() && r["cacheScope"].is_string(), "{r}");
    assert_eq!(r["tools"].as_array().unwrap().len(), 7);
    let r = m.request(3, "tools/call", json!({"name": "courier_peers", "arguments": {}, META: modern_meta()}))["result"].clone();
    assert_eq!(r["resultType"], "complete");
    let peers: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(peers["you"], "t1");

    let mut meta = modern_meta();
    meta["io.modelcontextprotocol/protocolVersion"] = "2099-01-01".into();
    let e = m.request(4, "tools/list", json!({META: meta}))["error"].clone();
    assert_eq!(e["code"], -32022);
    assert_eq!(e["data"]["requested"], "2099-01-01");
    assert!(e["data"]["supported"].as_array().unwrap().contains(&json!("2026-07-28")));
    let e = m.request(5, "tools/list", json!({META: {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}))["error"].clone();
    assert_eq!(e["code"], -32602);
}

/// Bug 14: a name set with courier_set_name survives the client reporting its folder again.
#[test]
fn set_name_survives_roots_change() {
    let n = Node::start("mcp-c");
    // No --name: the name comes from the client and its folder.
    let mut m = n.mcp(&[]);
    m.initialize("claude-code", json!({"roots": {"listChanged": true}}));
    m.answer_roots("file:///x/alpha");
    assert_eq!(m.tool(1, "courier_peers", json!({}))["you"], "claude-alpha");
    assert_eq!(m.tool(2, "courier_set_name", json!({"name": "renamed"}))["you"], "renamed");
    m.send(json!({"jsonrpc": "2.0", "method": "notifications/roots/list_changed"}));
    m.answer_roots("file:///x/beta");
    // The server re-registers in the background after the roots answer; give it time to do so.
    sleep(Duration::from_millis(1500));
    assert_eq!(n.agents(), ["renamed"]);
    assert_eq!(m.tool(3, "courier_peers", json!({}))["you"], "renamed");
}

#[test]
fn cancel_stops_inbox_wait_and_keeps_messages() {
    let n = Node::start("mcp-d");
    let mut m = n.mcp(&["--name", "t1"]);
    m.initialize("test-client", json!({}));
    assert_eq!(m.tool(1, "courier_peers", json!({}))["you"], "t1");
    m.send(json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "courier_inbox", "arguments": {"wait_seconds": 60}}}));
    sleep(Duration::from_millis(300));
    let start = Instant::now();
    m.send(json!({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7, "reason": "test"}}));
    // The server is free at once and keeps its name.
    assert_eq!(m.tool(2, "courier_peers", json!({}))["you"], "t1");
    assert!(start.elapsed() < Duration::from_secs(3), "took {:?}", start.elapsed());
    assert_eq!(n.agents(), ["t1"]);
    // A message sent now goes to the next read, not to the cancelled one.
    n.json(&["send", "t1", "after cancel"]);
    let got = m.tool(3, "courier_inbox", json!({}));
    assert_eq!(got["messages"][0]["body"], "after cancel", "{got}");
    // The cancelled request never gets an answer.
    assert!(m.wait_for(|v| v["id"] == 7, Duration::from_millis(500)).is_none());
}
