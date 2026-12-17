//! Harness for end-to-end tests with several real nodes, each run in the foreground with its own home folder and ports.
#![allow(dead_code)] // each test file uses a different part of it

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Homes are relative to this folder: with an absolute path, a long hostname in the socket's file name can exceed the
/// length limit of Unix socket paths (see tests/local_node.rs).
pub const DIR: &str = env!("CARGO_TARGET_TMPDIR");

/// The status of a remote send that timed out waiting for the peer.
pub const QUEUED: &str = "queued; will be sent when the peer is reachable";

/// Calls `f` every 50 ms until it returns true; returns false if `limit` passes first.
pub fn poll(limit: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if f() {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        sleep(Duration::from_millis(50));
    }
}

pub fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// `N` different free ports on 127.0.0.1 (all listeners stay open until every port is known). They come from
/// 20000-31999, below Linux's ephemeral range: a port the kernel handed out with `:0` could be taken again as the
/// local port of some outgoing connection before the node binds it, which made tests fail now and then.
pub fn free_ports<const N: usize>() -> [u16; N] {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seed = u64::from(std::process::id()) ^ std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64;
    let mut ls: Vec<TcpListener> = Vec::new();
    while ls.len() < N {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20000 + (seed.wrapping_add(n.wrapping_mul(7919)) % 12000) as u16;
        if let Ok(l) = TcpListener::bind(("127.0.0.1", port)) {
            ls.push(l);
        }
    }
    std::array::from_fn(|i| ls[i].local_addr().unwrap().port())
}

pub struct Node {
    /// Home folder, relative to DIR.
    home: String,
    /// The name the other nodes trust this one under.
    pub name: String,
    /// The peer port.
    pub port: u16,
    child: Option<Child>,
    /// Extra environment for every command in this home, the node included; set before `start`.
    pub env: Vec<(String, String)>,
}

impl Node {
    /// A fresh home whose config.toml gets `extra` appended (tables only, top-level keys are already set), not started.
    pub fn create(tag: &str, name: &str, extra: &str) -> Node {
        let path = Path::new(DIR).join(tag);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        // Both listeners stay open until both ports are known, so the two ports differ.
        let [listen, ipc] = free_ports::<2>();
        let cfg = format!("listen = \"127.0.0.1:{listen}\"\nipc_port = {ipc}\nnotify = false\n{extra}");
        std::fs::write(path.join("config.toml"), cfg).unwrap();
        Node { home: tag.into(), name: name.into(), port: listen, child: None, env: Vec::new() }
    }

    /// A fresh home with a running node.
    pub fn new(tag: &str, name: &str, extra: &str) -> Node {
        let mut n = Node::create(tag, name, extra);
        n.start();
        n
    }

    fn path(&self) -> PathBuf {
        Path::new(DIR).join(&self.home)
    }

    /// The home folder, where courier.db and config.toml live.
    pub fn home_dir(&self) -> PathBuf {
        self.path()
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.path().join("node.log")).unwrap_or_default()
    }

    pub fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.port)
    }

    pub fn start(&mut self) {
        self.start_env(&[]);
    }

    /// Starts the node with these extra environment variables, e.g. a PATH with stub clients first.
    pub fn start_env(&mut self, env: &[(&str, &str)]) {
        assert!(self.child.is_none(), "{} is already running", self.home);
        let log = std::fs::OpenOptions::new().create(true).append(true).open(self.path().join("node.log")).unwrap();
        let mut child = self.cmd(&["node"]).envs(env.iter().copied()).stdout(Stdio::null()).stderr(log).spawn().unwrap();
        let pid = child.id().to_string();
        let lock = self.path().join("node.lock");
        // The node writes its pid to node.lock once its socket is bound and its store is open.
        let up = poll(secs(10), || {
            if let Ok(Some(s)) = child.try_wait() {
                panic!("node {} exited with {s}: {}", self.home, self.log());
            }
            std::fs::read_to_string(&lock).is_ok_and(|l| l.split_whitespace().nth(2) == Some(pid.as_str()))
        });
        if !up {
            let _ = child.kill();
            let _ = child.wait();
            panic!("node {} did not start: {}", self.home, self.log());
        }
        self.child = Some(child);
    }

    pub fn stop(&mut self) {
        let mut child = self.child.take().expect("node is not running");
        let _ = self.cmd(&["stop"]).output();
        if !poll(secs(10), || child.try_wait().unwrap().is_some()) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    pub fn restart(&mut self) {
        self.stop();
        self.start();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_agentcourier"));
        c.args(args).current_dir(DIR).env("AGENTCOURIER_HOME", &self.home).env_remove("AGENTCOURIER_NAME").envs(self.env.iter().map(|(k, v)| (k, v))).stdin(Stdio::null());
        c
    }

    /// A command in this home that may run while the node is down, such as `relay serve` or `relay invite`.
    pub fn command(&self, args: &[&str]) -> Command {
        self.cmd(args)
    }

    /// Most commands would autostart a second, unmanaged node in this home if ours is down.
    fn running(&self) {
        assert!(self.child.is_some(), "node {} is not running", self.home);
    }

    pub fn try_run(&self, args: &[&str]) -> Output {
        self.running();
        self.cmd(args).output().unwrap()
    }

    /// Like try_run, but with `dir` as the current folder.
    pub fn try_run_in(&self, dir: &Path, args: &[&str]) -> Output {
        self.running();
        self.cmd(args).current_dir(dir).env("AGENTCOURIER_HOME", self.home_dir()).output().unwrap()
    }

    /// Runs a command that must succeed and returns its stdout.
    pub fn run(&self, args: &[&str]) -> String {
        let out = self.try_run(args);
        assert!(out.status.success(), "agentcourier {args:?} in {} failed: {}", self.home, String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    pub fn json(&self, args: &[&str]) -> Value {
        let out = self.run(args);
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("agentcourier {args:?} printed no JSON ({e}): {out}"))
    }

    /// Starts a command in the background with its stdout piped.
    pub fn spawn(&self, args: &[&str]) -> Child {
        self.running();
        self.cmd(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
    }

    /// This machine's public key; works while the node is down.
    pub fn id(&self) -> String {
        let out = self.cmd(&["id"]).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    /// Trusts `key` under `name` on this side only.
    pub fn trust_key(&self, name: &str, key: &str, addr: Option<&str>) {
        let mut args = vec!["trust", name, key];
        args.extend(addr);
        self.run(&args);
    }

    /// Pairs both ways; with `with_addr` this node dials `other`, otherwise nobody dials.
    pub fn trust(&self, other: &Node, with_addr: bool) {
        self.trust_key(&other.name, &other.id(), with_addr.then(|| other.addr()).as_deref());
        other.trust_key(&self.name, &self.id(), None);
    }

    pub fn send(&self, from: &str, to: &str, text: &str) -> Value {
        self.json(&["send", "--as", from, to, text])
    }

    /// Sends on a thread through `agentcourier mcp`, as an agent would; returns the tool's result.
    pub fn mcp_send(&self, from: &str, to: &str, text: &str, thread: &str) -> Value {
        self.running();
        let mut c = self.cmd(&["mcp", "--name", from]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut stdin = c.stdin.take().unwrap();
        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "tests", "version": "0"}}});
        let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "courier_send", "arguments": {"to": to, "text": text, "thread": thread}}});
        for m in [init, json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), call] {
            writeln!(stdin, "{m}").unwrap();
        }
        let reply = BufReader::new(c.stdout.take().unwrap())
            .lines()
            .map(|l| serde_json::from_str::<Value>(&l.unwrap()).unwrap())
            .find(|v| v["id"] == 2)
            .expect("mcp exited without answering the tool call");
        let _ = c.kill();
        let _ = c.wait();
        assert!(reply["result"]["isError"] != true, "courier_send failed: {reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap_or_default();
        serde_json::from_str(text).unwrap_or_else(|_| text.into())
    }

    /// Calls one MCP tool as `agent` through `agentcourier mcp`; returns the tool's text and whether it is an error.
    pub fn mcp_tool(&self, agent: &str, tool: &str, args: Value) -> (String, bool) {
        let reply = self.mcp_call(&["mcp", "--name", agent], tool, args);
        (reply["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string(), reply["result"]["isError"] == true)
    }

    /// Calls one tool through `agentcourier mcp --root ROOT`; returns the JSON-RPC result, errors included.
    pub fn mcp_tool_in(&self, agent: &str, root: &Path, tool: &str, args: Value) -> Value {
        self.mcp_call(&["mcp", "--name", agent, "--root", root.to_str().unwrap()], tool, args)["result"].clone()
    }

    fn mcp_call(&self, cmd: &[&str], tool: &str, args: Value) -> Value {
        self.running();
        let mut c = self.cmd(cmd).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut stdin = c.stdin.take().unwrap();
        let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "tests", "version": "0"}}});
        let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}});
        for m in [init, json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), call] {
            writeln!(stdin, "{m}").unwrap();
        }
        let reply = BufReader::new(c.stdout.take().unwrap())
            .lines()
            .map(|l| serde_json::from_str::<Value>(&l.unwrap()).unwrap())
            .find(|v| v["id"] == 2)
            .expect("mcp exited without answering the tool call");
        let _ = c.kill();
        let _ = c.wait();
        reply
    }

    /// Reads `agent`'s inbox, waiting up to `wait` seconds for a first message.
    pub fn recv(&self, agent: &str, wait: u64) -> Vec<Value> {
        let got = self.json(&["recv", "--as", agent, "--wait", &wait.to_string()]);
        got["messages"].as_array().unwrap().clone()
    }

    /// Reads `agent`'s inbox until `n` messages came or `limit` passed; returns all it read.
    pub fn recv_until(&self, agent: &str, n: usize, limit: Duration) -> Vec<Value> {
        let deadline = Instant::now() + limit;
        let mut all = Vec::new();
        while all.len() < n {
            let left = deadline.saturating_duration_since(Instant::now()).as_secs();
            if left == 0 {
                break;
            }
            all.extend(self.recv(agent, left.min(2)));
        }
        all
    }

    pub fn status(&self) -> Value {
        self.json(&["status"])
    }

    /// The status entry of the peer this node calls `name`.
    pub fn peer(&self, name: &str) -> Value {
        let st = self.status();
        st["peers"].as_array().unwrap().iter().find(|p| p["name"] == name).cloned().unwrap_or_else(|| panic!("no peer {name} in {st}"))
    }

    pub fn wait_online(&self, name: &str, online: bool) {
        let ok = poll(secs(20), || self.peer(name)["online"] == online);
        assert!(ok, "peer {name} of {} did not become online={online}: {}", self.home, self.log());
    }

    /// Waits until the node's registered sessions are exactly `names`.
    pub fn wait_for_agents(&self, names: &[&str]) {
        let ok = poll(secs(10), || {
            let st = self.status();
            let mut now: Vec<&str> = st["local_agents"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
            now.sort();
            now == names
        });
        assert!(ok, "local agents of {} never became {names:?}", self.home);
    }
}

/// A local control connection opened by hand, as any process holding the token could.
#[cfg(unix)]
pub struct Session {
    r: BufReader<std::os::unix::net::UnixStream>,
    w: std::os::unix::net::UnixStream,
}

#[cfg(unix)]
impl Session {
    fn read(&mut self) -> Value {
        loop {
            let mut l = String::new();
            self.r.read_line(&mut l).unwrap();
            let v: Value = serde_json::from_str(&l).unwrap_or_else(|e| panic!("node sent {l:?}: {e}"));
            // Pushed messages and watch events may come between answers.
            if v.get("ev").is_none() {
                return v;
            }
        }
    }

    /// Sends one request and returns the node's answer, `ok: false` included.
    pub fn call(&mut self, req: Value) -> Value {
        writeln!(self.w, "{req}").unwrap();
        self.read()
    }
}

#[cfg(unix)]
impl Node {
    /// Says hello as `agent` in `mode`; Err is the node's refusal. Socket paths have a length limit, so this
    /// connects relative to DIR and makes DIR the folder of the test process (no helper depends on that folder).
    pub fn session(&self, agent: &str, mode: &str) -> Result<Session, String> {
        use blake2::digest::{KeyInit, Mac};
        use data_encoding::HEXLOWER;
        self.running();
        std::env::set_current_dir(DIR).unwrap();
        let sock = std::fs::read_dir(self.path()).unwrap().map(|e| e.unwrap().file_name()).find(|f| f.to_string_lossy().ends_with(".sock")).expect("no socket");
        let w = std::os::unix::net::UnixStream::connect(Path::new(&self.home).join(sock)).unwrap();
        let key = HEXLOWER.decode(std::fs::read_to_string(self.path().join("ipc.token")).unwrap().trim().as_bytes()).unwrap();
        let mut s = Session { r: BufReader::new(w.try_clone().unwrap()), w };
        let challenge = s.read()["challenge"].as_str().unwrap().to_string();
        let nonce = "ab".repeat(16);
        let mut m = <blake2::Blake2sMac256 as KeyInit>::new_from_slice(&key).unwrap();
        for p in ["client", &challenge, &nonce] {
            Mac::update(&mut m, &(p.len() as u32).to_be_bytes());
            Mac::update(&mut m, p.as_bytes());
        }
        let proof = HEXLOWER.encode(&m.finalize().into_bytes());
        let hello = s.call(json!({"op": "hello", "agent": agent, "mode": mode, "nonce": nonce, "proof": proof}));
        if hello["ok"] == true { Ok(s) } else { Err(hello["error"].as_str().unwrap_or_default().to_string()) }
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// A relay process with its own home, taking TCP and WebSocket connections; killed when dropped.
pub struct Relay {
    pub home: Node,
    child: Child,
    pub ws: u16,
}

impl Relay {
    pub fn start(tag: &str) -> Relay {
        let home = Node::create(tag, "relay", "");
        let [tcp, ws] = free_ports();
        let log = std::fs::File::create(home.home_dir().join("relay.log")).unwrap();
        let (listen, ws_listen) = (format!("127.0.0.1:{tcp}"), format!("127.0.0.1:{ws}"));
        let child = home.command(&["relay", "serve", "--listen", &listen, "--ws", &ws_listen]).stdout(Stdio::null()).stderr(log).spawn().unwrap();
        let r = Relay { home, child, ws };
        assert!(poll(secs(10), || std::net::TcpStream::connect(("127.0.0.1", ws)).is_ok()), "relay did not start: {}", r.log());
        r
    }

    pub fn log(&self) -> String {
        std::fs::read_to_string(self.home.home_dir().join("relay.log")).unwrap_or_default()
    }

    /// The WebSocket URL members reach the relay at.
    pub fn url(&self) -> String {
        format!("ws://127.0.0.1:{}/relay", self.ws)
    }

    /// An admin command on the relay machine (the relay home runs no node).
    pub fn admin(&self, args: &[&str]) -> Output {
        self.home.command(args).output().unwrap()
    }

    /// Like `admin`, but the command must succeed; returns its output.
    pub fn admin_ok(&self, args: &[&str]) -> String {
        let out = self.admin(args);
        assert!(out.status.success(), "{args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// A one-time member code for `name`, made by the relay admin on the relay machine.
    pub fn code(&self, name: &str) -> String {
        let text = self.admin_ok(&["relay", "invite", name, &self.url()]);
        text.split_whitespace().find(|w| w.starts_with("agentcourier-relay-")).unwrap_or_else(|| panic!("no code in {text}")).to_string()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A stranger at 127.0.0.2 that keeps `n` connections to 127.0.0.1:`port` open, each sending `head` and then nothing,
/// as one tying up handshake places would; a closed one is opened again. Stops when dropped.
pub struct Strangers(Option<tokio::runtime::Runtime>);

impl Strangers {
    pub fn hold(port: u16, n: usize, head: &'static [u8]) -> Strangers {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        for _ in 0..n {
            rt.spawn(async move {
                loop {
                    let sock = tokio::net::TcpSocket::new_v4().unwrap();
                    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
                    if let Ok(mut s) = sock.connect(([127, 0, 0, 1], port).into()).await {
                        let _ = s.write_all(head).await;
                        let mut buf = [0u8; 512];
                        while matches!(s.read(&mut buf).await, Ok(n) if n > 0) {}
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            });
        }
        Strangers(Some(rt))
    }
}

impl Drop for Strangers {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}
