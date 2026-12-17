//! Machines that reach each other only through a relay they reach over WebSocket, as behind a Cloudflare tunnel.
mod common;

use common::{DIR, Node, Strangers, free_ports, poll, secs};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Stdio};
use std::time::Instant;

/// A relay process with its own home, taking TCP and WebSocket connections; killed when dropped.
struct Relay {
    home: Node,
    child: Child,
    ws: u16,
}

impl Relay {
    fn start(tag: &str) -> Relay {
        let home = Node::create(tag, "relay", "");
        let [tcp, ws] = free_ports();
        let log = std::fs::File::create(home.home_dir().join("relay.log")).unwrap();
        let (listen, ws_listen) = (format!("127.0.0.1:{tcp}"), format!("127.0.0.1:{ws}"));
        let child = home.command(&["relay", "serve", "--listen", &listen, "--ws", &ws_listen]).stdout(Stdio::null()).stderr(log).spawn().unwrap();
        let r = Relay { home, child, ws };
        assert!(poll(secs(10), || TcpStream::connect(("127.0.0.1", ws)).is_ok()), "relay did not start: {}", r.log());
        r
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.home.home_dir().join("relay.log")).unwrap_or_default()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A one-time relay code made in `home` for a member named `name` that reaches the relay at `addr`.
fn invite(home: &Node, name: &str, addr: &str) -> String {
    let out = home.command(&["relay", "invite", name, addr]).output().unwrap();
    assert!(out.status.success(), "relay invite failed: {}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    text.split_whitespace().find(|w| w.starts_with("agentcourier-relay-")).unwrap_or_else(|| panic!("no code in {text}")).to_string()
}

/// Sends a plain HTTP request to the WebSocket port and returns the whole answer.
fn http(port: u16, request: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(secs(10))).unwrap();
    s.write_all(request.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

#[test]
fn members_talk_and_send_files_through_a_websocket_relay() {
    let relay = Relay::start("rws-relay");
    let url = format!("ws://127.0.0.1:{}/relay", relay.ws);
    let a = Node::new("rws-a", "a", "");
    let b = Node::new("rws-b", "b", "");
    for n in [&a, &b] {
        let out = n.run(&["relay", "join", &invite(&relay.home, &n.name, &url)]);
        assert!(out.contains(&url), "{out}");
    }
    // b invites a, and a pairs with b through the relay: no machine dials the other directly.
    let out = b.run(&["invite", "a"]);
    let code = out.split_whitespace().skip_while(|w| *w != "join").nth(1).unwrap_or_else(|| panic!("no code in {out}"));
    a.run(&["join", code, "b", "relay"]);
    a.wait_online("b", true);

    a.send("alice", "bob@b", "hello over a websocket");
    let got = b.recv_until("bob", 1, secs(15));
    assert_eq!(got[0]["body"], "hello over a websocket", "{got:?}");
    b.send("bob", "alice@a", "and back");
    let back = a.recv_until("alice", 1, secs(15));
    assert_eq!(back[0]["body"], "and back", "{back:?}");

    let body: String = (0..20_000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(Path::new(DIR).join("rws-notes.txt"), &body).unwrap();
    a.run(&["send-file", "bob@b", "rws-notes.txt", "--as", "alice"]);
    let mut file = None;
    assert!(
        poll(secs(30), || {
            file = b.recv("bob", 1).into_iter().find_map(|m| m["file"]["path"].as_str().map(String::from));
            file.is_some()
        }),
        "no file arrived: {}",
        b.log()
    );
    assert!(std::fs::read_to_string(Path::new(DIR).join(file.unwrap())).unwrap() == body);
    assert!(relay.log().contains("a -> b connected"), "{}", relay.log());
}

#[test]
fn wss_to_a_plain_port_fails_fast_with_a_clear_error() {
    // Something that is not TLS answers on this port.
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = plain.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in plain.incoming().flatten() {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        }
    });
    let home = Node::create("rws-wss-relay", "relay", "");
    let url = format!("wss://127.0.0.1:{port}");
    let c = Node::new("rws-c", "c", "");
    let start = Instant::now();
    let out = c.try_run(&["relay", "join", &invite(&home, "c", &url)]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(start.elapsed() < secs(20), "took {:?}", start.elapsed());
    assert!(err.contains(&url) && !err.contains("panicked"), "{err}");
}

#[test]
fn websocket_listener_stays_on_loopback_and_answers_health_checks() {
    let open = Node::create("rws-open", "relay", "");
    let [tcp, ws] = free_ports();
    let mut child = open
        .command(&["relay", "serve", "--listen", &format!("127.0.0.1:{tcp}"), "--ws", &format!("0.0.0.0:{ws}")])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let exited = poll(secs(10), || child.try_wait().unwrap().is_some());
    if !exited {
        let _ = child.kill();
    }
    let out = child.wait_with_output().unwrap();
    assert!(exited && !out.status.success(), "relay took a public WebSocket address without --allow-remote");
    assert!(String::from_utf8_lossy(&out.stderr).contains("--allow-remote"));

    let relay = Relay::start("rws-health");
    for path in ["/", "/relay"] {
        let r = http(relay.ws, &format!("GET {path} HTTP/1.1\r\nHost: relay\r\n\r\n"));
        assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("agentcourier relay\n"), "{r}");
    }
    assert!(http(relay.ws, "GET /other HTTP/1.1\r\nHost: relay\r\n\r\n").starts_with("HTTP/1.1 404"));
}

#[test]
fn idle_strangers_do_not_keep_members_out() {
    let relay = Relay::start("rws-idle");
    // Upgrade requests a proxy forwarded for one address, then silence: more than one source may hold, and more
    // than all handshake places together.
    let head = b"GET /relay HTTP/1.1\r\nHost: r\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n";
    let _strangers = Strangers::hold(relay.ws, 70, head);
    std::thread::sleep(secs(1));
    let url = format!("ws://127.0.0.1:{}/relay", relay.ws);
    let a = Node::new("rws-idle-a", "a", "");
    let out = a.run(&["relay", "join", &invite(&relay.home, "a", &url)]);
    assert!(out.contains(&url), "{out}\n{}", relay.log());
}
