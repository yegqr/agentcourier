//! Delivered and read receipts, ping and latency between two real nodes, and with a peer that lacks them.
mod common;

use agentcourier::store::{HistoryQuery, State, Store};
use common::{Node, poll, secs};
use serde_json::json;

/// The state of message `id` in `n`'s courier.db, read alongside the running node.
fn state(n: &Node, id: &str) -> Option<State> {
    let s = Store::open_read_only(&n.home_dir().join("courier.db")).unwrap();
    s.history(&HistoryQuery { limit: Some(10_000), ..Default::default() }).unwrap().into_iter().find(|m| m.id == id).map(|m| m.state)
}

/// Two paired nodes, a dialing b; b leaves out the capabilities in `b_off` as an older node would.
fn pair(tag: &str, b_off: &str) -> (Node, Node) {
    let a = Node::new(&format!("{tag}-a"), "a", "");
    let mut b = Node::create(&format!("{tag}-b"), "b", "");
    b.env.push(("AGENTCOURIER_CAPS_OFF".into(), b_off.into()));
    b.start();
    a.trust(&b, true);
    a.wait_online("b", true);
    (a, b)
}

#[test]
fn sender_sees_delivered_then_read() {
    let (a, b) = pair("rc", "");
    let mut bob = b.session("bob", "push").unwrap();
    let sent = a.send("alice", "bob@b", "hello bob");
    let id = sent["id"].as_str().unwrap().to_string();
    assert!(poll(secs(10), || state(&a, &id) == Some(State::Delivered)), "{:?}\n{}", state(&a, &id), a.log());
    let got = bob.call(json!({"op": "inbox"}));
    assert_eq!(got["messages"].as_array().unwrap().len(), 1, "{got}");
    assert!(poll(secs(10), || state(&a, &id) == Some(State::Read)), "{:?}", state(&a, &id));
    let history = a.run(&["history"]);
    assert!(history.contains("alice -> bob@b read hello bob"), "{history}");
    let (text, err) = a.mcp_tool("alice", "courier_history", json!({}));
    assert!(!err && text.contains("[read] alice -> bob@b hello bob"), "{text}");
    // One event per step, metadata only.
    let log = a.run(&["log", "100"]);
    let receipts: Vec<&str> = log.lines().filter(|l| l.contains("\"receipt\"") && l.contains(&id)).collect();
    assert_eq!(receipts.len(), 2, "{log}");
    assert!(receipts.iter().any(|l| l.contains("\"read\"") && l.contains("\"peer\":\"b\"")), "{log}");
    assert!(!log.contains("hello bob"), "{log}");
    // Removing the machine later leaves what it already read as read.
    a.run(&["untrust", "b"]);
    assert_eq!(state(&a, &id), Some(State::Read));
}

#[test]
fn peer_without_receipts_still_exchanges_messages() {
    let (a, b) = pair("rc-old", "receipts1,ping1");
    let to_b = a.send("alice", "bob@b", "to an older node");
    assert_eq!(b.recv_until("bob", 1, secs(10)).len(), 1);
    let to_a = b.send("bob", "alice@a", "from an older node");
    assert_eq!(a.recv_until("alice", 1, secs(10)).len(), 1);
    // Neither side sent the other a receipt, and the link never dropped over an unknown frame.
    std::thread::sleep(secs(2));
    assert_eq!(state(&a, to_b["id"].as_str().unwrap()), Some(State::Acked));
    assert_eq!(state(&b, to_a["id"].as_str().unwrap()), Some(State::Acked));
    assert_eq!(a.peer("b")["online"], true);
    assert!(!a.log().contains("peer b disconnected") && !b.log().contains("peer a disconnected"), "{}\n{}", a.log(), b.log());
    let out = a.try_run(&["ping", "b", "-c", "1"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not answer ping"), "{out:?}");
    assert!(a.peer("b")["latency_ms"].is_null());
}

#[test]
fn ping_prints_round_trips_and_status_shows_latency() {
    let (a, mut b) = pair("pg", "");
    let out = a.run(&["ping", "b", "-c", "3"]);
    assert_eq!(out.lines().filter(|l| l.starts_with("reply from b: seq=")).count(), 3, "{out}");
    assert!(out.contains("b: 3 sent, 3 answered, round trip min/avg/max = "), "{out}");
    assert!(poll(secs(5), || a.peer("b")["latency_ms"].is_number()), "{}", a.peer("b"));
    assert!(a.peer("b")["latency_avg_ms"].is_number());
    let peers = a.json(&["peers"]);
    assert!(peers["peers"][0]["latency_ms"].is_number(), "{peers}");
    b.stop();
    a.wait_online("b", false);
    assert!(a.peer("b")["latency_ms"].is_null());
    let out = a.try_run(&["ping", "b"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("b is offline"), "{out:?}");
}
