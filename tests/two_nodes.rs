//! Delivery between two real nodes on this machine, paired through `id` and `trust`.
mod common;

use agentcourier::store::{HistoryQuery, MsgRow, State, Store};
use common::{Node, QUEUED, Strangers, poll, secs};
use serde_json::Value;

fn bodies(msgs: &[Value]) -> Vec<&str> {
    msgs.iter().map(|m| m["body"].as_str().unwrap()).collect()
}

/// Every message row in a node's courier.db, read alongside the running node.
fn history(n: &Node) -> Vec<MsgRow> {
    let s = Store::open_read_only(&n.home_dir().join("courier.db")).unwrap();
    s.history(&HistoryQuery { limit: Some(10_000), ..Default::default() }).unwrap()
}

#[test]
fn a_to_b_and_threaded_reply() {
    let a = Node::new("dl-a", "a", "");
    let b = Node::new("dl-b", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    let sent = a.mcp_send("alice", "bob@b", "hello bob", "plan-1");
    assert_ne!(sent["status"], QUEUED, "{sent}");
    let got = b.recv_until("bob", 1, secs(10));
    assert_eq!(bodies(&got), ["hello bob"]);
    assert_eq!(got[0]["from"], "alice@a");
    assert_eq!(got[0]["thread"], "plan-1");
    b.mcp_send("bob", got[0]["from"].as_str().unwrap(), "hello alice", "plan-1");
    let back = a.recv_until("alice", 1, secs(10));
    assert_eq!(bodies(&back), ["hello alice"]);
    assert_eq!(back[0]["from"], "bob@b");
    assert_eq!(back[0]["thread"], "plan-1");
}

#[test]
fn offline_peer_gets_the_queued_message_when_it_starts() {
    let a = Node::new("of-a", "a", "");
    let mut b = Node::new("of-b", "b", "");
    b.trust(&a, true);
    a.wait_online("b", true);
    b.stop();
    a.wait_online("b", false);
    let sent = a.send("alice", "bob@b", "while you were away");
    assert_eq!(sent["status"], QUEUED);
    assert_eq!(a.peer("b")["queued"], 1);
    b.start();
    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(bodies(&got), ["while you were away"]);
    assert!(poll(secs(10), || a.peer("b")["queued"] == 0), "outbox not emptied: {}", a.peer("b"));
}

#[test]
fn untrust_stops_delivery() {
    let a = Node::new("ut-a", "a", "");
    let b = Node::new("ut-b", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    a.send("alice", "bob@b", "before");
    assert_eq!(bodies(&b.recv("bob", 5)), ["before"]);
    b.run(&["untrust", "a"]);
    a.wait_online("b", false);
    let sent = a.send("alice", "bob@b", "after");
    assert_eq!(sent["status"], QUEUED);
    assert_eq!(b.recv("bob", 3), Vec::<Value>::new());
    // A keeps dialing and B turns it away without knowing who it is.
    let a_key = a.id();
    let refused = poll(secs(10), || b.status()["refused_handshakes"].as_array().unwrap().iter().any(|r| r["key"] == a_key.as_str()));
    assert!(refused, "B did not list A as refused: {}", b.status());
}

#[test]
fn rename_keeps_the_pairing() {
    let a = Node::new("rn-a", "a", "");
    let b = Node::new("rn-b", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    a.run(&["rename", "b", "bee"]);
    a.wait_online("bee", true);
    a.send("alice", "bob@bee", "after rename");
    let got = b.recv_until("bob", 1, secs(15));
    assert_eq!(bodies(&got), ["after rename"]);
    assert_eq!(got[0]["from"], "alice@a");
    b.send("bob", "alice@a", "reply");
    let back = a.recv_until("alice", 1, secs(15));
    assert_eq!(back[0]["from"], "bob@bee");
}

#[test]
fn each_agent_on_b_gets_only_its_own() {
    let a = Node::new("ag-a", "a", "");
    let b = Node::new("ag-b", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    for to in ["x", "y"] {
        let sent = a.send("alice", &format!("{to}@b"), &format!("for {to}"));
        assert_ne!(sent["status"], QUEUED, "{sent}");
    }
    assert_eq!(bodies(&b.recv("x", 0)), ["for x"]);
    assert_eq!(bodies(&b.recv("y", 0)), ["for y"]);
}

#[test]
fn star_reaches_the_running_agent_on_b() {
    let a = Node::new("st-a", "a", "");
    let b = Node::new("st-b", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    let reader = b.spawn(&["recv", "--as", "z", "--wait", "20"]);
    b.wait_for_agents(&["z"]);
    let sent = a.send("alice", "*@b", "anyone there");
    assert_ne!(sent["status"], QUEUED, "{sent}");
    let out = reader.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let got: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(bodies(got["messages"].as_array().unwrap()), ["anyone there"]);
}

/// B admits 30 messages at once and then one every 2 s, so 20 of the 50 queued messages need retries;
/// all must arrive, each exactly once, in about 40 s.
#[test]
fn reconnect_flush_survives_the_rate_limit() {
    let a = Node::new("rl-a", "a", "");
    let mut b = Node::new("rl-b", "b", "[guard]\nper_minute = 30\n");
    b.trust(&a, true);
    a.wait_online("b", true);
    b.stop();
    a.wait_online("b", false);
    // Each send waits 10 s for an ack before it reports queued, so they run side by side.
    let texts: Vec<String> = (0..50).map(|i| format!("m{i}")).collect();
    let sends: Vec<_> = texts.iter().map(|t| a.spawn(&["send", "--as", "alice", "bob@b", t])).collect();
    for s in sends {
        let out = s.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(serde_json::from_slice::<Value>(&out.stdout).unwrap()["status"], QUEUED);
    }
    assert_eq!(a.peer("b")["queued"], 50);
    b.start();
    let got = b.recv_until("bob", 50, secs(90));
    assert_eq!(got.len(), 50, "only {} of 50 queued messages arrived within 90 s", got.len());
    let mut arrived = bodies(&got);
    arrived.sort();
    let mut want: Vec<&str> = texts.iter().map(String::as_str).collect();
    want.sort();
    assert_eq!(arrived, want);
    assert!(b.recv("bob", 2).is_empty(), "a message arrived twice");
    // Acked, or past it once bob's reads came back as receipts.
    let acked = || history(&a).iter().filter(|r| matches!(r.state, State::Acked | State::Delivered | State::Read)).count();
    assert!(poll(secs(10), || acked() == 50), "A recorded {} of 50 as acked or later", acked());
}

/// A refusal that will not change is final: the sender hears it and history keeps the message as rejected.
#[test]
fn permanent_refusal_is_rejected_in_history() {
    let a = Node::new("pr-a", "a", "");
    let b = Node::new("pr-b", "b", "[guard]\nmax_bytes = 100\n");
    a.trust(&b, true);
    a.wait_online("b", true);
    let big = "x".repeat(200);
    let out = a.try_run(&["send", "--as", "alice", "bob@b", &big]);
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(!out.status.success() && said.contains("larger than 100 bytes"), "{said}");
    let row = history(&a).into_iter().find(|r| r.body == big).expect("no history row for the refused message");
    assert_eq!(row.state, State::Rejected);
    assert!(row.status.as_deref().unwrap_or_default().contains("larger than 100 bytes"), "{:?}", row.status);
    assert!(b.recv("bob", 1).is_empty());
}

/// A pending message was meant for the machine the name stood for when it was sent.
#[test]
fn retrusted_name_does_not_get_old_messages() {
    let a = Node::new("rt-a", "a", "");
    let old = Node::create("rt-b1", "b", "");
    a.trust_key("b", &old.id(), None);
    let sent = a.send("alice", "bob@b", "for the old machine");
    assert_eq!(sent["status"], QUEUED);
    let new = Node::new("rt-b2", "b", "");
    new.trust(&a, true);
    a.wait_online("b", true);
    let got = new.recv("bob", 5);
    assert!(got.is_empty(), "{} message(s) meant for the old key reached the new machine: {got:?}", got.len());
    let row = history(&a).into_iter().find(|r| r.body == "for the old machine").unwrap();
    assert_eq!(row.state, State::Expired);
    assert!(row.status.as_deref().unwrap_or_default().contains("key changed"), "{:?}", row.status);
}

/// Bug 20: with max_bytes raised past the link's frame limit, a message too large for a frame is refused at once
/// instead of dropping the link on every resend.
#[test]
fn a_message_over_the_frame_limit_is_refused_and_the_link_stays_up() {
    let guard = "[guard]\nmax_bytes = 4000000\n";
    let a = common::Node::new("tn-big-a", "a", guard);
    let b = common::Node::new("tn-big-b", "b", guard);
    a.trust(&b, true);
    a.wait_online("b", true);
    let (text, err) = a.mcp_tool("alice", "courier_send", serde_json::json!({"to": "bob@b", "text": "x".repeat(1_100_000)}));
    assert!(err && text.contains("too large to send"), "{}", &text[..text.len().min(300)]);
    let ok = a.mcp_send("alice", "bob@b", "a normal one", "t1");
    assert!(ok["status"].is_string(), "{ok}");
    let got = b.recv_until("bob", 1, common::secs(10));
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["body"], "a normal one");
    assert_eq!(a.peer("b")["online"], true);
    assert!(!a.log().contains("peer b disconnected") && !b.log().contains("peer a disconnected"), "{}\n{}", a.log(), b.log());
}

#[test]
fn idle_strangers_do_not_keep_peers_off_the_direct_port() {
    let a = Node::new("dl-idle-a", "a", "");
    let b = Node::new("dl-idle-b", "b", "");
    let port = b.addr().rsplit(':').next().unwrap().parse().unwrap();
    // More silent connections from one address than it may hold, and more than all handshake places together.
    let _strangers = Strangers::hold(port, 70, b"");
    std::thread::sleep(secs(1));
    a.trust(&b, true);
    a.wait_online("b", true);
    a.send("alice", "bob@b", "past the strangers");
    assert_eq!(bodies(&b.recv_until("bob", 1, secs(10))), ["past the strangers"]);
}
