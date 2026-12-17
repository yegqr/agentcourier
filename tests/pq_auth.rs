//! Optional post-quantum authentication of machines (`[security] pq_auth`) between real nodes.
mod common;

use common::{Node, QUEUED, poll, secs};

const PREFER: &str = "[security]\npq_auth = \"prefer\"\n";
const REQUIRE: &str = "[security]\npq_auth = \"require\"\n";

fn config(n: &Node) -> String {
    std::fs::read_to_string(n.home_dir().join("config.toml")).unwrap()
}

fn log_has(n: &Node, kind: &str) -> bool {
    n.run(&["log", "200"]).lines().any(|l| l.contains(&format!("\"kind\":\"{kind}\"")))
}

/// Waits until `n`'s status shows a pq refusal of `peer`; returns its reason.
fn refusal(n: &Node, peer: &str) -> String {
    let mut why = String::new();
    let ok = poll(secs(20), || {
        why = n.peer(peer)["pq_refused"]["reason"].as_str().unwrap_or_default().to_string();
        !why.is_empty()
    });
    assert!(ok, "no pq refusal of {peer} in {}: {}", n.peer(peer), n.log());
    why
}

#[test]
fn both_prefer_pin_each_other_and_deliver() {
    let a = Node::new("pq-a", "a", PREFER);
    let b = Node::new("pq-b", "b", PREFER);
    a.trust(&b, true);
    a.wait_online("b", true);
    let pinned = |n: &Node, peer: &str| n.peer(peer)["pq_verified"] == true && n.peer(peer)["pq_key"].is_string();
    assert!(poll(secs(10), || pinned(&a, "b") && pinned(&b, "a")), "{} {}", a.log(), b.log());
    // Each side pinned the key the other one holds.
    assert_eq!(a.peer("b")["pq_key"], b.status()["pq_key"]);
    assert_eq!(b.peer("a")["pq_key"], a.status()["pq_key"]);
    assert!(config(&a).contains("pq_key") && config(&b).contains("pq_key"));
    assert!(log_has(&a, "pq_pinned") && !log_has(&a, "pq_missing"));

    assert_ne!(a.send("alice", "bob@b", "hello bob")["status"], QUEUED);
    assert_eq!(b.recv_until("bob", 1, secs(10))[0]["body"], "hello bob");
    assert_ne!(b.send("bob", "alice@a", "hello alice")["status"], QUEUED);
    assert_eq!(a.recv_until("alice", 1, secs(10))[0]["body"], "hello alice");

    let fp = a.peer("b")["pq_key"].as_str().unwrap().to_string();
    assert!(a.run(&["trusted"]).contains(&format!("pq pinned {fp}")));
    let id = a.command(&["id"]).output().unwrap();
    assert!(String::from_utf8_lossy(&id.stderr).contains(a.status()["pq_key"].as_str().unwrap()));
    // Removing the machine drops its pin.
    a.run(&["untrust", "b"]);
    assert!(!config(&a).contains("pq_key"));
}

#[test]
fn prefer_talks_to_a_peer_without_pq_and_warns() {
    let a = Node::new("pq-pa", "a", PREFER);
    let b = Node::new("pq-pb", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    assert_ne!(a.send("alice", "bob@b", "hi from prefer")["status"], QUEUED);
    assert_eq!(b.recv_until("bob", 1, secs(10))[0]["body"], "hi from prefer");
    assert_ne!(b.send("bob", "alice@a", "hi from off")["status"], QUEUED);
    assert_eq!(a.recv_until("alice", 1, secs(10))[0]["body"], "hi from off");
    assert!(log_has(&a, "pq_missing"), "{}", a.log());
    assert_eq!(a.peer("b")["pq_verified"], false);
    assert!(a.peer("b")["pq_key"].is_null());
    assert!(!b.home_dir().join("pq.key").exists());
}

#[test]
fn require_refuses_a_peer_without_pq() {
    let a = Node::new("pq-ra", "a", REQUIRE);
    let b = Node::new("pq-rb", "b", "");
    // b dials a, so a refuses an inbound link.
    b.trust(&a, true);
    let why = refusal(&a, "b");
    assert!(why.contains("does not support pq auth"), "{why}");
    assert!(log_has(&a, "pq_refused"));
    assert_eq!(a.status()["pq_auth"], "require");
    b.send("bob", "alice@a", "must not arrive");
    assert!(a.recv("alice", 3).is_empty());
    assert_eq!(a.peer("b")["online"], false);
    assert_eq!(a.send("alice", "bob@b", "must not leave")["status"], QUEUED);
    assert!(b.recv("bob", 1).is_empty());
}

#[test]
fn replaced_pq_key_is_refused() {
    let a = Node::new("pq-ka", "a", PREFER);
    let mut b = Node::new("pq-kb", "b", PREFER);
    a.trust(&b, true);
    assert!(poll(secs(20), || a.peer("b")["pq_verified"] == true), "{}", a.log());
    b.stop();
    a.wait_online("b", false);
    // Same X25519 identity, another pq key: the pin on a no longer matches.
    std::fs::write(b.home_dir().join("pq.key"), [7u8; 32]).unwrap();
    b.start();
    let why = refusal(&a, "b");
    assert!(why.contains("pinned"), "{why}");
    b.send("bob", "alice@a", "from the replaced key");
    assert!(a.recv("alice", 3).is_empty());
    assert_eq!(a.peer("b")["online"], false);
}

#[test]
fn all_off_makes_no_pq_key_and_changes_nothing() {
    let a = Node::new("pq-oa", "a", "");
    let b = Node::new("pq-ob", "b", "");
    a.trust(&b, true);
    a.wait_online("b", true);
    assert_ne!(a.send("alice", "bob@b", "plain")["status"], QUEUED);
    assert_eq!(b.recv_until("bob", 1, secs(10))[0]["body"], "plain");
    for n in [&a, &b] {
        assert!(!n.home_dir().join("pq.key").exists());
        assert!(!config(n).contains("pq_"));
        assert_eq!(n.status()["pq_auth"], "off");
        assert!(n.status()["pq_key"].is_null());
        assert!(!n.run(&["log", "200"]).contains("pq_"));
    }
    assert_eq!(a.peer("b")["pq_verified"], false);
}
