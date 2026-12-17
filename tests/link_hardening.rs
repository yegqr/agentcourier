//! Link protections between two real nodes: rekeying, padding, safety codes and require_verified.
mod common;

use common::{DIR, Node, poll, secs};
use std::path::Path;

const ON: &str = "[security]\nrekey = true\npadding = true\n";
const VERIFIED_ONLY: &str = "[security]\nrequire_verified = true\n";

/// Two nodes paired both ways, a dialing b. Both rekey after every 5 frames when rekeying is on; b also gets `b_env`.
fn pair(tag: &str, a_cfg: &str, b_cfg: &str, b_env: &[(&str, &str)]) -> (Node, Node) {
    let mut a = Node::create(&format!("{tag}-a"), "a", a_cfg);
    let mut b = Node::create(&format!("{tag}-b"), "b", b_cfg);
    for n in [&mut a, &mut b] {
        n.env.push(("AGENTCOURIER_REKEY_EVERY".into(), "5".into()));
    }
    b.env.extend(b_env.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    a.start();
    b.start();
    a.trust(&b, true);
    a.wait_online("b", true);
    (a, b)
}

/// Sends `n` messages each way and checks that all arrive, in full.
fn exchange(a: &Node, b: &Node, n: usize) {
    for i in 0..n {
        a.send("alice", "bob@b", &format!("to bob {i} {}", "x".repeat(i * 37)));
        b.send("bob", "alice@a", &format!("to alice {i}"));
    }
    let mut to_bob: Vec<String> = b.recv_until("bob", n, secs(30)).iter().map(|m| m["body"].as_str().unwrap().to_string()).collect();
    let mut to_alice: Vec<String> = a.recv_until("alice", n, secs(30)).iter().map(|m| m["body"].as_str().unwrap().to_string()).collect();
    to_bob.sort();
    to_alice.sort();
    let mut want_bob: Vec<String> = (0..n).map(|i| format!("to bob {i} {}", "x".repeat(i * 37))).collect();
    let mut want_alice: Vec<String> = (0..n).map(|i| format!("to alice {i}")).collect();
    want_bob.sort();
    want_alice.sort();
    assert_eq!(to_bob, want_bob, "{}", b.log());
    assert_eq!(to_alice, want_alice, "{}", a.log());
}

/// The 60 digits `n` prints for `peer`, in 3 lines of 4 groups under the heading.
fn code(n: &Node, peer: &str) -> String {
    let out = n.run(&["verify", peer]);
    let lines: Vec<&str> = out.lines().skip_while(|l| !l.starts_with("safety code with")).skip(1).take(3).collect();
    assert!(lines.len() == 3 && lines.iter().all(|l| l.split_whitespace().count() == 4), "{out}");
    lines.iter().map(|l| l.trim()).collect::<Vec<_>>().join(" ")
}

#[test]
fn rekeyed_padded_link_carries_messages_and_a_file() {
    let (a, b) = pair("lh-on", ON, ON, &[]);
    exchange(&a, &b, 50);
    for (n, peer) in [(&a, "b"), (&b, "a")] {
        let p = n.peer(peer);
        assert!(p["rekeys"].as_u64().unwrap() > 0, "{p}");
        assert_eq!(p["padded"], true, "{p}");
    }
    assert!(a.log().contains("rekey on, padding on"), "{}", a.log());

    let body: String = (0..20_000).map(|i| format!("line {i}\n")).collect();
    std::fs::write(Path::new(DIR).join("lh-notes.txt"), &body).unwrap();
    a.run(&["send-file", "bob@b", "lh-notes.txt", "--as", "alice"]);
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
    assert!(!a.log().contains("peer b disconnected") && !b.log().contains("peer a disconnected"), "{}\n{}", a.log(), b.log());
}

#[test]
fn side_with_protections_off_still_talks() {
    let (a, b) = pair("lh-mixed", ON, "", &[]);
    exchange(&a, &b, 20);
    // a protects what it sends, since b understands it; b sends as before.
    let (pa, pb) = (a.peer("b"), b.peer("a"));
    assert_eq!(pa["padded"], true, "{pa}");
    assert_eq!(pb["padded"], false, "{pb}");
    assert!(pb["rekeys"].as_u64().unwrap() > 0, "b follows a's rekeys: {pb}");
}

#[test]
fn older_peer_without_the_caps_still_talks() {
    let (a, b) = pair("lh-old", ON, ON, &[("AGENTCOURIER_CAPS_OFF", "rekey1,pad1")]);
    exchange(&a, &b, 20);
    let p = a.peer("b");
    assert_eq!((p["padded"].clone(), p["rekeys"].as_u64()), (false.into(), Some(0)), "{p}");
    let log = a.log();
    assert!(log.contains("peer b cannot follow a rekey") && log.contains("peer b cannot read padded frames"), "{log}");
    assert!(!log.contains("peer b disconnected"), "{log}");
}

#[test]
fn both_machines_print_the_same_safety_code() {
    let (a, b) = pair("lh-code", "", "", &[]);
    let (ca, cb) = (code(&a, "b"), code(&b, "a"));
    assert_eq!(ca, cb);
    assert!(ca.split(' ').count() == 12 && ca.split(' ').all(|g| g.len() == 5 && g.bytes().all(|x| x.is_ascii_digit())), "{ca}");
    assert!(a.run(&["verify", "b"]).contains("phone"));
}

#[test]
fn require_verified_refuses_until_both_confirm_and_a_new_key_clears_it() {
    let a = Node::new("lh-req-a", "a", VERIFIED_ONLY);
    let b = Node::new("lh-req-b", "b", VERIFIED_ONLY);
    a.trust(&b, true);
    assert!(poll(secs(10), || a.log().contains("peer b refused: safety code not confirmed")), "{}", a.log());
    let p = a.peer("b");
    assert!(p["online"] == false && p["verified"] == false && p["refused"].as_str().unwrap().contains("verify b"), "{p}");
    assert!(a.run(&["log", "50"]).contains("safety code not confirmed"));

    // One side alone is not enough.
    a.run(&["verify", "b", "--confirm"]);
    std::thread::sleep(secs(3));
    assert_eq!(a.peer("b")["online"], false);
    assert!(poll(secs(10), || b.log().contains("peer a refused")), "{}", b.log());
    b.run(&["verify", "a", "--confirm"]);
    a.wait_online("b", true);
    b.wait_online("a", true);
    assert!(a.run(&["trusted"]).lines().any(|l| l.starts_with("b ") && l.ends_with("verified")));
    a.send("alice", "bob@b", "now verified");
    assert_eq!(b.recv_until("bob", 1, secs(15))[0]["body"], "now verified");

    // The same key again keeps the confirmation; another key under the same name clears it.
    a.trust_key("b", &b.id(), Some(&b.addr()));
    assert_eq!(a.peer("b")["verified"], true);
    let other = Node::create("lh-req-c", "c", "");
    a.trust_key("b", &other.id(), Some(&b.addr()));
    assert_eq!(a.peer("b")["verified"], false);
    assert!(!a.run(&["trusted"]).contains("verified"));
    a.wait_online("b", false);
}
