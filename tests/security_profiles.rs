//! `[security] profile` between real nodes: what each profile turns on, overrides, `agentcourier security`,
//! `agentcourier audit verify`, and the pinned pq key that prefer mode must see proved again.
mod common;

use common::{DIR, Node, QUEUED, poll, secs};
use serde_json::{Value, json};
use std::path::Path;

const HARDENED: &str = "[security]\nprofile = \"hardened\"\n";
const STRICT: &str = "[security]\nprofile = \"strict\"\n";

fn effective(n: &Node) -> Value {
    n.status()["security"]["effective"].clone()
}

/// The line `agentcourier security` prints for `flag`, split into words.
fn flag_line(n: &Node, flag: &str) -> Vec<String> {
    let out = n.run(&["security"]);
    let line = out.lines().find(|l| l.starts_with(&format!("{flag} "))).unwrap_or_else(|| panic!("no {flag} in {out}"));
    line.split_whitespace().map(String::from).collect()
}

#[test]
fn hardened_nodes_exchange_messages_and_a_file() {
    let a = Node::new("sp-h-a", "a", HARDENED);
    let b = Node::new("sp-h-b", "b", HARDENED);
    a.trust(&b, true);
    a.wait_online("b", true);
    let want = json!({"store_encryption": true, "audit_chain": true, "pq_auth": "prefer", "rekey": true, "padding": true, "require_verified": false});
    for n in [&a, &b] {
        let s = n.status()["security"].clone();
        assert_eq!((s["profile"].clone(), s["effective"].clone(), s["restart_needed"].clone()), (json!("hardened"), want.clone(), json!([])), "{s}");
        assert!(n.log().contains("profile hardened, store encryption on, audit chain on, pq auth prefer, rekey on, padding on"), "{}", n.log());
    }
    let out = a.run(&["security"]);
    assert!(out.contains("profile hardened"), "{out}");
    assert_eq!(flag_line(&a, "pq_auth")[..4], ["pq_auth", "prefer", "profile", "restart"]);
    assert_eq!(flag_line(&a, "padding")[..4], ["padding", "on", "profile", "reload"]);

    assert_ne!(a.send("alice", "bob@b", "hardened hello")["status"], QUEUED);
    assert_eq!(b.recv_until("bob", 1, secs(15))[0]["body"], "hardened hello");
    assert_ne!(b.send("bob", "alice@a", "hardened reply")["status"], QUEUED);
    assert_eq!(a.recv_until("alice", 1, secs(15))[0]["body"], "hardened reply");
    let body: String = (0..5000).map(|i| format!("row {i}\n")).collect();
    std::fs::write(Path::new(DIR).join("sp-notes.txt"), &body).unwrap();
    a.run(&["send-file", "bob@b", "sp-notes.txt", "--as", "alice"]);
    let mut file = None;
    assert!(
        poll(secs(30), || {
            file = b.recv("bob", 1).into_iter().find_map(|m| m["file"]["path"].as_str().map(String::from));
            file.is_some()
        }),
        "no file arrived: {}",
        b.log()
    );
    assert_eq!(std::fs::read_to_string(Path::new(DIR).join(file.unwrap())).unwrap(), body);
    let p = a.peer("b");
    assert!(p["pq_verified"] == true && p["padded"] == true, "{p}");
    assert!(a.home_dir().join("store.key").exists() && a.home_dir().join("pq.key").exists());
}

#[test]
fn strict_refuses_an_unconfirmed_peer_until_both_confirm() {
    let a = Node::new("sp-s-a", "a", STRICT);
    let b = Node::new("sp-s-b", "b", STRICT);
    a.trust(&b, true);
    assert!(poll(secs(10), || a.log().contains("peer b refused: safety code not confirmed")), "{}", a.log());
    assert_eq!(a.peer("b")["online"], false);
    assert_eq!(a.send("alice", "bob@b", "too early")["status"], QUEUED);
    assert_eq!(effective(&a)["pq_auth"], "require");

    a.run(&["verify", "b", "--confirm"]);
    b.run(&["verify", "a", "--confirm"]);
    a.wait_online("b", true);
    b.wait_online("a", true);
    assert_eq!(b.recv_until("bob", 1, secs(15))[0]["body"], "too early");
    assert_ne!(b.send("bob", "alice@a", "now confirmed")["status"], QUEUED);
    assert_eq!(a.recv_until("alice", 1, secs(15))[0]["body"], "now confirmed");
    assert_eq!(a.peer("b")["pq_verified"], true);
}

#[test]
fn a_flag_set_in_config_beats_the_profile() {
    let a = Node::new("sp-o-a", "a", "[security]\nprofile = \"hardened\"\npadding = false\n");
    let b = Node::new("sp-o-b", "b", HARDENED);
    a.trust(&b, true);
    a.wait_online("b", true);
    assert_eq!((effective(&a)["padding"].clone(), effective(&a)["rekey"].clone()), (json!(false), json!(true)));
    assert_eq!(flag_line(&a, "padding")[..3], ["padding", "off", "config.toml"]);
    assert_eq!(flag_line(&a, "rekey")[..3], ["rekey", "on", "profile"]);
    a.send("alice", "bob@b", "unpadded from a");
    assert_eq!(b.recv_until("bob", 1, secs(15))[0]["body"], "unpadded from a");
    // b pads what it sends, a does not.
    assert!(poll(secs(10), || b.peer("a")["padded"] == true), "{}", b.peer("a"));
    assert_eq!(a.peer("b")["padded"], false);
}

#[test]
fn a_config_from_before_profiles_loads_the_same_and_switches() {
    let old = "[security]\nstore_encryption = true\naudit_chain = false\npq_auth = \"off\"\nrekey = false\npadding = false\nrequire_verified = false\n";
    let n = Node::new("sp-old", "a", old);
    let want = json!({"store_encryption": true, "audit_chain": false, "pq_auth": "off", "rekey": false, "padding": false, "require_verified": false});
    assert_eq!(effective(&n), want);
    assert_eq!(n.status()["security"]["profile"], "default");
    assert!(n.log().contains("store encryption on, audit chain off"), "{}", n.log());
    // The chain is off: audit verify says so with exit code 2.
    let out = n.try_run(&["audit", "verify"]);
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stdout));

    let out = n.run(&["security", "profile", "hardened"]);
    assert!(out.contains("security profile set to hardened") && out.contains("profile hardened"), "{out}");
    assert!(out.contains("still uses the old audit_chain, pq_auth: restart it"), "{out}");
    // Link settings apply at once; the store and pq ones wait for a restart.
    let s = n.status()["security"].clone();
    assert!(s["effective"]["rekey"] == true && s["restart_needed"] == json!(["audit_chain", "pq_auth"]), "{s}");
    let cfg = std::fs::read_to_string(n.home_dir().join("config.toml")).unwrap();
    assert!(cfg.contains("profile = \"hardened\"") && cfg.contains("store_encryption = true") && cfg.contains("ipc_port"), "{cfg}");
    assert!(!cfg.contains("audit_chain") && !cfg.contains("rekey"), "{cfg}");
    assert!(n.try_run(&["security", "profile", "paranoid"]).status.code() == Some(1));
}

#[test]
fn audit_verify_finds_a_changed_event() {
    let mut n = Node::new("sp-audit", "a", HARDENED);
    for i in 0..3 {
        n.send("y", "x", &format!("note {i}"));
        n.run(&["owner", &format!("Owner {i}")]);
    }
    let out = n.run(&["audit", "verify"]);
    assert!(out.contains("audit chain intact"), "{out}");
    // Agent sessions may not run it.
    let r = n.session("x", "pull").unwrap().call(json!({"op": "audit_verify"}));
    assert!(r["ok"] == false && r["error"].as_str().unwrap().contains("not for agent sessions"), "{r}");
    n.stop();
    // A check that cannot run is not tampering: exit 3, not 1.
    let out = n.command(&["audit", "verify"]).env("AGENTCOURIER_NO_AUTOSTART", "1").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(3) && err.contains("audit check could not run"), "{out:?}");
    assert_eq!(n.command(&["audit", "check"]).output().unwrap().status.code(), Some(3));
    // So does one that fails before the check starts: a bad flag, a flag with no value, a home that cannot be made.
    // A flag value before the command is not the command.
    for args in [&["audit", "verify", "--bogus"][..], &["audit", "verify", "--as"], &["--bogus", "audit", "verify"], &["--as", "foo", "audit", "verify", "--bogus"]] {
        let out = n.command(args).output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(3) && err.contains("audit check could not run"), "{args:?}: {out:?}");
    }
    let out = n.command(&["--as", "foo", "audit", "verify"]).env("AGENTCOURIER_HOME", "/proc/nope/h").output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.code() == Some(3) && err.contains("audit check could not run"), "{out:?}");
    // Other commands keep exit 1 for errors.
    assert_eq!(n.command(&["status", "--bogus"]).output().unwrap().status.code(), Some(1));

    let db = rusqlite::Connection::open(n.home_dir().join("courier.db")).unwrap();
    let id: i64 = db.query_row("SELECT id FROM events WHERE hash IS NOT NULL ORDER BY id LIMIT 1 OFFSET 2", [], |r| r.get(0)).unwrap();
    assert_eq!(db.execute("UPDATE events SET data = '{\"dir\":\"admin\",\"op\":\"nothing\"}' WHERE id = ?1", [id]).unwrap(), 1);
    drop(db);
    n.start();
    let out = n.try_run(&["audit", "verify"]);
    let text = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains(&format!("tampering found at event {id}:")), "{text}");
}

#[test]
fn prefer_refuses_a_pinned_peer_that_stops_proving() {
    let prefer = "[security]\npq_auth = \"prefer\"\n";
    let a = Node::new("sp-pin-a", "a", prefer);
    let mut b = Node::new("sp-pin-b", "b", prefer);
    a.trust(&b, true);
    assert!(poll(secs(20), || a.peer("b")["pq_verified"] == true), "{}", a.log());
    b.stop();
    a.wait_online("b", false);
    let path = b.home_dir().join("config.toml");
    let cfg = std::fs::read_to_string(&path).unwrap();
    assert!(cfg.contains("pq_auth = \"prefer\""), "{cfg}");
    std::fs::write(&path, cfg.replace("pq_auth = \"prefer\"", "pq_auth = \"off\"")).unwrap();
    b.start();
    assert_eq!(b.status()["pq_auth"], "off");

    let mut why = String::new();
    let refused = poll(secs(20), || {
        why = a.peer("b")["pq_refused"]["reason"].as_str().unwrap_or_default().to_string();
        !why.is_empty()
    });
    assert!(refused, "no refusal: {}", a.log());
    assert!(why.contains("pinned machine did not prove its pq key"), "{why}");
    assert!(a.run(&["log", "200"]).contains("pq_refused"));
    b.send("bob", "alice@a", "without a pq proof");
    assert!(a.recv("alice", 3).is_empty());
    assert_eq!(a.peer("b")["online"], false);
}
