//! What an agent session sees of the node: its own events and waiting messages, all peers; the CLI sees everything.
mod common;

use common::Node;
use serde_json::{Value, json};

/// Whether a log entry names `agent` as the agent, the sender or the recipient.
fn involves(e: &Value, agent: &str) -> bool {
    ["agent", "from", "to"].iter().any(|k| e["data"][*k] == agent)
}

#[test]
fn an_agent_session_sees_only_its_own_events_and_unread() {
    let n = Node::new("scope", "n", "");
    let mut alice = n.session("alice", "pull").unwrap();
    n.send("bob", "alice", "for alice");
    n.send("carol", "dave", "for dave");
    for req in [json!({"op": "events", "limit": 100}), json!({"op": "events", "after": 0, "limit": 100})] {
        let got = alice.call(req);
        let events = got["events"].as_array().unwrap();
        assert!(!events.is_empty() && events.iter().all(|e| involves(e, "alice")), "{got}");
        assert!(!got.to_string().contains("dave"), "{got}");
    }
    let first = alice.call(json!({"op": "events", "after": 0, "limit": 1}));
    assert_eq!(first["events"].as_array().unwrap().len(), 1, "{first}");
    let unread = alice.call(json!({"op": "unread"}));
    assert_eq!(unread["unread"].as_object().unwrap().keys().collect::<Vec<_>>(), ["alice"], "{unread}");
    // An agent needs the peers list to address messages.
    assert_eq!(alice.call(json!({"op": "peers"}))["ok"], true);
    // The CLI is an admin: it sees every agent.
    let log = n.run(&["log", "100"]);
    assert!(log.contains("dave") && log.contains("alice"), "{log}");
}

#[test]
fn an_agent_session_cannot_run_admin_ops() {
    let n = Node::new("scope-admin", "n", "");
    let cfg = || std::fs::read_to_string(n.home_dir().join("config.toml")).unwrap();
    let before = cfg();
    for mode in ["pull", "push"] {
        let mut s = n.session(&format!("agent-{mode}"), mode).unwrap();
        for req in [
            json!({"op": "trust", "name": "evil", "key": "x"}),
            json!({"op": "untrust", "name": "evil"}),
            json!({"op": "files", "name": "evil", "on": true}),
            json!({"op": "owner", "owner": "Mallory"}),
            json!({"op": "rename", "name": "evil", "new": "good"}),
            json!({"op": "reload"}),
            json!({"op": "verify", "name": "evil", "confirm": true}),
            json!({"op": "invite", "name": "evil"}),
            json!({"op": "join", "code": "x", "name": "evil", "addr": "127.0.0.1:1"}),
            json!({"op": "relay_join", "code": "x"}),
            json!({"op": "relay_leave"}),
            json!({"op": "audit_verify"}),
            json!({"op": "status"}),
            json!({"op": "ping", "peer": "evil"}),
            json!({"op": "stop"}),
        ] {
            let r = s.call(req.clone());
            assert!(r["ok"] == false && r["error"].as_str().unwrap().contains("not for agent sessions"), "{req} -> {r}");
        }
    }
    assert_eq!(cfg(), before);
    // The node still runs and the owner's commands still work.
    assert!(n.status()["local_agents"].is_array());
    n.run(&["owner", "Owner"]);
    assert_ne!(cfg(), before);
}
