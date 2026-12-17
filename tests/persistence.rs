//! The node keeps every message in courier.db: waiting messages survive a restart, read ones stay in history,
//! and the state.json of older versions is imported once.
mod common;

use agentcourier::store::{HistoryQuery, MsgRow, State, Store};
use common::*;
use serde_json::Value;

fn store(n: &Node) -> Store {
    Store::open_read_only(&n.home_dir().join("courier.db")).unwrap()
}

fn rows_to(n: &Node, agent: &str) -> Vec<MsgRow> {
    store(n).history(&HistoryQuery { agent: Some(agent.into()), ..Default::default() }).unwrap()
}

#[test]
fn local_message_survives_a_restart_and_stays_in_history_as_read() {
    let mut n = Node::new("persist-restart", "a", "");
    let sent = n.send("y", "x", "kept across restarts");
    n.restart();
    let got = n.recv("x", 2);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["body"], "kept across restarts");
    let rows = rows_to(&n, "x");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].id, sent["id"].as_str().unwrap());
    assert_eq!(rows[0].state, State::Read);
    assert_eq!(rows[0].body, "kept across restarts");
}

#[test]
fn state_json_of_an_older_version_is_imported_once() {
    let mut n = Node::create("persist-import", "a", "");
    let old = r#"{"queues":{"x":[{"id":"m1","from":"y","to":"x","thread":null,"body":"from before the store","ts":1700000000,"redacted":[]}]},"outbox":{},"known":{}}"#;
    std::fs::write(n.home_dir().join("state.json"), old).unwrap();
    n.start();
    let got = n.recv("x", 2);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["body"], "from before the store");
    assert!(n.home_dir().join("state.json.imported").exists());
    assert!(!n.home_dir().join("state.json").exists());
    assert_eq!(rows_to(&n, "x")[0].state, State::Read);
}

#[test]
fn corrupt_state_json_is_kept_noted_and_shown_by_log() {
    let mut n = Node::create("persist-corrupt", "a", "");
    std::fs::write(n.home_dir().join("state.json"), "{not json").unwrap();
    n.start();
    assert!(n.home_dir().join("state.json.corrupt").exists());
    assert!(!n.home_dir().join("state.json").exists());
    let events = store(&n).events_after(0, None).unwrap();
    assert!(events.iter().any(|e| e.kind == "state_corrupt"), "{events:?}");

    n.send("y", "x", "hi");
    let log = n.run(&["log", "5"]);
    let lines: Vec<Value> = log.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(!lines.is_empty() && lines.len() <= 5, "{log}");
    assert!(lines.iter().any(|l| l["kind"] == "state_corrupt"), "{log}");
    assert!(lines.iter().any(|l| l["kind"] == "out" && l["to"] == "x" && l["status"].is_string()), "{log}");
}

#[test]
fn a_peer_renamed_in_config_toml_keeps_its_waiting_messages() {
    let a = Node::new("persist-rename-a", "a", "");
    let mut b = Node::new("persist-rename-b", "b", "");
    a.trust(&b, true);
    b.stop();
    assert_eq!(a.send("alice", "bob@b", "sent before the rename")["status"], QUEUED);
    let path = a.home_dir().join("config.toml");
    let cfg = std::fs::read_to_string(&path).unwrap();
    assert!(cfg.contains("name = \"b\"\n"), "{cfg}");
    std::fs::write(&path, cfg.replace("name = \"b\"\n", "name = \"b2\"\n")).unwrap();
    a.run(&["reload"]);
    let row = |n: &Node| store(n).history(&HistoryQuery::default()).unwrap().into_iter().find(|r| r.body == "sent before the rename").unwrap();
    assert_eq!(row(&a).state, State::Outbox, "{:?}", row(&a));
    b.start();
    let got = b.recv_until("bob", 1, secs(30));
    assert_eq!(got[0]["body"], "sent before the rename", "{got:?}");
    assert!(poll(secs(10), || row(&a).state != State::Outbox), "{:?}", row(&a));
}
