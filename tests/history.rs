//! Message history through the CLI, the MCP tool, raw IPC sessions and the viewer's source, against a real node.
mod common;

use agentcourier::tui::source::{Conversation, IpcSource, Source};
use common::*;
use serde_json::{Value, json};

/// x writes to y on thread t1 through MCP, y reads it and answers through the CLI; w writes to v off any thread.
fn conversation(n: &Node) {
    n.mcp_send("x", "y", "hello y\nsecond line", "t1");
    assert_eq!(n.recv("y", 0).len(), 1);
    n.json(&["send", "--as", "y", "x", "hi x, the mesh is done", "--thread", "t1"]);
    n.send("w", "v", "unrelated note");
    // Every session is gone, so an agent asking again gets its own name back.
    n.wait_for_agents(&[]);
}

fn bodies(v: &Value) -> Vec<&str> {
    v.as_array().unwrap().iter().map(|m| m["body"].as_str().unwrap()).collect()
}

#[test]
fn history_command_and_mcp_tool_show_only_what_each_may_see() {
    let n = Node::new("hist-cli", "h", "");
    conversation(&n);

    let out = n.run(&["history", "--with", "x"]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 2, "{out}");
    assert!(lines[0].ends_with(" x -> y read hello y"), "{out}");
    assert!(lines[1].ends_with(" y -> x queued hi x, the mesh is done"), "{out}");
    assert_eq!(lines[0].as_bytes()[10], b' ', "local date and time first: {out}");

    let all = n.json(&["history", "--json"]);
    assert_eq!(bodies(&all), ["hello y\nsecond line", "hi x, the mesh is done", "unrelated note"]);
    assert_eq!(all[0]["thread"], "t1");
    assert_eq!(bodies(&n.json(&["history", "--grep", "MESH", "--json"])), ["hi x, the mesh is done"]);
    assert_eq!(bodies(&n.json(&["history", "--thread", "t1", "--json"])).len(), 2);
    assert_eq!(bodies(&n.json(&["history", "1", "--json"])), ["unrelated note"]);

    let (x, err) = n.mcp_tool("x", "courier_history", json!({"with": "y"}));
    assert!(!err, "{x}");
    let lines: Vec<&str> = x.lines().collect();
    assert_eq!(lines.len(), 2, "{x}");
    assert!(lines[0].ends_with(" x -> y #t1 hello y second line"), "{x}");
    assert!(lines[1].ends_with(" y -> x #t1 hi x, the mesh is done"), "{x}");
    // x asks for everything and still gets only its own messages, not w -> v.
    assert_eq!(n.mcp_tool("x", "courier_history", json!({})).0.lines().count(), 2);
    assert_eq!(n.mcp_tool("x", "courier_history", json!({"query": "mesh", "limit": 500})).0.lines().count(), 1);

    for args in [json!({"with": "x"}), json!({}), json!({"thread": "t1"})] {
        assert_eq!(n.mcp_tool("z", "courier_history", args), ("no messages".to_string(), false));
    }
}

#[cfg(unix)]
#[test]
fn agent_sessions_and_the_viewer_source_over_ipc() {
    let n = Node::new("hist-ipc", "h", "");
    conversation(&n);

    let mut z = n.session("z", "pull").unwrap();
    for req in [json!({"op": "history", "with": "x"}), json!({"op": "history"}), json!({"op": "history", "thread": "t1"})] {
        assert_eq!(z.call(req)["messages"], json!([]));
    }
    assert_eq!(z.call(json!({"op": "threads"}))["threads"], json!([]));
    assert_eq!(z.call(json!({"op": "wake_runs"}))["runs"], json!([]));
    let mut y = n.session("y", "push").unwrap();
    assert_eq!(bodies(&y.call(json!({"op": "history"}))["messages"]), ["hello y\nsecond line", "hi x, the mesh is done"]);
    assert_eq!(y.call(json!({"op": "threads"}))["threads"][0]["count"], 2);

    let e = n.session("u", "bogus").err().expect("an unknown mode is refused");
    assert!(e.contains("unknown mode \"bogus\""), "{e}");
    let st = n.status();
    let mut agents: Vec<&str> = st["local_agents"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    agents.sort();
    assert_eq!(agents, ["y", "z"]);

    // The viewer finds the node like the CLI does: the home folder relative to DIR, which `session` made current.
    // SAFETY: the other test in this file only reads the environment through std, which locks it.
    unsafe { std::env::set_var("AGENTCOURIER_HOME", "hist-ipc") };
    let rt = tokio::runtime::Runtime::new().unwrap();
    let src = rt.block_on(IpcSource::connect()).unwrap();
    let threads = src.threads(10).unwrap();
    assert_eq!(threads.len(), 1);
    assert_eq!((threads[0].id.as_str(), threads[0].count, threads[0].participants.clone()), ("t1", 2, vec!["x".to_string(), "y".into()]));
    assert_eq!(threads[0].preview, "hi x, the mesh is done");
    let msgs = src.history(&Conversation::Thread("t1".into()), 10).unwrap();
    let seen: Vec<(&str, &str, &str)> = msgs.iter().map(|m| (m.from.as_str(), m.to.as_str(), m.state.as_str())).collect();
    assert_eq!(seen, [("x", "y", "read"), ("y", "x", "queued")]);
    assert_eq!(src.history(&Conversation::With("v".into()), 10).unwrap().len(), 1);
    assert!(src.wake_runs(5).unwrap().is_empty());
}
