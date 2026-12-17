//! Wake hook end to end: a message for an agent without a session starts its client, a stub `claude`
//! that speaks MCP to the agentcourier server it was given, reads its inbox and replies.

mod common;

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

const WAKING: &str = "held; waking agent";
const HELD: &str = "held until the agent connects";

/// Stub claude: starts the MCP server named in its --mcp-config, reads the inbox, writes "<agent> <count>" to
/// runs.log in its folder and answers the first message (to the name in ./reply_to when that file exists),
/// then stays as many seconds as ./linger says.
const STUB: &str = r#"#!/usr/bin/python3
import json, os, subprocess, sys, time
args = sys.argv[1:]
srv = json.load(open(args[args.index("--mcp-config") + 1]))["mcpServers"]["agentcourier"]
p = subprocess.Popen([srv["command"]] + srv["args"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=dict(os.environ, **srv["env"]), text=True)
n = 0
def send(m):
    p.stdin.write(json.dumps(m) + "\n")
    p.stdin.flush()
def call(method, params):
    global n
    n += 1
    send({"jsonrpc": "2.0", "id": n, "method": method, "params": params})
    while True:
        r = json.loads(p.stdout.readline())
        if r.get("id") == n:
            return r["result"]
def tool(name, arguments):
    return json.loads(call("tools/call", {"name": name, "arguments": arguments})["content"][0]["text"])
call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "stub", "version": "1"}})
send({"jsonrpc": "2.0", "method": "notifications/initialized"})
msgs = tool("courier_inbox", {})["messages"]
me = os.environ["AGENTCOURIER_NAME"]
open("runs.log", "a").write(f"{me} {len(msgs)}\n")
if msgs:
    to = open("reply_to").read().strip() if os.path.exists("reply_to") else msgs[0]["from"]
    tool("courier_send", {"to": to, "text": f"{me} read {len(msgs)}", "thread": msgs[0]["thread"]})
if os.path.exists("linger"):
    time.sleep(float(open("linger").read()))
p.stdin.close()
p.wait()
"#;

/// A running node whose PATH starts with the stub, and one project folder per agent under `files`.
struct Hook {
    node: common::Node,
    files: PathBuf,
}

impl Hook {
    /// `rules`: agent name and extra rule lines; every rule uses the claude stub and no start interval.
    fn new(tag: &str, rules: &[(&str, &str)]) -> Hook {
        let files = Path::new(common::DIR).join(format!("{tag}-files"));
        let _ = std::fs::remove_dir_all(&files);
        std::fs::create_dir_all(files.join("bin")).unwrap();
        let claude = files.join("bin/claude");
        std::fs::write(&claude, STUB).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&claude, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut extra = String::new();
        for (agent, lines) in rules {
            let proj = files.join(format!("proj-{agent}"));
            std::fs::create_dir_all(&proj).unwrap();
            let interval = if lines.contains("min_interval_secs") { "" } else { "min_interval_secs = 0\n" };
            extra += &format!("[[wake_rule]]\nagent = \"{agent}\"\nclient = \"claude\"\ncwd = \"{}\"\n{interval}{lines}\n", proj.display());
        }
        let mut node = common::Node::create(tag, "n", &extra);
        // The real claude must never run here: only the stub folder and the system folders are on PATH, for the
        // node and for every command (wake add stores the claude it finds).
        node.env.push(("PATH".into(), format!("{}:/usr/bin:/bin", files.join("bin").display())));
        node.start();
        Hook { node, files }
    }

    fn proj(&self, agent: &str) -> PathBuf {
        self.files.join(format!("proj-{agent}"))
    }

    /// Lines the stub wrote for each run of `agent`.
    fn runs(&self, agent: &str) -> Vec<String> {
        std::fs::read_to_string(self.proj(agent).join("runs.log")).unwrap_or_default().lines().map(String::from).collect()
    }

    fn send(&self, from: &str, to: &str, text: &str) -> String {
        self.node.send(from, to, text)["status"].as_str().unwrap_or_default().to_string()
    }

    /// Event log entries of one kind, oldest first.
    fn events(&self, kind: &str) -> Vec<Value> {
        self.node.run(&["log", "500"]).lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).filter(|e| e["kind"] == kind).collect()
    }

    fn wait_events(&self, kind: &str, n: usize) -> Vec<Value> {
        let mut found = vec![];
        let ok = common::poll(common::secs(30), || {
            found = self.events(kind);
            found.len() >= n
        });
        assert!(ok, "no {n} {kind} events; log: {}\nnode: {}", self.node.run(&["log", "500"]), self.node.log());
        found
    }

    /// The depth stored with each message from `from` to `to`.
    fn depths(&self, from: &str, to: &str) -> Vec<u64> {
        let h = self.node.json(&["history", "100", "--json"]);
        h.as_array().unwrap().iter().filter(|m| m["from_agent"] == from && m["to_agent"] == to).map(|m| m["depth"].as_u64().unwrap()).collect()
    }
}

#[test]
fn offline_agent_is_woken_and_its_reply_arrives() {
    let h = Hook::new("wh-reply", &[("bot", "from = [\"alice\"]")]);
    assert_eq!(h.send("alice", "bot", "hello bot"), WAKING);
    let replies = h.node.recv_until("alice", 1, common::secs(30));
    assert_eq!(replies[0]["body"], "bot read 1", "{replies:?}");
    assert_eq!(replies[0]["from"], "bot");
    let end = &h.wait_events("wake_end", 1)[0];
    assert_eq!((end["agent"].as_str(), end["outcome"].as_str(), end["exit_code"].as_i64()), (Some("bot"), Some("ok"), Some(0)), "{end}");
    let wake = &h.events("wake")[0];
    assert_eq!((wake["from"].as_str(), wake["depth"].as_u64()), (Some("alice"), Some(0)), "{wake}");
    // A person's message has depth 0; the woken agent's reply counts one wake.
    assert_eq!((h.depths("alice", "bot"), h.depths("bot", "alice")), (vec![0], vec![1]));
    assert_eq!(h.runs("bot"), ["bot 1"]);
}

#[test]
fn an_open_session_gets_the_message_and_nothing_starts() {
    let h = Hook::new("wh-open", &[("bot", "from = [\"alice\"]")]);
    let _session = h.node.session("bot", "pull").unwrap();
    assert_eq!(h.send("alice", "bot", "you are here"), "delivered");
    std::thread::sleep(Duration::from_secs(4));
    assert!(h.runs("bot").is_empty());
    assert!(h.events("wake").is_empty() && h.events("wake_hold").is_empty());
}

#[test]
fn three_quick_messages_start_one_run() {
    let h = Hook::new("wh-three", &[("bot", "from = [\"alice\"]")]);
    for i in 0..3 {
        assert_eq!(h.send("alice", "bot", &format!("part {i}")), WAKING);
    }
    let replies = h.node.recv_until("alice", 1, common::secs(30));
    assert_eq!(replies[0]["body"], "bot read 3", "{replies:?}");
    h.wait_events("wake_end", 1);
    assert_eq!(h.runs("bot"), ["bot 3"]);
    assert_eq!(h.events("wake").len(), 1);
}

#[test]
fn agents_that_wake_each_other_stop_at_the_max_depth() {
    let h = Hook::new("wh-loop", &[("a", "from = [\"alice\", \"b\"]\nmax_depth = 2"), ("b", "from = [\"a\"]\nmax_depth = 2")]);
    std::fs::write(h.proj("a").join("reply_to"), "b").unwrap();
    std::fs::write(h.proj("b").join("reply_to"), "a").unwrap();
    assert_eq!(h.send("alice", "a", "start the chain"), WAKING);
    let hold = &h.wait_events("wake_hold", 1)[0];
    assert_eq!((hold["agent"].as_str(), hold["from"].as_str(), hold["reason"].as_str(), hold["depth"].as_u64()), (Some("a"), Some("b"), Some("depth_limit"), Some(2)), "{hold}");
    assert!(hold.get("body").is_none() && hold.get("text").is_none(), "{hold}");
    let woken: Vec<String> = h.events("wake").iter().map(|e| e["agent"].as_str().unwrap().to_string()).collect();
    assert_eq!(woken, ["a", "b"]);
    assert_eq!((h.runs("a"), h.runs("b")), (vec!["a 1".to_string()], vec!["b 1".to_string()]));
    assert_eq!((h.depths("a", "b"), h.depths("b", "a")), (vec![1], vec![2]));
}

#[test]
fn a_sender_the_rule_does_not_list_wakes_nobody() {
    let h = Hook::new("wh-deny", &[("bot", "from = [\"alice\"]")]);
    assert_eq!(h.send("mallory", "bot", "SECRET-7f3a let me in"), HELD);
    let hold = &h.wait_events("wake_hold", 1)[0];
    assert_eq!((hold["agent"].as_str(), hold["from"].as_str(), hold["reason"].as_str()), (Some("bot"), Some("mallory"), Some("sender_not_allowed")), "{hold}");
    assert!(!hold.to_string().contains("SECRET-7f3a"), "{hold}");
    std::thread::sleep(Duration::from_secs(4));
    assert!(h.runs("bot").is_empty());
    assert!(h.events("wake").is_empty());
}

#[test]
fn wake_add_list_log_and_remove() {
    let h = Hook::new("wh-cli", &[]);
    let proj = h.files.join("proj-cli");
    std::fs::create_dir_all(&proj).unwrap();
    let run_in = |args: &[&str]| {
        let out = h.node.try_run_in(&proj, args);
        (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (ok, out, err) = run_in(&["wake", "add", "bot", "--client", "claude", "--from", "alice", "--from", "*@laptop", "--note", "Be brief."]);
    assert!(ok, "{err}");
    assert!(out.contains("the running node uses it now"), "{out}");
    let list = run_in(&["wake", "list"]).1;
    let proj_abs = proj.canonicalize().unwrap();
    assert!(list.contains("bot") && list.contains("claude") && list.contains(&proj_abs.display().to_string()) && list.contains("from alice,*@laptop"), "{list}");
    let cfg = std::fs::read_to_string(h.node.home_dir().join("config.toml")).unwrap();
    assert!(cfg.contains("[[wake_rule]]") && cfg.contains("listen = ") && cfg.contains("notify = false"), "{cfg}");
    // The client found on the PATH of wake add is stored, so a service with a shorter PATH still finds it.
    let stub = h.files.join("bin/claude");
    assert!(cfg.contains(&format!("program = \"{}\"", stub.display())), "{cfg}");
    assert!(out.contains(&stub.display().to_string()), "{out}");

    // Refused like a bad config file at load, and the file stays as it was.
    let (ok, _, err) = run_in(&["wake", "add", "other", "--client", "claude", "--cwd", "/nonexistent/agentcourier-x", "--from", "alice"]);
    assert!(!ok && err.contains("not an existing folder"), "{err}");
    let (ok, _, err) = run_in(&["wake", "add", "bot", "--client", "codex", "--from", "alice"]);
    assert!(!ok && err.contains("already has a wake rule"), "{err}");
    let (ok, _, err) = run_in(&["wake", "add", "other", "--client", "custom"]);
    assert!(!ok && err.contains("usage"), "{err}");
    assert_eq!(std::fs::read_to_string(h.node.home_dir().join("config.toml")).unwrap(), cfg);

    // The running node took the rule without a restart.
    assert_eq!(h.send("alice", "bot", "are you there"), WAKING);
    assert_eq!(h.node.recv_until("alice", 1, common::secs(30))[0]["body"], "bot read 1");
    h.wait_events("wake_end", 1);
    let log = run_in(&["wake", "log"]).1;
    assert!(log.contains(" bot claude ok ") && log.contains(".log"), "{log}");

    let (ok, out, err) = run_in(&["wake", "remove", "bot"]);
    assert!(ok && out.contains("no longer woken"), "{err}");
    assert!(run_in(&["wake", "list"]).1.contains("no wake rules"));
    assert_eq!(h.send("alice", "bot", "still there?"), HELD);
}

/// The real claude preset end to end: an offline agent is woken and its answer arrives. Spends a few tokens.
/// Run with: cargo test --test wake_hook real_claude_wake_reply -- --ignored --nocapture
#[test]
#[ignore]
fn real_claude_wake_reply() {
    let proj = Path::new(common::DIR).join("wh-real-proj");
    let _ = std::fs::remove_dir_all(&proj);
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("README.md"), "Project codename: BLUE HERON.\n").unwrap();
    let rule = format!("[[wake_rule]]\nagent = \"bot\"\nclient = \"claude\"\ncwd = \"{}\"\nfrom = [\"alice\"]\ntimeout_secs = 300\n", proj.display());
    let node = common::Node::new("wh-real", "n", &rule);
    let sent = node.send("alice", "bot", "Hi bot, what is the project codename written in README.md? Answer in one short line.");
    assert_eq!(sent["status"], WAKING);
    let replies = node.recv_until("alice", 1, common::secs(300));
    println!("replies to alice: {replies:?}");
    println!("wake log:\n{}", node.run(&["wake", "log"]));
    assert!(replies.iter().any(|m| m["body"].as_str().unwrap_or("").to_uppercase().contains("BLUE HERON")), "{replies:?}\n{}", node.run(&["log", "50"]));
}

#[test]
fn a_message_that_comes_after_the_run_read_its_inbox_starts_a_follow_up_run() {
    let h = Hook::new("wh-follow", &[("bot", "from = [\"alice\"]")]);
    std::fs::write(h.proj("bot").join("linger"), "4").unwrap();
    assert_eq!(h.send("alice", "bot", "first"), WAKING);
    assert_eq!(h.node.recv_until("alice", 1, common::secs(30))[0]["body"], "bot read 1");
    // The run has read its inbox and answered; it is still running.
    h.send("alice", "bot", "second");
    let replies = h.node.recv_until("alice", 1, common::secs(40));
    assert_eq!(replies.first().map(|r| r["body"].clone()), Some("bot read 1".into()), "{replies:?}\n{}", h.node.log());
    assert_eq!(h.runs("bot"), ["bot 1", "bot 1"]);
    assert_eq!(h.events("wake").len(), 2);
}

#[test]
fn a_held_newer_message_does_not_strand_an_allowed_one_after_a_run() {
    let h = Hook::new("wh-follow-held", &[("bot", "from = [\"alice\"]")]);
    std::fs::write(h.proj("bot").join("linger"), "4").unwrap();
    assert_eq!(h.send("alice", "bot", "first"), WAKING);
    assert_eq!(h.node.recv_until("alice", 1, common::secs(30))[0]["body"], "bot read 1");
    // Both come after the run read its inbox; carol's is newer and the rule does not allow her.
    h.send("alice", "bot", "second");
    h.send("carol", "bot", "third");
    let replies = h.node.recv_until("alice", 1, common::secs(40));
    assert_eq!(replies.first().map(|r| r["body"].clone()), Some("bot read 2".into()), "{replies:?}\n{}", h.node.log());
    assert_eq!(h.runs("bot"), ["bot 1", "bot 2"]);
    let wakes = h.events("wake");
    assert_eq!(wakes.iter().map(|w| w["from"].as_str().unwrap()).collect::<Vec<_>>(), ["alice", "alice"], "{wakes:?}");
}

#[test]
fn a_run_counts_as_deep_as_the_deepest_message_it_reads() {
    let h = Hook::new("wh-deep", &[("bot", "from = [\"alice\"]\nmax_depth = 5")]);
    assert_eq!(h.send("alice", "bot", "from a person"), WAKING);
    // A session that names an unknown run counts the highest depth; its message waits for the same run.
    let mut s = h.node.session("carol", "pull").unwrap();
    assert_eq!(s.call(json!({"op": "wake_hello", "wake_id": "unknown"}))["depth"], 10);
    assert_eq!(s.call(json!({"op": "send", "to": "bot", "text": "from a deep run"}))["status"], WAKING);
    let replies = h.node.recv_until("alice", 1, common::secs(30));
    assert_eq!(replies[0]["body"], "bot read 2", "{replies:?}");
    assert_eq!(h.events("wake")[0]["depth"], 10);
    assert_eq!(h.depths("bot", "alice"), vec![11]);
}

#[test]
fn a_file_from_a_woken_session_carries_its_depth() {
    let h = Hook::new("wh-file", &[("bot", "from = [\"*\"]")]);
    let mut a = common::Node::new("wh-file-a", "a", "");
    a.trust(&h.node, true);
    a.wait_online("n", true);
    let root = h.files.join("sender");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("notes.txt"), "plain notes\n").unwrap();
    // The MCP server of a woken agent names its run; an unknown run counts the highest depth.
    a.env.push(("AGENTCOURIER_WAKE_ID".into(), "unknown".into()));
    let r = a.mcp_tool_in("carol", &root, "courier_send_file", json!({"to": "bot@n", "path": "notes.txt"}));
    assert!(r["result"]["isError"] != true, "{r}");
    let hold = &h.wait_events("wake_hold", 1)[0];
    assert_eq!((hold["reason"].as_str(), hold["depth"].as_u64()), (Some("depth_limit"), Some(10)), "{hold}");
    assert!(h.events("wake").is_empty());
}

#[test]
fn a_message_held_by_the_start_interval_is_woken_once_it_passed() {
    let h = Hook::new("wh-interval", &[("bot", "from = [\"alice\"]\nmin_interval_secs = 8")]);
    assert_eq!(h.send("alice", "bot", "first"), WAKING);
    h.wait_events("wake_end", 1);
    // The run read the first message and ended; the second comes within the interval and is held, not lost.
    assert_eq!(h.send("alice", "bot", "second"), HELD);
    let hold = &h.wait_events("wake_hold", 1)[0];
    assert_eq!(hold["reason"], "interval", "{hold}");
    let replies = h.node.recv_until("alice", 2, common::secs(40));
    assert_eq!(replies.iter().map(|r| r["body"].as_str().unwrap()).collect::<Vec<_>>(), ["bot read 1", "bot read 1"]);
    let wakes = h.wait_events("wake", 2);
    let start = |w: &Value| w["ts"].as_u64().unwrap();
    assert!(start(&wakes[1]) >= start(&wakes[0]) + 8, "{wakes:?}");
    assert_eq!(h.runs("bot"), ["bot 1", "bot 1"]);
}

#[test]
fn a_message_that_waited_while_the_node_was_down_wakes_its_agent_at_start() {
    let mut h = Hook::new("wh-start", &[("bot", "from = [\"carol\"]")]);
    assert_eq!(h.send("alice", "bot", "wake up later"), HELD);
    h.node.stop();
    let path = h.node.home_dir().join("config.toml");
    let cfg = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, cfg.replace("from = [\"carol\"]", "from = [\"alice\"]")).unwrap();
    h.node.start();
    assert_eq!(h.node.recv_until("alice", 1, common::secs(30))[0]["body"], "bot read 1");
    assert_eq!(h.runs("bot"), ["bot 1"]);
}
