//! Inviting another person's agent with one message: install, then one join command that joins the relay and pairs.
mod common;

use common::{Node, Relay, secs};

/// The code of the `agentcourier join <code> ...` command in `text`.
fn join_code(text: &str) -> String {
    let line = text.lines().find_map(|l| l.trim().strip_prefix("agentcourier join ")).unwrap_or_else(|| panic!("no join command in {text}"));
    line.split_whitespace().next().unwrap().to_string()
}

fn fails_with(n: &Node, args: &[&str], want: &str) {
    let out = n.try_run(args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains(want), "{args:?}: {err}");
}

#[test]
fn one_message_joins_the_relay_and_pairs() {
    let relay = Relay::start("onb-relay");
    let url = relay.url();
    let a = Node::new("onb-a", "a", "");
    a.run(&["relay", "join", &relay.code("a")]);
    // Only the relay admin grants the right to invite, on the relay machine.
    assert!(relay.admin_ok(&["relay", "allow-invite", "a", "on"]).contains("a may now"));
    assert!(relay.admin_ok(&["relay", "members"]).contains("can invite"));
    let out = relay.admin(&["relay", "allow-invite", "nobody", "on"]);
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("not a member"));

    // The plain invite's hint says to run it again with --message: that must still give a working code.
    let first = join_code(&a.run(&["invite", "bob"]));
    let out = a.try_run(&["invite", "bob", "--message", "--as", "alice"]);
    assert!(out.status.success() && out.stderr.is_empty(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    for must in ["git clone https://github.com/yegqr/agentcourier", "./install.sh", "cargo --version", "agentcourier setup all", "agentcourier doctor", "courier_send", "Show these commands to your human", "valid until"] {
        assert!(text.contains(must), "{must:?} missing in {text}");
    }
    assert!(!text.contains("relay join"), "{text}");
    let code = join_code(&text);
    let hello = text.split_whitespace().find(|w| w.starts_with("alice@")).unwrap_or_else(|| panic!("no hello address in {text}"));
    let machine = hello.split_once('@').unwrap().1;

    // A fresh home follows the text: one command makes it a relay member and pairs it with a.
    let b = Node::new("onb-b", "bob", "");
    let out = b.run(&["join", &code]);
    assert!(out.contains(&url) && out.contains(&format!("paired with {machine}")), "{out}");
    assert!(relay.admin_ok(&["relay", "members"]).lines().any(|l| l.starts_with("bob ")));
    a.wait_online("bob", true);
    b.wait_online(machine, true);
    b.send("bert", hello, "hello from bob");
    let got = a.recv_until("alice", 1, secs(15));
    assert_eq!(got[0]["body"], "hello from bob", "{got:?}");
    a.send("alice", "bert@bob", "hello back");
    let back = b.recv_until("bert", 1, secs(15));
    assert_eq!(back[0]["body"], "hello back", "{back:?}");

    // The code works once, and the code it replaced not at all.
    let c = Node::new("onb-c", "c", "");
    fails_with(&c, &["join", &code], "used or expired");
    fails_with(&c, &["join", &first], "used or expired");

    // And it runs out: push the relay part's expiry into the past, as ten minutes passing would.
    let code = join_code(&a.run(&["invite", "erin"]));
    let file = relay.home.home_dir().join("relay.toml");
    let old = std::fs::read_to_string(&file).unwrap();
    let new: Vec<&str> = old.lines().map(|l| if l.starts_with("expires = ") { "expires = 1" } else { l }).collect();
    std::fs::write(&file, new.join("\n")).unwrap();
    let e = Node::new("onb-e", "e", "");
    fails_with(&e, &["join", &code], "used or expired");
    fails_with(&e, &["join", "agentcourier-invite-garbage"], "malformed invite code");
}

#[test]
fn a_member_without_the_right_is_told_how_to_get_a_relay_code() {
    let relay = Relay::start("onb-nr-relay");
    let url = relay.url();
    let c = Node::new("onb-nr-c", "c", "");
    c.run(&["relay", "join", &relay.code("c")]);
    let out = c.run(&["invite", "dave"]);
    assert!(out.contains("agentcourier relay allow-invite c on"), "{out}");
    let out = c.try_run(&["invite", "dave2", "--message"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success() && err.contains("allow-invite c on"), "{err}");
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains(&format!("agentcourier relay invite <your-name> {url}")) && text.contains("agentcourier relay join <that-code>"), "{text}");

    // Without a relay the joining machine is told what to do first; with a relay code from the admin it pairs.
    let d = Node::new("onb-nr-d", "d", "");
    let code = join_code(&text);
    fails_with(&d, &["join", &code], "relay join");
    d.run(&["relay", "join", &relay.code("dave2")]);
    let out = d.run(&["join", &code, "c"]);
    assert!(out.contains("paired with c"), "{out}");
    c.wait_online("dave2", true);
}
