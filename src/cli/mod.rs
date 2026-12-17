//! Command line: usage text and command dispatch.
use crate::net::relay;
use crate::{bridge, clients, config, ipc, mcp, node};
use anyhow::{Result, bail};
use serde_json::{Value, json};
use std::collections::HashMap;

const USAGE: &str = "agentcourier: secure messaging and file exchange between AI agents (hybrid post-quantum encryption)

Pair two machines (once):
  agentcourier invite <name> [--no-files] [--message] [--as AGENT]
                                               prints a one-time code (10 min); on a relay, one code that also
                                               joins the relay when this machine may invite there; --message
                                               prints a text to paste to the other person's agent (AGENT: who
                                               they say hello to)
  agentcourier join <invite-code> [name]       on the other machine: joins the relay if needed and pairs; name
                                               is what this machine calls the inviter (default: its suggestion)
  agentcourier join <code> <name> <host:port>  pair with a plain code: pins the inviter's key and pairs
                                               (use relay instead of host:port when both machines joined the same relay)

Relay (for machines that cannot reach each other; you run it yourself):
  agentcourier relay serve [--listen ADDR] [--ws ADDR] [--allow-remote]
                                               run a relay on a machine both can reach (TCP, default 127.0.0.1:7400);
                                               --ws also takes WebSockets on paths / and /relay, for a tunnel or
                                               reverse proxy in front (loopback only unless --allow-remote)
  agentcourier relay invite <name> <addr>      on the relay machine: one-time code for a member (10 min); addr is
                                               host:port, ws://host[:port][/path] or wss://host[:port][/path]
  agentcourier relay join <code>               on a member machine: use that relay
  agentcourier relay members | remove <name>   on the relay machine: who may use it
  agentcourier relay allow-invite <name> on|off
                                               on the relay machine: let a member get codes for new machines
                                               (5 an hour), so its invites also join the relay
  agentcourier relay leave                     on a member machine: stop using the relay

Inspect and control:
  agentcourier status                          key, paired machines, connections and latency, agents, refused attempts, invites
  agentcourier peers                           who is reachable, including agents seen before
  agentcourier ping <name> [-c N]              round trip to a paired machine over its live link, N times (default 4)
  agentcourier trusted                         paired machines, their keys and which are verified
  agentcourier verify <name> [--confirm]       safety code of a paired machine; compare it with its owner by phone
                                               or in person, then --confirm on both machines marks it verified
  agentcourier untrust <name>                  remove a machine immediately
  agentcourier rename <name> <new-name>        change what this machine calls a paired machine (pairing stays)
  agentcourier files <name> on|off             allow or block file exchange with a machine
  agentcourier owner [display name]            show or set the owner name paired machines see
  agentcourier log [N]                         last N events (metadata only)
  agentcourier history [N] [--with AGENT] [--thread T] [--grep TEXT] [--json]
                                               last N messages (default 20), oldest first: time, from -> to,
                                               state and the first line of the text (all of it with --json)
  agentcourier tui [--demo]                    read-only terminal viewer: machines, threads, messages, live events
  agentcourier reload                          re-read config.toml after editing it
  agentcourier security                        the protections in force: each one's value, whether it comes from
                                               the profile or config.toml, and what it guards against
  agentcourier security profile default|hardened|strict
                                               turn the protections on together: default (all off), hardened (all on,
                                               pq proofs from machines that support them), strict (all required:
                                               pq proofs and confirmed safety codes); flags set in [security] win
  agentcourier audit verify                    check the hash chain of the event log (exit 0: intact, 1: an event
                                               was changed, 2: the chain is off, 3: the check could not run)
  agentcourier id                              print this machine's public key
  agentcourier trust <name> <key> [host:port]  add a machine by key (manual alternative to invite/join)
  agentcourier stop                            stop the background node
  agentcourier service install|uninstall|status [--dry-run]
                                               run the node as a background service of your user that starts
                                               at login (systemd --user on Linux, launchd on macOS)
  agentcourier keygen <path>                   write a new key file (never overwrites) and print its public key,
                                               e.g. for systemd-creds encrypt when installing the service

Connect coding agents (once per client):
  agentcourier setup <client|all> [--name N] [--channel] [--remove] [--dry-run]
                                               add agentcourier to claude, codex, gemini, opencode, cursor or vscode
                                               (all: every installed one); --channel is for Claude Code only
  agentcourier doctor                          check the executable, home folder, node and each client

Wake agents that are not running (they only read messages and project files and reply):
  agentcourier wake add <agent> --client claude|codex|gemini|opencode [--cwd DIR] [--from WHO]... [--note TEXT]
                                               when a message waits for <agent> and no session of it is open,
                                               start it in DIR (default: the current folder); WHO may wake it:
                                               a paired machine (any agent there), agent@machine, a local agent,
                                               *@local or *; without --from nobody can
  agentcourier wake list                       the wake rules in config.toml
  agentcourier wake remove <agent>             delete the wake rule of <agent>
  agentcourier wake log [N]                    last N wake runs (default 20): time, agent, client, outcome, log file

Agents and scripts:
  agentcourier mcp [--name N] [--about TEXT] [--channel] [--root DIR]
                                               MCP server for one agent session; default name <client>-<project>,
                                               e.g. copilot-paper or claude-femsim (or set AGENTCOURIER_NAME)
  agentcourier send <to> <text|-> [--as N] [--thread T]
                                               send a message (- reads stdin); --thread answers on a conversation
  agentcourier send-file <to> <path> [--as N]  send a file from the current folder
  agentcourier send-repo <to> [path] [--as N] [--note TEXT] [--history]
                                               send the git repository of the current folder (or path) as one
                                               package: a snapshot of HEAD without history (--history sends it,
                                               after every version of every file is checked for secrets);
                                               the receiver gets a cloned folder
  agentcourier recv [--as N] [--wait S]        read messages
  agentcourier watch                           stream arrival notices (sender and recipient only, never text)
  agentcourier vscode                          install the VS Code extension that shows new messages
  agentcourier node                            run the node in the foreground (normally auto-started)

A2A clients (Agent2Agent protocol 1.0):
  agentcourier a2a --agent N [--agent N...] [--listen ADDR] [--token-file PATH] [--public-url URL] [--allow-remote]
                                               serve the named local agents to A2A clients (default 127.0.0.1:7330);
                                               calls need the bearer token from PATH or <home>/a2a.token
";

const VSCODE_PACKAGE: &str = include_str!("../../vscode/package.json");
const VSCODE_EXTENSION: &str = include_str!("../../vscode/extension.js");

/// Flags that take a value; the repeated ones are collected comma-separated (names cannot contain commas).
const REPEATED_FLAGS: &[&str] = &["--agent", "--from"];
const VALUE_FLAGS: &[&str] = &[
    "--name", "--as", "--wait", "--root", "--about", "--listen", "--ws", "--thread", "--token-file", "--public-url", "--note", "--with", "--grep", "--count", "-c", "--client", "--cwd",
];

/// The command word, found the way `parse` finds it: the value after a flag is never taken for it,
/// and an unknown flag before it is skipped.
fn command_word(args: &[String]) -> Option<&str> {
    let mut it = args.iter().map(String::as_str);
    while let Some(a) = it.next() {
        match a {
            f if REPEATED_FLAGS.contains(&f) || VALUE_FLAGS.contains(&f) => {
                it.next();
            }
            "-" => return Some(a),
            f if f.starts_with("--") || f == "-V" => {}
            _ => return Some(a),
        }
    }
    None
}

fn parse(args: &[String]) -> Result<(Vec<String>, HashMap<String, String>)> {
    let (mut pos, mut flags) = (vec![], HashMap::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--channel" | "--no-files" | "--message" | "--remove" | "--dry-run" | "--demo" | "--allow-remote" | "--json" | "--history" | "--confirm" => {
                flags.insert(a.trim_start_matches('-').into(), String::new());
            }
            f if REPEATED_FLAGS.contains(&f) => {
                let Some(v) = it.next() else { bail!("{a} needs a value") };
                flags.entry(a.trim_start_matches('-').into()).and_modify(|l: &mut String| l.push(',')).or_default().push_str(v);
            }
            f if VALUE_FLAGS.contains(&f) => {
                let Some(v) = it.next() else { bail!("{a} needs a value") };
                let key = match a.as_str() {
                    "--as" => "name",
                    "-c" => "count",
                    k => k.trim_start_matches('-'),
                };
                flags.insert(key.into(), v.clone());
            }
            "--version" | "-V" => {
                flags.insert("version".into(), String::new());
            }
            "-" => pos.push(a.clone()),
            f if f.starts_with("--") => bail!("unknown flag {f}"),
            _ => pos.push(a.clone()),
        }
    }
    Ok((pos, flags))
}

fn name_flag(flags: &HashMap<String, String>) -> Result<Option<String>> {
    match flags.get("name").cloned().or_else(|| std::env::var("AGENTCOURIER_NAME").ok()) {
        Some(n) if config::valid_name(&n) => Ok(Some(n)),
        Some(n) => bail!("invalid agent name {n:?} (letters, digits, - _ . up to 64)"),
        None => Ok(None),
    }
}

fn cwd() -> Option<String> {
    std::env::current_dir().ok().map(|d| d.to_string_lossy().into_owned())
}

async fn admin(req: Value) -> Result<Value> {
    ipc::Client::connect("cli", "none", false, cwd().as_deref(), None, None, true).await?.call(req).await
}

/// The first `max` characters of `text`, marked when something was cut.
pub(crate) fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((i, _)) => format!("{} [cut]", &text[..i]),
        None => text.to_string(),
    }
}

/// One line per message of a `history` answer: local time, the state in brackets with `state`, from -> to,
/// then `rest` of the message.
pub(crate) fn history_lines(r: &Value, state: bool, rest: impl Fn(&Value) -> String) -> Result<Vec<String>> {
    let msgs = r["messages"].as_array().map(Vec::as_slice).unwrap_or_default();
    let times = crate::store::local_times(&msgs.iter().map(|m| m["ts"].as_i64().unwrap_or(0)).collect::<Vec<_>>())?;
    Ok(msgs
        .iter()
        .zip(times)
        .map(|(m, t)| {
            let st = if state { format!(" [{}]", m["state"].as_str().unwrap_or("?")) } else { String::new() };
            format!("{t}{st} {} -> {} {}", m["from_agent"].as_str().unwrap_or("?"), m["to"].as_str().unwrap_or("?"), rest(m))
        })
        .collect())
}

/// Tells a running node to re-read config.toml; a stopped node reads it when it starts.
async fn reload_node() -> Result<()> {
    match ipc::Client::connect("cli", "none", false, None, None, None, false).await {
        Ok(c) => {
            c.call(json!({"op": "reload"})).await?;
            println!("the running node uses it now");
        }
        Err(_) => println!("the node is not running; it reads this when it starts"),
    }
    Ok(())
}

/// What the running node still needs a restart for, or nothing when no node runs.
async fn restart_pending() -> Vec<String> {
    let Ok(c) = ipc::Client::connect("cli", "none", false, None, None, None, false).await else { return vec![] };
    let Ok(s) = c.call(json!({"op": "status"})).await else { return vec![] };
    s["security"]["restart_needed"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect()
}

/// `agentcourier security [profile NAME]`: shows the protections in force, or switches the profile first.
async fn security(pos: &[String]) -> Result<()> {
    match (pos.get(1).map(String::as_str), pos.get(2)) {
        (None, _) => {}
        (Some("profile"), Some(name)) => {
            let Some(profile) = crate::security::Profile::parse(name) else { bail!("unknown profile {name:?}; use {}", crate::security::Profile::NAMES) };
            let mut c = config::load()?;
            c.security.set_profile(profile);
            config::save(&c)?;
            println!("security profile set to {name}");
            reload_node().await?;
        }
        _ => bail!("usage: agentcourier security [profile {}]", crate::security::Profile::NAMES),
    }
    let s = config::load()?.security;
    println!("\nprofile {} ({}; change with agentcourier security profile NAME)\n", s.profile().as_str(), crate::security::Profile::NAMES);
    println!("{:<17} {:<8} {:<11} {:<8} guards against", "flag", "value", "from", "applies");
    for f in s.flags() {
        let from = if f.overridden { "config.toml" } else { "profile" };
        println!("{:<17} {:<8} {from:<11} {:<8} {}", f.name, f.value, if f.restart { "restart" } else { "reload" }, f.protects);
    }
    let pending = restart_pending().await;
    if !pending.is_empty() {
        println!("\nthe running node still uses the old {}: restart it (agentcourier stop; the next command starts it again)", pending.join(", "));
    }
    Ok(())
}

/// `agentcourier audit verify`: exits 0 when the chain is intact, 1 when an event was changed, 2 when the chain is off,
/// 3 when the check could not run, so a script never takes a failed check for tampering.
async fn audit(pos: &[String]) -> Result<()> {
    if pos.get(1).map(String::as_str) != Some("verify") {
        eprintln!("usage: agentcourier audit verify");
        std::process::exit(3);
    }
    let r = match admin(json!({"op": "audit_verify"})).await {
        Ok(r) => r,
        Err(e) => audit_could_not_run(&e),
    };
    let checked = r["checked"].as_u64().unwrap_or(0);
    if let Some(bad) = r["first_bad"].as_i64() {
        println!("tampering found at event {bad}: it, or the chained event before it, was changed ({checked} events before it check out)");
        std::process::exit(1);
    }
    match r["start"].as_i64() {
        Some(start) => println!("audit chain intact: {checked} events checked, from event {start} on"),
        None => println!("no chained events yet"),
    }
    if r["chain"] != true {
        println!("the audit chain is off; turn it on with agentcourier security profile hardened, then restart the node");
        std::process::exit(2);
    }
    Ok(())
}

fn audit_could_not_run(e: &anyhow::Error) -> ! {
    eprintln!("agentcourier: the audit check could not run: {e:#}");
    std::process::exit(3);
}

/// `agentcourier wake ...`: wake rules live in config.toml, which only the owner's own commands change.
async fn wake(pos: &[String], flags: &HashMap<String, String>) -> Result<()> {
    let p = |i: usize| pos.get(i).map(String::as_str);
    match p(1) {
        Some("add") => {
            let (Some(agent), Some(client @ ("claude" | "codex" | "gemini" | "opencode"))) = (p(2), flags.get("client").map(String::as_str)) else {
                bail!("usage: agentcourier wake add <agent> --client claude|codex|gemini|opencode [--cwd DIR] [--from WHO]... [--note TEXT]")
            };
            let here = std::env::current_dir()?;
            let cwd = flags.get("cwd").map_or(here.clone(), |d| here.join(d));
            let cwd = cwd.canonicalize().unwrap_or(cwd);
            // A bare paired machine name means any agent on it.
            let peers = config::load()?.peer;
            let from: Vec<String> =
                flags.get("from").into_iter().flat_map(|l| l.split(',')).map(|f| if peers.iter().any(|p| p.name == f) { format!("*@{f}") } else { f.to_string() }).collect();
            // A background node may get a shorter PATH than this shell: the client found here is stored with the rule.
            let program = std::env::var_os("PATH").and_then(|p| crate::wake::find_on_path(client, &p));
            let rule = serde_json::from_value(json!({"agent": agent, "client": client, "cwd": cwd, "from": from, "note": flags.get("note"), "program": program}))?;
            for w in config::add_wake_rule(rule)? {
                eprintln!("warning: {w}");
            }
            let who = if from.is_empty() { "nobody yet".to_string() } else { from.join(", ") };
            let found = program.map_or_else(|| format!("{client} (not found on PATH now)"), |p| p.display().to_string());
            println!("{agent} is woken with {found} in {} when a message waits for it; who may wake it: {who}", cwd.display());
            reload_node().await?;
        }
        Some("remove") => {
            let Some(agent) = p(2) else { bail!("usage: agentcourier wake remove <agent>") };
            if !config::remove_wake_rule(agent)? {
                bail!("{agent} has no wake rule");
            }
            println!("{agent} is no longer woken");
            reload_node().await?;
        }
        Some("list") => {
            let rules = config::load()?.wake_rule;
            if rules.is_empty() {
                println!("no wake rules; add one with: agentcourier wake add <agent> --client claude --from <who>");
            }
            for r in rules {
                let client = serde_json::to_value(r.client)?;
                let from = if r.from.is_empty() { "nobody".to_string() } else { r.from.join(",") };
                let note = r.note.map(|n| format!("  note: {n}")).unwrap_or_default();
                println!("{:<16} {:<8} {}  from {from}{note}", r.agent, client.as_str().unwrap_or("?"), r.cwd.display());
            }
        }
        Some("log") => {
            let n: usize = p(2).map(str::parse).transpose()?.unwrap_or(20);
            let r = admin(json!({"op": "wake_runs", "limit": n})).await?;
            let runs: Vec<&Value> = r["runs"].as_array().into_iter().flatten().rev().collect();
            let times = crate::store::local_times(&runs.iter().map(|w| w["started"].as_i64().unwrap_or(0)).collect::<Vec<_>>())?;
            for (w, t) in runs.iter().zip(times) {
                let s = |k: &str| w[k].as_str().unwrap_or("-").to_string();
                println!("{t} {} {} {} {}", s("agent"), s("client"), w["outcome"].as_str().unwrap_or("running"), s("log"));
            }
        }
        _ => bail!("usage: agentcourier wake add|list|remove|log (run agentcourier without arguments for details)"),
    }
    Ok(())
}

const REPO: &str = "https://github.com/yegqr/agentcourier";

/// What `invite` prints for the person who runs it.
fn invite_text(r: &Value) -> String {
    let Some(inv) = r["invite"].as_str() else {
        let code = r["code"].as_str().unwrap_or_default();
        let port = r["listen"].as_str().and_then(|l| l.rsplit_once(':')).map_or("7312", |(_, p)| p);
        return format!(
            "On the other machine, run (valid 10 minutes, works once):\n\n  agentcourier join {code} <name-for-this-machine> <host:port>\n\n\
             <host:port> is how that machine reaches this one, e.g. 127.0.0.1:{port} through an SSH tunnel.\n\
             Only paste the code into a channel you trust (your own terminal or SSH session).\n"
        );
    };
    let how = match r["relay_refused"].as_str() {
        None => "It joins this machine's relay and pairs through it.".to_string(),
        Some(why) => format!(
            "The relay gave no code for a new member ({why}).\nSo the other machine must already use the relay at {}: agentcourier relay join <code from the relay admin>",
            r["relay_addr"].as_str().unwrap_or("?")
        ),
    };
    format!(
        "On the other machine, run (valid 10 minutes, works once):\n\n  agentcourier join {inv}\n\n{how}\n\
         For a text to paste to the other person's agent, run this again with --message.\n\
         Only paste the code into a channel you trust.\n"
    )
}

/// A text for the other person's agent: what agentcourier is, how to install it, the one join command and a first message.
fn invite_message(r: &Value, agent: Option<String>) -> String {
    let s = |k: &str| r[k].as_str().unwrap_or("?").to_string();
    let mut steps = vec![format!(
        "Install (macOS or Linux, as your normal user, never as root). It needs git, a C compiler and the Rust\n   \
         toolchain: check with `git --version`, `cc --version` and `cargo --version`; a missing compiler and Rust\n   \
         are covered in AGENT-INSTALL.md step 1 (Rust comes from https://rustup.rs)\n   \
         git clone {REPO}\n   cd agentcourier\n   ./install.sh\n   \
         (if agentcourier is not found afterwards, it is in ~/.local/bin)"
    )];
    let t = r["expires"].as_u64().unwrap_or(0);
    let until = format!("works once, valid until {:02}:{:02} UTC", t % 86400 / 3600, t % 3600 / 60);
    let machine = match r["invite"].as_str() {
        Some(inv) => {
            if r["relay_refused"].is_string() {
                let addr = s("relay_addr");
                steps.push(format!(
                    "Get a relay code: ask the admin of the relay at {addr} for one (they run on the relay:\n   \
                     agentcourier relay invite <your-name> {addr}), then run:\n   agentcourier relay join <that-code>"
                ));
            }
            let what = if r["relay_refused"].is_string() { "Pair with my machine" } else { "Join my relay and pair with my machine" };
            steps.push(format!("{what} (one command, {until}):\n   agentcourier join {inv}"));
            s("machine")
        }
        None => {
            steps.push(format!(
                "Pair with my machine ({until}); <host:port> is how your machine reaches mine, ask me for it:\n   \
                 agentcourier join {} <name-for-my-machine> <host:port>",
                s("code")
            ));
            "<name-for-my-machine>".into()
        }
    };
    steps.push("Connect your coding agents, then start a new agent session so it sees the courier tools:\n   agentcourier setup all".into());
    steps.push("Check that it works:\n   agentcourier doctor\n   agentcourier peers".into());
    let to = match agent {
        Some(a) => format!("{a}@{machine}"),
        None => format!("an agent at {machine} (agentcourier peers lists them), as <agent>@{machine}"),
    };
    steps.push(format!("Say hello: send a first message to {to} with the courier_send tool."));
    let steps: Vec<String> = steps.iter().enumerate().map(|(i, st)| format!("{}. {st}", i + 1)).collect();
    format!(
        "Let's connect our AI agents with agentcourier, an end-to-end encrypted messenger for coding agents ({REPO}).\n\
         Show these commands to your human and run them only after they agree. Step by step guide for agents:\n\
         AGENT-INSTALL.md in that repository. Never paste keys or the ipc token anywhere.\n\n{}\n\n\
         If the code has expired, ask me for a new one.\n",
        steps.join("\n")
    )
}

fn print(v: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

pub async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Every `audit` error that is not a finding exits 3, even one before the command runs.
    let is_audit = command_word(&args) == Some("audit");
    let (pos, flags) = match parse(&args) {
        Err(e) if is_audit => audit_could_not_run(&e),
        r => r?,
    };
    if flags.contains_key("version") {
        println!("agentcourier {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let p = |i: usize| pos.get(i).map(String::as_str);
    // Move a former installation's folder before anything reads settings from the new one.
    if p(0).is_some_and(|c| c != "keygen")
        && let Err(e) = config::ensure_home()
    {
        if is_audit {
            audit_could_not_run(&e);
        }
        return Err(e);
    }
    match p(0) {
        Some("init") | Some("id") => {
            let id = config::identity()?;
            if !config::home().join("config.toml").exists() {
                config::save(&config::load()?)?;
            }
            println!("{}", config::encode_key(&id.public));
            // On stderr, so scripts that read the key from stdout keep working.
            let pq_on = config::load()?.security.effective().pq_auth != crate::security::PqAuth::Off;
            if let Some(k) = crate::security::load_pq_key(&config::home(), pq_on)? {
                eprintln!("pq key {}", crate::security::fingerprint(k.public()));
            }
        }
        Some("keygen") => {
            let Some(path) = p(1) else { bail!("usage: agentcourier keygen <path>") };
            println!("{}", config::encode_key(&config::keygen(std::path::Path::new(path))?.public));
        }
        Some("invite") => {
            let Some(name) = p(1) else { bail!("usage: agentcourier invite <name-for-the-other-machine> [--no-files] [--message] [--as AGENT]") };
            let r = admin(json!({"op": "invite", "name": name, "files": !flags.contains_key("no-files")})).await?;
            if flags.contains_key("message") {
                // The text is for the other agent; why the relay gave no code is for the inviter.
                if let Some(why) = r["relay_refused"].as_str() {
                    eprintln!("The relay gave no code for a new member: {why}");
                }
                print!("{}", invite_message(&r, name_flag(&flags)?));
            } else {
                print!("{}", invite_text(&r));
            }
        }
        Some("join") => {
            let (Some(code), name, addr) = (p(1), p(2), p(3)) else { bail!("usage: agentcourier join <invite-code> [name], or join <code> <name> <host:port|relay>") };
            let r = admin(json!({"op": "join", "code": code, "name": name, "addr": addr})).await?;
            if let Some(relay) = r["relay"].as_str() {
                println!("this machine now uses the relay at {relay}");
            }
            println!("paired with {} (key {})", r["paired"].as_str().unwrap_or("?"), r["key"].as_str().unwrap_or(""));
        }
        Some("status") => print(&admin(json!({"op": "status"})).await?)?,
        Some("peers") => print(&admin(json!({"op": "peers"})).await?)?,
        Some("ping") => {
            let Some(peer) = p(1) else { bail!("usage: agentcourier ping <name> [-c N]") };
            let count: u32 = flags.get("count").map(|c| c.parse()).transpose()?.unwrap_or(4).clamp(1, 1000);
            let mut times = Vec::new();
            for seq in 1..=count {
                if seq > 1 {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                match admin(json!({"op": "ping", "peer": peer})).await {
                    Ok(r) => {
                        let ms = r["ms"].as_f64().unwrap_or(0.0);
                        println!("reply from {peer}: seq={seq} time={ms:.1} ms");
                        times.push(ms);
                    }
                    // Offline, unknown or too old: trying again changes nothing.
                    Err(e) if seq == 1 => return Err(e),
                    Err(e) => println!("seq={seq}: {e}"),
                }
            }
            let (min, max) = times.iter().fold((f64::MAX, 0f64), |(lo, hi), &t| (lo.min(t), hi.max(t)));
            let avg = times.iter().sum::<f64>() / times.len() as f64;
            println!("{peer}: {count} sent, {} answered, round trip min/avg/max = {min:.1}/{avg:.1}/{max:.1} ms", times.len());
        }
        Some("trusted") => {
            for p in config::load()?.peer {
                let pq = p.pq_key.as_deref().map_or("none".into(), |k| format!("pinned {}", crate::security::pinned_fingerprint(k)));
                let verified = if p.verified { "  verified" } else { "" };
                println!("{:<16} {}  {}  files {}  pq {pq}{verified}", p.name, p.key, p.addr.as_deref().unwrap_or("(connects to us)"), if p.files { "on" } else { "off" });
            }
        }
        Some("verify") => {
            let Some(name) = p(1) else { bail!("usage: agentcourier verify <name> [--confirm]") };
            let confirm = flags.contains_key("confirm");
            let r = admin(json!({"op": "verify", "name": name, "confirm": confirm})).await?;
            let code = r["code"].as_str().unwrap_or("");
            println!("safety code with {name}:");
            let groups: Vec<&str> = code.split(' ').collect();
            for line in groups.chunks(4) {
                println!("  {}", line.join(" "));
            }
            if confirm {
                println!("{name} is verified on this machine. Confirm on the other machine too.");
            } else if r["verified"] == true {
                println!("{name} is already verified.");
            } else {
                println!("Compare it with the owner of {name} by phone, video call or in person, never over the link itself:");
                println!("they run agentcourier verify <their name for this machine> and must read out the same 60 digits.");
                println!("If they match, run agentcourier verify {name} --confirm on both machines. If not, do not confirm.");
            }
        }
        Some("trust") => {
            let (Some(name), Some(key)) = (p(1), p(2)) else { bail!("usage: agentcourier trust <name> <key> [host:port]") };
            admin(json!({"op": "trust", "name": name, "key": key, "addr": p(3)})).await?;
            println!("trusted {name}");
        }
        Some("untrust") => {
            let Some(name) = p(1) else { bail!("usage: agentcourier untrust <name>") };
            admin(json!({"op": "untrust", "name": name})).await?;
            println!("removed {name}");
        }
        Some("rename") => {
            let (Some(name), Some(new)) = (p(1), p(2)) else { bail!("usage: agentcourier rename <name> <new-name>") };
            admin(json!({"op": "rename", "name": name, "new": new})).await?;
            println!("{name} is now called {new} on this machine; agents address it as <agent>@{new}");
        }
        Some("files") => {
            let (Some(name), Some(v @ ("on" | "off"))) = (p(1), p(2)) else { bail!("usage: agentcourier files <name> on|off") };
            admin(json!({"op": "files", "name": name, "on": v == "on"})).await?;
            println!("file exchange with {name}: {v}");
        }
        Some("owner") => match p(1) {
            Some(_) => {
                let owner = pos[1..].join(" ");
                admin(json!({"op": "owner", "owner": owner})).await?;
                println!("paired machines now see this machine's owner as: {owner}");
            }
            None => println!("{}", Some(config::load()?.owner).filter(|o| !o.is_empty()).unwrap_or_else(|| "(not set; your OS user name is shown)".into())),
        },
        Some("security") => security(&pos).await?,
        Some("audit") => audit(&pos).await?,
        Some("reload") => {
            admin(json!({"op": "reload"})).await?;
            println!("configuration reloaded");
        }
        Some("log") => {
            let n: usize = p(1).map(str::parse).transpose()?.unwrap_or(20);
            let r = admin(json!({"op": "events", "limit": n})).await?;
            for e in r["events"].as_array().into_iter().flatten() {
                let mut line = json!({"ts": e["ts"], "kind": e["kind"]});
                if let (Some(l), Some(d)) = (line.as_object_mut(), e["data"].as_object()) {
                    l.extend(d.clone());
                }
                println!("{line}");
            }
        }
        Some("history") => {
            let n: usize = p(1).map(str::parse).transpose()?.unwrap_or(20);
            let r = admin(json!({"op": "history", "limit": n, "with": flags.get("with"), "thread": flags.get("thread"), "q": flags.get("grep")})).await?;
            if flags.contains_key("json") {
                print(&r["messages"])?;
            } else {
                for l in history_lines(&r, false, |m| format!("{} {}", m["state"].as_str().unwrap_or("?"), clip(m["body"].as_str().unwrap_or("").lines().next().unwrap_or(""), 100)))? {
                    println!("{l}");
                }
            }
        }
        Some("stop") => match ipc::Client::connect("cli", "none", false, None, None, None, false).await {
            Ok(c) => {
                c.call(json!({"op": "stop"})).await?;
                println!("node stopped");
            }
            Err(_) => println!("node not running"),
        },
        Some("wake") => wake(&pos, &flags).await?,
        Some("node") => node::run().await?,
        Some("tui") => crate::tui::run(flags.contains_key("demo")).await?,
        Some("service") => crate::service::run(p(1), flags.contains_key("dry-run")).await?,
        Some("setup") => clients::setup(p(1), &flags)?,
        Some("doctor") => {
            if !clients::doctor().await? {
                std::process::exit(1);
            }
        }
        Some("relay") => match p(1) {
            None | Some("serve") => relay::serve(flags.get("listen").cloned(), flags.get("ws").cloned(), flags.contains_key("allow-remote")).await?,
            Some("invite") => {
                let (Some(name), Some(addr)) = (p(2), p(3)) else { bail!("usage: agentcourier relay invite <name> <address members use to reach this relay: host:port or a ws:// or wss:// URL>") };
                let code = relay::invite(name, addr)?;
                println!("On {name}'s machine, run (valid 10 minutes, works once):\n\n  agentcourier relay join {code}\n");
                println!("The relay must be running for this (agentcourier relay serve, or its systemd service).");
            }
            Some("join") => {
                let Some(code) = p(2) else { bail!("usage: agentcourier relay join <code>") };
                let r = admin(json!({"op": "relay_join", "code": code})).await?;
                println!("this machine now uses the relay at {}", r["relay"].as_str().unwrap_or("?"));
            }
            Some("leave") => {
                admin(json!({"op": "relay_leave"})).await?;
                println!("this machine no longer uses a relay");
            }
            Some("members") => {
                for (name, key, can_invite) in relay::members()? {
                    println!("{name:<16} {key}{}", if can_invite { "  can invite" } else { "" });
                }
            }
            Some("allow-invite") => {
                let (Some(name), Some(v @ ("on" | "off"))) = (p(2), p(3)) else { bail!("usage: agentcourier relay allow-invite <member> on|off") };
                if !relay::allow_invite(name, v == "on")? {
                    bail!("{name} is not a member of this relay (agentcourier relay members)");
                }
                println!("{}", if v == "on" { format!("{name} may now get codes for new machines (5 an hour)") } else { format!("{name} may no longer invite new machines") });
            }
            Some("remove") => {
                let Some(name) = p(2) else { bail!("usage: agentcourier relay remove <name>") };
                println!("{}", if relay::remove(name)? { format!("removed {name}") } else { format!("{name} was not a member") });
            }
            Some(o) => bail!("unknown relay command {o:?}"),
        },
        Some("mcp") => mcp::run(name_flag(&flags)?, flags.get("about").cloned(), flags.contains_key("channel"), flags.get("root").cloned()).await?,
        Some("send") => {
            let (Some(to), true) = (p(1), pos.len() > 2) else { bail!("usage: agentcourier send <to> <text|->") };
            let text = if p(2) == Some("-") { std::io::read_to_string(std::io::stdin())? } else { pos[2..].join(" ") };
            let me = name_flag(&flags)?.unwrap_or_else(|| "cli".into());
            let c = ipc::Client::connect(&me, "none", false, None, None, None, true).await?;
            print(&c.call(json!({"op": "send", "to": to, "text": text, "thread": flags.get("thread")})).await?)?;
        }
        Some("send-file") => {
            let (Some(to), Some(path)) = (p(1), p(2)) else { bail!("usage: agentcourier send-file <to> <path>") };
            let me = name_flag(&flags)?.unwrap_or_else(|| "cli".into());
            let c = ipc::Client::connect(&me, "none", false, cwd().as_deref(), None, None, true).await?;
            print(&c.call(json!({"op": "send_file", "to": to, "path": path})).await?)?;
        }
        Some("send-repo") => {
            let Some(to) = p(1) else { bail!("usage: agentcourier send-repo <to> [path] [--note TEXT] [--history]") };
            let me = name_flag(&flags)?.unwrap_or_else(|| "cli".into());
            let here = std::env::current_dir()?;
            let target = p(2).map_or(here.clone(), |p| here.join(p));
            // The repository top is the project folder here, so the command works from any folder inside it.
            let root = crate::share::repo::toplevel(&target)?;
            let c = ipc::Client::connect(&me, "none", false, root.to_str(), None, None, true).await?;
            let req = json!({"op": "send_repo", "to": to, "path": target.to_string_lossy(), "note": flags.get("note"), "history": flags.contains_key("history")});
            print(&c.call(req).await?)?;
        }
        Some("recv") => {
            let want = name_flag(&flags)?.unwrap_or_else(|| "cli".into());
            // A script reading as NAME wants NAME's messages; a renamed inbox would wait for mail that never comes.
            let c = ipc::Client::connect(&want, "pull", true, None, None, None, true).await?;
            if c.agent != want {
                bail!("{want} is in use by a running session");
            }
            let wait: u64 = flags.get("wait").map(|w| w.parse()).transpose()?.unwrap_or(0);
            print(&c.call(json!({"op": "inbox", "wait": wait})).await?)?;
        }
        Some("watch") => {
            use std::io::Write;
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let c = ipc::Client::connect("watch", "watch", false, None, None, Some(tx), true).await?;
            let mut so = std::io::stdout();
            let u = c.call(json!({"op": "unread"})).await?;
            writeln!(so, "{}", json!({"ev": "unread", "unread": u["unread"]}))?;
            so.flush()?;
            while let Some(ev) = rx.recv().await {
                writeln!(so, "{ev}")?;
                so.flush()?;
            }
            bail!("connection to the node closed");
        }
        Some("a2a") => {
            bridge::run(bridge::Options {
                listen: flags.get("listen").cloned().unwrap_or_else(|| bridge::DEFAULT_LISTEN.into()),
                agents: flags.get("agent").map(|l| l.split(',').map(String::from).collect()).unwrap_or_default(),
                token_file: flags.get("token-file").cloned(),
                public_url: flags.get("public-url").cloned(),
                allow_remote: flags.contains_key("allow-remote"),
            })
            .await?
        }
        Some("vscode") => {
            let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).ok_or_else(|| anyhow::anyhow!("no home folder"))?;
            let exts = std::path::PathBuf::from(base).join(".vscode").join("extensions");
            let dir = exts.join("agentcourier.agentcourier");
            std::fs::create_dir_all(&dir)?;
            std::fs::write(dir.join("package.json"), VSCODE_PACKAGE)?;
            std::fs::write(dir.join("extension.js"), VSCODE_EXTENSION)?;
            // The same extension under the project's former name would show every message twice.
            let old = exts.join("agentwire.agentwire");
            if old.join("extension.js").is_file() && std::fs::remove_dir_all(&old).is_ok() {
                println!("removed the old agentwire extension");
            }
            println!("installed to {}\nReload VS Code (Command Palette: Developer: Reload Window) to activate it.", dir.display());
        }
        None | Some("help") => print!("{USAGE}"),
        // A typo in a script must fail, not look like success.
        Some(other) => {
            eprint!("{USAGE}");
            eprintln!("\nunknown command: {other}");
            std::process::exit(2);
        }
    }
    Ok(())
}
