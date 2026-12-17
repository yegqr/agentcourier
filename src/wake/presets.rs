//! How each client is started for a woken agent: argv, extra env and generated config files.
//! Every preset is read and reply only by construction: the client gets no tool that edits files
//! or runs commands, no flag that skips permission checks, and one MCP server, agentcourier,
//! started as `<exe> mcp --name <agent> --root <cwd>` so the agent's identity is exact.
//! No preset loads settings, hooks or MCP servers from the project folder: only the files
//! generated here and the owner's user-level login.
//! Flags were checked against claude 2.1.259, codex-cli 0.178.0, gemini 0.74.0 and opencode 1.19.6.

use super::rules::{Client, WakeRule};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

/// Name of the MCP server entry in every client config.
pub const SERVER: &str = "agentcourier";
/// Tools a woken agent may call on the agentcourier server. courier_history is read-only.
pub const TOOLS: [&str; 3] = ["courier_inbox", "courier_send", "courier_history"];
/// gemini built-in tools a woken agent must not have: shell, writes, web, sub-agents, skills,
/// plan mode (it writes plan files) and the task tracker (it writes task files).
const GEMINI_DENY: [&str; 15] = [
    "run_shell_command",
    "write_file",
    "replace",
    "web_fetch",
    "google_web_search",
    "save_memory",
    "write_todos",
    "invoke_agent",
    "activate_skill",
    "enter_plan_mode",
    "exit_plan_mode",
    "take_snapshot",
    "tracker_create_task",
    "tracker_update_task",
    "tracker_add_dependency",
];

/// Where a run talks to agentcourier.
pub struct Ctx<'a> {
    /// The agentcourier executable.
    pub exe: &'a Path,
    /// The agentcourier home of the node.
    pub home: &'a Path,
    /// AGENTCOURIER_SOCKET of the node, when set.
    pub socket: Option<&'a Path>,
    pub wake_id: &'a str,
}

/// A ready-to-start command.
#[derive(Debug, Clone, PartialEq)]
pub struct Launch {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    /// Folder to start in: the rule's cwd, or for gemini an empty private folder under the agent's
    /// wake folder that the runner creates.
    pub cwd: PathBuf,
    /// Files to write (mode 0600) before starting: path and content.
    pub files: Vec<(PathBuf, String)>,
}

/// Folder for an agent's generated configs and logs: `<home>/wake/<agent>`.
pub fn agent_dir(home: &Path, agent: &str) -> PathBuf {
    home.join("wake").join(agent)
}

/// The empty folder gemini starts in: `<home>/wake/<agent>/workspace`.
pub fn workspace(home: &Path, agent: &str) -> PathBuf {
    agent_dir(home, agent).join("workspace")
}

pub fn launch(rule: &WakeRule, ctx: &Ctx, prompt: &str) -> Launch {
    let mut l = preset(rule, ctx, prompt);
    // The path `wake add` found wins while it still exists; a client that moved since is looked up on PATH.
    if let Some(p) = rule.program.as_ref().filter(|p| p.is_file() && rule.client != Client::Custom) {
        l.program = p.to_string_lossy().into_owned();
    }
    l
}

fn preset(rule: &WakeRule, ctx: &Ctx, prompt: &str) -> Launch {
    let dir = agent_dir(ctx.home, &rule.agent);
    let cwd = rule.cwd.clone();
    let exe = ctx.exe.to_string_lossy().into_owned();
    let server_args = vec!["mcp".to_string(), "--name".into(), rule.agent.clone(), "--root".into(), rule.cwd.to_string_lossy().into_owned()];
    let mut server_env = vec![("AGENTCOURIER_HOME", ctx.home.to_string_lossy().into_owned())];
    if let Some(s) = ctx.socket {
        server_env.push(("AGENTCOURIER_SOCKET", s.to_string_lossy().into_owned()));
    }
    server_env.push(("AGENTCOURIER_WAKE_ID", ctx.wake_id.to_string()));
    let env_obj: serde_json::Map<String, Value> = server_env.iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    match rule.client {
        Client::Claude => {
            let path = dir.join("claude-mcp.json");
            let cfg = json!({"mcpServers": {SERVER: {"type": "stdio", "command": exe, "args": server_args, "env": env_obj}}});
            let mcp_tools = TOOLS.map(|t| format!("mcp__{SERVER}__{t}")).join(",");
            let mut args = s(&["-p", "--mcp-config"]);
            args.push(path.to_string_lossy().into_owned());
            // --restricted drops the command-running built-ins and ignores user and project settings
            // (their hooks and permission rules); --setting-sources user keeps the project's
            // .claude/settings.json and settings.local.json out too; --tools leaves only the file readers.
            args.extend(s(&["--strict-mcp-config", "--setting-sources", "user", "--restricted", "--tools", "Read,Grep,Glob", "--allowedTools"]));
            args.push(format!("{mcp_tools},Read,Grep,Glob"));
            args.extend(s(&[
                "--disallowedTools",
                "Bash,Edit,Write,NotebookEdit,WebFetch,WebSearch,Task",
                "--permission-mode",
                "dontAsk",
                "--no-session-persistence",
                "--",
                prompt,
            ]));
            Launch { program: "claude".into(), args, env: vec![], cwd, files: vec![(path, pretty(&cfg))] }
        }
        Client::Codex => {
            let q = |v: &str| Value::String(v.into()).to_string();
            let env_table: Vec<String> = server_env.iter().map(|(k, v)| format!("{k}={}", q(v))).collect();
            let key = format!("mcp_servers.{SERVER}");
            // codex reads <cwd>/.codex/config.toml and hooks only for a project the user config
            // trusts, and --ignore-user-config skips that config; --ignore-rules skips the project's
            // execpolicy .rules files.
            let mut args = s(&["exec", "--sandbox", "read-only", "--ignore-user-config", "--ignore-rules", "--ephemeral", "--skip-git-repo-check", "--color", "never", "-C"]);
            args.push(rule.cwd.to_string_lossy().into_owned());
            for kv in [
                format!("{key}.command={}", q(&exe)),
                format!("{key}.args={}", json!(server_args)),
                format!("{key}.env={{{}}}", env_table.join(",")),
                format!("{key}.enabled_tools={}", json!(TOOLS)),
                format!("{key}.default_tools_approval_mode=\"approve\""),
            ] {
                args.push("-c".into());
                args.push(kv);
            }
            args.extend(s(&["--", prompt]));
            Launch { program: "codex".into(), args, env: vec![], cwd, files: vec![] }
        }
        Client::Gemini => {
            // GEMINI_CLI_HOME gives gemini its own user settings, so the owner's ~/.gemini (with
            // any agentcourier entry there that runs under the owner's name) is never read. A system
            // settings file cannot be used: gemini skips it unless root owns it. The same move
            // hides the owner's gemini login, so auth comes from env_pass (GEMINI_API_KEY).
            // A headless gemini refuses to run in an untrusted folder, and a trusted one has its
            // <cwd>/.gemini/settings.json read, which could replace the agentcourier entry and run
            // any command. So gemini starts in an empty folder of agentcourier's own, which is the
            // one trusted, and reads the project through --include-directories (settings are only
            // read from the start folder). The admin policy outranks every settings file.
            // trust skips the confirmation that a headless run cannot answer, for this server only,
            // and includeTools keeps every other agentcourier tool (courier_set_name too) unloaded.
            let gemini_home = dir.join("gemini");
            let settings = gemini_home.join(".gemini").join("settings.json");
            let policy = dir.join("gemini-policy.toml");
            let cfg = json!({
                "mcpServers": {SERVER: {"command": exe, "args": server_args, "env": env_obj, "trust": true, "includeTools": TOOLS}},
                "tools": {"exclude": GEMINI_DENY},
            });
            let mut args = s(&["--approval-mode", "default", "--admin-policy"]);
            args.push(policy.to_string_lossy().into_owned());
            args.extend(s(&["--allowed-mcp-server-names", SERVER, "--include-directories"]));
            args.push(rule.cwd.to_string_lossy().into_owned());
            args.extend(s(&["--output-format", "text", "-p", prompt]));
            let env = vec![
                ("GEMINI_CLI_HOME".into(), gemini_home.to_string_lossy().into_owned()),
                ("GEMINI_CLI_TRUST_WORKSPACE".into(), "true".into()),
            ];
            let deny = format!("[[rule]]\ntoolName = {}\ndecision = \"deny\"\npriority = 900\n", json!(GEMINI_DENY));
            Launch { program: "gemini".into(), args, env, cwd: workspace(ctx.home, &rule.agent), files: vec![(settings, pretty(&cfg)), (policy, deny)] }
        }
        Client::Opencode => {
            let path = dir.join("opencode.json");
            // opencode applies the last matching rule and drops a tool denied for every pattern, so
            // all agentcourier tools are denied first and only TOOLS allowed after that.
            let mut perm = serde_json::Map::new();
            for k in ["edit", "bash", "webfetch", &format!("{SERVER}_*")] {
                perm.insert(k.to_string(), json!("deny"));
            }
            for t in TOOLS {
                perm.insert(format!("{SERVER}_{t}"), json!("allow"));
            }
            let perm = Value::Object(perm);
            let mut command = vec![exe];
            command.extend(server_args);
            let cfg = json!({
                "$schema": "https://opencode.ai/config.json",
                "mcp": {SERVER: {"type": "local", "command": command, "environment": env_obj, "enabled": true}},
                "permission": perm,
            });
            let env = vec![
                ("OPENCODE_CONFIG".into(), path.to_string_lossy().into_owned()),
                // The project's own opencode.json could loosen permissions; OPENCODE_PERMISSION is applied last.
                ("OPENCODE_DISABLE_PROJECT_CONFIG".into(), "1".into()),
                ("OPENCODE_PERMISSION".into(), perm.to_string()),
            ];
            Launch { program: "opencode".into(), args: s(&["run", "--pure", prompt]), env, cwd, files: vec![(path, pretty(&cfg))] }
        }
        Client::Custom => Launch {
            program: rule.command.first().cloned().unwrap_or_default(),
            args: rule.command.iter().skip(1).cloned().collect(),
            env: vec![("AGENTCOURIER_PROMPT".into(), prompt.into())],
            cwd,
            files: vec![],
        },
    }
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(client: &str) -> WakeRule {
        let cmd = if client == "custom" { "command = [\"/opt/bot\", \"--quiet\"]\n" } else { "" };
        toml::from_str(&format!("agent = \"bot\"\nclient = \"{client}\"\ncwd = \"/srv/proj\"\nfrom = [\"*\"]\n{cmd}")).unwrap()
    }

    fn run(client: &str) -> Launch {
        let ctx = Ctx { exe: Path::new("/usr/bin/agentcourier"), home: Path::new("/h"), socket: Some(Path::new("/run/ac.sock")), wake_id: "w1" };
        launch(&rule(client), &ctx, "PROMPT")
    }

    const DANGEROUS: [&str; 8] =
        ["--dangerously-skip-permissions", "bypassPermissions", "--yolo", "yolo", "--auto", "danger-full-access", "--full-auto", "auto_edit"];

    #[test]
    fn every_preset_is_read_only_and_ends_with_the_prompt() {
        for client in ["claude", "codex", "gemini", "opencode"] {
            let l = run(client);
            assert_eq!(l.program, client);
            assert_eq!(l.args.last().map(String::as_str), Some("PROMPT"), "{client}");
            assert_eq!(l.args.iter().filter(|a| a.contains("PROMPT")).count(), 1, "{client}");
            for a in &l.args {
                assert!(!DANGEROUS.iter().any(|d| a.contains(d)), "{client}: {a}");
            }
            let all = format!("{}{}", l.args.join(" "), l.files.iter().map(|f| f.1.as_str()).collect::<String>());
            for part in ["/usr/bin/agentcourier", "\"mcp\"", "\"--name\"", "\"bot\"", "\"--root\"", "/srv/proj", "/run/ac.sock", "w1"] {
                assert!(all.contains(part), "{client}: {part} missing in {all}");
            }
            for (path, _) in &l.files {
                assert!(path.starts_with("/h/wake/bot"), "{client}: {}", path.display());
            }
            let cwd = if client == "gemini" { "/h/wake/bot/workspace" } else { "/srv/proj" };
            assert_eq!(l.cwd, Path::new(cwd), "{client}");
        }
    }

    #[test]
    fn claude_preset() {
        let l = run("claude");
        let a = l.args.join(" ");
        assert!(a.starts_with("-p --mcp-config /h/wake/bot/claude-mcp.json --strict-mcp-config --setting-sources user --restricted --tools Read,Grep,Glob"), "{a}");
        assert!(a.contains("--allowedTools mcp__agentcourier__courier_inbox,mcp__agentcourier__courier_send,mcp__agentcourier__courier_history,Read,Grep,Glob"));
        assert!(a.contains("--disallowedTools Bash,Edit,Write,"));
        assert!(a.contains("--permission-mode dontAsk"));
        let cfg: Value = serde_json::from_str(&l.files[0].1).unwrap();
        let s = &cfg["mcpServers"]["agentcourier"];
        assert_eq!(s["command"], "/usr/bin/agentcourier");
        assert_eq!(s["args"], json!(["mcp", "--name", "bot", "--root", "/srv/proj"]));
        assert_eq!(s["env"]["AGENTCOURIER_HOME"], "/h");
    }

    #[test]
    fn codex_preset() {
        let l = run("codex");
        assert_eq!(&l.args[..5], ["exec", "--sandbox", "read-only", "--ignore-user-config", "--ignore-rules"]);
        assert!(l.args.contains(&"mcp_servers.agentcourier.command=\"/usr/bin/agentcourier\"".to_string()));
        assert!(l.args.contains(&r#"mcp_servers.agentcourier.args=["mcp","--name","bot","--root","/srv/proj"]"#.to_string()));
        assert!(l.args.contains(
            &r#"mcp_servers.agentcourier.env={AGENTCOURIER_HOME="/h",AGENTCOURIER_SOCKET="/run/ac.sock",AGENTCOURIER_WAKE_ID="w1"}"#.to_string()
        ));
        assert!(l.args.contains(&"mcp_servers.agentcourier.default_tools_approval_mode=\"approve\"".to_string()));
        assert_eq!(l.args[l.args.len() - 2], "--");
    }

    #[test]
    fn gemini_preset() {
        let l = run("gemini");
        assert_eq!(
            l.args.join(" "),
            "--approval-mode default --admin-policy /h/wake/bot/gemini-policy.toml --allowed-mcp-server-names agentcourier --include-directories /srv/proj --output-format text -p PROMPT"
        );
        assert_eq!(l.cwd, Path::new("/h/wake/bot/workspace"));
        let env = [("GEMINI_CLI_HOME", "/h/wake/bot/gemini"), ("GEMINI_CLI_TRUST_WORKSPACE", "true")].map(|(k, v)| (k.to_string(), v.to_string()));
        assert_eq!(l.env, env);
        let (settings, body) = &l.files[0];
        assert_eq!(settings, Path::new("/h/wake/bot/gemini/.gemini/settings.json"));
        let cfg: Value = serde_json::from_str(body).unwrap();
        assert_eq!(cfg["mcpServers"]["agentcourier"]["trust"], true);
        assert_eq!(cfg["mcpServers"]["agentcourier"]["includeTools"], json!(TOOLS));
        let (policy, rules) = &l.files[1];
        assert_eq!(policy, Path::new("/h/wake/bot/gemini-policy.toml"));
        assert!(rules.starts_with("[[rule]]\ntoolName = [\"run_shell_command\",\"write_file\",\"replace\",\"web_fetch\""), "{rules}");
        assert!(rules.ends_with("decision = \"deny\"\npriority = 900\n"), "{rules}");
        let excluded = cfg["tools"]["exclude"].to_string();
        for t in ["run_shell_command", "write_file", "replace", "web_fetch", "invoke_agent"] {
            assert!(excluded.contains(t), "{t}");
        }
    }

    #[test]
    fn opencode_preset() {
        let l = run("opencode");
        assert_eq!(l.args, ["run", "--pure", "PROMPT"]);
        let env: std::collections::HashMap<_, _> = l.env.iter().cloned().collect();
        assert_eq!(env["OPENCODE_CONFIG"], "/h/wake/bot/opencode.json");
        assert_eq!(env["OPENCODE_DISABLE_PROJECT_CONFIG"], "1");
        let perm = json!({
            "edit": "deny", "bash": "deny", "webfetch": "deny", "agentcourier_*": "deny",
            "agentcourier_courier_inbox": "allow", "agentcourier_courier_send": "allow", "agentcourier_courier_history": "allow",
        });
        assert_eq!(serde_json::from_str::<Value>(&env["OPENCODE_PERMISSION"]).unwrap(), perm);
        let cfg: Value = serde_json::from_str(&l.files[0].1).unwrap();
        assert_eq!(cfg["permission"], perm);
        assert_eq!(cfg["mcp"]["agentcourier"]["command"], json!(["/usr/bin/agentcourier", "mcp", "--name", "bot", "--root", "/srv/proj"]));
    }

    /// The agentcourier tools a woken agent must never get: renaming itself to another local
    /// agent would hand it that agent's inbox.
    const FORBIDDEN: [&str; 3] = ["courier_set_name", "courier_send_file", "courier_peers"];

    #[test]
    fn gemini_and_opencode_limit_agentcourier_to_tools() {
        // gemini loads only the MCP tools named in includeTools.
        let l = run("gemini");
        let cfg: Value = serde_json::from_str(&l.files[0].1).unwrap();
        let include: Vec<String> = serde_json::from_value(cfg["mcpServers"]["agentcourier"]["includeTools"].clone()).unwrap();
        assert_eq!(include, TOOLS);
        assert!(FORBIDDEN.iter().all(|t| !include.iter().any(|i| i == t)));

        // opencode names MCP tools <server>_<tool> and applies the last rule whose key matches.
        let l = run("opencode");
        let env: std::collections::HashMap<_, _> = l.env.iter().cloned().collect();
        let cfg: Value = serde_json::from_str(&l.files[0].1).unwrap();
        for perm in [cfg["permission"].clone(), serde_json::from_str(&env["OPENCODE_PERMISSION"]).unwrap()] {
            let action = |tool: &str| {
                let rules = perm.as_object().unwrap();
                let hit = rules.iter().rev().find(|(k, _)| k.strip_suffix('*').map_or(k.as_str() == tool, |p| tool.starts_with(p)));
                hit.map(|(_, v)| v.as_str().unwrap().to_string()).unwrap_or_else(|| "allow".into())
            };
            for t in TOOLS {
                assert_eq!(action(&format!("agentcourier_{t}")), "allow", "{t}");
            }
            for t in FORBIDDEN {
                assert_eq!(action(&format!("agentcourier_{t}")), "deny", "{t}");
            }
        }
    }

    #[test]
    fn custom_preset_gets_prompt_in_env_only() {
        let l = run("custom");
        assert_eq!((l.program.as_str(), l.args.as_slice()), ("/opt/bot", ["--quiet".to_string()].as_slice()));
        assert_eq!(l.env, [("AGENTCOURIER_PROMPT".to_string(), "PROMPT".to_string())]);
        assert!(l.files.is_empty());
    }
}
