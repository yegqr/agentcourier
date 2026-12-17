//! `agentcourier setup` and `doctor` in a temporary home, with stub `claude`, `codex` and `gemini` that log their arguments.
#![cfg(unix)]
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

struct Home(PathBuf);

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn exe() -> String {
    fs::canonicalize(env!("CARGO_BIN_EXE_agentcourier")).unwrap().to_string_lossy().into_owned()
}

impl Home {
    /// `old_codex`: the codex stub has no `mcp add`, as in older versions.
    fn new(old_codex: bool) -> Home {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!("agentcourier-clients-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("bin")).unwrap();
        for bin in ["claude", "codex", "gemini"] {
            let help = if bin == "codex" && old_codex { "Usage: codex [OPTIONS] [PROMPT]".to_string() } else { format!("Usage: {bin} mcp add [options]") };
            let script = format!("#!/bin/sh\necho \"{bin} $*\" >> \"$STUB_LOG\"\ncase \"$*\" in\n  \"mcp add --help\") echo \"{help}\" ;;\n  --version) echo \"{bin}-stub 1.0\" ;;\nesac\n");
            let p = dir.join("bin").join(bin);
            fs::write(&p, script).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        Home(fs::canonicalize(&dir).unwrap())
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_agentcourier"))
            .args(args)
            .current_dir(&self.0)
            .env("HOME", &self.0)
            .env("CODEX_HOME", self.0.join(".codex"))
            .env("PATH", self.0.join("bin"))
            .env("STUB_LOG", self.0.join("stub.log"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("CLAUDE_CONFIG_DIR")
            .env_remove("AGENTCOURIER_HOME")
            .env_remove("AGENTCOURIER_NAME")
            .env_remove("SUDO_USER")
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(o.status.success(), "{args:?} failed:\n{out}{}", String::from_utf8_lossy(&o.stderr));
        out
    }

    fn log(&self) -> String {
        fs::read_to_string(self.0.join("stub.log")).unwrap_or_default()
    }

    fn clear_log(&self) {
        let _ = fs::remove_file(self.0.join("stub.log"));
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }
}

fn read_json(p: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}

fn backup(p: &Path) -> PathBuf {
    PathBuf::from(format!("{}.agentcourier.bak", p.display()))
}

#[test]
fn cli_clients_get_the_right_commands() {
    let h = Home::new(false);
    let exe = exe();
    let out = h.ok(&["setup", "claude", "--name", "alice", "--channel"]);
    assert!(h.log().contains(&format!("claude mcp add --scope user agentcourier -- {exe} mcp --name alice --channel\n")), "{}", h.log());
    assert!(out.contains("--dangerously-load-development-channels server:agentcourier"), "{out}");

    h.ok(&["setup", "codex"]);
    assert!(h.log().contains("codex mcp add --help\n"));
    assert!(h.log().contains(&format!("codex mcp add agentcourier -- {exe} mcp\n")), "{}", h.log());

    h.ok(&["setup", "gemini", "--name", "bob"]);
    assert!(h.log().contains(&format!("gemini mcp add --scope user agentcourier {exe} mcp -e AGENTCOURIER_NAME=bob\n")), "{}", h.log());

    h.clear_log();
    let out = h.ok(&["setup", "claude", "--dry-run"]);
    assert!(out.contains("would run claude mcp add"), "{out}");
    assert!(!h.log().contains("claude mcp add"), "dry run ran the client: {}", h.log());

    let o = h.run(&["setup", "nosuch"]);
    assert!(!o.status.success());
}

#[test]
fn cli_client_already_set_up_is_left_alone() {
    let h = Home::new(false);
    let exe = exe();
    fs::write(h.path(".claude.json"), format!(r#"{{"mcpServers": {{"agentcourier": {{"type": "stdio", "command": "{exe}", "args": ["mcp"]}}}}}}"#)).unwrap();
    let out = h.ok(&["setup", "claude"]);
    assert!(out.contains("already set up"), "{out}");
    assert!(!h.log().contains("claude mcp"), "{}", h.log());

    // A different command line is replaced: remove, then add.
    h.ok(&["setup", "claude", "--name", "x"]);
    let log = h.log();
    let (rm, add) = (log.find("claude mcp remove --scope user agentcourier\n").unwrap(), log.find("claude mcp add --scope user agentcourier --").unwrap());
    assert!(rm < add, "{log}");

    h.clear_log();
    h.ok(&["setup", "claude", "--remove"]);
    assert_eq!(h.log(), "claude mcp remove --scope user agentcourier\n");
}

#[test]
fn old_codex_gets_config_toml() {
    let h = Home::new(true);
    let f = h.path(".codex/config.toml");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    let orig = "# mine\nmodel = \"o3\"\n\n[profiles.fast]\nmodel = \"mini\"\n";
    fs::write(&f, orig).unwrap();
    h.ok(&["setup", "codex", "--name", "n"]);
    let s = fs::read_to_string(&f).unwrap();
    assert!(s.starts_with(orig) && s.contains(&format!("[mcp_servers.agentcourier]\ncommand = \"{}\"\nargs = [\"mcp\", \"--name\", \"n\"]", exe())), "{s}");
    assert_eq!(fs::read_to_string(backup(&f)).unwrap(), orig);
    assert!(h.ok(&["setup", "codex", "--name", "n"]).contains("already set up"));
    assert_eq!(fs::read_to_string(&f).unwrap(), s);
    h.ok(&["setup", "codex", "--remove"]);
    assert_eq!(fs::read_to_string(&f).unwrap(), orig);
}

#[test]
fn file_clients_keep_other_keys() {
    let vscode = if cfg!(target_os = "macos") { "Library/Application Support/Code/User/mcp.json" } else { ".config/Code/User/mcp.json" };
    for (client, rel, parent) in [("cursor", ".cursor/mcp.json", "mcpServers"), ("vscode", vscode, "servers"), ("opencode", ".config/opencode/opencode.json", "mcp")] {
        let h = Home::new(false);
        let f = h.path(rel);
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        let orig = format!(r#"{{"keep": 1, "{parent}": {{"other": {{"command": "x"}}}}}}"#);
        fs::write(&f, &orig).unwrap();

        let out = h.ok(&["setup", client, "--dry-run"]);
        assert!(out.contains("would set up"), "{client}: {out}");
        assert_eq!(fs::read_to_string(&f).unwrap(), orig, "{client}: dry run touched the file");
        assert!(!backup(&f).exists());

        h.ok(&["setup", client, "--name", "a"]);
        let v = read_json(&f);
        assert_eq!(v["keep"], 1, "{client}");
        assert_eq!(v[parent]["other"]["command"], "x", "{client}");
        let e = &v[parent]["agentcourier"];
        let argv: Vec<&str> = match &e["command"] {
            Value::Array(a) => a.iter().map(|s| s.as_str().unwrap()).collect(),
            c => std::iter::once(c.as_str().unwrap()).chain(e["args"].as_array().unwrap().iter().map(|s| s.as_str().unwrap())).collect(),
        };
        assert_eq!(argv, [exe().as_str(), "mcp", "--name", "a"], "{client}");
        assert_eq!(fs::read_to_string(backup(&f)).unwrap(), orig, "{client}");

        let once = fs::read_to_string(&f).unwrap();
        assert!(h.ok(&["setup", client, "--name", "a"]).contains("already set up"), "{client}");
        assert_eq!(fs::read_to_string(&f).unwrap(), once, "{client}: second run changed the file");

        h.ok(&["setup", client, "--remove"]);
        let v = read_json(&f);
        assert!(v[parent].get("agentcourier").is_none(), "{client}");
        assert_eq!(v[parent]["other"]["command"], "x", "{client}");
        assert_eq!(v["keep"], 1, "{client}");
    }
}

#[test]
fn jsonc_is_refused() {
    let h = Home::new(false);
    let f = h.path(".config/opencode/opencode.json");
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    let orig = "{\n  // my settings\n  \"model\": \"x\"\n}\n";
    fs::write(&f, orig).unwrap();
    let o = h.run(&["setup", "opencode"]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success());
    assert!(err.contains("by hand") && err.contains("\"type\": \"local\""), "{err}");
    assert_eq!(fs::read_to_string(&f).unwrap(), orig);
    assert!(!backup(&f).exists());
}

#[test]
fn all_sets_up_installed_clients_only() {
    let h = Home::new(false);
    fs::create_dir_all(h.path(".cursor")).unwrap();
    h.ok(&["setup", "all"]);
    let log = h.log();
    for c in ["claude mcp add", "codex mcp add agentcourier", "gemini mcp add --scope user"] {
        assert!(log.contains(c), "{c}: {log}");
    }
    assert!(h.path(".cursor/mcp.json").exists());
    assert!(!h.path(".config/opencode").exists());
    assert!(!h.path(".config/Code").exists());
}

#[test]
fn doctor_reports_and_fails_on_a_broken_entry() {
    let h = Home::new(false);
    h.ok(&["setup", "cursor"]);
    let out = h.ok(&["doctor"]);
    let has = |out: &str, start: &str, what: &str| out.lines().any(|l| l.starts_with(start) && l.contains(what));
    assert!(has(&out, "ok", "executable") && has(&out, "ok", "home"), "{out}");
    assert!(has(&out, "warn", "node"), "{out}");
    assert!(has(&out, "ok", "cursor") && has(&out, "warn", "claude-stub 1.0"), "{out}");
    assert!(has(&out, "-", "opencode"), "{out}");

    fs::write(h.path(".cursor/mcp.json"), r#"{"mcpServers": {"agentcourier": {"command": "/nonexistent/agentcourier", "args": ["mcp"]}}}"#).unwrap();
    let o = h.run(&["doctor"]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(has(&out, "fail", "/nonexistent/agentcourier"), "{out}");
}
