//! `agentcourier setup <client>` connects coding agents to agentcourier; `agentcourier doctor` checks the result.
mod claude;
mod codex;
mod cursor;
mod doctor;
mod edit;
mod gemini;
mod opencode;
mod vscode;

use crate::config;
use anyhow::{Context, Result, anyhow, bail};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub use doctor::run as doctor;

/// The server name every client knows us by.
pub const NAME: &str = "agentcourier";

struct Client {
    name: &'static str,
    bin: &'static str,
    /// Folder whose presence means the client is installed even when its command is not on PATH.
    dir: fn(&Path) -> PathBuf,
    /// The configured MCP command line (command, then arguments), if any.
    current: fn(&Path) -> Option<Vec<String>>,
    apply: fn(&Ctx) -> Result<()>,
}

static CLIENTS: [Client; 6] = [
    Client { name: "claude", bin: claude::BIN, dir: claude::dir, current: claude::current, apply: claude::apply },
    Client { name: "codex", bin: codex::BIN, dir: codex::dir, current: codex::current, apply: codex::apply },
    Client { name: "gemini", bin: gemini::BIN, dir: gemini::dir, current: gemini::current, apply: gemini::apply },
    Client { name: "opencode", bin: opencode::BIN, dir: opencode::dir, current: opencode::current, apply: opencode::apply },
    Client { name: "cursor", bin: cursor::BIN, dir: cursor::dir, current: cursor::current, apply: cursor::apply },
    Client { name: "vscode", bin: vscode::BIN, dir: vscode::dir, current: vscode::current, apply: vscode::apply },
];

const SETUP_USAGE: &str = "usage: agentcourier setup <claude|codex|gemini|opencode|cursor|vscode|all> [--name N] [--channel] [--remove] [--dry-run]";

pub struct Ctx {
    home: PathBuf,
    exe: String,
    name: Option<String>,
    channel: bool,
    remove: bool,
    dry_run: bool,
}

impl Ctx {
    /// The MCP command line to register; `--channel` only for clients that understand it.
    fn argv(&self, channel: bool) -> Vec<String> {
        let mut v = vec![self.exe.clone(), "mcp".into()];
        if let Some(n) = &self.name {
            v.extend(["--name".into(), n.clone()]);
        }
        if channel && self.channel {
            v.push("--channel".into());
        }
        v
    }

    /// The file to write for `p`, refused when it (or what a symlink points at) lies outside the home folder.
    fn file(&self, p: PathBuf) -> Result<PathBuf> {
        let real = std::fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
        let home = std::fs::canonicalize(&self.home).unwrap_or_else(|_| self.home.clone());
        if real.starts_with(&home) || (!p.exists() && p.starts_with(&self.home)) {
            return Ok(real);
        }
        bail!("{} is outside the home folder {}; not touching it", p.display(), self.home.display())
    }

    /// Registers or removes the entry through the client's own CLI; `have` is what is configured now.
    fn via_cli(&self, bin: &str, have: Option<Vec<String>>, want: &[String], add: &[String], remove: &[String]) -> Result<()> {
        if self.remove {
            if have.is_none() {
                println!("{bin}: not set up, nothing to remove");
                return Ok(());
            }
            return self.run(bin, remove);
        }
        if have.as_deref() == Some(want) {
            println!("{bin}: already set up");
            return Ok(());
        }
        if have.is_some() {
            self.run(bin, remove)?;
        }
        self.run(bin, add)
    }

    fn run(&self, bin: &str, args: &[String]) -> Result<()> {
        println!("{bin}: {} {bin} {}", if self.dry_run { "would run" } else { "running" }, show(args));
        if self.dry_run {
            return Ok(());
        }
        let out = Command::new(bin).args(args).stdin(Stdio::null()).output().with_context(|| format!("could not run {bin} (is it on PATH?)"))?;
        if !out.status.success() {
            bail!("{bin} {} failed: {}", show(args), String::from_utf8_lossy(&out.stderr).trim());
        }
        Ok(())
    }

    /// Sets or removes our entry under `parent` in a JSON settings file and says what happened.
    fn json_file(&self, client: &str, path: PathBuf, parent: &str, entry: Value, want: &[String]) -> Result<()> {
        let path = self.file(path)?;
        let changed = edit::json_entry(&path, parent, (!self.remove).then_some(&entry), self.dry_run)?;
        self.report(client, &path, want, changed);
        Ok(())
    }

    fn report(&self, client: &str, path: &Path, want: &[String], changed: bool) {
        let p = path.display();
        match (changed, self.remove, self.dry_run) {
            (false, false, _) => println!("{client}: already set up"),
            (false, true, _) => println!("{client}: not set up, nothing to remove"),
            (true, false, false) => println!("{client}: set up in {p}"),
            (true, true, false) => println!("{client}: removed from {p}"),
            (true, false, true) => println!("{client}: would set up in {p}: {}", show(want)),
            (true, true, true) => println!("{client}: would remove from {p}"),
        }
    }
}

fn strings(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn show(args: &[String]) -> String {
    args.iter().map(|a| if a.contains(' ') { format!("'{a}'") } else { a.clone() }).collect::<Vec<_>>().join(" ")
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from).ok_or_else(|| anyhow!("no home folder (HOME is not set)"))
}

fn on_path(bin: &str) -> bool {
    let names = if cfg!(windows) { vec![format!("{bin}.exe"), format!("{bin}.cmd")] } else { vec![bin.to_string()] };
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| names.iter().any(|n| d.join(n).is_file())))
}

fn installed(c: &Client, home: &Path) -> bool {
    on_path(c.bin) || (c.dir)(home).exists()
}

/// First line of `<bin> --version`.
fn version(bin: &str) -> Option<String> {
    let out = Command::new(bin).arg("--version").stdin(Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines().map(str::trim).find(|l| !l.is_empty()).map(String::from)
}

/// Whether the installed CLI has `mcp add`; older versions only have their settings file.
fn has_mcp_add(bin: &str) -> bool {
    on_path(bin)
        && Command::new(bin).args(["mcp", "add", "--help"]).stdin(Stdio::null()).output().is_ok_and(|o| {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            text.contains(&format!("{bin} mcp add"))
        })
}

pub fn setup(which: Option<&str>, flags: &HashMap<String, String>) -> Result<()> {
    if std::env::var_os("SUDO_USER").is_some() {
        bail!("run setup as your own user, not with sudo: it edits your own client settings");
    }
    let name = flags.get("name").cloned();
    if let Some(n) = &name
        && !config::valid_name(n)
    {
        bail!("invalid agent name {n:?} (letters, digits, - _ . up to 64)");
    }
    let c = Ctx {
        home: home()?,
        exe: std::env::current_exe()?.to_string_lossy().into_owned(),
        name,
        channel: flags.contains_key("channel"),
        remove: flags.contains_key("remove"),
        dry_run: flags.contains_key("dry-run"),
    };
    let chosen: Vec<&Client> = match which {
        Some("all") => CLIENTS.iter().filter(|cl| installed(cl, &c.home)).collect(),
        Some(w) => vec![CLIENTS.iter().find(|cl| cl.name == w).ok_or_else(|| anyhow!("unknown client {w:?}\n{SETUP_USAGE}"))?],
        None => bail!(SETUP_USAGE),
    };
    if chosen.is_empty() {
        println!("no supported client found (looked for {})", CLIENTS.iter().map(|cl| cl.name).collect::<Vec<_>>().join(", "));
    }
    let mut failed = vec![];
    for cl in chosen {
        if let Err(e) = (cl.apply)(&c) {
            eprintln!("{}: {e:#}", cl.name);
            failed.push(cl.name);
        }
    }
    if !failed.is_empty() {
        bail!("setup failed for {}", failed.join(", "));
    }
    Ok(())
}
