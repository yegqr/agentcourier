//! `agentcourier service`: run the node as a background service of the current user
//! (systemd --user on Linux, launchd on macOS), so it starts at login and restarts after a crash.
use crate::{config, ipc};
use anyhow::{Context, Result, anyhow, bail};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

mod linux;
mod macos;

const USAGE: &str = "usage: agentcourier service install|uninstall|status [--dry-run]";
/// First line of every file install writes; uninstall removes only files that carry it.
const MARK: &str = "Written by agentcourier service install";

/// One platform's service: the file to write and the commands around it.
struct Service {
    path: PathBuf,
    content: String,
    /// Stop and unregister; failures are ignored (it may not be registered yet).
    unload: Vec<Vec<String>>,
    /// Register and start after the file is written.
    load: Vec<Vec<String>>,
    /// Run after the file is removed.
    cleanup: Vec<Vec<String>>,
    /// Succeeds while the service runs.
    running: Vec<String>,
}

pub async fn run(action: Option<&str>, dry_run: bool) -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe = exe.canonicalize().unwrap_or(exe);
    let user_home = std::env::var_os("HOME").map(PathBuf::from).ok_or_else(|| anyhow!("no home folder (HOME is not set)"))?;
    // A home set by AGENTCOURIER_HOME must reach the service too, or it would use a different folder.
    let ac_home = std::env::var_os("AGENTCOURIER_HOME").map(|_| std::path::absolute(config::home())).transpose()?;
    // The service manager's PATH lacks the folders clients are installed in; wake runs need this shell's.
    let path = std::env::var_os("PATH").map(|p| p.to_string_lossy().into_owned()).filter(|p| !p.is_empty());
    let svc = if cfg!(target_os = "macos") {
        macos::service(&user_home, &exe, ac_home.as_deref(), path.as_deref(), &std::path::absolute(config::home())?, &uid()?)
    } else if cfg!(target_os = "linux") {
        linux::service(&user_home, &exe, ac_home.as_deref(), path.as_deref())
    } else {
        bail!("agentcourier service works on Linux and macOS; here the node starts by itself when an agent needs it");
    };
    match action {
        Some("install") if dry_run => {
            ours(&svc)?;
            println!("would write {}:\n{}", svc.path.display(), svc.content);
            println!("would run:");
            svc.unload.iter().for_each(|c| println!("  {} (failure ignored)", c.join(" ")));
            println!("  agentcourier stop (if a node runs)");
            svc.load.iter().for_each(|c| println!("  {}", c.join(" ")));
        }
        Some("install") => install(&svc).await?,
        Some("uninstall") => uninstall(&svc, dry_run)?,
        Some("status") => {
            let installed = if svc.path.exists() { "yes" } else { "no" };
            let running = if quiet(&svc.running) { "yes" } else { "no" };
            println!("installed: {installed} ({})\nrunning:   {running}", svc.path.display());
        }
        _ => bail!(USAGE),
    }
    Ok(())
}

/// Refuses to touch a service file that someone else wrote.
fn ours(svc: &Service) -> Result<()> {
    match std::fs::read_to_string(&svc.path) {
        Ok(text) if !text.contains(MARK) => {
            bail!("{} exists and was not written by agentcourier service install; left it alone; remove it yourself, then run agentcourier service install again", svc.path.display())
        }
        _ => Ok(()),
    }
}

async fn install(svc: &Service) -> Result<()> {
    ours(svc)?;
    svc.unload.iter().for_each(|c| _ = quiet(c));
    stop_node().await;
    // The service writes its log there (launchd needs the folder for StandardErrorPath).
    config::ensure_home()?;
    std::fs::create_dir_all(svc.path.parent().context("service file has no folder")?)?;
    std::fs::write(&svc.path, &svc.content).with_context(|| format!("write {}", svc.path.display()))?;
    for c in &svc.load {
        must(c)?;
    }
    println!("agentcourier runs in the background now and starts again after login ({})", svc.path.display());
    Ok(())
}

fn uninstall(svc: &Service, dry_run: bool) -> Result<()> {
    let Ok(text) = std::fs::read_to_string(&svc.path) else {
        println!("not installed ({} does not exist)", svc.path.display());
        return Ok(());
    };
    if !text.contains(MARK) {
        bail!("{} was not written by agentcourier service install; left it alone", svc.path.display());
    }
    if dry_run {
        println!("would run:");
        svc.unload.iter().for_each(|c| println!("  {}", c.join(" ")));
        println!("  rm {}", svc.path.display());
        svc.cleanup.iter().for_each(|c| println!("  {}", c.join(" ")));
        return Ok(());
    }
    svc.unload.iter().for_each(|c| _ = quiet(c));
    std::fs::remove_file(&svc.path)?;
    for c in &svc.cleanup {
        must(c)?;
    }
    println!("removed the background service; the node now starts by itself when an agent needs it");
    Ok(())
}

/// Stops a node started on demand, so the service can take its socket and port.
async fn stop_node() {
    let connect = || ipc::Client::connect("cli", "none", false, None, None, None, false);
    let Ok(c) = connect().await else { return };
    _ = c.call(json!({"op": "stop"})).await;
    for _ in 0..50 {
        if connect().await.is_err() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn quiet(argv: &[String]) -> bool {
    Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

fn must(argv: &[String]) -> Result<()> {
    let st = Command::new(&argv[0]).args(&argv[1..]).stdin(Stdio::null()).status().with_context(|| format!("run {}", argv[0]))?;
    if !st.success() {
        bail!("{} failed ({st})", argv.join(" "));
    }
    Ok(())
}

fn uid() -> Result<String> {
    let out = Command::new("id").arg("-u").output().context("run id -u")?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn argv(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|s| s.to_string()).collect()
}

fn text(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}
