//! `agentcourier doctor`: a short checklist of the whole setup.
use super::{CLIENTS, home, on_path, version};
use crate::{config, ipc};
use serde_json::json;
use std::path::Path;

/// Prints the checklist; returns false when a check failed.
pub async fn run() -> anyhow::Result<bool> {
    let mut failed = false;
    let mut line = |level: &str, what: &str, text: String| {
        failed |= level == "fail";
        println!("{level:<5}{what:<11}{text}");
    };
    match std::env::current_exe() {
        Ok(p) => line("ok", "executable", format!("{} (agentcourier {})", p.display(), env!("CARGO_PKG_VERSION"))),
        Err(e) => line("fail", "executable", format!("cannot tell where this program is: {e}")),
    }
    let h = config::home();
    if !h.is_dir() {
        line("warn", "home", format!("{} does not exist yet (made on first use)", h.display()));
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&h)?.permissions().mode() & 0o777;
            if mode & 0o077 == 0 {
                line("ok", "home", format!("{} (only you can open it)", h.display()));
            } else {
                line("fail", "home", format!("{} is open to other users (mode {mode:o}); run: chmod 700 {}", h.display(), h.display()));
            }
        }
        #[cfg(not(unix))]
        line("ok", "home", h.display().to_string());
    }
    // Connect without starting a node, so the check changes nothing.
    match ipc::Client::connect("doctor", "none", false, None, None, None, false).await {
        Ok(c) => match c.call(json!({"op": "status"})).await {
            Ok(_) => line("ok", "node", "running".into()),
            Err(e) => line("fail", "node", format!("running but did not answer: {e:#}")),
        },
        Err(e) => line("warn", "node", format!("not running; it starts when an agent first uses agentcourier ({e:#})")),
    }
    let home = home()?;
    for cl in &CLIENTS {
        let found = on_path(cl.bin);
        let installed = match version(cl.bin).filter(|_| found) {
            Some(v) => format!("installed ({v})"),
            None if found || (cl.dir)(&home).exists() => "installed".into(),
            None => String::new(),
        };
        match (installed.is_empty(), (cl.current)(&home)) {
            (true, None) => line("-", cl.name, "not installed".into()),
            (false, None) => line("warn", cl.name, format!("{installed}, not connected: run agentcourier setup {}", cl.name)),
            (_, Some(argv)) if Path::new(&argv[0]).is_file() => line("ok", cl.name, format!("{installed}, connected: {}", argv.join(" ")).trim_start_matches(", ").into()),
            (_, Some(argv)) => line("fail", cl.name, format!("connected to {}, which does not exist: run agentcourier setup {}", argv[0], cl.name)),
        }
    }
    Ok(!failed)
}
