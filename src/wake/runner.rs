//! Starts a woken agent: clean environment, own process group, log file, timeout, store record.

use super::history::History;
use super::presets::{Ctx, Launch, agent_dir, launch};
use super::prompt::prompt;
use super::rules::WakeRule;
use crate::store::NewWakeRun;
use anyhow::{Context, Result, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

/// Logs kept per agent; older ones are deleted when a run starts.
pub const KEEP_LOGS: usize = 20;

/// Starts wake runs for one node.
pub struct Runner {
    pub history: Arc<History>,
    /// The agentcourier executable the woken agent's MCP server runs.
    pub exe: PathBuf,
    /// The node's agentcourier home.
    pub home: PathBuf,
    /// The node's AGENTCOURIER_SOCKET, when set.
    pub socket: Option<PathBuf>,
    /// PATH given to runs; the clients are looked up in it.
    pub path: OsString,
}

/// The message a run was started for. Only metadata: the agent reads the text itself.
pub struct Cause {
    pub origin: String,
    pub id: String,
    /// `agent` or `agent@peer`; names are restricted to `[A-Za-z0-9-_.]`.
    pub from: String,
    pub thread: Option<String>,
    pub depth: u32,
}

/// A started run.
pub struct Run {
    /// The wake_runs row.
    pub id: i64,
    pub wake_id: String,
    pub log: PathBuf,
    /// Ends with the outcome once the run is over and recorded.
    pub task: JoinHandle<Outcome>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed,
    Timeout,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::Failed => "failed",
            Outcome::Timeout => "timeout",
        }
    }
}

impl Runner {
    /// A runner with this process's PATH and AGENTCOURIER_SOCKET.
    pub fn new(history: Arc<History>, exe: PathBuf, home: PathBuf) -> Self {
        let socket = std::env::var_os("AGENTCOURIER_SOCKET").map(PathBuf::from);
        Self { history, exe, home, socket, path: std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()) }
    }

    /// Records and starts a run of `rule`, then returns at once; the run goes on in a tokio task.
    /// The caller has already decided to wake (see `decide`). Must be called inside a tokio runtime.
    pub fn start(&self, rule: &WakeRule, cause: &Cause) -> Result<Run> {
        // The agent name becomes a folder name and cwd the start folder: checked again here
        // rather than trusted from the config load.
        if !crate::config::valid_name(&rule.agent) {
            bail!("wake rule {:?}: invalid agent name", rule.agent);
        }
        if !rule.cwd.is_absolute() || !rule.cwd.is_dir() {
            bail!("wake rule {:?}: cwd {} is not an absolute path to an existing folder", rule.agent, rule.cwd.display());
        }
        let dir = agent_dir(&self.home, &rule.agent);
        create_private_dir(&dir)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        let wake_id = format!("{:013}-{}", now.as_millis(), crate::config::random_hex(4));
        let log = dir.join(format!("{wake_id}.log"));
        let ctx = Ctx { exe: &self.exe, home: &self.home, socket: self.socket.as_deref(), wake_id: &wake_id };
        let l = launch(rule, &ctx, &prompt(rule));
        for (path, body) in &l.files {
            if let Some(parent) = path.parent() {
                create_private_dir(parent)?;
            }
            crate::config::write_private(path, body.as_bytes())?;
        }
        if l.cwd != rule.cwd {
            // gemini's own start folder: it must hold nothing gemini could read as settings.
            create_private_dir(&l.cwd)?;
            if std::fs::read_dir(&l.cwd)?.next().is_some() {
                bail!("wake refused: {} must be empty", l.cwd.display());
            }
        }
        let file = crate::config::open_private_append(&log).with_context(|| format!("open {}", log.display()))?;
        rotate_logs(&dir);

        let store = self.history.store().clone();
        let id = store.wake_start(&NewWakeRun {
            agent: rule.agent.clone(),
            client: serde_json::to_value(rule.client).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default(),
            trigger_origin: cause.origin.clone(),
            trigger_id: cause.id.clone(),
            thread: cause.thread.clone(),
            depth: cause.depth.into(),
            log_path: Some(log.to_string_lossy().into_owned()),
        })?;
        let running = self.history.begin(&rule.agent);
        let cmd = self.command(rule, cause, &wake_id, &l, file);
        let timeout = Duration::from_secs(rule.timeout_secs);
        let log_path = log.clone();
        let searched = format!("{} (PATH {})", l.program, self.path.to_string_lossy());
        let task = tokio::spawn(async move {
            let (outcome, code) = run(cmd, timeout, &log_path, &searched).await;
            let _ = store.wake_finish(id, code, outcome.as_str());
            drop(running);
            outcome
        });
        Ok(Run { id, wake_id, log, task })
    }

    fn command(&self, rule: &WakeRule, cause: &Cause, wake_id: &str, l: &Launch, log: std::fs::File) -> tokio::process::Command {
        let mut c = tokio::process::Command::new(&l.program);
        c.args(&l.args).env_clear().env("PATH", &self.path).env("TERM", "dumb");
        for k in ["HOME", "USER", "LANG"] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        for k in &rule.env_pass {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        c.env("AGENTCOURIER_HOME", &self.home);
        if let Some(s) = &self.socket {
            c.env("AGENTCOURIER_SOCKET", s);
        }
        c.env("AGENTCOURIER_NAME", &rule.agent).env("AGENTCOURIER_WAKE_ID", wake_id).env("AGENTCOURIER_FROM", &cause.from);
        c.envs(l.env.iter().map(|(k, v)| (k, v)));
        let err = log.try_clone().map(Stdio::from).unwrap_or_else(|_| Stdio::null());
        c.current_dir(&l.cwd).stdin(Stdio::null()).stdout(Stdio::from(log)).stderr(err).kill_on_drop(true);
        #[cfg(unix)]
        c.process_group(0);
        c
    }
}

/// Runs to the end or the timeout; returns the outcome and the exit code.
/// `program` names the client and the PATH it was looked up in, for the log when it cannot start.
async fn run(mut cmd: tokio::process::Command, timeout: Duration, log: &Path, program: &str) -> (Outcome, Option<i64>) {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            note(log, &format!("agentcourier: could not start {program}: {e}"));
            return (Outcome::Failed, None);
        }
    };
    let pid = child.id();
    // The group is killed only while its leader is not reaped: until then the leader's pid, which
    // is the group id, cannot be reused, so the signal cannot reach an unrelated process group.
    match tokio::time::timeout(timeout, exited(&mut child)).await {
        Ok(unreaped) => {
            // Whatever the run left behind in its group goes too.
            if unreaped {
                kill_group(pid);
            }
            match child.wait().await {
                Ok(status) => (if status.success() { Outcome::Ok } else { Outcome::Failed }, status.code().map(i64::from)),
                Err(e) => {
                    note(log, &format!("agentcourier: wait failed: {e}"));
                    (Outcome::Failed, None)
                }
            }
        }
        Err(_) => {
            kill_group(pid);
            let _ = child.kill().await;
            note(log, &format!("agentcourier: killed after {} s", timeout.as_secs()));
            (Outcome::Timeout, None)
        }
    }
}

/// Waits until the run's leader has exited. True when it is left unreaped; false when it was
/// reaped already (where waiting without reaping is not available).
async fn exited(child: &mut tokio::process::Child) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(pid) = child.id()
        && tokio::task::spawn_blocking(move || wait_unreaped(pid)).await.unwrap_or(false)
    {
        return true;
    }
    let _ = child.wait().await;
    false
}

/// Blocks until process `pid` has exited and leaves it unreaped (waitid with WNOWAIT).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn wait_unreaped(pid: u32) -> bool {
    unsafe extern "C" {
        fn waitid(idtype: u32, id: u32, info: *mut u8, options: i32) -> i32;
    }
    const P_PID: u32 = 1;
    const WEXITED: i32 = 4;
    #[cfg(target_os = "linux")]
    const WNOWAIT: i32 = 0x0100_0000;
    #[cfg(target_os = "macos")]
    const WNOWAIT: i32 = 0x20;
    // siginfo_t: 128 bytes on Linux, 104 on macOS.
    let mut info = [0u64; 16];
    loop {
        if unsafe { waitid(P_PID, pid, info.as_mut_ptr().cast(), WEXITED | WNOWAIT) } == 0 {
            return true;
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return false;
        }
    }
}

fn note(log: &Path, line: &str) {
    if let Ok(mut f) = crate::config::open_private_append(log) {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    unsafe extern "C" {
        safe fn kill(pid: i32, sig: i32) -> i32;
    }
    if let Some(pid) = pid.and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 1) {
        // SIGKILL to the negative pid reaches every process in the group.
        kill(-pid, 9);
    }
}

#[cfg(not(unix))]
fn kill_group(_: Option<u32>) {}

fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for d in [dir, dir.parent().unwrap_or(dir)] {
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

/// Deletes all but the newest KEEP_LOGS logs; names start with a millisecond time, so they sort by age.
fn rotate_logs(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut logs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "log")).collect();
    logs.sort();
    let extra = logs.len().saturating_sub(KEEP_LOGS);
    for p in &logs[..extra] {
        let _ = std::fs::remove_file(p);
    }
}
