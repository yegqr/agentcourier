//! The node run as a managed service: socket path from AGENTCOURIER_SOCKET, no autostart, clean stop on SIGTERM.
#![cfg(unix)]
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Relative homes keep socket paths short, as in tests/local_node.rs; the sockets themselves sit directly in here.
const DIR: &str = env!("CARGO_TARGET_TMPDIR");

fn home(tag: &str) -> PathBuf {
    let home = Path::new(DIR).join(tag);
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    // Both listeners stay open until both ports are known, so the two ports differ.
    let (a, b) = (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
    let (listen, ipc) = (a.local_addr().unwrap().port(), b.local_addr().unwrap().port());
    drop((a, b));
    std::fs::write(home.join("config.toml"), format!("listen = \"127.0.0.1:{listen}\"\nipc_port = {ipc}\nnotify = false\n")).unwrap();
    home
}

fn cmd(tag: &str, socket: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_agentcourier"));
    c.args(args)
        .current_dir(DIR)
        .env("AGENTCOURIER_HOME", tag)
        .env("AGENTCOURIER_SOCKET", socket)
        .env("AGENTCOURIER_NO_AUTOSTART", "1")
        .env_remove("AGENTCOURIER_NAME")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null());
    c
}

/// Kills the node if a check fails before it was stopped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn status(tag: &str, socket: &Path) -> Output {
    cmd(tag, socket, &["status"]).output().unwrap()
}

#[test]
fn node_serves_the_env_socket_and_stops_on_sigterm() {
    let tag = "svc";
    let home = home(tag);
    let socket = Path::new(DIR).join("svc.sock");
    let _ = std::fs::remove_file(&socket);
    let mut node = Running(cmd(tag, &socket, &["node"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());

    let deadline = Instant::now() + Duration::from_secs(10);
    let out = loop {
        let out = status(tag, &socket);
        if out.status.success() {
            break out;
        }
        assert!(node.0.try_wait().unwrap().is_none(), "node exited early");
        assert!(Instant::now() < deadline, "status never worked: {}", String::from_utf8_lossy(&out.stderr));
        sleep(Duration::from_millis(100));
    };
    let st: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(st["key"].is_string(), "{st}");
    assert!(socket.exists());
    let in_home: Vec<_> = std::fs::read_dir(&home).unwrap().filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".sock")).collect();
    assert!(in_home.is_empty(), "a socket was also made in the home folder");

    let killed = Command::new("kill").args(["-TERM", &node.0.id().to_string()]).status().unwrap();
    assert!(killed.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(code) = node.0.try_wait().unwrap() {
            break code;
        }
        assert!(Instant::now() < deadline, "node did not exit after SIGTERM");
        sleep(Duration::from_millis(50));
    };
    assert!(code.success(), "node exited with {code}");
    assert!(!socket.exists(), "socket left behind");
    assert!(home.join("courier.db").exists(), "store not kept");
    assert!(!home.join("node.lock").exists(), "lock left behind");
}

#[test]
fn no_autostart_fails_fast_and_names_the_socket() {
    let tag = "noauto";
    home(tag);
    let socket = Path::new(DIR).join("noauto.sock");
    let _ = std::fs::remove_file(&socket);
    let started = Instant::now();
    let out = status(tag, &socket);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "status succeeded without a node");
    assert!(started.elapsed() < Duration::from_secs(5), "took {:?}", started.elapsed());
    assert!(err.contains(&socket.display().to_string()) && err.contains("start the agentcourier service"), "{err}");
    // No node was spawned in the background either.
    sleep(Duration::from_millis(500));
    assert!(!socket.exists());
}

#[test]
fn relative_socket_path_is_refused() {
    let tag = "relsock";
    home(tag);
    let out = cmd(tag, Path::new("rel.sock"), &["status"]).output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("absolute"), "{err}");
}

#[test]
fn service_install_gives_the_node_this_shells_path() {
    let tag = "svcpath";
    home(tag);
    let user_home = Path::new(DIR).join("svcpath-user");
    let _ = std::fs::remove_dir_all(&user_home);
    std::fs::create_dir_all(&user_home).unwrap();
    let path = "/opt/clients 1/bin:/usr/bin:/bin";
    let out = cmd(tag, &Path::new(DIR).join("svcpath.sock"), &["service", "install", "--dry-run"]).env("HOME", &user_home).env("PATH", path).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let want = if cfg!(target_os = "macos") { format!("<key>PATH</key><string>{path}</string>") } else { format!("\nEnvironment=\"PATH={path}\"\n") };
    assert!(text.contains(&want), "{text}");
    // A dry run writes nothing.
    assert_eq!(std::fs::read_dir(&user_home).unwrap().count(), 0);
}
