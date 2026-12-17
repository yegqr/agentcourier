//! systemd user unit at ~/.config/systemd/user/agentcourier.service.
use super::{MARK, Service, argv, text};
use std::path::Path;

const UNIT: &str = "agentcourier.service";

pub(super) fn service(home: &Path, exe: &Path, ac_home: Option<&Path>, path: Option<&str>) -> Service {
    let ctl = |args: &[&str]| argv(&[&["systemctl", "--user"], args].concat());
    Service {
        path: home.join(".config/systemd/user").join(UNIT),
        content: unit(exe, ac_home, path),
        unload: vec![ctl(&["disable", "--now", UNIT])],
        load: vec![ctl(&["daemon-reload"]), ctl(&["enable", "--now", UNIT])],
        cleanup: vec![ctl(&["daemon-reload"])],
        running: ctl(&["is-active", "--quiet", UNIT]),
    }
}

/// `path` is the installing shell's PATH: the service manager's own has no ~/.local/bin and the like,
/// and wake runs look their client up in it.
fn unit(exe: &Path, ac_home: Option<&Path>, path: Option<&str>) -> String {
    let vars = ac_home.map(|h| ("AGENTCOURIER_HOME", text(h))).into_iter().chain(path.map(|p| ("PATH", p.to_string())));
    let env: String = vars.map(|(k, v)| format!("Environment={}\n", quote(&format!("{k}={v}")))).collect();
    format!(
        "# {MARK}; agentcourier service uninstall removes it.
[Unit]
Description=agentcourier node: encrypted messages between AI agents

[Service]
ExecStart={} node
{env}Restart=on-failure
RestartSec=2
# Limits that work in a user unit without extra privileges. ProtectSystem=, PrivateTmp= and
# ReadWritePaths= are left out: in a user unit they need unprivileged user namespaces, which
# many systems block (Ubuntu 24.04 and later), and then the service would not start at all.
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
SystemCallArchitectures=native

[Install]
WantedBy=default.target
",
        quote(&text(exe)).replace('$', "$$")
    )
}

/// One quoted unit file word; % would start a specifier and a newline would end the line.
fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%").replace('\n', "\\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_runs_the_node_and_restarts_on_failure() {
        let u = unit(Path::new("/home/a b/.local/bin/agentcourier"), None, None);
        assert!(u.starts_with(&format!("# {MARK}")));
        assert!(u.contains("\nExecStart=\"/home/a b/.local/bin/agentcourier\" node\n"));
        assert!(u.contains("\nRestart=on-failure\nRestartSec=2\n"));
        assert!(u.contains("\nNoNewPrivileges=yes\n"));
        assert!(u.contains("\nWantedBy=default.target\n"));
        assert!(!u.contains("Environment="));
    }

    #[test]
    fn unit_escapes_specifiers_and_passes_a_custom_home() {
        let u = unit(Path::new("/opt/100%/$x/agentcourier"), Some(Path::new("/srv/ac \"home\"")), Some("/home/a/.local/bin:/opt/50%:/usr/bin"));
        assert!(u.contains("\nExecStart=\"/opt/100%%/$$x/agentcourier\" node\n"));
        assert!(u.contains("\nEnvironment=\"AGENTCOURIER_HOME=/srv/ac \\\"home\\\"\"\n"));
        // $ means nothing in Environment=, only % does.
        assert!(u.contains("\nEnvironment=\"PATH=/home/a/.local/bin:/opt/50%%:/usr/bin\"\n"));
    }

    #[test]
    fn service_paths_and_commands() {
        let s = service(Path::new("/home/a"), Path::new("/x/agentcourier"), None, None);
        assert_eq!(s.path, Path::new("/home/a/.config/systemd/user/agentcourier.service"));
        assert_eq!(s.load.last().unwrap().join(" "), "systemctl --user enable --now agentcourier.service");
        assert_eq!(s.unload[0].join(" "), "systemctl --user disable --now agentcourier.service");
    }
}
