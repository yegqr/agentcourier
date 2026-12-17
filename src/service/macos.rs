//! launchd agent at ~/Library/LaunchAgents/io.github.agentcourier.node.plist.
use super::{MARK, Service, argv, text};
use std::path::Path;

const LABEL: &str = "io.github.agentcourier.node";

pub(super) fn service(home: &Path, exe: &Path, ac_home: Option<&Path>, env_path: Option<&str>, log_dir: &Path, uid: &str) -> Service {
    let path = home.join("Library/LaunchAgents").join(format!("{LABEL}.plist"));
    let domain = format!("gui/{uid}");
    Service {
        content: plist(exe, ac_home, env_path, &log_dir.join("node.log")),
        unload: vec![argv(&["launchctl", "bootout", &format!("{domain}/{LABEL}")])],
        load: vec![argv(&["launchctl", "bootstrap", &domain, &text(&path)])],
        cleanup: vec![],
        running: argv(&["launchctl", "print", &format!("{domain}/{LABEL}")]),
        path,
    }
}

/// `path` is the installing shell's PATH: launchd's own has no /opt/homebrew/bin or ~/.local/bin,
/// and wake runs look their client up in it.
fn plist(exe: &Path, ac_home: Option<&Path>, path: Option<&str>, log: &Path) -> String {
    let vars: String = ac_home
        .map(|h| ("AGENTCOURIER_HOME", text(h)))
        .into_iter()
        .chain(path.map(|p| ("PATH", p.to_string())))
        .map(|(k, v)| format!("<key>{k}</key><string>{}</string>", esc(&v)))
        .collect();
    let env = if vars.is_empty() { String::new() } else { format!("  <key>EnvironmentVariables</key>\n  <dict>{vars}</dict>\n") };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- {MARK}; agentcourier service uninstall removes it. -->
<plist version="1.0">
<dict>
  <key>Label</key><string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array><string>{}</string><string>node</string></array>
{env}  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key>
  <dict><key>SuccessfulExit</key><false/></dict>
  <key>StandardErrorPath</key><string>{}</string>
</dict>
</plist>
"#,
        esc(&text(exe)),
        esc(&text(log))
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn plist_runs_the_node_at_login_and_is_well_formed_xml() {
        let p = plist(
            Path::new("/Users/a&b/.local/bin/agentcourier"),
            Some(Path::new("/Users/a&b/ac")),
            Some("/opt/homebrew/bin:/Users/a&b/.local/bin:/usr/bin"),
            Path::new("/Users/a&b/.agentcourier/node.log"),
        );
        assert!(p.contains("<array><string>/Users/a&amp;b/.local/bin/agentcourier</string><string>node</string></array>"));
        assert!(p.contains("<key>RunAtLoad</key><true/>"));
        assert!(p.contains("<key>AGENTCOURIER_HOME</key><string>/Users/a&amp;b/ac</string>"));
        assert!(p.contains("<key>PATH</key><string>/opt/homebrew/bin:/Users/a&amp;b/.local/bin:/usr/bin</string>"));
        assert!(p.contains("<key>StandardErrorPath</key><string>/Users/a&amp;b/.agentcourier/node.log</string>"));
        let file = std::env::temp_dir().join(format!("agentcourier-test-{}.plist", std::process::id()));
        std::fs::write(&file, &p).unwrap();
        // xmllint when present, else Python's parser; neither checks the DTD, only that the XML is well formed.
        let checks = [
            Command::new("xmllint").arg("--noout").arg(&file).status(),
            Command::new("python3").args(["-I", "-c", "import sys, xml.dom.minidom; xml.dom.minidom.parse(sys.argv[1])"]).arg(&file).status(),
        ];
        std::fs::remove_file(&file).unwrap();
        if let Some(st) = checks.into_iter().flatten().next() {
            assert!(st.success(), "plist is not well formed XML:\n{p}");
        }
    }

    #[test]
    fn service_uses_the_gui_domain() {
        let s = service(Path::new("/Users/a"), Path::new("/x/agentcourier"), None, None, Path::new("/Users/a/.agentcourier"), "501");
        assert_eq!(s.path, Path::new("/Users/a/Library/LaunchAgents/io.github.agentcourier.node.plist"));
        assert_eq!(s.load[0].join(" "), "launchctl bootstrap gui/501 /Users/a/Library/LaunchAgents/io.github.agentcourier.node.plist");
        assert!(!s.content.contains("EnvironmentVariables"));
    }
}
