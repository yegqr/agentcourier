//! A relay deployed as a systemd service: its key comes only as a credential, and an admin over SSH, who never has
//! the credential, still invites and manages members from the public key the relay writes at start.
mod common;

use common::{DIR, Node, free_ports, poll, secs};
use data_encoding::BASE32_NOPAD;
use std::net::TcpStream;
use std::path::Path;
use std::process::Stdio;

#[test]
fn admin_invites_with_only_the_public_key_of_a_credential_relay() {
    let home = Node::create("rdep-relay", "relay", "");
    let creds = Path::new(DIR).join("rdep-creds");
    let _ = std::fs::remove_dir_all(&creds);
    std::fs::create_dir_all(&creds).unwrap();
    let out = home.command(&["keygen", creds.join("agentcourier-key").to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let public = String::from_utf8(out.stdout).unwrap().trim().to_string();

    let [tcp, ws] = free_ports();
    let log = std::fs::File::create(home.home_dir().join("relay.log")).unwrap();
    let mut relay = home
        .command(&["relay", "serve", "--listen", &format!("127.0.0.1:{tcp}"), "--ws", &format!("127.0.0.1:{ws}")])
        .env("CREDENTIALS_DIRECTORY", &creds)
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let relay_log = || std::fs::read_to_string(home.home_dir().join("relay.log")).unwrap_or_default();
    assert!(poll(secs(10), || TcpStream::connect(("127.0.0.1", ws)).is_ok()), "relay did not start: {}", relay_log());
    let written = std::fs::read_to_string(home.home_dir().join("relay.pub")).unwrap();
    assert_eq!(written.trim(), public);

    // The admin: same home, no credential.
    let admin = |args: &[&str]| {
        let out = home.command(args).env_remove("CREDENTIALS_DIRECTORY").output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    };
    let url = format!("ws://127.0.0.1:{ws}/relay");
    // An invite code for `name` and the relay key it carries.
    let invite = |name: &str| {
        let text = admin(&["relay", "invite", name, &url]);
        let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-relay-")).unwrap_or_else(|| panic!("no code in {text}")).to_string();
        let body = code.strip_prefix("agentcourier-relay-").unwrap().split_once('@').unwrap().0;
        let bytes = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).unwrap();
        (code, BASE32_NOPAD.encode(&bytes[..32]).to_ascii_lowercase())
    };
    let (code, key) = invite("a");
    assert_eq!(key, public);
    assert!(!home.home_dir().join("key").exists(), "an admin command made a key file");

    // The code pins the credential key, so the join handshake succeeds only if it is the relay's real key.
    let a = Node::new("rdep-a", "a", "");
    let out = a.run(&["relay", "join", &code]);
    assert!(out.contains(&url), "{out}");
    assert!(admin(&["relay", "members"]).contains(&a.id()));
    assert!(admin(&["relay", "remove", "a"]).contains("removed a"));
    assert!(!admin(&["relay", "members"]).contains(&a.id()));
    assert!(!home.home_dir().join("key").exists());

    // A stray key file in the relay home, say from `agentcourier id` run there, does not change the key codes carry.
    let out = home.command(&["keygen", home.home_dir().join("key").to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
    assert_eq!(invite("b").1, public);

    let _ = relay.kill();
    let _ = relay.wait();
    let _ = std::fs::remove_dir_all(&creds);
}

/// A relay that uses the key file in its home writes relay.pub at start, so a stale one never reaches invite codes.
#[test]
fn a_relay_with_a_home_key_rewrites_a_stale_public_key() {
    let home = Node::create("rdep-home", "relay", "");
    let stale = home.command(&["keygen", home.home_dir().join("old-key").to_str().unwrap()]).output().unwrap();
    assert!(stale.status.success());
    std::fs::write(home.home_dir().join("relay.pub"), &stale.stdout).unwrap();
    let id = home.id();
    let [tcp, ws] = free_ports();
    let mut relay = home
        .command(&["relay", "serve", "--listen", &format!("127.0.0.1:{tcp}"), "--ws", &format!("127.0.0.1:{ws}")])
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(poll(secs(10), || TcpStream::connect(("127.0.0.1", ws)).is_ok()), "relay did not start");
    assert_eq!(std::fs::read_to_string(home.home_dir().join("relay.pub")).unwrap().trim(), id);
    let out = home.command(&["relay", "invite", "a", &format!("ws://127.0.0.1:{ws}/relay")]).env_remove("CREDENTIALS_DIRECTORY").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let code = text.split_whitespace().find(|w| w.starts_with("agentcourier-relay-")).unwrap_or_else(|| panic!("no code in {text}"));
    let body = code.strip_prefix("agentcourier-relay-").unwrap().split_once('@').unwrap().0;
    let bytes = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).unwrap();
    assert_eq!(BASE32_NOPAD.encode(&bytes[..32]).to_ascii_lowercase(), id);
    let _ = relay.kill();
    let _ = relay.wait();
}
