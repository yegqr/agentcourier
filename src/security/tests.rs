use super::key::{CREDENTIAL, KEY_FILE, load_key_from};
use super::*;
use std::path::PathBuf;

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let p = std::env::temp_dir().join(format!("agentcourier-security-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn parsed(section: &str) -> SecuritySettings {
    toml::from_str::<crate::config::Config>(&format!("[security]\n{section}")).unwrap().security
}

#[test]
fn settings_are_off_by_default_and_parse_from_config() {
    let cfg: crate::config::Config = toml::from_str("").unwrap();
    assert_eq!(cfg.security, SecuritySettings::default());
    assert_eq!(cfg.security.effective(), Effective::default());
    assert!(!toml::to_string(&cfg).unwrap().contains("security"), "an unchanged config stays as it was");

    let s = parsed("store_encryption = true\naudit_chain = true\n");
    assert!(s.effective().store_encryption && s.effective().audit_chain);
    assert!(s.summary().starts_with("profile default, store encryption on, audit chain on"), "{}", s.summary());
    assert!(toml::from_str::<crate::config::Config>("[security]\nencrypt = true\n").is_err());
    assert!(toml::from_str::<crate::config::Config>("[security]\nprofile = \"paranoid\"\n").is_err());
}

#[test]
fn link_settings_are_off_by_default_and_parse() {
    let off = SecuritySettings::default().effective();
    assert!(!off.rekey && !off.padding && !off.require_verified);
    let s = parsed("rekey = true\npadding = true\nrequire_verified = true\n");
    let e = s.effective();
    assert!(e.rekey && e.padding && e.require_verified);
    assert!(s.summary().contains("rekey on, padding on, require verified on"), "{}", s.summary());
}

#[test]
fn profiles_set_every_flag() {
    let hardened = Effective { store_encryption: true, audit_chain: true, pq_auth: PqAuth::Prefer, rekey: true, padding: true, require_verified: false };
    assert_eq!(parsed("profile = \"hardened\"\n").effective(), hardened);
    let strict = Effective { pq_auth: PqAuth::Require, require_verified: true, ..hardened };
    assert_eq!(parsed("profile = \"strict\"\n").effective(), strict);
    assert_eq!(parsed("profile = \"default\"\n").effective(), Effective::default());
    assert_eq!(Profile::parse("strict"), Some(Profile::Strict));
    assert_eq!(Profile::parse("Strict"), None);
}

#[test]
fn a_flag_overrides_its_profile_and_says_so() {
    let s = parsed("profile = \"strict\"\npadding = false\npq_auth = \"prefer\"\n");
    let e = s.effective();
    assert!(!e.padding && e.pq_auth == PqAuth::Prefer && e.rekey && e.require_verified);
    let flags = s.flags();
    let get = |n: &str| flags.iter().find(|f| f.name == n).unwrap();
    assert!(get("padding").overridden && get("padding").value == "off" && !get("padding").restart);
    assert!(!get("rekey").overridden && get("rekey").value == "on");
    assert!(get("pq_auth").overridden && get("pq_auth").restart);
    // Overrides are written back, flags taken from the profile are not.
    let text = toml::to_string(&s).unwrap();
    assert!(text.contains("profile = \"strict\"") && text.contains("padding = false") && !text.contains("rekey"), "{text}");
    let mut s = s;
    s.set_profile(Profile::Default);
    assert!(!s.effective().rekey && s.effective().pq_auth == PqAuth::Prefer);
}

#[test]
fn a_config_from_before_profiles_means_the_same() {
    // The previous version wrote every flag once any was on.
    let old = "store_encryption = true\naudit_chain = false\npq_auth = \"off\"\nrekey = true\npadding = false\nrequire_verified = false\n";
    let mut s = parsed(old);
    let want = Effective { store_encryption: true, rekey: true, ..Effective::default() };
    assert_eq!(s.effective(), want);
    // Its repeated defaults were no choice, so a profile chosen later turns them on.
    s.set_profile(Profile::Hardened);
    assert_eq!(s.effective(), Profile::Hardened.settings());
    // With a profile written, an explicit off is an override.
    assert!(!parsed("profile = \"hardened\"\naudit_chain = false\n").effective().audit_chain);
}

#[test]
fn restart_is_needed_only_for_store_and_pq() {
    let (off, hardened) = (Effective::default(), Profile::Hardened.settings());
    assert_eq!(off.restart_needed(&hardened), ["store_encryption", "audit_chain", "pq_auth"]);
    assert!(off.restart_needed(&Effective { rekey: true, padding: true, require_verified: true, ..off }).is_empty());
}

#[test]
fn sealed_value_opens_only_with_its_key_and_place() {
    let k = Key::random().unwrap();
    let sealed = k.seal(b"here", b"secret text").unwrap();
    assert_eq!(sealed[0], 1);
    assert!(!sealed.windows(6).any(|w| w == b"secret"));
    assert_eq!(k.open(b"here", &sealed).unwrap(), b"secret text");
    assert!(k.open(b"there", &sealed).is_none());
    assert!(Key::random().unwrap().open(b"here", &sealed).is_none());
    let mut bad = sealed.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(k.open(b"here", &bad).is_none());
    assert!(k.open(b"here", &sealed[..10]).is_none());
    assert_ne!(k.seal(b"here", b"secret text").unwrap(), sealed, "each value gets its own nonce");
}

#[test]
fn key_file_is_created_private_and_reused() {
    let home = TempDir::new("create");
    assert!(load_key_from(None, &home.0, false).unwrap().is_none());
    let k = load_key_from(None, &home.0, true).unwrap().unwrap();
    let path = home.0.join(KEY_FILE);
    assert_eq!(std::fs::read(&path).unwrap().len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let again = load_key_from(None, &home.0, true).unwrap().unwrap();
    let sealed = k.seal(b"a", b"x").unwrap();
    assert_eq!(again.open(b"a", &sealed).unwrap(), b"x");
}

#[cfg(unix)]
#[test]
fn key_file_readable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let home = TempDir::new("loose");
    let path = home.0.join(KEY_FILE);
    std::fs::write(&path, [7u8; 32]).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_key_from(None, &home.0, true).err().unwrap();
    assert!(err.to_string().contains("group or others"), "{err:#}");
}

#[test]
fn credential_wins_over_key_file_and_must_be_32_bytes() {
    let home = TempDir::new("cred-home");
    let creds = TempDir::new("cred-dir");
    std::fs::write(creds.0.join(CREDENTIAL), [9u8; 32]).unwrap();
    let k = load_key_from(Some(&creds.0), &home.0, true).unwrap().unwrap();
    assert!(!home.0.join(KEY_FILE).exists(), "no key file when a credential is given");
    let sealed = Key::from_bytes(&[9u8; 32]).unwrap().seal(b"a", b"x").unwrap();
    assert_eq!(k.open(b"a", &sealed).unwrap(), b"x");

    std::fs::write(creds.0.join(CREDENTIAL), b"short").unwrap();
    assert!(load_key_from(Some(&creds.0), &home.0, true).is_err());
    // A credential folder without our credential falls back to the key file.
    std::fs::remove_file(creds.0.join(CREDENTIAL)).unwrap();
    assert!(load_key_from(Some(&creds.0), &home.0, false).unwrap().is_none());
}

#[test]
fn pq_proof_binds_session_and_sender() {
    let k = PqKey::from_seed(&[5; 32]);
    let (hh, me) = ([1u8; 32], [2u8; 32]);
    let sig = k.sign(&hh, &me);
    assert!(pq_verify(k.public(), &sig, &hh, &me));
    // A proof from another session (another handshake hash) is refused, as is one claimed by another machine.
    assert!(!pq_verify(k.public(), &sig, &[3u8; 32], &me));
    assert!(!pq_verify(k.public(), &sig, &hh, &[4u8; 32]));
    // Another key, or garbage, never passes.
    assert!(!pq_verify(PqKey::from_seed(&[6; 32]).public(), &sig, &hh, &me));
    assert!(!pq_verify(k.public(), &sig[1..], &hh, &me));
    assert!(!pq_verify(&k.public()[1..], &sig, &hh, &me));
    assert_eq!(PqKey::from_seed(&[5; 32]).public(), k.public());
}

#[test]
fn pq_key_created_only_on_request() {
    assert_eq!(parsed("pq_auth = \"require\"\n").effective().pq_auth, PqAuth::Require);
    assert_eq!(SecuritySettings::default().effective().pq_auth, PqAuth::Off);
    let home = TempDir::new("pq");
    assert!(pq::load_pq_key_from(None, &home.0, false).unwrap().is_none());
    assert!(!home.0.join(pq::PQ_KEY_FILE).exists());
    let k = pq::load_pq_key_from(None, &home.0, true).unwrap().unwrap();
    let again = pq::load_pq_key_from(None, &home.0, false).unwrap().unwrap();
    assert_eq!(k.public(), again.public());
    assert_eq!(fingerprint(k.public()).len(), 32);
}
