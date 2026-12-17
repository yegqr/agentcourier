use anyhow::{Context, Result, anyhow, bail};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)) && !s.bytes().all(|b| b == b'.')
}

pub fn home() -> PathBuf {
    if let Some(h) = std::env::var_os("AGENTCOURIER_HOME") {
        return h.into();
    }
    let base = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_else(|| ".".into());
    PathBuf::from(base).join(".agentcourier")
}

pub fn hostname() -> String {
    let h = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .or_else(|| std::process::Command::new("hostname").output().ok().and_then(|o| String::from_utf8(o.stdout).ok()))
        .unwrap_or_default();
    let h: String = h.trim().chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect();
    if h.is_empty() { "localhost".into() } else { h }
}

pub const LOCK_FRESH_SECS: u64 = 30;

/// On clusters the home folder is shared between login nodes; only one node may own it.
/// Returns the other host if its node is alive (heartbeat younger than LOCK_FRESH_SECS).
pub fn node_elsewhere() -> Option<String> {
    let s = fs::read_to_string(home().join("node.lock")).ok()?;
    let mut it = s.split_whitespace();
    let (host, ts) = (it.next()?.to_string(), it.next()?.parse::<u64>().ok()?);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    (host != hostname() && now.saturating_sub(ts) < LOCK_FRESH_SECS).then_some(host)
}

pub fn write_lock() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = write_private(&home().join("node.lock"), format!("{} {now} {}\n", hostname(), std::process::id()).as_bytes());
}

/// The local control socket: AGENTCOURIER_SOCKET when set (a service puts it outside the home), else one per host in the home.
#[cfg(unix)]
pub fn socket_path() -> Result<PathBuf> {
    socket_path_from(std::env::var_os("AGENTCOURIER_SOCKET"), &home())
}

#[cfg(unix)]
fn socket_path_from(env: Option<std::ffi::OsString>, home: &Path) -> Result<PathBuf> {
    match env.map(PathBuf::from) {
        Some(p) if p.is_absolute() => Ok(p),
        Some(p) => bail!("AGENTCOURIER_SOCKET must be an absolute path, got {}", p.display()),
        None => Ok(home.join(format!("node-{}.sock", hostname()))),
    }
}

#[cfg(unix)]
fn euid() -> u32 {
    unsafe extern "C" {
        safe fn geteuid() -> u32;
    }
    geteuid()
}

/// Moves data from the project's former names (~/.agentwire, ~/.agora) once, keeping keys and pairings.
fn migrate_old_home(h: &Path) -> Result<()> {
    if std::env::var_os("AGENTCOURIER_HOME").is_some() {
        return Ok(());
    }
    let Some(parent) = h.parent() else { return Ok(()) };
    for old in [parent.join(".agentwire"), parent.join(".agora")] {
        if !old.join("key").is_file() {
            continue;
        }
        stop_old_node(&old);
        let mut moved = fs::rename(&old, h);
        for _ in 0..20 {
            if moved.is_ok() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
            moved = fs::rename(&old, h);
        }
        // Starting with a fresh key instead would silently lose every pairing.
        moved.map_err(|e| anyhow!("could not move {} to {} ({e}); stop the old version (agentwire stop) and try again", old.display(), h.display()))?;
        eprintln!("agentcourier: moved {} to {}", old.display(), h.display());
        return Ok(());
    }
    Ok(())
}

/// A node of the former version would keep the peer port and its files open.
fn stop_old_node(old: &Path) {
    let Ok(s) = fs::read_to_string(old.join("node.lock")) else { return };
    let mut it = s.split_whitespace();
    let (Some(host), Some(ts), Some(pid)) = (it.next(), it.next().and_then(|t| t.parse::<u64>().ok()), it.next()) else { return };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    // Only a fresh heartbeat proves the pid is still that node and not a reused number.
    let Ok(pid) = pid.parse::<u32>() else { return };
    if host != hostname() || now.saturating_sub(ts) >= LOCK_FRESH_SECS || pid <= 1 || pid == std::process::id() {
        return;
    }
    let pid = pid.to_string();
    let mut c = if cfg!(windows) {
        let mut c = std::process::Command::new("taskkill");
        c.args(["/PID", &pid, "/F"]);
        c
    } else {
        let mut c = std::process::Command::new("kill");
        c.arg(&pid);
        c
    };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000);
    }
    if c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status().is_ok_and(|s| s.success()) {
        eprintln!("agentcourier: stopped the old agentwire node (pid {pid})");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

pub fn ensure_home() -> Result<PathBuf> {
    let h = home();
    if !h.exists() {
        migrate_old_home(&h)?;
    }
    let created = !h.exists();
    make_private_dir(&h)?;
    if created {
        harden_home();
    }
    Ok(h)
}

/// Creates `dir` with mode 0700, or narrows an existing one to 0700 when this user owns it.
/// A folder owned by someone else (a service home this user may only use) is left as it is.
fn make_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        let mut b = fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if fs::metadata(dir)?.uid() == euid() {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).with_context(|| format!("chmod {}", dir.display()))?;
        }
    }
    Ok(())
}

/// Restricts the agentcourier home to the current user and SYSTEM (Windows ACL; Unix uses 0700/0600 modes).
pub fn harden_home() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let (Ok(dom), Ok(user)) = (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) else { return };
        let icacls = |args: &[&std::ffi::OsStr]| {
            std::process::Command::new("icacls")
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(0x0800_0000)
                .status()
                .is_ok_and(|s| s.success())
        };
        let h = home();
        let me = format!("{dom}\\{user}:(OI)(CI)F");
        // Grant before cutting inheritance so a failed grant can never lock the owner out.
        if !icacls(&[h.as_os_str(), "/grant:r".as_ref(), me.as_ref(), "/grant:r".as_ref(), "*S-1-5-18:(OI)(CI)F".as_ref(), "/Q".as_ref()]) {
            return;
        }
        if icacls(&[h.as_os_str(), "/inheritance:r".as_ref(), "/Q".as_ref()]) {
            let _ = icacls(&[h.join("*").as_os_str(), "/reset".as_ref(), "/T".as_ref(), "/C".as_ref(), "/Q".as_ref()]);
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Address for encrypted peer connections.
    pub listen: String,
    /// Local control port (Windows only; Unix uses a socket in the agentcourier home).
    pub ipc_port: u16,
    /// Legacy wake command, started when a message waits for an agent that is not running. Never receives message text.
    /// Unsafe: any sender can trigger it for any agent name, with no limits, timeout or record, and it inherits the
    /// node's environment. Use `[[wake_rule]]` instead.
    pub wake: Vec<String>,
    /// Display name shown to paired machines (self-declared). Empty = OS user name.
    pub owner: String,
    /// Desktop notification when a message or file arrives (sender name only).
    pub notify: bool,
    /// Days to keep delivered messages and the event log; 0 keeps them forever.
    pub history_days: u32,
    pub guard: GuardCfg,
    pub files: FilesCfg,
    /// A relay this machine joined; peers with addr = "relay" are reached through it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay: Option<crate::net::relay::RelayLink>,
    pub peer: Vec<Peer>,
    #[serde(default, skip_serializing_if = "crate::security::SecuritySettings::is_default")]
    pub security: crate::security::SecuritySettings,
    /// Agents that may be woken when a message waits for them, by whom, and how.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub wake_rule: Vec<crate::wake::WakeRule>,
    #[serde(skip_serializing_if = "is_default_limits")]
    pub wake_limits: crate::wake::WakeLimits,
    /// Warnings found while loading, for the node to log.
    #[serde(skip)]
    warnings: Vec<String>,
}

fn is_default_limits(l: &crate::wake::WakeLimits) -> bool {
    *l == crate::wake::WakeLimits::default()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7312".into(),
            ipc_port: 7313,
            wake: vec![],
            owner: String::new(),
            notify: true,
            history_days: 30,
            guard: GuardCfg::default(),
            files: FilesCfg::default(),
            relay: None,
            peer: vec![],
            security: Default::default(),
            wake_rule: vec![],
            wake_limits: Default::default(),
            warnings: vec![],
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub name: String,
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
    /// Whether files may be exchanged with this peer.
    #[serde(default = "yes")]
    pub files: bool,
    /// The ML-DSA-65 public key (base64) this machine proved on its first pq-checked link; later links must
    /// prove the same one. Dropped with the machine; a new pairing starts without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_key: Option<String>,
    /// Both owners compared the safety code (`agentcourier verify`) and confirmed it. Cleared when the key changes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verified: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct FilesCfg {
    pub enabled: bool,
    pub max_bytes: u64,
    pub quota_bytes: u64,
    pub allow_executables: bool,
    /// Require a clean malware scan for every received file, including text and data.
    pub require_scan: bool,
    /// Also refuse to send files containing personal data (secrets are always refused).
    pub block_pii: bool,
    /// Scanner command with {} for the path; empty = auto (Defender, clamdscan, clamscan); ["off"] = none.
    pub scanner: Vec<String>,
}

impl Default for FilesCfg {
    fn default() -> Self {
        Self { enabled: true, max_bytes: 50 << 30, quota_bytes: 100 << 30, allow_executables: false, require_scan: false, block_pii: false, scanner: vec![] }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct GuardCfg {
    pub redact: bool,
    pub redact_ip: bool,
    pub max_bytes: usize,
    pub per_minute: u32,
}

impl Default for GuardCfg {
    fn default() -> Self {
        Self { redact: true, redact_ip: false, max_bytes: 128 * 1024, per_minute: 120 }
    }
}

impl Config {
    pub fn peer_by_key(&self, key: &[u8; 32]) -> Option<&Peer> {
        self.peer.iter().find(|p| decode_key(&p.key).is_ok_and(|k| &k == key))
    }
    pub fn peer(&self, name: &str) -> Option<&Peer> {
        self.peer.iter().find(|p| p.name == name)
    }

    /// Warnings from loading the config (wake settings), for the node to log.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Checks what a parsed config file may not contain; keeps warnings for `warnings()`.
    fn check(&mut self, path: &Path) -> Result<()> {
        for p in &self.peer {
            if !valid_name(&p.name) {
                bail!("invalid peer name {:?}", p.name);
            }
            decode_key(&p.key).with_context(|| format!("peer {}", p.name))?;
        }
        let (errors, mut warnings) = crate::wake::validate(&self.wake_rule, &self.wake_limits);
        if !errors.is_empty() {
            bail!("invalid wake settings in {}: {}", path.display(), errors.join("; "));
        }
        if !self.wake.is_empty() {
            warnings.push("wake: the legacy wake command lets any sender start it for any agent; use [[wake_rule]] instead".into());
        }
        self.warnings = warnings;
        Ok(())
    }
}

pub fn load() -> Result<Config> {
    let path = home().join("config.toml");
    match fs::read_to_string(&path) {
        Ok(s) => {
            let mut c: Config = toml::from_str(&s).with_context(|| format!("parse {}", path.display()))?;
            // A config that fails the checks is never rewritten.
            c.check(&path)?;
            // Versions before 2.3 wrote their file limits into every config, so these exact values were defaults, not
            // choices. They move to the new defaults once; a value set later is kept.
            let marker = home().join("limits-2.3");
            if !marker.exists() {
                let old = (c.files.max_bytes, c.files.quota_bytes);
                if c.files.max_bytes == 64 << 20 {
                    c.files.max_bytes = FilesCfg::default().max_bytes;
                }
                if c.files.quota_bytes == 1 << 30 {
                    c.files.quota_bytes = FilesCfg::default().quota_bytes;
                }
                if old != (c.files.max_bytes, c.files.quota_bytes) {
                    save(&c)?;
                }
                let _ = write_private(&marker, b"");
            }
            Ok(c)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(e) => Err(e.into()),
    }
}

/// Adds a wake rule to config.toml after the checks of a load; returns the load warnings.
pub fn add_wake_rule(rule: crate::wake::WakeRule) -> Result<Vec<String>> {
    let mut c = load()?;
    if c.wake_rule.iter().any(|r| r.agent == rule.agent) {
        bail!("{} already has a wake rule; remove it first with: agentcourier wake remove {}", rule.agent, rule.agent);
    }
    c.wake_rule.push(rule);
    c.check(&home().join("config.toml"))?;
    save(&c)?;
    Ok(c.warnings)
}

/// Removes the wake rule of `agent` from config.toml; false when it had none.
pub fn remove_wake_rule(agent: &str) -> Result<bool> {
    let mut c = load()?;
    let before = c.wake_rule.len();
    c.wake_rule.retain(|r| r.agent != agent);
    if c.wake_rule.len() == before {
        return Ok(false);
    }
    save(&c)?;
    Ok(true)
}

pub fn save(c: &Config) -> Result<()> {
    let dir = ensure_home()?;
    let body = toml::to_string(c)?;
    let tmp = dir.join("config.toml.tmp");
    write_private(&tmp, format!("# agentcourier configuration (rewritten by agentcourier commands)\n{body}").as_bytes())?;
    fs::rename(&tmp, dir.join("config.toml"))?;
    Ok(())
}

/// Opens a file for appending, readable only by the owner.
pub fn open_private_append(path: &Path) -> std::io::Result<fs::File> {
    let mut o = fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)
}

pub fn encode_key(k: &[u8]) -> String {
    BASE32_NOPAD.encode(k).to_ascii_lowercase()
}

pub fn decode_key(s: &str) -> Result<[u8; 32]> {
    let v = BASE32_NOPAD.decode(s.trim().to_ascii_uppercase().as_bytes()).map_err(|_| anyhow!("malformed key"))?;
    v.try_into().map_err(|_| anyhow!("key must be 32 bytes"))
}

pub struct Identity {
    pub secret: [u8; 32],
    pub public: [u8; 32],
}

/// Name of the systemd credential (LoadCredentialEncrypted=) that holds the key of a node run as a service.
pub const KEY_CREDENTIAL: &str = "agentcourier-key";

/// The folder where systemd puts the credentials of a service (LoadCredentialEncrypted=), when run as one.
pub fn credentials_dir() -> Option<PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from)
}

pub fn identity() -> Result<Identity> {
    let home = ensure_home()?;
    identity_in(&home, credentials_dir().as_deref())
}

/// Under systemd the key comes from the credentials folder and is never written to disk; otherwise from `home`/key,
/// created on first use.
fn identity_in(home: &Path, credentials: Option<&Path>) -> Result<Identity> {
    if let Some(dir) = credentials {
        let path = dir.join(KEY_CREDENTIAL);
        let s = fs::read_to_string(&path)
            .with_context(|| format!("CREDENTIALS_DIRECTORY is set but has no {KEY_CREDENTIAL}; add LoadCredentialEncrypted={KEY_CREDENTIAL}:<file> to the service"))?;
        return parse_key(&s, &path);
    }
    let path = home.join("key");
    if let Ok(s) = fs::read_to_string(&path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if fs::metadata(&path)?.permissions().mode() & 0o077 != 0 {
                bail!("{} is readable by other users; run: chmod 600 {}", path.display(), path.display());
            }
        }
        return parse_key(&s, &path);
    }
    keygen(&path)
}

/// The key file format: secret and public key, one lowercase hex line each.
fn parse_key(s: &str, path: &Path) -> Result<Identity> {
    let mut it = s.lines().map(|l| HEXLOWER.decode(l.trim().as_bytes()));
    let (Some(Ok(sk)), Some(Ok(pk))) = (it.next(), it.next()) else { bail!("corrupt key file {}", path.display()) };
    Ok(Identity { secret: sk.try_into().map_err(|_| anyhow!("corrupt key"))?, public: pk.try_into().map_err(|_| anyhow!("corrupt key"))? })
}

/// Writes a fresh identity key file readable only by the owner; never replaces an existing file.
pub fn keygen(path: &Path) -> Result<Identity> {
    let kp = snow::Builder::new(crate::net::wire::PATTERN.parse()?).generate_keypair().map_err(|e| anyhow!("keygen: {e:?}"))?;
    let mut o = fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => anyhow!("{} already exists; a key is never overwritten", path.display()),
        _ => anyhow!("create {}: {e}", path.display()),
    })?;
    let body = format!("{}\n{}\n", HEXLOWER.encode(&kp.private), HEXLOWER.encode(&kp.public));
    f.write_all(body.as_bytes())?;
    parse_key(&body, path)
}

pub fn ipc_token() -> Result<String> {
    let path = ensure_home()?.join("ipc.token");
    if let Ok(t) = fs::read_to_string(&path) {
        // A non-hex token would turn into an empty, publicly known MAC key.
        if t.trim().len() == 64 && HEXLOWER.decode(t.trim().as_bytes()).is_ok() {
            return Ok(t.trim().to_string());
        }
    }
    let t = random_hex(32);
    write_private(&path, t.as_bytes())?;
    Ok(t)
}

pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS random generator unavailable");
    HEXLOWER.encode(&b)
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(data)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("agentcourier-config-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn socket_path_comes_from_env_when_absolute() {
        let home = Path::new("/h");
        assert_eq!(socket_path_from(None, home).unwrap(), home.join(format!("node-{}.sock", hostname())));
        assert_eq!(socket_path_from(Some("/run/ac/node.sock".into()), home).unwrap(), Path::new("/run/ac/node.sock"));
        let err = socket_path_from(Some("rel/node.sock".into()), home).unwrap_err().to_string();
        assert!(err.contains("absolute"), "{err}");
    }

    #[test]
    fn home_is_created_private_and_narrowed_when_owned() {
        let d = scratch("home");
        let fresh = d.join("a").join("home");
        make_private_dir(&fresh).unwrap();
        assert_eq!(mode(&fresh), 0o700);
        let open = d.join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o755)).unwrap();
        make_private_dir(&open).unwrap();
        assert_eq!(mode(&open), 0o700);
        // A folder of another user is used as it is, never changed (root owns everything it could test with).
        if euid() != 0 {
            let before = mode(Path::new("/"));
            make_private_dir(Path::new("/")).unwrap();
            assert_eq!(mode(Path::new("/")), before);
        }
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn keygen_writes_a_private_file_once() {
        let d = scratch("keygen");
        let path = d.join("key");
        let id = keygen(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        let again = identity_in(&d, None).unwrap();
        assert_eq!((again.public, again.secret), (id.public, id.secret));
        let err = keygen(&path).err().unwrap().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(identity_in(&d, None).unwrap().public, id.public);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn identity_from_credentials_never_writes_a_key() {
        let d = scratch("creds");
        let (home, creds) = (d.join("home"), d.join("creds"));
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&creds).unwrap();
        let err = identity_in(&home, Some(&creds)).err().unwrap().to_string();
        assert!(err.contains(KEY_CREDENTIAL), "{err}");
        let id = keygen(&creds.join(KEY_CREDENTIAL)).unwrap();
        assert_eq!(identity_in(&home, Some(&creds)).unwrap().public, id.public);
        assert!(!home.join("key").exists());
        fs::remove_dir_all(&d).unwrap();
    }

    fn checked(toml_text: &str) -> Result<Config> {
        let mut c: Config = toml::from_str(toml_text)?;
        c.check(Path::new("/h/config.toml"))?;
        Ok(c)
    }

    #[test]
    fn wake_settings_are_validated_at_load() {
        let d = scratch("wake");
        let cwd = d.display();
        let c = checked(&format!(
            "[[wake_rule]]\nagent = \"bot\"\nclient = \"claude\"\ncwd = \"{cwd}\"\nfrom = [\"*\"]\nenv_pass = [\"ANTHROPIC_API_KEY\"]\n\n[wake_limits]\nmax_running_total = 3\n"
        ))
        .unwrap();
        assert_eq!((c.wake_rule.len(), c.wake_rule[0].env_pass.as_slice(), c.wake_limits.max_running_total), (1, ["ANTHROPIC_API_KEY".to_string()].as_slice(), 3));
        assert_eq!(c.warnings().len(), 1, "{:?}", c.warnings());
        assert!(c.warnings()[0].contains("from \"*\""));
        // Saved and loaded again, nothing changes; default limits are not written.
        let back = toml::to_string(&c).unwrap();
        assert!(back.contains("[[wake_rule]]") && back.contains("[wake_limits]"), "{back}");
        assert!(!toml::to_string(&Config::default()).unwrap().contains("wake_"));

        let bad = |rule: &str| checked(&format!("[[wake_rule]]\nagent = \"bot\"\ncwd = \"{cwd}\"\nfrom = [\"alice\"]\n{rule}")).err().map(|e| e.to_string());
        let e = bad("client = \"codex\"\ntimeout_secs = 1\n").unwrap();
        assert!(e.contains("/h/config.toml") && e.contains("wake_rule \"bot\": timeout_secs = 1"), "{e}");
        assert!(bad("client = \"custom\"\n").unwrap().contains("client custom needs command"));
        assert!(bad("client = \"codex\"\nenv_pass = [\"AGENTCOURIER_HOME\"]\n").unwrap().contains("env_pass"));
        assert!(bad("client = \"codex\"\nenv_pass = [\"A B\"]\n").unwrap().contains("env_pass"));
        assert!(bad("client = \"codex\"\nshell = true\n").unwrap().contains("unknown field"));
        assert!(bad("client = \"codex\"\n").is_none());
        let e = checked("[wake_limits]\nmax_running_total = 0\n").err().unwrap().to_string();
        assert!(e.contains("wake_limits: max_running_total = 0"), "{e}");

        let legacy = checked("wake = [\"/bin/true\"]\n").unwrap();
        assert_eq!(legacy.wake, ["/bin/true"]);
        assert!(legacy.warnings()[0].contains("legacy"));
        fs::remove_dir_all(&d).unwrap();
    }
}
