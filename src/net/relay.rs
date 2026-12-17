//! A relay you run yourself, for machines that cannot reach each other directly.
//! Both connect out to it; it forwards end-to-end encrypted bytes between its members only and
//! never sees message content. It learns who talks to whom, when, and how much.
use crate::config::{self, Identity, valid_name};
use crate::node::ct_eq;
use crate::net::{wire, ws};
use anyhow::{Result, anyhow, bail};
use blake2::{Blake2s256, Digest};
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};

const CODE_PREFIX: &str = "agentcourier-relay-";
const INVITE_SECS: u64 = 600;
const HANDSHAKE: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(300);
const MEMBER_CHECK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
const TUNNELS_PER_MEMBER: usize = 32;
const WRITE: Duration = Duration::from_secs(30);
const PENDING_MAX: usize = 256;
const CONNECTIONS_MAX: usize = 512;
const HANDSHAKES_MAX: usize = 64;
/// Time a new connection has, from taking its handshake place, to deliver the first handshake message
/// (WebSocket upgrade included); the steps after it keep HANDSHAKE.
pub(crate) const FIRST: Duration = Duration::from_secs(3);
/// Connections still in the handshake from one source address.
const PER_SOURCE: usize = 8;
/// How long a new connection waits for a handshake place when all are taken.
const GATE_WAIT: Duration = Duration::from_secs(1);
/// How many member codes one member may ask for per hour.
const MEMBER_INVITES: usize = 5;
const MEMBER_INVITE_WINDOW: Duration = Duration::from_secs(3600);

/// How a node reaches its relay (stored in the node's config.toml).
#[derive(Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RelayLink {
    pub addr: String,
    pub key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RelayFile {
    listen: String,
    /// Where the relay takes WebSocket connections (for a tunnel or reverse proxy in front); empty is off.
    ws_listen: String,
    member: Vec<Member>,
    invite: Vec<Invite>,
}

impl Default for RelayFile {
    fn default() -> Self {
        Self { listen: "127.0.0.1:7400".into(), ws_listen: String::new(), member: vec![], invite: vec![] }
    }
}

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Member {
    name: String,
    key: String,
    /// May ask the relay for member codes for new machines (set by the relay admin with `relay allow-invite`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    can_invite: bool,
}

/// Only a hash of the secret is stored, so reading relay.toml does not let anyone join.
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Invite {
    name: String,
    hash: String,
    expires: u64,
    /// The key of the member that asked for this code; empty for the relay admin's codes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    by: String,
}

fn path() -> PathBuf {
    config::home().join("relay.toml")
}

/// The relay's public key, written at every start, so admin commands, which never read the private key, carry the key
/// the relay really uses.
fn pub_path() -> PathBuf {
    config::home().join("relay.pub")
}

/// The public key invite codes carry. An admin over SSH has no credential, so the key comes from relay.pub and the
/// private key is never read (a stray key file in the home is ignored); without relay.pub, the home key as before.
fn public_key() -> Result<[u8; 32]> {
    if config::credentials_dir().is_none() {
        match std::fs::read_to_string(pub_path()) {
            Ok(s) => return config::decode_key(&s).map_err(|e| anyhow!("{}: {e}", pub_path().display())),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            Err(_) => {}
        }
    }
    Ok(config::identity()?.public)
}

fn load() -> Result<RelayFile> {
    match std::fs::read_to_string(path()) {
        Ok(s) => Ok(toml::from_str(&s)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(RelayFile::default()),
        Err(e) => Err(e.into()),
    }
}

/// Changes relay.toml under a file lock, so the running relay and relay commands never lose each other's changes.
fn update<T>(change: impl FnOnce(&mut RelayFile) -> Result<T>) -> Result<T> {
    let dir = config::ensure_home()?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("relay.lock"))?;
    lock.lock()?;
    let mut f = load()?;
    let out = change(&mut f)?;
    let tmp = dir.join("relay.toml.tmp");
    config::write_private(&tmp, format!("# agentcourier relay: who may use it (rewritten by agentcourier relay commands)\n{}", toml::to_string(&f)?).as_bytes())?;
    std::fs::rename(&tmp, path())?;
    Ok(out)
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn hash(secret: &[u8]) -> String {
    HEXLOWER.encode(&Blake2s256::digest(secret))
}

fn member_name(f: &RelayFile, key: &[u8; 32]) -> Option<String> {
    f.member.iter().find(|m| config::decode_key(&m.key).is_ok_and(|k| &k == key)).map(|m| m.name.clone())
}

/// host:port for plain TCP, or a ws:// or wss:// URL.
fn valid_addr(addr: &str) -> bool {
    if addr.contains("://") { ws::is_url(addr) } else { addr.contains(':') && !addr.contains(['/', '@']) && !addr.contains(char::is_whitespace) }
}

/// Creates a one-time code that lets one machine join this relay; `addr` is how members reach it.
pub fn invite(name: &str, addr: &str) -> Result<String> {
    if !valid_name(name) {
        bail!("invalid name {name:?}");
    }
    if !valid_addr(addr) {
        bail!("give the address members use to reach this relay, as host:port, ws://host[:port][/path] or wss://host[:port][/path]");
    }
    let public = public_key()?;
    let secret = new_secret()?;
    update(|f| {
        let t = now();
        f.invite.retain(|i| i.expires > t && i.name != name);
        f.invite.push(Invite { name: name.into(), hash: hash(&secret), expires: t + INVITE_SECS, by: String::new() });
        Ok(())
    })?;
    Ok(code(&public, &secret, addr))
}

fn new_secret() -> Result<[u8; 16]> {
    let mut secret = [0u8; 16];
    getrandom::fill(&mut secret).map_err(|e| anyhow!("random: {e}"))?;
    Ok(secret)
}

/// A relay member code: the relay's key, the one-time secret and the address members use.
pub(crate) fn code(key: &[u8; 32], secret: &[u8; 16], addr: &str) -> String {
    format!("{CODE_PREFIX}{}@{addr}", BASE32_NOPAD.encode(&[key.as_slice(), secret].concat()).to_ascii_lowercase())
}

/// Name, key and whether the member may invite new machines.
pub fn members() -> Result<Vec<(String, String, bool)>> {
    Ok(load()?.member.into_iter().map(|m| (m.name, m.key, m.can_invite)).collect())
}

/// Lets a member ask the relay for member codes for new machines, or stops it; false if there is no such member.
pub fn allow_invite(name: &str, on: bool) -> Result<bool> {
    update(|f| Ok(f.member.iter_mut().find(|m| m.name == name).map(|m| m.can_invite = on).is_some()))
}

pub fn remove(name: &str) -> Result<bool> {
    update(|f| {
        let before = f.member.len();
        f.member.retain(|m| m.name != name);
        Ok(f.member.len() < before)
    })
}

pub(crate) fn decode_code(code: &str) -> Result<(String, [u8; 32], [u8; 16])> {
    let rest = code.trim().strip_prefix(CODE_PREFIX).ok_or_else(|| anyhow!("not an agentcourier relay code"))?;
    let (body, addr) = rest.split_once('@').ok_or_else(|| anyhow!("malformed relay code"))?;
    let b = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).map_err(|_| anyhow!("malformed relay code"))?;
    if b.len() != 48 || !valid_addr(addr) {
        bail!("malformed relay code");
    }
    Ok((addr.to_string(), b[..32].try_into()?, b[32..].try_into()?))
}

// ---------- node side ----------

/// Opens an encrypted, authenticated channel to the relay and states what it is for.
async fn open(link: &RelayLink, me: &Identity, first: Value) -> Result<(wire::Reader, wire::Writer)> {
    let key = config::decode_key(&link.key)?;
    let unreachable = |_| anyhow!("relay {} not reachable", link.addr);
    let (r, mut w) = if ws::is_url(&link.addr) {
        let s = timeout(HANDSHAKE, ws::connect(&link.addr)).await.map_err(unreachable)??;
        handshake(s, me, &key, &link.addr).await?
    } else {
        let s = timeout(HANDSHAKE, TcpStream::connect(&link.addr)).await.map_err(unreachable)??;
        s.set_nodelay(true)?;
        handshake(s, me, &key, &link.addr).await?
    };
    send(&mut w, first.to_string().as_bytes()).await?;
    Ok((r, w))
}

async fn handshake<S: wire::Stream>(s: S, me: &Identity, key: &[u8; 32], addr: &str) -> Result<(wire::Reader, wire::Writer)> {
    timeout(HANDSHAKE, wire::initiate(s, me, key)).await.map_err(|_| anyhow!("relay {addr} did not answer"))?
}

async fn expect_ok(r: &mut wire::Reader) -> Result<Value> {
    let v: Value = serde_json::from_slice(&timeout(Duration::from_secs(15), r.recv()).await.map_err(|_| anyhow!("relay timeout"))??)?;
    if v["ok"] != true {
        let why: String = v["error"].as_str().unwrap_or("refused").chars().filter(|c| c.is_ascii_graphic() || *c == ' ').take(200).collect();
        bail!("relay: {why}");
    }
    Ok(v)
}

/// Turns a relay channel into a plain byte stream for the end-to-end handshake between the two machines.
/// It ends when `stop` changes, i.e. when this machine leaves or switches relays.
pub fn tunnel(mut r: wire::Reader, mut w: wire::Writer, mut stop: watch::Receiver<u64>) -> DuplexStream {
    let (local, remote) = tokio::io::duplex(1 << 18);
    let (mut rr, mut rw) = tokio::io::split(remote);
    let down = tokio::spawn(async move {
        while let Ok(m) = r.recv().await {
            if rw.write_all(&m).await.is_err() {
                break;
            }
        }
        let _ = rw.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = tokio::select! {
                n = rr.read(&mut buf) => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                },
                _ = stop.changed() => break,
            };
            if !matches!(timeout(IDLE, w.send(&buf[..n])).await, Ok(Ok(()))) {
                break;
            }
        }
        // Dropping both halves closes the relay connection.
        down.abort();
    });
    local
}

pub async fn dial(link: &RelayLink, me: &Identity, to: &[u8; 32], stop: watch::Receiver<u64>) -> Result<DuplexStream> {
    let (mut r, w) = open(link, me, json!({"op": "connect", "to": config::encode_key(to)})).await?;
    expect_ok(&mut r).await?;
    Ok(tunnel(r, w, stop))
}

pub async fn accept(link: &RelayLink, me: &Identity, token: &str, stop: watch::Receiver<u64>) -> Result<DuplexStream> {
    let (mut r, w) = open(link, me, json!({"op": "accept", "token": token})).await?;
    expect_ok(&mut r).await?;
    Ok(tunnel(r, w, stop))
}

/// Keeps this machine reachable through the relay; `incoming` gets a token for each machine that wants to connect.
pub async fn listen(link: &RelayLink, me: &Identity, ping: Duration, ready: impl FnOnce(), mut incoming: impl FnMut(String, String)) -> Result<()> {
    let (mut r, mut w) = open(link, me, json!({"op": "listen"})).await?;
    expect_ok(&mut r).await?;
    ready();
    let mut tick = tokio::time::interval(ping);
    loop {
        tokio::select! {
            m = timeout(ping * 3, r.recv()) => {
                let v: Value = serde_json::from_slice(&m.map_err(|_| anyhow!("relay went quiet"))??)?;
                if v["op"] == "incoming" {
                    let token = v["token"].as_str().filter(|t| t.len() == 32 && t.bytes().all(|b| b.is_ascii_hexdigit()));
                    let from = v["from"].as_str().filter(|f| config::decode_key(f).is_ok());
                    if let (Some(t), Some(f)) = (token, from) {
                        incoming(t.to_string(), f.to_string());
                    }
                }
            }
            _ = tick.tick() => send(&mut w, br#"{"op":"ping"}"#).await?,
        }
    }
}

/// Asks the relay for a one-time member code for a new machine called `name`; needs the right to invite.
pub async fn member_invite(link: &RelayLink, me: &Identity, name: &str) -> Result<String> {
    let (mut r, _w) = open(link, me, json!({"op": "invite", "name": name})).await?;
    let v = expect_ok(&mut r).await?;
    let secret: [u8; 16] = HEXLOWER
        .decode(v["secret"].as_str().unwrap_or("").as_bytes())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| anyhow!("relay: malformed answer"))?;
    Ok(code(&config::decode_key(&link.key)?, &secret, &link.addr))
}

pub async fn join(code: &str, me: &Identity) -> Result<RelayLink> {
    let (addr, key, secret) = decode_code(code)?;
    let link = RelayLink { addr, key: config::encode_key(&key) };
    let (mut r, _w) = open(&link, me, json!({"op": "join", "secret": HEXLOWER.encode(&secret)}))
        .await
        .map_err(|e| anyhow!("{e} (or the code was wrong, used or expired)"))?;
    expect_ok(&mut r).await.map_err(|_| anyhow!("refused: the code is wrong, used or expired"))?;
    Ok(link)
}

// ---------- relay side ----------

struct Pending {
    to: [u8; 32],
    tx: oneshot::Sender<(wire::Reader, wire::Writer)>,
}

/// A listening member's connection id and control channel.
type Listener = (u64, mpsc::UnboundedSender<String>);

struct Relay {
    me: Identity,
    listening: Mutex<HashMap<[u8; 32], Listener>>,
    pending: Mutex<HashMap<String, Pending>>,
    tunnels: Mutex<HashMap<[u8; 32], usize>>,
    /// When each member last got member codes, for the hourly limit.
    granted: Mutex<HashMap<[u8; 32], Vec<std::time::Instant>>>,
    ids: AtomicU64,
}

/// Counts one open tunnel of a member and frees the slot when dropped.
struct Slot<'a>(&'a Relay, [u8; 32]);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.0.tunnels.lock().unwrap().get_mut(&self.1) {
            *c = c.saturating_sub(1);
        }
    }
}

/// Runs the relay on `listen` (TCP) and, when set, `ws` (WebSocket); both are kept in relay.toml.
/// The WebSocket listener is meant to sit behind a tunnel or reverse proxy, so it stays on loopback unless `allow_remote`.
pub async fn serve(listen: Option<String>, ws: Option<String>, allow_remote: bool) -> Result<()> {
    let me = config::identity()?;
    config::write_private(&pub_path(), format!("{}\n", config::encode_key(&me.public)).as_bytes())?;
    let ws_addr = ws.clone().unwrap_or(load()?.ws_listen);
    if !ws_addr.is_empty() && !allow_remote {
        let mut ips = tokio::net::lookup_host(&ws_addr).await.map_err(|e| anyhow!("relay cannot listen on {ws_addr}: {e}"))?;
        if !ips.all(|a| a.ip().is_loopback()) {
            bail!("the WebSocket listener {ws_addr} is not a loopback address; put it behind a tunnel or reverse proxy, or pass --allow-remote");
        }
    }
    let (addr, members) = update(|f| {
        if let Some(l) = listen {
            f.listen = l;
        }
        if let Some(w) = ws {
            f.ws_listen = w;
        }
        Ok((f.listen.clone(), f.member.len()))
    })?;
    let l = TcpListener::bind(&addr).await.map_err(|e| anyhow!("relay cannot listen on {addr}: {e}"))?;
    let wl = match ws_addr.as_str() {
        "" => None,
        a => Some(TcpListener::bind(a).await.map_err(|e| anyhow!("relay cannot listen on {a}: {e}"))?),
    };
    let key = config::encode_key(&me.public);
    eprintln!("agentcourier relay {key} listening on {addr} ({members} members)");
    if wl.is_some() {
        eprintln!("agentcourier relay {key} takes WebSockets on {ws_addr}, paths {}", ws::PATHS.join(" and "));
    }
    run(l, wl, me).await
}

async fn run(l: TcpListener, wl: Option<TcpListener>, me: Identity) -> Result<()> {
    let relay = Arc::new(Relay { me, listening: Mutex::default(), pending: Mutex::default(), tunnels: Mutex::default(), granted: Mutex::default(), ids: AtomicU64::new(1) });
    // Both listeners share the limits.
    let gate = Arc::new(Semaphore::new(CONNECTIONS_MAX));
    // Strangers can only hold handshakes, so they cannot fill the places members need.
    let hs_gate = HandshakeGate::new(HANDSHAKES_MAX);
    if let Some(wl) = wl {
        tokio::spawn(accept_loop(wl, relay.clone(), gate.clone(), hs_gate.clone(), true));
    }
    accept_loop(l, relay, gate, hs_gate, false).await
}

async fn accept_loop(l: TcpListener, relay: Arc<Relay>, gate: Arc<Semaphore>, hs_gate: Arc<HandshakeGate>, websocket: bool) -> Result<()> {
    loop {
        let Ok((s, peer)) = l.accept().await else {
            // Out of file descriptors, say: wait instead of spinning.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = gate.clone().try_acquire_owned() else { continue };
        let (r, hs_gate) = (relay.clone(), hs_gate.clone());
        tokio::spawn(async move {
            let _ = s.set_nodelay(true);
            let peer = peer.ip();
            if !websocket {
                if let Some(hs) = hs_gate.enter(peer).await {
                    let _ = r.conn(s, hs, Instant::now() + FIRST).await;
                }
            } else if peer.is_loopback() {
                // A local proxy: every connection comes from loopback and the request names the real source,
                // so the place is taken once the request is read. A proxy only passes on whole requests.
                if let Ok(Ok(Some((s, from)))) = timeout(FIRST, ws::accept(s)).await
                    && let Some(hs) = hs_gate.enter(from.unwrap_or(peer)).await
                {
                    let _ = r.conn(s, hs, Instant::now() + FIRST).await;
                }
            } else if let Some(hs) = hs_gate.enter(peer).await {
                let until = Instant::now() + FIRST;
                if let Ok(Ok(Some((s, _)))) = timeout_at(until, ws::accept(s)).await {
                    let _ = r.conn(s, hs, until).await;
                }
            }
            drop(permit);
        });
    }
}

/// Places for connections that have not authenticated yet: a fixed number in all and PER_SOURCE from one
/// source, so a stranger holding idle sockets cannot keep members out. The relay and a node's direct port use it.
pub(crate) struct HandshakeGate {
    all: Arc<Semaphore>,
    sources: Mutex<HashMap<IpAddr, usize>>,
}

/// A connection's place in the handshake gate, given back when dropped.
pub(crate) struct Place {
    _all: OwnedSemaphorePermit,
    _source: Source,
}

struct Source(Arc<HandshakeGate>, IpAddr);

impl Drop for Source {
    fn drop(&mut self) {
        let mut m = self.0.sources.lock().unwrap();
        if let Some(c) = m.get_mut(&self.1) {
            *c -= 1;
            if *c == 0 {
                m.remove(&self.1);
            }
        }
    }
}

impl HandshakeGate {
    pub(crate) fn new(max: usize) -> Arc<Self> {
        Arc::new(HandshakeGate { all: Arc::new(Semaphore::new(max)), sources: Mutex::default() })
    }

    /// A place for a connection from `ip`; None when that source already holds PER_SOURCE places or none frees
    /// up within GATE_WAIT. An IPv6 source is its /64, which one machine usually has all of.
    pub(crate) async fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<Place> {
        let ip = match ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !(u64::MAX as u128)).into()),
            v4 => v4,
        };
        let source = {
            let mut m = self.sources.lock().unwrap();
            let c = m.entry(ip).or_default();
            if *c >= PER_SOURCE {
                return None;
            }
            *c += 1;
            Source(self.clone(), ip)
        };
        let all = timeout(GATE_WAIT, self.all.clone().acquire_owned()).await.ok()?.ok()?;
        Some(Place { _all: all, _source: source })
    }
}

/// Every relay write has a deadline, so a member that stops reading cannot hold a place forever.
async fn send(w: &mut wire::Writer, b: &[u8]) -> Result<()> {
    timeout(WRITE, w.send(b)).await.map_err(|_| anyhow!("write timeout"))?
}

async fn reply(w: &mut wire::Writer, v: Value) -> Result<()> {
    send(w, v.to_string().as_bytes()).await
}

impl Relay {
    /// One connection holding handshake place `hs`; its first handshake message must arrive by `until`.
    async fn conn<S: wire::Stream>(self: Arc<Self>, s: S, hs: Place, until: Instant) -> Result<()> {
        let file = load()?;
        let invites_open = file.invite.iter().any(|i| i.expires > now());
        let allowed = |k: &[u8; 32]| member_name(&file, k).is_some() || invites_open;
        let (key, link) = timeout_at(until, wire::respond(s, &self.me, allowed)).await??;
        let Some((mut r, mut w)) = link else { return Ok(()) };
        let first: Value = serde_json::from_slice(&timeout(HANDSHAKE, r.recv()).await??)?;
        drop(hs);
        let member = member_name(&load()?, &key);
        match (first["op"].as_str().unwrap_or(""), member) {
            ("join", _) => self.join(key, &first, &mut w).await,
            ("listen", Some(name)) => self.listen(key, name, r, w).await,
            ("connect", Some(name)) => self.connect(key, name, &first, r, w).await,
            ("accept", Some(_)) => self.accept(key, &first, r, w).await,
            ("invite", Some(name)) => self.member_invite(key, name, &first, &mut w).await,
            _ => Ok(()),
        }
    }

    async fn join(&self, key: [u8; 32], first: &Value, w: &mut wire::Writer) -> Result<()> {
        let raw = HEXLOWER.decode(first["secret"].as_str().unwrap_or("").as_bytes()).unwrap_or_default();
        let h = hash(&raw);
        let joined = update(|f| {
            let t = now();
            f.invite.retain(|i| i.expires > t);
            let Some(i) = f.invite.iter().position(|i| ct_eq(&i.hash, &h)) else { return Ok(None) };
            let inv = f.invite.remove(i);
            let k = config::encode_key(&key);
            f.member.retain(|m| m.name != inv.name && m.key != k);
            f.member.push(Member { name: inv.name.clone(), key: k, can_invite: false });
            Ok(Some(inv.name))
        })?;
        let Some(name) = joined else {
            sleep(Duration::from_secs(1)).await;
            return Ok(());
        };
        eprintln!("relay: {name} joined");
        reply(w, json!({"ok": true, "name": name})).await
    }

    async fn member_invite(&self, key: [u8; 32], by: String, first: &Value, w: &mut wire::Writer) -> Result<()> {
        let name = first["name"].as_str().unwrap_or("");
        match self.grant(&key, &by, name) {
            Ok(secret) => {
                eprintln!("relay: {by} invited {name}");
                reply(w, json!({"ok": true, "secret": HEXLOWER.encode(&secret), "expires_in_secs": INVITE_SECS})).await
            }
            Err(e) => reply(w, json!({"error": e.to_string()})).await,
        }
    }

    /// Stores a one-time member code for `name` on behalf of the member `by`, if it has the right and is under the limit.
    fn grant(&self, key: &[u8; 32], by: &str, name: &str) -> Result<[u8; 16]> {
        if !valid_name(name) {
            bail!("invalid name {name:?} (letters, digits, - _ . up to 64)");
        }
        let mut granted = self.granted.lock().unwrap();
        let times = granted.entry(*key).or_default();
        times.retain(|t| t.elapsed() < MEMBER_INVITE_WINDOW);
        if times.len() >= MEMBER_INVITES {
            bail!("{by} asked for {MEMBER_INVITES} member codes in the last hour; try again later");
        }
        let secret = new_secret()?;
        let me = config::encode_key(key);
        update(|f| {
            let t = now();
            if !f.member.iter().any(|m| m.can_invite && config::decode_key(&m.key).is_ok_and(|k| &k == key)) {
                bail!("this relay does not let {by} invite new machines; ask the relay admin to run on the relay: agentcourier relay allow-invite {by} on");
            }
            f.invite.retain(|i| i.expires > t);
            // A member must not take over another member's name: joining under a name replaces its holder.
            // Its own open code for the name it may replace, so asking again never leaves it without a working code.
            if f.member.iter().any(|m| m.name == name) || f.invite.iter().any(|i| i.name == name && i.by != me) {
                bail!("the name {name} is already used on this relay; pick another");
            }
            f.invite.retain(|i| i.name != name);
            f.invite.push(Invite { name: name.into(), hash: hash(&secret), expires: t + INVITE_SECS, by: me });
            Ok(())
        })?;
        times.push(std::time::Instant::now());
        Ok(secret)
    }

    async fn listen(&self, key: [u8; 32], name: String, mut r: wire::Reader, mut w: wire::Writer) -> Result<()> {
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        self.listening.lock().unwrap().insert(key, (id, tx));
        eprintln!("relay: {name} online");
        let _ = reply(&mut w, json!({"ok": true})).await;
        let mut check = tokio::time::interval(MEMBER_CHECK);
        loop {
            tokio::select! {
                // A newer listen from the same machine drops the sender and ends this one.
                m = rx.recv() => match m {
                    Some(m) => if send(&mut w, m.as_bytes()).await.is_err() { break },
                    None => break,
                },
                m = timeout(IDLE, r.recv()) => match m {
                    Ok(Ok(_)) => if reply(&mut w, json!({"op": "pong"})).await.is_err() { break },
                    _ => break,
                },
                _ = check.tick() => if !load().is_ok_and(|f| member_name(&f, &key).is_some()) { break },
            }
        }
        let mut l = self.listening.lock().unwrap();
        if l.get(&key).is_some_and(|(i, _)| *i == id) {
            l.remove(&key);
        }
        eprintln!("relay: {name} offline");
        Ok(())
    }

    async fn connect(&self, key: [u8; 32], name: String, first: &Value, r: wire::Reader, mut w: wire::Writer) -> Result<()> {
        let Some(to) = first["to"].as_str().and_then(|k| config::decode_key(k).ok()) else { return Ok(()) };
        let Some(to_name) = member_name(&load()?, &to) else {
            return reply(&mut w, json!({"error": "that machine is not a member of this relay"})).await;
        };
        let full = {
            let mut t = self.tunnels.lock().unwrap();
            let c = t.entry(key).or_default();
            let full = *c >= TUNNELS_PER_MEMBER;
            if !full {
                *c += 1;
            }
            full
        };
        if full {
            return reply(&mut w, json!({"error": "too many open connections"})).await;
        }
        let _slot = Slot(self, key);
        let ctl = self.listening.lock().unwrap().get(&to).map(|(_, tx)| tx.clone());
        let Some(ctl) = ctl else {
            return reply(&mut w, json!({"error": "that machine is not connected to the relay"})).await;
        };
        let token = config::random_hex(16);
        let (tx, rx) = oneshot::channel();
        let busy = {
            let mut p = self.pending.lock().unwrap();
            let busy = p.len() >= PENDING_MAX;
            if !busy {
                p.insert(token.clone(), Pending { to, tx });
            }
            busy
        };
        if busy {
            return reply(&mut w, json!({"error": "relay busy"})).await;
        }
        let _ = ctl.send(json!({"op": "incoming", "token": token, "from": config::encode_key(&key)}).to_string());
        let other = timeout(HANDSHAKE, rx).await;
        self.pending.lock().unwrap().remove(&token);
        let Ok(Ok((br, bw))) = other else {
            return reply(&mut w, json!({"error": "that machine did not answer"})).await;
        };
        reply(&mut w, json!({"ok": true})).await?;
        eprintln!("relay: {name} -> {to_name} connected");
        splice(r, w, br, bw, [key, to]).await;
        eprintln!("relay: {name} -> {to_name} closed");
        Ok(())
    }

    async fn accept(&self, key: [u8; 32], first: &Value, r: wire::Reader, mut w: wire::Writer) -> Result<()> {
        let token = first["token"].as_str().unwrap_or("");
        // Only the machine the token was sent to may take the connection.
        let p = {
            let mut pending = self.pending.lock().unwrap();
            if pending.get(token).is_some_and(|p| p.to == key) { pending.remove(token) } else { None }
        };
        let Some(p) = p else { return Ok(()) };
        reply(&mut w, json!({"ok": true})).await?;
        let _ = p.tx.send((r, w));
        Ok(())
    }
}

async fn splice(mut ar: wire::Reader, mut aw: wire::Writer, mut br: wire::Reader, mut bw: wire::Writer, ends: [[u8; 32]; 2]) {
    let a2b = async {
        while let Ok(Ok(m)) = timeout(IDLE, ar.recv()).await {
            if send(&mut bw, &m).await.is_err() {
                break;
            }
        }
    };
    let b2a = async {
        while let Ok(Ok(m)) = timeout(IDLE, br.recv()).await {
            if send(&mut aw, &m).await.is_err() {
                break;
            }
        }
    };
    // A removed member also loses its open connections.
    let still_members = async {
        loop {
            sleep(MEMBER_CHECK).await;
            match load() {
                Ok(f) if ends.iter().all(|k| member_name(&f, k).is_some()) => {}
                _ => break,
            }
        }
    };
    tokio::select! { _ = a2b => {}, _ = b2a => {}, _ = still_members => {} }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident() -> Identity {
        let kp = snow::Builder::new(wire::PATTERN.parse().unwrap()).generate_keypair().unwrap();
        Identity { secret: kp.private.try_into().unwrap(), public: kp.public.try_into().unwrap() }
    }

    /// Opens an end-to-end channel from `from` to `to` (which listens) through the relay.
    async fn through(link: &RelayLink, from: &Identity, to: &Identity, rx: &mut mpsc::UnboundedReceiver<(String, String)>, stop_from: &watch::Sender<u64>, stop_to: &watch::Sender<u64>) -> (wire::Reader, wire::Writer, wire::Reader, wire::Writer) {
        let (l, f, t, s) = (link.clone(), ident_copy(from), to.public, stop_from.subscribe());
        let dialer = tokio::spawn(async move {
            let st = dial(&l, &f, &t, s).await?;
            wire::initiate(st, &f, &t).await
        });
        let (token, who) = rx.recv().await.unwrap();
        assert_eq!(who, config::encode_key(&from.public));
        let st = accept(link, to, &token, stop_to.subscribe()).await.unwrap();
        let fp = from.public;
        let (k, chan) = wire::respond(st, to, |k| *k == fp).await.unwrap();
        assert_eq!(k, from.public);
        let (tr, tw) = chan.unwrap();
        let (fr, fw) = dialer.await.unwrap().unwrap();
        (fr, fw, tr, tw)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn members_reach_each_other_strangers_do_not() {
        let home = std::env::temp_dir().join(format!("agentcourier-relay-test-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        // SAFETY: the only test that reads the home folder.
        unsafe { std::env::set_var("AGENTCOURIER_HOME", &home) };
        let (relay, a, b, c, d) = (ident(), ident(), ident(), ident(), ident());
        update(|f| {
            f.member = vec![Member { name: "a".into(), key: config::encode_key(&a.public), can_invite: true }, Member { name: "b".into(), key: config::encode_key(&b.public), can_invite: false }];
            Ok(())
        })
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let link = RelayLink { addr: l.local_addr().unwrap().to_string(), key: config::encode_key(&relay.public) };
        tokio::spawn(run(l, None, ident_copy(&relay)));
        let (ga, gb) = (watch::channel(0u64).0, watch::channel(0u64).0);

        // a listens; b reaches a through the relay; the end-to-end handshake runs inside the tunnel.
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (la, a2) = (link.clone(), ident_copy(&a));
        tokio::spawn(async move { listen(&la, &a2, Duration::from_secs(5), || {}, move |t, f| { let _ = tx.send((t, f)); }).await });
        sleep(Duration::from_millis(300)).await;
        let (mut br, mut bw, mut ar, mut aw) = through(&link, &b, &a, &mut rx, &gb, &ga).await;
        bw.send(b"hello through the relay").await.unwrap();
        let m = ar.recv().await.unwrap();
        aw.send(&m).await.unwrap();
        assert_eq!(br.recv().await.unwrap(), b"hello through the relay");

        // A token works only for the machine it was sent to.
        let (lb, b2, a_pub, s) = (link.clone(), ident_copy(&b), a.public, gb.subscribe());
        let dialer = tokio::spawn(async move { dial(&lb, &b2, &a_pub, s).await.map(|_| ()) });
        let (token, _) = rx.recv().await.unwrap();
        assert!(accept(&link, &b, &token, gb.subscribe()).await.is_err());
        assert!(accept(&link, &a, &token, ga.subscribe()).await.is_ok());
        assert!(dialer.await.unwrap().is_ok());

        // A stranger gets no answer, and cannot reach members.
        assert!(dial(&link, &c, &a.public, gb.subscribe()).await.is_err());

        // A one-time code lets exactly one machine join, even when two use it at once.
        // (invite() signs with the home key; the test relay has its own.)
        let (_, _, secret) = decode_code(&invite("c", &link.addr).unwrap()).unwrap();
        let fixed = code(&relay.public, &secret, &link.addr);
        let (x, y) = tokio::join!(join(&fixed, &c), join(&fixed, &d));
        assert!(x.is_ok() != y.is_ok());
        assert!(join(&fixed, &ident()).await.is_err());
        assert_eq!(members().unwrap().iter().filter(|(n, _, _)| n == "c").count(), 1);

        // A member that left can join again with a new code, under one name only.
        let (_, _, secret) = decode_code(&invite("b2", &link.addr).unwrap()).unwrap();
        let again = code(&relay.public, &secret, &link.addr);
        assert!(join(&again, &b).await.is_ok());
        let bk = config::encode_key(&b.public);
        assert_eq!(members().unwrap().iter().filter(|(_, k, _)| k == &bk).map(|(n, _, _)| n.as_str()).collect::<Vec<_>>(), ["b2"]);

        // A member with the right gets member codes, under a new name only and up to the hourly limit; others are refused.
        let fresh = |code: &str| decode_code(code).map(|(_, k, _)| k == relay.public).unwrap();
        let first = member_invite(&link, &a, "e").await.unwrap();
        assert!(fresh(&first));
        // Asking again for the same name replaces the member's own open code.
        let second = member_invite(&link, &a, "e").await.unwrap();
        assert!(join(&first, &ident()).await.is_err());
        assert!(member_invite(&link, &a, "c").await.unwrap_err().to_string().contains("already used"));
        assert!(member_invite(&link, &a, "../x").await.unwrap_err().to_string().contains("invalid name"));
        assert!(member_invite(&link, &b, "f").await.unwrap_err().to_string().contains("allow-invite b2 on"));
        assert!(allow_invite("b2", true).unwrap() && !allow_invite("nobody", true).unwrap());
        // Another member's open code is not to be replaced.
        assert!(member_invite(&link, &b, "e").await.unwrap_err().to_string().contains("already used"));
        assert!(join(&second, &ident()).await.is_ok());
        for n in ["f", "g", "h"] {
            member_invite(&link, &a, n).await.unwrap();
        }
        assert!(member_invite(&link, &a, "j").await.unwrap_err().to_string().contains("last hour"));
        let (_, _, secret) = decode_code(&member_invite(&link, &b, "j").await.unwrap()).unwrap();
        assert!(join(&code(&relay.public, &secret, &link.addr), &ident()).await.is_ok());

        // Leaving the relay (or switching to another) ends the tunnels through it, on both ends.
        ga.send_modify(|g| *g += 1);
        assert!(timeout(Duration::from_secs(5), br.recv()).await.unwrap().is_err());

        // Removing a member ends its open tunnels and stops new ones.
        let (la, a2, (tx, rx2)) = (link.clone(), ident_copy(&a), mpsc::unbounded_channel());
        rx = rx2;
        tokio::spawn(async move { listen(&la, &a2, Duration::from_secs(5), || {}, move |t, f| { let _ = tx.send((t, f)); }).await });
        sleep(Duration::from_millis(300)).await;
        let (mut br, _bw, _ar, _aw) = through(&link, &b, &a, &mut rx, &gb, &ga).await;
        assert!(remove("b2").unwrap());
        assert!(timeout(Duration::from_secs(5), br.recv()).await.unwrap().is_err());
        assert!(dial(&link, &b, &a.public, gb.subscribe()).await.is_err());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn codes_carry_tcp_addresses_and_websocket_urls() {
        let body = BASE32_NOPAD.encode(&[7u8; 48]).to_ascii_lowercase();
        for ok in ["127.0.0.1:7400", "relay.example.org:7400", "ws://127.0.0.1:7401", "wss://relay.example.org", "wss://relay.example.org/relay"] {
            assert_eq!(decode_code(&format!("{CODE_PREFIX}{body}@{ok}")).unwrap().0, ok);
        }
        for bad in ["", "nocolon", "http://x:1", "ws://", "wss://u@h", "h:1/x", "a b:1", "ws://h/a b"] {
            assert!(decode_code(&format!("{CODE_PREFIX}{body}@{bad}")).is_err(), "{bad}");
        }
        assert!(decode_code(&format!("{CODE_PREFIX}zz@ws://h")).is_err());
    }

    fn ident_copy(i: &Identity) -> Identity {
        Identity { secret: i.secret, public: i.public }
    }
}
