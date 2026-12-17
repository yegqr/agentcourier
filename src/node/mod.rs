//! The per-machine node: identity, encrypted peer links, pairing, per-agent queues, file transfer
//! and the authenticated local control socket.
use crate::config::{self, Config, Identity, Peer, valid_name};
use crate::safety::files::{self, Kind};
use crate::store::{State as MsgState, Store};
use crate::safety::guard::Guard;
use crate::net::relay;
use crate::net::wire;
use crate::security::{Effective, PqAuth, PqKey};
use crate::wake;
use anyhow::{Result, anyhow, bail};
use blake2::digest::{KeyInit, Mac};
use blake2::{Blake2s256, Blake2sMac256, Digest};
use data_encoding::{BASE32_NOPAD, BASE64, HEXLOWER};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use tokio::time::{sleep, timeout};

mod delivery;
mod link;
mod local;
mod pairing;
mod persist;
mod transfer;

use delivery::Busy;
use local::ipc_bind;
use transfer::{files_dir, outgoing_dir};

const HANDSHAKE: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(25);
const IDLE: Duration = Duration::from_secs(75);
const ACK_WAIT: Duration = Duration::from_secs(10);
/// How long courier_send_file waits before the transfer continues in the background.
const FILE_SYNC_WAIT: Duration = Duration::from_secs(20);
const FILE_ACCEPT_WAIT: Duration = Duration::from_secs(60);
/// From the last byte to the receiver's verdict: hashing, malware scan and masking of a large file.
const FILE_FINISH_WAIT: Duration = Duration::from_secs(1800);
/// How long a sender waits for a lost connection to come back before giving up.
const RESUME_WAIT: Duration = Duration::from_secs(600);
const RESUME_ATTEMPTS: u32 = 50;
/// Sender name of the node's own notices to local agents; no agent can take it.
const NOTICE_FROM: &str = "agentcourier";
/// How long a receiver keeps a half-received file for the sender to resume.
const RESUME_KEEP: Duration = Duration::from_secs(3600);
/// A transfer on a live connection that delivers no data for this long is dropped, freeing its space.
const STALL: Duration = Duration::from_secs(600);
/// File data waiting for the connection; bounds the sender's memory whatever the file size.
const DATA_QUEUE: usize = 8;
const DONE_MAX: usize = 1024;
/// Announced in presence: this node streams files as raw chunks and resumes them.
const CAP_FILES2: &str = "files2";
/// Announced in presence: this node takes Receipt frames and sends them for messages from machines that announce it.
const CAP_RECEIPTS: &str = "receipts1";
/// Announced in presence: this node answers Echo frames.
const CAP_PING: &str = "ping1";
/// Announced in presence only with `[security] pq_auth` not off: this node proves its ML-DSA key on each link.
const CAP_PQAUTH: &str = "pqauth1";
/// How long a pq-checked link may take from the Noise handshake to a verified proof.
const PQ_WAIT: Duration = Duration::from_secs(5);
/// Announced in presence: this node follows Rekey markers, so a peer with rekeying on may change its sending key.
const CAP_REKEY: &str = "rekey1";
/// Announced in presence: this node reads padded frames after a Pad marker.
const CAP_PAD: &str = "pad1";
/// Most message ids in one receipt frame.
const RECEIPT_IDS: usize = 256;
/// How long `agentcourier ping` waits for one echo to come back.
const ECHO_WAIT: Duration = Duration::from_secs(5);
const INVITE_TTL: Duration = Duration::from_secs(600);
const WAKE_EVERY: Duration = Duration::from_secs(60);
/// Messages for an agent arriving this soon after the one that wakes it are read by the same run.
const WAKE_DEBOUNCE: Duration = Duration::from_secs(3);
const QUEUE_MAX: usize = 1000;
/// Messages sent to one peer and not yet answered; the rest wait in the outbox for an ack to free a slot.
const INFLIGHT: usize = 32;
/// Longest wait before a message a busy peer refused goes again, in seconds.
const RETRY_MAX: u64 = 300;
const QUEUES_MAX: usize = 256;
const QUEUED_BYTES_MAX: usize = 64 << 20;
const ACK_BACKLOG: usize = 4096;
const REFUSED_MAX: usize = 20;
const FILES_INFLIGHT: usize = 4;
const CHUNK: usize = 256 * 1024;
const LINE_MAX: u64 = 4 << 20;
const INVITE_PREFIX: &str = "agentcourier-";
const SEEN_DAYS: u64 = 30;
const KNOWN_MAX: usize = 100;
/// History is pruned every this many 10-second beats (6 hours).
const PRUNE_BEATS: u32 = 6 * 360;

#[derive(Serialize, Deserialize, Clone)]
#[serde(tag = "t", rename_all = "snake_case")]
enum P2p {
    Msg(Msg),
    Ack {
        id: String,
        ok: bool,
        status: String,
        /// The refusal is temporary (rate limit, busy receiver): send the message again after `retry_after` seconds.
        #[serde(default)]
        retry: bool,
        #[serde(default)]
        retry_after: u32,
    },
    Presence {
        agents: Vec<String>,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default)]
        about: HashMap<String, String>,
        #[serde(default)]
        caps: Vec<String>,
    },
    Ping,
    Join { secret: String },
    Joined,
    FileStart(FileMeta),
    FileChunk { id: String, seq: u64, data: String },
    FileEnd { id: String },
    // Only sent to machines that announce CAP_FILES2; the data then travels as raw frames (see file_frame).
    FileOffer(FileMeta),
    FileAccept { id: String, offset: u64 },
    FileDone { id: String },
    // The frames below go only to machines that announce the matching cap: an older node cannot parse an
    // unknown frame and drops the link.
    /// CAP_RECEIPTS: messages from the receiving machine reached an agent session ("delivered") or were read ("read").
    Receipt { ids: Vec<String>, state: String, ts: u64 },
    /// CAP_PING: answered at once with EchoReply; measures the round trip.
    Echo { nonce: String },
    EchoReply { nonce: String },
    /// CAP_PQAUTH: the sender's ML-DSA-65 public key and its signature over this link's handshake hash (base64).
    PqAuth { pk: String, sig: String },
}

#[derive(Serialize, Deserialize, Clone)]
struct Msg {
    id: String,
    from: String,
    to: String,
    #[serde(default)]
    thread: Option<String>,
    body: String,
    ts: u64,
    /// Wakes behind this message: 0 from a person's session, one more than its trigger from a woken agent.
    /// Older peers leave it out.
    #[serde(default)]
    depth: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct FileMeta {
    id: String,
    from: String,
    to: String,
    name: String,
    size: u64,
    hash: String,
    #[serde(default)]
    note: Option<String>,
    ts: u64,
    /// What the file is, when it is more than a file: "git-bundle" for a repository. Older peers ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
    /// Wakes behind this file, as for a message. Older peers leave it out.
    #[serde(default)]
    depth: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct Event {
    id: String,
    from: String,
    to: String,
    thread: Option<String>,
    body: String,
    ts: u64,
    redacted: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    file: Option<Value>,
    /// Hex key of the machine that created the message; with `id` it names the message's store row.
    #[serde(skip)]
    origin: String,
}

/// An agent seen on a paired machine, remembered so it can be found while offline.
#[derive(Serialize, Deserialize, Clone)]
struct Known {
    #[serde(default)]
    about: Option<String>,
    last_seen: u64,
}

/// The state.json of older versions: undelivered messages and agents seen before. Read once by the import.
#[derive(Deserialize, Default)]
struct Saved {
    #[serde(default)]
    queues: HashMap<String, VecDeque<Event>>,
    #[serde(default)]
    outbox: HashMap<String, VecDeque<Msg>>,
    #[serde(default)]
    known: HashMap<String, HashMap<String, Known>>,
}

/// What this node announces it can do. AGENTCOURIER_CAPS_OFF (comma-separated) leaves some out, so a test can
/// stand in for an older peer: receipts and echoes left out are then neither announced nor sent.
/// CAP_PQAUTH is announced only when `pq` (pq_auth is not off).
fn own_caps(pq: bool) -> Vec<&'static str> {
    let off = std::env::var("AGENTCOURIER_CAPS_OFF").unwrap_or_default();
    let pq = pq.then_some(CAP_PQAUTH);
    [CAP_FILES2, CAP_RECEIPTS, CAP_PING, CAP_REKEY, CAP_PAD].into_iter().chain(pq).filter(|c| !off.split(',').any(|o| o.trim() == *c)).collect()
}

/// Whether `peer` announced `cap` on its current link.
fn has_cap(st: &State, peer: &str, cap: &str) -> bool {
    st.remote.get(peer).is_some_and(|r| r.caps.iter().any(|c| c == cap))
}

/// Milliseconds rounded to one decimal, for status output.
fn ms1(ms: f64) -> f64 {
    (ms * 10.0).round() / 10.0
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// The delivery outcome as recorded in the event log.
fn outcome(r: &Result<String>) -> Value {
    match r {
        Ok(s) => s.as_str().into(),
        Err(e) => format!("error: {e}").into(),
    }
}

fn ago(secs: u64) -> String {
    match secs {
        0..120 => "just now".into(),
        120..7200 => format!("{} min ago", secs / 60),
        7200..172800 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86400),
    }
}

struct Link {
    tx: mpsc::UnboundedSender<P2p>,
    /// File data, already encoded. Bounded, and written only when no message is waiting.
    data: mpsc::Sender<Vec<u8>>,
    /// Replies queued but not yet written to the peer.
    acks: Arc<AtomicUsize>,
    /// Ends the connection at once, even while data is still queued for it.
    close: Arc<Notify>,
    id: u64,
    key: [u8; 32],
    i_initiated: bool,
    since: Instant,
    /// The peer proved its pinned pq key on this link.
    pq: bool,
    /// Key changes on this link so far, both directions.
    rekeys: Arc<AtomicU64>,
    /// Whether this side pads its frames on this link.
    padded: Arc<AtomicBool>,
}

struct Session {
    sid: u64,
    notify: Arc<Notify>,
    about: Option<String>,
}

/// A wake run of an agent, from the decision to wake until the run ends.
struct Waking {
    /// Set once the run has started.
    wake_id: Option<String>,
    /// Depth of the message that caused it.
    depth: u32,
}

/// What a peer says about itself. Self-declared and unverified; the trusted name is our own petname.
#[derive(Default)]
struct Remote {
    agents: Vec<String>,
    about: HashMap<String, String>,
    owner: Option<String>,
    caps: Vec<String>,
}

struct Invite {
    secret: [u8; 16],
    name: String,
    files: bool,
    expires: Instant,
}

struct Incoming {
    meta: FileMeta,
    peer: String,
    /// The connection that carries it; a transfer that cannot resume ends with that connection.
    link: u64,
    /// None while a resumable transfer waits for its sender to reconnect.
    file: Option<std::fs::File>,
    path: PathBuf,
    got: u64,
    seq: u64,
    resumable: bool,
    detached: Option<Instant>,
    /// Last time data arrived; a transfer that stalls on a live connection is dropped after STALL.
    last: Instant,
}

struct Outgoing {
    peer: String,
    name: String,
    size: u64,
    sent: Arc<AtomicU64>,
}

enum Start {
    Accept(u64),
    AlreadyDone,
}

/// Where a received piece belongs: a byte offset (raw frames) or a chunk number (older protocol).
enum At {
    Offset(u64),
    Seq(u64),
}

type Waiter = (String, oneshot::Sender<(bool, String)>);

#[derive(Default)]
struct State {
    /// Machines refused for an unconfirmed safety code, reported once each.
    unverified: HashSet<String>,
    sessions: HashMap<String, Session>,
    queues: HashMap<String, VecDeque<Event>>,
    links: HashMap<String, Link>,
    outbox: HashMap<String, VecDeque<Msg>>,
    unacked: HashMap<String, (String, Msg)>,
    waiters: HashMap<String, Waiter>,
    /// Messages a busy peer asked us to send again later: id to (not before, attempts so far).
    due: HashMap<String, (Instant, u32)>,
    remote: HashMap<String, Remote>,
    known: HashMap<String, HashMap<String, Known>>,
    notified: HashMap<String, Instant>,
    buckets: HashMap<String, (f64, Instant)>,
    woken: HashMap<String, Instant>,
    /// Agents being woken by a wake rule; messages for them wait for that run.
    wakes: HashMap<String, Waking>,
    /// Agents whose held messages are tried again when their hold has passed (see `retry_wake`).
    wake_retry: HashSet<String>,
    dialing: HashSet<String>,
    relay_running: bool,
    relay_up: bool,
    invites: Vec<Invite>,
    refused: VecDeque<(String, String, SystemTime)>,
    incoming: HashMap<String, Incoming>,
    outgoing: HashMap<String, Outgoing>,
    accepts: HashMap<String, (String, oneshot::Sender<u64>)>,
    /// Recently completed incoming files ("peer/id"), so a resumed offer of one is answered, not repeated.
    done_files: VecDeque<String>,
    /// Incoming files fully received and now being checked.
    finishing: HashSet<String>,
    /// Echoes waiting for their answer: nonce to (peer, sent at, who waits for the round trip in ms).
    pings: HashMap<String, (String, Instant, Option<oneshot::Sender<f64>>)>,
    /// Per connected peer: last round trip and its moving average, in ms.
    latency: HashMap<String, (f64, f64)>,
    /// Per peer: why the pq check last refused a link to it, and when. Cleared by a link that passes.
    pq_refused: HashMap<String, (String, SystemTime)>,
}

pub struct Node {
    me: Identity,
    cfg: RwLock<Arc<Config>>,
    guard: RwLock<Arc<Guard>>,
    st: Mutex<State>,
    token: String,
    ids: AtomicU64,
    /// Durable record of every message, event, dedupe id and known agent; the in-memory queues are its cache.
    store: Arc<Store>,
    /// Metadata-only arrival/read notices for watchers such as the VS Code extension; never message text.
    watch: tokio::sync::broadcast::Sender<String>,
    /// Bumped when the relay setting changes; ends everything that ran through the old relay.
    relay_gen: tokio::sync::watch::Sender<u64>,
    /// Capabilities this node announces and uses (see own_caps).
    caps: Vec<&'static str>,
    /// Starts agents that a wake rule allows to wake.
    runner: wake::Runner,
    /// The protections in force when the node started: store and pq settings change only with a restart.
    started: Effective,
    /// The pq key that goes with `started.pq_auth` (None when off).
    pq_key: Option<PqKey>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn valid_thread(t: &Option<String>) -> bool {
    t.as_deref().is_none_or(valid_name)
}

/// "agent@peer" → (agent, Some(peer)); "agent" → local. "*" means whichever single agent is running.
fn split_addr(to: &str) -> Result<(String, Option<String>)> {
    let (a, p) = match to.rsplit_once('@') {
        Some((a, p)) => (a, Some(p.to_string())),
        None => (to, None),
    };
    if !(a == "*" || valid_name(a)) || p.as_deref().is_some_and(|p| !valid_name(p)) {
        bail!("invalid address {to:?}; use agent, agent@peer or *@peer");
    }
    Ok((a.to_string(), p))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Keyed BLAKE2s over length-prefixed parts; proves knowledge of the local token without revealing it.
pub fn mac(token: &str, parts: &[&str]) -> String {
    let key = HEXLOWER.decode(token.as_bytes()).unwrap_or_default();
    let mut m = <Blake2sMac256 as KeyInit>::new_from_slice(&key).expect("token is 32 bytes");
    for p in parts {
        Mac::update(&mut m, &(p.len() as u32).to_be_bytes());
        Mac::update(&mut m, p.as_bytes());
    }
    HEXLOWER.encode(&m.finalize().into_bytes())
}

pub fn encode_invite(key: &[u8; 32], secret: &[u8; 16]) -> String {
    let mut b = key.to_vec();
    b.extend_from_slice(secret);
    format!("{INVITE_PREFIX}{}", BASE32_NOPAD.encode(&b).to_ascii_lowercase())
}

pub fn decode_invite(code: &str) -> Result<([u8; 32], [u8; 16])> {
    let c = code.trim();
    // Machines that still run the former version hand out agentwire- codes.
    let body = c.strip_prefix(INVITE_PREFIX).or_else(|| c.strip_prefix("agentwire-")).ok_or_else(|| anyhow!("not an agentcourier invite code"))?;
    let b = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).map_err(|_| anyhow!("malformed invite code"))?;
    if b.len() != 48 {
        bail!("malformed invite code");
    }
    Ok((b[..32].try_into()?, b[32..].try_into()?))
}

pub async fn run() -> Result<()> {
    config::ensure_home()?;
    config::harden_home();
    if let Some(h) = config::node_elsewhere() {
        bail!("agentcourier already runs on {h}, which shares this home folder; start your agents on {h}");
    }
    let me = config::identity()?;
    let cfg = config::load()?;
    let token = config::ipc_token()?;
    let ipc = ipc_bind(&cfg).await?;
    #[cfg(unix)]
    crate::ipc::Client::stop_outdated_node().await;
    let p2p = TcpListener::bind(&cfg.listen).await.map_err(|e| anyhow!("port {} is already in use, possibly by an older agentcourier or agentwire node; stop that process ({e})", cfg.listen))?;
    let _ = std::fs::remove_dir_all(files_dir().join(".partial"));
    let _ = std::fs::remove_dir_all(outgoing_dir());
    let started = cfg.security.effective();
    let pq_key = if started.pq_auth == PqAuth::Off { None } else { crate::security::load_pq_key(&config::home(), true)? };
    let store = Arc::new(Store::open_with(&config::home().join("courier.db"), started.store_options(&config::home())?)?);
    eprintln!("agentcourier store: {}", cfg.security.summary());
    for w in cfg.warnings() {
        eprintln!("config: {w}");
    }
    // A woken agent starts in its project folder, so its MCP server needs this home as an absolute path.
    let runner = wake::Runner::new(Arc::new(wake::History::new(store.clone())), std::env::current_exe()?, std::path::absolute(config::home())?);
    persist::import_state(&store, &cfg, &HEXLOWER.encode(&me.public))?;
    let st = persist::load(&store, &cfg)?;
    // Written once the store is open and old state imported: whoever waits for this pid may read the store at once.
    config::write_lock();
    eprintln!("agentcourier node {} listening on {}", config::encode_key(&me.public), cfg.listen);
    let node = Arc::new(Node {
        me,
        guard: RwLock::new(Arc::new(Guard::new(cfg.guard.clone()))),
        cfg: RwLock::new(Arc::new(cfg)),
        st: Mutex::new(st),
        token,
        ids: AtomicU64::new(1),
        store,
        watch: tokio::sync::broadcast::channel(256).0,
        relay_gen: tokio::sync::watch::channel(0).0,
        caps: own_caps(pq_key.is_some()),
        runner,
        started,
        pq_key,
    });
    node.prune_history();
    // Messages that waited for a woken agent when the node stopped wake it now, once open sessions had time to come back.
    let n = node.clone();
    tokio::spawn(async move {
        sleep(WAKE_DEBOUNCE).await;
        for r in &n.cfg().wake_rule {
            n.follow_up(&r.agent);
        }
    });
    node.spawn_dialers();
    node.spawn_relay();
    let n = node.clone();
    tokio::spawn(async move { n.accept_p2p(p2p).await });
    let n = node.clone();
    tokio::spawn(async move {
        let mut beat = 0u32;
        loop {
            sleep(Duration::from_secs(10)).await;
            beat += 1;
            config::write_lock();
            if beat.is_multiple_of(6) {
                n.prune_partials();
            }
            if beat.is_multiple_of(PRUNE_BEATS) {
                n.prune_history();
            }
            // Retries whose timer found no link (a rename or reconnect in between) still go out.
            {
                let mut st = n.st.lock().unwrap();
                let peers: Vec<String> = st.links.keys().cloned().collect();
                for p in peers {
                    n.pump(&mut st, &p);
                }
            }
        }
    });
    tokio::select! {
        r = node.accept_ipc(ipc) => r,
        r = stop_signal() => {
            r?;
            node.shutdown();
            eprintln!("agentcourier node stopped");
            std::process::exit(0);
        }
    }
}

/// Resolves on SIGTERM (service stop) or SIGINT (Ctrl-C).
async fn stop_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = term.recv() => {}
            r = tokio::signal::ctrl_c() => r?,
        }
    }
    #[cfg(windows)]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

impl Node {
    fn cfg(&self) -> Arc<Config> {
        self.cfg.read().unwrap().clone()
    }
    fn guard(&self) -> Arc<Guard> {
        self.guard.read().unwrap().clone()
    }

    /// Moves what waits for a machine to the name its key has now (a rename, also one made in config.toml), and
    /// ends what waits for a machine that was removed or now has another key: its pending messages expire.
    fn drop_gone(&self, st: &mut State, old: &Config, cfg: &Config) {
        // A pending message belongs to the machine its name stood for when it was written, never to a new key.
        let moved = |name: &str| -> Result<String, &'static str> {
            let Some(was) = persist::key_hex(old, name) else { return cfg.peer(name).map(|_| name.to_string()).ok_or("peer removed") };
            if persist::key_hex(cfg, name).as_ref() == Some(&was) {
                return Ok(name.to_string());
            }
            match cfg.peer.iter().find(|p| persist::key_hex(cfg, &p.name).as_ref() == Some(&was)) {
                Some(p) => Ok(p.name.clone()),
                None if cfg.peer(name).is_some() => Err("peer key changed; not sent to the new machine"),
                None => Err("peer removed"),
            }
        };
        let mut dropped = Vec::new();
        for (name, q) in std::mem::take(&mut st.outbox) {
            match moved(&name) {
                Ok(to) => st.outbox.entry(to).or_default().extend(q),
                Err(why) => dropped.extend(q.iter().map(|m| (m.id.clone(), why))),
            }
        }
        st.unacked.retain(|id, (p, _)| match moved(p) {
            Ok(to) => {
                *p = to;
                true
            }
            Err(why) => {
                dropped.push((id.clone(), why));
                false
            }
        });
        for (id, why) in dropped {
            // Forward only: a receipt may already have said the peer has it.
            self.mark_out(&id, MsgState::Expired, Some(why));
            st.due.remove(&id);
        }
        for (id, (p, w)) in std::mem::take(&mut st.waiters) {
            match moved(&p) {
                Ok(to) => _ = st.waiters.insert(id, (to, w)),
                Err(why) => _ = w.send((false, why.into())),
            }
        }
        for (name, k) in std::mem::take(&mut st.known) {
            if let Ok(to) = moved(&name) {
                st.known.entry(to).or_default().extend(k);
            }
        }
        for (name, b) in std::mem::take(&mut st.buckets) {
            if let Ok(to) = moved(&name) {
                st.buckets.insert(to, b);
            }
        }
    }

    /// Persists and applies a new configuration; drops links to peers that are no longer trusted.
    fn apply(self: &Arc<Self>, mut cfg: Config) -> Result<()> {
        let old = self.cfg();
        // A confirmed safety code belongs to a key: a machine that now has another key is unverified again.
        for p in &mut cfg.peer {
            if old.peer(&p.name).is_some_and(|o| config::decode_key(&o.key).ok() != config::decode_key(&p.key).ok()) {
                p.verified = false;
            }
        }
        config::save(&cfg)?;
        let relay_changed = old.relay != cfg.relay;
        *self.guard.write().unwrap() = Arc::new(Guard::new(cfg.guard.clone()));
        *self.cfg.write().unwrap() = Arc::new(cfg.clone());
        if relay_changed {
            self.relay_gen.send_modify(|g| *g += 1);
        }
        {
            let mut st = self.st.lock().unwrap();
            let require_verified = cfg.security.effective().require_verified;
            st.links.retain(|name, l| {
                let keep = cfg.peer(name).is_some_and(|p| config::decode_key(&p.key).is_ok_and(|k| k == l.key) && (p.verified || !require_verified));
                if !keep {
                    l.close.notify_one();
                }
                keep
            });
            self.drop_gone(&mut st, &old, &cfg);
            st.remote.retain(|name, _| cfg.peer(name).is_some());
            st.known.retain(|name, _| cfg.peer(name).is_some());
            // Half-received files from a machine that was removed or may no longer send files go at once.
            st.incoming.retain(|_, i| {
                let keep = cfg.files.enabled && cfg.peer(&i.peer).is_some_and(|p| p.files);
                if !keep {
                    let _ = std::fs::remove_file(&i.path);
                }
                keep
            });
            self.broadcast_presence(&st);
        }
        self.spawn_dialers();
        self.spawn_relay();
        Ok(())
    }
}

/// Whether sending to `to` on `thread` answers this received message: a reply to its sender, or on its thread.
fn answers(ev: &Event, to: &str, thread: Option<&str>) -> bool {
    ev.from == to || thread.is_some_and(|t| ev.thread.as_deref() == Some(t))
}

pub async fn read_json<R: AsyncBufReadExt + Unpin>(r: &mut R) -> Result<Option<Value>> {
    let mut buf = Vec::new();
    let n = (&mut *r).take(LINE_MAX).read_until(b'\n', &mut buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') && n as u64 >= LINE_MAX {
        bail!("line too long");
    }
    Ok(Some(serde_json::from_slice(&buf)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(split_addr("claude@laptop").unwrap(), ("claude".into(), Some("laptop".into())));
        assert_eq!(split_addr("copilot").unwrap(), ("copilot".into(), None));
        assert_eq!(split_addr("*@hpc").unwrap(), ("*".into(), Some("hpc".into())));
        for bad in ["", "a@", "@p", "a b@p", "a@p q", "../x"] {
            assert!(split_addr(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn invite_roundtrip_and_rejects_garbage() {
        let (k, s) = ([7u8; 32], [9u8; 16]);
        let code = encode_invite(&k, &s);
        assert_eq!(decode_invite(&code).unwrap(), (k, s));
        assert_eq!(decode_invite(&code.to_uppercase().replace("AGENTCOURIER-", "agentcourier-")).unwrap(), (k, s));
        assert_eq!(decode_invite(&code.replace("agentcourier-", "agentwire-")).unwrap(), (k, s));
        assert!(decode_invite("agentcourier-abc").is_err());
        assert!(decode_invite(&code[6..]).is_err());
    }

    #[test]
    fn only_replies_ack_pushed_messages() {
        let ev = |from: &str, thread: Option<&str>| Event {
            id: "1".into(),
            from: from.into(),
            to: "me".into(),
            thread: thread.map(String::from),
            body: String::new(),
            ts: 0,
            redacted: vec![],
            file: None,
            origin: String::new(),
        };
        let m = ev("claude@laptop", Some("t1"));
        assert!(answers(&m, "claude@laptop", None));
        assert!(answers(&m, "claude-2@laptop", Some("t1")));
        // Writing to someone else does not mean the agent saw this message.
        assert!(!answers(&m, "copilot@hpc", Some("t2")));
        assert!(!answers(&m, "copilot@hpc", None));
        assert!(!answers(&ev("claude@laptop", None), "copilot@hpc", Some("t2")));
    }

    /// A node with an in-memory store that trusts machines b and c; nothing listens.
    fn test_node() -> Arc<Node> {
        let mut cfg = Config::default();
        for (name, k) in [("b", 2u8), ("c", 3)] {
            cfg.peer.push(Peer { name: name.into(), key: config::encode_key(&[k; 32]), addr: None, files: false, pq_key: None, verified: false });
        }
        let store = Arc::new(Store::open_memory().unwrap());
        let runner = wake::Runner::new(Arc::new(wake::History::new(store.clone())), "agentcourier".into(), std::env::temp_dir());
        Arc::new(Node {
            me: Identity { secret: [0; 32], public: [1; 32] },
            guard: RwLock::new(Arc::new(Guard::new(cfg.guard.clone()))),
            cfg: RwLock::new(Arc::new(cfg)),
            st: Mutex::new(State::default()),
            token: "11".repeat(32),
            ids: AtomicU64::new(1),
            store,
            watch: tokio::sync::broadcast::channel(4).0,
            relay_gen: tokio::sync::watch::channel(0).0,
            caps: own_caps(false),
            runner,
            started: Effective::default(),
            pq_key: None,
        })
    }

    #[test]
    fn receipts_move_only_own_messages_forward() {
        let n = test_node();
        let me = n.me_hex();
        for (id, peer) in [("m1", "b"), ("m2", "c")] {
            let m = Msg { id: id.into(), from: "alice".into(), to: "bob".into(), thread: None, body: "hi".into(), ts: 1, depth: 0 };
            let key = persist::key_hex(&n.cfg(), peer).unwrap();
            n.store.put_message(&persist::out_row(&m, &me, Some(&key), peer, MsgState::Acked)).unwrap();
        }
        let state = |id: &str| n.store.get_message(&me, id).unwrap().unwrap().state;
        // b reports on its own message, on one sent to c and on one never sent: only the first moves.
        n.on_receipt("b", strs(&["m1", "m2", "never-sent"]), "delivered");
        assert_eq!(state("m1"), MsgState::Delivered);
        assert_eq!(state("m2"), MsgState::Acked);
        assert!(n.store.get_message(&me, "never-sent").unwrap().is_none());
        n.on_receipt("b", strs(&["m1"]), "read");
        n.on_receipt("b", strs(&["m1"]), "delivered");
        n.on_receipt("b", strs(&["m1"]), "acked");
        assert_eq!(state("m1"), MsgState::Read);
        // One event per step, never with text.
        let ev = n.store.events_after(0, Some(100)).unwrap();
        let receipts: Vec<_> = ev.iter().filter(|e| e.kind == "receipt").collect();
        assert_eq!(receipts.len(), 2);
        assert!(!receipts.iter().any(|e| e.data.to_string().contains("hi")));
    }

    #[test]
    fn a_resend_or_late_answer_never_moves_a_sent_message_back() {
        let n = test_node();
        let me = n.me_hex();
        let m = Msg { id: "m1".into(), from: "alice".into(), to: "bob".into(), thread: None, body: "hi".into(), ts: 1, depth: 0 };
        let key = persist::key_hex(&n.cfg(), "b").unwrap();
        n.store.put_message(&persist::out_row(&m, &me, Some(&key), "b", MsgState::Sent)).unwrap();
        let row = || n.store.get_message(&me, "m1").unwrap().unwrap();
        // The receipt overtook the ack: the state stays, the ack's text is kept.
        n.on_receipt("b", strs(&["m1"]), "delivered");
        n.on_acked("m1", "delivered");
        assert_eq!((row().state, row().status.as_deref()), (MsgState::Delivered, Some("delivered")));
        // A resend after a reconnect (what pump marks), a busy refusal, a refusal and a duplicate ack change nothing.
        n.mark_out("m1", MsgState::Sent, None);
        n.mark_out("m1", MsgState::Outbox, Some("rate limited; retry in 1 s"));
        n.mark_out("m1", MsgState::Rejected, Some("refused"));
        n.on_acked("m1", "duplicate");
        assert_eq!((row().state, row().status.as_deref()), (MsgState::Delivered, Some("delivered")));
        n.on_receipt("b", strs(&["m1"]), "read");
        n.mark_out("m1", MsgState::Sent, None);
        assert_eq!(row().state, MsgState::Read);
    }

    #[test]
    fn removing_a_peer_expires_only_what_it_never_got() {
        let n = test_node();
        let me = n.me_hex();
        let msg = |id: &str| Msg { id: id.into(), from: "alice".into(), to: "bob".into(), thread: None, body: "hi".into(), ts: 1, depth: 0 };
        let put = |id: &str, peer: &str, state| {
            let key = persist::key_hex(&n.cfg(), peer).unwrap();
            n.store.put_message(&persist::out_row(&msg(id), &me, Some(&key), peer, state)).unwrap();
        };
        // m1 was delivered before its ack came, m2 waits in the outbox, m3 went to c.
        put("m1", "b", MsgState::Sent);
        n.on_receipt("b", strs(&["m1"]), "delivered");
        put("m2", "b", MsgState::Outbox);
        put("m3", "c", MsgState::Sent);
        let old = n.cfg();
        let mut cfg = (*old).clone();
        cfg.peer.retain(|p| p.name != "b");
        {
            let mut st = n.st.lock().unwrap();
            st.unacked.insert("m1".into(), ("b".into(), msg("m1")));
            st.outbox.entry("b".into()).or_default().push_back(msg("m2"));
            st.unacked.insert("m3".into(), ("c".into(), msg("m3")));
            n.drop_gone(&mut st, &old, &cfg);
            assert!(!st.unacked.contains_key("m1") && !st.outbox.contains_key("b") && st.unacked.contains_key("m3"));
        }
        let row = |id: &str| {
            let r = n.store.get_message(&me, id).unwrap().unwrap();
            (r.state, r.status)
        };
        assert_eq!(row("m1"), (MsgState::Delivered, None));
        assert_eq!(row("m2"), (MsgState::Expired, Some("peer removed".into())));
        assert_eq!(row("m3"), (MsgState::Sent, None));
    }

    #[test]
    fn a_peer_renamed_in_the_config_keeps_what_waits_for_it() {
        let n = test_node();
        let me = n.me_hex();
        let msg = |id: &str| Msg { id: id.into(), from: "alice".into(), to: "bob".into(), thread: None, body: "hi".into(), ts: 1, depth: 0 };
        let key = persist::key_hex(&n.cfg(), "b").unwrap();
        for (id, state) in [("m1", MsgState::Sent), ("m2", MsgState::Outbox)] {
            n.store.put_message(&persist::out_row(&msg(id), &me, Some(&key), "b", state)).unwrap();
        }
        // b is now called b2 under the same key; c's name now stands for a new machine.
        let old = n.cfg();
        let mut cfg = (*old).clone();
        cfg.peer[0].name = "b2".into();
        cfg.peer[1].key = config::encode_key(&[4; 32]);
        let (wtx, mut wrx) = oneshot::channel();
        {
            let mut st = n.st.lock().unwrap();
            st.unacked.insert("m1".into(), ("b".into(), msg("m1")));
            st.outbox.entry("b".into()).or_default().push_back(msg("m2"));
            st.waiters.insert("m2".into(), ("b".into(), wtx));
            st.outbox.entry("c".into()).or_default().push_back(msg("m3"));
            n.drop_gone(&mut st, &old, &cfg);
            assert_eq!(st.unacked["m1"].0, "b2");
            assert_eq!(st.outbox["b2"].iter().map(|m| m.id.as_str()).collect::<Vec<_>>(), ["m2"]);
            assert!(!st.outbox.contains_key("b") && !st.outbox.contains_key("c"));
            assert_eq!(st.waiters["m2"].0, "b2");
        }
        assert!(wrx.try_recv().is_err(), "the sender was told the message failed");
        let state = |id: &str| n.store.get_message(&me, id).unwrap().unwrap().state;
        assert_eq!((state("m1"), state("m2")), (MsgState::Sent, MsgState::Outbox));
    }

    #[test]
    fn a_resend_stored_before_is_a_duplicate_even_when_its_seen_row_is_gone() {
        let n = test_node();
        let mut cfg = (*n.cfg()).clone();
        cfg.notify = false;
        *n.cfg.write().unwrap() = Arc::new(cfg);
        let m = Msg { id: "m1".into(), from: "alice".into(), to: "bob".into(), thread: None, body: "hi".into(), ts: 1, depth: 0 };
        assert_eq!(n.inbound("b", m.clone()).unwrap(), "held until the agent connects");
        // The seen row is pruned after SEEN_DAYS; the message itself is kept for history_days.
        n.store.seen_forget(&persist::key_hex(&n.cfg(), "b").unwrap(), "m1").unwrap();
        assert_eq!(n.inbound("b", m).unwrap(), "duplicate");
        assert_eq!(n.st.lock().unwrap().queues["bob"].len(), 1);
    }

    #[test]
    fn mac_binds_role_and_nonces() {
        let t = "11".repeat(32);
        let a = mac(&t, &["client", "n1", "n2"]);
        assert_ne!(a, mac(&t, &["node", "n1", "n2"]));
        assert_ne!(a, mac(&t, &["client", "n1n", "2"]));
        assert_ne!(a, mac(&"22".repeat(32), &["client", "n1", "n2"]));
        assert_eq!(a, mac(&t, &["client", "n1", "n2"]));
    }
}
