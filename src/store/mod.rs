//! SQLite store for messages, history, events, dedupe, known agents and wake runs.
//!
//! One [`Store`] holds one connection behind a mutex, so it is `Send + Sync` and
//! every method takes `&self`. The schema lives in `schema.rs` and is upgraded by
//! numbered steps keyed on `PRAGMA user_version`.
//!
//! Tables:
//! - `messages`: every inbound, outbound and local message. `seq` is an explicit
//!   `INTEGER PRIMARY KEY` (the stable rowid, named so it does not shadow the
//!   builtin `rowid`). `origin` is the public key hex of the machine that created
//!   the message, or `local`; `(origin, id)` is unique because inbound ids are
//!   chosen by the remote side. `body` is already masked by the guard, `redacted`
//!   is a JSON array of strings, `file` is optional JSON, `depth` guards wake loops.
//!   `ts` and `state_ts` are unix seconds.
//! - `events`: append-only log; `id` is the cursor for readers.
//! - `seen`: `(peer_key, id)` pairs already accepted, so dedupe survives restarts.
//! - `known_agents`: agents announced by each peer.
//! - `wake_runs`: one row per headless agent run.
//! - `meta`: key check of the store key and anchor of the event hash chain.
//!
//! Optional protections (see [`StoreOptions`]): encryption at rest of bodies, redacted text, file names and
//! event data (`protect.rs`), and a hash chain over the event log (`chain.rs`).
//!
//! Message states: inbound and local messages go `queued` -> `pushed` ->
//! `read` / `answered` / `evicted`; outbound go `outbox` -> `sent` ->
//! `acked` -> `delivered` -> `read` (receipts from the receiver) or `rejected` / `expired`. `queued`, `pushed`, `outbox` and `sent` are
//! pending; the rest are final. [`Store::prune`] only deletes final messages.

mod chain;
mod events;
mod messages;
mod peers;
mod protect;
mod schema;
#[cfg(test)]
mod tests;

use crate::security::Key;
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension};
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use chain::ChainReport;
pub use events::{EventRow, NewWakeRun, WakeRun};
pub use messages::{HistoryQuery, MsgRow, ThreadSummary};
pub use peers::KnownAgent;
pub use protect::{ENCRYPTED, StoreOptions};

/// Default and maximum number of rows a list query returns.
const DEFAULT_LIMIT: usize = 50;
const MAX_LIMIT: usize = 500;

pub struct Store {
    conn: Mutex<Connection>,
    cipher: Option<Key>,
    encrypt: bool,
    chain: bool,
}

impl Store {
    /// Open or create the database file (mode 0600 on Unix) and bring the schema up to date.
    pub fn open(path: &Path) -> Result<Store> {
        Store::open_with(path, StoreOptions::default())
    }

    /// [`Store::open`] with optional protections. A key other than the one the database was encrypted with is
    /// refused. With `encrypt`, plaintext values written earlier are encrypted here.
    pub fn open_with(path: &Path, opts: StoreOptions) -> Result<Store> {
        anyhow::ensure!(opts.cipher.is_some() || !opts.encrypt, "store encryption needs a key");
        create_private(path)?;
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Store::init(conn, opts)
    }

    /// Open an existing database without write access, for readers such as tests and viewers.
    pub fn open_read_only(path: &Path) -> Result<Store> {
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).with_context(|| format!("open {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(Store { conn: Mutex::new(conn), cipher: None, encrypt: false, chain: false })
    }

    /// In-memory database for tests.
    pub fn open_memory() -> Result<Store> {
        Store::init(Connection::open_in_memory()?, StoreOptions::default())
    }

    fn init(mut conn: Connection, opts: StoreOptions) -> Result<Store> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(Duration::from_secs(5))?;
        schema::migrate(&mut conn)?;
        if opts.encrypt {
            // Deleted and overwritten plaintext is zeroed in the file, not left in free space.
            conn.pragma_update(None, "secure_delete", "ON")?;
        }
        let store = Store { conn: Mutex::new(conn), cipher: opts.cipher, encrypt: opts.encrypt, chain: opts.chain };
        store.check_key()?;
        store.encrypt_existing()?;
        Ok(store)
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock leaves no half-done SQL behind
        // (statements are atomic), so a poisoned lock is safe to reuse.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Delete final messages, events, wake runs and seen ids older than `history_days`.
    /// A message's age counts from when it became final (`state_ts`); pending messages are kept whatever their age.
    /// With the hash chain on, events go oldest id first and stop at the first recent one, so the rest still links.
    pub fn prune(&self, history_days: u32, now: i64) -> Result<PruneStats> {
        let cutoff = now - i64::from(history_days) * 86_400;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let finals = State::sql_list(true);
        let gone = if self.chain {
            "id < COALESCE((SELECT MIN(id) FROM events WHERE ts >= ?1), (SELECT MAX(id) + 1 FROM events), 0)"
        } else {
            "ts < ?1"
        };
        chain::keep_anchor(&tx, gone, cutoff)?;
        let stats = PruneStats {
            messages: tx.execute(&format!("DELETE FROM messages WHERE state_ts < ?1 AND state IN ({finals})"), [cutoff])?,
            events: tx.execute(&format!("DELETE FROM events WHERE {gone}"), [cutoff])?,
            wake_runs: tx.execute("DELETE FROM wake_runs WHERE started < ?1", [cutoff])?,
            seen: tx.execute("DELETE FROM seen WHERE ts < ?1", [cutoff])?,
        };
        tx.commit()?;
        Ok(stats)
    }
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0)).optional()?)
}

/// Rows deleted by [`Store::prune`], per table.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PruneStats {
    pub messages: usize,
    pub events: usize,
    pub wake_runs: usize,
    pub seen: usize,
}

/// Create the file with mode 0600 if missing, and tighten the mode if it exists.
fn create_private(path: &Path) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let file = opts.open(path).with_context(|| format!("create {}", path.display()))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    opts.open(path).with_context(|| format!("create {}", path.display()))?;
    Ok(())
}

/// Unix seconds as local `YYYY-MM-DD HH:MM`, formatted by SQLite so no time crate is needed.
pub fn local_times(ts: &[i64]) -> Result<Vec<String>> {
    let conn = Connection::open_in_memory()?;
    let mut stmt = conn.prepare("SELECT strftime('%Y-%m-%d %H:%M', ?1, 'unixepoch', 'localtime')")?;
    let out = ts.iter().map(|t| stmt.query_row([t], |r| r.get(0))).collect::<rusqlite::Result<_>>()?;
    Ok(out)
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn clamp_limit(limit: Option<usize>) -> i64 {
    limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT) as i64
}

/// Direction of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
    Local,
}

impl Dir {
    pub fn as_str(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
            Dir::Local => "local",
        }
    }
}

impl FromStr for Dir {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Dir> {
        Ok(match s {
            "in" => Dir::In,
            "out" => Dir::Out,
            "local" => Dir::Local,
            _ => anyhow::bail!("unknown direction {s:?}"),
        })
    }
}

/// Delivery state of a message. See the module doc for the transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Queued,
    Pushed,
    Read,
    Answered,
    Evicted,
    Outbox,
    Sent,
    Acked,
    Delivered,
    Rejected,
    Expired,
}

impl State {
    pub const ALL: [State; 11] = [
        State::Queued,
        State::Pushed,
        State::Read,
        State::Answered,
        State::Evicted,
        State::Outbox,
        State::Sent,
        State::Acked,
        State::Delivered,
        State::Rejected,
        State::Expired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            State::Queued => "queued",
            State::Pushed => "pushed",
            State::Read => "read",
            State::Answered => "answered",
            State::Evicted => "evicted",
            State::Outbox => "outbox",
            State::Sent => "sent",
            State::Acked => "acked",
            State::Delivered => "delivered",
            State::Rejected => "rejected",
            State::Expired => "expired",
        }
    }

    /// True when nothing more will happen to the message.
    pub fn is_final(self) -> bool {
        !matches!(self, State::Queued | State::Pushed | State::Outbox | State::Sent)
    }

    /// The states a message may move forward from into `self`: inbound queued -> pushed -> read,
    /// outbound outbox -> sent -> acked -> delivered -> read. Empty for states that are only set directly.
    pub fn earlier(self) -> &'static [State] {
        match self {
            State::Pushed => &[State::Queued],
            State::Acked => &[State::Outbox, State::Sent],
            State::Delivered => &[State::Outbox, State::Sent, State::Acked],
            State::Read => &[State::Queued, State::Pushed, State::Outbox, State::Sent, State::Acked, State::Delivered],
            _ => &[],
        }
    }

    /// Quoted SQL list of the final (or pending) states, for `IN (...)`.
    fn sql_list(is_final: bool) -> String {
        let names: Vec<String> = State::ALL.iter().filter(|s| s.is_final() == is_final).map(|s| format!("'{}'", s.as_str())).collect();
        names.join(",")
    }
}

impl FromStr for State {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<State> {
        State::ALL.into_iter().find(|st| st.as_str() == s).ok_or_else(|| anyhow::anyhow!("unknown state {s:?}"))
    }
}

macro_rules! sql_text_enum {
    ($t:ty) => {
        impl ToSql for $t {
            fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
                Ok(ToSqlOutput::from(self.as_str()))
            }
        }
        impl FromSql for $t {
            fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
                value.as_str()?.parse().map_err(|e: anyhow::Error| FromSqlError::Other(e.into()))
            }
        }
    };
}
sql_text_enum!(Dir);
sql_text_enum!(State);
