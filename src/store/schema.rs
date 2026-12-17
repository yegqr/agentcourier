//! Schema migrations. Step N brings the database from `user_version` N-1 to N.
//! Never edit a released step; add a new one at the end.

use anyhow::Result;
use rusqlite::Connection;

const MIGRATIONS: &[&str] = &[
    // 1: initial schema
    "CREATE TABLE messages (
        seq INTEGER PRIMARY KEY,
        origin TEXT NOT NULL,
        id TEXT NOT NULL,
        dir TEXT NOT NULL CHECK (dir IN ('in', 'out', 'local')),
        peer_key TEXT,
        peer_name TEXT,
        from_agent TEXT NOT NULL,
        to_agent TEXT NOT NULL,
        thread TEXT,
        body TEXT NOT NULL,
        redacted TEXT NOT NULL DEFAULT '[]',
        file TEXT,
        depth INTEGER NOT NULL DEFAULT 0,
        ts INTEGER NOT NULL,
        state TEXT NOT NULL,
        state_ts INTEGER NOT NULL,
        status TEXT,
        UNIQUE (origin, id)
    );
    CREATE INDEX messages_to_state ON messages (to_agent, state);
    CREATE INDEX messages_thread_ts ON messages (thread, ts);
    CREATE INDEX messages_ts ON messages (ts);
    CREATE INDEX messages_peer ON messages (peer_key, dir, state);

    CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        kind TEXT NOT NULL,
        data TEXT NOT NULL
    );
    CREATE INDEX events_ts ON events (ts);

    CREATE TABLE seen (
        peer_key TEXT NOT NULL,
        id TEXT NOT NULL,
        ts INTEGER NOT NULL,
        PRIMARY KEY (peer_key, id)
    );
    CREATE INDEX seen_ts ON seen (ts);

    CREATE TABLE known_agents (
        peer_key TEXT NOT NULL,
        agent TEXT NOT NULL,
        about TEXT,
        last_seen INTEGER NOT NULL,
        PRIMARY KEY (peer_key, agent)
    );

    CREATE TABLE wake_runs (
        id INTEGER PRIMARY KEY,
        agent TEXT NOT NULL,
        client TEXT NOT NULL,
        trigger_origin TEXT NOT NULL,
        trigger_id TEXT NOT NULL,
        thread TEXT,
        depth INTEGER NOT NULL,
        started INTEGER NOT NULL,
        ended INTEGER,
        exit_code INTEGER,
        outcome TEXT,
        log_path TEXT
    );
    CREATE INDEX wake_runs_agent_started ON wake_runs (agent, started);",
    // 2: optional protections: key check and chain anchor, event hash chain
    "CREATE TABLE meta (
        key TEXT PRIMARY KEY,
        value BLOB NOT NULL
    );
    ALTER TABLE events ADD COLUMN prev BLOB;
    ALTER TABLE events ADD COLUMN hash BLOB;",
];

/// Schema version this build expects.
pub const VERSION: i64 = MIGRATIONS.len() as i64;

/// Run every step above the current `user_version`, each in its own transaction.
pub fn migrate(conn: &mut Connection) -> Result<()> {
    let current: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    anyhow::ensure!(current <= VERSION, "database schema {current} is newer than this build ({VERSION})");
    for (i, step) in MIGRATIONS.iter().enumerate().skip(current as usize) {
        let tx = conn.transaction()?;
        tx.execute_batch(step)?;
        tx.pragma_update(None, "user_version", i as i64 + 1)?;
        tx.commit()?;
    }
    Ok(())
}
