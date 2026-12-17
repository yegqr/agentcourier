//! Event log (cursor reads) and wake run records.

use super::protect::{ENCRYPTED, event_aad};
use super::{Store, chain, clamp_limit, now};
use anyhow::Result;
use rusqlite::params;

#[derive(Debug, Clone, PartialEq)]
pub struct EventRow {
    /// Cursor: strictly increasing, never reused.
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub data: serde_json::Value,
}

/// What a wake run was started for.
#[derive(Debug, Clone, PartialEq)]
pub struct NewWakeRun {
    pub agent: String,
    pub client: String,
    pub trigger_origin: String,
    pub trigger_id: String,
    pub thread: Option<String>,
    pub depth: i64,
    pub log_path: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WakeRun {
    pub id: i64,
    pub run: NewWakeRun,
    pub started: i64,
    pub ended: Option<i64>,
    pub exit_code: Option<i64>,
    pub outcome: Option<String>,
}

impl Store {
    /// Append an event; returns its cursor id.
    pub fn event(&self, kind: &str, data: &serde_json::Value) -> Result<i64> {
        self.event_at(now(), kind, data)
    }

    pub(super) fn event_at(&self, ts: i64, kind: &str, data: &serde_json::Value) -> Result<i64> {
        let data = data.to_string();
        let mut conn = self.conn();
        if !self.encrypting() && !self.chain {
            conn.execute("INSERT INTO events (ts, kind, data) VALUES (?1, ?2, ?3)", params![ts, kind, data])?;
            return Ok(conn.last_insert_rowid());
        }
        // The id is part of the encryption's associated data and of the hash, so insert first, then fill in.
        let tx = conn.transaction()?;
        tx.execute("INSERT INTO events (ts, kind, data) VALUES (?1, ?2, '')", params![ts, kind])?;
        let id = tx.last_insert_rowid();
        let (prev, hash) = if self.chain {
            let prev = chain::head(&tx)?;
            let hash = chain::link(&prev, id, ts, kind, &data);
            (Some(prev), Some(hash))
        } else {
            (None, None)
        };
        tx.execute("UPDATE events SET data = ?2, prev = ?3, hash = ?4 WHERE id = ?1", params![id, self.protect(&event_aad(id), &data)?, prev, hash])?;
        tx.commit()?;
        Ok(id)
    }

    /// Events with id above `cursor`, oldest first. Start with cursor 0.
    pub fn events_after(&self, cursor: i64, limit: Option<usize>) -> Result<Vec<EventRow>> {
        self.query_events("SELECT id, ts, kind, data FROM events WHERE id > ?1 ORDER BY id LIMIT ?2", params![cursor, clamp_limit(limit)])
    }

    /// The newest events, oldest first.
    pub fn events_last(&self, limit: Option<usize>) -> Result<Vec<EventRow>> {
        self.query_events(
            "SELECT id, ts, kind, data FROM (SELECT id, ts, kind, data FROM events ORDER BY id DESC LIMIT ?1) ORDER BY id",
            params![clamp_limit(limit)],
        )
    }

    fn query_events(&self, sql: &str, args: impl rusqlite::Params) -> Result<Vec<EventRow>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(args, |r| {
            let id = r.get(0)?;
            Ok((id, r.get(1)?, r.get(2)?, self.reveal(&event_aad(id), r.get_ref(3)?)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, kind, data) = row?;
            let data = match data {
                Some(d) => serde_json::from_str(&d)?,
                None => ENCRYPTED.into(),
            };
            out.push(EventRow { id, ts, kind, data });
        }
        Ok(out)
    }

    /// Record the start of a wake run; returns its id.
    pub fn wake_start(&self, w: &NewWakeRun) -> Result<i64> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO wake_runs (agent, client, trigger_origin, trigger_id, thread, depth, started, log_path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![w.agent, w.client, w.trigger_origin, w.trigger_id, w.thread, w.depth, now(), w.log_path],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Record the end of a wake run. Returns false if no such run.
    pub fn wake_finish(&self, id: i64, exit_code: Option<i64>, outcome: &str) -> Result<bool> {
        let n = self
            .conn()
            .execute("UPDATE wake_runs SET ended = ?2, exit_code = ?3, outcome = ?4 WHERE id = ?1", params![id, now(), exit_code, outcome])?;
        Ok(n == 1)
    }

    /// Latest wake runs, newest first.
    pub fn wake_runs(&self, limit: Option<usize>) -> Result<Vec<WakeRun>> {
        self.wake_runs_of(None, limit)
    }

    /// Latest wake runs of `agent` (all agents when None), newest first.
    pub fn wake_runs_of(&self, agent: Option<&str>, limit: Option<usize>) -> Result<Vec<WakeRun>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, agent, client, trigger_origin, trigger_id, thread, depth, log_path, started, ended, exit_code, outcome
             FROM wake_runs WHERE ?1 IS NULL OR agent = ?1 ORDER BY started DESC, id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![agent, clamp_limit(limit)], wake_row)?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// The wake run with this id.
    pub fn wake_run(&self, id: i64) -> Result<Option<WakeRun>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, agent, client, trigger_origin, trigger_id, thread, depth, log_path, started, ended, exit_code, outcome FROM wake_runs WHERE id = ?1",
        )?;
        Ok(stmt.query_map([id], wake_row)?.next().transpose()?)
    }

    /// Number of wake runs for `agent` started at or after `since` (for rate limits).
    pub fn wake_count_since(&self, agent: &str, since: i64) -> Result<i64> {
        let n = self.conn().query_row("SELECT COUNT(*) FROM wake_runs WHERE agent = ?1 AND started >= ?2", params![agent, since], |r| r.get(0))?;
        Ok(n)
    }

    /// Number of wake runs caused by `thread` started at or after `since`, across all agents.
    pub fn wake_thread_count_since(&self, thread: &str, since: i64) -> Result<i64> {
        let n = self.conn().query_row("SELECT COUNT(*) FROM wake_runs WHERE thread = ?1 AND started >= ?2", params![thread, since], |r| r.get(0))?;
        Ok(n)
    }

    /// When the newest wake run of `agent` started.
    pub fn wake_last_start(&self, agent: &str) -> Result<Option<i64>> {
        let t = self.conn().query_row("SELECT MAX(started) FROM wake_runs WHERE agent = ?1", [agent], |r| r.get(0))?;
        Ok(t)
    }
}

fn wake_row(r: &rusqlite::Row) -> rusqlite::Result<WakeRun> {
    Ok(WakeRun {
        id: r.get(0)?,
        run: NewWakeRun {
            agent: r.get(1)?,
            client: r.get(2)?,
            trigger_origin: r.get(3)?,
            trigger_id: r.get(4)?,
            thread: r.get(5)?,
            depth: r.get(6)?,
            log_path: r.get(7)?,
        },
        started: r.get(8)?,
        ended: r.get(9)?,
        exit_code: r.get(10)?,
        outcome: r.get(11)?,
    })
}
