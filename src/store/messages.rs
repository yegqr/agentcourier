//! Message rows: insert, state changes, pending lists, history and thread summaries.

use super::protect::{ENCRYPTED, msg_aad};
use super::{Dir, State, Store, clamp_limit, now};
use anyhow::Result;
use rusqlite::types::Value;
use rusqlite::{OptionalExtension, Row, params, params_from_iter};

/// One message as stored. `redacted` and `file` are JSON in the database.
#[derive(Debug, Clone, PartialEq)]
pub struct MsgRow {
    pub origin: String,
    pub id: String,
    pub dir: Dir,
    pub peer_key: Option<String>,
    pub peer_name: Option<String>,
    pub from_agent: String,
    pub to_agent: String,
    pub thread: Option<String>,
    pub body: String,
    pub redacted: Vec<String>,
    pub file: Option<serde_json::Value>,
    pub depth: i64,
    pub ts: i64,
    pub state: State,
    pub state_ts: i64,
    pub status: Option<String>,
}

/// Filters for [`Store::history`]. Empty fields do not filter.
#[derive(Debug, Default, Clone)]
pub struct HistoryQuery {
    /// Matches either sender or recipient.
    pub agent: Option<String>,
    /// Each one sent or received the message (see [`party_cond`]).
    pub parties: Vec<String>,
    pub peer_key: Option<String>,
    pub thread: Option<String>,
    /// `ts >= since`
    pub since: Option<i64>,
    /// `ts < before`
    pub before: Option<i64>,
    /// Substring of the body, case-insensitive for ASCII.
    pub text: Option<String>,
    /// Default 50, at most 500.
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ThreadSummary {
    pub thread: String,
    /// Sorted, distinct senders and recipients.
    pub participants: Vec<String>,
    pub count: i64,
    pub last_ts: i64,
    /// First 120 characters of the newest body.
    pub last_body: String,
}

const COLUMNS: &str = "origin, id, dir, peer_key, peer_name, from_agent, to_agent, thread, body, redacted, file, depth, ts, state, state_ts, status";

impl Store {
    /// A message row from a query selecting [`COLUMNS`]; protected values are decrypted.
    fn read_row(&self, r: &Row) -> rusqlite::Result<MsgRow> {
        let (origin, id): (String, String) = (r.get("origin")?, r.get("id")?);
        let json_err = |i, e: serde_json::Error| rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, Box::new(e));
        let redacted = match self.reveal(&msg_aad("redacted", &origin, &id), r.get_ref("redacted")?)? {
            Some(j) => serde_json::from_str(&j).map_err(|e| json_err(9, e))?,
            None => vec![ENCRYPTED.to_string()],
        };
        let file = match r.get_ref("file")? {
            rusqlite::types::ValueRef::Null => None,
            v => Some(match self.reveal(&msg_aad("file", &origin, &id), v)? {
                Some(j) => serde_json::from_str(&j).map_err(|e| json_err(10, e))?,
                None => serde_json::Value::from(ENCRYPTED),
            }),
        };
        Ok(MsgRow {
            body: self.body_of(r)?,
            origin,
            id,
            dir: r.get("dir")?,
            peer_key: r.get("peer_key")?,
            peer_name: r.get("peer_name")?,
            from_agent: r.get("from_agent")?,
            to_agent: r.get("to_agent")?,
            thread: r.get("thread")?,
            redacted,
            file,
            depth: r.get("depth")?,
            ts: r.get("ts")?,
            state: r.get("state")?,
            state_ts: r.get("state_ts")?,
            status: r.get("status")?,
        })
    }

    /// The `body` of a row that also selects `origin` and `id`.
    fn body_of(&self, r: &Row) -> rusqlite::Result<String> {
        let (origin, id): (String, String) = (r.get("origin")?, r.get("id")?);
        Ok(self.reveal(&msg_aad("body", &origin, &id), r.get_ref("body")?)?.unwrap_or_else(|| ENCRYPTED.into()))
    }
}

/// Escape `%`, `_` and `\` for `LIKE ... ESCAPE '\'`.
fn like_pattern(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('%');
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

/// SQL condition: `addr` sent or received the message. `addr` is a local agent name, or `agent@machine` for an
/// agent on a paired machine. Inbound rows name the remote sender `agent@machine`; outbound rows keep the bare
/// recipient name and the machine in `peer_name`. The direction is checked, so a local agent never matches a
/// remote agent of the same name.
fn party_cond(addr: &str) -> (String, Vec<Value>) {
    match addr.rsplit_once('@') {
        Some((agent, machine)) => (
            "((dir = 'in' AND from_agent = ?) OR (dir = 'out' AND to_agent = ? AND peer_name = ?))".into(),
            vec![addr.to_string().into(), agent.to_string().into(), machine.to_string().into()],
        ),
        None => ("((dir IN ('out', 'local') AND from_agent = ?) OR (dir IN ('in', 'local') AND to_agent = ?))".into(), vec![addr.to_string().into(), addr.to_string().into()]),
    }
}

impl Store {
    /// Insert a message; an existing `(origin, id)` is left untouched. Returns true if new.
    pub fn put_message(&self, m: &MsgRow) -> Result<bool> {
        let redacted = self.protect(&msg_aad("redacted", &m.origin, &m.id), &serde_json::to_string(&m.redacted)?)?;
        let file = m.file.as_ref().map(|f| self.protect(&msg_aad("file", &m.origin, &m.id), &f.to_string())).transpose()?;
        let body = self.protect(&msg_aad("body", &m.origin, &m.id), &m.body)?;
        let n = self.conn().execute(
            &format!("INSERT OR IGNORE INTO messages ({COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)"),
            params![
                m.origin,
                m.id,
                m.dir,
                m.peer_key,
                m.peer_name,
                m.from_agent,
                m.to_agent,
                m.thread,
                body,
                redacted,
                file,
                m.depth,
                m.ts,
                m.state,
                m.state_ts,
                m.status
            ],
        )?;
        Ok(n == 1)
    }

    /// Move a message to `state` and set its status text. Returns false if no such message.
    pub fn set_state(&self, origin: &str, id: &str, state: State, status: Option<&str>) -> Result<bool> {
        let n = self.conn().execute(
            "UPDATE messages SET state = ?3, state_ts = ?4, status = ?5 WHERE origin = ?1 AND id = ?2",
            params![origin, id, state, now(), status],
        )?;
        Ok(n == 1)
    }

    /// Move a message forward to `state`, only from a state before it (see [`State::earlier`]), never back.
    /// With `peer_key`, only an outbound message sent to that peer moves. `status` replaces the text when given.
    /// Returns false if nothing moved.
    pub fn advance(&self, origin: &str, id: &str, state: State, peer_key: Option<&str>, status: Option<&str>) -> Result<bool> {
        let from: Vec<String> = state.earlier().iter().map(|s| format!("'{}'", s.as_str())).collect();
        if from.is_empty() {
            return Ok(false);
        }
        let sql = format!(
            "UPDATE messages SET state = ?3, state_ts = ?4, status = COALESCE(?5, status) \
             WHERE origin = ?1 AND id = ?2 AND state IN ({}) AND (?6 IS NULL OR (dir = 'out' AND peer_key = ?6))",
            from.join(",")
        );
        let n = self.conn().execute(&sql, params![origin, id, state, now(), status, peer_key])?;
        Ok(n == 1)
    }

    /// Move a message to `state` only from one of the states in `from`, and set its status text.
    /// Returns false if nothing moved.
    pub fn set_state_from(&self, origin: &str, id: &str, state: State, from: &[State], status: Option<&str>) -> Result<bool> {
        let from: Vec<String> = from.iter().map(|s| format!("'{}'", s.as_str())).collect();
        let sql = format!("UPDATE messages SET state = ?3, state_ts = ?4, status = ?5 WHERE origin = ?1 AND id = ?2 AND state IN ({})", from.join(","));
        let n = self.conn().execute(&sql, params![origin, id, state, now(), status])?;
        Ok(n == 1)
    }

    /// Give a message the status text `status` when it has none yet; its state stays.
    pub fn fill_status(&self, origin: &str, id: &str, status: &str) -> Result<bool> {
        let n = self.conn().execute("UPDATE messages SET status = ?3 WHERE origin = ?1 AND id = ?2 AND status IS NULL", params![origin, id, status])?;
        Ok(n == 1)
    }

    /// The highest depth among the inbound and local messages still waiting for `agent`; 0 when none waits.
    pub fn pending_depth(&self, agent: &str) -> Result<i64> {
        let sql = format!("SELECT COALESCE(MAX(depth), 0) FROM messages WHERE dir IN ('in', 'local') AND to_agent = ?1 AND state IN ({})", State::sql_list(false));
        Ok(self.conn().query_row(&sql, [agent], |r| r.get(0))?)
    }

    pub fn get_message(&self, origin: &str, id: &str) -> Result<Option<MsgRow>> {
        let conn = self.conn();
        let row = conn
            .query_row(&format!("SELECT {COLUMNS} FROM messages WHERE origin = ?1 AND id = ?2"), [origin, id], |r| self.read_row(r))
            .optional()?;
        Ok(row)
    }

    /// Inbound and local messages not yet read, answered or evicted, oldest first.
    pub fn pending_inbound(&self) -> Result<Vec<MsgRow>> {
        self.pending("dir IN ('in', 'local')")
    }

    /// Outbound messages not yet acked, rejected or expired, oldest first.
    pub fn pending_outbound(&self) -> Result<Vec<MsgRow>> {
        self.pending("dir = 'out'")
    }

    fn pending(&self, dir_filter: &str) -> Result<Vec<MsgRow>> {
        let sql = format!("SELECT {COLUMNS} FROM messages WHERE {dir_filter} AND state IN ({}) ORDER BY ts, seq", State::sql_list(false));
        let conn = self.conn();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |r| self.read_row(r))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Messages matching all given filters, newest first. When the store has a key, the text filter runs here
    /// on the decrypted bodies instead of in SQL.
    pub fn history(&self, q: &HistoryQuery) -> Result<Vec<MsgRow>> {
        let mut sql = format!("SELECT {COLUMNS} FROM messages WHERE 1");
        let mut args: Vec<Value> = Vec::new();
        let mut add = |cond: &str, vals: Vec<Value>| {
            sql.push_str(" AND ");
            sql.push_str(cond);
            args.extend(vals);
        };
        if let Some(a) = &q.agent {
            add("(from_agent = ? OR to_agent = ?)", vec![a.clone().into(), a.clone().into()]);
        }
        for p in &q.parties {
            let (cond, vals) = party_cond(p);
            add(&cond, vals);
        }
        if let Some(p) = &q.peer_key {
            add("peer_key = ?", vec![p.clone().into()]);
        }
        if let Some(t) = &q.thread {
            add("thread = ?", vec![t.clone().into()]);
        }
        if let Some(s) = q.since {
            add("ts >= ?", vec![s.into()]);
        }
        if let Some(b) = q.before {
            add("ts < ?", vec![b.into()]);
        }
        let text = q.text.as_ref().filter(|_| self.cipher.is_some()).map(|t| t.to_ascii_lowercase());
        if let Some(t) = q.text.as_ref().filter(|_| text.is_none()) {
            add("body LIKE ? ESCAPE '\\'", vec![like_pattern(t).into()]);
        }
        let limit = clamp_limit(q.limit) as usize;
        sql.push_str(" ORDER BY ts DESC, seq DESC");
        if text.is_none() {
            sql.push_str(" LIMIT ?");
            args.push((limit as i64).into());
        }
        let conn = self.conn();
        let mut stmt = conn.prepare(&sql)?;
        let mut out = Vec::new();
        for row in stmt.query_map(params_from_iter(args), |r| self.read_row(r))? {
            let m = row?;
            // Same match as SQL LIKE: case-insensitive for ASCII only.
            if text.as_ref().is_none_or(|t| m.body.to_ascii_lowercase().contains(t.as_str())) {
                out.push(m);
                if out.len() == limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Threads, most recently active first; with `agent`, only threads it took part in.
    pub fn threads(&self, agent: Option<&str>, limit: Option<usize>) -> Result<Vec<ThreadSummary>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT thread, COUNT(*), MAX(ts) FROM messages
             WHERE thread IS NOT NULL
               AND (?1 IS NULL OR thread IN (SELECT thread FROM messages WHERE from_agent = ?1 OR to_agent = ?1))
             GROUP BY thread ORDER BY MAX(ts) DESC LIMIT ?2",
        )?;
        let heads: Vec<(String, i64, i64)> =
            stmt.query_map(params![agent, clamp_limit(limit)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        let mut last = conn.prepare("SELECT origin, id, body FROM messages WHERE thread = ?1 ORDER BY ts DESC, seq DESC LIMIT 1")?;
        let mut who = conn.prepare("SELECT from_agent FROM messages WHERE thread = ?1 UNION SELECT to_agent FROM messages WHERE thread = ?1 ORDER BY 1")?;
        let mut out = Vec::with_capacity(heads.len());
        for (thread, count, last_ts) in heads {
            let body = last.query_row([&thread], |r| self.body_of(r))?;
            let participants = who.query_map([&thread], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            out.push(ThreadSummary { participants, count, last_ts, last_body: body.chars().take(120).collect(), thread });
        }
        Ok(out)
    }

    /// Threads of `party` (see [`party_cond`]), most recently active first. Unlike [`Store::threads`], counts,
    /// participants and the last body come only from the messages `party` sent or received.
    pub fn party_threads(&self, party: &str, limit: Option<usize>) -> Result<Vec<ThreadSummary>> {
        let (cond, vals) = party_cond(party);
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT thread, COUNT(*), MAX(ts) FROM messages WHERE thread IS NOT NULL AND {cond} GROUP BY thread ORDER BY MAX(ts) DESC LIMIT ?"))?;
        let mut args = vals.clone();
        args.push(clamp_limit(limit).into());
        let heads: Vec<(String, i64, i64)> = stmt.query_map(params_from_iter(args), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        let mut last = conn.prepare(&format!("SELECT origin, id, body FROM messages WHERE thread = ? AND {cond} ORDER BY ts DESC, seq DESC LIMIT 1"))?;
        let mut who = conn.prepare(&format!("SELECT from_agent FROM messages WHERE thread = ? AND {cond} UNION SELECT to_agent FROM messages WHERE thread = ? AND {cond} ORDER BY 1"))?;
        let mut out = Vec::with_capacity(heads.len());
        for (thread, count, last_ts) in heads {
            let one: Vec<Value> = std::iter::once(Value::from(thread.clone())).chain(vals.iter().cloned()).collect();
            let body = last.query_row(params_from_iter(one.clone()), |r| self.body_of(r))?;
            let participants = who.query_map(params_from_iter(one.iter().chain(&one)), |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            out.push(ThreadSummary { participants, count, last_ts, last_body: body.chars().take(120).collect(), thread });
        }
        Ok(out)
    }
}
