//! Optional hash chain over the event log: each chained event stores `prev`, the hash of the chained event
//! before it, and `hash` = BLAKE2s(prev, id, ts, kind, data), data being the plaintext JSON. Pruning keeps the
//! hash of the last deleted chained event as the anchor the remaining chain starts from.
//!
//! It finds an event that was edited, inserted or deleted in the middle of the log. It does not find events
//! cut off at the end, or a chain rewritten from the edit point on by someone with write access; keep a copy of
//! a recent hash elsewhere for that.

use super::protect::event_aad;
use super::{Store, meta_get};
use anyhow::{Result, bail};
use blake2::{Blake2s256, Digest};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension};

const ANCHOR: &str = "chain_anchor";

/// Result of [`Store::verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainReport {
    /// The oldest stored chained event; earlier events were written while the chain was off. None: no chain yet.
    pub start: Option<i64>,
    /// Chained events that checked out, oldest first, up to the first bad one.
    pub checked: usize,
    /// The first event whose link or hash does not match: it, or the chained event before it, was changed.
    pub first_bad: Option<i64>,
}

pub(super) fn link(prev: &[u8], id: i64, ts: i64, kind: &str, data: &str) -> Vec<u8> {
    let mut h = Blake2s256::new();
    h.update(prev);
    h.update(id.to_le_bytes());
    h.update(ts.to_le_bytes());
    h.update((kind.len() as u64).to_le_bytes());
    h.update(kind);
    h.update(data);
    h.finalize().to_vec()
}

/// The hash the first stored chained event links to: the anchor left by pruning, else zeros.
fn anchor(conn: &Connection) -> Result<Vec<u8>> {
    Ok(meta_get(conn, ANCHOR)?.unwrap_or_else(|| vec![0; 32]))
}

/// The hash the next event links to: the newest chained event, else the anchor.
pub(super) fn head(conn: &Connection) -> Result<Vec<u8>> {
    match conn.query_row("SELECT hash FROM events WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1", [], |r| r.get(0)).optional()? {
        Some(h) => Ok(h),
        None => anchor(conn),
    }
}

/// Before events matching `gone` (SQL with `?1`) are deleted, keep the newest chained one's hash as the anchor.
pub(super) fn keep_anchor(conn: &Connection, gone: &str, arg: i64) -> Result<()> {
    conn.execute(
        &format!("INSERT OR REPLACE INTO meta (key, value) SELECT '{ANCHOR}', hash FROM events WHERE ({gone}) AND hash IS NOT NULL ORDER BY id DESC LIMIT 1"),
        [arg],
    )?;
    Ok(())
}

impl Store {
    /// Walk the hash chain of the event log and report the first event that does not match.
    /// Encrypted events need the store key.
    pub fn verify_chain(&self) -> Result<ChainReport> {
        let conn = self.conn();
        let mut prev = anchor(&conn)?;
        let mut report = ChainReport { start: None, checked: 0, first_bad: None };
        let mut stmt = conn.prepare("SELECT id, ts, kind, data, prev, hash FROM events WHERE hash IS NOT NULL ORDER BY id")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            report.start.get_or_insert(id);
            let data = r.get_ref(3)?;
            if matches!(data, ValueRef::Blob(_)) && self.cipher.is_none() {
                bail!("event {id} is encrypted; checking the chain needs the store key");
            }
            let blob = |i| r.get_ref(i).map(|v| v.as_blob().map(<[u8]>::to_vec).unwrap_or_default());
            let (stored_prev, hash) = (blob(4)?, blob(5)?);
            let ok = match (self.reveal(&event_aad(id), data)?, r.get_ref(2)?.as_str()) {
                (Some(d), Ok(kind)) => stored_prev == prev && link(&prev, id, r.get(1)?, kind, &d) == hash,
                _ => false,
            };
            if !ok {
                report.first_bad = Some(id);
                break;
            }
            prev = hash;
            report.checked += 1;
        }
        Ok(report)
    }
}
