//! Optional encryption at rest of message bodies, redacted text, file names and event data.
//!
//! An encrypted value is stored as a BLOB in the [`Key::seal`] format; plaintext values stay TEXT, so both
//! kinds live side by side. The associated data names the table, column and row, so a value copied to another
//! row or column does not decrypt. A value that cannot be decrypted (no key, or moved or edited) reads as
//! [`ENCRYPTED`], never as some other row's text.

use super::Store;
use crate::security::Key;
use anyhow::Result;
use rusqlite::types::{Value, ValueRef};
use rusqlite::params;

/// What an unreadable encrypted value reads as.
pub const ENCRYPTED: &str = "[encrypted]";

const KEY_CHECK: &str = "key_check";

/// How to open the store. The default is the plain store: no key, no encryption, no hash chain.
#[derive(Default)]
pub struct StoreOptions {
    /// Reads values encrypted earlier; with `encrypt`, also encrypts.
    pub cipher: Option<Key>,
    /// Encrypt new values, and at open every plaintext one. Needs `cipher`.
    pub encrypt: bool,
    /// Link new events into the hash chain (see [`Store::verify_chain`]).
    pub chain: bool,
}

/// Associated data: length-prefixed parts, so no two places share one.
fn aad(parts: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in parts {
        out.extend_from_slice(&(p.len() as u32).to_le_bytes());
        out.extend_from_slice(p.as_bytes());
    }
    out
}

pub(super) fn msg_aad(column: &str, origin: &str, id: &str) -> Vec<u8> {
    aad(&["messages", column, origin, id])
}

pub(super) fn event_aad(id: i64) -> Vec<u8> {
    aad(&["events", "data", &id.to_string()])
}

impl Store {
    /// The key new values are encrypted with, when encryption is on.
    fn sealer(&self) -> Option<&Key> {
        self.cipher.as_ref().filter(|_| self.encrypt)
    }

    pub(super) fn encrypting(&self) -> bool {
        self.sealer().is_some()
    }

    /// Stored form of `text`: encrypted when encryption is on, else plain TEXT.
    pub(super) fn protect(&self, aad: &[u8], text: &str) -> Result<Value> {
        Ok(match self.sealer() {
            Some(k) => Value::Blob(k.seal(aad, text.as_bytes())?),
            None => Value::Text(text.to_string()),
        })
    }

    /// Text of a stored value; None when it is encrypted and cannot be decrypted.
    pub(super) fn reveal(&self, aad: &[u8], v: ValueRef) -> rusqlite::Result<Option<String>> {
        match v {
            ValueRef::Blob(b) => Ok(self.cipher.as_ref().and_then(|k| k.open(aad, b)).and_then(|p| String::from_utf8(p).ok())),
            ValueRef::Text(t) => Ok(Some(String::from_utf8_lossy(t).into_owned())),
            other => Err(rusqlite::Error::InvalidColumnType(0, "protected value".into(), other.data_type())),
        }
    }

    /// Refuse a key other than the one the database was encrypted with; record the key on first use.
    pub(super) fn check_key(&self) -> Result<()> {
        let Some(k) = &self.cipher else { return Ok(()) };
        let place = aad(&["meta", KEY_CHECK]);
        let conn = self.conn();
        let stored = super::meta_get(&conn, KEY_CHECK)?;
        match stored {
            Some(s) => anyhow::ensure!(
                k.open(&place, &s).is_some(),
                "the store key does not match the key this database was encrypted with; put back the right store.key or agentcourier-store-key credential"
            ),
            None if self.encrypt => {
                conn.execute("INSERT INTO meta (key, value) VALUES (?1, ?2)", params![KEY_CHECK, k.seal(&place, b"agentcourier store key")?])?;
            }
            None => {}
        }
        Ok(())
    }

    /// Encrypt every plaintext protected value in one transaction, then drop the old pages from the WAL.
    pub(super) fn encrypt_existing(&self) -> Result<()> {
        let Some(k) = self.sealer() else { return Ok(()) };
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let seal = |aad: &[u8], v: Value| -> Result<Value> {
            Ok(match v {
                Value::Text(t) => Value::Blob(k.seal(aad, t.as_bytes())?),
                other => other,
            })
        };
        let msgs: Vec<(i64, String, String, Value, Value, Value)> = tx
            .prepare("SELECT seq, origin, id, body, redacted, file FROM messages WHERE typeof(body) = 'text' OR typeof(redacted) = 'text' OR typeof(file) = 'text'")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (seq, origin, id, body, redacted, file) in &msgs {
            tx.execute(
                "UPDATE messages SET body = ?2, redacted = ?3, file = ?4 WHERE seq = ?1",
                params![
                    seq,
                    seal(&msg_aad("body", origin, id), body.clone())?,
                    seal(&msg_aad("redacted", origin, id), redacted.clone())?,
                    seal(&msg_aad("file", origin, id), file.clone())?
                ],
            )?;
        }
        let events: Vec<(i64, Value)> =
            tx.prepare("SELECT id, data FROM events WHERE typeof(data) = 'text'")?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
        for (id, data) in &events {
            tx.execute("UPDATE events SET data = ?2 WHERE id = ?1", params![id, seal(&event_aad(*id), data.clone())?])?;
        }
        tx.commit()?;
        if !msgs.is_empty() || !events.is_empty() {
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        Ok(())
    }
}
