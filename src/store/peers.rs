//! Per-peer facts: ids already seen (dedupe) and agents each peer announced.

use super::Store;
use anyhow::Result;
use rusqlite::params;

#[derive(Debug, Clone, PartialEq)]
pub struct KnownAgent {
    pub peer_key: String,
    pub agent: String,
    pub about: Option<String>,
    pub last_seen: i64,
}

impl Store {
    /// Remember `(peer_key, id)`. Returns true if it was already seen.
    pub fn seen_check_insert(&self, peer_key: &str, id: &str, ts: i64) -> Result<bool> {
        let n = self.conn().execute("INSERT OR IGNORE INTO seen (peer_key, id, ts) VALUES (?1, ?2, ?3)", params![peer_key, id, ts])?;
        Ok(n == 0)
    }

    /// Forget a seen id, so a message refused for now is taken when it comes again.
    pub fn seen_forget(&self, peer_key: &str, id: &str) -> Result<()> {
        self.conn().execute("DELETE FROM seen WHERE peer_key = ?1 AND id = ?2", params![peer_key, id])?;
        Ok(())
    }

    /// Add an agent or update its description and last seen time.
    pub fn known_upsert(&self, peer_key: &str, agent: &str, about: Option<&str>, last_seen: i64) -> Result<()> {
        self.conn().execute(
            "INSERT INTO known_agents (peer_key, agent, about, last_seen) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (peer_key, agent) DO UPDATE SET about = excluded.about, last_seen = excluded.last_seen",
            params![peer_key, agent, about, last_seen],
        )?;
        Ok(())
    }

    /// Forget an agent, e.g. one not seen for too long.
    pub fn known_remove(&self, peer_key: &str, agent: &str) -> Result<()> {
        self.conn().execute("DELETE FROM known_agents WHERE peer_key = ?1 AND agent = ?2", params![peer_key, agent])?;
        Ok(())
    }

    /// All known agents, ordered by peer then agent.
    pub fn known_all(&self) -> Result<Vec<KnownAgent>> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT peer_key, agent, about, last_seen FROM known_agents ORDER BY peer_key, agent")?;
        let rows = stmt
            .query_map([], |r| Ok(KnownAgent { peer_key: r.get(0)?, agent: r.get(1)?, about: r.get(2)?, last_seen: r.get(3)? }))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
}
