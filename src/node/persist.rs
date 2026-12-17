//! The node's link to its SQLite store: message rows, loading pending state at start, retention, and the
//! one-time import of the state.json written by older versions.
use super::*;
use crate::store::{Dir, HistoryQuery, MsgRow, PruneStats};

/// Store write failures are reported but do not stop the node.
pub(super) fn warn<T>(r: Result<T>) {
    if let Err(e) = r {
        eprintln!("store: {e:#}");
    }
}

/// Hex of the public key of the peer called `name` in the config.
pub(super) fn key_hex(cfg: &Config, name: &str) -> Option<String> {
    cfg.peer(name).and_then(|p| config::decode_key(&p.key).ok()).map(|k| HEXLOWER.encode(&k))
}

/// Current petname of the peer with this hex key.
fn peer_name(cfg: &Config, hex: &str) -> Option<String> {
    let key: [u8; 32] = HEXLOWER.decode(hex.as_bytes()).ok()?.try_into().ok()?;
    cfg.peer_by_key(&key).map(|p| p.name.clone())
}

/// The row of a message for a local agent: local when `ev.origin` is this machine, inbound otherwise.
pub(super) fn event_row(ev: &Event, me: &str) -> MsgRow {
    let local = ev.origin == me;
    MsgRow {
        origin: ev.origin.clone(),
        id: ev.id.clone(),
        dir: if local { Dir::Local } else { Dir::In },
        peer_key: (!local).then(|| ev.origin.clone()),
        peer_name: if local { None } else { ev.from.rsplit_once('@').map(|(_, p)| p.to_string()) },
        from_agent: ev.from.clone(),
        to_agent: ev.to.clone(),
        thread: ev.thread.clone(),
        body: ev.body.clone(),
        redacted: ev.redacted.clone(),
        file: ev.file.clone(),
        depth: 0,
        ts: ev.ts as i64,
        state: MsgState::Queued,
        state_ts: now() as i64,
        status: None,
    }
}

/// The row of a message this machine sends to the peer `peer` (petname) with key `peer_key`.
pub(super) fn out_row(m: &Msg, me: &str, peer_key: Option<&str>, peer: &str, state: MsgState) -> MsgRow {
    MsgRow {
        origin: me.to_string(),
        id: m.id.clone(),
        dir: Dir::Out,
        peer_key: peer_key.map(String::from),
        peer_name: Some(peer.to_string()),
        from_agent: m.from.clone(),
        to_agent: m.to.clone(),
        thread: m.thread.clone(),
        body: m.body.clone(),
        redacted: vec![],
        file: None,
        depth: m.depth.into(),
        ts: m.ts as i64,
        state,
        state_ts: now() as i64,
        status: None,
    }
}

fn event_of(r: MsgRow) -> Event {
    Event { id: r.id, from: r.from_agent, to: r.to_agent, thread: r.thread, body: r.body, ts: r.ts as u64, redacted: r.redacted, file: r.file, origin: r.origin }
}

/// The starting state: pending messages and recently seen agents from the store.
/// Outbound messages to a machine that is no longer paired can never leave, so they expire.
pub(super) fn load(store: &Store, cfg: &Config) -> Result<State> {
    let mut st = State::default();
    for r in store.pending_inbound()? {
        st.queues.entry(r.to_agent.clone()).or_default().push_back(event_of(r));
    }
    for r in store.pending_outbound()? {
        match r.peer_key.as_deref().and_then(|k| peer_name(cfg, k)) {
            Some(p) => st.outbox.entry(p).or_default().push_back(Msg { id: r.id, from: r.from_agent, to: r.to_agent, thread: r.thread, body: r.body, ts: r.ts as u64, depth: r.depth.clamp(0, u32::MAX.into()) as u32 }),
            None => {
                store.set_state(&r.origin, &r.id, MsgState::Expired, Some("peer removed"))?;
            }
        }
    }
    let t = now();
    for k in store.known_all()? {
        if let Some(p) = peer_name(cfg, &k.peer_key)
            && t.saturating_sub(k.last_seen as u64) < SEEN_DAYS * 86400
        {
            st.known.entry(p).or_default().insert(k.agent, Known { about: k.about, last_seen: k.last_seen as u64 });
        }
    }
    Ok(st)
}

/// Moves a state.json left by an older version into an empty store once and renames it to state.json.imported.
/// A file that does not parse is kept as state.json.corrupt and noted in the event log, never dropped.
pub(super) fn import_state(store: &Store, cfg: &Config, me: &str) -> Result<()> {
    let path = config::home().join("state.json");
    let Ok(text) = std::fs::read_to_string(&path) else { return Ok(()) };
    if !store.history(&HistoryQuery { limit: Some(1), ..Default::default() })?.is_empty() {
        return Ok(());
    }
    let saved: Saved = match serde_json::from_str(&text) {
        Ok(s) => s,
        Err(e) => {
            let kept = path.with_extension("json.corrupt");
            std::fs::rename(&path, &kept)?;
            eprintln!("{} could not be read ({e}); kept as {}", path.display(), kept.display());
            store.event("state_corrupt", &json!({"ts": now(), "file": kept.to_string_lossy(), "error": e.to_string()}))?;
            return Ok(());
        }
    };
    let (mut queued, mut outbox, mut known) = (0, 0, 0);
    for (agent, q) in saved.queues {
        for mut ev in q {
            ev.origin = match ev.from.rsplit_once('@') {
                Some((_, p)) => key_hex(cfg, p).unwrap_or_else(|| format!("peer:{p}")),
                None => me.to_string(),
            };
            ev.to = agent.clone();
            queued += usize::from(store.put_message(&event_row(&ev, me))?);
        }
    }
    for (p, q) in saved.outbox {
        let key = key_hex(cfg, &p);
        for m in q {
            outbox += usize::from(store.put_message(&out_row(&m, me, key.as_deref(), &p, MsgState::Outbox))?);
        }
    }
    for (p, agents) in saved.known {
        let Some(key) = key_hex(cfg, &p) else { continue };
        for (a, k) in agents {
            store.known_upsert(&key, &a, k.about.as_deref(), k.last_seen as i64)?;
            known += 1;
        }
    }
    std::fs::rename(&path, path.with_extension("json.imported"))?;
    store.event("state_imported", &json!({"ts": now(), "queued": queued, "outbox": outbox, "known": known}))?;
    Ok(())
}

impl Node {
    /// Hex of this machine's public key: the origin of every message created here.
    pub(super) fn me_hex(&self) -> String {
        HEXLOWER.encode(&self.me.public)
    }

    /// Appends an event to the log. `kind` names what happened; `data` is metadata only, never message text.
    pub(super) fn event(&self, kind: &str, data: Value) {
        warn(self.store.event(kind, &data));
    }

    /// An event in the former audit style, whose `dir` field names its kind.
    pub(super) fn audit(&self, v: Value) {
        let kind = v["dir"].as_str().unwrap_or("audit").to_string();
        self.event(&kind, v);
    }

    pub(super) fn mark(&self, origin: &str, id: &str, state: MsgState, status: Option<&str>) {
        warn(self.store.set_state(origin, id, state, status));
    }

    /// A waiting message was dropped to make room; it stays in history as evicted.
    pub(super) fn evicted(&self, ev: &Event, reason: &str) {
        self.mark(&ev.origin, &ev.id, MsgState::Evicted, Some(reason));
        self.event("evicted", json!({"ts": now(), "id": ev.id, "from": ev.from, "to": ev.to, "bytes": ev.body.len(), "reason": reason}));
    }

    /// The peer took a message we sent. Forward only: a receipt may already have moved it past acked, and then it
    /// keeps the ack's text when it has none.
    pub(super) fn on_acked(&self, id: &str, status: &str) {
        let me = self.me_hex();
        match self.store.advance(&me, id, MsgState::Acked, None, Some(status)) {
            Ok(false) => warn(self.store.fill_status(&me, id, status)),
            r => warn(r),
        }
    }

    /// Moves a message this machine sends to `state` only while it waits to leave or for its answer (outbox or
    /// sent): a resend, retry or late refusal never takes it back from acked, delivered or read.
    pub(super) fn mark_out(&self, id: &str, state: MsgState, status: Option<&str>) {
        warn(self.store.set_state_from(&self.me_hex(), id, state, &[MsgState::Outbox, MsgState::Sent], status));
    }

    /// Deletes final messages and old events past `history_days` (0 keeps everything).
    pub(super) fn prune_history(&self) {
        let days = self.cfg().history_days;
        if days == 0 {
            return;
        }
        match self.store.prune(days, now() as i64) {
            Ok(s) if s != PruneStats::default() => {
                self.event("prune", json!({"ts": now(), "messages": s.messages, "events": s.events, "seen": s.seen, "wake_runs": s.wake_runs}))
            }
            Ok(_) => {}
            Err(e) => eprintln!("history prune failed: {e:#}"),
        }
    }

    /// Removes the lock and socket files before the process exits (stop op, SIGTERM, SIGINT).
    pub(super) fn shutdown(&self) {
        let _ = std::fs::remove_file(config::home().join("node.lock"));
        #[cfg(unix)]
        if let Ok(p) = config::socket_path() {
            let _ = std::fs::remove_file(p);
        }
    }
}
