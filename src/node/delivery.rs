//! Message delivery: admission, queues, presence and acknowledgements.
use super::*;
use crate::wake::{Cause, Decision, Outcome, Running, Trigger, WakeRule};

const WAKING: &str = "held; waking agent";
const HELD: &str = "held until the agent connects";
const DUPLICATE: &str = "duplicate";

/// Platform notifier; the text travels in an environment variable, never in a command line.
fn notifier(text: &str) -> Option<tokio::process::Command> {
    let mut c;
    if cfg!(windows) {
        const PS: &str = "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]|Out-Null;\
            $x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02);\
            $t=$x.GetElementsByTagName('text');$t.Item(0).AppendChild($x.CreateTextNode('agentcourier'))|Out-Null;\
            $t.Item(1).AppendChild($x.CreateTextNode($env:AGENTCOURIER_NOTE))|Out-Null;\
            [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show([Windows.UI.Notifications.ToastNotification]::new($x))";
        c = tokio::process::Command::new("powershell.exe");
        c.args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", PS]);
        #[cfg(windows)]
        c.creation_flags(0x0800_0000);
    } else if cfg!(target_os = "macos") {
        c = tokio::process::Command::new("osascript");
        c.args(["-e", "display notification (system attribute \"AGENTCOURIER_NOTE\") with title \"agentcourier\""]);
    } else if std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some() {
        c = tokio::process::Command::new("notify-send");
        c.args(["agentcourier", text]);
    } else {
        return None;
    }
    c.env("AGENTCOURIER_NOTE", text);
    Some(c)
}

/// A refusal the sender should retry: this side is busy, not unwilling. `after` is in seconds.
#[derive(Debug)]
pub(super) struct Busy {
    pub(super) why: &'static str,
    pub(super) after: u32,
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.why)
    }
}

impl std::error::Error for Busy {}

impl Node {
    pub(super) fn admit(&self, peer: &str, id: &str) -> Result<bool> {
        let guard = self.guard();
        let mut st = self.st.lock().unwrap();
        let rate = guard.cfg.per_minute.max(1) as f64;
        let b = st.buckets.entry(peer.to_string()).or_insert((rate, Instant::now()));
        b.0 = (b.0 + b.1.elapsed().as_secs_f64() * rate / 60.0).min(rate);
        b.1 = Instant::now();
        if b.0 < 1.0 {
            // The sender may come back when the next token is free.
            let after = ((1.0 - b.0) * 60.0 / rate).ceil() as u32;
            return Err(Busy { why: "rate limited", after: after.max(1) }.into());
        }
        b.0 -= 1.0;
        drop(st);
        let key = persist::key_hex(&self.cfg(), peer).ok_or_else(|| anyhow!("unknown peer"))?;
        // Kept in the store, so a message resent after a restart is still recognized.
        Ok(!self.store.seen_check_insert(&key, id, now() as i64)?)
    }

    pub(super) fn inbound(self: &Arc<Self>, peer: &str, m: Msg) -> Result<String> {
        let guard = self.guard();
        if !valid_name(&m.from) || !(m.to == "*" || valid_name(&m.to)) || !valid_thread(&m.thread) || !valid_name(&m.id) {
            bail!("invalid message");
        }
        if m.body.len() > guard.cfg.max_bytes {
            bail!("message larger than {} bytes", guard.cfg.max_bytes);
        }
        if !self.admit(peer, &m.id)? {
            return Ok(DUPLICATE.into());
        }
        let origin = persist::key_hex(&self.cfg(), peer).ok_or_else(|| anyhow!("unknown peer"))?;
        let (body, redacted) = guard.clean(&m.body);
        let ev = Event { id: m.id, from: format!("{}@{peer}", m.from), to: m.to, thread: m.thread, body, ts: m.ts, redacted: strs(&redacted), file: None, origin };
        let mut audit = json!({"ts": now(), "dir": "in", "peer": peer, "id": ev.id, "from": ev.from, "to": ev.to, "bytes": ev.body.len(), "redacted": ev.redacted});
        let (from, to, id, key) = (ev.from.clone(), ev.to.clone(), ev.id.clone(), ev.origin.clone());
        let r = self.deliver_at(ev, m.depth);
        if r.as_ref().is_err_and(|e| e.is::<Busy>()) {
            // Not taken, so the resend must not look like a duplicate.
            persist::warn(self.store.seen_forget(&key, &id));
        }
        audit["status"] = outcome(&r);
        self.audit(audit);
        if r.as_deref().is_ok_and(|s| s != DUPLICATE) {
            self.alert(&from, &to, "Message");
        }
        r
    }

    /// Queues an event for local agents and wakes their sessions.
    pub(super) fn deliver(self: &Arc<Self>, ev: Event) -> Result<String> {
        self.deliver_at(ev, 0)
    }

    /// Like `deliver` for a message that went through `depth` wakes; an agent with a wake rule and no session is woken.
    pub(super) fn deliver_at(self: &Arc<Self>, ev: Event, depth: u32) -> Result<String> {
        let mut st = self.st.lock().unwrap();
        let targets: Vec<String> = if ev.to == "*" {
            let mut names: Vec<String> = st.sessions.keys().cloned().collect();
            // Copying one message into every session would leak it into unrelated projects.
            if names.len() > 1 {
                names.sort();
                bail!("several agents are running here; address one of them by name: {}", names.join(", "));
            }
            names
        } else {
            vec![ev.to.clone()]
        };
        let targets = if targets.is_empty() { vec!["*".to_string()] } else { targets };
        if targets.iter().any(|t| !st.queues.contains_key(t)) && st.queues.len() >= QUEUES_MAX {
            return Err(Busy { why: "too many waiting queues", after: 30 }.into());
        }
        // Stored before anyone is told it arrived; the queues only cache the pending rows.
        let mut row = persist::event_row(&ev, &self.me_hex());
        row.depth = depth.into();
        if let [t] = targets.as_slice() {
            row.to_agent = t.clone();
        }
        match self.store.put_message(&row) {
            Ok(true) => {}
            // Stored before: a resend whose seen row was pruned. It was queued the first time.
            Ok(false) => return Ok(DUPLICATE.into()),
            Err(e) => {
                eprintln!("store: {e:#}");
                return Err(Busy { why: "receiver busy (store write failed)", after: 30 }.into());
            }
        }
        // Bound the total like each queue: drop the oldest waiting messages of the largest queue first.
        let need = ev.body.len() * targets.len();
        let mut queued: usize = st.queues.values().flatten().map(|e| e.body.len()).sum();
        while queued + need > QUEUED_BYTES_MAX {
            let largest = st.queues.iter().max_by_key(|(_, q)| q.iter().map(|e| e.body.len()).sum::<usize>()).map(|(k, _)| k.clone());
            match largest.and_then(|k| st.queues.get_mut(&k).and_then(VecDeque::pop_front)) {
                Some(e) => {
                    queued -= e.body.len();
                    self.evicted(&e, "too many bytes waiting");
                }
                None => break,
            }
        }
        let mut live = false;
        for t in &targets {
            if !st.queues.contains_key(t) && st.queues.len() >= QUEUES_MAX {
                return Err(Busy { why: "too many waiting queues", after: 30 }.into());
            }
            let q = st.queues.entry(t.clone()).or_default();
            if q.len() >= QUEUE_MAX
                && let Some(e) = q.pop_front()
            {
                self.evicted(&e, "queue full");
            }
            q.push_back(Event { to: t.clone(), ..ev.clone() });
            let about = st.sessions.get(t).and_then(|s| s.about.clone());
            let _ = self.watch.send(json!({"ev": "arrived", "to": t, "about": about, "from": ev.from, "file": ev.file.is_some()}).to_string());
            if let Some(s) = st.sessions.get(t) {
                // Both the channel pusher and a waiting courier_inbox must wake; the stored permit covers a pusher that is busy.
                s.notify.notify_waiters();
                s.notify.notify_one();
                live = true;
            }
        }
        if live {
            return Ok("delivered".into());
        }
        let cfg = self.cfg();
        if cfg.wake_rule.iter().any(|r| r.agent == ev.to) {
            return Ok(self.wake(&mut st, &ev, depth).into());
        }
        let wake = &cfg.wake;
        let due = |k: &str, every: Duration| st.woken.get(k).is_none_or(|t| t.elapsed() > every);
        if !wake.is_empty() && ev.to != "*" && due(&ev.to, WAKE_EVERY) && due("", Duration::from_secs(5)) {
            st.woken.insert(ev.to.clone(), Instant::now());
            st.woken.insert(String::new(), Instant::now());
            let mut cmd = tokio::process::Command::new(&wake[0]);
            cmd.args(&wake[1..]).env("AGENTCOURIER_NAME", &ev.to).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            match cmd.spawn() {
                Ok(mut c) => {
                    tokio::spawn(async move { let _ = c.wait().await; });
                    return Ok("held; waking agent".into());
                }
                Err(e) => eprintln!("wake {}: {e}", wake[0]),
            }
        }
        Ok(HELD.into())
    }

    /// A message waits for `ev.to`, which has a wake rule and no session: start a run, or record why not.
    /// Messages for an agent that is being woken wait for that run, which reads its inbox.
    fn wake(self: &Arc<Self>, st: &mut State, ev: &Event, depth: u32) -> &'static str {
        if st.wakes.contains_key(&ev.to) {
            return WAKING;
        }
        let cfg = self.cfg();
        let t = Trigger { to_agent: &ev.to, from: &ev.from, thread: ev.thread.as_deref(), depth };
        match wake::decide(&cfg.wake_rule, &cfg.wake_limits, &t, &*self.runner.history, now()) {
            Decision::Hold(reason) => {
                self.event("wake_hold", json!({"ts": now(), "agent": ev.to, "from": ev.from, "id": ev.id, "thread": ev.thread, "depth": depth, "reason": reason}));
                self.retry_wake(st, &ev.to, reason);
                HELD
            }
            Decision::Wake(rule) => {
                // Counted as running from now on, so the limits hold while the run waits to start.
                let reserved = self.runner.history.begin(&rule.agent);
                st.wakes.insert(rule.agent.clone(), Waking { wake_id: None, depth });
                let cause = Cause { origin: ev.origin.clone(), id: ev.id.clone(), from: ev.from.clone(), thread: ev.thread.clone(), depth };
                let (n, rule) = (self.clone(), rule.clone());
                tokio::spawn(async move { n.run_wake(rule, cause, reserved).await });
                WAKING
            }
        }
    }

    /// Tries `agent` again once a hold that passes by itself is over; one timer per agent at a time.
    fn retry_wake(self: &Arc<Self>, st: &mut State, agent: &str, reason: &str) {
        let cfg = self.cfg();
        let Some(rule) = cfg.wake_rule.iter().find(|r| r.agent == agent) else { return };
        let Some(secs) = wake::retry_after(reason, rule, &*self.runner.history, now()) else { return };
        if !st.wake_retry.insert(agent.to_string()) {
            return;
        }
        let (n, agent) = (self.clone(), agent.to_string());
        tokio::spawn(async move {
            sleep(Duration::from_secs(secs)).await;
            n.st.lock().unwrap().wake_retry.remove(&agent);
            n.follow_up(&agent);
        });
    }

    /// Starts a run when messages still wait for `agent`: after its run ended (they came after the run read its
    /// inbox), when a hold has passed, or at node start. The waiting messages are tried newest first with the usual
    /// rule, limits and depth, and the first one allowed starts the run, so a message the rule holds never strands
    /// an allowed one behind it.
    pub(super) fn follow_up(self: &Arc<Self>, agent: &str) {
        let mut st = self.st.lock().unwrap();
        if st.sessions.contains_key(agent) {
            return;
        }
        let waiting: Vec<Event> = st.queues.get(agent).map(|q| q.iter().rev().cloned().collect()).unwrap_or_default();
        let depth_of = |ev: &Event| match self.store.get_message(&ev.origin, &ev.id) {
            Ok(Some(r)) => r.depth.clamp(0, u32::MAX.into()) as u32,
            _ => wake::DEPTH_MAX,
        };
        let cfg = self.cfg();
        let hold = |ev: &Event, depth: u32| {
            let t = Trigger { to_agent: &ev.to, from: &ev.from, thread: ev.thread.as_deref(), depth };
            match wake::decide(&cfg.wake_rule, &cfg.wake_limits, &t, &*self.runner.history, now()) {
                Decision::Wake(_) => None,
                Decision::Hold(reason) => Some(reason),
            }
        };
        let tried: Vec<(&Event, u32, Option<&str>)> = waiting.iter().map(|ev| (ev, depth_of(ev))).map(|(ev, d)| (ev, d, hold(ev, d))).collect();
        // When none is allowed, the newest held for a reason that passes records it and is tried again later;
        // else the newest records why it is held.
        let passes = |r: Option<&str>| r.is_some_and(|r| cfg.wake_rule.iter().any(|w| w.agent == agent && wake::retry_after(r, w, &*self.runner.history, now()).is_some()));
        let pick = tried.iter().find(|t| t.2.is_none()).or_else(|| tried.iter().find(|t| passes(t.2))).or(tried.first());
        if let Some(&(ev, depth, _)) = pick {
            self.wake(&mut st, ev, depth);
        }
    }

    /// Starts the run after WAKE_DEBOUNCE, so messages sent together are read together, and logs its end.
    async fn run_wake(self: Arc<Self>, rule: WakeRule, mut cause: Cause, reserved: Running) {
        sleep(WAKE_DEBOUNCE).await;
        // The run reads every waiting message, so it counts as deep as the deepest of them.
        let deepest = self.store.pending_depth(&rule.agent).unwrap_or_else(|e| {
            eprintln!("store: {e:#}");
            wake::DEPTH_MAX.into()
        });
        cause.depth = cause.depth.max(deepest.clamp(0, u32::MAX.into()) as u32);
        let started = Instant::now();
        let run = self.runner.start(&rule, &cause);
        drop(reserved);
        let mut run = match run {
            Ok(r) => r,
            Err(e) => {
                self.st.lock().unwrap().wakes.remove(&rule.agent);
                self.event("wake_error", json!({"ts": now(), "agent": rule.agent, "error": format!("{e:#}")}));
                return;
            }
        };
        if let Some(w) = self.st.lock().unwrap().wakes.get_mut(&rule.agent) {
            w.wake_id = Some(run.wake_id.clone());
            w.depth = cause.depth;
        }
        let client = serde_json::to_value(rule.client).unwrap_or_default();
        self.event(
            "wake",
            json!({"ts": now(), "agent": rule.agent, "client": client, "wake_id": run.wake_id, "from": cause.from, "id": cause.id, "thread": cause.thread, "depth": cause.depth, "log": run.log}),
        );
        let outcome = (&mut run.task).await.unwrap_or(Outcome::Failed);
        self.st.lock().unwrap().wakes.remove(&rule.agent);
        let code = self.store.wake_run(run.id).ok().flatten().and_then(|w| w.exit_code);
        self.event("wake_end", json!({"ts": now(), "agent": rule.agent, "outcome": outcome.as_str(), "exit_code": code, "secs": started.elapsed().as_secs()}));
        // The run's own session closes a moment after the run ends.
        sleep(Duration::from_secs(1)).await;
        self.follow_up(&rule.agent);
    }

    /// The session of a woken agent names its run: what it sends then counts one wake more than the run's trigger.
    /// An unknown run gets the highest depth, so its messages wake nobody.
    pub(super) async fn wake_depth(&self, agent: &str, wake_id: &str) -> u32 {
        // The run's id is recorded a moment after its process starts.
        for _ in 0..20 {
            if let Some(w) = self.st.lock().unwrap().wakes.get(agent).filter(|w| w.wake_id.as_deref() == Some(wake_id)) {
                return w.depth.saturating_add(1);
            }
            sleep(Duration::from_millis(50)).await;
        }
        wake::DEPTH_MAX
    }

    /// Moves a received or local message forward to `state`; true if it moved, so each step is reported once.
    pub(super) fn advance(&self, ev: &Event, state: MsgState) -> bool {
        self.store.advance(&ev.origin, &ev.id, state, None, None).unwrap_or_else(|e| {
            eprintln!("store: {e:#}");
            false
        })
    }

    /// Tells the machines that sent these messages that they reached an agent session ("delivered") or were read.
    /// Only machines that announce CAP_RECEIPTS get one. A local message needs none: its one row already holds the
    /// state. Best effort: a machine that is offline now hears nothing.
    pub(super) fn receipt<'a>(&self, evs: impl IntoIterator<Item = &'a Event>, state: &str) {
        if !self.caps.contains(&CAP_RECEIPTS) {
            return;
        }
        let cfg = self.cfg();
        let mut by_peer: HashMap<&str, Vec<String>> = HashMap::new();
        for e in evs {
            if let Some(p) = cfg.peer.iter().find(|p| config::decode_key(&p.key).is_ok_and(|k| HEXLOWER.encode(&k) == e.origin)) {
                by_peer.entry(&p.name).or_default().push(e.id.clone());
            }
        }
        let st = self.st.lock().unwrap();
        for (peer, ids) in by_peer {
            let Some(l) = st.links.get(peer).filter(|_| has_cap(&st, peer, CAP_RECEIPTS)) else { continue };
            for ids in ids.chunks(RECEIPT_IDS) {
                let _ = l.tx.send(P2p::Receipt { ids: ids.to_vec(), state: state.into(), ts: now() });
            }
        }
    }

    /// `peer` says messages we sent it reached an agent session or were read. Only our own messages to that peer
    /// move, and only forward; unknown states and ids are ignored.
    pub(super) fn on_receipt(&self, peer: &str, ids: Vec<String>, state: &str) {
        let state = match state {
            "delivered" => MsgState::Delivered,
            "read" => MsgState::Read,
            _ => return,
        };
        let Some(key) = persist::key_hex(&self.cfg(), peer) else { return };
        let me = self.me_hex();
        for id in ids.iter().take(RECEIPT_IDS).filter(|id| valid_name(id)) {
            match self.store.advance(&me, id, state, Some(&key), None) {
                Ok(true) => self.event("receipt", json!({"ts": now(), "id": id, "state": state.as_str(), "peer": peer})),
                Ok(false) => {}
                Err(e) => eprintln!("store: {e:#}"),
            }
        }
    }

    pub(super) fn presence(&self, st: &State) -> P2p {
        let cfg = self.cfg();
        let owner = Some(cfg.owner.clone()).filter(|o| !o.is_empty()).or_else(|| std::env::var("USER").or_else(|_| std::env::var("USERNAME")).ok());
        let about = st.sessions.iter().filter_map(|(k, s)| s.about.clone().map(|a| (k.clone(), a))).collect();
        P2p::Presence { agents: st.sessions.keys().cloned().collect(), owner, about, caps: self.caps.iter().map(|c| c.to_string()).collect() }
    }

    pub(super) fn broadcast_presence(&self, st: &State) {
        let p = self.presence(st);
        for l in st.links.values() {
            let _ = l.tx.send(p.clone());
        }
    }

    /// Desktop notice that names only the sender; message text never reaches the notifier.
    pub(super) fn alert(&self, from: &str, to: &str, what: &str) {
        if !self.cfg().notify {
            return;
        }
        {
            let mut st = self.st.lock().unwrap();
            if st.notified.get(from).is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
                return;
            }
            if st.notified.len() > 1024 {
                st.notified.clear();
            }
            st.notified.insert(from.to_string(), Instant::now());
        }
        if let Some(mut cmd) = notifier(&format!("{what} from {from} for {to}")) {
            cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
            if let Ok(mut c) = cmd.spawn() {
                tokio::spawn(async move { let _ = c.wait().await; });
            }
        }
    }

    /// Sends waiting messages to `peer` while fewer than INFLIGHT wait for an answer, skipping those a busy peer asked to hold back.
    pub(super) fn pump(&self, st: &mut State, peer: &str) {
        let Some(tx) = st.links.get(peer).map(|l| l.tx.clone()) else { return };
        let mut busy = st.unacked.values().filter(|(p, _)| p == peer).count();
        let t = Instant::now();
        let State { outbox, unacked, due, .. } = st;
        let Some(q) = outbox.get_mut(peer) else { return };
        while busy < INFLIGHT {
            let Some(i) = q.iter().position(|m| due.get(&m.id).is_none_or(|d| d.0 <= t)) else { break };
            let m = q.remove(i).unwrap();
            self.mark_out(&m.id, MsgState::Sent, None);
            let _ = tx.send(P2p::Msg(m.clone()));
            unacked.insert(m.id.clone(), (peer.to_string(), m));
            busy += 1;
        }
        if q.is_empty() {
            outbox.remove(peer);
        }
    }

    /// A busy peer refused `m` for now: it waits in the outbox and goes again after the delay the peer asked for,
    /// spread a little so a refused batch does not come back all at once.
    pub(super) fn retry_later(self: &Arc<Self>, st: &mut State, peer: &str, m: Msg, after: u32, why: &str) {
        let tries = st.due.get(&m.id).map_or(0, |d| d.1).saturating_add(1);
        // Older peers name no delay; back off by attempts instead.
        let secs = (if after > 0 { u64::from(after) } else { 1 << tries.min(8) }).clamp(1, RETRY_MAX);
        let spread = u64::from(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().subsec_nanos()) % (secs * 500 + 1);
        let wait = Duration::from_millis(secs * 1000 + spread);
        self.mark_out(&m.id, MsgState::Outbox, Some(&format!("{why}; retry in {} s", wait.as_secs().max(1))));
        st.due.insert(m.id.clone(), (Instant::now() + wait, tries));
        st.outbox.entry(peer.to_string()).or_default().push_front(m);
        let (n, p) = (self.clone(), peer.to_string());
        tokio::spawn(async move {
            sleep(wait).await;
            let mut st = n.st.lock().unwrap();
            n.pump(&mut st, &p);
        });
    }

    async fn await_ack(&self, id: &str, wrx: oneshot::Receiver<(bool, String)>, wait: Duration, peer: &str) -> Result<String> {
        match timeout(wait, wrx).await {
            Ok(Ok((true, s))) => Ok(s),
            Ok(Ok((false, s))) => bail!("rejected by {peer}: {s}"),
            _ => {
                self.st.lock().unwrap().waiters.remove(id);
                Ok("queued; will be sent when the peer is reachable".into())
            }
        }
    }

    /// Sends a message and records the outcome in the event log, failures included.
    pub(super) async fn send(self: &Arc<Self>, from: &str, to: &str, text: &str, thread: Option<String>, depth: u32) -> Result<Value> {
        let id = config::random_hex(16);
        let r = self.send_msg(&id, from, to, text, thread, depth).await;
        let (status, redacted) = match &r {
            Ok(v) => (v["status"].clone(), v["redacted"].clone()),
            Err(e) => (format!("error: {e}").into(), Value::Null),
        };
        let peer = split_addr(to).ok().and_then(|(_, p)| p);
        self.audit(json!({"ts": now(), "dir": "out", "peer": peer, "id": id, "from": from, "to": to, "bytes": text.len(), "redacted": redacted, "status": status}));
        r
    }

    async fn send_msg(self: &Arc<Self>, id: &str, from: &str, to: &str, text: &str, thread: Option<String>, depth: u32) -> Result<Value> {
        let guard = self.guard();
        if text.len() > guard.cfg.max_bytes {
            bail!("message larger than {} bytes", guard.cfg.max_bytes);
        }
        if !valid_thread(&thread) {
            bail!("invalid thread id (letters, digits, - _ . up to 64)");
        }
        let (agent, peer) = split_addr(to)?;
        let (body, redacted) = guard.clean(text);
        let (id, ts, me) = (id.to_string(), now(), self.me_hex());
        let status = match &peer {
            None => self.deliver_at(Event { id: id.clone(), from: from.into(), to: agent, thread, body, ts, redacted: strs(&redacted), file: None, origin: me }, depth)?,
            Some(p) => {
                let key = persist::key_hex(&self.cfg(), p).ok_or_else(|| anyhow!("unknown peer {p:?}; see courier_peers"))?;
                let m = Msg { id: id.clone(), from: from.into(), to: agent, thread, body, ts, depth };
                // A frame over the link's limit would drop the connection on every attempt and never leave.
                let size = serde_json::to_vec(&P2p::Msg(m.clone()))?.len();
                if size > wire::MAX_MSG {
                    bail!("message too large to send: {size} bytes once encoded, a link carries at most {}", wire::MAX_MSG);
                }
                let (wtx, wrx) = oneshot::channel();
                {
                    let mut st = self.st.lock().unwrap();
                    if st.outbox.get(p).is_some_and(|q| q.len() >= QUEUE_MAX) {
                        bail!("outbox for {p} is full");
                    }
                    // Stored before the caller hears it was sent or queued.
                    self.store.put_message(&persist::out_row(&m, &me, Some(&key), p, MsgState::Outbox))?;
                    st.outbox.entry(p.clone()).or_default().push_back(m);
                    st.waiters.insert(id.clone(), (p.clone(), wtx));
                    self.pump(&mut st, p);
                }
                self.await_ack(&id, wrx, ACK_WAIT, p).await?
            }
        };
        Ok(json!({"id": id, "status": status, "redacted": redacted}))
    }
}
