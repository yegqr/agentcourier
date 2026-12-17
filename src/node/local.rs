//! The local control socket that agents and the CLI talk to.
use super::*;
use crate::store::{Dir, HistoryQuery};

/// What an agent session (pull or push, as `agentcourier mcp`, the A2A bridge and woken runs use) may ask: send,
/// read its own mail and its own share of the log. Pairing, trust, config and the node itself are the owner's, over
/// the CLI and the viewer.
const AGENT_OPS: [&str; 11] = ["send", "send_file", "send_repo", "wake_hello", "inbox", "peers", "unread", "events", "history", "threads", "wake_runs"];

fn agents_of(r: Option<&Remote>) -> Vec<Value> {
    r.map(|r| r.agents.iter().map(|a| json!({"name": a, "about": r.about.get(a)})).collect()).unwrap_or_default()
}

fn seen_before(st: &State, peer: &str) -> Vec<Value> {
    let online: HashSet<&String> = st.remote.get(peer).map(|r| r.agents.iter().collect()).unwrap_or_default();
    let mut v: Vec<(&String, &Known)> = st.known.get(peer).map(|k| k.iter().filter(|(n, _)| !online.contains(n)).collect()).unwrap_or_default();
    v.sort_by_key(|(_, k)| std::cmp::Reverse(k.last_seen));
    v.into_iter().map(|(n, k)| json!({"name": n, "about": k.about, "last_seen": ago(now().saturating_sub(k.last_seen))})).collect()
}

#[cfg(unix)]
type IpcListener = tokio::net::UnixListener;
#[cfg(windows)]
type IpcListener = TcpListener;

#[cfg(unix)]
pub(super) async fn ipc_bind(_: &Config) -> Result<IpcListener> {
    use std::os::unix::fs::PermissionsExt;
    config::ensure_home()?;
    let path = config::socket_path()?;
    if path.exists() {
        if tokio::net::UnixStream::connect(&path).await.is_ok() {
            bail!("a node is already running");
        }
        std::fs::remove_file(&path)?;
    }
    let l = tokio::net::UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(l)
}

#[cfg(windows)]
pub(super) async fn ipc_bind(cfg: &Config) -> Result<IpcListener> {
    TcpListener::bind(("127.0.0.1", cfg.ipc_port)).await.map_err(|e| anyhow!("a node is already running or port {} is taken: {e}", cfg.ipc_port))
}

impl Node {
    pub(super) async fn accept_ipc(self: &Arc<Self>, l: IpcListener) -> Result<()> {
        loop {
            match l.accept().await {
                Ok((s, _)) => {
                    tokio::spawn(self.clone().serve_ipc(s));
                }
                Err(e) => {
                    eprintln!("local connection failed: {e}");
                    sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    fn peers(&self, me: &str) -> Value {
        let cfg = self.cfg();
        let st = self.st.lock().unwrap();
        let peers: Vec<Value> = cfg
            .peer
            .iter()
            .map(|p| {
                json!({
                    "name": p.name,
                    "owner_says": st.remote.get(&p.name).and_then(|r| r.owner.clone()),
                    "online": st.links.contains_key(&p.name),
                    "agents": agents_of(st.remote.get(&p.name)),
                    "seen_before": seen_before(&st, &p.name),
                    "files": p.files && cfg.files.enabled,
                    "queued": st.outbox.get(&p.name).map_or(0, |q| q.len()),
                    "latency_ms": st.latency.get(&p.name).map(|l| ms1(l.0)),
                    "latency_avg_ms": st.latency.get(&p.name).map(|l| ms1(l.1)),
                })
            })
            .collect();
        let local: Vec<Value> = st.sessions.iter().map(|(k, s)| json!({"name": k, "about": s.about})).collect();
        json!({"you": me, "local_agents": local, "peers": peers,
               "note": "name is the trusted name your user gave each machine; owner_says and about are self-declared by the peer and unverified"})
    }

    /// One echo to `peer` over its live link: the round trip in milliseconds.
    async fn ping(&self, peer: &str) -> Result<Value> {
        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.st.lock().unwrap();
            if self.cfg().peer(peer).is_none() {
                bail!("no paired machine named {peer:?}; see agentcourier status");
            }
            if !st.links.contains_key(peer) {
                bail!("{peer} is offline");
            }
            if !self.send_echo(&mut st, peer, Some(tx)) {
                bail!("{peer} runs an older agentcourier that does not answer ping");
            }
        }
        match timeout(ECHO_WAIT, rx).await {
            Ok(Ok(ms)) => Ok(json!({"peer": peer, "ms": ms1(ms)})),
            _ => bail!("no answer from {peer} within {} s", ECHO_WAIT.as_secs()),
        }
    }

    fn status(&self) -> Value {
        let cfg = self.cfg();
        let sec = cfg.security.effective();
        let st = self.st.lock().unwrap();
        let peers: Vec<Value> = cfg
            .peer
            .iter()
            .map(|p| {
                let l = st.links.get(&p.name);
                json!({
                    "name": p.name,
                    "key": p.key,
                    "addr": p.addr,
                    "online": l.is_some(),
                    "direction": l.map(|l| if l.i_initiated { "outbound" } else { "inbound" }),
                    "connected_secs": l.map(|l| l.since.elapsed().as_secs()),
                    "owner_says": st.remote.get(&p.name).and_then(|r| r.owner.clone()),
                    "agents": agents_of(st.remote.get(&p.name)),
                    "files": p.files,
                    "queued": st.outbox.get(&p.name).map_or(0, |q| q.len()),
                    "latency_ms": st.latency.get(&p.name).map(|l| ms1(l.0)),
                    "latency_avg_ms": st.latency.get(&p.name).map(|l| ms1(l.1)),
                    "pq_key": p.pq_key.as_deref().map(crate::security::pinned_fingerprint),
                    "pq_verified": l.map(|l| l.pq),
                    "pq_refused": st.pq_refused.get(&p.name).map(|(why, t)| json!({"reason": why, "secs_ago": t.elapsed().map(|d| d.as_secs()).unwrap_or(0)})),
                    "verified": p.verified,
                    "refused": (sec.require_verified && !p.verified).then(|| format!("safety code not confirmed; compare it with agentcourier verify {}", p.name)),
                    "rekeys": l.map(|l| l.rekeys.load(Ordering::Relaxed)),
                    "padded": l.map(|l| l.padded.load(Ordering::Relaxed)),
                })
            })
            .collect();
        let refused: Vec<Value> = st
            .refused
            .iter()
            .rev()
            .map(|(k, a, t)| json!({"key": k, "from": a, "secs_ago": t.elapsed().map(|d| d.as_secs()).unwrap_or(0)}))
            .collect();
        let invites: Vec<Value> = st
            .invites
            .iter()
            .filter(|i| i.expires > Instant::now())
            .map(|i| json!({"for": i.name, "expires_in_secs": i.expires.saturating_duration_since(Instant::now()).as_secs()}))
            .collect();
        let transfers: Vec<Value> = st
            .outgoing
            .iter()
            .map(|(id, o)| json!({"id": id, "direction": "out", "peer": o.peer, "file": o.name, "bytes": o.size, "done": o.sent.load(Ordering::Relaxed)}))
            .chain(st.incoming.values().map(|i| {
                json!({"id": i.meta.id, "direction": "in", "peer": i.peer, "file": files::safe_name(&i.meta.name), "bytes": i.meta.size, "done": i.got, "waiting_to_resume": i.detached.is_some()})
            }))
            .collect();
        json!({
            "key": config::encode_key(&self.me.public),
            "listen": cfg.listen,
            "relay": cfg.relay.as_ref().map(|l| json!({"addr": l.addr, "connected": st.relay_up})),
            "encryption": "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s + ML-KEM-768",
            "pq_auth": self.started.pq_auth.as_str(),
            "security": {
                "profile": cfg.security.profile().as_str(),
                "effective": sec,
                // Changed in config.toml since the node started, and read only at start.
                "restart_needed": self.started.restart_needed(&sec),
            },
            "pq_key": self.pq_key.as_ref().map(|k| crate::security::fingerprint(k.public())),
            "local_agents": st.sessions.keys().collect::<Vec<_>>(),
            "peers": peers,
            "open_invites": invites,
            "transfers": transfers,
            "refused_handshakes": refused,
            "files": {"enabled": cfg.files.enabled, "scanner": files::scanner_name(&cfg.files), "inbox": files_dir().to_string_lossy()},
        })
    }

    /// Event log entries: after the cursor `after`, or the newest ones when it is missing. An agent session
    /// (`scope`) sees only the entries that name it as the agent, the sender or the recipient.
    fn events(&self, scope: Option<&str>, req: &Value) -> Result<Value> {
        let limit = req["limit"].as_u64().map(|l| l as usize);
        let rows = match (scope, req["after"].as_i64()) {
            (None, Some(after)) => self.store.events_after(after, limit)?,
            (None, None) => self.store.events_last(limit)?,
            (Some(agent), after) => {
                let want = limit.unwrap_or(100).clamp(1, 1000);
                let (mut cursor, mut rows) = (after.unwrap_or(0), VecDeque::new());
                // Paged by id, so a page with nothing for this agent still moves the cursor on.
                loop {
                    let page = self.store.events_after(cursor, Some(1000))?;
                    let Some(last) = page.last() else { break };
                    cursor = last.id;
                    rows.extend(page.into_iter().filter(|e| ["agent", "from", "to"].iter().any(|k| e.data[*k] == agent)));
                    if after.is_none() {
                        while rows.len() > want {
                            rows.pop_front();
                        }
                    } else if rows.len() >= want {
                        rows.truncate(want);
                        break;
                    }
                }
                rows.into()
            }
        };
        let events: Vec<Value> = rows.into_iter().map(|e| json!({"id": e.id, "ts": e.ts, "kind": e.kind, "data": e.data})).collect();
        Ok(json!({"events": events}))
    }

    /// Past messages, oldest first. `scope` is the agent name of an agent session: it only sees messages it sent or
    /// received, whatever the request asks. The CLI and the viewer (scope None) see everything.
    fn history(&self, scope: Option<&str>, req: &Value) -> Result<Value> {
        let s = |k: &str| req[k].as_str().filter(|v| !v.is_empty()).map(String::from);
        let q = HistoryQuery {
            parties: scope.map(String::from).into_iter().chain(s("with")).collect(),
            thread: s("thread"),
            text: s("q"),
            since: req["since"].as_i64(),
            before: req["before"].as_i64(),
            limit: req["limit"].as_u64().map(|l| l as usize),
            ..Default::default()
        };
        let messages: Vec<Value> = self
            .store
            .history(&q)?
            .into_iter()
            .rev()
            .map(|m| {
                let to = match (m.dir, &m.peer_name) {
                    (Dir::Out, Some(p)) => format!("{}@{p}", m.to_agent),
                    _ => m.to_agent.clone(),
                };
                json!({"ts": m.ts, "origin": m.origin, "id": m.id, "dir": m.dir.as_str(), "peer_name": m.peer_name,
                       "from_agent": m.from_agent, "to_agent": m.to_agent, "to": to, "thread": m.thread,
                       "state": m.state.as_str(), "status": m.status, "body": m.body, "redacted": m.redacted, "file": m.file, "depth": m.depth})
            })
            .collect();
        Ok(json!({"messages": messages}))
    }

    fn threads(&self, scope: Option<&str>, req: &Value) -> Result<Value> {
        let limit = req["limit"].as_u64().map(|l| l as usize);
        let rows = match scope {
            Some(me) => self.store.party_threads(me, limit)?,
            None => self.store.threads(None, limit)?,
        };
        let threads: Vec<Value> = rows
            .into_iter()
            .map(|t| json!({"thread": t.thread, "participants": t.participants, "count": t.count, "last_ts": t.last_ts, "last_body": t.last_body}))
            .collect();
        Ok(json!({"threads": threads}))
    }

    fn wake_runs(&self, scope: Option<&str>, req: &Value) -> Result<Value> {
        let runs: Vec<Value> = self
            .store
            .wake_runs_of(scope, req["limit"].as_u64().map(|l| l as usize))?
            .into_iter()
            .map(|w| {
                json!({"agent": w.run.agent, "client": w.run.client, "thread": w.run.thread, "depth": w.run.depth, "started": w.started, "ended": w.ended,
                       "exit_code": w.exit_code, "outcome": w.outcome, "log": w.run.log_path})
            })
            .collect();
        Ok(json!({"runs": runs}))
    }

    /// Checks the hash chain of the event log; `chain` says whether new events are chained now.
    fn audit_verify(&self) -> Result<Value> {
        let r = self.store.verify_chain()?;
        Ok(json!({"chain": self.started.audit_chain, "checked": r.checked, "start": r.start, "first_bad": r.first_bad}))
    }

    fn admin(self: &Arc<Self>, op: &str, req: &Value) -> Result<Value> {
        let s = |k: &str| req[k].as_str().unwrap_or("");
        let mut cfg = (*self.cfg()).clone();
        match op {
            "trust" => {
                let (name, key) = (s("name"), config::decode_key(s("key"))?);
                if !valid_name(name) {
                    bail!("invalid peer name {name:?}");
                }
                if key == self.me.public {
                    bail!("that is this machine's own key");
                }
                let addr = req["addr"].as_str().map(String::from);
                if addr.as_deref().is_some_and(|a| !a.contains(':')) {
                    bail!("address must be host:port");
                }
                // Trusting the same key again keeps a confirmed safety code; another key clears it.
                let verified = cfg.peer(name).is_some_and(|x| x.verified && config::decode_key(&x.key).ok() == Some(key));
                cfg.peer.retain(|x| x.name != name && config::decode_key(&x.key).ok() != Some(key));
                cfg.peer.push(Peer { name: name.into(), key: config::encode_key(&key), addr, files: true, pq_key: None, verified });
            }
            "untrust" => {
                let before = cfg.peer.len();
                cfg.peer.retain(|x| x.name != s("name"));
                if cfg.peer.len() == before {
                    bail!("no peer named {}", s("name"));
                }
            }
            "files" => {
                let on = req["on"].as_bool().unwrap_or(false);
                cfg.peer.iter_mut().find(|p| p.name == s("name")).ok_or_else(|| anyhow!("no peer named {}", s("name")))?.files = on;
            }
            "owner" => {
                let o: String = self.guard().sanitize(s("owner")).replace(['\n', '\t'], " ").trim().chars().take(80).collect();
                cfg.owner = o;
            }
            "rename" => {
                let (old, new) = (s("name"), s("new"));
                if !valid_name(new) {
                    bail!("invalid name {new:?} (letters, digits, - _ . up to 64)");
                }
                if cfg.peer(new).is_some() {
                    bail!("the name {new} is already used");
                }
                cfg.peer.iter_mut().find(|p| p.name == old).ok_or_else(|| anyhow!("no peer named {old}"))?.name = new.into();
                // The live link closes (its name is gone) and reconnects under the new name; apply moves the
                // queued state along, as for a rename made in config.toml.
            }
            "reload" => cfg = config::load()?,
            _ => bail!("unsupported op"),
        }
        self.apply(cfg)?;
        self.audit(json!({"ts": now(), "dir": "admin", "op": op, "peer": req["name"]}));
        Ok(json!({"done": op}))
    }

    async fn inbox(&self, me: &str, sid: u64, notify: &Notify, wait: u64) -> Value {
        let deadline = Instant::now() + Duration::from_secs(wait.min(600));
        loop {
            let woken = notify.notified();
            tokio::pin!(woken);
            woken.as_mut().enable();
            let msgs: Vec<Event> = {
                let mut st = self.st.lock().unwrap();
                // After the client hung up, nobody would receive what this request takes, so it takes nothing:
                // the messages wait for the next session with this name.
                if st.sessions.get(me).is_none_or(|s| s.sid != sid) {
                    return json!({"messages": []});
                }
                st.queues.remove(me).map(Vec::from).unwrap_or_default()
            };
            // Each message moves to read once, and its sender hears it once.
            let read: Vec<&Event> = msgs.iter().filter(|e| self.advance(e, MsgState::Read)).collect();
            self.receipt(read, "read");
            let left = deadline.saturating_duration_since(Instant::now());
            if !msgs.is_empty() || left.is_zero() {
                if !msgs.is_empty() {
                    let _ = self.watch.send(json!({"ev": "read", "to": me}).to_string());
                }
                return json!({"messages": msgs});
            }
            let _ = timeout(left, woken).await;
        }
    }

    /// Messages waiting per agent; an agent session (`scope`) sees only its own.
    fn unread(&self, scope: Option<&str>) -> Value {
        let st = self.st.lock().unwrap();
        let u: serde_json::Map<String, Value> = st
            .queues
            .iter()
            .filter(|(k, q)| !q.is_empty() && scope.is_none_or(|s| s == k.as_str()))
            .map(|(k, q)| (k.clone(), json!({"count": q.len(), "about": st.sessions.get(k).and_then(|s| s.about.clone())})))
            .collect();
        json!({"unread": u})
    }

    /// The agent answered these pushed messages (sent to their sender or on their thread), so they count as read.
    /// Pushed messages it did not answer stay queued: a client that silently drops channel notifications
    /// (e.g. Claude Code started without the channels flag) must still find them with `courier_inbox`.
    fn ack(&self, me: &str, pushed: &Mutex<HashSet<String>>, to: &str, thread: Option<&str>) {
        let mut st = self.st.lock().unwrap();
        let ids: HashSet<String> = {
            let mut p = pushed.lock().unwrap();
            let answered: HashSet<String> = st
                .queues
                .get(me)
                .map(|q| q.iter().filter(|e| p.contains(&e.id) && answers(e, to, thread)).map(|e| e.id.clone()).collect())
                .unwrap_or_default();
            p.retain(|id| !answered.contains(id));
            answered
        };
        if ids.is_empty() {
            return;
        }
        let mut answered = Vec::new();
        if let Some(q) = st.queues.get_mut(me) {
            q.retain(|e| {
                let done = ids.contains(&e.id);
                if done {
                    self.mark(&e.origin, &e.id, MsgState::Answered, None);
                    answered.push(e.clone());
                }
                !done
            });
            if q.is_empty() {
                st.queues.remove(me);
            }
        }
        drop(st);
        // An answer means the agent read it.
        self.receipt(&answered, "read");
        let _ = self.watch.send(json!({"ev": "read", "to": me}).to_string());
    }

    /// `exact`: refuse a name that is in use (None) instead of registering as `want-2`, `want-3`, ...
    fn register(&self, want: &str, about: Option<String>, exact: bool) -> Option<(String, u64, Arc<Notify>)> {
        let mut st = self.st.lock().unwrap();
        if exact && st.sessions.contains_key(want) {
            return None;
        }
        let mut name = want.to_string();
        let mut i = 2;
        while st.sessions.contains_key(&name) || name == NOTICE_FROM {
            name = format!("{want}-{i}");
            i += 1;
        }
        let sid = self.ids.fetch_add(1, Ordering::Relaxed);
        let notify = Arc::new(Notify::new());
        if let Some(any) = st.queues.remove("*") {
            for ev in any {
                st.queues.entry(name.clone()).or_default().push_back(Event { to: name.clone(), ..ev });
            }
        }
        notify.notify_one();
        st.sessions.insert(name.clone(), Session { sid, notify: notify.clone(), about });
        self.broadcast_presence(&st);
        Some((name, sid, notify))
    }

    fn unregister(&self, name: &str, sid: u64) {
        let mut st = self.st.lock().unwrap();
        if st.sessions.get(name).is_some_and(|s| s.sid == sid) {
            if let Some(s) = st.sessions.remove(name) {
                // A waiting inbox request of this session ends now instead of at its deadline.
                s.notify.notify_waiters();
            }
            self.broadcast_presence(&st);
        }
    }

    async fn serve_ipc<S: AsyncRead + AsyncWrite + Send + 'static>(self: Arc<Self>, s: S) {
        let (r, mut w) = tokio::io::split(s);
        let mut r = BufReader::new(r);
        let (out, mut out_rx) = mpsc::unbounded_channel::<String>();
        let writer = tokio::spawn(async move {
            while let Some(l) = out_rx.recv().await {
                if w.write_all(l.as_bytes()).await.is_err() {
                    break;
                }
            }
        });
        let challenge = config::random_hex(16);
        let _ = out.send(format!("{}\n", json!({"challenge": challenge})));
        let Ok(Ok(Some(hello))) = timeout(HANDSHAKE, read_json(&mut r)).await else { return writer.abort() };
        let nonce = hello["nonce"].as_str().unwrap_or("");
        let proof = hello["proof"].as_str().unwrap_or("");
        if hello["op"] != "hello" || nonce.len() != 32 || !ct_eq(proof, &mac(&self.token, &["client", &challenge, nonce])) {
            let _ = out.send(format!("{}\n", json!({"rid": hello["rid"], "ok": false, "error": "authentication failed"})));
            sleep(Duration::from_millis(200)).await;
            return writer.abort();
        }
        let want = hello["agent"].as_str().filter(|a| valid_name(a) && *a != NOTICE_FROM).unwrap_or("agent");
        let mode = hello["mode"].as_str().unwrap_or("pull");
        let (pull, push, none) = (mode == "pull", mode == "push", mode == "none" || mode == "watch");
        let root: Option<PathBuf> = hello["root"].as_str().filter(|r| !r.is_empty()).map(PathBuf::from);
        let about = hello["about"]
            .as_str()
            .map(|a| self.guard().clean(a).0.replace(['\n', '\t'], " ").trim().chars().take(200).collect::<String>())
            .filter(|a| !a.is_empty());
        let exact = hello["exact"].as_bool() == Some(true);
        let asked = hello["agent"].as_str().unwrap_or("");
        // Bug 21: an unknown mode would register a name that can never read its inbox.
        let registered = if !(pull || push || none) {
            Err(format!("unknown mode {mode:?}; use pull, push, none or watch"))
        } else if none {
            Ok((want.to_string(), 0, Arc::new(Notify::new())))
        } else if exact && asked != want {
            Err(format!("{asked} cannot be used as an agent name (reserved or invalid)"))
        } else {
            let mut r = self.register(want, about.clone(), exact);
            // The previous reader of this name may have exited a moment ago and not be unregistered yet.
            let until = Instant::now() + Duration::from_secs(1);
            while r.is_none() && Instant::now() < until {
                sleep(Duration::from_millis(50)).await;
                r = self.register(want, about.clone(), exact);
            }
            r.ok_or_else(|| format!("{want} is in use by a running session"))
        };
        let (name, sid, notify) = match registered {
            Ok(r) => r,
            Err(e) => {
                let _ = out.send(format!("{}\n", json!({"rid": hello["rid"], "ok": false, "error": e})));
                drop(out);
                let _ = writer.await;
                return;
            }
        };
        let _ = out.send(format!(
            "{}\n",
            json!({"rid": hello["rid"], "ok": true, "agent": name, "proof": mac(&self.token, &["node", &challenge, nonce])})
        ));
        // Push sessions: messages stay queued until the agent replies or reads its inbox, so a dropped push loses nothing.
        let pushed: Arc<Mutex<HashSet<String>>> = Arc::default();
        let pusher = push.then(|| {
            let (n, name, notify, out, pushed) = (self.clone(), name.clone(), notify.clone(), out.clone(), pushed.clone());
            tokio::spawn(async move {
                loop {
                    notify.notified().await;
                    let fresh: Vec<Event> = {
                        let st = n.st.lock().unwrap();
                        let mut p = pushed.lock().unwrap();
                        st.queues.get(&name).map(|q| q.iter().filter(|e| p.insert(e.id.clone())).cloned().collect()).unwrap_or_default()
                    };
                    for ev in fresh {
                        if out.send(format!("{}\n", json!({"ev": "msg", "msg": ev}))).is_err() {
                            return;
                        }
                        // Handed to the session: its sender hears once that it was delivered.
                        if n.advance(&ev, MsgState::Pushed) {
                            n.receipt([&ev], "delivered");
                        }
                    }
                }
            })
        });
        let watcher = (mode == "watch").then(|| {
            let (mut rx, out) = (self.watch.subscribe(), out.clone());
            tokio::spawn(async move {
                loop {
                    match rx.recv().await {
                        Ok(e) => {
                            if out.send(format!("{e}\n")).is_err() {
                                return;
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(_) => return,
                    }
                }
            })
        });
        // Agent sessions read only their own history; the CLI and the viewer read everything.
        let scope = (!none).then(|| name.clone());
        // Wakes behind what this session sends: 0 for a person's session, set by wake_hello for a woken agent.
        let depth = Arc::new(AtomicU32::new(0));
        while let Ok(Some(req)) = read_json(&mut r).await {
            let (n, name, notify, out, root, pushed, scope, depth) =
                (self.clone(), name.clone(), notify.clone(), out.clone(), root.clone(), pushed.clone(), scope.clone(), depth.clone());
            tokio::spawn(async move {
                let op = req["op"].as_str().unwrap_or("").to_string();
                let s = |k: &str| req[k].as_str().unwrap_or("").to_string();
                if push && (op == "send" || op == "send_file" || op == "send_repo") {
                    n.ack(&name, &pushed, &s("to"), req["thread"].as_str());
                }
                if op == "inbox" {
                    pushed.lock().unwrap().clear();
                }
                let res = match op.as_str() {
                    op if scope.is_some() && !AGENT_OPS.contains(&op) => Err(anyhow!("{op} is for the owner's commands, not for agent sessions")),
                    "send" => n.send(&name, &s("to"), &s("text"), req["thread"].as_str().map(String::from), depth.load(Ordering::Relaxed)).await,
                    "wake_hello" => {
                        let d = n.wake_depth(&name, &s("wake_id")).await;
                        depth.store(d, Ordering::Relaxed);
                        Ok(json!({"depth": d}))
                    }
                    "send_file" => n.send_file(&name, root.as_deref(), &s("to"), &s("path"), req["note"].as_str(), depth.load(Ordering::Relaxed)).await,
                    "send_repo" => n.send_repo(&name, root.as_deref(), &s("to"), req["path"].as_str(), req["note"].as_str(), req["history"] == true, depth.load(Ordering::Relaxed)).await,
                    "inbox" if pull || push => Ok(n.inbox(&name, sid, &notify, req["wait"].as_u64().unwrap_or(0)).await),
                    "peers" => Ok(n.peers(&name)),
                    "ping" => n.ping(&s("peer")).await,
                    "unread" => Ok(n.unread(scope.as_deref())),
                    "status" => Ok(n.status()),
                    "events" => n.events(scope.as_deref(), &req),
                    "history" => n.history(scope.as_deref(), &req),
                    "threads" => n.threads(scope.as_deref(), &req),
                    "wake_runs" => n.wake_runs(scope.as_deref(), &req),
                    "verify" => n.verify(&s("name"), req["confirm"] == true),
                    "invite" => n.invite(&s("name"), req["files"].as_bool().unwrap_or(true)).await,
                    "join" => match req["addr"].as_str() {
                        Some(addr) => n.join(&s("code"), &s("name"), addr).await,
                        None => n.join_invite(&s("code"), req["name"].as_str()).await,
                    },
                    "relay_join" => n.relay_join(&s("code")).await,
                    "relay_leave" => {
                        let mut cfg = (*n.cfg()).clone();
                        cfg.relay = None;
                        n.apply(cfg).map(|_| json!({"relay": null}))
                    }
                    "trust" | "untrust" | "files" | "owner" | "rename" | "reload" => n.admin(&op, &req),
                    "audit_verify" => n.audit_verify(),
                    "stop" => {
                        n.shutdown();
                        tokio::spawn(async {
                            sleep(Duration::from_millis(200)).await;
                            std::process::exit(0);
                        });
                        Ok(json!({"stopping": true}))
                    }
                    op => Err(anyhow!("unsupported op {op:?}")),
                };
                let v = match res {
                    Ok(mut v) => {
                        v["rid"] = req["rid"].clone();
                        v["ok"] = true.into();
                        v
                    }
                    Err(e) => json!({"rid": req["rid"], "ok": false, "error": e.to_string()}),
                };
                let _ = out.send(format!("{v}\n"));
            });
        }
        if !none {
            self.unregister(&name, sid);
        }
        if let Some(p) = pusher {
            p.abort();
        }
        if let Some(w) = watcher {
            w.abort();
        }
        writer.abort();
    }
}
