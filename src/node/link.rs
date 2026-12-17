//! Peer links: listening, dialing, the relay and the per-link message loop.
use super::*;

impl Node {
    pub(super) async fn accept_p2p(self: Arc<Self>, l: TcpListener) {
        let gate = relay::HandshakeGate::new(64);
        loop {
            let Ok((s, addr)) = l.accept().await else {
                // Out of file descriptors, say: wait instead of spinning.
                sleep(Duration::from_millis(100)).await;
                continue;
            };
            let _ = s.set_nodelay(true);
            let (n, gate) = (self.clone(), gate.clone());
            tokio::spawn(async move {
                if let Some(place) = gate.enter(addr.ip()).await {
                    n.incoming_conn(s, addr.to_string(), place, relay::FIRST).await;
                }
            });
        }
    }

    /// One incoming connection, direct or through the relay: the same trust rules apply to both. `place` is
    /// given back once the handshake, which must end within `limit`, is over.
    async fn incoming_conn<S: wire::Stream>(self: Arc<Self>, s: S, from: String, place: impl Send, limit: Duration) {
        let allowed = |k: &[u8; 32]| self.cfg().peer_by_key(k).is_some() || self.invites_open();
        let hs = timeout(limit, wire::respond(s, &self.me, allowed)).await;
        drop(place);
        match hs {
            Ok(Ok((key, Some((r, w))))) => match self.cfg().peer_by_key(&key).map(|p| p.name.clone()) {
                Some(p) => {
                    self.run_link(p, key, r, w, false, false).await;
                }
                None => self.pairing(key, &from, r, w).await,
            },
            Ok(Ok((key, None))) => self.note_refused(&key, &from),
            _ => {}
        }
    }

    /// Keeps this machine reachable through its relay and takes the connections other members open to it.
    pub(super) fn spawn_relay(self: &Arc<Self>) {
        {
            let mut st = self.st.lock().unwrap();
            if st.relay_running || self.cfg().relay.is_none() {
                return;
            }
            st.relay_running = true;
        }
        let n = self.clone();
        tokio::spawn(async move {
            let mut backoff = 1u64;
            loop {
                let mut stop = n.relay_gen.subscribe();
                let link = {
                    let mut st = n.st.lock().unwrap();
                    match n.cfg().relay.clone() {
                        Some(l) => l,
                        None => {
                            st.relay_running = false;
                            break;
                        }
                    }
                };
                let started = Instant::now();
                let (n2, l2, n4) = (n.clone(), link.clone(), n.clone());
                let ready = move || n4.st.lock().unwrap().relay_up = true;
                // A relay can ask for connections, but never more at once than this.
                let gate = Arc::new(Semaphore::new(16));
                let listen = relay::listen(&link, &n.me, PING, ready, move |token, from| {
                    let Ok(permit) = gate.clone().try_acquire_owned() else { return };
                    let (n3, l3) = (n2.clone(), l2.clone());
                    let stop = n3.relay_gen.subscribe();
                    tokio::spawn(async move {
                        match relay::accept(&l3, &n3.me, &token, stop).await {
                            Ok(s) => n3.incoming_conn(s, format!("relay ({from})"), permit, HANDSHAKE).await,
                            Err(e) => eprintln!("relay: incoming connection failed: {e}"),
                        }
                    });
                });
                let res = tokio::select! {
                    r = listen => r,
                    _ = stop.changed() => continue,
                };
                n.st.lock().unwrap().relay_up = false;
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = 1;
                }
                if backoff == 1 {
                    eprintln!("relay {}: {}", link.addr, res.err().map_or("closed".to_string(), |e| e.to_string()));
                }
                tokio::select! {
                    _ = sleep(Duration::from_secs(backoff)) => {}
                    _ = stop.changed() => {
                        backoff = 1;
                        continue;
                    }
                }
                backoff = (backoff * 2).min(60);
            }
        });
    }

    /// Opens a byte stream to a peer: directly, or through the relay when its address is "relay".
    pub(super) async fn connect_to(&self, addr: &str, key: &[u8; 32]) -> Result<(wire::Reader, wire::Writer)> {
        if addr == "relay" {
            let stop = self.relay_gen.subscribe();
            let link = self.cfg().relay.clone().ok_or_else(|| anyhow!("no relay configured (agentcourier relay join <code>)"))?;
            let s = relay::dial(&link, &self.me, key, stop).await?;
            return wire::initiate(s, &self.me, key).await;
        }
        let s = TcpStream::connect(addr).await?;
        s.set_nodelay(true)?;
        wire::initiate(s, &self.me, key).await
    }

    pub(super) async fn relay_join(self: &Arc<Self>, code: &str) -> Result<Value> {
        let link = relay::join(code, &self.me).await?;
        let mut cfg = (*self.cfg()).clone();
        cfg.relay = Some(link.clone());
        self.apply(cfg)?;
        self.audit(json!({"ts": now(), "dir": "relay", "addr": link.addr, "key": link.key}));
        Ok(json!({"relay": link.addr}))
    }

    pub(super) fn spawn_dialers(self: &Arc<Self>) {
        for p in self.cfg().peer.iter().filter(|p| p.addr.is_some()) {
            self.spawn_dialer(p.name.clone());
        }
    }

    fn spawn_dialer(self: &Arc<Self>, name: String) {
        if !self.st.lock().unwrap().dialing.insert(name.clone()) {
            return;
        }
        let n = self.clone();
        tokio::spawn(async move {
            let mut backoff = 1u64;
            loop {
                let cfg = n.cfg();
                let Some(p) = cfg.peer(&name) else { break };
                let (Some(addr), Ok(key)) = (p.addr.clone(), config::decode_key(&p.key)) else { break };
                let connected = n.st.lock().unwrap().links.contains_key(&name);
                if connected {
                    sleep(Duration::from_secs(5)).await;
                    continue;
                }
                if n.refuse_unverified(&name) {
                    sleep(Duration::from_secs(1)).await;
                    continue;
                }
                let dial = n.connect_to(&addr, &key);
                match timeout(HANDSHAKE, dial).await {
                    Ok(Ok((r, w))) => {
                        if n.run_link(name.clone(), key, r, w, true, false).await {
                            // The pq check refused it: the peer will not change by itself, so wait longer each time.
                            sleep(Duration::from_secs(backoff)).await;
                            backoff = (backoff * 2).min(60);
                        } else {
                            backoff = 1;
                            sleep(Duration::from_secs(1)).await;
                        }
                    }
                    res => {
                        if backoff == 1 {
                            let why = match res {
                                Ok(Err(e)) => e.to_string(),
                                _ => "timeout".into(),
                            };
                            eprintln!("peer {name} ({addr}): {why}");
                        }
                        sleep(Duration::from_secs(backoff)).await;
                        backoff = (backoff * 2).min(60);
                    }
                }
            }
            n.st.lock().unwrap().dialing.remove(&name);
        });
    }

    /// `fresh`: the peer already proved it holds the live session keys (pairing). Otherwise an inbound
    /// link counts only after its first valid message, so a replayed handshake cannot displace a live link.
    /// Returns true when a check refused the link (pq proof, or an unconfirmed safety code with
    /// require_verified), so the dialer backs off instead of retrying every second.
    pub(super) async fn run_link(self: &Arc<Self>, peer: String, key: [u8; 32], mut r: wire::Reader, mut w: wire::Writer, i_initiated: bool, fresh: bool) -> bool {
        if self.refuse_unverified(&peer) {
            return true;
        }
        let mut first = None;
        if !i_initiated && !fresh {
            match timeout(HANDSHAKE, r.recv()).await {
                Ok(Ok(b)) => match serde_json::from_slice::<P2p>(&b) {
                    Ok(m) => first = Some(m),
                    Err(_) => return false,
                },
                _ => return false,
            }
        }
        let pq = match timeout(PQ_WAIT, self.pq_check(&peer, &key, &mut r, &mut w, &mut first)).await {
            Ok(Ok(pq)) => pq,
            Ok(Err(e)) => return self.pq_refuse(&peer, &e.to_string()),
            Err(_) => return self.pq_refuse(&peer, &format!("no pq proof within {} s", PQ_WAIT.as_secs())),
        };
        if self.pq_key.is_some() && !pq {
            if self.started.pq_auth == PqAuth::Require {
                return self.pq_refuse(&peer, "it does not support pq auth (pq_auth off there, or an older agentcourier)");
            }
            // In prefer mode too: a machine that proved a pq key once must prove it on every link, or an attacker
            // holding only its X25519 key could pose as it by leaving the cap out.
            if self.cfg().peer(&peer).is_some_and(|p| p.pq_key.is_some()) {
                return self.pq_refuse(&peer, "pinned machine did not prove its pq key (it no longer announces pq auth)");
            }
            eprintln!("peer {peer}: no pq auth there; this link is authenticated by X25519 only");
            self.audit(json!({"ts": now(), "dir": "pq_missing", "peer": peer}));
        }
        let (tx, mut rx) = mpsc::unbounded_channel();
        let (dtx, mut drx) = mpsc::channel::<Vec<u8>>(DATA_QUEUE);
        let acks = Arc::new(AtomicUsize::new(0));
        let close = Arc::new(Notify::new());
        let id = self.ids.fetch_add(1, Ordering::Relaxed);
        let (rekeys, padded) = (w.rekeys(), Arc::new(AtomicBool::new(false)));
        let sec = self.cfg().security.effective();
        // Set once the peer's presence on this link says which protections it understands.
        let (seen_tx, mut seen) = tokio::sync::watch::channel(matches!(first, Some(P2p::Presence { .. })));
        {
            let mut st = self.st.lock().unwrap();
            // The machine may have been removed while this link waited for its first message.
            if !self.cfg().peer(&peer).is_some_and(|p| config::decode_key(&p.key).is_ok_and(|k| k == key)) {
                return false;
            }
            if let Some(old) = st.links.get(&peer) {
                // Simultaneous dials: both sides keep the link opened by the lower key. Otherwise newest wins.
                let preferred = |mine: bool| mine == (self.me.public < key);
                if old.since.elapsed() < Duration::from_secs(3) && preferred(old.i_initiated) && !preferred(i_initiated) {
                    return false;
                }
            }
            st.pq_refused.remove(&peer);
            let link = Link { tx: tx.clone(), data: dtx, acks: acks.clone(), close: close.clone(), id, key, i_initiated, since: Instant::now(), pq, rekeys, padded: padded.clone() };
            if let Some(old) = st.links.insert(peer.clone(), link) {
                old.close.notify_one();
            }
            let _ = tx.send(self.presence(&st));
            // What the last connection sent but never saw answered goes again, ahead of the outbox.
            let mut again = Vec::new();
            st.unacked.retain(|_, (p, m)| {
                let keep = p != &peer;
                if !keep {
                    again.push(m.clone());
                }
                keep
            });
            again.sort_by_key(|m| std::cmp::Reverse(m.ts));
            let q = st.outbox.entry(peer.clone()).or_default();
            for m in again {
                q.push_front(m);
            }
            self.pump(&mut st, &peer);
        }
        drop(tx);
        eprintln!("peer {peer} connected ({})", if i_initiated { "outbound" } else { "inbound" });
        if let Some(m) = first {
            self.on_p2p(&peer, id, m);
        }
        let writer = async {
            let mut ping = tokio::time::interval(PING);
            // With padding on, nothing but our own presence goes out before the peer's presence came.
            let mut hardened = !(sec.rekey || sec.padding);
            let mut sent = false;
            loop {
                if !hardened && (*seen.borrow() || (sec.padding && sent)) {
                    let _ = timeout(HANDSHAKE, seen.wait_for(|s| *s)).await;
                    hardened = true;
                    let known = *seen.borrow();
                    if self.harden(&peer, &mut w, &padded, known).await.is_err() {
                        break;
                    }
                }
                // Messages and replies first, so a large file never holds them up.
                let (bytes, is_ack) = tokio::select! {
                    biased;
                    m = rx.recv() => match m {
                        Some(m) => (serde_json::to_vec(&m).unwrap(), matches!(m, P2p::Ack { .. } | P2p::FileAccept { .. } | P2p::EchoReply { .. })),
                        None => break,
                    },
                    _ = ping.tick() => {
                        // The keepalive doubles as a latency probe for peers that answer echoes.
                        let probed = self.send_echo(&mut self.st.lock().unwrap(), &peer, None);
                        if probed {
                            continue;
                        }
                        (serde_json::to_vec(&P2p::Ping).unwrap(), false)
                    }
                    d = drx.recv() => match d { Some(d) => (d, false), None => break },
                };
                if !matches!(timeout(IDLE, w.send(&bytes)).await, Ok(Ok(_))) {
                    break;
                }
                sent = true;
                if is_ack {
                    acks.fetch_sub(1, Ordering::Relaxed);
                }
            }
        };
        let reader = async {
            while let Ok(Ok(b)) = timeout(IDLE, r.recv()).await {
                if b.first() == Some(&0) {
                    self.file_frame(&peer, id, &b);
                    continue;
                }
                let Ok(m) = serde_json::from_slice::<P2p>(&b) else { break };
                let presence = matches!(m, P2p::Presence { .. });
                self.on_p2p(&peer, id, m);
                if presence {
                    seen_tx.send_replace(true);
                }
            }
        };
        tokio::select! { _ = writer => {}, _ = reader => {}, _ = close.notified() => {} }
        let mut st = self.st.lock().unwrap();
        st.incoming.retain(|_, i| {
            if i.link != id {
                return true;
            }
            if i.resumable {
                i.file = None;
                i.detached = Some(Instant::now());
                return true;
            }
            let _ = std::fs::remove_file(&i.path);
            false
        });
        if st.links.get(&peer).is_some_and(|l| l.id == id) {
            st.links.remove(&peer);
            st.latency.remove(&peer);
            st.pings.retain(|_, p| p.0 != peer);
            if let Some(r) = st.remote.remove(&peer) {
                let t = now();
                let key = persist::key_hex(&self.cfg(), &peer);
                let k = st.known.entry(peer.clone()).or_default();
                for a in r.agents {
                    let e = k.entry(a.clone()).or_insert(Known { about: None, last_seen: t });
                    e.last_seen = t;
                    if let Some(key) = &key {
                        persist::warn(self.store.known_upsert(key, &a, e.about.as_deref(), t as i64));
                    }
                }
            }
            eprintln!("peer {peer} disconnected");
        }
        false
    }

    /// With pq_auth on, before the link counts: sends our presence and, when the peer's first frame (kept in
    /// `first` for later) announces CAP_PQAUTH, swaps pq proofs over this session's handshake hash. Ok(true):
    /// the peer proved its pinned key. Ok(false): it did not announce the cap, or the check is off. Err: refuse.
    async fn pq_check(self: &Arc<Self>, peer: &str, key: &[u8; 32], r: &mut wire::Reader, w: &mut wire::Writer, first: &mut Option<P2p>) -> Result<bool> {
        let Some(mine) = &self.pq_key else { return Ok(false) };
        // Our presence goes first: a peer waiting for our first frame (an inbound link) then sends its own.
        let hello = self.presence(&self.st.lock().unwrap());
        w.send(&serde_json::to_vec(&hello)?).await?;
        let theirs = match first.take() {
            Some(m) => m,
            None => serde_json::from_slice::<P2p>(&r.recv().await?)?,
        };
        let announced = matches!(&theirs, P2p::Presence { caps, .. } if caps.iter().any(|c| c == CAP_PQAUTH));
        *first = Some(theirs);
        if !announced {
            return Ok(false);
        }
        let hh = r.handshake_hash();
        let proof = P2p::PqAuth { pk: BASE64.encode(mine.public()), sig: BASE64.encode(&mine.sign(&hh, &self.me.public)) };
        w.send(&serde_json::to_vec(&proof)?).await?;
        // A peer that announced the cap sends its proof right after its presence.
        let P2p::PqAuth { pk, sig } = serde_json::from_slice::<P2p>(&r.recv().await?)? else { bail!("it announced pq auth but sent no proof") };
        let (Ok(pk), Ok(sig)) = (BASE64.decode(pk.as_bytes()), BASE64.decode(sig.as_bytes())) else { bail!("malformed pq proof") };
        if !crate::security::pq_verify(&pk, &sig, &hh, key) {
            bail!("its pq proof does not verify");
        }
        self.pq_pin(peer, key, &pk)?;
        Ok(true)
    }

    /// Trust on first use: the first pq key a machine proves is saved with it; later links must prove the same one.
    fn pq_pin(self: &Arc<Self>, peer: &str, key: &[u8; 32], pk: &[u8]) -> Result<()> {
        let b64 = BASE64.encode(pk);
        let mut cfg = (*self.cfg()).clone();
        let Some(p) = cfg.peer.iter_mut().find(|p| p.name == peer && config::decode_key(&p.key).is_ok_and(|k| k == *key)) else { bail!("the machine was removed") };
        match &p.pq_key {
            Some(pinned) if *pinned == b64 => return Ok(()),
            Some(_) => bail!("it proved a pq key other than the one pinned for it (its pq.key was replaced, or someone else holds its X25519 key); pair it again if the change is expected"),
            None => p.pq_key = Some(b64),
        }
        self.apply(cfg)?;
        let fp = crate::security::fingerprint(pk);
        eprintln!("peer {peer}: pinned pq key {fp}");
        self.audit(json!({"ts": now(), "dir": "pq_pinned", "peer": peer, "pq_key": fp}));
        Ok(())
    }

    /// Records why the pq check refused a link to `peer`; a peer that keeps redialing is reported once per reason.
    /// Returns true, for run_link.
    fn pq_refuse(&self, peer: &str, why: &str) -> bool {
        let again = {
            let mut st = self.st.lock().unwrap();
            let again = st.pq_refused.get(peer).is_some_and(|(w, _)| w == why);
            st.pq_refused.insert(peer.to_string(), (why.to_string(), SystemTime::now()));
            again
        };
        if !again {
            eprintln!("peer {peer}: link refused: {why}");
            self.audit(json!({"ts": now(), "dir": "pq_refused", "peer": peer, "reason": why}));
        }
        true
    }

    /// Turns on the protections this node wants and `peer` understands, as its presence on this link showed
    /// (`known`). Each direction decides by the receiver's caps, so an older peer still works.
    async fn harden(&self, peer: &str, w: &mut wire::Writer, padded: &AtomicBool, known: bool) -> Result<()> {
        let sec = self.cfg().security.effective();
        let can = |cap: &'static str| known && self.caps.contains(&cap) && has_cap(&self.st.lock().unwrap(), peer, cap);
        if sec.padding {
            if can(CAP_PAD) {
                w.start_padding().await?;
                padded.store(true, Ordering::Relaxed);
            } else {
                eprintln!("peer {peer} cannot read padded frames (older version); this link is not padded");
            }
        }
        if sec.rekey {
            if can(CAP_REKEY) {
                w.start_rekey();
            } else {
                eprintln!("peer {peer} cannot follow a rekey (older version); this link keeps its session keys");
            }
        }
        Ok(())
    }

    pub(super) fn reply(&self, peer: &str, link: u64, id: String, res: Result<String>) {
        // Echoing an id we rejected would let a peer make our replies as large as it likes.
        if !valid_name(&id) {
            return;
        }
        let (ok, status, retry_after) = match res {
            Ok(s) => (true, s, None),
            Err(e) => (false, e.to_string(), e.downcast_ref::<Busy>().map(|b| b.after)),
        };
        self.answer(peer, link, P2p::Ack { id, ok, status, retry: retry_after.is_some(), retry_after: retry_after.unwrap_or(0) });
    }

    /// Sends a reply on the connection the request came on, never on a newer one.
    fn answer(&self, peer: &str, link: u64, m: P2p) {
        let mut st = self.st.lock().unwrap();
        let Some(l) = st.links.get(peer).filter(|l| l.id == link) else { return };
        // A peer that keeps sending but never reads our replies would otherwise fill memory.
        if l.acks.fetch_add(1, Ordering::Relaxed) >= ACK_BACKLOG {
            l.close.notify_one();
            st.links.remove(peer);
            eprintln!("peer {peer} stopped reading replies; link closed");
            return;
        }
        let _ = l.tx.send(m);
    }

    /// Sends an echo to `peer` if it is connected and answers echoes; the answer updates its latency and wakes `done`.
    pub(super) fn send_echo(&self, st: &mut State, peer: &str, done: Option<oneshot::Sender<f64>>) -> bool {
        let Some(tx) = st.links.get(peer).map(|l| l.tx.clone()) else { return false };
        if !self.caps.contains(&CAP_PING) || !has_cap(st, peer, CAP_PING) {
            return false;
        }
        // An echo unanswered this long is lost (the link would have closed), so the map stays small.
        st.pings.retain(|_, p| p.1.elapsed() < IDLE);
        let nonce = config::random_hex(16);
        st.pings.insert(nonce.clone(), (peer.to_string(), Instant::now(), done));
        tx.send(P2p::Echo { nonce }).is_ok()
    }

    fn on_echo_reply(&self, peer: &str, nonce: &str) {
        let mut st = self.st.lock().unwrap();
        if !st.pings.get(nonce).is_some_and(|p| p.0 == peer) {
            return;
        }
        let (_, sent, done) = st.pings.remove(nonce).unwrap();
        let ms = sent.elapsed().as_secs_f64() * 1000.0;
        // The last value, and a moving average that follows a change within a few beats.
        let avg = st.latency.get(peer).map_or(ms, |l| l.1 * 0.8 + ms * 0.2);
        st.latency.insert(peer.to_string(), (ms, avg));
        if let Some(d) = done {
            let _ = d.send(ms);
        }
    }

    fn on_p2p(self: &Arc<Self>, peer: &str, link: u64, m: P2p) {
        match m {
            // A pq proof counts only before the link is up (pq_check); with pq_auth off it is ignored.
            P2p::Ping | P2p::Join { .. } | P2p::Joined | P2p::PqAuth { .. } => {}
            P2p::Receipt { ids, state, .. } => self.on_receipt(peer, ids, &state),
            P2p::Echo { nonce } => {
                // Echoing a nonce we rejected would let a peer make our replies as large as it likes.
                if valid_name(&nonce) {
                    self.answer(peer, link, P2p::EchoReply { nonce });
                }
            }
            P2p::EchoReply { nonce } => self.on_echo_reply(peer, &nonce),
            P2p::Presence { agents, owner, about, caps } => {
                let guard = self.guard();
                let label = |s: &str, n: usize| -> String { guard.sanitize(s).replace(['\n', '\t'], " ").trim().chars().take(n).collect() };
                let agents: Vec<String> = agents.into_iter().filter(|a| valid_name(a)).take(256).collect();
                let about: HashMap<String, String> = about.into_iter().filter(|(k, _)| agents.contains(k)).map(|(k, v)| (k, label(&v, 200))).collect();
                let owner = owner.map(|o| label(&o, 80)).filter(|o| !o.is_empty());
                let t = now();
                let mut st = self.st.lock().unwrap();
                let key = persist::key_hex(&self.cfg(), peer);
                let k = st.known.entry(peer.to_string()).or_default();
                for a in &agents {
                    k.insert(a.clone(), Known { about: about.get(a).cloned(), last_seen: t });
                }
                let mut gone = Vec::new();
                k.retain(|n, v| {
                    let keep = t.saturating_sub(v.last_seen) < SEEN_DAYS * 86400;
                    if !keep {
                        gone.push(n.clone());
                    }
                    keep
                });
                while k.len() > KNOWN_MAX {
                    let oldest = k.iter().min_by_key(|(_, v)| v.last_seen).map(|(n, _)| n.clone()).unwrap();
                    k.remove(&oldest);
                    gone.push(oldest);
                }
                if let Some(key) = &key {
                    for a in &agents {
                        persist::warn(self.store.known_upsert(key, a, about.get(a).map(String::as_str), t as i64));
                    }
                    for a in &gone {
                        persist::warn(self.store.known_remove(key, a));
                    }
                }
                let caps: Vec<String> = caps.into_iter().filter(|c| valid_name(c)).take(16).collect();
                st.remote.insert(peer.to_string(), Remote { agents, about, owner, caps });
                // A first latency figure now, not at the next keepalive.
                if !st.latency.contains_key(peer) {
                    self.send_echo(&mut st, peer, None);
                }
            }
            P2p::Ack { id, ok, status, retry, retry_after } => {
                // The other side writes this text; it reaches agents and terminals as a delivery status.
                let status: String = status.chars().take(300).collect();
                let status = self.guard().sanitize(&status).replace(['\n', '\r', '\t'], " ");
                let mut st = self.st.lock().unwrap();
                if st.unacked.get(&id).is_some_and(|(p, _)| p == peer) {
                    let (_, m) = st.unacked.remove(&id).unwrap();
                    // Older peers only say "rate limited"; that is temporary all the same. The sender keeps waiting.
                    if !ok && (retry || status == "rate limited") {
                        self.retry_later(&mut st, peer, m, retry_after, &status);
                        self.pump(&mut st, peer);
                        return;
                    }
                    st.due.remove(&id);
                    if ok {
                        self.on_acked(&id, &status);
                    } else {
                        self.mark_out(&id, MsgState::Rejected, Some(&status));
                    }
                    self.pump(&mut st, peer);
                }
                if st.waiters.get(&id).is_some_and(|(p, _)| p == peer) {
                    let (_, w) = st.waiters.remove(&id).unwrap();
                    let _ = w.send((ok, status));
                }
            }
            P2p::Msg(m) => {
                let id = m.id.clone();
                let res = self.inbound(peer, m);
                self.reply(peer, link, id, res);
            }
            P2p::FileStart(meta) => {
                let id = meta.id.clone();
                if let Err(e) = self.file_start(peer, link, meta, false) {
                    self.reply(peer, link, id, Err(e));
                }
            }
            P2p::FileOffer(meta) => {
                let id = meta.id.clone();
                match self.file_start(peer, link, meta, true) {
                    Ok(Start::Accept(offset)) => self.answer(peer, link, P2p::FileAccept { id, offset }),
                    Ok(Start::AlreadyDone) => self.reply(peer, link, id, Ok("already delivered".into())),
                    Err(e) => self.reply(peer, link, id, Err(e)),
                }
            }
            P2p::FileAccept { id, offset } => {
                let mut st = self.st.lock().unwrap();
                if st.accepts.get(&id).is_some_and(|(p, _)| p == peer) {
                    let (_, tx) = st.accepts.remove(&id).unwrap();
                    let _ = tx.send(offset);
                }
            }
            P2p::FileChunk { id, seq, data } => {
                if data.len() > CHUNK * 4 / 3 + 8 {
                    if self.drop_incoming(peer, link, &id) {
                        self.reply(peer, link, id, Err(anyhow!("corrupt transfer")));
                    }
                    return;
                }
                let res = BASE64.decode(data.as_bytes()).map_err(|_| anyhow!("corrupt transfer")).and_then(|b| self.file_write(peer, link, &id, At::Seq(seq), &b));
                if let Err(e) = res {
                    // One error reply per failed transfer, not one per remaining chunk.
                    if self.drop_incoming(peer, link, &id) {
                        self.reply(peer, link, id, Err(e));
                    }
                }
            }
            P2p::FileEnd { id } | P2p::FileDone { id } => {
                let inc = {
                    let mut st = self.st.lock().unwrap();
                    let k = format!("{peer}/{id}");
                    let inc = if st.incoming.get(&k).is_some_and(|i| i.link == link && i.file.is_some()) { st.incoming.remove(&k) } else { None };
                    if inc.is_some() {
                        st.finishing.insert(format!("{peer}/{id}"));
                    }
                    inc
                };
                let Some(inc) = inc else { return };
                let (n, p) = (self.clone(), peer.to_string());
                tokio::spawn(async move {
                    let path = inc.path.clone();
                    let res = n.file_finish(&p, inc).await;
                    if res.is_err() {
                        let _ = std::fs::remove_file(path);
                    }
                    let key = format!("{p}/{id}");
                    match &res {
                        Err(e) => n.audit(json!({"ts": now(), "dir": "in", "peer": p, "id": id, "file": true, "status": e.to_string()})),
                        Ok(_) => {
                            let mut st = n.st.lock().unwrap();
                            st.done_files.push_back(key.clone());
                            if st.done_files.len() > DONE_MAX {
                                st.done_files.pop_front();
                            }
                        }
                    }
                    n.st.lock().unwrap().finishing.remove(&key);
                    // The check can take minutes; if the connection was replaced meanwhile, the verdict takes the new one.
                    let now_link = n.st.lock().unwrap().links.get(&p).map(|l| l.id);
                    n.reply(&p, now_link.unwrap_or(link), id, res);
                });
            }
        }
    }
}
