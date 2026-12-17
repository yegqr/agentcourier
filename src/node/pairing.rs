//! Pairing machines with one-time invite codes.
use super::*;
use blake2::Blake2b512;

/// A combined invite carries the pairing code, when it runs out, a name for the inviting machine and, when the
/// inviter's relay gave one, a relay member code: one paste joins the relay and pairs.
const COMBINED_PREFIX: &str = "agentcourier-invite-";
const COMBINED_VERSION: u8 = 1;
/// Version, key, secret, expiry and the length of the suggested name.
const COMBINED_HEAD: usize = 1 + 32 + 16 + 8 + 1;

#[derive(Debug, PartialEq)]
struct Combined {
    key: [u8; 32],
    secret: [u8; 16],
    /// Unix seconds.
    expires: u64,
    /// What the joining machine calls the inviter unless told otherwise.
    suggest: String,
    relay: Option<String>,
}

fn encode_combined(c: &Combined) -> Result<String> {
    let mut b = vec![COMBINED_VERSION];
    b.extend_from_slice(&c.key);
    b.extend_from_slice(&c.secret);
    b.extend_from_slice(&c.expires.to_be_bytes());
    b.push(c.suggest.len() as u8);
    b.extend_from_slice(c.suggest.as_bytes());
    if let Some(code) = &c.relay {
        let (addr, key, secret) = relay::decode_code(code)?;
        b.extend_from_slice(&key);
        b.extend_from_slice(&secret);
        b.extend_from_slice(addr.as_bytes());
    }
    Ok(format!("{COMBINED_PREFIX}{}", BASE32_NOPAD.encode(&b).to_ascii_lowercase()))
}

/// Reads a combined invite and refuses it once `now` (unix seconds) is past its expiry.
fn decode_combined(code: &str, now: u64) -> Result<Combined> {
    let c = code.trim();
    let Some(body) = c.strip_prefix(COMBINED_PREFIX) else {
        if decode_invite(c).is_ok() {
            bail!("this is a plain pairing code; run: agentcourier join <code> <name> <host:port|relay>");
        }
        bail!("not an agentcourier invite code");
    };
    let bad = || anyhow!("malformed invite code");
    let b = BASE32_NOPAD.decode(body.to_ascii_uppercase().as_bytes()).map_err(|_| bad())?;
    if b.len() < COMBINED_HEAD || b[0] != COMBINED_VERSION {
        return Err(bad());
    }
    let (head, rest) = b.split_at(COMBINED_HEAD);
    let n = head[COMBINED_HEAD - 1] as usize;
    let suggest = rest.get(..n).and_then(|s| std::str::from_utf8(s).ok()).filter(|s| valid_name(s)).ok_or_else(bad)?;
    let relay = match &rest[n..] {
        [] => None,
        r if r.len() > 48 => {
            let addr = std::str::from_utf8(&r[48..]).map_err(|_| bad())?;
            let code = relay::code(r[..32].try_into()?, r[32..48].try_into()?, addr);
            relay::decode_code(&code).map_err(|_| bad())?;
            Some(code)
        }
        _ => return Err(bad()),
    };
    let expires = u64::from_be_bytes(head[49..57].try_into()?);
    if expires <= now {
        bail!("this invite has expired; ask for a new one");
    }
    Ok(Combined { key: head[1..33].try_into()?, secret: head[33..49].try_into()?, expires, suggest: suggest.into(), relay })
}

/// The name this machine suggests the other side call it: the host name, cut to a valid name.
fn machine_name() -> String {
    let n: String = config::hostname().chars().filter(|c| c.is_ascii_alphanumeric() || "-_.".contains(*c)).take(64).collect();
    if valid_name(&n) { n } else { "inviter".into() }
}

impl Node {
    pub(super) fn invites_open(&self) -> bool {
        let mut st = self.st.lock().unwrap();
        st.invites.retain(|i| i.expires > Instant::now());
        !st.invites.is_empty()
    }

    pub(super) fn note_refused(&self, key: &[u8; 32], from: &str) {
        let k = config::encode_key(key);
        eprintln!("refused handshake from {from} (key {k})");
        let mut st = self.st.lock().unwrap();
        st.refused.retain(|(rk, _, _)| rk != &k);
        st.refused.push_back((k, from.to_string(), SystemTime::now()));
        if st.refused.len() > REFUSED_MAX {
            st.refused.pop_front();
        }
    }

    /// With require_verified, a paired machine whose safety code is not confirmed gets no link.
    pub(super) fn refuse_unverified(&self, peer: &str) -> bool {
        let cfg = self.cfg();
        if !cfg.security.effective().require_verified || cfg.peer(peer).is_none_or(|p| p.verified) {
            return false;
        }
        if self.st.lock().unwrap().unverified.insert(peer.to_string()) {
            eprintln!("peer {peer} refused: safety code not confirmed (agentcourier verify {peer})");
            self.audit(json!({"ts": now(), "dir": "refused", "peer": peer, "status": "safety code not confirmed"}));
        }
        true
    }

    /// The safety code of `name` and, with `confirm`, marks it verified.
    pub(super) fn verify(self: &Arc<Self>, name: &str, confirm: bool) -> Result<Value> {
        let mut cfg = (*self.cfg()).clone();
        let p = cfg.peer.iter_mut().find(|p| p.name == name).ok_or_else(|| anyhow!("no peer named {name}"))?;
        let code = safety_code(&self.me.public, &config::decode_key(&p.key)?);
        if confirm && !p.verified {
            p.verified = true;
            self.apply(cfg)?;
            self.st.lock().unwrap().unverified.remove(name);
            self.audit(json!({"ts": now(), "dir": "admin", "op": "verify", "peer": name}));
            return Ok(json!({"peer": name, "code": code, "verified": true}));
        }
        Ok(json!({"peer": name, "code": code, "verified": p.verified}))
    }

    /// An unknown key may only present a valid one-time invite secret, then becomes a trusted peer.
    pub(super) async fn pairing(self: &Arc<Self>, key: [u8; 32], from: &str, mut r: wire::Reader, mut w: wire::Writer) {
        let secret = match timeout(HANDSHAKE, r.recv()).await {
            Ok(Ok(b)) => match serde_json::from_slice::<P2p>(&b) {
                Ok(P2p::Join { secret }) => secret,
                _ => return self.note_refused(&key, from),
            },
            _ => return,
        };
        let invite = {
            let mut st = self.st.lock().unwrap();
            st.invites.retain(|i| i.expires > Instant::now());
            st.invites.iter().position(|i| ct_eq(&HEXLOWER.encode(&i.secret), &secret)).map(|i| st.invites.remove(i))
        };
        let Some(inv) = invite else {
            // 128-bit secrets cannot be guessed; slowing failures just keeps probing cheap for us.
            sleep(Duration::from_secs(1)).await;
            return self.note_refused(&key, from);
        };
        let mut cfg = (*self.cfg()).clone();
        if cfg.peer(&inv.name).is_some() || cfg.peer_by_key(&key).is_some() {
            return;
        }
        cfg.peer.push(Peer { name: inv.name.clone(), key: config::encode_key(&key), addr: None, files: inv.files, pq_key: None, verified: false });
        if let Err(e) = self.apply(cfg) {
            eprintln!("pairing {}: {e}", inv.name);
            return;
        }
        self.audit(json!({"ts": now(), "dir": "pair", "peer": inv.name, "key": config::encode_key(&key), "from": from}));
        eprintln!("paired with {} ({from})", inv.name);
        if w.send(&serde_json::to_vec(&P2p::Joined).unwrap()).await.is_ok() {
            self.run_link(inv.name, key, r, w, false, true).await;
        }
    }

    /// Joins with a combined invite: the inviter's relay first when the code carries a member code and this machine
    /// uses no relay yet, then pairs through the relay. `name` is what this machine calls the inviter.
    pub(super) async fn join_invite(self: &Arc<Self>, code: &str, name: Option<&str>) -> Result<Value> {
        let inv = decode_combined(code, now())?;
        let name = name.unwrap_or(&inv.suggest);
        // Checked before the relay code is used, so a mistake here does not spend it.
        let cfg = self.cfg();
        if inv.key == self.me.public {
            bail!("that invite is from this machine");
        }
        if let Some(p) = cfg.peer_by_key(&inv.key) {
            bail!("already paired with this machine as {}", p.name);
        }
        if !valid_name(name) || cfg.peer(name).is_some() {
            bail!("the name {name} is invalid or already used; give another: agentcourier join <code> <name>");
        }
        let mut joined = Value::Null;
        match (&inv.relay, &cfg.relay) {
            (Some(code), None) => joined = self.relay_join(code).await?["relay"].take(),
            (Some(code), Some(link)) => {
                if config::encode_key(&relay::decode_code(code)?.1) != link.key {
                    bail!("this machine uses another relay ({}); to use the inviter's, first run: agentcourier relay leave", link.addr);
                }
            }
            (None, None) => bail!("this machine uses no relay yet: get a relay code from the relay admin, run agentcourier relay join <that-code>, then this command again"),
            (None, Some(_)) => {}
        }
        let mut v = self.join(&encode_invite(&inv.key, &inv.secret), name, "relay").await?;
        v["relay"] = joined;
        Ok(v)
    }

    pub(super) async fn join(self: &Arc<Self>, code: &str, name: &str, addr: &str) -> Result<Value> {
        if !valid_name(name) || !(addr == "relay" || addr.contains(':')) {
            bail!("usage: agentcourier join <code> <name> <host:port|relay>");
        }
        // A combined invite also works here; its relay part is left unused.
        let (key, secret) = if code.trim().starts_with(COMBINED_PREFIX) {
            let c = decode_combined(code, now())?;
            (c.key, c.secret)
        } else {
            decode_invite(code)?
        };
        let cfg = self.cfg();
        if key == self.me.public {
            bail!("that invite is from this machine");
        }
        if let Some(p) = cfg.peer_by_key(&key) {
            bail!("already paired with this machine as {}", p.name);
        }
        if cfg.peer(name).is_some() {
            bail!("the name {name} is already used");
        }
        let (mut r, mut w) = timeout(HANDSHAKE, self.connect_to(addr, &key))
            .await
            .map_err(|_| anyhow!("no answer: the code is wrong, used or expired, or {addr} is not that machine"))?
            .map_err(|e| anyhow!("refused: the code is wrong, used or expired, or {addr} is not that machine ({e})"))?;
        w.send(&serde_json::to_vec(&P2p::Join { secret: HEXLOWER.encode(&secret) })?).await?;
        match timeout(HANDSHAKE, r.recv()).await {
            Ok(Ok(b)) if matches!(serde_json::from_slice(&b), Ok(P2p::Joined)) => {}
            _ => bail!("refused: the code is wrong, used or expired"),
        }
        // The trust list may have changed while the network round trip ran; never write back an old copy.
        let mut cfg = (*self.cfg()).clone();
        if cfg.peer(name).is_some() || cfg.peer_by_key(&key).is_some() {
            bail!("{name} or this machine was added in the meantime");
        }
        cfg.peer.push(Peer { name: name.into(), key: config::encode_key(&key), addr: Some(addr.into()), files: true, pq_key: None, verified: false });
        self.apply(cfg)?;
        self.audit(json!({"ts": now(), "dir": "pair", "peer": name, "key": config::encode_key(&key), "addr": addr}));
        let (n, nm) = (self.clone(), name.to_string());
        tokio::spawn(async move { n.run_link(nm, key, r, w, true, true).await });
        Ok(json!({"paired": name, "key": config::encode_key(&key)}))
    }

    /// A one-time pairing code; on a relay also a combined invite, with a relay member code when the relay gives one.
    pub(super) async fn invite(&self, name: &str, files: bool) -> Result<Value> {
        if !valid_name(name) {
            bail!("invalid name {name:?}");
        }
        let cfg = self.cfg();
        if cfg.peer(name).is_some() {
            bail!("{name} is already a trusted peer");
        }
        let mut secret = [0u8; 16];
        getrandom::fill(&mut secret).map_err(|e| anyhow!("random: {e}"))?;
        {
            let mut st = self.st.lock().unwrap();
            st.invites.retain(|i| i.expires > Instant::now() && i.name != name);
            if st.invites.len() >= 16 {
                bail!("too many open invites");
            }
            st.invites.push(Invite { secret, name: name.into(), files, expires: Instant::now() + INVITE_TTL });
        }
        let expires = now() + INVITE_TTL.as_secs();
        let mut v = json!({"code": encode_invite(&self.me.public, &secret), "for": name, "expires_in_secs": INVITE_TTL.as_secs(), "expires": expires, "listen": cfg.listen, "relay": cfg.relay.is_some()});
        if let Some(link) = &cfg.relay {
            let (code, refused) = match relay::member_invite(link, &self.me, name).await {
                Ok(c) => (Some(c), None),
                Err(e) => (None, Some(e.to_string())),
            };
            let suggest = machine_name();
            v["invite"] = encode_combined(&Combined { key: self.me.public, secret, expires, suggest: suggest.clone(), relay: code })?.into();
            v["machine"] = suggest.into();
            v["relay_addr"] = link.addr.clone().into();
            v["relay_refused"] = refused.into();
        }
        Ok(v)
    }
}

/// 60 digits from both machines' static keys, the same on both sides: owners compare it out of band to rule out a
/// swapped key. Both keys may be chosen by a man in the middle, so the code is long enough (about 200 bits, as in
/// Signal) that no search finds two key pairs with the same code. 12 groups of 5 digits, each from 5 hash bytes.
pub fn safety_code(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    let h = Blake2b512::new().chain_update(b"agentcourier safety code v2").chain_update(lo).chain_update(hi).finalize();
    let groups: Vec<String> = h[..60].chunks(5).map(|c| format!("{:05}", c.iter().fold(0u64, |n, &x| n << 8 | x as u64) % 100_000)).collect();
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(b: &[u8]) -> String {
        format!("{COMBINED_PREFIX}{}", BASE32_NOPAD.encode(b).to_ascii_lowercase())
    }

    fn head(version: u8, name: &[u8]) -> Vec<u8> {
        let mut b = vec![version];
        b.extend([7u8; 48]);
        b.extend(2_000_000_000u64.to_be_bytes());
        b.push(name.len() as u8);
        b.extend(name);
        b
    }

    #[test]
    fn combined_codes_round_trip() {
        for relay in [None, Some(relay::code(&[3; 32], &[4; 16], "wss://relay.isakov.fyi")), Some(relay::code(&[5; 32], &[6; 16], "127.0.0.1:7400"))] {
            let c = Combined { key: [1; 32], secret: [2; 16], expires: 2_000_000_000, suggest: "ye-laptop.home".into(), relay };
            let code = encode_combined(&c).unwrap();
            // Safe to paste into a shell or a chat as one word.
            assert!(code.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'), "{code}");
            assert_eq!(decode_combined(&format!(" {code}\n"), 1_000).unwrap(), c);
            assert!(decode_combined(&code, 2_000_000_000).unwrap_err().to_string().contains("expired"));
        }
    }

    #[test]
    fn combined_codes_reject_garbage() {
        let plain = encode_invite(&[1; 32], &[2; 16]);
        assert!(decode_combined(&plain, 0).unwrap_err().to_string().contains("plain pairing code"));
        for bad in ["", "agentcourier-invite-", "agentcourier-invite-zz", "agentcourier-invite-!!", "agentcourier-relay-x@h:1", "hello"] {
            assert!(decode_combined(bad, 0).is_err(), "{bad}");
        }
        assert!(decode_combined(&enc(&head(1, b"x")), 0).is_ok());
        let with_relay = |addr: &[u8]| [head(1, b"x"), vec![9; 48], addr.to_vec()].concat();
        assert!(decode_combined(&enc(&with_relay(b"h:1")), 0).unwrap().relay.is_some());
        for b in [head(2, b"x"), head(1, b""), head(1, b"a/b"), head(1, b".."), head(1, b"x")[..40].to_vec(), {
            let mut b = head(1, b"xy");
            b.pop();
            b
        }, [head(1, b"x"), vec![9; 20]].concat(), with_relay(b"nocolon"), with_relay(b"http://h:1"), with_relay(&[0xff, b':', b'1'])] {
            assert!(decode_combined(&enc(&b), 0).is_err(), "{b:?}");
        }
    }

    #[test]
    fn safety_code_is_symmetric_and_key_bound() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let code = safety_code(&a, &b);
        assert_eq!(code, safety_code(&b, &a));
        assert_ne!(code, safety_code(&a, &c));
        assert_eq!(code.split(' ').count(), 12);
        assert!(code.split(' ').all(|g| g.len() == 5 && g.bytes().all(|x| x.is_ascii_digit())), "{code}");
    }
}
