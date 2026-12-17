//! Hybrid post-quantum Noise over any byte stream (TCP, or a tunnel through a relay).
//! Noise IKpsk2 (X25519) authenticates both static keys; a fresh ML-KEM-768 exchange per connection
//! supplies the PSK, so session keys stay secret unless both X25519 and ML-KEM are broken.
use crate::config::Identity;
use anyhow::{Result, anyhow, bail};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit};
use ml_kem::{EncapsulationKey768, MlKem768};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PATTERN: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
// Kept from the project's former name so installations of either version can still talk.
const PROLOGUE: &[u8] = b"agentwire/1 hybrid ML-KEM-768";
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const HS_MAX: usize = 4096;
const FRAME: usize = 65535;
const TAG: usize = 16;
pub const MAX_MSG: usize = 1 << 20;
// Length prefixes above MAX_MSG never start a message, so they carry link markers. Each is sent alone, so it
// ends its frame, and only to machines that announced the matching cap.
const REKEY_MARK: u32 = 0xFFFF_FF01;
const PAD_MARK: u32 = 0xFFFF_FF02;
/// Padded frame sizes on the wire, tag included; above the last, multiples of it up to FRAME.
const BUCKETS: [usize; 4] = [256, 1024, 4096, 16384];
const REKEY_FRAMES: u64 = 10_000;
const REKEY_AFTER: Duration = Duration::from_secs(30 * 60);

type Ts = Arc<Mutex<snow::TransportState>>;

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> Stream for T {}

pub struct Reader {
    r: Box<dyn AsyncRead + Unpin + Send>,
    ts: Ts,
    frame: Vec<u8>,
    plain: Vec<u8>,
    hh: [u8; 32],
    padded: bool,
    rekeys: Arc<AtomicU64>,
}

pub struct Writer {
    w: Box<dyn AsyncWrite + Unpin + Send>,
    ts: Ts,
    padded: bool,
    /// Frames between rekeys and when the current sending key started; None while rekeying is off.
    rekey: Option<(u64, Instant)>,
    frames: u64,
    rekeys: Arc<AtomicU64>,
}

/// The wire size of a padded frame whose sealed content is `n` bytes.
pub fn bucket(n: usize) -> usize {
    let top = BUCKETS[BUCKETS.len() - 1];
    BUCKETS.into_iter().find(|b| n <= *b).unwrap_or(n.div_ceil(top) * top).min(FRAME)
}

fn noise(e: snow::Error) -> anyhow::Error {
    anyhow!("noise: {e:?}")
}

async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> Result<()> {
    let n = r.read_u16().await? as usize;
    buf.resize(n, 0);
    r.read_exact(buf).await?;
    Ok(())
}

async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, data: &[u8]) -> Result<()> {
    let mut v = Vec::with_capacity(2 + data.len());
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    w.write_all(&v).await?;
    Ok(())
}

fn builder(me: &Identity) -> Result<snow::Builder<'_>> {
    snow::Builder::new(PATTERN.parse()?).local_private_key(&me.secret).map_err(noise)?.prologue(PROLOGUE).map_err(noise)
}

fn split<S: Stream>(s: S, hs: snow::HandshakeState) -> Result<(Reader, Writer)> {
    let hh: [u8; 32] = hs.get_handshake_hash().try_into()?;
    let ts = Arc::new(Mutex::new(hs.into_transport_mode().map_err(noise)?));
    let (r, w) = tokio::io::split(s);
    Ok(halves(Box::new(r), Box::new(w), ts, hh))
}

fn halves(r: Box<dyn AsyncRead + Unpin + Send>, w: Box<dyn AsyncWrite + Unpin + Send>, ts: Ts, hh: [u8; 32]) -> (Reader, Writer) {
    let rekeys = Arc::new(AtomicU64::new(0));
    let reader = Reader { r, ts: ts.clone(), frame: vec![], plain: vec![], hh, padded: false, rekeys: rekeys.clone() };
    (reader, Writer { w, ts, padded: false, rekey: None, frames: 0, rekeys })
}

// -> e, es, s, ss  [payload: ML-KEM encapsulation key]
// <- ML-KEM ciphertext || e, ee, se, psk
pub async fn initiate<S: Stream>(mut s: S, me: &Identity, peer: &[u8; 32]) -> Result<(Reader, Writer)> {
    let mut hs = builder(me)?.remote_public_key(peer).map_err(noise)?.build_initiator().map_err(noise)?;
    let (dk, ek) = MlKem768::generate_keypair();
    let mut buf = vec![0u8; HS_MAX];
    let n = hs.write_message(&ek.to_bytes(), &mut buf).map_err(noise)?;
    write_frame(&mut s, &buf[..n]).await?;
    let mut f = Vec::new();
    read_frame(&mut s, &mut f).await?;
    if f.len() <= CT_LEN || f.len() > HS_MAX {
        bail!("bad handshake");
    }
    let (ct, rest) = f.split_at(CT_LEN);
    let ss = dk.decapsulate_slice(ct).map_err(|_| anyhow!("bad ciphertext"))?;
    hs.set_psk(2, ss.as_slice()).map_err(noise)?;
    hs.read_message(rest, &mut buf).map_err(noise)?;
    split(s, hs)
}

/// Completes the handshake only for initiators whose static key passes `allowed`; others get no reply.
/// Returns the initiator's key either way so refusals can be reported.
pub async fn respond<S: Stream>(mut s: S, me: &Identity, allowed: impl Fn(&[u8; 32]) -> bool) -> Result<([u8; 32], Option<(Reader, Writer)>)> {
    let mut hs = builder(me)?.build_responder().map_err(noise)?;
    let mut f = Vec::new();
    read_frame(&mut s, &mut f).await?;
    if f.len() > HS_MAX {
        bail!("bad handshake");
    }
    let mut payload = vec![0u8; HS_MAX];
    let n = hs.read_message(&f, &mut payload).map_err(noise)?;
    let key: [u8; 32] = hs.get_remote_static().ok_or_else(|| anyhow!("no static key"))?.try_into()?;
    if !allowed(&key) {
        return Ok((key, None));
    }
    if n != EK_LEN {
        bail!("bad handshake");
    }
    let ek = EncapsulationKey768::new_from_slice(&payload[..n]).map_err(|_| anyhow!("bad encapsulation key"))?;
    let (ct, ss) = ek.encapsulate();
    hs.set_psk(2, ss.as_slice()).map_err(noise)?;
    let mut out = ct.to_vec();
    let mut buf = vec![0u8; 256];
    let m = hs.write_message(&[], &mut buf).map_err(noise)?;
    out.extend_from_slice(&buf[..m]);
    write_frame(&mut s, &out).await?;
    let (r, w) = split(s, hs)?;
    Ok((key, Some((r, w))))
}

impl Reader {
    /// The Noise handshake hash: the same on both ends of this session and on no other session.
    pub fn handshake_hash(&self) -> [u8; 32] {
        self.hh
    }

    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.plain.len() >= 4 {
                let n = u32::from_be_bytes(self.plain[..4].try_into()?);
                if n == REKEY_MARK || n == PAD_MARK {
                    // The next frame is sealed under the new key or padded, so the marker must end its frame.
                    if self.plain.len() != 4 {
                        bail!("bad link marker");
                    }
                    self.plain.clear();
                    if n == REKEY_MARK {
                        self.ts.lock().unwrap().rekey_incoming();
                        self.rekeys.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.padded = true;
                    }
                    continue;
                }
                let n = n as usize;
                if n > MAX_MSG {
                    bail!("message too large");
                }
                if self.plain.len() >= 4 + n {
                    let msg = self.plain[4..4 + n].to_vec();
                    self.plain.drain(..4 + n);
                    return Ok(msg);
                }
            }
            read_frame(&mut self.r, &mut self.frame).await?;
            let mut out = vec![0u8; self.frame.len()];
            let k = self.ts.lock().unwrap().read_message(&self.frame, &mut out).map_err(noise)?;
            if !self.padded {
                self.plain.extend_from_slice(&out[..k]);
                continue;
            }
            let len = if k >= 2 { u16::from_be_bytes([out[0], out[1]]) as usize } else { usize::MAX };
            if len > k.saturating_sub(2) {
                bail!("bad padding");
            }
            self.plain.extend_from_slice(&out[2..2 + len]);
        }
    }
}

impl Writer {
    pub async fn send(&mut self, msg: &[u8]) -> Result<()> {
        if msg.len() > MAX_MSG {
            bail!("message too large");
        }
        if let Some((every, since)) = self.rekey
            && (self.frames >= every || since.elapsed() >= REKEY_AFTER)
        {
            // Sealed under the old key; the peer switches right after reading it, so no frame is lost.
            self.seal(&REKEY_MARK.to_be_bytes()).await?;
            self.ts.lock().unwrap().rekey_outgoing();
            self.rekey = Some((every, Instant::now()));
            self.frames = 0;
            self.rekeys.fetch_add(1, Ordering::Relaxed);
        }
        let mut plain = Vec::with_capacity(4 + msg.len());
        plain.extend_from_slice(&(msg.len() as u32).to_be_bytes());
        plain.extend_from_slice(msg);
        self.seal(&plain).await
    }

    async fn seal(&mut self, plain: &[u8]) -> Result<()> {
        let mut out = vec![0u8; FRAME];
        if !self.padded {
            for chunk in plain.chunks(FRAME - TAG) {
                let k = self.ts.lock().unwrap().write_message(chunk, &mut out).map_err(noise)?;
                write_frame(&mut self.w, &out[..k]).await?;
                self.frames += 1;
            }
            return Ok(());
        }
        // Padded: true length (u16), data, zeros up to the bucket.
        for chunk in plain.chunks(FRAME - TAG - 2) {
            let mut p = Vec::with_capacity(FRAME);
            p.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            p.extend_from_slice(chunk);
            p.resize(bucket(p.len() + TAG) - TAG, 0);
            let k = self.ts.lock().unwrap().write_message(&p, &mut out).map_err(noise)?;
            write_frame(&mut self.w, &out[..k]).await?;
            self.frames += 1;
        }
        Ok(())
    }

    /// Pads every later frame to a bucket; tells the peer first. Only for peers that announced the padding cap.
    pub async fn start_padding(&mut self) -> Result<()> {
        if !self.padded {
            self.seal(&PAD_MARK.to_be_bytes()).await?;
            self.padded = true;
        }
        Ok(())
    }

    /// Rekeys the sending direction after every 10000 frames or 30 minutes, between messages. Only for peers
    /// that announced the rekey cap. AGENTCOURIER_REKEY_EVERY sets the frame count, for tests.
    pub fn start_rekey(&mut self) {
        let every = std::env::var("AGENTCOURIER_REKEY_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(REKEY_FRAMES);
        self.rekey = Some((every.max(1), Instant::now()));
        self.frames = 0;
    }

    /// How often this link changed keys, both directions together.
    pub fn rekeys(&self) -> Arc<AtomicU64> {
        self.rekeys.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    fn ident() -> Identity {
        let kp = snow::Builder::new(PATTERN.parse().unwrap()).generate_keypair().unwrap();
        Identity { secret: kp.private.try_into().unwrap(), public: kp.public.try_into().unwrap() }
    }

    async fn pair(trusted: bool) -> Result<Vec<u8>> {
        let (a, b) = (ident(), ident());
        let (a_pub, b_pub) = (a.public, b.public);
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let addr = l.local_addr()?;
        let srv = tokio::spawn(async move {
            let (s, _) = l.accept().await?;
            let (k, link) = respond(s, &b, |k| trusted && *k == a_pub).await?;
            assert_eq!(k, a_pub);
            let (mut r, mut w) = link.ok_or_else(|| anyhow!("refused"))?;
            let m = r.recv().await?;
            w.send(&m).await?;
            anyhow::Ok(r.handshake_hash())
        });
        let (mut r, mut w) = initiate(TcpStream::connect(addr).await?, &a, &b_pub).await?;
        let big: Vec<u8> = (0..300_000u32).map(|i| i as u8).collect();
        w.send(&big).await?;
        let echo = r.recv().await?;
        // Both ends see the same handshake hash: what a pq proof signs.
        assert_eq!(srv.await??, r.handshake_hash());
        Ok(echo)
    }

    /// A connected sender and receiver over memory; also returns the bytes the sender put on the wire.
    async fn through_memory(pad: bool, rekey_every: Option<u64>, msgs: &[Vec<u8>]) -> (Vec<usize>, Vec<Vec<u8>>, u64) {
        let p: snow::params::NoiseParams = "Noise_NN_25519_ChaChaPoly_BLAKE2s".parse().unwrap();
        let mut i = snow::Builder::new(p.clone()).build_initiator().unwrap();
        let mut r = snow::Builder::new(p).build_responder().unwrap();
        let (mut buf, mut tmp) = ([0u8; 256], [0u8; 256]);
        let n = i.write_message(&[], &mut buf).unwrap();
        r.read_message(&buf[..n], &mut tmp).unwrap();
        let n = r.write_message(&[], &mut buf).unwrap();
        i.read_message(&buf[..n], &mut tmp).unwrap();
        let ts = |t: snow::HandshakeState| Arc::new(Mutex::new(t.into_transport_mode().unwrap()));
        let (wire_in, mut wire_out) = tokio::io::duplex(1 << 24);
        let (_, mut w) = halves(Box::new(tokio::io::empty()), Box::new(wire_in), ts(i), [0; 32]);
        if pad {
            w.start_padding().await.unwrap();
        }
        if let Some(every) = rekey_every {
            w.rekey = Some((every, Instant::now()));
        }
        for m in msgs {
            w.send(m).await.unwrap();
        }
        drop(w);
        let mut bytes = Vec::new();
        wire_out.read_to_end(&mut bytes).await.unwrap();
        let mut lens = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let n = u16::from_be_bytes([bytes[at], bytes[at + 1]]) as usize;
            lens.push(n);
            at += 2 + n;
        }
        let (mut rd, _) = halves(Box::new(std::io::Cursor::new(bytes)), Box::new(tokio::io::sink()), ts(r), [0; 32]);
        let mut got = Vec::new();
        for _ in msgs {
            got.push(rd.recv().await.unwrap());
        }
        (lens, got, rd.rekeys.load(Ordering::Relaxed))
    }

    #[test]
    fn buckets_round_up_and_stop_at_the_frame_limit() {
        assert_eq!([bucket(1), bucket(256), bucket(257), bucket(1024), bucket(1025)], [256, 256, 1024, 1024, 4096]);
        assert_eq!([bucket(16384), bucket(16385), bucket(32769), bucket(49153), bucket(FRAME)], [16384, 32768, 49152, FRAME, FRAME]);
    }

    #[tokio::test]
    async fn padded_frames_fall_on_buckets_and_round_trip_at_the_edges() {
        // Sizes around each bucket edge (4 length + 2 true length + 16 tag of overhead), and a multi-frame message.
        let sizes = [0usize, 1, 234, 235, 1002, 1003, 4074, 4075, 16362, 16363, 65513, 65514, 200_000];
        let msgs: Vec<Vec<u8>> = sizes.iter().map(|n| (0..*n).map(|i| (i * 7) as u8).collect()).collect();
        let (lens, got, _) = through_memory(true, None, &msgs).await;
        assert_eq!(got, msgs);
        // The marker goes out as before, since the peer reads it before it expects padding; then every frame
        // has a bucket size, one per message except the two largest.
        assert_eq!(lens[0], 4 + TAG);
        let allowed = [256, 1024, 4096, 16384, 32768, 49152, FRAME];
        assert!(lens[1..].iter().all(|l| allowed.contains(l)), "{lens:?}");
        assert_eq!(&lens[1..13], &[256, 256, 256, 1024, 1024, 4096, 4096, 16384, 16384, 32768, FRAME, FRAME]);
    }

    #[tokio::test]
    async fn unpadded_frames_keep_their_length() {
        let (lens, got, _) = through_memory(false, None, &[b"hello".to_vec()]).await;
        assert_eq!(got, vec![b"hello".to_vec()]);
        assert_eq!(lens, vec![4 + 5 + TAG]);
    }

    #[tokio::test]
    async fn rekeyed_link_loses_no_message() {
        let msgs: Vec<Vec<u8>> = (0..50u32).map(|i| format!("message {i}").into_bytes()).chain([vec![9u8; 150_000]]).collect();
        for pad in [false, true] {
            let (_, got, rekeys) = through_memory(pad, Some(3), &msgs).await;
            assert_eq!(got, msgs);
            assert!(rekeys >= 16, "{rekeys}");
        }
    }

    #[tokio::test]
    async fn trusted_peer_roundtrip_multi_frame() {
        let echo = pair(true).await.unwrap();
        assert_eq!(echo.len(), 300_000);
        assert!(echo.iter().enumerate().all(|(i, b)| *b == i as u8));
    }

    #[tokio::test]
    async fn untrusted_peer_gets_nothing() {
        assert!(pair(false).await.is_err());
    }

    #[tokio::test]
    async fn wrong_responder_key_fails() {
        let (a, b, c) = (ident(), ident(), ident());
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let _ = respond(s, &b, |_| true).await;
        });
        // Initiator expects c's key but talks to b: must fail.
        assert!(initiate(TcpStream::connect(addr).await.unwrap(), &a, &c.public).await.is_err());
    }

    #[tokio::test]
    async fn tampered_mlkem_ciphertext_breaks_handshake() {
        let (a, b) = (ident(), ident());
        let (a_pub, b_pub) = (a.public, b.public);
        let real = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let real_addr = real.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = real.accept().await.unwrap();
            let _ = respond(s, &b, |k| *k == a_pub).await;
        });
        let mitm = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mitm_addr = mitm.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut c, _) = mitm.accept().await.unwrap();
            let mut s = TcpStream::connect(real_addr).await.unwrap();
            let mut f = Vec::new();
            read_frame(&mut c, &mut f).await.unwrap();
            write_frame(&mut s, &f).await.unwrap();
            read_frame(&mut s, &mut f).await.unwrap();
            f[100] ^= 1; // inside the ML-KEM ciphertext
            write_frame(&mut c, &f).await.unwrap();
        });
        assert!(initiate(TcpStream::connect(mitm_addr).await.unwrap(), &a, &b_pub).await.is_err());
    }
}
