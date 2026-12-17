//! The store key and the format of encrypted values.

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

/// Name of the systemd credential (LoadCredentialEncrypted) that holds the key.
pub const CREDENTIAL: &str = "agentcourier-store-key";
/// Key file in the agentcourier home, used when no credential is given.
pub const KEY_FILE: &str = "store.key";

/// First byte of every encrypted value, so the format can change later.
const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

/// A 32-byte key, wiped from memory on drop.
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    pub fn from_bytes(b: &[u8]) -> Result<Key> {
        let k: [u8; 32] = b.try_into().map_err(|_| anyhow!("a store key is 32 bytes, this one has {}", b.len()))?;
        Ok(Key(Zeroizing::new(k)))
    }

    pub fn random() -> Result<Key> {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *k).map_err(|e| anyhow!("random key: {e}"))?;
        Ok(Key(k))
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(self.0.as_slice().into())
    }

    /// `[VERSION][24-byte nonce][ciphertext with tag]`. `aad` names where the value lives, so it does not
    /// decrypt anywhere else.
    pub fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| anyhow!("random nonce: {e}"))?;
        let ct = self.cipher().encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad }).map_err(|_| anyhow!("encrypt failed"))?;
        let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// The plaintext of a value sealed with this key for this `aad`, else None.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        let (&version, rest) = sealed.split_first()?;
        if version != VERSION || rest.len() < NONCE_LEN {
            return None;
        }
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        self.cipher().decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad }).ok()
    }
}

/// The store key: the systemd credential when given, else `store.key` in `home`, created (mode 0600) when
/// `create` is set. None when there is no key and `create` is not set.
pub fn load_key(home: &Path, create: bool) -> Result<Option<Key>> {
    let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
    load_key_from(creds.as_deref().map(Path::new), home, create)
}

pub(super) fn load_key_from(creds: Option<&Path>, home: &Path, create: bool) -> Result<Option<Key>> {
    Ok(load_secret(creds, CREDENTIAL, &home.join(KEY_FILE), create)?.map(Key))
}

/// A 32-byte secret: the systemd credential `credential` when given, else the file at `path`, created (mode 0600)
/// when `create` is set. A file that group or others can read is refused.
pub(super) fn load_secret(creds: Option<&Path>, credential: &str, path: &Path, create: bool) -> Result<Option<Zeroizing<[u8; 32]>>> {
    let read = |p: &Path| -> Result<Zeroizing<[u8; 32]>> {
        let b = Zeroizing::new(std::fs::read(p).with_context(|| format!("read {}", p.display()))?);
        let mut k = Zeroizing::new([0u8; 32]);
        if b.len() != 32 {
            bail!("{} must hold 32 bytes, it has {}", p.display(), b.len());
        }
        k.copy_from_slice(&b);
        Ok(k)
    };
    if let Some(p) = creds.map(|d| d.join(credential)).filter(|p| p.exists()) {
        return read(&p).map(Some);
    }
    match std::fs::metadata(path) {
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if m.permissions().mode() & 0o077 != 0 {
                    bail!("{} can be read by group or others; run chmod 600 on it", path.display());
                }
            }
            #[cfg(not(unix))]
            let _ = m;
            read(path).map(Some)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => create_secret(path).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

fn create_secret(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *k).map_err(|e| anyhow!("random key: {e}"))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(path).with_context(|| format!("create {}", path.display()))?;
    f.write_all(k.as_slice())?;
    f.sync_all()?;
    Ok(k)
}
