//! Post-quantum authentication of machines: an ML-DSA-65 key per node that signs each link's Noise handshake hash.

use super::key::load_secret;
use anyhow::Result;
use blake2::{Blake2s256, Digest};
use data_encoding::{BASE64, HEXLOWER};
use ml_dsa::{EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Name of the systemd credential (LoadCredentialEncrypted) that holds the ML-DSA seed.
pub const PQ_CREDENTIAL: &str = "agentcourier-pq-key";
/// Seed file in the agentcourier home, used when no credential is given.
pub const PQ_KEY_FILE: &str = "pq.key";
/// Signed ahead of every proof, so a signature made for anything else never counts as one.
const DOMAIN: &[u8] = b"agentcourier pqauth1";

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PqAuth {
    /// No pq key, no proofs sent or checked: links are authenticated by X25519 alone.
    #[default]
    Off,
    /// Check machines that support it, and still talk to those that do not.
    Prefer,
    /// Refuse every link without a valid proof.
    Require,
}

impl PqAuth {
    pub fn as_str(self) -> &'static str {
        match self {
            PqAuth::Off => "off",
            PqAuth::Prefer => "prefer",
            PqAuth::Require => "require",
        }
    }
}

/// This node's ML-DSA-65 key. The seed and the expanded key are wiped from memory on drop.
pub struct PqKey {
    sk: SigningKey<MlDsa65>,
    public: Vec<u8>,
}

impl PqKey {
    pub fn from_seed(seed: &[u8; 32]) -> PqKey {
        let sk = SigningKey::<MlDsa65>::from_seed(<&Seed>::from(seed));
        let public = sk.verifying_key().encode().to_vec();
        PqKey { sk, public }
    }

    /// The encoded public key (1952 bytes).
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Proof that the holder of this key took part in the session with handshake hash `hh`, as the machine with
    /// X25519 static key `me`.
    pub fn sign(&self, hh: &[u8], me: &[u8; 32]) -> Vec<u8> {
        self.sk.sign(&message(hh, me)).encode().to_vec()
    }
}

fn message(hh: &[u8], sender: &[u8; 32]) -> Vec<u8> {
    [DOMAIN, hh, sender].concat()
}

/// Whether `sig` is a proof by `pk` for the session with handshake hash `hh`, sent by the machine with X25519
/// static key `sender`.
pub fn pq_verify(pk: &[u8], sig: &[u8], hh: &[u8], sender: &[u8; 32]) -> bool {
    let (Ok(pk), Ok(sig)) = (EncodedVerifyingKey::<MlDsa65>::try_from(pk), Signature::<MlDsa65>::try_from(sig)) else { return false };
    VerifyingKey::<MlDsa65>::decode(&pk).verify(&message(hh, sender), &sig).is_ok()
}

/// A short name of a pq public key for people to compare: the first 16 bytes of its BLAKE2s hash, in hex.
pub fn fingerprint(pk: &[u8]) -> String {
    HEXLOWER.encode(&Blake2s256::digest(pk)[..16])
}

/// The fingerprint of a pinned pq key as config.toml holds it (base64).
pub fn pinned_fingerprint(b64: &str) -> String {
    BASE64.decode(b64.as_bytes()).map_or_else(|_| "invalid".into(), |pk| fingerprint(&pk))
}

/// The node's pq key: the systemd credential when given, else `pq.key` in `home`, created (mode 0600) when
/// `create` is set. None when there is no key and `create` is not set.
pub fn load_pq_key(home: &Path, create: bool) -> Result<Option<PqKey>> {
    let creds = std::env::var_os("CREDENTIALS_DIRECTORY");
    load_pq_key_from(creds.as_deref().map(Path::new), home, create)
}

pub(super) fn load_pq_key_from(creds: Option<&Path>, home: &Path, create: bool) -> Result<Option<PqKey>> {
    Ok(load_secret(creds, PQ_CREDENTIAL, &home.join(PQ_KEY_FILE), create)?.map(|s| PqKey::from_seed(&s)))
}
