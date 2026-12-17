//! Optional protections, set in the `[security]` section of config.toml: a profile turns them on together
//! (default: all off), and each flag set there overrides its profile.

mod key;
mod pq;
#[cfg(test)]
mod tests;

pub use key::{Key, load_key};
pub use pq::{PqAuth, PqKey, fingerprint, load_pq_key, pinned_fingerprint, pq_verify};

use crate::store::StoreOptions;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Every protection at once; a flag set in `[security]` still wins over it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    /// All off: links are protected by Noise and ML-KEM alone, courier.db is plain.
    #[default]
    Default,
    /// All on but soft: pq proofs from machines that support them, unconfirmed safety codes still allowed.
    Hardened,
    /// All on and required: every link needs a pq proof and a confirmed safety code.
    Strict,
}

impl Profile {
    pub const NAMES: &str = "default|hardened|strict";

    pub fn parse(s: &str) -> Option<Profile> {
        [Profile::Default, Profile::Hardened, Profile::Strict].into_iter().find(|p| p.as_str() == s)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Default => "default",
            Profile::Hardened => "hardened",
            Profile::Strict => "strict",
        }
    }

    /// What the profile turns on by itself.
    pub fn settings(self) -> Effective {
        let on = self != Profile::Default;
        let pq_auth = match self {
            Profile::Default => PqAuth::Off,
            Profile::Hardened => PqAuth::Prefer,
            Profile::Strict => PqAuth::Require,
        };
        Effective { store_encryption: on, audit_chain: on, pq_auth, rekey: on, padding: on, require_verified: self == Profile::Strict }
    }
}

/// The protections in force: the profile with the flags of config.toml applied. Everything that acts on a
/// protection reads this, never the raw flags.
#[derive(Serialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Effective {
    pub store_encryption: bool,
    pub audit_chain: bool,
    pub pq_auth: PqAuth,
    pub rekey: bool,
    pub padding: bool,
    pub require_verified: bool,
}

impl Effective {
    /// Options for opening courier.db in `home`. With encryption off, a key that already exists is still
    /// loaded so values encrypted earlier stay readable.
    pub fn store_options(&self, home: &Path) -> Result<StoreOptions> {
        Ok(StoreOptions { cipher: load_key(home, self.store_encryption)?, encrypt: self.store_encryption, chain: self.audit_chain })
    }

    /// Names of the protections the node reads only when it starts, whose value differs between `self` and `other`.
    pub fn restart_needed(&self, other: &Effective) -> Vec<&'static str> {
        let differs = [
            ("store_encryption", self.store_encryption != other.store_encryption),
            ("audit_chain", self.audit_chain != other.audit_chain),
            ("pq_auth", self.pq_auth != other.pq_auth),
        ];
        differs.into_iter().filter(|(_, d)| *d).map(|(n, _)| n).collect()
    }

    fn summary(&self) -> String {
        let on = |b: bool| if b { "on" } else { "off" };
        let store = format!("store encryption {}, audit chain {}, pq auth {}", on(self.store_encryption), on(self.audit_chain), self.pq_auth.as_str());
        let link = format!("rekey {}, padding {}, require verified {}", on(self.rekey), on(self.padding), on(self.require_verified));
        format!("{store}, {link}")
    }
}

/// The `[security]` section as written: a profile and the flags that override it (None: as the profile says).
/// The flags are private so that nothing acts on them without the profile; use [`SecuritySettings::effective`].
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(from = "Written")]
pub struct SecuritySettings {
    profile: Profile,
    /// Encrypt message bodies, redacted text, file names and event data inside courier.db (XChaCha20-Poly1305).
    /// Protects a copied or stolen courier.db and its backups. Does not protect against a running node, which
    /// holds the key, or against anyone who also has the key: `$CREDENTIALS_DIRECTORY/agentcourier-store-key`
    /// (systemd LoadCredentialEncrypted) or else `store.key` in the agentcourier home.
    /// Names of agents, peers and threads and all timestamps stay readable.
    #[serde(skip_serializing_if = "Option::is_none")]
    store_encryption: Option<bool>,
    /// Link each new event of the log to the previous one with a BLAKE2s hash, so an edited, inserted or deleted
    /// event is found by a check. Does not stop someone with write access from rewriting the whole chain after
    /// the edit point, and it does not cover events written while it was off.
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_chain: Option<bool>,
    /// Prove each link with an ML-DSA-65 signature over its Noise handshake hash, so that breaking X25519 alone
    /// is not enough to pose as a paired machine. The first key a machine proves is pinned to it in config.toml
    /// (trust on first use). off: no pq key, nothing sent or checked. prefer: check machines that support it,
    /// warn about those that do not, refuse a pinned machine that does not prove its key. require: refuse links
    /// without a valid proof. The key is `$CREDENTIALS_DIRECTORY/agentcourier-pq-key` or else `pq.key` in the home.
    #[serde(skip_serializing_if = "Option::is_none")]
    pq_auth: Option<PqAuth>,
    /// Rekey the sending direction of each live link after every 10000 frames or 30 minutes, with machines that
    /// support it (cap rekey1). Limits how much traffic one session key protects; others keep their keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    rekey: Option<bool>,
    /// Pad every frame of a link to a size bucket (256, 1024, 4096, 16384 bytes, then multiples of 16384), with
    /// machines that support it (cap pad1), so an observer learns less from frame lengths. Costs bandwidth.
    #[serde(skip_serializing_if = "Option::is_none")]
    padding: Option<bool>,
    /// Refuse links to paired machines whose safety code was not confirmed with `agentcourier verify <name> --confirm`.
    #[serde(skip_serializing_if = "Option::is_none")]
    require_verified: Option<bool>,
}

/// The section as config.toml has it. Before profiles existed every flag was written out, so in a section without
/// `profile` a flag that only repeats the default (off) was no choice: it is dropped, which keeps its meaning and
/// lets a profile chosen later apply to it.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Written {
    profile: Option<Profile>,
    store_encryption: Option<bool>,
    audit_chain: Option<bool>,
    pq_auth: Option<PqAuth>,
    rekey: Option<bool>,
    padding: Option<bool>,
    require_verified: Option<bool>,
}

impl From<Written> for SecuritySettings {
    fn from(w: Written) -> Self {
        let old = w.profile.is_none();
        let flag = |v: Option<bool>| v.filter(|on| *on || !old);
        SecuritySettings {
            profile: w.profile.unwrap_or_default(),
            store_encryption: flag(w.store_encryption),
            audit_chain: flag(w.audit_chain),
            pq_auth: w.pq_auth.filter(|p| *p != PqAuth::Off || !old),
            rekey: flag(w.rekey),
            padding: flag(w.padding),
            require_verified: flag(w.require_verified),
        }
    }
}

/// One protection as `agentcourier security` shows it.
pub struct Flag {
    pub name: &'static str,
    pub value: &'static str,
    /// Set in config.toml rather than taken from the profile.
    pub overridden: bool,
    /// The node reads it only when it starts; the others apply on reload.
    pub restart: bool,
    /// What it protects against, in one line.
    pub protects: &'static str,
}

impl SecuritySettings {
    pub fn is_default(&self) -> bool {
        *self == SecuritySettings::default()
    }

    pub fn profile(&self) -> Profile {
        self.profile
    }

    /// Switches the profile; flags set in config.toml keep overriding it.
    pub fn set_profile(&mut self, p: Profile) {
        self.profile = p;
    }

    pub fn effective(&self) -> Effective {
        let base = self.profile.settings();
        Effective {
            store_encryption: self.store_encryption.unwrap_or(base.store_encryption),
            audit_chain: self.audit_chain.unwrap_or(base.audit_chain),
            pq_auth: self.pq_auth.unwrap_or(base.pq_auth),
            rekey: self.rekey.unwrap_or(base.rekey),
            padding: self.padding.unwrap_or(base.padding),
            require_verified: self.require_verified.unwrap_or(base.require_verified),
        }
    }

    /// One line for the node log.
    pub fn summary(&self) -> String {
        format!("profile {}, {}", self.profile.as_str(), self.effective().summary())
    }

    /// Every protection with its value in force, where that comes from and what it is for.
    pub fn flags(&self) -> Vec<Flag> {
        let e = self.effective();
        let on = |b: bool| if b { "on" } else { "off" };
        let flag = |name, value, overridden, restart, protects| Flag { name, value, overridden, restart, protects };
        vec![
            flag("store_encryption", on(e.store_encryption), self.store_encryption.is_some(), true, "a copied or stolen courier.db: message text, file names and event data are encrypted"),
            flag("audit_chain", on(e.audit_chain), self.audit_chain.is_some(), true, "quiet edits of the event log: each event hashes the one before (agentcourier audit verify)"),
            flag("pq_auth", e.pq_auth.as_str(), self.pq_auth.is_some(), true, "someone who breaks X25519 posing as a paired machine: links carry an ML-DSA-65 proof"),
            flag("rekey", on(e.rekey), self.rekey.is_some(), false, "much traffic under one session key: live links take new keys every 10000 frames or 30 minutes"),
            flag("padding", on(e.padding), self.padding.is_some(), false, "guessing what was sent from frame sizes: frames are padded to size buckets"),
            flag("require_verified", on(e.require_verified), self.require_verified.is_some(), false, "a wrong key taken at pairing: only machines with a confirmed safety code get a link"),
        ]
    }
}
