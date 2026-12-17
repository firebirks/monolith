//! The identity layer of Monolith Protocol v1 (`docs/PROTOCOL.md`,
//! sections 10, 16 and 19; ADRs 0015 to 0019).
//!
//! An identity is the digest of the first event of its key event log. The
//! log is signed with composite signatures, ML-DSA-65 and Ed25519 together
//! (RFC 10073, `id-MLDSA65-Ed25519-SHA512`). Sessions are authenticated by
//! a pair of transport keys, X25519 and ML-KEM-1024.
//!
//! This module stands beside the classical types of the crate root while
//! the product moves to Monolith Protocol v1. Nothing here accepts a
//! classical key, signature or card, and nothing at the crate root accepts
//! a value of this module. The X25519 and onion service key types of the
//! crate root are used here because their rules (sections 10.1 and 10.2)
//! are the same in both.
//!
//! Unlike the classical layer, this module generates keys: authority keys,
//! recovery kits and the 32 random bytes of every hedged ML-DSA signature
//! come from the operating system's random source (section 10.6).

mod composite;
mod event;
mod identity;
mod kit;
mod log;
mod random;
mod reader;
mod transport;

#[cfg(test)]
mod external;
#[cfg(test)]
mod tests;

use sha2::{Digest, Sha256};

pub use composite::{
    COMPOSITE_PUBLIC_KEY_LEN, COMPOSITE_SECRET_KEY_LEN, COMPOSITE_SIGNATURE_LEN,
    CompositePublicKey, CompositeSecretKey, CompositeSignature, ED25519_PUBLIC_KEY_LEN,
    MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SIGNATURE_LEN, SignatureContext,
};
pub use event::{
    EVENT_LEN, EVENT_SIGNED_LEN, EventKind, KEY_STATE_LEN, KeyEvent, KeyState, LogError, verify_log,
};
pub use identity::{IDENTITY_LEN, Identity};
pub use kit::{KIT_QR_LEN, KIT_SECRET_LEN, KIT_TYPED_LEN, KitSheet, RecoveryKit};
pub use log::{ASK_BACK, KeyLog, Offer, SecondHistory};
pub use random::fill_random;
pub use transport::{
    MLKEM1024_PUBLIC_KEY_LEN, MlKemPublicKey, TRANSPORT_COMMITMENT_LEN, TransportKeys,
};

/// The one suite of Monolith Protocol v1 (section 3).
pub const SUITE: u8 = 0x01;

/// A label of Monolith Protocol v1 (section 3): the domain of one hash or
/// one set of signed bytes and of nothing else.
///
/// Only the constants of [`label`] exist, so no other string can be hashed
/// as a label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(&'static [u8]);

impl Label {
    const fn new(bytes: &'static [u8]) -> Self {
        // Checked when the constants are evaluated, at compile time.
        assert!(bytes.len() <= 64, "labels are short");
        Self(bytes)
    }

    /// The bytes of the label, ASCII.
    pub const fn as_bytes(self) -> &'static [u8] {
        self.0
    }
}

/// The labels of Monolith Protocol v1 (section 3).
pub mod label {
    use super::Label;

    /// The handshake prologue (section 4.1).
    pub const SESSION: Label = Label::new(b"MONOLITH-V1-SESSION");
    /// The signed bytes of a key event (section 16.1).
    pub const KEY_EVENT: Label = Label::new(b"MONOLITH-V1-KEY-EVENT");
    /// The digest of a key event's signed bytes.
    pub const EVENT_DIGEST: Label = Label::new(b"MONOLITH-V1-EVENT-DIGEST");
    /// The commitment to the rotation keys of the next kit.
    pub const NEXT_KEYS: Label = Label::new(b"MONOLITH-V1-NEXT-KEYS");
    /// The signed bytes of a credential (section 11.5).
    pub const CREDENTIAL: Label = Label::new(b"MONOLITH-V1-CREDENTIAL");
    /// The transport commitment (section 11.1).
    pub const TRANSPORT: Label = Label::new(b"MONOLITH-V1-TRANSPORT");
    /// The check bytes of a card (section 11.1).
    pub const CARD_CHECK: Label = Label::new(b"MONOLITH-V1-CARD-CHECK");
    /// The HKDF salt of the recovery kit (section 19.1).
    pub const KIT_SEED: Label = Label::new(b"MONOLITH-V1-KIT-SEED");
    /// The check bytes of a recovery kit (section 19.2).
    pub const KIT_CHECK: Label = Label::new(b"MONOLITH-V1-KIT-CHECK");
    /// The key of a fetch request's MAC (section 18.1).
    pub const FETCH_MAC: Label = Label::new(b"MONOLITH-V1-FETCH-MAC");
    /// The base key of fetch answers (section 18.2).
    pub const FETCH_SEAL: Label = Label::new(b"MONOLITH-V1-FETCH-SEAL");
    /// The key of one fetch answer (section 18.2).
    pub const FETCH_RESPONSE: Label = Label::new(b"MONOLITH-V1-FETCH-RESPONSE");
}

/// `H(label, parts...)` of section 2: SHA-256 over the 2-byte big-endian
/// length of `label`, `label`, and the parts in order.
///
/// Every part has a fixed length where it is used, so the input is
/// unambiguous.
pub fn labelled_hash(label: Label, parts: &[&[u8]]) -> [u8; 32] {
    // At most 64 bytes (Label::new), so the conversion cannot fail.
    let len = u16::try_from(label.0.len()).unwrap_or(u16::MAX);
    let mut hasher = Sha256::new();
    hasher.update(len.to_be_bytes());
    hasher.update(label.0);
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}
