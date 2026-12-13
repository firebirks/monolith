//! Identity and endpoint naming types.
//!
//! A Monolith identity is an Ed25519 public key. It is distinct from the
//! Onion Service keys that name the endpoints where the identity can be
//! reached, and from the X25519 transport key with which the identity
//! authenticates its sessions. See `docs/adr/0001-identity-model.md` and
//! `docs/PROTOCOL.md` sections 10 and 11.
//!
//! This crate validates keys, signs and verifies, and derives fingerprints.
//! The classical types at the crate root do not generate keys: a secret key
//! is built from 32 bytes that the caller supplies.
//!
//! Module [`v1`] holds the identity layer of Monolith Protocol v1, which
//! replaces the classical types (`docs/IMPLEMENTATION_PLAN.md`). The two
//! stand side by side only until the product switches over; nothing in one
//! accepts a value of the other.

// Tests build their own inputs and do arithmetic and indexing on them.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod base32;
pub mod redact;
pub mod v1;

mod endpoint;
mod error;
mod fingerprint;
mod key;
mod onion;
mod transport;

pub use endpoint::{EndpointEpoch, ONION_SERVICE_KEY_LEN, OnionServiceKey};
pub use error::IdentityError;
pub use fingerprint::{FINGERPRINT_LEN, Fingerprint};
pub use key::{
    IDENTITY_PUBLIC_KEY_LEN, IDENTITY_SEED_LEN, IdentityPublicKey, IdentitySecretKey,
    SIGNATURE_LEN, Signature,
};
pub use onion::{ONION_HOSTNAME_LEN, SERVICE_ID_LEN, ServiceId};
pub use transport::{TRANSPORT_PUBLIC_KEY_LEN, TransportPublicKey};
