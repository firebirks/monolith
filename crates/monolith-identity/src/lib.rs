//! Identity and endpoint naming types.
//!
//! A Monolith identity is the digest of the first event of its key event
//! log ([`v1`]). It is distinct from the Onion Service keys that name the
//! endpoints where the identity can be reached, and from the transport keys
//! with which the identity authenticates its sessions. See
//! `docs/adr/0001-identity-model.md`, `docs/adr/0016-hybrid-protocol-v1.md`
//! and `docs/PROTOCOL.md` sections 10, 11 and 16.
//!
//! The crate root holds what is shared: the endpoint names, the X25519
//! public key, base32 and the redaction of `Debug` output. Module [`v1`]
//! holds the identity, its composite keys, its key event log and the
//! recovery kit.

// Tests build their own inputs and do arithmetic and indexing on them.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod base32;
pub mod redact;
pub mod v1;

mod endpoint;
mod error;
mod key;
mod onion;
mod transport;

pub use endpoint::{EndpointEpoch, ONION_SERVICE_KEY_LEN, OnionServiceKey};
pub use error::IdentityError;
pub use onion::{ONION_HOSTNAME_LEN, SERVICE_ID_LEN, ServiceId};
pub use transport::{TRANSPORT_PUBLIC_KEY_LEN, TransportPublicKey};
