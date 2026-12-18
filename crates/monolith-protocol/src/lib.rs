//! Wire protocol types, limits and session state.
//!
//! The protocol is specified in `docs/PROTOCOL.md`, which defines the
//! intended behavior; code in this crate follows it. A disagreement between
//! the two is a bug to resolve, not a choice either side wins silently.
//!
//! This crate is the protocol core. It does no I/O and no session
//! cryptography: it encodes and decodes, validates, and decides. Every
//! decoder takes bytes and returns a value or a [`ProtocolError`]; none of
//! them allocates from a length a peer declared before checking it, and
//! none of them panics on any input.
//!
//! What is here:
//!
//! - [`v1`]: Monolith Protocol v1: the card, the credential, the key log
//!   pages, the records of contacts, message bodies, the padded frame
//!   format and the session logic.
//! - [`limits`]: the sizes, counts, rates and timeouts shared with the
//!   rest of the workspace; those of v1 are in [`v1::limits`].
//! - [`codec`]: bounded readers and writers for the fixed-layout encoding.
//! - [`text`]: validated text fields.
//! - [`card`]: the invitation capability a card may carry.
//! - [`body`]: the identifiers and file data that message bodies carry.
//! - [`contact`]: the request mode of a local identity.
//! - [`duplicate`]: the duplicate-session rule.
//!
//! What is not here: the handshake and frame encryption. They are in the
//! session crate, which drives [`v1::session::Session`] with what the
//! handshake established. See `docs/adr/0016-hybrid-protocol-v1.md`.

// Tests build their own inputs and do arithmetic and indexing on them.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod body;
pub mod card;
pub mod codec;
pub mod contact;
pub mod duplicate;
pub mod limits;
pub mod text;
pub mod v1;

mod error;

pub use error::ProtocolError;
