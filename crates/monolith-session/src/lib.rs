//! Authenticated encrypted peer sessions.
//!
//! This crate is the session layer of Monolith: the fetch of a peer's log
//! and credential, the handshake that authenticates two peers to each
//! other, the pages of the initiator's log, and the encrypted frames that
//! follow. It is specified in `docs/PROTOCOL.md` sections 4 to 7 and 18 and
//! `docs/CRYPTOGRAPHY.md`; the decision behind it is
//! `docs/adr/0015-hybrid-cryptography.md` and `docs/adr/0016-hybrid-protocol-v1.md`. The documents define the intended
//! behavior; a disagreement between them and the code is a bug to resolve,
//! not a choice either side wins silently.
//!
//! The handshake is `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`, run
//! by the dedicated engine of [`v1`] over vetted primitives. What Monolith
//! adds is the binding between the keys the handshake authenticates and
//! Monolith identities, through the credential and the log of the
//! identity.
//!
//! How it is used:
//!
//! - The local side is a [`v1::LocalParty`]: its transport secret keys, the
//!   credential that states them and the identity's own log. A credential
//!   from outside cannot become the local one.
//! - To dial a contact: [`v1::OutboundFetch`] first if the local side holds
//!   a card and not the credential behind it, then
//!   [`v1::HandshakeInitiator::start`] with the credential,
//!   [`v1::HandshakeInitiator::read_message_2`] and
//!   [`v1::OutboundPeer::admit`] with what the local side holds about the
//!   identity at that moment. Message 3 carries the local identity, and
//!   `admit` is the only function that makes it (`docs/PROTOCOL.md`
//!   section 4.4). After message 4 the pages of the local log follow.
//! - To answer a stream: [`v1::InboundStream`], which answers fetch
//!   requests and finds where message 1 begins, then the steps of the
//!   responder up to [`v1::InboundLog::authenticate`] and
//!   [`v1::InboundPeer::admit`] with what the local side holds about the
//!   identity that was authenticated.
//! - Both ends then hold a [`v1::AuthenticatedSession`], which encrypts
//!   messages into frames and decrypts frames into messages.
//!
//! Properties that are built into the shape of the types:
//!
//! - No frame can be sent or received before the handshake is complete and
//!   the peer is authenticated: only [`v1::AuthenticatedSession`] has
//!   functions for frames, and only a completed handshake produces one.
//! - A session that was dialed for one identity can never be established
//!   with another. There is no option to continue with an unknown peer.
//! - Authentication and authorization are separate. The handshake says
//!   who the peer is, for every peer whose credential verifies under the
//!   head of its log. What the peer may do follows from the local record of
//!   that identity, afterwards.
//! - Nothing does I/O and nothing reads a clock. Bytes and time are
//!   arguments.
//! - Secrets are not printed. Every type here has a `Debug` output that
//!   shows no key, no identity and no message content.
//!
//! Randomness comes from the operating system. A handshake with fixed
//! ephemeral keys exists only in test builds and in fuzz builds of this
//! crate; no feature of a production build enables it.

// Tests build their own inputs and do arithmetic and indexing on them.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

// `cargo fuzz` sets `fuzzing`, and code under it takes fixed ephemeral keys
// and fixed randomness. Every program of the workspace depends on this
// crate, so none can be built that way by accident: the configuration also
// needs a feature that only fuzz/Cargo.toml enables. The feature alone adds
// nothing. `tests/fuzzing-refused.sh` shows it.
#[cfg(all(fuzzing, not(feature = "fuzz-harness")))]
compile_error!("only the fuzz project may be built with --cfg fuzzing");

mod error;
pub mod v1;

pub use error::SessionError;
