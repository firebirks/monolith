//! The session cryptography of Monolith Protocol v1 (`docs/PROTOCOL.md`
//! sections 4, 5 and 18; ADR 0015): the dedicated engine of the handshake
//! `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`, the transport
//! cipher states it produces, the transport secret keys, and the
//! cryptography of the fetch.
//!
//! This module stands beside the classical session of the crate root,
//! which runs the classical XK through `snow`, while the product moves to
//! Monolith Protocol v1. Nothing here falls back to the classical session
//! and nothing in it can run this handshake; the switch removes the
//! classical session and `snow` together (`docs/IMPLEMENTATION_PLAN.md`).
//!
//! The engine implements the steps of Noise that the pattern needs and
//! nothing else, over vetted primitives: X25519 from `x25519-dalek`,
//! ML-KEM-1024 from `ml-kem`, ChaCha20-Poly1305 from `chacha20poly1305`,
//! SHA-256 from `sha2`, and the HKDF of Noise from `hkdf`. It does no I/O
//! and reads no clock.

mod engine;
mod fetch;
mod handshake;
mod keys;
mod session;
mod stream;
mod symmetric;

#[cfg(test)]
mod external;
#[cfg(test)]
mod product;
#[cfg(test)]
mod seeds;
#[cfg(test)]
mod snow_vectors;
#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use core::fmt;

pub use engine::{MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN};
#[cfg(any(test, fuzzing))]
pub use engine::{MESSAGE3_PAYLOAD_LEN, MessageRandomness};
pub use fetch::{FETCH_LENGTH_LEN, FETCH_REQUEST_LEN, FetchKeys, answer_length};
pub use handshake::{
    Authentication, ClaimedPeer, Confirmation, HandshakeInitiator, HandshakeResponder,
    HandshakeResponderFinal, InboundAdmission, InboundLog, InboundPeer, LocalParty,
    MESSAGE1_REST_LEN, Message3, OutboundAdmission, OutboundHandshake, OutboundLog, OutboundPeer,
    ResponderBehindLog, UnconfirmedPeer,
};
pub use keys::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};
pub use session::{AuthenticatedSession, Expiry, Received};
pub use stream::{FetchAnswer, FetchOutcome, Fetched, InboundStream, OutboundFetch, StreamStart};

/// Why a step of the handshake, a transport message or a fetch failed. For
/// the local side only: the peer sees the stream close, whatever the cause
/// (`docs/PROTOCOL.md` section 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EngineError {
    /// A message is not the size its place requires.
    Length,
    /// A key received in a message fails section 10.2 or 10.3.
    InvalidKey,
    /// A ciphertext did not authenticate.
    Decrypt,
    /// An X25519 result of all zeros.
    ZeroSharedSecret,
    /// A cipher state reached the last nonce.
    NonceExhausted,
    /// The operating system's random source failed.
    Randomness,
    /// An answer opened but does not hold the page its request asks for and
    /// a credential, or the log given to answer with is not one.
    Malformed,
    /// The payload of message 3 fails checks 3 to 5 of section 4.4, or a
    /// local credential does not state the local transport keys.
    Payload,
    /// The initiator dialed its own identity (section 4.4, check 1).
    OwnIdentity,
    /// The session ended on an earlier failure of a transport message;
    /// its keys are erased.
    Ended,
    /// A state that cannot occur; nothing was sent.
    Internal,
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "wrong message length",
            Self::InvalidKey => "invalid key",
            Self::Decrypt => "authentication failed",
            Self::ZeroSharedSecret => "zero shared secret",
            Self::NonceExhausted => "nonce exhausted",
            Self::Randomness => "random source failed",
            Self::Malformed => "malformed answer",
            Self::Payload => "message 3 payload refused",
            Self::OwnIdentity => "own identity dialed",
            Self::Ended => "session ended",
            Self::Internal => "internal error",
        })
    }
}

impl core::error::Error for EngineError {}
