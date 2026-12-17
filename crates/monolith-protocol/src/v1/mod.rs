//! The structures of Monolith Protocol v1 that travel between identities:
//! the credential (section 11.5), the card (sections 11.1 to 11.3) and the
//! log page (section 17.1), with the checks a receiver applies to them
//! that need nothing but the structure and the log state it holds.
//!
//! It also holds what a side keeps of an identity it knows: the log, a
//! conflict mark and the credentials (sections 11.4 and 16.3), with the one
//! decision about every credential of it ([`Credentials::evaluate`]) and
//! about the standing it gives a session ([`PeerRecord`]).
//!
//! And it holds the exchanges on a stream after the handshake: frames
//! ([`frame`]), message bodies ([`body`]) and the state machine of a session
//! ([`session`]).
//!
//! This module stands beside the classical types while the product moves to
//! Monolith Protocol v1. Nothing here accepts a classical card, and nothing
//! outside it accepts a value of this module.

pub mod body;
pub mod frame;
pub mod limits;
pub mod session;

mod card;
mod contact;
mod credential;
mod credentials;
mod follow;
mod message;
mod page;
mod state;

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;

use core::fmt;

use monolith_identity::IdentityError;
use monolith_identity::v1::LogError;

use crate::ProtocolError;

pub use card::{CARD_LEN, CARD_TEXT_PREFIX, CARD_WITH_CAPABILITY_LEN, Card};
pub use contact::{
    Admission, CardImport, Ended, HeldIdentity, LogChange, NotKept, PeerRecord, RecordKind,
    Standing,
};
pub use credential::{
    CREDENTIAL_LEN, CREDENTIAL_SIGNED_LEN, CardPosition, Credential, VerifiedCredential,
};
pub use credentials::{
    ActiveCredential, CredentialChange, Credentials, Evaluation, Holding, Relation, Source,
};
pub use follow::{
    FetchStep, FetchedLog, Finding, InitiatorLog, MissingEvents, RecordView, Verdict,
};
pub use message::MessageType;
pub use page::{
    LogPage, MAX_EVENTS_PER_CONNECTION, MAX_PAGE_EVENTS, MAX_PAGE_LEN, MAX_UPDATE_EVENTS,
    PAGE_HEADER_LEN, PagePlace,
};
pub use state::SessionState;

/// The endpoint type of an Onion Service v3 (section 11.1), the only one
/// of this version, and its length.
pub const ENDPOINT_ONION_V3: [u8; 2] = [0x03, 0x20];

/// Why a v1 structure was refused. The variants carry no input data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum V1Error {
    /// The length is not one the format allows.
    Length,
    /// A version or suite byte other than 0x01.
    Version,
    /// An endpoint type other than 0x03 with length 32.
    Endpoint,
    /// The check bytes of a card do not match: copied or typed wrongly.
    CheckBytes,
    /// The flags of a card do not match its length.
    Flags,
    /// An epoch of zero.
    Epoch,
    /// A key failed validation (`docs/PROTOCOL.md` section 10).
    InvalidKey,
    /// Text that is not the text form of a card.
    Encoding,
    /// Text longer than its input bound.
    TooLong,
    /// A page with no event or more than 8.
    PageEvents,
    /// The events of a page are not consecutive, or the last is not below
    /// the count.
    PageOrder,
    /// A page has not the shape of the place it was sent (section 17.1).
    PageShape,
    /// An event of a page does not decode.
    Event,
    /// The identity is abandoned: its head commits to nothing.
    Abandoned,
    /// The credential or the card names another identity.
    WrongIdentity,
    /// The credential is not under the head of the log.
    NotHead,
    /// The key state given as an earlier one is not before the head.
    NotBehind,
    /// The credential's signature does not verify with the head's
    /// authority keys.
    Signature,
    /// The keys are not kept apart (section 10.6).
    KeySeparation,
    /// A credential at the card's position states something other than
    /// the card.
    CardMismatch,
    /// A credential older than the card.
    OlderThanCard,
    /// A card, or a credential held, names a key state that is no event of
    /// the log (section 11.6, rule 2).
    UnknownKeyState,
    /// The record of the identity is in conflict: the identity signed two
    /// histories.
    InConflict,
    /// The credential is not the one the operation needs: not the pending
    /// successor for a confirmation.
    NotThatCredential,
    /// Credentials or logs that no transition could have produced.
    InvalidRecord,
    /// A longer log of the identity was verified and not kept: the record
    /// takes no credential until it holds it (`contact::NotKept`).
    NotKept,
    /// An event of a log breaks the rules of section 16.2.
    Log(LogError),
    /// The operating system's random source or signing failed.
    Signing,
    /// The authority key given to sign is not the head's.
    WrongAuthority,
}

impl fmt::Display for V1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Length => "wrong length",
            Self::Version => "unknown version or suite",
            Self::Endpoint => "unknown endpoint type",
            Self::CheckBytes => "check bytes do not match",
            Self::Flags => "flags do not match the length",
            Self::Epoch => "epoch zero",
            Self::InvalidKey => "invalid key",
            Self::Encoding => "invalid encoding",
            Self::TooLong => "input too long",
            Self::PageEvents => "wrong number of events in a page",
            Self::PageOrder => "events of a page out of order",
            Self::PageShape => "page of another shape than its place",
            Self::Event => "event does not decode",
            Self::Abandoned => "identity abandoned",
            Self::WrongIdentity => "another identity",
            Self::NotHead => "credential not under the head",
            Self::NotBehind => "key state not before the head",
            Self::Signature => "invalid credential signature",
            Self::KeySeparation => "keys not kept apart",
            Self::CardMismatch => "credential does not match the card",
            Self::OlderThanCard => "credential older than the card",
            Self::UnknownKeyState => "key state not in the log",
            Self::InConflict => "record in conflict",
            Self::NotThatCredential => "not the credential this needs",
            Self::InvalidRecord => "invalid record",
            Self::NotKept => "a longer log was not kept",
            Self::Log(_) => "invalid log",
            Self::Signing => "signing failed",
            Self::WrongAuthority => "not the head's authority key",
        })
    }
}

impl core::error::Error for V1Error {}

impl From<IdentityError> for V1Error {
    fn from(error: IdentityError) -> Self {
        match error {
            IdentityError::InvalidKey => Self::InvalidKey,
            IdentityError::InvalidSignature => Self::Signature,
            IdentityError::InvalidEpoch => Self::Epoch,
            IdentityError::InvalidBase32 => Self::Encoding,
            IdentityError::KeySeparation => Self::KeySeparation,
            IdentityError::CheckMismatch => Self::CheckBytes,
            IdentityError::RandomSource | IdentityError::SigningFailed => Self::Signing,
            IdentityError::Malformed => Self::Length,
            // Anything else is a structure its format does not allow.
            _ => Self::Length,
        }
    }
}

impl From<LogError> for V1Error {
    fn from(error: LogError) -> Self {
        Self::Log(error)
    }
}

impl From<V1Error> for ProtocolError {
    fn from(error: V1Error) -> Self {
        match error {
            V1Error::Version => Self::UnsupportedVersion,
            V1Error::InvalidKey | V1Error::KeySeparation => Self::InvalidKey,
            V1Error::Encoding | V1Error::CheckBytes => Self::InvalidEncoding,
            V1Error::TooLong => Self::FieldTooLong,
            V1Error::Length | V1Error::PageEvents => Self::BadMessageLength,
            V1Error::Signature => Self::BadSignature,
            V1Error::WrongIdentity | V1Error::NotHead | V1Error::CardMismatch => {
                Self::IdentityMismatch
            }
            V1Error::OlderThanCard => Self::StaleEpoch,
            _ => Self::InvalidValue,
        }
    }
}
