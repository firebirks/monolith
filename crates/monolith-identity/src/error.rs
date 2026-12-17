//! Error type of this crate.

use core::fmt;

/// Why a key, signature or encoded value was rejected.
///
/// The variants carry no input data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdentityError {
    /// The bytes are not a valid key for the purpose. See `docs/PROTOCOL.md`
    /// section 10.1.
    InvalidKey,
    /// The signature does not verify under strict rules.
    InvalidSignature,
    /// An endpoint epoch of zero.
    InvalidEpoch,
    /// The text is not canonical base32, or decodes to more than allowed.
    InvalidBase32,
    /// The text is not the ServiceID of an Onion Service v3: wrong length,
    /// characters, version or checksum.
    InvalidOnionAddress,
    /// A Monolith Protocol v1 structure has the wrong length or a field
    /// with a value its format does not allow.
    Malformed,
    /// The check bytes of a card or a recovery kit do not match: copied or
    /// typed wrongly, or a kit of another identity.
    CheckMismatch,
    /// The operating system's random source failed. Nothing was made.
    RandomSource,
    /// The rotation keys could not be derived from a kit's secret; no kit
    /// was made.
    KeyDerivation,
    /// Signing failed; no signature was made.
    SigningFailed,
    /// The keys are not kept apart as `docs/PROTOCOL.md` sections 10.6 and
    /// 16.2 require, so nothing was signed.
    KeySeparation,
    /// The recovery kit is not the one the head of the log committed to,
    /// so nothing was signed.
    WrongKit,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid key",
            Self::InvalidSignature => "invalid signature",
            Self::InvalidEpoch => "invalid endpoint epoch",
            Self::InvalidBase32 => "invalid base32",
            Self::InvalidOnionAddress => "invalid onion address",
            Self::Malformed => "malformed structure",
            Self::CheckMismatch => "check bytes do not match",
            Self::RandomSource => "random source failed",
            Self::KeyDerivation => "key derivation failed",
            Self::SigningFailed => "signing failed",
            Self::KeySeparation => "keys not kept apart",
            Self::WrongKit => "recovery kit does not match the log",
        })
    }
}

impl core::error::Error for IdentityError {}
