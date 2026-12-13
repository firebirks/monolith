//! The identity of Monolith Protocol v1 and its fingerprint.

use core::fmt;

use crate::base32;
use crate::redact::REDACTED;

/// Length of an identity.
pub const IDENTITY_LEN: usize = 32;

/// Bytes of the identity shown in the compact form of the fingerprint.
const COMPACT_LEN: usize = 15;

/// Characters per group in the textual forms.
const GROUP_LEN: usize = 4;

/// An identity: the digest of the inception of its key event log (section
/// 10). Every later key of the identity is reached from the inception by
/// the commitments of the log, and a rotation does not change it.
///
/// The fingerprint is the identity itself, in base32.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity([u8; IDENTITY_LEN]);

impl Identity {
    /// Wraps 32 bytes. Any 32 bytes name an identity; whether a log of it
    /// exists is decided by the log.
    pub const fn from_bytes(bytes: [u8; IDENTITY_LEN]) -> Self {
        Self(bytes)
    }

    /// The 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; IDENTITY_LEN] {
        &self.0
    }

    /// The full fingerprint: the 32 bytes in base32, 52 characters in 13
    /// groups of 4, separated by single spaces.
    pub fn to_full_fingerprint(&self) -> String {
        grouped(&base32::encode(&self.0))
    }

    /// The compact fingerprint: the first 15 bytes in base32, 24
    /// characters in 6 groups of 4. It has 120 bits and is for places where
    /// space is short; verification screens show the full form beside it.
    pub fn to_compact_fingerprint(&self) -> String {
        let (head, _) = self.0.split_at(COMPACT_LEN);
        grouped(&base32::encode(head))
    }
}

fn grouped(text: &str) -> String {
    let mut out = String::with_capacity(text.len().saturating_add(text.len() / GROUP_LEN));
    for (index, character) in text.chars().enumerate() {
        if index > 0 && index % GROUP_LEN == 0 {
            out.push(' ');
        }
        out.push(character);
    }
    out
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Identity({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_forms_have_the_specified_shape() {
        let identity = Identity::from_bytes([0xa5; 32]);
        let full = identity.to_full_fingerprint();
        assert_eq!(full.len(), 52 + 12);
        assert_eq!(full.split(' ').count(), 13);
        assert!(full.split(' ').all(|group| group.len() == 4));
        let compact = identity.to_compact_fingerprint();
        assert_eq!(compact.len(), 24 + 5);
        assert_eq!(compact.split(' ').count(), 6);
        // The compact form is the start of the full form.
        assert!(full.starts_with(&compact));
    }

    #[test]
    fn fingerprint_is_the_base32_of_the_identity() {
        let mut bytes = [0_u8; 32];
        bytes[..6].copy_from_slice(b"foobar");
        let identity = Identity::from_bytes(bytes);
        assert!(identity.to_full_fingerprint().starts_with("MZXW 6YTB OI"));
        let decoded = base32::decode(&identity.to_full_fingerprint().replace(' ', ""), 32).unwrap();
        assert_eq!(decoded, bytes);
    }

    #[test]
    fn debug_output_shows_no_identity() {
        assert_eq!(
            format!("{:?}", Identity::from_bytes([1; 32])),
            "Identity([redacted])"
        );
    }
}
