//! The durable identifiers of local identities and contact records, and
//! the ceilings of the counts the vault payload holds (`docs/STORAGE.md`
//! section 3.4). The records themselves are in [`crate::v1`].

use core::fmt;

use monolith_protocol::limits::{
    MAX_ACTIVE_INVITATIONS, MAX_BLOCKED_IDENTITIES, MAX_CONTACTS, MAX_DECLINED_IDENTITIES,
    MAX_LOCAL_IDENTITIES,
};

use crate::StorageError;

/// The most of each count that the vault payload holds
/// (`docs/DESIGN_QUESTIONS.md` P7-5): the limits of `RESOURCE_LIMITS.md`
/// section 5 that the format was made with. A vault is read and written up
/// to these, whatever the limits are in the build that reads it; the limits
/// bound only what is added to it. A later build may lower a limit: a vault
/// above it is then still read, and nothing more is added past it. A limit
/// above its ceiling needs a new payload version.
pub mod ceiling {
    /// Local identities.
    pub const LOCAL_IDENTITIES: usize = 8;
    /// Members of the active set of invitations of one identity.
    pub const ACTIVE_INVITATIONS: usize = 16;
    /// Contacts of one identity.
    pub const CONTACTS: usize = 1000;
    /// Identities one identity blocked.
    pub const BLOCKED_IDENTITIES: usize = 10_000;
    /// Identities one identity declined.
    pub const DECLINED_IDENTITIES: usize = 1024;
}

// A limit may be lowered by a later build, never raised above what the
// format holds.
const _: () = assert!(
    MAX_LOCAL_IDENTITIES <= ceiling::LOCAL_IDENTITIES
        && MAX_ACTIVE_INVITATIONS <= ceiling::ACTIVE_INVITATIONS
        && MAX_CONTACTS <= ceiling::CONTACTS
        && MAX_BLOCKED_IDENTITIES <= ceiling::BLOCKED_IDENTITIES
        && MAX_DECLINED_IDENTITIES <= ceiling::DECLINED_IDENTITIES
);

/// Length of the secret of an Onion Service key in Tor's format.
pub const ONION_SECRET_LEN: usize = 64;

/// Length of a durable identifier of a local identity or a contact record.
pub const RECORD_ID_LEN: usize = 16;

macro_rules! record_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; RECORD_ID_LEN]);

        impl $name {
            /// Wraps identifier bytes. Fails for all zero bytes, which no
            /// random source gives and an unfilled buffer does.
            pub fn from_bytes(bytes: [u8; RECORD_ID_LEN]) -> Result<Self, StorageError> {
                if is_usable_secret(&bytes) {
                    Ok(Self(bytes))
                } else {
                    Err(StorageError::BadFormat)
                }
            }

            /// A new identifier from the random source of the operating
            /// system.
            pub fn generate() -> Result<Self, StorageError> {
                let mut bytes = [0_u8; RECORD_ID_LEN];
                getrandom::fill(&mut bytes).map_err(|_| StorageError::Randomness)?;
                Self::from_bytes(bytes).map_err(|_| StorageError::Randomness)
            }

            /// The identifier bytes.
            pub const fn as_bytes(&self) -> &[u8; RECORD_ID_LEN] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // The first four bytes tell records apart in a test or a
                // trace; the identifier is local and grants nothing.
                let [a, b, c, d, ..] = self.0;
                write!(
                    f,
                    concat!(stringify!($name), "({:02x}{:02x}{:02x}{:02x})"),
                    a, b, c, d
                )
            }
        }
    };
}

record_id!(
    /// The durable identifier of a local identity: drawn when the identity
    /// is created or restored, never changed, never given to another
    /// (`docs/adr/0008-message-store.md`). An identity restored from its
    /// keys after a deletion is another identity of the same keys, with
    /// another identifier.
    IdentityId
);

record_id!(
    /// The durable identifier of a contact record: drawn when the record is
    /// made, never changed, never given to another. A contact deleted or
    /// blocked and made again for the same remote identity is another
    /// record, with another identifier; what was bound to the old one stays
    /// with it.
    ContactId
);

/// Whether `bytes` can be a stored secret: not all zero. No random source
/// produces only zero bytes; a buffer that was never filled does. The
/// vault refuses such a secret when it is read, so whoever writes one
/// checks it with this first.
pub fn is_usable_secret(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_are_never_zero() {
        assert_eq!(
            IdentityId::from_bytes([0; RECORD_ID_LEN]),
            Err(StorageError::BadFormat)
        );
        assert_eq!(
            ContactId::from_bytes([0; RECORD_ID_LEN]),
            Err(StorageError::BadFormat)
        );
        assert!(IdentityId::from_bytes([1; RECORD_ID_LEN]).is_ok());
    }

    #[test]
    fn generated_identifiers_differ() {
        let one = ContactId::generate().unwrap();
        let other = ContactId::generate().unwrap();
        assert_ne!(one, other);
        assert_ne!(
            IdentityId::generate().unwrap(),
            IdentityId::generate().unwrap()
        );
    }
}
