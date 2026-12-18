//! The room an installation's vault has left (`docs/RESOURCE_LIMITS.md`
//! section 14.4, P14).
//!
//! The vault holds every record of every local identity in one file of at
//! most `MAX_VAULT_FILE_LEN`. Each record counts what
//! `monolith_storage::v1` says it counts: a contact its length and room for
//! the evidence of a second history or the head of a log not kept, a local
//! identity every part of it but its log at its largest. Those counts are an
//! upper bound of what the record takes when it is written, so a vault whose
//! count fits is always written whole.
//!
//! Every change that makes a record larger asks for the room first, and is
//! not made if there is none. A change a peer causes (the events of a log,
//! a credential, a new contact) may fill the vault up to
//! `MAX_PEER_PAYLOAD_LEN`; the user's own changes up to `MAX_PAYLOAD_LEN`:
//! the difference, `VAULT_USER_RESERVE`, stays for the user, so that a peer
//! cannot leave the user unable to block, delete or rotate. A change that
//! makes a record smaller always goes through.
//!
//! The count is one number behind one lock, taken last and held for no more
//! than the arithmetic: it never waits for anything else.

use std::sync::{Mutex, MutexGuard};

use monolith_storage::v1::{MAX_PAYLOAD_LEN, MAX_PEER_PAYLOAD_LEN};

/// Who causes a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum By {
    /// A peer: what a connection or a session brought, a new contact.
    Peer,
    /// The user: a block, a removal, a decline, a confirmation, a rotation.
    User,
}

impl By {
    const fn limit(self) -> usize {
        match self {
            Self::Peer => MAX_PEER_PAYLOAD_LEN,
            Self::User => MAX_PAYLOAD_LEN,
        }
    }
}

/// The bytes the records of an installation count.
#[derive(Debug)]
pub(crate) struct Quota {
    used: Mutex<usize>,
}

impl Quota {
    /// A count that starts at `used`, what the vault holds when it is
    /// opened.
    pub(crate) const fn new(used: usize) -> Self {
        Self {
            used: Mutex::new(used),
        }
    }

    fn used(&self) -> MutexGuard<'_, usize> {
        // The count is changed in one statement: a panic elsewhere leaves
        // it whole.
        self.used
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces a record that counted `before` with one that counts
    /// `after`, if a change `by` may leave the vault that full. Returns
    /// false, and counts nothing, if it may not. A record that shrinks or
    /// stays is always replaced.
    pub(crate) fn change(&self, before: usize, after: usize, by: By) -> bool {
        let mut used = self.used();
        let next = used.saturating_sub(before).saturating_add(after);
        if after > before && next > by.limit() {
            return false;
        }
        *used = next;
        true
    }

    /// The bytes counted now.
    #[cfg(test)]
    pub(crate) fn counted(&self) -> usize {
        *self.used()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_leaves_the_reserve_to_the_user() {
        let quota = Quota::new(MAX_PEER_PAYLOAD_LEN - 10);
        assert!(quota.change(0, 10, By::Peer));
        assert!(!quota.change(0, 1, By::Peer));
        // The refused change counted nothing; the reserve is the user's.
        assert_eq!(quota.counted(), MAX_PEER_PAYLOAD_LEN);
        assert!(quota.change(0, MAX_PAYLOAD_LEN - MAX_PEER_PAYLOAD_LEN, By::User));
        assert_eq!(quota.counted(), MAX_PAYLOAD_LEN);
        assert!(!quota.change(0, 1, By::User));
        // A record that shrinks or stays is always replaced.
        assert!(quota.change(5, 5, By::Peer));
        assert!(quota.change(5, 0, By::Peer));
        assert_eq!(quota.counted(), MAX_PAYLOAD_LEN - 5);
        // A refused change counts nothing.
        assert!(!quota.change(0, 6, By::User));
        assert_eq!(quota.counted(), MAX_PAYLOAD_LEN - 5);
    }
}
