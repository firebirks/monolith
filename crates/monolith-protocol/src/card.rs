//! The invitation capability: the high-entropy token a card may carry
//! (`docs/PROTOCOL.md` sections 11.1, 12.2 and 12.3). The card itself is
//! [`crate::v1::Card`].

use core::fmt;

use monolith_identity::redact::REDACTED;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::limits::INVITATION_CAPABILITY_LEN;

/// A high-entropy token that a card may carry.
///
/// It is an anti-spam capability: in the default mode a contact request is
/// shown to the user only if it carries one that is currently valid. It is
/// a bearer value, reusable until the user revokes it: whoever holds it may
/// attempt a request. It is not an identity and authenticates nobody. See
/// `docs/PROTOCOL.md` sections 12.2 and 12.3.
///
/// A capability has a fixed size. Two capabilities are compared with
/// `subtle`, which looks at every byte whatever the result, so that
/// comparing a received one with the valid ones does not tell the sender
/// how many leading bytes it got right. That is a best-effort property of
/// the software: it removes the early exit, and it does not promise that no
/// timing difference exists on any compiler or hardware. The type has no
/// `Hash` and no ordering: a capability is looked up by comparing it with
/// each valid one.
///
/// Whether a capability stays confidential depends on where the user sends
/// the card: one in a published card is public. Inside Monolith it is
/// handled as a sensitive value either way. The type is not `Copy`, so that
/// no copy is made without a visible call, and its bytes are overwritten
/// with zeros when a value is dropped. That is best effort: it does not
/// reach copies the compiler made, the bytes a decoder read before they
/// became a capability, or the text form of a card that was handed out.
pub struct InvitationCapability([u8; INVITATION_CAPABILITY_LEN]);

/// Written out instead of derived, so that every copy of a capability is
/// made here. Two owners need one: a card that carries a capability
/// is cloned where a session keeps the card that stands for its peer, and
/// a session keeps its own copy of the capability that a request to its
/// peer carries, because on an inbound session that comes from a card the
/// caller only lends. Each copy is erased when it is dropped.
impl Clone for InvitationCapability {
    fn clone(&self) -> Self {
        Self(self.0)
    }
}

impl Zeroize for InvitationCapability {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for InvitationCapability {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for InvitationCapability {}

impl PartialEq for InvitationCapability {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_slice().ct_eq(other.0.as_slice()).into()
    }
}

impl Eq for InvitationCapability {}

impl InvitationCapability {
    /// Wraps capability bytes. They must come from a CSPRNG.
    pub const fn from_bytes(bytes: [u8; INVITATION_CAPABILITY_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the capability bytes. Callers must not log them.
    pub const fn expose(&self) -> &[u8; INVITATION_CAPABILITY_LEN] {
        &self.0
    }
}

impl fmt::Debug for InvitationCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "InvitationCapability({REDACTED})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_capabilities_compare_by_value() {
        let a = InvitationCapability::from_bytes([1; 16]);
        let mut other = [1_u8; 16];
        assert_eq!(a, InvitationCapability::from_bytes(other));
        for index in 0..16 {
            other = [1; 16];
            other[index] ^= 0x80;
            assert_ne!(a, InvitationCapability::from_bytes(other), "byte {index}");
        }
    }

    #[test]
    fn an_invitation_capability_is_erased_and_copied_only_on_purpose() {
        let mut capability = InvitationCapability::from_bytes([0xC4; 16]);
        let copy = capability.clone();
        assert_eq!(copy, capability);
        assert_eq!(copy.expose(), &[0xC4; 16]);

        // Erasing one owner leaves the other as it was.
        capability.zeroize();
        assert_eq!(capability.expose(), &[0; 16]);
        assert_eq!(copy.expose(), &[0xC4; 16]);

        // Dropping erases. The memory of a dropped value cannot be read
        // without unsafe code, so this checks that the type promises it.
        fn erased_on_drop<T: ZeroizeOnDrop>() {}
        erased_on_drop::<InvitationCapability>();

        // The type is not Copy. If it were, both impls below would apply
        // and the call would be ambiguous, which does not compile.
        trait AmbiguousIfCopy<A> {
            fn check() {}
        }
        impl<T> AmbiguousIfCopy<()> for T {}
        impl<T: Copy> AmbiguousIfCopy<u8> for T {}
        <InvitationCapability as AmbiguousIfCopy<_>>::check();
    }
}
