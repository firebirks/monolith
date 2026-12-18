//! Invitation capabilities and contact requests of one local identity
//! (`docs/PROTOCOL.md` sections 12 to 12.3).
//!
//! The active set holds at most `MAX_ACTIVE_INVITATIONS` capabilities. A
//! capability enters it when the user creates one and leaves it only when
//! the user revokes it; when the set is full, creating another fails and
//! nothing is revoked or evicted. Version 1 has no expiry and no use
//! counter: a capability is valid for any number of requests until it is
//! revoked.
//!
//! A contact request from a peer that is not a contact is decided after
//! the Close was written: it is queued or dropped, and the peer cannot tell
//! which. A queued request holds the credential that authenticated the
//! sender's session and the log its pages brought (`docs/PROTOCOL.md`
//! section 12), its display name and introduction, and which member of the
//! active set admitted it, as a reference that is never sent. The queue
//! lives in memory: nothing a stranger sends is written to the vault (S7).
//! The logs of the queue of one identity hold at most
//! `MAX_QUEUED_REQUEST_LOG_BYTES` (P14); a request whose log does not fit is
//! dropped as one that finds the queue full. Accepting a request makes a
//! contact, which is durable; declining or blocking records that.

use core::fmt;

use monolith_identity::v1::{EVENT_LEN, Identity, KeyLog};
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::contact::RequestMode;
use monolith_protocol::limits::{
    MAX_ACTIVE_INVITATIONS, MAX_PENDING_CONTACT_REQUESTS, MAX_PENDING_REQUESTS_PER_INVITATION,
};
use monolith_protocol::text::{DisplayName, IntroductionText};
use monolith_protocol::v1::body::ContactRequest;
use monolith_protocol::v1::limits::MAX_QUEUED_REQUEST_LOG_BYTES;
use monolith_protocol::v1::{RecordKind, VerifiedCredential};
use monolith_storage::v1::StoredInvitation;

use crate::contacts::StoreError;

/// A member of the active set, as the local side refers to it: the
/// instance of the identity that holds it and a number within it. Only
/// that instance accepts it: another identity, or another instance of the
/// same keys (after a deletion, or when the vault is opened again), finds
/// nothing for it. Local, never sent, not kept across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InvitationId {
    instance: u64,
    number: u64,
}

impl InvitationId {
    /// The instance and the number, for a plain value of the interface.
    pub(crate) const fn parts(self) -> (u64, u64) {
        (self.instance, self.number)
    }

    /// The identifier of `parts`. It names something only in the instance
    /// it says, as every identifier does.
    pub(crate) const fn from_parts(parts: (u64, u64)) -> Self {
        Self {
            instance: parts.0,
            number: parts.1,
        }
    }
}

struct Invitation {
    id: InvitationId,
    capability: InvitationCapability,
    label: Option<DisplayName>,
    /// The generation that makes the member durable; `u64::MAX` until it
    /// is stamped, 0 for a member read from the vault. A member is listed,
    /// put into a card and admits requests only once it is durable: a
    /// crash before would lose it, and every card handed out for it.
    durable_at: u64,
}

/// The active set of invitation capabilities of one local identity.
pub(crate) struct Invitations {
    members: Vec<Invitation>,
    /// The instance of the identity that holds the set: in every id it
    /// gives out, and compared with every id it is given (ids are compared
    /// whole).
    instance: u64,
    next: u64,
}

impl fmt::Debug for Invitations {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Invitations")
            .field("members", &self.members.len())
            .finish()
    }
}

impl Invitations {
    pub(crate) const fn new(instance: u64) -> Self {
        Self {
            members: Vec::new(),
            instance,
            next: 0,
        }
    }

    /// The instance of the identity that holds the set.
    pub(crate) const fn instance(&self) -> u64 {
        self.instance
    }

    pub(crate) fn load(stored: Vec<StoredInvitation>, instance: u64) -> Result<Self, StoreError> {
        let mut invitations = Self::new(instance);
        for invitation in stored {
            let id = invitations.add(invitation.capability, invitation.label)?;
            // Read from the vault: durable.
            invitations.stamp(id, 0);
        }
        Ok(invitations)
    }

    /// Adds `capability` to the active set, unstamped: it is handed out
    /// once [`Self::stamp`] gave it the generation that makes it durable and
    /// that generation is. Fails with [`StoreError::Full`] when the set
    /// holds `MAX_ACTIVE_INVITATIONS` members, and changes nothing then.
    pub(crate) fn add(
        &mut self,
        capability: InvitationCapability,
        label: Option<DisplayName>,
    ) -> Result<InvitationId, StoreError> {
        if self.members.len() >= MAX_ACTIVE_INVITATIONS {
            return Err(StoreError::Full);
        }
        if self.find(&capability, u64::MAX).is_some() {
            return Err(StoreError::Protocol(
                monolith_protocol::ProtocolError::InvalidValue,
            ));
        }
        let id = InvitationId {
            instance: self.instance,
            number: self.next,
        };
        self.next = self.next.saturating_add(1);
        self.members.push(Invitation {
            id,
            capability,
            label,
            durable_at: u64::MAX,
        });
        Ok(id)
    }

    /// Records the generation that makes the member `id` durable.
    pub(crate) fn stamp(&mut self, id: InvitationId, generation: u64) {
        if let Some(member) = self.members.iter_mut().find(|member| member.id == id) {
            member.durable_at = generation;
        }
    }

    /// Removes a member. A revoked capability is removed, not remembered.
    pub(crate) fn revoke(&mut self, id: InvitationId) -> Result<(), StoreError> {
        let before = self.members.len();
        self.members.retain(|member| member.id != id);
        if self.members.len() == before {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    /// The member that `capability` is, among the members durable by
    /// `durable`, compared with every member without an early exit. Best
    /// effort against timing; the protocol promises nothing about response
    /// times (`docs/PROTOCOL.md` section 12.1).
    pub(crate) fn find(
        &self,
        capability: &InvitationCapability,
        durable: u64,
    ) -> Option<InvitationId> {
        let mut found = None;
        for member in &self.members {
            // `==` on a capability is a constant-time comparison.
            let equal = member.capability == *capability && member.durable_at <= durable;
            found = if equal && found.is_none() {
                Some(member.id)
            } else {
                found
            };
        }
        found
    }

    /// The capability of a member durable by `durable`, to put into a
    /// card.
    pub(crate) fn capability(
        &self,
        id: InvitationId,
        durable: u64,
    ) -> Option<&InvitationCapability> {
        self.members
            .iter()
            .find(|member| member.id == id && member.durable_at <= durable)
            .map(|member| &member.capability)
    }

    /// The first member whose label is `label`, durable or not, with the
    /// generation that makes it durable.
    pub(crate) fn labelled(&self, label: &DisplayName) -> Option<(InvitationId, u64)> {
        self.members
            .iter()
            .find(|member| member.label.as_ref() == Some(label))
            .map(|member| (member.id, member.durable_at))
    }

    /// The members durable by `durable`, with their labels.
    pub(crate) fn list(&self, durable: u64) -> Vec<(InvitationId, Option<DisplayName>)> {
        self.members
            .iter()
            .filter(|member| member.durable_at <= durable)
            .map(|member| (member.id, member.label.clone()))
            .collect()
    }

    pub(crate) fn snapshot(&self) -> Vec<StoredInvitation> {
        self.members
            .iter()
            .map(|member| StoredInvitation {
                capability: member.capability.clone(),
                label: member.label.clone(),
            })
            .collect()
    }
}

/// A request in the queue, as the local side refers to it: the instance of
/// the identity that holds it and a number within it, a new one for every
/// request queued. An answer names it, so that it is the answer to that
/// request and to no other, also not to a later request of the same
/// sender. Local, never sent, not kept across restarts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RequestId {
    instance: u64,
    number: u64,
}

impl RequestId {
    /// The instance and the number, for a plain value of the interface.
    pub(crate) const fn parts(self) -> (u64, u64) {
        (self.instance, self.number)
    }

    /// The identifier of `parts`. It names something only in the instance
    /// it says, as every identifier does.
    pub(crate) const fn from_parts(parts: (u64, u64)) -> Self {
        Self {
            instance: parts.0,
            number: parts.1,
        }
    }
}

/// A contact request waiting for the user.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingRequest {
    /// Which request it is, for the answer.
    pub id: RequestId,
    /// The credential that authenticated the sender's session: the one its
    /// card states, verified under the head of [`Self::log`].
    pub credential: VerifiedCredential,
    /// The sender's log, as the pages of its session brought it.
    pub log: KeyLog,
    /// Its display name.
    pub display_name: DisplayName,
    /// Its introduction.
    pub introduction: IntroductionText,
    /// The member of the active set that admitted it, or `None` for a
    /// request without a capability in open mode. Local; never sent.
    pub admitted_by: Option<InvitationId>,
}

impl fmt::Debug for PendingRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingRequest")
            .field("id", &self.id)
            .field("admitted_by", &self.admitted_by)
            .finish_non_exhaustive()
    }
}

impl PendingRequest {
    /// The identity of the sender.
    pub fn identity(&self) -> &Identity {
        self.credential.identity()
    }

    /// The bytes of its log that the queue holds.
    fn log_bytes(&self) -> usize {
        self.log.events().len().saturating_mul(EVENT_LEN)
    }
}

/// Why a request was dropped. Local only: counted and shown to the user,
/// never sent, never logged with peer data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dropped {
    /// The sender is blocked.
    Blocked,
    /// The sender was declined.
    Declined,
    /// The sender has a record as a contact; its session was not a
    /// contact's (a stale card or a pending key).
    Contact,
    /// The request mode does not admit it.
    Mode,
    /// Its capability is not in the active set.
    Capability,
    /// A request from this identity is already waiting.
    AlreadyPending,
    /// `MAX_PENDING_REQUESTS_PER_INVITATION` requests with the same
    /// capability, or without one, are waiting.
    Quota,
    /// The queue is full, or the logs it holds would pass
    /// `MAX_QUEUED_REQUEST_LOG_BYTES`.
    QueueFull,
}

/// Who sent a request: the credential and the log that authenticated the
/// session it arrived on.
#[derive(Clone, Copy)]
pub(crate) struct Sender<'a> {
    pub(crate) credential: &'a VerifiedCredential,
    pub(crate) log: &'a KeyLog,
}

/// The pending requests of one local identity.
#[derive(Debug)]
pub(crate) struct Requests {
    queue: Vec<PendingRequest>,
    /// The instance of the identity that holds the queue.
    instance: u64,
    /// The number of the next request queued.
    next: u64,
}

impl Requests {
    pub(crate) fn new(instance: u64) -> Self {
        Self {
            queue: Vec::new(),
            instance,
            next: 0,
        }
    }

    /// The instance of the identity that holds the queue.
    pub(crate) const fn instance(&self) -> u64 {
        self.instance
    }

    /// Decides whether `request` from `sender`, whose record is `kind`, goes
    /// into the queue (`docs/PROTOCOL.md` section 12, step 3). Called after
    /// the Close went out. The session logic checked that the card of the
    /// request states the sender's credential.
    pub(crate) fn consider(
        &mut self,
        request: &ContactRequest,
        sender: Sender<'_>,
        kind: RecordKind,
        mode: RequestMode,
        invitations: &Invitations,
        durable: u64,
    ) -> Result<(), Dropped> {
        match kind {
            RecordKind::Blocked => return Err(Dropped::Blocked),
            RecordKind::Declined => return Err(Dropped::Declined),
            RecordKind::Requested | RecordKind::Accepted => return Err(Dropped::Contact),
            RecordKind::None => {}
        }
        // Every member is compared whatever the mode, so that the work
        // does not depend on it.
        let admitted_by = request
            .invitation
            .as_ref()
            .map(|capability| invitations.find(capability, durable));
        let admitted_by = match (mode, admitted_by) {
            (RequestMode::Closed, _) => return Err(Dropped::Mode),
            (_, Some(None)) => return Err(Dropped::Capability),
            (RequestMode::Invitation, None) => return Err(Dropped::Mode),
            (_, Some(Some(id))) => Some(id),
            (RequestMode::Open, None) => None,
        };
        let Sender { credential, log } = sender;
        let identity = credential.identity();
        if self.queue.iter().any(|held| held.identity() == identity) {
            return Err(Dropped::AlreadyPending);
        }
        let same = self
            .queue
            .iter()
            .filter(|held| held.admitted_by == admitted_by)
            .count();
        if same >= MAX_PENDING_REQUESTS_PER_INVITATION {
            return Err(Dropped::Quota);
        }
        let held: usize = self.queue.iter().map(PendingRequest::log_bytes).sum();
        let bytes = log.events().len().saturating_mul(EVENT_LEN);
        if self.queue.len() >= MAX_PENDING_CONTACT_REQUESTS
            || held.saturating_add(bytes) > MAX_QUEUED_REQUEST_LOG_BYTES
        {
            return Err(Dropped::QueueFull);
        }
        let id = RequestId {
            instance: self.instance,
            number: self.next,
        };
        self.next = self.next.saturating_add(1);
        self.queue.push(PendingRequest {
            id,
            credential: credential.clone(),
            log: log.clone(),
            display_name: request.display_name.clone(),
            introduction: request.introduction.clone(),
            admitted_by,
        });
        Ok(())
    }

    /// The request `id`, if it waits.
    pub(crate) fn get(&self, id: RequestId) -> Option<&PendingRequest> {
        self.queue.iter().find(|held| held.id == id)
    }

    /// Discards the requests that `id` admitted: the separate action of
    /// `docs/PROTOCOL.md` section 12.3. Returns how many.
    pub(crate) fn discard_admitted_by(&mut self, id: InvitationId) -> usize {
        let before = self.queue.len();
        self.queue.retain(|held| held.admitted_by != Some(id));
        before.saturating_sub(self.queue.len())
    }

    /// Discards a request from `identity`, if one waits: the identity
    /// became a contact or was blocked another way.
    pub(crate) fn forget(&mut self, identity: &Identity) {
        self.queue.retain(|held| held.identity() != identity);
    }

    pub(crate) fn list(&self) -> Vec<PendingRequest> {
        self.queue.clone()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_capability_is_handed_out_and_admits_only_once_durable() {
        let mut invitations = Invitations::new(1);
        let capability = InvitationCapability::from_bytes([7; 16]);
        let id = invitations.add(capability.clone(), None).unwrap();
        // Unstamped: nothing, whatever is durable.
        assert_eq!(invitations.find(&capability, u64::MAX - 1), None);
        invitations.stamp(id, 5);
        for durable in [0, 4] {
            assert_eq!(invitations.find(&capability, durable), None);
            assert!(invitations.capability(id, durable).is_none());
            assert!(invitations.list(durable).is_empty());
        }
        assert_eq!(invitations.find(&capability, 5), Some(id));
        assert_eq!(invitations.capability(id, 5), Some(&capability));
        assert_eq!(invitations.list(5), vec![(id, None)]);
        // A capability is in the set once, durable or not.
        assert_eq!(
            invitations.add(capability, None).err(),
            Some(StoreError::Protocol(
                monolith_protocol::ProtocolError::InvalidValue
            ))
        );
    }
}
