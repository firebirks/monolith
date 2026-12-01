//! A local identity, and the installation that holds the local identities
//! of one data directory.
//!
//! A [`LocalIdentity`] is the context of one identity (`ARCHITECTURE.md`
//! section 1.1): its keys and the parties made from them, its contact
//! store, its active set of invitation capabilities and its pending
//! requests, its budget for strangers and its handshake and contact
//! session budgets, and the isolation group of each of its contacts.
//! Nothing in it is shared with another identity, and nothing in it is
//! process-wide state (S40 to S46).
//!
//! An [`Installation`] holds the identities and where their durable state
//! goes: nowhere, in ephemeral mode, or one vault for all of them. It is
//! the only owner of the vault; a change of any identity is written by
//! writing the state of the installation ([`crate::persist`]).

use core::fmt;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use monolith_identity::{EndpointEpoch, IdentityPublicKey, IdentitySecretKey, OnionServiceKey};
use monolith_protocol::body::MessageId;
use monolith_protocol::body::{ContactRequest, Message};
use monolith_protocol::card::{ContactCard, EndpointSet, InvitationCapability};
use monolith_protocol::contact::{RecordKind, RequestMode};
use monolith_protocol::credential::CredentialChange;
use monolith_protocol::limits::{
    INVITATION_CAPABILITY_LEN, MAX_CONTACT_SESSIONS, MAX_INBOUND_HANDSHAKES, MAX_LOCAL_IDENTITIES,
    MAX_UNKNOWN_SESSIONS,
};
use monolith_protocol::session::Action;
use monolith_protocol::text::ChatText;
use monolith_protocol::text::DisplayName;
use monolith_session::{
    Admitted, InboundPeer, LocalParty, OutboundAdmission, OutboundPeer, SessionError,
    TransportSecretKey,
};
use monolith_storage::StorageError;
use monolith_storage::blob::StagingKey;
use monolith_storage::dir::VaultDir;
use monolith_storage::message_records::MessageContents;
use monolith_storage::messages::MessageFile;
use monolith_storage::record::{
    self, ContactId, Contents, IdentityId, ONION_SECRET_LEN, PayloadVersion, StoredIdentity,
    StoredRotation,
};
use monolith_storage::transfers::TransferFile;
use monolith_storage::vault::{KdfParams, Passphrase, Recovery, Vault};
use monolith_tor::{IsolationGroup, OnionServiceSecret, TorError};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};
use zeroize::{Zeroize, Zeroizing};

use crate::blobs::{Blobs, DiskLock};
use crate::contacts::{ContactStore, ContactView, ImportOutcome, Progress, StoreError};
use crate::dialplan;
use crate::link::{Arrived, Withdrawal};
use crate::messages::{
    Acknowledgement, ConversationView, EntryView, MessageState, Messages, Receipt, Refusal,
};
use crate::persist::{CommitError, Durability, Serialized, Store, Write};
use crate::requests::{Dropped, InvitationId, Invitations, PendingRequest, RequestId, Requests};
use crate::strangers::Strangers;
use crate::transfers::{Limits, TransferState, Transfers};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, StoreError> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    getrandom::fill(bytes.as_mut_slice())
        .map_err(|_| StoreError::Commit(CommitError::Storage(StorageError::Randomness)))?;
    Ok(bytes)
}

/// A number for a new instance of a local identity, drawn at random: the
/// handles an instance gives out (an invitation, a rotation) carry it, so
/// that another identity, or another instance of the same keys, made after
/// a deletion or when the vault is opened again, refuses them.
fn new_instance() -> Result<u64, StoreError> {
    random::<8>().map(|bytes| u64::from_be_bytes(*bytes))
}

/// The local party of `seed` with the transport key `transport`, at
/// `epoch`, reachable at `endpoint`. The secrets have to be ones the vault
/// accepts when it reads them back (`record::is_usable_secret`): whatever
/// is issued here may be written there.
fn issue(
    seed: &[u8; 32],
    transport: &[u8; 32],
    epoch: EndpointEpoch,
    endpoint: OnionServiceKey,
) -> Result<Arc<LocalParty>, StoreError> {
    if !record::is_usable_secret(seed) || !record::is_usable_secret(transport) {
        return Err(StoreError::Protocol(
            monolith_protocol::ProtocolError::InvalidKey,
        ));
    }
    let secret = TransportSecretKey::from_bytes(transport)
        .map_err(|_| StoreError::Protocol(monolith_protocol::ProtocolError::InvalidKey))?;
    LocalParty::issue(
        &IdentitySecretKey::from_seed(seed),
        secret,
        epoch,
        EndpointSet::single(endpoint),
    )
    .map(Arc::new)
    .map_err(|_| StoreError::Protocol(monolith_protocol::ProtocolError::InvalidKey))
}

/// A change of the local transport key in progress (`docs/PROTOCOL.md`
/// section 11.4, changing the transport key).
struct Rotation {
    /// Which rotation of the identity this is. The progress contacts make
    /// is recorded for it, and counts for no other.
    id: RotationId,
    transport: Zeroizing<[u8; 32]>,
    epoch: EndpointEpoch,
    party: Arc<LocalParty>,
    /// The generation that makes the new key and its card durable. The
    /// successor is announced only once it is: a crash must not lose a
    /// successor a contact may already hold. `u64::MAX` while it is being
    /// stamped; 0 for a rotation read from the vault.
    begun: u64,
    /// The identity answers with the new key.
    switched: bool,
    /// The generation that makes the switch durable. The new key is used
    /// only once it is.
    switched_at: u64,
}

impl Rotation {
    /// The successor may be announced: it is durable.
    const fn announced_from(&self, durable: u64) -> bool {
        durable >= self.begun
    }

    /// The switch to the new key is made and durable.
    const fn switched_by(&self, durable: u64) -> bool {
        self.switched && durable >= self.switched_at
    }
}

/// The secret material of a local identity and the parties made from it.
///
/// The key types of the identity and session crates cannot be exported.
/// The bytes they were made from are kept here, in buffers that are
/// erased when dropped, because the vault has to hold them; nothing else
/// reads them.
struct Keys {
    seed: Zeroizing<[u8; 32]>,
    transport: Zeroizing<[u8; 32]>,
    onion: Option<Zeroizing<[u8; ONION_SECRET_LEN]>>,
    epoch: EndpointEpoch,
    endpoint: OnionServiceKey,
    party: Arc<LocalParty>,
    rotation: Option<Rotation>,
    /// The instance of the identity these keys belong to.
    instance: u64,
    /// The number of the next rotation of this instance.
    rotations: u64,
}

impl Keys {
    /// A number for a new rotation, one no earlier rotation of this
    /// identity had in this process.
    const fn next_rotation(&mut self) -> RotationId {
        let id = RotationId {
            instance: self.instance,
            number: self.rotations,
        };
        self.rotations = self.rotations.saturating_add(1);
        id
    }

    /// The rotation in progress, if any.
    fn rotation_id(&self) -> Option<RotationId> {
        self.rotation.as_ref().map(|rotation| rotation.id)
    }

    /// The party that answers, with `durable` the generation on disk.
    fn answering(&self, durable: u64) -> Arc<LocalParty> {
        match &self.rotation {
            Some(rotation) if rotation.switched_by(durable) => rotation.party.clone(),
            _ => self.party.clone(),
        }
    }
}

/// One local rotation, as its identity numbers them: progress recorded for
/// one rotation never counts for another, of this identity or of another.
/// Each identity starts its numbers at random. Local, and not kept across
/// a restart; a rotation read from the vault gets a new number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RotationId {
    instance: u64,
    number: u64,
}

/// A successor card to announce on one session, with what its completion
/// ([`LocalIdentity::mark_announced`]) is checked against: the rotation it
/// belongs to, the contact it is for (that very contact, not another one
/// made later for the same identity) and the session it goes out on. Only
/// [`LocalIdentity::announcement_for`] makes one.
#[derive(Clone)]
pub struct Announcement {
    card: ContactCard,
    rotation: RotationId,
    peer: ContactCard,
    pub(crate) withdrawal: Withdrawal,
    contact: u64,
}

/// Proof that the successor card of an [`Announcement`] was written on the
/// session it was made for. Only [`crate::link::Link::announce`] makes
/// one, and only it makes an announcement count
/// ([`LocalIdentity::mark_announced`]).
#[derive(Debug)]
pub struct Sent {
    pub(crate) announcement: Announcement,
}

impl Sent {
    /// The announcement that was sent.
    pub const fn announcement(&self) -> &Announcement {
        &self.announcement
    }
}

impl Announcement {
    /// The successor card, to send in an EndpointUpdate.
    pub const fn card(&self) -> &ContactCard {
        &self.card
    }

    /// The rotation it belongs to.
    pub const fn rotation(&self) -> RotationId {
        self.rotation
    }
}

impl fmt::Debug for Announcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Announcement")
            .field("rotation", &self.rotation)
            .finish_non_exhaustive()
    }
}

/// Where a local rotation stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationState {
    /// No rotation.
    None,
    /// The new key exists and is announced to contacts on sessions of the
    /// old key; the identity still answers with the old key.
    Announcing,
    /// The identity answers with the new key, and dials with it every
    /// contact that holds it as the announced successor.
    Switched,
}

struct Settings {
    request_mode: RequestMode,
    label: Option<DisplayName>,
}

/// What applying a received message did, for the caller and the user.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// A requested contact accepted.
    pub accepted: bool,
    /// What an EndpointUpdate did to the credentials of the contact.
    pub announced: Option<CredentialChange>,
    /// What became of a contact request from a stranger.
    pub request: Option<Result<(), Dropped>>,
    /// The contact confirmed a session made with the new key of a local
    /// rotation.
    pub promoted_successor: bool,
}

/// What the store needs to know about one session, to announce a successor
/// on it ([`LocalIdentity::announcement_for`]) and to apply what arrived on
/// it ([`crate::link::Arrived`]). Only a link makes one
/// ([`crate::link::Link::session_ref`]), and
/// only the identity whose contact store admitted the session accepts it:
/// a session of one local identity changes nothing at another, nor at a
/// later identity of the same keys (S40).
#[derive(Clone, Copy, Debug)]
pub struct SessionRef<'a> {
    /// The card that stands for the peer.
    pub(crate) peer: &'a ContactCard,
    /// The local card the session was made with.
    pub(crate) local: &'a ContactCard,
    /// The withdrawal of its link.
    pub(crate) withdrawal: &'a Withdrawal,
}

/// What to dial for a contact: with which local card, and which cards.
/// It holds no party: the party, which holds the transport key, stays in
/// this crate, and [`crate::link::dial`] makes the plan again itself, with
/// the party, when it dials.
#[derive(Clone)]
pub struct DialPlan {
    /// The local card the contact is dialed with.
    local: ContactCard,
    /// The cards to dial, in order. Empty if the user has to confirm where
    /// to connect first.
    pub cards: Vec<ContactCard>,
}

impl DialPlan {
    /// The local card the contact is dialed with: of the old key or, after
    /// a switch it was announced, of the new one.
    pub const fn local_card(&self) -> &ContactCard {
        &self.local
    }
}

impl fmt::Debug for DialPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialPlan")
            .field("cards", &self.cards.len())
            .finish_non_exhaustive()
    }
}

/// One local identity.
///
/// Its [`Installation`] owns it. Once the installation is closed (its last
/// handle dropped), the identity is closed as if it were deleted
/// ([`Self::is_closed`]): it refuses every change
/// ([`StoreError::Failed`]), admits nobody, withdraws its sessions and
/// hands out no party, secret or signed card; what it decided could no
/// longer be made durable. Keep the installation for as long as the
/// identity is used.
pub struct LocalIdentity {
    identity: IdentityPublicKey,
    /// The durable identifier of the identity, kept in the vault: what is
    /// bound to it beyond the process (its messages) is bound to this
    /// identity and to no other made later of the same keys.
    id: IdentityId,
    keys: Mutex<Keys>,
    settings: Mutex<Settings>,
    pub(crate) contacts: ContactStore,
    invitations: Mutex<Invitations>,
    requests: Mutex<Requests>,
    pub(crate) strangers: Strangers,
    pub(crate) handshakes: Arc<Semaphore>,
    pub(crate) contact_sessions: Arc<Semaphore>,
    isolation: Mutex<HashMap<IdentityPublicKey, IsolationGroup>>,
    shared: Weak<Shared>,
    durability: Arc<Durability>,
    /// Turns true when the identity is closed.
    closed: watch::Sender<bool>,
    /// The generation that makes the identity durable in its installation:
    /// it is listed only from then on. 0 for an identity read from the
    /// vault; `u64::MAX` while it is being stamped.
    added_at: AtomicU64,
    /// Steps a test runs at named points, to place another operation
    /// exactly there.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    hooks: Mutex<HashMap<&'static str, Box<dyn FnOnce() + Send>>>,
}

impl fmt::Debug for LocalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalIdentity").finish_non_exhaustive()
    }
}

impl LocalIdentity {
    fn new(
        id: IdentityId,
        keys: Keys,
        settings: Settings,
        contacts: ContactStore,
        invitations: Invitations,
        shared: Weak<Shared>,
        durability: Arc<Durability>,
    ) -> Self {
        Self {
            identity: *keys.party.identity(),
            id,
            keys: Mutex::new(keys),
            settings: Mutex::new(settings),
            contacts,
            requests: Mutex::new(Requests::new(invitations.instance())),
            invitations: Mutex::new(invitations),
            strangers: Strangers::new(MAX_UNKNOWN_SESSIONS),
            handshakes: Arc::new(Semaphore::new(MAX_INBOUND_HANDSHAKES)),
            contact_sessions: Arc::new(Semaphore::new(MAX_CONTACT_SESSIONS)),
            isolation: Mutex::new(HashMap::new()),
            shared,
            durability,
            closed: watch::Sender::new(false),
            added_at: AtomicU64::new(0),
            #[cfg(test)]
            hooks: Mutex::new(HashMap::new()),
        }
    }

    /// Runs the step a test placed at `point`, once.
    #[cfg(test)]
    fn hook(&self, point: &'static str) {
        let step = lock(&self.hooks).remove(point);
        if let Some(step) = step {
            step();
        }
    }

    #[cfg(not(test))]
    #[expect(clippy::unused_self, reason = "a point where tests place a step")]
    const fn hook(&self, _point: &'static str) {}

    /// The identity.
    pub const fn identity(&self) -> &IdentityPublicKey {
        &self.identity
    }

    /// The durable identifier of this identity.
    pub const fn id(&self) -> IdentityId {
        self.id
    }

    /// The instance of this identity, which the handles it gives out carry.
    pub(crate) fn instance(&self) -> u64 {
        lock(&self.keys).instance
    }

    /// The card of the key the identity answers with: what the user hands
    /// to others, without a capability.
    pub fn card(&self) -> ContactCard {
        let durable = self.durability.durable();
        lock(&self.keys).answering(durable).card().clone()
    }

    /// The endpoint of the identity: its Onion Service.
    pub fn endpoint(&self) -> OnionServiceKey {
        lock(&self.keys).endpoint
    }

    /// The secret of the Onion Service, to publish it again after Tor lost
    /// it. `None` before Tor returned one, and once the identity was
    /// deleted.
    pub fn onion_secret(&self) -> Option<OnionServiceSecret> {
        // Looked at with the keys held, as the closing erases them.
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        keys.onion
            .as_ref()
            .map(|bytes| OnionServiceSecret::from_bytes(bytes))
    }

    /// The budget for strangers of this identity.
    pub const fn strangers(&self) -> &Strangers {
        &self.strangers
    }

    /// The party that answers inbound handshakes, for [`crate::link::answer`]
    /// and nothing else: it holds the transport key, and does not leave this
    /// crate. Fails with [`StoreError::Failed`] once the identity was
    /// closed: its keys are used for nothing more.
    pub(crate) fn answering_party(&self) -> Result<Arc<LocalParty>, StoreError> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        // Read under the lock of the keys, which the deletion takes to
        // erase them after it set the flag.
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        Ok(keys.answering(durable))
    }

    /// Refuses a change of a deleted identity, or of an installation that
    /// failed, before anything is changed.
    fn check_open(&self) -> Result<(), StoreError> {
        if self.is_closed() || self.durability.is_failed() {
            Err(StoreError::Failed)
        } else {
            Ok(())
        }
    }

    /// Returns true once the identity is closed: deleted, or its
    /// installation closed. A closed identity refuses every change, admits
    /// nobody and hands out nothing that holds or uses a secret; this
    /// object stays a closed one for good, also if the same identity is
    /// opened again in another installation object. A deleted identity's
    /// state is in no vault.
    pub fn is_closed(&self) -> bool {
        self.contacts.is_closed()
    }

    /// Follows the closing of the identity, for its supervisor.
    pub(crate) fn closing(&self) -> watch::Receiver<bool> {
        self.closed.subscribe()
    }

    /// Closes the identity: before it is removed from its installation, or
    /// when its installation closes. From here on nothing that holds or uses one of its secrets is
    /// handed out: the copies of the secret bytes it kept for the vault
    /// are erased, the capabilities and the pending requests are dropped,
    /// and every getter of a secret, a party or a signed card fails or
    /// returns nothing. A party that was handed out earlier, to a
    /// handshake in progress, keeps its transport key until it is dropped,
    /// and so do the parties this object holds, until it is dropped.
    fn close(&self) {
        self.contacts.close();
        {
            let mut keys = lock(&self.keys);
            keys.seed.zeroize();
            keys.transport.zeroize();
            keys.onion = None;
            // From here on it shows the card it answered with, which is
            // public and grants nothing.
            let durable = self.durability.durable();
            if let Some(rotation) = keys.rotation.take() {
                if rotation.switched_by(durable) {
                    keys.party = rotation.party;
                }
            }
        }
        let mut invitations = lock(&self.invitations);
        *invitations = Invitations::new(invitations.instance());
        drop(invitations);
        let mut requests = lock(&self.requests);
        *requests = Requests::new(requests.instance());
        drop(requests);
        self.closed.send_replace(true);
    }

    async fn commit(&self, generation: u64) -> Result<(), StoreError> {
        self.wait_durable(generation)
            .await
            .map_err(StoreError::Commit)
    }

    /// Waits until the state a decision of this identity depended on is
    /// durable. The link waits for it before it uses an admission. A
    /// deleted identity has nothing durable: the wait fails if it was
    /// deleted before it began or before it ended.
    pub(crate) async fn wait_durable(&self, generation: u64) -> Result<(), CommitError> {
        if self.is_closed() {
            return Err(CommitError::Failed);
        }
        let shared = self.shared.upgrade().ok_or(CommitError::Failed)?;
        shared.commit(generation).await?;
        if self.is_closed() {
            return Err(CommitError::Failed);
        }
        Ok(())
    }

    pub(crate) fn admit_inbound(
        &self,
        peer: InboundPeer,
        withdrawal: &Withdrawal,
    ) -> Result<(Admitted, u64), SessionError> {
        self.contacts.admit_inbound(peer, withdrawal)
    }

    pub(crate) fn admit_outbound(
        &self,
        peer: OutboundPeer,
        withdrawal: &Withdrawal,
    ) -> Result<(OutboundAdmission, u64), SessionError> {
        self.contacts.admit_outbound(peer, withdrawal)
    }

    /// The isolation group for `contact`: one per pair of this identity
    /// and that contact, made on first use and kept for the life of the
    /// process (S42). Never written anywhere.
    pub fn isolation(&self, contact: &IdentityPublicKey) -> Result<IsolationGroup, TorError> {
        let mut groups = lock(&self.isolation);
        if let Some(group) = groups.get(contact) {
            return Ok(group.clone());
        }
        let group = IsolationGroup::generate()?;
        groups.insert(*contact, group.clone());
        Ok(group)
    }

    // --- Contacts -------------------------------------------------------

    /// The user imported `card`. Durable when this returns.
    pub async fn import(&self, card: &ContactCard) -> Result<ImportOutcome, StoreError> {
        let (outcome, generation) = {
            // The queue is locked across the change of the record and the
            // removal of the sender's request, so that a request queued
            // after this, for a record changed again, is not taken out.
            let mut requests = lock(&self.requests);
            let imported = self.contacts.import(card)?;
            self.hook("forgetting");
            requests.forget(card.identity());
            imported
        };
        self.commit(generation).await?;
        Ok(outcome)
    }

    /// The user confirmed `card`, shown as the pending successor of a
    /// contact. Durable when this returns.
    pub async fn confirm_pending(&self, card: &ContactCard) -> Result<(), StoreError> {
        let generation = self.contacts.confirm_pending(card)?;
        self.commit(generation).await
    }

    /// The user confirmed `card`, the active card of a contact, for
    /// dialing. Durable when this returns.
    pub async fn confirm_dial(&self, card: &ContactCard) -> Result<(), StoreError> {
        let generation = self.contacts.confirm_dial(card)?;
        self.commit(generation).await
    }

    /// Blocks `identity`. Its sessions as a contact are withdrawn at once;
    /// durable when this returns.
    pub async fn block(&self, identity: &IdentityPublicKey) -> Result<(), StoreError> {
        let generation = {
            // As for an import: one step with the queue locked.
            let mut requests = lock(&self.requests);
            let generation = self.contacts.block(identity)?;
            self.hook("forgetting");
            requests.forget(identity);
            generation
        };
        self.commit(generation).await
    }

    /// Unblocks `identity`. Durable when this returns.
    pub async fn unblock(&self, identity: &IdentityPublicKey) -> Result<(), StoreError> {
        let generation = self.contacts.unblock(identity)?;
        self.commit(generation).await
    }

    /// Every blocked identity.
    pub fn blocked(&self) -> Vec<IdentityPublicKey> {
        self.contacts.blocked()
    }

    /// Deletes the contact `identity`. Its sessions are withdrawn at once;
    /// durable when this returns.
    pub async fn delete(&self, identity: &IdentityPublicKey) -> Result<(), StoreError> {
        let generation = self.contacts.delete(identity)?;
        self.commit(generation).await
    }

    /// Marks the verification of a contact. Durable when this returns.
    pub async fn set_verified(
        &self,
        identity: &IdentityPublicKey,
        verified: bool,
    ) -> Result<(), StoreError> {
        let generation = self.contacts.set_verified(identity, verified)?;
        self.commit(generation).await
    }

    /// Sets the local name of the contact record `record`, or removes it.
    /// [`StoreError::NotFound`] unless `record` is still the record of its
    /// identity when the change is made. Durable when this returns.
    pub async fn set_record_alias(
        &self,
        record: &ContactId,
        alias: Option<DisplayName>,
    ) -> Result<(), StoreError> {
        self.check_open()?;
        let peer = self.current_record(record).ok_or(StoreError::NotFound)?;
        let generation = self.contacts.set_alias(&peer, *record, alias)?;
        self.commit(generation).await
    }

    /// Marks whether the user verified the fingerprint of the contact
    /// record `record`, as [`Self::set_record_alias`] sets its name.
    pub async fn set_record_verified(
        &self,
        record: &ContactId,
        verified: bool,
    ) -> Result<(), StoreError> {
        self.check_open()?;
        let peer = self.current_record(record).ok_or(StoreError::NotFound)?;
        let generation = self
            .contacts
            .set_record_verified(&peer, *record, verified)?;
        self.commit(generation).await
    }

    /// What is held about `identity`.
    pub fn contact(&self, identity: &IdentityPublicKey) -> Option<ContactView> {
        let keys = lock(&self.keys);
        self.contacts.view(identity, keys.rotation_id())
    }

    /// Every remote identity with a record.
    pub fn known(&self) -> Vec<IdentityPublicKey> {
        self.contacts.identities()
    }

    /// The kind of record of `identity`.
    pub fn kind(&self, identity: &IdentityPublicKey) -> RecordKind {
        self.contacts.kind(identity)
    }

    /// What to dial for `identity`, or `None` if it is not a contact or
    /// the local identity was deleted.
    pub fn dial_plan(&self, identity: &IdentityPublicKey) -> Option<DialPlan> {
        let (local, cards) = self.dial_party(identity)?;
        Some(DialPlan {
            local: local.card().clone(),
            cards,
        })
    }

    /// The plan of [`Self::dial_plan`] with the party to dial with, for
    /// [`crate::link::dial`] alone.
    pub(crate) fn dial_party(
        &self,
        identity: &IdentityPublicKey,
    ) -> Option<(Arc<LocalParty>, Vec<ContactCard>)> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let view = self.contacts.view(identity, keys.rotation_id())?;
        let credentials = view.credentials?;
        let dial = view.dial?;
        let cards = dialplan::plan(&credentials, &dial);
        // During a rotation, a contact that holds the new key as the
        // announced successor is dialed with it once the identity has
        // switched, durably; any other contact with the old key, on whose
        // session the successor is announced.
        let local = match &keys.rotation {
            Some(rotation) if rotation.switched_by(durable) && view.successor_announced => {
                rotation.party.clone()
            }
            _ => keys.party.clone(),
        };
        Some((local, cards))
    }

    // --- Messages -------------------------------------------------------

    /// Applies what a received message changes in the durable state, in
    /// the store and only while its session stands for the contact:
    /// `MarkAccepted`, an EndpointUpdate, a contact request from a
    /// stranger, and the confirmation of a session made with the new key
    /// of a local rotation. Only what a link returned is applied, for the
    /// session it arrived on: the message and the actions are the ones
    /// that session delivered and decided, while its link lives and once:
    /// an apply that is cancelled counts as done, and a second one fails
    /// with [`StoreError::AlreadyApplied`]. Durable when this returns; the
    /// caller carries out the visible actions of the message afterwards.
    pub async fn apply(&self, arrived: &Arrived) -> Result<Applied, StoreError> {
        let session = arrived.session_ref();
        let received = arrived.received();
        if !self.contacts.admitted(session.withdrawal) {
            return Err(StoreError::OtherIdentity);
        }
        // A session can outlive the identity it belongs to; nothing it
        // brings is taken then.
        self.check_open()?;
        // A message counts once: applied again later, a request would be
        // queued again after its answer, as if it had been sent again.
        if arrived.applied.swap(true, Ordering::SeqCst) {
            return Err(StoreError::AlreadyApplied);
        }
        let mut applied = Applied::default();
        let mut generation = self.durability.applied();
        if received.actions.contains(&Action::MarkAccepted) {
            generation = self
                .contacts
                .mark_accepted(session.peer, session.withdrawal)?;
            applied.accepted = true;
        }
        if received.actions.contains(&Action::Deliver) {
            if let Message::EndpointUpdate(card) = &received.message {
                let (change, depends) =
                    self.contacts
                        .announce(session.peer, card, session.withdrawal)?;
                applied.announced = Some(change);
                generation = depends;
            }
        }
        if received.actions.contains(&Action::ConsiderRequest) {
            if let Message::ContactRequest(request) = &received.message {
                applied.request = Some(self.consider(request)?);
            }
        }
        if received.actions.contains(&Action::Confirmed) {
            // The rotation whose new key the session was made with, read
            // and marked with the keys held: the mark is for that rotation
            // and no other. It is made in the step that finds the session
            // standing for the contact it was admitted for.
            let keys = lock(&self.keys);
            if let Some(rotation) = keys
                .rotation
                .as_ref()
                .filter(|rotation| rotation.party.card() == session.local)
            {
                self.hook("confirming");
                if let Some(depends) =
                    self.contacts
                        .mark_promoted_on(session.peer, session.withdrawal, rotation.id)?
                {
                    generation = depends;
                    applied.promoted_successor = true;
                }
            }
        }
        self.commit(generation).await?;
        Ok(applied)
    }

    // --- Conversations ----------------------------------------------------

    fn messages(&self) -> Result<Arc<Messages>, MessageError> {
        self.shared
            .upgrade()
            .map(|shared| shared.messages.clone())
            .ok_or(MessageError::Closed)
    }

    /// The transfers of the installation of this identity, while it is
    /// open.
    pub(crate) fn transfers(&self) -> Option<Arc<Transfers>> {
        self.shared
            .upgrade()
            .filter(|_| !self.is_closed())
            .map(|shared| shared.transfers.clone())
    }

    /// Returns true once the transfer store failed: no transfer is stored
    /// or sent any more.
    pub fn transfers_failed(&self) -> bool {
        self.shared
            .upgrade()
            .is_none_or(|shared| shared.transfers.is_failed())
    }

    /// The durable identifier of the contact record `identity` has now, if
    /// it is a requested or accepted contact.
    pub fn contact_id(&self, identity: &IdentityPublicKey) -> Option<ContactId> {
        self.contacts.contact_id(identity)
    }

    /// Every requested or accepted contact, by the durable identifier of
    /// its record.
    pub fn contact_records(&self) -> Vec<(ContactId, IdentityPublicKey)> {
        self.contacts.contact_ids()
    }

    /// The remote identity of the contact record `contact`, if it is still
    /// the record of its identity: a record deleted or blocked, or made
    /// again since, is not.
    pub fn current_record(&self, contact: &ContactId) -> Option<IdentityPublicKey> {
        if self.is_closed() {
            return None;
        }
        self.contacts
            .contact_ids()
            .into_iter()
            .find(|(record, _)| record == contact)
            .map(|(_, peer)| peer)
    }

    /// Returns true if `contact` is still the record of `peer`: what
    /// [`Self::current_record`] tells, read from the slot of `peer` alone.
    pub fn is_current(&self, contact: &ContactId, peer: &IdentityPublicKey) -> bool {
        !self.is_closed() && self.contacts.contact_id(peer) == Some(*contact)
    }

    /// Returns true once a write of the vault failed: nothing more is made
    /// durable until the process starts again.
    pub fn vault_failed(&self) -> bool {
        self.durability.is_failed()
    }

    /// Queues `text` for the contact record `contact`
    /// (`docs/adr/0007-delivery-semantics.md`). The record has to be the
    /// current one of a requested or accepted contact. Durable when this
    /// returns: the message is in the message store and the record in the
    /// vault. Nothing is sent here.
    pub async fn queue_message(
        &self,
        contact: ContactId,
        text: ChatText,
    ) -> Result<Queued, MessageError> {
        if self.is_closed() {
            return Err(MessageError::Closed);
        }
        if self.durability.is_failed() {
            return Err(MessageError::Storage(CommitError::Failed));
        }
        let peer = self
            .current_record(&contact)
            .ok_or(MessageError::NotAContact)?;
        // The record is durable once the vault is durable up to now. That is
        // waited for first: a message enters the state only for a record
        // the vault holds, and one whose record could not be made durable
        // never enters it.
        let record = self.durability.applied();
        self.wait_durable(record).await.map_err(|error| {
            // An identity deleted meanwhile ends the wait too: that is a
            // closed identity, not a store that failed.
            if self.is_closed() {
                MessageError::Closed
            } else {
                MessageError::Storage(error)
            }
        })?;
        let messages = self.messages()?;
        let time = now_seconds();
        let mut attempts = 0_u8;
        self.hook("queueing");
        let (queued, generation) = loop {
            let id = MessageId::from_bytes(*random::<16>().map_err(|_| MessageError::Randomness)?);
            let (result, generation) = messages
                .change(|state| {
                    // Looked at under the lock of the messages: a deletion
                    // closes the identity before it removes its messages,
                    // so nothing of a deleted identity is added after that.
                    if self.is_closed() {
                        return (Err(MessageError::Closed), false);
                    }
                    // The record is looked at again once the wait for the
                    // vault is over, in the change itself: a record that
                    // ended meanwhile, on whatever thread, gets no message.
                    if !self.is_current(&contact, &peer) {
                        return (Err(MessageError::NotAContact), false);
                    }
                    let result = state
                        .queue(self.id, contact, peer, id, text.clone(), time)
                        .map_err(MessageError::Refused);
                    let changed = result.is_ok();
                    (result, changed)
                })
                .map_err(MessageError::Storage)?;
            match result {
                Ok(sequence) => break (Queued { id, sequence }, generation),
                // Another identifier: a collision of 128 random bits.
                Err(MessageError::Refused(Refusal::IdTaken)) if attempts < 3 => {
                    attempts = attempts.saturating_add(1);
                }
                Err(error) => return Err(error),
            }
        };
        messages
            .commit(generation)
            .await
            .map_err(MessageError::Storage)?;
        if self.is_closed() {
            return Err(MessageError::Closed);
        }
        Ok(queued)
    }

    /// The contact record the session `arrived` came on stands for, read
    /// under the lock of the contact: only a session this identity admitted
    /// as that record's, still standing, has one.
    fn standing_record(&self, arrived: &Arrived) -> Option<ContactId> {
        let session = arrived.session_ref();
        if !self.contacts.admitted(session.withdrawal) {
            return None;
        }
        self.contacts
            .standing_contact(session.peer, session.withdrawal)
    }

    /// Returns true if `card` states the active transport key of its
    /// contact.
    pub(crate) fn is_active_key(&self, card: &ContactCard) -> bool {
        self.contacts.is_active_key(card)
    }

    /// The contact record a link's session stands for, if any. Read under
    /// the lock of the contact.
    pub(crate) fn record_of(&self, session: SessionRef<'_>) -> Option<ContactId> {
        if !self.contacts.admitted(session.withdrawal) {
            return None;
        }
        self.contacts
            .standing_contact(session.peer, session.withdrawal)
    }

    /// Takes in the ChatMessage of `arrived`
    /// (`docs/adr/0007-delivery-semantics.md`): in the conversation of the
    /// contact record its session stands for, stored once by identifier,
    /// and durable when this returns. Only then may it be acknowledged. A
    /// message of a session that no longer stands, or one that does not
    /// fit, is not stored and must not be acknowledged.
    pub async fn take_in(&self, arrived: &Arrived) -> Result<TakenIn, MessageError> {
        let Message::ChatMessage { id, text } = &arrived.received().message else {
            return Err(MessageError::NotAMessage);
        };
        if self.is_closed() {
            return Err(MessageError::Closed);
        }
        let contact = self
            .standing_record(arrived)
            .ok_or(MessageError::NotStanding)?;
        let peer = *arrived.session_ref().peer.identity();
        let messages = self.messages()?;
        let time = now_seconds();
        let (receipt, generation) = messages
            .change(|state| {
                // As for queueing: nothing of a deleted identity is added.
                if self.is_closed() {
                    return (None, false);
                }
                let receipt = state.receive(self.id, contact, peer, *id, text.clone(), time);
                let changed = matches!(receipt, Ok(Receipt::Stored(_)));
                (Some(receipt), changed)
            })
            .map_err(MessageError::Storage)?;
        let receipt = receipt
            .ok_or(MessageError::Closed)?
            .map_err(MessageError::Refused)?;
        messages
            .commit(generation)
            .await
            .map_err(MessageError::Storage)?;
        Ok(TakenIn {
            contact,
            id: *id,
            receipt,
        })
    }

    /// Applies the MessageAck of `arrived` to the conversation of the
    /// contact record its session stands for, and to no other. Returns the
    /// record and the sequence of the message it delivered, durable when
    /// this returns, or `None` for an acknowledgement that changed nothing.
    pub async fn acknowledged(
        &self,
        arrived: &Arrived,
    ) -> Result<Option<(ContactId, u64)>, MessageError> {
        let Message::MessageAck(id) = &arrived.received().message else {
            return Err(MessageError::NotAMessage);
        };
        if self.is_closed() {
            return Err(MessageError::Closed);
        }
        let contact = self
            .standing_record(arrived)
            .ok_or(MessageError::NotStanding)?;
        let messages = self.messages()?;
        let (acknowledgement, generation) = messages
            .change(|state| {
                let acknowledgement = state.acknowledge(&self.id, &contact, id);
                let changed = matches!(acknowledgement, Acknowledgement::Delivered(_));
                (acknowledgement, changed)
            })
            .map_err(MessageError::Storage)?;
        let Acknowledgement::Delivered(sequence) = acknowledgement else {
            return Ok(None);
        };
        messages
            .commit(generation)
            .await
            .map_err(MessageError::Storage)?;
        Ok(Some((contact, sequence)))
    }

    /// The oldest queued message of the conversation of `contact`, as it
    /// stands in memory: whether there is one, not what to send.
    pub fn next_queued(&self, contact: &ContactId) -> Option<(u64, MessageId, ChatText)> {
        let messages = self.messages().ok()?;
        messages.read(|state| state.head(&self.id, contact))
    }

    /// The message to send next on a session of `contact`: the oldest
    /// queued one, once its queueing is durable in the message store. A
    /// message never leaves before it is stored
    /// (`docs/adr/0007-delivery-semantics.md`); this waits for the write if
    /// it has not happened yet.
    pub async fn next_to_send(
        &self,
        contact: &ContactId,
    ) -> Result<Option<(u64, MessageId, ChatText)>, MessageError> {
        let messages = self.messages()?;
        loop {
            let (head, generation) = messages.read_applied(|state| state.head(&self.id, contact));
            let Some((sequence, id, text)) = head else {
                return Ok(None);
            };
            messages
                .commit(generation)
                .await
                .map_err(MessageError::Storage)?;
            // While it waited, the message may have been acknowledged on
            // another session, or deleted: only what is still the head is
            // sent.
            let still = messages.read(|state| state.head(&self.id, contact));
            if still.is_some_and(|(now, held, _)| now == sequence && held == id) {
                return Ok(Some((sequence, id, text)));
            }
        }
    }

    /// The conversations that have queued messages.
    pub fn conversations_with_queue(&self) -> Vec<(ContactId, IdentityPublicKey)> {
        self.messages()
            .map(|messages| messages.read(|state| state.with_queue(&self.id)))
            .unwrap_or_default()
    }

    /// The conversations of this identity, those of records that are gone
    /// included.
    pub fn conversations(&self) -> Vec<ConversationView> {
        self.messages()
            .map(|messages| messages.read(|state| state.conversations(&self.id)))
            .unwrap_or_default()
    }

    /// Up to `limit` messages of the conversation of `contact`, newest
    /// last, those with a sequence below `before` if it is given.
    pub fn conversation(
        &self,
        contact: &ContactId,
        before: Option<u64>,
        limit: usize,
    ) -> Vec<EntryView> {
        self.messages()
            .map(|messages| messages.read(|state| state.entries(&self.id, contact, before, limit)))
            .unwrap_or_default()
    }

    /// One message of the conversation of `contact`, by its sequence.
    pub fn message(&self, contact: &ContactId, sequence: u64) -> Option<EntryView> {
        let messages = self.messages().ok()?;
        messages.read(|state| state.entry(&self.id, contact, sequence))
    }

    /// Deletes the messages of the conversation of `contact` from the
    /// message store, queued ones included: they are not sent. The
    /// identifiers of received ones are remembered while the record is the
    /// current one of its contact. Durable when this returns. Nothing is
    /// sent to the contact.
    pub async fn delete_conversation(&self, contact: &ContactId) -> Result<bool, MessageError> {
        if self.is_closed() {
            return Err(MessageError::Closed);
        }
        let keep = self.current_record(contact).is_some();
        let messages = self.messages()?;
        let (deleted, generation) = messages
            .change(|state| {
                let deleted = state.delete_conversation(&self.id, contact, keep);
                (deleted, deleted)
            })
            .map_err(MessageError::Storage)?;
        messages
            .commit(generation)
            .await
            .map_err(MessageError::Storage)?;
        Ok(deleted)
    }

    /// Follows the changes of the message store, for the tasks that send.
    pub(crate) fn message_changes(&self) -> Option<watch::Receiver<u64>> {
        self.messages().ok().map(|messages| messages.subscribe())
    }

    /// Returns true once the message store failed: nothing more is stored.
    pub fn messages_failed(&self) -> bool {
        self.messages()
            .map_or(true, |messages| messages.is_failed())
    }

    // --- Requests and invitations ----------------------------------------
    //
    // The queue of requests and the records of their senders change
    // together: considering a request reads the record of its sender with
    // the queue locked, and answering one changes the record and takes the
    // request out with the queue locked. Every change of a record that
    // drops a request (an import, a block) takes it out afterwards. So the
    // operations on a request run in one order, and a request is taken out
    // exactly when its answer was recorded, never lost when the answer
    // fails, and never left queued for a sender that is a contact or
    // blocked by then.

    /// Decides what becomes of a contact request from a stranger.
    /// Fails with [`StoreError::Failed`] if the identity was deleted.
    fn consider(&self, request: &ContactRequest) -> Result<Result<(), Dropped>, StoreError> {
        self.hook("considering");
        let mode = lock(&self.settings).request_mode;
        let durable = self.durability.durable();
        let invitations = lock(&self.invitations);
        let mut requests = lock(&self.requests);
        // Looked at with the queue locked: the deletion sets the flag
        // before it drops the queue, so a request is never queued into the
        // queue of a deleted identity.
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        let kind = self.contacts.kind(request.card.identity());
        self.hook("consider");
        Ok(requests.consider(request, kind, mode, &invitations, durable))
    }

    /// The pending contact requests.
    pub fn requests(&self) -> Vec<PendingRequest> {
        lock(&self.requests).list()
    }

    /// Runs `answer` on the request of `identity` and takes the request out
    /// if it succeeds, with the queue locked throughout. A failed answer
    /// leaves the request waiting.
    fn answer_request(
        &self,
        request: RequestId,
        answer: impl FnOnce(&PendingRequest) -> Result<u64, StoreError>,
    ) -> Result<u64, StoreError> {
        self.check_open()?;
        let mut requests = lock(&self.requests);
        let pending = requests.get(request).ok_or(StoreError::NotFound)?;
        let sender = *pending.identity();
        let generation = answer(pending)?;
        requests.forget(&sender);
        Ok(generation)
    }

    /// The user accepted the request `request`: its sender becomes an
    /// accepted contact with the card of that request. A request that no
    /// longer waits, also when its sender has queued another since, is
    /// [`StoreError::NotFound`]. Durable when this returns.
    pub async fn accept_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation = self.answer_request(request, |pending| {
            self.contacts.accept_request(&pending.card)
        })?;
        self.commit(generation).await
    }

    /// The user declined the request `request`. Nothing is sent.
    pub async fn decline_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation =
            self.answer_request(request, |pending| self.contacts.decline(pending.identity()))?;
        self.commit(generation).await
    }

    /// The user blocked the sender of the request `request`. Its
    /// sessions as a contact are withdrawn at once; durable when this
    /// returns.
    pub async fn block_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation =
            self.answer_request(request, |pending| self.contacts.block(pending.identity()))?;
        self.commit(generation).await
    }

    /// Creates a new invitation capability with a local label and returns
    /// it with the card that carries it. The capability is in the active
    /// set, durably, before the card is returned, and still in it: a
    /// capability revoked before the card is made gives
    /// [`StoreError::NotFound`]. Fails with
    /// [`StoreError::Full`] when the active set is full; no capability is
    /// revoked to make room.
    pub async fn create_invitation(
        &self,
        label: Option<DisplayName>,
    ) -> Result<(InvitationId, ContactCard), StoreError> {
        self.invitation_with(label, false).await
    }

    /// The invitation labelled `label` and the card that carries it: the
    /// first member of the active set with that label, or a new member
    /// with it when there is none. Looking and adding are one step under
    /// the lock of the set, so calls that overlap make one member. A
    /// member found is handed out once it is durable, as a new one is.
    /// Fails as [`Self::create_invitation`] does: with
    /// [`StoreError::Full`] when no member has the label and the set is
    /// full.
    pub async fn labelled_invitation(
        &self,
        label: DisplayName,
    ) -> Result<(InvitationId, ContactCard), StoreError> {
        self.invitation_with(Some(label), true).await
    }

    async fn invitation_with(
        &self,
        label: Option<DisplayName>,
        reuse: bool,
    ) -> Result<(InvitationId, ContactCard), StoreError> {
        self.check_open()?;
        let capability = InvitationCapability::from_bytes(*random::<INVITATION_CAPABILITY_LEN>()?);
        // A card can be made for it: checked before anything changes.
        self.card_with(Some(capability.clone()))?;
        let (id, generation) = {
            let mut invitations = lock(&self.invitations);
            let found = label
                .as_ref()
                .filter(|_| reuse)
                .and_then(|label| invitations.labelled(label));
            match found {
                Some(found) => found,
                None => {
                    let id = invitations.add(capability, label)?;
                    let generation = self.durability.bump();
                    invitations.stamp(id, generation);
                    (id, generation)
                }
            }
        };
        self.commit(generation).await?;
        self.hook("invitation durable");
        // Signed now, with the key the identity answers with once the
        // capability is durable, a switch made durable meanwhile included,
        // and only while the capability is still in the active set: one
        // revoked meanwhile is carried by no card.
        let card = self.invitation_card(id)?;
        Ok((id, card))
    }

    /// The card that carries the capability `id`, again. Fails with
    /// [`StoreError::Failed`] once the identity was deleted.
    pub fn invitation_card(&self, id: InvitationId) -> Result<ContactCard, StoreError> {
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        let durable = self.durability.durable();
        let capability = lock(&self.invitations)
            .capability(id, durable)
            .cloned()
            .ok_or(StoreError::NotFound)?;
        self.card_with(Some(capability))
    }

    /// The members of the active set and their labels: those that are
    /// durable. A capability whose write is pending is handed out nowhere.
    pub fn invitations(&self) -> Vec<(InvitationId, Option<DisplayName>)> {
        let durable = self.durability.durable();
        lock(&self.invitations).list(durable)
    }

    /// Revokes `id`: requests that carry it are dropped from now on.
    /// Accepted contacts, sessions and pending requests are not touched.
    pub async fn revoke_invitation(&self, id: InvitationId) -> Result<(), StoreError> {
        self.check_open()?;
        lock(&self.invitations).revoke(id)?;
        let generation = self.durability.bump();
        self.commit(generation).await
    }

    /// Revokes `id` and discards the pending requests it admitted, the
    /// separate action of `docs/PROTOCOL.md` section 12.3. Returns how many
    /// requests were discarded.
    pub async fn revoke_and_discard(&self, id: InvitationId) -> Result<usize, StoreError> {
        self.check_open()?;
        lock(&self.invitations).revoke(id)?;
        let discarded = lock(&self.requests).discard_admitted_by(id);
        let generation = self.durability.bump();
        self.commit(generation).await?;
        Ok(discarded)
    }

    /// Sets which requests from strangers are considered.
    pub async fn set_request_mode(&self, mode: RequestMode) -> Result<(), StoreError> {
        self.check_open()?;
        lock(&self.settings).request_mode = mode;
        let generation = self.durability.bump();
        self.commit(generation).await
    }

    /// The request mode.
    pub fn request_mode(&self) -> RequestMode {
        lock(&self.settings).request_mode
    }

    /// The local label of the identity. It is never sent.
    pub fn label(&self) -> Option<DisplayName> {
        lock(&self.settings).label.clone()
    }

    /// A card of the key the identity answers with, with `capability`,
    /// signed with the identity key. Never for a deleted identity.
    fn card_with(
        &self,
        capability: Option<InvitationCapability>,
    ) -> Result<ContactCard, StoreError> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        let party = keys.answering(durable);
        let card = party.card();
        ContactCard::sign(
            &IdentitySecretKey::from_seed(&keys.seed),
            *card.transport(),
            card.epoch(),
            card.endpoints().clone(),
            capability,
        )
        .map_err(StoreError::Protocol)
    }

    // --- Rotation -------------------------------------------------------

    /// Where a local rotation stands, as decided. What reaches a peer
    /// follows a step only once it is durable: the announcement of the
    /// successor ([`Self::announcement_for`]), and the key the identity
    /// answers and dials with after the switch.
    pub fn rotation(&self) -> RotationState {
        match &lock(&self.keys).rotation {
            None => RotationState::None,
            Some(rotation) if rotation.switched => RotationState::Switched,
            Some(_) => RotationState::Announcing,
        }
    }

    /// The rotation in progress, for [`Self::mark_announced`].
    pub fn rotation_id(&self) -> Option<RotationId> {
        lock(&self.keys).rotation_id()
    }

    /// The successor card of a rotation in progress: what is announced in
    /// an EndpointUpdate on sessions of the old key, once it is durable.
    ///
    /// `None` until the beginning of the rotation is durable: the card is
    /// handed out nowhere before a crash can no longer lose it.
    pub fn successor_card(&self) -> Option<ContactCard> {
        let durable = self.durability.durable();
        lock(&self.keys)
            .rotation
            .as_ref()
            .filter(|rotation| rotation.announced_from(durable))
            .map(|rotation| rotation.party.card().clone())
    }

    /// Begins a change of the transport key: a new key, generated
    /// independently of the others, and the successor card for it at the
    /// next epoch. Both are durable before this returns, so a crash never
    /// loses a successor that was already announced. The identity goes on
    /// answering with the old key.
    pub async fn begin_rotation(&self) -> Result<ContactCard, StoreError> {
        self.check_open()?;
        let transport = random::<32>()?;
        let (card, id) = {
            let mut keys = lock(&self.keys);
            if keys.rotation.is_some() {
                return Err(StoreError::NotThatCard);
            }
            let epoch = keys.epoch.next().ok_or(StoreError::Full)?;
            let party = issue(&keys.seed, &transport, epoch, keys.endpoint)?;
            if party.card().transport() == keys.party.card().transport() {
                return Err(StoreError::Protocol(
                    monolith_protocol::ProtocolError::InvalidKey,
                ));
            }
            let card = party.card().clone();
            // A number no earlier rotation of this identity had: what
            // contacts did for an earlier one does not count for it.
            let id = keys.next_rotation();
            keys.rotation = Some(Rotation {
                id,
                transport,
                epoch,
                party,
                begun: u64::MAX,
                switched: false,
                switched_at: u64::MAX,
            });
            (card, id)
        };
        let generation = self.durability.bump();
        if let Some(rotation) = lock(&self.keys).rotation.as_mut() {
            // Only the rotation this call made.
            if rotation.id == id {
                rotation.begun = generation;
            }
        }
        self.commit(generation).await?;
        Ok(card)
    }

    /// The successor card to announce on the confirmed session `session`,
    /// with the rotation it belongs to, if one is due there: a rotation is
    /// in progress, the session was made with the old key, it still stands
    /// for the contact, and the contact was not sent the successor of this
    /// rotation yet (`docs/PROTOCOL.md` section 11.4, steps 3 and 5). The
    /// caller sends the card in an EndpointUpdate and then calls
    /// [`Self::mark_announced`] with the rotation.
    pub fn announcement_for(&self, session: SessionRef<'_>) -> Option<Announcement> {
        if !self.contacts.admitted(session.withdrawal) {
            return None;
        }
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let rotation = keys.rotation.as_ref()?;
        if keys.party.card() != session.local || !rotation.announced_from(durable) {
            return None;
        }
        let view = self
            .contacts
            .view(session.peer.identity(), Some(rotation.id))?;
        let contact = self.contacts.contact_instance(session.peer.identity())?;
        (view.kind == RecordKind::Accepted
            && !view.successor_announced
            && self
                .contacts
                .session_stands(session.peer, session.withdrawal))
        .then(|| Announcement {
            card: rotation.party.card().clone(),
            rotation: rotation.id,
            peer: session.peer.clone(),
            withdrawal: session.withdrawal.clone(),
            contact,
        })
    }

    /// The successor of an announcement was sent on its session: `sent`,
    /// which only [`crate::link::Link::announce`] makes once it wrote the
    /// update, says so. Recorded
    /// only while what it was made for still holds: its rotation is the one
    /// in progress, the record of the peer is the very contact it was made
    /// for, and its session still stands for that contact. A completion
    /// that comes after any of them changed (the rotation ended, the
    /// contact was deleted, blocked or made again, the session withdrawn)
    /// counts for nothing and returns false; the successor is announced
    /// again on a later session. Durable when this returns true.
    pub async fn mark_announced(&self, sent: &Sent) -> Result<bool, StoreError> {
        let announcement = &sent.announcement;
        self.check_open()?;
        let generation = {
            let keys = lock(&self.keys);
            if keys
                .rotation
                .as_ref()
                .is_none_or(|held| held.id != announcement.rotation)
            {
                return Ok(false);
            }
            let marked = self.contacts.mark_announced_on(
                &announcement.peer,
                &announcement.withdrawal,
                announcement.contact,
                announcement.rotation,
            )?;
            let Some(generation) = marked else {
                return Ok(false);
            };
            generation
        };
        self.commit(generation).await?;
        Ok(true)
    }

    /// Switches the rotation `rotation`, which must be the one in progress,
    /// to answering with the new key (step 4). The policy of
    /// `docs/DESIGN_QUESTIONS.md` section 11: once every accepted contact
    /// was sent the successor of this rotation, or when the user says so
    /// (`force`). The condition is read with the keys held, against the
    /// rotation it switches. Returns false if the switch is not due yet.
    pub async fn switch_rotation(
        &self,
        rotation: RotationId,
        force: bool,
    ) -> Result<bool, StoreError> {
        self.check_open()?;
        let named = rotation;
        let generation = {
            let mut keys = lock(&self.keys);
            let Some(rotation) = keys.rotation.as_mut() else {
                return Err(StoreError::NotFound);
            };
            // A decision for another rotation changes nothing here.
            if rotation.id != named {
                return Ok(false);
            }
            if !force
                && !self
                    .contacts
                    .every_accepted(rotation.id, Progress::Announced)
            {
                return Ok(false);
            }
            if !rotation.switched {
                rotation.switched = true;
                rotation.switched_at = u64::MAX;
            }
            let generation = self.durability.bump();
            if rotation.switched_at == u64::MAX {
                rotation.switched_at = generation;
            }
            generation
        };
        self.commit(generation).await?;
        Ok(true)
    }

    /// Ends the rotation `rotation`, which must be the one in progress
    /// (step 5): the old key is dropped and the new one
    /// is the only one. Due once every accepted contact confirmed a session
    /// with the new key of this rotation, or when the user says so
    /// (`force`), and in any case only after a switch that is durable: the
    /// new key is then in use and stored, so ending the rotation hands out
    /// nothing the vault could lose. The condition is read with the keys
    /// held. Returns false if it is not due yet.
    pub async fn finish_rotation(
        &self,
        rotation: RotationId,
        force: bool,
    ) -> Result<bool, StoreError> {
        self.check_open()?;
        let named = rotation;
        let durable = self.durability.durable();
        let generation = {
            let mut keys = lock(&self.keys);
            let Some(rotation) = keys.rotation.as_ref() else {
                return Err(StoreError::NotFound);
            };
            // A decision for another rotation changes nothing here.
            if rotation.id != named {
                return Ok(false);
            }
            let due = force
                || self
                    .contacts
                    .every_accepted(rotation.id, Progress::Promoted);
            if !due || !rotation.switched_by(durable) {
                return Ok(false);
            }
            let Some(rotation) = keys.rotation.take() else {
                return Err(StoreError::NotFound);
            };
            keys.transport = rotation.transport;
            keys.epoch = rotation.epoch;
            keys.party = rotation.party;
            self.durability.bump()
        };
        self.commit(generation).await?;
        Ok(true)
    }

    // --- Storage ----------------------------------------------------------

    /// The state of the identity to write, in one cut: the keys, the
    /// rotation in progress, the settings, the active set and every record
    /// with the progress of that rotation are read with all of their locks
    /// held, so no operation is seen half done and no progress of another
    /// rotation is joined to this one.
    fn snapshot(&self) -> StoredIdentity {
        self.hook("snapshot");
        let keys = lock(&self.keys);
        let settings = lock(&self.settings);
        let invitations = lock(&self.invitations);
        let rotation = keys.rotation_id();
        self.hook("snapshot reads");
        let (contacts, blocked, declined) = self.contacts.snapshot(rotation);
        StoredIdentity {
            id: Some(self.id),
            identity_seed: keys.seed.clone(),
            transport_secret: keys.transport.clone(),
            onion_secret: keys.onion.clone(),
            epoch: keys.epoch,
            endpoint: keys.endpoint,
            rotation: keys.rotation.as_ref().map(|rotation| StoredRotation {
                transport_secret: rotation.transport.clone(),
                epoch: rotation.epoch,
                switched: rotation.switched,
            }),
            request_mode: settings.request_mode,
            label: settings.label.clone(),
            invitations: invitations.snapshot(),
            contacts,
            blocked,
            declined,
        }
    }

    /// The public keys of the identity: identity key, transport keys and
    /// Onion Service key, for the check that no two local identities share
    /// one (S39).
    fn public_keys(&self) -> Vec<[u8; 32]> {
        let keys = lock(&self.keys);
        let mut public = vec![
            *self.identity.as_bytes(),
            *keys.party.card().transport().as_bytes(),
            *keys.endpoint.as_bytes(),
        ];
        if let Some(rotation) = &keys.rotation {
            public.push(*rotation.party.card().transport().as_bytes());
        }
        public
    }

    fn shares_a_key_with(&self, other: &Self) -> bool {
        let theirs = other.public_keys();
        self.public_keys().iter().any(|key| theirs.contains(key))
    }
}

/// A queued message: its identifier on the wire and its place in the
/// conversation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queued {
    /// The identifier, from the random source.
    pub id: MessageId,
    /// Its place in the conversation.
    pub sequence: u64,
}

/// What became of a received message that was taken in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TakenIn {
    /// The contact record of the conversation.
    pub contact: ContactId,
    /// The identifier, to acknowledge.
    pub id: MessageId,
    /// Stored, or held already.
    pub receipt: Receipt,
}

/// Why an operation on the messages of an identity failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MessageError {
    /// The identity is closed, or its installation failed.
    Closed,
    /// The record is not the current one of a requested or accepted
    /// contact of the identity.
    NotAContact,
    /// A limit refused the message. Nothing was stored.
    Refused(Refusal),
    /// The message store or the vault could not be written.
    Storage(CommitError),
    /// The random source failed.
    Randomness,
    /// The session no longer stands for a contact record.
    NotStanding,
    /// The message is not of the kind the operation takes.
    NotAMessage,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("identity closed"),
            Self::NotAContact => f.write_str("not a contact"),
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::Storage(error) => write!(f, "{error}"),
            Self::Randomness => f.write_str("random source failed"),
            Self::NotStanding => f.write_str("session does not stand for a contact"),
            Self::NotAMessage => f.write_str("not a message"),
        }
    }
}

impl core::error::Error for MessageError {}

/// The local time in whole seconds since the Unix epoch, for display. A
/// clock before the epoch gives 0.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What all identities of an installation share: the durable state and
/// the identities themselves.
pub(crate) struct Shared {
    durability: Arc<Durability>,
    store: Store,
    /// The messages of every identity, in their own store.
    messages: Arc<Messages>,
    /// The transfers of every identity, in their own store, and their
    /// staged files.
    transfers: Arc<Transfers>,
    identities: Mutex<Vec<Arc<LocalIdentity>>>,
    /// One identity is created or deleted at a time.
    changes: AsyncMutex<()>,
    /// Turns over when a write of the vault fails, for whoever reports it.
    failures: watch::Sender<u64>,
}

/// The installation closes when its last handle, and the last wait for a
/// write it started, are gone: its identities close with it, in this
/// step, so that a handle kept of one holds no authority any more. A write
/// already under way holds the vault, not this, and ends on its own.
impl Drop for Shared {
    fn drop(&mut self) {
        for identity in lock(&self.identities).iter() {
            identity.close();
        }
    }
}

impl Shared {
    async fn commit(self: &Arc<Self>, generation: u64) -> Result<(), CommitError> {
        let result = self
            .store
            .wait(&self.durability, generation, || self.write())
            .await;
        if result.is_err() {
            // Nothing can be made durable any more: every session is
            // withdrawn and every change refused (fail closed).
            self.withdraw_all();
        }
        result
    }

    /// What a write of the installation needs from it.
    fn write(self: &Arc<Self>) -> Write {
        // Held weakly between the writes of a job, so that the job keeps
        // nothing of the installation, its keys included, while it writes.
        let reading = Arc::downgrade(self);
        let failing = Arc::downgrade(self);
        Write {
            snapshot: Box::new(move || {
                let shared = reading.upgrade().ok_or(StorageError::Internal)?;
                // The generation first: the state read after it holds every
                // change up to it.
                let covered = shared.durability.applied();
                let contents = shared.contents();
                Ok((covered, contents.encode()?))
            }),
            // Nothing can be made durable any more: every session is
            // withdrawn, even if no waiter is left.
            failed: Box::new(move || {
                if let Some(shared) = failing.upgrade() {
                    shared.withdraw_all();
                    shared
                        .failures
                        .send_modify(|count| *count = count.wrapping_add(1));
                }
            }),
        }
    }

    /// Withdraws every session of every identity.
    fn withdraw_all(&self) {
        for identity in lock(&self.identities).iter() {
            identity.contacts.withdraw_all();
        }
    }

    fn contents(&self) -> Contents {
        Contents {
            version: PayloadVersion::V2,
            identities: lock(&self.identities)
                .iter()
                .map(|identity| identity.snapshot())
                .collect(),
        }
    }
}

/// The key material of a local identity, for
/// [`Installation::restore_identity`]. Erased when dropped.
pub struct IdentityKeys {
    /// The seed of the identity key.
    pub seed: Zeroizing<[u8; 32]>,
    /// The bytes of the transport secret key.
    pub transport: Zeroizing<[u8; 32]>,
    /// The secret of the Onion Service, in Tor's format.
    pub onion: Option<Zeroizing<[u8; ONION_SECRET_LEN]>>,
    /// The epoch of the local card.
    pub epoch: EndpointEpoch,
    /// The Onion Service.
    pub endpoint: OnionServiceKey,
}

impl fmt::Debug for IdentityKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityKeys([redacted])")
    }
}

/// Whether an installation keeps its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// In memory only: gone when the process ends. Nothing is written.
    Ephemeral,
    /// In the vault.
    Persistent,
}

/// The local identities of one data directory, or of one process in
/// ephemeral mode.
#[derive(Clone)]
pub struct Installation {
    shared: Arc<Shared>,
    mode: Mode,
    /// The vault was opened without its message store (a copy of the
    /// vault alone, or a store removed): an empty one was made.
    message_store_missing: bool,
}

impl fmt::Debug for Installation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Installation")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// Why an installation could not be opened or changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallationError {
    /// The vault failed.
    Storage(StorageError),
    /// A change could not be made durable, or the installation failed.
    Store(StoreError),
    /// The vault holds an identity that shares a key with another one, or
    /// one whose keys do not make a valid party (S39).
    Invalid,
    /// `MAX_LOCAL_IDENTITIES` identities exist.
    Full,
    /// The message store beside a vault of payload version 1 holds
    /// messages: it belongs to another vault, such as one this vault was
    /// restored over. Nothing is repaired.
    MessageStore,
    /// The message store in place does not authenticate though the vault
    /// did, with the key the vault holds for it: it was changed or
    /// damaged, and the passphrase is not the cause. Nothing is repaired.
    MessageStoreChanged,
    /// The transfer store in place does not authenticate though the vault
    /// did, or names a contact of another local identity: it was changed or
    /// damaged. Nothing is repaired.
    TransferStoreChanged,
}

impl fmt::Display for InstallationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "{error}"),
            Self::Store(error) => write!(f, "{error}"),
            Self::Invalid => f.write_str("invalid identity in the vault"),
            Self::Full => f.write_str("too many local identities"),
            Self::MessageStore => f.write_str("the message store is not of this vault"),
            Self::MessageStoreChanged => f.write_str("the message store was changed or damaged"),
            Self::TransferStoreChanged => f.write_str("the transfer store was changed or damaged"),
        }
    }
}

impl core::error::Error for InstallationError {}

impl From<StorageError> for InstallationError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<StoreError> for InstallationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The vault of an installation, in whatever directory.
pub type BoxedDir = Box<dyn VaultDir + Send + Sync>;

/// The directory of an installation, shared by the vault, the message
/// store, the transfer store and the staged files of transfers, which
/// write files of their own names in it under its one lock.
type SharedDir = crate::blobs::SharedDir;

impl Installation {
    fn with_store(
        store: Store,
        messages: Arc<Messages>,
        transfers: Arc<Transfers>,
        mode: Mode,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                durability: Durability::new(),
                store,
                messages,
                transfers,
                identities: Mutex::new(Vec::new()),
                changes: AsyncMutex::new(()),
                failures: watch::Sender::new(0),
            }),
            mode,
            message_store_missing: false,
        }
    }

    /// An installation that writes nothing. Its transfers are staged in
    /// memory, under a key drawn now and kept nowhere; if the random source
    /// fails, no file can be staged.
    pub fn ephemeral() -> Self {
        Self::with_store(
            Store::Ephemeral,
            Messages::new(Store::Ephemeral, MessageState::new()),
            Self::transfers_in_memory(StagingKey::random().ok()),
            Mode::Ephemeral,
        )
    }

    fn transfers_in_memory(key: Option<StagingKey>) -> Arc<Transfers> {
        Transfers::new(
            Store::Ephemeral,
            TransferState::new(Limits::ephemeral()),
            Blobs::in_memory(key),
            Vec::new(),
        )
    }

    /// Returns true if the vault was opened without its message store,
    /// though it holds identities: a copy of the vault alone, or a store
    /// that was removed. An empty store was made; the messages, queues and
    /// identifiers of messages taken in from before are not there.
    pub const fn message_store_missing(&self) -> bool {
        self.message_store_missing
    }

    /// Creates a new, empty vault in `dir`, and the empty message store
    /// beside it.
    pub fn create(
        dir: BoxedDir,
        passphrase: &Passphrase,
        params: KdfParams,
    ) -> Result<Self, InstallationError> {
        let dir: SharedDir = Arc::from(dir);
        let plaintext = Contents::default().encode()?;
        let vault = Vault::create(dir.clone(), passphrase, params, &plaintext)?;
        let state = MessageState::new();
        let file = MessageFile::create(
            dir.clone(),
            vault.message_store_key()?,
            &state.contents().encode()?,
        )?;
        let (transfers, _, _) = TransferFile::open(dir.clone(), vault.transfer_store_key()?)?;
        let disk: DiskLock = Arc::new(Mutex::new(()));
        let blobs = Blobs::on_disk(dir, vault.staging_key()?, disk.clone());
        Ok(Self::with_store(
            Store::vault(Box::new(Serialized {
                writer: vault,
                disk: disk.clone(),
            })),
            Messages::new(
                Store::vault(Box::new(Serialized {
                    writer: file,
                    disk: disk.clone(),
                })),
                state,
            ),
            Transfers::new(
                Store::vault(Box::new(Serialized {
                    writer: transfers,
                    disk,
                })),
                TransferState::new(Limits::persistent()),
                blobs,
                Vec::new(),
            ),
            Mode::Persistent,
        ))
    }

    /// Opens the vault in `dir` and rebuilds every identity in it.
    ///
    /// The message store beside it is opened with it and matched against
    /// it (`docs/adr/0008-message-store.md`): what is left of a deleted
    /// identity is dropped, a conversation of a record of another identity
    /// is refused. Where no store is in place, an empty one is made, also
    /// over what an interrupted creation left: a vault of payload version
    /// 1, of Phase 4, never had one, and a copy of the vault alone is a
    /// backup of its identities; when the vault holds identities, that is
    /// reported ([`Self::message_store_missing`]). A vault of version 1
    /// beside a store that holds messages is refused
    /// ([`InstallationError::MessageStore`]). The store is read and checked
    /// before a vault of version 1 is written as version 2, with the
    /// identifiers its records got. A store in place that does not open
    /// fails the installation: nothing is repaired by guessing.
    pub fn open(
        dir: BoxedDir,
        passphrase: &Passphrase,
    ) -> Result<(Self, Recovery), InstallationError> {
        let dir: SharedDir = Arc::from(dir);
        let (mut vault, plaintext, recovery) = Vault::open(dir.clone(), passphrase)?;
        // Everything the vault holds is checked before anything is
        // written: a vault that does not open is left as it was.
        Self::check(Contents::decode(&plaintext)?)?;
        let mut contents = Contents::decode(&plaintext)?;
        let key = vault.message_store_key()?;
        let nothing_to_lose =
            contents.version == PayloadVersion::V1 || contents.identities.is_empty();
        let (mut file, stored, missing) = if MessageFile::in_place(&dir)? {
            // The vault authenticated, so the passphrase is right.
            let (file, plaintext, _) =
                MessageFile::open(dir.clone(), key).map_err(|error| match error {
                    StorageError::AuthenticationFailed => InstallationError::MessageStoreChanged,
                    error => error.into(),
                })?;
            (file, MessageContents::decode(&plaintext)?, false)
        } else {
            match MessageFile::open(dir.clone(), key) {
                // A creation that completed but for its name.
                Ok((file, plaintext, _)) => (file, MessageContents::decode(&plaintext)?, false),
                // No store, or what an interrupted creation left: an empty
                // one is made. Where the vault has identities, the messages
                // from before are not there, and that is reported.
                Err(
                    StorageError::NotFound
                    | StorageError::BadFormat
                    | StorageError::AuthenticationFailed,
                ) => {
                    let empty = MessageState::new().contents();
                    let file = MessageFile::recreate(
                        dir.clone(),
                        vault.message_store_key()?,
                        &empty.encode()?,
                    )?;
                    (file, empty, !nothing_to_lose)
                }
                Err(error) => return Err(error.into()),
            }
        };
        // A store with messages beside a vault of version 1 belongs to
        // another vault, such as one this vault was restored over.
        if contents.version == PayloadVersion::V1 && !stored.identities.is_empty() {
            return Err(InstallationError::MessageStore);
        }
        if contents.version == PayloadVersion::V1 {
            // The records get their identifiers now, and the vault holds
            // them before anything can refer to them.
            for identity in &mut contents.identities {
                identity.id = Some(IdentityId::generate()?);
                for contact in &mut identity.contacts {
                    contact.id = Some(ContactId::generate()?);
                }
            }
            contents.version = PayloadVersion::V2;
            vault.write(&contents.encode()?)?;
        }
        let mut records: HashMap<IdentityId, Vec<(ContactId, IdentityPublicKey)>> = HashMap::new();
        for identity in &contents.identities {
            let id = identity.id.ok_or(InstallationError::Invalid)?;
            let contacts = identity
                .contacts
                .iter()
                .map(|contact| {
                    contact
                        .id
                        .map(|record| (record, *contact.credentials.identity()))
                        .ok_or(InstallationError::Invalid)
                })
                .collect::<Result<Vec<_>, _>>()?;
            records.insert(id, contacts);
        }
        let mut state = MessageState::load(stored);
        if state.reconcile(&records)? {
            file.write(&state.contents().encode()?)?;
        }
        // The transfer store, matched against the vault in the same way,
        // and then the blobs no record names (`docs/adr/0014`).
        let (mut transfer_file, transfer_records, _) =
            TransferFile::open(dir.clone(), vault.transfer_store_key()?).map_err(|error| {
                match error {
                    StorageError::AuthenticationFailed => InstallationError::TransferStoreChanged,
                    error => error.into(),
                }
            })?;
        let mut transfer_state = TransferState::load(transfer_records, Limits::persistent());
        let owned: HashMap<IdentityId, Vec<ContactId>> = records
            .iter()
            .map(|(identity, contacts)| {
                (
                    *identity,
                    contacts.iter().map(|(contact, _)| *contact).collect(),
                )
            })
            .collect();
        let dropped = transfer_state
            .reconcile(&owned)
            .map_err(|_| InstallationError::TransferStoreChanged)?;
        let interrupted = transfer_state.interrupted_saves();
        if dropped || !interrupted.is_empty() {
            transfer_file.write(&transfer_state.records())?;
        }
        let disk: DiskLock = Arc::new(Mutex::new(()));
        let blobs = Blobs::on_disk(dir.clone(), vault.staging_key()?, disk.clone());
        blobs.clean(&transfer_state.blobs())?;
        let mut installation = Self::with_store(
            Store::vault(Box::new(Serialized {
                writer: vault,
                disk: disk.clone(),
            })),
            Messages::new(
                Store::vault(Box::new(Serialized {
                    writer: file,
                    disk: disk.clone(),
                })),
                state,
            ),
            Transfers::new(
                Store::vault(Box::new(Serialized {
                    writer: transfer_file,
                    disk,
                })),
                transfer_state,
                blobs,
                interrupted,
            ),
            Mode::Persistent,
        );
        installation.message_store_missing = missing;
        {
            let mut identities = lock(&installation.shared.identities);
            for stored in contents.identities {
                let identity = installation.restore(stored)?;
                if identities
                    .iter()
                    .any(|held| held.shares_a_key_with(&identity))
                {
                    return Err(InstallationError::Invalid);
                }
                identities.push(Arc::new(identity));
            }
        }
        Ok((installation, recovery))
    }

    /// Rebuilds the identities of `contents` in an installation of their
    /// own that writes nothing, and drops them: what [`Self::open`] would
    /// refuse is refused here, before the vault or the message store is
    /// written.
    fn check(contents: Contents) -> Result<(), InstallationError> {
        let staging = Self::with_store(
            Store::Ephemeral,
            Messages::new(Store::Ephemeral, MessageState::new()),
            Self::transfers_in_memory(None),
            Mode::Ephemeral,
        );
        let mut identities: Vec<LocalIdentity> = Vec::new();
        for stored in contents.identities {
            let identity = staging.restore(stored)?;
            if identities
                .iter()
                .any(|held| held.shares_a_key_with(&identity))
            {
                return Err(InstallationError::Invalid);
            }
            identities.push(identity);
        }
        Ok(())
    }

    fn restore(&self, stored: StoredIdentity) -> Result<LocalIdentity, InstallationError> {
        let instance = new_instance()?;
        let party = issue(
            &stored.identity_seed,
            &stored.transport_secret,
            stored.epoch,
            stored.endpoint,
        )
        .map_err(|_| InstallationError::Invalid)?;
        let rotation = match stored.rotation {
            Some(rotation) => Some(Rotation {
                // The first number of this identity in this process: the
                // marks stored with the rotation are read back with it.
                id: RotationId {
                    instance,
                    number: 0,
                },
                party: issue(
                    &stored.identity_seed,
                    &rotation.transport_secret,
                    rotation.epoch,
                    stored.endpoint,
                )
                .ok()
                // The new key is another key, not the old one in another
                // form: X25519 clamps, so two secrets can be one key.
                .filter(|new| new.card().transport() != party.card().transport())
                .ok_or(InstallationError::Invalid)?,
                transport: rotation.transport_secret,
                epoch: rotation.epoch,
                // Read from the vault: durable.
                begun: 0,
                switched: rotation.switched,
                switched_at: 0,
            }),
            None => None,
        };
        let identity = *party.identity();
        let contacts = ContactStore::load(
            identity,
            self.shared.durability.clone(),
            rotation.as_ref().map(|rotation| rotation.id),
            stored.contacts,
            &stored.blocked,
            &stored.declined,
        )
        .map_err(|_| InstallationError::Invalid)?;
        let keys = Keys {
            seed: stored.identity_seed,
            transport: stored.transport_secret,
            onion: stored.onion_secret,
            epoch: stored.epoch,
            endpoint: stored.endpoint,
            party,
            rotation,
            instance,
            rotations: 1,
        };
        // An identity read from a vault of version 1 got its identifier
        // when the vault was opened; one made by hand without one gets one
        // now.
        let id = match stored.id {
            Some(id) => id,
            None => IdentityId::generate()?,
        };
        Ok(LocalIdentity::new(
            id,
            keys,
            Settings {
                request_mode: stored.request_mode,
                label: stored.label,
            },
            contacts,
            Invitations::load(stored.invitations, instance)
                .map_err(|_| InstallationError::Invalid)?,
            Arc::downgrade(&self.shared),
            self.shared.durability.clone(),
        ))
    }

    /// Whether the installation keeps its state.
    pub const fn mode(&self) -> Mode {
        self.mode
    }

    /// Returns true once a write of the message store failed: no message
    /// is stored or acknowledged any more.
    pub fn messages_failed(&self) -> bool {
        self.shared.messages.is_failed()
    }

    /// Returns true once a write of the transfer store failed: no transfer
    /// is stored or sent any more.
    pub fn transfers_failed(&self) -> bool {
        self.shared.transfers.is_failed()
    }

    /// Returns true once a write failed. Every change is refused then.
    pub fn is_failed(&self) -> bool {
        self.shared.durability.is_failed()
    }

    /// Follows the failures of the vault and the changes of the message
    /// store and of the transfer store, whose failures turn them over too:
    /// what a runtime watches to report a failed store at once.
    pub(crate) fn failure_changes(
        &self,
    ) -> (
        watch::Receiver<u64>,
        watch::Receiver<u64>,
        watch::Receiver<u64>,
    ) {
        (
            self.shared.failures.subscribe(),
            self.shared.messages.subscribe(),
            self.shared.transfers.subscribe(),
        )
    }

    /// The transfers of the installation.
    pub(crate) fn transfers(&self) -> Arc<Transfers> {
        self.shared.transfers.clone()
    }

    /// Creates a local identity whose Onion Service is `endpoint`, with the
    /// secret Tor returned for it. The identity key and the transport key
    /// are generated here, independently, from the random source of the
    /// operating system. An identity that would share a key with another
    /// local identity is refused (S39). The identity and its Onion Service
    /// key are durable before this returns, so the card is never shown for
    /// an identity a crash could lose.
    pub async fn create_identity(
        &self,
        endpoint: OnionServiceKey,
        onion: Option<&OnionServiceSecret>,
        label: Option<DisplayName>,
    ) -> Result<Arc<LocalIdentity>, InstallationError> {
        let _change = self.shared.changes.lock().await;
        if onion.is_some_and(|secret| !record::is_usable_secret(secret.expose())) {
            return Err(InstallationError::Invalid);
        }
        let instance = new_instance()?;
        let seed = random::<32>()?;
        let transport = random::<32>()?;
        let party = issue(&seed, &transport, EndpointEpoch::FIRST, endpoint)?;
        let id = *party.identity();
        let keys = Keys {
            seed,
            transport,
            onion: onion.map(|secret| Zeroizing::new(*secret.expose())),
            epoch: EndpointEpoch::FIRST,
            endpoint,
            party,
            rotation: None,
            instance,
            rotations: 0,
        };
        let identity = Arc::new(LocalIdentity::new(
            IdentityId::generate()?,
            keys,
            Settings {
                request_mode: RequestMode::default(),
                label,
            },
            ContactStore::new(id, self.shared.durability.clone()),
            Invitations::new(instance),
            Arc::downgrade(&self.shared),
            self.shared.durability.clone(),
        ));
        self.add(identity).await
    }

    /// Restores a local identity from its key material: a backup, or an
    /// identity moved from another installation. The same rules as for
    /// [`Self::create_identity`] apply: the keys must make a valid party,
    /// and none of them may be held by another local identity (S39). The
    /// bytes must have come from a cryptographically secure random source
    /// when the identity was first made.
    pub async fn restore_identity(
        &self,
        keys: IdentityKeys,
        label: Option<DisplayName>,
    ) -> Result<Arc<LocalIdentity>, InstallationError> {
        let _change = self.shared.changes.lock().await;
        if keys
            .onion
            .as_ref()
            .is_some_and(|onion| !record::is_usable_secret(onion.as_slice()))
        {
            return Err(InstallationError::Invalid);
        }
        let party = issue(&keys.seed, &keys.transport, keys.epoch, keys.endpoint)
            .map_err(|_| InstallationError::Invalid)?;
        let id = *party.identity();
        let instance = new_instance()?;
        // A new identifier, also for keys a deleted identity had: what was
        // bound to that identity stays with it.
        let identity = Arc::new(LocalIdentity::new(
            IdentityId::generate()?,
            Keys {
                seed: keys.seed,
                transport: keys.transport,
                onion: keys.onion,
                epoch: keys.epoch,
                endpoint: keys.endpoint,
                party,
                rotation: None,
                instance,
                rotations: 0,
            },
            Settings {
                request_mode: RequestMode::default(),
                label,
            },
            ContactStore::new(id, self.shared.durability.clone()),
            Invitations::new(instance),
            Arc::downgrade(&self.shared),
            self.shared.durability.clone(),
        ));
        self.add(identity).await
    }

    async fn add(
        &self,
        identity: Arc<LocalIdentity>,
    ) -> Result<Arc<LocalIdentity>, InstallationError> {
        let generation = {
            let mut identities = lock(&self.shared.identities);
            if identities.len() >= MAX_LOCAL_IDENTITIES {
                return Err(InstallationError::Full);
            }
            if identities
                .iter()
                .any(|held| held.shares_a_key_with(&identity))
            {
                return Err(InstallationError::Invalid);
            }
            identity.added_at.store(u64::MAX, Ordering::SeqCst);
            identities.push(identity.clone());
            let generation = self.shared.durability.bump();
            identity.added_at.store(generation, Ordering::SeqCst);
            generation
        };
        self.shared.commit(generation).await?;
        Ok(identity)
    }

    /// Every local identity.
    ///
    /// Only those that are durable: an identity whose creation is still
    /// being written, or was cancelled before it was, is listed once its
    /// write is done, and never after a crash before that.
    pub fn identities(&self) -> Vec<Arc<LocalIdentity>> {
        let durable = self.shared.durability.durable();
        lock(&self.shared.identities)
            .iter()
            .filter(|held| held.added_at.load(Ordering::SeqCst) <= durable)
            .cloned()
            .collect()
    }

    /// The local identity `identity`.
    pub fn identity(&self, identity: &IdentityPublicKey) -> Option<Arc<LocalIdentity>> {
        let durable = self.shared.durability.durable();
        lock(&self.shared.identities)
            .iter()
            .find(|held| {
                held.identity() == identity && held.added_at.load(Ordering::SeqCst) <= durable
            })
            .cloned()
    }

    /// Deletes the local identity `identity`: its keys, its Onion Service
    /// key, its capabilities and its contact state, and nothing of any
    /// other. Its sessions are withdrawn. Durable when this returns. It is
    /// that instance which is deleted: once it is gone, a deletion of it
    /// finds nothing ([`StoreError::NotFound`]), also when an identity of
    /// the same keys was made again since.
    pub async fn delete_identity(&self, identity: &LocalIdentity) -> Result<(), InstallationError> {
        let _change = self.shared.changes.lock().await;
        {
            let mut identities = lock(&self.shared.identities);
            let position = identities
                .iter()
                .position(|held| core::ptr::eq(Arc::as_ptr(held), identity))
                .ok_or(InstallationError::Store(StoreError::NotFound))?;
            // Closed before it leaves the installation, so that nothing it
            // does from here on can be taken for durable by a write that no
            // longer holds it.
            if let Some(removed) = identities.get(position) {
                removed.close();
            }
            identities.remove(position);
        }
        let generation = self.shared.durability.bump();
        self.shared
            .commit(generation)
            .await
            .map_err(|error| InstallationError::Store(StoreError::Commit(error)))?;
        // Its messages and its transfers go once the vault no longer holds
        // it. A crash in between leaves them to the next opening, which
        // drops them.
        let messages = &self.shared.messages;
        let (_, generation) = messages
            .change(|state| ((), state.remove_identity(&identity.id)))
            .map_err(|error| InstallationError::Store(StoreError::Commit(error)))?;
        messages
            .commit(generation)
            .await
            .map_err(|error| InstallationError::Store(StoreError::Commit(error)))?;
        let transfers = &self.shared.transfers;
        let (freed, generation) = transfers
            .change(|state, _| {
                let held = state.holds_identity(&identity.id);
                (state.remove_identity(&identity.id), held)
            })
            .map_err(|error| InstallationError::Store(StoreError::Commit(error)))?;
        transfers
            .commit(generation)
            .await
            .map_err(|error| InstallationError::Store(StoreError::Commit(error)))?;
        for blob in freed {
            transfers.blobs.remove(blob).await;
        }
        Ok(())
    }
}

impl From<CommitError> for InstallationError {
    fn from(error: CommitError) -> Self {
        Self::Store(StoreError::Commit(error))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use monolith_session::Received;

    use super::*;

    /// A step placed at a point of an operation (`LocalIdentity::hooks`).
    type Hook = Box<dyn FnOnce() + Send>;

    /// Marks `contact` as sent the successor of the rotation in progress,
    /// as a completion of an announcement does.
    fn mark(identity: &LocalIdentity, contact: &IdentityPublicKey) {
        let keys = lock(&identity.keys);
        let rotation = keys.rotation_id().unwrap();
        identity
            .contacts
            .mark_rotation(contact, rotation, Progress::Announced)
            .unwrap();
    }

    impl RotationId {
        /// The rotation `number` of the instance `instance`.
        pub(crate) const fn for_test(instance: u64, number: u64) -> Self {
            Self { instance, number }
        }
    }

    fn run<F: core::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(future)
    }

    fn endpoint(seed: u8) -> OnionServiceKey {
        OnionServiceKey::from_bytes(
            IdentitySecretKey::from_seed(&[seed.wrapping_add(100); 32])
                .public_key()
                .as_bytes(),
        )
        .unwrap()
    }

    fn keys(seed: u8) -> IdentityKeys {
        IdentityKeys {
            seed: Zeroizing::new([seed; 32]),
            transport: Zeroizing::new([seed ^ 0xA5; 32]),
            onion: Some(Zeroizing::new([seed; ONION_SECRET_LEN])),
            epoch: EndpointEpoch::FIRST,
            endpoint: endpoint(seed),
        }
    }

    /// The party of a remote identity of seed `seed`.
    fn party(seed: u8) -> LocalParty {
        LocalParty::issue(
            &IdentitySecretKey::from_seed(&[seed; 32]),
            TransportSecretKey::from_bytes(&[seed ^ 0xA5; 32]).unwrap(),
            EndpointEpoch::FIRST,
            EndpointSet::single(endpoint(seed)),
        )
        .unwrap()
    }

    /// The card of a stranger of seed `seed`.
    fn stranger(seed: u8) -> ContactCard {
        party(seed).card().clone()
    }

    fn request(card: &ContactCard) -> ContactRequest {
        ContactRequest {
            card: card.clone(),
            invitation: None,
            display_name: monolith_protocol::text::DisplayName::new("Carol").unwrap(),
            introduction: monolith_protocol::text::IntroductionText::new("hello").unwrap(),
        }
    }

    #[test]
    fn a_message_queued_as_its_identity_is_deleted_leaves_nothing_of_it() {
        // The message is about to enter the state when the deletion of its
        // identity closes it and removes its messages, on another thread.
        // Nothing of the deleted identity may be added after that: the
        // store would keep it until the next opening.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let carol = stranger(3);
        run(identity.import(&carol)).unwrap();
        let contact = identity.contact_id(carol.identity()).unwrap();
        let step: Hook = Box::new({
            let identity = identity.clone();
            let messages = installation.shared.messages.clone();
            move || {
                identity.close();
                messages
                    .change(|state| ((), state.remove_identity(&identity.id)))
                    .unwrap();
            }
        });
        lock(&identity.hooks).insert("queueing", step);
        let queued = run(identity.queue_message(contact, ChatText::new("late").unwrap()));
        assert_eq!(queued.err(), Some(MessageError::Closed));
        assert!(
            installation
                .shared
                .messages
                .read(|state| state.identities().is_empty())
        );
    }

    #[test]
    fn a_message_queued_as_its_record_is_blocked_on_another_thread_is_refused() {
        // The record ends after the wait for the vault and before the
        // message enters the state, on another thread: the message is
        // refused, and nothing is queued for the blocked record (P7-23).
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let carol = stranger(3);
        let carol_id = *carol.identity();
        run(identity.import(&carol)).unwrap();
        let contact = identity.contact_id(&carol_id).unwrap();
        let step: Hook = Box::new({
            let identity = identity.clone();
            move || {
                std::thread::spawn(move || run(identity.block(&carol_id)).unwrap())
                    .join()
                    .unwrap();
            }
        });
        lock(&identity.hooks).insert("queueing", step);
        let queued = run(identity.queue_message(contact, ChatText::new("late").unwrap()));
        assert_eq!(queued.err(), Some(MessageError::NotAContact));
        assert_eq!(identity.kind(&carol_id), RecordKind::Blocked);
        assert!(identity.next_queued(&contact).is_none());
    }

    #[test]
    fn a_request_and_a_block_of_its_sender_run_in_one_order() {
        // Carol's request is being considered: her record was read, and
        // nothing decided yet. Right then the user blocks her, on another
        // thread. Either order is fine, but not a mix of the two: her
        // request must not stay queued once she is blocked.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        run(identity.set_request_mode(RequestMode::Open)).unwrap();
        let carol = stranger(3);
        let carol_id = *carol.identity();
        let thread = Arc::new(Mutex::new(None));
        let step: Hook = Box::new({
            let identity = identity.clone();
            let thread = thread.clone();
            move || {
                let blocking = identity.clone();
                *lock(&thread) = Some(std::thread::spawn(move || {
                    run(blocking.block(&carol_id)).unwrap();
                }));
                // With the queue locked here, the block waits for the
                // consideration to end. Where it is not, the block runs
                // now, and its change of the record is waited for.
                let started = std::time::Instant::now();
                while identity.kind(&carol_id) != RecordKind::Blocked {
                    if matches!(
                        identity.requests.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ) && identity.kind(&carol_id) != RecordKind::Blocked
                    {
                        break;
                    }
                    assert!(started.elapsed() < core::time::Duration::from_secs(10));
                    std::thread::yield_now();
                }
            }
        });
        lock(&identity.hooks).insert("consider", step);
        let _ = identity.consider(&request(&carol));
        let blocked = lock(&thread).take().unwrap();
        blocked.join().unwrap();
        assert_eq!(identity.kind(&carol_id), RecordKind::Blocked);
        assert!(identity.requests().is_empty());
    }

    #[test]
    fn a_snapshot_never_joins_the_progress_of_one_rotation_to_another() {
        // Bob was sent the successor of rotation R1. Right before the state
        // is read for a write, R1 ends and R2 begins. What is written holds
        // R2 and none of R1's progress: after a crash, R2 must not take
        // Bob for announced.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let bob = stranger(2);
        identity.contacts.accept_request(&bob).unwrap();
        run(identity.begin_rotation()).unwrap();
        // Bob was sent the successor (marked as its completion marks it).
        mark(&identity, bob.identity());
        let step: Hook = Box::new({
            let identity = identity.clone();
            move || {
                assert!(
                    run(identity.switch_rotation(identity.rotation_id().unwrap(), true)).unwrap()
                );
                assert!(
                    run(identity.finish_rotation(identity.rotation_id().unwrap(), true)).unwrap()
                );
                run(identity.begin_rotation()).unwrap();
            }
        });
        lock(&identity.hooks).insert("snapshot", step);
        let stored = identity.snapshot();
        let rotation = stored.rotation.as_ref().unwrap();
        assert_eq!(rotation.epoch, EndpointEpoch::new(3).unwrap());
        let held = stored
            .contacts
            .iter()
            .find(|contact| contact.credentials.identity() == bob.identity())
            .unwrap();
        assert!(!held.successor_announced);
        assert!(!held.successor_promoted);
    }

    #[test]
    fn a_snapshot_is_one_cut_while_a_rotation_changes() {
        // Bob was sent the successor of rotation R1. Between the reads of a
        // snapshot, another thread ends R1 and begins R2. Either the change
        // waits until the snapshot is taken, and R1 is stored with its
        // progress, or it is all in: never R2 with the progress of R1.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let bob = stranger(2);
        identity.contacts.accept_request(&bob).unwrap();
        run(identity.begin_rotation()).unwrap();
        mark(&identity, bob.identity());
        let thread = Arc::new(Mutex::new(None));
        let step: Hook = Box::new({
            let identity = identity.clone();
            let thread = thread.clone();
            move || {
                // Looked at before the other thread starts, so that a
                // refusal means only that this thread holds the keys.
                let held = matches!(
                    identity.keys.try_lock(),
                    Err(std::sync::TryLockError::WouldBlock)
                );
                let rotating = identity.clone();
                let changing = std::thread::spawn(move || {
                    let rotation = rotating.rotation_id().unwrap();
                    run(rotating.switch_rotation(rotation, true)).unwrap();
                    run(rotating.finish_rotation(rotation, true)).unwrap();
                    run(rotating.begin_rotation()).unwrap();
                });
                if held {
                    // The change waits for the snapshot.
                    *lock(&thread) = Some(changing);
                } else {
                    // It runs now, all of it, between the reads.
                    changing.join().unwrap();
                }
            }
        });
        lock(&identity.hooks).insert("snapshot reads", step);
        let stored = identity.snapshot();
        if let Some(changing) = lock(&thread).take() {
            changing.join().unwrap();
        }
        let epoch = stored.rotation.as_ref().unwrap().epoch;
        let held = stored
            .contacts
            .iter()
            .find(|contact| contact.credentials.identity() == bob.identity())
            .unwrap();
        assert_eq!(
            held.successor_announced,
            epoch == EndpointEpoch::new(2).unwrap()
        );
    }

    #[test]
    fn rotations_marks_and_snapshots_on_many_threads_stay_one_cut() {
        // One thread runs rotation after rotation, another records the
        // announcement to Bob for whatever rotation it finds, a third
        // takes snapshots. No snapshot holds progress without the rotation
        // it belongs to, and every mark recorded for a rotation is read
        // back for that rotation only.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let bob = stranger(2);
        identity.contacts.accept_request(&bob).unwrap();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Set when the rotating thread ends, also by a panic: the other
        // loops end then, and the panic fails the test at the join.
        struct Done(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let rotating = std::thread::spawn({
            let identity = identity.clone();
            let done = Done(done.clone());
            move || {
                let _done = done;
                for _ in 0..300 {
                    run(identity.begin_rotation()).unwrap();
                    run(identity.switch_rotation(identity.rotation_id().unwrap(), true)).unwrap();
                    run(identity.finish_rotation(identity.rotation_id().unwrap(), true)).unwrap();
                }
            }
        });
        let marking = std::thread::spawn({
            let identity = identity.clone();
            let done = done.clone();
            let bob = *bob.identity();
            move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Some(rotation) = identity.rotation_id() {
                        // As a completion marks it: for the rotation in
                        // progress, with the keys held.
                        let keys = lock(&identity.keys);
                        let recorded = keys.rotation_id() == Some(rotation)
                            && identity
                                .contacts
                                .mark_rotation(&bob, rotation, Progress::Announced)
                                .is_ok();
                        // Recorded only for the rotation that was in
                        // progress; while it still is, the mark shows.
                        if recorded && keys.rotation_id() == Some(rotation) {
                            let view = identity.contacts.view(&bob, keys.rotation_id());
                            assert!(view.unwrap().successor_announced);
                        }
                    }
                }
            }
        });
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            let stored = identity.snapshot();
            if stored.rotation.is_none() {
                assert!(
                    stored
                        .contacts
                        .iter()
                        .all(|contact| !contact.successor_announced && !contact.successor_promoted)
                );
            }
        }
        rotating.join().unwrap();
        marking.join().unwrap();
    }

    #[test]
    fn a_confirmation_counts_for_no_contact_made_again_meanwhile() {
        // A session made with the new key of a rotation confirms that Bob
        // promoted it. Right after the session was found to stand for him,
        // Bob is deleted and imported again. The new contact never saw the
        // new key, and the confirmation does not count for it.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let bob = party(2);
        run(identity.import(bob.card())).unwrap();
        run(identity.begin_rotation()).unwrap();
        let local = lock(&identity.keys)
            .rotation
            .as_ref()
            .unwrap()
            .party
            .clone();
        let now = std::time::Instant::now;
        let (initiator, message_1) =
            monolith_session::HandshakeInitiator::start(&local, bob.card(), now()).unwrap();
        let responder = monolith_session::HandshakeResponder::new(&bob, now()).unwrap();
        let (_, message_2) = responder.read_message_1(&message_1, now()).unwrap();
        let outbound = initiator.read_message_2(&message_2, now()).unwrap();
        let withdrawal = Withdrawal::new();
        let (admission, _) = identity.admit_outbound(outbound, &withdrawal).unwrap();
        assert!(matches!(admission, OutboundAdmission::Granted { .. }));
        let step: Hook = Box::new({
            let identity = identity.clone();
            let card = bob.card().clone();
            move || {
                identity.contacts.delete(card.identity()).unwrap();
                identity.contacts.import(&card).unwrap();
            }
        });
        lock(&identity.hooks).insert("confirming", step);
        let arrived = Arrived {
            received: Received {
                message: Message::Close,
                actions: vec![Action::Confirmed],
            },
            peer: bob.card().clone(),
            local: local.card().clone(),
            withdrawal,
            applied: core::sync::atomic::AtomicBool::new(false),
        };
        let applied = run(identity.apply(&arrived)).unwrap();
        assert!(!applied.promoted_successor);
        let view = identity.contact(bob.card().identity()).unwrap();
        assert!(!view.successor_promoted);
    }

    #[test]
    fn a_message_of_an_ended_link_changes_no_contact_made_again() {
        // Bob, a requested contact, sent his acceptance, and then a new
        // card, on a link that has ended since. Whether or not Bob is
        // deleted and imported again meanwhile, neither message changes
        // the contact: it is still requested, with no successor.
        let successor = LocalParty::issue(
            &IdentitySecretKey::from_seed(&[2; 32]),
            TransportSecretKey::from_bytes(&[0x33; 32]).unwrap(),
            EndpointEpoch::new(2).unwrap(),
            EndpointSet::single(endpoint(2)),
        )
        .unwrap()
        .card()
        .clone();
        for (message, again) in [
            ((Message::ContactAccept, Action::MarkAccepted), true),
            (
                (
                    Message::EndpointUpdate(Box::new(successor.clone())),
                    Action::Deliver,
                ),
                true,
            ),
            ((Message::ContactAccept, Action::MarkAccepted), false),
            (
                (
                    Message::EndpointUpdate(Box::new(successor.clone())),
                    Action::Deliver,
                ),
                false,
            ),
        ] {
            let installation = Installation::ephemeral();
            let identity = run(installation.restore_identity(keys(1), None)).unwrap();
            let bob = party(2);
            run(identity.import(bob.card())).unwrap();
            let local = lock(&identity.keys).party.clone();
            let now = std::time::Instant::now;
            let (initiator, message_1) =
                monolith_session::HandshakeInitiator::start(&local, bob.card(), now()).unwrap();
            let responder = monolith_session::HandshakeResponder::new(&bob, now()).unwrap();
            let (_, message_2) = responder.read_message_1(&message_1, now()).unwrap();
            let outbound = initiator.read_message_2(&message_2, now()).unwrap();
            let withdrawal = Withdrawal::new();
            let (admission, _) = identity.admit_outbound(outbound, &withdrawal).unwrap();
            assert!(matches!(admission, OutboundAdmission::Granted { .. }));
            let arrived = Arrived {
                received: Received {
                    message: message.0,
                    actions: vec![message.1],
                },
                peer: bob.card().clone(),
                local: local.card().clone(),
                withdrawal: withdrawal.clone(),
                applied: core::sync::atomic::AtomicBool::new(false),
            };
            // The link is dropped.
            withdrawal.end();
            if again {
                run(identity.delete(bob.card().identity())).unwrap();
                run(identity.import(bob.card())).unwrap();
            }
            let _ = run(identity.apply(&arrived));
            let view = identity.contact(bob.card().identity()).unwrap();
            assert_eq!(view.kind, RecordKind::Requested);
            assert!(view.credentials.unwrap().authorized_successor().is_none());
        }
    }

    #[test]
    fn a_request_considered_as_the_identity_is_deleted_is_not_queued() {
        // A session of the identity passed its check, and the identity is
        // deleted, wholly, before the request is considered. The deleted
        // identity queues nothing.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        run(identity.set_request_mode(RequestMode::Open)).unwrap();
        let step: Hook = Box::new({
            let installation = installation.clone();
            let deleted = identity.clone();
            move || {
                std::thread::spawn(move || run(installation.delete_identity(&deleted)).unwrap())
                    .join()
                    .unwrap();
            }
        });
        lock(&identity.hooks).insert("considering", step);
        assert!(identity.consider(&request(&stranger(3))).is_err());
        assert!(identity.is_closed());
        assert!(identity.requests().is_empty());
    }

    #[test]
    fn a_block_or_an_import_takes_out_no_request_queued_after_it() {
        // The user blocks Carol, or imports her card. Between the change of
        // her record and the removal of her pending request, the change is
        // undone (she is unblocked, or deleted) and she asks again: her new
        // request is queued for a record that is neither, and must not be
        // taken out.
        for blocking in [true, false] {
            a_request_queued_meanwhile_stays(blocking);
        }
    }

    fn a_request_queued_meanwhile_stays(blocking: bool) {
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        run(identity.set_request_mode(RequestMode::Open)).unwrap();
        let carol = stranger(3);
        let carol_id = *carol.identity();
        let thread = Arc::new(Mutex::new(None));
        let step: Hook = Box::new({
            let identity = identity.clone();
            let thread = thread.clone();
            let carol = carol.clone();
            move || {
                let other = identity.clone();
                let asking = carol.clone();
                *lock(&thread) = Some(std::thread::spawn(move || {
                    if blocking {
                        run(other.unblock(&carol_id)).unwrap();
                    } else {
                        run(other.delete(&carol_id)).unwrap();
                    }
                    assert_eq!(other.consider(&request(&asking)), Ok(Ok(())));
                }));
                // Unblocked; the request is queued, unless the queue is
                // locked here, and so waits for the block to end.
                let started = std::time::Instant::now();
                loop {
                    assert!(started.elapsed() < core::time::Duration::from_secs(10));
                    if identity.kind(&carol_id) != RecordKind::None {
                        std::thread::yield_now();
                        continue;
                    }
                    match identity.requests.try_lock() {
                        Err(std::sync::TryLockError::WouldBlock) => break,
                        Ok(queue) if queue.list().len() == 1 => break,
                        _ => std::thread::yield_now(),
                    }
                }
            }
        });
        lock(&identity.hooks).insert("forgetting", step);
        if blocking {
            run(identity.block(&carol_id)).unwrap();
        } else {
            run(identity.import(&carol)).unwrap();
        }
        let other = lock(&thread).take().unwrap();
        other.join().unwrap();
        assert_eq!(identity.kind(&carol_id), RecordKind::None);
        assert_eq!(
            identity.requests().len(),
            1,
            "the request queued after the block was lost"
        );
    }

    #[test]
    fn an_invitation_revoked_as_it_is_created_hands_out_no_card() {
        // The capability is durable, and revoked before the creation that
        // made it returns. No card carries it.
        let installation = Installation::ephemeral();
        let identity = run(installation.restore_identity(keys(1), None)).unwrap();
        let step: Hook = Box::new({
            let identity = identity.clone();
            move || {
                let (id, _) = lock(&identity.invitations).list(u64::MAX).remove(0);
                let revoking = identity.clone();
                std::thread::spawn(move || run(revoking.revoke_invitation(id)).unwrap())
                    .join()
                    .unwrap();
            }
        });
        lock(&identity.hooks).insert("invitation durable", step);
        assert_eq!(
            run(identity.create_invitation(None)).err(),
            Some(StoreError::NotFound)
        );
        assert!(identity.invitations().is_empty());
    }

    #[test]
    fn a_deleted_identity_keeps_no_copy_of_its_secrets() {
        run(async {
            let installation = Installation::ephemeral();
            let identity = installation.restore_identity(keys(1), None).await.unwrap();
            identity.begin_rotation().await.unwrap();
            installation.delete_identity(&identity).await.unwrap();
            let keys = lock(&identity.keys);
            assert_eq!(*keys.seed, [0; 32]);
            assert_eq!(*keys.transport, [0; 32]);
            assert!(keys.onion.is_none());
            assert!(keys.rotation.is_none());
        });
    }
}
