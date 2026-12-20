//! The contact store of one local identity: the record of every remote
//! identity it knows, and the sessions admitted for each.
//!
//! The store is the authority for everything a remote identity is to the
//! local one: no record, declined, blocked, requested or accepted; for a
//! contact what is held of the identity (`monolith_protocol::v1::HeldIdentity`:
//! its log, a conflict mark, its credentials, a card waiting for its fetch,
//! the head of a log not kept), the endpoint the user confirmed for dialing,
//! the verification mark and the local alias; and the sessions that were
//! admitted as the contact's. Every log and every credential of a known
//! identity is judged by `HeldIdentity`, whatever path it took: an
//! admission, the pages of an initiator, a fetch, an announcement, an
//! import, a confirmation.
//!
//! Serialization. Each remote identity has one slot with its own lock.
//! Every operation on that identity takes that lock, does its work on
//! memory, and lets go; nothing waits while it holds it. So the operations
//! on one identity happen in one order, the order in which they took the
//! lock, and operations on different identities do not wait for each other.
//!
//! A second lock guards the map from identities to slots. It is taken
//! before the lock of a slot, held until that lock is taken, and never
//! taken while a slot is locked, so the two cannot deadlock, and a slot
//! that is taken out of the map, which needs both, cannot be found and
//! locked afterwards. An identity without a slot is decided on while the
//! map lock is held, so that a slot made for it comes before or after
//! that decision, never during it. The count of the vault's room
//! (`quota.rs`) is a lock of its own, taken last.
//!
//! Withdrawal. After every change of a slot, every session that was
//! admitted as the contact's and no longer stands for it is withdrawn in
//! the same step: its credential is not under the head of the log held any
//! more, its transport keys were retired, the record is in conflict, the
//! identity abandoned, a longer log was not kept, or the record is no
//! longer a contact's (blocked, deleted). That is one rule for every
//! transition (S49). A session admitted with another standing is on the
//! path of a stranger and is left to it (`docs/PROTOCOL.md` section 12.1).
//!
//! Room. A change that makes a record larger asks the quota first. A peer
//! may not take the room kept for the user (P14). A longer log that does
//! not fit, by the quota of a contact or by the room left, is not kept: the
//! record keeps the head of that log as not kept, inside the room it was
//! given, and opens no session until it holds a log that reaches it
//! (`docs/RESOURCE_LIMITS.md` section 14.4).
//!
//! Durability. A change is stamped with a generation of the installation
//! in the same step ([`crate::persist`]). Functions that change something
//! return the generation that what they decided depends on; the caller
//! waits for it to be durable before it uses the result.

use core::fmt;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use monolith_identity::OnionServiceKey;
use monolith_identity::v1::{Identity, KeyLog, Offer};
use monolith_protocol::ProtocolError;
use monolith_protocol::limits::{MAX_BLOCKED_IDENTITIES, MAX_CONTACTS, MAX_DECLINED_IDENTITIES};
use monolith_protocol::text::DisplayName;
use monolith_protocol::v1::body::EndpointUpdate;
use monolith_protocol::v1::limits::MAX_STORED_EVENTS_PER_CONTACT;
use monolith_protocol::v1::{
    ActiveCredential, Card, CardImport, CredentialChange, Ended, Finding, HeldIdentity, Holding,
    LogChange, LogPage, PeerRecord, RecordKind, RecordView, V1Error, VerifiedCredential,
};
use monolith_session::SessionError;
use monolith_session::v1::{
    Fetched, InboundAdmission, InboundPeer, OutboundAdmission, OutboundPeer,
};
use monolith_storage::record::ContactId;
use monolith_storage::v1::{
    ContactRecovery, LISTED_ACCOUNTED_LEN, ShownHead, StoredContact, contact_accounted_len,
};

use crate::dialplan::{self, Plan};
use crate::identity::ChangeId;
use crate::link::{Owner, Withdrawal};
use crate::persist::Durability;
use crate::quota::{By, Quota};

/// Why an operation on the contact store was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// No such contact, request or invitation.
    NotFound,
    /// The identity is blocked. Unblock it first.
    Blocked,
    /// The card is one of the local identity.
    OwnIdentity,
    /// A limit of `docs/RESOURCE_LIMITS.md` section 5 is reached, or the
    /// vault has no room for the change (section 14.4).
    Full,
    /// The credential or the endpoint is not the one the operation needs:
    /// not the pending successor for a confirmation, not the endpoint of the
    /// active credential for a dial confirmation.
    NotThatCredential,
    /// The session the operation came from no longer stands for the
    /// contact.
    Withdrawn,
    /// A card or a stored record is invalid.
    Protocol(ProtocolError),
    /// What is held of the identity refused the change: it is in conflict,
    /// abandoned, or a longer log of it was not kept, or the log or the
    /// credential does not fit what is held (`docs/PROTOCOL.md` section
    /// 11.6).
    Record(V1Error),
    /// The change could not be made durable.
    Commit(crate::persist::CommitError),
    /// The installation failed earlier and refuses every change.
    Failed,
    /// The session was admitted by another local identity, or by an
    /// earlier identity of the same keys.
    OtherIdentity,
    /// What arrived on a session was applied already: it counts once.
    AlreadyApplied,
    /// The local identity cannot do this now: it is restoring from a backup
    /// and signs nothing, it holds no recovery kit, or it is abandoned
    /// (`docs/PROTOCOL.md` sections 16.4 and 19.3).
    NotNow,
    /// The recovery kit given is not the one the head of the local
    /// identity's log commits to: of another state, or of another identity
    /// (`docs/IDENTITY_LIFECYCLE.md` sections 5.2 and 6.3).
    WrongKit,
    /// The recovery kit given is one an earlier key state of the local
    /// identity committed to: the event that left that state used it, and
    /// it signs nothing more (`docs/PROTOCOL.md` section 19.3).
    UsedKit,
    /// The identity was recovered on this device, contacts are pending,
    /// and nothing signed since the restore was shown: the operation would
    /// show the new state, and waits for the user's confirmation
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.3). Nothing changed.
    ConfirmationDue,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Blocked => f.write_str("identity is blocked"),
            Self::OwnIdentity => f.write_str("card of the local identity"),
            Self::Full => f.write_str("limit reached"),
            Self::NotThatCredential => f.write_str("not the credential this needs"),
            Self::Withdrawn => f.write_str("session withdrawn"),
            Self::Protocol(error) => write!(f, "{error}"),
            Self::Record(error) => write!(f, "{error}"),
            Self::Commit(error) => write!(f, "{error}"),
            Self::Failed => f.write_str("storage failed; restart needed"),
            Self::OtherIdentity => f.write_str("session of another local identity"),
            Self::AlreadyApplied => f.write_str("applied already"),
            Self::NotNow => f.write_str("not possible for this identity now"),
            Self::WrongKit => f.write_str("not the recovery kit of this identity"),
            Self::UsedKit => f.write_str("a recovery kit used already"),
            Self::ConfirmationDue => f.write_str("waits for the confirmation of the recovery"),
        }
    }
}

impl core::error::Error for StoreError {}

impl From<ProtocolError> for StoreError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<V1Error> for StoreError {
    fn from(error: V1Error) -> Self {
        Self::Record(error)
    }
}

impl From<crate::persist::CommitError> for StoreError {
    fn from(error: crate::persist::CommitError) -> Self {
        Self::Commit(error)
    }
}

/// A requested or accepted contact.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ContactRecord {
    /// Which contact this record is, of the contacts this store has made
    /// for any identity: a contact deleted and made again for the same
    /// identity is another one. What was started for one (an announcement)
    /// completes for it only.
    instance: u64,
    /// The durable identifier of the record, kept in the vault: what is
    /// bound to this contact beyond the process (its conversation, its
    /// queue) is bound to it, and to no other record of the identity.
    id: ContactId,
    kind: RecordKind,
    held: HeldIdentity,
    /// The endpoint the user confirmed for dialing (`docs/PROTOCOL.md`
    /// section 11.4, dialing). Kept apart from the credentials: confirming
    /// where to connect never changes which keys stand for the contact.
    dial: OnionServiceKey,
    verified: bool,
    alias: Option<DisplayName>,
    /// The local change of transport keys whose credential was sent to this
    /// contact on a confirmed session of the old keys. It counts only for
    /// that change.
    announced: Option<ChangeId>,
    /// The local change of transport keys whose new keys this contact
    /// confirmed a session with. It counts only for that change.
    promoted: Option<ChangeId>,
    /// What the record holds of a recovery of the local identity, kept in
    /// the vault: among it, whether the record was made while the identity
    /// was restored from a backup (it then holds only what this device gave
    /// it, so its admission of the backup's credential shows no head,
    /// `docs/PROTOCOL.md` section 19.3), and the head it showed.
    recovery: ContactRecovery,
}

/// Which step of a local change of transport keys a contact made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Progress {
    /// It was sent the new credential.
    Announced,
    /// It confirmed a session with the new keys.
    Promoted,
}

/// What the local identity holds about one remote identity.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Record {
    None,
    Declined,
    Blocked,
    Contact(Box<ContactRecord>),
}

impl Record {
    fn kind(&self) -> RecordKind {
        match self {
            Self::None => RecordKind::None,
            Self::Declined => RecordKind::Declined,
            Self::Blocked => RecordKind::Blocked,
            Self::Contact(contact) => contact.kind,
        }
    }

    /// Returns true if a session whose peer authenticated with `credential`
    /// stands for a requested or accepted contact.
    fn stands(&self, credential: &VerifiedCredential) -> bool {
        match self {
            Self::Contact(contact) => contact.held.stands(credential),
            Self::None | Self::Declined | Self::Blocked => false,
        }
    }

    /// What the record counts against the room of the vault.
    fn accounted(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Declined | Self::Blocked => LISTED_ACCOUNTED_LEN,
            Self::Contact(contact) => contact_accounted_len(&contact.held, contact.alias.as_ref()),
        }
    }
}

/// A session admitted as the contact's.
#[derive(Debug)]
struct Tracked {
    withdrawal: Withdrawal,
    credential: VerifiedCredential,
}

#[derive(Debug)]
struct Entry {
    record: Record,
    sessions: Vec<Tracked>,
    /// The last handshake with the active credential of the contact did
    /// not prove its keys: it is fetched again before it is dialed
    /// (`docs/PROTOCOL.md` section 4.4, initiator check 2). Not kept.
    refetch: bool,
}

impl Entry {
    const fn empty() -> Self {
        Self {
            record: Record::None,
            sessions: Vec::new(),
            refetch: false,
        }
    }

    /// Returns true if the session of `credential` and `withdrawal` stands
    /// for this very record: it was admitted as the contact's here (a
    /// session of an earlier record, made again since, is not tracked
    /// here), it was not withdrawn, its link has not ended (whether or not
    /// the record has forgotten it yet), and its credential still stands.
    fn stands_for(&self, credential: &VerifiedCredential, withdrawal: &Withdrawal) -> bool {
        !withdrawal.is_withdrawn()
            && !withdrawal.is_ended()
            && self
                .sessions
                .iter()
                .any(|session| session.withdrawal.same_link(withdrawal))
            && self.record.stands(credential)
    }

    /// Withdraws every session admitted as the contact's that no longer
    /// stands for it, and forgets those and the links that ended.
    fn reconcile(&mut self) {
        let record = &self.record;
        self.sessions.retain(|tracked| {
            if tracked.withdrawal.is_ended() {
                return false;
            }
            if record.stands(&tracked.credential) {
                return true;
            }
            tracked.withdrawal.withdraw();
            false
        });
    }

    fn is_empty(&self) -> bool {
        self.record == Record::None && self.sessions.is_empty()
    }
}

#[derive(Debug)]
struct Slot(Mutex<Entry>);

/// A new durable identifier for a contact record, from the random source.
fn new_contact_id() -> Result<ContactId, StoreError> {
    ContactId::generate()
        .map_err(|error| StoreError::Commit(crate::persist::CommitError::Storage(error)))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every change under these locks is made in one step that cannot
    // panic halfway, so a poisoned lock still guards a consistent state.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Counts that limit the store, kept beside the slots.
#[derive(Debug, Default)]
struct Counts {
    contacts: usize,
    blocked: usize,
    /// Declined identities, oldest first.
    declined: VecDeque<Identity>,
}

/// What a change a peer caused did to a contact's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kept {
    /// It was kept.
    Yes,
    /// A longer log did not fit: its head was marked as not kept, and
    /// the rest of the change was dropped.
    Marked,
    /// Nothing changed: the change did not fit.
    Refused,
}

/// What a card did when the user imported it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The identity had no record, or was declined: it is now a requested
    /// contact held by this card, whose credential is fetched before it is
    /// dialed.
    Created,
    /// The card states what is held or something older; nothing has to be
    /// fetched.
    Judged(CredentialChange),
    /// The card may be newer than what is held: it is kept, and judged once
    /// its credential has been fetched with it.
    ToFetch,
}

/// What a fetch did to a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchResult {
    /// The log was taken, and the credential did this.
    Fetched(LogChange, Option<CredentialChange>),
    /// The log goes further than the vault has room for: its head was
    /// recorded as not kept, and the contact opens no session until it
    /// holds it (`docs/RESOURCE_LIMITS.md` section 14.4).
    NotKept,
}

/// What an EndpointUpdate or a LogPage did to a contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Announced {
    /// What the page did to the log held.
    pub log: Option<LogChange>,
    /// What the credential of an EndpointUpdate did.
    pub credential: Option<CredentialChange>,
    /// The page goes further than the log held from a later event than its
    /// last: a LogRequest for the events from this sequence number is due
    /// (`docs/PROTOCOL.md` section 17.3).
    pub ask: Option<u64>,
    /// The log did not fit and was not kept.
    pub not_kept: bool,
}

/// What the store holds about one remote identity, for a front end or a
/// test. A copy; it changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactView {
    /// The kind of record.
    pub kind: RecordKind,
    /// For a contact: what is held of the identity.
    pub held: Option<HeldIdentity>,
    /// For a contact: the endpoint confirmed for dialing.
    pub dial: Option<OnionServiceKey>,
    /// The fingerprint was verified out of band.
    pub verified: bool,
    /// The local alias.
    pub alias: Option<DisplayName>,
    /// The credential of the local change of transport keys in progress was
    /// announced to this contact. What was announced in an earlier change
    /// does not count.
    pub successor_announced: bool,
    /// This contact confirmed a session with the new keys of the local
    /// change in progress.
    pub successor_promoted: bool,
    /// Sessions admitted as the contact's that are still open.
    pub sessions: usize,
}

/// The contact store of one local identity.
pub(crate) struct ContactStore {
    local: Identity,
    slots: Mutex<HashMap<Identity, Arc<Slot>>>,
    counts: Mutex<Counts>,
    durability: Arc<Durability>,
    quota: Arc<Quota>,
    /// The local identity was deleted: the store refuses everything.
    closed: AtomicBool,
    /// What the withdrawal of every session this store admits is bound
    /// to, so that the store applies what arrives on its own sessions
    /// only. One per store: a store made again for the same identity has
    /// another.
    owner: Arc<Owner>,
    /// The number of the next contact record this store makes.
    instances: AtomicU64,
    /// The local identity was restored from a backup and has not finished
    /// its recovery: a record made now is made since the restore.
    restored: AtomicBool,
    /// The contacts added and removed since the last backup saved from
    /// this device, for its marks (`docs/STAGE4_1_RECOVERY.md` section 10).
    since_backup: Mutex<(u32, u32)>,
    /// Steps a test runs at named points, with the identity of the slot
    /// at hand, until one returns true: to place another operation exactly
    /// there.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    hooks: Mutex<HashMap<&'static str, Box<dyn FnMut(&Identity) -> bool + Send>>>,
}

impl fmt::Debug for ContactStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactStore").finish_non_exhaustive()
    }
}

impl ContactStore {
    pub(crate) fn new(local: Identity, durability: Arc<Durability>, quota: Arc<Quota>) -> Self {
        Self {
            local,
            slots: Mutex::new(HashMap::new()),
            counts: Mutex::new(Counts::default()),
            durability,
            quota,
            closed: AtomicBool::new(false),
            instances: AtomicU64::new(0),
            restored: AtomicBool::new(false),
            since_backup: Mutex::new((0, 0)),
            owner: Arc::new(Owner),
            #[cfg(test)]
            hooks: Mutex::new(HashMap::new()),
        }
    }

    /// Runs the step a test placed at `point`. It is taken out while it
    /// runs, so that it may call the store, and put back unless it is done.
    #[cfg(test)]
    fn run_hook(&self, point: &'static str, identity: &Identity) {
        let step = lock(&self.hooks).remove(point);
        if let Some(mut step) = step {
            if !step(identity) {
                lock(&self.hooks).insert(point, step);
            }
        }
    }

    /// A number for a new contact record.
    fn next_instance(&self) -> u64 {
        self.instances.fetch_add(1, Ordering::SeqCst)
    }

    /// The durable identifier of the contact record `identity` has now, if
    /// it is a requested or accepted contact.
    pub(crate) fn contact_id(&self, identity: &Identity) -> Option<ContactId> {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => Some(contact.id),
            _ => None,
        })
    }

    /// The durable identifier of the contact record that the session of
    /// `credential` and `withdrawal` stands for: read under the lock of the
    /// contact, in the step that finds the session admitted as that very
    /// record's, not withdrawn, its link not ended and its credential still
    /// standing. `None` for any other session.
    pub(crate) fn standing_contact(
        &self,
        credential: &VerifiedCredential,
        withdrawal: &Withdrawal,
    ) -> Option<ContactId> {
        self.with_entry(credential.identity(), false, |entry| {
            let entry = entry?;
            if !entry.stands_for(credential, withdrawal) {
                return None;
            }
            match &entry.record {
                Record::Contact(contact) => Some(contact.id),
                Record::None | Record::Declined | Record::Blocked => None,
            }
        })
    }

    /// Every requested or accepted contact, with the durable identifier of
    /// its record.
    pub(crate) fn contact_ids(&self) -> Vec<(ContactId, Identity)> {
        let slots = lock(&self.slots);
        let mut records = Vec::new();
        for (identity, slot) in slots.iter() {
            if let Record::Contact(contact) = &lock(&slot.0).record {
                records.push((contact.id, *identity));
            }
        }
        records
    }

    /// Which contact the record of `identity` is now, if it is one.
    pub(crate) fn contact_instance(&self, identity: &Identity) -> Option<u64> {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => Some(contact.instance),
            _ => None,
        })
    }

    /// Whether records made from now on are made since a restore of the
    /// local identity: while it restores.
    pub(crate) fn set_restored(&self, restored: bool) {
        self.restored.store(restored, Ordering::SeqCst);
    }

    /// What a record made now holds of a recovery.
    fn new_recovery(&self) -> ContactRecovery {
        ContactRecovery {
            since_restore: self.restored.load(Ordering::SeqCst),
            ..ContactRecovery::default()
        }
    }

    /// Every record held now is one of the backup the local identity was
    /// restored from, and none showed it a head yet: the user says that it
    /// was restored (`mark_restoring`), or the restore begins again.
    pub(crate) fn all_of_the_backup(&self) {
        for slot in lock(&self.slots).values() {
            if let Record::Contact(contact) = &mut lock(&slot.0).record {
                contact.recovery.since_restore = false;
                contact.recovery.shown = None;
            }
        }
    }

    /// The heads shown while the local identity restored are forgotten:
    /// it rotated. The records made since the restore stay marked while its
    /// earlier contacts are told of the recovery: a drop restores again.
    pub(crate) fn forget_heads(&self) {
        for slot in lock(&self.slots).values() {
            if let Record::Contact(contact) = &mut lock(&slot.0).record {
                contact.recovery.shown = None;
            }
        }
    }

    /// The restore is over: no record is made since it any more, and the
    /// heads shown are forgotten.
    pub(crate) fn end_restore(&self) {
        self.set_restored(false);
        for slot in lock(&self.slots).values() {
            if let Record::Contact(contact) = &mut lock(&slot.0).record {
                contact.recovery.since_restore = false;
                contact.recovery.shown = None;
            }
        }
    }

    /// Returns true if `identity` is a contact of the backup the local
    /// identity was restored from: a contact whose record was not made
    /// since the restore.
    pub(crate) fn of_the_backup(&self, identity: &Identity) -> bool {
        let slot = lock(&self.slots).get(identity).cloned();
        slot.is_some_and(|slot| {
            matches!(&lock(&slot.0).record, Record::Contact(contact) if !contact.recovery.since_restore)
        })
    }

    /// Records on the contact of `identity`, if it has a record, that it
    /// showed the restoring local identity a log of `count` events, by its
    /// pages or by its admission. Returns true if the record changed: a
    /// head is kept only if it is further than the one held.
    pub(crate) fn record_head(&self, identity: &Identity, count: u64, by_pages: bool) -> bool {
        let slot = lock(&self.slots).get(identity).cloned();
        let Some(slot) = slot else {
            return false;
        };
        let mut entry = lock(&slot.0);
        let Record::Contact(contact) = &mut entry.record else {
            return false;
        };
        if contact
            .recovery
            .shown
            .is_some_and(|shown| shown.count >= count)
        {
            return false;
        }
        contact.recovery.shown = Some(ShownHead { count, by_pages });
        true
    }

    /// Makes every requested or accepted contact pending: the local
    /// identity rotated at the end of a recovery on this device, and none of
    /// them was shown the rotation (`docs/PROTOCOL.md` section 19.3).
    /// Returns how many there are. The caller holds the keys of the
    /// identity, and writes the vault.
    pub(crate) fn mark_all_pending(&self) -> usize {
        let mut marked = 0_usize;
        for slot in lock(&self.slots).values() {
            if let Record::Contact(contact) = &mut lock(&slot.0).record {
                contact.recovery.pending = true;
                contact.recovery.earlier = true;
                marked = marked.saturating_add(1);
            }
        }
        marked
    }

    /// Makes the contact `identity` pending again: a contact deleted or
    /// blocked while it was pending, added again while another is
    /// (`docs/STAGE4_1_RECOVERY.md` section 11.2, transition R). Returns
    /// true if its record took the mark.
    pub(crate) fn mark_pending(&self, identity: &Identity) -> bool {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => {
                contact.recovery.pending = true;
                contact.recovery.earlier = true;
                true
            }
            _ => false,
        })
    }

    /// Returns true if the contact `identity` is pending.
    pub(crate) fn is_pending(&self, identity: &Identity) -> bool {
        let slot = lock(&self.slots).get(identity).cloned();
        slot.is_some_and(|slot| {
            matches!(&lock(&slot.0).record, Record::Contact(contact) if contact.recovery.pending)
        })
    }

    /// Returns true if the contact `identity` was held when the local
    /// identity rotated at the end of a recovery, or was made pending again
    /// since: pending, or told.
    pub(crate) fn is_earlier(&self, identity: &Identity) -> bool {
        let slot = lock(&self.slots).get(identity).cloned();
        slot.is_some_and(|slot| {
            matches!(&lock(&slot.0).record, Record::Contact(contact) if contact.recovery.earlier)
        })
    }

    /// The pending contacts.
    pub(crate) fn pending(&self) -> Vec<Identity> {
        lock(&self.slots)
            .iter()
            .filter(|(_, slot)| {
                matches!(&lock(&slot.0).record, Record::Contact(contact) if contact.recovery.pending)
            })
            .map(|(identity, _)| *identity)
            .collect()
    }

    /// The earlier contacts of a recovery: held when the identity rotated,
    /// or made pending again, each with whether it is still pending.
    pub(crate) fn earlier(&self) -> Vec<(Identity, bool)> {
        lock(&self.slots)
            .iter()
            .filter_map(|(identity, slot)| match &lock(&slot.0).record {
                Record::Contact(contact) if contact.recovery.earlier => {
                    Some((*identity, contact.recovery.pending))
                }
                _ => None,
            })
            .collect()
    }

    /// The contacts told of the recovery: held when the identity rotated,
    /// or made pending again, and no longer pending.
    pub(crate) fn told(&self) -> usize {
        lock(&self.slots)
            .values()
            .filter(|slot| {
                matches!(
                    &lock(&slot.0).record,
                    Record::Contact(contact) if contact.recovery.earlier && !contact.recovery.pending
                )
            })
            .count()
    }

    /// Ends the pending mark of `identity`. Returns true if its record
    /// changed. The caller holds the keys of the identity, and writes the
    /// vault.
    pub(crate) fn end_pending(&self, identity: &Identity) -> bool {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) if contact.recovery.pending => {
                contact.recovery.pending = false;
                true
            }
            _ => false,
        })
    }

    /// The recovery is over: no contact is pending or told any more. The
    /// caller holds the keys of the identity, and writes the vault.
    pub(crate) fn end_recovery(&self) {
        for slot in lock(&self.slots).values() {
            if let Record::Contact(contact) = &mut lock(&slot.0).record {
                contact.recovery.pending = false;
                contact.recovery.earlier = false;
            }
        }
    }

    /// The heads the contacts showed the restoring local identity.
    pub(crate) fn heads_shown(&self) -> Vec<(Identity, u64)> {
        lock(&self.slots)
            .iter()
            .filter_map(|(identity, slot)| match &lock(&slot.0).record {
                Record::Contact(contact) => {
                    contact.recovery.shown.map(|shown| (*identity, shown.count))
                }
                _ => None,
            })
            .collect()
    }

    /// Records that the credential of the local change `change` was sent to
    /// the contact `instance` on the session of `credential` and
    /// `withdrawal`, if all of them still hold: the record of the identity
    /// is that very contact, and the session was admitted as its own and
    /// still stands for it. Returns the generation the mark depends on, or
    /// `None` if it was not made: a completion for a contact that was
    /// deleted, blocked or made again, or on a session withdrawn meanwhile,
    /// counts for nothing. The caller holds the keys of the identity, with
    /// `change` in progress.
    pub(crate) fn mark_announced_on(
        &self,
        credential: &VerifiedCredential,
        withdrawal: &Withdrawal,
        instance: u64,
        change: ChangeId,
    ) -> Result<Option<u64>, StoreError> {
        self.mark_on(
            credential,
            withdrawal,
            Some(instance),
            change,
            Progress::Announced,
        )
    }

    /// Records that the contact confirmed the new keys of `change` on the
    /// session of `credential` and `withdrawal`, made with those keys, if
    /// the session was admitted as the own of the contact the record of the
    /// identity is now and still stands for it. Returns `None` if the mark
    /// was not made. The caller holds the keys of the identity, with
    /// `change` in progress.
    pub(crate) fn mark_promoted_on(
        &self,
        credential: &VerifiedCredential,
        withdrawal: &Withdrawal,
        change: ChangeId,
    ) -> Result<Option<u64>, StoreError> {
        self.mark_on(credential, withdrawal, None, change, Progress::Promoted)
    }

    /// Marks `progress` of `change` at the contact `instance` (any, if
    /// `None`) while the session of `credential` and `withdrawal` stands
    /// for it.
    fn mark_on(
        &self,
        credential: &VerifiedCredential,
        withdrawal: &Withdrawal,
        instance: Option<u64>,
        change: ChangeId,
        progress: Progress,
    ) -> Result<Option<u64>, StoreError> {
        self.check_failed()?;
        Ok(self.with_entry(credential.identity(), false, |entry| {
            let entry = entry?;
            let stands = entry.stands_for(credential, withdrawal);
            let Record::Contact(contact) = &mut entry.record else {
                return None;
            };
            if instance.is_some_and(|instance| contact.instance != instance) || !stands {
                return None;
            }
            let mark = match progress {
                Progress::Announced => &mut contact.announced,
                Progress::Promoted => &mut contact.promoted,
            };
            if *mark != Some(change) {
                *mark = Some(change);
                self.durability.bump();
            }
            Some(self.depends())
        }))
    }

    /// The contacts added and removed since the last backup saved from
    /// this device.
    pub(crate) fn since_backup(&self) -> (u32, u32) {
        *lock(&self.since_backup)
    }

    /// A backup was saved that holds `added` and `removed` of the changes
    /// counted: those made since are counted still.
    pub(crate) fn backup_saved(&self, added: u32, removed: u32) {
        let mut since = lock(&self.since_backup);
        since.0 = since.0.saturating_sub(added);
        since.1 = since.1.saturating_sub(removed);
    }

    /// The changes counted since the last backup, as the vault kept them.
    pub(crate) fn set_since_backup(&self, added: u32, removed: u32) {
        *lock(&self.since_backup) = (added, removed);
    }

    /// Returns true if this store admitted the session of `withdrawal`.
    pub(crate) fn admitted(&self, withdrawal: &Withdrawal) -> bool {
        withdrawal.admitted_by(&self.owner)
    }

    /// Rebuilds a store from the vault. The records were verified when the
    /// payload was read; the room they take was counted then.
    pub(crate) fn load(
        local: Identity,
        durability: Arc<Durability>,
        quota: Arc<Quota>,
        change: Option<ChangeId>,
        contacts: Vec<StoredContact>,
        blocked: &[Identity],
        declined: &[Identity],
    ) -> Result<Self, StoreError> {
        let store = Self::new(local, durability, quota);
        {
            let mut slots = lock(&store.slots);
            let mut counts = lock(&store.counts);
            let mut insert = |identity: Identity, record: Record| {
                if identity == local || slots.contains_key(&identity) {
                    return Err(StoreError::Protocol(ProtocolError::InvalidValue));
                }
                slots.insert(
                    identity,
                    Arc::new(Slot(Mutex::new(Entry {
                        record,
                        ..Entry::empty()
                    }))),
                );
                Ok(())
            };
            for stored in contacts {
                let identity = *stored.held.identity();
                insert(
                    identity,
                    Record::Contact(Box::new(ContactRecord {
                        instance: store.next_instance(),
                        id: stored.id,
                        kind: stored.kind,
                        held: stored.held,
                        dial: stored.dial,
                        verified: stored.verified,
                        alias: stored.alias,
                        // The marks stored are those of the change stored
                        // with them, read back with it.
                        announced: change.filter(|_| stored.announced),
                        promoted: change.filter(|_| stored.promoted),
                        recovery: stored.recovery,
                    })),
                )?;
                counts.contacts = counts.contacts.saturating_add(1);
            }
            for identity in blocked {
                insert(*identity, Record::Blocked)?;
                counts.blocked = counts.blocked.saturating_add(1);
            }
            for identity in declined {
                insert(*identity, Record::Declined)?;
                counts.declined.push_back(*identity);
            }
        }
        Ok(store)
    }

    fn check_failed(&self) -> Result<(), StoreError> {
        if self.durability.is_failed() || self.is_closed() {
            Err(StoreError::Failed)
        } else {
            Ok(())
        }
    }

    /// Returns true once the local identity was deleted.
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// Closes the store of a local identity that is being deleted: from
    /// now on it refuses every operation and admission, and every session
    /// it admitted as a contact's is withdrawn. The flag is set before the
    /// sessions are withdrawn, so an operation that passed its check
    /// earlier and admits afterwards is refused when it waits for
    /// durability (`LocalIdentity::wait_durable`). The room its records
    /// took is given back.
    pub(crate) fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let slots = lock(&self.slots);
        let held: usize = slots
            .values()
            .map(|slot| lock(&slot.0).record.accounted())
            .fold(0, usize::saturating_add);
        drop(slots);
        self.quota.change(held, 0, By::User);
        self.withdraw_all();
    }

    /// Runs `operation` on the entry of `identity` under its lock. Without
    /// a slot, `operation` gets `None`, under the lock of the map, unless
    /// `create` is true; then an empty slot is made first. A slot whose
    /// record is left empty, with no session, is taken out afterwards.
    fn with_entry<R>(
        &self,
        identity: &Identity,
        create: bool,
        operation: impl FnOnce(Option<&mut Entry>) -> R,
    ) -> R {
        let mut slots = lock(&self.slots);
        let slot = match slots.get(identity) {
            Some(slot) => slot.clone(),
            None if create => {
                let slot = Arc::new(Slot(Mutex::new(Entry::empty())));
                slots.insert(*identity, slot.clone());
                slot
            }
            None => return operation(None),
        };
        let mut entry = lock(&slot.0);
        drop(slots);
        let result = operation(Some(&mut entry));
        let empty = entry.is_empty();
        drop(entry);
        if empty {
            let mut slots = lock(&self.slots);
            if slots
                .get(identity)
                .is_some_and(|held| Arc::ptr_eq(held, &slot))
            {
                let entry = lock(&slot.0);
                if entry.is_empty() {
                    drop(entry);
                    slots.remove(identity);
                }
            }
        }
        result
    }

    /// The generation a decision made now depends on.
    fn depends(&self) -> u64 {
        self.durability.applied()
    }

    /// Replaces `record` with `next` if the room of the vault allows a
    /// change `by` to: what the records count changes in the same step.
    /// Returns false, and changes nothing, if it does not.
    fn replace_record(&self, record: &mut Record, next: Record, by: By) -> bool {
        self.replace_keeping(record, next, 0, by)
    }

    /// [`Self::replace_record`], with `kept` bytes counted besides `next`
    /// in the same step: what the identity keeps of the record it removes.
    fn replace_keeping(&self, record: &mut Record, next: Record, kept: usize, by: By) -> bool {
        let after = next.accounted().saturating_add(kept);
        if !self.quota.change(record.accounted(), after, by) {
            return false;
        }
        *record = next;
        true
    }

    /// Makes a change a peer caused to what is held of a contact on a
    /// copy, and keeps it if it fits: the log within the quota of a contact,
    /// the record within the room a peer may use. A log that went further
    /// than the log held and does not fit is not kept: the record keeps its
    /// head as not kept, inside the room it was given, and nothing else of
    /// the change. A change that grew nothing but the credentials and does
    /// not fit is dropped whole.
    fn peer_change<T>(
        &self,
        contact: &mut ContactRecord,
        change: impl FnOnce(&mut HeldIdentity) -> T,
    ) -> (T, Kept) {
        let mut next = contact.held.clone();
        let result = change(&mut next);
        let before = contact_accounted_len(&contact.held, contact.alias.as_ref());
        let after = contact_accounted_len(&next, contact.alias.as_ref());
        let fits = next
            .log()
            .is_none_or(|log| log.count() <= MAX_STORED_EVENTS_PER_CONTACT);
        if fits && self.quota.change(before, after, By::Peer) {
            contact.held = next;
            return (result, Kept::Yes);
        }
        let held = contact.held.log().map_or(0, KeyLog::count);
        match next.log().filter(|log| log.count() > held) {
            Some(longer) => {
                // The mark takes the room every contact counts for it.
                let marked = contact.held.mark_not_kept(longer).is_ok();
                (result, if marked { Kept::Marked } else { Kept::Refused })
            }
            None => (result, Kept::Refused),
        }
    }

    /// What follows a change of an entry in the same step: the generation
    /// if the record changed, and the withdrawal of every session that no
    /// longer stands.
    fn changed(&self, entry: &mut Entry, before: &Record) {
        if entry.record != *before {
            // A contact added or removed is counted for the marks of the
            // last backup before the change is stamped.
            let was = matches!(before, Record::Contact(_));
            let is = matches!(entry.record, Record::Contact(_));
            if was != is {
                let mut since = lock(&self.since_backup);
                if is {
                    since.0 = since.0.saturating_add(1);
                } else {
                    since.1 = since.1.saturating_add(1);
                }
            }
            self.durability.bump();
        }
        entry.reconcile();
    }

    /// What is held of `identity` now, for the pages of its log that an
    /// inbound connection is about to bring.
    pub(crate) fn record_view(&self, identity: &Identity) -> RecordView {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => PeerRecord::Accepted(&mut contact.held).view(),
            _ => PeerRecord::None.view(),
        })
    }

    /// Records what the pages of an initiator proved about `identity`, at
    /// once: whatever becomes of the connection, a second history marks the
    /// record in conflict and an abandonment ends it (section 4.7). Nothing
    /// is kept of an identity that is not held. Returns the generation it
    /// depends on.
    pub(crate) fn record_finding(&self, identity: &Identity, finding: &Finding) -> u64 {
        self.with_entry(identity, false, |entry| {
            let Some(entry) = entry else {
                return self.depends();
            };
            let before = entry.record.clone();
            if let Record::Contact(contact) = &mut entry.record {
                match finding {
                    Finding::Conflict(evidence) => {
                        // Inside the room the contact counts.
                        let _ = contact.held.mark_conflict(evidence);
                    }
                    Finding::Abandoned(log) => {
                        let _ = self.peer_change(contact, |held| held.take_log(log));
                    }
                }
            }
            self.changed(entry, &before);
            self.depends()
        })
    }

    /// Admits the initiator of an inbound session: the record of its
    /// identity as it is now, its log and the credential it authenticated
    /// with, one step. A session admitted as a contact's is tracked with
    /// its withdrawal. Returns the admission and the generation it depends
    /// on. A log or a credential that the vault has no room for opens no
    /// session.
    pub(crate) fn admit_inbound(
        &self,
        peer: InboundPeer,
        withdrawal: &Withdrawal,
        now: Instant,
    ) -> Result<(InboundAdmission, u64), SessionError> {
        self.check_failed().map_err(|_| SessionError::Internal)?;
        withdrawal.bind(&self.owner);
        let identity = *peer.credential().identity();
        let credential = peer.credential().clone();
        let admitted = self.with_entry(&identity, false, |entry| {
            let Some(entry) = entry else {
                return peer.admit(PeerRecord::None, now);
            };
            let before = entry.record.clone();
            let admitted = match &mut entry.record {
                Record::None => peer.admit(PeerRecord::None, now),
                Record::Declined => peer.admit(PeerRecord::Declined, now),
                Record::Blocked => peer.admit(PeerRecord::Blocked, now),
                Record::Contact(contact) => {
                    let kind = contact.kind;
                    let (admitted, kept) =
                        self.peer_change(contact, |held| peer.admit(record_of(kind, held), now));
                    match kept {
                        Kept::Yes => admitted,
                        // The session is dropped unused: nothing was sent.
                        // A change that did not fit at all opens no session
                        // either, as when its log was not kept.
                        Kept::Marked | Kept::Refused => {
                            admitted.map(|_| InboundAdmission::Ended(Ended::NotKept))
                        }
                    }
                }
            };
            if let Ok(InboundAdmission::Admitted { admission, .. }) = &admitted {
                if admission.standing.is_contact() && entry.record.stands(&credential) {
                    entry.sessions.push(Tracked {
                        withdrawal: withdrawal.clone(),
                        credential: credential.clone(),
                    });
                }
            }
            self.changed(entry, &before);
            admitted
        })?;
        Ok((admitted, self.depends()))
    }

    /// Admits the responder of an outbound session the same way. Message
    /// 3 is in the result only if the responder may learn the local
    /// identity.
    pub(crate) fn admit_outbound<'k>(
        &self,
        peer: OutboundPeer<'k>,
        withdrawal: &Withdrawal,
    ) -> Result<(OutboundAdmission<'k>, u64), SessionError> {
        self.check_failed().map_err(|_| SessionError::Internal)?;
        withdrawal.bind(&self.owner);
        let credential = peer.credential().clone();
        let identity = *credential.identity();
        let admitted = self.with_entry(&identity, false, |entry| {
            let Some(entry) = entry else {
                return peer.admit(PeerRecord::None);
            };
            let before = entry.record.clone();
            let admitted = match &mut entry.record {
                Record::None => peer.admit(PeerRecord::None),
                Record::Declined => peer.admit(PeerRecord::Declined),
                Record::Blocked => peer.admit(PeerRecord::Blocked),
                Record::Contact(contact) => {
                    let kind = contact.kind;
                    let (admitted, kept) =
                        self.peer_change(contact, |held| peer.admit(record_of(kind, held)));
                    match kept {
                        Kept::Yes => admitted,
                        Kept::Marked | Kept::Refused => {
                            admitted.map(|_| OutboundAdmission::Ended(Ended::NotKept))
                        }
                    }
                }
            };
            if let Ok(OutboundAdmission::Granted { admission, .. }) = &admitted {
                if admission.standing.is_contact() && entry.record.stands(&credential) {
                    entry.sessions.push(Tracked {
                        withdrawal: withdrawal.clone(),
                        credential: credential.clone(),
                    });
                }
            }
            self.changed(entry, &before);
            admitted
        })?;
        Ok((admitted, self.depends()))
    }

    /// What to do to reach `identity`: `None` unless it is a requested or
    /// accepted contact.
    pub(crate) fn plan(&self, identity: &Identity) -> Option<Plan> {
        self.with_entry(identity, false, |entry| {
            let entry = entry?;
            let refetch = entry.refetch;
            match &entry.record {
                Record::Contact(contact) => {
                    Some(dialplan::plan(&contact.held, &contact.dial, refetch))
                }
                Record::None | Record::Declined | Record::Blocked => None,
            }
        })
    }

    /// The handshake with `credential` did not prove its keys (section 4.4,
    /// initiator check 2): if it is still the active credential of the
    /// contact, it is fetched again before it is dialed.
    pub(crate) fn mark_refetch(&self, credential: &VerifiedCredential) {
        self.with_entry(credential.identity(), false, |entry| {
            if let Some(entry) = entry {
                if let Record::Contact(contact) = &entry.record {
                    let active = contact.held.credentials().active().credential();
                    if active.is_some_and(|active| active == credential) {
                        entry.refetch = true;
                    }
                }
            }
        });
    }

    /// Returns true if `credential` states the active transport keys of its
    /// contact.
    pub(crate) fn is_active(&self, credential: &VerifiedCredential) -> bool {
        self.with_entry(credential.identity(), false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => contact
                .held
                .credentials()
                .active()
                .credential()
                .is_some_and(|active| {
                    active.transport_commitment() == credential.transport_commitment()
                }),
            _ => false,
        })
    }

    /// The log a fetch for `identity` starts from: the log held, if any.
    pub(crate) fn held_log(&self, identity: &Identity) -> Option<KeyLog> {
        self.with_entry(identity, false, |entry| match entry {
            Some(Entry {
                record: Record::Contact(contact),
                ..
            }) => contact.held.log().cloned(),
            _ => None,
        })
    }

    /// A fetch with `card` ended with the whole log of the identity and its
    /// credential (section 18.4): both are judged with the record as it is
    /// now. A card the user imported and that waits for this fetch is
    /// confirmed for dialing by it when its credential becomes the active
    /// one.
    pub(crate) fn fetched(&self, fetched: &Fetched) -> Result<(FetchResult, u64), StoreError> {
        self.check_failed()?;
        let card = fetched.card();
        self.with_entry(card.identity(), false, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            let before = entry.record.clone();
            let Record::Contact(contact) = &mut entry.record else {
                return Err(StoreError::NotFound);
            };
            let holding = holding_of(contact.kind);
            let import = contact.held.imported_card() == Some(card)
                || matches!(contact.held.credentials().active(),
                    ActiveCredential::Card(held) if **held == *card);
            let (result, kept) = self.peer_change(contact, |held| {
                held.fetched(holding, card, fetched.log(), Some(fetched.credential()))
            });
            let result = match kept {
                Kept::Yes => {
                    let (log, change) = result?;
                    if import
                        && matches!(
                            change,
                            Some(CredentialChange::Advanced | CredentialChange::Unchanged)
                        )
                    {
                        contact.dial = *fetched.credential().endpoint();
                    }
                    FetchResult::Fetched(log, change)
                }
                Kept::Marked => FetchResult::NotKept,
                Kept::Refused => {
                    result?;
                    return Err(StoreError::Full);
                }
            };
            entry.refetch = false;
            self.changed(entry, &before);
            Ok((result, self.depends()))
        })
    }

    /// A fetch for `identity` ended with a log and no credential: the
    /// identity is abandoned (`abandoned`), or a connection carried what it
    /// could and the next one goes on from `log` (section 17.4). What it
    /// proved is kept; a first contact keeps nothing of an identity that
    /// ended.
    pub(crate) fn fetch_progress(&self, identity: &Identity, log: &KeyLog, abandoned: bool) -> u64 {
        self.with_entry(identity, false, |entry| {
            let Some(entry) = entry else {
                return self.depends();
            };
            let before = entry.record.clone();
            if let Record::Contact(contact) = &mut entry.record {
                if !(abandoned && contact.held.log().is_none()) {
                    let _ = self.peer_change(contact, |held| held.keep_progress(log));
                }
            }
            self.changed(entry, &before);
            self.depends()
        })
    }

    /// A fetch for `identity` showed that it signed two histories.
    pub(crate) fn fetch_conflict(
        &self,
        identity: &Identity,
        evidence: &monolith_identity::v1::SecondHistory,
    ) -> u64 {
        self.record_finding(identity, &Finding::Conflict(evidence.clone()))
    }

    /// The user imported `card`. For an identity without a record, or a
    /// declined one, it makes a requested contact held by the card, whose
    /// endpoint it confirms for dialing. For a contact the card is judged
    /// by `HeldIdentity::import`: for a requested contact it is the user's
    /// choice of the card to use, for an accepted one never a change of
    /// keys; a card that may be newer is kept until its credential is
    /// fetched.
    pub(crate) fn import(&self, card: &Card) -> Result<(ImportOutcome, u64), StoreError> {
        self.check_failed()?;
        if card.identity() == &self.local {
            return Err(StoreError::OwnIdentity);
        }
        // Drawn before the lock: used only if a record is made.
        let id = new_contact_id()?;
        self.with_entry(card.identity(), true, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            let before = entry.record.clone();
            let outcome = match &mut entry.record {
                Record::Blocked => return Err(StoreError::Blocked),
                Record::Contact(contact) => {
                    let replaced = matches!(
                        contact.held.credentials().active(),
                        ActiveCredential::Card(_)
                    );
                    let mut next = contact.held.clone();
                    let imported = next.import(card, holding_of(contact.kind))?;
                    let after = contact_accounted_len(&next, contact.alias.as_ref());
                    let counted = contact_accounted_len(&contact.held, contact.alias.as_ref());
                    if !self.quota.change(counted, after, By::Peer) {
                        return Err(StoreError::Full);
                    }
                    contact.held = next;
                    match imported {
                        CardImport::Judged(change) => ImportOutcome::Judged(change),
                        CardImport::ToFetch => {
                            // A card that took the place of one whose
                            // credential never arrived is the one dialed.
                            if replaced {
                                contact.dial = *card.endpoint();
                            }
                            ImportOutcome::ToFetch
                        }
                    }
                }
                Record::None | Record::Declined => {
                    let declined = entry.record == Record::Declined;
                    let mut counts = lock(&self.counts);
                    if counts.contacts >= MAX_CONTACTS {
                        return Err(StoreError::Full);
                    }
                    let next = Record::Contact(Box::new(ContactRecord {
                        instance: self.next_instance(),
                        id,
                        kind: RecordKind::Requested,
                        held: HeldIdentity::of_card(card),
                        dial: *card.endpoint(),
                        verified: false,
                        alias: None,
                        announced: None,
                        promoted: None,
                        recovery: self.new_recovery(),
                    }));
                    if !self.replace_record(&mut entry.record, next, By::Peer) {
                        return Err(StoreError::Full);
                    }
                    counts.contacts = counts.contacts.saturating_add(1);
                    if declined {
                        counts.declined.retain(|held| held != card.identity());
                    }
                    ImportOutcome::Created
                }
            };
            entry.refetch = false;
            self.changed(entry, &before);
            Ok((outcome, self.depends()))
        })
    }

    /// The user confirmed `credential`, shown as the pending successor of
    /// the contact: it takes over, the previous keys are retired, their
    /// sessions are withdrawn, and its endpoint is confirmed for dialing.
    pub(crate) fn confirm_pending(
        &self,
        credential: &VerifiedCredential,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(credential.identity(), false, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            let before = entry.record.clone();
            let Record::Contact(contact) = &mut entry.record else {
                return Err(StoreError::NotFound);
            };
            if contact.held.credentials().pending_successor() != Some(credential) {
                return Err(StoreError::NotThatCredential);
            }
            let mut next = contact.held.clone();
            next.confirm(credential)?;
            let counted = contact_accounted_len(&contact.held, contact.alias.as_ref());
            let after = contact_accounted_len(&next, contact.alias.as_ref());
            if !self.quota.change(counted, after, By::User) {
                return Err(StoreError::Full);
            }
            contact.held = next;
            contact.dial = *credential.endpoint();
            self.changed(entry, &before);
            Ok(self.depends())
        })
    }

    /// The user confirmed `endpoint` for dialing `identity`. It has to be
    /// the endpoint of the active credential of the contact: confirming
    /// where to connect never changes which keys stand for it.
    pub(crate) fn confirm_dial(
        &self,
        identity: &Identity,
        endpoint: &OnionServiceKey,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let Some(Entry {
                record: Record::Contact(contact),
                ..
            }) = entry
            else {
                return Err(StoreError::NotFound);
            };
            if contact.held.credentials().active().endpoint() != endpoint {
                return Err(StoreError::NotThatCredential);
            }
            if contact.dial != *endpoint {
                contact.dial = *endpoint;
                self.durability.bump();
            }
            Ok(self.depends())
        })
    }

    /// Blocks `identity`: whatever it was, it is blocked now, and every
    /// session admitted as its contact's is withdrawn in the same step.
    /// `kept` bytes are counted in the same step, if the record was a
    /// contact's: the digest the identity keeps of a pending contact
    /// (`docs/STAGE4_1_RECOVERY.md` section 11.2), or none. A contact
    /// record frees more than a digest takes, so this never fails for want
    /// of room where a block without one would not.
    pub(crate) fn block_keeping(
        &self,
        identity: &Identity,
        kept: usize,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        if identity == &self.local {
            return Err(StoreError::OwnIdentity);
        }
        self.with_entry(identity, true, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            if entry.record == Record::Blocked {
                return Ok(self.depends());
            }
            let before = entry.record.clone();
            let mut counts = lock(&self.counts);
            if counts.blocked >= MAX_BLOCKED_IDENTITIES {
                return Err(StoreError::Full);
            }
            let kept = if matches!(before, Record::Contact(_)) {
                kept
            } else {
                0
            };
            if !self.replace_keeping(&mut entry.record, Record::Blocked, kept, By::User) {
                return Err(StoreError::Full);
            }
            counts.blocked = counts.blocked.saturating_add(1);
            match before {
                Record::Contact(_) => counts.contacts = counts.contacts.saturating_sub(1),
                Record::Declined => counts.declined.retain(|held| held != identity),
                Record::None | Record::Blocked => {}
            }
            drop(counts);
            entry.refetch = false;
            self.changed(entry, &before);
            Ok(self.depends())
        })
    }

    /// Unblocks `identity`: it has no record afterwards.
    pub(crate) fn unblock(&self, identity: &Identity) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            if entry.record != Record::Blocked {
                return Err(StoreError::NotFound);
            }
            let before = entry.record.clone();
            let mut counts = lock(&self.counts);
            self.replace_record(&mut entry.record, Record::None, By::User);
            counts.blocked = counts.blocked.saturating_sub(1);
            drop(counts);
            self.changed(entry, &before);
            Ok(self.depends())
        })
    }

    /// Deletes the contact `identity`: it has no record afterwards, and
    /// every session admitted as its contact's is withdrawn in the same
    /// step. A later card of the identity is a new contact. This is how the
    /// user ends a record in conflict or of an abandoned identity. `kept`
    /// bytes are counted in the same step: the digest the identity keeps of
    /// a pending contact (`docs/STAGE4_1_RECOVERY.md` section 11.2), or
    /// none. The record frees more than a digest takes.
    pub(crate) fn delete_keeping(
        &self,
        identity: &Identity,
        kept: usize,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            if !matches!(entry.record, Record::Contact(_)) {
                return Err(StoreError::NotFound);
            }
            let before = entry.record.clone();
            let mut counts = lock(&self.counts);
            self.replace_keeping(&mut entry.record, Record::None, kept, By::User);
            counts.contacts = counts.contacts.saturating_sub(1);
            drop(counts);
            entry.refetch = false;
            self.changed(entry, &before);
            Ok(self.depends())
        })
    }

    /// Declines `identity`, which has no record. When the list is full the
    /// oldest entry is dropped.
    pub(crate) fn decline(&self, identity: &Identity) -> Result<u64, StoreError> {
        self.check_failed()?;
        // Two slots change, the new entry and the oldest one it pushes out,
        // in one step under the lock of the map, which a snapshot holds
        // while it reads every slot: no snapshot sees one change without
        // the other. The slots are locked one after the other.
        let mut slots = lock(&self.slots);
        let slot = match slots.get(identity) {
            Some(slot) => slot.clone(),
            None => {
                let slot = Arc::new(Slot(Mutex::new(Entry::empty())));
                slots.insert(*identity, slot.clone());
                slot
            }
        };
        let dropped = {
            let mut entry = lock(&slot.0);
            if entry.record != Record::None {
                return Err(StoreError::NotFound);
            }
            let mut counts = lock(&self.counts);
            let full = counts.declined.len() >= MAX_DECLINED_IDENTITIES;
            // A full list makes room for the new entry itself.
            let by = if full { 0 } else { LISTED_ACCOUNTED_LEN };
            if !self.quota.change(0, by, By::User) {
                drop(counts);
                let empty = entry.is_empty();
                drop(entry);
                if empty {
                    slots.remove(identity);
                }
                return Err(StoreError::Full);
            }
            counts.declined.push_back(*identity);
            let dropped = if full {
                counts.declined.pop_front()
            } else {
                None
            };
            drop(counts);
            entry.record = Record::Declined;
            dropped
        };
        #[cfg(test)]
        self.run_hook("decline", identity);
        if let Some(oldest) = dropped {
            if let Some(old) = slots.get(&oldest).cloned() {
                let mut entry = lock(&old.0);
                if entry.record == Record::Declined {
                    entry.record = Record::None;
                    if entry.sessions.is_empty() {
                        drop(entry);
                        slots.remove(&oldest);
                    }
                }
            }
        }
        self.durability.bump();
        drop(slots);
        Ok(self.depends())
    }

    /// The user accepted the request of the identity of `credential`, with
    /// the log its session brought: it becomes an accepted contact held by
    /// both, at the endpoint of the credential. Fails for a blocked
    /// identity, and with [`StoreError::Full`] for a log the vault has no
    /// room for, and leaves an existing contact as it is.
    pub(crate) fn accept_request(
        &self,
        credential: &VerifiedCredential,
        log: &KeyLog,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        if credential.identity() == &self.local {
            return Err(StoreError::OwnIdentity);
        }
        let held = HeldIdentity::of_request(log.clone(), credential.clone())?;
        if log.count() > MAX_STORED_EVENTS_PER_CONTACT {
            return Err(StoreError::Full);
        }
        let id = new_contact_id()?;
        self.with_entry(credential.identity(), true, |entry| {
            let entry = entry.ok_or(StoreError::NotFound)?;
            match entry.record {
                Record::Blocked => return Err(StoreError::Blocked),
                Record::Contact(_) => return Ok(self.depends()),
                Record::None | Record::Declined => {}
            }
            let before = entry.record.clone();
            let mut counts = lock(&self.counts);
            if counts.contacts >= MAX_CONTACTS {
                return Err(StoreError::Full);
            }
            let next = Record::Contact(Box::new(ContactRecord {
                instance: self.next_instance(),
                id,
                kind: RecordKind::Accepted,
                held,
                dial: *credential.endpoint(),
                verified: false,
                alias: None,
                announced: None,
                promoted: None,
                recovery: self.new_recovery(),
            }));
            if !self.replace_record(&mut entry.record, next, By::Peer) {
                return Err(StoreError::Full);
            }
            counts.contacts = counts.contacts.saturating_add(1);
            counts.declined.retain(|held| held != credential.identity());
            drop(counts);
            self.changed(entry, &before);
            Ok(self.depends())
        })
    }

    /// The peer of a session admitted as a requested contact accepted
    /// (`Action::MarkAccepted`). Applied only while the session still
    /// stands for the record it was admitted for: not for a contact made
    /// again since.
    pub(crate) fn mark_accepted(
        &self,
        session: &VerifiedCredential,
        withdrawal: &Withdrawal,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(session.identity(), false, |entry| {
            let entry = entry.ok_or(StoreError::Withdrawn)?;
            if !entry.stands_for(session, withdrawal) {
                return Err(StoreError::Withdrawn);
            }
            if let Record::Contact(contact) = &mut entry.record {
                if contact.kind == RecordKind::Requested {
                    contact.kind = RecordKind::Accepted;
                    self.durability.bump();
                }
            }
            Ok(self.depends())
        })
    }

    /// An EndpointUpdate arrived on the session whose peer authenticated
    /// with `session` (section 8.8), or a LogPage that answers a LogRequest
    /// (`update` is `None`). Applied only while the session stands for the
    /// record it was admitted for. The page is offered to the log held
    /// first: a longer log is taken, a second history marks the record in
    /// conflict, a page that starts after the log held asks for the events
    /// in between. Then the credential of an update is verified under the
    /// log held and judged; only a session of the active keys carries
    /// continuity. Every session that no longer stands, this one included
    /// after a rotation, is withdrawn in the same step.
    pub(crate) fn announce(
        &self,
        session: &VerifiedCredential,
        page: &LogPage,
        update: Option<&EndpointUpdate>,
        withdrawal: &Withdrawal,
    ) -> Result<(Announced, u64), StoreError> {
        self.check_failed()?;
        self.with_entry(session.identity(), false, |entry| {
            let entry = entry.ok_or(StoreError::Withdrawn)?;
            if !entry.stands_for(session, withdrawal) {
                return Err(StoreError::Withdrawn);
            }
            let before = entry.record.clone();
            let Record::Contact(contact) = &mut entry.record else {
                return Err(StoreError::Withdrawn);
            };
            let mut announced = Announced {
                log: None,
                credential: None,
                ask: None,
                not_kept: false,
            };
            let held = contact.held.log().ok_or(StoreError::Withdrawn)?.clone();
            match held.offer(page.events()) {
                Ok(Offer::Held) => {}
                Ok(Offer::Ask(from)) => announced.ask = Some(from),
                Ok(Offer::Longer(longer)) => {
                    let (taken, kept) = self.peer_change(contact, |next| next.take_log(&longer));
                    match kept {
                        Kept::Yes => announced.log = Some(taken?),
                        Kept::Marked => announced.not_kept = true,
                        Kept::Refused => {
                            taken?;
                            self.changed(entry, &before);
                            return Err(StoreError::Full);
                        }
                    }
                }
                Ok(Offer::SecondHistory(evidence)) => {
                    announced.log = Some(contact.held.mark_conflict(&evidence)?);
                }
                Err(_) => return Err(StoreError::Protocol(ProtocolError::InvalidValue)),
            }
            if let (Some(update), None, false) = (update, announced.ask, announced.not_kept) {
                if contact.held.ended().is_none() {
                    let log = contact.held.log().ok_or(StoreError::Withdrawn)?;
                    let credential = update.credential();
                    let state = log
                        .position(credential.key_state())
                        .and_then(|sequence| log.state_at(sequence))
                        .ok_or(StoreError::Record(V1Error::UnknownKeyState))?;
                    let verified = credential.verify_under(&state)?;
                    let (change, kept) =
                        self.peer_change(contact, |next| next.announced(session, &verified));
                    match kept {
                        Kept::Yes => announced.credential = Some(change?),
                        Kept::Marked | Kept::Refused => {
                            change?;
                            self.changed(entry, &before);
                            return Err(StoreError::Full);
                        }
                    }
                }
            }
            self.changed(entry, &before);
            Ok((announced, self.depends()))
        })
    }

    /// Marks the verification of a contact.
    pub(crate) fn set_verified(
        &self,
        identity: &Identity,
        verified: bool,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let Some(Entry {
                record: Record::Contact(contact),
                ..
            }) = entry
            else {
                return Err(StoreError::NotFound);
            };
            if contact.verified != verified {
                contact.verified = verified;
                self.durability.bump();
            }
            Ok(self.depends())
        })
    }

    /// Sets the local name of the contact record `record` of `identity`,
    /// or removes it. Looked up under the lock of the contact: a record
    /// deleted, blocked or made again for the same identity since is
    /// [`StoreError::NotFound`] and keeps its own name.
    pub(crate) fn set_alias(
        &self,
        identity: &Identity,
        record: ContactId,
        alias: Option<DisplayName>,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let Some(Entry {
                record: Record::Contact(contact),
                ..
            }) = entry
            else {
                return Err(StoreError::NotFound);
            };
            if contact.id != record {
                return Err(StoreError::NotFound);
            }
            if contact.alias != alias {
                let counted = contact_accounted_len(&contact.held, contact.alias.as_ref());
                let after = contact_accounted_len(&contact.held, alias.as_ref());
                if !self.quota.change(counted, after, By::User) {
                    return Err(StoreError::Full);
                }
                contact.alias = alias;
                self.durability.bump();
            }
            Ok(self.depends())
        })
    }

    /// Marks the verification of the contact record `record` of
    /// `identity`, looked up as [`Self::set_alias`] does.
    pub(crate) fn set_record_verified(
        &self,
        identity: &Identity,
        record: ContactId,
        verified: bool,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let Some(Entry {
                record: Record::Contact(contact),
                ..
            }) = entry
            else {
                return Err(StoreError::NotFound);
            };
            if contact.id != record {
                return Err(StoreError::NotFound);
            }
            if contact.verified != verified {
                contact.verified = verified;
                self.durability.bump();
            }
            Ok(self.depends())
        })
    }

    /// Records the progress of the local change `change` at a contact: its
    /// credential was sent to it, or it confirmed the new keys. The caller
    /// holds the keys of the identity, so that `change` is the one in
    /// progress while the mark is made.
    #[cfg(test)]
    pub(crate) fn mark_change(
        &self,
        identity: &Identity,
        change: ChangeId,
        progress: Progress,
    ) -> Result<u64, StoreError> {
        self.check_failed()?;
        self.with_entry(identity, false, |entry| {
            let Some(Entry {
                record: Record::Contact(contact),
                ..
            }) = entry
            else {
                return Err(StoreError::NotFound);
            };
            let mark = match progress {
                Progress::Announced => &mut contact.announced,
                Progress::Promoted => &mut contact.promoted,
            };
            if *mark != Some(change) {
                *mark = Some(change);
                self.durability.bump();
            }
            Ok(self.depends())
        })
    }

    /// Returns true if `progress` of `change` holds at every accepted
    /// contact that can still take it, read in one cut through the store:
    /// the lock of the map is held while every slot is read, so a contact
    /// accepted meanwhile is either seen or accepted after the answer. A
    /// record that opens no session (in conflict, abandoned, a log not
    /// kept) never will, and is not waited for.
    pub(crate) fn every_accepted(&self, change: ChangeId, progress: Progress) -> bool {
        let slots = lock(&self.slots);
        slots.values().all(|slot| match &lock(&slot.0).record {
            Record::Contact(contact)
                if contact.kind == RecordKind::Accepted && contact.held.ended().is_none() =>
            {
                let mark = match progress {
                    Progress::Announced => contact.announced,
                    Progress::Promoted => contact.promoted,
                };
                mark == Some(change)
            }
            _ => true,
        })
    }

    /// Returns true if the session whose peer authenticated with
    /// `credential`, admitted with `withdrawal`, still stands for the
    /// contact it was admitted for.
    pub(crate) fn session_stands(
        &self,
        credential: &VerifiedCredential,
        withdrawal: &Withdrawal,
    ) -> bool {
        self.with_entry(credential.identity(), false, |entry| {
            entry.is_some_and(|entry| entry.stands_for(credential, withdrawal))
        })
    }

    /// The kind of record of `identity` now.
    pub(crate) fn kind(&self, identity: &Identity) -> RecordKind {
        self.with_entry(identity, false, |entry| {
            entry.map_or(RecordKind::None, |entry| entry.record.kind())
        })
    }

    /// Returns true if the record of `identity` is a contact whose record
    /// opens no session (`HeldIdentity::ended`): in conflict, abandoned, or
    /// with a newer log not kept.
    pub(crate) fn opens_no_session(&self, identity: &Identity) -> bool {
        self.with_entry(identity, false, |entry| {
            entry.is_some_and(|entry| match &entry.record {
                Record::Contact(contact) => contact.held.ended().is_some(),
                Record::None | Record::Declined | Record::Blocked => false,
            })
        })
    }

    /// A copy of what is held about `identity`, or `None` without a record,
    /// with the progress of the local change `change`, the one in progress.
    pub(crate) fn view(
        &self,
        identity: &Identity,
        change: Option<ChangeId>,
    ) -> Option<ContactView> {
        self.with_entry(identity, false, |entry| {
            let entry = entry?;
            entry.reconcile();
            let sessions = entry.sessions.len();
            Some(match &entry.record {
                Record::Contact(contact) => ContactView {
                    kind: contact.kind,
                    held: Some(contact.held.clone()),
                    dial: Some(contact.dial),
                    verified: contact.verified,
                    alias: contact.alias.clone(),
                    successor_announced: change.is_some() && contact.announced == change,
                    successor_promoted: change.is_some() && contact.promoted == change,
                    sessions,
                },
                other => ContactView {
                    kind: other.kind(),
                    held: None,
                    dial: None,
                    verified: false,
                    alias: None,
                    successor_announced: false,
                    successor_promoted: false,
                    sessions,
                },
            })
        })
    }

    /// Every remote identity with a record.
    pub(crate) fn identities(&self) -> Vec<Identity> {
        let mut identities: Vec<Identity> = lock(&self.slots).keys().copied().collect();
        identities.sort();
        identities
    }

    /// Every blocked identity, in the order of their bytes.
    pub(crate) fn blocked(&self) -> Vec<Identity> {
        let slots = lock(&self.slots);
        let mut blocked: Vec<Identity> = slots
            .iter()
            .filter(|(_, slot)| lock(&slot.0).record == Record::Blocked)
            .map(|(identity, _)| *identity)
            .collect();
        drop(slots);
        blocked.sort();
        blocked
    }

    /// Every requested or accepted contact whose record still opens
    /// sessions: those the local identity's own events are carried to
    /// (`docs/PROTOCOL.md` section 16.4).
    pub(crate) fn reachable(&self) -> Vec<Identity> {
        let slots = lock(&self.slots);
        let mut reachable: Vec<Identity> = slots
            .iter()
            .filter(|(_, slot)| match &lock(&slot.0).record {
                Record::Contact(contact) => contact.held.ended().is_none(),
                Record::None | Record::Declined | Record::Blocked => false,
            })
            .map(|(identity, _)| *identity)
            .collect();
        drop(slots);
        reachable.sort();
        reachable
    }

    /// Withdraws every session of every contact: the installation failed
    /// or the identity is being removed.
    pub(crate) fn withdraw_all(&self) {
        let slots: Vec<Arc<Slot>> = lock(&self.slots).values().cloned().collect();
        for slot in slots {
            let mut entry = lock(&slot.0);
            for tracked in entry.sessions.drain(..) {
                tracked.withdrawal.withdraw();
            }
        }
    }

    /// The records to store: contacts, blocked, declined (oldest first),
    /// with the progress of the local change `change`, the one stored with
    /// them. Progress of another change is not stored.
    /// `restoring` and `recovering` say whether the local identity restores
    /// and whether a recovery of it is in progress: a mark that belongs to
    /// neither is not written, so that what is written is always a state
    /// the vault reads back.
    pub(crate) fn snapshot(
        &self,
        change: Option<ChangeId>,
        restoring: bool,
        recovering: bool,
    ) -> (Vec<StoredContact>, Vec<Identity>, Vec<Identity>) {
        // One cut through the store: the lock of the map is held while
        // every slot is read. An operation that holds a slot when the
        // snapshot begins ends before that slot is read, and one that comes
        // later waits for the map, so every limit that holds after each
        // operation holds in the snapshot too. Operations that change two
        // slots hold the map throughout (`Self::decline`).
        let slots = lock(&self.slots);
        let mut contacts = Vec::new();
        let mut blocked = Vec::new();
        let mut declined = Vec::new();
        for (identity, slot) in slots.iter() {
            let identity = *identity;
            let entry = lock(&slot.0);
            match &entry.record {
                Record::Contact(contact) => contacts.push(StoredContact {
                    id: contact.id,
                    kind: contact.kind,
                    held: contact.held.clone(),
                    dial: contact.dial,
                    verified: contact.verified,
                    alias: contact.alias.clone(),
                    announced: change.is_some() && contact.announced == change,
                    promoted: change.is_some() && contact.promoted == change,
                    recovery: ContactRecovery {
                        pending: recovering && contact.recovery.pending,
                        earlier: recovering && contact.recovery.earlier,
                        since_restore: (restoring || recovering) && contact.recovery.since_restore,
                        shown: contact.recovery.shown.filter(|_| restoring),
                    },
                }),
                Record::Blocked => blocked.push(identity),
                Record::Declined => declined.push(identity),
                Record::None => {}
            }
            drop(entry);
            #[cfg(test)]
            self.run_hook("snapshot", &identity);
        }
        // Declined in the order of the list; what the list holds and what
        // the slots say agree, since both change in one step.
        let order: HashMap<Identity, usize> = lock(&self.counts)
            .declined
            .iter()
            .enumerate()
            .map(|(position, identity)| (*identity, position))
            .collect();
        drop(slots);
        declined.sort_by_key(|identity| order.get(identity).copied().unwrap_or(usize::MAX));
        contacts.sort_by(|a, b| a.held.identity().cmp(b.held.identity()));
        blocked.sort();
        (contacts, blocked, declined)
    }
}

/// The record as the session logic takes it.
fn record_of(kind: RecordKind, held: &mut HeldIdentity) -> PeerRecord<'_> {
    match kind {
        RecordKind::Accepted => PeerRecord::Accepted(held),
        _ => PeerRecord::Requested(held),
    }
}

/// How an import or a fetch holds the identity of a contact of `kind`.
const fn holding_of(kind: RecordKind) -> Holding {
    match kind {
        RecordKind::Accepted => Holding::Accepted,
        _ => Holding::Requested,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::arithmetic_side_effects,
        clippy::indexing_slicing,
        clippy::cast_possible_truncation
    )]

    use std::sync::LazyLock;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use monolith_identity::EndpointEpoch;
    use monolith_identity::v1::{
        COMPOSITE_SECRET_KEY_LEN, CompositeSecretKey, KIT_SECRET_LEN, KeyEvent, RecoveryKit, SUITE,
        label, labelled_hash,
    };
    use monolith_protocol::v1::{Card, Credential, ENDPOINT_ONION_V3};
    use monolith_session::v1::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};

    use super::*;

    /// A step placed at a point of the store (`ContactStore::hooks`).
    type SlotHook = Box<dyn FnMut(&Identity) -> bool + Send>;

    fn store() -> Arc<ContactStore> {
        Arc::new(ContactStore::new(
            id(0),
            Durability::new(),
            Arc::new(Quota::new(0)),
        ))
    }

    /// The identity number `n`, of no log: a claim, as a card makes it.
    fn id(n: u32) -> Identity {
        let mut bytes = [1_u8; 32];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        Identity::from_bytes(bytes)
    }

    fn endpoint() -> OnionServiceKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).verifying_key();
        OnionServiceKey::from_bytes(key.as_bytes()).unwrap()
    }

    /// A card of the identity number `n`, with its check bytes
    /// (`docs/PROTOCOL.md` section 11.2). A card is a claim, not signed:
    /// the store holds it as a requested contact until its credential is
    /// fetched.
    fn card(n: u32) -> Card {
        let mut bytes = vec![0x01, SUITE];
        bytes.extend_from_slice(id(n).as_bytes());
        bytes.extend_from_slice(&[2; 32]);
        bytes.extend_from_slice(&[3; 32]);
        bytes.extend_from_slice(&1_u64.to_be_bytes());
        bytes.extend_from_slice(&ENDPOINT_ONION_V3);
        bytes.extend_from_slice(endpoint().as_bytes());
        bytes.push(0);
        let check = labelled_hash(label::CARD_CHECK, &[&bytes]);
        bytes.extend_from_slice(&check[..4]);
        Card::decode(&bytes).unwrap()
    }

    /// The log and a credential of the identity of `seed`, made once.
    fn signed(seed: u8) -> (KeyLog, VerifiedCredential) {
        static MADE: LazyLock<Mutex<HashMap<u8, (KeyLog, VerifiedCredential)>>> =
            LazyLock::new(Mutex::default);
        lock(&MADE)
            .entry(seed)
            .or_insert_with(|| {
                let authority =
                    CompositeSecretKey::from_seed(&[seed; COMPOSITE_SECRET_KEY_LEN]).unwrap();
                let kit = RecoveryKit::from_secret(&[seed; KIT_SECRET_LEN]).unwrap();
                let log =
                    KeyLog::of_inception(KeyEvent::inception(&authority, &kit).unwrap()).unwrap();
                let keys =
                    TransportSecretKeys::from_seed(&[seed; TRANSPORT_SECRET_KEYS_LEN]).unwrap();
                let credential = Credential::issue(
                    log.head(),
                    &authority,
                    EndpointEpoch::FIRST,
                    keys.public_keys(),
                    &endpoint(),
                )
                .unwrap();
                (log, credential)
            })
            .clone()
    }

    /// The logs of the identity of `seed` of `count` events and of one
    /// event more: the inception of [`signed`], then rotations, each to
    /// authority keys of its own. Slow without optimization.
    fn rotated(seed: u8, count: u64) -> (KeyLog, KeyLog) {
        let authority = |n: u64| {
            let mut secret = [seed; COMPOSITE_SECRET_KEY_LEN];
            for half in secret.chunks_mut(32) {
                half[..8].copy_from_slice(&n.to_be_bytes());
            }
            CompositeSecretKey::from_seed(&secret).unwrap()
        };
        let kit = |n: u64| {
            let mut secret = [seed ^ 0x33; KIT_SECRET_LEN];
            secret[..8].copy_from_slice(&n.to_be_bytes());
            RecoveryKit::from_secret(&secret).unwrap()
        };
        let (mut log, _) = signed(seed);
        let mut before = log.clone();
        let mut used = RecoveryKit::from_secret(&[seed; KIT_SECRET_LEN]).unwrap();
        for n in 1..=count {
            let next = kit(n);
            let event =
                KeyEvent::rotation(log.head(), &used, authority(n).public_key(), &next).unwrap();
            before = log;
            log = before.followed_by(event).unwrap();
            used = next;
        }
        (before, log)
    }

    #[test]
    fn a_log_past_the_quota_of_a_contact_is_not_kept_and_the_log_held_stays_whole() {
        // P14 (`docs/RESOURCE_LIMITS.md` section 14.4): the vault keeps 256
        // events of a contact's log, a local quota of storage, whatever
        // room is left. A verified log of 256 events is taken; one event
        // more is not kept: the log held stays whole, the record keeps the
        // head of the longer log as not kept, and the contact opens no
        // session and is not dialed.
        let store = store();
        let (log, credential) = signed(9);
        let identity = *credential.identity();
        store.accept_request(&credential, &log).unwrap();
        let (quota, longer) = rotated(9, MAX_STORED_EVENTS_PER_CONTACT);
        let take = |log: &KeyLog| {
            store.with_entry(&identity, false, |entry| {
                let Record::Contact(contact) = &mut entry.unwrap().record else {
                    panic!("not a contact");
                };
                let (taken, kept) = store.peer_change(contact, |held| held.take_log(log));
                taken.unwrap();
                kept
            })
        };

        assert!(matches!(take(&quota), Kept::Yes));
        assert_eq!(store.held_log(&identity).unwrap(), quota);
        assert_eq!(store.plan(&identity).unwrap().ended, None);

        assert!(matches!(take(&longer), Kept::Marked));
        assert_eq!(store.held_log(&identity).unwrap(), quota);
        let plan = store.plan(&identity).unwrap();
        assert_eq!(plan.ended, Some(Ended::NotKept));
        assert!(plan.is_empty());
    }

    #[test]
    fn no_operation_runs_between_the_reads_of_a_snapshot() {
        // A snapshot is one cut through the store because it holds the
        // lock of the map from the first slot it reads to the last: no
        // operation, which takes the map first, can run in between. The
        // hook looks at that at every slot the snapshot reads, in whatever
        // order the map yields them: the lock must be held. Where it is
        // not, an operation does run there, a decline of the full list
        // that takes a new slot and pushes the oldest out, and the cut the
        // snapshot returns can show it.
        let store = store();
        for n in 0..MAX_DECLINED_IDENTITIES as u32 {
            store.decline(&id(10_000 + n)).unwrap();
        }
        let free_at = Arc::new(Mutex::new(Vec::new()));
        let step: SlotHook = Box::new({
            let store = Arc::downgrade(&store);
            let free_at = free_at.clone();
            let mut reads = 0_usize;
            move |_: &Identity| {
                reads += 1;
                if let Some(store) = store.upgrade() {
                    let free = store.slots.try_lock().is_ok();
                    if free {
                        lock(&free_at).push(reads);
                        let _ = store.decline(&id(100_000 + reads as u32));
                    }
                }
                false
            }
        });
        lock(&store.hooks).insert("snapshot", step);
        let (_, _, declined) = store.snapshot(None, false, false);
        assert_eq!(
            *lock(&free_at),
            Vec::<usize>::new(),
            "the snapshot let go of the map between its reads"
        );
        assert_eq!(declined.len(), MAX_DECLINED_IDENTITIES);
    }

    #[test]
    fn no_snapshot_runs_between_the_two_slots_of_a_decline() {
        // The declined list is full; a decline takes a slot of its own and
        // pushes the oldest declined identity out. Between the two, a
        // snapshot is taken if it can be: it must see the list full, not
        // one over the bound, which the vault refuses to read.
        let store = store();
        for n in 0..MAX_DECLINED_IDENTITIES as u32 {
            store.decline(&id(10_000 + n)).unwrap();
        }
        let seen = Arc::new(Mutex::new(None));
        let step: SlotHook = Box::new({
            let store = Arc::downgrade(&store);
            let seen = seen.clone();
            move |_: &Identity| {
                if let Some(store) = store.upgrade() {
                    let free = store.slots.try_lock().is_ok();
                    if free {
                        let (_, _, declined) = store.snapshot(None, false, false);
                        *lock(&seen) = Some(declined.len());
                    }
                }
                true
            }
        });
        lock(&store.hooks).insert("decline", step);
        store.decline(&id(99_999)).unwrap();
        let seen = *lock(&seen);
        assert!(
            seen.is_none_or(|count| count == MAX_DECLINED_IDENTITIES),
            "{seen:?}"
        );
        let (_, _, declined) = store.snapshot(None, false, false);
        assert_eq!(declined.len(), MAX_DECLINED_IDENTITIES);
    }

    #[test]
    fn the_progress_of_a_change_counts_only_for_that_change() {
        let store = store();
        let (first_log, first) = signed(1);
        let (second_log, second_contact) = signed(2);
        store.accept_request(&first, &first_log).unwrap();
        store.accept_request(&second_contact, &second_log).unwrap();
        let (one, two) = (*first.identity(), *second_contact.identity());
        let (first, second) = (ChangeId::for_test(7, 0), ChangeId::for_test(7, 1));
        for progress in [Progress::Announced, Progress::Promoted] {
            store.mark_change(&one, first, progress).unwrap();
            store.mark_change(&two, first, progress).unwrap();
            assert!(store.every_accepted(first, progress));
            assert!(!store.every_accepted(second, progress));
            // One contact made the step again for the second change.
            store.mark_change(&one, second, progress).unwrap();
            assert!(!store.every_accepted(second, progress));
            let marked = |change, contact: &Identity| {
                let view = store.view(contact, Some(change)).unwrap();
                match progress {
                    Progress::Announced => view.successor_announced,
                    Progress::Promoted => view.successor_promoted,
                }
            };
            assert!(marked(second, &one));
            assert!(!marked(second, &two));
            assert!(!marked(first, &one));
            // Stored with the second change: only what was done for it.
            let (held, _, _) = store.snapshot(Some(second), false, false);
            let stored = |contact: &Identity| {
                let record = held
                    .iter()
                    .find(|record| record.held.identity() == contact)
                    .unwrap();
                match progress {
                    Progress::Announced => record.announced,
                    Progress::Promoted => record.promoted,
                }
            };
            assert!(stored(&one));
            assert!(!stored(&two));
            // Without a change nothing is marked.
            let (held, _, _) = store.snapshot(None, false, false);
            assert!(
                held.iter()
                    .all(|record| !record.announced && !record.promoted)
            );
        }
    }

    /// The fewest and the most of something a snapshot held.
    #[derive(Debug, PartialEq, Eq)]
    struct Range {
        fewest: usize,
        most: usize,
    }

    impl Range {
        const fn new() -> Self {
            Self {
                fewest: usize::MAX,
                most: 0,
            }
        }

        fn add(&mut self, count: usize) {
            self.fewest = self.fewest.min(count);
            self.most = self.most.max(count);
        }
    }

    /// Runs `round` until `snapshots` snapshots were taken meanwhile on
    /// another thread, or 20 seconds passed, and returns how many contacts
    /// and declined identities they held.
    fn race(
        store: &Arc<ContactStore>,
        snapshots: usize,
        mut round: impl FnMut(u32),
    ) -> (Range, Range) {
        let stop = Arc::new(AtomicBool::new(false));
        let taken = Arc::new(AtomicUsize::new(0));
        let reader = {
            let (store, stop, taken) = (store.clone(), stop.clone(), taken.clone());
            std::thread::spawn(move || {
                let (mut contacts, mut declined) = (Range::new(), Range::new());
                while !stop.load(Ordering::SeqCst) {
                    let (held, _, refused) = store.snapshot(None, false, false);
                    contacts.add(held.len());
                    declined.add(refused.len());
                    taken.fetch_add(1, Ordering::SeqCst);
                }
                (contacts, declined)
            })
        };
        let started = Instant::now();
        let mut n = 0;
        while taken.load(Ordering::SeqCst) < snapshots
            && started.elapsed() < Duration::from_secs(20)
        {
            round(n);
            n += 1;
        }
        stop.store(true, Ordering::SeqCst);
        reader.join().unwrap()
    }

    #[test]
    fn a_snapshot_is_one_cut_through_the_store() {
        // Operations that keep the lists at their bounds run on one thread
        // while snapshots are taken on another. A snapshot sees every
        // operation whole, so it never holds more contacts or declined
        // identities than the bounds, which the vault refuses to read.
        let store = store();
        let cards: Vec<Card> = (1..=MAX_CONTACTS as u32 + 1).map(card).collect();
        for card in &cards[..MAX_CONTACTS] {
            store.import(card).unwrap();
        }
        let spare = MAX_CONTACTS;
        store.decline(cards[spare].identity()).unwrap();
        // A contact goes and a declined identity, which has a slot already,
        // becomes one, then the one that went is declined: two identities
        // take turns, and the contacts stay at the bound.
        let mut out = spare;
        let (contacts, _) = race(&store, 25, |n| {
            let going = (n as usize) % MAX_CONTACTS;
            let going = if going == out {
                (going + 1) % MAX_CONTACTS
            } else {
                going
            };
            store.delete_keeping(cards[going].identity(), 0).unwrap();
            store.import(&cards[out]).unwrap();
            store.decline(cards[going].identity()).unwrap();
            out = going;
        });

        // Every snapshot is a state between two operations: all contacts,
        // or all but the one between its deletion and the import.
        assert_eq!(
            contacts,
            Range {
                fewest: MAX_CONTACTS - 1,
                most: MAX_CONTACTS
            }
        );

        // A full declined list: each decline pushes the oldest out.
        let store = self::store();
        for n in 0..MAX_DECLINED_IDENTITIES as u32 {
            store.decline(&id(10_000 + n)).unwrap();
        }
        let (_, declined) = race(&store, 3000, |n| {
            store.decline(&id(100_000 + n)).unwrap();
        });
        assert_eq!(
            declined,
            Range {
                fewest: MAX_DECLINED_IDENTITIES,
                most: MAX_DECLINED_IDENTITIES
            }
        );
    }
}
