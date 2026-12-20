//! A local identity, and the installation that holds the local identities
//! of one data directory.
//!
//! A [`LocalIdentity`] is the context of one identity (`ARCHITECTURE.md`
//! section 1.1): its own key event log and the keys of its head, its
//! transport keys and the credential that states them, the parties made
//! from them, its contact store, its active set of invitation capabilities
//! and its pending requests, its budget for strangers and its handshake and
//! contact session budgets, and the isolation group of each of its
//! contacts. Nothing in it is shared with another identity, and nothing in
//! it is process-wide state (S40 to S46).
//!
//! An [`Installation`] holds the identities and where their durable state
//! goes: nowhere, in ephemeral mode, or one vault for all of them, with the
//! kit file beside it for the recovery kits that wait for the user
//! (`monolith_storage::kits`, S80). It is the only owner of the vault; a
//! change of any identity is written by writing the state of the
//! installation ([`crate::persist`]).

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use monolith_identity::v1::{
    CompositeSecretKey, Identity, KeyEvent, KeyLog, KitSheet, Offer, RecoveryKit, SecondHistory,
};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::ProtocolError;
use monolith_protocol::body::MessageId;
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::contact::RequestMode;
use monolith_protocol::duplicate::Initiator;
use monolith_protocol::limits::{
    INVITATION_CAPABILITY_LEN, MAX_CONTACT_SESSIONS, MAX_INBOUND_HANDSHAKES, MAX_LOCAL_IDENTITIES,
    MAX_UNKNOWN_SESSIONS,
};
use monolith_protocol::text::{ChatText, DisplayName};
use monolith_protocol::v1::body::{ContactRequest, EndpointUpdate, Message};
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{Card, Credential, LogPage, RecordKind, VerifiedCredential};
use monolith_session::SessionError;
use monolith_session::v1::{
    InboundAdmission, InboundPeer, LocalParty, OutboundAdmission, OutboundPeer,
    TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys,
};
use monolith_storage::StorageError;
use monolith_storage::blob::StagingKey;
use monolith_storage::dir::VaultDir;
use monolith_storage::kits::{self, KitFileKey, PendingKit};
use monolith_storage::message_records::MessageContents;
use monolith_storage::messages::MessageFile;
use monolith_storage::record::{ContactId, IdentityId, ONION_SECRET_LEN};
use monolith_storage::transfers::TransferFile;
use monolith_storage::v1::{
    BackupMarks, BackupRequest, Backups, Contents, DIGEST_LEN, KitState, RecoveryRecords,
    RecoveryStage, RecoverySummary, Round, Sheets, StoredChange, StoredDrop, StoredIdentity,
    StoredRecovery, identity_accounted_len,
};
use monolith_storage::vault::{KdfParams, Passphrase, Recovery, Vault};
use monolith_tor::{IsolationGroup, OnionServiceSecret, TorError};
use tokio::sync::{Mutex as AsyncMutex, Semaphore, watch};
use zeroize::{Zeroize, Zeroizing};

pub use crate::api::{
    AttemptOutcome, BackupAgainst, BackupChanges, BackupNeeded, BackupStanding, EarlierStatus,
    HeadAgainst, IdentityCheck, LastBackup, MaterialCheck, SheetCheck, SheetStanding,
};
use crate::blobs::{Blobs, DiskLock};
use crate::contacts::{Announced, ContactStore, ContactView, ImportOutcome, Progress, StoreError};
use crate::dialplan::Plan;
use crate::link::{Arrived, Withdrawal};
use crate::messages::{
    Acknowledgement, ConversationView, EntryView, MessageState, Messages, Receipt, Refusal,
};
use crate::persist::{CommitError, Durability, Serialized, Store, Write};
use crate::quota::{By, Quota};
use crate::requests::{
    Dropped, InvitationId, Invitations, PendingRequest, RequestId, Requests, Sender,
};
use crate::strangers::Strangers;
use crate::transfers::{Limits, TransferState, Transfers};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, StoreError> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| randomness())?;
    Ok(bytes)
}

const fn randomness() -> StoreError {
    StoreError::Commit(CommitError::Storage(StorageError::Randomness))
}

const fn invalid_key() -> StoreError {
    StoreError::Protocol(ProtocolError::InvalidKey)
}

/// A number for a new instance of a local identity, drawn at random: the
/// handles an instance gives out (an invitation, a change of transport
/// keys) carry it, so that another identity, or another instance of the
/// same keys, made after a deletion or when the vault is opened again,
/// refuses them.
fn new_instance() -> Result<u64, StoreError> {
    random::<8>().map(|bytes| u64::from_be_bytes(*bytes))
}

/// Whether `bytes` can be a stored secret: not all zero, as no random
/// source gives and an unfilled buffer does. What is issued here is what
/// the vault reads back.
fn usable(bytes: &[u8]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

/// The log a party presents with `credential`: the identity's own log. A
/// restoring identity whose log went past the key state of its credential,
/// the backup's, presents the log up to that state, and its contacts give
/// it the rest (`docs/PROTOCOL.md` section 4.8); any other credential has
/// to be under the head, or the last one before an abandonment.
fn presented(
    log: &KeyLog,
    credential: &VerifiedCredential,
    restoring: bool,
) -> Result<KeyLog, StoreError> {
    let position = log
        .position(credential.key_state())
        .ok_or_else(invalid_key)?;
    let head = log.head().sequence();
    let last = if log.head().is_abandoned() {
        head.checked_sub(1)
    } else {
        Some(head)
    };
    if Some(position) == last {
        return Ok(log.clone());
    }
    if !restoring {
        return Err(invalid_key());
    }
    let count = usize::try_from(position)
        .ok()
        .and_then(|position| position.checked_add(1))
        .ok_or_else(invalid_key)?;
    let events = log.events().get(..count).ok_or_else(invalid_key)?.to_vec();
    KeyLog::new(&log.identity(), events).map_err(|_| invalid_key())
}

/// Whether the identity may rotate now: restoring as `restoring` says,
/// not abandoned, not in conflict, and not changing its transport keys. A
/// restoring identity needs no contact reached (`docs/PROTOCOL.md` section
/// 19.3, condition 2).
fn rotates(keys: &Keys, restoring: bool) -> bool {
    keys.restoring == restoring
        && keys.conflict.is_none()
        && keys.change.is_none()
        && !keys.log.head().is_abandoned()
}

/// Signs the rotation of `keys` with `kit` (`docs/PROTOCOL.md` section
/// 16.4, steps 1 to 3): the kit checked first, new authority keys and a new
/// kit from the random source, and the active credential issued again
/// under the new head at epoch 1. Nothing of `keys` changes.
fn rotation(keys: &Keys, kit: &ReadKit) -> Result<Rotated, StoreError> {
    let used = kit.checked(&keys.log)?;
    let authority = CompositeSecretKey::generate().map_err(|_| randomness())?;
    let next = RecoveryKit::generate().map_err(|_| randomness())?;
    let event = KeyEvent::rotation(keys.log.head(), used, authority.public_key(), &next)
        .map_err(|_| invalid_key())?;
    let log = keys.log.followed_by(event).map_err(|_| invalid_key())?;
    let transport = TransportSecretKeys::from_seed(&keys.transport).map_err(|_| invalid_key())?;
    let credential = Credential::issue(
        log.head(),
        &authority,
        EndpointEpoch::FIRST,
        transport.public_keys(),
        keys.credential.endpoint(),
    )?;
    drop(transport);
    let party = party(
        &keys.transport,
        &credential,
        &log,
        keys.retired.as_ref(),
        false,
    )?;
    Ok(Rotated {
        from: *keys.log.head().head(),
        log,
        authority,
        credential,
        party,
        secret: Zeroizing::new(*next.secret()),
    })
}

/// The local party of the transport secret keys of `transport`, stated by
/// `credential` under `log`, the identity's own log. `retired` names the
/// transport keys retired last, whose card still fetches the credential
/// (`docs/PROTOCOL.md` section 18.2); a restoring identity takes the pages
/// of section 4.8.
fn party(
    transport: &[u8; TRANSPORT_SECRET_KEYS_LEN],
    credential: &VerifiedCredential,
    log: &KeyLog,
    retired: Option<&[u8; 32]>,
    restoring: bool,
) -> Result<Arc<LocalParty>, StoreError> {
    if !usable(transport) {
        return Err(invalid_key());
    }
    let log = presented(log, credential, restoring)?;
    let keys = TransportSecretKeys::from_seed(transport).map_err(|_| invalid_key())?;
    LocalParty::new(keys, credential.clone(), log)
        .map(|party| Arc::new(party.retiring(retired).restoring(restoring)))
        .map_err(|_| invalid_key())
}

/// A change of the local transport keys in progress (`docs/PROTOCOL.md`
/// section 11.4, changing the transport keys).
struct TransportChange {
    /// Which change of the identity this is. The progress contacts make is
    /// recorded for it, and counts for no other.
    id: ChangeId,
    transport: Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]>,
    /// The successor credential, under the head of the identity's log.
    credential: VerifiedCredential,
    party: Arc<LocalParty>,
    /// The generation that makes the new keys and their credential durable.
    /// The successor is announced only once it is: a crash must not lose a
    /// successor a contact may already hold. `u64::MAX` while it is being
    /// stamped; 0 for a change read from the vault.
    begun: u64,
    /// The identity answers with the new keys.
    switched: bool,
    /// The generation that makes the switch durable. The new keys are used
    /// only once it is.
    switched_at: u64,
}

impl TransportChange {
    /// The successor may be announced: it is durable.
    const fn announced_from(&self, durable: u64) -> bool {
        durable >= self.begun
    }

    /// The switch to the new keys is made and durable.
    const fn switched_by(&self, durable: u64) -> bool {
        self.switched && durable >= self.switched_at
    }
}

/// The recovery kit of the head of the identity's own log, as far as the
/// device knows it (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
struct Kit {
    state: KitState,
    /// The secret, while the kit waits for the user and the device holds
    /// it. It is in the kit file, never in the vault (S80). A vault opened
    /// without the kit file (a backup) has a waiting kit and no secret.
    secret: Option<Zeroizing<[u8; 32]>>,
}

/// The secret material of a local identity and the parties made from it.
///
/// The key types of the identity and session crates cannot be exported.
/// The bytes they were made from are kept here, in buffers that are
/// erased when dropped, because the vault has to hold them; nothing else
/// reads them.
struct Keys {
    /// The identity's own log, verified from its inception.
    log: KeyLog,
    /// A second history of the identity that a contact showed.
    conflict: Option<SecondHistory>,
    /// Restored from a backup: the identity signs no credential under the
    /// key state of the backup, and takes the pages of its own log that its
    /// contacts give (`docs/PROTOCOL.md` sections 4.8 and 19.3).
    restoring: bool,
    kit: Kit,
    /// The authority keys of the head. `None` once the identity is
    /// abandoned.
    authority: Option<CompositeSecretKey>,
    transport: Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]>,
    credential: VerifiedCredential,
    onion: Option<Zeroizing<[u8; ONION_SECRET_LEN]>>,
    /// The commitment to the transport keys retired last.
    retired: Option<[u8; 32]>,
    party: Arc<LocalParty>,
    change: Option<TransportChange>,
    /// The instance of the identity these keys belong to.
    instance: u64,
    /// The number of the next change of transport keys of this instance.
    changes: u64,
    /// The party presented before a rotation or an abandonment, with the
    /// generation that makes the new state durable: until it is, the new
    /// keys, event and credential answer, dial and are handed out nowhere
    /// (`docs/PROTOCOL.md` section 16.4, step 4).
    before: Option<(Arc<LocalParty>, u64)>,
    /// While the identity restores: the count of its own log each contact
    /// it reached showed it, by pages or by a session under the backup's
    /// credential (`docs/PROTOCOL.md` section 19.3, condition 2). The heads
    /// contacts showed are also kept on their records, in the vault.
    reached: BTreeMap<Identity, u64>,
    /// What the identity keeps of a recovery on this device and of its
    /// readiness for one, in the vault (`docs/STAGE4_1_RECOVERY.md`
    /// section 11).
    records: RecoveryRecords,
    /// What it holds in memory of a recovery while contacts are pending.
    telling: Telling,
}

/// What an identity recovered on this device holds in memory while
/// contacts are pending (`docs/STAGE4_1_RECOVERY.md` section 4.1): what a
/// restart forgets, and starts again.
#[derive(Default)]
struct Telling {
    /// The backup party: the backup's credential, with the transport keys
    /// the identity held from the backup and its log up to the key state
    /// of that credential. What a pending contact is given.
    backup: Option<Arc<LocalParty>>,
    /// The generation that makes `shown` durable: 0 for a record read from
    /// the vault, `u64::MAX` while it is being stamped.
    shown_at: u64,
    /// Pending contacts whose last check sent pages that agree with the
    /// log, after the first round: the session the device opens to each
    /// right after is its show, with the old-keys party. One session each;
    /// a later show needs a check of its own.
    agreed: BTreeSet<Identity>,
    /// Pending contacts being shown the rotation on a check they admitted:
    /// what they ask of the log there is the whole log.
    showing: BTreeSet<Identity>,
    /// The pending contacts with a counted attempt in the first round that
    /// runs. A start finds the round begun, and begins it again.
    attempted: BTreeSet<Identity>,
    /// The checks of pending contacts under way, and whether the first
    /// round was over when each began: only such a check shows the
    /// rotation (`docs/STAGE4_1_RECOVERY.md` section 4.4).
    checks: BTreeMap<Identity, bool>,
    /// The last counted attempt of each pending contact since the start:
    /// when it ended, and what happened.
    tried: BTreeMap<Identity, (u64, AttemptOutcome)>,
}

impl Telling {
    /// Forgets what is held of `peer`, which is no longer pending.
    fn forget(&mut self, peer: &Identity) {
        self.agreed.remove(peer);
        self.showing.remove(peer);
        self.attempted.remove(peer);
        self.checks.remove(peer);
        self.tried.remove(peer);
    }

    /// Returns true if the check of `peer` under way began after the first
    /// round was over.
    fn after_round(&self, peer: &Identity) -> bool {
        self.checks.get(peer).copied().unwrap_or(false)
    }
}

impl Keys {
    /// A number for a new change of transport keys, one no earlier change
    /// of this identity had in this process.
    const fn next_change(&mut self) -> ChangeId {
        let id = ChangeId {
            instance: self.instance,
            number: self.changes,
        };
        self.changes = self.changes.saturating_add(1);
        id
    }

    /// The change in progress, if any.
    fn change_id(&self) -> Option<ChangeId> {
        self.change.as_ref().map(|change| change.id)
    }

    /// The party of the active credential, with `durable` the generation
    /// on disk: the one from before a rotation or an abandonment that is
    /// not durable yet.
    fn presenting(&self, durable: u64) -> Arc<LocalParty> {
        match &self.before {
            Some((party, until)) if durable < *until => party.clone(),
            _ => self.party.clone(),
        }
    }

    /// The party that answers, with `durable` the generation on disk.
    fn answering(&self, durable: u64) -> Arc<LocalParty> {
        match &self.change {
            Some(change) if change.switched_by(durable) => change.party.clone(),
            _ => self.presenting(durable),
        }
    }

    /// Every party a session of the identity may have been made with.
    fn parties(&self) -> impl Iterator<Item = &Arc<LocalParty>> {
        core::iter::once(&self.party)
            .chain(self.change.as_ref().map(|change| &change.party))
            .chain(self.before.as_ref().map(|(party, _)| party))
            .chain(self.telling.backup.as_ref())
    }

    /// Returns true if `local` is the card of the backup party.
    fn is_backup(&self, local: &Card) -> bool {
        self.telling
            .backup
            .as_ref()
            .is_some_and(|party| party.card() == *local)
    }

    /// Something signed since the restore was shown, and that is durable,
    /// with `durable` the generation on disk.
    fn shown_by(&self, durable: u64) -> bool {
        self.records.open.as_ref().is_some_and(|open| open.shown)
            && durable >= self.telling.shown_at
    }

    /// The user's confirmation is due before anything shows the new state
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.3): the identity was
    /// recovered on this device, contacts are pending (a record of the
    /// recovery is open only while one is), and nothing signed since the
    /// restore was shown.
    fn confirmation_due(&self) -> bool {
        !self.restoring && self.records.open.as_ref().is_some_and(|open| !open.shown)
    }

    /// The digest of `identity` is kept: a pending contact the user removed
    /// while another was pending (`docs/STAGE4_1_RECOVERY.md` section 11.2).
    fn digest_kept(&self, identity: &Identity) -> bool {
        self.records.open.as_ref().is_some_and(|open| {
            let digest = open.digest_of(identity.as_bytes());
            open.removed.contains(&digest)
        })
    }

    /// Refuses an operation that would show the new state while the
    /// confirmation is due.
    fn refuse_unconfirmed(&self) -> Result<(), StoreError> {
        if self.confirmation_due() {
            Err(StoreError::ConfirmationDue)
        } else {
            Ok(())
        }
    }

    /// The stage of a recovery, as the marks of a backup keep it.
    const fn stage(&self) -> RecoveryStage {
        if self.restoring {
            RecoveryStage::Restoring
        } else if self.records.open.is_some() {
            RecoveryStage::Telling
        } else {
            RecoveryStage::None
        }
    }

    /// The commitment of the transport keys that answer now: those of a
    /// change once it is switched.
    fn answering_keys(&self) -> [u8; 32] {
        match &self.change {
            Some(change) if change.switched => *change.credential.transport_commitment(),
            _ => *self.credential.transport_commitment(),
        }
    }

    /// Signs nothing: the identity is restoring, abandoned, or its
    /// authority keys are gone.
    fn signs_nothing(&self) -> bool {
        self.restoring || self.authority.is_none() || self.log.head().is_abandoned()
    }
}

/// A recovery kit as the user gives it back (`docs/PROTOCOL.md` section
/// 19.2): scanned from its sheet, which names the head it was made for, or
/// typed, the secret alone.
pub enum ReadKit {
    /// The QR form.
    Sheet(KitSheet),
    /// The typed form, read for the identity it was typed for.
    Typed(RecoveryKit),
}

impl ReadKit {
    /// The kit, if it is the kit of the head of `log`, checked before
    /// anything is signed with it (`docs/PROTOCOL.md` sections 16.4, step
    /// 1, and 19.3): the head committed to its rotation keys, and a sheet
    /// names the head's identity, sequence number and digest. A kit that an
    /// earlier state committed to was used by the event that left that
    /// state, and is refused with [`StoreError::UsedKit`]; any other with
    /// [`StoreError::WrongKit`].
    fn checked(&self, log: &KeyLog) -> Result<&RecoveryKit, StoreError> {
        let head = log.head();
        let (kit, matches) = match self {
            Self::Sheet(sheet) => (sheet.kit(), sheet.matches_head(head)),
            Self::Typed(kit) => (kit, kit.matches_head(head)),
        };
        if matches {
            return Ok(kit);
        }
        let commitment = kit.commitment();
        let used = log
            .events()
            .iter()
            .rev()
            .skip(1)
            .any(|event| *event.next_commitment() == commitment);
        Err(if used {
            StoreError::UsedKit
        } else {
            StoreError::WrongKit
        })
    }
}

impl fmt::Debug for ReadKit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Sheet(_) => "ReadKit::Sheet",
            Self::Typed(_) => "ReadKit::Typed",
        })
    }
}

/// The two parties of the new transport keys signed at the end of a
/// recovery on the device: one that answers no fetch under the old keys,
/// while contacts are pending, and one that does, as any change.
struct Parties {
    quiet: Arc<LocalParty>,
    retiring: Arc<LocalParty>,
}

/// A rotation signed and not installed yet.
struct Rotated {
    /// The digest of the head it leaves.
    from: [u8; 32],
    log: KeyLog,
    authority: CompositeSecretKey,
    credential: VerifiedCredential,
    party: Arc<LocalParty>,
    /// The secret of the kit the new head commits to.
    secret: Zeroizing<[u8; 32]>,
}

/// One local change of transport keys, as its identity numbers them:
/// progress recorded for one change never counts for another, of this
/// identity or of another. Each identity starts its numbers at random.
/// Local, and not kept across a restart; a change read from the vault gets
/// a new number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChangeId {
    instance: u64,
    number: u64,
}

/// A successor credential to announce on one session, with what its
/// completion ([`LocalIdentity::mark_announced`]) is checked against: the
/// change it belongs to, the contact it is for (that very contact, not
/// another one made later for the same identity) and the session it goes
/// out on. Only [`LocalIdentity::announcement_for`] makes one.
#[derive(Clone)]
pub struct Announcement {
    update: EndpointUpdate,
    change: ChangeId,
    peer: VerifiedCredential,
    pub(crate) withdrawal: Withdrawal,
    contact: u64,
}

/// Proof that the update of an [`Announcement`] was written on the session
/// it was made for. Only [`crate::link::Link::announce`] makes one, and
/// only it makes an announcement count ([`LocalIdentity::mark_announced`]).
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
    /// The EndpointUpdate that carries the successor credential.
    pub const fn update(&self) -> &EndpointUpdate {
        &self.update
    }

    /// The change it belongs to.
    pub const fn change(&self) -> ChangeId {
        self.change
    }
}

impl fmt::Debug for Announcement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Announcement")
            .field("change", &self.change)
            .finish_non_exhaustive()
    }
}

/// Where a local change of transport keys stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeState {
    /// No change.
    None,
    /// The new keys exist and are announced to contacts on sessions of the
    /// old keys; the identity still answers with the old keys.
    Announcing,
    /// The identity answers with the new keys, and dials with them every
    /// contact that holds them as the announced successor.
    Switched,
}

/// Where the recovery kit of the identity stands
/// (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KitStanding {
    /// The kit waits for the user to confirm it; the device holds its
    /// secret. Until then a theft of the device is a theft of the identity.
    Waiting,
    /// The kit waits for the user, and the device no longer holds it: a
    /// vault opened without its kit file, a backup. The user may still
    /// confirm a sheet it kept.
    WaitingElsewhere,
    /// The user confirmed the kit; the device erased it.
    Confirmed,
    /// The user declined the kit: the identity can never rotate, be
    /// recovered or be abandoned.
    Declined,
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
    /// What an EndpointUpdate, or the LogPage that answered a LogRequest,
    /// did to the contact.
    pub announced: Option<Announced>,
    /// What became of a contact request from a stranger.
    pub request: Option<Result<(), Dropped>>,
    /// The contact confirmed a session made with the new keys of a local
    /// change of transport keys.
    pub promoted_successor: bool,
    /// A page of the identity's own log, given to a restoring initiator
    /// (`docs/PROTOCOL.md` section 4.8): what it did to the log.
    pub restored: Option<OwnLog>,
}

/// What a backup saved now holds of an identity: the marks kept once it is
/// saved ([`LocalIdentity::before_backup`], [`LocalIdentity::note_backup`]).
#[derive(Clone, Copy, Debug)]
pub struct BackupNote {
    marks: BackupMarks,
    /// The contacts added and removed since the last backup, counted when
    /// the marks were taken: the backup holds them.
    added: u32,
    removed: u32,
}

/// The backup's head against the device's. Where a recovery was undone
/// on this device, a backup that goes further, or parted from the device
/// after the head the recovery rotated from, holds that recovery.
fn head_against(device: &KeyLog, backup: &KeyLog, undone: bool) -> HeadAgainst {
    match device.join(backup) {
        Ok(Offer::Held) => match device.count().saturating_sub(backup.count()) {
            0 => HeadAgainst::Same,
            behind => HeadAgainst::Behind(behind),
        },
        Ok(Offer::Longer(_) | Offer::SecondHistory(_)) if undone => HeadAgainst::Undone,
        Ok(Offer::Longer(longer)) => {
            HeadAgainst::Ahead(longer.count().saturating_sub(device.count()))
        }
        Ok(Offer::SecondHistory(_) | Offer::Ask(_)) | Err(_) => HeadAgainst::SecondHistory,
    }
}

/// A sheet against `log`; the number of a sheet is 1 for the inception's,
/// one more after each move.
fn sheet_standing(kit: &RecoveryKit, log: &KeyLog) -> SheetStanding {
    if kit.matches_head(log.head()) {
        return SheetStanding::Current(log.count());
    }
    let commitment = kit.commitment();
    log.events()
        .iter()
        .enumerate()
        .rev()
        .skip(1)
        .find(|(_, event)| *event.next_commitment() == commitment)
        .map_or(SheetStanding::Unknown, |(index, _)| {
            SheetStanding::Used(
                u64::try_from(index).map_or(u64::MAX, |index| index.saturating_add(1)),
            )
        })
}

/// The commitment of the transport keys that answer in a stored identity.
fn stored_answering(stored: &StoredIdentity) -> [u8; 32] {
    match &stored.change {
        Some(change) if change.switched => *change.credential.transport_commitment(),
        _ => *stored.credential.transport_commitment(),
    }
}

/// What a page of its own log did to a restoring identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnLog {
    /// Nothing: the identity holds it already.
    Held,
    /// The log was taken: the identity knows of a later head.
    Taken,
    /// The page starts after the log held: a later connection brings the
    /// rest.
    Ask,
    /// The page shows a second history of the identity: it is in conflict,
    /// and rotates nothing until the user decides (section 19.3).
    Conflict,
    /// The log did not fit the vault and was not kept.
    NotKept,
    /// The pages of a check of a pending contact agree with the log, after
    /// the first round: the session the device opens to it right after is
    /// its show (`docs/PROTOCOL.md` section 19.3).
    Agreed,
    /// The pages of a check hold an event after the head the device rotated
    /// from, and nothing signed since the restore was shown: all of it was
    /// undone, and the identity restores again from the longer log (T6a,
    /// `docs/STAGE4_1_RECOVERY.md` section 4.6).
    Dropped,
}

/// What the store needs to know about one session, to announce a successor
/// on it ([`LocalIdentity::announcement_for`]) and to apply what arrived on
/// it ([`crate::link::Arrived`]). Only a link makes one
/// ([`crate::link::Link::session_ref`]), and only the identity whose
/// contact store admitted the session accepts it: a session of one local
/// identity changes nothing at another, nor at a later identity of the same
/// keys (S40).
#[derive(Clone, Copy, Debug)]
pub struct SessionRef<'a> {
    /// The credential the peer authenticated with.
    pub(crate) peer: &'a VerifiedCredential,
    /// The local card the session was made with.
    pub(crate) local: &'a Card,
    /// The withdrawal of its link.
    pub(crate) withdrawal: &'a Withdrawal,
    /// Which side opened it: only a session this device opened shows what
    /// the contact holds (`docs/PROTOCOL.md` sections 4.7 and 19.3).
    pub(crate) initiator: Initiator,
}

/// What to do to reach a contact: the card to fetch the credential with,
/// or the credentials to dial, in order. It holds no party: the party,
/// which holds the transport keys, stays in this crate, and
/// [`crate::link::dial`] makes the plan again itself, with the party, when
/// it dials.
#[derive(Clone)]
pub struct DialPlan {
    /// The local card the contact is dialed with.
    local: Card,
    /// What to do.
    pub plan: Plan,
}

impl DialPlan {
    /// The local card the contact is dialed with: of the old keys or, after
    /// a switch it was announced, of the new ones.
    pub const fn local_card(&self) -> &Card {
        &self.local
    }
}

impl fmt::Debug for DialPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialPlan")
            .field("fetch", &self.plan.fetch.is_some())
            .field("dial", &self.plan.dial.len())
            .finish_non_exhaustive()
    }
}

/// One local identity.
///
/// Its [`Installation`] owns it. Once the installation is closed (its last
/// handle dropped), the identity is closed as if it were deleted
/// ([`Self::is_closed`]): it refuses every change
/// ([`StoreError::Failed`]), admits nobody, withdraws its sessions and
/// hands out no party, secret or credential; what it decided could no
/// longer be made durable. Keep the installation for as long as the
/// identity is used.
pub struct LocalIdentity {
    identity: Identity,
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
    isolation: Mutex<HashMap<Identity, IsolationGroup>>,
    shared: Weak<Shared>,
    durability: Arc<Durability>,
    quota: Arc<Quota>,
    /// Turns true when the identity is closed.
    closed: watch::Sender<bool>,
    /// Counts the rotations and the abandonment of the identity once they
    /// are durable: the sessions that run send the new state
    /// (`docs/PROTOCOL.md` section 16.4, step 5).
    presented: watch::Sender<u64>,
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

/// What a new [`LocalIdentity`] is made of.
struct Parts {
    id: IdentityId,
    keys: Keys,
    settings: Settings,
    contacts: ContactStore,
    invitations: Invitations,
}

impl LocalIdentity {
    fn new(parts: Parts, shared: &Arc<Shared>) -> Self {
        let Parts {
            id,
            keys,
            settings,
            contacts,
            invitations,
        } = parts;
        contacts.set_restored(keys.restoring || keys.records.open.is_some());
        Self {
            identity: keys.log.identity(),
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
            shared: Arc::downgrade(shared),
            durability: shared.durability.clone(),
            quota: shared.quota.clone(),
            closed: watch::Sender::new(false),
            presented: watch::Sender::new(0),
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
    pub const fn identity(&self) -> &Identity {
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

    /// The card of the credential the identity answers with: what the user
    /// hands to others, without a capability.
    pub fn card(&self) -> Card {
        let durable = self.durability.durable();
        lock(&self.keys).answering(durable).card()
    }

    /// [`Self::card`], for the user to show, save, copy or print. Refused
    /// with [`StoreError::ConfirmationDue`] while the identity, recovered
    /// on this device, waits for the user's confirmation before it shows
    /// its new state (`docs/STAGE4_1_RECOVERY.md` section 4.3).
    pub fn card_to_show(&self) -> Result<Card, StoreError> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        keys.refuse_unconfirmed()?;
        Ok(keys.answering(durable).card())
    }

    /// Returns true while the identity, recovered on this device, waits for
    /// the user's confirmation before an operation shows its new state:
    /// contacts are pending and nothing signed since the restore was shown
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.3).
    pub fn confirmation_due(&self) -> bool {
        lock(&self.keys).confirmation_due()
    }

    /// The user confirmed that the new state may be shown
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.3): `shown` is written, and no
    /// later operation of this recovery asks again, since a later event
    /// found can then no longer undo it (T6b instead of T6a). Nothing else
    /// changes: no contact is told by this. Durable when this returns; a
    /// confirmation that is not due changes nothing.
    pub async fn confirm_recovery(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if !keys.confirmation_due() {
                return Ok(());
            }
            self.mark_shown(&mut keys)
        };
        self.commit(generation).await
    }

    /// The credential the identity answers with.
    pub fn credential(&self) -> VerifiedCredential {
        let durable = self.durability.durable();
        lock(&self.keys).answering(durable).credential().clone()
    }

    /// The identity's own log.
    pub fn log(&self) -> KeyLog {
        lock(&self.keys).log.clone()
    }

    /// The endpoint of the identity: its Onion Service.
    pub fn endpoint(&self) -> OnionServiceKey {
        *lock(&self.keys).credential.endpoint()
    }

    /// Returns true if the identity is restoring from a backup.
    pub fn is_restoring(&self) -> bool {
        lock(&self.keys).restoring
    }

    /// Returns true once the identity's own log ends in its abandonment.
    pub fn is_abandoned(&self) -> bool {
        lock(&self.keys).log.head().is_abandoned()
    }

    /// A second history of the identity that a contact showed it, if any.
    pub fn own_conflict(&self) -> Option<SecondHistory> {
        lock(&self.keys).conflict.clone()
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

    /// The party that answers inbound handshakes and fetches, for
    /// [`crate::link::answer`] and nothing else: it holds the transport
    /// keys, and does not leave this crate. Fails with
    /// [`StoreError::Failed`] once the identity was closed: its keys are
    /// used for nothing more.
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
    /// when its installation closes. From here on nothing that holds or
    /// uses one of its secrets is handed out: the copies of the secret
    /// bytes it kept for the vault are erased, the capabilities and the
    /// pending requests are dropped, and every getter of a secret, a party
    /// or a credential fails or returns nothing. A party that was handed
    /// out earlier, to a handshake in progress, keeps its transport keys
    /// until it is dropped, and so do the parties this object holds, until
    /// it is dropped. The room the identity took in the vault is given
    /// back.
    fn close(&self) {
        let own = {
            let keys = lock(&self.keys);
            identity_accounted_len(keys.log.events().len())
        };
        if !self.contacts.is_closed() {
            self.quota.change(own, 0, By::User);
        }
        self.contacts.close();
        {
            let mut keys = lock(&self.keys);
            *keys.transport = [0; TRANSPORT_SECRET_KEYS_LEN];
            keys.authority = None;
            keys.onion = None;
            keys.kit.secret = None;
            // From here on it shows the credential it answered with, which
            // is public and grants nothing.
            let durable = self.durability.durable();
            if let Some(change) = keys.change.take() {
                if change.switched_by(durable) {
                    keys.party = change.party;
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
    ) -> Result<(InboundAdmission, u64), SessionError> {
        self.contacts
            .admit_inbound(peer, withdrawal, crate::link::now())
    }

    pub(crate) fn admit_outbound<'k>(
        &self,
        peer: OutboundPeer<'k>,
        withdrawal: &Withdrawal,
    ) -> Result<(OutboundAdmission<'k>, u64), SessionError> {
        self.contacts.admit_outbound(peer, withdrawal)
    }

    /// The isolation group for `contact`: one per pair of this identity
    /// and that contact, made on first use and kept for the life of the
    /// process (S42). Never written anywhere.
    pub fn isolation(&self, contact: &Identity) -> Result<IsolationGroup, TorError> {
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
    pub async fn import(&self, card: &Card) -> Result<ImportOutcome, StoreError> {
        let (outcome, generation) = {
            // The keys are held for a contact that may be pending again
            // (R), while a recovery is open, and before the queue, as
            // everywhere. A recovery that opens meanwhile has kept no digest
            // yet; one that ends leaves none to match.
            let recovering = lock(&self.keys).records.open.is_some();
            let mut keys = recovering.then(|| lock(&self.keys));
            // A new contact would be given the new state: the confirmation
            // of section 4.3 comes first. A contact held already, or one
            // whose digest is kept (R), is shown nothing new.
            if let Some(keys) = keys.as_ref() {
                if keys.confirmation_due()
                    && self.contacts.contact_id(card.identity()).is_none()
                    && !keys.digest_kept(card.identity())
                {
                    return Err(StoreError::ConfirmationDue);
                }
            }
            // The queue is locked across the change of the record and the
            // removal of the sender's request, so that a request queued
            // after this, for a record changed again, is not taken out.
            let mut requests = lock(&self.requests);
            let (outcome, mut generation) = self.contacts.import(card)?;
            if let Some(keys) = keys.as_mut() {
                if outcome == ImportOutcome::Created && self.pending_again(keys, card.identity()) {
                    generation = generation.max(self.durability.bump());
                }
            }
            self.hook("forgetting");
            requests.forget(card.identity());
            (outcome, generation)
        };
        self.commit(generation).await?;
        Ok(outcome)
    }

    /// The user confirmed `credential`, shown as the pending successor of a
    /// contact. Durable when this returns.
    pub async fn confirm_pending(&self, credential: &VerifiedCredential) -> Result<(), StoreError> {
        let generation = self.contacts.confirm_pending(credential)?;
        self.commit(generation).await
    }

    /// The user confirmed `endpoint`, the endpoint of the active credential
    /// of the contact `identity`, for dialing. Durable when this returns.
    pub async fn confirm_dial(
        &self,
        identity: &Identity,
        endpoint: &OnionServiceKey,
    ) -> Result<(), StoreError> {
        let generation = self.contacts.confirm_dial(identity, endpoint)?;
        self.commit(generation).await
    }

    /// Blocks `identity`. Its sessions as a contact are withdrawn at once;
    /// durable when this returns.
    pub async fn block(&self, identity: &Identity) -> Result<(), StoreError> {
        let generation = {
            // As for an import: one step with the queue locked.
            let mut keys = lock(&self.keys);
            let mut requests = lock(&self.requests);
            let generation = self.removing(&mut keys, identity, |kept| {
                self.contacts.block_keeping(identity, kept)
            })?;
            self.hook("forgetting");
            requests.forget(identity);
            generation
        };
        self.commit(generation).await
    }

    /// Unblocks `identity`. Durable when this returns.
    pub async fn unblock(&self, identity: &Identity) -> Result<(), StoreError> {
        let generation = self.contacts.unblock(identity)?;
        self.commit(generation).await
    }

    /// Every blocked identity.
    pub fn blocked(&self) -> Vec<Identity> {
        self.contacts.blocked()
    }

    /// Deletes the contact `identity`. Its sessions are withdrawn at once;
    /// durable when this returns.
    pub async fn delete(&self, identity: &Identity) -> Result<(), StoreError> {
        let generation = {
            let mut keys = lock(&self.keys);
            self.removing(&mut keys, identity, |kept| {
                self.contacts.delete_keeping(identity, kept)
            })?
        };
        self.commit(generation).await
    }

    /// Removes the record of `identity` with `remove`, which counts the
    /// bytes it is given besides the record it leaves (D,
    /// `docs/STAGE4_1_RECOVERY.md` section 11.2): a pending contact removed
    /// while another stays pending leaves the digest of its identity, and
    /// nothing else of it; the last one leaves no contact pending, and the
    /// recovery ends in the same write (T8). The caller holds the keys.
    fn removing(
        &self,
        keys: &mut Keys,
        identity: &Identity,
        remove: impl FnOnce(usize) -> Result<u64, StoreError>,
    ) -> Result<u64, StoreError> {
        if keys.records.open.is_none() || !self.contacts.is_pending(identity) {
            return remove(0);
        }
        let others = self
            .contacts
            .pending()
            .iter()
            .any(|pending| pending != identity);
        if !others {
            let generation = remove(0)?;
            return Ok(generation.max(self.pending_ended(keys, identity, true)));
        }
        let generation = remove(DIGEST_LEN)?;
        if let Some(open) = keys.records.open.as_mut() {
            let digest = open.digest_of(identity.as_bytes());
            if open.removed.contains(&digest) {
                // Counted once: the record kept nothing new.
                self.quota.change(DIGEST_LEN, 0, By::User);
            } else {
                open.removed.push(digest);
            }
        }
        Ok(generation.max(self.pending_ended(keys, identity, false)))
    }

    /// Makes the record of `identity`, made now, pending again if the
    /// digest of its identity is kept (R, `docs/STAGE4_1_RECOVERY.md`
    /// section 11.2): it is given the backup party, nothing new, and joins
    /// the first round if that is not over. The digest goes in the same
    /// write. Returns true if the vault has to be written. The caller holds
    /// the keys.
    fn pending_again(&self, keys: &mut Keys, identity: &Identity) -> bool {
        let Some(open) = keys.records.open.as_mut() else {
            return false;
        };
        let digest = open.digest_of(identity.as_bytes());
        let Some(at) = open.removed.iter().position(|held| *held == digest) else {
            return false;
        };
        if !self.contacts.mark_pending(identity) {
            return false;
        }
        open.removed.remove(at);
        self.quota.change(DIGEST_LEN, 0, By::User);
        true
    }

    /// What follows the end of the pending mark of `peer`: if no contact
    /// is pending any more, the recovery ends (T8); otherwise the first
    /// round may be over. `removed` says that the mark ended because the
    /// user removed the contact. The caller holds the keys; returns the
    /// generation of the write.
    fn pending_ended(&self, keys: &mut Keys, peer: &Identity, removed: bool) -> u64 {
        keys.telling.forget(peer);
        if self.contacts.pending().is_empty() {
            self.end_telling(keys, u16::from(removed), 0);
        } else {
            Self::round_over(keys, &self.contacts.pending());
        }
        self.durability.bump()
    }

    /// No contact is pending any more (T8), or the user ended the wait
    /// (T9): the record of the recovery, its salt, the digests and the
    /// backup party are erased, and the summary of the recovery is kept
    /// until the user dismisses it. `removed` contacts were removed in the
    /// same write besides the digests; `not_waited` were still pending.
    /// The caller holds the keys, and writes the vault.
    fn end_telling(&self, keys: &mut Keys, removed: u16, not_waited: u16) {
        let Some(mut open) = keys.records.open.take() else {
            return;
        };
        let digests = open.removed.len();
        self.quota
            .change(digests.saturating_mul(DIGEST_LEN), 0, By::User);
        let count = |value: usize| u16::try_from(value).unwrap_or(u16::MAX);
        keys.records.summary = Some(RecoverySummary {
            told: count(self.contacts.told()),
            removed: count(digests).saturating_add(removed),
            not_waited,
        });
        open.salt.zeroize();
        open.removed.zeroize();
        self.contacts.end_recovery();
        self.contacts.end_restore();
        keys.telling = Telling::default();
        // No contact is pending: the holder of a card of the old keys may
        // fetch the new state, as during any change (section 18.2). A party
        // that cannot be made again keeps answering no such fetch.
        let retired = *keys.credential.transport_commitment();
        let log = keys.log.clone();
        if let Some(change) = keys.change.as_mut() {
            if let Ok(party) = party(
                &change.transport,
                &change.credential,
                &log,
                Some(&retired),
                false,
            ) {
                change.party = party;
            }
        }
    }

    /// Ends the first round if every contact still pending had a counted
    /// attempt in it (`docs/STAGE4_1_RECOVERY.md` section 4.4). Returns
    /// true if it ended. The caller holds the keys, and writes the vault.
    fn round_over(keys: &mut Keys, pending: &[Identity]) -> bool {
        let Some(open) = keys.records.open.as_mut() else {
            return false;
        };
        if open.round != Round::Begun
            || !pending
                .iter()
                .all(|peer| keys.telling.attempted.contains(peer))
        {
            return false;
        }
        open.round = Round::Over;
        keys.telling.attempted.clear();
        true
    }

    /// Sets `shown` (T5, T7), if it is not set, and returns the generation
    /// that makes it durable. The caller holds the keys.
    fn mark_shown(&self, keys: &mut Keys) -> u64 {
        match keys.records.open.as_mut() {
            Some(open) if !open.shown => {
                open.shown = true;
                keys.telling.shown_at = u64::MAX;
                let generation = self.durability.bump();
                keys.telling.shown_at = generation;
                generation
            }
            _ => self.durability.applied(),
        }
    }

    /// Marks the verification of a contact. Durable when this returns.
    pub async fn set_verified(
        &self,
        identity: &Identity,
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
    pub fn contact(&self, identity: &Identity) -> Option<ContactView> {
        let keys = lock(&self.keys);
        self.contacts.view(identity, keys.change_id())
    }

    /// Returns true if the record of `identity` opens no session: in
    /// conflict, abandoned, or with a newer log not kept. Nothing queued
    /// for it would leave.
    pub fn opens_no_session(&self, identity: &Identity) -> bool {
        self.contacts.opens_no_session(identity)
    }

    /// Every remote identity with a record.
    pub fn known(&self) -> Vec<Identity> {
        self.contacts.identities()
    }

    /// The kind of record of `identity`.
    pub fn kind(&self, identity: &Identity) -> RecordKind {
        self.contacts.kind(identity)
    }

    /// What to do to reach `identity`, or `None` if it is not a contact or
    /// the local identity was deleted.
    pub fn dial_plan(&self, identity: &Identity) -> Option<DialPlan> {
        let (local, plan) = self.dial_party(identity)?;
        Some(DialPlan {
            local: local.card(),
            plan,
        })
    }

    /// The plan of [`Self::dial_plan`] with the party to dial with, for
    /// [`crate::link::dial`] alone.
    pub(crate) fn dial_party(&self, identity: &Identity) -> Option<(Arc<LocalParty>, Plan)> {
        let durable = self.durability.durable();
        let mut keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let plan = self.contacts.plan(identity)?;
        let view = self.contacts.view(identity, keys.change_id())?;
        // During a change of transport keys, a contact that holds the new
        // keys as the announced successor is dialed with them once the
        // identity has switched, durably; any other contact with the old
        // keys, on whose session the successor is announced.
        //
        // While contacts are pending (`docs/PROTOCOL.md` section 19.3), a
        // pending contact is dialed with the backup party, for a check, and
        // with the old-keys party only on the session right after a check
        // whose pages agreed, once `shown` is durable: that session is its
        // show. A contact that was not held when the identity rotated is
        // dialed with the new keys, once the switch and `shown` are
        // durable: it never held the old ones.
        let local = if keys.records.open.is_some() && self.contacts.is_pending(identity) {
            if keys.telling.agreed.contains(identity) && keys.shown_by(durable) {
                keys.presenting(durable)
            } else {
                // A check: whether it began after the first round decides
                // whether it may show the rotation.
                let after = keys
                    .records
                    .open
                    .as_ref()
                    .is_some_and(|open| open.round == Round::Over);
                keys.telling.checks.insert(*identity, after);
                keys.telling.backup.clone()?
            }
        } else if keys.records.open.is_some() && !self.contacts.is_earlier(identity) {
            match &keys.change {
                Some(change) if change.switched_by(durable) && keys.shown_by(durable) => {
                    change.party.clone()
                }
                _ => return None,
            }
        } else {
            match &keys.change {
                Some(change) if change.switched_by(durable) && view.successor_announced => {
                    change.party.clone()
                }
                _ => keys.presenting(durable),
            }
        };
        Some((local, plan))
    }

    /// Every contact the identity's own events are carried to: those whose
    /// record still opens sessions.
    pub fn reachable(&self) -> Vec<Identity> {
        self.contacts.reachable()
    }

    // --- Messages -------------------------------------------------------

    /// Applies what a received message changes in the durable state, in
    /// the store and only while its session stands for the contact:
    /// `MarkAccepted`, an EndpointUpdate or the LogPage that answers a
    /// LogRequest, a contact request from a stranger, the confirmation of a
    /// session made with the new keys of a local change of transport keys,
    /// and a page of the identity's own log given to it while it restores.
    /// Only what a link returned is applied, for the session it arrived on:
    /// the message and the actions are the ones that session delivered and
    /// decided, while its link lives and once: an apply that is cancelled
    /// counts as done, and a second one fails with
    /// [`StoreError::AlreadyApplied`]. Durable when this returns; the
    /// caller carries out the visible actions of the message afterwards,
    /// a LogRequest the result asks for included.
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
            let page = match &received.message {
                Message::EndpointUpdate(update) => Some((update.page(), Some(&**update))),
                Message::LogPage(page) => Some((&**page, arrived.update.as_ref())),
                _ => None,
            };
            if let Some((page, update)) = page {
                let (announced, depends) =
                    self.contacts
                        .announce(session.peer, page, update, session.withdrawal)?;
                applied.announced = Some(announced);
                generation = depends;
            }
        }
        if received.actions.contains(&Action::ConsiderRequest) {
            if let Message::ContactRequest(request) = &received.message {
                applied.request =
                    Some(self.consider(request, session.peer, arrived.log.as_ref())?);
            }
        }
        if received.actions.contains(&Action::Confirmed) {
            // The change whose new keys the session was made with, read and
            // marked with the keys held: the mark is for that change and no
            // other. It is made in the step that finds the session standing
            // for the contact it was admitted for.
            let mut keys = lock(&self.keys);
            if keys.restoring
                && session.initiator == Initiator::Local
                && keys.party.card() == *session.local
                && self.contacts.of_the_backup(session.peer.identity())
            {
                // A contact of the backup admitted a session this device
                // opened with the backup's credential: it holds the log up to
                // the state of that credential (section 19.3, condition 2).
                // A session the contact opened shows nothing of what it
                // holds (section 4.7), and a contact added since the restore
                // holds only what this device gave it.
                let count = keys.party.log().count();
                if self.show_head(&mut keys, session.peer.identity(), count, false) {
                    generation = generation.max(self.durability.bump());
                }
            }
            if let Some(change) = keys
                .change
                .as_ref()
                .filter(|change| change.party.card() == *session.local)
                .map(|change| change.id)
            {
                self.hook("confirming");
                if let Some(depends) =
                    self.contacts
                        .mark_promoted_on(session.peer, session.withdrawal, change)?
                {
                    generation = depends;
                    applied.promoted_successor = true;
                    // A pending contact that authenticated a session with
                    // the new transport keys holds a card of the new state
                    // the user gave it: it is no longer pending, and is
                    // sent nothing it does not hold (T5b).
                    let peer = session.peer.identity();
                    if keys.records.open.is_some() && self.contacts.end_pending(peer) {
                        generation = generation.max(self.pending_ended(&mut keys, peer, false));
                    }
                }
            }
        }
        if received.actions.contains(&Action::Restore) {
            if let Message::LogPage(page) = &received.message {
                let (restored, depends) = self.take_own_page(page, session)?;
                applied.restored = Some(restored);
                generation = generation.max(depends);
            }
        }
        self.commit(generation).await?;
        if applied.restored == Some(OwnLog::Dropped) {
            // The vault no longer names the head of the kit that was
            // undone: the kit file is written without it.
            if let Some(shared) = self.shared.upgrade() {
                let writing = shared.kit_writes.lock().await;
                shared
                    .write_kits(&writing, None)
                    .await
                    .map_err(|error| StoreError::Commit(CommitError::Storage(error)))?;
            }
        }
        Ok(applied)
    }

    /// Takes a page of the identity's own log that a contact gave it while
    /// it restores (`docs/PROTOCOL.md` section 4.8): as any page of a log
    /// (section 17.2), from the log it holds. A longer log is taken, in
    /// the room the user's own changes may use; a second history marks the
    /// identity in conflict, and it rotates nothing until the user decides.
    fn take_own_page(
        &self,
        page: &LogPage,
        session: SessionRef<'_>,
    ) -> Result<(OwnLog, u64), StoreError> {
        let peer = session.peer.identity();
        let mut keys = lock(&self.keys);
        if self.is_closed() {
            return Ok((OwnLog::Held, self.durability.applied()));
        }
        if !keys.restoring {
            let outcome = self.checked_pages(&mut keys, page, session)?;
            return Ok((outcome, self.durability.applied()));
        }
        // What this contact holds of the identity's log, for condition 2 of
        // section 19.3.
        if self.show_head(&mut keys, peer, page.count(), true) {
            self.durability.bump();
        }
        let offer = keys
            .log
            .offer(page.events())
            .map_err(|_| StoreError::Protocol(ProtocolError::InvalidValue))?;
        let outcome = match offer {
            Offer::Held => OwnLog::Held,
            Offer::Ask(_) => OwnLog::Ask,
            Offer::SecondHistory(evidence) => {
                if keys.conflict.is_none() {
                    keys.conflict = Some(evidence);
                    self.durability.bump();
                }
                OwnLog::Conflict
            }
            Offer::Longer(longer) => {
                // The parties go on presenting the backup's credential with
                // the log up to its key state: the contacts give the rest.
                let presented = party(
                    &keys.transport,
                    &keys.credential,
                    &longer,
                    keys.retired.as_ref(),
                    true,
                )?;
                let before = identity_accounted_len(keys.log.events().len());
                let after = identity_accounted_len(longer.events().len());
                if !self.quota.change(before, after, By::User) {
                    return Ok((OwnLog::NotKept, self.durability.applied()));
                }
                // The authority keys the device holds are those of the
                // backup's state, which is no longer the head: they sign
                // nothing more, and are dropped.
                keys.log = longer;
                keys.authority = None;
                keys.party = presented;
                self.durability.bump();
                OwnLog::Taken
            }
        };
        Ok((outcome, self.durability.applied()))
    }

    /// The pages a pending contact sent on a check (`docs/PROTOCOL.md`
    /// section 19.3): on a session this device opened with the backup
    /// party. Pages that agree with the log (they stop at or before the
    /// head the device rotated from, or hold its rotation) make the session
    /// the device opens to the contact right after its show, once the
    /// first round is over; `shown` is then written before that session
    /// presents anything. Pages that end before the contact's count and
    /// before the rotation prove neither, and show nothing. An event after
    /// the head rotated from that is not the rotation is a second history:
    /// the identity is in conflict with itself, and shows nothing more to
    /// any pending contact. Any other page on any other session changes
    /// nothing. The caller holds the keys, and writes the vault.
    fn checked_pages(
        &self,
        keys: &mut Keys,
        page: &LogPage,
        session: SessionRef<'_>,
    ) -> Result<OwnLog, StoreError> {
        let peer = session.peer.identity();
        let Some(open) = keys.records.open.as_ref() else {
            return Ok(OwnLog::Held);
        };
        if session.initiator != Initiator::Local
            || !keys.is_backup(session.local)
            || !self.contacts.is_pending(peer)
        {
            return Ok(OwnLog::Held);
        }
        let (rotated_from, round, shown) = (open.rotated_from, open.round, open.shown);
        let offer = keys
            .log
            .offer(page.events())
            .map_err(|_| StoreError::Protocol(ProtocolError::InvalidValue))?;
        let taken = u64::try_from(page.events().len()).unwrap_or(u64::MAX);
        let end = page.first_sequence().saturating_add(taken);
        Ok(match offer {
            // Another event where the device's rotation is: the kit was
            // used, or someone rotated first. Nothing shown, it is all
            // undone (T6a); otherwise the identity is in conflict with
            // itself, and shows nothing more to any pending contact (T6b).
            Offer::SecondHistory(evidence)
                if !shown && evidence.event().sequence() == rotated_from =>
            {
                self.drop_recovery(keys, page, peer)?
            }
            Offer::SecondHistory(evidence) => {
                if keys.conflict.is_none() {
                    keys.conflict = Some(evidence);
                    keys.telling.agreed.clear();
                    keys.telling.showing.clear();
                    self.durability.bump();
                }
                OwnLog::Conflict
            }
            Offer::Ask(_) => OwnLog::Ask,
            // Events after the device's own head: a copy of this profile
            // moved on elsewhere. They are not taken by an identity that
            // recovered here, and nothing is shown to the contact (limit
            // L10 and case 33 of `docs/STAGE4_1_RECOVERY.md` section 6).
            Offer::Longer(_) => {
                if let Some(tried) = keys.telling.tried.get_mut(peer) {
                    tried.1 = AttemptOutcome::LaterMove;
                }
                OwnLog::Held
            }
            Offer::Held => {
                // The events held agree; they prove what the contact holds
                // if they reach its count, or hold the rotation.
                if end < page.count() && end <= rotated_from {
                    OwnLog::Ask
                } else if round == Round::Over
                    && keys.telling.after_round(peer)
                    && keys.conflict.is_none()
                {
                    keys.telling.agreed.insert(*peer);
                    self.mark_shown(keys);
                    OwnLog::Agreed
                } else {
                    OwnLog::Held
                }
            }
        })
    }

    /// Undoes everything signed since the restore, which nobody was shown
    /// (T6a, `docs/STAGE4_1_RECOVERY.md` section 4.6): the events, their
    /// authority keys and kit, the change of transport keys and its new
    /// keys. The page is taken against the log up to the head the device
    /// rotated from, and the identity restores again from the longer log,
    /// answering with the backup's keys; only the kit of the new head can
    /// end that restore. The digests and the salt go; the record of the
    /// drop keeps the sheets made and the backups saved since the restore
    /// until the user dismisses its notice. A longer log that does not fit
    /// the vault is not kept: the identity restores from the head it
    /// rotated from. The caller holds the keys, writes the vault, and then
    /// the kit file.
    fn drop_recovery(
        &self,
        keys: &mut Keys,
        page: &LogPage,
        peer: &Identity,
    ) -> Result<OwnLog, StoreError> {
        let Some(open) = keys.records.open.as_ref() else {
            return Ok(OwnLog::Held);
        };
        let count = usize::try_from(open.rotated_from).map_err(|_| invalid_key())?;
        let events = keys.log.events().get(..count).ok_or_else(invalid_key)?;
        let before =
            KeyLog::new(&keys.log.identity(), events.to_vec()).map_err(|_| invalid_key())?;
        let held = identity_accounted_len(keys.log.events().len());
        let (log, outcome) = match before
            .offer(page.events())
            .map_err(|_| StoreError::Protocol(ProtocolError::InvalidValue))?
        {
            Offer::Longer(longer)
                if self.quota.change(
                    held,
                    identity_accounted_len(longer.events().len()),
                    By::User,
                ) =>
            {
                (longer, OwnLog::Dropped)
            }
            _ => {
                self.quota.change(
                    held,
                    identity_accounted_len(before.events().len()),
                    By::User,
                );
                (before, OwnLog::NotKept)
            }
        };
        let backup = open.backup.clone();
        let party = party(&keys.transport, &backup, &log, keys.retired.as_ref(), true)?;
        let Some(mut open) = keys.records.open.take() else {
            return Ok(OwnLog::Held);
        };
        let digests = open.removed.len();
        self.quota
            .change(digests.saturating_mul(DIGEST_LEN), 0, By::User);
        keys.records.drop = Some(StoredDrop {
            time: now_millis(),
            sheets: core::mem::take(&mut open.sheets),
            backups: core::mem::take(&mut open.backups),
        });
        // The marks are those of a backup saved since the restore: it holds
        // the recovery undone, or the restore it came from
        // (`docs/STAGE4_1_RECOVERY.md` section 10).
        if let Some(marks) = keys.records.backup.as_mut() {
            marks.stage = RecoveryStage::Undone;
        }
        open.salt.zeroize();
        open.removed.zeroize();
        keys.log = log;
        keys.authority = None;
        keys.credential = backup;
        keys.party = party;
        keys.change = None;
        keys.before = None;
        keys.kit = Kit {
            state: KitState::Waiting,
            secret: None,
        };
        keys.restoring = true;
        keys.reached.clear();
        keys.telling = Telling::default();
        self.contacts.end_recovery();
        self.contacts.set_restored(true);
        // The contact showed the head of the longer log by its pages.
        self.show_head(keys, peer, page.count(), true);
        self.durability.bump();
        Ok(outcome)
    }

    /// Keeps that `peer` showed the restoring identity a log of `count`
    /// events, by its pages or by its admission: in memory for any peer,
    /// and on the record of a contact, which is kept in the vault. Returns
    /// true if the record changed, and the vault has to be written.
    fn show_head(&self, keys: &mut Keys, peer: &Identity, count: u64, by_pages: bool) -> bool {
        let shown = keys.reached.entry(*peer).or_insert(0);
        *shown = (*shown).max(count);
        self.contacts.record_head(peer, count, by_pages)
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
    pub fn contact_id(&self, identity: &Identity) -> Option<ContactId> {
        self.contacts.contact_id(identity)
    }

    /// Every requested or accepted contact, by the durable identifier of
    /// its record.
    pub fn contact_records(&self) -> Vec<(ContactId, Identity)> {
        self.contacts.contact_ids()
    }

    /// The remote identity of the contact record `contact`, if it is still
    /// the record of its identity: a record deleted or blocked, or made
    /// again since, is not.
    pub fn current_record(&self, contact: &ContactId) -> Option<Identity> {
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
    pub fn is_current(&self, contact: &ContactId, peer: &Identity) -> bool {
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
        // A record that opens no session would keep the message queued for
        // ever: it is refused instead, and nothing is stored.
        if self.contacts.opens_no_session(&peer) {
            return Err(MessageError::Ended);
        }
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

    /// Returns true if `credential` states the active transport keys of its
    /// contact.
    pub(crate) fn is_active_credential(&self, credential: &VerifiedCredential) -> bool {
        self.contacts.is_active(credential)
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
    pub fn conversations_with_queue(&self) -> Vec<(ContactId, Identity)> {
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

    /// Decides what becomes of a contact request from a stranger that
    /// authenticated with `credential` and brought `log`. Fails with
    /// [`StoreError::Failed`] if the identity was deleted.
    fn consider(
        &self,
        request: &ContactRequest,
        credential: &VerifiedCredential,
        log: Option<&KeyLog>,
    ) -> Result<Result<(), Dropped>, StoreError> {
        self.hook("considering");
        // The session of a stranger holds the log its pages brought; one
        // without is a contact's, whose request is not considered.
        let Some(log) = log else {
            return Ok(Err(Dropped::Contact));
        };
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
        let kind = self.contacts.kind(credential.identity());
        self.hook("consider");
        let sender = Sender { credential, log };
        Ok(requests.consider(request, sender, kind, mode, &invitations, durable))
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
        answer: impl FnOnce(&PendingRequest, &mut Keys) -> Result<u64, StoreError>,
    ) -> Result<u64, StoreError> {
        self.check_open()?;
        // The keys before the queue, as everywhere.
        let mut keys = lock(&self.keys);
        let mut requests = lock(&self.requests);
        let pending = requests.get(request).ok_or(StoreError::NotFound)?;
        let sender = *pending.identity();
        let generation = answer(pending, &mut keys)?;
        requests.forget(&sender);
        Ok(generation)
    }

    /// The user accepted the request `request`: its sender becomes an
    /// accepted contact with the credential and the log of that request. A
    /// request that no longer waits, also when its sender has queued
    /// another since, is [`StoreError::NotFound`]. Durable when this
    /// returns.
    pub async fn accept_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation = self.answer_request(request, |pending, keys| {
            // The new contact would be given the new state, unless its
            // digest is kept (R): the confirmation of section 4.3 first.
            if keys.confirmation_due() && !keys.digest_kept(pending.identity()) {
                return Err(StoreError::ConfirmationDue);
            }
            let generation = self
                .contacts
                .accept_request(&pending.credential, &pending.log)?;
            Ok(if self.pending_again(keys, pending.identity()) {
                generation.max(self.durability.bump())
            } else {
                generation
            })
        })?;
        self.commit(generation).await
    }

    /// The user declined the request `request`. Nothing is sent.
    pub async fn decline_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation = self.answer_request(request, |pending, _| {
            self.contacts.decline(pending.identity())
        })?;
        self.commit(generation).await
    }

    /// The user blocked the sender of the request `request`. Its
    /// sessions as a contact are withdrawn at once; durable when this
    /// returns.
    pub async fn block_request(&self, request: RequestId) -> Result<(), StoreError> {
        let generation = self.answer_request(request, |pending, keys| {
            let sender = pending.identity();
            self.removing(keys, sender, |kept| {
                self.contacts.block_keeping(sender, kept)
            })
        })?;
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
    ) -> Result<(InvitationId, Card), StoreError> {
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
    ) -> Result<(InvitationId, Card), StoreError> {
        self.invitation_with(Some(label), true).await
    }

    async fn invitation_with(
        &self,
        label: Option<DisplayName>,
        reuse: bool,
    ) -> Result<(InvitationId, Card), StoreError> {
        self.check_open()?;
        // Its card carries the new state: the confirmation of section 4.3
        // comes first, before anything is written.
        lock(&self.keys).refuse_unconfirmed()?;
        let capability = InvitationCapability::from_bytes(*random::<INVITATION_CAPABILITY_LEN>()?);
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
        // Made now, with the credential the identity answers with once the
        // capability is durable, a switch made durable meanwhile included,
        // and only while the capability is still in the active set: one
        // revoked meanwhile is carried by no card.
        let card = self.invitation_card(id)?;
        Ok((id, card))
    }

    /// The card that carries the capability `id`, again. Fails with
    /// [`StoreError::Failed`] once the identity was deleted.
    pub fn invitation_card(&self, id: InvitationId) -> Result<Card, StoreError> {
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        lock(&self.keys).refuse_unconfirmed()?;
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

    /// A card of the credential the identity answers with, with
    /// `capability`. Never for a deleted identity.
    fn card_with(&self, capability: Option<InvitationCapability>) -> Result<Card, StoreError> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return Err(StoreError::Failed);
        }
        let party = keys.answering(durable);
        Ok(Card::for_credential(
            party.credential().credential(),
            capability,
        ))
    }

    // --- The identity's own credential and log ------------------------------

    /// The EndpointUpdate a responder sends once a session is confirmed,
    /// and either side sends when its log or its credential changes
    /// (`docs/PROTOCOL.md` section 8.8): the credential of the party the
    /// session was made with, `local`, and the last page of the log. `None`
    /// once the identity was closed, or for a card of no party it holds.
    pub fn update_for(&self, local: &Card) -> Option<EndpointUpdate> {
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let party = keys.parties().find(|party| party.card() == *local)?;
        EndpointUpdate::new(party.log(), party.credential().credential()).ok()
    }

    /// The count of the identity's own log that the party of `local`
    /// presented: what a session made with it showed the contact. 0 for a
    /// party the identity no longer holds.
    pub(crate) fn shown_by(&self, local: &Card) -> u64 {
        lock(&self.keys)
            .parties()
            .find(|party| party.card() == *local)
            .map_or(0, |party| party.log().count())
    }

    /// The count of the identity's own log that its active credential
    /// presents, once durable, and whether that log ends in the
    /// abandonment of the identity, for a session made with the party of
    /// `local`: a session of the backup party presents the backup's state
    /// and nothing newer (`docs/PROTOCOL.md` section 19.3); its show is
    /// sent by [`Self::begin_show`].
    pub(crate) fn presented_state_on(&self, local: &Card) -> (u64, bool) {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        let party = match &keys.telling.backup {
            Some(backup) if backup.card() == *local => backup.clone(),
            _ => keys.presenting(durable),
        };
        let log = party.log();
        (log.count(), log.head().is_abandoned())
    }

    /// [`Self::current_update`] for a session made with the party of
    /// `local`: none on a session of the backup party.
    pub(crate) fn current_update_on(&self, local: &Card) -> Option<EndpointUpdate> {
        if lock(&self.keys).is_backup(local) {
            return None;
        }
        self.current_update()
    }

    /// The identity's active credential with the last page of its own log,
    /// once durable: what every confirmed session is sent after a rotation
    /// or an abandonment (`docs/PROTOCOL.md` section 16.4). `None` once
    /// the identity was closed.
    pub(crate) fn current_update(&self) -> Option<EndpointUpdate> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let party = keys.presenting(durable);
        EndpointUpdate::new(party.log(), party.credential().credential()).ok()
    }

    /// Follows the rotations and the abandonment of the identity, once
    /// durable.
    pub(crate) fn own_changes(&self) -> watch::Receiver<u64> {
        self.presented.subscribe()
    }

    /// The identity's own log as the party of the session `session`
    /// presents it: what a LogPage that answers a LogRequest is taken from.
    /// A session made before a rotation or an abandonment is given the log
    /// the identity presents now, which extends it. A session of the backup
    /// party is given the log up to the backup's key state, unless its
    /// contact is being shown the rotation, or is no longer pending.
    pub fn presented_log(&self, session: SessionRef<'_>) -> Option<KeyLog> {
        let local = session.local;
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        if keys.is_backup(local) {
            let peer = session.peer.identity();
            let shown = keys.telling.showing.contains(peer) || !self.contacts.is_pending(peer);
            return Some(if shown {
                keys.log.clone()
            } else {
                keys.telling.backup.as_ref()?.log().clone()
            });
        }
        let party = keys
            .parties()
            .find(|party| party.card() == *local)
            .cloned()
            .unwrap_or_else(|| keys.presenting(durable));
        Some(party.log().clone())
    }

    // --- Changing the transport keys ------------------------------------

    /// Where a local change of transport keys stands, as decided. What
    /// reaches a peer follows a step only once it is durable: the
    /// announcement of the successor ([`Self::announcement_for`]), and the
    /// keys the identity answers and dials with after the switch.
    pub fn change(&self) -> ChangeState {
        match &lock(&self.keys).change {
            None => ChangeState::None,
            Some(change) if change.switched => ChangeState::Switched,
            Some(_) => ChangeState::Announcing,
        }
    }

    /// The change in progress, for [`Self::mark_announced`].
    pub fn change_id(&self) -> Option<ChangeId> {
        lock(&self.keys).change_id()
    }

    /// The successor credential of a change in progress: what is announced
    /// in an EndpointUpdate on sessions of the old keys, once it is
    /// durable.
    ///
    /// `None` until the beginning of the change is durable: the credential
    /// is handed out nowhere before a crash can no longer lose it.
    pub fn successor(&self) -> Option<VerifiedCredential> {
        let durable = self.durability.durable();
        lock(&self.keys)
            .change
            .as_ref()
            .filter(|change| change.announced_from(durable))
            .map(|change| change.credential.clone())
    }

    /// Begins a change of the transport keys: new keys, generated
    /// independently of the others, and the successor credential for them
    /// at the next epoch under the head. Both are durable before this
    /// returns, so a crash never loses a successor that was already
    /// announced. The identity goes on answering with the old keys.
    ///
    /// Refused with [`StoreError::NotNow`] while the identity signs
    /// nothing: restoring from a backup (`docs/PROTOCOL.md` section 11.4,
    /// "Restoring a backup"), or abandoned.
    pub async fn begin_change(&self) -> Result<VerifiedCredential, StoreError> {
        self.check_open()?;
        let new = TransportSecretKeys::generate().map_err(|_| randomness())?;
        let transport = new.to_seed();
        let (credential, id) = {
            let mut keys = lock(&self.keys);
            if keys.change.is_some() {
                return Err(StoreError::NotThatCredential);
            }
            if keys.signs_nothing() {
                return Err(StoreError::NotNow);
            }
            let authority = keys.authority.as_ref().ok_or(StoreError::NotNow)?;
            let epoch = keys.credential.epoch().next().ok_or(StoreError::Full)?;
            if new.public_keys().commitment() == *keys.credential.transport_commitment() {
                return Err(invalid_key());
            }
            let credential = Credential::issue(
                keys.log.head(),
                authority,
                epoch,
                new.public_keys(),
                keys.credential.endpoint(),
            )?;
            let party = party(
                &transport,
                &credential,
                &keys.log,
                Some(keys.credential.transport_commitment()),
                keys.restoring,
            )?;
            // A number no earlier change of this identity had: what
            // contacts did for an earlier one does not count for it.
            let id = keys.next_change();
            keys.change = Some(TransportChange {
                id,
                transport,
                credential: credential.clone(),
                party,
                begun: u64::MAX,
                switched: false,
                switched_at: u64::MAX,
            });
            (credential, id)
        };
        let generation = self.durability.bump();
        if let Some(change) = lock(&self.keys).change.as_mut() {
            // Only the change this call made.
            if change.id == id {
                change.begun = generation;
            }
        }
        self.commit(generation).await?;
        Ok(credential)
    }

    /// The successor credential to announce on the confirmed session
    /// `session`, with the change it belongs to, if one is due there: a
    /// change is in progress, the session was made with the old keys, it
    /// still stands for the contact, and the contact was not sent the
    /// successor of this change yet (`docs/PROTOCOL.md` section 11.4, steps
    /// 3 and 5). The caller sends the update ([`crate::link::Link::announce`])
    /// and then calls [`Self::mark_announced`] with what it returns.
    pub fn announcement_for(&self, session: SessionRef<'_>) -> Option<Announcement> {
        if !self.contacts.admitted(session.withdrawal) {
            return None;
        }
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() {
            return None;
        }
        let change = keys.change.as_ref()?;
        let peer = session.peer.identity();
        // A pending contact is sent the successor only at its show: on the
        // session opened with the old-keys party right after a check that
        // showed it the rotation, or right after pages that agreed
        // (`docs/PROTOCOL.md` section 19.3).
        let on = if keys.records.open.is_some() && self.contacts.is_pending(peer) {
            keys.party.card() == *session.local
                && session.initiator == Initiator::Local
                && keys.telling.agreed.contains(peer)
                && keys.shown_by(durable)
        } else {
            keys.party.card() == *session.local
        };
        if !on || !change.announced_from(durable) {
            return None;
        }
        let view = self
            .contacts
            .view(session.peer.identity(), Some(change.id))?;
        let contact = self.contacts.contact_instance(session.peer.identity())?;
        if view.kind != RecordKind::Accepted
            || view.successor_announced
            || !self
                .contacts
                .session_stands(session.peer, session.withdrawal)
        {
            return None;
        }
        let update = EndpointUpdate::new(&keys.log, change.credential.credential()).ok()?;
        Some(Announcement {
            update,
            change: change.id,
            peer: session.peer.clone(),
            withdrawal: session.withdrawal.clone(),
            contact,
        })
    }

    /// The successor of an announcement was sent on its session: `sent`,
    /// which only [`crate::link::Link::announce`] makes once it wrote the
    /// update, says so. Recorded only while what it was made for still
    /// holds: its change is the one in progress, the record of the peer is
    /// the very contact it was made for, and its session still stands for
    /// that contact. A completion that comes after any of them changed (the
    /// change ended, the contact was deleted, blocked or made again, the
    /// session withdrawn) counts for nothing and returns false; the
    /// successor is announced again on a later session. Durable when this
    /// returns true.
    pub async fn mark_announced(&self, sent: &Sent) -> Result<bool, StoreError> {
        let announcement = &sent.announcement;
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys
                .change
                .as_ref()
                .is_none_or(|held| held.id != announcement.change)
            {
                return Ok(false);
            }
            let marked = self.contacts.mark_announced_on(
                &announcement.peer,
                &announcement.withdrawal,
                announcement.contact,
                announcement.change,
            )?;
            let Some(generation) = marked else {
                return Ok(false);
            };
            // The successor was written on the session of a show: the
            // contact is no longer pending (T5).
            let peer = announcement.peer.identity();
            if keys.records.open.is_some() && self.contacts.end_pending(peer) {
                generation.max(self.pending_ended(&mut keys, peer, false))
            } else {
                generation
            }
        };
        self.commit(generation).await?;
        Ok(true)
    }

    /// Switches the change `change`, which must be the one in progress, to
    /// answering with the new keys (step 4). The policy of
    /// `docs/DESIGN_QUESTIONS.md` section 11: once every accepted contact
    /// was sent the successor of this change, or when the user says so
    /// (`force`). The condition is read with the keys held, against the
    /// change it switches. Returns false if the switch is not due yet.
    pub async fn switch_change(&self, change: ChangeId, force: bool) -> Result<bool, StoreError> {
        self.check_open()?;
        let named = change;
        let generation = {
            let mut keys = lock(&self.keys);
            let Some(change) = keys.change.as_mut() else {
                return Err(StoreError::NotFound);
            };
            // A decision for another change changes nothing here.
            if change.id != named {
                return Ok(false);
            }
            if !force && !self.contacts.every_accepted(change.id, Progress::Announced) {
                return Ok(false);
            }
            if !change.switched {
                change.switched = true;
                change.switched_at = u64::MAX;
            }
            let generation = self.durability.bump();
            if change.switched_at == u64::MAX {
                change.switched_at = generation;
            }
            generation
        };
        self.commit(generation).await?;
        Ok(true)
    }

    /// Ends the change `change`, which must be the one in progress (step
    /// 5): the old keys are retired and the new ones are the only ones.
    /// Due once every accepted contact confirmed a session with the new
    /// keys of this change, or when the user says so (`force`), and in any
    /// case only after a switch that is durable: the new keys are then in
    /// use and stored, so ending the change hands out nothing the vault
    /// could lose. The holder of a card of the old keys can still fetch the
    /// credential (section 18.2). The condition is read with the keys
    /// held. Returns false if it is not due yet.
    ///
    /// While contacts are pending after a recovery on this device, only the
    /// user ends the change, and with it the wait for them (T9,
    /// `docs/STAGE4_1_RECOVERY.md` section 4.5): never when every accepted
    /// contact confirmed, and never while the identity is in conflict with
    /// itself, which shows nothing more to a pending contact; that is
    /// refused with [`StoreError::NotNow`].
    pub async fn finish_change(&self, change: ChangeId, force: bool) -> Result<bool, StoreError> {
        self.check_open()?;
        let named = change;
        let durable = self.durability.durable();
        let generation = {
            let mut keys = lock(&self.keys);
            let Some(change) = keys.change.as_ref() else {
                return Err(StoreError::NotFound);
            };
            // A decision for another change changes nothing here.
            if change.id != named {
                return Ok(false);
            }
            let recovering = keys.records.open.is_some();
            if force && recovering && keys.conflict.is_some() {
                return Err(StoreError::NotNow);
            }
            let due = force
                || (!recovering && self.contacts.every_accepted(change.id, Progress::Promoted));
            if !due || !change.switched_by(durable) {
                return Ok(false);
            }
            // With contacts pending, the user who drops the old keys ends
            // the wait for them (T9, `docs/PROTOCOL.md` section 11.4): they
            // are no longer pending, and the record of the recovery goes in
            // the same write.
            let keys = &mut *keys;
            if keys.records.open.is_some() {
                let not_waited = u16::try_from(self.contacts.pending().len()).unwrap_or(u16::MAX);
                self.end_telling(keys, 0, not_waited);
            }
            let Some(change) = keys.change.take() else {
                return Err(StoreError::NotFound);
            };
            keys.retired = Some(*keys.credential.transport_commitment());
            keys.transport = change.transport;
            keys.credential = change.credential;
            keys.party = change.party;
            // The end of a change of connection keys asks for a new backup
            // (RD6).
            keys.records.request = BackupRequest::Asked;
            self.durability.bump()
        };
        self.commit(generation).await?;
        Ok(true)
    }

    // --- The recovery kit -----------------------------------------------

    /// Where the recovery kit of the head stands.
    pub fn kit(&self) -> KitStanding {
        let keys = lock(&self.keys);
        match keys.kit.state {
            KitState::Waiting if keys.kit.secret.is_some() => KitStanding::Waiting,
            KitState::Waiting => KitStanding::WaitingElsewhere,
            KitState::Confirmed => KitStanding::Confirmed,
            KitState::Declined => KitStanding::Declined,
        }
    }

    /// The sheet of the kit that waits for the user, to show it: its QR
    /// form and its typed form. `None` once the device no longer holds it.
    pub fn kit_sheet(&self) -> Option<KitSheet> {
        let durable = self.durability.durable();
        let keys = lock(&self.keys);
        if self.is_closed() || keys.kit.state != KitState::Waiting {
            return None;
        }
        // The kit of a rotation is shown once the rotation is durable.
        if keys
            .before
            .as_ref()
            .is_some_and(|(_, until)| durable < *until)
        {
            return None;
        }
        let secret = keys.kit.secret.as_ref()?;
        let kit = RecoveryKit::from_secret(secret).ok()?;
        KitSheet::for_head(keys.log.head(), kit).ok()
    }

    /// The secret of the kit that waits, for the kit file.
    fn pending_kit(&self) -> Option<PendingKit> {
        let keys = lock(&self.keys);
        if keys.kit.state != KitState::Waiting {
            return None;
        }
        keys.kit.secret.as_ref().map(|secret| PendingKit {
            identity: self.id,
            secret: secret.clone(),
        })
    }

    /// The user read the kit back, as a sheet or typed: it is the kit the
    /// head committed to, and the device erases its copy
    /// (`docs/IDENTITY_LIFECYCLE.md` section 5.2). A kit of another state
    /// or another identity is refused with [`StoreError::WrongKit`].
    /// Durable when this returns, and the kit file no longer holds it.
    pub async fn confirm_kit(&self, kit: &RecoveryKit) -> Result<(), StoreError> {
        self.end_kit(Some(kit)).await
    }

    /// The user declined the kit: the device erases it all the same, and
    /// the identity can never rotate, be recovered or be abandoned
    /// (`docs/IDENTITY_LIFECYCLE.md` section 5.2). Durable when this
    /// returns, and the kit file no longer holds it.
    pub async fn decline_kit(&self) -> Result<(), StoreError> {
        self.end_kit(None).await
    }

    async fn end_kit(&self, confirmed: Option<&RecoveryKit>) -> Result<(), StoreError> {
        self.check_open()?;
        let shared = self.shared.upgrade().ok_or(StoreError::Failed)?;
        let writing = shared.kit_writes.lock().await;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys.kit.state != KitState::Waiting {
                return Err(StoreError::NotNow);
            }
            if let Some(kit) = confirmed {
                if !kit.matches_head(keys.log.head()) {
                    return Err(StoreError::WrongKit);
                }
            }
            keys.kit = Kit {
                state: if confirmed.is_some() {
                    KitState::Confirmed
                } else {
                    KitState::Declined
                },
                secret: None,
            };
            self.durability.bump()
        };
        self.commit(generation).await?;
        // The vault no longer depends on it: the kit file is written
        // without it.
        shared
            .write_kits(&writing, None)
            .await
            .map_err(|error| StoreError::Commit(CommitError::Storage(error)))
    }

    /// The user says that this identity was restored from a backup
    /// (`docs/IDENTITY_LIFECYCLE.md` section 6.2, step 1): from now on it
    /// signs no credential under the key state it holds, and the sessions
    /// it opens take the pages of its own log that its contacts give
    /// (`docs/PROTOCOL.md` section 4.8). A change of transport keys in
    /// progress is dropped: its credential was signed under that state.
    /// Durable when this returns.
    pub async fn mark_restoring(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys.restoring {
                return Ok(());
            }
            // An identity recovered on this device, telling its earlier
            // contacts, was restored already.
            if keys.records.open.is_some() {
                return Err(StoreError::NotNow);
            }
            let party = party(
                &keys.transport,
                &keys.credential,
                &keys.log,
                keys.retired.as_ref(),
                true,
            )?;
            keys.restoring = true;
            keys.reached.clear();
            keys.change = None;
            keys.party = party;
            // The contacts held now are those of the backup; one added
            // from now on holds only what this device gives it.
            self.contacts.all_of_the_backup();
            self.contacts.set_restored(true);
            self.durability.bump()
        };
        self.commit(generation).await
    }

    // --- Rotation, abandonment and the end of a restore ----------------

    /// Rotates the identity's key state with its recovery kit
    /// (`docs/IDENTITY_LIFECYCLE.md` section 3.1, `docs/PROTOCOL.md`
    /// section 16.4). The kit is checked against the head before anything
    /// is signed: a sheet must name the head ([`ReadKit`]). New authority
    /// keys and a new kit come from the random source; the rotation commits
    /// to the new kit, and the active credential is issued again under the
    /// new head at epoch 1, with the same transport keys and endpoint. The
    /// new kit is in the kit file before the vault names its head (S80),
    /// and waits for the user as at the inception; the old sheet is no
    /// longer a kit. The new state answers, dials and is handed out only
    /// once it is durable (S48); then the sessions that run are sent it.
    ///
    /// Refused with [`StoreError::NotNow`] while the identity restores
    /// ([`Self::finish_restoring`] ends a restore), is abandoned, is in
    /// conflict, or changes its transport keys (finish the change first).
    /// Returns the new credential, durable.
    pub async fn rotate(&self, kit: &ReadKit) -> Result<VerifiedCredential, StoreError> {
        self.rotate_from(kit, false).await
    }

    /// Ends a restore from a backup on this device (T4,
    /// `docs/STAGE4_1_RECOVERY.md` section 4.1, `docs/PROTOCOL.md` section
    /// 19.3): a rotation with the kit, and a change to new transport keys,
    /// switched at once, since a thief of the backup holds the old ones.
    /// Allowed while the identity restores, with no second history of the
    /// identity shown, and with the kit of the head it holds, whether or
    /// not a contact showed it a head ([`Self::restore_progress`]): a kit
    /// an earlier state committed to is refused with
    /// [`StoreError::UsedKit`], a kit that matches nothing it holds with
    /// [`StoreError::WrongKit`] (the head it was made for is not known yet:
    /// ask more contacts). The room for everything written is taken before
    /// anything is signed ([`StoreError::Full`]).
    ///
    /// The caller asked the contacts it could reach first, and the user
    /// confirmed that the kit is the last one made (conditions 2 and 5 of
    /// section 19.3): the device cannot tell. Every contact held now is
    /// pending: it is given the backup party until it is shown the
    /// rotation at a check of it. The rotation, its kit, the change, the
    /// pending marks and the record of the recovery are durable in one
    /// write before anything is sent or answered; with no contact held, the
    /// identity is active at once. Returns the successor credential.
    pub async fn finish_restoring(&self, kit: &ReadKit) -> Result<VerifiedCredential, StoreError> {
        self.check_open()?;
        let shared = self.shared.upgrade().ok_or(StoreError::Failed)?;
        let writing = shared.kit_writes.lock().await;
        let new = TransportSecretKeys::generate().map_err(|_| randomness())?;
        let transport = new.to_seed();
        let salt = random::<DIGEST_LEN>()?;
        let (rotated, successor, next, room) = {
            let keys = lock(&self.keys);
            if self.is_closed() {
                return Err(StoreError::Failed);
            }
            if !rotates(&keys, true) {
                return Err(StoreError::NotNow);
            }
            // The room for everything written, before anything is signed:
            // the event; the change and the record of the recovery are
            // counted at their largest in every identity.
            let held = keys.log.events().len();
            let room = (
                identity_accounted_len(held),
                identity_accounted_len(held.saturating_add(1)),
            );
            if !self.quota.change(room.0, room.1, By::User) {
                return Err(StoreError::Full);
            }
            let signed = rotation(&keys, kit).and_then(|rotated| {
                // The successor, at the next epoch under the new head, with
                // new transport keys (section 11.4); the rotation's
                // credential states the old ones.
                let epoch = rotated.credential.epoch().next().ok_or(StoreError::Full)?;
                if new.public_keys().commitment() == *rotated.credential.transport_commitment() {
                    return Err(invalid_key());
                }
                let successor = Credential::issue(
                    rotated.log.head(),
                    &rotated.authority,
                    epoch,
                    new.public_keys(),
                    keys.credential.endpoint(),
                )?;
                // While contacts are pending, the new keys answer no fetch
                // under the old ones (`docs/PROTOCOL.md` section 18.2): a
                // holder of a card of those keys may be a pending contact.
                let next = Parties {
                    quiet: party(&transport, &successor, &rotated.log, None, false)?,
                    retiring: party(
                        &transport,
                        &successor,
                        &rotated.log,
                        Some(rotated.credential.transport_commitment()),
                        false,
                    )?,
                };
                Ok((rotated, successor, next))
            });
            match signed {
                Ok((rotated, successor, next)) => (rotated, successor, next, room),
                Err(error) => {
                    self.quota.change(room.1, room.0, By::User);
                    return Err(error);
                }
            }
        };
        drop(new);
        // The kit the new head commits to is kept before the vault names
        // that head (S80).
        let kept = shared
            .write_kits(
                &writing,
                Some(PendingKit {
                    identity: self.id,
                    secret: rotated.secret.clone(),
                }),
            )
            .await;
        if let Err(error) = kept {
            self.quota.change(room.1, room.0, By::User);
            return Err(StoreError::Commit(CommitError::Storage(error)));
        }
        self.hook("rotation signed");
        let returned = successor.clone();
        let installed = {
            let mut guard = lock(&self.keys);
            let keys = &mut *guard;
            let unchanged =
                !self.is_closed() && rotates(keys, true) && *keys.log.head().head() == rotated.from;
            if unchanged {
                self.recovered(keys, rotated, successor, transport, next, &salt)
            } else {
                Err(StoreError::NotNow)
            }
        };
        let generation = match installed {
            Ok(generation) => generation,
            Err(error) => {
                self.quota.change(room.1, room.0, By::User);
                // The kit of a rotation that was not made goes again.
                let _ = shared.write_kits(&writing, None).await;
                return Err(error);
            }
        };
        self.hook("rotation installed");
        self.commit(generation).await?;
        self.presented_durably(generation);
        Ok(returned)
    }

    /// Installs the end of a recovery on this device (T4,
    /// `docs/STAGE4_1_RECOVERY.md` section 4.1): the rotation and its kit,
    /// the change of transport keys switched at once, every contact held
    /// now pending, the backup party and the record of the recovery; with
    /// no contact held, the identity is active at once. Returns the
    /// generation of the one write that holds it all. The caller holds the
    /// keys, unchanged since the rotation was signed.
    fn recovered(
        &self,
        keys: &mut Keys,
        rotated: Rotated,
        successor: VerifiedCredential,
        transport: Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]>,
        next: Parties,
        salt: &[u8; DIGEST_LEN],
    ) -> Result<u64, StoreError> {
        let durable = self.durability.durable();
        let previous = keys.presenting(durable);
        // The party of the restore presents the backup's credential with the
        // log up to its key state: the backup party. A record carried from a
        // backup saved while contacts were pending keeps its own.
        let backup = match &keys.records.open {
            Some(open) => party(
                &keys.transport,
                &open.backup,
                &keys.log,
                keys.retired.as_ref(),
                true,
            )?,
            None => keys.party.clone(),
        };
        let backup_credential = keys.credential.clone();
        let rotated_from = keys.log.count();
        keys.log = rotated.log;
        keys.authority = Some(rotated.authority);
        keys.credential = rotated.credential;
        keys.party = rotated.party;
        keys.kit = Kit {
            state: KitState::Waiting,
            secret: Some(rotated.secret),
        };
        keys.restoring = false;
        keys.reached.clear();
        self.contacts.forget_heads();
        // A change of keys asks for a new backup (RD6).
        keys.records.request = BackupRequest::Asked;
        let carried = keys.records.open.take();
        keys.telling = Telling::default();
        let held = self.contacts.mark_all_pending();
        let id = keys.next_change();
        keys.change = Some(TransportChange {
            id,
            transport,
            credential: successor,
            party: if held > 0 { next.quiet } else { next.retiring },
            begun: u64::MAX,
            switched: true,
            switched_at: u64::MAX,
        });
        if held == 0 && carried.is_none() {
            self.contacts.end_restore();
        }
        if held > 0 {
            let mut open = carried.unwrap_or_else(|| StoredRecovery {
                backup: backup_credential,
                rotated_from,
                shown: false,
                round: Round::NotBegun,
                salt: *salt,
                removed: Vec::new(),
                sheets: Sheets::default(),
                backups: Backups::default(),
            });
            open.rotated_from = rotated_from;
            open.round = Round::NotBegun;
            open.sheets.push(keys.log.count(), now_millis());
            keys.records.open = Some(open);
            keys.telling.backup = Some(backup);
        } else if let Some(mut open) = carried {
            self.contacts.end_restore();
            let removed = open.removed.len();
            self.quota
                .change(removed.saturating_mul(DIGEST_LEN), 0, By::User);
            open.salt.zeroize();
            open.removed.zeroize();
        }
        let generation = self.durability.bump();
        if let Some(change) = keys.change.as_mut() {
            change.begun = generation;
            change.switched_at = generation;
        }
        keys.before = Some((previous, generation));
        Ok(generation)
    }

    // --- The contacts told of a recovery --------------------------------

    /// Where the first round of the recovery stands, while contacts are
    /// pending (`docs/STAGE4_1_RECOVERY.md` section 4.4).
    pub fn round(&self) -> Option<Round> {
        lock(&self.keys)
            .records
            .open
            .as_ref()
            .map(|open| open.round)
    }

    /// Returns true if `peer` is pending: an earlier contact not told yet
    /// of the recovery on this device.
    pub fn is_pending(&self, peer: &Identity) -> bool {
        lock(&self.keys).records.open.is_some() && self.contacts.is_pending(peer)
    }

    /// The earlier contacts of the recovery on this device, with where
    /// each stands (`docs/STAGE4_1_RECOVERY.md` section 4.2), while the
    /// record of the recovery is open. Empty otherwise: the summary counts
    /// them.
    pub fn earlier_contacts(&self) -> Vec<(Identity, EarlierStatus)> {
        let keys = lock(&self.keys);
        if keys.records.open.is_none() {
            return Vec::new();
        }
        let change = keys.change_id();
        self.contacts
            .earlier()
            .into_iter()
            .map(|(peer, pending)| {
                let status = if pending {
                    keys.telling.tried.get(&peer).map_or(
                        EarlierStatus::Prepared,
                        |(time, outcome)| EarlierStatus::Attempted {
                            time: *time,
                            outcome: *outcome,
                        },
                    )
                } else if change.is_some_and(|change| {
                    self.contacts
                        .view(&peer, Some(change))
                        .is_some_and(|view| view.successor_promoted)
                }) {
                    EarlierStatus::Confirmed
                } else {
                    EarlierStatus::Sent
                };
                (peer, status)
            })
            .collect()
    }

    /// The contacts still pending, while the identity tells its earlier
    /// contacts of its recovery.
    pub fn pending_contacts(&self) -> Vec<Identity> {
        let keys = lock(&self.keys);
        if keys.records.open.is_none() {
            return Vec::new();
        }
        self.contacts.pending()
    }

    /// What the identity keeps of a recovery on this device and of its
    /// readiness for one.
    pub fn recovery_records(&self) -> RecoveryRecords {
        lock(&self.keys).records.clone()
    }

    /// What a backup saved now holds of this identity: the marks kept once
    /// the backup is saved ([`Self::note_backup`],
    /// `docs/STAGE4_1_RECOVERY.md` section 10). Taken before the copy is
    /// read, and returned once everything they describe is on disk, so that
    /// the copy holds at least what they say; a change made meanwhile is
    /// told as a change after the backup.
    pub async fn before_backup(&self) -> Result<BackupNote, StoreError> {
        self.check_open()?;
        let (note, generation) = {
            let keys = lock(&self.keys);
            let (added, removed) = self.contacts.since_backup();
            let marks = BackupMarks {
                time: now_millis(),
                log_count: keys.log.count(),
                transport: keys.answering_keys(),
                stage: keys.stage(),
                added: 0,
                removed: 0,
            };
            (
                BackupNote {
                    marks,
                    added,
                    removed,
                },
                self.durability.applied(),
            )
        };
        self.commit(generation).await?;
        Ok(note)
    }

    /// A backup of the profile that holds `note` was saved: its marks are
    /// kept, a backup asked for is no longer asked, and while a recovery is
    /// open it is listed, so that a drop can name the backups that hold the
    /// undone state (`docs/STAGE4_1_RECOVERY.md` sections 4.6, 10 and
    /// 11.1). Durable when this returns.
    pub async fn note_backup(&self, note: BackupNote) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            let time = note.marks.time;
            keys.records.backup = Some(note.marks);
            keys.records.request = BackupRequest::None;
            if let Some(open) = keys.records.open.as_mut() {
                open.backups.push(time);
            }
            // The contacts added and removed before the marks were taken
            // are in the backup; those since are counted still.
            self.contacts.backup_saved(note.added, note.removed);
            self.durability.bump()
        };
        self.commit(generation).await
    }

    /// The user chose Later on the backup asked for: a notice stays until
    /// a backup is saved. Durable when this returns.
    pub async fn postpone_backup(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys.records.request != BackupRequest::Asked {
                return Ok(());
            }
            keys.records.request = BackupRequest::Postponed;
            self.durability.bump()
        };
        self.commit(generation).await
    }

    /// Whether the identity asks for a new backup.
    pub fn backup_needed(&self) -> BackupNeeded {
        match lock(&self.keys).records.request {
            BackupRequest::None => BackupNeeded::None,
            BackupRequest::Asked => BackupNeeded::Asked,
            BackupRequest::Postponed => BackupNeeded::Postponed,
        }
    }

    /// The last backup saved from this device, against the state this
    /// device knows now; `None` when Monolith has no record of one since
    /// the profile was made, restored, or first opened by this version.
    pub fn last_backup(&self) -> Option<LastBackup> {
        let keys = lock(&self.keys);
        let marks = keys.records.backup?;
        let count = keys.log.count();
        // The drop of a recovery (T6a) marks the backup saved before it:
        // the log the device holds then may be as long as the one undone.
        let standing = if marks.stage == RecoveryStage::Undone {
            BackupStanding::Undone
        } else {
            let (added, removed) = self.contacts.since_backup();
            let stage = keys.stage();
            let before_told =
                marks.stage == RecoveryStage::Telling && stage != RecoveryStage::Telling;
            let changes = BackupChanges {
                moves: count.saturating_sub(marks.log_count),
                connection_keys: marks.transport != keys.answering_keys(),
                added,
                removed,
                before_told,
                other_stage: marks.stage != stage && !before_told,
            };
            if changes == BackupChanges::default() {
                BackupStanding::Matches
            } else {
                BackupStanding::Changed(changes)
            }
        };
        Some(LastBackup {
            time: marks.time,
            standing,
        })
    }

    /// The commitment of the transport keys that answer now.
    fn answering_transport(&self) -> [u8; 32] {
        lock(&self.keys).answering_keys()
    }

    /// A recovery was undone here (T6a), and the identity restores again:
    /// its notice is not dismissed, or the last backup saved predates it.
    fn undone_here(&self) -> bool {
        let keys = lock(&self.keys);
        keys.restoring
            && (keys.records.drop.is_some()
                || keys
                    .records
                    .backup
                    .is_some_and(|marks| marks.stage == RecoveryStage::Undone))
    }

    /// The user dismissed the notice of a drop: its record goes. Durable
    /// when this returns.
    pub async fn dismiss_drop(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys.records.drop.take().is_none() {
                return Ok(());
            }
            self.durability.bump()
        };
        self.commit(generation).await
    }

    /// The user dismissed the summary of a recovery: it goes. Durable when
    /// this returns.
    pub async fn dismiss_summary(&self) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut keys = lock(&self.keys);
            if keys.records.summary.take().is_none() {
                return Ok(());
            }
            self.durability.bump()
        };
        self.commit(generation).await
    }

    /// Begins the first round (`docs/STAGE4_1_RECOVERY.md` section 4.4):
    /// once the device is online after the rotation, and again at each
    /// start; a round begun and not over begins again from the start.
    /// Returns false if no round is due. Durable when this returns.
    pub async fn begin_round(&self) -> Result<bool, StoreError> {
        self.check_open()?;
        let generation = {
            let mut guard = lock(&self.keys);
            let keys = &mut *guard;
            // A device restored from a backup saved while contacts were
            // pending begins the round once it rotated.
            if keys.restoring {
                return Ok(false);
            }
            let Some(open) = keys.records.open.as_mut() else {
                return Ok(false);
            };
            if open.round == Round::Over {
                return Ok(false);
            }
            keys.telling.attempted.clear();
            if open.round == Round::Begun {
                return Ok(true);
            }
            open.round = Round::Begun;
            self.durability.bump()
        };
        self.commit(generation).await?;
        Ok(true)
    }

    /// One counted attempt to check the pending contact `peer`: a dial
    /// that ended with `outcome`, begun while the device's Tor was ready
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.4). Kept in memory for the
    /// status of the contact ([`Self::earlier_contacts`]); in the first
    /// round, which is over once every contact pending had one, durably
    /// when this returns.
    pub async fn count_attempt(
        &self,
        peer: &Identity,
        outcome: AttemptOutcome,
    ) -> Result<(), StoreError> {
        self.check_open()?;
        let generation = {
            let mut guard = lock(&self.keys);
            let keys = &mut *guard;
            if keys.records.open.is_none() || !self.contacts.is_pending(peer) {
                return Ok(());
            }
            keys.telling.tried.insert(*peer, (now_millis(), outcome));
            let begun = keys
                .records
                .open
                .as_ref()
                .is_some_and(|open| open.round == Round::Begun);
            if !begun {
                return Ok(());
            }
            keys.telling.attempted.insert(*peer);
            if !Self::round_over(keys, &self.contacts.pending()) {
                return Ok(());
            }
            self.durability.bump()
        };
        self.commit(generation).await
    }

    /// Returns true if the next session the device opens to `peer` is its
    /// show: its last check sent pages that agree with the log
    /// ([`OwnLog::Agreed`]).
    pub fn agreed(&self, peer: &Identity) -> bool {
        lock(&self.keys).telling.agreed.contains(peer)
    }

    /// The session right after the check of `peer` ended, made or not: a
    /// later show needs a check of its own.
    pub fn forget_agreed(&self, peer: &Identity) {
        lock(&self.keys).telling.agreed.remove(peer);
    }

    /// Begins the show of the rotation to a pending contact on the session
    /// `session`, a check it admitted (`docs/PROTOCOL.md` section 19.3), if
    /// it is due: this device opened the session with the backup party,
    /// the first round is over, the identity is not in conflict, and the
    /// session still stands for the contact. `shown` is durable before
    /// this returns the update to send, with the events after the backup's
    /// state and the credential of the new key state. The contact that
    /// takes them withdraws the session, which was made under the backup's
    /// key state (section 11.4): the successor goes on the session this
    /// device opens to it right after, with the old transport keys and the
    /// credential of the new key state, as after pages that agree
    /// ([`Self::agreed`], [`Self::announcement_for`]). The contact is no
    /// longer pending once the successor was written there
    /// ([`Self::mark_announced`]).
    pub async fn begin_show(
        &self,
        session: SessionRef<'_>,
    ) -> Result<Option<EndpointUpdate>, StoreError> {
        if !self.contacts.admitted(session.withdrawal) {
            return Ok(None);
        }
        self.check_open()?;
        let peer = *session.peer.identity();
        let generation = {
            let mut guard = lock(&self.keys);
            let keys = &mut *guard;
            let due = keys.records.open.as_ref().is_some_and(|open| {
                open.round == Round::Over
                    && keys.telling.after_round(&peer)
                    && session.initiator == Initiator::Local
                    && keys.is_backup(session.local)
                    && keys.conflict.is_none()
                    && self.contacts.is_pending(&peer)
                    && self
                        .contacts
                        .session_stands(session.peer, session.withdrawal)
            });
            if self.is_closed() || !due {
                return Ok(None);
            }
            keys.telling.showing.insert(peer);
            keys.telling.agreed.insert(peer);
            self.mark_shown(keys)
        };
        self.commit(generation).await?;
        let keys = lock(&self.keys);
        if !keys.telling.showing.contains(&peer) {
            return Ok(None);
        }
        Ok(EndpointUpdate::new(&keys.log, keys.credential.credential()).ok())
    }

    /// The contacts that showed the restoring identity its own log, with
    /// the count each showed: pages of any contact, or a session this
    /// device opened under the backup's credential that a contact of the
    /// backup admitted (`docs/PROTOCOL.md` section 19.3). Empty when the
    /// identity does not restore.
    pub fn restore_progress(&self) -> Vec<(Identity, u64)> {
        let keys = lock(&self.keys);
        keys.reached
            .iter()
            .map(|(identity, count)| (*identity, *count))
            .collect()
    }

    async fn rotate_from(
        &self,
        kit: &ReadKit,
        restoring: bool,
    ) -> Result<VerifiedCredential, StoreError> {
        self.check_open()?;
        let shared = self.shared.upgrade().ok_or(StoreError::Failed)?;
        let writing = shared.kit_writes.lock().await;
        let rotated = {
            let keys = lock(&self.keys);
            if self.is_closed() {
                return Err(StoreError::Failed);
            }
            if !rotates(&keys, restoring) {
                return Err(StoreError::NotNow);
            }
            rotation(&keys, kit)?
        };
        // The kit the new head commits to is kept before the vault names
        // that head (S80).
        shared
            .write_kits(
                &writing,
                Some(PendingKit {
                    identity: self.id,
                    secret: rotated.secret.clone(),
                }),
            )
            .await
            .map_err(|error| StoreError::Commit(CommitError::Storage(error)))?;
        self.hook("rotation signed");
        let installed = {
            let mut keys = lock(&self.keys);
            let unchanged = !self.is_closed()
                && rotates(&keys, restoring)
                && *keys.log.head().head() == rotated.from;
            let before = identity_accounted_len(keys.log.events().len());
            let after = identity_accounted_len(rotated.log.events().len());
            if !unchanged {
                Err(StoreError::NotNow)
            } else if !self.quota.change(before, after, By::User) {
                Err(StoreError::Full)
            } else {
                let durable = self.durability.durable();
                let previous = keys.presenting(durable);
                let credential = rotated.credential.clone();
                keys.log = rotated.log;
                keys.authority = Some(rotated.authority);
                keys.credential = rotated.credential;
                keys.party = rotated.party;
                keys.kit = Kit {
                    state: KitState::Waiting,
                    secret: Some(rotated.secret),
                };
                keys.restoring = false;
                keys.reached.clear();
                self.contacts.end_restore();
                // A move to new keys asks for a new backup (RD6).
                keys.records.request = BackupRequest::Asked;
                let generation = self.durability.bump();
                keys.before = Some((previous, generation));
                Ok((generation, credential))
            }
        };
        let (generation, credential) = match installed {
            Ok(installed) => installed,
            Err(error) => {
                // The kit of a rotation that was not made goes again.
                let _ = shared.write_kits(&writing, None).await;
                return Err(error);
            }
        };
        self.hook("rotation installed");
        self.commit(generation).await?;
        self.presented_durably(generation);
        Ok(credential)
    }

    /// Abandons the identity with its recovery kit (`docs/PROTOCOL.md`
    /// section 16.4, `docs/IDENTITY_LIFECYCLE.md` section 4): the terminal
    /// event reveals the kit's rotation keys and states no authority keys.
    /// The kit is checked as for a rotation. The event is durable before it
    /// is sent anywhere; from then on the identity signs nothing, keeps its
    /// last credential and transport keys, and sends the event with that
    /// credential on every confirmed session, which it then closes, and in
    /// the pages of every session it opens, until the user removes it.
    ///
    /// Refused with [`StoreError::NotNow`] while the identity restores
    /// (it may be behind its head), is abandoned already, changes its
    /// transport keys (finish the change first), or was shown an event of
    /// itself signed at the next sequence number (S77). Durable when this
    /// returns.
    pub async fn abandon(&self, kit: &ReadKit) -> Result<(), StoreError> {
        self.check_open()?;
        let shared = self.shared.upgrade().ok_or(StoreError::Failed)?;
        let writing = shared.kit_writes.lock().await;
        let generation = {
            let mut keys = lock(&self.keys);
            if self.is_closed() {
                return Err(StoreError::Failed);
            }
            // S77: a second history shown at the next sequence number is an
            // event signed there already.
            let next_seen = keys
                .conflict
                .as_ref()
                .is_some_and(|evidence| evidence.event().sequence() > keys.log.head().sequence());
            if keys.restoring
                || keys.change.is_some()
                || keys.log.head().is_abandoned()
                || next_seen
            {
                return Err(StoreError::NotNow);
            }
            let used = kit.checked(&keys.log)?;
            let event = KeyEvent::abandonment(keys.log.head(), used).map_err(|_| invalid_key())?;
            let log = keys.log.followed_by(event).map_err(|_| invalid_key())?;
            let party = party(
                &keys.transport,
                &keys.credential,
                &log,
                keys.retired.as_ref(),
                false,
            )?;
            let before = identity_accounted_len(keys.log.events().len());
            let after = identity_accounted_len(log.events().len());
            if !self.quota.change(before, after, By::User) {
                return Err(StoreError::Full);
            }
            let durable = self.durability.durable();
            let previous = keys.presenting(durable);
            keys.log = log;
            keys.authority = None;
            keys.party = party;
            // The user read the kit back to abandon: no kit waits any more.
            keys.kit = Kit {
                state: KitState::Confirmed,
                secret: None,
            };
            let generation = self.durability.bump();
            keys.before = Some((previous, generation));
            generation
        };
        self.commit(generation).await?;
        self.presented_durably(generation);
        // The vault no longer depends on a waiting kit of this identity.
        shared
            .write_kits(&writing, None)
            .await
            .map_err(|error| StoreError::Commit(CommitError::Storage(error)))
    }

    /// The new state of `generation` is durable: the party from before is
    /// dropped, and the sessions that run are told.
    fn presented_durably(&self, generation: u64) {
        {
            let mut keys = lock(&self.keys);
            if keys
                .before
                .as_ref()
                .is_some_and(|(_, until)| *until <= generation)
            {
                keys.before = None;
            }
        }
        self.presented
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    // --- Storage ----------------------------------------------------------

    /// The state of the identity to write, in one cut: the keys, the
    /// change in progress, the settings, the active set and every record
    /// with the progress of that change are read with all of their locks
    /// held, so no operation is seen half done and no progress of another
    /// change is joined to this one.
    fn snapshot(&self) -> Result<StoredIdentity, StorageError> {
        self.hook("snapshot");
        let keys = lock(&self.keys);
        let settings = lock(&self.settings);
        let invitations = lock(&self.invitations);
        let change = keys.change_id();
        self.hook("snapshot reads");
        let recovering = keys.records.open.is_some();
        let (contacts, blocked, declined) =
            self.contacts.snapshot(change, keys.restoring, recovering);
        let authority = match &keys.authority {
            Some(authority) => Some(
                CompositeSecretKey::from_seed(&authority.to_seed())
                    .map_err(|_| StorageError::Internal)?,
            ),
            None => None,
        };
        // The contacts added and removed since the last backup are
        // counted by the store, and written with its marks.
        let mut recovery = keys.records.clone();
        if let Some(marks) = recovery.backup.as_mut() {
            (marks.added, marks.removed) = self.contacts.since_backup();
        }
        Ok(StoredIdentity {
            id: self.id,
            log: keys.log.clone(),
            conflict: keys.conflict.clone(),
            restoring: keys.restoring,
            kit: keys.kit.state,
            authority,
            transport: keys.transport.clone(),
            credential: keys.credential.clone(),
            onion_secret: keys.onion.clone(),
            retired: keys.retired,
            change: keys.change.as_ref().map(|change| StoredChange {
                transport: change.transport.clone(),
                credential: change.credential.clone(),
                switched: change.switched,
            }),
            request_mode: settings.request_mode,
            label: settings.label.clone(),
            invitations: invitations.snapshot(),
            contacts,
            blocked,
            declined,
            recovery,
        })
    }

    /// The public keys of the identity: the identity, the transport keys
    /// of each component and the Onion Service key, for the check that no
    /// two local identities share one (S39).
    fn public_keys(&self) -> Vec<[u8; 32]> {
        let keys = lock(&self.keys);
        let mut public = vec![
            *self.identity.as_bytes(),
            *keys.credential.transport().x25519().as_bytes(),
            *keys.credential.transport_commitment(),
            *keys.credential.endpoint().as_bytes(),
        ];
        if let Some(change) = &keys.change {
            public.push(*change.credential.transport().x25519().as_bytes());
            public.push(*change.credential.transport_commitment());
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
    /// The record opens no session: in conflict, abandoned, or with a newer
    /// log not kept. Nothing was stored.
    Ended,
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
            Self::Ended => f.write_str("the contact opens no session"),
            Self::Refused(refusal) => write!(f, "{refusal}"),
            Self::Storage(error) => write!(f, "{error}"),
            Self::Randomness => f.write_str("random source failed"),
            Self::NotStanding => f.write_str("session does not stand for a contact"),
            Self::NotAMessage => f.write_str("not a message"),
        }
    }
}

impl core::error::Error for MessageError {}

/// The local time in milliseconds since the Unix epoch, for the times of
/// a recovery (`docs/STAGE4_1_RECOVERY.md` section 11.1). A clock before
/// the epoch gives 0.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// The local time in whole seconds since the Unix epoch, for display. A
/// clock before the epoch gives 0.
fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The kit file of a vault: where the secrets of the kits that wait for the
/// user are kept, beside the vault and never in it (S80).
struct KitFile {
    dir: SharedDir,
    key: KitFileKey,
    disk: DiskLock,
}

/// What all identities of an installation share: the durable state and
/// the identities themselves.
pub(crate) struct Shared {
    durability: Arc<Durability>,
    store: Store,
    /// The room the records of every identity take in the vault.
    quota: Arc<Quota>,
    /// The messages of every identity, in their own store.
    messages: Arc<Messages>,
    /// The transfers of every identity, in their own store, and their
    /// staged files.
    transfers: Arc<Transfers>,
    /// The kit file, for an installation with a vault.
    kits: Option<Arc<KitFile>>,
    /// One write of the kit file at a time, and what follows it in the
    /// state before the next one starts: a kit is in the file before the
    /// vault holds the event that commits to it, and every write holds
    /// every kit that waits.
    kit_writes: AsyncMutex<()>,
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
                let contents = shared.contents()?;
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

    fn contents(&self) -> Result<Contents, StorageError> {
        let identities = lock(&self.identities)
            .iter()
            .map(|identity| identity.snapshot())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Contents { identities })
    }

    /// Writes the kit file with the kit of every identity that waits, and
    /// `extra`, a kit of an identity not listed yet. The caller holds
    /// `kit_writes` (`_writing`) from before this until the state the file
    /// was written for is in place. Without a vault nothing is written.
    async fn write_kits(
        &self,
        _writing: &tokio::sync::MutexGuard<'_, ()>,
        extra: Option<PendingKit>,
    ) -> Result<(), StorageError> {
        let Some(file) = self.kits.clone() else {
            return Ok(());
        };
        let mut kits: Vec<PendingKit> = lock(&self.identities)
            .iter()
            .filter_map(|identity| identity.pending_kit())
            .collect();
        kits.extend(extra);
        tokio::task::spawn_blocking(move || {
            let _disk = lock(&file.disk);
            kits::write(&file.dir, &file.key, &kits)
        })
        .await
        .map_err(|_| StorageError::Internal)?
    }
}

/// A copy of `stored`, for [`Installation::check`].
fn copied(stored: &StoredIdentity) -> Result<StoredIdentity, InstallationError> {
    let authority = match &stored.authority {
        Some(authority) => Some(
            CompositeSecretKey::from_seed(&authority.to_seed())
                .map_err(|_| InstallationError::Invalid)?,
        ),
        None => None,
    };
    Ok(StoredIdentity {
        id: stored.id,
        log: stored.log.clone(),
        conflict: stored.conflict.clone(),
        restoring: stored.restoring,
        kit: stored.kit,
        authority,
        transport: stored.transport.clone(),
        credential: stored.credential.clone(),
        onion_secret: stored.onion_secret.clone(),
        retired: stored.retired,
        change: stored.change.as_ref().map(|change| StoredChange {
            transport: change.transport.clone(),
            credential: change.credential.clone(),
            switched: change.switched,
        }),
        request_mode: stored.request_mode,
        label: stored.label.clone(),
        invitations: stored.invitations.clone(),
        contacts: stored.contacts.clone(),
        blocked: stored.blocked.clone(),
        declined: stored.declined.clone(),
        recovery: stored.recovery.clone(),
    })
}

/// What a backup holds of a local identity, for
/// [`Installation::restore_identity`]: its log, the authority keys and
/// the transport keys of its time, the credential that states them, and
/// its Onion Service. Never a recovery kit (S80). Erased when dropped.
pub struct IdentityMaterial {
    /// The identity's own log.
    pub log: KeyLog,
    /// The authority keys of the head of `log`, if the backup holds them.
    pub authority: Option<CompositeSecretKey>,
    /// The seed of the transport secret keys.
    pub transport: Zeroizing<[u8; TRANSPORT_SECRET_KEYS_LEN]>,
    /// The credential that states the transport keys, under an event of
    /// `log`.
    pub credential: VerifiedCredential,
    /// The secret of the Onion Service, in Tor's format.
    pub onion: Option<Zeroizing<[u8; ONION_SECRET_LEN]>>,
}

impl fmt::Debug for IdentityMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdentityMaterial([redacted])")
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
#[non_exhaustive]
pub enum InstallationError {
    /// The vault failed.
    Storage(StorageError),
    /// The data directory holds the profile of a build of the classical
    /// protocol: an earlier, unreleased build. It was recognized by the
    /// first ten bytes of its vault and nothing else of it was read,
    /// changed or removed (`docs/DESIGN_QUESTIONS.md`, PQ-17). This build
    /// cannot use it.
    ClassicalProfile,
    /// A change could not be made durable, or the installation failed.
    Store(StoreError),
    /// The vault holds an identity that shares a key with another one, or
    /// one whose keys do not make a valid party (S39).
    Invalid,
    /// `MAX_LOCAL_IDENTITIES` identities exist, or the vault has no room
    /// for another (`docs/RESOURCE_LIMITS.md` section 14.4).
    Full,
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
            Self::ClassicalProfile => f.write_str(
                "this profile was made by an earlier, unreleased build and cannot be used",
            ),
            Self::Store(error) => write!(f, "{error}"),
            Self::Invalid => f.write_str("invalid identity in the vault"),
            Self::Full => f.write_str("too many local identities"),
            Self::MessageStoreChanged => f.write_str("the message store was changed or damaged"),
            Self::TransferStoreChanged => f.write_str("the transfer store was changed or damaged"),
        }
    }
}

impl core::error::Error for InstallationError {}

impl From<StorageError> for InstallationError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::ClassicalProfile => Self::ClassicalProfile,
            error => Self::Storage(error),
        }
    }
}

impl From<StoreError> for InstallationError {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

/// The vault of an installation, in whatever directory.
pub type BoxedDir = Box<dyn VaultDir + Send + Sync>;

/// The directory of an installation, shared by the vault, the kit file,
/// the message store, the transfer store and the staged files of
/// transfers, which write files of their own names in it under its one
/// lock.
type SharedDir = crate::blobs::SharedDir;

/// The stores of an installation.
struct Stores {
    store: Store,
    messages: Arc<Messages>,
    transfers: Arc<Transfers>,
    kits: Option<Arc<KitFile>>,
    used: usize,
}

impl Installation {
    fn with_stores(stores: Stores, mode: Mode) -> Self {
        let Stores {
            store,
            messages,
            transfers,
            kits,
            used,
        } = stores;
        Self {
            shared: Arc::new(Shared {
                durability: Durability::new(),
                store,
                quota: Arc::new(Quota::new(used)),
                messages,
                transfers,
                kits,
                kit_writes: AsyncMutex::new(()),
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
    /// fails, no file can be staged. The kits that wait for the user stay
    /// in memory.
    pub fn ephemeral() -> Self {
        Self::with_stores(Self::in_memory(StagingKey::random().ok()), Mode::Ephemeral)
    }

    fn in_memory(key: Option<StagingKey>) -> Stores {
        Stores {
            store: Store::Ephemeral,
            messages: Messages::new(Store::Ephemeral, MessageState::new()),
            transfers: Transfers::new(
                Store::Ephemeral,
                TransferState::new(Limits::ephemeral()),
                Blobs::in_memory(key),
                Vec::new(),
            ),
            kits: None,
            used: Contents::default().accounted_len(),
        }
    }

    /// Returns true if the vault was opened without its message store,
    /// though it holds identities: a copy of the vault alone, or a store
    /// that was removed. An empty store was made; the messages, queues and
    /// identifiers of messages taken in from before are not there.
    pub const fn message_store_missing(&self) -> bool {
        self.message_store_missing
    }

    /// Creates a new, empty vault in `dir`, and the empty message store
    /// beside it. Beside the vault of a build of the classical protocol it
    /// fails with [`InstallationError::ClassicalProfile`], and nothing is
    /// written.
    pub fn create(
        dir: BoxedDir,
        passphrase: &Passphrase,
        params: KdfParams,
    ) -> Result<Self, InstallationError> {
        let dir: SharedDir = Arc::from(dir);
        let contents = Contents::default();
        let vault = Vault::create(dir.clone(), passphrase, params, &contents.encode()?)?;
        let state = MessageState::new();
        let file = MessageFile::create(
            dir.clone(),
            vault.message_store_key()?,
            &state.contents().encode()?,
        )?;
        let (transfers, _, _) = TransferFile::open(dir.clone(), vault.transfer_store_key()?)?;
        let disk: DiskLock = Arc::new(Mutex::new(()));
        let kits = Arc::new(KitFile {
            dir: dir.clone(),
            key: vault.kit_file_key()?,
            disk: disk.clone(),
        });
        let blobs = Blobs::on_disk(dir, vault.staging_key()?, disk.clone());
        Ok(Self::with_stores(
            Stores {
                store: Store::vault(Box::new(Serialized {
                    writer: vault,
                    disk: disk.clone(),
                })),
                messages: Messages::new(
                    Store::vault(Box::new(Serialized {
                        writer: file,
                        disk: disk.clone(),
                    })),
                    state,
                ),
                transfers: Transfers::new(
                    Store::vault(Box::new(Serialized {
                        writer: transfers,
                        disk,
                    })),
                    TransferState::new(Limits::persistent()),
                    blobs,
                    Vec::new(),
                ),
                kits: Some(kits),
                used: contents.accounted_len(),
            },
            Mode::Persistent,
        ))
    }

    /// Opens the vault in `dir` and rebuilds every identity in it.
    ///
    /// The vault of a build of the classical protocol is recognized by its
    /// first ten bytes and refused with
    /// [`InstallationError::ClassicalProfile`] before anything else in the
    /// directory is read, and nothing is changed (PQ-17).
    ///
    /// Every log is verified from its inception and every credential under
    /// the event it names, as the vault is read; what [`Self::create_identity`]
    /// would refuse (two identities that share a key, keys that make no
    /// party) is refused before anything is written. The kit file is read,
    /// and a kit that matches the head of no identity whose kit waits is
    /// dropped: it was written for an event that never became durable.
    ///
    /// The message store beside it is opened with it and matched against it
    /// (`docs/adr/0008-message-store.md`): what is left of a deleted
    /// identity is dropped, a conversation of a record of another identity
    /// is refused. Where no store is in place, an empty one is made, also
    /// over what an interrupted creation left; a copy of the vault alone is
    /// a backup of its identities, and when the vault holds identities that
    /// is reported ([`Self::message_store_missing`]). A store in place that
    /// does not open fails the installation: nothing is repaired by
    /// guessing.
    pub fn open(
        dir: BoxedDir,
        passphrase: &Passphrase,
    ) -> Result<(Self, Recovery), InstallationError> {
        Self::open_shared(Arc::from(dir), passphrase)
    }

    /// Makes a new profile in `dir` from `backup`, a copy of the vault file
    /// of a profile (`docs/STORAGE.md` section 7), and opens it as
    /// [`Self::open`] does.
    ///
    /// Every identity of the backup that is not ended is restoring from its
    /// first write on (`docs/IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3):
    /// it signs nothing until a recovery with the newest sheet ends the
    /// restore, and its sessions take the pages of its own log that its
    /// contacts give. A change of transport keys in progress in the backup
    /// is dropped, as by [`LocalIdentity::mark_restoring`]. No sheet is in
    /// a backup (S80): one that waited waits elsewhere. The messages, the
    /// queues and the files of the profile are not in a backup either: the
    /// new profile has none ([`Self::message_store_missing`]).
    ///
    /// The backup is read and checked whole before anything is written,
    /// with the key derivation it names; the new vault is written in one
    /// creation, which never replaces a vault. Fails with
    /// [`InstallationError::ClassicalProfile`] for the copy of a vault of
    /// the classical protocol, and over a vault of either protocol in
    /// `dir`, with nothing changed.
    pub fn restore_backup(
        dir: BoxedDir,
        backup: &[u8],
        passphrase: &Passphrase,
    ) -> Result<(Self, Recovery), InstallationError> {
        let (params, plaintext) = monolith_storage::vault::read_backup(backup, passphrase)?;
        let mut contents = Contents::decode(&plaintext)?;
        drop(plaintext);
        Self::check(&contents)?;
        for identity in &mut contents.identities {
            if !identity.log.head().is_abandoned() {
                identity.restoring = true;
                identity.change = None;
                // A backup saved while contacts were pending keeps them
                // pending, with its backup party; the device restored from
                // it counts the rotation as shown, since it cannot know what
                // was shown after the backup was saved (T1b,
                // `docs/STAGE4_1_RECOVERY.md` section 4.1).
                if let Some(open) = identity.recovery.open.as_mut() {
                    open.shown = true;
                    open.round = Round::NotBegun;
                }
                // Every contact the backup holds is a contact of the
                // backup, and none showed this restore a head yet.
                for contact in &mut identity.contacts {
                    contact.recovery.since_restore = false;
                    contact.recovery.shown = None;
                }
            }
            // No backup was saved from the device restored to, and none is
            // asked for yet (`docs/STAGE4_1_RECOVERY.md` section 10).
            identity.recovery.backup = None;
            identity.recovery.request = BackupRequest::None;
        }
        let dir: SharedDir = Arc::from(dir);
        drop(Vault::create(
            dir.clone(),
            passphrase,
            params,
            &contents.encode()?,
        )?);
        Self::open_shared(dir, passphrase)
    }

    /// Checks a backup and, if one was typed, the code of a sheet, against
    /// what this device holds now (RD7, "Check my backup and sheet",
    /// `docs/STAGE4_1_RECOVERY.md` section 10). The backup is opened in
    /// memory with the key derivation it names, which takes its time; a
    /// passphrase that does not open it fails as [`Self::restore_backup`]
    /// does. Nothing is signed, written, published or recorded, no sheet is
    /// used, and no network is needed; what was read is zeroized when this
    /// returns.
    pub fn check_backup(
        &self,
        backup: &[u8],
        passphrase: &Passphrase,
        code: Option<&str>,
    ) -> Result<MaterialCheck, InstallationError> {
        let (_, plaintext) = monolith_storage::vault::read_backup(backup, passphrase)?;
        let contents = Contents::decode(&plaintext)?;
        drop(plaintext);
        Self::check(&contents)?;
        let device = self.identities();
        let stored_of = |identity: &Identity| {
            contents
                .identities
                .iter()
                .find(|stored| stored.log.identity() == *identity)
        };
        let mut identities = Vec::new();
        for local in &device {
            let log = local.log();
            let stored = stored_of(local.identity());
            let against = stored.map(|stored| {
                let theirs: BTreeSet<Identity> = stored
                    .contacts
                    .iter()
                    .map(|contact| *contact.held.identity())
                    .collect();
                let missing = local
                    .contact_records()
                    .into_iter()
                    .filter(|(_, peer)| !theirs.contains(peer))
                    .count();
                BackupAgainst {
                    head: head_against(&log, &stored.log, local.undone_here()),
                    contacts_missing: u32::try_from(missing).unwrap_or(u32::MAX),
                    connection_keys_changed: stored_answering(stored)
                        != local.answering_transport(),
                }
            });
            identities.push(IdentityCheck {
                fingerprint: local.identity().to_compact_fingerprint(),
                identity: Some(local.id()),
                in_backup: stored.is_some(),
                against,
            });
        }
        let on_device =
            |identity: &Identity| device.iter().find(|local| local.identity() == identity);
        for stored in &contents.identities {
            let identity = stored.log.identity();
            if on_device(&identity).is_none() {
                identities.push(IdentityCheck {
                    fingerprint: identity.to_compact_fingerprint(),
                    identity: None,
                    in_backup: true,
                    against: None,
                });
            }
        }
        let sheet = code.map(|code| {
            let mut candidates: Vec<Identity> =
                device.iter().map(|local| *local.identity()).collect();
            candidates.extend(
                contents
                    .identities
                    .iter()
                    .map(|stored| stored.log.identity())
                    .filter(|identity| on_device(identity).is_none()),
            );
            for identity in candidates {
                let Ok(kit) = RecoveryKit::from_typed_text(code, &identity) else {
                    continue;
                };
                let local = on_device(&identity);
                let device_log = local.map(|local| local.log());
                let backup_log = stored_of(&identity).map(|stored| &stored.log);
                let standing = match (&device_log, backup_log) {
                    (Some(log), _) | (None, Some(log)) => sheet_standing(&kit, log),
                    (None, None) => SheetStanding::Unknown,
                };
                let finishes = backup_log.is_some_and(|backup| {
                    !backup.head().is_abandoned()
                        && kit.matches_head(backup.head())
                        && local.is_none_or(|local| {
                            matches!(
                                local
                                    .log()
                                    .join(backup)
                                    .ok()
                                    .map(|offer| (offer, local.undone_here())),
                                Some((Offer::Held, _) | (Offer::Longer(_), false))
                            ) && local.log().count() <= backup.count()
                        })
                });
                return SheetCheck::Of {
                    fingerprint: identity.to_compact_fingerprint(),
                    standing,
                    finishes,
                };
            }
            SheetCheck::NoIdentity
        });
        Ok(MaterialCheck { identities, sheet })
    }

    fn open_shared(
        dir: SharedDir,
        passphrase: &Passphrase,
    ) -> Result<(Self, Recovery), InstallationError> {
        let (vault, plaintext, recovery) = Vault::open(dir.clone(), passphrase)?;
        // Everything the vault holds is checked before anything is
        // written: a vault that does not open is left as it was.
        let contents = Contents::decode(&plaintext)?;
        drop(plaintext);
        Self::check(&contents)?;
        let used = contents.accounted_len();
        let key = vault.message_store_key()?;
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
                    (file, empty, !contents.identities.is_empty())
                }
                Err(error) => return Err(error.into()),
            }
        };
        let mut records: HashMap<IdentityId, Vec<(ContactId, Identity)>> = HashMap::new();
        for identity in &contents.identities {
            let contacts = identity
                .contacts
                .iter()
                .map(|contact| (contact.id, *contact.held.identity()))
                .collect();
            records.insert(identity.id, contacts);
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
        let kit_file = KitFile {
            dir: dir.clone(),
            key: vault.kit_file_key()?,
            disk: disk.clone(),
        };
        let pending = kits::read(&kit_file.dir, &kit_file.key)?;
        let blobs = Blobs::on_disk(dir.clone(), vault.staging_key()?, disk.clone());
        blobs.clean(&transfer_state.blobs())?;
        let mut installation = Self::with_stores(
            Stores {
                store: Store::vault(Box::new(Serialized {
                    writer: vault,
                    disk: disk.clone(),
                })),
                messages: Messages::new(
                    Store::vault(Box::new(Serialized {
                        writer: file,
                        disk: disk.clone(),
                    })),
                    state,
                ),
                transfers: Transfers::new(
                    Store::vault(Box::new(Serialized {
                        writer: transfer_file,
                        disk,
                    })),
                    transfer_state,
                    blobs,
                    interrupted,
                ),
                kits: Some(Arc::new(kit_file)),
                used,
            },
            Mode::Persistent,
        );
        installation.message_store_missing = missing;
        {
            let mut identities = lock(&installation.shared.identities);
            for stored in contents.identities {
                let identity = installation.restore(stored, &pending)?;
                if identities
                    .iter()
                    .any(|held| held.shares_a_key_with(&identity))
                {
                    return Err(InstallationError::Invalid);
                }
                identities.push(Arc::new(identity));
            }
        }
        // The kits no identity waits for go: written for an event that
        // never became durable, or for a kit confirmed or declined since.
        let kept = lock(&installation.shared.identities)
            .iter()
            .filter(|identity| identity.pending_kit().is_some())
            .count();
        if kept != pending.len() {
            if let Some(file) = &installation.shared.kits {
                let kits: Vec<PendingKit> = lock(&installation.shared.identities)
                    .iter()
                    .filter_map(|identity| identity.pending_kit())
                    .collect();
                let _disk = lock(&file.disk);
                kits::write(&file.dir, &file.key, &kits)?;
            }
        }
        Ok((installation, recovery))
    }

    /// Rebuilds the identities of `contents` in an installation of their
    /// own that writes nothing, and drops them: what [`Self::open`] would
    /// refuse is refused here, before the vault or the message store is
    /// written. The logs were verified as the vault was read, once: the
    /// copies are not verified again.
    fn check(contents: &Contents) -> Result<(), InstallationError> {
        let staging = Self::with_stores(Self::in_memory(None), Mode::Ephemeral);
        let mut identities: Vec<LocalIdentity> = Vec::new();
        for stored in &contents.identities {
            let identity = staging.restore(copied(stored)?, &[])?;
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

    fn restore(
        &self,
        stored: StoredIdentity,
        pending: &[PendingKit],
    ) -> Result<LocalIdentity, InstallationError> {
        let instance = new_instance()?;
        let StoredIdentity {
            id,
            log,
            conflict,
            restoring,
            kit,
            authority,
            transport,
            credential,
            onion_secret,
            retired,
            change,
            request_mode,
            label,
            invitations,
            contacts,
            blocked,
            declined,
            recovery,
        } = stored;
        let current = party(&transport, &credential, &log, retired.as_ref(), restoring)
            .map_err(|_| InstallationError::Invalid)?;
        let change = match change {
            Some(change) => {
                // The successor is under the state of the credential it
                // follows, at a later epoch, and states other keys. A
                // restoring identity signed none.
                let follows = !restoring
                    && change.credential.key_state() == credential.key_state()
                    && change.credential.epoch() > credential.epoch()
                    && change.credential.transport_commitment()
                        != credential.transport_commitment();
                if !follows {
                    return Err(InstallationError::Invalid);
                }
                Some(TransportChange {
                    // The first number of this identity in this process:
                    // the marks stored with the change are read back with
                    // it.
                    id: ChangeId {
                        instance,
                        number: 0,
                    },
                    // While contacts are pending, no fetch is answered
                    // under the old keys (`docs/PROTOCOL.md` section 18.2).
                    party: party(
                        &change.transport,
                        &change.credential,
                        &log,
                        if recovery.open.is_some() {
                            None
                        } else {
                            Some(credential.transport_commitment())
                        },
                        false,
                    )
                    .map_err(|_| InstallationError::Invalid)?,
                    transport: change.transport,
                    credential: change.credential,
                    // Read from the vault: durable.
                    begun: 0,
                    switched: change.switched,
                    switched_at: 0,
                })
            }
            None => None,
        };
        // The kit of the head, if the kit file holds it.
        let secret = if kit == KitState::Waiting {
            pending
                .iter()
                .find(|held| {
                    held.identity == id
                        && RecoveryKit::from_secret(&held.secret)
                            .is_ok_and(|kit| kit.matches_head(log.head()))
                })
                .map(|held| held.secret.clone())
        } else {
            None
        };
        let identity = log.identity();
        let contacts = ContactStore::load(
            identity,
            self.shared.durability.clone(),
            self.shared.quota.clone(),
            change.as_ref().map(|change| change.id),
            contacts,
            &blocked,
            &declined,
        )
        .map_err(|_| InstallationError::Invalid)?;
        if let Some(marks) = &recovery.backup {
            contacts.set_since_backup(marks.added, marks.removed);
        }
        // The heads contacts showed while the identity restores, as their
        // records keep them.
        let reached = if restoring {
            contacts.heads_shown().into_iter().collect()
        } else {
            BTreeMap::new()
        };
        // While contacts are pending, the backup party is made again from
        // the record of the recovery; a recovered identity holds its change
        // of transport keys, switched (`docs/STAGE4_1_RECOVERY.md` section
        // 4.1).
        let mut telling = Telling::default();
        if let Some(open) = &recovery.open {
            if !restoring && change.as_ref().is_none_or(|change| !change.switched) {
                return Err(InstallationError::Invalid);
            }
            telling.backup = Some(
                party(&transport, &open.backup, &log, retired.as_ref(), true)
                    .map_err(|_| InstallationError::Invalid)?,
            );
        }
        let keys = Keys {
            log,
            conflict,
            restoring,
            kit: Kit { state: kit, secret },
            authority,
            transport,
            credential,
            onion: onion_secret,
            retired,
            party: current,
            change,
            instance,
            changes: 1,
            before: None,
            reached,
            records: recovery,
            telling,
        };
        Ok(LocalIdentity::new(
            Parts {
                id,
                keys,
                settings: Settings {
                    request_mode,
                    label,
                },
                contacts,
                invitations: Invitations::load(invitations, instance)
                    .map_err(|_| InstallationError::Invalid)?,
            },
            &self.shared,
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

    /// A copy of the vault file as it is on disk, read under the lock that
    /// every write of the installation takes: a backup of the profile, the
    /// state that was durable when it was read (`docs/STORAGE.md` section
    /// 7). It is encrypted under the passphrase, and holds the identities,
    /// their logs and keys and their contacts; no sheet (S80), no message,
    /// no file. `None` for an installation that writes nothing.
    pub fn backup(&self) -> Result<Option<Vec<u8>>, InstallationError> {
        let Some(file) = &self.shared.kits else {
            return Ok(None);
        };
        let _disk = lock(&file.disk);
        let read = file.dir.read(
            monolith_storage::dir::VAULT,
            monolith_protocol::limits::MAX_VAULT_FILE_LEN,
        )?;
        read.map(Some)
            .ok_or(InstallationError::Storage(StorageError::NotFound))
    }

    /// Follows the generations of the vault that become durable: what a
    /// runtime watches to tell a front end that what an identity shows
    /// changed.
    pub(crate) fn vault_changes(&self) -> watch::Receiver<u64> {
        self.shared.durability.follow()
    }

    /// The transfers of the installation.
    pub(crate) fn transfers(&self) -> Arc<Transfers> {
        self.shared.transfers.clone()
    }

    /// Creates a local identity whose Onion Service is `endpoint`, with the
    /// secret Tor returned for it (`docs/PROTOCOL.md` sections 16.1 and
    /// 19): its authority keys and its transport keys from the random
    /// source of the operating system, a recovery kit, the inception that
    /// commits to the kit, and the credential at epoch 1 that states the
    /// transport keys and the endpoint. An identity that would share a key
    /// with another local identity is refused (S39), and so is one the
    /// vault has no room for ([`InstallationError::Full`]).
    ///
    /// The kit is in the kit file before the vault holds the inception that
    /// commits to it (S80), and waits there for the user
    /// ([`LocalIdentity::kit_sheet`], [`LocalIdentity::confirm_kit`]). The
    /// identity and its Onion Service key are durable before this returns,
    /// so its card is never shown for an identity a crash could lose.
    pub async fn create_identity(
        &self,
        endpoint: OnionServiceKey,
        onion: Option<&OnionServiceSecret>,
        label: Option<DisplayName>,
    ) -> Result<Arc<LocalIdentity>, InstallationError> {
        let _change = self.shared.changes.lock().await;
        if onion.is_some_and(|secret| !usable(secret.expose())) {
            return Err(InstallationError::Invalid);
        }
        let instance = new_instance()?;
        let authority = CompositeSecretKey::generate().map_err(|_| randomness())?;
        let kit = RecoveryKit::generate().map_err(|_| randomness())?;
        let inception =
            KeyEvent::inception(&authority, &kit).map_err(|_| InstallationError::Invalid)?;
        let log = KeyLog::of_inception(inception).map_err(|_| InstallationError::Invalid)?;
        let keys = TransportSecretKeys::generate().map_err(|_| randomness())?;
        let credential = Credential::issue(
            log.head(),
            &authority,
            EndpointEpoch::FIRST,
            keys.public_keys(),
            &endpoint,
        )
        .map_err(|_| InstallationError::Invalid)?;
        let transport = keys.to_seed();
        drop(keys);
        let current = party(&transport, &credential, &log, None, false)?;
        let id = IdentityId::generate()?;
        let secret = Zeroizing::new(*kit.secret());
        drop(kit);
        let identity = log.identity();
        let local = Arc::new(LocalIdentity::new(
            Parts {
                id,
                keys: Keys {
                    log,
                    conflict: None,
                    restoring: false,
                    kit: Kit {
                        state: KitState::Waiting,
                        secret: Some(secret.clone()),
                    },
                    authority: Some(authority),
                    transport,
                    credential,
                    onion: onion.map(|secret| Zeroizing::new(*secret.expose())),
                    retired: None,
                    party: current,
                    change: None,
                    instance,
                    changes: 0,
                    before: None,
                    reached: BTreeMap::new(),
                    records: RecoveryRecords::default(),
                    telling: Telling::default(),
                },
                settings: Settings {
                    request_mode: RequestMode::default(),
                    label,
                },
                contacts: ContactStore::new(
                    identity,
                    self.shared.durability.clone(),
                    self.shared.quota.clone(),
                ),
                invitations: Invitations::new(instance),
            },
            &self.shared,
        ));
        let writing = self.shared.kit_writes.lock().await;
        self.shared
            .write_kits(
                &writing,
                Some(PendingKit {
                    identity: id,
                    secret,
                }),
            )
            .await?;
        let generation = match self.insert(&local) {
            Ok(generation) => generation,
            Err(error) => {
                // The kit of an identity that was not made goes again.
                let _ = self.shared.write_kits(&writing, None).await;
                return Err(error);
            }
        };
        drop(writing);
        self.shared.commit(generation).await?;
        Ok(local)
    }

    /// Restores a local identity from what a backup holds of it
    /// (`docs/IDENTITY_LIFECYCLE.md` section 6.3): its log, verified from
    /// its inception, the authority keys of its head if the backup holds
    /// them, its transport keys and the credential that states them, and
    /// its Onion Service. The identity is restoring: it signs no credential
    /// under the key state it holds, and takes the pages of its own log
    /// that its contacts give (`docs/PROTOCOL.md` sections 4.8 and 19.3).
    /// Its kit waits for the user, who may hold a sheet; the device holds
    /// none. The same rules as for [`Self::create_identity`] apply: the keys
    /// must make a valid party, and none of them may be held by another
    /// local identity (S39).
    pub async fn restore_identity(
        &self,
        material: IdentityMaterial,
        label: Option<DisplayName>,
    ) -> Result<Arc<LocalIdentity>, InstallationError> {
        let _change = self.shared.changes.lock().await;
        let IdentityMaterial {
            log,
            authority,
            transport,
            credential,
            onion,
        } = material;
        if onion
            .as_ref()
            .is_some_and(|onion| !usable(onion.as_slice()))
        {
            return Err(InstallationError::Invalid);
        }
        // The authority keys, if any, are those of the head.
        let head_keys = log.head().authority_keys();
        if authority
            .as_ref()
            .is_some_and(|authority| head_keys != Some(authority.public_key()))
        {
            return Err(InstallationError::Invalid);
        }
        let current = party(&transport, &credential, &log, None, true)
            .map_err(|_| InstallationError::Invalid)?;
        let identity = log.identity();
        let instance = new_instance()?;
        // A new identifier, also for keys a deleted identity had: what was
        // bound to that identity stays with it.
        let local = Arc::new(LocalIdentity::new(
            Parts {
                id: IdentityId::generate()?,
                keys: Keys {
                    log,
                    conflict: None,
                    restoring: true,
                    kit: Kit {
                        state: KitState::Waiting,
                        secret: None,
                    },
                    authority,
                    transport,
                    credential,
                    onion,
                    retired: None,
                    party: current,
                    change: None,
                    instance,
                    changes: 0,
                    before: None,
                    reached: BTreeMap::new(),
                    records: RecoveryRecords::default(),
                    telling: Telling::default(),
                },
                settings: Settings {
                    request_mode: RequestMode::default(),
                    label,
                },
                contacts: ContactStore::new(
                    identity,
                    self.shared.durability.clone(),
                    self.shared.quota.clone(),
                ),
                invitations: Invitations::new(instance),
            },
            &self.shared,
        ));
        let generation = self.insert(&local)?;
        self.shared.commit(generation).await?;
        Ok(local)
    }

    /// Puts a new identity in the list, in the room of the vault, and
    /// stamps it. Returns the generation that makes it durable.
    fn insert(&self, identity: &Arc<LocalIdentity>) -> Result<u64, InstallationError> {
        let mut identities = lock(&self.shared.identities);
        if identities.len() >= MAX_LOCAL_IDENTITIES {
            return Err(InstallationError::Full);
        }
        if identities
            .iter()
            .any(|held| held.shares_a_key_with(identity))
        {
            return Err(InstallationError::Invalid);
        }
        let own = identity_accounted_len(lock(&identity.keys).log.events().len());
        if !self.shared.quota.change(0, own, By::User) {
            return Err(InstallationError::Full);
        }
        identity.added_at.store(u64::MAX, Ordering::SeqCst);
        identities.push(identity.clone());
        let generation = self.shared.durability.bump();
        identity.added_at.store(generation, Ordering::SeqCst);
        Ok(generation)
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
    pub fn identity(&self, identity: &Identity) -> Option<Arc<LocalIdentity>> {
        let durable = self.shared.durability.durable();
        lock(&self.shared.identities)
            .iter()
            .find(|held| {
                held.identity() == identity && held.added_at.load(Ordering::SeqCst) <= durable
            })
            .cloned()
    }

    /// Deletes the local identity `identity`: its keys, its Onion Service
    /// key, its kit, its capabilities and its contact state, and nothing of
    /// any other. Its sessions are withdrawn. Durable when this returns. It
    /// is that instance which is deleted: once it is gone, a deletion of it
    /// finds nothing ([`StoreError::NotFound`]), also when an identity of
    /// the same keys was made again since.
    pub async fn delete_identity(&self, identity: &LocalIdentity) -> Result<(), InstallationError> {
        let _change = self.shared.changes.lock().await;
        let writing = self.shared.kit_writes.lock().await;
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
        // Its kit goes from the kit file once the vault no longer holds it.
        self.shared.write_kits(&writing, None).await?;
        drop(writing);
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

    use std::sync::LazyLock;

    use monolith_identity::v1::{COMPOSITE_SECRET_KEY_LEN, KIT_SECRET_LEN};
    use monolith_protocol::v1::{CredentialChange, Ended};
    use monolith_session::v1::{
        Authentication, Confirmation, FETCH_LENGTH_LEN, FetchOutcome, HandshakeInitiator,
        InboundStream, OutboundFetch, Received, StreamStart,
    };
    use monolith_storage::v1::MAX_PEER_PAYLOAD_LEN;

    use super::*;
    use crate::contacts::FetchResult;

    /// A step placed at a point of an operation (`LocalIdentity::hooks`).
    type Hook = Box<dyn FnOnce() + Send>;

    /// Marks `contact` as sent the successor of the change in progress, as
    /// a completion of an announcement does.
    fn mark(identity: &LocalIdentity, contact: &Identity) {
        let keys = lock(&identity.keys);
        let change = keys.change_id().unwrap();
        identity
            .contacts
            .mark_change(contact, change, Progress::Announced)
            .unwrap();
    }

    impl ChangeId {
        /// The change `number` of the instance `instance`.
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
        let key =
            ed25519_dalek::SigningKey::from_bytes(&[seed.wrapping_add(100); 32]).verifying_key();
        OnionServiceKey::from_bytes(key.as_bytes()).unwrap()
    }

    /// The authority keys and the log of the identity of `seed`, made once:
    /// composite signatures are hedged, and every party of one seed holds
    /// the same log.
    fn history(seed: u8) -> Arc<(CompositeSecretKey, KeyLog)> {
        type Made = HashMap<u8, Arc<(CompositeSecretKey, KeyLog)>>;
        static MADE: LazyLock<Mutex<Made>> = LazyLock::new(Mutex::default);
        lock(&MADE)
            .entry(seed)
            .or_insert_with(|| {
                let authority =
                    CompositeSecretKey::from_seed(&[seed; COMPOSITE_SECRET_KEY_LEN]).unwrap();
                let kit = RecoveryKit::from_secret(&[seed ^ 0x33; KIT_SECRET_LEN]).unwrap();
                let log =
                    KeyLog::of_inception(KeyEvent::inception(&authority, &kit).unwrap()).unwrap();
                Arc::new((authority, log))
            })
            .clone()
    }

    fn transport(seed: u8) -> [u8; TRANSPORT_SECRET_KEYS_LEN] {
        [seed ^ 0xA5; TRANSPORT_SECRET_KEYS_LEN]
    }

    /// The credential of the identity of `seed` for the transport keys of
    /// `keys`, at `epoch`, made once.
    fn credential(seed: u8, keys: u8, epoch: u64) -> VerifiedCredential {
        type Made = HashMap<(u8, u8, u64), VerifiedCredential>;
        static MADE: LazyLock<Mutex<Made>> = LazyLock::new(Mutex::default);
        lock(&MADE)
            .entry((seed, keys, epoch))
            .or_insert_with(|| {
                let history = history(seed);
                let secret = TransportSecretKeys::from_seed(&transport(keys)).unwrap();
                Credential::issue(
                    history.1.head(),
                    &history.0,
                    EndpointEpoch::new(epoch).unwrap(),
                    secret.public_keys(),
                    &endpoint(seed),
                )
                .unwrap()
            })
            .clone()
    }

    fn log(seed: u8) -> KeyLog {
        history(seed).1.clone()
    }

    /// What a backup of the identity of `seed` holds: an identity restored
    /// from it signs nothing until section 19.3 lets it.
    fn keys(seed: u8) -> IdentityMaterial {
        IdentityMaterial {
            log: log(seed),
            authority: Some(CompositeSecretKey::from_seed(&history(seed).0.to_seed()).unwrap()),
            transport: Zeroizing::new(transport(seed)),
            credential: credential(seed, seed, 1),
            onion: Some(Zeroizing::new([seed; ONION_SECRET_LEN])),
        }
    }

    /// A new identity, made as a user makes one: it signs, and changes its
    /// transport keys.
    fn fresh(installation: &Installation, seed: u8) -> Arc<LocalIdentity> {
        run(installation.create_identity(
            endpoint(seed),
            Some(&OnionServiceSecret::from_bytes(&[seed; ONION_SECRET_LEN])),
            None,
        ))
        .unwrap()
    }

    /// The party of a remote identity of seed `seed`.
    fn party(seed: u8) -> LocalParty {
        LocalParty::new(
            TransportSecretKeys::from_seed(&transport(seed)).unwrap(),
            credential(seed, seed, 1),
            log(seed),
        )
        .unwrap()
    }

    /// The card of a stranger of seed `seed`.
    fn stranger(seed: u8) -> Card {
        Card::for_credential(credential(seed, seed, 1).credential(), None)
    }

    fn request(card: &Card) -> ContactRequest {
        ContactRequest {
            card: card.clone(),
            invitation: None,
            display_name: DisplayName::new("Carol").unwrap(),
            introduction: monolith_protocol::text::IntroductionText::new("hello").unwrap(),
        }
    }

    /// `identity` fetches the log and the credential of `peer` with its
    /// card, as a dial does first, over no stream: a requested contact that
    /// holds them.
    fn fetch(identity: &LocalIdentity, peer: &LocalParty) {
        assert!(matches!(fetched(identity, peer), FetchResult::Fetched(..)));
    }

    /// `identity` fetches the log and the credential of `peer` with its
    /// card, over no stream, and the store judges what the fetch verified.
    fn fetched(identity: &LocalIdentity, peer: &LocalParty) -> FetchResult {
        let now = std::time::Instant::now();
        let fetch = OutboundFetch::start(&peer.card(), None, now).unwrap();
        let StreamStart::Answer(answer) = InboundStream::new(peer, now)
            .read_start(fetch.request(), now)
            .unwrap()
        else {
            panic!("the request was taken for message 1");
        };
        let (field, rest) = answer.as_bytes().split_at(FETCH_LENGTH_LEN);
        assert_eq!(
            fetch.answer_length(field.try_into().unwrap()).unwrap(),
            rest.len()
        );
        let FetchOutcome::Fetched(fetched) = fetch.read_answer(rest, now).unwrap() else {
            panic!("the answer was not the whole log");
        };
        identity.contacts.fetched(&fetched).unwrap().0
    }

    /// `alice`, which holds the log and the credential of `bob_party`,
    /// dials it with `alice_party` over no stream, and `bob` reads the
    /// pages of her log: the initiator authenticated, before its admission.
    fn inbound(
        alice: &LocalIdentity,
        alice_party: &LocalParty,
        bob: &LocalIdentity,
        bob_party: &LocalParty,
    ) -> InboundPeer {
        let now = std::time::Instant::now();
        let (initiator, message_1) =
            HandshakeInitiator::start(alice_party, bob_party.credential(), now).unwrap();
        let StreamStart::Handshake(responder) = InboundStream::new(bob_party, now)
            .read_start(message_1.first_chunk().unwrap(), now)
            .unwrap()
        else {
            panic!("message 1 was taken for a request");
        };
        let (waiting, message_2) = responder
            .read_message_1(message_1.last_chunk().unwrap(), now)
            .unwrap();
        let outbound = initiator.read_message_2(&message_2, now).unwrap();
        let (
            OutboundAdmission::Granted {
                handshake,
                message_3,
                ..
            },
            _,
        ) = alice.admit_outbound(outbound, &Withdrawal::new()).unwrap()
        else {
            panic!("the dial was refused");
        };
        let (mut unconfirmed, message_4) =
            waiting.read_message_3(message_3.as_bytes(), now).unwrap();
        let mut sent = handshake.read_message_4(&message_4, now).unwrap();
        let mut pages = Vec::new();
        while let Some(frame) = sent.next_frame().unwrap() {
            pages.extend_from_slice(&frame);
        }
        let mut used = 0;
        let claimed = loop {
            let (taken, confirmation) = unconfirmed.receive(&pages[used..], now).unwrap();
            used = used.checked_add(taken).unwrap();
            match confirmation {
                Confirmation::Confirmed(claimed) => break claimed,
                Confirmation::Waiting(next) => unconfirmed = next,
            }
        };
        let view = bob.contacts.record_view(claimed.identity());
        let mut log = claimed.follow(view).unwrap();
        while !log.is_complete() {
            let (taken, _) = log.receive(&pages[used..], now).unwrap();
            used = used.checked_add(taken).unwrap();
        }
        let Authentication::Peer(inbound) = log.authenticate().unwrap() else {
            panic!("the initiator is behind its log");
        };
        inbound
    }

    /// `identity` dials `peer` with `local` and is admitted, over no
    /// stream: the session of a link, up to message 3.
    fn admitted(identity: &LocalIdentity, local: &LocalParty, peer: &LocalParty) -> Withdrawal {
        let now = std::time::Instant::now();
        let (initiator, message_1) =
            HandshakeInitiator::start(local, peer.credential(), now).unwrap();
        let StreamStart::Handshake(responder) = InboundStream::new(peer, now)
            .read_start(message_1.first_chunk().unwrap(), now)
            .unwrap()
        else {
            panic!("message 1 was taken for a request");
        };
        let (_, message_2) = responder
            .read_message_1(message_1.last_chunk().unwrap(), now)
            .unwrap();
        let outbound = initiator.read_message_2(&message_2, now).unwrap();
        let withdrawal = Withdrawal::new();
        let (admission, _) = identity.admit_outbound(outbound, &withdrawal).unwrap();
        assert!(matches!(admission, OutboundAdmission::Granted { .. }));
        withdrawal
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
        let _ = identity.consider(&request(&carol), &credential(3, 3, 1), Some(&log(3)));
        let blocked = lock(&thread).take().unwrap();
        blocked.join().unwrap();
        assert_eq!(identity.kind(&carol_id), RecordKind::Blocked);
        assert!(identity.requests().is_empty());
    }

    /// Bob, an accepted contact of `identity`.
    fn accept_bob(identity: &LocalIdentity) -> Identity {
        identity
            .contacts
            .accept_request(&credential(2, 2, 1), &log(2))
            .unwrap();
        *credential(2, 2, 1).identity()
    }

    #[test]
    fn a_snapshot_never_joins_the_progress_of_one_change_to_another() {
        // Bob was sent the successor of change C1. Right before the state
        // is read for a write, C1 ends and C2 begins. What is written holds
        // C2 and none of C1's progress: after a crash, C2 must not take Bob
        // for announced.
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        let bob = accept_bob(&identity);
        run(identity.begin_change()).unwrap();
        // Bob was sent the successor (marked as its completion marks it).
        mark(&identity, &bob);
        let step: Hook = Box::new({
            let identity = identity.clone();
            move || {
                assert!(run(identity.switch_change(identity.change_id().unwrap(), true)).unwrap());
                assert!(run(identity.finish_change(identity.change_id().unwrap(), true)).unwrap());
                run(identity.begin_change()).unwrap();
            }
        });
        lock(&identity.hooks).insert("snapshot", step);
        let stored = identity.snapshot().unwrap();
        let change = stored.change.as_ref().unwrap();
        assert_eq!(change.credential.epoch(), EndpointEpoch::new(3).unwrap());
        let held = stored
            .contacts
            .iter()
            .find(|contact| contact.held.identity() == &bob)
            .unwrap();
        assert!(!held.announced);
        assert!(!held.promoted);
    }

    #[test]
    fn a_snapshot_is_one_cut_while_a_change_moves_on() {
        // Bob was sent the successor of change C1. Between the reads of a
        // snapshot, another thread ends C1 and begins C2. Either the change
        // waits until the snapshot is taken, and C1 is stored with its
        // progress, or it is all in: never C2 with the progress of C1.
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        let bob = accept_bob(&identity);
        run(identity.begin_change()).unwrap();
        mark(&identity, &bob);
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
                let changing = identity.clone();
                let thread_of_change = std::thread::spawn(move || {
                    let change = changing.change_id().unwrap();
                    run(changing.switch_change(change, true)).unwrap();
                    run(changing.finish_change(change, true)).unwrap();
                    run(changing.begin_change()).unwrap();
                });
                if held {
                    // The change waits for the snapshot.
                    *lock(&thread) = Some(thread_of_change);
                } else {
                    // It runs now, all of it, between the reads.
                    thread_of_change.join().unwrap();
                }
            }
        });
        lock(&identity.hooks).insert("snapshot reads", step);
        let stored = identity.snapshot().unwrap();
        if let Some(changing) = lock(&thread).take() {
            changing.join().unwrap();
        }
        let epoch = stored.change.as_ref().unwrap().credential.epoch();
        let held = stored
            .contacts
            .iter()
            .find(|contact| contact.held.identity() == &bob)
            .unwrap();
        assert_eq!(held.announced, epoch == EndpointEpoch::new(2).unwrap());
    }

    #[test]
    fn changes_marks_and_snapshots_on_many_threads_stay_one_cut() {
        // One thread runs change after change, another records the
        // announcement to Bob for whatever change it finds, a third takes
        // snapshots. No snapshot holds progress without the change it
        // belongs to, and every mark recorded for a change is read back for
        // that change only.
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        let bob = accept_bob(&identity);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // Set when the changing thread ends, also by a panic: the other
        // loops end then, and the panic fails the test at the join.
        struct Done(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Done {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let changing = std::thread::spawn({
            let identity = identity.clone();
            let done = Done(done.clone());
            move || {
                let _done = done;
                for _ in 0..300 {
                    run(identity.begin_change()).unwrap();
                    run(identity.switch_change(identity.change_id().unwrap(), true)).unwrap();
                    run(identity.finish_change(identity.change_id().unwrap(), true)).unwrap();
                }
            }
        });
        let marking = std::thread::spawn({
            let identity = identity.clone();
            let done = done.clone();
            move || {
                while !done.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Some(change) = identity.change_id() {
                        // As a completion marks it: for the change in
                        // progress, with the keys held.
                        let keys = lock(&identity.keys);
                        let recorded = keys.change_id() == Some(change)
                            && identity
                                .contacts
                                .mark_change(&bob, change, Progress::Announced)
                                .is_ok();
                        // Recorded only for the change that was in
                        // progress; while it still is, the mark shows.
                        if recorded && keys.change_id() == Some(change) {
                            let view = identity.contacts.view(&bob, keys.change_id());
                            assert!(view.unwrap().successor_announced);
                        }
                    }
                }
            }
        });
        while !done.load(std::sync::atomic::Ordering::SeqCst) {
            let stored = identity.snapshot().unwrap();
            if stored.change.is_none() {
                assert!(
                    stored
                        .contacts
                        .iter()
                        .all(|contact| !contact.announced && !contact.promoted)
                );
            }
        }
        changing.join().unwrap();
        marking.join().unwrap();
    }

    #[test]
    fn a_confirmation_counts_for_no_contact_made_again_meanwhile() {
        // A session made with the new keys of a change confirms that Bob
        // promoted them. Right after the session was found to stand for
        // him, Bob is deleted and imported again. The new contact never saw
        // the new keys, and the confirmation does not count for it.
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        let bob = party(2);
        let bob_id = accept_bob(&identity);
        run(identity.begin_change()).unwrap();
        let local = lock(&identity.keys).change.as_ref().unwrap().party.clone();
        let withdrawal = admitted(&identity, &local, &bob);
        let step: Hook = Box::new({
            let identity = identity.clone();
            let card = bob.card();
            move || {
                identity
                    .contacts
                    .delete_keeping(card.identity(), 0)
                    .unwrap();
                identity.contacts.import(&card).unwrap();
            }
        });
        lock(&identity.hooks).insert("confirming", step);
        let arrived = Arrived {
            received: Received {
                message: Message::Close,
                actions: vec![Action::Confirmed],
            },
            peer: bob.credential().clone(),
            local: local.card(),
            log: None,
            update: None,
            withdrawal,
            initiator: Initiator::Local,
            applied: core::sync::atomic::AtomicBool::new(false),
        };
        let applied = run(identity.apply(&arrived)).unwrap();
        assert!(!applied.promoted_successor);
        let view = identity.contact(&bob_id).unwrap();
        assert!(!view.successor_promoted);
    }

    #[test]
    fn a_message_of_an_ended_link_changes_no_contact_made_again() {
        // Bob, a requested contact, sent his acceptance, and then his new
        // credential, on a link that has ended since. Whether or not Bob is
        // deleted and imported again meanwhile, neither message changes
        // the contact: it is still requested, with no successor.
        let successor = EndpointUpdate::new(&log(2), credential(2, 0x33, 2).credential()).unwrap();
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
            run(identity.import(&bob.card())).unwrap();
            fetch(&identity, &bob);
            let local = lock(&identity.keys).party.clone();
            let withdrawal = admitted(&identity, &local, &bob);
            let arrived = Arrived {
                received: Received {
                    message: message.0,
                    actions: vec![message.1],
                },
                peer: bob.credential().clone(),
                local: local.card(),
                log: None,
                update: None,
                withdrawal: withdrawal.clone(),
                initiator: Initiator::Local,
                applied: core::sync::atomic::AtomicBool::new(false),
            };
            // The link is dropped.
            withdrawal.end();
            if again {
                run(identity.delete(bob.card().identity())).unwrap();
                run(identity.import(&bob.card())).unwrap();
            }
            let _ = run(identity.apply(&arrived));
            let view = identity.contact(bob.card().identity()).unwrap();
            assert_eq!(view.kind, RecordKind::Requested);
            assert!(
                view.held
                    .unwrap()
                    .credentials()
                    .authorized_successor()
                    .is_none()
            );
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
        assert!(
            identity
                .consider(&request(&stranger(3)), &credential(3, 3, 1), Some(&log(3)))
                .is_err()
        );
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
                    assert_eq!(
                        other.consider(&request(&asking), &credential(3, 3, 1), Some(&log(3))),
                        Ok(Ok(()))
                    );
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
    fn a_contact_whose_log_finds_no_room_opens_no_session_and_stays() {
        // P14 (`docs/RESOURCE_LIMITS.md` section 14.4). Bob holds Alice's
        // card, and the room peers may use is gone: the log her pages show
        // is verified and not kept, and she gets no session. The record
        // stays, holds no part of the log, and is not dialed. Once there is
        // room, her next connection is taken as any other.
        let bobs = Installation::ephemeral();
        let bob = run(bobs.restore_identity(keys(2), None)).unwrap();
        let alices = Installation::ephemeral();
        let alice = run(alices.restore_identity(keys(1), None)).unwrap();
        let (alice_party, bob_party) = (party(1), party(2));
        run(alice.import(&stranger(2))).unwrap();
        fetch(&alice, &bob_party);
        run(bob.import(&stranger(1))).unwrap();
        let identity = *alice_party.credential().identity();
        assert!(bobs.shared.quota.change(0, MAX_PEER_PAYLOAD_LEN, By::User));

        let peer = inbound(&alice, &alice_party, &bob, &bob_party);
        let (admission, _) = bob.admit_inbound(peer, &Withdrawal::new()).unwrap();
        assert!(matches!(admission, InboundAdmission::Ended(Ended::NotKept)));
        assert!(bob.contact_id(&identity).is_some());
        assert!(bob.contacts.held_log(&identity).is_none());
        assert_eq!(
            bob.contacts.plan(&identity).unwrap().ended,
            Some(Ended::NotKept)
        );

        assert!(bobs.shared.quota.change(MAX_PEER_PAYLOAD_LEN, 0, By::User));
        let peer = inbound(&alice, &alice_party, &bob, &bob_party);
        let (admission, _) = bob.admit_inbound(peer, &Withdrawal::new()).unwrap();
        assert!(matches!(admission, InboundAdmission::Admitted { .. }));
        assert_eq!(
            bob.contacts.held_log(&identity).unwrap().head().head(),
            log(1).head().head()
        );
        assert_eq!(bob.contacts.plan(&identity).unwrap().ended, None);
    }

    #[test]
    fn a_dial_whose_newer_credential_finds_no_room_opens_no_session() {
        // The same for the initiator: Bob dials Alice with a newer
        // credential of other transport keys than the one he holds, and the
        // room peers may use is gone. The credential is dropped whole, the
        // dial opens no session, and the record dials what it held. Once
        // there is room, the credential is taken as any other.
        let installation = Installation::ephemeral();
        let bob = run(installation.restore_identity(keys(2), None)).unwrap();
        run(bob.import(&stranger(1))).unwrap();
        fetch(&bob, &party(1));
        let alice = LocalParty::new(
            TransportSecretKeys::from_seed(&transport(3)).unwrap(),
            credential(1, 3, 2),
            log(1),
        )
        .unwrap();
        let bob_party = party(2);
        let dial = || {
            let now = std::time::Instant::now();
            let (initiator, message_1) =
                HandshakeInitiator::start(&bob_party, alice.credential(), now).unwrap();
            let StreamStart::Handshake(responder) = InboundStream::new(&alice, now)
                .read_start(message_1.first_chunk().unwrap(), now)
                .unwrap()
            else {
                panic!("message 1 was taken for a request");
            };
            let (_, message_2) = responder
                .read_message_1(message_1.last_chunk().unwrap(), now)
                .unwrap();
            let outbound = initiator.read_message_2(&message_2, now).unwrap();
            let (admission, _) = bob.admit_outbound(outbound, &Withdrawal::new()).unwrap();
            admission
        };
        assert!(
            installation
                .shared
                .quota
                .change(0, MAX_PEER_PAYLOAD_LEN, By::User)
        );

        assert!(matches!(dial(), OutboundAdmission::Ended(Ended::NotKept)));
        assert_eq!(
            bob.contacts
                .plan(alice.credential().identity())
                .unwrap()
                .dial,
            vec![credential(1, 1, 1)]
        );

        assert!(
            installation
                .shared
                .quota
                .change(MAX_PEER_PAYLOAD_LEN, 0, By::User)
        );
        // Other keys wait as a pending successor, for the user.
        let OutboundAdmission::Refused(admission) = dial() else {
            panic!("the credential was not taken");
        };
        assert_eq!(admission.change, Some(CredentialChange::Pending));
    }

    #[test]
    fn a_fetched_log_that_finds_no_room_is_not_kept_and_nothing_is_dialed() {
        // The same for a fetch: the record keeps the mark, no part of the
        // log, and plans nothing, until a log that fits reaches the head.
        let installation = Installation::ephemeral();
        let bob = run(installation.restore_identity(keys(2), None)).unwrap();
        let alice_party = party(1);
        run(bob.import(&stranger(1))).unwrap();
        let identity = *alice_party.credential().identity();
        assert!(
            installation
                .shared
                .quota
                .change(0, MAX_PEER_PAYLOAD_LEN, By::User)
        );

        assert!(matches!(fetched(&bob, &alice_party), FetchResult::NotKept));
        assert!(bob.contact_id(&identity).is_some());
        assert!(bob.contacts.held_log(&identity).is_none());
        let plan = bob.contacts.plan(&identity).unwrap();
        assert_eq!(plan.ended, Some(Ended::NotKept));
        assert!(plan.is_empty());

        assert!(
            installation
                .shared
                .quota
                .change(MAX_PEER_PAYLOAD_LEN, 0, By::User)
        );
        fetch(&bob, &alice_party);
        assert_eq!(bob.contacts.plan(&identity).unwrap().ended, None);
    }

    #[test]
    fn a_deleted_identity_keeps_no_copy_of_its_secrets() {
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        run(identity.begin_change()).unwrap();
        run(installation.delete_identity(&identity)).unwrap();
        let keys = lock(&identity.keys);
        assert_eq!(*keys.transport, [0; TRANSPORT_SECRET_KEYS_LEN]);
        assert!(keys.authority.is_none());
        assert!(keys.onion.is_none());
        assert!(keys.kit.secret.is_none());
        assert!(keys.change.is_none());
    }

    #[test]
    fn a_rotation_answers_and_is_handed_out_only_once_it_is_durable() {
        // S48 and section 16.4, step 4: the new event, keys and credential
        // are in memory while the vault write waits; nothing of them is
        // shown until it is done.
        run(async {
            let dir = monolith_storage::dir::MemoryDir::new();
            let passphrase = Passphrase::new("a rotation").unwrap();
            let installation =
                Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
            let identity = installation
                .create_identity(
                    endpoint(1),
                    Some(&OnionServiceSecret::from_bytes(&[1; ONION_SECRET_LEN])),
                    None,
                )
                .await
                .unwrap();
            let sheet = identity.kit_sheet().unwrap();
            identity.confirm_kit(sheet.kit()).await.unwrap();
            let card = identity.card();
            let credential = identity.credential();
            let holding = dir.clone();
            lock(&identity.hooks)
                .insert("rotation signed", Box::new(move || holding.hold_writes()));
            let rotating = {
                let identity = identity.clone();
                tokio::spawn(async move { identity.rotate(&ReadKit::Sheet(sheet)).await })
            };
            while !dir.write_held() {
                tokio::time::sleep(core::time::Duration::from_millis(1)).await;
            }
            assert_eq!(lock(&identity.keys).log.count(), 2);
            assert_eq!(identity.card(), card);
            assert_eq!(identity.credential(), credential);
            assert_eq!(identity.answering_party().unwrap().card(), card);
            assert_eq!(identity.presented_state_on(&card), (1, false));
            assert_eq!(
                identity.current_update().unwrap().credential(),
                credential.credential()
            );
            assert!(identity.kit_sheet().is_none());
            dir.release_writes();
            let rotated = rotating.await.unwrap().unwrap();
            assert_eq!(identity.credential(), rotated);
            assert_ne!(identity.card(), card);
            assert_eq!(identity.answering_party().unwrap().card(), identity.card());
            assert_eq!(identity.presented_state_on(&identity.card()), (2, false));
            assert!(lock(&identity.keys).before.is_none());
            let log = identity.log();
            assert!(identity.kit_sheet().unwrap().matches_head(log.head()));
        });
    }

    #[test]
    fn a_full_vault_refuses_the_recovery_with_nothing_signed() {
        // Criterion 18 (`docs/STAGE4_1_RECOVERY.md` section 15): with no
        // room left for the user's changes, finishing a restore on the
        // device is refused before anything is signed. The vault and the
        // kits file are byte for byte the same, the identity restores, and
        // the kit is not used: with room again, it finishes the restore.
        run(async {
            use monolith_storage::dir::{KITS, MemoryDir, VAULT, VaultDir};
            let dir = MemoryDir::new();
            let passphrase = Passphrase::new("a full vault").unwrap();
            let installation =
                Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
            let identity = installation
                .create_identity(
                    endpoint(1),
                    Some(&OnionServiceSecret::from_bytes(&[1; ONION_SECRET_LEN])),
                    None,
                )
                .await
                .unwrap();
            let sheet = identity.kit_sheet().unwrap();
            identity.confirm_kit(sheet.kit()).await.unwrap();
            let kit = ReadKit::Sheet(sheet);
            let backup = installation.backup().unwrap().unwrap();
            drop(identity);
            drop(installation);
            let restored_dir = MemoryDir::new();
            let (restored, _) =
                Installation::restore_backup(Box::new(restored_dir.clone()), &backup, &passphrase)
                    .unwrap();
            let identity = restored.identities()[0].clone();
            assert!(identity.is_restoring());
            let files = || {
                (
                    restored_dir.read(VAULT, u64::MAX).unwrap(),
                    restored_dir.read(KITS, u64::MAX).unwrap(),
                )
            };
            let left = monolith_storage::v1::MAX_PAYLOAD_LEN - restored.shared.quota.counted();
            assert!(restored.shared.quota.change(0, left, By::User));
            let before = files();
            let refused = identity.finish_restoring(&kit).await;
            assert!(matches!(refused, Err(StoreError::Full)), "{refused:?}");
            assert!(identity.is_restoring());
            assert_eq!(identity.log().count(), 1);
            assert!(identity.recovery_records().open.is_none());
            assert_eq!(files(), before);
            assert!(restored.shared.quota.change(left, 0, By::User));
            identity.finish_restoring(&kit).await.unwrap();
            assert!(!identity.is_restoring());
            assert_eq!(identity.log().count(), 2);
        });
    }

    #[test]
    fn a_session_of_the_backup_party_presents_the_backup_and_is_sent_no_update() {
        // `PROTOCOL.md` section 19.3 and criterion 5 of
        // `docs/STAGE4_1_RECOVERY.md`: once a restore finished on the
        // device with a contact pending, a session made with the backup's
        // party presents the backup's state and is sent no update of the
        // new one; a session of the new keys presents the new state and is
        // sent its update. A running session reads both, and either alone
        // keeps it quiet, so each is checked here on its own.
        run(async {
            use monolith_storage::dir::MemoryDir;
            let passphrase = Passphrase::new("the backup party").unwrap();
            let installation =
                Installation::create(Box::new(MemoryDir::new()), &passphrase, KdfParams::FLOOR)
                    .unwrap();
            let identity = installation
                .create_identity(
                    endpoint(1),
                    Some(&OnionServiceSecret::from_bytes(&[1; ONION_SECRET_LEN])),
                    None,
                )
                .await
                .unwrap();
            let sheet = identity.kit_sheet().unwrap();
            identity.confirm_kit(sheet.kit()).await.unwrap();
            identity.import(&stranger(3)).await.unwrap();
            let backup = installation.backup().unwrap().unwrap();
            drop(identity);
            drop(installation);
            let (restored, _) =
                Installation::restore_backup(Box::new(MemoryDir::new()), &backup, &passphrase)
                    .unwrap();
            let identity = restored.identities()[0].clone();
            let of_the_backup = identity.card();
            identity
                .finish_restoring(&ReadKit::Sheet(sheet))
                .await
                .unwrap();
            assert_eq!(identity.pending_contacts().len(), 1);
            assert!(lock(&identity.keys).is_backup(&of_the_backup));
            let new = identity.card();
            assert_ne!(new, of_the_backup);
            assert_eq!(identity.presented_state_on(&of_the_backup), (1, false));
            assert!(identity.current_update_on(&of_the_backup).is_none());
            assert_eq!(identity.presented_state_on(&new), (2, false));
            // The update is that of the new key state, with the credential
            // that presents it (section 11.4: the new transport keys go as
            // the successor).
            let update = identity.current_update_on(&new).unwrap();
            assert_eq!(update.page().count(), 2);
            assert_eq!(
                update.credential(),
                lock(&identity.keys).party.credential().credential()
            );
        });
    }

    #[test]
    fn a_device_shown_a_second_history_of_itself_signs_no_event_there() {
        // S77 and section 19.3, condition 3: a contact showed an event of
        // the identity at the next sequence number that is not its own. The
        // device rotates nothing and does not abandon at that number.
        let installation = Installation::ephemeral();
        let identity = fresh(&installation, 1);
        let sheet = identity.kit_sheet().unwrap();
        let secret = *sheet.kit().secret();
        let log = identity.log();
        let rotation = |seed: u8| {
            let authority =
                CompositeSecretKey::from_seed(&[seed; COMPOSITE_SECRET_KEY_LEN]).unwrap();
            let next = RecoveryKit::from_secret(&[seed; KIT_SECRET_LEN]).unwrap();
            let kit = RecoveryKit::from_secret(&secret).unwrap();
            KeyEvent::rotation(log.head(), &kit, authority.public_key(), &next).unwrap()
        };
        let evidence = log
            .followed_by(rotation(0x51))
            .unwrap()
            .second_history(rotation(0x52))
            .unwrap();
        lock(&identity.keys).conflict = Some(evidence);
        let typed = || ReadKit::Typed(RecoveryKit::from_secret(&secret).unwrap());
        for refused in [
            run(identity.rotate(&typed())).err(),
            run(identity.abandon(&typed())).err(),
        ] {
            assert!(matches!(refused, Some(StoreError::NotNow)), "{refused:?}");
        }
        assert_eq!(identity.log(), log);
        // A second history at an earlier number leaves the next one free:
        // the identity may still be ended with its kit, and only that.
        lock(&identity.keys).conflict = None;
        run(identity.rotate(&ReadKit::Sheet(sheet))).unwrap();
        let rotated = identity.log();
        let evidence = log
            .followed_by(rotation(0x53))
            .unwrap()
            .second_history(rotation(0x54))
            .unwrap();
        lock(&identity.keys).conflict = Some(evidence);
        let kit = identity.kit_sheet().unwrap();
        let refused = run(identity.rotate(&ReadKit::Sheet(kit))).err();
        assert!(matches!(refused, Some(StoreError::NotNow)), "{refused:?}");
        assert_eq!(identity.log(), rotated);
        let kit = identity.kit_sheet().unwrap();
        run(identity.abandon(&ReadKit::Sheet(kit))).unwrap();
        assert!(identity.is_abandoned());
    }
}
