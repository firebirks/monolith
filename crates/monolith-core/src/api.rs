//! The commands and events a front end exchanges with the runtime
//! ([`crate::runtime::Runtime`]), as plain values.
//!
//! Nothing here holds authority: no local identity, no link, no session,
//! no key, no capability, no handle of the contact store. Identities,
//! contact records and messages are named by opaque identifiers that stay
//! the same across restarts and never name anything of another identity.
//! Text a peer sent is shown as text only; `Debug` prints none of it.
//!
//! Events are notifications. One that reports stored state (a message
//! queued, received or delivered, a contact accepted) is raised after that
//! state is durable. The others report the runtime, whose state is not
//! stored: sessions, services, a request held in memory, a refused
//! message, a deferred attempt, an identity that closed, a failed store.
//! A front end that misses some (a slow consumer is told how many it
//! missed) reads the current state again with the queries.

use core::fmt;
use core::time::Duration;

pub use monolith_storage::record::{ContactId, IdentityId};

/// The length of a fingerprint (`monolith_identity::FINGERPRINT_LEN`); a
/// handle made from one of another length does not compile.
const FINGERPRINT_LEN: usize = 32;

/// One message of a conversation: its local identity, its contact record,
/// its place in the conversation. Never the same for two messages of the
/// installation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageRef {
    /// The local identity.
    pub identity: IdentityId,
    /// The contact record of the conversation.
    pub contact: ContactId,
    /// The place of the message in its conversation.
    pub sequence: u64,
}

/// Where a message stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MessageStatus {
    /// Sent by the local side and stored; not acknowledged by the contact.
    Queued,
    /// Acknowledged by the contact: its Monolith holds it durably.
    Delivered,
    /// Received from the contact.
    Received,
}

/// A message, for display.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageView {
    /// Which message.
    pub reference: MessageRef,
    /// Where it stands.
    pub status: MessageStatus,
    /// The local time it was queued or received, in seconds since the Unix
    /// epoch. For display only.
    pub time: u64,
    /// The text. Peer text is data, never markup (S15).
    pub text: String,
}

impl fmt::Debug for MessageView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageView")
            .field("reference", &self.reference)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A conversation, for a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversationSummary {
    /// The contact record it belongs to.
    pub contact: ContactId,
    /// The fingerprint of the remote identity, in its compact form.
    pub fingerprint: String,
    /// Its contact record is the current one of a requested or accepted
    /// contact. A conversation of a contact deleted or blocked is ended:
    /// what it holds stays, and its queue is never sent.
    pub active: bool,
    /// Messages stored.
    pub messages: usize,
    /// Of those, queued.
    pub queued: usize,
    /// The sequence of the newest message.
    pub latest: Option<u64>,
}

/// A local identity, for a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentitySummary {
    /// Which identity.
    pub identity: IdentityId,
    /// The fingerprint of its identity key, in its compact form.
    pub fingerprint: String,
    /// The same fingerprint in its full form, for comparing out of band.
    pub full_fingerprint: String,
    /// Its local label. Never sent.
    pub label: Option<String>,
    /// Where its recovery sheet stands.
    pub recovery: Recovery,
    /// What it can do now.
    pub standing: IdentityStanding,
    /// A contact showed this device a second history of the identity while
    /// it restored: it moves to no new keys (`docs/PROTOCOL.md` section
    /// 19.3, condition 3). The evidence is
    /// [`crate::runtime::Runtime::own_conflict`].
    pub conflict: bool,
    /// How many times it moved to new keys: the sequence number of the head
    /// of its log. The sheet that waits, if one does, is number
    /// `key_changes + 1`.
    pub key_changes: u64,
    /// Where a change of its connection keys stands: one begins when a
    /// recovery ends (`docs/IDENTITY_LIFECYCLE.md` section 6.2).
    pub key_change: KeyChange,
    /// Where a recovery from a backup stands
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.2); the details are
    /// [`crate::runtime::Runtime::recovery`].
    pub restore: RestoreState,
    /// The last backup saved from this device, against the state this
    /// device knows now (`docs/STAGE4_1_RECOVERY.md` section 10); `None`
    /// when Monolith has no record of one.
    pub last_backup: Option<LastBackup>,
    /// Whether the identity asks for a new backup.
    pub backup_needed: BackupNeeded,
    /// A recovery of it can still be undone: contacts are pending and
    /// nothing signed since the restore was shown
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.6).
    pub undoable: bool,
    /// The connection code of the keys the identity answers with, in the
    /// form of [`ConnectionChange::code`]: what a contact asked to confirm
    /// new keys of this identity compares with what it is shown.
    pub connection_code: String,
}

/// Where a recovery of a local identity from a backup stands, as one of
/// the states the user is shown (`docs/STAGE4_1_RECOVERY.md` section 4.2).
/// Exactly one holds; they follow from the stored state alone, in this
/// order of precedence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestoreState {
    /// Two different moves of the identity exist: a contact showed one the
    /// device did not make, while it restored or after it showed its own.
    InConflict,
    /// The recovery on this device was undone: a contact showed a later
    /// move before anything was shown, and the identity restores again
    /// (the notice of section 4.6, until the user dismisses it).
    Undone,
    /// Restored from a backup, not recovered yet.
    Restoring,
    /// Recovered on this device; the earlier contacts are not told yet, and
    /// the first round of checks has not begun (the device was offline).
    Recovered,
    /// Recovered on this device, and telling its earlier contacts.
    Telling,
    /// The earlier contacts were told, removed or no longer waited for: the
    /// summary, until the user dismisses it.
    Told,
    /// No recovery to show.
    None,
}

/// The first round of checks of a recovery (`docs/STAGE4_1_RECOVERY.md`
/// section 4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirstRound {
    /// Not begun: the device has not been online since the recovery.
    NotBegun,
    /// Under way: not every pending contact had a counted attempt.
    Begun,
    /// Over: each pending contact is shown the move at its next check.
    Over,
}

/// Times kept of sheets or backups since a restore: the most recent ones,
/// in milliseconds since the epoch, oldest first, and how many earlier ones
/// are not listed (`docs/STAGE4_1_RECOVERY.md` section 11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed<T> {
    /// The most recent ones.
    pub listed: Vec<T>,
    /// How many earlier ones are not listed: the list is complete only
    /// when this is 0.
    pub earlier: u32,
}

impl<T> Default for Listed<T> {
    fn default() -> Self {
        Self {
            listed: Vec::new(),
            earlier: 0,
        }
    }
}

/// A sheet made since a restore: its number and when it was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SheetMade {
    /// Its number: 1 for the sheet of the inception, one more after each
    /// move to new keys.
    pub number: u64,
    /// When, in milliseconds since the epoch.
    pub time: u64,
}

/// What happened at a counted attempt to check a pending contact
/// (`docs/STAGE4_1_RECOVERY.md` section 4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptOutcome {
    /// No answer: the contact's service or a circuit to it could not be
    /// reached, or the handshake did not end in time.
    NoAnswer,
    /// The contact answered and refused the session.
    Refused,
    /// The contact admitted the backup's credential, or sent pages that
    /// agree with the log of this device.
    Answered,
    /// The contact sent pages that hold this device's move and a later one,
    /// made elsewhere from a copy of this profile (limit L10 of
    /// `docs/STAGE4_1_RECOVERY.md` section 6). Nothing is taken from them.
    LaterMove,
}

/// Where an earlier contact of an identity recovered on this device
/// stands (`docs/STAGE4_1_RECOVERY.md` section 4.2, point 3.1 of
/// `docs/DESIGN_QUESTIONS.md` section 17.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlierStatus {
    /// Pending, and not tried since the move, or since the last start.
    Prepared,
    /// Pending and tried: when, in milliseconds since the epoch, and what
    /// happened.
    Attempted {
        /// When the attempt ended.
        time: u64,
        /// What happened.
        outcome: AttemptOutcome,
    },
    /// No longer pending: the new state and the successor were written on
    /// the sessions of its show. This device does not know whether the
    /// contact kept them.
    Sent,
    /// The contact confirmed a session made with the new connection keys:
    /// it holds the new state.
    Confirmed,
}

/// The last backup saved from this device, as the marks the vault keeps
/// of it describe it against the state this device knows now
/// (`docs/STAGE4_1_RECOVERY.md` section 10). It says nothing of the file
/// itself: whether it still exists, whether it still opens, or whether the
/// identity changed on another device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LastBackup {
    /// When it was saved, in milliseconds since the epoch.
    pub time: u64,
    /// How it stands against the state this device knows now.
    pub standing: BackupStanding,
}

/// How the last backup saved from this device stands against the state
/// this device knows now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackupStanding {
    /// No move to new keys, no change of the connection keys, no contact
    /// added or removed, and the same stage of a recovery, since it was
    /// saved.
    Matches,
    /// The identity changed after it.
    Changed(BackupChanges),
    /// It holds a recovery that was undone on this device (T6a): the
    /// device holds fewer moves than it.
    Undone,
}

/// What changed after the last backup saved from this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BackupChanges {
    /// Moves to new keys made after it.
    pub moves: u64,
    /// The connection keys that answer changed after it.
    pub connection_keys: bool,
    /// Contacts added after it.
    pub added: u32,
    /// Contacts removed after it.
    pub removed: u32,
    /// It was saved before the earlier contacts of a recovery were told.
    pub before_told: bool,
    /// It was saved at another stage of a recovery than now, other than
    /// before the earlier contacts were told.
    pub other_stage: bool,
}

/// Whether the identity asks for a new backup (RD6,
/// `docs/STAGE4_1_RECOVERY.md` section 10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackupNeeded {
    /// Nothing is asked.
    None,
    /// Asked after a change of keys, and not saved yet.
    Asked,
    /// Asked, and the user chose Later: a notice stays until a backup is
    /// saved.
    Postponed,
}

/// What the check of the recovery material found (RD7,
/// `docs/STAGE4_1_RECOVERY.md` section 10): a backup, opened in memory,
/// and the code of a sheet if one was typed, against what this device
/// holds now. It cannot tell whether a move was made after this device last
/// saw the identity, whether the file and the sheet will still be readable,
/// whether someone copied them, or whether the contacts are reachable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterialCheck {
    /// Each identity of this device, then each identity of the backup that
    /// this device does not hold.
    pub identities: Vec<IdentityCheck>,
    /// The sheet typed, if one was.
    pub sheet: Option<SheetCheck>,
}

/// One identity in the check of the recovery material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCheck {
    /// Its compact fingerprint.
    pub fingerprint: String,
    /// Its record on this device, if this device holds it.
    pub identity: Option<IdentityId>,
    /// The backup holds it.
    pub in_backup: bool,
    /// The backup against this device, when both hold it.
    pub against: Option<BackupAgainst>,
}

/// The backup's copy of an identity against this device's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BackupAgainst {
    /// The backup's head against the device's.
    pub head: HeadAgainst,
    /// How many of the contacts this device holds now the backup lacks.
    pub contacts_missing: u32,
    /// The connection keys that answer changed after the backup.
    pub connection_keys_changed: bool,
}

/// The backup's head against the device's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadAgainst {
    /// The same head.
    Same,
    /// The backup lacks this many moves the device holds.
    Behind(u64),
    /// The two parted: a second history of the identity.
    SecondHistory,
    /// The backup holds a recovery undone on this device (T6a).
    Undone,
    /// The backup holds this many moves the device does not: it comes from
    /// a device that moved further.
    Ahead(u64),
}

/// The sheet typed, in the check of the recovery material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SheetCheck {
    /// Its check bytes match no identity of this device or of the backup:
    /// mistyped, or the sheet of another identity.
    NoIdentity,
    /// A sheet of this identity.
    Of {
        /// The compact fingerprint of the identity.
        fingerprint: String,
        /// The sheet against the identity's log, this device's if it holds
        /// the identity, the backup's otherwise.
        standing: SheetStanding,
        /// This backup and this sheet would finish a recovery on a device
        /// with no contact, as this device knows the identity now: the
        /// backup holds every move this device knows, or more, and the
        /// sheet is the one of the backup's head.
        finishes: bool,
    },
}

/// A sheet against a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SheetStanding {
    /// The sheet of the head: its number.
    Current(u64),
    /// A sheet an earlier move used: its number.
    Used(u64),
    /// None the log knows.
    Unknown,
}

/// An earlier contact of an identity recovered on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EarlierContact {
    /// Its record.
    pub contact: ContactId,
    /// Where it stands.
    pub status: EarlierStatus,
}

/// What became of the earlier contacts of the last recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryCounts {
    /// Shown the move, or that confirmed it.
    pub told: u16,
    /// Deleted or blocked by the user while pending.
    pub removed: u16,
    /// Still pending when the user ended the wait.
    pub not_waited: u16,
}

/// The notice of a recovery undone on this device (T6a,
/// `docs/STAGE4_1_RECOVERY.md` section 4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoneRecovery {
    /// When it was undone, in milliseconds since the epoch.
    pub time: u64,
    /// The sheets made since the restore: they no longer work.
    pub sheets: Listed<SheetMade>,
    /// The backups saved from this device since the restore: they hold the
    /// undone recovery. Backups saved elsewhere are not known.
    pub backups: Listed<u64>,
}

/// A recovery of a local identity from a backup, in detail
/// (`docs/STAGE4_1_RECOVERY.md` sections 4.2 to 4.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryView {
    /// The state shown.
    pub state: RestoreState,
    /// An operation that would show the new state waits for the user's
    /// confirmation first (section 4.3).
    pub confirmation_due: bool,
    /// The recovery can still be undone: contacts are pending and nothing
    /// signed since the restore was shown. Once it cannot, any older sheet
    /// of the identity can be destroyed (section 4.6).
    pub undoable: bool,
    /// The first round, while contacts are pending.
    pub round: Option<FirstRound>,
    /// The earlier contacts and where each stands, while contacts are
    /// pending.
    pub contacts: Vec<EarlierContact>,
    /// Removed contacts that would be recognized and pending again if added
    /// again (section 11.2).
    pub recognized: usize,
    /// The sheets made since the restore, while contacts are pending.
    pub sheets: Listed<SheetMade>,
    /// The backups saved from this device since the restore, while
    /// contacts are pending.
    pub backups: Listed<u64>,
    /// What became of the earlier contacts, until the user dismisses it.
    pub summary: Option<RecoveryCounts>,
    /// The notice of a recovery undone, until the user dismisses it.
    pub undone: Option<UndoneRecovery>,
}

/// Where the recovery sheet of a local identity stands
/// (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Recovery {
    /// A sheet waits for the user to check it, and this device holds it, so
    /// it can be shown. Until it is checked or declined, a theft of the
    /// device is a theft of the identity.
    Waiting,
    /// A sheet waits to be checked, and this device does not hold it: the
    /// profile was restored from a backup, or its kit file is gone. A sheet
    /// the user kept can still be checked.
    WaitingElsewhere,
    /// The user checked the sheet, and this device no longer holds it.
    Confirmed,
    /// The user declined the sheet: the identity can never move to new
    /// keys, be recovered or be ended.
    Declined,
}

/// What a local identity can do, as its log and this device stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityStanding {
    /// In use.
    Active,
    /// Restored from a backup: it signs nothing until a recovery with the
    /// newest sheet ends the restore, and learns what its contacts hold of
    /// its log meanwhile (`docs/IDENTITY_LIFECYCLE.md` sections 6.2 and
    /// 6.3). Messages still go to and come from contacts whose sessions
    /// open.
    Restoring,
    /// Its owner ended it with its sheet: it signs nothing more, and tells
    /// the contacts it reaches until it is deleted.
    Ended,
}

/// Where a change of the connection keys (transport keys) of a local
/// identity stands (`docs/DESIGN_QUESTIONS.md` P4-10).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyChange {
    /// None.
    None,
    /// New keys exist and are announced to contacts on their sessions; the
    /// identity still answers with the old keys.
    Announcing,
    /// The identity answers with the new keys; the old ones go once every
    /// accepted contact confirmed a session with the new ones.
    Switched,
}

/// What a contact record can do, as what is held of its identity stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContactStanding {
    /// Sessions open as usual.
    Active,
    /// Two histories of the identity were shown: one of its key states
    /// signed twice. Nothing of it is trusted and no session opens; the
    /// user may only remove the record, and no later log clears it (S76).
    /// The evidence is [`crate::runtime::Runtime::conflict`].
    Conflict,
    /// Its owner ended the identity: it opens no session again.
    Ended,
    /// A newer log of the identity was verified and not kept, for want of
    /// room (`docs/RESOURCE_LIMITS.md` section 14.4, P14). No session opens
    /// until it can be kept; nothing is cut or deleted.
    NotKept(Room),
}

/// The room that a log not kept did not find.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Room {
    /// The local limit of events kept for one contact
    /// (`MAX_STORED_EVENTS_PER_CONTACT`): no change of the user makes room.
    Contact,
    /// The room of the profile: removing contacts or identities makes some.
    Profile,
}

/// New connection keys of a contact that wait for the user's
/// confirmation (`docs/PROTOCOL.md` section 11.4, rule 5): the pending
/// successor of its record. They are newer than what the record holds and
/// came without an announcement through the keys that stand for the
/// contact: presented by whoever dialed with them, fetched with the card
/// held, or brought by a card the user added. Until the user confirms
/// exactly these keys, sessions made with them are not the contact's and
/// nothing is sent either way; nothing happens if the user never does.
///
/// The value names one credential:
/// [`crate::runtime::Runtime::confirm_connection_change`] takes it back as
/// it was shown and changes nothing if the keys that wait are no longer
/// these.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionChange {
    /// The connection code of the new keys: the first 15 bytes of their
    /// transport commitment in base32, 24 characters in 6 groups of 4, as
    /// the contact's own device shows the code of the keys it answers with
    /// ([`IdentitySummary::connection_code`]).
    pub code: String,
    /// They came with a card the user added for this contact; otherwise
    /// the contact presented them, or a fetch with the card held brought
    /// them.
    pub from_card: bool,
    /// They come with another address than the one the contact is dialed
    /// at; confirming them dials the new one.
    pub new_address: bool,
    /// The number of moves to new keys of the key state they are under.
    pub key_state: u64,
    /// Their epoch under that key state.
    pub epoch: u64,
}

/// A contact, for a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactSummary {
    /// Its contact record.
    pub contact: ContactId,
    /// The fingerprint of its identity key, in its compact form.
    pub fingerprint: String,
    /// The same fingerprint in its full form, for comparing out of band.
    pub full_fingerprint: String,
    /// The local alias. Never sent.
    pub alias: Option<String>,
    /// Both sides accepted each other; until then the contact is requested.
    pub accepted: bool,
    /// The user compared the fingerprint out of band.
    pub verified: bool,
    /// The card held for the contact carries an invitation, and a request
    /// to it carries that invitation. Without one, a contact in the
    /// default request mode drops the request: it has to import the card
    /// of the local identity too (`docs/PROTOCOL.md` section 12.2).
    pub invitation: bool,
    /// What the record can do.
    pub standing: ContactStanding,
    /// How many times its identity moved to new keys, as far as this record
    /// holds its log; `None` until a page of the log was verified (a card
    /// imported and not fetched yet). A move proven by the log needs no
    /// decision of the user, and the fingerprint stays the same.
    pub key_changes: Option<u64>,
    /// A card the user imported for this contact waits until its credential
    /// is fetched and verified; until then the record goes on with what it
    /// held.
    pub card_waiting: bool,
    /// The contact waits in a recovery on this device: it was held when the
    /// identity moved to new keys here, and it was not told yet
    /// (`docs/STAGE4_1_RECOVERY.md` section 4). Removing or blocking it
    /// says so first (section 11.2).
    pub waiting: bool,
    /// New connection keys of the contact that wait for the user's
    /// confirmation; `None` when none wait, and for a record that opens
    /// no session (in conflict, ended, or not kept), whose keys the user
    /// can no longer confirm.
    pub connection_change: Option<ConnectionChange>,
}

/// A recovery sheet that waits for the user, to show it
/// (`docs/PROTOCOL.md` section 19.2). It is the secret that can take the
/// identity over: `Debug` prints none of it, and both forms are wiped when
/// it is dropped.
#[derive(Clone)]
pub struct RecoverySheet {
    /// The QR form, `monolith_identity::v1::KIT_QR_LEN` (109) bytes.
    pub qr: zeroize::Zeroizing<Vec<u8>>,
    /// The typed form, `monolith_identity::v1::KIT_TYPED_LEN` (58)
    /// characters of base32, upper case, without spaces.
    pub code: zeroize::Zeroizing<String>,
    /// The number of the sheet: 1 for the sheet of the inception, one more
    /// after each move to new keys.
    pub number: u64,
}

impl fmt::Debug for RecoverySheet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverySheet")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

/// Why a command that takes a recovery sheet failed. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SheetError {
    /// No such local identity, or it is closed.
    UnknownIdentity,
    /// The code does not read as a sheet of this identity: a character was
    /// typed wrongly, or it is the sheet of another identity. The two
    /// cannot be told apart (`docs/PROTOCOL.md` section 19.2).
    Mistyped,
    /// A sheet of this identity, but not of the keys this device holds now:
    /// of another state, or of one this device has not learned of yet.
    NotCurrent,
    /// A sheet an earlier move to new keys used: it signs nothing more.
    Used,
    /// The identity cannot do this now: no sheet waits (to check or
    /// decline one), it restores or it does not (to move to new keys, to
    /// end it, to finish a recovery), it ended, it is in conflict, or a
    /// change of its connection keys is in progress.
    NotNow,
    /// The profile has no room for it.
    Full,
    /// The vault could not be written.
    Storage,
    /// The runtime is shutting down.
    ShuttingDown,
}

impl fmt::Display for SheetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownIdentity => "no such identity",
            Self::Mistyped => "the code does not read as a sheet of this identity",
            Self::NotCurrent => "a sheet of another key state",
            Self::Used => "a used sheet",
            Self::NotNow => "not now",
            Self::Full => "no room",
            Self::Storage => "storage failed",
            Self::ShuttingDown => "shutting down",
        })
    }
}

impl core::error::Error for SheetError {}

/// What the contacts reached showed a restoring identity of its own log
/// (`docs/PROTOCOL.md` section 19.3, condition 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreProgress {
    /// The events of its own log this device holds.
    pub held: u64,
    /// Every contact that showed it its log, with the events each holds.
    pub reached: Vec<Reached>,
}

/// A contact that showed a restoring identity its log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reached {
    /// Its contact record, if the identity still has one.
    pub contact: Option<ContactId>,
    /// Its fingerprint, compact.
    pub fingerprint: String,
    /// The events of the identity's log it holds.
    pub count: u64,
}

/// The two events that prove a conflict: two histories of one identity
/// that part at one key change (`docs/PROTOCOL.md` section 17.2, S76).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictEvidence {
    /// The sequence number at which they part.
    pub sequence: u64,
    /// The digest of the event held at that number, in groups of base32;
    /// `None` where this device holds none there (a restoring identity
    /// shown an event past its head).
    pub held: Option<String>,
    /// The digest of the other event, in the same form.
    pub other: String,
}

/// A contact card that was imported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AddedContact {
    /// The contact record of its identity.
    pub contact: ContactId,
    /// The card the record holds after the import carries an invitation,
    /// as [`ContactSummary::invitation`] says. For an accepted contact the
    /// card imported changes nothing (`docs/PROTOCOL.md` section 12.2).
    pub invitation: bool,
}

/// Why a message was not queued. Nothing was stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SendError {
    /// The text is empty, or breaks the text rules of `docs/PROTOCOL.md`
    /// section 9.
    InvalidText,
    /// The text is longer than `MAX_CHAT_TEXT_LEN` bytes.
    TooLong,
    /// No such local identity, or it is closed.
    UnknownIdentity,
    /// The record is not the current one of a requested or accepted
    /// contact of the identity.
    NotAContact,
    /// The record opens no session: its identity is in conflict, ended, or
    /// its newer log was not kept ([`ContactStanding`]). A message would
    /// never leave.
    ContactEnded,
    /// A limit of the queue is reached.
    QueueFull,
    /// The message store is full.
    StoreFull,
    /// The message store could not be written. Nothing more is stored until
    /// the process starts again.
    Storage,
    /// The runtime is shutting down: the send was refused, or cut short. A
    /// send cut short once the message had entered the state of the store,
    /// while it waited for the write, may still be written, by that write or
    /// a later one; the message is then queued after a restart, and no
    /// `MessageQueued` was raised for it.
    ShuttingDown,
    /// The random source failed: the message has no identifier. Nothing
    /// was stored, and the store goes on.
    Randomness,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidText => "invalid text",
            Self::TooLong => "text too long",
            Self::UnknownIdentity => "no such identity",
            Self::NotAContact => "not a contact",
            Self::ContactEnded => "the contact opens no session",
            Self::QueueFull => "queue full",
            Self::StoreFull => "message store full",
            Self::Storage => "message store failed",
            Self::ShuttingDown => "shutting down",
            Self::Randomness => "random source failed",
        })
    }
}

impl core::error::Error for SendError {}

/// Why another command failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CommandError {
    /// No such local identity, or it is closed.
    UnknownIdentity,
    /// No such contact record, or it is no longer the current one.
    UnknownContact,
    /// A contact card that does not parse or verify.
    InvalidCard,
    /// The text of a label or an alias breaks the rules.
    InvalidText,
    /// A limit is reached.
    Full,
    /// The identity is blocked; unblock it first.
    Blocked,
    /// The card is one of the local identity.
    OwnIdentity,
    /// Tor did not do what was asked.
    Tor,
    /// The vault or the message store could not be written.
    Storage,
    /// The runtime is shutting down.
    ShuttingDown,
    /// No such contact request: it was answered, dropped, or belongs to
    /// another identity or to an instance of it from before.
    UnknownRequest,
    /// No such invitation: it was revoked, or belongs to another identity
    /// or to an instance of it from before.
    UnknownInvitation,
    /// No such blocked identity: it was unblocked, or the handle belongs
    /// to another identity or to an instance of it from before.
    NotBlocked,
    /// The record of this identity opens no session (in conflict, ended,
    /// or its newer log not kept), and a card changes nothing of it: the
    /// user may only remove it first (S76).
    ContactEnded,
    /// The local identity cannot do this now (it ended, or restores).
    NotNow,
    /// The identity was recovered on this device and its earlier contacts
    /// are not told yet: the operation would show its new state, and the
    /// user has to confirm that first (`docs/STAGE4_1_RECOVERY.md` section
    /// 4.3). Nothing changed.
    ConfirmationDue,
    /// The new keys of the contact that wait are not the ones the user was
    /// shown: other keys arrived meanwhile, or none wait any more. Nothing
    /// changed; read the contact again.
    NotTheChangeShown,
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownIdentity => "no such identity",
            Self::UnknownContact => "no such contact",
            Self::InvalidCard => "invalid contact card",
            Self::InvalidText => "invalid text",
            Self::Full => "limit reached",
            Self::Blocked => "identity is blocked",
            Self::OwnIdentity => "card of the local identity",
            Self::Tor => "Tor failed",
            Self::Storage => "storage failed",
            Self::ShuttingDown => "shutting down",
            Self::UnknownRequest => "no such request",
            Self::UnknownInvitation => "no such invitation",
            Self::NotBlocked => "not blocked",
            Self::ContactEnded => "the contact opens no session",
            Self::NotNow => "not now",
            Self::ConfirmationDue => "the recovery waits for the user's confirmation",
            Self::NotTheChangeShown => "not the change shown",
        })
    }
}

impl core::error::Error for CommandError {}

/// A contact request waiting for the user, as a front end names it: its
/// local identity and the request of the core, which is local to that
/// instance of the identity and is not kept across restarts. Only a query
/// makes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RequestRef {
    /// The local identity the request was made to.
    pub identity: IdentityId,
    /// The instance of the identity and the number of the request in it.
    request: (u64, u64),
}

impl RequestRef {
    pub(crate) const fn new(identity: IdentityId, request: (u64, u64)) -> Self {
        Self { identity, request }
    }

    pub(crate) const fn request(&self) -> (u64, u64) {
        self.request
    }
}

/// An invitation of a local identity, as a front end names it: its local
/// identity and the invitation of the core, which is local to that
/// instance of the identity and is not kept across restarts. Only a query
/// or the command that makes the invitation makes one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InvitationRef {
    /// The local identity that made the invitation.
    pub identity: IdentityId,
    /// The instance of the identity and the number of the invitation in it.
    invitation: (u64, u64),
}

impl InvitationRef {
    pub(crate) const fn new(identity: IdentityId, invitation: (u64, u64)) -> Self {
        Self {
            identity,
            invitation,
        }
    }

    pub(crate) const fn invitation(&self) -> (u64, u64) {
        self.invitation
    }
}

/// An identity a local identity blocked, as a front end names it: its
/// local identity, and the fingerprint blocked bound to that instance of
/// the identity, which is not kept across restarts. Only a query makes
/// one.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockedRef {
    /// The local identity that blocked it.
    pub identity: IdentityId,
    /// The instance of the identity and the fingerprint blocked.
    blocked: (u64, [u8; FINGERPRINT_LEN]),
}

impl BlockedRef {
    pub(crate) const fn new(identity: IdentityId, blocked: (u64, [u8; FINGERPRINT_LEN])) -> Self {
        Self { identity, blocked }
    }

    pub(crate) const fn blocked(&self) -> (u64, [u8; FINGERPRINT_LEN]) {
        self.blocked
    }
}

impl fmt::Debug for BlockedRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not whom: a fingerprint is not printed.
        f.debug_struct("BlockedRef")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// A contact request, for display. The display name and the introduction
/// are the sender's own words: data, never a statement of who the sender
/// is.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestSummary {
    /// Which request.
    pub request: RequestRef,
    /// The fingerprint of the sender's identity key, compact.
    pub fingerprint: String,
    /// The same fingerprint in its full form.
    pub full_fingerprint: String,
    /// The display name the sender chose; may be empty.
    pub display_name: String,
    /// The introduction the sender wrote; may be empty.
    pub introduction: String,
    /// The invitation that admitted the request, if any.
    pub invitation: Option<InvitationRef>,
}

impl fmt::Debug for RequestSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestSummary")
            .field("request", &self.request)
            .field("invitation", &self.invitation)
            .finish_non_exhaustive()
    }
}

/// An invitation of the active set, for a list.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationSummary {
    /// Which invitation.
    pub invitation: InvitationRef,
    /// Its local label. Never sent.
    pub label: Option<String>,
}

impl fmt::Debug for InvitationSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationSummary")
            .field("invitation", &self.invitation)
            .finish_non_exhaustive()
    }
}

/// A blocked identity, for a list. The contact store keeps nothing of it
/// but its key: no name, no card.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockedSummary {
    /// Which.
    pub blocked: BlockedRef,
    /// The fingerprint of its identity key, compact.
    pub fingerprint: String,
    /// The same fingerprint in its full form.
    pub full_fingerprint: String,
}

impl fmt::Debug for BlockedSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockedSummary")
            .field("blocked", &self.blocked)
            .finish_non_exhaustive()
    }
}

/// Which contact requests from strangers an identity considers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestMode {
    /// Only requests that carry one of its invitations. The default.
    Invitation,
    /// Any request; one that carries an invitation no longer active is
    /// dropped.
    Open,
    /// None.
    Closed,
}

/// What a check of the system Tor found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorCheck {
    /// Both endpoints work and Tor has a circuit.
    Ready {
        /// The version Tor reported.
        version: String,
        /// Older than the release Monolith recommends.
        outdated: bool,
    },
    /// Both endpoints work, but Tor has no circuit yet.
    Connecting {
        /// Bootstrap progress in percent, if Tor said.
        progress: Option<u8>,
    },
    /// Nothing answers at the configured endpoints: Tor is not running, or
    /// is configured elsewhere.
    NotRunning,
    /// The control endpoint does not answer, and the SOCKS endpoint is not
    /// tried without it (`SocksProof::ControlListeners`): Tor is not
    /// running, or its control port is not at the configured endpoint.
    NoControl,
    /// The SOCKS endpoint does not work: no peer can be reached.
    SocksUnavailable,
    /// The control endpoint does not work: no Onion Service can be
    /// published.
    ControlUnavailable,
    /// The control endpoint refused Monolith's authentication.
    AuthenticationFailed,
    /// The operating system refused this account the control endpoint or
    /// the cookie file, as it refuses the control socket and the cookie of
    /// Debian's Tor service to an account outside the group `debian-tor`.
    ControlDenied,
    /// The control endpoint took the authentication, then refused the
    /// status query: a control port filter whose profile does not name
    /// this program, as on Tails without Monolith's profile.
    Refused,
    /// The Tor answering is older than Monolith supports.
    TooOld {
        /// The version Tor reported.
        version: String,
    },
}

/// Why a delivery attempt did not deliver. The message stays queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DeferReason {
    /// Tor or its SOCKS endpoint did not open a stream.
    Tor,
    /// The handshake failed or timed out.
    Handshake,
    /// The contact's card has no address confirmed for dialing.
    NoEndpoint,
    /// No session budget was free.
    Budget,
    /// No acknowledgement came in time; delivery is uncertain.
    AckTimeout,
    /// The session ended with messages left.
    SessionEnded,
}

/// Where the Onion Service of an identity stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ServiceState {
    /// Being published.
    Publishing,
    /// Published; peers can connect.
    Available,
    /// Not published; another attempt follows after a delay.
    Unavailable,
    /// The identity holds no key Tor could publish.
    NoKey,
    /// Stopped at shutdown.
    Stopped,
}

/// Why a received message was not taken in. It was not acknowledged; the
/// sender keeps it and tries again later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RefusedReason {
    /// The conversation or the message store is full.
    StoreFull,
    /// Reserved; not raised in this version. A message the message store
    /// could not write is reported by [`Event::StorageFailed`].
    Storage,
}

/// The length of a transfer identifier on the wire.
const TRANSFER_ID_LEN: usize = 16;

/// A file transfer, as a front end names it: its local identity, its
/// contact record, its direction and its identifier on the wire. The same
/// across restarts; never the same for two transfers of the installation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransferRef {
    /// The local identity.
    pub identity: IdentityId,
    /// The contact record.
    pub contact: ContactId,
    /// The contact offers the file; otherwise the local identity does.
    pub incoming: bool,
    /// The identifier the offerer drew.
    transfer: [u8; TRANSFER_ID_LEN],
}

impl TransferRef {
    pub(crate) const fn new(
        identity: IdentityId,
        contact: ContactId,
        incoming: bool,
        transfer: [u8; TRANSFER_ID_LEN],
    ) -> Self {
        Self {
            identity,
            contact,
            incoming,
            transfer,
        }
    }

    pub(crate) const fn transfer(&self) -> [u8; TRANSFER_ID_LEN] {
        self.transfer
    }
}

impl fmt::Debug for TransferRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferRef")
            .field("identity", &self.identity)
            .field("contact", &self.contact)
            .field("incoming", &self.incoming)
            .finish_non_exhaustive()
    }
}

/// Where a transfer stands (`docs/adr/0013-file-transfer.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferStatus {
    /// Outgoing: staged and offered; the contact has not accepted it.
    Waiting,
    /// Outgoing: the contact accepted it; it is being sent.
    Sending,
    /// Outgoing: the contact acknowledged, with an authenticated message,
    /// that it holds this exact file, verified. Not that anyone saved,
    /// opened or read it.
    Completed,
    /// Incoming: offered; the user has not decided.
    Offered,
    /// Incoming: accepted; it is being received.
    Receiving,
    /// Incoming: the whole file is staged and verified, and can be saved.
    /// Not that it was saved or opened.
    Received,
    /// Incoming: the offer was not decided in time.
    Expired,
    /// The receiver rejected the offer.
    Rejected,
    /// Either side cancelled it; [`TransferView::reason`] says who.
    Cancelled,
    /// It failed; [`TransferView::reason`] says why.
    Failed,
}

/// Why a transfer failed, or who cancelled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransferReason {
    /// The staged data could not be written or read.
    Storage,
    /// The file received did not match its digest.
    Digest,
    /// No progress for `TRANSFER_STALL_LIMIT`.
    Stalled,
    /// The contact no longer offers the file.
    OffererGone,
    /// Cancelled here.
    ByUs,
    /// Cancelled by the contact.
    ByPeer,
    /// Cancelled because the contact was blocked or deleted.
    ContactEnded,
}

/// A transfer, for display. The name of an incoming one is the contact's
/// text: data, never a path or markup.
#[derive(Clone, PartialEq, Eq)]
pub struct TransferView {
    /// Which transfer.
    pub reference: TransferRef,
    /// Where it stands.
    pub status: TransferStatus,
    /// Why it failed or who cancelled it.
    pub reason: Option<TransferReason>,
    /// The declared size in bytes.
    pub size: u64,
    /// The filename of the offer.
    pub name: String,
    /// Outgoing: the bytes the contact acknowledged holding; incoming: the
    /// bytes staged durably. `None` while it is not known: after the
    /// installation opened again, or after a write that failed, until the
    /// transfer goes on and the staged file or the contact says it again.
    /// Never a 0 in its place: what was held is not lost.
    pub bytes: Option<u64>,
    /// The local time the transfer was made, in seconds since the Unix
    /// epoch. For display only.
    pub created: u64,
    /// Incoming: received data waits because the disk was full or the
    /// staged file was held by another program; it goes on later or when
    /// the user resumes it.
    pub held: bool,
    /// Incoming: the file was saved.
    pub saved: bool,
}

impl fmt::Debug for TransferView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferView")
            .field("reference", &self.reference)
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

/// Why a command on a transfer failed. Nothing changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransferError {
    /// No such local identity, or it is closed.
    UnknownIdentity,
    /// The record is not the current one of an accepted contact.
    NotAContact,
    /// The record opens no session ([`ContactStanding`]): an offer would
    /// never leave.
    ContactEnded,
    /// No such transfer, or not one this command applies to now.
    UnknownTransfer,
    /// The file is larger than `MAX_TRANSFER_SIZE`.
    TooLarge,
    /// Too many offers wait for an answer, for the contact or the identity.
    TooManyWaiting,
    /// Too many transfers are being received, for the contact or the
    /// identity.
    TooManyActive,
    /// The files staged would take more than their limit.
    StagingFull,
    /// The list of transfers is full: nothing can be removed to make room.
    ListFull,
    /// The disk has not the room the file needs with its margin.
    DiskFull,
    /// The file could not be read, or did not give exactly its size.
    Source,
    /// Another file is being staged or saved.
    Busy,
    /// The transfer store or a staged file could not be written. A failed
    /// transfer store stores nothing more until the process starts again.
    Storage,
    /// The random source failed.
    Randomness,
    /// The runtime is shutting down.
    ShuttingDown,
}

impl fmt::Display for TransferError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownIdentity => "no such identity",
            Self::NotAContact => "not an accepted contact",
            Self::ContactEnded => "the contact opens no session",
            Self::UnknownTransfer => "no such transfer",
            Self::TooLarge => "file too large",
            Self::TooManyWaiting => "too many offers waiting",
            Self::TooManyActive => "too many transfers being received",
            Self::StagingFull => "staging full",
            Self::ListFull => "list of transfers full",
            Self::DiskFull => "not enough disk space",
            Self::Source => "file could not be read",
            Self::Busy => "another file is being staged or saved",
            Self::Storage => "storage failed",
            Self::Randomness => "random source failed",
            Self::ShuttingDown => "shutting down",
        })
    }
}

impl core::error::Error for TransferError {}

/// Why the check of the recovery material could not open a backup
/// (`docs/STAGE4_1_RECOVERY.md` section 10). Nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckError {
    /// The passphrase does not open the file, or the file is not a backup
    /// or was changed.
    DoesNotOpen,
    /// A backup of the classical protocol, which this version does not
    /// read.
    Classical,
    /// The file is larger than any backup.
    TooLarge,
    /// The backup opens, and what it holds is not valid.
    Invalid,
    /// The runtime is shutting down.
    ShuttingDown,
}

/// How a save of a received file ended that wrote the file
/// (`docs/adr/0014-transfer-staging.md`, "Saving a received file").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SaveOutcome {
    /// The file is whole under the name chosen, and durable: the staged
    /// copy is gone.
    Saved,
    /// The file is whole under the name chosen, but the folder could not
    /// be synced or the temporary name removed: a crash now could lose it,
    /// and a file named `monolith-partial-...` may be left beside it. The
    /// staged copy stays, so the file can be saved again.
    Unconfirmed,
}

/// Why a received file was not saved. Nothing was written under the name
/// chosen, nothing was replaced, and the staged copy stays unless it is
/// damaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SaveError {
    /// The transfer cannot be saved now.
    Transfer(TransferError),
    /// Something has the name chosen already.
    Exists,
    /// Not a place to save a file: not an absolute path, not a folder of
    /// this computer, not a plain file name, or a folder that cannot give
    /// a file its name without the risk of replacing another.
    Refused,
    /// The staged copy did not read back as it was received, and the
    /// transfer failed with the reason storage; or the save was cancelled.
    Source,
    /// The disk has no room left.
    Full,
    /// The disk failed.
    Io,
}

impl fmt::Display for SaveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transfer(error) => error.fmt(f),
            Self::Exists => f.write_str("a file of that name exists"),
            Self::Refused => f.write_str("not a place a file can be saved"),
            Self::Source => f.write_str("the received file does not read back whole"),
            Self::Full => f.write_str("not enough disk space"),
            Self::Io => f.write_str("disk failure"),
        }
    }
}

impl core::error::Error for SaveError {}

/// Why a backup of the profile was not saved. Nothing was left under the
/// name chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BackupError {
    /// This session writes nothing: there is no profile to back up.
    NoProfile,
    /// Something has the name chosen already.
    Exists,
    /// Not a place to save a file, as for [`SaveError::Refused`].
    Refused,
    /// The disk has no room left.
    Full,
    /// The disk failed, or the vault could not be read.
    Io,
    /// The runtime is shutting down.
    ShuttingDown,
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoProfile => "no profile to back up",
            Self::Exists => "a file of that name exists",
            Self::Refused => "not a place a file can be saved",
            Self::Full => "not enough disk space",
            Self::Io => "disk failure",
            Self::ShuttingDown => "shutting down",
        })
    }
}

impl core::error::Error for BackupError {}

/// Something that happened: stored state once it is durable, or a change
/// of the runtime (see the module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// A message was queued.
    MessageQueued(MessageRef),
    /// A message was received and stored.
    MessageReceived(MessageRef),
    /// A queued message was acknowledged by its contact.
    MessageDelivered(MessageRef),
    /// A received message was not taken in.
    MessageRefused {
        /// The local identity.
        identity: IdentityId,
        /// The contact record.
        contact: ContactId,
        /// Why.
        reason: RefusedReason,
    },
    /// An attempt to deliver the queue of a conversation failed; the next
    /// follows after `retry_in`. Raised only when it does: not for a
    /// record that ended, an identity that closed or a store that failed.
    DeliveryDeferred {
        /// The local identity.
        identity: IdentityId,
        /// The contact record.
        contact: ContactId,
        /// Why.
        reason: DeferReason,
        /// The delay before the next attempt.
        retry_in: Duration,
    },
    /// A session that can carry the queue of a contact record exists.
    SessionAvailable {
        /// The local identity.
        identity: IdentityId,
        /// The contact record.
        contact: ContactId,
    },
    /// The last session of a contact record ended.
    SessionUnavailable {
        /// The local identity.
        identity: IdentityId,
        /// The contact record.
        contact: ContactId,
    },
    /// The Onion Service of an identity changed state.
    Service {
        /// The local identity.
        identity: IdentityId,
        /// Its new state.
        state: ServiceState,
    },
    /// A requested contact accepted the local identity.
    ContactAccepted {
        /// The local identity.
        identity: IdentityId,
        /// The contact record.
        contact: ContactId,
    },
    /// A contact request from a stranger arrived; how many wait is a
    /// query.
    RequestReceived {
        /// The local identity.
        identity: IdentityId,
        /// It was queued for the user, or dropped by the request policy.
        queued: bool,
    },
    /// A local identity was closed: deleted, or its installation closed.
    /// Raised when it closes, which for a deletion is before the vault
    /// commit; if that commit fails, [`Event::StorageFailed`] follows and
    /// a restart shows the identity.
    IdentityClosed {
        /// Which.
        identity: IdentityId,
    },
    /// The vault, the message store or the transfer store failed: nothing
    /// more is made durable, stored or acknowledged, and no session or
    /// attempt goes on, until the process starts again. Raised once.
    StorageFailed,
    /// A contact offered a file, and the offer was recorded.
    TransferOffered(TransferRef),
    /// A transfer changed state, durably.
    TransferChanged(TransferRef),
    /// More of a transfer is acknowledged (outgoing) or staged durably
    /// (incoming): `bytes` in all. Not stored.
    TransferProgressed {
        /// Which transfer.
        reference: TransferRef,
        /// The bytes acknowledged or staged.
        bytes: u64,
    },
    /// A save of a received file was under way when the process ended:
    /// a file named `monolith-partial-` and 16 hexadecimal digits may be
    /// left in the folder it went to. Raised when the runtime starts.
    SaveInterrupted(TransferRef),
    /// What a local identity shows changed, durably: its recovery sheet,
    /// its standing, what its contacts showed it while it restores, a move
    /// to new keys, a change of its connection keys, or the standing, the
    /// key changes, the waiting card or the new keys that wait of one of
    /// its contacts. Read the identity and its contacts again.
    IdentityChanged {
        /// Which.
        identity: IdentityId,
    },
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use monolith_storage::record::RECORD_ID_LEN;

    #[test]
    fn a_message_prints_no_text() {
        let view = MessageView {
            reference: MessageRef {
                identity: IdentityId::from_bytes([1; RECORD_ID_LEN]).unwrap(),
                contact: ContactId::from_bytes([2; RECORD_ID_LEN]).unwrap(),
                sequence: 3,
            },
            status: MessageStatus::Received,
            time: 4,
            text: "very secret words".to_owned(),
        };
        let text = format!("{view:?} {view:#?}");
        assert!(!text.contains("secret"), "{text}");
    }
}
