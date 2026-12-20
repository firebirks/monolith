//! What the runtime says, as the UI model keeps it: plain values the bridge
//! makes from the runtime's queries and events. Text from other people
//! (names, introductions, messages) is data; its `Debug` output is never
//! shown.

use core::fmt;

use zeroize::Zeroizing;

use crate::ids::{
    UiBlockedId, UiContactId, UiIdentityId, UiInvitationId, UiMessageId, UiRequestId, UiTransferId,
};

/// A local identity.
#[derive(Clone, PartialEq, Eq)]
pub struct IdentityView {
    /// Which.
    pub id: UiIdentityId,
    /// Its local name; never sent.
    pub name: Option<String>,
    /// Its fingerprint, compact.
    pub fingerprint: String,
    /// Its fingerprint, full.
    pub full_fingerprint: String,
    /// Where its recovery sheet stands.
    pub recovery: Recovery,
    /// What it can do now.
    pub standing: IdentityStanding,
    /// A contact showed it a second history of itself while it restored.
    pub conflict: bool,
    /// How many times it moved to new keys; the sheet that waits, if one
    /// does, is number `key_changes + 1`.
    pub key_changes: u64,
    /// Where a change of its connection keys stands.
    pub key_change: KeyChange,
    /// Where a recovery from a backup stands.
    pub restore: RestoreState,
    /// The last backup saved from this device, if one is known.
    pub last_backup: Option<LastBackup>,
    /// Whether it asks for a new backup.
    pub backup_needed: BackupNeeded,
    /// A recovery of it can still be undone.
    pub undoable: bool,
    /// The connection code of the keys it answers with, in groups of four:
    /// what a contact asked to confirm new keys of it compares with
    /// [`ConnectionChangeView::code`].
    pub connection_code: String,
}

impl fmt::Debug for IdentityView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityView")
            .field("id", &self.id)
            .field("recovery", &self.recovery)
            .field("standing", &self.standing)
            .finish_non_exhaustive()
    }
}

/// Where the recovery sheet of an identity stands
/// (`docs/IDENTITY_LIFECYCLE.md` section 5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Recovery {
    /// A sheet waits to be checked, and this device holds it.
    Waiting,
    /// A sheet waits to be checked, and this device does not hold it.
    WaitingElsewhere,
    /// The user checked the sheet.
    Confirmed,
    /// The user declined the sheet.
    Declined,
}

/// What a local identity can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IdentityStanding {
    /// In use.
    Active,
    /// Restored from a backup, until a recovery ends the restore.
    Restoring,
    /// Ended by its owner with its sheet.
    Ended,
}

/// Where a change of the connection keys of an identity stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyChange {
    /// None.
    None,
    /// New keys are announced to the contacts.
    Announcing,
    /// The new keys answer; the old ones go once every contact used them.
    Switched,
}

/// What a contact record can do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContactStanding {
    /// As usual.
    Active,
    /// Two histories of its identity were shown: nothing of it is trusted.
    Conflict,
    /// Its owner ended the identity.
    Ended,
    /// A newer history of it was not kept, for want of room.
    NotKept(Room),
}

impl ContactStanding {
    /// Sessions open, and messages and files can leave.
    pub const fn open(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// The room that a history not kept did not find.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Room {
    /// The limit Monolith keeps for one contact.
    Contact,
    /// The room of the profile.
    Profile,
}

/// A recovery sheet to show. Both forms are wiped when it is dropped;
/// `Debug` prints neither.
#[derive(Clone, PartialEq, Eq)]
pub struct SheetView {
    /// The QR form: 109 bytes.
    pub qr: Zeroizing<Vec<u8>>,
    /// The typed form: 58 characters, without spaces.
    pub code: Zeroizing<String>,
    /// Its number: 1 for the first sheet, one more after each move.
    pub number: u64,
}

impl fmt::Debug for SheetView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SheetView")
            .field("number", &self.number)
            .finish_non_exhaustive()
    }
}

/// What the contacts reached showed a restoring identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreView {
    /// The key changes this device knows of.
    pub held: u64,
    /// Each contact that showed its history of the identity, the furthest
    /// first.
    pub reached: Vec<ReachedView>,
}

/// A contact that showed a restoring identity its history.
#[derive(Clone, PartialEq, Eq)]
pub struct ReachedView {
    /// Its record, if the identity still has one.
    pub contact: Option<UiContactId>,
    /// Its compact fingerprint.
    pub fingerprint: String,
    /// The key changes it knows of.
    pub key_changes: u64,
}

impl fmt::Debug for ReachedView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachedView")
            .field("contact", &self.contact)
            .field("key_changes", &self.key_changes)
            .finish_non_exhaustive()
    }
}

/// The two events that prove a conflict, as digests in groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceView {
    /// The key change at which the two histories part (1 for the first).
    pub key_change: u64,
    /// The event this device holds there, if it holds one.
    pub held: Option<String>,
    /// The other event.
    pub other: String,
}

/// A requested or accepted contact.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactView {
    /// Which record.
    pub id: UiContactId,
    /// The name the user gave it; never sent.
    pub name: Option<String>,
    /// Its fingerprint, compact.
    pub fingerprint: String,
    /// Its fingerprint, full.
    pub full_fingerprint: String,
    /// Both sides accepted each other.
    pub accepted: bool,
    /// The user compared the fingerprint out of band.
    pub verified: bool,
    /// The card held for it is an invitation, which its request carries.
    /// A request without one is dropped unless the contact takes requests
    /// from anyone: it has to add the card of this identity too.
    pub invitation: bool,
    /// What the record can do.
    pub standing: ContactStanding,
    /// How many times its identity moved to new keys, once known.
    pub key_changes: Option<u64>,
    /// A card the user imported waits until it is checked.
    pub card_waiting: bool,
    /// It waits in a recovery on this device: not told of the move yet.
    pub waiting: bool,
    /// New connection keys of the contact that wait for the user's
    /// confirmation, if some do.
    pub connection_change: Option<ConnectionChangeView>,
}

/// New connection keys of a contact that wait for the user's confirmation
/// (`docs/PROTOCOL.md` section 11.4, rule 5). Until the user confirms
/// exactly these, nothing is sent either way, and nothing happens if the
/// user never does. The whole value goes back with the confirmation: keys
/// that arrived since it was read are not taken.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ConnectionChangeView {
    /// Their connection code, 24 characters in groups of four: what the
    /// contact's own device shows of the keys it answers with
    /// ([`IdentityView::connection_code`]).
    pub code: String,
    /// They came with a card the user added for this contact; otherwise
    /// the contact presented them when it connected.
    pub from_card: bool,
    /// Another address comes with them than the one used now.
    pub new_address: bool,
    /// The key state of the contact's identity they belong to.
    pub key_state: u64,
    /// Their place among the keys of that key state.
    pub epoch: u64,
}

impl fmt::Debug for ContactView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactView")
            .field("id", &self.id)
            .field("accepted", &self.accepted)
            .field("verified", &self.verified)
            .field("invitation", &self.invitation)
            .field("standing", &self.standing)
            .field("key_changes", &self.key_changes)
            .field("waiting", &self.waiting)
            .field("connection_change", &self.connection_change.is_some())
            .finish_non_exhaustive()
    }
}

/// Where a message stands, as the runtime says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Status {
    /// Sent by this side and stored; not acknowledged.
    Queued,
    /// Acknowledged by the contact.
    Delivered,
    /// Received from the contact.
    Received,
}

impl Status {
    /// Whether this side sent the message.
    pub const fn outgoing(self) -> bool {
        matches!(self, Self::Queued | Self::Delivered)
    }
}

/// A message.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageView {
    /// Which.
    pub id: UiMessageId,
    /// Where it stands.
    pub status: Status,
    /// Local time it was queued or received, in seconds since the epoch.
    pub time: u64,
    /// The text, as it was sent.
    pub text: String,
}

impl fmt::Debug for MessageView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageView")
            .field("id", &self.id)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

/// A conversation in the list of an identity.
#[derive(Clone, PartialEq, Eq)]
pub struct ConversationView {
    /// Its contact record.
    pub contact: UiContactId,
    /// The fingerprint of the contact, compact.
    pub fingerprint: String,
    /// Its record is a current contact; an ended conversation (the contact
    /// was blocked or removed) keeps what it holds and sends nothing.
    pub active: bool,
    /// Messages stored.
    pub messages: usize,
    /// Of those, queued.
    pub queued: usize,
    /// The newest message, if any.
    pub latest: Option<MessageView>,
}

impl fmt::Debug for ConversationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConversationView")
            .field("contact", &self.contact)
            .field("active", &self.active)
            .field("messages", &self.messages)
            .finish_non_exhaustive()
    }
}

/// A contact request.
#[derive(Clone, PartialEq, Eq)]
pub struct RequestView {
    /// Which.
    pub id: UiRequestId,
    /// The sender's fingerprint, compact.
    pub fingerprint: String,
    /// The sender's fingerprint, full.
    pub full_fingerprint: String,
    /// The name the sender chose; its own words, possibly empty.
    pub display_name: String,
    /// The sender's introduction; its own words, possibly empty.
    pub introduction: String,
    /// The invitation that admitted it.
    pub invitation: Option<UiInvitationId>,
}

impl fmt::Debug for RequestView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestView")
            .field("id", &self.id)
            .field("invitation", &self.invitation)
            .finish_non_exhaustive()
    }
}

/// An active invitation.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationView {
    /// Which.
    pub id: UiInvitationId,
    /// Its local label.
    pub label: Option<String>,
}

impl fmt::Debug for InvitationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationView")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Someone an identity blocked. The runtime keeps nothing of them but
/// their key: no name.
#[derive(Clone, PartialEq, Eq)]
pub struct BlockedView {
    /// Which.
    pub id: UiBlockedId,
    /// Their fingerprint, compact.
    pub fingerprint: String,
    /// Their fingerprint, full.
    pub full_fingerprint: String,
}

impl fmt::Debug for BlockedView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlockedView")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The state of the Onion Service of an identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Service {
    /// Being published.
    Publishing,
    /// Published.
    Available,
    /// Not published; tried again later.
    Unavailable,
    /// The identity holds no key Tor could publish.
    NoKey,
    /// Stopped.
    Stopped,
}

/// Which contact requests from strangers an identity considers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestMode {
    /// Only with one of its invitations.
    Invitation,
    /// Any.
    Open,
    /// None.
    Closed,
}

/// What a check of the system Tor found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorCheck {
    /// Working.
    Ready {
        /// The version.
        version: String,
        /// Older than recommended.
        outdated: bool,
    },
    /// Reachable, building a circuit.
    Connecting {
        /// Percent, if Tor said.
        progress: Option<u8>,
    },
    /// Nothing answers at the configured endpoints.
    NotRunning,
    /// The control endpoint does not answer; the SOCKS endpoint was not
    /// tried without it.
    NoControl,
    /// The SOCKS endpoint does not work.
    SocksUnavailable,
    /// The control endpoint does not work.
    ControlUnavailable,
    /// The control endpoint refused authentication.
    AuthenticationFailed,
    /// This account may not use the control endpoint or read the cookie
    /// file.
    ControlDenied,
    /// A control port filter does not let this program in.
    Refused,
    /// Too old.
    TooOld {
        /// The version.
        version: String,
    },
}

/// Why a delivery attempt did not deliver.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Deferral {
    /// Tor could not open a stream.
    Tor,
    /// The contact could not be reached or did not answer.
    Unreachable,
    /// The contact's card has no address to dial.
    NoAddress,
    /// No acknowledgement came in time; the message is sent again later.
    NoAcknowledgement,
    /// Monolith limits how many connections run at once.
    Busy,
}

/// Where a file transfer stands, as the runtime says
/// (`docs/adr/0013-file-transfer.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransferStatus {
    /// Sent by this side: staged and offered; the contact has not accepted.
    Waiting,
    /// Sent by this side: accepted, being sent.
    Sending,
    /// Sent by this side: the contact holds the file, verified.
    Completed,
    /// Offered to this side; not decided.
    Offered,
    /// Offered to this side: accepted, being received.
    Receiving,
    /// Offered to this side: the whole file is here, verified, and can be
    /// saved.
    Received,
    /// Offered to this side and not decided in time.
    Expired,
    /// The receiver rejected the offer.
    Rejected,
    /// Either side cancelled it; the reason says who.
    Cancelled,
    /// It failed; the reason says why.
    Failed,
}

/// Why a transfer failed, or who cancelled it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransferReason {
    /// A staged file could not be written or read back.
    Storage,
    /// The file that arrived is not the one offered.
    Digest,
    /// It made no progress for too long.
    Stalled,
    /// The sender stopped offering it.
    OffererGone,
    /// This side cancelled it.
    ByUs,
    /// The contact cancelled it.
    ByPeer,
    /// The contact was blocked or removed.
    ContactEnded,
}

/// A file transfer.
#[derive(Clone, PartialEq, Eq)]
pub struct TransferView {
    /// Which.
    pub id: UiTransferId,
    /// The contact offers the file; otherwise this side does.
    pub incoming: bool,
    /// Where it stands.
    pub status: TransferStatus,
    /// Why it failed or who cancelled it.
    pub reason: Option<TransferReason>,
    /// The size the offer declared, in bytes.
    pub size: u64,
    /// The filename of the offer. For a file the contact offers, their
    /// text: shown as a name, never as a path or a sentence.
    pub name: String,
    /// The bytes the contact acknowledged (sent) or staged here (received),
    /// or `None` while the runtime does not know them: after a restart,
    /// until the transfer goes on. Never 0 in its place.
    pub bytes: Option<u64>,
    /// Local time it was made, in seconds since the epoch.
    pub created: u64,
    /// Received data waits: the disk was full or the staged file was held.
    pub held: bool,
    /// The received file was saved.
    pub saved: bool,
}

impl fmt::Debug for TransferView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never the filename.
        f.debug_struct("TransferView")
            .field("id", &self.id)
            .field("incoming", &self.incoming)
            .field("status", &self.status)
            .field("reason", &self.reason)
            .field("size", &self.size)
            .field("bytes", &self.bytes)
            .field("held", &self.held)
            .field("saved", &self.saved)
            .finish_non_exhaustive()
    }
}

/// Where a recovery of an identity from a backup stands, as the user is
/// shown it (`docs/STAGE4_1_RECOVERY.md` section 4.2). Exactly one holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RestoreState {
    /// Two different moves of the identity exist.
    InConflict,
    /// The recovery on this device was undone; it restores again.
    Undone,
    /// Restored from a backup, not recovered yet.
    Restoring,
    /// Recovered on this device; the earlier contacts are not told yet.
    Recovered,
    /// Recovered on this device, telling its earlier contacts.
    Telling,
    /// The earlier contacts were told, removed or no longer waited for.
    Told,
    /// No recovery to show.
    None,
}

/// What happened at the last attempt to reach an earlier contact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttemptOutcome {
    /// No answer.
    NoAnswer,
    /// The connection was refused.
    Refused,
    /// It answered, and still had the state of the backup.
    Answered,
    /// It showed a later move of the identity.
    LaterMove,
}

/// Where an earlier contact of a recovery stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlierStatus {
    /// Not tried yet.
    Prepared,
    /// Tried, and not told yet.
    Attempted {
        /// When, in milliseconds since the epoch.
        time: u64,
        /// What happened.
        outcome: AttemptOutcome,
    },
    /// The update was sent; the contact did not confirm it yet.
    Sent,
    /// The contact used the new connection keys.
    Confirmed,
}

/// An earlier contact of a recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EarlierContact {
    /// Its record.
    pub contact: UiContactId,
    /// Where it stands.
    pub status: EarlierStatus,
}

/// The first round of checks of a recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FirstRound {
    /// Not begun: the device was not online since the recovery.
    NotBegun,
    /// Under way.
    Begun,
    /// Over.
    Over,
}

/// The most recent of a list kept, and how many earlier ones are not
/// listed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed<T> {
    /// The most recent, oldest first.
    pub listed: Vec<T>,
    /// How many earlier ones are not listed.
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

/// A sheet made since a restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SheetMade {
    /// Its number.
    pub number: u64,
    /// When, in milliseconds since the epoch.
    pub time: u64,
}

/// What became of the earlier contacts of the last recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RecoveryCounts {
    /// Told.
    pub told: u16,
    /// Removed by the user while they waited.
    pub removed: u16,
    /// Still waiting when the user stopped waiting.
    pub not_waited: u16,
}

/// The notice of a recovery undone on this device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UndoneView {
    /// When, in milliseconds since the epoch.
    pub time: u64,
    /// The sheets made on this device since the restore.
    pub sheets: Listed<SheetMade>,
    /// The backups saved from this device since the restore: their times.
    pub backups: Listed<u64>,
}

/// A recovery of an identity from a backup, in detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryInfo {
    /// The state shown.
    pub state: RestoreState,
    /// An operation that would tell the new state to someone waits for the
    /// user's confirmation.
    pub confirmation_due: bool,
    /// The recovery can still be undone.
    pub undoable: bool,
    /// The first round, while contacts wait.
    pub round: Option<FirstRound>,
    /// The earlier contacts, while some wait.
    pub contacts: Vec<EarlierContact>,
    /// Removed contacts that would be recognized if added again.
    pub recognized: usize,
    /// The sheets made since the restore, while contacts wait.
    pub sheets: Listed<SheetMade>,
    /// The backups saved since the restore, while contacts wait.
    pub backups: Listed<u64>,
    /// What became of the earlier contacts, until dismissed.
    pub summary: Option<RecoveryCounts>,
    /// The notice of a recovery undone, until dismissed.
    pub undone: Option<UndoneView>,
}

/// What changed after the last backup saved from this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BackupChanges {
    /// Moves to new keys made after it.
    pub moves: u64,
    /// The connection keys changed after it.
    pub connection_keys: bool,
    /// Contacts added after it.
    pub added: u32,
    /// Contacts removed after it.
    pub removed: u32,
    /// It was saved before the earlier contacts of a recovery were told.
    pub before_told: bool,
    /// It was saved at another stage of a recovery.
    pub other_stage: bool,
}

/// How the last backup saved from this device stands against the state
/// this device knows now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackupStanding {
    /// Nothing changed since.
    Matches,
    /// The identity changed after it.
    Changed(BackupChanges),
    /// It holds a recovery undone on this device.
    Undone,
}

/// The last backup saved from this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LastBackup {
    /// When, in milliseconds since the epoch.
    pub time: u64,
    /// How it stands.
    pub standing: BackupStanding,
}

/// Whether an identity asks for a new backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BackupNeeded {
    /// Nothing is asked.
    None,
    /// Asked after a change of keys.
    Asked,
    /// Asked, and the user chose Later.
    Postponed,
}

/// What the check of a backup and a sheet found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaterialCheckView {
    /// Each identity of this device, then those of the backup only.
    pub identities: Vec<IdentityCheckView>,
    /// The sheet typed, if one was.
    pub sheet: Option<SheetCheckView>,
}

/// One identity in the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityCheckView {
    /// Its compact fingerprint.
    pub fingerprint: String,
    /// Its record on this device, if this device holds it.
    pub identity: Option<UiIdentityId>,
    /// The backup holds it.
    pub in_backup: bool,
    /// The backup against this device, when both hold it.
    pub against: Option<BackupAgainst>,
}

/// The backup's copy of an identity against this device's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BackupAgainst {
    /// The heads.
    pub head: HeadAgainst,
    /// The contacts of this device the backup lacks.
    pub contacts_missing: u32,
    /// The connection keys changed after the backup.
    pub connection_keys_changed: bool,
}

/// The backup's head against the device's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HeadAgainst {
    /// The same.
    Same,
    /// It lacks this many moves.
    Behind(u64),
    /// A different history.
    SecondHistory,
    /// It holds a recovery undone on this device.
    Undone,
    /// It holds this many moves more.
    Ahead(u64),
}

/// The sheet typed, in the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SheetCheckView {
    /// It matches no identity.
    NoIdentity,
    /// A sheet of this identity.
    Of {
        /// The compact fingerprint of the identity.
        fingerprint: String,
        /// The sheet against the identity's log.
        standing: SheetStanding,
        /// The backup and the sheet would finish a recovery on their own.
        finishes: bool,
    },
}

/// A sheet against a log.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SheetStanding {
    /// The sheet of the head: its number.
    Current(u64),
    /// Used by a move: its number.
    Used(u64),
    /// None the log knows.
    Unknown,
}

/// What a runtime event said, in handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeEvent {
    /// A message was queued.
    MessageQueued(UiMessageId),
    /// A message was received and stored.
    MessageReceived(UiMessageId),
    /// A message was acknowledged.
    MessageDelivered(UiMessageId),
    /// A received message could not be stored.
    MessageRefused(UiContactId),
    /// An attempt to deliver failed; the next follows after `retry_in`.
    DeliveryDeferred {
        /// The conversation.
        contact: UiContactId,
        /// Why.
        reason: Deferral,
        /// Seconds to the next attempt.
        retry_in: u64,
    },
    /// The Onion Service of an identity changed state.
    Service {
        /// Which identity.
        identity: UiIdentityId,
        /// Its state.
        state: Service,
    },
    /// A requested contact accepted the identity.
    ContactAccepted(UiContactId),
    /// A contact request arrived; queued or dropped.
    RequestReceived {
        /// The identity.
        identity: UiIdentityId,
        /// Queued for the user.
        queued: bool,
    },
    /// An identity closed.
    IdentityClosed(UiIdentityId),
    /// What an identity or one of its contacts shows changed: its sheet,
    /// its standing, its restore, a move to new keys.
    IdentityChanged(UiIdentityId),
    /// A contact offered a file.
    TransferOffered(UiTransferId),
    /// A transfer changed state, durably.
    TransferChanged(UiTransferId),
    /// More of a transfer was acknowledged or staged: `bytes` in all.
    TransferProgressed {
        /// Which.
        transfer: UiTransferId,
        /// The bytes acknowledged or staged.
        bytes: u64,
    },
    /// A save of a received file was cut short when Monolith last ran.
    SaveInterrupted(UiTransferId),
    /// The vault or the message store failed.
    StorageFailed,
    /// Events were missed; everything is asked again.
    Missed,
}
