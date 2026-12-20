//! The boundary between a front end and Monolith
//! (`docs/adr/0009-session-manager.md`, `docs/ARCHITECTURE.md` section 4).
//!
//! A front end depends on this crate alone. It sends commands and runs
//! queries through a [`Messenger`] and follows its [`Events`]. Everything
//! that crosses the boundary is a plain value of [`api`]: opaque
//! identifiers, display data, states, local times and message text. No
//! local identity, installation, link, session, key, capability or handle
//! of the contact store crosses it, so a front end cannot act with an
//! identity's authority or around the rules of the core: the dependency
//! itself keeps them out of reach.

use std::path::Path;

pub use monolith_core::api;
use monolith_core::api::{
    AddedContact, BackupError, BlockedRef, BlockedSummary, CheckError, CommandError,
    ConflictEvidence, ConnectionChange, ContactId, ContactSummary, ConversationSummary, Event,
    IdentityId, IdentitySummary, InvitationRef, InvitationSummary, MaterialCheck, MessageRef,
    MessageView, RecoverySheet, RecoveryView, RequestMode, RequestRef, RequestSummary,
    RestoreProgress, SaveError, SaveOutcome, SendError, ServiceState, SheetError, TorCheck,
    TransferError, TransferRef, TransferView,
};
use monolith_core::budget::Budgets;
use monolith_core::identity::{Installation, InstallationError};
pub use monolith_core::runtime::MAX_PAGE;
use monolith_core::runtime::{Runtime, RuntimeOptions};
use monolith_storage::StorageError;
use monolith_storage::dir::{DiskDir, VAULT, VAULT_NEW};
/// Whether a path the user gave names a file of this computer, and how
/// such a file is opened (`docs/DESIGN_QUESTIONS.md` P7-3).
pub use monolith_storage::local;
use monolith_storage::vault::{KdfParams, Passphrase};
pub use monolith_tor::{
    ControlAuth, Endpoint, OnionTarget, SocksProof, SystemTorBackend, SystemTorConfig, TorBackend,
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

use core::fmt;
use core::time::Duration;

/// Why a data directory could not be opened or created.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OpenError {
    /// The passphrase is wrong, or the vault was changed. The two cannot
    /// be told apart. A message store that does not authenticate once the
    /// vault did is [`OpenError::Invalid`].
    AuthenticationFailed,
    /// The passphrase is empty or too long.
    BadPassphrase,
    /// Another process uses the data directory.
    Locked,
    /// No vault in the directory.
    NotFound,
    /// A vault exists already where one was to be created.
    Exists,
    /// The directory or a file in it is open to others, a link, or not the
    /// user's.
    Permissions,
    /// A write was interrupted and the user has to decide which file is the
    /// right one (`docs/STORAGE.md` section 3.5).
    RecoveryNeeded,
    /// The vault or the message store holds something that does not
    /// validate, or the message store does not authenticate though the
    /// vault did. Nothing was repaired.
    Invalid,
    /// The data directory holds the profile of an earlier, unreleased build
    /// of the classical protocol, recognized by the first ten bytes of its
    /// vault. Nothing else of it was read, and nothing was changed or
    /// removed; this build cannot use it (`docs/DESIGN_QUESTIONS.md`,
    /// PQ-17).
    ClassicalProfile,
    /// The vault or a store beside it was written by a newer version of
    /// Monolith, in a format or payload version this build does not read.
    /// Nothing was changed; a newer build opens it.
    Newer,
    /// The disk failed.
    Io,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticationFailed => "wrong passphrase or changed vault",
            Self::BadPassphrase => "unusable passphrase",
            Self::Locked => "the data directory is in use",
            Self::NotFound => "no vault in the data directory",
            Self::Exists => "a vault exists already",
            Self::Permissions => "unsafe permissions on the data directory",
            Self::RecoveryNeeded => "an interrupted write needs a decision",
            Self::Invalid => "the stored state does not validate",
            Self::ClassicalProfile => "a profile of an earlier, unreleased build",
            Self::Newer => "written by a newer version",
            Self::Io => "disk failure",
        })
    }
}

impl core::error::Error for OpenError {}

fn storage(error: StorageError) -> OpenError {
    match error {
        StorageError::AuthenticationFailed => OpenError::AuthenticationFailed,
        StorageError::BadPassphrase => OpenError::BadPassphrase,
        StorageError::Locked => OpenError::Locked,
        StorageError::NotFound => OpenError::NotFound,
        StorageError::Exists => OpenError::Exists,
        StorageError::Permissions => OpenError::Permissions,
        StorageError::RecoveryNeeded => OpenError::RecoveryNeeded,
        StorageError::UnsupportedVersion => OpenError::Newer,
        StorageError::Io => OpenError::Io,
        _ => OpenError::Invalid,
    }
}

fn installation(error: InstallationError) -> OpenError {
    match error {
        InstallationError::Storage(error) => storage(error),
        InstallationError::ClassicalProfile => OpenError::ClassicalProfile,
        InstallationError::MessageStoreChanged => OpenError::Invalid,
        _ => OpenError::Invalid,
    }
}

/// Returns true if the data directory at `path` holds a vault, or the new
/// copy of one that an interrupted write left (`docs/STORAGE.md` section
/// 3.5): a profile to open, not one to create. Nothing is opened.
pub fn profile_exists(path: &Path) -> bool {
    [VAULT, VAULT_NEW]
        .iter()
        .any(|name| path.join(name).symlink_metadata().is_ok())
}

/// Events, in the order they happened.
#[derive(Debug)]
pub struct Events(broadcast::Receiver<Event>);

/// What a front end that fell behind is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Missed {
    /// This many events were dropped because the front end did not keep
    /// up. It reads the state again with the queries.
    Lagged(u64),
    /// The messenger was shut down.
    Closed,
}

impl Events {
    /// The next event.
    pub async fn next(&mut self) -> Result<Event, Missed> {
        self.0.recv().await.map_err(|error| match error {
            broadcast::error::RecvError::Lagged(count) => Missed::Lagged(count),
            broadcast::error::RecvError::Closed => Missed::Closed,
        })
    }
}

/// Monolith as a front end sees it. See the crate documentation.
pub struct Messenger<B: TorBackend + 'static = SystemTorBackend> {
    runtime: Runtime<B>,
}

impl<B: TorBackend + 'static> fmt::Debug for Messenger<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Messenger").finish_non_exhaustive()
    }
}

impl<B: TorBackend + 'static> Messenger<B> {
    fn start(installation: Installation, backend: B) -> Self {
        Self {
            runtime: Runtime::start(
                installation,
                backend,
                Budgets::new(),
                RuntimeOptions::default(),
            ),
        }
    }

    /// A messenger that writes nothing: its identities, contacts and
    /// messages are gone when it stops. Runs on the current tokio runtime.
    pub fn ephemeral(backend: B) -> Self {
        Self::start(Installation::ephemeral(), backend)
    }

    /// Creates a new vault and message store in the data directory at
    /// `path`, under `passphrase`. Runs on the current tokio runtime.
    pub fn create(path: &Path, passphrase: &str, backend: B) -> Result<Self, OpenError> {
        let passphrase = Passphrase::new(passphrase).map_err(storage)?;
        let dir = DiskDir::open(path, true).map_err(storage)?;
        let installation = Installation::create(Box::new(dir), &passphrase, KdfParams::DEFAULT)
            .map_err(installation)?;
        Ok(Self::start(installation, backend))
    }

    /// Opens the vault and the message store in the data directory at
    /// `path` with `passphrase`. Runs on the current tokio runtime.
    pub fn open(path: &Path, passphrase: &str, backend: B) -> Result<Self, OpenError> {
        let passphrase = Passphrase::new(passphrase).map_err(storage)?;
        let dir = DiskDir::open(path, false).map_err(storage)?;
        let (installation, _) =
            Installation::open(Box::new(dir), &passphrase).map_err(installation)?;
        Ok(Self::start(installation, backend))
    }

    /// Makes a new profile in the data directory at `path` from `backup`,
    /// the bytes of a backup file, read with `passphrase`, the passphrase
    /// the profile had when the backup was made, and opens it. Every
    /// identity of the backup that is not ended restores: it signs nothing
    /// until a recovery with its newest sheet ends the restore
    /// ([`Self::finish_restoring`]). The messages and files are not in a
    /// backup ([`Self::message_store_missing`]). Nothing is written if the
    /// backup does not read, or where a profile exists already. Runs on the
    /// current tokio runtime.
    pub fn restore(
        path: &Path,
        backup: &[u8],
        passphrase: &str,
        backend: B,
    ) -> Result<Self, OpenError> {
        let passphrase = Passphrase::new(passphrase).map_err(storage)?;
        let dir = DiskDir::open(path, true).map_err(storage)?;
        let (installation, _) = Installation::restore_backup(Box::new(dir), backup, &passphrase)
            .map_err(installation)?;
        Ok(Self::start(installation, backend))
    }

    /// Returns true if the data directory was opened without its message
    /// store, though the vault holds identities (a copy of the vault alone,
    /// or a store that was removed): the messages from before are not
    /// there. A front end tells the user.
    pub fn message_store_missing(&self) -> bool {
        self.runtime.message_store_missing()
    }

    /// Follows the events.
    pub fn events(&self) -> Events {
        Events(self.runtime.subscribe())
    }

    /// The local identities.
    pub fn identities(&self) -> Vec<IdentitySummary> {
        self.runtime.identities()
    }

    /// Makes a new local identity with an optional local label.
    pub async fn create_identity(&self, label: Option<&str>) -> Result<IdentityId, CommandError> {
        self.runtime.create_identity(label).await
    }

    /// Deletes a local identity: its keys, contacts and messages.
    pub async fn delete_identity(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.delete_identity(identity).await
    }

    /// The contact card of an identity, in its text form.
    pub fn own_card(&self, identity: &IdentityId) -> Result<String, CommandError> {
        self.runtime.own_card(identity)
    }

    /// The contacts of an identity.
    pub fn contacts(&self, identity: &IdentityId) -> Result<Vec<ContactSummary>, CommandError> {
        self.runtime.contacts(identity)
    }

    /// Imports a contact card given in its text form, and says whether it
    /// carried an invitation.
    pub async fn add_contact(
        &self,
        identity: &IdentityId,
        card: &str,
    ) -> Result<AddedContact, CommandError> {
        self.runtime.add_contact(identity, card).await
    }

    /// Blocks a contact. Its queue stays stored and is never sent.
    pub async fn block_contact(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<(), CommandError> {
        self.runtime.block_contact(identity, contact).await
    }

    /// Deletes a contact. Its queue stays stored and is never sent.
    pub async fn delete_contact(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<(), CommandError> {
        self.runtime.delete_contact(identity, contact).await
    }

    /// The conversations of an identity.
    pub fn conversations(
        &self,
        identity: &IdentityId,
    ) -> Result<Vec<ConversationSummary>, CommandError> {
        self.runtime.conversations(identity)
    }

    /// A page of a conversation, newest last.
    pub fn messages(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Vec<MessageView>, CommandError> {
        self.runtime.messages(identity, contact, before, limit)
    }

    /// One message.
    pub fn message(&self, reference: &MessageRef) -> Result<Option<MessageView>, CommandError> {
        self.runtime.message(reference)
    }

    /// Queues a message. Done once it is durably queued; delivered when the
    /// contact is reached.
    pub async fn send_message(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        text: &str,
    ) -> Result<MessageRef, SendError> {
        self.runtime.send_message(identity, contact, text).await
    }

    /// Tries to deliver the queued messages of a conversation now, instead
    /// of after the delay before the next attempt: for a user who knows the
    /// contact is back. A failed attempt is told as any other, with the
    /// delay before the next. Nothing happens while nothing is queued, a
    /// session with the contact exists, or an attempt is under way.
    pub fn deliver_now(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<(), CommandError> {
        self.runtime.deliver_now(identity, contact)
    }

    /// Deletes the messages of a conversation from this installation.
    pub async fn delete_conversation(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<bool, CommandError> {
        self.runtime.delete_conversation(identity, contact).await
    }

    /// Sets the local name of a contact, or removes it with `None` or an
    /// empty name. The name is never sent.
    pub async fn set_contact_name(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        name: Option<&str>,
    ) -> Result<(), CommandError> {
        self.runtime.set_contact_name(identity, contact, name).await
    }

    /// Records whether the user compared the fingerprint of a contact out
    /// of band.
    pub async fn set_contact_verified(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        verified: bool,
    ) -> Result<(), CommandError> {
        self.runtime
            .set_contact_verified(identity, contact, verified)
            .await
    }

    /// The contact requests of an identity waiting for an answer.
    pub fn requests(&self, identity: &IdentityId) -> Result<Vec<RequestSummary>, CommandError> {
        self.runtime.requests(identity)
    }

    /// Accepts a contact request. Returns the contact it made.
    pub async fn accept_request(&self, request: &RequestRef) -> Result<ContactId, CommandError> {
        self.runtime.accept_request(request).await
    }

    /// Declines a contact request. Nothing is sent.
    pub async fn decline_request(&self, request: &RequestRef) -> Result<(), CommandError> {
        self.runtime.decline_request(request).await
    }

    /// Blocks the sender of a contact request.
    pub async fn block_request(&self, request: &RequestRef) -> Result<(), CommandError> {
        self.runtime.block_request(request).await
    }

    /// The active invitations of an identity.
    pub fn invitations(
        &self,
        identity: &IdentityId,
    ) -> Result<Vec<InvitationSummary>, CommandError> {
        self.runtime.invitations(identity)
    }

    /// Makes an invitation. Returns it with its card in text form.
    pub async fn create_invitation(
        &self,
        identity: &IdentityId,
        label: Option<&str>,
    ) -> Result<(InvitationRef, String), CommandError> {
        self.runtime.create_invitation(identity, label).await
    }

    /// The invitation labelled `label`, made if none has that label.
    /// Returns it with its card in text form.
    pub async fn labelled_invitation(
        &self,
        identity: &IdentityId,
        label: &str,
    ) -> Result<(InvitationRef, String), CommandError> {
        self.runtime.labelled_invitation(identity, label).await
    }

    /// The card of an invitation again, in text form.
    pub fn invitation_card(&self, invitation: &InvitationRef) -> Result<String, CommandError> {
        self.runtime.invitation_card(invitation)
    }

    /// Revokes an invitation, and with `discard_requests` the requests it
    /// admitted. Returns how many requests were discarded.
    pub async fn revoke_invitation(
        &self,
        invitation: &InvitationRef,
        discard_requests: bool,
    ) -> Result<usize, CommandError> {
        self.runtime
            .revoke_invitation(invitation, discard_requests)
            .await
    }

    /// The identities an identity blocked.
    pub fn blocked(&self, identity: &IdentityId) -> Result<Vec<BlockedSummary>, CommandError> {
        self.runtime.blocked(identity)
    }

    /// Unblocks an identity: it is not a contact again, and its requests
    /// are considered as the request mode says.
    pub async fn unblock(&self, blocked: &BlockedRef) -> Result<(), CommandError> {
        self.runtime.unblock(blocked).await
    }

    /// Which requests from strangers an identity considers.
    pub fn request_mode(&self, identity: &IdentityId) -> Result<RequestMode, CommandError> {
        self.runtime.request_mode(identity)
    }

    /// Sets which requests from strangers an identity considers.
    pub async fn set_request_mode(
        &self,
        identity: &IdentityId,
        mode: RequestMode,
    ) -> Result<(), CommandError> {
        self.runtime.set_request_mode(identity, mode).await
    }

    /// The state of the Onion Service of an identity.
    pub fn service_state(&self, identity: &IdentityId) -> Result<ServiceState, CommandError> {
        self.runtime.service_state(identity)
    }

    /// Asks the system Tor how it is.
    pub async fn check_tor(&self) -> TorCheck {
        self.runtime.check_tor().await
    }

    /// Offers the file at `path`, a path the user gave, to a contact
    /// (`docs/adr/0013-file-transfer.md`). The file must be a regular file
    /// of this computer, opened as a card file is ([`local`]); its bytes
    /// are staged, encrypted, before the offer exists, and what is sent is
    /// what was staged, whatever happens to the file afterwards. It is
    /// offered under [`offer_name`] of its name, never its path. Done once
    /// the offer is durable; it is made when the contact is reached.
    pub async fn offer_file(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        path: &Path,
    ) -> Result<TransferRef, TransferError> {
        self.runtime.offer_path(identity, contact, path).await
    }

    /// Accepts an offer: its file is received and staged, encrypted, and
    /// verified before it counts as received. Durable when this returns.
    pub async fn accept_transfer(&self, transfer: &TransferRef) -> Result<(), TransferError> {
        self.runtime.accept_transfer(transfer).await
    }

    /// Rejects an offer. Rejecting twice is rejecting once.
    pub async fn reject_transfer(&self, transfer: &TransferRef) -> Result<(), TransferError> {
        self.runtime.reject_transfer(transfer).await
    }

    /// Cancels a transfer in either direction unless it is complete; the
    /// contact is told. A file the contact already received whole stays
    /// received there: a cancellation takes back nothing it holds.
    pub async fn cancel_transfer(&self, transfer: &TransferRef) -> Result<(), TransferError> {
        self.runtime.cancel_transfer(transfer).await
    }

    /// Removes an ended transfer, or a received file, from the list; a
    /// received file not saved goes.
    pub async fn remove_transfer(&self, transfer: &TransferRef) -> Result<(), TransferError> {
        self.runtime.remove_transfer(transfer).await
    }

    /// Goes on with a received transfer held after the disk was full or
    /// its staged file was held by another program.
    pub async fn resume_transfer(&self, transfer: &TransferRef) -> Result<(), TransferError> {
        self.runtime.resume_transfer(transfer).await
    }

    /// Saves a received file as a new file at `destination`, the folder
    /// and the name the user chose, never over an existing file
    /// (`docs/adr/0014-transfer-staging.md`, "Saving a received file").
    /// The name the contact gave is at most a suggestion ([`save_name`]).
    /// Nothing is opened or run.
    pub async fn save_transfer(
        &self,
        transfer: &TransferRef,
        destination: &Path,
    ) -> Result<SaveOutcome, SaveError> {
        self.runtime.save_transfer(transfer, destination).await
    }

    /// The transfers of an identity, oldest first, but those removed from
    /// the list.
    pub fn transfers(&self, identity: &IdentityId) -> Result<Vec<TransferView>, TransferError> {
        self.runtime.transfers(identity)
    }

    /// One transfer, unless it was removed from the list.
    pub fn transfer(&self, transfer: &TransferRef) -> Result<Option<TransferView>, TransferError> {
        self.runtime.transfer(transfer)
    }

    /// The saves of an identity that were under way when the data
    /// directory was last closed: a file named `monolith-partial-` and 16
    /// hexadecimal digits may be left in the folder each went to.
    pub fn interrupted_saves(
        &self,
        identity: &IdentityId,
    ) -> Result<Vec<TransferRef>, TransferError> {
        self.runtime.interrupted_saves(identity)
    }

    /// The recovery sheet that waits for the user of `identity`, to show
    /// it. Both forms are wiped when it is dropped.
    pub fn kit_sheet(&self, identity: &IdentityId) -> Result<RecoverySheet, SheetError> {
        self.runtime.kit_sheet(identity)
    }

    /// Checks the sheet that waits with the code the user typed back; the
    /// device then erases its copy.
    pub async fn confirm_kit(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        self.runtime.confirm_kit(identity, code).await
    }

    /// Declines the sheet that waits: it is erased, and the identity can
    /// never move to new keys, be recovered or be ended.
    pub async fn decline_kit(&self, identity: &IdentityId) -> Result<(), SheetError> {
        self.runtime.decline_kit(identity).await
    }

    /// Moves `identity` to new keys with the sheet the user typed; a new
    /// sheet waits.
    pub async fn rotate(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        self.runtime.rotate(identity, code).await
    }

    /// Ends `identity` with the sheet the user typed.
    pub async fn abandon(&self, identity: &IdentityId, code: &str) -> Result<(), SheetError> {
        self.runtime.abandon(identity, code).await
    }

    /// What the contacts reached showed a restoring identity of its log.
    pub fn restore_progress(&self, identity: &IdentityId) -> Result<RestoreProgress, CommandError> {
        self.runtime.restore_progress(identity)
    }

    /// Asks every contact of `identity` whose record opens sessions for a
    /// session now. Returns how many were asked.
    pub fn ask_contacts(&self, identity: &IdentityId) -> Result<usize, CommandError> {
        self.runtime.ask_contacts(identity)
    }

    /// Ends the restore of `identity` with the sheet the user typed, once
    /// the contacts were asked and the user confirmed it is the newest
    /// sheet made.
    pub async fn finish_restoring(
        &self,
        identity: &IdentityId,
        code: &str,
    ) -> Result<(), SheetError> {
        self.runtime.finish_restoring(identity, code).await
    }

    /// Ends the change of connection keys of `identity` now, because the
    /// user says so. While earlier contacts of a recovery on this device
    /// wait, this ends the wait for them (`docs/STAGE4_1_RECOVERY.md`
    /// section 4.5): the front end confirms it first, listing them.
    pub async fn finish_key_change(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.finish_key_change(identity).await
    }

    /// Confirms the new connection keys of the contact of the record
    /// `contact`, as the user was shown them: [`Runtime::confirm_connection_change`].
    pub async fn confirm_connection_change(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
        shown: &ConnectionChange,
    ) -> Result<(), CommandError> {
        self.runtime
            .confirm_connection_change(identity, contact, shown)
            .await
    }

    /// Where a recovery of `identity` from a backup stands, in detail
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.2).
    pub fn recovery(&self, identity: &IdentityId) -> Result<RecoveryView, CommandError> {
        self.runtime.recovery(identity)
    }

    /// The earlier contacts of `identity` that wait after a recovery on
    /// this device: those the end of the wait names.
    pub fn pending_contacts(&self, identity: &IdentityId) -> Result<Vec<ContactId>, CommandError> {
        self.runtime.pending_contacts(identity)
    }

    /// The user confirmed that the new state of `identity`, recovered on
    /// this device, may be shown before every earlier contact was checked
    /// (`docs/STAGE4_1_RECOVERY.md` section 4.3).
    pub async fn confirm_recovery(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.confirm_recovery(identity).await
    }

    /// Dismisses the notice of a recovery of `identity` undone on this
    /// device.
    pub async fn dismiss_undone(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.dismiss_undone(identity).await
    }

    /// Dismisses the summary of the last recovery of `identity`.
    pub async fn dismiss_summary(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.dismiss_summary(identity).await
    }

    /// Later, for the backup `identity` asks for after a change of keys.
    pub async fn postpone_backup(&self, identity: &IdentityId) -> Result<(), CommandError> {
        self.runtime.postpone_backup(identity).await
    }

    /// Checks `backup`, and the code of a sheet if one was typed, against
    /// what this device holds (`docs/STAGE4_1_RECOVERY.md` section 10).
    /// Nothing is changed, sent or recorded. A passphrase that cannot be
    /// one does not open the backup.
    pub async fn check_backup(
        &self,
        backup: Vec<u8>,
        passphrase: &str,
        code: Option<&str>,
    ) -> Result<MaterialCheck, CheckError> {
        let passphrase = Passphrase::new(passphrase).map_err(|_| CheckError::DoesNotOpen)?;
        let code = code.map(|code| Zeroizing::new(code.to_owned()));
        self.runtime.check_backup(backup, passphrase, code).await
    }

    /// The two events that put a contact in conflict.
    pub fn conflict(
        &self,
        identity: &IdentityId,
        contact: &ContactId,
    ) -> Result<Option<ConflictEvidence>, CommandError> {
        self.runtime.conflict(identity, contact)
    }

    /// The two events a contact showed a restoring identity of itself.
    pub fn own_conflict(
        &self,
        identity: &IdentityId,
    ) -> Result<Option<ConflictEvidence>, CommandError> {
        self.runtime.own_conflict(identity)
    }

    /// Saves a backup of the profile as a new file at `destination`.
    pub async fn save_backup(&self, destination: &Path) -> Result<SaveOutcome, BackupError> {
        self.runtime.save_backup(destination).await
    }

    /// Stops: sessions close and services are removed within `deadline`.
    pub async fn shutdown(&self, deadline: Duration) {
        self.runtime.shutdown(deadline).await;
    }
}

/// The filename under which a local file named `name` would be offered:
/// its last component, made a valid filename. What the user is shown
/// before the offer is made.
pub fn offer_name(name: &str) -> String {
    monolith_core::runtime::offer_name(name)
}

/// A name to suggest when a received file named `name` by its contact is
/// saved: one component, no separator, no reserved character or name of a
/// device, no dot or space at its ends. A suggestion for the user to keep
/// or change, never a place.
pub fn save_name(name: &str) -> String {
    monolith_core::runtime::save_name(name)
}

/// The largest backup read to restore a profile: the largest vault file
/// (`docs/PROTOCOL.md`, limits).
pub const MAX_BACKUP_LEN: u64 = 32 * 1024 * 1024;

/// Saves `contents` as a new file at `destination` the way a backup and a
/// received file are saved (`monolith_storage::export`): on this computer
/// only, never replacing a file, synced before it is named. For a page a
/// front end made to be printed, such as a recovery sheet. Blocks: call it
/// off the thread of a window.
pub fn save_new_file(destination: &Path, contents: &[u8]) -> Result<SaveOutcome, BackupError> {
    use monolith_storage::export::{self, ExportError, Saved};
    let error = |error: ExportError| match error {
        ExportError::Exists => BackupError::Exists,
        ExportError::Refused => BackupError::Refused,
        ExportError::Full => BackupError::Full,
        _ => BackupError::Io,
    };
    export::check(destination).map_err(error)?;
    let mut source = contents;
    match export::save_new(destination, &mut source) {
        Ok(Saved::Confirmed) => Ok(SaveOutcome::Saved),
        Ok(_) => Ok(SaveOutcome::Unconfirmed),
        Err(failure) => Err(error(failure)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use monolith_tor::MockNetwork;

    #[test]
    fn a_backup_is_read_up_to_the_largest_vault_file() {
        assert_eq!(
            MAX_BACKUP_LEN,
            monolith_protocol::limits::MAX_VAULT_FILE_LEN
        );
    }

    #[test]
    fn a_changed_message_store_is_not_told_as_a_wrong_passphrase() {
        // The store is opened only once the vault authenticated.
        assert_eq!(
            installation(InstallationError::MessageStoreChanged),
            OpenError::Invalid
        );
        assert_eq!(
            installation(InstallationError::Storage(
                StorageError::AuthenticationFailed
            )),
            OpenError::AuthenticationFailed
        );
    }

    #[test]
    fn an_ephemeral_messenger_answers_its_queries_with_plain_values() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                let network = MockNetwork::new();
                let messenger = Messenger::ephemeral(network.backend());
                let identity = messenger.create_identity(Some("Personal")).await.unwrap();
                let listed = messenger.identities();
                assert_eq!(listed.len(), 1);
                assert_eq!(listed[0].identity, identity);
                assert_eq!(listed[0].label.as_deref(), Some("Personal"));
                assert!(
                    messenger
                        .own_card(&identity)
                        .unwrap()
                        .starts_with("MONOLITH")
                );
                assert!(messenger.conversations(&identity).unwrap().is_empty());
                messenger.shutdown(Duration::from_secs(1)).await;
            });
    }
}
