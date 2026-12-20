//! The values of the runtime as the UI model names them, and back. Every
//! error of the runtime becomes one [`Failure`]; no `Debug` or `Display`
//! of an error goes further.

use core::time::Duration;

use monolith_runtime::OpenError;
use monolith_runtime::api::{
    self, BackupError, CheckError, CommandError, ConflictEvidence, ContactId, DeferReason, Event,
    IdentityId, MessageRef, MessageStatus, RecoverySheet, RestoreProgress, SaveError, SendError,
    ServiceState, SheetError, TransferError,
};
use monolith_ui_model::{
    AttemptOutcome, BackupAgainst, BackupChanges, BackupNeeded, BackupStanding,
    ConnectionChangeView, ContactStanding, Deferral, EarlierContact, EarlierStatus, EvidenceView,
    Failure, FirstRound, HeadAgainst, IdentityCheckView, IdentityStanding, KeyChange, LastBackup,
    Listed, MaterialCheckView, MessageView, ReachedView, Recovery, RecoveryCounts, RecoveryInfo,
    RequestMode, RestoreState, RestoreView, Room, RuntimeEvent, Service, SheetCheckView, SheetMade,
    SheetStanding, SheetView, Status, TorCheck, TransferReason, TransferStatus, TransferView,
    UiContactId, UiIdentityId, UiMessageId, UiTransferId, UndoneView,
};

/// The handle of an identity.
pub(crate) fn identity(id: &IdentityId) -> UiIdentityId {
    UiIdentityId::from_bytes(*id.as_bytes())
}

/// The handle of a contact record of `owner`.
pub(crate) fn contact(owner: &IdentityId, record: &ContactId) -> UiContactId {
    UiContactId::new(identity(owner), *record.as_bytes())
}

/// The handle of a message.
pub(crate) fn message(reference: &MessageRef) -> UiMessageId {
    UiMessageId::new(
        contact(&reference.identity, &reference.contact),
        reference.sequence,
    )
}

/// The identifier of the identity a handle names. A handle the bridge
/// made always converts; one that does not names no identity.
pub(crate) fn identity_id(handle: UiIdentityId) -> Result<IdentityId, Failure> {
    IdentityId::from_bytes(handle.bytes()).map_err(|_| Failure::NoSuchIdentity)
}

/// The identity and the record a contact handle names.
pub(crate) fn contact_ids(handle: UiContactId) -> Result<(IdentityId, ContactId), Failure> {
    let owner = identity_id(handle.identity())?;
    let record = ContactId::from_bytes(handle.record()).map_err(|_| Failure::NoSuchContact)?;
    Ok((owner, record))
}

/// A message for the model.
pub(crate) fn message_view(view: api::MessageView) -> MessageView {
    MessageView {
        id: message(&view.reference),
        status: match view.status {
            MessageStatus::Queued => Status::Queued,
            MessageStatus::Delivered => Status::Delivered,
            MessageStatus::Received => Status::Received,
        },
        time: view.time,
        text: view.text,
    }
}

pub(crate) fn service(state: ServiceState) -> Service {
    match state {
        ServiceState::Publishing => Service::Publishing,
        ServiceState::Available => Service::Available,
        ServiceState::Unavailable => Service::Unavailable,
        ServiceState::NoKey => Service::NoKey,
        ServiceState::Stopped => Service::Stopped,
    }
}

pub(crate) fn request_mode(mode: api::RequestMode) -> RequestMode {
    match mode {
        api::RequestMode::Invitation => RequestMode::Invitation,
        api::RequestMode::Open => RequestMode::Open,
        api::RequestMode::Closed => RequestMode::Closed,
    }
}

pub(crate) fn runtime_request_mode(mode: RequestMode) -> api::RequestMode {
    match mode {
        RequestMode::Invitation => api::RequestMode::Invitation,
        RequestMode::Open => api::RequestMode::Open,
        RequestMode::Closed => api::RequestMode::Closed,
    }
}

pub(crate) fn tor_check(check: api::TorCheck) -> TorCheck {
    match check {
        api::TorCheck::Ready { version, outdated } => TorCheck::Ready { version, outdated },
        api::TorCheck::Connecting { progress } => TorCheck::Connecting { progress },
        api::TorCheck::NotRunning => TorCheck::NotRunning,
        api::TorCheck::NoControl => TorCheck::NoControl,
        api::TorCheck::SocksUnavailable => TorCheck::SocksUnavailable,
        api::TorCheck::ControlUnavailable => TorCheck::ControlUnavailable,
        api::TorCheck::AuthenticationFailed => TorCheck::AuthenticationFailed,
        api::TorCheck::ControlDenied => TorCheck::ControlDenied,
        api::TorCheck::Refused => TorCheck::Refused,
        api::TorCheck::TooOld { version } => TorCheck::TooOld { version },
    }
}

fn deferral(reason: DeferReason) -> Deferral {
    match reason {
        DeferReason::Tor => Deferral::Tor,
        DeferReason::NoEndpoint => Deferral::NoAddress,
        DeferReason::Budget => Deferral::Busy,
        DeferReason::AckTimeout => Deferral::NoAcknowledgement,
        // The handshake failed, the session ended with messages left, or a
        // reason of a later version: the contact was not reached.
        _ => Deferral::Unreachable,
    }
}

/// What an event says, for the model. Sessions coming and going are not
/// shown (no presence, `docs/DESIGN_QUESTIONS.md` section 13.2), so they
/// say nothing.
pub(crate) fn event(event: Event) -> Option<RuntimeEvent> {
    Some(match event {
        Event::MessageQueued(reference) => RuntimeEvent::MessageQueued(message(&reference)),
        Event::MessageReceived(reference) => RuntimeEvent::MessageReceived(message(&reference)),
        Event::MessageDelivered(reference) => RuntimeEvent::MessageDelivered(message(&reference)),
        Event::MessageRefused {
            identity: owner,
            contact: record,
            ..
        } => RuntimeEvent::MessageRefused(contact(&owner, &record)),
        Event::DeliveryDeferred {
            identity: owner,
            contact: record,
            reason,
            retry_in,
        } => RuntimeEvent::DeliveryDeferred {
            contact: contact(&owner, &record),
            reason: deferral(reason),
            retry_in: seconds(retry_in),
        },
        Event::SessionAvailable { .. } | Event::SessionUnavailable { .. } => return None,
        Event::Service {
            identity: owner,
            state,
        } => RuntimeEvent::Service {
            identity: identity(&owner),
            state: service(state),
        },
        Event::ContactAccepted {
            identity: owner,
            contact: record,
        } => RuntimeEvent::ContactAccepted(contact(&owner, &record)),
        Event::RequestReceived {
            identity: owner,
            queued,
        } => RuntimeEvent::RequestReceived {
            identity: identity(&owner),
            queued,
        },
        Event::IdentityClosed { identity: owner } => RuntimeEvent::IdentityClosed(identity(&owner)),
        Event::IdentityChanged { identity: owner } => {
            RuntimeEvent::IdentityChanged(identity(&owner))
        }
        Event::StorageFailed => RuntimeEvent::StorageFailed,
        // An event of a later version: read everything again.
        _ => RuntimeEvent::Missed,
    })
}

/// Where the recovery sheet of an identity stands.
pub(crate) const fn recovery(recovery: api::Recovery) -> Recovery {
    match recovery {
        api::Recovery::Waiting => Recovery::Waiting,
        api::Recovery::WaitingElsewhere => Recovery::WaitingElsewhere,
        api::Recovery::Confirmed => Recovery::Confirmed,
        api::Recovery::Declined => Recovery::Declined,
    }
}

/// What an identity can do.
pub(crate) const fn identity_standing(standing: api::IdentityStanding) -> IdentityStanding {
    match standing {
        api::IdentityStanding::Active => IdentityStanding::Active,
        api::IdentityStanding::Restoring => IdentityStanding::Restoring,
        api::IdentityStanding::Ended => IdentityStanding::Ended,
    }
}

/// Where a change of connection keys stands.
pub(crate) const fn key_change(change: api::KeyChange) -> KeyChange {
    match change {
        api::KeyChange::None => KeyChange::None,
        api::KeyChange::Announcing => KeyChange::Announcing,
        api::KeyChange::Switched => KeyChange::Switched,
    }
}

/// What the record of a contact can do.
pub(crate) const fn contact_standing(standing: api::ContactStanding) -> ContactStanding {
    match standing {
        api::ContactStanding::Active => ContactStanding::Active,
        api::ContactStanding::Conflict => ContactStanding::Conflict,
        api::ContactStanding::Ended => ContactStanding::Ended,
        api::ContactStanding::NotKept(api::Room::Contact) => {
            ContactStanding::NotKept(Room::Contact)
        }
        api::ContactStanding::NotKept(api::Room::Profile) => {
            ContactStanding::NotKept(Room::Profile)
        }
    }
}

/// A recovery sheet to show. It moves: nothing of it is copied.
pub(crate) fn sheet_view(sheet: RecoverySheet) -> SheetView {
    SheetView {
        qr: sheet.qr,
        code: sheet.code,
        number: sheet.number,
    }
}

/// What the contacts showed a restoring identity `owner`. A count of
/// events is said as moves to new keys: the first event is the identity's
/// start.
pub(crate) fn restore_view(owner: &IdentityId, progress: RestoreProgress) -> RestoreView {
    RestoreView {
        held: progress.held.saturating_sub(1),
        reached: progress
            .reached
            .into_iter()
            .map(|reached| ReachedView {
                contact: reached.contact.map(|record| contact(owner, &record)),
                fingerprint: reached.fingerprint,
                key_changes: reached.count.saturating_sub(1),
            })
            .collect(),
    }
}

/// Where a recovery stands, as the user is shown it.
pub(crate) const fn restore_state(state: api::RestoreState) -> RestoreState {
    match state {
        api::RestoreState::InConflict => RestoreState::InConflict,
        api::RestoreState::Undone => RestoreState::Undone,
        api::RestoreState::Restoring => RestoreState::Restoring,
        api::RestoreState::Recovered => RestoreState::Recovered,
        api::RestoreState::Telling => RestoreState::Telling,
        api::RestoreState::Told => RestoreState::Told,
        api::RestoreState::None => RestoreState::None,
    }
}

/// The last backup saved from this device.
pub(crate) const fn last_backup(last: api::LastBackup) -> LastBackup {
    LastBackup {
        time: last.time,
        standing: match last.standing {
            api::BackupStanding::Matches => BackupStanding::Matches,
            api::BackupStanding::Undone => BackupStanding::Undone,
            api::BackupStanding::Changed(changes) => BackupStanding::Changed(BackupChanges {
                moves: changes.moves,
                connection_keys: changes.connection_keys,
                added: changes.added,
                removed: changes.removed,
                before_told: changes.before_told,
                other_stage: changes.other_stage,
            }),
        },
    }
}

/// Whether an identity asks for a new backup.
pub(crate) const fn backup_needed(needed: api::BackupNeeded) -> BackupNeeded {
    match needed {
        api::BackupNeeded::None => BackupNeeded::None,
        api::BackupNeeded::Asked => BackupNeeded::Asked,
        api::BackupNeeded::Postponed => BackupNeeded::Postponed,
    }
}

fn sheets_made(sheets: api::Listed<api::SheetMade>) -> Listed<SheetMade> {
    Listed {
        listed: sheets
            .listed
            .into_iter()
            .map(|sheet| SheetMade {
                number: sheet.number,
                time: sheet.time,
            })
            .collect(),
        earlier: sheets.earlier,
    }
}

fn backups_saved(backups: api::Listed<u64>) -> Listed<u64> {
    Listed {
        listed: backups.listed,
        earlier: backups.earlier,
    }
}

const fn earlier_status(status: api::EarlierStatus) -> EarlierStatus {
    match status {
        api::EarlierStatus::Prepared => EarlierStatus::Prepared,
        api::EarlierStatus::Attempted { time, outcome } => EarlierStatus::Attempted {
            time,
            outcome: match outcome {
                api::AttemptOutcome::NoAnswer => AttemptOutcome::NoAnswer,
                api::AttemptOutcome::Refused => AttemptOutcome::Refused,
                api::AttemptOutcome::Answered => AttemptOutcome::Answered,
                api::AttemptOutcome::LaterMove => AttemptOutcome::LaterMove,
            },
        },
        api::EarlierStatus::Sent => EarlierStatus::Sent,
        api::EarlierStatus::Confirmed => EarlierStatus::Confirmed,
    }
}

/// A recovery of the identity `owner`, in detail.
pub(crate) fn recovery_info(owner: &IdentityId, view: api::RecoveryView) -> RecoveryInfo {
    RecoveryInfo {
        state: restore_state(view.state),
        confirmation_due: view.confirmation_due,
        undoable: view.undoable,
        round: view.round.map(|round| match round {
            api::FirstRound::NotBegun => FirstRound::NotBegun,
            api::FirstRound::Begun => FirstRound::Begun,
            api::FirstRound::Over => FirstRound::Over,
        }),
        contacts: view
            .contacts
            .into_iter()
            .map(|earlier| EarlierContact {
                contact: contact(owner, &earlier.contact),
                status: earlier_status(earlier.status),
            })
            .collect(),
        recognized: view.recognized,
        sheets: sheets_made(view.sheets),
        backups: backups_saved(view.backups),
        summary: view.summary.map(|counts| RecoveryCounts {
            told: counts.told,
            removed: counts.removed,
            not_waited: counts.not_waited,
        }),
        undone: view.undone.map(|undone| UndoneView {
            time: undone.time,
            sheets: sheets_made(undone.sheets),
            backups: backups_saved(undone.backups),
        }),
    }
}

/// What the check of a backup and a sheet found.
pub(crate) fn material_check(check: api::MaterialCheck) -> MaterialCheckView {
    MaterialCheckView {
        identities: check
            .identities
            .into_iter()
            .map(|found| IdentityCheckView {
                fingerprint: found.fingerprint,
                identity: found.identity.as_ref().map(identity),
                in_backup: found.in_backup,
                against: found.against.map(|against| BackupAgainst {
                    head: match against.head {
                        api::HeadAgainst::Same => HeadAgainst::Same,
                        api::HeadAgainst::Behind(moves) => HeadAgainst::Behind(moves),
                        api::HeadAgainst::SecondHistory => HeadAgainst::SecondHistory,
                        api::HeadAgainst::Undone => HeadAgainst::Undone,
                        api::HeadAgainst::Ahead(moves) => HeadAgainst::Ahead(moves),
                    },
                    contacts_missing: against.contacts_missing,
                    connection_keys_changed: against.connection_keys_changed,
                }),
            })
            .collect(),
        sheet: check.sheet.map(|sheet| match sheet {
            api::SheetCheck::NoIdentity => SheetCheckView::NoIdentity,
            api::SheetCheck::Of {
                fingerprint,
                standing,
                finishes,
            } => SheetCheckView::Of {
                fingerprint,
                standing: match standing {
                    api::SheetStanding::Current(number) => SheetStanding::Current(number),
                    api::SheetStanding::Used(number) => SheetStanding::Used(number),
                    api::SheetStanding::Unknown => SheetStanding::Unknown,
                },
                finishes,
            },
        }),
    }
}

/// A check of a backup that could not be made.
pub(crate) fn check_error(error: CheckError) -> Failure {
    match error {
        CheckError::DoesNotOpen | CheckError::Invalid => Failure::BackupDoesNotOpen,
        CheckError::Classical => Failure::EarlierBackup,
        CheckError::TooLarge => Failure::FileTooLarge,
        CheckError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

/// The two events behind a conflict.
pub(crate) fn evidence(evidence: ConflictEvidence) -> EvidenceView {
    EvidenceView {
        key_change: evidence.sequence,
        held: evidence.held,
        other: evidence.other,
    }
}

/// A refused recovery sheet.
pub(crate) fn sheet_error(error: SheetError) -> Failure {
    match error {
        SheetError::UnknownIdentity => Failure::NoSuchIdentity,
        SheetError::Mistyped => Failure::SheetMistyped,
        SheetError::NotCurrent => Failure::SheetNotCurrent,
        SheetError::Used => Failure::SheetUsed,
        SheetError::NotNow => Failure::NotNow,
        SheetError::Full => Failure::ProfileFull,
        SheetError::Storage => Failure::Storage,
        SheetError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

/// A backup, or a page to print, that was not saved.
pub(crate) fn backup_error(error: BackupError) -> Failure {
    match error {
        BackupError::NoProfile => Failure::NoProfileToBackUp,
        BackupError::Exists => Failure::FileExists,
        BackupError::Refused => Failure::SavePlaceRefused,
        BackupError::Full | BackupError::Io => Failure::Disk,
        BackupError::ShuttingDown => Failure::ShuttingDown,
        _ => Failure::Unexpected,
    }
}

/// A backup that could not be restored.
pub(crate) fn restore_error(error: OpenError) -> Failure {
    match error {
        OpenError::AuthenticationFailed | OpenError::Invalid => Failure::BackupDoesNotOpen,
        OpenError::ClassicalProfile => Failure::EarlierBackup,
        OpenError::Exists => Failure::ProfileExists,
        other => open_error(other),
    }
}

/// A transfer for the model, under the handle `id` the bridge gave it.
pub(crate) fn transfer_view(view: api::TransferView, id: UiTransferId) -> TransferView {
    TransferView {
        id,
        incoming: view.reference.incoming,
        status: match view.status {
            api::TransferStatus::Waiting => TransferStatus::Waiting,
            api::TransferStatus::Sending => TransferStatus::Sending,
            api::TransferStatus::Completed => TransferStatus::Completed,
            api::TransferStatus::Offered => TransferStatus::Offered,
            api::TransferStatus::Receiving => TransferStatus::Receiving,
            api::TransferStatus::Received => TransferStatus::Received,
            api::TransferStatus::Expired => TransferStatus::Expired,
            api::TransferStatus::Rejected => TransferStatus::Rejected,
            api::TransferStatus::Cancelled => TransferStatus::Cancelled,
            api::TransferStatus::Failed => TransferStatus::Failed,
        },
        reason: view.reason.map(|reason| match reason {
            api::TransferReason::Storage => TransferReason::Storage,
            api::TransferReason::Digest => TransferReason::Digest,
            api::TransferReason::Stalled => TransferReason::Stalled,
            api::TransferReason::OffererGone => TransferReason::OffererGone,
            api::TransferReason::ByUs => TransferReason::ByUs,
            api::TransferReason::ByPeer => TransferReason::ByPeer,
            api::TransferReason::ContactEnded => TransferReason::ContactEnded,
        }),
        size: view.size,
        name: view.name,
        bytes: view.bytes,
        created: view.created,
        held: view.held,
        saved: view.saved,
    }
}

pub(crate) fn transfer_error(error: TransferError) -> Failure {
    match error {
        TransferError::UnknownIdentity => Failure::NoSuchIdentity,
        TransferError::NotAContact => Failure::NotAcceptedForFiles,
        TransferError::UnknownTransfer => Failure::NoSuchTransfer,
        TransferError::TooLarge => Failure::FileTooLargeToSend,
        TransferError::TooManyWaiting | TransferError::TooManyActive => Failure::TooManyFiles,
        TransferError::StagingFull => Failure::StagingFull,
        TransferError::ListFull => Failure::TransfersFull,
        TransferError::DiskFull => Failure::Disk,
        TransferError::Source => Failure::FileNotSendable,
        TransferError::Busy => Failure::FileBusy,
        TransferError::Storage => Failure::Storage,
        TransferError::ShuttingDown => Failure::ShuttingDown,
        TransferError::ContactEnded => Failure::ContactEnded,
        _ => Failure::Unexpected,
    }
}

pub(crate) fn save_error(error: SaveError) -> Failure {
    match error {
        SaveError::Transfer(error) => transfer_error(error),
        SaveError::Exists => Failure::FileExists,
        SaveError::Refused => Failure::SavePlaceRefused,
        SaveError::Source => Failure::ReceivedFileDamaged,
        SaveError::Full | SaveError::Io => Failure::Disk,
        _ => Failure::Unexpected,
    }
}

fn seconds(duration: Duration) -> u64 {
    // Rounded up, so that "retry in 0 s" is never said of a delay.
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0))
}

pub(crate) fn open_error(error: OpenError) -> Failure {
    match error {
        OpenError::AuthenticationFailed => Failure::WrongPassphrase,
        OpenError::BadPassphrase => Failure::UnusablePassphrase,
        OpenError::Locked => Failure::InUse,
        OpenError::Permissions => Failure::UnsafePermissions,
        OpenError::RecoveryNeeded => Failure::RecoveryNeeded,
        OpenError::Invalid => Failure::Damaged,
        OpenError::Newer => Failure::NewerProfile,
        OpenError::ClassicalProfile => Failure::EarlierProfile,
        OpenError::Io => Failure::Disk,
        // Not found where one was seen, or found where none was: the
        // directory changed under the app.
        _ => Failure::Unexpected,
    }
}

pub(crate) fn command_error(error: CommandError) -> Failure {
    match error {
        CommandError::UnknownIdentity => Failure::NoSuchIdentity,
        CommandError::UnknownContact => Failure::NoSuchContact,
        CommandError::InvalidCard => Failure::InvalidCard,
        CommandError::InvalidText => Failure::InvalidText,
        CommandError::Full => Failure::Full,
        CommandError::Blocked => Failure::Blocked,
        CommandError::OwnIdentity => Failure::OwnCard,
        CommandError::Tor => Failure::Tor,
        CommandError::Storage => Failure::Storage,
        CommandError::ShuttingDown => Failure::ShuttingDown,
        CommandError::UnknownRequest => Failure::NoSuchRequest,
        CommandError::UnknownInvitation => Failure::NoSuchInvitation,
        CommandError::NotBlocked => Failure::NotBlocked,
        // A card of a contact that opens no session: a record in conflict,
        // ended or not kept is removed before it is added again.
        CommandError::ContactEnded => Failure::ContactEndedCard,
        CommandError::NotNow => Failure::NotNow,
        CommandError::ConfirmationDue => Failure::ConfirmationDue,
        CommandError::NotTheChangeShown => Failure::NotTheChangeShown,
        _ => Failure::Unexpected,
    }
}

/// New connection keys of a contact that wait, as the window shows them.
pub(crate) fn connection_change(change: api::ConnectionChange) -> ConnectionChangeView {
    ConnectionChangeView {
        code: change.code,
        from_card: change.from_card,
        new_address: change.new_address,
        key_state: change.key_state,
        epoch: change.epoch,
    }
}

/// The keys the window showed, as the runtime takes them back.
pub(crate) fn shown_change(shown: ConnectionChangeView) -> api::ConnectionChange {
    api::ConnectionChange {
        code: shown.code,
        from_card: shown.from_card,
        new_address: shown.new_address,
        key_state: shown.key_state,
        epoch: shown.epoch,
    }
}

pub(crate) fn send_error(error: SendError) -> Failure {
    match error {
        SendError::InvalidText => Failure::InvalidText,
        SendError::TooLong => Failure::TooLong,
        SendError::UnknownIdentity => Failure::NoSuchIdentity,
        SendError::NotAContact => Failure::NotAContact,
        SendError::QueueFull => Failure::QueueFull,
        SendError::StoreFull => Failure::StoreFull,
        SendError::Storage => Failure::Storage,
        SendError::ShuttingDown => Failure::ShuttingDown,
        SendError::ContactEnded => Failure::ContactEnded,
        // Said where it was met, unlike a failed store, which the window
        // says once from its event.
        _ => Failure::Unexpected,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn handles_round_trip_to_the_identifiers_they_were_made_from() {
        let owner = IdentityId::from_bytes([7; 16]).unwrap();
        let record = ContactId::from_bytes([9; 16]).unwrap();
        let handle = contact(&owner, &record);
        assert_eq!(handle.identity(), identity(&owner));
        assert_eq!(contact_ids(handle).unwrap(), (owner, record));
        assert_eq!(identity_id(identity(&owner)).unwrap(), owner);
    }

    #[test]
    fn a_profile_of_a_newer_version_is_not_said_damaged() {
        assert_eq!(open_error(OpenError::Newer), Failure::NewerProfile);
        assert_eq!(open_error(OpenError::Invalid), Failure::Damaged);
    }

    #[test]
    fn a_delay_below_a_second_is_never_said_to_be_none() {
        assert_eq!(seconds(Duration::from_millis(1)), 1);
        assert_eq!(seconds(Duration::from_secs(30)), 30);
        assert_eq!(seconds(Duration::from_millis(30_500)), 31);
    }

    #[test]
    fn a_failed_send_is_said_where_it_was_met_unless_the_store_failed() {
        assert_eq!(send_error(SendError::ShuttingDown), Failure::ShuttingDown);
        assert_eq!(send_error(SendError::Randomness), Failure::Unexpected);
        assert_eq!(send_error(SendError::Storage), Failure::Storage);
        for error in [SendError::ShuttingDown, SendError::Randomness] {
            assert!(send_error(error).said_in_place(), "{error:?}");
        }
    }

    #[test]
    fn presence_is_not_forwarded() {
        let owner = IdentityId::from_bytes([1; 16]).unwrap();
        let record = ContactId::from_bytes([2; 16]).unwrap();
        assert_eq!(
            event(Event::SessionAvailable {
                identity: owner,
                contact: record
            }),
            None
        );
        assert_eq!(
            event(Event::SessionUnavailable {
                identity: owner,
                contact: record
            }),
            None
        );
    }
}
