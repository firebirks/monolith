//! The state of the desktop client under an arbitrary sequence of what the
//! user does and what the runtime says: selecting an identity or a
//! conversation, opening, confirming and closing dialogs, drafts and
//! sends, the steps of a recovery on the device (its details, the end of
//! the wait, the confirmation before the first show, Later, the
//! dismissals, the check of a backup), the review of new connection keys of
//! a contact and their confirmation, and every kind of update the bridge
//! makes (`Started`, `Done` with any command number and many outcomes,
//! every `RuntimeEvent`, `Stopped`), with `take_commands` and
//! `take_notices` between them.
//!
//! After every step: the identity shown is one of the identities listed;
//! the conversation selected for an identity belongs to that identity;
//! every command taken carries handles of one identity, is numbered above
//! the commands before it, and uses only handles of the pools below; and
//! the commands and notices of the whole sequence stay within a constant
//! times the number of steps; a review of new keys has its box ticked
//! only while keys are shown. An answer to a number that was never issued,
//! or already answered, changes nothing: everything the public accessors
//! of the model show (phase, identities, and per identity its contacts,
//! conversations, requests, invitations, threads with their messages and
//! drafts, selection, the open dialog) is the same before and after, and
//! no command or notice follows.
//!
//! Every step is five bytes: the action (modulo 27), then four bytes of
//! arguments. Handles come from small pools: two identities, three
//! contact records each, four messages per contact, three requests, three
//! invitations and three blocked people per identity, three transfers per
//! contact. Arguments pick from the pools without
//! regard to which identity is shown, so handles of the other identity
//! occur everywhere. An answer to a command picks one of the commands
//! taken so far; its outcome is one of twenty-one kinds built from the pools,
//! of the identity or contact the arguments say, which is often not the
//! one the command named.

#![no_main]

use std::collections::BTreeSet;

use libfuzzer_sys::fuzz_target;
use monolith_ui_model::data::{Deferral, Service, Status, TorCheck, TransferStatus, TransferView};
use monolith_ui_model::{
    BlockedView, Command, CommandId, ConnectionChangeView, ContactView, ConversationView, Dialog,
    Failure, Flow, IdentitySnapshot, IdentityView, InvitationView, Lifecycle, MessageView, Model,
    Outcome, Phase, ProfileOnDisk, RequestMode, RequestView, RuntimeEvent, Selection, SidebarRow,
    TorIndicator, UiBlockedId, UiContactId, UiIdentityId, UiInvitationId, UiMessageId, UiRequestId,
    UiTransferId, Update,
};
use zeroize::Zeroizing;

const STEP: usize = 5;
const MAX_STEPS: usize = 2_000;

fn identity(n: u8) -> UiIdentityId {
    UiIdentityId::from_bytes([1 + n % 2; 16])
}

fn contact(i: u8, k: u8) -> UiContactId {
    UiContactId::new(identity(i), [0x10 + k % 3; 16])
}

fn message(i: u8, k: u8, s: u8) -> UiMessageId {
    UiMessageId::new(contact(i, k), u64::from(s % 4))
}

fn request(i: u8, h: u8) -> UiRequestId {
    UiRequestId::new(identity(i), u64::from(h % 3))
}

fn invitation(i: u8, h: u8) -> UiInvitationId {
    UiInvitationId::new(identity(i), u64::from(h % 3))
}

fn blocked(i: u8, h: u8) -> UiBlockedId {
    UiBlockedId::new(identity(i), u64::from(h % 3))
}

const NAMES: [Option<&str>; 4] = [None, Some(""), Some("Bob"), Some("\u{202E}Eve")];

const DRAFTS: [&str; 5] = ["", "hello", " \n\t ", "line\nline", "\u{200B}"];

fn identity_view(i: u8, flags: u8) -> IdentityView {
    IdentityView {
        id: identity(i),
        name: NAMES[usize::from(flags & 3)].map(str::to_owned),
        fingerprint: format!("ID{} AAAA BBBB", i % 2),
        full_fingerprint: String::new(),
        recovery: monolith_ui_model::Recovery::Confirmed,
        standing: monolith_ui_model::IdentityStanding::Active,
        conflict: false,
        key_changes: 0,
        key_change: monolith_ui_model::KeyChange::None,
        restore: [
            monolith_ui_model::RestoreState::None,
            monolith_ui_model::RestoreState::Recovered,
            monolith_ui_model::RestoreState::Telling,
            monolith_ui_model::RestoreState::Told,
            monolith_ui_model::RestoreState::Undone,
            monolith_ui_model::RestoreState::InConflict,
            monolith_ui_model::RestoreState::Restoring,
        ][usize::from(flags >> 2) % 7],
        last_backup: None,
        backup_needed: [
            monolith_ui_model::BackupNeeded::None,
            monolith_ui_model::BackupNeeded::Asked,
            monolith_ui_model::BackupNeeded::Postponed,
        ][usize::from(flags >> 5) % 3],
        undoable: flags & 0x80 != 0,
        connection_code: String::new(),
    }
}

fn contact_view(i: u8, k: u8, flags: u8) -> ContactView {
    ContactView {
        id: contact(i, k),
        name: NAMES[usize::from(flags & 3)].map(str::to_owned),
        fingerprint: format!("C{}{} CCCC", i % 2, k % 3),
        full_fingerprint: String::new(),
        accepted: flags & 4 != 0,
        verified: flags & 8 != 0,
        invitation: flags & 16 != 0,
        standing: monolith_ui_model::ContactStanding::Active,
        key_changes: None,
        card_waiting: false,
        waiting: flags & 32 != 0,
        connection_change: (flags & 64 != 0).then(|| ConnectionChangeView {
            code: format!("K{}{} AAAA BBBB CCCC DDDD EEEE", i % 2, k % 3),
            from_card: flags & 1 != 0,
            new_address: flags & 2 != 0,
            key_state: u64::from(k % 3),
            epoch: 1,
        }),
    }
}

fn message_view(i: u8, k: u8, s: u8, flags: u8) -> MessageView {
    let status = match flags % 3 {
        0 => Status::Queued,
        1 => Status::Delivered,
        _ => Status::Received,
    };
    MessageView {
        id: message(i, k, s),
        status,
        time: 1_791_981_000 + u64::from(s),
        text: DRAFTS[usize::from(flags >> 2) % DRAFTS.len()].to_owned(),
    }
}

fn conversation_view(i: u8, k: u8, flags: u8) -> ConversationView {
    ConversationView {
        contact: contact(i, k),
        fingerprint: format!("C{}{} CCCC", i % 2, k % 3),
        active: flags & 1 != 0,
        messages: usize::from(flags >> 1) % 5,
        queued: usize::from(flags >> 4) % 3,
        latest: (flags & 0x80 != 0).then(|| message_view(i, k, flags, flags)),
    }
}

/// A snapshot of identity `i`; each bit of `mask` adds a record, a
/// conversation, a request, an invitation or a blocked person, of the
/// identity read or, for the high bits, of the other one.
fn transfer(i: u8, k: u8, h: u8) -> UiTransferId {
    UiTransferId::new(contact(i, k), u64::from(h % 3))
}

/// A transfer of contact `k` of identity `i`, in a state of `flags`; its
/// bytes are not known when the high bit is set.
fn transfer_view(i: u8, k: u8, flags: u8) -> TransferView {
    let status = [
        TransferStatus::Waiting,
        TransferStatus::Sending,
        TransferStatus::Completed,
        TransferStatus::Offered,
        TransferStatus::Receiving,
        TransferStatus::Received,
        TransferStatus::Expired,
        TransferStatus::Rejected,
        TransferStatus::Cancelled,
        TransferStatus::Failed,
    ][usize::from(flags >> 2) % 10];
    TransferView {
        id: transfer(i, k, flags),
        incoming: flags & 1 != 0,
        status,
        reason: None,
        size: u64::from(flags) * 1000,
        name: "file.bin".to_owned(),
        bytes: (flags & 0x80 == 0).then(|| u64::from(flags)),
        created: u64::from(flags),
        held: flags & 2 != 0,
        saved: flags & 0x10 != 0,
    }
}

fn snapshot(i: u8, mask: u8, flags: u8) -> IdentitySnapshot {
    let owner = |bit: u8| if mask & bit != 0 { i } else { i.wrapping_add(1) };
    let mut contacts = Vec::new();
    let mut conversations = Vec::new();
    let mut requests = Vec::new();
    let mut invitations = Vec::new();
    let mut blocked_list = Vec::new();
    for k in 0..3_u8 {
        if mask & (1 << k) != 0 {
            contacts.push(contact_view(owner(0x40), k, flags));
        }
        if mask & (1 << (k + 2)) != 0 {
            conversations.push(conversation_view(owner(0x80), k, flags));
        }
    }
    if mask & 0x01 != 0 {
        requests.push(RequestView {
            id: request(owner(0x40), flags),
            fingerprint: "RRRR".to_owned(),
            full_fingerprint: String::new(),
            display_name: "Req".to_owned(),
            introduction: String::new(),
            invitation: (flags & 1 != 0).then(|| invitation(owner(0x40), flags)),
        });
    }
    if mask & 0x02 != 0 {
        invitations.push(InvitationView {
            id: invitation(owner(0x80), flags),
            label: None,
        });
    }
    if mask & 0x20 != 0 {
        blocked_list.push(BlockedView {
            id: blocked(owner(0x40), flags),
            fingerprint: "BBBB".to_owned(),
            full_fingerprint: String::new(),
        });
    }
    IdentitySnapshot {
        identity: identity(i),
        contacts,
        conversations,
        requests,
        invitations,
        blocked: blocked_list,
        service: [
            Service::Publishing,
            Service::Available,
            Service::Unavailable,
            Service::NoKey,
            Service::Stopped,
        ][usize::from(flags) % 5],
        request_mode: [
            RequestMode::Invitation,
            RequestMode::Open,
            RequestMode::Closed,
        ][usize::from(flags >> 3) % 3],
        transfers: if flags & 0x40 != 0 {
            vec![transfer_view(owner(0x40), flags, flags)]
        } else {
            Vec::new()
        },
        interrupted: if flags & 0x20 != 0 {
            vec![transfer(owner(0x80), flags, flags)]
        } else {
            Vec::new()
        },
    }
}

fn failure(n: u8) -> Failure {
    [
        Failure::WrongPassphrase,
        Failure::UnusablePassphrase,
        Failure::NoSuchIdentity,
        Failure::NoSuchContact,
        Failure::NoSuchRequest,
        Failure::InvalidCard,
        Failure::TooLong,
        Failure::Storage,
        Failure::NoSuchTransfer,
        Failure::FileExists,
        Failure::ConfirmationDue,
        Failure::NotTheChangeShown,
    ][usize::from(n) % 12]
}

/// The details of a recovery: some contacts waiting, maybe.
fn recovery_info(i: u8, flags: u8) -> monolith_ui_model::RecoveryInfo {
    use monolith_ui_model::{
        EarlierContact, EarlierStatus, FirstRound, Listed, RecoveryInfo, RestoreState,
    };
    RecoveryInfo {
        state: if flags & 1 != 0 {
            RestoreState::Telling
        } else {
            RestoreState::Recovered
        },
        confirmation_due: flags & 2 != 0,
        undoable: flags & 4 != 0,
        round: Some(FirstRound::Begun),
        contacts: (0..3_u8)
            .filter(|k| flags & (8 << k) != 0)
            .map(|k| EarlierContact {
                contact: contact(i, k),
                status: EarlierStatus::Prepared,
            })
            .collect(),
        recognized: usize::from(flags >> 6),
        sheets: Listed::default(),
        backups: Listed::default(),
        summary: None,
        undone: None,
    }
}

fn card() -> Zeroizing<String> {
    Zeroizing::new("card".to_owned())
}

fn outcome(kind: u8, a: u8, b: u8) -> Outcome {
    match kind % 21 {
        19 => Outcome::Recovery(Box::new(recovery_info(a, b))),
        20 => Outcome::Checked(Box::new(monolith_ui_model::MaterialCheckView {
            identities: Vec::new(),
            sheet: (b & 1 != 0).then_some(monolith_ui_model::SheetCheckView::NoIdentity),
        })),
        16 => Outcome::TransferOffered(transfer(a, b, a >> 2)),
        17 => Outcome::SavePlace {
            transfer: transfer(a, b, a >> 2),
            place: std::path::PathBuf::from("/tmp/file.bin"),
        },
        18 => Outcome::Saved {
            transfer: transfer(a, b, a >> 2),
            confirmed: b & 1 != 0,
        },
        0 => Outcome::Failed(failure(a)),
        1 => Outcome::Done,
        2 => Outcome::ProfileOpen {
            ephemeral: a & 1 != 0,
            message_store_missing: a & 2 != 0,
        },
        3 => Outcome::Identities(
            (0..2_u8)
                .filter(|n| a & (1 << n) != 0)
                .map(|n| identity_view(n, b >> n))
                .collect(),
        ),
        4 => Outcome::Identity(Box::new(snapshot(a, b, a >> 1))),
        5 => Outcome::Messages {
            contact: contact(a, a >> 1),
            messages: (0..4_u8)
                .filter(|s| b & (1 << s) != 0)
                .map(|s| {
                    let owner = if b & 0x10 != 0 { a } else { a.wrapping_add(b >> 7) };
                    message_view(owner, a >> 1, s, b >> 3)
                })
                .collect(),
            complete: a & 0x80 != 0,
        },
        6 => Outcome::Tor(match a % 4 {
            0 => TorCheck::Ready {
                version: "0.4.8".to_owned(),
                outdated: b & 1 != 0,
            },
            1 => TorCheck::Connecting {
                progress: (b & 1 != 0).then_some(b),
            },
            2 => TorCheck::NotRunning,
            _ => TorCheck::TooOld {
                version: "0.2".to_owned(),
            },
        }),
        7 => Outcome::Card(card()),
        8 => Outcome::IdentityCreated(identity(a)),
        9 => Outcome::ContactAdded {
            contact: contact(a, b),
            invitation: b & 1 != 0,
        },
        10 => Outcome::MessageQueued(message(a, b, a >> 4)),
        11 => Outcome::RequestAccepted(contact(a, b)),
        12 => Outcome::InvitationCreated {
            invitation: invitation(a, b),
            card: card(),
        },
        13 => Outcome::Revoked {
            discarded: usize::from(a),
        },
        14 => Outcome::Failed(Failure::NoSuchIdentity),
        _ => Outcome::Failed(failure(b)),
    }
}

fn event(kind: u8, a: u8, b: u8, c: u8) -> RuntimeEvent {
    match kind % 15 {
        11 => RuntimeEvent::TransferOffered(transfer(a, b, c)),
        12 => RuntimeEvent::TransferChanged(transfer(a, b, c)),
        13 => RuntimeEvent::TransferProgressed {
            transfer: transfer(a, b, c),
            bytes: u64::from(c) * 1000,
        },
        14 => RuntimeEvent::SaveInterrupted(transfer(a, b, c)),
        0 => RuntimeEvent::MessageQueued(message(a, b, c)),
        1 => RuntimeEvent::MessageReceived(message(a, b, c)),
        2 => RuntimeEvent::MessageDelivered(message(a, b, c)),
        3 => RuntimeEvent::MessageRefused(contact(a, b)),
        4 => RuntimeEvent::DeliveryDeferred {
            contact: contact(a, b),
            reason: [
                Deferral::Tor,
                Deferral::Unreachable,
                Deferral::NoAddress,
                Deferral::NoAcknowledgement,
                Deferral::Busy,
            ][usize::from(c) % 5],
            retry_in: u64::from(c),
        },
        5 => RuntimeEvent::Service {
            identity: identity(a),
            state: [
                Service::Publishing,
                Service::Available,
                Service::Unavailable,
                Service::NoKey,
                Service::Stopped,
            ][usize::from(c) % 5],
        },
        6 => RuntimeEvent::ContactAccepted(contact(a, b)),
        7 => RuntimeEvent::RequestReceived {
            identity: identity(a),
            queued: c & 1 != 0,
        },
        8 => RuntimeEvent::IdentityClosed(identity(a)),
        9 => RuntimeEvent::StorageFailed,
        _ => RuntimeEvent::Missed,
    }
}

fn dialog(kind: u8, a: u8, b: u8) -> Dialog {
    let none = (None, None);
    match kind % 17 {
        12 => Dialog::SendFile {
            contact: contact(a, b),
            path: "/tmp/file.bin".to_owned(),
            error: none.1,
        },
        13 => Dialog::SaveFile {
            transfer: transfer(a, b, a >> 2),
            place: String::new(),
            suggesting: none.0,
            busy: none.0,
            error: none.1,
        },
        14 => Dialog::CancelTransfer {
            transfer: transfer(a, b, a >> 2),
            busy: none.0,
            error: none.1,
        },
        15 => Dialog::RemoveFile {
            transfer: transfer(a, b, a >> 2),
            busy: none.0,
            error: none.1,
        },
        0 => Dialog::NewIdentity {
            name: "Name".to_owned(),
            busy: none.0,
            error: none.1,
        },
        1 => Dialog::AddContact {
            identity: identity(a),
            card: " card ".to_owned(),
            name: "Bob".to_owned(),
            busy: none.0,
            error: none.1,
            added: None,
        },
        2 => Dialog::OwnCard {
            identity: identity(a),
            card: None,
            busy: none.0,
            error: none.1,
        },
        3 => Dialog::NewInvitation {
            identity: identity(a),
            label: String::new(),
            created: None,
            busy: none.0,
            error: none.1,
        },
        4 => Dialog::ShowInvitation {
            invitation: invitation(a, b),
            card: None,
            busy: none.0,
            error: none.1,
        },
        5 => Dialog::RevokeInvitation {
            invitation: invitation(a, b),
            discard_requests: b & 0x80 != 0,
            busy: none.0,
            error: none.1,
        },
        6 => Dialog::ContactDetails {
            contact: contact(a, b),
            name: "New name".to_owned(),
            busy: none.0,
            error: none.1,
        },
        7 => Dialog::BlockContact {
            contact: contact(a, b),
            busy: none.0,
            error: none.1,
        },
        8 => Dialog::RemoveContact {
            contact: contact(a, b),
            busy: none.0,
            error: none.1,
        },
        9 => Dialog::DeleteConversation {
            contact: contact(a, b),
            busy: none.0,
            error: none.1,
        },
        10 => Dialog::AcceptRequest {
            request: request(a, b),
            name: String::new(),
            busy: none.0,
            error: none.1,
        },
        11 => Dialog::DeleteIdentity {
            identity: identity(a),
            busy: none.0,
            error: none.1,
        },
        _ => Dialog::TorDetails,
    }
}

/// The identities a command names, from the handles it holds.
fn identities_of(command: &Command) -> Vec<UiIdentityId> {
    match command {
        Command::OpenProfile { .. }
        | Command::CreateProfile { .. }
        | Command::StartWithoutSaving
        | Command::LoadIdentities
        | Command::CheckTor
        | Command::CreateIdentity { .. }
        | Command::RestoreProfile { .. }
        | Command::BackupPlace
        | Command::SaveBackup { .. }
        | Command::CheckBackup { .. }
        | Command::Shutdown => Vec::new(),
        Command::LoadIdentity(id)
        | Command::OwnCard(id)
        | Command::DeleteIdentity(id)
        | Command::ShowSheet(id)
        | Command::SaveSheet { identity: id, .. }
        | Command::ConfirmSheet { identity: id, .. }
        | Command::DeclineSheet(id)
        | Command::MoveToNewKeys { identity: id, .. }
        | Command::EndIdentity { identity: id, .. }
        | Command::RestoreProgress(id)
        | Command::AskContacts(id)
        | Command::FinishRestore { identity: id, .. }
        | Command::Recovery(id)
        | Command::ConfirmRecovery(id)
        | Command::EndWait(id)
        | Command::DismissUndone(id)
        | Command::DismissSummary(id)
        | Command::PostponeBackup(id)
        | Command::AddContact { identity: id, .. }
        | Command::CreateInvitation { identity: id, .. }
        | Command::SetRequestMode { identity: id, .. } => vec![*id],
        Command::LoadMessages { contact, .. }
        | Command::LoadEarlier { contact, .. }
        | Command::SetContactName { contact, .. }
        | Command::SetVerified { contact, .. }
        | Command::Send { contact, .. }
        | Command::BlockContact(contact)
        | Command::RemoveContact(contact)
        | Command::DeleteConversation(contact)
        | Command::DeliverNow(contact)
        | Command::ConfirmConnectionChange { contact, .. }
        | Command::Conflict(contact) => vec![contact.identity()],
        Command::InvitationCard(invitation)
        | Command::RevokeInvitation { invitation, .. } => vec![invitation.identity()],
        Command::AcceptRequest { request, .. }
        | Command::DeclineRequest(request)
        | Command::BlockRequest(request) => vec![request.identity()],
        Command::Unblock(blocked) => vec![blocked.identity()],
        Command::OfferFile { contact, .. } => vec![contact.identity()],
        Command::AcceptTransfer(transfer)
        | Command::RejectTransfer(transfer)
        | Command::CancelTransfer(transfer)
        | Command::RemoveTransfer(transfer)
        | Command::ResumeTransfer(transfer)
        | Command::SavePlace(transfer)
        | Command::SaveTransfer { transfer, .. } => vec![transfer.identity()],
    }
}

/// What a thread shows: its messages with their ids, statuses and texts,
/// its draft and the state of its reads and sends.
type ObservedThread = (
    UiContactId,
    Vec<MessageView>,
    bool,
    bool,
    String,
    Option<CommandId>,
    Option<Failure>,
    Vec<UiMessageId>,
    bool,
);

/// What is shown of one identity.
#[derive(Debug, PartialEq)]
struct ObservedSlice {
    identity: UiIdentityId,
    loaded: bool,
    contacts: Vec<ContactView>,
    conversations: Vec<ConversationView>,
    requests: Vec<RequestView>,
    invitations: Vec<InvitationView>,
    blocked: Vec<BlockedView>,
    service: Option<Service>,
    request_mode: Option<RequestMode>,
    selection: Option<Selection>,
    threads: Vec<ObservedThread>,
    unread: Vec<(UiContactId, u32)>,
    deferrals: Vec<(UiContactId, Deferral)>,
}

/// What is shown of the open dialog: its kind, the identity it belongs
/// to, the command it waits for, its error, and whether it holds a card.
type ObservedDialog = (
    core::mem::Discriminant<Dialog>,
    Option<UiIdentityId>,
    Option<CommandId>,
    Option<Failure>,
    bool,
    Option<u64>,
);

/// Everything the public accessors of the model show, for the identities,
/// requests and blocked people of the pools.
#[derive(Debug, PartialEq)]
struct Observed {
    phase: Phase,
    location: String,
    ephemeral: bool,
    message_store_missing: bool,
    profile_error: Option<Failure>,
    storage_failed: bool,
    identities: Vec<IdentityView>,
    identities_loaded: bool,
    current: Option<UiIdentityId>,
    selection: Option<Selection>,
    slices: Vec<ObservedSlice>,
    sidebar: Vec<SidebarRow>,
    tor: Option<TorCheck>,
    tor_checking: bool,
    tor_indicator: TorIndicator,
    dialog: Option<ObservedDialog>,
    answering: Vec<bool>,
    unblocking: Vec<bool>,
}

fn observe_dialog(model: &Model) -> Option<ObservedDialog> {
    let dialog = model.dialog()?;
    let (error, card) = match dialog {
        Dialog::OwnCard { card, error, .. } | Dialog::ShowInvitation { card, error, .. } => {
            (*error, card.is_some())
        }
        Dialog::NewInvitation { created, error, .. } => (*error, created.is_some()),
        Dialog::AddContact { card, error, .. } => (*error, !card.is_empty()),
        Dialog::NewIdentity { error, .. }
        | Dialog::RevokeInvitation { error, .. }
        | Dialog::ContactDetails { error, .. }
        | Dialog::BlockContact { error, .. }
        | Dialog::RemoveContact { error, .. }
        | Dialog::DeleteConversation { error, .. }
        | Dialog::AcceptRequest { error, .. }
        | Dialog::DeleteIdentity { error, .. }
        | Dialog::SaveFile { error, .. }
        | Dialog::CancelTransfer { error, .. }
        | Dialog::RemoveFile { error, .. } => (*error, false),
        Dialog::SendFile { path, error, .. } => (*error, !path.is_empty()),
        Dialog::Lifecycle(lifecycle) => (lifecycle.error, false),
        Dialog::TorDetails => (None, false),
    };
    Some((
        core::mem::discriminant(dialog),
        dialog.identity(),
        dialog.busy(),
        error,
        card,
        model.dialog_instance(),
    ))
}

fn observe(model: &Model) -> Observed {
    let slices = (0..2_u8)
        .filter_map(|n| {
            let slice = model.slice(identity(n))?;
            Some(ObservedSlice {
                identity: identity(n),
                loaded: slice.loaded,
                contacts: slice.contacts.clone(),
                conversations: slice.conversations.clone(),
                requests: slice.requests.clone(),
                invitations: slice.invitations.clone(),
                blocked: slice.blocked.clone(),
                service: slice.service,
                request_mode: slice.request_mode,
                selection: slice.selection,
                threads: slice
                    .threads
                    .iter()
                    .map(|(contact, thread)| {
                        (
                            *contact,
                            thread.messages.clone(),
                            thread.complete,
                            thread.loading,
                            thread.draft.clone(),
                            thread.sending,
                            thread.send_error,
                            thread.expanded.iter().copied().collect(),
                            thread.refused,
                        )
                    })
                    .collect(),
                unread: slice.unread.iter().map(|(k, v)| (*k, *v)).collect(),
                deferrals: slice.deferrals.iter().map(|(k, v)| (*k, *v)).collect(),
            })
        })
        .collect();
    Observed {
        phase: model.phase(),
        location: model.location().to_owned(),
        ephemeral: model.ephemeral(),
        message_store_missing: model.message_store_missing(),
        profile_error: model.profile_error(),
        storage_failed: model.storage_failed(),
        identities: model.identities().to_vec(),
        identities_loaded: model.identities_loaded(),
        current: model.current(),
        selection: model.selection(),
        slices,
        sidebar: model.sidebar(),
        tor: model.tor_check().cloned(),
        tor_checking: model.tor_checking(),
        tor_indicator: model.tor_indicator(),
        dialog: observe_dialog(model),
        answering: (0..2_u8)
            .flat_map(|i| (0..3_u8).map(move |h| request(i, h)))
            .map(|id| model.answering(id))
            .collect(),
        unblocking: (0..2_u8)
            .flat_map(|i| (0..3_u8).map(move |h| blocked(i, h)))
            .map(|id| model.unblocking(id))
            .collect(),
    }
}

/// What must hold after any step.
fn check(model: &Model) {
    if let Some(Lifecycle {
        flow: Flow::Connection {
            shown, understood, ..
        },
        ..
    }) = model.lifecycle()
    {
        assert!(!understood || shown.is_some(), "keys ticked that are not shown");
    }
    if let Some(current) = model.current() {
        assert!(
            model.identities().iter().any(|view| view.id == current),
            "the identity shown is not listed"
        );
    }
    for n in 0..2_u8 {
        let owner = identity(n);
        if let Some(slice) = model.slice(owner) {
            if let Some(Selection::Conversation(selected)) = slice.selection {
                assert_eq!(selected.identity(), owner, "a conversation of another identity");
            }
            // A removal speaks of a recovery for a contact that waits, and
            // of the last one only when no other waits.
            let waiting = slice.contacts.iter().filter(|view| view.waiting).count();
            for view in &slice.contacts {
                let said = model.removal_of_waiting(view.id);
                if !view.waiting {
                    assert_eq!(said, None, "a removal speaks of a recovery");
                } else if slice.contacts.iter().filter(|other| other.id == view.id).count() == 1 {
                    assert_eq!(
                        said == Some(monolith_ui_model::words::REMOVE_LAST_WAITING),
                        waiting == 1,
                        "the last contact that waits"
                    );
                }
            }
            for (held, thread) in &slice.threads {
                assert_eq!(held.identity(), owner);
                assert!(
                    thread
                        .messages
                        .iter()
                        .all(|message| message.id.contact() == *held)
                );
            }
        }
    }
    if let Some(Selection::Conversation(selected)) = model.selection() {
        assert_eq!(Some(selected.identity()), model.current());
    }
}

fuzz_target!(|data: &[u8]| {
    let mut model = Model::new();
    // Every command taken so far, and those already answered.
    let mut taken: Vec<CommandId> = Vec::new();
    let mut answered: BTreeSet<CommandId> = BTreeSet::new();
    let mut last: Option<CommandId> = None;
    let mut commands_total = 0_usize;
    let mut notices_total = 0_usize;
    let mut steps = 0_usize;

    for step in data.chunks_exact(STEP).take(MAX_STEPS) {
        steps += 1;
        let (action, a, b, c, d) = (step[0] % 27, step[1], step[2], step[3], step[4]);
        match action {
            0 => model.select_identity(identity(a)),
            1 => model.select_conversation(contact(a, b)),
            2 => model.show_requests(),
            3 => model.open(dialog(c, a, b)),
            4 => model.confirm(),
            5 => model.close(),
            6 => {
                if let Some(draft) = model.draft_mut(contact(a, b)) {
                    *draft = DRAFTS[usize::from(c) % DRAFTS.len()].to_owned();
                    if c & 0x80 != 0 {
                        *draft = "a".repeat(16_385);
                    }
                }
            }
            7 => model.send(contact(a, b)),
            8 => {
                let issued = model.take_commands();
                commands_total += issued.len();
                for (id, command) in issued {
                    assert!(last.is_none_or(|before| id > before), "a number reused");
                    last = Some(id);
                    taken.push(id);
                    let owners = identities_of(&command);
                    assert!(
                        owners.windows(2).all(|pair| pair[0] == pair[1]),
                        "a command of two identities"
                    );
                    assert!(
                        owners.iter().all(|owner| (0..2_u8).any(|n| *owner == identity(n))),
                        "a handle outside the pools"
                    );
                }
            }
            9 => {
                // An answer to a command taken, maybe already answered.
                if !taken.is_empty() {
                    let command = taken[usize::from(a) % taken.len()];
                    answered.insert(command);
                    model.apply(Update::Done {
                        command,
                        outcome: outcome(b, c, d),
                    });
                }
            }
            10 => {
                // An answer to a number never issued, or already
                // answered, changes nothing.
                let issued = model.take_commands();
                commands_total += issued.len();
                for (id, _) in issued {
                    last = Some(id);
                    taken.push(id);
                }
                let _ = model.take_notices();
                let number = last.map_or(0, |id| id.get()).saturating_add(1 + u64::from(a));
                let fresh = CommandId::new(number);
                let command = match answered.iter().nth(usize::from(a) % answered.len().max(1)) {
                    Some(old) if c & 1 != 0 => *old,
                    _ => fresh,
                };
                let before = observe(&model);
                model.apply(Update::Done {
                    command,
                    outcome: outcome(b, c >> 1, d),
                });
                assert!(before == observe(&model), "a stale answer changed the state");
                assert!(model.take_commands().is_empty());
                assert!(model.take_notices().is_empty());
            }
            11 => model.apply(Update::Event(event(b, a, c, d))),
            12 => model.apply(Update::Stopped),
            13 => model.apply(Update::Started {
                profile: if a & 1 != 0 {
                    ProfileOnDisk::Exists
                } else {
                    ProfileOnDisk::Absent
                },
                location: "data".to_owned(),
            }),
            14 => {
                let notices = model.take_notices();
                notices_total += notices.len();
            }
            15 => model.expand(message(a, b, c)),
            16 => model.load_earlier(contact(a, b)),
            17 => model.check_tor(),
            18 => model.unlock(Zeroizing::new("pass".to_owned())),
            19 => model.create_profile(Zeroizing::new(
                ["", " ", "pass"][usize::from(a) % 3].to_owned(),
            )),
            20 => model.start_without_saving(),
            21 => {
                if b & 1 != 0 {
                    model.decline(request(a, c));
                } else {
                    model.block_sender(request(a, c));
                }
                let _ = model.answering(request(a, c));
                if b & 4 != 0 {
                    model.unblock(blocked(a, c));
                }
            }
            22 => {
                if b & 1 != 0 {
                    model.set_request_mode(identity(a), RequestMode::Open);
                } else {
                    model.set_verified(contact(a, c), b & 2 != 0);
                }
            }
            23 => match b % 4 {
                0 => model.open_recovery(identity(a)),
                1 => model.recovery_step(c & 1 != 0),
                2 => model.set_understood(c & 1 != 0),
                _ => model.refresh_recovery(),
            },
            24 => match b % 4 {
                0 => model.set_confirmation_understood(c & 1 != 0),
                1 => model.confirm_recovery(),
                2 => model.not_now(),
                _ => {
                    if let Some(open) = model.confirmation() {
                        assert!(
                            (0..2_u8).any(|n| open.identity == identity(n)),
                            "a confirmation outside the pools"
                        );
                    }
                }
            },
            25 => match b % 4 {
                0 => model.postpone_backup(identity(a)),
                1 => model.dismiss_undone(identity(a)),
                2 => model.dismiss_summary(identity(a)),
                _ => {
                    let _ = model.identity_attention(identity(a));
                }
            },
            _ if action == 26 && b & 1 != 0 => {
                model.open_check();
                if let Some(place) = model.lifecycle_place_mut() {
                    *place = "backup.file".to_owned();
                }
                if let Some(passphrase) = model.lifecycle_passphrase_mut() {
                    *passphrase = Zeroizing::new(["", "pass"][usize::from(c) % 2].to_owned());
                }
            }
            _ if action == 26 && b & 2 != 0 => model.open_connection_change(contact(a, c)),
            _ => model.shut_down(),
        }
        check(&model);
    }

    // What the sequence made is bounded by what it did.
    let issued = model.take_commands();
    commands_total += issued.len();
    notices_total += model.take_notices().len();
    assert!(commands_total <= 8 * (steps + 1), "commands grew past the steps");
    assert!(notices_total <= 4 * (steps + 1), "notices grew past the steps");
});
