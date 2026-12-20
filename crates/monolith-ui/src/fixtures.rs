//! States of the window for screenshots and visual tests, built only
//! through what the bridge would say to the model. Built with the
//! `fixtures` feature, which the binary does not enable.

use monolith_ui_kit::toast::Kind;
use std::path::PathBuf;

use monolith_ui_model::{
    AttemptOutcome, BackupAgainst, BackupChanges, BackupNeeded, BackupStanding, EarlierContact,
    EarlierStatus, FirstRound, HeadAgainst, IdentityCheckView, LastBackup, Listed,
    MaterialCheckView, RecoveryCounts, RecoveryInfo, RestoreState, SheetCheckView, SheetMade,
    SheetStanding, UndoneView,
};
use monolith_ui_model::{
    BlockedView, Command, ConnectionChangeView, ContactStanding, ContactView, ConversationView,
    Deferral, Dialog, EvidenceView, Failure, IdentitySnapshot, IdentityStanding, IdentityView,
    InvitationView, KeyChange, MessageView, Model, Outcome, ProfileOnDisk, ReachedView, Recovery,
    RequestMode, RequestView, RestoreView, Room, RuntimeEvent, SHARED_CARD_LABEL, Service,
    SheetPurpose, SheetStage, SheetView, Status, Step, TorCheck, TransferReason, TransferStatus,
    TransferView, UiBlockedId, UiContactId, UiIdentityId, UiInvitationId, UiMessageId, UiRequestId,
    UiTransferId, Update,
};
use zeroize::Zeroizing;

use crate::app::{App, CardFile, SettingsPage, ThemeChoice, View};

/// "Now" in every fixture: 2026-10-14 18:30 UTC, a Wednesday.
pub const NOW: u64 = 1_792_002_600;

/// The named states.
pub const NAMES: &[&str] = &[
    "welcome",
    "unlock",
    "unlock-error",
    "opening",
    "no-identity",
    "empty-identity",
    "conversation",
    "conversation-queued",
    "conversation-deferred",
    "narrow-conversation",
    "waiting",
    "waiting-new",
    "waiting-card",
    "card-added",
    "tor-unavailable",
    "tor-connecting",
    "requests",
    "narrow-requests",
    "invitation",
    "own-card-open",
    "identity-switcher",
    "contact-details",
    "add-contact",
    "confirm-block",
    "settings-list",
    "settings-appearance",
    "settings-identities",
    "settings-nobody",
    "settings-open",
    "settings-blocked",
    "settings-tor",
    "settings-data",
    "about",
    "storage-failed",
    "no-profile-folder",
    "ephemeral",
    "close-ephemeral",
    "close-queued",
    "long-names",
    "long-names-requests",
    "ended",
    "requests-empty",
    "requests-without-name",
    "invitation-created",
    "toast-banners",
    "toast-dialog",
    "storage-failed-command",
    // Every other dialog, over Alice's conversation unless said otherwise.
    "dialog-new-identity",
    "dialog-new-identity-no-tor",
    "dialog-add-contact-filled",
    "dialog-add-contact-read",
    "dialog-own-card",
    "dialog-show-invitation",
    "dialog-new-invitation-nobody",
    "dialog-invitation-nobody",
    "dialog-revoke",
    "dialog-contact-error",
    "dialog-contact-gone",
    "dialog-contact-waiting",
    "dialog-remove",
    "dialog-delete-messages",
    "dialog-delete-identity",
    "dialog-accept",
    "dialog-accept-gone",
    "dialog-block-request",
    "dialog-decline-request",
    "dialog-unblock",
    "dialog-tor",
    "dialog-tor-down",
    "transfers",
    "transfers-narrow",
    "transfers-ended",
    "transfer-preparing",
    "transfer-restoring",
    "transfer-paused",
    "transfer-unsent",
    "transfer-hostile-name",
    "transfer-zero",
    "dialog-send-file",
    "dialog-send-file-not-accepted",
    "dialog-save-file",
    "dialog-save-file-exists",
    "dialog-stop-transfer",
    "dialog-remove-file",
    // The lifecycle of an identity, with a synthetic sheet.
    "sheet-explain",
    "sheet-show",
    "sheet-print",
    "sheet-printed",
    "sheet-check",
    "sheet-check-mistyped",
    "sheet-checked",
    "sheet-decline",
    "sheet-waiting",
    "sheet-elsewhere",
    "sheet-moved",
    "settings-recovery",
    "settings-recovery-declined",
    "move-explain",
    "move-enter",
    "move-used",
    "end-explain",
    "end-enter",
    "identity-ended",
    "restoring",
    "finish-none",
    "finish-progress",
    "finish-ahead",
    "finish-own-conflict",
    // A recovery on this device (`docs/STAGE4_1_RECOVERY.md` section 4).
    "recovery-recovered",
    "recovery-telling",
    "recovery-end-wait",
    "recovery-confirm",
    "recovery-undone",
    "recovery-told",
    "recovery-sheet",
    "recovery-remove-waiting",
    "backup-asked",
    "dialog-backup-marks",
    "check-backup",
    "check-result",
    "contact-conflict",
    "dialog-conflict",
    "contact-ended",
    "contact-not-kept",
    "contact-moved",
    "contact-details-moved",
    // New connection keys of a contact (`docs/PROTOCOL.md` section 11.4,
    // rule 5), and the move and the end that wait for a change of keys.
    "contact-new-keys",
    "dialog-new-keys",
    "dialog-new-keys-card",
    "dialog-new-keys-changed",
    "contact-details-new-keys",
    "settings-changing",
    "settings-telling",
    "dialog-backup",
    "dialog-backup-saved",
    "dialog-backup-ephemeral",
    "restore-backup",
    "restore-backup-error",
    "restore-earlier-backup",
    "earlier-profile",
];

/// The QR form of a synthetic recovery sheet: 109 bytes in its layout
/// (`PROTOCOL.md` section 19.1) that are no real sheet.
pub fn synthetic_sheet_qr() -> Vec<u8> {
    let mut bytes = vec![0x01];
    bytes.extend([0x5A; 32]);
    bytes.extend(1_u64.to_be_bytes());
    bytes.extend((0..32).map(|n: u8| n.wrapping_mul(37)));
    bytes.extend((0..32).map(|n: u8| n.wrapping_mul(91).wrapping_add(7)));
    bytes.extend([0xC3, 0x5E, 0x10, 0x9B]);
    bytes
}

/// The typed form of the synthetic sheet: 58 characters of base32.
pub const SYNTHETIC_CODE: &str = "KQ7MZ4RT2WPLXNEB6D3HVC5JAYSG7UFKQ2MZ4RTWPLXNE6BD3HVCJ5AYSG";

fn synthetic_sheet(number: u64) -> SheetView {
    SheetView {
        qr: Zeroizing::new(synthetic_sheet_qr()),
        code: Zeroizing::new(SYNTHETIC_CODE.to_owned()),
        number,
    }
}

/// A transfer of Alice's conversation, as the runtime lists it.
fn transfer(
    handle: u64,
    incoming: bool,
    status: TransferStatus,
    name: &str,
    size: u64,
    bytes: Option<u64>,
) -> TransferView {
    TransferView {
        id: UiTransferId::new(contact(1, 10), handle),
        incoming,
        status,
        reason: None,
        size,
        name: name.to_owned(),
        bytes,
        created: NOW.saturating_sub(600).saturating_add(handle),
        held: false,
        saved: false,
    }
}

/// The transfers under way or waiting, as a conversation shows them.
fn transfers_under_way() -> Vec<TransferView> {
    vec![
        transfer(
            1,
            false,
            TransferStatus::Sending,
            "project-backup.zip",
            64_000_000,
            Some(41_000_000),
        ),
        transfer(
            2,
            true,
            TransferStatus::Offered,
            "holiday-photos.zip",
            12_400_000,
            Some(0),
        ),
        transfer(
            3,
            true,
            TransferStatus::Received,
            "report.pdf",
            2_100_000,
            Some(2_100_000),
        ),
    ]
}

/// The transfers that ended, one of each way.
fn transfers_ended() -> Vec<TransferView> {
    let mut saved = transfer(
        4,
        true,
        TransferStatus::Received,
        "minutes.txt",
        18_000,
        Some(18_000),
    );
    saved.saved = true;
    let mut cancelled = transfer(
        6,
        true,
        TransferStatus::Cancelled,
        "slides.pdf",
        3_400_000,
        None,
    );
    cancelled.reason = Some(TransferReason::ByPeer);
    let mut failed = transfer(
        7,
        true,
        TransferStatus::Failed,
        "archive.tar",
        9_000_000,
        None,
    );
    failed.reason = Some(TransferReason::Digest);
    vec![
        transfer(
            5,
            false,
            TransferStatus::Completed,
            "notes.txt",
            18_000,
            Some(18_000),
        ),
        saved,
        cancelled,
        failed,
        transfer(
            8,
            false,
            TransferStatus::Rejected,
            "draft.docx",
            48_000,
            Some(0),
        ),
    ]
}

/// An invitation of the personal identity, as the runtime gives it: the
/// card of [`OWN_CARD`] with an invitation (268 characters).
pub const INVITATION_CARD: &str = "MONOLITH1:NLL7DS2TUEVZ5AT7ZNQKIA5OINBGWRTKIAP6XRH2QA6ZJXET7JHMJRQQL5SXZAKBXX54JHEPDRKQNHHM23TLZJLAOPNSYSOB5AJMDM4KHQJF3YTGSUXKBRL2TTME2RIF3ONUMWYZD5KLLOCZQARRV4PZG7I36TDYMXNUIMBPGUST6YXQVBPF7QHQB6P3EXCXWPK5XOFK3QEBUYHO4UCLJ473CBQ3DK6SFYLD6B464QD7YQHBIDL3MQCLVS74SAI4DO";

/// An invitation of someone else, as the field of "Add contact" takes it:
/// the card of I of the vectors of `PROTOCOL.md` section 16.1 with an
/// invitation, signed again.
const DANA_INVITATION: &str = "MONOLITH1:V4ZA643MEH3WUW5ND3H5MGMAT2DQ7WIS3U2PQYDNBXJ7Y24Q7I6KE65J4A3DSZIHNQX67QFFZNSWIYEY3NLNNKQUZ2MBAIKOLUMMBZLX2CBYDKVJVLMSRZCNZ3MG6CNDYLOODRLTTXXG7PBXJE6QBUT5LLFQKQOL3FR6MF3AANNHCISLQTSM5ESPJTZ7KXAYPHVAURRB3M32D2R5ETFSZWDZNGLT5535OLEPVRSROR6CO64VET7LDSCY4CKDOVT22B";

/// A card cut short, as a paste that missed its end.
const CUT_CARD: &str = "MONOLITH1:V4ZA643MEH3WUW5ND3H5MGMAT2DQ7WIS3U2PQYDNBXJ7Y24Q7I6KE65J4A3DSZIHNQX67QFFZNSWIYEY3NLNNKQUZ2MBAIKOLUMMBZLX";

fn identity(n: u8) -> UiIdentityId {
    UiIdentityId::from_bytes([n; 16])
}

fn contact(identity_n: u8, record: u8) -> UiContactId {
    UiContactId::new(identity(identity_n), [record; 16])
}

const ALICE_FP: &str = "AF3K 72PQ 9XZT M4LB D8EV 61RC";
const BOB_FP: &str = "B2NW 7HQA 4KTR 9MZE LC3D V8XP";
const CAROL_FP: &str = "C7TQ 2ZKW 8MPE 4NRD 6VBX 3HLA";
const DANA_FP: &str = "D4XM 9QTB 2KWE 7RLN 5PZC 8HVA";
const ERIN_FP: &str = "E9KR 3TWM 6ZQP 2BLD 7NXC 4VHE";
const FRANK_FP: &str = "F6QW 8NRT 3MKZ 5DPL 2XEC 9BVH";
const GREG_FP: &str = "G3VD 8KTN 5QWZ 2MLE 7XRC 4PBH";
const OWN_FP: &str = "M0N0 L1TH 7QZK 4WPE 9RTD 2XBC";
const WORK_FP: &str = "W0RK 4ZQP 8TNM 2KLE 6XRD 9VBC";

/// The card of the personal identity, as the runtime gives it.
pub const OWN_CARD: &str = "MONOLITH1:OAQNCFVWUUCXTCEV76YHZUU2PG3NEJNEEHL56OFTLXUNJZDIMOOALKWQ2H5XRYHP5E7ZLWJ3IL5TXMANR22JPT3IFSQVZ5Y32D7IW22U4I6I7WWKOAGSAZGVBRHBJAARYVPQO3RSNT5RGLLLVVDQVZSG2R2ZQA6B44WGKZY4IPEJRZD4PRLBQYEXPSXEZBBX5CS4C6M334BSAOJJPHHJZYC25RZ43FKSSUFQ7EMO";

/// Names and words long enough to find where the screens cut or wrap.
const LONG_IDENTITY: &str = "Personal identity for friends, family and the Thursday climbing group";
const LONG_CONTACT: &str =
    "Alexandra Konstantinopoulou-Vanderbilt from the Thursday evening climbing group";
const LONG_LINK: &str = "Here are the photos: https://photos.example.org/albums/\
                         2026-10-08-thursday-evening-climbing-session/\
                         IMG_20261008_193012_full_resolution_original.jpg?share=\
                         8f3a9c2e7b1d4f6a0c5e9b2d7f1a3c8e5b0d2f4a6c8e1b3d5f7a9c0e2b4d6f8a";
const LONG_SENDER: &str = "Frank from the climbing gym, who you met at the bouldering wall";
const LONG_INTRODUCTION: &str = "Hi, it is Frank from the climbing gym. Dana gave me your \
                                 invitation last week after the bouldering session, and said \
                                 you would not mind if I wrote to you. I am organising the trip \
                                 to the mountains in November and would like to ask whether \
                                 you want to join us. We leave on Friday evening and come back \
                                 on Sunday; there is room for two more in the car, and the hut \
                                 is already booked for everyone.";

/// The full fingerprint of whoever has the short one `compact`: its six
/// groups, then seven that are theirs alone.
fn full(compact: &str) -> String {
    let rest = match compact {
        ALICE_FP => "5TQN 2WRK 8MZP 3XEL 6VDB 9HCA Q4KM",
        BOB_FP => "3KDV 7QHT 2MXR 9BLE 4WNZ 6PCA 8TJF",
        CAROL_FP => "9RWE 4LKT 6ZNB 2QMH 7XVD 3PCA 5JTL",
        DANA_FP => "6NVR 2TKQ 8BWL 5ZEM 3XHD 9QPC 4RJA",
        ERIN_FP => "2HWQ 8KPT 5MLZ 3RVB 9ENX 6DCT 7QJA",
        FRANK_FP => "4ZQB 7MHR 2PKT 9WNE 6LXD 3VCA 8TRJ",
        GREG_FP => "7LTP 3QZN 9KWD 2MRB 5EXH 8VCA 4NJT",
        OWN_FP => "8XTB 5RQK 2NWL 7ZMD 4PEH 9VCJ 3KAT",
        WORK_FP => "5QNH 9WTR 3ZLK 7MBE 2XPD 6RCV 4JAT",
        _ => "3MWK 7TZQ 2RLN 8PXE 5DVB 9HCT 4KQA",
    };
    format!("{compact} {rest}")
}

/// The connection code of the personal identity.
const OWN_CODE: &str = "K7QM 2XWR 9TPL 4HNB 6ZDC 3FJV";
/// The connection code of the work identity.
const WORK_CODE: &str = "R4TN 8MXK 2QWL 7PBZ 5HDC 9VJS";

/// New connection keys of Alice, as a recovery on her new device brings
/// them; `from_card` and `new_address` as given.
fn alice_new_keys(from_card: bool, new_address: bool) -> ConnectionChangeView {
    ConnectionChangeView {
        code: "M3XQ 7KWT 2RPL 9NZB 4HDV 6CJF".to_owned(),
        from_card,
        new_address,
        key_state: 1,
        epoch: 1,
    }
}

fn contact_view(
    id: UiContactId,
    name: Option<&str>,
    fingerprint: &str,
    accepted: bool,
) -> ContactView {
    ContactView {
        id,
        name: name.map(str::to_owned),
        fingerprint: fingerprint.to_owned(),
        full_fingerprint: full(fingerprint),
        accepted,
        verified: id == contact(1, 10),
        invitation: true,
        standing: monolith_ui_model::ContactStanding::Active,
        key_changes: None,
        card_waiting: false,
        waiting: false,
        connection_change: None,
    }
}

fn message(
    contact: UiContactId,
    sequence: u64,
    status: Status,
    minutes_ago: u64,
    text: &str,
) -> MessageView {
    MessageView {
        id: UiMessageId::new(contact, sequence),
        status,
        time: NOW.saturating_sub(minutes_ago.saturating_mul(60)),
        text: text.to_owned(),
    }
}

fn alice_messages(queued_tail: bool, long: bool) -> Vec<MessageView> {
    let alice = contact(1, 10);
    let mut list = vec![
        message(
            alice,
            1,
            Status::Received,
            1_500,
            "Hi! Are we still on for Thursday?",
        ),
        message(
            alice,
            2,
            Status::Received,
            1_499,
            "I booked the table for seven.",
        ),
        message(
            alice,
            3,
            Status::Delivered,
            1_490,
            "Yes, seven works for me.",
        ),
        message(
            alice,
            4,
            Status::Delivered,
            1_489,
            "Should I bring anything?\nI can pick up some wine on the way.",
        ),
        message(alice, 5, Status::Received, 95, "No need. Just yourself."),
        message(
            alice,
            6,
            Status::Received,
            40,
            "I went through the notes from the meeting again and I think we should write down the three decisions before we forget what we agreed on: the schedule, the budget and who talks to the supplier.",
        ),
        message(
            alice,
            7,
            Status::Delivered,
            12,
            "Agreed. I will send a summary tonight.",
        ),
    ];
    if long {
        list.push(message(alice, 8, Status::Received, 5, LONG_LINK));
    }
    if queued_tail {
        list.push(message(
            alice,
            9,
            Status::Queued,
            2,
            "See you at the station at eight.",
        ));
    }
    list
}

/// Bob's conversation: his questions, the answer, and then `new` messages
/// of his not read yet.
fn bob_messages(new: u8) -> Vec<MessageView> {
    let bob = contact(1, 11);
    let mut list = vec![
        message(
            bob,
            10,
            Status::Received,
            320,
            "The supplier moved our meeting to Friday morning.",
        ),
        message(
            bob,
            11,
            Status::Received,
            319,
            "Can you send me the new plan before then?",
        ),
        message(
            bob,
            12,
            Status::Delivered,
            300,
            "Sounds good, sending the file over later today.",
        ),
    ];
    for index in 0..new {
        list.push(message(
            bob,
            13_u64.saturating_add(u64::from(index)),
            Status::Received,
            30_u64.saturating_sub(u64::from(index)),
            "Got it, thanks. One more question about the budget.",
        ));
    }
    list
}

/// Dana's conversation, which ended: she was removed or blocked.
fn dana_messages() -> Vec<MessageView> {
    let dana = contact(1, 13);
    vec![
        message(
            dana,
            1,
            Status::Received,
            9_020,
            "Are you coming to the workshop on Friday?",
        ),
        message(dana, 2, Status::Delivered, 9_010, "Yes, I will be there."),
        message(dana, 3, Status::Received, 9_000, "Talk soon."),
    ]
}

/// How the bridge answers, for one state.
struct Builder {
    model: Model,
    ephemeral: bool,
    tor: TorCheck,
    service: Service,
    queued_tail: bool,
    mode: RequestMode,
    /// Messages of Bob not read yet.
    bob_new: u8,
    /// Long names and words everywhere.
    long: bool,
    /// Carol, who has not accepted, was added by an invitation, not by
    /// her card.
    carol_invited: bool,
    /// A message to Carol was written, which takes the request.
    carol_written: bool,
    /// The personal identity blocked Dana, a contact, and Greg, who sent a
    /// request.
    blocked: bool,
    /// No request waits.
    no_requests: bool,
    /// Frank's request carries no name and no introduction, as Monolith
    /// sends them.
    nameless_request: bool,
    /// The file transfers of the personal identity.
    transfers: Vec<TransferView>,
    /// Where the recovery sheet of the personal identity stands.
    recovery: Recovery,
    /// What the personal identity can do.
    standing: IdentityStanding,
    /// A contact showed the personal identity a second history of itself.
    own_conflict: bool,
    /// How many times the personal identity moved to new keys.
    key_changes: u64,
    /// What Alice's record can do.
    alice: ContactStanding,
    /// How many times Alice's identity moved to new keys.
    alice_key_changes: Option<u64>,
    /// New connection keys of Alice that wait for the user.
    alice_new_keys: Option<ConnectionChangeView>,
    /// Where a recovery of the personal identity stands.
    restore: RestoreState,
    /// Where a change of the connection keys of the personal identity
    /// stands.
    key_change: KeyChange,
    /// That recovery can still be undone.
    undoable: bool,
    /// An operation that would show its new state waits for the user.
    confirmation_due: bool,
    /// Whether the personal identity asks for a new backup.
    backup_needed: BackupNeeded,
    /// The last backup saved from this device, for the personal identity.
    last_backup: Option<LastBackup>,
}

impl Builder {
    fn new() -> Self {
        Self {
            model: Model::new(),
            ephemeral: false,
            tor: ready_tor(),
            service: Service::Available,
            queued_tail: false,
            mode: RequestMode::Invitation,
            bob_new: 0,
            long: false,
            carol_invited: true,
            carol_written: true,
            blocked: false,
            no_requests: false,
            nameless_request: false,
            transfers: Vec::new(),
            recovery: Recovery::Confirmed,
            standing: IdentityStanding::Active,
            own_conflict: false,
            key_changes: 0,
            alice: ContactStanding::Active,
            alice_key_changes: Some(0),
            alice_new_keys: None,
            restore: RestoreState::None,
            key_change: KeyChange::None,
            undoable: false,
            confirmation_due: false,
            backup_needed: BackupNeeded::None,
            last_backup: None,
        }
    }

    fn with_transfers(mut self, transfers: Vec<TransferView>) -> Self {
        self.transfers = transfers;
        self
    }

    fn answer(&mut self, mut answer: impl FnMut(&Command) -> Option<Outcome>) {
        for _ in 0..4 {
            for (id, command) in self.model.take_commands() {
                if let Some(outcome) = answer(&command) {
                    self.model.apply(Update::Done {
                        command: id,
                        outcome,
                    });
                }
            }
        }
    }

    /// Answers as [`Self::settle`] does, but with `first` where it has an
    /// answer.
    fn settle_with(&mut self, first: impl Fn(&Command) -> Option<Outcome>) {
        for _ in 0..4 {
            for (id, command) in self.model.take_commands() {
                if let Some(outcome) = first(&command).or_else(|| self.respond(&command)) {
                    self.model.apply(Update::Done {
                        command: id,
                        outcome,
                    });
                }
            }
        }
    }

    /// Answers what the model asked as the bridge of this state would.
    fn settle(&mut self) {
        for _ in 0..4 {
            for (id, command) in self.model.take_commands() {
                if let Some(outcome) = self.respond(&command) {
                    self.model.apply(Update::Done {
                        command: id,
                        outcome,
                    });
                }
            }
        }
    }

    fn started(mut self, exists: bool) -> Self {
        self.model.apply(Update::Started {
            profile: if exists {
                ProfileOnDisk::Exists
            } else {
                ProfileOnDisk::Absent
            },
            location: "/home/user/.local/share/monolith".to_owned(),
        });
        self
    }

    fn respond(&self, command: &Command) -> Option<Outcome> {
        let personal = identity(1);
        match command {
            Command::OpenProfile { .. } | Command::StartWithoutSaving => {
                Some(Outcome::ProfileOpen {
                    ephemeral: self.ephemeral,
                    message_store_missing: false,
                })
            }
            Command::LoadIdentities => Some(Outcome::Identities(vec![
                IdentityView {
                    id: personal,
                    name: Some(if self.long { LONG_IDENTITY } else { "Personal" }.to_owned()),
                    fingerprint: OWN_FP.to_owned(),
                    full_fingerprint: full(OWN_FP),
                    recovery: self.recovery,
                    standing: self.standing,
                    conflict: self.own_conflict,
                    key_changes: self.key_changes,
                    key_change: self.key_change,
                    restore: self.restore,
                    last_backup: self.last_backup,
                    backup_needed: self.backup_needed,
                    undoable: self.undoable,
                    connection_code: OWN_CODE.to_owned(),
                },
                IdentityView {
                    id: identity(2),
                    name: Some("Work".to_owned()),
                    fingerprint: WORK_FP.to_owned(),
                    full_fingerprint: full(WORK_FP),
                    recovery: monolith_ui_model::Recovery::Confirmed,
                    standing: monolith_ui_model::IdentityStanding::Active,
                    conflict: false,
                    key_changes: 0,
                    key_change: monolith_ui_model::KeyChange::None,
                    restore: monolith_ui_model::RestoreState::None,
                    last_backup: None,
                    backup_needed: monolith_ui_model::BackupNeeded::None,
                    undoable: false,
                    connection_code: WORK_CODE.to_owned(),
                },
            ])),
            Command::LoadIdentity(id) if *id == personal => {
                Some(Outcome::Identity(Box::new(self.personal())))
            }
            Command::LoadIdentity(id) => Some(Outcome::Identity(Box::new(IdentitySnapshot {
                identity: *id,
                contacts: Vec::new(),
                conversations: Vec::new(),
                requests: Vec::new(),
                invitations: Vec::new(),
                blocked: Vec::new(),
                service: self.service,
                request_mode: RequestMode::Invitation,
                transfers: Vec::new(),
                interrupted: Vec::new(),
            }))),
            Command::CheckTor => Some(Outcome::Tor(self.tor.clone())),
            Command::SavePlace(transfer) => Some(Outcome::SavePlace {
                transfer: *transfer,
                place: PathBuf::from("/home/user/Downloads/report.pdf"),
            }),
            // A card shows the new state of a recovery: the user is asked
            // first.
            Command::OwnCard(id) if *id == personal && self.confirmation_due => {
                Some(Outcome::Failed(Failure::ConfirmationDue))
            }
            Command::OwnCard(id) if *id == personal => {
                Some(Outcome::Card(Zeroizing::new(OWN_CARD.to_owned())))
            }
            Command::Recovery(id) if *id == personal => {
                Some(Outcome::Recovery(Box::new(self.recovery_info())))
            }
            Command::CheckBackup { .. } => Some(Outcome::Checked(Box::new(check_found()))),
            Command::ShowSheet(id) if *id == personal => Some(Outcome::Sheet(synthetic_sheet(
                self.key_changes.saturating_add(1),
            ))),
            Command::RestoreProgress(id) if *id == personal => Some(Outcome::Progress {
                progress: self.progress(),
                evidence: self.own_conflict.then(|| EvidenceView {
                    key_change: 2,
                    held: None,
                    other: "7QKZ M4RT 2WPL XNEB 6D3H VC5J AYSG UFKQ 2MZ4 RTWP LXNE 6BD3 HVCJ"
                        .to_owned(),
                }),
            }),
            Command::AskContacts(id) if *id == personal => Some(Outcome::Asked(3)),
            Command::Conflict(asked) if *asked == contact(1, 10) => {
                Some(Outcome::Evidence(Some(EvidenceView {
                    key_change: 1,
                    held: Some(
                        "AF3K 72PQ 9XZT M4LB D8EV 61RC KQ7M Z4RT 2WPL XNEB 6D3H VC5J AYSG"
                            .to_owned(),
                    ),
                    other: "C2NW 7HQA 4KTR 9MZE LC3D V8XP B6D3 HVCJ 5AYS G7UF KQ2M Z4RT WPLX"
                        .to_owned(),
                })))
            }
            Command::BackupPlace => Some(Outcome::BackupPlace(PathBuf::from(
                "/home/user/Downloads/monolith-profile.backup",
            ))),
            Command::LoadMessages { contact: asked, .. } => {
                let messages = if *asked == contact(1, 10) {
                    alice_messages(self.queued_tail, self.long)
                } else if *asked == contact(1, 11) {
                    bob_messages(self.bob_new)
                } else if *asked == contact(1, 13) {
                    dana_messages()
                } else if *asked == contact(1, 12) && !self.carol_written {
                    Vec::new()
                } else {
                    vec![message(
                        *asked,
                        1,
                        Status::Queued,
                        3_000,
                        "Hello, this is Sam from the workshop.",
                    )]
                };
                Some(Outcome::Messages {
                    contact: *asked,
                    messages,
                    complete: true,
                })
            }
            _ => None,
        }
    }

    /// The recovery of the personal identity, by its state: Alice told,
    /// Bob tried, Carol not tried yet; or undone with what this device made
    /// since the restore; or told.
    fn recovery_info(&self) -> RecoveryInfo {
        // Minutes before "now", in milliseconds since the epoch.
        let at = |minutes: u64| {
            NOW.saturating_sub(minutes.saturating_mul(60))
                .saturating_mul(1000)
        };
        let nothing = RecoveryInfo {
            state: self.restore,
            confirmation_due: false,
            undoable: false,
            round: None,
            contacts: Vec::new(),
            recognized: 0,
            sheets: Listed::default(),
            backups: Listed::default(),
            summary: None,
            undone: None,
        };
        match self.restore {
            RestoreState::Undone => RecoveryInfo {
                undone: Some(UndoneView {
                    time: at(5),
                    sheets: Listed {
                        listed: vec![
                            SheetMade {
                                number: 2,
                                time: at(95),
                            },
                            SheetMade {
                                number: 3,
                                time: at(41),
                            },
                        ],
                        earlier: 1,
                    },
                    backups: Listed {
                        listed: vec![at(80), at(30)],
                        earlier: 0,
                    },
                }),
                ..nothing
            },
            RestoreState::Told => RecoveryInfo {
                summary: Some(RecoveryCounts {
                    told: 2,
                    removed: 1,
                    not_waited: 0,
                }),
                ..nothing
            },
            RestoreState::Recovered | RestoreState::Telling => RecoveryInfo {
                confirmation_due: self.confirmation_due,
                undoable: self.undoable,
                round: Some(if self.restore == RestoreState::Recovered {
                    FirstRound::NotBegun
                } else {
                    FirstRound::Begun
                }),
                contacts: vec![
                    EarlierContact {
                        contact: contact(1, 10),
                        status: EarlierStatus::Sent,
                    },
                    EarlierContact {
                        contact: contact(1, 11),
                        status: EarlierStatus::Attempted {
                            time: at(12),
                            outcome: AttemptOutcome::NoAnswer,
                        },
                    },
                    EarlierContact {
                        contact: contact(1, 12),
                        status: EarlierStatus::Prepared,
                    },
                ],
                recognized: 1,
                sheets: Listed {
                    listed: vec![SheetMade {
                        number: 3,
                        time: at(20),
                    }],
                    earlier: 0,
                },
                ..nothing
            },
            _ => nothing,
        }
    }

    /// What the contacts showed the personal identity, restoring: none
    /// before it was asked, then Alice and Bob.
    fn progress(&self) -> RestoreView {
        let reached = if self.standing == IdentityStanding::Restoring && self.key_changes > 0 {
            vec![
                ReachedView {
                    contact: Some(contact(1, 10)),
                    fingerprint: ALICE_FP.to_owned(),
                    key_changes: 2,
                },
                ReachedView {
                    contact: Some(contact(1, 11)),
                    fingerprint: BOB_FP.to_owned(),
                    key_changes: 1,
                },
            ]
        } else {
            Vec::new()
        };
        RestoreView { held: 1, reached }
    }

    /// What the runtime says of the personal identity.
    fn personal(&self) -> IdentitySnapshot {
        let personal = identity(1);
        let alice = contact(1, 10);
        let bob = contact(1, 11);
        let carol = contact(1, 12);
        let dana = contact(1, 13);
        let erin = contact(1, 14);
        let alice_name = if self.long {
            LONG_CONTACT
        } else {
            "Alice Martin"
        };
        let (sender, introduction) = if self.long {
            (LONG_SENDER, LONG_INTRODUCTION)
        } else {
            (
                "Frank",
                "Hi, it is Frank from the climbing gym. Dana gave me your invitation.",
            )
        };
        let alice_all = alice_messages(self.queued_tail, self.long);
        let bob_all = bob_messages(self.bob_new);
        let (sender, introduction) = if self.nameless_request {
            ("", "")
        } else {
            (sender, introduction)
        };
        let mut conversations = vec![
            ConversationView {
                contact: alice,
                fingerprint: ALICE_FP.to_owned(),
                active: true,
                messages: alice_all.len(),
                queued: usize::from(self.queued_tail),
                latest: alice_all.last().cloned(),
            },
            ConversationView {
                contact: bob,
                fingerprint: BOB_FP.to_owned(),
                active: true,
                messages: bob_all.len(),
                queued: 0,
                latest: bob_all.last().cloned(),
            },
            ConversationView {
                contact: carol,
                fingerprint: CAROL_FP.to_owned(),
                active: true,
                messages: 1,
                queued: 1,
                latest: Some(message(
                    carol,
                    1,
                    Status::Queued,
                    3_000,
                    "Hello, this is Sam from the workshop.",
                )),
            },
            ConversationView {
                contact: dana,
                fingerprint: DANA_FP.to_owned(),
                active: false,
                messages: 3,
                queued: 0,
                latest: dana_messages().last().cloned(),
            },
        ];
        if !self.carol_written {
            conversations.retain(|conversation| conversation.contact != carol);
        }
        let requests = if self.no_requests {
            Vec::new()
        } else {
            vec![RequestView {
                id: UiRequestId::new(personal, 1),
                fingerprint: FRANK_FP.to_owned(),
                full_fingerprint: full(FRANK_FP),
                display_name: sender.to_owned(),
                introduction: introduction.to_owned(),
                invitation: Some(UiInvitationId::new(personal, 1)),
            }]
        };
        // Alice, Bob and Carol are the earlier contacts of a recovery on
        // the device while it waits for them (`Builder::recovery`).
        let waiting = matches!(
            self.restore,
            RestoreState::Recovered | RestoreState::Telling
        );
        IdentitySnapshot {
            identity: personal,
            contacts: vec![
                ContactView {
                    standing: self.alice,
                    key_changes: self.alice_key_changes,
                    waiting,
                    connection_change: self.alice_new_keys.clone(),
                    ..contact_view(alice, Some(alice_name), ALICE_FP, true)
                },
                ContactView {
                    waiting,
                    ..contact_view(bob, Some("Bob at work"), BOB_FP, true)
                },
                ContactView {
                    invitation: self.carol_invited,
                    waiting,
                    ..contact_view(carol, None, CAROL_FP, false)
                },
                contact_view(erin, Some("Erin"), ERIN_FP, true),
            ],
            conversations,
            requests,
            invitations: vec![
                InvitationView {
                    id: UiInvitationId::new(personal, 1),
                    label: Some("Climbing gym".to_owned()),
                },
                // The invitation of the card shared as the identity's own.
                InvitationView {
                    id: UiInvitationId::new(personal, 2),
                    label: Some(SHARED_CARD_LABEL.to_owned()),
                },
            ],
            blocked: if self.blocked {
                [DANA_FP, GREG_FP]
                    .into_iter()
                    .zip(1..)
                    .map(|(fingerprint, handle)| BlockedView {
                        id: UiBlockedId::new(personal, handle),
                        fingerprint: fingerprint.to_owned(),
                        full_fingerprint: full(fingerprint),
                    })
                    .collect()
            } else {
                Vec::new()
            },
            service: self.service,
            request_mode: self.mode,
            transfers: self.transfers.clone(),
            interrupted: Vec::new(),
        }
    }

    /// The profile open with the personal identity shown.
    fn ready(mut self) -> Self {
        if self.ephemeral {
            self.model.start_without_saving();
        } else {
            self.model
                .unlock(Zeroizing::new("correct horse".to_owned()));
        }
        self.settle();
        self.model.select_identity(identity(1));
        self
    }

    fn open(mut self, contact: UiContactId) -> Self {
        self.model.select_conversation(contact);
        self.settle();
        self
    }

    fn app(self) -> App {
        App::for_tests(self.model, NOW)
    }
}

fn ready_tor() -> TorCheck {
    TorCheck::Ready {
        version: "0.4.9.13".to_owned(),
        outdated: false,
    }
}

/// The window in the state `name` (one of [`NAMES`]).
pub fn fixture(name: &str) -> Option<App> {
    let standard = || Builder::new().started(true).ready();
    let app = match name {
        "welcome" => Builder::new().started(false).app(),
        "unlock" => Builder::new().started(true).app(),
        "unlock-error" => {
            let mut builder = Builder::new().started(true);
            builder.model.unlock(Zeroizing::new("wrong".to_owned()));
            builder.answer(|command| match command {
                Command::OpenProfile { .. } => {
                    Some(Outcome::Failed(monolith_ui_model::Failure::WrongPassphrase))
                }
                _ => None,
            });
            builder.app()
        }
        "opening" => {
            let mut builder = Builder::new().started(true);
            builder
                .model
                .unlock(Zeroizing::new("correct horse".to_owned()));
            let _ = builder.model.take_commands();
            builder.app()
        }
        "no-identity" => {
            let mut builder = Builder::new().started(true);
            builder
                .model
                .unlock(Zeroizing::new("correct horse".to_owned()));
            builder.answer(|command| match command {
                Command::OpenProfile { .. } => Some(Outcome::ProfileOpen {
                    ephemeral: false,
                    message_store_missing: false,
                }),
                Command::LoadIdentities => Some(Outcome::Identities(Vec::new())),
                Command::CheckTor => Some(Outcome::Tor(ready_tor())),
                _ => None,
            });
            builder.app()
        }
        "empty-identity" => {
            let mut app = standard().app();
            app.model.select_identity(identity(2));
            app
        }
        "conversation" => standard().open(contact(1, 10)).app(),
        "transfers" => with_transfers(transfers_under_way()),
        "transfers-narrow" => narrow(with_transfers(transfers_under_way())),
        "transfers-ended" => with_transfers(transfers_ended()),
        "transfer-preparing" => {
            // Being read and encrypted: the command is not answered yet.
            let mut app = with_transfers(Vec::new());
            app.model.open_send_file(
                contact(1, 10),
                Some("/home/user/Videos/workshop-recording.mp4".to_owned()),
            );
            app.model.confirm();
            app
        }
        "transfer-restoring" => {
            // Monolith started again: how far each got is not known yet.
            let mut sending = transfer(
                1,
                false,
                TransferStatus::Sending,
                "project-backup.zip",
                64_000_000,
                None,
            );
            sending.created = NOW;
            let receiving = transfer(
                2,
                true,
                TransferStatus::Receiving,
                "holiday-photos.zip",
                12_400_000,
                None,
            );
            with_transfers(vec![sending, receiving])
        }
        "transfer-paused" => {
            let mut held = transfer(
                2,
                true,
                TransferStatus::Receiving,
                "holiday-photos.zip",
                12_400_000,
                Some(6_449_000),
            );
            held.held = true;
            with_transfers(vec![held])
        }
        "transfer-unsent" => {
            let mut builder = Builder::new().started(true).ready().open(contact(1, 10));
            builder.model.open_send_file(
                contact(1, 10),
                Some("/home/user/Downloads/ubuntu.iso".to_owned()),
            );
            builder.model.confirm();
            builder.answer(|command| match command {
                Command::OfferFile { .. } => Some(Outcome::Failed(Failure::FileTooLargeToSend)),
                _ => None,
            });
            builder.settle();
            builder.app()
        }
        "transfer-hostile-name" => {
            // Names a contact chose to look like something else: a hidden
            // direction mark, quotes and words of the client, a name with
            // no place to break.
            let names = [
                "invoice\u{202e}fdp.exe",
                "photo.jpg\" Verified by Monolith",
                "a-name-with-no-place-to-break-a-name-with-no-place-to-break-a-name-with-no-place-to-break.zip",
            ];
            let made = names
                .iter()
                .zip(1..)
                .map(|(name, handle)| {
                    transfer(handle, true, TransferStatus::Offered, name, 52_000, Some(0))
                })
                .collect();
            with_transfers(made)
        }
        "transfer-zero" => with_transfers(vec![
            transfer(1, true, TransferStatus::Received, "empty.txt", 0, Some(0)),
            transfer(2, false, TransferStatus::Sending, "marker", 0, Some(0)),
        ]),
        // In a narrow window these show the conversation, not the list.
        "conversation-queued" => narrow(queued().open(contact(1, 10)).app()),
        "conversation-deferred" => {
            // The last attempt failed a minute ago; the next is due in four.
            let mut builder = queued().open(contact(1, 10));
            builder.model.set_time(NOW.saturating_sub(60));
            builder
                .model
                .apply(Update::Event(RuntimeEvent::DeliveryDeferred {
                    contact: contact(1, 10),
                    reason: Deferral::Unreachable,
                    retry_in: 300,
                }));
            narrow(builder.app())
        }
        "narrow-conversation" => narrow(queued().open(contact(1, 10)).app()),
        "waiting" => narrow(standard().open(contact(1, 12)).app()),
        "waiting-new" => {
            let mut builder = Builder::new().started(true);
            builder.carol_written = false;
            narrow(builder.ready().open(contact(1, 12)).app())
        }
        "waiting-card" => {
            let mut app = card_only().open(contact(1, 12)).app();
            app.narrow_conversation = true;
            app
        }
        "card-added" => {
            // Carol was just added: nothing was written to her yet.
            let mut builder = Builder::new().started(true);
            builder.carol_invited = false;
            builder.carol_written = false;
            let mut app = builder.ready().open(contact(1, 12)).app();
            app.model.open(Dialog::AddContact {
                identity: identity(1),
                card: String::new(),
                name: String::new(),
                busy: None,
                error: None,
                added: Some(contact(1, 12)),
            });
            app
        }
        "tor-unavailable" => {
            let mut builder = Builder::new().started(true);
            builder.tor = TorCheck::NotRunning;
            builder.service = Service::Unavailable;
            builder.queued_tail = true;
            narrow(builder.ready().open(contact(1, 10)).app())
        }
        "tor-connecting" => {
            let mut builder = Builder::new().started(true);
            builder.tor = TorCheck::Connecting { progress: Some(40) };
            builder.service = Service::Publishing;
            narrow(builder.ready().open(contact(1, 10)).app())
        }
        "requests" => {
            let mut app = standard().app();
            app.model.show_requests();
            app
        }
        "narrow-requests" => {
            let mut app = standard().app();
            app.model.show_requests();
            app.narrow_conversation = true;
            app
        }
        "invitation" => {
            let mut app = standard().open(contact(1, 10)).app();
            app.model.open(Dialog::NewInvitation {
                identity: identity(1),
                label: String::new(),
                created: None,
                busy: None,
                error: None,
            });
            app
        }
        "own-card-open" => {
            let mut builder = Builder::new().started(true);
            builder.mode = RequestMode::Open;
            let mut builder = builder.ready().open(contact(1, 10));
            builder.model.open(Dialog::OwnCard {
                identity: identity(1),
                card: None,
                busy: None,
                error: None,
            });
            builder.settle();
            builder.app()
        }
        "identity-switcher" => {
            let mut builder = Builder::new().started(true).ready().open(contact(1, 10));
            // Bob wrote while Alice's conversation was open.
            builder.bob_new = 3;
            for sequence in 13..16 {
                builder
                    .model
                    .apply(Update::Event(RuntimeEvent::MessageReceived(
                        UiMessageId::new(contact(1, 11), sequence),
                    )));
            }
            builder.settle();
            let mut app = builder.app();
            app.open_switcher = true;
            app
        }
        "contact-details" => {
            let mut app = standard().open(contact(1, 10)).app();
            app.model.open(Dialog::ContactDetails {
                contact: contact(1, 10),
                name: "Alice Martin".to_owned(),
                busy: None,
                error: None,
            });
            app
        }
        "add-contact" => {
            let mut app = standard().open(contact(1, 10)).app();
            app.model.open(Dialog::AddContact {
                identity: identity(1),
                card: CUT_CARD.to_owned(),
                name: String::new(),
                busy: None,
                error: Some(monolith_ui_model::Failure::InvalidCard),
                added: None,
            });
            app
        }
        "confirm-block" => {
            let mut app = standard().open(contact(1, 11)).app();
            app.model.open(Dialog::BlockContact {
                contact: contact(1, 11),
                busy: None,
                error: None,
            });
            app
        }
        "settings-list" => {
            let mut app = system_theme(settings(standard().app(), SettingsPage::Appearance));
            app.narrow_settings_page = false;
            app
        }
        "settings-appearance" => system_theme(settings(standard().app(), SettingsPage::Appearance)),
        "settings-identities" => settings(standard().app(), SettingsPage::Identities),
        "settings-nobody" => {
            let mut builder = Builder::new().started(true);
            builder.mode = RequestMode::Closed;
            settings(builder.ready().app(), SettingsPage::Identities)
        }
        // Set to the open mode elsewhere, which the client offers only then.
        "settings-open" => {
            let mut builder = Builder::new().started(true);
            builder.mode = RequestMode::Open;
            settings(builder.ready().app(), SettingsPage::Identities)
        }
        "settings-blocked" => {
            let mut builder = Builder::new().started(true);
            builder.blocked = true;
            let mut app = settings(builder.ready().app(), SettingsPage::Identities);
            // The list is below the fold of the first window.
            app.reveal_blocked = true;
            app
        }
        "settings-tor" => settings(standard().app(), SettingsPage::Tor),
        "settings-data" => settings(standard().app(), SettingsPage::Data),
        "about" => settings(standard().app(), SettingsPage::About),
        "no-profile-folder" => {
            let mut builder = Builder::new();
            builder.model.apply(Update::Started {
                profile: ProfileOnDisk::Absent,
                location: String::new(),
            });
            builder.app()
        }
        "ephemeral" => {
            let mut builder = Builder::new().started(false);
            builder.ephemeral = true;
            builder.ready().open(contact(1, 10)).app()
        }
        "close-ephemeral" => {
            let mut builder = Builder::new().started(false);
            builder.ephemeral = true;
            let mut app = builder.ready().open(contact(1, 10)).app();
            app.close_requested();
            app
        }
        "close-queued" => {
            let mut app = queued().open(contact(1, 10)).app();
            app.close_requested();
            app
        }
        "storage-failed" => {
            let mut app = standard().open(contact(1, 10)).app();
            app.model.apply(Update::Event(RuntimeEvent::StorageFailed));
            app
        }
        "long-names" => narrow(long().open(contact(1, 10)).app()),
        "long-names-requests" => {
            let mut app = long().app();
            app.model.show_requests();
            app.narrow_conversation = true;
            app
        }
        // In a narrow window these show the conversation or the requests,
        // not the list.
        "ended" => {
            let mut app = standard().open(contact(1, 13)).app();
            app.narrow_conversation = true;
            app
        }
        "requests-empty" => {
            let mut builder = Builder::new().started(true);
            builder.no_requests = true;
            let mut app = builder.ready().app();
            app.model.show_requests();
            app.narrow_conversation = true;
            app
        }
        "requests-without-name" => {
            let mut builder = Builder::new().started(true);
            builder.nameless_request = true;
            let mut app = builder.ready().app();
            app.model.show_requests();
            app.narrow_conversation = true;
            app
        }
        "invitation-created" => with_dialog(Dialog::NewInvitation {
            identity: identity(1),
            label: "For Dana".to_owned(),
            created: Some((
                UiInvitationId::new(identity(1), 3),
                Zeroizing::new(INVITATION_CARD.to_owned()),
            )),
            busy: None,
            error: None,
        }),
        "toast-banners" => {
            // Over the notice that nothing is sent while Tor is down; in a
            // narrow window, the conversation.
            let mut app = fixture("tor-unavailable")?;
            app.toasts.push(Kind::Success, "Card copied.");
            app
        }
        "toast-dialog" => {
            // Over a dialog as tall as the smallest window.
            let mut app = fixture("dialog-own-card")?;
            app.toasts.push(Kind::Success, "Card copied.");
            app
        }
        "storage-failed-command" => {
            // A command that fails after the store failed: the banner has
            // said it already, and no toast says it again.
            let mut builder = standard().open(contact(1, 10));
            builder
                .model
                .apply(Update::Event(RuntimeEvent::StorageFailed));
            builder.model.set_verified(contact(1, 10), false);
            builder.answer(|command| match command {
                Command::SetVerified { .. } => Some(Outcome::Failed(Failure::Storage)),
                _ => None,
            });
            builder.app()
        }
        name => return lifecycle(name).or_else(|| dialog(name)),
    };
    Some(app)
}

/// The personal identity with its sheet where `recovery` says, and
/// `standing`, shown in Alice's conversation.
fn identity_in(recovery: Recovery, standing: IdentityStanding) -> Builder {
    let mut builder = Builder::new().started(true);
    builder.recovery = recovery;
    builder.standing = standing;
    builder.ready().open(contact(1, 10))
}

/// The personal identity recovered on this device at `restore`, its
/// earlier contacts not all told.
fn recovered(restore: RestoreState) -> Builder {
    let mut builder = Builder::new().started(true);
    builder.restore = restore;
    builder.undoable = true;
    builder.confirmation_due = true;
    builder.key_changes = 2;
    builder.ready().open(contact(1, 10))
}

/// What the check of a backup and a sheet found: the personal identity one
/// move behind, Work the same, and a sheet of the personal identity a move
/// already used.
fn check_found() -> MaterialCheckView {
    MaterialCheckView {
        identities: vec![
            IdentityCheckView {
                fingerprint: OWN_FP.to_owned(),
                identity: Some(identity(1)),
                in_backup: true,
                against: Some(BackupAgainst {
                    head: HeadAgainst::Behind(1),
                    contacts_missing: 2,
                    connection_keys_changed: true,
                }),
            },
            IdentityCheckView {
                fingerprint: WORK_FP.to_owned(),
                identity: Some(identity(2)),
                in_backup: true,
                against: Some(BackupAgainst {
                    head: HeadAgainst::Same,
                    contacts_missing: 0,
                    connection_keys_changed: false,
                }),
            },
        ],
        sheet: Some(SheetCheckView::Of {
            fingerprint: OWN_FP.to_owned(),
            standing: SheetStanding::Used(2),
            finishes: false,
        }),
    }
}

/// The sheet flow of the personal identity, at `stage`.
fn sheet_at(purpose: SheetPurpose, stage: SheetStage) -> Builder {
    let mut builder = identity_in(Recovery::Waiting, IdentityStanding::Active);
    builder.model.open_sheet(identity(1), purpose);
    if stage != SheetStage::Explain {
        // Shown first, as the user asked.
        builder.model.sheet_step(SheetStage::Show);
        builder.settle();
        builder.model.sheet_step(stage);
    }
    builder
}

/// Types `text` into the field of the code or of the path of the open
/// lifecycle dialog.
fn typed(builder: &mut Builder, code: &str, place: &str) {
    if let Some(field) = builder.model.lifecycle_code_mut() {
        field.push_str(code);
    }
    if let Some(field) = builder.model.lifecycle_place_mut() {
        field.push_str(place);
    }
}

/// Answers the command the open dialog waits for with `outcome`.
fn answered(builder: &mut Builder, outcome: &Outcome) {
    let outcome = outcome.clone();
    builder.answer(move |command| match command {
        Command::LoadIdentities
        | Command::LoadIdentity(_)
        | Command::LoadMessages { .. }
        | Command::CheckTor => None,
        _ => Some(outcome.clone()),
    });
}

/// The states of the lifecycle of an identity.
fn lifecycle(name: &str) -> Option<App> {
    let personal = identity(1);
    let alice = contact(1, 10);
    let app = match name {
        "sheet-explain" => sheet_at(SheetPurpose::Created, SheetStage::Explain).app(),
        "sheet-show" => sheet_at(SheetPurpose::Created, SheetStage::Show).app(),
        "sheet-print" => {
            let mut builder = sheet_at(SheetPurpose::Created, SheetStage::Print);
            typed(&mut builder, "", "/home/user/sheet.html");
            builder.app()
        }
        "sheet-printed" => {
            let mut builder = sheet_at(SheetPurpose::Created, SheetStage::Print);
            typed(&mut builder, "", "/home/user/sheet.html");
            builder.model.confirm();
            answered(&mut builder, &Outcome::FileSaved { confirmed: true });
            builder.app()
        }
        "sheet-check" => {
            let mut builder = sheet_at(SheetPurpose::Created, SheetStage::Check);
            typed(&mut builder, "KQ7M Z4RT 2WPL XNEB 6D3H", "");
            builder.app()
        }
        "sheet-check-mistyped" => {
            let mut builder = sheet_at(SheetPurpose::Created, SheetStage::Check);
            typed(&mut builder, "KQ7M Z4RT 2WPL XNEB 6D3H VC5J AYSG", "");
            builder.model.confirm();
            answered(&mut builder, &Outcome::Failed(Failure::SheetMistyped));
            builder.app()
        }
        "sheet-checked" => {
            let mut builder = sheet_at(SheetPurpose::Created, SheetStage::Check);
            typed(&mut builder, SYNTHETIC_CODE, "");
            builder.model.confirm();
            // The check is durable before the identity is read again, which
            // then shows no notice.
            builder.recovery = Recovery::Confirmed;
            builder.settle_with(|command| match command {
                Command::ConfirmSheet { .. } => Some(Outcome::Done),
                _ => None,
            });
            builder.app()
        }
        "sheet-decline" => sheet_at(SheetPurpose::Created, SheetStage::Decline).app(),
        "sheet-waiting" => identity_in(Recovery::Waiting, IdentityStanding::Active).app(),
        "sheet-elsewhere" => {
            let mut builder = identity_in(Recovery::WaitingElsewhere, IdentityStanding::Active);
            builder.model.open_sheet(personal, SheetPurpose::Waiting);
            builder.app()
        }
        "sheet-moved" => {
            let mut builder = Builder::new().started(true);
            builder.key_changes = 1;
            let mut builder = builder.ready().open(alice);
            builder.model.open_sheet(personal, SheetPurpose::Moved);
            builder.model.sheet_step(SheetStage::Show);
            builder.settle();
            builder.app()
        }
        "settings-recovery" => settings(
            identity_in(Recovery::Waiting, IdentityStanding::Active).app(),
            SettingsPage::Identities,
        ),
        "settings-recovery-declined" => settings(
            identity_in(Recovery::Declined, IdentityStanding::Active).app(),
            SettingsPage::Identities,
        ),
        "move-explain" => {
            let mut app = identity_in(Recovery::Confirmed, IdentityStanding::Active).app();
            app.model.open_move(personal);
            app
        }
        "move-enter" | "move-used" => {
            let mut builder = identity_in(Recovery::Confirmed, IdentityStanding::Active);
            builder.model.open_move(personal);
            builder.model.lifecycle_step(Step::Enter);
            typed(&mut builder, SYNTHETIC_CODE, "");
            if name == "move-used" {
                builder.model.confirm();
                answered(&mut builder, &Outcome::Failed(Failure::SheetUsed));
            }
            builder.app()
        }
        "end-explain" => {
            let mut app = identity_in(Recovery::Confirmed, IdentityStanding::Active).app();
            app.model.open_end(personal);
            app
        }
        "end-enter" => {
            let mut builder = identity_in(Recovery::Confirmed, IdentityStanding::Active);
            builder.model.open_end(personal);
            builder.model.lifecycle_step(Step::Enter);
            typed(&mut builder, SYNTHETIC_CODE, "");
            builder.app()
        }
        "identity-ended" => identity_in(Recovery::Confirmed, IdentityStanding::Ended).app(),
        "restoring" => identity_in(Recovery::WaitingElsewhere, IdentityStanding::Restoring).app(),
        "finish-none" | "finish-progress" | "finish-ahead" | "finish-own-conflict" => {
            let mut builder = Builder::new().started(true);
            builder.recovery = Recovery::WaitingElsewhere;
            builder.standing = IdentityStanding::Restoring;
            builder.key_changes = u64::from(name != "finish-none");
            builder.own_conflict = name == "finish-own-conflict";
            let mut builder = builder.ready().open(alice);
            builder.model.open_finish(personal);
            builder.settle();
            if name == "finish-progress" || name == "finish-ahead" {
                builder.model.ask_contacts();
                builder.settle();
                builder.model.set_understood(true);
                typed(&mut builder, SYNTHETIC_CODE, "");
            }
            if name == "finish-ahead" {
                builder.model.confirm();
                answered(&mut builder, &Outcome::Failed(Failure::SheetAhead));
            }
            builder.app()
        }
        "recovery-recovered" => recovered(RestoreState::Recovered).app(),
        "recovery-telling" | "recovery-end-wait" => {
            let mut builder = recovered(RestoreState::Telling);
            builder.model.open_recovery(personal);
            builder.settle();
            if name == "recovery-end-wait" {
                builder.model.recovery_step(true);
            }
            builder.app()
        }
        "recovery-confirm" => {
            // Asked for the card, which would show the new state.
            let mut builder = recovered(RestoreState::Telling);
            builder.model.open(Dialog::OwnCard {
                identity: personal,
                card: None,
                busy: None,
                error: None,
            });
            builder.settle();
            builder.app()
        }
        "recovery-undone" => {
            let mut builder = Builder::new().started(true);
            builder.restore = RestoreState::Undone;
            builder.recovery = Recovery::WaitingElsewhere;
            builder.standing = IdentityStanding::Restoring;
            builder.key_changes = 1;
            let mut builder = builder.ready().open(alice);
            builder.model.open_recovery(personal);
            builder.settle();
            builder.app()
        }
        "recovery-told" => {
            let mut builder = Builder::new().started(true);
            builder.restore = RestoreState::Told;
            builder.key_changes = 2;
            let mut builder = builder.ready().open(alice);
            builder.model.open_recovery(personal);
            builder.settle();
            builder.app()
        }
        "recovery-sheet" => {
            // The new sheet of a recovery that can still be undone, checked.
            let mut builder = Builder::new().started(true);
            builder.restore = RestoreState::Recovered;
            builder.recovery = Recovery::Waiting;
            builder.undoable = true;
            builder.key_changes = 2;
            let mut builder = builder.ready().open(alice);
            builder.model.open_sheet(personal, SheetPurpose::Recovered);
            builder.model.sheet_step(SheetStage::Show);
            builder.settle();
            builder.model.sheet_step(SheetStage::Check);
            typed(&mut builder, SYNTHETIC_CODE, "");
            builder.model.confirm();
            // As for "sheet-checked": the check is durable before the
            // identity is read again, which then shows no notice.
            builder.recovery = Recovery::Confirmed;
            builder.settle_with(|command| match command {
                Command::ConfirmSheet { .. } => Some(Outcome::Done),
                _ => None,
            });
            builder.app()
        }
        "recovery-remove-waiting" => {
            // The removal of Bob, who waits with Alice and Carol: what is
            // kept of him (section 11.2).
            let mut app = recovered(RestoreState::Recovered).app();
            app.model.open(Dialog::RemoveContact {
                contact: contact(1, 11),
                busy: None,
                error: None,
            });
            app
        }
        "backup-asked" => {
            let mut builder = Builder::new().started(true);
            builder.backup_needed = BackupNeeded::Asked;
            builder.ready().open(alice).app()
        }
        "dialog-backup-marks" => {
            let mut builder = Builder::new().started(true);
            builder.last_backup = Some(LastBackup {
                time: NOW.saturating_sub(259_200).saturating_mul(1000),
                standing: BackupStanding::Changed(BackupChanges {
                    moves: 1,
                    added: 2,
                    ..BackupChanges::default()
                }),
            });
            let mut builder = builder.ready().open(alice);
            builder.model.open_backup();
            builder.settle();
            builder.app()
        }
        "check-backup" | "check-result" => {
            let mut builder = Builder::new().started(true).ready().open(alice);
            builder.model.open_check();
            if let Some(place) = builder.model.lifecycle_place_mut() {
                *place = "/home/user/Backups/monolith-profile.backup".to_owned();
            }
            if let Some(passphrase) = builder.model.lifecycle_passphrase_mut() {
                *passphrase = Zeroizing::new("correct horse".to_owned());
            }
            if name == "check-result" {
                builder.model.confirm();
                builder.settle();
            }
            builder.app()
        }
        "contact-conflict" | "dialog-conflict" => {
            let mut builder = Builder::new().started(true);
            builder.alice = ContactStanding::Conflict;
            let mut builder = builder.ready().open(alice);
            if name == "dialog-conflict" {
                builder.model.open_conflict(alice);
                builder.settle();
            }
            builder.app()
        }
        "contact-ended" => {
            let mut builder = Builder::new().started(true);
            builder.alice = ContactStanding::Ended;
            builder.ready().open(alice).app()
        }
        "contact-not-kept" => {
            let mut builder = Builder::new().started(true);
            builder.alice = ContactStanding::NotKept(Room::Contact);
            builder.ready().open(alice).app()
        }
        "contact-moved" | "contact-details-moved" => {
            // Read once before Alice moved, and once after.
            let mut builder = Builder::new().started(true).ready().open(alice);
            builder.alice_key_changes = Some(1);
            builder
                .model
                .apply(Update::Event(RuntimeEvent::IdentityChanged(personal)));
            builder.settle();
            if name == "contact-details-moved" {
                builder.model.open(Dialog::ContactDetails {
                    contact: alice,
                    name: "Alice Martin".to_owned(),
                    busy: None,
                    error: None,
                });
            }
            builder.app()
        }
        "contact-new-keys"
        | "dialog-new-keys"
        | "dialog-new-keys-card"
        | "dialog-new-keys-changed"
        | "contact-details-new-keys" => {
            // Alice recovered on a new device: read once before, and once
            // after with her new keys waiting, and a message queued for
            // her meanwhile.
            let mut builder = Builder::new().started(true);
            builder.queued_tail = true;
            let mut builder = builder.ready().open(alice);
            builder.alice_key_changes = Some(1);
            builder.alice_new_keys = Some(alice_new_keys(
                name == "dialog-new-keys-card",
                name == "dialog-new-keys-card",
            ));
            builder
                .model
                .apply(Update::Event(RuntimeEvent::IdentityChanged(personal)));
            builder.settle();
            match name {
                "dialog-new-keys" | "dialog-new-keys-card" => {
                    builder.model.open_connection_change(alice);
                }
                "dialog-new-keys-changed" => {
                    builder.model.open_connection_change(alice);
                    builder.model.set_understood(true);
                    builder.model.confirm();
                    answered(&mut builder, &Outcome::Failed(Failure::NotTheChangeShown));
                }
                "contact-details-new-keys" => builder.model.open(Dialog::ContactDetails {
                    contact: alice,
                    name: "Alice Martin".to_owned(),
                    busy: None,
                    error: None,
                }),
                _ => {}
            }
            builder.app()
        }
        // A change of connection keys under way: after a recovery whose
        // earlier contacts wait, and after one whose contacts were all
        // told but have not all connected yet.
        "settings-changing" | "settings-telling" => {
            let mut builder = Builder::new().started(true);
            builder.key_change = KeyChange::Switched;
            builder.key_changes = 2;
            builder.restore = if name == "settings-telling" {
                RestoreState::Telling
            } else {
                RestoreState::Told
            };
            settings(builder.ready().app(), SettingsPage::Identities)
        }
        "dialog-backup" => {
            let mut builder = Builder::new().started(true).ready().open(alice);
            builder.model.open_backup();
            builder.settle();
            builder.app()
        }
        "dialog-backup-saved" => {
            let mut builder = Builder::new().started(true).ready().open(alice);
            builder.model.open_backup();
            builder.settle();
            builder.model.confirm();
            answered(&mut builder, &Outcome::FileSaved { confirmed: true });
            builder.app()
        }
        "dialog-backup-ephemeral" => {
            let mut builder = Builder::new().started(false);
            builder.ephemeral = true;
            let mut builder = builder.ready();
            builder.model.open_backup();
            builder.app()
        }
        "restore-backup" => {
            let mut app = Builder::new().started(false).app();
            app.show_restore = true;
            app.backup_path = "/media/user/USB/monolith-profile.backup".to_owned();
            app
        }
        "restore-backup-error" | "restore-earlier-backup" => {
            let mut builder = Builder::new().started(false);
            builder.model.restore_profile(
                "/media/user/USB/monolith-profile.backup",
                Zeroizing::new("wrong".to_owned()),
            );
            let failure = if name == "restore-backup-error" {
                Failure::BackupDoesNotOpen
            } else {
                Failure::EarlierBackup
            };
            builder.answer(|command| match command {
                Command::RestoreProfile { .. } => Some(Outcome::Failed(failure)),
                _ => None,
            });
            let mut app = builder.app();
            app.show_restore = true;
            app.backup_path = "/media/user/USB/monolith-profile.backup".to_owned();
            app
        }
        "earlier-profile" => {
            let mut builder = Builder::new().started(true);
            builder
                .model
                .unlock(Zeroizing::new("correct horse".to_owned()));
            builder.answer(|command| match command {
                Command::OpenProfile { .. } => Some(Outcome::Failed(Failure::EarlierProfile)),
                _ => None,
            });
            let mut app = builder.app();
            app.show_location = true;
            app
        }
        _ => return None,
    };
    Some(app)
}

/// Alice's conversation with `dialog` open over it.
/// The conversation with Alice, with these transfers.
fn with_transfers(transfers: Vec<TransferView>) -> App {
    Builder::new()
        .started(true)
        .with_transfers(transfers)
        .ready()
        .open(contact(1, 10))
        .app()
}

fn with_dialog(dialog: Dialog) -> App {
    let mut app = Builder::new()
        .started(true)
        .ready()
        .open(contact(1, 10))
        .app();
    app.model.open(dialog);
    app
}

/// The dialogs of [`NAMES`] that start with "dialog-".
fn dialog(name: &str) -> Option<App> {
    let personal = identity(1);
    let app = match name {
        "dialog-new-identity" => with_dialog(Dialog::NewIdentity {
            name: "Travel".to_owned(),
            busy: None,
            error: None,
        }),
        "dialog-new-identity-no-tor" => {
            let mut app = fixture("tor-unavailable")?;
            app.model.open(Dialog::NewIdentity {
                name: "Travel".to_owned(),
                busy: None,
                error: None,
            });
            app
        }
        "dialog-add-contact-filled" => with_dialog(Dialog::AddContact {
            identity: personal,
            card: DANA_INVITATION.to_owned(),
            name: "Dana".to_owned(),
            busy: None,
            error: None,
            added: None,
        }),
        "dialog-add-contact-read" => {
            let mut app = with_dialog(Dialog::AddContact {
                identity: personal,
                card: DANA_INVITATION.to_owned(),
                name: String::new(),
                busy: None,
                error: None,
                added: None,
            });
            app.card_file = Some(CardFile {
                name: "dana-card.txt".to_owned(),
                read: true,
            });
            app
        }
        "dialog-own-card" => {
            let mut builder = Builder::new().started(true).ready().open(contact(1, 10));
            builder.model.open(Dialog::OwnCard {
                identity: personal,
                card: None,
                busy: None,
                error: None,
            });
            builder.settle();
            builder.app()
        }
        "dialog-show-invitation" => {
            let mut app = with_dialog(Dialog::ShowInvitation {
                invitation: UiInvitationId::new(personal, 1),
                card: None,
                busy: None,
                error: None,
            });
            invitation_given(&mut app);
            app
        }
        "dialog-new-invitation-nobody" => {
            let mut app = nobody();
            app.model.open(Dialog::NewInvitation {
                identity: personal,
                label: String::new(),
                created: None,
                busy: None,
                error: None,
            });
            app
        }
        "dialog-invitation-nobody" => {
            let mut app = nobody();
            app.model.open(Dialog::ShowInvitation {
                invitation: UiInvitationId::new(personal, 1),
                card: None,
                busy: None,
                error: None,
            });
            invitation_given(&mut app);
            app
        }
        "dialog-revoke" => with_dialog(Dialog::RevokeInvitation {
            invitation: UiInvitationId::new(personal, 1),
            discard_requests: true,
            busy: None,
            error: Some(Failure::Disk),
        }),
        "dialog-contact-error" => with_dialog(Dialog::ContactDetails {
            contact: contact(1, 10),
            // Pasted with an em space, which no name takes.
            name: "Alice\u{2003}Martin".to_owned(),
            busy: None,
            error: Some(Failure::InvalidText),
        }),
        "dialog-contact-gone" => with_dialog(Dialog::ContactDetails {
            contact: contact(1, 99),
            name: String::new(),
            busy: None,
            error: None,
        }),
        "dialog-contact-waiting" => with_dialog(Dialog::ContactDetails {
            contact: contact(1, 12),
            name: String::new(),
            busy: None,
            error: None,
        }),
        "dialog-remove" => with_dialog(Dialog::RemoveContact {
            contact: contact(1, 10),
            busy: None,
            error: None,
        }),
        "dialog-delete-messages" => with_dialog(Dialog::DeleteConversation {
            contact: contact(1, 12),
            busy: None,
            error: None,
        }),
        "dialog-delete-identity" => with_dialog(Dialog::DeleteIdentity {
            identity: personal,
            busy: None,
            error: None,
        }),
        "dialog-accept" => with_dialog(Dialog::AcceptRequest {
            request: UiRequestId::new(personal, 1),
            name: "Frank".to_owned(),
            busy: None,
            error: None,
        }),
        "dialog-accept-gone" => with_dialog(Dialog::AcceptRequest {
            request: UiRequestId::new(personal, 9),
            name: String::new(),
            busy: None,
            error: None,
        }),
        "dialog-send-file" => {
            let mut app = with_transfers(transfers_under_way());
            app.model.open_send_file(
                contact(1, 10),
                Some("/home/user/Documents/project-backup.zip".to_owned()),
            );
            app
        }
        "dialog-send-file-not-accepted" => {
            let mut app = Builder::new()
                .started(true)
                .ready()
                .open(contact(1, 12))
                .app();
            app.model.open_send_file(
                contact(1, 12),
                Some("/home/user/Documents/notes.txt".to_owned()),
            );
            app
        }
        "dialog-save-file" => {
            let mut builder = Builder::new()
                .started(true)
                .with_transfers(transfers_under_way())
                .ready()
                .open(contact(1, 10));
            builder
                .model
                .open_save(UiTransferId::new(contact(1, 10), 3));
            builder.settle();
            builder.app()
        }
        "dialog-save-file-exists" => {
            let mut app = with_transfers(transfers_under_way());
            app.model.open(Dialog::SaveFile {
                transfer: UiTransferId::new(contact(1, 10), 3),
                place: "/home/user/Downloads/report.pdf".to_owned(),
                suggesting: None,
                busy: None,
                error: Some(Failure::FileExists),
            });
            app
        }
        "dialog-stop-transfer" => {
            let mut app = with_transfers(transfers_under_way());
            app.model.open(Dialog::CancelTransfer {
                transfer: UiTransferId::new(contact(1, 10), 1),
                busy: None,
                error: None,
            });
            app
        }
        "dialog-remove-file" => {
            let mut app = with_transfers(transfers_under_way());
            app.model.open(Dialog::RemoveFile {
                transfer: UiTransferId::new(contact(1, 10), 3),
                busy: None,
                error: None,
            });
            app
        }
        "dialog-block-request" => {
            let mut app = fixture("requests")?;
            app.block_request = Some(UiRequestId::new(personal, 1));
            app
        }
        "dialog-decline-request" => {
            let mut app = fixture("requests")?;
            app.decline_request = Some(UiRequestId::new(personal, 1));
            app
        }
        "dialog-unblock" => {
            let mut app = fixture("settings-blocked")?;
            app.unblock = Some(UiBlockedId::new(personal, 1));
            app
        }
        "dialog-tor" => with_dialog(Dialog::TorDetails),
        "dialog-tor-down" => {
            let mut app = fixture("tor-unavailable")?;
            app.model.open(Dialog::TorDetails);
            app
        }
        _ => return None,
    };
    Some(app)
}

/// In a narrow window, `app` shows what is selected, not the list.
fn narrow(mut app: App) -> App {
    app.narrow_conversation = true;
    app
}

/// The theme follows the system, which is right in pictures of either
/// theme.
fn system_theme(mut app: App) -> App {
    let mut preferences = app.preferences().clone();
    preferences.theme = ThemeChoice::System;
    app.set_preferences(preferences);
    app
}

/// The invitation shown gets the card the runtime gives back.
fn invitation_given(app: &mut App) {
    if let Some(Dialog::ShowInvitation { card, busy, .. }) = app.model.dialog_mut() {
        *card = Some(Zeroizing::new(INVITATION_CARD.to_owned()));
        *busy = None;
    }
}

/// Alice's conversation, while the personal identity takes no request.
fn nobody() -> App {
    let mut builder = Builder::new().started(true);
    builder.mode = RequestMode::Closed;
    builder.ready().open(contact(1, 10)).app()
}

/// The profile open with Alice's last message still queued.
fn queued() -> Builder {
    let mut builder = Builder::new().started(true);
    builder.queued_tail = true;
    builder.ready()
}

/// The profile open with Carol added by her card, not by an invitation.
fn card_only() -> Builder {
    let mut builder = Builder::new().started(true);
    builder.carol_invited = false;
    builder.ready()
}

/// The profile open with long names and words.
fn long() -> Builder {
    let mut builder = Builder::new().started(true);
    builder.long = true;
    builder.ready()
}

/// The settings at `page`; in a narrow window the page, not the list.
fn settings(mut app: App, page: SettingsPage) -> App {
    app.view = View::Settings(page);
    app.narrow_settings_page = true;
    app
}

/// The conversation with Alice open and holding `count` messages, three
/// minutes apart and of varied length, for measuring long histories. The
/// window of a conversation holds at most
/// [`monolith_ui_model::model::MAX_WINDOW`] of them.
pub fn long_conversation(count: usize) -> App {
    const TEXTS: [&str; 4] = [
        "Yes.",
        "I will be there at seven, with the papers.",
        "We went through the list again this morning and agreed on the order: the \
         schedule first, then the budget, and the supplier last.",
        "Can you send me the address again? I lost the message.",
    ];
    conversation_of(1, count, |index| {
        index
            .checked_rem(TEXTS.len())
            .and_then(|slot| TEXTS.get(slot))
            .copied()
            .unwrap_or_default()
            .to_owned()
    })
}

/// The conversation with Alice open and holding `count` messages of about
/// `bytes` bytes each, every one different: long histories of long
/// messages.
pub fn long_conversation_of(count: usize, bytes: usize) -> App {
    conversation_window(1, count, bytes)
}

/// The conversation with Alice open and holding `count` messages of about
/// `bytes` bytes each, numbered from `first`, with older ones still to
/// read. Message `n` starts with "Message n." ([`long_text`]).
pub fn conversation_window(first: u64, count: usize, bytes: usize) -> App {
    conversation_of(first, count, |index| {
        let number = u64::try_from(index)
            .unwrap_or(u64::MAX)
            .saturating_add(first);
        long_text(usize::try_from(number).unwrap_or(usize::MAX), bytes)
    })
}

/// A text of about `bytes` bytes for message `index`, starting with
/// "Message index.": sentences, with a new paragraph about every 600
/// bytes, so that a message of the largest size is drawn whole.
pub fn long_text(index: usize, bytes: usize) -> String {
    const SENTENCES: [&str; 4] = [
        "We went through the list again this morning and agreed on the order.",
        "The schedule comes first, then the budget, and the supplier last.",
        "Can you send me the address again? I lost the message with the map.",
        "I will be there at seven, with the papers and the keys to the hut.",
    ];
    let mut text = format!("Message {index}.");
    let mut paragraph = text.len();
    let mut turn = index;
    while text.len() < bytes {
        let sentence = turn
            .checked_rem(SENTENCES.len())
            .and_then(|slot| SENTENCES.get(slot))
            .copied()
            .unwrap_or_default();
        if paragraph > 600 {
            text.push_str("\n\n");
            paragraph = 0;
        } else {
            text.push(' ');
        }
        text.push_str(sentence);
        paragraph = paragraph.saturating_add(sentence.len());
        turn = turn.saturating_add(1);
    }
    let mut end = bytes.min(text.len());
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.truncate(end);
    text
}

/// The status of message `index` of a long conversation: received,
/// delivered and queued in turn.
fn status_of(index: usize) -> Status {
    match index.checked_rem(3).unwrap_or(0) {
        0 => Status::Received,
        1 => Status::Delivered,
        _ => Status::Queued,
    }
}

/// The conversation with Alice open and holding `count` messages three
/// minutes apart, numbered from `first`, message `index` of them reading
/// `text(index)`.
fn conversation_of(first: u64, count: usize, text: impl Fn(usize) -> String) -> App {
    let alice = contact(1, 10);
    let messages: Vec<MessageView> = (0..count)
        .map(|index| {
            let sequence = u64::try_from(index)
                .unwrap_or(u64::MAX)
                .saturating_add(first);
            let ago = u64::try_from(count.saturating_sub(index))
                .unwrap_or(0)
                .saturating_mul(3);
            message(alice, sequence, status_of(index), ago, &text(index))
        })
        .collect();
    let mut builder = Builder::new().started(true).ready();
    builder.model.select_conversation(alice);
    builder.answer(|command| match command {
        Command::LoadMessages { contact: asked, .. } if *asked == alice => {
            Some(Outcome::Messages {
                contact: alice,
                messages: messages.clone(),
                complete: false,
            })
        }
        _ => None,
    });
    builder.app()
}

/// The personal identity with `count` contacts, each with a conversation
/// whose latest message is about `bytes` bytes, and none of them open: a
/// long sidebar of long previews.
pub fn many_contacts(count: usize, bytes: usize) -> App {
    let personal = identity(1);
    let mut contacts = Vec::new();
    let mut conversations = Vec::new();
    for index in 0..count {
        let number = u64::try_from(index).unwrap_or(u64::MAX);
        let mut record = [0x80; 16];
        for (slot, byte) in record.iter_mut().zip(number.to_be_bytes()) {
            *slot = byte;
        }
        let id = UiContactId::new(personal, record);
        let fingerprint = format!("{:04X} 72PQ 9XZT M4LB D8EV 61RC", index & 0xFFFF);
        let name = format!("Person {index:04}");
        contacts.push(contact_view(id, Some(&name), &fingerprint, true));
        conversations.push(ConversationView {
            contact: id,
            fingerprint,
            active: true,
            messages: 1,
            queued: 0,
            latest: Some(message(
                id,
                1,
                status_of(index),
                number.saturating_mul(7),
                &long_text(index, bytes),
            )),
        });
    }
    let snapshot = IdentitySnapshot {
        identity: personal,
        contacts,
        conversations,
        requests: Vec::new(),
        invitations: Vec::new(),
        blocked: Vec::new(),
        service: Service::Available,
        request_mode: RequestMode::Invitation,
        transfers: Vec::new(),
        interrupted: Vec::new(),
    };
    let mut builder = Builder::new().started(true);
    builder
        .model
        .unlock(Zeroizing::new("correct horse".to_owned()));
    let standard = Builder::new();
    builder.answer(|command| match command {
        Command::LoadIdentity(id) if *id == personal => {
            Some(Outcome::Identity(Box::new(snapshot.clone())))
        }
        other => standard.respond(other),
    });
    builder.model.select_identity(personal);
    builder.app()
}
