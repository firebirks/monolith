//! A recovery on the device in the UI model (`docs/STAGE4_1_RECOVERY.md`,
//! Stage 4.1): each state has its notice from the stored state alone, an
//! operation that would show the new state asks first and "Not now" sends
//! nothing, the end of the wait needs the box and a contact waiting, and
//! the check of the recovery material asks for a file and a passphrase,
//! changes nothing and forgets what was typed.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use monolith_ui_model::{
    Attention, BackupNeeded, Command, ContactStanding, ContactView, Dialog, EarlierContact,
    EarlierStatus, Failure, FirstRound, Flow, IdentitySnapshot, IdentityStanding, IdentityView,
    KeyChange, Listed, MaterialCheckView, Model, Outcome, Phase, ProfileOnDisk, Recovery,
    RecoveryInfo, RequestMode, RestoreState, RuntimeEvent, Service, SheetCheckView, SheetStanding,
    UiContactId, UiIdentityId, Update,
};
use zeroize::Zeroizing;

fn identity(n: u8) -> UiIdentityId {
    UiIdentityId::from_bytes([n; 16])
}

fn contact(identity_n: u8, record: u8) -> UiContactId {
    UiContactId::new(identity(identity_n), [record; 16])
}

fn identity_view(
    standing: IdentityStanding,
    recovery: Recovery,
    restore: RestoreState,
    backup_needed: BackupNeeded,
) -> IdentityView {
    IdentityView {
        id: identity(1),
        name: Some("Identity 1".to_owned()),
        fingerprint: "ID01 AAAA BBBB".to_owned(),
        full_fingerprint: String::new(),
        recovery,
        standing,
        conflict: false,
        key_changes: 1,
        key_change: KeyChange::None,
        restore,
        last_backup: None,
        backup_needed,
        undoable: matches!(restore, RestoreState::Recovered),
        connection_code: String::new(),
    }
}

fn carol() -> ContactView {
    ContactView {
        id: contact(1, 10),
        name: Some("Carol".to_owned()),
        fingerprint: "CCCC 1111".to_owned(),
        full_fingerprint: String::new(),
        accepted: true,
        verified: false,
        invitation: false,
        standing: ContactStanding::Active,
        key_changes: Some(0),
        card_waiting: false,
        waiting: false,
        connection_change: None,
    }
}

fn snapshot(identity: UiIdentityId) -> IdentitySnapshot {
    IdentitySnapshot {
        identity,
        contacts: vec![carol()],
        conversations: Vec::new(),
        requests: Vec::new(),
        invitations: Vec::new(),
        blocked: Vec::new(),
        service: Service::Available,
        request_mode: RequestMode::Invitation,
        transfers: Vec::new(),
        interrupted: Vec::new(),
    }
}

/// What the runtime says of a recovery with Carol still waiting, or with
/// nobody waiting.
fn info(waiting: bool) -> Box<RecoveryInfo> {
    Box::new(RecoveryInfo {
        state: if waiting {
            RestoreState::Recovered
        } else {
            RestoreState::Told
        },
        confirmation_due: waiting,
        undoable: waiting,
        round: waiting.then_some(FirstRound::Over),
        contacts: if waiting {
            vec![EarlierContact {
                contact: contact(1, 10),
                status: EarlierStatus::Prepared,
            }]
        } else {
            Vec::new()
        },
        recognized: 0,
        sheets: Listed::default(),
        backups: Listed::default(),
        summary: None,
        undone: None,
    })
}

/// Answers every command waiting with what `answer` gives; returns them.
fn answer_all(
    model: &mut Model,
    mut answer: impl FnMut(&Command) -> Option<Outcome>,
) -> Vec<Command> {
    let mut seen = Vec::new();
    for (id, command) in model.take_commands() {
        if let Some(outcome) = answer(&command) {
            model.apply(Update::Done {
                command: id,
                outcome,
            });
        }
        seen.push(command);
    }
    seen
}

fn reads(view: &IdentityView, command: &Command) -> Option<Outcome> {
    match command {
        Command::LoadIdentities => Some(Outcome::Identities(vec![view.clone()])),
        Command::LoadIdentity(id) => Some(Outcome::Identity(Box::new(snapshot(*id)))),
        Command::CheckTor => Some(Outcome::Tor(monolith_ui_model::TorCheck::Ready {
            version: "0.4.9.13".to_owned(),
            outdated: false,
        })),
        _ => None,
    }
}

/// A profile open, saved or not, with `view` as its identity, shown.
fn ready(view: &IdentityView, ephemeral: bool) -> Model {
    let mut model = Model::new();
    model.apply(Update::Started {
        profile: if ephemeral {
            ProfileOnDisk::Absent
        } else {
            ProfileOnDisk::Exists
        },
        location: "/home/user/.local/share/monolith".to_owned(),
    });
    if ephemeral {
        model.start_without_saving();
    } else {
        model.unlock(Zeroizing::new("passphrase".to_owned()));
    }
    answer_all(&mut model, |command| match command {
        Command::OpenProfile { .. } | Command::StartWithoutSaving => Some(Outcome::ProfileOpen {
            ephemeral,
            message_store_missing: false,
        }),
        _ => None,
    });
    assert_eq!(model.phase(), Phase::Ready);
    for _ in 0..3 {
        answer_all(&mut model, |command| reads(view, command));
    }
    model.select_identity(identity(1));
    for _ in 0..3 {
        answer_all(&mut model, |command| reads(view, command));
    }
    model
}

fn recovered() -> IdentityView {
    identity_view(
        IdentityStanding::Active,
        Recovery::Confirmed,
        RestoreState::Recovered,
        BackupNeeded::None,
    )
}

/// The card dialog opened for a recovered identity, refused by the core
/// until the user confirms, and the confirmation read.
fn asked_to_confirm(model: &mut Model) {
    model.open(Dialog::OwnCard {
        identity: identity(1),
        card: None,
        busy: None,
        error: None,
    });
    let sent = answer_all(model, |command| match command {
        Command::OwnCard(_) => Some(Outcome::Failed(Failure::ConfirmationDue)),
        _ => None,
    });
    assert_eq!(sent, vec![Command::OwnCard(identity(1))]);
    let open = model.confirmation().expect("the confirmation is asked");
    assert_eq!(open.identity, identity(1));
    assert!(!open.understood);
    assert!(open.info.is_none());
    let sent = answer_all(model, |command| match command {
        Command::Recovery(_) => Some(Outcome::Recovery(info(true))),
        _ => None,
    });
    assert_eq!(sent, vec![Command::Recovery(identity(1))]);
    let open = model.confirmation().unwrap();
    assert_eq!(open.info.as_ref().unwrap().contacts.len(), 1);
}

fn writes(sent: &[Command]) -> Vec<&Command> {
    sent.iter()
        .filter(|command| {
            !matches!(
                command,
                Command::LoadIdentities
                    | Command::LoadIdentity(_)
                    | Command::CheckTor
                    | Command::LoadMessages { .. }
                    | Command::Recovery(_)
            )
        })
        .collect()
}

#[test]
fn each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone() {
    // Criterion 10: the states of section 4.2 are read from what the
    // runtime stores, exactly one notice holds, and a session that saves
    // nothing shows none.
    use BackupNeeded::{Asked, None as NoBackup, Postponed};
    use IdentityStanding::{Active, Restoring};
    use Recovery::{Confirmed, WaitingElsewhere};
    let cases = [
        (
            Restoring,
            WaitingElsewhere,
            RestoreState::Restoring,
            NoBackup,
            Some(Attention::Restoring),
        ),
        (
            Restoring,
            WaitingElsewhere,
            RestoreState::Undone,
            NoBackup,
            Some(Attention::Undone),
        ),
        (
            Active,
            Confirmed,
            RestoreState::InConflict,
            NoBackup,
            Some(Attention::OwnConflict),
        ),
        (
            Active,
            Confirmed,
            RestoreState::Recovered,
            NoBackup,
            Some(Attention::Telling),
        ),
        (
            Active,
            Confirmed,
            RestoreState::Telling,
            NoBackup,
            Some(Attention::Telling),
        ),
        // The earlier contacts come before the backup asked for.
        (
            Active,
            Confirmed,
            RestoreState::Telling,
            Asked,
            Some(Attention::Telling),
        ),
        (
            Active,
            Confirmed,
            RestoreState::Told,
            NoBackup,
            Some(Attention::Told),
        ),
        (
            Active,
            Confirmed,
            RestoreState::Told,
            Asked,
            Some(Attention::BackupAsked),
        ),
        (
            Active,
            Confirmed,
            RestoreState::None,
            Asked,
            Some(Attention::BackupAsked),
        ),
        (
            Active,
            Confirmed,
            RestoreState::None,
            Postponed,
            Some(Attention::BackupPostponed),
        ),
        (Active, Confirmed, RestoreState::None, NoBackup, None),
    ];
    for (standing, recovery, restore, backup, expected) in cases {
        for ephemeral in [false, true] {
            let view = identity_view(standing, recovery, restore, backup);
            let model = ready(&view, ephemeral);
            let wanted = if ephemeral { None } else { expected };
            assert_eq!(
                model.identity_attention(identity(1)),
                wanted,
                "{restore:?} {backup:?} ephemeral {ephemeral}"
            );
        }
    }
}

#[test]
fn an_operation_that_would_show_the_new_state_asks_first_and_not_now_sends_nothing() {
    // Section 4.3 (RD2, RD10): the confirmation lists the contacts not told,
    // goes on only once its box is ticked, and "Not now" writes nothing.
    let view = recovered();
    let mut model = ready(&view, false);
    asked_to_confirm(&mut model);
    // The box is not ticked: going on does nothing.
    model.confirm_recovery();
    assert!(model.take_commands().is_empty());
    model.set_confirmation_understood(true);
    model.set_confirmation_understood(false);
    model.confirm_recovery();
    assert!(model.take_commands().is_empty());
    // "Not now": nothing written, nothing asked again, the card not shown.
    model.not_now();
    assert!(model.confirmation().is_none());
    assert!(model.take_commands().is_empty());
    match model.dialog() {
        Some(Dialog::OwnCard { card, error, .. }) => {
            assert!(card.is_none());
            assert_eq!(*error, Some(Failure::ConfirmationDue));
        }
        other => panic!("{other:?}"),
    }
    // The next such operation asks again.
    model.close();
    asked_to_confirm(&mut model);
}

#[test]
fn a_confirmation_given_is_written_then_the_operation_is_asked_again() {
    let view = recovered();
    let mut model = ready(&view, false);
    asked_to_confirm(&mut model);
    model.set_confirmation_understood(true);
    model.confirm_recovery();
    let sent = answer_all(&mut model, |command| match command {
        Command::ConfirmRecovery(_) => Some(Outcome::Done),
        _ => None,
    });
    assert_eq!(sent, vec![Command::ConfirmRecovery(identity(1))]);
    assert!(model.confirmation().is_none());
    // The card is read again, once.
    let sent = answer_all(&mut model, |command| match command {
        Command::OwnCard(_) => Some(Outcome::Card(Zeroizing::new("monolith:card".to_owned()))),
        _ => None,
    });
    assert_eq!(
        sent.iter()
            .filter(|command| matches!(command, Command::OwnCard(_)))
            .count(),
        1
    );
    match model.dialog() {
        Some(Dialog::OwnCard { card, error, .. }) => {
            assert_eq!(card.as_deref().map(String::as_str), Some("monolith:card"));
            assert!(error.is_none());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_end_of_the_wait_needs_the_box_and_a_contact_waiting() {
    // Section 4.5 (RD10): offered only while a contact waits, never
    // preselected, and sent once the box is ticked.
    let view = recovered();
    let mut model = ready(&view, false);
    model.open_recovery(identity(1));
    let sent = answer_all(&mut model, |command| match command {
        Command::Recovery(_) => Some(Outcome::Recovery(info(true))),
        _ => None,
    });
    assert_eq!(sent, vec![Command::Recovery(identity(1))]);
    model.recovery_step(true);
    match &model.lifecycle().unwrap().flow {
        Flow::Recovery {
            ending, understood, ..
        } => assert!(*ending && !*understood),
        _ => panic!("not the details of a recovery"),
    }
    model.confirm();
    assert!(
        writes(
            &model
                .take_commands()
                .into_iter()
                .map(|(_, c)| c)
                .collect::<Vec<_>>()
        )
        .is_empty()
    );
    model.set_understood(true);
    // Back to the details unticks the box.
    model.recovery_step(false);
    model.recovery_step(true);
    model.confirm();
    assert!(model.take_commands().is_empty());
    model.set_understood(true);
    model.confirm();
    let sent = answer_all(&mut model, |command| match command {
        Command::EndWait(_) => Some(Outcome::Done),
        _ => None,
    });
    assert_eq!(writes(&sent), vec![&Command::EndWait(identity(1))]);

    // With nobody waiting the end of the wait is not offered.
    let mut model = ready(&view, false);
    model.open_recovery(identity(1));
    answer_all(&mut model, |command| match command {
        Command::Recovery(_) => Some(Outcome::Recovery(info(false))),
        _ => None,
    });
    model.recovery_step(true);
    model.set_understood(true);
    model.confirm();
    let sent: Vec<Command> = model.take_commands().into_iter().map(|(_, c)| c).collect();
    assert!(writes(&sent).is_empty(), "{sent:?}");
    assert!(model.dialog().is_none());
}

#[test]
fn the_end_of_the_wait_goes_back_to_the_details_once_nobody_waits() {
    // Section 4.5: the last contact was told while the user read the end
    // of the wait, box ticked. The details read again list nobody: the
    // step goes back to the details, and confirming sends nothing and
    // closes the dialog.
    let view = recovered();
    let mut model = ready(&view, false);
    model.open_recovery(identity(1));
    answer_all(&mut model, |command| match command {
        Command::Recovery(_) => Some(Outcome::Recovery(info(true))),
        _ => None,
    });
    model.recovery_step(true);
    model.set_understood(true);
    model.refresh_recovery();
    let sent = answer_all(&mut model, |command| match command {
        Command::Recovery(_) => Some(Outcome::Recovery(info(false))),
        _ => None,
    });
    assert_eq!(sent, vec![Command::Recovery(identity(1))]);
    match &model.lifecycle().unwrap().flow {
        Flow::Recovery { ending, info, .. } => {
            assert!(!*ending);
            assert!(info.as_ref().unwrap().contacts.is_empty());
        }
        _ => panic!("not the details of a recovery"),
    }
    model.confirm();
    let sent: Vec<Command> = model.take_commands().into_iter().map(|(_, c)| c).collect();
    assert!(writes(&sent).is_empty(), "{sent:?}");
    assert!(model.dialog().is_none());
}

#[test]
fn a_check_asks_for_a_file_and_a_passphrase_changes_nothing_and_forgets_them() {
    // Section 10 (RD7): no network, nothing written; the passphrase and the
    // code are wiped once the answer is shown.
    let view = recovered();
    let mut model = ready(&view, false);
    model.open_check();
    model.confirm();
    assert!(model.take_commands().is_empty());
    model
        .lifecycle_place_mut()
        .unwrap()
        .push_str("/media/usb/profile.backup");
    model.confirm();
    assert!(model.take_commands().is_empty());
    model
        .lifecycle_passphrase_mut()
        .unwrap()
        .push_str("backup passphrase");
    model.lifecycle_code_mut().unwrap().push_str("ABCD");
    model.confirm();
    let found = MaterialCheckView {
        identities: Vec::new(),
        sheet: Some(SheetCheckView::Of {
            fingerprint: "ID01 AAAA BBBB".to_owned(),
            standing: SheetStanding::Current(2),
            finishes: true,
        }),
    };
    let sent = answer_all(&mut model, |command| match command {
        Command::CheckBackup { .. } => Some(Outcome::Checked(Box::new(found.clone()))),
        _ => None,
    });
    assert_eq!(sent.len(), 1);
    match &sent[0] {
        Command::CheckBackup {
            backup,
            passphrase,
            code,
        } => {
            assert_eq!(backup.to_str(), Some("/media/usb/profile.backup"));
            assert_eq!(passphrase.as_str(), "backup passphrase");
            assert_eq!(code.as_deref().map(String::as_str), Some("ABCD"));
        }
        other => panic!("{other:?}"),
    }
    let lifecycle = model.lifecycle().unwrap();
    assert!(lifecycle.code.is_empty());
    match &lifecycle.flow {
        Flow::Check {
            passphrase, result, ..
        } => {
            assert!(passphrase.is_empty());
            assert_eq!(result.as_deref(), Some(&found));
        }
        _ => panic!("not a check"),
    }
    // Done: the dialog closes, and nothing else was asked.
    model.confirm();
    assert!(model.dialog().is_none());
    assert!(model.take_commands().is_empty());
}

#[test]
fn later_and_the_dismissals_are_commands_of_their_own() {
    let view = identity_view(
        IdentityStanding::Active,
        Recovery::Confirmed,
        RestoreState::Told,
        BackupNeeded::Asked,
    );
    let mut model = ready(&view, false);
    model.postpone_backup(identity(1));
    model.dismiss_summary(identity(1));
    model.dismiss_undone(identity(1));
    let sent: Vec<Command> = model.take_commands().into_iter().map(|(_, c)| c).collect();
    assert_eq!(
        sent,
        vec![
            Command::PostponeBackup(identity(1)),
            Command::DismissSummary(identity(1)),
            Command::DismissUndone(identity(1)),
        ]
    );
}

#[test]
fn the_words_of_a_recovery_promise_no_duration() {
    // Criterion 27 (`docs/STAGE4_1_RECOVERY.md` section 15, point 3.4): the
    // times of the first round are theoretical bounds of the design. No
    // word of a recovery, in either front end, says how long anything
    // takes or when a contact will be told.
    use monolith_ui_model::words;
    use monolith_ui_model::{
        AttemptOutcome, BackupChanges, BackupStanding, LastBackup, RecoveryCounts,
    };
    let mut said: Vec<String> = [
        words::FINISH_CONTACTS,
        words::FINISH_NO_CONTACT,
        words::BACKUP_WHILE_WAITING,
        words::SHEET_MAY_STOP,
        words::SHEET_KEEP_OTHERS,
        words::SHEETS_OLDER_DESTROY,
        words::CONFIRM_UNDERSTOOD,
        words::NOT_NOW,
        words::NOT_TOLD_RISK,
        words::TELLING_DONE,
        words::END_WAIT_OFFER,
        words::END_WAIT_UNDERSTOOD,
        words::KEEP_WAITING,
        words::END_WAIT_DONE,
        words::REMOVE_WAITING,
        words::REMOVE_LAST_WAITING,
        words::UNDONE,
        words::UNDONE_SHEETS,
        words::UNDONE_BACKUPS,
        words::UNDONE_UNKNOWN,
        words::CONFLICT_AFTER_SHOWN,
        words::BACKUP_CANNOT_KNOW,
        words::BACKUP_ASKED,
        words::BACKUP_ASKED_NOTICE,
        words::RECOVERY_TOLD_NOTICE,
        words::BACKUP_LATER,
        words::CHECK,
        words::CHECK_CANNOT,
        words::CHECK_SHEET_NONE,
        words::check_finishes(true),
        words::check_finishes(false),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    said.extend(words::END_WAIT.iter().map(ToString::to_string));
    let counts = RecoveryCounts {
        told: 1,
        removed: 1,
        not_waited: 1,
    };
    said.extend([
        words::sheet_used(2),
        words::confirm_first_show(2, 1),
        words::recovered(2),
        words::telling(1, 2),
        words::told(counts),
        words::undone_next(3),
    ]);
    said.extend(words::recognized(2));
    said.extend(words::not_listed(2, "sheet", "sheets"));
    let outcomes = [
        AttemptOutcome::NoAnswer,
        AttemptOutcome::Refused,
        AttemptOutcome::Answered,
        AttemptOutcome::LaterMove,
    ];
    let mut statuses = vec![
        EarlierStatus::Prepared,
        EarlierStatus::Sent,
        EarlierStatus::Confirmed,
    ];
    statuses.extend(
        outcomes
            .iter()
            .map(|&outcome| EarlierStatus::Attempted { time: 1, outcome }),
    );
    said.extend(
        statuses
            .into_iter()
            .map(|status| words::earlier_status(status, "2026-12-20 10:00:00")),
    );
    let changed = BackupChanges {
        moves: 1,
        connection_keys: true,
        added: 2,
        removed: 1,
        before_told: true,
        other_stage: true,
    };
    for standing in [
        BackupStanding::Matches,
        BackupStanding::Changed(changed),
        BackupStanding::Undone,
    ] {
        let last = LastBackup { time: 1, standing };
        said.push(words::last_backup(Some(last), "2026-12-20 10:00:00"));
    }
    said.push(words::last_backup(None, ""));
    let durations = [
        "minute",
        "hour",
        " day",
        "days",
        "week",
        "month",
        "soon",
        "shortly",
        "within",
        "seconds",
        "a moment",
        "immediately",
        "instantly",
    ];
    for text in &said {
        let lower = text.to_lowercase();
        for duration in durations {
            assert!(!lower.contains(duration), "{duration:?} in {text:?}");
        }
    }
}

/// Gives `model` the contacts `contacts` for identity 1, as the runtime
/// would after a change of them.
fn with_contacts(model: &mut Model, view: &IdentityView, contacts: &[ContactView]) {
    model.apply(Update::Event(RuntimeEvent::ContactAccepted(contact(1, 10))));
    for _ in 0..3 {
        answer_all(model, |command| match command {
            Command::LoadIdentity(id) => Some(Outcome::Identity(Box::new(IdentitySnapshot {
                contacts: contacts.to_vec(),
                ..snapshot(*id)
            }))),
            other => reads(view, other),
        });
    }
}

#[test]
fn a_removal_says_what_is_kept_of_a_contact_that_waits() {
    // Section 11.2: removing or blocking a contact that waits says first
    // what Monolith keeps of it while others wait, and, for the last one
    // that waits, that nothing is kept. A contact that does not wait says
    // nothing of a recovery.
    use monolith_ui_model::words;
    let view = recovered();
    let mut model = ready(&view, false);
    let carol = ContactView {
        waiting: true,
        ..carol()
    };
    let dan = ContactView {
        id: contact(1, 11),
        name: Some("Dan".to_owned()),
        ..carol.clone()
    };
    let erin = ContactView {
        id: contact(1, 12),
        name: Some("Erin".to_owned()),
        waiting: false,
        ..carol.clone()
    };
    with_contacts(
        &mut model,
        &view,
        &[carol.clone(), dan.clone(), erin.clone()],
    );
    assert_eq!(model.contact(dan.id).map(|view| view.waiting), Some(true));
    assert_eq!(
        model.removal_of_waiting(carol.id),
        Some(words::REMOVE_WAITING)
    );
    assert_eq!(
        model.removal_of_waiting(dan.id),
        Some(words::REMOVE_WAITING)
    );
    assert_eq!(model.removal_of_waiting(erin.id), None);
    assert_eq!(model.removal_of_waiting(contact(1, 99)), None);
    assert_eq!(model.removal_of_waiting(contact(2, 10)), None);
    // Dan removed: Carol is the last one that waits.
    with_contacts(&mut model, &view, &[carol.clone(), erin.clone()]);
    assert_eq!(
        model.removal_of_waiting(carol.id),
        Some(words::REMOVE_LAST_WAITING)
    );
    assert_eq!(model.removal_of_waiting(erin.id), None);
    // Nobody waits any more.
    let told = ContactView {
        waiting: false,
        ..carol.clone()
    };
    with_contacts(&mut model, &view, &[told, erin]);
    assert_eq!(model.removal_of_waiting(carol.id), None);
}

#[test]
fn the_words_of_the_last_backup_never_call_it_safe_or_up_to_date() {
    // Criterion 17 (`docs/STAGE4_1_RECOVERY.md` sections 10 and 15): the
    // words of the last backup describe it against the state this device
    // knows, and never say that it is safe, current or enough. The sentence
    // of section 10 itself says what cannot be known.
    use monolith_ui_model::words;
    use monolith_ui_model::{BackupChanges, BackupStanding, LastBackup};
    let changes = [
        BackupChanges {
            moves: 1,
            added: 1,
            ..BackupChanges::default()
        },
        BackupChanges {
            moves: 2,
            connection_keys: true,
            added: 3,
            removed: 2,
            before_told: true,
            other_stage: true,
        },
    ];
    let mut said = vec![
        words::last_backup(None, ""),
        words::BACKUP_CANNOT_KNOW.to_owned(),
        words::BACKUP_ASKED.to_owned(),
    ];
    for standing in [BackupStanding::Matches, BackupStanding::Undone]
        .into_iter()
        .chain(changes.map(BackupStanding::Changed))
    {
        said.push(words::last_backup(
            Some(LastBackup { time: 1, standing }),
            "2026-12-20 10:00:00",
        ));
    }
    let forbidden = [
        "safe",
        "secure",
        "up to date",
        "up-to-date",
        "current",
        "latest",
        "protected",
        "enough",
        "complete",
    ];
    for text in &said {
        let lower = text.to_lowercase();
        for word in forbidden {
            assert!(!lower.contains(word), "{word:?} in {text:?}");
        }
    }
    assert!(words::BACKUP_CANNOT_KNOW.contains("cannot know"));
}
