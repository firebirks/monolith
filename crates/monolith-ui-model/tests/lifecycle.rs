//! The lifecycle of an identity in the UI model (`docs/STAGE4_FRONTENDS.md`):
//! the recovery sheet is read only once asked and forgotten once checked,
//! a code is wiped when the step changes, declining and ending need the box
//! ticked and are never the default, a recovery waits for the newest sheet
//! and stops at a second history, what an identity asks of the user is said
//! only where something is saved, nothing is sent where the core keeps a
//! contact closed, a contact's move to new keys is noticed once, a backup
//! and a restore ask only for what they need, and new connection keys of
//! a contact are confirmed only as shown, with the box ticked.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use monolith_ui_model::{
    Attention, Command, ConnectionChangeView, ContactStanding, ContactView, Dialog, EvidenceView,
    Failure, Flow, IdentitySnapshot, IdentityStanding, IdentityView, KeyChange, Model, Outcome,
    Phase, ProfileOnDisk, ReachedView, Recovery, RequestMode, RestoreView, Room, RuntimeEvent,
    Service, SheetPurpose, SheetStage, SheetView, Step, UiContactId, UiIdentityId, Update,
};
use zeroize::Zeroizing;

const CODE: &str = "KQ7MZ4RT2WPLXNEB6D3HVC5JAYSG7UFKQ2MZ4RTWPLXNE6BD3HVCJ5AYSG";

fn identity(n: u8) -> UiIdentityId {
    UiIdentityId::from_bytes([n; 16])
}

fn contact(identity_n: u8, record: u8) -> UiContactId {
    UiContactId::new(identity(identity_n), [record; 16])
}

fn identity_view(n: u8, recovery: Recovery, standing: IdentityStanding) -> IdentityView {
    IdentityView {
        id: identity(n),
        name: Some(format!("Identity {n}")),
        fingerprint: format!("ID{n:02} AAAA BBBB"),
        full_fingerprint: String::new(),
        recovery,
        standing,
        conflict: false,
        key_changes: 0,
        key_change: KeyChange::None,
        restore: monolith_ui_model::RestoreState::None,
        last_backup: None,
        backup_needed: monolith_ui_model::BackupNeeded::None,
        undoable: false,
        connection_code: "K7QM 2XWR 9TPL 4HNB 6ZDC 3FJV".to_owned(),
    }
}

fn contact_view(
    id: UiContactId,
    standing: ContactStanding,
    key_changes: Option<u64>,
) -> ContactView {
    ContactView {
        id,
        name: Some("Carol".to_owned()),
        fingerprint: "CCCC 1111".to_owned(),
        full_fingerprint: String::new(),
        accepted: true,
        verified: false,
        invitation: false,
        standing,
        key_changes,
        card_waiting: false,
        waiting: false,
        connection_change: None,
    }
}

fn snapshot(identity: UiIdentityId, contacts: Vec<ContactView>) -> IdentitySnapshot {
    IdentitySnapshot {
        identity,
        contacts,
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

fn sheet(number: u64) -> SheetView {
    SheetView {
        qr: Zeroizing::new(vec![1; 109]),
        code: Zeroizing::new(CODE.to_owned()),
        number,
    }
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

/// The identities and their contacts, as the runtime would say them.
struct World {
    identities: Vec<IdentityView>,
    contacts: Vec<ContactView>,
}

impl World {
    fn active() -> Self {
        Self {
            identities: vec![identity_view(
                1,
                Recovery::Waiting,
                IdentityStanding::Active,
            )],
            contacts: vec![contact_view(
                contact(1, 10),
                ContactStanding::Active,
                Some(0),
            )],
        }
    }

    fn answer(&self, command: &Command) -> Option<Outcome> {
        match command {
            Command::LoadIdentities => Some(Outcome::Identities(self.identities.clone())),
            Command::LoadIdentity(id) => Some(Outcome::Identity(Box::new(snapshot(
                *id,
                self.contacts
                    .iter()
                    .filter(|view| view.id.identity() == *id)
                    .cloned()
                    .collect(),
            )))),
            Command::CheckTor => Some(Outcome::Tor(monolith_ui_model::TorCheck::Ready {
                version: "0.4.9.13".to_owned(),
                outdated: false,
            })),
            _ => None,
        }
    }

    fn load(&self, model: &mut Model) {
        for _ in 0..3 {
            answer_all(model, |command| self.answer(command));
        }
    }
}

/// A profile open, saved or not, in `world`, identity 1 shown.
fn ready(world: &World, ephemeral: bool) -> Model {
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
    world.load(&mut model);
    model.select_identity(identity(1));
    world.load(&mut model);
    model
}

fn lifecycle(model: &Model) -> &monolith_ui_model::Lifecycle {
    model.lifecycle().expect("no lifecycle dialog")
}

fn stage(model: &Model) -> SheetStage {
    match &lifecycle(model).flow {
        Flow::Sheet { stage, .. } => *stage,
        _ => panic!("not a sheet"),
    }
}

fn type_code(model: &mut Model, code: &str) {
    let field = model.lifecycle_code_mut().unwrap();
    field.clear();
    field.push_str(code);
}

#[test]
fn a_new_identity_opens_its_sheet_unless_nothing_is_saved() {
    for ephemeral in [false, true] {
        let world = World::active();
        let mut model = ready(&world, ephemeral);
        model.open(Dialog::NewIdentity {
            name: "Travel".to_owned(),
            busy: None,
            error: None,
        });
        model.confirm();
        answer_all(&mut model, |command| match command {
            Command::CreateIdentity { .. } => Some(Outcome::IdentityCreated(identity(3))),
            _ => None,
        });
        if ephemeral {
            assert!(model.lifecycle().is_none(), "{:?}", model.dialog());
            continue;
        }
        let opened = lifecycle(&model);
        assert_eq!(opened.identity, Some(identity(3)));
        assert!(matches!(
            opened.flow,
            Flow::Sheet {
                purpose: SheetPurpose::Created,
                stage: SheetStage::Explain,
                sheet: None,
                ..
            }
        ));
        // The sheet is not read before the user asks to see it.
        assert!(
            !model
                .take_commands()
                .iter()
                .any(|(_, command)| matches!(command, Command::ShowSheet(_)))
        );
    }
}

#[test]
fn the_sheet_is_read_once_asked_and_forgotten_once_checked() {
    let world = World::active();
    let mut model = ready(&world, false);
    model.open_sheet(identity(1), SheetPurpose::Waiting);
    assert!(model.take_commands().is_empty());
    model.confirm();
    let asked = answer_all(&mut model, |command| match command {
        Command::ShowSheet(id) if *id == identity(1) => Some(Outcome::Sheet(sheet(1))),
        _ => None,
    });
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(stage(&model), SheetStage::Show);
    model.confirm();
    assert_eq!(stage(&model), SheetStage::Check);
    // Nothing typed: nothing asked.
    model.confirm();
    assert!(model.take_commands().is_empty());
    type_code(&mut model, &format!("  {}  ", CODE.to_lowercase()));
    model.confirm();
    let mut confirmed = None;
    answer_all(&mut model, |command| match command {
        Command::ConfirmSheet { identity: id, code } => {
            confirmed = Some((*id, code.as_str().to_owned()));
            Some(Outcome::Done)
        }
        _ => None,
    });
    assert_eq!(confirmed, Some((identity(1), CODE.to_lowercase())));
    let checked = lifecycle(&model);
    assert!(checked.code.is_empty());
    assert!(matches!(
        checked.flow,
        Flow::Sheet {
            stage: SheetStage::Checked,
            sheet: None,
            ..
        }
    ));
    // The identities are read again: the core says where the sheet stands.
    assert!(
        model
            .take_commands()
            .iter()
            .any(|(_, command)| matches!(command, Command::LoadIdentities))
    );
}

#[test]
fn a_mistyped_code_stays_to_be_corrected_and_a_step_back_wipes_it() {
    let world = World::active();
    let mut model = ready(&world, false);
    model.open_sheet(identity(1), SheetPurpose::Waiting);
    model.sheet_step(SheetStage::Check);
    type_code(&mut model, "KQ7M Z4RT");
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::ConfirmSheet { .. } => Some(Outcome::Failed(Failure::SheetMistyped)),
        _ => None,
    });
    assert_eq!(stage(&model), SheetStage::Check);
    assert_eq!(lifecycle(&model).error, Some(Failure::SheetMistyped));
    assert_eq!(lifecycle(&model).code.as_str(), "KQ7M Z4RT");
    // Back to the sheet: the code typed goes.
    model.sheet_step(SheetStage::Show);
    assert!(lifecycle(&model).code.is_empty());
    assert_eq!(lifecycle(&model).error, None);
}

#[test]
fn declining_needs_the_box_ticked_and_is_never_the_default() {
    let world = World::active();
    let mut model = ready(&world, false);
    model.open_sheet(identity(1), SheetPurpose::Created);
    model.sheet_step(SheetStage::Decline);
    model.confirm();
    assert!(model.take_commands().is_empty());
    model.set_understood(true);
    // Leaving the step unticks the box.
    model.sheet_step(SheetStage::Explain);
    model.sheet_step(SheetStage::Decline);
    model.confirm();
    assert!(model.take_commands().is_empty());
    model.set_understood(true);
    model.confirm();
    let declined = answer_all(&mut model, |command| match command {
        Command::DeclineSheet(id) if *id == identity(1) => Some(Outcome::Done),
        _ => None,
    });
    assert_eq!(declined.len(), 1);
    assert!(model.lifecycle().is_none());
}

#[test]
fn a_move_shows_the_new_sheet_and_an_end_needs_the_box_and_the_code() {
    let world = World::active();
    let mut model = ready(&world, false);
    model.open_move(identity(1));
    // The consequences first: the code is asked on the next step.
    model.confirm();
    assert!(model.take_commands().is_empty());
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Move { step: Step::Enter }
    ));
    type_code(&mut model, CODE);
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::MoveToNewKeys { identity: id, code }
            if *id == identity(1) && code.as_str() == CODE =>
        {
            Some(Outcome::Done)
        }
        _ => None,
    });
    let moved = lifecycle(&model);
    assert!(moved.code.is_empty());
    assert!(matches!(
        moved.flow,
        Flow::Sheet {
            purpose: SheetPurpose::Moved,
            ..
        }
    ));
    // The new sheet is read at once: it is what comes next.
    let read = answer_all(&mut model, |command| match command {
        Command::ShowSheet(id) if *id == identity(1) => Some(Outcome::Sheet(sheet(2))),
        _ => None,
    });
    assert!(
        read.iter()
            .any(|command| matches!(command, Command::ShowSheet(_)))
    );
    assert_eq!(stage(&model), SheetStage::Show);

    model.close();
    assert!(model.lifecycle().is_none());
    model.open_end(identity(1));
    model.lifecycle_step(Step::Enter);
    type_code(&mut model, CODE);
    model.confirm();
    assert!(model.take_commands().is_empty(), "ended without the box");
    model.set_understood(true);
    type_code(&mut model, "");
    model.confirm();
    assert!(model.take_commands().is_empty(), "ended without the code");
    type_code(&mut model, CODE);
    model.confirm();
    let ended = answer_all(&mut model, |command| match command {
        Command::EndIdentity { .. } => Some(Outcome::Done),
        _ => None,
    });
    assert_eq!(ended.len(), 1);
    assert!(model.lifecycle().is_none());
}

#[test]
fn a_recovery_waits_for_the_newest_sheet_and_stops_at_a_second_history() {
    let mut world = World::active();
    world.identities = vec![identity_view(
        1,
        Recovery::WaitingElsewhere,
        IdentityStanding::Restoring,
    )];
    let mut model = ready(&world, false);
    let progress = RestoreView {
        held: 0,
        reached: vec![ReachedView {
            contact: Some(contact(1, 10)),
            fingerprint: "CCCC 1111".to_owned(),
            key_changes: 2,
        }],
    };
    model.open_finish(identity(1));
    let read = answer_all(&mut model, |command| match command {
        Command::RestoreProgress(id) if *id == identity(1) => Some(Outcome::Progress {
            progress: progress.clone(),
            evidence: None,
        }),
        _ => None,
    });
    assert_eq!(read.len(), 1);
    type_code(&mut model, CODE);
    // Not confirmed as the newest: nothing is asked.
    model.confirm();
    assert!(model.take_commands().is_empty());
    model.set_understood(true);
    model.ask_contacts();
    answer_all(&mut model, |command| match command {
        Command::AskContacts(_) => Some(Outcome::Asked(1)),
        _ => None,
    });
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Finish {
            asked: Some(1),
            newest: true,
            ..
        }
    ));

    // A second history shown meanwhile: nothing more can be finished.
    model.refresh_progress();
    answer_all(&mut model, |command| match command {
        Command::RestoreProgress(_) => Some(Outcome::Progress {
            progress: progress.clone(),
            evidence: Some(EvidenceView {
                key_change: 3,
                held: None,
                other: "ABCD EFGH".to_owned(),
            }),
        }),
        _ => None,
    });
    model.confirm();
    assert!(model.take_commands().is_empty());
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Finish {
            evidence: Some(_),
            ..
        }
    ));
}

#[test]
fn a_recovery_finishes_with_or_without_a_contact_and_shows_the_new_sheet_once_finished() {
    // Since Stage 4.1 no contact is needed: the newest sheet finishes the
    // recovery on the device (`docs/STAGE4_1_RECOVERY.md` section 4.1, T4).
    // The box that says it is the newest sheet is still needed.
    let mut world = World::active();
    world.identities = vec![identity_view(
        1,
        Recovery::WaitingElsewhere,
        IdentityStanding::Restoring,
    )];
    let mut model = ready(&world, false);
    model.open_finish(identity(1));
    let answer = |reached: Vec<ReachedView>| {
        move |command: &Command| match command {
            Command::RestoreProgress(_) => Some(Outcome::Progress {
                progress: RestoreView {
                    held: 0,
                    reached: reached.clone(),
                },
                evidence: None,
            }),
            _ => None,
        }
    };
    answer_all(&mut model, answer(Vec::new()));
    type_code(&mut model, CODE);
    // The box is not ticked: nothing is asked.
    model.confirm();
    assert!(model.take_commands().is_empty());
    // Ticked, with no contact reached: the recovery finishes on the device.
    model.set_understood(true);
    model.confirm();
    let sent = answer_all(&mut model, |command| match command {
        Command::FinishRestore { .. } => Some(Outcome::Failed(Failure::SheetAhead)),
        _ => None,
    });
    assert!(matches!(
        sent.as_slice(),
        [Command::FinishRestore { identity: asked, code }]
            if *asked == identity(1) && code.as_str() == CODE
    ));
    assert_eq!(lifecycle(&model).error, Some(Failure::SheetAhead));
    model.refresh_progress();
    answer_all(
        &mut model,
        answer(vec![ReachedView {
            contact: None,
            fingerprint: "CCCC 1111".to_owned(),
            key_changes: 0,
        }]),
    );
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::FinishRestore { .. } => Some(Outcome::Failed(Failure::SheetAhead)),
        _ => None,
    });
    assert_eq!(lifecycle(&model).error, Some(Failure::SheetAhead));
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::FinishRestore { .. } => Some(Outcome::Done),
        _ => None,
    });
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Sheet {
            purpose: SheetPurpose::Recovered,
            ..
        }
    ));
}

#[test]
fn what_an_identity_asks_is_said_only_where_something_is_saved() {
    let cases = [
        (
            Recovery::Waiting,
            IdentityStanding::Active,
            false,
            Some(Attention::SheetWaiting),
        ),
        (
            Recovery::WaitingElsewhere,
            IdentityStanding::Active,
            false,
            Some(Attention::SheetElsewhere),
        ),
        (Recovery::Confirmed, IdentityStanding::Active, false, None),
        (Recovery::Declined, IdentityStanding::Active, false, None),
        (
            Recovery::WaitingElsewhere,
            IdentityStanding::Restoring,
            false,
            Some(Attention::Restoring),
        ),
        (
            Recovery::WaitingElsewhere,
            IdentityStanding::Restoring,
            true,
            Some(Attention::OwnConflict),
        ),
        (
            Recovery::Confirmed,
            IdentityStanding::Ended,
            false,
            Some(Attention::Ended),
        ),
    ];
    for (recovery, standing, conflict, expected) in cases {
        for ephemeral in [false, true] {
            let mut world = World::active();
            let mut view = identity_view(1, recovery, standing);
            view.conflict = conflict;
            world.identities = vec![view];
            let model = ready(&world, ephemeral);
            let wanted = if ephemeral { None } else { expected };
            assert_eq!(
                model.identity_attention(identity(1)),
                wanted,
                "{recovery:?} {standing:?}"
            );
        }
    }
}

#[test]
fn nothing_is_sent_where_the_core_keeps_a_contact_or_an_identity_closed() {
    for (standing, open) in [
        (ContactStanding::Active, true),
        (ContactStanding::Conflict, false),
        (ContactStanding::Ended, false),
        (ContactStanding::NotKept(Room::Contact), false),
        (ContactStanding::NotKept(Room::Profile), false),
    ] {
        let mut world = World::active();
        world.contacts = vec![contact_view(contact(1, 10), standing, Some(0))];
        let model = ready(&world, false);
        assert_eq!(model.can_send(contact(1, 10)), open, "{standing:?}");
        assert_eq!(model.can_offer(contact(1, 10)), open, "{standing:?}");
    }
    // A restoring identity still talks to its contacts: only what it
    // would sign waits for the recovery. An ended one does not.
    for (standing, open) in [
        (IdentityStanding::Restoring, true),
        (IdentityStanding::Ended, false),
    ] {
        let mut world = World::active();
        world.identities = vec![identity_view(1, Recovery::Confirmed, standing)];
        let model = ready(&world, false);
        assert_eq!(model.identity_open(identity(1)), open, "{standing:?}");
        assert_eq!(model.can_send(contact(1, 10)), open, "{standing:?}");
    }
}

#[test]
fn a_contact_that_moved_to_new_keys_is_noticed_once_and_never_on_the_first_read() {
    let mut world = World::active();
    world.contacts = vec![contact_view(
        contact(1, 10),
        ContactStanding::Active,
        Some(1),
    )];
    let mut model = ready(&world, false);
    // Moved before this run: nothing to notice.
    assert!(!model.moved(contact(1, 10)));
    world.contacts = vec![contact_view(
        contact(1, 10),
        ContactStanding::Active,
        Some(2),
    )];
    model.apply(Update::Event(RuntimeEvent::IdentityChanged(identity(1))));
    world.load(&mut model);
    assert!(model.moved(contact(1, 10)));
    model.dismiss_moved(contact(1, 10));
    assert!(!model.moved(contact(1, 10)));
    model.apply(Update::Event(RuntimeEvent::IdentityChanged(identity(1))));
    world.load(&mut model);
    assert!(!model.moved(contact(1, 10)));
}

#[test]
fn a_restore_is_asked_only_with_a_path_and_a_passphrase() {
    let mut model = Model::new();
    model.apply(Update::Started {
        profile: ProfileOnDisk::Absent,
        location: "/home/user/.local/share/monolith".to_owned(),
    });
    model.restore_profile("  ", Zeroizing::new("passphrase".to_owned()));
    assert_eq!(model.profile_error(), Some(Failure::File));
    model.restore_profile(
        "/media/usb/monolith-profile.backup",
        Zeroizing::new(String::new()),
    );
    assert_eq!(model.profile_error(), Some(Failure::UnusablePassphrase));
    assert!(model.take_commands().is_empty());
    model.restore_profile(
        "/media/usb/monolith-profile.backup",
        Zeroizing::new("passphrase".to_owned()),
    );
    let commands = model.take_commands();
    assert!(
        matches!(&commands[..], [(_, Command::RestoreProfile { .. })]),
        "{commands:?}"
    );
}

#[test]
fn nothing_is_backed_up_in_a_session_that_saves_nothing() {
    let world = World::active();
    let mut model = ready(&world, true);
    model.open_backup();
    assert_eq!(lifecycle(&model).error, Some(Failure::NoProfileToBackUp));
    assert!(model.take_commands().is_empty());

    let mut model = ready(&world, false);
    model.open_backup();
    answer_all(&mut model, |command| match command {
        Command::BackupPlace => Some(Outcome::BackupPlace(
            "/home/user/monolith-profile.backup".into(),
        )),
        _ => None,
    });
    model.confirm();
    let saved = answer_all(&mut model, |command| match command {
        Command::SaveBackup { destination } => {
            assert_eq!(
                destination.to_str(),
                Some("/home/user/monolith-profile.backup")
            );
            Some(Outcome::FileSaved { confirmed: true })
        }
        _ => None,
    });
    assert_eq!(saved.len(), 1);
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Backup {
            saved: Some(true),
            ..
        }
    ));
}

#[test]
fn a_sheet_being_read_stays_open_and_its_answer_shows_nothing_once_it_went() {
    let mut world = World::active();
    world.identities.push(identity_view(
        2,
        Recovery::Confirmed,
        IdentityStanding::Active,
    ));
    let mut model = ready(&world, false);
    model.open_sheet(identity(1), SheetPurpose::Waiting);
    model.confirm();
    let waiting = model.take_commands();
    assert_eq!(waiting.len(), 1);
    // Closing waits for the answer.
    model.close();
    assert!(model.lifecycle().is_some());
    // Another identity shown: the dialog goes, and the answer finds none.
    model.select_identity(identity(2));
    assert!(model.lifecycle().is_none());
    for (id, _) in waiting {
        model.apply(Update::Done {
            command: id,
            outcome: Outcome::Sheet(sheet(1)),
        });
    }
    assert!(model.dialog().is_none());
    // Opened again, it starts at its first step, with no sheet.
    model.select_identity(identity(1));
    model.open_sheet(identity(1), SheetPurpose::Waiting);
    assert_eq!(stage(&model), SheetStage::Explain);
    assert!(matches!(
        lifecycle(&model).flow,
        Flow::Sheet { sheet: None, .. }
    ));
}

#[test]
fn a_lifecycle_dialog_of_one_identity_closes_when_another_is_shown() {
    let mut world = World::active();
    world.identities.push(identity_view(
        2,
        Recovery::Confirmed,
        IdentityStanding::Active,
    ));
    let mut model = ready(&world, false);
    model.open_move(identity(1));
    assert!(model.lifecycle().is_some());
    model.select_identity(identity(2));
    assert!(model.lifecycle().is_none(), "{:?}", model.dialog());
}

#[test]
fn neither_the_code_nor_the_sheet_is_printed_by_debug() {
    let world = World::active();
    let mut model = ready(&world, false);
    model.open_sheet(identity(1), SheetPurpose::Waiting);
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::ShowSheet(_) => Some(Outcome::Sheet(sheet(1))),
        _ => None,
    });
    model.sheet_step(SheetStage::Check);
    type_code(&mut model, CODE);
    let printed = format!("{:?} {:?}", model.dialog(), sheet(1));
    assert!(!printed.contains(CODE), "{printed}");
    assert!(!printed.contains(&CODE[..8]), "{printed}");
    model.confirm();
    let printed = format!("{:?}", model.take_commands());
    assert!(!printed.contains(&CODE[..8]), "{printed}");
}

/// New connection keys of Carol, with `code`.
fn new_keys(code: &str) -> ConnectionChangeView {
    ConnectionChangeView {
        code: code.to_owned(),
        from_card: false,
        new_address: false,
        key_state: 1,
        epoch: 1,
    }
}

/// The keys the review shows, and whether its box is ticked.
fn reviewed(model: &Model) -> (Option<ConnectionChangeView>, bool) {
    match &lifecycle(model).flow {
        Flow::Connection {
            shown, understood, ..
        } => (shown.clone(), *understood),
        _ => panic!("not the review of new keys"),
    }
}

#[test]
fn new_connection_keys_are_confirmed_only_as_shown_and_only_with_the_box_ticked() {
    // `docs/PROTOCOL.md` section 11.4, rule 5: never confirmed for the
    // user, closing is not confirming, and what goes is what was shown.
    let carol = contact(1, 10);
    let mut world = World::active();
    world.contacts[0].connection_change = Some(new_keys("AAAA BBBB CCCC DDDD EEEE FFFF"));
    world.contacts[0].key_changes = Some(1);
    let mut model = ready(&world, false);
    // The row says it with a mark of its own.
    assert!(
        model
            .sidebar_rows()
            .iter()
            .any(|row| row.contact == carol && row.new_keys)
    );
    // Closing the review sends nothing, and the keys keep waiting.
    model.open_connection_change(carol);
    assert_eq!(
        reviewed(&model),
        (Some(new_keys("AAAA BBBB CCCC DDDD EEEE FFFF")), false)
    );
    model.close();
    assert!(model.take_commands().is_empty());
    assert!(model.lifecycle().is_none());
    // Confirming without the box sends nothing either.
    model.open_connection_change(carol);
    model.confirm();
    assert!(model.take_commands().is_empty());
    // Other keys read meanwhile are shown, and untick the box.
    model.set_understood(true);
    world.contacts[0].connection_change = Some(new_keys("GGGG HHHH JJJJ KKKK MMMM NNNN"));
    model.apply(Update::Event(RuntimeEvent::IdentityChanged(identity(1))));
    world.load(&mut model);
    assert_eq!(
        reviewed(&model),
        (Some(new_keys("GGGG HHHH JJJJ KKKK MMMM NNNN")), false)
    );
    // Ticked, exactly the keys shown go.
    model.set_understood(true);
    model.confirm();
    let sent = answer_all(&mut model, |command| {
        matches!(command, Command::ConfirmConnectionChange { .. }).then_some(Outcome::Done)
    });
    assert!(sent.contains(&Command::ConfirmConnectionChange {
        contact: carol,
        shown: new_keys("GGGG HHHH JJJJ KKKK MMMM NNNN"),
    }));
    assert!(model.lifecycle().is_none());
    let notices = model.take_notices();
    assert!(
        notices
            .iter()
            .any(|notice| notice.text.plain() == monolith_ui_model::words::NEW_KEYS_DONE)
    );
    // The move the confirmation covered is not noticed again.
    assert!(!model.moved(carol));
}

#[test]
fn keys_that_changed_or_went_are_not_confirmed() {
    let carol = contact(1, 10);
    let mut world = World::active();
    world.contacts[0].connection_change = Some(new_keys("AAAA BBBB CCCC DDDD EEEE FFFF"));
    let mut model = ready(&world, false);
    // A failure unticks the box and stays in the review.
    model.open_connection_change(carol);
    model.set_understood(true);
    model.confirm();
    answer_all(&mut model, |command| match command {
        Command::ConfirmConnectionChange { .. } => {
            Some(Outcome::Failed(Failure::NotTheChangeShown))
        }
        _ => None,
    });
    assert_eq!(lifecycle(&model).error, Some(Failure::NotTheChangeShown));
    assert!(!reviewed(&model).1);
    // The contacts are read again at once, and the review shows what waits
    // now: here, other keys.
    world.contacts[0].connection_change = Some(new_keys("GGGG HHHH JJJJ KKKK MMMM NNNN"));
    let asked = answer_all(&mut model, |command| world.answer(command));
    assert!(
        asked
            .iter()
            .any(|command| matches!(command, Command::LoadIdentity(id) if *id == identity(1))),
        "{asked:?}"
    );
    world.load(&mut model);
    assert_eq!(
        reviewed(&model).0.map(|shown| shown.code),
        Some("GGGG HHHH JJJJ KKKK MMMM NNNN".to_owned())
    );
    assert!(!reviewed(&model).1);
    // Keys that no longer wait cannot be ticked or confirmed; the main
    // action closes.
    world.contacts[0].connection_change = None;
    model.apply(Update::Event(RuntimeEvent::IdentityChanged(identity(1))));
    world.load(&mut model);
    assert_eq!(reviewed(&model), (None, false));
    model.set_understood(true);
    assert!(!reviewed(&model).1);
    model.confirm();
    assert!(model.take_commands().is_empty());
    assert!(model.lifecycle().is_none());
    // Nothing opens for a contact whose keys do not wait.
    model.open_connection_change(carol);
    assert!(model.lifecycle().is_none());
}

#[test]
fn a_conflict_is_not_new_keys_to_confirm() {
    // The two are told apart: a record in conflict shows its evidence and
    // can only be removed; it never shows keys to confirm.
    let carol = contact(1, 10);
    let mut world = World::active();
    world.contacts[0].standing = ContactStanding::Conflict;
    let mut model = ready(&world, false);
    assert!(
        model
            .sidebar_rows()
            .iter()
            .any(|row| row.contact == carol && !row.new_keys)
    );
    model.open_connection_change(carol);
    assert!(model.lifecycle().is_none());
}
