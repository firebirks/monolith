//! What the runtime offers a front end of the lifecycle of an identity
//! since Stage 4 (`docs/IDENTITY_LIFECYCLE.md` sections 5, 6 and 8): the
//! recovery sheet that waits, its check and its refusal, a move to new
//! keys and the end of an identity with the sheet typed back, the standing
//! of a contact that moved, ended or is in conflict, with the evidence of
//! the conflict, and the refusals of what would never leave. Over the
//! in-memory Tor.
//!
//! Time is paused and advances only when every task waits.

// Test code builds its own inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use core::time::Duration;
use std::io::Cursor;
use std::path::PathBuf;

use common::{
    backup_of, befriend, confirm_both, connect, history, node, node_from_backup, node_in,
    node_signing, run, run_paused,
};
use monolith_core::api::{
    BackupError, CommandError, ContactId, ContactStanding, ContactSummary, Event, IdentityId,
    IdentityStanding, IdentitySummary, KeyChange, MessageStatus, Recovery, RequestMode,
    SaveOutcome, SendError, ServiceState, SheetError, TransferError,
};
use monolith_core::budget::Budgets;
use monolith_core::identity::{Installation, InstallationError, ReadKit};
use monolith_core::runtime::{Runtime, RuntimeOptions};
use monolith_identity::v1::{KIT_QR_LEN, KIT_TYPED_LEN, RecoveryKit};
use monolith_storage::dir::MemoryDir;
use monolith_storage::vault::{KdfParams, Passphrase};
use monolith_tor::{MockNetwork, MockTorBackend};
use tokio::sync::broadcast;

fn options() -> RuntimeOptions {
    RuntimeOptions {
        startup_spread: Duration::ZERO,
        ..RuntimeOptions::default()
    }
}

/// A runtime of an ephemeral installation with one new identity in it,
/// made as a user makes one.
struct Peer {
    runtime: Runtime<MockTorBackend>,
    id: IdentityId,
}

impl Peer {
    async fn new(network: &MockNetwork) -> Self {
        Self::new_in(network, Installation::ephemeral()).await
    }

    async fn new_in(network: &MockNetwork, installation: Installation) -> Self {
        let runtime = Runtime::start(installation, network.backend(), Budgets::new(), options());
        let id = runtime.create_identity(None).await.unwrap();
        until(|| runtime.service_state(&id) == Ok(ServiceState::Available)).await;
        Self { runtime, id }
    }

    fn summary(&self) -> IdentitySummary {
        summary(&self.runtime, &self.id)
    }

    fn card(&self) -> String {
        self.runtime.own_card(&self.id).unwrap()
    }

    /// The typed form of the sheet that waits.
    fn code(&self) -> String {
        self.runtime.kit_sheet(&self.id).unwrap().code.to_string()
    }
}

fn passphrase() -> Passphrase {
    Passphrase::new("correct horse battery staple").unwrap()
}

/// A new folder of the test, by the path Windows resolves for it.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("monolith-core-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let resolved = std::fs::canonicalize(&dir).unwrap();
    let text = resolved.to_string_lossy().into_owned();
    text.strip_prefix(r"\\?\")
        .map_or(resolved.clone(), PathBuf::from)
}

fn contact(
    runtime: &Runtime<MockTorBackend>,
    id: &IdentityId,
    contact: &ContactId,
) -> ContactSummary {
    runtime
        .contacts(id)
        .unwrap()
        .into_iter()
        .find(|summary| summary.contact == *contact)
        .unwrap()
}

fn summary(runtime: &Runtime<MockTorBackend>, id: &IdentityId) -> IdentitySummary {
    runtime
        .identities()
        .into_iter()
        .find(|summary| summary.identity == *id)
        .unwrap()
}

/// Waits, with paused time, until `condition` holds, for up to an hour of
/// test time.
async fn until(condition: impl Fn() -> bool) {
    for _ in 0..36_000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the condition did not come about");
}

/// Waits for an event that `matches`, for up to an hour of test time.
async fn event(events: &mut broadcast::Receiver<Event>, matches: impl Fn(&Event) -> bool) {
    let wait = async {
        loop {
            match events.recv().await {
                Ok(event) if matches(&event) => return,
                Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                Err(broadcast::error::RecvError::Closed) => panic!("the runtime stopped"),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3600), wait)
        .await
        .expect("the event came");
}

/// `code` with one character changed to another of the alphabet.
fn mistyped(code: &str) -> String {
    let mut characters: Vec<char> = code.chars().collect();
    characters[10] = if characters[10] == 'A' { 'B' } else { 'A' };
    characters.into_iter().collect()
}

/// `code` as a user may type it: in lower case, in groups of four with
/// spaces and hyphens between them.
fn as_typed(code: &str) -> String {
    code.to_lowercase()
        .as_bytes()
        .chunks(4)
        .map(|group| core::str::from_utf8(group).unwrap())
        .collect::<Vec<_>>()
        .join(" - ")
}

/// Makes `a` and `b` accepted contacts: `b` takes requests from anyone,
/// `a` imports its card and sends a first message, `b` accepts. Returns
/// the record each made of the other.
async fn befriend_runtimes(a: &Peer, b: &Peer) -> (ContactId, ContactId) {
    b.runtime
        .set_request_mode(&b.id, RequestMode::Open)
        .await
        .unwrap();
    let at_a = a
        .runtime
        .add_contact(&a.id, &b.card())
        .await
        .unwrap()
        .contact;
    a.runtime.send_message(&a.id, &at_a, "hello").await.unwrap();
    until(|| !b.runtime.requests(&b.id).unwrap().is_empty()).await;
    let request = b.runtime.requests(&b.id).unwrap().remove(0);
    let at_b = b.runtime.accept_request(&request.request).await.unwrap();
    until(|| {
        a.runtime.messages(&a.id, &at_a, None, 10).unwrap()[0].status == MessageStatus::Delivered
    })
    .await;
    (at_a, at_b)
}

#[test]
fn a_new_identity_shows_its_sheet_until_the_user_types_it_back() {
    run_paused(async {
        let network = MockNetwork::new();
        let peer = Peer::new(&network).await;
        let other = Peer::new(&network).await;
        let summary = peer.summary();
        assert_eq!(summary.recovery, Recovery::Waiting);
        assert_eq!(summary.standing, IdentityStanding::Active);
        assert_eq!(summary.key_changes, 0);
        assert!(!summary.conflict);
        assert_eq!(summary.key_change, KeyChange::None);

        let sheet = peer.runtime.kit_sheet(&peer.id).unwrap();
        assert_eq!(sheet.qr.len(), KIT_QR_LEN);
        assert_eq!(sheet.code.len(), KIT_TYPED_LEN);
        assert_eq!(sheet.number, 1);
        // Neither form of the secret is printed.
        let printed = format!("{sheet:?} {sheet:#?}");
        assert!(!printed.contains(sheet.code.as_str()), "{printed}");
        assert!(!printed.contains(&sheet.code[..8]), "{printed}");

        // A typing error, the sheet of another identity and input too long
        // to be a code are all mistyped; nothing changes.
        let code = sheet.code.to_string();
        let refused = peer.runtime.confirm_kit(&peer.id, &mistyped(&code)).await;
        assert_eq!(refused, Err(SheetError::Mistyped));
        let refused = peer.runtime.confirm_kit(&peer.id, &other.code()).await;
        assert_eq!(refused, Err(SheetError::Mistyped));
        let refused = peer.runtime.confirm_kit(&peer.id, &"A".repeat(4096)).await;
        assert_eq!(refused, Err(SheetError::Mistyped));
        assert_eq!(peer.summary().recovery, Recovery::Waiting);

        let mut events = peer.runtime.subscribe();
        peer.runtime
            .confirm_kit(&peer.id, &as_typed(&code))
            .await
            .unwrap();
        assert_eq!(peer.summary().recovery, Recovery::Confirmed);
        // The device holds the sheet no more.
        assert_eq!(
            peer.runtime.kit_sheet(&peer.id).err(),
            Some(SheetError::NotNow)
        );
        assert_eq!(
            peer.runtime.confirm_kit(&peer.id, &code).await,
            Err(SheetError::NotNow)
        );
        assert_eq!(
            peer.runtime.decline_kit(&peer.id).await,
            Err(SheetError::NotNow)
        );
        event(
            &mut events,
            |event| matches!(event, Event::IdentityChanged { identity } if *identity == peer.id),
        )
        .await;
        // The other identity changed nothing.
        assert_eq!(other.summary().recovery, Recovery::Waiting);
    });
}

#[test]
fn a_declined_sheet_is_erased_and_never_shown_again() {
    run_paused(async {
        let network = MockNetwork::new();
        let peer = Peer::new(&network).await;
        peer.runtime.decline_kit(&peer.id).await.unwrap();
        assert_eq!(peer.summary().recovery, Recovery::Declined);
        assert_eq!(
            peer.runtime.kit_sheet(&peer.id).err(),
            Some(SheetError::NotNow)
        );
        assert_eq!(
            peer.runtime.decline_kit(&peer.id).await,
            Err(SheetError::NotNow)
        );
        // The identity works as before.
        assert_eq!(peer.summary().standing, IdentityStanding::Active);
    });
}

#[test]
fn a_move_to_new_keys_shows_a_new_sheet_and_reaches_the_contact() {
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let bob = Peer::new(&network).await;
        let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
        let held = |runtime: &Runtime<MockTorBackend>, id: &IdentityId, contact: &ContactId| {
            runtime
                .contacts(id)
                .unwrap()
                .into_iter()
                .find(|summary| summary.contact == *contact)
                .unwrap()
        };
        let before = held(&bob.runtime, &bob.id, &at_bob);
        assert_eq!(before.standing, ContactStanding::Active);
        assert_eq!(before.key_changes, Some(0));

        let first = alice.code();
        alice.runtime.confirm_kit(&alice.id, &first).await.unwrap();
        let mut events = bob.runtime.subscribe();
        // A mistyped sheet moves nothing.
        assert_eq!(
            alice.runtime.rotate(&alice.id, &mistyped(&first)).await,
            Err(SheetError::Mistyped)
        );
        alice
            .runtime
            .rotate(&alice.id, &as_typed(&first))
            .await
            .unwrap();
        let summary = alice.summary();
        assert_eq!(summary.key_changes, 1);
        assert_eq!(summary.recovery, Recovery::Waiting);
        assert_eq!(alice.runtime.kit_sheet(&alice.id).unwrap().number, 2);
        // The sheet the move used signs nothing more.
        assert_eq!(
            alice.runtime.rotate(&alice.id, &first).await,
            Err(SheetError::Used)
        );
        assert_eq!(
            alice.runtime.abandon(&alice.id, &first).await,
            Err(SheetError::Used)
        );

        // Bob learns of the move on a session that stands, or on the next
        // one; the fingerprint stays.
        alice
            .runtime
            .send_message(&alice.id, &at_alice, "moved")
            .await
            .unwrap();
        until(|| held(&bob.runtime, &bob.id, &at_bob).key_changes == Some(1)).await;
        let after = held(&bob.runtime, &bob.id, &at_bob);
        assert_eq!(after.standing, ContactStanding::Active);
        assert_eq!(after.fingerprint, before.fingerprint);
        // Shown once it is durable.
        event(
            &mut events,
            |event| matches!(event, Event::IdentityChanged { identity } if *identity == bob.id),
        )
        .await;
    });
}

#[test]
fn an_ended_contact_takes_no_message_no_file_and_no_card_until_it_is_removed() {
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let bob = Peer::new(&network).await;
        let (_, at_bob) = befriend_runtimes(&alice, &bob).await;
        let card = alice.card();
        let code = alice.code();
        assert_eq!(
            alice.runtime.abandon(&alice.id, &mistyped(&code)).await,
            Err(SheetError::Mistyped)
        );
        alice.runtime.abandon(&alice.id, &code).await.unwrap();
        assert_eq!(alice.summary().standing, IdentityStanding::Ended);
        // An ended identity has no sheet and moves to no new keys.
        assert_eq!(
            alice.runtime.kit_sheet(&alice.id).err(),
            Some(SheetError::NotNow)
        );
        assert_eq!(
            alice.runtime.rotate(&alice.id, &code).await,
            Err(SheetError::NotNow)
        );

        // Bob learns it on a session that stands, or when he next tries
        // to reach her.
        let sent = bob
            .runtime
            .send_message(&bob.id, &at_bob, "are you there")
            .await;
        assert!(
            matches!(sent, Ok(_) | Err(SendError::ContactEnded)),
            "{sent:?}"
        );
        let standing = || bob.runtime.contacts(&bob.id).unwrap()[0].standing;
        until(|| standing() == ContactStanding::Ended).await;

        assert_eq!(
            bob.runtime.send_message(&bob.id, &at_bob, "hello?").await,
            Err(SendError::ContactEnded)
        );
        let offered = bob
            .runtime
            .offer_file(
                &bob.id,
                &at_bob,
                "notes.txt",
                3,
                Box::new(Cursor::new(b"abc".to_vec())),
            )
            .await;
        assert_eq!(offered.err(), Some(TransferError::ContactEnded));
        assert_eq!(
            bob.runtime.add_contact(&bob.id, &card).await.err(),
            Some(CommandError::ContactEnded)
        );
        // Removed, the identity can be added again as a new record.
        bob.runtime.delete_contact(&bob.id, &at_bob).await.unwrap();
        let again = bob.runtime.add_contact(&bob.id, &card).await.unwrap();
        assert_ne!(again.contact, at_bob);
    });
}

#[test]
fn a_contact_in_conflict_shows_the_two_events_and_can_only_be_removed() {
    // The setup of
    // `a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`
    // (tests/lifecycle.rs): Bob holds Alice's rotation, and a backup of
    // Alice ends its restore with the kit of the inception, another event
    // 1. Bob's runtime then shows the record.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let bob_dir = MemoryDir::new();
        let passphrase = Passphrase::new("a second history").unwrap();
        let installation =
            Installation::create(Box::new(bob_dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let mut bob = node_in(installation, &network, 2, 2, 1).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let id = alice.id();
        let copy = backup_of(&alice);
        let first = || ReadKit::Typed(RecoveryKit::from_secret(history(1).kit.secret()).unwrap());
        alice.identity.rotate(&first()).await.unwrap();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        drop((at_alice.unwrap(), at_bob.unwrap()));
        let held_digest = alice.identity.log().events()[1].digest();
        drop(alice);
        let backup = node_from_backup(&network, 1, &copy).await;
        let (backup_link, carol_link) = confirm_both(&backup, &mut carol).await;
        drop((backup_link, carol_link));
        backup.identity.finish_restoring(&first()).await.unwrap();
        // The user ends the wait for the pending contacts (T9): Bob is then
        // dialed with the new keys, and shown the other event 1.
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        let other_digest = backup.identity.log().events()[1].digest();
        let (_, at_bob) = connect(&backup, &mut bob).await;
        assert!(at_bob.is_err());
        let card = backup.identity.card().to_text().to_string();

        let runtime = Runtime::start(
            bob.installation,
            network.backend(),
            Budgets::new(),
            options(),
        );
        let me = bob.identity.id();
        let contact = bob.identity.contact_id(&id).unwrap();
        let listed = runtime.contacts(&me).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].standing, ContactStanding::Conflict);
        let evidence = runtime.conflict(&me, &contact).unwrap().unwrap();
        assert_eq!(evidence.sequence, 1);
        let text = |digest: [u8; 32]| {
            let plain = monolith_identity::base32::encode(&digest);
            assert!(evidence.other.replace(' ', "").len() == plain.len());
            plain
        };
        assert_eq!(
            evidence.held.as_ref().unwrap().replace(' ', ""),
            text(held_digest)
        );
        assert_eq!(evidence.other.replace(' ', ""), text(other_digest));
        assert_ne!(evidence.held.as_deref(), Some(evidence.other.as_str()));

        // Nothing would leave, and no card changes the record.
        assert_eq!(
            runtime.send_message(&me, &contact, "hello").await,
            Err(SendError::ContactEnded)
        );
        assert_eq!(
            runtime.add_contact(&me, &card).await.err(),
            Some(CommandError::ContactEnded)
        );
        runtime.delete_contact(&me, &contact).await.unwrap();
        assert!(runtime.contacts(&me).unwrap().is_empty());
        assert_eq!(
            runtime.conflict(&me, &contact),
            Err(CommandError::UnknownContact)
        );
        drop((backup.service, carol.service));
    });
}

#[test]
fn a_backup_restores_a_restoring_profile_that_recovers_with_the_last_sheet() {
    // `docs/IDENTITY_LIFECYCLE.md` section 6.2: a backup made before a move
    // to new keys is restored on another device; the contact gives the
    // event the backup lacks, the sheet the move used is refused, and the
    // sheet made by the move ends the recovery, with new connection keys.
    run_paused(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let alice = Peer::new_in(&network, installation).await;
        let bob = Peer::new(&network).await;
        let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
        let identity = alice.summary();

        // The backup, saved as a new file and never over one.
        let folder = scratch("backup");
        let path = folder.join("profile.backup");
        assert_eq!(
            alice.runtime.save_backup(&path).await,
            Ok(SaveOutcome::Saved)
        );
        assert_eq!(
            alice.runtime.save_backup(&path).await,
            Err(BackupError::Exists)
        );
        let backup = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        // A session that writes nothing has no profile to back up.
        assert_eq!(
            bob.runtime.save_backup(&scratch("none").join("x")).await,
            Err(BackupError::NoProfile)
        );

        // Then Alice moves to new keys, Bob follows, and the device is
        // lost. Her sheets: the one the move used, and the one it made.
        let used = alice.code();
        alice.runtime.rotate(&alice.id, &used).await.unwrap();
        let last = alice.code();
        alice
            .runtime
            .send_message(&alice.id, &at_alice, "moved")
            .await
            .unwrap();
        until(|| contact(&bob.runtime, &bob.id, &at_bob).key_changes == Some(1)).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
        drop(alice);

        // The wrong passphrase, and a folder that holds a profile already,
        // restore nothing.
        assert!(matches!(
            Installation::restore_backup(
                Box::new(MemoryDir::new()),
                &backup,
                &Passphrase::new("wrong").unwrap()
            ),
            Err(InstallationError::Storage(_))
        ));
        assert!(matches!(
            Installation::restore_backup(Box::new(dir), &backup, &passphrase()),
            Err(InstallationError::Storage(_))
        ));
        let (restored, _) =
            Installation::restore_backup(Box::new(MemoryDir::new()), &backup, &passphrase())
                .unwrap();
        // The messages are not in a backup.
        assert!(restored.message_store_missing());
        let runtime = Runtime::start(restored, network.backend(), Budgets::new(), options());
        let id = identity.identity;
        let summary = summary(&runtime, &id);
        assert_eq!(summary.standing, IdentityStanding::Restoring);
        assert_eq!(summary.recovery, Recovery::WaitingElsewhere);
        assert_eq!(summary.key_changes, 0);
        assert_eq!(summary.fingerprint, identity.fingerprint);
        // A restoring identity rotates only to end its restore.
        assert_eq!(runtime.rotate(&id, &last).await, Err(SheetError::NotNow));
        assert_eq!(runtime.restore_progress(&id).unwrap().held, 1);
        assert!(runtime.restore_progress(&id).unwrap().reached.is_empty());

        // Bob gives the event the backup lacks.
        assert_eq!(runtime.ask_contacts(&id).unwrap(), 1);
        until(|| {
            runtime
                .restore_progress(&id)
                .unwrap()
                .reached
                .first()
                .is_some_and(|reached| reached.count == 2)
        })
        .await;
        let progress = runtime.restore_progress(&id).unwrap();
        assert_eq!(progress.held, 2);
        assert_eq!(progress.reached.len(), 1);
        assert_eq!(progress.reached[0].contact, Some(at_alice));
        assert_eq!(progress.reached[0].fingerprint, bob.summary().fingerprint);
        // The sheet the move used is refused; a mistyped one too.
        assert_eq!(
            runtime.finish_restoring(&id, &used).await,
            Err(SheetError::Used)
        );
        assert_eq!(
            runtime.finish_restoring(&id, &mistyped(&last)).await,
            Err(SheetError::Mistyped)
        );
        runtime.finish_restoring(&id, &last).await.unwrap();
        let summary = self::summary(&runtime, &id);
        assert_eq!(summary.standing, IdentityStanding::Active);
        assert_eq!(summary.key_changes, 2);
        assert_eq!(summary.recovery, Recovery::Waiting);
        assert!(runtime.restore_progress(&id).unwrap().reached.is_empty());

        // The identity answers with the new keys at once. Bob, pending, is
        // checked once in the first round, and shown the move at a check
        // after it, with the new connection keys
        // (`docs/STAGE4_1_RECOVERY.md` section 4). The change ends once
        // Bob confirmed a session made with them.
        assert_eq!(summary.key_change, KeyChange::Switched);
        for _ in 0..10 {
            if contact(&bob.runtime, &bob.id, &at_bob).key_changes == Some(2) {
                break;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            let _ = runtime.ask_contacts(&id);
        }
        assert_eq!(contact(&bob.runtime, &bob.id, &at_bob).key_changes, Some(2));
        // A session made once the switch is durable is made with the new
        // keys.
        for _ in 0..10 {
            if self::summary(&runtime, &id).key_change == KeyChange::None {
                break;
            }
            runtime.close_sessions(&id, &at_alice).unwrap();
            assert_eq!(runtime.ask_contacts(&id).unwrap(), 1);
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
        assert_eq!(self::summary(&runtime, &id).key_change, KeyChange::None);
        assert_eq!(
            contact(&bob.runtime, &bob.id, &at_bob).standing,
            ContactStanding::Active
        );
        runtime.send_message(&id, &at_alice, "back").await.unwrap();
        until(|| {
            runtime.messages(&id, &at_alice, None, 10).unwrap()[0].status
                == MessageStatus::Delivered
        })
        .await;
    });
}

#[test]
fn a_classical_backup_is_refused_and_nothing_is_written() {
    let mut classical = b"MNLTVLT\0".to_vec();
    classical.extend_from_slice(&1_u16.to_be_bytes());
    classical.extend_from_slice(&[0xA5; 4096]);
    let dir = MemoryDir::new();
    assert!(matches!(
        Installation::restore_backup(Box::new(dir.clone()), &classical, &passphrase()),
        Err(InstallationError::ClassicalProfile)
    ));
    assert!(dir.names().is_empty());
}
