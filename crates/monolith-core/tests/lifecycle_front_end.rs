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
    AttemptOutcome, BackupAgainst, BackupChanges, BackupError, BackupNeeded, BackupStanding,
    CheckError, CommandError, ConnectionChange, ContactId, ContactStanding, ContactSummary,
    EarlierContact, EarlierStatus, Event, FirstRound, HeadAgainst, IdentityId, IdentityStanding,
    IdentitySummary, KeyChange, MessageStatus, Recovery, RecoveryCounts, RequestMode, RestoreState,
    SaveOutcome, SendError, ServiceState, SheetCheck, SheetError, SheetStanding, TransferError,
};
use monolith_core::budget::Budgets;
use monolith_core::identity::{Installation, InstallationError, ReadKit};
use monolith_core::runtime::{Runtime, RuntimeOptions};
use monolith_identity::v1::{KIT_QR_LEN, KIT_TYPED_LEN, RecoveryKit};
use monolith_protocol::v1::{Ended, Standing, VerifiedCredential};
use monolith_storage::dir::{CrashOutcome, KITS, MemoryDir, VAULT, VaultDir};
use monolith_storage::vault::{KdfParams, Passphrase, Vault, read_backup};
use monolith_tor::{Bootstrap, MockNetwork, MockTorBackend};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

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

/// The connection code of the transport keys of `credential`, written
/// here as `docs/PROTOCOL.md` section 11.1 and the API say it apart from
/// the runtime's own code: the first 15 bytes of their transport
/// commitment in base32, in groups of four.
fn code_of(credential: &VerifiedCredential) -> String {
    let text = monolith_identity::base32::encode(&credential.transport_commitment()[..15]);
    text.as_bytes()
        .chunks(4)
        .map(|group| core::str::from_utf8(group).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The status of the message of `contact` whose text is `text`, if one is
/// there.
fn status_of(
    runtime: &Runtime<MockTorBackend>,
    id: &IdentityId,
    contact: &ContactId,
    text: &str,
) -> Option<MessageStatus> {
    runtime
        .messages(id, contact, None, 50)
        .unwrap()
        .into_iter()
        .find(|message| message.text == text)
        .map(|message| message.status)
}

/// The texts of the conversation of `contact`, oldest first.
fn texts_of(
    runtime: &Runtime<MockTorBackend>,
    id: &IdentityId,
    contact: &ContactId,
) -> Vec<String> {
    let mut messages = runtime.messages(id, contact, None, 50).unwrap();
    messages.sort_by_key(|message| message.reference.sequence);
    messages.into_iter().map(|message| message.text).collect()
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

/// A profile in a folder of memory with one new identity: what a user
/// runs on one device, to close and open again.
async fn persistent(network: &MockNetwork) -> (Peer, MemoryDir) {
    let dir = MemoryDir::new();
    let installation =
        Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
    (Peer::new_in(network, installation).await, dir)
}

/// Closes the app of `peer`: its runtime stops, and its identity is
/// offline until the profile is opened again.
async fn close(peer: Peer) -> IdentityId {
    peer.runtime.shutdown(Duration::from_secs(5)).await;
    peer.id
}

/// Opens again the profile of `dir`, from what it wrote last, and waits
/// for the service of its identity `id`.
async fn open(network: &MockNetwork, dir: &MemoryDir, id: IdentityId) -> (Peer, MemoryDir) {
    let dir = dir.restart(CrashOutcome::ALL[0]);
    let (installation, _) = Installation::open(Box::new(dir.clone()), &passphrase()).unwrap();
    let runtime = Runtime::start(installation, network.backend(), Budgets::new(), options());
    until(|| runtime.service_state(&id) == Ok(ServiceState::Available)).await;
    (Peer { runtime, id }, dir)
}

/// A backup of the profile of `peer`, saved as a user saves one.
async fn saved_backup(peer: &Peer) -> Vec<u8> {
    let folder = scratch(&format!("backup-{}", peer.summary().fingerprint));
    let path = folder.join("profile.backup");
    assert_eq!(
        peer.runtime.save_backup(&path).await,
        Ok(SaveOutcome::Saved)
    );
    let backup = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_dir_all(&folder);
    backup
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

        // A conflict is not new keys to confirm: none are shown, and none
        // can be confirmed.
        assert_eq!(listed[0].connection_change, None);
        let any = ConnectionChange {
            code: code_of(&backup.identity.credential()),
            from_card: false,
            new_address: false,
            key_state: 1,
            epoch: 1,
        };
        assert_eq!(
            runtime.confirm_connection_change(&me, &contact, &any).await,
            Err(CommandError::ContactEnded)
        );
        assert_eq!(
            runtime.contacts(&me).unwrap()[0].standing,
            ContactStanding::Conflict
        );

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
fn a_contact_in_conflict_with_new_keys_waiting_shows_none_and_none_can_be_confirmed() {
    // `docs/STAGE4_1_RECOVERY.md` section 4.7: a conflict stays apart from
    // new keys. Bob holds new connection keys of Alice that wait for him
    // (`docs/PROTOCOL.md` section 11.4, rule 5) when another event 1 of
    // hers reaches him: the record is in conflict, and the keys that
    // waited are still in it. The record shows no keys to confirm, and
    // even the exact keys that wait are not confirmed.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let bob_dir = MemoryDir::new();
        let passphrase = Passphrase::new("new keys then a conflict").unwrap();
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
        // Alice changes her connection keys while Bob is away, and ends the
        // change herself: Bob is then dialed with keys he must confirm.
        alice.identity.begin_change().await.unwrap();
        let change = alice.identity.change_id().unwrap();
        assert!(alice.identity.switch_change(change, true).await.unwrap());
        assert!(alice.identity.finish_change(change, true).await.unwrap());
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        assert_eq!(
            at_bob.unwrap().admission.standing,
            Standing::PendingSuccessor
        );
        drop(at_alice);
        let successor = alice.identity.credential();
        let held = bob.identity.contact(&id).unwrap().held.unwrap();
        assert_eq!(held.credentials().pending_successor(), Some(&successor));
        drop(alice);
        // A backup of Alice ends its restore with the kit of the inception,
        // another event 1, and reaches Bob.
        let backup = node_from_backup(&network, 1, &copy).await;
        let (backup_link, carol_link) = confirm_both(&backup, &mut carol).await;
        drop((backup_link, carol_link));
        backup.identity.finish_restoring(&first()).await.unwrap();
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        let (_, at_bob) = connect(&backup, &mut bob).await;
        assert!(at_bob.is_err());
        let held = bob.identity.contact(&id).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Conflict));
        assert_eq!(held.credentials().pending_successor(), Some(&successor));

        let runtime = Runtime::start(
            bob.installation,
            network.backend(),
            Budgets::new(),
            options(),
        );
        let me = bob.identity.id();
        let contact = bob.identity.contact_id(&id).unwrap();
        let listed = runtime.contacts(&me).unwrap();
        assert_eq!(listed[0].standing, ContactStanding::Conflict);
        assert_eq!(listed[0].connection_change, None);
        let exact = ConnectionChange {
            code: code_of(&successor),
            from_card: false,
            new_address: false,
            key_state: successor.sequence(),
            epoch: successor.epoch().get(),
        };
        assert_eq!(
            runtime
                .confirm_connection_change(&me, &contact, &exact)
                .await,
            Err(CommandError::ContactEnded)
        );
        assert_eq!(
            runtime.contacts(&me).unwrap()[0].standing,
            ContactStanding::Conflict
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

/// Alice in a profile on disk, befriended with Bob, her backup saved, and
/// her device lost: the runtime of the restored profile, Bob, the records
/// each holds of the other, and the code of the sheet that waits.
async fn restored_runtime(
    network: &MockNetwork,
) -> (
    Runtime<MockTorBackend>,
    IdentityId,
    Peer,
    ContactId,
    ContactId,
    String,
) {
    let installation =
        Installation::create(Box::new(MemoryDir::new()), &passphrase(), KdfParams::FLOOR).unwrap();
    let alice = Peer::new_in(network, installation).await;
    let bob = Peer::new(network).await;
    let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
    let code = alice.code();
    let folder = scratch(&format!("recovered-{}", alice.summary().fingerprint));
    let path = folder.join("profile.backup");
    assert_eq!(
        alice.runtime.save_backup(&path).await,
        Ok(SaveOutcome::Saved)
    );
    let backup = std::fs::read(&path).unwrap();
    let _ = std::fs::remove_dir_all(&folder);
    let id = alice.id;
    alice.runtime.shutdown(Duration::from_secs(5)).await;
    drop(alice);
    let (restored, _) =
        Installation::restore_backup(Box::new(MemoryDir::new()), &backup, &passphrase()).unwrap();
    let runtime = Runtime::start(restored, network.backend(), Budgets::new(), options());
    (runtime, id, bob, at_alice, at_bob, code)
}

#[test]
fn the_first_round_counts_no_attempt_while_tor_is_not_ready() {
    // `docs/STAGE4_1_RECOVERY.md` section 4.4, case 23: finished offline,
    // the identity is "Recovered on this device"; dials made while this
    // device's Tor is not ready count for nothing. Once it is, the round
    // begins, Bob is tried once, and is shown the move at a check after it.
    run_paused(async {
        let network = MockNetwork::new();
        let (runtime, id, bob, at_alice, at_bob, code) = restored_runtime(&network).await;
        assert_eq!(summary(&runtime, &id).restore, RestoreState::Restoring);
        network.set_readiness(false, Bootstrap::InProgress(50));
        runtime.finish_restoring(&id, &code).await.unwrap();
        assert_eq!(summary(&runtime, &id).backup_needed, BackupNeeded::Asked);
        let view = runtime.recovery(&id).unwrap();
        assert_eq!(view.state, RestoreState::Recovered);
        assert_eq!(summary(&runtime, &id).restore, RestoreState::Recovered);
        assert!(view.confirmation_due);
        assert_eq!(view.round, Some(FirstRound::NotBegun));
        assert_eq!(
            view.contacts,
            vec![EarlierContact {
                contact: at_alice,
                status: EarlierStatus::Prepared
            }]
        );
        assert_eq!(view.sheets.listed.len(), 1);
        assert_eq!(view.sheets.earlier, 0);
        tokio::time::sleep(Duration::from_secs(1800)).await;
        let _ = runtime.ask_contacts(&id);
        tokio::time::sleep(Duration::from_secs(600)).await;
        let view = runtime.recovery(&id).unwrap();
        assert_eq!(view.round, Some(FirstRound::NotBegun));
        assert_eq!(view.contacts[0].status, EarlierStatus::Prepared);
        assert_eq!(contact(&bob.runtime, &bob.id, &at_bob).key_changes, Some(0));

        let mut events = runtime.subscribe();
        network.set_readiness(true, Bootstrap::Done);
        runtime.ask_contacts(&id).unwrap();
        event(
            &mut events,
            |event| matches!(event, Event::IdentityChanged { identity } if *identity == id),
        )
        .await;
        until(|| runtime.recovery(&id).unwrap().round == Some(FirstRound::Over)).await;
        assert!(matches!(
            runtime.recovery(&id).unwrap().contacts[0].status,
            EarlierStatus::Attempted {
                outcome: AttemptOutcome::Answered,
                ..
            }
        ));
        assert_eq!(summary(&runtime, &id).restore, RestoreState::Telling);
        // The check of the round showed nothing; the next one shows the
        // move, and the successor follows on the session after it.
        assert_eq!(contact(&bob.runtime, &bob.id, &at_bob).key_changes, Some(0));
        let _ = runtime.close_sessions(&id, &at_alice);
        runtime.ask_contacts(&id).unwrap();
        until(|| contact(&bob.runtime, &bob.id, &at_bob).key_changes == Some(1)).await;
        until(|| runtime.recovery(&id).unwrap().state == RestoreState::Told).await;
        let view = runtime.recovery(&id).unwrap();
        assert!(view.contacts.is_empty());
        assert_eq!(view.round, None);
        assert_eq!(
            view.summary,
            Some(RecoveryCounts {
                told: 1,
                removed: 0,
                not_waited: 0
            })
        );
        assert!(!view.confirmation_due);
        runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn a_pending_contact_is_checked_again_on_its_schedule() {
    // Section 5: after the first round each pending contact is checked
    // again on the schedule of queued messages, with nothing asked by the
    // user, until it is shown the move.
    run_paused(async {
        let network = MockNetwork::new();
        let (runtime, id, bob, _at_alice, at_bob, code) = restored_runtime(&network).await;
        until(|| runtime.service_state(&id) == Ok(ServiceState::Available)).await;
        runtime.finish_restoring(&id, &code).await.unwrap();
        until(|| contact(&bob.runtime, &bob.id, &at_bob).key_changes == Some(1)).await;
        until(|| runtime.recovery(&id).unwrap().state == RestoreState::Told).await;
        runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys() {
    // Section 4.5 (RD10, RD12): the list the confirmation shows, then T9.
    // The contact that was pending gets the new state with its card, and
    // the new keys wait there for its user (`docs/PROTOCOL.md` section
    // 11.4, rule 5): no message goes either way until then. A card of the
    // new state that the user adds to the same record brings the same keys
    // as the user's own, and confirms nothing (rule 5). The confirmation
    // itself is
    // `a_contact_no_longer_waited_for_confirms_the_new_keys_and_the_conversation_goes_on`;
    // a new record made from the new card also talks, in a new
    // conversation.
    run_paused(async {
        let network = MockNetwork::new();
        let (runtime, id, bob, at_alice, at_bob, code) = restored_runtime(&network).await;
        let old_card = runtime.own_card(&id).unwrap();
        network.set_readiness(false, Bootstrap::InProgress(50));
        runtime.finish_restoring(&id, &code).await.unwrap();
        assert_eq!(runtime.pending_contacts(&id).unwrap(), vec![at_alice]);
        // The list of contacts says which one waits, for the words of its
        // removal (section 11.2).
        assert!(contact(&runtime, &id, &at_alice).waiting);
        runtime.postpone_backup(&id).await.unwrap();
        assert_eq!(
            summary(&runtime, &id).backup_needed,
            BackupNeeded::Postponed
        );
        runtime.finish_key_change(&id).await.unwrap();
        // The end of the change of connection keys asks again (RD6).
        assert_eq!(summary(&runtime, &id).backup_needed, BackupNeeded::Asked);
        assert!(runtime.pending_contacts(&id).unwrap().is_empty());
        assert!(!contact(&runtime, &id, &at_alice).waiting);
        let view = runtime.recovery(&id).unwrap();
        assert_eq!(view.state, RestoreState::Told);
        assert_eq!(
            view.summary,
            Some(RecoveryCounts {
                told: 0,
                removed: 0,
                not_waited: 1
            })
        );
        assert_eq!(summary(&runtime, &id).key_change, KeyChange::None);
        network.set_readiness(true, Bootstrap::Done);
        let status =
            |at: &Runtime<MockTorBackend>, of: &IdentityId, with: &ContactId, text: &str| {
                at.messages(of, with, None, 50)
                    .unwrap()
                    .into_iter()
                    .find(|message| message.text == text)
                    .map(|message| message.status)
            };
        bob.runtime
            .send_message(&bob.id, &at_bob, "from bob")
            .await
            .unwrap();
        runtime
            .send_message(&id, &at_alice, "from alice")
            .await
            .unwrap();
        // Bob's first dial, with the old keys, proves other keys than those
        // dialed; the next fetches the new state with his card (section
        // 18.2).
        bob.runtime.connect(&bob.id, &at_bob).unwrap();
        until(|| contact(&bob.runtime, &bob.id, &at_bob).key_changes == Some(1)).await;
        assert!(!contact(&bob.runtime, &bob.id, &at_bob).card_waiting);
        assert_eq!(
            contact(&bob.runtime, &bob.id, &at_bob).standing,
            ContactStanding::Active
        );
        // The new keys wait for Bob's user: nothing is delivered.
        until(|| {
            contact(&bob.runtime, &bob.id, &at_bob)
                .connection_change
                .is_some()
        })
        .await;
        let presented = contact(&bob.runtime, &bob.id, &at_bob)
            .connection_change
            .unwrap();
        assert_eq!(presented.code, summary(&runtime, &id).connection_code);
        assert!(!presented.from_card);
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(
            status(&bob.runtime, &bob.id, &at_bob, "from bob"),
            Some(MessageStatus::Queued)
        );
        assert_eq!(
            status(&runtime, &id, &at_alice, "from alice"),
            Some(MessageStatus::Queued)
        );
        // Importing the new card for the record that holds the old keys
        // does not confirm them either (rule 5: a card imported for an
        // accepted contact brings a pending successor, never active keys).
        // Once its credential is fetched, the keys that wait are the same,
        // now from the card the user added, which no key a peer presents
        // can displace.
        let new_card = runtime.own_card(&id).unwrap();
        assert_ne!(new_card, old_card);
        bob.runtime.add_contact(&bob.id, &new_card).await.unwrap();
        let _ = bob.runtime.connect(&bob.id, &at_bob);
        until(|| {
            contact(&bob.runtime, &bob.id, &at_bob)
                .connection_change
                .is_some_and(|keys| keys.from_card)
        })
        .await;
        let imported = contact(&bob.runtime, &bob.id, &at_bob)
            .connection_change
            .unwrap();
        assert_eq!(imported.code, presented.code);
        assert_eq!(
            (imported.key_state, imported.epoch),
            (presented.key_state, presented.epoch)
        );
        assert!(!contact(&bob.runtime, &bob.id, &at_bob).card_waiting);
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(
            status(&bob.runtime, &bob.id, &at_bob, "from bob"),
            Some(MessageStatus::Queued)
        );
        // A new record made from the new card talks at once, in a new
        // conversation: the queue of the old record is never sent.
        bob.runtime.delete_contact(&bob.id, &at_bob).await.unwrap();
        let again = bob
            .runtime
            .add_contact(&bob.id, &new_card)
            .await
            .unwrap()
            .contact;
        bob.runtime
            .send_message(&bob.id, &again, "bob again")
            .await
            .unwrap();
        until(|| status(&runtime, &id, &at_alice, "bob again") == Some(MessageStatus::Received))
            .await;
        until(|| {
            status(&bob.runtime, &bob.id, &again, "from alice") == Some(MessageStatus::Received)
        })
        .await;
        assert_eq!(status(&runtime, &id, &at_alice, "from bob"), None);
        runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn a_contact_no_longer_waited_for_confirms_the_new_keys_and_the_conversation_goes_on() {
    // P-4, through the runtime as both front ends use it
    // (`docs/STAGE4_1_IMPLEMENTATION.md` section 15): Alice and Bob talk.
    // Alice loses her device and recovers on a new one while Bob is
    // offline, and ends the wait for him (T9). Bob comes back: his record
    // of Alice shows new connection keys to confirm, with the code her
    // identity shows, and nothing goes either way. He leaves them, closes
    // the app and opens it again: they still wait. Keys other than those
    // shown are refused, and change nothing. He confirms them: the same
    // record and conversation go on, still verified, the messages queued
    // on both sides are delivered, and new ones go too.
    run_paused(async {
        let network = MockNetwork::new();
        let (alice, alice_dir) = persistent(&network).await;
        let (bob, bob_dir) = persistent(&network).await;
        let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
        bob.runtime
            .send_message(&bob.id, &at_bob, "hi alice")
            .await
            .unwrap();
        until(|| {
            status_of(&alice.runtime, &alice.id, &at_alice, "hi alice")
                == Some(MessageStatus::Received)
        })
        .await;
        bob.runtime
            .set_contact_verified(&bob.id, &at_bob, true)
            .await
            .unwrap();
        let before = contact(&bob.runtime, &bob.id, &at_bob);
        assert_eq!(before.connection_change, None);
        assert_eq!(before.key_changes, Some(0));

        // Alice saves a backup, and her device is lost.
        let code = alice.code();
        let backup = saved_backup(&alice).await;
        let id = close(alice).await;
        drop(alice_dir);

        // Bob writes to her, then goes offline.
        bob.runtime
            .send_message(&bob.id, &at_bob, "where are you")
            .await
            .unwrap();
        let bob_id = close(bob).await;

        // Alice recovers on a new device and ends the wait for Bob.
        let (restored, _) =
            Installation::restore_backup(Box::new(MemoryDir::new()), &backup, &passphrase())
                .unwrap();
        let runtime = Runtime::start(restored, network.backend(), Budgets::new(), options());
        until(|| runtime.service_state(&id) == Ok(ServiceState::Available)).await;
        runtime.finish_restoring(&id, &code).await.unwrap();
        assert_eq!(runtime.pending_contacts(&id).unwrap(), vec![at_alice]);
        runtime.finish_key_change(&id).await.unwrap();
        assert!(runtime.pending_contacts(&id).unwrap().is_empty());
        runtime
            .send_message(&id, &at_alice, "back on a new device")
            .await
            .unwrap();
        let alice_code = summary(&runtime, &id).connection_code;
        assert_eq!(
            alice_code,
            code_of(&runtime.local_identity(&id).unwrap().credential())
        );

        // Bob comes back: his record of Alice shows her new keys, with the
        // code her identity shows.
        let (bob, bob_dir) = open(&network, &bob_dir, bob_id).await;
        until(|| {
            contact(&bob.runtime, &bob.id, &at_bob)
                .connection_change
                .is_some()
        })
        .await;
        let waiting = contact(&bob.runtime, &bob.id, &at_bob);
        let shown = waiting.connection_change.clone().unwrap();
        assert_eq!(shown.code, alice_code);
        assert!(!shown.from_card);
        // A recovery keeps the address of the identity (RD4).
        assert!(!shown.new_address);
        assert_eq!(shown.key_state, 1);
        assert_eq!(waiting.key_changes, Some(1));
        assert_eq!(waiting.standing, ContactStanding::Active);
        assert!(waiting.verified);
        // Nothing goes either way while they wait (rule 5).
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(
            status_of(&bob.runtime, &bob.id, &at_bob, "where are you"),
            Some(MessageStatus::Queued)
        );
        assert_eq!(
            status_of(&runtime, &id, &at_alice, "back on a new device"),
            Some(MessageStatus::Queued)
        );
        assert_eq!(
            status_of(&bob.runtime, &bob.id, &at_bob, "back on a new device"),
            None
        );

        // Postponed: Bob closes the app and opens it again, and the same
        // keys still wait.
        let bob_id = close(bob).await;
        let (bob, _bob_dir) = open(&network, &bob_dir, bob_id).await;
        assert_eq!(
            contact(&bob.runtime, &bob.id, &at_bob).connection_change,
            Some(shown.clone())
        );

        // Keys other than those shown are refused, and change nothing.
        let mut later = shown.clone();
        later.epoch += 1;
        let mut other = shown.clone();
        other.code = "AAAA AAAA AAAA AAAA AAAA AAAA".to_owned();
        for wrong in [later, other] {
            assert_eq!(
                bob.runtime
                    .confirm_connection_change(&bob.id, &at_bob, &wrong)
                    .await,
                Err(CommandError::NotTheChangeShown)
            );
        }
        assert_eq!(
            contact(&bob.runtime, &bob.id, &at_bob).connection_change,
            Some(shown.clone())
        );

        // Confirmed: the same record, its conversation and its queue go on.
        bob.runtime
            .confirm_connection_change(&bob.id, &at_bob, &shown)
            .await
            .unwrap();
        let confirmed = contact(&bob.runtime, &bob.id, &at_bob);
        assert_eq!(confirmed.connection_change, None);
        assert!(confirmed.verified);
        assert_eq!(confirmed.standing, ContactStanding::Active);
        assert_eq!(
            bob.runtime
                .confirm_connection_change(&bob.id, &at_bob, &shown)
                .await,
            Err(CommandError::NotTheChangeShown)
        );
        until(|| {
            status_of(&runtime, &id, &at_alice, "where are you") == Some(MessageStatus::Received)
        })
        .await;
        until(|| {
            status_of(&bob.runtime, &bob.id, &at_bob, "where are you")
                == Some(MessageStatus::Delivered)
        })
        .await;
        until(|| {
            status_of(&bob.runtime, &bob.id, &at_bob, "back on a new device")
                == Some(MessageStatus::Received)
        })
        .await;
        bob.runtime
            .send_message(&bob.id, &at_bob, "good to have you back")
            .await
            .unwrap();
        until(|| {
            status_of(&runtime, &id, &at_alice, "good to have you back")
                == Some(MessageStatus::Received)
        })
        .await;
        assert_eq!(
            texts_of(&bob.runtime, &bob.id, &at_bob),
            [
                "hello",
                "hi alice",
                "where are you",
                "back on a new device",
                "good to have you back"
            ]
        );
        assert_eq!(bob.runtime.contacts(&bob.id).unwrap().len(), 1);
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn new_keys_of_a_change_ended_without_a_recovery_are_confirmed_the_same_way() {
    // The change of connection keys of `docs/PROTOCOL.md` section 11.4,
    // outside a recovery. The product begins one only when a recovery
    // ends, so this one is begun through the core, as the development node
    // does; everything else goes through the runtime. Bob is offline while
    // Alice's identity announces its new keys and while her user ends the
    // change: he never gets them through the keys he holds, so they wait
    // for him, and once he confirms them the conversation goes on.
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let (bob, bob_dir) = persistent(&network).await;
        let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
        let bob_id = close(bob).await;
        alice
            .runtime
            .local_identity(&alice.id)
            .unwrap()
            .begin_change()
            .await
            .unwrap();
        assert_eq!(alice.summary().key_change, KeyChange::Announcing);
        alice.runtime.finish_key_change(&alice.id).await.unwrap();
        assert_eq!(alice.summary().key_change, KeyChange::None);
        alice
            .runtime
            .send_message(&alice.id, &at_alice, "new keys here")
            .await
            .unwrap();

        let (bob, _) = open(&network, &bob_dir, bob_id).await;
        until(|| {
            contact(&bob.runtime, &bob.id, &at_bob)
                .connection_change
                .is_some()
        })
        .await;
        let waiting = contact(&bob.runtime, &bob.id, &at_bob);
        let shown = waiting.connection_change.clone().unwrap();
        assert_eq!(shown.code, alice.summary().connection_code);
        assert!(!shown.from_card);
        assert!(!shown.new_address);
        assert_eq!((shown.key_state, shown.epoch), (0, 2));
        assert_eq!(waiting.key_changes, Some(0));
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(
            status_of(&alice.runtime, &alice.id, &at_alice, "new keys here"),
            Some(MessageStatus::Queued)
        );

        bob.runtime
            .confirm_connection_change(&bob.id, &at_bob, &shown)
            .await
            .unwrap();
        until(|| {
            status_of(&bob.runtime, &bob.id, &at_bob, "new keys here")
                == Some(MessageStatus::Received)
        })
        .await;
        bob.runtime
            .send_message(&bob.id, &at_bob, "got them")
            .await
            .unwrap();
        until(|| {
            status_of(&alice.runtime, &alice.id, &at_alice, "got them")
                == Some(MessageStatus::Received)
        })
        .await;
        assert_eq!(
            texts_of(&bob.runtime, &bob.id, &at_bob),
            ["hello", "new keys here", "got them"]
        );
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn new_keys_from_a_card_imported_for_an_accepted_contact_are_confirmed_the_same_way() {
    // `docs/PROTOCOL.md` section 11.4, rule 5, case 36 of
    // `docs/STAGE4_1_RECOVERY.md`: Bob missed a change of Alice's keys and
    // imports her new card into the record he holds. The import confirms
    // nothing: the keys wait as keys from a card, and nothing is
    // delivered. Confirmed as shown, the same record and conversation go
    // on.
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let (bob, bob_dir) = persistent(&network).await;
        let (at_alice, at_bob) = befriend_runtimes(&alice, &bob).await;
        let bob_id = close(bob).await;
        alice
            .runtime
            .local_identity(&alice.id)
            .unwrap()
            .begin_change()
            .await
            .unwrap();
        alice.runtime.finish_key_change(&alice.id).await.unwrap();
        alice
            .runtime
            .send_message(&alice.id, &at_alice, "from my new keys")
            .await
            .unwrap();
        let new_card = alice.runtime.own_card(&alice.id).unwrap();

        let (bob, _) = open(&network, &bob_dir, bob_id).await;
        bob.runtime.add_contact(&bob.id, &new_card).await.unwrap();
        assert_eq!(bob.runtime.contacts(&bob.id).unwrap().len(), 1);
        let _ = bob.runtime.connect(&bob.id, &at_bob);
        until(|| {
            contact(&bob.runtime, &bob.id, &at_bob)
                .connection_change
                .is_some_and(|keys| keys.from_card)
        })
        .await;
        let shown = contact(&bob.runtime, &bob.id, &at_bob)
            .connection_change
            .unwrap();
        assert_eq!(shown.code, alice.summary().connection_code);
        assert!(!shown.new_address);
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(
            status_of(&alice.runtime, &alice.id, &at_alice, "from my new keys"),
            Some(MessageStatus::Queued)
        );
        // The same keys, shown as not from a card, are not the change shown.
        let mut other = shown.clone();
        other.from_card = false;
        assert_eq!(
            bob.runtime
                .confirm_connection_change(&bob.id, &at_bob, &other)
                .await,
            Err(CommandError::NotTheChangeShown)
        );

        bob.runtime
            .confirm_connection_change(&bob.id, &at_bob, &shown)
            .await
            .unwrap();
        assert_eq!(
            contact(&bob.runtime, &bob.id, &at_bob).connection_change,
            None
        );
        until(|| {
            status_of(&bob.runtime, &bob.id, &at_bob, "from my new keys")
                == Some(MessageStatus::Received)
        })
        .await;
        assert_eq!(bob.runtime.contacts(&bob.id).unwrap().len(), 1);
        assert_eq!(
            texts_of(&bob.runtime, &bob.id, &at_bob),
            ["hello", "from my new keys"]
        );
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn a_change_of_keys_goes_on_once_the_contact_it_waits_for_is_removed() {
    // `docs/DESIGN_QUESTIONS.md` P4-10: a change of connection keys
    // switches once every accepted contact was sent the new keys, and ends
    // once every one connected with them. Carol never comes back; once the
    // user removes her, nothing more is waited for, and the change goes on
    // and ends with Bob alone: the identity can then end or move again
    // (`docs/STAGE4_1_IMPLEMENTATION.md`, P-2).
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let bob = Peer::new(&network).await;
        let carol = Peer::new(&network).await;
        let (at_bob, bob_at_alice) = befriend_runtimes(&alice, &bob).await;
        let (at_carol, _) = befriend_runtimes(&alice, &carol).await;
        carol.runtime.shutdown(Duration::from_secs(5)).await;
        alice
            .runtime
            .local_identity(&alice.id)
            .unwrap()
            .begin_change()
            .await
            .unwrap();
        // Bob is sent the new keys; Carol cannot be.
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        alice.runtime.connect(&alice.id, &at_bob).unwrap();
        tokio::time::sleep(Duration::from_secs(1200)).await;
        assert_eq!(alice.summary().key_change, KeyChange::Announcing);
        alice
            .runtime
            .delete_contact(&alice.id, &at_carol)
            .await
            .unwrap();
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        let _ = alice.runtime.connect(&alice.id, &at_bob);
        until(|| alice.summary().key_change == KeyChange::Switched).await;
        // Bob then connects with the new keys, and the change ends.
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        tokio::time::sleep(Duration::from_secs(60)).await;
        bob.runtime.connect(&bob.id, &bob_at_alice).unwrap();
        until(|| alice.summary().key_change == KeyChange::None).await;
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn a_switched_change_of_keys_ends_once_the_contact_it_waits_for_is_removed() {
    // As above, once the change switched: Bob and Carol were both sent the
    // new keys, Bob connected with them, Carol never comes back. Removing
    // her leaves nothing to wait for.
    run_paused(async {
        let network = MockNetwork::new();
        let alice = Peer::new(&network).await;
        let bob = Peer::new(&network).await;
        let carol = Peer::new(&network).await;
        let (at_bob, bob_at_alice) = befriend_runtimes(&alice, &bob).await;
        let (at_carol, _) = befriend_runtimes(&alice, &carol).await;
        let local = alice.runtime.local_identity(&alice.id).unwrap();
        let bob_identity = *bob.runtime.local_identity(&bob.id).unwrap().identity();
        local.begin_change().await.unwrap();
        for contact in [&at_bob, &at_carol] {
            let _ = alice.runtime.close_sessions(&alice.id, contact);
            tokio::time::sleep(Duration::from_secs(60)).await;
            alice.runtime.connect(&alice.id, contact).unwrap();
            tokio::time::sleep(Duration::from_secs(600)).await;
        }
        until(|| alice.summary().key_change == KeyChange::Switched).await;
        carol.runtime.shutdown(Duration::from_secs(5)).await;
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        tokio::time::sleep(Duration::from_secs(60)).await;
        bob.runtime.connect(&bob.id, &bob_at_alice).unwrap();
        until(|| {
            local
                .contact(&bob_identity)
                .is_some_and(|view| view.successor_promoted)
        })
        .await;
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert_eq!(alice.summary().key_change, KeyChange::Switched);
        alice
            .runtime
            .delete_contact(&alice.id, &at_carol)
            .await
            .unwrap();
        // No session is needed for that.
        until(|| alice.summary().key_change == KeyChange::None).await;
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn a_change_of_keys_due_while_nothing_watched_ends_when_the_profile_opens() {
    // The condition of a change can come to hold with no session to see
    // it. A runtime that takes no step on its own leaves the change
    // switched, with Bob, its only contact, sent and using the new keys;
    // the profile opened again ends it at once, with no session.
    run_paused(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let by_hand = RuntimeOptions {
            key_changes_by_hand: true,
            ..options()
        };
        let runtime = Runtime::start(installation, network.backend(), Budgets::new(), by_hand);
        let id = runtime.create_identity(None).await.unwrap();
        until(|| runtime.service_state(&id) == Ok(ServiceState::Available)).await;
        let alice = Peer { runtime, id };
        let bob = Peer::new(&network).await;
        let (at_bob, bob_at_alice) = befriend_runtimes(&alice, &bob).await;
        let local = alice.runtime.local_identity(&alice.id).unwrap();
        let bob_identity = *bob.runtime.local_identity(&bob.id).unwrap().identity();
        local.begin_change().await.unwrap();
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        tokio::time::sleep(Duration::from_secs(60)).await;
        alice.runtime.connect(&alice.id, &at_bob).unwrap();
        until(|| {
            local
                .contact(&bob_identity)
                .is_some_and(|view| view.successor_announced)
        })
        .await;
        let change = local.change_id().unwrap();
        assert!(local.switch_change(change, false).await.unwrap());
        let _ = alice.runtime.close_sessions(&alice.id, &at_bob);
        tokio::time::sleep(Duration::from_secs(60)).await;
        bob.runtime.connect(&bob.id, &bob_at_alice).unwrap();
        until(|| {
            local
                .contact(&bob_identity)
                .is_some_and(|view| view.successor_promoted)
        })
        .await;
        drop(local);
        assert_eq!(alice.summary().key_change, KeyChange::Switched);
        bob.runtime.shutdown(Duration::from_secs(5)).await;
        let id = close(alice).await;
        let (alice, _) = open(&network, &dir, id).await;
        until(|| alice.summary().key_change == KeyChange::None).await;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
    });
}

#[test]
fn the_last_backup_is_described_against_the_state_now() {
    // `docs/STAGE4_1_RECOVERY.md` section 10 and RD6: no record of a
    // backup, then one that matches; a contact added and a move to new
    // keys after it; the move asks for a backup, Later keeps the notice,
    // and a save ends it.
    run_paused(async {
        let network = MockNetwork::new();
        let installation =
            Installation::create(Box::new(MemoryDir::new()), &passphrase(), KdfParams::FLOOR)
                .unwrap();
        let alice = Peer::new_in(&network, installation).await;
        assert_eq!(alice.summary().last_backup, None);
        assert_eq!(alice.summary().backup_needed, BackupNeeded::None);
        let folder = scratch("marks");
        assert_eq!(
            alice.runtime.save_backup(&folder.join("one.backup")).await,
            Ok(SaveOutcome::Saved)
        );
        let first = alice.summary().last_backup.unwrap();
        assert_eq!(first.standing, BackupStanding::Matches);
        let bob = Peer::new(&network).await;
        let _ = befriend_runtimes(&alice, &bob).await;
        assert_eq!(
            alice.summary().last_backup.unwrap().standing,
            BackupStanding::Changed(BackupChanges {
                added: 1,
                ..BackupChanges::default()
            })
        );
        let code = alice.code();
        alice.runtime.rotate(&alice.id, &code).await.unwrap();
        let summary = alice.summary();
        assert_eq!(summary.backup_needed, BackupNeeded::Asked);
        assert_eq!(
            summary.last_backup.unwrap().standing,
            BackupStanding::Changed(BackupChanges {
                moves: 1,
                added: 1,
                ..BackupChanges::default()
            })
        );
        alice.runtime.postpone_backup(&alice.id).await.unwrap();
        assert_eq!(alice.summary().backup_needed, BackupNeeded::Postponed);
        assert_eq!(
            alice.runtime.save_backup(&folder.join("two.backup")).await,
            Ok(SaveOutcome::Saved)
        );
        let summary = alice.summary();
        assert_eq!(summary.backup_needed, BackupNeeded::None);
        let last = summary.last_backup.unwrap();
        assert_eq!(last.standing, BackupStanding::Matches);
        assert!(last.time >= first.time);
        let _ = std::fs::remove_dir_all(&folder);
    });
}

#[test]
fn the_check_of_the_material_writes_and_dials_nothing_and_no_file_name_is_kept() {
    // Criteria 17 and 26 (`docs/STAGE4_1_RECOVERY.md` section 15): a backup
    // saved under a recognizable name, in a recognizable folder, leaves
    // neither in the payload of the vault nor in that of the backup (RD13);
    // the check of the backup and a sheet, also with a wrong passphrase or
    // a file that is no backup, leaves the vault and the kits file byte for
    // byte as they were, and opens no connection.
    run_paused(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let alice = Peer::new_in(&network, installation).await;
        let code = alice.code();
        let (folder_name, file_name) = ("recognizable-folder-4711", "recognizable-name-0815");
        let folder = scratch(folder_name);
        let path = folder.join(format!("{file_name}.backup"));
        assert_eq!(
            alice.runtime.save_backup(&path).await,
            Ok(SaveOutcome::Saved)
        );
        let backup = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        let (_, in_vault, _) =
            Vault::open(dir.restart(CrashOutcome::ALL[0]), &passphrase()).unwrap();
        let (_, in_backup) = read_backup(&backup, &passphrase()).unwrap();
        let holds = |payload: &[u8], needle: &[u8]| {
            payload.windows(needle.len()).any(|window| window == needle)
        };
        for payload in [&in_vault[..], &in_backup[..]] {
            for name in [folder_name, file_name] {
                let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
                assert!(!holds(payload, name.as_bytes()), "{name}");
                assert!(!holds(payload, &wide), "{name}");
            }
        }

        let files = || {
            (
                dir.read(VAULT, u64::MAX).unwrap(),
                dir.read(KITS, u64::MAX).unwrap(),
            )
        };
        let (before, dials) = (files(), network.dials());
        let check = alice
            .runtime
            .check_backup(
                backup.clone(),
                passphrase(),
                Some(Zeroizing::new(code.clone())),
            )
            .await
            .unwrap();
        assert_eq!(check.identities.len(), 1);
        assert!(
            alice
                .runtime
                .check_backup(backup.clone(), Passphrase::new("wrong").unwrap(), None)
                .await
                .is_err()
        );
        assert!(
            alice
                .runtime
                .check_backup(b"no backup".to_vec(), passphrase(), None)
                .await
                .is_err()
        );
        assert_eq!(files(), before);
        assert_eq!(network.dials(), dials);
    });
}

#[test]
fn the_check_of_a_backup_and_a_sheet_records_nothing() {
    // RD7 (`docs/STAGE4_1_RECOVERY.md` section 10): a passphrase that does
    // not open the file; the backup against the device, the same and then
    // behind by a move, with the contact it lacks; the sheet typed: the
    // one of the head, a used one, one of no identity; whether they would
    // finish a recovery as of now. Nothing is recorded.
    run_paused(async {
        let network = MockNetwork::new();
        let installation =
            Installation::create(Box::new(MemoryDir::new()), &passphrase(), KdfParams::FLOOR)
                .unwrap();
        let alice = Peer::new_in(&network, installation).await;
        let first = alice.code();
        let folder = scratch("check");
        let path = folder.join("profile.backup");
        assert_eq!(
            alice.runtime.save_backup(&path).await,
            Ok(SaveOutcome::Saved)
        );
        let backup = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        let fingerprint = alice.summary().fingerprint;
        let typed = |code: &str| Some(Zeroizing::new(code.to_owned()));
        let check = alice
            .runtime
            .check_backup(backup.clone(), passphrase(), typed(&first))
            .await
            .unwrap();
        assert_eq!(check.identities.len(), 1);
        assert_eq!(check.identities[0].identity, Some(alice.id));
        assert!(check.identities[0].in_backup);
        assert_eq!(
            check.identities[0].against,
            Some(BackupAgainst {
                head: HeadAgainst::Same,
                contacts_missing: 0,
                connection_keys_changed: false
            })
        );
        assert_eq!(
            check.sheet,
            Some(SheetCheck::Of {
                fingerprint: fingerprint.clone(),
                standing: SheetStanding::Current(1),
                finishes: true
            })
        );
        assert_eq!(
            alice
                .runtime
                .check_backup(backup.clone(), Passphrase::new("wrong").unwrap(), None)
                .await,
            Err(CheckError::DoesNotOpen)
        );

        let bob = Peer::new(&network).await;
        let _ = befriend_runtimes(&alice, &bob).await;
        alice.runtime.rotate(&alice.id, &first).await.unwrap();
        let second = alice.code();
        let marks = alice.summary().last_backup;
        let check = alice
            .runtime
            .check_backup(backup.clone(), passphrase(), typed(&first))
            .await
            .unwrap();
        assert_eq!(
            check.identities[0].against,
            Some(BackupAgainst {
                head: HeadAgainst::Behind(1),
                contacts_missing: 1,
                connection_keys_changed: false
            })
        );
        assert_eq!(
            check.sheet,
            Some(SheetCheck::Of {
                fingerprint: fingerprint.clone(),
                standing: SheetStanding::Used(1),
                finishes: false
            })
        );
        let check = alice
            .runtime
            .check_backup(backup.clone(), passphrase(), typed(&second))
            .await
            .unwrap();
        assert_eq!(
            check.sheet,
            Some(SheetCheck::Of {
                fingerprint: fingerprint.clone(),
                standing: SheetStanding::Current(2),
                finishes: false
            })
        );
        let check = alice
            .runtime
            .check_backup(backup.clone(), passphrase(), typed(&mistyped(&second)))
            .await
            .unwrap();
        assert_eq!(check.sheet, Some(SheetCheck::NoIdentity));
        assert_eq!(alice.summary().last_backup, marks);

        // The newer backup, checked on a device restored from the older
        // one: it holds a move the device does not, and with the newest
        // sheet it would finish a recovery.
        let folder = scratch("check-newer");
        let newer = folder.join("newer.backup");
        assert_eq!(
            alice.runtime.save_backup(&newer).await,
            Ok(SaveOutcome::Saved)
        );
        let newer = std::fs::read(&newer).unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        let id = alice.id;
        alice.runtime.shutdown(Duration::from_secs(5)).await;
        drop(alice);
        let (restored, _) =
            Installation::restore_backup(Box::new(MemoryDir::new()), &backup, &passphrase())
                .unwrap();
        let runtime = Runtime::start(restored, network.backend(), Budgets::new(), options());
        let check = runtime
            .check_backup(newer, passphrase(), typed(&second))
            .await
            .unwrap();
        assert_eq!(check.identities[0].identity, Some(id));
        assert_eq!(
            check.identities[0].against.unwrap().head,
            HeadAgainst::Ahead(1)
        );
        assert_eq!(
            check.sheet,
            Some(SheetCheck::Of {
                fingerprint,
                standing: SheetStanding::Unknown,
                finishes: true
            })
        );
        runtime.shutdown(Duration::from_secs(5)).await;
    });
}
