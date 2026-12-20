//! The lifecycle of a local identity in the core (`docs/IDENTITY_LIFECYCLE.md`
//! sections 3, 4 and 6; `docs/PROTOCOL.md` sections 16.4 and 19.3): a
//! rotation with the recovery kit, an abandonment, and the end of a restore
//! from a backup, with what a contact learns of each.

// Test code builds its own inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::{
    SIGNING_PASSPHRASE, backup_of, befriend, confirm_both, connect, fixed_endpoint, history, node,
    node_fixed, node_from_backup, node_from_backup_in, node_in, node_reopened, node_signing, run,
    step,
};
use monolith_core::contacts::StoreError;
use monolith_core::identity::{ChangeState, Installation, KitStanding, ReadKit};
use monolith_core::link::LinkError;
use monolith_identity::EndpointEpoch;
use monolith_identity::v1::{KitSheet, RecoveryKit};
use monolith_protocol::v1::Ended;
use monolith_protocol::v1::body::Message;
use monolith_storage::dir::MemoryDir;
use monolith_storage::v1::{ContactRecovery, Contents, ShownHead};
use monolith_storage::vault::{KdfParams, Passphrase, Vault};
use monolith_tor::MockNetwork;

/// The kit the inception of the identity of `seed` commits to, typed.
fn first_kit(seed: u8) -> ReadKit {
    ReadKit::Typed(RecoveryKit::from_secret(history(seed).kit.secret()).unwrap())
}

#[test]
fn a_rotation_with_the_kit_moves_the_head_and_reissues_the_credential_under_it() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let before = alice.identity.credential();
        let credential = alice.identity.rotate(&first_kit(1)).await.unwrap();
        let log = alice.identity.log();
        // A rotation: one event more, of the same identity.
        assert_eq!(log.count(), 2);
        assert_eq!(log.identity(), alice.id());
        // The credential is issued again under the new head, at epoch 1,
        // with the same transport keys and endpoint (section 16.4, step 3).
        assert_eq!(credential.key_state(), log.head().head());
        assert_eq!(credential.epoch(), EndpointEpoch::FIRST);
        assert_eq!(
            credential.transport_commitment(),
            before.transport_commitment()
        );
        assert_eq!(credential.endpoint(), before.endpoint());
        assert_eq!(alice.identity.credential(), credential);
        // The new kit waits for the user, and is the head's.
        assert_eq!(alice.identity.kit(), KitStanding::Waiting);
        assert!(alice.identity.kit_sheet().unwrap().matches_head(log.head()));
        // The old kit was used by the rotation: it signs nothing more.
        for refused in [
            alice.identity.rotate(&first_kit(1)).await.err(),
            alice.identity.abandon(&first_kit(1)).await.err(),
        ] {
            assert!(matches!(refused, Some(StoreError::UsedKit)), "{refused:?}");
        }
        assert_eq!(alice.identity.log(), log);
    });
}

#[test]
fn a_sheet_that_does_not_name_the_head_signs_nothing() {
    // C10: the commitment of the head is the commitment of the kit, but the
    // sheet names another sequence number. It is refused before anything
    // is signed; the same kit typed is the head's.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let log = alice.identity.log();
        let sheet = KitSheet::for_head(
            log.head(),
            RecoveryKit::from_secret(history(1).kit.secret()).unwrap(),
        )
        .unwrap();
        let mut bytes = *sheet.encode();
        // The last byte of the sequence number: the check bytes cover the
        // identity and the secret only.
        bytes[40] ^= 1;
        let elsewhere = KitSheet::decode(&bytes).unwrap();
        assert!(elsewhere.kit().matches_head(log.head()));
        assert!(!elsewhere.matches_head(log.head()));
        let refused = alice.identity.rotate(&ReadKit::Sheet(elsewhere)).await;
        assert!(matches!(refused, Err(StoreError::WrongKit)), "{refused:?}");
        let elsewhere = KitSheet::decode(&bytes).unwrap();
        let refused = alice.identity.abandon(&ReadKit::Sheet(elsewhere)).await;
        assert!(matches!(refused, Err(StoreError::WrongKit)), "{refused:?}");
        assert_eq!(alice.identity.log(), log);
        assert_eq!(alice.identity.kit(), KitStanding::Confirmed);
        // The sheet of the head goes through.
        alice.identity.rotate(&ReadKit::Sheet(sheet)).await.unwrap();
        assert_eq!(alice.identity.log().count(), 2);
    });
}

#[test]
fn a_kit_of_another_identity_signs_nothing() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let log = alice.identity.log();
        for refused in [
            alice.identity.rotate(&first_kit(2)).await.err(),
            alice.identity.abandon(&first_kit(2)).await.err(),
        ] {
            assert!(matches!(refused, Some(StoreError::WrongKit)), "{refused:?}");
        }
        assert_eq!(alice.identity.log(), log);
    });
}

#[test]
fn a_contact_follows_a_rotation_from_the_pages_of_a_dial() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let credential = alice.identity.rotate(&first_kit(1)).await.unwrap();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        let (at_alice, at_bob) = (at_alice.unwrap(), at_bob.unwrap());
        // Bob took the longer log from the initiator's pages, and admitted
        // the credential issued under its head.
        let held = bob.identity.contact(&alice.id()).unwrap().held.unwrap();
        assert_eq!(held.log(), Some(&alice.identity.log()));
        assert_eq!(at_bob.link.session().peer_credential(), &credential);
        drop(at_alice);
        drop(at_bob);
    });
}

#[test]
fn an_abandoned_identity_signs_nothing_and_its_contact_ends_the_record() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let credential = alice.identity.credential();
        alice.identity.abandon(&first_kit(1)).await.unwrap();
        assert!(alice.identity.is_abandoned());
        assert_eq!(alice.identity.log().count(), 2);
        // It keeps its last credential, and signs nothing more.
        assert_eq!(alice.identity.credential(), credential);
        for refused in [
            alice.identity.begin_change().await.err(),
            alice.identity.rotate(&first_kit(1)).await.err(),
            alice.identity.abandon(&first_kit(1)).await.err(),
        ] {
            assert!(matches!(refused, Some(StoreError::NotNow)), "{refused:?}");
        }
        assert!(alice.identity.kit_sheet().is_none());
        // Its dial carries the terminal event: Bob ends the record, admits
        // nothing and closes. Alice's side is done after its pages, and
        // gets nothing but the end.
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        assert!(at_bob.is_err());
        let mut at_alice = at_alice.unwrap();
        assert!(at_alice.link.receive().await.is_err());
        let held = bob.identity.contact(&alice.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Abandoned));
        assert_eq!(held.log(), Some(&alice.identity.log()));
    });
}

#[test]
fn a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        // Alice rotates and tells Bob; her new kit is the last one made.
        alice.identity.rotate(&first_kit(1)).await.unwrap();
        let last = *alice.identity.kit_sheet().unwrap().encode();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        drop((at_alice.unwrap(), at_bob.unwrap()));
        let head = alice.identity.log();
        // The device is lost. A backup from before the rotation, which holds
        // no contact, is restored on another one, and Bob is added again
        // from his card (case 16 of `docs/STAGE4_1_RECOVERY.md`).
        drop(alice);
        let backup = node_fixed(
            Installation::ephemeral(),
            &network,
            1,
            1,
            1,
            fixed_endpoint(1),
        )
        .await;
        assert!(backup.identity.is_restoring());
        assert_eq!(backup.identity.log().count(), 1);
        backup.identity.import(&bob.card()).await.unwrap();
        // A restoring identity rotates only to end its restore.
        let refused = backup.identity.rotate(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::NotNow)), "{refused:?}");
        // Bob holds more than the backup's credential names: he gives the
        // events that follow, admits nothing, and closes.
        let (at_backup, at_bob) = connect(&backup, &mut bob).await;
        assert!(
            matches!(at_bob, Err(LinkError::Behind)),
            "{:?}",
            at_bob.err()
        );
        let mut at_backup = at_backup.unwrap();
        let mut pages = 0;
        while let Ok(arrived) = step(&mut at_backup.link, &backup.identity).await {
            if matches!(arrived.message, Message::LogPage(_)) {
                pages += 1;
            }
        }
        assert_eq!(pages, 1);
        assert_eq!(backup.identity.log(), head);
        // Pages show a head, from any contact: they hold the signed events.
        assert_eq!(backup.identity.restore_progress(), vec![(bob.id(), 2)]);
        assert!(backup.identity.is_restoring());
        // The kit of the inception was used by the rotation Bob showed.
        let refused = backup.identity.finish_restoring(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::UsedKit)), "{refused:?}");
        // The last kit rotates, and the change to new transport keys is
        // switched at once (`docs/STAGE4_1_RECOVERY.md` section 8).
        let restored = backup.identity.credential();
        let sheet = KitSheet::decode(&last).unwrap();
        let successor = backup
            .identity
            .finish_restoring(&ReadKit::Sheet(sheet))
            .await
            .unwrap();
        let log = backup.identity.log();
        assert_eq!(log.count(), 3);
        let digests = |events: &[monolith_identity::v1::KeyEvent]| {
            events
                .iter()
                .map(|event| event.digest())
                .collect::<Vec<_>>()
        };
        assert_eq!(digests(&log.events()[..2]), digests(head.events()));
        assert!(!backup.identity.is_restoring());
        assert!(backup.identity.restore_progress().is_empty());
        assert_eq!(backup.identity.change(), ChangeState::Switched);
        assert_eq!(successor.key_state(), log.head().head());
        assert_eq!(backup.identity.credential(), successor);
        assert_ne!(
            successor.transport_commitment(),
            restored.transport_commitment()
        );
        // Bob, held when it rotated, is pending.
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        assert_eq!(backup.identity.kit(), KitStanding::Waiting);
    });
}

#[test]
fn a_session_a_contact_opened_shows_no_head_to_a_restored_identity() {
    // Observation O2 of `docs/STAGE4_FRONTENDS.md` section 23.3 (case 8 of
    // `docs/STAGE4_1_RECOVERY.md`): a contact of the backup that opens the
    // session itself admits nothing of the device's, and shows nothing of
    // what it holds (`docs/PROTOCOL.md` section 4.7). The same contact,
    // admitting a session the device opened with the backup's credential,
    // shows the head of the backup.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut carol).await;
        let copy = backup_of(&alice);
        drop(alice);
        let mut backup = node_from_backup(&network, 1, &copy).await;
        let (at_carol, at_backup) = confirm_both(&carol, &mut backup).await;
        drop((at_carol, at_backup));
        assert!(backup.identity.restore_progress().is_empty());
        let (at_backup, at_carol) = confirm_both(&backup, &mut carol).await;
        drop((at_backup, at_carol));
        assert_eq!(backup.identity.restore_progress(), vec![(carol.id(), 1)]);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert!(!backup.identity.is_restoring());
    });
}

#[test]
fn a_contact_added_since_the_restore_shows_no_head_by_its_admission() {
    // Observation O1 (cases 1 and 14): a contact added while the identity
    // restores holds only what the device gave it. Its admission of a
    // session the device opened shows no head.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let copy = backup_of(&alice);
        drop(alice);
        let backup = node_from_backup(&network, 1, &copy).await;
        let mut dave = node(&network, 4).await;
        befriend(&backup, &mut dave).await;
        let (at_backup, at_dave) = confirm_both(&backup, &mut dave).await;
        drop((at_backup, at_dave));
        assert!(backup.identity.restore_progress().is_empty());
        assert!(backup.identity.is_restoring());
    });
}

#[test]
fn the_contacts_held_when_the_user_marks_a_restore_are_those_of_the_backup() {
    // The user says that the identity was restored from a backup
    // (`docs/IDENTITY_LIFECYCLE.md` section 6.2, step 1): the contacts it
    // holds then came with the backup, and their admission shows its head;
    // a contact added afterwards does not.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut carol).await;
        alice.identity.mark_restoring().await.unwrap();
        let mut dave = node(&network, 4).await;
        befriend(&alice, &mut dave).await;
        assert!(alice.identity.restore_progress().is_empty());
        let (at_alice, at_carol) = confirm_both(&alice, &mut carol).await;
        drop((at_alice, at_carol));
        assert_eq!(alice.identity.restore_progress(), vec![(carol.id(), 1)]);
    });
}

/// What the vault in `dir`, under the passphrase of the signing nodes,
/// holds of each contact of its first identity, for a recovery.
fn marks_in(dir: &MemoryDir) -> Vec<(monolith_identity::v1::Identity, ContactRecovery)> {
    let (_, plaintext, _) =
        Vault::open(dir.clone(), &Passphrase::new(SIGNING_PASSPHRASE).unwrap()).unwrap();
    let contents = Contents::decode(&plaintext).unwrap();
    contents.identities[0]
        .contacts
        .iter()
        .map(|contact| (*contact.held.identity(), contact.recovery))
        .collect()
}

#[test]
fn the_marks_of_a_restore_are_kept_across_a_restart_and_go_when_it_ends() {
    // `docs/STAGE4_1_RECOVERY.md` section 11.1: whether a contact was added
    // since the restore, and the head it showed, are kept in the vault. A
    // restart forgets neither: the head still counts, and a contact added
    // since the restore still shows none by its admission.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut carol).await;
        let copy = backup_of(&alice);
        drop(alice);
        let dir = MemoryDir::new();
        let backup = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        let mut dave = node(&network, 4).await;
        befriend(&backup, &mut dave).await;
        let (at_backup, at_carol) = confirm_both(&backup, &mut carol).await;
        drop((at_backup, at_carol));
        assert_eq!(backup.identity.restore_progress(), vec![(carol.id(), 1)]);
        drop(backup);
        let marks = marks_in(&dir);
        let of = |id| marks.iter().find(|(held, _)| *held == id).unwrap().1;
        assert_eq!(
            of(carol.id()),
            ContactRecovery {
                shown: Some(ShownHead {
                    count: 1,
                    by_pages: false
                }),
                ..ContactRecovery::default()
            }
        );
        assert_eq!(
            of(dave.id()),
            ContactRecovery {
                since_restore: true,
                ..ContactRecovery::default()
            }
        );
        let backup = node_reopened(&network, 1, dir.clone()).await;
        assert!(backup.identity.is_restoring());
        assert_eq!(backup.identity.restore_progress(), vec![(carol.id(), 1)]);
        let (at_backup, at_dave) = confirm_both(&backup, &mut dave).await;
        drop((at_backup, at_dave));
        assert_eq!(backup.identity.restore_progress(), vec![(carol.id(), 1)]);
        // The end of the restore forgets the heads shown; every contact is
        // pending until it is told of the recovery, and one added since the
        // restore stays marked while the recovery is open.
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        drop(backup);
        let marks = marks_in(&dir);
        let of = |id| marks.iter().find(|(held, _)| *held == id).unwrap().1;
        let pending = ContactRecovery {
            pending: true,
            earlier: true,
            ..ContactRecovery::default()
        };
        assert_eq!(of(carol.id()), pending);
        assert_eq!(
            of(dave.id()),
            ContactRecovery {
                since_restore: true,
                ..pending
            }
        );
    });
}

#[test]
fn a_contact_learns_an_abandonment_from_a_fetch() {
    // Section 16.4: the terminal event reaches a contact on a session, on a
    // dial, and from a fetch. An abandoned identity answers no handshake;
    // its contact, whose dial was not answered, fetches the log again and
    // ends the record.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        alice.identity.abandon(&first_kit(1)).await.unwrap();
        let mut alice = alice;
        let (at_bob, at_alice) = connect(&bob, &mut alice).await;
        assert!(at_bob.is_err());
        assert!(at_alice.is_err());
        let held = bob.identity.contact(&alice.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), None);
        let (at_bob, _) = connect(&bob, &mut alice).await;
        assert!(
            matches!(at_bob, Err(LinkError::Ended(Ended::Abandoned))),
            "{:?}",
            at_bob.err()
        );
        let held = bob.identity.contact(&alice.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Abandoned));
        assert_eq!(held.log(), Some(&alice.identity.log()));
    });
}

#[test]
fn a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions() {
    // Two devices of one identity sign two events at one sequence number
    // (S76): the device that rotated is lost, and a backup from before is
    // restored with a contact that holds only the inception, and ends its
    // restore with the kit of the inception. A contact that holds the
    // first event and is shown the second marks the identity in conflict,
    // ends its sessions with it, and keeps the mark across a restart.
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
        // A copy of her profile, with both contacts in it.
        let copy = backup_of(&alice);
        // Alice rotates and tells Bob; a session under her new head stays
        // open.
        alice.identity.rotate(&first_kit(1)).await.unwrap();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        let (_at_alice, at_bob) = (at_alice.unwrap(), at_bob.unwrap());
        let held = bob.identity.contact(&id).unwrap().held.unwrap();
        assert_eq!(held.log().unwrap().count(), 2);
        assert!(!at_bob.link.is_withdrawn());
        drop(alice);
        // The backup learns from Carol, a contact it holds, a log of one
        // event on a session it opened, and rotates with the kit of the
        // inception: another event 1.
        let backup = node_from_backup(&network, 1, &copy).await;
        let (backup_link, carol_link) = confirm_both(&backup, &mut carol).await;
        drop((backup_link, carol_link));
        assert_eq!(backup.identity.restore_progress(), vec![(carol.id(), 1)]);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(backup.identity.log().count(), 2);
        // Bob, pending, would be shown nothing but at a check of him. The
        // user ends the wait (T9): the device then dials him with its new
        // keys, and its pages show the other event 1. Bob marks the
        // identity, admits nothing, and the session he had with it ends.
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        let (_, at_bob_again) = connect(&backup, &mut bob).await;
        assert!(at_bob_again.is_err());
        let held = bob.identity.contact(&id).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Conflict));
        assert!(at_bob.link.is_withdrawn());
        // Neither history opens a session any more.
        let (_, at_bob_again) = connect(&backup, &mut bob).await;
        assert!(at_bob_again.is_err());
        // The mark is durable.
        drop((at_bob, bob));
        let (reopened, _) = Installation::open(Box::new(bob_dir), &passphrase).unwrap();
        let bob = reopened.identities()[0].clone();
        let held = bob.contact(&id).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Conflict));
        drop(backup.service);
    });
}
