//! The recovery of an identity on the device that restored its backup
//! (`docs/STAGE4_1_RECOVERY.md`, `docs/PROTOCOL.md` section 19.3): the end
//! of the restore with no contact needed, the contacts pending until a
//! check of each shows them the rotation, the first round, and what a
//! deletion keeps.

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
    Node, SIGNING_PASSPHRASE, backup_of, befriend, confirm_both, connect, history, node,
    node_from_backup, node_from_backup_in, node_reopened, node_signing, request, request_of, run,
    step,
};
use monolith_core::api::HeadAgainst;
use monolith_core::contacts::StoreError;
use monolith_core::identity::{
    AttemptOutcome, BackupChanges, BackupNeeded, BackupStanding, ChangeState, EarlierStatus,
    KitStanding, ReadKit,
};
use monolith_core::link::LinkError;
use monolith_identity::v1::{Identity, KeyLog, KitSheet, RecoveryKit};
use monolith_protocol::v1::Standing;
use monolith_protocol::v1::body::Message;
use monolith_storage::dir::MemoryDir;
use monolith_storage::v1::{RecoverySummary, Round};
use monolith_storage::vault::Passphrase;
use monolith_tor::MockNetwork;

/// The kit the inception of the identity of `seed` commits to, typed.
fn first_kit(seed: u8) -> ReadKit {
    ReadKit::Typed(RecoveryKit::from_secret(history(seed).kit.secret()).unwrap())
}

/// `a`, recovered on its device, opens a check of the pending contact `b`
/// that `b` admits, and shows it the rotation there if that is due, as a
/// node does: the new state on the check, which `b` then withdraws, and
/// the successor on the session `a` opens right after. Returns whether the
/// show was made; `b` is then no longer pending at `a`.
async fn show(a: &Node, b: &mut Node) -> bool {
    let (mut a_link, mut b_link) = confirm_both(a, b).await;
    let Some(update) = a.identity.begin_show(a_link.session_ref()).await.unwrap() else {
        return false;
    };
    a_link
        .send(&Message::EndpointUpdate(Box::new(update)))
        .await
        .unwrap();
    step(&mut b_link, &b.identity).await.unwrap();
    assert!(a.identity.announcement_for(a_link.session_ref()).is_none());
    drop((a_link, b_link));
    assert!(a.identity.agreed(&b.id()));
    let (mut a_link, mut b_link) = confirm_both(a, b).await;
    let announcement = a
        .identity
        .announcement_for(a_link.session_ref())
        .expect("the successor is due at the show");
    let sent = a_link.announce(announcement).await.unwrap();
    step(&mut b_link, &b.identity).await.unwrap();
    a.identity.mark_announced(&sent).await.unwrap()
}

/// What `node` holds of the identity of `of`: the count of its log, and
/// the transport commitment of its active credential.
fn held_by(node: &Node, of: &Node) -> (u64, [u8; 32]) {
    let held = node.identity.contact(&of.id()).unwrap().held.unwrap();
    (
        held.log().unwrap().count(),
        *held.credentials().active().transport_commitment(),
    )
}

/// `backup` dials `bob`, who holds more of its log than it presents: Bob
/// sends the pages that follow, admits nothing and closes; the device
/// takes them.
async fn pages(backup: &Node, bob: &mut Node) {
    let (at_backup, at_bob) = connect(backup, bob).await;
    assert!(
        matches!(at_bob, Err(LinkError::Behind)),
        "{:?}",
        at_bob.err()
    );
    let mut at_backup = at_backup.unwrap();
    while step(&mut at_backup.link, &backup.identity).await.is_ok() {}
}

/// Alice with the contacts of `seeds`, a copy of her profile, and the
/// device restored from it, Alice's own device being gone.
async fn restored_with(network: &MockNetwork, seeds: &[u8]) -> (Node, Vec<Node>) {
    let alice = node_signing(network, 1, 1, 1).await;
    let mut contacts = Vec::new();
    for seed in seeds {
        let mut contact = node(network, *seed).await;
        befriend(&alice, &mut contact).await;
        contacts.push(contact);
    }
    let copy = backup_of(&alice);
    drop(alice);
    (node_from_backup(network, 1, &copy).await, contacts)
}

#[test]
fn a_backup_restored_with_no_contact_reached_is_finished_on_the_device() {
    // Condition 2 of section 19.3, as amended: no contact is needed. The
    // rotation, the change switched at once, the pending marks and the
    // record of the recovery are made in one write (T4).
    run(async {
        let network = MockNetwork::new();
        let (backup, contacts) = restored_with(&network, &[2, 3]).await;
        let backup_credential = backup.identity.credential();
        assert!(backup.identity.restore_progress().is_empty());
        let successor = backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert!(!backup.identity.is_restoring());
        assert_eq!(backup.identity.log().count(), 2);
        assert_eq!(backup.identity.change(), ChangeState::Switched);
        // It answers with the new transport keys at once.
        assert_eq!(backup.identity.credential(), successor);
        assert_ne!(
            successor.transport_commitment(),
            backup_credential.transport_commitment()
        );
        let mut pending = backup.identity.pending_contacts();
        pending.sort_by_key(|identity| *identity.as_bytes());
        let mut expected: Vec<_> = contacts.iter().map(Node::id).collect();
        expected.sort_by_key(|identity| *identity.as_bytes());
        assert_eq!(pending, expected);
        assert_eq!(backup.identity.round(), Some(Round::NotBegun));
        let records = backup.identity.recovery_records();
        let open = records.open.unwrap();
        assert_eq!(open.backup, backup_credential);
        assert_eq!(open.rotated_from, 1);
        assert!(!open.shown);
        assert!(open.removed.is_empty());
        assert_eq!(open.sheets.listed.len(), 1);
        assert_eq!(open.sheets.listed[0].0, 2);
        assert!(open.backups.listed.is_empty());
    });
}

#[test]
fn a_restored_identity_with_no_contact_is_active_at_once() {
    run(async {
        let network = MockNetwork::new();
        let (backup, _) = restored_with(&network, &[]).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(backup.identity.round(), None);
        assert!(backup.identity.pending_contacts().is_empty());
        let records = backup.identity.recovery_records();
        assert!(records.open.is_none());
        assert!(records.summary.is_none());
        // The change goes on as any: with no contact, its end is due.
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, false).await.unwrap());
        assert_eq!(backup.identity.change(), ChangeState::None);
    });
}

#[test]
fn a_pending_contact_is_given_the_backup_party_and_nothing_newer() {
    run(async {
        let network = MockNetwork::new();
        let (mut backup, mut contacts) = restored_with(&network, &[3]).await;
        let mut carol = contacts.remove(0);
        let before = held_by(&carol, &backup);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        // A check: Carol admits the backup's credential, and is given
        // nothing newer; no show before the first round.
        let (a_link, _b_link) = confirm_both(&backup, &mut carol).await;
        assert!(
            backup
                .identity
                .announcement_for(a_link.session_ref())
                .is_none()
        );
        assert!(
            backup
                .identity
                .begin_show(a_link.session_ref())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            backup
                .identity
                .presented_log(a_link.session_ref())
                .unwrap()
                .count(),
            1
        );
        drop(a_link);
        assert_eq!(held_by(&carol, &backup), before);
        assert!(!backup.identity.recovery_records().open.unwrap().shown);
        // Carol, dialing the old keys, reaches nobody: the device answers
        // only with the new ones.
        let (dialed, _) = connect(&carol, &mut backup).await;
        assert!(dialed.is_err());
        assert_eq!(held_by(&carol, &backup), before);
    });
}

#[test]
fn the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round() {
    run(async {
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2, 3]).await;
        let mut carol = contacts.remove(1);
        let bob = contacts.remove(0);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert!(backup.identity.begin_round().await.unwrap());
        assert_eq!(backup.identity.round(), Some(Round::Begun));
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        // Bob has had no attempt: the round is not over, and nothing is
        // shown.
        assert_eq!(backup.identity.round(), Some(Round::Begun));
        assert!(!show(&backup, &mut carol).await);
        // An attempt for a contact that is not pending counts for nothing.
        let stranger = node(&network, 9).await;
        backup
            .identity
            .count_attempt(&stranger.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert_eq!(backup.identity.round(), Some(Round::Begun));
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert_eq!(backup.identity.round(), Some(Round::Over));
        // A check of its own, after the round: Carol is shown the rotation
        // and given the successor.
        assert!(show(&backup, &mut carol).await);
        let (count, transport) = held_by(&carol, &backup);
        assert_eq!(count, 2);
        let carol_view = carol.identity.contact(&backup.id()).unwrap().held.unwrap();
        assert_eq!(
            carol_view
                .credentials()
                .authorized_successor()
                .map(|credential| *credential.transport_commitment()),
            Some(*backup.identity.credential().transport_commitment())
        );
        assert_ne!(
            transport,
            *backup.identity.credential().transport_commitment()
        );
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        assert!(backup.identity.recovery_records().open.unwrap().shown);
    });
}

#[test]
fn pages_that_agree_with_the_log_lead_to_the_show_on_the_session_right_after() {
    // Bob holds a rotation of Alice that the backup lacks; the device
    // learns it from him, and finishes with the newest kit. Bob, pending,
    // sends pages at each check: they agree with the log. After the first
    // round the session the device opens right after them, with the old
    // transport keys and the new key state, is his show.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        alice.identity.rotate(&first_kit(1)).await.unwrap();
        let last = *alice.identity.kit_sheet().unwrap().encode();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        drop((at_alice.unwrap(), at_bob.unwrap()));
        drop(alice);
        let backup = node_from_backup(&network, 1, &copy).await;
        pages(&backup, &mut bob).await;
        assert_eq!(backup.identity.log().count(), 2);
        backup
            .identity
            .finish_restoring(&ReadKit::Sheet(KitSheet::decode(&last).unwrap()))
            .await
            .unwrap();
        assert_eq!(backup.identity.log().count(), 3);
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        // During the round the pages agree and show nothing.
        backup.identity.begin_round().await.unwrap();
        pages(&backup, &mut bob).await;
        assert!(!backup.identity.agreed(&bob.id()));
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert_eq!(backup.identity.round(), Some(Round::Over));
        assert!(!backup.identity.recovery_records().open.unwrap().shown);
        // After it, a check of its own: `shown` is written before the next
        // session presents anything.
        pages(&backup, &mut bob).await;
        assert!(backup.identity.agreed(&bob.id()));
        assert!(backup.identity.recovery_records().open.unwrap().shown);
        let (mut a_link, mut b_link) = confirm_both(&backup, &mut bob).await;
        let announcement = backup
            .identity
            .announcement_for(a_link.session_ref())
            .expect("the successor is due at the show");
        let sent = a_link.announce(announcement).await.unwrap();
        step(&mut b_link, &bob.identity).await.unwrap();
        assert!(backup.identity.mark_announced(&sent).await.unwrap());
        assert_eq!(held_by(&bob, &backup).0, 3);
        // No contact is pending any more: the recovery ends (T8).
        assert!(backup.identity.pending_contacts().is_empty());
        let records = backup.identity.recovery_records();
        assert!(records.open.is_none());
        assert_eq!(
            records.summary,
            Some(RecoverySummary {
                told: 1,
                removed: 0,
                not_waited: 0
            })
        );
    });
}

#[test]
fn a_pending_contact_removed_while_another_waits_leaves_only_a_digest_and_is_pending_again() {
    // RD11 (`docs/STAGE4_1_RECOVERY.md` section 11.2): deleted or blocked
    // while another contact is pending, a pending contact leaves the
    // digest of its identity and nothing else; added again, by its card,
    // it is pending again and the digest goes.
    run(async {
        let network = MockNetwork::new();
        let (backup, contacts) = restored_with(&network, &[2, 3]).await;
        let (bob, carol) = (&contacts[0], &contacts[1]);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.delete(&carol.id()).await.unwrap();
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        assert_eq!(
            backup
                .identity
                .recovery_records()
                .open
                .unwrap()
                .removed
                .len(),
            1
        );
        backup.identity.import(&carol.card()).await.unwrap();
        let mut pending = backup.identity.pending_contacts();
        pending.sort_by_key(|identity| *identity.as_bytes());
        let mut expected = vec![bob.id(), carol.id()];
        expected.sort_by_key(|identity| *identity.as_bytes());
        assert_eq!(pending, expected);
        assert!(
            backup
                .identity
                .recovery_records()
                .open
                .unwrap()
                .removed
                .is_empty()
        );
        // The same through a block.
        backup.identity.block(&carol.id()).await.unwrap();
        assert_eq!(
            backup
                .identity
                .recovery_records()
                .open
                .unwrap()
                .removed
                .len(),
            1
        );
        backup.identity.unblock(&carol.id()).await.unwrap();
        backup.identity.import(&carol.card()).await.unwrap();
        assert_eq!(backup.identity.pending_contacts().len(), 2);
        assert!(
            backup
                .identity
                .recovery_records()
                .open
                .unwrap()
                .removed
                .is_empty()
        );
        // A contact that never was pending is not made pending; adding it
        // waits for the confirmation of section 4.3.
        let dave = node(&network, 4).await;
        backup.identity.confirm_recovery().await.unwrap();
        backup.identity.import(&dave.card()).await.unwrap();
        assert_eq!(backup.identity.pending_contacts().len(), 2);
    });
}

#[test]
fn the_deletion_of_the_last_pending_contact_ends_the_recovery() {
    run(async {
        let network = MockNetwork::new();
        let (backup, contacts) = restored_with(&network, &[2, 3]).await;
        let (bob, carol) = (&contacts[0], &contacts[1]);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.block(&carol.id()).await.unwrap();
        backup.identity.delete(&bob.id()).await.unwrap();
        assert!(backup.identity.pending_contacts().is_empty());
        assert_eq!(backup.identity.round(), None);
        let records = backup.identity.recovery_records();
        assert!(records.open.is_none());
        assert_eq!(
            records.summary,
            Some(RecoverySummary {
                told: 0,
                removed: 2,
                not_waited: 0
            })
        );
        // Carol, unblocked and added again, is a contact added after the
        // rotation: nothing is kept to recognize her.
        backup.identity.unblock(&carol.id()).await.unwrap();
        backup.identity.import(&carol.card()).await.unwrap();
        assert!(backup.identity.pending_contacts().is_empty());
    });
}

#[test]
fn the_user_who_ends_the_change_of_keys_ends_the_wait() {
    // T9 in the core: dropping the old transport keys while contacts are
    // pending ends the wait for them in one write.
    run(async {
        let network = MockNetwork::new();
        let (backup, _contacts) = restored_with(&network, &[2, 3]).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let change = backup.identity.change_id().unwrap();
        assert!(!backup.identity.finish_change(change, false).await.unwrap());
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        assert_eq!(backup.identity.change(), ChangeState::None);
        assert!(backup.identity.pending_contacts().is_empty());
        let records = backup.identity.recovery_records();
        assert!(records.open.is_none());
        assert_eq!(
            records.summary,
            Some(RecoverySummary {
                told: 0,
                removed: 0,
                not_waited: 2
            })
        );
    });
}

#[test]
fn a_contact_no_longer_waited_for_gets_the_new_keys_for_its_user_to_confirm() {
    // Criterion 9 (case 24): after T9 the device reaches a contact that was
    // pending with the new transport keys. They come without continuity:
    // the contact holds them as the pending successor, opens no contact
    // session with them, and talks again once its user confirms them
    // (`docs/PROTOCOL.md` section 11.4, rule 5).
    run(async {
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2]).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        let mut bob = contacts.remove(0);
        let before = bob.identity.contact(&backup.id()).unwrap().held.unwrap();
        let (at_backup, at_bob) = connect(&backup, &mut bob).await;
        assert_eq!(
            at_bob.unwrap().admission.standing,
            Standing::PendingSuccessor
        );
        drop(at_backup);
        let held = bob.identity.contact(&backup.id()).unwrap().held.unwrap();
        // The move came with the log, and the keys wait for the user.
        assert_eq!(
            held.log().unwrap().count(),
            before.log().unwrap().count() + 1
        );
        assert_eq!(held.credentials().active(), before.credentials().active());
        let successor = backup.identity.credential();
        assert_eq!(held.credentials().pending_successor(), Some(&successor));
        bob.identity.confirm_pending(&successor).await.unwrap();
        let (at_backup, at_bob) = connect(&backup, &mut bob).await;
        assert_eq!(at_bob.unwrap().admission.standing, Standing::Accepted);
        drop(at_backup);
        let links = confirm_both(&backup, &mut bob).await;
        drop(links);
    });
}

/// Alice with Bob and Carol, a copy of her profile from before she rotates
/// and tells Bob, and the device restored from the copy, which finishes
/// offline with the kit of the inception: the kit the lost device used.
/// Returns the restored device, Bob, Carol, and the head Bob holds.
async fn recovered_with_a_used_kit(network: &MockNetwork) -> (Node, Node, Node, KeyLog) {
    let alice = node_signing(network, 1, 1, 1).await;
    let mut bob = node(network, 2).await;
    let mut carol = node(network, 3).await;
    befriend(&alice, &mut bob).await;
    befriend(&alice, &mut carol).await;
    let copy = backup_of(&alice);
    alice.identity.rotate(&first_kit(1)).await.unwrap();
    let (at_alice, at_bob) = connect(&alice, &mut bob).await;
    drop((at_alice.unwrap(), at_bob.unwrap()));
    let head = alice.identity.log();
    drop(alice);
    let backup = node_from_backup(network, 1, &copy).await;
    backup
        .identity
        .finish_restoring(&first_kit(1))
        .await
        .unwrap();
    (backup, bob, carol, head)
}

#[test]
fn a_later_event_found_before_anything_was_shown_undoes_the_recovery() {
    // T6a (`docs/STAGE4_1_RECOVERY.md` section 4.6): in the first round
    // Bob shows the event the lost device signed with the same kit. Nothing
    // was shown: the rotation, its kit and the change are undone, and the
    // identity restores again from the longer log.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut bob, carol, head) = recovered_with_a_used_kit(&network).await;
        let restored = backup.identity.recovery_records().open.unwrap().backup;
        assert_eq!(backup.identity.kit(), KitStanding::Waiting);
        for _ in 0..2 {
            let note = backup.identity.before_backup().await.unwrap();
            backup.identity.note_backup(note).await.unwrap();
        }
        backup.identity.begin_round().await.unwrap();
        pages(&backup, &mut bob).await;
        assert!(backup.identity.is_restoring());
        assert_eq!(backup.identity.log(), head);
        assert_eq!(backup.identity.change(), ChangeState::None);
        assert_eq!(backup.identity.credential(), restored);
        assert_eq!(backup.identity.kit(), KitStanding::WaitingElsewhere);
        assert!(backup.identity.own_conflict().is_none());
        assert!(backup.identity.pending_contacts().is_empty());
        assert_eq!(backup.identity.round(), None);
        assert_eq!(backup.identity.restore_progress(), vec![(bob.id(), 2)]);
        let records = backup.identity.recovery_records();
        assert!(records.open.is_none());
        let dropped = records.drop.unwrap();
        assert_eq!(dropped.sheets.listed.len(), 1);
        assert_eq!(dropped.sheets.listed[0].0, 2);
        // Two saves, even in one millisecond, are two backups; the last
        // one holds the recovery undone.
        assert_eq!(dropped.backups.listed.len(), 2);
        assert!(dropped.backups.listed[0] < dropped.backups.listed[1]);
        assert_eq!(
            backup.identity.last_backup().unwrap().standing,
            BackupStanding::Undone
        );
        // The kit used is refused; the restore ends with nothing kept of
        // the undone one, Carol and Bob pending again.
        let refused = backup.identity.finish_restoring(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::UsedKit)), "{refused:?}");
        backup.identity.dismiss_drop().await.unwrap();
        assert!(backup.identity.recovery_records().drop.is_none());
        // The last backup still holds the recovery undone, also once the
        // log the device took is as long as the one undone; a backup saved
        // now does not.
        assert_eq!(backup.identity.log().count(), head.count());
        assert_eq!(
            backup.identity.last_backup().unwrap().standing,
            BackupStanding::Undone
        );
        let note = backup.identity.before_backup().await.unwrap();
        backup.identity.note_backup(note).await.unwrap();
        assert_ne!(
            backup.identity.last_backup().unwrap().standing,
            BackupStanding::Undone
        );
        let _ = carol;
    });
}

#[test]
fn a_later_event_found_after_something_was_shown_puts_the_identity_in_conflict() {
    // T6b: Carol was told before Bob, who missed the first round, shows
    // the other event. The identity is in conflict with itself and shows
    // nothing more to any pending contact.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut bob, mut carol, _) = recovered_with_a_used_kit(&network).await;
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&backup, &mut carol).await);
        pages(&backup, &mut bob).await;
        assert!(!backup.identity.is_restoring());
        assert!(backup.identity.own_conflict().is_some());
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        assert!(!backup.identity.agreed(&bob.id()));
        assert!(backup.identity.recovery_records().open.is_some());
    });
}

#[test]
fn a_backup_saved_while_contacts_are_pending_keeps_them_pending() {
    // T1b: the device restored from such a backup restores at its head,
    // with the contacts still pending and the backup party of the first
    // restore, and counts the rotation as shown. Its own end of the restore
    // makes every contact it holds pending again.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2, 3]).await;
        let mut carol = contacts.remove(1);
        let bob = contacts.remove(0);
        let first = backup.identity.credential();
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let sheet = *backup.identity.kit_sheet().unwrap().encode();
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&backup, &mut carol).await);
        let copy = backup_of(&backup);
        drop(backup);
        let again = node_from_backup(&network, 1, &copy).await;
        assert!(again.identity.is_restoring());
        assert_eq!(again.identity.pending_contacts(), vec![bob.id()]);
        let open = again.identity.recovery_records().open.unwrap();
        assert!(open.shown);
        assert_eq!(open.backup, first);
        assert_eq!(open.round, Round::NotBegun);
        assert!(!again.identity.begin_round().await.unwrap());
        again
            .identity
            .finish_restoring(&ReadKit::Sheet(KitSheet::decode(&sheet).unwrap()))
            .await
            .unwrap();
        assert_eq!(again.identity.log().count(), 3);
        assert_eq!(again.identity.pending_contacts().len(), 2);
        let open = again.identity.recovery_records().open.unwrap();
        assert!(open.shown);
        assert_eq!(open.backup, first);
        assert_eq!(open.rotated_from, 2);
        assert_eq!(
            open.sheets
                .listed
                .iter()
                .map(|(number, _)| *number)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
    });
}

/// The active credential `node` holds of `of`, if a credential of the
/// identity arrived, and not only its card.
fn active_credential_of(node: &Node, of: &Node) -> Option<[u8; 32]> {
    node.identity
        .contact(&of.id())
        .unwrap()
        .held
        .unwrap()
        .credentials()
        .active()
        .credential()
        .map(|credential| *credential.transport_commitment())
}

#[test]
fn no_fetch_under_the_old_keys_is_answered_while_contacts_are_pending() {
    // Text F of ADR 0021 (`docs/PROTOCOL.md` section 18.2): the holder of a
    // card of the backup's transport keys may be a pending contact; nobody
    // fetches the new state with it while a contact is pending.
    run(async {
        let network = MockNetwork::new();
        let (mut backup, contacts) = restored_with(&network, &[2]).await;
        let old = backup.card();
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let dave = node(&network, 4).await;
        dave.identity.import(&old).await.unwrap();
        let (dialed, _) = connect(&dave, &mut backup).await;
        assert!(matches!(dialed, Err(LinkError::TimedOut)), "{dialed:?}");
        assert_eq!(active_credential_of(&dave, &backup), None);
        assert!(learned_by(&dave, &backup).is_none());
        // The last pending contact deleted, the recovery ends: the card of
        // the old keys fetches the new state, as during any change, and the
        // new keys wait for the confirmation of Dave's user (section 11.4,
        // rule 5).
        backup.identity.delete(&contacts[0].id()).await.unwrap();
        let _ = connect(&dave, &mut backup).await;
        assert_eq!(learned_by(&dave, &backup), Some(2));
        assert_eq!(active_credential_of(&dave, &backup), None);
    });
}

/// How many events of `of`'s log `node` learned, if it learned any.
fn learned_by(node: &Node, of: &Node) -> Option<u64> {
    node.identity
        .contact(&of.id())
        .unwrap()
        .held
        .unwrap()
        .log()
        .map(KeyLog::count)
}

#[test]
fn a_restart_while_contacts_are_pending_keeps_the_fetch_rule() {
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        drop(alice);
        let backup = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        let old = backup.card();
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        drop(backup);
        let mut again = node_reopened(&network, 1, dir.clone()).await;
        assert_eq!(again.identity.pending_contacts(), vec![bob.id()]);
        let dave = node(&network, 4).await;
        dave.identity.import(&old).await.unwrap();
        let _ = connect(&dave, &mut again).await;
        assert_eq!(active_credential_of(&dave, &again), None);
        assert!(learned_by(&dave, &again).is_none());
    });
}

#[test]
fn an_operation_that_would_show_the_new_state_waits_for_the_confirmation() {
    // RD2 (`docs/STAGE4_1_RECOVERY.md` section 4.3): while contacts are
    // pending and nothing was shown, showing the card or an invitation,
    // adding a contact by its card and accepting a request are refused
    // until the user confirms, with nothing changed; adding a contact whose
    // digest is kept asks nothing.
    run(async {
        let network = MockNetwork::new();
        let (mut backup, contacts) = restored_with(&network, &[2, 3]).await;
        let carol = &contacts[1];
        // Dave asks for contact while the identity restores; it considers
        // requests from strangers.
        backup
            .identity
            .set_request_mode(monolith_protocol::contact::RequestMode::Open)
            .await
            .unwrap();
        let dave = node(&network, 4).await;
        dave.identity.import(&backup.card()).await.unwrap();
        let (at_dave, at_backup) = connect(&dave, &mut backup).await;
        let (mut at_dave, mut at_backup) = (at_dave.unwrap(), at_backup.unwrap());
        at_dave
            .link
            .send(&request(&dave.card(), None))
            .await
            .unwrap();
        let received = at_backup.link.receive().await.unwrap();
        let applied = backup.identity.apply(&received).await.unwrap();
        assert_eq!(applied.request, Some(Ok(())));
        drop((at_dave, at_backup));
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert!(backup.identity.confirmation_due());
        let refused = backup.identity.card_to_show();
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        let refused = backup.identity.create_invitation(None).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        assert!(backup.identity.invitations().is_empty());
        let erin = node(&network, 5).await;
        let refused = backup.identity.import(&erin.card()).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        assert!(backup.identity.contact(&erin.id()).is_none());
        let request = request_of(&backup.identity, &dave.id());
        let refused = backup.identity.accept_request(request).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        assert_eq!(backup.identity.requests().len(), 1);
        // A contact removed while another is pending, added again, asks
        // nothing: it is pending again and is shown nothing new.
        backup.identity.delete(&carol.id()).await.unwrap();
        backup.identity.import(&carol.card()).await.unwrap();
        assert!(backup.identity.confirmation_due());
        assert!(!backup.identity.recovery_records().open.unwrap().shown);
        // Confirmed: `shown` is written, the operations go on, and nothing
        // asks again.
        backup.identity.confirm_recovery().await.unwrap();
        assert!(!backup.identity.confirmation_due());
        assert!(backup.identity.recovery_records().open.unwrap().shown);
        assert_eq!(backup.identity.pending_contacts().len(), 2);
        assert_eq!(backup.identity.card_to_show().unwrap(), backup.card());
        backup.identity.create_invitation(None).await.unwrap();
        backup.identity.import(&erin.card()).await.unwrap();
        backup.identity.accept_request(request).await.unwrap();
        backup.identity.confirm_recovery().await.unwrap();
    });
}

#[test]
fn no_confirmation_is_due_without_a_contact_pending_or_once_one_was_shown() {
    run(async {
        let network = MockNetwork::new();
        let (backup, _) = restored_with(&network, &[]).await;
        assert!(!backup.identity.confirmation_due());
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert!(!backup.identity.confirmation_due());
        backup.identity.card_to_show().unwrap();
        drop(backup);
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2]).await;
        // A restoring identity shows only the backup's state.
        assert!(!backup.identity.confirmation_due());
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&contacts[0].id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        // A show sets `shown`: nothing asks afterwards.
        let mut bob = contacts.remove(0);
        let (a_link, _b_link) = confirm_both(&backup, &mut bob).await;
        assert!(
            backup
                .identity
                .begin_show(a_link.session_ref())
                .await
                .unwrap()
                .is_some()
        );
        assert!(!backup.identity.confirmation_due());
    });
}

#[test]
fn the_confirmation_is_kept_across_a_restart() {
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        drop(alice);
        let dir = MemoryDir::new();
        let backup = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        drop(backup);
        let again = node_reopened(&network, 1, dir.clone()).await;
        assert!(again.identity.confirmation_due());
        again.identity.confirm_recovery().await.unwrap();
        drop(again);
        let again = node_reopened(&network, 1, dir).await;
        assert!(!again.identity.confirmation_due());
        assert_eq!(again.identity.pending_contacts(), vec![bob.id()]);
    });
}

#[test]
fn the_change_of_keys_never_ends_by_itself_while_a_contact_is_pending() {
    // `docs/STAGE4_1_RECOVERY.md` section 4.5: the wait ends only when the
    // user says so. Bob, the only accepted contact, is told and confirms
    // the new keys; Dave, a requested contact, is still pending: the end
    // of the change is not due.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let dave = node(&network, 4).await;
        alice.identity.import(&dave.card()).await.unwrap();
        let copy = backup_of(&alice);
        drop(alice);
        let mut backup = node_from_backup(&network, 1, &copy).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(backup.identity.pending_contacts().len(), 2);
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        backup
            .identity
            .count_attempt(&dave.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&backup, &mut bob).await);
        // Bob dials the new keys and confirms them on the session.
        let links = confirm_both(&bob, &mut backup).await;
        drop(links);
        assert!(
            backup
                .identity
                .contact(&bob.id())
                .unwrap()
                .successor_promoted
        );
        assert_eq!(backup.identity.pending_contacts(), vec![dave.id()]);
        let change = backup.identity.change_id().unwrap();
        assert!(!backup.identity.finish_change(change, false).await.unwrap());
        assert_eq!(backup.identity.change(), ChangeState::Switched);
        // The user ends the wait: Dave is no longer waited for.
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        assert_eq!(
            backup.identity.recovery_records().summary,
            Some(RecoverySummary {
                told: 1,
                removed: 0,
                not_waited: 1
            })
        );
    });
}

#[test]
fn the_wait_cannot_be_ended_while_the_identity_is_in_conflict_with_itself() {
    // T6b shows nothing more to a pending contact; ending the wait would.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut bob, mut carol, _) = recovered_with_a_used_kit(&network).await;
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&backup, &mut carol).await);
        pages(&backup, &mut bob).await;
        assert!(backup.identity.own_conflict().is_some());
        let change = backup.identity.change_id().unwrap();
        let refused = backup.identity.finish_change(change, true).await;
        assert!(matches!(refused, Err(StoreError::NotNow)), "{refused:?}");
        assert_eq!(backup.identity.pending_contacts(), vec![bob.id()]);
        // Deleting the pending contact ends the recovery; the change can
        // then end.
        backup.identity.delete(&bob.id()).await.unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
    });
}

#[test]
fn each_earlier_contact_says_where_it_stands() {
    // `docs/STAGE4_1_RECOVERY.md` section 4.2, point 3.1: prepared, tried
    // with when and what happened, sent, confirmed by the contact.
    run(async {
        let network = MockNetwork::new();
        let (mut backup, mut contacts) = restored_with(&network, &[2, 3]).await;
        let mut carol = contacts.remove(1);
        let bob = contacts.remove(0);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let status = |backup: &Node, peer: &Identity| {
            backup
                .identity
                .earlier_contacts()
                .into_iter()
                .find(|(held, _)| held == peer)
                .unwrap()
                .1
        };
        assert_eq!(status(&backup, &bob.id()), EarlierStatus::Prepared);
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(matches!(
            status(&backup, &bob.id()),
            EarlierStatus::Attempted {
                outcome: AttemptOutcome::NoAnswer,
                ..
            }
        ));
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::Answered)
            .await
            .unwrap();
        assert!(show(&backup, &mut carol).await);
        assert_eq!(status(&backup, &carol.id()), EarlierStatus::Sent);
        // Carol dials the new keys and confirms them on the session.
        let links = confirm_both(&carol, &mut backup).await;
        drop(links);
        assert_eq!(status(&backup, &carol.id()), EarlierStatus::Confirmed);
        // An attempt for a contact that is not pending is not kept.
        backup
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::Refused)
            .await
            .unwrap();
        assert_eq!(status(&backup, &carol.id()), EarlierStatus::Confirmed);
        assert!(backup.identity.is_pending(&bob.id()));
        assert!(!backup.identity.is_pending(&carol.id()));
    });
}

#[test]
fn a_restart_during_the_first_round_begins_it_again() {
    // Case 28: the attempts of a round under way are in memory; after a
    // restart the round begins again, and nothing is shown before it is
    // over.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let copy = backup_of(&alice);
        drop(alice);
        let dir = MemoryDir::new();
        let backup = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::Answered)
            .await
            .unwrap();
        drop(backup);
        let again = node_reopened(&network, 1, dir).await;
        assert_eq!(again.identity.round(), Some(Round::Begun));
        // Bob's attempt is forgotten: Carol's alone does not end the round.
        again
            .identity
            .count_attempt(&carol.id(), AttemptOutcome::Answered)
            .await
            .unwrap();
        assert_eq!(again.identity.round(), Some(Round::Begun));
        assert!(!show(&again, &mut carol).await);
        again
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert_eq!(again.identity.round(), Some(Round::Over));
        assert!(show(&again, &mut carol).await);
    });
}

#[test]
fn a_later_move_made_elsewhere_is_not_taken_and_shows_nothing() {
    // Case 33, limit L10: a backup saved while Recovered is restored on
    // another device that moves the identity on; Bob, told by that device,
    // gives this device pages that hold its own move and a later one.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let copy = backup_of(&alice);
        drop(alice);
        let dir = MemoryDir::new();
        let backup = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let sheet = *backup.identity.kit_sheet().unwrap().encode();
        let saved = backup_of(&backup);
        let count = backup.identity.log().count();
        drop(backup);
        // The other device: restored from the copy saved while Recovered,
        // it moves on with the sheet the recovery made, and shows Bob.
        let other = node_from_backup(&network, 1, &saved).await;
        other
            .identity
            .finish_restoring(&ReadKit::Sheet(KitSheet::decode(&sheet).unwrap()))
            .await
            .unwrap();
        other.identity.begin_round().await.unwrap();
        for peer in [bob.id(), carol.id()] {
            other
                .identity
                .count_attempt(&peer, AttemptOutcome::Answered)
                .await
                .unwrap();
        }
        assert!(show(&other, &mut bob).await);
        assert_eq!(held_by(&bob, &other).0, count + 1);
        drop(other);
        // This device checks Bob after the round: his pages go past its
        // head, are not taken, and nothing is shown.
        let backup = node_reopened(&network, 1, dir).await;
        backup.identity.begin_round().await.unwrap();
        for peer in [bob.id(), carol.id()] {
            backup
                .identity
                .count_attempt(&peer, AttemptOutcome::Answered)
                .await
                .unwrap();
        }
        pages(&backup, &mut bob).await;
        assert_eq!(backup.identity.log().count(), count);
        assert!(backup.identity.is_pending(&bob.id()));
        assert!(!backup.identity.agreed(&bob.id()));
        assert!(!backup.identity.recovery_records().open.unwrap().shown);
        assert!(matches!(
            backup
                .identity
                .earlier_contacts()
                .into_iter()
                .find(|(peer, _)| *peer == bob.id())
                .unwrap()
                .1,
            EarlierStatus::Attempted {
                outcome: AttemptOutcome::LaterMove,
                ..
            }
        ));
    });
}

#[test]
fn the_marks_of_the_last_backup_are_kept_across_a_restart_and_not_restored() {
    // `docs/STAGE4_1_RECOVERY.md` section 10: the marks of the last backup
    // saved from this device describe it against the state now; the
    // contacts added since are counted across a restart, and a profile
    // restored from that backup holds no record of a backup of its own.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        drop(alice);
        let dir = MemoryDir::new();
        let restored = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        assert_eq!(restored.identity.last_backup(), None);
        assert_eq!(restored.identity.backup_needed(), BackupNeeded::None);
        let note = restored.identity.before_backup().await.unwrap();
        restored.identity.note_backup(note).await.unwrap();
        let saved = backup_of(&restored);
        assert_eq!(
            restored.identity.last_backup().unwrap().standing,
            BackupStanding::Matches
        );
        let mut carol = node(&network, 3).await;
        befriend(&restored, &mut carol).await;
        let changed = BackupStanding::Changed(BackupChanges {
            added: 1,
            ..BackupChanges::default()
        });
        assert_eq!(restored.identity.last_backup().unwrap().standing, changed);
        drop(restored);
        let again = node_reopened(&network, 1, dir).await;
        assert_eq!(again.identity.last_backup().unwrap().standing, changed);
        // The recovery finished on the device asks for a backup; the
        // move, the connection keys and the stage are changes after it.
        again
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(again.identity.backup_needed(), BackupNeeded::Asked);
        assert_eq!(
            again.identity.last_backup().unwrap().standing,
            BackupStanding::Changed(BackupChanges {
                moves: 1,
                connection_keys: true,
                added: 1,
                other_stage: true,
                ..BackupChanges::default()
            })
        );
        drop(again);
        let elsewhere = node_from_backup(&network, 1, &saved).await;
        assert_eq!(elsewhere.identity.last_backup(), None);
        assert_eq!(elsewhere.identity.backup_needed(), BackupNeeded::None);
    });
}

#[test]
fn a_backup_saved_while_contacts_were_pending_is_said_to_be_before_they_were_told() {
    run(async {
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2]).await;
        let mut bob = contacts.remove(0);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let note = backup.identity.before_backup().await.unwrap();
        backup.identity.note_backup(note).await.unwrap();
        assert_eq!(backup.identity.backup_needed(), BackupNeeded::None);
        assert_eq!(
            backup.identity.last_backup().unwrap().standing,
            BackupStanding::Matches
        );
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::Answered)
            .await
            .unwrap();
        assert!(show(&backup, &mut bob).await);
        assert!(backup.identity.recovery_records().open.is_none());
        let standing = backup.identity.last_backup().unwrap().standing;
        let BackupStanding::Changed(changes) = standing else {
            panic!("{standing:?}");
        };
        assert!(changes.before_told);
        assert!(!changes.other_stage);
        assert_eq!(changes.moves, 0);
    });
}

#[test]
fn the_check_says_a_backup_holds_a_recovery_undone_on_this_device() {
    // RD7 after T6a: a backup saved while the recovery was open holds it.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut bob, _carol, _head) = recovered_with_a_used_kit(&network).await;
        let telling = backup_of(&backup);
        let passphrase = Passphrase::new(SIGNING_PASSPHRASE).unwrap();
        let check = backup
            .installation
            .check_backup(&telling, &passphrase, None)
            .unwrap();
        assert_eq!(check.identities[0].against.unwrap().head, HeadAgainst::Same);
        backup.identity.begin_round().await.unwrap();
        pages(&backup, &mut bob).await;
        assert!(backup.identity.is_restoring());
        let check = backup
            .installation
            .check_backup(&telling, &passphrase, None)
            .unwrap();
        assert_eq!(
            check.identities[0].against.unwrap().head,
            HeadAgainst::Undone
        );
        assert!(check.sheet.is_none());
    });
}
