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
use monolith_protocol::body::MessageId;
use monolith_protocol::text::ChatText;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::{Ended, Standing, VerifiedCredential};
use monolith_storage::dir::{CrashOutcome, KITS, MemoryDir, VAULT, VaultDir};
use monolith_storage::v1::{Contents, RecoverySummary, Round};
use monolith_storage::vault::{Passphrase, Vault};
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
        // The end of the identity would send what follows the backup's
        // state: refused while the change of transport keys is under way,
        // which it is while a contact is pending (P-2).
        let sheet = ReadKit::Sheet(backup.identity.kit_sheet().unwrap());
        let refused = backup.identity.abandon(&sheet).await;
        assert!(matches!(refused, Err(StoreError::NotNow)), "{refused:?}");
        assert!(!backup.identity.is_abandoned());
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
    let lost = lost_after_a_move(network, MemoryDir::new(), &[]).await;
    lost.device
        .identity
        .finish_restoring(&first_kit(1))
        .await
        .unwrap();
    (lost.device, lost.bob, lost.carol, lost.head)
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

#[test]
fn the_restored_device_makes_no_move_of_its_own_while_contacts_wait() {
    // Criterion 15, moves on the restored device: while a contact is
    // pending the change of transport keys of T4 is under way, and the
    // device rotates no more until it ends (`rotates`), so no move of its
    // own can follow T4 while a drop is still possible. Nothing changes.
    run(async {
        let network = MockNetwork::new();
        let (backup, contacts) = restored_with(&network, &[2, 3]).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let sheet = ReadKit::Sheet(backup.identity.kit_sheet().unwrap());
        let log = backup.identity.log();
        let credential = backup.identity.credential();
        let records = backup.identity.recovery_records();
        let refused = backup.identity.rotate(&sheet).await;
        assert!(matches!(refused, Err(StoreError::NotNow)), "{refused:?}");
        assert_eq!(backup.identity.log(), log);
        assert_eq!(backup.identity.credential(), credential);
        assert_eq!(backup.identity.change(), ChangeState::Switched);
        assert_eq!(backup.identity.recovery_records(), records);
        assert_eq!(backup.identity.pending_contacts().len(), contacts.len());
        assert_eq!(backup.identity.kit(), KitStanding::Waiting);
    });
}

#[test]
fn a_backup_saved_during_a_recovery_restored_again_meets_a_later_event_in_conflict() {
    // Criterion 15, a restore of a backup saved during a recovery (T1b):
    // the lost device moved after the first backup and told Bob; the first
    // restored device finished with the kit the lost device used, told
    // Carol, and saved a backup; the device restored from that backup
    // finishes with the sheet the first one printed, which lists a second
    // sheet. Bob then shows the move of the lost device: the rotation was
    // shown before (T1b counts it as shown), so the identity is in conflict
    // with itself (T6b), and nothing is dropped. A list of two sheets is
    // therefore never the list of a drop.
    run(async {
        let network = MockNetwork::new();
        let LostAfterAMove {
            device,
            mut bob,
            mut carol,
            head,
            ..
        } = lost_after_a_move(&network, MemoryDir::new(), &[]).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let sheet = *device.identity.kit_sheet().unwrap().encode();
        device.identity.begin_round().await.unwrap();
        for contact in [&bob, &carol] {
            device
                .identity
                .count_attempt(&contact.id(), AttemptOutcome::NoAnswer)
                .await
                .unwrap();
        }
        assert!(show(&device, &mut carol).await);
        let copy = backup_of(&device);
        drop(device);
        let again = node_from_backup(&network, 1, &copy).await;
        assert!(again.identity.is_restoring());
        assert_eq!(again.identity.pending_contacts(), vec![bob.id()]);
        again
            .identity
            .finish_restoring(&ReadKit::Sheet(KitSheet::decode(&sheet).unwrap()))
            .await
            .unwrap();
        let rotated = again.identity.log();
        assert_eq!(rotated.count(), 3);
        let open = again.identity.recovery_records().open.unwrap();
        assert!(open.shown);
        assert_eq!(
            open.sheets
                .listed
                .iter()
                .map(|(number, _)| *number)
                .collect::<Vec<_>>(),
            vec![2, 3]
        );
        again.identity.begin_round().await.unwrap();
        pages(&again, &mut bob).await;
        assert!(!again.identity.is_restoring());
        assert!(again.identity.own_conflict().is_some());
        assert_eq!(again.identity.log(), rotated);
        assert_ne!(again.identity.log(), head);
        // Its own end of the restore made both contacts pending again; in
        // conflict, it shows neither of them anything more.
        let mut pending = again.identity.pending_contacts();
        pending.sort_by_key(|identity| *identity.as_bytes());
        let mut both = vec![bob.id(), carol.id()];
        both.sort_by_key(|identity| *identity.as_bytes());
        assert_eq!(pending, both);
        assert!(!again.identity.agreed(&bob.id()));
        let records = again.identity.recovery_records();
        assert!(records.drop.is_none());
        assert!(records.open.is_some());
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

// --- Payload searches, drops, conflicts, and the cases of section 7 ---

/// The plaintext payload of the vault in `dir`, read from a copy of it.
fn payload(dir: &MemoryDir) -> Vec<u8> {
    let copy = dir.restart(CrashOutcome::ALL[0]);
    let (_, plaintext, _) =
        Vault::open(copy, &Passphrase::new(SIGNING_PASSPHRASE).unwrap()).unwrap();
    plaintext.to_vec()
}

/// How many times `needle` is in `haystack`.
fn count_in(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// The bytes of `credential` as the payload holds them.
fn credential_bytes(credential: &VerifiedCredential) -> Vec<u8> {
    credential.credential().encode()
}

/// The transport secrets the payload of the vault in `dir` holds for its
/// identity: the active ones, and those of a change under way.
fn transport_secrets(dir: &MemoryDir) -> Vec<Vec<u8>> {
    let contents = Contents::decode(&payload(dir)).unwrap();
    let identity = &contents.identities[0];
    let mut secrets = vec![identity.transport.to_vec()];
    if let Some(change) = &identity.change {
        secrets.push(change.transport.to_vec());
    }
    secrets
}

/// The files of the vault and of the kits in `dir`, as they are.
fn files(dir: &MemoryDir) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (
        dir.read(VAULT, u64::MAX).unwrap(),
        dir.read(KITS, u64::MAX).unwrap(),
    )
}

fn chat(text: &str) -> Message {
    Message::ChatMessage {
        id: MessageId::from_bytes([7; 16]),
        text: ChatText::new(text).unwrap(),
    }
}

/// [`restored_with`], with the profile of the device in `dir`.
async fn restored_in(network: &MockNetwork, seeds: &[u8], dir: MemoryDir) -> (Node, Vec<Node>) {
    let alice = node_signing(network, 1, 1, 1).await;
    let mut contacts = Vec::new();
    for seed in seeds {
        let mut contact = node(network, *seed).await;
        befriend(&alice, &mut contact).await;
        contacts.push(contact);
    }
    let copy = backup_of(&alice);
    drop(alice);
    (node_from_backup_in(network, 1, &copy, dir).await, contacts)
}

#[test]
fn the_payload_keeps_only_the_digest_of_a_pending_contact_removed_while_another_waits() {
    // Criteria 8 and 22 (`docs/STAGE4_1_RECOVERY.md` sections 11.2 and 15),
    // searched in the plaintext of the vault: a pending contact deleted or
    // blocked while another is pending leaves its digest, and its identity
    // only in the block list; added again, its digest goes; the deletion of
    // the last pending contact takes the backup's credential, the salt and
    // every digest out in the same write.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let (backup, contacts) = restored_in(&network, &[2, 3], dir.clone()).await;
        let (bob, carol) = (&contacts[0], &contacts[1]);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let open = backup.identity.recovery_records().open.unwrap();
        let (salt, credential) = (open.salt, credential_bytes(&open.backup));
        let carol_id = *carol.id().as_bytes();
        let plaintext = payload(&dir);
        assert_eq!(count_in(&plaintext, &salt), 1);
        assert_eq!(count_in(&plaintext, &credential), 1);
        assert!(count_in(&plaintext, &carol_id) > 0);

        backup.identity.delete(&carol.id()).await.unwrap();
        let digest = backup.identity.recovery_records().open.unwrap().removed[0];
        let plaintext = payload(&dir);
        assert_eq!(count_in(&plaintext, &digest), 1);
        assert_eq!(count_in(&plaintext, &carol_id), 0);
        backup.identity.import(&carol.card()).await.unwrap();
        assert_eq!(count_in(&payload(&dir), &digest), 0);

        backup.identity.block(&carol.id()).await.unwrap();
        let plaintext = payload(&dir);
        assert_eq!(count_in(&plaintext, &digest), 1);
        assert_eq!(count_in(&plaintext, &carol_id), 1);

        backup.identity.delete(&bob.id()).await.unwrap();
        assert!(backup.identity.recovery_records().open.is_none());
        let plaintext = payload(&dir);
        assert_eq!(count_in(&plaintext, &salt), 0);
        assert_eq!(count_in(&plaintext, &digest), 0);
        assert_eq!(count_in(&plaintext, &credential), 0);
        assert_eq!(count_in(&plaintext, &carol_id), 1);
    });
}

#[test]
fn the_end_of_the_wait_erases_the_old_keys_the_backup_credential_the_salt_and_the_digests() {
    // Criterion 9: searched in the plaintext of the vault after the one
    // write of T9.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let (backup, contacts) = restored_in(&network, &[2, 3], dir.clone()).await;
        let old = transport_secrets(&dir);
        assert_eq!(old.len(), 1);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.delete(&contacts[1].id()).await.unwrap();
        let open = backup.identity.recovery_records().open.unwrap();
        let (salt, digest, credential) =
            (open.salt, open.removed[0], credential_bytes(&open.backup));
        // The old keys stay while a contact is pending (section 8).
        assert_eq!(transport_secrets(&dir).len(), 2);
        assert!(count_in(&payload(&dir), &old[0]) > 0);
        let change = backup.identity.change_id().unwrap();
        assert!(backup.identity.finish_change(change, true).await.unwrap());
        let plaintext = payload(&dir);
        for erased in [&old[0][..], &salt[..], &digest[..], &credential[..]] {
            assert_eq!(count_in(&plaintext, erased), 0);
        }
        assert_eq!(transport_secrets(&dir).len(), 1);
        assert_eq!(backup.identity.change(), ChangeState::None);
    });
}

/// Alice with Bob, Carol and the contacts of `others`, a copy of her
/// profile from before she rotates and tells Bob, and in `dir` the device
/// restored from the copy, restoring, Alice's own device being lost.
struct LostAfterAMove {
    device: Node,
    bob: Node,
    carol: Node,
    others: Vec<Node>,
    /// The head Bob holds: one event more than the copy.
    head: KeyLog,
    /// The sheet of the kit Alice made at her rotation: the newest sheet.
    newest: ReadKit,
}

async fn lost_after_a_move(network: &MockNetwork, dir: MemoryDir, others: &[u8]) -> LostAfterAMove {
    let alice = node_signing(network, 1, 1, 1).await;
    let mut bob = node(network, 2).await;
    let mut carol = node(network, 3).await;
    befriend(&alice, &mut bob).await;
    befriend(&alice, &mut carol).await;
    let mut more = Vec::new();
    for seed in others {
        let mut other = node(network, *seed).await;
        befriend(&alice, &mut other).await;
        more.push(other);
    }
    let copy = backup_of(&alice);
    alice.identity.rotate(&first_kit(1)).await.unwrap();
    let newest = ReadKit::Sheet(alice.identity.kit_sheet().unwrap());
    let (at_alice, at_bob) = connect(&alice, &mut bob).await;
    drop((at_alice.unwrap(), at_bob.unwrap()));
    let head = alice.identity.log();
    drop(alice);
    let device = node_from_backup_in(network, 1, &copy, dir).await;
    LostAfterAMove {
        device,
        bob,
        carol,
        others: more,
        head,
        newest,
    }
}

#[test]
fn a_drop_takes_its_salt_digests_and_new_keys_out_of_the_payload_and_its_notice_survives_a_restart()
{
    // Criteria 11, 15 and 22: T6a takes the salt, the digests and the
    // transport keys made since the restore out of the payload in its
    // write; the notice of the drop is still there after a restart, until
    // dismissed.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let LostAfterAMove {
            device,
            mut bob,
            carol,
            head,
            ..
        } = lost_after_a_move(&network, dir.clone(), &[]).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.delete(&carol.id()).await.unwrap();
        let open = device.identity.recovery_records().open.unwrap();
        let (salt, digest) = (open.salt, open.removed[0]);
        let stored = transport_secrets(&dir);
        assert_eq!(stored.len(), 2);
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;
        assert!(device.identity.is_restoring());
        let plaintext = payload(&dir);
        let kept = transport_secrets(&dir);
        assert_eq!(kept.len(), 1);
        for secret in stored.iter().filter(|secret| !kept.contains(secret)) {
            assert_eq!(count_in(&plaintext, secret), 0);
        }
        assert_eq!(count_in(&plaintext, &salt), 0);
        assert_eq!(count_in(&plaintext, &digest), 0);

        drop(device);
        let again = node_reopened(&network, 1, dir.clone()).await;
        assert!(again.identity.is_restoring());
        assert_eq!(again.identity.log(), head);
        let dropped = again.identity.recovery_records().drop.unwrap();
        assert_eq!(dropped.sheets.listed.len(), 1);
        again.identity.dismiss_drop().await.unwrap();
        drop(again);
        let again = node_reopened(&network, 1, dir).await;
        assert!(again.identity.recovery_records().drop.is_none());
    });
}

#[test]
fn a_digest_survives_a_restart_and_a_backup_restored_and_goes_with_the_identity() {
    // Criterion 22 (section 11.2, points 4 and 5).
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let (backup, contacts) = restored_in(&network, &[2, 3], dir.clone()).await;
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.delete(&contacts[1].id()).await.unwrap();
        let open = backup.identity.recovery_records().open.unwrap();
        let (salt, digest) = (open.salt, open.removed[0]);
        drop(backup);
        let again = node_reopened(&network, 1, dir).await;
        assert_eq!(
            again.identity.recovery_records().open.unwrap().removed,
            vec![digest]
        );
        let copy = backup_of(&again);
        drop(again);
        let other = MemoryDir::new();
        let restored = node_from_backup_in(&network, 1, &copy, other.clone()).await;
        assert_eq!(
            restored.identity.recovery_records().open.unwrap().removed,
            vec![digest]
        );
        assert!(count_in(&payload(&other), &digest) > 0);
        restored
            .installation
            .delete_identity(&restored.identity)
            .await
            .unwrap();
        let plaintext = payload(&other);
        assert_eq!(count_in(&plaintext, &digest), 0);
        assert_eq!(count_in(&plaintext, &salt), 0);
    });
}

#[test]
fn after_a_drop_the_newest_sheet_finishes_and_the_contact_never_marks_a_conflict() {
    // Case 6 and criterion 2: the rotation made with the used sheet is
    // dropped at Bob's pages and never reaches him; the newest sheet then
    // finishes, and both contacts take that rotation with no conflict.
    run(async {
        let network = MockNetwork::new();
        let LostAfterAMove {
            device,
            mut bob,
            mut carol,
            head,
            newest,
            ..
        } = lost_after_a_move(&network, MemoryDir::new(), &[]).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;
        assert!(device.identity.is_restoring());
        let ended = |contact: &Node| {
            contact
                .identity
                .contact(&device.id())
                .unwrap()
                .held
                .unwrap()
                .ended()
        };
        assert_eq!(ended(&bob), None);
        assert_eq!(held_by(&bob, &device).0, head.count());

        device.identity.finish_restoring(&newest).await.unwrap();
        assert_eq!(device.identity.log().count(), head.count() + 1);
        let mut pending = device.identity.pending_contacts();
        pending.sort_by_key(|identity| *identity.as_bytes());
        let mut expected = vec![bob.id(), carol.id()];
        expected.sort_by_key(|identity| *identity.as_bytes());
        assert_eq!(pending, expected);
        assert!(device.identity.begin_round().await.unwrap());
        for peer in [bob.id(), carol.id()] {
            device
                .identity
                .count_attempt(&peer, AttemptOutcome::NoAnswer)
                .await
                .unwrap();
        }
        // Bob holds the move the device took from him: his pages at a check
        // agree with the log, and the session right after is his show.
        pages(&device, &mut bob).await;
        assert!(device.identity.agreed(&bob.id()));
        let (mut a_link, mut b_link) = confirm_both(&device, &mut bob).await;
        let announcement = device
            .identity
            .announcement_for(a_link.session_ref())
            .expect("the successor is due at the show");
        let sent = a_link.announce(announcement).await.unwrap();
        step(&mut b_link, &bob.identity).await.unwrap();
        assert!(device.identity.mark_announced(&sent).await.unwrap());
        drop((a_link, b_link));
        // Carol, at the backup's head, is shown the rotation at a check.
        assert!(show(&device, &mut carol).await);
        for contact in [&bob, &carol] {
            assert_eq!(ended(contact), None);
            assert_eq!(held_by(contact, &device).0, head.count() + 1);
        }
        assert!(device.identity.own_conflict().is_none());
        assert!(device.identity.pending_contacts().is_empty());
    });
}

#[test]
fn the_rotation_is_dropped_whichever_contact_answers_first() {
    // Criterion 2: Carol at the backup's head, Bob holding the later event,
    // both reachable. In either order the rotation is dropped at Bob's
    // pages, and Carol is shown nothing.
    for carol_first in [true, false] {
        run(async {
            let network = MockNetwork::new();
            let (device, mut bob, mut carol, head) = recovered_with_a_used_kit(&network).await;
            device.identity.begin_round().await.unwrap();
            let before = held_by(&carol, &device);
            if carol_first {
                let (at_device, at_carol) = connect(&device, &mut carol).await;
                drop((at_device.unwrap(), at_carol.unwrap()));
                device
                    .identity
                    .count_attempt(&carol.id(), AttemptOutcome::Answered)
                    .await
                    .unwrap();
                assert!(!device.identity.is_restoring());
            }
            pages(&device, &mut bob).await;
            if !carol_first {
                let _ = connect(&device, &mut carol).await;
            }
            assert!(device.identity.is_restoring(), "{carol_first}");
            assert_eq!(device.identity.log(), head);
            assert!(device.identity.recovery_records().drop.is_some());
            assert_eq!(held_by(&carol, &device), before);
        });
    }
}

#[test]
fn a_new_contact_shown_first_leaves_the_identity_in_conflict_and_it_goes_on_with_that_contact() {
    // Criterion 3 (case 6 with a contact added after the rotation shown
    // first: T6b) and criterion 22 (a digest kept across T6b): no pending
    // contact is shown anything more; the identity talks with the new
    // contact; both events are there for the user.
    run(async {
        let network = MockNetwork::new();
        let LostAfterAMove {
            device,
            mut bob,
            mut carol,
            others,
            ..
        } = lost_after_a_move(&network, MemoryDir::new(), &[5]).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.delete(&others[0].id()).await.unwrap();
        let digest = device.identity.recovery_records().open.unwrap().removed[0];
        device.identity.confirm_recovery().await.unwrap();
        let mut dave = node(&network, 4).await;
        befriend(&device, &mut dave).await;
        assert_eq!(held_by(&dave, &device).0, 2);
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;

        let conflict = device
            .identity
            .own_conflict()
            .expect("the identity is in conflict with itself");
        let own = device.identity.log();
        let own_event = own.events().last().unwrap();
        assert_eq!(conflict.event().sequence(), own_event.sequence());
        assert_ne!(conflict.event().digest(), own_event.digest());
        assert!(!device.identity.is_restoring());
        assert_eq!(
            device.identity.recovery_records().open.unwrap().removed,
            vec![digest]
        );

        for peer in [bob.id(), carol.id()] {
            device
                .identity
                .count_attempt(&peer, AttemptOutcome::NoAnswer)
                .await
                .unwrap();
        }
        assert_eq!(device.identity.round(), Some(Round::Over));
        assert!(!show(&device, &mut carol).await);
        assert_eq!(held_by(&carol, &device).0, 1);

        let (mut at_device, mut at_dave) = confirm_both(&device, &mut dave).await;
        let message = chat("still here");
        at_device.send(&message).await.unwrap();
        assert_eq!(at_dave.receive().await.unwrap().message, message);
        let held = dave.identity.contact(&device.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), None);
    });
}

#[test]
fn an_inbound_session_from_a_contact_holding_the_later_event_shows_nothing_and_the_round_drops() {
    // Case 8 (O2): Bob opens the session himself, to keys the device no
    // longer answers with. Nothing is shown, Bob marks no conflict; the
    // first round then drops the rotation (T6a).
    run(async {
        let network = MockNetwork::new();
        let (mut device, mut bob, _carol, head) = recovered_with_a_used_kit(&network).await;
        let before = held_by(&bob, &device);
        let _ = connect(&bob, &mut device).await;
        assert_eq!(held_by(&bob, &device), before);
        let held = bob.identity.contact(&device.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), None);
        assert!(!device.identity.is_restoring());
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;
        assert!(device.identity.is_restoring());
        assert_eq!(device.identity.log(), head);
    });
}

#[test]
fn a_backup_behind_finished_with_the_newest_sheet_is_refused_with_nothing_written() {
    // Case 4 (L1): the lost device moved after the backup; the newest sheet
    // is of that move, which the device restored from the backup cannot
    // check. Refused (`WrongKit`, said as `NotCurrent` by the front ends),
    // with the vault and the kits file byte for byte the same.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let lost = lost_after_a_move(&network, dir.clone(), &[]).await;
        let before = files(&dir);
        let refused = lost.device.identity.finish_restoring(&lost.newest).await;
        assert!(matches!(refused, Err(StoreError::WrongKit)), "{refused:?}");
        assert!(lost.device.identity.is_restoring());
        assert!(lost.device.identity.recovery_records().open.is_none());
        assert_eq!(files(&dir), before);
    });
}

#[test]
fn a_backup_whose_kit_was_declined_stays_restoring_and_usable() {
    // Case 10: the kit of the head was declined, so there is no sheet to
    // type. The device restored from the backup stays Restoring, opens no
    // recovery, and talks with its contacts; the kit the head used is
    // refused as used.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        alice.identity.rotate(&first_kit(1)).await.unwrap();
        alice.identity.decline_kit().await.unwrap();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        drop((at_alice.unwrap(), at_bob.unwrap()));
        let copy = backup_of(&alice);
        drop(alice);
        let device = node_from_backup(&network, 1, &copy).await;
        assert!(device.identity.is_restoring());
        assert_eq!(device.identity.kit(), KitStanding::Declined);
        let refused = device.identity.finish_restoring(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::UsedKit)), "{refused:?}");
        assert!(device.identity.is_restoring());
        assert!(device.identity.recovery_records().open.is_none());
        assert!(!device.identity.confirmation_due());
        let (mut at_device, mut at_bob) = confirm_both(&device, &mut bob).await;
        let message = chat("from the restored device");
        at_device.send(&message).await.unwrap();
        assert_eq!(at_bob.receive().await.unwrap().message, message);
    });
}

#[test]
fn a_contact_whose_keys_changed_after_the_backup_refuses_it_and_stays_pending() {
    // Case 13 (L6): Alice changed her connection keys after the backup, and
    // Bob promoted the new ones. The device restored from the backup
    // finishes on the device; in the first round Bob refuses the backup's
    // credential, holds what he held, and stays pending.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        alice.identity.begin_change().await.unwrap();
        let (mut at_alice, mut at_bob) = confirm_both(&alice, &mut bob).await;
        let announcement = alice
            .identity
            .announcement_for(at_alice.session_ref())
            .unwrap();
        let sent = at_alice.announce(announcement).await.unwrap();
        step(&mut at_bob, &bob.identity).await.unwrap();
        assert!(alice.identity.mark_announced(&sent).await.unwrap());
        drop((at_alice, at_bob));
        let change = alice.identity.change_id().unwrap();
        assert!(alice.identity.switch_change(change, false).await.unwrap());
        let links = confirm_both(&alice, &mut bob).await;
        drop(links);
        assert!(alice.identity.finish_change(change, false).await.unwrap());
        let active = held_by(&bob, &alice);
        drop(alice);

        let device = node_from_backup(&network, 1, &copy).await;
        assert_ne!(
            active.1,
            *device.identity.credential().transport_commitment()
        );
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.begin_round().await.unwrap();
        // Bob does not take the backup's credential as the contact: for
        // that session the device is not a contact of his.
        let (at_device, at_bob) = connect(&device, &mut bob).await;
        assert_eq!(
            at_bob.unwrap().admission.standing,
            Standing::StaleCredential
        );
        drop(at_device);
        assert_eq!(held_by(&bob, &device), active);
        let held = bob.identity.contact(&device.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), None);
        device
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::Refused)
            .await
            .unwrap();
        assert_eq!(device.identity.round(), Some(Round::Over));
        assert_eq!(device.identity.pending_contacts(), vec![bob.id()]);
    });
}

#[test]
fn a_pending_contact_given_the_new_card_is_no_longer_pending_once_it_dials_the_new_keys() {
    // Case 26 (T5b) and criterion 14: the user hands Bob, pending, a card
    // of the new keys. Its fetch is answered while contacts are pending
    // (only fetches under the old keys are not); Bob's user confirms the
    // new keys; Bob dials them, and the confirmation of that session ends
    // his mark. Carol stays pending.
    run(async {
        let network = MockNetwork::new();
        let (mut device, mut contacts) = restored_with(&network, &[2, 3]).await;
        let carol = contacts.remove(1);
        let bob = contacts.remove(0);
        let successor = device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.confirm_recovery().await.unwrap();
        let card = device.identity.card_to_show().unwrap();
        assert_eq!(
            card.transport_commitment(),
            successor.transport_commitment()
        );
        bob.identity.import(&card).await.unwrap();
        let _ = connect(&bob, &mut device).await;
        assert_eq!(learned_by(&bob, &device), Some(2));
        let held = bob.identity.contact(&device.id()).unwrap().held.unwrap();
        assert_eq!(held.credentials().pending_successor(), Some(&successor));
        assert_eq!(device.identity.pending_contacts().len(), 2);
        bob.identity.confirm_pending(&successor).await.unwrap();
        let links = confirm_both(&bob, &mut device).await;
        drop(links);
        assert_eq!(device.identity.pending_contacts(), vec![carol.id()]);
        assert!(
            device
                .identity
                .contact(&bob.id())
                .unwrap()
                .successor_promoted
        );
    });
}

#[test]
fn the_first_round_leaves_out_deleted_contacts_counts_refusals_and_lets_a_new_contact_talk() {
    // Criterion 7: a refusal is a counted attempt; a contact deleted while
    // the round runs leaves it; a contact added after the rotation talks
    // while it runs.
    run(async {
        let network = MockNetwork::new();
        let (device, contacts) = restored_with(&network, &[2, 3, 4]).await;
        let (bob, carol, dave) = (&contacts[0], &contacts[1], &contacts[2]);
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.confirm_recovery().await.unwrap();
        assert!(device.identity.begin_round().await.unwrap());
        device
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::Refused)
            .await
            .unwrap();
        assert_eq!(device.identity.round(), Some(Round::Begun));
        device.identity.delete(&carol.id()).await.unwrap();
        assert_eq!(device.identity.round(), Some(Round::Begun));

        let mut erin = node(&network, 5).await;
        befriend(&device, &mut erin).await;
        let (mut at_device, mut at_erin) = confirm_both(&device, &mut erin).await;
        let message = chat("during the round");
        at_device.send(&message).await.unwrap();
        assert_eq!(at_erin.receive().await.unwrap().message, message);
        drop((at_device, at_erin));
        assert_eq!(device.identity.round(), Some(Round::Begun));

        device
            .identity
            .count_attempt(&dave.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert_eq!(device.identity.round(), Some(Round::Over));
    });
}

#[test]
fn an_operation_refused_for_the_confirmation_leaves_the_vault_byte_for_byte_the_same() {
    // Criterion 6: declined (the operation refused until the user
    // confirms), nothing is written and nothing is sent.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let (device, _contacts) = restored_in(&network, &[2], dir.clone()).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let (before, dials) = (files(&dir), network.dials());
        let erin = node(&network, 5).await;
        let refused = device.identity.card_to_show();
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        let refused = device.identity.create_invitation(None).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        let refused = device.identity.import(&erin.card()).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        assert_eq!(files(&dir), before);
        assert_eq!(network.dials(), dials);
        assert!(device.identity.confirmation_due());
    });
}

#[test]
fn a_drop_after_thirty_three_backups_lists_the_last_thirty_two_and_counts_the_first() {
    // Criterion 25 and case 31 for the backups. A drop never comes after
    // more than one sheet: a second sheet since the restore is made only
    // by finishing the restore of a backup saved while Recovered (T1b),
    // which counts the rotation as shown, and a drop needs nothing shown.
    // The bound of the sheets is checked in the storage tests.
    run(async {
        let network = MockNetwork::new();
        let (device, mut bob, _carol, _) = recovered_with_a_used_kit(&network).await;
        for _ in 0..33 {
            let note = device.identity.before_backup().await.unwrap();
            device.identity.note_backup(note).await.unwrap();
        }
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;
        let dropped = device.identity.recovery_records().drop.unwrap();
        assert_eq!(dropped.backups.listed.len(), 32);
        assert_eq!(dropped.backups.earlier, 1);
        assert!(
            dropped
                .backups
                .listed
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        assert_eq!(dropped.sheets.listed.len(), 1);
        assert_eq!(dropped.sheets.earlier, 0);
    });
}

#[test]
fn a_thief_with_the_old_keys_is_cut_off_from_each_contact_at_its_show() {
    // Case 11 (L5): the device is stolen and the sheet is safe; a copy of
    // the profile at the head finishes on another device. A contact not
    // shown the rotation yet still admits the thief (L5); from its show
    // on, it admits nothing of the old keys and gives the thief only
    // pages. The thief's device here is the copy restored and never
    // finished: it holds what the stolen device held.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let copy = backup_of(&alice);
        let before = held_by(&bob, &alice);
        drop(alice);
        let dir = MemoryDir::new();
        let device = node_from_backup_in(&network, 1, &copy, dir.clone()).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        device.identity.begin_round().await.unwrap();
        for peer in [bob.id(), carol.id()] {
            device
                .identity
                .count_attempt(&peer, AttemptOutcome::NoAnswer)
                .await
                .unwrap();
        }
        assert!(show(&device, &mut bob).await);
        let told = held_by(&bob, &device);
        assert_eq!(told.0, before.0 + 1);
        drop(device);

        let thief = node_from_backup(&network, 1, &copy).await;
        // Carol, not shown yet, admits the old keys (L5).
        let (at_thief, at_carol) = connect(&thief, &mut carol).await;
        assert!(at_carol.is_ok(), "{:?}", at_carol.err());
        drop((at_thief, at_carol));
        // Bob, shown, admits nothing of them: the thief gets pages.
        let (_, at_bob) = connect(&thief, &mut bob).await;
        assert!(
            matches!(at_bob, Err(LinkError::Behind)),
            "{:?}",
            at_bob.err()
        );
        assert_eq!(held_by(&bob, &thief), told);
        drop(thief);

        // Carol's show cuts her off from the thief too.
        let device = node_reopened(&network, 1, dir).await;
        assert_eq!(device.identity.round(), Some(Round::Over));
        assert!(show(&device, &mut carol).await);
        drop(device);
        let thief = node_from_backup(&network, 1, &copy).await;
        let (_, at_carol) = connect(&thief, &mut carol).await;
        assert!(
            matches!(at_carol, Err(LinkError::Behind)),
            "{:?}",
            at_carol.err()
        );
        drop(thief);
    });
}

#[test]
fn one_backup_finished_on_two_devices_drops_the_second_at_a_contact_the_first_told() {
    // Case 15: the same copy restored on two devices, both finished on the
    // device with the newest sheet. The first shows Bob its rotation; the
    // second, checking Bob, finds another event at the same number and
    // drops its own (T6a): it restores again at the log Bob holds, whose
    // sheet the first device printed. Bob marks no conflict.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        drop(alice);
        let second_dir = MemoryDir::new();
        let second = node_from_backup_in(&network, 1, &copy, second_dir.clone()).await;
        second
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let own = second.identity.log();
        drop(second);
        let first = node_from_backup(&network, 1, &copy).await;
        first
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        let printed = *first.identity.kit_sheet().unwrap().encode();
        first.identity.begin_round().await.unwrap();
        first
            .identity
            .count_attempt(&bob.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&first, &mut bob).await);
        let told = first.identity.log();
        assert_ne!(told, own);
        drop(first);

        let second = node_reopened(&network, 1, second_dir).await;
        second.identity.begin_round().await.unwrap();
        pages(&second, &mut bob).await;
        assert!(second.identity.is_restoring());
        assert_eq!(second.identity.log(), told);
        assert!(second.identity.pending_contacts().is_empty());
        assert!(second.identity.recovery_records().drop.is_some());
        assert_eq!(second.identity.kit(), KitStanding::WaitingElsewhere);
        let refused = second.identity.finish_restoring(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::UsedKit)), "{refused:?}");
        let bob_holds = bob.identity.contact(&second.id()).unwrap().held.unwrap();
        assert_eq!(bob_holds.ended(), None);
        assert_eq!(bob_holds.log().unwrap(), &told);
        // The sheet the first device printed finishes here.
        second
            .identity
            .finish_restoring(&ReadKit::Sheet(KitSheet::decode(&printed).unwrap()))
            .await
            .unwrap();
        assert_eq!(second.identity.log().count(), told.count() + 1);
    });
}

/// Alice with Bob, a copy of her profile, then Dave added and told the
/// move Alice makes with the kit of the inception; Alice is lost. Returns
/// the copy, Bob, Dave and the head Dave holds.
async fn dave_added_after_the_backup(network: &MockNetwork) -> (Vec<u8>, Node, Node, KeyLog) {
    let alice = node_signing(network, 1, 1, 1).await;
    let mut bob = node(network, 2).await;
    befriend(&alice, &mut bob).await;
    let copy = backup_of(&alice);
    let mut dave = node(network, 4).await;
    befriend(&alice, &mut dave).await;
    alice.identity.rotate(&first_kit(1)).await.unwrap();
    let (at_alice, at_dave) = connect(&alice, &mut dave).await;
    drop((at_alice.unwrap(), at_dave.unwrap()));
    let head = alice.identity.log();
    drop(alice);
    (copy, bob, dave, head)
}

#[test]
fn a_contact_of_the_lost_device_added_again_while_restoring_gives_pages_and_the_used_sheet_is_used()
{
    // Case 16 (study, experiment 3): Dave was added on the lost device
    // after the backup and holds its move. Added again by his card while
    // the identity restores, his pages count: the device learns the move,
    // and the sheet the lost device used is refused as used.
    run(async {
        let network = MockNetwork::new();
        let (copy, bob, mut dave, head) = dave_added_after_the_backup(&network).await;
        let device = node_from_backup(&network, 1, &copy).await;
        assert!(device.identity.contact(&dave.id()).is_none());
        device.identity.import(&dave.card()).await.unwrap();
        pages(&device, &mut dave).await;
        assert_eq!(device.identity.log(), head);
        assert_eq!(
            device.identity.restore_progress(),
            vec![(dave.id(), head.count())]
        );
        let refused = device.identity.finish_restoring(&first_kit(1)).await;
        assert!(matches!(refused, Err(StoreError::UsedKit)), "{refused:?}");
        assert!(device.identity.is_restoring());
        let _ = bob;
    });
}

#[test]
fn a_contact_of_the_lost_device_added_again_after_the_rotation_asks_first_then_marks_a_conflict() {
    // Case 17 (L7): as case 16, but Dave is added again once the device
    // finished with the used sheet and no contact reached. Adding him asks
    // for the confirmation of section 4.3 first; the device's session then
    // shows him another event at the number of the move he holds, and he
    // marks the identity in conflict. Bob, pending, is shown nothing.
    run(async {
        let network = MockNetwork::new();
        let (copy, bob, mut dave, _) = dave_added_after_the_backup(&network).await;
        let device = node_from_backup(&network, 1, &copy).await;
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(device.identity.pending_contacts(), vec![bob.id()]);
        let refused = device.identity.import(&dave.card()).await;
        assert!(
            matches!(refused, Err(StoreError::ConfirmationDue)),
            "{refused:?}"
        );
        assert!(device.identity.contact(&dave.id()).is_none());
        device.identity.confirm_recovery().await.unwrap();
        device.identity.import(&dave.card()).await.unwrap();
        assert!(!device.identity.is_pending(&dave.id()));
        let (_, at_dave) = connect(&device, &mut dave).await;
        assert!(at_dave.is_err());
        let held = dave.identity.contact(&device.id()).unwrap().held.unwrap();
        assert_eq!(held.ended(), Some(Ended::Conflict));
        assert_eq!(held_by(&bob, &device).0, 1);
    });
}

#[test]
fn a_show_broken_after_the_contact_took_the_new_state_is_made_again_at_its_next_check() {
    // Case 32: Bob takes the new state on his check, and the session that
    // was to carry the successor never comes (the node forgets the
    // agreement when the session right after the check ends). Bob stays
    // pending. His next check gives pages that hold the rotation; the
    // successor then reaches him, and that session breaks too before the
    // device records it. At the check after, he is shown again, and then
    // he is no longer pending.
    run(async {
        let network = MockNetwork::new();
        let (backup, mut contacts) = restored_with(&network, &[2, 3]).await;
        let carol = contacts.remove(1);
        let mut bob = contacts.remove(0);
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        backup.identity.begin_round().await.unwrap();
        for peer in [bob.id(), carol.id()] {
            backup
                .identity
                .count_attempt(&peer, AttemptOutcome::NoAnswer)
                .await
                .unwrap();
        }
        assert_eq!(backup.identity.round(), Some(Round::Over));
        let (mut a_link, mut b_link) = confirm_both(&backup, &mut bob).await;
        let update = backup
            .identity
            .begin_show(a_link.session_ref())
            .await
            .unwrap()
            .expect("the show is due");
        a_link
            .send(&Message::EndpointUpdate(Box::new(update)))
            .await
            .unwrap();
        step(&mut b_link, &bob.identity).await.unwrap();
        drop((a_link, b_link));
        assert_eq!(held_by(&bob, &backup).0, 2);
        backup.identity.forget_agreed(&bob.id());
        assert!(backup.identity.is_pending(&bob.id()));

        // The next check: his pages hold the rotation; the successor
        // reaches him and is not recorded.
        pages(&backup, &mut bob).await;
        assert!(backup.identity.agreed(&bob.id()));
        let (mut a_link, mut b_link) = confirm_both(&backup, &mut bob).await;
        let announcement = backup
            .identity
            .announcement_for(a_link.session_ref())
            .expect("the successor is due at the show");
        let _lost = a_link.announce(announcement).await.unwrap();
        step(&mut b_link, &bob.identity).await.unwrap();
        drop((a_link, b_link));
        backup.identity.forget_agreed(&bob.id());
        assert!(backup.identity.is_pending(&bob.id()));

        // The check after: shown again, and recorded.
        pages(&backup, &mut bob).await;
        assert!(backup.identity.agreed(&bob.id()));
        let (mut a_link, mut b_link) = confirm_both(&backup, &mut bob).await;
        let announcement = backup
            .identity
            .announcement_for(a_link.session_ref())
            .expect("the successor is due at the show");
        let sent = a_link.announce(announcement).await.unwrap();
        step(&mut b_link, &bob.identity).await.unwrap();
        assert!(backup.identity.mark_announced(&sent).await.unwrap());
        assert_eq!(backup.identity.pending_contacts(), vec![carol.id()]);
        let bob_holds = bob.identity.contact(&backup.id()).unwrap().held.unwrap();
        assert_eq!(bob_holds.log().unwrap().count(), 2);
        assert_eq!(
            bob_holds
                .credentials()
                .authorized_successor()
                .map(|credential| *credential.transport_commitment()),
            Some(*backup.identity.credential().transport_commitment())
        );
    });
}

#[test]
fn a_contact_added_while_restoring_never_counts_and_is_told_after_the_first_round() {
    // Case 14: Dave, added while the identity restores, shows it no head
    // (O1) and is not needed to finish. Held at the rotation, he is
    // pending, and he is shown the rotation at a check after the first
    // round, as a contact of the backup is.
    run(async {
        let network = MockNetwork::new();
        let (backup, _) = restored_with(&network, &[]).await;
        let mut dave = node(&network, 4).await;
        befriend(&backup, &mut dave).await;
        assert!(backup.identity.restore_progress().is_empty());
        backup
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(backup.identity.pending_contacts(), vec![dave.id()]);
        backup.identity.begin_round().await.unwrap();
        backup
            .identity
            .count_attempt(&dave.id(), AttemptOutcome::NoAnswer)
            .await
            .unwrap();
        assert!(show(&backup, &mut dave).await);
        assert_eq!(held_by(&dave, &backup).0, 2);
        assert!(backup.identity.pending_contacts().is_empty());
    });
}

#[test]
fn a_drop_after_two_later_moves_returns_to_the_keys_of_the_backup() {
    // Criterion 15: the lost device moved twice after the backup, and Bob
    // holds both moves. The device, finished on its own with the sheet the
    // first move used and switched to its new keys, meets Bob's pages in
    // the first round: everything signed since the restore goes, the
    // identity answers with the backup's credential again, and restores at
    // the head Bob showed.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        let carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        let copy = backup_of(&alice);
        alice.identity.rotate(&first_kit(1)).await.unwrap();
        let second = ReadKit::Sheet(alice.identity.kit_sheet().unwrap());
        alice.identity.rotate(&second).await.unwrap();
        let (at_alice, at_bob) = connect(&alice, &mut bob).await;
        drop((at_alice.unwrap(), at_bob.unwrap()));
        let head = alice.identity.log();
        assert_eq!(head.count(), 3);
        drop(alice);
        let device = node_from_backup(&network, 1, &copy).await;
        let restored = device.identity.credential();
        device
            .identity
            .finish_restoring(&first_kit(1))
            .await
            .unwrap();
        assert_eq!(device.identity.change(), ChangeState::Switched);
        assert_ne!(
            device.identity.credential().transport_commitment(),
            restored.transport_commitment()
        );
        device.identity.begin_round().await.unwrap();
        pages(&device, &mut bob).await;
        assert!(device.identity.is_restoring());
        assert_eq!(device.identity.log(), head);
        assert_eq!(device.identity.credential(), restored);
        assert_eq!(device.identity.change(), ChangeState::None);
        assert!(device.identity.pending_contacts().is_empty());
        assert!(device.identity.recovery_records().drop.is_some());
        let _ = carol;
    });
}
