//! The writes of a recovery on the device (`docs/STAGE4_1_RECOVERY.md`
//! section 4), each stopped at every step under every crash outcome, as
//! `store.rs` does for the writes of Stage 3 (criterion 13 of section 15).
//! A new process finds the state before the write or the state after it,
//! and nothing else: a recovery finished or not, a contact pending or not,
//! `shown` written or not, a drop made or not. The restore of a backup
//! saved during a recovery (T1b) and the deletion of the identity are
//! stopped the same way.

// Test code builds its own inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::rc::Rc;

use common::{
    Node, SIGNING_PASSPHRASE, State, backup_of, befriend, both, confirm_both, connect, history,
    identity_of, node, node_from_backup_in, node_reopened, node_signing, send_first, state, step,
};
use monolith_core::identity::{
    AttemptOutcome, BackupNeeded, Installation, InstallationError, LastBackup, ReadKit,
};
use monolith_core::link::LinkError;
use monolith_identity::v1::{Identity, RecoveryKit};
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::session::Action;
use monolith_storage::StorageError;
use monolith_storage::dir::{CrashOutcome, MemoryDir, VAULT, VAULT_NEW, VaultDir};
use monolith_storage::kits;
use monolith_storage::v1::{RecoveryRecords, Round};
use monolith_storage::vault::{Passphrase, Vault};
use monolith_tor::MockNetwork;
use tokio::sync::Mutex;

/// As in `store.rs`: a test that crashes a write at every step opens the
/// vault twice for every step and every outcome.
const EXHAUSTIVE_TEST_TIMEOUT: Duration = Duration::from_secs(600);

fn run_exhaustive<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            tokio::time::timeout(EXHAUSTIVE_TEST_TIMEOUT, future)
                .await
                .expect("the exhaustive crash test did not end in time")
        })
}

/// The kit the inception of the identity of `seed` commits to, typed.
fn first_kit(seed: u8) -> ReadKit {
    ReadKit::Typed(RecoveryKit::from_secret(history(seed).kit.secret()).unwrap())
}

fn open(dir: &MemoryDir) -> Installation {
    Installation::open(
        Box::new(dir.clone()),
        &Passphrase::new(SIGNING_PASSPHRASE).unwrap(),
    )
    .unwrap()
    .0
}

/// What a new process finds of the profile: the state the crash tests of
/// `store.rs` compare, and the state of a recovery of its identity.
#[derive(Clone, Debug, PartialEq)]
struct Found {
    state: State,
    records: RecoveryRecords,
    pending: Vec<Identity>,
    round: Option<Round>,
    due: bool,
    last_backup: Option<LastBackup>,
    needed: BackupNeeded,
    conflict: bool,
}

fn found(dir: &MemoryDir) -> Found {
    let installation = open(dir);
    let identity = installation.identities()[0].clone();
    // A sheet the identity shows is always the sheet of its head.
    if let Some(sheet) = identity.kit_sheet() {
        assert!(sheet.matches_head(identity.log().head()));
    }
    let mut pending = identity.pending_contacts();
    pending.sort_by_key(|peer| *peer.as_bytes());
    Found {
        state: state(&installation),
        records: identity.recovery_records(),
        pending,
        round: identity.round(),
        due: identity.confirmation_due(),
        last_backup: identity.last_backup(),
        needed: identity.backup_needed(),
        conflict: identity.own_conflict().is_some(),
    }
}

/// `found` with every time set to zero: two runs of the same write are
/// made at different times.
fn untimed(mut found: Found) -> Found {
    let records = &mut found.records;
    if let Some(open) = records.open.as_mut() {
        for sheet in &mut open.sheets.listed {
            sheet.1 = 0;
        }
        for backup in &mut open.backups.listed {
            *backup = 0;
        }
    }
    if let Some(drop) = records.drop.as_mut() {
        drop.time = 0;
        for sheet in &mut drop.sheets.listed {
            sheet.1 = 0;
        }
        for backup in &mut drop.backups.listed {
            *backup = 0;
        }
    }
    if let Some(marks) = records.backup.as_mut() {
        marks.time = 0;
    }
    if let Some(last) = found.last_backup.as_mut() {
        last.time = 0;
    }
    found
}

type Ready<T> = Pin<Box<dyn Future<Output = T>>>;

/// The write `operation` makes on the profile `setup` leaves, stopped at
/// every step under every crash outcome. `prepare` opens the profile in
/// the directory it is given, before the steps are counted; `operation`
/// makes the write with what `prepare` returned, drops it, and returns
/// true if the write succeeded. A run that did not crash must succeed; a
/// run that crashed and is found as before must not have succeeded, and
/// one found otherwise is given to `check`, with the state before and the
/// state the run that did not crash left. Returns those two states.
fn every_step<T, S, P, O, C>(setup: S, prepare: P, operation: O, check: C) -> (Found, Found)
where
    T: 'static,
    S: Fn(MemoryDir) -> Ready<()>,
    P: Fn(MemoryDir) -> Ready<T>,
    O: Fn(T) -> Ready<bool>,
    C: Fn(&Found, &Found, &Found),
{
    run_exhaustive(async {
        let base = MemoryDir::new();
        setup(base.clone()).await;
        let before = found(&base);
        let probe = base.restart(CrashOutcome::ALL[0]);
        let ready = prepare(probe.clone()).await;
        let start = probe.steps();
        assert!(operation(ready).await);
        let total = probe.steps() - start;
        // Durable when it returned, whatever a crash right after keeps.
        let after = found(&probe.restart(CrashOutcome::ALL[0]));
        for outcome in CrashOutcome::ALL {
            assert_eq!(found(&probe.restart(outcome)), after, "{outcome:?}");
        }
        assert_ne!(untimed(before.clone()), untimed(after.clone()));
        assert!(total >= 6, "{total}");
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = base.restart(CrashOutcome::ALL[0]);
                let ready = prepare(dir.clone()).await;
                dir.crash_at(dir.steps() + step_number);
                let succeeded = operation(ready).await;
                assert!(succeeded || dir.crashed(), "step {step_number}");
                let here = found(&dir.restart(outcome));
                if here == before {
                    assert!(!succeeded, "step {step_number} {outcome:?}");
                    continue;
                }
                check(&before, &after, &here);
            }
        }
        (before, after)
    })
}

/// A write that draws nothing from the random source: what is found, if
/// not the state before, is the state after, times aside.
fn as_after(_: &Found, after: &Found, found: &Found) {
    assert_eq!(untimed(found.clone()), untimed(after.clone()));
}

fn opened(dir: MemoryDir) -> Ready<Installation> {
    Box::pin(async move { open(&dir) })
}

/// Alice with Bob and Carol, a copy of her profile, and in `dir` the
/// device restored from it. Returns the network and the two contacts.
async fn restored_in(dir: MemoryDir) -> (MockNetwork, Node, Node) {
    let network = MockNetwork::new();
    let alice = node_signing(&network, 1, 1, 1).await;
    let mut bob = node(&network, 2).await;
    let mut carol = node(&network, 3).await;
    befriend(&alice, &mut bob).await;
    befriend(&alice, &mut carol).await;
    let copy = backup_of(&alice);
    drop(alice);
    drop(node_from_backup_in(&network, 1, &copy, dir).await);
    (network, bob, carol)
}

/// The device of `dir`, recovered with the kit of the inception.
async fn recovered_in(dir: MemoryDir) -> (MockNetwork, Node, Node) {
    let held = restored_in(dir.clone()).await;
    let installation = open(&dir);
    installation.identities()[0]
        .finish_restoring(&first_kit(1))
        .await
        .unwrap();
    held
}

#[test]
fn finishing_a_recovery_on_the_device_is_atomic() {
    // T4: the rotation, its kit, the change switched at once, the pending
    // marks and the record of the recovery. The new keys, the new kit and
    // the salt are drawn again in each run: a run that crashed and is
    // found after the write holds a rotation of its own, with all that
    // comes with it.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = restored_in(dir).await;
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity.finish_restoring(&first_kit(1)).await.is_ok()
            })
        },
        |before, after, found| {
            let (was, now) = (&before.state.identities[0], &found.state.identities[0]);
            assert!(!now.restoring);
            assert_eq!(now.log.count(), was.log.count() + 1);
            let digests = |log: &monolith_identity::v1::KeyLog| {
                log.events()
                    .iter()
                    .map(|event| event.digest())
                    .collect::<Vec<_>>()
            };
            assert!(digests(&now.log).starts_with(&digests(&was.log)));
            assert_eq!(now.change, after.state.identities[0].change);
            assert_eq!(now.known, was.known);
            assert_eq!(now.request_mode, was.request_mode);
            assert_eq!(now.invitations, was.invitations);
            assert_eq!(found.pending, after.pending);
            assert_eq!(found.round, Some(Round::NotBegun));
            assert!(found.due);
            let (open, expected) = (
                found.records.open.as_ref().unwrap(),
                after.records.open.as_ref().unwrap(),
            );
            assert!(!open.shown);
            assert_eq!(open.backup, expected.backup);
            assert_eq!(open.rotated_from, expected.rotated_from);
            assert!(open.removed.is_empty());
            assert_eq!(open.sheets.listed.len(), 1);
            assert_eq!(open.sheets.listed[0].0, expected.sheets.listed[0].0);
            assert!(open.backups.listed.is_empty());
            assert!(found.records.drop.is_none());
            assert!(found.records.summary.is_none());
        },
    );
    assert!(before.state.identities[0].restoring);
    assert!(before.records.open.is_none());
    assert_eq!(after.pending.len(), 2);
}

#[test]
fn confirming_a_recovery_is_atomic() {
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir).await;
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity.confirm_recovery().await.is_ok()
            })
        },
        as_after,
    );
    assert!(before.due);
    assert!(!after.due);
    assert!(after.records.open.unwrap().shown);
}

#[test]
fn removing_a_pending_contact_while_another_waits_is_atomic() {
    // D: the record goes and the digest of its identity is kept, in one
    // write.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir).await;
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity.delete(&identity_of(3)).await.is_ok()
            })
        },
        as_after,
    );
    assert_eq!(before.pending.len(), 2);
    assert_eq!(after.pending, vec![identity_of(2)]);
    assert_eq!(after.records.open.unwrap().removed.len(), 1);
}

#[test]
fn removing_the_last_pending_contact_is_atomic() {
    // T8 in the write of the deletion: the record of the recovery, its
    // salt and its digests go with the last pending contact.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir.clone()).await;
                let installation = open(&dir);
                installation.identities()[0]
                    .delete(&identity_of(3))
                    .await
                    .unwrap();
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity.delete(&identity_of(2)).await.is_ok()
            })
        },
        as_after,
    );
    assert!(before.records.open.is_some());
    assert!(after.records.open.is_none());
    assert!(after.pending.is_empty());
    assert!(after.records.summary.is_some());
}

#[test]
fn ending_the_wait_is_atomic() {
    // T9: the change ends, the record of the recovery goes, the summary
    // stays, and a backup is asked for, in one write.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir).await;
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                let Some(change) = identity.change_id() else {
                    return false;
                };
                identity.finish_change(change, true).await == Ok(true)
            })
        },
        as_after,
    );
    assert_eq!(before.pending.len(), 2);
    assert!(after.pending.is_empty());
    assert!(after.records.open.is_none());
    assert!(after.records.summary.is_some());
    assert_eq!(after.needed, BackupNeeded::Asked);
}

#[test]
fn the_end_of_the_first_round_is_atomic() {
    // The attempts are counted in memory, since a start begins the round
    // again; the one that ends the round writes its end.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir.clone()).await;
                let installation = open(&dir);
                let identity = installation.identities()[0].clone();
                assert!(identity.begin_round().await.unwrap());
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity
                    .count_attempt(&identity_of(2), AttemptOutcome::NoAnswer)
                    .await
                    .is_ok()
                    && identity
                        .count_attempt(&identity_of(3), AttemptOutcome::Refused)
                        .await
                        .is_ok()
            })
        },
        as_after,
    );
    assert_eq!(before.round, Some(Round::Begun));
    assert_eq!(after.round, Some(Round::Over));
}

#[test]
fn noting_a_backup_saved_is_atomic() {
    // The marks of the last backup and the list of the backups saved since
    // the restore, in one write.
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let _ = recovered_in(dir).await;
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                let Ok(note) = identity.before_backup().await else {
                    return false;
                };
                identity.note_backup(note).await.is_ok()
            })
        },
        as_after,
    );
    assert!(before.last_backup.is_none());
    assert!(after.last_backup.is_some());
    assert_eq!(after.records.open.unwrap().backups.listed.len(), 1);
}

/// Alice with Bob and Carol, a copy of her profile from before she
/// rotates and tells Bob, and in `dir` the device restored from the copy,
/// which finishes offline with the kit the lost device used, and begins
/// its first round. Returns the network and Bob, who holds the later
/// event.
async fn used_kit_in(dir: MemoryDir) -> (MockNetwork, Node) {
    let network = MockNetwork::new();
    let alice = node_signing(&network, 1, 1, 1).await;
    let mut bob = node(&network, 2).await;
    let mut carol = node(&network, 3).await;
    befriend(&alice, &mut bob).await;
    befriend(&alice, &mut carol).await;
    let copy = backup_of(&alice);
    alice.identity.rotate(&first_kit(1)).await.unwrap();
    let (at_alice, at_bob) = connect(&alice, &mut bob).await;
    drop((at_alice.unwrap(), at_bob.unwrap()));
    drop(alice);
    let device = node_from_backup_in(&network, 1, &copy, dir).await;
    device
        .identity
        .finish_restoring(&first_kit(1))
        .await
        .unwrap();
    assert!(device.identity.begin_round().await.unwrap());
    drop(device);
    (network, bob)
}

/// The device dials Bob with the backup's credential; Bob holds more of
/// its log, sends the pages that follow and closes. The device takes
/// them. Returns true if every page it took is durable: a change is made
/// in memory first and counts only once it is (`persist.rs`, S31).
async fn checked(device: &Node, bob: &mut Node) -> bool {
    let (at_device, _at_bob) = connect(device, bob).await;
    let Ok(mut at_device) = at_device else {
        return false;
    };
    let mut durable = true;
    while let Ok(received) = at_device.link.receive().await {
        durable &= device.identity.apply(&received).await.is_ok();
    }
    durable
}

#[test]
fn undoing_a_recovery_is_atomic() {
    // T6a: the events, keys, kit and change made since the restore go,
    // the identity restores again from the longer log Bob showed, and the
    // record of the drop is kept. Bob is the same in every run: a check
    // changes nothing he holds.
    let shared: Rc<Mutex<Option<(MockNetwork, Node)>>> = Rc::new(Mutex::new(None));
    let (setup_shared, prepare_shared) = (shared.clone(), shared.clone());
    let (before, after) = every_step(
        move |dir| {
            let shared = setup_shared.clone();
            Box::pin(async move {
                let held = used_kit_in(dir).await;
                *shared.lock().await = Some(held);
            })
        },
        move |dir| {
            let shared = prepare_shared.clone();
            Box::pin(async move {
                let network = shared.lock().await.as_ref().unwrap().0.clone();
                node_reopened(&network, 1, dir).await
            })
        },
        move |device: Node| {
            let shared = shared.clone();
            Box::pin(async move {
                let mut guard = shared.lock().await;
                let (_, bob) = guard.as_mut().unwrap();
                checked(&device, bob).await
                    && device.identity.is_restoring()
                    && device.identity.recovery_records().drop.is_some()
            })
        },
        as_after,
    );
    assert!(!before.state.identities[0].restoring);
    assert!(before.records.open.is_some());
    assert!(after.state.identities[0].restoring);
    assert!(after.records.open.is_none());
    assert!(after.records.drop.is_some());
}

#[test]
fn dismissing_the_notice_of_a_drop_is_atomic() {
    let (before, after) = every_step(
        |dir| {
            Box::pin(async move {
                let (network, mut bob) = used_kit_in(dir.clone()).await;
                let device = node_reopened(&network, 1, dir).await;
                assert!(checked(&device, &mut bob).await);
                assert!(device.identity.recovery_records().drop.is_some());
            })
        },
        opened,
        |installation| {
            Box::pin(async move {
                let identity = installation.identities()[0].clone();
                identity.dismiss_drop().await.is_ok()
            })
        },
        as_after,
    );
    assert!(before.records.drop.is_some());
    assert!(after.records.drop.is_none());
}

#[test]
fn a_show_returns_its_update_only_once_shown_is_durable() {
    // Criterion 5 (`docs/STAGE4_1_RECOVERY.md` section 15): `shown` is
    // durable before the update of a show can leave. The show of Carol,
    // after the first round, stopped at every step of its write under
    // every crash outcome: whenever the device got the update to send, a
    // new process finds `shown`.
    run_exhaustive(async {
        let base = MemoryDir::new();
        let (network, bob, mut carol) = recovered_in(base.clone()).await;
        {
            let installation = open(&base);
            let identity = installation.identities()[0].clone();
            assert!(identity.begin_round().await.unwrap());
            for peer in [bob.id(), carol.id()] {
                identity
                    .count_attempt(&peer, AttemptOutcome::NoAnswer)
                    .await
                    .unwrap();
            }
            assert_eq!(identity.round(), Some(Round::Over));
        }
        let shown_in = |dir: &MemoryDir| {
            open(dir).identities()[0]
                .recovery_records()
                .open
                .unwrap()
                .shown
        };
        assert!(!shown_in(&base));
        let probe = base.restart(CrashOutcome::ALL[0]);
        let device = node_reopened(&network, 1, probe.clone()).await;
        let (a_link, b_link) = confirm_both(&device, &mut carol).await;
        let start = probe.steps();
        let update = device.identity.begin_show(a_link.session_ref()).await;
        assert!(update.unwrap().is_some());
        let total = probe.steps() - start;
        drop((a_link, b_link, device));
        for outcome in CrashOutcome::ALL {
            assert!(shown_in(&probe.restart(outcome)), "{outcome:?}");
        }
        assert!(total >= 6, "{total}");
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = base.restart(CrashOutcome::ALL[0]);
                let device = node_reopened(&network, 1, dir.clone()).await;
                let (a_link, b_link) = confirm_both(&device, &mut carol).await;
                dir.crash_at(dir.steps() + step_number);
                let update = device.identity.begin_show(a_link.session_ref()).await;
                drop((a_link, b_link, device));
                match update {
                    Ok(Some(_)) => {
                        assert!(shown_in(&dir.restart(outcome)), "step {step_number}");
                    }
                    Ok(None) => panic!("the show was due"),
                    Err(_) => assert!(dir.crashed(), "step {step_number}"),
                }
            }
        }
    });
}

#[test]
fn adding_again_a_contact_removed_while_another_waits_is_atomic() {
    // R: the record, its mark and the removal of its digest, in one write.
    let shared: Rc<Mutex<Option<Node>>> = Rc::new(Mutex::new(None));
    let setup_shared = shared.clone();
    let (before, after) = every_step(
        move |dir| {
            let shared = setup_shared.clone();
            Box::pin(async move {
                let (_, _, carol) = recovered_in(dir.clone()).await;
                let installation = open(&dir);
                installation.identities()[0]
                    .delete(&identity_of(3))
                    .await
                    .unwrap();
                *shared.lock().await = Some(carol);
            })
        },
        opened,
        move |installation| {
            let shared = shared.clone();
            Box::pin(async move {
                let card = shared.lock().await.as_ref().unwrap().card();
                let identity = installation.identities()[0].clone();
                identity.import(&card).await.is_ok()
            })
        },
        as_after,
    );
    assert_eq!(before.pending, vec![identity_of(2)]);
    assert_eq!(before.records.open.unwrap().removed.len(), 1);
    assert_eq!(after.pending.len(), 2);
    assert!(after.records.open.unwrap().removed.is_empty());
}

#[test]
fn a_conflict_of_the_identity_with_itself_is_atomic() {
    // T6b: the device confirmed the recovery, so something counts as
    // shown, before Bob's pages show the later event; the conflict is
    // written in one write and the pending contacts stay pending. Bob is
    // the same in every run.
    let shared: Rc<Mutex<Option<(MockNetwork, Node)>>> = Rc::new(Mutex::new(None));
    let (setup_shared, prepare_shared) = (shared.clone(), shared.clone());
    let (before, after) = every_step(
        move |dir| {
            let shared = setup_shared.clone();
            Box::pin(async move {
                let held = used_kit_in(dir.clone()).await;
                open(&dir).identities()[0].confirm_recovery().await.unwrap();
                *shared.lock().await = Some(held);
            })
        },
        move |dir| {
            let shared = prepare_shared.clone();
            Box::pin(async move {
                let network = shared.lock().await.as_ref().unwrap().0.clone();
                node_reopened(&network, 1, dir).await
            })
        },
        move |device: Node| {
            let shared = shared.clone();
            Box::pin(async move {
                let mut guard = shared.lock().await;
                let (_, bob) = guard.as_mut().unwrap();
                checked(&device, bob).await && device.identity.own_conflict().is_some()
            })
        },
        as_after,
    );
    assert!(!before.conflict);
    assert!(after.conflict);
    assert_eq!(after.pending, before.pending);
    assert!(!after.state.identities[0].restoring);
}

/// The device of `dir` recovered with the kit of the inception, its first
/// round over, and Bob shown the new state on his check, as in case 32:
/// the session of the successor never came. Bob holds the rotation and is
/// still pending.
async fn shown_to_bob_in(dir: MemoryDir) -> (MockNetwork, Node) {
    let (network, mut bob, carol) = recovered_in(dir.clone()).await;
    let device = node_reopened(&network, 1, dir).await;
    device.identity.begin_round().await.unwrap();
    for peer in [bob.id(), carol.id()] {
        device
            .identity
            .count_attempt(&peer, AttemptOutcome::NoAnswer)
            .await
            .unwrap();
    }
    let (mut a_link, mut b_link) = confirm_both(&device, &mut bob).await;
    let update = device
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
    drop((a_link, b_link, device));
    (network, bob)
}

#[test]
fn the_end_of_a_show_is_atomic() {
    // T5: once the successor was written on the session of the show, the
    // contact is no longer pending, in one write. Bob holds the rotation
    // from the setup, so every run meets the same: pages that agree, then
    // the session of the show.
    let shared: Rc<Mutex<Option<(MockNetwork, Node)>>> = Rc::new(Mutex::new(None));
    let (setup_shared, prepare_shared) = (shared.clone(), shared.clone());
    let (before, after) = every_step(
        move |dir| {
            let shared = setup_shared.clone();
            Box::pin(async move {
                *shared.lock().await = Some(shown_to_bob_in(dir).await);
            })
        },
        move |dir| {
            let shared = prepare_shared.clone();
            Box::pin(async move {
                let mut guard = shared.lock().await;
                let (network, bob) = guard.as_mut().unwrap();
                let device = node_reopened(network, 1, dir).await;
                let (at_device, at_bob) = connect(&device, bob).await;
                assert!(
                    matches!(at_bob, Err(LinkError::Behind)),
                    "{:?}",
                    at_bob.err()
                );
                let mut at_device = at_device.unwrap();
                while step(&mut at_device.link, &device.identity).await.is_ok() {}
                drop(at_device);
                assert!(device.identity.agreed(&bob.id()));
                let (mut a_link, mut b_link) = confirm_both(&device, bob).await;
                let announcement = device
                    .identity
                    .announcement_for(a_link.session_ref())
                    .expect("the successor is due at the show");
                let sent = a_link.announce(announcement).await.unwrap();
                step(&mut b_link, &bob.identity).await.unwrap();
                (device, sent, a_link, b_link)
            })
        },
        |(device, sent, a_link, b_link)| {
            Box::pin(async move {
                let marked = matches!(device.identity.mark_announced(&sent).await, Ok(true));
                // The whole node, its installation with it, lives until
                // here: an async block that named only its identity would
                // hold only that field, and the installation would close.
                drop((device, a_link, b_link));
                marked
            })
        },
        as_after,
    );
    assert_eq!(before.pending.len(), 2);
    assert_eq!(after.pending, vec![identity_of(3)]);
    assert!(after.records.open.unwrap().shown);
}

/// Bob dials the device and each side reads until the session is
/// confirmed. Returns true if the device confirmed it, every step it took
/// durable; a side that stops drops its link, which ends the other.
async fn confirmed_with(bob: &Node, device: &mut Node) -> bool {
    let (at_bob, at_device) = connect(bob, device).await;
    let (Ok(mut at_bob), Ok(mut at_device)) = (at_bob, at_device) else {
        return false;
    };
    send_first(&mut at_bob, &bob.identity).await;
    send_first(&mut at_device, &device.identity).await;
    let (mut bob_link, mut device_link) = (at_bob.link, at_device.link);
    let (bob_identity, device_identity) = (bob.identity.clone(), device.identity.clone());
    let bob_side = async move {
        while let Ok(received) = step(&mut bob_link, &bob_identity).await {
            if received.actions.contains(&Action::Confirmed) {
                break;
            }
        }
    };
    let device_side = async move {
        let mut durable = true;
        loop {
            // As `step`, but what the device applied counts: a change is
            // made in memory first and holds only once it is durable.
            let Ok(received) = device_link.receive().await else {
                return false;
            };
            let applied = device_identity.apply(&received).await;
            durable &= applied.is_ok();
            for action in &received.actions {
                match action {
                    Action::SendContactAccept => {
                        let _ = device_link.send(&Message::ContactAccept).await;
                    }
                    Action::SendLogPage(from) => {
                        if let Some(log) = device_identity.presented_log(device_link.session_ref())
                        {
                            let _ = device_link.send_log_page(*from, &log).await;
                        }
                    }
                    _ => {}
                }
            }
            if received.actions.contains(&Action::Confirmed) {
                return durable;
            }
            if !durable {
                return false;
            }
        }
    };
    both(bob_side, device_side).await.1
}

#[test]
fn the_end_of_a_mark_on_a_session_of_the_new_keys_is_atomic() {
    // T5b: Bob, pending, was given the card of the new keys and his user
    // confirmed them in the setup. The confirmation of the session he
    // opens to them ends his mark, in the write of that confirmation.
    let shared: Rc<Mutex<Option<(MockNetwork, Node)>>> = Rc::new(Mutex::new(None));
    let (setup_shared, prepare_shared) = (shared.clone(), shared.clone());
    let (before, after) = every_step(
        move |dir| {
            let shared = setup_shared.clone();
            Box::pin(async move {
                let (network, bob, _carol) = recovered_in(dir.clone()).await;
                let mut device = node_reopened(&network, 1, dir).await;
                device.identity.confirm_recovery().await.unwrap();
                let card = device.identity.card_to_show().unwrap();
                bob.identity.import(&card).await.unwrap();
                let _ = connect(&bob, &mut device).await;
                let successor = device.identity.credential();
                bob.identity.confirm_pending(&successor).await.unwrap();
                drop(device);
                *shared.lock().await = Some((network, bob));
            })
        },
        move |dir| {
            let shared = prepare_shared.clone();
            Box::pin(async move {
                let network = shared.lock().await.as_ref().unwrap().0.clone();
                node_reopened(&network, 1, dir).await
            })
        },
        move |mut device: Node| {
            let shared = shared.clone();
            Box::pin(async move {
                let guard = shared.lock().await;
                let (_, bob) = guard.as_ref().unwrap();
                confirmed_with(bob, &mut device).await
                    && device.identity.pending_contacts() == vec![identity_of(3)]
            })
        },
        as_after,
    );
    assert_eq!(before.pending.len(), 2);
    assert_eq!(after.pending, vec![identity_of(3)]);
}

/// What a new process finds in `dir` after a restore stopped by a crash.
#[derive(Debug)]
enum AfterRestore {
    /// The profile, as `found` says.
    Profile(Box<Found>),
    /// No vault at all.
    Nothing,
    /// A `vault.new` alone that does not open: a creation stopped before
    /// its file was complete, which `docs/STORAGE.md` section 3.5 has the
    /// opening report and leave as it is.
    Reported,
}

fn after_restore(dir: &MemoryDir) -> AfterRestore {
    let left = dir.read(VAULT_NEW, u64::MAX).unwrap();
    match Installation::open(
        Box::new(dir.clone()),
        &Passphrase::new(SIGNING_PASSPHRASE).unwrap(),
    ) {
        Ok(_) => AfterRestore::Profile(Box::new(found(dir))),
        Err(InstallationError::Storage(StorageError::NotFound)) => AfterRestore::Nothing,
        Err(InstallationError::Storage(
            StorageError::BadFormat | StorageError::AuthenticationFailed,
        )) => {
            assert!(dir.read(VAULT, u64::MAX).unwrap().is_none());
            assert!(left.is_some());
            assert_eq!(dir.read(VAULT_NEW, u64::MAX).unwrap(), left);
            AfterRestore::Reported
        }
        Err(error) => panic!("the profile does not open: {error}"),
    }
}

#[test]
fn restoring_a_backup_saved_during_a_recovery_is_atomic() {
    // T1b is the restore of a backup (`Installation::restore_backup`, the
    // path of Stage 4), which writes the vault of the new profile as one
    // file. Stopped at every step under every crash outcome, a new process
    // finds no profile, or the profile restored: Restoring at the backup's
    // head, both contacts still pending, the rotation counted as shown. A
    // crash before the file of the new vault was complete can also leave
    // that file alone under the name `vault.new`, which does not open: the
    // opening reports it and leaves it as it is (`docs/STORAGE.md`
    // section 3.5), and no state of the profile is ever found in part.
    run_exhaustive(async {
        let dir = MemoryDir::new();
        let _ = recovered_in(dir.clone()).await;
        let copy = open(&dir).backup().unwrap().unwrap();
        let passphrase = Passphrase::new(SIGNING_PASSPHRASE).unwrap();
        let probe = MemoryDir::new();
        drop(Installation::restore_backup(Box::new(probe.clone()), &copy, &passphrase).unwrap());
        let total = probe.steps();
        let after = found(&probe.restart(CrashOutcome::ALL[0]));
        for outcome in CrashOutcome::ALL {
            assert_eq!(found(&probe.restart(outcome)), after, "{outcome:?}");
        }
        assert!(after.state.identities[0].restoring);
        let mut both = vec![identity_of(2), identity_of(3)];
        both.sort_by_key(|peer| *peer.as_bytes());
        assert_eq!(after.pending, both);
        assert!(after.records.open.as_ref().unwrap().shown);
        assert!(total >= 4, "{total}");
        let (mut restored_profiles, mut reported) = (0, 0);
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = MemoryDir::new();
                dir.crash_at(step_number);
                let restored =
                    Installation::restore_backup(Box::new(dir.clone()), &copy, &passphrase);
                let succeeded = restored.is_ok();
                drop(restored);
                assert!(succeeded || dir.crashed(), "step {step_number}");
                match after_restore(&dir.restart(outcome)) {
                    AfterRestore::Nothing => assert!(!succeeded, "step {step_number} {outcome:?}"),
                    AfterRestore::Reported => {
                        assert!(!succeeded, "step {step_number} {outcome:?}");
                        reported += 1;
                    }
                    AfterRestore::Profile(here) => {
                        assert_eq!(
                            untimed(*here),
                            untimed(after.clone()),
                            "step {step_number} {outcome:?}"
                        );
                        restored_profiles += 1;
                    }
                }
            }
        }
        assert!(restored_profiles > 0);
        assert!(restored_profiles + reported < total * 4);
    });
}

/// What a new process finds of the profile in `dir` once it opened it:
/// the state of `store.rs`, and how many kits the kit file holds then.
fn found_with_kits(dir: &MemoryDir) -> (State, usize) {
    let state = state(&open(dir));
    let copy = dir.restart(CrashOutcome::ALL[0]);
    let (vault, _, _) =
        Vault::open(copy.clone(), &Passphrase::new(SIGNING_PASSPHRASE).unwrap()).unwrap();
    let held = kits::read(&copy, &vault.kit_file_key().unwrap()).unwrap();
    (state, held.len())
}

#[test]
fn deleting_an_identity_during_a_recovery_is_atomic() {
    // The deletion of the identity is the write of Stage 3: the vault
    // first, then the kit file, the message store and the transfer store,
    // and a crash in between leaves the rest to the next opening. Here the
    // identity is recovered on the device with Bob pending, a digest kept
    // for Carol and its new kit waiting in the kit file. Stopped at every
    // step under every crash outcome, a new process finds the identity
    // with all of that, or no identity, no kit and nothing of the recovery.
    run_exhaustive(async {
        let base = MemoryDir::new();
        let _ = recovered_in(base.clone()).await;
        open(&base).identities()[0]
            .delete(&identity_of(3))
            .await
            .unwrap();
        let before = found_with_kits(&base);
        assert_eq!(before.0.identities.len(), 1);
        assert_eq!(before.1, 1);
        assert_eq!(
            open(&base).identities()[0]
                .recovery_records()
                .open
                .unwrap()
                .removed
                .len(),
            1
        );
        let probe = base.restart(CrashOutcome::ALL[0]);
        let installation = open(&probe);
        let start = probe.steps();
        let identity = installation.identities()[0].clone();
        installation.delete_identity(&identity).await.unwrap();
        drop((identity, installation));
        let total = probe.steps() - start;
        let after = found_with_kits(&probe.restart(CrashOutcome::ALL[0]));
        for outcome in CrashOutcome::ALL {
            assert_eq!(
                found_with_kits(&probe.restart(outcome)),
                after,
                "{outcome:?}"
            );
        }
        assert!(after.0.identities.is_empty());
        assert_eq!(after.1, 0);
        assert!(total >= 6, "{total}");
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = base.restart(CrashOutcome::ALL[0]);
                let installation = open(&dir);
                let identity = installation.identities()[0].clone();
                dir.crash_at(dir.steps() + step_number);
                let succeeded = installation.delete_identity(&identity).await.is_ok();
                drop((identity, installation));
                assert!(succeeded || dir.crashed(), "step {step_number}");
                let here = found_with_kits(&dir.restart(outcome));
                if here == before {
                    assert!(!succeeded, "step {step_number} {outcome:?}");
                } else {
                    assert_eq!(here, after, "step {step_number} {outcome:?}");
                }
            }
        }
    });
}
