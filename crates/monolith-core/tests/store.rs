//! The contact store as a durable, serialized authority: restart, crash at
//! every step of a durable transition, and concurrent operations on one
//! contact and on many.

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
use std::sync::Arc;

use common::{IdentityState, State, befriend, confirm_both, run, state, step};
use monolith_core::contacts::{ContactView, ImportOutcome, StoreError};
use monolith_core::identity::{ChangeState, Installation, LocalIdentity, ReadKit};
use monolith_core::link::LinkError;
use monolith_identity::OnionServiceKey;
use monolith_identity::v1::{Identity, RecoveryKit};
use monolith_protocol::contact::RequestMode;
use monolith_protocol::text::DisplayName;
use monolith_protocol::v1::{Card, Ended, RecordKind, VerifiedCredential};
use monolith_storage::dir::{CrashOutcome, MemoryDir, VAULT, VaultDir};
use monolith_storage::vault::{KdfParams, Passphrase};
use monolith_tor::MockNetwork;

/// The bound of one exhaustive crash test, apart from the 120 s of
/// `common::run`. Such a test opens the vault, with its key derived at
/// `KdfParams::FLOOR`, twice for every step of a write and every crash
/// outcome: alone it takes 20 to 70 s, and its wall time grows with
/// whatever else runs. In the verification of Phase 7, with four mutation
/// workers on eight CPUs, each of these tests got a fifth of a core and
/// took 100 to 170 s, so `common::run` stopped tests that were making
/// progress. This bound is a guard well above that measured worst case,
/// not a promise that it holds on any machine; a test that hangs still
/// ends, with its own message.
const EXHAUSTIVE_TEST_TIMEOUT: Duration = Duration::from_secs(600);

/// As `common::run`, with [`EXHAUSTIVE_TEST_TIMEOUT`], for the tests that
/// crash a write at every step.
fn run_exhaustive<F: core::future::Future>(future: F) -> F::Output {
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

fn passphrase() -> Passphrase {
    Passphrase::new("store test passphrase").unwrap()
}

fn create(dir: &MemoryDir) -> Installation {
    Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap()
}

fn open(dir: &MemoryDir) -> Installation {
    Installation::open(Box::new(dir.clone()), &passphrase())
        .unwrap()
        .0
}

/// The endpoint of the transport keys of `key`: each set of keys is
/// published at an endpoint of its own.
fn place(key: u8) -> OnionServiceKey {
    common::place(key.wrapping_add(100))
}

/// The credential of remote identity `seed` for the transport keys of
/// `key` at `epoch`.
fn credential(seed: u8, key: u8, epoch: u64) -> VerifiedCredential {
    common::credential(seed, key, epoch, place(key))
}

/// The card of that credential.
fn card(seed: u8, key: u8, epoch: u64) -> Card {
    Card::for_credential(credential(seed, key, epoch).credential(), None)
}

fn id(seed: u8) -> Identity {
    common::identity_of(seed)
}

/// A node of remote identity `seed` with the keys of `key` at `epoch`
/// dials `node`, holding it as a contact, and the session ends once it is
/// admitted: what the handshake proved stays in `node`'s record.
async fn present(network: &MockNetwork, node: &mut common::Node, seed: u8, key: u8, epoch: u64) {
    let peer = common::node_fixed(
        Installation::ephemeral(),
        network,
        seed,
        key,
        epoch,
        place(key),
    )
    .await;
    peer.identity.import(&node.card()).await.unwrap();
    let (dialed, answered) = common::connect(&peer, node).await;
    drop((dialed.unwrap(), answered.unwrap()));
}

/// An installation in a vault with one identity and some of everything:
/// a requested contact known by its card alone, an accepted one with
/// retired keys, a pending successor and a card that waits for its fetch,
/// a blocked identity, invitations, a request mode, a label. The identity
/// is new, as a user makes one, so that it can change its own keys; the
/// remote identities are the same in every run.
async fn rich(dir: &MemoryDir) -> (Installation, Arc<LocalIdentity>) {
    let network = MockNetwork::new();
    let installation = create(dir);
    let mut node = common::fresh_in(installation.clone(), &network).await;
    let local = node.identity.clone();
    // Contact 11 accepts through a session, the way a contact does.
    let peer = common::node_fixed(Installation::ephemeral(), &network, 11, 11, 1, place(11)).await;
    befriend(&peer, &mut node).await;
    local.import(&card(10, 10, 1)).await.unwrap();
    // Newer keys of 11 that did not come through its active ones: held as
    // the pending successor, which the user confirms. Then newer keys
    // again, pending, and a card of others that waits for its fetch.
    present(&network, &mut node, 11, 12, 2).await;
    local.confirm_pending(&credential(11, 12, 2)).await.unwrap();
    present(&network, &mut node, 11, 13, 5).await;
    let view = local.contact(&id(11)).unwrap();
    let held = view.held.unwrap();
    assert_eq!(
        held.credentials().pending_successor(),
        Some(&credential(11, 13, 5))
    );
    assert!(held.credentials().retired().is_some());
    assert_eq!(
        local.import(&card(11, 14, 6)).await,
        Ok(ImportOutcome::ToFetch)
    );
    local.block(&id(20)).await.unwrap();
    local.set_request_mode(RequestMode::Open).await.unwrap();
    local
        .create_invitation(Some(DisplayName::new("Website").unwrap()))
        .await
        .unwrap();
    local.create_invitation(None).await.unwrap();
    local.set_verified(&id(10), true).await.unwrap();
    (installation, local)
}

#[test]
fn a_restart_reproduces_the_durable_state_exactly() {
    run(async {
        let dir = MemoryDir::new();
        let (installation, local) = rich(&dir).await;
        local.begin_change().await.unwrap();
        let before = state(&installation);
        assert_eq!(before.identities.len(), 1);
        assert_eq!(before.identities[0].known.len(), 3);
        drop(local);
        drop(installation);
        let reopened = open(&dir);
        assert_eq!(state(&reopened), before);
        // And it goes on from there: a change after the restart is durable
        // in turn.
        let local = reopened.identities()[0].clone();
        local.delete(&id(10)).await.unwrap();
        let after = state(&reopened);
        drop(local);
        drop(reopened);
        assert_eq!(state(&open(&dir)), after);
    });
}

#[test]
fn a_restart_on_disk_reproduces_the_durable_state() {
    run(async {
        let path = std::env::temp_dir().join(format!("monolith-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let dir = monolith_storage::dir::DiskDir::open(&path, true).unwrap();
        let installation =
            Installation::create(Box::new(dir), &passphrase(), KdfParams::FLOOR).unwrap();
        let local = installation
            .restore_identity(common::keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        local.import(&card(10, 10, 1)).await.unwrap();
        local.block(&id(20)).await.unwrap();
        let before = state(&installation);
        drop(local);
        // The lock is held while the installation lives.
        assert!(matches!(
            monolith_storage::dir::DiskDir::open(&path, false),
            Err(monolith_storage::StorageError::Locked)
        ));
        drop(installation);
        let dir = monolith_storage::dir::DiskDir::open(&path, false).unwrap();
        let (reopened, _) = Installation::open(Box::new(dir), &passphrase()).unwrap();
        assert_eq!(state(&reopened), before);
        drop(reopened);
        std::fs::remove_dir_all(&path).unwrap();
    });
}

#[test]
fn closing_an_installation_lets_go_of_its_directory_at_once() {
    // A change is durable when it returns. Closing the installation right
    // after it lets go of the vault and of the lock of its directory: the
    // write that made it durable holds nothing of the installation once
    // its outcome is out. That holds by construction (`persist::Job`); a
    // write that kept a reference would show here only when its thread is
    // slow to end, as it was under the load of the whole test binary.
    run(async {
        let path =
            std::env::temp_dir().join(format!("monolith-store-close-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let dir = monolith_storage::dir::DiskDir::open(&path, true).unwrap();
        let installation =
            Installation::create(Box::new(dir), &passphrase(), KdfParams::FLOOR).unwrap();
        installation
            .restore_identity(common::keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        drop(installation);
        for round in 0..20 {
            let dir = monolith_storage::dir::DiskDir::open(&path, false)
                .unwrap_or_else(|error| panic!("round {round}: {error:?}"));
            let (installation, _) = Installation::open(Box::new(dir), &passphrase()).unwrap();
            let local = installation.identities()[0].clone();
            let mode = if round % 2 == 0 {
                RequestMode::Open
            } else {
                RequestMode::Invitation
            };
            local.set_request_mode(mode).await.unwrap();
            drop(local);
            drop(installation);
        }
        std::fs::remove_dir_all(&path).unwrap();
    });
}

/// One durable transition, stopped at every step of its vault write under
/// every crash outcome. A new process must find the state before or the
/// state after, and nothing else.
fn crash_everywhere<S, O>(setup: S, operation: O)
where
    S: Fn(MemoryDir) -> std::pin::Pin<Box<dyn core::future::Future<Output = ()>>>,
    O: Fn(Installation) -> std::pin::Pin<Box<dyn core::future::Future<Output = bool>>>,
{
    run_exhaustive(async {
        // The states before and after, and how many steps the write takes.
        let base = MemoryDir::new();
        setup(base.clone()).await;
        let before = state(&open(&base));
        let probe = base.restart(CrashOutcome::ALL[0]);
        let installation = open(&probe);
        let start = probe.steps();
        assert!(operation(installation.clone()).await);
        let total = probe.steps() - start;
        let after = state(&installation);
        assert_ne!(before, after);
        drop(installation);
        assert!(total >= 6, "{total}");
        for step in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = base.restart(CrashOutcome::ALL[0]);
                let installation = open(&dir);
                dir.crash_at(dir.steps() + step);
                let succeeded = operation(installation.clone()).await;
                // What this run would have made durable. The same as the
                // state after the operation in the first run, but for
                // values drawn from the random source, such as a new key or
                // a capability.
                let after_here = state(&installation);
                // A run whose write failed shows nothing it could not make
                // durable: a capability or a successor card, which differ
                // from the first run's anyway, and a new identity, which
                // the run then does not show at all; its state is checked
                // unless it adds one.
                if succeeded || before.identities.len() >= after.identities.len() {
                    assert_eq!(
                        after_here == after,
                        !draws_randomness(&before, &after),
                        "{step}"
                    );
                }
                drop(installation);
                let found = state(&open(&dir.restart(outcome)));
                if succeeded {
                    assert_eq!(found, after_here, "step {step} {outcome:?}");
                } else {
                    // A capability whose write failed is handed out
                    // nowhere, so the state this run shows does not have
                    // it; the vault may, as the operation made it.
                    assert!(
                        found == before
                            || found == after_here
                            || (one_more_invitation(&before, &after)
                                && one_more_invitation(&before, &found))
                            || (successor_begun(&before, &after)
                                && successor_shown(&after_here, &found))
                            || (!draws_randomness(&before, &after) && found == after),
                        "step {step} {outcome:?}"
                    );
                }
                // Never a lower epoch, never a retired key active again.
                for (identity_before, identity_found) in
                    before.identities.iter().zip(&found.identities)
                {
                    for (remote, view) in &identity_found.known {
                        let Some(held) = &view.held else {
                            continue;
                        };
                        let held = held.credentials();
                        if let Some((_, old)) =
                            identity_before.known.iter().find(|(r, _)| r == remote)
                        {
                            if let Some(old_held) = &old.held {
                                let old_held = old_held.credentials();
                                assert!(
                                    held.active().card().epoch()
                                        >= old_held.active().card().epoch()
                                );
                                if let Some(retired) = old_held.retired() {
                                    assert_ne!(held.active().transport_commitment(), retired);
                                }
                            }
                        }
                    }
                }
            }
        }
    });
}

/// True if the operation that turned `before` into `after` drew from the
/// random source: new transport keys or an invitation capability.
fn draws_randomness(before: &State, after: &State) -> bool {
    before
        .identities
        .iter()
        .zip(&after.identities)
        .any(|(b, a)| b.successor != a.successor || b.invitations.len() < a.invitations.len())
}

/// True if `after` is `before` with one more invitation, whatever its
/// capability, and nothing else changed.
fn one_more_invitation(before: &State, after: &State) -> bool {
    if before.identities.len() != after.identities.len() {
        return false;
    }
    let mut added = 0;
    for (b, a) in before.identities.iter().zip(&after.identities) {
        let mut a = a.clone();
        if a.invitations.len() == b.invitations.len() + 1 {
            let Some(extra) = a
                .invitations
                .iter()
                .position(|held| !b.invitations.contains(held))
            else {
                return false;
            };
            a.invitations.remove(extra);
            added += 1;
        }
        if a != *b {
            return false;
        }
    }
    added == 1
}

/// True if the operation that turned `before` into `after` began a change
/// of transport keys.
fn successor_begun(before: &State, after: &State) -> bool {
    before
        .identities
        .iter()
        .zip(&after.identities)
        .any(|(b, a)| b.successor.is_none() && a.successor.is_some())
}

/// True if `found` is `shown` with the successor credential of a change
/// that `shown` has begun but does not show, as it is not durable there.
fn successor_shown(shown: &State, found: &State) -> bool {
    shown.identities.len() == found.identities.len()
        && shown
            .identities
            .iter()
            .zip(&found.identities)
            .all(|(s, f)| {
                let mut f = f.clone();
                if s.successor.is_none() && s.change != ChangeState::None {
                    f.successor = None;
                }
                f == *s
            })
}

fn setup_rich(dir: MemoryDir) -> std::pin::Pin<Box<dyn core::future::Future<Output = ()>>> {
    Box::pin(async move {
        let _ = rich(&dir).await;
    })
}

fn first(installation: &Installation) -> Arc<LocalIdentity> {
    installation.identities()[0].clone()
}

#[test]
fn creating_a_contact_is_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move { first(&installation).import(&card(30, 30, 1)).await.is_ok() })
    });
}

#[test]
fn updating_a_card_is_atomic() {
    // Contact 10 is known by its card alone: a newer card of the same keys
    // takes its place, to be fetched.
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move {
            first(&installation).import(&card(10, 10, 4)).await == Ok(ImportOutcome::ToFetch)
        })
    });
}

#[test]
fn promoting_a_successor_is_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move {
            first(&installation)
                .confirm_pending(&credential(11, 13, 5))
                .await
                .is_ok()
        })
    });
}

#[test]
fn blocking_is_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move { first(&installation).block(&id(11)).await.is_ok() })
    });
}

#[test]
fn deleting_is_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move { first(&installation).delete(&id(11)).await.is_ok() })
    });
}

#[test]
fn creating_and_revoking_an_invitation_are_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move { first(&installation).create_invitation(None).await.is_ok() })
    });
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move {
            let local = first(&installation);
            let invitation = local.invitations()[0].0;
            local.revoke_invitation(invitation).await.is_ok()
        })
    });
}

#[test]
fn beginning_a_change_of_keys_is_atomic() {
    crash_everywhere(setup_rich, |installation| {
        Box::pin(async move { first(&installation).begin_change().await.is_ok() })
    });
}

#[test]
fn creating_an_identity_is_atomic() {
    crash_everywhere(
        |dir| {
            Box::pin(async move {
                let _ = create(&dir);
            })
        },
        |installation| {
            Box::pin(async move {
                installation
                    .restore_identity(common::keys(5, 5, 1, place(5)), None)
                    .await
                    .is_ok()
            })
        },
    );
}

#[test]
fn an_announced_successor_is_atomic() {
    // The EndpointUpdate arrives on a real session, and the write of what
    // it changes is stopped at every step. The history before it is built
    // again for every stop. Bob is a new identity, as a user makes one, so
    // that he can change his keys: he is another identity in every run,
    // and so is what Alice holds of him.
    async fn up_to_the_announcement(
        network: &MockNetwork,
        base: &MemoryDir,
    ) -> (
        common::Node,
        common::Node,
        monolith_core::link::Link<tokio::io::DuplexStream>,
        monolith_core::link::Link<tokio::io::DuplexStream>,
    ) {
        let mut alice =
            common::node_fixed(create(base), network, 1, 1, 1, common::fixed_endpoint(1)).await;
        let bob = common::fresh_node(network).await;
        befriend(&bob, &mut alice).await;
        bob.identity.begin_change().await.unwrap();
        let (bob_link, alice_link) = confirm_both(&bob, &mut alice).await;
        (alice, bob, alice_link, bob_link)
    }
    async fn announce(
        bob: &common::Node,
        bob_link: &mut monolith_core::link::Link<tokio::io::DuplexStream>,
    ) {
        let announcement = bob
            .identity
            .announcement_for(bob_link.session_ref())
            .expect("an announcement is due");
        bob_link.announce(announcement).await.unwrap();
    }
    run_exhaustive(async {
        let network = MockNetwork::new();
        let base = MemoryDir::new();
        let (alice, bob, mut alice_link, mut bob_link) =
            up_to_the_announcement(&network, &base).await;
        let before = state(&alice.installation);
        let start = base.steps();
        announce(&bob, &mut bob_link).await;
        step(&mut alice_link, &alice.identity).await.unwrap();
        let total = base.steps() - start;
        assert!(total >= 6, "{total}");
        assert_ne!(before, state(&alice.installation));
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let network = MockNetwork::new();
                let dir = MemoryDir::new();
                let (alice, bob, mut alice_link, mut bob_link) =
                    up_to_the_announcement(&network, &dir).await;
                let before = state(&alice.installation);
                dir.crash_at(dir.steps() + step_number);
                announce(&bob, &mut bob_link).await;
                let received = alice_link.receive().await.unwrap();
                let applied = alice.identity.apply(&received).await;
                let after_here = state(&alice.installation);
                assert_ne!(after_here, before);
                let found = state(&open(&dir.restart(outcome)));
                if applied.is_ok() {
                    assert_eq!(found, after_here, "step {step_number} {outcome:?}");
                } else {
                    assert!(
                        found == before || found == after_here,
                        "step {step_number} {outcome:?}"
                    );
                }
            }
        }
    });
}

/// The kit the inception of the identity of `seed` commits to, typed.
fn kit_of(seed: u8) -> ReadKit {
    ReadKit::Typed(RecoveryKit::from_secret(common::history(seed).kit.secret()).unwrap())
}

/// The sheet of the kit the first identity of `installation` shows.
fn shown_kit(identity: &LocalIdentity) -> Option<ReadKit> {
    identity.kit_sheet().map(ReadKit::Sheet)
}

/// A change of the local identity's own log, stopped at every step of its
/// writes under every crash outcome (S31). A new process finds the log
/// before it and nothing else changed, or the log with the one event the
/// change signed; a kit it shows is the kit of the head it finds. `check`
/// looks at what the event brings with it: the identity, then its state
/// before and as found.
fn an_own_event_is_atomic<O, C>(operation: O, check: C)
where
    O: Fn(Arc<LocalIdentity>) -> std::pin::Pin<Box<dyn core::future::Future<Output = bool>>>,
    C: Fn(&LocalIdentity, &IdentityState, &IdentityState),
{
    run_exhaustive(async {
        let base = MemoryDir::new();
        let _ = rich(&base).await;
        let before = state(&open(&base));
        let probe = base.restart(CrashOutcome::ALL[0]);
        let installation = open(&probe);
        let start = probe.steps();
        assert!(operation(first(&installation)).await);
        let total = probe.steps() - start;
        drop(installation);
        assert!(total >= 6, "{total}");
        let digests = |log: &monolith_identity::v1::KeyLog| {
            log.events()
                .iter()
                .map(|event| event.digest())
                .collect::<Vec<_>>()
        };
        for step in 1..=total {
            for outcome in CrashOutcome::ALL {
                let dir = base.restart(CrashOutcome::ALL[0]);
                let installation = open(&dir);
                dir.crash_at(dir.steps() + step);
                let succeeded = operation(first(&installation)).await;
                drop(installation);
                let reopened = open(&dir.restart(outcome));
                let found = state(&reopened);
                let identity = first(&reopened);
                let (was, now) = (&before.identities[0], &found.identities[0]);
                if let Some(sheet) = identity.kit_sheet() {
                    assert!(
                        sheet.matches_head(now.log.head()),
                        "step {step} {outcome:?}"
                    );
                }
                if now.log == was.log {
                    assert!(!succeeded, "step {step} {outcome:?}");
                    assert_eq!(found, before, "step {step} {outcome:?}");
                    continue;
                }
                // One event more, signed at the head that was held, and
                // what came with it in the same write.
                let (was_digests, now_digests) = (digests(&was.log), digests(&now.log));
                assert_eq!(now_digests.len(), was_digests.len() + 1);
                assert!(now_digests.starts_with(&was_digests));
                check(&identity, was, now);
                // The rest is as it was. The cards of the invitations name
                // the head, and follow it.
                let labels = |state: &IdentityState| {
                    state
                        .invitations
                        .iter()
                        .map(|(label, _)| label.clone())
                        .collect::<Vec<_>>()
                };
                assert_eq!(labels(now), labels(was));
                let mut rest = now.clone();
                rest.log = was.log.clone();
                rest.card = was.card.clone();
                rest.kit = was.kit;
                rest.invitations = was.invitations.clone();
                assert_eq!(rest, *was, "step {step} {outcome:?}");
            }
        }
    });
}

#[test]
fn rotating_with_the_kit_is_atomic() {
    // Section 16.4, step 2: the event, the authority keys, the credential
    // and the new kit are durable together, the kit first (S80).
    an_own_event_is_atomic(
        |identity| {
            Box::pin(async move {
                let Some(kit) = shown_kit(&identity) else {
                    return false;
                };
                identity.rotate(&kit).await.is_ok()
            })
        },
        |identity, _, now| {
            // The credential is issued again under the new head, and the
            // kit of that head waits for the user.
            assert_eq!(now.card.key_state(), now.log.head().head());
            assert!(!identity.is_abandoned());
            let sheet = identity.kit_sheet().expect("the kit of the new head");
            assert!(sheet.matches_head(identity.log().head()));
        },
    );
}

#[test]
fn a_copy_of_the_vault_holds_no_rotation_keys() {
    // S80: a backup is a copy of the vault file. The kit that waits for the
    // user is in a file of its own, so the identity restored from the copy
    // has no kit and rotates only with the one the user kept.
    run(async {
        let base = MemoryDir::new();
        let (_installation, local) = rich(&base).await;
        let kit = shown_kit(&local).expect("a kit waits for the user");
        let backup = MemoryDir::new();
        backup
            .write_new(VAULT, &base.content(VAULT).unwrap())
            .unwrap();
        assert_eq!(backup.names(), [VAULT]);
        let restored = open(&backup);
        let identity = first(&restored);
        assert_eq!(identity.identity(), local.identity());
        assert_eq!(identity.log().head().head(), local.log().head().head());
        assert!(identity.kit_sheet().is_none());
        identity.rotate(&kit).await.unwrap();
        assert_eq!(identity.log().head().sequence(), 1);
    });
}

#[test]
fn abandoning_is_atomic() {
    // Section 16.4, propagating an abandonment, step 1: the terminal event
    // is durable before it is sent anywhere.
    an_own_event_is_atomic(
        |identity| {
            Box::pin(async move {
                let Some(kit) = shown_kit(&identity) else {
                    return false;
                };
                identity.abandon(&kit).await.is_ok()
            })
        },
        |identity, was, now| {
            // The identity keeps its last credential and signs nothing
            // more.
            assert_eq!(now.card, was.card);
            assert!(identity.is_abandoned());
            assert!(identity.kit_sheet().is_none());
        },
    );
}

#[test]
fn taking_a_rotation_from_the_pages_of_a_dial_is_atomic() {
    // The events a responder takes from the pages of a dial and the
    // credential under the new head are one write (sections 4.7 and 17.2,
    // S31). Bob rotates and dials Alice, and her write is stopped at every
    // step. The history is built again for every stop; Bob's rotation draws
    // new keys each time, so each run is compared with itself.
    async fn rotated(network: &MockNetwork, base: &MemoryDir) -> (common::Node, common::Node) {
        let mut alice =
            common::node_fixed(create(base), network, 1, 1, 1, common::fixed_endpoint(1)).await;
        let bob = common::node_signing(network, 41, 41, 1).await;
        befriend(&bob, &mut alice).await;
        bob.identity.rotate(&kit_of(41)).await.unwrap();
        (alice, bob)
    }
    run_exhaustive(async {
        let network = MockNetwork::new();
        let base = MemoryDir::new();
        let (mut alice, bob) = rotated(&network, &base).await;
        let before = state(&alice.installation);
        let start = base.steps();
        let (_, answered) = common::connect(&bob, &mut alice).await;
        assert!(answered.is_ok());
        let total = base.steps() - start;
        assert!(total >= 6, "{total}");
        let held = alice.identity.contact(&bob.id()).unwrap().held.unwrap();
        assert_eq!(held.log().unwrap().count(), 2);
        assert_ne!(state(&alice.installation), before);
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let network = MockNetwork::new();
                let dir = MemoryDir::new();
                let (mut alice, bob) = rotated(&network, &dir).await;
                let before = state(&alice.installation);
                dir.crash_at(dir.steps() + step_number);
                let (_, answered) = common::connect(&bob, &mut alice).await;
                let after_here = state(&alice.installation);
                let found = state(&open(&dir.restart(outcome)));
                if answered.is_ok() {
                    assert_eq!(found, after_here, "step {step_number} {outcome:?}");
                } else {
                    assert!(
                        found == before || found == after_here,
                        "step {step_number} {outcome:?}"
                    );
                }
            }
        }
    });
}

#[test]
fn taking_an_abandonment_from_a_fetch_is_atomic() {
    // What a fetch verified is one write (section 18.4, S31). Bob abandons
    // his identity: Alice's dial is closed after message 1, and her next
    // dial fetches his log, whose write is stopped at every step.
    async fn abandoned(network: &MockNetwork, base: &MemoryDir) -> (common::Node, common::Node) {
        let mut alice =
            common::node_fixed(create(base), network, 1, 1, 1, common::fixed_endpoint(1)).await;
        let mut bob = common::node_signing(network, 41, 41, 1).await;
        befriend(&bob, &mut alice).await;
        bob.identity.abandon(&kit_of(41)).await.unwrap();
        let (dialed, _) = common::connect(&alice, &mut bob).await;
        assert!(dialed.is_err());
        (alice, bob)
    }
    run_exhaustive(async {
        let network = MockNetwork::new();
        let base = MemoryDir::new();
        let (alice, mut bob) = abandoned(&network, &base).await;
        let before = state(&alice.installation);
        let start = base.steps();
        let (dialed, _) = common::connect(&alice, &mut bob).await;
        assert_eq!(dialed.err(), Some(LinkError::Ended(Ended::Abandoned)));
        let total = base.steps() - start;
        assert!(total >= 6, "{total}");
        assert_ne!(state(&alice.installation), before);
        for step_number in 1..=total {
            for outcome in CrashOutcome::ALL {
                let network = MockNetwork::new();
                let dir = MemoryDir::new();
                let (alice, mut bob) = abandoned(&network, &dir).await;
                let before = state(&alice.installation);
                dir.crash_at(dir.steps() + step_number);
                let (dialed, _) = common::connect(&alice, &mut bob).await;
                let after_here = state(&alice.installation);
                let found = state(&open(&dir.restart(outcome)));
                if dialed.err() == Some(LinkError::Ended(Ended::Abandoned)) {
                    assert_eq!(found, after_here, "step {step_number} {outcome:?}");
                } else {
                    assert!(
                        found == before || found == after_here,
                        "step {step_number} {outcome:?}"
                    );
                }
            }
        }
    });
}

#[test]
fn concurrent_operations_on_one_contact_are_one_of_their_serial_orders() {
    // Four operations on the same remote identity race on a runtime with
    // several threads. Their results and the final state must be those of
    // one of the 24 orders in which they could run one after the other.
    #[derive(Clone, Copy, Debug)]
    enum Op {
        ImportNewKeys,
        Verify,
        Block,
        ImportNewerSameKeys,
    }
    const OPS: [Op; 4] = [
        Op::ImportNewKeys,
        Op::Verify,
        Op::Block,
        Op::ImportNewerSameKeys,
    ];
    type Outcome = (Vec<Result<(), StoreError>>, Option<ContactView>);

    async fn apply(local: &LocalIdentity, op: Op) -> Result<(), StoreError> {
        match op {
            Op::ImportNewKeys => local.import(&card(10, 12, 3)).await.map(|_| ()),
            Op::Verify => local.set_verified(&id(10), true).await,
            Op::Block => local.block(&id(10)).await,
            Op::ImportNewerSameKeys => local.import(&card(10, 10, 2)).await.map(|_| ()),
        }
    }

    async fn fresh() -> (Installation, Arc<LocalIdentity>) {
        let installation = Installation::ephemeral();
        let local = installation
            .restore_identity(common::keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        // An accepted contact: the request was accepted.
        local.import(&card(10, 10, 1)).await.unwrap();
        (installation, local)
    }

    fn normalize(view: Option<ContactView>) -> Option<ContactView> {
        view.map(|mut view| {
            view.sessions = 0;
            view
        })
    }

    // Every serial order.
    let mut serial: Vec<Outcome> = Vec::new();
    let mut orders = Vec::new();
    for a in 0..4 {
        for b in 0..4 {
            for c in 0..4 {
                for d in 0..4 {
                    let order = [a, b, c, d];
                    let mut seen = [false; 4];
                    if order
                        .iter()
                        .all(|index| !std::mem::replace(&mut seen[*index], true))
                    {
                        orders.push(order);
                    }
                }
            }
        }
    }
    assert_eq!(orders.len(), 24);
    run(async {
        for order in &orders {
            let (_installation, local) = fresh().await;
            let mut results = vec![Ok(()); 4];
            for index in order {
                results[*index] = apply(&local, OPS[*index]).await;
            }
            serial.push((results, normalize(local.contact(&id(10)))));
        }
    });

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .build()
        .unwrap();
    for _ in 0..300 {
        let outcome: Outcome = runtime.block_on(async {
            let (_installation, local) = fresh().await;
            let tasks: Vec<_> = OPS
                .iter()
                .map(|op| {
                    let local = local.clone();
                    let op = *op;
                    tokio::spawn(async move { apply(&local, op).await })
                })
                .collect();
            let mut results = Vec::new();
            for task in tasks {
                results.push(task.await.unwrap());
            }
            (results, normalize(local.contact(&id(10))))
        });
        assert!(serial.contains(&outcome), "{outcome:?}");
    }
}

#[test]
fn concurrent_operations_on_different_contacts_lose_nothing() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .build()
        .unwrap();
    runtime.block_on(async {
        let installation = Installation::ephemeral();
        let local = installation
            .restore_identity(common::keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        let tasks: Vec<_> = (30..130_u8)
            .map(|seed| {
                let local = local.clone();
                tokio::spawn(async move {
                    if seed % 3 == 0 {
                        local.block(&id(seed)).await
                    } else {
                        local.import(&card(seed, seed, 1)).await.map(|_| ())
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        for seed in 30..130_u8 {
            let expected = if seed % 3 == 0 {
                RecordKind::Blocked
            } else {
                RecordKind::Requested
            };
            assert_eq!(local.kind(&id(seed)), expected, "{seed}");
        }
        assert_eq!(local.known().len(), 100);
        drop(installation);
    });
}

#[test]
fn a_block_that_races_an_admission_leaves_no_contact_session_standing() {
    // Bob admits Alice's dial while his user blocks her, on several
    // threads. Whichever came first, afterwards no link of Bob's that was
    // admitted as Alice's still stands.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    for _ in 0..40 {
        runtime.block_on(async {
            let network = MockNetwork::new();
            let alice = common::node(&network, 1).await;
            let mut bob = common::node(&network, 2).await;
            befriend(&alice, &mut bob).await;
            let bob_identity = bob.identity.clone();
            let alice_id = *alice.identity.identity();
            let blocking = tokio::spawn(async move {
                tokio::task::yield_now().await;
                bob_identity.block(&alice_id).await.unwrap();
            });
            let (_, answered) = common::connect(&alice, &mut bob).await;
            blocking.await.unwrap();
            assert_eq!(bob.identity.kind(&alice_id), RecordKind::Blocked);
            if let Ok(answered) = answered {
                // Admitted before the block: withdrawn by it. Admitted after:
                // not a contact's at all.
                assert!(answered.link.is_withdrawn() || !answered.admission.standing.is_contact());
            }
            assert_eq!(bob.identity.contact(&alice_id).unwrap().sessions, 0);
        });
    }
}

#[test]
fn identities_restored_or_created_never_share_a_key() {
    run(async {
        let installation = Installation::ephemeral();
        installation
            .restore_identity(common::keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        // The same identity key, another transport key and endpoint.
        assert!(
            installation
                .restore_identity(common::keys(1, 2, 1, place(2)), None)
                .await
                .is_err()
        );
        // Another identity with the same transport key.
        assert!(
            installation
                .restore_identity(common::keys(3, 1, 1, place(3)), None)
                .await
                .is_err()
        );
        // Another identity with the same endpoint.
        assert!(
            installation
                .restore_identity(common::keys(4, 4, 1, place(1)), None)
                .await
                .is_err()
        );
        assert_eq!(installation.identities().len(), 1);
        // Up to the limit, and not beyond.
        for seed in
            10..10 + u8::try_from(monolith_protocol::limits::MAX_LOCAL_IDENTITIES).unwrap() - 1
        {
            installation
                .restore_identity(common::keys(seed, seed, 1, place(seed)), None)
                .await
                .unwrap();
        }
        assert!(
            installation
                .restore_identity(common::keys(50, 50, 1, place(50)), None)
                .await
                .is_err()
        );
    });
}
