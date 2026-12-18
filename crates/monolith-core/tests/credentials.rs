//! Admission against the contact state of the moment, withdrawal of the
//! links whose standing the store revoked, message 3 only for transport
//! keys that may learn the local identity, and the steps of a change of the
//! local transport keys: through the contact store, on the in-memory Tor.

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
    Node, Released, announce, befriend, both, chat, confirm_both, connect, dial_and_answer,
    dial_and_answer_meanwhile, fresh_in, fresh_node, node, node_fixed, node_in, node_signing,
    node_with, request, run, run_paused, send_first, step,
};
use monolith_core::budget::Budgets;
use monolith_core::identity::{ChangeState, Installation};
use monolith_core::link::{Link, LinkError, dial};
use monolith_identity::v1::Identity;
use monolith_protocol::limits::{
    MAX_CONCURRENT_DIALS, MAX_INBOUND_HANDSHAKES, MAX_UNKNOWN_SESSIONS,
};
use monolith_protocol::v1::body::{EndpointUpdate, Message};
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    Admission, Card, CredentialChange, Credentials, Ended, RecordKind, Standing, VerifiedCredential,
};
use monolith_session::v1::MESSAGE2_LEN;
use monolith_storage::dir::{CrashOutcome, MemoryDir};
use monolith_storage::vault::{KdfParams, Passphrase};
use monolith_tor::{MockNetwork, OnionService};
use tokio::io::DuplexStream;

/// A stream that ends after `left` more bytes were written to it: reads
/// find its end, and further writes fail.
struct CutAfterWrite<S> {
    inner: S,
    left: usize,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CutAfterWrite<S> {
    fn poll_read(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        if self.left == 0 {
            return core::task::Poll::Ready(Ok(()));
        }
        core::pin::Pin::new(&mut self.inner).poll_read(cx, buffer)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CutAfterWrite<S> {
    fn poll_write(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
        bytes: &[u8],
    ) -> core::task::Poll<std::io::Result<usize>> {
        if self.left == 0 {
            return core::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()));
        }
        let room = bytes.len().min(self.left);
        let written = core::pin::Pin::new(&mut self.inner).poll_write(cx, &bytes[..room]);
        if let core::task::Poll::Ready(Ok(n)) = written {
            self.left -= n;
        }
        written
    }

    fn poll_flush(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<std::io::Result<()>> {
        core::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn refused(standing: Standing, change: Option<CredentialChange>) -> Option<LinkError> {
    Some(LinkError::Refused(Admission { standing, change }))
}

fn persistent() -> Installation {
    Installation::create(
        Box::new(MemoryDir::new()),
        &Passphrase::new("test passphrase").unwrap(),
        KdfParams::FLOOR,
    )
    .unwrap()
}

/// What `node` holds of the credentials of `peer`.
fn credentials_of(node: &Node, peer: &Identity) -> Credentials {
    node.identity
        .contact(peer)
        .unwrap()
        .held
        .unwrap()
        .credentials()
        .clone()
}

/// The card a node answers with while `credential` is its own.
fn card_of(credential: &VerifiedCredential) -> Card {
    Card::for_credential(credential.credential(), None)
}

/// `node` tells its peer on `link` that its credential is `credential`: an
/// EndpointUpdate with the last events of its log (`docs/PROTOCOL.md`
/// section 8.8).
async fn send_update(link: &mut Link<DuplexStream>, node: &Node, credential: &VerifiedCredential) {
    let update = EndpointUpdate::new(&node.identity.log(), credential.credential()).unwrap();
    link.send(&Message::EndpointUpdate(Box::new(update)))
        .await
        .unwrap();
}

/// What the EndpointUpdate that arrives next on `link` does to the
/// credentials `node` holds of its peer.
async fn take_update(link: &mut Link<DuplexStream>, node: &Node) -> Option<CredentialChange> {
    let received = link.receive().await.unwrap();
    assert!(matches!(received.message, Message::EndpointUpdate(_)));
    let applied = node.identity.apply(&received).await.unwrap();
    applied.announced.and_then(|announced| announced.credential)
}

/// `node` holds `peer`'s log and credential: it imports his card and its
/// first dial fetches them.
async fn fetch_once(node: &Node, peer: &mut Node) {
    node.identity.import(&peer.card()).await.unwrap();
    let (dialed, _) = connect(node, peer).await;
    assert!(dialed.is_ok());
    assert!(
        credentials_of(node, &peer.id())
            .active()
            .credential()
            .is_some()
    );
}

#[test]
fn a_dial_is_admitted_against_the_contact_state_after_the_handshake() {
    // Alice holds Bob with his keys T1 and dials them. Bob's keys T22,
    // which a session from his other device showed her without
    // continuity, wait for her user. While the dial is in progress, before
    // Bob has answered, her user confirms T22: T1 is retired. The
    // responder then proves T1: the session gets no standing from what
    // Alice held when she began, and Bob gets no message 3.
    run(async {
        let network = MockNetwork::new();
        let mut alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let other = node_with(&network, 2, 22, 2).await;
        other.identity.import(&alice.card()).await.unwrap();
        let (_, answered) = connect(&other, &mut alice).await;
        assert_eq!(
            answered.unwrap().admission,
            Admission {
                standing: Standing::PendingSuccessor,
                change: Some(CredentialChange::Pending)
            }
        );
        let successor = other.identity.credential();
        let contact = bob.id();
        let bob_identity = bob.identity.clone();
        let alice_identity = alice.identity.clone();
        let budgets = bob.budgets.clone();
        let service = &mut bob.service;
        let answering = async {
            let stream = service.accept().await.unwrap();
            alice_identity.confirm_pending(&successor).await.unwrap();
            monolith_core::link::answer(stream, &budgets, &bob_identity).await
        };
        let (dialed, answered) = both(
            dial(
                &alice.tor,
                &alice.budgets,
                &alice.identity,
                &contact,
                || true,
            ),
            answering,
        )
        .await;
        assert_eq!(
            dialed.err(),
            refused(Standing::StaleCredential, Some(CredentialChange::Stale))
        );
        // Bob never got message 3.
        assert_eq!(answered.err(), Some(LinkError::Stream));
        let held = credentials_of(&alice, &contact);
        assert_eq!(held.active().credential(), Some(&successor));
    });
}

#[test]
fn a_change_of_keys_withdraws_the_link_of_the_retired_keys() {
    // Alice talks to Bob with T1. She begins a change of her transport keys
    // and announces T2 on that session; Bob authorizes it. Alice switches
    // and dials with T2: Bob's admission promotes it and withdraws the T1
    // link in the same step. A message Alice sent on T1 before is not
    // delivered, and the T1 link ends with a Close.
    run(async {
        let network = MockNetwork::new();
        let alice = node_signing(&network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (alice_end, bob_end) = connect(&alice, &mut bob).await;
        let (mut alice_end, mut bob_end) = (alice_end.unwrap(), bob_end.unwrap());
        send_first(&mut alice_end, &alice.identity).await;
        send_first(&mut bob_end, &bob.identity).await;
        let (mut alice_t1, mut bob_t1) = (alice_end.link, bob_end.link);
        step(&mut bob_t1, &bob.identity).await.unwrap();
        step(&mut alice_t1, &alice.identity).await.unwrap();

        // T2 is announced on the T1 session and authorized.
        let successor = alice.identity.begin_change().await.unwrap();
        let announcement = alice
            .identity
            .announcement_for(alice_t1.session_ref())
            .unwrap();
        assert_eq!(announcement.update().credential(), successor.credential());
        let sent = alice_t1.announce(announcement).await.unwrap();
        assert!(alice.identity.mark_announced(&sent).await.unwrap());
        assert_eq!(
            take_update(&mut bob_t1, &bob).await,
            Some(CredentialChange::Authorized)
        );
        assert_eq!(
            credentials_of(&bob, &alice.id()).authorized_successor(),
            Some(&successor)
        );

        // Two messages that arrive together. Bob takes the first; the
        // second waits in his buffer. A third is still on the stream.
        alice_t1.send(&chat("first")).await.unwrap();
        alice_t1.send(&chat("buffered")).await.unwrap();
        assert_eq!(bob_t1.receive().await.unwrap().message, chat("first"));
        alice_t1.send(&chat("in flight")).await.unwrap();

        // Alice switches to T2, which every accepted contact was sent, and
        // dials Bob with it.
        assert!(
            alice
                .identity
                .switch_change(alice.identity.change_id().unwrap(), false)
                .await
                .unwrap()
        );
        let plan = alice.identity.dial_plan(bob.identity.identity()).unwrap();
        assert_eq!(plan.local_card(), &card_of(&successor));
        let (alice_t2, bob_t2) = connect(&alice, &mut bob).await;
        let (mut alice_t2, mut bob_t2) = (alice_t2.unwrap(), bob_t2.unwrap());
        assert_eq!(bob_t2.admission.change, Some(CredentialChange::Promoted));
        assert_eq!(bob_t2.admission.standing, Standing::Accepted);
        assert!(bob_t1.is_withdrawn());

        // Neither the buffered message nor the one in flight is delivered.
        assert_eq!(bob_t1.receive().await.err(), Some(LinkError::Withdrawn));
        assert_eq!(
            bob_t1.send(&chat("no")).await.err(),
            Some(LinkError::Withdrawn)
        );
        // Alice's T1 link sees an ordinary Close.
        assert_eq!(alice_t1.receive().await.unwrap().message, Message::Close);

        // The T2 session works, and its confirmation tells Alice that Bob
        // promoted the new keys.
        send_first(&mut alice_t2, &alice.identity).await;
        send_first(&mut bob_t2, &bob.identity).await;
        let received = alice_t2.link.receive().await.unwrap();
        let applied = alice.identity.apply(&received).await.unwrap();
        assert!(applied.promoted_successor);
        assert!(
            alice
                .identity
                .finish_change(alice.identity.change_id().unwrap(), false)
                .await
                .unwrap()
        );
        step(&mut bob_t2.link, &bob.identity).await.unwrap();
        alice_t2.link.send(&chat("from T2")).await.unwrap();
        let received = bob_t2.link.receive().await.unwrap();
        assert_eq!(received.message, chat("from T2"));
        assert_eq!(received.actions, vec![Action::Deliver]);

        // A new session with T1, from a device that still holds them, is
        // not a contact session. It is left on the path of a stranger: not
        // kept for withdrawal, not ended early.
        let alice_id = alice.id();
        drop(alice.service);
        let old_alice = node_fixed(
            Installation::ephemeral(),
            &network,
            1,
            1,
            1,
            common::fixed_endpoint(1),
        )
        .await;
        let kept = bob.identity.contact(&alice_id).unwrap().sessions;
        old_alice.identity.import(&bob.card()).await.unwrap();
        let (_, answered) = connect(&old_alice, &mut bob).await;
        let answered = answered.unwrap();
        assert_eq!(
            answered.admission,
            Admission {
                standing: Standing::StaleCredential,
                change: Some(CredentialChange::Stale)
            }
        );
        assert!(!answered.link.is_withdrawn());
        assert_eq!(bob.identity.contact(&alice_id).unwrap().sessions, kept);
    });
}

#[test]
fn a_link_that_waits_for_the_peer_wakes_up_when_it_is_withdrawn() {
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        // Alice's keys T11 at epoch 2, which her other device showed Bob
        // without continuity, wait for his user.
        let other = node_with(&network, 1, 11, 2).await;
        other.identity.import(&bob.card()).await.unwrap();
        let (_, answered) = connect(&other, &mut bob).await;
        assert_eq!(
            answered.unwrap().admission.standing,
            Standing::PendingSuccessor
        );
        let successor = other.identity.credential();
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;

        // Bob's link waits. Meanwhile Bob's user confirms Alice's new keys.
        let identity = bob.identity.clone();
        let promote = async {
            tokio::task::yield_now().await;
            identity.confirm_pending(&successor).await.unwrap();
        };
        let (waited, ()) = both(bob_link.receive(), promote).await;
        assert_eq!(waited.err(), Some(LinkError::Withdrawn));
        let closed = alice_link.receive().await.unwrap();
        assert_eq!(closed.message, Message::Close);
        assert_eq!(closed.actions, vec![Action::Disconnect]);
    });
}

#[test]
fn blocking_or_deleting_a_contact_withdraws_its_open_links() {
    // WP4: a durable transition that leaves a session without standing
    // ends it in the same step, whatever the transition.
    for deleting in [false, true] {
        run(async {
            let network = MockNetwork::new();
            let alice = node(&network, 1).await;
            let mut bob = node(&network, 2).await;
            befriend(&alice, &mut bob).await;
            let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
            alice_link.send(&chat("before")).await.unwrap();
            assert_eq!(bob_link.receive().await.unwrap().message, chat("before"));
            assert_eq!(
                bob.identity
                    .contact(alice.identity.identity())
                    .unwrap()
                    .sessions,
                1
            );
            alice_link.send(&chat("buffered")).await.unwrap();
            if deleting {
                bob.identity
                    .delete(alice.identity.identity())
                    .await
                    .unwrap();
                assert_eq!(
                    bob.identity.kind(alice.identity.identity()),
                    RecordKind::None
                );
            } else {
                bob.identity.block(alice.identity.identity()).await.unwrap();
                assert_eq!(
                    bob.identity.kind(alice.identity.identity()),
                    RecordKind::Blocked
                );
            }
            assert!(bob_link.is_withdrawn());
            assert_eq!(bob_link.receive().await.err(), Some(LinkError::Withdrawn));
            assert_eq!(
                bob_link.send(&chat("no")).await.err(),
                Some(LinkError::Withdrawn)
            );
            // Alice sees an ordinary Close, and her next session with Bob is
            // the one of a stranger.
            assert_eq!(alice_link.receive().await.unwrap().message, Message::Close);
            let (alice_end, bob_end) = connect(&alice, &mut bob).await;
            assert!(alice_end.is_ok());
            let bob_end = bob_end.unwrap();
            assert!(!bob_end.admission.standing.is_contact());
            assert!(bob_end.first.is_empty());
        });
    }
}

#[test]
fn a_withdrawn_link_fails_at_once_every_time() {
    // The contact is blocked before the link was ever polled. Every later
    // call fails at once, the first one writes the Close, and nothing
    // waits for the idle limit.
    run_paused(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (alice_end, bob_end) = connect(&alice, &mut bob).await;
        let (mut alice_end, mut bob_end) = (alice_end.unwrap(), bob_end.unwrap());
        bob.identity.block(alice.identity.identity()).await.unwrap();
        let started = tokio::time::Instant::now();
        assert_eq!(
            bob_end.link.receive().await.err(),
            Some(LinkError::Withdrawn)
        );
        assert_eq!(
            bob_end.link.receive().await.err(),
            Some(LinkError::Withdrawn)
        );
        assert_eq!(
            bob_end.link.send(&chat("x")).await.err(),
            Some(LinkError::Withdrawn)
        );
        bob_end.link.close().await.unwrap();
        assert_eq!(started.elapsed(), core::time::Duration::ZERO);
        assert_eq!(
            alice_end.link.receive().await.unwrap().message,
            Message::Close
        );
    });
}

#[test]
fn a_withdrawal_first_seen_by_send_writes_the_close() {
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        bob.identity
            .delete(alice.identity.identity())
            .await
            .unwrap();
        assert_eq!(
            bob_link.send(&chat("x")).await.err(),
            Some(LinkError::Withdrawn)
        );
        let closed = alice_link.receive().await.unwrap();
        assert_eq!(closed.message, Message::Close);
    });
}

#[test]
fn the_store_forgets_the_links_that_are_gone() {
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (alice_link, bob_link) = confirm_both(&alice, &mut bob).await;
        assert_eq!(
            bob.identity
                .contact(alice.identity.identity())
                .unwrap()
                .sessions,
            1
        );
        drop(bob_link);
        drop(alice_link);
        assert_eq!(
            bob.identity
                .contact(alice.identity.identity())
                .unwrap()
                .sessions,
            0
        );
    });
}

#[test]
fn keys_retired_while_the_admission_is_made_durable_get_no_message_3() {
    // Alice holds Bob's keys T1 active and his announced successor T2, in
    // a vault, and dials T2. The admission promotes T2, a change that the
    // dial makes durable before it writes message 3. While it waits, the
    // user blocks Bob: the session is withdrawn, and message 3 is not
    // written.
    run(async {
        let network = MockNetwork::new();
        let alice = node_in(persistent(), &network, 1, 1, 1).await;
        let mut bob = fresh_node(&network).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let successor = bob.identity.begin_change().await.unwrap();
        let announcement = bob
            .identity
            .announcement_for(bob_link.session_ref())
            .unwrap();
        assert_eq!(announcement.update().credential(), successor.credential());
        let sent = bob_link.announce(announcement).await.unwrap();
        assert!(bob.identity.mark_announced(&sent).await.unwrap());
        assert_eq!(
            take_update(&mut alice_link, &alice).await,
            Some(CredentialChange::Authorized)
        );
        assert!(
            bob.identity
                .switch_change(bob.identity.change_id().unwrap(), false)
                .await
                .unwrap()
        );
        drop((alice_link, bob_link));

        let identity = alice.identity.clone();
        let bob_id = bob.id();
        let blocking = async {
            // Wait until the admission tracked the session, then block.
            loop {
                if identity
                    .contact(&bob_id)
                    .is_some_and(|view| view.sessions > 0)
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            identity.block(&bob_id).await.unwrap();
        };
        let ((dialed, answered), ()) =
            both(dial_and_answer(&alice, &bob_id, &mut bob), blocking).await;
        assert_eq!(dialed.err(), Some(LinkError::Withdrawn));
        // Bob never got message 3.
        assert!(answered.is_err());
        assert_eq!(alice.identity.kind(&bob_id), RecordKind::Blocked);
    });
}

#[test]
fn an_older_credential_of_the_active_keys_still_receives_message_3() {
    // Alice holds Bob's credential of epoch 1 and dials it. While the dial
    // waits for message 2, Bob tells her on another session that he moved:
    // his credential of epoch 2, with the same keys and another endpoint,
    // becomes the active one. The responder proves the active keys under
    // the older credential: it is the contact, and the older credential is
    // not taken back.
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let moved = common::credential(2, 2, 2, common::elsewhere());
        let bob_id = bob.id();
        let telling = async {
            let update = EndpointUpdate::new(&common::history(2).log, moved.credential()).unwrap();
            bob_link
                .send(&Message::EndpointUpdate(Box::new(update)))
                .await
                .unwrap();
            assert_eq!(
                take_update(&mut alice_link, &alice).await,
                Some(CredentialChange::Advanced)
            );
        };
        let (dialed, answered) =
            dial_and_answer_meanwhile(&alice, &bob_id, &mut bob, telling).await;
        let dialed = dialed.unwrap();
        assert_eq!(dialed.admission.standing, Standing::Accepted);
        assert_eq!(dialed.admission.change, Some(CredentialChange::Superseded));
        assert!(answered.is_ok());
        assert_eq!(
            credentials_of(&alice, &bob_id).active().credential(),
            Some(&moved)
        );
    });
}

#[test]
fn only_the_endpoint_the_user_confirmed_is_dialed() {
    // Alice dials Bob only where her user confirmed. Bob's other device,
    // with keys he never announced, gets no stream. Bob then tells her on a
    // session that he moved, with the same keys: his credential there is
    // the active one, and still nothing is dialed, and no stream opened at
    // the new endpoint, until she confirms it.
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let bob_id = bob.id();
        let quiet = core::time::Duration::from_millis(50);
        let mut pending = node_with(&network, 2, 22, 2).await;
        let plan = alice.identity.dial_plan(&bob_id).unwrap();
        assert_eq!(plan.plan.dial, vec![bob.identity.credential()]);
        let (dialed, answered) = dial_and_answer(&alice, &bob_id, &mut bob).await;
        assert!(dialed.is_ok() && answered.is_ok());
        assert!(
            tokio::time::timeout(quiet, pending.service.accept())
                .await
                .is_err()
        );
        // Bob moves to another endpoint with the same keys, and says so.
        let mut moved = node_with(&network, 2, 2, 2).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        send_update(&mut bob_link, &moved, &moved.identity.credential()).await;
        assert_eq!(
            take_update(&mut alice_link, &alice).await,
            Some(CredentialChange::Advanced)
        );
        let plan = alice.identity.dial_plan(&bob_id).unwrap();
        assert!(plan.plan.is_empty());
        let dialed = dial(&alice.tor, &alice.budgets, &alice.identity, &bob_id, || {
            true
        })
        .await;
        assert_eq!(dialed.err(), Some(LinkError::NoEndpoint));
        assert!(
            tokio::time::timeout(quiet, moved.service.accept())
                .await
                .is_err()
        );
        alice
            .identity
            .confirm_dial(&bob_id, &moved.identity.endpoint())
            .await
            .unwrap();
        let (dialed, answered) = dial_and_answer(&alice, &bob_id, &mut moved).await;
        assert!(dialed.is_ok());
        assert!(answered.is_ok());
    });
}

#[test]
fn a_contact_imported_again_during_the_dial_gets_no_message_3() {
    // Bob's keys at epoch 1 with another endpoint: two statements for one
    // epoch. Alice holds Bob and dials him; while the dial waits for
    // message 2 she deletes him and imports a card of the other statement.
    // The record holds a card and no log then: the dial ends, and Bob gets
    // no message 3.
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        fetch_once(&alice, &mut bob).await;
        let other = card_of(&common::credential(2, 2, 1, common::elsewhere()));
        let id = bob.id();
        let (dialed, answered) = dial_and_answer_meanwhile(&alice, &id, &mut bob, async {
            alice.identity.delete(&id).await.unwrap();
            alice.identity.import(&other).await.unwrap();
        })
        .await;
        assert_eq!(dialed.err(), Some(LinkError::Ended(Ended::NotHead)));
        assert_eq!(answered.err(), Some(LinkError::Stream));
    });
}

#[test]
fn a_contact_deleted_or_blocked_during_the_dial_gets_no_message_3() {
    for blocking in [false, true] {
        run(async {
            let network = MockNetwork::new();
            let alice = node(&network, 1).await;
            let mut bob = node(&network, 2).await;
            fetch_once(&alice, &mut bob).await;
            let bob_id = bob.id();
            let alice_identity = alice.identity.clone();
            let bob_identity = bob.identity.clone();
            let budgets = bob.budgets.clone();
            let service = &mut bob.service;
            let answering = async {
                let stream = service.accept().await.unwrap();
                if blocking {
                    alice_identity.block(&bob_id).await.unwrap();
                } else {
                    alice_identity.delete(&bob_id).await.unwrap();
                }
                monolith_core::link::answer(stream, &budgets, &bob_identity).await
            };
            let (dialed, answered) = both(
                dial(&alice.tor, &alice.budgets, &alice.identity, &bob_id, || {
                    true
                }),
                answering,
            )
            .await;
            let standing = if blocking {
                Standing::Blocked
            } else {
                Standing::None
            };
            assert_eq!(dialed.err(), refused(standing, None));
            assert_eq!(answered.err(), Some(LinkError::Stream));
        });
    }
}

/// Alice holds Bob's keys T22 at epoch 2, which his device `bob` answers
/// with, and dials them. While the dial waits for message 2 she deletes
/// Bob, imports the card of his device `old`, of T2 at epoch 1, and reaches
/// it: T2 is active. Returns what the dial got.
async fn dial_keys_that_became_new(alice: &Node, bob: &mut Node, old: &mut Node) -> common::End {
    fetch_once(alice, bob).await;
    let id = bob.id();
    let card = old.card();
    let (dialed, answered) = dial_and_answer_meanwhile(alice, &id, bob, async {
        alice.identity.delete(&id).await.unwrap();
        alice.identity.import(&card).await.unwrap();
        let (reached, _) = connect(alice, old).await;
        assert!(reached.is_ok());
    })
    .await;
    assert_eq!(answered.err(), Some(LinkError::Stream));
    dialed
}

#[test]
fn pending_keys_do_not_receive_message_3() {
    // T22 is then new keys without continuity: they get no message 3, and
    // are held for the user.
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node_with(&network, 2, 22, 2).await;
        let mut old = node(&network, 2).await;
        let dialed = dial_keys_that_became_new(&alice, &mut bob, &mut old).await;
        assert_eq!(
            dialed.err(),
            refused(Standing::PendingSuccessor, Some(CredentialChange::Pending))
        );
        let held = credentials_of(&alice, &bob.id());
        assert_eq!(held.active().credential(), Some(&old.identity.credential()));
        assert_eq!(held.pending_successor(), Some(&bob.identity.credential()));
        assert!(!held.pending_was_imported());
    });
}

#[test]
fn keys_older_than_the_announced_successor_get_nothing() {
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        // Bob announces a successor T22 at epoch 2 on a session of T1, and
        // his machine then answers with it at his endpoint.
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let endpoint = bob.identity.endpoint();
        let older = common::credential(2, 22, 2, endpoint);
        send_update(&mut bob_link, &bob, &older).await;
        assert_eq!(
            take_update(&mut alice_link, &alice).await,
            Some(CredentialChange::Authorized)
        );
        let id = bob.id();
        drop(bob.service);
        let mut answering =
            node_fixed(Installation::ephemeral(), &network, 2, 22, 2, endpoint).await;
        // Alice dials T22. While her dial waits for message 2, Bob
        // announces T33 at epoch 3 on the T1 session: T22 are then keys
        // the identity superseded through its active keys.
        let announced = common::credential(2, 33, 3, endpoint);
        let before = std::cell::RefCell::new(None);
        let (dialed, answered) = dial_and_answer_meanwhile(&alice, &id, &mut answering, async {
            let update =
                EndpointUpdate::new(&common::history(2).log, announced.credential()).unwrap();
            bob_link
                .send(&Message::EndpointUpdate(Box::new(update)))
                .await
                .unwrap();
            assert_eq!(
                take_update(&mut alice_link, &alice).await,
                Some(CredentialChange::Authorized)
            );
            *before.borrow_mut() = Some(credentials_of(&alice, &id));
        })
        .await;
        assert_eq!(
            dialed.err(),
            refused(Standing::StaleCredential, Some(CredentialChange::Stale))
        );
        assert_eq!(answered.err(), Some(LinkError::Stream));
        assert_eq!(Some(credentials_of(&alice, &id)), before.into_inner());
    });
}

#[test]
fn a_promotion_stands_when_message_3_cannot_be_written() {
    // Alice holds Bob's keys T1 active and his announced successor T2, and
    // dials T2. The responder proves T2 in message 2, which promotes it at
    // Alice; then the stream is gone before message 3 is written. The
    // promotion stands: it rests on the proof in message 2 alone.
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = fresh_node(&network).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let successor = bob.identity.begin_change().await.unwrap();
        let announcement = bob
            .identity
            .announcement_for(bob_link.session_ref())
            .unwrap();
        bob_link.announce(announcement).await.unwrap();
        assert_eq!(
            take_update(&mut alice_link, &alice).await,
            Some(CredentialChange::Authorized)
        );
        bob.identity
            .switch_change(bob.identity.change_id().unwrap(), true)
            .await
            .unwrap();
        assert_eq!(bob.card(), card_of(&successor));
        let bob_id = bob.id();
        let bob_identity = bob.identity.clone();
        let bob_budgets = bob.budgets.clone();
        let service = &mut bob.service;
        // Bob answers message 1, and his stream breaks right after message
        // 2: what he reads next is its end, and he lets it go.
        let answering = async {
            let stream = service.accept().await.unwrap();
            let cut = CutAfterWrite {
                inner: stream,
                left: MESSAGE2_LEN,
            };
            assert!(
                monolith_core::link::answer(cut, &bob_budgets, &bob_identity)
                    .await
                    .is_err()
            );
        };
        let (dialed, ()) = both(
            dial(&alice.tor, &alice.budgets, &alice.identity, &bob_id, || {
                true
            }),
            answering,
        )
        .await;
        assert!(dialed.is_err());
        let held = credentials_of(&alice, &bob_id);
        assert_eq!(held.active().credential(), Some(&successor));
        assert!(held.retired().is_some());
    });
}

#[test]
fn a_failed_installation_admits_nobody() {
    // A vault write fails: the installation refuses every admission and
    // every change afterwards, and nothing of the local identity is sent.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation = Installation::create(
            Box::new(dir.clone()),
            &Passphrase::new("test passphrase").unwrap(),
            KdfParams::FLOOR,
        )
        .unwrap();
        let alice = node_in(installation.clone(), &network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        let card = bob.card();
        dir.crash_at(dir.steps() + 1);
        assert!(alice.identity.import(&card).await.is_err());
        assert!(installation.is_failed());
        let (dialed, answered) = dial_and_answer(&alice, card.identity(), &mut bob).await;
        assert!(dialed.is_err());
        assert!(answered.is_err());
        assert!(alice.identity.block(bob.identity.identity()).await.is_err());
    });
}

#[test]
fn a_stranger_request_reaches_the_queue_and_nothing_durable() {
    run(async {
        let network = MockNetwork::new();
        let alice = node(&network, 1).await;
        let mut bob = node(&network, 2).await;
        bob.identity
            .set_request_mode(monolith_protocol::contact::RequestMode::Open)
            .await
            .unwrap();
        alice.identity.import(&bob.card()).await.unwrap();
        let (alice_end, bob_end) = connect(&alice, &mut bob).await;
        let (mut alice_end, mut bob_end) = (alice_end.unwrap(), bob_end.unwrap());
        alice_end
            .link
            .send(&request(&alice.card(), None))
            .await
            .unwrap();
        let received = bob_end.link.receive().await.unwrap();
        let applied = bob.identity.apply(&received).await.unwrap();
        assert_eq!(applied.request, Some(Ok(())));
        assert_eq!(bob.identity.requests().len(), 1);
        assert_eq!(
            bob.identity.kind(alice.identity.identity()),
            RecordKind::None
        );
        // Accepting it makes an accepted contact.
        bob.identity
            .accept_request(common::request_of(&bob.identity, alice.identity.identity()))
            .await
            .unwrap();
        assert_eq!(
            bob.identity.kind(alice.identity.identity()),
            RecordKind::Accepted
        );
    });
}

#[test]
fn a_change_of_keys_switches_and_finishes_only_when_due() {
    // The policy of DESIGN_QUESTIONS.md section 11: the identity answers
    // with the new keys once every accepted contact was sent the successor,
    // and drops the old keys once every accepted contact confirmed a
    // session with the new ones, unless the user says so earlier.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let old_card = alice.card();
        let successor = alice.identity.begin_change().await.unwrap();
        // A second change cannot begin while one is in progress.
        assert!(alice.identity.begin_change().await.is_err());
        // Nobody was sent the successor: no switch, no finish.
        let change = alice.identity.change_id().unwrap();
        assert!(!alice.identity.switch_change(change, false).await.unwrap());
        assert!(!alice.identity.finish_change(change, false).await.unwrap());
        assert_eq!(alice.card(), old_card);
        // Bob only: still not due.
        assert!(announce(&alice, &mut bob).await);
        assert!(!alice.identity.switch_change(change, false).await.unwrap());
        // Bob is dialed with the old keys until the switch.
        let plan = alice.identity.dial_plan(bob.identity.identity()).unwrap();
        assert_eq!(plan.local_card(), &old_card);
        // Carol too: due.
        assert!(announce(&alice, &mut carol).await);
        assert!(alice.identity.switch_change(change, false).await.unwrap());
        assert_eq!(alice.card(), card_of(&successor));
        // Nobody confirmed the new keys yet: the old keys stay.
        assert!(!alice.identity.finish_change(change, false).await.unwrap());
        // The user may end it anyway.
        assert!(alice.identity.finish_change(change, true).await.unwrap());
        assert_eq!(alice.identity.successor(), None);
        assert_eq!(alice.identity.change(), ChangeState::None);
        assert_eq!(alice.card(), card_of(&successor));
    });
}

#[test]
fn the_new_keys_reach_no_peer_before_they_are_durable() {
    // A step of a change of keys is used towards a peer only once its
    // write is done: the successor is announced only once it is in the
    // vault, and the identity answers, dials and hands out its card with
    // the new keys only once the switch is. A crash in between leaves no
    // contact with keys the vault does not hold. (The change as decided is
    // what the local side reports meanwhile.)
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation = Installation::create(
            Box::new(dir.clone()),
            &Passphrase::new("test passphrase").unwrap(),
            KdfParams::FLOOR,
        )
        .unwrap();
        let alice = fresh_in(installation, &network).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, _bob_link) = confirm_both(&alice, &mut bob).await;
        let old_card = alice.card();
        let old_credential = alice.identity.credential();
        let held = || async {
            while !dir.write_held() {
                tokio::time::sleep(core::time::Duration::from_millis(1)).await;
            }
        };

        dir.hold_writes();
        let _released = Released(&dir);
        let identity = alice.identity.clone();
        let begin = tokio::spawn(async move { identity.begin_change().await });
        held().await;
        // Decided, and handed out nowhere: not even as the successor.
        assert_ne!(alice.identity.change(), ChangeState::None);
        assert_eq!(alice.identity.successor(), None);
        assert!(
            alice
                .identity
                .announcement_for(alice_link.session_ref())
                .is_none()
        );
        dir.release_writes();
        let successor = begin.await.unwrap().unwrap();
        let announcement = alice
            .identity
            .announcement_for(alice_link.session_ref())
            .unwrap();
        assert_eq!(announcement.update().credential(), successor.credential());
        let sent = alice_link.announce(announcement).await.unwrap();
        assert!(alice.identity.mark_announced(&sent).await.unwrap());

        dir.hold_writes();
        let identity = alice.identity.clone();
        let switch = tokio::spawn(async move {
            identity
                .switch_change(identity.change_id().unwrap(), false)
                .await
        });
        held().await;
        assert_eq!(alice.card(), old_card);
        assert_eq!(alice.identity.credential(), old_credential);
        let plan = alice.identity.dial_plan(bob.identity.identity()).unwrap();
        assert_eq!(plan.local_card(), &old_card);
        dir.release_writes();
        assert!(switch.await.unwrap().unwrap());
        assert_eq!(alice.card(), card_of(&successor));
        let plan = alice.identity.dial_plan(bob.identity.identity()).unwrap();
        assert_eq!(plan.local_card(), &card_of(&successor));
    });
}

#[test]
fn a_dial_cancelled_while_its_admission_is_made_durable_leaves_no_session() {
    // The admission of Bob is tracked by Alice's store; the dial is then
    // dropped (its deadline, an aborted task) while it waits for a write.
    // The store forgets the session: nothing stays tracked for a link that
    // was never made.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation = Installation::create(
            Box::new(dir.clone()),
            &Passphrase::new("test passphrase").unwrap(),
            KdfParams::FLOOR,
        )
        .unwrap();
        let alice = node_in(installation, &network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        // A write is under way and held: whatever Alice decides now waits.
        dir.hold_writes();
        let _released = Released(&dir);
        let identity = alice.identity.clone();
        let pending = tokio::spawn(async move {
            identity
                .set_request_mode(monolith_protocol::contact::RequestMode::Open)
                .await
        });
        while !dir.write_held() {
            tokio::time::sleep(core::time::Duration::from_millis(1)).await;
        }
        let sessions = |node: &common::Node, peer: &common::Node| {
            node.identity
                .contact(peer.identity.identity())
                .unwrap()
                .sessions
        };
        // The dial runs until Alice's store has admitted Bob, and is then
        // dropped: it waits for the held write, and nothing else.
        let bob_id = *bob.identity.identity();
        {
            let mut dialing = core::pin::pin!(connect(&alice, &mut bob));
            loop {
                let ended = core::future::poll_fn(|cx| {
                    core::task::Poll::Ready(dialing.as_mut().poll(cx).is_ready())
                })
                .await;
                assert!(!ended, "the dial ended while the write was held");
                tokio::time::sleep(core::time::Duration::from_millis(1)).await;
                if alice.identity.contact(&bob_id).unwrap().sessions == 1 {
                    break;
                }
            }
        }
        assert_eq!(sessions(&alice, &bob), 0);
        dir.release_writes();
        pending.await.unwrap().unwrap();
        assert_eq!(sessions(&alice, &bob), 0);
    });
}

#[test]
fn a_failed_write_withdraws_every_session_even_when_nobody_waits() {
    // The task that waited for a write is gone when the write fails. The
    // installation fails closed all the same: the open session of a
    // contact is withdrawn.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation = Installation::create(
            Box::new(dir.clone()),
            &Passphrase::new("test passphrase").unwrap(),
            KdfParams::FLOOR,
        )
        .unwrap();
        let alice = node_in(installation.clone(), &network, 1, 1, 1).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (alice_link, _bob_link) = confirm_both(&alice, &mut bob).await;
        dir.hold_writes();
        let _released = Released(&dir);
        let identity = alice.identity.clone();
        let waiter = tokio::spawn(async move {
            identity
                .set_request_mode(monolith_protocol::contact::RequestMode::Open)
                .await
        });
        while !dir.write_held() {
            tokio::time::sleep(core::time::Duration::from_millis(1)).await;
        }
        waiter.abort();
        assert!(waiter.await.unwrap_err().is_cancelled());
        assert!(!alice_link.is_withdrawn());
        dir.crash_at(dir.steps() + 1);
        dir.release_writes();
        let withdrawn = tokio::time::timeout(core::time::Duration::from_secs(10), async {
            while !alice_link.is_withdrawn() {
                tokio::time::sleep(core::time::Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(withdrawn.is_ok());
        assert!(installation.is_failed());
    });
}

#[test]
fn a_change_ends_only_after_a_durable_switch() {
    // Ending a change makes the new keys the only ones; they are used only
    // once the switch is durable, even when the user forces the end.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation = Installation::create(
            Box::new(dir.clone()),
            &Passphrase::new("test passphrase").unwrap(),
            KdfParams::FLOOR,
        )
        .unwrap();
        let alice = fresh_in(installation, &network).await;
        let old_card = alice.card();
        let successor = alice.identity.begin_change().await.unwrap();
        let change = alice.identity.change_id().unwrap();
        // Not switched: not due, forced or not.
        assert!(!alice.identity.finish_change(change, true).await.unwrap());
        assert_eq!(alice.card(), old_card);

        dir.hold_writes();
        let _released = Released(&dir);
        let identity = alice.identity.clone();
        let switch = tokio::spawn(async move { identity.switch_change(change, true).await });
        while !dir.write_held() {
            tokio::time::sleep(core::time::Duration::from_millis(1)).await;
        }
        // Switched in memory, not yet durable: still not due. (A finish
        // that went ahead would wait for the held write: the deadline ends
        // the test then instead of letting it hang.)
        let finished = tokio::time::timeout(
            core::time::Duration::from_secs(10),
            alice.identity.finish_change(change, true),
        )
        .await;
        assert!(matches!(finished, Ok(Ok(false))), "{finished:?}");
        assert_eq!(alice.card(), old_card);
        dir.release_writes();
        assert!(switch.await.unwrap().unwrap());
        assert!(alice.identity.finish_change(change, true).await.unwrap());
        assert_eq!(alice.card(), card_of(&successor));
    });
}

#[test]
fn what_a_refused_dial_recorded_survives_a_restart() {
    // As in `pending_keys_do_not_receive_message_3`: the new keys are
    // pending, the dial is refused, and the credential is held for the
    // user. That is made durable like any change, though no session uses
    // it.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let passphrase = Passphrase::new("test passphrase").unwrap();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let alice = node_in(installation, &network, 1, 1, 1).await;
        let mut bob = node_with(&network, 2, 22, 2).await;
        let mut old = node(&network, 2).await;
        let dialed = dial_keys_that_became_new(&alice, &mut bob, &mut old).await;
        assert_eq!(
            dialed.err(),
            refused(Standing::PendingSuccessor, Some(CredentialChange::Pending))
        );
        let id = bob.id();
        let pending = |installation: &Installation| {
            installation.identities()[0]
                .contact(&id)
                .unwrap()
                .held
                .unwrap()
                .credentials()
                .pending_successor()
                .cloned()
        };
        let new = bob.identity.credential();
        assert_eq!(pending(&alice.installation), Some(new.clone()));
        let (reopened, _) =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase).unwrap();
        assert_eq!(pending(&reopened), Some(new));
    });
}

/// The active credential `installation` holds of `peer`.
fn active(installation: &Installation, peer: &Identity) -> Option<VerifiedCredential> {
    installation.identities()[0]
        .contact(peer)
        .unwrap()
        .held
        .unwrap()
        .credentials()
        .active()
        .credential()
        .cloned()
}

#[test]
fn what_an_answer_without_a_slot_recorded_survives_a_restart() {
    // Bob holds a card of Alice's keys at epoch 1. She dials him with her
    // credential of epoch 2, the same keys: his admission takes her log and
    // the newer credential, and then finds no slot for a contact session.
    // The link is refused, the newer credential stays, and it is made
    // durable.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let passphrase = Passphrase::new("test passphrase").unwrap();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let alice = node_with(&network, 1, 1, 2).await;
        let mut bob = node_in(installation, &network, 2, 2, 1).await;
        bob.budgets = Budgets::with_limits(MAX_INBOUND_HANDSHAKES, 0, MAX_CONCURRENT_DIALS);
        let first = card_of(&common::credential(1, 1, 1, alice.identity.endpoint()));
        bob.identity.import(&first).await.unwrap();
        alice.identity.import(&bob.card()).await.unwrap();
        let (_, answered) = connect(&alice, &mut bob).await;
        assert_eq!(answered.err(), Some(LinkError::Budget));
        let id = alice.id();
        assert_eq!(
            active(&bob.installation, &id),
            Some(alice.identity.credential())
        );
        let (reopened, _) =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase).unwrap();
        assert_eq!(active(&reopened, &id), Some(alice.identity.credential()));
    });
}

#[test]
fn what_a_dial_without_a_slot_recorded_survives_a_restart() {
    // Alice holds Bob's keys T1 active and his announced successor T2, and
    // dials him once he switched. Her admission promotes T2, and then she
    // has no slot for a contact session: the dial is refused, the
    // promotion stays, and it is made durable.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let passphrase = Passphrase::new("test passphrase").unwrap();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let mut alice = node_in(installation, &network, 1, 1, 1).await;
        let mut bob = fresh_node(&network).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let successor = bob.identity.begin_change().await.unwrap();
        let announcement = bob
            .identity
            .announcement_for(bob_link.session_ref())
            .unwrap();
        bob_link.announce(announcement).await.unwrap();
        assert_eq!(
            take_update(&mut alice_link, &alice).await,
            Some(CredentialChange::Authorized)
        );
        bob.identity
            .switch_change(bob.identity.change_id().unwrap(), true)
            .await
            .unwrap();
        drop((alice_link, bob_link));
        alice.budgets = Budgets::with_limits(MAX_INBOUND_HANDSHAKES, 0, MAX_CONCURRENT_DIALS);
        let (dialed, _) = connect(&alice, &mut bob).await;
        assert_eq!(dialed.err(), Some(LinkError::Budget));
        let id = bob.id();
        assert_eq!(active(&alice.installation, &id), Some(successor.clone()));
        let (reopened, _) =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase).unwrap();
        assert_eq!(active(&reopened, &id), Some(successor));
    });
}

#[test]
fn what_an_answer_without_a_slot_for_strangers_recorded_survives_a_restart() {
    // Bob holds a card of Alice's keys T1. Every slot for strangers is
    // taken, and as many evicted strangers are still draining. Alice dials
    // him with T22, announced to nobody: the keys are pending, so her
    // session is not a contact's and needs a slot for strangers, which
    // there is not. The pending credential stays, and is made durable.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let passphrase = Passphrase::new("test passphrase").unwrap();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let mut bob = node_in(installation, &network, 2, 2, 1).await;
        let mut held = Vec::new();
        for seed in 0..2 * MAX_UNKNOWN_SESSIONS {
            let stranger = node(&network, 40 + u8::try_from(seed).unwrap()).await;
            stranger.identity.import(&bob.card()).await.unwrap();
            let (asking, answering) = connect(&stranger, &mut bob).await;
            held.push((stranger, asking.unwrap(), answering.unwrap()));
        }
        let alice = node_with(&network, 1, 22, 2).await;
        let old = card_of(&common::credential(1, 1, 1, common::elsewhere()));
        bob.identity.import(&old).await.unwrap();
        alice.identity.import(&bob.card()).await.unwrap();
        let (_, answered) = connect(&alice, &mut bob).await;
        assert_eq!(answered.err(), Some(LinkError::Budget));
        let id = alice.id();
        let pending = |installation: &Installation| {
            installation.identities()[0]
                .contact(&id)
                .unwrap()
                .held
                .unwrap()
                .credentials()
                .pending_successor()
                .cloned()
        };
        assert_eq!(
            pending(&bob.installation),
            Some(alice.identity.credential())
        );
        let (reopened, _) =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase).unwrap();
        assert_eq!(pending(&reopened), Some(alice.identity.credential()));
        drop(held);
    });
}

#[test]
fn the_progress_of_one_change_never_counts_for_the_next() {
    // Alice announces the successor of change C1 to Bob, and records that
    // only later, when C1 was ended and C2 begun. Bob never got the
    // successor of C2: C2 must not switch on his account.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, _bob_link) = confirm_both(&alice, &mut bob).await;
        alice.identity.begin_change().await.unwrap();
        let first = alice
            .identity
            .announcement_for(alice_link.session_ref())
            .unwrap();
        let first = alice_link.announce(first).await.unwrap();
        let change = alice.identity.change_id().unwrap();
        assert!(alice.identity.switch_change(change, true).await.unwrap());
        assert!(alice.identity.finish_change(change, true).await.unwrap());
        let second = alice.identity.begin_change().await.unwrap();
        assert_ne!(
            first.announcement().update().credential(),
            second.credential()
        );
        // The late record of what was sent in C1: it is for C1, which is
        // over, and counts for nothing. Bob is the only contact, so the
        // switch would be due on his account alone.
        assert!(!alice.identity.mark_announced(&first).await.unwrap());
        let change = alice.identity.change_id().unwrap();
        assert!(!alice.identity.switch_change(change, false).await.unwrap());
        // Dave becomes a contact on a session of the old keys, which he
        // confirms: that is no confirmation of the new keys.
        let mut dave = node(&network, 4).await;
        befriend(&alice, &mut dave).await;
        let view = alice.identity.contact(dave.identity.identity()).unwrap();
        assert!(!view.successor_promoted);
        assert!(alice.identity.switch_change(change, true).await.unwrap());
        assert!(!alice.identity.finish_change(change, false).await.unwrap());
    });
}

#[test]
fn the_progress_of_a_change_survives_a_restart_with_it_and_no_further() {
    // Bob and Carol were sent the successor of C1, and the vault holds that
    // with C1: after a restart C1 may switch. C1 then ends and C2 begins:
    // after another restart, nothing of C1's progress counts.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let passphrase = Passphrase::new("test passphrase").unwrap();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase, KdfParams::FLOOR).unwrap();
        let alice = fresh_in(installation, &network).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        alice.identity.begin_change().await.unwrap();
        assert!(announce(&alice, &mut bob).await);
        assert!(announce(&alice, &mut carol).await);
        let open = |dir: &MemoryDir| {
            Installation::open(Box::new(dir.clone()), &passphrase)
                .unwrap()
                .0
        };
        let second_run = dir.restart(CrashOutcome::ALL[0]);
        let restarted = open(&second_run);
        let local = restarted.identities()[0].clone();
        assert!(
            local
                .contact(bob.identity.identity())
                .unwrap()
                .successor_announced
        );
        let change = local.change_id().unwrap();
        assert!(local.switch_change(change, false).await.unwrap());
        assert!(local.finish_change(change, true).await.unwrap());
        local.begin_change().await.unwrap();
        drop(local);
        drop(restarted);
        let restarted = open(&second_run.restart(CrashOutcome::ALL[0]));
        let local = restarted.identities()[0].clone();
        assert!(local.change_id().is_some());
        assert!(
            !local
                .contact(bob.identity.identity())
                .unwrap()
                .successor_announced
        );
        assert!(
            !local
                .switch_change(local.change_id().unwrap(), false)
                .await
                .unwrap()
        );
    });
}

#[test]
fn a_late_announcement_counts_only_for_the_contact_it_was_made_to() {
    // Alice announces the successor to Bob on a session of the old keys and
    // records it late. Meanwhile Bob was deleted and became a contact
    // again: a new contact, that never got the successor. The late record
    // counts for nobody, and the switch is not due on its account.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        let (mut alice_link, _bob_link) = confirm_both(&alice, &mut bob).await;
        alice.identity.begin_change().await.unwrap();
        let announcement = alice
            .identity
            .announcement_for(alice_link.session_ref())
            .unwrap();
        let announcement = alice_link.announce(announcement).await.unwrap();
        alice
            .identity
            .delete(bob.identity.identity())
            .await
            .unwrap();
        befriend(&alice, &mut bob).await;
        assert!(!alice.identity.mark_announced(&announcement).await.unwrap());
        assert!(
            !alice
                .identity
                .contact(bob.identity.identity())
                .unwrap()
                .successor_announced
        );
        assert!(
            !alice
                .identity
                .switch_change(alice.identity.change_id().unwrap(), false)
                .await
                .unwrap()
        );
    });
}

#[test]
fn an_announcement_is_sent_only_on_its_own_session() {
    // Alice changes her keys and holds Bob and Carol. Her announcement for
    // Bob is not sent on her session with Carol, and Carol gets nothing;
    // on Bob's session it is sent, and only that counts.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        let mut carol = node(&network, 3).await;
        befriend(&alice, &mut bob).await;
        befriend(&alice, &mut carol).await;
        let (mut with_bob, mut bob_link) = confirm_both(&alice, &mut bob).await;
        let (mut with_carol, mut carol_link) = confirm_both(&alice, &mut carol).await;
        let successor = alice.identity.begin_change().await.unwrap();
        let of_bob = alice
            .identity
            .announcement_for(with_bob.session_ref())
            .unwrap();
        assert_eq!(
            with_carol.announce(of_bob.clone()).await.err(),
            Some(LinkError::OtherSession)
        );
        assert!(
            tokio::time::timeout(core::time::Duration::from_millis(50), carol_link.receive())
                .await
                .is_err()
        );
        let sent = with_bob.announce(of_bob).await.unwrap();
        assert!(alice.identity.mark_announced(&sent).await.unwrap());
        let received = bob_link.receive().await.unwrap();
        match &received.message {
            Message::EndpointUpdate(update) => {
                assert_eq!(update.credential(), successor.credential());
            }
            other => panic!("{other:?}"),
        }
    });
}

/// What happens to Bob, or to the session Alice announced on, between the
/// announcement and its late completion.
#[derive(Clone, Copy, Debug)]
enum Meanwhile {
    /// Deleted, and his card imported again: a requested contact anew.
    ImportedAgain,
    /// Blocked.
    Blocked,
    /// He changed his own keys, and Alice promoted them: the session Alice
    /// announced on was withdrawn.
    Promoted,
    /// Deleted, and a contact again with other transport keys.
    OtherKeys,
    /// Deleted and a contact again, and Alice's change ended and another
    /// began.
    NextChange,
}

#[test]
fn a_late_announcement_counts_for_nothing_once_its_contact_or_session_changed() {
    for meanwhile in [
        Meanwhile::ImportedAgain,
        Meanwhile::Blocked,
        Meanwhile::Promoted,
        Meanwhile::OtherKeys,
        Meanwhile::NextChange,
    ] {
        run(async {
            let network = MockNetwork::new();
            let mut alice = fresh_node(&network).await;
            let mut bob = node_signing(&network, 2, 2, 1).await;
            befriend(&alice, &mut bob).await;
            let (mut alice_link, mut bob_link) = confirm_both(&alice, &mut bob).await;
            alice.identity.begin_change().await.unwrap();
            let announcement = alice
                .identity
                .announcement_for(alice_link.session_ref())
                .unwrap();
            let announcement = alice_link.announce(announcement).await.unwrap();
            let bob_id = bob.id();
            match meanwhile {
                Meanwhile::ImportedAgain => {
                    alice.identity.delete(&bob_id).await.unwrap();
                    alice.identity.import(&bob.card()).await.unwrap();
                }
                Meanwhile::Blocked => alice.identity.block(&bob_id).await.unwrap(),
                Meanwhile::Promoted => {
                    let successor = bob.identity.begin_change().await.unwrap();
                    let of_bob = bob
                        .identity
                        .announcement_for(bob_link.session_ref())
                        .unwrap();
                    assert_eq!(of_bob.update().credential(), successor.credential());
                    let sent = bob_link.announce(of_bob).await.unwrap();
                    assert!(bob.identity.mark_announced(&sent).await.unwrap());
                    step(&mut alice_link, &alice.identity).await.unwrap();
                    assert!(
                        bob.identity
                            .switch_change(bob.identity.change_id().unwrap(), false)
                            .await
                            .unwrap()
                    );
                    let (dialed, answered) = connect(&bob, &mut alice).await;
                    assert_eq!(
                        answered.unwrap().admission.change,
                        Some(CredentialChange::Promoted)
                    );
                    drop(dialed);
                    assert!(alice_link.is_withdrawn());
                }
                Meanwhile::OtherKeys => {
                    alice.identity.delete(&bob_id).await.unwrap();
                    let mut moved = node_with(&network, 2, 22, 1).await;
                    befriend(&alice, &mut moved).await;
                }
                Meanwhile::NextChange => {
                    alice.identity.delete(&bob_id).await.unwrap();
                    befriend(&alice, &mut bob).await;
                    let change = alice.identity.change_id().unwrap();
                    assert!(alice.identity.switch_change(change, true).await.unwrap());
                    assert!(alice.identity.finish_change(change, true).await.unwrap());
                    alice.identity.begin_change().await.unwrap();
                }
            }
            assert!(
                !alice.identity.mark_announced(&announcement).await.unwrap(),
                "{meanwhile:?}"
            );
            if let Some(view) = alice.identity.contact(&bob_id) {
                assert!(!view.successor_announced, "{meanwhile:?}");
            }
        });
    }
}

#[test]
fn a_decision_for_one_change_changes_nothing_in_the_next() {
    // The user decides to force the switch and the end of change C1. By
    // the time the decision lands, C1 is over and C2 has begun: it neither
    // switches C2 nor ends it.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        befriend(&alice, &mut bob).await;
        alice.identity.begin_change().await.unwrap();
        let first = alice.identity.change_id().unwrap();
        assert!(alice.identity.switch_change(first, true).await.unwrap());
        assert!(alice.identity.finish_change(first, true).await.unwrap());
        alice.identity.begin_change().await.unwrap();
        let second = alice.identity.change_id().unwrap();
        assert_ne!(first, second);
        assert!(!alice.identity.switch_change(first, true).await.unwrap());
        assert_eq!(alice.identity.change(), ChangeState::Announcing);
        // C2 switched as decided for it, and so could be ended at once.
        assert!(alice.identity.switch_change(second, true).await.unwrap());
        assert!(!alice.identity.finish_change(first, true).await.unwrap());
        assert_eq!(alice.identity.change_id(), Some(second));
    });
}

#[test]
fn someone_who_is_no_contact_is_not_dialed() {
    // Alice blocks Bob, or deletes him, and dials him all the same (a
    // retry planned earlier). No stream is opened and no handshake begins:
    // the refusal says why.
    for blocking in [true, false] {
        run(async {
            let network = MockNetwork::new();
            let alice = node(&network, 1).await;
            let mut bob = node(&network, 2).await;
            befriend(&alice, &mut bob).await;
            let bob_id = bob.id();
            if blocking {
                alice.identity.block(&bob_id).await.unwrap();
            } else {
                alice.identity.delete(&bob_id).await.unwrap();
            }
            let dials = network.dials();
            let standing = if blocking {
                Standing::Blocked
            } else {
                Standing::None
            };
            assert_eq!(
                dial(&alice.tor, &alice.budgets, &alice.identity, &bob_id, || {
                    true
                })
                .await
                .err(),
                refused(standing, None)
            );
            assert_eq!(network.dials(), dials);
        });
    }
}

#[test]
fn a_request_is_made_with_the_card_of_its_session() {
    // Alice has switched to new keys and asks Bob, a requested contact,
    // for contact. Bob was announced nothing, so she dials him with her
    // old keys: the request she sends carries the card of that session,
    // which the session sends, and not the card she answers with now.
    run(async {
        let network = MockNetwork::new();
        let alice = fresh_node(&network).await;
        let mut bob = node(&network, 2).await;
        alice.identity.begin_change().await.unwrap();
        let change = alice.identity.change_id().unwrap();
        assert!(alice.identity.switch_change(change, true).await.unwrap());
        alice.identity.import(&bob.card()).await.unwrap();
        let (asking, answering) = connect(&alice, &mut bob).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        assert_ne!(asking.link.session().local_card(), &alice.card());
        send_first(&mut asking, &alice.identity).await;
        let received = answering.link.receive().await.unwrap();
        match &received.message {
            Message::ContactRequest(request) => {
                assert_eq!(&request.card, asking.link.session().local_card());
            }
            other => panic!("{other:?}"),
        }
    });
}
