//! Changes of transport keys and of key state over real sessions: a
//! successor announced through the active keys, its promotion when it is
//! proven, the end of the sessions of the retired keys, a rotation of the
//! identity, the duplicate rule, and two parties that change their keys at
//! the same time.
//!
//! Each side's view of the other is a `HeldIdentity` value, held by the test
//! the way the contact store holds it.

use monolith_protocol::ProtocolError;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    Admission, CredentialChange, HeldIdentity, Holding, LogChange, PeerRecord, SessionState,
    Standing, VerifiedCredential,
};

use super::super::testing::{
    ALICE, BOB, History, OTHER, OWN, accept, card_for, chat, connect_parties, credential,
    credential_of, deliver, handshake, handshake_with, held, party, party_after, party_with,
    respond, start, update,
};
use super::super::{AuthenticatedSession, LocalParty};
use crate::SessionError;

/// Bob's successor keys. Alice's are [`OTHER`].
const BOB_NEXT: u8 = 0x33;

/// A confirmed session from `initiator` to `responder`, each admitting the
/// other with its own record. Returns the two sessions.
fn confirmed_session(
    initiator: &'static LocalParty,
    responder: &'static LocalParty,
    dialed: &VerifiedCredential,
    initiator_holds: &mut HeldIdentity,
    responder_holds: &mut HeldIdentity,
) -> (AuthenticatedSession, AuthenticatedSession) {
    let opened = handshake_with(initiator, responder, dialed)
        .unwrap()
        .admit(PeerRecord::Accepted(initiator_holds))
        .unwrap();
    assert_eq!(opened.admission.standing, Standing::Accepted, "initiator");
    assert_eq!(opened.first, vec![Action::SendContactAccept]);
    let mut i = opened.session;
    let (mut r, admission, first) = respond(
        opened.unconfirmed,
        &opened.pages,
        PeerRecord::Accepted(responder_holds),
    )
    .unwrap();
    assert_eq!(admission.standing, Standing::Accepted, "responder");
    assert_eq!(first, vec![Action::SendContactAccept]);
    let to_r = i.send(&Message::ContactAccept, start()).unwrap();
    let to_i = r.send(&Message::ContactAccept, start()).unwrap();
    deliver(&mut r, &to_r).unwrap();
    deliver(&mut i, &to_i).unwrap();
    assert_eq!(i.state(), SessionState::AuthenticatedContact);
    assert_eq!(r.state(), SessionState::AuthenticatedContact);
    (i, r)
}

/// `from` sends an EndpointUpdate with `successor`, after `count` events of
/// its log; `to` receives it, and its record takes the page and then the
/// credential (section 8.8).
fn announce(
    (from, of): (&mut AuthenticatedSession, History),
    count: u8,
    to: &mut AuthenticatedSession,
    successor: &VerifiedCredential,
    to_holds: &mut HeldIdentity,
) -> (LogChange, Result<CredentialChange, SessionError>) {
    let frame = from.send(&update(of, count, successor), start()).unwrap();
    let received = deliver(to, &frame).unwrap().unwrap();
    assert_eq!(received.actions, vec![Action::Deliver]);
    let Message::EndpointUpdate(update) = received.message else {
        panic!("not an EndpointUpdate");
    };
    let offer = to_holds
        .log()
        .unwrap()
        .offer(update.page().events())
        .unwrap();
    let taken = match offer {
        monolith_identity::v1::Offer::Longer(log) => to_holds.take_log(&log).unwrap(),
        monolith_identity::v1::Offer::Held => LogChange::Unchanged,
        other => panic!("{other:?}"),
    };
    let verified = update
        .credential()
        .verify_under(to_holds.log().unwrap().head())
        .unwrap();
    let change = to_holds
        .announced(to.peer_credential(), &verified)
        .map_err(|error| SessionError::Protocol(error.into()));
    (taken, change)
}

/// The user imports the card of `successor`, its credential is fetched, and
/// the user confirms it.
fn confirm(held: &mut HeldIdentity, of: History, successor: &VerifiedCredential) {
    let card = card_for(successor, None);
    held.import(&card, Holding::Accepted).unwrap();
    held.fetched(Holding::Accepted, &card, &of.log(1), Some(successor))
        .unwrap();
    held.confirm(successor).unwrap();
}

/// The credential that stands for a contact.
fn active(held: &HeldIdentity) -> &VerifiedCredential {
    held.credentials().active().credential().unwrap()
}

/// Whether a chat message from `from` is delivered by `to`.
fn chat_is_delivered(from: &mut AuthenticatedSession, to: &mut AuthenticatedSession) -> bool {
    let Ok(frame) = from.send(&chat("hello"), start()) else {
        return false;
    };
    matches!(
        deliver(to, &frame),
        Ok(Some(received)) if received.actions == vec![Action::Deliver]
    )
}

#[test]
fn a_change_of_keys_through_the_active_ones_retires_them_and_their_sessions() {
    let mut alice_at_bob = held(ALICE);
    let mut bob_at_alice = held(BOB);
    let successor = credential_of(ALICE, OTHER, 2);

    // A. A session of the old keys announces the new ones. They are
    // authorized, the old ones stay active, and the session keeps working.
    let (mut alice_old, mut bob_old) = confirmed_session(
        party(ALICE),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    assert_eq!(
        announce(
            (&mut alice_old, ALICE),
            1,
            &mut bob_old,
            &successor,
            &mut alice_at_bob
        ),
        (LogChange::Unchanged, Ok(CredentialChange::Authorized))
    );
    assert_eq!(
        alice_at_bob.credentials().authorized_successor(),
        Some(&successor)
    );
    assert!(alice_at_bob.stands(bob_old.peer_credential()));
    assert!(chat_is_delivered(&mut alice_old, &mut bob_old));

    // B. Alice dials with the new keys. Bob's admission promotes them and
    // retires the old ones.
    let opened = handshake(party_with(ALICE, OTHER, 2), party(BOB))
        .admit(PeerRecord::Accepted(&mut bob_at_alice))
        .unwrap();
    let mut alice_new = opened.session;
    let (mut bob_new, admission, _) = respond(
        opened.unconfirmed,
        &opened.pages,
        PeerRecord::Accepted(&mut alice_at_bob),
    )
    .unwrap();
    assert_eq!(admission.standing, Standing::Accepted);
    assert_eq!(admission.change, Some(CredentialChange::Promoted));
    assert_eq!(active(&alice_at_bob), &successor);
    assert_eq!(
        alice_at_bob.credentials().retired(),
        Some(&credential(ALICE).transport().commitment())
    );

    // C. The old session no longer stands for Alice. Bob withdraws it before
    // anything else; a chat message Alice sends on it afterwards is not
    // delivered.
    assert!(!alice_at_bob.stands(bob_old.peer_credential()));
    let close = bob_old.withdraw().unwrap();
    assert_eq!(bob_old.standing(), Standing::StaleCredential);
    let frame = alice_old.send(&chat("still here"), start()).unwrap();
    assert_eq!(deliver(&mut bob_old, &frame), Ok(None));
    assert_eq!(
        bob_old.send(&chat("no"), start()),
        Err(SessionError::Closed)
    );
    // Alice sees an ordinary Close.
    let received = deliver(&mut alice_old, &close).unwrap().unwrap();
    assert_eq!(received.message, Message::Close);
    assert_eq!(received.actions, vec![Action::Disconnect]);

    // The new session confirms as usual.
    let to_bob = alice_new.send(&Message::ContactAccept, start()).unwrap();
    let to_alice = bob_new.send(&Message::ContactAccept, start()).unwrap();
    deliver(&mut bob_new, &to_bob).unwrap();
    deliver(&mut alice_new, &to_alice).unwrap();
    assert!(chat_is_delivered(&mut alice_new, &mut bob_new));

    // D. A new session made with the old keys is not a contact session.
    let (_, admission, first) = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Accepted)
        .admitted(PeerRecord::Accepted(&mut alice_at_bob))
        .unwrap();
    assert_eq!(
        admission,
        Admission {
            standing: Standing::StaleCredential,
            change: Some(CredentialChange::Stale)
        }
    );
    assert_eq!(first, Vec::new());
}

#[test]
fn a_rotation_during_a_session_withdraws_it_and_the_next_one_stands() {
    let mut alice_at_bob = held(ALICE);
    let mut bob_at_alice = held(BOB);
    let (mut alice_old, mut bob_old) = confirmed_session(
        party(ALICE),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    // Alice rotated with her kit and announces the same transport keys under
    // the new event.
    let renewed = ALICE.credential(1, OWN, 1, OWN);
    assert_eq!(
        announce(
            (&mut alice_old, ALICE),
            2,
            &mut bob_old,
            &renewed,
            &mut alice_at_bob
        ),
        (LogChange::Taken, Ok(CredentialChange::Advanced))
    );
    assert_eq!(alice_at_bob.log(), Some(&ALICE.log(2)));
    assert_eq!(active(&alice_at_bob), &renewed);
    // The session that brought it is under the event before: it is withdrawn
    // like every other.
    assert!(!alice_at_bob.stands(bob_old.peer_credential()));
    assert!(bob_old.withdraw().is_some());

    // A device that still shows the old credential is behind its log. The
    // rotated one is the contact.
    let (_, bob_new) = confirmed_session(
        party_after(ALICE, 2, OWN, 1),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    assert!(alice_at_bob.stands(bob_new.peer_credential()));

    // Keys that whoever copied the first authority keys announced before the
    // rotation never take over after it.
    let mut record = held(ALICE);
    let planted = credential_of(ALICE, OTHER, 1000);
    assert_eq!(
        record.announced(&credential(ALICE), &planted),
        Ok(CredentialChange::Authorized)
    );
    record.take_log(&ALICE.log(2)).unwrap();
    let opened = handshake(party_with(ALICE, OTHER, 1000), party(BOB)).admit_as(Standing::Accepted);
    let log = super::super::testing::read_log(
        opened.unconfirmed,
        &opened.pages,
        PeerRecord::Accepted(&mut record).view(),
    )
    .unwrap();
    assert!(matches!(
        log.authenticate(),
        Ok(super::super::Authentication::Behind(_))
    ));
}

#[test]
fn an_announcement_on_a_session_of_retired_keys_proves_nothing() {
    let mut alice_at_bob = held(ALICE);
    let mut bob_at_alice = held(BOB);
    let (mut alice_old, mut bob_old) = confirmed_session(
        party(ALICE),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    // The user confirms new keys out of band while the session is still
    // open, and the session is not withdrawn yet. What it delivers carries no
    // continuity any more.
    confirm(&mut alice_at_bob, ALICE, &credential_of(ALICE, OTHER, 2));
    assert_eq!(
        announce(
            (&mut alice_old, ALICE),
            1,
            &mut bob_old,
            &credential_of(ALICE, 0x44, 3),
            &mut alice_at_bob
        )
        .1,
        Ok(CredentialChange::NoContinuity)
    );
    assert!(alice_at_bob.credentials().authorized_successor().is_none());
}

#[test]
fn simultaneous_changes_of_keys_complete_while_the_old_keys_answer() {
    // Both replace their transport keys at the same time. Each keeps
    // answering with the old ones until the successors have been exchanged.
    let alice_next = credential_of(ALICE, OTHER, 2);
    let bob_next = credential_of(BOB, BOB_NEXT, 2);
    let mut alice_at_bob = held(ALICE);
    let mut bob_at_alice = held(BOB);

    // One session between the old keys carries both announcements.
    let (mut alice_old, mut bob_old) = confirmed_session(
        party(ALICE),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    let (_, change) = announce(
        (&mut alice_old, ALICE),
        1,
        &mut bob_old,
        &alice_next,
        &mut alice_at_bob,
    );
    assert_eq!(change, Ok(CredentialChange::Authorized));
    let (_, change) = announce(
        (&mut bob_old, BOB),
        1,
        &mut alice_old,
        &bob_next,
        &mut bob_at_alice,
    );
    assert_eq!(change, Ok(CredentialChange::Authorized));

    // Alice dials Bob's active keys, which Bob still answers, with her new
    // ones: Bob promotes them.
    confirmed_session(
        party_with(ALICE, OTHER, 2),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    assert_eq!(active(&alice_at_bob), &alice_next);
    assert_eq!(active(&bob_at_alice), &credential(BOB));

    // Alice answers with the new keys since she began to use them. Bob dials
    // them with his: Alice promotes those.
    confirmed_session(
        party_with(BOB, BOB_NEXT, 2),
        party_with(ALICE, OTHER, 2),
        &alice_next,
        &mut alice_at_bob,
        &mut bob_at_alice,
    );
    assert_eq!(active(&bob_at_alice), &bob_next);
    for (record, of) in [(&bob_at_alice, BOB), (&alice_at_bob, ALICE)] {
        assert_eq!(
            record.credentials().retired(),
            Some(&credential(of).transport().commitment())
        );
    }
}

#[test]
fn crossing_dials_of_two_changes_of_keys_complete() {
    // Both successors were announced. Each side now answers with its new
    // keys, because it has begun to use them, and dials the other's
    // authorized successor first. The two dials cross: both handshakes
    // complete before either side admits the peer of the other one. Each
    // initiator admits the successor its responder proved; each responder
    // then finds the new keys already active. No session of new keys is
    // withdrawn, and neither side is left answering keys the other no longer
    // dials.
    let alice_next = party_with(ALICE, OTHER, 2);
    let bob_next = party_with(BOB, BOB_NEXT, 2);
    let mut alice_at_bob = held(ALICE);
    let mut bob_at_alice = held(BOB);
    let (mut alice_old, mut bob_old) = confirmed_session(
        party(ALICE),
        party(BOB),
        &credential(BOB),
        &mut bob_at_alice,
        &mut alice_at_bob,
    );
    let (_, change) = announce(
        (&mut alice_old, ALICE),
        1,
        &mut bob_old,
        alice_next.credential(),
        &mut alice_at_bob,
    );
    assert_eq!(change, Ok(CredentialChange::Authorized));
    let (_, change) = announce(
        (&mut bob_old, BOB),
        1,
        &mut alice_old,
        bob_next.credential(),
        &mut bob_at_alice,
    );
    assert_eq!(change, Ok(CredentialChange::Authorized));

    let alice_dials = handshake(alice_next, bob_next);
    let bob_dials = handshake(bob_next, alice_next);
    let at_alice = alice_dials
        .admit(PeerRecord::Accepted(&mut bob_at_alice))
        .unwrap();
    let at_bob = bob_dials
        .admit(PeerRecord::Accepted(&mut alice_at_bob))
        .unwrap();
    let outbound = [at_alice.admission, at_bob.admission];
    let (alice_session, at_bob_in, _) = respond(
        at_alice.unconfirmed,
        &at_alice.pages,
        PeerRecord::Accepted(&mut alice_at_bob),
    )
    .unwrap();
    let (bob_session, at_alice_in, _) = respond(
        at_bob.unconfirmed,
        &at_bob.pages,
        PeerRecord::Accepted(&mut bob_at_alice),
    )
    .unwrap();
    for admission in outbound {
        assert_eq!(
            admission,
            Admission {
                standing: Standing::Accepted,
                change: Some(CredentialChange::Promoted)
            }
        );
    }
    for admission in [at_bob_in, at_alice_in] {
        assert_eq!(
            admission,
            Admission {
                standing: Standing::Accepted,
                change: Some(CredentialChange::Unchanged)
            }
        );
    }

    // The new sessions stand, the old one does not.
    assert!(alice_at_bob.stands(alice_session.peer_credential()));
    assert!(bob_at_alice.stands(bob_session.peer_credential()));
    assert!(!alice_at_bob.stands(bob_old.peer_credential()));
    assert!(!bob_at_alice.stands(alice_old.peer_credential()));
    // And each side still reaches the other at the keys it now holds.
    assert!(handshake_with(alice_next, bob_next, active(&bob_at_alice)).is_ok());
    assert!(handshake_with(bob_next, alice_next, active(&alice_at_bob)).is_ok());
}

#[test]
fn simultaneous_changes_without_the_old_keys_fail_safely() {
    // Both dropped the old keys before either announcement went through.
    let mut alice_at_bob = held(ALICE);
    let alice_now = party_with(ALICE, OTHER, 2);
    let bob_now = party_with(BOB, BOB_NEXT, 2);

    // Each dials the old keys of the other and gets no answer.
    for (from, to, of) in [(alice_now, bob_now, BOB), (bob_now, alice_now, ALICE)] {
        assert_eq!(
            handshake_with(from, to, &credential(of)).err(),
            Some(SessionError::Protocol(ProtocolError::HandshakeFailed))
        );
    }

    // Had Alice learned Bob's new credential, her new keys would still reach
    // him only as pending ones: no standing, nothing taken over.
    let (_, admission, first) = handshake(alice_now, bob_now)
        .admit_as(Standing::Accepted)
        .admitted(PeerRecord::Accepted(&mut alice_at_bob))
        .unwrap();
    assert_eq!(admission.standing, Standing::PendingSuccessor);
    assert_eq!(first, Vec::new());
    assert_eq!(active(&alice_at_bob), &credential(ALICE));

    // Recovery: the card handed over out of band, imported and confirmed by
    // the user.
    confirm(&mut alice_at_bob, ALICE, alice_now.credential());
    let mut pair = connect_parties(
        alice_now,
        bob_now,
        Standing::Accepted,
        PeerRecord::Accepted(&mut alice_at_bob),
    );
    accept(&mut pair);
}
