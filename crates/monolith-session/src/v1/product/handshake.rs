//! The steps of the handshake as the product takes them: who learns what,
//! in which order, and what a peer that does not follow the rules gets.
//! What the cipher states refuse is tested with the engine
//! (`super::super::tests`).

use core::time::Duration;

use monolith_protocol::ProtocolError;
use monolith_protocol::duplicate::Initiator;
use monolith_protocol::limits::HANDSHAKE_TIMEOUT;
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    CredentialChange, Ended, HeldIdentity, Holding, LogChange, PeerRecord, RecordView,
    SessionState, Standing, VerifiedCredential,
};

use super::super::engine::{
    self, LocalCredential, MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MessageRandomness,
    encapsulation_randomness_from_os,
};
use super::super::testing::{
    ALICE, ALICE_FORKED, BOB, History, MALLORY, OTHER, OWN, admitted, after, answer, answering,
    card_for, confirm, credential, credential_of, dial, handshake, handshake_with, held, holding,
    keep, pages_of, party, party_after, party_with, read_log, respond, start, transcript,
    transport_secret,
};
use super::super::{
    Authentication, EngineError, HandshakeInitiator, InboundAdmission, LocalParty,
    OutboundAdmission,
};
use crate::SessionError;

fn failed(error: ProtocolError) -> SessionError {
    SessionError::Protocol(error)
}

fn alice_dialing_bob() -> (HandshakeInitiator<'static>, [u8; MESSAGE1_LEN]) {
    dial(party(ALICE), party(BOB).credential()).unwrap()
}

/// The user imports the card of `successor`, its credential is fetched, and
/// the user confirms it: the keys held before are retired.
fn confirm_successor(held: &mut HeldIdentity, of: History, successor: &VerifiedCredential) {
    let card = card_for(successor, None);
    held.import(&card, Holding::Accepted).unwrap();
    let (_, change) = held
        .fetched(Holding::Accepted, &card, &of.log(1), Some(successor))
        .unwrap();
    assert_eq!(change, Some(CredentialChange::Pending));
    held.confirm(successor).unwrap();
}

#[test]
fn a_handshake_authenticates_both_sides() {
    let started = handshake(party(ALICE), party(BOB));
    // The initiator knows whom it dialed; the responder learns the
    // initiator from message 3 and its log.
    assert_eq!(started.outbound.credential(), &credential(BOB));
    let opened = started.admit_as(Standing::Requested);
    let alice = opened.session;
    assert_eq!(opened.first, vec![Action::SendContactRequest]);

    let claimed = confirm(opened.unconfirmed, &opened.pages[0]).unwrap();
    assert_eq!(*claimed.identity(), ALICE.identity());
    let log = claimed.follow(RecordView::stranger()).unwrap();
    assert!(log.is_complete());
    let Authentication::Peer(inbound) = log.authenticate().unwrap() else {
        panic!("behind its log");
    };
    assert_eq!(inbound.credential(), &credential(ALICE));
    assert_eq!(inbound.log(), &ALICE.log(1));
    let (bob, admission, first) = admitted(inbound, PeerRecord::None).unwrap();
    assert_eq!(first, Vec::new());
    assert_eq!(admission.standing, Standing::None);
    assert_eq!(admission.change, None);

    assert_eq!(*alice.peer(), BOB.identity());
    assert_eq!(alice.peer_credential(), &credential(BOB));
    assert_eq!(*bob.peer(), ALICE.identity());
    assert_eq!(bob.peer_credential(), &credential(ALICE));
    assert_eq!(alice.initiator(), Initiator::Local);
    assert_eq!(bob.initiator(), Initiator::Remote);
    assert_eq!(alice.state(), SessionState::AuthenticatedUnknown);
    assert_eq!(bob.state(), SessionState::AuthenticatedUnknown);
    // The log of a stranger stays with the session; that of a contact is in
    // its record.
    assert_eq!(bob.peer_log(), Some(&ALICE.log(1)));
    assert_eq!(alice.peer_log(), None);
    let (bob, _, _) = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Accepted)
        .admitted(PeerRecord::Accepted(&mut held(ALICE)))
        .unwrap();
    assert_eq!(bob.peer_log(), None);
}

/// Returns true if `needle` occurs in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn no_long_term_value_appears_in_a_handshake_message() {
    let transcript = transcript(party(ALICE), party(BOB));
    // What would name a party: its identity, key state, transport keys,
    // endpoint and the signature of its credential, a part of each.
    let mut long_term_values: Vec<Vec<u8>> = Vec::new();
    for of in [ALICE, BOB] {
        let credential = credential(of);
        let keys = credential.transport();
        long_term_values.extend([
            of.identity().as_bytes().to_vec(),
            credential.key_state().to_vec(),
            keys.commitment().to_vec(),
            keys.x25519().as_bytes().to_vec(),
            keys.mlkem().as_bytes()[..32].to_vec(),
            credential.endpoint().as_bytes().to_vec(),
        ]);
        let encoded = credential.credential().encode();
        long_term_values.push(encoded[encoded.len() - 32..].to_vec());
    }
    for message in [
        &transcript.message_1[..],
        &transcript.message_2[..],
        &transcript.message_3[..],
        &transcript.message_4[..],
    ] {
        for value in &long_term_values {
            assert!(!contains(message, value));
        }
    }
    // Message 1 is the same whoever the initiator is: nothing of the
    // initiator has entered it.
    let (_, from_mallory) = dial(party(MALLORY), &credential(BOB)).unwrap();
    assert_eq!(from_mallory, transcript.message_1);
}

#[test]
fn an_endpoint_without_the_transport_keys_cannot_answer() {
    // Outbound pinning. Alice dials Bob and reaches Mallory, who cannot
    // read message 1, so she has nothing to reply with.
    let (alice, message_1) = alice_dialing_bob();
    assert_eq!(
        answer(party(MALLORY), &message_1).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );
    // Whatever she sends back, Alice does not accept it: her own valid
    // ephemeral keys with a made-up tag.
    let (_, genuine) = answer(party(BOB), &message_1).unwrap();
    let mut forged = [0x5A_u8; MESSAGE2_LEN];
    forged[..1600].copy_from_slice(&genuine[..1600]);
    assert_eq!(
        alice.read_message_2(&forged, start()).err(),
        Some(failed(ProtocolError::IdentityMismatch))
    );

    // A genuine message 2 of Bob, made for another message 1.
    let (_, other) = HandshakeInitiator::start(party(ALICE), &credential(BOB), start()).unwrap();
    let (_, other_reply) = answer(party(BOB), &other).unwrap();
    let (alice, _) = alice_dialing_bob();
    assert_eq!(
        alice.read_message_2(&other_reply, start()).err(),
        Some(failed(ProtocolError::IdentityMismatch))
    );
}

#[test]
fn a_credential_that_names_another_partys_transport_keys_gives_no_session() {
    // Rule F2. Mallory signs a credential of her own identity that states
    // Bob's transport keys. Alice dials it and reaches Bob. If this
    // produced a session, Alice would take Bob for Mallory. The identity in
    // the prologue stops it.
    let misbinding = credential_of(MALLORY, branch(BOB), 1);
    assert_eq!(misbinding.transport(), credential(BOB).transport());
    assert_eq!(
        handshake_with(party(ALICE), party(BOB), &misbinding).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );

    // The other half. A local side is made with a credential of its own
    // log: a party that holds Bob's transport keys and not his identity is
    // Mallory, as a responder and as an initiator.
    assert_eq!(
        LocalParty::new(BOB.transport(), credential(BOB), MALLORY.log(1)).err(),
        Some(SessionError::LocalCard)
    );
    let impostor = party_with(MALLORY, branch(BOB), 1);
    let (_, message_1) = alice_dialing_bob();
    assert_eq!(
        answer(impostor, &message_1).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );
    let peer = handshake(impostor, party(ALICE))
        .admit_as(Standing::Accepted)
        .authenticate(RecordView::stranger())
        .unwrap();
    assert_eq!(*peer.credential().identity(), MALLORY.identity());
}

/// The seed of the transport keys an identity uses on its own.
fn branch(of: History) -> u8 {
    if of == BOB { 0x51 } else { 0x10 }
}

#[test]
fn a_local_side_is_under_the_head_of_its_own_log() {
    let keys = || transport_secret(OTHER);
    let under = |n: u8| ALICE.credential(n, OTHER, 1, OWN);
    assert!(LocalParty::new(keys(), under(1), ALICE.log(2)).is_ok());
    // Under an earlier event, or one the log does not hold.
    for (credential, log) in [
        (under(0), ALICE.log(2)),
        (under(1), ALICE.log(1)),
        (under(1), ALICE_FORKED.log(2)),
    ] {
        assert_eq!(
            LocalParty::new(keys(), credential, log).err(),
            Some(SessionError::LocalCard)
        );
    }
    // Other transport keys than the credential states.
    assert_eq!(
        LocalParty::new(transport_secret(0x44), under(1), ALICE.log(2)).err(),
        Some(SessionError::LocalCard)
    );
    // After the abandonment, the last credential before it and no other.
    assert!(LocalParty::new(keys(), under(1), ALICE.ended(2)).is_ok());
    assert_eq!(
        LocalParty::new(keys(), under(0), ALICE.ended(2)).err(),
        Some(SessionError::LocalCard)
    );
}

#[test]
fn a_party_does_not_dial_its_own_identity() {
    for own in [credential(ALICE), credential_of(ALICE, OTHER, 2)] {
        assert_eq!(
            HandshakeInitiator::start(party(ALICE), &own, start()).err(),
            Some(SessionError::OwnIdentity)
        );
    }
}

#[test]
fn an_abandoned_identity_answers_no_handshake_and_can_still_dial() {
    let ended = keep(LocalParty::new(BOB.transport(), credential(BOB), BOB.ended(1)).unwrap());
    let (_, message_1) = alice_dialing_bob();
    assert_eq!(
        answering(ended, &message_1).err(),
        Some(SessionError::Closed)
    );
    // It dials its contacts to give them the event that ends it (section
    // 16.4). To a contact it is a finding and no session.
    let opened = handshake(ended, party(ALICE)).admit_as(Standing::Accepted);
    let mut record = held(BOB);
    let mut log = read_log(
        opened.unconfirmed,
        &opened.pages,
        PeerRecord::Accepted(&mut record).view(),
    )
    .unwrap();
    let Some(monolith_protocol::v1::Finding::Abandoned(abandoned)) = log.take_finding() else {
        panic!("no finding");
    };
    assert_eq!(record.take_log(&abandoned), Ok(LogChange::Abandoned));
    assert_eq!(
        log.authenticate().err(),
        Some(failed(ProtocolError::AuthenticationFailed))
    );
}

#[test]
fn message_3_is_made_only_for_a_responder_that_may_learn_the_local_identity() {
    // Rule S51 is a property of this crate: before the admission no function
    // returns message 3, and for a standing that may not learn the local
    // identity, or a record that opens no session, none is ever made.
    let genuine = transcript(party(ALICE), party(BOB)).message_3;
    let mut retired = held(BOB);
    confirm_successor(&mut retired, BOB, &credential_of(BOB, OTHER, 2));
    // Bob's own keys are held as active at epoch 1; the dialed credential of
    // epoch 2 states newer keys without continuity.
    let pending_bob = party_with(BOB, OTHER, 2);
    let mut conflicting = holding(BOB, 1, BOB.credential(0, OWN, 1, 0x44));
    let mut abandoned = held(BOB);
    abandoned.take_log(&BOB.ended(1)).unwrap();
    // The record followed a rotation after the dial began.
    let mut rotated = held(BOB);
    rotated.take_log(&BOB.log(2)).unwrap();
    let bob = party(BOB);
    enum Expected {
        Granted,
        Refused,
        Ended(Ended),
    }
    use Expected as E;
    for (name, responder, record, expected) in [
        ("no record", bob, PeerRecord::None, E::Refused),
        ("declined", bob, PeerRecord::Declined, E::Refused),
        ("blocked", bob, PeerRecord::Blocked, E::Refused),
        (
            "retired keys",
            bob,
            PeerRecord::Accepted(&mut retired),
            E::Refused,
        ),
        (
            "pending keys",
            pending_bob,
            PeerRecord::Accepted(&mut held(BOB)),
            E::Refused,
        ),
        (
            "another statement",
            bob,
            PeerRecord::Requested(&mut conflicting),
            E::Refused,
        ),
        (
            "abandoned",
            bob,
            PeerRecord::Accepted(&mut abandoned),
            E::Ended(Ended::Abandoned),
        ),
        (
            "rotated",
            bob,
            PeerRecord::Accepted(&mut rotated),
            E::Ended(Ended::NotHead),
        ),
        (
            "requested",
            bob,
            PeerRecord::Requested(&mut held(BOB)),
            E::Granted,
        ),
        (
            "accepted",
            bob,
            PeerRecord::Accepted(&mut held(BOB)),
            E::Granted,
        ),
    ] {
        let outbound = handshake(party(ALICE), responder).outbound;
        match (outbound.admit(record).unwrap(), expected) {
            (
                OutboundAdmission::Granted {
                    admission,
                    message_3,
                    handshake,
                },
                E::Granted,
            ) => {
                assert!(admission.may_learn_local_identity());
                assert_eq!(handshake.credential(), &credential(BOB));
                assert_eq!(message_3.as_bytes(), &genuine, "{name}");
            }
            (OutboundAdmission::Refused(admission), E::Refused) => {
                assert!(!admission.may_learn_local_identity(), "{name}");
            }
            (OutboundAdmission::Ended(ended), E::Ended(expected)) => {
                assert_eq!(ended, expected, "{name}");
            }
            (other, _) => panic!("{name}: {other:?}"),
        }
    }
}

#[test]
fn a_record_that_changes_during_the_handshake_is_judged_as_it_is_after_message_2() {
    // The dial begins with a record that allows it. Everything below
    // happens between message 1 and message 2, and each of them is enough
    // to keep message 3 from being made.
    type Change = fn(&mut HeldIdentity);
    let changes: [(&str, Change); 4] = [
        ("the keys were retired", |held| {
            confirm_successor(held, BOB, &credential_of(BOB, OTHER, 2));
        }),
        ("the identity rotated", |held| {
            assert_eq!(held.take_log(&BOB.log(2)), Ok(LogChange::Taken));
        }),
        ("the identity was abandoned", |held| {
            assert_eq!(held.take_log(&BOB.ended(1)), Ok(LogChange::Abandoned));
        }),
        ("a second history was seen", |held| {
            let evidence = BOB.log(2).second_history(BOB_FORKED_EVENT.clone()).unwrap();
            held.take_log(&BOB.log(2)).unwrap();
            assert_eq!(held.mark_conflict(&evidence), Ok(LogChange::Conflict));
        }),
    ];
    for (name, change) in changes {
        let mut record = held(BOB);
        assert!(record.stands(&credential(BOB)));
        let started = handshake(party(ALICE), party(BOB));
        change(&mut record);
        assert!(!record.stands(&credential(BOB)), "{name}");
        let outcome = started
            .outbound
            .admit(PeerRecord::Accepted(&mut record))
            .unwrap();
        assert!(
            !matches!(outcome, OutboundAdmission::Granted { .. }),
            "{name}"
        );
    }
    // A change that leaves the dialed keys in place does not stop it: a
    // newer credential of the same keys.
    let mut record = held(BOB);
    let started = handshake(party(ALICE), party(BOB));
    let newer = credential_of(BOB, OWN, 2);
    assert_eq!(
        record.announced(&credential(BOB), &newer),
        Ok(CredentialChange::Advanced)
    );
    let opened = started.admit(PeerRecord::Accepted(&mut record)).unwrap();
    assert_eq!(opened.admission.change, Some(CredentialChange::Superseded));
    assert_eq!(opened.admission.standing, Standing::Accepted);
    // The session is the dialed credential's: that is what the handshake
    // proved.
    assert_eq!(opened.session.peer_credential(), &credential(BOB));
}

/// A rotation of Bob that another holder of his first kit signed.
static BOB_FORKED_EVENT: std::sync::LazyLock<monolith_identity::v1::KeyEvent> =
    std::sync::LazyLock::new(|| BOB.forked_event());

#[test]
fn a_dropped_admission_leaves_no_session_and_a_failed_message_4_neither() {
    let started = handshake(party(ALICE), party(BOB));
    let OutboundAdmission::Granted {
        handshake: waiting,
        message_3,
        ..
    } = started
        .outbound
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap()
    else {
        panic!("refused");
    };
    let (_, mut message_4) = started
        .waiting
        .read_message_3(message_3.as_bytes(), start())
        .unwrap();
    message_4[0] ^= 1;
    assert_eq!(
        waiting.read_message_4(&message_4, start()).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );
}

#[test]
fn a_session_exists_only_after_every_page_was_written() {
    let long = party_after(ALICE, 10, OWN, 1);
    let started = handshake(long, party(BOB));
    let OutboundAdmission::Granted {
        handshake: waiting,
        message_3,
        ..
    } = started
        .outbound
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap()
    else {
        panic!("refused");
    };
    let (unconfirmed, message_4) = started
        .waiting
        .read_message_3(message_3.as_bytes(), start())
        .unwrap();
    let mut log = waiting.read_message_4(&message_4, start()).unwrap();
    let first = log.next_frame().unwrap().unwrap();
    assert_eq!(
        log.finish(start()).err(),
        Some(SessionError::NotPermitted),
        "the second page is not written"
    );

    // The responder does not authenticate before it read the last page.
    let mut inbound = confirm(unconfirmed, &first)
        .unwrap()
        .follow(RecordView::stranger())
        .unwrap();
    assert!(!inbound.is_complete());
    assert!(inbound.take_finding().is_none());
    assert_eq!(
        inbound.authenticate().err(),
        Some(failed(ProtocolError::AuthenticationFailed))
    );
}

#[test]
fn logs_of_every_length_are_sent_and_read() {
    // One page, a full page, one more event, and more events than a
    // connection carries: the responder then has to hold the first ones.
    for (count, pages) in [(1, 1), (8, 1), (9, 2), (64, 8), (66, 8)] {
        let initiator = party_after(ALICE, count, OWN, 1);
        let opened = handshake(initiator, party(BOB)).admit_as(Standing::Accepted);
        assert_eq!(opened.pages.len(), pages, "{count}");
        let mut record = holding(
            ALICE,
            3.min(count),
            ALICE.credential(3.min(count) - 1, OWN, 1, OWN),
        );
        let (session, admission, _) = opened.admitted(PeerRecord::Accepted(&mut record)).unwrap();
        assert_eq!(admission.standing, Standing::Accepted, "{count}");
        assert_eq!(session.peer_credential(), initiator.credential());
        assert_eq!(record.log(), Some(&ALICE.log(count)), "{count}");
        assert!(record.stands(session.peer_credential()));
    }
    // A responder that holds nothing cannot verify the last 64 of 66
    // events, and keeps nothing.
    let opened = handshake(party_after(ALICE, 66, OWN, 1), party(BOB)).admit_as(Standing::Accepted);
    assert_eq!(
        opened.authenticate(RecordView::stranger()).err(),
        Some(failed(ProtocolError::AuthenticationFailed))
    );
}

#[test]
fn pages_arrive_in_any_pieces_and_what_follows_them_is_left() {
    let opened = handshake(party_after(ALICE, 9, OWN, 1), party(BOB)).admit_as(Standing::Accepted);
    let mut alice = opened.session;
    let accept = alice
        .send(
            &monolith_protocol::v1::body::Message::ContactAccept,
            start(),
        )
        .unwrap();
    let mut stream = opened.pages.concat();
    let pages_len = stream.len();
    stream.extend_from_slice(&accept);

    let mut rest = &stream[..];
    let mut unconfirmed = Some(opened.unconfirmed);
    let mut claimed = None;
    while let Some(waiting) = unconfirmed.take() {
        let piece = &rest[..rest.len().min(777)];
        let (used, next) = waiting.receive(piece, start()).unwrap();
        rest = &rest[used..];
        match next {
            super::super::Confirmation::Waiting(waiting) => unconfirmed = Some(waiting),
            super::super::Confirmation::Confirmed(peer) => claimed = Some(peer),
        }
    }
    let mut log = claimed.unwrap().follow(RecordView::stranger()).unwrap();
    while !log.is_complete() {
        let piece = &rest[..rest.len().min(777)];
        let (used, _) = log.receive(piece, start()).unwrap();
        assert!(used > 0);
        rest = &rest[used..];
    }
    // The frames of the session are not touched.
    assert_eq!(stream.len() - rest.len(), pages_len);
    assert_eq!(log.receive(rest, start()), Ok((0, false)));
    let Authentication::Peer(peer) = log.authenticate().unwrap() else {
        panic!("behind its log");
    };
    let (mut bob, _, _) = admitted(
        peer,
        PeerRecord::Accepted(&mut holding(ALICE, 1, credential(ALICE))),
    )
    .unwrap();
    let (used, received) = bob.receive(rest, start()).unwrap();
    assert_eq!(used, accept.len());
    assert_eq!(received.unwrap().actions, vec![Action::Confirmed]);
}

#[test]
fn an_initiator_that_cannot_open_message_4_is_never_confirmed() {
    // With X25519 broken, anyone who knows Alice's credential gets as far as
    // message 4: here an initiator with her X25519 key and another ML-KEM
    // key, who claims hers. It is never confirmed, and what it claimed is
    // not shown.
    let mut seed = *ALICE.transport().to_seed();
    seed[32..].fill(0x55);
    let keys = super::super::TransportSecretKeys::from_seed(&seed).unwrap();
    let attacker = LocalCredential::unchecked(keys, credential(ALICE)).unwrap();
    let genuine = credential(ALICE);
    let (first, message_1) =
        engine::initiator_start(&attacker, &credential(BOB), MessageRandomness::from_os).unwrap();
    let (waiting, message_2) = answer(party(BOB), &message_1).unwrap();
    let mut payload = card_for(&genuine, None).encode().to_vec();
    payload.extend_from_slice(&genuine.credential().encode());
    let (first, message_3) = first
        .read_message_2(&message_2)
        .unwrap()
        .write_message_3_claiming(
            genuine.transport().x25519().as_bytes(),
            genuine.transport().mlkem().as_bytes(),
            &payload.try_into().unwrap(),
        )
        .unwrap();
    let (unconfirmed, message_4) = waiting.read_message_3(&message_3, start()).unwrap();
    assert_eq!(
        first.read_message_4(&message_4).err(),
        Some(EngineError::Decrypt)
    );
    assert_eq!(format!("{unconfirmed:?}"), "UnconfirmedPeer([redacted])");
    let mut guess = vec![0x20, 0x10];
    guess.resize(2 + 0x2010, 0x42);
    assert_eq!(
        unconfirmed.receive(&guess, start()).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );
}

#[test]
fn only_a_page_confirms_an_initiator() {
    // The first frame authenticates and holds something else than the first
    // page of the log that message 3 claims.
    for (name, plaintext, expected) in [
        (
            "another message",
            super::super::session::plaintext_of(
                &monolith_protocol::v1::body::Message::ContactAccept,
            )
            .unwrap()
            .to_vec(),
            ProtocolError::MessageNotPermitted,
        ),
        (
            "the log of another identity",
            super::super::session::plaintext_of(&super::super::testing::page(MALLORY, 1, 0))
                .unwrap()
                .to_vec(),
            ProtocolError::InvalidValue,
        ),
    ] {
        let (mut transport, unconfirmed) = raw_initiator(party(ALICE));
        let payload = transport.encrypt(&plaintext).unwrap();
        // The frame has the size of a page of one event, or it is not read.
        let mut frame = u16::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&payload);
        let outcome = match unconfirmed.receive(&frame, start()) {
            Ok((_, super::super::Confirmation::Confirmed(claimed))) => claimed
                .follow(RecordView::stranger())
                .map(|_| ())
                .unwrap_err(),
            Ok(_) => panic!("{name}: the frame is not complete"),
            Err(error) => error,
        };
        if name == "another message" {
            // One block is not the length of any page.
            assert_eq!(outcome, failed(ProtocolError::FrameLengthOutOfRange));
        } else {
            assert_eq!(outcome, failed(expected), "{name}");
        }
    }
}

/// An initiator that completed the handshake with Bob and holds the cipher
/// states itself, to send what the product types would not.
fn raw_initiator(
    of: &'static LocalParty,
) -> (engine::Transport, super::super::UnconfirmedPeer<'static>) {
    let own = LocalCredential::new(ALICE.transport(), of.credential().clone()).unwrap();
    let own = Box::leak(Box::new(own));
    let (first, message_1) =
        engine::initiator_start(own, &credential(BOB), MessageRandomness::from_os).unwrap();
    let (waiting, message_2) = answer(party(BOB), &message_1).unwrap();
    let (first, message_3) = first
        .read_message_2(&message_2)
        .unwrap()
        .write_message_3()
        .unwrap();
    let (unconfirmed, message_4) = waiting.read_message_3(&message_3, start()).unwrap();
    (first.read_message_4(&message_4).unwrap(), unconfirmed)
}

#[test]
fn a_credential_that_its_own_log_refuses_authenticates_nobody() {
    // Rule F3, with the log. Alice's log holds a rotation and her credential
    // is under the event of another history of hers: the two branches of one
    // identity. Every step up to the credential passes, and nothing is
    // authenticated.
    let forked = ALICE_FORKED.credential(1, OWN, 1, OWN);
    let own = LocalCredential::new(ALICE.transport_of(ALICE_FORKED), forked).unwrap();
    let crossed = keep(LocalParty::unchecked(own, ALICE.log(2)));
    for view in [
        RecordView::stranger(),
        PeerRecord::Accepted(&mut holding(ALICE, 2, ALICE.credential(1, OWN, 1, OWN))).view(),
    ] {
        let opened = handshake(crossed, party(BOB)).admit_as(Standing::Accepted);
        assert_eq!(
            opened.authenticate(view).err(),
            Some(failed(ProtocolError::AuthenticationFailed))
        );
    }
}

#[test]
fn a_second_history_in_the_pages_is_a_finding_and_no_session() {
    // Bob holds one history of Alice; the initiator shows another.
    let forked = party_after(ALICE_FORKED, 2, OWN, 1);
    let mut record = holding(ALICE, 2, ALICE.credential(1, OWN, 1, OWN));
    let opened = handshake(forked, party(BOB)).admit_as(Standing::Accepted);
    let mut log = read_log(
        opened.unconfirmed,
        &opened.pages,
        PeerRecord::Accepted(&mut record).view(),
    )
    .unwrap();
    let Some(monolith_protocol::v1::Finding::Conflict(evidence)) = log.take_finding() else {
        panic!("no finding");
    };
    assert!(log.take_finding().is_none());
    assert_eq!(
        log.authenticate().err(),
        Some(failed(ProtocolError::AuthenticationFailed))
    );
    assert_eq!(record.mark_conflict(&evidence), Ok(LogChange::Conflict));

    // From then on neither history opens a session.
    for side in [forked, party_after(ALICE, 2, OWN, 1)] {
        let opened = handshake(side, party(BOB)).admit_as(Standing::Accepted);
        assert!(
            opened
                .authenticate(PeerRecord::Accepted(&mut record).view())
                .is_err()
        );
    }
}

#[test]
fn a_record_that_changes_while_the_pages_arrive_decides_at_the_admission() {
    let authenticated = |view| {
        handshake(party(ALICE), party(BOB))
            .admit_as(Standing::Accepted)
            .authenticate(view)
            .unwrap()
    };
    // The view was taken before the pages; the record moved on since.
    let mut record = held(ALICE);
    let peer = authenticated(PeerRecord::Accepted(&mut record).view());
    record.take_log(&ALICE.log(2)).unwrap();
    let outcome = peer.admit(PeerRecord::Accepted(&mut record), start());
    assert!(matches!(
        outcome,
        Ok(InboundAdmission::Ended(Ended::NotHead))
    ));

    let mut record = held(ALICE);
    let peer = authenticated(PeerRecord::Accepted(&mut record).view());
    record.take_log(&ALICE.ended(1)).unwrap();
    let outcome = peer.admit(PeerRecord::Accepted(&mut record), start());
    assert!(matches!(
        outcome,
        Ok(InboundAdmission::Ended(Ended::Abandoned))
    ));

    // The user blocked the contact meanwhile: a session like a stranger's.
    let mut record = held(ALICE);
    let peer = authenticated(PeerRecord::Accepted(&mut record).view());
    let (_, admission, first) = admitted(peer, PeerRecord::Blocked).unwrap();
    assert_eq!(admission.standing, Standing::Blocked);
    assert_eq!(first, Vec::new());
}

#[test]
fn concurrent_sessions_keep_their_own_keys_and_identities() {
    // Bob talks to Alice and to Mallory at once, with the steps of the two
    // handshakes interleaved. Each session has the identity of the handshake
    // that made its keys, and a frame of one is nothing to the other.
    let with_alice = handshake(party(ALICE), party(BOB));
    let with_mallory = handshake(party(MALLORY), party(BOB));
    let from_mallory = with_mallory.admit_as(Standing::Accepted);
    let from_alice = with_alice.admit_as(Standing::Accepted);
    let mut alice = from_alice.session;
    let mut mallory = from_mallory.session;
    let (mut bob_alice, _, _) = respond(
        from_alice.unconfirmed,
        &from_alice.pages,
        PeerRecord::Accepted(&mut held(ALICE)),
    )
    .unwrap();
    let (mut bob_mallory, _, _) = respond(
        from_mallory.unconfirmed,
        &from_mallory.pages,
        PeerRecord::Accepted(&mut held(MALLORY)),
    )
    .unwrap();
    assert_eq!(bob_alice.peer_credential(), &credential(ALICE));
    assert_eq!(bob_mallory.peer_credential(), &credential(MALLORY));

    let accept = monolith_protocol::v1::body::Message::ContactAccept;
    let alice_accepts = alice.send(&accept, start()).unwrap();
    let mallory_accepts = mallory.send(&accept, start()).unwrap();
    assert_ne!(alice_accepts, mallory_accepts);
    for (session, frame) in [
        (&mut bob_alice, &alice_accepts),
        (&mut bob_mallory, &mallory_accepts),
    ] {
        let (_, received) = session.receive(frame, start()).unwrap();
        assert_eq!(received.unwrap().actions, vec![Action::Confirmed]);
    }
    // Crossed over, a frame ends the session it does not belong to, although
    // both count the same frames.
    let close = alice.close().unwrap();
    assert_eq!(
        bob_mallory.receive(&close, start()).err(),
        Some(failed(ProtocolError::FrameAuthenticationFailed))
    );
    assert_eq!(bob_alice.state(), SessionState::AuthenticatedContact);

    // The pages of one handshake do not confirm the other.
    let first = handshake(party(ALICE), party(BOB)).admit_as(Standing::Accepted);
    let second = handshake(party(MALLORY), party(BOB)).admit_as(Standing::Accepted);
    assert_eq!(
        first.unconfirmed.receive(&second.pages[0], start()).err(),
        Some(failed(ProtocolError::HandshakeFailed))
    );
}

#[test]
fn an_initiator_behind_its_log_gets_its_events_and_then_close() {
    use monolith_protocol::v1::body::Message;
    // Alice restored a backup of three events; Bob holds eleven.
    let restored = keep(ALICE.party(3, OWN, 1).restoring(true));
    let record = holding(ALICE, 11, ALICE.credential(10, OWN, 1, OWN));
    let answer = |initiator: &'static LocalParty| {
        let opened = handshake(initiator, party(BOB)).admit_as(Standing::Accepted);
        let mut unchanged = record.clone();
        let log = read_log(
            opened.unconfirmed,
            &opened.pages,
            PeerRecord::Accepted(&mut unchanged).view(),
        )
        .unwrap();
        let Authentication::Behind(mut behind) = log.authenticate().unwrap() else {
            panic!("not behind its log");
        };
        let mut frames = Vec::new();
        while let Some(frame) = behind.next_frame().unwrap() {
            frames.push(frame);
        }
        assert_eq!(behind.next_frame(), Ok(None));
        assert_eq!(unchanged, record, "nothing is stored");
        (opened.session, frames)
    };
    let (mut alice, frames) = answer(restored);
    // The events 3 to 10 in one page, and Close.
    assert_eq!(frames.len(), 2);
    let (_, received) = alice.receive(&frames[0], start()).unwrap();
    let received = received.unwrap();
    assert_eq!(received.actions, vec![Action::Restore]);
    let Message::LogPage(page) = &received.message else {
        panic!("not a page");
    };
    let monolith_identity::v1::Offer::Longer(log) = ALICE.log(3).offer(page.events()).unwrap()
    else {
        panic!("nothing new");
    };
    assert_eq!(log, ALICE.log(11));
    let (_, received) = alice.receive(&frames[1], start()).unwrap();
    assert_eq!(received.unwrap().message, Message::Close);

    // An initiator that is not restoring does not take them.
    let (mut alice, frames) = answer(party_after(ALICE, 3, OWN, 1));
    assert!(alice.receive(&frames[0], start()).is_err());
    assert_eq!(alice.state(), SessionState::Closed);
}

#[test]
fn only_an_initiator_behind_its_own_log_gets_that_answer() {
    // A credential of the head is authenticated, whoever sends it.
    let mut record = holding(ALICE, 3, ALICE.credential(2, OWN, 1, OWN));
    let view = |record: &mut HeldIdentity| PeerRecord::Accepted(record).view();
    let opened = |side| handshake(side, party(BOB)).admit_as(Standing::Accepted);
    assert!(
        opened(party_after(ALICE, 3, OWN, 1))
            .authenticate(view(&mut record))
            .is_ok()
    );
    // A stranger, or a contact Bob holds no further: an earlier credential
    // with the whole log is refused and gets nothing.
    let own = LocalCredential::new(ALICE.transport(), ALICE.credential(1, OWN, 1, OWN)).unwrap();
    let late = keep(LocalParty::unchecked(own, ALICE.log(3)));
    for held in [view(&mut record), RecordView::stranger()] {
        assert_eq!(
            opened(late).authenticate(held).err(),
            Some(failed(ProtocolError::AuthenticationFailed))
        );
    }
    // The other branch of the same identity is a conflict, not somebody
    // behind: its credential names no event that Bob holds.
    let forked = party_after(ALICE_FORKED, 2, OWN, 1);
    assert_eq!(
        opened(forked).authenticate(view(&mut record)).err(),
        Some(failed(ProtocolError::AuthenticationFailed))
    );
    // Nor does a record in conflict, or of an abandoned identity, answer.
    let mut abandoned = record.clone();
    abandoned.take_log(&ALICE.ended(3)).unwrap();
    let mut conflict = record.clone();
    conflict.take_log(&ALICE_FORKED.log(2)).unwrap();
    for mut ended in [abandoned, conflict] {
        let opened = opened(party_after(ALICE, 2, OWN, 1));
        assert!(opened.authenticate(view(&mut ended)).is_err());
    }
}

#[test]
fn a_stalled_handshake_times_out() {
    let just_in_time = after(HANDSHAKE_TIMEOUT);
    let too_late = after(HANDSHAKE_TIMEOUT + Duration::from_millis(1));
    let timed_out = Some(failed(ProtocolError::TimedOut));

    let (alice, message_1) = alice_dialing_bob();
    assert_eq!(alice.deadline(), Some(just_in_time));
    let bob = answering(party(BOB), &message_1).unwrap();
    assert_eq!(bob.deadline(), Some(just_in_time));
    let rest = message_1[56..].try_into().unwrap();

    // Message 1 arrives too late, or just in time. The clock of a handshake
    // starts when the stream is accepted, not when a message arrives.
    assert_eq!(bob.read_message_1(&rest, too_late).err(), timed_out);
    let (waiting, message_2) = answering(party(BOB), &message_1)
        .unwrap()
        .read_message_1(&rest, just_in_time)
        .unwrap();
    assert_eq!(waiting.deadline(), Some(just_in_time));

    // Message 2.
    assert_eq!(alice.read_message_2(&message_2, too_late).err(), timed_out);
    let (alice, _) = alice_dialing_bob();
    let outbound = alice.read_message_2(&message_2, just_in_time).unwrap();
    assert_eq!(outbound.deadline(), Some(just_in_time));
    let OutboundAdmission::Granted {
        handshake: alice,
        message_3,
        ..
    } = outbound
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(alice.deadline(), Some(just_in_time));

    // Message 3: a peer that sends a valid message 1 and then nothing holds
    // a pending handshake for this long and no longer.
    let message_3: &[u8; MESSAGE3_LEN] = message_3.as_bytes();
    assert!(
        answer(party(BOB), &message_1)
            .unwrap()
            .0
            .read_message_3(message_3, too_late)
            .is_err_and(|error| Some(error) == timed_out)
    );
    let (unconfirmed, message_4) = waiting.read_message_3(message_3, just_in_time).unwrap();
    assert_eq!(unconfirmed.deadline(), Some(just_in_time));

    // Message 4, and the pages that follow it.
    let mut log = alice.read_message_4(&message_4, just_in_time).unwrap();
    assert_eq!(log.deadline(), Some(just_in_time));
    let pages = pages_of(&mut log);
    assert_eq!(unconfirmed.receive(&pages[0], too_late).err(), timed_out);
}

#[test]
fn a_failing_random_source_fails_the_handshake() {
    // T-RNG-1 for the handshake. There is no fallback: without randomness no
    // ephemeral key exists and no message is produced.
    let own = LocalCredential::new(ALICE.transport(), credential(ALICE)).unwrap();
    let failing = || Err(EngineError::Randomness);
    assert_eq!(
        engine::initiator_start(&own, &credential(BOB), failing).err(),
        Some(EngineError::Randomness)
    );
    let bob = LocalCredential::new(BOB.transport(), credential(BOB)).unwrap();
    let (first, message_1) = alice_dialing_bob();
    assert_eq!(
        engine::Responder::new(&bob)
            .read_message_1(&message_1, failing)
            .err(),
        Some(EngineError::Randomness)
    );
    let (waiting, message_2) = engine::Responder::new(&bob)
        .read_message_1(&message_1, MessageRandomness::from_os)
        .unwrap();
    let outbound = first.read_message_2(&message_2, start()).unwrap();
    let OutboundAdmission::Granted { message_3, .. } = outbound
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(
        waiting
            .read_message_3(message_3.as_bytes(), || Err(EngineError::Randomness))
            .err(),
        Some(EngineError::Randomness)
    );
    assert!(encapsulation_randomness_from_os().is_ok());
    assert_eq!(
        super::super::handshake::failure(EngineError::Randomness, ProtocolError::HandshakeFailed),
        SessionError::Randomness
    );
}

#[test]
fn debug_output_of_handshake_types_shows_nothing() {
    let redacted = |value: &dyn core::fmt::Debug, name: &str| {
        assert_eq!(format!("{value:?}"), format!("{name}([redacted])"));
    };
    redacted(party(ALICE), "LocalParty");
    let (alice, message_1) = alice_dialing_bob();
    redacted(&alice, "HandshakeInitiator");
    redacted(
        &answering(party(BOB), &message_1).unwrap(),
        "HandshakeResponder",
    );
    let (waiting, message_2) = answer(party(BOB), &message_1).unwrap();
    redacted(&waiting, "HandshakeResponderFinal");
    let outbound = alice.read_message_2(&message_2, start()).unwrap();
    redacted(&outbound, "OutboundPeer");
    let OutboundAdmission::Granted {
        handshake,
        message_3,
        ..
    } = outbound
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap()
    else {
        panic!("refused");
    };
    redacted(&message_3, "Message3");
    redacted(&handshake, "OutboundHandshake");
    let (unconfirmed, message_4) = waiting
        .read_message_3(message_3.as_bytes(), start())
        .unwrap();
    redacted(&unconfirmed, "UnconfirmedPeer");
    let mut log = handshake.read_message_4(&message_4, start()).unwrap();
    redacted(&log, "OutboundLog");
    let pages = pages_of(&mut log);
    let claimed = confirm(unconfirmed, &pages[0]).unwrap();
    redacted(&claimed, "ClaimedPeer");
    let inbound = claimed.follow(RecordView::stranger()).unwrap();
    redacted(&inbound, "InboundLog");
    let Authentication::Peer(peer) = inbound.authenticate().unwrap() else {
        panic!("behind its log");
    };
    redacted(&peer, "InboundPeer");

    // A session prints its state and its counters, and that is all: no key,
    // no identity, no credential, no standing.
    let (session, _) = log.finish(start()).unwrap();
    assert_eq!(
        format!("{session:?}"),
        concat!(
            "AuthenticatedSession { state: AuthenticatedUnknown, ",
            "sent: Traffic { frames: 1, bytes: 8208 }, ",
            "received: Traffic { frames: 0, bytes: 0 }, failed: false, .. }",
        )
    );
}
