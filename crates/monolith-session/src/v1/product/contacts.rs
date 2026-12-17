//! Authorization after authentication: contact confirmation, the
//! stale-card rule, and what a peer can observe about its standing, with
//! two real sessions and the bytes that cross between them.
//!
//! Handshakes in these tests use fixed ephemeral keys. Two runs with the
//! same parties therefore have the same keys, and "the peer sees the same
//! thing" can be checked byte for byte on what one side writes.

use std::collections::VecDeque;

use monolith_protocol::ProtocolError;
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    Admission, Card, CredentialChange, HeldIdentity, Holding, MessageType, PeerRecord, RecordView,
    SessionState, Standing, VerifiedCredential,
};

use super::super::testing::{
    ALICE, BOB, History, MALLORY, OTHER, OWN, Opened, Pair, card, card_for, chat, connect,
    credential, credential_of, handshake, held, holding, keep, party, party_with, request_with,
    respond, start,
};
use super::super::{AuthenticatedSession, LocalParty, OutboundAdmission};
use crate::SessionError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Side {
    Alice,
    Bob,
}

/// Two parties after a handshake, with everything each of them wrote to
/// the stream and was told to do.
struct Run {
    alice: AuthenticatedSession,
    bob: AuthenticatedSession,
    /// The frames each side wrote, in order.
    from_alice: Vec<Vec<u8>>,
    from_bob: Vec<Vec<u8>>,
    alice_actions: Vec<Action>,
    bob_actions: Vec<Action>,
    /// What Bob decided about Alice from his record and her card.
    admission: Admission,
    /// The contact requests that reached each side.
    requests_at_bob: Vec<Message>,
    /// A violation that ended a session, if there was one.
    violation: Option<(Side, SessionError)>,
    /// The capability Alice puts into a request.
    invitation: Option<InvitationCapability>,
    alice_card: Card,
}

impl Run {
    /// Alice dials Bob. `alice_party` is what Alice presents; she holds
    /// Bob with `alice_holds_bob`, and Bob holds `bob_record` about her.
    /// Both sides then do what their sessions tell them to, until nothing
    /// is left to send.
    fn new(
        alice_party: &'static LocalParty,
        alice_holds_bob: Standing,
        bob_record: PeerRecord<'_>,
    ) -> Self {
        Self::invited(alice_party, None, alice_holds_bob, bob_record)
    }

    /// Alice dials Bob as a requested contact and then sends nothing. An
    /// initiator that holds no contact record of Bob sends no message 3, so
    /// this is the closest to one that still reaches Bob, and what Bob sends
    /// to it is what matters.
    fn silent(alice_party: &'static LocalParty, bob_record: PeerRecord<'_>) -> Self {
        Self::invited(alice_party, None, Standing::None, bob_record)
    }

    /// The same, with the invitation capability in the card of Bob that
    /// Alice was given, which a request she sends carries. With a standing
    /// that is not a contact's, Alice is [`Self::silent`].
    fn invited(
        alice_party: &'static LocalParty,
        capability: Option<[u8; 16]>,
        alice_holds_bob: Standing,
        bob_record: PeerRecord<'_>,
    ) -> Self {
        let silent = !alice_holds_bob.is_contact();
        let mut bob = given(BOB, capability);
        let record = if alice_holds_bob == Standing::Accepted {
            PeerRecord::Accepted(&mut bob)
        } else {
            PeerRecord::Requested(&mut bob)
        };
        let opened = handshake(alice_party, party(BOB)).admit(record).unwrap();
        let Opened {
            session: alice,
            first: alice_first,
            unconfirmed,
            pages,
            ..
        } = opened;
        let alice_first = if silent { Vec::new() } else { alice_first };
        let (bob, admission, bob_first) = respond(unconfirmed, &pages, bob_record).unwrap();
        let mut run = Self {
            alice,
            bob,
            from_alice: Vec::new(),
            from_bob: Vec::new(),
            alice_actions: Vec::new(),
            bob_actions: Vec::new(),
            admission,
            requests_at_bob: Vec::new(),
            violation: None,
            invitation: capability.map(InvitationCapability::from_bytes),
            alice_card: alice_party.card(),
        };
        let mut wire = VecDeque::new();
        run.act(Side::Alice, alice_first, &mut wire);
        run.act(Side::Bob, bob_first, &mut wire);
        run.drain(wire);
        run
    }

    /// Carries out what a side was told to do and puts what it sends on
    /// the wire.
    fn act(&mut self, side: Side, actions: Vec<Action>, wire: &mut VecDeque<(Side, Vec<u8>)>) {
        for action in &actions {
            let frame = match (action, side) {
                (Action::SendContactAccept, Side::Alice) => {
                    self.alice.send(&Message::ContactAccept, start()).unwrap()
                }
                (Action::SendContactAccept, Side::Bob) => {
                    self.bob.send(&Message::ContactAccept, start()).unwrap()
                }
                (Action::SendContactRequest, Side::Alice) => {
                    let request = request_with(self.alice_card.clone(), self.invitation.clone());
                    self.alice.send(&request, start()).unwrap()
                }
                (Action::SendContactRequest, Side::Bob) => self
                    .bob
                    .send(&request_with(card(BOB), None), start())
                    .unwrap(),
                (Action::SendClose, Side::Alice) => self.alice.close().unwrap(),
                (Action::SendClose, Side::Bob) => self.bob.close().unwrap(),
                _ => continue,
            };
            self.put(side, frame, wire);
        }
        match side {
            Side::Alice => self.alice_actions.extend(actions),
            Side::Bob => self.bob_actions.extend(actions),
        }
    }

    fn put(&mut self, from: Side, frame: Vec<u8>, wire: &mut VecDeque<(Side, Vec<u8>)>) {
        match from {
            Side::Alice => {
                self.from_alice.push(frame.clone());
                wire.push_back((Side::Bob, frame));
            }
            Side::Bob => {
                self.from_bob.push(frame.clone());
                wire.push_back((Side::Alice, frame));
            }
        }
    }

    fn drain(&mut self, mut wire: VecDeque<(Side, Vec<u8>)>) {
        while let Some((to, frame)) = wire.pop_front() {
            let session = match to {
                Side::Alice => &mut self.alice,
                Side::Bob => &mut self.bob,
            };
            match session.receive(&frame, start()) {
                Ok((used, received)) => {
                    assert_eq!(used, frame.len());
                    if let Some(received) = received {
                        if to == Side::Bob && matches!(received.message, Message::ContactRequest(_))
                        {
                            self.requests_at_bob.push(received.message.clone());
                        }
                        self.act(to, received.actions, &mut wire);
                    }
                }
                Err(error) => {
                    // A violation: the stream is closed and nothing is sent.
                    self.violation = Some((to, error));
                    break;
                }
            }
        }
    }

    /// Alice sends a message that her session would not let her send.
    fn alice_breaks_the_rules(&mut self, message: &Message) {
        let frame = self.alice.seal_unchecked(message);
        let mut wire = VecDeque::new();
        self.put(Side::Alice, frame, &mut wire);
        self.drain(wire);
    }

    fn confirmed(&self) -> bool {
        self.alice.state() == SessionState::AuthenticatedContact
            && self.bob.state() == SessionState::AuthenticatedContact
    }
}

/// Alice with her usual credential.
fn usual(alice_holds_bob: Standing, bob_record: PeerRecord<'_>) -> Run {
    Run::new(party(ALICE), alice_holds_bob, bob_record)
}

/// What is held of a contact whose usual card, with this capability, the
/// user imported, and whose credential was fetched with it.
fn given(of: History, capability: Option<[u8; 16]>) -> HeldIdentity {
    let card = card_for(&credential(of), capability);
    let mut held = HeldIdentity::of_card(&card);
    held.fetched(Holding::Requested, &card, &of.log(1), Some(&credential(of)))
        .unwrap();
    held
}

/// The user imports the card of `successor`, and its credential is fetched.
fn import(
    held: &mut HeldIdentity,
    of: History,
    successor: &VerifiedCredential,
) -> CredentialChange {
    let card = card_for(successor, None);
    held.import(&card, Holding::Accepted).unwrap();
    held.fetched(Holding::Accepted, &card, &of.log(1), Some(successor))
        .unwrap()
        .1
        .unwrap()
}

/// What is held of an identity that states exactly `credential`.
fn pinned(of: History, credential: VerifiedCredential) -> HeldIdentity {
    holding(of, 1, credential)
}

/// The credential that stands for a contact.
fn active(held: &HeldIdentity) -> &VerifiedCredential {
    held.credentials().active().credential().unwrap()
}

#[test]
fn accepted_contacts_confirm_each_other() {
    let run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held(ALICE)));
    assert!(run.confirmed());
    assert_eq!(
        run.alice_actions,
        vec![Action::SendContactAccept, Action::Confirmed]
    );
    assert_eq!(run.bob_actions, run.alice_actions);
    assert_eq!(run.admission.change, Some(CredentialChange::Unchanged));
    // One frame of one block in each direction.
    assert_eq!(run.from_alice.len(), 1);
    assert_eq!(run.from_bob.len(), 1);
    assert_eq!(run.from_alice[0].len(), 1042);
    assert_eq!(run.from_bob[0].len(), 1042);
}

#[test]
fn crossing_requests_accept_each_other() {
    // T-CONTACT-2 over real sessions.
    let run = usual(Standing::Requested, PeerRecord::Requested(&mut held(ALICE)));
    assert!(run.confirmed());
    let expected = vec![
        Action::SendContactRequest,
        Action::MarkAccepted,
        Action::SendContactAccept,
        Action::Confirmed,
    ];
    assert_eq!(run.alice_actions, expected);
    assert_eq!(run.bob_actions, expected);
    assert_eq!(run.alice.standing(), Standing::Accepted);
    assert_eq!(run.bob.standing(), Standing::Accepted);
}

#[test]
fn every_pair_of_records_ends_consistently() {
    // A session is confirmed on both sides or on neither, and exactly
    // when each side holds the other as requested or accepted.
    let standings = [
        Standing::None,
        Standing::Declined,
        Standing::Blocked,
        Standing::Requested,
        Standing::Accepted,
    ];
    // An initiator that does not hold the responder as a contact sends no
    // message 3, so no session exists on either side.
    for alice_holds_bob in [Standing::None, Standing::Declined, Standing::Blocked] {
        let record = match alice_holds_bob {
            Standing::Declined => PeerRecord::Declined,
            Standing::Blocked => PeerRecord::Blocked,
            _ => PeerRecord::None,
        };
        let refused = handshake(party(ALICE), party(BOB))
            .outbound
            .admit(record)
            .unwrap();
        let OutboundAdmission::Refused(admission) = refused else {
            panic!("message 3 to a peer that is not a contact");
        };
        assert_eq!(admission.standing, alice_holds_bob);
    }
    for alice_holds_bob in [Standing::Requested, Standing::Accepted] {
        for bob_holds_alice in standings {
            let mut held = held(ALICE);
            let bob_record = match bob_holds_alice {
                Standing::Declined => PeerRecord::Declined,
                Standing::Blocked => PeerRecord::Blocked,
                Standing::Requested => PeerRecord::Requested(&mut held),
                Standing::Accepted => PeerRecord::Accepted(&mut held),
                _ => PeerRecord::None,
            };
            let run = usual(alice_holds_bob, bob_record);
            let pair = format!("{alice_holds_bob:?} / {bob_holds_alice:?}");
            let expected = alice_holds_bob.is_contact() && run.admission.standing.is_contact();
            assert_eq!(run.confirmed(), expected, "{pair}");
            assert!(run.violation.is_none(), "{pair}");
            for (actions, session) in [
                (&run.alice_actions, &run.alice),
                (&run.bob_actions, &run.bob),
            ] {
                assert!(!actions.contains(&Action::Deliver), "{pair}");
                assert_eq!(actions.contains(&Action::Confirmed), expected, "{pair}");
                let state = session.state();
                assert!(
                    expected == (state == SessionState::AuthenticatedContact),
                    "{pair}: {state:?}"
                );
            }
        }
    }
}

#[test]
fn a_card_older_than_the_active_one_opens_a_contact_session_only_with_the_active_key() {
    // Bob holds Alice's credential of epoch 2. Alice presents her credential
    // of epoch 1 with the same transport keys: she holds the keys that stand
    // for her, and is the contact, with a credential that is not taken.
    let newer = credential_of(ALICE, OWN, 2);
    let mut held = pinned(ALICE, newer.clone());
    let run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held));
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::Accepted,
            change: Some(CredentialChange::Superseded)
        }
    );
    assert!(run.confirmed());
    assert_eq!(active(&held), &newer);

    // The stale-credential rule. Bob holds a credential of epoch 2 with
    // other keys. Whoever presents Alice's credential of epoch 1 holds the
    // transport keys it states and a valid signature, and is still not a
    // contact for this session.
    let other = credential_of(ALICE, OTHER, 2);
    let run = usual(
        Standing::Accepted,
        PeerRecord::Accepted(&mut pinned(ALICE, other.clone())),
    );
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::StaleCredential,
            change: Some(CredentialChange::Stale)
        }
    );
    assert!(!run.confirmed());
    // Bob sent nothing before Alice's ContactAccept and answered it with
    // Close. Alice was told nothing else.
    assert_eq!(run.bob_actions, vec![Action::SendClose]);
    assert_eq!(
        run.alice_actions,
        vec![Action::SendContactAccept, Action::Disconnect]
    );
    assert_eq!(run.from_bob.len(), 1);

    // The same for a pending request.
    let run = usual(
        Standing::Requested,
        PeerRecord::Requested(&mut pinned(ALICE, other)),
    );
    assert_eq!(run.admission.standing, Standing::StaleCredential);
    assert!(!run.confirmed());
    assert_eq!(run.bob_actions, vec![Action::SendClose]);
}

/// What Bob holds of Alice after her own transport keys were retired: the
/// credential of epoch 2 with other keys is active.
fn held_alice_after_rotation() -> HeldIdentity {
    let mut held = held(ALICE);
    let successor = credential_of(ALICE, OTHER, 2);
    assert_eq!(
        import(&mut held, ALICE, &successor),
        CredentialChange::Pending
    );
    held.confirm(&successor).unwrap();
    assert_eq!(active(&held), &successor);
    held
}

#[test]
fn a_retired_transport_key_is_useless_against_a_contact_that_knows_the_new_one() {
    // Alice replaced her transport key, and Bob has made the new one
    // active. Someone who obtained the old private key dials Bob with the
    // old card.
    let mut held = held_alice_after_rotation();
    let run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held));
    assert_eq!(run.admission.standing, Standing::StaleCredential);
    assert!(!run.confirmed());
    assert!(!run.bob_actions.contains(&Action::Deliver));
    assert!(!run.bob_actions.contains(&Action::Confirmed));

    // A fresh attempt that goes straight to a chat message is a violation,
    // as it is for any peer that is not a contact.
    let mut run = Run::silent(party(ALICE), PeerRecord::Accepted(&mut held));
    run.alice_breaks_the_rules(&chat("as Alice"));
    assert_eq!(
        run.violation,
        Some((
            Side::Bob,
            SessionError::Protocol(ProtocolError::MessageNotPermitted)
        ))
    );
    assert!(run.bob_actions.is_empty());

    // The retired key with a card of a higher epoch, which whoever also
    // holds the identity key could sign, is refused as well.
    let run = Run::new(
        party_with(ALICE, OWN, 7),
        Standing::Accepted,
        PeerRecord::Accepted(&mut held),
    );
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::StaleCredential,
            change: Some(CredentialChange::Stale)
        }
    );

    // The holder of the new key, with the new card, is the contact.
    let new_alice = party_with(ALICE, OTHER, 2);
    let run = Run::new(
        new_alice,
        Standing::Accepted,
        PeerRecord::Accepted(&mut held),
    );
    assert_eq!(run.admission.change, Some(CredentialChange::Unchanged));
    assert!(run.confirmed());
}

#[test]
fn a_new_key_shown_without_continuity_does_not_lock_out_the_active_one() {
    // Bob holds Alice's first card. A card of epoch 2 with another key,
    // signed by Alice's identity key, is presented in a handshake that
    // proves the new key. Nothing announced it on a session made with
    // the active key: it may come from whoever copied Alice's identity
    // key. It is held as pending and gives no standing.
    let mut held = held(ALICE);
    let successor = credential_of(ALICE, OTHER, 2);
    let run = Run::new(
        party_with(ALICE, OTHER, 2),
        Standing::Accepted,
        PeerRecord::Accepted(&mut held),
    );
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::PendingSuccessor,
            change: Some(CredentialChange::Pending)
        }
    );
    assert!(!run.confirmed());
    assert_eq!(run.bob_actions, vec![Action::SendClose]);
    assert_eq!(held.credentials().pending_successor(), Some(&successor));

    // The holder of the active key is still the contact.
    let run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held));
    assert_eq!(run.admission.change, Some(CredentialChange::Unchanged));
    assert!(run.confirmed());

    // Once the user confirms the new key, it is the contact, and the old
    // one is refused.
    held.confirm(&successor).unwrap();
    let run = Run::new(
        party_with(ALICE, OTHER, 2),
        Standing::Accepted,
        PeerRecord::Accepted(&mut held),
    );
    assert!(run.confirmed());
    let run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held));
    assert_eq!(run.admission.standing, Standing::StaleCredential);
    assert!(!run.confirmed());
}

#[test]
fn a_dialed_credential_that_was_superseded_meanwhile_gives_no_contact_session() {
    // Alice dials Bob with the credential she holds. While the dial is in
    // progress Bob's keys change for her: newer ones became active. The
    // responder has then proved keys that Alice no longer accepts. The
    // record passed here is the one Alice holds after message 2.
    let mut record = held(BOB);
    let successor = credential_of(BOB, OTHER, 2);
    import(&mut record, BOB, &successor);
    record.confirm(&successor).unwrap();
    let refused = handshake(party(ALICE), party(BOB))
        .outbound
        .admit(PeerRecord::Accepted(&mut record))
        .unwrap();
    // No message 3 and no session: the responder learns nothing of Alice.
    let OutboundAdmission::Refused(admission) = refused else {
        panic!("message 3 to retired keys");
    };
    assert_eq!(
        admission,
        Admission {
            standing: Standing::StaleCredential,
            change: Some(CredentialChange::Stale)
        }
    );

    // The credential that was dialed states the active keys: the record
    // decides.
    let opened = handshake(party(ALICE), party(BOB))
        .admit(PeerRecord::Accepted(&mut held(BOB)))
        .unwrap();
    assert_eq!(opened.admission.change, Some(CredentialChange::Unchanged));
    assert_eq!(opened.first, vec![Action::SendContactAccept]);

    // A record without credentials: no comparison, and no message 3.
    let refused = handshake(party(ALICE), party(BOB))
        .outbound
        .admit(PeerRecord::Blocked)
        .unwrap();
    let OutboundAdmission::Refused(admission) = refused else {
        panic!("message 3 to a blocked identity");
    };
    assert_eq!(admission.standing, Standing::Blocked);
    assert_eq!(admission.change, None);

    // The record of another identity is refused.
    assert_eq!(
        handshake(party(ALICE), party(BOB))
            .outbound
            .admit(PeerRecord::Accepted(&mut held(MALLORY)))
            .err(),
        Some(SessionError::Protocol(ProtocolError::IdentityMismatch))
    );
}

#[test]
fn a_card_that_contradicts_the_pinned_one_does_not_open_a_contact_session() {
    // Same epoch, another transport key: the identity signed two
    // statements for one epoch. Bob keeps what he has and is told about
    // the conflict; the peer is told nothing.
    let other = credential_of(ALICE, OTHER, 1);
    let run = usual(
        Standing::Accepted,
        PeerRecord::Accepted(&mut pinned(ALICE, other)),
    );
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::StaleCredential,
            change: Some(CredentialChange::Conflict)
        }
    );
    assert!(!run.confirmed());

    // Same epoch and transport key, another endpoint.
    let other = ALICE.credential(0, OWN, 1, OTHER);
    let run = usual(
        Standing::Accepted,
        PeerRecord::Accepted(&mut pinned(ALICE, other)),
    );
    assert_eq!(run.admission.change, Some(CredentialChange::Conflict));
    assert_eq!(run.admission.standing, Standing::StaleCredential);
}

#[test]
fn a_newer_card_with_the_active_key_keeps_the_contact() {
    // Alice presents a card of epoch 3 with her current key and a new
    // endpoint; Bob holds epoch 1. The transport credential did not
    // change. The session is a contact session, the card is the active
    // one from now on, and where Bob dials is left to the user.
    let mut held = held(ALICE);
    let newer = ALICE.credential(0, OWN, 3, OTHER);
    let alice = keep(LocalParty::new(ALICE.transport(), newer.clone(), ALICE.log(1)).unwrap());
    let run = Run::new(alice, Standing::Accepted, PeerRecord::Accepted(&mut held));
    assert_eq!(
        run.admission,
        Admission {
            standing: Standing::Accepted,
            change: Some(CredentialChange::Advanced)
        }
    );
    assert!(run.confirmed());
    assert_eq!(active(&held), &newer);
    assert!(held.credentials().retired().is_none());
}

#[test]
fn peers_that_are_not_contacts_see_the_same_bytes_whatever_the_reason() {
    // T-ORACLE-1 on the wire. Bob holds no record of Alice, declined her,
    // blocked her, or holds her as a contact and is shown a stale or
    // conflicting card. For each thing Alice can do, everything Bob
    // writes is identical in all cases, down to the bytes, and so is what
    // Alice's side is told to do.
    let mut held_newer = pinned(ALICE, credential_of(ALICE, OTHER, 2));
    let mut held_conflicting = pinned(ALICE, credential_of(ALICE, OTHER, 1));
    let cases = [
        "none",
        "declined",
        "blocked",
        "accepted, newer",
        "requested, newer",
        "accepted, conflicting",
    ];
    fn record<'a>(
        case: &str,
        newer: &'a mut HeldIdentity,
        conflicting: &'a mut HeldIdentity,
    ) -> PeerRecord<'a> {
        match case {
            "declined" => PeerRecord::Declined,
            "blocked" => PeerRecord::Blocked,
            "accepted, newer" => PeerRecord::Accepted(newer),
            "requested, newer" => PeerRecord::Requested(newer),
            "accepted, conflicting" => PeerRecord::Accepted(conflicting),
            _ => PeerRecord::None,
        }
    }
    for alice_holds_bob in [Standing::None, Standing::Requested, Standing::Accepted] {
        let reference = usual(alice_holds_bob, PeerRecord::None);
        for name in cases {
            let run = usual(
                alice_holds_bob,
                record(name, &mut held_newer, &mut held_conflicting),
            );
            let case = format!("{alice_holds_bob:?} against {name}");
            assert!(!run.admission.standing.is_contact(), "{case}");
            assert_eq!(run.from_bob, reference.from_bob, "{case}");
            assert_eq!(run.alice_actions, reference.alice_actions, "{case}");
            assert_eq!(run.alice.state(), reference.alice.state(), "{case}");
            assert_eq!(run.bob.state(), reference.bob.state(), "{case}");
            assert!(run.violation.is_none(), "{case}");
            // The only difference is whether Bob looks at a request
            // afterwards, which is not visible.
            let visible = |actions: &[Action]| -> Vec<Action> {
                actions
                    .iter()
                    .copied()
                    .filter(|action| action.is_visible_to_peer())
                    .collect()
            };
            assert_eq!(
                visible(&run.bob_actions),
                visible(&reference.bob_actions),
                "{case}"
            );
        }
    }

    // A peer that breaks the rules gets the same treatment in every case
    // as well: the stream is closed and nothing is written.
    for name in cases {
        let mut run = Run::silent(
            party(ALICE),
            record(name, &mut held_newer, &mut held_conflicting),
        );
        run.alice_breaks_the_rules(&chat("hello"));
        assert_eq!(
            run.violation,
            Some((
                Side::Bob,
                SessionError::Protocol(ProtocolError::MessageNotPermitted)
            )),
            "{name}"
        );
        assert!(run.from_bob.is_empty(), "{name}");
    }

    // A new key without continuity: the peer sees what a stranger with
    // that key sees.
    let successor = party_with(ALICE, OTHER, 2);
    for alice_holds_bob in [Standing::None, Standing::Requested, Standing::Accepted] {
        let reference = Run::new(successor, alice_holds_bob, PeerRecord::None);
        let run = Run::new(
            successor,
            alice_holds_bob,
            PeerRecord::Accepted(&mut held(ALICE)),
        );
        assert_eq!(run.admission.standing, Standing::PendingSuccessor);
        assert_eq!(run.from_bob, reference.from_bob, "{alice_holds_bob:?}");
        assert_eq!(run.alice_actions, reference.alice_actions);
        assert_eq!(run.bob.state(), reference.bob.state());
    }
}

#[test]
fn a_request_is_answered_with_close_before_it_is_considered() {
    let run = usual(Standing::Requested, PeerRecord::None);
    assert_eq!(
        run.bob_actions,
        vec![Action::SendClose, Action::ConsiderRequest]
    );
    assert_eq!(
        run.alice_actions,
        vec![Action::SendContactRequest, Action::Disconnect]
    );
    assert_eq!(run.bob.state(), SessionState::Closing);
    assert_eq!(run.alice.state(), SessionState::Closed);
    // The request reached Bob complete: the card is the one Alice
    // presented in the handshake.
    assert_eq!(run.requests_at_bob.len(), 1);
    let Message::ContactRequest(request) = &run.requests_at_bob[0] else {
        panic!("not a request");
    };
    assert!(
        run.bob
            .peer_credential()
            .credential()
            .states_card(&request.card)
    );
    // And so is her log, for the queue.
    assert_eq!(run.bob.peer_log(), Some(&ALICE.log(1)));

    // A declined or blocked identity is not considered again.
    for record in [PeerRecord::Declined, PeerRecord::Blocked] {
        assert_eq!(
            usual(Standing::Requested, record).bob_actions,
            vec![Action::SendClose]
        );
    }
}

#[test]
fn an_invitation_capability_changes_nothing_a_requester_can_see() {
    // The capability is inside the encrypted request and is looked at
    // after the Close, by the layer that holds the valid ones. Whatever
    // it is, the session answers in the same way. Alice sends the
    // capability of the card she was given; the three cards below are
    // cards of Bob with no capability and with two different ones.
    let reference = usual(Standing::Requested, PeerRecord::None);
    assert_eq!(reference.from_alice[0].len(), 1042);
    for bytes in [[0x11_u8; 16], [0xEE; 16]] {
        let capability = InvitationCapability::from_bytes(bytes);
        let run = Run::invited(
            party(ALICE),
            Some(bytes),
            Standing::Requested,
            PeerRecord::None,
        );
        assert_eq!(run.from_bob, reference.from_bob);
        assert_eq!(run.bob_actions, reference.bob_actions);
        assert_eq!(run.alice_actions, reference.alice_actions);
        assert_eq!(run.bob.state(), reference.bob.state());

        // It arrived intact, and it was never on the wire in clear.
        let Message::ContactRequest(request) = &run.requests_at_bob[0] else {
            panic!("not a request");
        };
        assert_eq!(request.invitation, Some(capability));
        for frame in &run.from_alice {
            assert!(!frame.windows(16).any(|window| window == bytes));
            // With or without a capability a request is one frame of one
            // block.
            assert_eq!(frame.len(), 1042);
        }
    }
}

#[test]
fn a_request_carries_the_invitation_for_this_peer_and_no_other() {
    // PROTOCOL.md 8.3: the capability in a request is the one in the card
    // of the peer that is asked. A capability that the user was given by
    // somebody else is not sent here, and none is made up.
    let capability = [0x11_u8; 16];
    let other = Some(InvitationCapability::from_bytes([0x22; 16]));
    let opened = handshake(party(ALICE), party(BOB))
        .admit(PeerRecord::Requested(&mut given(BOB, Some(capability))))
        .unwrap();
    let mut alice = opened.session;
    assert_eq!(opened.first, vec![Action::SendContactRequest]);
    for wrong in [other.clone(), None] {
        assert_eq!(
            alice.send(&request_with(card(ALICE), wrong), start()).err(),
            Some(SessionError::InvalidMessage)
        );
    }
    let right = Some(InvitationCapability::from_bytes(capability));
    assert!(
        alice
            .send(&request_with(card(ALICE), right.clone()), start())
            .is_ok()
    );

    // A card without a capability: the request has none.
    let mut alice = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Requested)
        .session;
    assert_eq!(
        alice.send(&request_with(card(ALICE), other), start()).err(),
        Some(SessionError::InvalidMessage)
    );
    assert!(
        alice
            .send(&request_with(card(ALICE), None), start())
            .is_ok()
    );

    // The side that was dialed asks with the capability of the card it
    // holds of the peer. Bob imported a card of Alice with a capability,
    // and Alice dialed first.
    let mut held = given(ALICE, Some(capability));
    let (mut bob, _, first) = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Accepted)
        .admitted(PeerRecord::Requested(&mut held))
        .unwrap();
    assert_eq!(first, vec![Action::SendContactRequest]);
    assert_eq!(
        bob.send(&request_with(card(BOB), None), start()).err(),
        Some(SessionError::InvalidMessage)
    );
    assert!(bob.send(&request_with(card(BOB), right), start()).is_ok());
}

#[test]
fn a_request_is_sent_once_on_a_session() {
    // PROTOCOL.md 6.4. The peer would end the session over a second one,
    // so the local side does not send it.
    let mut alice = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Requested)
        .session;
    let request = request_with(card(ALICE), None);
    assert!(alice.may_send(MessageType::ContactRequest));
    assert!(alice.send(&request, start()).is_ok());
    assert!(!alice.may_send(MessageType::ContactRequest));
    assert_eq!(
        alice.send(&request, start()).err(),
        Some(SessionError::NotPermitted)
    );
    // A request that was refused before it was encrypted does not count.
    let mut alice = handshake(party(ALICE), party(BOB))
        .admit_as(Standing::Requested)
        .session;
    assert!(
        alice
            .send(&request_with(card(MALLORY), None), start())
            .is_err()
    );
    assert!(alice.send(&request, start()).is_ok());
}

#[test]
fn nothing_is_sent_on_a_confirmed_session_before_the_local_accept() {
    // The peer's ContactAccept confirms the session on this side. The
    // peer confirms it when it sees ours, and takes application messages
    // only then. So ours goes first.
    let Pair {
        initiator: mut alice,
        responder: mut bob,
        ..
    } = connect(Standing::Accepted, PeerRecord::Accepted(&mut held(ALICE)));

    // Bob's accept arrives before Alice has sent hers.
    let from_bob = bob.send(&Message::ContactAccept, start()).unwrap();
    let received = alice.receive(&from_bob, start()).unwrap().1.unwrap();
    assert_eq!(received.actions, vec![Action::Confirmed]);
    assert_eq!(alice.state(), SessionState::AuthenticatedContact);
    for message_type in MessageType::ALL {
        let allowed = message_type == MessageType::ContactAccept;
        assert_eq!(alice.may_send(message_type), allowed, "{message_type:?}");
    }
    assert_eq!(
        alice.send(&chat("too early"), start()).err(),
        Some(SessionError::NotPermitted)
    );

    // After her accept everything a confirmed session carries may go.
    let from_alice = alice.send(&Message::ContactAccept, start()).unwrap();
    let hello = alice.send(&chat("hello"), start()).unwrap();
    assert!(bob.receive(&from_alice, start()).unwrap().1.is_some());
    let received = bob.receive(&hello, start()).unwrap().1.unwrap();
    assert_eq!(received.actions, vec![Action::Deliver]);
}

#[test]
fn a_record_of_another_identity_is_refused() {
    let opened = handshake(party(ALICE), party(BOB)).admit_as(Standing::Accepted);
    let inbound = opened.authenticate(RecordView::stranger()).unwrap();
    assert_eq!(
        inbound
            .admit(PeerRecord::Accepted(&mut held(MALLORY)), start())
            .err(),
        Some(SessionError::Protocol(ProtocolError::IdentityMismatch))
    );
}

#[test]
fn a_contact_that_is_blocked_while_connected_sees_an_ordinary_close() {
    let mut run = usual(Standing::Accepted, PeerRecord::Accepted(&mut held(ALICE)));
    assert!(run.confirmed());
    let close = run.bob.block_peer().unwrap();
    assert_eq!(run.bob.standing(), Standing::Blocked);
    let (_, received) = run.alice.receive(&close, start()).unwrap();
    let received = received.unwrap();
    assert_eq!(received.message, Message::Close);
    assert_eq!(received.actions, vec![Action::Disconnect]);

    // On the next session Alice is one of the peers that are not contacts.
    let run = usual(Standing::Accepted, PeerRecord::Blocked);
    assert!(!run.confirmed());
    assert_eq!(run.bob_actions, vec![Action::SendClose]);
}
