use super::super::testing::{ALICE, ALICE_FORKED, History, MALLORY, capability, transport};
use super::*;

/// The transport keys of Alice's credentials, by name.
const T1: u8 = 1;
const T2: u8 = 2;
const T3: u8 = 3;
const T4: u8 = 4;

const KINDS: [RecordKind; 5] = [
    RecordKind::None,
    RecordKind::Declined,
    RecordKind::Blocked,
    RecordKind::Requested,
    RecordKind::Accepted,
];

/// A credential of Alice under the event `n` of her log, at her usual
/// endpoint.
fn alice(n: u8, key: u8, epoch: u64) -> VerifiedCredential {
    ALICE.credential(n, key, epoch, 1)
}

/// A contact whose request was accepted: Alice's log of `count` events, and
/// T1 at `epoch` under its head.
fn contact(count: u8, epoch: u64) -> HeldIdentity {
    HeldIdentity::of_request(ALICE.log(count), alice(count - 1, T1, epoch)).unwrap()
}

/// Alice's record in the tests of the standing table: T1 active at epoch 3,
/// T2 announced at epoch 5, T3 pending at epoch 6, T4 retired.
fn full() -> HeldIdentity {
    let log = ALICE.log(1);
    let mut held = HeldIdentity::of_request(log.clone(), alice(0, T4, 1)).unwrap();
    for (key, epoch) in [(T1, 3), (T2, 5)] {
        held.announced(&alice(0, T4, 1), &alice(0, key, epoch))
            .or_else(|_| held.announced(&alice(0, T1, 3), &alice(0, key, epoch)))
            .unwrap();
        if key == T1 {
            admit(&mut held, &alice(0, T1, 3), None).unwrap();
        }
    }
    held.announced(&alice(0, T1, 3), &alice(0, T2, 5)).unwrap();
    admit(&mut held, &alice(0, T3, 6), None).unwrap();
    let credentials = held.credentials();
    assert_eq!(credentials.active().credential(), Some(&alice(0, T1, 3)));
    assert_eq!(credentials.authorized_successor(), Some(&alice(0, T2, 5)));
    assert_eq!(credentials.pending_successor(), Some(&alice(0, T3, 6)));
    assert_eq!(credentials.retired(), Some(&transport(T4).commitment()));
    held
}

/// Admits as an accepted contact.
fn admit(
    held: &mut HeldIdentity,
    credential: &VerifiedCredential,
    log: Option<&KeyLog>,
) -> Result<Admission, Ended> {
    PeerRecord::Accepted(held).admit(credential, log).unwrap()
}

fn record(kind: RecordKind, held: &mut HeldIdentity) -> PeerRecord<'_> {
    match kind {
        RecordKind::None => PeerRecord::None,
        RecordKind::Declined => PeerRecord::Declined,
        RecordKind::Blocked => PeerRecord::Blocked,
        RecordKind::Requested => PeerRecord::Requested(held),
        RecordKind::Accepted => PeerRecord::Accepted(held),
    }
}

/// The table of section 6.2, for each kind of record, whether the peer
/// brought its log or the local side dialed it.
#[test]
fn every_kind_of_record_and_every_credential() {
    let cases = [
        (alice(0, T1, 3), CredentialChange::Unchanged, true),
        (alice(0, T1, 2), CredentialChange::Superseded, true),
        (alice(0, T1, 4), CredentialChange::Advanced, true),
        (alice(0, T2, 5), CredentialChange::Promoted, true),
        (alice(0, T2, 7), CredentialChange::Promoted, true),
        (alice(0, 5, 8), CredentialChange::Pending, false),
        (alice(0, 5, 3), CredentialChange::Conflict, false),
        (alice(0, 5, 5), CredentialChange::Conflict, false),
        (alice(0, 5, 4), CredentialChange::Stale, false),
        (alice(0, T2, 4), CredentialChange::Stale, false),
        (alice(0, T4, 9), CredentialChange::Stale, false),
        (alice(0, 5, 1), CredentialChange::Stale, false),
    ];
    let before = full();
    let log = ALICE.log(1);
    for kind in KINDS {
        for (credential, change, contact) in &cases {
            for log in [None, Some(&log)] {
                let mut held = before.clone();
                let admission = record(kind, &mut held)
                    .admit(credential, log)
                    .unwrap()
                    .unwrap();
                if !kind.is_contact() {
                    // The standing of the record, and nothing is recorded.
                    assert_eq!(admission.standing, kind.as_standing());
                    assert_eq!(admission.change, None);
                    assert!(!admission.may_learn_local_identity());
                    assert_eq!(held, before);
                    continue;
                }
                let expected = match change {
                    CredentialChange::Pending => Standing::PendingSuccessor,
                    _ if *contact => kind.as_standing(),
                    _ => Standing::StaleCredential,
                };
                assert_eq!(admission.change, Some(*change));
                assert_eq!(admission.standing, expected);
                assert_eq!(admission.may_learn_local_identity(), *contact);
                // A session stands for the contact exactly if it was
                // admitted as the contact's.
                assert_eq!(held.stands(credential), *contact);
                if matches!(
                    change,
                    CredentialChange::Unchanged
                        | CredentialChange::Superseded
                        | CredentialChange::Conflict
                        | CredentialChange::Stale
                ) {
                    assert_eq!(held, before);
                }
                // A promotion withdraws the sessions of the previous keys.
                assert_eq!(
                    held.stands(&alice(0, T1, 3)),
                    *change != CredentialChange::Promoted
                );
            }
        }
    }
}

#[test]
fn the_record_of_another_identity_is_refused() {
    let foreign = MALLORY.credential(0, T1, 1, 1);
    let mut held = contact(1, 1);
    let before = held.clone();
    for log in [None, Some(&MALLORY.log(1))] {
        assert_eq!(
            PeerRecord::Accepted(&mut held).admit(&foreign, log),
            Err(V1Error::WrongIdentity)
        );
    }
    // Her credential with another identity's log.
    assert_eq!(
        PeerRecord::Accepted(&mut held).admit(&alice(0, T1, 1), Some(&MALLORY.log(1))),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(held.take_log(&MALLORY.log(1)), Err(V1Error::WrongIdentity));
    assert_eq!(
        held.keep_progress(&MALLORY.log(1)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(
        held.import(&MALLORY.card(0, T1, 1, 1, None), Holding::Accepted),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(
        held.fetched(
            Holding::Accepted,
            &MALLORY.card(0, T1, 1, 1, None),
            &MALLORY.log(1),
            Some(&foreign)
        ),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(held, before);
    assert_eq!(
        HeldIdentity::of_request(ALICE.log(1), foreign).err(),
        Some(V1Error::WrongIdentity)
    );
    assert_eq!(
        HeldIdentity::of_request(ALICE.log(2), alice(0, T1, 1)).err(),
        Some(V1Error::NotHead)
    );
}

#[test]
fn an_initiators_longer_log_is_taken_with_its_credential() {
    let mut held = contact(1, 5);
    let old = alice(0, T1, 5);
    assert!(held.stands(&old));
    let admission = admit(&mut held, &alice(2, T1, 1), Some(&ALICE.log(3))).unwrap();
    assert_eq!(admission.standing, Standing::Accepted);
    assert_eq!(admission.change, Some(CredentialChange::Advanced));
    assert_eq!(held.log(), Some(&ALICE.log(3)));
    // Sessions under the previous head no longer stand, with the same
    // transport keys.
    assert!(!held.stands(&old));
    assert!(held.stands(&alice(2, T1, 1)));
    // A log that stops earlier changes nothing, and a credential under its
    // head is not under the head held.
    let before = held.clone();
    assert_eq!(
        admit(&mut held, &alice(1, T1, 1), Some(&ALICE.log(2))),
        Err(Ended::NotHead)
    );
    assert_eq!(held, before);
}

#[test]
fn a_rotation_with_unannounced_keys_is_followed_and_gives_no_standing() {
    let mut held = contact(1, 1);
    let admission = admit(&mut held, &alice(1, T2, 1), Some(&ALICE.log(2))).unwrap();
    assert_eq!(admission.standing, Standing::PendingSuccessor);
    // The log was taken, so the session under the previous head ends, and
    // nothing stands until the user decides or the active keys come back.
    assert_eq!(held.log(), Some(&ALICE.log(2)));
    assert!(!held.stands(&alice(0, T1, 1)));
    assert!(!held.stands(&alice(1, T2, 1)));
    held.confirm(&alice(1, T2, 1)).unwrap();
    assert!(held.stands(&alice(1, T2, 1)));
}

#[test]
fn a_second_history_marks_the_record_for_good() {
    let forked = ALICE_FORKED.log(3);
    let mut held = contact(3, 1);
    assert_eq!(
        admit(
            &mut held,
            &ALICE_FORKED.credential(2, T1, 1, 1),
            Some(&forked)
        ),
        Err(Ended::Conflict)
    );
    // The mark holds the event that parted; the log held is the same.
    assert_eq!(held.log(), Some(&ALICE.log(3)));
    let evidence = held.conflict().unwrap().event().clone();
    assert_eq!(evidence.digest(), forked.events()[1].digest());
    assert_eq!(held.ended(), Some(Ended::Conflict));
    assert!(!held.stands(&alice(2, T1, 1)));

    // Nothing is taken any more, from any path, and nothing clears it.
    let marked = held.clone();
    for log in [
        None,
        Some(&ALICE.log(3)),
        Some(&ALICE.log(4)),
        Some(&forked),
    ] {
        for credential in [alice(2, T1, 1), alice(2, T1, 2), alice(3, T1, 1)] {
            assert_eq!(admit(&mut held, &credential, log), Err(Ended::Conflict));
        }
    }
    assert_eq!(held.take_log(&ALICE.log(4)), Ok(LogChange::Conflict));
    assert_eq!(
        held.announced(&alice(2, T1, 1), &alice(2, T1, 2)),
        Err(V1Error::InConflict)
    );
    assert_eq!(held.confirm(&alice(2, T1, 1)), Err(V1Error::InConflict));
    assert_eq!(
        held.import(&ALICE.card(2, T1, 1, 1, None), Holding::Requested),
        Err(V1Error::InConflict)
    );
    assert_eq!(
        held.fetched(
            Holding::Accepted,
            &ALICE.card(2, T1, 1, 1, None),
            &ALICE.log(4),
            Some(&alice(3, T1, 1))
        ),
        Ok((LogChange::Conflict, None))
    );
    assert_eq!(held, marked);
}

#[test]
fn evidence_is_marked_only_where_it_proves_something() {
    // A page was judged against the log held when the connection began.
    let Ok(Offer::SecondHistory(evidence)) = ALICE.log(2).offer(&ALICE_FORKED.log(2).events()[1..])
    else {
        panic!("no second history");
    };
    // The record has gone on since, and still contradicts it.
    let mut held = contact(3, 1);
    assert_eq!(held.mark_conflict(&evidence), Ok(LogChange::Conflict));
    assert_eq!(held.conflict(), Some(&evidence));
    // It was made again for another identity, or holds no such event.
    let mut other =
        HeldIdentity::of_request(MALLORY.log(2), MALLORY.credential(1, T1, 1, 1)).unwrap();
    assert!(other.mark_conflict(&evidence).is_err());
    let mut shorter = contact(1, 1);
    assert!(shorter.mark_conflict(&evidence).is_err());
    let mut card = HeldIdentity::of_card(&ALICE.card(0, T1, 1, 1, None));
    assert!(card.mark_conflict(&evidence).is_err());
    for held in [&other, &shorter, &card] {
        assert_eq!(held.conflict(), None);
    }
    // It is the held history that the second one parted from.
    let mut forked =
        HeldIdentity::of_request(ALICE_FORKED.log(2), ALICE_FORKED.credential(1, T1, 1, 1))
            .unwrap();
    assert!(forked.mark_conflict(&evidence).is_err());
}

#[test]
fn an_abandonment_is_kept_whoever_brings_it_and_for_good() {
    let ended = ALICE.ended(2);
    for kind in [RecordKind::Requested, RecordKind::Accepted] {
        let mut held = contact(1, 1);
        let refused = record(kind, &mut held)
            .admit(&alice(1, T1, 1), Some(&ended))
            .unwrap();
        assert_eq!(refused, Err(Ended::Abandoned));
        assert!(held.is_abandoned());
        assert_eq!(held.log(), Some(&ended));
        assert!(!held.stands(&alice(0, T1, 1)));
        let after = held.clone();
        // Nothing opens a session again, and no path takes a credential.
        for (credential, log) in [
            (alice(1, T1, 1), None),
            (alice(0, T1, 1), None),
            (alice(1, T1, 9), Some(ALICE.log(2))),
        ] {
            assert_eq!(
                admit(&mut held, &credential, log.as_ref()),
                Err(Ended::Abandoned)
            );
        }
        assert_eq!(held.take_log(&ALICE.log(2)), Ok(LogChange::Abandoned));
        assert_eq!(
            held.announced(&alice(0, T1, 1), &alice(1, T1, 2)),
            Err(V1Error::Abandoned)
        );
        assert_eq!(
            held.import(&ALICE.card(1, T1, 2, 1, None), Holding::Requested),
            Err(V1Error::Abandoned)
        );
        assert_eq!(held, after);
        // Another event in place of the end is a second history.
        assert_eq!(held.take_log(&ALICE.log(3)), Ok(LogChange::Conflict));
    }
    // An identity that is not held: the record keeps nothing.
    assert_eq!(
        PeerRecord::None.admit(&alice(1, T1, 1), Some(&ended)),
        Ok(Ok(Admission {
            standing: Standing::None,
            change: None
        }))
    );
}

/// The record as it is after message 2 decides, not as it was when the dial
/// began (S50).
#[test]
fn a_record_that_changed_during_a_dial_refuses_it() {
    let dialed = alice(0, T1, 3);
    let mut held = full();
    assert_eq!(
        admit(&mut held, &dialed, None).map(|it| it.may_learn_local_identity()),
        Ok(true)
    );
    // Another session promoted the successor.
    let mut promoted = full();
    admit(&mut promoted, &alice(0, T2, 5), None).unwrap();
    let admission = admit(&mut promoted, &dialed, None).unwrap();
    assert_eq!(admission.standing, Standing::StaleCredential);
    assert!(!admission.may_learn_local_identity());
    // Another session brought a rotation, a second history, an end.
    let mut rotated = full();
    rotated.take_log(&ALICE.log(2)).unwrap();
    assert_eq!(admit(&mut rotated, &dialed, None), Err(Ended::NotHead));
    let mut conflict = HeldIdentity::of_request(ALICE.log(2), alice(1, T1, 1)).unwrap();
    conflict.take_log(&ALICE_FORKED.log(2)).unwrap();
    assert_eq!(
        admit(&mut conflict, &alice(1, T1, 1), None),
        Err(Ended::Conflict)
    );
    let mut ended = full();
    ended.take_log(&ALICE.ended(1)).unwrap();
    assert_eq!(admit(&mut ended, &dialed, None), Err(Ended::Abandoned));
    // The user deleted, declined or blocked it.
    for record in [PeerRecord::None, PeerRecord::Declined, PeerRecord::Blocked] {
        let admission = record.admit(&dialed, None).unwrap().unwrap();
        assert!(!admission.may_learn_local_identity());
    }
}

#[test]
fn a_contact_held_by_its_card_is_found_in_the_peers_log() {
    // The user imported the card of T1 under Alice's rotation; she dials
    // first.
    let card = ALICE.card(1, T1, 1, 1, Some(7));
    let fresh = HeldIdentity::of_card(&card);
    let requested = |credential: &VerifiedCredential, log: &KeyLog| {
        let mut held = fresh.clone();
        let admission = PeerRecord::Requested(&mut held)
            .admit(credential, Some(log))
            .unwrap();
        (admission, held)
    };
    let (admission, held) = requested(&alice(1, T1, 1), &ALICE.log(2));
    assert_eq!(admission.unwrap().standing, Standing::Requested);
    assert_eq!(held.log(), Some(&ALICE.log(2)));
    assert!(held.stands(&alice(1, T1, 1)));
    assert_eq!(held.credentials().invitation(), Some(&capability(7)));

    // A log that does not hold the event the card names is compared with
    // nothing and not taken: an older view, and a second history.
    for (credential, log) in [
        (alice(0, T1, 9), ALICE.log(1)),
        (ALICE_FORKED.credential(1, T1, 1, 1), ALICE_FORKED.log(2)),
        (ALICE_FORKED.credential(1, T1, 1, 1), ALICE_FORKED.ended(2)),
    ] {
        let (admission, held) = requested(&credential, &log);
        assert_eq!(
            admission,
            Ok(Admission {
                standing: Standing::StaleCredential,
                change: None
            })
        );
        assert_eq!(held, fresh);
        assert!(!held.stands(&credential));
    }
    // Her keys changed after the card was made: for the user to confirm.
    let (admission, held) = requested(&alice(2, T2, 1), &ALICE.log(3));
    assert_eq!(admission.unwrap().standing, Standing::PendingSuccessor);
    assert_eq!(
        held.credentials().pending_successor(),
        Some(&alice(2, T2, 1))
    );
    // Before its log is known a record opens no session of the local side.
    let mut held = fresh.clone();
    assert_eq!(
        PeerRecord::Requested(&mut held).admit(&alice(1, T1, 1), None),
        Ok(Err(Ended::NotHead))
    );
    assert_eq!(held, fresh);
}

/// The outcome of a first fetch with the card of T1, epoch 2, under the
/// event 1, by what the endpoint answers (section 18.4).
#[test]
fn a_first_fetch_is_judged_against_the_card() {
    let card = ALICE.card(1, T1, 2, 1, Some(7));
    let fresh = HeldIdentity::of_card(&card);
    let fetch = |log: &KeyLog, credential: &VerifiedCredential| {
        let mut held = fresh.clone();
        let outcome = held.fetched(Holding::Requested, &card, log, Some(credential));
        (outcome, held)
    };
    let two = ALICE.log(2);
    // The card's credential, a later epoch, and a later key state.
    for (log, credential) in [
        (&two, alice(1, T1, 2)),
        (&two, ALICE.credential(1, T1, 3, 2)),
        (&ALICE.log(4), alice(3, T1, 1)),
    ] {
        let (outcome, held) = fetch(log, &credential);
        assert_eq!(
            outcome,
            Ok((LogChange::Taken, Some(CredentialChange::Advanced)))
        );
        assert_eq!(held.log(), Some(log));
        assert!(held.stands(&credential));
        assert_eq!(held.credentials().invitation(), Some(&capability(7)));
    }
    // Other keys: for the user to confirm, and the contact is not dialed.
    let (outcome, held) = fetch(&two, &alice(1, T2, 3));
    assert_eq!(
        outcome,
        Ok((LogChange::Taken, Some(CredentialChange::Pending)))
    );
    assert!(held.credentials().active().credential().is_none());

    // Refused, with nothing kept: a credential older than the card; one at
    // its position that says otherwise; a log that does not hold the event
    // the card names, shorter or parted before it.
    let refusals = [
        (two.clone(), alice(1, T1, 1), V1Error::OlderThanCard),
        (two.clone(), alice(1, T2, 2), V1Error::CardMismatch),
        (
            two.clone(),
            ALICE.credential(1, T1, 2, 2),
            V1Error::CardMismatch,
        ),
        (ALICE.log(1), alice(0, T1, 5), V1Error::UnknownKeyState),
        (
            ALICE_FORKED.log(2),
            ALICE_FORKED.credential(1, T1, 2, 1),
            V1Error::UnknownKeyState,
        ),
        (
            ALICE_FORKED.ended(2),
            ALICE_FORKED.credential(1, T1, 2, 1),
            V1Error::UnknownKeyState,
        ),
        (two, alice(0, T1, 5), V1Error::NotHead),
    ];
    for (log, credential, error) in refusals {
        let (outcome, held) = fetch(&log, &credential);
        // A credential before the card's key state is refused by rule 4.
        assert_eq!(outcome, Err(error));
        assert_eq!(held, fresh);
    }
    // An identity that has ended: the user is told, nothing is kept.
    let mut held = fresh.clone();
    assert_eq!(
        held.fetched(Holding::Requested, &card, &ALICE.ended(2), None),
        Ok((LogChange::Abandoned, None))
    );
    assert_eq!(held, fresh);
}

#[test]
fn a_fetch_for_a_held_contact_follows_its_log() {
    // The contact rotated and changed its keys while nobody was connected.
    let before = contact(1, 1);
    let card = before.credentials().active().card();
    let mut held = before.clone();
    assert_eq!(
        held.fetched(
            Holding::Accepted,
            &card,
            &ALICE.log(3),
            Some(&alice(2, T1, 1))
        ),
        Ok((LogChange::Taken, Some(CredentialChange::Advanced)))
    );
    assert!(held.stands(&alice(2, T1, 1)));
    // It ended: the events and the mark are kept.
    let mut held = before.clone();
    assert_eq!(
        held.fetched(Holding::Accepted, &card, &ALICE.ended(1), None),
        Ok((LogChange::Abandoned, None))
    );
    assert!(held.is_abandoned());
    // A second history is kept as evidence.
    let mut held = contact(2, 1);
    assert_eq!(
        held.fetched(
            Holding::Accepted,
            &card,
            &ALICE_FORKED.log(2),
            Some(&ALICE_FORKED.credential(1, T1, 1, 1))
        ),
        Ok((LogChange::Conflict, None))
    );
    assert_eq!(held.ended(), Some(Ended::Conflict));
    // The record went further while the fetch ran.
    let mut held = contact(3, 1);
    let further = held.clone();
    assert_eq!(
        held.fetched(
            Holding::Accepted,
            &card,
            &ALICE.log(2),
            Some(&alice(1, T1, 1))
        ),
        Err(V1Error::NotHead)
    );
    assert_eq!(held, further);
}

#[test]
fn progress_of_a_fetch_is_kept_before_the_card_is_reached() {
    let card = ALICE.card(3, T1, 1, 1, None);
    let mut held = HeldIdentity::of_card(&card);
    assert_eq!(held.take_log(&ALICE.log(2)), Err(V1Error::UnknownKeyState));
    assert_eq!(held.log(), None);
    assert_eq!(held.keep_progress(&ALICE.log(2)), Ok(LogChange::Taken));
    assert_eq!(held.log(), Some(&ALICE.log(2)));
    assert_eq!(held.keep_progress(&ALICE.log(1)), Ok(LogChange::Unchanged));
    // Nothing stands meanwhile, whoever comes with that much.
    assert_eq!(
        PeerRecord::Requested(&mut held).admit(&alice(1, T1, 1), Some(&ALICE.log(2))),
        Ok(Ok(Admission {
            standing: Standing::StaleCredential,
            change: None
        }))
    );
    assert_eq!(
        held.fetched(
            Holding::Requested,
            &card,
            &ALICE.log(4),
            Some(&alice(3, T1, 1))
        ),
        Ok((LogChange::Taken, Some(CredentialChange::Advanced)))
    );
    assert!(held.stands(&alice(3, T1, 1)));
}

#[test]
fn a_card_imported_for_a_contact_waits_for_its_credential() {
    let card = ALICE.card(0, T2, 2, 2, Some(9));
    for (holding, change) in [
        (Holding::Requested, CredentialChange::Promoted),
        (Holding::Accepted, CredentialChange::Pending),
    ] {
        let mut held = contact(1, 1);
        assert_eq!(held.import(&card, holding), Ok(CardImport::ToFetch));
        // Nothing but the card is kept: its claims stand for nothing yet.
        assert_eq!(held.imported_card(), Some(&card));
        assert!(held.stands(&alice(0, T1, 1)));
        assert_eq!(held.credentials(), contact(1, 1).credentials());
        // A fetch that fails leaves it waiting.
        assert_eq!(
            held.fetched(holding, &card, &ALICE.log(1), Some(&alice(0, T2, 2))),
            Err(V1Error::CardMismatch)
        );
        assert_eq!(held.imported_card(), Some(&card));
        assert_eq!(
            held.fetched(
                holding,
                &card,
                &ALICE.log(1),
                Some(&ALICE.credential(0, T2, 2, 2))
            ),
            Ok((LogChange::Unchanged, Some(change)))
        );
        assert_eq!(held.imported_card(), None);
        let credentials = held.credentials();
        if holding == Holding::Requested {
            assert!(held.stands(&ALICE.credential(0, T2, 2, 2)));
            assert!(!held.stands(&alice(0, T1, 1)));
            assert_eq!(credentials.invitation(), Some(&capability(9)));
        } else {
            assert!(held.stands(&alice(0, T1, 1)));
            assert!(credentials.pending_was_imported());
            assert_eq!(credentials.invitation(), None);
        }
    }
}

#[test]
fn a_fetch_for_an_imported_card_must_reach_the_key_state_it_names() {
    // C6 (section 18.4). The user imported a card of a later event than
    // the log held. The credential of the fetch is judged against the
    // credentials held, which say nothing of that event: a log that stops
    // before it, or parts from it, is refused all the same, nothing is
    // kept, and the card keeps waiting.
    let card = ALICE.card(3, T2, 2, 2, Some(9));
    for holding in [Holding::Requested, Holding::Accepted] {
        let mut held = contact(1, 1);
        assert_eq!(held.import(&card, holding), Ok(CardImport::ToFetch));
        let waiting = held.clone();
        for (log, credential) in [
            (ALICE.log(3), ALICE.credential(2, T2, 2, 2)),
            (ALICE_FORKED.log(4), ALICE_FORKED.credential(3, T2, 2, 2)),
        ] {
            assert_eq!(
                held.fetched(holding, &card, &log, Some(&credential)),
                Err(V1Error::UnknownKeyState)
            );
            assert_eq!(held, waiting);
        }
        // The log that holds it is taken.
        assert!(
            held.fetched(
                holding,
                &card,
                &ALICE.log(4),
                Some(&ALICE.credential(3, T2, 2, 2))
            )
            .is_ok()
        );
        assert_eq!(held.log(), Some(&ALICE.log(4)));
        assert_eq!(held.imported_card(), None);
    }
}

#[test]
fn a_fetch_with_the_held_card_is_not_the_users_choice() {
    // The user imported a card; the fetch that ends first was made with the
    // credential held. Its answer is judged as fetched, and the imported
    // card keeps waiting.
    let mut held = contact(1, 1);
    let imported = ALICE.card(0, T3, 3, 1, None);
    held.import(&imported, Holding::Requested).unwrap();
    let card = held.credentials().active().card();
    assert_eq!(
        held.fetched(
            Holding::Requested,
            &card,
            &ALICE.log(1),
            Some(&alice(0, T2, 2))
        ),
        Ok((LogChange::Unchanged, Some(CredentialChange::Pending)))
    );
    assert!(held.stands(&alice(0, T1, 1)));
    assert_eq!(held.imported_card(), Some(&imported));
}

#[test]
fn a_card_that_says_nothing_new_is_judged_at_once() {
    let mut held = full();
    let before = held.clone();
    for (card, change) in [
        (
            ALICE.card(0, T1, 2, 1, Some(1)),
            CredentialChange::Superseded,
        ),
        (ALICE.card(0, T4, 9, 1, Some(1)), CredentialChange::Stale),
        (ALICE.card(0, 5, 2, 1, Some(1)), CredentialChange::Stale),
        (ALICE.card(0, 5, 3, 1, Some(1)), CredentialChange::Conflict),
        (
            ALICE.card(0, T1, 3, 1, Some(1)),
            CredentialChange::Unchanged,
        ),
    ] {
        assert_eq!(
            held.import(&card, Holding::Accepted),
            Ok(CardImport::Judged(change))
        );
        assert_eq!(held, before);
    }
    // For a requested contact the same statement gives its capability (P10),
    // and withdraws a card that was waiting.
    held.import(&ALICE.card(0, 5, 9, 1, None), Holding::Requested)
        .unwrap();
    assert!(held.imported_card().is_some());
    for with in [Some(1), None, Some(2)] {
        assert_eq!(
            held.import(&ALICE.card(0, T1, 3, 1, with), Holding::Requested),
            Ok(CardImport::Judged(CredentialChange::Unchanged))
        );
        assert_eq!(
            held.credentials().invitation(),
            with.map(capability).as_ref()
        );
        assert_eq!(held.imported_card(), None);
    }
}

#[test]
fn a_card_takes_the_place_of_one_that_was_never_checked() {
    let mut held = HeldIdentity::of_card(&ALICE.card(0, T1, 1, 1, Some(1)));
    let second = ALICE.card(1, T2, 1, 2, Some(2));
    assert_eq!(
        held.import(&second, Holding::Requested),
        Ok(CardImport::ToFetch)
    );
    assert_eq!(held.imported_card(), None);
    let credentials = held.credentials();
    assert_eq!(credentials.active().card(), second.with_capability(None));
    assert_eq!(credentials.invitation(), Some(&capability(2)));
    assert_eq!(credentials.retired(), Some(&transport(T1).commitment()));
    // The keys it replaced are not taken back by an old card.
    assert_eq!(
        held.import(&ALICE.card(0, T1, 1, 1, None), Holding::Requested),
        Ok(CardImport::Judged(CredentialChange::Stale))
    );
}

#[test]
fn an_announcement_after_a_rotation_keeps_its_continuity() {
    // An EndpointUpdate carries the rotation and the credential under it:
    // the page is taken first, so the session is under the head before.
    let session = alice(0, T1, 1);
    let mut held = contact(1, 1);
    assert_eq!(held.take_log(&ALICE.log(2)), Ok(LogChange::Taken));
    assert_eq!(
        held.announced(&session, &alice(1, T2, 1)),
        Ok(CredentialChange::Authorized)
    );
    assert!(!held.stands(&session));
    // The next session proves the successor.
    assert_eq!(
        admit(&mut held, &alice(1, T2, 1), Some(&ALICE.log(2)))
            .unwrap()
            .standing,
        Standing::Accepted
    );
    // A session of the retired keys announces nothing.
    assert_eq!(
        held.announced(&session, &alice(1, T3, 2)),
        Ok(CredentialChange::NoContinuity)
    );
    // Nor does a credential under the head that was left.
    assert_eq!(
        held.announced(&alice(1, T2, 1), &alice(0, T3, 9)),
        Err(V1Error::NotHead)
    );
}

#[test]
fn a_stored_record_is_checked_as_a_whole() {
    let held = full();
    let restored = HeldIdentity::restore(
        held.log().cloned(),
        None,
        held.credentials().clone(),
        Some(ALICE.card(1, T3, 1, 1, None)),
        None,
    )
    .unwrap();
    assert_eq!(restored.credentials(), held.credentials());

    let mut conflict = contact(2, 1);
    conflict.take_log(&ALICE_FORKED.log(2)).unwrap();
    let evidence = conflict.conflict().cloned();
    let again = HeldIdentity::restore(
        conflict.log().cloned(),
        evidence.clone(),
        conflict.credentials().clone(),
        None,
        None,
    );
    assert_eq!(again.as_ref(), Ok(&conflict));

    let card = HeldIdentity::of_card(&ALICE.card(0, T1, 1, 1, None));
    let refused = [
        // Evidence without a log, a log and a card of another identity.
        HeldIdentity::restore(None, evidence, card.credentials().clone(), None, None),
        HeldIdentity::restore(
            Some(MALLORY.log(1)),
            None,
            card.credentials().clone(),
            None,
            None,
        ),
        HeldIdentity::restore(
            None,
            None,
            card.credentials().clone(),
            Some(MALLORY.card(0, T1, 1, 1, None)),
            None,
        ),
        // A log not kept that is no longer than the one held.
        HeldIdentity::restore(
            held.log().cloned(),
            None,
            held.credentials().clone(),
            None,
            Some(NotKept {
                count: 1,
                head: *ALICE.log(1).head().head(),
                abandoned: false,
            }),
        ),
    ];
    for refused in refused {
        assert_eq!(refused, Err(V1Error::InvalidRecord));
    }
}

/// Two contacts are never mixed: a credential is judged only by the record
/// of its own identity, whatever else is held.
#[test]
fn records_of_different_identities_do_not_touch() {
    let records: [(History, HeldIdentity); 2] = [ALICE, MALLORY].map(|who| {
        let held = HeldIdentity::of_request(who.log(1), who.credential(0, T1, 1, 1)).unwrap();
        (who, held)
    });
    for (n, (who, held)) in records.iter().enumerate() {
        let (_, other) = &records[1 - n];
        let credential = who.credential(0, T1, 1, 1);
        assert!(held.stands(&credential));
        assert!(!other.stands(&credential));
        assert_ne!(held.identity(), other.identity());
    }
}

/// A longer log that the installation had no room for closes the record,
/// and nothing else: what is held stays, and the log is taken once it fits
/// (`docs/RESOURCE_LIMITS.md`, P14).
#[test]
fn a_log_that_was_not_kept_closes_the_record_until_it_is_held() {
    let mut held = contact(1, 1);
    let before = held.clone();
    let session = alice(0, T1, 1);
    assert!(held.stands(&session));

    assert_eq!(held.mark_not_kept(&ALICE.log(1)), Err(V1Error::NotBehind));
    assert_eq!(
        held.mark_not_kept(&MALLORY.log(3)),
        Err(V1Error::WrongIdentity)
    );
    assert_eq!(held, before);
    held.mark_not_kept(&ALICE.log(3)).unwrap();
    // A shorter one does not move the head that was seen.
    held.mark_not_kept(&ALICE.log(2)).unwrap();
    assert_eq!(
        held.not_kept(),
        Some(&NotKept {
            count: 3,
            head: *ALICE.log(3).head().head(),
            abandoned: false,
        })
    );
    assert_eq!(held.log(), before.log());
    assert_eq!(held.credentials(), before.credentials());

    // No session, no credential, no card.
    assert_eq!(held.ended(), Some(Ended::NotKept));
    assert!(!held.stands(&session));
    assert_eq!(admit(&mut held, &session, None), Err(Ended::NotKept));
    assert_eq!(
        admit(&mut held, &alice(2, T1, 1), Some(&ALICE.log(3))),
        Ok(Admission {
            standing: Standing::Accepted,
            change: Some(CredentialChange::Advanced),
        })
    );
    let mut again = before.clone();
    again.mark_not_kept(&ALICE.log(3)).unwrap();
    assert_eq!(
        again.announced(&session, &alice(0, T1, 2)),
        Err(V1Error::NotKept)
    );
    assert_eq!(
        again.import(&ALICE.card(0, T1, 2, 1, None), Holding::Accepted),
        Err(V1Error::NotKept)
    );

    // A log that does not reach the head seen is taken and leaves the
    // record closed; one that reaches it opens it.
    assert_eq!(again.take_log(&ALICE.log(2)), Ok(LogChange::Taken));
    assert_eq!(again.ended(), Some(Ended::NotKept));
    assert_eq!(again.take_log(&ALICE.log(3)), Ok(LogChange::Taken));
    assert_eq!(again.ended(), None);
    assert_eq!(again.not_kept(), None);
}

/// A log that was not kept and abandons the identity ends the record as an
/// abandonment, and one that shows a second history marks the conflict
/// with one event, whatever was not kept.
#[test]
fn an_abandonment_or_a_conflict_counts_when_the_log_was_not_kept() {
    let mut held = contact(1, 1);
    held.mark_not_kept(&ALICE.ended(3)).unwrap();
    assert_eq!(held.ended(), Some(Ended::Abandoned));
    assert!(held.not_kept().is_some_and(|not_kept| not_kept.abandoned));

    let mut held = contact(2, 1);
    held.mark_not_kept(&ALICE.log(3)).unwrap();
    assert_eq!(held.take_log(&ALICE_FORKED.log(2)), Ok(LogChange::Conflict));
    assert_eq!(held.ended(), Some(Ended::Conflict));
}
