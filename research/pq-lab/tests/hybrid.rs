//! The rules of the model of Monolith Protocol v1 (`src/hybrid.rs`): key
//! event logs and pre-rotation, the recovery kit, what a contact keeps and
//! how it follows a log page by page, the composite signature, the card,
//! the credential, the handshake payloads and the fetch exchange. Each test
//! states a rule of `docs/PROTOCOL.md` or
//! `docs/IDENTITY_LIFECYCLE.md` and tries to break it.

use pq_lab::hybrid::*;

fn endpoint() -> [u8; 32] {
    pq_lab::prims::random()
}

fn identity_with_credential() -> (Controller, TransportPair, Credential) {
    let ctl = Controller::incept();
    let t = TransportPair::generate();
    let c = Credential::issue(&ctl, &t, 1, endpoint());
    (ctl, t, c)
}

/// The user confirms the kit the device shows and keeps the sheet.
fn keep_kit(ctl: &mut Controller) -> RecoveryKit {
    let kit = ctl.kit().expect("a kit waits for confirmation").clone();
    ctl.confirm_kit(&kit).unwrap();
    kit
}

/// A rotation as the user makes it: with the sheet, then a new sheet.
fn rotate(ctl: &mut Controller) {
    let kit = match ctl.kit() {
        Some(_) => keep_kit(ctl),
        None => panic!("no kit"),
    };
    ctl.rotate(&kit).unwrap();
}

fn with_rotations(n: usize) -> Controller {
    let mut ctl = Controller::incept();
    for _ in 0..n {
        rotate(&mut ctl);
    }
    ctl
}

fn first(log: &[KeyEvent]) -> Known {
    Known::first(&LogPage::of(log, 0), &log[0].digest()).unwrap()
}

/// A whole log taken page by page, as a contact would.
fn follow_all(log: &[KeyEvent]) -> Known {
    let mut f = Follow::new(log[0].digest(), None).unwrap();
    loop {
        match f.answer(&LogPage::of(log, f.from())).unwrap() {
            Step::Done => return f.into_known().unwrap(),
            Step::More => {}
            Step::OutOfBudget => panic!("budget"),
        }
    }
}

// ------------------------------------------------------------ key event logs

#[test]
fn a_log_verifies_from_its_inception_and_the_identity_is_its_digest() {
    let ctl = with_rotations(3);
    let state = verify_log(&ctl.log).unwrap();
    assert_eq!(state.identity, ctl.log[0].digest());
    assert_eq!(state.sn, 3);
    assert_eq!(state.keys, ctl.current().public());
    for ev in &ctl.log {
        assert_eq!(KeyEvent::decode(&ev.encode()).unwrap(), *ev);
        assert_eq!(ev.encode().len(), EVENT_LEN);
    }
    assert_eq!(EVENT_LEN, 7446);
}

#[test]
fn a_thief_of_the_current_keys_cannot_rotate() {
    let ctl = Controller::incept();
    // The thief signs a rotation to keys of its own with the current keys.
    let theirs = Authority::generate();
    let mut log = ctl.log.clone();
    log.push(ctl.rotation_event(ctl.current(), Some(&theirs)));
    assert_eq!(
        verify_log(&log),
        Err(HybridError::Chain),
        "the current authority keys are not the committed rotation keys"
    );
    // Nor to fresh keys that sign for themselves.
    let mut log = ctl.log.clone();
    log.push(ctl.rotation_event(&Authority::generate(), Some(&theirs)));
    assert_eq!(verify_log(&log), Err(HybridError::Chain));
}

#[test]
fn the_authority_keys_of_a_state_sign_no_event_but_a_used_kit_signs_a_second_one() {
    // State 1 was made by a rotation that the rotation keys of kit 0
    // signed. A thief of the authority keys of state 1, the current keys,
    // signs no event: neither a second event at 1 nor one past the head.
    let state0 = Controller::incept();
    let mut ctl = state0.clone();
    let used = keep_kit(&mut ctl);
    ctl.rotate(&used).unwrap();
    let theirs = Authority::generate();
    let then = Authority::generate();
    for at in [&state0, &ctl] {
        let mut log = at.log.clone();
        log.push(at.rotation_event(ctl.current(), Some(&then)));
        assert_eq!(verify_log(&log), Err(HybridError::Chain));
    }
    // A copy of the used sheet still signs a second event at state 1, with
    // authority keys of its own, and goes on from it (ADR 0019, R1).
    let mut fork = state0.log.clone();
    fork.push(state0.transition(
        &used.authority(),
        Some(&theirs.public()),
        Some(&then.public()),
    ));
    let s1 = verify_log(&fork).unwrap();
    let mut next = fork[1].clone();
    next.sn = 2;
    next.prev = s1.head;
    next.keys = Authority::generate().public();
    next.rotation = then.public();
    next.next = Authority::generate().public().commitment();
    next.sign_with(&then);
    fork.push(next);
    assert!(verify_log(&fork).is_ok());
    // A contact that holds the genuine event 1 marks the conflict.
    let mut current = follow_all(&ctl.log);
    assert_eq!(current.offer(&LogPage::of(&fork, 1)), Accept::Duplicity);
    // A contact still at state 0 takes the second history as first seen.
    let mut behind = first(&state0.log);
    assert_eq!(behind.offer(&LogPage::of(&fork, 0)), Accept::Updated);
    assert_eq!(behind.state.count(), 3);
    // A card that names the genuine state 1 anchors a new contact against
    // it: the second history does not hold that state.
    let t = TransportPair::generate();
    let card = Card::of(&Credential::issue(&ctl, &t, 1, endpoint()), None);
    let forked = follow_all(&fork);
    assert!(!forked.contains(&card.state));
    // The used sheet signs no credential of the genuine state 1.
    let forged = Credential::sign_by(
        ctl.identity(),
        ctl.state().head,
        &used.authority(),
        &t,
        2,
        card.endpoint,
    );
    assert!(follow_all(&ctl.log).verify_against(&card, &forged).is_err());
}

#[test]
fn only_the_pre_rotated_keys_rotate_and_their_signature_is_required() {
    let ctl = Controller::incept();
    let next = ctl.kit().unwrap().authority();
    let good = ctl.rotation_event(&next, Some(&Authority::generate()));
    let mut log = ctl.log.clone();
    log.push(good.clone());
    assert!(verify_log(&log).is_ok());
    // The same event signed by the current keys instead: refused.
    let mut wrong = good.clone();
    wrong.sig = ctl.current().sign(b"key-event", &good.signed_bytes());
    log.pop();
    log.push(wrong);
    assert_eq!(verify_log(&log), Err(HybridError::Signature));
}

#[test]
fn nothing_follows_an_abandonment_and_its_credential_is_refused() {
    let mut ctl = Controller::incept();
    let kit = keep_kit(&mut ctl);
    let card = Card::of(
        &Credential::issue(&ctl, &TransportPair::generate(), 1, endpoint()),
        None,
    );
    ctl.abandon(&kit).unwrap();
    assert!(ctl.state().abandoned());
    assert!(!ctl.holds_rotation_keys() && ctl.kit().is_none());
    let c = Credential::issue(&ctl, &TransportPair::generate(), 2, card.endpoint);
    let known = first(&ctl.log);
    assert_eq!(known.verify_against(&card, &c), Err(HybridError::Abandoned));
    // Any event after it, whoever signs it.
    let mut log = ctl.log.clone();
    log.push(ctl.rotation_event(&Authority::generate(), Some(&Authority::generate())));
    assert_eq!(verify_log(&log), Err(HybridError::Abandoned));
}

#[test]
fn an_abandonment_reaches_a_contact_without_a_new_credential() {
    // A contact follows the identity at state 1 and holds its credential.
    let mut ctl = with_rotations(1);
    let last = Credential::issue(&ctl, &TransportPair::generate(), 1, endpoint());
    let card = Card::of(&last, None);
    let mut contact = follow_all(&ctl.log);
    contact.verify_against(&card, &last).unwrap();
    // The owner abandons with the kit and signs nothing more: the page
    // that ends at the terminal event travels with the last credential.
    let kit = keep_kit(&mut ctl);
    ctl.abandon(&kit).unwrap();
    let page = LogPage::of(&ctl.log, 1);
    assert_eq!(contact.offer(&page), Accept::Updated);
    assert!(contact.state.abandoned());
    // From then on no credential counts, the last one included.
    assert_eq!(
        contact.verify_against(&card, &last),
        Err(HybridError::Abandoned)
    );
    // The page proves itself: whoever brings it, it is the same page, and
    // nothing can follow it.
    let mut other = first(&ctl.log[..2]);
    assert_eq!(other.offer(&page), Accept::Updated);
    let mut after = ctl.log.clone();
    after.push(ctl.rotation_event(&Authority::generate(), Some(&Authority::generate())));
    assert_eq!(contact.offer(&LogPage::of(&after, 1)), Accept::Invalid);
}

#[test]
fn a_gap_a_reordering_or_another_identity_breaks_the_chain() {
    let a = with_rotations(2);
    let mut gap = a.log.clone();
    gap.remove(1);
    assert_eq!(verify_log(&gap), Err(HybridError::Chain));
    let mut swapped = a.log.clone();
    swapped.swap(1, 2);
    assert_eq!(verify_log(&swapped), Err(HybridError::Chain));
    let b = with_rotations(1);
    let mut mixed = a.log[..1].to_vec();
    mixed.push(b.log[1].clone());
    assert_eq!(verify_log(&mixed), Err(HybridError::Chain));
    assert_eq!(verify_log(&[]), Err(HybridError::Chain));
}

#[test]
fn the_digest_of_an_event_does_not_depend_on_its_signature() {
    // The composite signature is not strongly unforgeable: a second valid
    // signature of the same event must not make a second event.
    let ctl = Controller::incept();
    let mut again = ctl.log[0].clone();
    again.sig = ctl.current().sign(b"key-event", &again.signed_bytes());
    assert_ne!(
        again.sig, ctl.log[0].sig,
        "hedged signing gives a new signature"
    );
    assert_eq!(again.digest(), ctl.log[0].digest());
    let mut known = first(&ctl.log);
    let page = LogPage {
        count: 1,
        events: vec![again],
    };
    assert_eq!(known.offer(&page), Accept::Unchanged);
}

// ------------------------------------------------------------ recovery kit

#[test]
fn the_kit_gives_the_committed_keys_and_its_forms_catch_typing_errors() {
    let ctl = Controller::incept();
    let kit = ctl.kit().unwrap().clone();
    assert_eq!(
        kit.authority().public().commitment(),
        ctl.state().next,
        "the inception committed to the kit's keys"
    );
    assert_eq!(
        (kit.identity, kit.sn, kit.event),
        (ctl.identity(), 0, ctl.identity())
    );

    // The typed form: 58 characters; case, spaces and hyphens do not matter.
    let text = kit.text();
    assert_eq!(text.len(), KIT_TEXT_LEN);
    let read = |t: &str| RecoveryKit::from_text(kit.identity, kit.sn, kit.event, t);
    assert_eq!(read(&text).unwrap(), kit);
    let grouped: String = text
        .to_lowercase()
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("-");
    assert_eq!(read(&grouped).unwrap(), kit);
    // One character changed anywhere: refused.
    for i in 0..text.len() {
        let mut bad = text.clone().into_bytes();
        bad[i] = if bad[i] == b'A' { b'B' } else { b'A' };
        assert!(
            read(std::str::from_utf8(&bad).unwrap()).is_err(),
            "char {i}"
        );
    }
    assert!(read(&text[..57]).is_err());
    // The same sheet read for another identity fails its check.
    assert_eq!(
        RecoveryKit::from_text([1; 32], 0, kit.event, &text),
        Err(HybridError::Check)
    );

    // The QR form.
    let bytes = kit.encode();
    assert_eq!(bytes.len(), KIT_LEN);
    assert_eq!(RecoveryKit::decode(&bytes).unwrap(), kit);
    for i in 0..bytes.len() {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        let ok = RecoveryKit::decode(&bad);
        // The number and digest of the committing event are not under the
        // check bytes: a wrong one is caught when the kit is used.
        if (33..73).contains(&i) {
            assert!(ok.is_ok());
        } else {
            assert!(ok.is_err(), "byte {i}");
        }
    }
}

#[test]
fn the_device_erases_the_rotation_keys_once_the_kit_is_confirmed() {
    let mut ctl = Controller::incept();
    assert!(ctl.holds_rotation_keys());
    let kit = ctl.kit().unwrap().clone();
    let other = Controller::incept().kit().unwrap().clone();
    assert_eq!(ctl.confirm_kit(&other), Err(HybridError::Kit));
    assert!(ctl.holds_rotation_keys());
    ctl.confirm_kit(&kit).unwrap();
    assert!(!ctl.holds_rotation_keys() && ctl.kit().is_none());
    // A backup holds the log and the current authority keys, never
    // rotation keys.
    let restored = Controller::restore(&ctl.backup());
    assert!(!restored.holds_rotation_keys());
    assert_eq!(restored.state(), ctl.state());
    // Rotating takes the sheet; another identity's sheet does nothing.
    assert_eq!(ctl.rotate(&other), Err(HybridError::Kit));
    ctl.rotate(&kit).unwrap();
}

#[test]
fn a_rotation_reveals_the_kit_and_never_makes_its_keys_authority_keys() {
    let mut ctl = Controller::incept();
    let old = keep_kit(&mut ctl);
    let before = ctl.current().public();
    ctl.rotate(&old).unwrap();
    // The event reveals the kit's rotation keys; the new authority keys
    // come from the random source and share nothing with them or with the
    // keys of the state left.
    assert_eq!(ctl.log[1].rotation, old.authority().public());
    assert_eq!(ctl.log[1].keys, ctl.current().public());
    assert!(!shares_component(
        &ctl.current().public(),
        &old.authority().public()
    ));
    assert!(!shares_component(&ctl.current().public(), &before));
    assert_eq!(
        ctl.rotate(&old),
        Err(HybridError::Kit),
        "a used kit is stale"
    );
    let new = ctl.kit().unwrap().clone();
    assert_eq!((new.sn, new.event), (1, ctl.state().head));
    ctl.confirm_kit(&new).unwrap();
    ctl.rotate(&new).unwrap();
}

#[test]
fn without_a_kit_the_identity_cannot_rotate_recover_or_be_abandoned() {
    let mut ctl = Controller::incept();
    ctl.skip_kit();
    assert!(!ctl.holds_rotation_keys());
    // Nothing the device or anyone else holds gives the committed keys.
    let any = Controller::incept().kit().unwrap().clone();
    assert_eq!(ctl.rotate(&any), Err(HybridError::Kit));
    assert_eq!(ctl.abandon(&any), Err(HybridError::Kit));
    let mut log = ctl.log.clone();
    log.push(ctl.rotation_event(ctl.current(), None));
    assert_eq!(verify_log(&log), Err(HybridError::Chain));
}

#[test]
fn a_stolen_device_is_recovered_from_the_kit_and_the_thief_is_left_behind() {
    let mut owner = with_rotations(1);
    let kit = keep_kit(&mut owner);
    let t = TransportPair::generate();
    let card = Card::of(&Credential::issue(&owner, &t, 1, endpoint()), None);
    // The thief takes the device: the log and the current keys.
    let thief = Controller::restore(&owner.backup());
    assert!(!thief.holds_rotation_keys());
    // The owner, on a new device, has the kit and the log a contact holds.
    let contact_view = follow_all(&owner.log).log().to_vec();
    let recovered = Controller::recover(&owner.backup(), contact_view, &kit).unwrap();
    assert_eq!(recovered.state().sn, 2);
    assert!(recovered.holds_rotation_keys(), "a new kit to print");
    // A contact that follows the new log refuses what the thief signs with
    // the old current keys.
    let mut known = first(&owner.log);
    assert_eq!(
        known.offer(&LogPage::of(&recovered.log, 1)),
        Accept::Updated
    );
    let forged = Credential::issue(&thief, &TransportPair::generate(), 2, card.endpoint);
    assert_eq!(
        known.verify_against(&card, &forged),
        Err(HybridError::Mismatch)
    );
    let genuine = Credential::issue(&recovered, &TransportPair::generate(), 2, card.endpoint);
    assert!(known.verify_against(&card, &genuine).is_ok());
    // The thief cannot rotate.
    let mut log = thief.log.clone();
    log.push(thief.rotation_event(thief.current(), Some(&Authority::generate())));
    assert_eq!(verify_log(&log), Err(HybridError::Chain));
    // A kit older than the log's head recovers nothing.
    assert_eq!(
        Controller::recover(&owner.backup(), recovered.log.clone(), &kit).err(),
        Some(HybridError::Kit)
    );
}

// ------------------------------------------------------------ what a contact keeps

#[test]
fn a_contact_follows_rotations_and_ignores_older_views() {
    let mut ctl = Controller::incept();
    let old = ctl.log.clone();
    let mut known = first(&old);
    rotate(&mut ctl);
    assert_eq!(known.offer(&LogPage::of(&ctl.log, 0)), Accept::Updated);
    assert_eq!(
        known.offer(&LogPage::of(&old, 0)),
        Accept::Older,
        "a rollback changes nothing"
    );
    assert_eq!(known.state.sn, 1);
    assert_eq!(known.offer(&LogPage::of(&ctl.log, 1)), Accept::Unchanged);
}

#[test]
fn two_histories_of_one_identity_are_duplicity_and_stay_so() {
    // The owner rotates; a thief who also holds the kit rotates
    // differently at the same sequence number.
    let ctl = Controller::incept();
    let next = ctl.kit().unwrap().authority();
    let mut owner = ctl.log.clone();
    owner.push(ctl.rotation_event(&next, Some(&Authority::generate())));
    let mut thief = ctl.log.clone();
    thief.push(ctl.rotation_event(&next, Some(&Authority::generate())));
    assert!(verify_log(&owner).is_ok() && verify_log(&thief).is_ok());

    let mut first_saw_owner = first(&ctl.log);
    assert_eq!(
        first_saw_owner.offer(&LogPage::of(&owner, 0)),
        Accept::Updated
    );
    assert_eq!(
        first_saw_owner.offer(&LogPage::of(&thief, 1)),
        Accept::Duplicity
    );
    assert!(first_saw_owner.conflict);
    // The thief's event is kept with the mark, as the evidence.
    assert_eq!(first_saw_owner.evidence.as_ref(), Some(&thief[1]));
    // Even the owner's own, valid log is not trusted afterwards.
    assert_eq!(
        first_saw_owner.offer(&LogPage::of(&owner, 0)),
        Accept::Duplicity
    );

    // A contact that saw the thief first holds the thief's history: first
    // seen wins locally. Without witnesses, contacts can disagree.
    let mut first_saw_thief = first(&thief);
    assert_eq!(
        first_saw_thief.offer(&LogPage::of(&owner, 1)),
        Accept::Duplicity
    );
}

/// Two histories that part at sequence number 1, each extended with kits
/// of its own: `a` has `na` events after the inception, `b` has `nb`.
fn parted(na: usize, nb: usize) -> (Vec<KeyEvent>, Vec<KeyEvent>) {
    let base = Controller::incept();
    let kit = base.kit().unwrap().clone();
    let (mut a, mut b) = (base.clone(), base);
    a.rotate(&kit).unwrap();
    b.rotate(&kit).unwrap();
    for _ in 1..na {
        rotate(&mut a);
    }
    for _ in 1..nb {
        rotate(&mut b);
    }
    (a.log, b.log)
}

#[test]
fn a_history_that_parted_earlier_is_found_by_asking_back() {
    for (na, nb) in [(3, 1), (2, 4), (9, 9), (12, 3)] {
        let (a, b) = parted(na, nb);
        let mut known = follow_all(&a);
        assert_eq!(known.state.count(), a.len() as u64);
        // The holder of `a` asks from its head; `b` answers from there.
        let mut from = known.state.sn;
        let mut rounds = 0;
        let outcome = loop {
            rounds += 1;
            match known.offer(&LogPage::of(&b, from)) {
                Accept::Ask(n) => {
                    assert!(n < from || from > b.len() as u64 - 1, "progress");
                    from = n;
                }
                other => break other,
            }
            assert!(rounds < 10);
        };
        assert_eq!(outcome, Accept::Duplicity, "({na}, {nb})");
        assert!(known.conflict);
    }
}

#[test]
fn a_second_history_below_the_head_is_proven_by_the_held_event_before_it() {
    // The holder of `a` is three events past where `b` parted.
    let (a, b) = parted(4, 1);
    let mut known = follow_all(&a);
    assert_eq!(known.state.sn, 4);
    // `b`'s event at 1 is checked against the held event at 0 at once,
    // with no request further back.
    assert_eq!(known.offer(&LogPage::of(&b, 1)), Accept::Duplicity);
    assert_eq!(known.evidence.as_ref(), Some(&b[1]));
    // A different event at 1 that does not name the held event at 0 is
    // not a second history; first in its page it makes the side ask back.
    let mut fresh = follow_all(&a);
    let mut other = b[1].clone();
    other.prev = [7; 32];
    let page = LogPage {
        count: 2,
        events: vec![other],
    };
    assert_eq!(fresh.offer(&page), Accept::Ask(0));
    assert!(!fresh.conflict);
}

#[test]
fn an_answer_must_be_the_whole_page_asked_for() {
    let ctl = with_rotations(9);
    let mut f = Follow::new(ctl.identity(), None).unwrap();
    // A page that starts elsewhere, or holds fewer events than it can.
    assert_eq!(
        f.answer(&LogPage::of(&ctl.log, 1)),
        Err(HybridError::Encoding)
    );
    let mut short = LogPage::of(&ctl.log, 0);
    short.events.truncate(1);
    assert_eq!(f.answer(&short), Err(HybridError::Encoding));
    // The page asked for, then the next one from the head: each moves on.
    assert_eq!(f.answer(&LogPage::of(&ctl.log, 0)), Ok(Step::More));
    assert_eq!(f.from(), 7);
    assert_eq!(f.answer(&LogPage::of(&ctl.log, 7)), Ok(Step::Done));
    // Past the end, the page at the last event.
    assert!(LogPage::of(&ctl.log, 99).is_page_at(99));
}

#[test]
fn a_page_of_another_identity_or_a_forged_event_is_refused() {
    let a = with_rotations(2);
    let b = with_rotations(2);
    let mut known = first(&a.log[..1]);
    assert_eq!(known.offer(&LogPage::of(&b.log, 0)), Accept::Invalid);
    assert_eq!(
        Known::first(&LogPage::of(&b.log, 0), &a.identity()).err(),
        Some(HybridError::Mismatch)
    );
    // A second event at a held number, but signed by keys that were never
    // committed to: not duplicity, only invalid.
    let mut known = first(&a.log[..2]);
    let mut forged = a.log[1].clone();
    forged.next = [7; 32];
    forged.sig = Authority::generate().sign(b"key-event", &forged.signed_bytes());
    let page = LogPage {
        count: 2,
        events: vec![a.log[0].clone(), forged],
    };
    assert_eq!(known.offer(&page), Accept::Invalid);
    assert!(!known.conflict);
    // A gap: the holder asks from its head.
    let mut known = first(&a.log[..1]);
    assert_eq!(known.offer(&LogPage::of(&a.log, 2)), Accept::Ask(0));
    assert_eq!(known.offer(&LogPage::of(&a.log, 0)), Accept::Updated);
}

#[test]
fn a_device_restored_from_an_old_backup_must_not_rotate_with_a_used_kit() {
    // The backup at state 0 holds no rotation keys. The live device rotates
    // with the kit; the device is lost and the old backup restored.
    let mut live = Controller::incept();
    let kit = keep_kit(&mut live);
    let backup = live.backup();
    live.rotate(&kit).unwrap();
    let contact = follow_all(&live.log);
    // What the rule of the specification prevents: the restored device,
    // which has not learned its head, rotating again with the used kit:
    // same keys, another commitment.
    let mut careless = Controller::restore(&backup);
    careless.rotate(&kit).unwrap();
    let mut seen = contact.clone();
    assert_eq!(
        seen.offer(&LogPage::of(&careless.log, 1)),
        Accept::Duplicity
    );
    // What it does instead: it asks a contact for its own log, sees that
    // it is behind, and that the used kit no longer matches the head.
    let own = contact.log().to_vec();
    assert!(own.len() > backup.log.len());
    assert_eq!(
        Controller::recover(&backup, own, &kit).err(),
        Some(HybridError::Kit)
    );
}

// ------------------------------------------------------------ pages and limits

#[test]
fn a_page_holds_at_most_eight_consecutive_events_and_is_checked_before_any_signature() {
    let ctl = with_rotations(9);
    let page = LogPage::of(&ctl.log, 0);
    assert_eq!(page.events.len(), MAX_PAGE_EVENTS);
    assert_eq!(page.count, 10);
    let bytes = page.encode();
    assert_eq!(bytes.len(), MAX_PAGE_LEN);
    assert_eq!(LogPage::decode(&bytes).unwrap(), page);
    assert_eq!(
        LogPage::decode(&bytes[..bytes.len() - 1]),
        Err(HybridError::Encoding)
    );
    let mut nine = bytes.clone();
    nine[9] = 9;
    nine.extend(ctl.log[8].encode());
    assert_eq!(LogPage::decode(&nine), Err(HybridError::Encoding));
    let mut zero = bytes[..PAGE_HEADER_LEN].to_vec();
    zero[9] = 0;
    assert_eq!(LogPage::decode(&zero), Err(HybridError::Encoding));
    // Events out of order, or a count that does not cover them.
    let mut out_of_order = page.clone();
    out_of_order.events.swap(2, 3);
    assert_eq!(
        LogPage::decode(&out_of_order.encode()),
        Err(HybridError::Encoding)
    );
    let mut short = page.clone();
    short.count = 7;
    assert_eq!(LogPage::decode(&short.encode()), Err(HybridError::Encoding));
    // The last page.
    let last = LogPage::of(&ctl.log, 8);
    assert_eq!((last.from(), last.events.len()), (8, 2));
    assert_eq!(LogPage::of(&ctl.log, 99).from(), 9);
}

#[test]
fn a_log_has_no_length_bound_and_is_followed_across_connections() {
    // More events than one connection may give.
    let ctl = with_rotations(69);
    let t = TransportPair::generate();
    let c = Credential::issue(&ctl, &t, 1, endpoint());
    let card = Card::of(&c, None);
    let serve = |request: &[u8]| answer_fetch(request, &[&c], &ctl.log, &c);
    let Fetched::Partial(Some(progress)) = fetch(&card, None, serve).unwrap() else {
        panic!("one connection cannot take 70 events");
    };
    // Pages of 8 from the inception, each after the first repeating the
    // last event held: 8 + 7 * 7 events within the limit of 64.
    assert_eq!(progress.state.count(), 57);
    let Fetched::Done(known, used) = fetch(&card, Some(progress), serve).unwrap() else {
        panic!("the second connection completes it");
    };
    assert_eq!(known.state.count(), 70);
    assert_eq!(used, c);
    // The state a verifier keeps does not grow with the log.
    assert_eq!(known.state, *ctl.state());

    // As an initiator, the identity sends its last 64 events.
    let pages = initiator_pages(&ctl.log);
    assert_eq!((pages.len(), pages[0].from()), (8, 6));
    assert_eq!(
        pages.iter().map(|p| p.events.len()).sum::<usize>(),
        MAX_EVENTS_PER_CONNECTION
    );
    let take = |held: Option<Known>| {
        let mut f = Follow::new(card.identity, held).unwrap();
        let steps: Vec<Step> = pages.iter().map(|p| f.page(p).unwrap()).collect();
        (f, *steps.last().unwrap())
    };
    // A responder that holds the event before them, or the whole log,
    // completes.
    let held = Known::first(&LogPage::of(&ctl.log[..7], 0), &card.identity).unwrap();
    for held in [held, known] {
        let (f, last) = take(Some(held));
        assert_eq!(last, Step::Done);
        f.known().unwrap().verify_against(&card, &c).unwrap();
    }
    // One that holds nothing cannot check them: it asks for the inception,
    // and ends the connection. It gets the log only by a fetch its own user
    // causes, from a card the user imported (PROTOCOL.md section 9.4).
    let mut f = Follow::new(card.identity, None).unwrap();
    assert_eq!(f.page(&pages[0]).unwrap(), Step::More);
    assert_eq!(f.from(), 0);
}

#[test]
fn the_pages_of_a_session_have_a_budget_apart_from_those_of_the_handshake() {
    // An initiator with 64 events: its pages after message 4 fill the
    // budget before admission in every handshake.
    let mut ctl = with_rotations(63);
    let identity = ctl.identity();
    // The responder already holds the log, taken over earlier connections.
    let mut known = first(&ctl.log);
    while known.state.count() < ctl.log.len() as u64 {
        assert_eq!(
            known.offer(&LogPage::of(&ctl.log, known.state.sn)),
            Accept::Updated
        );
    }
    let mut handshake = Follow::new(identity, Some(known)).unwrap();
    for page in initiator_pages(&ctl.log) {
        assert_eq!(handshake.page(&page).unwrap(), Step::Done);
    }
    // On the session that follows it rotates and sends an EndpointUpdate.
    rotate(&mut ctl);
    let update = LogPage::of(&ctl.log, ctl.log.len() as u64 - 8);
    // One count for both would refuse it.
    let mut one_count = handshake.clone();
    assert_eq!(one_count.page(&update).unwrap(), Step::OutOfBudget);
    // The session's own count takes it.
    let held = handshake.into_known().unwrap();
    let mut session = Follow::in_session(identity, held).unwrap();
    assert_eq!(session.page(&update).unwrap(), Step::Done);
    assert_eq!(session.known().unwrap().state, *ctl.state());
    // And it is bounded too: 8 pages of 8 events, then nothing more.
    for _ in 1..MAX_EVENTS_PER_SESSION / MAX_PAGE_EVENTS {
        assert_eq!(session.page(&update).unwrap(), Step::Done);
    }
    assert_eq!(session.page(&update).unwrap(), Step::OutOfBudget);
}

#[test]
fn a_credential_under_a_head_the_contact_has_not_reached_is_refused() {
    let mut ctl = Controller::incept();
    let card = Card::of(
        &Credential::issue(&ctl, &TransportPair::generate(), 1, endpoint()),
        None,
    );
    let known = first(&ctl.log);
    rotate(&mut ctl);
    let c = Credential::issue(&ctl, &TransportPair::generate(), 1, card.endpoint);
    assert_eq!(known.verify_against(&card, &c), Err(HybridError::Mismatch));
}

// ------------------------------------------------------------ composite signature

#[test]
fn a_composite_signature_needs_both_components_from_the_same_keys() {
    let a = Authority::generate();
    let b = Authority::generate();
    let msg = b"a credential";
    let sa = a.sign(b"credential", msg);
    let sb = b.sign(b"credential", msg);
    assert_eq!(sa.len(), COMPOSITE_SIG_LEN);
    assert!(composite_verify(&a.public(), b"credential", msg, &sa));
    let (pq_a, ed_a) = sa.split_at(sa.len() - 64);
    let (pq_b, ed_b) = sb.split_at(sb.len() - 64);
    // ML-DSA of A with Ed25519 of B, and the reverse.
    for (pq, ed) in [(pq_a, ed_b), (pq_b, ed_a)] {
        let mixed = [pq, ed].concat();
        assert!(!composite_verify(&a.public(), b"credential", msg, &mixed));
        assert!(!composite_verify(&b.public(), b"credential", msg, &mixed));
    }
    // Keys mixed between two identities.
    let mixed_keys = AuthorityPublic {
        ed: a.public().ed,
        pq: b.public().pq,
    };
    assert!(!composite_verify(&mixed_keys, b"credential", msg, &sa));
    assert!(!composite_verify(&mixed_keys, b"credential", msg, &sb));
    // Stripped: one component alone, at any length.
    assert!(!composite_verify(&a.public(), b"credential", msg, ed_a));
    assert!(!composite_verify(&a.public(), b"credential", msg, pq_a));
    // Another domain.
    assert!(!composite_verify(&a.public(), b"key-event", msg, &sa));
}

#[test]
fn a_component_made_outside_the_composite_does_not_verify_inside_it() {
    use pq_lab::prims::{SigAlg, SigKeypair};
    // A plain ML-DSA-65 and a plain Ed25519 signature over the message, as
    // if the keys had been reused elsewhere.
    let pq = SigKeypair::generate(SigAlg::MlDsa65);
    let ed = SigKeypair::generate(SigAlg::Ed25519);
    let msg = b"a credential";
    let plain = [pq.sign(b"", msg), ed.sign_ed25519_raw(msg)].concat();
    let public = AuthorityPublic {
        ed: ed.public.clone(),
        pq: pq.public.clone(),
    };
    assert!(!composite_verify(&public, b"credential", msg, &plain));
}

// ------------------------------------------------------------ card

#[test]
fn the_card_is_compact_canonical_and_catches_typing_errors() {
    let (_, _, c) = identity_with_credential();
    for cap in [None, Some([7u8; 16])] {
        let card = Card::of(&c, cap);
        let bytes = card.encode();
        assert_eq!(bytes.len(), CARD_LEN[usize::from(cap.is_some())]);
        assert_eq!(Card::decode(&bytes).unwrap(), card);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            assert!(Card::decode(&bad).is_err(), "byte {i}");
        }
        assert!(Card::decode(&bytes[..bytes.len() - 1]).is_err());
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Card::decode(&longer).is_err());
    }
}

#[test]
fn the_card_is_version_1_and_a_card_of_the_classical_baseline_is_refused() {
    let (_, _, c) = identity_with_credential();
    let bytes = Card::of(&c, None).encode();
    assert_eq!(bytes[0], 1);
    assert!(pq_lab::card::text_form(&bytes).starts_with("MONOLITH1:"));
    // The classical baseline's card has the same version byte and text
    // prefix, and 171 or 187 bytes (`docs/PROTOCOL.md` section 11.3).
    for len in [171, 187] {
        let mut classical = vec![0u8; len];
        classical[0] = 1;
        assert_eq!(Card::decode(&classical), Err(HybridError::Encoding));
    }
}

#[test]
fn every_label_is_distinct_and_none_is_a_label_of_the_classical_baseline() {
    // Every label the product crates of the classical baseline use.
    const CLASSICAL: &[&[u8]] = &[
        b"MONOLITH-SESSION-V1",
        b"MONOLITH-FINGERPRINT-V1",
        b"MONOLITH-CONTACT-CARD-V1",
        b"MONOLITH-VAULT-PAYLOAD-V1",
        b"MONOLITH-MESSAGE-STORE-V1",
        b"MONOLITH-TRANSFER-STORE-V1",
        b"MONOLITH-TRANSFER-STAGING-V1",
        b"MONOLITH-TRANSFER-BLOB-V1",
    ];
    for (i, a) in LABELS.iter().enumerate() {
        assert!(!CLASSICAL.contains(a), "{}", String::from_utf8_lossy(a));
        assert!(
            !LABELS[i + 1..].contains(a),
            "{}",
            String::from_utf8_lossy(a)
        );
    }
    for a in &LABELS[..LABELS.len() - 1] {
        assert!(a.starts_with(b"MONOLITH-V1-"));
    }
    assert_eq!(*LABELS.last().unwrap(), b"COMPSIG-MLDSA65-Ed25519-SHA512");
}

// ------------------------------------------------------------ credential

#[test]
fn a_log_and_a_credential_verify_against_their_card() {
    let (ctl, t, c) = identity_with_credential();
    let card = Card::of(&c, None);
    assert_eq!(Credential::decode(&c.encode()).unwrap(), c);
    assert_eq!(c.encode().len(), CREDENTIAL_LEN);
    assert_eq!(CREDENTIAL_LEN, 5079);
    let known = first(&ctl.log);
    known.verify_against(&card, &c).unwrap();
    assert_eq!(known.state.identity, card.identity);
    assert_eq!((c.dh, c.kem.clone()), (t.dh.public, t.kem.public.clone()));
}

#[test]
fn substituted_keys_or_another_identity_are_refused() {
    let (ctl, _, c) = identity_with_credential();
    let card = Card::of(&c, None);
    let known = first(&ctl.log);
    // Other transport keys under the same signature.
    let mut swapped = c.clone();
    swapped.kem = TransportPair::generate().kem.public;
    assert_eq!(
        known.verify_against(&card, &swapped),
        Err(HybridError::Signature)
    );
    let mut swapped = c.clone();
    swapped.dh = TransportPair::generate().dh.public;
    assert_eq!(
        known.verify_against(&card, &swapped),
        Err(HybridError::Signature)
    );
    // Another identity's valid log for this card.
    let (other, _, oc) = identity_with_credential();
    assert_eq!(
        Known::first(&LogPage::of(&other.log, 0), &card.identity).err(),
        Some(HybridError::Mismatch)
    );
    // This identity's log with a credential signed by another identity.
    assert_eq!(known.verify_against(&card, &oc), Err(HybridError::Mismatch));
    // A card whose transport commitment was changed (an attacker's keys):
    // the genuine credential does not match it.
    let mut card2 = card.clone();
    card2.transport = [9; 32];
    assert_eq!(known.verify_against(&card2, &c), Err(HybridError::Mismatch));
}

#[test]
fn a_credential_must_be_signed_under_the_head_of_the_log() {
    let (mut ctl, t, old) = identity_with_credential();
    let card = Card::of(&old, None);
    rotate(&mut ctl);
    let known = first(&ctl.log);
    // The old credential, signed by keys that are no longer current.
    assert_eq!(
        known.verify_against(&card, &old),
        Err(HybridError::Mismatch)
    );
    // A new credential under the new state: the old card still anchors it.
    let new = Credential::issue(&ctl, &t, 1, old.endpoint);
    assert!(known.verify_against(&card, &new).is_ok());
}

#[test]
fn an_older_epoch_than_the_card_is_a_rollback_and_a_newer_one_a_successor() {
    let ctl = Controller::incept();
    let (t1, t2) = (TransportPair::generate(), TransportPair::generate());
    let e = endpoint();
    let c1 = Credential::issue(&ctl, &t1, 1, e);
    let c2 = Credential::issue(&ctl, &t2, 2, e);
    let known = first(&ctl.log);
    assert_eq!(
        known.verify_against(&Card::of(&c2, None), &c1),
        Err(HybridError::Mismatch)
    );
    assert!(known.verify_against(&Card::of(&c1, None), &c2).is_ok());
}

#[test]
fn the_key_state_orders_credentials_before_the_epoch() {
    // A thief of the state-0 keys signs the largest epoch there; the card a
    // contact holds is that credential's.
    let (mut ctl, t, _) = identity_with_credential();
    let thief = ctl.clone();
    let planted = Credential::issue(&thief, &TransportPair::generate(), u64::MAX, endpoint());
    let card = Card::of(&planted, None);
    // The owner rotates with the kit and starts again at epoch 1.
    rotate(&mut ctl);
    let known = follow_all(&ctl.log);
    let owner = Credential::issue(&ctl, &t, 1, endpoint());
    assert!(known.verify_against(&card, &owner).is_ok());
    // The planted credential no longer counts, whatever its epoch.
    assert_eq!(
        known.verify_against(&card, &planted),
        Err(HybridError::Mismatch)
    );
}

// ------------------------------------------------------------ handshake payloads

#[test]
fn what_the_initiator_sends_does_not_depend_on_what_the_responder_holds() {
    let (mut ctl, _, c) = identity_with_credential();
    let card = Card::of(&c, None);
    // Message 3: the card and the credential, on every connection.
    let m3 = message3(&card, &c);
    assert_eq!(m3.len(), CARD_LEN[0] + CREDENTIAL_LEN);
    assert_eq!(read_message3(&m3).unwrap(), (card, c));
    assert!(read_message3(&m3[..m3.len() - 1]).is_err());
    // After message 4, which carries nothing, the log from the inception
    // in pages of 8: a function of the initiator's log alone.
    assert_eq!(initiator_pages(&ctl.log).len(), 1);
    for _ in 0..9 {
        rotate(&mut ctl);
    }
    let pages = initiator_pages(&ctl.log);
    assert_eq!(
        pages
            .iter()
            .map(|p| (p.from(), p.events.len(), p.count))
            .collect::<Vec<_>>(),
        vec![(0, 8, 10), (8, 2, 10)]
    );
    // The responder knows how many pages to read from the first one's
    // count, whatever it holds.
    assert_eq!(initiator_page_count(pages[0].count), pages.len());
    assert_eq!(
        [1, 8, 9, 64, 65, 1000].map(initiator_page_count),
        [1, 1, 2, 8, 8, 8]
    );
}

#[test]
fn a_responder_that_holds_the_whole_log_still_verifies_every_page() {
    let ctl = with_rotations(9);
    let mut pages = initiator_pages(&ctl.log);
    // Its first page already reaches the count: a responder that holds the
    // whole log is done after it.
    let mut f = Follow::new(ctl.identity(), Some(follow_all(&ctl.log))).unwrap();
    assert_eq!(f.page(&pages[0]).unwrap(), Step::Done);
    // It reads the second page all the same, and a held event whose
    // signature was spoiled is refused: the digest leaves the signature
    // out, so only the verification catches it.
    let last = pages[1].events.len() - 1;
    pages[1].events[last].sig[0] ^= 1;
    assert_eq!(f.page(&pages[1]).err(), Some(HybridError::Chain));
    // A responder that holds nothing refuses the same page at the same
    // point of the stream.
    let mut g = Follow::new(ctl.identity(), None).unwrap();
    assert_eq!(g.page(&pages[0]).unwrap(), Step::More);
    assert!(g.page(&pages[1]).is_err());
}

#[test]
fn the_responder_takes_the_initiator_log_from_its_pages() {
    let mut ctl = Controller::incept();
    let t = TransportPair::generate();
    let old_card = Card::of(&Credential::issue(&ctl, &t, 1, endpoint()), None);
    let held = first(&ctl.log);
    rotate(&mut ctl);
    rotate(&mut ctl);
    let c = Credential::issue(&ctl, &t, 1, old_card.endpoint);
    let (card3, c3) = read_message3(&message3(&Card::of(&c, None), &c)).unwrap();
    // A responder that knew the identity before its rotations, and one
    // that never knew it, take the same pages.
    for held in [Some(held), None] {
        let mut f = Follow::new(card3.identity, held).unwrap();
        let mut step = Step::More;
        for page in initiator_pages(&ctl.log) {
            step = f.page(&page).unwrap();
        }
        assert_eq!(step, Step::Done);
        f.known().unwrap().verify_against(&card3, &c3).unwrap();
        f.known().unwrap().verify_against(&old_card, &c3).unwrap();
    }
}

// ------------------------------------------------------------ fetch

#[test]
fn the_fetch_answers_only_a_holder_of_the_card() {
    let (ctl, _, c) = identity_with_credential();
    let card = Card::of(&c, None);
    let request = fetch_request(&card, 0);
    assert_eq!(request.len(), FETCH_REQUEST_LEN);
    let answer = answer_fetch(&request, &[&c], &ctl.log, &c).expect("an answer");
    let (page, got) = open_fetch(&card, &request, &answer).unwrap();
    assert_eq!((page, got), (LogPage::of(&ctl.log, 0), c.clone()));
    // A card of another identity, or random bytes: no answer at all.
    let (_, _, other) = identity_with_credential();
    let req = fetch_request(&Card::of(&other, None), 0);
    assert!(answer_fetch(&req, &[&c], &ctl.log, &c).is_none());
    let junk = pq_lab::prims::random::<56>();
    assert!(answer_fetch(&junk, &[&c], &ctl.log, &c).is_none());
    // The identity alone (the fingerprint), without the transport
    // commitment, is not enough.
    let mut guessed = card.clone();
    guessed.transport = [0; 32];
    let req = fetch_request(&guessed, 0);
    assert!(answer_fetch(&req, &[&c], &ctl.log, &c).is_none());
    // The sequence number is under the tag.
    let mut moved = request.clone();
    moved[23] ^= 1;
    assert!(answer_fetch(&moved, &[&c], &ctl.log, &c).is_none());
}

#[test]
fn every_answer_is_sealed_under_its_own_key() {
    let (ctl, _, c) = identity_with_credential();
    let card = Card::of(&c, None);
    let request = fetch_request(&card, 0);
    let a1 = answer_fetch(&request, &[&c], &ctl.log, &c).unwrap();
    let a2 = answer_fetch(&request, &[&c], &ctl.log, &c).unwrap();
    assert_ne!(a1, a2, "a replayed request gets a different sealing");
    assert!(open_fetch(&card, &request, &a1).is_ok() && open_fetch(&card, &request, &a2).is_ok());
    // An answer to one request does not open as the answer to another.
    let other = fetch_request(&card, 0);
    assert!(open_fetch(&card, &other, &a1).is_err());
    // A bit flipped anywhere in the answer is refused.
    for i in [0, 16, a1.len() / 2, a1.len() - 1] {
        let mut bad = a1.clone();
        bad[i] ^= 1;
        assert!(open_fetch(&card, &request, &bad).is_err(), "byte {i}");
    }
}

#[test]
fn an_endpoint_that_is_not_the_identity_cannot_answer_for_it() {
    // The card's endpoint was replaced by an attacker's, who serves a log
    // and a credential of its own, sealed with the card's keys (it holds
    // the card).
    let (_, _, victim) = identity_with_credential();
    let (actl, _, ac) = identity_with_credential();
    let card = Card::of(&victim, None);
    let mut forged = ac.clone();
    forged.identity = victim.identity;
    let serve = |r: &[u8]| answer_fetch(r, &[&victim], &actl.log, &forged);
    assert_eq!(fetch(&card, None, serve).err(), Some(HybridError::Mismatch));
}

#[test]
fn a_retired_credential_still_fetches_until_it_is_dropped() {
    let ctl = Controller::incept();
    let e = endpoint();
    let old = Credential::issue(&ctl, &TransportPair::generate(), 1, e);
    let new = Credential::issue(&ctl, &TransportPair::generate(), 2, e);
    let old_card = Card::of(&old, None);
    // Accepted: the current credential and the one retired last.
    let serve = |r: &[u8]| answer_fetch(r, &[&new, &old], &ctl.log, &new);
    let Fetched::Done(_, used) = fetch(&old_card, None, serve).unwrap() else {
        panic!("one event")
    };
    assert_eq!(used.epoch, 2);
    // Once only the new one is accepted, the old card gets nothing.
    let serve = |r: &[u8]| answer_fetch(r, &[&new], &ctl.log, &new);
    assert_eq!(
        fetch(&old_card, None, serve).err(),
        Some(HybridError::Refused)
    );
}

#[test]
fn a_server_that_rolls_back_is_refused() {
    let mut ctl = Controller::incept();
    let t = TransportPair::generate();
    let old_log = ctl.log.clone();
    let old = Credential::issue(&ctl, &t, 1, endpoint());
    let card = Card::of(&old, None);
    rotate(&mut ctl);
    let held = first(&ctl.log);
    // Someone serves the log and credential of before the rotation.
    let serve = |r: &[u8]| answer_fetch(r, &[&old], &old_log, &old);
    assert_eq!(
        fetch(&card, Some(held), serve).err(),
        Some(HybridError::Mismatch)
    );
}
