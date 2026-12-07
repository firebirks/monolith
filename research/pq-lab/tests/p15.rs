//! P15: a second event at a published state. Option C, which the owner
//! adopted on 2026-12-07 (authority keys and rotation keys apart, the
//! protocol's log of `src/hybrid.rs`), against option A, the log as Stage 1
//! first specified it (`src/option_a.rs`), with the same page, follow and
//! fetch code. Each test is one point of the owner's review
//! (`docs/adr/0019-p15-separate-rotation-keys.md`).

use pq_lab::hybrid::{
    self as c, Accept, Authority, AuthorityPublic, Card, Credential, Fetched, Follow, HybridError,
    KeyEvent as Event, Known, LogEvent, LogPage, MAX_EVENTS_PER_CONNECTION, MAX_MESSAGE_BODY_LEN,
    MAX_PAGE_EVENTS, MAX_UPDATE_EVENTS, RecoveryKit, Step, TransportPair, answer_fetch,
    composite_verify, fetch_of, page_len,
};
use pq_lab::option_a as a;
use pq_lab::oracle::{self, Family};

fn endpoint() -> [u8; 32] {
    pq_lab::prims::random()
}

fn keep_kit(ctl: &mut c::Controller) -> RecoveryKit {
    let kit = ctl.kit().expect("a kit waits for confirmation").clone();
    ctl.confirm_kit(&kit).unwrap();
    kit
}

/// Rotates with the sheet the user kept, and returns that sheet: now a
/// used kit.
fn rotate(ctl: &mut c::Controller) -> RecoveryKit {
    let kit = keep_kit(ctl);
    ctl.rotate(&kit).unwrap();
    kit
}

/// An identity after `n` rotations, its controllers at each state, and the
/// used sheets.
fn history(n: usize) -> (Vec<c::Controller>, Vec<RecoveryKit>) {
    let mut ctl = c::Controller::incept();
    let (mut states, mut kits) = (vec![], vec![]);
    for _ in 0..n {
        let mut at = ctl.clone();
        keep_kit(&mut at);
        states.push(at);
        kits.push(rotate(&mut ctl));
    }
    states.push(ctl);
    (states, kits)
}

fn first<E: LogEvent>(log: &[E]) -> Known<E> {
    Known::first(&LogPage::of(log, 0), &log[0].digest()).unwrap()
}

fn follow_all<E: LogEvent>(log: &[E]) -> Known<E> {
    let mut f = Follow::new(log[0].digest(), None).unwrap();
    loop {
        match f.answer(&LogPage::of(log, f.from())).unwrap() {
            Step::Done => return f.into_known().unwrap(),
            Step::More => {}
            Step::OutOfBudget => panic!("budget"),
        }
    }
}

fn a_keep_kit(ctl: &mut a::Controller) -> RecoveryKit {
    let kit = ctl.kit().unwrap().clone();
    ctl.confirm_kit(&kit).unwrap();
    kit
}

fn a_history(n: usize) -> (Vec<a::Controller>, Vec<RecoveryKit>) {
    let mut ctl = a::Controller::incept();
    let (mut states, mut kits) = (vec![], vec![]);
    for _ in 0..n {
        let kit = a_keep_kit(&mut ctl);
        states.push(ctl.clone());
        ctl.rotate(&kit).unwrap();
        kits.push(kit);
    }
    states.push(ctl);
    (states, kits)
}

/// What a broken signature family gives: the secret behind a composite
/// public key the adversary sees, if both its families are broken.
fn break_keys(p: &AuthorityPublic) -> Option<Authority> {
    let pq = oracle::recover(Family::MlDsa, &p.pq)?;
    let ed = oracle::recover(Family::Ed25519, &p.ed)?;
    Some(Authority::from_private(
        &[pq, ed].concat().try_into().unwrap(),
    ))
}

/// A page of the held event before `extra`, then `extra`.
fn page_with(log: &[Event], extra: Event) -> LogPage<Event> {
    let p = extra.sn as usize;
    LogPage {
        count: p as u64 + 1,
        events: vec![log[p - 1].clone(), extra],
    }
}

// ------------------------------------------------------------ the format

#[test]
fn an_event_states_the_authority_keys_and_reveals_the_rotation_keys() {
    let (states, kits) = history(3);
    let ctl = &states[3];
    let state = c::verify_log(&ctl.log).unwrap();
    assert_eq!(state.identity, ctl.log[0].digest());
    assert_eq!(state.keys, ctl.current().public());
    for ev in &ctl.log {
        assert_eq!(Event::decode(&ev.encode()).unwrap(), *ev);
        assert_eq!(ev.encode().len(), c::EVENT_LEN);
    }
    assert_eq!(c::EVENT_LEN, 7446);
    // The inception reveals nothing; event i + 1 reveals the keys of kit i,
    // which the event before committed to, and states authority keys that
    // no kit gives.
    assert_eq!(ctl.log[0].rotation, c::no_keys());
    for (i, kit) in kits.iter().enumerate() {
        let r = kit.authority().public();
        assert_eq!(ctl.log[i + 1].rotation, r);
        assert_eq!(r.commitment(), ctl.log[i].next);
        for ev in &ctl.log {
            assert!(!c::shares_component(&ev.keys, &r));
        }
    }
}

// ------------------------------------------------------------ point 1

#[test]
fn p1_authority_keys_current_or_past_sign_no_second_history_and_no_rotation() {
    // The owner is at state 2. The thief holds A_0 and A_1 from old backups
    // and A_2 from the device.
    let (states, _) = history(2);
    let owner = &states[2];
    let stolen = [states[0].current(), states[1].current(), owner.current()];
    let up_to_date = follow_all(&owner.log);
    for (k, thief) in stolen.iter().enumerate() {
        // A second event at 1 or 2, a rotation past the head at 3, and an
        // abandonment at each: the thief puts its keys where the rotation
        // keys go, or the published rotation keys with its own signature.
        for p in 1..=3usize {
            let at = &states[p - 1];
            let theirs = Authority::generate().public();
            let mut attempts = vec![
                at.transition(thief, Some(&theirs), Some(&theirs)),
                at.transition(thief, None, None),
            ];
            if p <= 2 {
                let mut copied = owner.log[p].clone();
                copied.keys = theirs.clone();
                copied.sign_with(thief);
                attempts.push(copied);
            }
            for ev in attempts {
                let mut log = owner.log[..p].to_vec();
                log.push(ev.clone());
                assert!(c::verify_log(&log).is_err(), "A_{k} at {p}");
                // At a contact at the head and at one behind: invalid, no
                // conflict, nothing taken.
                let mut current = up_to_date.clone();
                assert_eq!(
                    current.offer(&page_with(&owner.log, ev.clone())),
                    Accept::Invalid
                );
                assert!(!current.conflict && current.state == up_to_date.state);
                let mut behind = first(&owner.log[..p]);
                let before = behind.state.clone();
                assert_eq!(behind.offer(&page_with(&owner.log, ev)), Accept::Invalid);
                assert_eq!(behind.state, before);
            }
        }
    }

    // The same theft under A: the current keys sign a second event at the
    // head, which contacts at the head mark and contacts behind follow.
    let (a_states, _) = a_history(2);
    let (a_owner, a_at1) = (&a_states[2], &a_states[1]);
    let fork = [
        a_at1.log.clone(),
        vec![a_at1.rotation_event(a_owner.current(), Some(&Authority::generate()))],
    ]
    .concat();
    assert!(a::verify_log(&fork).is_ok());
    assert_eq!(
        follow_all(&a_owner.log).offer(&LogPage::of(&fork, 1)),
        Accept::Duplicity
    );
    assert_eq!(
        first(&a_at1.log).offer(&LogPage::of(&fork, 1)),
        Accept::Updated
    );
}

// ------------------------------------------------------------ point 2

#[test]
fn p2_a_used_kit_signs_no_credential_of_the_state_it_made() {
    let (states, kits) = history(1);
    let owner = &states[1];
    let used = kits[0].authority();
    let t = TransportPair::generate();
    let genuine = owner.credential(&t, 1, endpoint());
    let card = Card::of(&genuine, None);
    let contact = follow_all(&owner.log);
    contact.verify_against(&card, &genuine).unwrap();
    // Under the state the kit made, and under the state before it.
    let id = owner.identity();
    for state in [owner.state().head, states[0].state().head] {
        let forged = Credential::sign_by(id, state, &used, &t, 2, card.endpoint);
        assert!(contact.verify_against(&card, &forged).is_err());
        let keys = if state == owner.state().head {
            owner.current().public()
        } else {
            states[0].current().public()
        };
        assert!(!composite_verify(
            &keys,
            b"credential",
            &forged.signed_bytes(),
            &forged.sig
        ));
    }

    // Under A the used sheet holds the current keys and signs credentials
    // that every contact at the head takes.
    let (a_states, a_kits) = a_history(1);
    let a_kit = &a_kits[0];
    let a_owner = &a_states[1];
    assert_eq!(a_kit.authority().public(), a_owner.current().public());
    let a_genuine = a_owner.credential(&t, 1, endpoint());
    let a_card = Card::of(&a_genuine, None);
    let a_forged = Credential::sign_by(
        a_owner.identity(),
        a_owner.state().head,
        &a_kit.authority(),
        &TransportPair::generate(),
        2,
        a_card.endpoint,
    );
    assert!(
        follow_all(&a_owner.log)
            .verify_against(&a_card, &a_forged)
            .is_ok()
    );
}

// ------------------------------------------------------------ point 3

#[test]
fn p3_a_copied_used_kit_still_authorizes_a_second_history() {
    // The owner rotated twice. Whoever copied sheet 0 or sheet 1 signs a
    // second event at the state that sheet made, and goes on from it.
    let (states, kits) = history(2);
    let owner = &states[2];
    for (j, kit) in kits.iter().enumerate() {
        let r = kit.authority();
        let theirs = Authority::generate();
        let then = Authority::generate();
        let at = &states[j];
        let mut fork = at.log.clone();
        fork.push(at.transition(&r, Some(&theirs.public()), Some(&then.public())));
        let mut thief_ctl_state = c::verify_log(&fork).unwrap();
        // The thief rotates on with keys of its own.
        let mut next = fork[j + 1].clone();
        next.sn += 1;
        next.prev = thief_ctl_state.head;
        next.rotation = then.public();
        next.keys = Authority::generate().public();
        next.next = Authority::generate().public().commitment();
        next.sign_with(&then);
        fork.push(next);
        thief_ctl_state = c::verify_log(&fork).unwrap();
        assert_eq!(thief_ctl_state.sn, j as u64 + 2);

        // A contact at the head marks the conflict, with the evidence.
        let mut current = follow_all(&owner.log);
        assert_eq!(
            current.offer(&LogPage::of(&fork, j as u64 + 1)),
            Accept::Duplicity
        );
        assert_eq!(current.evidence.as_ref(), Some(&fork[j + 1]));
        // A contact behind the forged state follows the second history.
        let mut behind = first(&at.log);
        assert_eq!(behind.offer(&LogPage::of(&fork, j as u64)), Accept::Updated);
        assert_eq!(behind.state, thief_ctl_state);
        // A new contact whose card names the genuine head refuses it; one
        // whose card names a state before the fork takes the thief's
        // credentials. The thief's authority keys are its own.
        let t = TransportPair::generate();
        let genuine_card = Card::of(&owner.credential(&t, 1, endpoint()), None);
        let old_card = Card::of(&at.credential(&t, 1, endpoint()), None);
        let forked = follow_all(&fork);
        assert!(!forked.contains(&genuine_card.state));
        assert!(forked.contains(&old_card.state));
        // The copied sheet can also abandon there.
        let mut ended = at.log.clone();
        ended.push(at.transition(&r, None, None));
        let mut behind = first(&at.log);
        assert_eq!(
            behind.offer(&LogPage::of(&ended, j as u64)),
            Accept::Updated
        );
        assert!(behind.state.abandoned());
        let mut current = follow_all(&owner.log);
        assert_eq!(
            current.offer(&LogPage::of(&ended, j as u64 + 1)),
            Accept::Duplicity
        );
    }
}

// ------------------------------------------------------------ point 4

#[test]
fn p4_both_signature_families_broken_fork_published_states_but_cannot_open_the_head() {
    oracle::with_broken(&[Family::MlDsa, Family::Ed25519], || {
        let (states, _) = history(3);
        let owner = &states[3];
        let t = TransportPair::generate();
        let credential = owner.credential(&t, 1, endpoint());
        let card = Card::of(&credential, None);
        // What the adversary sees: the log, a credential and a card.
        let mut seen: Vec<AuthorityPublic> = vec![];
        for ev in &owner.log {
            seen.push(ev.keys.clone());
            if ev.rotation != c::no_keys() {
                seen.push(ev.rotation.clone());
            }
        }
        let broken: Vec<Authority> = seen.iter().map(|k| break_keys(k).unwrap()).collect();
        // A second history from every published state: event j reveals the
        // rotation keys that sign event j.
        for j in 1..=3usize {
            let r = break_keys(&owner.log[j].rotation).unwrap();
            let at = &states[j - 1];
            let fork = [
                at.log.clone(),
                vec![at.transition(
                    &r,
                    Some(&Authority::generate().public()),
                    Some(&Authority::generate().public()),
                )],
            ]
            .concat();
            let mut current = follow_all(&owner.log);
            assert_eq!(
                current.offer(&LogPage::of(&fork, j as u64)),
                Accept::Duplicity
            );
        }
        // Credentials under the head (F is lost).
        let a3 = break_keys(&owner.state().keys).unwrap();
        let forged = Credential::sign_by(
            owner.identity(),
            owner.state().head,
            &a3,
            &TransportPair::generate(),
            2,
            card.endpoint,
        );
        assert!(
            follow_all(&owner.log)
                .verify_against(&card, &forged)
                .is_ok()
        );
        // No rotation past the head: the keys the head committed to are on
        // the sheet only, and no key the adversary holds or makes opens the
        // commitment.
        let hidden = owner.kit().unwrap().authority().public().encode();
        let published: Vec<u8> = owner
            .log
            .iter()
            .flat_map(LogEvent::encode)
            .chain(credential.encode())
            .chain(card.encode())
            .collect();
        assert!(
            !published
                .windows(32)
                .any(|w| hidden.windows(32).any(|x| x == w))
        );
        let mut candidates = broken;
        candidates.push(Authority::generate());
        for k in &candidates {
            assert_ne!(k.public().commitment(), owner.state().next);
            for keys in [Some(Authority::generate().public()), None] {
                let mut log = owner.log.clone();
                log.push(owner.transition(k, keys.as_ref(), keys.as_ref()));
                assert_eq!(c::verify_log(&log).err(), Some(HybridError::Chain));
            }
        }
    });
    // One family broken: no composite key gives up its secret.
    let (states, _) = history(1);
    for family in [Family::MlDsa, Family::Ed25519] {
        oracle::with_broken(&[family], || {
            for ev in &states[1].log {
                assert!(break_keys(&ev.keys).is_none());
            }
            assert!(break_keys(&states[1].log[1].rotation).is_none());
        });
    }
}

// ------------------------------------------------------------ point 5

#[test]
fn p5_a_backup_of_any_age_and_the_last_kit_recover_the_identity() {
    // The backup is from state 0. The owner rotated twice afterwards and
    // then lost the device, which a thief now holds.
    let mut ctl = c::Controller::incept();
    let first_kit = keep_kit(&mut ctl);
    let old_backup = ctl.backup();
    ctl.rotate(&first_kit).unwrap();
    rotate(&mut ctl);
    let last_kit = keep_kit(&mut ctl);
    let thief = c::Controller::restore(&ctl.backup());
    let t = TransportPair::generate();
    let card = Card::of(&ctl.credential(&t, 1, endpoint()), None);
    let contact = follow_all(&ctl.log);

    // The restored device presents a credential under its state 0. The
    // contact refuses it only because it is not the head, and sends the
    // events after the device's last one (PROTOCOL.md section 4.8).
    let restored = c::Controller::restore(&old_backup);
    let old = restored.credential(&t, 2, card.endpoint);
    assert_eq!(
        contact.verify_against(&Card::of(&old, None), &old),
        Err(HybridError::Mismatch)
    );
    let behind_pages = LogPage::of(contact.log(), restored.state().count());
    let mut own = first(&restored.log);
    assert_eq!(own.offer(&behind_pages), Accept::Updated);
    assert_eq!(own.state, *ctl.state());

    // The last sheet recovers; the backup's own keys play no part in the
    // rotation.
    let recovered = c::Controller::recover(&old_backup, own.log().to_vec(), &last_kit).unwrap();
    assert_eq!(recovered.state().sn, 3);
    // The contact follows the rotation. The new credential is under fresh
    // authority keys; what the thief and the old backup hold is refused.
    let mut contact = contact;
    assert_eq!(
        contact.offer(&LogPage::of(&recovered.log, 2)),
        Accept::Updated
    );
    let genuine = recovered.credential(&TransportPair::generate(), 1, card.endpoint);
    assert!(contact.verify_against(&card, &genuine).is_ok());
    for stale in [&thief, &restored] {
        let forged = stale.credential(&TransportPair::generate(), 9, card.endpoint);
        assert_eq!(
            contact.verify_against(&card, &forged),
            Err(HybridError::Mismatch)
        );
    }
    // A log that does not extend the backup's is not the identity's.
    let other = c::Controller::incept();
    assert_eq!(
        c::Controller::recover(&old_backup, other.log.clone(), &last_kit).err(),
        Some(HybridError::Mismatch)
    );
}

#[test]
fn p5_a_used_kit_recovers_nothing() {
    let (states, kits) = history(2);
    let backup = states[2].backup();
    for kit in &kits {
        assert_eq!(
            c::Controller::recover(&backup, states[2].log.clone(), kit).err(),
            Some(HybridError::Kit)
        );
    }
}

// ------------------------------------------------------------ point 6

#[test]
fn p6_an_abandonment_is_signed_by_the_kit_and_reaches_contacts() {
    let (states, _) = history(1);
    let mut ctl = states[1].clone();
    let last = ctl.credential(&TransportPair::generate(), 1, endpoint());
    let card = Card::of(&last, None);
    let mut contact = follow_all(&ctl.log);
    // The current authority keys cannot abandon.
    let thief = ctl.transition(ctl.current(), None, None);
    let mut probe = contact.clone();
    assert_eq!(probe.offer(&page_with(&ctl.log, thief)), Accept::Invalid);
    // The kit can.
    let kit = keep_kit(&mut ctl);
    ctl.abandon(&kit).unwrap();
    assert!(ctl.state().abandoned() && !ctl.holds_rotation_keys());
    assert_eq!(ctl.log[2].keys, c::no_keys());
    let page = LogPage::of(&ctl.log, 1);
    assert_eq!(contact.offer(&page), Accept::Updated);
    assert!(contact.state.abandoned());
    assert_eq!(
        contact.verify_against(&card, &last),
        Err(HybridError::Abandoned)
    );
    // Whoever brings it, and nothing after it.
    let mut other = first(&ctl.log[..2]);
    assert_eq!(other.offer(&page), Accept::Updated);
    let mut after = ctl.log.clone();
    after.push(ctl.transition(
        &Authority::generate(),
        Some(&Authority::generate().public()),
        None,
    ));
    assert_eq!(contact.offer(&LogPage::of(&after, 1)), Accept::Invalid);
    assert_eq!(c::verify_log(&after).err(), Some(HybridError::Abandoned));
}

#[test]
fn p6_pages_of_events_of_7446_bytes_keep_their_rules() {
    let (states, _) = history(9);
    let log = &states[9].log;
    let page = LogPage::of(log, 0);
    assert_eq!(page.events.len(), MAX_PAGE_EVENTS);
    let bytes = page.encode();
    assert_eq!(bytes.len(), page_len::<Event>(8));
    assert_eq!(bytes.len(), 59578);
    assert_eq!(LogPage::<Event>::read(&bytes).unwrap(), page);
    assert_eq!(
        LogPage::<Event>::read(&bytes[..bytes.len() - 1]),
        Err(HybridError::Encoding)
    );
    // An event of the other format is not an event of this one.
    let a_bytes = LogPage::of(&a_history(1).0[1].log, 0).encode();
    assert_eq!(LogPage::<Event>::read(&a_bytes), Err(HybridError::Encoding));
    let mut nine = bytes.clone();
    nine[9] = 9;
    nine.extend(log[8].encode());
    assert_eq!(LogPage::<Event>::read(&nine), Err(HybridError::Encoding));
    let mut out_of_order = page.clone();
    out_of_order.events.swap(2, 3);
    assert_eq!(
        LogPage::<Event>::read(&out_of_order.encode()),
        Err(HybridError::Encoding)
    );
    // The whole page asked for, as with the protocol's events.
    let mut f = Follow::new(log[0].digest(), None).unwrap();
    assert_eq!(f.answer(&LogPage::of(log, 1)), Err(HybridError::Encoding));
    assert_eq!(f.answer(&LogPage::of(log, 0)), Ok(Step::More));
    assert_eq!(f.answer(&LogPage::of(log, 7)), Ok(Step::Done));
}

#[test]
fn p6_the_fetch_and_the_budgets_take_the_new_events_as_the_old() {
    let (states, _) = history(69);
    let ctl = &states[69];
    let t = TransportPair::generate();
    let cred = ctl.credential(&t, 1, endpoint());
    let card = Card::of(&cred, None);
    let serve = |r: &[u8]| answer_fetch(r, &[&cred], &ctl.log, &cred);
    let Fetched::Partial(Some(progress)) = fetch_of::<Event>(&card, None, serve).unwrap() else {
        panic!("one connection cannot take 70 events");
    };
    assert_eq!(progress.state.count(), 57);
    let Fetched::Done(known, used) = fetch_of(&card, Some(progress), serve).unwrap() else {
        panic!("the second connection completes it");
    };
    assert_eq!((known.state.count(), used), (70, cred.clone()));
    assert_eq!(known.state, *ctl.state());
    let pages = c::initiator_pages(&ctl.log);
    assert_eq!(
        pages.iter().map(|p| p.events.len()).sum::<usize>(),
        MAX_EVENTS_PER_CONNECTION
    );
}

/// Two histories that part at 1, each extended with kits of its own.
fn parted(na: usize, nb: usize) -> (Vec<Event>, Vec<Event>) {
    let mut base = c::Controller::incept();
    let kit = keep_kit(&mut base);
    let (mut x, mut y) = (base.clone(), base);
    x.rotate(&kit).unwrap();
    y.rotate(&kit).unwrap();
    for _ in 1..na {
        rotate(&mut x);
    }
    for _ in 1..nb {
        rotate(&mut y);
    }
    (x.log, y.log)
}

#[test]
fn p6_duplicity_is_found_at_any_depth_and_a_page_is_taken_whole_or_not_at_all() {
    for (na, nb) in [(3, 1), (2, 4), (9, 9), (12, 3)] {
        let (x, y) = parted(na, nb);
        let mut known = follow_all(&x);
        let mut from = known.state.sn;
        let outcome = loop {
            match known.offer(&LogPage::of(&y, from)) {
                Accept::Ask(n) => from = n,
                other => break other,
            }
        };
        assert_eq!(outcome, Accept::Duplicity, "({na}, {nb})");
        assert_eq!(known.evidence.as_ref(), Some(&y[1]));
        // The mark stays, and nothing more is taken.
        assert_eq!(known.offer(&LogPage::of(&x, 0)), Accept::Duplicity);
        assert_eq!(known.log().len(), x.len());
    }
    // Valid events, then one the kit did not sign: nothing of the page is
    // taken.
    let (states, _) = history(3);
    let log = &states[3].log;
    let mut known = first(&log[..2]);
    let mut forged = log[3].clone();
    forged.sign_with(&Authority::generate());
    let page = LogPage {
        count: 4,
        events: vec![log[1].clone(), log[2].clone(), forged],
    };
    let before = (known.state.clone(), known.log().len());
    assert_eq!(known.offer(&page), Accept::Invalid);
    assert_eq!((known.state.clone(), known.log().len()), before);
    assert!(!known.conflict);
}

// ------------------------------------------------------------ point 7

#[test]
fn p7_a_rotation_needs_no_proof_of_possession_of_its_authority_keys() {
    // The holder of a kit names authority keys it does not hold: those of
    // another identity. The event is valid; it gives nothing.
    let victim = c::Controller::incept();
    let (states, _) = history(0);
    let mut ctl = states[0].clone();
    let kit = keep_kit(&mut ctl);
    let ev = ctl.transition(
        &kit.authority(),
        Some(&victim.current().public()),
        Some(&Authority::generate().public()),
    );
    let mut log = ctl.log.clone();
    log.push(ev);
    let state = c::verify_log(&log).unwrap();
    let mut contact = first(&ctl.log);
    assert_eq!(contact.offer(&LogPage::of(&log, 0)), Accept::Updated);
    // The victim's credentials name the victim's identity and key state:
    // they are not credentials of this identity, and moving them breaks
    // the signature.
    let t = TransportPair::generate();
    let theirs = victim.credential(&t, 1, endpoint());
    let card = Card::of(
        &Credential::sign_by(
            state.identity,
            state.head,
            &Authority::generate(),
            &t,
            1,
            theirs.endpoint,
        ),
        None,
    );
    assert_eq!(
        contact.verify_against(&card, &theirs),
        Err(HybridError::Mismatch)
    );
    let mut moved = theirs.clone();
    moved.identity = state.identity;
    moved.state = state.head;
    assert_eq!(
        contact.verify_against(&card, &moved),
        Err(HybridError::Signature)
    );
    // Nobody can sign for the new state but the victim, who signs only for
    // its own identity: the identity can no longer issue credentials, which
    // its kit could also cause by abandoning it.
}

#[test]
fn p7_every_verifier_keeps_the_keys_apart() {
    let (states, _) = history(0);
    let mut ctl = states[0].clone();
    let kit = keep_kit(&mut ctl);
    let r = kit.authority();
    let fresh = Authority::generate().public();
    let half = AuthorityPublic {
        pq: fresh.pq.clone(),
        ed: r.public().ed.clone(),
    };
    let then = Authority::generate().public();
    // New authority keys equal to the rotation keys, to the authority keys
    // of the state left, or sharing a component with either; authority
    // keys that are also the next rotation keys; the same kit committed to
    // again.
    for (keys, next) in [
        (r.public(), then.clone()),
        (ctl.current().public(), then.clone()),
        (half, then.clone()),
        (fresh.clone(), fresh.clone()),
        (fresh.clone(), r.public()),
    ] {
        let mut log = ctl.log.clone();
        log.push(ctl.transition(&r, Some(&keys), Some(&next)));
        assert_eq!(c::verify_log(&log).err(), Some(HybridError::Chain));
        let mut contact = first(&ctl.log);
        assert_eq!(contact.offer(&LogPage::of(&log, 0)), Accept::Invalid);
    }
    // The same rule at the start: an inception that commits to its own
    // authority keys is refused.
    let a0 = Authority::generate();
    let mut inception = ctl.log[0].clone();
    inception.keys = a0.public();
    inception.next = a0.public().commitment();
    inception.sign_with(&a0);
    assert_eq!(
        c::verify_log(std::slice::from_ref(&inception)).err(),
        Some(HybridError::Chain)
    );
    // The rule set accepts the controller's own rotation.
    let mut log = ctl.log.clone();
    log.push(ctl.transition(&r, Some(&fresh), Some(&then)));
    assert!(c::verify_log(&log).is_ok());
}

// ------------------------------------------------------------ sizes

/// The padded frame of a message body (`PROTOCOL.md` section 5, P = 1024,
/// T = 16), without the 2-byte length prefix.
fn frame(body: usize) -> usize {
    (4 + body).div_ceil(1024) * 1024 + 16
}

/// The bytes of a connection whose initiator has a log of `k` events: the
/// four handshake messages, then its pages after message 4.
fn connection(k: usize, event_len: usize) -> usize {
    let mut left = k.min(MAX_EVENTS_PER_CONNECTION);
    let mut total = 3184 + 3184 + 6872 + 1600;
    while left > 0 {
        let n = left.min(MAX_PAGE_EVENTS);
        total += frame(10 + n * event_len);
        left -= n;
    }
    total
}

#[test]
fn the_costs_of_p15_c_in_bytes() {
    let credential = c::CREDENTIAL_LEN;
    assert_eq!(credential, 5079);
    for (event, page8, answer8, update8, update_max, frame8, conn64, stored) in [
        // A, the protocol: everything as specified.
        (a::EVENT_LEN, 43706, 48821, 48785, 8, 44048, 367224, 5494),
        // C: a page of 8 fits a frame; with the credential only 7 do.
        (c::EVENT_LEN, 59578, 64693, 64657, 7, 60432, 498296, 7478),
    ] {
        assert_eq!(10 + 8 * event, page8);
        assert_eq!(4 + 16 + page8 + credential + 16, answer8);
        assert_eq!(credential + page8, update8);
        let fits = |n: usize| credential + 10 + n * event <= MAX_MESSAGE_BODY_LEN;
        assert_eq!((1..=8).filter(|&n| fits(n)).max(), Some(update_max));
        assert!(page8 <= MAX_MESSAGE_BODY_LEN);
        assert_eq!(frame(page8), frame8);
        assert_eq!(connection(64, event), conn64);
        assert_eq!(event + 32, stored);
    }
    assert_eq!(MAX_UPDATE_EVENTS, 7);
    let (states, _) = history(8);
    let t = TransportPair::generate();
    let update = c::endpoint_update(&states[8].credential(&t, 1, endpoint()), &states[8].log);
    assert_eq!(update.len(), 5079 + 10 + 7 * 7446);
    assert_eq!(update.len(), 57211);
    assert_eq!(frame(update.len()), 57360);
    // B, rotations signed also by the previous keys: 3373 bytes more, and a
    // page of 8 no longer fits a frame at all.
    let b_event = a::EVENT_LEN + c::COMPOSITE_SIG_LEN;
    assert_eq!(b_event, 8835);
    assert!(10 + 8 * b_event > MAX_MESSAGE_BODY_LEN);
    assert!(credential + 10 + 6 * b_event <= MAX_MESSAGE_BODY_LEN);
    assert!(credential + 10 + 7 * b_event > MAX_MESSAGE_BODY_LEN);
    // HANDSHAKE_TIMEOUT of 30 s at the floor of 10 KB/s: the longest log an
    // initiator can send in time.
    let longest = |event: usize| (1..=64).filter(|&k| connection(k, event) <= 300_000).max();
    assert_eq!(longest(a::EVENT_LEN), Some(51));
    assert_eq!(longest(c::EVENT_LEN), Some(37));
    // What a contact holds with one event and one credential.
    assert_eq!(2088 + 7478 + credential, 14645);
}
