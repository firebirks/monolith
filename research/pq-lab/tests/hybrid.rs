//! The rules of the model of Monolith Protocol v1 (`src/hybrid.rs`): key event logs and
//! pre-rotation, what a contact keeps, the composite signature, the card,
//! the bundle and the fetch exchange. Each test states a rule of
//! `docs/hybrid/PROTOCOL.md` and tries to break it.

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

// ------------------------------------------------------------ key event logs

#[test]
fn a_log_verifies_from_its_inception_and_the_identity_is_its_digest() {
    let mut ctl = Controller::incept();
    let id = ctl.identity();
    for _ in 0..3 {
        ctl.rotate();
    }
    let state = verify_kel(&ctl.kel).unwrap();
    assert_eq!(state.identity, id);
    assert_eq!(state.sn, 3);
    assert_eq!(state.keys, ctl.current().public());
    for ev in &ctl.kel {
        assert_eq!(KeyEvent::decode(&ev.encode()).unwrap(), *ev);
        assert_eq!(ev.encode().len(), EVENT_LEN);
    }
}

#[test]
fn a_thief_of_the_current_keys_cannot_rotate() {
    let ctl = Controller::incept();
    // The thief signs a rotation to keys of its own with the current keys.
    let theirs = Authority::generate();
    let forged = ctl.rotation_event(ctl.current(), Some(&theirs));
    let mut kel = ctl.kel.clone();
    kel.push(forged);
    assert_eq!(
        verify_kel(&kel),
        Err(HybridError::Chain),
        "the current keys are not the committed next keys"
    );
    // Nor to fresh keys that sign for themselves.
    let fresh = Authority::generate();
    let mut kel = ctl.kel.clone();
    kel.push(ctl.rotation_event(&fresh, Some(&theirs)));
    assert_eq!(verify_kel(&kel), Err(HybridError::Chain));
}

#[test]
fn only_the_pre_rotated_keys_rotate_and_their_signature_is_required() {
    let ctl = Controller::incept();
    let next = ctl.next_keys().unwrap().clone();
    let good = ctl.rotation_event(&next, Some(&Authority::generate()));
    let mut kel = ctl.kel.clone();
    kel.push(good.clone());
    assert!(verify_kel(&kel).is_ok());
    // The same event signed by the current keys instead: refused.
    let mut wrong = good.clone();
    wrong.sig = ctl.current().sign(b"key-event", &good.signed_bytes());
    kel.pop();
    kel.push(wrong);
    assert_eq!(verify_kel(&kel), Err(HybridError::Signature));
}

#[test]
fn nothing_follows_an_abandonment_and_its_bundle_is_refused() {
    let mut ctl = Controller::incept();
    ctl.abandon();
    let state = verify_kel(&ctl.kel).unwrap();
    assert!(state.abandoned());
    let t = TransportPair::generate();
    let c = Credential::issue(&ctl, &t, 1, endpoint());
    let card = Card::of(&c, None);
    let bundle = Bundle {
        kel: ctl.kel.clone(),
        credential: c,
    };
    assert_eq!(bundle.verify_against(&card), Err(HybridError::Abandoned));
}

#[test]
fn a_gap_a_reordering_or_another_identity_breaks_the_chain() {
    let mut a = Controller::incept();
    a.rotate();
    a.rotate();
    let mut gap = a.kel.clone();
    gap.remove(1);
    assert_eq!(verify_kel(&gap), Err(HybridError::Chain));
    let mut swapped = a.kel.clone();
    swapped.swap(1, 2);
    assert_eq!(verify_kel(&swapped), Err(HybridError::Chain));
    let mut b = Controller::incept();
    b.rotate();
    let mut mixed = a.kel[..1].to_vec();
    mixed.push(b.kel[1].clone());
    assert_eq!(verify_kel(&mixed), Err(HybridError::Chain));
    assert!(verify_kel(&vec![a.kel[0].clone(); MAX_KEL_EVENTS + 1]).is_err());
}

#[test]
fn the_digest_of_an_event_does_not_depend_on_its_signature() {
    // The composite signature is not strongly unforgeable: a second valid
    // signature of the same event must not make a second event.
    let ctl = Controller::incept();
    let mut again = ctl.kel[0].clone();
    again.sig = ctl.current().sign(b"key-event", &again.signed_bytes());
    assert_ne!(
        again.sig, ctl.kel[0].sig,
        "hedged signing gives a new signature"
    );
    assert_eq!(again.digest(), ctl.kel[0].digest());
    let mut known = Known::first(&ctl.kel).unwrap();
    assert_eq!(known.offer(&[again]), Accept::Unchanged);
}

// ------------------------------------------------------------ what a contact keeps

#[test]
fn a_contact_follows_rotations_and_ignores_older_views() {
    let mut ctl = Controller::incept();
    let old = ctl.kel.clone();
    let mut known = Known::first(&old).unwrap();
    ctl.rotate();
    assert_eq!(known.offer(&ctl.kel), Accept::Updated);
    assert_eq!(
        known.offer(&old),
        Accept::Older,
        "a rollback changes nothing"
    );
    assert_eq!(known.state.sn, 1);
}

#[test]
fn two_histories_of_one_identity_are_duplicity_and_stay_so() {
    // The owner rotates; a thief who also holds the pre-rotated keys
    // rotates differently at the same sequence number.
    let ctl = Controller::incept();
    let next = ctl.next_keys().unwrap().clone();
    let mut owner = ctl.kel.clone();
    owner.push(ctl.rotation_event(&next, Some(&Authority::generate())));
    let mut thief = ctl.kel.clone();
    thief.push(ctl.rotation_event(&next, Some(&Authority::generate())));
    assert!(verify_kel(&owner).is_ok() && verify_kel(&thief).is_ok());

    let mut first_saw_owner = Known::first(&ctl.kel).unwrap();
    assert_eq!(first_saw_owner.offer(&owner), Accept::Updated);
    assert_eq!(first_saw_owner.offer(&thief), Accept::Duplicity);
    assert!(first_saw_owner.conflict);
    // Even the owner's own, valid, longer log is not trusted afterwards.
    assert_eq!(first_saw_owner.offer(&owner), Accept::Duplicity);

    // A contact that saw the thief first holds the thief's history: first
    // seen wins locally. Without witnesses, contacts can disagree.
    let mut first_saw_thief = Known::first(&thief).unwrap();
    assert_eq!(first_saw_thief.offer(&owner), Accept::Duplicity);
}

#[test]
fn a_device_restored_from_a_backup_cannot_rotate_without_conflict() {
    // A backup at state 0 holds the current keys and the next keys. The
    // live device rotates to those next keys. The restored device, which
    // does not know, rotates too: same keys, another commitment.
    let backup = Controller::incept();
    let mut live = backup.clone();
    live.rotate();
    let mut restored = backup.clone();
    restored.rotate();
    let mut contact = Known::first(&backup.kel).unwrap();
    assert_eq!(contact.offer(&live.kel), Accept::Updated);
    assert_eq!(contact.offer(&restored.kel), Accept::Duplicity);
    // What the rule of the specification prevents: a device that has
    // learned a later state from its contacts never signs an event at a
    // number it has seen.
    assert!(live.kel.len() > backup.kel.len());
}

// ------------------------------------------------------------ composite signature

#[test]
fn a_composite_signature_needs_both_components_from_the_same_keys() {
    let a = Authority::generate();
    let b = Authority::generate();
    let msg = b"a credential";
    let sa = a.sign(b"credential", msg);
    let sb = b.sign(b"credential", msg);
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
    // A plain ML-DSA-87 and a plain Ed25519 signature over the message, as
    // if the keys had been reused elsewhere.
    let pq = SigKeypair::generate(SigAlg::MlDsa87);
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
}

// ------------------------------------------------------------ bundle

#[test]
fn a_bundle_verifies_against_its_card() {
    let (ctl, t, c) = identity_with_credential();
    let card = Card::of(&c, None);
    let bundle = Bundle {
        kel: ctl.kel.clone(),
        credential: c.clone(),
    };
    let bytes = bundle.encode();
    assert_eq!(Bundle::decode(&bytes).unwrap(), bundle);
    let (state, cred) = Bundle::decode(&bytes)
        .unwrap()
        .verify_against(&card)
        .unwrap();
    assert_eq!(state.identity, card.identity);
    assert_eq!(
        (cred.dh, cred.kem.clone()),
        (t.dh.public, t.kem.public.clone())
    );
}

#[test]
fn substituted_keys_or_another_identity_are_refused() {
    let (ctl, _, c) = identity_with_credential();
    let card = Card::of(&c, None);
    // Other transport keys under the same signature.
    let mut swapped = c.clone();
    swapped.kem = TransportPair::generate().kem.public;
    assert_eq!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: swapped
        }
        .verify_against(&card),
        Err(HybridError::Signature)
    );
    let mut swapped = c.clone();
    swapped.dh = TransportPair::generate().dh.public;
    assert_eq!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: swapped
        }
        .verify_against(&card),
        Err(HybridError::Signature)
    );
    // Another identity's valid bundle for this card.
    let (other, _, oc) = identity_with_credential();
    assert_eq!(
        Bundle {
            kel: other.kel.clone(),
            credential: oc.clone()
        }
        .verify_against(&card),
        Err(HybridError::Mismatch)
    );
    // This identity's log with a credential signed by another identity.
    assert_eq!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: oc
        }
        .verify_against(&card),
        Err(HybridError::Mismatch)
    );
    // A card whose transport commitment was changed (an attacker's keys):
    // the genuine bundle does not match it.
    let mut card2 = card.clone();
    card2.transport = [9; 32];
    assert_eq!(
        Bundle {
            kel: ctl.kel,
            credential: c
        }
        .verify_against(&card2),
        Err(HybridError::Mismatch)
    );
}

#[test]
fn a_credential_must_be_signed_under_the_head_of_the_log() {
    let (mut ctl, t, old) = identity_with_credential();
    let card = Card::of(&old, None);
    ctl.rotate();
    // The old credential, signed by keys that are no longer current.
    assert_eq!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: old.clone()
        }
        .verify_against(&card),
        Err(HybridError::Mismatch)
    );
    // A new credential under the new state: the old card still anchors it.
    let new = Credential::issue(&ctl, &t, 1, old.endpoint);
    assert!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: new
        }
        .verify_against(&card)
        .is_ok()
    );
}

#[test]
fn an_older_epoch_than_the_card_is_a_rollback_and_a_newer_one_a_successor() {
    let ctl = Controller::incept();
    let (t1, t2) = (TransportPair::generate(), TransportPair::generate());
    let e = endpoint();
    let c1 = Credential::issue(&ctl, &t1, 1, e);
    let c2 = Credential::issue(&ctl, &t2, 2, e);
    let card2 = Card::of(&c2, None);
    assert_eq!(
        Bundle {
            kel: ctl.kel.clone(),
            credential: c1.clone()
        }
        .verify_against(&card2),
        Err(HybridError::Mismatch)
    );
    let card1 = Card::of(&c1, None);
    let (_, used) = Bundle {
        kel: ctl.kel.clone(),
        credential: c2.clone(),
    }
    .verify_against(&card1)
    .unwrap();
    assert_eq!(
        used.epoch, 2,
        "a newer credential is returned; F4 decides what it may replace"
    );
}

#[test]
fn bundles_of_wrong_length_or_too_many_events_are_refused_before_any_signature() {
    let (ctl, _, c) = identity_with_credential();
    let bytes = Bundle {
        kel: ctl.kel.clone(),
        credential: c,
    }
    .encode();
    assert_eq!(
        Bundle::decode(&bytes[..bytes.len() - 1]),
        Err(HybridError::Encoding)
    );
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Bundle::decode(&longer), Err(HybridError::Encoding));
    let mut count = bytes.clone();
    count[1] = (MAX_KEL_EVENTS + 1) as u8;
    assert_eq!(Bundle::decode(&count), Err(HybridError::Encoding));
    assert!(Bundle::decode(&vec![0u8; Bundle::MAX_LEN + 1]).is_err());
}

// ------------------------------------------------------------ fetch

#[test]
fn the_fetch_answers_only_a_holder_of_the_card() {
    let (ctl, _, c) = identity_with_credential();
    let bundle = Bundle {
        kel: ctl.kel.clone(),
        credential: c.clone(),
    };
    let card = Card::of(&c, None);
    let request = fetch_request(&card);
    assert_eq!(request.len(), FETCH_REQUEST_LEN);
    let answer = answer_fetch(&request, &[(&c, &bundle)]).expect("an answer");
    assert!(open_fetch(&card, &request, &answer).is_ok());
    // A card of another identity, or random bytes: no answer at all.
    let (_, _, other) = identity_with_credential();
    assert!(answer_fetch(&fetch_request(&Card::of(&other, None)), &[(&c, &bundle)]).is_none());
    assert!(answer_fetch(&pq_lab::prims::random::<48>(), &[(&c, &bundle)]).is_none());
    // The identity alone (the fingerprint), without the transport
    // commitment, is not enough.
    let mut guessed = card.clone();
    guessed.transport = [0; 32];
    assert!(answer_fetch(&fetch_request(&guessed), &[(&c, &bundle)]).is_none());
}

#[test]
fn every_answer_is_sealed_under_its_own_key() {
    let (ctl, _, c) = identity_with_credential();
    let bundle = Bundle {
        kel: ctl.kel.clone(),
        credential: c.clone(),
    };
    let card = Card::of(&c, None);
    let request = fetch_request(&card);
    let a1 = answer_fetch(&request, &[(&c, &bundle)]).unwrap();
    let a2 = answer_fetch(&request, &[(&c, &bundle)]).unwrap();
    assert_ne!(a1, a2, "a replayed request gets a different sealing");
    assert!(open_fetch(&card, &request, &a1).is_ok() && open_fetch(&card, &request, &a2).is_ok());
    // An answer to one request does not open as the answer to another.
    let other = fetch_request(&card);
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
    // The card's endpoint was replaced by an attacker's, who serves a
    // bundle of its own, sealed with the card's keys (it holds the card).
    let (_, _, victim) = identity_with_credential();
    let (actl, _, ac) = identity_with_credential();
    let card = Card::of(&victim, None);
    let request = fetch_request(&card);
    let mut forged_cred = ac.clone();
    forged_cred.identity = victim.identity;
    let forged = Bundle {
        kel: actl.kel.clone(),
        credential: forged_cred,
    };
    let answer =
        answer_fetch(&request, &[(&victim, &forged)]).expect("sealed with the card's keys");
    assert_eq!(
        open_fetch(&card, &request, &answer).err(),
        Some(HybridError::Mismatch)
    );
}

#[test]
fn a_retired_credential_still_fetches_until_it_is_dropped() {
    let ctl = Controller::incept();
    let e = endpoint();
    let old = Credential::issue(&ctl, &TransportPair::generate(), 1, e);
    let new = Credential::issue(&ctl, &TransportPair::generate(), 2, e);
    let bundle = Bundle {
        kel: ctl.kel.clone(),
        credential: new.clone(),
    };
    let old_card = Card::of(&old, None);
    let request = fetch_request(&old_card);
    // Served: the current credential and the one retired last.
    let answer = answer_fetch(&request, &[(&new, &bundle), (&old, &bundle)]).unwrap();
    let (_, used) = open_fetch(&old_card, &request, &answer).unwrap();
    assert_eq!(used.epoch, 2);
    // Once only the new one is served, the old card gets nothing.
    assert!(answer_fetch(&request, &[(&new, &bundle)]).is_none());
}
