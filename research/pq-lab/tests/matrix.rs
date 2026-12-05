//! The compromise matrix as properties, so that a change to the engine or
//! the experiments that moves a cell is noticed. These are statements about
//! the lab's models, not proofs about the constructions.

use pq_lab::card::CardKind;
use pq_lab::oracle::Family;
use pq_lab::scenario::{self, Construction, Scenario};

fn only(families: &[Family]) -> Scenario {
    Scenario {
        name: "test",
        broken: families.to_vec(),
        steal_responder: false,
    }
}

fn find(label: &str) -> Construction {
    scenario::constructions()
        .into_iter()
        .find(|c| c.label == label)
        .expect(label)
}

fn broken(set: &[Family], family: Family) -> bool {
    set.contains(&family)
}

#[test]
fn every_construction_holds_when_nothing_is_broken_and_falls_when_everything_is() {
    for c in scenario::constructions() {
        let o = scenario::run(&c, &only(&[]));
        // An observer that holds the responder's card knows the PSK of a
        // PSK pattern and reads its first message, which carries nothing.
        let psk = c.protocol.pattern.messages[0].contains(&pq_lab::noise::Token::Psk);
        assert_eq!(o.passive.payloads[0], psk, "{}", c.label);
        assert!(
            o.passive.payloads[1..].iter().all(|read| !read),
            "{}",
            c.label
        );
        assert!(
            !o.passive.frames && !o.as_responder && !o.as_initiator && !o.forge,
            "{}",
            c.label
        );
        let o = scenario::run(
            &c,
            &only(&[
                Family::X25519,
                Family::Ed25519,
                Family::MlKem,
                Family::MlDsa,
            ]),
        );
        assert!(o.passive.payloads.iter().all(|read| *read), "{}", c.label);
        assert!(
            o.passive.frames && o.as_responder && o.as_initiator && o.forge,
            "{}",
            c.label
        );
    }
}

#[test]
fn the_classical_baseline_falls_entirely_to_x25519_and_its_cards_to_ed25519() {
    let c = find("XK, Ed25519 card (classical baseline)");
    for s in scenario::scenarios()
        .into_iter()
        .filter(|s| !s.steal_responder)
    {
        let (name, set) = (s.name, s.broken.clone());
        let o = scenario::run(&c, &s);
        let dh = broken(&set, Family::X25519);
        assert_eq!(o.passive.frames, dh, "{name}");
        assert_eq!(o.passive.identity(), dh, "{name}");
        assert_eq!(o.as_responder, dh, "{name}");
        assert_eq!(o.as_initiator, dh, "{name}");
        assert_eq!(o.forge, broken(&set, Family::Ed25519), "{name}");
    }
}

#[test]
fn hfs_protects_recorded_traffic_but_not_authentication() {
    for label in [
        "XKhfs ML-KEM-768, Ed25519 card",
        "XKhfs ML-KEM-1024, Ed25519 card",
        "XKhfs ML-KEM-768, hybrid card ML-DSA-65",
    ] {
        let c = find(label);
        for s in scenario::scenarios()
            .into_iter()
            .filter(|s| !s.steal_responder)
        {
            let (name, set) = (s.name, s.broken.clone());
            let o = scenario::run(&c, &s);
            let dh = broken(&set, Family::X25519);
            let both = dh && broken(&set, Family::MlKem);
            // Message 1 is sealed before the KEM secret is mixed in.
            assert_eq!(o.passive.payloads[0], dh, "{label} / {name}");
            assert_eq!(o.passive.identity(), both, "{label} / {name}");
            assert_eq!(o.passive.frames, both, "{label} / {name}");
            // Authentication is X25519 alone.
            assert_eq!(o.as_responder, dh, "{label} / {name}");
            assert_eq!(o.as_initiator, dh, "{label} / {name}");
        }
    }
}

#[test]
fn hybrid_xk_with_a_hybrid_card_needs_both_families_of_each_kind() {
    for label in [
        "hybridXK ML-KEM-768, hybrid card ML-DSA-65",
        "hybridXK ML-KEM-1024, hybrid card ML-DSA-87",
        "hybridIK ML-KEM-768, hybrid card ML-DSA-65",
    ] {
        let c = find(label);
        assert!(matches!(c.card, CardKind::Hybrid(_)));
        for s in scenario::scenarios()
            .into_iter()
            .filter(|s| !s.steal_responder)
        {
            let (name, set) = (s.name, s.broken.clone());
            let o = scenario::run(&c, &s);
            let kex = broken(&set, Family::X25519) && broken(&set, Family::MlKem);
            let sig = broken(&set, Family::Ed25519) && broken(&set, Family::MlDsa);
            assert!(
                o.passive.payloads.iter().all(|read| *read == kex),
                "{label} / {name}"
            );
            assert_eq!(o.passive.frames, kex, "{label} / {name}");
            assert_eq!(o.as_responder, kex, "{label} / {name}");
            assert_eq!(o.as_initiator, kex, "{label} / {name}");
            assert_eq!(o.forge, sig, "{label} / {name}");
        }
    }
}

#[test]
fn a_classical_card_is_the_weak_link_of_a_hybrid_handshake() {
    let c = find("hybridXK ML-KEM-768, Ed25519 card");
    let o = scenario::run(&c, &only(&[Family::X25519, Family::Ed25519]));
    assert!(!o.as_responder && !o.as_initiator && !o.passive.frames);
    // The session keys hold, but a card in the victim's name can be made,
    // and a party that has no card of the victim yet takes it.
    assert!(o.forge);
}

#[test]
fn kem_only_authentication_falls_with_ml_kem_alone() {
    let c = find("pqXK ML-KEM-768, hybrid card ML-DSA-65");
    let o = scenario::run(&c, &only(&[Family::MlKem]));
    assert!(o.as_responder && o.as_initiator && o.passive.frames);
    let o = scenario::run(&c, &only(&[Family::X25519, Family::Ed25519]));
    assert!(!o.as_responder && !o.as_initiator && !o.passive.frames && !o.forge);
}

#[test]
fn stolen_responder_keys_reveal_the_identity_only_in_the_ik_shape() {
    let stolen = scenario::scenarios()
        .into_iter()
        .find(|s| s.steal_responder)
        .unwrap();
    for c in scenario::constructions() {
        let o = scenario::run(&c, &stolen);
        // Recorded sessions stay sealed: every pattern mixes an exchange of
        // ephemeral keys into the session keys.
        assert!(!o.passive.frames, "{}", c.label);
        // The initiator's card is sealed by ephemeral keys in the XK shapes,
        // and only by the responder's static keys in the IK shape.
        assert_eq!(
            o.passive.identity(),
            c.protocol.pattern.name == "hybridIK",
            "{}",
            c.label
        );
        // Whoever holds the responder's keys can answer in its name.
        assert!(o.as_responder, "{}", c.label);
        // Holding the responder's keys does not let anyone pass as the
        // initiator (no key compromise impersonation).
        assert!(!o.as_initiator, "{}", c.label);
    }
}
