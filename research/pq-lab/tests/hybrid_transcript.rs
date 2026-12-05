//! Negative tests of the handshake of Monolith Protocol v1 (hybrid XK, X25519 +
//! ML-KEM-1024): no change to any byte, no truncation or extension, no
//! other prologue, replay, reflection or interleaving lets a message
//! through. Each failure must happen at the message that was changed.

use pq_lab::noise::{Handshake, Keys, Protocol, Role};
use pq_lab::patterns::MONOLITH_HYBRID_XK;
use pq_lab::prims::{DhKeypair, KemAlg, KemKeypair};

struct Side {
    dh: DhKeypair,
    kem: KemKeypair,
}

fn side() -> Side {
    Side {
        dh: DhKeypair::generate(),
        kem: KemKeypair::generate(KemAlg::MlKem1024),
    }
}

fn protocol() -> Protocol {
    Protocol {
        pattern: MONOLITH_HYBRID_XK,
        kem: Some(KemAlg::MlKem1024),
    }
}

const PROLOGUE: &[u8] = b"MONOLITH-V1-SESSION and a responder identity";

fn initiator(i: &Side, r: &Side, prologue: &[u8]) -> Handshake {
    let keys = Keys {
        s: Some(i.dh.clone()),
        spq: Some(i.kem.clone()),
        rs: Some(r.dh.public),
        rspq: Some(r.kem.public.clone()),
        psk: None,
    };
    Handshake::new(Role::Initiator, protocol(), prologue, keys).unwrap()
}

fn responder(r: &Side, prologue: &[u8]) -> Handshake {
    let keys = Keys {
        s: Some(r.dh.clone()),
        spq: Some(r.kem.clone()),
        rs: None,
        rspq: None,
        psk: None,
    };
    Handshake::new(Role::Responder, protocol(), prologue, keys).unwrap()
}

/// Runs a handshake, changing message `target` with `change` before it is
/// read. Returns the index of the first message whose read failed, or None
/// if every message was read.
fn run_with(i: &Side, r: &Side, target: usize, change: &dyn Fn(&mut Vec<u8>)) -> Option<usize> {
    let mut a = initiator(i, r, PROLOGUE);
    let mut b = responder(r, PROLOGUE);
    let payloads: [&[u8]; 4] = [b"", b"", b"the initiator's card", b""];
    for (index, p) in payloads.iter().enumerate() {
        let (from, to) = if index % 2 == 0 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let mut m = from.write(p).unwrap();
        if index == target {
            change(&mut m);
        }
        if to.read(&m).is_err() {
            return Some(index);
        }
    }
    None
}

#[test]
fn every_changed_byte_fails_at_its_own_message() {
    let (i, r) = (side(), side());
    let sizes = [3184, 3184, 48 + 1568 + 16 + 20 + 16, 1568 + 16 + 16];
    for (target, size) in sizes.iter().enumerate() {
        // Every byte of the smaller messages; a byte in every 7 of the
        // large ones, and all of their first and last 64.
        let positions: Vec<usize> = (0..*size)
            .filter(|p| *size < 2000 || p % 7 == 0 || *p < 64 || *p >= size - 64)
            .collect();
        for pos in positions {
            let failed = run_with(&i, &r, target, &|m| m[pos] ^= 0x80);
            assert_eq!(failed, Some(target), "message {} byte {pos}", target + 1);
        }
    }
    assert_eq!(
        run_with(&i, &r, 9, &|_| {}),
        None,
        "unchanged, every message is read"
    );
}

#[test]
fn a_truncated_or_extended_message_fails() {
    let (i, r) = (side(), side());
    for target in 0..4 {
        assert_eq!(
            run_with(&i, &r, target, &|m| {
                m.pop();
            }),
            Some(target)
        );
        assert_eq!(run_with(&i, &r, target, &|m| m.push(0)), Some(target));
        assert_eq!(run_with(&i, &r, target, &|m| m.truncate(32)), Some(target));
        assert_eq!(run_with(&i, &r, target, &|m| m.clear()), Some(target));
    }
}

#[test]
fn another_prologue_or_other_responder_keys_fail_at_the_first_message() {
    let (i, r, other) = (side(), side(), side());
    let mut a = initiator(&i, &r, b"MONOLITH-SESSION-V1");
    let mut b = responder(&r, PROLOGUE);
    assert!(
        b.read(&a.write(b"").unwrap()).is_err(),
        "the label of the classical baseline"
    );
    // Each of the responder's two static keys alone changed.
    for keys in [
        Side {
            dh: other.dh.clone(),
            kem: r.kem.clone(),
        },
        Side {
            dh: r.dh.clone(),
            kem: other.kem.clone(),
        },
    ] {
        let mut a = initiator(&i, &keys, PROLOGUE);
        let mut b = responder(&r, PROLOGUE);
        assert!(b.read(&a.write(b"").unwrap()).is_err());
    }
}

#[test]
fn a_replayed_first_message_leads_nowhere() {
    let (i, r) = (side(), side());
    let mut a = initiator(&i, &r, PROLOGUE);
    let mut b = responder(&r, PROLOGUE);
    let m1 = a.write(b"").unwrap();
    b.read(&m1).unwrap();
    let m2 = b.write(b"").unwrap();
    a.read(&m2).unwrap();
    let m3 = a.write(b"the initiator's card").unwrap();
    b.read(&m3).unwrap();
    // A recorder replays message 1 to a fresh responder state: it is read
    // (the responder cannot tell), but the recorded message 3 then fails,
    // because the responder's new ephemeral keys are in every key after.
    let mut b2 = responder(&r, PROLOGUE);
    b2.read(&m1).unwrap();
    let _ = b2.write(b"").unwrap();
    assert!(b2.read(&m3).is_err());
}

#[test]
fn reflection_and_interleaving_fail() {
    let (i, r) = (side(), side());
    // The initiator's message 1 sent back to it as message 2.
    let mut a = initiator(&i, &r, PROLOGUE);
    let m1 = a.write(b"").unwrap();
    assert!(a.read(&m1).is_err());
    // Two sessions at once; message 2 of one given to the other.
    let mut a1 = initiator(&i, &r, PROLOGUE);
    let mut a2 = initiator(&i, &r, PROLOGUE);
    let mut b1 = responder(&r, PROLOGUE);
    let mut b2 = responder(&r, PROLOGUE);
    b1.read(&a1.write(b"").unwrap()).unwrap();
    b2.read(&a2.write(b"").unwrap()).unwrap();
    let m2_1 = b1.write(b"").unwrap();
    let m2_2 = b2.write(b"").unwrap();
    assert!(a1.read(&m2_2).is_err());
    assert!(a2.read(&m2_1).is_err());
}
