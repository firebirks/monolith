//! The responder's side of the Protocol v1 handshake (`docs/PROTOCOL.md`
//! section 4), with the responder of the vectors and the randomness of the
//! recorded handshake.
//!
//! Input: the first byte selects the mode.
//!
//! - 0 (modulo 3): the rest is the stream: message 1 (3184 bytes), message
//!   3 (6872 bytes), then the ciphertext of the initiator's first frame.
//! - 1: the rest is a damage position (two bytes) and value for the
//!   recorded messages 1 and 3 and first frame. Undamaged, the handshake
//!   completes with the recorded messages 2 and 4 and is confirmed;
//!   damaged, it fails, since every byte of the three is authenticated.
//! - 2: the rest is the payload of message 3 (5224 bytes), which the
//!   initiator of the vectors seals in a valid handshake without its own
//!   checks, so that the responder's checks 3 to 5 of section 4.4 see
//!   arbitrary cards and credentials.
//!
//! Whatever is accepted: the reply to the recorded message 1 is the
//! recorded message 2; only the recorded first frame confirms the recorded
//! handshake; a payload passes the checks only with a card without a
//! capability, of another identity than the responder's, whose credential
//! states the keys Noise received and agrees with the card, written out
//! here a second time; and the initiator is authenticated only with the
//! genuine credential of the vectors.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_session::v1::{
    MESSAGE1_LEN, MESSAGE3_LEN, MESSAGE3_PAYLOAD_LEN, Responder, ResponderConfirmed,
    initiator_start_fixed,
};
use v1_fixtures::{INITIATOR, INITIATOR_HEAD, RESPONDER, damaged, h, p, recorded_randomness};

/// What every handshake that is confirmed holds, stated from the rules of
/// section 4.4 rather than from the code that checks them.
fn confirmed(state: ResponderConfirmed) {
    let card = state.claimed_card();
    let credential = state.claimed_credential();
    assert!(card.capability().is_none());
    assert_ne!(card.identity(), RESPONDER.identity());
    assert_eq!(card.identity(), credential.identity());
    assert_eq!(card.key_state(), credential.key_state());
    assert_eq!(card.epoch(), credential.epoch());
    assert_eq!(card.endpoint().as_bytes(), credential.endpoint().as_bytes());
    assert_eq!(
        card.transport_commitment(),
        &credential.transport().commitment()
    );
    // Only the holder of the initiator's transport keys gets here.
    assert_eq!(credential.transport(), INITIATOR.public_keys());
    // Nothing but the genuine credential verifies under the initiator's
    // head.
    let genuine = credential.encode().as_slice() == p("initiator", "credential").as_slice();
    assert_eq!(state.authenticate(&INITIATOR_HEAD).is_ok(), genuine);
}

/// Mode 2: an arbitrary payload in a valid message 3.
fn payload(rest: &[u8]) {
    let Ok(payload) = <[u8; MESSAGE3_PAYLOAD_LEN]>::try_from(rest) else {
        return;
    };
    let (r1, r2, m) = recorded_randomness();
    let (initiator, message1) =
        initiator_start_fixed(&INITIATOR, RESPONDER.credential(), r1).unwrap();
    let (waiting, message2) = Responder::new(&RESPONDER)
        .read_message_1_fixed(&message1, r2)
        .unwrap();
    let (initiator, message3) = initiator
        .read_message_2(&message2)
        .unwrap()
        .write_message_3_unchecked(&payload)
        .unwrap();
    // Noise accepts every message 3 sealed this way: only the payload is
    // arbitrary. One that passes the checks completes the handshake.
    if let Ok((unconfirmed, message4)) = waiting.read_message_3_fixed(&message3, m) {
        let first = initiator
            .read_message_4(&message4)
            .unwrap()
            .encrypt(b"page")
            .unwrap();
        confirmed(unconfirmed.confirm(&first).unwrap());
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode % 3 == 2 {
        payload(rest);
        return;
    }
    let mut genuine = h("message1");
    genuine.extend(h("message3"));
    genuine.extend_from_slice(&h("first_frame_of_initiator")[2..]);
    let (stream, changed) = if mode % 3 == 0 {
        (rest.to_vec(), false)
    } else {
        let Some(damaged) = damaged(&genuine, rest) else {
            return;
        };
        damaged
    };
    let undamaged = mode % 3 == 1 && !changed;
    let (_, r2, m) = recorded_randomness();

    let Some(message1) = stream.get(..MESSAGE1_LEN) else {
        return;
    };
    let Ok((waiting, message2)) = Responder::new(&RESPONDER).read_message_1_fixed(message1, r2)
    else {
        assert!(!undamaged);
        return;
    };
    if message1 == &genuine[..MESSAGE1_LEN] {
        assert_eq!(message2.as_slice(), h("message2").as_slice());
    } else {
        assert!(mode % 3 == 0, "a damaged message 1 was accepted");
    }

    let handshake = MESSAGE1_LEN + MESSAGE3_LEN;
    let Some(message3) = stream.get(MESSAGE1_LEN..handshake) else {
        return;
    };
    let Ok((unconfirmed, message4)) = waiting.read_message_3_fixed(message3, m) else {
        assert!(!undamaged);
        return;
    };
    // The payload is sealed to the responder's fresh ephemeral key by the
    // holder of the initiator's static key: only the recorded one is here.
    assert_eq!(stream[..handshake], genuine[..handshake]);
    assert_eq!(message4.as_slice(), h("message4").as_slice());

    let first = &stream[handshake..];
    match unconfirmed.confirm(first) {
        Ok(state) => {
            assert_eq!(first, &genuine[handshake..]);
            confirmed(state);
        }
        Err(_) => assert_ne!(first, &genuine[handshake..]),
    }
});
