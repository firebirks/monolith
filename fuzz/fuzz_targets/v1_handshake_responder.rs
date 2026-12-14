//! The responder's side of the Protocol v1 handshake (`docs/PROTOCOL.md`
//! section 4), with the responder of the vectors and the randomness of the
//! recorded handshake.
//!
//! Input: the first byte selects the mode.
//!
//! - 0 (modulo 3): the rest is the stream: message 1 (3184 bytes), then
//!   message 3 (6872 bytes).
//! - 1: the rest is a damage position (two bytes) and value for the
//!   recorded messages 1 and 3. Undamaged, the handshake completes with
//!   the recorded messages 2 and 4; damaged, it fails, since every byte of
//!   both is authenticated.
//! - 2: the rest is the payload of message 3 (5224 bytes), which the
//!   initiator of the vectors seals in a valid handshake without its own
//!   checks, so that the responder's checks 3 to 5 of section 4.4 see
//!   arbitrary cards and credentials.
//!
//! Whatever is accepted: the reply to the recorded message 1 is the
//! recorded message 2; a payload passes the checks only with a card
//! without a capability, of another identity than the responder's, whose
//! credential states the keys Noise received and agrees with the card,
//! written out here a second time.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::Identity;
use monolith_session::v1::{
    MESSAGE1_LEN, MESSAGE3_LEN, MESSAGE3_PAYLOAD_LEN, Responder, ResponderChecked,
    initiator_start_fixed,
};
use v1_fixtures::{INITIATOR_KEYS, RESPONDER_KEYS, damaged, h, identity, recorded_randomness};

/// What every payload that passes the checks holds, stated from the rules
/// of section 4.4 rather than from the code that checks them.
fn accepted(checked: &ResponderChecked, own: &Identity, received: &[u8]) {
    let card = checked.card();
    let credential = checked.credential();
    assert!(card.capability().is_none());
    assert_ne!(card.identity(), own);
    assert_eq!(card.identity(), credential.identity());
    assert_eq!(card.key_state(), credential.key_state());
    assert_eq!(card.epoch(), credential.epoch());
    assert_eq!(card.endpoint().as_bytes(), credential.endpoint().as_bytes());
    assert_eq!(
        card.transport_commitment(),
        &credential.transport().commitment()
    );
    let mut keys = credential.transport().x25519().as_bytes().to_vec();
    keys.extend_from_slice(credential.transport().mlkem().as_bytes());
    assert_eq!(keys, received);
}

/// Mode 2: an arbitrary payload in a valid message 3.
fn payload(rest: &[u8]) {
    let Ok(payload) = <[u8; MESSAGE3_PAYLOAD_LEN]>::try_from(rest) else {
        return;
    };
    let [r1, r2, _] = recorded_randomness();
    let own = identity("responder");
    let (initiator, message1) =
        initiator_start_fixed(&INITIATOR_KEYS, &own, RESPONDER_KEYS.public_keys(), &r1).unwrap();
    let (waiting, message2) = Responder::new(&RESPONDER_KEYS, &own)
        .read_message_1_fixed(&message1, &r2)
        .unwrap();
    let (_, message3) = initiator
        .read_message_2(&message2)
        .unwrap()
        .write_message_3_unchecked(&payload)
        .unwrap();
    // Noise accepts every message 3 sealed this way: only the payload
    // is arbitrary.
    let received = waiting.read_message_3(&message3).unwrap();
    let mut keys = INITIATOR_KEYS.public_keys().x25519().as_bytes().to_vec();
    keys.extend_from_slice(INITIATOR_KEYS.public_keys().mlkem().as_bytes());
    if let Ok(checked) = received.check_payload(&own) {
        accepted(&checked, &own, &keys);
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
    let (stream, changed) = if mode % 3 == 0 {
        (rest.to_vec(), false)
    } else {
        let Some(damaged) = damaged(&genuine, rest) else {
            return;
        };
        damaged
    };
    let undamaged = mode % 3 == 1 && !changed;
    let [_, r2, r4] = recorded_randomness();
    let own = identity("responder");

    let Some(message1) = stream.get(..MESSAGE1_LEN) else {
        return;
    };
    let responder = Responder::new(&RESPONDER_KEYS, &own);
    let Ok((waiting, message2)) = responder.read_message_1_fixed(message1, &r2) else {
        assert!(!undamaged);
        return;
    };
    if message1 == &genuine[..MESSAGE1_LEN] {
        assert_eq!(message2.as_slice(), h("message2").as_slice());
    } else {
        assert!(mode % 3 == 0, "a damaged message 1 was accepted");
    }

    let Some(message3) = stream.get(MESSAGE1_LEN..MESSAGE1_LEN + MESSAGE3_LEN) else {
        return;
    };
    let Ok(received) = waiting.read_message_3(message3) else {
        assert!(!undamaged);
        return;
    };
    assert!(!changed, "a damaged message 3 was accepted");
    let mut keys = received.initiator_keys().x25519().as_bytes().to_vec();
    keys.extend_from_slice(received.initiator_keys().mlkem().as_bytes());
    let Ok(checked) = received.check_payload(&own) else {
        assert!(!undamaged);
        return;
    };
    accepted(&checked, &own, &keys);
    let (_, message4) = checked.write_message_4_fixed(&r4).unwrap();
    if stream[..MESSAGE1_LEN + MESSAGE3_LEN] == genuine[..] {
        assert_eq!(message4.as_slice(), h("message4").as_slice());
    }
});
