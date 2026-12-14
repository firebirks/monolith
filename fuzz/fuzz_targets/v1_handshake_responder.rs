//! The responder's side of the Protocol v1 handshake (`docs/PROTOCOL.md`
//! section 4), with the responder of the vectors and the randomness of the
//! recorded handshake.
//!
//! Input: the first byte selects the mode.
//!
//! - Even: the rest is the stream: message 1 (3184 bytes), then message 3
//!   (6872 bytes).
//! - Odd: the rest is a damage position (two bytes) and value for the
//!   recorded messages 1 and 3. Undamaged, the handshake completes with
//!   the recorded messages 2 and 4; damaged, it fails, since every byte of
//!   both is authenticated.
//!
//! Whatever is accepted: the reply to the recorded message 1 is the
//! recorded message 2; a payload passes the checks only with a card
//! without a capability, of another identity than the responder's, whose
//! credential states the keys Noise received.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_session::v1::{MESSAGE1_LEN, MESSAGE3_LEN, Responder};
use v1_fixtures::{RESPONDER_KEYS, damaged, h, identity, recorded_randomness};

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    let mut genuine = h("message1");
    genuine.extend(h("message3"));
    let (stream, changed) = if mode % 2 == 0 {
        (rest.to_vec(), false)
    } else {
        let Some(damaged) = damaged(&genuine, rest) else {
            return;
        };
        damaged
    };
    let undamaged = mode % 2 == 1 && !changed;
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
        assert!(mode % 2 == 0, "a damaged message 1 was accepted");
    }

    let Some(message3) = stream.get(MESSAGE1_LEN..MESSAGE1_LEN + MESSAGE3_LEN) else {
        return;
    };
    let Ok(received) = waiting.read_message_3(message3) else {
        assert!(!undamaged);
        return;
    };
    assert!(!changed, "a damaged message 3 was accepted");
    let keys = *received.initiator_keys().x25519().as_bytes();
    let Ok(checked) = received.check_payload(&own) else {
        assert!(!undamaged);
        return;
    };
    assert!(checked.card().capability().is_none());
    assert_ne!(checked.card().identity(), &own);
    assert_eq!(checked.credential().transport().x25519().as_bytes(), &keys);
    let (_, message4) = checked.write_message_4_fixed(&r4).unwrap();
    if stream[..MESSAGE1_LEN + MESSAGE3_LEN] == genuine[..] {
        assert_eq!(message4.as_slice(), h("message4").as_slice());
    }
});
