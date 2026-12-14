//! The initiator's side of the Protocol v1 handshake (`docs/PROTOCOL.md`
//! section 4), with the initiator of the vectors dialing the responder,
//! and the randomness of the recorded handshake.
//!
//! Input: the first byte selects the mode.
//!
//! - Even: the rest is the stream: message 2 (3184 bytes), then message 4
//!   (1600 bytes).
//! - Odd: the rest is a damage position (two bytes) and value for the
//!   recorded messages 2 and 4. Undamaged, the handshake completes with
//!   the recorded message 3 and handshake hash; damaged, it fails.
//!
//! Message 3, which carries the initiator's identity, is written only after
//! a message 2 that Noise accepts.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_session::v1::{MESSAGE2_LEN, MESSAGE4_LEN, initiator_start_fixed};
use v1_fixtures::{INITIATOR_KEYS, card, credential, damaged, h, identity, recorded_randomness};

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    let mut genuine = h("message2");
    genuine.extend(h("message4"));
    let (stream, changed) = if mode % 2 == 0 {
        (rest.to_vec(), false)
    } else {
        let Some(damaged) = damaged(&genuine, rest) else {
            return;
        };
        damaged
    };
    let undamaged = mode % 2 == 1 && !changed;
    let [r1, _, _] = recorded_randomness();
    let dialed = credential("responder");
    let (initiator, message1) = initiator_start_fixed(
        &INITIATOR_KEYS,
        &identity("responder"),
        dialed.transport(),
        &r1,
    )
    .unwrap();
    assert_eq!(message1.as_slice(), h("message1").as_slice());

    let Some(message2) = stream.get(..MESSAGE2_LEN) else {
        return;
    };
    let Ok(ready) = initiator.read_message_2(message2) else {
        assert!(!undamaged);
        return;
    };
    // Only the recorded responder, who holds the transport keys, can
    // answer the recorded message 1.
    assert_eq!(message2, &genuine[..MESSAGE2_LEN]);
    let (waiting, message3) = ready
        .write_message_3(&card("initiator"), &credential("initiator"))
        .unwrap();
    assert_eq!(message3.as_slice(), h("message3").as_slice());

    let Some(message4) = stream.get(MESSAGE2_LEN..MESSAGE2_LEN + MESSAGE4_LEN) else {
        return;
    };
    let Ok(transport) = waiting.read_message_4(message4) else {
        assert!(!undamaged);
        return;
    };
    assert_eq!(message4, &genuine[MESSAGE2_LEN..]);
    assert_eq!(
        transport.handshake_hash().as_slice(),
        h("handshake_hash").as_slice()
    );
});
