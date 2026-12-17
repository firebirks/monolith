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
//!   the recorded message 3 and first frame; damaged, it fails.
//!
//! Message 3, which carries the initiator's identity, is written only after
//! a message 2 that the responder's transport keys answered, and the session
//! exists only after message 4 and the local log.

#![no_main]

mod v1_fixtures;

use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::PeerRecord;
use monolith_session::v1::{HandshakeInitiator, MESSAGE2_LEN, MESSAGE4_LEN, OutboundAdmission};
use v1_fixtures::{INITIATOR, RESPONDER, damaged, h, held, recorded_randomness};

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
    let now = Instant::now();
    let (r1, _, _) = recorded_randomness();
    let (initiator, message1) =
        HandshakeInitiator::start_fixed(&INITIATOR, RESPONDER.credential(), now, r1).unwrap();
    assert_eq!(message1.as_slice(), h("message1").as_slice());

    let Some((message2, rest)) = stream.split_first_chunk::<MESSAGE2_LEN>() else {
        return;
    };
    let Ok(outbound) = initiator.read_message_2(message2, now) else {
        assert!(!undamaged);
        return;
    };
    // Only the recorded responder, who holds the transport keys, can
    // answer the recorded message 1.
    assert_eq!(message2.as_slice(), &genuine[..MESSAGE2_LEN]);
    let mut record = held(&RESPONDER);
    let Ok(OutboundAdmission::Granted {
        handshake,
        message_3,
        ..
    }) = outbound.admit(PeerRecord::Accepted(&mut record))
    else {
        panic!("the dialed contact was refused");
    };
    assert_eq!(message_3.as_bytes().as_slice(), h("message3").as_slice());

    let Some((message4, _)) = rest.split_first_chunk::<MESSAGE4_LEN>() else {
        return;
    };
    let Ok(mut log) = handshake.read_message_4(message4, now) else {
        assert!(!undamaged);
        return;
    };
    assert_eq!(message4.as_slice(), &genuine[MESSAGE2_LEN..]);
    let page = log.next_frame().unwrap().unwrap();
    assert_eq!(page, h("first_frame_of_initiator"));
    let (session, _) = log.finish(now).unwrap();
    assert_eq!(session.peer_credential(), RESPONDER.credential());
});
