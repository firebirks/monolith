//! The responder's side of the Protocol v1 handshake (`docs/PROTOCOL.md`
//! section 4), with the responder of the vectors and the randomness of the
//! recorded handshake.
//!
//! Input: the first byte selects the mode.
//!
//! - 0 (modulo 3): the rest is the stream: message 1 (3184 bytes), message
//!   3 (6872 bytes), then the payload of the initiator's first frame.
//! - 1: the rest is a damage position (two bytes) and value for the
//!   recorded messages 1 and 3 and first frame. Undamaged, the handshake
//!   completes with the recorded messages 2 and 4 and authenticates the
//!   initiator; damaged, it fails, since every byte of the three is
//!   authenticated.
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
//! genuine payload of the vectors.

#![no_main]

mod v1_fixtures;

use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::{CARD_LEN, Card, Credential, RecordView};
use monolith_session::v1::{
    Authentication, Confirmation, HandshakeInitiator, HandshakeResponder, HandshakeResponderFinal,
    InboundStream, MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE3_PAYLOAD_LEN, StreamStart,
    UnconfirmedPeer,
};
use v1_fixtures::{INITIATOR, RESPONDER, damaged, h, p, recorded_randomness};

/// The responder after message 1, with the recorded randomness, and the
/// message 2 it answers. No message 1 is a fetch request: whoever can make
/// one holds the card and asks for it.
fn after_message_1(
    message1: &[u8; MESSAGE1_LEN],
    now: Instant,
) -> Option<(HandshakeResponderFinal<'static>, [u8; MESSAGE2_LEN])> {
    let (_, r2, _) = recorded_randomness();
    let start: StreamStart<'static> = InboundStream::new(&RESPONDER, now)
        .read_start(message1.first_chunk().unwrap(), now)
        .unwrap();
    let StreamStart::Handshake(responder) = start else {
        return None;
    };
    let responder: HandshakeResponder<'static> = responder;
    responder
        .read_message_1_fixed(message1.last_chunk().unwrap(), now, r2)
        .ok()
}

/// What every payload that passes the checks holds, stated from the rules
/// of section 4.4 rather than from the code that checks them.
fn agrees(payload: &[u8; MESSAGE3_PAYLOAD_LEN]) {
    let card = Card::decode(&payload[..CARD_LEN]).unwrap();
    let credential = Credential::decode(&payload[CARD_LEN..]).unwrap();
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
    assert_eq!(credential.transport(), INITIATOR.credential().transport());
}

/// Whether the first frame authenticates the initiator, in the eyes of
/// someone who knows nothing of it.
fn authenticated(unconfirmed: UnconfirmedPeer<'_>, frame: &[u8], now: Instant) -> bool {
    let Ok((_, Confirmation::Confirmed(claimed))) = unconfirmed.receive(frame, now) else {
        return false;
    };
    assert_eq!(claimed.identity(), INITIATOR.identity());
    let Ok(log) = claimed.follow(RecordView::stranger()) else {
        return false;
    };
    match log.authenticate() {
        Ok(Authentication::Peer(peer)) => {
            assert_eq!(peer.credential(), INITIATOR.credential());
            assert_eq!(peer.log(), INITIATOR.log());
            true
        }
        Ok(Authentication::Behind(_)) => panic!("a stranger is not behind its log"),
        Err(_) => false,
    }
}

/// Mode 2: an arbitrary payload in a valid message 3.
fn payload(rest: &[u8], now: Instant) {
    let Ok(payload) = <[u8; MESSAGE3_PAYLOAD_LEN]>::try_from(rest) else {
        return;
    };
    let (r1, _, m) = recorded_randomness();
    let (initiator, message1) =
        HandshakeInitiator::start_fixed(&INITIATOR, RESPONDER.credential(), now, r1).unwrap();
    let (waiting, message2) = after_message_1(&message1, now).unwrap();
    let (initiator, message3) = initiator
        .read_message_2(&message2, now)
        .unwrap()
        .claim(&payload)
        .unwrap();
    // Noise accepts every message 3 sealed this way: only the payload is
    // arbitrary. One that passes the checks completes the handshake.
    let Ok((unconfirmed, message4)) = waiting.read_message_3_fixed(message3.as_bytes(), now, m)
    else {
        return;
    };
    agrees(&payload);
    let page = initiator
        .read_message_4(&message4, now)
        .unwrap()
        .next_frame()
        .unwrap()
        .unwrap();
    let genuine = payload.as_slice() == p("initiator", "message3_payload").as_slice();
    assert_eq!(authenticated(unconfirmed, &page, now), genuine);
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    let now = Instant::now();
    if mode % 3 == 2 {
        payload(rest, now);
        return;
    }
    let first_frame = h("first_frame_of_initiator");
    let (length, first_payload) = first_frame.split_at(2);
    let mut genuine = h("message1");
    genuine.extend(h("message3"));
    genuine.extend_from_slice(first_payload);
    let (stream, changed) = if mode % 3 == 0 {
        (rest.to_vec(), false)
    } else {
        let Some(damaged) = damaged(&genuine, rest) else {
            return;
        };
        damaged
    };
    let undamaged = mode % 3 == 1 && !changed;
    let (_, _, m) = recorded_randomness();

    let Some((message1, after)) = stream.split_first_chunk::<MESSAGE1_LEN>() else {
        return;
    };
    let Some((waiting, message2)) = after_message_1(message1, now) else {
        assert!(!undamaged);
        return;
    };
    if message1.as_slice() == &genuine[..MESSAGE1_LEN] {
        assert_eq!(message2.as_slice(), h("message2").as_slice());
    } else {
        assert!(mode % 3 == 0, "a damaged message 1 was accepted");
    }

    let Some((message3, first)) = after.split_first_chunk::<MESSAGE3_LEN>() else {
        return;
    };
    let Ok((unconfirmed, message4)) = waiting.read_message_3_fixed(message3, now, m) else {
        assert!(!undamaged);
        return;
    };
    // The payload is sealed to the responder's fresh ephemeral key by the
    // holder of the initiator's static key: only the recorded one is here.
    let handshake = MESSAGE1_LEN + MESSAGE3_LEN;
    assert_eq!(stream[..handshake], genuine[..handshake]);
    assert_eq!(message4.as_slice(), h("message4").as_slice());

    let Some(first) = first.get(..first_payload.len()) else {
        return;
    };
    let frame = [length, first].concat();
    assert_eq!(
        authenticated(unconfirmed, &frame, now),
        first == first_payload
    );
});
