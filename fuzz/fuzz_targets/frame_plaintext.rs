//! Frame plaintext decoder: a plaintext in any session state either fails or
//! yields a message type that may arrive there and a body, and encoding
//! them again gives exactly the input.
//!
//! Input: the first byte selects the session state, modulo the number of
//! states, and, divided by that number, whether a page is due (odd) or not
//! (even); the second byte selects the mode.
//!
//! - Even mode: the rest is the plaintext as it is.
//! - Odd mode: the rest is a type selector, a damage position (two bytes), a
//!   damage value, and a body. A valid frame is built from the type and the
//!   body. If the damage value is not zero, the byte at the damage position
//!   (modulo the frame length) is XORed with it. This gets the fuzzer past
//!   the padding check, which random bytes almost never pass.
//!
//! A page that is due is due at the sequence number 0.

#![no_main]

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::frame::{Expected, FrameParams, decode_plaintext, encode_plaintext};
use monolith_protocol::v1::{MessageType, PagePlace, SessionState};

const STATES: [SessionState; 9] = [
    SessionState::Connecting,
    SessionState::Fetch,
    SessionState::CryptoHandshake,
    SessionState::LogExchange,
    SessionState::IdentityAuth,
    SessionState::AuthenticatedUnknown,
    SessionState::AuthenticatedContact,
    SessionState::Closing,
    SessionState::Closed,
];

const PARAMS: FrameParams = FrameParams::PROVISIONAL;

/// Whether a plaintext of `len` bytes is of a length `expected` takes.
fn takes(expected: Expected, len: usize) -> bool {
    PARAMS
        .check_outer_len(len + PARAMS.overhead(), expected)
        .is_ok()
}

fn check(expected: Expected, plaintext: &[u8]) -> bool {
    let Ok((message_type, body)) = decode_plaintext(&PARAMS, expected, plaintext) else {
        return false;
    };
    assert!(expected.permits(message_type));
    assert!(takes(expected, plaintext.len()));
    assert_eq!(
        encode_plaintext(&PARAMS, message_type, body).as_deref(),
        Ok(plaintext)
    );
    // The body goes on to the message decoder, which must not panic and
    // must be canonical as well.
    if let Ok(message) = Message::decode(message_type, body, expected.page()) {
        assert_eq!(message.message_type(), message_type);
        assert_eq!(message.encode_body().as_deref(), Ok(body));
    }
    true
}

fuzz_target!(|data: &[u8]| {
    let [state_selector, mode, rest @ ..] = data else {
        return;
    };
    let state = STATES[usize::from(*state_selector) % STATES.len()];
    let due = (usize::from(*state_selector) / STATES.len()) % 2 == 1;
    let expected = Expected::new(state, due.then_some(PagePlace::At(0)));

    if mode % 2 == 0 {
        check(expected, rest);
        return;
    }

    let [
        type_selector,
        position_high,
        position_low,
        damage,
        body @ ..,
    ] = rest
    else {
        return;
    };
    let types = MessageType::ALL;
    let message_type = types[usize::from(*type_selector) % types.len()];
    let Ok(mut plaintext) = encode_plaintext(&PARAMS, message_type, body) else {
        return;
    };
    if *damage == 0 {
        // An undamaged frame is accepted exactly when its type may arrive
        // and its length is one that may arrive.
        let accepted = expected.permits(message_type) && takes(expected, plaintext.len());
        assert_eq!(check(expected, &plaintext), accepted);
        return;
    }
    let position = usize::from(u16::from_be_bytes([*position_high, *position_low]));
    let index = position % plaintext.len();
    plaintext[index] ^= damage;
    check(expected, &plaintext);
});
