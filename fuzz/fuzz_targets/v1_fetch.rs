//! The cryptography of the Protocol v1 fetch (`docs/PROTOCOL.md` section
//! 18), under the responder's card of the vectors.
//!
//! Input: the first byte selects the mode.
//!
//! - 0: the rest is a request. It is accepted only if it is 56 bytes whose
//!   tag is the one the card's keys give its nonce and position.
//! - 1: the rest is an answer to the recorded request: the length field is
//!   checked first, then the bytes it announces are opened. An answer
//!   opens only if it is the recorded one.
//! - 2: the rest is a damage position (two bytes) and value for the
//!   recorded answer. Undamaged it opens to the responder's page and
//!   credential; damaged it fails.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_session::v1::{FETCH_REQUEST_LEN, FetchKeys, answer_length};
use v1_fixtures::{card, damaged, p};

fn keys() -> FetchKeys {
    let card = card("responder");
    FetchKeys::new(card.identity(), card.transport_commitment())
}

fn open(keys: &FetchKeys, request: &[u8; FETCH_REQUEST_LEN], answer: &[u8]) -> bool {
    let Some((field, rest)) = answer.split_first_chunk::<4>() else {
        return false;
    };
    let Ok(length) = answer_length(*field) else {
        return false;
    };
    let Some(rest) = rest.get(..length) else {
        return false;
    };
    keys.open_answer(request, rest).is_ok()
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    let keys = keys();
    let request: [u8; FETCH_REQUEST_LEN] = p("fetch", "request").try_into().unwrap();
    let genuine = p("fetch", "answer");
    match mode % 3 {
        0 => {
            let Ok(candidate) = <[u8; FETCH_REQUEST_LEN]>::try_from(rest) else {
                return;
            };
            if let Some(from) = keys.verify_request(&candidate) {
                let nonce: [u8; 16] = candidate[..16].try_into().unwrap();
                assert_eq!(
                    from,
                    u64::from_be_bytes(candidate[16..24].try_into().unwrap())
                );
                assert_eq!(keys.request_with_nonce(&nonce, from).unwrap(), candidate);
            }
        }
        1 => {
            if open(&keys, &request, rest) {
                assert_eq!(&rest[..genuine.len()], genuine.as_slice());
            }
        }
        _ => {
            let Some((answer, changed)) = damaged(&genuine, rest) else {
                return;
            };
            assert_eq!(open(&keys, &request, &answer), !changed);
        }
    }
});
