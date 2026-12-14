//! Protocol v1 log pages (`docs/PROTOCOL.md` section 17): arbitrary bytes
//! either fail or decode to a page of 1 to 8 events that encodes back to
//! the same bytes. A page that starts a log verifies only if its events
//! are a prefix of a genuine log of the vectors.
//!
//! Input: the bytes of one page.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::verify_log;
use monolith_protocol::v1::{LogPage, MAX_PAGE_EVENTS};
use v1_fixtures::{event, responder_log};

fuzz_target!(|data: &[u8]| {
    let Ok(page) = LogPage::decode(data) else {
        return;
    };
    assert!((1..=MAX_PAGE_EVENTS).contains(&page.events().len()));
    assert_eq!(page.encode(), data);
    if verify_log(page.events()).is_ok() {
        let responder = responder_log();
        let initiator = [event("initiator", "inception")];
        let encoded: Vec<Vec<u8>> = page.events().iter().map(|e| e.encode()).collect();
        let prefix_of = |log: &[monolith_identity::v1::KeyEvent]| {
            encoded.len() <= log.len() && encoded.iter().zip(log).all(|(a, b)| *a == b.encode())
        };
        assert!(prefix_of(&responder) || prefix_of(&initiator));
    }
});
