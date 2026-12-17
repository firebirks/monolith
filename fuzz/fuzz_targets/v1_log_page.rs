//! Protocol v1 log pages (`docs/PROTOCOL.md` section 17): a page is taken
//! at a place only with the shape of section 17.1, written out here a
//! second time, and then encodes back to the same bytes. A page that
//! starts a log verifies only if its events are a prefix of a genuine log
//! of the vectors.
//!
//! Input: the place (one byte, modulo 4: at a sequence number, the
//! initiator's first page, a later one, an EndpointUpdate), its sequence
//! number and its count (8 bytes each), then the mode.
//!
//! - 0 (modulo 2): the rest is the bytes of one page.
//! - 1: the rest is a count and a first sequence number (8 bytes each) and
//!   a number of events (modulo 10). The target builds that page from
//!   events that decode, so that the rules of the shape are reached: it is
//!   taken exactly when the shape is the one of the place.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::verify_log;
use monolith_protocol::v1::{LogPage, MAX_PAGE_EVENTS, PagePlace};
use v1_fixtures::{at_shape, event, number, numbered_page, responder_log};

/// The first sequence number and the number of events of the page of a log
/// of `count` events at a place.
fn shape(place: PagePlace, count: u64) -> Option<(u64, u64)> {
    let start = count - count.min(64);
    match place {
        PagePlace::At(from) => at_shape(from, count),
        PagePlace::InitiatorFirst => at_shape(start, count),
        PagePlace::InitiatorNext { from, count: same } => (1..8)
            .filter_map(|page| start.checked_add(8 * page))
            .find(|first| *first == from && from < count && same == count)
            .and_then(|first| at_shape(first, count)),
        PagePlace::Update => (count > 0).then(|| (count - count.min(7), count.min(7))),
    }
}

fuzz_target!(|data: &[u8]| {
    let [selector, rest @ ..] = data else {
        return;
    };
    let Some((from, rest)) = number(rest) else {
        return;
    };
    let Some((count, rest)) = number(rest) else {
        return;
    };
    let place = match selector % 4 {
        0 => PagePlace::At(from),
        1 => PagePlace::InitiatorFirst,
        2 => PagePlace::InitiatorNext { from, count },
        _ => PagePlace::Update,
    };
    let [mode, rest @ ..] = rest else {
        return;
    };
    let (bytes, built) = if mode % 2 == 0 {
        (rest.to_vec(), None)
    } else {
        let Some((count, rest)) = number(rest) else {
            return;
        };
        let Some((first, [n])) = number(rest) else {
            return;
        };
        let n = n % 10;
        let Some(bytes) = numbered_page(count, first, n) else {
            return;
        };
        (bytes, Some((count, first, u64::from(n))))
    };

    let decoded = LogPage::decode(&bytes, place);
    if let Some((count, first, n)) = built {
        // The last event below the count follows from the shape.
        let fits = (1..=8).contains(&n) && shape(place, count) == Some((first, n));
        assert_eq!(decoded.is_ok(), fits);
    }
    let Ok(page) = decoded else {
        return;
    };
    let n = page.events().len();
    assert!((1..=MAX_PAGE_EVENTS).contains(&n));
    assert_eq!(page.encode(), bytes);
    assert_eq!(
        shape(place, page.count()),
        Some((page.first_sequence(), n as u64))
    );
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
