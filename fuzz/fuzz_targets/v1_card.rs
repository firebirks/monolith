//! Protocol v1 cards (`docs/PROTOCOL.md` section 11.2).
//!
//! Input: the first byte selects the form. Even: the rest is a binary
//! card, which either fails or decodes to a card that encodes back to the
//! same bytes. Odd: the rest is text, which either fails or parses to a
//! card whose canonical text parses to the same card.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::{CARD_LEN, CARD_TEXT_PREFIX, CARD_WITH_CAPABILITY_LEN, Card};

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode % 2 == 0 {
        let Ok(card) = Card::decode(rest) else {
            return;
        };
        let expected = if card.capability().is_some() {
            CARD_WITH_CAPABILITY_LEN
        } else {
            CARD_LEN
        };
        assert_eq!(rest.len(), expected);
        assert_eq!(card.encode().as_slice(), rest);
    } else {
        let Ok(text) = core::str::from_utf8(rest) else {
            return;
        };
        let Ok(card) = Card::from_text(text) else {
            return;
        };
        let canonical = card.to_text();
        assert!(canonical.starts_with(CARD_TEXT_PREFIX));
        let again = Card::from_text(&canonical).unwrap();
        assert_eq!(*again.encode(), *card.encode());
    }
});
