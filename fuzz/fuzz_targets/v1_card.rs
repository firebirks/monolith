//! Protocol v1 cards (`docs/PROTOCOL.md` section 11.2).
//!
//! Input: the first byte selects the form.
//!
//! - 0 (modulo 3): the rest is a binary card, which either fails or decodes
//!   to a card that encodes back to the same bytes.
//! - 1: the rest is text, which either fails or parses to a card whose
//!   canonical text parses to the same card.
//! - 2: the rest is a binary card without its check bytes, which the target
//!   adds, so that the rules after them are reached. It decodes exactly
//!   when section 11.2 says so, written out here a second time.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::OnionServiceKey;
use monolith_identity::v1::{label, labelled_hash};
use monolith_protocol::v1::{CARD_LEN, CARD_TEXT_PREFIX, CARD_WITH_CAPABILITY_LEN, Card};

/// Rules 1 to 3 and 5 to 7 of section 11.2, over a card without its check
/// bytes.
fn valid(body: &[u8]) -> bool {
    let flags = match body.len() {
        141 => 0,
        157 => 1,
        _ => return false,
    };
    body[..2] == [1, 1]
        && body[106..108] == [3, 32]
        && body[140] == flags
        && body[98..106] != [0; 8]
        && OnionServiceKey::from_bytes(body[108..140].try_into().unwrap()).is_ok()
}

/// Decodes a binary card; what decodes encodes back to the same bytes.
fn binary(bytes: &[u8]) -> Option<Card> {
    let card = Card::decode(bytes).ok()?;
    let expected = if card.capability().is_some() {
        CARD_WITH_CAPABILITY_LEN
    } else {
        CARD_LEN
    };
    assert_eq!(bytes.len(), expected);
    assert_eq!(card.encode().as_slice(), bytes);
    Some(card)
}

/// The canonical text of a card parses to the same card.
fn text_round_trip(card: &Card) {
    let canonical = card.to_text();
    assert!(canonical.starts_with(CARD_TEXT_PREFIX));
    let again = Card::from_text(&canonical).unwrap();
    assert_eq!(*again.encode(), *card.encode());
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    match mode % 3 {
        0 => {
            binary(rest);
        }
        1 => {
            let Ok(text) = core::str::from_utf8(rest) else {
                return;
            };
            if let Ok(card) = Card::from_text(text) {
                text_round_trip(&card);
            }
        }
        _ => {
            let mut bytes = rest.to_vec();
            bytes.extend_from_slice(&labelled_hash(label::CARD_CHECK, &[rest])[..4]);
            let card = binary(&bytes);
            assert_eq!(card.is_some(), valid(rest));
            if let Some(card) = card {
                assert_eq!(card.identity().as_bytes(), &rest[2..34]);
                assert_eq!(card.key_state(), &rest[34..66]);
                assert_eq!(card.transport_commitment(), &rest[66..98]);
                assert_eq!(card.epoch().get().to_be_bytes(), rest[98..106]);
                assert_eq!(card.endpoint().as_bytes(), &rest[108..140]);
                text_round_trip(&card);
            }
        }
    }
});
