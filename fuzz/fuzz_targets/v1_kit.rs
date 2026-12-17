//! Protocol v1 recovery kits (`docs/PROTOCOL.md` section 19).
//!
//! Input: the first byte selects the form.
//!
//! - 0 (modulo 4): the rest is the 109-byte QR form, which either fails or
//!   decodes to a sheet that encodes back to the same bytes.
//! - 1: the rest is typed text, which either fails or names a kit whose own
//!   typed text reads back to the same kit, under the responder's identity.
//! - 2: the rest is a QR form without its check bytes, which the target
//!   adds: it decodes exactly when it has 105 bytes and version 1.
//! - 3: the rest is the 32-byte secret of a kit. Its typed text reads back
//!   under the identity it was made for and not under another.
//!
//! A kit or a sheet matches the head of the responder's log only if it is
//! the one that log commits to.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::{KIT_QR_LEN, KitSheet, RecoveryKit, label, labelled_hash};
use v1_fixtures::{RESPONDER_HEAD, identity, p};

fn qr_form(bytes: &[u8]) -> bool {
    let Ok(sheet) = KitSheet::decode(bytes) else {
        return false;
    };
    assert_eq!(bytes.len(), KIT_QR_LEN);
    assert_eq!(sheet.encode().as_slice(), bytes);
    if sheet.matches_head(&RESPONDER_HEAD) {
        assert_eq!(bytes, p("responder", "kit1").as_slice());
    }
    true
}

/// The typed text of a kit reads back to the same kit.
fn typed_form(kit: &RecoveryKit) {
    let responder = identity("responder");
    let text = kit.to_typed_text(&responder);
    let again = RecoveryKit::from_typed_text(&text, &responder).unwrap();
    assert_eq!(again.secret(), kit.secret());
    if kit.matches_head(&RESPONDER_HEAD) {
        assert_eq!(
            kit.secret().as_slice(),
            p("responder", "kit1_secret").as_slice()
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    match mode % 4 {
        0 => {
            qr_form(rest);
        }
        1 => {
            let Ok(text) = core::str::from_utf8(rest) else {
                return;
            };
            if let Ok(kit) = RecoveryKit::from_typed_text(text, &identity("responder")) {
                typed_form(&kit);
            }
        }
        2 => {
            let mut bytes = rest.to_vec();
            if let (Some(identity), Some(secret)) = (rest.get(1..33), rest.get(73..105)) {
                let check = labelled_hash(label::KIT_CHECK, &[identity, secret]);
                bytes.extend_from_slice(&check[..4]);
            }
            assert_eq!(qr_form(&bytes), rest.len() == 105 && rest[0] == 1);
        }
        _ => {
            let Ok(secret) = <[u8; 32]>::try_from(rest) else {
                return;
            };
            let kit = RecoveryKit::from_secret(&secret).unwrap();
            typed_form(&kit);
            // The check bytes are 4: one secret in 2^32 reads under both,
            // and that one is told apart by the commitment.
            let initiator = identity("initiator");
            let text = kit.to_typed_text(&identity("responder"));
            if RecoveryKit::from_typed_text(&text, &initiator).is_ok() {
                assert_eq!(text, kit.to_typed_text(&initiator));
            }
        }
    }
});
