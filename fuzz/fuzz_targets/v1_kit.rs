//! Protocol v1 recovery kits (`docs/PROTOCOL.md` section 16.4).
//!
//! Input: the first byte selects the form. Even: the rest is the 109-byte
//! QR form, which either fails or decodes to a sheet that encodes back to
//! the same bytes. Odd: the rest is typed text, which either fails or
//! names a kit whose own typed text reads back to the same kit, under the
//! responder's identity; it matches the head of the responder's log only
//! if it is the kit that log commits to.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::{KIT_QR_LEN, KitSheet, RecoveryKit};
use v1_fixtures::{RESPONDER_HEAD, identity, p};

fuzz_target!(|data: &[u8]| {
    let [mode, rest @ ..] = data else {
        return;
    };
    if mode % 2 == 0 {
        let Ok(sheet) = KitSheet::decode(rest) else {
            return;
        };
        assert_eq!(rest.len(), KIT_QR_LEN);
        assert_eq!(sheet.encode().as_slice(), rest);
        if sheet.matches_head(&RESPONDER_HEAD) {
            assert_eq!(rest, p("responder", "kit1").as_slice());
        }
    } else {
        let Ok(text) = core::str::from_utf8(rest) else {
            return;
        };
        let responder = identity("responder");
        let Ok(kit) = RecoveryKit::from_typed_text(text, &responder) else {
            return;
        };
        let again =
            RecoveryKit::from_typed_text(&kit.to_typed_text(&responder), &responder).unwrap();
        assert_eq!(again.secret(), kit.secret());
        if kit.matches_head(&RESPONDER_HEAD) {
            assert_eq!(
                kit.secret().as_slice(),
                p("responder", "kit1_secret").as_slice()
            );
        }
    }
});
