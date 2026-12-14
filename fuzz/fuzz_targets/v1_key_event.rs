//! Protocol v1 key events (`docs/PROTOCOL.md` section 16): arbitrary bytes
//! either fail to decode or decode to an event that encodes back to the
//! same bytes. An event is accepted into a log only if it is one of the
//! genuine events of the vectors at its place: nothing else carries a
//! composite signature by their keys.
//!
//! Input: the bytes of one event.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::{EVENT_LEN, EventKind, KeyEvent, KeyState};
use v1_fixtures::{GENUINE_EVENTS, RESPONDER_HEAD, event};

fuzz_target!(|data: &[u8]| {
    let Ok(decoded) = KeyEvent::decode(data) else {
        return;
    };
    assert_eq!(data.len(), EVENT_LEN);
    assert_eq!(decoded.encode(), data);
    assert_eq!(decoded.signed_bytes()[22..], data[..4073]);
    let genuine = GENUINE_EVENTS.iter().any(|g| g.as_slice() == data);
    match decoded.kind() {
        EventKind::Inception => {
            if KeyState::incept(&decoded).is_ok() {
                assert!(genuine);
            }
        }
        EventKind::Rotation => {
            // A rotation or an abandonment.
            // After the responder's inception, and after its rotation.
            let inception = KeyState::incept(&event("responder", "inception")).unwrap();
            for state in [&inception, &*RESPONDER_HEAD] {
                if let Ok(next) = state.apply(&decoded) {
                    assert!(genuine);
                    assert_eq!(next.head(), &decoded.digest());
                }
            }
        }
    }
});
