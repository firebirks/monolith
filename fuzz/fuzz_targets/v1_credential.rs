//! Protocol v1 credentials (`docs/PROTOCOL.md` section 11.5): arbitrary
//! bytes either fail or decode to a credential that encodes back to the
//! same bytes. Under the head of a party's log a credential verifies only
//! if it is that party's genuine credential: nothing else carries a
//! composite signature by its authority keys.
//!
//! Input: the bytes of one credential.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_protocol::v1::{CREDENTIAL_LEN, Credential};
use v1_fixtures::{INITIATOR_HEAD, RESPONDER_HEAD, p};

fuzz_target!(|data: &[u8]| {
    let Ok(credential) = Credential::decode(data) else {
        return;
    };
    assert_eq!(data.len(), CREDENTIAL_LEN);
    assert_eq!(credential.encode(), data);
    if credential.verify_under(&RESPONDER_HEAD).is_ok() {
        assert_eq!(data, p("responder", "credential").as_slice());
    }
    if credential.verify_under(&INITIATOR_HEAD).is_ok() {
        assert_eq!(data, p("initiator", "credential").as_slice());
    }
});
