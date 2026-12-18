//! The payload of a vault: `Contents::decode` on arbitrary bytes either
//! refuses them or gives contents within every limit whose encoding, with
//! the zero padding the vault adds, is the input itself, and decodes to
//! contents of the same encoding. The payload is authenticated before it is
//! read, so this is the parser a changed or damaged vault would reach only
//! with the key; it must still never panic or allocate by what it reads.
//! Every log in it is verified again when it is read, and every credential
//! under the log it names.
//!
//! The input is the payload.

#![no_main]

use libfuzzer_sys::fuzz_target;
use monolith_protocol::limits::{
    MAX_ACTIVE_INVITATIONS, MAX_BLOCKED_IDENTITIES, MAX_CONTACTS, MAX_DECLINED_IDENTITIES,
    MAX_LOCAL_IDENTITIES,
};
use monolith_storage::v1::Contents;

fuzz_target!(|data: &[u8]| {
    let Ok(contents) = Contents::decode(data) else {
        return;
    };
    assert!(contents.identities.len() <= MAX_LOCAL_IDENTITIES);
    for identity in &contents.identities {
        assert!(identity.invitations.len() <= MAX_ACTIVE_INVITATIONS);
        assert!(identity.contacts.len() <= MAX_CONTACTS);
        assert!(identity.blocked.len() <= MAX_BLOCKED_IDENTITIES);
        assert!(identity.declined.len() <= MAX_DECLINED_IDENTITIES);
        assert_eq!(*identity.credential.identity(), identity.log.identity());
        for contact in &identity.contacts {
            assert_ne!(*contact.held.identity(), identity.log.identity());
        }
    }
    // One valid encoding: what was read is the encoding, then zeros.
    let encoded = contents.encode().unwrap();
    assert!(data.starts_with(&encoded));
    assert!(data[encoded.len()..].iter().all(|byte| *byte == 0));
    let again = Contents::decode(&encoded).unwrap().encode().unwrap();
    assert_eq!(again.as_slice(), encoded.as_slice());
});
