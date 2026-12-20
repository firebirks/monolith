//! The payload of a vault: `Contents::decode` on arbitrary bytes either
//! refuses them or gives contents within every limit whose encoding in the
//! version of the input (4, or 3 for a payload of Stage 4), with the zero
//! padding the vault adds, is the input itself, and decodes to contents of
//! the same encoding. A payload of version 3 encodes as version 4 to
//! contents that read back the same. The payload is authenticated before it is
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
use monolith_storage::v1::{
    ContactRecovery, Contents, PAYLOAD_VERSION, PAYLOAD_VERSION_3, RecoveryRecords,
};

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
            // A pending contact belongs to a recovery in progress.
            assert!(!contact.recovery.pending || identity.recovery.open.is_some());
        }
    }
    let version = u16::from_be_bytes([data[0], data[1]]);
    // One valid encoding in the version read: what was read is the
    // encoding, then zeros.
    let encoded = if version == PAYLOAD_VERSION_3 {
        for identity in &contents.identities {
            assert_eq!(identity.recovery, RecoveryRecords::default());
            assert!(
                identity
                    .contacts
                    .iter()
                    .all(|contact| contact.recovery == ContactRecovery::default())
            );
        }
        contents.encode_version_3().unwrap()
    } else {
        assert_eq!(version, PAYLOAD_VERSION);
        contents.encode().unwrap()
    };
    assert!(data.starts_with(&encoded));
    assert!(data[encoded.len()..].iter().all(|byte| *byte == 0));
    // What is written is version 4, and reads back to the same encoding.
    let written = contents.encode().unwrap();
    let again = Contents::decode(&written).unwrap().encode().unwrap();
    assert_eq!(again.as_slice(), written.as_slice());
});
