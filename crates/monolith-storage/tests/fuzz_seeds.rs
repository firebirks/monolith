//! Seeds of the fuzz targets `vault_payload`, `message_store` and
//! `transfer_store`: valid payloads built from fixed values, committed
//! under `fuzz/seeds/vault_payload/`, `fuzz/seeds/message_store/` and
//! `fuzz/seeds/transfer_store/`. The test
//! fails if a committed seed is not what the current code produces. To
//! write them again:
//!
//!     MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-storage --test fuzz_seeds

// Test code builds its own inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::{Path, PathBuf};

use monolith_identity::v1::{CompositeSecretKey, Identity, KeyEvent, KeyLog};
use monolith_protocol::body::MessageId;
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::contact::RequestMode;
use monolith_protocol::text::{ChatText, DisplayName, Filename};
use monolith_protocol::v1::{Credential, HeldIdentity, RecordKind, VerifiedCredential};
use monolith_storage::blob::BlobId;
use monolith_storage::message_records::{
    EntryKind, MessageContents, StoredConversation, StoredEntry, StoredMessages,
};
use monolith_storage::record::{ContactId, IdentityId};
use monolith_storage::transfers::{
    Direction, Flags, Reason, State, TransferRecord, TransferRecords,
};
use monolith_storage::v1::{Contents, KitState, StoredContact, StoredIdentity, StoredInvitation};
use zeroize::Zeroizing;

/// Composite signatures are hedged, so the logs come from the vectors,
/// which are fixed.
const VECTORS: &str = include_str!("../../../docs/vectors/protocol-v1.txt");

fn value(section: &str, key: &str) -> Vec<u8> {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in VECTORS.lines() {
        if line.starts_with('[') {
            in_section = line == header;
        } else if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k == key {
                    return (0..v.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
                        .collect();
                }
            }
        }
    }
    panic!("{section}.{key} not in the vectors");
}

/// The log of these events of a party of the vectors, and its credential.
fn party(section: &str, events: &[&str]) -> (KeyLog, VerifiedCredential) {
    let events = events
        .iter()
        .map(|key| KeyEvent::decode(&value(section, key)).unwrap())
        .collect();
    let credential = Credential::decode(&value(section, "credential")).unwrap();
    let log = KeyLog::new(credential.identity(), events).unwrap();
    let credential = credential.verify_under(log.head()).unwrap();
    (log, credential)
}

fn identity(seed: u8, section: &str, events: &[&str], contacts: bool) -> StoredIdentity {
    let (log, credential) = party(section, events);
    let authority = format!("authority{}_private", events.len() - 1);
    let authority =
        CompositeSecretKey::from_seed(&value(section, &authority).try_into().unwrap()).unwrap();
    let mut transport = value(section, "transport_dh_secret");
    transport.extend(value(section, "transport_kem_seed"));
    let contacts = if contacts {
        let (log, credential) = party("initiator", &["inception"]);
        let dial = *credential.endpoint();
        vec![StoredContact {
            id: ContactId::from_bytes([seed ^ 0xC0; 16]).unwrap(),
            kind: RecordKind::Accepted,
            held: HeldIdentity::of_request(log, credential).unwrap(),
            dial,
            verified: true,
            alias: Some(DisplayName::new("Alias").unwrap()),
            announced: false,
            promoted: false,
        }]
    } else {
        Vec::new()
    };
    StoredIdentity {
        id: IdentityId::from_bytes([seed; 16]).unwrap(),
        log,
        conflict: None,
        restoring: false,
        kit: KitState::Confirmed,
        authority: Some(authority),
        transport: Zeroizing::new(transport.try_into().unwrap()),
        credential,
        onion_secret: Some(Zeroizing::new([seed; 64])),
        retired: Some([seed ^ 0x5A; 32]),
        change: None,
        request_mode: RequestMode::Open,
        label: Some(DisplayName::new("Label").unwrap()),
        invitations: vec![StoredInvitation {
            capability: InvitationCapability::from_bytes([7; 16]),
            label: Some(DisplayName::new("Website").unwrap()),
        }],
        contacts,
        blocked: vec![Identity::from_bytes([0x40; 32])],
        declined: vec![Identity::from_bytes([0x41; 32])],
    }
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    let encode = |identities| Contents { identities }.encode().unwrap().to_vec();
    let responder = || identity(1, "responder", &["inception", "rotation"], true);
    let empty = encode(Vec::new());
    let one = encode(vec![responder()]);
    let two = encode(vec![
        responder(),
        identity(2, "initiator", &["inception"], false),
    ]);
    let padded = [one.as_slice(), &[0; 64]].concat();
    vec![
        ("vault_payload/empty.bin".to_owned(), empty),
        ("vault_payload/one_identity.bin".to_owned(), one),
        ("vault_payload/two_identities.bin".to_owned(), two),
        ("vault_payload/padded.bin".to_owned(), padded),
    ]
}

fn message_seeds() -> Vec<(String, Vec<u8>)> {
    let entry = |sequence: u64, kind, id: u8, text: &str| StoredEntry {
        sequence,
        kind,
        id: MessageId::from_bytes([id; 16]),
        time: 1_791_700_000 + sequence,
        text: ChatText::new(text).unwrap(),
    };
    let conversation = |contact: u8, peer: u8| StoredConversation {
        contact: ContactId::from_bytes([contact; 16]).unwrap(),
        peer: Identity::from_bytes([peer; 32]),
        next_sequence: 5,
        forgotten: vec![MessageId::from_bytes([0xF0; 16])],
        entries: vec![
            entry(1, EntryKind::Delivered, 1, "hello"),
            entry(2, EntryKind::Received, 1, "hello back"),
            entry(4, EntryKind::Queued, 2, "line one\nline two"),
        ],
    };
    let empty = MessageContents::default().encode().unwrap().to_vec();
    let two = MessageContents {
        identities: vec![
            StoredMessages {
                identity: IdentityId::from_bytes([1; 16]).unwrap(),
                conversations: vec![conversation(0x10, 0x30), conversation(0x11, 0x31)],
            },
            StoredMessages {
                identity: IdentityId::from_bytes([2; 16]).unwrap(),
                conversations: vec![conversation(0x20, 0x30)],
            },
        ],
    }
    .encode()
    .unwrap()
    .to_vec();
    let padded = [two.as_slice(), &[0; 64]].concat();
    vec![
        ("message_store/empty.bin".to_owned(), empty),
        ("message_store/two_identities.bin".to_owned(), two),
        ("message_store/padded.bin".to_owned(), padded),
    ]
}

fn transfer_seeds() -> Vec<(String, Vec<u8>)> {
    let record = |transfer: u8, direction, state, flags: u8| TransferRecord {
        transfer: [transfer; 16],
        identity: IdentityId::from_bytes([0x01; 16]).unwrap(),
        contact: ContactId::from_bytes([0x02; 16]).unwrap(),
        direction,
        state,
        flags: Flags::from_bits(flags).unwrap(),
        reason: None,
        size: 200_000,
        name: Filename::new("report.pdf").unwrap(),
        digest: [0; 32],
        blob: None,
        created: 1_791_700_000,
        deadline: 1_792_304_800,
    };
    // An offer waiting, read by the peer; an offer to decide; a transfer
    // being received; a file received and saved; a cancellation the peer
    // has yet to read.
    let mut waiting = record(1, Direction::Outgoing, State::Waiting, Flags::OFFER_READ);
    waiting.digest = [0x09; 32];
    waiting.blob = BlobId::from_bytes([0x31; 16]);
    let offered = record(2, Direction::Incoming, State::Offered, 0);
    let mut accepted = record(3, Direction::Incoming, State::Accepted, Flags::UNREAD);
    accepted.blob = BlobId::from_bytes([0x32; 16]);
    let mut saved = record(4, Direction::Incoming, State::Complete, Flags::SAVED);
    saved.digest = [0x0A; 32];
    let mut cancelled = record(5, Direction::Outgoing, State::Cancelled, Flags::UNREAD);
    cancelled.digest = [0x0B; 32];
    cancelled.reason = Some(Reason::ByUs);
    let encode = |records| TransferRecords { records }.encode().unwrap().to_vec();
    let empty = encode(Vec::new());
    let five = encode(vec![waiting, offered, accepted, saved, cancelled]);
    let padded = [five.as_slice(), &[0; 64]].concat();
    vec![
        ("transfer_store/empty.bin".to_owned(), empty),
        ("transfer_store/five_records.bin".to_owned(), five),
        ("transfer_store/padded.bin".to_owned(), padded),
    ]
}

fn seed_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

#[test]
fn committed_seeds_are_current() {
    let root = seed_root();
    let write = std::env::var_os("MONOLITH_WRITE_FUZZ_SEEDS").is_some();
    let mut expected = seeds();
    let vault_seeds = expected.len();
    expected.extend(message_seeds());
    let message_seeds = expected.len() - vault_seeds;
    expected.extend(transfer_seeds());
    for (path, content) in &expected {
        let file = root.join(path);
        if write {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, content).unwrap();
        }
        let on_disk =
            fs::read(&file).unwrap_or_else(|error| panic!("seed {path} cannot be read: {error}"));
        assert!(on_disk == *content, "seed {path} is out of date");
    }
    let on_disk = fs::read_dir(root.join("vault_payload")).unwrap().count();
    assert_eq!(on_disk, vault_seeds, "stray or missing files in fuzz/seeds");
    let on_disk = fs::read_dir(root.join("message_store")).unwrap().count();
    assert_eq!(
        on_disk, message_seeds,
        "stray or missing files in fuzz/seeds"
    );
    let on_disk = fs::read_dir(root.join("transfer_store")).unwrap().count();
    assert_eq!(
        on_disk,
        expected.len() - vault_seeds - message_seeds,
        "stray or missing files in fuzz/seeds"
    );
}

#[test]
fn the_seeds_decode() {
    for (path, content) in seeds() {
        assert!(Contents::decode(&content).is_ok(), "{path}");
    }
    for (path, content) in message_seeds() {
        assert!(MessageContents::decode(&content).is_ok(), "{path}");
    }
    for (path, content) in transfer_seeds() {
        assert!(TransferRecords::decode(&content).is_ok(), "{path}");
    }
}
