//! Seed inputs for the fuzz targets in `fuzz/`.
//!
//! A fuzzer that starts from nothing spends its time in the paths that
//! reject: it cannot produce a padded frame, a page of a log or a credential
//! by chance. The seeds are valid inputs for each target, built here from
//! fixed values and from the genuine values of
//! `docs/vectors/protocol-v1.txt`, and committed under
//! `fuzz/seeds/<target>/`.
//!
//! The test fails if a committed seed is not what the current code
//! produces, which happens when a format or the input layout of a target
//! changes. To write the seeds again:
//!
//!     MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-protocol --test fuzz_seeds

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

use monolith_identity::base32;
use monolith_identity::v1::{Identity, KeyEvent, KeyLog};
use monolith_protocol::body::{FileChunk, MessageId, TransferId};
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::text::{ChatText, DisplayName, Filename, IntroductionText, ProfileText};
use monolith_protocol::v1::body::{ContactRequest, EndpointUpdate, Message};
use monolith_protocol::v1::frame::{
    Expected, FrameParams, OuterDecoder, decode_plaintext, encode_outer, encode_plaintext,
};
use monolith_protocol::v1::{Card, Credential, LogPage, MessageType, PagePlace, SessionState};

const PARAMS: FrameParams = FrameParams::PROVISIONAL;

const PROTOCOL: &str = include_str!("../../../docs/vectors/protocol-v1.txt");

/// Session states in the order the `frame_plaintext` target selects them.
const STATES: [SessionState; 9] = [
    SessionState::Connecting,
    SessionState::Fetch,
    SessionState::CryptoHandshake,
    SessionState::LogExchange,
    SessionState::IdentityAuth,
    SessionState::AuthenticatedUnknown,
    SessionState::AuthenticatedContact,
    SessionState::Closing,
    SessionState::Closed,
];

fn value(section: &str, key: &str) -> &'static str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in PROTOCOL.lines() {
        if line.starts_with('[') {
            in_section = line == header;
        } else if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k == key {
                    return v;
                }
            }
        }
    }
    panic!("{section}.{key} not in the vectors");
}

fn p(section: &str, key: &str) -> Vec<u8> {
    let text = value(section, key);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// The responder's log: its inception and its rotation.
fn responder_log() -> KeyLog {
    let identity = Identity::from_bytes(p("responder", "identity").try_into().unwrap());
    let events = ["inception", "rotation"]
        .map(|key| KeyEvent::decode(&p("responder", key)).unwrap())
        .to_vec();
    KeyLog::new(&identity, events).unwrap()
}

/// The page of a log that is due at the sequence number 0.
const DUE: Option<PagePlace> = Some(PagePlace::At(0));

/// One message of every type, in the order of `MessageType::ALL`. The card,
/// the credential and the page are the responder's.
fn messages() -> Vec<Message> {
    let transfer = TransferId::from_bytes([0x33; 16]);
    let id = MessageId::from_bytes([0x44; 16]);
    let log = responder_log();
    let credential = Credential::decode(&p("responder", "credential")).unwrap();
    let all = vec![
        Message::Close,
        Message::Ping([1; 8]),
        Message::Pong([1; 8]),
        Message::ContactRequest(Box::new(ContactRequest {
            card: Card::decode(&p("responder", "card")).unwrap(),
            invitation: Some(InvitationCapability::from_bytes([5; 16])),
            display_name: DisplayName::new("Alice").unwrap(),
            introduction: IntroductionText::new("We met at the conference.").unwrap(),
        })),
        Message::ContactAccept,
        Message::ChatMessage {
            id,
            text: ChatText::new("hello\nworld").unwrap(),
        },
        Message::MessageAck(id),
        Message::Profile {
            display_name: DisplayName::new("Alice").unwrap(),
            profile_text: ProfileText::new("away until Monday").unwrap(),
        },
        Message::EndpointUpdate(Box::new(EndpointUpdate::new(&log, &credential).unwrap())),
        Message::LogRequest(0),
        Message::LogPage(Box::new(
            LogPage::of_log(log.events(), PagePlace::At(0)).unwrap(),
        )),
        Message::FileOffer {
            transfer,
            size: 12_345,
            filename: Filename::new("notes.txt").unwrap(),
        },
        Message::FileAccept {
            transfer,
            offset: 0,
        },
        Message::FileReject(transfer),
        Message::FileChunk(FileChunk::new(transfer, vec![0xAB; 100]).unwrap()),
        Message::FileComplete {
            transfer,
            digest: [0x55; 32],
        },
        Message::FileAbort(transfer),
    ];
    let types: Vec<MessageType> = all.iter().map(Message::message_type).collect();
    assert_eq!(types, MessageType::ALL);
    all
}

/// `ChatMessage` becomes `chat_message`.
fn snake_case(message_type: MessageType) -> String {
    let mut name = String::new();
    for character in format!("{message_type:?}").chars() {
        if character.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(character.to_ascii_lowercase());
    }
    name
}

/// What the `frame_plaintext` target expects for a state selector: the
/// state, modulo the number of states, and a page due at 0 if the selector
/// divided by that number is odd.
fn expected(selector: u8) -> Expected {
    let state = STATES[usize::from(selector) % STATES.len()];
    let due = (usize::from(selector) / STATES.len()) % 2 == 1;
    Expected::new(state, if due { DUE } else { None })
}

/// The first state selector in which the frame of `message` arrives and
/// decodes.
fn legal_selector(message: &Message) -> u8 {
    let body = message.encode_body().unwrap();
    let plaintext = encode_plaintext(&PARAMS, message.message_type(), &body).unwrap();
    (0..u8::try_from(2 * STATES.len()).unwrap())
        .find(|selector| {
            let expected = expected(*selector);
            decode_plaintext(&PARAMS, expected, &plaintext).is_ok_and(|(message_type, body)| {
                Message::decode(message_type, body, expected.page()).is_ok()
            })
        })
        .unwrap()
}

/// The input of the `message_body` target for `message` of the type at
/// `selector`: a LogPage carries the sequence number at which it is due.
fn message_body_input(selector: u8, message: &Message) -> Vec<u8> {
    let mut input = vec![selector];
    if message.message_type() == MessageType::LogPage {
        input.extend_from_slice(&0_u64.to_be_bytes());
    }
    input.extend_from_slice(&message.encode_body().unwrap());
    input
}

/// Every seed: path below `fuzz/seeds`, and content.
fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |path: &str, content: Vec<u8>| seeds.push((path.to_owned(), content));

    // base32 takes its input as it is.
    add(
        "base32/card.txt",
        base32::encode(&p("responder", "card")).into_bytes(),
    );
    add("base32/short_lower.txt", b"mfrgg".to_vec());

    // message_body: type selector, for a LogPage the sequence number it is
    // due at, body.
    // frame_plaintext, odd mode: state, mode, type selector, damage
    // position (2), damage value, body.
    for (index, message) in messages().iter().enumerate() {
        let selector = u8::try_from(index).unwrap();
        let name = snake_case(message.message_type());
        add(
            &format!("message_body/{index:02}_{name}.bin"),
            message_body_input(selector, message),
        );

        let mut input = vec![legal_selector(message), 1, selector, 0, 0, 0];
        input.extend_from_slice(&message.encode_body().unwrap());
        add(&format!("frame_plaintext/{index:02}_{name}.bin"), input);
    }

    // frame_plaintext, even mode: state, mode, plaintext.
    let ping = encode_plaintext(&PARAMS, MessageType::Ping, &[1; 8]).unwrap();
    let mut input = vec![6, 0];
    input.extend_from_slice(&ping);
    add("frame_plaintext/raw_ping.bin", input);

    // frame_stream, even mode: state, piece size, mode, stream.
    let mut input = vec![0, 62, 0];
    for blocks in [1, 2] {
        let payload = vec![0x5A; blocks * PARAMS.padding_block() + PARAMS.overhead()];
        input.extend_from_slice(&encode_outer(&PARAMS, &payload).unwrap());
    }
    add("frame_stream/raw_two_frames.bin", input);

    // frame_stream, odd mode: state, piece size, mode, damage position (2),
    // damage value, records of 48 bytes. The first record is a chat message
    // whose body is exactly 47 bytes, the second a Ping.
    let chat = Message::ChatMessage {
        id: MessageId::from_bytes([0x44; 16]),
        text: ChatText::new(&"a".repeat(29)).unwrap(),
    }
    .encode_body()
    .unwrap();
    assert_eq!(chat.len(), 47);
    let mut input = vec![0, 6, 1, 0, 0, 0, 5];
    input.extend_from_slice(&chat);
    input.push(1);
    input.extend_from_slice(&[1; 8]);
    add("frame_stream/records_chat_ping.bin", input);
    add("frame_stream/records_accept.bin", vec![1, 0, 1, 0, 0, 0, 4]);

    // text_fields takes its input as it is.
    for (name, text) in [
        ("chat", "hello\nworld\tindented"),
        ("display_name", "Jos\u{e9} Mar\u{ed}a"),
        ("filename", "report.tar.gz"),
        ("device_name", "con .tar.gz"),
        ("device_port", "LPT\u{b9}.txt"),
        ("reserved_characters", "a<b>c:d|e?f*g\"h"),
        ("bidi_override", "photo\u{202e}gpj.exe"),
        ("hangul_filler", "a\u{3164}b"),
        ("not_nfc", "Jose\u{301}"),
        ("dots", ". ."),
    ] {
        add(&format!("text_fields/{name}.txt"), text.as_bytes().to_vec());
    }

    // session_sequence: progress (4 is authenticated, plus 5 if the local
    // side opened the session), standing, events. In an event, values 0 to
    // 16 of the low six bits are the message types and 17 to 21 are close,
    // block, remove, stream closed and a LogRequest sent. The two high bits
    // select the credential inside the message: 0x40 a later credential of
    // the peer, 0x80 a credential of another identity, 0xc0 a credential of
    // the peer with other transport keys.
    for (name, input) in [
        ("contact_confirmed", vec![4, 4, 4, 5, 8, 1, 0]),
        ("stranger_request", vec![4, 0, 3, 5]),
        ("stranger_accept", vec![4, 0, 4]),
        ("requested_accepts", vec![4, 3, 4, 5, 7]),
        ("crossing_requests", vec![4, 3, 3, 4, 5]),
        ("foreign_request", vec![4, 3, 0x83]),
        ("foreign_update", vec![4, 4, 4, 0x88]),
        ("later_credential_request", vec![4, 3, 0x43]),
        ("later_credential_request_outbound", vec![9, 3, 0x43, 4]),
        ("later_credential_update", vec![4, 4, 4, 0x48, 5]),
        ("rekeyed_request_outbound", vec![9, 3, 0xc3]),
        ("rekeyed_update", vec![4, 4, 4, 0xc8, 5]),
        ("stale_credential_request", vec![4, 5, 3, 5]),
        ("pending_successor_request", vec![4, 6, 3, 5]),
        ("log_request_answered", vec![4, 4, 4, 9, 5]),
        ("log_page_asked", vec![4, 4, 4, 21, 10, 5]),
        ("log_page_unasked", vec![4, 4, 4, 10]),
        ("blocked_while_open", vec![4, 4, 4, 5, 18, 5]),
        ("removed_while_open", vec![4, 4, 4, 19, 4]),
        ("local_close", vec![4, 4, 4, 17, 5, 20]),
        ("before_authentication", vec![3, 4, 5]),
        ("before_the_handshake", vec![1, 0, 0]),
    ] {
        add(&format!("session_sequence/{name}.bin"), input);
    }

    // credential_sequence: events of three bytes, see the target. A
    // rotation through the active keys, a pending successor confirmed, a
    // pending successor and an import for an accepted contact, the retired
    // keys under a higher epoch, an endpoint change, an import for a
    // requested contact, an announcement on a session of other keys, and
    // two fetches.
    for (name, input) in [
        ("rotation", vec![1, 1, 1, 0, 1, 1]),
        ("pending_confirmed", vec![0, 2, 2, 2, 2, 2]),
        ("pending_then_imported", vec![0, 3, 255, 4, 1, 1, 2, 1, 1]),
        ("retired_keys_return", vec![1, 1, 1, 0, 1, 1, 0, 0, 7]),
        ("endpoint_change", vec![0, 4, 1, 0, 0, 0]),
        ("imported_for_requested", vec![5, 1, 2, 0, 0, 0]),
        ("no_continuity", vec![13, 2, 2, 0, 2, 2]),
        ("fetched", vec![3, 0, 1, 3, 1, 2, 2, 1, 2]),
    ] {
        add(&format!("credential_sequence/{name}.bin"), input);
    }

    seeds
}

fn seed_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

#[test]
fn committed_seeds_are_current() {
    let root = seed_root();
    let write = std::env::var_os("MONOLITH_WRITE_FUZZ_SEEDS").is_some();
    let expected = seeds();

    if write {
        // A seed renamed or no longer made leaves nothing behind.
        let targets: std::collections::BTreeSet<&str> = expected
            .iter()
            .map(|(path, _)| path.split('/').next().unwrap())
            .collect();
        for target in targets {
            let _ = fs::remove_dir_all(root.join(target));
        }
    }
    for (path, content) in &expected {
        let file = root.join(path);
        if write {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, content).unwrap();
        }
        let on_disk =
            fs::read(&file).unwrap_or_else(|error| panic!("seed {path} cannot be read: {error}"));
        assert!(
            on_disk == *content,
            "seed {path} is out of date; see the top of this file"
        );
    }

    // Nothing else lives in the seed directories of these targets. The
    // seeds of the other targets belong to the crates that check their own
    // directories.
    let targets: std::collections::BTreeSet<&str> = expected
        .iter()
        .map(|(path, _)| path.split('/').next().unwrap())
        .collect();
    let on_disk: usize = targets
        .iter()
        .map(|target| fs::read_dir(root.join(target)).unwrap().count())
        .sum();
    assert_eq!(
        on_disk,
        expected.len(),
        "stray or missing files in fuzz/seeds"
    );
}

#[test]
fn seeds_are_accepted_by_what_they_are_meant_for() {
    // A seed that the decoder rejects would not get the fuzzer anywhere.
    let all = seeds();
    let find = |prefix: &str| -> Vec<&(String, Vec<u8>)> {
        all.iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .collect()
    };

    for (path, content) in find("base32/") {
        let text = core::str::from_utf8(content).unwrap();
        assert!(base32::decode(text, 256).is_ok(), "{path}");
    }

    let message_bodies = find("message_body/");
    assert_eq!(message_bodies.len(), MessageType::ALL.len());
    for (path, content) in message_bodies {
        let message_type = MessageType::ALL[usize::from(content[0])];
        let (page, body) = if message_type == MessageType::LogPage {
            let (from, body) = content[1..].split_first_chunk::<8>().unwrap();
            (Some(PagePlace::At(u64::from_be_bytes(*from))), body)
        } else {
            (None, &content[1..])
        };
        assert!(Message::decode(message_type, body, page).is_ok(), "{path}");
    }

    for (path, content) in find("frame_plaintext/") {
        let expected = expected(content[0]);
        let plaintext = if content[1] % 2 == 0 {
            content[2..].to_vec()
        } else {
            assert_eq!(&content[3..6], &[0, 0, 0], "{path} is damaged");
            let message_type = MessageType::ALL[usize::from(content[2])];
            encode_plaintext(&PARAMS, message_type, &content[6..]).unwrap()
        };
        let (message_type, body) = decode_plaintext(&PARAMS, expected, &plaintext)
            .unwrap_or_else(|error| panic!("{path}: {error:?}"));
        assert!(
            Message::decode(message_type, body, expected.page()).is_ok(),
            "{path}"
        );
    }

    // frame_stream: the stream, built as the target builds it, comes apart
    // into frames that hold valid messages.
    for (path, content) in find("frame_stream/") {
        let state = if content[0] % 2 == 0 {
            SessionState::AuthenticatedContact
        } else {
            SessionState::AuthenticatedUnknown
        };
        let (stream, expected) = if content[2] % 2 == 0 {
            (content[3..].to_vec(), None)
        } else {
            assert_eq!(&content[3..6], &[0, 0, 0], "{path} is damaged");
            let mut stream = Vec::new();
            let mut count = 0;
            for record in content[6..].chunks(48) {
                let message_type = MessageType::ALL[usize::from(record[0])];
                let mut payload = encode_plaintext(&PARAMS, message_type, &record[1..]).unwrap();
                payload.resize(payload.len() + PARAMS.overhead(), 0);
                stream.extend_from_slice(&encode_outer(&PARAMS, &payload).unwrap());
                count += 1;
            }
            (stream, Some(count))
        };

        let mut decoder = OuterDecoder::new(PARAMS);
        let mut rest = &stream[..];
        let mut frames = 0;
        while !rest.is_empty() {
            let (used, frame) = decoder
                .feed(rest, state)
                .unwrap_or_else(|error| panic!("{path}: {error:?}"));
            rest = &rest[used..];
            if let Some(payload) = frame {
                frames += 1;
                if expected.is_some() {
                    let plaintext = &payload[..payload.len() - PARAMS.overhead()];
                    let (message_type, body) = decode_plaintext(&PARAMS, state, plaintext)
                        .unwrap_or_else(|error| panic!("{path}: {error:?}"));
                    assert!(Message::decode(message_type, body, None).is_ok(), "{path}");
                }
            }
        }
        assert!(frames > 0, "{path}");
        assert_eq!(decoder.buffered(), 0, "{path} ends inside a frame");
        if let Some(expected) = expected {
            assert_eq!(frames, expected, "{path}");
        }
    }

    // session_sequence seeds are selectors, not encodings: every byte
    // string is a valid input. They are checked for their shape only.
    for (path, content) in find("session_sequence/") {
        assert!(content.len() >= 3, "{path} has no event");
        assert!(content[0] < 10 && content[1] <= 6, "{path}");
    }
    // credential_sequence seeds are whole events of three bytes.
    for (path, content) in find("credential_sequence/") {
        assert!(!content.is_empty() && content.len() % 3 == 0, "{path}");
    }
}
