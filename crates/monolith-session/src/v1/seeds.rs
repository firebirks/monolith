//! Seed inputs for the Protocol v1 fuzz targets in `fuzz/`.
//!
//! A fuzzer cannot produce a composite signature, a sealed fetch answer or
//! a handshake message by chance. The seeds give each target the genuine
//! values of `docs/vectors/protocol-v1.txt` and `handshake-v1.txt` in the
//! input layout the target describes at its top. The seeds of
//! `session_frames` are lists of operations on two connected sessions, one
//! for each way a stream can go. They are built here and committed under
//! `fuzz/seeds/<target>/`.
//!
//! The test fails if a committed seed is not what this file produces. To
//! write the seeds again:
//!
//!     MONOLITH_WRITE_FUZZ_SEEDS=1 cargo test -p monolith-session v1::seeds

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const PROTOCOL: &str = include_str!("../../../../docs/vectors/protocol-v1.txt");
const HANDSHAKE: &str = include_str!("../../../../docs/vectors/handshake-v1.txt");

const TARGETS: [&str; 9] = [
    "session_frames",
    "v1_card",
    "v1_credential",
    "v1_fetch",
    "v1_handshake_initiator",
    "v1_handshake_responder",
    "v1_key_event",
    "v1_kit",
    "v1_log_page",
];

fn value(file: &'static str, section: &str, key: &str) -> &'static str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in file.lines() {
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

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn p(section: &str, key: &str) -> Vec<u8> {
    unhex(value(PROTOCOL, section, key))
}

fn h(key: &str) -> Vec<u8> {
    unhex(value(HANDSHAKE, "Monolith Protocol v1", key))
}

fn with_mode(mode: u8, rest: &[u8]) -> Vec<u8> {
    let mut out = vec![mode];
    out.extend_from_slice(rest);
    out
}

/// A selector, then numbers of 8 bytes.
fn numbers(selector: u8, numbers: &[u64]) -> Vec<u8> {
    let mut out = vec![selector];
    for number in numbers {
        out.extend_from_slice(&number.to_be_bytes());
    }
    out
}

/// The odd mode of the damage targets: position, value.
fn damage(position: u16, value: u8) -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(&position.to_be_bytes());
    out.push(value);
    out
}

fn seeds() -> Vec<(String, Vec<u8>)> {
    let mut seeds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |path: &str, content: Vec<u8>| seeds.push((path.to_owned(), content));

    add(
        "v1_key_event/responder_inception.bin",
        p("responder", "inception"),
    );
    add(
        "v1_key_event/responder_rotation.bin",
        p("responder", "rotation"),
    );
    add(
        "v1_key_event/responder_abandonment.bin",
        p("responder", "abandonment"),
    );
    add(
        "v1_key_event/initiator_inception.bin",
        p("initiator", "inception"),
    );

    // Recipes of events that the target builds and signs: the state, the
    // kind, the identity, the sequence number, the previous digest, the
    // authority keys, the rotation keys, the commitment, the signer and the
    // context. Keys count from 0 as signer and from 1 elsewhere, where 0 is
    // none: authority 0, authority 1, kit 0 and kit 1 are 0, 5, 10 and 15.
    for (name, recipe) in [
        ("built_inception", [0, 0, 0, 0, 0, 1, 0, 11, 0, 0]),
        ("built_inception_to_nothing", [0, 0, 0, 0, 0, 1, 0, 0, 0, 0]),
        ("built_rotation", [1, 1, 1, 1, 1, 6, 11, 16, 10, 0]),
        (
            "built_rotation_by_authority",
            [1, 1, 1, 1, 1, 6, 11, 16, 0, 0],
        ),
        (
            "built_rotation_one_component",
            [1, 1, 1, 1, 1, 2, 11, 16, 10, 0],
        ),
        (
            "built_rotation_other_context",
            [1, 1, 1, 1, 1, 6, 11, 16, 10, 1],
        ),
        ("built_abandonment", [2, 1, 1, 2, 2, 0, 16, 0, 15, 0]),
        (
            "built_after_the_abandonment",
            [3, 1, 1, 3, 3, 0, 16, 0, 15, 0],
        ),
    ] {
        add(&format!("v1_key_event/{name}.bin"), recipe.to_vec());
    }

    for (name, place, from, section, key) in [
        ("responder_page0", 0, 0, "responder", "page0"),
        ("responder_page1", 0, 1, "responder", "page1"),
        ("initiator_page0", 1, 0, "initiator", "page0"),
    ] {
        let mut page = numbers(place, &[from, 0]);
        page.extend(with_mode(0, &p(section, key)));
        add(&format!("v1_log_page/{name}.bin"), page);
    }
    // The shapes of section 17.1, as place, from, count, then the count,
    // the first sequence number and the number of events of the page.
    for (name, place, from, count, page, n) in [
        ("shape_at", 0, 5, 0, [20, 5], 8),
        ("shape_at_past_the_head", 0, 30, 0, [20, 19], 1),
        ("shape_at_short", 0, 5, 0, [20, 5], 7),
        ("shape_initiator_first", 1, 0, 0, [80, 16], 8),
        ("shape_initiator_next", 2, 72, 80, [80, 72], 8),
        ("shape_initiator_other_count", 2, 24, 80, [81, 24], 8),
        ("shape_update", 3, 0, 0, [30, 23], 7),
    ] {
        let mut input = numbers(place, &[from, count]);
        input.extend(numbers(1, &page));
        input.push(n);
        add(&format!("v1_log_page/{name}.bin"), input);
    }

    add("v1_kit/qr_kit0.bin", with_mode(0, &p("responder", "kit0")));
    add("v1_kit/qr_kit1.bin", with_mode(0, &p("responder", "kit1")));
    let kit1 = p("responder", "kit1");
    add("v1_kit/qr_without_check.bin", with_mode(2, &kit1[..105]));
    add(
        "v1_kit/secret.bin",
        with_mode(3, &p("responder", "kit1_secret")),
    );
    for kit in ["kit0_text", "kit1_text"] {
        let text = value(PROTOCOL, "responder", kit);
        add(
            &format!("v1_kit/typed_{kit}.bin"),
            with_mode(1, text.as_bytes()),
        );
    }

    for (name, section, key) in [
        ("responder", "responder", "card"),
        ("responder_capability", "responder", "card_capability"),
        ("initiator", "initiator", "card"),
    ] {
        let card = p(section, key);
        add(&format!("v1_card/binary_{name}.bin"), with_mode(0, &card));
        add(
            &format!("v1_card/body_{name}.bin"),
            with_mode(2, &card[..card.len() - 4]),
        );
        let text = value(PROTOCOL, section, &format!("{key}_text"));
        add(
            &format!("v1_card/text_{name}.bin"),
            with_mode(1, text.as_bytes()),
        );
    }

    // One byte of the responder's card, for each rule after the check bytes.
    let card = p("responder", "card");
    for (name, offset, byte) in [
        ("flags", 140, 1),
        ("epoch_zero", 105, 0),
        ("endpoint", 108, card[108] ^ 1),
    ] {
        let mut body = card[..card.len() - 4].to_vec();
        assert_ne!(body[offset], byte);
        body[offset] = byte;
        add(&format!("v1_card/body_{name}.bin"), with_mode(2, &body));
    }

    add("v1_credential/responder.bin", p("responder", "credential"));
    add("v1_credential/initiator.bin", p("initiator", "credential"));
    // Recipes of credentials: the events of the log, the identity, the key
    // state, the epoch, the X25519 key, the ML-KEM key, the endpoint, the
    // signer and the context.
    for (name, recipe) in [
        ("built", [1, 0, 1, 1, 0, 0, 4, 5, 0]),
        ("built_by_old_authority", [1, 0, 1, 1, 0, 0, 4, 0, 0]),
        ("built_under_old_state", [1, 0, 0, 1, 0, 0, 4, 5, 0]),
        ("built_after_the_end", [2, 0, 2, 1, 0, 0, 4, 5, 0]),
        ("built_endpoint_is_authority", [1, 0, 1, 1, 0, 0, 1, 5, 0]),
        ("built_x25519_is_authority", [1, 0, 1, 1, 5, 0, 4, 5, 0]),
        ("built_x25519_is_endpoint", [1, 0, 1, 1, 8, 0, 4, 5, 0]),
    ] {
        add(&format!("v1_credential/{name}.bin"), recipe.to_vec());
    }

    add("v1_fetch/request.bin", with_mode(0, &p("fetch", "request")));
    add("v1_fetch/answer.bin", with_mode(1, &p("fetch", "answer")));
    let mut undamaged = damage(0, 0);
    undamaged[0] = 2;
    add("v1_fetch/answer_undamaged.bin", undamaged);
    let mut tag = damage(19, 0x01);
    tag[0] = 2;
    add("v1_fetch/answer_damaged.bin", tag);
    for (name, asked, n) in [
        ("shape_full", [0, 20, 0], 8),
        ("shape_at_the_head", [19, 20, 19], 1),
        ("shape_short", [0, 20, 0], 1),
    ] {
        let mut input = numbers(3, &asked);
        input.push(n);
        add(&format!("v1_fetch/{name}.bin"), input);
    }

    let mut responder_stream = h("message1");
    responder_stream.extend(h("message3"));
    responder_stream.extend_from_slice(&h("first_frame_of_initiator")[2..]);
    add(
        "v1_handshake_responder/stream.bin",
        with_mode(0, &responder_stream),
    );
    add("v1_handshake_responder/undamaged.bin", damage(0, 0));
    add(
        "v1_handshake_responder/damaged_message1.bin",
        damage(1570, 0x40),
    );
    add(
        "v1_handshake_responder/damaged_message3.bin",
        damage(5000, 0x01),
    );
    add(
        "v1_handshake_responder/damaged_first_frame.bin",
        damage(12000, 0x01),
    );
    add(
        "v1_handshake_responder/payload_initiator.bin",
        with_mode(2, &p("initiator", "message3_payload")),
    );
    let mut own = p("responder", "card");
    own.extend(p("responder", "credential"));
    add(
        "v1_handshake_responder/payload_responder.bin",
        with_mode(2, &own),
    );

    let mut initiator_stream = h("message2");
    initiator_stream.extend(h("message4"));
    add(
        "v1_handshake_initiator/stream.bin",
        with_mode(0, &initiator_stream),
    );
    add("v1_handshake_initiator/undamaged.bin", damage(0, 0));
    add(
        "v1_handshake_initiator/damaged_message2.bin",
        damage(100, 0x01),
    );
    add(
        "v1_handshake_initiator/damaged_message4.bin",
        damage(3500, 0x01),
    );

    // session_frames: piece selector, then operations. See the target for
    // the codes.
    for (name, input) in [
        // Alice sends, Bob receives, Bob sends a longer one, Alice
        // receives, two more from Alice in order.
        ("exchange", vec![3, 0, 5, 2, 1, 200, 3, 0, 90, 0, 1, 2, 2]),
        // A frame to Bob is changed; the next one is not delivered either.
        ("tampered", vec![0, 0, 5, 4, 0, 100, 7, 0, 3, 2]),
        // The length prefix of a frame is changed.
        ("tampered_length", vec![0, 0, 5, 4, 0, 0, 12, 0, 3, 2]),
        // The first of two frames is dropped.
        ("dropped", vec![1, 0, 1, 0, 2, 6, 2]),
        // A frame arrives twice.
        ("repeated", vec![1, 0, 1, 8, 0, 2, 2]),
        // Four bytes that look like the start of a frame, then a real one.
        ("injected", vec![1, 10, 4, 0x04, 0x10, 0xAA, 0xBB, 0, 1, 2]),
        // Alice closes; frames that cross the Close are dropped.
        ("closed", vec![2, 0, 1, 12, 2, 2, 1, 5, 3, 13]),
        // Both close at the same time.
        ("crossing_close", vec![2, 12, 13, 2, 3]),
        // At 24 hours Alice cannot send any more. Her Close still goes
        // out and arrives.
        ("expired_send", vec![1, 14, 24, 0, 5, 12, 2]),
        // A message sent in time and a Close sent at the age limit arrive
        // one second before the grace ends.
        (
            "close_within_grace",
            vec![1, 0, 1, 14, 24, 12, 15, 119, 2, 2],
        ),
        // A frame arrives when the grace has ended: a violation, without
        // any interference. Bob's session is over.
        (
            "expired_receive",
            vec![1, 0, 1, 14, 24, 15, 120, 2, 1, 1, 3, 13],
        ),
        // Alice blocks Bob; Bob sees a Close like any other.
        ("blocked", vec![2, 0, 1, 16, 2, 2, 1, 5, 3, 17]),
        // Alice removes the contact while a frame from Bob is on its way.
        ("removed", vec![2, 1, 3, 18, 2, 3, 19]),
        // Alice's stream is gone: what was on its way to her is dropped,
        // what she sent before still arrives.
        ("stream_closed", vec![2, 0, 1, 1, 1, 20, 3, 2, 0, 1, 21]),
        // Bob withdraws the session while a message from Alice is on its
        // way; it is not delivered, and Alice sees an ordinary Close.
        ("withdrawn", vec![2, 0, 1, 23, 2, 3, 0, 1, 2]),
        // The first five bytes of a frame reach Bob, then a minute passes:
        // the frame did not complete in time and his session ends
        // silently; the rest is not taken.
        ("partial_frame_expired", vec![1, 0, 1, 26, 4, 15, 61, 25, 2]),
        // Bob hears nothing complete for the idle limit.
        ("idle_expired", vec![1, 0, 1, 2, 25, 3]),
    ] {
        add(&format!("session_frames/{name}.bin"), input);
    }

    seeds
}

fn seed_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds")
}

#[test]
fn committed_v1_seeds_are_current() {
    let root = seed_root();
    let write = std::env::var_os("MONOLITH_WRITE_FUZZ_SEEDS").is_some();
    let expected = seeds();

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

    let named: BTreeSet<&str> = expected
        .iter()
        .map(|(path, _)| path.split('/').next().unwrap())
        .collect();
    assert_eq!(named, BTreeSet::from(TARGETS));
    let on_disk: usize = TARGETS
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
fn frame_seeds_are_complete_operation_lists() {
    // Every operation in a seed has all of its arguments, so no seed ends
    // in the middle of one, and every operation of the target appears in
    // some seed.
    let mut seen = BTreeSet::new();
    for (path, content) in seeds() {
        if !path.starts_with("session_frames/") {
            continue;
        }
        let mut rest = &content[1..];
        let mut operations = 0;
        while let Some((operation, tail)) = rest.split_first() {
            let kind = (operation % 28) / 2;
            let arguments = match kind {
                0 | 7 | 13 => 1,
                2 => 3,
                5 => 1 + usize::from(tail[0]),
                _ => 0,
            };
            assert!(tail.len() >= arguments, "{path} is cut short");
            rest = &tail[arguments..];
            operations += 1;
            seen.insert(kind);
        }
        assert!(operations >= 3, "{path}");
    }
    assert_eq!(seen, (0..14).collect::<BTreeSet<u8>>());
}
