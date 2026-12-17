//! Seed inputs for the Protocol v1 fuzz targets in `fuzz/`.
//!
//! A fuzzer cannot produce a composite signature, a sealed fetch answer or
//! a handshake message by chance. The seeds give each target the genuine
//! values of `docs/vectors/protocol-v1.txt` and `handshake-v1.txt` in the
//! input layout the target describes at its top. They are built here and
//! committed under `fuzz/seeds/<target>/`.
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

const TARGETS: [&str; 8] = [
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
        add(
            &format!("v1_card/binary_{name}.bin"),
            with_mode(0, &p(section, key)),
        );
        let text = value(PROTOCOL, section, &format!("{key}_text"));
        add(
            &format!("v1_card/text_{name}.bin"),
            with_mode(1, text.as_bytes()),
        );
    }

    add("v1_credential/responder.bin", p("responder", "credential"));
    add("v1_credential/initiator.bin", p("initiator", "credential"));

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
