//! Properties of the source that types alone do not hold, checked by
//! reading the code of every crate outside its tests.
//!
//! - S51: message 3 leaves the process only through `link::dial`, after
//!   an admission by the contact store. The session crate makes message 3
//!   only in `OutboundPeer::admit`; the only production code that names an
//!   outbound peer is the session crate, the contact store and the
//!   identity context that passes it on. `link::dial` sees only the
//!   admission the store returns, and writes the message 3 of a granted
//!   one, once.
//! - S46: no crate holds state in a static item or a thread-local.
//! - What `LocalIdentity::apply` applies is what a link received, bound
//!   to the session it arrived on: no caller makes one or changes it.
//! - S53, S54: a message becomes delivered only in
//!   `MessageState::acknowledge`, which only `LocalIdentity::acknowledged`
//!   calls, for a MessageAck a link received; the runtime sends a
//!   MessageAck only for what `LocalIdentity::take_in` returned once it
//!   was durable.
//! - S17: no program can be built with the configuration of the fuzz
//!   targets, and nothing but the fuzz project lifts the guard of the
//!   session crate (`tests/fuzzing-refused.sh` makes the builds).
//! - P5-12: `monolith-runtime`, the boundary of a front end, hands out
//!   plain values and nothing that holds an identity's authority.
//! - ADR 0016: the Noise library of the classical session, `snow`, is in
//!   no build of the workspace or of the fuzz targets; the vectors made
//!   with it stay, as data.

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

/// The modules the file that declares the modules of `dir` (its `lib.rs`,
/// `main.rs` or `mod.rs`, or the file of the same name beside it) declares
/// for tests only: `#[cfg(test)]`, then `mod name;` on the next line.
fn test_modules(dir: &Path) -> Vec<String> {
    let declaring = ["lib.rs", "main.rs", "mod.rs"]
        .iter()
        .find_map(|name| fs::read_to_string(dir.join(name)).ok())
        .or_else(|| fs::read_to_string(dir.with_extension("rs")).ok())
        .unwrap_or_default();
    let lines: Vec<&str> = declaring.lines().map(str::trim).collect();
    lines
        .windows(2)
        .filter(|pair| pair[0] == "#[cfg(test)]")
        .filter_map(|pair| pair[1].strip_prefix("mod ")?.strip_suffix(';'))
        .map(str::to_owned)
        .collect()
}

/// Every source file of the crates, with the production part of its text:
/// what comes before its first `#[cfg(test)]`, which in this workspace
/// opens the test module at the end of a file or declares a test-only
/// module. The files of a module declared for tests only are not read.
fn production_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    let mut pending: Vec<PathBuf> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("src"))
        .filter(|path| path.is_dir())
        .collect();
    while let Some(dir) = pending.pop() {
        let tests_only = test_modules(&dir);
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let stem = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or_default();
            if tests_only.iter().any(|module| module == stem) {
                continue;
            }
            if path.is_dir() {
                // A directory named `tests` inside a crate holds tests.
                if path.file_name().is_some_and(|name| name != "tests") {
                    pending.push(path);
                }
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                // With `/` on every platform, as the expectations below.
                let name = path
                    .strip_prefix(&root)
                    .unwrap()
                    .display()
                    .to_string()
                    .replace('\\', "/");
                if name.ends_with("testing.rs") {
                    continue;
                }
                let text = fs::read_to_string(&path).unwrap();
                // Up to the first item at the top level that only tests
                // build. A field or a method marked `#[cfg(test)]`, such as
                // a hook tests place steps at, is read with the rest.
                let production = text
                    .split("\n#[cfg(test)]")
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                files.push((name, production));
            }
        }
    }
    files.sort();
    files
}

/// Whether `text` holds `word` as a whole identifier, not as part of a
/// longer one: the Protocol v1 engine has types such as
/// `ResponderAwaitingMessage3`, which are not the classical `Message3`.
fn names(text: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

fn files_naming(word: &str) -> Vec<String> {
    production_sources()
        .into_iter()
        .filter(|(_, text)| names(text, word))
        .map(|(name, _)| name)
        .collect()
}

#[test]
fn only_the_contact_store_admits_a_responder_and_only_dial_writes_message_3() {
    assert_eq!(
        files_naming("OutboundPeer"),
        vec![
            "monolith-core/src/contacts.rs",
            "monolith-core/src/identity.rs",
            "monolith-session/src/lib.rs",
            "monolith-session/src/v1/handshake.rs",
        ]
    );
    // The re-export in the session crate's `v1/mod.rs` follows its first
    // `#[cfg(test)]` and is not read here; it names the type and nothing
    // else.
    assert_eq!(
        files_naming("Message3"),
        vec!["monolith-session/src/v1/handshake.rs"]
    );
    // `link::dial` reaches message 3 through the granted admission only.
    let link = production_sources()
        .into_iter()
        .find(|(name, _)| name == "monolith-core/src/link.rs")
        .unwrap()
        .1;
    assert_eq!(link.matches("message_3.as_bytes()").count(), 1);
    assert_eq!(link.matches("identity.admit_outbound(").count(), 1);
    // Outside the session crate and the store, nobody admits an outbound
    // peer.
    for (name, text) in production_sources() {
        if name.starts_with("monolith-session/") || name == "monolith-core/src/contacts.rs" {
            continue;
        }
        assert!(!text.contains("outbound.admit("), "{name}");
        assert!(!text.contains("peer.admit("), "{name}");
    }
}

#[test]
fn no_crate_holds_state_in_a_static_or_a_thread_local() {
    for (name, text) in production_sources() {
        for line in text.lines() {
            let line = line.trim_start();
            assert!(
                !line.starts_with("static ")
                    && !line.starts_with("pub static ")
                    && !line.starts_with("pub(crate) static "),
                "{name}: {line}"
            );
            assert!(!line.contains("thread_local!"), "{name}: {line}");
        }
    }
}

#[test]
fn no_party_of_a_local_identity_leaves_the_core() {
    // A party holds a transport key. The core hands none out: `link`
    // answers and dials with it, and a caller gets cards only.
    let identity = production_sources()
        .into_iter()
        .find(|(name, _)| name == "monolith-core/src/identity.rs")
        .unwrap()
        .1;
    assert!(!identity.contains("pub fn answering_party"));
    assert!(identity.contains("pub(crate) fn answering_party"));
    let plan = identity
        .split("pub struct DialPlan {")
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    assert!(!plan.contains("LocalParty"));
    assert!(identity.contains("pub(crate) fn dial_party("));
}

#[test]
fn only_what_a_link_received_is_applied() {
    // `apply` takes an `Arrived` and nothing else. Only the link makes
    // one: its fields are the crate's, nothing outside `link.rs` builds
    // one, and nothing hands out a way to change it.
    let sources = production_sources();
    let source = |file: &str| {
        sources
            .iter()
            .find(|(name, _)| name == file)
            .unwrap()
            .1
            .clone()
    };
    let identity = source("monolith-core/src/identity.rs");
    let link = source("monolith-core/src/link.rs");
    assert!(identity.contains("pub async fn apply(&self, arrived: &Arrived)"));
    let fields = link
        .split("pub struct Arrived {")
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    assert!(
        fields
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .all(|line| line.starts_with("pub(crate) "))
    );
    let methods = link
        .split("impl Arrived {")
        .nth(1)
        .unwrap()
        .split("\n}\n")
        .next()
        .unwrap();
    assert!(!methods.contains("-> Self") && !methods.contains("-> Arrived"));
    assert!(!methods.contains("&mut self"));
    assert!(!link.contains("DerefMut for Arrived"));
    for (name, text) in &sources {
        if name != "monolith-core/src/link.rs" {
            assert!(!text.contains("Arrived {"), "{name}");
        }
    }
}

#[test]
fn only_a_sent_announcement_counts() {
    // `mark_announced` takes a `Sent`, which only `Link::announce` makes,
    // once it wrote the update on the session the announcement is for.
    let sources = production_sources();
    let identity = &sources
        .iter()
        .find(|(name, _)| name == "monolith-core/src/identity.rs")
        .unwrap()
        .1;
    assert!(identity.contains("pub async fn mark_announced(&self, sent: &Sent)"));
    let fields = identity
        .split("pub struct Sent {")
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    assert!(
        fields
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .all(|line| line.starts_with("pub(crate) "))
    );
    let methods = identity
        .split("impl Sent {")
        .nth(1)
        .unwrap()
        .split("\n}\n")
        .next()
        .unwrap()
        .replace(char::is_whitespace, "");
    assert!(!methods.contains("Self{") && !methods.contains("->Self"));
    for (name, text) in &sources {
        let text = text.replace(char::is_whitespace, "");
        let made = text.matches("Sent{").count()
            - text.matches("pubstructSent{").count()
            - text.matches("implSent{").count();
        if name == "monolith-core/src/link.rs" {
            assert_eq!(made, 1);
        } else {
            assert_eq!(made, 0, "{name}");
        }
    }
}

/// The production text of `file`.
fn source(file: &str) -> String {
    production_sources()
        .into_iter()
        .find(|(name, _)| name == file)
        .unwrap()
        .1
}

/// The text of the function that starts with `start`, up to its end at
/// the indentation of a method.
fn function<'a>(text: &'a str, start: &str) -> &'a str {
    text.split(start)
        .nth(1)
        .unwrap()
        .split("\n    }\n")
        .next()
        .unwrap()
}

#[test]
fn a_message_is_delivered_only_by_an_acknowledgement_a_link_received() {
    // The one assignment of the delivered state is in the state machine,
    // in `acknowledge`.
    let messages = source("monolith-core/src/messages.rs");
    assert_eq!(messages.matches("kind = EntryKind::Delivered").count(), 1);
    assert!(function(&messages, "pub fn acknowledge(").contains("kind = EntryKind::Delivered"));
    // Its one caller is `LocalIdentity::acknowledged`, which takes what a
    // link received.
    let callers: Vec<String> = production_sources()
        .into_iter()
        .filter(|(_, text)| text.contains(".acknowledge("))
        .map(|(name, _)| name)
        .collect();
    assert_eq!(callers, vec!["monolith-core/src/identity.rs"]);
    let identity = source("monolith-core/src/identity.rs");
    assert_eq!(identity.matches(".acknowledge(").count(), 1);
    let acknowledged = function(&identity, "pub async fn acknowledged(");
    assert!(acknowledged.contains("arrived: &Arrived,"));
    assert!(acknowledged.contains("state.acknowledge("));
    assert!(acknowledged.contains(".standing_record(arrived)"));
}

#[test]
fn a_message_is_acknowledged_only_once_take_in_returned() {
    // The runtime sends one MessageAck, with the identifier `take_in`
    // returned, in the arm of its success; nothing else in production
    // sends one.
    let runtime = source("monolith-core/src/runtime.rs");
    assert_eq!(runtime.matches("&Message::MessageAck(").count(), 1);
    let taking = function(&runtime, "async fn take_in<S>(");
    let stored = taking
        .split("match identity.take_in(arrived).await {")
        .nth(1)
        .unwrap();
    let success = stored.split("Err(").next().unwrap();
    assert!(success.trim_start().starts_with("Ok(taken) =>"));
    assert!(success.contains("link.send(&Message::MessageAck(taken.id)).await?;"));
    for (name, text) in production_sources() {
        if name != "monolith-core/src/runtime.rs" && !name.starts_with("monolith-protocol/") {
            assert!(!text.contains("Message::MessageAck(taken"), "{name}");
            assert!(
                !text.contains("send(&Message::MessageAck("),
                "{name} sends a MessageAck"
            );
        }
    }
    // `take_in` returns only after the message store made the step durable.
    let identity = source("monolith-core/src/identity.rs");
    let take_in = function(&identity, "pub async fn take_in(&self, arrived: &Arrived)");
    let commit = take_in.find(".commit(generation)").unwrap();
    let returned = take_in.find("Ok(TakenIn {").unwrap();
    assert!(commit < returned);
}

#[test]
fn a_message_leaves_only_once_it_is_durable() {
    // The runtime sends one ChatMessage, what `next_to_send` returned,
    // which waits for the message store to hold it.
    let runtime = source("monolith-core/src/runtime.rs");
    assert_eq!(runtime.matches("&Message::ChatMessage {").count(), 1);
    let before = runtime.split("&Message::ChatMessage {").next().unwrap();
    let sent = before
        .rfind("if let Some((_, id, text)) = next.ok().flatten() {")
        .unwrap();
    assert!(!before[sent..].contains(';'));
    let offered = "let next = identity.next_to_send(&contact).await;";
    let at = before.rfind(offered).unwrap();
    assert!(at < sent);
    assert!(!before[at + offered.len()..sent].contains("next ="));
    // And `next_to_send` returns a message only after the wait for the
    // store, once it found it still the head.
    let identity = source("monolith-core/src/identity.rs");
    let next = function(&identity, "pub async fn next_to_send(");
    let commit = next.find(".commit(generation)").unwrap();
    let still = next.find("let still = ").unwrap();
    let returned = next.find("return Ok(Some((sequence, id, text)));").unwrap();
    assert!(commit < still && still < returned);
    assert_eq!(next.matches("return Ok(Some(").count(), 1);
}

#[test]
fn a_front_end_reaches_no_authority() {
    // Every public function of the boundary crate takes and returns plain
    // values: no local identity, installation, runtime, link, session, key,
    // capability or store.
    let facade = source("monolith-runtime/src/lib.rs");
    let forbidden = [
        "LocalIdentity",
        "Installation",
        "Runtime<",
        "Link",
        "Arrived",
        "Session",
        "Party",
        "Secret",
        "Key",
        "Capability",
        "Store",
        "Arc<",
        "Withdrawal",
        "local_identity",
    ];
    let mut signatures = 0;
    for part in facade.split("    pub ").skip(1) {
        if !(part.starts_with("fn ") || part.starts_with("async fn ")) {
            continue;
        }
        signatures += 1;
        let signature = part.split('{').next().unwrap();
        for word in forbidden {
            assert!(!signature.contains(word), "{word} in {signature}");
        }
    }
    assert!(signatures >= 15, "{signatures}");
    assert!(!facade.contains(".local_identity("));
    // The values of the interface come from the standard library and the
    // two identifiers.
    let api = source("monolith-core/src/api.rs");
    let imports: Vec<&str> = api
        .lines()
        .filter(|line| line.starts_with("use ") || line.starts_with("pub use "))
        .collect();
    assert_eq!(
        imports,
        vec![
            "use core::fmt;",
            "use core::time::Duration;",
            "pub use monolith_storage::record::{ContactId, IdentityId};",
        ]
    );
}

#[test]
fn a_store_key_made_for_tests_is_used_by_no_production_code() {
    // Each key of the storage crate that tests make from fixed bytes is
    // defined once, in its module, and used nowhere else.
    let defining = [
        "monolith-storage/src/blob.rs",
        "monolith-storage/src/kits.rs",
        "monolith-storage/src/messages.rs",
        "monolith-storage/src/transfers.rs",
    ];
    for (name, text) in production_sources() {
        if defining.contains(&name.as_str()) {
            assert_eq!(text.matches("from_bytes_for_testing").count(), 1, "{name}");
        } else {
            assert!(!text.contains("from_bytes_for_testing"), "{name}");
        }
    }
}

#[test]
fn no_program_can_be_built_with_the_configuration_of_the_fuzz_targets() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut programs = Vec::new();
    for entry in fs::read_dir(&crates).unwrap() {
        let dir = entry.unwrap().path();
        let name = dir.file_name().unwrap().to_str().unwrap().to_owned();
        if let Ok(main) = fs::read_to_string(dir.join("src/main.rs")) {
            assert!(
                main.contains("\n#[cfg(fuzzing)]\ncompile_error!("),
                "{name} has no guard"
            );
            programs.push(name.clone());
        }
        // The feature is defined by the session crate, and no manifest of
        // the workspace enables it.
        let manifest = fs::read_to_string(dir.join("Cargo.toml")).unwrap();
        let defines = usize::from(name == "monolith-session");
        assert_eq!(manifest.matches("fuzz-harness").count(), defines, "{name}");
        assert_eq!(
            manifest.matches("\nfuzz-harness = []\n").count(),
            defines,
            "{name}"
        );
    }
    programs.sort();
    assert_eq!(programs, ["monolith-cli", "monolith-desktop"]);
    let workspace = fs::read_to_string(crates.join("../Cargo.toml")).unwrap();
    assert!(!workspace.contains("fuzz-harness"));
    let session = fs::read_to_string(crates.join("monolith-session/src/lib.rs")).unwrap();
    assert!(
        session
            .contains("\n#[cfg(all(fuzzing, not(feature = \"fuzz-harness\")))]\ncompile_error!(")
    );
}

#[test]
fn the_classical_noise_library_is_in_no_build_of_the_product_or_the_fuzz_targets() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for lock in ["Cargo.lock", "fuzz/Cargo.lock"] {
        let text = fs::read_to_string(root.join(lock)).unwrap();
        assert!(text.contains("name = \"monolith-session\""), "{lock}");
        assert!(!text.contains("name = \"snow\""), "snow is in {lock}");
    }
    let mut manifests = vec![root.join("Cargo.toml"), root.join("fuzz/Cargo.toml")];
    for entry in fs::read_dir(root.join("crates")).unwrap() {
        manifests.push(entry.unwrap().path().join("Cargo.toml"));
    }
    for manifest in manifests {
        let text = fs::read_to_string(&manifest).unwrap();
        assert!(
            !text
                .lines()
                .any(|line| line.trim_start().starts_with("snow")),
            "{}",
            manifest.display()
        );
    }
    let deny = fs::read_to_string(root.join("deny.toml")).unwrap();
    assert!(deny.contains("{ crate = \"snow\", reason = "));
    // The vectors stay, read as data by the session crate.
    assert!(
        root.join("research/pq-lab/results/vectors/snow-xk.txt")
            .is_file()
    );
    let vectors =
        fs::read_to_string(root.join("crates/monolith-session/src/v1/snow_vectors.rs")).unwrap();
    assert!(vectors.contains("snow-xk.txt"));
}

#[test]
fn a_chunk_waits_for_the_chat_and_an_answer_for_what_is_durable() {
    // ADR 0013: a session writes the head of the chat queue before the
    // transfers, and at most one chunk each time round, after it took what
    // had arrived.
    let runtime = source("monolith-core/src/runtime.rs");
    let drive = function(&runtime, "async fn drive<S>(");
    let chat = drive.find("&Message::ChatMessage {").unwrap();
    let pump = drive.find("self.files_pump(").unwrap();
    assert!(chat < pump);
    let transfer = source("monolith-core/src/runtime/transfer.rs");
    assert_eq!(transfer.matches("send(&Message::FileChunk(").count(), 1);
    let pumping = function(&transfer, "pub(super) async fn files_pump<S>(");
    let drained = pumping.find("let ready = {").unwrap();
    let written = pumping.find("send(&Message::FileChunk(").unwrap();
    assert!(drained < written);
    assert_eq!(pumping.matches("send(&Message::FileChunk(").count(), 1);
    // A FileAccept that counts progress follows a sync of the blob; the
    // other answers what the state holds, which only a sync or a scan sets.
    assert_eq!(transfer.matches("send(&Message::FileAccept {").count(), 2);
    let progress = function(&transfer, "async fn confirm_progress<S>(");
    let synced = progress.find(".sync(blob, size)").unwrap();
    let accepted = progress.find("send(&Message::FileAccept {").unwrap();
    assert!(synced < accepted);
    let answering = function(&transfer, "async fn answer<S>(");
    assert!(answering.contains("state.answer(&key, now)"));
    // The receiver acknowledges a completion only once it is recorded.
    let verifying = function(&transfer, "async fn on_verify<S>(");
    let recorded = verifying.find("state.complete(&key, held, now)").unwrap();
    let acknowledged = verifying.find("send(&Message::FileComplete {").unwrap();
    assert!(recorded < acknowledged);
    let transfers = source("monolith-core/src/transfers.rs");
    let staged = function(&transfers, "pub(crate) fn staged(");
    assert!(staged.contains("entry.advance(bytes, now)"));
}
