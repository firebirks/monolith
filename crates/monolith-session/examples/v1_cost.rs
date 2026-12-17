//! Costs of the session handshakes, for the regression table of
//! `docs/REGRESSION.md`: the classical XK of the crate root and the
//! Protocol v1 hybrid XK of `monolith_session::v1`, run in one process with
//! the same build.
//!
//! It prints the median and the 90th percentile of the wall-clock time of
//! each operation over the given number of runs (default 201), in
//! microseconds, and the sizes on the wire. Run it only on a machine with
//! nothing else running, in a release build:
//!
//!     cargo run --release --locked -p monolith-session --example v1_cost -- 201
//!
//! Times taken while other work runs on the machine are not results; the
//! table records them as inconclusive. The tool does not measure memory: a
//! counting allocator would need `unsafe`, which the workspace forbids.
//! The peak resident memory of the whole run comes from the operating
//! system (`/usr/bin/time -v` on Linux, the process's peak working set on
//! Windows).

// A measurement tool, not product code: it builds its own inputs from the
// vectors, stops at the first thing that is not as expected, as tests do,
// and prints its results.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
    clippy::print_stdout
)]

use std::time::{Duration, Instant};

use monolith_identity::v1::{KeyEvent, KeyState, verify_log};
use monolith_identity::{EndpointEpoch, IdentitySecretKey, OnionServiceKey};
use monolith_protocol::card::EndpointSet;
use monolith_protocol::credential::Credentials;
use monolith_protocol::session::PeerRecord;
use monolith_protocol::v1::{Card, Credential, LogPage};
use monolith_session::v1::{
    FetchKeys, LocalCredential, MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN, Responder,
    TransportSecretKeys, initiator_start,
};
use monolith_session::{
    HandshakeInitiator, HandshakeResponder, LocalParty, OutboundAdmission, TransportSecretKey,
};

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
                        .map(|i| u8::from_str_radix(&v[i..i + 2], 16).expect("hex"))
                        .collect();
                }
            }
        }
    }
    panic!("{section}.{key} not in the vectors");
}

fn transport_keys(section: &str) -> TransportSecretKeys {
    let mut seed = value(section, "transport_dh_secret");
    seed.extend(value(section, "transport_kem_seed"));
    TransportSecretKeys::from_seed(&seed.try_into().expect("96 bytes")).expect("keys")
}

/// The state at the head of a party's log, from the events of the vectors.
fn head(section: &str, events: &[&str]) -> KeyState {
    let log: Vec<KeyEvent> = events
        .iter()
        .map(|key| KeyEvent::decode(&value(section, key)).expect("event"))
        .collect();
    verify_log(&log).expect("log")
}

fn local(section: &str, head: &KeyState) -> LocalCredential {
    let credential = Credential::decode(&value(section, "credential")).expect("credential");
    LocalCredential::new(
        transport_keys(section),
        credential.verify_under(head).expect("verified"),
    )
    .expect("local side")
}

/// Median and 90th percentile, in microseconds.
fn summary(mut samples: Vec<Duration>) -> (f64, f64) {
    samples.sort();
    let at = |q: usize| samples[(samples.len() - 1) * q / 100].as_secs_f64() * 1e6;
    (at(50), at(90))
}

fn report(name: &str, samples: Vec<Duration>) {
    let (median, p90) = summary(samples);
    println!("| {name} | {median:.0} | {p90:.0} |");
}

fn time<T>(samples: &mut Vec<Duration>, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    samples.push(start.elapsed());
    out
}

fn classical_party(seed: u8) -> LocalParty {
    let endpoint = IdentitySecretKey::from_seed(&[seed.wrapping_add(100); 32]).public_key();
    LocalParty::issue(
        &IdentitySecretKey::from_seed(&[seed; 32]),
        TransportSecretKey::from_bytes(&[seed ^ 0xA5; 32]).expect("key"),
        EndpointEpoch::FIRST,
        EndpointSet::single(OnionServiceKey::from_bytes(endpoint.as_bytes()).expect("key")),
    )
    .expect("party")
}

fn classical(runs: usize) {
    let alice = classical_party(0x10);
    let bob = classical_party(0x51);
    let (mut initiator, mut responder, mut refusal) = (Vec::new(), Vec::new(), Vec::new());
    let mut sizes = (0, 0, 0);
    for _ in 0..runs {
        let now = Instant::now();
        let (first, m1) = time(&mut initiator, || {
            HandshakeInitiator::start(&alice, bob.card(), now)
        })
        .expect("1");
        let (waiting, m2) = time(&mut responder, || {
            HandshakeResponder::new(&bob, now)
                .expect("responder")
                .read_message_1(&m1, now)
        })
        .expect("2");
        let m3 = time(&mut initiator, || {
            let outbound = first.read_message_2(&m2, now).expect("read 2");
            let mut held = Credentials::new(bob.card().clone());
            match outbound
                .admit(PeerRecord::Accepted(&mut held))
                .expect("admit")
            {
                OutboundAdmission::Granted { message_3, .. } => *message_3.as_bytes(),
                _ => panic!("refused"),
            }
        });
        time(&mut responder, || waiting.read_message_3(&m3, now)).expect("3");
        sizes = (m1.len(), m2.len(), m3.len());

        let mut junk = m1;
        junk[0] ^= 1;
        let fresh = HandshakeResponder::new(&bob, now).expect("responder");
        time(&mut refusal, || fresh.read_message_1(&junk, now).is_err());
    }
    let n = initiator.len() / 2;
    let sum = |v: &[Duration], i: usize| v[2 * i] + v[2 * i + 1];
    report(
        "classical XK, initiator (messages 1 to 3)",
        (0..n).map(|i| sum(&initiator, i)).collect(),
    );
    report(
        "classical XK, responder (messages 1 to 3)",
        (0..n).map(|i| sum(&responder, i)).collect(),
    );
    report("classical XK, refusing a damaged message 1", refusal);
    println!(
        "\nclassical XK sizes: {} / {} / {} bytes, {} in all\n",
        sizes.0,
        sizes.1,
        sizes.2,
        sizes.0 + sizes.1 + sizes.2
    );
}

fn hybrid(runs: usize) {
    let initiator_head = head("initiator", &["inception"]);
    let alice = local("initiator", &initiator_head);
    let bob = local("responder", &head("responder", &["inception", "rotation"]));
    let (mut initiator, mut answering, mut refusal) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..runs {
        let mut i_total = Duration::ZERO;
        let mut r_total = Duration::ZERO;
        let start = Instant::now();
        let (first, m1) = initiator_start(&alice, bob.credential()).expect("1");
        i_total += start.elapsed();
        let start = Instant::now();
        let (waiting, m2) = Responder::new(&bob).read_message_1(&m1).expect("2");
        r_total += start.elapsed();
        let start = Instant::now();
        let (last, m3) = first
            .read_message_2(&m2)
            .expect("read 2")
            .write_message_3()
            .expect("3");
        i_total += start.elapsed();
        let start = Instant::now();
        let (unconfirmed, m4) = waiting.read_message_3(&m3).expect("4");
        r_total += start.elapsed();
        let start = Instant::now();
        let mut transport = last.read_message_4(&m4).expect("read 4");
        i_total += start.elapsed();
        // Not timed: the confirmation, which the sizes of the handshake
        // messages do not count either.
        let frame = transport.encrypt(&[0; 1024]).expect("frame");
        unconfirmed
            .confirm(&frame)
            .expect("confirmed")
            .authenticate(&initiator_head)
            .expect("authenticated");
        initiator.push(i_total);
        answering.push(r_total);

        let mut junk = m1;
        junk[0] ^= 1;
        let fresh = Responder::new(&bob);
        time(&mut refusal, || fresh.read_message_1(&junk).is_err());
    }
    report("hybrid XK, initiator (messages 1 to 4)", initiator);
    report(
        "hybrid XK, responder (messages 1 to 4, payload checks)",
        answering,
    );
    report("hybrid XK, refusing a damaged message 1", refusal);
    let total = MESSAGE1_LEN + MESSAGE2_LEN + MESSAGE3_LEN + MESSAGE4_LEN;
    println!(
        "\nhybrid XK sizes: {MESSAGE1_LEN} / {MESSAGE2_LEN} / {MESSAGE3_LEN} / {MESSAGE4_LEN} bytes, {total} in all\n"
    );
}

fn fetch(runs: usize) {
    let card = Card::decode(&value("responder", "card")).expect("card");
    let credential = Credential::decode(&value("responder", "credential")).expect("credential");
    let page = LogPage::decode(&value("responder", "page0")).expect("page");
    let keys = FetchKeys::new(card.identity(), card.transport_commitment());
    let (mut seal, mut open) = (Vec::new(), Vec::new());
    for _ in 0..runs {
        let request = keys.request(0).expect("request");
        let answer = time(&mut seal, || {
            assert!(keys.verify_request(&request).is_some());
            keys.seal_answer(&request, &page, &credential)
                .expect("seal")
        });
        time(&mut open, || {
            keys.open_answer(&request, &answer[4..]).expect("open")
        });
    }
    report("fetch: check a request and seal a page of 2 events", seal);
    report("fetch: open and decode the answer (no verification)", open);
}

fn main() {
    let runs = std::env::args()
        .nth(1)
        .map(|n| n.parse().expect("a number of runs"))
        .unwrap_or(201);
    println!("runs: {runs}\n");
    println!("| Operation | median us | p90 us |");
    println!("| --- | ---: | ---: |");
    classical(runs);
    println!("| Operation | median us | p90 us |");
    println!("| --- | ---: | ---: |");
    hybrid(runs);
    println!("| Operation | median us | p90 us |");
    println!("| --- | ---: | ---: |");
    fetch(runs);
}
