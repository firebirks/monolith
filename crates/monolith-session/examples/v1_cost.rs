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

use monolith_identity::v1::{KeyEvent, KeyLog};
use monolith_identity::{EndpointEpoch, IdentitySecretKey, OnionServiceKey};
use monolith_protocol::card::EndpointSet;
use monolith_protocol::credential::Credentials;
use monolith_protocol::session::PeerRecord;
use monolith_protocol::v1::{Card, Credential, HeldIdentity, RecordView};
use monolith_session::v1::{
    self, Authentication, Confirmation, FetchOutcome, InboundAdmission, InboundStream,
    MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN, OutboundFetch, StreamStart,
    TransportSecretKeys,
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

/// A party of the vectors, with the log of these events.
fn local(section: &str, events: &[&str]) -> v1::LocalParty {
    let events = events
        .iter()
        .map(|key| KeyEvent::decode(&value(section, key)).expect("event"))
        .collect();
    let credential = Credential::decode(&value(section, "credential")).expect("credential");
    let log = KeyLog::new(credential.identity(), events).expect("log");
    let credential = credential.verify_under(log.head()).expect("verified");
    v1::LocalParty::new(transport_keys(section), credential, log).expect("local side")
}

/// What a contact of this party holds about it.
fn held(party: &v1::LocalParty) -> HeldIdentity {
    HeldIdentity::of_request(party.log().clone(), party.credential().clone()).expect("record")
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
    let alice = local("initiator", &["inception"]);
    let bob = local("responder", &["inception", "rotation"]);
    let (mut alice_at_bob, mut bob_at_alice) = (held(&alice), held(&bob));
    let (mut initiator, mut answering, mut refusal) = (Vec::new(), Vec::new(), Vec::new());
    let mut page_len = 0;
    for _ in 0..runs {
        let now = Instant::now();
        let mut i_total = Duration::ZERO;
        let mut r_total = Duration::ZERO;
        let start = Instant::now();
        let (first, m1) = v1::HandshakeInitiator::start(&alice, bob.credential(), now).expect("1");
        i_total += start.elapsed();
        let start = Instant::now();
        let (waiting, m2) = read_message_1(&bob, &m1, now).expect("2");
        r_total += start.elapsed();
        let start = Instant::now();
        let v1::OutboundAdmission::Granted {
            handshake,
            message_3,
            ..
        } = first
            .read_message_2(&m2, now)
            .expect("read 2")
            .admit(monolith_protocol::v1::PeerRecord::Accepted(
                &mut bob_at_alice,
            ))
            .expect("3")
        else {
            panic!("refused");
        };
        i_total += start.elapsed();
        let start = Instant::now();
        let (unconfirmed, m4) = waiting
            .read_message_3(message_3.as_bytes(), now)
            .expect("4");
        r_total += start.elapsed();
        let start = Instant::now();
        let mut log = handshake.read_message_4(&m4, now).expect("read 4");
        let page = log.next_frame().expect("page").expect("one page");
        log.finish(now).expect("session");
        i_total += start.elapsed();
        page_len = page.len();
        let start = Instant::now();
        let (_, Confirmation::Confirmed(claimed)) = unconfirmed.receive(&page, now).expect("page")
        else {
            panic!("not confirmed");
        };
        let Authentication::Peer(peer) = claimed
            .follow(RecordView::stranger())
            .expect("log")
            .authenticate()
            .expect("authenticated")
        else {
            panic!("behind its log");
        };
        let record = monolith_protocol::v1::PeerRecord::Accepted(&mut alice_at_bob);
        assert!(matches!(
            peer.admit(record, now),
            Ok(InboundAdmission::Admitted { .. })
        ));
        r_total += start.elapsed();
        initiator.push(i_total);
        answering.push(r_total);

        let mut junk = m1;
        junk[0] ^= 1;
        time(&mut refusal, || read_message_1(&bob, &junk, now).is_none());
    }
    report(
        "hybrid XK, initiator (messages 1 to 4, a log of one event)",
        initiator,
    );
    report(
        "hybrid XK, responder (the same, to the admission)",
        answering,
    );
    report("hybrid XK, refusing a damaged message 1", refusal);
    let total = MESSAGE1_LEN + MESSAGE2_LEN + MESSAGE3_LEN + MESSAGE4_LEN + page_len;
    println!(
        "\nhybrid XK sizes: {MESSAGE1_LEN} / {MESSAGE2_LEN} / {MESSAGE3_LEN} / {MESSAGE4_LEN} bytes and a page of {page_len}, {total} in all\n"
    );
}

/// The responder reads message 1 from the start of a stream.
fn read_message_1<'k>(
    local: &'k v1::LocalParty,
    message: &[u8; MESSAGE1_LEN],
    now: Instant,
) -> Option<(v1::HandshakeResponderFinal<'k>, [u8; MESSAGE2_LEN])> {
    let first = message.first_chunk().expect("56 bytes");
    match InboundStream::new(local, now).read_start(first, now) {
        Ok(StreamStart::Handshake(responder)) => responder
            .read_message_1(message.last_chunk().expect("the rest"), now)
            .ok(),
        _ => panic!("not message 1"),
    }
}

fn fetch(runs: usize) {
    let card = Card::decode(&value("responder", "card")).expect("card");
    let bob = local("responder", &["inception", "rotation"]);
    let (mut seal, mut open) = (Vec::new(), Vec::new());
    for _ in 0..runs {
        let now = Instant::now();
        let fetch = OutboundFetch::start(&card, None, now).expect("request");
        let answer = time(&mut seal, || {
            match InboundStream::new(&bob, now).read_start(fetch.request(), now) {
                Ok(StreamStart::Answer(answer)) => answer,
                _ => panic!("no answer"),
            }
        });
        time(&mut open, || {
            assert!(matches!(
                fetch.read_answer(&answer.as_bytes()[4..], now),
                Ok(FetchOutcome::Fetched(_))
            ));
        });
    }
    report("fetch: check a request and seal a page of 2 events", seal);
    report(
        "fetch: open the answer and verify 2 events and the credential",
        open,
    );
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
