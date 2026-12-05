//! Measurements of Monolith Protocol v1 (the hybrid protocol): sizes of the card, the bundle
//! and the handshake; the cost of a first contact and of a reconnection;
//! what an unauthenticated peer can make the responder spend; and the
//! memory a pending handshake holds.
//!
//! Run with `cargo run --release --bin bench_hybrid`. Output is Markdown.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use pq_lab::card::{qr_version, text_form};
use pq_lab::hybrid::*;
use pq_lab::noise::{Handshake, Keys, Protocol, Role};
use pq_lab::patterns::MONOLITH_HYBRID_XK;
use pq_lab::prims::{KemAlg, random};

struct Counting;
static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn median_us(n: usize, mut f: impl FnMut()) -> f64 {
    for _ in 0..n.min(10) {
        f();
    }
    let mut s: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    s.sort_by(f64::total_cmp);
    s[n / 2]
}

struct Peer {
    ctl: Controller,
    transport: TransportPair,
    credential: Credential,
}

fn peer(rotations: usize) -> Peer {
    let mut ctl = Controller::incept();
    for _ in 0..rotations {
        ctl.rotate();
    }
    let transport = TransportPair::generate();
    let credential = Credential::issue(&ctl, &transport, 1, random());
    Peer {
        ctl,
        transport,
        credential,
    }
}

fn protocol() -> Protocol {
    Protocol {
        pattern: MONOLITH_HYBRID_XK,
        kem: Some(KemAlg::MlKem1024),
    }
}

fn prologue(r: &Peer) -> Vec<u8> {
    let mut p = LABEL_SESSION.to_vec();
    p.push(SUITE);
    p.extend_from_slice(&r.credential.identity);
    p
}

/// One handshake; message 3 carries `payload`. The responder verifies the
/// initiator's bundle when `verify` is given.
fn handshake(i: &Peer, r: &Peer, payload: &[u8], verify: Option<&Bundle>) -> Vec<usize> {
    let keys_i = Keys {
        s: Some(i.transport.dh.clone()),
        spq: Some(i.transport.kem.clone()),
        rs: Some(r.transport.dh.public),
        rspq: Some(r.transport.kem.public.clone()),
        psk: None,
    };
    let keys_r = Keys {
        s: Some(r.transport.dh.clone()),
        spq: Some(r.transport.kem.clone()),
        rs: None,
        rspq: None,
        psk: None,
    };
    let pro = prologue(r);
    let mut a = Handshake::new(Role::Initiator, protocol(), &pro, keys_i).unwrap();
    let mut b = Handshake::new(Role::Responder, protocol(), &pro, keys_r).unwrap();
    let mut sizes = Vec::new();
    for index in 0..4 {
        let p: &[u8] = if index == 2 { payload } else { b"" };
        let (from, to) = if index % 2 == 0 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let m = from.write(p).unwrap();
        let got = to.read(&m).unwrap();
        if index == 2 {
            if let Some(bundle) = verify {
                let card = Card::of(&bundle.credential, None);
                black_box(Bundle::decode(&got).unwrap().verify_against(&card).unwrap());
            }
        }
        sizes.push(m.len());
    }
    black_box((a.into_transport().unwrap(), b.into_transport().unwrap()));
    sizes
}

fn main() {
    println!("# pq-lab measurements of Monolith Protocol v1 (hybrid)\n");
    println!(
        "Target: {} {}; processor: {}.\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown".into())
    );

    // ---------------------------------------------------------------- sizes
    let r = peer(0);
    let i = peer(0);
    println!("## Sizes (bytes)\n");
    println!("| Item | Bytes | Text chars | QR version L / M / Q |");
    println!("| --- | ---: | ---: | --- |");
    for (name, cap) in [
        ("card, no capability", None),
        ("card with a capability", Some([7u8; 16])),
    ] {
        let bytes = Card::of(&r.credential, cap).encode();
        let text = text_form(&bytes);
        let v = |l| qr_version(text.as_bytes(), l).map_or("none".into(), |v| v.to_string());
        println!(
            "| {name} | {} | {} | {} / {} / {} |",
            bytes.len(),
            text.len(),
            v(qrcode::EcLevel::L),
            v(qrcode::EcLevel::M),
            v(qrcode::EcLevel::Q)
        );
    }
    println!("| key event | {EVENT_LEN} | | |");
    println!("| credential | {CREDENTIAL_LEN} | | |");
    for n in [1usize, 2, 4, 8, MAX_KEL_EVENTS] {
        let p = peer(n - 1);
        let b = Bundle {
            kel: p.ctl.kel.clone(),
            credential: p.credential.clone(),
        }
        .encode();
        println!("| bundle, {n} event(s) | {} | | |", b.len());
    }
    println!("| fetch request | {FETCH_REQUEST_LEN} | | |");
    println!(
        "| fetch answer, 1 event | {} | | |",
        16 + Bundle {
            kel: r.ctl.kel.clone(),
            credential: r.credential.clone()
        }
        .encode()
        .len()
            + 16
    );
    println!();

    // ---------------------------------------------------------------- handshakes
    let bundle_i = Bundle {
        kel: i.ctl.kel.clone(),
        credential: i.credential.clone(),
    };
    let full = bundle_i.encode();
    let compact = Card::of(&i.credential, None).encode();
    println!("## Handshake messages (hybrid XK, ML-KEM-1024)\n");
    println!("| Message 3 carries | Messages (bytes) | Total | Cells of 498 |");
    println!("| --- | --- | ---: | ---: |");
    for (name, payload) in [
        ("the initiator's whole bundle (1 event)", &full),
        ("the initiator's compact card only", &compact),
    ] {
        let s = handshake(&i, &r, payload, None);
        let total: usize = s.iter().sum();
        let cells: usize = s.iter().map(|x| x.div_ceil(498)).sum();
        println!(
            "| {name} | {} | {total} | {cells} |",
            s.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" / ")
        );
    }
    println!();

    // ---------------------------------------------------------------- CPU
    const N: usize = 201;
    println!("## CPU (median microseconds, {N} runs)\n");
    println!("| Operation | us |");
    println!("| --- | ---: |");
    let card_r = Card::of(&r.credential, None);
    let bundle_r = Bundle {
        kel: r.ctl.kel.clone(),
        credential: r.credential.clone(),
    };
    let request = fetch_request(&card_r);
    let answer = answer_fetch(&request, &[(&r.credential, &bundle_r)]).unwrap();
    println!(
        "| make a fetch request | {:.0} |",
        median_us(N, || {
            black_box(fetch_request(&card_r));
        })
    );
    println!(
        "| answer a valid fetch request (seal the bundle) | {:.0} |",
        median_us(N, || {
            black_box(answer_fetch(&request, &[(&r.credential, &bundle_r)]));
        })
    );
    let junk: [u8; 48] = random();
    println!(
        "| refuse an invalid fetch request (two credentials served) | {:.1} |",
        median_us(N, || {
            black_box(answer_fetch(
                &junk,
                &[(&r.credential, &bundle_r), (&r.credential, &bundle_r)],
            ));
        })
    );
    println!(
        "| open and verify a fetched bundle, 1 event | {:.0} |",
        median_us(N, || {
            black_box(open_fetch(&card_r, &request, &answer).unwrap());
        })
    );
    let p16 = peer(MAX_KEL_EVENTS - 1);
    let b16 = Bundle {
        kel: p16.ctl.kel.clone(),
        credential: p16.credential.clone(),
    };
    let c16 = Card::of(&p16.credential, None);
    println!(
        "| verify a bundle of {MAX_KEL_EVENTS} events | {:.0} |",
        median_us(51, || {
            black_box(b16.verify_against(&c16).unwrap());
        })
    );
    println!(
        "| reconnection: whole handshake, both sides, compact card in message 3 | {:.0} |",
        median_us(N, || {
            black_box(handshake(&i, &r, &compact, None));
        })
    );
    println!(
        "| first contact: fetch answer opened and verified, then the handshake with the initiator's bundle verified | {:.0} |",
        median_us(N, || {
            black_box(open_fetch(&card_r, &request, &answer).unwrap());
            black_box(handshake(&i, &r, &full, Some(&bundle_i)));
        })
    );
    // What a peer without the card makes the responder spend on message 1.
    let keys_r = || Keys {
        s: Some(r.transport.dh.clone()),
        spq: Some(r.transport.kem.clone()),
        rs: None,
        rspq: None,
        psk: None,
    };
    let pro = prologue(&r);
    let mut good_i = Handshake::new(
        Role::Initiator,
        protocol(),
        &pro,
        Keys {
            s: Some(i.transport.dh.clone()),
            spq: Some(i.transport.kem.clone()),
            rs: Some(r.transport.dh.public),
            rspq: Some(r.transport.kem.public.clone()),
            psk: None,
        },
    )
    .unwrap();
    let good_m1 = good_i.write(b"").unwrap();
    let junk_m1: Vec<u8> = (0..good_m1.len()).map(|_| random::<1>()[0]).collect();
    println!(
        "| responder: read a valid message 1 and write message 2 | {:.0} |",
        median_us(N, || {
            let mut b = Handshake::new(Role::Responder, protocol(), &pro, keys_r()).unwrap();
            b.read(&good_m1).unwrap();
            black_box(b.write(b"").unwrap());
        })
    );
    println!(
        "| responder: refuse a random message 1 of the right length | {:.0} |",
        median_us(N, || {
            let mut b = Handshake::new(Role::Responder, protocol(), &pro, keys_r()).unwrap();
            assert!(b.read(&junk_m1).is_err());
        })
    );
    println!();

    // ---------------------------------------------------------------- memory
    const PENDING: usize = 100;
    let base = CURRENT.load(Ordering::Relaxed);
    let states: Vec<Handshake> = (0..PENDING)
        .map(|_| {
            let mut b = Handshake::new(Role::Responder, protocol(), &pro, keys_r()).unwrap();
            b.read(&good_m1).unwrap();
            black_box(b.write(b"").unwrap());
            b
        })
        .collect();
    let held = CURRENT.load(Ordering::Relaxed) - base;
    drop(states);
    println!("## Memory\n");
    println!(
        "A responder handshake waiting for message 3 holds {:.1} KiB on the heap ({PENDING} held at once: {:.0} KiB). The keys of the responder are shared in the product; here each state holds its own copy, so this is an upper bound.\n",
        held as f64 / PENDING as f64 / 1024.0,
        held as f64 / 1024.0
    );
}
