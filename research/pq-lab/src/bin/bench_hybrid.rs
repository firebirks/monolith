//! Measurements of Monolith Protocol v1 (the hybrid protocol): sizes of the
//! card, the recovery kit, events, pages, the credential and the handshake;
//! the cost of a first contact, of a reconnection and of the most one page
//! and one connection can make a contact verify; what an unauthenticated
//! peer can make the responder spend; and the memory a pending handshake
//! and a known identity hold.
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
        let kit = ctl.kit().unwrap().clone();
        ctl.confirm_kit(&kit).unwrap();
        ctl.rotate(&kit).unwrap();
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

/// One handshake and the initiator's log: message 3 carries the
/// initiator's card and credential, message 4 nothing, then the initiator
/// sends its log in pages. The responder verifies what it was sent, from
/// `held` (none at a first contact). Returns the sizes of the four
/// messages and of the frames.
fn handshake(i: &Peer, r: &Peer, held: Option<&Known>) -> Vec<usize> {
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
    let card_i = Card::of(&i.credential, None);
    let m3 = message3(&card_i, &i.credential);
    let mut sizes = Vec::new();
    let mut got3 = Vec::new();
    for index in 0..4 {
        let p: &[u8] = if index == 2 { &m3 } else { b"" };
        let (from, to) = if index % 2 == 0 {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let m = from.write(p).unwrap();
        let got = to.read(&m).unwrap();
        if index == 2 {
            got3 = got;
        }
        sizes.push(m.len());
    }
    let (mut ta, mut tb) = (a.into_transport().unwrap(), b.into_transport().unwrap());
    let (card, c) = read_message3(&got3).unwrap();
    let mut f = Follow::new(card.identity, held.cloned()).unwrap();
    let mut step = Step::More;
    for page in initiator_pages(&i.ctl.log) {
        let frame = ta.send.encrypt_with_ad(&[], &page.encode());
        sizes.push(frame.len());
        let page = LogPage::decode(&tb.recv.decrypt_with_ad(&[], &frame).unwrap()).unwrap();
        step = f.page(&page).unwrap();
    }
    assert_eq!(step, Step::Done);
    f.known().unwrap().verify_against(&card, &c).unwrap();
    sizes
}

fn row(name: &str, sizes: &[usize]) {
    let total: usize = sizes.iter().sum();
    let cells: usize = sizes.iter().map(|x| x.div_ceil(498)).sum();
    println!(
        "| {name} | {} | {total} | {cells} |",
        sizes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" / ")
    );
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
    let qr = |data: &[u8]| {
        let v = |l| qr_version(data, l).map_or("none".into(), |v| v.to_string());
        format!(
            "{} / {} / {}",
            v(qrcode::EcLevel::L),
            v(qrcode::EcLevel::M),
            v(qrcode::EcLevel::Q)
        )
    };
    for (name, cap) in [
        ("card, no capability", None),
        ("card with a capability", Some([7u8; 16])),
    ] {
        let bytes = Card::of(&r.credential, cap).encode();
        let text = text_form(&bytes);
        println!(
            "| {name} | {} | {} | {} |",
            bytes.len(),
            text.len(),
            qr(text.as_bytes())
        );
    }
    let kit = r.ctl.kit().unwrap();
    println!(
        "| recovery kit, QR code (binary) | {KIT_LEN} | | {} |",
        qr(&kit.encode())
    );
    println!(
        "| recovery kit, typed form | | {} | {} |",
        kit.text().len(),
        qr(kit.text().as_bytes())
    );
    println!("| composite public key (ML-DSA-65 + Ed25519) | {COMPOSITE_PK_LEN} | | |");
    println!("| composite signature | {COMPOSITE_SIG_LEN} | | |");
    println!("| key event | {EVENT_LEN} | | |");
    println!("| credential | {CREDENTIAL_LEN} | | |");
    let long = peer(MAX_PAGE_EVENTS - 1);
    for n in [1u64, 2, 4, 8] {
        let page = LogPage::of(&long.ctl.log[..n as usize], 0).encode();
        println!("| log page, {n} event(s) | {} | | |", page.len());
    }
    println!(
        "| message 3 payload: card and credential | {} | | |",
        message3(&Card::of(&i.credential, None), &i.credential).len()
    );
    println!("| fetch request | {FETCH_REQUEST_LEN} | | |");
    for p in [&r, &long] {
        let card = Card::of(&p.credential, None);
        let request = fetch_request(&card, 0);
        let answer = answer_fetch(&request, &[&p.credential], &p.ctl.log, &p.credential).unwrap();
        println!(
            "| fetch answer, page of {} event(s) and credential | {} | | |",
            p.ctl.log.len(),
            answer.len()
        );
    }
    println!(
        "| most one connection carries in pages: {MAX_EVENTS_PER_CONNECTION} events | {} | | |",
        MAX_EVENTS_PER_CONNECTION / MAX_PAGE_EVENTS * MAX_PAGE_LEN
    );
    let state = COMPOSITE_PK_LEN + 32 + 8 + 32 + 32;
    println!("| what a contact keeps of an identity: the state | {state} | | |");
    println!(
        "| and for each event of its log: the event and its digest | {} | | |",
        EVENT_LEN + 32
    );
    println!();

    // ---------------------------------------------------------------- handshakes
    let held_i = Known::first(&LogPage::of(&i.ctl.log, 0), &i.ctl.identity()).unwrap();
    println!("## Handshake messages and the initiator's log (hybrid XK, ML-KEM-1024)\n");
    println!("| Connection | Messages 1-4 / log frames (bytes) | Total | Cells of 498 |");
    println!("| --- | --- | ---: | ---: |");
    row(
        "first contact, initiator's log of 1 event",
        &handshake(&i, &r, None),
    );
    row(
        "reconnection, initiator's log of 1 event",
        &handshake(&i, &r, Some(&held_i)),
    );
    row(
        "first contact, initiator's log of 8 events",
        &handshake(&long, &r, None),
    );
    println!();

    // ---------------------------------------------------------------- CPU
    const N: usize = 201;
    println!("## CPU (median microseconds, {N} runs)\n");
    println!("| Operation | us |");
    println!("| --- | ---: |");
    let a = Authority::generate();
    let msg = [7u8; 200];
    let sig = a.sign(b"credential", &msg);
    println!(
        "| composite sign (ML-DSA-65 + Ed25519) | {:.0} |",
        median_us(N, || {
            black_box(a.sign(b"credential", &msg));
        })
    );
    println!(
        "| composite verify | {:.0} |",
        median_us(N, || {
            assert!(composite_verify(&a.public(), b"credential", &msg, &sig));
        })
    );
    println!(
        "| derive the rotation keys from a recovery kit | {:.0} |",
        median_us(N, || {
            black_box(kit.authority());
        })
    );
    let card_r = Card::of(&r.credential, None);
    let request = fetch_request(&card_r, 0);
    let answer = answer_fetch(&request, &[&r.credential], &r.ctl.log, &r.credential).unwrap();
    println!(
        "| make a fetch request | {:.0} |",
        median_us(N, || {
            black_box(fetch_request(&card_r, 0));
        })
    );
    println!(
        "| answer a valid fetch request (seal a page of 1 event and the credential) | {:.0} |",
        median_us(N, || {
            black_box(answer_fetch(
                &request,
                &[&r.credential],
                &r.ctl.log,
                &r.credential,
            ));
        })
    );
    let junk: [u8; FETCH_REQUEST_LEN] = random();
    println!(
        "| refuse an invalid fetch request (two credentials accepted) | {:.1} |",
        median_us(N, || {
            black_box(answer_fetch(
                &junk,
                &[&r.credential, &r.credential],
                &r.ctl.log,
                &r.credential,
            ));
        })
    );
    println!(
        "| open a fetch answer and verify its page of 1 event and credential | {:.0} |",
        median_us(N, || {
            let (page, c) = open_fetch(&card_r, &request, &answer).unwrap();
            Known::first(&page, &card_r.identity)
                .unwrap()
                .verify_against(&card_r, &c)
                .unwrap();
        })
    );
    let page8 = LogPage::of(&long.ctl.log, 0);
    println!(
        "| verify a page of {MAX_PAGE_EVENTS} events (the most one page asks) | {:.0} |",
        median_us(51, || {
            black_box(Known::first(&page8, &long.ctl.identity()).unwrap());
        })
    );
    // A responder that already holds the whole log does the same
    // verifications as one that holds nothing (THREAT_MODEL.md section 10.2).
    let mut held8 = Known::first(&page8, &long.ctl.identity()).unwrap();
    println!(
        "| offer a page of {MAX_PAGE_EVENTS} events the contact already holds (every signature checked) | {:.0} |",
        median_us(51, || {
            assert_eq!(held8.offer(&page8), Accept::Unchanged);
        })
    );
    let longest = peer(69);
    let follow_one_connection = || {
        let mut f = Follow::new(longest.ctl.identity(), None).unwrap();
        loop {
            match f.page(&LogPage::of(&longest.ctl.log, f.from())).unwrap() {
                Step::More => {}
                Step::OutOfBudget => break f.into_known().unwrap(),
                Step::Done => unreachable!(),
            }
        }
    };
    assert_eq!(follow_one_connection().state.count(), 57);
    println!(
        "| follow a log for one connection: {MAX_EVENTS_PER_CONNECTION} events taken, 57 verified (the most one connection asks) | {:.0} |",
        median_us(21, || {
            black_box(follow_one_connection());
        })
    );
    println!(
        "| reconnection: handshake, initiator's log of 1 known event and credential verified | {:.0} |",
        median_us(N, || {
            black_box(handshake(&i, &r, Some(&held_i)));
        })
    );
    println!(
        "| first contact: fetch answer opened and verified, handshake, initiator's page of 1 event and credential verified | {:.0} |",
        median_us(N, || {
            let (page, c) = open_fetch(&card_r, &request, &answer).unwrap();
            Known::first(&page, &card_r.identity)
                .unwrap()
                .verify_against(&card_r, &c)
                .unwrap();
            black_box(handshake(&i, &r, None));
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
    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    black_box(follow_one_connection());
    println!(
        "Following a log for one connection ({MAX_EVENTS_PER_CONNECTION} events taken, 57 kept) peaks at {:.0} KiB on the heap above what was held before: the events kept, with their digests, and one page at a time.\n",
        (PEAK.load(Ordering::Relaxed) - base) as f64 / 1024.0
    );
}
