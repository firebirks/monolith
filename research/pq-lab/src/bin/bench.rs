//! Measurements for the research document: primitive costs, handshake sizes,
//! CPU time and heap, card sizes and QR codes, and a latency model over Tor.
//!
//! Run with `cargo run --release --bin bench`. Output is Markdown.

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use pq_lab::card::{self, Layout as CardLayout};
use pq_lab::noise::{Handshake, Keys, Role};
use pq_lab::prims::{self, DhKeypair, KemAlg, SigAlg, SigKeypair, random};
use pq_lab::scenario::{self, Construction, Party};

// ------------------------------------------------------------ allocator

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

// ------------------------------------------------------------ timing

/// Median of `n` runs of `f`, in microseconds.
fn median_us(n: usize, mut f: impl FnMut()) -> f64 {
    for _ in 0..n.min(20) {
        f();
    }
    let mut samples: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[n / 2]
}

fn row(name: &str, keygen: f64, op1: f64, op2: f64) {
    println!("| {name} | {keygen:.1} | {op1:.1} | {op2:.1} |");
}

fn primitives() {
    const N: usize = 2001;
    println!("## Primitives (median microseconds, {N} runs)\n");
    println!("| Primitive | Key generation | Encapsulate / sign / DH | Decapsulate / verify |");
    println!("| --- | ---: | ---: | ---: |");
    let a = DhKeypair::generate();
    let b = DhKeypair::generate();
    row(
        "X25519",
        median_us(N, || {
            black_box(DhKeypair::from_secret(random()));
        }),
        median_us(N, || {
            black_box(a.dh(&b.public).unwrap());
        }),
        f64::NAN,
    );
    let msg = [7u8; 187];
    let ed = SigKeypair::generate(SigAlg::Ed25519);
    let ed_sig = ed.sign(b"", &msg);
    row(
        "Ed25519",
        median_us(N, || {
            black_box(SigKeypair::from_seed(SigAlg::Ed25519, random()));
        }),
        median_us(N, || {
            black_box(ed.sign(b"", &msg));
        }),
        median_us(N, || {
            assert!(prims::verify(
                SigAlg::Ed25519,
                &ed.public,
                b"",
                &msg,
                &ed_sig
            ));
        }),
    );
    macro_rules! kem {
        ($name:expr, $set:ident) => {{
            let dk = ml_kem::$set::DecapsulationKey::from_seed(random::<64>().into());
            let ek = dk.encapsulation_key().clone();
            let (ct, _) = ek.encapsulate_deterministic(&random::<32>().into());
            row(
                $name,
                median_us(N, || {
                    let dk = ml_kem::$set::DecapsulationKey::from_seed(random::<64>().into());
                    black_box(dk.encapsulation_key().to_bytes());
                }),
                median_us(N, || {
                    black_box(ek.encapsulate_deterministic(&random::<32>().into()));
                }),
                median_us(N, || {
                    black_box(dk.decapsulate(&ct));
                }),
            );
        }};
    }
    kem!("ML-KEM-768", ml_kem_768);
    kem!("ML-KEM-1024", ml_kem_1024);
    fn dsa<P: MlDsaParams>(name: &str, alg: SigAlg) {
        let msg = [7u8; 187];
        let kp = SigKeypair::generate(alg);
        let sig = kp.sign(b"ctx", &msg);
        row(
            name,
            median_us(N, || {
                let sk = ml_dsa::ExpandedSigningKey::<P>::from_seed(&random::<32>().into());
                black_box(sk.verifying_key());
            }),
            median_us(N, || {
                black_box(kp.sign(b"ctx", &msg));
            }),
            median_us(N, || {
                assert!(prims::verify(alg, &kp.public, b"ctx", &msg, &sig));
            }),
        );
    }
    dsa::<MlDsa44>("ML-DSA-44 (hedged)", SigAlg::MlDsa44);
    dsa::<MlDsa65>("ML-DSA-65 (hedged)", SigAlg::MlDsa65);
    dsa::<MlDsa87>("ML-DSA-87 (hedged)", SigAlg::MlDsa87);
    println!();
}

// ------------------------------------------------------------ handshakes

struct Run {
    sizes: Vec<usize>,
    initiator_us: f64,
    responder_us: f64,
}

/// One complete handshake between two parties, timing each side, with the
/// responder's check of the initiator's card.
fn handshake(c: &Construction, alice: &Party, bob: &Party) -> Run {
    let mut prologue = b"LAB-SESSION-V2".to_vec();
    prologue.extend_from_slice(&bob.card.fingerprint());
    let keys_i = Keys {
        s: Some(alice.transport.dh.clone()),
        spq: alice.transport.kem.clone(),
        rs: Some(bob.card.dh_pk),
        rspq: bob.card.kem_pk.clone(),
        psk: Some(pq_lab::scenario::card_psk(&bob.card)),
    };
    let keys_r = Keys {
        s: Some(bob.transport.dh.clone()),
        spq: bob.transport.kem.clone(),
        rs: None,
        rspq: None,
        psk: Some(pq_lab::scenario::card_psk(&bob.card)),
    };
    let (mut ti, mut tr) = (0.0, 0.0);
    let t = Instant::now();
    let mut i = Handshake::new(Role::Initiator, c.protocol.clone(), &prologue, keys_i).unwrap();
    ti += t.elapsed().as_secs_f64();
    let t = Instant::now();
    let mut r = Handshake::new(Role::Responder, c.protocol.clone(), &prologue, keys_r).unwrap();
    tr += t.elapsed().as_secs_f64();
    let mut sizes = Vec::new();
    let card_bytes = vec![0x5a; c.card_payload_len()];
    for index in 0..c.protocol.pattern.messages.len() {
        let payload = if index == c.protocol.pattern.card_message() {
            card_bytes.clone()
        } else {
            Vec::new()
        };
        let (from, to, tf, tt) = if index % 2 == 0 {
            (&mut i, &mut r, &mut ti, &mut tr)
        } else {
            (&mut r, &mut i, &mut tr, &mut ti)
        };
        let t = Instant::now();
        let m = from.write(&payload).unwrap();
        *tf += t.elapsed().as_secs_f64();
        let t = Instant::now();
        to.read(&m).unwrap();
        if index == c.protocol.pattern.card_message() {
            assert!(alice.card.verify());
        }
        *tt += t.elapsed().as_secs_f64();
        sizes.push(m.len());
    }
    black_box((i.into_transport().unwrap(), r.into_transport().unwrap()));
    Run {
        sizes,
        initiator_us: ti * 1e6,
        responder_us: tr * 1e6,
    }
}

fn handshakes() {
    const N: usize = 301;
    println!(
        "## Handshakes ({N} runs each, median; message 3 carries a payload of the size of the initiator's card and what checks it, see `card_payload_len`; the responder's time includes verifying the card)\n"
    );
    println!(
        "| Construction | Messages (bytes) | Total | Cells (498 / 488) | Initiator us | Responder us | Heap peak KiB |"
    );
    println!("| --- | --- | ---: | --- | ---: | ---: | ---: |");
    for c in scenario::constructions() {
        let alice = Party::new(&c);
        let bob = Party::new(&c);
        let mut runs: Vec<Run> = (0..N).map(|_| handshake(&c, &alice, &bob)).collect();
        let sizes = runs[0].sizes.clone();
        runs.sort_by(|a, b| {
            (a.initiator_us + a.responder_us).total_cmp(&(b.initiator_us + b.responder_us))
        });
        let mid = &runs[N / 2];
        let base = CURRENT.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        black_box(handshake(&c, &alice, &bob));
        let heap = (PEAK.load(Ordering::Relaxed) - base) as f64 / 1024.0;
        let total: usize = sizes.iter().sum();
        let cells = |per: usize| sizes.iter().map(|s| s.div_ceil(per)).sum::<usize>();
        println!(
            "| {} | {} | {} | {} / {} | {:.0} | {:.0} | {:.1} |",
            c.label,
            sizes
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" / "),
            total,
            cells(498),
            cells(488),
            mid.initiator_us,
            mid.responder_us,
            heap
        );
    }
    println!();
}

// ------------------------------------------------------------ cards

fn cards() {
    println!("## Card layouts (one endpoint, with an invitation capability)\n");
    println!(
        "| Layout | Card bytes | Text chars | QR (text) L / M / Q | QR (binary) M | Fetched before first contact |"
    );
    println!("| --- | ---: | ---: | --- | --- | ---: |");
    let mut layouts: Vec<CardLayout> = vec![card::layout_classical()];
    for sig in [SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87] {
        for kem in [KemAlg::MlKem768, KemAlg::MlKem1024] {
            layouts.push(card::layout_full(sig, kem));
        }
    }
    for sig in [SigAlg::MlDsa44, SigAlg::MlDsa65, SigAlg::MlDsa87] {
        layouts.push(card::layout_commit_signed(sig, KemAlg::MlKem768));
        layouts.push(card::layout_commit_only(sig, KemAlg::MlKem768));
    }
    for l in layouts {
        let bytes: Vec<u8> = (0..l.len()).map(|i| (i * 131 % 251) as u8).collect();
        let text = card::text_form(&bytes);
        let v = |level| {
            card::qr_version(text.as_bytes(), level).map_or("none".to_owned(), |v| v.to_string())
        };
        let vb = card::qr_version(&bytes, qrcode::EcLevel::M)
            .map_or("none".to_owned(), |v| v.to_string());
        println!(
            "| {} | {} | {} | {} / {} / {} | {} | {} |",
            l.name,
            l.len(),
            text.len(),
            v(qrcode::EcLevel::L),
            v(qrcode::EcLevel::M),
            v(qrcode::EcLevel::Q),
            vb,
            l.bundle
        );
    }
    println!();
}

fn main() {
    println!("# pq-lab measurements\n");
    println!(
        "Target: {} {}; processor: {}.\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown".into())
    );
    primitives();
    handshakes();
    cards();
}
