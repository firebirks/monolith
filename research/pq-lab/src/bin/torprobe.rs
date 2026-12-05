//! Times the handshakes of the study over a real stream: plain TCP, or an
//! onion service reached through a Tor SOCKS5 port.
//!
//!     torprobe serve <listen-addr>
//!     torprobe dial <socks-addr | direct> <host> <port> <rounds>
//!
//! Both sides derive the same parties from fixed seeds, so the dialer
//! holds the server's card without an exchange. Each connection runs one
//! handshake of the construction named by its first byte, then one
//! transport frame each way. The dialer prints one CSV line per round:
//! construction, round, connect ms, handshake ms (until the initiator has
//! processed its last handshake message), confirmed ms (until it has the
//! responder's reply frame, which the responder sends only after it has
//! authenticated the initiator), and the handshake bytes.
//!
//! The product's lint configuration forbids direct sockets, which only its
//! Tor crate may open. This research tool is not part of the product and
//! opens them on purpose.

#![allow(clippy::disallowed_methods)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Instant;

use pq_lab::card::{CardKind, Identity, LabCard, TransportCard, TransportKeys};
use pq_lab::hybrid::{
    CREDENTIAL_LEN, Card, Controller, Credential, FETCH_REQUEST_LEN, KeyEvent, Known, LogPage,
    SUITE, TransportPair, answer_fetch, fetch_request, initiator_pages, message3, open_fetch,
    read_message3, transport_commitment,
};
use pq_lab::noise::Protocol;
use pq_lab::noise::{Handshake, Keys, Role};
use pq_lab::patterns::{MONOLITH_HYBRID_XK, MONOLITH_HYBRID_XX_PSK0};
use pq_lab::prims::KemAlg;
use pq_lab::prims::{DhKeypair, KemKeypair, SigAlg, SigKeypair};
use pq_lab::scenario::{self, Construction, Party};
use sha2::{Digest, Sha256};

fn seed<const N: usize>(c: &Construction, who: u8, purpose: &str) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let d = Sha256::new()
            .chain_update(b"pq-lab torprobe")
            .chain_update(c.label)
            .chain_update([who, i as u8])
            .chain_update(purpose)
            .finalize();
        chunk.copy_from_slice(&d[..chunk.len()]);
    }
    out
}

fn party(c: &Construction, who: u8) -> Party {
    let identity = Identity {
        ed: SigKeypair::from_seed(SigAlg::Ed25519, seed(c, who, "ed")),
        pq: match c.card {
            CardKind::Classic => None,
            CardKind::Hybrid(alg) => Some(SigKeypair::from_seed(alg, seed(c, who, "pq"))),
        },
    };
    let transport = TransportKeys {
        dh: DhKeypair::from_secret(seed(c, who, "dh")),
        kem: c
            .static_kem()
            .map(|alg| KemKeypair::from_seed(alg, seed(c, who, "kem"))),
    };
    let card = LabCard::issue(c.card, &identity, &TransportCard::from(&transport), 1);
    Party {
        identity,
        transport,
        card,
    }
}

fn prologue(responder: &LabCard) -> Vec<u8> {
    let mut p = b"LAB-SESSION-V2".to_vec();
    p.extend_from_slice(&responder.fingerprint());
    p
}

fn send(s: &mut TcpStream, data: &[u8]) {
    s.write_all(&(data.len() as u32).to_be_bytes()).unwrap();
    s.write_all(data).unwrap();
}

fn recv(s: &mut TcpStream) -> Vec<u8> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut data = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut data).unwrap();
    data
}

fn try_recv(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len).ok()?;
    let n = u32::from_be_bytes(len) as usize;
    if n > 1 << 20 {
        return None;
    }
    let mut data = vec![0u8; n];
    s.read_exact(&mut data).ok()?;
    Some(data)
}

fn serve(addr: &str) {
    let all = scenario::constructions();
    // Every party is made before the first connection, so that no key
    // generation falls inside a timed handshake.
    let parties: Vec<(Party, Party)> = all.iter().map(|c| (party(c, 0), party(c, 1))).collect();
    let hybrid = HybridResponder::new();
    std::fs::write(
        hybrid_card_path(),
        Card::of(&hybrid.credential, None).encode(),
    )
    .unwrap();
    let listener = TcpListener::bind(addr).unwrap();
    eprintln!("serving on {addr}");
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        s.set_nodelay(true).unwrap();
        let mut index = [0u8; 1];
        if s.read_exact(&mut index).is_err() {
            continue;
        }
        if index[0] >= 200 {
            hybrid_serve(&mut s, index[0], &hybrid);
            continue;
        }
        let c = &all[usize::from(index[0])];
        let (alice, bob) = &parties[usize::from(index[0])];
        let keys = Keys {
            s: Some(bob.transport.dh.clone()),
            spq: bob.transport.kem.clone(),
            rs: None,
            rspq: None,
            psk: Some(pq_lab::scenario::card_psk(&bob.card)),
        };
        let mut r = Handshake::new(
            Role::Responder,
            c.protocol.clone(),
            &prologue(&bob.card),
            keys,
        )
        .unwrap();
        for i in 0..c.protocol.pattern.messages.len() {
            if i % 2 == 0 {
                r.read(&recv(&mut s)).unwrap();
                if i == c.protocol.pattern.card_message() {
                    assert!(alice.card.verify());
                }
            } else {
                send(&mut s, &r.write(&[]).unwrap());
            }
        }
        let mut t = r.into_transport().unwrap();
        let ping = t.recv.decrypt_with_ad(&[], &recv(&mut s)).unwrap();
        send(&mut s, &t.send.encrypt_with_ad(&[], &ping));
    }
}

fn connect(socks: &str, host: &str, port: u16) -> TcpStream {
    if socks == "direct" {
        let s = TcpStream::connect((host, port)).unwrap();
        s.set_nodelay(true).unwrap();
        return s;
    }
    let mut s = TcpStream::connect(socks).unwrap();
    s.set_nodelay(true).unwrap();
    s.write_all(&[5, 1, 0]).unwrap();
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).unwrap();
    assert_eq!(reply, [5, 0], "SOCKS method");
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).unwrap();
    let mut head = [0u8; 4];
    s.read_exact(&mut head).unwrap();
    assert_eq!(head[1], 0, "SOCKS reply {}", head[1]);
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        _ => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).unwrap();
            usize::from(n[0]) + 2
        }
    };
    let mut skip = vec![0u8; rest];
    s.read_exact(&mut skip).unwrap();
    s
}

fn dial(socks: &str, host: &str, port: u16, rounds: usize) {
    println!("construction,round,connect_ms,handshake_ms,confirmed_ms,handshake_bytes");
    for (index, c) in scenario::constructions().iter().enumerate() {
        let (alice, bob) = (party(c, 0), party(c, 1));
        for round in 0..rounds {
            let t0 = Instant::now();
            let mut s = connect(socks, host, port);
            let connected = t0.elapsed();
            let t1 = Instant::now();
            s.write_all(&[index as u8]).unwrap();
            let keys = Keys {
                s: Some(alice.transport.dh.clone()),
                spq: alice.transport.kem.clone(),
                rs: Some(bob.card.dh_pk),
                rspq: bob.card.kem_pk.clone(),
                psk: Some(pq_lab::scenario::card_psk(&bob.card)),
            };
            let mut i = Handshake::new(
                Role::Initiator,
                c.protocol.clone(),
                &prologue(&bob.card),
                keys,
            )
            .unwrap();
            let mut bytes = 0;
            for m in 0..c.protocol.pattern.messages.len() {
                if m % 2 == 0 {
                    let payload = if m == c.protocol.pattern.card_message() {
                        vec![0x5a; c.card_payload_len()]
                    } else {
                        Vec::new()
                    };
                    let msg = i.write(&payload).unwrap();
                    bytes += msg.len();
                    send(&mut s, &msg);
                } else {
                    let msg = recv(&mut s);
                    bytes += msg.len();
                    i.read(&msg).unwrap();
                }
            }
            let handshake = t1.elapsed();
            let mut t = i.into_transport().unwrap();
            send(&mut s, &t.send.encrypt_with_ad(&[], b"ping"));
            let pong = t.recv.decrypt_with_ad(&[], &recv(&mut s)).unwrap();
            assert_eq!(pong, b"ping");
            let confirmed = t1.elapsed();
            println!(
                "\"{}\",{},{:.1},{:.1},{:.1},{}",
                c.label,
                round,
                connected.as_secs_f64() * 1e3,
                handshake.as_secs_f64() * 1e3,
                confirmed.as_secs_f64() * 1e3,
                bytes
            );
        }
    }
}

// ------------------------------------------------------------ Monolith Protocol v1 (hybrid)

const HYBRID_FIRST: u8 = 200;
const HYBRID_RECONNECT: u8 = 201;
const HYBRID_XX_FIRST: u8 = 202;

fn hybrid_card_path() -> std::path::PathBuf {
    std::env::temp_dir().join("pqlab-hybrid-card.bin")
}

struct HybridResponder {
    transport: TransportPair,
    credential: Credential,
    log: Vec<KeyEvent>,
}

impl HybridResponder {
    fn new() -> Self {
        let ctl = Controller::incept();
        let transport = TransportPair::generate();
        let credential = Credential::issue(&ctl, &transport, 1, pq_lab::prims::random());
        Self {
            transport,
            credential,
            log: ctl.log.clone(),
        }
    }
}

fn hybrid_protocol(pattern: pq_lab::noise::Pattern) -> Protocol {
    Protocol {
        pattern,
        kem: Some(KemAlg::MlKem1024),
    }
}

fn hybrid_prologue(card: &Card) -> Vec<u8> {
    let mut p = pq_lab::hybrid::LABEL_SESSION.to_vec();
    p.push(SUITE);
    p.extend_from_slice(&card.identity);
    p
}

fn hybrid_psk(card: &Card) -> [u8; 32] {
    Sha256::new()
        .chain_update(pq_lab::hybrid::LABEL_CARD_PSK)
        .chain_update(card.identity)
        .chain_update(card.transport)
        .finalize()
        .into()
}

/// Message 2's payload in the XXpsk0 alternative: the responder's first
/// page and credential, as a fetch answer carries them.
fn hybrid_bundle(log: &[KeyEvent], c: &Credential) -> Vec<u8> {
    [LogPage::of(log, 0).encode(), c.encode()].concat()
}

fn read_hybrid_bundle(b: &[u8]) -> (LogPage, Credential) {
    let (page, c) = b.split_at(b.len() - CREDENTIAL_LEN);
    (
        LogPage::decode(page).unwrap(),
        Credential::decode(c).unwrap(),
    )
}

/// The responder of the hybrid protocol flows. A request that does not verify
/// ends the stream, as a failed handshake does.
fn hybrid_serve(s: &mut TcpStream, mode: u8, hybrid: &HybridResponder) {
    let card = Card::of(&hybrid.credential, None);
    if mode == HYBRID_FIRST {
        let Some(request) = try_recv(s) else { return };
        if request.len() != FETCH_REQUEST_LEN {
            return;
        }
        let Some(answer) = answer_fetch(
            &request,
            &[&hybrid.credential],
            &hybrid.log,
            &hybrid.credential,
        ) else {
            return;
        };
        send(s, &answer);
    }
    let pattern = if mode == HYBRID_XX_FIRST {
        MONOLITH_HYBRID_XX_PSK0
    } else {
        MONOLITH_HYBRID_XK
    };
    let keys = Keys {
        s: Some(hybrid.transport.dh.clone()),
        spq: Some(hybrid.transport.kem.clone()),
        rs: None,
        rspq: None,
        psk: Some(hybrid_psk(&card)),
    };
    let mut r = Handshake::new(
        Role::Responder,
        hybrid_protocol(pattern),
        &hybrid_prologue(&card),
        keys,
    )
    .unwrap();
    let mut initiator = None;
    for i in 0..4 {
        if i % 2 == 0 {
            let Some(m) = try_recv(s) else { return };
            let Ok(payload) = r.read(&m) else { return };
            if i == 2 {
                // The initiator's card and credential, the same on every
                // connection; its log follows in the first transport frame.
                let Ok(got) = read_message3(&payload) else {
                    return;
                };
                initiator = Some(got);
            }
        } else {
            // Message 4 carries nothing.
            let payload = if i == 1 && mode == HYBRID_XX_FIRST {
                hybrid_bundle(&hybrid.log, &hybrid.credential)
            } else {
                Vec::new()
            };
            send(s, &r.write(&payload).unwrap());
        }
    }
    let (card_i, c_i) = initiator.unwrap();
    // The credential's transport keys are the ones the handshake proved.
    if transport_commitment(&c_i.dh, &c_i.kem)
        != transport_commitment(&r.remote_static().unwrap(), r.remote_static_pq().unwrap())
    {
        return;
    }
    let mut t = r.into_transport().unwrap();
    // The first frame: the initiator's log from the inception (one page,
    // for a log of one event), then its credential checked against the
    // log and its card.
    let Some(frame) = try_recv(s) else { return };
    let Ok(page) = t.recv.decrypt_with_ad(&[], &frame) else {
        return;
    };
    let Ok(page) = LogPage::decode(&page) else {
        return;
    };
    let Ok(known) = Known::first(&page, &card_i.identity) else {
        return;
    };
    if known.verify_against(&card_i, &c_i).is_err() {
        return;
    }
    send(s, &t.send.encrypt_with_ad(&[], b"ok"));
}

/// One fetch of a log of one event: the request, the answer, and the page
/// and credential verified against the card. Returns the bytes exchanged
/// and the credential.
fn hybrid_fetch(s: &mut TcpStream, card: &Card) -> (usize, Credential) {
    let request = fetch_request(card, 0);
    send(s, &request);
    let answer = recv(s);
    let (page, c) = open_fetch(card, &request, &answer).unwrap();
    assert_eq!(page.count, 1);
    Known::first(&page, &card.identity)
        .unwrap()
        .verify_against(card, &c)
        .unwrap();
    (request.len() + answer.len(), c)
}

fn dial_hybrid(socks: &str, host: &str, port: u16, rounds: usize) {
    let card = Card::decode(&std::fs::read(hybrid_card_path()).unwrap()).unwrap();
    // The initiator's own identity.
    let ctl = Controller::incept();
    let own = TransportPair::generate();
    let own_cred = Credential::issue(&ctl, &own, 1, pq_lab::prims::random());
    let own_m3 = message3(&Card::of(&own_cred, None), &own_cred);
    // One untimed fetch, so that the reconnection has the keys cached.
    let cached = {
        let mut s = connect(socks, host, port);
        s.write_all(&[HYBRID_FIRST]).unwrap();
        hybrid_fetch(&mut s, &card).1
    };
    println!("construction,round,connect_ms,handshake_ms,confirmed_ms,handshake_bytes");
    for (mode, label) in [
        (
            HYBRID_FIRST,
            "hybrid first contact: fetch, then hybridXK, then the initiator's log",
        ),
        (
            HYBRID_RECONNECT,
            "hybrid reconnection: hybridXK, keys cached, then the initiator's log",
        ),
        (
            HYBRID_XX_FIRST,
            "hybrid first contact without fetch: hybridXXpsk0, the responder's log in message 2",
        ),
    ] {
        for round in 0..rounds {
            let t0 = Instant::now();
            let mut s = connect(socks, host, port);
            let connected = t0.elapsed();
            let t1 = Instant::now();
            s.write_all(&[mode]).unwrap();
            let mut bytes = 0;
            let mut responder = cached.clone();
            if mode == HYBRID_FIRST {
                let (n, c) = hybrid_fetch(&mut s, &card);
                bytes += n;
                responder = c;
            }
            let (pattern, rs, rspq) = if mode == HYBRID_XX_FIRST {
                (MONOLITH_HYBRID_XX_PSK0, None, None)
            } else {
                (
                    MONOLITH_HYBRID_XK,
                    Some(responder.dh),
                    Some(responder.kem.clone()),
                )
            };
            let keys = Keys {
                s: Some(own.dh.clone()),
                spq: Some(own.kem.clone()),
                rs,
                rspq,
                psk: Some(hybrid_psk(&card)),
            };
            let mut i = Handshake::new(
                Role::Initiator,
                hybrid_protocol(pattern),
                &hybrid_prologue(&card),
                keys,
            )
            .unwrap();
            for m in 0..4 {
                if m % 2 == 0 {
                    let payload = if m == 2 { own_m3.clone() } else { Vec::new() };
                    let msg = i.write(&payload).unwrap();
                    bytes += msg.len();
                    send(&mut s, &msg);
                } else {
                    let msg = recv(&mut s);
                    bytes += msg.len();
                    let payload = i.read(&msg).unwrap();
                    if m == 1 && mode == HYBRID_XX_FIRST {
                        // The responder's page and credential, checked
                        // against the card and against the static keys the
                        // handshake carried.
                        let (page, c) = read_hybrid_bundle(&payload);
                        Known::first(&page, &card.identity)
                            .unwrap()
                            .verify_against(&card, &c)
                            .unwrap();
                        assert_eq!(
                            transport_commitment(&c.dh, &c.kem),
                            transport_commitment(
                                &i.remote_static().unwrap(),
                                i.remote_static_pq().unwrap()
                            )
                        );
                    }
                }
            }
            let handshake = t1.elapsed();
            let mut t = i.into_transport().unwrap();
            // The first frame: the initiator's log, one page here.
            for page in initiator_pages(&ctl.log) {
                send(&mut s, &t.send.encrypt_with_ad(&[], &page.encode()));
            }
            assert_eq!(t.recv.decrypt_with_ad(&[], &recv(&mut s)).unwrap(), b"ok");
            let confirmed = t1.elapsed();
            println!(
                "\"{label}\",{round},{:.1},{:.1},{:.1},{bytes}",
                connected.as_secs_f64() * 1e3,
                handshake.as_secs_f64() * 1e3,
                confirmed.as_secs_f64() * 1e3
            );
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") => serve(&args[2]),
        Some("dial") => dial(
            &args[2],
            &args[3],
            args[4].parse().unwrap(),
            args[5].parse().unwrap(),
        ),
        Some("dial-hybrid") => dial_hybrid(
            &args[2],
            &args[3],
            args[4].parse().unwrap(),
            args[5].parse().unwrap(),
        ),
        _ => eprintln!(
            "usage: torprobe serve <addr> | dial | dial-hybrid <socks|direct> <host> <port> <rounds>"
        ),
    }
}
