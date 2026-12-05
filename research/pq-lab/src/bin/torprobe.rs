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
use pq_lab::noise::{Handshake, Keys, Role};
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

fn serve(addr: &str) {
    let all = scenario::constructions();
    // Every party is made before the first connection, so that no key
    // generation falls inside a timed handshake.
    let parties: Vec<(Party, Party)> = all.iter().map(|c| (party(c, 0), party(c, 1))).collect();
    let listener = TcpListener::bind(addr).unwrap();
    eprintln!("serving on {addr}");
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        s.set_nodelay(true).unwrap();
        let mut index = [0u8; 1];
        if s.read_exact(&mut index).is_err() {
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
        _ => eprintln!("usage: torprobe serve <addr> | dial <socks|direct> <host> <port> <rounds>"),
    }
}
