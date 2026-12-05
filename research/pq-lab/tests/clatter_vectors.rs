//! The lab's patterns of Monolith Protocol v1 against the vectors `clatter` 2.3.0 wrote
//! (`results/vectors/clatter-hybrid.txt`, made by `xcheck/`): the same keys
//! and randomness must give the same bytes on the wire and the same first
//! transport frame. `clatter` is an independent implementation of the same
//! patterns and token rules; agreement checks the lab engine and the token
//! semantics the specification states, not their security.

use std::collections::HashMap;

use pq_lab::noise::{Handshake, Keys, Pattern, Protocol, Role};
use pq_lab::patterns::{MONOLITH_HYBRID_XK, MONOLITH_HYBRID_XX_PSK0};
use pq_lab::prims::{DhKeypair, KemAlg, KemKeypair};
use sha2::{Digest, Sha256};

const VECTORS: &str = include_str!("../results/vectors/clatter-hybrid.txt");

struct Stream {
    label: Vec<u8>,
    counter: u64,
    buf: Vec<u8>,
}

impl Stream {
    fn new(label: &[u8]) -> Self {
        Self {
            label: label.to_vec(),
            counter: 0,
            buf: Vec::new(),
        }
    }
    fn take<const N: usize>(&mut self) -> [u8; N] {
        while self.buf.len() < N {
            let block = Sha256::new()
                .chain_update(&self.label)
                .chain_update(self.counter.to_be_bytes())
                .finalize();
            self.buf.extend_from_slice(&block);
            self.counter += 1;
        }
        self.buf.drain(..N).collect::<Vec<u8>>().try_into().unwrap()
    }
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn section(name: &str) -> HashMap<String, Vec<u8>> {
    let start = VECTORS.find(&format!("[{name}]")).expect(name);
    VECTORS[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), unhex(v))
        })
        .collect()
}

fn dh(label: &[u8]) -> DhKeypair {
    DhKeypair::from_secret(Stream::new(label).take())
}

fn kem(label: &[u8]) -> KemKeypair {
    KemKeypair::from_seed(KemAlg::MlKem1024, Stream::new(label).take())
}

fn replay(pattern: Pattern, prekeys: bool) {
    let protocol = Protocol {
        pattern,
        kem: Some(KemAlg::MlKem1024),
    };
    let v = section(&protocol.name());
    let psk = v
        .get("psk")
        .map(|p| <[u8; 32]>::try_from(p.as_slice()).unwrap());
    let (rs, rsk) = (dh(b"responder static dh"), kem(b"responder static kem"));
    let mut i = Handshake::new(
        Role::Initiator,
        protocol.clone(),
        &v["prologue"],
        Keys {
            s: Some(dh(b"initiator static dh")),
            spq: Some(kem(b"initiator static kem")),
            rs: prekeys.then_some(rs.public),
            rspq: prekeys.then(|| rsk.public.clone()),
            psk,
        },
    )
    .unwrap();
    i.fixed_e = vec![dh(b"initiator ephemeral dh")];
    i.fixed_e1 = vec![kem(b"initiator ephemeral kem")];
    let mut r = Handshake::new(
        Role::Responder,
        protocol.clone(),
        &v["prologue"],
        Keys {
            s: Some(rs),
            spq: Some(rsk),
            rs: None,
            rspq: None,
            psk,
        },
    )
    .unwrap();
    r.fixed_e = vec![dh(b"responder ephemeral dh")];
    r.fixed_e1 = vec![kem(b"responder ephemeral kem")];
    // Each side draws its encapsulation randomness from its own copy of the
    // handshake stream.
    let mut stream = Stream::new(b"pq-lab handshake randomness");
    let m: Vec<[u8; 32]> = (0..2).map(|_| stream.take()).collect();
    i.fixed_m = m.clone();
    r.fixed_m = m;

    for index in 0..protocol.pattern.messages.len() {
        let payload = if index == 2 {
            v["card"].clone()
        } else {
            Vec::new()
        };
        let expected = &v[&format!("message{}", index + 1)];
        let ours = if index % 2 == 0 {
            let ours = i.write(&payload).unwrap();
            assert_eq!(r.read(&ours).unwrap(), payload);
            ours
        } else {
            let ours = r.write(&payload).unwrap();
            assert_eq!(i.read(&ours).unwrap(), payload);
            ours
        };
        assert_eq!(&ours, expected, "{} message {}", protocol.name(), index + 1);
    }
    let mut t = i.into_transport().unwrap();
    assert_eq!(
        t.send.encrypt_with_ad(&[], b"first frame"),
        v["frame1"],
        "{} frame",
        protocol.name()
    );
}

#[test]
fn the_hybrid_xk_gives_the_bytes_of_clatter() {
    replay(MONOLITH_HYBRID_XK, true);
}

#[test]
fn the_hybrid_xx_psk0_gives_the_bytes_of_clatter() {
    replay(MONOLITH_HYBRID_XX_PSK0, false);
}
