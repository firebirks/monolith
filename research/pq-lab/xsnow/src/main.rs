//! Writes `results/vectors/snow-xk.txt`: complete classical handshakes of
//! `Noise_XK_25519_ChaChaPoly_SHA256` run by `snow` 0.10.0 from
//! deterministic keys, with transport messages in both directions after
//! them.
//!
//! The product's handshake engine for Monolith Protocol v1
//! (`crates/monolith-session/src/v1`) replays them in its tests with a
//! test-only XK driver over its own SymmetricState and CipherState: the
//! Noise core that the hybrid pattern uses is then checked against a
//! second implementation besides `clatter`, including the padded protocol
//! name of 32 bytes, which the hybrid name (48 bytes, hashed) does not
//! reach.
//!
//! Every key is the stream of a label: SHA-256 of the label and a
//! big-endian u64 counter, block after block.

use sha2::{Digest, Sha256};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::Builder;

const NAME: &str = "Noise_XK_25519_ChaChaPoly_SHA256";

fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter: u64 = 0;
    while out.len() < n {
        let mut h = Sha256::new();
        h.update(label.as_bytes());
        h.update(counter.to_be_bytes());
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(n);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The X25519 public key of a private key, by `snow`'s own resolver.
fn public(private: &[u8]) -> Vec<u8> {
    let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).unwrap();
    dh.set(private);
    dh.pubkey().to_vec()
}

struct Case<'a> {
    name: &'a str,
    prologue: Vec<u8>,
    payloads: [Vec<u8>; 3],
    initiator_to_responder: Vec<Vec<u8>>,
    responder_to_initiator: Vec<Vec<u8>>,
}

fn run(case: &Case) {
    let is = stream(&format!("{} initiator static", case.name), 32);
    let rs = stream(&format!("{} responder static", case.name), 32);
    let ie = stream(&format!("{} initiator ephemeral", case.name), 32);
    let re = stream(&format!("{} responder ephemeral", case.name), 32);
    let rs_public = public(&rs);

    let mut i = Builder::new(NAME.parse().unwrap())
        .prologue(&case.prologue)
        .unwrap()
        .local_private_key(&is)
        .unwrap()
        .remote_public_key(&rs_public)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&ie)
        .build_initiator()
        .unwrap();
    let mut r = Builder::new(NAME.parse().unwrap())
        .prologue(&case.prologue)
        .unwrap()
        .local_private_key(&rs)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&re)
        .build_responder()
        .unwrap();

    println!("[{}]", case.name);
    println!("protocol={NAME}");
    println!("prologue={}", hex(&case.prologue));
    println!("initiator_static={}", hex(&is));
    println!("initiator_static_public={}", hex(&public(&is)));
    println!("responder_static={}", hex(&rs));
    println!("responder_static_public={}", hex(&rs_public));
    println!("initiator_ephemeral={}", hex(&ie));
    println!("responder_ephemeral={}", hex(&re));

    let mut buf = vec![0u8; 65535];
    let mut out = vec![0u8; 65535];
    for (index, payload) in case.payloads.iter().enumerate() {
        let (from, to) = if index % 2 == 0 { (&mut i, &mut r) } else { (&mut r, &mut i) };
        let n = from.write_message(payload, &mut buf).unwrap();
        let m = to.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], payload.as_slice());
        println!("payload{}={}", index + 1, hex(payload));
        println!("message{}={}", index + 1, hex(&buf[..n]));
    }
    assert!(i.is_handshake_finished() && r.is_handshake_finished());
    assert_eq!(i.get_handshake_hash(), r.get_handshake_hash());
    assert_eq!(r.get_remote_static().unwrap(), public(&is).as_slice());
    println!("handshake_hash={}", hex(i.get_handshake_hash()));

    let mut ti = i.into_transport_mode().unwrap();
    let mut tr = r.into_transport_mode().unwrap();
    for (index, plain) in case.initiator_to_responder.iter().enumerate() {
        let n = ti.write_message(plain, &mut buf).unwrap();
        let m = tr.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], plain.as_slice());
        println!("i2r{}_plain={}", index + 1, hex(plain));
        println!("i2r{}={}", index + 1, hex(&buf[..n]));
    }
    for (index, plain) in case.responder_to_initiator.iter().enumerate() {
        let n = tr.write_message(plain, &mut buf).unwrap();
        let m = ti.read_message(&buf[..n], &mut out).unwrap();
        assert_eq!(&out[..m], plain.as_slice());
        println!("r2i{}_plain={}", index + 1, hex(plain));
        println!("r2i{}={}", index + 1, hex(&buf[..n]));
    }
    println!();
}

fn main() {
    println!("# Classical Noise XK vectors written by snow 0.10.0 (research/pq-lab/xsnow).");
    println!("# Keys: the stream of each label (SHA-256 of the label and a counter).");
    println!();

    let mut prologue = b"MONOLITH-V1-SESSION".to_vec();
    prologue.push(1);
    prologue.extend(stream("xk prologue identity", 32));
    run(&Case {
        name: "xk with a protocol prologue",
        prologue,
        payloads: [Vec::new(), Vec::new(), b"the initiator's card".to_vec()],
        initiator_to_responder: vec![b"first frame".to_vec(), b"second frame".to_vec()],
        responder_to_initiator: vec![b"reply".to_vec()],
    });
    run(&Case {
        name: "xk with payloads",
        prologue: Vec::new(),
        payloads: [
            b"one".to_vec(),
            b"two".to_vec(),
            stream("xk long payload", 1000),
        ],
        initiator_to_responder: vec![Vec::new(), stream("xk long frame", 4096), b"3".to_vec()],
        responder_to_initiator: vec![b"a".to_vec(), Vec::new()],
    });
}
