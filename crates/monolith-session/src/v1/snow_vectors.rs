//! The Noise core of the engine against `snow`.
//!
//! `research/pq-lab/results/vectors/snow-xk.txt` holds classical handshakes
//! of `Noise_XK_25519_ChaChaPoly_SHA256` that `snow` 0.10.0 ran, written by
//! `research/pq-lab/xsnow`, a project of its own. They are replayed here by
//! an XK driver that exists only in this test, over the engine's
//! SymmetricState and CipherState: MixHash, MixKey, EncryptAndHash and
//! DecryptAndHash, the HKDF of Noise, the nonces, Split, and the padded
//! protocol name of 32 bytes. With the `clatter` vectors of the hybrid
//! handshake, the core is then checked against two implementations. The
//! classical XK is not a protocol of the product.

use x25519_dalek::{PublicKey, StaticSecret};

use super::symmetric::{CipherState, SymmetricState};

const VECTORS: &str = include_str!("../../../../research/pq-lab/results/vectors/snow-xk.txt");

struct Case {
    values: Vec<(String, Vec<u8>)>,
}

impl Case {
    fn get(&self, key: &str) -> &[u8] {
        &self
            .values
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("{key} missing"))
            .1
    }

    fn key(&self, key: &str) -> [u8; 32] {
        self.get(key).try_into().unwrap()
    }

    fn frames(&self, direction: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
        (1..)
            .map_while(|n| {
                let plain = self
                    .values
                    .iter()
                    .find(|(k, _)| *k == format!("{direction}{n}_plain"))?;
                Some((
                    plain.1.clone(),
                    self.get(&format!("{direction}{n}")).to_vec(),
                ))
            })
            .collect()
    }
}

fn cases() -> Vec<(String, Case)> {
    let mut out: Vec<(String, Case)> = Vec::new();
    for line in VECTORS.lines() {
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((name.to_owned(), Case { values: Vec::new() }));
        } else if let Some((k, v)) = line.split_once('=') {
            let bytes = if k == "protocol" {
                v.as_bytes().to_vec()
            } else {
                (0..v.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&v[i..i + 2], 16).unwrap())
                    .collect()
            };
            out.last_mut().unwrap().1.values.push((k.to_owned(), bytes));
        }
    }
    out
}

fn dh(secret: &[u8; 32], public: &[u8]) -> [u8; 32] {
    let public: [u8; 32] = public.try_into().unwrap();
    StaticSecret::from(*secret)
        .diffie_hellman(&PublicKey::from(public))
        .to_bytes()
}

fn public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// One side of XK: `<- s ... -> e, es  <- e, ee  -> s, se`.
struct Side {
    ss: SymmetricState,
    s: [u8; 32],
    e: [u8; 32],
    rs: Option<[u8; 32]>,
    re: Option<[u8; 32]>,
}

impl Side {
    fn new(case: &Case, initiator: bool) -> Self {
        let mut ss = SymmetricState::new(case.get("protocol"));
        ss.mix_hash(case.get("prologue"));
        // The pre-message: the responder's static key.
        ss.mix_hash(case.get("responder_static_public"));
        let (s, e, rs) = if initiator {
            (
                case.key("initiator_static"),
                case.key("initiator_ephemeral"),
                Some(case.key("responder_static_public")),
            )
        } else {
            (
                case.key("responder_static"),
                case.key("responder_ephemeral"),
                None,
            )
        };
        Self {
            ss,
            s,
            e,
            rs,
            re: None,
        }
    }

    fn write(&mut self, index: usize, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match index {
            0 => {
                // -> e, es
                let e = public(&self.e);
                out.extend_from_slice(&e);
                self.ss.mix_hash(&e);
                self.ss.mix_key(&dh(&self.e, &self.rs.unwrap())).unwrap();
            }
            1 => {
                // <- e, ee
                let e = public(&self.e);
                out.extend_from_slice(&e);
                self.ss.mix_hash(&e);
                self.ss.mix_key(&dh(&self.e, &self.re.unwrap())).unwrap();
            }
            _ => {
                // -> s, se
                out.extend(self.ss.encrypt_and_hash(&public(&self.s)).unwrap());
                self.ss.mix_key(&dh(&self.s, &self.re.unwrap())).unwrap();
            }
        }
        out.extend(self.ss.encrypt_and_hash(payload).unwrap());
        out
    }

    fn read(&mut self, index: usize, message: &[u8]) -> Vec<u8> {
        let rest = match index {
            0 => {
                // -> e, es
                let (re, rest) = message.split_at(32);
                self.ss.mix_hash(re);
                self.re = Some(re.try_into().unwrap());
                self.ss.mix_key(&dh(&self.s, re)).unwrap();
                rest
            }
            1 => {
                // <- e, ee
                let (re, rest) = message.split_at(32);
                self.ss.mix_hash(re);
                self.re = Some(re.try_into().unwrap());
                self.ss.mix_key(&dh(&self.e, re)).unwrap();
                rest
            }
            _ => {
                // -> s, se
                let (sealed, rest) = message.split_at(48);
                let rs: [u8; 32] = self
                    .ss
                    .decrypt_and_hash(sealed)
                    .unwrap()
                    .as_slice()
                    .try_into()
                    .unwrap();
                self.rs = Some(rs);
                self.ss.mix_key(&dh(&self.e, &rs)).unwrap();
                rest
            }
        };
        self.ss.decrypt_and_hash(rest).unwrap().to_vec()
    }
}

/// The SHA-256 of the vector file as `xsnow` wrote it, so that a change
/// to the file is a change to this test.
const VECTORS_SHA256: &str = "3fb325cc6110320771359af0f427339201607a9f60b841c256ca7726a99a537f";

#[test]
fn the_snow_vectors_are_the_recorded_ones() {
    use sha2::{Digest, Sha256};
    let digest: String = Sha256::digest(VECTORS.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(digest, VECTORS_SHA256);
}

#[test]
fn the_noise_core_replays_the_snow_handshakes() {
    let cases = cases();
    assert_eq!(cases.len(), 2);
    for (name, case) in &cases {
        assert_eq!(case.get("protocol"), b"Noise_XK_25519_ChaChaPoly_SHA256");
        assert_eq!(
            public(&case.key("responder_static")),
            case.key("responder_static_public")
        );
        let mut i = Side::new(case, true);
        let mut r = Side::new(case, false);
        for index in 0..3 {
            let payload = case.get(&format!("payload{}", index + 1));
            let expected = case.get(&format!("message{}", index + 1));
            let (from, to) = if index % 2 == 0 {
                (&mut i, &mut r)
            } else {
                (&mut r, &mut i)
            };
            let message = from.write(index, payload);
            assert_eq!(message, expected, "{name}: message {}", index + 1);
            assert_eq!(to.read(index, &message), payload, "{name}");
        }
        assert_eq!(r.rs.unwrap(), case.key("initiator_static_public"), "{name}");
        assert_eq!(i.ss.handshake_hash(), &case.key("handshake_hash"));
        assert_eq!(r.ss.handshake_hash(), &case.key("handshake_hash"));

        let (mut i_send, mut i_receive, _): (CipherState, CipherState, _) = i.ss.split().unwrap();
        let (mut r_receive, mut r_send, _) = r.ss.split().unwrap();
        for (plain, sealed) in case.frames("i2r") {
            assert_eq!(
                i_send.encrypt_with_ad(&[], &plain).unwrap(),
                sealed,
                "{name}"
            );
            assert_eq!(
                r_receive.decrypt_with_ad(&[], &sealed).unwrap().as_slice(),
                plain
            );
        }
        for (plain, sealed) in case.frames("r2i") {
            assert_eq!(
                r_send.encrypt_with_ad(&[], &plain).unwrap(),
                sealed,
                "{name}"
            );
            assert_eq!(
                i_receive.decrypt_with_ad(&[], &sealed).unwrap().as_slice(),
                plain
            );
        }
        assert!(i_send.counter() >= 2 && i_receive.counter() >= 1, "{name}");
    }
}
