//! Ed25519 and ML-DSA-65 against cases of Wycheproof, with the versions of
//! the libraries that the product builds with and the functions that
//! [`composite`](super::composite) calls.
//!
//! The cases come from people who share neither code nor reading with this
//! project, but they test primitives. That the protocol puts these together
//! as `docs/PROTOCOL.md` says is tested against vectors of the project's
//! own (`tests`). `research/pq-lab/vectors/subset.py` chose the cases and
//! describes the file.

use ml_dsa::signature::Keypair;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::random::OneShot;
use crate::key::decode_key;

const CASES: &str =
    include_str!("../../../../research/pq-lab/results/vectors/external-identity.txt");

struct Case {
    name: String,
    valid: bool,
    acceptable: bool,
    fields: Vec<Vec<u8>>,
}

fn cases(primitive: &str) -> Vec<Case> {
    let cases: Vec<Case> = CASES
        .lines()
        .filter(|line| line.split(' ').next() == Some(primitive))
        .map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            Case {
                name: words[..4].join(" "),
                valid: words[2] == "valid",
                acceptable: words[2] == "acceptable",
                fields: words[4..].iter().map(|word| unhex(word)).collect(),
            }
        })
        .collect();
    assert!(!cases.is_empty(), "no case of {primitive}");
    cases
}

fn unhex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn ed25519_agrees_with_wycheproof() {
    for case in cases("ed25519") {
        let [key, message, signature] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        let accepted = decode_key(key.as_slice().try_into().unwrap()).is_ok_and(|key| {
            <[u8; 64]>::try_from(signature.as_slice()).is_ok_and(|signature| {
                key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))
                    .is_ok()
            })
        });
        // "Acceptable" are the cases with a key of small or mixed order,
        // which section 10.1 refuses.
        assert_eq!(accepted, case.valid && !case.acceptable, "{}", case.name);
    }
}

#[test]
fn ml_dsa_65_verification_agrees_with_wycheproof() {
    for case in cases("mldsa65-verify") {
        let [key, context, message, signature] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        let accepted = EncodedVerifyingKey::<MlDsa65>::try_from(key.as_slice()).is_ok_and(|key| {
            EncodedSignature::<MlDsa65>::try_from(signature.as_slice()).is_ok_and(|signature| {
                Signature::<MlDsa65>::decode(&signature).is_some_and(|signature| {
                    VerifyingKey::<MlDsa65>::decode(&key)
                        .verify_with_context(message, context, &signature)
                })
            })
        });
        assert_eq!(accepted, case.valid, "{}", case.name);
    }
}

#[test]
fn ml_dsa_65_signatures_of_wycheproof_are_reproduced() {
    for case in cases("mldsa65-sign") {
        let [seed, context, rnd, message, key_digest, signature_digest] = case.fields.as_slice()
        else {
            panic!("{}: fields", case.name);
        };
        let key = SigningKey::<MlDsa65>::from_seed(
            &<[u8; 32]>::try_from(seed.as_slice()).unwrap().into(),
        );
        assert_eq!(
            Sha256::digest(key.verifying_key().encode()).as_slice(),
            key_digest,
            "{}: public key",
            case.name
        );
        // No randomness is the deterministic variant, 32 zero bytes.
        let rnd = if rnd.is_empty() {
            [0; 32]
        } else {
            rnd.as_slice().try_into().unwrap()
        };
        let signature = key
            .expanded_key()
            .sign_randomized(message, context, &mut OneShot::new(rnd))
            .unwrap();
        assert_eq!(
            Sha256::digest(signature.encode()).as_slice(),
            signature_digest,
            "{}: signature",
            case.name
        );
    }
}
