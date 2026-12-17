//! X25519, ChaCha20-Poly1305 and ML-KEM-1024 against cases of Wycheproof and
//! CCTV, with the versions of the libraries that the product builds with
//! and, for X25519 and ML-KEM, through [`keys`](super::keys).
//!
//! The cases come from people who share neither code nor reading with this
//! project, but they test primitives. That the handshake puts these together
//! as `docs/PROTOCOL.md` says is tested against `clatter` and `snow`
//! (`tests`, `snow_vectors`). `research/pq-lab/vectors/subset.py` chose the
//! cases and describes the file.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use monolith_identity::TransportPublicKey;
use monolith_identity::v1::MlKemPublicKey;
use sha2::{Digest, Sha256};

use super::keys::{TransportSecretKeys, encapsulate};

const CASES: &str =
    include_str!("../../../../research/pq-lab/results/vectors/external-session.txt");

struct Case {
    name: String,
    valid: bool,
    flags: String,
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
                flags: words[3].to_owned(),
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

/// A key of small order or with a second encoding is refused (section
/// 10.2). With every other the result is that of the source, and none is
/// zero: [`TransportSecretKeys::dh`] says why.
#[test]
fn x25519_agrees_with_wycheproof() {
    for case in cases("x25519") {
        let [private, public, shared] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        let public = TransportPublicKey::from_bytes(public.as_slice().try_into().unwrap());
        if case.flags.contains("LowOrderPublic") || case.flags.contains("NonCanonicalPublic") {
            assert!(public.is_err(), "{}", case.name);
            continue;
        }
        let keys =
            TransportSecretKeys::from_parts(private.as_slice().try_into().unwrap(), &[1; 64])
                .unwrap();
        assert_eq!(
            keys.dh(&public.unwrap()).unwrap().as_slice(),
            shared,
            "{}",
            case.name
        );
    }
}

#[test]
fn chacha20_poly1305_agrees_with_wycheproof() {
    for case in cases("chacha20poly1305") {
        let [key, nonce, ad, plaintext, sealed] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        let cipher = ChaCha20Poly1305::new(&Key::try_from(key.as_slice()).unwrap());
        let nonce = Nonce::try_from(nonce.as_slice()).unwrap();
        let (body, tag) = sealed.split_last_chunk::<16>().unwrap();
        let mut opened = body.to_vec();
        let ok = cipher
            .decrypt_inout_detached(&nonce, ad, opened.as_mut_slice().into(), &(*tag).into())
            .is_ok();
        assert_eq!(ok, case.valid, "{}", case.name);
        if case.valid {
            assert_eq!(&opened, plaintext, "{}", case.name);
            let mut again = plaintext.clone();
            let tag = cipher
                .encrypt_inout_detached(&nonce, ad, again.as_mut_slice().into())
                .unwrap();
            again.extend_from_slice(&tag);
            assert_eq!(&again, sealed, "{}", case.name);
        }
    }
}

#[test]
fn ml_kem_1024_key_generation_agrees_with_wycheproof() {
    for case in cases("mlkem1024-keygen") {
        let [seed, key_digest] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        let keys =
            TransportSecretKeys::from_parts(&[1; 32], seed.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(
            Sha256::digest(keys.public_keys().mlkem().as_bytes()).as_slice(),
            key_digest,
            "{}",
            case.name
        );
    }
}

#[test]
fn ml_kem_1024_encapsulation_agrees_with_wycheproof() {
    for case in cases("mlkem1024-encaps") {
        let [key, m, ciphertext_digest, shared] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        // An invalid case is a key of a wrong length, which the type does
        // not take, or one that fails the modulus check.
        let key = <&[u8; 1568]>::try_from(key.as_slice())
            .ok()
            .and_then(|key| MlKemPublicKey::from_bytes(key).ok());
        assert_eq!(key.is_some(), case.valid, "{}", case.name);
        let Some(key) = key else { continue };
        let (ciphertext, secret) = encapsulate(&key, m.as_slice().try_into().unwrap()).unwrap();
        assert_eq!(
            Sha256::digest(ciphertext).as_slice(),
            ciphertext_digest,
            "{}",
            case.name
        );
        assert_eq!(secret.as_slice(), shared, "{}", case.name);
    }
}

#[test]
fn ml_kem_1024_decapsulation_agrees_with_wycheproof() {
    for case in cases("mlkem1024-decaps") {
        let [seed, ciphertext, shared] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        // An invalid case has a seed or a ciphertext of a wrong length,
        // which the types do not take.
        let (Ok(seed), Ok(ciphertext)) = (
            <&[u8; 64]>::try_from(seed.as_slice()),
            <&[u8; 1568]>::try_from(ciphertext.as_slice()),
        ) else {
            assert!(!case.valid, "{}", case.name);
            continue;
        };
        assert!(case.valid, "{}", case.name);
        let keys = TransportSecretKeys::from_parts(&[1; 32], seed).unwrap();
        assert_eq!(
            keys.decapsulate(ciphertext).as_slice(),
            shared,
            "{}",
            case.name
        );
    }
}

#[test]
fn ml_kem_1024_keys_of_the_cctv_list_fail_the_modulus_check() {
    for case in cases("mlkem1024-modulus") {
        let [key] = case.fields.as_slice() else {
            panic!("{}: fields", case.name);
        };
        assert!(
            MlKemPublicKey::from_bytes(key.as_slice().try_into().unwrap()).is_err(),
            "{}",
            case.name
        );
    }
}
