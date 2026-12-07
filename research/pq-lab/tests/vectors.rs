//! The primitives of Monolith Protocol v1 against independent test
//! vectors: Wycheproof (C2SP) for X25519, Ed25519, ChaCha20-Poly1305,
//! ML-KEM-1024, ML-DSA-65 and ML-DSA-87, and the CCTV list of ML-KEM-1024
//! encapsulation keys that fail the FIPS 203 modulus check. Run
//! `vectors/fetch.sh` first; the files are pinned and checksummed there.
//!
//! Each test counts every case and fails on any disagreement, except where
//! a comment states the product's own, stricter, policy.

use std::io::Read;

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams, Signature, VerifyingKey};
use ml_kem::kem::{Decapsulate as _, KeyExport as _};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{path} missing: run vectors/fetch.sh"));
    serde_json::from_str(&text).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or("");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases(doc: &Value) -> impl Iterator<Item = (&Value, &Value)> {
    doc["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|g| g["tests"].as_array().unwrap().iter().map(move |t| (g, t)))
}

fn flag(t: &Value, f: &str) -> bool {
    t["flags"]
        .as_array()
        .is_some_and(|a| a.iter().any(|x| x == f))
}

#[test]
fn x25519_matches_wycheproof() {
    let doc = load("x25519_test.json");
    let (mut valid, mut refused_zero) = (0, 0);
    for (_, t) in cases(&doc) {
        let private: [u8; 32] = hex(&t["private"]).try_into().unwrap();
        let public: [u8; 32] = hex(&t["public"]).try_into().unwrap();
        let shared = hex(&t["shared"]);
        let raw = x25519_dalek::StaticSecret::from(private)
            .diffie_hellman(&x25519_dalek::PublicKey::from(public));
        assert_eq!(
            raw.as_bytes().as_slice(),
            shared.as_slice(),
            "tcId {}",
            t["tcId"]
        );
        // The product refuses an all-zero result (`was_contributory`), which
        // Wycheproof marks acceptable, not valid.
        let ours = pq_lab::prims::DhKeypair::from_secret(private).dh(&public);
        if shared.iter().all(|b| *b == 0) {
            assert!(ours.is_err(), "tcId {}", t["tcId"]);
            refused_zero += 1;
        } else {
            assert_eq!(ours.unwrap().as_slice(), shared.as_slice());
            valid += 1;
        }
    }
    eprintln!("x25519: {valid} computed, {refused_zero} all-zero results refused");
    assert!(valid > 400);
}

#[test]
fn ed25519_strict_verification_matches_wycheproof() {
    let doc = load("ed25519_test.json");
    let (mut agree, mut stricter) = (0, 0);
    for (g, t) in cases(&doc) {
        let pk = hex(&g["publicKey"]["pk"]);
        let ok = <[u8; 32]>::try_from(pk.as_slice())
            .ok()
            .and_then(|pk| ed25519_dalek::VerifyingKey::from_bytes(&pk).ok())
            .is_some_and(|vk| {
                <[u8; 64]>::try_from(hex(&t["sig"]).as_slice()).is_ok_and(|sig| {
                    vk.verify_strict(&hex(&t["msg"]), &ed25519_dalek::Signature::from_bytes(&sig))
                        .is_ok()
                })
            });
        match t["result"].as_str().unwrap() {
            "valid" => assert!(ok, "tcId {}", t["tcId"]),
            "invalid" => assert!(!ok, "tcId {}", t["tcId"]),
            // Acceptable: either answer conforms; strict verification may refuse.
            _ => {
                if !ok {
                    stricter += 1;
                }
            }
        }
        agree += 1;
    }
    eprintln!("ed25519: {agree} cases, {stricter} acceptable cases refused by strict verification");
}

#[test]
fn chacha20_poly1305_matches_wycheproof() {
    let doc = load("chacha20_poly1305_test.json");
    let mut n = 0;
    for (g, t) in cases(&doc) {
        let (key, iv, aad, msg) = (
            hex(&t["key"]),
            hex(&t["iv"]),
            hex(&t["aad"]),
            hex(&t["msg"]),
        );
        let mut sealed = hex(&t["ct"]);
        sealed.extend(hex(&t["tag"]));
        let valid = t["result"] == "valid";
        if g["ivSize"] != 96 || key.len() != 32 || iv.len() != 12 {
            assert!(!valid, "tcId {}", t["tcId"]);
            continue;
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&key).unwrap();
        let nonce = iv.as_slice().try_into().unwrap();
        let opened = cipher.decrypt(
            nonce,
            Payload {
                msg: &sealed,
                aad: &aad,
            },
        );
        assert_eq!(
            opened.as_ref().ok(),
            valid.then_some(&msg),
            "tcId {}",
            t["tcId"]
        );
        if valid {
            assert_eq!(
                cipher
                    .encrypt(
                        nonce,
                        Payload {
                            msg: &msg,
                            aad: &aad
                        }
                    )
                    .unwrap(),
                sealed
            );
        }
        n += 1;
    }
    eprintln!("chacha20-poly1305: {n} cases with a 96-bit nonce");
}

#[test]
fn ml_kem_1024_matches_wycheproof_and_the_fips_203_input_checks() {
    // Key generation from the 64-byte seed.
    let doc = load("mlkem_1024_keygen_seed_test.json");
    let mut n = 0;
    for (_, t) in cases(&doc) {
        let seed: [u8; 64] = hex(&t["seed"]).try_into().unwrap();
        let kp = pq_lab::prims::KemKeypair::from_seed(pq_lab::prims::KemAlg::MlKem1024, seed);
        assert_eq!(kp.public, hex(&t["ek"]), "tcId {}", t["tcId"]);
        n += 1;
    }
    // Encapsulation, and the modulus check on the encapsulation key.
    let doc = load("mlkem_1024_encaps_test.json");
    let (mut ok, mut refused) = (0, 0);
    for (_, t) in cases(&doc) {
        let ek = hex(&t["ek"]);
        let m: [u8; 32] = hex(&t["m"]).try_into().unwrap();
        let got = pq_lab::prims::encapsulate_with(pq_lab::prims::KemAlg::MlKem1024, &ek, &m);
        if t["result"] == "valid" {
            let (c, k) = got.unwrap();
            assert_eq!(
                (c, k.to_vec()),
                (hex(&t["c"]), hex(&t["K"])),
                "tcId {}",
                t["tcId"]
            );
            ok += 1;
        } else {
            assert!(
                got.is_err(),
                "tcId {} ({}) was accepted",
                t["tcId"],
                t["flags"]
            );
            refused += 1;
        }
    }
    // Decapsulation, with malleated and unusual ciphertexts.
    let doc = load("mlkem_1024_test.json");
    let mut dec = 0;
    for (_, t) in cases(&doc) {
        let Ok(seed) = <[u8; 64]>::try_from(hex(&t["seed"]).as_slice()) else {
            // A private key of the wrong length: refused before any use.
            assert_eq!(t["result"], "invalid", "tcId {}", t["tcId"]);
            dec += 1;
            continue;
        };
        let kp = pq_lab::prims::KemKeypair::from_seed(pq_lab::prims::KemAlg::MlKem1024, seed);
        let got = kp.decapsulate(&hex(&t["c"]));
        let ek_ok = kp.public == hex(&t["ek"]);
        if t["result"] == "valid" {
            assert!(ek_ok, "tcId {}", t["tcId"]);
            assert_eq!(got.unwrap().to_vec(), hex(&t["K"]), "tcId {}", t["tcId"]);
        } else {
            // Invalid: a ciphertext of the wrong length must be refused, and
            // nothing else may give the expected key.
            assert!(
                got.is_err() || !ek_ok || got.unwrap().to_vec() != hex(&t["K"]),
                "tcId {}",
                t["tcId"]
            );
        }
        dec += 1;
    }
    // CCTV: every encapsulation key that fails the modulus check.
    let path = format!(
        "{}/vectors/cctv_mlkem1024_modulus.txt.gz",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut text = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(&path).expect("run vectors/fetch.sh"))
        .read_to_string(&mut text)
        .unwrap();
    let mut modulus = 0;
    for line in text.lines().filter(|l| !l.is_empty()) {
        let ek: Vec<u8> = (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect();
        assert!(
            pq_lab::prims::encapsulate(pq_lab::prims::KemAlg::MlKem1024, &ek).is_err(),
            "a key over the modulus was accepted"
        );
        modulus += 1;
    }
    eprintln!(
        "ml-kem-1024: {n} key generations, {ok} encapsulations, {refused} keys refused, {dec} decapsulation cases, {modulus} CCTV modulus keys refused"
    );
    let _ = ml_kem::ml_kem_1024::EncapsulationKey::new;
    let _ = |dk: &ml_kem::ml_kem_1024::DecapsulationKey| dk.encapsulation_key().to_bytes();
    let _ = |dk: &ml_kem::ml_kem_1024::DecapsulationKey, c: &[u8]| dk.decapsulate_slice(c);
}

#[test]
fn ml_dsa_65_matches_wycheproof() {
    ml_dsa_matches_wycheproof::<MlDsa65>("65");
}

#[test]
fn ml_dsa_87_matches_wycheproof() {
    ml_dsa_matches_wycheproof::<MlDsa87>("87");
}

fn ml_dsa_matches_wycheproof<P: MlDsaParams>(level: &str) {
    let doc = load(&format!("mldsa_{level}_verify_test.json"));
    let (mut valid, mut invalid) = (0, 0);
    for (g, t) in cases(&doc) {
        let (pk, sig, msg, ctx) = (
            hex(&g["publicKey"]),
            hex(&t["sig"]),
            hex(&t["msg"]),
            hex(&t["ctx"]),
        );
        let ok = ctx.len() <= 255
            && match (pk.as_slice().try_into(), sig.as_slice().try_into()) {
                (Ok(pk), Ok(sig)) => Signature::<P>::decode(sig).is_some_and(|s| {
                    VerifyingKey::<P>::decode(pk).verify_with_context(&msg, &ctx, &s)
                }),
                _ => false,
            };
        assert_eq!(
            ok,
            t["result"] == "valid",
            "verify tcId {} ({})",
            t["tcId"],
            t["comment"]
        );
        if ok { valid += 1 } else { invalid += 1 }
    }
    let doc = load(&format!("mldsa_{level}_sign_seed_test.json"));
    let (mut signed, mut skipped) = (0, 0);
    for (g, t) in cases(&doc) {
        let seed = hex(&g["privateSeed"]);
        let ctx = hex(&t["ctx"]);
        if flag(t, "Internal") || t["result"] != "valid" {
            // Internal-interface cases and refusals (wrong seed length, a
            // context over 255 bytes) are what the wrapper refuses before
            // signing; they are counted, not signed.
            assert!(
                flag(t, "Internal") || seed.len() != 32 || ctx.len() > 255,
                "tcId {}",
                t["tcId"]
            );
            skipped += 1;
            continue;
        }
        let sk = ml_dsa::ExpandedSigningKey::<P>::from_seed(
            &<[u8; 32]>::try_from(seed.as_slice()).unwrap().into(),
        );
        assert_eq!(
            sk.verifying_key().encode().to_vec(),
            hex(&g["publicKey"]),
            "tcId {}",
            t["tcId"]
        );
        let rnd: [u8; 32] = if t["rnd"].is_string() {
            hex(&t["rnd"]).try_into().unwrap()
        } else {
            [0; 32]
        };
        let msg = hex(&t["msg"]);
        let sig = sk.sign_internal(&[&[0u8], &[ctx.len() as u8], &ctx, &msg], &rnd.into());
        assert_eq!(
            sig.encode().to_vec(),
            hex(&t["sig"]),
            "sign tcId {}",
            t["tcId"]
        );
        signed += 1;
    }
    eprintln!(
        "ml-dsa-{level}: {valid} valid and {invalid} invalid verifications, {signed} signatures reproduced, {skipped} refusals or internal cases"
    );
}
