//! Known-answer tests of the v1 layer: the vectors of
//! `docs/vectors/protocol-v1.txt` (`docs/PROTOCOL.md` section 20) and the
//! composite test case of RFC 10073 Appendix E.
//!
//! The vectors were written by the lab (`research/pq-lab`), which shares
//! no code with this crate. Every value is made again here from its inputs
//! and compared byte for byte; every structure is also decoded, encoded
//! back and verified.

use sha2::{Digest, Sha256};

use super::composite::message_representative;
use super::*;
use crate::{IdentityError, TransportPublicKey};

const PROTOCOL_VECTORS: &str = include_str!("../../../../docs/vectors/protocol-v1.txt");
const SPECIFICATION: &str = include_str!("../../../../docs/PROTOCOL.md");
const RFC10073_E: &str = include_str!("rfc10073-e.txt");

/// The value of `key` in `[section]` of a vector file.
fn value<'a>(file: &'a str, section: &str, key: &str) -> &'a str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in file.lines() {
        if line.starts_with('[') {
            in_section = line == header;
            continue;
        }
        if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k == key {
                    return v;
                }
            }
        }
    }
    panic!("{section}.{key} not in the vectors");
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn v(section: &str, key: &str) -> Vec<u8> {
    unhex(value(PROTOCOL_VECTORS, section, key))
}

fn array<const N: usize>(section: &str, key: &str) -> [u8; N] {
    v(section, key).try_into().unwrap()
}

fn secret(section: &str, key: &str) -> CompositeSecretKey {
    CompositeSecretKey::from_seed(&array(section, key)).unwrap()
}

fn kit(section: &str, key: &str) -> RecoveryKit {
    RecoveryKit::from_secret(&array(section, key)).unwrap()
}

/// The responder's log: inception, rotation, and the state after each.
fn responder_log() -> (KeyEvent, KeyEvent, KeyState, KeyState) {
    let inception = KeyEvent::decode(&v("responder", "inception")).unwrap();
    let rotation = KeyEvent::decode(&v("responder", "rotation")).unwrap();
    let state0 = KeyState::incept(&inception).unwrap();
    let state1 = state0.apply(&rotation).unwrap();
    (inception, rotation, state0, state1)
}

#[test]
fn the_vector_file_is_the_one_the_specification_names() {
    let digest = hex(&Sha256::digest(PROTOCOL_VECTORS.as_bytes()));
    assert_eq!(
        digest,
        "6fc7a3edae071380b6e4e641665fd5576ed58c45e9122aa1317f8fc42d4ae0f1"
    );
    assert!(SPECIFICATION.contains(&format!(
        "`docs/vectors/protocol-v1.txt` | `research/pq-lab/src/bin/vectors.rs` | `{digest}`"
    )));
}

#[test]
fn the_values_to_check_first_are_the_specifications() {
    // Section 20 prints them in two lines of 16 bytes.
    let printed = |hex: &str| format!("{}\n                          {}", &hex[..32], &hex[32..]);
    for (name, section, key) in [
        ("responder identity    ", "responder", "identity"),
        ("responder rotation    ", "responder", "rotation_digest"),
        ("initiator identity    ", "initiator", "identity"),
    ] {
        let expected = format!("{name}{}", printed(value(PROTOCOL_VECTORS, section, key)));
        assert!(SPECIFICATION.contains(&expected), "{name}");
    }
    let commitment = value(PROTOCOL_VECTORS, "responder", "transport_commitment");
    assert!(SPECIFICATION.contains(&format!(
        "responder transport commitment\n                          {}\n                          {}",
        &commitment[..32],
        &commitment[32..]
    )));
}

#[test]
fn authority_keys_come_from_their_kept_form() {
    for (section, n) in [("responder", "0"), ("responder", "1"), ("initiator", "0")] {
        let key = secret(section, &format!("authority{n}_private"));
        assert_eq!(
            key.public_key().as_bytes().as_slice(),
            v(section, &format!("authority{n}_public")),
            "{section} authority{n}"
        );
        assert_eq!(
            key.to_seed().as_slice(),
            v(section, &format!("authority{n}_private"))
        );
    }
}

#[test]
fn rotation_keys_are_derived_from_the_kit_secret() {
    for n in ["0", "1"] {
        let kit = kit("responder", &format!("kit{n}_secret"));
        assert_eq!(
            kit.rotation_keys().public_key().as_bytes().as_slice(),
            v("responder", &format!("kit{n}_public")),
            "kit{n}"
        );
    }
    assert_eq!(
        kit("responder", "kit0_secret").commitment().as_slice(),
        v("responder", "next_commitment0")
    );
}

#[test]
fn the_responder_inception_is_reproduced() {
    let authority = secret("responder", "authority0_private");
    let kit0 = kit("responder", "kit0_secret");
    let event = KeyEvent::inception_deterministic(&authority, &kit0).unwrap();
    assert_eq!(event.signed_bytes(), v("responder", "inception_signed"));
    assert_eq!(
        message_representative(b"key-event", &event.signed_bytes()).unwrap(),
        v("responder", "inception_composite_message")
    );
    assert_eq!(event.encode(), v("responder", "inception"));
    assert_eq!(event.digest().as_slice(), v("responder", "identity"));

    let decoded = KeyEvent::decode(&v("responder", "inception")).unwrap();
    assert_eq!(decoded.encode(), v("responder", "inception"));
    let state = KeyState::incept(&decoded).unwrap();
    assert_eq!(
        state.identity().as_bytes().as_slice(),
        v("responder", "identity")
    );
    assert_eq!(state.sequence(), 0);
    assert_eq!(state.count(), Some(1));
}

#[test]
fn the_responder_rotation_and_abandonment_are_reproduced() {
    let (_, _, state0, state1) = responder_log();
    let kit0 = kit("responder", "kit0_secret");
    let kit1 = kit("responder", "kit1_secret");
    let authority1 = secret("responder", "authority1_private");

    let rotation =
        KeyEvent::rotation_deterministic(&state0, &kit0, Some((authority1.public_key(), &kit1)))
            .unwrap();
    assert_eq!(rotation.signed_bytes(), v("responder", "rotation_signed"));
    assert_eq!(rotation.encode(), v("responder", "rotation"));
    assert_eq!(
        rotation.digest().as_slice(),
        v("responder", "rotation_digest")
    );
    assert_eq!(state1.head().as_slice(), v("responder", "rotation_digest"));
    assert_eq!(state1.identity(), state0.identity());
    assert_eq!(
        state1.authority_keys().unwrap().as_bytes(),
        authority1.public_key().as_bytes()
    );

    let abandonment = KeyEvent::rotation_deterministic(&state1, &kit1, None).unwrap();
    assert_eq!(abandonment.encode(), v("responder", "abandonment"));
    let decoded = KeyEvent::decode(&v("responder", "abandonment")).unwrap();
    let ended = state1.apply(&decoded).unwrap();
    assert!(ended.is_abandoned());
    assert!(ended.authority_keys().is_none());
    assert_eq!(ended.sequence(), 2);
}

#[test]
fn the_whole_responder_log_verifies() {
    let events: Vec<KeyEvent> = ["inception", "rotation", "abandonment"]
        .iter()
        .map(|k| KeyEvent::decode(&v("responder", k)).unwrap())
        .collect();
    let head = verify_log(&events[..2]).unwrap();
    assert_eq!(head.head().as_slice(), v("responder", "rotation_digest"));
    assert_eq!(head.to_bytes().len(), KEY_STATE_LEN);
    assert_eq!(KEY_STATE_LEN, 2088);
    let ended = verify_log(&events).unwrap();
    assert!(ended.is_abandoned());
}

#[test]
fn the_initiator_inception_is_reproduced() {
    let authority = secret("initiator", "authority0_private");
    let kit0 = kit("initiator", "kit0_secret");
    let event = KeyEvent::inception_deterministic(&authority, &kit0).unwrap();
    assert_eq!(event.encode(), v("initiator", "inception"));
    assert_eq!(event.digest().as_slice(), v("initiator", "identity"));
}

#[test]
fn the_kits_are_reproduced_in_both_forms() {
    let (_, _, state0, state1) = responder_log();
    for (n, state) in [("0", &state0), ("1", &state1)] {
        let kit = kit("responder", &format!("kit{n}_secret"));
        let typed = kit.to_typed_text(&state.identity());
        assert_eq!(
            typed.as_str(),
            value(PROTOCOL_VECTORS, "responder", &format!("kit{n}_text"))
        );
        assert_eq!(typed.len(), KIT_TYPED_LEN);

        let sheet = KitSheet::for_head(state, kit).unwrap();
        let qr = sheet.encode();
        assert_eq!(qr.as_slice(), v("responder", &format!("kit{n}")));
        assert_eq!(qr.len(), KIT_QR_LEN);

        let decoded = KitSheet::decode(qr.as_slice()).unwrap();
        assert!(decoded.matches_head(state));
        assert_eq!(decoded.sequence(), state.sequence());
        let read = RecoveryKit::from_typed_text(&typed, &state.identity()).unwrap();
        assert!(read.matches_head(state));
    }
    // A kit names the head it was made for and no other.
    let sheet0 = KitSheet::decode(&v("responder", "kit0")).unwrap();
    assert!(!sheet0.matches_head(&state1));
    assert!(!sheet0.kit().matches_head(&state1));
}

#[test]
fn the_rfc_10073_composite_vector_verifies_and_signs() {
    // The file has no section header; give it an empty one.
    let file = format!("[]\n{RFC10073_E}");
    let field = |key: &str| unhex(value(&file, "", key));
    let (m, ctx, pk, sk, s, s_ctx) = (
        field("m"),
        field("ctx"),
        field("pk"),
        field("sk"),
        field("s"),
        field("s_ctx"),
    );
    let public = CompositePublicKey::from_bytes(&pk.clone().try_into().unwrap()).unwrap();
    let s = CompositeSignature::from_bytes(s.try_into().unwrap());
    let s_ctx = CompositeSignature::from_bytes(s_ctx.try_into().unwrap());

    // The private key in the RFC's format gives the RFC's public key.
    let secret = CompositeSecretKey::from_seed(&sk.try_into().unwrap()).unwrap();
    assert_eq!(secret.public_key().as_bytes().as_slice(), pk);

    // The RFC's signatures verify, each with its own context only.
    assert!(public.verify_raw(b"", &m, &s));
    assert!(public.verify_raw(&ctx, &m, &s_ctx));
    assert!(!public.verify_raw(&ctx, &m, &s));
    assert!(!public.verify_raw(b"", &m, &s_ctx));
    assert!(!public.verify_raw(b"", b"another message", &s));

    // Signatures made here: the Ed25519 half is deterministic and equals
    // the RFC's; the ML-DSA half is hedged in both, so it differs, and the
    // whole verifies under the RFC's key.
    for (c, rfc) in [(&b""[..], &s), (&ctx[..], &s_ctx)] {
        let mine = secret
            .sign_raw(c, &m, super::random::random_32().unwrap())
            .unwrap();
        assert_eq!(
            mine.as_bytes()[MLDSA65_SIGNATURE_LEN..],
            rfc.as_bytes()[MLDSA65_SIGNATURE_LEN..]
        );
        assert_ne!(
            mine.as_bytes()[..MLDSA65_SIGNATURE_LEN],
            rfc.as_bytes()[..MLDSA65_SIGNATURE_LEN]
        );
        assert!(public.verify_raw(c, &m, &mine));
    }
}

#[test]
fn the_credential_signature_of_the_vectors_is_reproduced() {
    // The signed bytes are in the vectors; the signature is the last 3373
    // bytes of the credential. The credential itself is a structure of the
    // protocol crate, which checks the rest of it.
    let authority1 = secret("responder", "authority1_private");
    let signed = v("responder", "credential_signed");
    let credential = v("responder", "credential");
    let signature = authority1
        .sign_deterministic(SignatureContext::Credential, &signed)
        .unwrap();
    assert_eq!(
        signature.as_bytes().as_slice(),
        &credential[credential.len() - COMPOSITE_SIGNATURE_LEN..]
    );
    authority1
        .public_key()
        .verify(SignatureContext::Credential, &signed, &signature)
        .unwrap();

    let initiator = secret("initiator", "authority0_private");
    let credential = v("initiator", "credential");
    let state = KeyState::incept(&KeyEvent::decode(&v("initiator", "inception")).unwrap()).unwrap();
    let signed = credential_signed_bytes(&credential);
    let signature = initiator
        .sign_deterministic(SignatureContext::Credential, &signed)
        .unwrap();
    assert_eq!(
        signature.as_bytes().as_slice(),
        &credential[credential.len() - COMPOSITE_SIGNATURE_LEN..]
    );
    assert_eq!(&credential[32..64], state.head());
}

/// The signed bytes of a credential, built field by field (section 11.5),
/// to check the initiator's credential, whose signed bytes the vectors do
/// not list.
fn credential_signed_bytes(credential: &[u8]) -> Vec<u8> {
    let x25519 = TransportPublicKey::from_bytes(&credential[72..104].try_into().unwrap()).unwrap();
    let mlkem = MlKemPublicKey::from_bytes(&credential[104..1672].try_into().unwrap()).unwrap();
    let commitment = TransportKeys::new(x25519, mlkem).commitment();
    let mut out = Vec::new();
    out.extend_from_slice(b"MONOLITH-V1-CREDENTIAL");
    out.push(SUITE);
    out.extend_from_slice(&credential[..72]);
    out.extend_from_slice(&commitment);
    out.extend_from_slice(&credential[1672..1706]);
    out
}

#[test]
fn the_transport_commitment_is_reproduced() {
    let credential = v("responder", "credential");
    let x25519 = TransportPublicKey::from_bytes(&credential[72..104].try_into().unwrap()).unwrap();
    let mlkem = MlKemPublicKey::from_bytes(&credential[104..1672].try_into().unwrap()).unwrap();
    assert_eq!(
        TransportKeys::new(x25519, mlkem).commitment().as_slice(),
        v("responder", "transport_commitment")
    );
    assert_eq!(
        credential_signed_bytes(&credential),
        v("responder", "credential_signed")
    );
}

// Adversarial tests of the log rules (section 16.2). Each takes a valid
// event of the vectors, changes one field, signs it again with the keys
// that would have to sign it, and checks that the intended rule refuses
// it before or regardless of the signature.

/// Field offsets of an encoded event (section 16.1).
mod at {
    pub const KIND: usize = 0;
    pub const IDENTITY: std::ops::Range<usize> = 1..33;
    pub const SEQUENCE: std::ops::Range<usize> = 33..41;
    pub const PREVIOUS: std::ops::Range<usize> = 41..73;
    pub const AUTHORITY: std::ops::Range<usize> = 73..2057;
    pub const ROTATION: std::ops::Range<usize> = 2057..4041;
    pub const NEXT: std::ops::Range<usize> = 4041..4073;
}

/// Decodes `bytes` and signs the result with `key`.
fn resigned(bytes: &[u8], key: &CompositeSecretKey) -> KeyEvent {
    let mut event = KeyEvent::decode(bytes).unwrap();
    let signature = key
        .sign_deterministic(SignatureContext::KeyEvent, &event.signed_bytes())
        .unwrap();
    event.set_signature(signature);
    event
}

#[test]
fn an_inception_out_of_place_is_refused() {
    let authority = secret("responder", "authority0_private");
    let kit0 = kit("responder", "kit0_secret");
    let good = v("responder", "inception");
    assert!(KeyState::incept(&resigned(&good, &authority)).is_ok());

    let mut cases: Vec<(&str, Vec<u8>, LogError)> = Vec::new();
    let mut b = good.clone();
    b[at::KIND] = 1;
    cases.push(("kind", b, LogError::Chain));
    let mut b = good.clone();
    b[at::SEQUENCE][7] = 1;
    cases.push(("sequence", b, LogError::Chain));
    let mut b = good.clone();
    b[at::IDENTITY][0] = 1;
    cases.push(("identity", b, LogError::Chain));
    let mut b = good.clone();
    b[at::PREVIOUS][31] = 1;
    cases.push(("previous", b, LogError::Chain));
    let mut b = good.clone();
    b[at::ROTATION].copy_from_slice(kit0.rotation_keys().public_key().as_bytes());
    cases.push(("rotation keys", b, LogError::Chain));
    let mut b = good.clone();
    b[at::AUTHORITY].fill(0);
    cases.push(("no authority keys", b, LogError::Chain));
    let mut b = good.clone();
    b[at::NEXT].copy_from_slice(&authority.public_key().commitment());
    cases.push(("commits to itself", b, LogError::KeysNotApart));

    for (name, bytes, expected) in cases {
        let event = resigned(&bytes, &authority);
        assert_eq!(KeyState::incept(&event).err(), Some(expected), "{name}");
    }

    // Signed by another key.
    let other = secret("responder", "authority1_private");
    assert_eq!(
        KeyState::incept(&resigned(&good, &other)).err(),
        Some(LogError::Signature)
    );
    // A rotation is never a first event.
    let rotation = KeyEvent::decode(&v("responder", "rotation")).unwrap();
    assert_eq!(KeyState::incept(&rotation).err(), Some(LogError::Chain));
    assert_eq!(verify_log(&[]).err(), Some(LogError::Empty));
}

/// Experiment E1 of the Stage 2 audit, kept as a test (ADR 0020): an
/// inception whose commitment is all zero, signed by its own authority
/// keys, was valid before section 16.2 rule 1 was amended, and made a
/// state with authority keys that committed to nothing. It is refused
/// now, alone or as the start of a log, while it still decodes.
#[test]
fn an_inception_that_commits_to_nothing_is_refused() {
    for section in ["initiator", "responder"] {
        let authority = secret(section, "authority0_private");
        let mut bytes = v(section, "inception");
        bytes[at::NEXT].fill(0);
        let event = resigned(&bytes, &authority);
        assert_eq!(event.next_commitment(), &[0; 32]);
        assert_eq!(event.authority_keys(), Some(authority.public_key()));
        assert_eq!(
            KeyState::incept(&event).err(),
            Some(LogError::Abandonment),
            "{section}"
        );
        assert_eq!(
            verify_log(std::slice::from_ref(&event)).err(),
            Some(LogError::Abandonment)
        );
        // The same event with its genuine commitment is valid.
        assert!(KeyState::incept(&resigned(&v(section, "inception"), &authority)).is_ok());
    }
}

/// For every state of a valid log, the head has authority keys, a non-zero
/// commitment and is not abandoned, or has none of the three (section
/// 16.2 with ADR 0020); the kept form says the same.
#[test]
fn authority_keys_commitment_and_abandonment_go_together() {
    let (_, _, state0, state1) = responder_log();
    let ended = state1
        .apply(&KeyEvent::decode(&v("responder", "abandonment")).unwrap())
        .unwrap();
    let initiator =
        KeyState::incept(&KeyEvent::decode(&v("initiator", "inception")).unwrap()).unwrap();
    for (state, abandoned) in [
        (&state0, false),
        (&state1, false),
        (&initiator, false),
        (&ended, true),
    ] {
        assert_eq!(state.is_abandoned(), abandoned);
        assert_eq!(state.authority_keys().is_none(), abandoned);
        assert_eq!(state.next_commitment() == &[0; 32], abandoned);
        let kept = state.to_bytes();
        let keys = &kept[72..72 + COMPOSITE_PUBLIC_KEY_LEN];
        let next = &kept[KEY_STATE_LEN - 32..];
        assert_eq!(keys.iter().all(|b| *b == 0), abandoned);
        assert_eq!(next.iter().all(|b| *b == 0), abandoned);
    }
}

#[test]
fn a_rotation_that_breaks_a_rule_is_refused() {
    let (_, _, state0, state1) = responder_log();
    let kit0 = kit("responder", "kit0_secret");
    let kit1 = kit("responder", "kit1_secret");
    let authority0 = secret("responder", "authority0_private");
    let authority1 = secret("responder", "authority1_private");
    let rotation_keys = kit0.rotation_keys();
    let good = v("responder", "rotation");
    assert!(state0.apply(&resigned(&good, rotation_keys)).is_ok());

    let mut cases: Vec<(&str, Vec<u8>, &CompositeSecretKey, LogError)> = Vec::new();
    let mut b = good.clone();
    b[at::KIND] = 0;
    cases.push(("kind", b, rotation_keys, LogError::Chain));
    let mut b = good.clone();
    b[at::IDENTITY][0] ^= 1;
    cases.push(("identity", b, rotation_keys, LogError::Chain));
    let mut b = good.clone();
    b[at::SEQUENCE][7] = 2;
    cases.push(("sequence skips", b, rotation_keys, LogError::Chain));
    let mut b = good.clone();
    b[at::SEQUENCE][7] = 0;
    cases.push(("sequence repeats", b, rotation_keys, LogError::Chain));
    let mut b = good.clone();
    b[at::PREVIOUS][0] ^= 1;
    cases.push(("previous", b, rotation_keys, LogError::Chain));
    // Rotation keys of another kit, signed by that kit.
    let mut b = good.clone();
    b[at::ROTATION].copy_from_slice(kit1.rotation_keys().public_key().as_bytes());
    b[at::NEXT].copy_from_slice(&kit0.commitment());
    cases.push(("other kit", b, kit1.rotation_keys(), LogError::RotationKeys));
    let mut b = good.clone();
    b[at::ROTATION].fill(0);
    cases.push(("no rotation keys", b, rotation_keys, LogError::RotationKeys));
    // A kit used twice: the event commits to its own rotation keys.
    let mut b = good.clone();
    b[at::NEXT].copy_from_slice(&kit0.commitment());
    cases.push(("kit reused", b, rotation_keys, LogError::KeysNotApart));
    // The rotation keys become authority keys.
    let mut b = good.clone();
    b[at::AUTHORITY].copy_from_slice(rotation_keys.public_key().as_bytes());
    cases.push((
        "rotation keys as authority",
        b,
        rotation_keys,
        LogError::KeysNotApart,
    ));
    // The authority keys of the state left are kept.
    let mut b = good.clone();
    b[at::AUTHORITY].copy_from_slice(authority0.public_key().as_bytes());
    cases.push(("authority kept", b, rotation_keys, LogError::KeysNotApart));
    // One component kept: authority1's ML-DSA key with authority0's Ed25519.
    let mut b = good.clone();
    b[at::AUTHORITY.end - 32..at::AUTHORITY.end]
        .copy_from_slice(authority0.public_key().ed25519_component());
    cases.push((
        "one component kept",
        b,
        rotation_keys,
        LogError::KeysNotApart,
    ));
    // The new authority keys are the next kit's keys.
    let mut b = good.clone();
    b[at::NEXT].copy_from_slice(&authority1.public_key().commitment());
    cases.push((
        "authority as next kit",
        b,
        rotation_keys,
        LogError::KeysNotApart,
    ));
    // Abandonment half made.
    let mut b = good.clone();
    b[at::AUTHORITY].fill(0);
    cases.push((
        "keys zero, commitment not",
        b,
        rotation_keys,
        LogError::Abandonment,
    ));
    let mut b = good.clone();
    b[at::NEXT].fill(0);
    cases.push((
        "commitment zero, keys not",
        b,
        rotation_keys,
        LogError::Abandonment,
    ));
    // Authority keys sign no event but the inception: neither the keys of
    // the state left nor the new ones can sign a rotation.
    cases.push((
        "signed by old authority",
        good.clone(),
        &authority0,
        LogError::Signature,
    ));
    cases.push((
        "signed by new authority",
        good.clone(),
        &authority1,
        LogError::Signature,
    ));

    for (name, bytes, key, expected) in cases {
        let event = resigned(&bytes, key);
        assert_eq!(state0.apply(&event).err(), Some(expected), "{name}");
    }

    // The genuine rotation does not apply twice, nor to the later state.
    let rotation = KeyEvent::decode(&good).unwrap();
    assert_eq!(state1.apply(&rotation).err(), Some(LogError::Chain));
}

#[test]
fn nothing_follows_an_abandonment() {
    let (_, _, _, state1) = responder_log();
    let abandonment = KeyEvent::decode(&v("responder", "abandonment")).unwrap();
    let ended = state1.apply(&abandonment).unwrap();
    // Any event at all, even one that would otherwise fit.
    let mut b = v("responder", "abandonment");
    b[at::SEQUENCE][7] = 3;
    b[at::PREVIOUS].copy_from_slice(ended.head());
    let event = resigned(&b, kit("responder", "kit1_secret").rotation_keys());
    assert_eq!(ended.apply(&event).err(), Some(LogError::Abandoned));
    // An abandoned state has no kit and no authority keys.
    assert!(!kit("responder", "kit1_secret").matches_head(&ended));
    assert!(ended.authority_keys().is_none());
}

#[test]
fn the_builders_refuse_a_wrong_kit_and_sign_hedged() {
    let (_, _, state0, state1) = responder_log();
    let kit0 = kit("responder", "kit0_secret");
    let kit1 = kit("responder", "kit1_secret");
    let fresh = CompositeSecretKey::generate().unwrap();
    let next = RecoveryKit::generate().unwrap();
    // The head of state1 committed to kit1, not to kit0.
    assert_eq!(
        KeyEvent::rotation(&state1, &kit0, fresh.public_key(), &next).err(),
        Some(IdentityError::WrongKit)
    );
    assert_eq!(
        KeyEvent::abandonment(&state0, &kit1).err(),
        Some(IdentityError::WrongKit)
    );
    // Hedged events verify like the deterministic ones.
    let rotation = KeyEvent::rotation(&state1, &kit1, fresh.public_key(), &next).unwrap();
    let state2 = state1.apply(&rotation).unwrap();
    assert!(next.matches_head(&state2));
    let ended = state2
        .apply(&KeyEvent::abandonment(&state2, &next).unwrap())
        .unwrap();
    assert!(ended.is_abandoned());
    // A new identity from scratch.
    let authority = CompositeSecretKey::generate().unwrap();
    let first_kit = RecoveryKit::generate().unwrap();
    let inception = KeyEvent::inception(&authority, &first_kit).unwrap();
    let state = KeyState::incept(&inception).unwrap();
    assert_eq!(*state.identity().as_bytes(), inception.digest());
    // The builder refuses keys that are not kept apart: the old authority
    // keys again.
    assert_eq!(
        KeyEvent::rotation(&state, &first_kit, authority.public_key(), &next).err(),
        Some(IdentityError::KeySeparation)
    );
}

#[test]
fn malformed_events_do_not_decode() {
    let good = v("responder", "rotation");
    assert_eq!(
        KeyEvent::decode(&good[1..]).err(),
        Some(IdentityError::Malformed)
    );
    let mut long = good.clone();
    long.push(0);
    assert_eq!(
        KeyEvent::decode(&long).err(),
        Some(IdentityError::Malformed)
    );
    let mut b = good.clone();
    b[at::KIND] = 2;
    assert_eq!(KeyEvent::decode(&b).err(), Some(IdentityError::Malformed));
    // An Ed25519 component that is not a valid key: the identity element,
    // and all zero under a non-zero ML-DSA component.
    for range in [at::AUTHORITY, at::ROTATION] {
        let mut b = good.clone();
        b[range.end - 32..range.end].fill(0);
        b[range.end - 32] = 1;
        assert_eq!(KeyEvent::decode(&b).err(), Some(IdentityError::InvalidKey));
        let mut b = good.clone();
        b[range.end - 32..range.end].fill(0);
        assert_eq!(KeyEvent::decode(&b).err(), Some(IdentityError::InvalidKey));
    }
}

#[test]
fn kits_read_wrongly_are_refused() {
    let (_, _, state0, state1) = responder_log();
    let identity = state0.identity();
    let text = value(PROTOCOL_VECTORS, "responder", "kit0_text");

    // Spaces, hyphens and lower case are accepted.
    let spaced: String = text
        .to_lowercase()
        .chars()
        .enumerate()
        .flat_map(|(i, c)| {
            if i % 4 == 3 {
                vec![c, '-', ' ']
            } else {
                vec![c]
            }
        })
        .collect();
    assert!(
        RecoveryKit::from_typed_text(&spaced, &identity)
            .unwrap()
            .matches_head(&state0)
    );

    // Another identity: the check bytes bind the kit to its own.
    let other = Identity::from_bytes([7; 32]);
    assert_eq!(
        RecoveryKit::from_typed_text(text, &other).err(),
        Some(IdentityError::CheckMismatch)
    );
    // One character changed.
    let mut changed = text.to_string().into_bytes();
    changed[10] = if changed[10] == b'A' { b'B' } else { b'A' };
    assert!(
        RecoveryKit::from_typed_text(core::str::from_utf8(&changed).unwrap(), &identity).is_err()
    );
    // Too short, too long, a character outside the alphabet.
    assert!(RecoveryKit::from_typed_text(&text[..57], &identity).is_err());
    assert!(RecoveryKit::from_typed_text(&format!("{text}AA"), &identity).is_err());
    assert!(RecoveryKit::from_typed_text(&text.replacen('A', "1", 1), &identity).is_err());
    // Unused trailing bits: 36 bytes take 57.6 symbols, so the last of the
    // 58 carries 2 unused bits, which must be zero.
    let mut trailing = text.to_string().into_bytes();
    let last = trailing.len() - 1;
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let index = alphabet.iter().position(|c| *c == trailing[last]).unwrap();
    trailing[last] = alphabet[index ^ 1];
    assert_eq!(
        RecoveryKit::from_typed_text(core::str::from_utf8(&trailing).unwrap(), &identity).err(),
        Some(IdentityError::InvalidBase32)
    );

    // The QR form.
    let qr = v("responder", "kit0");
    assert_eq!(
        KitSheet::decode(&qr[..108]).err(),
        Some(IdentityError::Malformed)
    );
    let mut b = qr.clone();
    b[0] = 2;
    assert_eq!(KitSheet::decode(&b).err(), Some(IdentityError::Malformed));
    for i in [1, 40, 80, 106] {
        let mut b = qr.clone();
        b[i] ^= 1;
        let decoded = KitSheet::decode(&b);
        match i {
            // The sequence number and digest are not under the check bytes;
            // a sheet with a wrong one decodes and names no head.
            33..=72 => assert!(!decoded.unwrap().matches_head(&state0)),
            _ => assert_eq!(
                decoded.err(),
                Some(IdentityError::CheckMismatch),
                "byte {i}"
            ),
        }
    }
    // A sheet for the wrong head is not made.
    assert_eq!(
        KitSheet::for_head(&state1, kit("responder", "kit0_secret")).err(),
        Some(IdentityError::WrongKit)
    );
}

/// A field changed after signing, the signature kept: the signature
/// check refuses the event, for an inception and for a rotation, whatever
/// field it is.
#[test]
fn an_event_changed_after_signing_is_refused() {
    let inception = v("initiator", "inception");
    // The next commitment, a byte of the ML-DSA-65 part of the authority
    // keys and a byte of the signature: no check before the signature's
    // can refuse them.
    for offset in [4041, 4072, 100, 5000] {
        let mut b = inception.clone();
        b[offset] ^= 0x01;
        let event = KeyEvent::decode(&b).unwrap();
        assert_eq!(
            KeyState::incept(&event).err(),
            Some(LogError::Signature),
            "inception, offset {offset}"
        );
    }
    let state = KeyState::incept(&KeyEvent::decode(&v("responder", "inception")).unwrap()).unwrap();
    let rotation = v("responder", "rotation");
    for offset in [4041, 100, 5000] {
        let mut b = rotation.clone();
        b[offset] ^= 0x01;
        let event = KeyEvent::decode(&b).unwrap();
        assert_eq!(
            state.apply(&event).err(),
            Some(LogError::Signature),
            "rotation, offset {offset}"
        );
    }
}

/// Public keys that FIPS 203 and 204 accept and no key generation gives:
/// the vector t or t1 is zero. They are valid here too, and weaken only
/// the party that makes them (`docs/THREAT_MODEL.md`, adversary U).
#[test]
fn degenerate_post_quantum_keys_pass_the_checks_of_the_standards() {
    let credential = v("responder", "credential");
    let mut mlkem: [u8; MLKEM1024_PUBLIC_KEY_LEN] = credential[104..1672].try_into().unwrap();
    MlKemPublicKey::from_bytes(&mlkem).unwrap();
    mlkem[..1536].fill(0);
    assert!(MlKemPublicKey::from_bytes(&mlkem).is_ok());

    let mut composite = *secret("responder", "authority0_private")
        .public_key()
        .as_bytes();
    composite[32..1952].fill(0);
    let key = CompositePublicKey::from_bytes(&composite).unwrap();
    // The other half still has to be right.
    let signature = secret("responder", "authority0_private")
        .sign(SignatureContext::KeyEvent, b"message")
        .unwrap();
    assert!(
        key.verify(SignatureContext::KeyEvent, b"message", &signature)
            .is_err()
    );
    let mut no_ed25519 = composite;
    no_ed25519[1952..].fill(0);
    assert!(CompositePublicKey::from_bytes(&no_ed25519).is_err());
}

/// The Ed25519 half of a composite signature with S replaced by S + L,
/// the group order: the same point equation holds, and the signature must
/// still be refused (section 10.1, strict verification), so that a
/// signature has one encoding.
#[test]
fn a_non_canonical_ed25519_scalar_in_a_composite_is_refused() {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let key = CompositeSecretKey::from_seed(&[9; 64]).unwrap();
    let signature = key.sign(SignatureContext::Credential, b"m").unwrap();
    key.public_key()
        .verify(SignatureContext::Credential, b"m", &signature)
        .unwrap();
    let mut bytes = *signature.as_bytes();
    let s = &mut bytes[COMPOSITE_SIGNATURE_LEN - 32..];
    let mut carry = 0_u16;
    for (byte, l) in s.iter_mut().zip(L) {
        let sum = u16::from(*byte) + u16::from(l) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert_eq!(
        key.public_key().verify(
            SignatureContext::Credential,
            b"m",
            &CompositeSignature::from_bytes(bytes)
        ),
        Err(IdentityError::InvalidSignature)
    );
}

/// `sum(bytes[i] * 256^i) * a`, in the field of the scalars of Ed25519.
fn times<S>(a: S, little_endian: &[u8]) -> S
where
    S: Copy + From<u64> + std::ops::Add<Output = S> + std::ops::Mul<Output = S>,
{
    little_endian.iter().rev().fold(S::from(0), |sum, byte| {
        sum * S::from(256) + S::from(u64::from(*byte))
    }) * a
}

/// The holder of a key can sign with the identity element as R: then
/// S = H(R, A, M) a satisfies the equation, and the same S serves every
/// message that hashes alike. Strict verification refuses an R of small
/// order, and one in a second encoding (section 10.1); the ordinary
/// verification of the library accepts the first, which shows that the
/// equation holds and the strict check is what refuses.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "shows what verification that is not strict accepts"
)]
fn an_ed25519_r_of_small_order_or_not_canonical_is_refused() {
    use ed25519_dalek::{Signature, SigningKey, Verifier};

    let key = CompositeSecretKey::from_seed(&[9; 64]).unwrap();
    let context = SignatureContext::Credential;
    let good = key.sign(context, b"m").unwrap();
    let m = message_representative(context.as_bytes(), b"m").unwrap();
    let ed25519 = SigningKey::from_bytes(&[9; 32]);

    // y = 1, and the same point written as y = 1 + p.
    let mut identity = [0_u8; 32];
    identity[0] = 1;
    let mut second_encoding = [0xff_u8; 32];
    second_encoding[0] = 0xee;
    second_encoding[31] = 0x7f;
    for (r, ordinary) in [(identity, true), (second_encoding, false)] {
        let challenge = sha2::Sha512::new()
            .chain_update(r)
            .chain_update(ed25519.verifying_key().as_bytes())
            .chain_update(&m)
            .finalize();
        let mut half = [0_u8; 64];
        half[..32].copy_from_slice(&r);
        half[32..].copy_from_slice(&times(ed25519.to_scalar(), &challenge).to_bytes());
        let signature = Signature::from_bytes(&half);
        assert_eq!(
            ed25519.verifying_key().verify(&m, &signature).is_ok(),
            ordinary
        );
        let mut bytes = *good.as_bytes();
        bytes[MLDSA65_SIGNATURE_LEN..].copy_from_slice(&half);
        assert!(
            key.public_key()
                .verify(context, b"m", &CompositeSignature::from_bytes(bytes))
                .is_err()
        );
    }
}

/// ML-DSA-65 halves that do not decode (section 10.4). The first two say
/// the same as the valid signature to a reader that does not insist on one
/// encoding of the hint.
#[test]
fn a_malformed_ml_dsa_half_in_a_composite_is_refused() {
    // FIPS 204, sigEncode: 48 bytes of challenge, 5 * 256 coefficients of z
    // in 20 bits, then the hint: 55 positions and 6 running counts.
    const Z: usize = 48;
    const HINT: usize = Z + 5 * 640;
    const COUNTS: usize = HINT + 55;
    assert_eq!(COUNTS + 6, MLDSA65_SIGNATURE_LEN);

    type Break = fn(&mut [u8]);
    let cases: [(&str, Break); 7] = [
        ("a position after the last one in use", |s| {
            s[COUNTS - 1] = 1;
        }),
        ("two positions in the other order", |s| {
            s.swap(HINT, HINT + 1);
        }),
        ("a position twice", |s| s[HINT + 1] = s[HINT]),
        ("more positions than the hint holds", |s| {
            s[COUNTS + 5] = 56;
        }),
        ("counts that go down", |s| s[COUNTS + 1] = 0),
        ("z at its lower bound", |s| {
            // gamma1 - z = 0xfffff, so z = -(2^19 - 1).
            s[Z] = 0xff;
            s[Z + 1] = 0xff;
            s[Z + 2] |= 0x0f;
        }),
        ("z at its upper bound", |s| {
            // gamma1 - z = 0, so z = 2^19.
            s[Z] = 0;
            s[Z + 1] = 0;
            s[Z + 2] &= 0xf0;
        }),
    ];
    let key = CompositeSecretKey::from_seed(&[9; 64]).unwrap();
    let context = SignatureContext::KeyEvent;
    let good = key.sign_deterministic(context, b"m").unwrap();
    key.public_key().verify(context, b"m", &good).unwrap();
    // What the first two cases rely on: positions left over, and two in the
    // first polynomial.
    assert!(good.as_bytes()[COUNTS + 5] < 55);
    assert!(good.as_bytes()[COUNTS] >= 2);
    for (name, change) in cases {
        let mut bytes = *good.as_bytes();
        change(&mut bytes);
        assert!(bytes != *good.as_bytes(), "{name}");
        assert!(
            key.public_key()
                .verify(context, b"m", &CompositeSignature::from_bytes(bytes))
                .is_err(),
            "{name}"
        );
    }
}

/// `verify_log` over whole logs: every event is genuine and correctly
/// signed, and only its place is wrong.
#[test]
fn a_log_with_a_gap_or_an_event_of_another_identity_is_refused() {
    let (inception, rotation, state0, _) = responder_log();
    let abandonment = KeyEvent::decode(&v("responder", "abandonment")).unwrap();
    let kit0 = kit("responder", "kit0_secret");

    // Another identity whose first kit is the same one, so that its second
    // event reveals the rotation keys the responder's inception commits to.
    let authority = CompositeSecretKey::from_seed(&[21; 64]).unwrap();
    let next = CompositeSecretKey::from_seed(&[22; 64]).unwrap();
    let next_kit = RecoveryKit::from_secret(&[23; 32]).unwrap();
    let other_inception = KeyEvent::inception_deterministic(&authority, &kit0).unwrap();
    let other_state = KeyState::incept(&other_inception).unwrap();
    let other_rotation =
        KeyEvent::rotation_deterministic(&other_state, &kit0, Some((next.public_key(), &next_kit)))
            .unwrap();

    let [i, r, a] = [&inception, &rotation, &abandonment];
    let [oi, or] = [&other_inception, &other_rotation];
    let cases: [(&str, &[&KeyEvent], Option<LogError>); 11] = [
        ("the whole log", &[i, r, a], None),
        ("the other log", &[oi, or], None),
        ("no inception", &[r, a], Some(LogError::Chain)),
        ("a gap", &[i, a], Some(LogError::Chain)),
        ("an event twice", &[i, r, r], Some(LogError::Chain)),
        ("the inception twice", &[i, i], Some(LogError::Chain)),
        ("out of order", &[i, a, r], Some(LogError::Chain)),
        ("another identity's event", &[i, or], Some(LogError::Chain)),
        ("another identity's start", &[oi, r], Some(LogError::Chain)),
        (
            "another identity after the end",
            &[i, r, a, or],
            Some(LogError::Abandoned),
        ),
        ("the end twice", &[i, r, a, a], Some(LogError::Abandoned)),
    ];
    for (name, events, expected) in cases {
        let events: Vec<KeyEvent> = events.iter().map(|event| (*event).clone()).collect();
        assert_eq!(verify_log(&events).err(), expected, "{name}");
    }

    // Renamed to the responder's identity and signed again, the other
    // event still names another head.
    let mut b = other_rotation.encode();
    b[at::IDENTITY].copy_from_slice(state0.identity().as_bytes());
    let renamed = resigned(&b, kit0.rotation_keys());
    assert_eq!(
        verify_log(&[inception.clone(), renamed]).err(),
        Some(LogError::Chain)
    );

    // An identity can be abandoned from its first state.
    let ended = KeyEvent::abandonment(&state0, &kit0).unwrap();
    assert!(verify_log(&[inception, ended]).unwrap().is_abandoned());
}

/// No two of the keys that meet in a rotation share a component: the
/// authority keys of the state left, the rotation keys and the new
/// authority keys (section 16.2, rule 2), with either component shared.
#[test]
fn keys_that_share_one_component_are_refused() {
    /// The keys whose seeds are these bytes, ML-DSA-65 then Ed25519.
    fn keys(mldsa: u8, ed25519: u8) -> CompositeSecretKey {
        let mut seed = [mldsa; 64];
        seed[32..].fill(ed25519);
        CompositeSecretKey::from_seed(&seed).unwrap()
    }
    /// An inception by `authority` that commits to `rotation`, and the
    /// result of a rotation signed by `rotation` to `new`.
    fn rotate(
        authority: &CompositeSecretKey,
        rotation: &CompositeSecretKey,
        new: &CompositeSecretKey,
    ) -> Result<KeyState, LogError> {
        let mut b = v("responder", "inception");
        b[at::AUTHORITY].copy_from_slice(authority.public_key().as_bytes());
        b[at::NEXT].copy_from_slice(&rotation.public_key().commitment());
        let state = KeyState::incept(&resigned(&b, authority))?;
        let mut b = v("responder", "rotation");
        b[at::IDENTITY].copy_from_slice(state.identity().as_bytes());
        b[at::PREVIOUS].copy_from_slice(state.head());
        b[at::AUTHORITY].copy_from_slice(new.public_key().as_bytes());
        b[at::ROTATION].copy_from_slice(rotation.public_key().as_bytes());
        state.apply(&resigned(&b, rotation))
    }

    let [authority, rotation, new] = [keys(1, 2), keys(3, 4), keys(5, 6)];
    assert!(rotate(&authority, &rotation, &new).is_ok());
    for (name, authority, rotation, new) in [
        ("rotation, old ML-DSA", &authority, &keys(1, 4), &new),
        ("rotation, old Ed25519", &authority, &keys(3, 2), &new),
        ("new, old ML-DSA", &authority, &rotation, &keys(1, 6)),
        ("new, old Ed25519", &authority, &rotation, &keys(5, 2)),
        ("new, rotation ML-DSA", &authority, &rotation, &keys(3, 6)),
        ("new, rotation Ed25519", &authority, &rotation, &keys(5, 4)),
    ] {
        assert_eq!(
            rotate(authority, rotation, new).err(),
            Some(LogError::KeysNotApart),
            "{name}"
        );
    }
}
