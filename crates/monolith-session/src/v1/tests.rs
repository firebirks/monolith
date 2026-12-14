//! Tests of the v1 engine: the handshake of `docs/vectors/handshake-v1.txt`,
//! written by `clatter` 2.3.0, which shares no code with this crate, the
//! fetch of `docs/vectors/protocol-v1.txt`, written by the lab, and the
//! refusals of sections 4, 5, 10 and 18.

use monolith_identity::v1::{Identity, KeyEvent, KeyState};
use monolith_protocol::v1::{CARD_LEN, Card, Credential, LogPage};
use sha2::{Digest, Sha256};

use super::*;

const PROTOCOL_VECTORS: &str = include_str!("../../../../docs/vectors/protocol-v1.txt");
const HANDSHAKE_VECTORS: &str = include_str!("../../../../docs/vectors/handshake-v1.txt");
const SPECIFICATION: &str = include_str!("../../../../docs/PROTOCOL.md");

fn value(file: &'static str, section: &str, key: &str) -> &'static str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in file.lines() {
        if line.starts_with('[') {
            in_section = line == header;
        } else if in_section {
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
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn p(section: &str, key: &str) -> Vec<u8> {
    unhex(value(PROTOCOL_VECTORS, section, key))
}

fn h(key: &str) -> Vec<u8> {
    unhex(value(HANDSHAKE_VECTORS, "Monolith Protocol v1", key))
}

/// The stream of a label, as the lab and `xcheck` draw their inputs:
/// SHA-256 of the label and a big-endian counter, block after block.
fn stream<const N: usize>(label: &str) -> [u8; N] {
    let mut out = Vec::new();
    let mut counter: u64 = 0;
    while out.len() < N {
        let mut hasher = Sha256::new();
        hasher.update(label.as_bytes());
        hasher.update(counter.to_be_bytes());
        out.extend_from_slice(&hasher.finalize());
        counter += 1;
    }
    out.truncate(N);
    out.try_into().unwrap()
}

fn transport_keys(section: &str) -> TransportSecretKeys {
    let mut seed = p(section, "transport_dh_secret");
    seed.extend(p(section, "transport_kem_seed"));
    TransportSecretKeys::from_seed(&seed.try_into().unwrap()).unwrap()
}

fn identity(section: &str) -> Identity {
    Identity::from_bytes(p(section, "identity").try_into().unwrap())
}

fn card(section: &str) -> Card {
    Card::decode(&p(section, "card")).unwrap()
}

fn credential(section: &str) -> Credential {
    Credential::decode(&p(section, "credential")).unwrap()
}

/// The randomness of each message of the recorded handshake: the
/// ephemeral keys from the streams of their labels; each side draws `m`
/// from its own stream of the handshake label, 32 bytes per
/// encapsulation.
fn recorded_randomness() -> [MessageRandomness; 3] {
    let m: [u8; 64] = stream("pq-lab handshake randomness");
    let first: [u8; 32] = m[..32].try_into().unwrap();
    let second: [u8; 32] = m[32..].try_into().unwrap();
    [
        MessageRandomness::fixed(
            stream("initiator ephemeral dh"),
            stream("initiator ephemeral kem"),
            first,
        ),
        MessageRandomness::fixed(
            stream("responder ephemeral dh"),
            stream("responder ephemeral kem"),
            first,
        ),
        MessageRandomness::fixed([1; 32], [1; 64], second),
    ]
}

/// One frame of section 5: the u16 length, then the type, the body length,
/// the body and zero padding to a multiple of 1024 bytes, sealed.
fn frame(transport: &mut Transport, kind: u16, body: &[u8]) -> Vec<u8> {
    let mut plain = kind.to_be_bytes().to_vec();
    plain.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(body);
    plain.resize(plain.len().div_ceil(1024) * 1024, 0);
    let sealed = transport.encrypt(&plain).unwrap();
    let mut out = u16::try_from(sealed.len()).unwrap().to_be_bytes().to_vec();
    out.extend(sealed);
    out
}

#[test]
fn the_specification_names_the_handshake_vectors() {
    let digest: String = Sha256::digest(HANDSHAKE_VECTORS.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(SPECIFICATION.contains(&format!("`{digest}`")), "{digest}");
}

#[test]
fn the_recorded_handshake_replays_byte_for_byte() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    let responder_identity = identity("responder");
    // The keys dialed are those of the responder's credential.
    let dialed = credential("responder");
    assert_eq!(dialed.transport(), responder_keys.public_keys());
    assert_eq!(
        credential("initiator").transport(),
        initiator_keys.public_keys()
    );

    assert_eq!(prologue(&responder_identity).to_vec(), h("prologue"));
    let [r1, r2, r4] = recorded_randomness();

    let (initiator, message1) = initiator_start_fixed(
        &initiator_keys,
        &responder_identity,
        dialed.transport(),
        &r1,
    )
    .unwrap();
    assert_eq!(message1.to_vec(), h("message1"));

    let responder = Responder::new(&responder_keys, &responder_identity);
    let (responder, message2) = responder.read_message_1_fixed(&message1, &r2).unwrap();
    assert_eq!(message2.to_vec(), h("message2"));

    let initiator = initiator.read_message_2(&message2).unwrap();
    let (initiator, message3) = initiator
        .write_message_3(&card("initiator"), &credential("initiator"))
        .unwrap();
    assert_eq!(message3.to_vec(), h("message3"));

    let received = responder.read_message_3(&message3).unwrap();
    assert_eq!(received.initiator_keys(), initiator_keys.public_keys());
    let checked = received.check_payload(&responder_identity).unwrap();
    assert_eq!(*checked.card().encode(), *card("initiator").encode());
    assert_eq!(
        checked.credential().encode(),
        credential("initiator").encode()
    );
    let (mut responder, message4) = checked.write_message_4_fixed(&r4).unwrap();
    assert_eq!(message4.to_vec(), h("message4"));

    let mut initiator = initiator.read_message_4(&message4).unwrap();
    assert_eq!(initiator.handshake_hash().to_vec(), h("handshake_hash"));
    assert_eq!(responder.handshake_hash().to_vec(), h("handshake_hash"));

    // The first frames: the initiator's page, the responder's
    // ContactAccept.
    let first_i = frame(&mut initiator, 0x0033, &p("initiator", "page0"));
    let first_r = frame(&mut responder, 0x0011, b"");
    assert_eq!(first_i, h("first_frame_of_initiator"));
    assert_eq!(first_r, h("first_frame_of_responder"));

    // The responder opens the page; with it the initiator's credential
    // verifies (section 4.7).
    let plain = responder.decrypt(&first_i[2..]).unwrap();
    assert_eq!(&plain[..2], &[0x00, 0x33]);
    let body_len = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
    let page = LogPage::decode(&plain[4..4 + body_len]).unwrap();
    let state = KeyState::incept(&page.events()[0]).unwrap();
    credential("initiator").verify_under(&state).unwrap();
    let opened = initiator.decrypt(&first_r[2..]).unwrap();
    assert_eq!(&opened[..4], &[0x00, 0x11, 0x00, 0x00]);
    assert_eq!(initiator.send_state().counter(), 1);
    assert_eq!(initiator.receive_state().counter(), 1);
}

/// A complete handshake with fresh keys and randomness from the operating
/// system, through the production entry points.
struct Run {
    initiator: Transport,
    responder: Transport,
}

fn handshake_with_os_randomness() -> Run {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    let responder_identity = identity("responder");
    let (initiator, m1) = initiator_start(
        &initiator_keys,
        &responder_identity,
        responder_keys.public_keys(),
    )
    .unwrap();
    let (responder, m2) = Responder::new(&responder_keys, &responder_identity)
        .read_message_1(&m1)
        .unwrap();
    let (initiator, m3) = initiator
        .read_message_2(&m2)
        .unwrap()
        .write_message_3(&card("initiator"), &credential("initiator"))
        .unwrap();
    let (responder, m4) = responder
        .read_message_3(&m3)
        .unwrap()
        .check_payload(&responder_identity)
        .unwrap()
        .write_message_4()
        .unwrap();
    let initiator = initiator.read_message_4(&m4).unwrap();
    Run {
        initiator,
        responder,
    }
}

#[test]
fn handshakes_with_fresh_randomness_agree_and_differ() {
    let a = handshake_with_os_randomness();
    let b = handshake_with_os_randomness();
    assert_eq!(a.initiator.handshake_hash(), a.responder.handshake_hash());
    assert_ne!(a.initiator.handshake_hash(), b.initiator.handshake_hash());
    assert_ne!(a.initiator.handshake_hash().to_vec(), h("handshake_hash"));
}

#[test]
fn transport_messages_follow_the_counter_and_the_direction() {
    let Run {
        mut initiator,
        mut responder,
    } = handshake_with_os_randomness();
    let one = initiator.encrypt(b"one").unwrap();
    let two = initiator.encrypt(b"two").unwrap();
    // A message out of order, damaged, or replayed is refused, and the
    // receiving counter does not move.
    assert_eq!(responder.decrypt(&two), Err(EngineError::Decrypt));
    let mut damaged = one.clone();
    damaged[0] ^= 1;
    assert_eq!(responder.decrypt(&damaged), Err(EngineError::Decrypt));
    assert_eq!(responder.receive_state().counter(), 0);
    assert_eq!(responder.decrypt(&one).unwrap().as_slice(), b"one");
    assert_eq!(responder.decrypt(&one), Err(EngineError::Decrypt));
    assert_eq!(responder.decrypt(&two).unwrap().as_slice(), b"two");
    // Each direction has its own key: a side cannot open what it sent,
    // and the reflection of a message to its sender fails.
    let back = responder.encrypt(b"back").unwrap();
    assert_eq!(responder.decrypt(&back), Err(EngineError::Decrypt));
    let mine = initiator.encrypt(b"mine").unwrap();
    assert_eq!(initiator.decrypt(&mine), Err(EngineError::Decrypt));
    assert_eq!(initiator.decrypt(&back).unwrap().as_slice(), b"back");
}

// Refusals of the handshake.

/// Message 1 of the recorded handshake and the states around it.
fn recorded_message1() -> [u8; MESSAGE1_LEN] {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    let [r1, _, _] = recorded_randomness();
    initiator_start_fixed(
        &initiator_keys,
        &identity("responder"),
        responder_keys.public_keys(),
        &r1,
    )
    .unwrap()
    .1
}

#[test]
fn a_message_1_for_another_identity_or_other_keys_fails() {
    let responder_keys = transport_keys("responder");
    let message1 = recorded_message1();
    // A responder whose identity is not the one in the initiator's
    // prologue: Noise rejects (section 4.6).
    let other = Responder::new(&responder_keys, &identity("initiator"));
    assert_eq!(
        other.read_message_1(&message1).err(),
        Some(EngineError::Decrypt)
    );
    // A responder with other transport keys under the right identity.
    let other_keys = transport_keys("initiator");
    let other = Responder::new(&other_keys, &identity("responder"));
    assert_eq!(
        other.read_message_1(&message1).err(),
        Some(EngineError::Decrypt)
    );
}

#[test]
fn messages_of_the_wrong_length_are_refused() {
    let responder_keys = transport_keys("responder");
    let message1 = recorded_message1();
    for len in [0, 1, MESSAGE1_LEN - 1, MESSAGE1_LEN + 1, MESSAGE3_LEN] {
        let mut bytes = message1.to_vec();
        bytes.resize(len, 0);
        let responder = Responder::new(&responder_keys, &identity("responder"));
        assert_eq!(
            responder.read_message_1(&bytes).err(),
            Some(EngineError::Length),
            "{len}"
        );
    }
}

#[test]
fn every_part_of_message_1_is_authenticated() {
    let responder_keys = transport_keys("responder");
    let message1 = recorded_message1();
    // A byte of the KEM ciphertext, of each ephemeral key, of the tag.
    for index in [0, 800, 1567, 1568, 1599, 1600, 2000, 3167, 3168, 3183] {
        let mut bytes = message1;
        bytes[index] ^= 0x01;
        let responder = Responder::new(&responder_keys, &identity("responder"));
        let refused = responder.read_message_1(&bytes).err();
        assert!(
            matches!(
                refused,
                Some(EngineError::Decrypt | EngineError::InvalidKey)
            ),
            "{index}: {refused:?}"
        );
    }
}

#[test]
fn invalid_ephemeral_keys_in_message_1_are_refused() {
    let responder_keys = transport_keys("responder");
    let message1 = recorded_message1();
    // X25519: the zero point and a point of order 8 (section 10.2).
    for point in [
        [0_u8; 32],
        unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap(),
    ] {
        let mut bytes = message1;
        bytes[1568..1600].copy_from_slice(&point);
        let responder = Responder::new(&responder_keys, &identity("responder"));
        assert_eq!(
            responder.read_message_1(&bytes).err(),
            Some(EngineError::InvalidKey)
        );
    }
    // ML-KEM: a coefficient of 4095, above q = 3329 (section 10.3).
    let mut bytes = message1;
    bytes[1600] = 0xff;
    bytes[1601] |= 0x0f;
    let responder = Responder::new(&responder_keys, &identity("responder"));
    assert_eq!(
        responder.read_message_1(&bytes).err(),
        Some(EngineError::InvalidKey)
    );
}

#[test]
fn random_messages_are_refused_without_a_panic() {
    let responder_keys = transport_keys("responder");
    let initiator_keys = transport_keys("initiator");
    for round in 0..24_u32 {
        let mut bytes = vec![0_u8; MESSAGE1_LEN];
        getrandom::fill(&mut bytes).unwrap();
        let responder = Responder::new(&responder_keys, &identity("responder"));
        assert!(responder.read_message_1(&bytes).is_err(), "{round}");

        let (initiator, _) = initiator_start(
            &initiator_keys,
            &identity("responder"),
            responder_keys.public_keys(),
        )
        .unwrap();
        getrandom::fill(&mut bytes).unwrap();
        assert!(initiator.read_message_2(&bytes).is_err(), "{round}");
    }
}

/// The recorded handshake up to the state of each side before message 3.
fn up_to_message_3<'k>(
    initiator_keys: &'k TransportSecretKeys,
    responder_keys: &'k TransportSecretKeys,
) -> (InitiatorReadyForMessage3<'k>, ResponderAwaitingMessage3) {
    let [r1, r2, _] = recorded_randomness();
    let responder_identity = identity("responder");
    let (initiator, m1) = initiator_start_fixed(
        initiator_keys,
        &responder_identity,
        responder_keys.public_keys(),
        &r1,
    )
    .unwrap();
    let (responder, m2) = Responder::new(responder_keys, &responder_identity)
        .read_message_1_fixed(&m1, &r2)
        .unwrap();
    (initiator.read_message_2(&m2).unwrap(), responder)
}

#[test]
fn every_part_of_message_2_is_authenticated() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    let message2 = h("message2");
    for index in [0, 1567, 1568, 1599, 1600, 3167, 3168, 3183] {
        let [r1, _, _] = recorded_randomness();
        let (initiator, _) = initiator_start_fixed(
            &initiator_keys,
            &identity("responder"),
            responder_keys.public_keys(),
            &r1,
        )
        .unwrap();
        let mut bytes = message2.clone();
        bytes[index] ^= 0x80;
        let refused = initiator.read_message_2(&bytes).err();
        assert!(
            matches!(
                refused,
                Some(EngineError::Decrypt | EngineError::InvalidKey)
            ),
            "{index}: {refused:?}"
        );
    }
}

#[test]
fn every_part_of_message_3_and_4_is_authenticated() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    for index in [0, 47, 48, 1631, 1632, 4000, 6871] {
        let (_, responder) = up_to_message_3(&initiator_keys, &responder_keys);
        let mut bytes = h("message3");
        bytes[index] ^= 0x01;
        assert_eq!(
            responder.read_message_3(&bytes).err(),
            Some(EngineError::Decrypt),
            "{index}"
        );
    }
    for index in [0, 1583, 1584, 1599] {
        let (initiator, _) = up_to_message_3(&initiator_keys, &responder_keys);
        let (initiator, _) = initiator
            .write_message_3(&card("initiator"), &credential("initiator"))
            .unwrap();
        let mut bytes = h("message4");
        bytes[index] ^= 0x01;
        assert_eq!(
            initiator.read_message_4(&bytes).err(),
            Some(EngineError::Decrypt),
            "{index}"
        );
    }
    // A message 3 of another handshake.
    let (_, responder) = up_to_message_3(&initiator_keys, &responder_keys);
    let other = handshake_message_3_with_os_randomness(&initiator_keys, &responder_keys);
    assert_eq!(
        responder.read_message_3(&other).err(),
        Some(EngineError::Decrypt)
    );
}

fn handshake_message_3_with_os_randomness(
    initiator_keys: &TransportSecretKeys,
    responder_keys: &TransportSecretKeys,
) -> [u8; MESSAGE3_LEN] {
    let responder_identity = identity("responder");
    let (initiator, m1) = initiator_start(
        initiator_keys,
        &responder_identity,
        responder_keys.public_keys(),
    )
    .unwrap();
    let (_, m2) = Responder::new(responder_keys, &responder_identity)
        .read_message_1(&m1)
        .unwrap();
    initiator
        .read_message_2(&m2)
        .unwrap()
        .write_message_3(&card("initiator"), &credential("initiator"))
        .unwrap()
        .1
}

#[test]
fn the_initiator_refuses_to_write_a_payload_a_responder_would_refuse() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    // The card of one identity with the credential of another.
    let (initiator, _) = up_to_message_3(&initiator_keys, &responder_keys);
    assert_eq!(
        initiator
            .write_message_3(&card("responder"), &credential("initiator"))
            .err(),
        Some(EngineError::Payload)
    );
    // A card with an invitation capability.
    let (initiator, _) = up_to_message_3(&initiator_keys, &responder_keys);
    let with_capability = Card::decode(&p("responder", "card_capability")).unwrap();
    assert_eq!(
        initiator
            .write_message_3(&with_capability, &credential("responder"))
            .err(),
        Some(EngineError::Payload)
    );
    // A credential that agrees with its card but states other transport
    // keys than those of this handshake.
    let (initiator, _) = up_to_message_3(&initiator_keys, &responder_keys);
    assert_eq!(
        initiator
            .write_message_3(&card("responder"), &credential("responder"))
            .err(),
        Some(EngineError::Payload)
    );
}

/// Runs a handshake up to the responder's check of message 3, with the
/// initiator's transport keys `initiator_keys` and a payload sealed as
/// given, bypassing the initiator's own refusal.
fn responder_check(
    initiator_keys: &TransportSecretKeys,
    payload: &[u8; MESSAGE3_PAYLOAD_LEN],
) -> Result<ResponderChecked, EngineError> {
    let responder_keys = transport_keys("responder");
    let responder_identity = identity("responder");
    let (initiator, m1) = initiator_start(
        initiator_keys,
        &responder_identity,
        responder_keys.public_keys(),
    )
    .unwrap();
    let (responder, m2) = Responder::new(&responder_keys, &responder_identity)
        .read_message_1(&m1)
        .unwrap();
    let (_, m3) = initiator
        .read_message_2(&m2)
        .unwrap()
        .write_message_3_unchecked(payload)
        .unwrap();
    responder
        .read_message_3(&m3)
        .unwrap()
        .check_payload(&responder_identity)
}

fn payload_of(card: &Card, credential: &Credential) -> [u8; MESSAGE3_PAYLOAD_LEN] {
    let mut out = card.encode().to_vec();
    out.extend(credential.encode());
    out.try_into().unwrap()
}

#[test]
fn the_responder_checks_the_payload_of_message_3() {
    let initiator_keys = transport_keys("initiator");
    let good = payload_of(&card("initiator"), &credential("initiator"));
    assert_eq!(good.to_vec(), p("initiator", "message3_payload"));
    assert!(responder_check(&initiator_keys, &good).is_ok());

    // Check 3: a card that does not decode; a credential that does not.
    let mut bad = good;
    bad[0] ^= 0xff;
    assert_eq!(
        responder_check(&initiator_keys, &bad).err(),
        Some(EngineError::Payload)
    );
    let mut bad = good;
    bad[CARD_LEN + 1] ^= 0xff;
    assert_eq!(
        responder_check(&initiator_keys, &bad).err(),
        Some(EngineError::Payload)
    );

    // Check 4: a card and a credential that do not agree.
    let mismatched = payload_of(&card("responder"), &credential("initiator"));
    assert_eq!(
        responder_check(&initiator_keys, &mismatched).err(),
        Some(EngineError::Payload)
    );
    // Check 4: the credential's transport keys are not those Noise
    // received: the initiator ran the handshake with the responder's keys
    // and sent its own credential.
    let responder_keys = transport_keys("responder");
    assert_eq!(
        responder_check(&responder_keys, &good).err(),
        Some(EngineError::Payload)
    );
    // Check 5: the responder's own identity, with the keys that go with
    // it, so that checks 3 and 4 pass.
    let own = payload_of(&card("responder"), &credential("responder"));
    assert_eq!(
        responder_check(&responder_keys, &own).err(),
        Some(EngineError::Payload)
    );
}

/// The initiator's credential issued again under its head with the
/// authority keys of the vectors, at another epoch or with another
/// endpoint.
fn initiator_credential_with(
    epoch: u64,
    endpoint: &monolith_identity::OnionServiceKey,
) -> Credential {
    let state = KeyState::incept(&KeyEvent::decode(&p("initiator", "inception")).unwrap()).unwrap();
    let authority = monolith_identity::v1::CompositeSecretKey::from_seed(
        &p("initiator", "authority0_private").try_into().unwrap(),
    )
    .unwrap();
    Credential::issue(
        &state,
        &authority,
        monolith_identity::EndpointEpoch::new(epoch).unwrap(),
        transport_keys("initiator").public_keys(),
        endpoint,
    )
    .unwrap()
}

#[test]
fn the_responder_wants_the_credential_at_the_card_s_position() {
    let initiator_keys = transport_keys("initiator");
    let card = card("initiator");
    let own_endpoint = *credential("initiator").endpoint();
    // Issued again as it is: the same position, accepted.
    let same = initiator_credential_with(1, &own_endpoint);
    assert!(responder_check(&initiator_keys, &payload_of(&card, &same)).is_ok());
    // A newer epoch than the card: a successor, which section 4.4 check
    // 4 does not accept in message 3.
    let newer = initiator_credential_with(2, &own_endpoint);
    assert_eq!(
        responder_check(&initiator_keys, &payload_of(&card, &newer)).err(),
        Some(EngineError::Payload)
    );
    // The card's epoch, another endpoint.
    let other_endpoint = *credential("responder").endpoint();
    let moved = initiator_credential_with(1, &other_endpoint);
    assert_eq!(
        responder_check(&initiator_keys, &payload_of(&card, &moved)).err(),
        Some(EngineError::Payload)
    );
    // A card whose flags announce a capability cannot be the 145 bytes of
    // the payload: it does not decode, so check 3 refuses it.
    let mut with_flag = payload_of(&card, &credential("initiator"));
    let capability_card = p("responder", "card_capability");
    with_flag[..CARD_LEN].copy_from_slice(&capability_card[..CARD_LEN]);
    assert_eq!(
        responder_check(&initiator_keys, &with_flag).err(),
        Some(EngineError::Payload)
    );
}

#[test]
fn messages_2_3_and_4_of_the_wrong_length_are_refused() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    for (len, expected) in [
        (MESSAGE2_LEN - 1, EngineError::Length),
        (MESSAGE2_LEN + 1, EngineError::Length),
        (0, EngineError::Length),
    ] {
        let [r1, _, _] = recorded_randomness();
        let (initiator, _) = initiator_start_fixed(
            &initiator_keys,
            &identity("responder"),
            responder_keys.public_keys(),
            &r1,
        )
        .unwrap();
        let mut bytes = h("message2");
        bytes.resize(len, 0);
        assert_eq!(
            initiator.read_message_2(&bytes).err(),
            Some(expected),
            "2: {len}"
        );
    }
    for len in [MESSAGE3_LEN - 1, MESSAGE3_LEN + 1, MESSAGE3_LEN + 16] {
        let (_, responder) = up_to_message_3(&initiator_keys, &responder_keys);
        let mut bytes = h("message3");
        bytes.resize(len, 0);
        assert_eq!(
            responder.read_message_3(&bytes).err(),
            Some(EngineError::Length),
            "3: {len}"
        );
    }
    for len in [MESSAGE4_LEN - 1, MESSAGE4_LEN + 1, 16] {
        let (initiator, _) = up_to_message_3(&initiator_keys, &responder_keys);
        let (initiator, _) = initiator
            .write_message_3(&card("initiator"), &credential("initiator"))
            .unwrap();
        let mut bytes = h("message4");
        bytes.resize(len, 0);
        assert_eq!(
            initiator.read_message_4(&bytes).err(),
            Some(EngineError::Length),
            "4: {len}"
        );
    }
}

#[test]
fn invalid_ephemeral_keys_in_message_2_are_refused() {
    let initiator_keys = transport_keys("initiator");
    let responder_keys = transport_keys("responder");
    let order_8: [u8; 32] =
        unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap();
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for point in [[0_u8; 32], order_8] {
        let mut bytes = h("message2");
        bytes[1568..1600].copy_from_slice(&point);
        cases.push(bytes);
    }
    // The responder's ephemeral ML-KEM key, never used, is checked too.
    let mut bytes = h("message2");
    bytes[1600] = 0xff;
    bytes[1601] |= 0x0f;
    cases.push(bytes);
    for bytes in cases {
        let [r1, _, _] = recorded_randomness();
        let (initiator, _) = initiator_start_fixed(
            &initiator_keys,
            &identity("responder"),
            responder_keys.public_keys(),
            &r1,
        )
        .unwrap();
        assert_eq!(
            initiator.read_message_2(&bytes).err(),
            Some(EngineError::InvalidKey)
        );
    }
}

#[test]
fn debug_output_shows_no_secret() {
    let keys = transport_keys("responder");
    let responder = Responder::new(&keys, &identity("responder"));
    assert_eq!(format!("{responder:?}"), "Responder([redacted])");
    let Run { initiator, .. } = handshake_with_os_randomness();
    assert_eq!(format!("{initiator:?}"), "Transport([redacted])");
    let random = MessageRandomness::fixed([1; 32], [2; 64], [3; 32]);
    assert_eq!(format!("{random:?}"), "MessageRandomness([redacted])");
}

// The fetch.

fn fetch_keys() -> FetchKeys {
    let card = card("responder");
    FetchKeys::new(card.identity(), card.transport_commitment())
}

fn responder_page0() -> LogPage {
    LogPage::decode(&p("responder", "page0")).unwrap()
}

#[test]
fn the_recorded_fetch_reproduces_and_opens() {
    let keys = fetch_keys();
    let nonce: [u8; 16] = p("fetch", "nonce").try_into().unwrap();
    let salt: [u8; 16] = p("fetch", "salt").try_into().unwrap();
    let request = keys.request_with_nonce(&nonce, 0).unwrap();
    assert_eq!(request.to_vec(), p("fetch", "request"));
    assert_eq!(keys.verify_request(&request), Some(0));

    let answer = keys
        .seal_answer_with_salt(
            &request,
            &salt,
            &responder_page0(),
            &credential("responder"),
        )
        .unwrap();
    assert_eq!(answer, p("fetch", "answer"));
    let length = answer_length(answer[..4].try_into().unwrap()).unwrap();
    assert_eq!(length, answer.len() - 4);
    let (page, got) = keys.open_answer(&request, &answer[4..]).unwrap();
    assert_eq!(page.encode(), p("responder", "page0"));
    assert_eq!(got.encode(), credential("responder").encode());
    // The page and the credential verify with each other.
    let state = monolith_identity::v1::verify_log(page.events()).unwrap();
    got.verify_under(&state).unwrap();
    let _: &[KeyEvent] = page.events();
}

#[test]
fn a_request_under_another_credential_or_altered_is_refused() {
    let keys = fetch_keys();
    let request = keys.request(5).unwrap();
    assert_eq!(keys.verify_request(&request), Some(5));
    for index in [0, 15, 16, 23, 24, 55] {
        let mut altered = request;
        altered[index] ^= 1;
        assert_eq!(keys.verify_request(&altered), None, "{index}");
    }
    let initiator = card("initiator");
    let other = FetchKeys::new(initiator.identity(), initiator.transport_commitment());
    assert_eq!(other.verify_request(&request), None);
    // Two requests for the same position differ.
    assert_ne!(keys.request(5).unwrap(), request);
}

#[test]
fn an_answer_opens_only_for_its_request_and_its_credential() {
    let keys = fetch_keys();
    let request = keys.request(0).unwrap();
    let answer = keys
        .seal_answer(&request, &responder_page0(), &credential("responder"))
        .unwrap();
    assert!(keys.open_answer(&request, &answer[4..]).is_ok());
    // Another request: the associated data and the key differ.
    let other_request = keys.request(0).unwrap();
    assert_eq!(
        keys.open_answer(&other_request, &answer[4..]).err(),
        Some(EngineError::Decrypt)
    );
    // Another credential.
    let initiator = card("initiator");
    let other = FetchKeys::new(initiator.identity(), initiator.transport_commitment());
    assert_eq!(
        other.open_answer(&request, &answer[4..]).err(),
        Some(EngineError::Decrypt)
    );
    // Any byte altered: the salt, the body, the tag.
    for index in [4, 19, 20, 5000, answer.len() - 1] {
        let mut altered = answer.clone();
        altered[index] ^= 1;
        assert_eq!(
            keys.open_answer(&request, &altered[4..]).err(),
            Some(EngineError::Decrypt),
            "{index}"
        );
    }
    // Not the length of an answer: too short, one byte more or less.
    assert_eq!(
        keys.open_answer(&request, &answer[4..40]).err(),
        Some(EngineError::Length)
    );
    assert_eq!(
        keys.open_answer(&request, &answer[4..answer.len() - 1])
            .err(),
        Some(EngineError::Length)
    );
    let mut longer = answer[4..].to_vec();
    longer.push(0);
    assert_eq!(
        keys.open_answer(&request, &longer).err(),
        Some(EngineError::Length)
    );
}

#[test]
fn an_answer_that_opens_but_holds_no_page_is_malformed() {
    let keys = fetch_keys();
    let request = keys.request(0).unwrap();
    // A page of the right length whose header is wrong: it authenticates,
    // then fails to decode.
    let mut page = p("responder", "page0");
    page[0] ^= 0xff;
    let answer = keys
        .seal_raw_page(&request, page, &credential("responder"))
        .unwrap();
    assert_eq!(
        answer_length(answer[..4].try_into().unwrap()),
        Ok(answer.len() - 4)
    );
    assert_eq!(
        keys.open_answer(&request, &answer[4..]).err(),
        Some(EngineError::Malformed)
    );
}

#[test]
fn the_length_of_an_answer_is_checked_before_it_is_read() {
    for n in 1..=8_u32 {
        let length = 5121 + 7446 * n;
        assert_eq!(answer_length(length.to_be_bytes()), Ok(length as usize));
        assert_eq!(
            answer_length((length + 1).to_be_bytes()),
            Err(EngineError::Length)
        );
        assert_eq!(
            answer_length((length - 1).to_be_bytes()),
            Err(EngineError::Length)
        );
    }
    for length in [0_u32, 5121, 5121 + 7446 * 9, u32::MAX] {
        assert_eq!(
            answer_length(length.to_be_bytes()),
            Err(EngineError::Length),
            "{length}"
        );
    }
}
