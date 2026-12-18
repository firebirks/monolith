//! Tests of the v1 engine: the handshake of `docs/vectors/handshake-v1.txt`
//! and a second one, both written by `clatter` 2.3.0, which shares no code
//! with this crate, the fetch of `docs/vectors/protocol-v1.txt`, written by
//! the lab, and the refusals of sections 4, 5, 10 and 18.

use monolith_identity::v1::{CompositeSecretKey, KeyEvent, KeyLog, KeyState, verify_log};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::{
    CARD_LEN, Card, Credential, HeldIdentity, LogPage, PagePlace, PeerRecord, RecordView, V1Error,
    VerifiedCredential,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::engine::*;
use super::fetch::answer_length;
use super::*;

const PROTOCOL_VECTORS: &str = include_str!("../../../../docs/vectors/protocol-v1.txt");
const HANDSHAKE_VECTORS: &str = include_str!("../../../../docs/vectors/handshake-v1.txt");
/// The same parties in each other's role, with other ephemeral keys and a
/// different `m` in each of the three encapsulations.
const EXCHANGED_VECTORS: &str =
    include_str!("../../../../research/pq-lab/results/vectors/clatter-v1-exchanged.txt");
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

fn card(section: &str) -> Card {
    Card::decode(&p(section, "card")).unwrap()
}

fn credential(section: &str) -> Credential {
    Credential::decode(&p(section, "credential")).unwrap()
}

fn event(section: &str, key: &str) -> KeyEvent {
    KeyEvent::decode(&p(section, key)).unwrap()
}

/// The state at the head of a party's log: the initiator's inception, the
/// responder's rotation.
fn head(section: &str) -> KeyState {
    let mut log = vec![event(section, "inception")];
    if section == "responder" {
        log.push(event(section, "rotation"));
    }
    verify_log(&log).unwrap()
}

fn verified(section: &str) -> VerifiedCredential {
    credential(section).verify_under(&head(section)).unwrap()
}

/// A party of the vectors, as either role.
fn local(section: &str) -> LocalCredential {
    LocalCredential::new(transport_keys(section), verified(section)).unwrap()
}

/// A credential of a party under one of its key states, signed with the
/// authority keys of the vectors.
fn issue(
    section: &str,
    state: &KeyState,
    authority: &str,
    epoch: u64,
    keys: &TransportSecretKeys,
    endpoint: &OnionServiceKey,
) -> VerifiedCredential {
    let authority =
        CompositeSecretKey::from_seed(&p(section, authority).try_into().unwrap()).unwrap();
    Credential::issue(
        state,
        &authority,
        EndpointEpoch::new(epoch).unwrap(),
        keys.public_keys(),
        endpoint,
    )
    .unwrap()
}

/// The randomness of messages 1 and 2 of the recorded handshake, and the
/// `m` of message 4: the ephemeral keys from the streams of their labels;
/// each side draws `m` from its own stream of the handshake label, 32
/// bytes per encapsulation.
fn recorded_randomness() -> (MessageRandomness, MessageRandomness, [u8; 32]) {
    let m: [u8; 64] = stream("pq-lab handshake randomness");
    let first: [u8; 32] = m[..32].try_into().unwrap();
    let second: [u8; 32] = m[32..].try_into().unwrap();
    (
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
        second,
    )
}

/// The plaintext of one frame of section 5: the type, the body length, the
/// body and zero padding to a multiple of 1024 bytes.
fn frame_plaintext(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut plain = kind.to_be_bytes().to_vec();
    plain.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    plain.extend_from_slice(body);
    plain.resize(plain.len().div_ceil(1024) * 1024, 0);
    plain
}

/// The body of a frame's plaintext, whose type must be `kind`.
fn frame_body(plain: &[u8], kind: u16) -> &[u8] {
    assert_eq!(plain[..2], kind.to_be_bytes());
    &plain[4..4 + usize::from(u16::from_be_bytes([plain[2], plain[3]]))]
}

/// One frame: the u16 length, then the ciphertext.
fn frame(transport: &mut Transport, kind: u16, body: &[u8]) -> Vec<u8> {
    let sealed = transport.encrypt(&frame_plaintext(kind, body)).unwrap();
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

/// Runs a recorded handshake with both sides of this engine and compares
/// every message, the handshake hash and the first frame of each side. The
/// parties are named by their sections in the protocol vectors.
fn replay(
    recorded: impl Fn(&str) -> Vec<u8>,
    [opener, answerer]: [&str; 2],
    (r1, r2, m4): (MessageRandomness, MessageRandomness, [u8; 32]),
) {
    let h = recorded;
    let initiator_side = local(opener);
    let responder_side = local(answerer);
    assert_eq!(prologue(responder_side.identity()).to_vec(), h("prologue"));

    let (initiator, message1) =
        initiator_start(&initiator_side, &verified(answerer), || Ok(r1)).unwrap();
    assert_eq!(message1.to_vec(), h("message1"));

    let (responder, message2) = Responder::new(&responder_side)
        .read_message_1(&message1, || Ok(r2))
        .unwrap();
    assert_eq!(message2.to_vec(), h("message2"));

    let (initiator, message3) = initiator
        .read_message_2(&message2)
        .unwrap()
        .write_message_3()
        .unwrap();
    assert_eq!(message3.to_vec(), h("message3"));

    let (responder, message4) = responder
        .read_message_3(&message3, || Ok(Zeroizing::new(m4)))
        .unwrap();
    assert_eq!(message4.to_vec(), h("message4"));

    let mut initiator = initiator.read_message_4(&message4).unwrap();
    assert_eq!(initiator.handshake_hash().to_vec(), h("handshake_hash"));

    // The initiator's first frame is the page of its log. The responder
    // confirms the keys with it and keeps it, and with it the initiator's
    // credential verifies (section 4.7).
    let first_i = frame(&mut initiator, 0x0033, &p(opener, "page0"));
    assert_eq!(first_i, h("first_frame_of_initiator"));
    let confirmed = responder.confirm(&first_i[2..]).unwrap();
    assert_eq!(confirmed.claimed_identity(), initiator_side.identity());
    assert_eq!(
        confirmed.claimed_credential().encode(),
        credential(opener).encode()
    );
    let page = LogPage::decode(
        frame_body(confirmed.frame(), 0x0033),
        PagePlace::InitiatorFirst,
    )
    .unwrap();
    let state = verify_log(page.events()).unwrap();
    let (mut responder, authenticated) = confirmed.authenticate(&state).unwrap();
    assert_eq!(authenticated.identity(), initiator_side.identity());
    assert_eq!(authenticated.key_state(), state.head());
    assert_eq!(responder.handshake_hash().to_vec(), h("handshake_hash"));

    // Then the responder's first frame, a ContactAccept.
    let first_r = frame(&mut responder, 0x0011, b"");
    assert_eq!(first_r, h("first_frame_of_responder"));
    let opened = initiator.decrypt(&first_r[2..]).unwrap();
    assert!(frame_body(&opened, 0x0011).is_empty());
    // One message each way, the confirming frame included.
    assert_eq!(initiator.counters(), Some((1, 1)));
    assert_eq!(responder.counters(), Some((1, 1)));
}

#[test]
fn the_recorded_handshake_replays_byte_for_byte() {
    replay(h, ["initiator", "responder"], recorded_randomness());
}

#[test]
fn the_recorded_handshake_runs_over_the_types_of_the_product() {
    let party = |section: &str, events: &[&str]| {
        let events = events.iter().map(|key| event(section, key)).collect();
        let log = KeyLog::new(verified(section).identity(), events).unwrap();
        LocalParty::new(transport_keys(section), verified(section), log).unwrap()
    };
    let alice = party("initiator", &["inception"]);
    let bob = party("responder", &["inception", "rotation"]);
    let mut record = HeldIdentity::of_request(bob.log().clone(), bob.credential().clone()).unwrap();
    let (r1, r2, m) = recorded_randomness();
    let now = std::time::Instant::now();

    let (initiator, m1) =
        HandshakeInitiator::start_fixed(&alice, bob.credential(), now, r1).unwrap();
    assert_eq!(m1.to_vec(), h("message1"));
    let StreamStart::Handshake(responder) = InboundStream::new(&bob, now)
        .read_start(m1.first_chunk().unwrap(), now)
        .unwrap()
    else {
        panic!("message 1 taken as a request");
    };
    let (responder, m2) = responder
        .read_message_1_fixed(m1.last_chunk().unwrap(), now, r2)
        .unwrap();
    assert_eq!(m2.to_vec(), h("message2"));
    let OutboundAdmission::Granted {
        handshake,
        message_3,
        ..
    } = initiator
        .read_message_2(&m2, now)
        .unwrap()
        .admit(PeerRecord::Accepted(&mut record))
        .unwrap()
    else {
        panic!("refused");
    };
    assert_eq!(message_3.as_bytes().to_vec(), h("message3"));
    let (unconfirmed, m4) = responder
        .read_message_3_fixed(message_3.as_bytes(), now, m)
        .unwrap();
    assert_eq!(m4.to_vec(), h("message4"));
    let mut log = handshake.read_message_4(&m4, now).unwrap();
    let page = log.next_frame().unwrap().unwrap();
    assert_eq!(page, h("first_frame_of_initiator"));
    assert_eq!(log.next_frame(), Ok(None));
    let (used, Confirmation::Confirmed(claimed)) = unconfirmed.receive(&page, now).unwrap() else {
        panic!("not confirmed");
    };
    assert_eq!(used, page.len());
    let Authentication::Peer(peer) = claimed
        .follow(RecordView::stranger())
        .unwrap()
        .authenticate()
        .unwrap()
    else {
        panic!("behind its log");
    };
    assert_eq!(
        peer.credential().credential().encode().to_vec(),
        p("initiator", "credential")
    );
    // The ContactAccept of the responder is its first frame.
    let mut held =
        HeldIdentity::of_request(alice.log().clone(), alice.credential().clone()).unwrap();
    let InboundAdmission::Admitted { mut session, .. } =
        peer.admit(PeerRecord::Accepted(&mut held), now).unwrap()
    else {
        panic!("ended");
    };
    assert_eq!(
        session.send(&Message::ContactAccept, now).unwrap(),
        h("first_frame_of_responder")
    );
}

/// In the first recording both sides draw the same `m`, so an engine that
/// gave the `m` of one encapsulation to another could still reproduce it.
/// Here each of the three has its own, the card and credential of message 3
/// are the other party's, and its log has a rotation.
#[test]
fn the_recorded_handshake_with_roles_exchanged_replays_byte_for_byte() {
    let initiator: [u8; 32] = stream("exchanged initiator handshake randomness");
    let responder: [u8; 64] = stream("exchanged responder handshake randomness");
    let (m2, m4) = responder.split_first_chunk::<32>().unwrap();
    let m4: [u8; 32] = m4.try_into().unwrap();
    assert!(initiator != *m2 && initiator != m4 && *m2 != m4);
    replay(
        |key| {
            unhex(value(
                EXCHANGED_VECTORS,
                "Monolith Protocol v1, roles exchanged",
                key,
            ))
        },
        ["responder", "initiator"],
        (
            MessageRandomness::fixed(
                stream("exchanged initiator ephemeral dh"),
                stream("exchanged initiator ephemeral kem"),
                initiator,
            ),
            MessageRandomness::fixed(
                stream("exchanged responder ephemeral dh"),
                stream("exchanged responder ephemeral kem"),
                *m2,
            ),
            m4,
        ),
    );
}

/// A handshake with randomness from the operating system, through the
/// production entry points, up to the responder's message 4.
fn up_to_message_4(
    initiator_side: &LocalCredential,
    responder_side: &LocalCredential,
) -> (Transport, ResponderUnconfirmed) {
    let (initiator, m1) = initiator_start(
        initiator_side,
        responder_side.credential(),
        MessageRandomness::from_os,
    )
    .unwrap();
    let (responder, m2) = Responder::new(responder_side)
        .read_message_1(&m1, MessageRandomness::from_os)
        .unwrap();
    let (initiator, m3) = initiator
        .read_message_2(&m2)
        .unwrap()
        .write_message_3()
        .unwrap();
    let (responder, m4) = responder
        .read_message_3(&m3, encapsulation_randomness_from_os)
        .unwrap();
    (initiator.read_message_4(&m4).unwrap(), responder)
}

/// A complete session of the initiator with the responder of the vectors.
/// The initiator sent one frame to get here.
fn session() -> (Transport, Transport) {
    let (mut initiator, responder) = up_to_message_4(&local("initiator"), &local("responder"));
    let first = initiator.encrypt(b"the first frame").unwrap();
    let (responder, _) = responder
        .confirm(&first)
        .unwrap()
        .authenticate(&head("initiator"))
        .unwrap();
    (initiator, responder)
}

#[test]
fn handshakes_with_fresh_randomness_agree_and_differ() {
    let (a_initiator, a_responder) = session();
    let (b_initiator, b_responder) = session();
    assert_eq!(a_initiator.handshake_hash(), a_responder.handshake_hash());
    assert_eq!(b_initiator.handshake_hash(), b_responder.handshake_hash());
    assert_ne!(a_initiator.handshake_hash(), b_initiator.handshake_hash());
    assert_ne!(a_initiator.handshake_hash().to_vec(), h("handshake_hash"));
}

// The transport after the handshake.

#[test]
fn transport_messages_follow_the_counter_and_the_direction() {
    let (mut initiator, mut responder) = session();
    for text in [&b"one"[..], b"two", b""] {
        let sealed = initiator.encrypt(text).unwrap();
        assert_eq!(responder.decrypt(&sealed).unwrap().as_slice(), text);
        let back = responder.encrypt(text).unwrap();
        assert_ne!(sealed, back);
        assert_eq!(initiator.decrypt(&back).unwrap().as_slice(), text);
    }
    // The initiator's first frame, which confirmed its keys, counts.
    assert_eq!(initiator.counters(), Some((4, 3)));
    assert_eq!(responder.counters(), Some((3, 4)));
}

#[test]
fn a_transport_message_that_does_not_open_ends_the_session() {
    type Break = fn(&mut Transport, &mut Transport) -> Vec<u8>;
    let cases: [(&str, Break); 5] = [
        ("out of order", |i, _| {
            i.encrypt(b"one").unwrap();
            i.encrypt(b"two").unwrap()
        }),
        ("damaged", |i, _| {
            let mut sealed = i.encrypt(b"one").unwrap();
            sealed[0] ^= 1;
            sealed
        }),
        ("replayed", |i, r| {
            let sealed = i.encrypt(b"one").unwrap();
            r.decrypt(&sealed).unwrap();
            sealed
        }),
        ("reflected", |_, r| r.encrypt(b"back").unwrap()),
        ("shorter than a tag", |_, _| vec![0; 15]),
    ];
    for (name, make) in cases {
        let (mut initiator, mut responder) = session();
        let bad = make(&mut initiator, &mut responder);
        assert_eq!(responder.decrypt(&bad), Err(EngineError::Decrypt), "{name}");
        // Both directions are gone: nothing more is opened, a genuine
        // message included, and nothing more is sealed.
        let genuine = initiator.encrypt(b"genuine").unwrap();
        assert_eq!(
            responder.decrypt(&genuine),
            Err(EngineError::Ended),
            "{name}"
        );
        assert_eq!(
            responder.encrypt(b"more"),
            Err(EngineError::Ended),
            "{name}"
        );
        assert_eq!(responder.counters(), None, "{name}");
    }
}

#[test]
fn a_transport_ends_at_the_last_nonce() {
    let (mut initiator, mut responder) = session();
    initiator.set_counters(u64::MAX - 1);
    responder.set_counters(u64::MAX - 1);
    let last = initiator.encrypt(b"last").unwrap();
    assert_eq!(responder.decrypt(&last).unwrap().as_slice(), b"last");
    assert_eq!(initiator.encrypt(b"more"), Err(EngineError::NonceExhausted));
    assert_eq!(initiator.encrypt(b"more"), Err(EngineError::Ended));
    assert_eq!(responder.decrypt(&last), Err(EngineError::NonceExhausted));
    assert_eq!(responder.decrypt(&last), Err(EngineError::Ended));
}

// The local side and the peer dialed.

#[test]
fn a_local_credential_states_the_local_transport_keys() {
    assert_eq!(
        LocalCredential::new(transport_keys("responder"), verified("initiator")).err(),
        Some(EngineError::Payload)
    );
    // One of the two keys is not enough.
    let mut seed = p("initiator", "transport_dh_secret");
    seed.extend([0x55_u8; 64]);
    let half = TransportSecretKeys::from_seed(&seed.try_into().unwrap()).unwrap();
    assert_eq!(
        LocalCredential::new(half, verified("initiator")).err(),
        Some(EngineError::Payload)
    );
    let side = local("initiator");
    assert_eq!(side.identity(), credential("initiator").identity());
    assert_eq!(side.public_keys(), credential("initiator").transport());
}

#[test]
fn an_initiator_does_not_dial_its_own_identity() {
    let side = local("responder");
    assert_eq!(
        initiator_start(&side, side.credential(), MessageRandomness::from_os).err(),
        Some(EngineError::OwnIdentity)
    );
    // Another credential of the same identity, with other transport keys
    // and another endpoint, is still its own identity.
    let other = issue(
        "responder",
        &head("responder"),
        "authority1_private",
        9,
        &transport_keys("initiator"),
        credential("initiator").endpoint(),
    );
    assert_eq!(
        initiator_start(&side, &other, MessageRandomness::from_os).err(),
        Some(EngineError::OwnIdentity)
    );
}

// Refusals of the handshake.

/// Message 1 of the recorded handshake.
fn recorded_message1() -> [u8; MESSAGE1_LEN] {
    h("message1").try_into().unwrap()
}

#[test]
fn a_message_1_for_another_identity_or_other_keys_fails() {
    let message1 = recorded_message1();
    // The right transport keys under another identity than the one in the
    // initiator's prologue: Noise rejects (section 4.6).
    let other =
        LocalCredential::unchecked(transport_keys("responder"), verified("initiator")).unwrap();
    assert_eq!(
        Responder::new(&other)
            .read_message_1(&message1, MessageRandomness::from_os)
            .err(),
        Some(EngineError::Decrypt)
    );
    // Other transport keys under the right identity.
    let other =
        LocalCredential::unchecked(transport_keys("initiator"), verified("responder")).unwrap();
    assert_eq!(
        Responder::new(&other)
            .read_message_1(&message1, MessageRandomness::from_os)
            .err(),
        Some(EngineError::Decrypt)
    );
}

#[test]
fn every_part_of_message_1_is_authenticated() {
    let side = local("responder");
    let message1 = recorded_message1();
    // A byte of the KEM ciphertext, of each ephemeral key, of the tag.
    for index in [0, 800, 1567, 1568, 1599, 1600, 2000, 3167, 3168, 3183] {
        let mut bytes = message1;
        bytes[index] ^= 0x01;
        let refused = Responder::new(&side)
            .read_message_1(&bytes, MessageRandomness::from_os)
            .err();
        assert!(
            matches!(
                refused,
                Some(EngineError::Decrypt | EngineError::InvalidKey)
            ),
            "{index}: {refused:?}"
        );
    }
}

/// X25519 keys that section 10.2 refuses: the zero point and a point of
/// order 8.
fn invalid_x25519_keys() -> [[u8; 32]; 2] {
    [
        [0; 32],
        unhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .try_into()
            .unwrap(),
    ]
}

/// Makes the first coefficient of an ML-KEM key 4095, above q = 3329, which
/// section 10.3 refuses.
fn break_mlkem_key(key: &mut [u8]) {
    key[0] = 0xff;
    key[1] |= 0x0f;
}

#[test]
fn invalid_ephemeral_keys_are_refused() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    // Both messages carry the keys at the same place: the X25519 key at
    // 1568, the ML-KEM key at 1600. The responder's ephemeral ML-KEM key,
    // never used, is checked too.
    let invalid = |message: &[u8]| {
        let mut cases = Vec::new();
        for point in invalid_x25519_keys() {
            let mut bytes = message.to_vec();
            bytes[1568..1600].copy_from_slice(&point);
            cases.push(bytes);
        }
        let mut bytes = message.to_vec();
        break_mlkem_key(&mut bytes[1600..]);
        cases.push(bytes);
        cases
    };
    for bytes in invalid(&h("message1")) {
        assert_eq!(
            Responder::new(&responder_side)
                .read_message_1(&bytes, MessageRandomness::from_os)
                .err(),
            Some(EngineError::InvalidKey)
        );
    }
    for bytes in invalid(&h("message2")) {
        let (r1, _, _) = recorded_randomness();
        let (initiator, _) =
            initiator_start(&initiator_side, responder_side.credential(), || Ok(r1)).unwrap();
        assert_eq!(
            initiator.read_message_2(&bytes).err(),
            Some(EngineError::InvalidKey)
        );
    }
}

#[test]
fn random_messages_are_refused_without_a_panic() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    for round in 0..24_u32 {
        let mut bytes = vec![0_u8; MESSAGE1_LEN];
        getrandom::fill(&mut bytes).unwrap();
        assert!(
            Responder::new(&responder_side)
                .read_message_1(&bytes, MessageRandomness::from_os)
                .is_err(),
            "{round}"
        );
        let (initiator, _) = initiator_start(
            &initiator_side,
            responder_side.credential(),
            MessageRandomness::from_os,
        )
        .unwrap();
        getrandom::fill(&mut bytes).unwrap();
        assert!(initiator.read_message_2(&bytes).is_err(), "{round}");
    }
}

/// The recorded handshake up to the state of each side before message 3.
fn up_to_message_3<'k>(
    initiator_side: &'k LocalCredential,
    responder_side: &LocalCredential,
) -> (InitiatorReadyForMessage3<'k>, ResponderAwaitingMessage3) {
    let (r1, r2, _) = recorded_randomness();
    let (initiator, m1) =
        initiator_start(initiator_side, responder_side.credential(), || Ok(r1)).unwrap();
    let (responder, m2) = Responder::new(responder_side)
        .read_message_1(&m1, || Ok(r2))
        .unwrap();
    (initiator.read_message_2(&m2).unwrap(), responder)
}

#[test]
fn every_part_of_message_2_is_authenticated() {
    let initiator_side = local("initiator");
    let dialed = verified("responder");
    let message2 = h("message2");
    for index in [0, 1567, 1568, 1599, 1600, 3167, 3168, 3183] {
        let (r1, _, _) = recorded_randomness();
        let (initiator, _) = initiator_start(&initiator_side, &dialed, || Ok(r1)).unwrap();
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
fn handshake_messages_of_another_handshake_or_sent_back_are_refused() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    let dialed = responder_side.credential();
    // The answer the responder gave to another message 1 of the same
    // initiator.
    let (_, other) = initiator_start(&initiator_side, dialed, MessageRandomness::from_os).unwrap();
    let (_, answer) = Responder::new(&responder_side)
        .read_message_1(&other, MessageRandomness::from_os)
        .unwrap();
    let (initiator, _) =
        initiator_start(&initiator_side, dialed, MessageRandomness::from_os).unwrap();
    let refused = initiator.read_message_2(&answer).err();
    assert!(
        matches!(
            refused,
            Some(EngineError::Decrypt | EngineError::InvalidKey)
        ),
        "{refused:?}"
    );
    // The initiator's own message 1 sent back, which has the length of a
    // message 2.
    assert_eq!(MESSAGE1_LEN, MESSAGE2_LEN);
    let (initiator, m1) =
        initiator_start(&initiator_side, dialed, MessageRandomness::from_os).unwrap();
    let refused = initiator.read_message_2(&m1).err();
    assert!(
        matches!(
            refused,
            Some(EngineError::Decrypt | EngineError::InvalidKey)
        ),
        "{refused:?}"
    );
    // The responder's message 2 sent to a responder as a message 1.
    assert!(
        Responder::new(&responder_side)
            .read_message_1(&answer, MessageRandomness::from_os)
            .is_err()
    );
}

#[test]
fn every_part_of_message_3_and_4_is_authenticated() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    for index in [0, 47, 48, 1631, 1632, 4000, 6871] {
        let (_, responder) = up_to_message_3(&initiator_side, &responder_side);
        let mut bytes = h("message3");
        bytes[index] ^= 0x01;
        assert_eq!(
            responder
                .read_message_3(&bytes, encapsulation_randomness_from_os)
                .err(),
            Some(EngineError::Decrypt),
            "{index}"
        );
    }
    for index in [0, 1583, 1584, 1599] {
        let (initiator, _) = up_to_message_3(&initiator_side, &responder_side);
        let (initiator, _) = initiator.write_message_3().unwrap();
        let mut bytes = h("message4");
        bytes[index] ^= 0x01;
        assert_eq!(
            initiator.read_message_4(&bytes).err(),
            Some(EngineError::Decrypt),
            "{index}"
        );
    }
    // A message 3 of another handshake between the same parties.
    let (other, m1) = initiator_start(
        &initiator_side,
        responder_side.credential(),
        MessageRandomness::from_os,
    )
    .unwrap();
    let (_, m2) = Responder::new(&responder_side)
        .read_message_1(&m1, MessageRandomness::from_os)
        .unwrap();
    let (_, m3) = other
        .read_message_2(&m2)
        .unwrap()
        .write_message_3()
        .unwrap();
    let (_, responder) = up_to_message_3(&initiator_side, &responder_side);
    assert_eq!(
        responder
            .read_message_3(&m3, encapsulation_randomness_from_os)
            .err(),
        Some(EngineError::Decrypt)
    );
}

#[test]
fn messages_of_the_wrong_length_are_refused() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    let resized = |key: &str, len: usize| {
        let mut bytes = h(key);
        bytes.resize(len, 0);
        bytes
    };
    for len in [0, 1, MESSAGE1_LEN - 1, MESSAGE1_LEN + 1, MESSAGE3_LEN] {
        assert_eq!(
            Responder::new(&responder_side)
                .read_message_1(&resized("message1", len), MessageRandomness::from_os)
                .err(),
            Some(EngineError::Length),
            "1: {len}"
        );
    }
    for len in [0, MESSAGE2_LEN - 1, MESSAGE2_LEN + 1] {
        let (r1, _, _) = recorded_randomness();
        let (initiator, _) =
            initiator_start(&initiator_side, responder_side.credential(), || Ok(r1)).unwrap();
        assert_eq!(
            initiator.read_message_2(&resized("message2", len)).err(),
            Some(EngineError::Length),
            "2: {len}"
        );
    }
    for len in [MESSAGE3_LEN - 1, MESSAGE3_LEN + 1, MESSAGE3_LEN + 16] {
        let (_, responder) = up_to_message_3(&initiator_side, &responder_side);
        assert_eq!(
            responder
                .read_message_3(&resized("message3", len), encapsulation_randomness_from_os)
                .err(),
            Some(EngineError::Length),
            "3: {len}"
        );
    }
    for len in [MESSAGE4_LEN - 1, MESSAGE4_LEN + 1, 16] {
        let (initiator, _) = up_to_message_3(&initiator_side, &responder_side);
        let (initiator, _) = initiator.write_message_3().unwrap();
        assert_eq!(
            initiator.read_message_4(&resized("message4", len)).err(),
            Some(EngineError::Length),
            "4: {len}"
        );
    }
}

#[test]
fn invalid_static_keys_in_message_3_are_refused() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    let keys = initiator_side.public_keys();
    let good = payload_of(&card("initiator"), &credential("initiator"));
    let x25519 = *keys.x25519().as_bytes();
    let mlkem = *keys.mlkem().as_bytes();
    let mut broken_mlkem = mlkem;
    break_mlkem_key(&mut broken_mlkem);
    let [zero, order_8] = invalid_x25519_keys();
    // Noise authenticates each key field: what is refused is the key.
    for (x25519, mlkem) in [(zero, mlkem), (order_8, mlkem), (x25519, broken_mlkem)] {
        let (initiator, responder) = up_to_message_3(&initiator_side, &responder_side);
        let (_, m3) = initiator
            .write_message_3_claiming(&x25519, &mlkem, &good)
            .unwrap();
        assert_eq!(
            responder
                .read_message_3(&m3, encapsulation_randomness_from_os)
                .err(),
            Some(EngineError::InvalidKey)
        );
    }
    // A valid X25519 key that the initiator does not hold: `se` gives the
    // two sides different keys, and the payload does not open.
    let other = *transport_keys("responder")
        .public_keys()
        .x25519()
        .as_bytes();
    let (initiator, responder) = up_to_message_3(&initiator_side, &responder_side);
    let (_, m3) = initiator
        .write_message_3_claiming(&other, &mlkem, &good)
        .unwrap();
    assert_eq!(
        responder
            .read_message_3(&m3, encapsulation_randomness_from_os)
            .err(),
        Some(EngineError::Decrypt)
    );
}

// The payload of message 3 (section 4.4, responder checks 3 to 5).

fn payload_of(card: &Card, credential: &Credential) -> [u8; MESSAGE3_PAYLOAD_LEN] {
    let mut out = card.encode().to_vec();
    out.extend(credential.encode());
    out.try_into().unwrap()
}

/// What the responder says to a message 3 whose payload is sealed as
/// given, by an initiator that holds the transport keys of `keys_of`.
fn responder_check(keys_of: &str, payload: &[u8; MESSAGE3_PAYLOAD_LEN]) -> Result<(), EngineError> {
    // The credential of this side is only what lets it dial: the payload
    // is the one given.
    let initiator_side =
        LocalCredential::unchecked(transport_keys(keys_of), verified("initiator")).unwrap();
    let responder_side = local("responder");
    let (initiator, responder) = up_to_message_3(&initiator_side, &responder_side);
    let (_, m3) = initiator.write_message_3_unchecked(payload).unwrap();
    responder
        .read_message_3(&m3, encapsulation_randomness_from_os)
        .map(|_| ())
}

#[test]
fn the_responder_checks_the_payload_of_message_3() {
    let good = payload_of(&card("initiator"), &credential("initiator"));
    assert_eq!(good.to_vec(), p("initiator", "message3_payload"));
    assert_eq!(responder_check("initiator", &good), Ok(()));

    // Check 3: a card that does not decode; a credential that does not.
    for index in [0, CARD_LEN + 1] {
        let mut bad = good;
        bad[index] ^= 0xff;
        assert_eq!(
            responder_check("initiator", &bad),
            Err(EngineError::Payload),
            "{index}"
        );
    }
    // Check 3: a card whose flags announce a capability cannot be the 145
    // bytes of the payload, so it does not decode.
    let mut with_flag = good;
    with_flag[..CARD_LEN].copy_from_slice(&p("responder", "card_capability")[..CARD_LEN]);
    assert_eq!(
        responder_check("initiator", &with_flag),
        Err(EngineError::Payload)
    );
    // Check 4: a card and a credential that do not agree.
    assert_eq!(
        responder_check(
            "initiator",
            &payload_of(&card("responder"), &credential("initiator"))
        ),
        Err(EngineError::Payload)
    );
    // Check 4: the credential's transport keys are not those Noise
    // received.
    assert_eq!(
        responder_check("responder", &good),
        Err(EngineError::Payload)
    );
    // Check 5: the responder's own identity, the one of its prologue, with
    // the keys that go with it, so that checks 3 and 4 pass.
    assert_eq!(
        responder_check(
            "responder",
            &payload_of(&card("responder"), &credential("responder"))
        ),
        Err(EngineError::Payload)
    );
}

#[test]
fn the_responder_wants_the_credential_at_the_card_s_position() {
    let keys = transport_keys("initiator");
    let card = card("initiator");
    let own_endpoint = *credential("initiator").endpoint();
    let check = |epoch, endpoint: &OnionServiceKey| {
        let state = head("initiator");
        let issued = issue(
            "initiator",
            &state,
            "authority0_private",
            epoch,
            &keys,
            endpoint,
        );
        responder_check("initiator", &payload_of(&card, issued.credential()))
    };
    // Issued again as it is: the same position, accepted.
    assert_eq!(check(1, &own_endpoint), Ok(()));
    // A newer epoch than the card: a successor, which section 4.4 check 4
    // does not accept in message 3.
    assert_eq!(check(2, &own_endpoint), Err(EngineError::Payload));
    // The card's epoch, another endpoint.
    assert_eq!(
        check(1, credential("responder").endpoint()),
        Err(EngineError::Payload)
    );
}

// Key confirmation (sections 4.3 and 4.9).

/// Experiment E2 of the Stage 2 audit (AUD-01). X25519 is broken: the
/// attacker computes the honest initiator's X25519 secret from its
/// credential, which any holder of its card can fetch. It does not hold the
/// initiator's ML-KEM key. Claiming that key with the initiator's genuine
/// card and credential, it passes every check the responder can make up to
/// message 4. The responder must not get, or give out, anything of the
/// initiator before a first frame opens, which the attacker cannot make.
#[test]
fn with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed() {
    let honest = local("initiator");
    let responder_side = local("responder");
    let mut seed = p("initiator", "transport_dh_secret");
    seed.extend([0x55_u8; 64]);
    let attacker_keys = TransportSecretKeys::from_seed(&seed.try_into().unwrap()).unwrap();
    assert_eq!(
        attacker_keys.public_keys().x25519(),
        honest.public_keys().x25519()
    );
    assert_ne!(
        attacker_keys.public_keys().mlkem(),
        honest.public_keys().mlkem()
    );
    let attacker = LocalCredential::unchecked(attacker_keys, verified("initiator")).unwrap();

    let impersonate = || {
        let (initiator, m1) = initiator_start(
            &attacker,
            responder_side.credential(),
            MessageRandomness::from_os,
        )
        .unwrap();
        let (responder, m2) = Responder::new(&responder_side)
            .read_message_1(&m1, MessageRandomness::from_os)
            .unwrap();
        let (initiator, m3) = initiator
            .read_message_2(&m2)
            .unwrap()
            .write_message_3_claiming(
                honest.public_keys().x25519().as_bytes(),
                honest.public_keys().mlkem().as_bytes(),
                &payload_of(&card("initiator"), &credential("initiator")),
            )
            .unwrap();
        // Message 3 passes: nothing in it shows that the ML-KEM key is
        // missing. What the responder has now is a ResponderUnconfirmed,
        // with no method to send and none that names the initiator: the
        // compile_fail examples of the type show both.
        let (responder, m4) = responder
            .read_message_3(&m3, encapsulation_randomness_from_os)
            .unwrap();
        (initiator, responder, m4)
    };

    // The attacker cannot take message 4, so it has no transport keys.
    let (initiator, responder, m4) = impersonate();
    assert_eq!(
        initiator.read_message_4(&m4).err(),
        Some(EngineError::Decrypt)
    );
    // Nothing it can send confirms: bytes it makes up, message 4 of this
    // session or of another sent back, and first frames of the honest
    // initiator's own sessions with the same responder.
    assert_eq!(
        responder.confirm(&[0x42; 1040]).err(),
        Some(EngineError::Decrypt)
    );
    let (_, responder, same) = impersonate();
    assert_eq!(responder.confirm(&same).err(), Some(EngineError::Decrypt));
    let (mut genuine, _) = up_to_message_4(&honest, &responder_side);
    let replayed = genuine.encrypt(&frame_plaintext(0x0033, b"")).unwrap();
    let recorded = h("first_frame_of_initiator");
    for first_frame in [&m4[..], &recorded[2..], &replayed[..]] {
        let (_, responder, _) = impersonate();
        assert_eq!(
            responder.confirm(first_frame).err(),
            Some(EngineError::Decrypt)
        );
    }
}

#[test]
fn only_the_initiator_s_first_frame_of_this_session_confirms() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    type First = fn(&mut Transport) -> Vec<u8>;
    let cases: [(&str, First); 6] = [
        ("altered at the start", |t| {
            let mut sealed = t.encrypt(b"page").unwrap();
            sealed[0] ^= 1;
            sealed
        }),
        ("altered in the tag", |t| {
            let mut sealed = t.encrypt(b"page").unwrap();
            *sealed.last_mut().unwrap() ^= 1;
            sealed
        }),
        ("cut", |t| {
            let mut sealed = t.encrypt(b"page").unwrap();
            sealed.pop();
            sealed
        }),
        ("the second frame", |t| {
            t.encrypt(b"page").unwrap();
            t.encrypt(b"page").unwrap()
        }),
        ("empty", |_| Vec::new()),
        ("zeros", |_| vec![0; 1040]),
    ];
    for (name, first) in cases {
        let (mut initiator, responder) = up_to_message_4(&initiator_side, &responder_side);
        assert_eq!(
            responder.confirm(&first(&mut initiator)).err(),
            Some(EngineError::Decrypt),
            "{name}"
        );
    }
    // The first frame of another session between the same two parties.
    let (mut other, _) = up_to_message_4(&initiator_side, &responder_side);
    let (_, responder) = up_to_message_4(&initiator_side, &responder_side);
    assert_eq!(
        responder.confirm(&other.encrypt(b"page").unwrap()).err(),
        Some(EngineError::Decrypt)
    );
}

#[test]
fn the_confirming_frame_is_kept_and_the_next_ones_follow() {
    let (mut initiator, responder) = up_to_message_4(&local("initiator"), &local("responder"));
    let pages: Vec<Vec<u8>> = [&b"first"[..], b"second", b"third"]
        .iter()
        .map(|page| initiator.encrypt(page).unwrap())
        .collect();
    let mut confirmed = responder.confirm(&pages[0]).unwrap();
    assert_eq!(confirmed.frame(), b"first");
    confirmed.open_next(&pages[1]).unwrap();
    assert_eq!(confirmed.frame(), b"second");
    confirmed.open_next(&pages[2]).unwrap();
    assert_eq!(confirmed.frame(), b"third");
    let (mut responder, _) = confirmed.authenticate(&head("initiator")).unwrap();
    // The nonces go on where the pages ended, in each direction.
    assert_eq!(responder.counters(), Some((0, 3)));
    let next = initiator.encrypt(b"a frame of the session").unwrap();
    assert_eq!(
        responder.decrypt(&next).unwrap().as_slice(),
        b"a frame of the session"
    );
    let back = responder.encrypt(b"back").unwrap();
    assert_eq!(initiator.decrypt(&back).unwrap().as_slice(), b"back");

    // A page that does not open ends the handshake: no page opens after it.
    let (mut initiator, responder) = up_to_message_4(&local("initiator"), &local("responder"));
    let first = initiator.encrypt(b"first").unwrap();
    let next = initiator.encrypt(b"second").unwrap();
    let mut confirmed = responder.confirm(&first).unwrap();
    assert_eq!(confirmed.open_next(&first), Err(EngineError::Decrypt));
    assert_eq!(confirmed.open_next(&next), Err(EngineError::Ended));
}

// The initiator's identity (sections 4.7 and 4.9).

/// The responder after the first frame of a handshake, and the initiator's
/// transport.
fn confirmed_with(
    initiator_side: &LocalCredential,
    responder: &str,
) -> (Transport, ResponderConfirmed) {
    let (mut initiator, unconfirmed) = up_to_message_4(initiator_side, &local(responder));
    let first = initiator.encrypt(b"page").unwrap();
    (initiator, unconfirmed.confirm(&first).unwrap())
}

#[test]
fn confirmed_keys_are_not_an_authenticated_identity() {
    // Another identity's log.
    let (_, confirmed) = confirmed_with(&local("initiator"), "responder");
    assert_eq!(
        confirmed.authenticate(&head("responder")).err(),
        Some(V1Error::WrongIdentity)
    );

    // An initiator that holds the transport keys it uses and claims an
    // identity whose authority keys did not sign its credential: every
    // check up to the confirmation passes, the log refuses it.
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    let mut forged = payload_of(&card("initiator"), &credential("initiator"));
    *forged.last_mut().unwrap() ^= 1;
    let (initiator, responder) = up_to_message_3(&initiator_side, &responder_side);
    let (initiator, m3) = initiator.write_message_3_unchecked(&forged).unwrap();
    let (responder, m4) = responder
        .read_message_3(&m3, encapsulation_randomness_from_os)
        .unwrap();
    let mut initiator = initiator.read_message_4(&m4).unwrap();
    let first = initiator.encrypt(b"page").unwrap();
    let confirmed = responder.confirm(&first).unwrap();
    assert_eq!(confirmed.claimed_identity(), initiator_side.identity());
    assert_eq!(
        confirmed.authenticate(&head("initiator")).err(),
        Some(V1Error::Signature)
    );
}

#[test]
fn an_abandoned_initiator_is_not_authenticated() {
    // The responder of the vectors abandons its identity; here it dials.
    let side = local("responder");
    let abandoned = head("responder")
        .apply(&event("responder", "abandonment"))
        .unwrap();
    let (_, confirmed) = confirmed_with(&side, "initiator");
    assert_eq!(
        confirmed.authenticate(&abandoned).err(),
        Some(V1Error::Abandoned)
    );
    // Nor is it answered as one behind its log (section 4.8).
    let (_, confirmed) = confirmed_with(&side, "initiator");
    assert_eq!(
        confirmed
            .answer_behind_log(&head("responder"), &abandoned)
            .err(),
        Some(V1Error::Abandoned)
    );
}

#[test]
fn an_initiator_behind_its_own_log_gets_pages_and_no_session() {
    // The responder of the vectors, restored from a backup made before its
    // rotation, dials with a credential under its inception.
    let inception = KeyState::incept(&event("responder", "inception")).unwrap();
    let rotated = head("responder");
    let old = issue(
        "responder",
        &inception,
        "authority0_private",
        1,
        &transport_keys("responder"),
        credential("responder").endpoint(),
    );
    let side = LocalCredential::new(transport_keys("responder"), old).unwrap();

    let (_, confirmed) = confirmed_with(&side, "initiator");
    assert_eq!(
        confirmed.authenticate(&rotated).err(),
        Some(V1Error::NotHead)
    );

    let (mut initiator, confirmed) = confirmed_with(&side, "initiator");
    let mut answer = confirmed.answer_behind_log(&inception, &rotated).unwrap();
    let sealed = answer.encrypt(b"the events it is missing").unwrap();
    assert_eq!(
        initiator.decrypt(&sealed).unwrap().as_slice(),
        b"the events it is missing"
    );

    // The state named must come before the head, in a log of the same
    // identity, and be the one the credential names.
    let other = head("initiator");
    for (named, head, expected) in [
        (&rotated, &rotated, V1Error::NotBehind),
        (&rotated, &inception, V1Error::NotBehind),
        (&other, &rotated, V1Error::WrongIdentity),
    ] {
        let (_, confirmed) = confirmed_with(&side, "initiator");
        assert_eq!(
            confirmed.answer_behind_log(named, head).err(),
            Some(expected)
        );
    }
    // A credential that verifies under the state named, with a later head of
    // another identity: the two states are not of one log.
    let (_, confirmed) = confirmed_with(&local("initiator"), "responder");
    assert_eq!(
        confirmed.answer_behind_log(&other, &rotated).err(),
        Some(V1Error::WrongIdentity)
    );
    // A credential under the head is not behind it, whichever state is
    // named.
    let (_, confirmed) = confirmed_with(&local("responder"), "initiator");
    assert_eq!(
        confirmed.answer_behind_log(&rotated, &rotated).err(),
        Some(V1Error::NotBehind)
    );
    let (_, confirmed) = confirmed_with(&local("responder"), "initiator");
    assert_eq!(
        confirmed.answer_behind_log(&inception, &rotated).err(),
        Some(V1Error::NotHead)
    );
}

#[test]
fn debug_output_shows_no_secret() {
    let initiator_side = local("initiator");
    let responder_side = local("responder");
    let redacted = |value: &dyn core::fmt::Debug, name: &str| {
        assert_eq!(format!("{value:?}"), format!("{name}([redacted])"));
    };
    redacted(&initiator_side, "LocalCredential");
    let (first, _) = initiator_start(
        &initiator_side,
        responder_side.credential(),
        MessageRandomness::from_os,
    )
    .unwrap();
    redacted(&first, "InitiatorAwaitingMessage2");
    redacted(&Responder::new(&responder_side), "Responder");
    let (ready, waiting) = up_to_message_3(&initiator_side, &responder_side);
    redacted(&ready, "InitiatorReadyForMessage3");
    redacted(&waiting, "ResponderAwaitingMessage3");
    let (last, _) = ready.write_message_3().unwrap();
    redacted(&last, "InitiatorAwaitingMessage4");
    let (mut transport, unconfirmed) = up_to_message_4(&initiator_side, &responder_side);
    redacted(&unconfirmed, "ResponderUnconfirmed");
    let first = transport.encrypt(b"page").unwrap();
    let confirmed = unconfirmed.confirm(&first).unwrap();
    redacted(&confirmed, "ResponderConfirmed");
    let (transport, _) = confirmed.authenticate(&head("initiator")).unwrap();
    redacted(&transport, "Transport");
    let random = MessageRandomness::fixed([1; 32], [2; 64], [3; 32]);
    redacted(&random, "MessageRandomness");
}

// The fetch.

fn fetch_keys() -> FetchKeys {
    let card = card("responder");
    FetchKeys::new(card.identity(), card.transport_commitment())
}

fn responder_log() -> [KeyEvent; 2] {
    ["inception", "rotation"].map(|key| KeyEvent::decode(&p("responder", key)).unwrap())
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
        .seal_answer_with_salt(&request, &salt, &responder_log(), &credential("responder"))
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
        .seal_answer(&request, &responder_log(), &credential("responder"))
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
fn an_answer_holds_the_page_its_request_asks_for() {
    let keys = fetch_keys();
    let credential = credential("responder");
    let log = responder_log();
    let (page0, page1) = (p("responder", "page0"), p("responder", "page1"));
    // The responder answers with the page at `from`, or with the last event
    // if `from` is past it, and the initiator takes that page.
    for (from, page) in [(0, &page0), (1, &page1), (2, &page1), (u64::MAX, &page1)] {
        let request = keys.request(from).unwrap();
        let answer = keys.seal_answer(&request, &log, &credential).unwrap();
        let (got, _) = keys.open_answer(&request, &answer[4..]).unwrap();
        assert_eq!(&got.encode(), page, "{from}");
    }
    // Any holder of the card can seal another page. One that holds fewer
    // events than the count allows, or starts elsewhere, is refused.
    let mut short = page0[..10 + 7446].to_vec();
    short[9] = 1;
    for (from, page) in [(0, short.clone()), (0, page1), (1, page0), (1, short)] {
        let request = keys.request(from).unwrap();
        let answer = keys.seal_raw_page(&request, page, &credential).unwrap();
        assert_eq!(
            keys.open_answer(&request, &answer[4..]).err(),
            Some(EngineError::Malformed),
            "{from}"
        );
    }
    // A request that is not under this credential gets no answer, and an
    // empty log has no page.
    let mut altered = keys.request(0).unwrap();
    altered[23] ^= 1;
    assert_eq!(
        keys.seal_answer(&altered, &log, &credential).err(),
        Some(EngineError::Decrypt)
    );
    let request = keys.request(0).unwrap();
    assert_eq!(
        keys.seal_answer(&request, &[], &credential).err(),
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
