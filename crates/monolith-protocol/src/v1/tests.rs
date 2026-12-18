//! Tests of the v1 structures: the vectors of
//! `docs/vectors/protocol-v1.txt`, written by the lab, which shares no
//! code with this crate, and the refusals of sections 11 and 17.

use monolith_identity::v1::{CompositeSecretKey, KeyEvent, KeyState, TransportKeys, verify_log};
use monolith_identity::{EndpointEpoch, OnionServiceKey, TransportPublicKey};

use super::*;
use crate::card::InvitationCapability;

const VECTORS: &str = include_str!("../../../../docs/vectors/protocol-v1.txt");

fn value(section: &str, key: &str) -> &'static str {
    let header = format!("[{section}]");
    let mut in_section = false;
    for line in VECTORS.lines() {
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

pub fn v(section: &str, key: &str) -> Vec<u8> {
    let text = value(section, key);
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn event(section: &str, key: &str) -> KeyEvent {
    KeyEvent::decode(&v(section, key)).unwrap()
}

/// The state at the head of the responder's log: inception and rotation.
fn responder_head() -> KeyState {
    verify_log(&[
        event("responder", "inception"),
        event("responder", "rotation"),
    ])
    .unwrap()
}

fn initiator_head() -> KeyState {
    KeyState::incept(&event("initiator", "inception")).unwrap()
}

fn authority(section: &str, n: &str) -> CompositeSecretKey {
    CompositeSecretKey::from_seed(
        &v(section, &format!("authority{n}_private"))
            .try_into()
            .unwrap(),
    )
    .unwrap()
}

fn capability() -> InvitationCapability {
    InvitationCapability::from_bytes(v("responder", "capability").try_into().unwrap())
}

#[test]
fn the_responder_credential_decodes_verifies_and_encodes_back() {
    let bytes = v("responder", "credential");
    let credential = Credential::decode(&bytes).unwrap();
    assert_eq!(credential.encode(), bytes);
    assert_eq!(
        credential.signed_bytes(),
        v("responder", "credential_signed")
    );
    assert_eq!(credential.signed_bytes().len(), CREDENTIAL_SIGNED_LEN);
    assert_eq!(
        credential.transport().commitment().as_slice(),
        v("responder", "transport_commitment")
    );
    assert_eq!(credential.epoch(), EndpointEpoch::FIRST);
    credential.verify_under(&responder_head()).unwrap();
}

#[test]
fn the_initiator_credential_verifies_under_its_inception() {
    let bytes = v("initiator", "credential");
    let credential = Credential::decode(&bytes).unwrap();
    assert_eq!(credential.encode(), bytes);
    credential.verify_under(&initiator_head()).unwrap();
}

#[test]
fn the_cards_are_reproduced_in_both_forms() {
    let credential = Credential::decode(&v("responder", "credential")).unwrap();
    let card = Card::for_credential(&credential, None);
    assert_eq!(card.encode().as_slice(), v("responder", "card"));
    assert_eq!(card.to_text().as_str(), value("responder", "card_text"));
    assert_eq!(card.to_text().len(), 242);
    let with = Card::for_credential(&credential, Some(capability()));
    assert_eq!(with.encode().as_slice(), v("responder", "card_capability"));
    assert_eq!(
        with.to_text().as_str(),
        value("responder", "card_capability_text")
    );
    assert_eq!(with.to_text().len(), 268);

    for (bin, text) in [
        ("card", "card_text"),
        ("card_capability", "card_capability_text"),
    ] {
        let from_bin = Card::decode(&v("responder", bin)).unwrap();
        let from_text = Card::from_text(value("responder", text)).unwrap();
        assert_eq!(from_bin.encode().as_slice(), v("responder", bin));
        assert_eq!(from_text.encode().as_slice(), v("responder", bin));
        assert!(credential.states_card(&from_bin));
    }
    assert_eq!(
        Card::from_text(value("responder", "card_capability_text"))
            .unwrap()
            .capability(),
        Some(&capability())
    );

    let initiator = Credential::decode(&v("initiator", "credential")).unwrap();
    let card = Card::for_credential(&initiator, None);
    assert_eq!(card.encode().as_slice(), v("initiator", "card"));
    assert_eq!(card.to_text().as_str(), value("initiator", "card_text"));
}

#[test]
fn the_card_in_the_specification_is_the_vector() {
    let spec = include_str!("../../../../docs/PROTOCOL.md");
    let start = spec.find("The responder's card in text form:").unwrap();
    let block: String = spec[start..]
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with("    "))
        .map(str::trim)
        .collect();
    assert_eq!(block, value("responder", "card_text"));
    // The text as printed, with its line breaks and indentation, parses.
    let printed: String = spec[start..]
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with("    "))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(Card::from_text(&printed).is_ok());
}

#[test]
fn debug_output_of_cards_and_credentials_shows_nothing() {
    let credential = Credential::decode(&v("responder", "credential")).unwrap();
    let card = Card::for_credential(&credential, Some(capability()));
    assert_eq!(format!("{card:?}"), "Card([redacted])");
    assert_eq!(
        format!("{credential:?}"),
        "Credential { epoch: 1, rest: \"[redacted]\" }"
    );
    let verified = credential.verify_under(&responder_head()).unwrap();
    assert_eq!(
        format!("{verified:?}"),
        "VerifiedCredential { sequence: 1, credential: Credential { epoch: 1, rest: \"[redacted]\" } }"
    );
    assert_eq!(
        format!("{:?}", capability()),
        "InvitationCapability([redacted])"
    );
}

#[test]
fn the_pages_are_reproduced() {
    let log = [
        event("responder", "inception"),
        event("responder", "rotation"),
    ];
    // From past the head: the last event.
    for (from, first, key) in [(0, 0, "page0"), (1, 1, "page1"), (9, 1, "page1")] {
        let bytes = v("responder", key);
        let page = LogPage::decode(&bytes, PagePlace::At(from)).unwrap();
        assert_eq!(page.encode(), bytes);
        assert_eq!(page.count(), 2);
        assert_eq!(page.first_sequence(), first);
        let made = LogPage::of_log(&log, PagePlace::At(from)).unwrap();
        assert_eq!(made.encode(), bytes);
    }
    let initiator = [event("initiator", "inception")];
    assert_eq!(
        LogPage::of_log(&initiator, PagePlace::InitiatorFirst)
            .unwrap()
            .encode(),
        v("initiator", "page0")
    );
}

#[test]
fn the_message_3_payload_is_the_initiators_card_and_credential() {
    let payload = v("initiator", "message3_payload");
    assert_eq!(payload.len(), CARD_LEN + CREDENTIAL_LEN);
    let card = Card::decode(&payload[..CARD_LEN]).unwrap();
    let credential = Credential::decode(&payload[CARD_LEN..]).unwrap();
    let verified = credential.verify_under(&initiator_head()).unwrap();
    assert!(credential.states_card(&card));
    assert_eq!(verified.position(&card), Ok(CardPosition::AtCard));
}

#[test]
fn issued_credentials_verify_and_refuse_what_they_must() {
    let head = responder_head();
    let key = authority("responder", "1");
    let vector = Credential::decode(&v("responder", "credential")).unwrap();
    let transport = vector.transport().clone();
    let endpoint = *vector.endpoint();

    let verified =
        Credential::issue(&head, &key, EndpointEpoch::FIRST, &transport, &endpoint).unwrap();
    assert_eq!(verified.sequence(), head.sequence());
    assert_eq!(verified.key_state(), head.head());
    assert_eq!(verified.identity(), &head.identity());
    let issued = verified.credential().clone();
    issued.verify_under(&head).unwrap();
    // Hedged: the signature differs from the vector's, the rest does not.
    assert_eq!(issued.signed_bytes(), vector.signed_bytes());
    assert_ne!(issued.encode(), vector.encode());
    assert_eq!(
        verified.position(&Card::for_credential(&vector, None)),
        Ok(CardPosition::AtCard)
    );

    // Not the head's authority keys: the inception's.
    assert_eq!(
        Credential::issue(
            &head,
            &authority("responder", "0"),
            EndpointEpoch::FIRST,
            &transport,
            &endpoint
        )
        .err(),
        Some(V1Error::WrongAuthority)
    );
    // Key separation: the endpoint is the authority keys' Ed25519
    // component, or the X25519 key is the Montgomery form of it or of the
    // endpoint.
    let ed = OnionServiceKey::from_bytes(key.public_key().ed25519_component()).unwrap();
    assert_eq!(
        Credential::issue(&head, &key, EndpointEpoch::FIRST, &transport, &ed).err(),
        Some(V1Error::KeySeparation)
    );
    for edwards in [key.public_key().ed25519_component(), endpoint.as_bytes()] {
        let montgomery = montgomery_form(edwards);
        let bad = TransportKeys::new(montgomery, transport.mlkem().clone());
        assert_eq!(
            Credential::issue(&head, &key, EndpointEpoch::FIRST, &bad, &endpoint).err(),
            Some(V1Error::KeySeparation)
        );
    }
    // An abandoned identity signs no credential.
    let ended = head.apply(&event("responder", "abandonment")).unwrap();
    assert_eq!(
        Credential::issue(&ended, &key, EndpointEpoch::FIRST, &transport, &endpoint).err(),
        Some(V1Error::Abandoned)
    );
}

/// The X25519 key that is the Montgomery form of an Ed25519 key.
fn montgomery_form(edwards: &[u8; 32]) -> TransportPublicKey {
    let point = ed25519_dalek::VerifyingKey::from_bytes(edwards).unwrap();
    TransportPublicKey::from_bytes(&point.to_montgomery().to_bytes()).unwrap()
}

#[test]
fn a_receiver_refuses_credentials_by_rules_3_to_6() {
    let head = responder_head();
    let state0 = KeyState::incept(&event("responder", "inception")).unwrap();
    let key = authority("responder", "1");
    let vector = Credential::decode(&v("responder", "credential")).unwrap();
    let transport = vector.transport().clone();
    let endpoint = *vector.endpoint();
    let identity = head.identity();

    // 3. Abandoned.
    let ended = head.apply(&event("responder", "abandonment")).unwrap();
    assert_eq!(vector.verify_under(&ended).err(), Some(V1Error::Abandoned));
    // 4. Another identity's log; a credential under an earlier key state;
    //    a log that has not reached the credential's state.
    assert_eq!(
        vector.verify_under(&initiator_head()).err(),
        Some(V1Error::WrongIdentity)
    );
    let old = Credential::sign_unchecked(
        identity,
        *state0.head(),
        &authority("responder", "0"),
        EndpointEpoch::FIRST,
        &transport,
        &endpoint,
    );
    assert_eq!(old.verify_under(&head).err(), Some(V1Error::NotHead));
    assert_eq!(vector.verify_under(&state0).err(), Some(V1Error::NotHead));
    // A credential by a device behind its own log verifies with its own
    // state's keys; rule 4 alone refuses it at the head.
    old.verify_under(&state0).unwrap();
    // 5. Signed by other keys: the inception's authority keys, the kit's
    //    rotation keys, another identity's keys.
    for signer in [authority("responder", "0"), authority("initiator", "0")] {
        let forged = Credential::sign_unchecked(
            identity,
            *head.head(),
            &signer,
            EndpointEpoch::FIRST,
            &transport,
            &endpoint,
        );
        assert_eq!(forged.verify_under(&head).err(), Some(V1Error::Signature));
    }
    // Transport keys or an endpoint substituted under a valid signature.
    let mut bytes = vector.encode();
    let other_x = TransportPublicKey::from_bytes(&[9; 32]).unwrap();
    bytes[72..104].copy_from_slice(other_x.as_bytes());
    assert_eq!(
        Credential::decode(&bytes)
            .unwrap()
            .verify_under(&head)
            .err(),
        Some(V1Error::Signature)
    );
    let mut bytes = vector.encode();
    let other_onion = authority("initiator", "0");
    bytes[1674..1706].copy_from_slice(other_onion.public_key().ed25519_component());
    assert_eq!(
        Credential::decode(&bytes)
            .unwrap()
            .verify_under(&head)
            .err(),
        Some(V1Error::Signature)
    );
    let mut bytes = vector.encode();
    bytes[64..72].copy_from_slice(&2_u64.to_be_bytes());
    assert_eq!(
        Credential::decode(&bytes)
            .unwrap()
            .verify_under(&head)
            .err(),
        Some(V1Error::Signature)
    );
    // 6. Key separation under a valid signature.
    let ed = OnionServiceKey::from_bytes(key.public_key().ed25519_component()).unwrap();
    let reused = Credential::sign_unchecked(
        identity,
        *head.head(),
        &key,
        EndpointEpoch::FIRST,
        &transport,
        &ed,
    );
    assert_eq!(
        reused.verify_under(&head).err(),
        Some(V1Error::KeySeparation)
    );
    for edwards in [key.public_key().ed25519_component(), endpoint.as_bytes()] {
        let bad = TransportKeys::new(montgomery_form(edwards), transport.mlkem().clone());
        let reused = Credential::sign_unchecked(
            identity,
            *head.head(),
            &key,
            EndpointEpoch::FIRST,
            &bad,
            &endpoint,
        );
        assert_eq!(
            reused.verify_under(&head).err(),
            Some(V1Error::KeySeparation)
        );
    }
}

#[test]
fn credentials_are_judged_against_the_card() {
    let head = responder_head();
    let key = authority("responder", "1");
    let vector = Credential::decode(&v("responder", "credential")).unwrap();
    let transport = vector.transport().clone();
    let endpoint = *vector.endpoint();
    let card2 = |c: &Credential| Card::for_credential(c, None);
    let epoch = |n| EndpointEpoch::new(n).unwrap();
    let at2 = Credential::sign_unchecked(
        head.identity(),
        *head.head(),
        &key,
        epoch(2),
        &transport,
        &endpoint,
    );
    let verified = vector.verify_under(&head).unwrap();
    let verified_at2 = at2.verify_under(&head).unwrap();

    // At the card's position; newer and older under the card's key state.
    assert_eq!(verified.position(&card2(&vector)), Ok(CardPosition::AtCard));
    assert_eq!(
        verified_at2.position(&card2(&vector)),
        Ok(CardPosition::LaterEpoch)
    );
    assert_eq!(
        verified.position(&card2(&at2)).err(),
        Some(V1Error::OlderThanCard)
    );
    // A card under an earlier key state of the log, and a card under a key
    // state that is in no log, look the same from the credential and the
    // card: neither is called a successor here, since only the receiver's
    // log tells them apart (section 11.6, rule 2).
    let state0 = KeyState::incept(&event("responder", "inception")).unwrap();
    let old = Credential::sign_unchecked(
        head.identity(),
        *state0.head(),
        &authority("responder", "0"),
        epoch(5),
        &transport,
        &endpoint,
    );
    old.verify_under(&state0).unwrap();
    assert_eq!(
        verified.position(&card2(&old)),
        Ok(CardPosition::OtherKeyState)
    );
    let made_up = Credential::sign_unchecked(
        head.identity(),
        [0x5a; 32],
        &key,
        epoch(1),
        &transport,
        &endpoint,
    );
    assert_eq!(made_up.verify_under(&head).err(), Some(V1Error::NotHead));
    assert_eq!(
        verified.position(&card2(&made_up)),
        Ok(CardPosition::OtherKeyState)
    );
    // At the card's position with other transport keys or endpoint.
    let other_mlkem = {
        let initiator = Credential::decode(&v("initiator", "credential")).unwrap();
        initiator.transport().clone()
    };
    let swapped = Credential::sign_unchecked(
        head.identity(),
        *head.head(),
        &key,
        epoch(1),
        &other_mlkem,
        &endpoint,
    );
    assert!(!swapped.states_card(&card2(&vector)));
    assert_eq!(
        swapped
            .verify_under(&head)
            .unwrap()
            .position(&card2(&vector)),
        Err(V1Error::CardMismatch)
    );
    let onion =
        OnionServiceKey::from_bytes(authority("initiator", "0").public_key().ed25519_component())
            .unwrap();
    let moved = Credential::sign_unchecked(
        head.identity(),
        *head.head(),
        &key,
        epoch(1),
        &transport,
        &onion,
    );
    assert!(!moved.states_card(&card2(&vector)));
    assert_eq!(
        moved.verify_under(&head).unwrap().position(&card2(&vector)),
        Err(V1Error::CardMismatch)
    );
    // Another identity's card.
    let initiator_card = Card::decode(&v("initiator", "card")).unwrap();
    assert!(!vector.states_card(&initiator_card));
    assert_eq!(
        verified.position(&initiator_card),
        Err(V1Error::WrongIdentity)
    );
    // A credential states its own card, and no card of another epoch.
    assert!(vector.states_card(&card2(&vector)));
    assert!(!at2.states_card(&card2(&vector)));
    assert!(!old.states_card(&card2(&vector)));
}

#[test]
fn malformed_credentials_do_not_decode_in_order() {
    let good = v("responder", "credential");
    assert_eq!(Credential::decode(&good[1..]).err(), Some(V1Error::Length));
    let mut long = good.clone();
    long.push(0);
    assert_eq!(Credential::decode(&long).err(), Some(V1Error::Length));
    // The endpoint type is checked before the epoch, the epoch before the
    // keys.
    let mut b = good.clone();
    b[1672] = 0x02;
    b[64..72].fill(0);
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::Endpoint));
    let mut b = good.clone();
    b[1673] = 0x21;
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::Endpoint));
    let mut b = good.clone();
    b[64..72].fill(0);
    b[72..104].fill(0);
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::Epoch));
    // A small-order X25519 key, a non-canonical one, an ML-KEM key that
    // fails the modulus check, an onion key with torsion or of small order.
    let mut b = good.clone();
    b[72..104].fill(0);
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::InvalidKey));
    let mut b = good.clone();
    b[103] |= 0x80;
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::InvalidKey));
    let mut b = good.clone();
    b[104] = 0xff;
    b[105] |= 0x0f;
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::InvalidKey));
    let mut b = good.clone();
    b[1674..1706].fill(0);
    b[1674] = 1;
    assert_eq!(Credential::decode(&b).err(), Some(V1Error::InvalidKey));
}

#[test]
fn cards_are_validated_in_order() {
    let good = v("responder", "card");
    let with = v("responder", "card_capability");
    // 1. Length, including the classical card's 171 and 187 bytes.
    for len in [0, 144, 146, 160, 162, 171, 187] {
        let mut b = with.clone();
        b.resize(len, 0);
        assert_eq!(Card::decode(&b).err(), Some(V1Error::Length), "{len}");
    }
    // Each rule is checked before the ones after it: a card that breaks
    // rule k and every later rule fails with rule k.
    let reseal = |b: &mut Vec<u8>| {
        let n = b.len() - 4;
        let check = monolith_identity::v1::labelled_hash(
            monolith_identity::v1::label::CARD_CHECK,
            &[&b[..n]],
        );
        b[n..].copy_from_slice(&check[..4]);
    };
    let mut b = good.clone();
    b[0] = 2;
    b[106] = 4;
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Version));
    let mut b = good.clone();
    b[1] = 2;
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Version));
    let mut b = good.clone();
    b[106] = 4;
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Endpoint));
    let mut b = good.clone();
    b[107] = 33;
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Endpoint));
    // 4. Every single-bit change of the content breaks the check bytes.
    for i in 2..good.len() {
        if i == 106 || i == 107 {
            continue;
        }
        let mut b = good.clone();
        b[i] ^= 0x10;
        assert_eq!(
            Card::decode(&b).err(),
            Some(V1Error::CheckBytes),
            "byte {i}"
        );
    }
    // 5. Flags.
    let mut b = good.clone();
    b[140] = 1;
    reseal(&mut b);
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Flags));
    let mut b = with.clone();
    b[140] = 0;
    reseal(&mut b);
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Flags));
    let mut b = good.clone();
    b[140] = 2;
    reseal(&mut b);
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Flags));
    // 6. Epoch zero, with an invalid endpoint too.
    let mut b = good.clone();
    b[98..106].fill(0);
    b[108..140].fill(0);
    reseal(&mut b);
    assert_eq!(Card::decode(&b).err(), Some(V1Error::Epoch));
    // 7. The endpoint.
    let mut b = good.clone();
    b[108..140].fill(0);
    b[108] = 1;
    reseal(&mut b);
    assert_eq!(Card::decode(&b).err(), Some(V1Error::InvalidKey));
}

#[test]
fn card_text_is_parsed_as_specified() {
    let text = value("responder", "card_text");
    // Whitespace anywhere and either case.
    let messy: String = text
        .chars()
        .enumerate()
        .map(|(i, c)| match i % 7 {
            0 => format!(" {}", c.to_ascii_lowercase()),
            3 => format!("\r\n{c}\t"),
            _ => c.to_string(),
        })
        .collect();
    assert!(Card::from_text(&messy).is_ok());
    // Too long, even if only whitespace makes it so.
    let padded = format!("{text}{}", " ".repeat(513 - text.len()));
    assert_eq!(Card::from_text(&padded).err(), Some(V1Error::TooLong));
    // The letters of the prefix too are accepted in either case.
    for prefix in ["monolith1:", "Monolith1:", "mONOLITH1 :"] {
        assert!(Card::from_text(&text.replacen("MONOLITH1:", prefix, 1)).is_ok());
    }
    // Another prefix, a missing prefix, the classical card's length.
    assert!(Card::from_text(&text.replacen("MONOLITH1:", "MONOLITH2:", 1)).is_err());
    assert!(Card::from_text(&text["MONOLITH1:".len()..]).is_err());
    // Characters outside the alphabet, and a non-ASCII one.
    assert_eq!(
        Card::from_text(&format!("{text}=")).err(),
        Some(V1Error::Encoding)
    );
    assert_eq!(
        Card::from_text(&text.replacen('A', "0", 1)).err(),
        Some(V1Error::Encoding)
    );
    assert_eq!(
        Card::from_text(&format!("{text}\u{e9}")).err(),
        Some(V1Error::Encoding)
    );
    // Unused trailing bits: 145 bytes are 1160 bits, 232 symbols with none
    // to spare, but 161 bytes are 1288 bits, and the last of their 258
    // symbols has 2 unused bits.
    let with = value("responder", "card_capability_text");
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let last = with.len() - 1;
    let index = alphabet
        .iter()
        .position(|c| *c == with.as_bytes()[last])
        .unwrap();
    for unused in 1..=3 {
        let mut b = with.as_bytes().to_vec();
        b[last] = alphabet[index ^ unused];
        assert_eq!(
            Card::from_text(core::str::from_utf8(&b).unwrap()).err(),
            Some(V1Error::Encoding)
        );
    }
}

#[test]
fn a_capability_of_zeros_is_a_capability() {
    // The flag says whether a card has a capability, not its value: a card
    // with 16 zero bytes is not a card without one (section 11.1). No
    // device makes such a capability, except with probability 2^-128.
    let credential = Credential::decode(&v("responder", "credential")).unwrap();
    let zero = InvitationCapability::from_bytes([0; 16]);
    let card = Card::for_credential(&credential, Some(zero.clone()));
    let decoded = Card::decode(&card.encode()).unwrap();
    assert_eq!(decoded.encode().len(), CARD_WITH_CAPABILITY_LEN);
    assert!(decoded.capability() == Some(&zero));
    assert!(
        Card::for_credential(&credential, None)
            .capability()
            .is_none()
    );
}

#[test]
fn malformed_pages_are_refused_before_any_signature() {
    fn decode(bytes: &[u8]) -> Option<V1Error> {
        LogPage::decode(bytes, PagePlace::At(0)).err()
    }
    let page0 = v("responder", "page0");
    let page1 = v("responder", "page1");
    assert_eq!(decode(&page0), None);
    assert_eq!(decode(&page0[..page0.len() - 1]), Some(V1Error::Length));
    assert_eq!(decode(&page0[..9]), Some(V1Error::Length));
    let mut b = page0.clone();
    b.push(0);
    assert_eq!(decode(&b), Some(V1Error::Length));
    // n of 0, of 9, and an n that does not match the length.
    for n in [0, 9] {
        let mut b = page1.clone();
        b[9] = n;
        assert_eq!(decode(&b), Some(V1Error::PageEvents));
        // The suite is read first.
        b[0] = 2;
        assert_eq!(decode(&b), Some(V1Error::Version));
    }
    let mut b = page1.clone();
    b[9] = 2;
    assert_eq!(decode(&b), Some(V1Error::Length));
    // The suite.
    let mut b = page0.clone();
    b[0] = 2;
    assert_eq!(decode(&b), Some(V1Error::Version));
    // A count that does not cover the last event.
    for count in [0_u64, 1] {
        let mut b = page0.clone();
        b[1..9].copy_from_slice(&count.to_be_bytes());
        assert_eq!(decode(&b), Some(V1Error::PageOrder));
    }
    // Events out of order: the rotation before the inception, or twice.
    let (inception, rotation) = (&page0[10..10 + 7446], &page0[10 + 7446..]);
    for events in [[rotation, inception], [rotation, rotation]] {
        let mut b = page0[..10].to_vec();
        b.extend_from_slice(events[0]);
        b.extend_from_slice(events[1]);
        assert_eq!(decode(&b), Some(V1Error::PageOrder));
    }
    // A gap: the inception, then the abandonment at sequence number 2,
    // with a count that covers it.
    let abandonment = v("responder", "abandonment");
    let mut b = page0[..10].to_vec();
    b[1..9].copy_from_slice(&3_u64.to_be_bytes());
    b.extend_from_slice(inception);
    b.extend_from_slice(&abandonment);
    assert_eq!(decode(&b), Some(V1Error::PageOrder));
    // An event that does not decode.
    let mut b = page0.clone();
    b[10] = 7;
    assert_eq!(decode(&b), Some(V1Error::Event));
    // Too long for any page.
    assert_eq!(decode(&vec![0; MAX_PAGE_LEN + 1]), Some(V1Error::Length));
    assert_eq!(MAX_PAGE_LEN, 59578);
    // An empty log has no page.
    for place in [
        PagePlace::At(0),
        PagePlace::InitiatorFirst,
        PagePlace::Update,
    ] {
        assert_eq!(LogPage::of_log(&[], place).err(), Some(V1Error::PageShape));
    }
}

/// An event that decodes, with a sequence number of the caller's choice.
/// Its signature does not verify: a page is judged before any signature.
fn numbered(sequence: u64) -> KeyEvent {
    let key = if sequence == 0 {
        "inception"
    } else {
        "rotation"
    };
    let mut bytes = v("responder", key);
    bytes[33..41].copy_from_slice(&sequence.to_be_bytes());
    KeyEvent::decode(&bytes).unwrap()
}

/// The encoding of a page of the events `first..first + n` of a log of
/// `count`, written from the table of section 17.1.
fn page_bytes(count: u64, first: u64, n: u8) -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(&count.to_be_bytes());
    out.push(n);
    for sequence in first..first + u64::from(n) {
        out.extend_from_slice(&numbered(sequence).encode());
    }
    out
}

/// Whether the page of `first..first + n` of a log of `count` is taken at a
/// place.
fn shape(count: u64, first: u64, n: u8, place: PagePlace) -> Result<(), V1Error> {
    let page = LogPage::decode(&page_bytes(count, first, n), place)?;
    assert_eq!(page.count(), count);
    assert_eq!(page.first_sequence(), first);
    assert_eq!(page.events().len(), usize::from(n));
    Ok(())
}

#[test]
fn a_page_asked_for_holds_every_event_it_can() {
    // A log of 20 events: for every position asked for, every page of
    // consecutive events of the log is refused but one.
    const COUNT: u64 = 20;
    for from in [0, 1, 5, 11, 12, 13, 18, 19, 20, 21, u64::MAX] {
        let (first, n) = match from {
            0..=11 => (from, 8),
            12..=19 => (from, u8::try_from(COUNT - from).unwrap()),
            _ => (19, 1),
        };
        for other_first in first.saturating_sub(2)..(first + 3).min(COUNT) {
            for other_n in 1..=8_u8 {
                if other_first + u64::from(other_n) > COUNT {
                    continue;
                }
                let expected = if (other_first, other_n) == (first, n) {
                    Ok(())
                } else {
                    Err(V1Error::PageShape)
                };
                assert_eq!(
                    shape(COUNT, other_first, other_n, PagePlace::At(from)),
                    expected,
                    "from {from}: {other_n} events at {other_first}"
                );
            }
        }
    }
}

#[test]
fn a_page_at_the_end_of_the_numbers_has_a_shape() {
    // The largest count a page can state: 2^64 - 1 events, the last at
    // 2^64 - 2.
    let count = u64::MAX;
    for from in [count - 8, count - 1, count] {
        let first = from.min(count - 1);
        let n = u8::try_from(count - first).unwrap();
        assert_eq!(shape(count, first, n, PagePlace::At(from)), Ok(()));
    }
    assert_eq!(
        shape(count, count - 64, 8, PagePlace::InitiatorFirst),
        Ok(())
    );
    assert_eq!(shape(count, count - 7, 7, PagePlace::Update), Ok(()));
    let from = count - 8;
    assert_eq!(
        shape(count, from, 8, PagePlace::InitiatorNext { from, count }),
        Ok(())
    );
}

#[test]
fn the_pages_of_the_initiator_are_its_last_64_events_once_each() {
    let log: Vec<KeyEvent> = (0..150).map(numbered).collect();
    for count in [1, 2, 7, 8, 9, 16, 17, 63, 64, 65, 71, 72, 73, 128, 150_u64] {
        let log = &log[..usize::try_from(count).unwrap()];
        let mut expected = count.saturating_sub(64);
        let mut place = PagePlace::InitiatorFirst;
        let mut pages = 0;
        loop {
            let sent = LogPage::of_log(log, place).unwrap();
            let page = LogPage::decode(&sent.encode(), place).unwrap();
            // Only the last page holds fewer than 8 events.
            assert_eq!(page.first_sequence(), expected);
            let n = page.events().len() as u64;
            assert_eq!(n, (count - expected).min(8));
            expected += n;
            pages += 1;
            // The same page again is not the next one.
            let Some(next) = page.next_of_initiator() else {
                break;
            };
            assert_eq!(
                LogPage::decode(&sent.encode(), next).err(),
                Some(V1Error::PageShape)
            );
            place = next;
        }
        assert_eq!(expected, count);
        assert_eq!(pages, count.min(64).div_ceil(8));
    }
}

#[test]
fn a_later_page_of_the_initiator_keeps_its_count_and_its_step() {
    // A log of 80 events: the pages start at 16, 24 and so on to 72.
    let next = |from| PagePlace::InitiatorNext { from, count: 80 };
    assert_eq!(shape(80, 16, 8, PagePlace::InitiatorFirst), Ok(()));
    assert_eq!(shape(80, 24, 8, next(24)), Ok(()));
    assert_eq!(shape(80, 72, 8, next(72)), Ok(()));
    let refused = [
        // The first page at the start of the log, or one event short.
        (80, 0, 8, PagePlace::InitiatorFirst),
        (80, 16, 7, PagePlace::InitiatorFirst),
        // A later page that overlaps, skips, or holds fewer events.
        (80, 23, 8, next(24)),
        (80, 25, 8, next(24)),
        (80, 24, 7, next(24)),
        // Another count, by one event more or less.
        (81, 24, 8, next(24)),
        (79, 24, 8, next(24)),
        // By 8 events, where the pages of the other log are in step with
        // those of this one.
        (88, 32, 8, next(32)),
        (72, 24, 8, next(24)),
        // Places that no page of such a log has: out of step, before the
        // second page, or at the first.
        (80, 25, 8, next(25)),
        (80, 8, 8, next(8)),
        (80, 16, 8, next(16)),
    ];
    for (count, first, n, place) in refused {
        assert_eq!(
            shape(count, first, n, place),
            Err(V1Error::PageShape),
            "{n} events at {first} of {count}, {place:?}"
        );
    }
    // Nothing is sent after the last event.
    let log: Vec<KeyEvent> = (0..10).map(numbered).collect();
    let last = PagePlace::InitiatorNext { from: 8, count: 10 };
    let page = LogPage::of_log(&log, last).unwrap();
    assert_eq!(page.events().len(), 2);
    assert_eq!(page.next_of_initiator(), None);
    let past = PagePlace::InitiatorNext {
        from: 16,
        count: 10,
    };
    assert_eq!(LogPage::of_log(&log, past).err(), Some(V1Error::PageShape));
    let full: Vec<KeyEvent> = (0..16).map(numbered).collect();
    let after = PagePlace::InitiatorNext {
        from: 16,
        count: 16,
    };
    assert_eq!(
        LogPage::of_log(&full, after).err(),
        Some(V1Error::PageShape)
    );
    // The second page of a log of 20 events does not shrink to that of a
    // log of 12.
    let short = PagePlace::InitiatorNext { from: 8, count: 20 };
    assert_eq!(shape(20, 8, 8, short), Ok(()));
    assert_eq!(shape(12, 8, 4, short), Err(V1Error::PageShape));
    // A page taken elsewhere does not lead into the initiator's pages.
    let log: Vec<KeyEvent> = (0..80).map(numbered).collect();
    let fetched = LogPage::of_log(&log, PagePlace::At(0)).unwrap();
    let place = fetched.next_of_initiator().unwrap();
    assert_eq!(LogPage::of_log(&log, place).err(), Some(V1Error::PageShape));
}

#[test]
fn an_update_holds_the_last_seven_events() {
    for (count, first, n) in [(1, 0, 1), (6, 0, 6), (7, 0, 7), (8, 1, 7), (30, 23, 7)] {
        assert_eq!(shape(count, first, n, PagePlace::Update), Ok(()));
        // The same events are the fetch's page only where they are all the
        // events from there on.
        assert_eq!(shape(count, first, n, PagePlace::At(first)), Ok(()));
    }
    for (count, first, n) in [(8, 0, 8), (8, 2, 6), (8, 0, 7), (30, 24, 6)] {
        assert_eq!(
            shape(count, first, n, PagePlace::Update),
            Err(V1Error::PageShape),
            "{n} events at {first} of {count}"
        );
    }
}

#[test]
fn every_page_asked_for_at_the_head_goes_forward() {
    // Section 17.1: from a sender whose count is above what the side
    // holds, the page at the head carries at least one event past it. A
    // side that starts from nothing and asks at its head holds 57 events
    // after the 64 that one connection may carry (section 17.4).
    let log: Vec<KeyEvent> = (0..100).map(numbered).collect();
    let mut held = 0_usize;
    let mut taken = 0_usize;
    while taken < MAX_EVENTS_PER_CONNECTION {
        let from = held.saturating_sub(1) as u64;
        let page = LogPage::of_log(&log, PagePlace::At(from)).unwrap();
        taken += page.events().len();
        let after = usize::try_from(page.events().last().unwrap().sequence()).unwrap() + 1;
        assert!(after > held, "no event past {held}");
        held = after;
    }
    assert_eq!((held, taken), (57, 64));
    for held in 1..100_u64 {
        let page = LogPage::of_log(&log, PagePlace::At(held - 1)).unwrap();
        assert!(page.events().last().unwrap().sequence() >= held);
    }
}

#[test]
fn a_page_of_a_signed_log_verifies() {
    // A log of 10 events made here, hedged.
    let mut kit = monolith_identity::v1::RecoveryKit::generate().unwrap();
    let authority = CompositeSecretKey::generate().unwrap();
    let mut log = vec![KeyEvent::inception(&authority, &kit).unwrap()];
    let mut state = KeyState::incept(&log[0]).unwrap();
    for _ in 1..10 {
        let next = monolith_identity::v1::RecoveryKit::generate().unwrap();
        let keys = CompositeSecretKey::generate().unwrap();
        let event = KeyEvent::rotation(&state, &kit, keys.public_key(), &next).unwrap();
        state = state.apply(&event).unwrap();
        log.push(event);
        kit = next;
    }
    let first = LogPage::of_log(&log, PagePlace::At(0)).unwrap();
    assert_eq!(first.encode().len(), MAX_PAGE_LEN);
    let mut state = verify_log(first.events()).unwrap();
    let second = LogPage::of_log(&log, first.next_of_initiator().unwrap()).unwrap();
    let second = LogPage::decode(&second.encode(), PagePlace::At(8)).unwrap();
    for event in second.events() {
        state = state.apply(event).unwrap();
    }
    assert_eq!(state.count(), Some(second.count()));
}
