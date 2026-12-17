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

fn v(section: &str, key: &str) -> Vec<u8> {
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
fn the_pages_are_reproduced() {
    let log = [
        event("responder", "inception"),
        event("responder", "rotation"),
    ];
    for (from, key) in [(0, "page0"), (1, "page1")] {
        let bytes = v("responder", key);
        let page = LogPage::decode(&bytes).unwrap();
        assert_eq!(page.encode(), bytes);
        assert_eq!(page.count(), 2);
        assert_eq!(page.first_sequence(), from);
        assert_eq!(LogPage::of_log(&log, from).unwrap().encode(), bytes);
    }
    // From past the head: the last event.
    assert_eq!(
        LogPage::of_log(&log, 9).unwrap().encode(),
        v("responder", "page1")
    );
    let initiator = [event("initiator", "inception")];
    assert_eq!(
        LogPage::of_log(&initiator, 0).unwrap().encode(),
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
    // Unused trailing bits: 145 bytes take 232 symbols with 0 spare bits,
    // but 161 bytes take 257.6, so the capability text's last symbol has
    // 3 unused bits.
    let with = value("responder", "card_capability_text");
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut b = with.as_bytes().to_vec();
    let last = b.len() - 1;
    let index = alphabet.iter().position(|c| *c == b[last]).unwrap();
    b[last] = alphabet[index ^ 1];
    assert_eq!(
        Card::from_text(core::str::from_utf8(&b).unwrap()).err(),
        Some(V1Error::Encoding)
    );
}

#[test]
fn malformed_pages_are_refused_before_any_signature() {
    let page0 = v("responder", "page0");
    let page1 = v("responder", "page1");
    assert_eq!(
        LogPage::decode(&page0[..page0.len() - 1]).err(),
        Some(V1Error::Length)
    );
    assert_eq!(LogPage::decode(&page0[..9]).err(), Some(V1Error::Length));
    let mut b = page0.clone();
    b.push(0);
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::Length));
    // n of 0, of 9, and an n that does not match the length.
    for n in [0, 9] {
        let mut b = page1.clone();
        b[9] = n;
        assert_eq!(LogPage::decode(&b).err(), Some(V1Error::PageEvents));
    }
    let mut b = page1.clone();
    b[9] = 2;
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::Length));
    // The suite.
    let mut b = page0.clone();
    b[0] = 2;
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::Version));
    // A count that does not cover the last event.
    let mut b = page0.clone();
    b[1..9].copy_from_slice(&1_u64.to_be_bytes());
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::PageOrder));
    // Events out of order: the rotation before the inception, or twice.
    let (inception, rotation) = (&page0[10..10 + 7446], &page0[10 + 7446..]);
    for events in [[rotation, inception], [rotation, rotation]] {
        let mut b = page0[..10].to_vec();
        b.extend_from_slice(events[0]);
        b.extend_from_slice(events[1]);
        assert_eq!(LogPage::decode(&b).err(), Some(V1Error::PageOrder));
    }
    // A gap: the inception, then the abandonment at sequence number 2,
    // with a count that covers it.
    let abandonment = v("responder", "abandonment");
    let mut b = page0[..10].to_vec();
    b[1..9].copy_from_slice(&3_u64.to_be_bytes());
    b.extend_from_slice(inception);
    b.extend_from_slice(&abandonment);
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::PageOrder));
    // An event that does not decode.
    let mut b = page0.clone();
    b[10] = 7;
    assert_eq!(LogPage::decode(&b).err(), Some(V1Error::Event));
    // Too long for any page.
    assert_eq!(
        LogPage::decode(&vec![0; MAX_PAGE_LEN + 1]).err(),
        Some(V1Error::Length)
    );
    assert_eq!(MAX_PAGE_LEN, 59578);
    // Building a page checks the same.
    assert_eq!(LogPage::new(2, Vec::new()).err(), Some(V1Error::PageEvents));
    assert_eq!(LogPage::of_log(&[], 0).err(), Some(V1Error::PageEvents));
}

#[test]
fn a_page_holds_at_most_eight_events() {
    // A log of 10 events made here, hedged: the page from 0 holds 8, the
    // page from 5 holds 5, the page from 20 the last event.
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
    for (from, first, n) in [(0, 0, 8), (5, 5, 5), (9, 9, 1), (20, 9, 1)] {
        let page = LogPage::of_log(&log, from).unwrap();
        assert_eq!(
            (page.first_sequence(), page.events().len(), page.count()),
            (first, n, 10)
        );
        assert_eq!(
            LogPage::decode(&page.encode()).unwrap().encode(),
            page.encode()
        );
    }
    assert_eq!(
        LogPage::of_log(&log, 0).unwrap().encode().len(),
        MAX_PAGE_LEN
    );
    assert_eq!(
        LogPage::new(10, log[..9].to_vec()).err(),
        Some(V1Error::PageEvents)
    );
}
