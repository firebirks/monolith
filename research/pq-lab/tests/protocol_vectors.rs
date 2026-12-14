//! The test vectors of Monolith Protocol v1 (`docs/vectors/`,
//! `docs/PROTOCOL.md` section 20), checked three ways: every structure
//! decodes, encodes back to the same bytes and verifies as the
//! specification says; every value the writer derived is derived again
//! from its inputs here; and the handshake that `clatter` wrote is
//! replayed byte for byte with the lab engine, with the card and credential
//! of message 3 and the initiator's page then verified. The specification
//! names the SHA-256 of each file, so that the files cannot change without
//! it.

use std::collections::HashMap;

use pq_lab::card::text_form;
use pq_lab::hybrid::{
    Authority, AuthorityPublic, CARD_LEN, CREDENTIAL_LEN, Card, Credential, EVENT_LEN,
    FETCH_REQUEST_LEN, KIT_LEN, KIT_TEXT_LEN, KeyEvent, KeyState, Known, LogPage, RecoveryKit,
    answer_fetch_with, composite_message, composite_verify, fetch_request_with, open_fetch,
    read_message3, transport_commitment, verify_log,
};
use pq_lab::noise::{Handshake, Keys, Protocol, Role};
use pq_lab::patterns::MONOLITH_HYBRID_XK;
use pq_lab::prims::{DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};
use sha2::{Digest, Sha256};

const PROTOCOL: &str = include_str!("../../../docs/vectors/protocol-v1.txt");
const HANDSHAKE: &str = include_str!("../../../docs/vectors/handshake-v1.txt");
const SPECIFICATION: &str = include_str!("../../../docs/PROTOCOL.md");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The section `[name]` of a vector file: hex values, and the text of the
/// keys that end in `_text`.
fn section(file: &str, name: &str) -> HashMap<String, String> {
    let start = file.find(&format!("[{name}]")).expect(name);
    file[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once('=').unwrap();
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

struct V(HashMap<String, String>);

impl V {
    fn of(file: &str, name: &str) -> Self {
        Self(section(file, name))
    }
    fn b(&self, key: &str) -> Vec<u8> {
        unhex(&self.0[key])
    }
    fn a<const N: usize>(&self, key: &str) -> [u8; N] {
        self.b(key).try_into().unwrap()
    }
    fn t(&self, key: &str) -> &str {
        &self.0[key]
    }
}

fn stream<const N: usize>(label: &str) -> [u8; N] {
    let mut out = Vec::new();
    let mut counter: u64 = 0;
    while out.len() < N {
        let block = Sha256::new()
            .chain_update(label.as_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(N);
    out.try_into().unwrap()
}

fn event(v: &V, key: &str) -> KeyEvent {
    let bytes = v.b(key);
    assert_eq!(bytes.len(), EVENT_LEN);
    let ev = KeyEvent::decode(&bytes).unwrap();
    assert_eq!(ev.encode(), bytes, "{key} has one encoding");
    ev
}

fn kit_keys(secret: [u8; 32]) -> Authority {
    RecoveryKit::new([0; 32], 0, [0; 32], secret).authority()
}

#[test]
fn the_inputs_are_the_streams_of_their_labels() {
    let r = V::of(PROTOCOL, "responder");
    let i = V::of(PROTOCOL, "initiator");
    let f = V::of(PROTOCOL, "fetch");
    assert_eq!(
        r.a::<64>("authority0_private"),
        stream::<64>("vector responder authority 0")
    );
    assert_eq!(
        r.a::<32>("kit0_secret"),
        stream::<32>("vector responder kit 0")
    );
    assert_eq!(
        r.a::<32>("kit1_secret"),
        stream::<32>("vector responder kit 1")
    );
    assert_eq!(
        r.a::<32>("transport_dh_secret"),
        stream::<32>("responder static dh")
    );
    assert_eq!(
        r.a::<64>("transport_kem_seed"),
        stream::<64>("responder static kem")
    );
    assert_eq!(
        r.a::<32>("onion_seed"),
        stream::<32>("vector responder onion")
    );
    assert_eq!(
        r.a::<16>("capability"),
        stream::<16>("vector responder capability")
    );
    assert_eq!(
        i.a::<64>("authority0_private"),
        stream::<64>("vector initiator authority 0")
    );
    assert_eq!(
        i.a::<32>("kit0_secret"),
        stream::<32>("vector initiator kit 0")
    );
    assert_eq!(
        i.a::<32>("transport_dh_secret"),
        stream::<32>("initiator static dh")
    );
    assert_eq!(
        i.a::<64>("transport_kem_seed"),
        stream::<64>("initiator static kem")
    );
    assert_eq!(
        i.a::<32>("onion_seed"),
        stream::<32>("vector initiator onion")
    );
    assert_eq!(f.a::<16>("nonce"), stream::<16>("vector fetch nonce"));
    assert_eq!(f.a::<16>("salt"), stream::<16>("vector fetch salt"));
}

#[test]
fn the_composite_keys_and_signatures_reproduce() {
    let r = V::of(PROTOCOL, "responder");
    let a0 = Authority::from_private(&r.a("authority0_private"));
    let a1 = Authority::from_private(&r.a("authority1_private"));
    let k0 = kit_keys(r.a("kit0_secret"));
    let k1 = kit_keys(r.a("kit1_secret"));
    assert_eq!(a0.public().encode(), r.b("authority0_public"));
    assert_eq!(a1.public().encode(), r.b("authority1_public"));
    assert_eq!(k0.public().encode(), r.b("kit0_public"));
    assert_eq!(k1.public().encode(), r.b("kit1_public"));
    for (key, keys) in [
        ("authority0_public", &a0),
        ("authority1_public", &a1),
        ("kit0_public", &k0),
    ] {
        assert_eq!(AuthorityPublic::decode(&r.b(key)).unwrap(), keys.public());
    }

    let inception = event(&r, "inception");
    assert_eq!(inception.signed_bytes(), r.b("inception_signed"));
    assert_eq!(
        composite_message(b"key-event", &inception.signed_bytes()),
        r.b("inception_composite_message")
    );
    // ML-DSA-65 with rnd all zero and Ed25519 are deterministic: the
    // signature of the vector is the one these keys make.
    assert_eq!(
        a0.sign_deterministic(b"key-event", &inception.signed_bytes()),
        inception.sig
    );
    assert!(composite_verify(
        &a0.public(),
        b"key-event",
        &inception.signed_bytes(),
        &inception.sig
    ));
    // A hedged signature of the same message verifies as well.
    let hedged = a0.sign(b"key-event", &inception.signed_bytes());
    assert!(composite_verify(
        &a0.public(),
        b"key-event",
        &inception.signed_bytes(),
        &hedged
    ));
    // Under another context, or with one component changed, it does not.
    assert!(!composite_verify(
        &a0.public(),
        b"credential",
        &inception.signed_bytes(),
        &inception.sig
    ));
    for at in [0, 3308, 3309, 3372] {
        let mut bad = inception.sig.clone();
        bad[at] ^= 1;
        assert!(!composite_verify(
            &a0.public(),
            b"key-event",
            &inception.signed_bytes(),
            &bad
        ));
    }
}

#[test]
fn the_events_form_a_valid_log_that_the_kits_rotate_and_abandon() {
    let r = V::of(PROTOCOL, "responder");
    let inception = event(&r, "inception");
    let rotation = event(&r, "rotation");
    let abandonment = event(&r, "abandonment");
    let k0 = kit_keys(r.a("kit0_secret"));
    let k1 = kit_keys(r.a("kit1_secret"));

    let s0 = KeyState::incept(&inception).unwrap();
    assert_eq!(s0.identity.to_vec(), r.b("identity"));
    assert_eq!(inception.digest().to_vec(), r.b("identity"));
    assert_eq!(inception.next, k0.public().commitment());
    assert_eq!(inception.next.to_vec(), r.b("next_commitment0"));
    assert!(inception.rotation.is_none());
    // The rotation reveals the rotation keys of kit 0, which sign it,
    // states the authority keys A_1 and commits to kit 1.
    let a1 = Authority::from_private(&r.a("authority1_private"));
    let s1 = s0.apply(&rotation).unwrap();
    assert_eq!(s1.head.to_vec(), r.b("rotation_digest"));
    assert_eq!(rotation.signed_bytes(), r.b("rotation_signed"));
    assert_eq!(rotation.rotation, k0.public());
    assert_eq!(rotation.keys, a1.public());
    assert_eq!(s1.keys, a1.public());
    assert_eq!(rotation.next, k1.public().commitment());
    assert_eq!(
        k0.sign_deterministic(b"key-event", &rotation.signed_bytes()),
        rotation.sig
    );
    // The abandonment reveals the rotation keys of kit 1, which sign it,
    // and states no authority keys and no commitment.
    let s2 = s1.apply(&abandonment).unwrap();
    assert!(s2.abandoned());
    assert_eq!(abandonment.rotation, k1.public());
    assert!(abandonment.keys.is_none());
    assert_eq!(
        k1.sign_deterministic(b"key-event", &abandonment.signed_bytes()),
        abandonment.sig
    );
    assert_eq!(
        verify_log(&[inception.clone(), rotation.clone()]).unwrap(),
        s1
    );
    // The rotation does not follow the inception's keys, nor the
    // abandonment the inception.
    assert!(s0.apply(&abandonment).is_err());

    let i = V::of(PROTOCOL, "initiator");
    let ia = Authority::from_private(&i.a("authority0_private"));
    let i_inception = event(&i, "inception");
    assert_eq!(i_inception.keys, ia.public());
    assert!(i_inception.rotation.is_none());
    assert_eq!(
        i_inception.next,
        kit_keys(i.a("kit0_secret")).public().commitment()
    );
    assert_eq!(
        KeyState::incept(&i_inception).unwrap().identity.to_vec(),
        i.b("identity")
    );
    // An inception that commits to nothing, signed by its own authority
    // keys, is refused: an identity is not born abandoned (ADR 0020).
    let mut born_abandoned = i_inception.clone();
    born_abandoned.next = [0; 32];
    born_abandoned.sign_with(&ia);
    assert!(KeyState::incept(&born_abandoned).is_err());
}

#[test]
fn the_credentials_and_cards_verify_with_their_logs() {
    for (name, signer_key, state_key, epoch) in [
        ("responder", "authority1", "rotation_digest", 1),
        ("initiator", "authority0", "identity", 1),
    ] {
        let v = V::of(PROTOCOL, name);
        let bytes = v.b("credential");
        assert_eq!(bytes.len(), CREDENTIAL_LEN);
        let c = Credential::decode(&bytes).unwrap();
        assert_eq!(c.encode(), bytes);
        assert_eq!(c.identity.to_vec(), v.b("identity"));
        assert_eq!(c.state.to_vec(), v.b(state_key));
        assert_eq!(c.epoch, epoch);
        assert_eq!(
            c.dh,
            DhKeypair::from_secret(v.a("transport_dh_secret")).public
        );
        assert_eq!(
            c.kem,
            KemKeypair::from_seed(KemAlg::MlKem1024, v.a("transport_kem_seed")).public
        );
        assert_eq!(
            c.endpoint.to_vec(),
            SigKeypair::from_seed(SigAlg::Ed25519, v.a("onion_seed")).public
        );
        // Credentials are signed by the authority keys of their state,
        // never by the rotation keys of a kit.
        let signer = Authority::from_private(&v.a(&format!("{signer_key}_private")));
        assert_eq!(
            signer.sign_deterministic(b"credential", &c.signed_bytes()),
            c.sig
        );
        let kit0 = kit_keys(v.a("kit0_secret")).public();
        assert!(!composite_verify(
            &kit0,
            b"credential",
            &c.signed_bytes(),
            &c.sig
        ));
        if name == "responder" {
            assert_eq!(c.signed_bytes(), v.b("credential_signed"));
            assert_eq!(
                transport_commitment(&c.dh, &c.kem).to_vec(),
                v.b("transport_commitment")
            );
        }

        let card_bytes = v.b("card");
        assert_eq!(card_bytes.len(), CARD_LEN[0]);
        let card = Card::decode(&card_bytes).unwrap();
        assert_eq!(card, Card::of(&c, None));
        assert_eq!(card.encode(), card_bytes);
        assert_eq!(text_form(&card_bytes), v.t("card_text"));
        assert_eq!(v.t("card_text").len(), 242);

        let page = LogPage::decode(&v.b("page0")).unwrap();
        let known = Known::first(&page, &card.identity).unwrap();
        known.verify_against(&card, &c).unwrap();
    }

    let r = V::of(PROTOCOL, "responder");
    let c = Credential::decode(&r.b("credential")).unwrap();
    let with = Card::decode(&r.b("card_capability")).unwrap();
    assert_eq!(r.b("card_capability").len(), CARD_LEN[1]);
    assert_eq!(with, Card::of(&c, Some(r.a("capability"))));
    assert_eq!(
        text_form(&r.b("card_capability")),
        r.t("card_capability_text")
    );
    assert_eq!(r.t("card_capability_text").len(), 268);
    // A changed byte fails the check bytes.
    let mut typo = r.b("card");
    typo[50] ^= 1;
    assert!(Card::decode(&typo).is_err());
}

#[test]
fn the_kits_name_their_events_and_give_the_committed_keys() {
    let r = V::of(PROTOCOL, "responder");
    let identity = r.a::<32>("identity");
    for (key, sn, event_key, secret_key, public_key) in [
        ("kit0", 0, "identity", "kit0_secret", "kit0_public"),
        ("kit1", 1, "rotation_digest", "kit1_secret", "kit1_public"),
    ] {
        let bytes = r.b(key);
        assert_eq!(bytes.len(), KIT_LEN);
        let kit = RecoveryKit::decode(&bytes).unwrap();
        assert_eq!(kit.identity, identity);
        assert_eq!(kit.sn, sn);
        assert_eq!(kit.event, r.a::<32>(event_key));
        assert_eq!(kit.encode(), bytes);
        assert_eq!(
            kit,
            RecoveryKit::new(identity, sn, r.a(event_key), r.a(secret_key))
        );
        assert_eq!(kit.authority().public().encode(), r.b(public_key));
        let typed = r.t(&format!("{key}_text"));
        assert_eq!(typed.len(), KIT_TEXT_LEN);
        assert_eq!(kit.text(), typed);
        let read = RecoveryKit::from_text(identity, sn, r.a(event_key), typed).unwrap();
        assert_eq!(read, kit);
        // The check bytes bind it to the identity.
        assert!(RecoveryKit::from_text([1; 32], sn, r.a(event_key), typed).is_err());
    }
}

#[test]
fn the_pages_hold_the_logs() {
    let r = V::of(PROTOCOL, "responder");
    let log = vec![event(&r, "inception"), event(&r, "rotation")];
    for (key, from, n) in [("page0", 0, 2), ("page1", 1, 1)] {
        let bytes = r.b(key);
        assert_eq!(bytes.len(), 10 + 7446 * n);
        let page = LogPage::decode(&bytes).unwrap();
        assert_eq!(page.count, 2);
        assert_eq!(page.from(), from);
        assert_eq!(page.encode(), bytes);
        assert_eq!(LogPage::of(&log, from), page);
    }
}

#[test]
fn the_fetch_request_and_answer_reproduce_and_open() {
    let r = V::of(PROTOCOL, "responder");
    let f = V::of(PROTOCOL, "fetch");
    let card = Card::decode(&r.b("card")).unwrap();
    let c = Credential::decode(&r.b("credential")).unwrap();
    let log = vec![event(&r, "inception"), event(&r, "rotation")];

    let request = fetch_request_with(&card, 0, f.a("nonce"));
    assert_eq!(request.len(), FETCH_REQUEST_LEN);
    assert_eq!(request, f.b("request"));
    assert_eq!(request[16..24], f.b("from"));

    let answer = f.b("answer");
    let length = u32::from_be_bytes(answer[..4].try_into().unwrap()) as usize;
    assert_eq!(length, answer.len() - 4);
    assert_eq!(length, 5121 + 7446 * 2);
    let sealed = &answer[4..];
    assert_eq!(sealed[..16], f.b("salt"));
    assert_eq!(
        answer_fetch_with(&request, &[&c], &log, &c, f.a("salt")).unwrap(),
        sealed
    );
    let (page, got) = open_fetch(&card, &request, sealed).unwrap();
    assert_eq!(page.encode(), r.b("page0"));
    assert_eq!(got, c);
}

#[test]
fn the_handshake_of_clatter_replays_with_the_lab_engine() {
    let r = V::of(PROTOCOL, "responder");
    let i = V::of(PROTOCOL, "initiator");
    let h = V::of(HANDSHAKE, "Monolith Protocol v1");

    let mut prologue = b"MONOLITH-V1-SESSION".to_vec();
    prologue.push(1);
    prologue.extend_from_slice(&r.b("identity"));
    assert_eq!(prologue, h.b("prologue"));
    assert_eq!(prologue.len(), 52);

    let protocol = Protocol {
        pattern: MONOLITH_HYBRID_XK,
        kem: Some(KemAlg::MlKem1024),
    };
    assert_eq!(
        protocol.name(),
        "Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256"
    );
    let dh = |s: [u8; 32]| DhKeypair::from_secret(s);
    let kem = |s: [u8; 64]| KemKeypair::from_seed(KemAlg::MlKem1024, s);
    let rs = dh(r.a("transport_dh_secret"));
    let rsk = kem(r.a("transport_kem_seed"));
    // The keys of the handshake are those of the credential the initiator
    // dials.
    let r_credential = Credential::decode(&r.b("credential")).unwrap();
    assert_eq!(rs.public, r_credential.dh);
    assert_eq!(rsk.public, r_credential.kem);

    let mut ini = Handshake::new(
        Role::Initiator,
        protocol.clone(),
        &prologue,
        Keys {
            s: Some(dh(i.a("transport_dh_secret"))),
            spq: Some(kem(i.a("transport_kem_seed"))),
            rs: Some(rs.public),
            rspq: Some(rsk.public.clone()),
            psk: None,
        },
    )
    .unwrap();
    ini.fixed_e = vec![dh(stream("initiator ephemeral dh"))];
    ini.fixed_e1 = vec![kem(stream("initiator ephemeral kem"))];
    let mut res = Handshake::new(
        Role::Responder,
        protocol,
        &prologue,
        Keys {
            s: Some(rs),
            spq: Some(rsk),
            rs: None,
            rspq: None,
            psk: None,
        },
    )
    .unwrap();
    res.fixed_e = vec![dh(stream("responder ephemeral dh"))];
    res.fixed_e1 = vec![kem(stream("responder ephemeral kem"))];
    let randomness: [u8; 64] = stream("pq-lab handshake randomness");
    let m = vec![
        randomness[..32].try_into().unwrap(),
        randomness[32..].try_into().unwrap(),
    ];
    ini.fixed_m = m.clone();
    res.fixed_m = m;

    let payload = i.b("message3_payload");
    let mut received = Vec::new();
    for (index, size) in [3184, 3184, 6872, 1600].into_iter().enumerate() {
        let body = if index == 2 {
            payload.clone()
        } else {
            Vec::new()
        };
        let (from, to) = if index % 2 == 0 {
            (&mut ini, &mut res)
        } else {
            (&mut res, &mut ini)
        };
        let ours = from.write(&body).unwrap();
        assert_eq!(ours.len(), size);
        assert_eq!(hex(&ours), h.t(&format!("message{}", index + 1)));
        received.push(to.read(&ours).unwrap());
    }
    assert_eq!(received[2], payload);
    assert_eq!(ini.handshake_hash().to_vec(), h.b("handshake_hash"));
    let got_dh = res.remote_static().unwrap();
    let got_kem = res.remote_static_pq().unwrap().to_vec();

    // The initiator's first frame is its page; the responder's a
    // ContactAccept. Both are frames of section 5: u16 length, then the
    // padded plaintext sealed.
    let frame = |t: &mut pq_lab::noise::CipherState, kind: u16, body: &[u8]| {
        let mut plain = kind.to_be_bytes().to_vec();
        plain.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
        plain.extend_from_slice(body);
        plain.resize(plain.len().div_ceil(1024) * 1024, 0);
        let sealed = t.encrypt_with_ad(&[], &plain);
        let mut out = u16::try_from(sealed.len()).unwrap().to_be_bytes().to_vec();
        out.extend(sealed);
        out
    };
    let mut ti = ini.into_transport().unwrap();
    let mut tr = res.into_transport().unwrap();
    let first_i = frame(&mut ti.send, 0x0033, &i.b("page0"));
    let first_r = frame(&mut tr.send, 0x0011, b"");
    assert_eq!(first_i, h.b("first_frame_of_initiator"));
    assert_eq!(first_r, h.b("first_frame_of_responder"));
    assert_eq!(first_i.len(), 2 + 8208);
    assert_eq!(first_r.len(), 2 + 1040);

    // What the responder then does with message 3 and the page: the card
    // and credential agree with the keys Noise received, and verify with
    // the initiator's log.
    let (card, credential) = read_message3(&received[2]).unwrap();
    assert_eq!(credential.dh, got_dh);
    assert_eq!(credential.kem, got_kem);
    let page = LogPage::decode(
        &tr.recv.decrypt_with_ad(&[], &first_i[2..]).unwrap()[4..][..10 + EVENT_LEN],
    )
    .unwrap();
    let known = Known::first(&page, &card.identity).unwrap();
    known.verify_against(&card, &credential).unwrap();
}

#[test]
fn the_specification_names_the_vector_files() {
    let spec: String = SPECIFICATION
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for (name, file) in [
        ("protocol-v1.txt", PROTOCOL),
        ("handshake-v1.txt", HANDSHAKE),
    ] {
        let digest = hex(&Sha256::digest(file.as_bytes()));
        assert!(
            spec.contains(&digest),
            "{name}: {digest} is not in PROTOCOL.md"
        );
    }
    let h = V::of(HANDSHAKE, "Monolith Protocol v1");
    for key in ["handshake_hash", "prologue"] {
        assert!(spec.contains(h.t(key)), "{key} is not in PROTOCOL.md");
    }
    let r = V::of(PROTOCOL, "responder");
    for key in ["identity", "transport_commitment", "rotation_digest"] {
        assert!(spec.contains(r.t(key)), "{key} is not in PROTOCOL.md");
    }
    assert!(spec.contains(r.t("card_text")));
}
