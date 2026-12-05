//! The lab's Noise engine against `snow` 0.10.0, the library of the product,
//! on the pattern both implement. Same keys, same prologue, same payloads:
//! the same bytes and the same handshake hash.

use pq_lab::noise::{Handshake, Keys, Protocol, Role};
use pq_lab::patterns::XK;
use pq_lab::prims::DhKeypair;

const NAME: &str = "Noise_XK_25519_ChaChaPoly_SHA256";

#[test]
fn xk_is_byte_for_byte_the_xk_of_snow() {
    let (i_s, r_s, i_e, r_e) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]);
    let r_pub = DhKeypair::from_secret(r_s).public;
    let prologue = b"MONOLITH-SESSION-V1 and a responder key";
    let payloads: [&[u8]; 3] = [b"", b"", b"a card of the initiator"];

    let params: snow::params::NoiseParams = NAME.parse().unwrap();
    let mut si = snow::Builder::new(params.clone())
        .local_private_key(&i_s)
        .unwrap()
        .remote_public_key(&r_pub)
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&i_e)
        .build_initiator()
        .unwrap();
    let mut sr = snow::Builder::new(params)
        .local_private_key(&r_s)
        .unwrap()
        .prologue(prologue)
        .unwrap()
        .fixed_ephemeral_key_for_testing_only(&r_e)
        .build_responder()
        .unwrap();

    let protocol = Protocol {
        pattern: XK,
        kem: None,
    };
    assert_eq!(protocol.name(), NAME);
    let mut li = Handshake::new(
        Role::Initiator,
        protocol.clone(),
        prologue,
        Keys {
            s: Some(DhKeypair::from_secret(i_s)),
            rs: Some(r_pub),
            ..Keys::default()
        },
    )
    .unwrap();
    li.fixed_e = vec![DhKeypair::from_secret(i_e)];
    let mut lr = Handshake::new(
        Role::Responder,
        protocol,
        prologue,
        Keys {
            s: Some(DhKeypair::from_secret(r_s)),
            ..Keys::default()
        },
    )
    .unwrap();
    lr.fixed_e = vec![DhKeypair::from_secret(r_e)];

    let mut buf = [0u8; 1024];
    let mut out = [0u8; 1024];
    let mut lengths = Vec::new();
    for (index, payload) in payloads.iter().enumerate() {
        let (snow_msg, lab_msg) = if index % 2 == 0 {
            let n = si.write_message(payload, &mut buf).unwrap();
            let lab = li.write(payload).unwrap();
            sr.read_message(&buf[..n], &mut out).unwrap();
            assert_eq!(lr.read(&lab).unwrap(), *payload);
            (buf[..n].to_vec(), lab)
        } else {
            let n = sr.write_message(payload, &mut buf).unwrap();
            let lab = lr.write(payload).unwrap();
            si.read_message(&buf[..n], &mut out).unwrap();
            assert_eq!(li.read(&lab).unwrap(), *payload);
            (buf[..n].to_vec(), lab)
        };
        assert_eq!(snow_msg, lab_msg, "message {}", index + 1);
        lengths.push(lab_msg.len());
    }
    assert_eq!(lengths, [48, 48, 64 + payloads[2].len()]);
    assert_eq!(si.get_handshake_hash(), lr.handshake_hash());
    assert_eq!(si.get_handshake_hash(), li.handshake_hash());
}
