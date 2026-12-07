//! Writes the test vectors of Monolith Protocol v1 for every structure
//! but the handshake (`docs/vectors/protocol-v1.txt`, `docs/PROTOCOL.md`
//! section 20): composite signatures, key events, credentials, cards,
//! recovery kits, log pages and a fetch. The handshake vectors are written
//! by `clatter` from these (`xcheck/`), and `tests/protocol_vectors.rs`
//! checks both files.
//!
//! Every input is drawn from a stream named by a label: SHA-256 of the
//! label and a 64-bit big-endian counter, block after block. The transport
//! keys use the labels of `xcheck/`, so that the credentials state the keys
//! `clatter` runs the handshake with. ML-DSA-65 signs with the
//! deterministic variant of FIPS 204 (`rnd` all zero), so that every
//! signature reproduces; the protocol signs hedged, and verification does
//! not depend on `rnd`.
//!
//! Run: `cargo run --release --bin vectors > ../../docs/vectors/protocol-v1.txt`

use pq_lab::card::text_form;
use pq_lab::hybrid::{
    Authority, AuthorityPublic, Card, Credential, EventKind, KeyEvent, LogPage, RecoveryKit,
    answer_fetch_with, composite_message, fetch_request_with, no_keys, transport_commitment,
};
use pq_lab::prims::{DhKeypair, KemAlg, KemKeypair, SigAlg, SigKeypair};
use sha2::{Digest, Sha256};

/// The streams of the vectors.
fn stream(label: &str, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut counter: u64 = 0;
    while out.len() < n {
        let block = Sha256::new()
            .chain_update(label.as_bytes())
            .chain_update(counter.to_be_bytes())
            .finalize();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(n);
    out
}

fn arr<const N: usize>(label: &str) -> [u8; N] {
    stream(label, N).try_into().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn line(key: &str, bytes: &[u8]) {
    println!("{key}={}", hex(bytes));
}

const CTX_EVENT: &[u8] = b"key-event";
const CTX_CREDENTIAL: &[u8] = b"credential";

/// An event that states `keys` (None: an abandonment), reveals
/// `rotation` (None: the inception) and commits to `next` (None: to
/// nothing), signed by `signer`.
#[allow(clippy::too_many_arguments)]
fn event(
    kind: EventKind,
    identity: [u8; 32],
    sn: u64,
    prev: [u8; 32],
    keys: Option<&AuthorityPublic>,
    rotation: Option<&AuthorityPublic>,
    next: Option<&AuthorityPublic>,
    signer: &Authority,
) -> KeyEvent {
    let mut ev = KeyEvent {
        kind,
        identity,
        sn,
        prev,
        keys: keys.cloned().unwrap_or_else(no_keys),
        rotation: rotation.cloned().unwrap_or_else(no_keys),
        next: next.map_or([0; 32], AuthorityPublic::commitment),
        sig: Vec::new(),
    };
    ev.sig = signer.sign_deterministic(CTX_EVENT, &ev.signed_bytes());
    ev
}

/// The log and the current credential of one party.
struct Party {
    log: Vec<KeyEvent>,
    credential: Credential,
}

fn credential(
    identity: [u8; 32],
    state: [u8; 32],
    epoch: u64,
    who: &str,
    signer: &Authority,
) -> Credential {
    let dh = DhKeypair::from_secret(arr(&format!("{who} static dh")));
    let kem = KemKeypair::from_seed(KemAlg::MlKem1024, arr(&format!("{who} static kem")));
    let onion = SigKeypair::from_seed(SigAlg::Ed25519, arr(&format!("vector {who} onion")));
    let mut c = Credential {
        identity,
        state,
        epoch,
        dh: dh.public,
        kem: kem.public.clone(),
        endpoint: onion.public.clone().try_into().unwrap(),
        sig: Vec::new(),
    };
    c.sig = signer.sign_deterministic(CTX_CREDENTIAL, &c.signed_bytes());
    c
}

fn main() {
    println!("# Test vectors of Monolith Protocol v1 (docs/PROTOCOL.md section 20),");
    println!("# written by research/pq-lab/src/bin/vectors.rs. Inputs are drawn from");
    println!("# the stream of a label: SHA-256(label || u64 counter), block after");
    println!("# block. ML-DSA-65 signs with rnd all zero (the deterministic variant");
    println!("# of FIPS 204); the protocol signs hedged. Values are hex, except the");
    println!("# keys that end in _text.");
    println!();

    // ------------------------------------------------------------ responder
    // The authority keys A_0 and A_1, and the rotation keys R_0 and R_1 of
    // kits 0 and 1. The inception states A_0 and commits to R_0; the
    // rotation reveals R_0, which signs it, states A_1 and commits to R_1;
    // the abandonment reveals R_1, which signs it.
    let r_a0 = arr::<64>("vector responder authority 0");
    let r_a1 = arr::<64>("vector responder authority 1");
    let r_k0 = arr::<32>("vector responder kit 0");
    let r_k1 = arr::<32>("vector responder kit 1");
    let a0 = Authority::from_private(&r_a0);
    let a1 = Authority::from_private(&r_a1);
    let kit0_keys = RecoveryKit::new([0; 32], 0, [0; 32], r_k0).authority();
    let kit1_keys = RecoveryKit::new([0; 32], 0, [0; 32], r_k1).authority();

    let r_inception = event(
        EventKind::Inception,
        [0; 32],
        0,
        [0; 32],
        Some(&a0.public()),
        None,
        Some(&kit0_keys.public()),
        &a0,
    );
    let r_id = r_inception.digest();
    let r_rotation = event(
        EventKind::Rotation,
        r_id,
        1,
        r_id,
        Some(&a1.public()),
        Some(&kit0_keys.public()),
        Some(&kit1_keys.public()),
        &kit0_keys,
    );
    let r_abandonment = event(
        EventKind::Rotation,
        r_id,
        2,
        r_rotation.digest(),
        None,
        Some(&kit1_keys.public()),
        None,
        &kit1_keys,
    );
    let r = Party {
        log: vec![r_inception.clone(), r_rotation.clone()],
        credential: credential(r_id, r_rotation.digest(), 1, "responder", &a1),
    };
    let r_capability = arr::<16>("vector responder capability");
    let r_card = Card::of(&r.credential, None);
    let r_card_cap = Card::of(&r.credential, Some(r_capability));
    let r_kit0 = RecoveryKit::new(r_id, 0, r_id, r_k0);
    let r_kit1 = RecoveryKit::new(r_id, 1, r_rotation.digest(), r_k1);

    println!("[responder]");
    line("authority0_private", &r_a0);
    line("authority0_public", &a0.public().encode());
    line("authority1_private", &r_a1);
    line("authority1_public", &a1.public().encode());
    line("kit0_secret", &r_k0);
    line("kit0_public", &kit0_keys.public().encode());
    line("kit1_secret", &r_k1);
    line("kit1_public", &kit1_keys.public().encode());
    line("inception_signed", &r_inception.signed_bytes());
    line(
        "inception_composite_message",
        &composite_message(CTX_EVENT, &r_inception.signed_bytes()),
    );
    line("inception", &r_inception.encode());
    line("identity", &r_id);
    line("next_commitment0", &kit0_keys.public().commitment());
    line("rotation_signed", &r_rotation.signed_bytes());
    line("rotation", &r_rotation.encode());
    line("rotation_digest", &r_rotation.digest());
    line("abandonment", &r_abandonment.encode());
    line("transport_dh_secret", &arr::<32>("responder static dh"));
    line("transport_kem_seed", &arr::<64>("responder static kem"));
    line("onion_seed", &arr::<32>("vector responder onion"));
    line(
        "transport_commitment",
        &transport_commitment(&r.credential.dh, &r.credential.kem),
    );
    line("credential_signed", &r.credential.signed_bytes());
    line("credential", &r.credential.encode());
    line("card", &r_card.encode());
    println!("card_text={}", text_form(&r_card.encode()));
    line("capability", &r_capability);
    line("card_capability", &r_card_cap.encode());
    println!("card_capability_text={}", text_form(&r_card_cap.encode()));
    line("kit0", &r_kit0.encode());
    println!("kit0_text={}", r_kit0.text());
    line("kit1", &r_kit1.encode());
    println!("kit1_text={}", r_kit1.text());
    line("page0", &LogPage::of(&r.log, 0).encode());
    line("page1", &LogPage::of(&r.log, 1).encode());
    println!();

    // ------------------------------------------------------------ initiator
    let i_a0 = arr::<64>("vector initiator authority 0");
    let i_k0 = arr::<32>("vector initiator kit 0");
    let ia0 = Authority::from_private(&i_a0);
    let ikit0_keys = RecoveryKit::new([0; 32], 0, [0; 32], i_k0).authority();
    let i_inception = event(
        EventKind::Inception,
        [0; 32],
        0,
        [0; 32],
        Some(&ia0.public()),
        None,
        Some(&ikit0_keys.public()),
        &ia0,
    );
    let i_id = i_inception.digest();
    let i = Party {
        log: vec![i_inception.clone()],
        credential: credential(i_id, i_id, 1, "initiator", &ia0),
    };
    let i_card = Card::of(&i.credential, None);
    println!("[initiator]");
    line("authority0_private", &i_a0);
    line("authority0_public", &ia0.public().encode());
    line("kit0_secret", &i_k0);
    line("inception", &i_inception.encode());
    line("identity", &i_id);
    line("transport_dh_secret", &arr::<32>("initiator static dh"));
    line("transport_kem_seed", &arr::<64>("initiator static kem"));
    line("onion_seed", &arr::<32>("vector initiator onion"));
    line("credential", &i.credential.encode());
    line("card", &i_card.encode());
    println!("card_text={}", text_form(&i_card.encode()));
    line("page0", &LogPage::of(&i.log, 0).encode());
    line(
        "message3_payload",
        &[i_card.encode(), i.credential.encode()].concat(),
    );
    println!();

    // ------------------------------------------------------------ fetch
    let nonce = arr::<16>("vector fetch nonce");
    let salt = arr::<16>("vector fetch salt");
    let request = fetch_request_with(&r_card, 0, nonce);
    let sealed = answer_fetch_with(&request, &[&r.credential], &r.log, &r.credential, salt)
        .expect("the request is the card's");
    let mut answer = u32::try_from(sealed.len()).unwrap().to_be_bytes().to_vec();
    answer.extend_from_slice(&sealed);
    println!("[fetch]");
    line("nonce", &nonce);
    line("from", &0u64.to_be_bytes());
    line("request", &request);
    line("salt", &salt);
    line("answer", &answer);
    println!();
}
