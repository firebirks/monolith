//! The parties of `docs/vectors/protocol-v1.txt` and the handshake of
//! `docs/vectors/handshake-v1.txt`, for the Protocol v1 targets.
//!
//! The vectors were written by the lab and by `clatter`, which share no
//! code with the product. The handshake with fixed randomness exists only
//! in builds made by `cargo fuzz` and in the tests of `monolith-session`.

// Each target uses a part of this file.
#![allow(dead_code)]

use std::sync::LazyLock;

use monolith_identity::v1::{
    CompositeSecretKey, Identity, KeyEvent, KeyLog, KeyState, RecoveryKit, verify_log,
};
use monolith_protocol::v1::{Card, Credential, HeldIdentity};
use monolith_session::v1::{LocalParty, MessageRandomness, TransportSecretKeys};

const PROTOCOL: &str = include_str!("../../docs/vectors/protocol-v1.txt");
const HANDSHAKE: &str = include_str!("../../docs/vectors/handshake-v1.txt");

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

/// A value of `protocol-v1.txt`.
pub fn p(section: &str, key: &str) -> Vec<u8> {
    unhex(value(PROTOCOL, section, key))
}

/// A text value of `protocol-v1.txt`.
pub fn text(section: &str, key: &str) -> &'static str {
    value(PROTOCOL, section, key)
}

/// A value of `handshake-v1.txt`.
pub fn h(key: &str) -> Vec<u8> {
    unhex(value(HANDSHAKE, "Monolith Protocol v1", key))
}

pub fn event(section: &str, key: &str) -> KeyEvent {
    KeyEvent::decode(&p(section, key)).unwrap()
}

pub fn identity(section: &str) -> Identity {
    Identity::from_bytes(p(section, "identity").try_into().unwrap())
}

pub fn card(section: &str) -> Card {
    Card::decode(&p(section, "card")).unwrap()
}

pub fn credential(section: &str) -> Credential {
    Credential::decode(&p(section, "credential")).unwrap()
}

/// The genuine events of the vectors, encoded.
pub static GENUINE_EVENTS: LazyLock<Vec<Vec<u8>>> = LazyLock::new(|| {
    vec![
        p("responder", "inception"),
        p("responder", "rotation"),
        p("responder", "abandonment"),
        p("initiator", "inception"),
    ]
});

/// The responder's log: inception, rotation, abandonment.
pub fn responder_log() -> Vec<KeyEvent> {
    vec![
        event("responder", "inception"),
        event("responder", "rotation"),
        event("responder", "abandonment"),
    ]
}

/// The responder's state at the head of inception and rotation.
pub static RESPONDER_HEAD: LazyLock<KeyState> =
    LazyLock::new(|| verify_log(&responder_log()[..2]).unwrap());

/// The initiator's state after its inception.
pub static INITIATOR_HEAD: LazyLock<KeyState> =
    LazyLock::new(|| KeyState::incept(&event("initiator", "inception")).unwrap());

/// The responder's states after its inception, its rotation and its
/// abandonment.
pub static RESPONDER_STATES: LazyLock<[KeyState; 3]> =
    LazyLock::new(|| [1, 2, 3].map(|events| verify_log(&responder_log()[..events]).unwrap()));

/// A composite key made of two components of the responder's four keys: its
/// authority keys before and after the rotation, and the rotation keys of
/// its two kits. Only four of the sixteen are keys the responder has.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyChoice {
    mldsa: u8,
    ed25519: u8,
}

pub const AUTHORITY0: KeyChoice = KeyChoice::both(0);
pub const AUTHORITY1: KeyChoice = KeyChoice::both(1);
pub const KIT0: KeyChoice = KeyChoice::both(2);
pub const KIT1: KeyChoice = KeyChoice::both(3);

impl KeyChoice {
    const fn both(of: u8) -> Self {
        Self {
            mldsa: of,
            ed25519: of,
        }
    }

    pub const fn new(byte: u8) -> Self {
        Self {
            mldsa: byte % 4,
            ed25519: byte / 4 % 4,
        }
    }

    /// No keys for 0, and for what a byte holds past 16.
    pub const fn optional(byte: u8) -> Option<Self> {
        match byte {
            1..=16 => Some(Self::new(byte - 1)),
            _ => None,
        }
    }

    /// The place in [`KEYS`].
    pub fn index(self) -> usize {
        usize::from(self.mldsa + 4 * self.ed25519)
    }

    /// The Ed25519 component alone.
    pub const fn ed25519(self) -> u8 {
        self.ed25519
    }

    pub const fn shares(self, other: Self) -> bool {
        self.mldsa == other.mldsa || self.ed25519 == other.ed25519
    }
}

/// The kept forms of the responder's four keys.
pub static SEEDS: LazyLock<[[u8; 64]; 4]> = LazyLock::new(|| {
    let kit = |key| {
        let kit = RecoveryKit::from_secret(&p("responder", key).try_into().unwrap()).unwrap();
        *kit.rotation_keys().to_seed()
    };
    [
        p("responder", "authority0_private").try_into().unwrap(),
        p("responder", "authority1_private").try_into().unwrap(),
        kit("kit0_secret"),
        kit("kit1_secret"),
    ]
});

/// The keys of every [`KeyChoice`].
pub static KEYS: LazyLock<Vec<CompositeSecretKey>> = LazyLock::new(|| {
    (0..16)
        .map(|byte| {
            let choice = KeyChoice::new(byte);
            let mut seed = SEEDS[usize::from(choice.mldsa)];
            seed[32..].copy_from_slice(&SEEDS[usize::from(choice.ed25519)][32..]);
            CompositeSecretKey::from_seed(&seed).unwrap()
        })
        .collect()
});

/// A number of 8 bytes and the bytes after it.
pub fn number(data: &[u8]) -> Option<(u64, &[u8])> {
    let (number, rest) = data.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*number), rest))
}

/// The page of `n` events from `first` on, of a log of `count` events,
/// written from the table of section 17.1. The events are the genuine
/// inception and rotation with other sequence numbers: they decode, and
/// their signatures do not verify. `None` if a sequence number passes
/// 2^64 - 1.
pub fn numbered_page(count: u64, first: u64, n: u8) -> Option<Vec<u8>> {
    let mut page = vec![1];
    page.extend_from_slice(&count.to_be_bytes());
    page.push(n);
    for i in 0..u64::from(n) {
        let sequence = first.checked_add(i)?;
        let start = page.len();
        page.extend_from_slice(&GENUINE_EVENTS[usize::from(sequence != 0)]);
        page[start + 33..start + 41].copy_from_slice(&sequence.to_be_bytes());
    }
    Some(page)
}

/// The shape of the page of a log of `count` events at the sequence number
/// `from` (section 17.1): its first sequence number and number of events.
pub fn at_shape(from: u64, count: u64) -> Option<(u64, u64)> {
    match count {
        0 => None,
        _ if from >= count => Some((count - 1, 1)),
        _ => Some((from, (count - from).min(8))),
    }
}

pub fn transport_keys(section: &str) -> TransportSecretKeys {
    let mut seed = p(section, "transport_dh_secret");
    seed.extend(p(section, "transport_kem_seed"));
    TransportSecretKeys::from_seed(&seed.try_into().unwrap()).unwrap()
}

fn local(section: &str, events: Vec<KeyEvent>) -> LocalParty {
    let log = KeyLog::new(&identity(section), events).unwrap();
    let credential = credential(section).verify_under(log.head()).unwrap();
    LocalParty::new(transport_keys(section), credential, log).unwrap()
}

/// The two parties, each as either role.
pub static INITIATOR: LazyLock<LocalParty> =
    LazyLock::new(|| local("initiator", vec![event("initiator", "inception")]));

pub static RESPONDER: LazyLock<LocalParty> =
    LazyLock::new(|| local("responder", responder_log()[..2].to_vec()));

/// What a contact of this party holds about it.
pub fn held(party: &LocalParty) -> HeldIdentity {
    HeldIdentity::of_request(party.log().clone(), party.credential().clone()).unwrap()
}

fn stream<const N: usize>(label: &str) -> [u8; N] {
    use sha2::{Digest, Sha256};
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

/// The randomness of the recorded handshake: the initiator's message 1,
/// the responder's message 2, the `m` of the responder's message 4.
pub fn recorded_randomness() -> (MessageRandomness, MessageRandomness, [u8; 32]) {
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

/// A genuine input with one byte changed: the position as two bytes and
/// the value to XOR. Returns the bytes and whether one was changed.
pub fn damaged(genuine: &[u8], rest: &[u8]) -> Option<(Vec<u8>, bool)> {
    let [high, low, damage, ..] = rest else {
        return None;
    };
    let mut bytes = genuine.to_vec();
    if *damage != 0 {
        let position = usize::from(u16::from_be_bytes([*high, *low])) % bytes.len();
        bytes[position] ^= damage;
    }
    Some((bytes, *damage != 0))
}
