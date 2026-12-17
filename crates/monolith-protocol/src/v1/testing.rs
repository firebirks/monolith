//! Identities with their logs and credentials, for the tests of this
//! module. Every key is made from a small number, and what was signed once
//! is kept for the tests that follow: signing is slow without optimization.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{LazyLock, Mutex, PoisonError};

use monolith_identity::v1::{
    CompositeSecretKey, KeyEvent, KeyLog, MlKemPublicKey, RecoveryKit, TransportKeys,
};
use monolith_identity::{EndpointEpoch, OnionServiceKey, TransportPublicKey};

use super::{Card, Credential, VerifiedCredential};
use crate::card::InvitationCapability;

/// The events an identity signed: the first `shared` are those of Alice,
/// the others its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct History {
    branch: u8,
    shared: u8,
}

/// The contact in most tests.
pub const ALICE: History = History {
    branch: 1,
    shared: 0,
};
/// Alice's identity with a second history from the event 1 on.
pub const ALICE_FORKED: History = History {
    branch: 2,
    shared: 1,
};
/// Another identity.
pub const MALLORY: History = History {
    branch: 3,
    shared: 0,
};
/// And another.
pub const BOB: History = History {
    branch: 4,
    shared: 0,
};

impl History {
    /// The seed of the keys of the state at `n`: both halves of the seed of
    /// a composite key depend on it.
    fn seed<const LEN: usize>(self, n: u8) -> [u8; LEN] {
        let branch = if n < self.shared {
            ALICE.branch
        } else {
            self.branch
        };
        let mut seed = [branch; LEN];
        for half in seed.chunks_mut(32) {
            half[0] = n;
        }
        seed
    }

    fn authority(self, n: u8) -> CompositeSecretKey {
        CompositeSecretKey::from_seed(&self.seed(n)).unwrap()
    }

    /// The kit that rotates from the state at `n`.
    fn kit(self, n: u8) -> RecoveryKit {
        RecoveryKit::from_secret(&self.seed(n)).unwrap()
    }

    /// The first `count` events.
    pub fn log(self, count: u8) -> KeyLog {
        static MADE: Cache<(History, u8), KeyLog> = Cache::new();
        MADE.get((self, count), || {
            if count == 1 {
                let event = KeyEvent::inception(&self.authority(0), &self.kit(0)).unwrap();
                return KeyLog::of_inception(event).unwrap();
            }
            // From the shortest on, so that no call is more than two deep.
            for shorter in 1..count - 1 {
                self.log(shorter);
            }
            let before = self.log(count - 1);
            let event = KeyEvent::rotation(
                before.head(),
                &self.kit(count - 2),
                self.authority(count - 1).public_key(),
                &self.kit(count - 1),
            )
            .unwrap();
            before.followed_by(event).unwrap()
        })
    }

    /// The first `count` events, then the abandonment.
    pub fn ended(self, count: u8) -> KeyLog {
        static MADE: Cache<(History, u8), KeyLog> = Cache::new();
        MADE.get((self, count), || {
            let before = self.log(count);
            let event = KeyEvent::abandonment(before.head(), &self.kit(count - 1));
            before.followed_by(event.unwrap()).unwrap()
        })
    }

    /// The credential under the event `n` with the transport keys `key`, at
    /// `epoch` and the endpoint `place`.
    pub fn credential(self, n: u8, key: u8, epoch: u64, place: u8) -> VerifiedCredential {
        static MADE: Cache<(History, u8, u8, u64, u8), VerifiedCredential> = Cache::new();
        MADE.get((self, n, key, epoch, place), || {
            Credential::issue(
                self.log(n + 1).head(),
                &self.authority(n),
                EndpointEpoch::new(epoch).unwrap(),
                &transport(key),
                &endpoint(place),
            )
            .unwrap()
        })
    }

    /// The card of that credential.
    pub fn card(self, n: u8, key: u8, epoch: u64, place: u8, capability: Option<u8>) -> Card {
        Card::for_credential(
            self.credential(n, key, epoch, place).credential(),
            capability.map(self::capability),
        )
    }
}

/// Values that are made once and copied out.
struct Cache<K, V>(LazyLock<Mutex<HashMap<K, V>>>);

impl<K: Eq + Hash, V: Clone> Cache<K, V> {
    const fn new() -> Self {
        Self(LazyLock::new(|| Mutex::new(HashMap::new())))
    }

    /// The value is made without the lock held, so that making one may need
    /// another. Two threads may make the same one.
    fn get(&self, key: K, make: impl FnOnce() -> V) -> V {
        let held = |cache: &Self, key: &K| {
            let values = cache.0.lock().unwrap_or_else(PoisonError::into_inner);
            values.get(key).cloned()
        };
        if let Some(value) = held(self, &key) {
            return value;
        }
        let value = make();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, value.clone());
        value
    }
}

/// A pair of transport keys. No test here holds the secrets.
pub fn transport(key: u8) -> TransportKeys {
    let mut x25519 = [key; 32];
    x25519[31] = 0x40;
    // An encoded ML-KEM key ends with 32 bytes that may have any value.
    let credential = super::tests::v("responder", "credential");
    let mut mlkem: [u8; 1568] = credential[104..1672].try_into().unwrap();
    mlkem[1536..].fill(key);
    TransportKeys::new(
        TransportPublicKey::from_bytes(&x25519).unwrap(),
        MlKemPublicKey::from_bytes(&mlkem).unwrap(),
    )
}

pub fn endpoint(place: u8) -> OnionServiceKey {
    let secret = ed25519_dalek::SigningKey::from_bytes(&[place.wrapping_add(200); 32]);
    OnionServiceKey::from_bytes(secret.verifying_key().as_bytes()).unwrap()
}

pub fn capability(byte: u8) -> InvitationCapability {
    InvitationCapability::from_bytes([byte; 16])
}
