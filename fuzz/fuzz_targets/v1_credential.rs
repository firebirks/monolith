//! Protocol v1 credentials (`docs/PROTOCOL.md` sections 11.5 and 11.6).
//!
//! Input of 64 bytes or more: the bytes of one credential. They either fail
//! or decode to a credential that encodes back to the same bytes. Under the
//! head of a party's log such a credential verifies only if it is that
//! party's genuine credential: nothing else carries a composite signature
//! by its authority keys.
//!
//! Shorter input: the recipe of a credential that the target builds and
//! signs, so that the rules behind the signature are reached. Each byte
//! chooses one thing, in this order: the state it is checked under (the
//! responder's after its inception, its rotation or its abandonment), the
//! identity, the key state, the epoch, the X25519 key, the ML-KEM key, the
//! endpoint, the keys that sign and the context of the signature. It
//! decodes and verifies exactly when the two sections say so, written out
//! here a second time over the choices and not over the bytes.

#![no_main]

mod v1_fixtures;

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::{SignatureContext, label, labelled_hash};
use monolith_protocol::v1::{CREDENTIAL_LEN, Credential};
use monolith_session::v1::TransportSecretKeys;
use sha2::{Digest, Sha512};
use v1_fixtures::{
    AUTHORITY0, AUTHORITY1, INITIATOR_HEAD, KEYS, KeyChoice, RESPONDER_HEAD, RESPONDER_STATES,
    SEEDS, p,
};

fn arbitrary(data: &[u8]) {
    let Ok(credential) = Credential::decode(data) else {
        return;
    };
    assert_eq!(data.len(), CREDENTIAL_LEN);
    assert_eq!(credential.encode(), data);
    if credential.verify_under(&RESPONDER_HEAD).is_ok() {
        assert_eq!(data, p("responder", "credential").as_slice());
    }
    if credential.verify_under(&INITIATOR_HEAD).is_ok() {
        assert_eq!(data, p("initiator", "credential").as_slice());
    }
}

/// An Ed25519 key pair whose seed the target knows.
#[derive(Clone, Copy, PartialEq)]
enum Edwards {
    /// The Ed25519 component of one of the responder's four keys.
    Component(u8),
    /// An onion service key: the responder's or the initiator's.
    Onion(u8),
}

impl Edwards {
    const fn new(byte: u8) -> Self {
        match byte % 6 {
            of @ 0..=3 => Self::Component(of),
            of => Self::Onion(of - 4),
        }
    }

    fn seed(self) -> [u8; 32] {
        match self {
            Self::Component(of) => SEEDS[usize::from(of)][32..].try_into().unwrap(),
            Self::Onion(of) => {
                let section = ["responder", "initiator"][usize::from(of)];
                p(section, "onion_seed").try_into().unwrap()
            }
        }
    }

    fn public(self) -> [u8; 32] {
        match self {
            Self::Component(of) => *KEYS[usize::from(of) * 5].public_key().ed25519_component(),
            Self::Onion(of) => {
                let section = ["responder", "initiator"][usize::from(of)];
                p(section, "credential")[1674..1706].try_into().unwrap()
            }
        }
    }

    /// The same key on the other curve form, as an X25519 key pair has it:
    /// the private key is the half of the hash that Ed25519 uses as scalar.
    fn montgomery(self) -> [u8; 32] {
        static FORMS: LazyLock<[[u8; 32]; 6]> = LazyLock::new(|| {
            [0, 1, 2, 3, 4, 5].map(|byte| {
                let mut seed = [1; 96];
                let hash = Sha512::digest(Edwards::new(byte).seed());
                seed[..32].copy_from_slice(&hash[..32]);
                let keys = TransportSecretKeys::from_seed(&seed).unwrap();
                *keys.public_keys().x25519().as_bytes()
            })
        });
        FORMS[match self {
            Self::Component(of) => usize::from(of),
            Self::Onion(of) => usize::from(of) + 4,
        }]
    }
}

#[derive(Clone, Copy, PartialEq)]
enum X25519 {
    Own,
    Form(Edwards),
    SmallOrder,
    NotCanonical,
}

#[derive(Clone, Copy, PartialEq)]
enum Endpoint {
    Key(Edwards),
    SmallOrder,
}

struct Recipe {
    /// The number of events of the responder's log, 1 to 3.
    events: usize,
    own_identity: bool,
    /// The number of events up to the one the credential names, 1 to 3.
    key_state: usize,
    epoch: u64,
    x25519: X25519,
    /// Whether every coefficient of the ML-KEM key is in range.
    mlkem_reduced: bool,
    endpoint: Endpoint,
    signer: KeyChoice,
    context: SignatureContext,
}

impl Recipe {
    fn new(data: &[u8]) -> Option<Self> {
        let &[
            events,
            id,
            key_state,
            epoch,
            x25519,
            mlkem,
            endpoint,
            signer,
            context,
        ] = data.first_chunk::<9>()?;
        Some(Self {
            events: usize::from(events % 3) + 1,
            own_identity: id % 2 == 0,
            key_state: usize::from(key_state % 3) + 1,
            epoch: if epoch == 255 { u64::MAX } else { epoch.into() },
            x25519: match x25519 % 10 {
                0..=1 => X25519::Own,
                2 => X25519::SmallOrder,
                3 => X25519::NotCanonical,
                of => X25519::Form(Edwards::new(of - 4)),
            },
            mlkem_reduced: mlkem % 4 != 3,
            endpoint: match endpoint % 7 {
                6 => Endpoint::SmallOrder,
                of => Endpoint::Key(Edwards::new(of)),
            },
            signer: KeyChoice::new(signer),
            context: if context % 2 == 0 {
                SignatureContext::Credential
            } else {
                SignatureContext::KeyEvent
            },
        })
    }

    fn bytes(&self) -> Vec<u8> {
        let genuine = p("responder", "credential");
        let identity = p(
            if self.own_identity {
                "responder"
            } else {
                "initiator"
            },
            "identity",
        );
        let x25519 = match self.x25519 {
            X25519::Own => genuine[72..104].try_into().unwrap(),
            X25519::Form(key) => key.montgomery(),
            X25519::SmallOrder => [0; 32],
            X25519::NotCanonical => {
                // 9 + p, the base point in its second encoding.
                let mut bytes = [0xff; 32];
                bytes[0] = 0xf6;
                bytes[31] = 0x7f;
                bytes
            }
        };
        let mut mlkem = genuine[104..1672].to_vec();
        if !self.mlkem_reduced {
            // The first coefficient: 0xfff.
            mlkem[0] = 0xff;
            mlkem[1] |= 0x0f;
        }
        let endpoint = match self.endpoint {
            Endpoint::Key(key) => key.public(),
            Endpoint::SmallOrder => {
                let mut bytes = [0; 32];
                bytes[0] = 1;
                bytes
            }
        };
        let commitment = labelled_hash(label::TRANSPORT, &[&[1], &x25519, &mlkem]);

        let mut bytes = identity;
        bytes.extend_from_slice(RESPONDER_STATES[self.key_state - 1].head());
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        let mut signed = b"MONOLITH-V1-CREDENTIAL\x01".to_vec();
        signed.extend_from_slice(&bytes);
        signed.extend_from_slice(&commitment);
        signed.extend_from_slice(&[3, 32]);
        signed.extend_from_slice(&endpoint);
        bytes.extend_from_slice(&x25519);
        bytes.extend_from_slice(&mlkem);
        bytes.extend_from_slice(&[3, 32]);
        bytes.extend_from_slice(&endpoint);
        let signature = KEYS[self.signer.index()]
            .sign(self.context, &signed)
            .unwrap();
        bytes.extend_from_slice(signature.as_bytes());
        bytes
    }

    /// Section 11.5, decoding.
    fn decodes(&self) -> bool {
        self.epoch >= 1
            && !matches!(self.x25519, X25519::SmallOrder | X25519::NotCanonical)
            && self.mlkem_reduced
            && self.endpoint != Endpoint::SmallOrder
    }

    /// Section 11.6, rules 3 to 6.
    fn verifies(&self) -> bool {
        let authority = match self.events {
            1 => AUTHORITY0,
            2 => AUTHORITY1,
            _ => return false,
        };
        let component = Edwards::Component(authority.ed25519());
        self.own_identity
            && self.key_state == self.events
            && self.signer == authority
            && self.context == SignatureContext::Credential
            && self.endpoint != Endpoint::Key(component)
            && self.x25519 != X25519::Form(component)
            && match (self.x25519, self.endpoint) {
                (X25519::Form(form), Endpoint::Key(key)) => form != key,
                _ => true,
            }
    }
}

fn recipe(data: &[u8]) {
    let Some(recipe) = Recipe::new(data) else {
        return;
    };
    let bytes = recipe.bytes();
    let decoded = Credential::decode(&bytes);
    assert_eq!(decoded.is_ok(), recipe.decodes());
    let Ok(credential) = decoded else {
        return;
    };
    assert_eq!(credential.encode(), bytes);
    let state = &RESPONDER_STATES[recipe.events - 1];
    let verified = credential.verify_under(state);
    assert_eq!(verified.is_ok(), recipe.verifies());
    if let Ok(verified) = verified {
        assert_eq!(verified.credential().encode(), bytes);
        assert_eq!(verified.identity(), &state.identity());
        assert_eq!(verified.key_state(), state.head());
    }
    assert!(credential.verify_under(&INITIATOR_HEAD).is_err());
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        recipe(data);
    } else {
        arbitrary(data);
    }
});
