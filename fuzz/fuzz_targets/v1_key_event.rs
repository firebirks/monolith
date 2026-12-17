//! Protocol v1 key events (`docs/PROTOCOL.md` section 16).
//!
//! Input of 64 bytes or more: the bytes of one event. They either fail to
//! decode or decode to an event that encodes back to the same bytes. Such
//! an event is accepted into a log only if it is one of the genuine events
//! of the vectors at its place: nothing else carries a composite signature
//! by their keys.
//!
//! Shorter input: the recipe of an event that the target builds and signs,
//! so that the rules behind the signature are reached. Each byte chooses
//! one thing, in this order: the state the event follows (none, the
//! responder's after its inception, its rotation or its abandonment), the
//! kind, the identity, the sequence number, the previous digest, the
//! authority keys, the rotation keys, the commitment, the keys that sign
//! and the context of the signature. The event is accepted exactly when
//! section 16.2 says so, written out here a second time over the choices
//! and not over the bytes.

#![no_main]

mod v1_fixtures;

use libfuzzer_sys::fuzz_target;
use monolith_identity::v1::{EVENT_LEN, EventKind, KeyEvent, KeyState, SignatureContext};
use v1_fixtures::{
    AUTHORITY0, AUTHORITY1, GENUINE_EVENTS, KEYS, KIT0, KIT1, KeyChoice, RESPONDER_HEAD,
    RESPONDER_STATES, event, identity,
};

fn arbitrary(data: &[u8]) {
    let Ok(decoded) = KeyEvent::decode(data) else {
        return;
    };
    assert_eq!(data.len(), EVENT_LEN);
    assert_eq!(decoded.encode(), data);
    assert_eq!(decoded.signed_bytes()[22..], data[..4073]);
    let genuine = GENUINE_EVENTS.iter().any(|g| g.as_slice() == data);
    match decoded.kind() {
        EventKind::Inception => {
            if KeyState::incept(&decoded).is_ok() {
                assert!(genuine);
            }
        }
        EventKind::Rotation => {
            // A rotation or an abandonment.
            // After the responder's inception, and after its rotation.
            let inception = KeyState::incept(&event("responder", "inception")).unwrap();
            for state in [&inception, &*RESPONDER_HEAD] {
                if let Ok(next) = state.apply(&decoded) {
                    assert!(genuine);
                    assert_eq!(next.head(), &decoded.digest());
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Id {
    Zero,
    Responder,
    Initiator,
}

/// What an event commits to.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Nothing,
    Keys(KeyChoice),
    Unknown,
}

struct Recipe {
    /// The number of events of the responder's log before this one.
    after: usize,
    kind: u8,
    identity: Id,
    sequence: u64,
    /// The number of events up to the one whose digest is the previous
    /// one; 0 is the zero digest.
    previous: usize,
    authority: Option<KeyChoice>,
    rotation: Option<KeyChoice>,
    next: Next,
    signer: KeyChoice,
    context: SignatureContext,
}

impl Recipe {
    fn new(data: &[u8]) -> Option<Self> {
        let &[
            after,
            kind,
            id,
            sequence,
            previous,
            authority,
            rotation,
            next,
            signer,
            context,
        ] = data.first_chunk::<10>()?;
        Some(Self {
            after: usize::from(after % 4),
            kind: kind % 2,
            identity: [Id::Zero, Id::Responder, Id::Initiator][usize::from(id % 3)],
            sequence: match sequence {
                0..=250 => u64::from(sequence % 5),
                _ => u64::MAX - u64::from(255 - sequence),
            },
            previous: usize::from(previous % 4),
            authority: KeyChoice::optional(authority),
            rotation: KeyChoice::optional(rotation),
            next: match (next, KeyChoice::optional(next)) {
                (255, _) => Next::Unknown,
                (_, Some(keys)) => Next::Keys(keys),
                (_, None) => Next::Nothing,
            },
            signer: KeyChoice::new(signer),
            context: if context % 2 == 0 {
                SignatureContext::KeyEvent
            } else {
                SignatureContext::Credential
            },
        })
    }

    /// The event, with the signature the recipe asks for.
    fn build(&self) -> KeyEvent {
        let mut bytes = vec![self.kind];
        match self.identity {
            Id::Zero => bytes.extend_from_slice(&[0; 32]),
            Id::Responder => bytes.extend_from_slice(identity("responder").as_bytes()),
            Id::Initiator => bytes.extend_from_slice(identity("initiator").as_bytes()),
        }
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        match self.previous.checked_sub(1) {
            None => bytes.extend_from_slice(&[0; 32]),
            Some(event) => bytes.extend_from_slice(RESPONDER_STATES[event].head()),
        }
        for keys in [self.authority, self.rotation] {
            match keys {
                Some(keys) => bytes.extend_from_slice(KEYS[keys.index()].public_key().as_bytes()),
                None => bytes.extend_from_slice(&[0; 1984]),
            }
        }
        match self.next {
            Next::Nothing => bytes.extend_from_slice(&[0; 32]),
            Next::Keys(keys) => {
                bytes.extend_from_slice(&KEYS[keys.index()].public_key().commitment());
            }
            Next::Unknown => bytes.extend_from_slice(&[7; 32]),
        }
        assert_eq!(bytes.len(), 4073);
        let mut signed = b"MONOLITH-V1-KEY-EVENT\x01".to_vec();
        signed.extend_from_slice(&bytes);
        let signature = KEYS[self.signer.index()]
            .sign(self.context, &signed)
            .unwrap();
        bytes.extend_from_slice(signature.as_bytes());
        let event = KeyEvent::decode(&bytes).unwrap();
        assert_eq!(event.encode(), bytes);
        assert_eq!(event.signed_bytes(), signed);
        event
    }

    /// Section 16.2, over the choices.
    fn valid(&self) -> bool {
        let signed_by = |keys| self.signer == keys && self.context == SignatureContext::KeyEvent;
        // The authority keys of the state left, and the keys it commits to.
        let (old, kit) = match self.after {
            0 => {
                return self.kind == 0
                    && self.sequence == 0
                    && self.identity == Id::Zero
                    && self.previous == 0
                    && self.rotation.is_none()
                    && self
                        .authority
                        .is_some_and(|keys| self.next != Next::Keys(keys) && signed_by(keys))
                    && self.next != Next::Nothing;
            }
            1 => (AUTHORITY0, KIT0),
            2 => (AUTHORITY1, KIT1),
            // Rule 3.
            _ => return false,
        };
        let keys_apart = !kit.shares(old)
            && self.next != Next::Keys(kit)
            && match self.authority {
                None => self.next == Next::Nothing,
                Some(new) => {
                    self.next != Next::Nothing
                        && !new.shares(kit)
                        && !new.shares(old)
                        && self.next != Next::Keys(new)
                }
            };
        self.kind == 1
            && self.identity == Id::Responder
            && self.sequence == self.after as u64
            && self.previous == self.after
            && self.rotation == Some(kit)
            && keys_apart
            && signed_by(kit)
    }
}

fn recipe(data: &[u8]) {
    let Some(recipe) = Recipe::new(data) else {
        return;
    };
    let event = recipe.build();
    let result = match recipe.after.checked_sub(1) {
        None => KeyState::incept(&event),
        Some(last) => RESPONDER_STATES[last].apply(&event),
    };
    assert_eq!(result.is_ok(), recipe.valid());
    let Ok(state) = result else {
        return;
    };
    assert_eq!(state.head(), &event.digest());
    assert_eq!(state.sequence(), recipe.sequence);
    let identity_of = if recipe.after == 0 {
        monolith_identity::v1::Identity::from_bytes(event.digest())
    } else {
        identity("responder")
    };
    assert_eq!(state.identity(), identity_of);
    assert_eq!(state.authority_keys(), event.authority_keys());
    assert_eq!(state.next_commitment(), event.next_commitment());
    assert_eq!(state.is_abandoned(), recipe.authority.is_none());
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 64 {
        recipe(data);
    } else {
        arbitrary(data);
    }
});
