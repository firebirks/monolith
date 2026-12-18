//! The contact store of one local identity under an arbitrary sequence of
//! user operations on three remote identities: imports of cards, the
//! confirmation of an endpoint for dialing, block, unblock, deletion and
//! the verification mark. After every operation the store holds what a
//! model built on `HeldIdentity` alone holds: the kind of the record, what
//! it holds of the identity, the endpoint confirmed for dialing, which is
//! always one the identity stated, and the mark. The outcome of every
//! operation is the model's.
//!
//! Every operation here is the user's. A credential reaches the store only
//! through a fetch or a handshake, which this target does not run: what
//! credentials do to a record is the property of `credential_sequence`, and
//! the paths that bring them are tested in `monolith-core`.
//!
//! Every operation is three bytes. The first selects it, modulo 6: import
//! (0), confirm the endpoint of a card for dialing (1), block (2), unblock
//! (3), delete (4), mark verified (5). The second selects the remote
//! identity, modulo 3. The third selects a card of that identity: its low
//! two bits one of four transport commitments, the next three bits, modulo
//! 5, the epoch from 1 to 5, the next bit one of two endpoints, and the
//! next bit whether it carries a capability.

#![no_main]

mod v1_fixtures;

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use monolith_core::contacts::StoreError;
use monolith_core::identity::{IdentityMaterial, Installation};
use monolith_identity::OnionServiceKey;
use monolith_identity::v1::{CompositeSecretKey, Identity, SUITE, label, labelled_hash};
use monolith_protocol::v1::{
    Card, CardImport, ENDPOINT_ONION_V3, HeldIdentity, Holding, RecordKind,
};
use v1_fixtures::{INITIATOR, RESPONDER, SEEDS, p};
use zeroize::Zeroizing;

const REMOTES: usize = 3;
const KEYS: usize = 4;
const EPOCHS: usize = 5;
const PLACES: usize = 2;

/// The identity of a remote: none is the local one, the responder.
fn identity(remote: usize) -> Identity {
    Identity::from_bytes([0x30 + u8::try_from(remote).unwrap(); 32])
}

/// Two endpoints that are valid keys.
static ENDPOINTS: LazyLock<[OnionServiceKey; PLACES]> = LazyLock::new(|| {
    [
        *RESPONDER.credential().endpoint(),
        *INITIATOR.credential().endpoint(),
    ]
});

/// A card of a remote, made from its fields with its check bytes
/// (`docs/PROTOCOL.md` section 11.1).
fn make_card(remote: usize, key: usize, epoch: u64, at: usize, capability: bool) -> Card {
    let mut bytes = vec![0x01, SUITE];
    bytes.extend_from_slice(identity(remote).as_bytes());
    bytes.extend_from_slice(&[0x40 + u8::try_from(remote).unwrap(); 32]);
    bytes.extend_from_slice(&[0x50 + u8::try_from(key).unwrap(); 32]);
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(&ENDPOINT_ONION_V3);
    bytes.extend_from_slice(ENDPOINTS[at].as_bytes());
    if capability {
        bytes.push(0x01);
        bytes.extend_from_slice(&[0xC4; 16]);
    } else {
        bytes.push(0x00);
    }
    let check = labelled_hash(label::CARD_CHECK, &[&bytes]);
    bytes.extend_from_slice(&check[..4]);
    Card::decode(&bytes).unwrap()
}

/// Every card the input can name.
static CARDS: LazyLock<Vec<Card>> = LazyLock::new(|| {
    let mut cards = Vec::new();
    for remote in 0..REMOTES {
        for key in 0..KEYS {
            for epoch in 1..=EPOCHS {
                for at in 0..PLACES {
                    for capability in [false, true] {
                        cards.push(make_card(
                            remote,
                            key,
                            u64::try_from(epoch).unwrap(),
                            at,
                            capability,
                        ));
                    }
                }
            }
        }
    }
    cards
});

fn card(remote: usize, byte: u8) -> &'static Card {
    let key = usize::from(byte & 3);
    let epoch = usize::from((byte >> 2) & 7) % EPOCHS;
    let at = usize::from((byte >> 5) & 1);
    let capability = usize::from((byte >> 6) & 1);
    &CARDS[(((remote * KEYS + key) * EPOCHS + epoch) * PLACES + at) * 2 + capability]
}

/// What the model holds about one remote identity.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Model {
    kind: RecordKind,
    held: Option<HeldIdentity>,
    dial: Option<OnionServiceKey>,
    verified: bool,
}

impl Model {
    const NONE: Self = Self {
        kind: RecordKind::None,
        held: None,
        dial: None,
        verified: false,
    };

    fn contact(&self) -> bool {
        self.kind.is_contact()
    }
}

/// The model's outcome of one operation: what the store has to return,
/// as success or the kind of refusal.
fn step(model: &mut Model, operation: u8, presented: &Card) -> Result<(), StoreError> {
    match operation {
        0 => match model.kind {
            RecordKind::Blocked => Err(StoreError::Blocked),
            RecordKind::None | RecordKind::Declined => {
                *model = Model {
                    kind: RecordKind::Requested,
                    held: Some(HeldIdentity::of_card(presented)),
                    dial: Some(*presented.endpoint()),
                    verified: false,
                };
                Ok(())
            }
            RecordKind::Requested | RecordKind::Accepted => {
                let held = model.held.as_mut().unwrap();
                let holding = if model.kind == RecordKind::Accepted {
                    Holding::Accepted
                } else {
                    Holding::Requested
                };
                let card_before = held.credentials().active().credential().is_none();
                match held
                    .import(presented, holding)
                    .map_err(StoreError::Record)?
                {
                    CardImport::ToFetch if card_before => model.dial = Some(*presented.endpoint()),
                    CardImport::ToFetch | CardImport::Judged(_) => {}
                }
                Ok(())
            }
        },
        1 => {
            let Some(held) = model.held.as_ref().filter(|_| model.contact()) else {
                return Err(StoreError::NotFound);
            };
            if held.credentials().active().endpoint() != presented.endpoint() {
                return Err(StoreError::NotThatCredential);
            }
            model.dial = Some(*presented.endpoint());
            Ok(())
        }
        2 => {
            *model = Model {
                kind: RecordKind::Blocked,
                ..Model::NONE
            };
            Ok(())
        }
        3 => {
            if model.kind != RecordKind::Blocked {
                return Err(StoreError::NotFound);
            }
            *model = Model::NONE;
            Ok(())
        }
        4 => {
            if !model.contact() {
                return Err(StoreError::NotFound);
            }
            *model = Model::NONE;
            Ok(())
        }
        _ => {
            if !model.contact() {
                return Err(StoreError::NotFound);
            }
            model.verified = true;
            Ok(())
        }
    }
}

/// The local identity: the responder of the vectors, as its backup holds
/// it.
fn material() -> IdentityMaterial {
    let mut transport = p("responder", "transport_dh_secret");
    transport.extend(p("responder", "transport_kem_seed"));
    IdentityMaterial {
        log: RESPONDER.log().clone(),
        authority: Some(CompositeSecretKey::from_seed(&SEEDS[1]).unwrap()),
        transport: Zeroizing::new(transport.try_into().unwrap()),
        credential: RESPONDER.credential().clone(),
        onion: None,
    }
}

fuzz_target!(|data: &[u8]| {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let installation = Installation::ephemeral();
        let local = installation
            .restore_identity(material(), None)
            .await
            .unwrap();
        let mut models = vec![Model::NONE; REMOTES];
        for operation in data.chunks_exact(3) {
            let (selector, remote, card_byte) = (operation[0] % 6, operation[1], operation[2]);
            let remote = usize::from(remote) % REMOTES;
            let identity = identity(remote);
            let presented = card(remote, card_byte);
            let before = models[remote].clone();
            let expected = step(&mut models[remote], selector, presented);
            let got = match selector {
                0 => local.import(presented).await.map(|_| ()),
                1 => local.confirm_dial(&identity, presented.endpoint()).await,
                2 => local.block(&identity).await,
                3 => local.unblock(&identity).await,
                4 => local.delete(&identity).await,
                _ => local.set_verified(&identity, true).await,
            };
            assert_eq!(got, expected, "{selector}");
            let model = &models[remote];
            match local.contact(&identity) {
                None => assert_eq!(*model, Model::NONE),
                Some(view) => {
                    assert_eq!(view.kind, model.kind);
                    assert_eq!(view.held, model.held);
                    assert_eq!(view.dial, model.dial);
                    assert_eq!(view.verified, model.verified);
                    if let (Some(held), Some(dial)) = (&view.held, &view.dial) {
                        // The endpoint dialed is one the identity stated.
                        assert_eq!(held.identity(), &identity);
                        assert!(ENDPOINTS.contains(dial));
                    }
                }
            }
            // A record held by a card stays a claim: no credential, no log.
            if let Some(held) = &model.held {
                assert!(held.credentials().active().credential().is_none());
                assert!(held.log().is_none());
            }
            // The verification mark goes only with the record it was set
            // on.
            if before.kind != model.kind && model.kind != RecordKind::Requested {
                assert!(!model.verified);
            }
        }
    });
});
