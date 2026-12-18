//! Credentials of a contact: an arbitrary sequence of credentials, each
//! from a handshake, an announcement, a confirmation, a fetch or a card the
//! user imported, keeps the invariants, never moves the active epoch back,
//! and changes the active transport keys only by promoting a proven
//! authorized successor, by confirming the pending one, or by a card the
//! user imported for a contact that has not accepted. Before each event,
//! the credential is classified the same way whatever its source, and
//! evaluating it from any source changes nothing until it is applied;
//! every state reached is one `Credentials::restore` accepts
//! (`docs/PROTOCOL.md` section 11.4).
//!
//! Every event is three bytes. The first selects the source, its value
//! modulo 6: a handshake (0), an announcement (1), a confirmation (2), a
//! fetch (3), an import for an accepted contact (4) or for a requested one
//! (5). For an announcement, the first byte divided by 6, modulo 5, selects
//! the keys of the session it arrives on: 0 for the active keys, otherwise
//! one of the four keys. The second byte selects the credential: its low
//! two bits one of four transport keys, the next bit one of two endpoints.
//! The third byte is the epoch: 255 is the largest epoch, any other value
//! its remainder modulo 8, plus 1. Every credential is one of the responder
//! of `docs/vectors/protocol-v1.txt` under the head of its log, signed here
//! with its authority keys.

#![no_main]

mod v1_fixtures;

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use monolith_identity::EndpointEpoch;
use monolith_identity::v1::{KeyLog, TransportKeys};
use monolith_protocol::v1::{
    Credential, CredentialChange, Credentials, Holding, Source, VerifiedCredential,
};
use monolith_session::v1::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};
use v1_fixtures::{AUTHORITY1, INITIATOR, KEYS, RESPONDER, RESPONDER_HEAD};

/// The epochs a credential can have, by index: 1 to 8, then the largest.
const EPOCHS: [u64; 9] = [1, 2, 3, 4, 5, 6, 7, 8, u64::MAX];

fn transport(key: usize) -> TransportKeys {
    let seed = [0x30 + u8::try_from(key).unwrap(); TRANSPORT_SECRET_KEYS_LEN];
    TransportSecretKeys::from_seed(&seed)
        .unwrap()
        .public_keys()
        .clone()
}

/// The responder's log: its inception and its rotation.
static LOG: LazyLock<KeyLog> = LazyLock::new(|| RESPONDER.log().clone());

/// Every credential the input can name, signed once: four keys, nine
/// epochs, two endpoints.
static CREDENTIALS: LazyLock<Vec<VerifiedCredential>> = LazyLock::new(|| {
    let endpoints = [
        *RESPONDER.credential().endpoint(),
        *INITIATOR.credential().endpoint(),
    ];
    let mut credentials = Vec::new();
    for key in 0..4 {
        let keys = transport(key);
        for epoch in EPOCHS {
            for endpoint in &endpoints {
                credentials.push(
                    Credential::issue(
                        &RESPONDER_HEAD,
                        &KEYS[AUTHORITY1.index()],
                        EndpointEpoch::new(epoch).unwrap(),
                        &keys,
                        endpoint,
                    )
                    .unwrap(),
                );
            }
        }
    }
    credentials
});

fn credential(key: usize, epoch_index: usize, place: usize) -> &'static VerifiedCredential {
    &CREDENTIALS[(key * EPOCHS.len() + epoch_index) * 2 + place]
}

fn epoch_index(byte: u8) -> usize {
    if byte == 255 {
        EPOCHS.len() - 1
    } else {
        usize::from(byte % 8)
    }
}

/// The index of an epoch in `EPOCHS`.
fn index_of(epoch: EndpointEpoch) -> usize {
    EPOCHS
        .iter()
        .position(|value| *value == epoch.get())
        .unwrap()
}

/// The active credential: every state here has one, never a card.
fn active(credentials: &Credentials) -> &VerifiedCredential {
    credentials.active().credential().unwrap()
}

fn check(credentials: &Credentials) {
    let active = active(credentials);
    for held in [
        credentials.authorized_successor(),
        credentials.pending_successor(),
    ]
    .into_iter()
    .flatten()
    {
        assert_eq!(held.identity(), active.identity());
        assert!(active.epoch() < held.epoch());
        assert_ne!(held.transport_commitment(), active.transport_commitment());
        assert_ne!(Some(held.transport_commitment()), credentials.retired());
    }
    if let (Some(authorized), Some(pending)) = (
        credentials.authorized_successor(),
        credentials.pending_successor(),
    ) {
        assert_ne!(
            authorized.transport_commitment(),
            pending.transport_commitment()
        );
        assert!(authorized.epoch() < pending.epoch());
    }
    assert_ne!(Some(active.transport_commitment()), credentials.retired());
    assert!(credentials.states_active_keys(active));
    // A state the vault can hold and give back.
    assert_eq!(
        Credentials::restore(
            credentials.active().clone(),
            credentials.authorized_successor().cloned(),
            credentials.pending_successor().cloned(),
            credentials.pending_was_imported(),
            credentials.retired().copied(),
            credentials.invitation().cloned(),
            Some(&LOG),
        )
        .as_ref(),
        Ok(credentials)
    );
}

/// The credential is the same credential from every source: one relation,
/// and an evaluation that changes nothing by itself.
fn one_relation(credentials: &Credentials, credential: &VerifiedCredential) {
    let relation = credentials.relation(&LOG, credential).unwrap();
    let session = active(credentials).clone();
    for source in [
        Source::Proven,
        Source::Announced(&session),
        Source::Fetched,
        Source::Imported(Holding::Requested, None),
        Source::Imported(Holding::Accepted, None),
    ] {
        let evaluation = credentials.evaluate(&LOG, credential, source).unwrap();
        assert_eq!(evaluation.relation, Some(relation));
        if let Some(next) = evaluation.next() {
            assert!(active(next).epoch() >= active(credentials).epoch());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut credentials = Credentials::of_credential(credential(0, 0, 0).clone());
    for event in data.chunks_exact(3) {
        let (selector, key_byte, epoch_byte) = (event[0], event[1], event[2]);
        let presented = credential(
            usize::from(key_byte & 3),
            epoch_index(epoch_byte),
            usize::from((key_byte >> 2) & 1),
        );
        let before = credentials.clone();
        one_relation(&before, presented);
        assert!(credentials == before);
        let operation = selector % 6;
        let session_key = usize::from((selector / 6) % 5);
        let session = if session_key == 0 {
            active(&before).clone()
        } else {
            credential(session_key - 1, index_of(active(&before).epoch()), 0).clone()
        };
        let source = match operation {
            0 => Source::Proven,
            1 => Source::Announced(&session),
            2 => Source::Confirmed,
            3 => Source::Fetched,
            4 => Source::Imported(Holding::Accepted, None),
            _ => Source::Imported(Holding::Requested, None),
        };
        let change = credentials.apply(&LOG, presented, source).map_err(|_| ());
        match operation {
            0 => {
                // A handshake never authorizes keys, and never proves
                // continuity or its absence.
                assert!(!matches!(
                    change,
                    Ok(CredentialChange::Authorized | CredentialChange::NoContinuity) | Err(())
                ));
                // Keys held pending are newer than what the identity
                // announced through the active keys.
                if change == Ok(CredentialChange::Pending) {
                    if let Some(successor) = before.authorized_successor() {
                        assert!(successor.epoch() < presented.epoch());
                    }
                }
            }
            1 => {
                assert!(!matches!(
                    change,
                    Ok(CredentialChange::Promoted | CredentialChange::Pending)
                ));
                if !before.states_active_keys(&session) {
                    assert_eq!(change, Ok(CredentialChange::NoContinuity));
                }
            }
            2 => {
                // Only the very credential held pending is confirmed.
                assert_eq!(
                    change.is_ok(),
                    before.pending_successor() == Some(presented)
                );
            }
            _ => assert!(change.is_ok()),
        }
        check(&credentials);
        assert!(active(&before).epoch() <= active(&credentials).epoch());

        let keys_changed =
            active(&before).transport_commitment() != active(&credentials).transport_commitment();
        assert_eq!(keys_changed, change == Ok(CredentialChange::Promoted));
        if keys_changed {
            let new_keys = active(&credentials).transport_commitment();
            let allowed = match operation {
                0 => before
                    .authorized_successor()
                    .is_some_and(|held| held.transport_commitment() == new_keys),
                2 => before
                    .pending_successor()
                    .is_some_and(|held| held.transport_commitment() == new_keys),
                5 => true,
                _ => false,
            };
            assert!(allowed);
            assert_eq!(
                credentials.retired(),
                Some(active(&before).transport_commitment())
            );
            assert!(!credentials.states_active_keys(active(&before)));
        }
        // What changes nothing leaves the credentials as they were.
        if matches!(
            change,
            Ok(CredentialChange::Unchanged
                | CredentialChange::Superseded
                | CredentialChange::Conflict
                | CredentialChange::Stale
                | CredentialChange::NoContinuity)
                | Err(())
        ) {
            assert!(credentials == before);
        }
        // A credential that states the retired keys never stands for the
        // contact.
        if let Some(retired) = credentials.retired() {
            assert_ne!(active(&credentials).transport_commitment(), retired);
        }
    }
});
