//! What is dialed for a contact, in which order (`docs/PROTOCOL.md` sections
//! 11.4, dialing, and 18.4).
//!
//! Two things decide it and are kept apart: the record of the identity,
//! which says which transport keys stand for the contact under the head of
//! the log held, and the endpoint the user confirmed for dialing, which says
//! where to connect. The plan is:
//!
//! 1. A fetch, when the record cannot be dialed from what it holds: the user
//!    imported a card whose credential has not been fetched, the card that
//!    stands for the contact was never fetched, the active credential is not
//!    under the head of the log held (the identity rotated), or the last
//!    handshake did not prove the keys that were dialed. The fetch is made
//!    with that card at its endpoint, and the plan is made again from what
//!    it brought.
//! 2. The authorized successor, if the identity announced one through its
//!    active keys, it is under the head and states the confirmed endpoint.
//!    A successor that answers is promoted by that handshake.
//! 3. The active credential, under the head, at the confirmed endpoint.
//!
//! Never dialed: a pending successor, which has no standing until the user
//! confirms it; the retired keys; a credential under an earlier key state;
//! anything at an endpoint the user did not confirm; and a record that opens
//! no session (in conflict, abandoned, or with a longer log not kept).

use monolith_identity::OnionServiceKey;
use monolith_protocol::v1::{ActiveCredential, Card, Ended, HeldIdentity, VerifiedCredential};

/// What to do to reach a contact.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// A fetch to make first, with this card, at its endpoint.
    pub fetch: Option<Card>,
    /// The credentials to dial, in order, at the confirmed endpoint.
    pub dial: Vec<VerifiedCredential>,
    /// Why the record opens no session, if it does not: nothing is dialed
    /// or fetched then.
    pub ended: Option<Ended>,
}

impl Plan {
    /// Returns true if there is nothing to do until the user confirms where
    /// to connect, or the record changes.
    pub fn is_empty(&self) -> bool {
        self.fetch.is_none() && self.dial.is_empty()
    }
}

/// The plan for a contact whose record is `held`, at the endpoint the user
/// confirmed. `refetch` is set when the last handshake with the active
/// credential did not prove its keys (section 4.4, initiator check 2).
pub fn plan(held: &HeldIdentity, confirmed: &OnionServiceKey, refetch: bool) -> Plan {
    if let Some(ended) = held.ended() {
        return Plan {
            ended: Some(ended),
            ..Plan::default()
        };
    }
    let credentials = held.credentials();
    if let Some(card) = held.imported_card() {
        return fetch(card.clone());
    }
    let head = held.log().map(|log| *log.head().head());
    let under_head = |credential: &VerifiedCredential| head == Some(*credential.key_state());
    let active = match credentials.active() {
        ActiveCredential::Card(card) => {
            return if card.endpoint() == confirmed {
                fetch((**card).clone())
            } else {
                Plan::default()
            };
        }
        ActiveCredential::Credential(credential) => credential,
    };
    if active.endpoint() != confirmed {
        return Plan::default();
    }
    if refetch || !under_head(active) {
        return fetch(Card::for_credential(
            active.credential(),
            credentials.invitation().cloned(),
        ));
    }
    let mut dial = Vec::with_capacity(2);
    if let Some(successor) = credentials.authorized_successor() {
        if under_head(successor) && successor.endpoint() == confirmed {
            dial.push(successor.clone());
        }
    }
    dial.push((**active).clone());
    Plan {
        fetch: None,
        dial,
        ended: None,
    }
}

fn fetch(card: Card) -> Plan {
    Plan {
        fetch: Some(card),
        dial: Vec::new(),
        ended: None,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex, PoisonError};

    use monolith_identity::v1::{
        COMPOSITE_SECRET_KEY_LEN, CompositeSecretKey, KIT_SECRET_LEN, KeyEvent, KeyLog, RecoveryKit,
    };
    use monolith_identity::{EndpointEpoch, OnionServiceKey};
    use monolith_protocol::v1::{
        Card, Credential, CredentialChange, Ended, HeldIdentity, Holding, PeerRecord,
        VerifiedCredential,
    };
    use monolith_session::v1::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};

    use super::{Plan, plan};

    /// Bob's authority keys, his kit and the log of his inception.
    static BOB: LazyLock<(CompositeSecretKey, RecoveryKit, KeyLog)> = LazyLock::new(|| {
        let authority = CompositeSecretKey::from_seed(&[0x51; COMPOSITE_SECRET_KEY_LEN]).unwrap();
        let kit = RecoveryKit::from_secret(&[0x52; KIT_SECRET_LEN]).unwrap();
        let log = KeyLog::of_inception(KeyEvent::inception(&authority, &kit).unwrap()).unwrap();
        (authority, kit, log)
    });

    fn log() -> KeyLog {
        BOB.2.clone()
    }

    fn place(seed: u8) -> OnionServiceKey {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        OnionServiceKey::from_bytes(key.as_bytes()).unwrap()
    }

    /// Bob's credential of transport keys `keys` at `epoch` and endpoint
    /// `at`, signed once: composite signatures are hedged, and two
    /// signatures of one statement would be two statements.
    fn bob(keys: u8, epoch: u64, at: u8) -> VerifiedCredential {
        type Made = HashMap<(u8, u64, u8), VerifiedCredential>;
        static MADE: LazyLock<Mutex<Made>> = LazyLock::new(Mutex::default);
        let mut made = MADE.lock().unwrap_or_else(PoisonError::into_inner);
        made.entry((keys, epoch, at))
            .or_insert_with(|| {
                let transport =
                    TransportSecretKeys::from_seed(&[keys; TRANSPORT_SECRET_KEYS_LEN]).unwrap();
                Credential::issue(
                    BOB.2.head(),
                    &BOB.0,
                    EndpointEpoch::new(epoch).unwrap(),
                    transport.public_keys(),
                    &place(at),
                )
                .unwrap()
            })
            .clone()
    }

    fn card(credential: &VerifiedCredential) -> Card {
        Card::for_credential(credential.credential(), None)
    }

    /// Bob as an accepted contact, with `credential` active.
    fn held(credential: &VerifiedCredential) -> HeldIdentity {
        HeldIdentity::of_request(log(), credential.clone()).unwrap()
    }

    /// A handshake of the local side proved the keys of `credential`.
    fn prove(held: &mut HeldIdentity, credential: &VerifiedCredential) -> CredentialChange {
        PeerRecord::Accepted(held)
            .admit(credential, None)
            .unwrap()
            .unwrap()
            .change
            .unwrap()
    }

    fn dials(credentials: &[VerifiedCredential]) -> Plan {
        Plan {
            fetch: None,
            dial: credentials.to_vec(),
            ended: None,
        }
    }

    fn fetches(card: Card) -> Plan {
        Plan {
            fetch: Some(card),
            dial: Vec::new(),
            ended: None,
        }
    }

    #[test]
    fn the_active_credential_at_the_confirmed_endpoint() {
        let held = held(&bob(1, 1, 1));
        assert_eq!(plan(&held, &place(1), false), dials(&[bob(1, 1, 1)]));
        assert!(plan(&held, &place(2), false).is_empty());
    }

    #[test]
    fn a_newer_credential_at_another_endpoint_waits_for_the_user() {
        // Bob moved to endpoint 2 at epoch 2 with the same keys: the newer
        // credential is active. The user confirmed endpoint 1, where Bob no
        // longer says he is: nothing is dialed until the user confirms
        // endpoint 2.
        let mut held = held(&bob(1, 1, 1));
        assert_eq!(
            held.announced(&bob(1, 1, 1), &bob(1, 2, 2)),
            Ok(CredentialChange::Advanced)
        );
        assert!(plan(&held, &place(1), false).is_empty());
        assert_eq!(plan(&held, &place(2), false), dials(&[bob(1, 2, 2)]));
    }

    #[test]
    fn an_announced_successor_is_dialed_first() {
        let mut held = held(&bob(1, 1, 1));
        assert_eq!(
            held.announced(&bob(1, 1, 1), &bob(2, 2, 1)),
            Ok(CredentialChange::Authorized)
        );
        assert_eq!(
            plan(&held, &place(1), false),
            dials(&[bob(2, 2, 1), bob(1, 1, 1)])
        );
        // A successor at another endpoint is not dialed; the active keys
        // are.
        let mut moved = self::held(&bob(1, 1, 1));
        assert_eq!(
            moved.announced(&bob(1, 1, 1), &bob(2, 2, 2)),
            Ok(CredentialChange::Authorized)
        );
        assert_eq!(plan(&moved, &place(1), false), dials(&[bob(1, 1, 1)]));
    }

    #[test]
    fn a_pending_successor_is_never_dialed() {
        let mut held = held(&bob(1, 1, 1));
        assert_eq!(prove(&mut held, &bob(3, 5, 1)), CredentialChange::Pending);
        assert!(held.credentials().pending_successor().is_some());
        assert_eq!(plan(&held, &place(1), false), dials(&[bob(1, 1, 1)]));
        // A card the user imported is fetched first, at its endpoint; once
        // its credential is pending, the active keys are dialed again.
        let mut imported = self::held(&bob(1, 1, 1));
        imported
            .import(&card(&bob(3, 5, 1)), Holding::Accepted)
            .unwrap();
        assert_eq!(
            plan(&imported, &place(1), false),
            fetches(card(&bob(3, 5, 1)))
        );
        let (_, change) = imported
            .fetched(
                Holding::Accepted,
                &card(&bob(3, 5, 1)),
                &log(),
                Some(&bob(3, 5, 1)),
            )
            .unwrap();
        assert_eq!(change, Some(CredentialChange::Pending));
        assert!(imported.credentials().pending_was_imported());
        assert_eq!(plan(&imported, &place(1), false), dials(&[bob(1, 1, 1)]));
    }

    #[test]
    fn after_a_promotion_the_retired_keys_are_never_dialed() {
        // Promoted at the same endpoint: the promoted credential is dialed.
        let mut held = held(&bob(1, 1, 1));
        held.announced(&bob(1, 1, 1), &bob(2, 2, 1)).unwrap();
        assert_eq!(prove(&mut held, &bob(2, 2, 1)), CredentialChange::Promoted);
        assert_eq!(plan(&held, &place(1), false), dials(&[bob(2, 2, 1)]));
        // Promoted at another endpoint: nothing until the user confirms it.
        let mut moved = self::held(&bob(1, 1, 1));
        assert_eq!(prove(&mut moved, &bob(2, 3, 2)), CredentialChange::Pending);
        moved.confirm(&bob(2, 3, 2)).unwrap();
        assert!(plan(&moved, &place(1), false).is_empty());
        assert_eq!(plan(&moved, &place(2), false), dials(&[bob(2, 3, 2)]));
    }

    #[test]
    fn every_planned_credential_states_the_active_keys_or_their_successor() {
        // Every combination of a few announcements and proofs, at every
        // endpoint, with and without a fetch due.
        let credentials: Vec<VerifiedCredential> =
            [(1, 1, 1), (1, 2, 2), (2, 3, 1), (3, 4, 2), (4, 5, 1)]
                .into_iter()
                .map(|(keys, epoch, at)| bob(keys, epoch, at))
                .collect();
        for first in &credentials {
            for second in &credentials {
                let mut held = held(&credentials[0]);
                let _ = held.announced(&credentials[0], first);
                let _ = PeerRecord::Accepted(&mut held).admit(second, None);
                let held_now = held.credentials();
                for at in [1, 2] {
                    let planned = plan(&held, &place(at), false);
                    assert!(planned.fetch.is_none());
                    for credential in &planned.dial {
                        let successor = held_now.authorized_successor() == Some(credential);
                        assert!(held_now.states_active_keys(credential) || successor);
                        assert_eq!(credential.endpoint(), &place(at));
                        assert_ne!(Some(credential.transport_commitment()), held_now.retired());
                        assert_ne!(
                            held_now
                                .pending_successor()
                                .map(VerifiedCredential::transport_commitment),
                            Some(credential.transport_commitment())
                        );
                    }
                    // A fetch due replaces the dial.
                    let again = plan(&held, &place(at), true);
                    if !planned.is_empty() {
                        assert!(again.fetch.is_some() && again.dial.is_empty());
                    }
                }
            }
        }
    }

    #[test]
    fn a_card_held_alone_is_fetched_at_the_confirmed_endpoint() {
        let held = HeldIdentity::of_card(&card(&bob(1, 1, 1)));
        assert_eq!(plan(&held, &place(1), false), fetches(card(&bob(1, 1, 1))));
        assert!(plan(&held, &place(2), false).is_empty());
    }

    #[test]
    fn keys_a_handshake_did_not_prove_are_fetched_again() {
        // Section 4.4, initiator check 2: the active credential is fetched
        // again with its card before it is dialed, with the capability the
        // record keeps.
        let held = held(&bob(1, 1, 1));
        assert_eq!(plan(&held, &place(1), true), fetches(card(&bob(1, 1, 1))));
    }

    #[test]
    fn a_record_that_opens_no_session_plans_nothing() {
        let mut held = held(&bob(1, 1, 1));
        let abandonment = KeyEvent::abandonment(BOB.2.head(), &BOB.1).unwrap();
        let mut events = BOB.2.events().to_vec();
        events.push(abandonment);
        let abandoned = KeyLog::new(&BOB.2.identity(), events).unwrap();
        held.take_log(&abandoned).unwrap();
        for refetch in [false, true] {
            let planned = plan(&held, &place(1), refetch);
            assert_eq!(planned.ended, Some(Ended::Abandoned));
            assert!(planned.is_empty());
        }
    }
}
