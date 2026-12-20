//! Several local identities in one installation: T-MI-1 to T-MI-11 of
//! `docs/TEST_PLAN.md`, invariants S39 to S46.

// Test code builds its own inputs.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use core::time::Duration;

use common::{
    Node, befriend, confirm_both, connect, dial_and_answer, keys, node, node_in, request, run,
    send_first, state,
};
use monolith_core::contacts::StoreError;
use monolith_core::identity::{Installation, InstallationError};
use monolith_core::link::{LinkError, dial};
use monolith_core::persist::CommitError;
use monolith_identity::v1::{CompositeSecretKey, Identity};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::contact::RequestMode;
use monolith_protocol::limits::MAX_UNKNOWN_SESSIONS;
use monolith_protocol::v1::{Card, Credential, RecordKind, Standing, VerifiedCredential};
use monolith_session::v1::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};
use monolith_storage::dir::{CrashOutcome, MemoryDir, VAULT, VaultDir};
use monolith_storage::record::IdentityId;
use monolith_storage::v1::{Contents, KitState, RecoveryRecords, StoredChange, StoredIdentity};
use monolith_storage::vault::{KdfParams, Passphrase, Vault};
use monolith_tor::{MockNetwork, OnionService};
use zeroize::Zeroizing;

fn passphrase() -> Passphrase {
    Passphrase::new("identities test").unwrap()
}

fn place(seed: u8) -> OnionServiceKey {
    common::place(seed.wrapping_add(77))
}

/// The credential of the identity of `seed` for the transport keys of the
/// secret `transport`, at `epoch`, reachable at `place(1)`.
fn issued(seed: u8, transport: &[u8; TRANSPORT_SECRET_KEYS_LEN], epoch: u64) -> VerifiedCredential {
    let history = common::history(seed);
    let keys = TransportSecretKeys::from_seed(transport).unwrap();
    Credential::issue(
        history.log.head(),
        &history.authority,
        EndpointEpoch::new(epoch).unwrap(),
        keys.public_keys(),
        &place(1),
    )
    .unwrap()
}

/// What a vault holds of the identity of `seed`, restored from a backup,
/// with the transport keys of `transport` at epoch 1, reachable at
/// `place(endpoint)`.
fn stored(seed: u8, transport: u8, endpoint: u8) -> StoredIdentity {
    let history = common::history(seed);
    StoredIdentity {
        id: IdentityId::generate().unwrap(),
        log: history.log.clone(),
        conflict: None,
        restoring: true,
        kit: KitState::Confirmed,
        authority: Some(CompositeSecretKey::from_seed(&history.authority.to_seed()).unwrap()),
        transport: Zeroizing::new(common::transport_seed(transport)),
        credential: common::credential(seed, transport, 1, place(endpoint)),
        onion_secret: None,
        retired: None,
        change: None,
        request_mode: RequestMode::Invitation,
        label: None,
        invitations: Vec::new(),
        contacts: Vec::new(),
        blocked: Vec::new(),
        declined: Vec::new(),
        recovery: RecoveryRecords::default(),
    }
}

/// The version of the payload of the vault in `dir`.
fn payload_version(dir: &MemoryDir) -> u16 {
    let (_, plaintext, _) = Vault::open(dir.clone(), &passphrase()).unwrap();
    u16::from_be_bytes([plaintext[0], plaintext[1]])
}

#[test]
fn a_vault_of_stage_4_is_left_as_it_is_until_its_first_change() {
    // `docs/STAGE4_1_RECOVERY.md` section 11.3: a vault of payload version 3
    // is read; opened and used without a change, it stays as it is, and a
    // backup of it is a copy of it; its first change writes version 4. A
    // backup of Stage 4 restores to a profile of version 4.
    run(async {
        let dir = MemoryDir::new();
        let contents = Contents {
            identities: vec![stored(1, 1, 1)],
        };
        Vault::create(
            dir.clone(),
            &passphrase(),
            KdfParams::FLOOR,
            &contents.encode_version_3().unwrap(),
        )
        .unwrap();
        let file = || dir.read(VAULT, u64::MAX).unwrap().unwrap();
        let before = file();
        assert_eq!(payload_version(&dir), 3);
        let (installation, _) = Installation::open(Box::new(dir.clone()), &passphrase()).unwrap();
        let identity = installation.identities()[0].clone();
        assert!(identity.is_restoring());
        assert_eq!(identity.request_mode(), RequestMode::Invitation);
        assert_eq!(installation.backup().unwrap().unwrap(), before);
        assert_eq!(file(), before);
        identity.set_request_mode(RequestMode::Open).await.unwrap();
        assert_ne!(file(), before);
        drop((identity, installation));
        assert_eq!(payload_version(&dir), 4);
        let (installation, _) = Installation::open(Box::new(dir.clone()), &passphrase()).unwrap();
        assert_eq!(
            installation.identities()[0].request_mode(),
            RequestMode::Open
        );
        drop(installation);
        let restored = MemoryDir::new();
        drop(
            Installation::restore_backup(Box::new(restored.clone()), &before, &passphrase())
                .unwrap(),
        );
        assert_eq!(payload_version(&restored), 4);
    });
}

/// Writes `contents` as the vault of `dir`.
fn vault(dir: &MemoryDir, contents: &Contents) {
    Vault::create(
        dir.clone(),
        &passphrase(),
        KdfParams::FLOOR,
        &contents.encode().unwrap(),
    )
    .unwrap();
}

/// Two local identities, A and B, in one installation, each with its
/// service on the in-memory Tor.
async fn two(network: &MockNetwork, installation: &Installation) -> (Node, Node) {
    (
        node_in(installation.clone(), network, 1, 1, 1).await,
        node_in(installation.clone(), network, 2, 2, 1).await,
    )
}

#[test]
fn t_mi_1_no_two_local_identities_share_a_key() {
    run(async {
        let installation = Installation::ephemeral();
        installation
            .restore_identity(keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        for (seed, transport, endpoint) in [(1, 9, 9), (9, 1, 9), (9, 9, 1)] {
            assert_eq!(
                installation
                    .restore_identity(keys(seed, transport, 1, place(endpoint)), None)
                    .await
                    .err(),
                Some(InstallationError::Invalid)
            );
        }
        // A vault that holds two identities with one key is refused when
        // it is opened: the same transport keys, or the same endpoint.
        for second in [stored(2, 1, 2), stored(2, 2, 1)] {
            let dir = MemoryDir::new();
            let contents = Contents {
                identities: vec![stored(1, 1, 1), second],
            };
            vault(&dir, &contents);
            assert_eq!(
                Installation::open(Box::new(dir), &passphrase()).err(),
                Some(InstallationError::Invalid)
            );
        }
        // Two that share nothing are opened.
        let dir = MemoryDir::new();
        vault(
            &dir,
            &Contents {
                identities: vec![stored(1, 1, 1), stored(2, 2, 2)],
            },
        );
        assert!(Installation::open(Box::new(dir), &passphrase()).is_ok());
    });
}

#[test]
fn an_identity_is_restored_only_if_the_vault_can_hold_it() {
    // What `restore_identity` accepts is written to the vault, and has to
    // be read back: keys the vault would refuse when it is opened are
    // refused here first. Every identity that was accepted is there after
    // a restart.
    run(async {
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        // Transport keys whose X25519 secret is all zero, as a buffer
        // never filled is.
        let mut zero_transport = keys(1, 1, 1, place(1));
        zero_transport.transport = Zeroizing::new([0; TRANSPORT_SECRET_KEYS_LEN]);
        let mut zero_onion = keys(2, 2, 1, place(2));
        zero_onion.onion = Some(Zeroizing::new([0; 64]));
        // Transport keys other than those the credential states.
        let mut other_transport = keys(3, 3, 1, place(3));
        other_transport.transport = Zeroizing::new(common::transport_seed(30));
        // Authority keys of another identity.
        let mut other_authority = keys(6, 6, 1, place(6));
        other_authority.authority =
            Some(CompositeSecretKey::from_seed(&common::history(7).authority.to_seed()).unwrap());
        let mut no_onion = keys(4, 4, 1, place(4));
        no_onion.onion = None;
        // A backup without the authority keys: they are not on the device.
        let mut no_authority = keys(8, 8, 1, place(8));
        no_authority.authority = None;
        let mut accepted = Vec::new();
        for (keys, valid) in [
            (zero_transport, false),
            (zero_onion, false),
            (other_transport, false),
            (other_authority, false),
            (no_onion, true),
            (no_authority, true),
            (keys(5, 5, 7, place(5)), true),
        ] {
            let restored = installation.restore_identity(keys, None).await;
            if valid {
                accepted.push(*restored.unwrap().identity());
            } else {
                assert_eq!(restored.err(), Some(InstallationError::Invalid));
            }
        }
        drop(installation);
        let (reopened, _) =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase()).unwrap();
        let mut found: Vec<_> = reopened
            .identities()
            .iter()
            .map(|identity| *identity.identity())
            .collect();
        found.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        accepted.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(found, accepted);
    });
}

#[test]
fn a_change_to_the_same_public_keys_is_refused_when_the_vault_is_opened() {
    // X25519 clamps the scalar: two secrets that differ only in the bits
    // it clears are one key. A change whose new secret is the old one with
    // such a bit changed, and the same ML-KEM seed, would announce the
    // active keys as their own successor; the vault that holds it is
    // refused. With a bit that counts, it is opened.
    let mut active = [0xC2_u8; TRANSPORT_SECRET_KEYS_LEN];
    active[32..].fill(0x5A);
    let mut low = active;
    low[0] ^= 0x01;
    let mut high = active;
    high[31] &= 0x7F;
    let mut other = active;
    other[1] ^= 0x01;
    for (next, opened) in [(low, false), (high, false), (other, true)] {
        let dir = MemoryDir::new();
        let mut identity = stored(1, 1, 1);
        // A new identity, which signs its credentials.
        identity.restoring = false;
        identity.transport = Zeroizing::new(active);
        identity.credential = issued(1, &active, 1);
        identity.change = Some(StoredChange {
            transport: Zeroizing::new(next),
            credential: issued(1, &next, 2),
            switched: false,
        });
        vault(
            &dir,
            &Contents {
                identities: vec![identity],
            },
        );
        let result = Installation::open(Box::new(dir), &passphrase());
        if opened {
            assert!(result.is_ok());
        } else {
            assert_eq!(result.err(), Some(InstallationError::Invalid));
        }
    }
}

#[test]
fn t_mi_2_and_3_contact_state_belongs_to_one_identity() {
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (mut a, mut b) = two(&network, &installation).await;
        let carol = node(&network, 3).await;
        // Carol is an accepted, verified contact of A.
        befriend(&carol, &mut a).await;
        a.identity
            .set_verified(carol.identity.identity(), true)
            .await
            .unwrap();
        assert_eq!(
            a.identity.kind(carol.identity.identity()),
            RecordKind::Accepted
        );
        // For B she is a stranger.
        assert_eq!(b.identity.kind(carol.identity.identity()), RecordKind::None);
        assert!(b.identity.contact(carol.identity.identity()).is_none());
        carol.identity.import(&b.card()).await.unwrap();
        let (_, answered) = connect(&carol, &mut b).await;
        assert_eq!(answered.unwrap().admission.standing, Standing::None);
        // A pending request at B is not one at A, and a decline at B
        // changes nothing at A.
        b.identity
            .set_request_mode(RequestMode::Open)
            .await
            .unwrap();
        let dave = node(&network, 4).await;
        dave.identity.import(&b.card()).await.unwrap();
        let (asking, answering) = connect(&dave, &mut b).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        send_first(&mut asking, &dave.identity).await;
        let received = answering.link.receive().await.unwrap();
        b.identity.apply(&received).await.unwrap();
        assert_eq!(b.identity.requests().len(), 1);
        assert!(a.identity.requests().is_empty());

        // T-MI-3: blocking Carol at B leaves A's contact with her as it was,
        // and a session of A with her still confirms.
        let before = a.identity.contact(carol.identity.identity()).unwrap();
        b.identity.block(carol.identity.identity()).await.unwrap();
        assert_eq!(
            a.identity.contact(carol.identity.identity()).unwrap(),
            before
        );
        let (carol_link, a_link) = confirm_both(&carol, &mut a).await;
        assert!(!carol_link.is_over() && !a_link.is_over());
    });
}

#[test]
fn t_mi_4_a_capability_of_one_identity_admits_nothing_at_another() {
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (a, mut b) = two(&network, &installation).await;
        let (id_a, card_a) = a.identity.create_invitation(None).await.unwrap();
        // A card of B that carries A's capability: B does not know it.
        let carrying: Card = b.card().with_capability(card_a.capability().cloned());
        let carol = node(&network, 3).await;
        carol.identity.import(&carrying).await.unwrap();
        let (asking, answering) = dial_and_answer(&carol, carrying.identity(), &mut b).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        send_first(&mut asking, &carol.identity).await;
        let received = answering.link.receive().await.unwrap();
        let applied = b.identity.apply(&received).await.unwrap();
        assert_eq!(
            applied.request,
            Some(Err(monolith_core::requests::Dropped::Capability))
        );
        // Revoking it at A changes nothing at B.
        let (_, card_b) = b.identity.create_invitation(None).await.unwrap();
        a.identity.revoke_invitation(id_a).await.unwrap();
        assert_eq!(b.identity.invitations().len(), 1);
        let dave = node(&network, 4).await;
        dave.identity.import(&card_b).await.unwrap();
        let (asking, answering) = dial_and_answer(&dave, card_b.identity(), &mut b).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        send_first(&mut asking, &dave.identity).await;
        let received = answering.link.receive().await.unwrap();
        let applied = b.identity.apply(&received).await.unwrap();
        assert_eq!(applied.request, Some(Ok(())));
    });
}

#[test]
fn t_mi_10_a_session_of_one_identity_changes_nothing_at_another() {
    // Carol asks A for contact on a session of A. What she sent is applied
    // to A's state, never to B's, even if the caller hands B the session:
    // a session belongs to the identity whose store admitted it.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (mut a, b) = two(&network, &installation).await;
        a.identity
            .set_request_mode(RequestMode::Open)
            .await
            .unwrap();
        b.identity
            .set_request_mode(RequestMode::Open)
            .await
            .unwrap();
        let carol = node(&network, 3).await;
        carol.identity.import(&a.card()).await.unwrap();
        let (asking, answering) = connect(&carol, &mut a).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        send_first(&mut asking, &carol.identity).await;
        let received = answering.link.receive().await.unwrap();
        assert!(b.identity.apply(&received).await.is_err());
        assert!(b.identity.requests().is_empty());
        assert_eq!(b.identity.kind(carol.identity.identity()), RecordKind::None);
        let applied = a.identity.apply(&received).await.unwrap();
        assert_eq!(applied.request, Some(Ok(())));
        assert_eq!(a.identity.requests().len(), 1);
        // Nor at an identity made again from A's keys: the session belongs
        // to the store that admitted it, which is gone.
        let endpoint = a.identity.endpoint();
        installation.delete_identity(&a.identity).await.unwrap();
        let again = installation
            .restore_identity(keys(1, 1, 1, endpoint), None)
            .await
            .unwrap();
        again.set_request_mode(RequestMode::Open).await.unwrap();
        assert_eq!(
            again.apply(&received).await.err(),
            Some(StoreError::OtherIdentity)
        );
        assert!(again.requests().is_empty());
    });
}

#[test]
fn t_mi_7_strangers_at_one_identity_change_nothing_at_another() {
    // A flood of strangers at B fills B's budget; A's budget and what A
    // answers do not change.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (mut a, mut b) = two(&network, &installation).await;
        let mut kept = Vec::new();
        for seed in 30..30 + u8::try_from(MAX_UNKNOWN_SESSIONS).unwrap() + 3 {
            let stranger = node(&network, seed).await;
            stranger.identity.import(&b.card()).await.unwrap();
            kept.push(connect(&stranger, &mut b).await);
        }
        assert_eq!(b.identity.strangers().free(), 0);
        assert_eq!(a.identity.strangers().free(), MAX_UNKNOWN_SESSIONS);
        // A stranger at A is answered exactly as before.
        let stranger = node(&network, 50).await;
        stranger.identity.import(&a.card()).await.unwrap();
        let (asking, answering) = connect(&stranger, &mut a).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        assert!(answering.link.holds_unknown_slot());
        asking
            .link
            .send(&request(&stranger.card(), None))
            .await
            .unwrap();
        let received = answering.link.receive().await.unwrap();
        assert_eq!(
            received.actions,
            vec![
                monolith_protocol::v1::session::Action::SendClose,
                monolith_protocol::v1::session::Action::ConsiderRequest
            ]
        );
        drop(kept);
    });
}

#[test]
fn t_mi_8_every_dial_names_its_identity() {
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (a, b) = two(&network, &installation).await;
        let mut carol = node(&network, 3).await;
        // Only A holds Carol: A's dial reaches her with A's party; B's dial
        // of the same card finds no record of B's and opens no stream.
        a.identity.import(&carol.card()).await.unwrap();
        let card = carol.card();
        let (dialed, answered) = dial_and_answer(&a, card.identity(), &mut carol).await;
        assert_eq!(
            answered.unwrap().link.session().peer(),
            a.identity.identity()
        );
        assert_eq!(dialed.unwrap().link.session().local_card(), &a.card());
        let dialed = dial(&b.tor, &b.budgets, &b.identity, card.identity(), || true).await;
        assert!(matches!(dialed.err(), Some(LinkError::Refused(_))));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), carol.service.accept())
                .await
                .is_err()
        );
    });
}

#[test]
fn a_deleted_identity_admits_nobody_and_changes_nothing() {
    // B is deleted while Carol still holds it as a contact. B dials
    // nobody and answers nobody, refuses every change, and nothing of it
    // is in the vault: a deletion is not undone by a write that no longer
    // holds the identity.
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let (a, mut b) = two(&network, &installation).await;
        let mut carol = node(&network, 3).await;
        befriend(&carol, &mut b).await;
        installation.delete_identity(&b.identity).await.unwrap();
        assert!(b.identity.is_closed());
        assert!(b.identity.onion_secret().is_none());

        // B dials nobody: it has no party to dial with, and no stream is
        // opened.
        assert_eq!(
            dial(
                &b.tor,
                &b.budgets,
                &b.identity,
                carol.identity.identity(),
                || true
            )
            .await
            .err(),
            Some(LinkError::Storage(CommitError::Failed))
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), carol.service.accept())
                .await
                .is_err()
        );
        // Carol dials B: B answers nobody, and Carol's link ends.
        let (dialed, answered) = connect(&carol, &mut b).await;
        assert!(answered.is_err());
        if let Ok(mut dialed) = dialed {
            assert!(dialed.link.receive().await.is_err());
        }

        let other = node(&network, 4).await;
        assert_eq!(
            b.identity.create_invitation(None).await.err(),
            Some(StoreError::Failed)
        );
        assert_eq!(
            b.identity.import(&other.card()).await.err(),
            Some(StoreError::Failed)
        );
        assert_eq!(
            b.identity.block(other.identity.identity()).await.err(),
            Some(StoreError::Failed)
        );
        // Refused before anything is changed, also in memory.
        assert_eq!(
            b.identity.set_request_mode(RequestMode::Open).await.err(),
            Some(StoreError::Failed)
        );
        assert_eq!(b.identity.request_mode(), RequestMode::Invitation);

        let after = state(&installation);
        assert_eq!(after.identities.len(), 1);
        assert_eq!(&after.identities[0].identity, a.identity.identity());
        drop((a, b, installation));
        let reopened =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase())
                .unwrap()
                .0;
        assert_eq!(state(&reopened), after);
    });
}

#[test]
fn a_deleted_identity_hands_out_no_secret() {
    // Once B is deleted, nothing that holds or uses one of its secrets is
    // handed out any more: no card signed with its identity key for a
    // capability, no capability, no party with its transport key to dial
    // or answer with, no Onion Service secret. A stays as it was.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (a, b) = two(&network, &installation).await;
        let carol = node(&network, 3).await;
        b.identity.import(&carol.card()).await.unwrap();
        a.identity.import(&carol.card()).await.unwrap();
        let (invitation, _) = b.identity.create_invitation(None).await.unwrap();
        let (kept, _) = a.identity.create_invitation(None).await.unwrap();
        installation.delete_identity(&b.identity).await.unwrap();
        assert_eq!(
            b.identity.invitation_card(invitation).err(),
            Some(StoreError::Failed)
        );
        assert!(b.identity.invitations().is_empty());
        assert!(b.identity.dial_plan(carol.identity.identity()).is_none());
        assert!(common::answers_nobody(&b.identity).await);
        assert!(b.identity.onion_secret().is_none());
        assert!(a.identity.invitation_card(kept).is_ok());
        assert!(a.identity.dial_plan(carol.identity.identity()).is_some());
        assert!(a.identity.dial_plan(carol.identity.identity()).is_some());
        assert!(a.identity.onion_secret().is_some());
    });
}

#[test]
fn a_session_that_outlives_its_deleted_identity_changes_nothing() {
    // Carol, a stranger, has a session with B and has not spoken yet when
    // B is deleted. Her request then arrives: B queues nothing.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (_a, mut b) = two(&network, &installation).await;
        b.identity
            .set_request_mode(RequestMode::Open)
            .await
            .unwrap();
        let carol = node(&network, 3).await;
        carol.identity.import(&b.card()).await.unwrap();
        let (asking, answering) = connect(&carol, &mut b).await;
        let (mut asking, mut answering) = (asking.unwrap(), answering.unwrap());
        installation.delete_identity(&b.identity).await.unwrap();
        send_first(&mut asking, &carol.identity).await;
        let received = answering.link.receive().await.unwrap();
        assert_eq!(
            b.identity.apply(&received).await.err(),
            Some(StoreError::Failed)
        );
        assert!(b.identity.requests().is_empty());
    });
}

#[test]
fn a_dial_that_waited_for_its_slot_while_the_identity_was_deleted_opens_no_stream() {
    // B's dial waits for the only dial slot. B is deleted meanwhile; when
    // the slot frees, the dial ends without opening a stream.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (_a, mut b) = two(&network, &installation).await;
        let mut carol = node(&network, 3).await;
        b.identity.import(&carol.card()).await.unwrap();
        b.budgets = monolith_core::budget::Budgets::with_limits(16, 256, 1);
        let held = b.budgets.dial().await.unwrap();
        let contact = *carol.identity.identity();
        let dialing = {
            let identity = b.identity.clone();
            let budgets = b.budgets.clone();
            let tor = network.backend();
            tokio::spawn(async move {
                dial(&tor, &budgets, &identity, &contact, || true)
                    .await
                    .err()
            })
        };
        tokio::task::yield_now().await;
        installation.delete_identity(&b.identity).await.unwrap();
        drop(held);
        assert_eq!(
            dialing.await.unwrap(),
            Some(LinkError::Storage(CommitError::Failed))
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), carol.service.accept())
                .await
                .is_err()
        );
    });
}

#[test]
fn t_mi_9_deleting_one_identity_leaves_the_other_as_it_was() {
    run(async {
        let network = MockNetwork::new();
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let (mut a, mut b) = two(&network, &installation).await;
        let carol = node(&network, 3).await;
        befriend(&carol, &mut a).await;
        befriend(&carol, &mut b).await;
        a.identity.create_invitation(None).await.unwrap();
        b.identity.create_invitation(None).await.unwrap();
        b.identity.block(&common::identity_of(9)).await.unwrap();
        // B has a session with Carol when it is deleted: it is withdrawn.
        let (_carol_link, b_link) = confirm_both(&carol, &mut b).await;
        let a_before = state(&installation)
            .identities
            .into_iter()
            .find(|held| &held.identity == a.identity.identity())
            .unwrap();
        installation.delete_identity(&b.identity).await.unwrap();
        assert!(b_link.is_withdrawn());
        let after = state(&installation);
        assert_eq!(after.identities, vec![a_before]);
        // Durable: a new process finds A alone, as it was.
        drop((a, b, installation));
        let reopened =
            Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase())
                .unwrap()
                .0;
        assert_eq!(state(&reopened), after);
        // A copy of the vault is a backup of every identity in it, with its
        // keys, capabilities and contacts together.
        let copy = MemoryDir::new();
        let bytes = dir.read(VAULT, u64::MAX).unwrap().unwrap();
        copy.write_new(VAULT, &bytes).unwrap();
        let restored = Installation::open(Box::new(copy), &passphrase()).unwrap().0;
        assert_eq!(state(&restored), after);
    });
}

#[test]
fn a_new_identity_is_listed_only_once_it_is_durable() {
    // An identity being created is listed nowhere until its write is done,
    // also when the creation is cancelled; after a crash before that, it
    // does not exist.
    run(async {
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        dir.hold_writes();
        let released = common::Released(&dir);
        let creating = installation.clone();
        let create = tokio::spawn(async move {
            creating
                .restore_identity(keys(1, 1, 1, place(1)), None)
                .await
        });
        while !dir.write_held() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let id = *keys_identity(1);
        assert!(installation.identities().is_empty());
        assert!(installation.identity(&id).is_none());
        let crashed = dir.restart(CrashOutcome::ALL[0]);
        create.abort();
        assert!(create.await.unwrap_err().is_cancelled());
        assert!(installation.identities().is_empty());
        drop(released);
        tokio::time::timeout(Duration::from_secs(10), async {
            while installation.identity(&id).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        let (reopened, _) = Installation::open(Box::new(crashed), &passphrase()).unwrap();
        assert!(reopened.identities().is_empty());
    });
}

fn keys_identity(seed: u8) -> Box<Identity> {
    Box::new(common::identity_of(seed))
}

#[test]
fn the_change_of_one_identity_counts_for_no_other() {
    // A and B, new identities, both change their transport keys and hold
    // Carol as accepted. A change number of A handed to B records nothing
    // at B.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let mut a = common::fresh_in(installation.clone(), &network).await;
        let mut b = common::fresh_in(installation.clone(), &network).await;
        let mut carol = node(&network, 3).await;
        common::befriend(&a, &mut carol).await;
        common::befriend(&b, &mut carol).await;
        a.identity.begin_change().await.unwrap();
        b.identity.begin_change().await.unwrap();
        assert_ne!(a.identity.change_id(), b.identity.change_id());
        let (mut a_link, _carol_link) = confirm_both(&a, &mut carol).await;
        let of_a = a.identity.announcement_for(a_link.session_ref()).unwrap();
        let of_a = a_link.announce(of_a).await.unwrap();
        assert!(!b.identity.mark_announced(&of_a).await.unwrap());
        assert!(
            !b.identity
                .switch_change(b.identity.change_id().unwrap(), false)
                .await
                .unwrap()
        );
        let _ = (&mut a, &mut b);
    });
}

#[test]
fn closing_the_installation_ends_the_authority_of_what_it_handed_out() {
    // A keeps its identity and a confirmed link to Carol, and drops its
    // installation. What it kept holds no authority any more: no party,
    // no Onion Service secret, no signed card, no dial, no change, and the
    // link is withdrawn.
    run(async {
        let network = MockNetwork::new();
        let a = node_in(Installation::ephemeral(), &network, 1, 1, 1).await;
        let mut carol = node(&network, 3).await;
        common::befriend(&a, &mut carol).await;
        let (invitation, _) = a.identity.create_invitation(None).await.unwrap();
        let (mut kept_link, _carol_link) = confirm_both(&a, &mut carol).await;
        let kept = a.identity.clone();
        drop(a);
        assert!(common::answers_nobody(&kept).await);
        assert!(kept.onion_secret().is_none());
        assert_eq!(
            kept.invitation_card(invitation).err(),
            Some(StoreError::Failed)
        );
        assert!(kept.dial_plan(carol.identity.identity()).is_none());
        assert_eq!(
            kept.set_request_mode(RequestMode::Open).await.err(),
            Some(StoreError::Failed)
        );
        assert_eq!(
            kept_link.send(&common::chat("after")).await.err(),
            Some(LinkError::Withdrawn)
        );
    });
}

#[test]
fn a_write_under_way_when_the_installation_closes_still_ends() {
    // A change is being written when its wait is given up and the
    // installation is closed. The identity is closed at once; the write
    // goes on, holding the vault and nothing else, and what it wrote is
    // what a new process finds.
    run(async {
        let dir = MemoryDir::new();
        let installation =
            Installation::create(Box::new(dir.clone()), &passphrase(), KdfParams::FLOOR).unwrap();
        let identity = installation
            .restore_identity(keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        dir.hold_writes();
        let released = common::Released(&dir);
        let changing = identity.clone();
        let change =
            tokio::spawn(async move { changing.set_request_mode(RequestMode::Open).await });
        while !dir.write_held() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        change.abort();
        assert!(change.await.unwrap_err().is_cancelled());
        drop(installation);
        assert!(identity.is_closed());
        assert!(common::answers_nobody(&identity).await);
        drop(released);
        let written = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Ok((reopened, _)) =
                    Installation::open(Box::new(dir.restart(CrashOutcome::ALL[0])), &passphrase())
                {
                    if reopened.identities()[0].request_mode() == RequestMode::Open {
                        return;
                    }
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert!(written.is_ok(), "the write under way did not end");
    });
}

#[test]
fn t_mi_11_an_invitation_handle_of_one_identity_is_refused_by_another() {
    // A and B each create an invitation. A's handle given to B, or B's to
    // A, finds nothing: no card, no revocation. Nor does a handle of A
    // after A was deleted and made again from the same keys.
    run(async {
        let network = MockNetwork::new();
        let installation = Installation::ephemeral();
        let (a, b) = two(&network, &installation).await;
        let (of_a, card_a) = a.identity.create_invitation(None).await.unwrap();
        let (of_b, card_b) = b.identity.create_invitation(None).await.unwrap();
        assert_eq!(
            b.identity.invitation_card(of_a).err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            a.identity.invitation_card(of_b).err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            b.identity.revoke_invitation(of_a).await.err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            a.identity.revoke_and_discard(of_b).await.err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(a.identity.invitations().len(), 1);
        assert_eq!(b.identity.invitations().len(), 1);
        assert_eq!(
            a.identity.invitation_card(of_a).unwrap().capability(),
            card_a.capability()
        );
        assert_eq!(
            b.identity.invitation_card(of_b).unwrap().capability(),
            card_b.capability()
        );
        // A made again from its keys, with an invitation of its own.
        let endpoint = a.identity.endpoint();
        installation.delete_identity(&a.identity).await.unwrap();
        let again = installation
            .restore_identity(keys(1, 1, 1, endpoint), None)
            .await
            .unwrap();
        let (_, _) = again.create_invitation(None).await.unwrap();
        assert_eq!(
            again.invitation_card(of_a).err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(
            again.revoke_invitation(of_a).await.err(),
            Some(StoreError::NotFound)
        );
        assert_eq!(again.invitations().len(), 1);
    });
}

#[test]
fn a_deletion_names_the_instance_it_deletes() {
    // A is deleted and made again from the same keys. A second deletion
    // of the first A, late or repeated, finds nothing: it does not delete
    // the identity made again.
    run(async {
        let installation = Installation::ephemeral();
        let first = installation
            .restore_identity(keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        installation.delete_identity(&first).await.unwrap();
        let again = installation
            .restore_identity(keys(1, 1, 1, place(1)), None)
            .await
            .unwrap();
        assert_eq!(
            installation.delete_identity(&first).await.err(),
            Some(InstallationError::Store(StoreError::NotFound))
        );
        assert!(!again.is_closed());
        assert_eq!(installation.identities().len(), 1);
    });
}

#[test]
fn a_closed_identity_shows_the_card_it_answered_with() {
    // A, a new identity, switched to new transport keys, and is deleted.
    // The card it shows is the one it answered with, of the new keys:
    // public, and it grants nothing.
    run(async {
        let installation = Installation::ephemeral();
        let a = installation
            .create_identity(place(1), None, None)
            .await
            .unwrap();
        let successor = a.begin_change().await.unwrap();
        assert!(a.switch_change(a.change_id().unwrap(), true).await.unwrap());
        let successor = Card::for_credential(successor.credential(), None);
        assert_eq!(a.card(), successor);
        installation.delete_identity(&a).await.unwrap();
        assert!(a.is_closed());
        assert_eq!(a.card(), successor);
    });
}
