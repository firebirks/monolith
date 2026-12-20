//! What the tests of the core share: nodes on the in-memory Tor, each an
//! installation with one local identity and a published service, and the
//! steps of a session between two of them.
//!
//! Two kinds of node. [`node`] holds the identity of a seed, the same in
//! every test of one process: its log and keys are made once and restored
//! from, so the node is restoring (`docs/PROTOCOL.md` section 19.3) and
//! signs nothing. Two nodes of one seed are the same identity on two
//! devices, as with a backup. [`fresh_node`] holds a new identity, made as
//! a user makes one: it signs its credentials and changes its transport
//! keys. [`node_signing`] holds the identity of a seed as a new identity's
//! vault holds it: it signs, and another node of the seed can show its old
//! keys again.

// Each test file uses a part of this.
#![allow(dead_code)]

use core::future::Future;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use monolith_core::budget::Budgets;
use monolith_core::contacts::ContactView;
use monolith_core::identity::{
    ChangeState, IdentityMaterial, Installation, KitStanding, LocalIdentity,
};
use monolith_core::link::{Established, Link, LinkError, answer, dial};
use monolith_identity::v1::{
    COMPOSITE_SECRET_KEY_LEN, CompositeSecretKey, Identity, KIT_SECRET_LEN, KeyEvent, KeyLog,
    RecoveryKit,
};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::body::MessageId;
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::contact::RequestMode;
use monolith_protocol::text::{ChatText, DisplayName, IntroductionText};
use monolith_protocol::v1::body::{ContactRequest, Message};
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{Card, Credential, VerifiedCredential};
use monolith_session::v1::{LocalParty, TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};
use monolith_storage::dir::MemoryDir;
use monolith_storage::record::IdentityId;
use monolith_storage::v1::{Contents, KitState, RecoveryRecords, StoredIdentity};
use monolith_storage::vault::{KdfParams, Passphrase, Vault};
use monolith_tor::{
    KeySource, MockNetwork, MockOnionService, MockTorBackend, OnionService, TorBackend,
};
use tokio::io::DuplexStream;
use zeroize::Zeroizing;

pub fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            // A test that waits for something that never comes fails
            // instead of hanging.
            tokio::time::timeout(core::time::Duration::from_secs(120), future)
                .await
                .expect("the test did not end in time")
        })
}

/// As `run`, with time that advances only when every task waits.
pub fn run_paused<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future)
}

/// Runs two futures to completion on the current task.
pub async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = core::pin::pin!(a);
    let mut b = core::pin::pin!(b);
    let (mut out_a, mut out_b) = (None, None);
    core::future::poll_fn(|cx| {
        if out_a.is_none() {
            if let core::task::Poll::Ready(value) = a.as_mut().poll(cx) {
                out_a = Some(value);
            }
        }
        if out_b.is_none() {
            if let core::task::Poll::Ready(value) = b.as_mut().poll(cx) {
                out_b = Some(value);
            }
        }
        if out_a.is_some() && out_b.is_some() {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
    (out_a.unwrap(), out_b.unwrap())
}

/// The keys and the log of the identity of a seed.
pub struct History {
    /// The authority keys of the inception.
    pub authority: CompositeSecretKey,
    /// The kit the inception commits to.
    pub kit: RecoveryKit,
    /// The log of the inception.
    pub log: KeyLog,
}

/// The identity of `seed`, the same in every test of the process.
/// Composite signatures are hedged: the inception is signed once and kept,
/// so that two nodes of one seed hold one log.
pub fn history(seed: u8) -> Arc<History> {
    static MADE: OnceLock<Mutex<HashMap<u8, Arc<History>>>> = OnceLock::new();
    let mut made = MADE.get_or_init(Mutex::default).lock().unwrap();
    made.entry(seed)
        .or_insert_with(|| {
            let authority =
                CompositeSecretKey::from_seed(&[seed; COMPOSITE_SECRET_KEY_LEN]).unwrap();
            let kit = RecoveryKit::from_secret(&[seed ^ 0x33; KIT_SECRET_LEN]).unwrap();
            let inception = KeyEvent::inception(&authority, &kit).unwrap();
            Arc::new(History {
                authority,
                kit,
                log: KeyLog::of_inception(inception).unwrap(),
            })
        })
        .clone()
}

/// The identity of `seed`.
pub fn identity_of(seed: u8) -> Identity {
    history(seed).log.identity()
}

/// The seed of the transport secret keys of `transport`.
pub fn transport_seed(transport: u8) -> [u8; TRANSPORT_SECRET_KEYS_LEN] {
    let mut seed = [transport ^ 0xA5; TRANSPORT_SECRET_KEYS_LEN];
    seed[32..].fill(transport ^ 0x5A);
    seed
}

/// The credential of the identity of `seed` for the transport keys of
/// `transport` at `epoch` and `endpoint`, under its inception. Made once
/// for each, as the history is: two credentials of one epoch that differ
/// in their signature would be two statements.
pub fn credential(
    seed: u8,
    transport: u8,
    epoch: u64,
    endpoint: OnionServiceKey,
) -> VerifiedCredential {
    type Key = (u8, u8, u64, [u8; 32]);
    static MADE: OnceLock<Mutex<HashMap<Key, VerifiedCredential>>> = OnceLock::new();
    let history = history(seed);
    let mut made = MADE.get_or_init(Mutex::default).lock().unwrap();
    made.entry((seed, transport, epoch, *endpoint.as_bytes()))
        .or_insert_with(|| {
            let keys = TransportSecretKeys::from_seed(&transport_seed(transport)).unwrap();
            Credential::issue(
                history.log.head(),
                &history.authority,
                EndpointEpoch::new(epoch).unwrap(),
                keys.public_keys(),
                &endpoint,
            )
            .unwrap()
        })
        .clone()
}

/// What a backup of the identity of `seed` holds, with the transport keys
/// of `transport` at `epoch`, reachable at `endpoint`.
pub fn keys(seed: u8, transport: u8, epoch: u64, endpoint: OnionServiceKey) -> IdentityMaterial {
    let history = history(seed);
    IdentityMaterial {
        log: history.log.clone(),
        authority: Some(CompositeSecretKey::from_seed(&history.authority.to_seed()).unwrap()),
        transport: Zeroizing::new(transport_seed(transport)),
        credential: credential(seed, transport, epoch, endpoint),
        onion: Some(Zeroizing::new([seed; 64])),
    }
}

/// The local party the identity of `seed` would have with the transport
/// keys of `transport`, at `epoch`, reachable at `endpoint`. For a peer
/// that is not run through an installation.
pub fn party(seed: u8, transport: u8, epoch: u64, endpoint: OnionServiceKey) -> LocalParty {
    LocalParty::new(
        TransportSecretKeys::from_seed(&transport_seed(transport)).unwrap(),
        credential(seed, transport, epoch, endpoint),
        history(seed).log.clone(),
    )
    .unwrap()
}

/// An Onion Service key of the seed `seed`.
pub fn place(seed: u8) -> OnionServiceKey {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
    OnionServiceKey::from_bytes(key.as_bytes()).unwrap()
}

/// The fixed endpoint number `seed`, for nodes whose cards have to be the
/// same in two runs.
pub fn fixed_endpoint(seed: u8) -> OnionServiceKey {
    place(seed.wrapping_add(150))
}

/// An endpoint that is not the service of any node.
pub fn elsewhere() -> OnionServiceKey {
    place(0xEE)
}

/// A node as [`node_in`], published at the fixed endpoint `endpoint`, so
/// that its cards are the same in every run on a fresh network.
pub async fn node_fixed(
    installation: Installation,
    network: &MockNetwork,
    seed: u8,
    transport: u8,
    epoch: u64,
    endpoint: OnionServiceKey,
) -> Node {
    let tor = network.backend();
    let service = tor
        .publish_onion(KeySource::Existing {
            secret: monolith_tor::OnionServiceSecret::from_bytes(&[seed; 64]),
            expected: endpoint,
        })
        .await
        .unwrap();
    let identity = installation
        .restore_identity(keys(seed, transport, epoch, endpoint), None)
        .await
        .unwrap();
    Node {
        installation,
        identity,
        tor,
        service,
        budgets: Budgets::new(),
    }
}

/// One node: an installation, one identity in it, and its service on the
/// in-memory Tor.
pub struct Node {
    pub installation: Installation,
    pub identity: Arc<LocalIdentity>,
    pub tor: MockTorBackend,
    pub service: MockOnionService,
    pub budgets: Budgets,
}

impl Node {
    /// The card the node answers with.
    pub fn card(&self) -> Card {
        self.identity.card()
    }

    /// The identity of the node.
    pub fn id(&self) -> Identity {
        *self.identity.identity()
    }
}

/// A node of the identity of `seed`, in an ephemeral installation of its
/// own, with the transport keys of `seed` at epoch 1.
pub async fn node(network: &MockNetwork, seed: u8) -> Node {
    node_with(network, seed, seed, 1).await
}

/// A node of the identity of `seed` with the transport keys of `transport`
/// at `epoch`: the same identity as another node of `seed`, with other
/// keys.
pub async fn node_with(network: &MockNetwork, seed: u8, transport: u8, epoch: u64) -> Node {
    node_in(Installation::ephemeral(), network, seed, transport, epoch).await
}

/// The same, in `installation`.
pub async fn node_in(
    installation: Installation,
    network: &MockNetwork,
    seed: u8,
    transport: u8,
    epoch: u64,
) -> Node {
    let tor = network.backend();
    let service = tor.publish_onion(KeySource::Generate).await.unwrap();
    let identity = installation
        .restore_identity(keys(seed, transport, epoch, *service.service_key()), None)
        .await
        .unwrap();
    Node {
        installation,
        identity,
        tor,
        service,
        budgets: Budgets::new(),
    }
}

/// A new identity, made as a user makes one, in `installation`, published
/// at the fixed endpoint of `seed`. Unlike the identity of [`keys`], it is
/// another identity in every run.
pub async fn fresh_identity(installation: &Installation, seed: u8) -> Arc<LocalIdentity> {
    installation
        .create_identity(
            fixed_endpoint(seed),
            Some(&monolith_tor::OnionServiceSecret::from_bytes(&[seed; 64])),
            None,
        )
        .await
        .unwrap()
}

/// A node of the identity of `seed` that signs as a new identity does, with
/// the transport keys of `transport` at `epoch`, at the fixed endpoint of
/// `seed`, in an installation of its own that writes to memory. Its vault
/// is written with these keys before it is opened: the identity is not
/// restoring, the user confirmed its kit, and a node of the same numbers
/// ([`node_fixed`]) shows its keys again once it no longer answers there.
pub async fn node_signing(network: &MockNetwork, seed: u8, transport: u8, epoch: u64) -> Node {
    let endpoint = fixed_endpoint(seed);
    let history = history(seed);
    let stored = StoredIdentity {
        id: IdentityId::generate().unwrap(),
        log: history.log.clone(),
        conflict: None,
        restoring: false,
        kit: KitState::Confirmed,
        authority: Some(CompositeSecretKey::from_seed(&history.authority.to_seed()).unwrap()),
        transport: Zeroizing::new(transport_seed(transport)),
        credential: credential(seed, transport, epoch, endpoint),
        onion_secret: Some(Zeroizing::new([seed; 64])),
        retired: None,
        change: None,
        request_mode: RequestMode::default(),
        label: None,
        invitations: Vec::new(),
        contacts: Vec::new(),
        blocked: Vec::new(),
        declined: Vec::new(),
        recovery: RecoveryRecords::default(),
    };
    let dir = MemoryDir::new();
    let passphrase = Passphrase::new(SIGNING_PASSPHRASE).unwrap();
    let contents = Contents {
        identities: vec![stored],
    };
    Vault::create(
        dir.clone(),
        &passphrase,
        KdfParams::FLOOR,
        &contents.encode().unwrap(),
    )
    .unwrap();
    let (installation, _) = Installation::open(Box::new(dir), &passphrase).unwrap();
    let identity = installation.identities()[0].clone();
    assert!(!identity.is_restoring());
    let tor = network.backend();
    let service = tor
        .publish_onion(KeySource::Existing {
            secret: monolith_tor::OnionServiceSecret::from_bytes(&[seed; 64]),
            expected: endpoint,
        })
        .await
        .unwrap();
    Node {
        installation,
        identity,
        tor,
        service,
        budgets: Budgets::new(),
    }
}

/// The passphrase of the vault of a node made by [`node_signing`].
pub const SIGNING_PASSPHRASE: &str = "signing node";

/// A copy of the vault of `node`, made by [`node_signing`]: a backup of its
/// profile as it is now.
pub fn backup_of(node: &Node) -> Vec<u8> {
    node.installation.backup().unwrap().unwrap()
}

/// The node of `seed` restored from `backup`, a copy of the vault of a node
/// of the same seed made by [`node_signing`] ([`backup_of`]), on another
/// device: its identity is restoring, with the contacts the copy holds,
/// and answers at the fixed endpoint of `seed`. The node the copy was made
/// from must no longer answer there.
pub async fn node_from_backup(network: &MockNetwork, seed: u8, backup: &[u8]) -> Node {
    node_from_backup_in(network, seed, backup, MemoryDir::new()).await
}

/// [`node_from_backup`], with its profile in `dir`.
pub async fn node_from_backup_in(
    network: &MockNetwork,
    seed: u8,
    backup: &[u8],
    dir: MemoryDir,
) -> Node {
    let passphrase = Passphrase::new(SIGNING_PASSPHRASE).unwrap();
    let (installation, _) =
        Installation::restore_backup(Box::new(dir), backup, &passphrase).unwrap();
    assert!(installation.identities()[0].is_restoring());
    published(network, seed, installation).await
}

/// The node of `seed` whose profile, under the passphrase of
/// [`node_signing`], is in `dir`, opened again: a restart.
pub async fn node_reopened(network: &MockNetwork, seed: u8, dir: MemoryDir) -> Node {
    let passphrase = Passphrase::new(SIGNING_PASSPHRASE).unwrap();
    let (installation, _) = Installation::open(Box::new(dir), &passphrase).unwrap();
    published(network, seed, installation).await
}

/// The first identity of `installation`, published at the fixed endpoint
/// of `seed`.
async fn published(network: &MockNetwork, seed: u8, installation: Installation) -> Node {
    let identity = installation.identities()[0].clone();
    let tor = network.backend();
    let service = tor
        .publish_onion(KeySource::Existing {
            secret: monolith_tor::OnionServiceSecret::from_bytes(&[seed; 64]),
            expected: fixed_endpoint(seed),
        })
        .await
        .unwrap();
    Node {
        installation,
        identity,
        tor,
        service,
        budgets: Budgets::new(),
    }
}

/// A node with a new identity, made as a user makes one, in an ephemeral
/// installation of its own.
pub async fn fresh_node(network: &MockNetwork) -> Node {
    fresh_in(Installation::ephemeral(), network).await
}

/// The same, in `installation`.
pub async fn fresh_in(installation: Installation, network: &MockNetwork) -> Node {
    let tor = network.backend();
    let mut service = tor.publish_onion(KeySource::Generate).await.unwrap();
    let secret = service.take_generated_secret();
    let identity = installation
        .create_identity(*service.service_key(), secret.as_ref(), None)
        .await
        .unwrap();
    Node {
        installation,
        identity,
        tor,
        service,
        budgets: Budgets::new(),
    }
}

pub type End = Result<Established<DuplexStream>, LinkError>;

/// `from` dials `contact`; `to` answers the stream on its service. A dial
/// that ends before `to` took a stream leaves nothing to answer: the
/// answer is then `LinkError::Stream`, and nothing waits for a stream that
/// never comes.
pub async fn dial_and_answer(from: &Node, contact: &Identity, to: &mut Node) -> (End, End) {
    dial_and_answer_meanwhile(from, contact, to, async {}).await
}

/// The same, with `meanwhile` run once `to` took the stream and before it
/// answers: the dial is past its dial plan, and its admission reads the
/// record as `meanwhile` left it.
pub async fn dial_and_answer_meanwhile<F: Future<Output = ()>>(
    from: &Node,
    contact: &Identity,
    to: &mut Node,
    meanwhile: F,
) -> (End, End) {
    let identity = to.identity.clone();
    let budgets = to.budgets.clone();
    let service = &mut to.service;
    let accepted = core::cell::Cell::new(false);
    let mut answering = core::pin::pin!(async {
        let stream = service.accept().await.unwrap();
        accepted.set(true);
        meanwhile.await;
        answer(stream, &budgets, &identity).await
    });
    let mut dialing = core::pin::pin!(dial(
        &from.tor,
        &from.budgets,
        &from.identity,
        contact,
        || true
    ));
    let (mut dialed, mut answered) = (None, None);
    core::future::poll_fn(|cx| {
        if dialed.is_none() {
            if let core::task::Poll::Ready(value) = dialing.as_mut().poll(cx) {
                dialed = Some(value);
            }
        }
        if answered.is_none() {
            if let core::task::Poll::Ready(value) = answering.as_mut().poll(cx) {
                answered = Some(value);
            }
        }
        if dialed.is_some() && answered.is_none() && !accepted.get() {
            answered = Some(Err(LinkError::Stream));
        }
        if dialed.is_some() && answered.is_some() {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
    (dialed.unwrap(), answered.unwrap())
}

/// `from` dials `to`.
pub async fn connect(from: &Node, to: &mut Node) -> (End, End) {
    let contact = to.id();
    dial_and_answer(from, &contact, to).await
}

pub fn chat(text: &str) -> Message {
    Message::ChatMessage {
        id: MessageId::from_bytes([1; 16]),
        text: ChatText::new(text).unwrap(),
    }
}

/// A contact request with `card`, carrying `invitation`.
pub fn request(card: &Card, invitation: Option<InvitationCapability>) -> Message {
    Message::ContactRequest(Box::new(ContactRequest {
        card: card.clone(),
        invitation,
        display_name: DisplayName::new("Peer").unwrap(),
        introduction: IntroductionText::new("hello").unwrap(),
    }))
}

/// Sends what the session logic asked for when the session authenticated.
pub async fn send_first(end: &mut Established<DuplexStream>, _identity: &LocalIdentity) {
    for action in end.first.clone() {
        match action {
            Action::SendContactAccept => end.link.send(&Message::ContactAccept).await.unwrap(),
            Action::SendContactRequest => {
                // A request carries the card and the capability of its
                // session, and no other.
                let card = end.link.session().local_card().clone();
                let invitation = end.link.session().invitation().cloned();
                end.link.send(&request(&card, invitation)).await.unwrap();
            }
            _ => {}
        }
    }
}

/// Receives one message on `link`, applies it to the store of `identity`
/// and carries out its visible actions, as the runtime does. Returns what
/// was received.
pub async fn step(
    link: &mut Link<DuplexStream>,
    identity: &LocalIdentity,
) -> Result<monolith_core::link::Arrived, LinkError> {
    let received = link.receive().await?;
    let applied = identity.apply(&received).await;
    for action in &received.actions {
        match action {
            Action::SendContactAccept => {
                let _ = link.send(&Message::ContactAccept).await;
            }
            Action::SendLogPage(from) => {
                let local = link.session().local_card().clone();
                if let Some(log) = identity.presented_log(&local) {
                    let _ = link.send_log_page(*from, &log).await;
                }
            }
            _ => {}
        }
    }
    if let Some(from) = applied
        .ok()
        .and_then(|applied| applied.announced)
        .and_then(|announced| announced.ask)
    {
        let _ = link.ask_log(&received, from).await;
    }
    Ok(received)
}

/// Runs a session from `a` to `b` until both are confirmed: what makes a
/// requested contact accepted on both sides. Returns the two links.
pub async fn confirm_both(a: &Node, b: &mut Node) -> (Link<DuplexStream>, Link<DuplexStream>) {
    let (a_end, b_end) = connect(a, b).await;
    let (mut a_end, mut b_end) = (a_end.unwrap(), b_end.unwrap());
    send_first(&mut a_end, &a.identity).await;
    send_first(&mut b_end, &b.identity).await;
    let (mut a_link, mut b_link) = (a_end.link, b_end.link);
    let a_identity = a.identity.clone();
    let b_identity = b.identity.clone();
    let a_side = async {
        loop {
            let received = step(&mut a_link, &a_identity).await.unwrap();
            if received.actions.contains(&Action::Confirmed) {
                break;
            }
        }
    };
    let b_side = async {
        loop {
            let received = step(&mut b_link, &b_identity).await.unwrap();
            if received.actions.contains(&Action::Confirmed) {
                break;
            }
        }
    };
    both(a_side, b_side).await;
    (a_link, b_link)
}

/// Makes `a` and `b` accepted contacts of each other through the protocol:
/// each imports the other's card, one session confirms both, and it is
/// closed.
pub async fn befriend(a: &Node, b: &mut Node) {
    a.identity.import(&b.card()).await.unwrap();
    b.identity.import(&a.card()).await.unwrap();
    let (a_link, mut b_link) = confirm_both(a, b).await;
    a_link.close().await.unwrap();
    let _ = b_link.receive().await;
}

/// Everything durable an installation holds, as its public interface
/// shows it. Session counts are left out: sessions do not survive a
/// restart.
#[derive(Debug, PartialEq, Eq)]
pub struct State {
    pub identities: Vec<IdentityState>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityState {
    pub identity: Identity,
    pub log: KeyLog,
    pub restoring: bool,
    pub kit: KitStanding,
    pub card: Card,
    pub endpoint: OnionServiceKey,
    pub change: ChangeState,
    pub successor: Option<VerifiedCredential>,
    pub request_mode: RequestMode,
    pub invitations: Vec<(Option<DisplayName>, Vec<u8>)>,
    pub known: Vec<(Identity, ContactView)>,
    pub has_onion_secret: bool,
}

pub fn state(installation: &Installation) -> State {
    let mut identities: Vec<IdentityState> = installation
        .identities()
        .iter()
        .map(|identity| {
            let mut invitations: Vec<(Option<DisplayName>, Vec<u8>)> = identity
                .invitations()
                .into_iter()
                .map(|(invitation, label)| {
                    (
                        label,
                        identity
                            .invitation_card(invitation)
                            .unwrap()
                            .encode()
                            .to_vec(),
                    )
                })
                .collect();
            invitations.sort_by(|a, b| a.1.cmp(&b.1));
            IdentityState {
                identity: *identity.identity(),
                log: identity.log(),
                restoring: identity.is_restoring(),
                kit: identity.kit(),
                card: identity.card(),
                endpoint: identity.endpoint(),
                change: identity.change(),
                successor: identity.successor(),
                request_mode: identity.request_mode(),
                invitations,
                known: identity
                    .known()
                    .into_iter()
                    .map(|remote| {
                        let mut view = identity.contact(&remote).unwrap();
                        view.sessions = 0;
                        (remote, view)
                    })
                    .collect(),
                has_onion_secret: identity.onion_secret().is_some(),
            }
        })
        .collect();
    identities.sort_by(|a, b| a.identity.as_bytes().cmp(b.identity.as_bytes()));
    State { identities }
}

/// Lets held writes go on when dropped, also when an assertion fails, so
/// that a failing test ends instead of waiting for a write it held.
pub struct Released<'a>(pub &'a MemoryDir);

impl Drop for Released<'_> {
    fn drop(&mut self) {
        self.0.release_writes();
    }
}

/// Waits until `dir` holds a write.
pub async fn held(dir: &MemoryDir) {
    while !dir.write_held() {
        tokio::time::sleep(core::time::Duration::from_millis(1)).await;
    }
}

/// `a`, in a change of its transport keys, announces the new credential to
/// `b` on a session of its old keys and records that, as a node does.
/// Returns whether the record was made.
pub async fn announce(a: &Node, b: &mut Node) -> bool {
    let (mut a_link, _b_link) = confirm_both(a, b).await;
    let announcement = a
        .identity
        .announcement_for(a_link.session_ref())
        .expect("an announcement is due");
    let sent = a_link.announce(announcement).await.unwrap();
    a.identity.mark_announced(&sent).await.unwrap()
}

/// The request of `sender` waiting at `identity`, to answer it.
pub fn request_of(
    identity: &LocalIdentity,
    sender: &Identity,
) -> monolith_core::requests::RequestId {
    identity
        .requests()
        .into_iter()
        .find(|request| request.identity() == sender)
        .expect("a request of the sender waits")
        .id
}

/// Returns true if `identity` refuses to answer a stream at once, before
/// it reads anything: it is closed, and has no party to answer with.
pub async fn answers_nobody(identity: &LocalIdentity) -> bool {
    let (stream, _peer) = tokio::io::duplex(1024);
    matches!(
        answer(stream, &Budgets::new(), identity).await.err(),
        Some(LinkError::Storage(
            monolith_core::persist::CommitError::Failed
        ))
    )
}
