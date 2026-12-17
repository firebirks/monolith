//! Identities, credentials and connected sessions for tests.
//!
//! Handshakes run with fixed randomness, so that two runs between the same
//! parties write the same bytes. Signatures are not deterministic, and
//! signing is slow without optimization: what was signed once is kept for
//! the tests that follow.

use core::time::Duration;
use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Instant;

use monolith_identity::v1::{CompositeSecretKey, Identity, KeyEvent, KeyLog, RecoveryKit};
use monolith_identity::{EndpointEpoch, OnionServiceKey};
use monolith_protocol::body::{FileChunk, MessageId, TransferId};
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::text::{ChatText, DisplayName, Filename, IntroductionText, ProfileText};
use monolith_protocol::v1::body::{ContactRequest, EndpointUpdate, Message};
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    Admission, Card, Credential, HeldIdentity, LogPage, MessageType, PagePlace, PeerRecord,
    RecordView, SessionState, Standing, VerifiedCredential,
};

use super::engine::MessageRandomness;
use super::session::SessionLimits;
use super::{
    AuthenticatedSession, Authentication, ClaimedPeer, Confirmation, FETCH_REQUEST_LEN,
    HandshakeInitiator, HandshakeResponder, HandshakeResponderFinal, InboundAdmission, InboundLog,
    InboundPeer, InboundStream, LocalParty, MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN,
    OutboundAdmission, OutboundLog, OutboundPeer, Received, StreamStart, TransportSecretKeys,
    UnconfirmedPeer,
};
use crate::SessionError;

/// The events an identity signed: the first `shared` are those of Alice,
/// the others its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct History {
    branch: u8,
    shared: u8,
}

/// The initiator in most tests.
pub(crate) const ALICE: History = History {
    branch: 0x10,
    shared: 0,
};

/// Alice's identity with a second history from the event 1 on.
pub(crate) const ALICE_FORKED: History = History {
    branch: 0x11,
    shared: 1,
};

/// The responder in most tests.
pub(crate) const BOB: History = History {
    branch: 0x51,
    shared: 0,
};

/// A third party.
pub(crate) const MALLORY: History = History {
    branch: 0x77,
    shared: 0,
};

/// The transport keys, or the endpoint, an identity uses unless a test says
/// otherwise.
pub(crate) const OWN: u8 = 0;

/// Transport keys, or an endpoint, that no identity uses on its own.
pub(crate) const OTHER: u8 = 0x99;

/// Values that are made once and copied out.
struct Cache<K, V>(LazyLock<Mutex<HashMap<K, V>>>);

impl<K: Eq + Hash, V: Clone> Cache<K, V> {
    const fn new() -> Self {
        Self(LazyLock::new(|| Mutex::new(HashMap::new())))
    }

    /// The value is made without the lock held, so that making one may need
    /// another. Two threads may make the same one, and then the first one
    /// kept is what both get: a signature is not the same twice.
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
            .entry(key)
            .or_insert(value)
            .clone()
    }
}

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

    pub(crate) fn authority(self, n: u8) -> CompositeSecretKey {
        CompositeSecretKey::from_seed(&self.seed(n)).unwrap()
    }

    /// The kit that rotates from the state at `n`.
    fn kit(self, n: u8) -> RecoveryKit {
        RecoveryKit::from_secret(&self.seed(n)).unwrap()
    }

    /// The first `count` events.
    pub(crate) fn log(self, count: u8) -> KeyLog {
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
            let before = if count - 1 <= self.shared {
                ALICE.log(count - 1)
            } else {
                self.log(count - 1)
            };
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
    pub(crate) fn ended(self, count: u8) -> KeyLog {
        static MADE: Cache<(History, u8), KeyLog> = Cache::new();
        MADE.get((self, count), || {
            let before = self.log(count);
            let event = KeyEvent::abandonment(before.head(), &self.kit(count - 1));
            before.followed_by(event.unwrap()).unwrap()
        })
    }

    pub(crate) fn identity(self) -> Identity {
        self.log(1).identity()
    }

    fn or_own(self, value: u8) -> u8 {
        if value == OWN { self.branch } else { value }
    }

    /// The credential under the event `n` with the transport keys `key`, at
    /// `epoch` and the endpoint `place`.
    pub(crate) fn credential(self, n: u8, key: u8, epoch: u64, place: u8) -> VerifiedCredential {
        static MADE: Cache<(History, u8, u8, u64, u8), VerifiedCredential> = Cache::new();
        let (key, place) = (self.or_own(key), self.or_own(place));
        MADE.get((self, n, key, epoch, place), || {
            Credential::issue(
                self.log(n + 1).head(),
                &self.authority(n),
                EndpointEpoch::new(epoch).unwrap(),
                transport_secret(key).public_keys(),
                &endpoint(place),
            )
            .unwrap()
        })
    }

    /// The secret transport keys the identity uses unless a test says
    /// otherwise.
    pub(crate) fn transport(self) -> TransportSecretKeys {
        transport_secret(self.branch)
    }

    /// The secret keys that the own credentials of `of` state.
    pub(crate) fn transport_of(self, of: History) -> TransportSecretKeys {
        of.transport()
    }

    /// A second event 1 for this identity, signed with its first kit by
    /// somebody else who holds it.
    pub(crate) fn forked_event(self) -> KeyEvent {
        KeyEvent::rotation(
            self.log(1).head(),
            &self.kit(0),
            ALICE_FORKED.authority(9).public_key(),
            &ALICE_FORKED.kit(9),
        )
        .unwrap()
    }

    /// The local side of this identity after `count` events, with a
    /// credential under the last of them.
    pub(crate) fn party(self, count: u8, key: u8, epoch: u64) -> LocalParty {
        LocalParty::new(
            transport_secret(self.or_own(key)),
            self.credential(count - 1, key, epoch, OWN),
            self.log(count),
        )
        .unwrap()
    }
}

/// The transport keys of a seed. They differ from the keys of the identity,
/// as both are generated independently.
pub(crate) fn transport_secret(seed: u8) -> TransportSecretKeys {
    let mut bytes = [seed ^ 0xA5; 96];
    bytes[32..].fill(seed ^ 0x5A);
    TransportSecretKeys::from_seed(&bytes).unwrap()
}

pub(crate) fn endpoint(seed: u8) -> OnionServiceKey {
    static MADE: Cache<u8, OnionServiceKey> = Cache::new();
    MADE.get(seed, || {
        let key = CompositeSecretKey::from_seed(&[seed ^ 0x3C; 64]).unwrap();
        OnionServiceKey::from_bytes(key.public_key().ed25519_component()).unwrap()
    })
}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// The moment every test session begins.
pub(crate) fn start() -> Instant {
    *START
}

/// A moment the given time after [`start`].
pub(crate) fn after(elapsed: Duration) -> Instant {
    start() + elapsed
}

/// The credential an identity uses unless a test says otherwise.
pub(crate) fn credential(of: History) -> VerifiedCredential {
    credential_of(of, OWN, 1)
}

/// A credential under the inception with the usual endpoint.
pub(crate) fn credential_of(of: History, key: u8, epoch: u64) -> VerifiedCredential {
    of.credential(0, key, epoch, OWN)
}

/// The card of a credential.
pub(crate) fn card_for(credential: &VerifiedCredential, capability: Option<[u8; 16]>) -> Card {
    Card::for_credential(
        credential.credential(),
        capability.map(InvitationCapability::from_bytes),
    )
}

/// The card of [`credential`].
pub(crate) fn card(of: History) -> Card {
    card_for(&credential(of), None)
}

/// A local side that lives as long as the tests: the states of a handshake
/// borrow it.
pub(crate) fn party(of: History) -> &'static LocalParty {
    party_with(of, OWN, 1)
}

/// The local side with other transport keys or another epoch.
pub(crate) fn party_with(of: History, key: u8, epoch: u64) -> &'static LocalParty {
    party_after(of, 1, key, epoch)
}

/// The local side after `count` events of its log.
pub(crate) fn party_after(of: History, count: u8, key: u8, epoch: u64) -> &'static LocalParty {
    static MADE: Cache<(History, u8, u8, u64), &'static LocalParty> = Cache::new();
    MADE.get((of, count, key, epoch), || {
        keep(of.party(count, key, epoch))
    })
}

/// Keeps a local side for the rest of the tests.
pub(crate) fn keep(party: LocalParty) -> &'static LocalParty {
    Box::leak(Box::new(party))
}

/// A local side with lower session limits.
pub(crate) fn party_limited(of: History, limits: SessionLimits) -> &'static LocalParty {
    keep(of.party(1, OWN, 1).with_limits(limits))
}

/// What is held of a contact after `count` events of its log, with exactly
/// this credential.
pub(crate) fn holding(of: History, count: u8, credential: VerifiedCredential) -> HeldIdentity {
    HeldIdentity::of_request(of.log(count), credential).unwrap()
}

/// What is held of a contact that uses its usual credential.
pub(crate) fn held(of: History) -> HeldIdentity {
    holding(of, 1, credential(of))
}

fn randomness_i() -> MessageRandomness {
    MessageRandomness::fixed([0x11; 32], [0x12; 64], [0x13; 32])
}

fn randomness_r() -> MessageRandomness {
    MessageRandomness::fixed([0x22; 32], [0x23; 64], [0x24; 32])
}

const RANDOMNESS_4: [u8; 32] = [0x25; 32];

/// The responder's side after the first bytes of message 1.
pub(crate) fn answering<'k>(
    responder: &'k LocalParty,
    message_1: &[u8; MESSAGE1_LEN],
) -> Result<HandshakeResponder<'k>, SessionError> {
    let first: [u8; FETCH_REQUEST_LEN] = message_1[..FETCH_REQUEST_LEN].try_into().unwrap();
    match InboundStream::new(responder, start()).read_start(&first, start())? {
        StreamStart::Handshake(waiting) => Ok(waiting),
        StreamStart::Answer(_) => panic!("message 1 was taken for a fetch"),
    }
}

/// Feeds message 1 to a responder with fixed randomness.
pub(crate) fn answer<'k>(
    responder: &'k LocalParty,
    message_1: &[u8; MESSAGE1_LEN],
) -> Result<(HandshakeResponderFinal<'k>, [u8; MESSAGE2_LEN]), SessionError> {
    let rest = message_1[FETCH_REQUEST_LEN..].try_into().unwrap();
    answering(responder, message_1)?.read_message_1_fixed(&rest, start(), randomness_r())
}

/// Begins a dial with fixed randomness.
pub(crate) fn dial<'k>(
    initiator: &'k LocalParty,
    dialed: &VerifiedCredential,
) -> Result<(HandshakeInitiator<'k>, [u8; MESSAGE1_LEN]), SessionError> {
    HandshakeInitiator::start_fixed(initiator, dialed, start(), randomness_i())
}

/// A handshake that has reached the admission of the responder: message 2
/// was taken, and message 3 comes only from a granted admission.
pub(crate) struct Handshake<'k> {
    pub(crate) outbound: OutboundPeer<'k>,
    pub(crate) waiting: HandshakeResponderFinal<'k>,
}

/// The initiator's session, and the responder with everything the initiator
/// sent before it.
pub(crate) struct Opened<'k> {
    pub(crate) session: AuthenticatedSession,
    pub(crate) admission: Admission,
    pub(crate) first: Vec<Action>,
    pub(crate) unconfirmed: UnconfirmedPeer<'k>,
    /// The frames with the pages of the initiator's log.
    pub(crate) pages: Vec<Vec<u8>>,
}

impl<'k> Opened<'k> {
    /// The responder reads the pages, holding `view` of the initiator, and
    /// authenticates it.
    pub(crate) fn authenticate(self, view: RecordView) -> Result<InboundPeer, SessionError> {
        match read_log(self.unconfirmed, &self.pages, view)?.authenticate()? {
            Authentication::Peer(peer) => Ok(peer),
            Authentication::Behind(_) => panic!("the initiator is behind its log"),
        }
    }

    /// The responder reads the pages, and admits the initiator with
    /// `record`.
    pub(crate) fn admitted(
        self,
        record: PeerRecord<'_>,
    ) -> Result<(AuthenticatedSession, Admission, Vec<Action>), SessionError> {
        respond(self.unconfirmed, &self.pages, record)
    }
}

/// Admits an initiator whose record opens a session.
pub(crate) fn admitted(
    peer: InboundPeer,
    record: PeerRecord<'_>,
) -> Result<(AuthenticatedSession, Admission, Vec<Action>), SessionError> {
    match peer.admit(record, start())? {
        InboundAdmission::Admitted {
            session,
            admission,
            first,
        } => Ok((session, admission, first)),
        InboundAdmission::Ended(ended) => panic!("the record opens no session: {ended:?}"),
    }
}

/// The responder reads the pages and admits the initiator, with the same
/// record for both.
pub(crate) fn respond(
    unconfirmed: UnconfirmedPeer<'_>,
    pages: &[Vec<u8>],
    record: PeerRecord<'_>,
) -> Result<(AuthenticatedSession, Admission, Vec<Action>), SessionError> {
    match read_log(unconfirmed, pages, record.view())?.authenticate()? {
        Authentication::Peer(peer) => admitted(peer, record),
        Authentication::Behind(_) => panic!("the initiator is behind its log"),
    }
}

/// Takes the first page: the peer is confirmed.
pub(crate) fn confirm<'k>(
    unconfirmed: UnconfirmedPeer<'k>,
    page: &[u8],
) -> Result<ClaimedPeer<'k>, SessionError> {
    let (used, confirmation) = unconfirmed.receive(page, start())?;
    assert_eq!(used, page.len());
    match confirmation {
        Confirmation::Confirmed(claimed) => Ok(claimed),
        Confirmation::Waiting(_) => panic!("the first frame is not complete"),
    }
}

/// Takes every page.
pub(crate) fn read_log<'k>(
    unconfirmed: UnconfirmedPeer<'k>,
    pages: &[Vec<u8>],
    view: RecordView,
) -> Result<InboundLog<'k>, SessionError> {
    let (first, others) = pages.split_first().unwrap();
    let mut log = confirm(unconfirmed, first)?.follow(view)?;
    for page in others {
        assert_eq!(log.receive(page, start())?, (page.len(), true));
    }
    assert!(log.is_complete());
    Ok(log)
}

/// Every frame an initiator sends before its session.
pub(crate) fn pages_of(log: &mut OutboundLog) -> Vec<Vec<u8>> {
    let mut pages = Vec::new();
    while let Some(frame) = log.next_frame().unwrap() {
        pages.push(frame);
    }
    pages
}

impl<'k> Handshake<'k> {
    /// The initiator admits the responder with `record`. The admission has
    /// to let the responder learn the local identity.
    pub(crate) fn admit(self, record: PeerRecord<'_>) -> Result<Opened<'k>, SessionError> {
        let OutboundAdmission::Granted {
            handshake,
            admission,
            message_3,
        } = self.outbound.admit(record)?
        else {
            panic!("the initiator refused the responder");
        };
        let (unconfirmed, message_4) =
            self.waiting
                .read_message_3_fixed(message_3.as_bytes(), start(), RANDOMNESS_4)?;
        let mut log = handshake.read_message_4(&message_4, start())?;
        let pages = pages_of(&mut log);
        let (session, first) = log.finish(start())?;
        Ok(Opened {
            session,
            admission,
            first,
            unconfirmed,
            pages,
        })
    }

    /// The initiator admits the responder holding exactly the dialed
    /// credential with the given standing, which has to be that of a
    /// contact.
    pub(crate) fn admit_as(self, standing: Standing) -> Opened<'k> {
        let dialed = self.outbound.credential().clone();
        let of = [ALICE, BOB, MALLORY]
            .into_iter()
            .find(|of| of.identity() == *dialed.identity())
            .unwrap();
        let count = u8::try_from(dialed.sequence() + 1).unwrap();
        let mut held = holding(of, count, dialed);
        let record = match standing {
            Standing::Requested => PeerRecord::Requested(&mut held),
            Standing::Accepted => PeerRecord::Accepted(&mut held),
            _ => panic!("an initiator sends message 3 only to a contact"),
        };
        let opened = self.admit(record).unwrap();
        assert_eq!(opened.admission.standing, standing);
        opened
    }
}

/// Runs a handshake with fixed randomness up to the admission of the
/// responder. The initiator dials `dialed`, which is normally the
/// responder's credential.
pub(crate) fn handshake_with<'k>(
    initiator: &'k LocalParty,
    responder: &'k LocalParty,
    dialed: &VerifiedCredential,
) -> Result<Handshake<'k>, SessionError> {
    let (first, message_1) = dial(initiator, dialed)?;
    let (waiting, message_2) = answer(responder, &message_1)?;
    let outbound = first.read_message_2(&message_2, start())?;
    Ok(Handshake { outbound, waiting })
}

/// Runs a handshake between two parties up to the admission of the
/// responder.
pub(crate) fn handshake<'k>(initiator: &'k LocalParty, responder: &'k LocalParty) -> Handshake<'k> {
    handshake_with(initiator, responder, responder.credential()).unwrap()
}

/// The four messages of a handshake.
pub(crate) struct Transcript {
    pub(crate) message_1: [u8; MESSAGE1_LEN],
    pub(crate) message_2: [u8; MESSAGE2_LEN],
    pub(crate) message_3: [u8; MESSAGE3_LEN],
    pub(crate) message_4: [u8; MESSAGE4_LEN],
}

/// The transcript of a handshake in which the initiator holds the responder
/// as accepted.
pub(crate) fn transcript(initiator: &LocalParty, responder: &LocalParty) -> Transcript {
    let (first, message_1) = dial(initiator, responder.credential()).unwrap();
    let (waiting, message_2) = answer(responder, &message_1).unwrap();
    let outbound = first.read_message_2(&message_2, start()).unwrap();
    let mut record =
        HeldIdentity::of_request(responder.log().clone(), responder.credential().clone()).unwrap();
    let OutboundAdmission::Granted { message_3, .. } =
        outbound.admit(PeerRecord::Accepted(&mut record)).unwrap()
    else {
        panic!("the initiator refused the responder");
    };
    let message_3 = *message_3.as_bytes();
    let (_, message_4) = waiting
        .read_message_3_fixed(&message_3, start(), RANDOMNESS_4)
        .unwrap();
    Transcript {
        message_1,
        message_2,
        message_3,
        message_4,
    }
}

/// Two sessions connected to each other, with what each side was told to
/// do when its session authenticated.
pub(crate) struct Pair {
    /// The side that opened the session.
    pub(crate) initiator: AuthenticatedSession,
    /// The side that accepted it.
    pub(crate) responder: AuthenticatedSession,
    pub(crate) initiator_first: Vec<Action>,
    pub(crate) responder_first: Vec<Action>,
}

/// Alice dials Bob. Alice holds Bob with the given standing, which is that
/// of a contact, since an initiator sends message 3 to nobody else; Bob
/// holds the given record of Alice.
pub(crate) fn connect(alice_holds_bob: Standing, bob_holds_alice: PeerRecord<'_>) -> Pair {
    connect_parties(party(ALICE), party(BOB), alice_holds_bob, bob_holds_alice)
}

/// The same between any two parties.
pub(crate) fn connect_parties(
    alice: &'static LocalParty,
    bob: &'static LocalParty,
    alice_holds_bob: Standing,
    bob_holds_alice: PeerRecord<'_>,
) -> Pair {
    let Opened {
        session,
        first,
        unconfirmed,
        pages,
        ..
    } = handshake(alice, bob).admit_as(alice_holds_bob);
    let (responder, _, responder_first) = respond(unconfirmed, &pages, bob_holds_alice).unwrap();
    Pair {
        initiator: session,
        responder,
        initiator_first: first,
        responder_first,
    }
}

/// Feeds a whole frame to a session and returns what it produced. The
/// frame must be consumed completely.
pub(crate) fn deliver(
    session: &mut AuthenticatedSession,
    frame: &[u8],
) -> Result<Option<Received>, SessionError> {
    let (used, received) = session.receive(frame, start())?;
    assert_eq!(used, frame.len(), "one frame is consumed in one call");
    Ok(received)
}

/// Both sides send their ContactAccept, and the session is confirmed.
pub(crate) fn accept(pair: &mut Pair) {
    let from_alice = pair
        .initiator
        .send(&Message::ContactAccept, start())
        .unwrap();
    let from_bob = pair
        .responder
        .send(&Message::ContactAccept, start())
        .unwrap();
    let at_bob = deliver(&mut pair.responder, &from_alice).unwrap().unwrap();
    let at_alice = deliver(&mut pair.initiator, &from_bob).unwrap().unwrap();
    for received in [at_bob, at_alice] {
        assert_eq!(received.actions.first(), Some(&Action::Confirmed));
    }
    assert_eq!(pair.initiator.state(), SessionState::AuthenticatedContact);
    assert_eq!(pair.responder.state(), SessionState::AuthenticatedContact);
}

/// Two sessions between accepted contacts, confirmed on both sides.
pub(crate) fn confirmed() -> Pair {
    let mut pair = connect(Standing::Accepted, PeerRecord::Accepted(&mut held(ALICE)));
    assert_eq!(pair.initiator_first, vec![Action::SendContactAccept]);
    assert_eq!(pair.responder_first, vec![Action::SendContactAccept]);
    accept(&mut pair);
    pair
}

/// A chat message with the given text.
pub(crate) fn chat(text: &str) -> Message {
    Message::ChatMessage {
        id: MessageId::from_bytes([4; 16]),
        text: ChatText::new(text).unwrap(),
    }
}

/// A contact request that carries the given card.
pub(crate) fn request_with(card: Card, invitation: Option<InvitationCapability>) -> Message {
    Message::ContactRequest(Box::new(ContactRequest {
        card,
        invitation,
        display_name: DisplayName::new("Peer").unwrap(),
        introduction: IntroductionText::new("hello").unwrap(),
    }))
}

/// The update with which an identity announces `credential`, after `count`
/// events of its log.
pub(crate) fn update(of: History, count: u8, credential: &VerifiedCredential) -> Message {
    let update = EndpointUpdate::new(&of.log(count), credential.credential()).unwrap();
    Message::EndpointUpdate(Box::new(update))
}

/// A page of the first `count` events of an identity.
pub(crate) fn page(of: History, count: u8, from: u64) -> Message {
    let page = LogPage::of_log(of.log(count).events(), PagePlace::At(from)).unwrap();
    Message::LogPage(Box::new(page))
}

/// One message of every type, as the identity `of` would send it.
pub(crate) fn sample(message_type: MessageType, of: History) -> Message {
    let transfer = TransferId::from_bytes([3; 16]);
    let id = MessageId::from_bytes([4; 16]);
    match message_type {
        MessageType::Close => Message::Close,
        MessageType::Ping => Message::Ping([1; 8]),
        MessageType::Pong => Message::Pong([1; 8]),
        MessageType::ContactRequest => request_with(card(of), None),
        MessageType::ContactAccept => Message::ContactAccept,
        MessageType::ChatMessage => chat("hi"),
        MessageType::MessageAck => Message::MessageAck(id),
        MessageType::Profile => Message::Profile {
            display_name: DisplayName::new("Peer").unwrap(),
            profile_text: ProfileText::new("").unwrap(),
        },
        MessageType::EndpointUpdate => update(of, 1, &credential(of)),
        MessageType::LogRequest => Message::LogRequest(0),
        MessageType::LogPage => page(of, 1, 0),
        MessageType::FileOffer => Message::FileOffer {
            transfer,
            size: 1,
            filename: Filename::new("a.txt").unwrap(),
        },
        MessageType::FileAccept => Message::FileAccept {
            transfer,
            offset: 0,
        },
        MessageType::FileReject => Message::FileReject(transfer),
        MessageType::FileChunk => Message::FileChunk(FileChunk::new(transfer, vec![1]).unwrap()),
        MessageType::FileComplete => Message::FileComplete {
            transfer,
            digest: [5; 32],
        },
        MessageType::FileAbort => Message::FileAbort(transfer),
    }
}
