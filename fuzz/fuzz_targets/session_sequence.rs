//! Session logic: an arbitrary sequence of events against a session of
//! arbitrary standing never produces application data before the session is
//! confirmed, never moves a session backwards, never accepts a card or a
//! credential that does not belong to the authenticated peer, and treats
//! every identity that is not a contact alike.
//!
//! Input: the first byte, modulo 5, selects how far the session got before
//! the events arrive (4 is authenticated), and, divided by 5, its lowest bit
//! whether the local side opened it. The second byte selects the standing
//! of the peer. Every further byte is one event. Its low six bits select a
//! message type or one of five local events (close, block, remove, stream
//! closed, a LogRequest sent). Its two high bits select the credential
//! inside the message: the credential of the handshake, a later credential
//! of the peer with the same transport keys, a credential of another
//! identity, or a credential of the peer with other transport keys. A card
//! in a request states that credential.
//!
//! The peer is the responder of `docs/vectors/protocol-v1.txt` and the
//! other identity its initiator; the credentials other than theirs are
//! signed here with the responder's authority keys.

#![no_main]

mod v1_fixtures;

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use monolith_identity::EndpointEpoch;
use monolith_identity::v1::{Identity, KeyLog};
use monolith_protocol::body::{FileChunk, MessageId, TransferId};
use monolith_protocol::text::{ChatText, DisplayName, Filename, IntroductionText, ProfileText};
use monolith_protocol::v1::body::{ContactRequest, EndpointUpdate, Message};
use monolith_protocol::v1::session::{Action, Session};
use monolith_protocol::v1::{
    Card, Credential, LogPage, MessageType, PagePlace, SessionState, Standing, VerifiedCredential,
};
use monolith_protocol::{ProtocolError, card::InvitationCapability};
use v1_fixtures::{AUTHORITY1, INITIATOR, KEYS, RESPONDER, RESPONDER_HEAD};

const STANDINGS: [Standing; 7] = [
    Standing::None,
    Standing::Declined,
    Standing::Blocked,
    Standing::Requested,
    Standing::Accepted,
    Standing::StaleCredential,
    Standing::PendingSuccessor,
];

/// Number of local events that follow the message types in the selector.
const LOCAL_EVENTS: usize = 5;

/// Steps of a session up to its authentication.
const STEPS: u8 = 5;

/// A credential of the responder under its head, signed here.
fn signed(epoch: u64, transport: &VerifiedCredential, endpoint: &VerifiedCredential) -> Credential {
    Credential::issue(
        &RESPONDER_HEAD,
        &KEYS[AUTHORITY1.index()],
        EndpointEpoch::new(epoch).unwrap(),
        transport.credential().transport(),
        endpoint.credential().endpoint(),
    )
    .unwrap()
    .credential()
    .clone()
}

/// One message of every type, in the order of `MessageType::ALL`. The card
/// and the credential inside them are those of `credential`, the page is
/// of `log`.
fn samples(credential: &Credential, log: &KeyLog) -> Vec<Message> {
    let transfer = TransferId::from_bytes([3; 16]);
    let id = MessageId::from_bytes([4; 16]);
    let all: Vec<Message> = MessageType::ALL
        .iter()
        .map(|message_type| match message_type {
            MessageType::Close => Message::Close,
            MessageType::Ping => Message::Ping([1; 8]),
            MessageType::Pong => Message::Pong([1; 8]),
            MessageType::ContactRequest => Message::ContactRequest(Box::new(ContactRequest {
                card: Card::for_credential(
                    credential,
                    Some(InvitationCapability::from_bytes([7; 16])),
                ),
                invitation: None,
                display_name: DisplayName::new("Peer").unwrap(),
                introduction: IntroductionText::new("hello").unwrap(),
            })),
            MessageType::ContactAccept => Message::ContactAccept,
            MessageType::ChatMessage => Message::ChatMessage {
                id,
                text: ChatText::new("hi").unwrap(),
            },
            MessageType::MessageAck => Message::MessageAck(id),
            MessageType::Profile => Message::Profile {
                display_name: DisplayName::new("Peer").unwrap(),
                profile_text: ProfileText::new("").unwrap(),
            },
            MessageType::EndpointUpdate => {
                Message::EndpointUpdate(Box::new(EndpointUpdate::new(log, credential).unwrap()))
            }
            MessageType::LogRequest => Message::LogRequest(0),
            MessageType::LogPage => Message::LogPage(Box::new(
                LogPage::of_log(log.events(), PagePlace::At(0)).unwrap(),
            )),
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
            MessageType::FileChunk => {
                Message::FileChunk(FileChunk::new(transfer, vec![1]).unwrap())
            }
            MessageType::FileComplete => Message::FileComplete {
                transfer,
                digest: [5; 32],
            },
            MessageType::FileAbort => Message::FileAbort(transfer),
        })
        .collect();
    let types: Vec<MessageType> = all.iter().map(Message::message_type).collect();
    assert_eq!(types, MessageType::ALL);
    all
}

/// The credential that stands for the peer: the one it proves in the
/// handshake of an inbound session, and the one an outbound session dials.
static PEER: LazyLock<VerifiedCredential> = LazyLock::new(|| RESPONDER.credential().clone());

/// The four sources of messages, in the order the two high bits of an
/// event select them.
static SOURCES: LazyLock<[Vec<Message>; 4]> = LazyLock::new(|| {
    let peer_log = RESPONDER.log();
    let later = signed(PEER.epoch().get() + 1, &PEER, INITIATOR.credential());
    let rekeyed = signed(PEER.epoch().get() + 2, INITIATOR.credential(), &PEER);
    [
        samples(PEER.credential(), peer_log),
        samples(&later, peer_log),
        samples(INITIATOR.credential().credential(), INITIATOR.log()),
        samples(&rekeyed, peer_log),
    ]
});

/// The local identity: neither of the two.
const LOCAL_IDENTITY: Identity = Identity::from_bytes([0x10; 32]);

enum Event {
    Receive(&'static Message),
    Close,
    Block,
    Remove,
    StreamClosed,
    AskForLog,
}

fn event(byte: u8) -> Event {
    let source = &SOURCES[usize::from(byte >> 6)];
    let selector = usize::from(byte & 0x3f) % (MessageType::ALL.len() + LOCAL_EVENTS);
    match source.get(selector) {
        Some(message) => Event::Receive(message),
        None => match selector - MessageType::ALL.len() {
            0 => Event::Close,
            1 => Event::Block,
            2 => Event::Remove,
            3 => Event::StreamClosed,
            _ => Event::AskForLog,
        },
    }
}

/// Returns true if the message carries a card or a credential that the
/// session must refuse. This restates `docs/PROTOCOL.md` sections 8.3 and
/// 8.8 without using the code under test: the card of a request states
/// the credential that authenticated the peer, whichever side opened the
/// session, with or without a capability; an endpoint update may carry any
/// credential of the peer's identity.
fn has_foreign_card(message: &Message) -> bool {
    match message {
        Message::ContactRequest(request) => {
            request.card.with_capability(None) != Card::for_credential(PEER.credential(), None)
        }
        Message::EndpointUpdate(update) => update.credential().identity() != PEER.identity(),
        _ => false,
    }
}

fn apply(session: &mut Session, event: &Event) -> Result<Vec<Action>, ProtocolError> {
    match event {
        Event::Receive(message) => session.receive(message),
        Event::Close => Ok(session.close()),
        Event::Block => Ok(session.peer_blocked()),
        Event::Remove => Ok(session.contact_removed()),
        Event::StreamClosed => {
            session.stream_closed();
            Ok(Vec::new())
        }
        Event::AskForLog => {
            // The local side's own mistake changes nothing.
            let state = session.state();
            if session.sending(&Message::LogRequest(0)).is_err() {
                assert_eq!(session.state(), state);
            }
            Ok(Vec::new())
        }
    }
}

fn is_outbound(selector: u8) -> bool {
    (selector / STEPS) % 2 == 1
}

fn start(selector: u8, standing: Standing) -> Session {
    let steps = selector % STEPS;
    let mut session = if is_outbound(selector) {
        Session::outbound(LOCAL_IDENTITY, *PEER.identity())
    } else {
        Session::inbound(LOCAL_IDENTITY)
    };
    if steps >= 1 {
        session.stream_established().unwrap();
    }
    if steps >= 2 {
        session.handshake_completed().unwrap();
    }
    if steps >= 3 {
        session.log_exchanged().unwrap();
    }
    if steps >= 4 {
        session.authenticated(PEER.clone(), standing).unwrap();
    }
    session
}

/// What the peer can observe: the visible actions per event and where the
/// session ends up.
fn observe(steps: u8, standing: Standing, bytes: &[u8]) -> (Vec<Vec<Action>>, bool, SessionState) {
    let mut session = start(steps, standing);
    let mut seen = Vec::new();
    let mut failed = false;
    for byte in bytes {
        match apply(&mut session, &event(*byte)) {
            Ok(actions) => seen.push(
                actions
                    .into_iter()
                    .filter(|action| action.is_visible_to_peer())
                    .collect(),
            ),
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    (seen, failed, session.state())
}

fuzz_target!(|data: &[u8]| {
    let [steps, standing_selector, rest @ ..] = data else {
        return;
    };
    let steps = *steps;
    let authenticated = steps % STEPS == 4;
    let standing = STANDINGS[usize::from(*standing_selector) % STANDINGS.len()];

    let mut session = start(steps, standing);
    for byte in rest {
        let event = event(*byte);
        let before = session.state();
        let expected = session.expected();
        let standing_before = session.standing();
        let result = apply(&mut session, &event);
        let after = session.state();

        assert!(before == after || before.can_transition_to(after));
        assert_eq!(session.peer().is_some(), authenticated);
        if authenticated {
            // The session keeps the credential it was authenticated with,
            // whatever credentials arrive in messages.
            assert_eq!(session.peer_credential(), Some(&*PEER));
        }

        let live = matches!(
            before,
            SessionState::AuthenticatedUnknown | SessionState::AuthenticatedContact
        );
        if let Event::Receive(message) = &event {
            let legal = expected.permits(message.message_type());
            if live && !legal {
                assert_eq!(result, Err(ProtocolError::MessageNotPermitted));
            }
            if live && legal {
                let refused = result == Err(ProtocolError::IdentityMismatch);
                assert_eq!(refused, has_foreign_card(message));
            }
            if !live && !matches!(before, SessionState::Closing | SessionState::Closed) {
                // Before the peer is authenticated every message is a
                // violation.
                assert_eq!(result, Err(ProtocolError::MessageNotPermitted));
            }
        }

        match result {
            Ok(actions) => {
                if matches!(before, SessionState::Closing | SessionState::Closed) {
                    assert!(actions.is_empty());
                }
                if actions.contains(&Action::Deliver) {
                    assert_eq!(before, SessionState::AuthenticatedContact);
                    assert_eq!(standing_before, Standing::Accepted);
                }
                if actions.contains(&Action::MarkAccepted) {
                    assert_eq!(standing_before, Standing::Requested);
                }
                if actions.contains(&Action::ConsiderRequest) {
                    assert_eq!(standing_before, Standing::None);
                    assert_eq!(before, SessionState::AuthenticatedUnknown);
                    assert_eq!(actions, [Action::SendClose, Action::ConsiderRequest]);
                }
                if actions.contains(&Action::Confirmed) {
                    assert_eq!(after, SessionState::AuthenticatedContact);
                    assert_eq!(session.standing(), Standing::Accepted);
                }
                // No session here restores the local identity's log.
                assert!(!actions.contains(&Action::Restore));
                for action in &actions {
                    let sent = match action {
                        Action::SendContactAccept => MessageType::ContactAccept,
                        Action::SendContactRequest => MessageType::ContactRequest,
                        Action::SendClose => MessageType::Close,
                        Action::SendLogPage(_) => MessageType::LogPage,
                        _ => continue,
                    };
                    assert!(session.may_send(sent));
                }
            }
            Err(_) => {
                assert!(matches!(event, Event::Receive(_)));
                assert_eq!(after, SessionState::Closed);
                assert_eq!(session.standing(), standing_before);
            }
        }

        // Application messages may be sent on a confirmed session only, and
        // nothing at all before the peer is authenticated.
        for message_type in MessageType::ALL {
            if !session.may_send(message_type) {
                continue;
            }
            match after {
                SessionState::AuthenticatedContact => {}
                SessionState::AuthenticatedUnknown => assert!(matches!(
                    message_type,
                    MessageType::Close | MessageType::ContactAccept | MessageType::ContactRequest
                )),
                SessionState::Closing => assert_eq!(message_type, MessageType::Close),
                SessionState::Connecting
                | SessionState::Fetch
                | SessionState::CryptoHandshake
                | SessionState::LogExchange
                | SessionState::IdentityAuth
                | SessionState::Closed => {
                    panic!("{message_type:?} may be sent in {after:?}")
                }
            }
        }
    }

    // Identities that are not contacts are indistinguishable to the peer,
    // and so is a contact that presented a stale credential or new keys
    // without continuity.
    let reference = observe(steps, Standing::None, rest);
    assert_eq!(observe(steps, Standing::Declined, rest), reference);
    assert_eq!(observe(steps, Standing::Blocked, rest), reference);
    assert_eq!(observe(steps, Standing::StaleCredential, rest), reference);
    assert_eq!(observe(steps, Standing::PendingSuccessor, rest), reference);
});
