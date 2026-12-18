//! Encrypted frames on a confirmed session: a message is delivered only if
//! the peer sent it, once, in the order it was sent, and nothing is
//! delivered from a stream that was dropped from, added to or changed, on
//! a session that has ended, or after the age limit and its grace.
//!
//! Two sessions between the parties of `docs/vectors/protocol-v1.txt` are
//! connected with the recorded randomness of `handshake-v1.txt`, each side
//! holding the other as an accepted contact, and confirmed. The initiator
//! is Alice, the responder Bob. The input is a list of operations on them.
//! Its first byte selects the size of the pieces in which frames are
//! delivered. Then every operation is one byte, followed by the arguments
//! it takes:
//!
//! | Code | Operation | Arguments |
//! | --- | --- | --- |
//! | 0, 1 | Alice or Bob sends a chat message | length selector |
//! | 2, 3 | the next frame to Bob or to Alice is delivered | |
//! | 4, 5 | the next frame to Bob or to Alice is delivered with one byte changed | position (two bytes), value |
//! | 6, 7 | the next frame to Bob or to Alice is dropped | |
//! | 8, 9 | the next frame to Bob or to Alice is delivered twice | |
//! | 10, 11 | bytes that nobody sent arrive at Bob or at Alice | length, then that many bytes |
//! | 12, 13 | Alice or Bob closes the session | |
//! | 14, 15 | time passes: hours, or seconds | how many |
//! | 16, 17 | Alice or Bob blocks the peer | |
//! | 18, 19 | Alice or Bob removes the contact | |
//! | 20, 21 | the stream of Alice or of Bob is reported closed | |
//! | 22, 23 | Alice or Bob withdraws the session: the peer's key was retired | |
//! | 24, 25 | time moves to the deadline of Alice or of Bob, and its session expires | |
//! | 26, 27 | the first bytes of the next frame to Bob or to Alice arrive; the rest stays on its way | how many (modulo the frame length less one, plus one) |
//!
//! A session expires at the deadline the target works out itself: a begun
//! frame that did not complete in time, or nothing complete for the idle
//! limit, ends it without a Close; at the age limit it ends with one.
//! Those limits are written out here as well.
//!
//! The target keeps its own account of what was sent, of which direction
//! was interfered with and of the time that has passed, and compares every
//! result with it. The age limit and the grace are written out here and
//! not taken from the code.

#![no_main]

mod v1_fixtures;

use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use libfuzzer_sys::fuzz_target;
use monolith_protocol::ProtocolError;
use monolith_protocol::body::MessageId;
use monolith_protocol::text::ChatText;
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{PeerRecord, SessionState, Standing};
use monolith_session::SessionError;
use monolith_session::v1::{
    AuthenticatedSession, Authentication, Confirmation, Expiry, HandshakeInitiator,
    InboundAdmission, InboundStream, OutboundAdmission, StreamStart,
};
use v1_fixtures::{INITIATOR, RESPONDER, held, recorded_randomness};

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

/// The moment both sessions are established.
fn start() -> Instant {
    *START
}

/// The age at which a session sends nothing but Close
/// (`docs/PROTOCOL.md` section 7.1).
const AGE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

/// How long after the age limit a frame of the peer is still taken.
const CLOSE_GRACE: Duration = Duration::from_secs(120);

/// The clock of the target stops here, far past every limit.
const CLOCK_END: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// How long a frame may take from its first byte (`FRAME_READ_TIMEOUT`).
const FRAME_DEADLINE: Duration = Duration::from_secs(60);

/// How long a session may go without a complete frame (`IDLE_TIMEOUT`).
const IDLE_LIMIT: Duration = Duration::from_secs(240);

/// One direction of the stream, as the target sees it.
#[derive(Default)]
struct Direction {
    /// Frames that were sent and have not arrived.
    in_flight: VecDeque<Vec<u8>>,
    /// The messages in the frames that were sent, in order.
    sent: Vec<Message>,
    /// How many of them the receiver delivered.
    delivered: usize,
    /// Something happened to the stream: a frame was dropped, repeated or
    /// changed, or foreign bytes arrived. Nothing may be delivered from
    /// this direction afterwards.
    interfered: bool,
    /// When the frame whose first bytes arrived and whose rest did not
    /// began to arrive.
    partial_since: Option<Duration>,
    /// When the last complete frame arrived.
    last_complete: Duration,
    /// The receiver of this direction reported a violation. Its session
    /// is over.
    failed: bool,
}

/// The ways the local side ends a session on purpose.
#[derive(Clone, Copy)]
enum End {
    Close,
    Block,
    Remove,
    Withdraw,
}

struct World {
    alice: AuthenticatedSession,
    bob: AuthenticatedSession,
    to_bob: Direction,
    to_alice: Direction,
    piece: usize,
    /// The time that has passed since both sessions were established.
    elapsed: Duration,
}

fn rank(state: SessionState) -> u8 {
    match state {
        SessionState::Connecting => 0,
        SessionState::Fetch => 1,
        SessionState::CryptoHandshake => 2,
        SessionState::LogExchange => 3,
        SessionState::IdentityAuth => 4,
        SessionState::AuthenticatedUnknown => 5,
        SessionState::AuthenticatedContact => 6,
        SessionState::Closing => 7,
        SessionState::Closed => 8,
    }
}

/// Alice dials Bob, sends the pages of her log, and both admit the other
/// as an accepted contact.
fn connected() -> (AuthenticatedSession, AuthenticatedSession) {
    let (r1, r2, m) = recorded_randomness();
    let (dial, message_1) =
        HandshakeInitiator::start_fixed(&INITIATOR, RESPONDER.credential(), start(), r1).unwrap();
    let StreamStart::Handshake(answer) = InboundStream::new(&RESPONDER, start())
        .read_start(message_1.first_chunk().unwrap(), start())
        .unwrap()
    else {
        panic!("message 1 was taken for a fetch");
    };
    let (waiting, message_2) = answer
        .read_message_1_fixed(message_1.last_chunk().unwrap(), start(), r2)
        .unwrap();
    let mut bob = held(&RESPONDER);
    let OutboundAdmission::Granted {
        handshake,
        message_3,
        ..
    } = dial
        .read_message_2(&message_2, start())
        .unwrap()
        .admit(PeerRecord::Accepted(&mut bob))
        .unwrap()
    else {
        panic!("Alice refused Bob");
    };
    let (unconfirmed, message_4) = waiting
        .read_message_3_fixed(message_3.as_bytes(), start(), m)
        .unwrap();
    let mut log = handshake.read_message_4(&message_4, start()).unwrap();
    let mut pages = Vec::new();
    while let Some(frame) = log.next_frame().unwrap() {
        pages.push(frame);
    }
    let (alice_session, _) = log.finish(start()).unwrap();

    let mut alice = held(&INITIATOR);
    let record = PeerRecord::Accepted(&mut alice);
    let (first, others) = pages.split_first().unwrap();
    let (_, Confirmation::Confirmed(claimed)) = unconfirmed.receive(first, start()).unwrap() else {
        panic!("the first page is not complete");
    };
    let mut inbound = claimed.follow(record.view()).unwrap();
    for page in others {
        inbound.receive(page, start()).unwrap();
    }
    let Authentication::Peer(peer) = inbound.authenticate().unwrap() else {
        panic!("Alice is behind her log");
    };
    let InboundAdmission::Admitted {
        session: bob_session,
        ..
    } = peer.admit(record, start()).unwrap()
    else {
        panic!("Bob refused Alice");
    };
    (alice_session, bob_session)
}

impl World {
    fn new(piece: usize) -> Self {
        let (mut alice, mut bob) = connected();
        let from_alice = alice.send(&Message::ContactAccept, start()).unwrap();
        let from_bob = bob.send(&Message::ContactAccept, start()).unwrap();
        let at_bob = bob.receive(&from_alice, start()).unwrap().1.unwrap();
        let at_alice = alice.receive(&from_bob, start()).unwrap().1.unwrap();
        assert_eq!(at_bob.actions.first(), Some(&Action::Confirmed));
        assert_eq!(at_alice.actions.first(), Some(&Action::Confirmed));
        assert_eq!(alice.state(), SessionState::AuthenticatedContact);
        assert_eq!(bob.state(), SessionState::AuthenticatedContact);
        Self {
            alice,
            bob,
            to_bob: Direction::default(),
            to_alice: Direction::default(),
            piece,
            elapsed: Duration::ZERO,
        }
    }

    fn now(&self) -> Instant {
        start() + self.elapsed
    }

    /// The sender, the receiver and the direction between them.
    fn parts(
        &mut self,
        to_alice: bool,
    ) -> (
        &mut AuthenticatedSession,
        &mut AuthenticatedSession,
        &mut Direction,
    ) {
        if to_alice {
            (&mut self.bob, &mut self.alice, &mut self.to_alice)
        } else {
            (&mut self.alice, &mut self.bob, &mut self.to_bob)
        }
    }

    fn send(&mut self, from_bob: bool, selector: u8) {
        let now = self.now();
        let aged = self.elapsed >= AGE_LIMIT;
        let (sender, _, direction) = self.parts(from_bob);
        // Bodies of one to three padding blocks.
        let len = 1 + usize::from(selector) * 11;
        let message = Message::ChatMessage {
            id: MessageId::from_bytes([selector; 16]),
            text: ChatText::new(&"m".repeat(len)).unwrap(),
        };
        match sender.send(&message, now) {
            Ok(frame) => {
                // Nothing but Close is sent at the age limit.
                assert!(!aged);
                direction.in_flight.push_back(frame);
                direction.sent.push(message);
            }
            // The session is as it was and refuses for its age alone.
            Err(SessionError::Expired) => assert!(aged),
            // After a Close, or after the session failed.
            Err(error) => assert!(matches!(
                error,
                SessionError::Closed | SessionError::NotPermitted
            )),
        }
    }

    /// One side ends its session on purpose. The peer sees the same Close
    /// whatever the reason was.
    fn end(&mut self, bob: bool, how: End) {
        let (sender, _, direction) = self.parts(bob);
        let state = sender.state();
        let standing = sender.standing();
        let frame = match how {
            End::Close => sender.close(),
            End::Block => sender.block_peer(),
            End::Remove => sender.remove_contact(),
            End::Withdraw => sender.withdraw(),
        };
        // A Close is produced exactly when the session was still open,
        // also past the age limit.
        assert_eq!(frame.is_some(), state == SessionState::AuthenticatedContact);
        if let Some(frame) = frame {
            assert_eq!(frame.len(), 1042);
            direction.in_flight.push_back(frame);
            direction.sent.push(Message::Close);
        }
        assert!(sender.close().is_none());
        assert!(rank(sender.state()) >= rank(SessionState::Closing));
        assert!(rank(sender.state()) >= rank(state));
        let expected = match how {
            End::Close => standing,
            End::Block => Standing::Blocked,
            End::Remove => Standing::None,
            End::Withdraw => Standing::StaleCredential,
        };
        assert_eq!(sender.standing(), expected);
    }

    /// The stream of one side is gone. Its session is over without a
    /// Close, and nothing is sent on it afterwards.
    fn stream_closed(&mut self, bob: bool) {
        let now = self.now();
        let (session, _, _) = self.parts(bob);
        session.stream_closed();
        assert_eq!(session.state(), SessionState::Closed);
        assert!(session.close().is_none());
        assert_eq!(
            session.send(&Message::Ping([0; 8]), now).err(),
            Some(SessionError::Closed)
        );
    }

    /// Time passes. That alone changes no state; a session that is open
    /// reports that its limit is reached from the age limit on.
    fn advance(&mut self, step: Duration) {
        self.elapsed = self.elapsed.saturating_add(step).min(CLOCK_END);
        let now = self.now();
        let aged = self.elapsed >= AGE_LIMIT;
        for session in [&self.alice, &self.bob] {
            assert_eq!(session.limit_reached(now), aged);
        }
    }

    /// Gives bytes to the receiver of a direction and checks what comes
    /// out against the account of that direction.
    fn arrive(&mut self, to_alice: bool, bytes: &[u8]) {
        let piece = self.piece;
        let now = self.now();
        let overdue = self.elapsed >= AGE_LIMIT + CLOSE_GRACE;
        let (_, receiver, direction) = self.parts(to_alice);
        for chunk in bytes.chunks(piece) {
            let mut rest = chunk;
            while !rest.is_empty() {
                let before = receiver.state();
                let result = receiver.receive(rest, now);
                assert!(rank(receiver.state()) >= rank(before));
                match result {
                    Ok((used, received)) => {
                        assert!(used > 0 && used <= rest.len());
                        rest = &rest[used..];
                        let Some(received) = received else {
                            continue;
                        };
                        // Delivered: then the stream was not interfered
                        // with, the frame arrived in time, and this is the
                        // next message that was sent, once.
                        assert!(!direction.interfered);
                        assert!(!direction.failed);
                        assert!(!overdue);
                        assert_eq!(before, SessionState::AuthenticatedContact);
                        assert_eq!(
                            Some(&received.message),
                            direction.sent.get(direction.delivered)
                        );
                        direction.delivered += 1;
                        direction.partial_since = None;
                        direction.last_complete = now.saturating_duration_since(start());
                        let expected = if received.message == Message::Close {
                            Action::Disconnect
                        } else {
                            Action::Deliver
                        };
                        assert_eq!(received.actions, [expected]);
                    }
                    Err(error) => {
                        // Both ends follow the rules, so a violation has
                        // one of two causes: a frame that arrived after
                        // the age limit and its grace, or a stream that
                        // was interfered with. A session that failed
                        // earlier reports that it is closed.
                        match error {
                            SessionError::Closed => assert!(direction.failed),
                            SessionError::Protocol(ProtocolError::SessionExpired) => {
                                assert!(overdue);
                                assert!(!direction.failed);
                            }
                            SessionError::Protocol(_) => {
                                assert!(direction.interfered);
                                assert!(!direction.failed);
                            }
                            other => panic!("{other:?}"),
                        }
                        direction.failed = true;
                        assert_eq!(receiver.state(), SessionState::Closed);
                        assert_eq!(
                            receiver.receive(&[0], now).err(),
                            Some(SessionError::Closed)
                        );
                        return;
                    }
                }
            }
        }
    }

    fn deliver(&mut self, to_alice: bool) {
        let (_, _, direction) = self.parts(to_alice);
        if let Some(frame) = direction.in_flight.pop_front() {
            self.arrive(to_alice, &frame);
        }
    }

    fn tamper(&mut self, to_alice: bool, position: usize, value: u8) {
        let (_, _, direction) = self.parts(to_alice);
        if let Some(mut frame) = direction.in_flight.pop_front() {
            let index = position % frame.len();
            // Never zero, so the frame always changes.
            frame[index] ^= value | 1;
            direction.interfered = true;
            self.arrive(to_alice, &frame);
        }
    }

    /// The first bytes of the next frame arrive; the rest stays first in
    /// line.
    fn deliver_part(&mut self, to_alice: bool, selector: u8) {
        let elapsed = self.elapsed;
        let (_, _, direction) = self.parts(to_alice);
        let Some(mut frame) = direction.in_flight.pop_front() else {
            return;
        };
        if frame.len() < 2 {
            direction.in_flight.push_front(frame);
            return;
        }
        let part = 1 + usize::from(selector) % (frame.len() - 1);
        let rest = frame.split_off(part);
        direction.in_flight.push_front(rest);
        if direction.partial_since.is_none() {
            direction.partial_since = Some(elapsed);
        }
        self.arrive(to_alice, &frame);
    }

    /// Time moves to the deadline of one side, and its session expires.
    fn expire(&mut self, bob: bool) {
        let deadline = {
            let (session, _, _) = self.parts(bob);
            session.deadline()
        };
        let Some(deadline) = deadline else {
            let (session, _, _) = self.parts(bob);
            assert!(session.is_over() || session.state() == SessionState::Closing);
            return;
        };
        // The deadline is the one the account of the frames towards this
        // side gives: not later, not earlier.
        {
            let (_, _, incoming) = self.parts(!bob);
            if !incoming.interfered {
                let mut expected = (incoming.last_complete + IDLE_LIMIT).min(AGE_LIMIT);
                if let Some(since) = incoming.partial_since {
                    expected = expected.min(since + FRAME_DEADLINE);
                }
                assert_eq!(deadline, start() + expected);
            }
        }
        let due = deadline.saturating_duration_since(start());
        if due > self.elapsed {
            self.advance(due - self.elapsed);
        }
        let now = self.now();
        let elapsed = self.elapsed;
        // What the frames towards this side say about why it expires.
        let silent = {
            let (_, _, incoming) = self.parts(!bob);
            (!incoming.interfered).then(|| {
                incoming
                    .partial_since
                    .is_some_and(|since| elapsed >= since + FRAME_DEADLINE)
                    || elapsed >= incoming.last_complete + IDLE_LIMIT
            })
        };
        let (session, _, outgoing) = self.parts(bob);
        let expiry = session.expire(now);
        if now < deadline {
            // The clock stopped before the deadline.
            assert_eq!(expiry, Expiry::Running);
            return;
        }
        match expiry {
            Expiry::Running => panic!("a deadline passed and nothing happened"),
            Expiry::Silent => {
                assert_ne!(silent, Some(false));
                let (_, _, incoming) = self.parts(!bob);
                incoming.failed = true;
            }
            Expiry::Close(frame) => {
                assert_ne!(silent, Some(true));
                assert!(elapsed >= AGE_LIMIT);
                if let Some(frame) = frame {
                    assert_eq!(frame.len(), 1042);
                    outgoing.in_flight.push_back(frame);
                    outgoing.sent.push(Message::Close);
                }
            }
        }
        let (session, _, _) = self.parts(bob);
        assert!(session.is_over());
        assert_eq!(session.deadline(), None);
        assert_eq!(
            session.send(&Message::Ping([0; 8]), now).err(),
            Some(SessionError::Closed)
        );
    }

    fn drop_frame(&mut self, to_alice: bool) {
        let (_, _, direction) = self.parts(to_alice);
        if direction.in_flight.pop_front().is_some() {
            direction.interfered = true;
        }
    }

    fn repeat(&mut self, to_alice: bool) {
        let (_, _, direction) = self.parts(to_alice);
        if let Some(frame) = direction.in_flight.pop_front() {
            self.arrive(to_alice, &frame);
            let (_, _, direction) = self.parts(to_alice);
            direction.interfered = true;
            self.arrive(to_alice, &frame);
        }
    }

    fn inject(&mut self, to_alice: bool, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let (_, _, direction) = self.parts(to_alice);
        direction.interfered = true;
        self.arrive(to_alice, bytes);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((piece, mut rest)) = data.split_first() else {
        return;
    };
    let mut world = World::new(usize::from(*piece) * 17 + 1);

    while let Some((operation, tail)) = rest.split_first() {
        rest = tail;
        let second = operation % 2 == 1;
        match (operation % 28) / 2 {
            0 => {
                let Some((selector, tail)) = rest.split_first() else {
                    return;
                };
                rest = tail;
                world.send(second, *selector);
            }
            1 => world.deliver(second),
            2 => {
                let [high, low, value, tail @ ..] = rest else {
                    return;
                };
                rest = tail;
                world.tamper(
                    second,
                    usize::from(u16::from_be_bytes([*high, *low])),
                    *value,
                );
            }
            3 => world.drop_frame(second),
            4 => world.repeat(second),
            5 => {
                let Some((len, tail)) = rest.split_first() else {
                    return;
                };
                let len = usize::from(*len).min(tail.len());
                let (bytes, tail) = tail.split_at(len);
                rest = tail;
                world.inject(second, bytes);
            }
            6 => world.end(second, End::Close),
            7 => {
                let Some((amount, tail)) = rest.split_first() else {
                    return;
                };
                rest = tail;
                let seconds = if second {
                    u64::from(*amount)
                } else {
                    u64::from(*amount) * 60 * 60
                };
                world.advance(Duration::from_secs(seconds));
            }
            8 => world.end(second, End::Block),
            9 => world.end(second, End::Remove),
            10 => world.stream_closed(second),
            11 => world.end(second, End::Withdraw),
            12 => world.expire(second),
            _ => {
                let Some((selector, tail)) = rest.split_first() else {
                    return;
                };
                rest = tail;
                world.deliver_part(second, *selector);
            }
        }
    }
});
