//! Session logic: states, contact confirmation and the pages of a log on a
//! session.
//!
//! [`Session`] is the state machine of one peer session, as specified in
//! `docs/PROTOCOL.md` sections 6, 7, 8.8 to 8.11 and 12. It does no I/O and
//! no cryptography. The caller tells it what happened (the stream is up, the
//! handshake finished, the log was exchanged, the peer is authenticated, a
//! message arrived) and it answers with what to do ([`Action`]).
//!
//! The handshake itself is not here. It lives in the session crate, whose
//! `AuthenticatedSession` owns a `Session` and tells it that a peer is
//! authenticated when a handshake has completed. `Session` is a public
//! type, and code that builds one by hand can tell it anything; such a
//! session has no keys and can neither read nor write a frame. The
//! guarantee that a session exists only for a peer that completed a
//! handshake is that of `AuthenticatedSession`, which is what the rest of
//! Monolith holds.
//!
//! Properties that are built into its shape:
//!
//! - It takes decoded messages, so nothing reaches it that has not passed
//!   the frame and body decoders.
//! - It knows the local identity and, for a session the local side opened,
//!   the identity that was dialed. A peer that is the local identity, or on
//!   an outbound session any identity but the dialed one, ends the session.
//! - It knows the credential that authenticated the peer: the one of the
//!   third handshake message, or the one that was dialed. A card or a
//!   credential inside a message that does not belong to that peer is a
//!   violation, and that is checked before the standing of the peer is
//!   looked at.
//! - It decides from the message and the local [`Standing`] of the peer
//!   alone. Whether the user has verified a contact out of band is not an
//!   input, so it cannot influence anything a peer observes.
//! - For a peer that is not a contact, what is sent back does not depend on
//!   why it is not a contact. Unknown, declined and blocked identities, and
//!   contacts that presented a stale credential, take the same path; the
//!   only difference is an internal action that the peer cannot see. See
//!   `docs/PROTOCOL.md` section 12.1.
//! - A page of a log is taken only where one is due ([`Session::expected`]),
//!   and it counts the events and the requests of section 17.4. What the
//!   events of a page mean is decided by the log that is held, not here.
//!
//! After a Close was sent or received the caller stops reading from the
//! stream. Bytes still in flight are dropped; they are not fed to the frame
//! decoder, which refuses every frame in those states.

use monolith_identity::v1::Identity;

use super::body::Message;
use super::contact::Standing;
use super::credential::VerifiedCredential;
use super::frame::Expected;
use super::limits::{MAX_EVENTS_PER_SESSION, MAX_LOG_REQUESTS_PER_SESSION};
use super::page::{LogPage, MAX_EVENTS_PER_CONNECTION, MAX_PAGE_EVENTS, PagePlace};
use super::{MessageType, SessionState};
use crate::ProtocolError;
use crate::duplicate::Initiator;

/// Something the caller has to do in response to an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Send a ContactAccept.
    SendContactAccept,
    /// Send a ContactRequest.
    SendContactRequest,
    /// Send the page of the local side's own log that starts at this
    /// sequence number: the answer to a LogRequest.
    SendLogPage(u64),
    /// Send a Close and then close the stream. Both are done before any
    /// action that follows this one in the same list is carried out, so
    /// that nothing the peer can time depends on the later actions.
    SendClose,
    /// Close the stream without sending anything.
    Disconnect,
    /// Record the peer as an accepted contact.
    MarkAccepted,
    /// Decide whether the contact request that just arrived goes into the
    /// pending queue. Nothing about the decision is sent to the peer, and
    /// the stream is already closed when it is taken.
    ConsiderRequest,
    /// The session is now a confirmed contact session.
    Confirmed,
    /// Take the page that just arrived into the local identity's own log,
    /// which is being restored (section 4.8).
    Restore,
    /// Hand the message to the application.
    Deliver,
}

impl Action {
    /// Returns true if the peer can observe this action: something is sent
    /// or the stream is closed. The other actions are local bookkeeping.
    pub const fn is_visible_to_peer(self) -> bool {
        matches!(
            self,
            Self::SendContactAccept
                | Self::SendContactRequest
                | Self::SendLogPage(_)
                | Self::SendClose
                | Self::Disconnect
        )
    }
}

/// The pages of section 4.8 on a session that a restoring identity opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Restoring {
    /// The identity is not restoring, or the responder's first frame was no
    /// page: none is due.
    No,
    /// The responder may send the page at `next`.
    Due {
        /// The sequence number after the last event the local side has shown
        /// or got.
        next: u64,
        /// The count every page carries, once one arrived.
        count: Option<u64>,
        /// The events taken.
        events: usize,
    },
    /// The pages ended. Only Close follows.
    Over,
}

/// The state machine of one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    state: SessionState,
    standing: Standing,
    /// The local identity. A peer that is this identity is refused.
    local: Identity,
    /// On a session the local side opened: the identity it dialed.
    expected: Option<Identity>,
    /// The credential that authenticated the peer: on an inbound session
    /// that of message 3, on an outbound session the one that was dialed.
    peer: Option<VerifiedCredential>,
    /// A ContactRequest arrived before the session was confirmed.
    request_received: bool,
    restoring: Restoring,
    /// Events taken since the session was confirmed, repeated ones
    /// included.
    events: usize,
    /// LogRequests the local side sent, and the one that is not answered.
    log_requests_sent: usize,
    asked: Option<u64>,
    /// LogRequests the peer sent, and the one that is not answered.
    log_requests_received: usize,
    owed: Option<u64>,
}

impl Session {
    const fn new(local: Identity, expected: Option<Identity>) -> Self {
        Self {
            state: SessionState::Connecting,
            standing: Standing::None,
            local,
            expected,
            peer: None,
            request_received: false,
            restoring: Restoring::No,
            events: 0,
            log_requests_sent: 0,
            asked: None,
            log_requests_received: 0,
            owed: None,
        }
    }

    /// Creates a session for a stream that a peer opened. It starts in
    /// `Connecting`. `local` is the local identity.
    pub const fn inbound(local: Identity) -> Self {
        Self::new(local, None)
    }

    /// Creates a session for a stream the local side opened to reach the
    /// identity `expected`. It starts in `Connecting`.
    ///
    /// The session can only ever be authenticated as `expected`. Any other
    /// identity ends it with [`ProtocolError::IdentityMismatch`], which the
    /// caller reports to the user and never resolves by itself
    /// (`docs/PROTOCOL.md` section 4.4).
    pub const fn outbound(local: Identity, expected: Identity) -> Self {
        Self::new(local, Some(expected))
    }

    /// For an outbound session of a local identity that was restored from a
    /// backup: its log, as it was sent on this session, has `count` events,
    /// and the responder may give the ones that follow (section 4.8).
    #[must_use]
    pub const fn restoring(mut self, count: u64) -> Self {
        if self.expected.is_some() {
            self.restoring = Restoring::Due {
                next: count,
                count: None,
                events: 0,
            };
        }
        self
    }

    /// Returns which side opened the session.
    pub const fn initiator(&self) -> Initiator {
        if self.expected.is_some() {
            Initiator::Local
        } else {
            Initiator::Remote
        }
    }

    /// Returns the current state.
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// Returns the standing of the peer. Meaningful once the session is
    /// authenticated.
    pub const fn standing(&self) -> Standing {
        self.standing
    }

    /// Returns the identity of the authenticated peer, once there is one.
    pub fn peer(&self) -> Option<&Identity> {
        self.peer.as_ref().map(VerifiedCredential::identity)
    }

    /// Returns the credential that authenticated the peer.
    pub const fn peer_credential(&self) -> Option<&VerifiedCredential> {
        self.peer.as_ref()
    }

    /// Returns what may arrive from the peer now, for the frame decoder: a
    /// LogPage only where one is due, and in the shape of its place.
    pub const fn expected(&self) -> Expected {
        let page = match (self.state, self.restoring, self.asked) {
            (SessionState::AuthenticatedUnknown, Restoring::Due { next, .. }, _) => {
                Some(PagePlace::At(next))
            }
            (SessionState::AuthenticatedContact, _, Some(from)) => Some(PagePlace::At(from)),
            _ => None,
        };
        Expected::new(self.state, page)
    }

    fn violation<T>(&mut self, error: ProtocolError) -> Result<T, ProtocolError> {
        self.state = SessionState::Closed;
        Err(error)
    }

    fn transition(&mut self, next: SessionState) -> Result<(), ProtocolError> {
        if self.state.can_transition_to(next) {
            self.state = next;
            Ok(())
        } else {
            Err(ProtocolError::MessageNotPermitted)
        }
    }

    /// Takes one of the steps that lead to authentication.
    fn step(&mut self, from: SessionState, to: SessionState) -> Result<(), ProtocolError> {
        if self.state == from {
            self.transition(to)
        } else {
            Err(ProtocolError::MessageNotPermitted)
        }
    }

    /// The transport stream is established. A fetch on it comes before the
    /// session and has no state here.
    pub fn stream_established(&mut self) -> Result<(), ProtocolError> {
        self.step(SessionState::Connecting, SessionState::CryptoHandshake)
    }

    /// The four handshake messages were exchanged and the encrypted channel
    /// exists.
    pub fn handshake_completed(&mut self) -> Result<(), ProtocolError> {
        self.step(SessionState::CryptoHandshake, SessionState::LogExchange)
    }

    /// The initiator's log was exchanged: on the initiator its last page is
    /// written, on the responder the last one was read and verified.
    pub fn log_exchanged(&mut self) -> Result<(), ProtocolError> {
        self.step(SessionState::LogExchange, SessionState::IdentityAuth)
    }

    /// The handshake and the log authenticated the peer.
    ///
    /// `credential` is the credential that stands for the peer. On an
    /// inbound session it is that of message 3, which verified under the
    /// head of the log its pages brought. On an outbound session it is the
    /// one that was dialed: the responder proved that it holds its transport
    /// keys. `standing` is what the local side decided for this session
    /// (`docs/PROTOCOL.md` section 6.2).
    ///
    /// The session ends if the identity of the credential is the local one,
    /// or, on an outbound session, any identity but the one that was
    /// dialed.
    ///
    /// The session enters `AuthenticatedUnknown`. The returned actions are
    /// the first message of section 6.4.
    pub fn authenticated(
        &mut self,
        credential: VerifiedCredential,
        standing: Standing,
    ) -> Result<Vec<Action>, ProtocolError> {
        if self.state != SessionState::IdentityAuth {
            return Err(ProtocolError::MessageNotPermitted);
        }
        if *credential.identity() == self.local {
            // Nobody else holds the local identity's keys, and a session
            // with oneself is not a session.
            return self.violation(ProtocolError::AuthenticationFailed);
        }
        if self
            .expected
            .is_some_and(|expected| expected != *credential.identity())
        {
            return self.violation(ProtocolError::IdentityMismatch);
        }
        self.transition(SessionState::AuthenticatedUnknown)?;
        self.peer = Some(credential);
        self.standing = standing;
        Ok(match standing {
            Standing::Accepted => vec![Action::SendContactAccept],
            Standing::Requested => vec![Action::SendContactRequest],
            Standing::None
            | Standing::Declined
            | Standing::Blocked
            | Standing::StaleCredential
            | Standing::PendingSuccessor => Vec::new(),
        })
    }

    /// A message arrived. It has passed the frame checks and its body has
    /// been decoded.
    ///
    /// Returns what to do. An error is a protocol violation: the session is
    /// over and the stream must be closed without sending anything.
    pub fn receive(&mut self, message: &Message) -> Result<Vec<Action>, ProtocolError> {
        // After a Close was sent or received nothing is processed any more.
        if matches!(self.state, SessionState::Closing | SessionState::Closed) {
            return Ok(Vec::new());
        }
        if !self.expected().permits(message.message_type()) {
            return self.violation(ProtocolError::MessageNotPermitted);
        }
        // A card or a credential inside a message must be the sender's own.
        // This is checked before the standing of the peer is looked at, so
        // the outcome is the same for every peer.
        if !self.belongs_to_peer(message) {
            return self.violation(ProtocolError::IdentityMismatch);
        }
        match self.state {
            SessionState::AuthenticatedUnknown => self.receive_unconfirmed(message),
            SessionState::AuthenticatedContact => self.receive_confirmed(message),
            // The gate above lets nothing through in the remaining states.
            // The pages of `LogExchange` are read before there is a peer,
            // and not here.
            SessionState::Connecting
            | SessionState::Fetch
            | SessionState::CryptoHandshake
            | SessionState::LogExchange
            | SessionState::IdentityAuth
            | SessionState::Closing
            | SessionState::Closed => self.violation(ProtocolError::MessageNotPermitted),
        }
    }

    /// Checks the card or the credential inside a message against the
    /// authenticated peer. Messages without one pass.
    ///
    /// The card in a ContactRequest states exactly the credential that
    /// authenticated its sender, whichever side opened the session (section
    /// 8.3). The credential in an EndpointUpdate is the peer's and may state
    /// something else: that is how a successor, a new endpoint or a rotation
    /// is announced (section 8.8).
    fn belongs_to_peer(&self, message: &Message) -> bool {
        let Some(peer) = &self.peer else {
            return false;
        };
        match message {
            Message::ContactRequest(request) => peer.credential().states_card(&request.card),
            Message::EndpointUpdate(update) => update.credential().identity() == peer.identity(),
            _ => true,
        }
    }

    fn receive_unconfirmed(&mut self, message: &Message) -> Result<Vec<Action>, ProtocolError> {
        if let Message::LogPage(page) = message {
            return self.take_restoring(page);
        }
        if matches!(message, Message::Close) {
            self.state = SessionState::Closed;
            return Ok(vec![Action::Disconnect]);
        }
        match self.restoring {
            Restoring::No => {}
            // The pages are the first frames or none.
            Restoring::Due { count: None, .. } => self.restoring = Restoring::No,
            // A responder that sends them makes no session: Close follows.
            Restoring::Due { count: Some(_), .. } | Restoring::Over => {
                return self.violation(ProtocolError::MessageNotPermitted);
            }
        }
        let is_request = matches!(message, Message::ContactRequest(_));
        if is_request {
            // A request is made once per session.
            if self.request_received {
                return self.violation(ProtocolError::MessageNotPermitted);
            }
            self.request_received = true;
        }
        match self.standing {
            Standing::Accepted => {
                if is_request {
                    // The peer does not know yet that it was accepted.
                    // ContactAccept was sent when the session authenticated.
                    Ok(Vec::new())
                } else {
                    self.transition(SessionState::AuthenticatedContact)?;
                    Ok(vec![Action::Confirmed])
                }
            }
            Standing::Requested => {
                self.standing = Standing::Accepted;
                if is_request {
                    // Both sides asked. Confirmed once the peer's
                    // ContactAccept arrives.
                    Ok(vec![Action::MarkAccepted, Action::SendContactAccept])
                } else {
                    self.transition(SessionState::AuthenticatedContact)?;
                    Ok(vec![
                        Action::MarkAccepted,
                        Action::SendContactAccept,
                        Action::Confirmed,
                    ])
                }
            }
            Standing::None
            | Standing::Declined
            | Standing::Blocked
            | Standing::StaleCredential
            | Standing::PendingSuccessor => {
                // One path for every identity that is not a contact. The
                // Close goes out first; whether the request is looked at
                // afterwards is local and cannot be seen by the peer.
                self.transition(SessionState::Closing)?;
                let mut actions = vec![Action::SendClose];
                if is_request && self.standing == Standing::None {
                    actions.push(Action::ConsiderRequest);
                }
                Ok(actions)
            }
        }
    }

    /// Takes a page of the local identity's own log that a contact holds
    /// further than the local side does (section 4.8): every page carries
    /// the same count, above what the local side has, and at most
    /// [`MAX_EVENTS_PER_CONNECTION`] events come on one connection.
    fn take_restoring(&mut self, page: &LogPage) -> Result<Vec<Action>, ProtocolError> {
        let Restoring::Due {
            next,
            count,
            events,
        } = self.restoring
        else {
            return self.violation(ProtocolError::MessageNotPermitted);
        };
        let goes_on = page.first_sequence() == next
            && page.count() > next
            && count.is_none_or(|count| count == page.count());
        if !goes_on {
            return self.violation(ProtocolError::InvalidValue);
        }
        let taken = page.events().len();
        let events = events.saturating_add(taken);
        let next = next.saturating_add(u64::try_from(taken).unwrap_or(u64::MAX));
        self.restoring = if next >= page.count() || events >= MAX_EVENTS_PER_CONNECTION {
            Restoring::Over
        } else {
            Restoring::Due {
                next,
                count: Some(page.count()),
                events,
            }
        };
        Ok(vec![Action::Restore])
    }

    fn receive_confirmed(&mut self, message: &Message) -> Result<Vec<Action>, ProtocolError> {
        Ok(match message {
            Message::Close => {
                self.state = SessionState::Closed;
                vec![Action::Disconnect]
            }
            // A conforming peer does not send these after confirmation.
            // They change nothing.
            Message::ContactRequest(_) | Message::ContactAccept => Vec::new(),
            Message::EndpointUpdate(update) => self.take_page(update.page()),
            Message::LogPage(page) => {
                self.asked = None;
                self.take_page(page)
            }
            Message::LogRequest(from) => {
                if self.owed.is_some() || self.log_requests_received >= MAX_LOG_REQUESTS_PER_SESSION
                {
                    return self.violation(ProtocolError::MessageNotPermitted);
                }
                self.log_requests_received = self.log_requests_received.saturating_add(1);
                self.owed = Some(*from);
                vec![Action::SendLogPage(*from)]
            }
            _ => vec![Action::Deliver],
        })
    }

    /// Counts the events of a page of the peer's log. One that would take
    /// the count above [`MAX_EVENTS_PER_SESSION`] is not taken, and the
    /// session ends with Close; the next one starts a new count (section
    /// 17.4).
    fn take_page(&mut self, page: &LogPage) -> Vec<Action> {
        let events = self.events.saturating_add(page.events().len());
        if events > MAX_EVENTS_PER_SESSION {
            return self.close();
        }
        self.events = events;
        vec![Action::Deliver]
    }

    /// Returns true if the local side may send a message of this type now.
    ///
    /// In `Closing` this is true for Close alone: the state is entered when
    /// the decision to close is taken, and the Close still has to be
    /// written. Before the peer is authenticated nothing may be sent: the
    /// handshake messages and the pages of the initiator's log are not
    /// messages of this kind.
    ///
    /// A LogPage is sent only where one is owed. A LogRequest is sent only
    /// if none is outstanding, fewer than
    /// [`MAX_LOG_REQUESTS_PER_SESSION`] were sent, and the answer fits the
    /// events left to this session.
    pub const fn may_send(&self, message_type: MessageType) -> bool {
        match self.state {
            SessionState::AuthenticatedUnknown => match message_type {
                MessageType::Close => true,
                MessageType::ContactAccept => matches!(self.standing, Standing::Accepted),
                MessageType::ContactRequest => matches!(self.standing, Standing::Requested),
                _ => false,
            },
            SessionState::AuthenticatedContact => match message_type {
                MessageType::ContactRequest => false,
                MessageType::LogPage => self.owed.is_some(),
                MessageType::LogRequest => {
                    self.asked.is_none()
                        && self.log_requests_sent < MAX_LOG_REQUESTS_PER_SESSION
                        && self.events.saturating_add(MAX_PAGE_EVENTS) <= MAX_EVENTS_PER_SESSION
                }
                _ => true,
            },
            SessionState::Closing => matches!(message_type, MessageType::Close),
            SessionState::Connecting
            | SessionState::Fetch
            | SessionState::CryptoHandshake
            | SessionState::LogExchange
            | SessionState::IdentityAuth
            | SessionState::Closed => false,
        }
    }

    /// The local side sends this message: [`Self::may_send`] for its type,
    /// what its content has to be, and the record that it was sent.
    ///
    /// An EndpointUpdate is the local identity's own, and a LogPage the one
    /// the peer asked for. Fails with [`ProtocolError::InvalidValue`] for a
    /// message that is not, and with [`ProtocolError::MessageNotPermitted`]
    /// for one that may not be sent now. The session is the same after an
    /// error: it is the caller's mistake, not the peer's.
    pub fn sending(&mut self, message: &Message) -> Result<(), ProtocolError> {
        if !self.may_send(message.message_type()) {
            return Err(ProtocolError::MessageNotPermitted);
        }
        match message {
            Message::EndpointUpdate(update) if *update.credential().identity() != self.local => {
                Err(ProtocolError::InvalidValue)
            }
            Message::LogPage(page) => {
                let asked_for = self
                    .owed
                    .is_some_and(|from| page.is_at(PagePlace::At(from)));
                if !asked_for {
                    return Err(ProtocolError::InvalidValue);
                }
                self.owed = None;
                Ok(())
            }
            Message::LogRequest(from) => {
                self.log_requests_sent = self.log_requests_sent.saturating_add(1);
                self.asked = Some(*from);
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// The local side ends the session on purpose: the user quits, a limit
    /// is reached, the session lost a duplicate resolution, or an
    /// unconfirmed session timed out.
    pub fn close(&mut self) -> Vec<Action> {
        match self.state {
            SessionState::AuthenticatedUnknown | SessionState::AuthenticatedContact => {
                self.state = SessionState::Closing;
                vec![Action::SendClose]
            }
            SessionState::Closing | SessionState::Closed => Vec::new(),
            SessionState::Connecting
            | SessionState::Fetch
            | SessionState::CryptoHandshake
            | SessionState::LogExchange
            | SessionState::IdentityAuth => {
                self.state = SessionState::Closed;
                vec![Action::Disconnect]
            }
        }
    }

    /// The user blocked the peer of this session.
    ///
    /// The peer sees the same Close as for any other end of a session.
    pub fn peer_blocked(&mut self) -> Vec<Action> {
        self.standing = Standing::Blocked;
        self.close()
    }

    /// The user deleted the contact, or withdrew a request, while this
    /// session was open. The peer sees the same Close as for any other end
    /// of a session.
    pub fn contact_removed(&mut self) -> Vec<Action> {
        self.standing = Standing::None;
        self.close()
    }

    /// The credential this session was authenticated with no longer stands
    /// for the contact: a successor took over, the contact's record followed
    /// a rotation of the identity, or the identity was found in conflict or
    /// abandoned (section 11.4). The session loses its standing and ends.
    /// Nothing it receives afterwards is delivered. The peer sees the same
    /// Close as for any other end of a session.
    pub fn withdraw(&mut self) -> Vec<Action> {
        self.standing = Standing::StaleCredential;
        self.close()
    }

    /// The stream is gone, for whatever reason.
    pub fn stream_closed(&mut self) {
        self.state = SessionState::Closed;
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Sample messages and sessions for tests. The peer is Alice, the local
    //! identity Bob, and Mallory is neither.

    use super::super::testing::{ALICE, BOB, History};
    use super::{Action, Identity, Session, Standing, VerifiedCredential};
    use crate::body::{FileChunk, MessageId, TransferId};
    use crate::text::{ChatText, DisplayName, Filename, IntroductionText, ProfileText};
    use crate::v1::body::{ContactRequest, EndpointUpdate, Message};
    use crate::v1::{Card, LogPage, MessageType, PagePlace};

    /// The peer in session tests.
    pub(crate) const PEER: History = ALICE;

    /// The local identity in session tests.
    pub(crate) const LOCAL: History = BOB;

    /// The credential of an identity as it is used throughout the tests:
    /// under its inception, at the first epoch.
    pub(crate) fn credential(of: History) -> VerifiedCredential {
        of.credential(0, 1, 1, 1)
    }

    /// The card of that credential.
    pub(crate) fn card(of: History) -> Card {
        of.card(0, 1, 1, 1, None)
    }

    pub(crate) fn peer() -> Identity {
        PEER.log(1).identity()
    }

    pub(crate) fn local() -> Identity {
        LOCAL.log(1).identity()
    }

    /// A new session for a stream the peer opened.
    pub(crate) fn inbound() -> Session {
        Session::inbound(local())
    }

    /// The EndpointUpdate of an identity after `events` events.
    pub(crate) fn update(of: History, events: u8) -> Message {
        let credential = of.credential(events - 1, 1, 1, 1);
        let update = EndpointUpdate::new(&of.log(events), credential.credential());
        Message::EndpointUpdate(Box::new(update.unwrap()))
    }

    /// A page of the first `events` events of an identity.
    pub(crate) fn page(of: History, events: u8, place: PagePlace) -> Message {
        let page = LogPage::of_log(of.log(events).events(), place).unwrap();
        Message::LogPage(Box::new(page))
    }

    /// One message of the given type as the identity `from` would send it.
    pub(crate) fn sample(message_type: MessageType, from: History) -> Message {
        let transfer = TransferId::from_bytes([3; 16]);
        let id = MessageId::from_bytes([4; 16]);
        match message_type {
            MessageType::Close => Message::Close,
            MessageType::Ping => Message::Ping([1; 8]),
            MessageType::Pong => Message::Pong([1; 8]),
            MessageType::ContactRequest => request_with(card(from)),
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
            MessageType::EndpointUpdate => update(from, 1),
            MessageType::LogRequest => Message::LogRequest(0),
            MessageType::LogPage => page(from, 1, PagePlace::At(0)),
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
        }
    }

    /// A contact request that carries the given card.
    pub(crate) fn request_with(card: Card) -> Message {
        Message::ContactRequest(Box::new(ContactRequest {
            card,
            invitation: None,
            display_name: DisplayName::new("Peer").unwrap(),
            introduction: IntroductionText::new("hello").unwrap(),
        }))
    }

    /// A message of the given type as the peer of the session would send it.
    pub(crate) fn from_peer(message_type: MessageType) -> Message {
        sample(message_type, PEER)
    }

    /// Takes a new session to the point where its peer can be authenticated.
    pub(crate) fn exchanged(mut session: Session) -> Session {
        session.stream_established().unwrap();
        session.handshake_completed().unwrap();
        session.log_exchanged().unwrap();
        session
    }

    /// An inbound session whose handshake finished, whose log was read, and
    /// whose peer has not been authenticated yet.
    pub(crate) fn awaiting_authentication() -> Session {
        exchanged(inbound())
    }

    /// A session in `AuthenticatedUnknown` with a peer of the given
    /// standing, and the actions that authentication produced.
    pub(crate) fn authenticated(standing: Standing) -> (Session, Vec<Action>) {
        let mut session = awaiting_authentication();
        let first = session.authenticated(credential(PEER), standing).unwrap();
        (session, first)
    }

    /// A confirmed session with an accepted contact.
    pub(crate) fn confirmed() -> Session {
        let (mut session, _) = authenticated(Standing::Accepted);
        session.receive(&Message::ContactAccept).unwrap();
        session
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::super::Card;
    use super::super::testing::{History, MALLORY, capability};
    use super::testing::{
        LOCAL, PEER, authenticated, awaiting_authentication, card, confirmed, credential,
        exchanged, from_peer, inbound, local, page, peer, request_with, sample, update,
    };
    use super::*;

    const NON_CONTACTS: [Standing; 5] = [
        Standing::None,
        Standing::Declined,
        Standing::Blocked,
        Standing::StaleCredential,
        Standing::PendingSuccessor,
    ];

    const ALL_STANDINGS: [Standing; 7] = [
        Standing::None,
        Standing::Declined,
        Standing::Blocked,
        Standing::StaleCredential,
        Standing::PendingSuccessor,
        Standing::Requested,
        Standing::Accepted,
    ];

    /// An identity that is not the peer.
    const STRANGER: History = MALLORY;

    fn visible(actions: &[Action]) -> Vec<Action> {
        actions
            .iter()
            .copied()
            .filter(|action| action.is_visible_to_peer())
            .collect()
    }

    type Transcript = (Vec<Vec<Action>>, Result<(), ProtocolError>, SessionState);

    /// Everything the peer can observe of a session with the given standing
    /// when it sends the given messages: the visible actions after
    /// authentication and after each message, the outcome, and the final
    /// state.
    fn transcript(standing: Standing, messages: &[Message]) -> Transcript {
        let (mut session, first) = authenticated(standing);
        let mut seen = vec![visible(&first)];
        let mut outcome = Ok(());
        for message in messages {
            match session.receive(message) {
                Ok(actions) => seen.push(visible(&actions)),
                Err(error) => {
                    outcome = Err(error);
                    break;
                }
            }
        }
        (seen, outcome, session.state())
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Side {
        A,
        B,
    }

    /// Two sessions connected to each other. `a` has the identity `LOCAL`
    /// and opened the stream to `b`, which has the identity `PEER`. What one
    /// side is told to send is built as a real message and delivered to the
    /// other, in order, as a stream would.
    struct Link {
        a: Session,
        b: Session,
        /// Every action each side was told to take, in order.
        a_actions: Vec<Action>,
        b_actions: Vec<Action>,
    }

    impl Link {
        /// Runs the two sessions until neither has anything left to send.
        /// Each side holds the other with the given standing.
        fn connect(a_holds_b: Standing, b_holds_a: Standing) -> Self {
            let mut link = Self {
                a: exchanged(Session::outbound(local(), peer())),
                b: exchanged(Session::inbound(peer())),
                a_actions: Vec::new(),
                b_actions: Vec::new(),
            };
            let mut wire = VecDeque::new();

            // The responder is authenticated first: the initiator dialed
            // its credential. Then the responder takes the credential the
            // initiator presented.
            let first = link.a.authenticated(credential(PEER), a_holds_b).unwrap();
            link.act(Side::A, first, &mut wire);
            let first = link.b.authenticated(credential(LOCAL), b_holds_a).unwrap();
            link.act(Side::B, first, &mut wire);

            link.run(wire);
            link
        }

        /// Records what one side was told to do and puts what it sends on
        /// the wire.
        fn act(&mut self, side: Side, actions: Vec<Action>, wire: &mut VecDeque<(Side, Message)>) {
            let (session, own, to) = match side {
                Side::A => (&mut self.a, LOCAL, Side::B),
                Side::B => (&mut self.b, PEER, Side::A),
            };
            for action in &actions {
                let message = match action {
                    Action::SendContactAccept => Message::ContactAccept,
                    Action::SendContactRequest => sample(MessageType::ContactRequest, own),
                    Action::SendLogPage(from) => page(own, 3, PagePlace::At(*from)),
                    Action::SendClose => Message::Close,
                    _ => continue,
                };
                assert_eq!(session.sending(&message), Ok(()), "{action:?}");
                wire.push_back((to, message));
            }
            match side {
                Side::A => self.a_actions.extend(actions),
                Side::B => self.b_actions.extend(actions),
            }
        }

        fn run(&mut self, mut wire: VecDeque<(Side, Message)>) {
            while let Some((to, message)) = wire.pop_front() {
                let session = match to {
                    Side::A => &mut self.a,
                    Side::B => &mut self.b,
                };
                let actions = session.receive(&message).unwrap();
                self.act(to, actions, &mut wire);
            }
            // A Close ends with the stream gone for both sides.
            let closed = self
                .a_actions
                .iter()
                .chain(&self.b_actions)
                .any(|action| matches!(action, Action::SendClose | Action::Disconnect));
            if closed {
                self.a.stream_closed();
                self.b.stream_closed();
            }
        }

        /// One side sends an application message on the running link.
        fn send(&mut self, from: Side, message: Message) {
            let (session, to) = match from {
                Side::A => (&mut self.a, Side::B),
                Side::B => (&mut self.b, Side::A),
            };
            session.sending(&message).unwrap();
            self.run(VecDeque::from([(to, message)]));
        }
    }

    #[test]
    fn crossing_requests_accept_each_other() {
        // T-CONTACT-2. Both users imported the other's card. Each side
        // sends a request, takes the other's request as the acceptance, and
        // the session is confirmed on both ends without a reconnect.
        let link = Link::connect(Standing::Requested, Standing::Requested);
        let expected = vec![
            Action::SendContactRequest,
            Action::MarkAccepted,
            Action::SendContactAccept,
            Action::Confirmed,
        ];
        assert_eq!(link.a_actions, expected);
        assert_eq!(link.b_actions, expected);
        for session in [&link.a, &link.b] {
            assert_eq!(session.state(), SessionState::AuthenticatedContact);
            assert_eq!(session.standing(), Standing::Accepted);
        }
    }

    #[test]
    fn a_request_to_an_accepting_side_confirms_both() {
        // T-CONTACT-5. The requester learns of the acceptance on this
        // session.
        let mut link = Link::connect(Standing::Requested, Standing::Accepted);
        assert_eq!(
            link.a_actions,
            vec![
                Action::SendContactRequest,
                Action::MarkAccepted,
                Action::SendContactAccept,
                Action::Confirmed
            ]
        );
        assert_eq!(
            link.b_actions,
            vec![Action::SendContactAccept, Action::Confirmed]
        );

        // Application data flows in both directions afterwards.
        link.send(Side::A, sample(MessageType::ChatMessage, LOCAL));
        assert_eq!(link.b_actions.last(), Some(&Action::Deliver));
        link.send(Side::B, sample(MessageType::EndpointUpdate, PEER));
        assert_eq!(link.a_actions.last(), Some(&Action::Deliver));
    }

    #[test]
    fn one_sided_contact_is_never_confirmed() {
        // T-CONTACT-4. One side holds the other as accepted, the other side
        // has no record (deleted, lost its state, restored a backup). In
        // either direction the keeper offers ContactAccept and gets a Close.
        let link = Link::connect(Standing::Accepted, Standing::None);
        assert_eq!(
            link.a_actions,
            vec![Action::SendContactAccept, Action::Disconnect]
        );
        assert_eq!(link.b_actions, vec![Action::SendClose]);

        let link = Link::connect(Standing::None, Standing::Accepted);
        assert_eq!(link.a_actions, vec![Action::SendClose]);
        assert_eq!(
            link.b_actions,
            vec![Action::SendContactAccept, Action::Disconnect]
        );
        assert_eq!(link.a.state(), SessionState::Closed);
        assert_eq!(link.b.state(), SessionState::Closed);
    }

    #[test]
    fn a_requester_cannot_tell_why_it_was_turned_away() {
        // T-ORACLE-1 from the other end of the stream. A real requester
        // runs against a side that does not know it, declined it, blocked
        // it, or holds it as a contact and was shown a stale credential.
        // Everything the requester is told to do, and the state it ends
        // in, is the same in all cases.
        let reference = Link::connect(Standing::Requested, Standing::None);
        assert_eq!(
            reference.a_actions,
            vec![Action::SendContactRequest, Action::Disconnect]
        );
        assert_eq!(
            reference.b_actions,
            vec![Action::SendClose, Action::ConsiderRequest]
        );
        for standing in [
            Standing::Declined,
            Standing::Blocked,
            Standing::StaleCredential,
        ] {
            let link = Link::connect(Standing::Requested, standing);
            assert_eq!(link.a_actions, reference.a_actions, "{standing:?}");
            assert_eq!(link.a.state(), reference.a.state());
            assert_eq!(link.a.standing(), Standing::Requested);
            assert_eq!(link.b_actions, vec![Action::SendClose]);
        }
    }

    #[test]
    fn every_pair_of_standings_ends_consistently() {
        // A session is confirmed on both sides or on neither, and exactly
        // when each side holds the other as requested or accepted.
        for a_holds_b in ALL_STANDINGS {
            for b_holds_a in ALL_STANDINGS {
                let link = Link::connect(a_holds_b, b_holds_a);
                let pair = format!("{a_holds_b:?} / {b_holds_a:?}");
                let confirmed =
                    |session: &Session| session.state() == SessionState::AuthenticatedContact;
                let expected = a_holds_b.is_contact() && b_holds_a.is_contact();
                assert_eq!(confirmed(&link.a), expected, "{pair}");
                assert_eq!(confirmed(&link.b), expected, "{pair}");

                for (actions, held) in [(&link.a_actions, a_holds_b), (&link.b_actions, b_holds_a)]
                {
                    assert!(!actions.contains(&Action::Deliver), "{pair}");
                    assert_eq!(actions.contains(&Action::Confirmed), expected, "{pair}");
                    // Nobody becomes a contact that the user did not ask
                    // for, and nobody becomes one against the other side.
                    assert_eq!(
                        actions.contains(&Action::MarkAccepted),
                        expected && held == Standing::Requested,
                        "{pair}"
                    );
                }
            }
        }
    }

    #[test]
    fn only_requested_and_accepted_are_contacts() {
        for standing in ALL_STANDINGS {
            assert_eq!(
                standing.is_contact(),
                matches!(standing, Standing::Requested | Standing::Accepted),
                "{standing:?}"
            );
        }
    }

    #[test]
    fn states_are_entered_in_order() {
        type Step = fn(&mut Session) -> Result<(), ProtocolError>;
        let steps: [(SessionState, Step); 3] = [
            (SessionState::Connecting, Session::stream_established),
            (SessionState::CryptoHandshake, Session::handshake_completed),
            (SessionState::LogExchange, Session::log_exchanged),
        ];
        let mut session = inbound();
        for (index, (state, step)) in steps.iter().enumerate() {
            assert_eq!(session.state(), *state);
            for (other, (_, skip)) in steps.iter().enumerate() {
                if other != index {
                    assert!(skip(&mut session).is_err());
                }
            }
            assert!(
                session
                    .authenticated(credential(PEER), Standing::Accepted)
                    .is_err()
            );
            assert_eq!(session.state(), *state);
            step(&mut session).unwrap();
        }
        assert_eq!(session.state(), SessionState::IdentityAuth);
        assert!(session.log_exchanged().is_err());
        assert_eq!(session.peer(), None);
        assert_eq!(session.peer_credential(), None);
    }

    #[test]
    fn a_session_is_authenticated_once() {
        let mut session = awaiting_authentication();
        assert_eq!(
            session.authenticated(credential(PEER), Standing::None),
            Ok(Vec::new())
        );
        assert_eq!(session.peer(), Some(&peer()));
        assert_eq!(session.peer_credential(), Some(&credential(PEER)));
        assert_eq!(session.state(), SessionState::AuthenticatedUnknown);
        // Calling it again is refused and changes nothing.
        for again in [credential(PEER), credential(STRANGER)] {
            assert_eq!(
                session.authenticated(again, Standing::Accepted),
                Err(ProtocolError::MessageNotPermitted)
            );
            assert_eq!(session.state(), SessionState::AuthenticatedUnknown);
            assert_eq!(session.standing(), Standing::None);
            assert_eq!(session.peer(), Some(&peer()));
        }
    }

    #[test]
    fn an_outbound_session_accepts_only_the_identity_it_dialed() {
        // PROTOCOL.md 4.4 and 7. The handshake layer reports another
        // identity than the one that was dialed, one that the local side
        // even holds as an accepted contact. The session ends; it does not
        // become a session with that contact.
        let outbound = || exchanged(Session::outbound(local(), peer()));

        let mut session = outbound();
        assert_eq!(session.initiator(), Initiator::Local);
        assert_eq!(
            session.authenticated(credential(STRANGER), Standing::Accepted),
            Err(ProtocolError::IdentityMismatch)
        );
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(session.peer(), None);
        // The failure ends the session. It cannot be tried again.
        assert!(
            session
                .authenticated(credential(PEER), Standing::Accepted)
                .is_err()
        );
        assert_eq!(session.peer(), None);

        let mut session = outbound();
        assert_eq!(
            session.authenticated(credential(PEER), Standing::Accepted),
            Ok(vec![Action::SendContactAccept])
        );
        assert_eq!(session.peer(), Some(&peer()));

        // An inbound session takes whoever the handshake authenticated.
        let mut session = awaiting_authentication();
        assert_eq!(session.initiator(), Initiator::Remote);
        assert!(
            session
                .authenticated(credential(STRANGER), Standing::None)
                .is_ok()
        );
        assert_eq!(session.peer(), Some(&STRANGER.log(1).identity()));
    }

    #[test]
    fn the_local_identity_is_refused_as_a_peer() {
        for session in [inbound(), Session::outbound(local(), local())] {
            let mut session = exchanged(session);
            assert_eq!(
                session.authenticated(credential(LOCAL), Standing::Accepted),
                Err(ProtocolError::AuthenticationFailed)
            );
            assert_eq!(session.state(), SessionState::Closed);
            assert_eq!(session.peer(), None);
        }
    }

    #[test]
    fn nothing_is_accepted_before_authentication() {
        // T-PROTO-STATE. No message type is legal before the handshake
        // authenticated the peer, whatever stage the session is in.
        for message_type in MessageType::ALL {
            let message = from_peer(message_type);
            for steps in 0..=3 {
                let mut session = inbound();
                if steps >= 1 {
                    session.stream_established().unwrap();
                }
                if steps >= 2 {
                    session.handshake_completed().unwrap();
                }
                if steps >= 3 {
                    session.log_exchanged().unwrap();
                }
                assert_eq!(
                    session.receive(&message),
                    Err(ProtocolError::MessageNotPermitted),
                    "{message_type:?} after {steps} steps"
                );
                assert_eq!(session.state(), SessionState::Closed);
                assert_eq!(session.peer(), None);
            }
        }
    }

    #[test]
    fn first_message_depends_only_on_the_standing() {
        assert_eq!(
            authenticated(Standing::Accepted).1,
            vec![Action::SendContactAccept]
        );
        assert_eq!(
            authenticated(Standing::Requested).1,
            vec![Action::SendContactRequest]
        );
        for standing in NON_CONTACTS {
            assert_eq!(authenticated(standing).1, Vec::new());
        }
    }

    #[test]
    fn accepted_contacts_confirm_with_contact_accept() {
        let (mut session, _) = authenticated(Standing::Accepted);
        assert_eq!(
            session.receive(&Message::ContactAccept),
            Ok(vec![Action::Confirmed])
        );
        assert_eq!(session.state(), SessionState::AuthenticatedContact);
        assert_eq!(
            session.receive(&from_peer(MessageType::ChatMessage)),
            Ok(vec![Action::Deliver])
        );
    }

    #[test]
    fn a_request_from_an_accepted_peer_changes_nothing() {
        let (mut session, _) = authenticated(Standing::Accepted);
        assert_eq!(
            session.receive(&from_peer(MessageType::ContactRequest)),
            Ok(Vec::new())
        );
        assert_eq!(session.state(), SessionState::AuthenticatedUnknown);
        assert_eq!(
            session.receive(&Message::ContactAccept),
            Ok(vec![Action::Confirmed])
        );
    }

    #[test]
    fn a_second_request_before_confirmation_is_a_violation() {
        for standing in [Standing::Accepted, Standing::Requested] {
            let (mut session, _) = authenticated(standing);
            let request = from_peer(MessageType::ContactRequest);
            assert!(session.receive(&request).is_ok());
            assert_eq!(
                session.receive(&request),
                Err(ProtocolError::MessageNotPermitted),
                "{standing:?}"
            );
            assert_eq!(session.state(), SessionState::Closed);
        }
    }

    #[test]
    fn a_requested_peer_that_accepts_becomes_a_contact() {
        // T-CONTACT-5.
        let (mut session, _) = authenticated(Standing::Requested);
        assert_eq!(
            session.receive(&Message::ContactAccept),
            Ok(vec![
                Action::MarkAccepted,
                Action::SendContactAccept,
                Action::Confirmed
            ])
        );
        assert_eq!(session.state(), SessionState::AuthenticatedContact);
        assert_eq!(session.standing(), Standing::Accepted);
    }

    #[test]
    fn a_stranger_request_is_answered_with_close_and_then_considered() {
        let (mut session, _) = authenticated(Standing::None);
        assert_eq!(
            session.receive(&from_peer(MessageType::ContactRequest)),
            Ok(vec![Action::SendClose, Action::ConsiderRequest])
        );
        assert_eq!(session.state(), SessionState::Closing);
        // Whatever follows is not processed.
        assert_eq!(
            session.receive(&from_peer(MessageType::ChatMessage)),
            Ok(Vec::new())
        );
        assert_eq!(
            session.receive(&from_peer(MessageType::ContactRequest)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn requests_from_other_non_contacts_are_not_considered() {
        // A declined or blocked identity is not asked about again. A
        // contact that presented a stale credential has a record already.
        for standing in [
            Standing::Declined,
            Standing::Blocked,
            Standing::StaleCredential,
        ] {
            let (mut session, _) = authenticated(standing);
            assert_eq!(
                session.receive(&from_peer(MessageType::ContactRequest)),
                Ok(vec![Action::SendClose]),
                "{standing:?}"
            );
            assert_eq!(session.state(), SessionState::Closing);
        }
    }

    #[test]
    fn a_request_with_a_card_of_another_identity_is_a_violation_for_everyone() {
        // PROTOCOL.md 8.3: the card in a ContactRequest must be the
        // sender's own. The outcome must not depend on the standing, or it
        // would tell the sender something about it.
        let foreign = sample(MessageType::ContactRequest, STRANGER);
        for standing in ALL_STANDINGS {
            let (mut session, _) = authenticated(standing);
            assert_eq!(
                session.receive(&foreign),
                Err(ProtocolError::IdentityMismatch),
                "{standing:?}"
            );
            assert_eq!(session.state(), SessionState::Closed);
            assert_eq!(
                session.standing(),
                standing,
                "a foreign card must not change the standing"
            );
        }
    }

    /// Cards of the peer that state something else than the credential that
    /// authenticated it: other transport keys, another epoch, another
    /// endpoint, another key state.
    fn other_cards() -> [Card; 4] {
        [
            PEER.card(0, 2, 1, 1, None),
            PEER.card(0, 1, 2, 1, None),
            PEER.card(0, 1, 1, 2, None),
            PEER.card(1, 1, 1, 1, None),
        ]
    }

    /// A session with the peer that the local side opened.
    fn dialed(standing: Standing) -> Session {
        let mut session = exchanged(Session::outbound(local(), peer()));
        session.authenticated(credential(PEER), standing).unwrap();
        session
    }

    #[test]
    fn a_request_states_the_credential_that_authenticated_its_sender() {
        // PROTOCOL.md 8.3, for a peer that opened the session and for one
        // that was dialed, whatever the standing. A request with any other
        // card of the same identity is a violation.
        for other in other_cards() {
            assert_eq!(other.identity(), &peer());
            assert_ne!(other, card(PEER));
            for standing in ALL_STANDINGS {
                for mut session in [authenticated(standing).0, dialed(standing)] {
                    assert_eq!(
                        session.receive(&request_with(other.clone())),
                        Err(ProtocolError::IdentityMismatch),
                        "{standing:?}"
                    );
                    assert_eq!(session.state(), SessionState::Closed);
                }
            }
        }
        for mut session in [
            authenticated(Standing::Requested).0,
            dialed(Standing::Requested),
        ] {
            assert_eq!(
                session.receive(&request_with(card(PEER))),
                Ok(vec![Action::MarkAccepted, Action::SendContactAccept])
            );
        }
    }

    #[test]
    fn an_endpoint_update_of_another_identity_is_a_violation() {
        let mut session = confirmed();
        assert_eq!(
            session.receive(&from_peer(MessageType::EndpointUpdate)),
            Ok(vec![Action::Deliver])
        );
        assert_eq!(
            session.receive(&sample(MessageType::EndpointUpdate, STRANGER)),
            Err(ProtocolError::IdentityMismatch)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn an_endpoint_update_may_announce_another_credential() {
        // PROTOCOL.md 8.8. The credential is the sender's own, under a
        // later key state. That is not a violation; what it means for the
        // contact is decided by the record.
        let mut session = confirmed();
        assert_eq!(session.receive(&update(PEER, 2)), Ok(vec![Action::Deliver]));
        // The session keeps the credential it was authenticated with.
        assert_eq!(session.peer_credential(), Some(&credential(PEER)));
    }

    #[test]
    fn a_page_arrives_only_where_it_was_asked_for() {
        let mut session = confirmed();
        let answer = page(PEER, 3, PagePlace::At(1));
        assert_eq!(session.expected().page(), None);
        assert_eq!(
            session.clone().receive(&answer),
            Err(ProtocolError::MessageNotPermitted)
        );
        // Nothing is due before the request is sent, and one answer ends
        // it.
        session.sending(&Message::LogRequest(1)).unwrap();
        assert_eq!(session.expected().page(), Some(PagePlace::At(1)));
        assert_eq!(session.receive(&answer), Ok(vec![Action::Deliver]));
        assert_eq!(session.expected().page(), None);
        assert_eq!(
            session.receive(&answer),
            Err(ProtocolError::MessageNotPermitted)
        );
        // An unconfirmed session takes none, from any peer.
        for standing in ALL_STANDINGS {
            let (mut session, _) = authenticated(standing);
            assert_eq!(session.expected().page(), None);
            assert_eq!(
                session.receive(&from_peer(MessageType::LogPage)),
                Err(ProtocolError::MessageNotPermitted)
            );
        }
    }

    #[test]
    fn one_log_request_is_outstanding_and_eight_are_sent() {
        let mut session = confirmed();
        for _ in 0..MAX_LOG_REQUESTS_PER_SESSION {
            session.sending(&Message::LogRequest(0)).unwrap();
            assert!(!session.may_send(MessageType::LogRequest));
            assert_eq!(
                session.sending(&Message::LogRequest(0)),
                Err(ProtocolError::MessageNotPermitted)
            );
            session.receive(&page(PEER, 1, PagePlace::At(0))).unwrap();
        }
        assert!(!session.may_send(MessageType::LogRequest));
        assert_eq!(session.state(), SessionState::AuthenticatedContact);
    }

    #[test]
    fn a_log_request_is_answered_once_with_the_page_it_asks_for() {
        let mut session = confirmed();
        let answer = page(LOCAL, 3, PagePlace::At(1));
        assert_eq!(
            session.sending(&answer),
            Err(ProtocolError::MessageNotPermitted)
        );
        assert_eq!(
            session.receive(&Message::LogRequest(1)),
            Ok(vec![Action::SendLogPage(1)])
        );
        // Another page than the one asked for is not sent.
        assert_eq!(
            session.sending(&page(LOCAL, 3, PagePlace::At(0))),
            Err(ProtocolError::InvalidValue)
        );
        session.sending(&answer).unwrap();
        assert!(!session.may_send(MessageType::LogPage));
        // A request past the log is answered with its last event.
        assert_eq!(
            session.receive(&Message::LogRequest(u64::MAX)),
            Ok(vec![Action::SendLogPage(u64::MAX)])
        );
        session
            .sending(&page(LOCAL, 3, PagePlace::At(u64::MAX)))
            .unwrap();
    }

    #[test]
    fn a_second_or_a_ninth_log_request_of_the_peer_is_a_violation() {
        let mut session = confirmed();
        session.receive(&Message::LogRequest(0)).unwrap();
        assert_eq!(
            session.receive(&Message::LogRequest(0)),
            Err(ProtocolError::MessageNotPermitted)
        );
        assert_eq!(session.state(), SessionState::Closed);

        let mut session = confirmed();
        for _ in 0..MAX_LOG_REQUESTS_PER_SESSION {
            session.receive(&Message::LogRequest(0)).unwrap();
            session.sending(&page(LOCAL, 1, PagePlace::At(0))).unwrap();
        }
        assert_eq!(
            session.receive(&Message::LogRequest(0)),
            Err(ProtocolError::MessageNotPermitted)
        );
        assert_eq!(session.state(), SessionState::Closed);
    }

    #[test]
    fn a_log_request_crosses_a_confirmed_link() {
        let mut link = Link::connect(Standing::Accepted, Standing::Accepted);
        link.send(Side::A, Message::LogRequest(1));
        assert_eq!(link.b_actions.last(), Some(&Action::SendLogPage(1)));
        assert_eq!(link.a_actions.last(), Some(&Action::Deliver));
        link.send(Side::B, Message::LogRequest(9));
        assert_eq!(link.a_actions.last(), Some(&Action::SendLogPage(9)));
        assert_eq!(link.b_actions.last(), Some(&Action::Deliver));
    }

    #[test]
    fn a_session_takes_64_events_and_then_ends_with_close() {
        // Section 17.4: repeated events count. Nine updates of 7 events are
        // 63; the next is not taken.
        let mut session = confirmed();
        let seven = update(PEER, 7);
        for _ in 0..9 {
            assert_eq!(session.receive(&seven), Ok(vec![Action::Deliver]));
        }
        // No request whose answer might not fit.
        assert!(!session.may_send(MessageType::LogRequest));
        let mut other = session.clone();
        assert_eq!(session.receive(&seven), Ok(vec![Action::SendClose]));
        assert_eq!(session.state(), SessionState::Closing);
        // One event fits, and is the last.
        let one = update(PEER, 1);
        assert_eq!(other.receive(&one), Ok(vec![Action::Deliver]));
        assert_eq!(other.receive(&one), Ok(vec![Action::SendClose]));
        // An answer that no longer fits is not taken either: the update
        // came while it was on its way.
        let mut session = confirmed();
        for _ in 0..8 {
            session.receive(&seven).unwrap();
        }
        session.sending(&Message::LogRequest(0)).unwrap();
        session.receive(&seven).unwrap();
        assert_eq!(
            session.receive(&page(PEER, 8, PagePlace::At(0))),
            Ok(vec![Action::SendClose])
        );
    }

    #[test]
    fn an_update_that_is_sent_is_the_local_identitys_own() {
        let mut session = confirmed();
        assert_eq!(
            session.sending(&from_peer(MessageType::EndpointUpdate)),
            Err(ProtocolError::InvalidValue)
        );
        assert_eq!(session.sending(&update(LOCAL, 1)), Ok(()));
    }

    /// A session of a local identity restored with `count` events.
    fn restoring(count: u64) -> Session {
        let mut session = exchanged(Session::outbound(local(), peer()).restoring(count));
        session
            .authenticated(credential(PEER), Standing::Accepted)
            .unwrap();
        session
    }

    #[test]
    fn a_restoring_identity_takes_the_events_it_is_missing() {
        // Section 4.8. Three events are held, the contact has twelve: pages
        // of eight and of one.
        let mut session = restoring(3);
        assert_eq!(session.expected().page(), Some(PagePlace::At(3)));
        assert_eq!(
            session.receive(&page(LOCAL, 12, PagePlace::At(3))),
            Ok(vec![Action::Restore])
        );
        assert_eq!(session.expected().page(), Some(PagePlace::At(11)));
        // The count does not move between the pages.
        assert_eq!(
            session.clone().receive(&page(LOCAL, 13, PagePlace::At(11))),
            Err(ProtocolError::InvalidValue)
        );
        // Nothing but a page or Close comes after a page.
        for message_type in [MessageType::ContactAccept, MessageType::ContactRequest] {
            assert_eq!(
                session.clone().receive(&from_peer(message_type)),
                Err(ProtocolError::MessageNotPermitted)
            );
        }
        assert_eq!(
            session.clone().receive(&Message::Close),
            Ok(vec![Action::Disconnect])
        );
        assert_eq!(
            session.receive(&page(LOCAL, 12, PagePlace::At(11))),
            Ok(vec![Action::Restore])
        );
        // That was the last event.
        assert_eq!(session.expected().page(), None);
        assert_eq!(
            session.clone().receive(&Message::ContactAccept),
            Err(ProtocolError::MessageNotPermitted)
        );
        assert_eq!(
            session.receive(&Message::Close),
            Ok(vec![Action::Disconnect])
        );
    }

    #[test]
    fn a_restoring_identity_takes_pages_only_as_the_first_frames() {
        // A request leaves the session unconfirmed; the pages are no longer
        // due.
        let mut session = restoring(3);
        session
            .receive(&from_peer(MessageType::ContactRequest))
            .unwrap();
        assert_eq!(session.expected().page(), None);
        assert_eq!(
            session.receive(&page(LOCAL, 12, PagePlace::At(3))),
            Err(ProtocolError::MessageNotPermitted)
        );
        // A contact that holds no more than the local side sends none.
        for count in [1, 3] {
            assert_eq!(
                restoring(3).receive(&page(LOCAL, count, PagePlace::At(3))),
                Err(ProtocolError::InvalidValue)
            );
        }
        // A session that the peer opened has no such pages.
        let session = Session::inbound(local()).restoring(3);
        assert_eq!(session, Session::inbound(local()));
        // Otherwise the session is confirmed as any other.
        let mut session = restoring(3);
        assert_eq!(
            session.receive(&Message::ContactAccept),
            Ok(vec![Action::Confirmed])
        );
        assert_eq!(session.expected().page(), None);
    }

    #[test]
    fn a_restoring_identity_takes_64_events_from_one_connection() {
        let mut session = restoring(1);
        for index in 0..8 {
            assert_eq!(
                session.receive(&page(LOCAL, 70, PagePlace::At(1 + 8 * index))),
                Ok(vec![Action::Restore])
            );
        }
        assert_eq!(session.expected().page(), None);
        assert_eq!(
            session.receive(&Message::Close),
            Ok(vec![Action::Disconnect])
        );
    }

    #[test]
    fn a_withdrawn_session_ends_and_delivers_nothing() {
        let (mut session, _) = authenticated(Standing::Accepted);
        session.receive(&Message::ContactAccept).unwrap();
        assert_eq!(session.state(), SessionState::AuthenticatedContact);
        assert_eq!(session.withdraw(), vec![Action::SendClose]);
        assert_eq!(session.standing(), Standing::StaleCredential);
        assert_eq!(session.state(), SessionState::Closing);
        for message_type in MessageType::ALL {
            assert_eq!(session.receive(&from_peer(message_type)), Ok(Vec::new()));
            assert_eq!(
                session.may_send(message_type),
                message_type == MessageType::Close
            );
        }
        // Before confirmation as well.
        let (mut session, _) = authenticated(Standing::Requested);
        assert_eq!(session.withdraw(), vec![Action::SendClose]);
        assert_eq!(
            session.receive(&from_peer(MessageType::ChatMessage)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn oracle_1_non_contacts_are_indistinguishable() {
        // T-ORACLE-1. Unknown, declined and blocked identities, a deleted
        // former contact (which has no record and is Standing::None), and a
        // contact that presented a stale credential see the same thing for
        // every behavior, including a request that carries someone else's
        // card.
        let request = from_peer(MessageType::ContactRequest);
        let with_invitation = {
            let Message::ContactRequest(mut inner) = request.clone() else {
                panic!("not a contact request");
            };
            inner.invitation = Some(capability(9));
            Message::ContactRequest(inner)
        };
        let foreign = sample(MessageType::ContactRequest, STRANGER);
        let other_card = request_with(PEER.card(0, 2, 1, 1, None));
        let chat = from_peer(MessageType::ChatMessage);
        let behaviors: Vec<Vec<Message>> = vec![
            vec![],
            vec![request.clone()],
            // Whether an invitation is valid is decided after the Close,
            // outside the session. With or without one, the peer sees the
            // same.
            vec![with_invitation],
            vec![Message::ContactAccept],
            vec![Message::Close],
            vec![request.clone(), request.clone()],
            vec![Message::ContactAccept, chat.clone()],
            vec![chat],
            vec![foreign.clone()],
            vec![other_card],
            vec![request, foreign],
        ];
        for behavior in &behaviors {
            let reference = transcript(Standing::None, behavior);
            for standing in NON_CONTACTS {
                assert_eq!(transcript(standing, behavior), reference, "{standing:?}");
            }
        }
    }

    #[test]
    fn oracle_1_the_only_difference_is_invisible() {
        // The request of an unknown peer is considered, that of the other
        // peers that are not contacts is not. That action is not visible
        // to the peer, and it comes after the Close.
        assert!(!Action::ConsiderRequest.is_visible_to_peer());
        assert!(!Action::MarkAccepted.is_visible_to_peer());
        assert!(!Action::Confirmed.is_visible_to_peer());
        assert!(!Action::Deliver.is_visible_to_peer());
        assert!(Action::SendClose.is_visible_to_peer());
        assert!(Action::SendContactAccept.is_visible_to_peer());
        assert!(Action::SendContactRequest.is_visible_to_peer());
        assert!(Action::SendLogPage(0).is_visible_to_peer());
        assert!(!Action::Restore.is_visible_to_peer());
        assert!(Action::Disconnect.is_visible_to_peer());
    }

    #[test]
    fn oracle_4_violations_emit_nothing() {
        // T-ORACLE-4. A message that is not legal in the state ends the
        // session with an error and no action, for every standing.
        for standing in ALL_STANDINGS {
            for message_type in MessageType::ALL {
                if message_type != MessageType::LogPage
                    && message_type.may_be_received_in(SessionState::AuthenticatedUnknown)
                {
                    continue;
                }
                let (mut session, _) = authenticated(standing);
                assert_eq!(
                    session.receive(&from_peer(message_type)),
                    Err(ProtocolError::MessageNotPermitted),
                    "{standing:?} {message_type:?}"
                );
                assert_eq!(session.state(), SessionState::Closed);
            }
        }
    }

    #[test]
    fn oracle_5_nothing_but_confirmation_messages_before_confirmation() {
        // T-ORACLE-5. Before a session is confirmed the local side may send
        // only ContactAccept, ContactRequest and Close, and a message that
        // arrives then is never delivered to the application, not even the
        // one that confirms the session.
        for standing in ALL_STANDINGS {
            let (session, _) = authenticated(standing);
            for message_type in MessageType::ALL {
                let allowed = matches!(
                    message_type,
                    MessageType::ContactAccept | MessageType::ContactRequest | MessageType::Close
                );
                if !allowed {
                    assert!(
                        !session.may_send(message_type),
                        "{standing:?} {message_type:?}"
                    );
                }
            }
            for message_type in [
                MessageType::ContactRequest,
                MessageType::ContactAccept,
                MessageType::Close,
            ] {
                let (mut session, _) = authenticated(standing);
                let actions = session.receive(&from_peer(message_type)).unwrap();
                assert!(
                    !actions.contains(&Action::Deliver),
                    "{standing:?} {message_type:?}"
                );
            }
        }
    }

    #[test]
    fn may_send_in_every_state() {
        let each = |session: &Session| -> Vec<MessageType> {
            MessageType::ALL
                .into_iter()
                .filter(|message_type| session.may_send(*message_type))
                .collect()
        };

        let mut session = inbound();
        assert_eq!(each(&session), Vec::new(), "Connecting");
        session.stream_established().unwrap();
        assert_eq!(each(&session), Vec::new(), "CryptoHandshake");
        session.handshake_completed().unwrap();
        assert_eq!(each(&session), Vec::new(), "LogExchange");
        session.log_exchanged().unwrap();
        assert_eq!(each(&session), Vec::new(), "IdentityAuth");

        let (session, _) = authenticated(Standing::Accepted);
        assert_eq!(
            each(&session),
            vec![MessageType::Close, MessageType::ContactAccept]
        );
        let (session, _) = authenticated(Standing::Requested);
        assert_eq!(
            each(&session),
            vec![MessageType::Close, MessageType::ContactRequest]
        );
        for standing in NON_CONTACTS {
            let (session, _) = authenticated(standing);
            assert_eq!(each(&session), vec![MessageType::Close], "{standing:?}");
        }

        let (mut session, _) = authenticated(Standing::Accepted);
        session.receive(&Message::ContactAccept).unwrap();
        let confirmed = each(&session);
        assert!(!confirmed.contains(&MessageType::ContactRequest));
        assert!(!confirmed.contains(&MessageType::LogPage));
        assert_eq!(confirmed.len(), MessageType::ALL.len() - 2);

        assert_eq!(session.close(), vec![Action::SendClose]);
        assert_eq!(each(&session), vec![MessageType::Close], "Closing");
        session.stream_closed();
        assert_eq!(each(&session), Vec::new(), "Closed");
    }

    #[test]
    fn every_emitted_send_is_permitted_by_may_send() {
        // Whatever the session tells the caller to send, may_send allows at
        // that moment.
        let permitted = |session: &Session, actions: &[Action]| {
            for action in actions {
                let message_type = match action {
                    Action::SendContactAccept => MessageType::ContactAccept,
                    Action::SendContactRequest => MessageType::ContactRequest,
                    Action::SendClose => MessageType::Close,
                    _ => continue,
                };
                assert!(
                    session.may_send(message_type),
                    "{action:?} in {:?}",
                    session.state()
                );
            }
        };
        for standing in ALL_STANDINGS {
            let (session, first) = authenticated(standing);
            permitted(&session, &first);
            for message_type in [
                MessageType::ContactRequest,
                MessageType::ContactAccept,
                MessageType::Close,
            ] {
                let (mut session, _) = authenticated(standing);
                let actions = session.receive(&from_peer(message_type)).unwrap();
                permitted(&session, &actions);
                let actions = session.close();
                permitted(&session, &actions);
            }
            let (mut session, _) = authenticated(standing);
            let actions = session.peer_blocked();
            permitted(&session, &actions);
        }
    }

    #[test]
    fn what_one_side_may_send_the_other_side_accepts() {
        // For every pair of standings, before confirmation: a message that
        // one side may send is legal for the other side to receive.
        for sender_standing in ALL_STANDINGS {
            let (sender, _) = authenticated(sender_standing);
            for message_type in MessageType::ALL {
                if sender.may_send(message_type) {
                    assert!(
                        message_type.may_be_received_in(SessionState::AuthenticatedUnknown),
                        "{sender_standing:?} {message_type:?}"
                    );
                }
            }
        }
        // After confirmation: everything a confirmed side may send is legal
        // in a confirmed session, and ContactAccept and Close are also
        // legal for a peer that is not confirmed yet.
        let (mut sender, _) = authenticated(Standing::Accepted);
        sender.receive(&Message::ContactAccept).unwrap();
        for message_type in MessageType::ALL {
            if sender.may_send(message_type) {
                assert!(message_type.may_be_received_in(SessionState::AuthenticatedContact));
            }
        }
    }

    #[test]
    fn confirmed_sessions_ignore_late_confirmation_messages() {
        let (mut session, _) = authenticated(Standing::Accepted);
        session.receive(&Message::ContactAccept).unwrap();
        assert_eq!(session.receive(&Message::ContactAccept), Ok(Vec::new()));
        assert_eq!(
            session.receive(&from_peer(MessageType::ContactRequest)),
            Ok(Vec::new())
        );
        assert_eq!(session.state(), SessionState::AuthenticatedContact);
        // A late request is still checked against the handshake.
        assert_eq!(
            session.receive(&request_with(PEER.card(0, 2, 1, 1, None))),
            Err(ProtocolError::IdentityMismatch)
        );
    }

    #[test]
    fn close_from_the_peer_ends_the_session() {
        for standing in [Standing::None, Standing::Accepted] {
            let (mut session, _) = authenticated(standing);
            assert_eq!(
                session.receive(&Message::Close),
                Ok(vec![Action::Disconnect])
            );
            assert_eq!(session.state(), SessionState::Closed);
            assert_eq!(
                session.receive(&from_peer(MessageType::ChatMessage)),
                Ok(Vec::new())
            );
        }
    }

    #[test]
    fn local_close_in_every_state() {
        let mut session = inbound();
        assert_eq!(session.close(), vec![Action::Disconnect]);
        assert_eq!(session.state(), SessionState::Closed);
        assert_eq!(session.close(), Vec::new());

        let mut session = inbound();
        session.stream_established().unwrap();
        assert_eq!(session.close(), vec![Action::Disconnect]);

        // Before the peer is authenticated nothing is sent, not even Close.
        let mut session = awaiting_authentication();
        assert_eq!(session.close(), vec![Action::Disconnect]);
        assert_eq!(session.state(), SessionState::Closed);

        let (mut session, _) = authenticated(Standing::None);
        assert_eq!(session.close(), vec![Action::SendClose]);
        assert_eq!(session.state(), SessionState::Closing);
        assert_eq!(session.close(), Vec::new());
        session.stream_closed();
        assert_eq!(session.state(), SessionState::Closed);

        let (mut session, _) = authenticated(Standing::Accepted);
        session.receive(&Message::ContactAccept).unwrap();
        assert_eq!(session.close(), vec![Action::SendClose]);
        assert_eq!(session.state(), SessionState::Closing);
    }

    #[test]
    fn blocking_or_removing_a_contact_looks_like_any_other_close() {
        // First half of T-ORACLE-7.
        let confirmed = || {
            let (mut session, _) = authenticated(Standing::Accepted);
            session.receive(&Message::ContactAccept).unwrap();
            session
        };
        let mut quit = confirmed();
        let reference = (quit.close(), quit.state());

        let mut blocked = confirmed();
        assert_eq!((blocked.peer_blocked(), blocked.state()), reference);
        assert_eq!(blocked.standing(), Standing::Blocked);

        let mut removed = confirmed();
        assert_eq!((removed.contact_removed(), removed.state()), reference);
        assert_eq!(removed.standing(), Standing::None);

        // Nothing is delivered afterwards.
        assert_eq!(
            removed.receive(&from_peer(MessageType::ChatMessage)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn the_session_never_moves_backwards() {
        // Drive sessions with every pair of messages and check that each
        // step is a legal transition or no transition at all.
        let messages: Vec<Message> = MessageType::ALL.into_iter().map(from_peer).collect();
        for standing in ALL_STANDINGS {
            for first in &messages {
                for second in &messages {
                    let (mut session, _) = authenticated(standing);
                    for message in [first, second] {
                        let before = session.state();
                        let result = session.receive(message);
                        let after = session.state();
                        assert!(
                            before == after || before.can_transition_to(after),
                            "{standing:?}: {before:?} -> {after:?}"
                        );
                        if result.is_ok_and(|actions| actions.contains(&Action::Deliver)) {
                            assert_eq!(before, SessionState::AuthenticatedContact);
                        }
                    }
                }
            }
        }
    }
}
