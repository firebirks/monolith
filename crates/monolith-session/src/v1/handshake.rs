//! From a stream to a session: the steps of `docs/PROTOCOL.md` sections 4.3
//! to 4.9 and 6.2, each a type of its own that consumes the one before it.
//!
//! ```text
//! initiator
//!   HandshakeInitiator  --message 2--> OutboundPeer
//!   OutboundPeer        --record-----> OutboundHandshake, message 3
//!   OutboundHandshake   --message 4--> OutboundLog
//!   OutboundLog         --pages------> AuthenticatedSession
//!
//! responder
//!   InboundStream            --first bytes---> FetchAnswer, or HandshakeResponder
//!   HandshakeResponder       --message 1-----> HandshakeResponderFinal, message 2
//!   HandshakeResponderFinal  --message 3-----> UnconfirmedPeer, message 4
//!   UnconfirmedPeer          --first frame---> ClaimedPeer
//!   ClaimedPeer              --what is held--> InboundLog
//!   InboundLog               --pages---------> InboundPeer, or ResponderBehindLog
//!   InboundPeer              --record--------> AuthenticatedSession
//! ```
//!
//! What the types make sure of:
//!
//! - Message 3 carries the local identity. It exists only after message 2
//!   authenticated the responder and the admission, made then and with the
//!   record as it is then, allowed it: [`OutboundPeer::admit`] is the only
//!   function that returns it (S50, S51).
//! - The responder's confirmation of the initiator's keys, the verification
//!   of its credential with its log, and its admission are three steps, and
//!   a session needs all of them (section 4.9).
//! - The credential a side dialed, or the one message 3 carried, stays with
//!   the cipher states of the handshake that proved its keys. No step
//!   returns one of the two without the other, so the keys of one handshake
//!   never meet the identity of another.
//! - Before a session exists nothing but the initiator's own log, and the
//!   pages of section 4.8, can be sent. None of these types takes a message
//!   to send.
//!
//! A step that fails is gone with its keys: there is nothing left to try
//! again with, and nothing is sent to the peer. Nothing here does I/O or
//! reads a clock.

use core::fmt;
use std::time::Instant;

use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{Identity, KeyLog, TRANSPORT_COMMITMENT_LEN};
use monolith_protocol::ProtocolError;
use monolith_protocol::card::InvitationCapability;
use monolith_protocol::limits::{HANDSHAKE_TIMEOUT, UNKNOWN_SESSION_TIMEOUT};
use monolith_protocol::v1::body::Message;
use monolith_protocol::v1::frame::{Expected, OuterDecoder, encode_outer};
use monolith_protocol::v1::limits::{confirmation_timeout, handshake_timeout};
use monolith_protocol::v1::session::{Action, Session};
use monolith_protocol::v1::{
    Admission, Card, Ended, Finding, InitiatorLog, LogPage, MissingEvents, PagePlace, PeerRecord,
    RecordView, SessionState, Standing, Verdict, VerifiedCredential,
};

use super::engine::encapsulation_randomness_from_os;
use super::engine::{
    self, InitiatorAwaitingMessage2, InitiatorAwaitingMessage4, InitiatorReadyForMessage3,
    LocalCredential, MESSAGE1_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN, MessageRandomness,
    Responder, ResponderAwaitingMessage3, ResponderConfirmed, ResponderUnconfirmed, Transport,
};
use super::fetch::{FETCH_REQUEST_LEN, FetchKeys};
use super::session::{
    Established, PARAMS, Peer, SessionLimits, Traffic, decode_message, plaintext_of, seal_frame,
};
use super::{AuthenticatedSession, EngineError, TransportSecretKeys};
use crate::SessionError;

/// The local side of every handshake: its transport secret keys, the
/// credential that states them, and the key event log the credential is
/// under.
///
/// The identity, the transport keys, the card and the credential a
/// handshake uses all come from one value, so they cannot belong to
/// different identities or different epochs.
pub struct LocalParty {
    own: LocalCredential,
    log: KeyLog,
    /// The keys of the fetches this side answers: under its credential, and
    /// under the one whose transport keys it retired last.
    fetch: FetchKeys,
    retired: Option<FetchKeys>,
    restoring: bool,
    limits: SessionLimits,
}

impl LocalParty {
    /// The local side from its transport secret keys, its credential and its
    /// own log.
    ///
    /// Refused with [`SessionError::LocalCard`] if the credential does not
    /// state these transport keys, or is not under the head of the log. An
    /// abandoned identity keeps its last credential, under the event before
    /// the abandonment, with which it tells its contacts (`docs/PROTOCOL.md`
    /// section 16.4).
    pub fn new(
        keys: TransportSecretKeys,
        credential: VerifiedCredential,
        log: KeyLog,
    ) -> Result<Self, SessionError> {
        let named = log.position(credential.key_state());
        let last = if log.head().is_abandoned() {
            log.head().sequence().checked_sub(1)
        } else {
            Some(log.head().sequence())
        };
        if *credential.identity() != log.identity() || named.is_none() || named != last {
            return Err(SessionError::LocalCard);
        }
        let own = LocalCredential::new(keys, credential).map_err(|_| SessionError::LocalCard)?;
        Ok(Self::of(own, log))
    }

    fn of(own: LocalCredential, log: KeyLog) -> Self {
        let commitment = own.public_keys().commitment();
        Self {
            fetch: FetchKeys::new(own.identity(), &commitment),
            own,
            log,
            retired: None,
            restoring: false,
            limits: SessionLimits::PROTOCOL,
        }
    }

    /// Names the transport keys the identity retired last, by their
    /// commitment: the holder of a card that states them can still fetch the
    /// current credential (`docs/PROTOCOL.md` section 18.2).
    #[must_use]
    pub fn retiring(mut self, commitment: Option<&[u8; TRANSPORT_COMMITMENT_LEN]>) -> Self {
        self.retired = commitment.map(|retired| FetchKeys::new(self.own.identity(), retired));
        self
    }

    /// Marks the local side as restoring its identity from a backup: the
    /// sessions it opens take the events of its own log that a contact holds
    /// further than it does (`docs/PROTOCOL.md` section 4.8).
    #[must_use]
    pub fn restoring(mut self, restoring: bool) -> Self {
        self.restoring = restoring;
        self
    }

    /// Lowers the session limits, for tests.
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: SessionLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Another credential in place of the local one, for the test of an
    /// initiator that claims an ML-KEM key it does not hold.
    #[cfg(test)]
    pub(crate) fn unchecked(own: LocalCredential, log: KeyLog) -> Self {
        Self::of(own, log)
    }

    /// The local identity.
    pub const fn identity(&self) -> &Identity {
        self.own.identity()
    }

    /// The local credential.
    pub const fn credential(&self) -> &VerifiedCredential {
        self.own.credential()
    }

    /// The local identity's log.
    pub const fn log(&self) -> &KeyLog {
        &self.log
    }

    /// The card of the local credential, without an invitation capability:
    /// the one message 3 and a ContactRequest carry.
    pub fn card(&self) -> Card {
        Card::for_credential(self.own.credential().credential(), None)
    }

    /// The answer to a fetch request: the page of the local log it asks for
    /// and the local credential. `None` if it is not a request under either
    /// credential this side answers for. Both tags are computed whatever the
    /// first one says.
    pub(super) fn answer_fetch(
        &self,
        request: &[u8; FETCH_REQUEST_LEN],
    ) -> Result<Option<Vec<u8>>, EngineError> {
        let current = self.fetch.verify_request(request).is_some();
        let retired = self
            .retired
            .as_ref()
            .filter(|keys| keys.verify_request(request).is_some());
        let keys = if current { Some(&self.fetch) } else { retired };
        keys.map(|keys| {
            keys.seal_answer(
                request,
                self.log.events(),
                self.own.credential().credential(),
            )
        })
        .transpose()
    }
}

/// What an engine error is to the caller: the local failures by name, and
/// whatever the peer sent as `refused`.
pub(super) const fn failure(error: EngineError, refused: ProtocolError) -> SessionError {
    match error {
        EngineError::Randomness => SessionError::Randomness,
        EngineError::OwnIdentity => SessionError::OwnIdentity,
        EngineError::Internal => SessionError::Internal,
        _ => SessionError::Protocol(refused),
    }
}

/// Fails once the time for this stage has passed since the handshake began:
/// `HANDSHAKE_TIMEOUT`, and more after each of `pages` pages that another one
/// follows ([`handshake_timeout`]).
fn check_deadline(started: Instant, pages: usize, now: Instant) -> Result<(), SessionError> {
    if now.saturating_duration_since(started) > handshake_timeout(pages) {
        return Err(SessionError::Protocol(ProtocolError::TimedOut));
    }
    Ok(())
}

/// Takes the logic of a session to `LogExchange`.
fn exchanging(mut logic: Session) -> Result<Session, SessionError> {
    logic
        .stream_established()
        .and_then(|()| logic.handshake_completed())
        .map_err(|_| SessionError::Internal)?;
    Ok(logic)
}

// The initiator.

/// The initiator after message 1, waiting for message 2.
pub struct HandshakeInitiator<'k> {
    engine: InitiatorAwaitingMessage2<'k>,
    local: &'k LocalParty,
    /// The credential that is dialed. It stays with the handshake to the
    /// end, and becomes the peer's on the session.
    dialed: VerifiedCredential,
    started: Instant,
}

impl<'k> HandshakeInitiator<'k> {
    /// Begins a handshake with the holder of the credential `dialed`, and
    /// returns message 1, which carries nothing about the initiator.
    ///
    /// The session can only ever be one with that identity: the responder
    /// has to hold both transport keys the credential states, and has to be
    /// that identity by its own account.
    ///
    /// `now` is the start of the stream, or the end of the last fetch answer
    /// on it: the handshake timeout counts from there (section 4.5).
    ///
    /// Fails with [`SessionError::OwnIdentity`] for a credential of the
    /// local identity. The rest of check 1 of section 4.4 is the caller's,
    /// which holds the record; [`OutboundPeer::admit`] asks it again before
    /// anything of the local side is shown.
    ///
    /// A credential that only decoded cannot be dialed:
    ///
    /// ```compile_fail,E0308
    /// use std::time::Instant;
    /// use monolith_protocol::v1::Credential;
    /// use monolith_session::v1::{HandshakeInitiator, LocalParty};
    ///
    /// fn dial(local: &LocalParty, received: &Credential) {
    ///     let _ = HandshakeInitiator::start(local, received, Instant::now());
    /// }
    /// ```
    pub fn start(
        local: &'k LocalParty,
        dialed: &VerifiedCredential,
        now: Instant,
    ) -> Result<(Self, [u8; MESSAGE1_LEN]), SessionError> {
        Self::start_with(local, dialed, now, MessageRandomness::from_os)
    }

    /// As [`Self::start`], with chosen randomness. For known-answer tests
    /// and fuzz targets; it does not exist in any other build.
    #[cfg(any(test, fuzzing))]
    #[doc(hidden)]
    pub fn start_fixed(
        local: &'k LocalParty,
        dialed: &VerifiedCredential,
        now: Instant,
        random: MessageRandomness,
    ) -> Result<(Self, [u8; MESSAGE1_LEN]), SessionError> {
        Self::start_with(local, dialed, now, || Ok(random))
    }

    fn start_with(
        local: &'k LocalParty,
        dialed: &VerifiedCredential,
        now: Instant,
        random: impl FnOnce() -> Result<MessageRandomness, EngineError>,
    ) -> Result<(Self, [u8; MESSAGE1_LEN]), SessionError> {
        let (engine, message) = engine::initiator_start(&local.own, dialed, random)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        let handshake = Self {
            engine,
            local,
            dialed: dialed.clone(),
            started: now,
        };
        Ok((handshake, message))
    }

    /// Returns the moment at which the handshake times out, or `None` if the
    /// clock cannot represent it.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Takes message 2 and returns the authenticated responder (section 4.4,
    /// initiator check 2).
    ///
    /// Any failure is [`ProtocolError::IdentityMismatch`]: the endpoint did
    /// not prove the keys that were dialed. The caller fetches the peer's
    /// credential again, and reports it if that fails too; there is no way
    /// to continue with the peer as somebody else. A message that arrives
    /// after the handshake timeout is [`ProtocolError::TimedOut`].
    pub fn read_message_2(
        self,
        message: &[u8; MESSAGE2_LEN],
        now: Instant,
    ) -> Result<OutboundPeer<'k>, SessionError> {
        check_deadline(self.started, 0, now)?;
        let engine = self
            .engine
            .read_message_2(message)
            .map_err(|error| failure(error, ProtocolError::IdentityMismatch))?;
        Ok(OutboundPeer {
            engine,
            local: self.local,
            dialed: self.dialed,
            started: self.started,
        })
    }
}

/// A responder that proved the transport keys that were dialed. Message 3,
/// which would show it who is dialing, has not been made.
///
/// It comes from [`Self::admit`] and from nowhere else:
///
/// ```compile_fail,E0599
/// use monolith_session::v1::OutboundPeer;
///
/// fn skip(peer: OutboundPeer<'_>) {
///     let _ = peer.write_message_3();
/// }
/// ```
///
/// An admission is decided once. Whatever it was, the handshake is gone:
///
/// ```compile_fail,E0382
/// use monolith_protocol::v1::PeerRecord;
/// use monolith_session::v1::OutboundPeer;
///
/// fn again(peer: OutboundPeer<'_>) {
///     let _ = peer.admit(PeerRecord::None);
///     let _ = peer.admit(PeerRecord::None);
/// }
/// ```
pub struct OutboundPeer<'k> {
    engine: InitiatorReadyForMessage3<'k>,
    local: &'k LocalParty,
    dialed: VerifiedCredential,
    started: Instant,
}

/// What the admission of a responder yields.
///
/// The granted variant holds the handshake and is much larger than the
/// others. A value is made once per dial and moved straight into the link,
/// so it is not boxed.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum OutboundAdmission<'k> {
    /// The keys the responder proved stand for an identity the local side
    /// holds as a requested or accepted contact.
    Granted {
        /// The handshake, which goes on with message 4.
        handshake: OutboundHandshake<'k>,
        /// What the local side decided about the responder.
        admission: Admission,
        /// Message 3, to write before anything else.
        message_3: Message3,
    },
    /// The responder may not learn the local identity. No message 3 was
    /// made, and the stream is closed with nothing more sent. The admission
    /// says why, for the local side only.
    Refused(Admission),
    /// The record opens no session at all: it was marked in conflict or
    /// abandoned, or it followed a rotation, while the dial was in progress.
    /// No message 3 was made either.
    Ended(Ended),
}

impl<'k> OutboundPeer<'k> {
    /// Returns the credential that was dialed, whose keys the responder
    /// proved.
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.dialed
    }

    /// Returns the moment at which the handshake times out.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Decides whether the responder may learn the local identity, and only
    /// then makes message 3 (section 4.4, initiator check 3). `record` is
    /// what the local side holds about the identity that was dialed, as it
    /// is now: the caller looks it up after message 2, not before the dial.
    ///
    /// The standing follows from the record and from the credential that was
    /// dialed, by the same decision as for an inbound peer (section 6.2),
    /// and what the credential means for the contact is recorded in the same
    /// step. If the record changed while the dial was in progress so that
    /// these keys no longer stand for a contact, the result is
    /// [`OutboundAdmission::Refused`] or [`OutboundAdmission::Ended`] and
    /// the handshake state is dropped with its keys.
    ///
    /// Fails with [`ProtocolError::IdentityMismatch`] if the record is one of
    /// another identity.
    pub fn admit(self, record: PeerRecord<'_>) -> Result<OutboundAdmission<'k>, SessionError> {
        // A request to this peer carries the invitation the user was given
        // for it, which the record keeps (section 8.3).
        let invitation = record.invitation().cloned();
        let admission = match record
            .admit(&self.dialed, None)
            .map_err(ProtocolError::from)?
        {
            Ok(admission) => admission,
            Err(ended) => return Ok(OutboundAdmission::Ended(ended)),
        };
        if !admission.may_learn_local_identity() {
            return Ok(OutboundAdmission::Refused(admission));
        }
        let (engine, message_3) = self
            .engine
            .write_message_3()
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        Ok(OutboundAdmission::Granted {
            handshake: OutboundHandshake {
                engine,
                local: self.local,
                peer: Peer {
                    credential: self.dialed,
                    standing: admission.standing,
                    invitation,
                    log: None,
                },
                started: self.started,
            },
            admission,
            message_3: Message3(Box::new(message_3)),
        })
    }

    /// Message 3 with any payload of the right length, from an initiator
    /// that holds the responder as accepted: for the fuzz target of what
    /// the responder checks, which the local side would never send.
    #[cfg(fuzzing)]
    pub fn claim(
        self,
        payload: &[u8; super::MESSAGE3_PAYLOAD_LEN],
    ) -> Result<(OutboundHandshake<'k>, Message3), SessionError> {
        let (engine, message_3) = self
            .engine
            .write_message_3_unchecked(payload)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        Ok((
            OutboundHandshake {
                engine,
                local: self.local,
                peer: Peer {
                    credential: self.dialed,
                    standing: monolith_protocol::v1::Standing::Accepted,
                    invitation: None,
                    log: None,
                },
                started: self.started,
            },
            Message3(Box::new(message_3)),
        ))
    }
}

/// Message 3 of a handshake: the local card and credential, encrypted to the
/// responder.
///
/// Only [`OutboundPeer::admit`] makes one, and only after the admission
/// decided that the responder may learn the local identity. Its bytes are
/// written to the stream as they are.
///
/// ```compile_fail,E0423
/// use monolith_session::v1::Message3;
///
/// fn make(bytes: [u8; 6872]) -> Message3 {
///     Message3(Box::new(bytes))
/// }
/// ```
pub struct Message3(Box<[u8; MESSAGE3_LEN]>);

impl Message3 {
    /// The bytes to write.
    pub const fn as_bytes(&self) -> &[u8; MESSAGE3_LEN] {
        &self.0
    }
}

/// The initiator after the admission of the responder: message 3 is to be
/// written, and message 4 read.
pub struct OutboundHandshake<'k> {
    engine: InitiatorAwaitingMessage4<'k>,
    local: &'k LocalParty,
    peer: Peer,
    started: Instant,
}

impl OutboundHandshake<'_> {
    /// Returns the credential that was dialed. While the handshake goes on
    /// the caller ends it if this credential stops standing for the contact
    /// (section 4.4, check 3).
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.peer.credential
    }

    /// Returns the moment at which the handshake times out.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Takes message 4 (section 4.4, initiator check 4). The responder has
    /// then processed message 3, and the local log follows.
    pub fn read_message_4(
        self,
        message: &[u8; MESSAGE4_LEN],
        now: Instant,
    ) -> Result<OutboundLog, SessionError> {
        check_deadline(self.started, 0, now)?;
        let transport = self
            .engine
            .read_message_4(message)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        let local = self.local;
        let logic = exchanging(Session::outbound(
            *local.identity(),
            *self.peer.credential.identity(),
        ))?;
        let logic = if local.restoring {
            logic.restoring(local.log.count())
        } else {
            logic
        };
        Ok(OutboundLog {
            established: Established {
                transport,
                logic,
                local_card: local.card(),
                limits: local.limits,
                at: now,
                confirmation: UNKNOWN_SESSION_TIMEOUT,
                sent: Traffic::default(),
                received: Traffic::default(),
            },
            peer: self.peer,
            log: local.log.clone(),
            next: Some(PagePlace::InitiatorFirst),
            pages: 0,
            started: self.started,
        })
    }
}

/// The initiator after message 4, sending its log (section 4.7): the whole
/// log, or its last 64 events, whatever the responder may hold.
pub struct OutboundLog {
    established: Established,
    peer: Peer,
    log: KeyLog,
    next: Option<PagePlace>,
    /// The pages given out.
    pages: usize,
    started: Instant,
}

impl OutboundLog {
    /// Returns the credential that was dialed, as
    /// [`OutboundHandshake::credential`].
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.peer.credential
    }

    /// Returns the moment by which the page given out last has to be
    /// written: each page before it moved the time on by one stage.
    pub fn deadline(&self) -> Option<Instant> {
        self.started
            .checked_add(handshake_timeout(self.pages.saturating_sub(1)))
    }

    /// Returns the next frame to write, with one page of the log, or `None`
    /// after the last one. The caller asks for it once the one before is
    /// written.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        let Some(place) = self.next else {
            return Ok(None);
        };
        let page = LogPage::of_log(self.log.events(), place).map_err(|_| SessionError::Internal)?;
        self.next = page.next_of_initiator();
        self.pages = self.pages.saturating_add(1);
        let established = &mut self.established;
        seal_page(&mut established.transport, &mut established.sent, page).map(Some)
    }

    /// The last page is written: the session, and the first message to send
    /// (section 6.4).
    ///
    /// Fails with [`SessionError::NotPermitted`] while [`Self::next_frame`]
    /// has another one, and with [`ProtocolError::TimedOut`] after
    /// [`Self::deadline`].
    pub fn finish(
        mut self,
        now: Instant,
    ) -> Result<(AuthenticatedSession, Vec<Action>), SessionError> {
        if self.next.is_some() {
            return Err(SessionError::NotPermitted);
        }
        check_deadline(self.started, self.pages.saturating_sub(1), now)?;
        // The responder may still be reading: what was written last can be
        // on its way for as long as the whole log takes.
        self.established.confirmation = confirmation_timeout(self.pages);
        self.established
            .logic
            .log_exchanged()
            .map_err(|_| SessionError::Internal)?;
        AuthenticatedSession::new(self.established, self.peer, now)
    }
}

fn seal_page(
    transport: &mut Transport,
    sent: &mut Traffic,
    page: LogPage,
) -> Result<Vec<u8>, SessionError> {
    let plaintext = plaintext_of(&Message::LogPage(Box::new(page)))?;
    seal_frame(transport, sent, &plaintext).ok_or(SessionError::Internal)
}

// The responder.

/// Length of the part of message 1 that follows the bytes read as the start
/// of the stream.
pub const MESSAGE1_REST_LEN: usize = MESSAGE1_LEN - FETCH_REQUEST_LEN;

/// The responder's side of a handshake that waits for the rest of message
/// 1. [`super::InboundStream::read_start`] makes one.
pub struct HandshakeResponder<'k> {
    engine: Responder<'k>,
    local: &'k LocalParty,
    first: [u8; FETCH_REQUEST_LEN],
    started: Instant,
}

impl<'k> HandshakeResponder<'k> {
    /// Answers a handshake whose message 1 begins with `first`. `started` is
    /// the start of the stream, or the end of the last fetch answer on it.
    ///
    /// Fails with [`SessionError::Closed`] for an abandoned identity, which
    /// completes no handshake as a responder (section 16.4).
    pub(super) fn new(
        local: &'k LocalParty,
        first: [u8; FETCH_REQUEST_LEN],
        started: Instant,
    ) -> Result<Self, SessionError> {
        if local.log.head().is_abandoned() {
            return Err(SessionError::Closed);
        }
        Ok(Self {
            engine: Responder::new(&local.own),
            local,
            first,
            started,
        })
    }

    /// Returns the moment at which the handshake times out, or `None` if the
    /// clock cannot represent it.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Takes the rest of message 1 and returns message 2 (section 4.4,
    /// responder check 1).
    ///
    /// A message 1 that Noise accepts shows that its sender knows the local
    /// transport public keys and the local identity. Those are public data:
    /// this is not authentication of anybody. A sender without them gets no
    /// reply at all.
    ///
    /// Any failure is [`ProtocolError::HandshakeFailed`], or
    /// [`ProtocolError::TimedOut`] after the handshake timeout.
    pub fn read_message_1(
        self,
        rest: &[u8; MESSAGE1_REST_LEN],
        now: Instant,
    ) -> Result<(HandshakeResponderFinal<'k>, [u8; MESSAGE2_LEN]), SessionError> {
        self.read_message_1_with(rest, now, MessageRandomness::from_os)
    }

    /// As [`Self::read_message_1`], with chosen randomness. For known-answer
    /// tests and fuzz targets; it does not exist in any other build.
    #[cfg(any(test, fuzzing))]
    #[doc(hidden)]
    pub fn read_message_1_fixed(
        self,
        rest: &[u8; MESSAGE1_REST_LEN],
        now: Instant,
        random: MessageRandomness,
    ) -> Result<(HandshakeResponderFinal<'k>, [u8; MESSAGE2_LEN]), SessionError> {
        self.read_message_1_with(rest, now, || Ok(random))
    }

    fn read_message_1_with(
        self,
        rest: &[u8; MESSAGE1_REST_LEN],
        now: Instant,
        random: impl FnOnce() -> Result<MessageRandomness, EngineError>,
    ) -> Result<(HandshakeResponderFinal<'k>, [u8; MESSAGE2_LEN]), SessionError> {
        check_deadline(self.started, 0, now)?;
        let mut message = [0_u8; MESSAGE1_LEN];
        let (start, end) = message.split_at_mut(FETCH_REQUEST_LEN);
        start.copy_from_slice(&self.first);
        end.copy_from_slice(rest);
        let (engine, reply) = self
            .engine
            .read_message_1(&message, random)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        let waiting = HandshakeResponderFinal {
            engine,
            local: self.local,
            started: self.started,
        };
        Ok((waiting, reply))
    }
}

/// The responder's side of a handshake that has sent message 2 and waits for
/// message 3.
pub struct HandshakeResponderFinal<'k> {
    engine: ResponderAwaitingMessage3,
    local: &'k LocalParty,
    started: Instant,
}

impl<'k> HandshakeResponderFinal<'k> {
    /// Returns the moment at which the handshake times out.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Takes message 3, checks it (section 4.4, responder checks 2 to 5) and
    /// returns message 4.
    ///
    /// Nothing the local side holds is looked at, so the handshake behaves
    /// the same for every initiator with a well-formed message 3. A failure
    /// is [`ProtocolError::HandshakeFailed`], whichever check it was.
    pub fn read_message_3(
        self,
        message: &[u8; MESSAGE3_LEN],
        now: Instant,
    ) -> Result<(UnconfirmedPeer<'k>, [u8; MESSAGE4_LEN]), SessionError> {
        self.read_message_3_with(message, now, encapsulation_randomness_from_os)
    }

    /// As [`Self::read_message_3`], with chosen randomness. For known-answer
    /// tests and fuzz targets; it does not exist in any other build.
    #[cfg(any(test, fuzzing))]
    #[doc(hidden)]
    pub fn read_message_3_fixed(
        self,
        message: &[u8; MESSAGE3_LEN],
        now: Instant,
        m: [u8; 32],
    ) -> Result<(UnconfirmedPeer<'k>, [u8; MESSAGE4_LEN]), SessionError> {
        self.read_message_3_with(message, now, || Ok(zeroize::Zeroizing::new(m)))
    }

    fn read_message_3_with(
        self,
        message: &[u8; MESSAGE3_LEN],
        now: Instant,
        random: impl FnOnce() -> Result<zeroize::Zeroizing<[u8; 32]>, EngineError>,
    ) -> Result<(UnconfirmedPeer<'k>, [u8; MESSAGE4_LEN]), SessionError> {
        check_deadline(self.started, 0, now)?;
        let (engine, reply) = self
            .engine
            .read_message_3(message, random)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        let peer = UnconfirmedPeer {
            engine,
            arrival: Arrival {
                decoder: OuterDecoder::new(PARAMS),
                received: Traffic::default(),
                started: self.started,
                at: now,
                pages: 0,
                last: now,
            },
            local: self.local,
        };
        Ok((peer, reply))
    }
}

/// The frames that arrive before there is a session, and when.
struct Arrival {
    decoder: OuterDecoder,
    received: Traffic,
    /// When the handshake began.
    started: Instant,
    /// When message 4 was made.
    at: Instant,
    /// The pages taken that another one follows.
    pages: usize,
    /// When the last complete page arrived.
    last: Instant,
}

impl Arrival {
    /// The moment by which the page that is due has to be complete.
    fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(handshake_timeout(self.pages))
    }

    /// Takes bytes of the page that is due. Returns how many were consumed,
    /// and the ciphertext of a frame that is complete.
    fn feed(
        &mut self,
        input: &[u8],
        place: PagePlace,
        now: Instant,
    ) -> Result<(usize, Option<Vec<u8>>), SessionError> {
        check_deadline(self.started, self.pages, now)?;
        let expected = Expected::new(SessionState::LogExchange, Some(place));
        let (used, frame) = self.decoder.feed(input, expected)?;
        if let Some(payload) = &frame {
            self.received.count(payload.len());
            self.last = now;
        }
        Ok((used, frame))
    }
}

/// An initiator whose message 3 was well formed. Message 4 is sent; nothing
/// shows yet that the peer holds the ML-KEM key it claimed. With X25519
/// broken, anyone who knows an initiator's credential gets this far.
///
/// So this state says nothing of who the peer claims to be, and has no
/// function that sends:
///
/// ```compile_fail,E0599
/// use monolith_session::v1::UnconfirmedPeer;
///
/// fn who(peer: &UnconfirmedPeer<'_>) {
///     let _ = peer.identity();
/// }
/// ```
///
/// ```compile_fail,E0599
/// use std::time::Instant;
/// use monolith_protocol::v1::body::Message;
/// use monolith_session::v1::UnconfirmedPeer;
///
/// fn send(mut peer: UnconfirmedPeer<'_>) {
///     let _ = peer.send(&Message::Close, Instant::now());
/// }
/// ```
pub struct UnconfirmedPeer<'k> {
    engine: ResponderUnconfirmed,
    arrival: Arrival,
    local: &'k LocalParty,
}

/// What the bytes after message 4 did.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Confirmation<'k> {
    /// The first frame is not complete.
    Waiting(UnconfirmedPeer<'k>),
    /// It decrypted: the peer holds both transport keys it claimed.
    Confirmed(ClaimedPeer<'k>),
}

impl<'k> UnconfirmedPeer<'k> {
    /// Returns the moment by which the page that is due has to be complete.
    /// Only a page that was taken and that another one follows moves it, by
    /// one stage ([`handshake_timeout`]); bytes of a page do not.
    pub fn deadline(&self) -> Option<Instant> {
        self.arrival.deadline()
    }

    /// Takes bytes that arrived on the stream, as far as the end of the
    /// initiator's first frame, the first page of its log. Returns how many
    /// were consumed.
    ///
    /// The frame decrypts only under keys that depend on the secret that
    /// message 4 encapsulated to the initiator's ML-KEM key. A failure ends
    /// the handshake.
    pub fn receive(
        mut self,
        input: &[u8],
        now: Instant,
    ) -> Result<(usize, Confirmation<'k>), SessionError> {
        let (used, frame) = self.arrival.feed(input, PagePlace::InitiatorFirst, now)?;
        let Some(ciphertext) = frame else {
            return Ok((used, Confirmation::Waiting(self)));
        };
        let engine = self
            .engine
            .confirm(&ciphertext)
            .map_err(|error| failure(error, ProtocolError::HandshakeFailed))?;
        let claimed = ClaimedPeer {
            engine,
            arrival: self.arrival,
            local: self.local,
        };
        Ok((used, Confirmation::Confirmed(claimed)))
    }
}

/// An initiator that holds the transport keys it claimed. Its identity is a
/// claim until its credential verifies with its log; it says whose record
/// the local side looks up for the pages.
pub struct ClaimedPeer<'k> {
    engine: ResponderConfirmed,
    arrival: Arrival,
    local: &'k LocalParty,
}

impl<'k> ClaimedPeer<'k> {
    /// The identity the peer claims. Not authenticated.
    pub const fn identity(&self) -> &Identity {
        self.engine.claimed_identity()
    }

    /// Takes the first page, with what the local side holds of the claimed
    /// identity.
    pub fn follow(self, view: RecordView) -> Result<InboundLog<'k>, SessionError> {
        let mut log = InboundLog {
            log: InitiatorLog::new(*self.engine.claimed_identity(), view),
            engine: self.engine,
            arrival: self.arrival,
            local: self.local,
        };
        log.take_page(PagePlace::InitiatorFirst)?;
        Ok(log)
    }
}

/// The responder reading the pages of the initiator's log (section 4.7). It
/// reads every page the first one announced, whatever the local side holds,
/// and sends nothing.
pub struct InboundLog<'k> {
    engine: ResponderConfirmed,
    log: InitiatorLog,
    arrival: Arrival,
    local: &'k LocalParty,
}

/// What an initiator is once its whole log was read.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum Authentication {
    /// Its credential is under the head of its log: the identity is
    /// authenticated. It is not admitted yet.
    Peer(InboundPeer),
    /// Its credential is under an earlier event than the last one the local
    /// side holds: it gets the events it is missing, and no session (section
    /// 4.8).
    Behind(ResponderBehindLog),
}

impl InboundLog<'_> {
    /// Returns the moment by which the page that is due has to be complete.
    /// Only a page that was taken and that another one follows moves it, by
    /// one stage ([`handshake_timeout`]); bytes of a page do not.
    pub fn deadline(&self) -> Option<Instant> {
        self.arrival.deadline()
    }

    /// Returns true once the last page was read.
    pub const fn is_complete(&self) -> bool {
        self.log.due().is_none()
    }

    /// Takes out what the pages proved about an identity the local side
    /// holds. The caller asks after every page, and records it at once: it
    /// holds whatever becomes of this connection.
    pub const fn take_finding(&mut self) -> Option<Finding> {
        self.log.take_finding()
    }

    /// Takes bytes that arrived on the stream, as far as the end of the next
    /// page. Returns how many were consumed and whether they completed a
    /// page. Nothing is consumed once the last one was read: what follows is
    /// for the session.
    pub fn receive(&mut self, input: &[u8], now: Instant) -> Result<(usize, bool), SessionError> {
        let Some(place) = self.log.due() else {
            return Ok((0, false));
        };
        let (used, frame) = self.arrival.feed(input, place, now)?;
        let Some(ciphertext) = frame else {
            return Ok((used, false));
        };
        self.engine
            .open_next(&ciphertext)
            .map_err(|error| failure(error, ProtocolError::FrameAuthenticationFailed))?;
        self.take_page(place)?;
        Ok((used, true))
    }

    /// Decodes the frame opened last as the page at `place` and takes it.
    fn take_page(&mut self, place: PagePlace) -> Result<(), SessionError> {
        let expected = Expected::new(SessionState::LogExchange, Some(place));
        let Message::LogPage(page) = decode_message(expected, self.engine.frame())? else {
            return Err(SessionError::Protocol(ProtocolError::MessageNotPermitted));
        };
        self.log.take(&page).map_err(ProtocolError::from)?;
        if !self.is_complete() {
            self.arrival.pages = self.arrival.pages.saturating_add(1);
        }
        Ok(())
    }

    /// Checks the credential of message 3 with the log, after the last page
    /// (sections 4.7, 4.8 and 11.6). Which of the two answers it can get
    /// follows from the key state it names, before the handshake is used up
    /// for either.
    ///
    /// Any failure is [`ProtocolError::AuthenticationFailed`]: the
    /// connection ends and nothing of the peer is kept.
    pub fn authenticate(self) -> Result<Authentication, SessionError> {
        const REFUSED: SessionError = SessionError::Protocol(ProtocolError::AuthenticationFailed);
        let key_state = *self.engine.claimed_credential().key_state();
        match self.log.verdict(&key_state) {
            Verdict::Head(log) => {
                let (transport, credential) =
                    self.engine.authenticate(log.head()).map_err(|_| REFUSED)?;
                let mut logic = exchanging(Session::inbound(*self.local.identity()))?;
                logic.log_exchanged().map_err(|_| SessionError::Internal)?;
                Ok(Authentication::Peer(InboundPeer {
                    established: Established {
                        transport,
                        logic,
                        local_card: self.local.card(),
                        limits: self.local.limits,
                        at: self.arrival.at,
                        confirmation: UNKNOWN_SESSION_TIMEOUT,
                        sent: Traffic::default(),
                        received: self.arrival.received,
                    },
                    credential,
                    log,
                }))
            }
            Verdict::Behind(missing) => {
                let named = missing.named().ok_or(SessionError::Internal)?;
                let engine = self
                    .engine
                    .answer_behind_log(&named, missing.head())
                    .map_err(|_| REFUSED)?;
                Ok(Authentication::Behind(ResponderBehindLog {
                    engine,
                    missing,
                    closed: false,
                    since: self.arrival.last,
                }))
            }
            Verdict::Refused => Err(REFUSED),
        }
    }
}

/// The responder to an initiator behind its own log (section 4.8). It gives
/// out the frames with the events the initiator is missing, at most 64, and
/// then Close. It receives nothing, changes nothing and can send nothing
/// else:
///
/// ```compile_fail,E0599
/// use std::time::Instant;
/// use monolith_protocol::v1::body::Message;
/// use monolith_session::v1::ResponderBehindLog;
///
/// fn send(mut answer: ResponderBehindLog) {
///     let _ = answer.send(&Message::ContactAccept, Instant::now());
/// }
/// ```
pub struct ResponderBehindLog {
    engine: engine::ResponderBehindLog,
    missing: MissingEvents,
    closed: bool,
    /// When the initiator's last page was complete.
    since: Instant,
}

impl ResponderBehindLog {
    /// Returns the moment by which everything has to be written:
    /// `UNKNOWN_SESSION_TIMEOUT` after the initiator's last page, the time a
    /// session that is not confirmed would have. An initiator keeps the
    /// pages it got and goes on at its next connection.
    pub fn deadline(&self) -> Option<Instant> {
        self.since.checked_add(UNKNOWN_SESSION_TIMEOUT)
    }

    /// Returns the next frame to write: the pages, then Close, then `None`.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, SessionError> {
        if self.closed {
            return Ok(None);
        }
        let message = match self.missing.next_page() {
            Some(page) => Message::LogPage(Box::new(page)),
            None => {
                self.closed = true;
                Message::Close
            }
        };
        let plaintext = plaintext_of(&message)?;
        let payload = self
            .engine
            .encrypt(&plaintext)
            .map_err(|_| SessionError::Internal)?;
        encode_outer(&PARAMS, &payload)
            .map(Some)
            .map_err(|_| SessionError::Internal)
    }
}

/// An initiator whose identity is authenticated: it proved both transport
/// keys of a credential that verified under the head of its log. Whether it
/// is a contact, and what it may do, the local side decides in
/// [`Self::admit`]; until then there is no session, and nothing can be sent
/// or received:
///
/// ```compile_fail,E0599
/// use std::time::Instant;
/// use monolith_protocol::v1::body::Message;
/// use monolith_session::v1::InboundPeer;
///
/// fn send(mut peer: InboundPeer) {
///     let _ = peer.send(&Message::ContactAccept, Instant::now());
/// }
/// ```
pub struct InboundPeer {
    established: Established,
    credential: VerifiedCredential,
    log: KeyLog,
}

/// What the admission of an initiator yields.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum InboundAdmission {
    /// The session, with whatever standing the peer has.
    Admitted {
        /// The session.
        session: AuthenticatedSession,
        /// What the local side decided about the peer.
        admission: Admission,
        /// The first message to send.
        first: Vec<Action>,
    },
    /// The record opens no session: it was marked in conflict, abandoned, or
    /// went past the initiator's head while the pages arrived. The stream is
    /// closed with nothing sent.
    Ended(Ended),
}

impl InboundPeer {
    /// Returns the credential the peer presented. Its identity is the
    /// identity of the peer.
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.credential
    }

    /// Returns the peer's log, with the events its pages brought.
    pub const fn log(&self) -> &KeyLog {
        &self.log
    }

    /// Creates the session. `record` is what the local side holds about the
    /// identity of the peer, as it is now.
    ///
    /// The standing of the peer follows from the record, its log and its
    /// credential (section 6.2), and what these mean for the contact is
    /// recorded in the same step: the events of the log, a newer credential
    /// of the active keys, a promoted successor, a pending one. The caller
    /// makes that durable before it uses the session (section 4.7), and
    /// withdraws the sessions that no longer stand before it does anything
    /// else with the contact. All of that is for the local side and is never
    /// visible to the peer.
    ///
    /// Fails with [`ProtocolError::IdentityMismatch`] if the record is one of
    /// another identity.
    pub fn admit(
        self,
        record: PeerRecord<'_>,
        now: Instant,
    ) -> Result<InboundAdmission, SessionError> {
        // Message 3 never carries an invitation. A request to this peer
        // carries the one in the card the user was given, which is in the
        // record.
        let invitation: Option<InvitationCapability> = record.invitation().cloned();
        let admission = match record
            .admit(&self.credential, Some(&self.log))
            .map_err(ProtocolError::from)?
        {
            Ok(admission) => admission,
            Err(ended) => return Ok(InboundAdmission::Ended(ended)),
        };
        let standing: Standing = admission.standing;
        let peer = Peer {
            credential: self.credential,
            standing,
            invitation,
            log: (!standing.is_contact()).then_some(self.log),
        };
        let (session, first) = AuthenticatedSession::new(self.established, peer, now)?;
        Ok(InboundAdmission::Admitted {
            session,
            admission,
            first,
        })
    }
}

macro_rules! redacted_debug {
    ($($t:ty => $name:literal),* $(,)?) => {
        $(impl fmt::Debug for $t {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({REDACTED})", $name)
            }
        })*
    };
}

redacted_debug!(
    LocalParty => "LocalParty",
    Message3 => "Message3",
    HandshakeInitiator<'_> => "HandshakeInitiator",
    OutboundPeer<'_> => "OutboundPeer",
    OutboundHandshake<'_> => "OutboundHandshake",
    OutboundLog => "OutboundLog",
    HandshakeResponder<'_> => "HandshakeResponder",
    HandshakeResponderFinal<'_> => "HandshakeResponderFinal",
    UnconfirmedPeer<'_> => "UnconfirmedPeer",
    ClaimedPeer<'_> => "ClaimedPeer",
    InboundLog<'_> => "InboundLog",
    ResponderBehindLog => "ResponderBehindLog",
    InboundPeer => "InboundPeer",
);
