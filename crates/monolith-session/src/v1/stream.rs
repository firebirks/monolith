//! The start of a stream: the fetch of both sides, and where message 1
//! begins (`docs/PROTOCOL.md` section 18).
//!
//! An initiator that does not hold the log or the credential behind a card
//! fetches them first ([`OutboundFetch`]). An answer that opens shows only
//! that its sender holds the card, so nothing of an answer is handed out
//! until its events verified as the log of the card's identity, and the
//! credential only once it verified under the head of the whole log. What
//! the credential means for the contact is decided with the record
//! ([`monolith_protocol::v1::HeldIdentity::fetched`]).
//!
//! A responder reads the first 56 bytes of a stream as a fetch request, and
//! takes them for the start of message 1 if they are not one
//! ([`InboundStream`]). It answers with its own log and credential and
//! decides by nothing else.

use core::fmt;
use std::time::Instant;

use monolith_identity::redact::REDACTED;
use monolith_identity::v1::{KeyLog, SecondHistory};
use monolith_protocol::ProtocolError;
use monolith_protocol::limits::HANDSHAKE_TIMEOUT;
use monolith_protocol::v1::limits::{MAX_FETCH_REQUESTS_PER_STREAM, fetch_timeout};
use monolith_protocol::v1::{Card, FetchStep, FetchedLog, VerifiedCredential};

use super::fetch::{FETCH_LENGTH_LEN, FETCH_REQUEST_LEN, FetchKeys, answer_length};
use super::{EngineError, HandshakeResponder, LocalParty, handshake};
use crate::SessionError;

/// What an error of the fetch is to the caller: the local failures by name,
/// and whatever the peer sent as an identity mismatch, which is what the
/// user is told (section 18.4).
const fn failure(error: EngineError) -> SessionError {
    match error {
        EngineError::Randomness => SessionError::Randomness,
        EngineError::Internal => SessionError::Internal,
        _ => SessionError::Protocol(ProtocolError::IdentityMismatch),
    }
}

const MISMATCH: SessionError = SessionError::Protocol(ProtocolError::IdentityMismatch);

/// The initiator's side of a fetch, with a request to write and its answer
/// to read.
pub struct OutboundFetch {
    card: Card,
    keys: FetchKeys,
    log: FetchedLog,
    request: [u8; FETCH_REQUEST_LEN],
    /// The answers taken that asked for another one.
    answers: usize,
    started: Instant,
}

/// What an answer brought.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum FetchOutcome {
    /// The log goes on: the next request is to be written on the same
    /// stream.
    Ask(OutboundFetch),
    /// The whole log, and the credential under its head. Message 1 may
    /// follow on the same stream, once both are stored with the contact.
    Fetched(Fetched),
    /// The log ends in the abandonment of the identity. The stream ends and
    /// the user is told. A record that holds the identity is marked; a first
    /// contact keeps nothing.
    Abandoned(KeyLog),
    /// The identity signed two histories. The stream ends and the record is
    /// marked in conflict.
    Conflict(SecondHistory),
    /// The limit of a connection: the stream ends, and the next one goes on
    /// from this log (section 17.4).
    Limit(KeyLog),
}

/// What a fetch that ended gave: every event of it verified, and the
/// credential verified under the head. It is judged with the record of the
/// contact, and against the card it was made with.
#[derive(Debug)]
pub struct Fetched {
    card: Card,
    log: KeyLog,
    credential: VerifiedCredential,
}

impl Fetched {
    /// The card the fetch was made with.
    pub const fn card(&self) -> &Card {
        &self.card
    }

    /// The whole log of the identity.
    pub const fn log(&self) -> &KeyLog {
        &self.log
    }

    /// The credential of the last answer, under the head of [`Self::log`].
    pub const fn credential(&self) -> &VerifiedCredential {
        &self.credential
    }
}

impl OutboundFetch {
    /// Begins a fetch with a card, from what the local side holds of the log
    /// of its identity. `now` is the start of the stream.
    ///
    /// Fails with [`ProtocolError::IdentityMismatch`] if `held` is the log
    /// of another identity.
    pub fn start(card: &Card, held: Option<KeyLog>, now: Instant) -> Result<Self, SessionError> {
        let log = FetchedLog::new(*card.identity(), held).map_err(|_| MISMATCH)?;
        let keys = FetchKeys::new(card.identity(), card.transport_commitment());
        let request = keys.request(log.from()).map_err(failure)?;
        Ok(Self {
            card: card.clone(),
            keys,
            log,
            request,
            answers: 0,
            started: now,
        })
    }

    /// The request to write.
    pub const fn request(&self) -> &[u8; FETCH_REQUEST_LEN] {
        &self.request
    }

    /// Returns the moment by which the answer has to be complete, or `None`
    /// if the clock cannot represent it. Only an answer that was taken and
    /// needs another one moves it, by one stage ([`fetch_timeout`]); the
    /// time counts from the start of the stream all along.
    pub fn deadline(&self) -> Option<Instant> {
        self.started.checked_add(fetch_timeout(self.answers))
    }

    /// What the answers so far verified of the log, with what was held
    /// before. A stream that breaks off does not undo it: the events are
    /// the identity's whoever sent them.
    pub const fn progress(&self) -> Option<&KeyLog> {
        self.log.log()
    }

    /// Checks the length field of the answer and returns the number of bytes
    /// that follow it: nothing larger than an answer can be is ever read or
    /// allocated.
    pub fn answer_length(&self, field: [u8; FETCH_LENGTH_LEN]) -> Result<usize, SessionError> {
        answer_length(field).map_err(failure)
    }

    /// Takes the rest of the answer. Any error ends the stream, and nothing
    /// of this answer is kept.
    pub fn read_answer(mut self, rest: &[u8], now: Instant) -> Result<FetchOutcome, SessionError> {
        if now.saturating_duration_since(self.started) > fetch_timeout(self.answers) {
            return Err(SessionError::Protocol(ProtocolError::TimedOut));
        }
        let (page, credential) = self
            .keys
            .open_answer(&self.request, rest)
            .map_err(failure)?;
        let step = self.log.take(&page).map_err(|_| MISMATCH)?;
        let held = self.log.log();
        Ok(match step {
            FetchStep::Ask(from) => {
                self.request = self.keys.request(from).map_err(failure)?;
                self.answers = self.answers.saturating_add(1);
                FetchOutcome::Ask(self)
            }
            FetchStep::Conflict(evidence) => FetchOutcome::Conflict(evidence),
            FetchStep::Limit => FetchOutcome::Limit(held.ok_or(MISMATCH)?.clone()),
            FetchStep::Whole => {
                let log = held.ok_or(MISMATCH)?.clone();
                if log.head().is_abandoned() {
                    return Ok(FetchOutcome::Abandoned(log));
                }
                let credential = credential.verify_under(log.head()).map_err(|_| MISMATCH)?;
                FetchOutcome::Fetched(Fetched {
                    card: self.card,
                    log,
                    credential,
                })
            }
        })
    }
}

/// The responder's side of a stream, before a handshake. It waits for the
/// first 56 bytes, or for the 56 after an answer.
pub struct InboundStream<'k> {
    local: &'k LocalParty,
    answers: usize,
    /// When the stream began: the time of the fetch counts from here.
    began: Instant,
    /// When the last answer was written, or the stream began: the handshake
    /// timeout counts from here.
    since: Instant,
}

/// What the 56 bytes were.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum StreamStart<'k> {
    /// A fetch request: its answer is to be written.
    Answer(FetchAnswer<'k>),
    /// The start of message 1.
    Handshake(HandshakeResponder<'k>),
}

/// The answer to a fetch request, to write to the stream.
pub struct FetchAnswer<'k> {
    stream: InboundStream<'k>,
    bytes: Vec<u8>,
}

impl<'k> InboundStream<'k> {
    /// A stream that a peer opened at `now`.
    pub const fn new(local: &'k LocalParty, now: Instant) -> Self {
        Self {
            local,
            answers: 0,
            began: now,
            since: now,
        }
    }

    /// Returns the moment at which a stream whose handshake has not begun
    /// times out.
    pub fn deadline(&self) -> Option<Instant> {
        self.since.checked_add(HANDSHAKE_TIMEOUT)
    }

    /// Takes the 56 bytes. They are a fetch request if their tag verifies
    /// under the current credential of the local side or under the one whose
    /// transport keys it retired last, and the start of message 1 otherwise,
    /// and always after the answers one stream gets (sections 18.2 and
    /// 18.3).
    ///
    /// Fails with [`SessionError::Closed`] if they are not a request and the
    /// local identity is abandoned: it answers fetches and completes no
    /// handshake (section 16.4).
    pub fn read_start(
        self,
        first: &[u8; FETCH_REQUEST_LEN],
        now: Instant,
    ) -> Result<StreamStart<'k>, SessionError> {
        if now.saturating_duration_since(self.since) > HANDSHAKE_TIMEOUT {
            return Err(SessionError::Protocol(ProtocolError::TimedOut));
        }
        if self.answers < MAX_FETCH_REQUESTS_PER_STREAM {
            let answer = self
                .local
                .answer_fetch(first)
                .map_err(|error| handshake::failure(error, ProtocolError::HandshakeFailed))?;
            if let Some(bytes) = answer {
                if now.saturating_duration_since(self.began) > fetch_timeout(self.answers) {
                    return Err(SessionError::Protocol(ProtocolError::TimedOut));
                }
                return Ok(StreamStart::Answer(FetchAnswer {
                    stream: self,
                    bytes,
                }));
            }
        }
        HandshakeResponder::new(self.local, *first, self.since).map(StreamStart::Handshake)
    }
}

impl<'k> FetchAnswer<'k> {
    /// The bytes to write.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the moment by which the answer has to be written: one stage
    /// later for each answer written on this stream before it
    /// ([`fetch_timeout`]).
    pub fn deadline(&self) -> Option<Instant> {
        self.stream
            .began
            .checked_add(fetch_timeout(self.stream.answers))
    }

    /// The answer was written at `now`: the stream goes on with another
    /// request or with message 1.
    pub fn written(self, now: Instant) -> InboundStream<'k> {
        InboundStream {
            answers: self.stream.answers.saturating_add(1),
            since: now,
            ..self.stream
        }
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
    OutboundFetch => "OutboundFetch",
    InboundStream<'_> => "InboundStream",
    FetchAnswer<'_> => "FetchAnswer",
);
