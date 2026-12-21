//! Tor streams to authenticated sessions.
//!
//! Tor answers "this stream reached that Onion Service". The handshake of
//! `monolith-session` answers "the other end holds the transport keys that a
//! credential binds to an identity, under the head of its log". This module
//! puts the second on top of the first and adds nothing to either: a stream
//! is a byte stream, and nothing about it, the onion address included,
//! counts as authentication. What a peer may do afterwards is decided by
//! its record, as before.
//!
//! A dial reaches a contact by its plan ([`crate::dialplan::plan`]):
//! it first fetches the log and the credential behind a card it holds
//! without them (`docs/PROTOCOL.md` section 18), and then dials the
//! credentials of the plan in their order, on the stream of the fetch when
//! there was one. A fetch answer shows only that its sender holds the card;
//! what it brought is judged by the record of the identity, and nothing of
//! it authenticates a session.
//!
//! The record is read when the handshake is over and not earlier. The
//! initiator admits the responder after message 2, once its keys are
//! proven, and makes message 3 only if the admission lets the responder
//! learn the local identity; after message 4 it sends the pages of its own
//! log. The responder follows the pages of the initiator's log against the
//! record it holds of the claimed identity, records at once what they
//! prove (a second history, an abandonment), and admits the initiator once
//! its credential verified under the head of that log. An initiator behind
//! its own log gets the events it is missing and no session (section 4.8).
//! The admission makes the session from the contact state as it is at that
//! moment, in one synchronous step under the lock of that contact. Nothing
//! a dial captured before it started can decide the standing of the peer,
//! and no other function decides it.
//!
//! A session can lose its standing later: when the peer's log moves on,
//! when a successor of the credential it was authenticated with takes
//! over, or when the contact is blocked or deleted. The store keeps the
//! [`Withdrawal`] of the link with the session in the admission step, and
//! uses it when the session no longer stands. From then on the link
//! delivers nothing and ends with a Close.
//!
//! Every step is bounded. The fetch, the handshake and the pages of a log
//! by their staged deadlines (`fetch_timeout`, `handshake_timeout`), which
//! count from the start of their phase and move on only when a whole answer
//! or page was taken, never for bytes; each frame write by
//! `FRAME_WRITE_TIMEOUT`; and everything after the handshake by the
//! deadlines of the session (`AuthenticatedSession::deadline`). A peer that
//! sends a frame a byte at a time moves none of these. Reads go into one
//! fixed buffer, and nothing more is read until what is there was taken,
//! so a fast peer is slowed down by the reader and cannot fill memory.
//!
//! The one exception is a frame write that finds no room in the stream:
//! while it waits, the link reads what the peer wrote, up to
//! `MAX_READ_AHEAD` bytes, and takes no message from it. The peer may be
//! writing at the same moment, and if neither read, neither write would
//! ever end. What was read is taken in its order by the receives that
//! follow, before anything more is read.
//!
//! A link that failed is over for good: after the end of the stream, a read
//! or write error, a deadline, a withdrawal, a violation or a Close, every
//! later call fails at once, without waiting for the stream again, and
//! nothing more is read or delivered, but for a message a receive took and
//! could not return because it was dropped, which the next receive
//! returns. So is a link whose send was dropped while it wrote (a deadline
//! of the caller, an aborted task): the session counted the frame as sent
//! and the stream may hold part of it, so the next call ends the link,
//! without a Close, and fails.

use core::fmt;
use core::future::{Future, poll_fn};
use core::pin::{Pin, pin};
use core::task::{Context, Poll};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use monolith_identity::v1::{Identity, KeyLog};
use monolith_protocol::duplicate::Initiator;
use monolith_protocol::limits::{FRAME_WRITE_TIMEOUT, MAX_READ_AHEAD};
use monolith_protocol::v1::body::{EndpointUpdate, Message};
use monolith_protocol::v1::limits::MAX_STORED_EVENTS_PER_CONTACT;
use monolith_protocol::v1::session::Action;
use monolith_protocol::v1::{
    Admission, Card, Ended, RecordKind, SessionState, Standing, VerifiedCredential,
};
use monolith_session::SessionError;
use monolith_session::v1::{
    AuthenticatedSession, Authentication, Confirmation, Expiry, FETCH_LENGTH_LEN,
    FETCH_REQUEST_LEN, FetchOutcome, HandshakeInitiator, InboundAdmission, InboundLog,
    InboundStream, LocalParty, MESSAGE1_REST_LEN, MESSAGE2_LEN, MESSAGE3_LEN, MESSAGE4_LEN,
    OutboundAdmission, OutboundFetch, Received, StreamStart,
};
use monolith_tor::{TorBackend, TorError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;

use crate::budget::{Budgets, ContactPermit};
use crate::contacts::FetchResult;
use crate::identity::{Announcement, LocalIdentity, Sent, SessionRef};
use crate::persist::CommitError;
use crate::strangers::StrangerSlot;

/// Size of the read buffer of a link.
const READ_CHUNK: usize = 4096;

/// The most streams one attempt fetches over: one carries at most 64
/// events (section 18.2), and a record keeps at most
/// `MAX_STORED_EVENTS_PER_CONTACT` of them.
const MAX_FETCH_STREAMS: u64 = MAX_STORED_EVENTS_PER_CONTACT / 64 + 1;

/// Why a link could not be made or used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LinkError {
    /// Tor could not open the stream.
    Tor(TorError),
    /// The handshake or the fetch failed, or the peer broke the protocol.
    Session(SessionError),
    /// The stream ended or failed.
    Stream,
    /// A deadline passed: of the fetch, of the handshake or the pages of a
    /// log, of a write, or of the session (a frame, silence, an
    /// unconfirmed session, the age limit).
    TimedOut,
    /// The plan of the contact names nothing to dial: no credential is
    /// held that states the endpoint the user confirmed, and no card to
    /// fetch one with. No stream was opened.
    NoEndpoint,
    /// The peer is not a contact and the budget for such sessions is full,
    /// or the peer is a contact and the budget for contact sessions is.
    /// The stream was closed without a reply.
    Budget,
    /// The peer was a stranger that had not sent its first message, and
    /// its slot went to a newer stranger. The link ended with a Close.
    Evicted,
    /// The admission could not be made durable, so it was not used. The
    /// installation refuses everything until the process starts again.
    Storage(CommitError),
    /// The session was withdrawn: the credential it was authenticated with
    /// no longer stands for the contact.
    Withdrawn,
    /// A dial authenticated the responder, but the credential it proved may
    /// not learn the local identity: message 3 was not sent and no session
    /// was made. The admission says why, for the local side only. The peer
    /// sees the stream close, as for a failed handshake.
    Refused(Admission),
    /// The record of the peer opens no session: it is in conflict, the
    /// identity is abandoned, the credential is not under the head of the
    /// log held, or a longer log did not fit in the vault
    /// (`docs/PROTOCOL.md` sections 4.7 and 17; `docs/RESOURCE_LIMITS.md`
    /// section 14.4). What the connection proved was kept, and is for the
    /// user. The stream was closed with nothing more sent.
    Ended(Ended),
    /// The initiator was behind its own log: it was given the events it is
    /// missing, and no session (section 4.8).
    Behind,
    /// The fetch ended without a credential to dial: the vault had no room
    /// for the log, or this connection carried what it could and the next
    /// one goes on.
    Fetch,
    /// An announcement or a log request was given to a link it was not
    /// made for ([`Link::announce`], [`Link::ask_log`]). Nothing was sent.
    OtherSession,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tor(error) => write!(f, "{error}"),
            Self::Session(error) => write!(f, "{error}"),
            Self::Stream => f.write_str("stream closed"),
            Self::TimedOut => f.write_str("timed out"),
            Self::NoEndpoint => f.write_str("nothing to dial"),
            Self::Budget => f.write_str("session budget full"),
            Self::Withdrawn => f.write_str("session withdrawn"),
            Self::Evicted => f.write_str("stranger evicted for a newer one"),
            Self::Storage(error) => write!(f, "{error}"),
            Self::Refused(_) => f.write_str("peer may not learn the local identity"),
            Self::Ended(_) => f.write_str("the record of the peer opens no session"),
            Self::Behind => f.write_str("peer behind its own log; it was given the events"),
            Self::Fetch => f.write_str("fetch ended without a credential"),
            Self::OtherSession => f.write_str("request of another session"),
        }
    }
}

impl core::error::Error for LinkError {}

impl From<SessionError> for LinkError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

/// The moment the session layer is told. The session never reads a clock;
/// the core does, through tokio's clock so that tests can control it.
pub(crate) fn now() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// Runs `future` until `deadline`, a deadline of the session layer. A
/// deadline the clock cannot represent counts as passed.
async fn within<T>(
    deadline: Option<Instant>,
    future: impl Future<Output = Result<T, LinkError>>,
) -> Result<T, LinkError> {
    let deadline = deadline.ok_or(LinkError::TimedOut)?;
    tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), future)
        .await
        .map_err(|_| LinkError::TimedOut)?
}

/// A message that arrived on a link, and what the session logic decided
/// about it ([`Received`]), bound to the session it arrived on. Only
/// [`Link::receive`] makes one, so what
/// [`crate::identity::LocalIdentity::apply`] applies is what a session
/// delivered and decided, for that session and no other, and once.
#[derive(Debug)]
pub struct Arrived {
    pub(crate) received: Received,
    /// The credential the peer authenticated with.
    pub(crate) peer: VerifiedCredential,
    /// The card of the local credential of the session.
    pub(crate) local: Card,
    /// The log of a peer that is not a contact, as its pages brought it.
    pub(crate) log: Option<KeyLog>,
    /// For a LogPage: the EndpointUpdate whose page did not join the log
    /// held, and that waited for this answer (section 8.8).
    pub(crate) update: Option<EndpointUpdate>,
    pub(crate) withdrawal: Withdrawal,
    /// Which side opened the session.
    pub(crate) initiator: Initiator,
    /// Set by the first application.
    pub(crate) applied: AtomicBool,
}

impl Arrived {
    /// What arrived, and what to do about it.
    pub const fn received(&self) -> &Received {
        &self.received
    }

    /// The session it arrived on, for the store.
    pub(crate) const fn session_ref(&self) -> SessionRef<'_> {
        SessionRef {
            peer: &self.peer,
            local: &self.local,
            withdrawal: &self.withdrawal,
            initiator: self.initiator,
        }
    }

    /// The EndpointUpdate this message carries, or the one it answers.
    fn update(&self) -> Option<EndpointUpdate> {
        match &self.received.message {
            Message::EndpointUpdate(update) => Some((**update).clone()),
            Message::LogPage(_) => self.update.clone(),
            _ => None,
        }
    }
}

impl core::ops::Deref for Arrived {
    type Target = Received;

    fn deref(&self) -> &Received {
        &self.received
    }
}

/// The power to withdraw one link from outside the task that runs it.
///
/// The contact store receives it in the admission of [`dial`] and
/// [`answer`] and keeps it with the session, in the same step in which it
/// decides the session. It is handed out nowhere else, so it cannot be
/// kept later, outside that step. When the credential the session was
/// authenticated with no longer stands for the contact (its log moved on,
/// a successor took over, the record ended), or the record of the peer's
/// identity is deleted or blocked, the store calls [`Self::withdraw`]. The link then delivers
/// nothing more: a frame still in its buffer is dropped, a link that
/// waits for the peer wakes up, a write in progress ends, and the link
/// ends. A withdrawal seen before a send or a receive starts is ended with
/// a Close; one that comes while a send is under way, even before its
/// first byte, ends the link without one, as a failed stream. Clones refer
/// to the same link.
///
/// [`Self::is_ended`] turns true when the link is dropped, or when it never
/// came to exist because `answer` refused the peer after the admission, so
/// that the contact state can forget the withdrawals of links that are
/// gone.
#[derive(Clone)]
pub struct Withdrawal(Arc<WithdrawalState>);

struct WithdrawalState {
    withdrawn: AtomicBool,
    ended: AtomicBool,
    wake: Notify,
    /// The contact store that admitted the session, set once, by that
    /// store, in the admission step.
    owner: OnceLock<Weak<Owner>>,
}

/// What a contact store binds the withdrawals of its sessions to. Nothing
/// outside the store can make one or bind to one.
pub(crate) struct Owner;

impl Withdrawal {
    pub(crate) fn new() -> Self {
        Self(Arc::new(WithdrawalState {
            withdrawn: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            wake: Notify::new(),
            owner: OnceLock::new(),
        }))
    }

    /// Binds the session to the store of `owner`, in its admission. A
    /// session is admitted once; a later binding changes nothing.
    pub(crate) fn bind(&self, owner: &Arc<Owner>) {
        let _ = self.0.owner.set(Arc::downgrade(owner));
    }

    /// Returns true if the store of `owner` admitted the session.
    pub(crate) fn admitted_by(&self, owner: &Arc<Owner>) -> bool {
        self.0
            .owner
            .get()
            .is_some_and(|held| Weak::ptr_eq(held, &Arc::downgrade(owner)))
    }

    pub(crate) fn end(&self) {
        self.0.ended.store(true, Ordering::SeqCst);
    }

    /// Returns true once the link is gone. Withdrawing it then changes
    /// nothing.
    pub fn is_ended(&self) -> bool {
        self.0.ended.load(Ordering::SeqCst)
    }

    /// Returns true if `other` refers to the same link.
    pub fn same_link(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// Withdraws the session. It cannot be undone.
    pub fn withdraw(&self) {
        self.0.withdrawn.store(true, Ordering::SeqCst);
        // One task runs the link. If it is not waiting now, the permit is
        // kept and ends its next wait at once.
        self.0.wake.notify_one();
    }

    /// Returns true once the session was withdrawn.
    pub fn is_withdrawn(&self) -> bool {
        self.0.withdrawn.load(Ordering::SeqCst)
    }
}

/// Ends the withdrawal of a link that is not made yet if the wait it
/// guards never returns: a deadline or an aborted task that drops the
/// future while the admission is made durable. The store then forgets the
/// session it tracked. Disarmed once the wait returns; from there on the
/// error paths end the withdrawal, and the link does when it is dropped.
struct EndIfCancelled(Option<Withdrawal>);

impl EndIfCancelled {
    fn new(withdrawal: &Withdrawal) -> Self {
        Self(Some(withdrawal.clone()))
    }

    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for EndIfCancelled {
    fn drop(&mut self) {
        if let Some(withdrawal) = self.0.take() {
            withdrawal.end();
        }
    }
}

impl fmt::Debug for Withdrawal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Withdrawal")
            .field("withdrawn", &self.is_withdrawn())
            .field("ended", &self.is_ended())
            .finish()
    }
}

/// An authenticated session over a stream.
pub struct Link<S> {
    stream: S,
    session: AuthenticatedSession,
    withdrawal: Withdrawal,
    /// For a peer that is not a contact: its slot in the budget of
    /// `MAX_UNKNOWN_SESSIONS` of the local identity, held until the session
    /// is over.
    unknown_slot: Option<StrangerSlot>,
    /// For a contact: its slot in the contact session budgets.
    contact_slot: Option<ContactPermit>,
    buffer: Box<[u8; READ_CHUNK]>,
    /// The unread part of `buffer` is `start..end`.
    start: usize,
    end: usize,
    /// What was read while a frame waited to be written: it follows what
    /// is unread in `buffer`.
    ahead: ReadAhead,
    /// The link has ended: the stream was shut down, or given the chance.
    finished: bool,
    /// A frame is being written. Still true when a call is entered, it
    /// means the call that wrote it was dropped part way: the session
    /// counted the frame as sent and the stream may hold part of it, so
    /// the link can only end.
    writing: bool,
    /// A message the session took and a receive has not returned yet,
    /// because that receive was dropped while it ended the link. The next
    /// receive returns it: the session counted it as received.
    taken: Option<Received>,
    /// The EndpointUpdate whose page did not join the log held, kept
    /// until the LogPage that answers the LogRequest for it arrives, or the
    /// session ends (section 8.8).
    pending: Option<EndpointUpdate>,
    /// A step a test runs when a message was taken from the buffer, before
    /// it is delivered, to place an eviction exactly there.
    #[cfg(test)]
    hook: Option<Box<dyn FnOnce() + Send>>,
}

/// A link with what the session logic said when it was made.
pub struct Established<S> {
    /// The link.
    pub link: Link<S>,
    /// How the peer's credential compares with what is held of it.
    pub admission: Admission,
    /// The first message to send, if any.
    pub first: Vec<Action>,
}

impl<S> fmt::Debug for Established<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Established")
            .field("session", &self.link.session)
            .field("first", &self.first)
            .finish_non_exhaustive()
    }
}

async fn write_all<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), LinkError> {
    stream
        .write_all(bytes)
        .await
        .map_err(|_| LinkError::Stream)?;
    stream.flush().await.map_err(|_| LinkError::Stream)
}

/// Reads exactly `bytes.len()` bytes, and not one byte more: what follows
/// belongs to the next step.
async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    bytes: &mut [u8],
) -> Result<(), LinkError> {
    stream
        .read_exact(bytes)
        .await
        .map(|_| ())
        .map_err(|_| LinkError::Stream)
}

/// What a link read while a frame it wrote waited for room in the stream,
/// and no receive has taken yet: ciphertext, in the order it arrived.
#[derive(Default)]
struct ReadAhead {
    bytes: Vec<u8>,
    /// What the receives took of `bytes`.
    taken: usize,
    /// The stream ended, or a read failed: nothing more is read from it.
    ended: bool,
}

impl ReadAhead {
    /// Reads what the stream has now, until it has nothing, it ends, or
    /// `MAX_READ_AHEAD` bytes are held that no receive took. Never waits:
    /// when the stream has nothing, the task is woken once it does.
    fn fill<S: AsyncRead + Unpin>(&mut self, stream: &mut S, cx: &mut Context<'_>) {
        self.bytes.drain(..self.taken.min(self.bytes.len()));
        self.taken = 0;
        while !self.ended {
            let held = self.bytes.len();
            let room = MAX_READ_AHEAD.saturating_sub(held).min(READ_CHUNK);
            if room == 0 {
                return;
            }
            self.bytes.resize(held.saturating_add(room), 0);
            let mut into = ReadBuf::new(self.bytes.get_mut(held..).unwrap_or_default());
            let read = Pin::new(&mut *stream).poll_read(cx, &mut into);
            let more = into.filled().len();
            self.bytes.truncate(held.saturating_add(more));
            match read {
                Poll::Ready(Ok(())) if more > 0 => {}
                Poll::Ready(_) => self.ended = true,
                Poll::Pending => return,
            }
        }
    }

    /// Moves the oldest bytes held into `buffer`, and says how many. The
    /// memory goes back once all were taken.
    fn take(&mut self, buffer: &mut [u8]) -> usize {
        let rest = self.bytes.get(self.taken..).unwrap_or_default();
        let len = rest.len().min(buffer.len());
        if let (Some(to), Some(from)) = (buffer.get_mut(..len), rest.get(..len)) {
            to.copy_from_slice(from);
        }
        self.taken = self.taken.saturating_add(len);
        if self.taken >= self.bytes.len() {
            self.bytes = Vec::new();
            self.taken = 0;
        }
        len
    }
}

/// Writes `bytes` unless `withdrawal` is withdrawn before the write starts
/// or while it is under way: `None` then. The withdrawal is looked at
/// before every call that hands bytes to the stream, the first included,
/// so nothing is handed over once it is seen, also when the stream would
/// take more at that moment. While the stream has no room, what the peer
/// wrote is read into `ahead`, if one is given.
async fn write_unless<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    withdrawal: &Withdrawal,
    bytes: &[u8],
    mut ahead: Option<&mut ReadAhead>,
) -> Option<Result<(), LinkError>> {
    let mut withdrawn = pin!(withdrawal.0.wake.notified());
    let mut written = 0_usize;
    poll_fn(|cx| {
        loop {
            if withdrawal.is_withdrawn() || withdrawn.as_mut().poll(cx).is_ready() {
                return Poll::Ready(None);
            }
            let rest = bytes.get(written..).unwrap_or_default();
            if rest.is_empty() {
                if let Poll::Ready(flushed) = Pin::new(&mut *stream).poll_flush(cx) {
                    return Poll::Ready(Some(flushed.map_err(|_| LinkError::Stream)));
                }
            } else {
                match Pin::new(&mut *stream).poll_write(cx, rest) {
                    Poll::Ready(Ok(0) | Err(_)) => {
                        return Poll::Ready(Some(Err(LinkError::Stream)));
                    }
                    Poll::Ready(Ok(taken)) => {
                        written = written.saturating_add(taken.min(rest.len()));
                        continue;
                    }
                    Poll::Pending => {}
                }
            }
            if let Some(ahead) = ahead.as_deref_mut() {
                ahead.fill(stream, cx);
            }
            return Poll::Pending;
        }
    })
    .await
}

/// Writes `bytes` of a handshake that `withdrawal` belongs to, before the
/// link exists: a withdrawal ends it with [`LinkError::Withdrawn`].
async fn write_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    withdrawal: &Withdrawal,
    bytes: &[u8],
) -> Result<(), LinkError> {
    write_unless(stream, withdrawal, bytes, None)
        .await
        .unwrap_or(Err(LinkError::Withdrawn))
}

/// Reaches `contact`, a contact of `identity`, through `backend`, by the
/// plan of its record ([`crate::dialplan::plan`], `docs/PROTOCOL.md`
/// sections 4, 11.4 and 18), in the isolation group of the pair (S42,
/// S45). A dial waits for a slot in the budget of `MAX_CONCURRENT_DIALS`
/// and holds it through the SOCKS negotiation, the fetch and the
/// handshake.
///
/// Anyone who is not a contact (no record, declined, blocked) is not
/// dialed at all: the dial fails with [`LinkError::Refused`] before a
/// stream is opened. A contact whose record opens no session (a conflict,
/// an abandonment, a log not kept) fails with [`LinkError::Ended`], also
/// before.
///
/// When the record holds a card and not the credential behind it, the
/// card is fetched first: its log and credential are judged with the
/// record as it is when the answer verified, and what they proved is kept
/// (a longer log, a conflict, an abandonment) whatever follows. A fetch
/// that ends without a credential to dial fails the dial; one that a
/// single stream cannot complete goes on over new streams, at most
/// `MAX_FETCH_STREAMS` in all.
///
/// Then the credentials of the plan are dialed in their order, the first
/// on the stream of the fetch if there was one. The next credential is
/// dialed only when the one before did not answer: its handshake ended
/// before message 2 authenticated the responder (the stream ended, the
/// handshake timed out, or message 2 did not prove the keys). A
/// credential whose keys message 2 did not prove is fetched again before
/// it is dialed again. A credential that answered decides the attempt,
/// whatever came after (an admission that refused, a full budget, a
/// withdrawal). `go_on` is asked before each credential after the first:
/// once the attempt is over for the caller (the record ended, a session
/// took over), no further one is dialed.
///
/// Message 3 exists only if the responder may learn the local identity:
/// its credential stands for a contact the identity holds as requested or
/// accepted. Otherwise the dial fails with [`LinkError::Refused`] or
/// [`LinkError::Ended`], nothing more is sent and no session is made
/// (section 4.4). Before message 3 is written, the state the admission
/// depended on is made durable ([`LinkError::Storage`] if it cannot be),
/// and a slot of the contact session budgets is taken
/// ([`LinkError::Budget`] if none is free). What an admission recorded
/// stands also when no session follows, and is made durable before the
/// refusal is returned. After message 4 the pages of the identity's own
/// log are written, each unless the session was withdrawn meanwhile.
pub async fn dial<B>(
    backend: &B,
    budgets: &Budgets,
    identity: &LocalIdentity,
    contact: &Identity,
    go_on: impl Fn() -> bool,
) -> Result<Established<B::Stream>, LinkError>
where
    B: TorBackend,
{
    // The fetch and the handshake hold messages, keys and signatures of
    // several KiB across their waits. They are kept on the heap, so that
    // neither the future of a caller nor its stack frames carry them.
    Box::pin(dial_on(backend, budgets, identity, contact, go_on)).await
}

/// [`dial`], whose future is large.
async fn dial_on<B>(
    backend: &B,
    budgets: &Budgets,
    identity: &LocalIdentity,
    contact: &Identity,
    go_on: impl Fn() -> bool,
) -> Result<Established<B::Stream>, LinkError>
where
    B: TorBackend,
{
    // A closed identity dials nobody: it has no party any more.
    if identity.is_closed() {
        return Err(LinkError::Storage(CommitError::Failed));
    }
    let Some((local, mut plan)) = planned(identity, contact)? else {
        return Err(LinkError::NoEndpoint);
    };
    let isolation = identity.isolation(contact).map_err(LinkError::Tor)?;
    let _slot = budgets.dial().await.ok_or(LinkError::Budget)?;
    // The identity may have been deleted while the dial waited: it opens
    // no stream then, and starts no handshake.
    if identity.is_closed() {
        return Err(LinkError::Storage(CommitError::Failed));
    }
    let mut local = local;
    let mut fetched_stream = None;
    let mut streams = 0_u64;
    while let Some(card) = plan.fetch.clone() {
        streams = streams.saturating_add(1);
        if streams > MAX_FETCH_STREAMS {
            return Err(LinkError::Fetch);
        }
        let mut stream = backend
            .connect_onion(card.endpoint(), &isolation)
            .await
            .map_err(LinkError::Tor)?;
        if identity.is_closed() {
            return Err(LinkError::Storage(CommitError::Failed));
        }
        let held = identity.contacts.held_log(contact);
        let progressed = fetch(&mut stream, identity, &card, held).await?;
        // The plan as the record now has it: what the fetch brought, and
        // whatever else changed meanwhile.
        let Some((next, again)) = planned(identity, contact)? else {
            return Err(LinkError::NoEndpoint);
        };
        local = next;
        plan = again;
        if progressed {
            // The fetch is complete: the stream goes on with the
            // handshake, if the plan dials the endpoint it reached.
            if plan
                .dial
                .first()
                .is_some_and(|first| first.endpoint() == card.endpoint())
            {
                fetched_stream = Some(stream);
            }
            break;
        }
    }
    let mut failure = LinkError::NoEndpoint;
    for (index, credential) in plan.dial.iter().enumerate() {
        if index > 0 && !go_on() {
            break;
        }
        if identity.is_closed() {
            return Err(LinkError::Storage(CommitError::Failed));
        }
        let stream = match fetched_stream.take() {
            Some(stream) => stream,
            None => backend
                .connect_onion(credential.endpoint(), &isolation)
                .await
                .map_err(LinkError::Tor)?,
        };
        let answered = AtomicBool::new(false);
        match handshake(stream, budgets, identity, &local, credential, &answered).await {
            Ok(established) => return Ok(established),
            Err(error) => {
                failure = error;
                if !tries_next(answered.load(Ordering::Acquire), error) {
                    break;
                }
                // Check 2 failed: no message 2 proved the keys dialed, in
                // time or at all. The keys may have changed, or the
                // identity been abandoned, and its responder closes after
                // message 1: the next dial fetches first (sections 4.4 and
                // 16.4).
                identity.contacts.mark_refetch(credential);
            }
        }
    }
    Err(failure)
}

/// The party and the plan to reach `contact` with, or the refusal of a
/// record that is not a contact's, or opens no session.
fn planned(
    identity: &LocalIdentity,
    contact: &Identity,
) -> Result<Option<(Arc<LocalParty>, crate::dialplan::Plan)>, LinkError> {
    if let Some((local, plan)) = identity.dial_party(contact) {
        if let Some(ended) = plan.ended {
            return Err(LinkError::Ended(ended));
        }
        if plan.fetch.is_none() && plan.dial.is_empty() {
            return Ok(None);
        }
        return Ok(Some((local, plan)));
    }
    let standing = match identity.kind(contact) {
        RecordKind::Blocked => Standing::Blocked,
        RecordKind::Declined => Standing::Declined,
        RecordKind::None | RecordKind::Requested | RecordKind::Accepted => Standing::None,
    };
    Err(LinkError::Refused(Admission {
        standing,
        change: None,
    }))
}

/// Fetches the log and the credential behind `card` on `stream`, from
/// `held`, what the record holds of the log (section 18). Every answer is
/// read only as far as its length field allows, and nothing larger than an
/// answer can be is allocated. What the answers proved is recorded at once,
/// and stands whatever follows. Returns true if the fetch is complete and
/// the stream may go on with a handshake, false if this stream carried what
/// it could and the next one goes on.
async fn fetch<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    identity: &LocalIdentity,
    card: &Card,
    held: Option<KeyLog>,
) -> Result<bool, LinkError> {
    let contact = *card.identity();
    let mut fetch = OutboundFetch::start(card, held, now())?;
    loop {
        let deadline = fetch.deadline();
        let answer = within(deadline, async {
            write_all(stream, fetch.request()).await?;
            let mut field = [0_u8; FETCH_LENGTH_LEN];
            read_exact(stream, &mut field).await?;
            let length = fetch.answer_length(field)?;
            let mut rest = vec![0_u8; length];
            read_exact(stream, &mut rest).await?;
            Ok(rest)
        })
        .await;
        let rest = match answer {
            Ok(rest) => rest,
            Err(error) => {
                // What the answers before verified stays the identity's,
                // whoever sent it.
                keep_progress(identity, &contact, fetch.progress(), false).await?;
                return Err(error);
            }
        };
        let progress = fetch.progress().cloned();
        let outcome = match fetch.read_answer(&rest, now()) {
            Ok(outcome) => outcome,
            Err(error) => {
                keep_progress(identity, &contact, progress.as_ref(), false).await?;
                return Err(error.into());
            }
        };
        match outcome {
            FetchOutcome::Ask(next) => fetch = next,
            FetchOutcome::Fetched(fetched) => {
                let (result, depends) = identity
                    .contacts
                    .fetched(&fetched)
                    .map_err(|_| LinkError::Fetch)?;
                keep_recorded(identity, depends).await?;
                return match result {
                    FetchResult::Fetched(..) => Ok(true),
                    FetchResult::NotKept => Err(LinkError::Ended(Ended::NotKept)),
                };
            }
            FetchOutcome::Abandoned(log) => {
                keep_progress(identity, &contact, Some(&log), true).await?;
                return Err(LinkError::Ended(Ended::Abandoned));
            }
            FetchOutcome::Conflict(evidence) => {
                let depends = identity.contacts.fetch_conflict(&contact, &evidence);
                keep_recorded(identity, depends).await?;
                return Err(LinkError::Ended(Ended::Conflict));
            }
            FetchOutcome::Limit(log) => {
                keep_progress(identity, &contact, Some(&log), false).await?;
                return Ok(false);
            }
        }
    }
}

/// Records what the answers of a fetch verified of the log of `contact`,
/// and makes it durable.
async fn keep_progress(
    identity: &LocalIdentity,
    contact: &Identity,
    log: Option<&KeyLog>,
    abandoned: bool,
) -> Result<(), LinkError> {
    let Some(log) = log else {
        return Ok(());
    };
    let depends = identity.contacts.fetch_progress(contact, log, abandoned);
    keep_recorded(identity, depends).await
}

/// Whether the next credential of a dial plan is dialed after one failed
/// with `error`: only when that one did not answer, that is, message 2
/// did not authenticate its responder (`answered` is false) and the
/// handshake ended on the stream, its deadline or message 2. That is a
/// failed check 2 of section 4.4, after which the active credential is
/// fetched again.
fn tries_next(answered: bool, error: LinkError) -> bool {
    !answered
        && matches!(
            error,
            LinkError::Stream | LinkError::TimedOut | LinkError::Session(SessionError::Protocol(_))
        )
}

/// The initiator's handshake with `local` on `stream`, to the keys of
/// `credential`. Sets `answered` once message 2 has authenticated the
/// responder as those keys.
async fn handshake<S>(
    mut stream: S,
    budgets: &Budgets,
    identity: &LocalIdentity,
    local: &LocalParty,
    credential: &VerifiedCredential,
    answered: &AtomicBool,
) -> Result<Established<S>, LinkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (initiator, message_1) = HandshakeInitiator::start(local, credential, now())?;
    let deadline = initiator.deadline();
    let outbound = within(deadline, async {
        write_all(&mut stream, &message_1).await?;
        let mut message_2 = [0_u8; MESSAGE2_LEN];
        read_exact(&mut stream, &mut message_2).await?;
        Ok(message_2)
    })
    .await
    .and_then(|message_2| Ok(initiator.read_message_2(&message_2, now())?))?;
    answered.store(true, Ordering::Release);
    // The responder is authenticated. The admission decides whether
    // message 3, which carries the local identity, is made at all.
    let withdrawal = Withdrawal::new();
    let (handshake, admission, message_3, depends) =
        match identity.admit_outbound(outbound, &withdrawal) {
            Ok((
                OutboundAdmission::Granted {
                    handshake,
                    admission,
                    message_3,
                },
                depends,
            )) => (handshake, admission, message_3, depends),
            Ok((OutboundAdmission::Refused(admission), depends)) => {
                withdrawal.end();
                keep_recorded(identity, depends).await?;
                return Err(LinkError::Refused(admission));
            }
            Ok((OutboundAdmission::Ended(ended), depends)) => {
                withdrawal.end();
                keep_recorded(identity, depends).await?;
                return Err(LinkError::Ended(ended));
            }
            Err(error) => {
                withdrawal.end();
                return Err(error.into());
            }
        };
    let Some(contact_slot) = budgets.contact_session(identity) else {
        withdrawal.end();
        keep_recorded(identity, depends).await?;
        return Err(LinkError::Budget);
    };
    let cancelled = EndIfCancelled::new(&withdrawal);
    let durable = identity.wait_durable(depends).await;
    cancelled.disarm();
    if let Err(error) = durable {
        withdrawal.end();
        return Err(LinkError::Storage(error));
    }
    let deadline = handshake.deadline();
    let written = within(deadline, async {
        write_handshake(&mut stream, &withdrawal, message_3.as_bytes()).await?;
        let mut message_4 = [0_u8; MESSAGE4_LEN];
        read_exact(&mut stream, &mut message_4).await?;
        Ok(message_4)
    })
    .await;
    let mut log =
        match written.and_then(|message_4| Ok(handshake.read_message_4(&message_4, now())?)) {
            Ok(log) => log,
            Err(error) => {
                withdrawal.end();
                return Err(error);
            }
        };
    // The pages of the identity's own log, each within its stage.
    loop {
        let frame = match log.next_frame() {
            Ok(Some(frame)) => frame,
            Ok(None) => break,
            Err(error) => {
                withdrawal.end();
                return Err(error.into());
            }
        };
        let deadline = log.deadline();
        if let Err(error) =
            within(deadline, write_handshake(&mut stream, &withdrawal, &frame)).await
        {
            withdrawal.end();
            return Err(error);
        }
    }
    let (session, first) = match log.finish(now()) {
        Ok(made) => made,
        Err(error) => {
            withdrawal.end();
            return Err(error.into());
        }
    };
    Ok(Established {
        link: Link::new(stream, session, withdrawal, None, Some(contact_slot), &[]),
        admission,
        first,
    })
}

/// Answers an inbound stream of the Onion Service of `identity`, with the
/// party that identity answers with. The caller holds the inbound
/// handshake slot from the accept loop until this returns.
///
/// The first 56 bytes of the stream, and those after each answer, are
/// taken for a fetch request if they are one, and answered with the
/// identity's own log and credential, at most
/// `MAX_FETCH_REQUESTS_PER_STREAM` times; otherwise they begin message 1
/// (section 18). A stream that ends after its answers is
/// [`LinkError::Stream`].
///
/// After message 4 the pages of the initiator's log are followed against
/// the record held of the identity it claims, and what they prove (a
/// second history, an abandonment) is recorded at once. An initiator whose
/// credential is under an earlier event than the last the identity holds
/// gets the events it is missing and then Close, and no session
/// ([`LinkError::Behind`]). Once the initiator's credential verified under
/// the head of its log, with nothing left to wait for, the contact store of
/// `identity` admits it against the record of its identity as it is then
/// and keeps the [`Withdrawal`] with the session, in one step.
///
/// The budgets are applied after the admission, to the standing it decided
/// (`docs/PROTOCOL.md` section 6.2): a contact takes a slot of the contact
/// session budgets, any other peer a slot for strangers, which may evict
/// the oldest silent stranger (`crate::strangers`). Without a slot the
/// stream is closed and nothing is sent; what the admission recorded
/// stands and is made durable before the refusal is returned, and the
/// link's [`Withdrawal`] reports [`Withdrawal::is_ended`]. The established
/// link is returned only once the state the admission depended on is
/// durable.
pub async fn answer<S>(
    stream: S,
    budgets: &Budgets,
    identity: &LocalIdentity,
) -> Result<Established<S>, LinkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // As for a dial: the handshake's state is kept on the heap.
    Box::pin(answer_on(stream, budgets, identity)).await
}

/// [`answer`], whose future is large.
async fn answer_on<S>(
    mut stream: S,
    budgets: &Budgets,
    identity: &LocalIdentity,
) -> Result<Established<S>, LinkError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // A deleted identity answers nobody: it has no party any more.
    let local = identity
        .answering_party()
        .map_err(|_| LinkError::Storage(CommitError::Failed))?;
    let mut inbound = InboundStream::new(&local, now());
    let responder = loop {
        let deadline = inbound.deadline();
        let mut first = [0_u8; FETCH_REQUEST_LEN];
        within(deadline, read_exact(&mut stream, &mut first)).await?;
        match inbound.read_start(&first, now())? {
            StreamStart::Answer(answer) => {
                within(answer.deadline(), write_all(&mut stream, answer.as_bytes())).await?;
                inbound = answer.written(now());
            }
            StreamStart::Handshake(responder) => break responder,
        }
    };
    let deadline = responder.deadline();
    let mut rest = [0_u8; MESSAGE1_REST_LEN];
    within(deadline, read_exact(&mut stream, &mut rest)).await?;
    let (waiting, message_2) = responder.read_message_1(&rest, now())?;
    let deadline = waiting.deadline();
    let message_3 = within(deadline, async {
        write_all(&mut stream, &message_2).await?;
        let mut message_3 = [0_u8; MESSAGE3_LEN];
        read_exact(&mut stream, &mut message_3).await?;
        Ok(message_3)
    })
    .await?;
    let (mut unconfirmed, message_4) = waiting.read_message_3(&message_3, now())?;
    let deadline = unconfirmed.deadline();
    within(deadline, write_all(&mut stream, &message_4)).await?;
    // The pages of the initiator's log, in one buffer: what is left after
    // the last one is for the session.
    let mut buffer = Box::new([0_u8; READ_CHUNK]);
    let (mut start, mut end) = (0_usize, 0_usize);
    let claimed = loop {
        if start == end {
            end = within(
                unconfirmed.deadline(),
                read_some(&mut stream, &mut buffer[..]),
            )
            .await?;
            start = 0;
        }
        let pending = buffer.get(start..end).ok_or(LinkError::Stream)?;
        let (used, confirmation) = unconfirmed.receive(pending, now())?;
        start = start.saturating_add(used).min(end);
        match confirmation {
            Confirmation::Waiting(next) => unconfirmed = next,
            Confirmation::Confirmed(claimed) => break claimed,
        }
    };
    let claimed_identity = *claimed.identity();
    let view = identity.contacts.record_view(&claimed_identity);
    let mut log = claimed.follow(view)?;
    let mut depends = record_findings(identity, &claimed_identity, &mut log);
    let read: Result<Authentication, LinkError> = async {
        while !log.is_complete() {
            if start == end {
                end = within(log.deadline(), read_some(&mut stream, &mut buffer[..])).await?;
                start = 0;
            }
            let pending = buffer.get(start..end).ok_or(LinkError::Stream)?;
            let (used, page) = log.receive(pending, now())?;
            start = start.saturating_add(used).min(end);
            if page {
                depends = depends.max(record_findings(identity, &claimed_identity, &mut log));
            }
        }
        Ok(log.authenticate()?)
    }
    .await;
    let authentication = match read {
        Ok(authentication) => authentication,
        Err(error) => {
            // What the pages proved stands also when the handshake ends
            // on them: a second history, or longer log, is durable before
            // the link ends (section 17, S31).
            keep_recorded(identity, depends).await?;
            return Err(error);
        }
    };
    let inbound = match authentication {
        Authentication::Peer(inbound) => inbound,
        Authentication::Behind(mut behind) => {
            // What the pages proved stands before anything is sent.
            keep_recorded(identity, depends).await?;
            let deadline = behind.deadline();
            within(deadline, async {
                while let Some(frame) = behind.next_frame()? {
                    write_all(&mut stream, &frame).await?;
                }
                Ok(())
            })
            .await?;
            let _ = tokio::time::timeout(FRAME_WRITE_TIMEOUT, stream.shutdown()).await;
            return Err(LinkError::Behind);
        }
    };
    let leftover = buffer.get(start..end).ok_or(LinkError::Stream)?.to_vec();
    // The last wait for the peer is behind. From here to the session
    // nothing waits for it.
    let withdrawal = Withdrawal::new();
    let (admitted, admitted_depends) = identity
        .admit_inbound(inbound, &withdrawal)
        .inspect_err(|_| withdrawal.end())?;
    let depends = depends.max(admitted_depends);
    let (session, admission, first) = match admitted {
        InboundAdmission::Admitted {
            session,
            admission,
            first,
        } => (session, admission, first),
        InboundAdmission::Ended(ended) => {
            withdrawal.end();
            keep_recorded(identity, depends).await?;
            return Err(LinkError::Ended(ended));
        }
    };
    let (unknown_slot, contact_slot) = if session.standing().is_contact() {
        let Some(slot) = budgets.contact_session(identity) else {
            withdrawal.end();
            keep_recorded(identity, depends).await?;
            return Err(LinkError::Budget);
        };
        (None, Some(slot))
    } else {
        let Some(slot) = identity.strangers.take() else {
            withdrawal.end();
            keep_recorded(identity, depends).await?;
            return Err(LinkError::Budget);
        };
        (Some(slot), None)
    };
    let cancelled = EndIfCancelled::new(&withdrawal);
    let durable = identity.wait_durable(depends).await;
    cancelled.disarm();
    if let Err(error) = durable {
        withdrawal.end();
        return Err(LinkError::Storage(error));
    }
    Ok(Established {
        link: Link::new(
            stream,
            session,
            withdrawal,
            unknown_slot,
            contact_slot,
            &leftover,
        ),
        admission,
        first,
    })
}

/// Reads what the stream has, into `buffer`. The end of the stream is an
/// error.
async fn read_some<S: AsyncRead + Unpin>(
    stream: &mut S,
    buffer: &mut [u8],
) -> Result<usize, LinkError> {
    match stream.read(buffer).await {
        Ok(0) | Err(_) => Err(LinkError::Stream),
        Ok(read) => Ok(read),
    }
}

/// Records what the pages read so far proved about `claimed`, at once.
/// Returns the generation that makes it durable.
fn record_findings(identity: &LocalIdentity, claimed: &Identity, log: &mut InboundLog<'_>) -> u64 {
    let mut depends = 0;
    while let Some(finding) = log.take_finding() {
        depends = depends.max(identity.contacts.record_finding(claimed, &finding));
    }
    depends
}

/// Makes durable what an admission or a fetch that leads to no session
/// recorded: a pending successor, a conflict, a longer log. It stands, and
/// the user is shown it, so it is written like any other change; a restart
/// does not lose it.
async fn keep_recorded(identity: &LocalIdentity, depends: u64) -> Result<(), LinkError> {
    identity
        .wait_durable(depends)
        .await
        .map_err(LinkError::Storage)
}

/// What ended a wait for the peer.
enum Wake {
    Withdrawn,
    Evicted,
    Deadline,
    Read(std::io::Result<usize>),
}

impl<S: AsyncRead + AsyncWrite + Unpin> Link<S> {
    /// A link of `session` on `stream`, whose first bytes, read with the
    /// last page of the handshake, are `buffered`.
    fn new(
        stream: S,
        session: AuthenticatedSession,
        withdrawal: Withdrawal,
        unknown_slot: Option<StrangerSlot>,
        contact_slot: Option<ContactPermit>,
        buffered: &[u8],
    ) -> Self {
        let mut buffer = Box::new([0_u8; READ_CHUNK]);
        let end = buffered.len().min(READ_CHUNK);
        if let (Some(slot), Some(bytes)) = (buffer.get_mut(..end), buffered.get(..end)) {
            slot.copy_from_slice(bytes);
        }
        Self {
            stream,
            session,
            withdrawal,
            unknown_slot,
            contact_slot,
            buffer,
            start: 0,
            end,
            ahead: ReadAhead::default(),
            finished: false,
            writing: false,
            taken: None,
            pending: None,
            #[cfg(test)]
            hook: None,
        }
    }

    /// Ends the link if a write of an earlier call was dropped part way.
    /// Returns the error for the call, or `None` if the link can go on.
    async fn interrupted(&mut self) -> Option<LinkError> {
        if !self.writing {
            return None;
        }
        self.writing = false;
        self.finish().await;
        Some(LinkError::Stream)
    }

    /// Writes `frame`, a frame or handshake message, in whole, and flushes
    /// it, within `FRAME_WRITE_TIMEOUT`. If the call is dropped while it
    /// writes, the link is over from the next call on.
    async fn write_frame(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        self.writing = true;
        let written = tokio::time::timeout(FRAME_WRITE_TIMEOUT, write_all(&mut self.stream, frame))
            .await
            .map_err(|_| LinkError::TimedOut)
            .and_then(|result| result);
        self.writing = false;
        written
    }

    /// The session.
    pub const fn session(&self) -> &AuthenticatedSession {
        &self.session
    }

    /// Returns true once the session was withdrawn. A message that was
    /// returned before stays the caller's to judge: what it would change in
    /// the contact state is applied under the lock of that state, and only
    /// while the session still stands for the contact
    /// (`Credentials::authorizes` for its card in the protocol crate).
    pub fn is_withdrawn(&self) -> bool {
        self.withdrawal.is_withdrawn()
    }

    /// Returns true once the link is over. Every later call fails. A link
    /// that still holds a message a dropped receive took is not over until
    /// a receive has returned it.
    pub const fn is_over(&self) -> bool {
        (self.session.is_over() || self.writing) && self.taken.is_none()
    }

    /// Returns true while the link holds a slot of `MAX_UNKNOWN_SESSIONS`.
    /// It gives the slot back when the session is over.
    pub const fn holds_unknown_slot(&self) -> bool {
        self.unknown_slot.is_some()
    }

    /// Returns true while the link holds a slot of the contact session
    /// budgets. It gives the slot back when the session is over.
    pub const fn holds_contact_slot(&self) -> bool {
        self.contact_slot.is_some()
    }

    /// What the contact store needs to apply a message this link returned:
    /// the credential of the peer, the local card, the withdrawal.
    pub fn session_ref(&self) -> SessionRef<'_> {
        SessionRef {
            peer: self.session.peer_credential(),
            local: self.session.local_card(),
            withdrawal: &self.withdrawal,
            initiator: self.session.initiator(),
        }
    }

    fn evicted(&self) -> bool {
        self.unknown_slot
            .as_ref()
            .is_some_and(|slot| slot.state().is_evicted())
    }

    /// The one way a link ends: the session is over, the slot goes back,
    /// and the stream is shut down within `FRAME_WRITE_TIMEOUT`. It does
    /// this once; afterwards it returns at once.
    async fn finish(&mut self) {
        self.session.stream_closed();
        self.unknown_slot = None;
        self.contact_slot = None;
        if self.finished {
            return;
        }
        self.finished = true;
        let _ = tokio::time::timeout(FRAME_WRITE_TIMEOUT, self.stream.shutdown()).await;
    }

    /// The error of a call on a link that is over.
    fn over(&mut self) -> LinkError {
        self.unknown_slot = None;
        self.contact_slot = None;
        if self.withdrawal.is_withdrawn() {
            LinkError::Withdrawn
        } else {
            LinkError::Session(SessionError::Closed)
        }
    }

    /// Returns true if a deadline of the session has passed at `now`.
    fn deadline_passed(&self, now: Instant) -> bool {
        self.session
            .deadline()
            .is_some_and(|deadline| now >= deadline)
    }

    /// Writes `bytes` unless the session is withdrawn before the write
    /// starts or while it is under way. The withdrawal is looked at before
    /// every call that hands bytes to the stream, the first included, so
    /// nothing is handed over once it is seen, also when the stream would
    /// take more at that moment. A withdrawal or a failed write ends the
    /// link without a Close: part of the bytes may be on the stream. A call
    /// that is dropped while this runs leaves the link to end at the next
    /// call ([`Self::interrupted`]).
    async fn write_unless_withdrawn(&mut self, bytes: &[u8]) -> Result<(), LinkError> {
        self.writing = true;
        let outcome = write_unless(
            &mut self.stream,
            &self.withdrawal,
            bytes,
            Some(&mut self.ahead),
        )
        .await;
        self.writing = false;
        match outcome {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => {
                self.finish().await;
                Err(error)
            }
            None => {
                // The session gives up its standing; its Close is not
                // written after what may be part of a frame.
                let _ = self.session.withdraw();
                self.finish().await;
                Err(LinkError::Withdrawn)
            }
        }
    }

    /// Ends a withdrawn session: the session gives up its standing, the
    /// Close is written if it was not yet, within `FRAME_WRITE_TIMEOUT`,
    /// and the link ends.
    async fn end_withdrawn(&mut self) -> LinkError {
        if let Some(frame) = self.session.withdraw() {
            let _ = self.write_frame(&frame).await;
        }
        self.finish().await;
        LinkError::Withdrawn
    }

    /// Ends the session of a stranger that was evicted for a newer one:
    /// with the Close a stranger gets when its time is up, written within
    /// `FRAME_WRITE_TIMEOUT`.
    async fn end_evicted(&mut self) -> LinkError {
        if let Some(frame) = self.session.close() {
            let _ = self.write_frame(&frame).await;
        }
        self.finish().await;
        LinkError::Evicted
    }

    /// Ends a session whose deadline passed: with its Close, if the
    /// deadline calls for one, written within `FRAME_WRITE_TIMEOUT`.
    async fn end_expired(&mut self, now: Instant) -> LinkError {
        if let Expiry::Close(Some(frame)) = self.session.expire(now) {
            let _ = self.write_frame(&frame).await;
        }
        self.finish().await;
        LinkError::TimedOut
    }

    /// Encrypts a message and writes it, within `FRAME_WRITE_TIMEOUT`.
    /// Nothing is sent on a link that is over or withdrawn, or once a
    /// deadline of the session has passed. A failed write ends the link:
    /// part of a frame may be on the stream. A withdrawal while the frame
    /// is written ends the write and the link, without a Close. A message
    /// that may not be sent now fails with the error of the session and
    /// changes nothing.
    pub async fn send(&mut self, message: &Message) -> Result<(), LinkError> {
        self.send_message(message).await
    }

    /// Sends the successor credential of `announcement` in an
    /// EndpointUpdate on this link, the one it was made for, and returns
    /// the proof that it was written, which alone makes the announcement
    /// count ([`crate::identity::LocalIdentity::mark_announced`]). It fails
    /// as [`Self::send`] does, also when the session may not send the
    /// update yet, and with [`LinkError::OtherSession`] for an announcement
    /// of another link.
    pub async fn announce(&mut self, announcement: Announcement) -> Result<Sent, LinkError> {
        if !announcement.withdrawal.same_link(&self.withdrawal) {
            return Err(LinkError::OtherSession);
        }
        let update = Message::EndpointUpdate(Box::new(announcement.update().clone()));
        self.send_message(&update).await?;
        Ok(Sent { announcement })
    }

    /// Asks the peer for the events of its log from `from` (LogRequest),
    /// as the application of `arrived` said
    /// ([`crate::contacts::Announced::ask`]), and keeps the credential of
    /// the EndpointUpdate it carried, or waited for, until the LogPage that
    /// answers comes or the session ends (section 8.8). `arrived` has to
    /// be a message this link returned ([`LinkError::OtherSession`]
    /// otherwise). Fails as [`Self::send`] does, also once the session has
    /// asked as often as it may.
    pub async fn ask_log(&mut self, arrived: &Arrived, from: u64) -> Result<(), LinkError> {
        if !arrived.withdrawal.same_link(&self.withdrawal) {
            return Err(LinkError::OtherSession);
        }
        self.send_message(&Message::LogRequest(from)).await?;
        self.pending = arrived.update();
        Ok(())
    }

    /// Answers the LogRequest of the peer ([`Action::SendLogPage`]) with
    /// the page of `log`, the local identity's own log as the party of the
    /// session presents it, from `from`. Fails as [`Self::send`] does.
    pub async fn send_log_page(&mut self, from: u64, log: &KeyLog) -> Result<(), LinkError> {
        self.send_frame(|session, now| session.send_log_page(from, log, now))
            .await
    }

    async fn send_message(&mut self, message: &Message) -> Result<(), LinkError> {
        self.send_frame(|session, now| session.send(message, now))
            .await
    }

    async fn send_frame(
        &mut self,
        seal: impl FnOnce(&mut AuthenticatedSession, Instant) -> Result<Vec<u8>, SessionError>,
    ) -> Result<(), LinkError> {
        if let Some(error) = self.interrupted().await {
            return Err(error);
        }
        if self.session.is_over() {
            return Err(self.over());
        }
        if self.withdrawal.is_withdrawn() {
            return Err(self.end_withdrawn().await);
        }
        let now = now();
        if self.deadline_passed(now) {
            return Err(self.end_expired(now).await);
        }
        let frame = match seal(&mut self.session, now) {
            Ok(frame) => frame,
            Err(error) => {
                if self.session.is_over() {
                    self.finish().await;
                }
                return Err(error.into());
            }
        };
        if let Ok(written) =
            tokio::time::timeout(FRAME_WRITE_TIMEOUT, self.write_unless_withdrawn(&frame)).await
        {
            return written;
        }
        // The write was given up here, not dropped by the caller: the link
        // ends now.
        self.writing = false;
        self.finish().await;
        Err(LinkError::TimedOut)
    }

    /// Completes an end the session decided on a message it received. The
    /// Close that is due after the first message of a peer that is not a
    /// contact ([`Action::SendClose`]) is written within
    /// `FRAME_WRITE_TIMEOUT`, and a link whose session is over, because
    /// that Close went out or the peer closed, ends at once and gives back
    /// its slot.
    async fn complete_end(&mut self) {
        if self.session.state() == SessionState::Closing {
            if let Some(frame) = self.session.close() {
                let _ = self.write_frame(&frame).await;
            }
        }
        if self.session.is_over() {
            self.finish().await;
        }
    }

    /// Waits for the next message. Fails when the peer breaks the
    /// protocol, the stream ends or fails, a deadline of the session
    /// passes, or the session is withdrawn. After a failure the link is
    /// over, and every later call fails at once, but for the one exception
    /// below: a message a dropped receive took is returned first.
    ///
    /// A withdrawal and the deadlines are looked at before each frame is
    /// taken from the buffer and before every wait for the peer, and they
    /// end a wait that is in progress. A frame that was not taken when the
    /// session was withdrawn is not delivered.
    ///
    /// When a message ends the session, the link ends before it is
    /// returned: a Close the session logic decided ([`Action::SendClose`])
    /// has been written, and after a Close from the peer the stream is shut
    /// down. Either way the slot for strangers is back. A receive that is
    /// dropped after it took a message, while it ends the link, does not
    /// lose the message: the next receive returns it, and the one after
    /// fails.
    ///
    /// A LogPage carries the EndpointUpdate that waited for it, if one did
    /// ([`Self::ask_log`]).
    pub async fn receive(&mut self) -> Result<Arrived, LinkError> {
        let received = self.next_message().await?;
        let update = if matches!(received.message, Message::LogPage(_)) {
            self.pending.take()
        } else {
            None
        };
        Ok(Arrived {
            received,
            peer: self.session.peer_credential().clone(),
            local: self.session.local_card().clone(),
            log: self.session.peer_log().cloned(),
            update,
            withdrawal: self.withdrawal.clone(),
            initiator: self.session.initiator(),
            applied: AtomicBool::new(false),
        })
    }

    async fn next_message(&mut self) -> Result<Received, LinkError> {
        if self.taken.is_some() {
            // The receive that took it was dropped while it ended the link,
            // which ends now, before the message is returned. It is kept
            // until then, should this call be dropped as well.
            if self.writing {
                self.writing = false;
                self.finish().await;
            }
            return self.taken.take().ok_or(LinkError::Stream);
        }
        if let Some(error) = self.interrupted().await {
            return Err(error);
        }
        loop {
            if self.session.is_over() {
                return Err(self.over());
            }
            if self.withdrawal.is_withdrawn() {
                return Err(self.end_withdrawn().await);
            }
            if self.evicted() {
                return Err(self.end_evicted().await);
            }
            let now = now();
            if self.deadline_passed(now) {
                return Err(self.end_expired(now).await);
            }
            if self.start < self.end {
                let pending = self
                    .buffer
                    .get(self.start..self.end)
                    .ok_or(LinkError::Stream)?;
                match self.session.receive(pending, now) {
                    Ok((used, received)) => {
                        self.start = self.start.saturating_add(used).min(self.end);
                        if let Some(received) = received {
                            #[cfg(test)]
                            if let Some(step) = self.hook.take() {
                                step();
                            }
                            // A stranger's first message and its eviction
                            // race on one state; an evicted stranger's
                            // message is not delivered.
                            if self
                                .unknown_slot
                                .as_ref()
                                .is_some_and(|slot| !slot.state().heard())
                            {
                                return Err(self.end_evicted().await);
                            }
                            // Kept until it is returned: a receive dropped
                            // while it ends the link does not lose it.
                            self.taken = Some(received);
                            self.complete_end().await;
                            return self.taken.take().ok_or(LinkError::Stream);
                        }
                    }
                    Err(error) => {
                        self.finish().await;
                        return Err(error.into());
                    }
                }
                continue;
            }
            // What was read while a frame was written comes next, and then
            // the end of the stream, if that write saw it.
            self.start = 0;
            self.end = self.ahead.take(self.buffer.as_mut_slice());
            if self.end > 0 {
                continue;
            }
            if self.ahead.ended {
                self.finish().await;
                return Err(LinkError::Stream);
            }
            // Everything read so far was taken; only now is more read, or
            // the wait ends: the session was withdrawn or a deadline came.
            let deadline = self.session.deadline().map(tokio::time::Instant::from_std);
            let wake = {
                let mut withdrawn = pin!(self.withdrawal.0.wake.notified());
                let stranger = self.unknown_slot.as_ref().map(|slot| slot.state().clone());
                let mut evicted = pin!(async {
                    match stranger {
                        Some(state) => state.evicted().await,
                        None => core::future::pending::<()>().await,
                    }
                });
                let mut timer = pin!(async {
                    match deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => core::future::pending::<()>().await,
                    }
                });
                let mut read = pin!(self.stream.read(self.buffer.as_mut_slice()));
                poll_fn(|cx| {
                    if withdrawn.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Wake::Withdrawn);
                    }
                    if evicted.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Wake::Evicted);
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Wake::Deadline);
                    }
                    read.as_mut().poll(cx).map(Wake::Read)
                })
                .await
            };
            match wake {
                Wake::Withdrawn => return Err(self.end_withdrawn().await),
                Wake::Evicted => return Err(self.end_evicted().await),
                Wake::Deadline => return Err(self.end_expired(self::now()).await),
                Wake::Read(Ok(0) | Err(_)) => {
                    self.finish().await;
                    return Err(LinkError::Stream);
                }
                Wake::Read(Ok(read)) => {
                    self.start = 0;
                    self.end = read;
                }
            }
        }
    }

    /// Ends the session: writes the Close, if one is due, and shuts the
    /// stream down, each within `FRAME_WRITE_TIMEOUT`. On a link that is
    /// over already it returns at once. A message a dropped receive took
    /// and no receive returned yet is dropped with the link.
    pub async fn close(mut self) -> Result<(), LinkError> {
        self.end().await
    }

    /// Ends the session as [`Self::close`] does, in place: the link is over
    /// afterwards, and every later call fails at once.
    pub async fn end(&mut self) -> Result<(), LinkError> {
        if let Some(error) = self.interrupted().await {
            return Err(error);
        }
        let written = match self.session.close() {
            Some(frame) => self.write_frame(&frame).await,
            None => Ok(()),
        };
        self.finish().await;
        written
    }
}

impl<S> Drop for Link<S> {
    fn drop(&mut self) {
        self.withdrawal.end();
    }
}

impl<S> fmt::Debug for Link<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Link")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    use monolith_identity::v1::{
        COMPOSITE_SECRET_KEY_LEN, CompositeSecretKey, KIT_SECRET_LEN, KeyEvent, RecoveryKit,
    };
    use monolith_identity::{EndpointEpoch, OnionServiceKey};
    use monolith_protocol::v1::{Credential, HeldIdentity, PeerRecord, RecordView};
    use monolith_session::v1::{TRANSPORT_SECRET_KEYS_LEN, TransportSecretKeys};

    use super::*;

    /// The log and the credential of the identity of `seed`, made once:
    /// composite signatures are slow to make.
    fn signed(seed: u8) -> (KeyLog, VerifiedCredential) {
        static MADE: LazyLock<Mutex<HashMap<u8, (KeyLog, VerifiedCredential)>>> =
            LazyLock::new(Mutex::default);
        MADE.lock()
            .unwrap()
            .entry(seed)
            .or_insert_with(|| {
                let authority =
                    CompositeSecretKey::from_seed(&[seed; COMPOSITE_SECRET_KEY_LEN]).unwrap();
                let kit = RecoveryKit::from_secret(&[seed; KIT_SECRET_LEN]).unwrap();
                let log =
                    KeyLog::of_inception(KeyEvent::inception(&authority, &kit).unwrap()).unwrap();
                let endpoint = ed25519_dalek::SigningKey::from_bytes(&[seed.wrapping_add(100); 32])
                    .verifying_key();
                let credential = Credential::issue(
                    log.head(),
                    &authority,
                    EndpointEpoch::FIRST,
                    transport(seed).public_keys(),
                    &OnionServiceKey::from_bytes(endpoint.as_bytes()).unwrap(),
                )
                .unwrap();
                (log, credential)
            })
            .clone()
    }

    fn transport(seed: u8) -> TransportSecretKeys {
        TransportSecretKeys::from_seed(&[seed ^ 0xA5; TRANSPORT_SECRET_KEYS_LEN]).unwrap()
    }

    fn party(seed: u8) -> LocalParty {
        let (log, credential) = signed(seed);
        LocalParty::new(transport(seed), credential, log).unwrap()
    }

    /// How one side holds the other in the sessions below.
    #[derive(Clone, Copy)]
    enum Holds {
        Nothing,
        Requested,
        Accepted,
    }

    fn held(seed: u8) -> HeldIdentity {
        let (log, credential) = signed(seed);
        HeldIdentity::of_request(log, credential).unwrap()
    }

    fn record(holds: Holds, held: &mut HeldIdentity) -> PeerRecord<'_> {
        match holds {
            Holds::Nothing => PeerRecord::None,
            Holds::Requested => PeerRecord::Requested(held),
            Holds::Accepted => PeerRecord::Accepted(held),
        }
    }

    /// A handshake of Alice, who dials, with Bob, each holding the other as
    /// stated, up to the session on both sides (`docs/PROTOCOL.md` section
    /// 4). Returns Alice's session, Bob's session and message 3.
    fn handshake(
        alice_holds: Holds,
        bob_holds: Holds,
    ) -> (
        AuthenticatedSession,
        AuthenticatedSession,
        [u8; MESSAGE3_LEN],
    ) {
        let (alice, bob) = (party(1), party(2));
        let (initiator, message_1) =
            HandshakeInitiator::start(&alice, bob.credential(), now()).unwrap();
        let StreamStart::Handshake(responder) = InboundStream::new(&bob, now())
            .read_start(message_1.first_chunk().unwrap(), now())
            .unwrap()
        else {
            panic!("message 1 was taken for a request");
        };
        let (waiting, message_2) = responder
            .read_message_1(message_1.last_chunk().unwrap(), now())
            .unwrap();
        let mut bob_at_alice = held(2);
        let OutboundAdmission::Granted {
            handshake,
            message_3,
            ..
        } = initiator
            .read_message_2(&message_2, now())
            .unwrap()
            .admit(record(alice_holds, &mut bob_at_alice))
            .unwrap()
        else {
            panic!("refused");
        };
        let message_3 = *message_3.as_bytes();
        let (mut unconfirmed, message_4) = waiting.read_message_3(&message_3, now()).unwrap();
        let mut log = handshake.read_message_4(&message_4, now()).unwrap();
        let mut pages = Vec::new();
        while let Some(frame) = log.next_frame().unwrap() {
            pages.extend_from_slice(&frame);
        }
        let (at_alice, _) = log.finish(now()).unwrap();
        let (mut used, claimed) = loop {
            match unconfirmed.receive(&pages, now()).unwrap() {
                (used, Confirmation::Confirmed(claimed)) => break (used, claimed),
                (_, Confirmation::Waiting(next)) => unconfirmed = next,
            }
        };
        let mut alice_at_bob = held(1);
        let view = match bob_holds {
            Holds::Nothing => RecordView::stranger(),
            holds => record(holds, &mut alice_at_bob).view(),
        };
        let mut log = claimed.follow(view).unwrap();
        while !log.is_complete() {
            let (taken, _) = log.receive(&pages[used..], now()).unwrap();
            used = used.checked_add(taken).unwrap();
        }
        assert_eq!(used, pages.len());
        let Authentication::Peer(inbound) = log.authenticate().unwrap() else {
            panic!("behind its log");
        };
        let InboundAdmission::Admitted {
            session: at_bob, ..
        } = inbound
            .admit(record(bob_holds, &mut alice_at_bob), now())
            .unwrap()
        else {
            panic!("ended");
        };
        (at_alice, at_bob, message_3)
    }

    /// A handshake between Alice and Bob, who hold each other as accepted
    /// contacts. Returns Alice's session, Bob's session and message 3.
    fn sessions() -> (
        AuthenticatedSession,
        AuthenticatedSession,
        [u8; MESSAGE3_LEN],
    ) {
        handshake(Holds::Accepted, Holds::Accepted)
    }

    /// A link of `session` on `stream`, with nothing read yet.
    fn link_of<S: AsyncRead + AsyncWrite + Unpin>(
        stream: S,
        session: AuthenticatedSession,
        withdrawal: Withdrawal,
        unknown_slot: Option<StrangerSlot>,
    ) -> Link<S> {
        Link::new(stream, session, withdrawal, unknown_slot, None, &[])
    }

    /// A stream that takes `room` bytes and then accepts nothing more, and
    /// never has anything to read. What it took is kept.
    struct Stalling {
        room: usize,
        taken: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for Stalling {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.room == 0 {
                return Poll::Pending;
            }
            let taken = self.room.min(bytes.len());
            self.room = self.room.saturating_sub(taken);
            self.taken
                .lock()
                .unwrap()
                .extend_from_slice(&bytes[..taken]);
            Poll::Ready(Ok(taken))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for Stalling {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    fn stalling(room: usize) -> (Stalling, Arc<Mutex<Vec<u8>>>) {
        let taken = Arc::new(Mutex::new(Vec::new()));
        (
            Stalling {
                room,
                taken: taken.clone(),
            },
            taken,
        )
    }

    /// Runs a test in paused time. A test that waits for something that
    /// never comes fails instead of hanging: the clock moves on to the
    /// limit when nothing else is due.
    fn run<F: Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(core::time::Duration::from_secs(30 * 24 * 60 * 60), future)
                    .await
                    .expect("the test waited for something that never came")
            })
    }

    #[test]
    fn message_3_is_not_written_once_the_dial_is_withdrawn() {
        // Message 3 is written before the session exists, once message 2
        // was admitted (`handshake`). A withdrawal that came first lets no
        // byte of it out.
        run(async {
            let (_, _, message_3) = sessions();
            let (mut stream, taken) = stalling(usize::MAX);
            let withdrawal = Withdrawal::new();
            withdrawal.withdraw();
            assert_eq!(
                write_handshake(&mut stream, &withdrawal, &message_3).await,
                Err(LinkError::Withdrawn)
            );
            assert!(taken.lock().unwrap().is_empty());
        });
    }

    #[test]
    fn a_withdrawal_ends_a_write_of_message_3_that_is_pending() {
        // The stream takes 100 bytes of message 3 and then stalls. The
        // withdrawal ends the write; the 100 bytes it took before cannot
        // be called back, and nothing is written after them.
        run(async {
            let (_, _, message_3) = sessions();
            let (mut stream, taken) = stalling(100);
            let withdrawal = Withdrawal::new();
            let retiring = withdrawal.clone();
            let written = alongside(
                write_handshake(&mut stream, &withdrawal, &message_3),
                async move {
                    tokio::task::yield_now().await;
                    retiring.withdraw();
                },
            )
            .await;
            assert_eq!(written, Err(LinkError::Withdrawn));
            assert_eq!(taken.lock().unwrap().as_slice(), &message_3[..100]);
        });
    }

    /// Alice holds Bob as requested and Bob holds Alice as `bob_holds`.
    /// Returns Alice's and Bob's sessions.
    fn unconfirmed(bob_holds: Holds) -> (AuthenticatedSession, AuthenticatedSession) {
        let (at_alice, at_bob, _) = handshake(Holds::Requested, bob_holds);
        (at_alice, at_bob)
    }

    /// Alice and Bob as accepted contacts, confirmed on both sides.
    fn confirmed() -> (AuthenticatedSession, AuthenticatedSession) {
        let (mut alice, mut bob, _) = sessions();
        let to_bob = alice.send(&Message::ContactAccept, now()).unwrap();
        let to_alice = bob.send(&Message::ContactAccept, now()).unwrap();
        bob.receive(&to_bob, now()).unwrap();
        alice.receive(&to_alice, now()).unwrap();
        (alice, bob)
    }

    fn chat() -> Message {
        Message::ChatMessage {
            id: monolith_protocol::body::MessageId::from_bytes([1; 16]),
            text: monolith_protocol::text::ChatText::new("hello").unwrap(),
        }
    }

    /// Runs `bob` until it is done and `peer` alongside it.
    async fn alongside<A: Future, B: Future<Output = ()>>(bob: A, peer: B) -> A::Output {
        let mut bob = pin!(bob);
        let mut peer = pin!(peer);
        let mut peer_done = false;
        poll_fn(|cx| {
            if !peer_done && peer.as_mut().poll(cx).is_ready() {
                peer_done = true;
            }
            bob.as_mut().poll(cx)
        })
        .await
    }

    fn assert_over<S: AsyncRead + AsyncWrite + Unpin>(link: &Link<S>) {
        assert!(link.is_over());
        assert!(!link.holds_unknown_slot());
    }

    #[test]
    fn a_frame_sent_a_byte_at_a_time_ends_at_the_frame_deadline() {
        // The peer sends one byte of a frame and another every 59 seconds,
        // each within what a timeout per read would allow. The frame has
        // to complete within FRAME_READ_TIMEOUT of its first byte.
        run(async {
            let (mut alice, bob) = confirmed();
            let frame = alice.send(&chat(), now()).unwrap();
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            let mut link = link_of(bob_end, bob, Withdrawal::new(), None);
            let started = tokio::time::Instant::now();
            let peer = async {
                for byte in &frame {
                    if peer_end
                        .write_all(core::slice::from_ref(byte))
                        .await
                        .is_err()
                    {
                        return;
                    }
                    tokio::time::sleep(core::time::Duration::from_secs(59)).await;
                }
            };
            let result = alongside(link.receive(), peer).await;
            assert_eq!(result.err(), Some(LinkError::TimedOut));
            assert_eq!(
                started.elapsed(),
                monolith_protocol::limits::FRAME_READ_TIMEOUT
            );
            assert_over(&link);
            // Nothing revives it: later calls fail at once.
            assert_eq!(
                link.receive().await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            assert_eq!(
                link.send(&chat()).await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
        });
    }

    #[test]
    fn a_stranger_that_sends_nothing_is_closed_and_frees_its_slot() {
        run(async {
            let strangers =
                crate::strangers::Strangers::new(monolith_protocol::limits::MAX_UNKNOWN_SESSIONS);
            let (mut alice, bob) = unconfirmed(Holds::Nothing);
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            let slot = strangers.take();
            let mut link = link_of(bob_end, bob, Withdrawal::new(), slot);
            assert!(link.holds_unknown_slot());
            let started = tokio::time::Instant::now();
            assert_eq!(link.receive().await.err(), Some(LinkError::TimedOut));
            assert_eq!(
                started.elapsed(),
                monolith_protocol::limits::UNKNOWN_FIRST_MESSAGE_TIMEOUT
            );
            assert_over(&link);
            assert_eq!(
                strangers.free(),
                monolith_protocol::limits::MAX_UNKNOWN_SESSIONS
            );
            // The stranger sees an ordinary Close.
            let mut bytes = Vec::new();
            peer_end.read_to_end(&mut bytes).await.unwrap();
            let (_, received) = alice.receive(&bytes, now()).unwrap();
            assert_eq!(received.unwrap().message, Message::Close);
        });
    }

    /// Alice's contact request.
    fn request() -> Message {
        Message::ContactRequest(Box::new(monolith_protocol::v1::body::ContactRequest {
            card: party(1).card(),
            invitation: None,
            display_name: monolith_protocol::text::DisplayName::new("Alice").unwrap(),
            introduction: monolith_protocol::text::IntroductionText::new("hi").unwrap(),
        }))
    }

    #[test]
    fn a_stranger_evicted_as_its_first_message_is_taken_gets_nothing_delivered() {
        // Alice's request is in Bob's buffer and the session has taken it.
        // Right then, before the link claims her slot for a stranger who
        // was heard, a newer stranger takes the slot and evicts her. Her
        // request is not delivered, and the newcomer keeps the slot.
        run(async {
            let strangers = crate::strangers::Strangers::new(1);
            let (mut alice, bob) = unconfirmed(Holds::Nothing);
            let frame = alice.send(&request(), now()).unwrap();
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            peer_end.write_all(&frame).await.unwrap();
            let mut link = link_of(bob_end, bob, Withdrawal::new(), strangers.take());
            let newcomer = Arc::new(Mutex::new(None));
            link.hook = Some(Box::new({
                let strangers = strangers.clone();
                let newcomer = newcomer.clone();
                move || {
                    *newcomer.lock().unwrap() = strangers.take();
                }
            }));
            assert_eq!(link.receive().await.err(), Some(LinkError::Evicted));
            assert!(newcomer.lock().unwrap().is_some());
            assert_over(&link);
        });
    }

    #[test]
    fn a_stranger_gets_the_close_after_its_first_message_and_frees_its_slot() {
        // Bob holds no record of Alice. Her request is returned with the
        // Close the session decided already written, and the slot is back
        // at once, whether or not the caller closes the link.
        run(async {
            let strangers =
                crate::strangers::Strangers::new(monolith_protocol::limits::MAX_UNKNOWN_SESSIONS);
            let (mut alice, bob) = unconfirmed(Holds::Nothing);
            let frame = alice.send(&request(), now()).unwrap();
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            peer_end.write_all(&frame).await.unwrap();
            let mut link = link_of(bob_end, bob, Withdrawal::new(), strangers.take());
            let started = tokio::time::Instant::now();
            let arrived = link.receive().await.unwrap();
            let received = &arrived.received;
            assert!(received.actions.contains(&Action::SendClose));
            assert_eq!(started.elapsed(), core::time::Duration::ZERO);
            assert_over(&link);
            assert_eq!(
                strangers.free(),
                monolith_protocol::limits::MAX_UNKNOWN_SESSIONS
            );
            let mut bytes = Vec::new();
            peer_end.read_to_end(&mut bytes).await.unwrap();
            let (_, received) = alice.receive(&bytes, now()).unwrap();
            assert_eq!(received.unwrap().message, Message::Close);
            assert_eq!(
                link.receive().await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            // Closing it afterwards writes nothing more.
            link.close().await.unwrap();
        });
    }

    #[test]
    fn a_close_from_the_peer_ends_the_link_and_frees_its_slot() {
        run(async {
            let strangers =
                crate::strangers::Strangers::new(monolith_protocol::limits::MAX_UNKNOWN_SESSIONS);
            let (mut alice, bob) = confirmed();
            let close = alice.close().unwrap();
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            peer_end.write_all(&close).await.unwrap();
            let mut link = link_of(bob_end, bob, Withdrawal::new(), strangers.take());
            let arrived = link.receive().await.unwrap();
            let received = &arrived.received;
            assert_eq!(received.message, Message::Close);
            assert_over(&link);
            assert_eq!(
                strangers.free(),
                monolith_protocol::limits::MAX_UNKNOWN_SESSIONS
            );
            // The stream was shut down.
            let mut bytes = Vec::new();
            peer_end.read_to_end(&mut bytes).await.unwrap();
            assert!(bytes.is_empty());
        });
    }

    #[test]
    fn a_withdrawal_ends_a_send_that_is_pending() {
        // The stream takes 10 bytes of a chat frame and stalls. The keys are
        // retired meanwhile: the write ends at once, nothing follows the
        // 10 bytes, not even a Close, and the link is over.
        run(async {
            let (_, bob) = confirmed();
            let (stream, taken) = stalling(10);
            let mut link = link_of(stream, bob, Withdrawal::new(), None);
            let withdrawal = link.withdrawal.clone();
            let started = tokio::time::Instant::now();
            let sent = alongside(link.send(&chat()), async {
                tokio::task::yield_now().await;
                withdrawal.withdraw();
            })
            .await;
            assert_eq!(sent, Err(LinkError::Withdrawn));
            assert_eq!(started.elapsed(), core::time::Duration::ZERO);
            assert_eq!(taken.lock().unwrap().len(), 10);
            assert_over(&link);
            assert_eq!(link.send(&chat()).await.err(), Some(LinkError::Withdrawn));
        });
    }

    #[test]
    fn an_unconfirmed_session_ends_in_time() {
        // Bob holds Alice as accepted. She sends a request and never her
        // ContactAccept: the session stays unconfirmed.
        run(async {
            let (mut alice, bob) = unconfirmed(Holds::Accepted);
            let frame = alice.send(&request(), now()).unwrap();
            let (mut peer_end, bob_end) = tokio::io::duplex(1 << 16);
            peer_end.write_all(&frame).await.unwrap();
            let mut link = link_of(bob_end, bob, Withdrawal::new(), None);
            let started = tokio::time::Instant::now();
            let arrived = link.receive().await.unwrap();
            let received = &arrived.received;
            assert!(matches!(received.message, Message::ContactRequest(_)));
            assert_eq!(link.receive().await.err(), Some(LinkError::TimedOut));
            assert_eq!(
                started.elapsed(),
                monolith_protocol::limits::UNKNOWN_SESSION_TIMEOUT
            );
            assert_over(&link);
        });
    }

    /// A stream whose reads and writes fail.
    struct Broken;

    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }
    }

    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// A stream that takes every write, fails every read if asked to and
    /// otherwise never has anything to read, and whose shutdown never
    /// completes.
    struct StuckShutdown {
        read_fails: bool,
    }

    impl AsyncRead for StuckShutdown {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.read_fails {
                Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()))
            } else {
                Poll::Pending
            }
        }
    }

    impl AsyncWrite for StuckShutdown {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn a_withdrawn_link_waits_for_its_stream_once() {
        // The first call ends the link: it writes the Close and gives the
        // shutdown FRAME_WRITE_TIMEOUT. Every later call fails at once.
        run(async {
            let (_, bob) = confirmed();
            let stream = StuckShutdown { read_fails: false };
            let mut link = link_of(stream, bob, Withdrawal::new(), None);
            link.withdrawal.withdraw();
            let started = tokio::time::Instant::now();
            assert_eq!(link.receive().await.err(), Some(LinkError::Withdrawn));
            assert_eq!(started.elapsed(), FRAME_WRITE_TIMEOUT);
            let started = tokio::time::Instant::now();
            assert_eq!(link.receive().await.err(), Some(LinkError::Withdrawn));
            assert_eq!(link.send(&chat()).await.err(), Some(LinkError::Withdrawn));
            link.close().await.unwrap();
            assert_eq!(started.elapsed(), core::time::Duration::ZERO);
        });
    }

    #[test]
    fn a_failed_link_waits_for_its_stream_once() {
        run(async {
            let (_, bob) = confirmed();
            let stream = StuckShutdown { read_fails: true };
            let mut link = link_of(stream, bob, Withdrawal::new(), None);
            let started = tokio::time::Instant::now();
            assert_eq!(link.receive().await.err(), Some(LinkError::Stream));
            assert_eq!(started.elapsed(), FRAME_WRITE_TIMEOUT);
            let started = tokio::time::Instant::now();
            assert_eq!(
                link.receive().await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            assert_eq!(
                link.send(&chat()).await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            link.close().await.unwrap();
            assert_eq!(started.elapsed(), core::time::Duration::ZERO);
        });
    }

    #[test]
    fn a_read_error_ends_the_link() {
        run(async {
            let (_, bob) = confirmed();
            let strangers =
                crate::strangers::Strangers::new(monolith_protocol::limits::MAX_UNKNOWN_SESSIONS);
            let mut link = link_of(Broken, bob, Withdrawal::new(), strangers.take());
            assert_eq!(link.receive().await.err(), Some(LinkError::Stream));
            assert_over(&link);
            assert_eq!(
                strangers.free(),
                monolith_protocol::limits::MAX_UNKNOWN_SESSIONS
            );
            assert_eq!(
                link.receive().await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            assert_eq!(
                link.send(&chat()).await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
        });
    }

    #[test]
    fn a_write_error_ends_the_link() {
        run(async {
            let (bob, _) = confirmed();
            let mut link = link_of(Broken, bob, Withdrawal::new(), None);
            assert_eq!(link.send(&chat()).await.err(), Some(LinkError::Stream));
            assert_over(&link);
            assert_eq!(
                link.send(&chat()).await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
            assert_eq!(
                link.receive().await.err(),
                Some(LinkError::Session(SessionError::Closed))
            );
        });
    }

    #[test]
    fn a_withdrawal_at_the_moment_a_write_times_out_leaves_the_link_terminal() {
        // The stream takes nothing. The keys are retired exactly when the
        // write deadline passes. Either outcome may be reported, and the
        // link is over either way: nothing is delivered or sent afterwards.
        for retire_after in [
            FRAME_WRITE_TIMEOUT - core::time::Duration::from_millis(1),
            FRAME_WRITE_TIMEOUT,
            FRAME_WRITE_TIMEOUT + core::time::Duration::from_millis(1),
        ] {
            run(async {
                let (_, bob) = confirmed();
                let (stream, taken) = stalling(0);
                let mut link = link_of(stream, bob, Withdrawal::new(), None);
                let withdrawal = link.withdrawal.clone();
                let sent = alongside(link.send(&chat()), async move {
                    tokio::time::sleep(retire_after).await;
                    withdrawal.withdraw();
                })
                .await;
                assert!(
                    matches!(sent, Err(LinkError::TimedOut | LinkError::Withdrawn)),
                    "{sent:?}"
                );
                assert!(taken.lock().unwrap().is_empty());
                assert_over(&link);
                let started = tokio::time::Instant::now();
                assert!(link.send(&chat()).await.is_err());
                assert!(link.receive().await.is_err());
                link.close().await.unwrap();
                assert_eq!(started.elapsed(), core::time::Duration::ZERO);
            });
        }
    }

    /// A stream that takes one byte per write call and withdraws the link
    /// right after it took the byte number `at`: the withdrawal comes
    /// between two writes, at the moment the stream could take more.
    struct Trickling {
        at: usize,
        withdrawal: Withdrawal,
        taken: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for Trickling {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let Some(byte) = bytes.first() else {
                return Poll::Ready(Ok(0));
            };
            let mut taken = self.taken.lock().unwrap();
            taken.push(*byte);
            if taken.len() == self.at {
                self.withdrawal.withdraw();
            }
            Poll::Ready(Ok(1))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncRead for Trickling {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    #[test]
    fn nothing_is_written_after_a_withdrawal_that_comes_between_two_writes() {
        // The stream is always ready and takes a byte at a time; the keys
        // are retired right after byte `at`. Not one more byte follows, for
        // message 3 and for a frame of the session.
        for at in [1, 2, 50] {
            run(async {
                let (_, _, message_3) = sessions();
                let withdrawal = Withdrawal::new();
                let taken = Arc::new(Mutex::new(Vec::new()));
                let mut stream = Trickling {
                    at,
                    withdrawal: withdrawal.clone(),
                    taken: taken.clone(),
                };
                assert_eq!(
                    write_handshake(&mut stream, &withdrawal, &message_3).await,
                    Err(LinkError::Withdrawn)
                );
                assert_eq!(taken.lock().unwrap().as_slice(), &message_3[..at]);

                let (_, bob) = confirmed();
                let withdrawal = Withdrawal::new();
                let taken = Arc::new(Mutex::new(Vec::new()));
                let stream = Trickling {
                    at,
                    withdrawal: withdrawal.clone(),
                    taken: taken.clone(),
                };
                let mut link = link_of(stream, bob, withdrawal, None);
                assert_eq!(link.send(&chat()).await, Err(LinkError::Withdrawn));
                assert_eq!(taken.lock().unwrap().len(), at);
                assert_over(&link);
            });
        }
    }

    #[test]
    fn a_send_dropped_while_it_writes_leaves_the_link_terminal() {
        // A send is dropped (a deadline of the caller, an aborted task)
        // after the frame was sealed: before its first byte was taken,
        // after one, after part of the frame. The session counted the frame
        // as sent, and the stream may hold part of it: the link is over,
        // every later call fails at once, and nothing more is written, not
        // even the Close of a withdrawal that comes afterwards.
        for (room, withdraw) in [(0, false), (1, false), (10, false), (10, true)] {
            run(async {
                let (_, bob) = confirmed();
                let (stream, taken) = stalling(room);
                let mut link = link_of(stream, bob, Withdrawal::new(), None);
                let message = chat();
                {
                    let mut send = pin!(link.send(&message));
                    let pending =
                        poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx).is_pending())).await;
                    assert!(pending);
                }
                assert_eq!(taken.lock().unwrap().len(), room);
                if withdraw {
                    link.withdrawal.withdraw();
                }
                let started = tokio::time::Instant::now();
                assert!(link.send(&chat()).await.is_err());
                assert!(link.is_over());
                assert!(link.receive().await.is_err());
                assert!(link.send(&chat()).await.is_err());
                let _ = link.close().await;
                assert_eq!(started.elapsed(), core::time::Duration::ZERO);
                assert_eq!(taken.lock().unwrap().len(), room);
            });
        }
    }

    /// Runs both to their end, a turn each.
    async fn both<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
        let (mut a, mut b) = (pin!(a), pin!(b));
        let (mut from_a, mut from_b) = (None, None);
        poll_fn(|cx| {
            if from_a.is_none() {
                if let Poll::Ready(output) = a.as_mut().poll(cx) {
                    from_a = Some(output);
                }
            }
            if from_b.is_none() {
                if let Poll::Ready(output) = b.as_mut().poll(cx) {
                    from_b = Some(output);
                }
            }
            if from_a.is_some() && from_b.is_some() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        (from_a.unwrap(), from_b.unwrap())
    }

    /// The text of a chat message that was received.
    fn said(arrived: &Arrived) -> String {
        match &arrived.received().message {
            Message::ChatMessage { text, .. } => text.as_str().to_owned(),
            other => panic!("not a chat message: {other:?}"),
        }
    }

    fn saying(text: &str) -> Message {
        Message::ChatMessage {
            id: monolith_protocol::body::MessageId::from_bytes([7; 16]),
            text: monolith_protocol::text::ChatText::new(text).unwrap(),
        }
    }

    #[test]
    fn two_links_that_write_at_the_same_moment_over_a_stream_smaller_than_their_frames_both_finish()
    {
        // Neither write can end before the other side reads, and both
        // sides are writing. Each reads while it waits, so both end at
        // once, and what was read is received afterwards, whole and in
        // order.
        async fn say_then_hear(link: &mut Link<tokio::io::DuplexStream>, texts: &[String]) {
            for text in texts {
                assert_eq!(link.send(&saying(text)).await, Ok(()));
            }
            for text in texts {
                assert_eq!(&said(&link.receive().await.unwrap()), text);
            }
            assert_eq!(link.ahead.bytes.capacity(), 0);
        }
        for room in [1, 1000, 16 * 1024] {
            run(async {
                let (alice, bob) = confirmed();
                let (left, right) = tokio::io::duplex(room);
                let mut alice = link_of(left, alice, Withdrawal::new(), None);
                let mut bob = link_of(right, bob, Withdrawal::new(), None);
                let started = tokio::time::Instant::now();
                let texts = [
                    "a".repeat(16 * 1024),
                    "b".repeat(16 * 1024),
                    "c".repeat(3),
                    "d".repeat(16 * 1024),
                ];
                both(
                    say_then_hear(&mut alice, &texts),
                    say_then_hear(&mut bob, &texts),
                )
                .await;
                assert_eq!(started.elapsed(), core::time::Duration::ZERO, "{room}");
            });
        }
    }

    /// A stream that always has something to read and takes no write.
    struct Endless {
        read: Arc<Mutex<usize>>,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let room = buffer.remaining();
            buffer.put_slice(&vec![0; room]);
            let mut read = self.read.lock().unwrap();
            *read = read.checked_add(room).unwrap();
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Endless {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_peer_that_floods_a_write_it_never_reads_is_held_to_the_read_ahead_and_times_out() {
        // A peer that takes nothing and never stops writing: what is held
        // for it stops at the limit, and the write still ends at its own.
        run(async {
            let (_, bob) = confirmed();
            let read = Arc::new(Mutex::new(0));
            let stream = Endless { read: read.clone() };
            let mut link = link_of(stream, bob, Withdrawal::new(), None);
            let started = tokio::time::Instant::now();
            assert_eq!(link.send(&chat()).await, Err(LinkError::TimedOut));
            assert_eq!(started.elapsed(), FRAME_WRITE_TIMEOUT);
            assert_eq!(*read.lock().unwrap(), MAX_READ_AHEAD);
            assert_eq!(link.ahead.bytes.len(), MAX_READ_AHEAD);
            assert!(link.is_over());
        });
    }

    #[test]
    fn the_read_ahead_counts_only_what_no_receive_took_yet() {
        // A write waits, part of what was read is taken, and the next write
        // waits: it finds the whole limit less what is still unread.
        run(async {
            let read = Arc::new(Mutex::new(0));
            let mut stream = Endless { read: read.clone() };
            let mut ahead = ReadAhead::default();
            poll_fn(|cx| {
                ahead.fill(&mut stream, cx);
                Poll::Ready(())
            })
            .await;
            assert_eq!(*read.lock().unwrap(), MAX_READ_AHEAD);
            let mut buffer = [0; READ_CHUNK];
            for _ in 0..3 {
                assert_eq!(ahead.take(&mut buffer), READ_CHUNK);
            }
            poll_fn(|cx| {
                ahead.fill(&mut stream, cx);
                Poll::Ready(())
            })
            .await;
            assert_eq!(*read.lock().unwrap(), MAX_READ_AHEAD + 3 * READ_CHUNK);
            assert_eq!(ahead.bytes.len(), MAX_READ_AHEAD);
        });
    }

    /// A stream that has `input` to read and then fails, once: a socket
    /// may report its error to one read only. It takes a write only at the
    /// second time of asking.
    struct Late {
        input: Vec<u8>,
        asked: bool,
        failed: bool,
    }

    impl AsyncRead for Late {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.input.is_empty() {
                if self.failed {
                    return Poll::Pending;
                }
                self.failed = true;
                return Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
            }
            let n = buffer.remaining().min(self.input.len());
            let taken: Vec<u8> = self.input.drain(..n).collect();
            buffer.put_slice(&taken);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Late {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if !self.asked {
                self.asked = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Ok(bytes.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn what_was_read_while_a_write_waited_is_received_before_the_end_of_the_stream() {
        // The stream failed while the write waited: every message that came
        // before is received first, and then the link ends as it does when
        // a receive sees the end itself. A write that finds room at once
        // reads nothing.
        for asked in [false, true] {
            run(async {
                let (mut alice, bob) = confirmed();
                let mut input = alice.send(&saying("one"), now()).unwrap();
                input.extend(alice.send(&saying("two"), now()).unwrap());
                let stream = Late {
                    input,
                    asked,
                    failed: false,
                };
                let mut link = link_of(stream, bob, Withdrawal::new(), None);
                link.send(&chat()).await.unwrap();
                assert_eq!(link.ahead.bytes.is_empty(), asked);
                assert_eq!(link.ahead.ended, !asked);
                assert_eq!(said(&link.receive().await.unwrap()), "one");
                assert_eq!(said(&link.receive().await.unwrap()), "two");
                assert_eq!(link.receive().await.unwrap_err(), LinkError::Stream);
                assert!(link.is_over());
            });
        }
    }

    /// A stream that has `input` to read and takes no write.
    struct Mute {
        input: Vec<u8>,
    }

    impl AsyncRead for Mute {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.input.is_empty() {
                return Poll::Pending;
            }
            let n = buffer.remaining().min(self.input.len());
            let taken: Vec<u8> = self.input.drain(..n).collect();
            buffer.put_slice(&taken);
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Mute {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn a_message_taken_before_a_receive_was_dropped_is_still_delivered() {
        // A stranger's request was taken from the buffer, and the receive
        // is dropped while it writes the Close the request called for. The
        // request is not lost: the next receive returns it, and the link
        // is over after that.
        run(async {
            let strangers = crate::strangers::Strangers::new(1);
            let (mut alice, bob) = unconfirmed(Holds::Nothing);
            let frame = alice.send(&request(), now()).unwrap();
            let mut link = link_of(
                Mute { input: frame },
                bob,
                Withdrawal::new(),
                strangers.take(),
            );
            {
                let mut receiving = pin!(link.receive());
                let pending =
                    poll_fn(|cx| Poll::Ready(receiving.as_mut().poll(cx).is_pending())).await;
                assert!(pending);
            }
            assert!(!link.is_over());
            let arrived = link.receive().await.unwrap();
            let received = &arrived.received;
            assert_eq!(received.message, request());
            assert!(received.actions.contains(&Action::ConsiderRequest));
            // The link ended before the message came back: the slot is free.
            assert!(!link.holds_unknown_slot());
            assert_eq!(strangers.free(), 1);
            assert!(link.receive().await.is_err());
            assert!(link.is_over());
        });
    }

    #[test]
    fn only_a_credential_that_did_not_answer_is_followed_by_the_next() {
        use monolith_protocol::ProtocolError;
        let unanswered = [
            LinkError::Stream,
            LinkError::TimedOut,
            LinkError::Session(SessionError::Protocol(ProtocolError::IdentityMismatch)),
        ];
        for error in unanswered {
            assert!(tries_next(false, error), "{error:?}");
            // Once message 2 authenticated the responder, the credential
            // answered, whatever ended the dial after it.
            assert!(!tries_next(true, error), "{error:?}");
        }
        let decided = [
            LinkError::Tor(TorError::OnionUnreachable),
            LinkError::Tor(TorError::SocksUnavailable),
            LinkError::NoEndpoint,
            LinkError::Budget,
            LinkError::Evicted,
            LinkError::Storage(CommitError::Failed),
            LinkError::Withdrawn,
            LinkError::Refused(Admission {
                standing: Standing::Blocked,
                change: None,
            }),
            LinkError::Ended(Ended::Conflict),
            LinkError::Behind,
            LinkError::Fetch,
            LinkError::OtherSession,
            LinkError::Session(SessionError::Randomness),
            LinkError::Session(SessionError::LocalCard),
        ];
        for error in decided {
            assert!(!tries_next(false, error), "{error:?}");
            assert!(!tries_next(true, error), "{error:?}");
        }
    }
}
