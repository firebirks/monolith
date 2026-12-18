//! The sizes, counts and deadlines of Monolith Protocol v1 that are not
//! shared with the rest of the workspace through [`crate::limits`]
//! (`docs/RESOURCE_LIMITS.md`).

use core::time::Duration;

use super::card::CARD_LEN;
use super::page::{MAX_EVENTS_PER_CONNECTION, MAX_PAGE_EVENTS, MAX_PAGE_LEN};
use crate::limits::{
    FIELD_LENGTH_PREFIX_LEN, FRAME_WRITE_TIMEOUT, HANDSHAKE_TIMEOUT, INVITATION_CAPABILITY_LEN,
    MAX_DISPLAY_NAME_LEN, MAX_INTRODUCTION_TEXT_LEN, MAX_MESSAGE_BODY_LEN, MIN_TRANSFER_THROUGHPUT,
    SESSION_CLOSE_GRACE, UNKNOWN_SESSION_TIMEOUT,
};

/// Largest body of a message that is legal before a session is confirmed,
/// the pages of a log aside: a ContactRequest of 806 bytes. A card, the
/// presence byte and the capability, a display name and an introduction.
pub const MAX_UNCONFIRMED_BODY_LEN: usize = CARD_LEN
    + 1
    + INVITATION_CAPABILITY_LEN
    + FIELD_LENGTH_PREFIX_LEN
    + MAX_DISPLAY_NAME_LEN
    + FIELD_LENGTH_PREFIX_LEN
    + MAX_INTRODUCTION_TEXT_LEN;

/// Largest body of any message other than a FileChunk: a LogPage of 8
/// events. A usable set of frame parameters can carry it.
pub const MAX_NON_CHUNK_BODY_LEN: usize = MAX_PAGE_LEN;

/// Events a side takes on one confirmed session, from the pages of
/// EndpointUpdate and the answers to its LogRequests, repeated events
/// included (section 17.4).
pub const MAX_EVENTS_PER_SESSION: usize = 64;

/// LogRequests one side sends on one session (section 8.10).
pub const MAX_LOG_REQUESTS_PER_SESSION: usize = 8;

/// Fetch answers on one stream (section 18.3).
pub const MAX_FETCH_REQUESTS_PER_STREAM: usize = 8;

/// Events of one contact's log that the vault keeps. A local limit of
/// storage, not a limit of the protocol on the length of a log (PQ-13): a
/// longer log is verified and not kept, and the contact opens no session
/// until it can be (`HeldIdentity::mark_not_kept`, P14).
pub const MAX_STORED_EVENTS_PER_CONTACT: u64 = 256;

/// Bytes of the vault that only the user's own changes may use: a rotation
/// of a local identity, a block, the removal of a contact, a mark. What a
/// peer causes, and a new contact, stops this much short of the largest
/// vault, so that a peer never leaves the user unable to act (P14).
pub const VAULT_USER_RESERVE: usize = 4 * 1024 * 1024;

/// Bytes of the logs that the requests in the queue of one local identity
/// keep in memory. A request whose log does not fit is refused as one that
/// finds the queue full (P14).
pub const MAX_QUEUED_REQUEST_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Time the first answer of a fetch may take, from the start of the stream
/// (section 18.5). See [`fetch_timeout`] for the answers after it.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Time that each answer taken adds to a fetch while another one is needed:
/// a full answer and a round trip at `MIN_TRANSFER_THROUGHPUT`.
pub const FETCH_ANSWER_TIMEOUT: Duration = Duration::from_secs(7);

/// Longest time a fetch may take, with the most answers one stream gives.
pub const MAX_FETCH_TIMEOUT: Duration = Duration::from_secs(79);

/// Time that each page of the initiator's log adds to the handshake while
/// another one is due: a full page at `MIN_TRANSFER_THROUGHPUT`. Also what
/// each page it sent adds to the time an initiator waits for the responder
/// to confirm the session, since a page that was written may still be on
/// its way.
pub const LOG_PAGE_TIMEOUT: Duration = Duration::from_secs(6);

/// Longest time a handshake may take, with the most pages an initiator
/// sends.
pub const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(72);

/// Time allowed, from the start of the stream or the end of the last fetch
/// answer, for the next step of a handshake after `pages` pages of the
/// initiator's log, when another one is due.
///
/// Only a page that is complete, valid and the one that was due counts. The
/// time is always measured from that start, and never begins again: a peer
/// that stops sending is dropped within [`LOG_PAGE_TIMEOUT`] of the moment
/// the page before was due at the latest.
pub fn handshake_timeout(pages: usize) -> Duration {
    staged(
        HANDSHAKE_TIMEOUT,
        LOG_PAGE_TIMEOUT,
        pages,
        MAX_HANDSHAKE_TIMEOUT,
    )
}

/// Time allowed, from the start of the stream, for the next answer of a
/// fetch after `answers` answers that needed another one. As with
/// [`handshake_timeout`], only a valid answer counts.
pub fn fetch_timeout(answers: usize) -> Duration {
    staged(
        FETCH_TIMEOUT,
        FETCH_ANSWER_TIMEOUT,
        answers,
        MAX_FETCH_TIMEOUT,
    )
}

/// Longest time an initiator that sent `pages` pages waits in
/// `AuthenticatedUnknown` for the responder.
pub fn confirmation_timeout(pages: usize) -> Duration {
    staged(
        UNKNOWN_SESSION_TIMEOUT,
        LOG_PAGE_TIMEOUT,
        pages,
        UNKNOWN_SESSION_TIMEOUT.saturating_add(MAX_HANDSHAKE_TIMEOUT),
    )
}

fn staged(first: Duration, each: Duration, steps: usize, most: Duration) -> Duration {
    let steps = u32::try_from(steps).unwrap_or(u32::MAX);
    first.saturating_add(each.saturating_mul(steps)).min(most)
}

const _: () = assert!(MAX_UNCONFIRMED_BODY_LEN == 806);
// A contact's log that fills its quota fits many times in the reserve of
// the user, and the queue of requests holds 8 logs of a whole connection.
const _: () = assert!(
    VAULT_USER_RESERVE as u64
        > 2 * MAX_STORED_EVENTS_PER_CONTACT * monolith_identity::v1::EVENT_LEN as u64
);
const _: () = assert!(
    MAX_QUEUED_REQUEST_LOG_BYTES
        >= 8 * MAX_EVENTS_PER_CONNECTION * monolith_identity::v1::EVENT_LEN
);
const _: () = assert!(MAX_NON_CHUNK_BODY_LEN <= MAX_MESSAGE_BODY_LEN);
const _: () = assert!(MAX_EVENTS_PER_SESSION == MAX_LOG_REQUESTS_PER_SESSION * MAX_PAGE_EVENTS);
const _: () = assert!(MAX_EVENTS_PER_CONNECTION == MAX_FETCH_REQUESTS_PER_STREAM * MAX_PAGE_EVENTS);

// The stages end at the maxima: every page or answer but the last adds its
// time once.
const _: () = assert!(
    HANDSHAKE_TIMEOUT.as_secs()
        + LOG_PAGE_TIMEOUT.as_secs() * ((MAX_EVENTS_PER_CONNECTION / MAX_PAGE_EVENTS) as u64 - 1)
        == MAX_HANDSHAKE_TIMEOUT.as_secs()
);
const _: () = assert!(
    FETCH_TIMEOUT.as_secs()
        + FETCH_ANSWER_TIMEOUT.as_secs() * (MAX_FETCH_REQUESTS_PER_STREAM as u64 - 1)
        == MAX_FETCH_TIMEOUT.as_secs()
);
// A stream holds a handshake slot for at most the two together.
const _: () = assert!(MAX_FETCH_TIMEOUT.as_secs() + MAX_HANDSHAKE_TIMEOUT.as_secs() == 151);
// The longest log and the longest fetch pass at the floor, with time left
// for the round trips: 8 frames of 60434 bytes after 14840 bytes of
// messages, and 8 answers of 64693 bytes.
const _: () = assert!(
    MIN_TRANSFER_THROUGHPUT * MAX_HANDSHAKE_TIMEOUT.as_secs() > 5 * (14_840 + 8 * 60_434) / 4
);
const _: () = assert!(MIN_TRANSFER_THROUGHPUT * MAX_FETCH_TIMEOUT.as_secs() > 5 * (8 * 64_693) / 4);
// The two sides count the age of a session from message 4, which arrives
// within the first stage whatever the log: the pages move neither clock, and
// the grace covers what it covered before.
const _: () = assert!(
    SESSION_CLOSE_GRACE.as_secs() >= HANDSHAKE_TIMEOUT.as_secs() + FRAME_WRITE_TIMEOUT.as_secs()
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_deadlines_grow_by_stages_up_to_their_maxima() {
        let seconds = |timeout: fn(usize) -> Duration, steps: &[usize]| -> Vec<u64> {
            steps.iter().map(|n| timeout(*n).as_secs()).collect()
        };
        assert_eq!(
            seconds(handshake_timeout, &[0, 1, 2, 4, 6, 7, 8, 64, usize::MAX]),
            [30, 36, 42, 54, 66, 72, 72, 72, 72]
        );
        assert_eq!(
            seconds(fetch_timeout, &[0, 1, 2, 5, 6, 7, 8, 64, usize::MAX]),
            [30, 37, 44, 65, 72, 79, 79, 79, 79]
        );
        assert_eq!(
            seconds(confirmation_timeout, &[0, 1, 5, 8, usize::MAX]),
            [20, 26, 50, 68, 92]
        );
    }
}
