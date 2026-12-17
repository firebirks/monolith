//! The sizes and counts of Monolith Protocol v1 that differ from the
//! classical ones of [`crate::limits`] or have no counterpart there
//! (`docs/RESOURCE_LIMITS.md`).

use core::time::Duration;

use super::card::CARD_LEN;
use super::page::{MAX_EVENTS_PER_CONNECTION, MAX_PAGE_EVENTS, MAX_PAGE_LEN};
use crate::limits::{
    FIELD_LENGTH_PREFIX_LEN, INVITATION_CAPABILITY_LEN, MAX_DISPLAY_NAME_LEN,
    MAX_INTRODUCTION_TEXT_LEN, MAX_MESSAGE_BODY_LEN,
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

/// Time a fetch may take, from the start of the stream (section 18.5).
/// Provisional, as the value for a log of many pages is open (section 21,
/// P13).
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

const _: () = assert!(MAX_UNCONFIRMED_BODY_LEN == 806);
const _: () = assert!(MAX_NON_CHUNK_BODY_LEN <= MAX_MESSAGE_BODY_LEN);
const _: () = assert!(MAX_EVENTS_PER_SESSION == MAX_LOG_REQUESTS_PER_SESSION * MAX_PAGE_EVENTS);
const _: () = assert!(MAX_EVENTS_PER_CONNECTION == MAX_FETCH_REQUESTS_PER_STREAM * MAX_PAGE_EVENTS);
