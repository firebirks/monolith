//! Log pages (`docs/PROTOCOL.md` section 17.1).

use monolith_identity::v1::{EVENT_LEN, KeyEvent, SUITE};

use super::V1Error;
use crate::codec::Writer;

/// Events in one page at most (`MAX_PAGE_EVENTS`).
pub const MAX_PAGE_EVENTS: usize = 8;

/// The suite, the count and n.
pub const PAGE_HEADER_LEN: usize = 1 + 8 + 1;

/// The longest page: 10 + 7446 x 8 = 59578 bytes.
pub const MAX_PAGE_LEN: usize = PAGE_HEADER_LEN + EVENT_LEN * MAX_PAGE_EVENTS;

/// Events an EndpointUpdate carries at most (`MAX_UPDATE_EVENTS`, section
/// 8.8).
pub const MAX_UPDATE_EVENTS: usize = 7;

/// Events a side takes from one connection before its session is confirmed
/// (`MAX_EVENTS_PER_CONNECTION`, section 17.4), and so the events the
/// initiator sends after message 4 at most (section 4.7).
pub const MAX_EVENTS_PER_CONNECTION: usize = 64;

/// Where a page is sent. The place and the count of the sender's log fix the
/// shape of the page, its first sequence number and its number of events,
/// and a page of another shape is a violation (section 17.1).
///
/// The sender builds a page for a place with [`LogPage::of_log`], and the
/// receiver decodes it for the same place with [`LogPage::decode`]: there is
/// no page that nobody checked against its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagePlace {
    /// The page of the sender's log at the sequence number asked for: a
    /// fetch answer (section 18.2), a LogPage that answers a LogRequest
    /// (section 8.10), and each page of section 4.8, where the number is
    /// the one after the last event the initiator has shown or got. It
    /// starts at that number, or at the last event if the number is past it,
    /// and holds every event from there on, up to 8.
    At(u64),
    /// The first page of the initiator after message 4 (section 4.7): at
    /// `max(0, count - 64)`.
    InitiatorFirst,
    /// A later page of the initiator after message 4: it goes on at `from`,
    /// a multiple of 8 events after the first page, with the count of the
    /// first page. [`LogPage::next_of_initiator`] gives this place.
    InitiatorNext {
        /// The sequence number after the last event of the page before.
        from: u64,
        /// The count of the page before.
        count: u64,
    },
    /// The page of an EndpointUpdate (section 8.8): the last
    /// `min(7, count)` events.
    Update,
}

impl PagePlace {
    /// The first sequence number and the number of events of the page that
    /// belongs here, for a sender's log of `count` events; `None` if no page
    /// of such a log does.
    fn shape(self, count: u64) -> Option<(u64, u64)> {
        let last = count.checked_sub(1)?;
        let initiator_first = count.saturating_sub(MAX_EVENTS_PER_CONNECTION as u64);
        let first = match self {
            Self::At(from) => from.min(last),
            Self::InitiatorFirst => initiator_first,
            Self::InitiatorNext { from, count: same } => {
                // The count does not move, no page follows the last event,
                // and the pages are 8 events apart: at most 8 of them.
                let after = from.checked_sub(initiator_first)?;
                let in_step = after != 0 && after.is_multiple_of(MAX_PAGE_EVENTS as u64);
                if same != count || from > last || !in_step {
                    return None;
                }
                from
            }
            Self::Update => count.saturating_sub(MAX_UPDATE_EVENTS as u64),
        };
        let n = count.checked_sub(first)?.min(MAX_PAGE_EVENTS as u64);
        Some((first, n))
    }
}

/// A page that passed the checks section 17.1 makes before any signature:
/// 1 to 8 events that decode, consecutive by sequence number, the last
/// below the count, in the shape of the place it was sent. The events are
/// unverified; taking a page (section 17.2) verifies them against what the
/// receiver holds.
#[derive(Clone, Debug)]
pub struct LogPage {
    count: u64,
    events: Vec<KeyEvent>,
}

/// Equal if the count is the same and the events have the same digests.
impl PartialEq for LogPage {
    fn eq(&self, other: &Self) -> bool {
        self.count == other.count
            && self.events.len() == other.events.len()
            && self
                .events
                .iter()
                .zip(&other.events)
                .all(|(a, b)| a.digest() == b.digest())
    }
}

impl Eq for LogPage {}

impl LogPage {
    /// The page of a log for a place. `log` is a whole log from its
    /// inception, so that an event's sequence number is its index.
    pub fn of_log(log: &[KeyEvent], place: PagePlace) -> Result<Self, V1Error> {
        let count = u64::try_from(log.len()).map_err(|_| V1Error::PageEvents)?;
        let (first, n) = place.shape(count).ok_or(V1Error::PageShape)?;
        let first = usize::try_from(first).map_err(|_| V1Error::PageEvents)?;
        let n = usize::try_from(n).map_err(|_| V1Error::PageEvents)?;
        let events: Vec<KeyEvent> = log.iter().skip(first).take(n).cloned().collect();
        Self::checked(count, events, place)
    }

    /// Decodes a page received at a place. Refused before any signature is
    /// checked if its length is not 10 + 7446 x n, the suite is not 0x01, n
    /// is 0 or above 8, an event does not decode, the events are not
    /// consecutive by sequence number, the last event's sequence number is
    /// not below the count, or the page has not the shape of `place`.
    pub fn decode(bytes: &[u8], place: PagePlace) -> Result<Self, V1Error> {
        if bytes.len() > MAX_PAGE_LEN {
            return Err(V1Error::Length);
        }
        let (header, body) = bytes
            .split_first_chunk::<PAGE_HEADER_LEN>()
            .ok_or(V1Error::Length)?;
        let [suite, c0, c1, c2, c3, c4, c5, c6, c7, n] = *header;
        if suite != SUITE {
            return Err(V1Error::Version);
        }
        let n = usize::from(n);
        if n == 0 || n > MAX_PAGE_EVENTS {
            return Err(V1Error::PageEvents);
        }
        if Some(body.len()) != EVENT_LEN.checked_mul(n) {
            return Err(V1Error::Length);
        }
        let count = u64::from_be_bytes([c0, c1, c2, c3, c4, c5, c6, c7]);
        let events = body
            .chunks_exact(EVENT_LEN)
            .map(|chunk| KeyEvent::decode(chunk).map_err(|_| V1Error::Event))
            .collect::<Result<Vec<_>, _>>()?;
        Self::checked(count, events, place)
    }

    /// The only constructor: 1 to 8 events, consecutive, the last below the
    /// count, in the shape of the place.
    fn checked(count: u64, events: Vec<KeyEvent>, place: PagePlace) -> Result<Self, V1Error> {
        let last = events.last().ok_or(V1Error::PageEvents)?;
        if events.len() > MAX_PAGE_EVENTS {
            return Err(V1Error::PageEvents);
        }
        let consecutive = events
            .iter()
            .zip(events.iter().skip(1))
            .all(|(a, b)| a.sequence().checked_add(1) == Some(b.sequence()));
        if !consecutive || last.sequence() >= count {
            return Err(V1Error::PageOrder);
        }
        let page = Self { count, events };
        if page.is_at(place) {
            Ok(page)
        } else {
            Err(V1Error::PageShape)
        }
    }

    /// The place of the page the initiator sends after this one (section
    /// 4.7): the next 8 events, with the same count. `None` after the page
    /// that holds the last event, which ends the initiator's pages. From
    /// [`PagePlace::InitiatorFirst`] on, that is at most 8 pages and 64
    /// events, with no overlap.
    pub fn next_of_initiator(&self) -> Option<PagePlace> {
        let from = self.events.last()?.sequence().checked_add(1)?;
        (from < self.count).then_some(PagePlace::InitiatorNext {
            from,
            count: self.count,
        })
    }

    /// The encoding: the suite, the count, n and the events.
    pub fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::with_capacity(
            PAGE_HEADER_LEN.saturating_add(EVENT_LEN.saturating_mul(self.events.len())),
        );
        writer.u8(SUITE);
        writer.u64(self.count);
        // At most 8 events, by construction.
        writer.u8(u8::try_from(self.events.len()).unwrap_or(u8::MAX));
        for event in &self.events {
            writer.raw(&event.encode());
        }
        writer.into_bytes()
    }

    /// The number of events of the sender's log.
    pub const fn count(&self) -> u64 {
        self.count
    }

    /// The events, 1 to 8, consecutive.
    pub fn events(&self) -> &[KeyEvent] {
        &self.events
    }

    /// Returns true if the page has the shape of `place`.
    pub fn is_at(&self, place: PagePlace) -> bool {
        let events = u64::try_from(self.events.len()).ok();
        events.is_some_and(|n| place.shape(self.count) == Some((self.first_sequence(), n)))
    }

    /// The sequence number of the first event.
    pub fn first_sequence(&self) -> u64 {
        self.events.first().map_or(0, KeyEvent::sequence)
    }
}
