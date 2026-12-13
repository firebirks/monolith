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

/// A page that passed the checks section 17.1 makes before any signature:
/// 1 to 8 events that decode, consecutive by sequence number, the last
/// below the count. The events are unverified; taking a page (section
/// 17.2) verifies them against what the receiver holds.
#[derive(Clone, Debug)]
pub struct LogPage {
    count: u64,
    events: Vec<KeyEvent>,
}

impl LogPage {
    /// A page of `events` from a log of `count` events, with the checks of
    /// [`LogPage::decode`].
    pub fn new(count: u64, events: Vec<KeyEvent>) -> Result<Self, V1Error> {
        if events.is_empty() || events.len() > MAX_PAGE_EVENTS {
            return Err(V1Error::PageEvents);
        }
        check_order(count, &events)?;
        Ok(Self { count, events })
    }

    /// The page of a log at the sequence number `from` (section 17.1): it
    /// starts at `from`, or at the last event if `from` is past it, and
    /// holds every event from there on, up to 8. `log` is a whole log from
    /// its inception, so that an event's sequence number is its index.
    pub fn of_log(log: &[KeyEvent], from: u64) -> Result<Self, V1Error> {
        let count = u64::try_from(log.len()).map_err(|_| V1Error::PageEvents)?;
        let last = count.checked_sub(1).ok_or(V1Error::PageEvents)?;
        let start = usize::try_from(from.min(last)).map_err(|_| V1Error::PageEvents)?;
        let events: Vec<KeyEvent> = log
            .get(start..)
            .ok_or(V1Error::PageEvents)?
            .iter()
            .take(MAX_PAGE_EVENTS)
            .cloned()
            .collect();
        Self::new(count, events)
    }

    /// Decodes a page. Refused before any signature is checked if its
    /// length is not 10 + 7446 x n, the suite is not 0x01, n is 0 or above
    /// 8, an event does not decode, the events are not consecutive by
    /// sequence number, or the last event's sequence number is not below
    /// the count.
    pub fn decode(bytes: &[u8]) -> Result<Self, V1Error> {
        if bytes.len() > MAX_PAGE_LEN {
            return Err(V1Error::Length);
        }
        let (header, body) = bytes
            .split_first_chunk::<PAGE_HEADER_LEN>()
            .ok_or(V1Error::Length)?;
        let [suite, c0, c1, c2, c3, c4, c5, c6, c7, n] = *header;
        let n = usize::from(n);
        if n == 0 || n > MAX_PAGE_EVENTS {
            return Err(V1Error::PageEvents);
        }
        if Some(body.len()) != EVENT_LEN.checked_mul(n) {
            return Err(V1Error::Length);
        }
        if suite != SUITE {
            return Err(V1Error::Version);
        }
        let count = u64::from_be_bytes([c0, c1, c2, c3, c4, c5, c6, c7]);
        let events = body
            .chunks_exact(EVENT_LEN)
            .map(|chunk| KeyEvent::decode(chunk).map_err(|_| V1Error::Event))
            .collect::<Result<Vec<_>, _>>()?;
        check_order(count, &events)?;
        Ok(Self { count, events })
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

    /// The sequence number of the first event.
    pub fn first_sequence(&self) -> u64 {
        self.events.first().map_or(0, KeyEvent::sequence)
    }
}

/// Consecutive sequence numbers, the last below the count.
fn check_order(count: u64, events: &[KeyEvent]) -> Result<(), V1Error> {
    for pair in events.windows(2) {
        if let [a, b] = pair {
            if a.sequence().checked_add(1) != Some(b.sequence()) {
                return Err(V1Error::PageOrder);
            }
        }
    }
    match events.last() {
        Some(last) if last.sequence() < count => Ok(()),
        _ => Err(V1Error::PageOrder),
    }
}
