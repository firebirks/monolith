//! The log a side holds of an identity, and what the events of a page do to
//! it (`docs/PROTOCOL.md` sections 16.3 and 17.2).

use core::fmt;
use std::sync::Arc;

use super::event::{KeyEvent, KeyState, LogError};
use super::identity::Identity;

/// How far back a side asks when the first event of a page belongs to a
/// history that left the held one earlier (section 17.2, rule 4): the page
/// then asked for, of 8 events, ends at the event that differed.
pub const ASK_BACK: u64 = 7;

/// A valid key event log of one identity, from its inception to a head.
///
/// Every event in it was verified in the chain from the inception: the
/// constructor verifies them all, and [`KeyLog::offer`] gives a longer log
/// only for events that follow. There is no way to make one from a state
/// or a digest taken on trust (S81). A log that is stored is made again
/// from its events with [`KeyLog::new`].
///
/// It is never empty. A copy shares the events with the original, so that a
/// side can follow a log while another connection uses it.
#[derive(Clone)]
pub struct KeyLog(Arc<Verified>);

/// What a log that verified holds.
struct Verified {
    /// The state at the head.
    state: KeyState,
    events: Vec<KeyEvent>,
    /// The digest of each event.
    digests: Vec<[u8; 32]>,
}

/// What the events of a page are to a log held (section 17.2). Nothing of a
/// page is taken by making one of these: the log held does not change, and
/// the side stores what the value says before it uses it.
#[derive(Clone, Debug)]
pub enum Offer {
    /// Every event is held. The log stays as it is.
    Held,
    /// Every event is valid, and some are new: the log with them.
    Longer(KeyLog),
    /// Events are missing before the page can be judged: the side asks for
    /// the page at this sequence number, or, where it cannot ask, does not
    /// take the page.
    Ask(u64),
    /// An event that a held one contradicts: the identity signed two
    /// histories.
    SecondHistory(SecondHistory),
}

/// The evidence that an identity signed two histories: an event that
/// follows an event of the held log, is valid there, and is not the one the
/// log holds at its place (section 17.2, rule 4). With the held event it is
/// what the user is shown.
///
/// Only [`KeyLog`] makes one, after checking it against the log held.
#[derive(Clone)]
pub struct SecondHistory(Arc<KeyEvent>);

impl SecondHistory {
    /// The event that the held one at [`KeyEvent::sequence`] contradicts.
    pub fn event(&self) -> &KeyEvent {
        &self.0
    }
}

/// Two logs are equal if their heads are the same event: its digest covers
/// every event before it.
impl PartialEq for KeyLog {
    fn eq(&self, other: &Self) -> bool {
        self.head().head() == other.head().head()
    }
}

impl Eq for KeyLog {}

/// Equal if the events have the same digest.
impl PartialEq for SecondHistory {
    fn eq(&self, other: &Self) -> bool {
        self.0.digest() == other.0.digest()
    }
}

impl Eq for SecondHistory {}

impl KeyLog {
    /// Verifies a whole log of `identity` from its inception (section
    /// 16.2). The inception's digest is the identity, or the log is
    /// another's ([`LogError::OtherIdentity`]).
    pub fn new(identity: &Identity, events: Vec<KeyEvent>) -> Result<Self, LogError> {
        let (first, rest) = events.split_first().ok_or(LogError::Empty)?;
        if first.digest() != *identity.as_bytes() {
            return Err(LogError::OtherIdentity);
        }
        let mut state = KeyState::incept(first)?;
        let mut digests = Vec::with_capacity(events.len());
        digests.push(*state.head());
        for event in rest {
            state = state.apply(event)?;
            digests.push(*state.head());
        }
        Ok(Self(Arc::new(Verified {
            state,
            events,
            digests,
        })))
    }

    /// The log of a new identity: its inception and nothing else. The
    /// identity is the inception's digest.
    pub fn of_inception(inception: KeyEvent) -> Result<Self, LogError> {
        Self::new(&Identity::from_bytes(inception.digest()), vec![inception])
    }

    /// The identity.
    pub fn identity(&self) -> Identity {
        self.0.state.identity()
    }

    /// The state at the head.
    pub fn head(&self) -> &KeyState {
        &self.0.state
    }

    /// The events, inception first: an event's sequence number is its
    /// index.
    pub fn events(&self) -> &[KeyEvent] {
        &self.0.events
    }

    /// The number of events.
    pub fn count(&self) -> u64 {
        u64::try_from(self.0.events.len()).unwrap_or(u64::MAX)
    }

    /// The sequence number of the event with this digest: where a card or a
    /// credential that names it as its key state stands in the log.
    pub fn position(&self, key_state: &[u8; 32]) -> Option<u64> {
        let index = self
            .0
            .digests
            .iter()
            .position(|digest| digest == key_state)?;
        u64::try_from(index).ok()
    }

    /// The state after the event at `sequence`, the head's or an earlier
    /// one: what a credential under that event verifies with.
    pub fn state_at(&self, sequence: u64) -> Option<KeyState> {
        if sequence == self.0.state.sequence() {
            return Some(self.0.state.clone());
        }
        let (event, digest) = self.held(sequence)?;
        Some(KeyState::of_held(
            self.0.state.identity(),
            sequence,
            *digest,
            event,
        ))
    }

    fn held(&self, sequence: u64) -> Option<(&KeyEvent, &[u8; 32])> {
        let index = usize::try_from(sequence).ok()?;
        Some((self.0.events.get(index)?, self.0.digests.get(index)?))
    }

    /// The log with one more event, which must follow the head: how a
    /// device adds an event it signed itself.
    pub fn followed_by(&self, event: KeyEvent) -> Result<Self, LogError> {
        let state = self.0.state.apply(&event)?;
        Ok(self.with(state, vec![event]))
    }

    /// The log with the events that lead from its head to `state`, which
    /// the caller has verified.
    fn with(&self, state: KeyState, added: Vec<KeyEvent>) -> Self {
        let mut digests = self.0.digests.clone();
        digests.extend(added.iter().map(KeyEvent::digest));
        let mut events = self.0.events.clone();
        events.extend(added);
        Self(Arc::new(Verified {
            state,
            events,
            digests,
        }))
    }

    /// Judges the events of one page, consecutive by sequence number, by
    /// rules 2 to 6 of section 17.2, in order. The first event that makes
    /// the page invalid, makes the side ask, or is a second history ends
    /// the check. Rule 1, that nothing is taken of a record in conflict,
    /// is for the caller, which holds the mark.
    ///
    /// Every event is verified, held or not, until the check ends: a held
    /// event is recognized by its digest, which covers no signature (S74),
    /// and its signature is checked as well. An error is an invalid page,
    /// which ends the connection; the log held is the same after it.
    pub fn offer(&self, events: &[KeyEvent]) -> Result<Offer, LogError> {
        let first = events.first().ok_or(LogError::Empty)?;
        let consecutive = events
            .iter()
            .zip(events.iter().skip(1))
            .all(|(a, b)| a.sequence().checked_add(1) == Some(b.sequence()));
        if !consecutive {
            return Err(LogError::Chain);
        }
        let head = self.0.state.sequence();
        // Rule 2.
        if first.sequence().saturating_sub(1) > head {
            return Ok(Offer::Ask(head));
        }
        let mut state = self.0.state.clone();
        let mut added = Vec::new();
        for (index, event) in events.iter().enumerate() {
            let starts_the_page = index == 0;
            if let Some((_, digest)) = self.held(event.sequence()) {
                if event.digest() != *digest {
                    return self.contradiction(event, starts_the_page);
                }
                // Rule 3.
                event.verify_signature()?;
                continue;
            }
            // Rule 5.
            match state.apply(event) {
                Ok(next) => {
                    state = next;
                    added.push(event.clone());
                }
                Err(_) if starts_the_page && event.previous() != self.0.state.head() => {
                    return Ok(Offer::Ask(head));
                }
                Err(error) => return Err(error),
            }
        }
        // Rule 6.
        Ok(if added.is_empty() {
            Offer::Held
        } else {
            Offer::Longer(self.with(state, added))
        })
    }

    /// Rule 4: an event at a held sequence number with another digest.
    fn contradiction(&self, event: &KeyEvent, starts_the_page: bool) -> Result<Offer, LogError> {
        let sequence = event.sequence();
        // Another inception is another identity.
        let before = sequence.checked_sub(1).ok_or(LogError::OtherIdentity)?;
        let (_, digest) = self.held(before).ok_or(LogError::Chain)?;
        if event.previous() != digest {
            return if starts_the_page {
                Ok(Offer::Ask(sequence.saturating_sub(ASK_BACK)))
            } else {
                Err(LogError::Chain)
            };
        }
        self.second_history(event.clone()).map(Offer::SecondHistory)
    }

    /// Checks that `event` is the evidence of a second history beside this
    /// log: at a held sequence number it is not the held event, and it
    /// leaves the held event before it as section 16.2, rule 2, says. Also
    /// how stored evidence is checked again when it is read.
    pub fn second_history(&self, event: KeyEvent) -> Result<SecondHistory, LogError> {
        let sequence = event.sequence();
        let (_, held) = self.held(sequence).ok_or(LogError::Chain)?;
        if event.digest() == *held {
            return Err(LogError::Chain);
        }
        let before = sequence.checked_sub(1).ok_or(LogError::OtherIdentity)?;
        let state = self.state_at(before).ok_or(LogError::Chain)?;
        state.apply(&event)?;
        Ok(SecondHistory(Arc::new(event)))
    }

    /// Compares with another log of the same identity that was verified on
    /// its own, such as the one a connection followed while this one may
    /// have grown: [`Offer::Held`] if it goes no further than this one,
    /// [`Offer::Longer`] if it goes on from this one's head, and
    /// [`Offer::SecondHistory`] with the first event that differs if the
    /// two parted. Never [`Offer::Ask`]: both start at the inception.
    pub fn join(&self, other: &Self) -> Result<Offer, LogError> {
        if self.identity() != other.identity() {
            return Err(LogError::OtherIdentity);
        }
        let parted = self
            .0
            .digests
            .iter()
            .zip(other.0.digests.iter())
            .position(|(held, offered)| held != offered);
        if let Some(event) = parted.and_then(|index| other.0.events.get(index)) {
            return self.second_history(event.clone()).map(Offer::SecondHistory);
        }
        Ok(if other.count() > self.count() {
            Offer::Longer(other.clone())
        } else {
            Offer::Held
        })
    }
}

impl fmt::Debug for KeyLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyLog")
            .field("events", &self.0.events.len())
            .field("abandoned", &self.0.state.is_abandoned())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for SecondHistory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecondHistory")
            .field("sequence", &self.0.sequence())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{CompositeSecretKey, RecoveryKit};
    use super::*;

    fn keys(byte: u8) -> CompositeSecretKey {
        CompositeSecretKey::from_seed(&[byte; 64]).unwrap()
    }

    fn kit(byte: u8) -> RecoveryKit {
        RecoveryKit::from_secret(&[byte; 32]).unwrap()
    }

    /// The seed byte of the authority keys of the state at `n` of the
    /// history `branch`, and of the kit it commits to.
    fn seeds(branch: u8, n: u8) -> (u8, u8) {
        (branch + 2 * n, branch + 2 * n + 1)
    }

    /// The events of a history that has `shared` events in common with the
    /// history 1 and goes on to `count` events with keys of `branch`.
    fn history(branch: u8, shared: u8, count: u8) -> Vec<KeyEvent> {
        let seeds_at = |n: u8| seeds(if n < shared { 1 } else { branch }, n);
        let (authority, next) = seeds_at(0);
        let mut events =
            vec![KeyEvent::inception_deterministic(&keys(authority), &kit(next)).unwrap()];
        let mut state = KeyState::incept(&events[0]).unwrap();
        for n in 1..count {
            let (_, used) = seeds_at(n - 1);
            let (authority, next) = seeds_at(n);
            let event = KeyEvent::rotation_deterministic(
                &state,
                &kit(used),
                Some((keys(authority).public_key(), &kit(next))),
            )
            .unwrap();
            state = state.apply(&event).unwrap();
            events.push(event);
        }
        events
    }

    fn log(events: &[KeyEvent]) -> KeyLog {
        KeyLog::new(&Identity::from_bytes(events[0].digest()), events.to_vec()).unwrap()
    }

    /// An event with its signature replaced by that of another message.
    fn unsigned(event: &KeyEvent) -> KeyEvent {
        let mut bytes = event.encode();
        *bytes.last_mut().unwrap() ^= 1;
        KeyEvent::decode(&bytes).unwrap()
    }

    #[test]
    fn an_event_alone_shows_its_identity_and_its_signature() {
        let (ours, theirs) = (history(1, 0, 2), history(51, 0, 2));
        let identity = log(&ours).identity();
        for event in &ours {
            assert_eq!(event.verify_alone(&identity), Ok(()));
            assert_eq!(
                unsigned(event).verify_alone(&identity).err(),
                // Another signature is another inception.
                Some(if event.sequence() == 0 {
                    LogError::OtherIdentity
                } else {
                    LogError::Signature
                })
            );
        }
        for event in &theirs {
            assert_eq!(event.verify_alone(&identity), Err(LogError::OtherIdentity));
        }
        // The other history of one identity passes: this is not the chain.
        let forked = history(101, 1, 2);
        assert_eq!(forked[1].verify_alone(&identity), Ok(()));
        assert_ne!(forked[1].digest(), ours[1].digest());
    }

    fn longer(offer: Result<Offer, LogError>) -> KeyLog {
        match offer {
            Ok(Offer::Longer(log)) => log,
            other => panic!("{other:?}"),
        }
    }

    fn asks(offer: Result<Offer, LogError>) -> u64 {
        match offer {
            Ok(Offer::Ask(from)) => from,
            other => panic!("{other:?}"),
        }
    }

    fn parted(offer: Result<Offer, LogError>) -> KeyEvent {
        match offer {
            Ok(Offer::SecondHistory(evidence)) => evidence.event().clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_log_is_verified_whole_and_belongs_to_the_identity_expected() {
        let events = history(1, 0, 4);
        let held = log(&events);
        assert_eq!(held.count(), 4);
        assert_eq!(held.head().sequence(), 3);
        assert_eq!(held.identity().as_bytes(), &events[0].digest());
        assert_eq!(KeyLog::of_inception(events[0].clone()).unwrap().count(), 1);

        let identity = held.identity();
        assert_eq!(
            KeyLog::new(&identity, Vec::new()).err(),
            Some(LogError::Empty)
        );
        let other = history(101, 0, 2);
        assert_eq!(
            KeyLog::new(&identity, other).err(),
            Some(LogError::OtherIdentity)
        );
        // A log that starts after its inception, one with a gap, and one
        // whose last event is not signed.
        assert_eq!(
            KeyLog::new(&identity, events[1..].to_vec()).err(),
            Some(LogError::OtherIdentity)
        );
        let gap = vec![events[0].clone(), events[2].clone()];
        assert_eq!(KeyLog::new(&identity, gap).err(), Some(LogError::Chain));
        let mut spoiled = events;
        spoiled[3] = unsigned(&spoiled[3]);
        assert_eq!(
            KeyLog::new(&identity, spoiled).err(),
            Some(LogError::Signature)
        );
    }

    #[test]
    fn the_state_at_a_held_event_is_the_one_the_log_passed_through() {
        let events = history(1, 0, 4);
        let held = log(&events);
        let mut state = KeyState::incept(&events[0]).unwrap();
        for (n, event) in events.iter().enumerate() {
            if n > 0 {
                state = state.apply(event).unwrap();
            }
            let n = n as u64;
            assert_eq!(held.state_at(n).unwrap().to_bytes(), state.to_bytes());
            assert_eq!(held.position(state.head()), Some(n));
        }
        assert!(held.state_at(4).is_none());
        assert_eq!(held.position(&[0; 32]), None);
        // An abandoned head is a state like the others.
        let ended = KeyEvent::rotation_deterministic(held.head(), &kit(seeds(1, 3).1), None);
        let ended = held.followed_by(ended.unwrap()).unwrap();
        assert!(ended.head().is_abandoned());
        assert!(ended.state_at(4).unwrap().is_abandoned());
        assert!(!ended.state_at(3).unwrap().is_abandoned());
        // Nothing follows it, and an event out of place is not added.
        assert_eq!(
            ended.followed_by(events[1].clone()).err(),
            Some(LogError::Abandoned)
        );
        assert_eq!(
            held.followed_by(events[1].clone()).err(),
            Some(LogError::Chain)
        );
    }

    #[test]
    fn a_page_that_goes_on_is_taken_whole() {
        let events = history(1, 0, 6);
        let held = log(&events[..3]);
        for from in 0..=3 {
            let taken = longer(held.offer(&events[from..]));
            assert_eq!(taken.count(), 6, "{from}");
            assert_eq!(taken.head().head(), &events[5].digest(), "{from}");
            assert_eq!(taken.events().len(), 6);
        }
        // Whole or not at all: the last event is not signed, or the page
        // joins two events that do not follow each other.
        let mut spoiled = events.clone();
        spoiled[5] = unsigned(&spoiled[5]);
        assert_eq!(held.offer(&spoiled).err(), Some(LogError::Signature));
        assert_eq!(held.count(), 3);
        let mixed = [events[3].clone(), history(101, 0, 6)[4].clone()];
        assert_eq!(held.offer(&mixed).err(), Some(LogError::Chain));
        let jump = [events[3].clone(), events[5].clone()];
        assert_eq!(held.offer(&jump).err(), Some(LogError::Chain));
        assert_eq!(held.offer(&[]).err(), Some(LogError::Empty));
    }

    #[test]
    fn a_page_of_held_events_changes_nothing_and_is_verified_all_the_same() {
        let events = history(1, 0, 4);
        let held = log(&events);
        for page in [&events[..], &events[..2], &events[3..]] {
            assert!(matches!(held.offer(page), Ok(Offer::Held)));
        }
        // The digest of a held event does not depend on its signature: a
        // spoiled one is caught by the verification, at the inception and
        // after it.
        for n in 0..4 {
            let mut page = events.clone();
            page[n] = unsigned(&page[n]);
            assert_eq!(page[n].digest(), events[n].digest());
            assert_eq!(held.offer(&page).err(), Some(LogError::Signature), "{n}");
        }
    }

    #[test]
    fn missing_events_are_asked_for() {
        let events = history(1, 0, 6);
        let held = log(&events[..3]);
        // The page starts after the head plus one.
        assert_eq!(asks(held.offer(&events[4..])), 2);
        // The first event is at the head plus one and names another head.
        let other = history(101, 2, 5);
        assert_eq!(asks(held.offer(&other[3..])), 2);
        // Later in the page the same event makes it invalid.
        let page = [events[2].clone(), other[3].clone()];
        assert_eq!(held.offer(&page).err(), Some(LogError::Chain));
        // An event that names the head and fails is invalid, not asked for.
        assert_eq!(
            held.offer(&[unsigned(&events[3])]).err(),
            Some(LogError::Signature)
        );
    }

    #[test]
    fn a_second_history_is_found_at_any_depth() {
        let events = history(1, 0, 12);
        let held = log(&events);
        let other = history(101, 2, 12);
        // The page that holds the parting event proves it, whatever comes
        // after it in the page.
        for from in [0, 1, 2] {
            let evidence = parted(held.offer(&other[from..from + 8]));
            assert_eq!(evidence.sequence(), 2);
            assert_eq!(evidence.digest(), other[2].digest());
        }
        // A page past it makes the side ask further back, at most to 0.
        assert_eq!(asks(held.offer(&other[11..])), 4);
        assert_eq!(asks(held.offer(&other[4..])), 0);
        assert_eq!(asks(held.offer(&other[3..4])), 0);
        // Past the parting event but not first in the page: no chain.
        let page = [events[3].clone(), other[4].clone()];
        assert_eq!(held.offer(&page).err(), Some(LogError::Chain));
        // The parting event with a signature that does not verify proves
        // nothing.
        let page = [other[1].clone(), unsigned(&other[2])];
        assert_eq!(held.offer(&page).err(), Some(LogError::Signature));
        // Nor does an event that reveals another kit than the held event
        // before it committed to, though it names that event.
        let mut bytes = other[3].encode();
        bytes[33..41].copy_from_slice(&2_u64.to_be_bytes());
        bytes[41..73].copy_from_slice(&events[1].digest());
        let forged = KeyEvent::decode(&bytes).unwrap();
        assert_eq!(held.offer(&[forged]).err(), Some(LogError::RotationKeys));
        // A second inception is another identity.
        let foreign = history(101, 0, 1);
        assert_eq!(held.offer(&foreign).err(), Some(LogError::OtherIdentity));
        assert_eq!(held.count(), 12);
    }

    #[test]
    fn an_abandonment_beside_a_held_rotation_is_a_second_history() {
        let events = history(1, 0, 3);
        let held = log(&events);
        let before = held.state_at(1).unwrap();
        let ended = KeyEvent::rotation_deterministic(&before, &kit(seeds(1, 1).1), None).unwrap();
        assert_eq!(
            parted(held.offer(std::slice::from_ref(&ended))).sequence(),
            2
        );
        // And the other way round: the log that ended keeps its end.
        let ended = log(&[events[0].clone(), events[1].clone(), ended]);
        assert_eq!(parted(ended.offer(&events)).digest(), events[2].digest());
        // An event after the end: past the head, and not of this history.
        let later = history(1, 0, 4);
        assert_eq!(asks(ended.offer(&later[3..])), 2);
    }

    #[test]
    fn evidence_is_checked_against_the_log_it_stands_beside() {
        let events = history(1, 0, 4);
        let other = history(101, 2, 4);
        let held = log(&events);
        assert!(held.second_history(other[2].clone()).is_ok());
        let refused = |event: &KeyEvent| held.second_history(event.clone()).err();
        assert_eq!(refused(&events[2]), Some(LogError::Chain));
        assert_eq!(refused(&other[3]), Some(LogError::Chain));
        assert_eq!(refused(&history(1, 0, 5)[4]), Some(LogError::Chain));
        assert_eq!(refused(&unsigned(&other[2])), Some(LogError::Signature));
        assert_eq!(
            refused(&history(101, 0, 1)[0]),
            Some(LogError::OtherIdentity)
        );
    }

    #[test]
    fn two_logs_followed_apart_are_joined() {
        let events = history(1, 0, 5);
        let held = log(&events[..3]);
        assert!(matches!(held.join(&held), Ok(Offer::Held)));
        assert!(matches!(held.join(&log(&events[..1])), Ok(Offer::Held)));
        assert_eq!(longer(held.join(&log(&events))).count(), 5);
        let other = history(101, 2, 5);
        for count in [3, 5] {
            assert_eq!(
                parted(held.join(&log(&other[..count]))).digest(),
                other[2].digest()
            );
        }
        // What the two share, the shorter one does not contradict.
        assert!(matches!(held.join(&log(&other[..2])), Ok(Offer::Held)));
        assert_eq!(
            held.join(&log(&history(101, 0, 2))).err(),
            Some(LogError::OtherIdentity)
        );
    }

    #[test]
    fn debug_output_shows_the_length_alone() {
        let events = history(1, 0, 3);
        let held = log(&events);
        assert_eq!(
            format!("{held:?}"),
            "KeyLog { events: 3, abandoned: false, .. }"
        );
        let evidence = held.second_history(history(101, 2, 3)[2].clone()).unwrap();
        assert_eq!(format!("{evidence:?}"), "SecondHistory { sequence: 2, .. }");
    }
}
