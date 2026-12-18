//! Following the log of an identity over one connection
//! (`docs/PROTOCOL.md` sections 4.7, 4.8, 17.2 and 18.4).
//!
//! Three paths bring the pages of a log before a session is confirmed, and
//! each has its own rules for what a side does with a page it cannot take:
//!
//! - an initiator sends its log after message 4, and the responder reads
//!   every page of it whatever it holds ([`InitiatorLog`]);
//! - a contact gives a restored initiator the events it is missing
//!   ([`MissingEvents`]);
//! - an initiator fetches the log of the identity it dials, and asks for
//!   the pages itself ([`FetchedLog`]).
//!
//! The values here are the side's working copy. They change nothing the
//! side holds: what a page proved is returned, and the caller records it.

use monolith_identity::v1::{Identity, KeyLog, KeyState, Offer, SecondHistory};

use super::V1Error;
use super::limits::MAX_FETCH_REQUESTS_PER_STREAM;
use super::page::{LogPage, MAX_EVENTS_PER_CONNECTION, PagePlace};

/// What the local side holds of an identity at the moment a connection
/// begins to bring its log: a copy, which stays what it was while the
/// record moves on. [`super::PeerRecord::view`] makes one.
#[derive(Clone, Debug, Default)]
pub struct RecordView {
    /// The identity is held, as a contact or as requested.
    held: bool,
    log: Option<KeyLog>,
    in_conflict: bool,
}

impl RecordView {
    /// Of an identity that is not held.
    pub const fn stranger() -> Self {
        Self {
            held: false,
            log: None,
            in_conflict: false,
        }
    }

    /// Of an identity that is held, with its log, if any of it has been
    /// verified.
    pub(super) const fn of_held(log: Option<KeyLog>, in_conflict: bool) -> Self {
        Self {
            held: true,
            log,
            in_conflict,
        }
    }
}

/// What a page proved about an identity the local side holds. It is kept
/// whoever brought it, before the peer is authenticated and whatever becomes
/// of the connection (sections 4.7, 16.3 and 16.4): the caller records it
/// durably as soon as it is found, and withdraws the sessions of the
/// identity.
#[derive(Clone, Debug)]
pub enum Finding {
    /// The identity signed two histories
    /// ([`super::HeldIdentity::mark_conflict`]).
    Conflict(SecondHistory),
    /// Its log ends in its abandonment
    /// ([`super::HeldIdentity::take_log`]).
    Abandoned(KeyLog),
}

/// What the pages of an initiator say about the credential of its message
/// 3, once the last one was read (sections 4.7, 4.8 and 11.6).
///
/// It is decided by the key state the credential names alone. Its signature
/// is verified by the step that uses the state named here, in the session
/// crate.
#[derive(Debug)]
pub enum Verdict {
    /// The responder holds the initiator's whole log, and the credential
    /// names its head.
    Head(KeyLog),
    /// Every page agreed with the log held, which goes on after the
    /// initiator's last event, and the credential names an event that the
    /// initiator showed: it is behind its own log.
    Behind(MissingEvents),
    /// Anything else. The connection ends, and nothing is kept.
    Refused,
}

/// The log an initiator sends after message 4, as the responder reads it
/// (section 4.7).
///
/// The responder takes each page from what it holds of the identity, or
/// from nothing. It never asks for a page: one that would make it ask is
/// not taken, and the next is offered as any page. Every event is verified
/// either way, and every page is read to the last, so what the responder
/// holds does not change what it reads.
#[derive(Debug)]
pub struct InitiatorLog {
    identity: Identity,
    held: bool,
    /// The log as far as it is verified; `None` before a first page of an
    /// identity whose log is not held.
    log: Option<KeyLog>,
    /// Nothing is taken: the record is in conflict, from before or by a
    /// page.
    closed: bool,
    /// Every page so far was taken.
    agreed: bool,
    /// The count every page carries.
    count: u64,
    due: Option<PagePlace>,
    finding: Option<Finding>,
}

impl InitiatorLog {
    /// Waits for the first page of the log of `identity`, the identity that
    /// message 3 claims, with what the local side holds of it.
    pub fn new(identity: Identity, view: RecordView) -> Self {
        Self {
            identity,
            held: view.held,
            log: view.log,
            closed: view.in_conflict,
            agreed: true,
            count: 0,
            due: Some(PagePlace::InitiatorFirst),
            finding: None,
        }
    }

    /// The place of the next page; `None` once the last was read.
    pub const fn due(&self) -> Option<PagePlace> {
        self.due
    }

    /// Takes the page that is due.
    ///
    /// An error ends the connection at once: the page is not the one that
    /// is due, names another identity, or holds an event that is not valid.
    pub fn take(&mut self, page: &LogPage) -> Result<(), V1Error> {
        if !self.due.is_some_and(|due| page.is_at(due)) {
            return Err(V1Error::PageShape);
        }
        let taken = self.offer(page)?;
        self.due = page.next_of_initiator();
        self.count = page.count();
        self.agreed = self.agreed && taken;
        Ok(())
    }

    /// Returns whether the page agrees with the log so far, which then
    /// holds its events.
    fn offer(&mut self, page: &LogPage) -> Result<bool, V1Error> {
        let offer = match &self.log {
            _ if self.closed => None,
            Some(log) => Some(log.offer(page.events())?),
            None if page.first_sequence() == 0 => {
                let log = KeyLog::new(&self.identity, page.events().to_vec())?;
                Some(Offer::Longer(log))
            }
            None => None,
        };
        match offer {
            Some(Offer::Held) => Ok(true),
            Some(Offer::Longer(longer)) => {
                if self.held && longer.head().is_abandoned() {
                    self.finding = Some(Finding::Abandoned(longer.clone()));
                }
                self.log = Some(longer);
                Ok(true)
            }
            Some(Offer::SecondHistory(evidence)) => {
                self.finding = Some(Finding::Conflict(evidence));
                self.closed = true;
                Ok(false)
            }
            Some(Offer::Ask(_)) | None => {
                for event in page.events() {
                    event.verify_alone(&self.identity)?;
                }
                Ok(false)
            }
        }
    }

    /// Takes out what the pages proved so far about an identity that is
    /// held. To be asked after every page.
    pub const fn take_finding(&mut self) -> Option<Finding> {
        self.finding.take()
    }

    /// Judges a credential that names `key_state`, after the last page.
    /// [`Verdict::Refused`] before it.
    pub fn verdict(self, key_state: &[u8; 32]) -> Verdict {
        let Some(log) = self.log else {
            return Verdict::Refused;
        };
        let whole = self.due.is_none() && self.agreed && log.count() >= self.count;
        if !whole || log.head().is_abandoned() {
            return Verdict::Refused;
        }
        if key_state == log.head().head() {
            return Verdict::Head(log);
        }
        match log.position(key_state) {
            Some(named) if named < self.count && self.count < log.count() => {
                Verdict::Behind(MissingEvents {
                    log,
                    named,
                    next: self.count,
                    sent: 0,
                })
            }
            _ => Verdict::Refused,
        }
    }
}

/// The events of an identity's log that follow the last one its own device
/// holds, in the pages of section 4.8: at most 64 events, each page with
/// the number of events held as its count.
#[derive(Debug)]
pub struct MissingEvents {
    log: KeyLog,
    named: u64,
    next: u64,
    sent: usize,
}

impl MissingEvents {
    /// The key state that the credential of message 3 names, an earlier one
    /// than the head. The credential has to verify under it before anything
    /// is sent.
    pub fn named(&self) -> Option<KeyState> {
        self.log.state_at(self.named)
    }

    /// The state at the head of the log held.
    pub fn head(&self) -> &KeyState {
        self.log.head()
    }

    /// The next page to send; `None` after the last event or the 64th.
    pub fn next_page(&mut self) -> Option<LogPage> {
        if self.next >= self.log.count() || self.sent >= MAX_EVENTS_PER_CONNECTION {
            return None;
        }
        let page = LogPage::of_log(self.log.events(), PagePlace::At(self.next)).ok()?;
        let events = page.events().len();
        self.sent = self.sent.saturating_add(events);
        self.next = self.next.saturating_add(u64::try_from(events).ok()?);
        Some(page)
    }
}

/// What a fetch does after an answer (section 18.4).
#[derive(Debug)]
pub enum FetchStep {
    /// Events are missing: ask for the page at this sequence number.
    Ask(u64),
    /// The log is whole, up to the count of the answer. The credential of
    /// the same answer is the one to check with it.
    Whole,
    /// The log held and the one fetched are two histories of the identity.
    /// The stream ends.
    Conflict(SecondHistory),
    /// The stream brought all it may before a session is confirmed. It
    /// ends, what was verified is kept, and the next connection goes on
    /// from it.
    Limit,
}

/// The log of an identity as its own device answers a fetch with it
/// (section 18.4).
///
/// An initiator that holds nothing asks from the inception. One that holds
/// part of the log asks from its head, so that the first event of the
/// answer is one it knows, and goes back only where section 17.2 says. One
/// stream answers at most [`MAX_FETCH_REQUESTS_PER_STREAM`] requests.
#[derive(Debug)]
pub struct FetchedLog {
    identity: Identity,
    log: Option<KeyLog>,
    from: u64,
    answers: usize,
}

impl FetchedLog {
    /// Follows the log of `identity` from `held`, what the local side holds
    /// of it. Fails with [`V1Error::WrongIdentity`] for the log of another
    /// identity.
    pub fn new(identity: Identity, held: Option<KeyLog>) -> Result<Self, V1Error> {
        if held.as_ref().is_some_and(|log| log.identity() != identity) {
            return Err(V1Error::WrongIdentity);
        }
        Ok(Self {
            from: held.as_ref().map_or(0, |log| log.head().sequence()),
            identity,
            log: held,
            answers: 0,
        })
    }

    /// The identity whose log is followed.
    pub const fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The sequence number to ask for now.
    pub const fn from(&self) -> u64 {
        self.from
    }

    /// The log as far as it is verified.
    pub const fn log(&self) -> Option<&KeyLog> {
        self.log.as_ref()
    }

    /// Takes the page of the answer to the request for [`Self::from`]. An
    /// error ends the stream, and nothing of it is kept.
    pub fn take(&mut self, page: &LogPage) -> Result<FetchStep, V1Error> {
        if !page.is_at(PagePlace::At(self.from)) {
            return Err(V1Error::PageShape);
        }
        self.answers = self.answers.saturating_add(1);
        let offer = match &self.log {
            Some(log) => log.offer(page.events())?,
            None => Offer::Longer(KeyLog::new(&self.identity, page.events().to_vec())?),
        };
        match offer {
            Offer::SecondHistory(evidence) => return Ok(FetchStep::Conflict(evidence)),
            Offer::Ask(from) => self.from = from,
            Offer::Held | Offer::Longer(_) => {
                if let Offer::Longer(longer) = offer {
                    self.log = Some(longer);
                }
                let held = self.log.as_ref();
                if held.is_some_and(|log| log.count() >= page.count()) {
                    return Ok(FetchStep::Whole);
                }
                self.from = held.map_or(0, |log| log.head().sequence());
            }
        }
        Ok(if self.answers >= MAX_FETCH_REQUESTS_PER_STREAM {
            FetchStep::Limit
        } else {
            FetchStep::Ask(self.from)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::testing::{ALICE, ALICE_FORKED, History, MALLORY};
    use super::super::{HeldIdentity, PeerRecord};
    use super::*;

    /// The pages an initiator with this log sends.
    fn pages(log: &KeyLog) -> Vec<LogPage> {
        let mut pages = vec![LogPage::of_log(log.events(), PagePlace::InitiatorFirst).unwrap()];
        while let Some(place) = pages.last().unwrap().next_of_initiator() {
            pages.push(LogPage::of_log(log.events(), place).unwrap());
        }
        pages
    }

    /// The record of a contact whose log has `count` events.
    fn contact(of: History, count: u8) -> HeldIdentity {
        HeldIdentity::of_request(of.log(count), of.credential(count - 1, 1, 1, 1)).unwrap()
    }

    fn view(of: &mut HeldIdentity) -> RecordView {
        PeerRecord::Accepted(of).view()
    }

    /// Reads every page of `sent` as Alice's, and returns the findings.
    fn read(view: RecordView, sent: &KeyLog) -> (InitiatorLog, Vec<Finding>) {
        let mut log = InitiatorLog::new(ALICE.log(1).identity(), view);
        let mut findings = Vec::new();
        for page in pages(sent) {
            assert!(log.due().is_some());
            log.take(&page).unwrap();
            findings.extend(log.take_finding());
        }
        assert!(log.due().is_none());
        (log, findings)
    }

    fn state(log: &KeyLog, at: u64) -> [u8; 32] {
        *log.state_at(at).unwrap().head()
    }

    #[test]
    fn a_strangers_log_is_verified_from_its_inception() {
        for count in [1, 8, 9, 64] {
            let sent = ALICE.log(count);
            let (log, findings) = read(RecordView::stranger(), &sent);
            assert!(findings.is_empty());
            let Verdict::Head(whole) = log.verdict(sent.head().head()) else {
                panic!("{count} events");
            };
            assert_eq!(whole, sent);
        }
        // The credential has to name the head: a stranger is never behind.
        let (log, _) = read(RecordView::stranger(), &ALICE.log(3));
        assert!(matches!(
            log.verdict(&state(&ALICE.log(3), 1)),
            Verdict::Refused
        ));
    }

    #[test]
    fn a_log_of_more_than_64_events_needs_the_earlier_ones() {
        // Section 4.7: every page is read and the connection ends, for a
        // stranger and for a contact that missed more than the pages show.
        let sent = ALICE.log(70);
        let mut short = contact(ALICE, 5);
        for view in [RecordView::stranger(), view(&mut short)] {
            let (log, findings) = read(view, &sent);
            assert!(findings.is_empty());
            assert!(matches!(log.verdict(sent.head().head()), Verdict::Refused));
        }
        // The first page starts at 6, so a contact with six events joins.
        let mut joined = contact(ALICE, 6);
        let (log, _) = read(view(&mut joined), &sent);
        assert!(matches!(
            log.verdict(sent.head().head()),
            Verdict::Head(log) if log == sent
        ));
    }

    #[test]
    fn a_contact_follows_a_rotation_and_knows_an_older_view() {
        let mut held = contact(ALICE, 2);
        let (log, findings) = read(view(&mut held), &ALICE.log(4));
        assert!(findings.is_empty());
        assert!(matches!(
            log.verdict(ALICE.log(4).head().head()),
            Verdict::Head(log) if log == ALICE.log(4)
        ));
        // The pages of a connection change nothing that is held.
        assert_eq!(held.log(), Some(&ALICE.log(2)));
    }

    #[test]
    fn a_device_behind_its_log_gets_the_events_it_is_missing() {
        // It shows three events, its credential names the last of them or
        // an earlier one, and the contact holds twelve.
        let mut held = contact(ALICE, 12);
        for named in [0, 2] {
            let (log, _) = read(view(&mut held), &ALICE.log(3));
            let Verdict::Behind(mut missing) = log.verdict(&state(&ALICE.log(12), named)) else {
                panic!("named {named}");
            };
            assert_eq!(missing.named().unwrap().sequence(), named);
            assert_eq!(missing.head().sequence(), 11);
            let first = missing.next_page().unwrap();
            assert_eq!((first.first_sequence(), first.count()), (3, 12));
            let second = missing.next_page().unwrap();
            assert_eq!((second.first_sequence(), second.events().len()), (11, 1));
            assert!(missing.next_page().is_none());
        }
        // A credential that names an event the device did not show is not
        // one of a device behind its log.
        let (log, _) = read(view(&mut held), &ALICE.log(3));
        assert!(matches!(
            log.verdict(&state(&ALICE.log(12), 5)),
            Verdict::Refused
        ));
        // Nor is one whose own pages are ahead of it.
        let (log, _) = read(view(&mut held), &ALICE.log(12));
        assert!(matches!(
            log.verdict(&state(&ALICE.log(12), 5)),
            Verdict::Refused
        ));
    }

    #[test]
    fn a_device_on_another_branch_gets_no_answer_behind_the_log() {
        // The contact holds one history of twelve events; the device shows
        // the inception the two share and names the first event of the
        // other history, which the contact does not hold.
        let mut held = contact(ALICE, 12);
        let (log, findings) = read(view(&mut held), &ALICE_FORKED.log(1));
        assert!(findings.is_empty());
        assert!(matches!(
            log.verdict(&state(&ALICE_FORKED.log(2), 1)),
            Verdict::Refused
        ));
        // Shown, that event is a second history, and no answer either.
        let (log, findings) = read(view(&mut held), &ALICE_FORKED.log(2));
        assert!(matches!(findings.as_slice(), [Finding::Conflict(_)]));
        assert!(matches!(
            log.verdict(&state(&ALICE_FORKED.log(2), 1)),
            Verdict::Refused
        ));
    }

    #[test]
    fn at_most_64_missing_events_are_sent() {
        let mut held = contact(ALICE, 70);
        let (log, _) = read(view(&mut held), &ALICE.log(1));
        let Verdict::Behind(mut missing) = log.verdict(&state(&ALICE.log(1), 0)) else {
            panic!("not behind");
        };
        let mut next = 1;
        let mut events = 0;
        while let Some(page) = missing.next_page() {
            assert_eq!((page.first_sequence(), page.count()), (next, 70));
            next += page.events().len() as u64;
            events += page.events().len();
        }
        assert_eq!(events, 64);
    }

    #[test]
    fn a_second_history_is_found_and_every_page_still_read() {
        // The two histories part at the event 1. The contact holds one, the
        // initiator's pages bring the other.
        let mut held = contact(ALICE, 3);
        let (log, findings) = read(view(&mut held), &ALICE_FORKED.log(10));
        let [Finding::Conflict(evidence)] = findings.as_slice() else {
            panic!("{findings:?}");
        };
        assert_eq!(evidence.event().sequence(), 1);
        assert!(matches!(
            log.verdict(ALICE_FORKED.log(10).head().head()),
            Verdict::Refused
        ));
        // The evidence marks the record, and from then on nothing is taken:
        // neither history opens a session.
        held.mark_conflict(evidence).unwrap();
        for sent in [ALICE.log(3), ALICE_FORKED.log(10)] {
            let (log, findings) = read(view(&mut held), &sent);
            assert!(findings.is_empty());
            assert!(matches!(log.verdict(sent.head().head()), Verdict::Refused));
        }
        // Who holds nothing of the identity cannot tell.
        let (log, findings) = read(RecordView::stranger(), &ALICE_FORKED.log(10));
        assert!(findings.is_empty());
        assert!(matches!(
            log.verdict(ALICE_FORKED.log(10).head().head()),
            Verdict::Head(_)
        ));
    }

    #[test]
    fn an_abandonment_is_found_only_for_an_identity_that_is_held() {
        let ended = ALICE.ended(2);
        let mut held = contact(ALICE, 2);
        let mut by_card = HeldIdentity::of_card(&ALICE.card(1, 1, 1, 1, None));
        for held in [&mut held, &mut by_card] {
            let (log, findings) = read(view(held), &ended);
            let [Finding::Abandoned(found)] = findings.as_slice() else {
                panic!("{findings:?}");
            };
            assert_eq!(found, &ended);
            assert!(matches!(log.verdict(&state(&ended, 1)), Verdict::Refused));
        }
        let (log, findings) = read(RecordView::stranger(), &ended);
        assert!(findings.is_empty());
        assert!(matches!(log.verdict(&state(&ended, 1)), Verdict::Refused));
        // One known before is not found again, and an older view of the log
        // does not bring the identity back.
        held.take_log(&ended).unwrap();
        for sent in [&ended, &ALICE.log(2)] {
            let (log, findings) = read(view(&mut held), sent);
            assert!(findings.is_empty());
            assert!(matches!(log.verdict(&state(&ended, 1)), Verdict::Refused));
        }
    }

    #[test]
    fn pages_that_are_not_taken_are_verified_all_the_same() {
        // A page of another identity, at a place where the responder cannot
        // join it and would not look at it otherwise.
        let mut in_conflict = contact(ALICE, 3);
        let (_, findings) = read(view(&mut in_conflict), &ALICE_FORKED.log(2));
        let [Finding::Conflict(evidence)] = findings.as_slice() else {
            panic!("{findings:?}");
        };
        in_conflict.mark_conflict(evidence).unwrap();
        for (view, count) in [
            (RecordView::stranger(), 1),
            (RecordView::stranger(), 70),
            (view(&mut in_conflict), 1),
            (view(&mut in_conflict), 70),
        ] {
            let mut log = InitiatorLog::new(ALICE.log(1).identity(), view);
            let first = pages(&MALLORY.log(count)).remove(0);
            assert!(matches!(
                log.take(&first),
                Err(V1Error::Log(monolith_identity::v1::LogError::OtherIdentity))
            ));
        }
        // An event whose signature is not its own.
        let page = LogPage::of_log(ALICE.log(70).events(), PagePlace::InitiatorFirst).unwrap();
        let mut bytes = page.encode();
        *bytes.last_mut().unwrap() ^= 1;
        let page = LogPage::decode(&bytes, PagePlace::InitiatorFirst).unwrap();
        let mut log = InitiatorLog::new(ALICE.log(1).identity(), RecordView::stranger());
        assert!(matches!(
            log.take(&page),
            Err(V1Error::Log(monolith_identity::v1::LogError::Signature))
        ));
    }

    #[test]
    fn only_the_page_that_is_due_is_read() {
        let mut log = InitiatorLog::new(ALICE.log(1).identity(), RecordView::stranger());
        let ten = pages(&ALICE.log(10));
        let eleven = pages(&ALICE.log(11));
        assert!(matches!(log.take(&ten[1]), Err(V1Error::PageShape)));
        log.take(&ten[0]).unwrap();
        for wrong in [&ten[0], &eleven[1]] {
            assert!(matches!(log.take(wrong), Err(V1Error::PageShape)));
        }
        // A credential is not judged before the last page.
        assert!(matches!(
            log.verdict(ALICE.log(8).head().head()),
            Verdict::Refused
        ));
    }

    /// Answers a fetch of Alice from `log` until it ends, and returns how
    /// many answers it took.
    fn fetch(fetched: &mut FetchedLog, log: &KeyLog) -> (FetchStep, usize) {
        let mut answers = 0;
        loop {
            answers += 1;
            let place = PagePlace::At(fetched.from());
            match fetched
                .take(&LogPage::of_log(log.events(), place).unwrap())
                .unwrap()
            {
                FetchStep::Ask(from) => assert_eq!(from, fetched.from()),
                step => return (step, answers),
            }
        }
    }

    fn fetching(held: Option<KeyLog>) -> FetchedLog {
        FetchedLog::new(ALICE.log(1).identity(), held).unwrap()
    }

    #[test]
    fn a_fetch_asks_until_it_holds_the_log() {
        // From nothing: 8 events, then 7 new ones with each answer.
        for (count, expected) in [(1, 1), (8, 1), (9, 2), (15, 2), (16, 3), (57, 8)] {
            let mut fetched = fetching(None);
            let (step, answers) = fetch(&mut fetched, &ALICE.log(count));
            assert!(matches!(step, FetchStep::Whole), "{count}");
            assert_eq!(answers, expected, "{count}");
            assert_eq!(fetched.log(), Some(&ALICE.log(count)));
        }
        // From what is held: one answer if nothing changed.
        let mut fetched = fetching(Some(ALICE.log(9)));
        assert!(matches!(
            fetch(&mut fetched, &ALICE.log(9)),
            (FetchStep::Whole, 1)
        ));
        assert!(matches!(
            fetch(&mut fetched, &ALICE.log(12)),
            (FetchStep::Whole, 1)
        ));
        // A device with an older view of its log adds nothing.
        let mut fetched = fetching(Some(ALICE.log(9)));
        assert!(matches!(
            fetch(&mut fetched, &ALICE.log(4)),
            (FetchStep::Whole, 1)
        ));
        assert_eq!(fetched.log(), Some(&ALICE.log(9)));
    }

    #[test]
    fn a_fetch_stops_after_eight_answers_and_goes_on_later() {
        let sent = ALICE.log(70);
        let mut fetched = fetching(None);
        let (step, answers) = fetch(&mut fetched, &sent);
        assert!(matches!(step, FetchStep::Limit));
        assert_eq!(answers, 8);
        assert_eq!(fetched.log(), Some(&ALICE.log(57)));
        let mut later = fetching(fetched.log().cloned());
        assert!(matches!(fetch(&mut later, &sent), (FetchStep::Whole, 2)));
        assert_eq!(later.log(), Some(&sent));
    }

    #[test]
    fn a_fetch_finds_where_two_histories_parted() {
        // At the event 1, with twenty held: the page at the head does not
        // join, and the side goes back seven events at a time.
        let mut fetched = fetching(Some(ALICE.log(20)));
        let (step, answers) = fetch(&mut fetched, &ALICE_FORKED.log(20));
        let FetchStep::Conflict(evidence) = step else {
            panic!("{step:?}");
        };
        assert_eq!(evidence.event().sequence(), 1);
        assert_eq!(answers, 4);
        assert_eq!(fetched.log(), Some(&ALICE.log(20)));
    }

    #[test]
    fn a_fetch_takes_only_the_identity_and_the_page_it_asked_for() {
        assert!(matches!(
            FetchedLog::new(ALICE.log(1).identity(), Some(MALLORY.log(1))),
            Err(V1Error::WrongIdentity)
        ));
        let mallory = LogPage::of_log(MALLORY.log(3).events(), PagePlace::At(0)).unwrap();
        assert!(fetching(None).take(&mallory).is_err());
        let elsewhere = LogPage::of_log(ALICE.log(3).events(), PagePlace::At(1)).unwrap();
        assert!(matches!(
            fetching(None).take(&elsewhere),
            Err(V1Error::PageShape)
        ));
    }
}
