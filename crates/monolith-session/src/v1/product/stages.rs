//! The deadlines of the fetch and of the pages of a log, which grow by
//! stages (`docs/RESOURCE_LIMITS.md` section 4), at their edges and with the
//! longest log one connection carries. The clock is the one the caller
//! passes in.

use core::time::Duration;

use monolith_protocol::ProtocolError;
use monolith_protocol::limits::{
    FRAME_WRITE_TIMEOUT, HANDSHAKE_TIMEOUT, MAX_SESSION_LIFETIME, SESSION_CLOSE_GRACE,
    UNKNOWN_SESSION_TIMEOUT,
};
use monolith_protocol::v1::limits::{
    FETCH_ANSWER_TIMEOUT, FETCH_TIMEOUT, LOG_PAGE_TIMEOUT, MAX_FETCH_TIMEOUT, MAX_HANDSHAKE_TIMEOUT,
};
use monolith_protocol::v1::{PeerRecord, RecordView, Standing};

use super::super::testing::{
    ALICE, BOB, OWN, after, confirm, dial, handshake, held, holding, party, party_after, start,
};
use super::super::{
    Authentication, Confirmation, Expiry, FETCH_REQUEST_LEN, FetchOutcome, InboundAdmission,
    InboundLog, InboundStream, OutboundAdmission, OutboundFetch, StreamStart, UnconfirmedPeer,
};
use crate::SessionError;

const TIMED_OUT: SessionError = SessionError::Protocol(ProtocolError::TimedOut);
const LATE: Duration = Duration::from_millis(1);

/// The events and pages of the longest log one connection carries.
const EVENTS: u8 = 64;
const PAGES: u32 = 8;

/// A responder that took message 3 at [`start`], and the frames with the
/// pages of a log of `count` events.
fn pages(count: u8) -> (UnconfirmedPeer<'static>, Vec<Vec<u8>>) {
    let opened =
        handshake(party_after(ALICE, count, OWN, 1), party(BOB)).admit_as(Standing::Accepted);
    (opened.unconfirmed, opened.pages)
}

/// The time the page after `read` others is due.
fn page_due(read: u32) -> Duration {
    HANDSHAKE_TIMEOUT + LOG_PAGE_TIMEOUT * read
}

/// A responder that has read the first `read` pages, each at the last
/// moment.
fn read_late(read: u32) -> (InboundLog<'static>, Vec<Vec<u8>>) {
    let (unconfirmed, frames) = pages(EVENTS);
    let (_, confirmation) = unconfirmed.receive(&frames[0], after(page_due(0))).unwrap();
    let Confirmation::Confirmed(claimed) = confirmation else {
        panic!("the first frame is not complete");
    };
    let mut log = claimed.follow(RecordView::stranger()).unwrap();
    for (before, frame) in (1..read).zip(&frames[1..]) {
        assert!(log.receive(frame, after(page_due(before))).unwrap().1);
    }
    (log, frames)
}

#[test]
fn a_page_that_another_follows_gives_the_next_one_six_seconds_more() {
    let (unconfirmed, frames) = pages(EVENTS);
    assert_eq!(frames.len(), PAGES as usize);
    assert_eq!(unconfirmed.deadline(), Some(after(HANDSHAKE_TIMEOUT)));
    for read in 1..PAGES {
        let (mut log, frames) = read_late(read);
        assert_eq!(log.deadline(), Some(after(page_due(read))), "{read} pages");
        let next = &frames[read as usize];
        assert_eq!(
            log.receive(next, after(page_due(read) + LATE)).err(),
            Some(TIMED_OUT)
        );
    }
    // The last page moves nothing: there is none to wait for.
    let (log, _) = read_late(PAGES);
    assert!(log.is_complete());
    assert_eq!(log.deadline(), Some(after(MAX_HANDSHAKE_TIMEOUT)));
    assert!(matches!(
        log.authenticate().unwrap(),
        Authentication::Peer(_)
    ));
}

#[test]
fn a_log_of_one_page_leaves_the_deadline_of_the_handshake_where_it_was() {
    let (unconfirmed, frames) = pages(8);
    assert_eq!(frames.len(), 1);
    let log = confirm(unconfirmed, &frames[0])
        .unwrap()
        .follow(RecordView::stranger())
        .unwrap();
    assert!(log.is_complete());
    assert_eq!(log.deadline(), Some(after(HANDSHAKE_TIMEOUT)));
}

#[test]
fn bytes_of_a_page_do_not_move_the_deadline() {
    let (mut unconfirmed, frames) = pages(EVENTS);
    // The first page up to its last byte, some of it at every moment.
    let (last, body) = frames[0].split_last().unwrap();
    for (n, part) in body.chunks(body.len() / 20).enumerate() {
        let now = after(Duration::from_secs(n as u64));
        let (used, confirmation) = unconfirmed.receive(part, now).unwrap();
        assert_eq!(used, part.len());
        let Confirmation::Waiting(waiting) = confirmation else {
            panic!("the frame is not complete");
        };
        unconfirmed = waiting;
        assert_eq!(unconfirmed.deadline(), Some(after(HANDSHAKE_TIMEOUT)));
    }
    assert_eq!(
        unconfirmed
            .receive(&[*last], after(HANDSHAKE_TIMEOUT + LATE))
            .err(),
        Some(TIMED_OUT)
    );

    // A later page: what of it arrived in time does not help the rest.
    let (mut log, frames) = read_late(3);
    let (part, rest) = frames[3].split_at(frames[3].len() - 1);
    assert_eq!(
        log.receive(part, after(page_due(3))).unwrap(),
        (part.len(), false)
    );
    assert_eq!(log.deadline(), Some(after(page_due(3))));
    assert_eq!(
        log.receive(rest, after(page_due(3) + LATE)).err(),
        Some(TIMED_OUT)
    );
}

#[test]
fn a_page_that_is_refused_does_not_move_the_deadline() {
    let (mut log, frames) = read_late(2);
    let mut changed = frames[2].clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(log.receive(&changed, after(page_due(2))).is_err());
    assert_eq!(log.deadline(), Some(after(page_due(2))));
    // Nor one that was read before.
    let (mut log, frames) = read_late(2);
    assert!(log.receive(&frames[1], after(page_due(2))).is_err());
    assert_eq!(log.deadline(), Some(after(page_due(2))));
}

#[test]
fn an_initiator_writes_each_page_in_the_time_of_its_stage() {
    let sending = || {
        let waiting = handshake(party_after(ALICE, EVENTS, OWN, 1), party(BOB));
        let OutboundAdmission::Granted {
            handshake,
            message_3,
            ..
        } = waiting
            .outbound
            .admit(PeerRecord::Accepted(&mut held(BOB)))
            .unwrap()
        else {
            panic!("refused");
        };
        let (_, message_4) = waiting
            .waiting
            .read_message_3(message_3.as_bytes(), start())
            .unwrap();
        handshake.read_message_4(&message_4, start()).unwrap()
    };
    let mut log = sending();
    assert_eq!(log.deadline(), Some(after(HANDSHAKE_TIMEOUT)));
    for before in 0..PAGES {
        assert!(log.next_frame().unwrap().is_some());
        assert_eq!(log.deadline(), Some(after(page_due(before))));
    }
    assert!(log.next_frame().unwrap().is_none());
    assert_eq!(log.deadline(), Some(after(MAX_HANDSHAKE_TIMEOUT)));

    // It then waits for the responder, which may still be reading.
    let (session, _) = log.finish(after(MAX_HANDSHAKE_TIMEOUT)).unwrap();
    let wait = UNKNOWN_SESSION_TIMEOUT + LOG_PAGE_TIMEOUT * PAGES;
    assert_eq!(wait, Duration::from_secs(68));
    assert_eq!(
        session.deadline(),
        Some(after(MAX_HANDSHAKE_TIMEOUT + wait))
    );
    // The age counts from message 4, as at the responder.
    assert_eq!(session.expires_at(), Some(after(MAX_SESSION_LIFETIME)));

    let mut late = sending();
    while late.next_frame().unwrap().is_some() {}
    assert_eq!(
        late.finish(after(MAX_HANDSHAKE_TIMEOUT + LATE)).err(),
        Some(TIMED_OUT)
    );
}

#[test]
fn an_initiator_outwaits_a_responder_that_reads_one_page_to_the_end() {
    // The pages were written at once and are still on their way: the
    // responder reads them at the slowest speed a connection may have.
    for (count, slowest) in [(1, 1), (8, 7), (37, 29), (EVENTS, 49)] {
        let opened =
            handshake(party_after(ALICE, count, OWN, 1), party(BOB)).admit_as(Standing::Accepted);
        let mut session = opened.session;
        let read = after(Duration::from_secs(slowest));
        assert!(opened.unconfirmed.deadline().unwrap() >= after(Duration::from_secs(30)));
        assert_eq!(session.expire(read), Expiry::Running, "{count} events");
        // The answer takes a while as well.
        assert!(session.deadline().unwrap() - read >= Duration::from_secs(19));
    }
}

#[test]
fn both_sides_count_the_age_from_message_4_however_long_the_log_takes() {
    let (log, _) = read_late(PAGES);
    let Authentication::Peer(peer) = log.authenticate().unwrap() else {
        panic!("behind its log");
    };
    let mut record = holding(ALICE, 1, ALICE.credential(0, OWN, 1, OWN));
    let admission = peer
        .admit(
            PeerRecord::Accepted(&mut record),
            after(MAX_HANDSHAKE_TIMEOUT),
        )
        .unwrap();
    let InboundAdmission::Admitted { session, .. } = admission else {
        panic!("not admitted");
    };
    assert_eq!(session.expires_at(), Some(after(MAX_SESSION_LIFETIME)));
    assert_eq!(
        session.deadline(),
        Some(after(MAX_HANDSHAKE_TIMEOUT + UNKNOWN_SESSION_TIMEOUT))
    );
    // Message 4 arrives within the first stage, so this is how far the two
    // clocks can be apart, with a Close that takes its time.
    assert!(HANDSHAKE_TIMEOUT + FRAME_WRITE_TIMEOUT <= SESSION_CLOSE_GRACE);
}

/// The most one stream can take: eight answers, each at the last moment,
/// and a handshake with a log of eight pages after them.
#[test]
fn a_stream_takes_at_most_151_seconds_before_its_session() {
    let answer_due = |taken: u32| after(FETCH_TIMEOUT + FETCH_ANSWER_TIMEOUT * taken);
    let bob = party_after(BOB, 57, OWN, 1);
    let mut fetch = OutboundFetch::start(&bob.card(), None, start()).unwrap();
    let mut stream = InboundStream::new(bob, start());
    let mut taken = 0;
    let fetched = loop {
        assert_eq!(fetch.deadline(), Some(answer_due(taken)));
        let StreamStart::Answer(answer) = stream
            .read_start(fetch.request(), answer_due(taken))
            .unwrap()
        else {
            panic!("not taken as a request");
        };
        assert_eq!(answer.deadline(), Some(answer_due(taken)));
        let outcome = fetch
            .read_answer(&answer.as_bytes()[4..], answer_due(taken))
            .unwrap();
        stream = answer.written(answer_due(taken));
        taken += 1;
        match outcome {
            FetchOutcome::Ask(next) => fetch = next,
            FetchOutcome::Fetched(fetched) => break fetched,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(taken, PAGES);
    assert_eq!(
        stream.deadline(),
        Some(after(MAX_FETCH_TIMEOUT + HANDSHAKE_TIMEOUT))
    );

    let (_, message_1) = dial(party(ALICE), fetched.credential()).unwrap();
    let first_stage = after(MAX_FETCH_TIMEOUT + HANDSHAKE_TIMEOUT);
    let StreamStart::Handshake(responder) = stream
        .read_start(message_1.first_chunk().unwrap(), first_stage)
        .unwrap()
    else {
        panic!("message 1 taken as a request");
    };
    assert_eq!(responder.deadline(), Some(first_stage));
    let most = MAX_FETCH_TIMEOUT + HANDSHAKE_TIMEOUT + LOG_PAGE_TIMEOUT * (PAGES - 1);
    assert_eq!(most, Duration::from_secs(151));
}

#[test]
fn an_answer_that_arrives_late_or_changed_gives_no_more_time() {
    let bob = party_after(BOB, 57, OWN, 1);
    let begin = || OutboundFetch::start(&bob.card(), None, start()).unwrap();
    let answer = |request: &[u8; FETCH_REQUEST_LEN]| match InboundStream::new(bob, start())
        .read_start(request, start())
        .unwrap()
    {
        StreamStart::Answer(answer) => answer.as_bytes()[4..].to_vec(),
        StreamStart::Handshake(_) => panic!("not taken as a request"),
    };
    let fetch = begin();
    let bytes = answer(fetch.request());
    let FetchOutcome::Ask(next) = fetch.read_answer(&bytes, after(FETCH_TIMEOUT)).unwrap() else {
        panic!("the log is longer");
    };
    let second = answer(next.request());
    let due = FETCH_TIMEOUT + FETCH_ANSWER_TIMEOUT;
    assert_eq!(next.deadline(), Some(after(due)));
    assert_eq!(
        next.read_answer(&second, after(due + LATE)).err(),
        Some(TIMED_OUT)
    );
    // The answer to another request ends the fetch.
    let fetch = begin();
    assert!(fetch.read_answer(&second, start()).is_err());
}

#[test]
fn a_request_is_taken_within_the_stage_of_its_answer() {
    let bob = party_after(BOB, 57, OWN, 1);
    let fetch = OutboundFetch::start(&bob.card(), None, start()).unwrap();
    let written = after(FETCH_TIMEOUT);
    let second = |now| {
        let StreamStart::Answer(answer) = InboundStream::new(bob, start())
            .read_start(fetch.request(), start())
            .unwrap()
        else {
            panic!("not taken as a request");
        };
        // The stream would wait longer for message 1 than for a request.
        answer.written(written).read_start(fetch.request(), now)
    };
    let due = FETCH_TIMEOUT + FETCH_ANSWER_TIMEOUT;
    assert!(matches!(second(after(due)), Ok(StreamStart::Answer(_))));
    assert_eq!(second(after(due + LATE)).err(), Some(TIMED_OUT));
}
