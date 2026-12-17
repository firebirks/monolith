//! The fetch over a stream, with both sides of it, and the handshake that
//! may follow on the same stream (`docs/PROTOCOL.md` section 18).

use core::time::Duration;

use monolith_identity::v1::{KeyEvent, KeyLog};
use monolith_protocol::ProtocolError;
use monolith_protocol::limits::HANDSHAKE_TIMEOUT;
use monolith_protocol::v1::limits::{
    FETCH_ANSWER_TIMEOUT, FETCH_TIMEOUT, MAX_FETCH_REQUESTS_PER_STREAM,
};
use monolith_protocol::v1::{
    Card, CredentialChange, HeldIdentity, Holding, LogChange, LogPage, PagePlace, PeerRecord,
    VerifiedCredential,
};

use super::super::testing::{
    ALICE, ALICE_FORKED, BOB, History, MALLORY, OTHER, OWN, after, card, card_for, credential_of,
    dial, held, holding, keep, party, party_after, party_with, start,
};
use super::super::{
    FetchAnswer, FetchKeys, FetchOutcome, InboundStream, LocalParty, MESSAGE1_REST_LEN,
    OutboundAdmission, OutboundFetch, StreamStart,
};
use crate::SessionError;

const MISMATCH: SessionError = SessionError::Protocol(ProtocolError::IdentityMismatch);
const TIMED_OUT: SessionError = SessionError::Protocol(ProtocolError::TimedOut);

fn fetch(card: &Card, held: Option<KeyLog>) -> OutboundFetch {
    OutboundFetch::start(card, held, start()).unwrap()
}

/// The answer of a stream to a request.
fn answered<'k>(
    stream: InboundStream<'k>,
    request: &[u8; super::super::FETCH_REQUEST_LEN],
) -> FetchAnswer<'k> {
    match stream.read_start(request, start()).unwrap() {
        StreamStart::Answer(answer) => answer,
        StreamStart::Handshake(_) => panic!("not taken as a request"),
    }
}

/// The initiator reads the bytes of an answer as they come off the stream.
fn read(fetch: OutboundFetch, answer: &[u8]) -> Result<FetchOutcome, SessionError> {
    let (field, rest) = answer.split_first_chunk().unwrap();
    assert_eq!(fetch.answer_length(*field)?, rest.len());
    fetch.read_answer(rest, start())
}

/// Runs a fetch on a stream until it ends. Returns how it ended, the stream
/// as it is then, and the number of answers.
fn run<'k>(
    mut fetch: OutboundFetch,
    mut stream: InboundStream<'k>,
) -> (FetchOutcome, InboundStream<'k>, usize) {
    let mut answers = 0;
    loop {
        let answer = answered(stream, fetch.request());
        answers += 1;
        let outcome = read(fetch, answer.as_bytes()).unwrap();
        stream = answer.written(start());
        match outcome {
            FetchOutcome::Ask(next) => fetch = next,
            end => return (end, stream, answers),
        }
    }
}

/// An answer sealed under the card of `of`, as any holder of that card can
/// make one, with whatever log and credential.
fn forged(
    fetch: &OutboundFetch,
    card: &Card,
    log: &[KeyEvent],
    credential: &VerifiedCredential,
) -> Vec<u8> {
    FetchKeys::new(card.identity(), card.transport_commitment())
        .seal_answer(fetch.request(), log, credential.credential())
        .unwrap()
}

#[test]
fn a_first_contact_fetches_the_log_and_goes_on_to_the_handshake() {
    let bob = party_after(BOB, 10, OWN, 1);
    let (outcome, stream, answers) =
        run(fetch(&bob.card(), None), InboundStream::new(bob, start()));
    assert_eq!(answers, 2);
    let FetchOutcome::Fetched(fetched) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(fetched.log(), &BOB.log(10));
    assert_eq!(fetched.credential(), bob.credential());
    assert_eq!(fetched.card(), &bob.card());
    let mut record = HeldIdentity::of_card(fetched.card());
    let (log, change) = record
        .fetched(
            Holding::Requested,
            fetched.card(),
            fetched.log(),
            Some(fetched.credential()),
        )
        .unwrap();
    assert_eq!(log, LogChange::Taken);
    assert_eq!(change, Some(CredentialChange::Advanced));

    // Message 1 follows on the same stream, its first 56 bytes read like a
    // request.
    let (initiator, message_1) = dial(party(ALICE), fetched.credential()).unwrap();
    let StreamStart::Handshake(responder) = stream
        .read_start(message_1.first_chunk().unwrap(), start())
        .unwrap()
    else {
        panic!("message 1 taken as a request");
    };
    let rest: &[u8; MESSAGE1_REST_LEN] = message_1.last_chunk().unwrap();
    let (_, message_2) = responder.read_message_1(rest, start()).unwrap();
    let outbound = initiator.read_message_2(&message_2, start()).unwrap();
    assert!(matches!(
        outbound.admit(PeerRecord::Requested(&mut record)).unwrap(),
        OutboundAdmission::Granted { .. }
    ));
}

#[test]
fn a_fetch_goes_on_from_the_log_that_is_held() {
    let bob = party_after(BOB, 9, OWN, 1);
    for (held, answers) in [(8, 1), (9, 1), (3, 1), (1, 2)] {
        let (outcome, _, count) = run(
            fetch(&bob.card(), Some(BOB.log(held))),
            InboundStream::new(bob, start()),
        );
        let FetchOutcome::Fetched(fetched) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(fetched.log(), &BOB.log(9));
        assert_eq!(count, answers, "{held}");
    }
    // The log of somebody else is not a start.
    assert_eq!(
        OutboundFetch::start(&bob.card(), Some(ALICE.log(1)), start()).err(),
        Some(MISMATCH)
    );
}

#[test]
fn an_answer_with_the_log_of_another_identity_is_refused() {
    // An answer that opens shows that its sender holds the card, and no
    // more: Mallory holds Bob's card and seals answers under it.
    let bob = party(BOB);
    let refused = |log: &KeyLog, credential: &VerifiedCredential, held: Option<KeyLog>| {
        let fetch = fetch(&bob.card(), held);
        let answer = forged(&fetch, &bob.card(), log.events(), credential);
        read(fetch, &answer).err()
    };
    let mallory = party(MALLORY).credential();
    // Her log and her credential, her log with Bob's credential, and Bob's
    // log with hers.
    for held in [None, Some(BOB.log(1))] {
        assert_eq!(
            refused(&MALLORY.log(1), mallory, held.clone()),
            Some(MISMATCH)
        );
        assert_eq!(
            refused(&MALLORY.log(1), bob.credential(), held.clone()),
            Some(MISMATCH)
        );
        assert_eq!(refused(&BOB.log(1), mallory, held), Some(MISMATCH));
    }
    // Bob's log with a credential of his under an event that is not its
    // head, or of a history of his that the log does not hold.
    assert_eq!(refused(&BOB.log(2), bob.credential(), None), Some(MISMATCH));
    let later = BOB.credential(1, OWN, 1, OWN);
    assert_eq!(refused(&BOB.log(1), &later, None), Some(MISMATCH));
    // The genuine pair is taken.
    assert_eq!(refused(&BOB.log(1), bob.credential(), None), None);
}

#[test]
fn an_answer_that_is_changed_replayed_or_made_under_another_card_is_refused() {
    let bob = party(BOB);
    let request = || fetch(&bob.card(), None);
    let first = request();
    let answer = answered(InboundStream::new(bob, start()), first.request());
    let genuine = answer.as_bytes().to_vec();
    // The answer to another request.
    assert_eq!(read(request(), &genuine).err(), Some(MISMATCH));
    // Any byte changed, the length field included.
    for index in [0, 3, 4, 19, 20, 8000, genuine.len() - 1] {
        let own = request();
        let stream = InboundStream::new(bob, start());
        let mut changed = answered(stream, own.request()).as_bytes().to_vec();
        changed[index] ^= 1;
        let (field, rest) = changed.split_first_chunk().unwrap();
        let outcome = own
            .answer_length(*field)
            .and_then(|_| own.read_answer(rest, start()).map(|_| ()));
        assert_eq!(outcome, Err(MISMATCH), "byte {index}");
    }
    // An answer cut off.
    let own = request();
    let stream = InboundStream::new(bob, start());
    let cut = answered(stream, own.request()).as_bytes().to_vec();
    assert_eq!(
        own.read_answer(&cut[4..cut.len() - 1], start()).err(),
        Some(MISMATCH)
    );
    // Every length an answer cannot have is refused before anything else is
    // read.
    let own = request();
    for length in [
        0,
        5121,
        5122,
        12566,
        12568,
        64690,
        5121 + 9 * 7446,
        u32::MAX,
    ] {
        assert_eq!(
            own.answer_length(length.to_be_bytes()).err(),
            Some(MISMATCH),
            "{length}"
        );
    }
    assert_eq!(own.answer_length(12567_u32.to_be_bytes()), Ok(12567));
    assert_eq!(own.answer_length(64689_u32.to_be_bytes()), Ok(64689));
    assert_eq!(read(first, &genuine).err(), None);
}

#[test]
fn verified_progress_survives_a_stream_that_breaks_off() {
    let bob = party_after(BOB, 20, OWN, 1);
    let first = fetch(&bob.card(), None);
    assert!(first.progress().is_none());
    let answer = answered(InboundStream::new(bob, start()), first.request());
    let FetchOutcome::Ask(second) = read(first, answer.as_bytes()).unwrap() else {
        panic!("the log is longer");
    };
    assert_eq!(second.progress(), Some(&BOB.log(8)));
    // It is kept with the contact being added, and the next stream goes on
    // from it.
    let mut record = HeldIdentity::of_card(&bob.card());
    record.keep_progress(second.progress().unwrap()).unwrap();
    let (outcome, _, answers) = run(
        fetch(&bob.card(), record.log().cloned()),
        InboundStream::new(bob, start()),
    );
    assert!(matches!(outcome, FetchOutcome::Fetched(_)));
    assert_eq!(answers, 2);
}

#[test]
fn a_stream_gives_eight_answers_and_then_reads_message_1() {
    // A log longer than a connection carries: the fetch ends at the limit,
    // and the next stream goes on from there.
    let bob = party_after(BOB, 66, OWN, 1);
    let (outcome, stream, answers) =
        run(fetch(&bob.card(), None), InboundStream::new(bob, start()));
    let FetchOutcome::Limit(progress) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(answers, MAX_FETCH_REQUESTS_PER_STREAM);
    assert_eq!(progress, BOB.log(57));

    // The ninth request on a stream is not answered: its 56 bytes are taken
    // as the start of message 1, which they are not.
    let ninth = fetch(&bob.card(), Some(progress.clone()));
    let StreamStart::Handshake(responder) = stream.read_start(ninth.request(), start()).unwrap()
    else {
        panic!("a ninth answer");
    };
    assert_eq!(
        responder
            .read_message_1(&[0x42; MESSAGE1_REST_LEN], start())
            .err(),
        Some(SessionError::Protocol(ProtocolError::HandshakeFailed))
    );

    let (outcome, _, answers) = run(ninth, InboundStream::new(bob, start()));
    let FetchOutcome::Fetched(fetched) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(answers, 2);
    assert_eq!(fetched.log(), &BOB.log(66));
}

#[test]
fn a_request_under_the_retired_card_is_answered_with_the_current_credential() {
    // Bob replaced his transport keys. Who holds his old card fetches the
    // new credential with it; a card older than that, or a planted one,
    // gets nothing and cannot tell it from any other failure.
    let old = card(BOB);
    let bob = keep(
        BOB.party(1, OTHER, 2)
            .retiring(Some(old.transport_commitment())),
    );
    for card in [&old, &bob.card()] {
        let (outcome, _, _) = run(fetch(card, None), InboundStream::new(bob, start()));
        let FetchOutcome::Fetched(fetched) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(fetched.card(), card);
        assert_eq!(fetched.credential(), bob.credential());
    }
    let older = card_for(&credential_of(BOB, 0x44, 1), None);
    for (side, card) in [(bob, &older), (party_with(BOB, OTHER, 2), &old)] {
        let request = fetch(card, None);
        let started = InboundStream::new(side, start())
            .read_start(request.request(), start())
            .unwrap();
        assert!(matches!(started, StreamStart::Handshake(_)));
    }
    // The card of another identity with the same keys is no request either.
    let misbinding = card_for(&MALLORY.credential(0, 0x51, 1, OWN), None);
    assert_eq!(
        misbinding.transport_commitment(),
        old.transport_commitment()
    );
    let request = fetch(&misbinding, None);
    assert!(matches!(
        InboundStream::new(bob, start())
            .read_start(request.request(), start())
            .unwrap(),
        StreamStart::Handshake(_)
    ));
}

#[test]
fn an_abandoned_identity_answers_fetches_and_no_message_1() {
    let ended = keep(
        LocalParty::new(
            BOB.transport(),
            party(BOB).credential().clone(),
            BOB.ended(1),
        )
        .unwrap(),
    );
    let (outcome, stream, _) = run(fetch(&card(BOB), None), InboundStream::new(ended, start()));
    let FetchOutcome::Abandoned(log) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(log, BOB.ended(1));
    // A contact that held the identity is marked. What is not held yet
    // keeps nothing: the caller drops the record.
    let mut record = held(BOB);
    assert_eq!(record.take_log(&log), Ok(LogChange::Abandoned));
    assert!(record.is_abandoned());

    let (_, message_1) = dial(party(ALICE), party(BOB).credential()).unwrap();
    assert_eq!(
        stream
            .read_start(message_1.first_chunk().unwrap(), start())
            .err(),
        Some(SessionError::Closed)
    );
}

#[test]
fn a_fetch_that_meets_a_second_history_is_evidence_and_no_log() {
    let forked = party_after(ALICE_FORKED, 2, OWN, 1);
    let mut record = holding(ALICE, 2, ALICE.credential(1, OWN, 1, OWN));
    let (outcome, _, _) = run(
        fetch(&forked.card(), record.log().cloned()),
        InboundStream::new(forked, start()),
    );
    let FetchOutcome::Conflict(evidence) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(record.mark_conflict(&evidence), Ok(LogChange::Conflict));
    assert!(record.conflict().is_some());
    // Who holds nothing takes the history it is shown: the identity of the
    // card is the only thing it knows.
    let (outcome, _, _) = run(
        fetch(&forked.card(), None),
        InboundStream::new(forked, start()),
    );
    assert!(matches!(outcome, FetchOutcome::Fetched(_)));
}

#[test]
fn an_answer_holds_what_the_request_asks_for_and_nothing_else() {
    // The shape of a page follows from the request and the number of events
    // the sender claims, so a sender that leaves events out is refused.
    let bob = party_after(BOB, 4, OWN, 1);
    let keys = FetchKeys::new(bob.identity(), bob.card().transport_commitment());
    for (from, expected) in [(0, None), (2, Some(MISMATCH)), (3, Some(MISMATCH))] {
        let own = fetch(&bob.card(), None);
        let page = LogPage::of_log(BOB.log(4).events(), PagePlace::At(from)).unwrap();
        let answer = keys
            .seal_raw_page(own.request(), page.encode(), bob.credential().credential())
            .unwrap();
        assert_eq!(read(own, &answer).err(), expected, "from {from}");
    }
}

#[test]
fn a_stalled_fetch_times_out() {
    let late = Duration::from_millis(1);
    let bob = party_after(BOB, 9, OWN, 1);
    let own = fetch(&bob.card(), None);
    assert_eq!(own.deadline(), Some(after(FETCH_TIMEOUT)));
    let stream = InboundStream::new(bob, start());
    assert_eq!(stream.deadline(), Some(after(HANDSHAKE_TIMEOUT)));
    // A peer that sends nothing.
    assert_eq!(
        stream
            .read_start(own.request(), after(HANDSHAKE_TIMEOUT + late))
            .err(),
        Some(TIMED_OUT)
    );

    let answer = answered(InboundStream::new(bob, start()), own.request());
    assert_eq!(answer.deadline(), Some(after(FETCH_TIMEOUT)));
    let rest = &answer.as_bytes()[4..];
    assert_eq!(
        fetch(&bob.card(), None)
            .read_answer(rest, after(FETCH_TIMEOUT + late))
            .err(),
        Some(TIMED_OUT)
    );
    let FetchOutcome::Ask(next) = own.read_answer(rest, after(FETCH_TIMEOUT)).unwrap() else {
        panic!("the log is longer");
    };
    // The clock of the fetch is the stream's and does not begin again with a
    // request: an answer adds one stage. The one of the handshake begins
    // again with an answer.
    let second = FETCH_TIMEOUT + FETCH_ANSWER_TIMEOUT;
    assert_eq!(next.deadline(), Some(after(second)));
    let written = after(Duration::from_secs(20));
    let stream = answer.written(written);
    assert_eq!(stream.deadline(), written.checked_add(HANDSHAKE_TIMEOUT));
    assert_eq!(
        stream
            .read_start(next.request(), after(second + late))
            .err(),
        Some(TIMED_OUT)
    );
    let stream = answered(InboundStream::new(bob, start()), next.request()).written(written);
    let (_, message_1) = dial(party(ALICE), bob.credential()).unwrap();
    let StreamStart::Handshake(responder) = stream
        .read_start(message_1.first_chunk().unwrap(), after(second + late))
        .unwrap()
    else {
        panic!("message 1 taken as a request");
    };
    assert_eq!(responder.deadline(), written.checked_add(HANDSHAKE_TIMEOUT));
    assert!(
        responder
            .read_message_1(message_1.last_chunk().unwrap(), after(second + late))
            .is_ok()
    );
}

#[test]
fn concurrent_fetches_do_not_mix() {
    // Two fetches at once, of two identities. Each answer opens for its own
    // request and no other.
    let sides: [(History, &'static LocalParty); 2] = [(BOB, party(BOB)), (MALLORY, party(MALLORY))];
    let fetches = sides.map(|(of, _)| fetch(&card(of), None));
    let answers: Vec<Vec<u8>> = sides
        .iter()
        .zip(&fetches)
        .map(|((_, side), own)| {
            answered(InboundStream::new(side, start()), own.request())
                .as_bytes()
                .to_vec()
        })
        .collect();
    let [of_bob, of_mallory] = fetches;
    assert_eq!(read(of_bob, &answers[1]).err(), Some(MISMATCH));
    let FetchOutcome::Fetched(fetched) = read(of_mallory, &answers[1]).unwrap() else {
        panic!("not whole");
    };
    assert_eq!(fetched.log(), &MALLORY.log(1));
    assert_eq!(fetched.credential(), party(MALLORY).credential());
}

#[test]
fn debug_output_of_a_stream_shows_nothing() {
    let own = fetch(&card(BOB), None);
    assert_eq!(format!("{own:?}"), "OutboundFetch([redacted])");
    let stream = InboundStream::new(party(BOB), start());
    assert_eq!(format!("{stream:?}"), "InboundStream([redacted])");
    let answer = answered(stream, own.request());
    assert_eq!(format!("{answer:?}"), "FetchAnswer([redacted])");
}
