# Stage 5A: stability and reliability of transfers

Stage 5A was authorized on 2026-12-21 (`DESIGN_QUESTIONS.md` section
17.15; `IMPLEMENTATION_PLAN.md` section 5.1). It had one main task: find
the cause of the intermittent failure of
`transfers_between_two_runtimes_follow_the_model`
(`crates/monolith-core/tests/transfer_model.rs`), left open by Stage 4.1
(`STAGE4_1_IMPLEMENTATION.md` section 15). Base: da8f9c5.

In this report "observed" is what a run showed, "deduced" is what the code
says and no run was made to show, and "excluded" is a hypothesis an
experiment spoke against.

## 1. Result

- **Cause: a defect of the product**, present since Phase 8. A session
  read nothing while it wrote a frame. When both sides of a session wrote
  at the same moment and the stream had no room for what they wrote,
  neither write could end: each waited for the other to read. After
  `FRAME_WRITE_TIMEOUT` (60 s) the write failed, both sessions ended, and
  the next session, with the same files to send from both sides, could do
  the same again.
- **The test and its model are right.** They found the defect. What the
  test lacks is sensitivity: a session lost to this block is repaired by
  the next one, and the test looks only at the end of a day.
- **The fix** (8e0e7c4, completed in 8f2b001) is in the link (`crates/monolith-core/src/link.rs`): while a
  frame waits for room, the session reads what the peer wrote into a
  bounded buffer, and handles none of it until the write is done. No wire
  format, cryptography, vector, timeout, retry or rule of the protocol
  changed.
- The saved case fails before the fix with the message of the original
  failure, on demand, and passes after it for the reason above.

## 2. What failed in Stage 4.1

One failure, in a full debug run of the workspace: "f17.bin not ended at
its sender: Some(Sending) / Some(Receiving)". proptest saved the case, a
sequence of 30 steps. The log shows one panic only: no attempt to shrink
the case failed again, so the saved sequence is the original one.

Two statements of the earlier record are corrected here; the records stay
as they were delivered.

- The test gives the transfers a day of simulated time (144 rounds of 10
  minutes), not 48 hours.
- The end of blocking tasks is not the only source of a different order
  under the paused clock. The jitter of the reconnect delays, the random
  identifiers and the order of hash maps differ from run to run too. The
  end of the blocking tasks is the one that matters here (section 5).

## 3. A transfer between two runtimes

States, as the store holds them (ADR 0013):

    offerer                                receiver

    waiting --FileAccept--> sending        offered --user accepts--> accepted
       |                       |              |                         |
       |                  FileComplete        +--user rejects--> rejected
       |                  of the receiver     +--24 hours------> expired
       |                       v              +--FileAbort-----> cancelled
       |                   delivered                                    |
       |                                      digest matches            |
       +--FileReject--> rejected              complete <----------------+
       +--FileAbort or the user--> cancelled  failed   <--digest differs+
       +--the file is gone--> failed          cancelled <--either user--+

    cancelled --FileComplete, digest matches--> delivered (offerer only)

What was read in the code (deduced), and what the traces show (observed):

| Aspect | How it works |
| --- | --- |
| Persistent writes | a change of state is durable before the peer is told of it; a chunk is durable before a FileAccept counts it; what a front end shows is what the store holds durably |
| Asynchronous work | one task per session; the reads and writes of staged files, and the writes of the stores, are blocking tasks; a scheduler per contact dials |
| Completion | the receiver verifies the digest, records it, then answers FileComplete; the offerer ends at that answer |
| Suspension | a session that ends leaves both records as they are; both sides offer or answer again on the next one, and the receiver names the offset it holds |
| Restart | the records and the staged file are read again; the receiver scans the staged file and answers with what it holds |
| Time | every wait uses the clock of tokio. In the test it stands still while a blocking task runs, so no deadline passes because of a slow disk |
| Reconnection | delays from 10 s, doubled to 30 minutes at most, with a jitter; a session that brings a transfer forward starts them over |

The order of writes of a session is: replies, the head of the chat queue,
decisions, offers, the FileComplete due, one chunk. Before a chunk the
session takes every frame that arrived. ADR 0013 concluded from this that
"with transfers in both directions neither side stops reading". That
conclusion was wrong: nothing is read while a frame is being written, and
nothing is read between a chunk and the FileComplete, chat message or
offer that follows it.

Difference between the model and the product: none was found in the states.
The model expects that every transfer ends once Tor is back, the users
accept and a day passes. The product promises the same, and did not keep
it.

## 4. The block

The end of the saved case leaves files to be sent from both sides, among
them f17.bin (from B) and f18.bin (from A), each one byte short of a full
chunk. In a failing run every session went like this (observed, the last
of 208 blocked writes of one run, times in seconds of simulated time):

    86860.350  A  sent Chunk f18.bin 64489         taken by the stream
    86860.350  A  send FileComplete f18.bin        waits for room
    86860.350  B  sent Chunk f17.bin 64489         taken by the stream
    86860.350  B  send FileComplete f17.bin        waits for room
    86920.350  A  FileComplete: timed out          60 s later
    86920.350  B  FileComplete: stream closed

A stream of the simulated network holds 64 KiB, 65536 bytes, in each
direction. The frame of such a chunk is 64530 bytes and that of a
FileComplete 1042: together 65572, 36 bytes more than fit. Both sides had
written before either read, so both waited for good.

Nothing was lost or corrupted by it: the transfers stayed "sending" and
"receiving", truthfully, and went nowhere. For a user this would be two
files that never arrive, with a connection that ends every minute or so
and is tried ever more rarely.

Any frames do it if the stream holds less than what both sides write at
once. With streams of 1 KiB two chat messages sent at once were enough
(observed, section 7).

## 5. Why later runs did not show it

Three things have to come together:

1. Both sides have a chunk to send in the same session. Few random
   sequences end in that state; the saved one always does.
2. The two chunks are written before either is read. Each side reads its
   chunk from the staged file in a blocking task. When those reads are
   fast, as on an idle machine, one side usually finishes first, its chunk
   arrives while the other still waits for its own, and is taken before
   the other writes. When the reads take a little longer than the rest of
   the exchange, as in a debug run of the whole workspace with other work
   on the machine, both end together and both sides write.
3. It happens in every session of the day. Each one is a new chance to
   pass, and one is enough. In the eight failing runs of section 6 some
   215 connections were made each, and 206 to 211 of them blocked
   (observed).

So the 243 replays and 1152 random sequences of Stage 4.1 ran on an idle
machine, where the second condition is rare, and could not see it when it
did occur: the test passes if any later session gets through. The traces
of this stage show such blocks in passing runs (observed): in one of the
first ten replays of the saved case, and in 16 of 400 random sequences.

That a loaded machine caused the original failure is deduced: its log has
no trace of the sessions. What is observed is that a delay of 2 ms in the
read of a chunk, and nothing else, brings back the same message for the
same file.

## 6. The investigation

Runs on the code of da8f9c5 with traces added in a worktree of its own;
nothing of that is in the product. "Blocked" counts the runs with at least
one write that timed out, where it was recorded.

| Series | Condition | Runs | Failed | Blocked |
| --- | --- | --- | --- | --- |
| a | saved case and random sequences, random delays up to 1.5 ms in every blocking task | 40 | 0 | 1 of the 10 saved |
| b, c | the same, more of them | 1700 | 0 | not recorded |
| d | reconnect delays of both sides in lock step | 270 | 0 | not recorded |
| e | random pauses where threads hand over state | 300 | 0 | not recorded |
| f | 30 of 100 streams lost during the steps | 270 | 0 | not recorded |
| g | random sequences, errors of every session counted | 400 | 0 | 16 |
| i | saved case, reads of chunks 0, 2 and 10 ms longer, with and without jitter | 60 | 2 | 40 of the 58 that passed, both that failed |
| j | saved case, reads 2 ms longer | 30 | 6 | 30 |
| j, after | the same on the final code, 8f2b001, and 60 random sequences | 90 | 0 | 0 |

Hypotheses, in the order they fell:

| Hypothesis | Fate |
| --- | --- |
| simulated time runs past a blocking write | excluded by the code of tokio 1.53.3: the clock stands still while a blocking task runs |
| a pause of a transfer that never ends under the paused clock | excluded by the code |
| the order in which blocking tasks end, alone | series a to c: no failure; the random delays rarely made both reads end together |
| both sides dial at the same instant for ever | excluded by series d |
| a wake-up lost between threads | excluded by series e as far as it reaches; no trace shows one |
| a contact left without a scheduler after a lost handshake | excluded by series f as far as it reaches |
| two writes that wait for each other | first set aside on a reading of the code, wrongly, because each side reads before a chunk. Series g showed writes that timed out in passing runs; a trace of one showed the block; series i reproduced the failure |

What turned the investigation was to count the errors of sessions in runs
that passed instead of waiting for one that failed.

## 7. The fix

`Link` holds, besides its read buffer of 4 KiB, what it read ahead
(`ReadAhead`). When a frame write finds no room, the same poll that waits
for room reads what the peer wrote, up to `MAX_READ_AHEAD`, 129060 bytes,
two of the largest frames. No message is taken from it during the write:
order, acknowledgement, durability and rates are as before. The receives
that follow take these bytes first, in order, then the end of the stream
if the write saw it.

- One side with the fix is enough for both (deduced): its write waits, it
  reads, the peer's write ends, the peer reads.
- The limit: a side takes what arrived before each chunk, so between two
  such moments it writes at most one chunk, one chat message and small
  frames, less than two of the largest frames (deduced). A peer that
  writes without ever reading is held to the limit, and the write still
  ends after 60 s (observed).
- Memory: taken only while a write waits, and given back once its bytes
  were taken. The worst case, with all 256 contact sessions of the process
  in that state, grows by about 32 MiB, from 163 to 195
  (`RESOURCE_LIMITS.md` section 11).
- Close frames at the end of a session are written as before, without
  reading ahead: they end the session, and are bounded by the same 60 s.

Rejected alternatives: a longer write timeout or another delay between
sessions would only change the odds; reading once more before each frame
narrows the window and does not close it; a larger stream in the
simulated network would hide the defect.

No rule of `PROTOCOL.md` changed. Section 13.2 says that a receiver reads
no frame while it writes a chunk to its disk, which stays true. It did not
say that an implementation keeps taking bytes off the stream while a write
to it waits. After the owner accepted the stage, section 13.2 got an
implementation note on it, informative and not normative
(`DESIGN_QUESTIONS.md` section 17.16).

## 8. Before and after

| Check | da8f9c5 | With the fix |
| --- | --- | --- |
| saved case, streams of 16 KiB | f17.bin not ended, the message of the original failure | passes |
| saved case, streams of 4 KiB | f17.bin not ended, the same message | passes |
| saved case, streams of 1 KiB | the greeting before the first step is not delivered | passes |
| saved case, streams of 64, 32 and 8 KiB | passes | passes |
| files of a little over three chunks both ways, 64 KiB streams | one write times out: 67 to 70 s instead of moments | passes, one session |
| saved case, reads 2 ms longer (series j) | 6 of 30 fail, all 30 blocked | 30 pass, none blocked, also on 8f2b001 |
| random sequences, reads 2 ms longer | 60 pass, 2 blocked | 60 pass, none blocked |

The capacity of a stream makes the tests deterministic: no delay and no
repetition is needed. The mock network takes it from the test
(`MockNetwork::set_stream_capacity`); its default stays 64 KiB.

## 9. Permanent tests

| Test | What it holds |
| --- | --- |
| `transfer_model`: `the_saved_case_of_files_both_ways_ends_whatever_a_stream_holds` | the saved case, over streams of 64, 16 and 1 KiB |
| `transfer_model`: `transfers_over_streams_of_little_room_follow_the_model` | 16 random sequences over streams of 1 byte to 64 KiB |
| `transfer_model`: `transfers_between_two_runtimes_follow_the_model` | as before, 32 cases and every assertion; the original seed is saved in `transfer_model.proptest-regressions` and runs first |
| `transfers`: `files_sent_both_ways_at_once_never_block_each_other_whatever_a_stream_holds` | six sizes both ways with a chat message each way, over three capacities, whole, within a minute, on one session |
| `link`: `two_links_that_write_at_the_same_moment_over_a_stream_smaller_than_their_frames_both_finish` | the block itself, down to a stream of one byte |
| `link`: `a_peer_that_floods_a_write_it_never_reads_is_held_to_the_read_ahead_and_times_out` | the limit |
| `link`: `the_read_ahead_counts_only_what_no_receive_took_yet` | the limit counts what is unread, not what was taken already |
| `link`: `what_was_read_while_a_write_waited_is_received_before_the_end_of_the_stream` | order, and an end seen during the write |

Six faults in the new code (`mutation/faults.py`, `STAGE5A`), one of them
the code before the fix, were run on 8f2b001 with the library tests of
`monolith-core` and its tests `transfers`, `transfer_model` and `link`: all
six were caught, TR1, the old code, by six tests.

## 10. Functional checks

Every scenario of the brief, with the tests that hold it. All ran in the
final checks of section 11. TM is `tests/transfer_model.rs`, TR
`tests/transfers.rs`, RS `tests/transfer_restarts.rs`, TS
`src/transfers/tests/mod.rs`, all of `monolith-core`.

| Scenario | Tests | Result |
| --- | --- | --- |
| normal transfer | TR `a_file_is_offered_accepted_sent_verified_and_saved_whole` | passed |
| both directions at once | TR `files_sent_both_ways_at_once_never_block_each_other_whatever_a_stream_holds` (new) | passed |
| different sizes | the same, 1 byte to 9 chunks; TR `an_empty_file_is_sent_and_completed`; TM | passed |
| interruption and resumption | TR `a_transfer_resumes_from_what_the_receiver_holds_and_nothing_else` | passed |
| restart of the sender | RS `a_sender_that_crashes_after_its_offer_offers_it_again_and_resumes`, `a_sender_that_crashes_before_recording_the_completion_is_completed_again` | passed |
| restart of the receiver | RS `a_receiver_that_crashes_resumes_from_what_it_holds_durably`, `a_crash_at_any_step_of_receiving_shows_nothing_it_takes_back_and_the_file_completes_whole` | passed |
| network away for a time | TM (Tor goes and comes back); RS `a_receiver_stays_bounded_through_lost_sessions_repeated_offers_and_a_full_disk` | passed |
| a conversation closed and opened again | RS `a_transfer_goes_on_over_the_session_that_replaces_its_own`; TM (sessions closed by either side) | passed |
| cancellation | TR `a_cancellation_of_the_sender_is_told_once_and_stops_its_chunks`, `a_cancellation_of_the_receiver_is_told_and_what_crossed_it_is_discarded_within_the_window` | passed |
| rejection | TR `a_rejected_offer_ends_on_both_sides_and_is_never_offered_again` | passed |
| state kept after a restart | RS `an_offer_the_receiver_read_is_held_by_the_sender_after_a_crash_at_any_step`, `a_decision_the_sender_read_is_held_by_the_receiver_after_a_crash_at_any_step` | passed |
| state shown and state on disk | RS `what_is_shown_of_a_transfer_is_durable_and_no_crash_takes_it_back` | passed |
| no duplicates | RS `a_receiver_that_crashes_after_its_completion_acknowledges_it_again_with_one_file`; TM (one record a transfer, a received file reads back once) | passed |
| completion and temporary files | RS `a_staging_cut_short_by_a_crash_leaves_no_offer_and_no_blob`, `a_staged_file_made_again_for_a_transfer_cancelled_meanwhile_is_removed`, `a_deleted_identity_leaves_no_transfer_and_no_blob` | passed |
| not enough space | RS `a_full_disk_holds_the_transfer_until_it_is_resumed_or_the_hold_ends`; TS `accepting_needs_a_free_place_and_room_to_stage` | passed |

Most scenarios are held by tests of Phase 8 and later, which the stage
does not change; the one the defect touched, both directions at once, has
a new test. Each of the 22 tests named above was found passed, by name,
in the log of the workspace run of section 11 (`checks/scenario-tests.txt`
in the archive). They run over the simulated network. No private or
public Tor network was used.

## 11. Local checks

On Windows x86_64, on 8f2b001, the last commit of code, in a clean
worktree with a target directory of its own, two jobs and two test threads
(`verify.sh` in the archive). The commits after it change documents only,
none that a test reads.

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | passed |
| clippy, warnings denied, with and without the fixtures of `monolith-ui` | passed |
| workspace tests with the fixtures | 1858 passed, 0 failed, 3 ignored (two need the private Tor network, one is a measurement) |
| `cargo doc`, warnings denied | passed |
| release tests of the identity, the protocol, the session and the core | 1154 passed, 0 failed, 2 ignored |
| release build of the desktop client and the command line | passed |
| fuzz seeds replayed; fuzzing refused outside its harness | passed |
| `cargo deny`; `cargo audit` of both lock files (460 and 90 crates) | passed |
| vectors unchanged since da8f9c5 and e723e49; no `snow`, no `unsafe` | passed |
| Rust 1.87: check, and workspace tests without the fixtures | 1724 passed, 0 failed, 3 ignored |
| the faults TR1 to TR6 (section 9) | all caught |
| series j of section 6 on 8f2b001: saved case, 30 runs; random sequences, 60 runs | none failed, none blocked |

Not run, by the brief: fuzzing campaigns, benchmarks, the private or the
public Tor network, the remote CI (no push).

## 12. Residual limits

- Not checked over Tor. On a real path the sockets and relays between two
  peers hold more than 64 KiB, which makes the block rarer and does not
  exclude it: a side may write a window of about 252 KiB. The private
  network test sends a file each way at once (step 25) and belongs to 5B.
- The classical baseline (c9071fc) has the same defect (deduced: the write
  of a link there is the same). It is kept unchanged as a baseline, and
  every comparison of performance with it says so (`REGRESSION.md`
  section 3).
- The theoretical memory bound grew from about 163 to about 195 MiB,
  which the owner accepted. Stage 5D compares it with the memory measured,
  in normal use and with transfers in both directions at once.
- The limit of the read ahead rests on what a session of this product
  writes between two reads. Another implementation that wrote more without
  reading could still wait for this one, for at most 60 s a session.
- The property test still judges the end of a day, not each session. The
  new test with files both ways asserts that no session is lost.
- The precheck of the mutation lists names 15 older faults whose text no
  longer occurs in the code (CS8, CS13, CS14, CS32, CS61, CS67, CS80,
  CS103, CS104, CS121, UI11, UI58, FT41, V9, V13), in files this stage did
  not touch. The precheck at da8f9c5 names the same 15
  (`checks/stale-faults-at-da8f9c5.txt`): they predate this stage. A full
  mutation run would stop on them. Porting them is a required activity
  of 5C, before the full campaign; they were not changed in 5A.
- Unchanged: RC27 is an accepted exception, the reading of the QR codes
  with phones is PENDING USER VALIDATION, PQ-2 is open.

## 13. Acceptance

The owner accepted the stage on 2026-12-22, on the archive of 6b14f32, and
authorized the push of the branch and the remote CI
(`DESIGN_QUESTIONS.md` section 17.16). Two corrections followed that
review: the case of streams of 4 KiB in section 8 says f17.bin, as its log
does, not f18.bin; and the README of the archive named the faults TR1 to
TR5 where the run holds TR1 to TR6, which the supplementary archive
corrects. The commit 310a129, made after that archive, added to this
report the scenario tests found passed by name and the precheck of the
faults at da8f9c5.

## 14. Review archive

Outside the repository, `monolith-stage5a-review-<commit>.zip`: this
report, the diff and the history from da8f9c5, the logs of section 11, the
evidence of sections 4 to 8 (the original files of Stage 4.1 unchanged,
the traces, the logs before and after), the diagnostic tools, and
`MANIFEST.sha256`. All data in it is synthetic.
