# Mutation testing

A list of single faults in the checks that matter, and a runner that
applies them one at a time and runs the tests. Every fault has to make a
test fail, unless its entry says why it cannot. A fault in authentication
logic that no test notices blocks a phase (`docs/TEST_PLAN.md` section
14).

This is not an automatic mutation tool. Each fault is chosen for a rule of
the specification: a comparison removed, a bound moved, a check skipped, a
key kept.

## Files

- `faults.py`: the lists `PHASE1` to `PHASE8`, `PHASE7_WINDOWS` and
  `PHASE8_WINDOWS` of code built on Windows only, `STAGE3`, the rules
  that the integration of Protocol v1 wired into the product, and
  `STAGE4_1`, the checks of the recovery on the device. An entry
  names the file, the exact text to replace and its replacement, and what
  the fault means. `expect` is `"caught"` or the reason why the fault
  survives. `RETIRED` names the faults that no longer apply, each with
  its reason.
- `run.py`: the runner.
- `affected.py`: the faults a change can affect, for an incremental run.
- `test_run.py`: tests of the runner, with a small program in place of
  cargo: `python3 -m unittest discover -s mutation`.

## Running

    python3 mutation/run.py all 3
    python3 mutation/run.py stage3 1
    python3 mutation/run.py stage4_1 1
    python3 mutation/run.py stage5a 1
    python3 mutation/run.py phase8 3
    python3 mutation/run.py phase7 3
    python3 mutation/run.py phase7w 1
    python3 mutation/run.py phase8w 1
    python3 mutation/run.py phase6 3
    python3 mutation/run.py phase5 3
    python3 mutation/run.py phase4 3
    python3 mutation/run.py phase3 3
    python3 mutation/run.py phase2 3
    python3 mutation/run.py phase1 3
    python3 mutation/run.py all 3 H7 S1 S2

The first argument selects the list, the second the number of workers,
and any further arguments restrict the run to those faults. The runner
needs `git`, `cargo` and Python 3, and nothing else.

It works on copies of the committed `HEAD` under `mutation/work/`, one per
worker, each with its own target directory, so the working tree is never
touched and uncommitted changes are not tested. Before anything runs it
checks that every pattern occurs exactly once in its file, and that the
unmodified copies pass their tests. Then it checks that each copy builds
what it holds, on its own target directory: the unit tests of the
crates of the unmodified run pass, fail with fault X1 applied, and pass
again once the file is restored, with `monolith-protocol` built again. A fault is applied only
if the file then holds it, and every file is restored to its exact bytes
with a time newer than any build, so that cargo never runs the build of a
fault after it. A copy that fails one of these checks stops the run: the
build system, not the code, would decide the results after it. For each fault it runs the tests of
the crate that holds the fault and of every crate that depends on it,
with `--no-fail-fast`, so the result names every test that noticed. When
`monolith-ui` is among them, its `fixtures` feature is on, so that the
tests of the screens run in the states their fixtures build. The runner
runs on Linux and on Windows, with the same checks, outcomes and results
file on both (since Phase 7). The lists `phase7w` and `phase8w`, of
code built on Windows only, run on Windows only, and `all` leaves them
out: elsewhere their faults change nothing that is compiled.

The stdout and stderr of every cargo run go to files as they come, in
`mutation/work/logs/<list>-<commit>-<time>/`: `tree<N>-unmodified` for
the unmodified run of each copy, and the identifier of each fault. When
an unmodified run does not pass, the runner prints its exit code or that
it reached its bound, the tests that failed, those that ran for over 60
seconds, the errors of cargo and the `failures:` sections of the test
binaries, and stops. Until Phase 8 it printed only the last 3000
characters of the output, where the name of a test that failed before
the other binaries ran was lost.

Outcomes:

- caught: a test failed, or the run hit the timeout;
- survived: every test passed;
- invalid: the fault does not compile, which is a mistake in the list,
  or the run ended before any test ran for another reason (since Phase
  7: on Windows, a test binary another process still holds), which says
  nothing of the fault and is looked at by hand.

Caught counts any test that failed, also one the fault cannot reach. A
fault is caught only if a test that bears on it failed; one whose only
failures are tests that fail for another reason, such as a test stopped
by its own timeout under the load of the other copies, is counted as it
would be without them, and a fault expected to survive keeps that
outcome. The verification of Phase 7 found this: the exhaustive crash
tests of `monolith-core/tests/store.rs` ran into the 120 s bound of
`common::run` under four workers and failed in faults of any crate, so
B3, B4, Q14, Q18 and Q29 looked caught. They have a bound of their own
since (`EXHAUSTIVE_TEST_TIMEOUT`), with the message "the exhaustive
crash test did not end in time". The runner does not tell the two kinds
of failure apart yet (BL54).

The timeout is measured, not fixed: it is the slowest unmodified run of
a copy, twice over for each worker, and never less than 20 minutes. The
unmodified run itself has two hours. With Phase 5 the unmodified run
takes about 16 minutes on four cores, so a fixed bound of 20 minutes no
longer told a fault that hangs from tests that are slow because other
copies run beside them: a fault that survived could have been counted
caught. The log gives the unmodified run and the timeout, and marks
each fault that reached it.

The results go to `mutation/results-<list>-<commit>.json`. The exit code
is 0 if every fault had the outcome its entry expects, and 1 otherwise. A
full run of every list for Linux takes about a day with four workers on
eight cores (Phase 7); a fault caught only by the timeout takes the
whole of it.

When code moves, a pattern may no longer match. The runner then stops
before testing and names the entry; update the pattern so that the fault
stays the same fault.

When the code a fault changes is removed, or its rule takes a form the
fault cannot express, the fault goes into `RETIRED` with the reason, and
runs in no list. The runner refuses an entry of `RETIRED` that names no
fault, or whose fault still applies to the code: a fault that can run is
not retired. The switch to Protocol v1 retired 158 faults (see "Stage
3" below).

## Incremental runs

A change after a full run does not need every fault again, only those
whose outcome it can alter. `affected.py` selects them (since Phase 7):

    python3 mutation/affected.py HEAD mutation/results-*.json

It takes the candidate commit and results files of `run.py`. For each
fault the last file that has it gives its evidence: the outcome, the
tests that failed and the commit it ran on. It prints, for each list, the
faults to run again with the reason of each, and the `run.py` command
that runs them. A fault runs again when:

- no results file has it, or its entry in `faults.py` differs from the
  one its evidence ran with;
- the change from its commit to the candidate touches `Cargo.toml`,
  `Cargo.lock`, a crate manifest or build script, the toolchain file,
  `.cargo/config.toml`, `run.py`, or a file the rules below do not
  name;
- the change touches the code of a crate the tests of the fault build
  with, dev-dependencies included: its sources, examples (`cargo test`
  builds them), assets or proptest regressions;
- the change touches a test file of a crate whose tests run for the
  fault, and the fault survived, was caught by the timeout or without a
  failing test named, or was caught by a test of that file. A change to a
  module the test files share counts for every test file of the crate;
- the change touches a file a test reads outside its crate: the sources
  of every crate (`monolith-core/tests/structure.rs`), `docs/PROTOCOL.md`
  (the session vectors) and `fuzz/seeds/` (the seed tests). These are
  listed in `READERS` in `affected.py`; a test that starts to read
  another file is added there.

Documents, `deny.toml`, `.cargo/audit.toml`, `clippy.toml`, the CI
workflows, the fuzz targets, packaging, integrations, the network tests
under `tests/`, the verification outputs and the tests of the runner
change no outcome.

A test file is matched by the names of the functions it holds before and
after the change, helpers included, so a selection can only be wider than
needed. The faults a new test is written for are among those that
survived, and run again with it.

A full run of every list stays the baseline: at least once in each
phase, at its final verification, and whenever the selection names
everything. Results of an incremental run join the baseline's for the
next selection; the evidence of each fault is its newest result.

## Expected results

With Phase 8; every fault the final verifications of Phases 7 and 8 ran
had the outcome this table gives it:

| List | Faults | Caught | Expected to survive |
| --- | --- | --- | --- |
| Phase 1 | 45 | 43 | B3, B4 |
| Phase 2 | 99 | 95 | S15, S24, CAP2, CAP3 |
| Phase 3 | 71 | 68 | Q14, Q18, Q29 |
| Phase 4 | 123 | 123 | none |
| Phase 5 | 57 | 57 | none |
| Phase 6 | 160 | 160 | none |
| Phase 7 | 71 | 71 | none |
| Phase 7, Windows (`phase7w`) | 14 | 14 | none |
| Phase 8 | 79 | 79 | none |
| Phase 8, Windows (`phase8w`) | 1 | 1 | none |

720 faults, 711 to be caught, 9 expected to survive.

The final verification of Phase 8 (production code of `9851c24`, tests
and runner of `c90d5e5`, `docs/DESIGN_QUESTIONS.md` 15.5) did not run
every list. The full run on `9851c24` was stopped on the owner's request
after the Phase 8 list and 23 faults of the Phase 7 list; in its place
the owner approved targeted runs of the faults Phase 8 can affect:

| Run | Commit | Faults | Result |
| --- | --- | --- | --- |
| Phase 8, in two parts | `9851c24` | FT1 to FT79 | all caught; FT29 by the timeout alone |
| `phase8w`, `phase7w` (Windows) | `f7f8d81` | FT80, and the 14 of `phase7w` | all caught, each by a test that failed |
| Phase 7, first part | `9851c24` | HR1 to HR11, HR17 to HR28 | all caught, each by a test that failed |
| Gate B | `9851c24` | 84: a mutated text in a function `b93a10a..9851c24` edits (78), or a last catch only by tests in files it changes (6) | all caught; MR26 by the timeout alone, MR9 and HR31 by the timeout and tests that failed |
| Gate C | `c90d5e5` | 98: the 92 more whose killing tests are in changed files, MR25, K4, CS30 and Q1 (their last evidence was not a catch by named tests alone), and MR26 and FT29 again | all caught; MR25, MR26 and FT29 by the timeout alone, Q1 and CS30 by the timeout and tests that failed |

Of the 626 faults of Phases 1 to 7 for Linux, 203 ran on the candidate
and were caught. The other 423 did not run: the nine expected to
survive, and 414 whose killing test is in a file Phase 8 did not change
and whose mutated function it did not edit, so their last evidence, on
`740b671`, `ba12472` or `bbf1279`, stands. `f7f8d81..9851c24` changes no
code built on Windows only. Two exceptions to the rules of `affected.py`
were approved by the owner and are not runs: `c896861` changes
`run.py`, which selects every fault, and changes no production code and
no test; `c90d5e5` changes one test of `tests/transfer_restarts.rs`, and
of the 44 faults that file selects, 38 did not run again (the nine
expected to survive, MR9 and HR31, FT23 and FT36, which the changed test
caught with several others, and 25 caught by other tests of the file).

Each verdict of gate C was read against the whole output of its run and
the earlier evidence: every test that caught a fault before still fails
under it, a fault caught by the timeout is one where a binary that takes
0.2 to 109 s unmodified was still running at the end, and no fault was
caught by property tests alone.

In the final verification of Phase 7, on `740b671`, every list for
Linux ran with four workers, and MR36 survived: since P7-7 a dial that
fails for a record that is gone says nothing, and its test watched only
events. The test now also sees the stream of the attempt close
(`e6d5a75`), and MR36 was caught by it on `ba12472`. The six lists of
Phase 1 to 6 gave the same on `68ac655`, the verification of Phase 6,
the first five on `91bf22c`, that of Phase 5, and the first four on
`970316f`, that of Phase 4.

Phase 4 was closed on 2026-10-11, Phase 5 on 2026-10-14, Phase 6 on
2026-10-18, Phase 7 on 2026-10-24 and Phase 8 on 2026-11-11. From then
on the faults and the regression tests of Phases 1 to 7, and FT1 to
FT80, are a baseline to preserve: none is weakened without an explicit
design decision.

On `91bf22c` CS29 was caught by the timeout alone: under it the wait for
publication of `Peer::start` in `tests/runtime.rs` lasts hours, so its
four supervisor tests were not reached (they fail when run on their
own). On `68ac655` it still reached the timeout, but twelve tests of
`tests/front_end.rs`, which runs before `tests/runtime.rs`, failed
first. Since Phase 7 the wait is bounded (P7-13), and on `740b671` CS29
was caught without reaching the timeout. There MR9, MR25, MR26, CS30 and
Q1 still reached it; MR9, CS30 and Q1 also name tests that failed
before it. In the final verification of Phase 8 they did again, and
HR31 too, with `a_session_that_ends_with_its_record_announces_no_retry`,
which caught it within 601 s on `740b671`; what waited under HR31 is not
known, because the runner kept only the end of the output until
`c896861`.

K4 is caught by a doc-test: the `compile_fail` example of `LocalParty`
in `monolith-session/src/key.rs` compiles once the fault gives the type
a public constructor, and fails as it must. The runner reports it as a
non-zero exit with no failing test named, because it reads the names of
tests without spaces, and a doc-test is named by its file, its item and
its line. The catch is real; only the name is missing from the result.

The Phase 5 list, MR1 to MR57, covers the messaging runtime
(`docs/adr/0007-delivery-semantics.md` to `0009-session-manager.md`):

- acknowledgements: a message acknowledged before it is durable (MR1),
  recorded delivered when it is queued, when it is handed to a session or
  reported so when its session ends (MR2, MR29, MR30), an
  acknowledgement that delivers a message of another conversation or of
  another local identity (MR4, MR5), or counted on a session that no
  longer stands (MR17);
- deduplication: a message received again stored again, a deleted one
  taken in again (MR3, MR20);
- durability: queued messages not written, a delivery written as queued,
  a message reported queued before it is durable, a header of the message
  store that is not authenticated (MR6, MR15, MR16, MR18);
- lifecycle: a contact made again with the identifier of its earlier
  record, a scheduler that goes on after its record ended, the messages of
  a deleted identity kept, a conversation of a record of another remote
  identity accepted, a vault of version 1 not written with its new
  identifiers, an identity restored from its keys with the identifier of
  the deleted one (MR7, MR8, MR21 to MR24);
- sessions: the duplicate rule of `PROTOCOL.md` section 14 broken three
  ways (MR10, MR11, MR27), an idle session that never ends (MR25), a
  message whose acknowledgement does not come that keeps its session
  waiting (MR26), and a message in flight sent again on the same session,
  its acknowledgement then awaited from the last send (MR28);
- reconnecting and limits: attempts without a delay (MR9), a conversation,
  the queue of a contact or of an identity one past its bound (MR12 to
  MR14);
- diagnostics: message text in `Debug` output (MR19);
- the fixes of the reviews of the Phase 5 code (`docs/DESIGN_QUESTIONS.md`
  sections 12.4 and 12.5): a message offered or sent before it is durable
  (MR31, MR32), a session or a scheduler that goes on after a store failed
  (MR33, MR34, MR44), a dial or a scheduler a block or a deletion does not
  stop (MR35, MR36), a deleted message sent after the wait for the store
  (MR37), a session task aborted with its service that stays registered
  (MR38), delays that start again after a session that ended for want of
  an acknowledgement (MR39), a missing store made again without saying so,
  and a vault of Phase 4 taken beside a store with messages (MR40, MR41),
  what an interrupted creation of the store left that stops it from being
  made (MR42), a runtime dropped without a shutdown that runs on (MR43),
  more identities or sequences than a payload holds (MR45, MR46), a change
  of nothing that wakes every session (MR47), a message of an identity
  being deleted added after its messages were removed (MR48), a send
  left half done when its caller stops waiting (MR49), and a wait for
  durability that marks the outcome seen only after it looked at the
  state, and sleeps through an outcome published in between (MR50, in the
  shared `persist.rs` of Phase 4);
- the fixes of the review of those fixes (`docs/DESIGN_QUESTIONS.md`
  section 12.6): a failed vault refused as a closed identity, a deletion
  reported as a failed store, a failure reported only by what runs into it
  (MR51 to MR53), delays started again after an inbound session that timed
  out (MR54), a command a shutdown does not wait for (MR55), availability
  reported again without a change (MR56), and the end of an unregistered
  session that wakes every scheduler (MR57).

MR25 and MR26 are caught by the timeout of the runner alone, MR9 by the
timeout and a test that fails: each turns a loop of the runtime into one
that never waits, so with time paused the tests that wait for a session
to end wait for ever, as with CS30. MR28 survived the final verification
of `75ccf7c`: no test queued more while an acknowledgement stayed away
and looked at when the session ended. It is caught since by a test
written for it
(`docs/DESIGN_QUESTIONS.md` section 12.7).

The Phase 6 list, UI1 to UI160, covers the desktop client
(`docs/adr/0010-gui-toolkit-egui.md` to `0012-design-system.md`) and
what its reviews added:

- the UI model: a late answer or event of one identity taken for another,
  contacts of another identity kept, a confirmation that acts on the
  selection instead of the handles it captured, missed events not followed
  by a full read, drafts cleared by a refused send or by a send of another
  conversation, the state of a deleted identity kept, a dialog of one
  identity left open over another, a burst of events read one by one, an
  ended conversation or a request no longer listed acted on, an answer to
  no command in flight taken, and a failure told in its debug form (UI1 to
  UI14);
- secrets and diagnostics: the passphrase in `Debug` output, the card of a
  closed dialog kept, the undo history of a secret field or of the
  composer, the input method left on in a secret field (UI15, UI27, UI31,
  UI47, UI48);
- the boundary of the window: a request to open a URL that reaches the
  system, sessions coming and going that reach the window (UI16, UI21);
- the bridge: a request or invitation number taken for another identity,
  the references of one identity forgotten with another's, a number given
  twice, the answer of one command given for another (UI17 to UI20);
- files: a settings value that adds a line, Tor settings without a cookie
  file, a saved card that replaces a file, the size limit of a card file,
  a device read as a card (UI22 to UI26);
- the screens and the design system: a queued message marked delivered,
  a stock egui label, a sender's chosen name made the title of a request,
  a colour of a screen's own, a disabled or busy button that takes clicks,
  the keyboard reaching behind a modal, a modal closed while its action
  runs, a control that takes no input reacting to the pointer (UI3, UI28
  to UI30, UI32 to UI34, UI49);
- how a peer's text is drawn: a direction-changing character drawn as it
  is, an over-long grapheme cluster drawn whole, a collapsed message drawn
  in full (UI44 to UI46);
- the proof that the SOCKS endpoint is Tor's (`docs/THREAT_MODEL.md`
  adversary O): a dial without it, a proof that outlives its lifetime,
  any listed listener taken for the configured one, a failed dial or a
  lost service that leaves the proof standing, waiting dials that each
  make their own, a filter's answer taken as a proof, a status query that
  greets an unlisted endpoint, and the desktop that dials without the
  proof (UI35 to UI43);
- a card is not an invitation (`docs/DESIGN_QUESTIONS.md` P6-20): every
  contact or every added card said to carry an invitation, by the runtime
  or the bridge, "Add contact" closed after a plain card or kept open after
  the card of an accepted contact, the card typed kept once the contact is
  added, a plain card's contact said to wait for an acceptance, the
  waiting notice's button or "Show my card" that opens nothing, the own
  card that ignores the request mode, and a card file read that lands in a
  dialog whose contact was added (UI50 to UI61);
- closing and delivery: what was typed during a send cleared, or the sent
  text left in the draft, ended conversations counted as waiting, a session
  that saves nothing or messages not delivered that close without a
  question, a close agreed to that asks again, a close not cancelled, the
  window hidden while it asks, Close Monolith that does not close, the
  question not asked over an open dialog, shortcuts behind it, and the time
  of the next attempt counted from nothing, kept with nothing queued, said
  while Tor is down or never said again (UI62 to UI76);
- unblocking (P6-21): a handle of another identity or of an instance from
  before, the first blocked identity unblocked whatever the handle, every
  record listed as blocked, someone not listed unblocked, the blocked people
  of another identity kept, a late answer that reads the identity shown, a
  refused unblock told as done, a number kept for someone unblocked, a
  refusal told as unexpected, and the Unblock button of one row that acts
  on another or does nothing (UI77 to UI87);
- what a frame draws: a preview that reads a whole long message or loses
  its ellipsis, prepared texts kept for a message that changed or not made
  again when it is expanded, the state of a conversation whose messages
  were deleted kept by the window, the rows of the list not made again or
  keeping an old preview or unread count, the reader moved by older
  messages, a conversation that does not open at its newest message, every
  message laid out, a misplaced frame shown, a reader taken back to the
  bottom, initials for contacts without a name (UI88 to UI103);
- the window around the screens: shortcuts behind a question, Tor not
  checked again after missed events, a runtime thread that ends without
  waking the window, threads waited for while the window is still up, a
  card file swapped or linked in place of the one looked at (UI104 to
  UI110);
- what the screens say and ask: a draft cut by a queued send, an added
  card said as given rather than as kept, declining and unblocking without
  a question, a failed store said again, no Revoke after accepting through
  an invitation, a message being queued not counted before closing, a
  passphrase buffer that moves, a waiting contact said to wait for the
  wrong thing, invitations said to bring requests under Nobody, field
  errors not on their field (UI111 to UI123);
- the look and the keyboard of the design system: fingerprints in rows of
  six, initials on request cards and in the contact dialog, ended
  conversations marked as blocked, markers without words, wells without an
  edge, a narrow settings page, solid red triggers, messages cut against the
  bar, the drop zone, history kept by fields that must keep none, scroll
  bars, the sidebar edge and the composer in the Tab order, a sidebar edge
  or a bar that cannot be dragged, toasts over notices and dialogs, the
  blocked people out of view, the first screens without their mark, the
  switcher's card entry, the unblock question, rows brought into view, the
  requests entry, short first-start windows, the place of Close in the Tor
  details, card text that does not fill its lines, and boxes wider than
  their column (UI124 to UI160).

UI33 first removed the scrim's interaction and the modal layer together;
the scrim's own widget still shielded the pointer, so it survived. It is
now the modal layer alone, which lets the keyboard reach what is behind a
modal, and a test catches it.

A retry that goes around Tor has no fault: no crate outside `monolith-tor`
opens a socket (`docs/SECURITY_INVARIANTS.md` S1), and every attempt of
the runtime goes through `TorBackend::connect_onion`; a path around it
would be new code, not a changed check. The bound on the length of a
message is that of `ChatText`, which X1 and X2 of Phase 1 keep; the
runtime checks the text with it before anything is stored.

The Phase 7 list, HR1 and up (H is taken by the handshake faults of
Phase 2), covers the hardening of `docs/DESIGN_QUESTIONS.md` section
14:

- the dial plan during a rotation of the peer's key (P7-1): only the
  first card dialed, the next card dialed after a card that answered or
  after a failure of Tor, or after the attempt is over (HR1 to HR4);
- the words of a sender and names in sentences of the client (P7-2): the
  name a sender chose put in the caption of a request or in the sentence
  of the Accept dialog, a name drawn as the client's words, a name of the
  model made words of the client (HR5 to HR8);
- files of this computer (P7-3): an offline or cloud-only file held on
  the disk, a device name with an extension, a path resolved on a share
  taken as one on a drive (HR9 to HR11); and, in code built on Windows
  only and run there as the list `phase7w`: a link on the way followed, a
  card file not compared with the one looked at, a device name taken as a
  file, a cookie file or a data directory on another computer taken
  (HR12 to HR16);
- file messages on a runtime that transfers no file (P7-4): an offer
  ignored, a file message for a transfer never offered ignored, a
  rejected offer not remembered, the ended transfers kept without bound
  (HR17 to HR20);
- a store above a limit a later build lowered (P7-5): a queue or the
  store that ignores the lowered limit, a lowered window of forgotten
  messages not applied (HR21 to HR23);
- activity, probes and Pings (P7-6): an acknowledgement of nothing or a
  message held already that keeps a session open, the time a message is
  handled counted against the probe, the Ping of a probe decided
  forgotten, a Ping never answered that does not end the session, a
  second Ping while one is outstanding, a probed session whose key was
  retired meanwhile that wins (HR24 to HR30);
- records that end under a command (P7-7): a retry announced after a
  session or a dial when none follows, a block or a deletion that names
  its contact before its work runs, a send that queues for a record that
  ended while it waited for the vault (HR31 to HR34);
- rates (P7-8): each message rate of a contact not paced, a bucket of
  twice its burst, a new session that gives back what the last one took,
  the sessions a contact opens not counted, a session waiting for a token
  that does not end when it is closed, an ended record whose buckets stay
  (HR35 to HR43);
- a cookie file named in another case refused where files have no case
  (P7-11, HR45); on Windows only, a rename another process blocks tried
  once (P7-10, HR44) and the cookie file compared with case (HR46);
- what the runtime says (P7-12): an identity without a key reported
  stopped, a jitter that takes every byte, a send at shutdown said to
  have no identity, a send a shutdown cuts short or a failed random
  source said to be a failed store, a send at shutdown said nowhere by
  the desktop (HR47 to HR52);
- screens (P7-14): tag characters drawn as they are, white initials
  below 4.5 to 1 on a light avatar colour, a name field that takes more
  bytes than a name may hold (HR53 to HR55);
- "Check Tor" with the SOCKS proof on (P7-15): a SOCKS endpoint not tried
  said not to answer, a control endpoint that does not answer said to be
  Tor not running (HR56, HR57);
- the window (P7-16): its saved size divided by the zoom, a card saved in
  the home folder though it has a downloads folder (HR58, HR59);
- another identity's event and a refused place (P7-17): a contact of
  another identity accepting raises a notice over the one shown, a place
  named and refused at the start not said refused, a data folder refused
  explained as storage to unlock (HR60 to HR62);
- a message store that does not authenticate (P7-18): told as the
  vault's authentication by the core, or as a wrong passphrase by the
  runtime (HR63, HR64). A fault of `monolith-runtime` runs its tests and
  the desktop's;
- Enter while an input method composes (P7-19): it sends the draft while
  the composition lasts, in the frame of its commit, or after one begun
  and committed in its frame (HR65 to HR67);
- findings of the reviews (P7-23): a drive on a share looked at folder by
  folder, a session the scheduler waited on that ends without announcing
  the retry, a connect that dials on at shutdown (HR68, HR76, HR77); an
  Enter that commits an input method submitting a field, a commit after
  the input method stopped not ending a composition, Accept suggesting
  the copy drawn with marks, an offer to revoke kept once another
  identity is shown, the avatar of a request naming the sender to a
  screen reader, a preview told before the markers, a run of spaces in a
  name drawn whole, a chunk for a rejected offer discarded (HR78 to
  HR85); and on Windows only: a swapped card of the same size read, a
  name with a stream or a trailing dot taken, a card opened offline read,
  a card saved in a folder not of this computer, a cookie path not named
  as one taken, a downloads junction followed, a blocked removal tried
  once (HR69 to HR75). HR12, HR34, HR44, HR66, HR67, MR48 and MR54 moved
  with their code and keep their defects.

The Phase 8 list, FT1 and up, covers file transfer
(`docs/adr/0013-file-transfer.md`, `docs/adr/0014-transfer-staging.md`):

- the rules of a session (`exchange.rs`): the window of the sender
  widened, an acknowledgement that goes down, one beyond what was sent,
  one that is not a whole number of chunks, a chunk of any length, a
  chunk before an acceptance, a completion with bytes missing, every byte
  left allowed after this side ended a transfer, a completion that
  crossed a cancellation of this side dropped (FT1 to FT9);
- the state machine (`transfers.rs`): a completion with any digest that
  delivers, an offer above the size limit recorded, an offer of an
  identifier of zero bytes recorded, the pending and the active limits of
  a contact passed, room made from a record whose answer the peer may
  still need, an outgoing transfer that never stalls, the stall deadline
  written with every progress, a cancellation of an offer never seen
  told, the flag of a later answer cleared by the reading of an earlier
  one, an accepted transfer the sender no longer offers that never fails,
  a record of a contact of another identity kept when the installation
  opens (FT10 to FT21);
- the sessions (`runtime/transfer.rs`, `runtime.rs`, `blobs.rs`):
  progress acknowledged before the blob is synced, a completion
  acknowledged without being recorded, a full disk that fails the
  transfer instead of holding it, a held transfer that leaves its session
  open, a freed blob kept, what a Pong shows the peer read never
  recorded, the transfers of a blocked or deleted contact left, a dial
  for transfers alone followed by the next at once, a blob no record
  names kept when the installation opens (FT22 to FT30);
- staging and names: a save reader that does not check the digest, a
  scan that counts a segment that does not authenticate, a local name
  offered with the folders above it (FT31 to FT33).
- the barrier and saving a received file: a Pong that confirms what was
  written after its Ping, a save that could not write its file leaving
  its temporary file, a save whose source fails completed with what it
  gave (FT34 to FT36).
- the desktop client: bytes not known shown as 0, a file being prepared
  shown as offered, an offer to another identity told on the one shown,
  progress a later read answered kept over it, a file offered to a contact
  that has not accepted, a decision sent again while one runs, an attach
  button that takes no input said to take some, a transfer number under
  another record of its identity that names it (FT37 to FT44). FT40 and
  FT42 moved with their lines in FT-G and keep their defects.
- what the model and property tests of FT-G found, each as it was before
  its fix: a transfer shown in a state a crash can still take back, a
  stopped transfer its receiver was not told that cannot be removed,
  bytes the runtime no longer knows shown from an earlier event, a
  removal where the card offers none, a control character of a remote
  name drawn as itself, an event's bytes shown over a later read that
  says more (FT45 to FT50).
- the surfaces the earlier faults left uncovered: an offer, an answer to
  an offer or a cancellation written before it is durable (FT51 to FT53,
  the code as it was before FT-H fixed it), a receiver that completes a
  file whatever digest is declared, a transfer found under another contact
  record or another local identity, a cancelled transfer offered again as
  one that goes on, an acceptance with no room left to stage, a chat
  message that waits until no chunk is left, every segment of a blob
  sealed under the same nonce, a received file saved over another of the
  same name on Unix (FT54 to FT61);
- an offerer that writes chunks before the receiver's acceptance on the
  session, so from no offset the receiver gave (FT62).
- what the reviews of FT-K found, each as it was before its fix: a
  transfer cancelled while its file is verified answered with
  FileComplete, one cancelled and removed at once never ended on its
  session, the preferred session not woken when the duplicate that waited
  goes (by the probe or by its end), an offer of the peer under an
  identifier of this side recorded, a new offer not counted as made on its
  session, an offer written from a list read before the waits, a staged
  file made again for a transfer that ended meanwhile kept, a staged file
  whose removal failed after a failed staging never tried again, an answer
  or an acknowledgement that changed while it was made durable written as
  read, a suggested name that names a device the save refuses, a
  suggested place longer than a name may be, a long filename cut at its
  end in the model or on its card, a file the runtime said it saved shown
  received, a dialog of a transfer that ended left open (FT63 to FT79);
  and on Windows only, in `phase8w`, a name Windows refuses written whole
  before the save fails (FT80).

FT29 is caught by the timeout alone since `9851c24` (4088 s there, 2976
s on `c90d5e5`). It leaves the delay after a session for transfers alone
at zero, so the dial is repeated at once, and with time paused a loop
that never waits stops the clock, as MR25 and MR26 do. On `c90d5e5` the
run ended while `transfers_between_two_runtimes_follow_the_model`
(`tests/transfer_model.rs`) had run for about 42 minutes, against 85 to
109 s unmodified. The test that bears on the fault most directly,
`a_dial_for_a_transfer_alone_that_brings_no_progress_is_repeated_with_growing_delays`
in `tests/transfers.rs`, runs after it and is not reached. On `71d5c5a`
it caught FT29 within 729 s; the model tests failed there too, for the
defect of the model fixed in `ea4d2f0`.

The candidates of the Phase 8 brief (section 51), and what covers each:

| Candidate | Faults |
| --- | --- |
| offer before the sender's staging is durable | FT51 (the record); the blob is synced before the record is made (`a_staging_cut_short_by_a_crash_leaves_no_offer_and_no_blob`) |
| sender uses the original file after staging | none: the source is read once, into the blob, and dropped; `a_file_offered_by_its_path_is_sent_as_staged_and_saved_where_the_user_chooses` changes it after staging |
| receiver acknowledges the completion before it is durable | FT23 |
| digest check removed | FT10 (sender), FT54 (receiver), FT31 (save) |
| size check removed | FT5, FT7, FT11 |
| chunk offset check removed | FT2, FT3, FT4, FT6 |
| unknown identifier accepted | HR18 (a file message for a transfer never offered on the session), HR85, FT6 |
| transfer crosses a contact record | FT55, FT44 |
| transfer crosses a local identity | FT56, FT21 |
| cancelled transfer resumes | FT57, FT18 |
| block does not stop chunking | FT28 |
| recreated contact inherits a transfer | FT55, FT21 |
| completion marks the wrong transfer complete | FT10, FT55, FT56 |
| stale chunk of a session taken | FT6, FT8 |
| file chunks starve chat | FT59, FT1 |
| destination uses the remote path | FT33, and the faults of save names of Phase 7 |
| overwrite protection removed | FT61 (Unix; on Windows a hard link refuses an existing name, tested by `tests/export.rs`), FT35 |
| invalid filename in trusted prose | none: a card draws a file name on a line of its own, and the dialogs of a transfer carry it as a name of their sentence (`Prose::name`), never as the client's words; FT49 for the name itself |
| staging plaintext written | FT60 (one nonce for all), FT32 (a segment that does not authenticate counted) |
| resource limit disabled | FT13, FT14, FT58 |

HR17 to HR20, HR85, MR8, MR39, MR44, MR54, HR32 and HR76 moved with their
code in Phase 8 and keep their defects. The rules of version 1 that HR17
to HR20 and HR85 break now hold for an offer refused without a record and
for every transfer that ended on a session (`exchange.rs`).

The rules for a file of this computer and how it is opened moved, unchanged,
from the desktop client (`local.rs`, and `open` and `same_file` of
`files.rs`) to `monolith-storage/src/local.rs` in Phase 8, so that the files
of transfers are held to them too. UI110, HR9 to HR14 and HR68 to HR71
moved with them and keep their defects; HR71 removes the same check, which
names `held_here` without its module now. Their tests are still those of
the desktop that read and save card files, with those of the storage crate
(`tests=` in `faults.py`).

Since Phase 7 (P7-13) `Peer::start` in `tests/runtime.rs` waits a minute
of test time for the publication, so CS29 fails those tests within
about a minute instead of reaching the timeout.

The Phase 4 list, CS1 to CS123, covers the contact store and the vault:

- one decision about a card and no rollback: an older card of the active
  key that rolls the contact back, a stale card promoted, a conflicting
  card taken, the retired key accepted again, an import that judges a
  card apart from an admission, a newer key without a successor called
  stale, an import that makes a blocked identity a contact (CS1 to CS7);
- the store: a block or a deletion that leaves sessions standing, a
  session that no longer stands forgotten without being withdrawn, an
  operation on a copy of the record outside its lock, a confirmation
  without a contact, an import without a generation or returned before it
  is durable (CS8 to CS14);
- message 3: written before the admission is durable, without looking at
  the withdrawal, or before a contact slot is taken, and a contact
  session without a slot (CS15 to CS17, CS44);
- invitations and requests: the bound of the active set, a capability
  outside it, the quota per capability, revoking and discarding (CS18 to
  CS21);
- several identities: an isolation group shared between contacts, two
  identities with one key (CS22, CS23);
- strangers: the newest evicted instead of the oldest, a stranger that
  has spoken evicted, draining links without a bound, one slot more, an
  evicted stranger's message delivered (CS24 to CS28);
- the supervisor and rotation: a new key on publishing again, attempts
  without a delay, a switch or an end of rotation that is due at once,
  the pending successor dialed, a confirmed card dialed whatever key it
  states (CS29 to CS34);
- the vault: a write in place, a directory not flushed, a header not
  authenticated, KDF parameters outside the bounds, a passphrase not
  normalized, a directory others can reach, no single-instance lock,
  padding that is not zero, a contact stored twice (CS35 to CS43);
- the fixes of the review of the Phase 4 code (`docs/DESIGN_QUESTIONS.md`
  section 11.4): a write whose waiter is cancelled loses the vault
  (CS45), a deleted identity that is not closed, changes it in memory, or
  is published again (CS46 to CS48), a successor announced or a new key
  used before the step is durable (CS49, CS50), a snapshot without the
  lock of the map (CS51), an admission whose cancelled wait is never
  forgotten (CS53), a rotation ended before its switch is durable (CS54),
  and a failed write that withdraws nothing when no waiter is left
  (CS55). CS52, a decline that lets go of the map between its two slots,
  is caught by a test that takes a snapshot at a hook between the two
  slots; CS51 by one that looks, at a hook after every slot a snapshot
  reads, whether the snapshot still holds the lock of the map, whatever
  the order in which the map yields the slots;
- the closure of the review of the Phase 4 code
  (`docs/DESIGN_QUESTIONS.md` section 11.5): stored secrets in `Debug`
  output (CS56), keys the vault would refuse or a rotation to the same
  public key (CS57 to CS59), a deleted identity that signs, hands out a
  party, keeps its secret bytes, or takes what a late session or a
  waiting dial brings (CS60 to CS62, CS81, CS82, CS90), a session of one
  identity applied at another (CS63), what is shown or admits before it
  is durable: an invitation, its card, the successor card, a new identity
  (CS64, CS65, CS84 to CS86), the order of a request and the record of
  its sender (CS66, CS67), what a refused or slot-less admission recorded
  and the writes of a job (CS68 to CS72, CS88, CS89, CS92 to CS94), the
  withdrawal looked at before every write, a link whose write or receive
  was dropped (CS73, CS74, CS83, CS91), a publication when its identity
  is deleted (CS75, CS76), and the progress of one rotation counted for
  another (CS77 to CS80, CS87);
- a logical name taken for an object instance, and what the reviews of
  those fixes found (`docs/DESIGN_QUESTIONS.md` section 11.5, the last
  two tables): the identities of a closed installation that keep their
  authority (CS95), a handle of an invitation or a request that names no
  instance or no request (CS96, CS99), an announcement or a confirmation
  counted for a contact made again or on a session that no longer
  stands (CS97, CS98, CS110), a deletion that takes the identity of the
  same keys (CS100), a switch or an end decided for one rotation that
  changes another (CS101, CS102), an import or a block that takes out a
  request queued after it (CS103, CS104), a card for a capability
  revoked as it is made (CS105), a closed identity that shows a card it
  no longer answered with (CS106), the answering party outside the core
  (CS107), a card dialed of someone who is not a contact or that the
  dial plan does not name (CS108, CS111, CS112), a session that reports
  no capability for its request (CS109), what a link received made or
  changed by a caller (CS113), a wait that reports a failure for a
  generation that is durable (CS114, CS115), an acceptance or a new card
  that counts for a contact made again (CS116, CS117), what arrived
  applied twice (CS118), an announcement sent on another session or
  counted without being sent (CS119, CS120), a snapshot that lets go
  of the keys between its reads (CS121), what arrived on a link that
  ended counted until its record forgets the link (CS122), and a write
  started for what the job before has written and is about to publish
  (CS123). CS81 removes both checks of the
  closing on the path of a late session; the one in `apply` is a second
  line behind the one in `consider` (CS90) and is not shown on its
  own.

CS28 is caught by a test that evicts the stranger at a hook between
taking its first message and delivering it. CS30 is caught by the
timeout of the runner, with two tests of the supervisor that fail: with
no delay between attempts its loop does not end. CS17 lets a dial go on
without a contact slot, and the tests that expect `LinkError::Budget`
fail at once.

Phase 4 moved P1 to P3, H15, H16, Q25, Q26, Q30, CR1, CR2, CR9, CR18,
CR19, CR24 and CR35 to the code they test now, and removed CR36, CR37 and
CR38 from the Phase 3 list, which would be equivalent now: the admission
a link returns and the session it admits come from one decision of the
store, so reading one or the other is the same (CR36, CR37), and the
store keeps the withdrawal of a link only once the admission succeeded,
so ending it after a failed admission is a second line (CR38).

The Phase 3 list covers the no-clearnet and Tor boundaries (onion address
checks, SOCKS only, the onion name only, loopback endpoints and listener,
isolation), control authentication and the parser bounds, the publication
rules (no `Detach`, non-anonymous mode, key checks, ownership by the
control connection, `DEL_ONION`), the budgets and deadlines of the core,
and the checks the two Phase 3 reviews added (Q27 to Q32). For a fault in
`monolith-identity` or `monolith-protocol` the tests of `monolith-tor` and
`monolith-core` run as well.

The credential binding review added CR1 to CR21, and K2 to K4 and H16 in
the Phase 2 list. They cover the local party that only its own identity
key can make (K2 to K4), outbound admission against the state of the
moment and not of the dial (H16), a newer key without continuity, an
announcement through another key, the promotion and the retired key, the
pending card the user confirms or imported, a second statement at the
successor's epoch (CR1 to CR9, CR20, CR21), the withdrawal of a session
and a link and its end (CR10, CR12 to CR17, CR19), message 3 to a key
the contact has left (CR18), and the duplicate rule with credentials
(CR11). None is expected to survive. A doctest catches K4, so the runner
names no failing test for it.

The integration hardening added CR22 to CR38 and moved CR12, CR16, CR18
and CR23 to the code they test now; Q26 follows the code. They cover:

- message 3 only to a peer that may learn the local identity, read from
  the session and not from the admission returned beside it, with the
  withdrawal looked at before and during its write (CR18, CR22, CR36);
- the identity predicate on the proven key and not on the stale-card
  standing, an older card of the active key, and a proven key older
  than the announced successor (CR23, CR24, CR35);
- the deadlines of a session: an absolute frame deadline, the idle limit
  that bytes of a frame do not move, `UNKNOWN_FIRST_MESSAGE_TIMEOUT`,
  `UNKNOWN_SESSION_TIMEOUT`, the age limit without a complete frame, and
  a Close the session decided (CR25 to CR28, CR31, CR32);
- the one end of a link, which gives back its slot, after a deadline, a
  read error or a message that ends the session, refuses later calls,
  ends a pending send on a withdrawal, and reports a failed admission
  (CR16, CR29, CR30, CR33, CR34, CR38), and the slot of a stranger read
  from the session (CR37).

None is expected to survive. A slot for an outbound session whose
standing fell has no code to break: such a session is not made, which
CR18 tests. A stranger answered without a slot is Q30. A fuzz target that
compares accepted handshake messages with its transcript is not a fault
for this runner, which runs the tests; the seeds of a third party and of
another ephemeral key make such a target fail on its own corpus.

The final hardening added CR39, a link that ended and waits for its
stream again, and CR40, a dial refused before message 3 that loses its
admission, and moved CR12 and CR13 to the code they test now. Neither is
expected to survive. A send on a link that is over without the first
check is equivalent: the session refuses it and the link fails the same
way, so no fault is listed for it. The fuzz targets `handshake_initiator`
and `handshake_responder` assert again that a genuine message with one
byte changed is refused; their seeds hold such messages next to valid
ones of another ephemeral key. That assertion is not a fault for this
runner either.

No fault in authentication logic survives. The Phase 2 list covers each
check that the two reviews of Phase 2 added: the grace after the age
limit (S1, S2), the refusal in `set_transfer_active` (S7), `accept_sent`
and `request_sent` in `may_send` (S13, S14), the invitation comparison
(S16), where the invitation comes from (H13, H14), each call of `end()`
that drops the keys (S20 to S25), the all-zero secret key (K1) and
`OutboundPeer::admit` with its record (H15, H16).

Why these survive:

- B3, equivalent. The card inside a ContactRequest or EndpointUpdate is
  taken with the length of a card without capability, 171 bytes. A card
  whose flag announces a capability needs 187 and fails to decode before
  the check that refuses a capability is reached. The check stays as a
  second line.
- B4, equivalent. Without the early check of the endpoint count the same
  input is still refused, by `take()` or by `ContactCard::decode`.
  `take()` returns a slice and allocates nothing. Only the local error
  category can differ.
- S15, equivalent. A failed session has its logic in `Closed`, and one
  that made its Close is in `Closing`. The logic allows nothing there that
  `send()` could produce, so the two flags in `may_send` are a second line.
- S24, unreachable. The `Internal` path of `seal` is taken only if the
  Noise library refuses a length the frame encoder produces, which no test
  can arrange. `docs/CRYPTOGRAPHY.md` lists it.
- CAP2, not observable. The memory of a dropped value cannot be read
  without unsafe code, which the workspace forbids. The test checks that
  the type promises `ZeroizeOnDrop` and that `zeroize` clears it.
- CAP3, equivalent in result. A constant-time comparison is a timing
  property, which no test measures.
- Q14, equivalent. Tor sends nothing unasked; bytes that follow a reply
  stay in the socket and make the next reply fail, so the connection
  fails either way, one command later.
- Q18, equivalent. 88 characters ending in `==` always decode to 64
  bytes, so the length check of a returned key cannot fire.
- Q29, unreachable. `Endpoint` is opaque and only its validating
  constructors make one; the second check in the connection code cannot be
  reached from a test.
A survivor that is not in this list is a gap in the tests, or a check that
does nothing. Either is fixed before a phase is called done; F9 was such a
gap at the end of Phase 2, and in Phase 3 a handle that ignored control
loss before `accept`, a handshake without its deadline, and the dial and
listener-error paths of the core were; all have tests since. In Phase 4
the targeted run found three: a confirmation for an identity that is not
a contact (CS12), a dial without a contact slot (CS17), and a stranger
answered without a slot while evicted ones drain (Q30); all have tests
since. Some fixes of the reviews have no fault: the flush of the parent
of a new directory, which only a power loss would show; the erasure of
an outgrown encoder buffer and of the card, frame and passphrase buffers
of the review closure, which no test can read without `unsafe`; and the
handling of an admission that fails after it changed a record, which no
path reaches today.

## Stage 3 of Protocol v1

Stage 3 replaced the classical session with Protocol v1, and with it the
code that many faults of Phases 1 to 5 changed. In `faults.py`, 51 faults
whose code moved were ported to it, with the same meaning, and 158 were
retired, each in `RETIRED` with its reason: their code is gone with the
classical session, or the rule took a form the fault cannot express. The
rule each retired fault held is held now by a fault of `STAGE3`, by a
type, or by the tests that `docs/regression/stage3-tests.tsv` names.
`run.py` refuses a retired fault whose text still applies.

| List | Faults | Retired | Kept |
| --- | --- | --- | --- |
| Phase 1 | 45 | 25 | 20 |
| Phase 2 | 99 | 89 | 10 |
| Phase 3 | 71 | 24 | 47 |
| Phase 4 | 123 | 18 | 105 |
| Phase 5 | 57 | 2 | 55 |
| Phases 6 to 8, Windows lists | 325 | 0 | 325 |
| Stage 3 | 28 | 0 | 28 |

`STAGE3` plants 28 faults, V1 to V28, in the rules that the integration
wired into the product: the withdrawal of sessions and the findings of
the contact store (V1 to V5), the room kept for the user (V6), the pages
for a device behind its log (V7, V9), a session of another local
identity (V8), the kit checked against the head and a used kit (V10,
V11), the rules of rotation, abandonment and restore (V12 to V17), the
updates sent on running sessions (V18 to V20), the checks of a fetched
log (V21, V22), the Ed25519 half of a composite signature (V23), the
fetch after a dial that no message 2 answered (V24), the findings made
durable when a handshake ends on its pages (V25), the kit file of a
rotation (V26), and the quota of a contact's log and a credential that
did not fit as initiator (V27, V28). V24 to V26 were added with the
fixes of the defects the tests of Stage 3 found; V27 and V28 with the
tests of P14 that V5 showed were missing.

Three are expected to survive, as second checks:

- V1. The store withdraws a session only in `reconcile` and
  `withdraw_all`, which drop it from the entry in the same step, under
  its lock; `stands_for` then refuses it because no tracked session has
  its link, before the flag of the withdrawal is read.
- V9. The protocol session gives the pages of the local log only to a
  party that restores, so the check in the core is a second line.
- V21. `take_log` refuses a log of another identity with the same error,
  `VerifiedCredential::position` refuses a card of another identity than
  the credential, and no log of one identity holds a key state of
  another. The store finds the record by the card's identity, and the
  fetch binds its log to that identity.

Of the nine faults expected to survive before, B3, B4, S15 and S24 are
retired with the classical code; CAP2, CAP3, Q14, Q18 and Q29 are kept,
for the same reasons as before.

Runs of `STAGE3`, on Windows x86_64 with two copies, two jobs and two
test threads, on a machine shared with other work, on 2026-12-18:

| Run | Commit | Faults | Caught | Survived |
| --- | --- | --- | --- | --- |
| 1 | `a9947d9` | V1 to V25 | 20; V14 and V15 by the timeout alone | V1, V9 and V21, second checks; V5 and V22, gaps in the tests |
| 2 | `616048d` | V5, V22, V26, V27, V28 | all 5, each by a test that failed | none |

The unmodified run took 1738 s on `a9947d9`, and a fault was given
6952 s; on `616048d`, 1848 s and 7392 s. The code that V1 to V25
change is the same at `616048d`: after `a9947d9` only `kits.rs`, which
V26 changes, changed outside tests and documentation comments.

Run 1 found two gaps in the tests, filled since:

- V5. No test offered a responder a log that the vault had no room for.
  `c797a5b` tests it for both roles, for a fetch and for the quota of
  256 events, and adds V27 and V28.
- V22. No test fetched for a card the user imported beside the
  credentials held, with a log that stops before the card's event or
  parts from it. Without the check, a requested contact took the keys of
  such a log as its own. `616048d` tests it.

V14 and V15 were caught by the timeout alone: the test of S48 holds the
writes of the vault, and when an assertion fails before it lets them
go, the runtime waits for the write that is held.

The 51 ported faults and the other kept faults of Phases 1 to 8 were
checked to apply to the code (the precheck of `run.py`: every text
occurs once) and were not run in Stage 3. The targeted run of Stage 3 is
the list `STAGE3`. Running the ported faults, whose code Stage 3 moved,
is left to the verification of Stage 5, or to an earlier run if the
owner authorizes it.

## Stage 4.1 of Protocol v1

`STAGE4_1` plants 47 faults, RC1 to RC47, in the checks of the recovery
on the device (ADR 0021, `docs/STAGE4_1_RECOVERY.md` section 15,
criterion 20): who shows a restoring identity a head (RC1, RC2, the
observations O1 and O2), what a session of the backup party presents
and sends (RC3, RC4), the rule of fetches while contacts are pending,
after a restart too (RC5, RC6), the first round (RC7 to RC9), the show
and `shown` (RC10 to RC12), the drop and the conflict with itself
(RC13 to RC15), the confirmation in the core, the UI model and the
command line (RC16 to RC20), the digest of a removed contact (RC21,
RC22), the end of the wait and the change of keys (RC23 to RC27), the
backup request (RC28), the lists and the stage of a recovery in the
vault (RC29, RC30), what removing a contact that waits says first
(RC31, RC32), and the two guards of the end of the wait in the UI model
(RC33, RC34). Since the completion of phase B: the confirmation of new
connection keys of a contact in the runtime (RC35 to RC38), the UI
model (RC41 to RC44), the command line (RC45) and the list of the
desktop (RC47), a change of keys that goes on once a contact is removed
or the profile opens (RC39, RC40), and a move or the end that waits for
it (RC46). Every fault is expected to be caught but RC27.

`python3 mutation/run.py stage4_1 <workers>` runs them with the tests of
the crates each changes. The runs of the stage ran, for each fault, only
the test targets that check the recovery, two jobs and two test threads,
on a clean worktree of the commit under test: the library and the
tests `recovery`, `lifecycle` and `lifecycle_front_end` of
`monolith-core`, the tests of `monolith-ui-model` and of `monolith-cli`,
the library of `monolith-storage`, and the test `views` of
`monolith-ui` with the fixtures. The crash tests of `recovery_store.rs`
take five minutes more a fault, and were added only in a second run for
the faults the first left standing. The runner and its results are in
the review archive of the stage.

Runs of `STAGE4_1`, on Windows x86_64 with one worktree, two jobs and
two test threads, on a machine shared with other work, on 2026-12-20
(runs 1 to 3) and 2026-12-21 (run 4):

| Run | Commit | Faults | Caught | Survived |
| --- | --- | --- | --- | --- |
| 1 | `62640f2` | RC1 to RC32 | 29 | RC3 and RC4, a gap in the tests; RC27 |
| 2 | `40bb0ac` | RC3, RC4, RC27, RC33, RC34 | RC3, RC4, RC33, RC34 | RC27, a second check |
| 3 | `f665159` | RC35 to RC38 | RC35, RC37, RC38 | RC36, a gap in the tests |
| 4 | `272a8bc` | RC36, RC39 to RC47 | all ten | none |

RC3 and RC4 change the two functions a running session of the backup
party reads, and each alone kept the session quiet; `40bb0ac` tests each
on its own. RC27 is expected to survive: the step of the end of the wait
opens only while a contact waits (RC34) and details read again with
nobody waiting leave it (RC33), so the guard it removes is a second
check. RC36 shows new keys for a contact in conflict, and no test had a
record in conflict that still held new keys; `272a8bc` makes one. Run 3
was stopped during RC39 to free memory for other work; run 4 ran the
faults it had not judged. Between the commits of two runs in a row only
tests changed. Of the 47 faults, 46 are caught.

## Stage 5A

`STAGE5A` plants six faults, TR1 to TR6, in what a session does while a
frame it writes waits for room (`docs/STAGE5A_TRANSFER_RELIABILITY.md`):
it reads nothing (TR1, the code before the fix), reads past the limit
(TR2), reads again a stream that failed (TR3), loses what it read (TR4),
keeps the memory (TR5), counts what was taken as held (TR6). `python3 mutation/run.py stage5a <workers>` runs
them with the tests of the crates that depend on the core. On 8f2b001
they ran with the library tests of `monolith-core` and its tests
`transfers`, `transfer_model` and `link` only, and all six were caught.

## Adding a fault

Add an entry to the list of the phase that introduces the check. Keep the
replacement as small as the fault: one comparison, one bound, one call. If
the fault cannot be caught, say why in `expect`, and add the reason to the
list above.
