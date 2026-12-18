# Protocol v1, Stage 3: protocol and core integration

This document reports what Stage 3 did: the product now speaks Monolith
Protocol v1 and nothing else. It is written for whoever checks the work:
every claim names the code, the test and the command that support it. It
makes no claim that Monolith is secure. Passing tests show that the tests
pass. The independent review of PQ-2 is still required before Monolith is
called fit for sensitive communication (`IMPLEMENTATION_PLAN.md` section
5).

The conditions C1 to C10, the observations R1 to R6 and the test gaps L1
to L3 are those of the final review of Stage 2.1
(`MONOLITH_STAGE2_1_FINAL_REVIEW.md`, 2026-12-17, kept outside this
repository); the duties 1 to 19 are those of `STAGE2_1_HARDENING.md`
section 11; the ten groups of integration tests are those of section 12.5
of the independent audit of Stage 2.

Since this report was written (2026-12-18, at 9520cef): the owner
authorized the push of the 33 commits of Stage 3, which went to
`origin/implementation/protocol-v1` without force (abcb157..9520cef). The
remote CI ran on 9520cef as run 50349556066: 15 of 15 jobs passed at the
second attempt. The first attempt failed in one job only, shard 2 of 3 of
`p9s-windows-toolkit`, on its test M03, the intermittent failure of the
Phase 9 toolkit seen before in runs 46039151505 and 46077103912; Stage 3
changes no file of `tools/` or `.github/`, and the second attempt ran that
job alone, green. No commit was needed. The same day the owner authorized
Stage 4, the front ends. The rest of this report is as written before the
push: where it says that the remote CI has not run, read this paragraph.
The independent verification of Stage 2.1 stayed partial, and the
independent review of PQ-2 has still not been done.

## 1. Summary

- The product speaks Monolith Protocol v1 and nothing else. The
  classical session, its handshake over `snow`, the resolver, the
  classical card, credential, frames and states and the Ed25519 identity
  key are gone, in one commit (055f7a1); the exception for the advisory
  of `snow` had gone in Stage 2.1, with the fixed release. There is no
  dual mode, negotiation, fallback or migration.
- Both roles of the handshake, the fetch, the pages of the initiator's
  log and the answer behind the log are wired into the core through
  types that make the order of section 4 the only one that compiles:
  one `AuthenticatedSession` owns the keys and the peer's identity (C1),
  message 3 exists only after an admission (C2), the responder admits
  after authentication (C3), the pages change nothing before
  authentication but a conflict mark and an abandonment (C4, C5).
- The contact store keeps logs, credentials, conflict marks and the marks
  of logs not kept; the vault is format 2 and verifies every log it reads
  (C9); a vault of a classical build is refused from its first 10 bytes,
  unchanged (PQ-17). The secret of a kit that waits is in a file of its
  own, so a copy of the vault holds no rotation keys (S80).
- Rotation, abandonment and the restore from a backup are implemented on
  the device's side, with the kit checked against the head (C10). The
  screens are Stage 4.
- P13 and P14, as the owner decided them on 2026-12-17: deadlines that
  grow by stages up to 72 s and 79 s, and quotas of the vault (32 MiB, 4
  MiB for the user, 256 events a contact, local).
- The tests written for the reviews found four defects, all fixed with a
  test (section 17).
- The local checks pass (section 13). On `616048d`, the last commit
  that changes code: the workspace on Rust 1.95 (1664 passed, 0
  failed, 3 ignored) and 1.87 (1554 passed), the release tests
  of the three crates of cryptography, clippy, fmt and doc. The targeted
  mutation runs of the 28 faults of `STAGE3` found two gaps in the
  tests, now filled, and no defect of the product (section 14).
- Not done: the remote CI, the private Tor network test (Stage 5), the
  measurements of time, memory and size (section 19), and the
  independent review of PQ-2.

## 2. State of the repository

- Branch `implementation/protocol-v1`. Stage 3 started on abcb157 (the end
  of Stage 2.1, CI run 50060124453 green) and ends locally with this
  document. The last commit that changes Rust code is 616048d, which adds
  a test; the product code is the same since 2c7505d, but for
  documentation comments (0e3d63e). The baseline is the tag
  `baseline-classical` (c9071fc), which was not changed.
- Nothing was pushed, merged, tagged or released. The remote CI has not
  run on any commit of this stage: every result below is local, on
  Windows x86_64, on a machine shared with other work.
- Rust 1.95.0 builds and tests the workspace; 1.87 is the minimum version
  and is checked (section 13).
- Commits, oldest first:

  - aad019b Record the start of Stage 3 and correct the Stage 2.1 report
  - 63696d0 Hold a verified key event log and judge the pages offered to it
  - 816db91 Judge credentials and contact records under key states
  - 92503ad Add the messages, frames and session logic of Protocol v1
  - 89dc1bc Follow a log over one connection by the rules of each path
  - 65e03a6 Bind the v1 handshake, its identity and the session in one type
  - ae0c62f Correct the test of an event checked without its log
  - 3ff94b3 Let the deadlines of a log and a fetch grow by stages
  - b6e9caa Store the v1 records in the vault with quotas and waiting kits apart
  - 055f7a1 Switch the product to Protocol v1 and remove the classical session
  - 2eb3474 Rotate, abandon and end a restore with the recovery kit
  - 460c58d Test two sessions at once and a device on another branch
  - 2ecf241 Test that an abandoned identity closes its sessions itself
  - c2d30b0 Port the mutation lists to Protocol v1 and add the Stage 3 faults
  - 450cfab Fetch again after a dial that no message 2 answered
  - c15782e Keep what the pages proved when a handshake ends on them
  - a9947d9 Wait past the longest local retry when Tor comes back
  - 2c7505d Keep the kit of a rotation beside the kit that still waits
  - 040c37e Test that an abandonment and the logs taken by a dial or a fetch are atomic
  - 73e8e61 Test the debug output of cards and replayed handshake messages
  - 6c53117 Test that a copy of the vault holds no rotation keys
  - 4cb9792 Name the product tests of every invariant of Protocol v1
  - be9fe21 Bring the documents to the product of Stage 3
  - 0e3d63e Link only to public items in the documentation of the core
  - 78fb503 Record the dependency checks at the end of Stage 3
  - 2eeb2b6 Give every test of the baseline a row in the regression table
  - f10b5d4 Expect V1 to survive as a second check
  - c797a5b Test that a log or a credential that finds no room opens no session
  - 3670efa Record the checks that ran again on the tests of the quotas
  - 616048d Test that a fetch for an imported card must reach the key state it names
  - beb6c92 Record the checks on the last code of Stage 3
  - 5879121 Record the mutation runs of Stage 3

## 3. Architecture

The layers are those of Stage 2, now wired into the product. Each layer
decides what it can decide alone, and hands the rest up under types that
cannot be used as if it had been decided.

| Layer | Crate and module | What it holds |
| --- | --- | --- |
| Identity | `monolith-identity::v1` | composite signatures (ML-DSA-65 and Ed25519), key events, the verified log (`KeyLog`) and the rules a page is judged by, the recovery kit in both forms (`RecoveryKit`, `KitSheet`), transport public keys |
| Protocol | `monolith-protocol::v1` | the card, the credential and its verification under a key state, the credentials held of a contact (F1 to F5 under key states), the record of a remote identity (`HeldIdentity`: log, conflict, credentials, a waiting card, the mark of a log not kept), the following of a log over one connection (`follow`), the frames, the bodies (`EndpointUpdate`, `LogRequest`, `LogPage`), the session states with LogExchange, the limits |
| Session | `monolith-session::v1` | the hybrid handshake engine, the fetch, the transport secret keys, and the types of both roles up to one `AuthenticatedSession` |
| Storage | `monolith-storage` (`v1`, `kits`, `vault`) | vault format 2 with the payload of section 3.4 of `STORAGE.md`, the kit file, the check of a classical profile |
| Core | `monolith-core` | the contact store with logs and findings, the dial plan, the dial and the answer (`link.rs`), the own identity and its lifecycle (`identity.rs`), the quota of the vault, the runtime |

The classical session, its handshake, its card, its credential, its
frames, its resolver over `snow`, the Ed25519 identity key and its
fingerprint are gone (section 12). There is no mode that speaks both
protocols, no negotiation, no fallback and no migration: a profile of a
classical build is recognized by its first 10 bytes and refused unchanged
(PQ-17).

## 4. Flows

### 4.1 The dial

`link::dial` (`crates/monolith-core/src/link.rs`):

1. The plan (`dialplan::plan`). A record in conflict, abandoned or with a
   log it could not keep plans nothing and the dial ends with
   `LinkError::Ended`. A record that holds a card and no verified
   credential, whose active credential is not under the head of the log it
   holds, or whose last dial was not answered (section 4.4, check 2) is
   fetched first; then the authorized successor under the head and the
   active credential under the head are dialed, in that order, at the
   endpoint the user confirmed (duty 1).
2. The fetch (`OutboundFetch`, at most `MAX_FETCH_STREAMS` streams). Each
   answer is opened, checked against the identity expected and then
   against the card (`HeldIdentity::fetched`, C6), and what it verified is
   kept in one durable write before anything is dialed. An answer that
   shows a second history or an abandonment ends the record; one whose
   log does not fit is marked as not kept (P14).
3. The handshake. `HandshakeInitiator` writes message 1 and reads message
   2, which proves the dialed transport keys. Message 3 does not exist
   until `OutboundPeer::admit` has judged the record as it is after
   message 2 (C2, duty 12): only `OutboundAdmission::Granted` carries a
   `Message3`, and its admission is durable before the first byte of it
   is written. A withdrawal during the write ends it.
4. Message 4, then the pages of the initiator's own log (`OutboundLog`),
   then one `AuthenticatedSession`, which owns the cipher states and the
   credential of the peer together (C1, duty 11).

A dial that no message 2 answered, because the stream ended, its deadline
passed or Noise refused message 2, marks the active credential to be
fetched before the next dial (450cfab). That is how a contact of an
abandoned identity learns of it from a fetch (section 16.4, step 4).

### 4.2 The answer

`link::answer`:

1. `InboundStream` reads the first 56 bytes of every stream and tells a
   fetch request from a message 1 (C7, duty 16). A request is answered
   with the current credential, or the one retired last, at most
   `MAX_FETCH_REQUESTS_PER_STREAM` times; the length is checked before
   anything is read; the stream ends at its deadline (P13).
2. Message 1, message 2, message 3 and message 4. The claimed identity is
   shown only after the first frame confirmed the initiator's ML-KEM key
   (`UnconfirmedPeer`, `ClaimedPeer`).
3. The pages. `ClaimedPeer::follow` takes a view of the record as it is
   now and gives an `InboundLog`, which reads every page, their number set
   by the first, and verifies every event whatever is held (duty 2). After
   each page the core takes its findings and records them at once: a
   second history marks the record in conflict, and the abandonment of an
   identity held is stored, marks the record and withdraws its sessions,
   without a check of the credential (C4, C5, duty 14). Whatever ends the
   handshake after this point, what the pages proved is durable first
   (c15782e).
4. `InboundLog::authenticate` gives either an `InboundPeer` or a
   `ResponderBehindLog`. The second is a separate path (C8, duty 17): it
   writes LogPage frames of at most 64 events and a Close, and makes no
   session.
5. `InboundPeer::admit` applies section 6.2 to the record as it is then
   (C3, duty 13): the standing, the budget of the contact or of strangers,
   what the credential changes. The admission is durable before the
   session is used.

### 4.3 Sessions

A confirmed session carries `EndpointUpdate`, `LogRequest` and `LogPage`
besides the messages of the classical product. An update or a page is
offered to the log held; a longer log is taken in one durable write with
the credential under its head, a page that leaves the held log is asked
for again from earlier, and a second history marks the conflict. The
store withdraws every session whose credential no longer stands (S49). The
runtime sends an `EndpointUpdate` on every confirmed session once a
rotation or an abandonment of the local identity is durable, and an
abandoned identity then closes the session itself (2eb3474, 2ecf241).

### 4.4 Deadlines (P13)

The handshake ends 30 s after it started, and each complete, valid page
that another follows gives the next one 6 s more, up to 72 s. A fetch
ends 30 s after it started, and each answer that asks for another gives
the next one 7 s more, up to 79 s. The time is counted from the start of
the phase on a monotonic clock and never begins again; bytes move
nothing. The functions are in `monolith-protocol::v1::limits`, and the
session and fetch types apply them (`RESOURCE_LIMITS.md` section 4).
Tests with a simulated clock: `monolith-session` `v1::product::deadlines`
and `v1::product::stages`, and
`the_deadlines_grow_by_stages_up_to_their_maxima`.

## 5. Persistence and lifecycle

### 5.1 The vault (P14, PQ-17)

The vault is format 2; its payload is version 3 of
`crates/monolith-storage/src/v1.rs`. A log is stored as its events and
verified from its inception when the vault is read: no key state is read
on trust, and there is no decoder of a `KeyState` (C9, duty 18). Every
credential is verified under the event of the log it names, and the
records of contacts are rebuilt with `HeldIdentity::restore`.

The quotas of P14 are local and are checked when a change is made, not
when the vault is read (`crates/monolith-core/src/quota.rs`,
`RESOURCE_LIMITS.md` section 14.4): 32 MiB for the file, 4 MiB of it kept
for the user's own changes, 256 events a contact. A verified log that
does not fit is not kept and marks the record, which then opens no
session; nothing is cut, deleted or taken unverified.

A file that begins with the magic of a vault and format version 1 is a
profile of a classical build. It is recognized from its first 10 bytes
(`PROFILE_CHECK_LEN`) and refused; nothing is written to it.

### 5.2 The kit file (S80)

The secret of a kit that waits for the user is kept in a file of its own
beside the vault (`crates/monolith-storage/src/kits.rs`), so that a copy
of the vault is a backup that holds no rotation keys. A rotation writes
the kit file before the vault that names its new head; until then an
identity has two kits in the file, the kit of its head if it still waits
and the kit of the rotation, and when the file is next read the kit that
matches no head goes. The reader refused a second kit of one identity
until 2c7505d, so that a rotation made while the first kit still waited
left an installation that did not open; section 17 has the details.

### 5.3 Rotation, abandonment, restore

`LocalIdentity` (`crates/monolith-core/src/identity.rs`):

- A kit is read as a sheet (`ReadKit::Sheet`) or typed
  (`ReadKit::Typed`). A sheet must match the head by identity, sequence
  number and digest (`KitSheet::matches_head`, C10, duty 19); a typed kit
  by the head's commitment. A kit that an earlier event of the log
  committed to is a used kit and is refused as such.
- A rotation is signed only at the sequence number after the head the
  device holds, and never while the device restores, changes its
  transport keys, is abandoned, or holds the evidence of an event of its
  own at the next sequence number (S77). The event, the authority keys,
  the credential issued again under the new head and the new kit are one
  durable write, after the kit file; until it is durable the identity
  keeps answering with its old state and shows no new kit.
- An abandonment signs the terminal event with the kit, keeps the last
  credential, signs nothing more, sends an `EndpointUpdate` on every
  confirmed session and closes it, and answers fetches and no handshake.
- A device restored from a backup signs nothing until a contact has shown
  it its log (the pages of section 4.8), counts what each contact showed
  (`restore_progress`), refuses the kit of an event its contacts already
  hold as used, and ends the restore with a rotation under the last kit
  (`finish_restoring`, section 19.3).

## 6. Decisions taken in Stage 3

The decisions that P13 and P14 left to the implementation, and those the
specification leaves to the product, as they were taken. None changes
the specification.

- Retired transport keys, and the active keys of a card that was not
  fetched yet, are held as the transport commitment: a card states
  nothing else.
- Credentials compare equal by what they state, never by their signature
  (section 10.5); logs compare by the digest of their head; second
  histories by the digest of their event; pages by count and digests.
- A fetched, imported or accepted credential of the authorized keys
  refreshes the announcement only when the credential announced is under
  an earlier key state than the head.
- While a card stands for the active credential, a credential of the same
  keys replaces it.
- A card imported for a contact that holds a verified active credential
  waits in `imported` until its own credential is fetched and verified;
  the active credential keeps working meanwhile. A fetch made with the
  card held is judged as fetched, not as the user's import.
- A log is taken only if it holds the key state of the card that stands
  for the active credential; a fetch that stops part way keeps the
  verified part (`keep_progress`).
- The endpoint the user confirmed stays in the core's record of the
  contact, and only it is dialed. The plan dials the authorized successor
  under the head, then the active credential under the head; it fetches
  first when a card waits, the active credential is a card, the active
  credential is not under the head, or the last dial was not answered.
- Before the session is confirmed, a frame is one block, or the size of
  a page where a page is due; in LogExchange only the 8 sizes of a page.
- A page that would take a confirmed session past 64 events is not taken,
  and the session ends with Close. A LogRequest is sent only when none is
  outstanding, fewer than 8 were sent and 8 more events fit.
- The card of a ContactRequest states exactly the credential that
  authenticated the session.
- A restoring initiator accepts, after a first page, only another page
  that is due or Close.
- A page the responder cannot take still has every event checked alone;
  after a second history inside a page the rest of that page is not
  checked, and later pages are.
- The answer for an initiator behind its log needs a credential that
  names an event the initiator showed of itself, and a held log that goes
  further than its count.
- One responder entry per stream (`InboundStream`): message 1 always
  passes the check of the first 56 bytes, and both fetch tags are always
  computed.
- The pages of the initiator's log count in the frame and byte limits of
  the session on both sides.
- The card and credential of message 3 are shown to the caller only as
  the identity, after key confirmation, and as a credential once it
  verified.
- P14: a record keeps the head of a verified log that did not fit (count,
  digest, abandonment) inside the room the contact counts, and opens no
  session until it holds a log that reaches it (core
  `a_log_past_the_quota_of_a_contact_is_not_kept_and_the_log_held_stays_whole`
  and the three `..._finds_no_room_...` tests; V5, V27, V28). Every contact counts 7487
  bytes more than its encoding, the room of one event and of that mark,
  so the evidence of a second history or a terminal event always fits.
  One inequality decides: a change a peer causes, or a new contact, must
  leave the payload at most 28 MiB less 64 KiB; a change of the user may
  use the whole payload.
- P14: a rotation or abandonment that would not fit is refused before
  anything is signed.
- A dial that no message 2 answered, whatever ended it, fetches before
  the next dial (section 4.4, check 2; 450cfab).
- What the pages of a dial proved is durable before the answer ends,
  whatever ends it (c15782e).
- The kit file holds the kit of the head and the kit of a rotation of one
  identity, and one kit more than there are identities (2c7505d).

## 7. Conditions C1 to C10

| | Condition | Mechanism | Code | Tests |
| --- | --- | --- | --- | --- |
| C1 | One value owns the cipher states and the peer's identity, for both roles, with no `&mut Transport` | `AuthenticatedSession` holds the cipher states and the peer's `VerifiedCredential` in private fields; it is made only by the two handshakes, is not `Clone`, and the engine's `Transport` is private to the crate | `crates/monolith-session/src/v1/session.rs` (`AuthenticatedSession`); `engine.rs` is not exported | the three `compile_fail` examples of `AuthenticatedSession` (no clone, no access to the cipher states, no struct update); `concurrent_sessions_keep_their_own_keys_and_identities`; `two_sessions_at_once_bring_each_message_to_its_own_conversation` (core) |
| C2 | Message 3 only after the admission on the record read after message 2, held by the types | `OutboundPeer::admit` is the only way past message 2; only `OutboundAdmission::Granted` carries a `Message3`, whose constructor is private; the core makes the admission durable before it writes message 3 | `handshake.rs` (`OutboundPeer`, `Message3`); `link.rs` (`handshake`) | `compile_fail` examples of `OutboundPeer` and `Message3`; `message_3_is_made_only_for_a_responder_that_may_learn_the_local_identity`; `a_record_that_changes_during_the_handshake_is_judged_as_it_is_after_message_2`; core: `a_contact_imported_again_during_the_dial_gets_no_message_3`, `a_contact_deleted_or_blocked_during_the_dial_gets_no_message_3`, `keys_retired_while_the_admission_is_made_durable_get_no_message_3`, `pending_keys_do_not_receive_message_3`, `a_dial_whose_newer_credential_finds_no_room_opens_no_session`; structure test `only_the_contact_store_admits_a_responder_and_only_dial_writes_message_3`; mutation V28 |
| C3 | After `authenticate`, section 6.2: standing, budgets, promotions | `InboundPeer::admit` judges the record as it is then; the core then takes the slot of a contact or of a stranger, and the admission is durable before the session is used | `handshake.rs` (`InboundPeer::admit`); `link.rs` (`answer_on`); `contacts.rs` (`admit_inbound`) | `a_record_that_changes_while_the_pages_arrive_decides_at_the_admission`; core: `what_an_answer_without_a_slot_recorded_survives_a_restart`, `a_full_stranger_budget_evicts_the_oldest_silent_stranger`, `a_contact_is_never_evicted_for_a_stranger`, `a_block_that_races_an_admission_leaves_no_contact_session_standing`, `a_contact_whose_log_finds_no_room_opens_no_session_and_stays`; mutation V5 |
| C4 | Before authentication only a conflict mark and the abandonment of an identity held change; pages and credential durable before the admission | `InboundLog` gives findings (`take_finding`) and nothing else before `authenticate`; the core records each at once and makes it durable on every exit; the log and the credential are taken by the admission in one write | `handshake.rs` (`InboundLog`); `link.rs` (`record_findings`, `keep_recorded`); `contacts.rs` (`record_finding`) | `a_second_history_in_the_pages_is_a_finding_and_no_session`; `a_second_history_is_found_and_every_page_still_read`; core: `a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`, `taking_a_rotation_from_the_pages_of_a_dial_is_atomic`; mutation V3, V25 |
| C5 | Pages that abandon a held identity: store, mark, withdraw, close, without checking the credential | the finding of an abandonment is recorded before `authenticate`, which then refuses | `follow.rs` (`an_abandonment_is_found_only_for_an_identity_that_is_held`); `contacts.rs` (`record_finding`) | `an_abandonment_is_found_only_for_an_identity_that_is_held`; core: `an_abandoned_identity_signs_nothing_and_its_contact_ends_the_record`; mutation V4 |
| C6 | Every fetch answer compared with the identity expected, then with the card, before it is stored or dialed | `OutboundFetch` refuses the log of another identity; `HeldIdentity::fetched` checks the identity and that the log holds the card's key state before it takes anything | `crates/monolith-session/src/v1/stream.rs`; `crates/monolith-protocol/src/v1/contact.rs` (`fetched`) | `an_answer_with_the_log_of_another_identity_is_refused`; `a_fetch_takes_only_the_identity_and_the_page_it_asked_for`; `an_answer_that_is_changed_replayed_or_made_under_another_card_is_refused`; `a_fetch_for_an_imported_card_must_reach_the_key_state_it_names`; mutation V22 (V21 survives as a second check) |
| C7 | Responder's fetch: current and last retired credential, 8 answers a stream, told from message 1, length checked first, `FETCH_TIMEOUT` | `InboundStream::read_start` and `FetchAnswer` | `stream.rs` | `a_stream_gives_eight_answers_and_then_reads_message_1`, `a_request_under_the_retired_card_is_answered_with_the_current_credential`, `the_length_of_an_answer_is_checked_before_it_is_read`, `a_stalled_fetch_times_out`, `an_answer_holds_what_the_request_asks_for_and_nothing_else` |
| C8 | `ResponderBehindLog` sends only LogPage, at most 64 events, then Close; the initiator takes them only while restoring, as the first frames | a type of its own with no session; the protocol session takes such pages only when it restores | `handshake.rs` (`ResponderBehindLog`); `crates/monolith-protocol/src/v1/session.rs` | `an_initiator_behind_its_log_gets_its_events_and_then_close`, `only_an_initiator_behind_its_own_log_gets_that_answer`, `a_device_on_another_branch_gets_no_answer_behind_the_log`, `a_restoring_identity_takes_pages_only_as_the_first_frames`, `a_restoring_identity_takes_64_events_from_one_connection`; core: `a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit`; mutation V7, V9 (expected to survive: a second check) |
| C9 | Stored states are rebuilt from the log; no `KeyState` decoder | the vault stores events and verifies them from the inception when read | `crates/monolith-storage/src/v1.rs` | `monolith-storage` `v1::tests`; core: `a_restart_reproduces_the_durable_state_exactly`; there is no `KeyState::decode` |
| C10 | `KitSheet::matches_head` before a rotation with a kit read from its QR code | `ReadKit::checked` | `crates/monolith-core/src/identity.rs` | `a_sheet_that_does_not_name_the_head_signs_nothing`, `a_kit_of_another_identity_signs_nothing`; mutation V10 |

## 8. The duties of `STAGE2_1_HARDENING.md` section 11

| Duty | Met by |
| --- | --- |
| 1. The dialed credential under the head, not in conflict | `dialplan::plan` and `HandshakeInitiator::start` (`a_record_that_opens_no_session_plans_nothing`, `a_local_side_is_under_the_head_of_its_own_log`) |
| 2. Read and verify every page, then `authenticate` with the head of the own log | `InboundLog` (`pages_that_are_not_taken_are_verified_all_the_same`, `a_session_exists_only_after_every_page_was_written`) |
| 3. Conflict refused before `authenticate` and `answer_behind_log`; a state of the same log | `follow.rs` verdict (`a_device_on_another_branch_gets_no_answer_behind_the_log`) |
| 4. Rule 2 of section 11.6 for `OtherKeyState` with the log held | `Credentials` in `monolith-protocol::v1` (`a_credential_at_the_position_of_the_successor_that_says_otherwise_is_a_conflict`) |
| 5. Count the events of a connection | `follow.rs`, `session.rs` (`a_session_takes_64_events_and_then_ends_with_close`, `at_most_64_missing_events_are_sent`) |
| 6. One close for every error, and the timeouts of every state, initiator and fetch included | `link.rs` (`within`); `a_stalled_handshake_times_out`, `a_stalled_fetch_times_out`, the tests of `v1::product::deadlines` and `stages` |
| 7. Parse frames; before authentication only LogPage | `monolith-protocol::v1::frame` and `session.rs` (`nothing_is_accepted_before_authentication`, `a_frame_of_more_than_one_block_is_refused_before_confirmation`) |
| 8. Nothing in a fetch answer but log and credential | `an_answer_holds_what_the_request_asks_for_and_nothing_else` |
| 9. Classical session and `snow` removed at one switch | 055f7a1 (section 12) |
| 10. Regression row per test, and measurements | section 15; the measurements are deferred (section 19) |
| 11 to 19 | C1, C2, C3, C4 and C5, C6, C7, C8, C9, C10 above |

## 9. Observations R1 to R6

| | Observation | What Stage 3 did |
| --- | --- | --- |
| R1 | The transport and the peer's identity could be paired wrongly by a caller | One value holds both (C1). The initiator's `OutboundHandshake` keeps the credential it dialed and puts it into the session; the responder's comes from `authenticate`. `two_sessions_at_once_bring_each_message_to_its_own_conversation` (core `tests/runtime.rs`) |
| R2 | Message 3 could be written without an admission | Only `OutboundAdmission::Granted` carries a `Message3` (C2) |
| R3 | `ResponderBehindLog::encrypt` sealed anything | It has no such method: `next_frame` gives its pages, then Close, then nothing (C8) |
| R4 | A fetch answer was not bound to the identity expected | C6 |
| R5 | `KeyState` was written and never read back | No decoder: the vault stores events and verifies them when it is read (C9). Following a log is in `monolith-protocol::v1::follow`, beside the key state, as the review advised |
| R6 | `authenticate` consumed the state on failure | `InboundLog::authenticate` decides itself between a session and the answer behind the log (`Authentication::Peer` or `Authentication::Behind`), so the caller has nothing to choose first |

## 10. Test gaps L1 to L3 and the tests the reviews asked for

| Gap or group | Tests |
| --- | --- |
| L1: E2 with message 4 of the same session sent back | `with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed` (`monolith-session::v1`): message 4 of this session and of another, made-up bytes and the honest initiator's first frames |
| L2: a current credential whose named state is the head | `only_an_initiator_behind_its_own_log_gets_that_answer`: a credential of the head is authenticated, whoever sends it |
| L3: two sessions at once, two branches, a fetch answer of another identity | `two_sessions_at_once_bring_each_message_to_its_own_conversation`; `a_device_on_another_branch_gets_no_answer_behind_the_log`; `an_answer_with_the_log_of_another_identity_is_refused` |
| Review 4.3: a record changed between message 2 and message 3 | `a_record_that_changes_during_the_handshake_is_judged_as_it_is_after_message_2`; core `a_contact_imported_again_during_the_dial_gets_no_message_3`, `a_contact_deleted_or_blocked_during_the_dial_gets_no_message_3` |
| Audit 12.5, 1: E2 end to end | `with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed`; `a_credential_that_its_own_log_refuses_authenticates_nobody` |
| 12.5, 2: abandonment by session, dial and fetch; a zero commitment | runtime `an_abandonment_is_sent_on_the_session_that_runs_and_ends_it`; lifecycle `an_abandoned_identity_signs_nothing_and_its_contact_ends_the_record` (pages of a dial), `a_contact_learns_an_abandonment_from_a_fetch`; `an_abandoned_identity_answers_no_handshake_and_can_still_dial`; `an_inception_that_commits_to_nothing_is_refused` |
| 12.5, 3: duplicity from any peer, durable, sessions withdrawn | `a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`; `a_second_history_in_the_pages_is_a_finding_and_no_session`; `a_fetch_that_meets_a_second_history_is_evidence_and_no_log` |
| 12.5, 4: rollback; a restored device signs nothing until it knows its head | `a_contact_follows_a_rotation_and_knows_an_older_view`; `a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit`; `a_device_shown_a_second_history_of_itself_signs_no_event_there` |
| 12.5, 5: page shapes and limits | `a_page_asked_for_holds_every_event_it_can`, `a_page_at_the_end_of_the_numbers_has_a_shape`, `malformed_pages_are_refused_before_any_signature`, `a_log_of_more_than_64_events_needs_the_earlier_ones`, `a_session_takes_64_events_and_then_ends_with_close`, `logs_of_every_length_are_sent_and_read` |
| 12.5, 6: fetch | `a_request_under_the_retired_card_is_answered_with_the_current_credential` (a wrong card is read as message 1), `a_stream_gives_eight_answers_and_then_reads_message_1`, `the_length_of_an_answer_is_checked_before_it_is_read` |
| 12.5, 7: one behaviour for every handshake failure | `link::answer` ends every error through one `within`; `a_message_1_for_another_identity_or_other_keys_fails`, `handshake_messages_of_another_handshake_or_sent_back_are_refused`, `peers_that_are_not_contacts_see_the_same_bytes_whatever_the_reason` |
| 12.5, 8: self-dial and several identities | `a_party_does_not_dial_its_own_identity`, `an_initiator_does_not_dial_its_own_identity`; core `tests/identities.rs` |
| 12.5, 9: rotation during a session | `a_rotation_during_a_session_withdraws_it_and_the_next_one_stands`; runtime `a_rotation_is_sent_on_the_session_that_runs`; `an_update_holds_the_last_seven_events` |
| 12.5, 10: restore from a backup | `a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit`; `a_restoring_identity_takes_64_events_from_one_connection`; `a_copy_of_the_vault_holds_no_rotation_keys` |

## 11. Invariants and tests

No invariant was renumbered, and none was added: S73 to S82 were written
with the protocol, and Stage 3 gave each a mechanism in the product. Every
entry of `SECURITY_INVARIANTS.md` that said "product tests: Stage 3" names
the tests and the mutation faults that support it now (4cb9792). The
mechanisms of S73 and S79 name the types of the product's handshake.

## 12. What was removed

The switch (055f7a1) removed, in one commit:

- `monolith-session`: the classical handshake over `snow` (`handshake.rs`,
  `session.rs`, `key.rs`), the resolver that gave `snow` its primitives
  (`resolver.rs`), its test support and its tests (`tests/`).
- `monolith-protocol`: the classical credentials (`credential.rs`), the
  signed card of `card.rs`, and the classical frames, messages, states
  and session (`frame.rs`, `message.rs`, `state.rs`, `session.rs`).
- `monolith-identity`: the Ed25519 identity key as an identity and its
  fingerprint (`fingerprint.rs`); `key.rs` keeps the validation of
  Ed25519 points, which onion service keys need.
- The fuzz targets `contact_card`, `contact_card_text`,
  `handshake_initiator` and `handshake_responder`, with their seeds, and
  their fixtures `session_fixtures.rs`; the `v1_*` targets and
  `v1_fixtures.rs` replace them.
- 73 files in all were deleted, 48 of them seeds, and the classical parts
  of `card.rs`, `contact.rs`, `body.rs` and `limits.rs` of
  `monolith-protocol` and of `key.rs` of `monolith-identity` went with
  them.
- `snow`: from `Cargo.toml`, `Cargo.lock` and `fuzz/Cargo.lock`. The
  recorded `snow` handshakes stay as test data only:
  `monolith-session::v1::snow_vectors` replays them through the v1 Noise
  core, with no dependency on `snow`.

Nothing reads a classical profile: the vault of a classical build is
refused unchanged (PQ-17). Nothing negotiates, and nothing falls back.

## 13. Checks run

All on Windows x86_64, Rust 1.95.0 unless stated, with two jobs and two
test threads, on a machine shared with other work. None of them is the
remote CI, which has not run on any commit of Stage 3.

The commands and their results, in detail, are in `REGRESSION.md`
section 8.3. The tests of the workspace and of the release build,
clippy, fmt and doc ran on 616048d, the last commit that changes code;
the others on be9fe21, and what they cover changed after it only in
documentation comments and tests. In short:

| Check | Result |
| --- | --- |
| `cargo test --workspace --locked --features monolith-ui/fixtures` | 87 binaries and documentation runs: 1664 passed, 0 failed, 3 ignored (ignored at the baseline too) |
| `cargo +1.87 check --workspace --all-targets --locked` and `cargo +1.87 test --workspace --locked` | pass; 1554 passed, 0 failed, 3 ignored |
| `cargo test --release` of `monolith-identity`, `-protocol`, `-session` | 575 passed, 0 failed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings`; `cargo fmt --all --check` | no warning; passes |
| `cargo doc --workspace --no-deps --locked`, warnings denied | passes on 0e3d63e and 616048d (it failed on be9fe21, on links to private and removed items) |
| documentation tests and `compile_fail` examples | part of the workspace run |
| `cargo build --locked -p monolith-desktop -p monolith-cli` | builds |
| `bash tests/fuzz-seeds.sh` | the fuzz project builds with its lock file; 212 seeds of 26 targets replayed once, no failure (a replay, not fuzzing) |
| `bash tests/fuzzing-refused.sh` | both programs refuse `--cfg fuzzing` |
| `cargo deny check`; `cargo audit` on both lock files | pass; nothing reported |
| structure tests (`monolith-core` `tests/structure.rs`) | part of the workspace run |
| vectors (`docs/vectors/protocol-v1.txt`) | unchanged in Stage 3 (last changed in 154125c, 2026-12-07), and reproduced by the tests of the workspace run |

Not run: the private Tor network test (Stage 5), the toolkit job
`p9s-windows-toolkit`, whose files Stage 3 does not change, fuzzing
campaigns, and any measurement of time, memory or size.

## 14. Mutation

The lists of `mutation/faults.py` were brought to Protocol v1 (c2d30b0):
of the faults of the classical lists, 51 were ported to the code that now
holds the rule, and 158 were retired, each with its reason, because the
code they changed is gone; their rules are held by the faults of the
`STAGE3` list or by the types. The `STAGE3` list adds 28 faults, V1 to
V28, on the new rules of authentication and storage.

The faults, the two runs and the reasons of the three that survive are
in `mutation/README.md`, section "Stage 3 of Protocol v1". In short:

| Run | Commit | Faults | Caught | Survived |
| --- | --- | --- | --- | --- |
| 1 | `a9947d9` | V1 to V25 | 20; V14 and V15 by the timeout alone | V1, V9, V21 (second checks); V5, V22 |
| 2 | `616048d` | V5, V22, V26, V27, V28 | all 5, each by a test that failed | none |

The first run found two gaps in the tests, and no defect of the product:
no test offered a responder a log that the vault had no room for (V5),
and none fetched for an imported card with a log that does not reach the
card's event (V22); without that check a requested contact took the keys
of such a log. Both have tests since (`c797a5b`, `616048d`), and V27 and
V28 were added with the first. Three faults survive as second checks:
V1, a withdrawn session, which the store also drops from its entry; V9,
the pages of the local log, which the session gives only to a party that
restores; and V21, a card of another identity, which `take_log` and the
credential refuse the same way.

The 51 ported faults of the classical lists were checked to apply (every
text occurs once) and were not run: their run is left to Stage 5, or to
an earlier run the owner authorizes.

## 15. Regression against the baseline

`docs/regression/stage3-tests.tsv` has one row for each of the 1492
tests that `cargo test -- --list` lists at the tag `baseline-classical`,
with `monolith-ui` built with the feature `fixtures`, as the
`test-windows` job builds it; `REGRESSION.md` section 1 counted 1382
without that feature. Each row is

- UNCHANGED: listed on the candidate under the same package, target and
  name, with the same text of its function, blanks aside;
- ADAPTED: listed under the same name with its text changed, or renamed
  or moved with the same assertion; the note names where it went;
- REPLACED: the note names the test or tests that check what it checked;
- REMOVED: the note says why nothing checks it any more.

| Class | Tests |
| --- | --- |
| UNCHANGED | 1009 |
| ADAPTED | 362 |
| REPLACED | 110 |
| REMOVED | 11 |

By package, and the 11 removed tests with their reasons, in
`REGRESSION.md` section 8. The candidate lists 1667 tests with the same
feature. No test of the baseline left without a row, and each test a note
names is listed on the candidate. The 110 replaced tests are those of the
classical card, credential, contact rules, handshake, resolver and
session, whose subjects are gone; the note of each names the tests of
Protocol v1 that check the same thing.

## 16. Dependencies

- Removed: `snow` 0.10.3, from both lock files. No package was added.
  `Cargo.lock` has 454 packages (455 at abcb157, 445 at the baseline);
  `fuzz/Cargo.lock` 90 (91).
- Compiled dependencies of the workspace, normal, all targets: 374 (375 at
  abcb157); of `monolith-identity`, `-protocol` and `-session`: 48 (49).
- Dependencies added to crates, all already in the tree: `ed25519-dalek`
  to `monolith-tor` (the keys of the Onion Services that the in-memory
  backend publishes, which Tor makes in every other case) and, for tests
  only, to `monolith-core`; `monolith-session` to `monolith-storage`, for
  tests only (the transport keys of the credentials of the v1 records).
  `monolith-session` lost `snow`.
- No `unsafe` in Monolith: the workspace lint `unsafe_code = "forbid"`
  (`Cargo.toml`) applies to every crate.

## 17. Defects found and fixed during Stage 3

The tests written for the reviews' groups found four defects. Each was
reproduced before it was fixed, and each has a test and, where it is a
rule of authentication or storage, a mutation fault.

1. A dial that no message 2 answered did not fetch before the next dial,
   unless Noise had refused message 2 for other keys. A contact of an
   abandoned identity, whose responder closes after message 1, then
   dialed it again and again and never learned of the abandonment.
   Section 4.4, check 2, asks for the fetch whenever check 2 fails. Fixed
   in 450cfab; `a_contact_learns_an_abandonment_from_a_fetch`, V24.
2. What the pages of an initiator proved (a second history, an
   abandonment) was recorded in memory and made durable only on the way
   to a session; a handshake that then failed left it to the next durable
   write, and a restart lost it. Fixed in c15782e: the answer makes it
   durable on every exit after the pages.
   `a_second_history_marks_the_contact_in_conflict_for_good_and_ends_its_sessions`
   (the mark survives a restart), V25.
3. The kit file refused a second kit of one identity, which a rotation
   made while the first kit still waited writes: the installation did not
   open after the rotation until the kit was confirmed, and not at all
   after a crash between the two writes. Fixed in 2c7505d: an identity
   has at most two kits in the file, its head's and its rotation's.
   `an_identity_has_the_kit_of_its_head_and_the_kit_of_its_rotation_and_no_more`,
   `rotating_with_the_kit_is_atomic`, V26.
4. `a_queue_goes_out_soon_after_tor_comes_back_from_a_long_absence`
   (core `tests/runtime.rs`) waited 90 s of paused time, which is also
   the longest delay of a retry that reaches only the local Tor, with the
   jitter at its maximum. The retry and the end of the wait then fell on
   the same instant and the wait won, about once in a hundred runs; it
   failed once in the unmodified run of the mutation runner. Forcing the
   jitter to its maximum failed it every time. The test is the same at
   the baseline; it now waits a second beyond the longest delay, computed
   from the limits (a9947d9). The product was right.

## 18. Residual risks and open problems

- The independent review of PQ-2 has not been done. Nothing here replaces
  it.
- The independent verification of Stage 2.1 stayed partial, as the owner
  accepted; Stage 3 did not repeat it.
- Everything is local. The remote CI has not run on Stage 3, and Linux
  has not built or run it.
- The private Tor network test (`tests/tor-network`) has not run with
  Protocol v1; it belongs to Stage 5. The two tests that need it are
  ignored here as at the baseline.
- Nothing has been measured on the product: CPU time of the handshake and
  of the fetch, memory of a pending handshake and of a session, binary
  size, traffic and latency over Tor (section 19).
- The residual risks the specification states stay as it states them
  (`THREAT_MODEL.md` section 12.1 and adversary W of section 4, and the
  "Residual" lines of `SECURITY_INVARIANTS.md`): among them, a stolen kit
  is a takeover, and first seen is local where there are no witnesses.
- Three faults of `STAGE3` survive as second checks (V1, V9, V21),
  and the 51 ported faults of the classical lists did not run (section
  14).

## 19. Checks deferred

- The remote CI on the branch, when the owner authorizes a push.
- Measurements on an idle machine (`REGRESSION.md` section 3): the CPU
  time of both handshakes and of the fetch, peak memory, binary sizes, and
  `PENDING_HANDSHAKE_BYTES`. The state that waits for message 3 is 400
  bytes inline (`size_of`, Rust 1.95, x86_64); what it holds on the heap
  is not counted, because counting allocations needs `unsafe`, which the
  workspace forbids. The lab's 15.3 KiB stays the bound.
- Fuzzing campaigns of the `v1_*` targets on the code of Stage 3: only
  their builds and the replay of their seeds ran (section 13).
- The private Tor network test with Protocol v1 (Stage 5).
- The mutation run of the 51 faults ported from the classical lists
  (section 14), at Stage 5 or earlier if the owner authorizes it.

## 20. Duties for Stage 4

Stage 4 is the user interface of Protocol v1. Stage 3 started none of it.
The core gives the front end what it needs, and the front end has to show
it:

- the recovery kit that waits for the user: its sheet, its confirmation
  and its refusal, which leaves an identity that cannot rotate
  (`LocalIdentity::kit_sheet`, S80);
- the screens of `IDENTITY_LIFECYCLE.md` sections 5.3 and 8;
- the rotation, the abandonment and the restore from a backup, with the
  conditions of `IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3: a restoring
  identity, the contacts that showed it its log (`restore_progress`), the
  refusal of a used kit (`StoreError::UsedKit`) and of a kit of another
  head (`StoreError::WrongKit`);
- a contact in conflict, with the two events that prove it, and the only
  decision the user has, removing the record (S76);
- a contact whose identity was abandoned, and one whose log was not kept
  for lack of room, with the quota that applies (P14); the user's reserve
  of 4 MiB for removing contacts;
- the fingerprint of an identity, now the base32 of the identity, the
  digest of its inception (`Identity::to_full_fingerprint`,
  `to_compact_fingerprint`);
- refusing a classical profile with a message that says what it is
  (`StorageError::ClassicalProfile`), without touching it.
