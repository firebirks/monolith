# Protocol v1, Stage 4.1: the recovery on the device

This document reports phase B of Stage 4.1: the implementation of
ADR 0021 and of the design `STAGE4_1_RECOVERY.md`. A device restored
from a backup now finishes the recovery of an identity with its newest
sheet on its own, offline included, and tells each contact the identity
held of the new state only once a check of that contact allows it. The
completion of phase B adds the other side: a contact whose connection
keys changed, after a recovery or any change of keys it missed, is shown
the new keys with a code to compare, and its user confirms exactly
those, in either front end, with the conversation kept. It is written
for whoever checks the work: every claim names the code, the
test or the command behind it, and says which of five kinds of evidence
it rests on:

- *verified*: a test or a command ran and its outcome is given;
- *deduced from the code*: read in the code, not shown by a run;
- *incomplete*: shown in part, and the part that is not is named;
- *manual*: a check a person makes, with its state;
- *residual*: a limit that stays, by design or for later.

It makes no claim that Monolith is secure. The independent review of
PQ-2 has not been done, and stays required before Monolith is called fit
for sensitive communication (`IMPLEMENTATION_PLAN.md` section 5).

Scope, as the owner authorized it on 2026-12-20 (`DESIGN_QUESTIONS.md`
sections 17.12 and 17.13): the whole local implementation on the branch
`implementation/protocol-v1`, its tests, its documents and the review
archive, then the completion of phase B: P-4 (option C), the alignment
proposals of P-1 and P-2, criterion 15 and the register of sheets, the
atomicity of T1b and of the deletion of the identity, the record of the
intermittent failure of the transfer model, and RC27. Not covered: push,
merge, tag, release and Stage 5. On 2026-12-21 the owner approved the
completion and the alignments N1 to N3, and authorized the commit of
documents that applies them and the push of this branch alone (section
17.14). This report was finished before that push; the result of the
remote CI was added after it, in section 18.1. The reading of secrets on the Windows command
line is a separate proposal and is not part of it.

## 1. Summary

- **What changes for the user** (verified, sections 8 and 9). With the
  newest sheet and a backup at the identity's head, the recovery ends on
  the device: no contact, no network. The identity answers at once with
  new connection keys. Each earlier contact is told the new state at a
  check made after a first round of checks, or when the user ends the
  wait for it. A sheet that turns out to have been used is caught at the
  first check of a contact that holds the later move: if nothing was
  shown yet, everything made since the restore is undone and the user is
  told what that touched; otherwise the identity is in conflict with
  itself and the user is told.
- **What does not change** (verified, section 14): the primitives, the
  wire formats, the vectors (SHA-256 checked), the limits P12, the
  invariant S77, the Onion Service address, Rust 1.87, no `unsafe`, no
  `snow`.
- **The vault**: payload version 4 (section 7). A vault of Stage 4
  (payload 3) is read, and written as version 4 at its first change.
- **New connection keys at a contact** (verified, sections 8, 9 and
  15): the core, the runtime, the UI model, the desktop and the command
  line show a contact whose connection keys changed, with the connection
  code of the new keys, and confirm exactly the change shown, never on
  their own. The record and the conversation go on, and the queued
  messages of both sides are delivered. The same holds for a change of
  keys outside a recovery and for a card imported for an accepted
  contact (`PROTOCOL.md` section 11.4, rule 5). Criterion 9 now holds in
  the front ends too.
- **A move or the end while keys change** (verified, criterion 30):
  refused as before, and both front ends now say why before asking for
  the sheet, and which step ends the change.
- **A fault of liveness found and fixed** (verified, section 15): a
  change of connection keys could wait for ever for a contact the user
  had removed, and one due while the profile was closed did not end when
  it opened.
- **Tests**: 1731 test functions at e723e49; 1709 unchanged, 22 adapted
  with what they check, 0 removed, 121 added (section 10). The full
  run on 272a8bc: 1851 passed, 0 failed, and 3 ignored, the same three
  as at the end of Stage 4 (section 14).
- **Atomicity** (verified, section 9, criterion 13): the restore of a
  backup saved during a recovery (T1b) and the deletion of the identity
  are now stopped at every write as well, under every crash outcome.
- **Mutation** (verified, section 11): 47 faults planted in the new
  checks; 46 caught, each by a test that failed. RC27 survives as a
  documented second check (33 of the 34 faults of phase B, all 13 of
  the completion). The first run of the completion found one more gap,
  a contact in conflict that still held new keys (RC36), filled in
  272a8bc.
- **Approved and applied** (section 6.1): three alignments of normative
  texts with what is built, none changing a guarantee or a byte on the
  wire: N1, `PROTOCOL.md` section 19.3 (P-1), with a precision of wording
  the owner asked for; N2, ADR 0021 item 5 (P-2); N3,
  `IDENTITY_LIFECYCLE.md` section 8 (P-4). The owner approved them on
  2026-12-21, and the last commit of the stage applies them.
- **Open, not blocking** (section 15): a property test of the transfers
  of Phase 8 failed once, and has not failed since in 1152 new random
  sequences, on the code of this stage and at e723e49, nor in 243
  replays of its case; its cause is not found. Its evidence is kept, and
  finding its cause is a mandatory activity of Stage 5 before the first
  public beta (`IMPLEMENTATION_PLAN.md` section 5).
- **Manual and pending**: the physical checks of the printed sheet,
  PENDING USER VALIDATION (section 13); the remote CI, after a push the
  owner authorizes; PQ-2.

## 2. State of the repository

- Branch `implementation/protocol-v1`, local. Base of the stage: e723e49
  (end of Stage 4, pushed). Phase A ended at f11c851. Phase B is the
  commits after f11c851: the 18 of the table below, then the commits of
  the documents, delivered at 08a9a11 with the code final at 40bb0ac.
  The completion of phase B is the commits after 08a9a11, in the second
  table. The code is final at 272a8bc; the commits after it change
  documents and the regression table, and no file that is built.
- The completion was delivered at 7c5cbbb, with nothing pushed. The one
  commit after it applies the approved alignments N1 to N3 and changes
  documents only. Nothing was merged, tagged or released.
  `baseline-classical` is untouched.
- Every commit has author and committer `firebirks`, and no trailer.

| Commit | Step of the design (section 17) | What |
| --- | --- | --- |
| 8aabd92 | 0 | ADR 0021 accepted with the precisions of its approval; design and decisions updated |
| 0ff1499 | 0 | texts A to H applied to `PROTOCOL.md`, `SECURITY_INVARIANTS.md`, `IDENTITY_LIFECYCLE.md` |
| 56aec0d | 1 | a head counts only on a session the device opened with a contact of the backup (O1, O2) |
| 871c68e | 2 | payload version 4 of the vault |
| 59dd32b | 3 | the recovery finished on the device (T4), the pending contacts, the show at a check (T5, T5b) |
| 3e4003c | 4 | the drop (T6a) and the conflict with itself (T6b) |
| f8eee52 | 5 | no fetch under the old keys while contacts are pending |
| 0604cb1 | 6 | the confirmation before the first show (RD2) |
| 8951767 | 7 | the end of the wait, only by the user (T9) |
| 7a61779 | 8 | the first round and the schedule of checks in the runtime |
| 7735b06 | 9 | the marks of the last backup, the backup request, the check of a backup and a sheet |
| b663f58 | 10 | the UI model: states, words, confirmations |
| a78361a | 11 | the desktop: dialogs, notices, the check |
| 5a7774f | 12 | the command line |
| 032d61e | 13 | the text of the printed sheet |
| 6224ba7 | 10 to 12 | what removing or blocking a contact that waits says first (section 11.2), in the UI model, the desktop and the command line |
| 62640f2 | 14 | tests of the cases of section 7 and of a crash at every write |
| 40bb0ac | 14 | the tests that the targeted mutation showed were missing (section 11) |
| 0797dbe, 536bb21, 4ebccb8, 08a9a11 | 13, 14 | documents, regression table, the mutation runner and its list, this report |

The completion of phase B (`DESIGN_QUESTIONS.md` section 17.13):

| Commit | Point of the authorization | What |
| --- | --- | --- |
| 12388e5 | P-4 | the core and the runtime: the new connection keys of a contact (`ContactSummary::connection_change`), the connection code of an identity, `confirm_connection_change`, which refuses anything but the change shown |
| d190b6d | P-4 | a change of connection keys goes on once a contact it waits for is removed, and when the profile opens (section 15) |
| ed35963 | criterion 15 | a restored device makes no move of its own while contacts wait; a backup saved during a recovery, restored and finished again, meets a later event in conflict |
| e42f377 | atomicity | the restore of a backup saved during a recovery (T1b) and the deletion of the identity, stopped at every step |
| ffab0c0 | P-4, P-2 | the UI model and the desktop: the notice, the mark, the details, the review and its confirmation, the connection code of an identity, why a move or the end waits; the fuzz target and a seed |
| 40ae8e2 | P-4, P-2 | the command line: `contact keys`, the lines of `status`, `contact list`, `contact show`, `identity show`; why `identity move` and `identity end` wait |
| 7bae11a | P-2 | the row of a move shows no way on while it waits |
| f665159 | criterion 20 | the faults RC35 to RC47 of the mutation |
| 7210237 | P-4 | the confirmation through the bridge of the desktop, end to end |
| bea190c | P-4 | new keys that came with a card imported for an accepted contact, confirmed as shown and nothing else |
| 272a8bc | P-4, criterion 20 | a contact in conflict that still holds new keys waiting for it shows none, and none can be confirmed (the fault RC36, section 11) |
| ce3ca35 and the documents after it, to 7c5cbbb | all | the design, the decisions, the plan, the regression table and this report |
| the commit after 7c5cbbb | P-1, P-2, P-4 | the alignments N1, N2 and N3, approved on 2026-12-21, applied and recorded |

## 3. Traceability against f11c851

The owner approved the text of ADR 0021 committed in f11c851, with the
precisions of `DESIGN_QUESTIONS.md` section 17.12. What changed in the
normative documents after f11c851, and why:

| Document | Commit | Change |
| --- | --- | --- |
| `adr/0021-recovery-on-the-device.md` | 8aabd92, 0ff1499 | status accepted; section "Precisions of the approval" (RD11 option 2, RD12 option 1, RD13 option 1, the exceptions to "shown only at a check", pages that hold the rotation, the handshake under the new keys) |
| `STAGE4_1_RECOVERY.md` | 8aabd92 | the precisions carried into the design: section 4.2 points 3.1 to 3.4, section 4.6 (the lists, 16 sheets and 32 backups, times only), section 11.2 (the life of a digest), section 15 criteria 22 to 28 |
| `DESIGN_QUESTIONS.md` | 8aabd92 | section 17.12, the owner's decisions |
| `PROTOCOL.md` | 0ff1499 | texts A (section 19.3), C (4.8), D and E (11.4), F (18.2) |
| `SECURITY_INVARIANTS.md` | 0ff1499 | text B (S77, its mechanism; the invariant itself unchanged) |
| `IDENTITY_LIFECYCLE.md` | 0ff1499 | text G (sections 6.2, 6.3 and 8) |
| `STORAGE.md` | 0797dbe | payload version 4: the records of a recovery, the marks, the request, the digests and their life, the check of a backup and a sheet |
| `RESOURCE_LIMITS.md` | 0797dbe | section 14.4: the room of the state of a recovery, 6243 bytes per identity and 9 per contact |
| `THREAT_MODEL.md` | 0797dbe | the used kit with a backup behind it; the stolen backup; L2, L5, L7, L9, L10 and L11 in section 12.1 |
| `REGRESSION.md`, `regression/stage4_1-tests.tsv` | 0797dbe | section 10 and the table of every test |
| `STAGE4_1_RECOVERY.md` | ce3ca35 | the completion: section 4.3 (neither the end nor a move is asked while the change of keys runs, and what ends it), 4.5 (the words of the end of the wait), 4.6 (a drop lists one sheet), 4.7 (new connection keys at a contact), case 31 and cases 34 to 37, section 12, criteria 13, 15 and 25 split by what can be reached, criteria 29 and 30 |
| `DESIGN_QUESTIONS.md` | ce3ca35 | section 17.13, the decisions of the completion |
| `IMPLEMENTATION_PLAN.md` | ce3ca35 | the row of Stage 4.1; the cause of the intermittent failure of the transfer model, a mandatory activity of Stage 5 |
| `REGRESSION.md`, `regression/stage4_1-tests.tsv` | after ce3ca35 | the counts and the notes of the completion |
| `PROTOCOL.md` | the commit after 7c5cbbb | N1: section 19.3, what goes on which session in each of the two ways of a show |
| `adr/0021-recovery-on-the-device.md` | the commit after 7c5cbbb | N2: decision 5; the section "Alignments after the implementation" records N1 to N3 |
| `IDENTITY_LIFECYCLE.md` | the commit after 7c5cbbb | N3: section 8 |
| `DESIGN_QUESTIONS.md`, `IMPLEMENTATION_PLAN.md`, `STAGE4_1_RECOVERY.md` | the commit after 7c5cbbb | section 17.14, the decisions of 2026-12-21, and the references to them |

Unchanged since f11c851, as the authorization requires: the primitives,
the wire formats, the vectors, P12, S77 as an invariant, the Onion
Service address and every earlier decision. No text of the
specification was changed by the implementation: the precisions of
section 6 are within the approved texts, and each is stated for the
owner. The completion changed no normative text up to 7c5cbbb:
`PROTOCOL.md`, ADR 0021, `SECURITY_INVARIANTS.md` and
`IDENTITY_LIFECYCLE.md` were as at 08a9a11. The three alignments it
proposed were approved on 2026-12-21 and applied after it (section 6.1);
`SECURITY_INVARIANTS.md` is still as at 08a9a11.

## 4. What was built, by component

**`monolith-core`** (deduced from the code; each behaviour verified by
the tests of sections 8 and 9).

- `identity.rs`: the restoring identity counts a head only from pages or
  from a session it opened with a contact of the backup (O1, O2); T4
  finishes on the device with the newest kit, switches the change of
  transport keys at once, and marks every contact it holds pending, those
  added while it restored included (case 14);
  the backup party answers a pending contact with the backup's state and
  nothing newer; the first round, the checks, the show and its
  successor (P-1); the drop (T6a) and the conflict (T6b); the
  confirmation (RD2, `StoreError::ConfirmationDue`); the deletion that
  keeps a salted digest (D, R, T8); the end of the wait (T9); the marks
  of the last backup, the backup request and the read-only check of a
  backup and a sheet.
- `contacts.rs`: the pending mark on the record, the contacts of the
  backup, the heads shown, the counts of contacts added and removed
  since the last backup.
- `runtime.rs`, `runtime/lifecycle.rs`: the first round begins once the
  device is online; an attempt counts only if the device's Tor was ready
  when it began, and what it ended with (no answer, refused, answered,
  a later move); the schedule of checks; the commands of the front ends
  (the recovery, its confirmation, the end of the wait, the dismissals,
  the backup request, the check).
- `api.rs`: the plain values the front ends read (P-6), among them
  `ContactSummary::waiting`, set for a contact that waits in a recovery
  on this device.

**`monolith-storage`** (`v1.rs`): payload version 4 (section 7).

**`monolith-runtime`**: the passphrase and the file of the check are
handed over and forgotten (`zeroize`, already a dependency of the
workspace).

**`monolith-ui-model`**: the six states of section 4.2 with their
notices, the status of each earlier contact, the milestones, the
confirmation (box unticked, "Not now" the default), the end of the wait,
the notice of a drop with its lists, the summary, the backup request and
"Later", the check, and what removing or blocking a contact that waits
says first (`Model::removal_of_waiting`: what is kept of it while
others wait, or that nothing is kept for the last one, design section
11.2); every sentence in `words.rs`, without cryptographic
terms (test `the_words_of_a_recovery_name_no_cryptographic_term`).

**`monolith-ui`** (`dialogs/recovery.rs` and the shell): the dialogs and
banners of those states; the fixtures of section 12.

**`monolith-cli`** (`user/recovery.rs`): `identity recover` shows the
same states and words; the confirmation and the end of the wait go on
only on `yes`; `backup check` runs the check; `contact remove` and
`contact block` say first what is kept of a contact that waits.

**`monolith-desktop`** (`print.rs`): the instructions of the printed
sheet (section 13).

**Fuzzing**: the target `vault_payload` reads payloads 3 and 4 (new
seeds `recovered.bin`, `v3_one_identity.bin`, `v3_two_identities.bin`);
`ui_model_sequence` drives the new commands (seed `recovery.bin`).
Extended fuzzing is for Stage 5.

**The completion of phase B** (design section 4.7; each behaviour
verified by the tests of sections 8 and 9):

- `monolith-core`: `api::ConnectionChange`, the new keys of a contact
  as the user sees them (the connection code, whether they came with a
  card the user imported, whether the address changes, their key state
  and epoch); `ContactSummary::connection_change`, read from the pending
  successor of the record and never given for a contact in conflict or
  ended; `IdentitySummary::connection_code`, the code of the keys the
  identity answers with; `Runtime::confirm_connection_change`, which
  reads the pending successor again, refuses with
  `CommandError::NotTheChangeShown` anything other than the change
  shown, and confirms only that credential (`LocalIdentity::confirm_pending`,
  unchanged since Stage 3). The code is the first 15 bytes of the
  transport commitment (`PROTOCOL.md` section 11.1) in the base32 of
  the fingerprints, six groups of four. `runtime.rs`: a change of
  connection keys is advanced once a record is ended or removed, and
  when an identity is added at the opening of the profile (section 15).
- `monolith-runtime`: `Messenger::confirm_connection_change`.
- `monolith-ui-model`: `ConnectionChangeView`, `IdentityView::connection_code`,
  the command `ConfirmConnectionChange { contact, shown }`, the failure
  `NotTheChangeShown`, the flow `Flow::Connection` (its box unticked,
  ticked only while keys are shown, unticked again when the keys shown
  change, and the identity read again after `NotTheChangeShown`), the
  mark `SidebarRow::new_keys` and the words `NEW_KEYS_*`,
  `CONNECTION_CODE`, `not_while_changing`.
- `monolith-ui` and `monolith-ui-kit`: the notice in the conversation
  with "Review", the mark in the list (an icon of a key and the words
  "new keys to confirm", `RowStatus::NewKeys`), the line and the button
  in the details of the contact, the review dialog, the connection code
  in the settings of an identity, and the rows of a move and of the end
  that say why they wait (P-2); seven scenes (section 12).
- `monolith-desktop`: the bridge passes the command to the runtime and
  converts the views.
- `monolith-cli`: `contact keys <n> <c>` shows the change and confirms
  it only on `confirm`; `status`, `contact list`, `contact show` and
  `identity show` say what waits and show the codes; `identity move` and
  `identity end` say why they wait before asking for the sheet.
- Fuzzing: `ui_model_sequence` makes views with new keys, opens the
  review, confirms, answers `NotTheChangeShown`, and checks that the box
  is ticked only while keys are shown (seed `new_keys.bin`).

## 5. States and what the user sees

The six states of design section 4.2, in its order of precedence, each
read from the stored state alone, so that exactly one holds (verified:
`each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone`
in the UI model, and the view tests of section 9):

| State shown | Holds when |
| --- | --- |
| Identity in conflict | in conflict with itself (T3 or T6b) |
| Recovery undone | restoring, with the record of a drop (T6a) |
| Restore in progress | restoring |
| Recovered on this device | recovered, the first round not begun |
| Telling earlier contacts | recovered, the first round begun or over |
| Earlier contacts told | active, with the summary of a recovery not yet dismissed |

The status of each earlier contact (point 3.1), in the words of
`words::earlier_status`: "Update prepared, not tried yet."; "Tried
<date and time>: no answer." (or "the connection was refused", "it
answered, and still had the state of your backup", "it showed a later
move of this identity"); "Update sent. The contact has not used the new
keys yet."; "Confirmed by the contact.". "Update sent" holds only once
the successor was written on the session of the show, and "Confirmed"
only once the contact confirmed a session with the new keys (verified,
`each_earlier_contact_says_where_it_stands`). A contact the user stopped
waiting for is no longer listed: the summary counts it as no longer
waited for (P-3). Dates and times are given to the second.

The milestones (point 3.2) are told apart: the end of the wait
(`END_WAIT_DONE`), the end of the telling (`TELLING_DONE`), the end of the
change of connection keys, and the erasure of what was kept to reach
earlier contacts the old way, which is said only once the vault no
longer holds it.

## 6. Precisions of the implementation

None changes a guarantee; each is stated so that the owner can judge it.
Three of them led to an alignment of a normative text, which the owner
approved (section 6.1).

- **P-1. The successor of a show.** `PROTOCOL.md` section 19.3 said, until
  the alignment N1, that the show sends the events, the credential of the
  new key state and the successor on the session of the check. The
  contact that takes the rotation withdraws that session, made with a
  credential of the superseded key state (section 11.4), and refuses a
  successor sent on it. The events and the credential go on the check, with `shown`
  durable first; the successor goes on the session the device opens to
  the contact right after, with the old transport keys and the
  credential of the new key state, the second way of a show. The contact
  is no longer pending once the successor was written there. Nothing is
  shown before the first round, each show is made on a check of its own,
  and the session after the check carries nothing the contact does not
  already hold (verified,
  `the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`,
  `pages_that_agree_with_the_log_lead_to_the_show_on_the_session_right_after`).
  The text of section 19.3 and the code differed only in where the
  successor goes; the completion compared them again and proposed the
  alignment N1, now applied (section 6.1).
- **P-2. Ending the identity during a recovery.** RD2 lists the end of
  the identity among the operations that ask for the confirmation. While
  contacts are pending the change of transport keys is in progress, and
  the core refuses the end of the identity, and a move to new keys, until
  the change ends, as it has since Stage 3 for any change. Ending the
  change while contacts are pending is T9, whose confirmation lists them.
  So the end of the identity never needs a confirmation of its own. In
  phase B the front ends asked for the sheet first and then said
  "not now"; since the completion both say before anything is asked that
  the operation waits for the change of connection keys, and which step
  ends it: the end of the wait while earlier contacts wait, or every
  contact connecting with the new keys (design section 4.3, criterion
  30, `words::not_while_changing`). The design, the cases, the criteria
  and the words follow this, and so does ADR 0021 item 5 since the
  alignment N2 (section 6.1).
- **P-3. The summary after T9** counts as told only the contacts shown
  before the end of the wait; those still pending are counted as no
  longer waited for.
- **P-5. The marks of a backup saved before a drop.** Design section 10
  says that every backup saved since the restore "holds a recovery that
  was undone" after T6a. The device cannot tell it from the length of the
  log: it takes the longer log it found, which can be as long as the one
  undone (test `a_later_event_found_before_anything_was_shown_undoes_the_recovery`).
  The stage kept in the marks of the last backup has a fourth value,
  undone (code 3), written in the same write as the drop. It stays until
  the next backup is saved, after the notice is dismissed too. Payload
  version 4 was not released before this value; no other format change.
- **P-6. Plain values.** The values the front ends read (the status of an
  earlier contact, the marks of the last backup, the result of a check)
  are defined in `api.rs`, which a structural test keeps free of any
  type of the protocol (`a_front_end_reaches_no_authority`).

- **P-4. New connection keys at a contact**, an open problem of phase B
  (section 15), decided by the owner as option C and built in the
  completion: the confirmation through every layer, and the words of the
  end of the wait that say what the contacts then do (design sections
  4.5 and 4.7). `IDENTITY_LIFECYCLE.md` section 8 describes it since the
  alignment N3 (section 6.1).

### 6.1 Normative proposals, approved and applied

The owner approved N1, N2 and N3 on 2026-12-21 (`DESIGN_QUESTIONS.md`
section 17.14), and the commit after 7c5cbbb applies them. Each aligns a
normative text with what is built and tested; none changes a byte of a
structure or a message, a vector, a primitive or a limit, and none
weakens a guarantee. The proposals stay below as they were made at
7c5cbbb, "Current text" being the text at that commit; the outcome of
each is stated first.

| Proposal | Decision | Applied |
| --- | --- | --- |
| N1 | approved, with a precision of wording | `PROTOCOL.md` section 19.3, in the wording given after the proposal; not as proposed word for word |
| N2 | approved as proposed | ADR 0021, decision, item 5 |
| N3 | approved as proposed | `IDENTITY_LIFECYCLE.md` section 8 |

**N1. `PROTOCOL.md` section 19.3: where the successor of a show goes
(P-1).**

Current text (after the two ways of a check):

> On that session it sends the events after the contact's head, the
> credential of the new key state and the successor, as on any session
> after a rotation (section 11.4, step 5); then the contact is no longer
> pending.

Proposed text:

> On that session it sends the events after the contact's head and the
> credential of the new key state. The contact that takes them withdraws
> that session, which it admitted under the key state they supersede
> (section 11.4, "Following a rotation of the identity"), so the device
> sends the successor on the session it opens to the contact right after,
> with the old transport keys and the credential of the new key state, as
> on any session after a rotation (section 11.4, step 5); then the contact
> is no longer pending.

- Motivation. Section 11.4 says that following a rotation of the
  identity the receiver withdraws the sessions admitted as that
  contact's, and section 11.6 that a credential of a superseded key state
  opens no session. A contact that takes the events and the credential
  of the new key state on the session of the check withdraws it before
  anything else is read there, so a successor sent after them is never
  taken. Read literally, 19.3 asks for something a contact built to 11.4
  refuses. The implementation sends the successor where 11.4 lets the
  contact take it: the session right after, which is already the second
  way of a show in 19.3 (after pages that agree).
- Consequences. The contact stops being pending one session later than
  the current text says: once the successor was written on the session
  after the check, not once the check carried the events. Until then it
  holds the new key state with the old transport keys, the keys the
  device still dials it with (11.4, step 5). If the session after the
  check fails, the contact stays pending and is shown again at its next
  check (case 32,
  `a_show_broken_after_the_contact_took_the_new_state_is_made_again_at_its_next_check`).
- Guarantees affected. None weakened. The show is still made only at a
  check after the first round, with `shown` durable before the first
  byte signed since the restore leaves (ADR 0021 items 3 and 6). The
  session after the check carries nothing the contact does not hold
  after the check: the credential of the new key state, and the
  successor that 11.4 step 5 sends to any contact that has not promoted.
  Nothing is shown on a session the contact opened.
- Compatibility. No message, structure or order of bytes changes. A
  device that sends the successor on the check, as the current text
  says, loses it and its contact gets it on a later session of the old
  keys (11.4, step 5); two builds interoperate.

Applied text of N1. The proposal spoke of one course for both ways of a
check. Read after pages that agree, "the session it opens to the contact
right after" could be taken for a session beyond the one that follows the
pages, which the implementation does not open. The owner asked for the
two ways to be told apart, and the text applied is:

> In the first case the device sends on that session the events after the
> contact's head and the credential of the new key state. The contact that
> takes them withdraws that session, which it admitted under the key state
> they supersede (section 11.4, "Following a rotation of the identity"), so
> the device sends the successor on the session it opens to the contact
> right after, with the old transport keys and the credential of the new
> key state. In the second case the session opened right after the pages is
> the only one needed: the device opens it with the credential of the new
> key state, sends there its log (section 4.7), which holds the events
> after the contact's head, and sends the successor on that same session.
> In both cases the successor is sent as on any session after a rotation
> (section 11.4, step 5); then the contact is no longer pending.

- The first way, as built: `begin_show` writes `shown`, then the events
  and the credential go on the session of the check, and the runtime
  dials the contact again as soon as that session ends; the successor
  goes there (verified,
  `the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`).
- The second way, as built: pages that agree make `shown` durable; the
  one session dialed right after them presents the log and the credential
  of the new key state, and carries the successor (verified,
  `pages_that_agree_with_the_log_lead_to_the_show_on_the_session_right_after`).
- In both, `mark_announced` ends pending once the successor was written.
  The requirements on the check, the first round, the durability of
  `shown` and the end of pending are unchanged.

**N2. ADR 0021, decision, item 5: ending the identity (P-2).**

Current text:

> While contacts are pending and nothing was shown, the first operation
> the user asks for that would show the rotation (exporting the card,
> adding a contact that is not pending again, ending the identity,
> ending the wait) waits for the user's confirmation, which says what can
> then no longer be undone.

Proposed text:

> While contacts are pending and nothing was shown, the first operation
> the user asks for that would show the rotation (exporting the card,
> adding a contact that is not pending again, ending the wait) waits for
> the user's confirmation, which says what can then no longer be undone.
> The identity is not ended, nor moved to new keys, while its change of
> transport keys runs, which it does while contacts are pending (item 7):
> the user ends the wait first, or waits for the change to end.

- Motivation. The core has refused to end an identity, or to move it,
  while a change of transport keys runs since Stage 3, and a recovery
  always has a change running while contacts are pending: ending the
  identity can never be the operation that asks for the confirmation.
  The list names an operation the user cannot reach there.
- Consequences. None on behaviour: the code is already so, and the
  design (section 4.3), the criteria and the words follow the proposed
  text, since they describe the product.
- Guarantees affected. None. A pending contact is still shown nothing
  before the confirmation; the end of the identity, once the change has
  ended, reaches the contacts as before.
- Compatibility. Nothing on the wire.

**N3. `IDENTITY_LIFECYCLE.md` section 8: new connection keys of a
contact (P-4).**

Current text: section 8 ("What the user sees") lists a rotation of a
contact, a contact in conflict, an abandoned contact, its own identity
and a restored identity, and says nothing of new connection keys of a
contact.

Proposed text, a bullet after "An abandoned contact: marked ended.":

> - New connection keys of a contact (`PROTOCOL.md` section 11.4, rule
>   5): a notice on the contact that stays until the user confirms them,
>   or until they no longer wait; the connection code of the new keys, to
>   compare with the one the contact's device shows for its identity;
>   confirming takes exactly the keys shown, and closing or postponing
>   confirms nothing. Meanwhile messages wait on both sides. A contact in
>   conflict is never shown as new keys to confirm.

the bullet of its own identity ending "(section 5.3); and the connection
code of the keys it answers with, which its contacts compare when they
confirm new keys of it.", and the bullet of a restored identity ending
"; once the user ends the wait, each contact still waiting confirms the
new connection keys on its own device."

- Motivation. Stage 4.1 exposes the confirmation that `PROTOCOL.md`
  section 11.4 rule 5 requires and that ADR 0021 item 7 says the users
  of the contacts make. Section 8 is the user's side of the
  specification; without these words it reads as if a change of keys of
  a contact were never shown.
- Consequences. None on behaviour; the text follows the product.
- Guarantees affected. None: rule 5 is the guarantee, and these words
  say how the user meets it.
- Compatibility. Nothing on the wire.

## 7. The vault: changes and compatibility

Payload version 4 (`STORAGE.md` section 7; design section 11.1), for
each local identity:

- the record of a recovery, while a contact is pending: the backup's
  credential (5079 bytes), the head it rotated from, `shown`, the round,
  the salt, the salted digests of the pending contacts the user removed
  while others were pending, and the lists of sheets made and backups
  saved since the restore (at most 16 and 32, with the count of earlier
  ones; times only, no file name, path or destination, RD13);
- the record of a drop, until the user dismisses its notice;
- the summary of a recovery, until dismissed;
- the marks of the last backup saved from this device (time, the head,
  the connection keys, the stage of a recovery, contacts added and
  removed since);
- the backup request (none, asked, postponed);
- on each contact record, a byte of flags (pending, of the backup) and,
  in its reserve, the count of the head it showed.

Room (`RESOURCE_LIMITS.md` section 14.4): 6243 bytes per identity,
counted whether used or not, so T4 needs room only for its event,
checked before anything is signed; 9 bytes more per contact; 32 bytes
per digest, counted by the write that removes the contact, which frees
more than it takes.

Compatibility (verified):

- A payload 3 is read; a vault of Stage 4 is left as payload 3 until its
  first change, then written as 4
  (`a_payload_of_version_3_is_read_and_written_as_version_4`,
  `a_vault_of_stage_4_is_left_as_it_is_until_its_first_change`).
- Versions 1, 2 and 5 are refused
  (`another_version_or_a_repeated_record_is_refused`).
- Every byte of the new records is checked, and a state no recovery
  makes is refused (`every_byte_of_the_state_of_a_recovery_is_checked`,
  `a_state_no_recovery_makes_is_refused`).
- A backup is a copy of the vault: one saved by Stage 4.1 is payload 4
  and is not read by a client of Stage 4 (residual: there is no released
  client; the beta of the classical product is not distributed, ADR 0016).
- Neither the salt nor a digest appears in debug output
  (`debug_output_shows_no_secret`).

## 8. Functional cases

Each case of design section 7, with the tests that show it and the kind
of evidence. The tests are named by file:

- `rec`: `crates/monolith-core/tests/recovery.rs`;
- `store`: `crates/monolith-core/tests/recovery_store.rs` (a crash at
  every step of the write, under every crash outcome);
- `life`, `fe`: `crates/monolith-core/tests/lifecycle.rs` and
  `lifecycle_front_end.rs`;
- `model`, `model-life`: `crates/monolith-ui-model/tests/recovery.rs` and
  `lifecycle.rs`;
- `views`: `crates/monolith-ui/tests/views.rs`;
- `cli`: `crates/monolith-cli/src/user.rs`;
- `bridge`: `crates/monolith-desktop/tests/bridge.rs` (the bridge of the
  desktop against runtimes on the simulated network);
- `v1`: `crates/monolith-storage/src/v1/tests.rs`.

Every test named here passed in the full run of section 14. `identity`
is the module of tests in `crates/monolith-core/src/identity.rs`.

| Case | What it shows | Tests | Kind |
| --- | --- | --- | --- |
| 1 | no contact ever: finished on the device, Active; a contact added later does not unlock anything (O1) | `rec::a_restored_identity_with_no_contact_is_active_at_once`, `rec::a_backup_restored_with_no_contact_reached_is_finished_on_the_device`, `life::a_contact_added_since_the_restore_shows_no_head_by_its_admission`; front ends: `model-life::a_recovery_finishes_with_or_without_a_contact_and_shows_the_new_sheet_once_finished`, `views::a_recovery_names_the_sheet_to_use_and_stops_at_a_second_history`, `cli::a_backup_restores_a_profile_whose_identities_wait_for_their_recovery` | verified |
| 2 | none reachable: finished on the device, all pending, each shown at a check after the first round | `rec::a_backup_restored_with_no_contact_reached_is_finished_on_the_device`, `rec::the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`, `fe::the_first_round_counts_no_attempt_while_tor_is_not_ready` (finished with Tor not ready) | verified |
| 3 | some reachable at k: finished before or after they answer, same outcome | before: the tests of case 2; after: `life::a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit`, `fe::a_backup_restores_a_restoring_profile_that_recovers_with_the_last_sheet` | verified |
| 4 | backup behind, newest sheet of the move it lacks: refused (L1) | `rec::a_backup_behind_finished_with_the_newest_sheet_is_refused_with_nothing_written` (`WrongKit`, vault and kits file byte for byte the same) | verified |
| 5 | backup behind, a contact holding k+1 reachable: pages, then finished | `rec::pages_that_agree_with_the_log_lead_to_the_show_on_the_session_right_after`, `life::a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit` | verified |
| 6 | used sheet, no contact reachable, then one holding k+1: finished on the device (L2); dropped at the first check (T6a); the newest sheet finishes; with a contact added after the rotation shown first: T6b | `rec::a_later_event_found_before_anything_was_shown_undoes_the_recovery`, `rec::after_a_drop_the_newest_sheet_finishes_and_the_contact_never_marks_a_conflict`, `rec::the_rotation_is_dropped_whichever_contact_answers_first`, `rec::a_new_contact_shown_first_leaves_the_identity_in_conflict_and_it_goes_on_with_that_contact`; `store::undoing_a_recovery_is_atomic` | verified |
| 7 | used sheet, a contact holding k+1 answers first: `Used` | `life::a_restored_identity_learns_its_head_from_a_contact_and_rotates_with_the_last_kit` (`UsedKit` once the contact showed the later move) | verified |
| 8 | used sheet, only an inbound session from a contact holding k+1: nothing shown (O2); dropped in the first round | `life::a_session_a_contact_opened_shows_no_head_to_a_restored_identity`, `rec::an_inbound_session_from_a_contact_holding_the_later_event_shows_nothing_and_the_round_drops` | verified |
| 9 | sheet of another identity, or mistyped: refused | `life::a_kit_of_another_identity_signs_nothing`, `life::a_sheet_that_does_not_name_the_head_signs_nothing`, `fe::a_move_to_new_keys_shows_a_new_sheet_and_reaches_the_contact` (a mistyped sheet moves nothing); unchanged since Stage 4 | verified |
| 10 | the kit was declined: cannot rotate; stays Restoring and usable | `rec::a_backup_whose_kit_was_declined_stays_restoring_and_usable` | verified |
| 11 | device stolen, sheet safe: finished on the device; new contacts never see the old keys; each contact cut off from the thief at its show (L5 until then) | `rec::a_thief_with_the_old_keys_is_cut_off_from_each_contact_at_its_show` (the thief's device is the copy restored and never finished, which holds the stolen device's keys); `rec::no_fetch_under_the_old_keys_is_answered_while_contacts_are_pending`; the card shown is of the new keys (`rec::a_pending_contact_given_the_new_card_is_no_longer_pending_once_it_dials_the_new_keys`) | verified |
| 12 | thief rotated first with a copy of the newest sheet: dropped at the first check that meets its move (T6a); the sheet is `Used`; the notice says so | `rec::a_later_event_found_before_anything_was_shown_undoes_the_recovery`: the event the lost device signed with the same kit is the event a thief would sign, and the device cannot tell them apart; `UsedKit` afterwards and the record of the drop; `views::an_undone_recovery_lists_what_it_knows_and_says_what_it_cannot_know` | verified (the same transition; no separate thief in the test) |
| 13 | a contact whose keys for the identity changed after the backup refuses it and stays pending (L6) | `rec::a_contact_whose_keys_changed_after_the_backup_refuses_it_and_stays_pending`: the refusal is an admission with the standing `StaleCredential` (for that session the peer is not a contact), not a failed connection | verified |
| 14 | contacts added after the restore only: never count, not needed; pending if held at the rotation; shown after the first round | `rec::a_contact_added_while_restoring_never_counts_and_is_told_after_the_first_round`, `life::a_contact_added_since_the_restore_shows_no_head_by_its_admission`, `life::the_contacts_held_when_the_user_marks_a_restore_are_those_of_the_backup` | verified |
| 15 | one backup on two devices: the second to check a contact the first told drops (T6a) and restores at the head whose sheet the first printed | `rec::one_backup_finished_on_two_devices_drops_the_second_at_a_contact_the_first_told` (and the sheet the first device printed finishes there); the T6b branch is the mechanism of `rec::a_later_event_found_after_something_was_shown_puts_the_identity_in_conflict` | verified |
| 16 | a contact of the lost device added again while restoring: its pages count; the used sheet is `Used` | `rec::a_contact_of_the_lost_device_added_again_while_restoring_gives_pages_and_the_used_sheet_is_used` | verified |
| 17 | the same contact added again after the rotation: the confirmation first; then it marks a conflict (L7) | `rec::a_contact_of_the_lost_device_added_again_after_the_rotation_asks_first_then_marks_a_conflict` | verified |
| 18 | a pending contact deleted while another is pending, added again: pending again, no confirmation, digest removed (R) | `rec::a_pending_contact_removed_while_another_waits_leaves_only_a_digest_and_is_pending_again`, `rec::the_payload_keeps_only_the_digest_of_a_pending_contact_removed_while_another_waits`, `rec::an_operation_that_would_show_the_new_state_waits_for_the_confirmation` (asks nothing); `store::removing_a_pending_contact_while_another_waits_is_atomic`, `store::adding_again_a_contact_removed_while_another_waits_is_atomic` | verified |
| 19 | a backup saved while Recovered, restored: T1b; finishing is a new rotation; the pending ones checked with the older backup party; a later event is T6b, never a drop | `rec::a_backup_saved_while_contacts_are_pending_keeps_them_pending`, `rec::a_digest_survives_a_restart_and_a_backup_restored_and_goes_with_the_identity`, `rec::a_later_move_made_elsewhere_is_not_taken_and_shows_nothing` | verified |
| 20 | the user shows the card first: the confirmation; declined, nothing written or shown; confirmed, `shown` set, no later question | `rec::an_operation_that_would_show_the_new_state_waits_for_the_confirmation`, `rec::an_operation_refused_for_the_confirmation_leaves_the_vault_byte_for_byte_the_same`, `rec::the_confirmation_is_kept_across_a_restart`, `store::confirming_a_recovery_is_atomic`; `model::an_operation_that_would_show_the_new_state_asks_first_and_not_now_sends_nothing`, `model::a_confirmation_given_is_written_then_the_operation_is_asked_again`, `views::the_questions_of_a_recovery_start_on_the_way_out_and_go_on_only_once_ticked`, `views::a_recovery_on_this_device_says_who_is_told_and_asks_before_showing_it`, `cli::a_recovery_with_a_contact_waiting_asks_yes_before_it_shows_and_before_it_stops_waiting` | verified |
| 21 | a new contact, then another: one confirmation, at the first | `rec::no_confirmation_is_due_without_a_contact_pending_or_once_one_was_shown`, `model::a_confirmation_given_is_written_then_the_operation_is_asked_again`, the CLI test of case 20 (asked once) | verified |
| 22 | none ever reachable: the round ends after one counted attempt each; the identity works; the user deletes them or ends the wait | `rec::the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`, `rec::the_first_round_leaves_out_deleted_contacts_counts_refusals_and_lets_a_new_contact_talk`, `rec::the_change_of_keys_never_ends_by_itself_while_a_contact_is_pending`, `fe::a_pending_contact_is_checked_again_on_its_schedule`; `store::the_end_of_the_first_round_is_atomic` | verified |
| 23 | this device's Tor not ready: no attempt counts; the state shown is "Recovered on this device" | `fe::the_first_round_counts_no_attempt_while_tor_is_not_ready`, `model::each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone` | verified |
| 24 | the user ends the wait: the list and the confirmation; T9; the contacts get the new keys, which their users confirm, or fetch them with their card | `rec::the_user_who_ends_the_change_of_keys_ends_the_wait`, `rec::a_contact_no_longer_waited_for_gets_the_new_keys_for_its_user_to_confirm`, `rec::the_end_of_the_wait_erases_the_old_keys_the_backup_credential_the_salt_and_the_digests`, `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys`, `store::ending_the_wait_is_atomic`, `model::the_end_of_the_wait_needs_the_box_and_a_contact_waiting`, the CLI test of case 20 | verified in the core; incomplete in the front ends: the contact's user cannot confirm the new keys there (P-4, section 15); a new record from the new card works |
| 25 | the last pending contact deleted: T8 in the write of the deletion | `rec::the_deletion_of_the_last_pending_contact_ends_the_recovery`, `rec::the_payload_keeps_only_the_digest_of_a_pending_contact_removed_while_another_waits`, `store::removing_the_last_pending_contact_is_atomic` | verified |
| 26 | a pending contact given the new card dials the new keys: no longer pending (T5b) | `rec::a_pending_contact_given_the_new_card_is_no_longer_pending_once_it_dials_the_new_keys` | verified |
| 27 | dropped: the notice, after a restart too, until dismissed; the lists; the check of a backup saved since says it holds the undone recovery | `rec::a_drop_takes_its_salt_digests_and_new_keys_out_of_the_payload_and_its_notice_survives_a_restart`, `rec::a_later_event_found_before_anything_was_shown_undoes_the_recovery`, `rec::the_check_says_a_backup_holds_a_recovery_undone_on_this_device`, `store::dismissing_the_notice_of_a_drop_is_atomic`, `model::each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone`, `views::an_undone_recovery_lists_what_it_knows_and_says_what_it_cannot_know` | verified |
| 28 | a restart during the round: it begins again; nothing shown before it is over | `rec::a_restart_during_the_first_round_begins_it_again` | verified |
| 29 | the only pending contact deleted, then added again: T8, nothing kept, the dialog says so first; added again with no confirmation | `rec::the_deletion_of_the_last_pending_contact_ends_the_recovery`, `rec::no_confirmation_is_due_without_a_contact_pending_or_once_one_was_shown`; the dialog: `model::a_removal_says_what_is_kept_of_a_contact_that_waits`, `views::removing_or_blocking_a_contact_that_waits_says_what_is_kept_first`, the CLI test of case 20 | verified |
| 30 | a pending contact blocked while another is pending, unblocked, added again: pending again (R) | `rec::a_pending_contact_removed_while_another_waits_leaves_only_a_digest_and_is_pending_again` (the block path) | verified |
| 31 | dropped after more than 32 backups: the most recent listed, the earlier counted; more than one sheet cannot precede a drop | `rec::a_drop_after_thirty_three_backups_lists_the_last_thirty_two_and_counts_the_first`, `v1::the_lists_of_a_recovery_keep_the_most_recent_and_count_the_others`, `views::an_undone_recovery_lists_what_it_knows_and_says_what_it_cannot_know`; why a second sheet cannot precede a drop: criterion 15 (section 9) | verified (backups end to end; sheets at the level of the vault and of the words) |
| 32 | a show whose session breaks after the contact took the new state: pending; its next check gives pages with the rotation; shown again, then no longer pending | `rec::a_show_broken_after_the_contact_took_the_new_state_is_made_again_at_its_next_check` (a break before the successor, then one after it), `store::the_end_of_a_show_is_atomic`, `store::a_show_returns_its_update_only_once_shown_is_durable` | verified |
| 33 | pages that hold this device's rotation and a later move (L10): not taken; pending; nothing shown; the status says so | `rec::a_later_move_made_elsewhere_is_not_taken_and_shows_nothing` | verified |
| 34 | a contact that was pending, after the end of the wait, back online: the change shown, with the code the identity shows; postponed, then after a restart, still waiting, nothing delivered either way; a change other than the one shown refused with nothing changed; confirmed as shown: the same record, still verified, and the same conversation; the queued messages of both sides delivered, and new ones | core and runtime: `fe::a_contact_no_longer_waited_for_confirms_the_new_keys_and_the_conversation_goes_on`; desktop: `bridge::new_connection_keys_of_a_contact_are_confirmed_through_the_bridge_exactly_as_shown` (the bridge against a runtime: the change in the snapshot, a wrong one refused, the right one confirmed, the record kept, the message of the contact received), `views::new_connection_keys_of_a_contact_are_said_in_words_and_confirmed_only_once_ticked`, `views::the_mark_of_new_keys_says_the_words_of_the_model`; UI model: `model-life::new_connection_keys_are_confirmed_only_as_shown_and_only_with_the_box_ticked`, `model-life::keys_that_changed_or_went_are_not_confirmed`; CLI: `cli::new_connection_keys_are_reviewed_and_confirmed_only_when_typed` | verified |
| 35 | a change of connection keys ended by force outside a recovery, missed by a contact: the same as 34 | `fe::new_keys_of_a_change_ended_without_a_recovery_are_confirmed_the_same_way` (the change begun through the core, as the product begins one only at the end of a recovery; everything else through the runtime) | verified |
| 36 | a newer card imported for an accepted contact: the keys wait as keys from a card, the import confirms nothing; the same confirmation, which says they came with a card | `fe::new_keys_from_a_card_imported_for_an_accepted_contact_are_confirmed_the_same_way`, `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys` (after the end of the wait: the same keys, now from the card, and nothing delivered); the words: the scene `dialog-new-keys-card` and `views::new_connection_keys_of_a_contact_are_said_in_words_and_confirmed_only_once_ticked` | verified |
| 37 | a move to new keys or the end of the identity while the change of connection keys runs: refused with nothing written; the front ends say why and what ends the change before asking for the sheet | core: `rec::the_restored_device_makes_no_move_of_its_own_while_contacts_wait` (a move, `NotNow`, log, credential, records and kit unchanged), `rec::a_pending_contact_is_given_the_backup_party_and_nothing_newer` (the end, `NotNow`); desktop: `views::a_move_or_the_end_says_why_it_waits_while_the_connection_keys_change`, the scenes `settings-changing` and `settings-telling`; CLI: `cli::moving_or_ending_waits_for_a_change_of_keys_and_says_what_ends_it` | verified |

Seven tests were added for cases that no test showed when the matrix
was first drawn up (11, 14, 15, 16, 17, 32, and criterion 15), and four
crash tests for writes that `recovery_store.rs` did not cover yet (R,
T5, T5b, T6b). None of them found a defect of the code. The completion
added the cases 34 to 37 and their tests; the work on P-2 and P-4 found
the fault of liveness of section 15. Two of the crash tests failed at
first through their own harness, and were fixed there:
the operation of the T5 test held only the identity of its node, so the
installation closed under it, and the T5b test read a confirmation as
done without the result of the write that records it (section 15).

## 9. Acceptance criteria

Each criterion of design section 15, with its evidence. The file names
are those of section 8; `print` is `crates/monolith-desktop/src/print.rs`,
`identities` is `crates/monolith-core/tests/identities.rs`, and `words`
is `crates/monolith-ui-model/src/words.rs`.

| # | Criterion | Evidence | Kind |
| --- | --- | --- | --- |
| 1 | cases 1, 2, 3 and 14 finish on the device, no contact, no network, in the core, the UI model, the desktop and the CLI | core: the tests of cases 1, 2, 3 and 14 (section 8); `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys` finishes with Tor not ready; UI model: `model-life::a_recovery_finishes_with_or_without_a_contact_and_shows_the_new_sheet_once_finished`; desktop: `views::a_recovery_names_the_sheet_to_use_and_stops_at_a_second_history` and the scenes `finish-none`, `recovery-recovered` (section 12); CLI: `cli::a_backup_restores_a_profile_whose_identities_wait_for_their_recovery`, `cli::a_recovery_with_a_contact_waiting_asks_yes_before_it_shows_and_before_it_stops_waiting` | verified |
| 2 | cases 6 and 8: the rotation of a used sheet never reaches a contact holding the later event; dropped; the newest sheet finishes; no conflict; either order | `rec::after_a_drop_the_newest_sheet_finishes_and_the_contact_never_marks_a_conflict`, `rec::the_rotation_is_dropped_whichever_contact_answers_first`, `rec::an_inbound_session_from_a_contact_holding_the_later_event_shows_nothing_and_the_round_drops` | verified |
| 3 | case 6 with a contact added after the rotation first: T6b; nothing more shown; goes on with the new contact; both events for the user | `rec::a_new_contact_shown_first_leaves_the_identity_in_conflict_and_it_goes_on_with_that_contact`, `rec::a_later_event_found_after_something_was_shown_puts_the_identity_in_conflict`, `rec::the_wait_cannot_be_ended_while_the_identity_is_in_conflict_with_itself`; the state "Identity in conflict": `model::each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone` | verified |
| 4 | an inbound session and the admission by a contact added after the restore never count; pages from any contact do; O1 and O2 fail at e723e49 and pass after | `life::a_contact_added_since_the_restore_shows_no_head_by_its_admission`, `life::a_session_a_contact_opened_shows_no_head_to_a_restored_identity`, `rec::a_contact_of_the_lost_device_added_again_while_restoring_gives_pages_and_the_used_sheet_is_used`; O1 and O2 at e723e49, in a worktree of that commit with the two tests and the helpers they use added: both fail, each on `restore_progress().is_empty()`, since the code of Stage 4 counted a head the contact never showed; at 40bb0ac both pass | verified |
| 5 | a pending contact is given nothing newer than the backup party by any path; a show only on a check after the first round; `shown` durable before anything signed since the restore leaves | dial and answer: `rec::a_pending_contact_is_given_the_backup_party_and_nothing_newer` (also the end of the identity, refused with `NotNow` while a contact is pending, P-2); EndpointUpdate: the same test and `rec::the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`; fetch: `rec::no_fetch_under_the_old_keys_is_answered_while_contacts_are_pending`, `rec::a_restart_while_contacts_are_pending_keeps_the_fetch_rule`; fault injection on the write: `store::a_show_returns_its_update_only_once_shown_is_durable`; what a running session of the backup party presents and is sent, each half on its own: `identity::a_session_of_the_backup_party_presents_the_backup_and_is_sent_no_update` | verified |
| 6 | the confirmation: asked before every operation it covers, only while contacts are pending and nothing was shown; declined, byte for byte the same and nothing sent; confirmed, `shown` durable, no second question; not preselected | `rec::an_operation_that_would_show_the_new_state_waits_for_the_confirmation`, `rec::an_operation_refused_for_the_confirmation_leaves_the_vault_byte_for_byte_the_same` (vault and kits file, and no dial), `rec::no_confirmation_is_due_without_a_contact_pending_or_once_one_was_shown`, `rec::the_confirmation_is_kept_across_a_restart`, `store::confirming_a_recovery_is_atomic`; `model::an_operation_that_would_show_the_new_state_asks_first_and_not_now_sends_nothing`, `model::a_confirmation_given_is_written_then_the_operation_is_asked_again`; `views::the_questions_of_a_recovery_start_on_the_way_out_and_go_on_only_once_ticked` (box unticked, Enter on "Not now"); `cli::a_recovery_with_a_contact_waiting_asks_yes_before_it_shows_and_before_it_stops_waiting` (`no`, an empty line and the end of the input stop) | verified |
| 7 | the first round: one counted attempt each, refusals and silences included; none while Tor is not ready; deleted contacts leave it; a restart begins it again; a new contact talks while it runs | `rec::the_rotation_is_shown_to_a_pending_contact_only_at_a_check_after_the_first_round`, `rec::the_first_round_leaves_out_deleted_contacts_counts_refusals_and_lets_a_new_contact_talk`, `fe::the_first_round_counts_no_attempt_while_tor_is_not_ready`, `rec::a_restart_during_the_first_round_begins_it_again`, `store::the_end_of_the_first_round_is_atomic` | verified |
| 8 | deletion: the digest and nothing else in the payload; added again, pending with no confirmation, digest gone; the last one takes the credential, the record, the salt and every digest in one write | `rec::the_payload_keeps_only_the_digest_of_a_pending_contact_removed_while_another_waits` (searched in the plaintext of the vault), `rec::a_pending_contact_removed_while_another_waits_leaves_only_a_digest_and_is_pending_again`, `rec::the_deletion_of_the_last_pending_contact_ends_the_recovery`, `store::removing_a_pending_contact_while_another_waits_is_atomic`, `store::removing_the_last_pending_contact_is_atomic`, `store::adding_again_a_contact_removed_while_another_waits_is_atomic` | verified |
| 9 | the end of the wait: offered only while contacts are pending; lists them; one write erases the old keys, the credential, the salt and the digests; the contacts get the new keys as a pending successor or by a fetch with the card; started only by the user | `model::the_end_of_the_wait_needs_the_box_and_a_contact_waiting`, `model::the_end_of_the_wait_goes_back_to_the_details_once_nobody_waits`, `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys`, `rec::the_end_of_the_wait_erases_the_old_keys_the_backup_credential_the_salt_and_the_digests` (searched in the payload), `store::ending_the_wait_is_atomic`, `rec::a_contact_no_longer_waited_for_gets_the_new_keys_for_its_user_to_confirm`, and in both front ends the confirmation of those keys by the contact's user (criterion 29) and the words of the end of the wait that say so (`words::END_WAIT`, design section 4.5); not started by itself: `rec::the_change_of_keys_never_ends_by_itself_while_a_contact_is_pending`, and the only callers of `finish_change(_, true)` are the user's command `Runtime::finish_key_change` and the developer command `change force-finish` (deduced from the code) | verified (the front ends since the completion; in phase B, P-4 of section 15) |
| 10 | the six states: from the stored state alone, exactly one, each with its words, none before its write | `model::each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone`; the states are read from what the runtime reads from the vault, and the crash tests of `store` find each write whole or not at all | verified |
| 11 | the drop: the notice survives a restart until dismissed; the lists; no word to destroy another sheet while undoable; the check says a backup holds the undone recovery | `rec::a_drop_takes_its_salt_digests_and_new_keys_out_of_the_payload_and_its_notice_survives_a_restart`, `store::dismissing_the_notice_of_a_drop_is_atomic`, `rec::a_later_event_found_before_anything_was_shown_undoes_the_recovery`, `rec::the_check_says_a_backup_holds_a_recovery_undone_on_this_device`; the words: `print::the_page_says_when_the_sheet_is_destroyed_and_when_it_is_kept`, the scene `recovery-sheet` in the view tests, the CLI test of criterion 1 (no `SHEET_DESTROY_OLD` while the recovery can be undone) | verified |
| 12 | cases 19 and 26: T1b never drops; a pending contact on a session of the new keys is no longer pending | `rec::a_backup_saved_while_contacts_are_pending_keeps_them_pending` (the restored device counts the rotation as shown, so a later event is T6b), `rec::a_backup_saved_during_a_recovery_restored_again_meets_a_later_event_in_conflict` (a backup of a recovery restored and finished again with the sheet the first device made: a later event at a pending contact is T6b, both contacts pending, no drop), `rec::a_pending_contact_given_the_new_card_is_no_longer_pending_once_it_dials_the_new_keys`, `store::the_end_of_a_mark_on_a_session_of_the_new_keys_is_atomic` | verified |
| 13 | a crash at each write of section 4 | `store`: T4, the confirmation, D, R, T8, T9, the end of the first round, the marks of a backup, T6a, T6b, the dismissal of a drop, `shown` at a show, T5 and T5b, each stopped at every step under every crash outcome; since the completion also T1b, `store::restoring_a_backup_saved_during_a_recovery_is_atomic` (a backup saved during a recovery, restored and stopped at each of the 21 steps of its write under each of the 4 outcomes: either the profile is found whole, as the backup holds it, or nothing is found, or a new vault that does not authenticate is reported and left as it is, by `STORAGE.md` section 3.5, with no vault beside it; in a run with a temporary print, 62, 16 and 6 of the 84 runs), and the deletion of the identity during a recovery, `store::deleting_an_identity_during_a_recovery_is_atomic` (found as before, with its kit in the kits file, or as after, with no identity and no kit) | verified for 16 writes; the report of an interrupted restore is a residual limit (section 16) |
| 14 | after T4: only the new keys answer; a new contact gets a card of them; a pending contact is checked with the backup party, shown with the old-keys party after pages, promotes the new keys at its next session; fetches under the old keys refused while contacts are pending, under the new ones answered | `rec::a_backup_restored_with_no_contact_reached_is_finished_on_the_device`, `rec::a_pending_contact_is_given_the_backup_party_and_nothing_newer`, `rec::pages_that_agree_with_the_log_lead_to_the_show_on_the_session_right_after`, `rec::a_pending_contact_given_the_new_card_is_no_longer_pending_once_it_dials_the_new_keys`, `rec::no_fetch_under_the_old_keys_is_answered_while_contacts_are_pending` | verified |
| 15 | T6a after the switch, by where the moves after the backup were made: (a) moves of the lost device after the backup, one or two: everything since the restore dropped, the backup's keys again; (b) moves of the restored device after T4: none can be made while a drop is possible; (c) a backup saved during the recovery and restored (T1b), finished again with the sheet the first device made: two sheets listed, a later event at a pending contact is T6b, never a drop | (a) `rec::a_drop_after_two_later_moves_returns_to_the_keys_of_the_backup`, `rec::a_later_event_found_before_anything_was_shown_undoes_the_recovery`, `rec::a_drop_takes_its_salt_digests_and_new_keys_out_of_the_payload_and_its_notice_survives_a_restart`; (b) `rec::the_restored_device_makes_no_move_of_its_own_while_contacts_wait` (`NotNow`; the log, the credential, the records, the kit and the pending contacts unchanged); unreachable because a drop needs a pending contact, a pending contact keeps the change of keys of T4 running (`rec::the_change_of_keys_never_ends_by_itself_while_a_contact_is_pending`), and no move is made while a change runs (`rotates` in `identity.rs`, deduced from the code); (c) `rec::a_backup_saved_during_a_recovery_restored_again_meets_a_later_event_in_conflict` | (a) and (c) verified; (b) the refusal verified, the unreachability deduced from the code |
| 16 | cases 4, 5, 7, 9, 10, 12, 13 and 15 as section 7 says; the existing tests stay green | section 8; section 10 (0 removed, every unchanged and adapted test passes) | verified |
| 17 | readiness: the marks follow every change; the words of the last backup carry the sentence of section 10 and never call it safe or up to date; the request after each change of keys, kept when postponed; the check writes nothing, dials nothing, says what it checked and what it cannot | `rec::the_marks_of_the_last_backup_are_kept_across_a_restart_and_not_restored`, `rec::a_backup_saved_while_contacts_were_pending_is_said_to_be_before_they_were_told`, `fe::the_last_backup_is_described_against_the_state_now`, `store::noting_a_backup_saved_is_atomic`; words: `model::the_words_of_the_last_backup_never_call_it_safe_or_up_to_date`, `views::a_backup_is_asked_for_and_the_last_one_is_described_against_now`; request: `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys` (postponed, asked again at the end of the change), `model::later_and_the_dismissals_are_commands_of_their_own`; check: `fe::the_check_of_the_material_writes_and_dials_nothing_and_no_file_name_is_kept`, `fe::the_check_of_a_backup_and_a_sheet_records_nothing`, `model::a_check_asks_for_a_file_and_a_passphrase_changes_nothing_and_forgets_them`, `views::the_check_of_a_backup_says_what_it_found_and_what_it_cannot_check`, `cli::a_backup_and_a_sheet_are_checked_against_the_device_with_nothing_changed` | verified |
| 18 | the vault: payload 3 read and written as 4 at the first change, left as 3 otherwise; payload 4; a full vault refuses the recovery with nothing signed; fuzz seeds for both | `v1::a_payload_of_version_3_is_read_and_written_as_version_4`, `identities::a_vault_of_stage_4_is_left_as_it_is_until_its_first_change`, `v1::the_state_of_a_recovery_is_read_back_as_it_was_written`, `v1::every_byte_of_the_state_of_a_recovery_is_checked`, `identity.rs::a_full_vault_refuses_the_recovery_with_nothing_signed`; fuzz seeds of `vault_payload` (`recovered.bin`, `v3_one_identity.bin`, `v3_two_identities.bin`), run by `tests/fuzz-seeds.sh` | verified |
| 19 | no change to the vectors, wire formats or primitives; no `snow`; no `unsafe`; Rust 1.87 | section 14: the vectors unchanged since e723e49 and 9520cef, with their SHA-256; no `snow` in either lock file; no `unsafe`; `cargo +1.87` checks and tests the workspace. `monolith-protocol`, `monolith-session`, `monolith-identity` and `monolith-tor` are unchanged since e723e49 (`git diff --stat` empty): the wire formats and primitives are those of Stage 3 | verified |
| 20 | targeted mutation of the new checks: every mutant caught | section 11: 47 faults, RC1 to RC47, in four runs; 46 caught, each by a test that failed; RC27 survives as a second check, a documented exception kept with its guard (33 of the 34 faults of phase B, all 13 of the completion); runs 1 and 3 each found a gap in the tests, filled in 40bb0ac and 272a8bc | verified; RC27 a documented exception |
| 21 | the full local checks of Stage 4; the remote CI once the push is authorized; the report and the review archive | section 14 (local checks, all passed); section 19 (archive, its manifest checked once written); the remote CI, after the push of 2026-12-21: run 50860424284 on da8f9c5, 15 of 15 jobs passed at the first attempt (section 18) | verified locally; verified by the remote CI on da8f9c5 |
| 22 | the life of a digest | made only while another stays pending and removed when added again: `rec::a_pending_contact_removed_while_another_waits_leaves_only_a_digest_and_is_pending_again`, `rec::the_payload_keeps_only_the_digest_of_a_pending_contact_removed_while_another_waits`; gone after T8, T9, T6a and the deletion of the identity: the same test, `rec::the_end_of_the_wait_erases_the_old_keys_the_backup_credential_the_salt_and_the_digests`, `rec::a_drop_takes_its_salt_digests_and_new_keys_out_of_the_payload_and_its_notice_survives_a_restart`, `rec::a_digest_survives_a_restart_and_a_backup_restored_and_goes_with_the_identity`; kept across T6b: `rec::a_new_contact_shown_first_leaves_the_identity_in_conflict_and_it_goes_on_with_that_contact`; across a restart and T1b: `rec::a_digest_survives_a_restart_and_a_backup_restored_and_goes_with_the_identity` | verified |
| 23 | the status of each earlier contact: each only after its write; "Update sent" only once the successor was written; "Confirmed" only after a session with the new keys | `rec::each_earlier_contact_says_where_it_stands`, `rec::a_show_broken_after_the_contact_took_the_new_state_is_made_again_at_its_next_check` (pending until the successor is recorded) | verified |
| 24 | the milestones told apart, each from its stored state; nothing called erased while the payload holds it | `model::each_state_of_a_recovery_has_its_notice_from_the_stored_state_alone`, `fe::the_end_of_the_wait_lists_the_pending_contacts_and_reaches_them_with_the_new_keys` (the end of the wait, then the end of the change and the request); the erasure is said by `END_WAIT_DONE` once the write of T9 returned and by `TELLING_DONE` from the stored summary, and that write erases it (`rec::the_end_of_the_wait_erases_the_old_keys_the_backup_credential_the_salt_and_the_digests`) | verified |
| 25 | the lists of a drop, by what can be reached: backups, 33 since the restore, the 32 most recent listed and the earlier one counted, end to end; sheets, 17 in the record of the vault, the 16 most recent kept and the earlier one counted, at the level of the vault and of the words; the notice says how many are not listed; times strictly increase | backups end to end: `rec::a_drop_after_thirty_three_backups_lists_the_last_thirty_two_and_counts_the_first`; the record of the vault, 17 sheets and 33 backups, strictly increasing, a time that does not increase ignored: `v1::the_lists_of_a_recovery_keep_the_most_recent_and_count_the_others`; the words: `views::an_undone_recovery_lists_what_it_knows_and_says_what_it_cannot_know` (the notice says how many are not listed). A drop lists one sheet only: a second needs a move of the restored device or a restore of a backup saved during the recovery, and neither can end in a drop (criterion 15) | verified: backups end to end; sheets at the level of the vault and of the words, not end to end, since no sequence of transitions reaches more than one |
| 26 | no file name or path in the payload | `fe::the_check_of_the_material_writes_and_dials_nothing_and_no_file_name_is_kept` (a backup saved under a recognizable folder and name; neither in the vault nor in the backup, in UTF-8 and UTF-16) | verified |
| 27 | the times of the first round are theoretical bounds; no word promises a duration | design section 4.2 point 3.4 (the bounds and their conditions); `model::the_words_of_a_recovery_promise_no_duration` | verified |
| 28 | the printed page: its instructions; the bytes of the QR code and the typed code unchanged; the physical checks | `print::the_page_says_when_the_sheet_is_destroyed_and_when_it_is_kept`; the bytes: the existing tests of the sheet and its vectors, unchanged and passing, and the vectors' SHA-256 (section 14); the physical checks of `CHECKLIST_IT.md`: manual, PENDING USER VALIDATION (section 13) | verified; manual part PENDING USER VALIDATION |
| 29 | new connection keys at a contact (cases 34 to 36), through the public interfaces of the runtime and of both front ends: shown after the end of the wait with the contact back online; postponed and after a restart still waiting, nothing delivered; a change other than the one shown refused with nothing changed; confirmed as shown, the record and the conversation go on and the queued messages of both sides are delivered; the same outside a recovery and for a card imported for an accepted contact; a contact in conflict never shown as new keys; not preselected | the tests of cases 34 to 36 (section 8); conflict: `fe::a_contact_in_conflict_shows_the_two_events_and_can_only_be_removed` (no change shown, confirmation refused with `ContactEnded`), `fe::a_contact_in_conflict_with_new_keys_waiting_shows_none_and_none_can_be_confirmed` (a conflict that reaches a record whose new keys still wait in it: none shown, and the exact keys that wait refused with `ContactEnded`, the record still in conflict), `model-life::a_conflict_is_not_new_keys_to_confirm`; not preselected: `views::new_connection_keys_of_a_contact_are_said_in_words_and_confirmed_only_once_ticked` (box unticked, the button does nothing until it is ticked, the focus and Enter on "Not now"), `model-life::new_connection_keys_are_confirmed_only_as_shown_and_only_with_the_box_ticked` (closing confirms nothing), `cli::new_connection_keys_are_reviewed_and_confirmed_only_when_typed` (`yes`, an empty line and the end of the input leave the keys waiting) | verified |
| 30 | a move to new keys and the end of the identity while a change of connection keys runs (case 37): refused by the core with nothing written; both front ends say why before asking for anything, and which step ends the change | the tests of case 37 (section 8); the words: `words::NOT_WHILE_TELLING`, `words::NOT_WHILE_MOVING` through `words::not_while_changing` | verified |

## 10. Regressions

`docs/regression/stage4_1-tests.tsv` has one row for every test function
at e723e49 and one for every test function added since, compared file
by file, blanks aside, as for Stage 4 (`REGRESSION.md` section 10).

| Package | At e723e49 | Unchanged | Adapted | Removed | Added |
| --- | --- | --- | --- | --- | --- |
| `monolith-cli` | 17 | 16 | 1 | 0 | 5 |
| `monolith-core` | 489 | 478 | 11 | 0 | 85 |
| `monolith-desktop` | 80 | 79 | 1 | 0 | 2 |
| `monolith-identity` | 118 | 118 | 0 | 0 | 0 |
| `monolith-protocol` | 276 | 276 | 0 | 0 | 0 |
| `monolith-runtime` | 5 | 5 | 0 | 0 | 0 |
| `monolith-session` | 168 | 168 | 0 | 0 | 0 |
| `monolith-storage` | 104 | 101 | 3 | 0 | 5 |
| `monolith-tor` | 68 | 68 | 0 | 0 | 0 |
| `monolith-ui` | 150 | 147 | 3 | 0 | 9 |
| `monolith-ui-kit` | 148 | 148 | 0 | 0 | 0 |
| `monolith-ui-model` | 108 | 105 | 3 | 0 | 15 |
| all | 1731 | 1709 | 22 | 0 | 121 |

Of these, the completion of phase B added 20 tests (11 in
`monolith-core`, 2 in `monolith-cli`, 1 in `monolith-desktop`, 3 in
`monolith-ui`, 3 in `monolith-ui-model`) and adapted 2 more, both in
`monolith-ui`. The 22 adapted tests, each with its note in the table:

- seven follow a function that gained an argument (`snapshot`,
  `delete_keeping`, `presented_state_on`, the initiator of a link), with
  the same assertions;
- two build values with the new fields (a stored identity, the view of a
  contact), with the same assertions;
- two views of the settings are drawn in a window 2400 pixels tall where
  it was 2000, since each identity now shows its connection code, with
  the same assertions (the completion);
- two assert the words that replace `FINISH_NONE`, which said that a
  contact must answer, and one lists every new sentence among the words
  that must be plain ASCII;
- one refuses version 5 where it refused 4; one counts the largest
  identity with the new records; one also asserts that neither the salt
  nor a digest is printed;
- four tests of a recovery changed because what they asserted is what
  ADR 0021 changes: the refusal to finish without a contact is gone
  (T4), the change of keys is switched at once, and a contact the
  identity held is shown a second history only after the user ends the
  wait. One test of the UI model was renamed for the same reason
  (`a_recovery_needs_a_contact_reached_and_shows_the_new_sheet_once_finished`,
  now `a_recovery_finishes_with_or_without_a_contact_and_shows_the_new_sheet_once_finished`).
  One of the four, `a_contact_in_conflict_shows_the_two_events_and_can_only_be_removed`,
  also asserts since the completion that a contact in conflict shows no
  new connection keys and that none can be confirmed for it.
No test was removed, and no check was weakened to pass: each adapted
test keeps its assertions or replaces them with the behaviour the
approved texts give.

Helpers in `monolith-core/tests/common/mod.rs`, which the table does
not show: `backup_of` and `node_from_backup` are new, and make a node
from a backup of another; under unchanged tests, the stored identity a
helper builds has the new, empty, record of a recovery, and the page of
the log a helper sends is asked of the session (`presented_log` takes
the session, whose initiator the rules of a check read). Nothing else a
helper does changed.

| Metric | End of Stage 4 (e723e49) | Now | Class |
| --- | --- | --- | --- |
| Test functions | 1731 | 1852 | improvement in count |
| Packages in `Cargo.lock` | 460 | 460 | unchanged |
| Packages in `fuzz/Cargo.lock` | 90 | 90 | unchanged |
| Dependencies of `monolith-runtime` | | `zeroize` added, already in the workspace | neutral |
| `snow` | absent | absent | unchanged |
| Vault | payload 3 | payload 4; 3 read | expected |
| CPU time, memory, binary size, latency | not yet measured | not yet measured | not yet measured (Stage 5) |

In the full run of section 14, on 272a8bc, every test passed, the
unchanged and the adapted tests of the table and the added ones; three
were ignored, as at the end of Stage 4 (two need the private Tor
network, one is a measurement). The intermittent failure of section 15,
seen once in an earlier run, is a test of Phase 8 that is unchanged
(class *unchanged*); it passed in this run.

## 11. Targeted mutation

`mutation/faults.py` has the list `STAGE4_1`: 47 faults, RC1 to RC47,
each a single change to a check of this stage (`mutation/README.md`,
section "Stage 4.1 of Protocol v1"). RC1 to RC34 plant faults in the
checks of phase B; RC35 to RC47, in those of the completion: the
confirmation of new connection keys in the runtime, the UI model, the
desktop and the command line (RC35 to RC38, RC41 to RC45, RC47), the
change of keys that goes on once a contact is removed or the profile
opens (RC39, RC40), and a move or the end that waits for it (RC46). For
each fault the runner applied it to a clean worktree of the commit
under test and ran the test targets that check the recovery: the
library and the tests `recovery`, `lifecycle` and `lifecycle_front_end`
of `monolith-core`, the tests of `monolith-ui-model` and `monolith-cli`,
the library of `monolith-storage`, and, for RC47, the test `views` of
`monolith-ui` with the fixtures; two jobs, two test threads. A fault is
caught when a test fails or the run passes three times the time of the
unmodified run (at least 900 s). Verified, on Windows x86_64, on a
machine shared with other work, on 2026-12-20 (runs 1 to 3) and
2026-12-21 (run 4):

| Run | Commit | Faults | Caught | Survived |
| --- | --- | --- | --- | --- |
| 1 | 62640f2 | RC1 to RC32 | 29, each by a test that failed | RC3, RC4, RC27 |
| 2 | 40bb0ac | RC3, RC4, RC27, RC33, RC34 | RC3, RC4, RC33, RC34, each by a test that failed | RC27, a second check |
| 3 | f665159 | RC35 to RC38 | RC35, RC37, RC38, each by a test that failed | RC36 |
| 4 | 272a8bc | RC36, RC39 to RC47 | all ten, each by a test that failed | none |

Run 3 was to plant RC35 to RC47; it was stopped during RC39 at the
owner's request, to free memory for other work, and the worktree was
put back. RC39 was judged in run 4, with the faults not yet run.

The unmodified runs took 287 s for `monolith-core`, 82 s for
`monolith-storage`, 57 s for `monolith-cli` and 25 s for
`monolith-ui-model` on 62640f2; 289 s and 25 s for the two packages of
run 2 on 40bb0ac; 309 s, 110 s, 18 s and 28 s for `monolith-core`,
`monolith-cli`, `monolith-ui-model` and `monolith-ui` on f665159; and
305 s, 91 s, 17 s and 6 s on 272a8bc (the build of the test `views`
was already made). Between 62640f2 and 40bb0ac only tests changed, and
between f665159 and 272a8bc only two files of tests
(`lifecycle_front_end.rs` and the bridge of the desktop; `git diff
--stat`): the code that the faults of one run change is the same in
the next.

Run 1 found two gaps in the tests, filled in 40bb0ac:

- RC3 and RC4. A running session reads two functions to decide whether
  to send the new state: what the party of the session presents
  (`presented_state_on`) and the update it is sent (`current_update_on`).
  For a session of the backup party, either one alone keeps the session
  quiet, so no test of a session could see one of them break. The test
  `a_session_of_the_backup_party_presents_the_backup_and_is_sent_no_update`
  checks each on its own, for the backup party and for the new keys.
  Run 2 catches both with it.
- RC27 showed that two guards of the UI model were held by no fault:
  the step of the end of the wait opens only while a contact waits, and
  details read again with nobody waiting leave it. RC34 and RC33 now
  plant those; RC34 is caught by an existing test, and RC33 by
  `the_end_of_the_wait_goes_back_to_the_details_once_nobody_waits`, the
  case of the last contact told while the user reads the end of the
  wait.

Run 3 found one gap, filled in 272a8bc:

- RC36 shows new keys to confirm for a contact in conflict or ended. The
  test of a conflict reached a record that held no new keys, so the
  guard it removes was never needed there. A record can hold both: a
  conflict marks the record and leaves its pending successor in it
  (`PROTOCOL.md` section 11.4). The test
  `a_contact_in_conflict_with_new_keys_waiting_shows_none_and_none_can_be_confirmed`
  makes that record: new keys of Alice wait at Bob, then another event
  1 of hers reaches him. It asserts that the record keeps the keys, that
  the runtime shows none, and that even the exact keys that wait are
  refused with `ContactEnded`. Run 4 catches RC36 with it.

In run 4, RC39 (the change no longer advanced when a record is ended or
removed) is caught by
`a_switched_change_of_keys_ends_once_the_contact_it_waits_for_is_removed`
and RC40 (no longer advanced at the opening) by
`a_change_of_keys_due_while_nothing_watched_ends_when_the_profile_opens`.
The third test of the fix of liveness,
`a_change_of_keys_goes_on_once_the_contact_it_waits_for_is_removed`,
passes under RC39: after the removal it opens a session with Bob, and
that session advances the change on its own. It checks that the change
goes on and ends, not which call advances it.

RC27 survives, as a second check, a documented exception: it removes
the guard that sends the end of the wait only with a contact listed,
and the two guards above make a ticked box on an empty list unreachable
(deduced from the code of `model/lifecycle.rs`; RC33 and RC34 show each
guard tested). The guard is kept, and its entry in `faults.py` says so.
Of the 34 faults of phase B, 33 are caught; of the 13 of the
completion, all 13; of the 47, 46. The crash tests of
`recovery_store.rs` were not among the targets of the runs (five
minutes more a fault); no fault was left for them.

The runner, its results and its log are in the review archive
(`mutation/`); the log of a fault in `logs/` is that of its last run.
`python3 mutation/run.py stage4_1 <workers>` runs the same faults with
the tests of the crates each changes. The faults of earlier phases were
not run in this stage.

## 12. Screens

Rendered with `cargo run -p monolith-ui --features fixtures --example
screens -- <dir>`: every scene at 1180 by 760, 820 by 600 and 760 by
520, light and dark, 840 pictures. The review archive holds those of
the 72 scenes of the lifecycle, of the recovery and of new connection
keys, 432 pictures; the command above makes the rest. Nineteen scenes
are new, twelve of phase B and seven of the completion (114 pictures,
all in the archive):

| Scene | What it shows |
| --- | --- |
| `recovery-recovered` | recovered on this device, the first round not over |
| `recovery-telling` | the status of each earlier contact, "Stop waiting..." |
| `recovery-confirm` | the confirmation before the first show, box unticked, "Not now" the default |
| `recovery-end-wait` | the end of the wait: the contacts still waiting, their last attempt, what follows |
| `recovery-told` | the summary, and that older sheets can now be destroyed |
| `recovery-undone` | the drop: the sheets and backups since the restore, one sheet not listed, what cannot be known |
| `recovery-sheet` | the new sheet of a recovery that can still be undone: destroy the one used, keep the others |
| `recovery-remove-waiting` | the removal of a contact that waits: what Monolith keeps of it while others wait |
| `backup-asked` | the backup request after a change of keys |
| `dialog-backup-marks` | the last backup described against the state now |
| `check-backup`, `check-result` | the check of a backup and a sheet, and what it cannot check |
| `contact-new-keys` | the conversation of a contact whose new keys wait: the notice with "Review", the mark in the list (an icon of a key and words) |
| `contact-details-new-keys` | the details of that contact: the line that says new keys wait, and "Review new keys" |
| `dialog-new-keys` | the review: who, why it happens, the connection code to compare, that messages wait; the box unticked, "Confirm new keys" disabled, the focus on "Not now" |
| `dialog-new-keys-card` | the same for keys that came with a card the user imported, and a new address |
| `dialog-new-keys-changed` | the review after keys other than those shown were refused: the keys as they are now, the box unticked again |
| `settings-changing` | the settings of an identity while its change of connection keys runs: its connection code, and the rows of a move and of the end that say why they wait |
| `settings-telling` | the same while earlier contacts of a recovery wait, with what ends the wait |

Scenes of Stage 4 whose words changed: `restore-backup` and the sheet
dialogs (verified by the view tests); since the completion, the
settings of every identity show its connection code, and the end of
the wait says what the contacts then do (`recovery-end-wait`; the
notice after it, `END_WAIT_DONE`, is in no scene and is checked by
the tests of the UI model and of the command line). Against the run
of 40bb0ac, the pictures of eight scenes changed and no others, each
at the three sizes in both themes: the six of the settings
(`settings-identities`, `settings-open`, `settings-nobody`,
`settings-blocked`, `settings-recovery`, `settings-recovery-declined`)
and `dialog-unblock`, drawn over them, for the connection code, and
`recovery-end-wait` for its words; every other picture is the same
byte for byte. The 42 pictures of the seven new scenes are, byte for
byte, those the author had rendered and read during the completion.
Read by the author at the three sizes: the long
dialogs scroll with their buttons in view at 760 by 520; no text is
cut; the state of new keys is told by an icon and words, not by colour
alone. This is a reading by the author, not a study with users.

## 13. The printed sheet and the QR material

The instructions of the printed page changed and nothing else
(`print.rs`, 032d61e): the sheet "never works again" once used to move
or to recover, and "after a recovery made with another sheet, keep this
one until Monolith says that older sheets can be destroyed" (design
section 4.6). Verified:
`the_page_says_when_the_sheet_is_destroyed_and_when_it_is_kept`; the
synthetic material made with `cargo run -p monolith-desktop --example
qr_material` reads back every code with a decoder written apart from the
encoder; against the material of Stage 4, `sheet-larger.html` (the
code alone, at the larger size), `cards.html` and `expected.txt` are
identical byte for byte, and `sheet-page.html` differs only in its list
of instructions: the sentence on destroying the sheet replaced, and the
sentence on keeping it after a recovery added. Its QR code is the same.

Manual: the physical checks of `CHECKLIST_IT.md` part 3 (rows 13 to 16,
13b and 16b: the new instructions printed whole and legible, the codes
read by phones at both sizes) are for the owner: PENDING USER
VALIDATION.

## 14. Checks run

Local, on Windows x86_64, on a machine shared with other work, two jobs
and two test threads: Rust 1.95.0, Rust 1.87 for the MSRV, a nightly of
2026-09-23 for the fuzz targets, cargo-deny 0.20.2, cargo-audit 0.22.1.
No fuzzing campaign, no benchmark and no remote CI; the logs are in the
review archive (section 19).

The full run (`verify/run.sh` in the archive), on 272a8bc, the last
commit of code, in a clean worktree of it with a target directory of
its own:

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | pass |
| `cargo clippy --workspace --all-targets --locked --features monolith-ui/fixtures -- -D warnings` | pass |
| the same without the fixtures | pass |
| `cargo test --workspace --locked --features monolith-ui/fixtures -- --test-threads=2` | 1851 passed, 0 failed, 3 ignored (two need the private Tor network, one is a measurement), in 82 test binaries and 12 runs of documentation tests |
| the screens of the fixtures (section 12) | 840 pictures: 140 scenes, three sizes, two themes |
| `cargo doc --workspace --no-deps` with `-D warnings` | pass |
| `cargo test --release -p monolith-identity -p monolith-protocol -p monolith-session` | 575 passed, 0 failed |
| `cargo build --release -p monolith-desktop -p monolith-cli` | pass |
| `tests/fuzz-seeds.sh` (every fuzz target built, its seeds replayed) | pass: 26 targets, 217 seeds (one more than at 08a9a11, `ui_model_sequence/new_keys.bin`) |
| `tests/fuzzing-refused.sh` | pass |
| `cargo deny check` | pass: advisories, bans, licences, sources |
| `cargo audit`, and on `fuzz/Cargo.lock` | nothing reported: 460 and 90 crates |
| the vectors: `git diff` from e723e49 and from 9520cef, and their SHA-256 | unchanged |
| no package `snow` in either lock file; no `unsafe` block or function | none; `unsafe_code = "forbid"` in the workspace |
| `cargo +1.87 check --workspace --all-targets` | pass |
| `cargo +1.87 test --workspace` (without the fixtures) | 1717 passed, 0 failed, 3 ignored, in 82 test binaries and 12 runs of documentation tests |

The new confirmation operations, in that run: every test of P-4 and P-2
named in sections 8 and 9 passed (`p4/tests-in-the-full-run.txt` in the
archive lists each with its result); the screens of the seven new
scenes were rendered and read (section 12). The functional regressions:
every test of the table of section 10, unchanged, adapted or added,
passed.

Also run:

- `cargo check --workspace --all-targets --features monolith-ui/fixtures`
  at each of the 18 commits of phase B (`check-each.log`) and at each
  of the 12 commits of the completion up to 272a8bc
  (`check-each-completion.log`): every one compiles, with no warning.
- The targeted mutation (section 11) and the observations O1 and O2 at
  e723e49 (section 9, criterion 4).
- The tests added last, run alone before their commits
  (`new-tests-*.log`, and for the completion `core-advance-fix.log`,
  `criterion15-atomicity.log`, `cli-p4.log`, `fuzz-seeds-p4.log`), and
  the runs of the transfer model of section 15.
- On the commit after 7c5cbbb, which changes documents only: `cargo fmt
  --all --check`, and every test of `monolith-identity`,
  `monolith-protocol` and `monolith-session`, the crates whose tests read
  `PROTOCOL.md`: 575 passed, 0 failed. The other local checks were not
  repeated, since no file that is built changed since 272a8bc but that
  text, which only those tests read.

Not run in this stage, as the authorization says: extended fuzzing,
measurements of time, memory, size and traffic (Stage 5), and the test
over a private Tor network. The phone checks of the printed sheet are
manual and PENDING USER VALIDATION (section 13).

## 15. Open problems

**P-4, resolved in the completion. Contacts the user stopped waiting for
could not accept the new keys in the front ends.** As phase B left it
(08a9a11): after T9 a contact that was pending holds the old transport
keys as active; the device dials it with the new keys, and the contact
holds them as the pending successor (`PROTOCOL.md` section 11.4, rule
5), with messages queued both ways. The core had `confirm_pending`
since Stage 3, but neither the runtime nor a front end offered it;
importing the new card changed nothing the user saw, and the only way
that worked was to delete the record and add the new card, which made a
new conversation and lost the queue of the old one. The same gap
concerned any contact that missed a change of connection keys outside a
recovery.

The owner chose option C (`DESIGN_QUESTIONS.md` section 17.13): the
confirmation through every layer, and the words of the end of the wait
changed to say what the contacts then do. Built as design section 4.7
says (section 4 of this report); verified by cases 34 to 36 and
criterion 29, through the runtime with two runtimes on the simulated
network, the bridge of the desktop against runtimes, the view tests of
the desktop and the commands of the command line. What stays: the
contact's user must compare the connection code with the one the
identity shows, by a channel of their own, as for any card; Monolith
cannot do that for them (L9).

**An intermittent failure of a test of Phase 8, not understood: open,
not blocking this stage, left to Stage 5.** In
a full run of the workspace on the tree that became 6224ba7, before the
tests of 62640f2 (1816 passed, 1 failed, 3 ignored), one test failed:
`transfers_between_two_runtimes_follow_the_model`
(`crates/monolith-core/tests/transfer_model.rs`, Phase 8). It is a
property test: 32 random sequences of up to 31 steps (offers, answers,
crashes at a step of the storage, Tor going away, waits) on two
runtimes over the simulated network, with a paused clock, then up to 48
hours of simulated time for every transfer to end. It failed with
"f17.bin not ended at its sender: Some(Sending) / Some(Receiving)": a
file offered by B was still being sent and received after those 48
hours. What was done since (verified):

- proptest saved the seed of the failing case and the sequence it
  shrank it to (30 steps; shrinking barely shortened it, the sign of a
  failure that seldom repeats). The test run again with the saved seed
  passed: proptest runs a saved seed first, before its random cases,
  and finds the file of saved seeds as it wrote it (proptest 1.11.0,
  `test_runner/runner.rs` and `failure_persistence/file.rs`; deduced
  from that code, since libtest keeps the output of a passing test).
- The shrunk sequence, run as a test of its own: 243 runs, 243 passed.
- The whole test, alternately on the code of this stage and at
  e723e49, the end of Stage 4, each run with 32 new random sequences: 8
  runs of each, all passed; then 20 more runs on the code of this stage,
  two at a time, all passed. In all 896 random sequences on the code of
  this stage and 256 at e723e49, with no failure. The binaries of this
  stage were built from the tree of 62640f2, whose code of the
  transfers, of the runtime and of the test 40bb0ac keeps; the full run
  on 40bb0ac passed it too, and so did both full runs of section 14 on
  272a8bc, with Rust 1.95 and with Rust 1.87.
- The code of the transfers and the test are unchanged since e723e49.
  The code of Stage 4.1 that a session without a recovery reaches
  returns before any write and any wait: `begin_show`, the count of an
  attempt and the readiness of Tor are read only for a pending contact,
  and no contact is pending in this test (deduced from the code). So the
  order of events of this test is that of Stage 4 (deduced from the
  code).
- Under the paused clock every time the code reads is the simulated
  one, and the only source of a different order from one run to the
  next is when a blocking task ends (the write of a part of a file, a
  write of the vault) against the other tasks ready at that moment. The
  same orders can happen in production.

The cause is not found. It is reported as an open problem of the
transfers of Phase 8, not of Stage 4.1. The rule of the project is that
an intermittent failure is reproduced and understood before a freeze;
the owner decided (`DESIGN_QUESTIONS.md` section 17.13) that it does not
block this stage and that finding its cause is a mandatory activity of
Stage 5, before the first public beta (`IMPLEMENTATION_PLAN.md` section
5): no retry, longer timeout, disabled case or repetition stands in for
it. Nothing was changed to make it pass; it passed in the full run of
section 14. The seed, the shrunk sequence, the log of the failure, the
243 replays, the 1152 random sequences and the notes to take the work up
(`investigation/transfer-model/RESUME.md`) are in the review archive.

**Found during the stage and fixed** (verified):

- The two sentences that say what is kept of a contact that waits
  (`REMOVE_WAITING`, `REMOVE_LAST_WAITING`, design section 11.2) were in
  `words.rs`, and neither front end showed them: removing or blocking
  such a contact asked the question of Stage 4. Fixed in 6224ba7: the
  runtime lists whether a contact waits (`ContactSummary::waiting`), the
  UI model picks the sentence (`Model::removal_of_waiting`), the dialogs
  of the desktop and `contact remove` and `contact block` say it before
  the question (tests `model::a_removal_says_what_is_kept_of_a_contact_that_waits`,
  `views::removing_or_blocking_a_contact_that_waits_says_what_is_kept_first`,
  `cli::a_recovery_with_a_contact_waiting_asks_yes_before_it_shows_and_before_it_stops_waiting`;
  the scene `recovery-remove-waiting`; faults RC31 and RC32).
- No test checked that the words of the last backup never call it safe
  or up to date (criterion 17); `model::the_words_of_the_last_backup_never_call_it_safe_or_up_to_date`
  checks every sentence they can take.
- Two crash tests failed at first through their own harness: the
  operation of the T5 test held only the identity of its node, so the
  installation closed under it and every write failed, and the T5b test
  read a confirmation as done without looking at the result of the
  write that records it. Both were fixed in the tests before 62640f2;
  neither concerned the code.
- The targeted mutation found that no test checked on its own what a
  running session of the backup party presents and is sent, and that
  two guards of the end of the wait in the UI model were held by no
  fault: filled in 40bb0ac (section 11).
- Case 13: the refusal of a contact whose keys changed after the backup
  is an admission with the standing `StaleCredential`, not a failed
  connection (section 8).
- Criterion 25: a drop can never list more than one sheet (section 9).

**Found during the completion and fixed** (verified):

- A fault of liveness of the change of connection keys (d190b6d). A
  change switches once every accepted contact was sent the new keys and
  ends once every one connected with them (`PROTOCOL.md` section 11.4,
  step 5); the core advanced it only on a session. Once the user removed
  or blocked the only contact it waited for, nothing advanced it, and it
  ran until another session came; a change whose last step fell due
  while the profile was closed stayed open after the opening. Since a
  move and the end of the identity wait for the change (P-2), the user
  could not end an identity whose last waiting contact was removed. The
  change is now advanced when a record is ended or removed and when an
  identity is added at the opening (tests
  `fe::a_change_of_keys_goes_on_once_the_contact_it_waits_for_is_removed`,
  `fe::a_switched_change_of_keys_ends_once_the_contact_it_waits_for_is_removed`,
  `fe::a_change_of_keys_due_while_nothing_watched_ends_when_the_profile_opens`;
  RC39 and RC40 caught by the second and the third, section 11). The full run of the
  tests of `monolith-core` passed after it (`core-advance-fix.log`).
- After a confirmation refused as not the change shown, the review kept
  the keys it had shown; the UI model now reads the identity again, and
  the review shows the keys as they are, its box unticked
  (`model-life::keys_that_changed_or_went_are_not_confirmed`, the scene
  `dialog-new-keys-changed`).
- The row of a move in the settings showed a way on while it waited; it
  no longer does (7bae11a).

## 16. Residual limits

The limits of design section 6, which hold while the guarantees of
ADR 0019 and of `PROTOCOL.md` section 19.3 are kept:

- L1. A backup behind the sheet does not recover offline.
- L2. A used sheet with a backup behind it cannot be told from the
  newest offline; caught at the first check of a contact that holds the
  later event.
- L3. A later event that no checked contact holds stays unseen.
- L4. Continuity with each earlier contact needs that contact reached
  once.
- L5. The thief of the old device or of the backup keeps the backup's
  transport keys and the Onion Service key until each contact is reached
  (said in one sentence, `words::NOT_TOLD_RISK`).
- L6. A contact whose keys for the identity changed after the backup
  cannot be checked and stays pending.
- L7. A contact added after the rotation that already held the identity
  from elsewhere is not told apart from a new contact.
- L8. A race inside one session.
- L9. The contacts the user stopped waiting for are shown the new state
  without a check; each of their users confirms the new keys, and can
  compare the connection code only by a channel of their own (section
  4.7 of the design; P-4 resolved, section 15).
- L10. A later state made from a copy of the profile is not taken.
- L11. A reader of the vault who holds a candidate identity can test a
  digest, since the salt is in the same vault.

Also residual:

- A restore stopped during its write can leave a new vault that does not
  authenticate (`vault.new`) and no vault (criterion 13). Opening the
  folder reports it and leaves it as it is, and a new restore into the
  same folder is refused while it is there, as `STORAGE.md` section 3.5
  says of any vault being created; the user restores into another
  folder, or removes it. This is the behaviour of Stage 4 for the
  creation of a vault, not changed by this stage, and no data of the
  backup is lost, since the backup file is only read.
- A move of the restored device after T4 cannot be made while a drop is
  possible (criterion 15), so the bound of 16 sheets in the lists of a
  drop is shown at the level of the vault and of the words only.
- The times of the first round are theoretical bounds under stated
  conditions (design section 4.4); no front end promises a duration.
- Extended fuzzing and measurements of time, memory and traffic are for
  Stage 5.
- The reading of secrets on the Windows command line stays a separate
  proposal (not in 4.1).
- The private Tor network test of a recovery between real nodes is for
  Stage 5.

## 17. Points for the independent review (PQ-2)

ADR 0021 is in the scope of PQ-2 (`THREAT_MODEL.md` section 12.2, item
9). Points where a reader who did not write the code is most useful:

1. That nothing signed since the restore reaches a pending contact
   before its show, by any path: dial, answer, EndpointUpdate, fetch,
   pages, abandonment (`presented_state_on`, `current_update_on`, the
   parties of `identity.rs`, `begin_show`).
2. That `shown` is durable before the first byte of a show leaves, and
   that a crash between them leaves a state that shows nothing more
   (criterion 13).
3. The drop (T6a): that the log, the keys, the kit and the change are
   all put back, and that a drop never follows a show.
4. The digest of a removed contact (RD11): its making, its removal, its
   erasure at T8, T9 and T6a, and what a reader of the vault learns
   (L11).
5. P-1, the successor on the session after the check, and the text of
   `PROTOCOL.md` section 19.3 as aligned by N1 (section 6.1).
6. The fetch rule while contacts are pending, after a restart too.
7. The confirmation of new connection keys (design section 4.7): that
   only the pending successor shown is confirmed, that a conflict is
   never shown or confirmed as new keys, that the connection code (15
   bytes of the transport commitment) is enough to tell two sets of
   keys apart by eye, and the words of the end of the wait.
8. The fault of liveness fixed in d190b6d: that a change of connection
   keys can no longer stall with nobody left to wait for.

## 18. Conditions before a push

- Met on 2026-12-21 (`DESIGN_QUESTIONS.md` section 17.14): the owner read
  this report and the review archive of 7c5cbbb, approved the alignments
  N1, N2 and N3 of section 6.1, now applied, and authorized the push of
  this branch.
- After the push: the remote CI on the pushed commit, all jobs. Its
  result is reported outside the repository.
- The intermittent failure of the transfer model of Phase 8 (section
  15) does not block this stage, by the owner's decision; its cause is a
  mandatory activity of Stage 5, before the first public beta.
- The physical checks of section 13 stay PENDING USER VALIDATION until
  the owner makes them; they do not block a push of code, and they block
  any distribution of the printed page.
- PQ-2 stays mandatory before any statement that Monolith is fit for
  sensitive communication.

### 18.1 The push and its result

Added on 2026-12-21, after the push, with the first commit of Stage 5A.
The row of criterion 21 and the sentence of the introduction on the push
were changed for it; the rest stands as it was delivered.

- Local checks: those of section 14, on 272a8bc. The commits after it, up
  to da8f9c5, change documents only.
- Remote checks: the owner authorized the push of the branch alone
  (`DESIGN_QUESTIONS.md` section 17.14). It ended at da8f9c5. The remote
  CI on it, run 50860424284, passed 15 of 15 jobs at the first attempt.
- Manual checks: the reading of the QR codes with phones stays PENDING
  USER VALIDATION (section 13). No remote or local check stands in for
  it.

RC27 stays an accepted exception, a redundant check (46 of 47 faults
caught). PQ-2 stays open.

## 19. Review archive

Outside the repository, `monolith-stage4_1-review-<commit>.zip`, where
`<commit>` is the last commit of the stage. It holds this report, ADR
0021 and every document the stage changed, the diff from e723e49, the
diff of phase B from f11c851 and the diff of the completion from
08a9a11, the history of the stage, the logs of section 14 with local
paths replaced, the screens of the lifecycle, of the recovery and of new
connection keys at the three sizes in both themes (section 12), the
evidence of P-4 and P-2 (`p4/`: the result of each of their tests in the
full run), the evidence of the intermittent failure of the transfer
model with the notes to take it up, the QR material with its procedure
and checklist, the regression table, the results of the four runs of
the mutation, and `MANIFEST.sha256`, the SHA-256 of every other file,
checked against the archive once it was written. The archives of 08a9a11
and of 7c5cbbb are kept as they were; a supplementary archive holds the
commit that applies N1 to N3, the normative texts as they then stand, and
the summary and logs of the remote CI. Every identity, card, sheet, name
and message in them is synthetic.
