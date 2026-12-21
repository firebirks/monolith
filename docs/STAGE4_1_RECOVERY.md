# Stage 4.1: the recovery of an identity without its contacts

Status: approved for phase B on 2026-12-20. The owner authorized Stage
4.1 in two phases (`DESIGN_QUESTIONS.md` section 17.10): this design,
with the amendment of the specification it needs (ADR 0021), and then
the implementation (phase B). The owner decided on the version committed
first (fb629c8, section 17.11), then approved ADR 0021 and this design
as committed in f11c851, decided RD11 to RD13 and set precisions on what
the user is told (section 17.12). This version carries those decisions;
section 14 lists them all. The report of phase B is
`STAGE4_1_IMPLEMENTATION.md`. The completion of phase B, authorized on
2026-12-20, adds the confirmation of new connection keys at a contact
(section 4.7, cases 34 to 37, criteria 29 and 30), says which operations
wait for a change of connection keys (section 4.3), and splits criteria
15 and 25 by what can be reached. The owner approved the completion on
2026-12-21, with three alignments of the normative texts (section 17.14 of
`DESIGN_QUESTIONS.md`). Stage 5 is not authorized. No document says
that Monolith is fit for sensitive communication before the independent
review of PQ-2.

## 1. Goal and scope

A user who holds an up-to-date backup, its passphrase and the newest
recovery sheet recovers the identity alone, offline included. Contacts
are not a requirement of the recovery when what the user holds is
enough, and the dependence on them does not move to the use of the
identity afterwards (decisions 1 and 2).

In scope:

- the recovery on the device: the rotation signed without any contact
  reached, when the backup's head and the sheet agree;
- the check of each contact the identity held before it is shown the
  new state, what a check that finds a later event does, and the end of
  the wait by the user;
- which contacts show a head: a contact of the backup by admitting the
  backup's credential, any contact by pages (decision 3, RD3,
  `STAGE4_FRONTENDS.md` section 23.3);
- the change of transport keys that follows the recovery, switched at
  once;
- the confirmation before the first operation that would make the new
  state public while contacts wait (RD2);
- readiness: what the device knows of the last backup it saved and of
  the sheet, a request for a backup after every change of keys, a check
  of the recovery material with no lasting effect (decision 5, RD6, RD7);
- the vault's payload, version 4, and what it keeps and erases (RD5,
  RD8);
- the words, the desktop and the CLI for all of it.

Out of scope: the sheet as the anchor of the state (decision 8), a long
code on the sheet (decision 9), recovery without a backup (P12, decision
10), a single permanent sheet and the sheet in the backup (decision 11),
any change of the Onion Service address (RD4: a future study of its
own), the command line's reading of secrets on Windows (a separate task
before the public beta), Stage 5.

Constraints of the brief, for both phases: Rust 1.87; no `unsafe` in the
product's crates; no `snow`; no change to the cryptographic primitives,
the wire formats or the normative vectors; no central service and no
required outside infrastructure; `baseline-classical` untouched; no
functional regression accepted implicitly; small commits, each one
building; author and committer `firebirks`, no trailer; at most two Cargo
jobs; no push, merge, tag or release without the owner.

## 2. What Stage 4 does, and what is wrong with it

- `LocalIdentity` keeps `restoring` in the vault and `reached`, the head
  each contact showed, in memory only. `rotates()` refuses a restoring
  identity while `reached` is empty, so the recovery needs at least one
  contact reached since the last start.
- Every confirmed session of a restoring identity fills `reached` with
  the count of the backup's log, whichever side opened it and whenever
  the contact was added (`identity.rs`, the `Action::Confirmed` branch).
  A session the contact opened shows nothing of what the contact holds,
  and a contact added after the restore holds only what the device gave
  it: observations O1 and O2 of `STAGE4_FRONTENDS.md` section 23.3. With
  a used sheet, either lets the device sign a second history.
- The pages of section 4.8 fill `reached` with their count, which is
  right.
- `finish_restoring` rotates with the sheet, keeping the transport keys,
  and begins a change of transport keys; the runtime then switches once
  every accepted contact was sent the new keys. The runtime can end a
  change by force (`finish_key_change`); no front end offers it.
- The words say that a contact must be online (`FINISH_NONE`, `RESTORE`),
  and the desktop, the CLI and the UI model refuse the end of a recovery
  before a contact was reached. After a recovery they tell the user to
  destroy "your old sheet" (`SHEET_DESTROY_OLD`).

The counting is a defect against the text of `PROTOCOL.md` section 19.3,
which has the device dial its contacts with the backup's credential; it
is corrected whatever the owner decides on ADR 0021. The rest is the
rule the amendment changes.

## 3. Terms

- **Contact of the backup**: an identity the restored backup held as a
  contact.
- **Showing a head**: a contact of the backup admits a session this
  device opened with the backup's credential (its head is the backup's
  key state), or any contact sends the pages of section 4.8 (its head is
  their count). Nothing else shows a head.
- **Pending contact**: a contact the identity held when it rotated, not
  yet shown the rotation. A mark on the contact's record: it ends when the
  contact is shown the rotation, when the user deletes or blocks the
  contact, when the contact authenticates a session with the new transport
  keys (it then holds a card of the new state that the user gave it), and
  when the user ends the wait. A contact deleted or blocked while pending
  and added again while another contact is pending is pending again
  (RD11, section 11.2).
- **Digest of a removed contact**: what the device keeps of a pending
  contact the user deleted or blocked while another contact stays
  pending, so that adding it again makes it pending again: SHA-256 of a
  fixed label, a salt of the recovery and the contact's identity, 32
  bytes, and nothing else (section 11.2).
- **Backup party**: the backup's credential, its transport keys and the
  log up to its key state; what a pending contact is given.
- **Old-keys party**: the credential of the new key state with the
  backup's transport keys, for sessions the device opens to contacts
  that still hold those keys.
- **Check**: a session the device opens with the backup party. Admitted:
  the contact's head is the backup's key state. Pages: the contact's
  head is their count.
- **Show**: the rotation and the successor sent to a pending contact, on
  the session of a check it admitted, or on the session the device opens
  with the old-keys party right after pages that agree with its log
  (they stop at or before the head it rotated from, or hold its rotation,
  which the contact was shown before: an earlier show that broke before
  it was recorded, or one by the device whose backup was restored, T1b).
- **First round**: after the rotation, one counted attempt to check
  every pending contact (section 4.4). No show happens before it is over.
- **Shown**: anything signed since the restore was sent to a peer (an
  event, or a credential under a key state made since, in a handshake,
  an EndpointUpdate or a fetch answer), or a card of such a state was
  exported. Recorded durably before the bytes leave.
- **Drop**: undoing everything signed since the restore, which nobody
  was shown (T6a).
- **Ending the wait**: the user's decision to stop waiting for the
  contacts still pending (section 4.5, RD10).

## 4. States and transitions

### 4.1 States and transitions

A restored identity is in one of these states. The first exists today;
the second is new; the third is any identity; the fourth exists today and
gains one way in.

| State | Stored | What the identity does |
| --- | --- | --- |
| Restoring | `restoring`, the heads shown | presents the backup party to everyone; dials its contacts; takes pages; signs nothing |
| Recovered, telling its contacts | the events signed since the restore, the backup party, the old-keys party, the pending marks, `shown`, where the first round stands, the sheets made and backups saved since the restore | answers with the new transport keys; works with every contact that is not pending; gives pending contacts the backup party and nothing newer; checks and shows them |
| Active | as any identity | as today |
| In conflict with itself | the evidence of the second history | rotates no more; goes on with the contacts that hold its rotation; shows the user both events |

```
                 restore (T1, T1b)
                      |
                      v
   +-------------- Restoring <------------------------+
   |                  |  ^ heads shown, pages (T2)    |
   | second history   |  |                            |
   | in pages (T3)    |  finish with the sheet (T4)   | drop: later event
   v                  v                               | found, nothing shown (T6a)
 In conflict  <--  Recovered, telling its contacts ---+
 with itself  (T6b)   |  ^ checks, shows, deletions, new contacts
                      |  |  (T5, T5b, T7, D)
                      v
                    Active  (nobody pending: T8; the user ends the wait: T9)
```

| | From | Trigger | Effect | Durable write |
| --- | --- | --- | --- | --- |
| T1 | (none) | restore of a backup saved by an Active or Restoring identity | Restoring | the new vault, in one creation, as today |
| T1b | (none) | restore of a backup saved while Recovered | Restoring at the backup's head; the contacts pending in that backup stay pending, with its backup party; `shown` set | the same |
| T2 | Restoring | a contact shows a head | the head kept for condition 2; pages taken into the log | the head and the log |
| T3 | Restoring | pages with a second history | in conflict with itself, as today | the evidence |
| T4 | Restoring | the user finishes with a sheet: conditions 1, 3, 4 and 5 of section 19.3, and condition 2 as amended (no contact needed) | rotation signed; new sheet to confirm; old-keys party and successor signed, the switch made; every contact held now pending; the first round not begun; if no contact is held, Active at once | the rotation, the new kit, the change, both parties, the pending marks, in one write before anything is sent or answered |
| T5 | Recovered | a show to a pending contact, after the first round | events after its head, the credential of the new key state and the successor sent; no longer pending once the successor was written on the session of the show | `shown`, before the update is sent; the mark, with the successor sent (a show that breaks before leaves the contact pending, and the next check starts again) |
| T5b | Recovered | a pending contact authenticates a session with the new transport keys | no longer pending; nothing is sent that it does not hold | the mark |
| D | Recovered | the user deletes or blocks a pending contact | the record ends as any deletion or block; its mark goes with it; if another contact stays pending, the digest of its identity is kept (RD11); if none does, T8 | the record and the digest, in the write of the deletion |
| R | Recovered | the user adds a contact whose digest is kept (by its card, or by accepting its request) | pending again, with no confirmation (it is shown nothing new); in the first round if that is not over; the digest removed | the record, its mark and the digest, in one write |
| T6a | Recovered | a check: pages with an event after the head the device rotated from; `shown` not set | drop: every event signed since the restore, their authority keys and kits, the change and its new keys deleted; the pages taken against the log up to that head; Restoring again, answering with the backup's keys; the digests erased; the notice of section 4.6 | one write: the log, the keys, the kits, the change, `restoring`, the digests, the record of the drop |
| T6b | Recovered | the same, `shown` set | in conflict with itself; nothing more shown to any pending contact; the user sees both events | the evidence |
| T7 | Recovered | anything signed since the restore is about to reach a peer that is not pending (a contact added after the rotation, an exported card), or the identity is ended; the first time, after the user's confirmation (section 4.3) | `shown` set | `shown`, before the bytes leave |
| T8 | Recovered | no contact is pending any more (T5, T5b, D) | Active; the backup party, the record of the recovery, its salt and the digests erased; the change of transport keys goes on as any | in the write that leaves none pending |
| T9 | Recovered | the user ends the wait (section 4.5) | Active; the marks cleared; `shown` set; the change ended by force; the backup party, the record of the recovery, its salt and the digests erased | one write |

### 4.2 What the user sees

The user is shown one of six states for a restored identity. They follow
from the stored state alone, in this order of precedence, so that exactly
one holds:

| State shown | Holds when | What it says |
| --- | --- | --- |
| Identity in conflict | in conflict with itself (T3 or T6b) | that two different moves of the identity exist; both, side by side, as today; after T6b, which contacts follow this device and that the others are told nothing more; the advice to make a new identity |
| Recovery undone | Restoring with the record of a drop (T6a) | the notice of section 4.6 |
| Restore in progress | Restoring | that the identity was restored from a backup; the number of the sheet that can finish it; the heads contacts showed so far, if any; that the newest sheet finishes it on this device when the backup holds the last move |
| Recovered on this device | Recovered, the first round not begun | that the recovery is finished on this device and the identity can be used; that N earlier contacts are not told yet, and will be once the device is online; that nothing else waits for them |
| Telling earlier contacts | Recovered, the first round begun or over | how many earlier contacts were told and how many still wait, each with its status below; how many removed contacts would be recognized if added again; how to end the wait (section 4.5) |
| Earlier contacts told | Active, with the summary of a recovery the user has not dismissed | how many contacts were told, deleted by the user, or no longer waited for; then nothing more about the recovery |

A state is never shown that the stored state does not hold: a recovery is
called finished only after the write of T4, a contact told only after the
write of T5, and the recovery undone only after the write of T6a.

The status of each earlier contact (`DESIGN_QUESTIONS.md` section 17.12,
point 3.1) is one of:

| Status | Holds when |
| --- | --- |
| Update prepared | pending, and not tried since the rotation (or since the last start, while the first round runs again) |
| Attempt made | pending and tried: with when, and what happened (no answer, refused, showed the head of the backup, showed a later move) |
| Update sent | no longer pending: the new state and the successor were written on the session of its show (T5); the device does not know whether the contact kept them |
| Confirmed by the contact | the contact opened or accepted a session with the new connection keys: it holds the new state |
| No longer waited for | pending when the user ended the wait (T9); reached later as section 4.5 says |

"Update sent" never reads as a delivery the contact confirmed: only a
session with the new connection keys confirms one.

The milestones of a recovery (point 3.2) are told apart, each only after
the write that makes it:

- the end of the wait (T9): the user stopped waiting; the contacts still
  pending are told without a check;
- the end of the telling (T8): no contact is pending any more;
- the end of the change of connection keys: every contact confirmed the
  new keys, or the user ended the change; only then are the old
  connection keys erased;
- the erasure of what was kept to reach earlier contacts the old way:
  the backup's credential, the record of the recovery and the digests go
  at T8 or T9; the old connection keys at the end of the change, which
  T9 makes at once and T8 does not. Nothing is called erased while the
  vault still holds it.

### 4.3 The confirmation before the first show (RD2)

While an identity is Recovered, at least one contact is pending and
`shown` is not set, the first operation the user asks for that would show
the new state to someone waits for the user's confirmation.

- The operations: showing, saving, copying or printing the identity's
  card or an invitation; adding a contact by its card; accepting a
  contact's request; ending the wait (whose own confirmation includes
  this one, section 4.5). Adding a contact whose
  digest is kept asks nothing: it is pending again and is shown nothing
  new (transition R). Nothing else asks: not a
  message or a file to a contact added after the rotation (there is none
  before `shown`), not the sheet, a backup, a move to new keys or the
  check of the recovery material, none of which shows the new state.
- Ending the identity is not among them, and neither is a move to new
  keys: while contacts are pending the change of connection keys of T4
  runs, and the core refuses both until it ends, as it has since Stage 3
  for any change. Both front ends say so before asking for anything (no
  sheet is typed in vain): the operation waits for the change of
  connection keys; while earlier contacts wait, it ends when the user
  ends the wait (section 4.5) or when every earlier contact was told and
  connected with the new keys; once none waits, when every contact
  connected with them. ADR 0021, decision 5, says the same since
  the alignment N2 of 2026-12-21 (`DESIGN_QUESTIONS.md` section 17.14).
- Confirmed: `shown` is written before the operation shows anything, and
  no later operation of this recovery asks again, since nothing is left
  to become irreversible. Declined or abandoned: the operation is not
  done, nothing is written, and the next such operation asks again,
  because each is a new request of the user.
- Not preselected: on the desktop a box that is not checked ("I
  understand that this recovery can then no longer be undone"), a button
  to go on that stays disabled until the box is checked, and the focus
  and the Enter key on "Not now". In the CLI the operation goes on only
  if the user types `yes`; an empty line, the end of the input or any
  other answer stops it, and no option skips the question.
- The words, with no cryptographic term (section 13): that the identity
  is recovered on this device; that N earlier contacts are not told yet,
  and how many were checked so far; that Monolith first checks with each
  of them that the sheet used was the newest one; that if the user goes
  on now, the recovery can no longer be undone if a check then finds that
  the sheet had already been used, and that some earlier contacts could
  then no longer talk to this identity; that waiting costs nothing else;
  and that the question is not asked again for this recovery.

### 4.4 The first round

The first round lets a contact that holds a later event show it before
any pending contact is shown the rotation. It never holds back the use of
the identity: only the shows to pending contacts wait for it.

- Who is in it: the contacts pending when it begins. It begins at T4 if
  the device is online then, and otherwise as soon as it is; a start that
  finds it begun and not over begins it again from the start.
- What counts as an attempt: a dial that ended, whatever the outcome: the
  contact admitted the backup party, sent pages, refused, did not answer
  within the deadline of the handshake (at most 72 s, P13), or its
  service or a circuit to it could not be reached. It counts only if this
  device's Tor was ready when the dial began; a failure of this device's
  own network does not count, and the contact is dialed again.
- Who leaves it: a contact deleted or blocked, one that is no longer
  pending (T5b), all of them when the user ends the wait. A contact that
  is pending again (transition R) joins it if it is not over.
- When it is over: once every contact still in it has one counted
  attempt. A contact that never answers costs one attempt.
- How long it takes (point 3.4 of `DESIGN_QUESTIONS.md` section 17.12).
  Three times are kept apart:
  - The network time of one attempt is bounded by the local deadlines:
    opening a stream to the contact's service takes at most 120 s
    (`CONNECT_TIMEOUT`), a handshake at most 72 s (P13), and a fetch, when
    the record needs one first, at most 120 s and 79 s per stream. An
    attempt with one credential to dial and no fetch therefore ends
    within 192 s, whatever the contact does.
  - The local availability: attempts count only while this device's Tor
    is ready. Time offline, or with Tor not ready, is not bounded and
    does not count.
  - The actual duration: dials run 4 at a time (`MAX_CONCURRENT_DIALS`),
    so with Tor ready throughout and one credential per contact, the
    round lasts at most about ceil(n / 4) times 192 s for n contacts of
    which none answers: 16 minutes for 20, about 13.3 hours for 1000.
    These are theoretical upper bounds under the stated conditions; a
    contact that answers or whose service is known to be absent ends its
    attempt sooner, and the times on the Tor network are measured at
    Stage 5, not before. The words never present them as a promise.
- What waits for it: the shows to pending contacts. Nothing else: the
  identity sends and receives with contacts added after the rotation, its
  card can be shown (after the confirmation of section 4.3), backups,
  sheets and moves work as for any identity. The user can also end the
  wait at any time (section 4.5).
- Stored: not begun, begun, over. Each show after the round is made on a
  check of its own.

### 4.5 Ending the wait (RD10)

The user can stop waiting for the contacts still pending. It is the end
of the change of transport keys "when the user says so" of `PROTOCOL.md`
section 11.4, applied while contacts are pending.

- Offered while the identity is Recovered and not in conflict, with at
  least one contact pending. Never done by Monolith on its own, never at a
  deadline, never preselected.
- The confirmation lists every contact still pending, by name, with when
  it was last tried and what happened then. It says, with no
  cryptographic term, that:
  - Monolith will tell these contacts of the recovery without first
    checking with each of them that the sheet used was the newest one;
  - each of them will see new connection keys for the identity, and
    must confirm them on its own device before the two can talk again,
    which Monolith can no longer do for them; its user can compare the
    connection code shown there with the one this identity shows
    (section 4.7); until then messages wait on both sides;
  - if the sheet used had already been used, for example on the lost
    device, these contacts may see the identity as in conflict and stop
    talking to it, and this recovery can then no longer be undone;
  - Monolith deletes what it kept to reach them the old way.

  It has the same form as the confirmation of section 4.3: a box not
  checked, a button disabled until it is, the focus on "Keep waiting"; in
  the CLI only `yes` goes on.
- Effects, in one write (T9): the pending marks are cleared, `shown` is
  set, the change of transport keys is ended by force (the old transport
  keys are erased; the commitment of the retired keys stays, as section
  11.4 requires of any change), the backup party, the record of the
  recovery, its salt and the digests are erased, and the identity is
  Active, with a summary for the user. The words tell the end of the
  wait, the end of the change and the erasure apart (section 4.2).
- Afterwards the contacts that were pending are reached as section 11.4
  says of contacts that did not promote before the old keys were dropped:
  the device dials them with the new keys, and each of their users is
  asked to confirm them (rule 5, section 4.7); they can also fetch the
  new state with their card of the old keys (section 18.2), which their
  users confirm the same way; or the user gives them the new card by
  hand, which their users import into the record they hold and confirm
  the same way. Nothing is kept about them beyond their records.

### 4.6 The undone recovery (T6a)

A drop happens only if the sheet used had already been used, or someone
else moved the identity first, and nothing was shown yet. What the user
is told, and how:

- A notice that stays, across restarts, until the user dismisses it with
  an explicit action; the state shown is "Recovery undone" until the user
  finishes a recovery again.
- What happened: a contact holds a later move of this identity, made
  elsewhere, so the sheet used had already been used; nothing was sent to
  anyone, and the recovery on this device was undone.
- Which sheets no longer work: the number and the date of each sheet
  made on this device since the restore, "if you still have them, you
  can destroy them". Monolith cannot know of copies or of sheets printed
  elsewhere, and says so.
- Which backups hold the undone recovery: the date and time of each
  backup saved from this device since the restore, "do not restore them;
  delete them and their copies if you can". Only dates and times are
  kept, precise enough to tell two successive saves apart (RD13): no file
  name, no path, nothing about where a backup went. Monolith knows
  neither where they are now nor of copies made since, and says so; the
  check of the recovery material (section 10) tells whether any backup
  file holds the undone recovery, so the user need not have kept track of
  them.
- The lists are bounded: the 16 most recent sheets and the 32 most recent
  backups are listed, with the count of those made earlier. When a list
  is not complete the notice says so, with how many are missing and that
  their dates are not kept (point 3.3). A drop lists one sheet only, the
  one made at T4: a second sheet needs a move of the restored device or
  a restore of a backup saved during the recovery, and neither can end
  in a drop (criterion 15); the bound on sheets holds in the vault and
  in the words.
- How to go on: finish again with sheet number N or a later one, the
  sheet of the move the contact showed. If the user has no such sheet,
  someone else made that move, perhaps with a copy of the sheet: the
  identity cannot be recovered, and the user is advised to make a new
  identity and tell its contacts. Once finished, save a new backup.
- The words never assume that the user kept every earlier sheet or
  backup.

The words about sheets while a recovery can still be undone (`shown` not
set and contacts pending) change:

- After T4 the user is told to destroy the sheet just used, by its
  number: it will never work again, whatever happens.
- They no longer say "your old sheet". They say to keep any other
  recovery sheet of this identity the user may hold until the earlier
  contacts are told, because if the recovery is undone the sheet of a
  later move may be needed.
- The new sheet is written down and checked as usual; the user is told
  that if the recovery is undone, Monolith says so and this sheet stops
  working.
- Once the recovery can no longer be undone (`shown` set, or T8), one
  notice says that any older sheet of this identity can now be destroyed.

### 4.7 New connection keys at a contact (P-4)

`PROTOCOL.md` section 11.4, rule 5: other transport keys of an accepted
contact, presented without an announcement, fetched, or imported with
its card, become its pending successor, which becomes active only when
the user confirms exactly that credential. After the end of the wait
(section 4.5) this is what each contact that was pending meets; outside
a recovery, a contact that missed a change of connection keys that
ended by force, and a user who imports a newer card of an accepted
contact. Until the confirmation the contact is not dialed with those
keys, and messages wait on both sides. This is the side of the
contact's user; nothing changes on the side of the identity that
recovered.

- What the contact's user sees: a notice in the conversation and a mark
  in the list ("new keys to confirm"), told by an icon and words, not by
  colour alone, which stay across restarts until the keys are confirmed
  or no longer wait; the details of the contact say the same and offer
  the review.
- The review says, without cryptographic terms: who has new connection
  keys, and why that happens (a recovery on another device, or a change
  of keys this device did not take part in); the connection code of the
  new keys, in six groups of four characters, to compare with the code
  the contact's own device shows for its identity (`identity show`, or
  the settings of the identity); whether the keys came with a card the
  user imported, and whether the address of the contact changes; that
  messages wait meanwhile, and that the user can decide later.
- Confirmation: a box not checked ("These are the new keys of my
  contact"), a button disabled until it is, the focus on "Not now";
  closing the dialog is "Not now"; in the CLI only `confirm` goes on,
  and anything else, an empty line or the end of the input leaves the
  keys waiting. Monolith never confirms on its own, at a deadline, or
  preselected.
- Exactness: the command carries the change shown (code, card,
  address, key state, epoch); the runtime reads the pending successor
  again and refuses anything else as "not the change shown", with
  nothing changed, and the review then shows the keys as they are now,
  its box unchecked. The core confirms only that credential
  (`confirm_pending`).
- Effects: the pending successor becomes the active credential, the
  sessions of the keys it replaces are withdrawn, and the contact is
  dialed with the new keys. The record, its verified mark, its name, the
  conversation and its history stay; the queued messages of both sides
  are delivered once a session stands. Nothing is deleted and nothing is
  added again.
- Kept apart: a contact in conflict, or ended, is never shown as new
  keys to confirm, and its confirmation is refused. A contact requested
  and not yet accepted is judged by rule 6, not here.
- The connection code of an identity is shown in its settings and by
  `identity show`, unless the identity has ended: the code of the keys
  it answers with, which its contacts compare.
- The code is the first 15 bytes of the transport commitment of the
  credential (`PROTOCOL.md` section 11.1), in the base32 the
  fingerprints use (`monolith_identity::base32`): enough to tell two sets
  of keys apart by eye. It is not the fingerprint of the identity, which
  does not change.

## 5. Offline and back online

Offline, at the restore or for good:

- The profile opens; every identity is Restoring. A sheet that matches
  the head of the backup finishes the recovery on the device (T4). No
  network is touched: the rotation, the new kit, the change and the
  parties are written, the new sheet is shown to be printed and
  confirmed, and the backup request follows (section 10).
- A sheet that does not match the backup's head is refused as today:
  `Used` if an earlier event committed to it, `NotCurrent` if none did
  (the sheet of a head not learned, or of another backup), and a
  mistyped or foreign sheet by its check bytes. Offline, only a contact
  that holds the later events can change that, or the deferred study of
  the sheet as an anchor.
- Everything that needs no network works as for any identity: the
  identity, its contacts and their history, the sheet, the backup, the
  check of the recovery material, the card for new contacts (after the
  confirmation of section 4.3).
- Nothing expires. An identity can stay Recovered with every contact
  pending for as long as the user stays offline; the first round has not
  begun, and the state shown is "Recovered on this device".

Back online:

- The Onion Service is published as today, answering with the new
  transport keys.
- The first round begins (section 4.4). Then each pending contact is
  checked again on the schedule of queued messages, and shown the
  rotation at its first check that allows it (T5), until it is shown, the
  user deletes it, or the user ends the wait; the user can ask for a
  check at once.
- Contacts added after the rotation work at once; nothing about them
  waits for the round.
- Each check ends in T5 (the common case), T6a or T6b. T6a and T6b
  happen only if the sheet was used or someone else rotated first.

## 6. The five cases of decision 2

| Case | What happens | What the user is told |
| --- | --- | --- |
| The identity never had contacts | T4 with nobody pending: Active at once, offline included. | the recovery is finished |
| No contact can be reached | T4; every contact pending. The identity is usable at once with new contacts, after one confirmation; the pending ones are checked when reached. | the recovery is finished; N contacts are not yet told; nothing else waits for them |
| Every earlier contact is gone for good | as above; each costs one dial on the schedule. The user can delete them, or end the wait (section 4.5); either erases what was kept for them. | the same, with when each was last tried, and both ways out |
| New contacts after the recovery | they get the new state and the new transport keys at once, after the confirmation of section 4.3 for the first operation that shows it. From then on, a later event found by a check is T6b, not T6a. | the confirmation, once |
| The user stays offline for good | Recovered, with everything local working; the checks wait. | the recovery is finished on this device; the contacts will be told when it is online |

Limits that cannot be removed while the guarantees of ADR 0019 and of
section 19.3 are kept:

- **L1. A backup behind the sheet does not recover offline.** The device
  cannot sign at a head it does not hold, and only a contact holds the
  missing events. Unchanged; the sheet as an anchor is the deferred
  study.
- **L2. A used sheet with a backup behind it cannot be told from the
  newest offline.** The device signs a second history. It is caught at
  the first check of a contact that holds the later event, and dropped
  only if nothing was shown yet; otherwise the identity is in conflict
  with itself.
- **L3. A later event that no checked contact holds** stays unseen, as
  today: the rotation is then a second event that the contacts holding
  the later one never see from this device, and mark as a conflict if
  they see both through another device.
- **L4. Continuity with each contact the identity held needs that
  contact reached once,** by a check, by the new keys after the end of
  the wait, or by a card by hand. Until then it cannot reach the
  identity and is told nothing.
- **L5. The thief of the old device or of the backup keeps the backup's
  transport keys and the Onion Service key.** A pending contact that
  dials the identity reaches only the thief, if the thief runs the
  service, until the identity reaches it; and the thief can compete for
  the Onion Service address for good (section 9).
- **L6. A contact whose active transport keys for the identity are no
  longer the backup's** (the keys changed after the backup) refuses the
  backup's credential without pages: it cannot be checked and stays
  pending until the user gives it a card by hand, deletes it, or ends the
  wait.
- **L7. A contact added after the rotation that already held the
  identity from elsewhere** (added on the lost device after the backup,
  reached by a thief, or deleted or blocked as the last pending contact
  and added again) is not told apart from a new contact. If it holds a
  later event, it marks a conflict when it is shown the rotation. That
  needs a used sheet or a rotation by someone else (L2). A pending contact
  deleted while another is pending and added again is pending again
  (RD11), and is not in this limit.
- **L8. A race inside one session.** A later event that reaches a
  contact during the session of its check, from another device, is not
  seen by the check.
- **L9. The contacts the user stopped waiting for** are shown the new
  state without a check, as today every contact not reached before the
  rotation is: if the sheet had been used, those that hold the later
  event mark a conflict.
- **L10. A later state made from a copy of this profile.** If a backup
  saved while Recovered is restored on another device that then moves
  the identity on, a pending contact can show this device pages that
  hold its own rotation and a later move. A recovered identity does not
  take them: the contact stays pending, is shown nothing, and its status
  says what it showed. The user decides, as for any identity used on two
  devices.
- **L11. The digest of a removed contact** hides its identity from a
  reader of the vault who does not already know it. A reader of the vault,
  or of a backup saved while contacts are pending, who holds a candidate
  identity can tell whether it is one of them: the salt is in the same
  vault.

## 7. Functional cases

"Today" is the behaviour of e723e49, with the counting defect where it
applies; "proposed" is with ADR 0021 approved and phase B done. k is
the head of the backup.

| # | Backup | Sheet typed | Contacts | Today | Proposed |
| --- | --- | --- | --- | --- | --- |
| 1 | at the head | newest | none ever | refused for good (`NotNow`); a contact added later unlocks it (O1) | finished on the device; Active |
| 2 | at the head | newest | none reachable | refused until one answers | finished on the device; all pending; shown when reached (T5) |
| 3 | at the head | newest | some reachable at k | finished once one answered | finished before or after they answer; the same outcome |
| 4 | behind (lost device at k+1) | newest (k+1) | none reachable | refused (`NotCurrent`) | refused (`NotCurrent`): L1 |
| 5 | behind | newest (k+1) | one holding k+1 reachable | pages, then finished | the same |
| 6 | behind | used (k) | none reachable, then one holding k+1 | refused while none answered; then `Used` | finished on the device (L2); the first round finds the later event: dropped (T6a), and the newest sheet finishes; with a new contact shown first: in conflict with itself (T6b) |
| 7 | behind | used (k) | one holding k+1 answers before the user finishes | `Used` | `Used`, the same |
| 8 | behind | used (k) | only a contact that opens the session itself, holding k+1 | finished, and that contact marks a conflict (O2) | the inbound session shows nothing; finished on the device as in 6; the first round drops it (T6a) |
| 9 | any | of another identity, or mistyped | any | refused by the check bytes | the same |
| 10 | at the head | none (the kit was declined) | any | cannot rotate | the same; the identity stays Restoring and usable as today |
| 11 | at the head; device stolen, sheet safe | newest | some | finished once one answered; the thief cut off contact by contact | finished on the device; new contacts never see the old keys; each contact held cut off from the thief at its show (L5 until then) |
| 12 | at the head; thief rotated first with a copy of the newest sheet | newest (now used) | some holding the thief's k+1 | `Used` once one answered: lost | finished on the device; dropped at the first check that meets the thief's move (T6a); the sheet is then `Used`: lost, as today, and the notice says so |
| 13 | at the head | newest | a contact whose active keys for the identity changed after the backup | that contact refuses the backup's credential | the same, and it stays pending (L6) |
| 14 | at the head | newest | contacts added after the restore only | they unlock the recovery (O1) | they never count; the recovery needs none; they are pending if held at the rotation, and shown after the first round |
| 15 | the same backup restored on two devices | newest on both | some | both rotate where they reach first | both finish on the device; the second to check a contact the first one showed finds its rotation: T6a (it is then Restoring at a head whose sheet the first device printed) or T6b |
| 16 | behind | used (k) | a contact added on the lost device after the backup, holding k+1, added again while Restoring | it gives pages (study, experiment 3) | the same: its pages count, and the used sheet is `Used` |
| 17 | behind | used (k) | the same contact added again after the rotation | (no such state) | the confirmation of section 4.3 first; then it is shown the rotation and marks a conflict (L7) |
| 18 | at the head | newest | a pending contact deleted while another is pending, then added again by its card | (no such state) | pending again (R): no confirmation, checked before it is shown the rotation; its digest removed |
| 19 | a backup saved while Recovered, restored | the sheet made at the recovery | some still pending in it | (no such state) | T1b: Restoring at that head; finishing is a new rotation; the pending ones are checked with the older backup party; a later event is T6b, never a drop |
| 20 | at the head | newest | some pending; the user shows the card first | (no such state) | the confirmation; declined: nothing written or shown; confirmed: `shown` set, the card shown, no later question |
| 21 | at the head | newest | some pending; the user adds a new contact, then another | (no such state) | one confirmation, at the first; the second is added without a question |
| 22 | at the head | newest | some pending, none ever reachable | refused until one answers | the round ends after one counted attempt each; the identity works throughout; the user deletes them or ends the wait |
| 23 | at the head | newest | some pending; this device's Tor not ready | (no such state) | no attempt counts; the round waits for the network; the state shown is "Recovered on this device" |
| 24 | at the head | newest | some pending; the user ends the wait | (no such state) | the list and the confirmation; T9; they are dialed with the new keys, which their users confirm, or they fetch them with their card |
| 25 | at the head | newest | some pending; the user deletes the last one | (no such state) | T8 in the write of the deletion: the backup party and the record of the recovery erased |
| 26 | at the head | newest | a pending contact given the new card by hand, which dials the new keys | (no such state) | no longer pending (T5b) |
| 27 | behind | used (k) | as 6, dropped | (no such state) | the notice of section 4.6, after a restart too, until dismissed; the sheets and backups since the restore listed; the check of a backup saved since says that it holds the undone recovery |
| 28 | at the head | newest | some pending; a restart during the round | (no such state) | the round begins again; nothing is shown before it is over |
| 29 | at the head | newest | the only pending contact deleted, then added again | (no such state) | T8 in the write of the deletion, nothing kept (the dialog says so first); added again: a contact added after the rotation, with no confirmation since none is pending (L7) |
| 30 | at the head | newest | a pending contact blocked while another is pending, then unblocked and added again | (no such state) | pending again (R), as case 18 |
| 31 | behind | used (k) | as 6, after more than 32 backups since the restore (more than one sheet cannot precede a drop: criterion 15) | (no such state) | the notice lists the most recent ones and says how many earlier ones are not listed |
| 32 | at the head | newest | a show whose session breaks after the contact took the new state, before it was recorded | (no such state) | the contact stays pending; its next check gives pages that hold the rotation; shown again on the next session, then no longer pending |
| 33 | at the head | newest | a pending contact gives pages that hold this device's rotation and a later move (L10) | (no such state) | not taken; the contact stays pending; nothing shown; its status says it showed a later move made elsewhere |
| 34 | at the head | newest | a contact that was pending, after the end of the wait, back online; its user postpones, restarts, then confirms | the new keys wait at the contact with no way to confirm them; deleting the record and adding the new card makes a new conversation, and the queue of the old one is never sent | the change is shown at the contact and waits across restarts, messages waiting on both sides; confirmed exactly as shown, the same record and conversation go on and the queued messages are delivered (section 4.7) |
| 35 | any | none | a contact that missed a change of connection keys that ended by force, outside a recovery | the new keys wait with no way to confirm them | the same as 34 |
| 36 | any | none | the user imports a newer card of an accepted contact whose keys changed | the import changes nothing the user sees; the keys wait with no way to confirm them | the keys wait as keys from a card (rule 5); the same confirmation, which says they came with a card |
| 37 | at the head | newest | the user asks to move to new keys, or to end the identity, while a change of connection keys runs | refused; the desktop gives no reason, the CLI asks for the sheet first | refused before anything is asked, with the reason and the step that ends the change (section 4.3) |

## 8. Transport keys after the recovery

The rotation alone would keep the backup's transport keys, which a thief
of the old device or of the backup holds. The change that follows it is
what ends their use.

- At T4 the device signs, under the new key state, the credential with
  the old transport keys (the old-keys party) and a successor with new
  ones, and switches at once (ADR 0021, text E): it answers only with the
  new keys. Every contact added after the recovery gets a card of the new
  keys; none ever holds the old ones.
- Contacts that hold the old keys are reached by the device itself, with
  the old keys (section 11.4, step 5): pending ones at their show, with
  the backup party for the check and the old-keys party for the show
  after pages. They take the successor there and promote it at their
  next session.
- A pending contact that dials the old keys reaches nobody but the thief
  (L5); before the change, it would have reached either.
- While contacts are pending, the device answers no fetch under the old
  transport keys (ADR 0021, text F). Since the switch, requests under the
  new keys are distinct and are answered as any.
- The old keys stay in the vault while any contact is pending, and then
  until every accepted contact confirmed a session with the new keys, as
  for any change. Ending the wait (section 4.5) ends the change at once
  and erases them; the contacts that had not promoted are then reached as
  section 11.4 says, through the new keys, which their users confirm
  (section 4.7).

## 9. The Onion Service address (decision 12, RD4)

The owner decided to keep the address in Stage 4.1 and to study its
change separately, with particular attention to the recovery after the
theft of a device (`DESIGN_QUESTIONS.md` section 17.11). Phase B keeps
the address. The analysis below is what that study starts from.

**Keeping the address** (today, and Stage 4.1):

- Continuity: every contact keeps dialing the same address; nothing to
  confirm.
- Reachability: whoever holds the Onion Service key (the old device, a
  thief of it or of the backup) can publish the same service. The
  directories of Tor then hold one descriptor or the other, so the two
  compete for every dial. A contact that dials the address may reach the
  other one: with keys that other one does not hold, the handshake
  fails; with the backup's keys, before the contact was shown the
  rotation, the thief answers as the identity (L5). After the show and
  the promotion, the thief can only make dials fail: a loss of
  availability, not of authenticity.
- User interface: nothing new. A notice says that a thief can make the
  identity hard to reach.
- The old device: if it comes back, it publishes the address and dials
  with the old state. Contacts that followed the rotation refuse its
  credential (an older key state): they send it pages, which it does not
  take, since it is not restoring, and the session ends. If it had moved
  to new keys that those contacts never saw, its pages show them a second
  history and they mark the identity in conflict (L3). Otherwise it
  disturbs only reachability. The user is told to delete its profile.

**Changing the address at the recovery** (the future study):

- Continuity: a credential with another endpoint takes effect for
  dialing only once each contact's user confirms it (`PROTOCOL.md`
  section 11.4, the endpoint's standing); until then the contact does not
  dial the identity, though the identity can still dial it. Every
  contact's user sees a confirmation.
- Reachability: the thief's address becomes irrelevant once each contact
  confirmed; until then, the old address is the only one the contact
  dials.
- User interface: a new card to hand out, a confirmation at every
  contact, words for both sides.
- The old device: its address is abandoned; it reaches nobody who
  confirmed.
- Cost: the core has no operation that changes the endpoint; a new Onion
  Service key, its publication, a credential with the new endpoint, the
  confirmation flow at contacts, the vault, both front ends, and the
  protocol's text on an endpoint change after a recovery.

## 10. Readiness for a recovery (decision 5, RD6, RD7)

**The last backup saved from this device**, per identity. What it
describes is whether that backup agrees with the state this device knows
now; it says nothing of the file itself. From marks the vault keeps of
the last backup saved here (section 11):

- "It matches this identity as this device knows it now": no move to new
  keys, no change of connection keys, no contact added or removed, and
  the same stage of a recovery, since it was saved;
- "This identity changed after it": what changed, in words ("you moved
  to new keys after it", "3 contacts were added after it", "your
  connection keys changed after it", "it was saved before your earlier
  contacts were told");
- "It holds a recovery that was undone": after T6a, for every backup
  saved since the restore;
- "Monolith has no record of a backup saved from this device": since the
  profile was made, restored, or opened by Stage 4.1 for the first time.

The date of that backup is shown with it. One sentence is always shown
beside it: Monolith cannot know whether the file still exists, whether
it can still be opened, or whether the identity changed on another
device; the check of the recovery material is how to look at a file. No
word says that a backup is safe, up to date or sufficient.

**State of the sheet**, per identity: confirmed (its number), waiting for
confirmation, declined (the identity cannot move to new keys or be
recovered), none (a session that saves nothing).

**Backup after every change of keys** (RD6): after a move to new keys,
the end of a recovery and the end of a change of connection keys, the
identity asks for a new backup. "Later" keeps a notice on the identity,
in the desktop's list of what needs the user and in the CLI's `status`,
until a backup is saved. No backup is written anywhere automatically, and
no cloud or outside service is offered.

**Check of the recovery material** (RD7, "Check my backup and sheet"):
the user picks a backup file, types its passphrase and, if they wish,
the code of a sheet. The device, without network, opens the backup in
memory and compares:

| What is checked | Result said |
| --- | --- |
| the passphrase opens the file | yes / no |
| each identity of the profile is in the backup | present / missing |
| the backup's head against the device's | the same / behind by N moves / a different history (a second history: told as such) / a recovery undone on this device (after T6a) / ahead (a backup from a device that moved further) |
| contacts | how many of today's contacts the backup lacks |
| connection keys | the same / changed after the backup |
| the sheet typed | its check bytes; the identity it belongs to; whether it is the sheet of the device's current head (number N), an earlier used one (number M), or none the device knows |
| together | whether this backup and this sheet would finish a recovery on a device with no contact, as of now |

What it cannot check, said every time: whether a move was made after
this device last saw the identity (on a lost device, or by a thief);
whether the paper sheet and the file will still be readable and kept
apart; whether someone copied them; whether the contacts are reachable.

It signs nothing, writes nothing (no result is recorded), uses no sheet,
publishes nothing and needs no network. The secrets it reads are
zeroized when it ends. It takes the time of the backup's key derivation,
which the words say first.

## 11. The vault (decision 6, RD5, RD8)

### 11.1 Payload version 4

The payload of the vault (version 3, `STORAGE.md` section 3.4) has typed
records and refuses any version or record it does not know; it has no
place for new state. The state of section 4 must be durable, since a
restart that forgot a pending contact would show it the new state, and
it must travel in backups (T1b). Holding it in memory, or in a file
beside the vault, would break one or the other.

Payload version 4, which the owner approved (RD5), adds:

- per contact record: one byte of flags (pending while the identity is
  Recovered; added since the restore, so that its admission shows no
  head, RD3; whether it showed a head while the identity restored, and
  whether by admission or by pages) and, when it showed one, the count of
  that head (8 bytes);
- per identity while a recovery is open (Recovered, or Restoring after
  T1b with contacts pending): the backup's credential (5079 bytes), the
  count of the head the device rotated from, `shown`, the stage of the
  first round, the salt of the recovery (32 bytes) and the digests of the
  removed contacts (32 bytes each, never more than the contacts pending
  at T4), the sheets made since the restore (the 16 most recent, number
  and time each, and the count of earlier ones) and the backups saved
  since the restore (the 32 most recent, time each, and the count of
  earlier ones). The old transport keys and the old-keys party are the
  change of transport keys, which version 3 already holds;
- per identity after a drop: the record of the drop (its time, and the
  two lists above) until the user dismisses the notice;
- per identity after a recovery: the summary of section 4.2 (three
  counts) until the user dismisses it;
- per identity always: the marks of the last backup saved from this
  device (its time, the log count, the commitment of the transport keys,
  the stage of a recovery, and two counts of contacts added and removed
  since), and the backup request (none, asked, postponed).

Times are milliseconds since 1970-01-01 UTC. Within a list they strictly
increase: a save in the same millisecond as the one before, or after the
clock went back, is kept one millisecond after it, so that two
successive operations are never told as one (RD13). No file name, path
or destination is kept anywhere.

Size: at most about 5.6 KB per identity while a recovery is open, plus 32
bytes per removed contact; 1 or 9 bytes per contact; under 100 bytes per
identity otherwise. The fixed part of the record of a recovery, the drop
record, the summary and the marks are counted in each identity's
accounted length at their largest, as the change of transport keys is,
so the rotation of T4 needs room only for its event. A digest is counted
when it is made, in the write that removes a contact record, which
always frees more than 32 bytes.

### 11.2 Deleting a pending contact, and what is kept (RD8, RD11)

The owner asked for a precise semantics of deletion, with no data kept
longer than needed (RD8), and then chose that a pending contact deleted
and added again during the same recovery is recognized as an earlier
contact (RD11, the second option). The answers:

- **What stays in the vault when a pending contact is deleted or
  blocked.** Its record goes as any deletion goes (`STORAGE.md` section
  6), or becomes a block as any block does; its pending mark is a byte of
  its record and goes with it. If another contact stays pending, the
  digest of its identity is added to the record of the recovery, in the
  same write, and nothing else of it: no name, alias, address, card,
  credential, log or time of the deletion. If no other contact stays
  pending, that write is T8: no digest is made, and the salt and every
  digest go with the record of the recovery.
- **The digest.** SHA-256 of the label `monolith recovery removed contact
  v1`, the salt of the recovery and the 32 bytes of the contact's
  identity: 32 bytes. The salt, 32 bytes from the random source, is made
  at T4, kept in the record of the recovery, never shown or sent, and
  erased with it. A digest differs from one recovery to the next and
  from one vault to another.
- **What lets it be recognized.** While pending: its record. After the
  deletion or the block, while another contact is pending: its digest,
  matched when the user adds a contact, by its card or by accepting its
  request. The new record is then pending again (transition R), in the
  first round if that is not over, and the digest is removed in the same
  write. Adding it asks no confirmation (section 4.3): it is given the
  backup party, nothing new. A blocked contact keeps its identity on the
  block list, as any block does; unblocked and added again, it is
  matched the same way.
- **The life of a digest, in full.**
  1. Made in the write that deletes or blocks a pending contact while
     another contact stays pending.
  2. Removed in the write that adds that contact again (R).
  3. Erased, with every other digest and the salt, in the write that
     leaves no contact pending (T8: a show, a session of the new keys, or
     the deletion or block of the last pending contact), at the end of
     the wait (T9), at a drop (T6a: a later recovery is a new one, with a
     new salt), and with the identity.
  4. Kept while the identity is in conflict with itself (T6b), whose
     pending contacts stay pending, until an event of point 3.
  5. In a backup saved while it exists, and restored with it (T1b), until
     an event of point 3 on the restored device.

  The deletion of the last pending contact is T8 itself. A contact
  removed then, or removed earlier while others were pending, is a
  contact added after the rotation if it is added again after that write
  (L7), and the dialog of the deletion says so before it is done.
- **What earlier material is kept.** For all pending contacts together,
  not for each: the backup's credential (public: what those contacts
  already hold), the old transport keys (a secret, held as part of the
  change of transport keys; it is the secret a thief of the backup holds
  too, so keeping it gives that thief nothing), the count of the head the
  device rotated from, the salt and the digests, and the times of the
  sheets made and the backups saved since the restore. The events of the
  log are the identity's own and stay, as for any identity.
- **When it is erased for good.**
  - The backup's credential, the record of the recovery, the salt and the
    digests: in the write that leaves no contact pending (T8), at the end
    of the wait (T9), at a drop (T6a), and with the identity.
  - The old transport keys: at the end of the wait; otherwise when the
    change of transport keys ends as any change does, once every accepted
    contact confirmed a session with the new keys, or when the user ends
    it.
  - A drop (T6a) erases everything made since the restore and keeps the
    record of the drop until the user dismisses its notice.
  - In conflict with itself (T6b), the backup's credential and the
    digests stay while a contact is pending, since none of them may be
    shown anything; the user ends it by deleting those contacts or the
    identity.
  - The summary of a recovery: when the user dismisses it.

  Erased means removed from the vault by the next write and zeroized in
  memory. Copies in older backups, in other files and in freed disk
  blocks are not reached, as for any deletion (`STORAGE.md` section 6).
- **What it means for privacy.** While contacts are pending, whoever
  opens the vault learns which contacts were not told yet, how many
  removed contacts would be recognized, and the times of the sheets made
  and the backups saved since the restore; no file name, path or place
  is kept (RD13). A digest names no contact to a reader who does not
  already know the contact's identity; one who holds a candidate
  identity can test it, since the salt is in the same vault (L11). A
  backup saved while contacts are pending holds the same, by design
  (T1b).
- **The quotas.** The state is the user's own: T4 is a rotation, which
  may use the vault up to its end (`RESOURCE_LIMITS.md` section 14.4),
  and it checks the room for everything it writes before it signs, so a
  vault without room refuses the recovery with nothing signed, as it
  refuses a move. The lists are bounded (16 sheets, 32 backups); the fixed
  part of the record is counted at its largest (section 11.1); a digest
  is counted in the write that removes a contact record, which frees more
  than it takes, so a deletion or a block never fails for want of room;
  a contact added is refused at the limit of 28 MiB less 64 KiB as today.
  Nothing of this state is ever cut to make room.
- **After the end of the wait (RD10).** No contact is pending; the
  backup's credential, the record of the recovery, the salt, the digests
  and the old transport keys are erased in the same write; the
  commitment of the retired keys stays, 32 bytes, as section 11.4
  requires of any change; the summary stays until dismissed. Nothing is
  kept about the contacts that were pending beyond their records.
- **What the user is told.** The recovery view lists the pending
  contacts, and says how many removed contacts would be recognized if
  added again. Deleting or blocking a pending contact says, before it is
  done, that the contact was not told of the recovery; that Monolith
  keeps, without its name or address, only what it needs to recognize it
  if it is added again while other earlier contacts are waiting, and
  forgets that when none is waiting any more; and, for the last one, that
  Monolith then keeps nothing, so that if it is added again it is told
  as a new contact would be, without the check. When the last one goes,
  one notice says that every earlier contact was told or removed, and
  that Monolith no longer keeps what it needed to reach them the old
  way, except the old connection keys until the change of connection
  keys ends. The confirmation of the end of the wait says the same of
  the contacts it lists. What a backup holds (the words of the backup,
  `STAGE4_FRONTENDS.md` section 8) gains one sentence: a backup saved
  while earlier contacts are waiting holds the list of those contacts,
  and what lets Monolith recognize removed ones.

### 11.3 Migration, and the compatibility of backups (RD5)

| Situation | What happens |
| --- | --- |
| A profile of Stage 4 (payload 3) opened by Stage 4.1 | read as before; no state of a recovery; no marks of a backup ("Monolith has no record of a backup saved from this device"); written as payload 4 at its first change |
| A profile of Stage 4 opened and not changed | stays payload 3 on disk; a backup saved from it is a copy of that file, payload 3 |
| A backup made by Stage 4 restored by Stage 4.1 | restores as today (T1); the new profile is written as payload 4 |
| A profile or backup of payload 4 opened by Stage 4 or earlier | refused as a payload version it does not know (`STORAGE.md` section 3.4); nothing on disk is changed |
| Going back to Stage 4 | only with a backup saved before the first change made by Stage 4.1 |
| The file's envelope, its encryption, its key derivation, the kit file, the message store and the transfer store | unchanged |

Nothing was released, so no user holds a profile of an earlier build.

## 12. Changes by component (phase B)

**Core** (`monolith-core`):

- `link.rs`: `SessionRef` says whether this device opened the session.
- `identity.rs`:
  - `reached` becomes the durable heads shown: pages from any contact,
    and admission only on a session this device opened with the backup
    party, by a contact of the backup;
  - `rotates()` lets a restoring identity rotate with no head shown;
  - `finish_restoring` checks the room, signs the rotation, the old-keys
    party and the successor, and switches, in one write; the pending marks
    and the backup party are kept;
  - `presented()`, `card_with()`, `current_update()`, `update_for()` and
    `dial_plan()` give a pending contact only the backup party, and the
    old-keys party at a show;
  - `shown` is written before any path sends anything signed since the
    restore, own card export and the end of the identity included; the
    operations of section 4.3 return a distinct refusal until the user
    confirms;
  - `take_own_page()` also takes pages from a pending contact after the
    rotation, against the log up to the head rotated from, and ends in
    T5, T6a or T6b;
  - the drop of T6a: log, authority keys, kits and change back to the
    restoring state, with the record of the drop, in one write;
  - the end of the wait (T9), on `finish_change` by force.
- `contacts.rs`: the pending mark on the record; deletion and block end
  it; T5b on a session of the new keys.
- The fetch responder answers no request under the old transport keys
  while contacts are pending.
- `runtime`: the first round (section 4.4), with attempts counted only
  when Tor is ready, and again after a restart if it was not over; then
  checks on the schedule of queued messages; `restore_progress` says,
  contact by contact, pending (when last tried, what happened), shown,
  or added after the rotation; events for the pending marks, the drop
  and the conflict; the marks of `save_backup`; the backup request after
  changes of keys; the check of the recovery material, read-only; the
  confirmation and the end of the wait as commands.

**Storage** (`monolith-storage`): payload version 4 (section 11).

**UI model** (`monolith-ui-model`): the six states of section 4.2; the
words of section 13; the recovery view with the button to finish on the
device, the list of contacts with their state, the end of the wait, the
drop and the conflict; the confirmation of section 4.3 in front of every
operation it covers; the readiness of each identity; the backup request
with "Later"; the check dialog; the fuzz target `ui_model_sequence` with
the new commands.

**Desktop**: the same screens and dialogs, with the confirmations not
preselected; the pictures of the fixtures for each new screen, three
sizes, two themes.

**CLI**: `identity recover <n>` asks the contacts for `--wait` seconds
when online and then finishes with what the device holds, with no contact
needed; `--now` skips the wait; `--stop-waiting` ends the wait after its
confirmation; `--dismiss` dismisses the notice of a drop or the summary.
New: `profile check <backup file>` for the check of the recovery
material, the passphrase and the code typed when asked. `identity card`,
`contact add` and the acceptance of a request ask the confirmation of
section 4.3 when it applies; `identity move` and `identity end` say why
they wait while a change of connection keys runs. `status` and `identity
show` say the state of section 4.2, the last backup and the sheet, and
the pending contacts. On Windows the CLI still reads no secret.

**Completion of phase B** (section 4.7):

- core: `ContactSummary::connection_change` (the connection code of the
  pending keys, whether they came with a card, whether the address
  changes, their key state and epoch), `IdentitySummary::connection_code`,
  and `Runtime::confirm_connection_change`, which refuses with
  `NotTheChangeShown` anything but the change shown; a change of
  connection keys goes on once a contact it waits for is removed or
  blocked, and when the profile opens, as section 11.4 step 5 counts only
  the contacts held;
- runtime: `Messenger::confirm_connection_change`;
- UI model: the view of the change, the command, the review with its
  box, the notice and the words; the fuzz target `ui_model_sequence`
  opens and confirms it;
- desktop: the notice in the conversation, the mark in the list, the
  line in the details, the review dialog, the connection code in the
  settings of an identity, and why a move or the end waits;
- CLI: `contact keys <n> <c>`; the lines of `status`, `contact list`,
  `contact show` and `identity show`; `identity move` and `identity end`
  say why they wait.

**Documents**: once ADR 0021 is approved, `PROTOCOL.md`,
`SECURITY_INVARIANTS.md` and `IDENTITY_LIFECYCLE.md` as it says;
`STORAGE.md` (payload 4, deletion, backups); `RESOURCE_LIMITS.md`
section 14.4; `THREAT_MODEL.md` (L2, L5, L7, L9); the report of the
stage.

## 13. Words that change

- `FINISH_NONE` ("at least one must be online and answer") goes: the
  recovery can be finished without contacts.
- `RESTORE` ("at least one of its contacts must be online for that")
  says instead that the newest sheet finishes it on the device when the
  backup has the identity's last move, and that otherwise a contact who
  has that move must be reached.
- `FINISH` gains what happens to the contacts: each is told once it is
  reached, and nothing waits for them.
- `SHEET_RECOVERED` and `SHEET_DESTROY_OLD`, after a recovery that can
  still be undone: destroy the sheet just used, named by its number; keep
  any other sheet of this identity until the earlier contacts are told;
  this new sheet stops working if the recovery is undone. Later, one
  notice: older sheets can now be destroyed.
- The words of the last backup (section 10), with the sentence that is
  always shown, and of the backup request.
- New, all without cryptographic terms: the six states of section 4.2;
  the status of each earlier contact and the milestones (section 4.2);
  the confirmation of section 4.3; the confirmation of the end of the
  wait (section 4.5); the notice of a drop, with the lists and what they
  miss (section 4.6); the sentences of the deletion of a pending contact,
  of the last one, and the notice once none is pending (section 11.2);
  the check's results and its "cannot be checked here" list; L5 in one
  sentence.
- The printed page of the sheet (section 16).
- In the completion: the notice, the details and the review of new
  connection keys of a contact, and the connection code of an identity
  (section 4.7); why a move or the end of the identity waits for a change
  of connection keys, and what ends it (section 4.3); the confirmation
  of the end of the wait and its summary say what the contacts must do
  (section 4.5).

The texts are drafted with the implementation, in `words.rs`, and are
tested as the words of Stage 4 are (both front ends say the same
sentences).

## 14. Decisions

The owner's decisions on phase A, taken on 2026-12-19 on the version
committed first (`DESIGN_QUESTIONS.md` section 17.11), and on 2026-12-20
on f11c851 (section 17.12):

| | Decision | Taken |
| --- | --- | --- |
| RD1 | ADR 0021 | approved, with the precisions of section 17.12, which the ADR carries |
| RD2 | New contacts while contacts are pending | the identity is usable with them at once; the first operation that makes the new state public asks an explicit confirmation, not preselected, without cryptographic terms, once per recovery (section 4.3) |
| RD3 | Pages count, admission by a contact added after the restore does not | approved |
| RD4 | The Onion Service address | kept in Stage 4.1; its change is a separate future study, with attention to recovery after a theft |
| RD5 | Payload version 4 | approved: read 3 and 4, write 4 at the first change, never at a mere opening; envelope, encryption and key derivation unchanged; migration and compatibility in section 11.3 |
| RD6 | Which events ask for a backup | all three, with "Later" and a persistent notice; no automatic backup to an outside service |
| RD7 | The check of the recovery material | no lasting effect, no result recorded, no network |
| RD8 | Pending contacts | the semantics of section 11.2, with RD11 |
| RD9 | Suggesting to add an old contact's card again | approved, as words on the recovery screen |
| RD10 | Ending the wait | section 4.5: explicit confirmation listing the contacts and the consequences, no preselection, no automatic execution, no deadline |
| RD11 | A pending contact deleted and added again | the second option: pending again, through a salted digest kept while other contacts are pending; its whole life in section 11.2 |
| RD12 | The contacts that were pending, after the end of the wait | the first option: reached as `PROTOCOL.md` section 11.4 says after a forced end |
| RD13 | What the record of a drop keeps of the backups | the first option: dates and times only, precise enough to tell successive saves apart; no file name, path or destination |

Nothing is left to decide for phase B.

## 15. Acceptance criteria

Each is shown by a test that runs in the workspace, unless it says
otherwise.

1. Cases 1, 2, 3 and 14 of section 7: the recovery finishes on the
   device with no contact and no network, in the core, the UI model, the
   desktop (by its model and pictures) and the CLI.
2. Cases 6 and 8 on the simulated network: the rotation made with a used
   sheet is never shown to a contact that holds the later event; the
   first round drops it (T6a), the newest sheet then finishes, and that
   contact never marks a conflict. With two contacts, one at the
   backup's head and one holding the later event, both reachable, the
   rotation is dropped whichever answers first.
3. Case 6 with a contact added after the rotation first: T6b; no pending
   contact is shown anything more; the identity goes on with the new
   contact; the user sees both events.
4. A session the contact opened, and the admission by a contact added
   after the restore, never count as a head shown; pages from any
   contact do (O1 and O2 as tests that fail at e723e49 and pass after;
   case 16).
5. A pending contact is given nothing newer than the backup party by any
   path: dial, answer, EndpointUpdate, fetch, abandonment; a show happens
   only on the session of a check, after the first round; `shown` is
   durable before the first byte of anything signed since the restore
   leaves (fault injection on the write).
6. The confirmation of section 4.3 (cases 20 and 21): asked before every
   operation it covers and only while contacts are pending and nothing
   was shown; declined, the vault is byte for byte the same and nothing
   is sent; confirmed, `shown` is durable before anything is shown and
   no operation asks again; not preselected (the UI model's state starts
   unchecked with the focus on "Not now"; the CLI goes on only on `yes`,
   and stops on an empty line or the end of the input).
7. The first round (cases 22, 23 and 28): it ends after one counted
   attempt per contact, refusals and silences included; attempts while
   this device's Tor is not ready do not count; deleted contacts leave
   it; a restart begins it again; messages to a contact added after the
   rotation are sent while it runs.
8. Deletion (cases 18, 25, 29 and 30): after a pending contact is
   deleted or blocked while another is pending, the payload holds its
   digest and neither its mark nor its identity outside the block list
   (searched in the encoded payload); added again, it is pending with no
   confirmation and its digest is gone; when the last one goes, the
   backup's credential, the record of the recovery, the salt and every
   digest are gone from the payload in the same write, and a contact of
   the same identity added again is a contact added after the rotation.
9. The end of the wait (case 24): offered only while contacts are
   pending; its confirmation lists them; one write leaves no mark, sets
   `shown`, erases the old transport keys, the backup's credential, the
   salt and the digests (searched in the payload); afterwards, on the simulated network, a
   contact that was pending gets the new keys as a pending successor
   that its user confirms, or by a fetch with its card; no code path
   starts it but the user's command.
10. The six states of section 4.2: each is reached from the stored state
    alone, exactly one holds, and each has its words; none is shown
    before the write it depends on.
11. The drop (case 27): the notice survives a restart and stays until
    dismissed; it lists the sheets made and the backups saved since the
    restore; while a recovery can be undone, no word tells the user to
    destroy a sheet other than the one used; the check of a backup saved
    since the restore says that it holds the undone recovery.
12. Cases 19 and 26: a backup saved while Recovered restores as T1b and
    never drops; a pending contact on a session of the new keys is no
    longer pending.
13. Restarts: a crash at each write of section 4 leaves a state from
    which the next start continues without showing anything it should
    not (the existing crash-at-every-write harness), the restore of a
    backup saved during a recovery (T1b) and the deletion of the
    identity included.
14. After T4 the identity answers only with the new transport keys; a new
    contact gets a card of them; a pending contact is checked with the
    backup party, shown with the old-keys party after pages, and promotes
    the new keys at its next session; fetches under the old keys are not
    answered while contacts are pending, and under the new ones are.
15. T6a after the switch, by where the moves after the backup were made:
    - moves of the lost device after the backup, one or two: everything
      signed since the restore is dropped, and the identity answers with
      the backup's keys again, restoring at the head the contact showed;
    - moves of the restored device after T4: none can be made while a
      drop is possible. A drop needs a pending contact; while one is
      pending the change of connection keys of T4 runs and the device
      rotates no more (section 4.3). The case cannot be reached; what is
      shown is the refusal, with nothing changed;
    - a backup saved during the recovery and restored (T1b), finished
      again with the sheet the first device printed: two sheets are
      listed, and a later event at a pending contact puts the identity
      in conflict with itself (T6b), never a drop, since T1b counts the
      rotation as shown.
16. Cases 4, 5, 7, 9, 10, 12, 13 and 15 behave as section 7 says; the
    existing tests of the recovery stay green.
17. Readiness: the marks follow every backup saved, move, recovery,
    change of connection keys and contact added or removed; the words of
    the last backup always carry the sentence of section 10 and never say
    that a backup is safe or up to date; the backup request appears after
    each change of keys and stays when postponed; the check of the
    recovery material writes nothing (the vault and the kits file are
    byte for byte the same), opens no connection, and says what it
    checked and what it cannot.
18. The vault: payload 3 read and written as 4 at the first change, and
    left as 3 when nothing changes; payload 4 read and written; a full
    vault refuses the recovery with nothing signed; fuzz seeds for both
    versions.
19. No change to the vectors, the wire formats or the primitives (the
    vectors' SHA-256 checked); no `snow`; no `unsafe`; Rust 1.87.
20. Targeted mutation of the new checks (who shows a head, the pending
    contact's view, the first round, `shown`, the confirmation, the drop,
    the deletion, the end of the wait, the fetch rule): every mutant
    caught.
21. The full local checks of Stage 4 (fmt, clippy, tests with and
    without the fixtures, MSRV, doc, fuzz seeds, deny, audit) and, once
    the owner authorizes the push, the remote CI; the report of the
    stage, with the review archive, as for Stage 4.
22. The life of a digest (section 11.2, points 1 to 5): made only while
    another contact stays pending; removed when its contact is added
    again; gone after T8, T9, T6a and the deletion of the identity; kept
    across T6b, a restart and a backup restored (T1b).
23. The status of each earlier contact (section 4.2, point 3.1): each
    holds only after the write it depends on; "Update sent" only once
    the successor was written on the session of the show; "Confirmed by
    the contact" only after a session with the new keys; no word says
    that a contact confirmed or received anything before.
24. The milestones (point 3.2): the end of the wait, the end of the
    telling, the end of the change of connection keys and the erasure
    are told apart, each from the stored state that holds it; nothing is
    called erased while the payload holds it.
25. The lists of a drop (case 31, point 3.3), with what is reachable
    kept apart:
    - backups: with 33 backups saved since the restore, a drop lists the
      32 most recent and counts the earlier one, end to end;
    - sheets: a drop lists one sheet only (criterion 15); with 17 sheets
      the record of the vault keeps the 16 most recent and the count of
      the earlier one, and the words say so, shown at those two levels
      and not end to end;
    - the notice says that a list is incomplete and by how many; times
      strictly increase.
26. No file name or path (RD13): a backup saved under a recognizable
    name leaves neither the name nor the folder in the payload.
27. The times of the first round (point 3.4) are given in this design as
    theoretical bounds with their conditions; the words of the front
    ends promise no duration.
28. The printed page (point 3.5): its instructions say what section 4.6
    says of keeping and destroying sheets; the bytes of the QR code and
    the typed code are unchanged (the existing tests of the sheet and its
    vectors); the physical checks of `CHECKLIST_IT.md` that the change
    concerns are repeated by the owner: manual, PENDING USER VALIDATION.

29. New connection keys at a contact (section 4.7, cases 34 to 36),
    through the public interfaces of the runtime and of both front ends,
    with two runtimes on the simulated network: after the end of the
    wait and with the contact back online, the change is shown;
    postponed, then after a restart, it still waits and nothing is
    delivered; a change other than the one shown is refused with nothing
    changed; confirmed exactly as shown, the record and the conversation
    go on and the queued messages of both sides are delivered; the same
    for a change ended by force outside a recovery, and for a card
    imported for an accepted contact (rule 5); a contact in conflict is
    never shown as new keys; not preselected (the box starts unchecked
    with the focus on "Not now", closing confirms nothing, the CLI
    confirms only on `confirm`).
30. A move to new keys and the end of the identity while a change of
    connection keys runs (case 37): refused by the core with nothing
    written; both front ends say why before asking for anything, and
    which step ends the change.

Each criterion is shown by an identifiable test, or is said to be a
manual check or a deferred one in the report of phase B, with its
outcome and the evidence.

## 16. Printable material

The sheet's QR code, its typed code and the card and the invitation do
not change. The owner authorized on 2026-12-20 (point 3.5) the update of
the textual instructions of the printed page of the sheet, so that they
say what section 4.6 says: the sheet used to move or to recover never
works again and is destroyed then; after a recovery, any other sheet of
the identity is kept until Monolith says that older sheets can be
destroyed. Only the text of the page changes. The synthetic material and
`CHECKLIST_IT.md` are updated: the rows of the printed sheet (13 to 16)
are repeated, with a check that the new instructions are printed whole
and readable; the rows on screen (1 to 4), the card and the invitation
(5 to 12 and 17 to 24) need not be, since nothing they show changes. The
physical checks stay PENDING USER VALIDATION.

## 17. Order of phase B

Small commits, each building and tested, after the owner's approval:

0. ADR 0021 accepted, with the precisions of the approval, this design
   aligned, and the normative texts A to H applied.
1. The counting of heads shown, with the tests of O1 and O2 (criterion
   4). This is the correction decision 3 asks for and changes no rule of
   the specification. On its own it gives the behaviour Stage 4
   described: an identity that no contact can show a head to cannot
   finish its recovery, until step 3.
2. The vault payload version 4, without behaviour, with the migration of
   section 11.3.
3. The recovery on the device, the change switched at once, the pending
   marks, deletion, the first round and the shows (T4, T5, T5b, T7, T8,
   D).
4. The drop and the conflict (T6a, T6b), the record of the drop, and
   T1b.
5. The fetch rule and the paths of section H of ADR 0021.
6. The confirmation of section 4.3, in the core and the runtime.
7. The end of the wait (T9).
8. The runtime: the first round's counting, the schedule of checks, the
   progress, the events.
9. Readiness: the marks, the backup request, the check of the recovery
   material.
10. The UI model: the six states, the words, the confirmations, the
    notices; the fuzz target.
11. The desktop and its pictures.
12. The CLI.
13. The documents as ADR 0021 says, and the report.
14. Verification: the criteria, targeted mutation, the local checks.

## 18. Size of phase B

An estimate, from the design and from Stage 4, whose implementation was
21 commits and about 9900 lines of Rust with their tests, and 2800 lines
of documents.

| Part | Commits | Lines of Rust, tests included |
| --- | --- | --- |
| Core: counting, recovery on the device, pending marks, first round, shows, drop, conflict, fetch rule, confirmation, end of the wait | 7 to 9 | 3500 to 5000 |
| Storage: payload 4 and migration | 1 to 2 | 600 to 900 |
| Runtime: rounds, schedule, progress, readiness, check of the material | 2 | 800 to 1200 |
| UI model and words | 2 | 1000 to 1500 |
| Desktop and pictures | 1 to 2 | 800 to 1200 |
| CLI | 1 | 400 to 700 |
| Documents after the approval, and the report | 2 | 1500 to 2500 lines of documents |
| In all | 16 to 20 | 7100 to 10500 |

The parts that carry most of the risk, and most of the tests: the drop,
which undoes durable state in one write; `shown`, which every path that
sends must respect; the confirmation in front of every operation that
shows; and the restarts inside the first round. Verification adds the
crash-at-every-write runs over the new writes, targeted mutation of the
new checks, and the full local checks, whose long runs share this
machine with other work. In size the phase is close to Stage 4.
