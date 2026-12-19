# Stage 4.1: the recovery of an identity without its contacts

Status: phase A, design, 2026-12-19, on e723e49 and the documents that
follow it. Nothing here is implemented. The owner authorized Stage 4.1
in two phases (`DESIGN_QUESTIONS.md` section 17.10): this design, with
the amendment of the specification it needs (ADR 0021, proposed), and
then, once the owner approves both and the residual decisions of
section 14, the implementation (phase B). Stage 5 is not authorized. No
document says that Monolith is fit for sensitive communication before
the independent review of PQ-2.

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
  new state, and what a check that finds a later event does;
- which contacts show a head: a contact of the backup by admitting the
  backup's credential, any contact by pages (decision 3,
  `STAGE4_FRONTENDS.md` section 23.3);
- the change of transport keys that follows the recovery, switched at
  once;
- readiness: the state of the backup and of the sheet, a request for a
  backup after every change of keys, a check of the recovery material
  with no lasting effect (decision 5);
- the vault's payload, version 4, for the state above (decision 6,
  section 11);
- the words, the desktop and the CLI for all of it.

Out of scope: the sheet as the anchor of the state (decision 8), a long
code on the sheet (decision 9), recovery without a backup (P12, decision
10), a single permanent sheet and the sheet in the backup (decision 11),
any change of the Onion Service address (decision 12, section 9 analyses
it), the command line's reading of secrets on Windows (a separate task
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
  every accepted contact was sent the new keys.
- The words say that a contact must be online (`FINISH_NONE`, `RESTORE`),
  and the desktop, the CLI and the UI model refuse the end of a recovery
  before a contact was reached.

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
  yet shown the rotation. A mark of the identity of the contact: deleting
  the record keeps the mark, and a record of that identity made later
  (by a card or a request) is pending.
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
  with the old-keys party right after pages that agree with its log and
  stop at or before the head it rotated from.
- **First round**: after the rotation, one check of every pending
  contact. No show happens before it is over.
- **Shown**: anything signed since the restore was sent to a peer (an
  event, or a credential under a key state made since, in a handshake,
  an EndpointUpdate or a fetch answer), or a card of such a state was
  exported. Recorded durably before the bytes leave.
- **Drop**: undoing everything signed since the restore, which nobody
  was shown (section 4, T6a).

## 4. States and transitions

A restored identity is in one of these states. The first exists today;
the second is new; the third is any identity; the fourth exists today and
gains one way in.

| State | Stored | What the identity does |
| --- | --- | --- |
| Restoring | `restoring`, the heads shown | presents the backup party to everyone; dials its contacts; takes pages; signs nothing |
| Recovered, telling its contacts | the events signed since the restore, the backup party, the old-keys party, the pending identities, `shown`, whether the first round is over | answers with the new transport keys; works with every contact that is not pending; gives pending contacts the backup party and nothing newer; checks and shows them |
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
 with itself  (T6b)   |  ^ checks, shows, new contacts (T5, T7)
                      |  |
                      v
                    Active  (nobody pending: T8)
```

| | From | Trigger | Effect | Durable write |
| --- | --- | --- | --- | --- |
| T1 | (none) | restore of a backup saved by an Active or Restoring identity | Restoring | the new vault, in one creation, as today |
| T1b | (none) | restore of a backup saved while Recovered | Restoring at the backup's head; the pending identities of that backup stay pending, with its backup party; `shown` set | the same |
| T2 | Restoring | a contact shows a head | the head kept for condition 2; pages taken into the log | the head and the log |
| T3 | Restoring | pages with a second history | in conflict with itself, as today | the evidence |
| T4 | Restoring | the user finishes with a sheet: conditions 1, 3, 4 and 5 of section 19.3, and condition 2 as amended (no contact needed) | rotation signed; new sheet to confirm; old-keys party and successor signed, the switch made; every contact held now pending; the first round begins (at once, or once online); if no contact is held, Active at once | the rotation, the new kit, the change, both parties, the pending identities, in one write before anything is sent or answered |
| T5 | Recovered | a show (section 3) to a pending contact, after the first round | events after its head, the credential of the new key state and the successor sent; no longer pending | `shown` and the pending identities, before the update is sent |
| T6a | Recovered | a check: pages with an event after the head the device rotated from; `shown` not set | drop: every event signed since the restore, their authority keys and kits, the change and its new keys deleted; the pages taken against the log up to that head; Restoring again, answering with the backup's keys; the user is told that the sheets made since the restore are void, which sheet can now finish, and that backups saved since then hold the dropped state | one write: the log, the keys, the kits, the change, `restoring` |
| T6b | Recovered | the same, `shown` set | in conflict with itself; nothing more shown to any pending contact; the user sees both events | the evidence |
| T7 | Recovered | anything signed since the restore is about to reach a peer that is not pending (a contact added after the rotation, an exported card), or the identity is ended | `shown` set | `shown`, before the bytes leave |
| T8 | Recovered | no identity is pending any more | Active; both parties deleted | the pending identities, the parties |

Also:

- **The first round.** After the rotation, the device checks every
  pending contact once before it shows the rotation to any of them; a
  durable mark records that it is over. A contact holding a later event
  can thus show it first: the device still asks every contact it can
  reach, not only the first that answers. If the recovery was made
  offline, the round is made once the device is online. A restart during
  the round starts it again. Contacts added after the rotation do not
  wait for it. A check made during the round shows nothing; once the
  round is over, each show is made on a check of its own (the check that
  ends the round included).
- **A pending contact that opens a session.** After T4 it dials the old
  keys, which the device no longer answers. Before T4 (Restoring) it is
  answered with the backup's keys as today; nothing newer exists, and the
  session shows no head.
- **A contact added while Restoring** is held when the identity rotates,
  so it is pending like the contacts of the backup. Its admission shows
  no head before the rotation (decision 3), but after it a check of it
  is as good as any: if it held the identity from elsewhere, with a later
  event, it sends pages.
- **A contact added after the rotation** is not pending: it gets the
  card of the new transport keys and the new state at once (T7). One that
  already held the identity from elsewhere (added on the lost device
  after the backup) cannot be told apart (L7).
- **Deleting a pending contact** stops the dials to it; its identity
  stays pending. T8 therefore waits for it for good, which costs only
  the two parties kept in the vault.
- **Dropping the old transport keys by force** while contacts are
  pending: allowed, as section 11.4 allows it, after the user is told
  which contacts can then no longer be reached; they stay pending.
- **A second move to new keys while Recovered**: allowed, as for any
  identity; a later T6a drops it too.
- **Ending the identity** while Recovered: allowed with the newest
  sheet; it sets `shown` (T7). A pending contact gets the end only at a
  show, with the rotation; if a check shows a later event, it gets
  nothing (T6b).
- **In conflict with itself** (T6b): the identity keeps its sessions,
  messages and transfers with every contact that holds its rotation,
  can be ended, and moves to new keys no more, as an identity in conflict
  with itself does today. The words advise a new identity.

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
  check of the recovery material, the card for new contacts.
- Nothing expires. An identity can stay Recovered with every contact
  pending for as long as the user stays offline.

Back online:

- The Onion Service is published as today, answering with the new
  transport keys.
- The first round checks every pending contact once. Then each pending
  contact is checked again on the schedule of queued messages, and shown
  the rotation at its first check that allows it (T5), until it is shown
  or the user deletes it; the user can ask for a check at once.
- Contacts added after the rotation work at once; nothing about them
  waits for the round.
- Each check ends in T5 (the common case), T6a or T6b. T6a and T6b
  happen only if the sheet was used or someone else rotated first.

## 6. The five cases of decision 2

| Case | What happens | What the user is told |
| --- | --- | --- |
| The identity never had contacts | T4 with nobody pending: Active at once, offline included. | the recovery is finished |
| No contact can be reached | T4; every contact pending. The identity is usable at once with new contacts; the pending ones are checked when reached. | the recovery is finished; N contacts are not yet told; nothing else waits for them |
| Every earlier contact is gone for good | as above; they stay pending for good. Each costs one dial on the schedule until the user deletes it; the identity stays Recovered, which costs nothing else. | the same, with when each was last tried |
| New contacts after the recovery | they get the new state and the new transport keys at once. From the first, a later event found by a check is T6b, not T6a. | once, at the first new contact while contacts are pending: what that means (RD2) |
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
  contact reached once.** Until then it cannot reach the identity and is
  told nothing.
- **L5. The thief of the old device or of the backup keeps the backup's
  transport keys and the Onion Service key.** A pending contact that
  dials the identity reaches only the thief, if the thief runs the
  service, until the identity reaches it; and the thief can compete for
  the Onion Service address for good (section 9).
- **L6. A contact whose active transport keys for the identity are no
  longer the backup's** (the keys changed after the backup) refuses the
  backup's credential without pages: it cannot be checked and stays
  pending. A card handed to its user out of band is the way.
- **L7. A contact added after the rotation that already held the
  identity from elsewhere** (added on the lost device after the backup,
  or reached by a thief) is not told apart from a new contact. If it
  holds a later event, it marks a conflict when it is shown the
  rotation. That needs a used sheet or a rotation by someone else (L2).
- **L8. A race inside one session.** A later event that reaches a
  contact during the session of its check, from another device, is not
  seen by the check.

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
| 12 | at the head; thief rotated first with a copy of the newest sheet | newest (now used) | some holding the thief's k+1 | `Used` once one answered: lost | finished on the device; dropped at the first check that meets the thief's move (T6a); the sheet is then `Used`: lost, as today |
| 13 | at the head | newest | a contact whose active keys for the identity changed after the backup | that contact refuses the backup's credential | the same, and it stays pending (L6) |
| 14 | at the head | newest | contacts added after the restore only | they unlock the recovery (O1) | they never count; the recovery needs none; they are pending if held at the rotation, and shown after the first round |
| 15 | the same backup restored on two devices | newest on both | some | both rotate where they reach first | both finish on the device; the second to check a contact the first one showed finds its rotation: T6a (it is then Restoring at a head whose sheet the first device printed) or T6b |
| 16 | behind | used (k) | a contact added on the lost device after the backup, holding k+1, added again while Restoring | it gives pages (study, experiment 3) | the same: its pages count, and the used sheet is `Used` |
| 17 | behind | used (k) | the same contact added again after the rotation | (no such state) | it is shown the rotation at once and marks a conflict (L7) |
| 18 | at the head | newest | a pending contact deleted, then added again by its card | (no such state) | still pending: checked before it is shown |
| 19 | a backup saved while Recovered, restored | the sheet made at the recovery | some still pending in it | (no such state) | T1b: Restoring at that head; finishing is a new rotation; the pending ones are checked with the older backup party; a later event is T6b, never a drop |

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
- The old keys and the backup's credential stay in the vault while any
  identity is pending (T8).

## 9. The Onion Service address (decision 12)

The analysis the owner asked for. Nothing in this area changes without
the owner's decision; phase B keeps the address.

**Keeping the address** (today, and the proposal for Stage 4.1):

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
- User interface: nothing new. A notice can say that a thief can make
  the identity hard to reach.
- The old device: if it comes back, it publishes the address and dials
  with the old state. Contacts that followed the rotation refuse its
  credential (an older key state): they send it pages, which it does not
  take, since it is not restoring, and the session ends. If it had moved
  to new keys that those contacts never saw, its pages show them a second
  history and they mark the identity in conflict (L3). Otherwise it
  disturbs only reachability. The user is told to delete its profile.

**Changing the address at the recovery:**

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
  protocol's text on an endpoint change after a recovery. It is a stage
  of its own.

Proposal: keep the address in Stage 4.1, say L5 to the user, and study
the change with the owner's decision (RD4).

## 10. Readiness for a recovery (decision 5)

**State of the backup**, per identity, from marks the vault keeps of
the last backup saved on this device (section 11):

- up to date: no move to new keys, no change of connection keys and no
  contact added or removed since;
- behind: what happened since, in words ("you moved to new keys after
  it", "3 contacts were added after it", "your connection keys changed
  after it");
- none: no backup was saved from this profile since it was made or
  restored.

The device knows only the backups it saved. Whether the file still
exists, where it is, and whether it can still be read cannot be known
here; the words say so.

**State of the sheet**, per identity: confirmed (its number), waiting for
confirmation, declined (the identity cannot move to new keys or be
recovered), none (a session that saves nothing).

**Backup after every change of keys**: after a move to new keys, the end
of a recovery and the end of a change of connection keys, the identity
asks for a new backup. "Later" keeps a notice on the identity, in the
desktop's list of what needs the user and in the CLI's `status`, until a
backup is saved. No backup is written anywhere automatically, and no
cloud or outside service is offered.

**Check of the recovery material** ("Check my backup and sheet"): the
user picks a backup file, types its passphrase and, if they wish, the
code of a sheet. The device, without network, opens the backup in memory
and compares:

| What is checked | Result said |
| --- | --- |
| the passphrase opens the file | yes / no |
| each identity of the profile is in the backup | present / missing |
| the backup's head against the device's | the same / behind by N moves / a different history (a second history: told as such) / ahead (a backup from a device that moved further) |
| contacts | how many of today's contacts the backup lacks |
| connection keys | the same / changed after the backup |
| the sheet typed | its check bytes; the identity it belongs to; whether it is the sheet of the device's current head (number N), an earlier used one (number M), or none the device knows |
| together | whether this backup and this sheet would finish a recovery on a device with no contact, as of now |

What it cannot check, said every time: whether a move was made after
this device last saw the identity (on a lost device, or by a thief);
whether the paper sheet and the file will still be readable and kept
apart; whether someone copied them; whether the contacts are reachable.

It signs nothing, writes nothing, uses no sheet, publishes nothing and
needs no network. The secrets it reads are zeroized when it ends. It
takes the time of the backup's key derivation, which the words say
first.

## 11. The vault (decision 6)

The payload of the vault (version 3, `STORAGE.md` section 3.4) has typed
records and refuses any version or record it does not know; it has no
place for new state. The state of section 4 must be durable, since a
restart that forgot a pending contact would show it the new state, and
it must travel in backups (T1b). Holding it in memory, or in a file
beside the vault, would break one or the other.

Proposal: payload version 4. It adds, per identity:

- while Restoring: the head each contact showed, and whether it was a
  contact of the backup;
- while Recovered: the pending identities (32 bytes each, deleted ones
  included), the backup party (its credential, 5079 bytes, its transport
  secret and its log count), the head the device rotated from, `shown`,
  and whether the first round is over; the old-keys party is the change
  of transport keys, which version 3 already holds;
- always: the readiness marks: the log count, the change of transport
  keys and a digest of the contacts' identities at the last backup
  saved, and whether a backup was asked and postponed.

Consequences: the product reads versions 3 and 4 and writes 4, so a
profile opens as before and is written as 4 at its first change; a
backup made by Stage 4.1 cannot be opened by an earlier build, which no
one has (nothing was released). The size grows by about 5.2 KB, plus 32
bytes per pending identity, per identity while Recovered, and by tens of
bytes otherwise. `STORAGE.md` section 3.4 and the payload's tests and
fuzz seeds follow. No change to the file's envelope, its encryption or
its key derivation.

## 12. Changes by component (phase B)

**Core** (`monolith-core`):

- `link.rs`: `SessionRef` says whether this device opened the session.
- `identity.rs`:
  - `reached` becomes the durable heads shown: pages from any contact,
    and admission only on a session this device opened with the backup
    party, by a contact of the backup;
  - `rotates()` lets a restoring identity rotate with no head shown;
  - `finish_restoring` signs the rotation, the old-keys party and the
    successor, and switches, in one write; the pending identities and the
    backup party are kept;
  - `presented()`, `card_with()`, `current_update()`, `update_for()` and
    `dial_plan()` give a pending contact only the backup party, and the
    old-keys party at a show;
  - `shown` is written before any path sends anything signed since the
    restore, own card export and the end of the identity included;
  - `take_own_page()` also takes pages from a pending contact after the
    rotation, against the log up to the head rotated from, and ends in
    T5, T6a or T6b;
  - the drop of T6a: log, authority keys, kits and change back to the
    restoring state, in one write.
- `contacts.rs`: pending marks by identity, surviving deletion.
- The fetch responder answers no request under the old transport keys
  while contacts are pending.
- `runtime`: the first round at once after the rotation or once online,
  and again after a restart if it was not over; then checks on the
  schedule of queued messages; `restore_progress` says, contact by
  contact, pending (when last tried), shown, or added after the
  rotation; events for the pending set, the drop and the conflict; the
  marks of `save_backup`; the backup request after changes of keys; the
  check of the recovery material, read-only.

**Storage** (`monolith-storage`): payload version 4 (section 11).

**UI model** (`monolith-ui-model`): the words of section 13; the
recovery view with the button to finish on the device, the list of
contacts with their state, the drop and the conflict; the readiness of
each identity; the backup request with "Later"; the check dialog; the
fuzz target `ui_model_sequence` with the new commands.

**Desktop**: the same screens; the pictures of the fixtures for each new
screen, three sizes, two themes.

**CLI**: `identity recover <n>` asks the contacts for `--wait` seconds
when online and then finishes with what the device holds, with no
contact needed; `--now` skips the wait. New: `profile check <backup
file>` for the check of the recovery material, the passphrase and the
code typed when asked. `status` and `identity show` say the state of the
backup and of the sheet and the pending contacts. On Windows the CLI
still reads no secret.

**Documents**: once ADR 0021 is approved, `PROTOCOL.md`,
`SECURITY_INVARIANTS.md` and `IDENTITY_LIFECYCLE.md` as it says;
`STORAGE.md`; `THREAT_MODEL.md` (L2, L5, L7); the report of the stage.

## 13. Words that change

- `FINISH_NONE` ("at least one must be online and answer") goes: the
  recovery can be finished without contacts.
- `RESTORE` ("at least one of its contacts must be online for that")
  says instead that the newest sheet finishes it on the device when the
  backup has the identity's last move, and that otherwise a contact who
  has that move must be reached.
- `FINISH` gains what happens to the contacts: each is told once it is
  reached, and nothing waits for them.
- New: the state of each contact the identity held; the drop ("The
  sheet you used had been used before. Nothing was sent. Destroy the
  sheets printed since the restore, and delete the backups saved since
  then; finish again with sheet number N or a later one."); the
  readiness texts; the backup request; the check's results and its
  "cannot be checked here" list; L5 in one sentence.

## 14. Decisions for the owner

| | Decision | Proposal |
| --- | --- | --- |
| RD1 | Approve ADR 0021: the texts A to G and the references of H (`PROTOCOL.md` 19.3, 4.7, 4.8, 8.8, 11.4 twice, 16.4, 18.2; S77; `IDENTITY_LIFECYCLE.md` 6.2, 6.3 and 8) | approve; nothing that depends on it is implemented before |
| RD2 | A contact added after the rotation while contacts are pending gets the new state at once (decision 2). Tell the user, once, that a used sheet can then no longer be repaired? | at once, with one notice at the first such contact; no confirmation asked |
| RD3 | Pages from a contact added after the restore count toward the head before the rotation (they are signed events that can only show more), while its admission does not: a reading of decision 3 | approve |
| RD4 | The Onion Service address | kept in Stage 4.1; the change studied separately (section 9) |
| RD5 | The vault payload version 4 (section 11) | approve |
| RD6 | Which events ask for a new backup | a move to new keys, the end of a recovery, the end of a change of connection keys |
| RD7 | The check of the recovery material records its result? | no: it writes nothing, so it has no lasting effect; the indicators come from the marks of section 11 |
| RD8 | Pending contacts that never return | they stay pending, checked on the schedule of queued messages until deleted; a deleted one stays pending by identity, without dials |
| RD9 | The suggestion to add the card of an old contact again when the backup is behind (the study's assistance by contacts): in scope? | yes, as words on the recovery screen only |
| RD10 | Forcing the end of the change of transport keys while contacts are pending | allowed after a warning that names them |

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
6. Cases 18 and 19: a deleted pending contact added again is still
   pending; a backup saved while Recovered restores as T1b and never
   drops.
7. Restarts: a crash at each write of section 4 leaves a state from
   which the next start continues without showing anything it should
   not, and a restart in the first round starts it again (the existing
   crash-at-every-write harness).
8. After T4 the identity answers only with the new transport keys; a new
   contact gets a card of them; a pending contact is checked with the
   backup party, shown with the old-keys party after pages, and promotes
   the new keys at its next session; fetches under the old keys are not
   answered while contacts are pending, and under the new ones are.
9. T6a after a second move, and after the switch: everything signed since
   the restore is dropped and the identity answers with the backup's keys
   again.
10. Cases 4, 5, 7, 9, 10, 12, 13 and 15 behave as section 7 says; the
    existing tests of the recovery stay green.
11. Readiness: the marks follow every backup saved, move, recovery,
    change of connection keys and contact added or removed; the backup
    request appears after each change of keys and stays when postponed;
    the check of the recovery material writes nothing (the vault and the
    kits file are byte for byte the same) and opens no connection, and
    says what it checked and what it cannot.
12. The vault: version 3 read; version 4 read and written; fuzz seeds for
    both.
13. No change to the vectors, the wire formats or the primitives (the
    vectors' SHA-256 checked); no `snow`; no `unsafe`; Rust 1.87.
14. Targeted mutation of the new checks (who shows a head, the pending
    contact's view, the first round, `shown`, the drop, the fetch rule):
    every mutant caught.
15. The full local checks of Stage 4 (fmt, clippy, tests with and
    without the fixtures, MSRV, doc, fuzz seeds, deny, audit) and, once
    the owner authorizes the push, the remote CI; the report of the
    stage, with the review archive, as for Stage 4.

## 16. Printable material

The sheet, its QR code, its typed code and the page that prints it do
not change, nor do the card and the invitation. No check of the
checklist of Stage 4 (`CHECKLIST_IT.md`, rows 1 to 24) has to be
repeated for Stage 4.1. A sheet made by a recovery that is then dropped
(T6a) is void; that is said on screen, not on the sheet. If the owner
wants the printed page to say more about the backup, rows 1 to 4 and 13
to 16 of the checklist would be repeated.

## 17. Order of phase B

Small commits, each building and tested, after the owner's approval:

1. The counting of heads shown, with the tests of O1 and O2 (criterion
   4). This is the correction decision 3 asks for and changes no rule of
   the specification. On its own it gives the behaviour Stage 4
   described: an identity that no contact can show a head to cannot
   finish its recovery, until step 3.
2. The vault payload version 4, without behaviour.
3. The recovery on the device, the change switched at once, the pending
   identities, the first round and the shows (T4, T5, T7, T8).
4. The drop and the conflict (T6a, T6b), and T1b.
5. The fetch rule and the paths of section H of ADR 0021.
6. The runtime: the schedule of checks, the progress, the events.
7. Readiness: the marks, the backup request, the check of the recovery
   material.
8. The UI model and its words; the desktop; the CLI.
9. The documents as ADR 0021 says, and the report.
10. Verification: the criteria, targeted mutation, the local checks.
