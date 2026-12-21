# ADR 0021: Recovery on the device, and the new state shown to each contact once it was checked

Status: accepted, 2026-12-20. Prepared in phase A of Stage 4.1 on the
owner's decisions of `DESIGN_QUESTIONS.md` section 17.10 (decisions 1 to
4). The owner approved its direction in principle on 2026-12-19 (section
17.11, RD1), and approved its text as committed in f11c851 on 2026-12-20,
with binding precisions (section 17.12), which this version carries
(section "Precisions of the approval"). `PROTOCOL.md`,
`SECURITY_INVARIANTS.md` and `IDENTITY_LIFECYCLE.md` carry texts A to H
from then on. The design that implements it is `STAGE4_1_RECOVERY.md`. A
first draft was read by a reviewer who had not written it, before it was
committed (section "Review of the draft"), and the version committed
first was revised after the owner's decisions on phase A (section
"Revision after the owner's decisions"). On 2026-12-21 the owner approved
three alignments of the texts with what was built, which change no
guarantee (section "Alignments after the implementation").
Date: 2026-12-19; accepted 2026-12-20; aligned 2026-12-21.

## Context

`PROTOCOL.md` section 19.3 lets a device restored from a backup rotate
with the recovery kit under five necessary conditions. Condition 2 reads
"It asked every contact of the backup that it could reach ... and its
head is the furthest any of them gave", and the mechanism of S77 reads
"A device restored from a backup signs nothing until it has learned what
its contacts hold of its own log". The core of Stage 3 reads both as "at
least one contact showed a head": it refuses the end of a recovery until
one did.

Three facts make that rule a problem:

1. **The honest user is blocked and nothing is protected.** A user who
   holds a backup with the identity's current head, its passphrase and
   the newest sheet holds everything the rotation needs. Without a
   contact online, or with none at all, the recovery cannot end, and the
   identity keeps the keys of the backup, which a thief of the old device
   may hold too. What the contacts' answer adds is a lower bound of the
   head: it catches a used kit only when a contact that holds the later
   event answers. When none can answer, the rule waits for something that
   may never come.
2. **The core counts contacts that showed nothing.** Every confirmed
   session of a restoring identity counts as a contact reached, with the
   count of the backup's log: a session the contact opened, which shows
   nothing of what the contact holds (section 4.7: "the responder states
   nothing about what it holds"), and a contact added after the restore,
   which received the log from the device itself (`STAGE4_FRONTENDS.md`
   section 23.3, O1 and O2). With a used sheet, such a count lets the
   device sign a second history that a contact holding the later event
   then marks as a conflict. That is a defect of the implementation
   against the text, which says the device dials its contacts with the
   backup's credential, and it is corrected whatever the owner decides
   here.
3. **The check and the signature need not happen at the same moment.**
   A second event at a held sequence number harms only where a contact
   sees it. If the device signs its rotation on what it holds and shows
   it to each contact it had only after that contact showed it holds
   nothing later, a used kit is caught by the same evidence as today,
   before any of those contacts sees the second event.

The owner decided (section 17.10) that a user with the material above
recovers alone, offline included (decision 1); prefers that the device
learns what a contact holds before it shows that contact the new state,
without moving the dependence on contacts to the use of the identity
afterwards (decision 2); that a contact added after the restore is no
source of the history before it (decision 3); and asked for this ADR,
with the current and the proposed text (decision 4).

## Decision

1. **Signing and showing are two steps.** The device may sign the
   rotation that ends a recovery on what it holds: the log of the
   backup, the events contacts gave it, the kit, and the user's
   confirmation that the kit is the last one. It need not have reached
   any contact. Conditions 1, 3, 4 and 5 of section 19.3 are unchanged;
   condition 2 becomes the furthest head shown so far, which may be the
   backup's.
2. **What shows a head before the rotation.** A contact of the backup
   (an identity the backup held as a contact) that admits a session the
   device opened with the backup's credential: its head is the backup's
   key state. Any contact that sends the pages of section 4.8: they are
   the identity's own signed events, and can only show more. A session
   the contact opened shows nothing, and the admission by a contact added
   after the restore shows nothing (it holds what the device gave it).
3. **Every contact the identity holds when it rotates is pending.** A
   pending contact is shown the rotation only at a check: a session the
   device opens with the backup's credential that the contact admits,
   or, after pages that agree with the device's log and stop at or
   before the head it rotated from, the session the device opens right
   after them. Never on a session the contact opened, never on the
   strength of an earlier check, and only once every pending contact was
   dialed once since the rotation (the first round), so that a contact
   holding a later event can show it first. Until then a pending contact
   is given the backup's credential and the log up to it, and nothing
   newer, by any path: handshake, EndpointUpdate, fetch, abandonment. A
   contact stops being pending when it is shown the rotation, when the
   user deletes or blocks it, when the user ends the wait (7), and when
   it authenticates a session with the new transport keys, which it can
   only do with a card of the new state that the user gave it. A contact
   the user deleted or blocked while it was pending, and adds again while
   another contact is still pending, is pending again: until no contact
   is pending, the device keeps a salted digest of its identity for that
   purpose and nothing else of it. Deleting or blocking the last pending
   contact leaves none pending and keeps nothing: added again afterwards,
   it is a contact added after the rotation (5).
4. **A check that finds a later event.** The device takes the pages
   against its log up to the head it rotated from. If no peer was shown
   anything signed since the restore, it drops all of it (the events,
   their authority keys and kits, the new transport keys), takes the
   longer log and is restoring again; only the kit of the head it learned
   can now rotate. Otherwise the identity is in conflict with itself: it
   keeps working with the contacts that hold its rotation, shows nothing
   more to pending contacts, rotates no more, and the user is shown both
   events.
5. **Contacts added after the rotation are not pending.** They get the
   new state at once, so the identity is usable whatever happens to the
   contacts it had. Once one of them was shown it, a later event found
   by a check can no longer be dropped (4). While contacts are pending
   and nothing was shown, the first operation the user asks for that
   would show the rotation (exporting the card, adding a contact that is
   not pending again, ending the wait) waits for the user's confirmation,
   which says what can then no longer be undone. The identity is not
   ended, nor moved to new keys, while its change of transport keys runs,
   which it does while contacts are pending (item 7): the user ends the
   wait first, or waits for the change to end. The confirmation
   belongs to the user interface and changes no message
   (`STAGE4_1_RECOVERY.md` section 4.3).
6. **What "shown" means.** The device shows its rotation to a peer when
   it sends an event signed since the restore, or a credential under a
   key state made since, in a handshake, an EndpointUpdate or a fetch
   answer, and when the user exports a card of such a state. It records
   durably that it did so before the first such bytes leave it. A device
   restored from a backup that was itself saved while contacts were
   pending cannot know what the device that saved it showed afterwards:
   it counts its rotation as shown. Answering a handshake under the new
   transport keys shows nothing the initiator does not hold: only a
   holder of a card of those keys can open one, and a card is exported
   only as this decision says.
7. **Transport keys.** The rotation that ends a recovery is followed at
   once by a change of transport keys whose switch does not wait: the
   device signs the credential of the new key state with the old
   transport keys, for the sessions it opens to contacts that hold them,
   and a successor with new transport keys, with which it answers from
   then on. No contact added after the recovery ever holds the old ones.
   The contacts that hold the old keys are reached by the device itself
   with the old keys, as section 11.4 step 5 reaches a contact that
   missed a switch; pending ones at their check. A contact that dials
   the old keys reaches nobody but a thief who holds them. While
   contacts are pending, the device answers no fetch under the old keys
   (whose commitment is now distinct from the current one). The user may
   end the wait for the contacts still pending by dropping the old keys,
   as section 11.4 lets a user do: those contacts are then no longer
   pending, and are reached without a check, as section 11.4 says of
   contacts that did not promote, through the new keys, which their
   users confirm, or by a fetch with their card.
8. **Nothing else changes.** No byte of any structure or message, no
   vector, no primitive, no limit; no Onion Service address change (the
   owner decides that separately, decision 12); P12 stands. The
   invariant S77 keeps its statement.

## Current and amended texts

Each text below is quoted as it stood at e723e49, then as amended
("Proposed"), with the precisions of the approval. Wrapping is not part
of a change. A to G are the texts the decision rests on; H lists
sentences of other sections that would otherwise contradict it, each of
which gains a reference to section 19.3. The quotes are the texts
accepted on 2026-12-20; the alignments of 2026-12-21 to texts A and G are
in the section "Alignments after the implementation".

### A. `PROTOCOL.md` section 19.3, recovery from a backup

Current:

> Recovery from a backup. A device restored from a backup does not know
> whether the identity rotated after the backup. It obtains the events it
> misses from its contacts as section 4.8 says: it dials them with the
> backup's credential, and a contact that holds the identity sends the
> events that follow the backup's log. What it learns this way is the
> furthest head that the contacts it reached hold. That is a lower bound
> of the identity's head, not a proof of it: a contact can be behind, a
> rotation can have reached only contacts the device did not reach, and
> this protocol has no witness, no gossip and no service that could show a
> device that it holds the last event of its own log. The device rotates
> only when all of the following hold. They are necessary; together they
> are still not sufficient, for the reason above.
>
> 1. Its log verifies from the inception (section 16.2), is the log of the
>    backup's identity, and extends the backup's log.
> 2. It asked every contact of the backup that it could reach, and not
>    only the first that answered, and its head is the furthest any of them
>    gave; the user is shown how many contacts it reached and the head
>    each gave.
> 3. No contact it reached showed a second history of the identity
>    (section 17.2). If one did, it rotates nothing and the user is shown
>    both events.
> 4. The commitment of its head is the commitment to the kit's rotation
>    keys, and a QR form names that head's sequence number and digest. A
>    kit whose keys have the commitment of an event below the head is a
>    used kit and is refused. A kit that matches no event it holds was
>    made for a head it has not learned: it keeps asking, and rotates
>    nothing.
> 5. The user confirms that the kit is the last one made for the identity.
>    The device cannot tell a used kit for a head that no contact it
>    reached holds from the current kit; only the user knows which sheet
>    is the last.
>
> If an event exists after the head the device reached, the rotation is a
> second event at a sequence number that some contacts hold: those
> contacts mark the identity in conflict (section 16.3) and keep it so
> until their users decide, while the contacts the device reached follow
> the rotation. The conflict is detected, never silent, but the identity is
> lost at those contacts. A device with no backup holds no key that a
> contact accepts and cannot learn the head; it cannot recover the identity
> (`IDENTITY_LIFECYCLE.md` section 6.2).

Proposed:

> Recovery from a backup. A device restored from a backup does not know
> whether the identity rotated after the backup. It obtains the events it
> misses from its contacts as section 4.8 says: it dials them with the
> backup's credential, and a contact that holds the identity sends the
> events that follow the backup's log. What it learns this way is the
> furthest head that the contacts it reached hold. That is a lower bound
> of the identity's head, not a proof of it: a contact can be behind, a
> rotation can have reached only contacts the device did not reach, and
> this protocol has no witness, no gossip and no service that could show a
> device that it holds the last event of its own log.
>
> A contact shows the device a head in two ways, and in no other. A
> contact of the backup (an identity the backup held as a contact) that
> admits a session the device opened with the backup's credential shows
> that its head is the key state of that credential (section 11.6). Any
> contact that sends the pages of section 4.8 shows their count, with the
> events, which prove themselves. A session the contact opened shows
> nothing of what it holds (section 4.7), and a contact added after the
> restore that admits the backup's credential shows only what the device
> gave it.
>
> The device rotates only when all of the following hold. They are
> necessary; together they are still not sufficient, for the reason above.
> None of them needs a contact reached: a device whose backup holds the
> identity's head, with the kit of that head, can rotate offline.
>
> 1. Its log verifies from the inception (section 16.2), is the log of the
>    backup's identity, and extends the backup's log.
> 2. Its head is the furthest any contact showed so far, or the backup's
>    head if none showed one. The user is shown how many contacts showed
>    a head and the head each gave, or that none did and the device
>    rotates on what the backup and the user hold.
> 3. No contact showed a second history of the identity (section 17.2).
>    If one did, it rotates nothing and the user is shown both events.
> 4. The commitment of its head is the commitment to the kit's rotation
>    keys, and a QR form names that head's sequence number and digest. A
>    kit whose keys have the commitment of an event below the head is a
>    used kit and is refused. A kit that matches no event it holds was
>    made for a head it has not learned: it keeps asking, and rotates
>    nothing.
> 5. The user confirms that the kit is the last one made for the identity.
>    The device cannot tell a used kit for a head that no contact holds
>    from the current kit; only the user knows which sheet is the last.
>
> With the rotation the device begins a change of transport keys
> (section 11.4): it signs the credential of the new key state with the
> old transport keys, for the sessions it opens to contacts that hold
> them, and a successor with new transport keys, with which it answers
> from then on; the switch does not wait.
>
> Every contact the identity holds when it rotates is pending until it
> is shown the rotation. To a pending contact the device gives the
> backup's credential and its log up to that credential's key state, and
> nothing newer, by any path: it dials it with that credential, sends it
> no EndpointUpdate of anything newer, answers no fetch under the
> backup's transport keys (section 18.2), and sends it no abandonment
> (section 16.4). The device shows a pending contact the rotation only
> at a check of it:
>
> - on a session the device opened with the backup's credential, which
>   the contact admitted: its head is the backup's key state, at or below
>   the head the device rotated from;
> - or, if the contact sent pages that agree with the device's log (they
>   stop at or before the head it rotated from, or hold its rotation,
>   which the contact was then shown before), on the session the device
>   opens to it right after them, with the old transport keys and the
>   credential of the new key state.
>
> On that session it sends the events after the contact's head, the
> credential of the new key state and the successor, as on any session
> after a rotation (section 11.4, step 5); then the contact is no longer
> pending.
> It never shows the rotation on a session the contact opened, or on the
> strength of an earlier check, and it shows it to no pending contact
> before it dialed every pending contact once since the rotation, so that
> a contact that holds a later event can show it first: as before, it
> asks every contact it can reach, not only the first that answers.
>
> If a pending contact sends events after the head the device rotated
> from, the identity has two events at the next sequence number: the kit
> was used, or someone else rotated first. The device takes the pages
> against its log up to the head it rotated from (section 17.2). If it has
> shown nothing signed since the restore to any peer, it drops all of it:
> the events, the authority keys, the kits and the transport keys it made;
> it takes the pages and is restoring again from the longer log, which only
> the kit of its new head can rotate. The user is told which sheets
> made since the restore no longer work, and which backups the device
> saved since then hold the dropped state. If it has shown something, the identity is in
> conflict with itself (section 16.3): it goes on with the contacts that
> hold its rotation, shows nothing more to any pending contact, rotates no
> more, and the user is shown both events.
>
> The device shows its rotation to a peer when it sends an event signed
> since the restore, or a credential under a key state made since, in a
> handshake, an EndpointUpdate or a fetch answer, and when the user
> exports a card of such a state. It records durably that it did so
> before the first such bytes leave it. Answering a handshake under the
> new transport keys shows nothing the initiator does not hold. Contacts
> added after the rotation are not pending: they get the new state as
> any contact does. A pending contact stays pending until it is shown
> the rotation, and nothing else waits for it. It is no longer pending
> once the user deletes or blocks it, and once it authenticates a
> session with the new transport keys, which needs a card of the new
> state that the user gave it. A contact the user deleted or blocked
> while it was pending, and adds again while another contact is still
> pending, is pending again; for that purpose alone the device keeps a
> salted digest of its identity, and nothing else of it, until no
> contact is pending, the user ends the wait or the rotation is dropped.
> One added again after that is a contact added after the rotation. A
> user who drops
> the old transport keys (section 11.4) ends the wait: the contacts
> still pending are no longer pending, and are reached without a check,
> as section 11.4 says of contacts that did not promote, through the new
> transport keys, which their users confirm (rule 5), or by a fetch with
> their card (section 18.2). A backup saved while contacts are pending
> holds them, and a device restored from it counts the rotation as
> shown: it cannot know what was shown after the backup was saved.
>
> If an event exists after the head the device rotated from, and no
> pending contact showed it before the rotation was shown, the rotation
> is a second event at a sequence number that some contacts hold. A
> contact the identity held when it rotated is shown neither the rotation
> nor anything after it once the device learned of the later event; a
> contact that sees both, through another device or because it was added
> after the rotation while it held the later event, marks the identity in
> conflict (section 16.3) and keeps it so until its user decides. The
> user is told; the identity is lost at the contacts that hold the later
> event. A device with no backup holds no key that a contact accepts and
> cannot learn the head; it cannot recover the identity
> (`IDENTITY_LIFECYCLE.md` section 6.2).

### B. `SECURITY_INVARIANTS.md`, S77

The statement is unchanged: "A device never signs a key event at a
sequence number it has seen signed".

Current mechanism:

> a device signs an event only at the sequence number that follows the
> head it holds, and never at one at which it has seen an event signed
> (PROTOCOL.md section 16.4). A device restored from a backup signs
> nothing until it has learned what its contacts hold of its own log,
> from the pages of section 4.8; it rotates only under the necessary
> conditions of section 19.3 (every reachable contact asked, no second
> history shown, the kit matching the furthest head, the user's
> confirmation that the kit is the last one), and a kit that names an
> event it holds that is not the head is a used kit and is refused
> (`IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3). A device that marked
> itself as restoring takes those pages only as the first frames from
> the responder (section 4.8).

Proposed mechanism:

> a device signs an event only at the sequence number that follows the
> head it holds, and never at one at which it has seen an event signed
> (PROTOCOL.md section 16.4). A device restored from a backup rotates
> only under the necessary conditions of section 19.3 (no second history
> shown, the kit matching the furthest head a contact showed, or the
> backup's head when none did, the user's confirmation that the kit is
> the last one); it need not have reached a contact. A head counts only
> if a contact of the backup admitted a session the device opened with
> the backup's credential, or a contact sent the pages of section 4.8.
> The device shows its rotation to a contact that section 19.3 calls
> pending only at a check of that contact, made after it dialed every
> pending contact once; a contact stops being pending only as section
> 19.3 says, and one the user stopped waiting for is reached without a
> check. A check that shows a later event makes the device drop
> everything it signed since the restore if no peer was shown any of
> it, and otherwise show nothing more to the pending contacts. A kit
> that names an
> event it holds that is not the head is a used kit and is refused
> (`IDENTITY_LIFECYCLE.md` sections 6.2 and 6.3). A device that marked
> itself as restoring, or that dialed a pending contact, takes those
> pages only as the first frames from the responder (section 4.8).

Current residual:

> the invariant is about events the device has seen. The furthest head
> its contacts hold is a lower bound of the identity's head; if a later
> event exists that no reached contact holds, the device's rotation is a
> second event at that sequence number, and the contacts that hold the
> later one mark the identity in conflict (S76). A device with no backup
> holds no key that a contact accepts and cannot recover the identity
> (`IDENTITY_LIFECYCLE.md` section 6.2).

Proposed residual:

> the invariant is about events the device has seen. The furthest head
> its contacts showed is a lower bound of the identity's head, and a
> rotation made before any contact showed one rests on the backup's head
> and the user's word. If a later event exists, the device's rotation is
> a second event at that sequence number. It is dropped if a check shows
> the later event before any peer was shown anything signed since the
> restore. Otherwise the pending contacts are shown nothing more, and
> the user is told; a contact that sees both through another device, or
> that was added after the rotation while it held the later event,
> marks the identity in conflict (S76). The contacts the user stopped
> waiting for, and one deleted or blocked as the last pending contact
> and added again, are shown the rotation without a check, and mark the
> identity in conflict if they hold the later event. A device
> with no backup holds no key that a contact accepts and cannot recover
> the identity (`IDENTITY_LIFECYCLE.md` section 6.2).

The tests of S77 gain those of `STAGE4_1_RECOVERY.md` section 15; the
lab model's two tests stay.

### C. `PROTOCOL.md` section 4.8, the initiator

Current, third bullet:

> - The initiator takes these pages only if it marked itself as restoring
>   (`IDENTITY_LIFECYCLE.md` section 6.3), and only as the first frames
>   from the responder; otherwise a LogPage frame there is a violation. It
>   takes them as any page of its own log (section 17.2), and connects
>   again for the rest while the count is ahead of what it holds. The head
>   it reaches is the furthest that contact holds, not necessarily the
>   identity's; section 19.3 says when the device may rotate from it.

Proposed:

> - The initiator takes these pages only if it marked itself as restoring
>   (`IDENTITY_LIFECYCLE.md` section 6.3), or dialed a contact that section
>   19.3 calls pending, and only as the first frames from the responder;
>   otherwise a LogPage frame there is a violation. It takes them as any
>   page of its own log (section 17.2), from its log up to the key state
>   of the credential it dialed with or, after its rotation, up to the head
>   it rotated from, and connects again for the rest while the count is
>   ahead of what it holds. The head it reaches is the furthest that
>   contact holds, not necessarily the identity's; section 19.3 says when
>   the device may rotate from it, and what it does when it rotated
>   already.

### D. `PROTOCOL.md` section 11.4, restoring a backup

Current, from the second sentence on:

> ... It therefore signs no credential under the key state of its
> backup. It presents the backup's credential unchanged, which opens
> contact sessions wherever its key state is still the head and its
> transport keys are still the active ones (rule 1; a device behind its
> own log gets the missing events first, section 4.8), and it signs its
> next credential under a new key state, after a rotation with the kit
> (section 16.4): there it starts at epoch 1 and is newer than everything
> signed before. ...

Proposed, two sentences added after it:

> ... there it starts at epoch 1 and is newer than everything signed
> before. A change of transport keys follows that rotation at once, and
> its new keys answer at once. A contact that section 19.3 calls pending
> gets the new key state and the successor only at a check of it, on a
> session of the old keys, and is given the backup's credential and
> nothing newer while it is pending; a contact that stops being pending
> otherwise (section 19.3) is reached as this section says of any
> contact that missed the switch.

### E. `PROTOCOL.md` section 11.4, the timing Monolith uses

Current:

> step 4 is due once every accepted contact was sent the successor, or
> when the user says so; the old keys are dropped once every accepted
> contact confirmed a session made with the new keys, or when the user
> says so.

Proposed:

> step 4 is due once every accepted contact was sent the successor, or
> when the user says so; after the rotation that ends a recovery
> (section 19.3) it is due at once, and the contacts that hold the old
> keys get the successor at a session the device opens to them, as in
> step 5. The old keys are dropped once every accepted contact confirmed a
> session made with the new keys, or when the user says so; while a
> contact is pending (section 19.3), the device keeps the old keys and the
> backup's credential to dial it. A user who drops them then ends the
> wait for the contacts still pending (section 19.3), and is told first
> which contacts those are and what it means for them.

### F. `PROTOCOL.md` section 18.2, the answer

Proposed, a paragraph added after "If no credential matches ...":

> A device that rotated after a restore, and still holds contacts that
> section 19.3 calls pending, answers no request under the backup's
> transport keys: such a request comes from a holder of a card of those
> keys, which may be a pending contact, and the answer would show it the
> new state. It reaches those contacts itself. Requests under the current
> transport keys, which are new since the rotation, are answered as any.

### G. `IDENTITY_LIFECYCLE.md` sections 6.2, 6.3 and 8

Section 6.2, current step 1:

> 1. The device, restored from the backup, marks itself as restoring and
>    signs nothing (section 6.3). It dials its contacts with the backup's
>    credential, which names a key state of the identity that is no longer
>    the head.

Proposed:

> 1. The device, restored from the backup, marks itself as restoring and
>    signs nothing yet (section 6.3). It dials its contacts with the
>    backup's credential, which may name a key state of the identity that
>    is no longer the head.

Current step 3, last two sentences:

> It asks every contact of the backup it can reach. The furthest log they
> give is what the device knows of its head: a lower bound, not a proof
> that no later event exists.

Proposed:

> It asks every contact of the backup it can reach. Only a contact of the
> backup that admits the backup's credential, or a contact that gives
> pages, shows a head: a session a contact opened, and a contact added
> after the restore that admits it, show nothing. The furthest log they
> give, or the backup's when none gave one, is what the device knows of
> its head: a lower bound, not a proof that no later event exists.

Current step 4, first sentence:

> 4. It rotates (section 3.1) and issues a new credential under the new head
>    only under the conditions of `PROTOCOL.md` section 19.3: its log
>    verifies and extends the backup's; it asked every contact it could
>    reach and holds the furthest head they gave; ...

Proposed:

> 4. It rotates (section 3.1), issues a new credential under the new head
>    and begins a change to new transport keys, only under the conditions of
>    `PROTOCOL.md` section 19.3: its log verifies and extends the backup's;
>    it holds the furthest head the contacts showed, or the backup's when
>    none did, and needs no contact reached; ...

Proposed step 5, new:

> 5. It shows the new state to each pending contact (`PROTOCOL.md`
>    section 19.3) only at a check of that contact, once it dialed all of
>    them once, and at once to contacts added after the rotation. The
>    user can end the wait for the contacts still pending; they are then
>    reached without a check. A check that shows a later event drops
>    everything signed since the restore if no peer was shown any of it,
>    and the device is restoring again; otherwise the identity is in
>    conflict with itself.

Section 6.2, the first limit, proposed sentence added at its end:

> A recovery made offline rests on the backup's head alone; the contacts
> the identity held are checked before they are shown it, which catches
> the same used kit at the same contacts, unless a peer was shown the
> rotation first.

Section 6.3, first bullet, current first sentence:

> - **The device restored never signs blind.** After a restore it signs no
>   credential under the backup's key state (section 3.1 and `PROTOCOL.md`
>   section 11.4), and no event until the conditions of `PROTOCOL.md`
>   section 19.3 hold.

Proposed:

> - **The device restored never shows blind.** After a restore it signs no
>   credential under the backup's key state (section 3.1 and `PROTOCOL.md`
>   section 11.4), no event until the conditions of `PROTOCOL.md` section
>   19.3 hold, and shows a pending contact nothing newer than the backup
>   before a check of it, unless the user ends the wait for it.

Section 6.3, first bullet, current third sentence, aligned with
decision 2 when the texts were applied:

> A session with a contact that completes under the backup's credential
> shows that this contact's head is the backup's (a contact admits a
> credential only under the head it holds): ...

Applied:

> A session the device opened under the backup's credential, which a
> contact of the backup admits, shows that this contact's head is the
> backup's (a contact admits a credential only under the head it holds):
> ...

Section 8, current last bullet:

> - A restored device that does not know its head: its identities are
>   read-only until a contact or the user settles it.

Proposed:

> - A restored identity: restoring until the user finishes its recovery
>   with the newest sheet, on the device alone or after contacts showed
>   their head; then, contact by contact, which contacts still wait to be
>   told of the recovery, and that nothing else waits for them.

### H. Sentences of other sections

Each gains the reference in brackets; nothing else in them changes.

- Section 4.7, first paragraph: "What it sends is a function of its own
  log alone, the same on a first contact and on every reconnection" [;
  to a contact that section 19.3 calls pending, a device restored from a
  backup sends its log up to the key state of the backup's credential,
  which it presents].
- Section 8.8, last paragraph: "A responder sends its current
  credential, with the last page of its log, once after a session is
  confirmed." [It sends nothing newer than the backup's credential to a
  contact that section 19.3 calls pending.]
- Section 16.4, step 5: "sends the credential with the last page of its
  log in an EndpointUpdate (section 8.8) on every confirmed session, and
  presents both on every session it opens" [, except to a contact that
  section 19.3 calls pending, which gets them only at a check of it].
- Section 16.4, propagating an abandonment, steps 2 to 4 [: a contact
  that section 19.3 calls pending is sent the abandonment only at a check
  of it, with the rotation, and no fetch answer under the backup's
  transport keys carries it].
- Section 16.4, last paragraph: "A device restored from a backup signs
  nothing until it knows the head of its own log" becomes "A device
  restored from a backup signs nothing until the conditions of section
  19.3 hold, which need no contact reached".

## Reasons

- The owner's goal (decision 1) is met where the material is enough:
  the backup's head and the kit of that head.
- The protection of the current rule is kept where it ever worked: a
  used kit is caught when a contact that holds the later event shows it,
  before any contact the identity held sees the second event. The first
  round keeps "not only the first that answers"; the check at the
  session of the show keeps the evidence current. The difference is the
  order of signing and checking, which matters only if the device shows
  its rotation to a contact added after the rotation before the check.
- Decision 2 rules out the study's alternative of holding new contacts
  back until a contact of the backup is checked: the identity would then
  depend on old contacts to be used at all.
- Counting only the two kinds of evidence is what the current text
  already says ("it dials them with the backup's credential"). Pages from
  any contact are taken because they can only show more: they are signed
  events of the identity's own log.
- A change of transport keys that answers with the new keys right after
  the rotation keeps contacts added after the recovery off the keys a
  thief may hold, and makes the old keys' fetch requests distinct from the new
  ones' (section 18.1 keys the request to the transport commitment).

## Consequences

- **Guarantees.** The table states each guarantee concerned, as today
  and as proposed.

  | Guarantee | Today (as specified) | Proposed |
  | --- | --- | --- |
  | S77: no event at a sequence number the device has seen signed | holds | holds, unchanged |
  | A used kit never produces an event, not even on the device | holds when a contact that holds the later event answers first; otherwise the device signs | the device may sign with a used kit; nothing signed since the restore is shown to a contact it held before a check of that contact, after the first round, and it is all dropped if a check shows the later event first |
  | A contact that holds a later event is never shown a second one by this device | holds only if it answered before the rotation | holds for every pending contact, a pending contact deleted and added again while another is pending included, up to the race inside one session (a later event reaching the contact during the check); not for a contact added after the rotation that already held the identity from elsewhere, for one deleted or blocked as the last pending contact and added again, or for those still pending when the user ended the wait |
  | A contact the identity held is shown the new state without a check of it | every contact the device did not reach before the rotation | only those still pending when the user ended the wait, after the confirmation that lists them, and one deleted or blocked as the last pending contact and added again, of which the user is told before the deletion |
  | Where a second history is detected | at the contacts that hold the later event, once shown the rotation | at the device, which tells the user; those contacts are shown nothing and detect it only if they see both through another device |
  | The recovery needs a contact online | at least one (as implemented) | none |
  | Contacts added after the recovery hold keys a thief may hold | until the switch, which waits for every contact | never: the new transport keys answer at once |
  | A contact the identity held, before it is reached | dials the old keys; reaches the identity or a thief that holds them and runs the service | dials the old keys; reaches only a thief that holds them and runs the service, until the identity reaches it |
  | Lower bound of the head | furthest head reached | furthest head shown, or the backup's |

- **New state on the device.** A mark on the record of each pending
  contact; the backup's credential and the old transport keys while any
  contact is pending; whether anything was shown; where the first round
  stands; the salted digests of the pending contacts the user deleted or
  blocked while others are pending (RD11). All durable and part of a
  backup, and erased as soon as no contact is pending (the old transport
  keys when the change of transport keys ends, as for any change). The vault's payload needs a new version for them,
  which the owner approved (`STAGE4_1_RECOVERY.md` section 11, RD5).
- **Contacts that cannot be checked** (gone for good, or whose active
  transport keys for the identity are no longer the backup's) stay
  pending until the user deletes them, gives them a card of the new
  state, or ends the wait; nothing else waits for them. Of a contact the
  user deleted, nothing is kept but its salted digest, and only while
  other contacts are pending (`STAGE4_1_RECOVERY.md` section 11.2).
- **A pending contact cannot dial the identity**: it reaches the
  identity only when the identity reaches it, as section 11.4 says of
  any contact that missed a switch.
- **The independent review** (PQ-2) covers this amendment
  (`THREAT_MODEL.md` section 12.2, item 9).
- **No change** to wire formats, vectors, primitives, limits or the
  Onion Service address. A device built before the amendment and a
  device built after it interoperate: what changes is which bytes a
  restored device sends and when, never what any message means.

## Review of the draft

A reviewer who had not written the draft read it against the frozen
text on 2026-12-19. Its findings, and what this text does about them:

- The end of the identity was shown to pending contacts: H now routes
  it through the check.
- A check could be used for a show long after it: the show is now on the
  session of the check, or the session right after its pages.
- A pending contact deleted and added again counted as new. The version
  committed first made pending a mark of the identity, kept after the
  deletion; after the owner's decision on deletion (RD8) nothing was
  kept for a deleted contact (f11c851); after RD11 a salted digest is
  kept while other contacts are pending, so that the contact added again
  is pending again (section "Precisions of the approval").
- The sections that say what a device sends (4.7, 8.8, 16.4) were not
  amended: H.
- A pending contact behind the head the device rotated from had no
  outcome: it is shown the rotation like one at that head.
- A drop after a second move, after the switch, or with backups saved in
  between was not specified: the drop takes everything signed since the
  restore, and the user is told of the sheets and the backups; a backup
  saved while contacts are pending restores with the rotation counted as
  shown.
- What an identity in conflict with itself still does was not said: it
  goes on with the contacts that hold its rotation.
- The guarantees table overstated: it now states the race within a
  session, the contact added after the rotation that held the identity
  from elsewhere, and the cost to pending contacts of answering with the
  new keys at once.

## Revision after the owner's decisions

The owner read the version committed first (fb629c8) and decided on
`STAGE4_1_RECOVERY.md` section 14 on 2026-12-19 (`DESIGN_QUESTIONS.md`
section 17.11). What changed here:

- Pending is a mark on the contact's record and ends when the user
  deletes or blocks the contact (decision 3, text A). The version
  committed first kept it for the identity after the deletion, which is
  data the owner asked not to keep (RD8).
- A pending contact that authenticates a session with the new transport
  keys holds a card of the new state from the user, and is no longer
  pending (decision 3, text A).
- Dropping the old transport keys ends the wait (RD10): what then happens
  to the contacts still pending is stated in decision 7 and texts A, E and
  G, as section 11.4 already says of contacts that did not promote.
- The first operation that would show the rotation while contacts are
  pending asks for the user's confirmation (RD2, decision 5); no text of
  the specification changes for it.
- The user is told which sheets no longer work and which backups hold the
  dropped state (text A).
- The guarantees table states the contacts shown without a check.

Texts B, C, D, F and H are as committed first.

## Precisions of the approval

The owner approved the text of f11c851 on 2026-12-20 with the precisions
of `DESIGN_QUESTIONS.md` section 17.12. What they changed here, against
f11c851:

- Texts B and D said that a contact the identity held when it rotated is
  shown the rotation only at a check. That holds of a pending contact,
  and the approved exceptions are stated: the end of the wait, a card of
  the new state the user hands over, and the contact added again after
  none was pending. Text G (step 5 and section 6.3) and the guarantees
  table say the same.
- RD11, the second option: a pending contact the user deleted or blocked
  and adds again while another contact is pending is pending again. The
  device keeps a salted digest of its identity for that purpose, and
  nothing else of it, until no contact is pending, the user ends the
  wait or the rotation is dropped (decision 3, text A,
  `STAGE4_1_RECOVERY.md` section 11.2, which states the whole life of
  the digest, the deletion of the last pending contact included).
- RD12, the first option: after the end of the wait the contacts that
  were pending are reached as section 11.4 says (decision 7, texts A and
  E, unchanged).
- RD13, the first option: the record of a drop keeps only the dates and
  times of the backups saved since the restore, precise enough to tell
  successive saves apart; no file name, path or destination
  (`STAGE4_1_RECOVERY.md` sections 4.6 and 11.1).
- Pages that agree with the device's log and hold its rotation pass a
  check as pages that stop at the head it rotated from do: the contact
  was shown that rotation before, by this device or by the device whose
  backup it restored (text A).
- Answering a handshake under the new transport keys shows nothing:
  only a holder of a card of those keys opens one (decision 6, text A).
- `IDENTITY_LIFECYCLE.md` section 6.3 said that any session completed
  under the backup's credential shows the contact's head; it now says it
  of a session the device opened that a contact of the backup admits, as
  decision 2 does (text G).
- What the user is told (`DESIGN_QUESTIONS.md` section 17.12, points 3.1
  to 3.5) belongs to the design and changes no text of the
  specification.

No guarantee of the protocol changes with these precisions beyond the
change the guarantees table declared and the owner approved.

## Alignments after the implementation

The report of Stage 4.1 (`STAGE4_1_IMPLEMENTATION.md` section 6.1)
compared the texts with what was built and tested, and proposed three
alignments. The owner approved them on 2026-12-21 (`DESIGN_QUESTIONS.md`
section 17.14), the first with a precision of wording. None changes a
guarantee, a byte on the wire or the behaviour of the implementation.

- **N1, text A.** The paragraph of `PROTOCOL.md` section 19.3 after the
  two ways of a check read as text A quotes it: "On that session it sends
  the events after the contact's head, the credential of the new key
  state and the successor, ...". A contact that takes a rotation
  withdraws the session it came on (section 11.4), so a successor sent
  there is never taken. The paragraph now states each way apart: on the
  session of the check, the events and the credential, then the successor
  on the session right after; after pages that agree, everything on the
  one session opened right after them, with no further one. That a show
  needs a check, the first round, `shown` durable before it, and when the
  contact stops being pending are as before.
- **N2, decision 5.** The list of the operations that wait for the
  confirmation named "ending the identity", between adding a contact and
  ending the wait. The identity cannot be ended there: neither its end
  nor a move to new keys is made while a change of transport keys runs,
  and one runs while contacts are pending. The decision now says so and
  the list no longer names it.
- **N3, text G.** Section 8 of `IDENTITY_LIFECYCLE.md` gained the new
  connection keys of a contact, the connection code of an identity, and,
  in the bullet of a restored identity, what the contacts still waiting
  do once the user ends the wait. It states at the user's side what
  `PROTOCOL.md` section 11.4, rule 5, and decision 7 already say.

## Alternatives considered

- **Keep the rule and fix only the counting.** A user with no contact
  online, or none at all, stays unable to recover; decision 1 rules it
  out.
- **Publish at once to every contact.** Simpler; a used kit becomes a
  conflict at every contact that holds the later event. The owner
  preferred the check first (decision 2).
- **Hold contacts added after the rotation back until a contact of the
  backup is checked.** It keeps the drop possible longer, but makes the
  identity unusable for as long as the old contacts are away; decision
  2 rules it out. The owner chose instead a confirmation before the
  first operation that would make the new state public (RD2,
  `STAGE4_1_RECOVERY.md` section 4.3).
- **Keep the backup's transport keys after the rotation** until every
  contact has the successor, as the change of keys does today. Pending
  contacts could then still reach the device, but contacts added after
  the recovery would get keys a thief may hold, and a fetch under the
  backup's credential could not be told from one under the new state.
- **The sheet as the anchor of the state**, which would let a backup
  behind the sheet recover offline: deferred to its own study (decision
  8).
