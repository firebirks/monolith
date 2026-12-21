# Monolith Protocol v1: the lifecycle of an identity

Status: specification, Stage 1 of `IMPLEMENTATION_PLAN.md` (2026-12-07),
on the decisions that closed Stage 0 (PQ-9 recovery kit, PQ-13 no bound
on the log; `DESIGN_QUESTIONS.md` section 17.4, ADR 0017) and the
exchange of section 6.2 (ADR 0018). It gives the user's and the device's
side of `PROTOCOL.md` sections 4.8, 16 and 19, which are normative for
the bytes. The device's side is implemented in `monolith-core` since
Stage 3 (2026-12-18, `STAGE3_INTEGRATION.md`); the screens and the
wording of the user's side since Stage 4 (2026-12-19,
`STAGE4_FRONTENDS.md`), where the sentences of section 5.3 are said in
the words of `monolith_ui_model::words` and a sheet is typed back, never
scanned. The recovery on the device of ADR 0021 is implemented since
Stage 4.1 (2026-12-20, `STAGE4_1_IMPLEMENTATION.md`). "T:" names a test of
`research/pq-lab/tests/hybrid.rs` that shows the property in the lab
model.

In the classical baseline, the unreleased design this protocol replaces
(ADR 0016), the identity is a key that cannot be rotated, revoked or
recovered (`docs/CRYPTOGRAPHY.md` section 5.5). Monolith Protocol v1
separates the identity from the keys that speak for it, following the
pre-rotation of KERI (Key Event Receipt Infrastructure), without its
witnesses: Monolith has no servers, and contacts learn an identity's
state only from the identity itself, in their sessions.

## 1. The model

- **Identity.** The digest of the inception event (`PROTOCOL.md` section
  16). It never changes; the fingerprint is the identity.
- **Key state.** At any time one pair of authority keys (ML-DSA-65 +
  Ed25519), from the random source, speaks for the identity, and the
  state commits to the digest of a pair of rotation keys, which the
  recovery kit derives. A state is identified by the digest of the event
  that made it.
- **Events.** Inception (state 0, signed by its authority keys) and
  rotations (state k + 1, which reveal the rotation keys the state k
  committed to and are signed by them). The two families of keys are
  never mixed: authority keys sign credentials, and the inception;
  rotation keys sign the one event that leaves their state (ADR 0019).
  Nothing else changes a key state.
  Credentials (transport keys, epoch, endpoint) are signed under a state
  and do not change it.
- **Log.** The events from the inception. It has no length bound (PQ-13).

What authorizes what:

| Act | Signed by | Prevents |
| --- | --- | --- |
| a credential (transport keys, endpoint) | the current authority keys | anyone else stating keys for the identity |
| a rotation | the rotation keys, which the current state committed to | a thief of authority keys, current or past, signing any event |
| an abandonment (revocation of the identity) | the rotation keys, with no authority keys and a zero commitment | a thief of authority keys revoking |

The current authority keys live on the device. The rotation keys live on
the recovery kit, away from the device (section 5).

## 2. What a contact holds

For each remote identity, a contact holds (durably, S31, in the vault):

- the state at the head (identity, sequence number, digest, current
  authority keys, commitment to the rotation keys) and every event it has
  accepted, with its digest;
- the credential in force and its F4 state, carried over from the
  classical baseline (active, authorized successor, pending successor,
  retired);
- a conflict mark;
- while it is following a log over several connections, its progress.

Rules (`PROTOCOL.md` sections 16.3 and 17; tested in `tests/hybrid.rs`):

- **First seen.** The first valid log seen is kept.
- **Extension.** A valid log that agrees with every held event and is
  longer is taken; sessions under a superseded state are withdrawn (S49).
- **Older view.** A valid shorter log that agrees changes nothing.
- **Duplicity.** A valid event that differs from the held one at a
  sequence number is evidence that one key state signed twice: the record
  is marked in conflict, nothing of the identity is trusted, and the user
  decides. No later log clears the mark (T:
  `two_histories_of_one_identity_are_duplicity_and_stay_so`). It is found
  at any depth, by asking back for earlier pages (T:
  `a_history_that_parted_earlier_is_found_by_asking_back`).
- **Abandonment.** An abandoned identity opens no session again and its
  credentials are refused (T).

## 3. Rotation

### 3.1 Scheduled rotation (voluntary)

The owner scans or types the recovery kit. Its rotation keys sign the
rotation, which reveals them and states new authority keys from the random
source; the device makes a new kit, to whose rotation keys the rotation
commits, issues a new credential under the new state with epoch 1 (the
transport keys may stay; credentials are ordered by key state, then epoch,
so it is newer than every credential of the earlier states, `PROTOCOL.md`
section 11.4), and sends the new events and credential to each contact in
an EndpointUpdate (`PROTOCOL.md` section 8.8). The change is durable
before the new keys answer, dial or are handed out (as S48 requires of
transport keys). The new kit is printed and confirmed as at the inception
(section 5.2). The old sheet holds rotation keys that the log has
revealed: they sign no credential, but they can sign a second event at the
state the rotation made, so the sheet is destroyed (T:
`a_rotation_reveals_the_kit_and_never_makes_its_keys_authority_keys`).

Contacts see a change of key state proven by pre-rotation. It needs no
confirmation by the user and is shown as information: the fingerprint is
unchanged.

A schedule (for example yearly) is the owner's choice. Nothing in the
protocol limits how many rotations an identity has.

### 3.2 Why rotate

- To limit what a key state signed under, and for how long its keys were
  exposed on the device.
- After a family weakens: while one family holds, the composite keeps
  every signature valid, and a rotation moves the identity to fresh keys
  of both families. Moving to another suite needs a later protocol
  version (an event layout per suite); the commitment already covers the
  suite byte.

## 4. Revocation

- **Of the identity.** Abandonment: an event signed with the kit's
  rotation keys that states no authority keys and commits to nothing.
  Contacts end the relationship. The terminal event proves itself, so the
  device propagates it without signing anything more (`PROTOCOL.md`
  section 16.4): it stores it first, sends it with its last credential on
  every session and in the pages of a dial to each contact, and answers
  fetches with it, until the user removes the identity. A contact it never
  reaches is not told. A thief of authority keys cannot abandon the
  identity.
- **Of a transport credential.** As in the classical baseline: a newer
  credential retires the old key at each contact that promotes the
  successor (F4); a rotation of the key state withdraws every session
  under the old state.
- **Voluntary revocation and recovery after compromise are different
  acts.** Revocation ends an identity whose owner holds its kit. Recovery
  (section 6) keeps the identity, and is possible only when the owner
  holds something the adversary does not: the kit.

## 5. The recovery kit (PQ-9)

### 5.1 What it is

The recovery kit is the rotation keys of the current key state, written on
paper or another medium the user keeps away from the device. It is made
from 32 random bytes, the kit secret, from which both components of the
rotation keys are derived (`PROTOCOL.md` section 19). It has two forms,
which carry the same secret:

- **A QR code** of 109 bytes: version, identity, the sequence number and
  digest of the event that committed to the kit's rotation keys, the
  secret, and 4
  check bytes over the identity and the secret.
- **A typed code** of 58 characters (base32 of the secret and the check
  bytes), printed in groups. Spaces, hyphens and lower case are accepted
  when it is typed back. The identity and the state come from the device
  that reads it; the check bytes catch a typing error and a kit of
  another identity (T:
  `the_kit_gives_the_committed_keys_and_its_forms_catch_typing_errors`).

The kit is not encrypted under a passphrase: a passphrase forgotten in
the years between two rotations would lose the identity, and the kit's
protection is where it is kept. Whoever holds the kit can take the
identity over (section 7).

### 5.2 Separation of the authority keys and the rotation keys

- At the inception, and after each rotation, the device makes a kit and
  shows it. The device holds the kit secret only until the user confirms
  the kit, by scanning it or typing it back; when the kit read back is
  the one the head committed to, the device erases its copy (T:
  `the_device_erases_the_rotation_keys_once_the_kit_is_confirmed`). From
  then on the device holds the authority keys only, which sign no event.
- A backup of the device holds the log and the current authority keys,
  never the kit secret, confirmed or not.
- The user may confirm later. Until then the identity is marked as having
  no recovery set up, and the device holds the rotation keys: a theft of
  the device in that time is a theft of the identity.
- The user may decline the kit. The device then erases the rotation keys
  all the same: the identity works with its authority keys and can never
  rotate, be recovered or be abandoned (T:
  `without_a_kit_the_identity_cannot_rotate_recover_or_be_abandoned`).
  Keeping them on the device instead would undo the separation for every
  user who declines.

### 5.3 What the user is told

Written for someone who does not know what a key is. The wording is
settled at Stage 4; what it must convey:

- At the inception: "This sheet is the only way to get your identity
  back if this device is lost or stolen. Print it or write it down, keep
  it somewhere safe away from this device, and do not photograph it.
  Anyone who has it can take your identity over." Then: "Scan or type the
  sheet now to check it." The two choices besides confirming are
  "Later" and "I do not want a recovery sheet", the second with its
  consequence stated: "Without it, this identity can never be recovered,
  moved to new keys or ended."
- While a kit waits for confirmation: a persistent notice on the
  identity.
- At a rotation: "Scan your recovery sheet." Afterwards: "Here is your
  new sheet. Destroy the old one: it is no longer a recovery sheet, and
  it can still be used to impersonate you."
- After a theft or a loss: "Recover an identity" asks for the sheet and
  a backup, of any age (section 6).

## 6. Compromise, recovery and backups

### 6.1 What each compromise allows

| What the adversary holds | What it can do | What the owner can do |
| --- | --- | --- |
| the transport keys | answer in the identity's name to contacts that dial it (as in the classical baseline) | issue a new credential (rotation of transport keys, F4) |
| the current authority keys (the device, or a backup) | issue credentials, with keys of its own, until contacts see a rotation; the F4 rule keeps a new transport key pending at contacts that hold the active one, until their user confirms it; no key event | rotate with the kit; afterwards credentials of the superseded state are refused |
| the device before the kit is confirmed | rotate first; contacts that see its rotation first follow it | nothing within the identity: duplicity at contacts that saw the owner's rotation first, and a new identity, verified out of band |
| the kit | rotate first, with keys of its own; contacts that see its rotation first follow it; abandon the identity | the same as the row above. If the owner rotates first, the stolen sheet is a used kit: it signs no credential, but can sign a second event at the state the owner made, which contacts behind that state and new contacts with an older card may follow, and contacts past it mark as a conflict (R1 of ADR 0019) |
| one cryptographic family (algorithmic) | nothing alone: every signature is composite | rotate to fresh keys at leisure |
| both families | credentials under any head, and a second event at every published state from 1 on, with the rotation keys the log revealed; not a rotation past the head, whose rotation keys the commitment hides | rotate, which leaves the forged credentials behind at contacts that follow; contacts behind a forged state, or that took a forged history first, are lost or in conflict |

### 6.2 Recovery after a theft or a loss

The owner, on a new device, needs the kit and the identity's log up to
the state the kit names. The device checks that the kit is the one the
head of that log committed to, rotates with it at once, issues a new
credential, and sends both to its contacts; whatever a thief holds of
the old authority keys stops being the head's (T:
`a_stolen_device_is_recovered_from_the_kit_and_the_thief_is_left_behind`).

The log comes from a backup (section 6.3). A backup older than the last
rotation is behind: the events after it are missing, and a used kit read
by mistake must not lead to a second event at a held sequence number
(H5). The contacts hold every event they accepted, and give them back
(`PROTOCOL.md` section 4.8):

1. The device, restored from the backup, marks itself as restoring and
   signs nothing yet (section 6.3). It dials its contacts with the
   backup's credential, which may name a key state of the identity that
   is no longer the head.
2. A contact that holds the identity, not in conflict and not abandoned,
   reads the device's pages, finds that they agree with what it holds and
   stop earlier, and that the credential verifies with the authority keys
   of the key state it names. That shows the device holds the transport
   keys a past credential of the identity stated. The contact then sends
   the events that follow the device's last one, up to 64, and closes. It
   admits nothing and stores nothing.
3. The device takes the pages as any page of its own log, and dials again
   for the rest while a contact's count is above what it holds. It asks
   every contact of the backup it can reach. Only a contact of the backup
   that admits the backup's credential, or a contact that gives pages,
   shows a head: a session a contact opened, and a contact added after the
   restore that admits it, show nothing. The furthest log they give, or
   the backup's when none gave one, is what the device knows of its head:
   a lower bound, not a proof that no later event exists.
4. It rotates (section 3.1), issues a new credential under the new head
   and begins a change to new transport keys, only under the conditions of
   `PROTOCOL.md` section 19.3: its log verifies and extends the backup's;
   it holds the furthest head the contacts showed, or the backup's when
   none did, and needs no contact reached; none showed a second history;
   the head committed to the kit's rotation keys (and the QR code names
   that head); and the user confirms that the kit is the last one made. A
   kit whose rotation keys an event it holds below the head committed to
   is a used kit and is refused; a kit that matches nothing makes it go on
   asking.
5. It shows the new state to each pending contact (`PROTOCOL.md`
   section 19.3) only at a check of that contact, once it dialed all of
   them once, and at once to contacts added after the rotation. The
   user can end the wait for the contacts still pending; they are then
   reached without a check. A check that shows a later event drops
   everything signed since the restore if no peer was shown any of it,
   and the device is restoring again; otherwise the identity is in
   conflict with itself.

What a contact shows, and to whom: the identity's own events, which the
identity hands to every holder of its card, and that it still holds the
identity, to a holder of the identity's past keys. A peer that holds no
such keys gets the end of the connection, as before.

Limits:

- The furthest head the reached contacts hold may not be the identity's
  head. A used kit that matches it would then lead to a second event at
  the next sequence number, which the contacts that hold the later event
  take as duplicity: the identity is in conflict there until their users
  decide. Asking every reachable contact, refusing a kit that matches an
  event below the head, and the user's confirmation that the kit is the
  last one make this rare. Without witnesses or gossip, which Monolith
  does not have, nothing excludes it when every contact the device reaches
  is behind. A recovery made offline rests on the backup's head alone; the
  contacts the identity held are checked before they are shown it, which
  catches the same used kit at the same contacts, unless a peer was shown
  the rotation first.
- A backup whose transport keys were retired at a contact is still
  enough there: the contact checks the credential with the key state it
  names, not with its transport keys' standing.
- After the recovery, the device's transport keys are those of the
  backup, which a thief of the old device may hold too. The device
  therefore issues its new credential with new transport keys; contacts
  that still hold the backup's keys as active take the new ones as
  authorized successor when the device announces them on a session of
  the active keys, and as a pending successor, for their user to
  confirm, otherwise (`PROTOCOL.md` section 11.4).
- A device with no backup at all holds no key a contact accepts, so it
  cannot learn the head, and the typed kit names no event. Such an
  identity cannot be recovered; the user makes a new one. Monolith asks
  for a backup at the inception and after every rotation; any backup
  will do, however old (`PROTOCOL.md` section 21, P12).

### 6.3 Backups and rollback

A backup holds the log and the authority keys of its time, never the kit.
Restored, the device may be behind the head:

- **The device restored never shows blind.** After a restore it signs no
  credential under the backup's key state (section 3.1 and `PROTOCOL.md`
  section 11.4), no event until the conditions of `PROTOCOL.md` section
  19.3 hold, and shows a pending contact nothing newer than the backup
  before a check of it, unless the user ends the wait for it. A session
  the device opened under the backup's credential, which a contact of the
  backup admits, shows that this contact's head is the backup's (a contact
  admits a credential only under the head it holds): a lower bound of the
  identity's head, like every head a contact shows. It never signs an
  event at a sequence number it has seen signed (H5; T:
  `a_device_restored_from_an_old_backup_must_not_rotate_with_a_used_kit`,
  which shows the conflict this rule avoids and that the used kit does not
  match the head).
- **Not behind, as far as the contacts it reached show:** it continues
  under the head state with the backup's keys and presents the backup's
  credential unchanged. It signs no new credential under that state,
  because it cannot know which epochs the identity used there after the
  backup: two statements at one position would be refused or reported as a
  conflict. To change its endpoint or its transport keys it first rotates
  with the current kit, under the conditions of `PROTOCOL.md` section
  19.3, and starts at epoch 1 under the new state (`PROTOCOL.md` section
  11.4, "Restoring a backup").
- **Behind:** its authority keys are superseded; it needs the current kit
  and the missing events, which its contacts give it (section 6.2), or a
  new identity.
- **Contacts never roll back:** an older log changes nothing (T:
  `a_contact_follows_rotations_and_ignores_older_views`), and a credential
  of a superseded state opens no session (S36 extended).
- **A stolen backup** gives its thief the authority keys of its time:
  they sign credentials for the identity, and no event, until the
  owner's next rotation, which the owner then makes with the kit.

## 7. Limits

- **A second history from a used kit sheet.** Every event after the
  inception reveals the rotation keys that sign it, and those keys could
  sign another event at the same sequence number (`PROTOCOL.md` section
  16.5). A thief of the device or of a backup holds no rotation keys and
  signs no event; a thief of a used kit sheet can sign a second event at
  the state the owner made with it. Contacts past that state mark the
  conflict; contacts behind it, and new contacts with an older card, may
  follow it. The owner accepted it (ADR 0019, R1): destroying the used
  sheet is what prevents it.
- **A stolen kit is a takeover.** Whoever reads the kit can rotate the
  identity to keys of its own; contacts that see its rotation first follow
  it, those that see both mark duplicity. The owner can only race it, or
  rotate pre-emptively when it suspects the kit was seen. This is the
  residual risk of a recovery that needs nothing but the kit.
- **Without witnesses, first seen is local.** Two contacts can first see
  two histories, and neither learns of the other unless they compare;
  Monolith's contacts do not gossip. Duplicity is detected where both
  histories reach one contact.
- **When every credential is compromised** (the authority keys and the
  kit, or both families), the owner cannot be told apart from the
  adversary inside the protocol. Only another anchor helps: the user
  comparing fingerprints and talking out of band, and a new identity. KERI
  and TUF state the same limit; no source found claims to avoid it without
  witnesses or a threshold of independent keys.
- **The log has no bound** (PQ-13), and is verified one event at a time
  from a state of fixed size. A long log costs time and bytes at a first
  contact (7446 bytes and one composite verification an event) and
  nothing after; pages and connections bound the work of each step
  (`PROTOCOL.md` section 17.4). There are no checkpoints: a contact never
  takes a state it has not verified from the inception.
- **Clocks.** Events carry no time. A user cannot tell from the log when a
  rotation happened.

## 8. What the user sees

- A rotation of a contact: an entry in the conversation, no confirmation.
- A contact in conflict: a blocking warning on the contact; sessions and
  sending stop; the choices are to keep it blocked, to delete it, or to
  re-add the identity from a card checked out of band.
- An abandoned contact: marked ended.
- New connection keys of a contact (`PROTOCOL.md` section 11.4, rule 5):
  a notice on the contact that stays until the user confirms them, or
  until they no longer wait; the connection code of the new keys, to
  compare with the one the contact's device shows for its identity;
  confirming takes exactly the keys shown, and closing or postponing
  confirms nothing. Meanwhile messages wait on both sides. A contact in
  conflict is never shown as new keys to confirm.
- Its own identity: whether a recovery kit is confirmed, waiting, or
  declined (section 5.3); and the connection code of the keys it answers
  with, which its contacts compare when they confirm new keys of it.
- A restored identity: restoring until the user finishes its recovery
  with the newest sheet, on the device alone or after contacts showed
  their head; then, contact by contact, which contacts still wait to be
  told of the recovery, and that nothing else waits for them; once the
  user ends the wait, each contact still waiting confirms the new
  connection keys on its own device.

## 9. Sources

- KERI, Trust over IP specification:
  https://trustoverip.github.io/kswg-keri-specification (pre-rotation,
  establishment events, abandonment, duplicity, first seen, the recovery
  rules of annex A, the limit when the root keys are captured).
- KERI, IETF draft: https://www.ietf.org/archive/id/draft-ssmith-keri-00.txt
- RFC 10073 section 3.1.1: one seed expanded into the seeds of both
  components of a composite key.
- The Update Framework, root rotation and rollback:
  https://theupdateframework.github.io/specification/latest/
- OpenPGP, revocation and designated revokers (deprecated): RFC 9580,
  https://www.rfc-editor.org/rfc/rfc9580.html
- Matrix cross-signing (master key change shown to the user before
  communication goes on): https://spec.matrix.org/latest/client-server-api/
