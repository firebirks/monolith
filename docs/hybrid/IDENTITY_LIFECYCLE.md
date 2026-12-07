# Monolith Protocol v1: the lifecycle of an identity (hybrid design)

Status: design, 2026-12-05, with the decisions that closed Stage 0
(PQ-9 recovery kit, PQ-13 no bound on the log; `DESIGN_QUESTIONS.md`
section 17.4, ADR 0017). Not implemented yet. Labels as in `SECURITY.md`.

In the classical baseline, the unreleased design this protocol replaces
(ADR 0016), the identity is a key that cannot be rotated, revoked or
recovered (`docs/CRYPTOGRAPHY.md` section 5.5). Monolith Protocol v1
separates the identity from the keys that speak for it, following the
pre-rotation of KERI (Key Event Receipt Infrastructure), without its
witnesses: Monolith has no servers, and contacts learn an identity's
state only from the identity itself, in their sessions.

## 1. The model

- **Identity.** The digest of the inception event (`PROTOCOL.md` section
  4). It never changes; the fingerprint is the identity.
- **Key state.** At any time one pair of authority keys (ML-DSA-65 +
  Ed25519) speaks for the identity, and the state commits to the digest
  of the next pair. A state is identified by the digest of the event that
  made it.
- **Events.** Inception (state 0) and rotations (state k + 1, signed by
  the keys the state k committed to). Nothing else changes a key state.
  Credentials (transport keys, epoch, endpoint) are signed under a state
  and do not change it.
- **Log.** The events from the inception. It has no length bound (PQ-13).

What authorizes what:

| Act | Signed by | Prevents |
| --- | --- | --- |
| a credential (transport keys, endpoint) | the current authority keys | anyone else stating keys for the identity |
| a rotation | the next keys, which the current state committed to | a thief of the current keys rotating |
| an abandonment (revocation of the identity) | the next keys, with a zero commitment | a thief of the current keys revoking |

The current keys live on the device. The next keys live on the recovery
kit, away from the device (section 5).

## 2. What a contact holds

For each remote identity, a contact holds (durably, S31, in the vault):

- the state at the head (identity, sequence number, digest, current keys,
  next commitment) and every event it has accepted, with its digest;
- the credential in force and its F4 state, carried over from the
  classical baseline (active, authorized successor, pending successor,
  retired);
- a conflict mark;
- while it is following a log over several connections, its progress.

Rules (`PROTOCOL.md` sections 4.3 and 7; tested in `tests/hybrid.rs`):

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

The owner scans or types the recovery kit. Its keys sign the rotation and
become the current keys; the device makes a new kit for the new next
keys, issues a new credential under the new state with the next epoch
(the transport keys may stay), and sends the new events and credential
to each contact in an EndpointUpdate (`PROTOCOL.md` section 10). The
change is durable before the new keys answer, dial or are handed out (as
S48 requires of transport keys). The new kit is printed and confirmed as
at the inception (section 5.2); the old sheet now holds the current keys
and is destroyed (T:
`a_rotation_consumes_the_kit_and_its_sheet_then_holds_the_current_keys`).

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

- **Of the identity.** Abandonment: a rotation, signed with the kit, that
  commits to nothing. Contacts end the relationship. A thief of the
  current keys cannot do it (fraudulent revocation needs the kit).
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

The recovery kit is the next authority keys, written on paper or another
medium the user keeps away from the device. It is made from 32 random
bytes, the kit secret, from which both components of the next keys are
derived (`PROTOCOL.md` section 3). It has two forms, which carry the same
secret:

- **A QR code** of 109 bytes: version, identity, the sequence number and
  digest of the event that committed to the kit's keys, the secret, and 4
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

### 5.2 Separation of the current and the next keys

- At the inception, and after each rotation, the device makes a kit and
  shows it. The device holds the kit secret only until the user confirms
  the kit, by scanning it or typing it back; when the kit read back is
  the one the head committed to, the device erases its copy (T:
  `the_device_erases_the_next_keys_once_the_kit_is_confirmed`). From then
  on the device holds the current keys only.
- A backup of the device holds the log and the current keys, never the
  kit secret, confirmed or not.
- The user may confirm later. Until then the identity is marked as having
  no recovery set up, and the device holds the next keys: a theft of the
  device in that time is a theft of the identity.
- The user may decline the kit. The device then erases the next keys all
  the same: the identity works with its current keys and can never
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
  a backup (section 6).

## 6. Compromise, recovery and backups

### 6.1 What each compromise allows

| What the adversary holds | What it can do | What the owner can do |
| --- | --- | --- |
| the transport keys | answer in the identity's name to contacts that dial it (as in the classical baseline) | issue a new credential (rotation of transport keys, F4) |
| the current authority keys (the device, or a backup) | issue credentials, with keys of its own, until contacts see a rotation; the F4 rule keeps a new transport key pending at contacts that hold the active one, until their user confirms it | rotate with the kit; afterwards credentials of the superseded state are refused |
| the device before the kit is confirmed | rotate first; contacts that see its rotation first follow it | nothing within the identity: duplicity at contacts that saw the owner's rotation first, and a new identity, verified out of band |
| the kit | rotate first, with keys of its own; contacts that see its rotation first follow it | the same as the row above; if the owner rotates first, the stolen kit is used up |
| one cryptographic family (algorithmic) | nothing alone: every signature is composite | rotate to fresh keys at leisure |
| both families | everything | nothing within the identity |

### 6.2 Recovery after a theft or a loss

The owner, on a new device, needs the kit and the identity's log up to
the state the kit names. The device checks that the kit is the one the
head of that log committed to, rotates with it at once, issues a new
credential, and sends both to its contacts; whatever a thief holds of
the old current keys stops being the head's (T:
`a_stolen_device_is_recovered_from_the_kit_and_the_thief_is_left_behind`).

The log comes from a backup (section 6.3). A backup older than the last
rotation is behind: the events after it are missing. A contact holds
every event it accepted, but no exchange of the protocol hands a device
that cannot authenticate itself its own log, and a used kit read by
mistake must not lead to a second event at a held sequence number (H5).
How a device behind its kit obtains the missing events is specified at
Stage 1 (Open). Until then: the user is asked for a new backup after
every rotation.

### 6.3 Backups and rollback

A backup holds the log and the current keys of its time, never the kit.
Restored, the device may be behind the head:

- **The device restored never signs blind.** After a restore it signs no
  event and no credential until it knows the head of its own log: a
  session with a contact that completes under the backup's credential
  shows that the contact's head is the backup's (a contact admits a
  credential only under the head it holds); otherwise the user states
  that no rotation happened since the backup. It never signs an event at
  a sequence number it has seen signed (H5; T:
  `a_device_restored_from_an_old_backup_must_not_rotate_with_a_used_kit`,
  which shows the conflict this rule avoids and that the used kit does
  not match the head).
- **Not behind:** it continues under the head state with the backup's
  keys, and rotates with the current kit when it wants.
- **Behind:** its current keys are superseded; it needs the current kit
  and the missing events (section 6.2), or a new identity.
- **Contacts never roll back:** an older log changes nothing (T:
  `a_contact_follows_rotations_and_ignores_older_views`), and a credential
  of a superseded state opens no session (S36 extended).
- **A stolen backup** gives its thief the current keys of its time: they
  speak for the identity until the owner's next rotation, which the
  owner then makes with the kit.

## 7. Limits

- **A stolen kit is a takeover.** Whoever reads the kit can rotate the
  identity to keys of its own; contacts that see its rotation first follow
  it, those that see both mark duplicity. The owner can only race it, or
  rotate pre-emptively when it suspects the kit was seen. This is the
  residual risk of a recovery that needs nothing but the kit.
- **Without witnesses, first seen is local.** Two contacts can first see
  two histories, and neither learns of the other unless they compare;
  Monolith's contacts do not gossip. Duplicity is detected where both
  histories reach one contact.
- **When every credential is compromised** (the current keys and the kit,
  or both families), the owner cannot be told apart from the adversary
  inside the protocol. Only another anchor helps: the user comparing
  fingerprints and talking out of band, and a new identity. KERI and TUF
  state the same limit; no source found claims to avoid it without
  witnesses or a threshold of independent keys.
- **The log has no bound** (PQ-13), and is verified one event at a time
  from a state of fixed size. A long log costs time and bytes at a first
  contact (5462 bytes and one composite verification an event) and
  nothing after; pages and connections bound the work of each step
  (`PROTOCOL.md` section 7.4). There are no checkpoints: a contact never
  takes a state it has not verified from the inception.
- **Clocks.** Events carry no time. A user cannot tell from the log when a
  rotation happened.

## 8. What the user sees

- A rotation of a contact: an entry in the conversation, no confirmation.
- A contact in conflict: a blocking warning on the contact; sessions and
  sending stop; the choices are to keep it blocked, to delete it, or to
  re-add the identity from a card checked out of band.
- An abandoned contact: marked ended.
- Its own identity: whether a recovery kit is confirmed, waiting, or
  declined (section 5.3).
- A restored device that does not know its head: its identities are
  read-only until a contact or the user settles it.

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
