# Monolith Protocol v1: the lifecycle of an identity (hybrid design)

Status: design, 2026-12-05. Semantics only: nothing of it is to be
implemented before these rules are reviewed (`IMPLEMENTATION_PLAN.md`).
Labels as in `SECURITY.md`.

In the classical baseline, the unreleased design this protocol replaces
(ADR 0016), the identity is a key that cannot be rotated, revoked or
recovered (`docs/CRYPTOGRAPHY.md` section 5.5). Monolith Protocol v1
separates the identity from the keys that speak for it, following the pre-rotation of
KERI (Key Event Receipt Infrastructure), without its witnesses: Monolith
has no servers, and contacts learn an identity's state only from the
identity itself, in their sessions.

## 1. The model

- **Identity.** The digest of the inception event (`PROTOCOL.md` section
  4). It never changes; the fingerprint is the identity.
- **Key state.** At any time one pair of authority keys (Ed25519 +
  ML-DSA-87) speaks for the identity, and the state commits to the digest
  of the next pair. A state is identified by the digest of the event that
  made it.
- **Events.** Inception (state 0) and rotations (state k + 1, signed by
  the keys the state k committed to). Nothing else changes a key state.
  Credentials (transport keys, epoch, endpoint) are signed under a state
  and do not change it.
- **Log.** The events from the inception, at most 16.

What authorizes what:

| Act | Signed by | Prevents |
| --- | --- | --- |
| a credential (transport keys, endpoint) | the current authority keys | anyone else stating keys for the identity |
| a rotation | the next keys, which the current state committed to | a thief of the current keys rotating |
| an abandonment (revocation of the identity) | the next keys, with a zero commitment | a thief of the current keys revoking |

## 2. What a contact holds

For each remote identity, a contact holds (durably, S31, in the vault):

- the digests of every event it has accepted, and the current keys and
  next commitment;
- the credential in force and its F4 state, carried over from the
  classical baseline (active, authorized successor, pending successor,
  retired);
- a conflict mark.

Rules (`PROTOCOL.md` section 4.3; tested in `tests/hybrid.rs`):

- **First seen.** The first valid log seen is kept.
- **Extension.** A valid log that agrees with every held event and is
  longer is taken; sessions under a superseded state are withdrawn (S49).
- **Older view.** A valid shorter log that agrees changes nothing.
- **Duplicity.** A valid log that differs at a held sequence number is
  evidence that one key state signed twice: the record is marked in
  conflict, nothing of the identity is trusted, and the user decides. No
  later log clears the mark (T:
  `two_histories_of_one_identity_are_duplicity_and_stay_so`).
- **Abandonment.** An abandoned identity opens no session again and its
  credentials are refused (T).

## 3. Rotation

### 3.1 Scheduled rotation (voluntary)

The owner holds the next keys. It signs the rotation with them, makes new
next keys, issues a new credential under the new state with the next
epoch (the transport keys may stay), and sends the new events and
credential to each contact in an EndpointUpdate (`PROTOCOL.md` section
10). The change is durable before the new keys answer, dial or are handed
out (as S48 requires of transport keys).

Contacts see a change of key state proven by pre-rotation. It needs no
confirmation by the user and is shown as information: the fingerprint is
unchanged.

A schedule (for example yearly) is the owner's choice; the log bound of 16
events limits how many rotations an identity has (section 7).

### 3.2 Why rotate

- To limit what a key state signed under, and for how long its keys were
  exposed on the device.
- After a family weakens: while one family holds, the composite keeps
  every signature valid, and a rotation moves the identity to fresh keys
  of both families. Moving to another suite needs a later protocol
  version (an event layout per suite); the commitment already covers the
  suite byte.

## 4. Revocation

- **Of the identity.** Abandonment: a rotation, signed by the next keys,
  that commits to nothing. Contacts end the relationship. A thief of the
  current keys cannot do it (fraudulent revocation needs the next keys).
- **Of a transport credential.** As in the classical baseline: a newer
  credential retires the old key at each contact that promotes the
  successor (F4); a rotation of the key state withdraws every session
  under the old state.
- **Voluntary revocation and recovery after compromise are different
  acts.** Revocation ends an identity whose owner holds its next keys.
  Recovery (section 5) keeps the identity, and is possible only when the
  owner holds something the adversary does not.

## 5. Compromise and recovery

| What the adversary holds | What it can do | What the owner can do |
| --- | --- | --- |
| the transport keys | answer in the identity's name to contacts that dial it (as in the classical baseline) | issue a new credential (rotation of transport keys, F4) |
| the current authority keys | issue credentials, with keys of its own, until contacts see a rotation; the F4 rule keeps a new transport key pending at contacts that hold the active one, until their user confirms it | rotate with the next keys; afterwards credentials of the superseded state are refused |
| the current and the next keys (the whole device, if the next keys live there) | rotate first; contacts that see its rotation first follow it | nothing within the identity: duplicity at contacts that saw the owner's rotation first, and a new identity, verified out of band |
| one cryptographic family (algorithmic) | nothing alone: every signature is composite | rotate to fresh keys at leisure |
| both families | everything | nothing within the identity |

Where the next keys are kept decides recovery:

- **On the device (default).** Rotation is easy. It protects against a
  leak of the current keys alone and lets the identity move to fresh keys
  after a family weakens; it does not protect against the theft of the
  device.
- **Offline (an optional recovery kit).** The next keys are written to a
  medium the user keeps away from the device; the device holds only the
  current keys. A theft of the device then leaves the owner able to
  rotate with the kit and cut the thief off, at every contact that sees
  the owner's rotation before the thief's credentials. Every rotation
  needs the kit, which makes a new kit. This is not assumed; it is offered
  for the user who needs it (PQ-9).

A recovery key that can rotate besides the next keys (1 of 2) does not
help: a thief who holds the device's next keys rotates first, and KERI's
rule that a rotation never supersedes a rotation, which this protocol keeps,
leaves the recovery key nothing to undo. A threshold of 2 of 2 is the kit
under another name.

## 6. Backups and rollback

A backup holds the current and the next keys of its time. Restored after
the owner rotated, it is behind:

- **The device restored never signs blind.** After a restore it signs no
  event and no credential until it has learned the head of its own log
  from at least one contact (in an EndpointUpdate), or the user has stated
  that no rotation happened since the backup. It never signs an event at a
  sequence number it has seen signed (H5; T:
  `a_device_restored_from_a_backup_cannot_rotate_without_conflict`, which
  shows the conflict this rule avoids).
- **One rotation behind:** the backup's next keys are the current keys of
  the head; the device continues under the head state with them.
- **Further behind:** it lacks the keys of the head; it needs the kit, or
  the identity is abandoned from a device that holds the next keys, or a
  new identity is made.
- **Contacts never roll back:** an older log changes nothing (T:
  `a_contact_follows_rotations_and_ignores_older_views`), and a credential
  of a superseded state opens no session (S36 extended).
- **A stolen backup** gives its thief the keys of its time: after the
  owner's next rotation they speak for nothing; if the backup's next keys
  are the current keys, the thief can issue credentials until the owner
  rotates again.

## 7. Limits

- **Without witnesses, first seen is local.** Two contacts can first see
  two histories, and neither learns of the other unless they compare;
  Monolith's contacts do not gossip. Duplicity is detected where both
  histories reach one contact.
- **When every credential is compromised** (current and next keys, or
  both families), the owner cannot be told apart from the adversary inside
  the protocol. Only another anchor helps: the user comparing fingerprints
  and talking out of band, and a new identity. KERI and TUF state the same
  limit; no source found claims to avoid it without witnesses or a
  threshold of independent keys.
- **The log is bounded** to 16 events (125 KB bundle). An identity that
  reaches the bound can only be abandoned; a continuation (a new identity
  linked by the last state of the old one) is open.
- **Clocks.** Events carry no time. A user cannot tell from the log when a
  rotation happened.

## 8. What the user sees

- A rotation of a contact: an entry in the conversation, no confirmation.
- A contact in conflict: a blocking warning on the contact; sessions and
  sending stop; the choices are to keep it blocked, to delete it, or to
  re-add the identity from a card checked out of band.
- An abandoned contact: marked ended.
- A restored device that has not learned its head: its identities are
  read-only until a contact or the user settles it.

## 9. Sources

- KERI, Trust over IP specification:
  https://trustoverip.github.io/kswg-keri-specification (pre-rotation,
  establishment events, abandonment, duplicity, first seen, the recovery
  rules of annex A, the limit when the root keys are captured).
- KERI, IETF draft: https://www.ietf.org/archive/id/draft-ssmith-keri-00.txt
- The Update Framework, root rotation and rollback:
  https://theupdateframework.github.io/specification/latest/
- OpenPGP, revocation and designated revokers (deprecated): RFC 9580,
  https://www.rfc-editor.org/rfc/rfc9580.html
- Matrix cross-signing (master key change shown to the user before
  communication goes on): https://spec.matrix.org/latest/client-server-api/
