# ADR 0019: P15, authority keys and rotation keys kept apart

Status: accepted by the owner on 2026-12-07, as written below and with
the decisions of the section "The owner's decision". It closes P15
(`PROTOCOL.md` section 21), and the specification, the security
documents and the vectors describe C.
Date: 2026-12-07.

## Context

In Monolith Protocol v1 as first specified (A), a rotation is signed only
by the authority keys it introduces, which the recovery kit of the state
before derives. Whoever holds the authority keys of a state made by a
rotation can therefore sign a second event at that state (`PROTOCOL.md`
section 16.5, Hi): the thief of a device at the head, of an old backup or
of a used kit sheet at the state of its time, and anyone once both
signature families are broken. P15 put option B to the owner: rotations
signed also by the authority keys of the state before.

On 2026-12-07 the owner accepted the corrections of the first review of
Stage 1, accepted neither A nor B, and asked for a third option, C,
under these constraints: the current primitives; no new cryptographic
construction, no witnesses, no gossip, no central infrastructure, and no
mandatory signature by the previous operational keys. The lab was to
check seven points, the exact costs, the frame limit of EndpointUpdate,
and the wording on quantum collisions of SHA-256.

While P15 was open the lab modelled C beside the protocol's log and ran
it through the same page, follow and fetch code (the `LogEvent` trait of
`research/pq-lab/src/hybrid.rs`). Since the decision the protocol's log
in `src/hybrid.rs` is C, and `src/option_a.rs` keeps A for the
comparison. The tests are in `research/pq-lab/tests/p15.rs`; A runs
beside C where a point compares them.

## Decision

1. **Two families of keys, never mixed.**
   - The authority keys A_i of key state i sign the credentials of that
     state, and A_0 also signs the inception. They come from the
     operating system's random source, never from a kit.
   - The rotation keys R_i are derived from recovery kit i exactly as
     section 19.1 derived the next authority keys of A. They sign one
     event: the one that takes the identity from state i to state
     i + 1, a rotation or an abandonment.
   - Event E_i states A_i and commits to R_i. E_{i+1} reveals R_i,
     states A_{i+1} and commits to R_{i+1}; R_i signs it.
   - A rotation key never becomes an authority key and never signs a
     credential. An authority key never signs a rotation or an
     abandonment.

2. **The event**, in place of the table of section 16.1:

   | Offset | Size | Field |
   | --- | --- | --- |
   | 0 | 1 | kind: 0x00 inception, 0x01 rotation |
   | 1 | 32 | identity (all zero in the inception) |
   | 33 | 8 | sequence number (`u64`, 0 for the inception) |
   | 41 | 32 | digest of the previous event (all zero in the inception) |
   | 73 | 1984 | authority keys A_i (all zero in an abandonment) |
   | 2057 | 1984 | rotation keys R_{i-1}, revealed (all zero in the inception) |
   | 4041 | 32 | commitment to the rotation keys R_i (all zero: abandoned) |
   | 4073 | 3373 | composite signature, context `key-event`: by the authority keys in the inception, by the revealed rotation keys in every later event |

   7446 bytes, 1984 more than in A. The signed bytes are the label and
   the suite, as in A, and the first seven fields: 4095 bytes. The
   digest, the identity and the commitment are computed as in A.
   Decoding: the length is 7446 bytes, the kind is 0x00 or 0x01, and
   each key field is all zero or has a valid Ed25519 component (section
   10.1).

3. **Validity**, in place of section 16.2. A log is valid if and only
   if:
   1. the first event is an inception: kind 0x00, sequence number 0,
      all zero identity, previous digest and rotation keys, authority
      keys that are not all zero and whose commitment is not the event's
      commitment, and a composite signature that verifies with those
      authority keys;
   2. every later event is a rotation: kind 0x01, the identity of the
      log, the sequence number one above the event before it, that
      event's digest, rotation keys whose commitment is the one that
      event made, and a composite signature that verifies with those
      rotation keys; and the keys are kept apart:
      - the rotation keys share no component with the authority keys of
        the state they leave, and their commitment is not the event's
        commitment (a kit is used once);
      - the authority keys are all zero if and only if the commitment is
        all zero (an abandonment);
      - otherwise the authority keys share no component with the
        rotation keys or with the authority keys of the state left, and
        their commitment is not the event's commitment;
   3. no event follows an event whose commitment is all zero.

   The checks need only the event and the state it leaves, which stays
   2088 bytes: identity, sequence number and digest of the head, the
   head's authority keys and its commitment. Reuse of keys further back,
   A_{i+2} equal to R_i for example, is not checked: keys from the random
   source and fresh kits avoid it, it harms only the controller that
   does it, and no check stops a kit holder in any case. One composite
   verification an event, as in A.

4. **Rotation and abandonment** (section 16.4). The device checks the
   kit against the head of its log, as in A; makes a new kit and new
   authority keys from the random source; signs with the kit's rotation
   keys the event that reveals them, states the new authority keys and
   commits to the new kit's rotation keys; and signs the new credential
   with the new authority keys. Step 4 is unchanged: the event, the new
   authority keys, the new kit and the credential go into one durable
   write before any of them is used (S31). An abandonment reveals R_h,
   states no authority keys, commits to nothing and is signed by R_h. A
   used sheet must still be destroyed: its keys sign no credential, but
   they can sign a second event at the state they made (R1 below).

5. **Recovery** (section 19.3) is unchanged. The rotation needs only the
   kit; a backup of any age gives the log to extend and the credential
   to dial with, and its authority keys play no part in the rotation
   (P12 stands).

6. **Pages, messages and limits.**
   - A page is 10 + 7446 x n bytes, at most 59578 (section 17.1), and is
     refused if its length is not that.
   - Rule 3 of section 17.2 checks a held event's signature with its
     signer; rule 4 checks a second history with the revealed rotation
     keys and the separation of point 3.
   - EndpointUpdate carries the last min(7, count) events, a new
     constant `MAX_UPDATE_EVENTS` of 7 (section 8.8, point 8). Every
     other page keeps up to 8 events, and every other limit of section
     17.4 is unchanged.
   - A fetch answer is 12571 to 64693 bytes with its length field
     (section 18.2), against 48821 at most in A (`RESOURCE_LIMITS.md`
     section 14.1).
   - The largest message other than a FileChunk becomes the LogPage of
     8 events, 59578 bytes (section 5.1). P = 1024 and T = 16 still
     qualify, and so would any P up to 4096; P = 8192 would need pages
     of 7 events, and P = 16384 pages of 6 and updates of 5.

7. **No proof of possession of the new authority keys.** An event names
   authority keys that only the holder of the kit vouches for. A proof
   of possession, a second signature by those keys over the event, would
   show that the kit holder holds them. It is not added, because naming
   keys one does not hold gains nothing:
   - the signed bytes of a credential name the identity and the key
     state, so credentials that the named keys sign for their own
     identity do not verify for this one, moved or not;
   - the state then has no credential at all, which its kit holder can
     cause anyway by abandoning the identity, and an owner who makes
     such a rotation by mistake rotates again with the next kit;
   - composite signatures are verified one by one and never aggregated,
     so there is no rogue-key attack to stop.
   The proof would cost 3373 bytes an event, 10819 in all, and a page of
   8 events of 86562 bytes, above the largest frame.

8. **The frame limit of EndpointUpdate.** Eight events of 7446 bytes
   with the credential are 5079 + 10 + 8 x 7446 = 64657 bytes, 149
   above the largest message body for P = 1024 and T = 16 (64508): the
   owner's observation holds. Seven events are 57211 bytes, in a frame
   of 57360. The options:
   - `MAX_UPDATE_EVENTS` of 7 for EndpointUpdate alone (decided). A
     receiver more than 7 events behind asks with LogRequest, in pages
     of 8, as one more than 8 behind did in A; rule 4 still asks at
     p - 7. No other limit moves.
   - `MAX_PAGE_EVENTS` of 7 everywhere. 64 events then need 10 pages,
     so `MAX_FETCH_REQUESTS_PER_STREAM` and
     `MAX_LOG_REQUESTS_PER_SESSION` go from 8 to 10; a connection with
     64 events is 493208 bytes instead of 498296.
   - The credential and the page in two messages: a change of
     EndpointUpdate and of its session rules, wider than C needs.
   A, at 48785 bytes, has room for 8 events; B has room for 6.

9. **SHA-256 collisions against a quantum adversary**
   (`CRYPTOGRAPHY.md` section 1, `THREAT_MODEL.md`). The text keeps
   two measures apart. By query complexity, the Brassard-Hoyer-Tapp
   algorithm finds a collision in about 2^85 quantum queries (Fact). By
   effective cost, time and hardware together, it needs about 2^85
   entries of quantum-accessible memory, and no known quantum collision
   search costs less than classical parallel collision search, about
   2^128 (Argued: Bernstein, 2009 and 2017). The algorithm of
   Chailloux, Naya-Plasencia and Schrottenloher (ASIACRYPT 2017, checked
   against its abstract) needs no such memory, about 2^102 steps with
   about 2^51 classical memory, and lowers the time of one processor,
   not the cost. NIST's category 2 is defined by collision search on a
   256-bit hash; its call gives 2^146 classical gates for SHA3-256 and
   no quantum figure (checked against the call). The design takes about
   128 bits by cost and claims no more than about 85 by queries.

10. **What does not change.** The primitives, the composite signature
    and its contexts, the commitment, the kit's forms and derivation,
    the credential and its rules, the card, and the handshake with its
    payloads. The ProVerif model leaves out signatures, the log and the
    credential's checks (`research/pq-lab/formal/hybrid_xk.pv`), so it
    stays applicable to C and is not rerun. No decision already approved
    is reopened.

## What the lab shows

Each row is a test of `research/pq-lab/tests/p15.rs`. The 73 tests
before it pass unchanged; the lab has 87.

| Point | Test | What it shows |
| --- | --- | --- |
| format | `an_event_states_the_authority_keys_and_reveals_the_rotation_keys` | 7446 bytes, one encoding; event i + 1 reveals the keys of kit i, which event i committed to; no event's authority keys share a component with any kit's keys. |
| 1 | `p1_authority_keys_current_or_past_sign_no_second_history_and_no_rotation` | The owner is at state 2. With A_0, A_1 or A_2, a rotation at 1, 2 or 3, an abandonment, or a copy of a genuine event with other keys is refused by the log check, is `Invalid` at a contact at the head and at a contact behind, and changes neither. Under A, A_2 signs a second event at 2: a conflict at the head, an extension behind. |
| 2 | `p2_a_used_kit_signs_no_credential_of_the_state_it_made` | The keys of a used kit sign no credential that verifies under the state it made or the state before. Under A the used sheet holds the current keys, and its credential is taken. |
| 3 | `p3_a_copied_used_kit_still_authorizes_a_second_history` | A copy of sheet 0 or 1 signs a second event at state 1 or 2 and rotates on with keys of its own. A contact at the head marks the conflict with the evidence; a contact behind follows the second history; a new contact whose card names the genuine head refuses it, one whose card names an earlier state takes it. The copy can also abandon the identity at contacts behind. |
| 4 | `p4_both_signature_families_broken_fork_published_states_but_cannot_open_the_head` | With ML-DSA and Ed25519 both broken, the adversary recovers every key published in the log and makes a second event at states 1, 2 and 3, each a conflict at the head, and a credential under the head that is taken. R_3 is in no published byte, no recovered or new key has the head's commitment, and every rotation past the head is refused. One family broken recovers no composite key. |
| 5 | `p5_a_backup_of_any_age_and_the_last_kit_recover_the_identity` | A backup made at state 0, two rotations before the loss: its credential is refused as not the head, a contact sends the missing events, and the last kit rotates to state 3. The new credential is taken; those of the old backup and of the stolen device at state 2 are refused. A log that does not extend the backup is refused. |
| 5 | `p5_a_used_kit_recovers_nothing` | Both used sheets are refused against the head. |
| 6 | `p6_an_abandonment_is_signed_by_the_kit_and_reaches_contacts` | The current authority keys cannot abandon; the kit can. The contact marks the record abandoned, refuses the last credential, takes the terminal event from anyone, and refuses any event after it. |
| 6 | `p6_pages_of_events_of_7446_bytes_keep_their_rules` | A page of 8 is 59578 bytes; truncation, a ninth event, events out of order and events of A's format are refused; the whole page is asked for. |
| 6 | `p6_the_fetch_and_the_budgets_take_the_new_events_as_the_old` | A log of 70 events: one connection takes 57, the next completes it; the initiator's pages carry 64 events. The budgets count events, not bytes. |
| 6 | `p6_duplicity_is_found_at_any_depth_and_a_page_is_taken_whole_or_not_at_all` | Histories that part at 1, at depths up to 12 and 3, are found through the ask-back of rule 4, with the evidence; the mark stays. A page with one forged event is taken not at all. |
| 7 | `p7_a_rotation_needs_no_proof_of_possession_of_its_authority_keys` | A kit holder names another identity's authority keys. The event is valid; that identity's credentials are refused for this one, as they are and moved. |
| 7 | `p7_every_verifier_keeps_the_keys_apart` | New authority keys equal to the rotation keys, to the previous authority keys, or sharing one component; authority keys that are the next rotation keys; a kit committed to twice; an inception that commits to its own keys: each refused, by the log check and at a contact. |
| costs | `the_costs_of_p15_c_in_bytes` | The sizes of the table below for A and C, the EndpointUpdate of 7 events (57211 bytes) that the model builds, the limit of 8 events, B's page of 8 above the frame, and the longest logs within 30 s. |

Two mutations of the model were run by hand and caught: rotations signed
by the authority keys, as in A, fail 13 of the 14 tests; without the
separation checks, the separation test fails.

Atomic persistence: the lab takes a page whole or not at all, and the
model's rotation changes the log, the state, the authority keys and the
pending kit together. The durable write of the vault (S31) is not in the
lab; C changes nothing in it, since section 16.4 already writes the
event, the new keys and the new kit in one write before anything is
sent.

## Residual counterexamples under C

- R1. A copy of a used kit sheet j signs a second event at state j + 1
  (point 3). Contacts at or past j + 1 mark the identity in conflict,
  which also makes the copy a way to deny the identity at up-to-date
  contacts; contacts behind, and new contacts with a card of state j or
  before, follow the copy's history and take its credentials. Under the
  constraints no variant removes this while the kit alone can recover:
  a contact at state j that has not seen E_{j+1} cannot tell it from
  another event signed by the same R_j, and only a witness, gossip, or
  having seen E_{j+1} could tell it. A has the same exposure, with
  credentials of the genuine state as well.
- R2. A copy of the current kit rotates past the head: a takeover, as
  in A. The owner's later rotation with the same kit is a second event
  at that sequence number, a conflict where the thief's history
  arrived first. B stops this, because it needs the current authority
  keys too, and pays for it with recovery from an older backup.
- R3. A device stolen before its kit is confirmed holds R_h and A_h: a
  takeover, as in A and B.
- R4. Stolen current authority keys, from the device or from a backup
  made at the head, sign credentials under the head until the owner
  rotates (F). They sign no event. The same holds in A, which also
  allows a second event, and in B.
- R5. With both signature families broken, second histories at every
  state from 1 to the head, and credentials under any published state,
  the head included. No extension past the head: R_h is published
  nowhere, and a key with the head's commitment is a preimage of
  SHA-256. The same in A and B.
- R6. First seen is local. With no witness and no gossip, a contact
  behind a second history, or a new contact with an older card, follows
  whichever history reaches it first; the user learns of the other only
  when it arrives. The same in A and B.
- R7. The inception is the one event that authority keys sign. A thief
  of A_0 can sign another inception, which is another identity with
  another digest, and gains nothing.

## Exact costs

Bytes unless stated. The floor is `MIN_TRANSFER_THROUGHPUT`, 10 KB/s,
applied to all bytes, as `RESOURCE_LIMITS.md` section 14.2 does. B has
pages of at most 7 events, since 8 do not fit a frame.

| | A, as specified | B, also signed by the previous keys | C, separate keys |
| --- | --- | --- | --- |
| event | 5462 | 8835 | 7446 |
| composite verifications an event | 1 | 2 | 1 |
| key state held by a verifier | 2088 | 2088 | 2088 |
| events in a page | 8 | 7 | 8 |
| largest page, its frame | 43706, 44048 | 61855, 62480 | 59578, 60432 |
| events in an EndpointUpdate | 8 | 6 | 7 |
| largest EndpointUpdate, its frame | 48785, 49168 | 58099, 58384 | 57211, 57360 |
| fetch answer with its length field | 10587 to 48821 | 13960 to 66970 | 12571 to 64693 |
| amplification of a 56-byte request | 872 | 1196 | 1155 |
| 8 full fetch answers, time at the floor | 390568, 39.1 s | 535760, 53.6 s | 517544, 51.8 s |
| full fetch answers within `FETCH_TIMEOUT` (30 s) at the floor | 6 | 4 | 4 |
| connection with an initiator log of 1, 8, 64 events | 21000, 58888, 367224 | 24072, 86552, 586392 | 23048, 75272, 498296 |
| 64 events at the floor | 36.7 s | 58.6 s | 49.8 s |
| longest log within `HANDSHAKE_TIMEOUT` (30 s) at the floor | 51 | 31 | 37 |
| stored event, with its digest | 5494 | 8867 | 7478 |
| held log of 64 events | 351616 | 567488 | 478592 |
| queue of 32 and of 256 requests of 64 events | 11.25 MB, 90.0 MB | 18.16 MB, 145.3 MB | 15.31 MB, 122.5 MB |
| 16 streams, each with the largest answer | 781136 | 1071520 | 1035088 |
| contact record with one event (state, event, credential) | 12661 | 16034 | 14645 |
| 1000 such records, share of `MAX_VAULT_FILE_LEN` (16 MiB) | 12.66 MB, 75.5 % | 16.03 MB, 95.6 % | 14.65 MB, 87.3 % |
| contacts that fit with 1 event, with 2 events each | 1325, 924 | 1046, 673 | 1145, 758 |

What C changes in the open points: P13 (`HANDSHAKE_TIMEOUT`) must cover
about 50 s for 64 events at the floor instead of about 37 s, and P14
(storage) starts from about 16 % more bytes an event held. Neither is
decided here; both stay at Stage 3.

## A, B and C compared

| | A | B | C |
| --- | --- | --- | --- |
| thief of the current authority keys (device, kit confirmed) | credentials under the head; a second event at the head | credentials under the head; no event | credentials under the head; no event |
| thief of a backup made at state j, before the head | a second event at j, if j is not 0 | no event alone; with the keys of state j - 1 or j + 1 (another backup, the device), a second event | no event |
| copy of used sheet j | a second event at j + 1; credentials of state j + 1 while it is the head | credentials of state j + 1 while it is the head; a second event only with the keys of state j | a second event at j + 1 (R1); no credential of a genuine state |
| copy of the current kit | takeover | nothing without the current authority keys | takeover (R2) |
| device before its kit is confirmed | takeover | takeover | takeover (R3) |
| both signature families broken | second histories from 1 to the head; credentials; no extension | the same | the same (R5) |
| recovery from a backup of any age with the last kit | yes | only from a backup made after the last rotation | yes |
| what a device must erase at a rotation | the kit, once confirmed | the kit, and the keys of the state left | the kit, once confirmed |
| event, page, update | 5462, 8, 8 | 8835, 7, 6 | 7446, 8, 7 |
| change from the specification | none | a second signature, erasure, recovery rules, limits | one field, the separation rules, one limit |

Against every adversary in the table, C is as strong as A or stronger,
and it keeps recovery from a backup of any age. B is stronger than C
only against a stolen kit alone, used or current, and it pays for that
with recovery from an older backup, which the owner keeps (P12 and point
5), with 1389 bytes more an event than C, and with pages of 7. C costs
1984 bytes an event over A, one constant and the rules of point 3.

Recommendation: C, with `MAX_UPDATE_EVENTS` of 7. R1, R2 and R6 stay,
documented: under the constraints they are the price of a kit that
recovers alone, without witnesses or gossip.

## The owner's decision

On 2026-12-07 the owner adopted C for good and decided:

- ADR 0019 is accepted.
- The inception, signed by A_0, is the one exception to the rule that
  authority keys sign only credentials.
- The two checks added in the lab's review of C are kept: an event
  never commits to its own authority keys, the inception's included, nor
  to the rotation keys it reveals, so a kit is used once (point 3).
- No proof of possession of new authority keys is added (point 7).
- `MAX_PAGE_EVENTS` is 8 and `MAX_UPDATE_EVENTS` is 7 (point 8).
- The residual counterexamples R1 to R6 are accepted, with their
  conditions and limits as written above.
- P13 and P14 stay at Stage 3, with the costs of C (the table above).
- Monolith has never been released: there is no requirement of
  compatibility, migration, conversion or preservation of the
  identities, credentials, kits or vaults of earlier experimental
  implementations.

## What adopting C changed

The specification in `PROTOCOL.md` sections 5.1, 8.8, 16.1 to 16.5,
17.1, 17.2, 17.4, 18.2, 18.4, 18.5, 19 (the kit's keys are rotation
keys) and 21, where P15 is closed; the Hi column and adversaries Q and W
of `THREAT_MODEL.md`; `IDENTITY_LIFECYCLE.md` on rotation and the kit;
the sizes in `RESOURCE_LIMITS.md`, `SECURITY_INVARIANTS.md` and
`CRYPTOGRAPHY.md`; and invariant S82: authority keys come from the
random source, rotation keys only from a kit, a rotation key signs one
event, and every verifier keeps the two apart. The vectors of
`docs/vectors/protocol-v1.txt` were made again for C (the inception, a
rotation signed by kit 0 with new authority keys, an abandonment signed
by kit 1, the credentials, the pages and the fetch). The identities
changed with them, so `docs/vectors/handshake-v1.txt` was made again
from the same Noise pattern: only the prologue, which holds the
responder's identity, and what follows from it differ. The owner then
accepted the specification as the end of Stage 1 and authorized Stage
2 of `IMPLEMENTATION_PLAN.md`.

## Consequences

- P15 is closed (`PROTOCOL.md` section 21). Monolith Protocol v1 is
  frozen; a change needs an ADR and the owner's decision.
- The lab's log is C (`research/pq-lab/src/hybrid.rs`); A stays in
  `src/option_a.rs` only so that `tests/p15.rs` can show what C changes.
  Nothing in the crates changes before Stage 3.
- The wording on SHA-256 collisions is corrected (point 9).
- P13 and P14 are decided at Stage 3 from the costs of C: about 50 s
  for 64 events at the floor, 37 events within 30 s, and about 16 % more
  bytes held an event than A.
