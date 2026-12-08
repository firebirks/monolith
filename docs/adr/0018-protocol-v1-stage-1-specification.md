# ADR 0018: The specification of Monolith Protocol v1 (Stage 1)

Status: accepted by the owner on 2026-12-07, with ADR 0019, which closed
P15 and changed decision 18; Stage 1 is accepted and Stage 2 authorized
(`IMPLEMENTATION_PLAN.md` section 5). The owner's review of 2026-12-07
was favourable to the architecture and made the acceptance depend on the
corrections of decisions 14 to 18; its decisions are decision 19. Where
a decision below gives a size or a rule of the log that ADR 0019
changed, ADR 0019 and `PROTOCOL.md` hold.
Date: 2026-12-07.

## Context

ADR 0017 closed Stage 0. The owner then authorized Stage 1 of
`IMPLEMENTATION_PLAN.md`: on a branch made from `baseline-classical`, fix
the two CI failures of the baseline, merge the design of `docs/hybrid/`
into `docs/PROTOCOL.md` and the documents of section 4 of the plan,
specify what the design left open, remove the classical text and
`docs/hybrid/` from the tree, and write test vectors for every structure,
the handshake ones by `clatter`. The constraints: Monolith Protocol v1 is
the hybrid protocol only, with no fallback, legacy mode or negotiation;
the ProVerif campaign is not reopened unless the handshake changes or a
concrete problem appears; the scope of verification is not widened; no
push, merge or tag; Stage 2 is not started.

Writing the specification decided some points the design had not fixed,
and the two items the design left open.

## Decision

1. **The baseline is green again on the implementation branch.**
   `pin-project-lite` goes from the yanked 0.2.17 to 0.2.19 (`cargo deny`
   and `cargo audit` clean), and the CLI checks that the cookie path is
   absolute only when it reads the cookie, which is when no control port
   filter is used: the Windows job failed because the default Debian path
   is not absolute there. The whole Windows test job of CI passes locally.
2. **The behind-the-kit exchange** (`PROTOCOL.md` section 4.8,
   `IDENTITY_LIFECYCLE.md` section 6.2). A contact that refuses an
   initiator's credential only because it names an event of the
   identity's log other than the head, after the initiator's pages agreed
   with what it holds and the credential verified with that event's
   authority keys, sends the initiator the events after its last one (at
   most 64, in LogPage frames) and closes. It admits and stores nothing.
   The initiator takes them only while it is restoring. The handshake is
   unchanged: the pages follow message 4 as the initiator's own do, and
   carry nothing that a holder of the identity's card cannot fetch. The
   cost is a second case, besides a log longer than 64 events, in which
   what a responder does before admission depends on what it holds. The
   responder shows that it holds a record of the identity that is neither
   in conflict nor abandoned, and its count of the log with the events
   after the peer's last one; nothing else. It shows it to a holder of
   the transport keys of a past credential of the identity, or of the
   authority keys of a past key state, and, with both signature families
   broken, to anyone who holds the identity's log (`THREAT_MODEL.md`
   section 10.2). The owner accepted this exchange and its leak with the
   review of 2026-12-07, on the condition that it is documented exactly,
   which `THREAT_MODEL.md` section 10.2 does.
3. **No recovery without a backup.** A device with the kit and no backup
   holds no key a contact accepts and cannot learn the head of its log;
   the identity cannot be recovered, and Monolith asks for a backup at
   the inception and after every rotation, of any age. The alternative, a
   credential signed with the kit's keys that a contact would take as
   proof of a kit for a state it holds, would change what message 3 may
   carry; the owner declined it (decision 19, `PROTOCOL.md` section 21,
   P12).
4. **LogRequest is 0x0032 and LogPage 0x0033.** LogRequest only in a
   confirmed session, one outstanding, at most 8 a session. LogPage is
   received in three places only: the initiator's pages after message 4,
   the pages of decision 2, and answers to LogRequest.
5. **A session state `LogExchange`** between the handshake and
   `IdentityAuth`, in which the frame length is the padded size of the
   page it carries: the 1040-byte frames of `AuthenticatedUnknown` cannot
   hold a page of 5472 bytes or more.
6. **What changed in the carried-over messages.** ContactRequest carries
   the 145-byte card (body 150 to 806 bytes). EndpointUpdate carries the
   sender's credential and the last page of its log (10551 to 48785
   bytes). A credential issued again after a rotation has epoch 1 under
   the new key state; rule F4 orders credentials by key state, then epoch
   (decision 14), so it is newer than the one it repeats. Following a rotation
   withdraws the sessions made under the previous head, after the
   credential that came with the rotation was taken. The duplicate rule
   compares identities.
7. **The fingerprint is the identity**, the 32-byte digest of the
   inception, in base32: 52 characters, 120 bits in its compact form. It
   does not change with a rotation.
8. **The fetch on the wire.** An answer is a 4-byte length, then the salt
   and the sealed page and credential (at most 48821 bytes as first
   specified, 64693 under ADR 0019); the length is checked against the 8
   possible sizes before anything is read. A responder answers at most 8
   requests on one stream and computes the tag under each credential it
   accepts, in constant time. The fetch has its own deadline,
   `FETCH_TIMEOUT`, from the start of the stream; `HANDSHAKE_TIMEOUT` runs
   from the end of the last answer. A stream that fetches holds a slot of
   `MAX_INBOUND_HANDSHAKES` like any stream not yet authenticated; the
   design's "budget of unknown sessions" for fetch answers counted
   authenticated peers and is not used.
9. **Two counts of events, before admission and on the session**
   (corrected by the review; the first text had one count per
   connection). `MAX_EVENTS_PER_CONNECTION` covers the pages a side takes
   before its session is confirmed: fetch answers, the pages after
   message 4 and those of a device behind its log. `MAX_EVENTS_PER_SESSION`
   (64) covers those of the confirmed session: EndpointUpdate and
   LogPage. With one count, an initiator whose log has 64 events or more
   filled it in every handshake, and the responder then refused every
   EndpointUpdate of it. An EndpointUpdate whose page would go beyond the
   session's count is not taken, and the session ends with Close; the
   next session starts a new count.
10. **Two limits left open** (`PROTOCOL.md` section 21): the value of
    `HANDSHAKE_TIMEOUT` for an initiator's log of many pages (P13), and
    the storage of logs and the limits of the vault (P14), both for
    Stage 3, where the owner assigned them (decision 19).
11. **The invariants H1 to H9 become S73 to S81**, in order; S79 (H7)
    states the two exceptions of decision 2. S1 to S72 keep their
    numbers.
12. **Test vectors** (`PROTOCOL.md` section 20, `docs/vectors/`): the
    structures are written by the lab, with ML-DSA-65 signing
    deterministically so that every signature reproduces, and the
    handshake by `clatter` from the same parties, prologue, card and
    credential. The lab checks both files against each other and the
    specification names them by their SHA-256. The classical session
    crate keeps its vectors as constants and no longer compares them with
    `PROTOCOL.md`, which no longer holds them.
13. **The ProVerif model is not rerun.** The handshake of the
    specification is the one the model runs (`research/pq-lab/formal/`):
    the same pattern and the same payloads, with what the model leaves
    out (the prologue, signatures, the log and the credential's checks)
    stated in its header and in `RESULTS.md`. Decisions 2, 4 and 5 add
    frames after message 4 that carry public data; they change nothing
    the model's queries are about. The model's comments now cite
    `docs/PROTOCOL.md`.

The owner's review of the specification (2026-12-07) asked for
corrections before Stage 2. Decisions 14 onwards are those corrections.

14. **Credentials are ordered by key state, then epoch** (`PROTOCOL.md`
    section 11.4, P3 closed). Within the verified history a receiver
    holds, a credential under a later key state is newer than every
    credential under an earlier one, and epochs start at 1 under each key
    state. A thief of a state's authority keys can sign the largest epoch
    there; the owner's first credential after the rotation with the kit
    is still newer, so a credential of a superseded state never blocks
    recovery. On a rotation the active transport keys and an authorized
    successor's keys stay, but only a credential under the new head puts
    them to use, which only the holder of the new state's keys can sign;
    a pending successor is dropped, and the retired keys stay retired. A
    device restored from a backup signs no credential under the backup's
    key state, since it cannot know which epochs were used there after
    the backup; it rotates with the kit first. At a first contact the
    imported card stands for the active credential. The proposal to
    advance the epoch by 2^32 after a restore is withdrawn: it only moved
    the collision, and a thief could still sign past it.
15. **An abandonment propagates without a new credential** (`PROTOCOL.md`
    section 16.4). The terminal event proves itself and is taken whoever
    brings it. The abandoning device stores it before sending it, signs
    nothing more, and keeps its log, its last credential, those transport
    keys and its endpoint until the user removes the identity. It sends
    the terminal page with its last credential on every session
    (EndpointUpdate), in the pages of a dial to each contact, which the
    responder takes even though it admits nothing, and in its fetch
    answers, completing no handshake. A contact that none of these
    reaches is not told; contacts do not pass logs on.
16. **A recovery from a backup has necessary conditions, not a proof of
    the head** (`PROTOCOL.md` section 19.3). The furthest head the
    contacts give a restored device is a lower bound of the identity's
    head. The device rotates only if its log verifies and extends the
    backup's, it asked every contact it could reach and holds the
    furthest head they gave, none showed a second history, the head
    committed to the kit's keys (and a QR kit names it), and the user
    confirms that the kit is the last one made. A later event that no
    reached contact holds makes the rotation a second history, which the
    contacts that hold that event mark as a conflict. No witness, gossip
    or central service is added to close this.
17. **The rules of pages, restated** (`PROTOCOL.md` sections 17.1 and
    17.2). A valid signature shows who signed an event, not that it is in
    the identity's history; membership comes only from the chain from the
    inception or from equality with a held digest, and a complete history
    runs to a count that is the sender's statement. Every page has a
    fixed shape, and an answer is the whole page asked for, so every
    answer moves a side forward or decides. The events of a page are
    checked in order and the first that decides ends the check. A second
    history is checked against the held event before it, which a side
    always holds, so one below the head needs no request further back;
    only an event that does not name that held event makes the side ask
    back. The event that sets a conflict is stored with the mark as its
    evidence, and a page is taken whole, in one durable write, or not at
    all. The first text was inconsistent here: a second history followed
    in its page by events past the head made the page invalid under rule
    5, and an invalid page never sets the mark, so the duplicity went
    unmarked; the lab marked it at the event that parted, which is now
    the rule.
18. **Ro is split in two** (`PROTOCOL.md` section 16.5, `THREAT_MODEL.md`
    section 8). Ro is now the extension of the log past its head, which
    needs keys still unknown and protected by the head's commitment: it
    holds against a thief of the current keys and against an adversary who
    breaks both signature families. Hi is the absence of a second history
    made from keys already published: the authority keys of every state
    from 1 on sign the event that made the state, so whoever holds them
    can sign another event there. The first text claimed that a thief of
    the current keys cannot rotate, which holds past the head only, and
    that with both signature families broken a forged rotation is taken
    like a genuine one, which does not hold past the head and is, below
    it, a second history. A thief of the device at the head, of an old
    backup or of a used kit sheet at the state of its time, and anyone
    once both signature families are broken, can make a second history
    that contacts behind that state may follow and contacts past it mark
    as a conflict (shown by
    `the_keys_of_a_published_state_can_sign_a_second_event_at_that_state`).
    Nothing is changed in the protocol: the alternative, rotations signed
    also by the previous state's keys, and its costs are put to the owner
    as P15. A used kit sheet is not used up: it holds the current keys of
    the state it made. Superseded by ADR 0019: rotation keys are kept
    apart from authority keys, the thief of authority keys signs no
    event, and the second history that remains is that of a copy of a
    used kit sheet (R1).
19. **The owner's decisions of 2026-12-07.** PQ-10: a Noise engine
    dedicated to the one hybrid XK pattern, as ADR 0015 proposed. PQ-11:
    Rust 1.87, with dependencies that carry the fixes of
    RUSTSEC-2026-0385; ADR 0015 is accepted. The exchange of decision 2
    and its leak are accepted, documented as `THREAT_MODEL.md` section
    10.2 states them. P12: Monolith Protocol v1 does not support recovery
    without any backup, and message 3 is not changed for it (decision 3).
    P13 and P14 are assigned to Stage 3: for P13 the owner prefers a
    deadline that grows with the volume of the log under an absolute
    limit, and for P14 is weighing a dedicated encrypted store with
    explicit quotas. The corrections of decisions 14 to 18 change no
    primitive, add no fallback and widen nothing of the protocol. They
    change the rules of credentials, logs and pages, which the ProVerif
    model leaves out, and not the handshake's pattern or payloads, so the
    model is not rerun (decision 13 stands).
20. **Sources and NIST errata checked** (`CRYPTOGRAPHY.md` section 12).
    The citations of RFC 10073 (3.1.1, 9.2.2), RFC 9954, RFC 10024 and
    RFC 9980 are checked against the published RFCs, and their titles and
    addresses corrected where they named drafts. NIST's lists of updates
    to FIPS 203 and FIPS 204 hold editorial corrections that change
    nothing Monolith computes, and one change of a requirement: an
    implementation that bounds the signing loop of ML-DSA bounds it at no
    fewer than 821 iterations, not 814, which `PROTOCOL.md` section 10.4
    now states. SP 800-227, final in September 2025, is cited for what
    it says about combining two KEMs; Monolith claims no conformance to
    it.

## Consequences

- `docs/PROTOCOL.md`, `CRYPTOGRAPHY.md`, `THREAT_MODEL.md`,
  `SECURITY_INVARIANTS.md` and `RESOURCE_LIMITS.md` specify Monolith
  Protocol v1; `IDENTITY_LIFECYCLE.md` and `IMPLEMENTATION_PLAN.md` are in
  `docs/`; `docs/hybrid/` is gone, and the classical text is readable at
  c9071fc. Where earlier ADRs name `docs/hybrid/`, they describe the
  state of their time.
- The crates still implement the classical baseline, and their comments
  cite the classical sections; Stages 2 and 3 replace both.
- On 2026-12-07 the owner accepted the corrections on the basis of the
  report, closed P15 with option C (ADR 0019), and accepted the
  specification with both: Monolith Protocol v1 is frozen, Stage 1 is
  accepted and Stage 2 is authorized. Stage 3 needs its own
  authorization.
