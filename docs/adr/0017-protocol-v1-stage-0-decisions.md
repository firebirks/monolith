# ADR 0017: The decisions that close Stage 0 of Monolith Protocol v1

Status: decided by the owner, 2026-12-05. Recorded in
`DESIGN_QUESTIONS.md` section 17.4; applied in `docs/hybrid/` and in
`research/pq-lab` on the branch `design/hybrid-protocol`.
Date: 2026-12-05.

## Context

ADR 0016 made the hybrid design Monolith Protocol v1 and left the
questions of Stage 0 of the implementation plan open: the composite pair
(PQ-4), the first contact and message 3 (PQ-6), the recovery kit (PQ-9),
the bound of the log (PQ-13), the formal model (PQ-14), the baseline
commit (PQ-15), the product version (PQ-16), the profiles of classical
builds (PQ-17) and the external review (PQ-2). The owner decided them on
2026-12-05. Applying them showed one more point, the content of message
4, decided here by the rule the owner gave for PQ-6.

## Decision

1. **PQ-4. ML-DSA-65 + Ed25519, as RFC 10073 registers it**
   (`id-MLDSA65-Ed25519-SHA512`, OID 1.3.6.1.5.5.7.6.48), without a label
   of Monolith's own. X25519 + ML-KEM-1024 stays for the key exchange.
2. **PQ-6. Hybrid XK, with the fetch on the same onion stream at a first
   contact.** Message 3 carries the initiator's card and credential on
   every connection; message 4 carries nothing; after message 4 the
   initiator sends its own log, from the inception, in pages, whatever the
   responder holds. Nothing is conditional on the state of the contact.
   The hybrid XXpsk0 alternative is not taken.
3. **PQ-9. The offline recovery kit.** The next authority keys are derived
   from a kit secret that the user keeps on paper away from the device;
   the device erases them once the user confirms the kit, and no backup
   holds them. A user who declines the kit has an identity that can never
   rotate, recover or be abandoned. What the user is told is written for
   someone who is not an expert.
4. **PQ-13. No bound on the life of an identity.** A log has no length
   bound. What is bounded is a page (8 events), a connection (64 events),
   each operation, memory, CPU and connections. Verification is
   incremental, page by page from a state of fixed size, with kept
   progress, and with no trusted checkpoint.
5. **PQ-14. ProVerif** was installed without privileges in the research
   WSL environment and the model of the handshake was run, with one
   variant per set of broken families. Its results are recorded with
   their assumptions and limits (`research/pq-lab/formal/RESULTS.md`).
   With X25519 broken every query held; with ML-KEM broken, and with
   both broken, ProVerif gave no answer within 4.5 GB and 40 minutes. No
   counterexample was found. A positive result is not a proof of the
   protocol.
6. **PQ-15. The baseline is c9071fc** (`tails-adapter`, which contains
   `beta-preparation` 4d3fcbf), with the local annotated tag
   `baseline-classical`. The tag is not pushed.
7. **PQ-16. The first public beta is 0.2.0-beta.1.** The protocol stays
   v1; the product and protocol numberings are independent.
8. **PQ-17. A profile of a classical build is recognized and left
   alone.** The build compares the vault's magic and format version (10
   bytes), warns the user, and reads, migrates, changes and deletes
   nothing. No reader of the classical formats and no legacy
   cryptographic code is kept in the product for it.
9. **PQ-2. No reviewer is engaged.** The independent review stays
   required before Monolith is described as fit for sensitive
   communication; it does not block the implementation.

## Message 4

The design before this decision had the responder state in message 4
what it held of the initiator's log (its count and head), so that the
initiator sent only the events the responder lacked. Applying PQ-6
showed that this answers a probe. Anyone with the card of an identity X
can run the handshake with transport keys of its own and put X's card
and a forged credential in message 3: the responder cannot reject the
credential before it has X's log, so it would tell the prober whether it
knows X, and at which state, before anything of the prober was verified.
That is the contact state the owner's rule for PQ-6 protects. Message 4
is therefore empty, and the initiator always sends its whole log
(`docs/hybrid/SECURITY.md` section 7.2).

The one case left is a log longer than one connection's 64 events: the
initiator sends its last 64, and a responder that holds nothing before
them cannot verify them. It ends the connection and keeps nothing; it
never dials the endpoint of the unverified card (S8); it learns such a
log only by a fetch its own user causes. A prober can tell from the
timing of the close whether the responder holds the early part of such a
log. This is recorded as a residual risk; it concerns only identities
with 63 rotations or more.

## Consequences

- `docs/hybrid/PROTOCOL.md`, `SECURITY.md`, `IDENTITY_LIFECYCLE.md` and
  `IMPLEMENTATION_PLAN.md` are rewritten on these decisions; ADRs 0015
  and 0016 are revised where they named ML-DSA-87 or left these questions
  open.
- Sizes: a key event is 5462 bytes, a credential 5079, a page at most
  43706, message 3 6872 bytes on every connection, message 4 1600. Each
  connection carries the initiator's log: 5462 bytes an event, up to 64.
- The model in `research/pq-lab` (`src/hybrid.rs`) implements the
  decisions; its tests, the composite test against RFC 10073 and the
  Wycheproof ML-DSA-65 vectors pass.
- New invariants H7 (nothing the responder sends before authentication
  depends on what it holds), H8 (the next keys off the device) and H9 (no
  checkpoint) join H1 to H6.
- Left for Stage 1, to be specified there: how a device whose log is
  behind its kit obtains the missing events (`PROTOCOL.md` section 12).
- Left for the owner before Stage 2: the Noise engine (PQ-10) and the
  minimum Rust version (PQ-11), proposed in ADR 0015.

## Alternatives considered

- **ML-DSA-87 + Ed25519 with a label of Monolith's own** (the design
  before this decision): category 5 for the signature, but an
  unregistered pair without external vectors, and 1958 bytes more an
  event. Not taken.
- **ML-DSA-87 + Ed448** (registered): Ed448 exists in Rust only as
  unaudited pre-releases. Not taken.
- **The responder's head claim in message 4**: saves the bytes of events
  the responder holds, at the cost of the probe above. Not taken.
- **Next keys on the device by default, the kit optional**: a theft of the
  device would then be a theft of the identity for every user who did
  not opt in; the owner asked for the keys to be effectively separated.
- **A fixed bound on the log with a continuation identity**: a bound on
  the life of an identity, which the owner excluded; checkpoints signed by
  someone would bring a trusted party.
