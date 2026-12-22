# Monolith Protocol v1: implementation plan (hybrid design)

Status: Stage 0 closed on 2026-12-05 (`DESIGN_QUESTIONS.md` section
17.4, ADR 0017). Stage 1 accepted on 2026-12-07: the specification of
Monolith Protocol v1 is frozen (ADRs 0018 and 0019,
`DESIGN_QUESTIONS.md` section 17.8), and the owner authorized Stage 2
the same day. On 2026-12-13 the owner moved the removal of `snow` from
Stage 2 to Stage 3 (`DESIGN_QUESTIONS.md` section 17.9). Stage 2 ended
on 2026-12-14 and was audited; the owner authorized Stage 2.1, which
acts on the findings of that audit (`STAGE2_1_HARDENING.md`), the same
day. It ended on 2026-12-17 at abcb157 with a green CI run; its
independent verification stayed partial, which the owner accepted. The
owner authorized Stage 3 on 2026-12-17. It ended locally on 2026-12-18:
the product speaks Protocol v1 alone, and the classical session and
`snow` are gone (`STAGE3_INTEGRATION.md`). The owner authorized its push
the same day: the remote CI (run 50349556066) passed on 9520cef, at the
second attempt, the first having failed only on the intermittent test
M03 of the Phase 9 toolkit. The owner authorized Stage 4 on 2026-12-18.
It ended on 2026-12-19 (`STAGE4_FRONTENDS.md`); the owner authorized its
push the same day, and the remote CI (run 50469042343) passed on e723e49
at the first attempt. Its acceptance waits for the reading of the QR
codes with phones, from a screen and from paper, which is the user's to
do, at sizes the specification does not give and that report proposes
(section 12.3). The owner then authorized Stage 4.1, the recovery of an
identity without its contacts, in two phases: a design with a proposed
amendment of the specification (ADR 0021, proposed, and
`STAGE4_1_RECOVERY.md`), which the owner approves before the
implementation starts. The owner approved the direction of the design in
principle and decided its residual decisions (`DESIGN_QUESTIONS.md`
section 17.11), then approved ADR 0021 and authorized phase B, the
implementation, on the local branch (section 17.12), and then its
completion, which adds the confirmation of new connection keys of a
contact (section 17.13). On 2026-12-21 the owner approved the completion,
three alignments of normative texts with what was built, and the push of
the branch (section 17.14). The independent
review of PQ-2 stays required
before Monolith is called fit for sensitive communication (section 5).
The push ended at da8f9c5, and the remote CI (run 50860424284) passed on
it at the first attempt. The same day the owner accepted Stage 4.1,
ordered Stage 5 in five parts and authorized the first, 5A, alone
(section 5.1; `DESIGN_QUESTIONS.md` section 17.15). On 2026-12-22 the
owner accepted Stage 5A and authorized its push (section 17.16). Stages
5B to 5E and 6 are not authorized. Each stage starts only on the owner's brief, as every
phase of the product has (release convergence rules: finite gates, no
open-ended verification). The plan replaces the migration plan written on
2026-12-05 for a "version 2" beside version 1 (ADR 0016).

## 1. Principle

- Monolith Protocol v1 replaces the classical layer of the product. No
  release, and no branch meant for one, holds both. There is no migration
  of identities, cards, contacts, vaults or sessions, no negotiation, no
  legacy mode and no fallback.
- What does not depend on the primitives is kept and reused: the
  security invariants, the session state machine, the delivery and
  message store, file transfer, persistence and the vault, credential
  handling (F1 to F5), the Tor integration, the desktop client's security
  boundary and design system.
- What the hybrid design makes obsolete is removed, not left disabled:
  the classical card, the Ed25519-only identity, `snow` and its crypto
  resolver, the classical handshake vectors, the RUSTSEC-2026-0626
  exception of `deny.toml` and `.cargo/audit.toml`.

## 2. The classical baseline

The classical baseline is the commit c9071fc, the head of
`tails-adapter`: `beta-preparation` at 4d3fcbf (0.1.0-beta.2 with later
fixes) and twelve commits of Tails work on it. It carries the local
annotated tag `baseline-classical` (PQ-15, authorized by the owner; not
pushed).

It is kept for two purposes and no other:

- **Historical reference.** Its documents and ADRs record the decisions
  that the hybrid design revises and why (ADR 0016). They stay readable
  at the baseline commit; the ADRs stay in the tree with their status.
- **Regression baseline.** Its tests, fuzz corpora, private Tor network
  test and measurements are what the hybrid implementation is compared
  with (section 3).

It is not maintained, not distributed and not a release. A fix found in
it is applied to the implementation only if it concerns code that is
kept.

Its last CI run fails in two jobs: `deny`, because `pin-project-lite`
0.2.17 (through `zbus` and the desktop client) was yanked from the
registry, and `test-windows`, in a test of the cookie path. Both concern
code that is kept, so they are fixed first on the implementation branch,
before anything else changes, so that the regression baseline starts
green. The tag stays on c9071fc as it is.

## 3. Regression against the baseline

"No regression" is shown, not assumed:

1. **Every test of the baseline is classified** in a table kept in the
   repository from Stage 2: *unchanged* (passes as it is), *adapted*
   (same assertion, hybrid keys or fixtures), *replaced* (its subject is
   gone, for example the `snow` resolver or the classical card vectors;
   the hybrid test that takes its place is named), or *removed* (with the
   reason). No test leaves without a row.
2. **The invariants keep their numbers.** S1 to S72 of
   `SECURITY_INVARIANTS.md` keep their numbers and their tests; the ones
   Monolith Protocol v1 extends get new tests besides; the invariants the
   design added, H1 to H9, are S73 to S81 (ADR 0018), and the separation
   of authority keys and rotation keys is S82 (ADR 0019).
3. **The scenarios of the private Tor network test** of the baseline
   (first contact, request and acceptance, messages, transfers, rotation,
   restart) run on the hybrid candidate with the same expected outcomes.
   Where the protocol changes an outcome (the fetch, the initiator's log,
   rotation events), the difference is listed beside the scenario.
4. **Fuzz targets** of every decoder are kept where the decoder is kept
   and replaced where it is (the card, the card text, the credential
   sequence, the handshake messages, the contact store), and added for
   the new ones (the key event, the log page, the recovery kit in both
   forms, the fetch request and answer), with the
   baseline's corpora as seeds where the format allows.
5. **Measurements** are compared with the baseline's: handshake time and
   bytes, the memory of a pending handshake, the cost of a refused
   message 1 (appendix).

## 4. What changes, by crate

A first estimate from the modules of the baseline; Stage 1 makes it
exact.

| Crate | Kept | Replaced or added |
| --- | --- | --- |
| `monolith-identity` | base32, endpoint and onion naming, redaction | the Ed25519 identity key, its fingerprint and the transport key type become authority keys, the composite signature, the key event log, the hybrid transport keys, the identity as inception digest |
| `monolith-protocol` | framing, codec, messages, text rules, session states, duplicate resolution, limits | the card, the credential and the contact rules become the card of the protocol, the credential, the log pages, the fetch and the contact rules with logs, progress and conflict; the EndpointUpdate body, LogRequest and LogPage |
| `monolith-session` | the session object, frame protection, deadlines | `snow` and the resolver become the dedicated engine (ADR 0015, PQ-10, approved 2026-12-07); the fetch on the stream; key confirmation; the initiator's log after message 4 |
| `monolith-core` | the session manager, messages, transfers, strangers, requests, budgets, supervisor | contacts and their persistence: logs, key states, conflict marks; identity creation and the recovery kit (H8); the restore rule (H5) |
| `monolith-storage` | the vault, records, blobs, message and transfer stores | record types for the new seeds and the logs |
| `monolith-tor` | all | nothing |
| front ends (`monolith-runtime`, `-ui-model`, `-ui`, `-desktop`, `-cli`) | everything else | the card text and QR code, the fingerprint, the recovery kit, rotation, conflict, abandonment and restore, the notice for a classical profile |
| workspace | | `rust-version` 1.87 (PQ-11, approved 2026-12-07); `snow` and its advisory exception removed; `DEPENDENCIES.md`, `cargo deny`, `cargo audit` for the new crates |
| documents | | `docs/PROTOCOL.md`, `CRYPTOGRAPHY.md`, `THREAT_MODEL.md`, `SECURITY_INVARIANTS.md` and `RESOURCE_LIMITS.md` rewritten from `docs/hybrid/`, which then leaves the tree |

A profile made by a build of the baseline is never opened as a profile of
Monolith Protocol v1 (PQ-17, decided):

- The hybrid build's vault keeps the magic `MNLTVLT\0` and moves to
  format version 2. On opening a profile, the build reads the first 10
  bytes of the vault and nothing else: magic `MNLTVLT\0` with version 1
  is a profile of a classical build.
- The user is told that the profile was made by an unreleased test build
  of Monolith, that it cannot be opened by this version, and where it is;
  creating a new profile elsewhere is offered.
- Nothing in the profile is read further, changed, migrated or deleted.
  The build contains no reader of the classical formats and no classical
  cryptographic code for it: recognizing the header is a comparison of
  10 bytes.

The product version of the first public beta is 0.2.0-beta.1 (PQ-16), so
that no hybrid build carries a version string of a classical build
(0.1.0-beta.1, 0.1.0-beta.2). The protocol stays v1: the product and
protocol numberings are independent.

## 5. Stages

| Stage | Content | Depends on | Accepted when |
| --- | --- | --- | --- |
| 0 Decisions | close the questions of `DESIGN_QUESTIONS.md` section 17 that block the specification | owner | closed on 2026-12-05: PQ-4, PQ-6, PQ-9, PQ-13, PQ-15, PQ-16 and PQ-17 decided, PQ-14 run, PQ-2 settled without a reviewer (section 17.4, ADR 0017) |
| 1 Specification | on an implementation branch made from `baseline-classical`: the two CI failures of the baseline fixed first (section 2); the documents of `docs/hybrid/` merged into `docs/PROTOCOL.md` and the documents of section 4, complete and normative (every message, every check in order, every limit); the items `PROTOCOL.md` section 12 leaves to this stage; the classical text leaves the tree and stays at the baseline commit; test vectors for the events, the credential, the card, the recovery kit, the log pages, the fetch and the handshake, the handshake ones written by `clatter` | Stage 0 | vectors exist for every structure; the ProVerif model matches the specification (rerun if the handshake changes); the open items of section 12 are specified; the owner accepts the specification |
| 2 Cryptographic layer | the hybrid layer (ADR 0015) built beside the classical code and not wired into the product: `monolith-identity::v1` (composite signature, key event log, recovery kit, transport keys), the structures of `monolith-protocol::v1` (credential, card, log page), `monolith-session::v1` (the dedicated engine, the transport secret keys, the cryptography of the fetch); Rust 1.87; the regression table of section 3 started. The removal of `snow`, the resolver and the advisory exception moved to Stage 3 (`DESIGN_QUESTIONS.md` section 17.9) | Stage 1; the owner's decision on PQ-10 and PQ-11 | the vectors pass; the engine matches recorded `clatter` and `snow` vectors in CI, written by separate tools as the lab's `xcheck` writes them (`xcheck` and `xsnow`), so neither is a dependency of the product; fuzz targets for every new decoder run without findings for the agreed time; no `unsafe`; the lints of the workspace |
| 2.1 Hardening | the findings of the audit of Stage 2 in the layer that Stage 2 built, and one authorized amendment of the specification (ADR 0020); nothing of Stage 3 | Stage 2; the owner's brief of 2026-12-14 | every finding has a documented decision; the counterexamples of the audit are permanent tests; the vectors pass unchanged; no `unsafe`; the classical product still builds and passes its tests (`STAGE2_1_HARDENING.md`) |
| 3 Protocol and core | the switch: the classical session, `snow`, the resolver, the advisory exception and every fallback path removed at once, with no dual-protocol mode or compatibility negotiation (section 17.9 of `DESIGN_QUESTIONS.md`); the fetch, the handshake, key confirmation, the initiator's log after message 4, the contact store with logs, progress and conflicts, F4 under key states, EndpointUpdate and LogRequest, the restore rule; vault records with the new seeds (vault format version 2); resource limits; the profile rule of PQ-17 | Stage 2 | no classical session code, `snow`, resolver, advisory exception or fallback path is left in the tree; every invariant of `SECURITY_INVARIANTS.md` that Monolith Protocol v1 extends or adds (S73 to S82 among them) has its mechanism and its tests; targeted mutation on the new authentication paths; the regression table has a row for every test of the baseline; the duties that Stage 2.1 hands over are met (`STAGE2_1_HARDENING.md` section 11) |
| 4 Front ends | the card text and QR code; the fingerprint; the recovery kit (sheet, confirmation, refusal, rotation, recovery) and its wording; rotation, conflict, abandonment and restore in the desktop client and the CLI; the notice for a profile of a classical build | Stage 3 | the screens of `IDENTITY_LIFECYCLE.md` sections 5.3 and 8; QR codes of the card and the kit read by at least two phones from a screen and from paper at the sizes of the specification |
| 4.1 Autonomous recovery | the end of a recovery from a backup and the newest kit with no contact reached, offline included; each contact the identity held checked before it is shown the new state; a head shown only by a contact of the backup that admits the backup's credential, or by pages; the change of transport keys after a recovery switched at once; a confirmation before the first operation that makes the new state public while contacts wait, and the user's end of the wait; the state of the backup and of the kit for the user, a request for a backup after every change of keys, and a check of the recovery material with no lasting effect; vault payload version 4. Phase A designed it and amended `PROTOCOL.md` section 19.3 and S77 (ADR 0021, accepted, `STAGE4_1_RECOVERY.md`); phase B implements it (`STAGE4_1_IMPLEMENTATION.md`), and its completion adds the confirmation of new connection keys of a contact (`PROTOCOL.md` section 11.4, rule 5) through the runtime and both front ends | Stage 4; the owner's briefs of 2026-12-19, 2026-12-20 and 2026-12-21 (`DESIGN_QUESTIONS.md` sections 17.10 to 17.14) | the acceptance criteria of `STAGE4_1_RECOVERY.md` section 15; the vectors and wire formats unchanged |
| 5 Verification | the regression of section 3; the private Tor network test extended (first contact, reconnection, a log of more than 8 events, rotation, conflict, restore, recovery with the kit); the intermittent failure of the property test `transfers_between_two_runtimes_follow_the_model` (`crates/monolith-core/tests/transfer_model.rs`), open since Stage 4.1 (`STAGE4_1_IMPLEMENTATION.md`, its saved case and runs kept in the review archive of that stage): its cause found and fixed, or shown to lie in the test, with no retry, longer timeout, disabled case or repetition standing in for that | Stage 4 | the full test, fuzz and Tor network gates pass on the candidate; the regression table is complete; the cause of the intermittent failure of the transfer model is documented and its saved case passes for that reason, before the first public beta |
| 6 First public beta | the first public beta of Monolith, 0.2.0-beta.1, on Monolith Protocol v1; `RELEASE.md` and `BETA_TESTING.md` revised for it | Stage 5 | the release checklist of `RELEASE.md` |

### 5.1 The parts of Stage 5

The owner ordered the activities of Stage 5 in five parts (2026-12-21).
The parts order the work of row 5 above; they add nothing to its
acceptance criteria and replace none of them, which all hold at the end
of 5E. Each part starts only on the owner's authorization.

| Part | Work | State |
| --- | --- | --- |
| 5A Stability and reliability of transfers | the cause of the intermittent failure of `transfers_between_two_runtimes_follow_the_model`, its fix and its regression test; the functional checks of transfers | authorized 2026-12-21; code at 8f2b001; accepted by the owner on 2026-12-22, push and remote CI authorized (`STAGE5A_TRANSFER_RELIABILITY.md`; `DESIGN_QUESTIONS.md` section 17.16) |
| 5B Integration on the private Tor network | the private Tor network test extended as row 5 says | not authorized |
| 5C Full regressions and fuzzing campaigns | the regression of section 3, the full test and fuzz gates; first, the 15 older faults of the mutation lists whose text no longer occurs in the code are ported, before the full campaign (`DESIGN_QUESTIONS.md` section 17.16) | not authorized |
| 5D Performance, memory, traffic and sizes | the measurements left for an idle machine (`REGRESSION.md` section 3), among them the memory of the read ahead of 5A, theoretical and measured | not authorized |
| 5E Final check of the beta candidate | the gates of row 5 on the candidate | not authorized |

The command line on Windows (the reading of secrets) is an activity of
its own, in none of the parts; it ends before the final check of the
beta candidate.

The independent review (PQ-2) is not a stage and gates none: no reviewer
has been engaged. It stays required before Monolith is described as fit
for sensitive communication; until it is done and its findings are closed
or accepted in writing, no release, document or message of the project
says so, the beta included. Its scope is `THREAT_MODEL.md` section 12.2. The
earlier the reviewer reads, the cheaper the findings: the specification
of Stage 1 is the first thing to hand over.

## 6. Risks of the plan

- A review that starts late can change the specification after Stage 2
  has built it; the specification is handed to a reviewer as soon as one
  is engaged.
- Work that lands on the classical line after the tag is carried over by
  hand, and only where it concerns code that is kept.
- `clatter` is the reference for the handshake vectors; if it changes its
  token semantics, the vectors are kept as recorded and the difference is
  examined, not followed.
- The recovery kit touches user experience in ways the lab cannot show:
  whether users keep the sheet, confirm it, destroy the used one. Stage 4
  tests the wording with people who are not experts; the protocol does
  not change for it.
- An identity with more than 64 events reaches a new contact only when
  that contact imports its card (`PROTOCOL.md` section 4.7). At one
  rotation a year that is decades away; it is recorded, not designed
  around.

## Appendix: measurements this plan relies on

All in `research/pq-lab/results/` (files recorded before 2026-12-05 use
the names of their time: `results/README.md`). Windows 11 on an AMD
processor reported as family 25 model 68; CPU times vary by up to two
between runs on this shared machine, and ProVerif ran in WSL during the
run of `bench-hybrid-windows.md`.

Sizes (`bench-hybrid-windows.md`, the design after ADR 0019):

| Item | Bytes |
| --- | ---: |
| card (with capability) | 145 (161); QR version 9 (10) at M |
| recovery kit | 109 in its QR code (version 7 at M); 58 characters typed |
| key event | 7446 |
| credential | 5079 |
| log page, 1 event / 8 events | 7456 / 59578 |
| connection, initiator's log of 1 event | 3184 + 3184 + 6872 + 1600 + 7472 = 22312 |
| connection, initiator's log of 8 events | 3184 + 3184 + 6872 + 1600 + 59594 = 74434 |
| the most one connection carries in pages (64 events) | 476624 |
| fetch answer, page of 8 events and credential | 64689, and 4 bytes of length |

The lab sends each page as one frame of its length plus a tag, without
the padding of `PROTOCOL.md` section 5. Padded, a frame of a page of 1
event is 8208 bytes and one of 8 events 60432, so the two connections
above are 23048 and 75272 bytes, and 64 events at most 483456 bytes of
frames (`RESOURCE_LIMITS.md` section 11.1).

CPU (median; the run before ADR 0019, which adds no operation and 1984
signed bytes an event: `bench-hybrid-windows.md`):

| Operation | Time |
| --- | ---: |
| composite sign / verify | 0.44 / 0.18 ms |
| reconnection: handshake, the initiator's log of 1 event and its credential verified | about 2 ms |
| first contact: fetch answer opened and verified, handshake, the initiator's log and credential verified | about 2 ms |
| verify a page of 8 events, from nothing / already held | 2.8 / 2.8 ms |
| follow a log for one connection (64 events taken, 57 verified) | about 20 ms |
| responder: refuse a random message 1 | 0.11 ms |
| responder: refuse an invalid fetch request | 0.003 ms |

Memory: a responder state waiting for message 3 holds at most 15.3 KiB;
following a log for one connection peaks at about 534 KiB.

Across the private Tor network the design was measured before ADR 0017
(`tor-chutney-v2.csv`, 20 handshakes each, median; the same run gave the
classical baseline's XK 57 ms), and not again since:

| Flow (design before ADR 0017) | Bytes | Handshake | First reply |
| --- | ---: | ---: | ---: |
| first contact: fetch, then hybrid XK with the bundle | 37334 | 306 ms | 330 ms |
| reconnection: hybrid XK, keys cached, compact card | 9761 | 112 ms | 127 ms |
| first contact: hybrid XXpsk0 with both bundles, no fetch | 38902 | 304 ms | 342 ms |

What changed since: a reconnection carries 22312 bytes instead of 9761,
because message 3 always carries the credential and the initiator's log
follows on every connection (PQ-6); a first contact with logs of one event
carries about 35 KB instead of 37 KB (a fetch answer of 12571 bytes and a
connection of 22312, derived, not measured on that network). In that run
the round trip was about 50 ms and the bytes cost a few milliseconds per
kilobyte; an earlier run of the same network showed no cost for up to 15
KB (`docs/POST_QUANTUM_RESEARCH.md` section 9.3). On the public network an
onion service round trip had a median of about 430 ms in November 2026
(OnionPerf, Reported): a reconnection then costs about one round trip more
than the classical baseline, and a first contact two more. Stage 5
measures the design as built across the private network.
