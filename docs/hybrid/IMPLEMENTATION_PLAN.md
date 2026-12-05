# Monolith Protocol v1: implementation plan (hybrid design)

Status: proposal, 2026-12-05. No stage of it is started. Each stage
starts only on the owner's brief, as every phase of the product has
(release convergence rules: finite gates, no open-ended verification).
It replaces the migration plan written earlier the same day for a
"version 2" beside version 1 (ADR 0016).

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

The classical baseline is the product as it stands at the beta
candidate: the crates and documents of the branch `beta-preparation`
(head 4d3fcbf on 2026-12-05, version 0.1.0-beta.2 with later fixes).
Which commit exactly is open (PQ-15): 4d3fcbf, or `tails-adapter`
(c9071fc, twelve commits of Tails work on 4d3fcbf) if that work joins the
line first.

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

Proposed: the baseline commit gets a tag (for example
`classical-baseline`), so that it stays fixed whatever happens to the
branches. A tag needs the owner's authorization.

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
   the design extends (`SECURITY.md` section 9) get new tests besides; H1
   to H6 become new S numbers.
3. **The scenarios of the private Tor network test** of the baseline
   (first contact, request and acceptance, messages, transfers, rotation,
   restart) run on the hybrid candidate with the same expected outcomes.
   Where the protocol changes an outcome (the fetch, the bundle, rotation
   events), the difference is listed beside the scenario.
4. **Fuzz targets** of every decoder are kept where the decoder is kept
   and replaced where it is (the card, the card text, the credential
   sequence, the handshake messages, the contact store), with the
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
| `monolith-protocol` | framing, codec, messages, text rules, session states, duplicate resolution, limits | the card, the credential and the contact rules become the card of the protocol, the credential, the bundle, the fetch and the contact rules with logs and conflict; the EndpointUpdate body |
| `monolith-session` | the session object, frame protection, deadlines | `snow` and the resolver become the dedicated engine (ADR 0015); the fetch on the stream; key confirmation |
| `monolith-core` | the session manager, messages, transfers, strangers, requests, budgets, supervisor | contacts and their persistence: logs, key states, conflict marks; identity creation; the restore rule (H5) |
| `monolith-storage` | the vault, records, blobs, message and transfer stores | record types for the new seeds and the logs |
| `monolith-tor` | all | nothing |
| front ends (`monolith-runtime`, `-ui-model`, `-ui`, `-desktop`, `-cli`) | everything else | the card text and QR code, the fingerprint, rotation, conflict, abandonment and restore |
| workspace | | `rust-version` 1.87; `snow` and its advisory exception removed; `DEPENDENCIES.md`, `cargo deny`, `cargo audit` for the new crates |
| documents | | `docs/PROTOCOL.md`, `CRYPTOGRAPHY.md`, `THREAT_MODEL.md`, `SECURITY_INVARIANTS.md` and `RESOURCE_LIMITS.md` rewritten from `docs/hybrid/`, which then leaves the tree |

A profile made by a build of the baseline is never opened as a profile of
Monolith Protocol v1. How it is told apart and what the user sees is open
(PQ-17).

## 5. Stages

| Stage | Content | Depends on | Accepted when |
| --- | --- | --- | --- |
| 0 Decisions | close the questions of `DESIGN_QUESTIONS.md` section 17 that block the specification: PQ-4 pair, PQ-6 first contact and message 3, PQ-9 recovery kit, PQ-13 log bound, PQ-15 baseline, PQ-16 product version, PQ-17 profiles of the baseline; name an external reviewer (PQ-2); ProVerif (PQ-14) | owner | every blocking question has a recorded decision; a reviewer has the documents of `docs/hybrid/` |
| 1 Specification | on an implementation branch made from the baseline: the documents of `docs/hybrid/` merged into `docs/PROTOCOL.md` and the documents of section 4, complete and normative (every message, every check in order, every limit); the classical text leaves the tree and stays at the baseline commit; test vectors for the events, the credential, the card, the bundle, the fetch and the handshake, the handshake ones written by `clatter`; the ProVerif model run and its results recorded | Stage 0; ProVerif installed | the reviewer has read the specification; vectors exist for every structure; the model gives the expected results or its failures are understood and the design changed |
| 2 Cryptographic layer | `monolith-identity` and `monolith-session` rebuilt on the hybrid layer (ADR 0015); `snow`, the resolver and the advisory exception removed; Rust 1.87; the regression table of section 3 started | Stage 1 | the vectors pass; the engine matches recorded `clatter` and `snow` vectors in CI, written by a separate tool as the lab's `xcheck` writes them, so neither is a dependency of the product; fuzz targets for every new decoder run without findings for the agreed time; no `unsafe`; the lints of the workspace |
| 3 Protocol and core | the fetch, the handshake, key confirmation, the contact store with logs and conflicts, F4 under key states, EndpointUpdate with events, the restore rule; vault records with the new seeds; resource limits; the profile rule of PQ-17 | Stage 2 | every invariant of `SECURITY.md` section 9 has its mechanism and its tests; H1 to H6 likewise; targeted mutation on the new authentication paths; the regression table has a row for every test of the baseline |
| 4 Front ends | the card text and QR code; the fingerprint; rotation, conflict, abandonment and the optional recovery kit in the desktop client and the CLI | Stage 3 | the screens of `IDENTITY_LIFECYCLE.md` section 8; QR codes read by at least two phones from a screen at the sizes of the specification |
| 5 Verification | the regression of section 3; the private Tor network test extended (first contact, reconnection, rotation, conflict, restore); the external review; its findings fixed | Stage 4, reviewer | the review's findings are closed or accepted in writing; the full test, fuzz and Tor network gates pass on the candidate; the regression table is complete |
| 6 First public beta | the first public beta of Monolith, on Monolith Protocol v1; `RELEASE.md` and `BETA_TESTING.md` revised for it; the product version of PQ-16 | Stage 5 | the release checklist of `RELEASE.md` |

Not before Stage 5: describing Monolith as fit for sensitive
communication (PQ-2).

## 6. Risks of the plan

- The external review is on the critical path and its findings can change
  the specification after Stage 2 has built it; Stage 1 asks for the
  review of the specification first for that reason.
- Work that lands on the baseline's line after the implementation branch
  starts (as `tails-adapter` did) has to be carried over by hand; the
  sooner the baseline is fixed (PQ-15), the less of it.
- `clatter` is the reference for the handshake vectors; if it changes its
  token semantics, the vectors are kept as recorded and the difference is
  examined, not followed.
- The log bound and the recovery kit touch user experience in ways the lab
  cannot show; Stage 4 may reopen them.

## Appendix: measurements this plan relies on

All in `research/pq-lab/results/` (files recorded before 2026-12-05 use
the names of their time: `results/README.md`). Windows 11 on an AMD
processor reported as family 25 model 68 (CPU times vary by up to two
between runs on this shared machine), and a private Tor network (Chutney,
tor 0.4.9.13, all relays on one machine; its round trips and throughput
are not the public network's).

Sizes (`bench-v2-windows.md`):

| Item | Bytes |
| --- | ---: |
| card (with capability) | 145 (161); QR version 9 (10) at M |
| key event | 7420 |
| credential | 6397 |
| bundle, 1 event / 16 events | 13819 / 125119 |
| handshake, compact card in message 3 | 3184 + 3184 + 1793 + 1600 = 9761 |
| handshake, bundle in message 3 | 3184 + 3184 + 15467 + 1600 = 23435 |

CPU (median, both sides where it says so):

| Operation | Time |
| --- | ---: |
| reconnection, whole handshake, both sides | about 2 ms |
| first contact: fetch answer verified, handshake with the initiator's bundle verified | about 4.5 ms |
| verify a bundle of 16 events | about 11 ms |
| responder: refuse a random message 1 | 0.25 ms |
| responder: refuse an invalid fetch request | 0.004 ms |

Memory: a responder state waiting for message 3 holds at most 15 KiB.

Across the private Tor network (`tor-chutney-v2.csv`, 20 handshakes each,
median; the same run gave the classical baseline's XK 57 ms):

| Flow | Bytes | Handshake | First reply |
| --- | ---: | ---: | ---: |
| first contact: fetch, then hybrid XK with the bundle | 37334 | 306 ms | 330 ms |
| reconnection: hybrid XK, keys cached, compact card | 9761 | 112 ms | 127 ms |
| first contact: hybrid XXpsk0 with both bundles, no fetch | 38902 | 304 ms | 342 ms |

In this run the round trip was about 50 ms and the bytes cost a few
milliseconds per kilobyte, which hid the round trip that XXpsk0 saves; an
earlier run of the same network showed no cost for up to 15 KB
(`docs/POST_QUANTUM_RESEARCH.md` section 9.3). On the public network an
onion service round trip had a median of about 430 ms in November 2026
(OnionPerf, Reported): the reconnection then costs about one round trip
more than the classical baseline, and the first contact two more, plus
the transfer of about 37 KB.
