# Version 2 (candidate): migration plan

Status: proposal, 2026-12-05. No step of it is started. Each phase starts
only on the owner's brief, as every phase of the product has (release
convergence rules: finite gates, no open-ended verification).

## What does not migrate

- Version 1 stays as it is on `main`, `beta-preparation` and the beta
  candidate. Whether the version 1 beta is handed out is a separate
  decision (PQ-1 settles the protocol, not the beta).
- No version 1 identity, card, contact or vault is converted. Version 2 is
  a new install with new identities (PQ-8). A user who has version 1
  contacts re-adds them with version 2 cards.

## Phases

| Phase | Content | Depends on | Accepted when |
| --- | --- | --- | --- |
| V2-0 Decisions | close the open questions of `DESIGN_QUESTIONS.md` section 17 that block the specification (PQ-4 pair, PQ-6 first contact and message 3, PQ-9 recovery kit, the log bound); name an external reviewer | owner | every blocking question has a recorded decision; a reviewer has the documents of `docs/v2/` |
| V2-1 Specification | `docs/v2/PROTOCOL.md` made complete and normative: every message, every check in order, every limit; test vectors for the events, the credential, the card, the bundle, the fetch and the handshake, the handshake ones written by `clatter`; the ProVerif model run and its results recorded | V2-0; ProVerif installed | the reviewer has read the specification; vectors exist for every structure; the model gives the expected results or its failures are understood and the design changed |
| V2-2 Cryptographic layer | a version 2 session crate (the engine of ADR 0015) and identity code (composite, log, credential, card, bundle) beside the version 1 crates; Rust 1.87 for them; `cargo deny`, `cargo audit`, `DEPENDENCIES.md` | V2-1 | the vectors pass; the engine matches `clatter` and `snow` vectors in CI; fuzz targets for every decoder (card, event, credential, bundle, fetch answer, handshake messages) run without findings for the agreed time; no `unsafe`; the lints of the workspace |
| V2-3 Protocol and core | the fetch, the handshake, key confirmation, the contact store with logs and conflicts, F4 under key states, EndpointUpdate with events, the restore rule; vault records with the new seeds; resource limits | V2-2 | every invariant of `SECURITY.md` section 9 has its mechanism and its tests, as `SECURITY_INVARIANTS.md` lists them for version 1; the new invariants V2-1 to V2-6 likewise; targeted mutation on the new authentication paths |
| V2-4 Front ends | the version 2 card, text and QR; the fingerprint; rotation, conflict, abandonment and the optional recovery kit in the desktop client and the CLI | V2-3 | the screens of `IDENTITY_LIFECYCLE.md` section 8; QR codes read by at least two phones from a screen at the sizes of the specification |
| V2-5 Verification | the private Tor network test extended to version 2 (first contact, reconnection, rotation, conflict, restore); the external review; its findings fixed | V2-4, reviewer | the review's findings are closed or accepted in writing; the full test, fuzz and Tor network gates pass on the candidate |
| V2-6 Release | a version 2 beta; version 1 maintained until it is retired | V2-5 | the release checklist of `RELEASE.md`, with version 2's documents |

Not before V2-5: describing version 2 as fit for sensitive communication
(PQ-2).

## Risks of the plan

- The external review is on the critical path and its findings can change
  the specification after V2-2 has built it; V2-1 asks for the review of
  the specification first for that reason.
- `clatter` is the reference for the handshake vectors; if it changes its
  token semantics, the vectors are kept as recorded and the difference is
  examined, not followed.
- The log bound and the recovery kit touch user experience in ways the lab
  cannot show; V2-4 may reopen them.

## Appendix: measurements this plan relies on

All in `research/pq-lab/results/`, Windows 11 on an AMD processor
reported as family 25 model 68 (CPU times vary by up to two between runs
on this shared machine), and a private Tor network (Chutney, tor 0.4.9.13,
all relays on one machine; its round trips and throughput are not the
public network's).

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
median; the same run gave version 1's XK 57 ms):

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
more than version 1, and the first contact two more, plus the transfer of
about 37 KB.
