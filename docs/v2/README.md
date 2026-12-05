# Monolith version 2 (candidate)

A design for a protocol whose confidentiality and authenticity hold if
either the classical or the post-quantum family of primitives holds.
Branch `design/protocol-v2`, 2026-12-05. Nothing here is implemented in
the product or adopted; version 1 (`docs/PROTOCOL.md`) is unchanged.

| Document | What it gives |
| --- | --- |
| `PROTOCOL.md` | the normative proposal: suite, keys, key event log, credential, card, bundle, fetch, handshake, limits |
| `SECURITY.md` | the properties under each compromise, the version 1 invariants and their counterparts, formal verification, residual risks and the scope of an independent review |
| `IDENTITY_LIFECYCLE.md` | rotation, revocation, recovery and backups, with their limits |
| `../adr/0015-protocol-v2-cryptography.md` | the libraries and the minimum Rust version |
| `MIGRATION_PLAN.md` | the phases from here to a release, and the measurements they rely on |
| `../DESIGN_QUESTIONS.md` section 17 | the decisions: taken, oriented, open |
| `../POST_QUANTUM_RESEARCH.md` | the research this design starts from |
| `../../research/pq-lab/` | the model, the tests and the measurements |

Labels used throughout: Fact, Measured, Argued, Design, Open
(`SECURITY.md`). No test, measurement or partial model here is a proof
of security.
