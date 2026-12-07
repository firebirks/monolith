# Monolith Protocol v1: the hybrid design

The protocol of Monolith's first public release. Its confidentiality and
authenticity hold if either the classical or the post-quantum family of
primitives holds. Branch `design/hybrid-protocol`, 2026-12-05; Stage 0
of the implementation plan is closed (ADR 0017). Nothing here is
implemented yet; the product crates still implement the classical
baseline, whose commit is tagged `baseline-classical`.

## Names

- **Monolith Protocol v1**: the hybrid protocol of these documents. Its
  card carries version 1 and the text prefix `MONOLITH1:`.
- **The classical baseline**: the earlier design with X25519, Ed25519 and
  Noise XK (`docs/PROTOCOL.md`, ADRs 0001 and 0002), implemented by the
  product crates up to the beta candidate. It was never released. It is
  kept as a historical reference and as the regression baseline, not as a
  version to distribute.
- **"Version 2"**: the working name of the hybrid design until
  2026-12-05, in the commits that made it and in results recorded then.
  Monolith is not having a second generation: the first version was
  revised before its release. ADR 0016 records the decision and what it
  revises.

## Documents

| Document | What it gives |
| --- | --- |
| `PROTOCOL.md` | the specification: suite, keys, key event log, credential, card, log pages, fetch, handshake, limits |
| `SECURITY.md` | the properties under each compromise, the invariants of the classical baseline in the hybrid design, formal verification, residual risks and the scope of an independent review |
| `../IDENTITY_LIFECYCLE.md` | rotation, revocation, the recovery kit, recovery and backups, with their limits |
| `../IMPLEMENTATION_PLAN.md` | the stages from here to the first public beta, the regression against the classical baseline, and the measurements they rely on |
| `../adr/0016-hybrid-protocol-v1.md` | the decision that the hybrid protocol is Monolith Protocol v1, and the earlier decisions it revises |
| `../adr/0017-protocol-v1-stage-0-decisions.md` | the decisions that closed Stage 0: the composite pair, message 3 and 4, the recovery kit, the unbounded log, ProVerif, the baseline, the product version, the profiles of classical builds, the review |
| `../adr/0015-hybrid-cryptography.md` | the libraries and the minimum Rust version |
| `../DESIGN_QUESTIONS.md` section 17 | the decisions: taken, oriented, open |
| `../POST_QUANTUM_RESEARCH.md` | the research this design starts from |
| `../../research/pq-lab/` | the model, the tests and the measurements |

Labels used throughout: Fact, Measured, Argued, Design, Open
(`SECURITY.md`). No test, measurement or partial model here is a proof
of security.
