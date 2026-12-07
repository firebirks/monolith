# ADR 0016: Monolith Protocol v1 is the hybrid protocol

Status: decided by the owner, 2026-12-05. Stage 0 of the implementation
plan closed the same day (ADR 0017); the implementation has not started
(`docs/hybrid/IMPLEMENTATION_PLAN.md`), and until it lands the product
crates implement the classical baseline.
Date: 2026-12-05.

## Context

Monolith has never been released publicly. Its protocol was designed in
Phases 0 to 4 on X25519, Ed25519 and Noise XK (ADRs 0001 and 0002,
`docs/PROTOCOL.md`), and a beta candidate was built on it (branch
`beta-preparation`, 0.1.0-beta.2).

On 2026-12-02 and 2026-12-03 statements of NSA and NCSC left open whether
256-bit elliptic curves are weaker than assumed
(`docs/POST_QUANTUM_RESEARCH.md` section 1). They prove nothing against
Curve25519. They are the reason for a precautionary revision of the
threat model: a design whose confidentiality and authentication both
rest on one family of primitives has no margin if that family turns out
weaker than assumed.

The research of 2026-12-04 and 2026-12-05 and the design that followed
(`docs/hybrid/`) produced a fully hybrid protocol: X25519 + ML-KEM-1024
in a hybrid XK handshake, composite signatures, a key event log with
pre-rotation (PQ-1, decided by the owner). The composite was ML-DSA-87 +
Ed25519 when this decision was taken, and became ML-DSA-65 + Ed25519 with
ADR 0017. It was first
written as a "version 2" beside version 1, with a migration plan, as if
version 1 had been released.

## Decision

1. The hybrid protocol is **Monolith Protocol v1**, the protocol of the
   first public release. Monolith is not getting a second generation; its
   first version is redefined before release.
2. The first public release adopts it. There is no obligation of
   compatibility with the earlier design: no migration of identities,
   cards or sessions, no version negotiation, no legacy mode and no
   fallback to the classical protocol.
3. The earlier design is **the classical baseline**. Its beta candidate is
   kept as a historical reference and as the regression baseline, not as
   an alternative version to distribute.
4. The hybrid design replaces the earlier one in the implementation; the
   two do not stand side by side in the final code.
5. The public card format carries the numbering: version byte 1, text
   prefix `MONOLITH1:`.
6. The work done on the classical baseline stays: the security
   invariants, the session state machine, persistence, credential
   handling and the Tor integration are carried over.
7. The working branches stay separate until the owner decides otherwise;
   nothing is pushed, merged or tagged without authorization.

## What this decision revises

Earlier decisions are not deleted: their records stay, with their status
updated where they are superseded.

| Earlier decision | Where | Now | Why |
| --- | --- | --- | --- |
| A Monolith identity is an Ed25519 key; contacts pin the key; the fingerprint is a hash of the key | ADR 0001 decisions 1, 3, 6 | the identity is the digest of the inception event of a key event log; contacts pin the identity; the keys behind it change only by pre-rotation; the fingerprint is the identity, in the same display forms | an identity on one signature family cannot survive that family's weakening, and cannot be rotated or revoked |
| The identity key signs contact cards and nothing else | ADR 0001 decision 2 | composite authority keys (ML-DSA-65 + Ed25519 since ADR 0017) sign key events and credentials; the card is unsigned and committed to by the credential | authentication must hold if either family holds |
| An endpoint set with a count, at most one endpoint | ADR 0001 decision 4 | one typed endpoint in the credential; more endpoints or another address version need a new type or layout | the count was never above one; a type is what a new address version needs |
| Noise XK through `snow`, with a crypto resolver of Monolith's own | ADR 0002 | `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256` through a dedicated engine (ADR 0015, proposed) | `snow` has no ML-KEM; confidentiality and authentication must hold if either key exchange family holds |
| Post-quantum security not required | ADR 0002 ("Not required"), `CRYPTOGRAPHY.md` section 5.5, `THREAT_MODEL.md` (limits) | required of Monolith's own confidentiality and authentication; post-quantum anonymity is still not claimed, as it is Tor's | the revision of the threat model above |
| "A hybrid handshake is a possible later protocol version; it is not part of version 1" | `CRYPTOGRAPHY.md` section 5.5 | the hybrid handshake is version 1 | this decision |
| No key revocation; no recovery from a stolen identity key | `CRYPTOGRAPHY.md` section 5.5, `THREAT_MODEL.md` | pre-rotation, abandonment and duplicity detection, with stated limits (`docs/hybrid/IDENTITY_LIFECYCLE.md`) | a hybrid identity needs a way to move to fresh keys (PQ-9) |
| The card of section 11: signed, 171 or 187 bytes, `MONOLITH1:` | `docs/PROTOCOL.md` section 11 | a 145 or 161 byte card of commitments with check bytes, same version byte and prefix; the classical card is refused by its length | the card must stay a QR code while the keys behind it are hybrid (PQ-5) |
| A "version 2" beside version 1; version 1 maintained until retired; a migration plan | `DESIGN_QUESTIONS.md` PQ-8 and `docs/v2/` (2026-12-05, earlier the same day) | one version; the migration plan became an implementation plan by replacement | the earlier design was never released |
| `snow` kept for version 1; Rust 1.85.1 kept for version 1 | ADR 0015 decision 5, earlier text | `snow` leaves the product; the workspace moves to Rust 1.87 with the hybrid layer | no classical version remains to keep them for |
| The RUSTSEC-2026-0626 exception for `snow` | `deny.toml`, `.cargo/audit.toml` (4d3fcbf) | removed with `snow` at Stage 2 | its subject leaves |
| The beta candidate as the release to hand out | `beta-preparation`, `RELEASE.md` | not distributed; the first public beta is built on Monolith Protocol v1 | this decision |

## What stays

Everything that does not depend on the primitives: the invariants S1 to
S72 with their numbers (`docs/hybrid/SECURITY.md` section 9 says which
are extended), the wire format of ADR 0003 except the bodies that carry
cards, the Tor backend of ADR 0004, the vault of ADR 0005, ADRs 0007 to
0014, the credential rules F1 to F5 of ADR 0002, the session state
machine, the resource limits other than the new ones.

## Names and traceability

- The commits acc1407, 860f605, 197628f and f3d1ffc made the hybrid
  design under the name "version 2", in `docs/v2/` and
  `docs/adr/0015-protocol-v2-cryptography.md`. They were renamed by this
  decision to `docs/hybrid/` and `docs/adr/0015-hybrid-cryptography.md`,
  and the migration plan to `docs/hybrid/IMPLEMENTATION_PLAN.md`.
- The research of `docs/POST_QUANTUM_RESEARCH.md` (branch
  `research/post-quantum`, unchanged) uses "version 1" for the classical
  baseline and "version 2" for a hybrid successor; it is kept as written.
- The labels of the protocol were renamed from `MONOLITH-V2-*` to
  `MONOLITH-V1-*`, the prologue from `MONOLITH-SESSION-V2` to
  `MONOLITH-V1-SESSION`, the card from version 2 and `MONOLITH2:` to
  version 1 and `MONOLITH1:`. Lengths are unchanged, so every recorded
  size holds. The labels of the classical baseline have the form
  `MONOLITH-<NAME>-V1`, so none collides (`research/pq-lab`,
  `tests/hybrid.rs`).
- Results recorded under the earlier names are kept as recorded
  (`research/pq-lab/results/README.md`).
- In `DESIGN_QUESTIONS.md` section 17, 17.1 keeps the words of the
  research; 17.2 uses the new names; 17.3 records this decision.

## Consequences

- The documents of the classical baseline (`docs/PROTOCOL.md`,
  `CRYPTOGRAPHY.md`, `THREAT_MODEL.md`) carry a note that points here. At
  Stage 1 of the implementation plan they are rewritten from
  `docs/hybrid/`, and the classical text stays at the baseline commit.
- ADRs 0001 and 0002 are superseded in the parts the table names; their
  status says so.
- A card, a vault or a session of a classical build is never accepted by
  a build of Monolith Protocol v1. A profile left by a classical build is
  recognized by the header of its vault, and the user is warned; nothing
  in it is read further, migrated, changed or deleted (PQ-17, decided,
  ADR 0017).
- The product version of the first public beta is 0.2.0-beta.1, a string
  no classical build used; the protocol stays v1 (PQ-16, decided, ADR
  0017).
- The baseline is c9071fc, with the local tag `baseline-classical`
  (PQ-15, decided, ADR 0017).
- Building the first public beta takes the stages of the implementation
  plan. The independent review (PQ-2) gates none of them; it is required
  before Monolith is described as fit for sensitive communication (ADR
  0017).

## Alternatives considered

- **The classical design as version 1 and the hybrid as version 2**, the
  framing of the design until this decision: it would carry negotiation,
  two card formats, a migration and two code paths for a version 1 that
  no one uses. Rejected by the owner.
- **Release the classical beta with its limits declared** (PQ-1, path A):
  rejected by the owner on 2026-12-05.
- **Hybrid confidentiality only**, an XKhfs-style key exchange (PQ-1,
  path B): protects recorded traffic, not authentication; rejected by the
  owner on 2026-12-05.
