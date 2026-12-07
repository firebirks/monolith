# ADR 0015: Cryptographic libraries and minimum Rust version of Monolith Protocol v1

Status: accepted, for Monolith Protocol v1 (`docs/PROTOCOL.md`, ADR
0018). The owner approved decisions 1 (PQ-10) and 4 (PQ-11) on
2026-12-07, with the review of Stage 1: a Noise engine for the one
hybrid XK pattern, and Rust 1.87 with dependencies that carry the fixes
of RUSTSEC-2026-0385 (decision 2). Decision 3 follows PQ-4, decided
(ADR 0017).
Date: 2026-12-05. Revised the same day by ADR 0016: written for a
"version 2" beside version 1, it now concerns the hybrid protocol that
replaces the classical baseline. Decisions 4 and 5 changed with it; the
earlier text is in the history of this file (commit f3d1ffc). Revised
again by ADR 0017: ML-DSA-65 instead of ML-DSA-87, and the composite pair
is registered.

## Context

Monolith Protocol v1 needs ML-KEM-1024, ML-DSA-65, the composite
signature `id-MLDSA65-Ed25519-SHA512` of RFC 10073, and the hybrid XK Noise
pattern with the KEM tokens of PQNoise (`docs/hybrid/PROTOCOL.md`),
beside the X25519, Ed25519 and ChaCha20-Poly1305 the classical baseline
already uses.

What was verified on 2026-12-05 (sources in the research notes; crates.io,
RustSec advisory-db, Debian ftp-master and Launchpad were read directly):

- **No Rust implementation of ML-KEM, ML-DSA or a post-quantum Noise has
  an independent audit.** RustCrypto `ml-kem` and `ml-dsa` say so in their
  READMEs; `clatter` says it has received no formal audit; `libcrux`
  claims formal verification of parts with hax/F*, publishes no
  rust-version, and `libcrux-ml-dsa` had five advisories in 2026, two of
  which let out-of-spec or crafted invalid signatures verify
  (RUSTSEC-2026-0077, RUSTSEC-2026-0125).
- **`snow`** (the Noise library of the classical baseline, one Trail of
  Bits audit in 2024 of an older version) knows only `Kyber1024` for its
  HFS tokens and has no static-KEM tokens. Every release that fixes
  RUSTSEC-2026-0626 and the two low-severity issues of 0.10.3 needs Rust
  1.87, except 0.9.7, which fixes RUSTSEC-2026-0626 only.
- **`clatter`** 2.3.0 (one maintainer, MSRV 1.81) implements exactly the
  hybrid XK of the specification, with ML-KEM names. It depends on
  `ml-kem` 0.2.x, which pins the pre-release `kem =0.3.0-pre.0` and
  therefore cannot share a dependency graph with `ml-kem` 0.3 (Measured:
  the lab could not build both; `research/pq-lab/xcheck` builds `clatter`
  alone). Its 3.0, on `ml-kem` 0.3.2 and `x25519-dalek` 3.0, is on its
  main branch and unpublished.
- **RustCrypto `ml-kem` 0.3.3 and `ml-dsa` 0.1.1** are the newest releases
  that build with Rust 1.85.1 (Measured). They predate the constant-time
  hardening of `ctutils` 0.4.4 and later (RUSTSEC-2026-0385: mask
  functions and `u128` comparisons that could compile to branches), which
  `ml-kem` 0.3.4 and `ml-dsa` 0.1.2 take, and which needs Rust 1.87
  because `ctutils` raised its minimum to use `cast_signed`. The lab's
  build of 0.3.3 and 0.1.1 resolves `ctutils` 0.4.2.
- **Behaviour checked in the lab** on `ml-kem` 0.3.3, `ml-dsa` 0.1.1,
  `x25519-dalek` 3.0.0, `ed25519-dalek` 3.0.0 and `chacha20poly1305`
  0.11.0: Wycheproof and CCTV vectors pass, including the FIPS 203 modulus
  check on every invalid encapsulation key and ML-DSA-65 and ML-DSA-87
  verification and signing from seeds (`tests/vectors.rs`); the composite
  agrees with the test vector of RFC 10073 Appendix E for
  `id-MLDSA65-Ed25519-SHA512` (`tests/composite.rs`).
- **Ed448 / X448** exist in Rust only as pre-releases, unaudited.
- **Compilers.** Debian 13 (Tails 7, Whonix 18) ships rustc 1.85.1;
  trixie-backports ships up to 1.98.1, and `rustc-web` 1.96.0 is in
  trixie; Debian 12 ships 1.63 (and `rustc-web` 1.85.0, 1.96.0 in its
  security updates); Ubuntu 24.04 has versioned `rustc-1.85`, `rustc-1.91`
  and `rustc-1.97`; Fedora and Arch have 1.100.1. Rust 1.87 was released
  on 2025-05-15.

## Decision

1. **Noise engine: a dedicated engine for the one pattern of the
   protocol, in Monolith's session crate.** It implements the Noise
   processing rules (CipherState, SymmetricState, the tokens of
   `PROTOCOL.md` section 9.1) for
   `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256` and nothing else:
   no pattern parser, no other primitive, no negotiation. It defines no
   primitive and no combiner. It is checked in CI against recorded
   vectors written by `clatter` (the hybrid XK) and by `snow` (the
   classical XK with the same symmetric state), as the lab already does
   (`tests/clatter_vectors.rs`, `tests/engine.rs`). A separate tool writes
   the vectors, as the lab's `xcheck` does, so that neither library is a
   dependency of the product.
2. **Primitives: RustCrypto**, at releases with the `ctutils` hardening:
   `ml-kem` 0.3.4 or later, `ml-dsa` 0.1.2 or later; `x25519-dalek` and
   `ed25519-dalek` 3.0, `curve25519-dalek` 5.1 or later; `chacha20poly1305`,
   `sha2`, `hmac` as in the classical baseline.
3. **Composite signature: in Monolith's identity crate,** a direct
   transcription of RFC 10073's Sign and Verify for
   `id-MLDSA65-Ed25519-SHA512` (`PROTOCOL.md` section 2.2), checked against
   the RFC's test vector for the pair (Appendix E) and known-answer
   vectors of Monolith's own for its uses (the contexts `key-event` and
   `credential`).
4. **Minimum Rust version of the workspace: 1.87**, from the stage that
   brings in the hybrid layer (`docs/IMPLEMENTATION_PLAN.md`,
   Stage 2): the lowest that takes the constant-time fixes of the
   primitives. Not higher without a dependency that needs it.
5. **`snow` leaves the product** with the classical session layer, and
   with it the exception for RUSTSEC-2026-0626 in `deny.toml` and
   `.cargo/audit.toml`. The classical baseline keeps them at its commit;
   it is not maintained (ADR 0016).

## Consequences

- **The objection to the owner's orientation (PQ-10).** The orientation
  asks for mature, verifiable implementations with the least proprietary
  cryptographic surface. No mature option exists. A dedicated engine is
  Monolith's own code, about 400 lines in the lab, but only the state
  machine that the Noise specification defines, verifiable byte for byte
  against two independent implementations. `clatter` is someone else's
  code, about 7000 lines, unaudited, one maintainer, in a release line
  that cannot be built with the `ml-kem` that has the constant-time fixes;
  depending on it would add a larger unaudited surface than the engine it
  replaces. A fork of `snow` would put new tokens into a codebase whose
  audit would no longer apply. The decision accepts a small proprietary
  surface over a large foreign one, and makes the external review cover
  it (PQ-2).
- **When to reopen.** If `clatter` 3.x is published on `ml-kem` 0.3.4 or
  later and receives an audit, or `snow` adds ML-KEM and static-KEM tokens
  under its audit, using it instead of the engine is the better choice.
- **Distribution.** The minimum version does not affect the archives
  Monolith ships: they are built with the pinned toolchain
  (`rust-toolchain.toml`, 1.95.0) on Debian 12 for the glibc baseline.
  Users of Tails and Whonix run those archives. Building from source on
  Debian 13 needs trixie-backports, `rustc-web` or rustup; on Debian 12,
  rustup or `rustc-web` 1.96.0 from its security updates; on Ubuntu
  24.04, `rustc-1.91` or later. The documentation of building from source
  says so.
- **Dependencies.** `ml-dsa` brings `ctutils`, `module-lattice`,
  `hybrid-array`, `sha3` 0.12 and `shake`; `ml-kem` brings `kem`. They go
  through `cargo deny` and `cargo audit` like every crate, and
  `DEPENDENCIES.md` records them. `snow` and its own dependencies leave.
- **Ed448 is not used** while no stable, reviewed implementation exists.

## Alternatives considered

- `clatter` 2.3.0 as the session library: excluded by the dependency
  conflict and by `ml-kem` 0.2 without the constant-time fixes.
- `clatter` 3.x from its repository: not published; a git dependency of
  security code is against the dependency policy.
- A fork of `snow`: new token code in a fork of an audited library,
  maintained by Monolith; the audit would not cover it.
- `libcrux` for ML-KEM and ML-DSA: formal verification of parts is a real
  advantage, but no published minimum Rust version, pre-1.0 releases, and
  2026 advisories against its ML-DSA verification.
- Staying on Rust 1.85.1: `ml-kem` 0.3.3 and `ml-dsa` 0.1.1 work there,
  without the `ctutils` hardening; rejected for code that handles secret
  keys on every handshake.
- `fips204` 0.5 (1.85): unaudited, one maintainer, little use; no
  advantage over RustCrypto that would justify a second lineage.
- Keeping `snow` for a classical version beside the hybrid one (the
  earlier decision 5): void since ADR 0016, because no classical version
  is released.
