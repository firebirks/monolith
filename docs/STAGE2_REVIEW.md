# Protocol v1, Stage 2: material for an independent review

This document is for a reviewer of the cryptographic layer that Stage 2
of `IMPLEMENTATION_PLAN.md` builds. It says what is in scope, where each
part of the specification is implemented, how the evidence can be
reproduced, and what is known to be open. It makes no claim about the
security of the result; that is what the review is for.

Stage 2 was audited on 2026-12-14, on commit 79cf344. Stage 2.1 acted on
the findings, and this document follows the code as it is after that.
`STAGE2_1_HARDENING.md` says what was done with each finding, how to check
it, and what is left to Stage 3.

## 1. Scope

In scope: the code of Monolith Protocol v1 that exists at the end of
Stage 2. It stands beside the classical code and is not wired into the
product: no binary calls it yet (`DESIGN_QUESTIONS.md` section 17.9).

| Part | Code |
| --- | --- |
| Labels and the labelled hash H (`PROTOCOL.md` section 3) | `crates/monolith-identity/src/v1/mod.rs` |
| Composite signature ML-DSA-65 + Ed25519, RFC 10073 (10.4, 10.5) | `crates/monolith-identity/src/v1/composite.rs` |
| Identity and fingerprints (10.6) | `crates/monolith-identity/src/v1/identity.rs` |
| Transport public keys, the ML-KEM-1024 modulus check (10.2, 10.3) | `crates/monolith-identity/src/v1/transport.rs`, `crates/monolith-identity/src/transport.rs` |
| Key events, the key state, log verification (16, 16.2) | `crates/monolith-identity/src/v1/event.rs` |
| Recovery kit, QR and typed forms (16.4) | `crates/monolith-identity/src/v1/kit.rs` |
| Credential (11.5, 11.6) | `crates/monolith-protocol/src/v1/credential.rs` |
| Card, binary and text (11.2) | `crates/monolith-protocol/src/v1/card.rs` |
| Log pages and their shape for each place (17.1) | `crates/monolith-protocol/src/v1/page.rs` |
| Noise CipherState and SymmetricState, the HKDF of Noise (4.1, 4.3) | `crates/monolith-session/src/v1/symmetric.rs` |
| The hybrid XK handshake, its checks, the transport cipher states (4, 5) | `crates/monolith-session/src/v1/handshake.rs` |
| Transport secret keys, X25519 and ML-KEM operations (10.3, 10.6) | `crates/monolith-session/src/v1/keys.rs` |
| Fetch request, tag and sealed answer (18) | `crates/monolith-session/src/v1/fetch.rs` |

Out of scope, because Stage 3 builds it: reading the handshake from a
stream, timeouts, admission of a peer against the local record, the
taking of the initiator's log after message 4 under section 17.2, the fetch exchange on a stream, the contact store, the
vault records, and the removal of the classical session and `snow`.
The classical code is not reviewed here; it leaves the product at
Stage 3.

The normative text is `docs/PROTOCOL.md`, frozen at Stage 1 (ADRs 0018
and 0019). `docs/CRYPTOGRAPHY.md`, `docs/THREAT_MODEL.md` and
`docs/SECURITY_INVARIANTS.md` give the assumptions and the invariants
(S73 to S82 are those of Protocol v1). The formal model and its
assumptions are in `research/pq-lab/formal/RESULTS.md`; it models the
handshake, not the log.

## 2. Dependencies

The primitives come from published crates; nothing in the product
implements a primitive. The engine implements the steps of Noise that
the one pattern needs, over those crates. Versions, features, licences,
unsafe counts and advisories are in `docs/DEPENDENCIES.md`.

| Primitive | Crate |
| --- | --- |
| ML-KEM-1024 | `ml-kem` 0.3.7 (`hazmat` only for `encapsulate_deterministic`, which takes the 32 random bytes from the caller) |
| ML-DSA-65 | `ml-dsa` 0.1.3 |
| Ed25519 | `ed25519-dalek` 3.0.0 |
| X25519 | `x25519-dalek` 3.0.0 |
| ChaCha20-Poly1305 | `chacha20poly1305` 0.11.0 |
| SHA-256, SHA-512 | `sha2` 0.11.0 |
| HMAC-SHA256, HKDF-SHA256 | `hmac` 0.13.0, `hkdf` 0.13.0 |

## 3. Evidence and how to reproduce it

Vectors, each written by code that shares nothing with the product:

- `docs/vectors/protocol-v1.txt`: identities, events, kits, credentials,
  cards, pages and the fetch, by `research/pq-lab/src/bin/vectors.rs`.
- `docs/vectors/handshake-v1.txt`: the handshake between the two parties
  of that file, by `clatter` 2.3.0 through `research/pq-lab/xcheck`.
- `research/pq-lab/results/vectors/snow-xk.txt`: classical XK handshakes
  by `snow` 0.10.0 through `research/pq-lab/xsnow`, which a test-only
  driver over the engine's SymmetricState replays.
- `crates/monolith-identity/src/v1/rfc10073-e.txt`: the test case of RFC
  10073 for `id-MLDSA65-Ed25519-SHA512`.

- `research/pq-lab/results/vectors/clatter-v1-exchanged.txt`: a second
  handshake by `clatter`, with the parties in each other's role and three
  different encapsulation inputs. Not normative.
- `research/pq-lab/results/vectors/external-identity.txt` and
  `external-session.txt`: a subset of the Wycheproof and CCTV cases for the
  primitives, run on the library versions of the product.

The SHA-256 of the two files of `docs/vectors/` is printed in
`PROTOCOL.md` section 20, and tests check it.

Commands (two build jobs and two test threads, as on the machine where
the work was done):

    cargo test --workspace --locked --jobs 2 -- --test-threads=2
    cargo test --locked --jobs 2 -p monolith-identity -p monolith-protocol -p monolith-session v1 -- --test-threads=2
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo +1.87 check --workspace --all-targets --locked
    cargo test --release --locked --jobs 2 -p monolith-identity -p monolith-protocol -p monolith-session -- --test-threads=2
    bash tests/fuzz-seeds.sh
    bash tests/fuzzing-refused.sh

The fuzz targets `v1_*` of `fuzz/` (see `fuzz/README.md`) cover every new
decoder, the fetch and both sides of the handshake; their seeds come from
the vectors.

To write the vectors again (only to check that they reproduce):

    cd research/pq-lab && cargo run --release --bin vectors
    cd research/pq-lab/xcheck && cargo run --release -- v1 ../../../docs/vectors/protocol-v1.txt
    cd research/pq-lab/xsnow && cargo run --release

## 4. Points worth a reviewer's attention

- The token semantics of the hybrid pattern follow `clatter` 2.3.0
  (`skem` sends its ciphertext with EncryptAndHash and calls
  MixKeyAndHash; `ekem` sends it in clear and calls MixKey). The
  specification states the same order; the vectors pin it.
- Every received key is checked before it is used (sections 10.2 and
  10.3), the responder's ephemeral ML-KEM key in message 2 included,
  though it is never used.
- An X25519 result of all zeros ends the handshake. With keys that pass
  section 10.2 it cannot occur; the check does not rely on that.
- Message 4 is written by the step that reads message 3 and makes the
  responder's checks 2 to 5 of section 4.4. The responder then holds a
  `ResponderUnconfirmed`, which cannot send and names nobody; the first
  frame makes it a `ResponderConfirmed`, which shows what the initiator
  claims and still cannot send; only `authenticate`, with the head of the
  initiator's log, gives a `Transport` (sections 4.3 and 4.9; since Stage
  2.1). The card and credential of message 3 come from a
  `LocalCredential`, which states the local transport keys by
  construction.
- The functions that take chosen ephemeral keys and chosen encapsulation
  randomness exist only under `cfg(test)` and `cfg(fuzzing)`. No Cargo
  feature enables them, and no program can be built with `--cfg fuzzing`
  (`tests/fuzzing-refused.sh`).
- The ML-KEM seed and key types of `ml-kem` are `Copy`. Copies made when
  they are passed by value cannot be erased by this code; the local
  copies are.
- Comparisons of secret values: the fetch tag with `hmac`'s
  constant-time `verify_slice`; AEAD tags inside `chacha20poly1305`.

## 5. Known open items

- `docs/DESIGN_QUESTIONS.md` section 17.9: the coexistence with the
  classical session is temporary; the Stage 3 switch removes it.
- A log whose head has sequence number 2^64 - 1 has a count that the
  64-bit page field cannot hold; `KeyState::count` returns `None` for it.
  The specification does not say what a page does there. Reaching it
  needs 2^64 events.
- The research lab's key event decoder does not check the Ed25519
  components of the keys it reads; the product's does (section 10.1).
  The vectors pass both.
- `PROTOCOL.md` section 16.2 did not forbid an inception whose
  commitment is all zero, an identity abandoned from its first event;
  ADR 0020 amended rule 1 in Stage 2.1 (`docs/REGRESSION.md` section 4).
- The fuzz targets ran 10 minutes each, the time the owner set for
  Stage 2. Stage 2.1 changed the `v1_*` targets and ran them for 20 to 30
  seconds each; longer campaigns are for later stages.
- No performance measurement of the product exists yet
  (`docs/REGRESSION.md` section 3).
- Results of the internal review of Stage 2 are in `docs/REGRESSION.md`
  section 4, with the commits that fixed what it found, and the test
  results in its sections 5 and 6.
