# Monolith Protocol v1: regression against the classical baseline

The table that `IMPLEMENTATION_PLAN.md` section 3 asks for, started in
Stage 2. The baseline is the tag `baseline-classical` (commit c9071fc).
The candidate is the branch `implementation/protocol-v1`.

Stage 2 adds the cryptographic layer of Protocol v1 beside the classical
code and wires none of it into the product (`DESIGN_QUESTIONS.md`
section 17.9). Every row below has to be read with that in mind. Nothing
a user runs has changed yet, so most of the product's behaviour cannot
have regressed. What can already be compared is the size of the new
structures, the dependencies, the toolchain and the tests. Stage 3 wired
the layer in and removed the classical session; section 8 gives every
test of the baseline a row. Stage 4 gave the front ends the lifecycle of
identities and contacts; section 9 gives every test of the end of
Stage 3 a row. Time, memory, binary size and traffic on a network are
still to be measured (section 3).

Classes:

- *expected PQ regression*: a cost that the post-quantum design accepts
  (ADRs 0015 to 0019);
- *avoidable regression*: a cost that the design does not need;
- *improvement*;
- *neutral*: a change that reaches no release build;
- *unchanged*;
- *not yet measured*: no measurement exists for the product;
- *inconclusive*: a measurement exists but cannot carry a conclusion,
  for example because the machine was shared.

## 1. Tests of the baseline

Every test of the baseline is listed by name with `cargo test --workspace
-- --list` at the baseline and on the candidate, built from a clean
extraction of the tag with its own target directory.

| | Baseline | Candidate (Stage 2) |
| --- | ---: | ---: |
| tests listed | 1382 | 1475 |
| tests of the baseline present by name | | 1381 (1378 distinct names at the tag, 1377 here) |
| tests of the baseline gone | | 1 |
| new tests | | 94, all in the `v1` modules: `monolith-identity` 45, `monolith-session` 35, `monolith-protocol` 14 |

Classification of the baseline's tests, in the terms of
`IMPLEMENTATION_PLAN.md` section 3:

- *unchanged*: 1379. Present by name, passing as they are (section 5).
  The property tests of `monolith-ui-model` `tests/properties.rs` are
  among them: their generator writes `k % 2 == 0` as
  `k.is_multiple_of(2)`, which clippy asks for at Rust 1.87 (0590135);
  the expression is the same.
- *adapted*: 2.
  - `monolith-core` `tests/structure.rs`
    `only_the_contact_store_admits_a_responder_and_only_dial_writes_message_3`
    (S51): the same assertion, but the search for `Message3` matches
    whole identifiers, because the new engine has type names that contain
    it (bc7ee0e).
  - `monolith-cli` `tests::a_trusted_filter_gets_the_ports_of_its_range`:
    its assertions on a Tor without a filter moved to a new test,
    `tor_without_a_filter_takes_any_port`, which runs on Unix only, where
    the default cookie path is absolute. This is the Stage 1 fix of the
    baseline's failing `test-windows` job (475775c, section 2 of the
    plan).
- *removed*: 1, `monolith-session` `tests::vectors::
  the_vectors_are_the_ones_in_the_specification`. It compared the
  classical vectors with the text of `PROTOCOL.md`, which since Stage 1
  (commit fa3e970) specifies Protocol v1. The classical vectors are still
  checked byte for byte by `the_handshake_reproduces_the_published_vectors`,
  against constants taken from the text of the baseline commit.
- *replaced*: none yet. The classical card, credentials, contact store
  and handshake are replaced in Stage 3, and their tests with them.

The table above counts; it does not list the 1382 tests one by one.
A row per test is an acceptance criterion of Stage 3, when tests started
to be replaced: section 8 and `docs/regression/stage3-tests.tsv` give
it, against the end of Stage 3. The lists are reproduced with `cargo
test --workspace --locked -- --list` at the tag and on the candidate.

## 2. Metrics

| Metric | Baseline | Stage 2 | Class | Source |
| --- | --- | --- | --- | --- |
| Functional correctness | the workspace tests pass | the workspace tests pass, the baseline's included | unchanged | section 5 |
| Test coverage | 1382 tests | 1381 of them kept, plus the v1 tests | improvement in count; line coverage not yet measured | no coverage tool is installed on the machine |
| Identity as others see it | 32 bytes (Ed25519 public key) | 32 bytes (digest of the inception) | unchanged | `PROTOCOL.md` 10.6 |
| Signing key, public | 32 bytes | 1984 bytes (ML-DSA-65 + Ed25519) | expected PQ regression | 10.5 |
| Signature | 64 bytes | 3373 bytes | expected PQ regression | 10.5 |
| Identity secret | 32-byte seed | 64-byte authority seed and a 32-byte recovery kit secret | expected PQ regression | 10.6, 16.4 |
| Card, binary | 171 bytes | 145 bytes (161 with a capability) | improvement | 11.2; baseline `CONTACT_CARD_FIXED_LEN` and one endpoint |
| Card, text | 284 characters | 242 characters (268 with a capability) | improvement | base32 of the binary card and the 10-character prefix |
| Structures the baseline does not have | | key event 7446, credential 5079, log page 10 + 7446 n, recovery kit 109 (QR) and 58 characters (typed), state a contact keeps 2088 + 7478 per event | expected PQ regression | 11.5, 16, 17, 19 |
| Transport public keys | 32 bytes (X25519) | 32 + 1568 bytes (X25519 + ML-KEM-1024) | expected PQ regression | 10.6 |
| Transport secret | 32 bytes | 32 + 64 bytes (X25519, ML-KEM seed) | expected PQ regression | 10.3 |
| Handshake messages | 48 / 48 / 235, 331 bytes, 3 messages | 3184 / 3184 / 6872 / 1600, 14840 bytes, 4 messages | expected PQ regression | section 4; the vectors |
| Traffic of a first connection, before application frames | 331 bytes | 14840 + 8210 (the initiator's log of one event, one padded frame) = 23050 bytes, plus 60 + 12567 when a fetch precedes it | expected PQ regression | from the vectors and sections 5 and 18; not measured on a network |
| Latency of a connection over Tor | measured in the lab only | not yet measured | not yet measured | section 3 |
| CPU time of the handshake | | not yet measured | not yet measured | section 3 |
| Memory: pending handshake, peak of a connection | | not yet measured | not yet measured | section 3 |
| Binary size | | not yet measured | not yet measured | the layer is not linked into any binary until Stage 3 |
| Packages in `Cargo.lock` | 445 | 455 | expected PQ regression | +`ml-kem`, `ml-dsa`, `kem`, `module-lattice`, `shake`, `sponge-cursor`; `const-oid`, `der`, `pkcs8` and `spki` are in the lock only, as optional dependencies of `ml-kem` and `ml-dsa` that no feature enables |
| Compiled dependencies of the workspace (normal, all targets) | 368 | 374 | expected PQ regression | `cargo tree --workspace -e normal --target all` |
| Compiled dependencies of `monolith-identity`, `-protocol`, `-session` | 39 | 48 | expected PQ regression | +`ml-kem`, `ml-dsa`, `kem`, `module-lattice`, `num-traits`, `shake`, `sponge-cursor`, `hkdf`, `hmac` (the last two were already in the workspace); `sha3` 0.11 to 0.12, `ctutils` 0.4.2 to 0.4.9 |
| Direct dependencies | identity 3, session 6 | identity 8, session 9 | expected PQ regression | `DEPENDENCIES.md` |
| Unsafe code in new dependencies | | `num-traits` 1 block, `sponge-cursor` 5 | expected PQ regression | `DEPENDENCIES.md`; none in Monolith |
| `snow` | present | present, removed at Stage 3 | unchanged | section 17.9 |
| Minimum Rust version | 1.85 | 1.87 | expected PQ regression | PQ-11; `ml-kem` and `ml-dsa` need 1.87 |
| Platforms | Linux and Windows in CI | Linux and Windows in CI (run 49237793654 on d80d7ca), Rust 1.87 and stable | unchanged | the new crates are pure Rust, with no assembly and no C; section 5 |
| Error behaviour | every handshake failure closes the stream the same way; typed local errors | the same for the v1 engine: one local `EngineError`, nothing sent on a failure, no fallback to the classical handshake | unchanged | section 4.5; the v1 tests |
| `cargo deny check` | advisories fail: 5 yanked crates | passes since 009ca83, which replaced the 4 yanked crates left | improvement | section 6 |

The lab's size table (`research/pq-lab/results/bench-hybrid-windows.md`)
gives 7472 bytes for the frame of the initiator's log of one event. The
frame of `PROTOCOL.md` section 5 pads its plaintext to a multiple of 1024
bytes, which gives 8210 bytes with the length prefix, as the vector
`first_frame_of_initiator` shows. The table above uses 8210.

## 3. Measurements left for an idle machine

The machine on which Stage 2 was built was shared with other work for its
whole duration, and no performance measurement was authorized. The
following are prepared and not run. A measurement taken while other work
runs is recorded as inconclusive.

- CPU time of both handshakes, of refusing a message 1, and of sealing
  and opening a fetch answer, in one process and one build:

      cargo run --release --locked -p monolith-session --example v1_cost -- 201

  `crates/monolith-session/examples/v1_cost.rs` prints the median and the
  90th percentile per operation and the sizes on the wire. It measures
  the product's code, not the lab's.
- Peak memory of the same run, from the operating system:
  `/usr/bin/time -v` on Linux; the process's peak working set on Windows.
  The tool does not count allocations, because a counting allocator needs
  `unsafe`, which the workspace forbids.
- Binary size, once Stage 3 links the layer in:

      cargo build --release --locked -p monolith-desktop -p monolith-cli

  at the tag and on the candidate, comparing the sizes of the binaries.
- Latency and traffic over Tor: the lab's measurement
  (`research/pq-lab/README.md`, the private Chutney network) gives the
  research engine's figures; the product's are measured in Stage 5 with
  the private Tor network test.
- The memory of the read ahead of Stage 5A (`DESIGN_QUESTIONS.md` section
  17.16). The theoretical bound of `RESOURCE_LIMITS.md` section 11 grew
  from about 163 to about 195 MiB with it. Stage 5D compares that bound
  with the memory measured, from the operating system as above, in two
  conditions: transfers in normal use, and transfers in both directions
  at once on several sessions, where writes wait.
- Comparisons with the classical baseline, c9071fc, which stays
  unchanged: it has the defect fixed in Stage 5A (a write that waits for
  room reads nothing; deduced, `STAGE5A_TRANSFER_RELIABILITY.md` section
  12), so with transfers in both directions at once it can lose sessions
  to a write timeout. Every comparison of performance with it says so.

## 4. Review of Stage 2

A read-only review in five independent parts covered: the identity layer;
the structures of `monolith-protocol::v1`; the handshake engine; the
fetch, the keys and the randomness; and the tests and fuzz targets. It
found nothing of high or medium severity. What it found and what was done:

| Finding | Severity | Done |
| --- | --- | --- |
| `FetchKeys::seal_answer_with_salt` was public: a caller reusing a salt would reuse the answer key with the zero nonce | low | test and fuzz only (d6f8b11) |
| `FetchKeys::open_answer` relied on the caller for the length check of section 18.4 | low | checked again inside (d6f8b11) |
| The HKDF of Noise would return zeros on an expansion failure that cannot happen | low | bounded at compile time (d6f8b11); an error and no keys since Stage 2.1 |
| Derived keys and the message 3 payload passed through plain stack copies | low | kept in erased buffers (d6f8b11) |
| Test gaps: the responder's checks 3 and 4 field by field, invalid keys and lengths in messages 2 to 4, an answer that opens and does not decode, an event changed after signing, a non-canonical Ed25519 scalar, a page with a gap, the digest of the `snow` vectors | test gaps | tests added (08bc8c0, d6f8b11) |
| The responder fuzz target reached the payload checks only with the genuine payload | test gap | a mode with arbitrary payloads (d6f8b11) |
| The S51 structure test matched `Message3` as a substring | test failure on the candidate | whole identifiers (bc7ee0e) |

Not changed, recorded:

- `PROTOCOL.md` section 16.2 rule 1 did not forbid an inception whose
  commitment is all zero. Such an inception made an identity that is
  abandoned from its first event, and rule 3 then refused every later
  event. The code followed the text; the product's own inception builder
  cannot make one. Changed in Stage 2.1: ADR 0020 amends rule 1, and
  `KeyState::incept` refuses it.
- `Credential::match_card` treated any other key state as newer; it
  relied on the caller having checked rule 2 of section 11.6. Changed in
  Stage 2.1: `VerifiedCredential::position` says `OtherKeyState` there,
  which is neither a successor nor a refusal.
- `KeyEvent::rotation` takes a kit without the head's sequence number and
  digest; `KitSheet::matches_head` holds that check. This is a contract
  for the wiring of Stage 3.
- A lower-case card prefix (`monolith1:`) is accepted; section 11.3
  accepts letters in either case and does not single out the prefix.
- `cfg(fuzzing)` was refused by a `compile_error!` in the CLI only, as in
  the baseline. Changed in Stage 2.1: the session crate and both programs
  refuse it, and `tests/fuzzing-refused.sh` checks the refusals.
- Values of `ml-kem` and `ml-dsa` that are `Copy` leave copies that this
  code cannot erase. The HKDF state of the recovery kit is wiped since
  Stage 2.1; what `hkdf` and `hmac` leave on the stack is listed in
  `CRYPTOGRAPHY.md` section 8.
- The lab runs the Wycheproof and CCTV vectors against the versions it
  pins (`ml-kem` 0.3.3, `ml-dsa` 0.1.1). They were run once against the
  product's versions and features, outside the repository (section 6).

## 5. Test results

On commit d6f8b11, the last that changes code in Stage 2 (the commits
after it add this document, the review guide and the measurement tool,
which was present and compiled in that run), on Windows x86_64, with
`cargo test --workspace --locked --jobs 2 --no-fail-fast --
--test-threads=2`, from 01:03 to 01:28 UTC on 2026-12-14, with other
work running on the machine:

- 86 test binaries, 1472 passed, 0 failed, 3 ignored. The three ignored
  tests are ignored at the baseline too: two need the private Tor network
  of `tests/tor-network`, one is a measurement of the vault's key
  derivation.
- The baseline's 1381 kept tests are among the 1472 that passed, except
  the three that are ignored at the tag as well.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` (Rust
  1.95.0): no warning. `cargo +1.87 check --workspace --all-targets
  --locked`: passes. `cargo fmt --all --check`: passes.
- The fuzz project builds with `--cfg fuzzing` on nightly. On d80d7ca
  the eight `v1_*` targets ran 10 minutes each, the time the owner set,
  without a failure (`fuzz/README.md`).
- CI, run 49237793654 on d80d7ca, the first push of the Stage 2 commits:
  `test` (Linux), `test-windows`, `msrv` (1.87), `stable`, `clippy`,
  `fmt`, `doc`, `audit`, `fuzz-build` and the three shards of
  `p9s-windows-toolkit` passed; `deny` failed on the four yanked crates
  of section 6, which 009ca83 replaced.
- On 009ca83 the same workspace run, clippy and Rust 1.87 check pass
  again: 86 binaries, 1472 passed, 0 failed, 3 ignored.

An earlier run, on e1d8813, failed one test, the S51 structure test of
`monolith-core` (section 4), and stopped there. It was not dismissed: the
cause was found and fixed in bc7ee0e before the run above.

## 6. Dependencies checked

- `cargo deny check`: at the baseline, advisories fail on five yanked
  crates. Stage 1 replaced `pin-project-lite` 0.2.17. The other four,
  `owned_ttf_parser` 0.25.1 and `serde`, `serde_core` and `serde_derive`
  1.0.229, pulled by the desktop's graph, were replaced in 009ca83
  (`serde` 1.0.230, `owned_ttf_parser` 0.25.3 with `ab_glyph` 0.2.33,
  which 0.25.3 needs). The check now passes: advisories, bans, licences
  and sources. Stage 2 added no yanked crate.
- `cargo audit` on d80d7ca: no vulnerability in 455 packages; four
  warnings, the same yanked crates.
- Wycheproof and CCTV, run once outside the repository against `ml-kem`
  0.3.7 and `ml-dsa` 0.1.3 with the product's features, and against the
  product's `MlKemPublicKey` for the modulus check: ML-KEM-1024, 100 key
  generations from `d || z`, 133 encapsulations reproduced, 136 invalid
  encapsulation keys refused by the crate and by `MlKemPublicKey`, 202
  decapsulation cases, all 1040 CCTV keys over the modulus refused by
  `MlKemPublicKey`; ML-DSA-65, 79 valid and 131 invalid verifications as
  expected, 84 signatures reproduced from seed, 21 refusals or
  internal-interface cases counted. No disagreement. The vector files are
  those of `research/pq-lab/vectors/`, checked against its `SHA256SUMS`.

## 7. After Stage 2.1

Stage 2.1 (2026-12-14 to 2026-12-17, `STAGE2_1_HARDENING.md`) changed the
`v1` modules, `snow` and the tests. Sections 1 to 6 above are as measured
at the end of Stage 2. What differs now:

- Tests listed: 1521. No test outside the `v1` modules was removed or
  changed, so the classification of section 1 stands; one was added, in
  `monolith-core` `tests/structure.rs` (S17). The `v1` modules now have
  55 tests in `monolith-identity`, 52 in `monolith-session` and 21 in
  `monolith-protocol`, without the documentation examples.
- The workspace run on c18167d, Windows, two jobs and two test threads:
  87 test binaries and documentation runs, 1518 passed, 0 failed,
  3 ignored.
- `snow` 0.10.0 became 0.10.3: class *unchanged* for the product's
  behaviour, as far as the classical vectors and tests show, and
  *improvement* for the advisories, where one exception is gone. No package
  was added to `Cargo.lock` or taken out of it.
- Sizes on the wire, structures and traffic: unchanged; the vectors are the
  same bytes.
- Time, memory and binary size: still *not yet measured* (section 3).

## 8. Stage 3

Stage 3 (2026-12-17 to 2026-12-18, `STAGE3_INTEGRATION.md`) switched the
product to Protocol v1 and removed the classical session and `snow`.

### 8.1 Every test of the baseline

`docs/regression/stage3-tests.tsv` has one row for every test that
`cargo test -p <package> -- --list` lists at the tag `baseline-classical`,
package by package, with `monolith-ui` built with its feature `fixtures`,
as the `test-windows` job builds it: 1492 tests. Section 1 counted
1382, without that feature. The columns are the package, the target (the
library, a test file, a binary, or the documentation examples), the
name, the class and the note.

- UNCHANGED: the candidate lists it under the same package, target and
  name, and the text of its function is the same, blanks aside.
- ADAPTED: listed there with its text changed; or not listed there, and
  one test of the candidate has the same last name part (it moved, and the
  note says where); or renamed with the same assertion, as the note says.
- REPLACED: its subject is gone; the note names the tests of the candidate
  that check what it checked.
- REMOVED: nothing checks it any more; the note says why.

The classes were given by comparing the function texts of both trees;
the rest by a rule for each test or group, in the note. Every test a note
names was checked to be listed on the candidate.

| Package | Tests | Unchanged | Adapted | Replaced | Removed |
| --- | --- | --- | --- | --- | --- |
| `monolith-cli` | 1 | 0 | 1 | 0 | 0 |
| `monolith-core` | 453 | 328 | 121 | 3 | 1 |
| `monolith-desktop` | 67 | 67 | 0 | 0 | 0 |
| `monolith-identity` | 68 | 37 | 17 | 14 | 0 |
| `monolith-protocol` | 235 | 55 | 136 | 41 | 3 |
| `monolith-runtime` | 4 | 4 | 0 | 0 | 0 |
| `monolith-session` | 130 | 0 | 80 | 46 | 4 |
| `monolith-storage` | 95 | 81 | 5 | 6 | 3 |
| `monolith-tor` | 67 | 67 | 0 | 0 | 0 |
| `monolith-ui` | 135 | 135 | 0 | 0 | 0 |
| `monolith-ui-kit` | 148 | 148 | 0 | 0 | 0 |
| `monolith-ui-model` | 89 | 87 | 2 | 0 | 0 |
| all | 1492 | 1009 | 362 | 110 | 11 |

The 11 removed tests:

- `monolith-core` `tests/messages.rs`
  `a_vault_of_phase_4_is_opened_with_identifiers_and_an_empty_message_store`:
  a vault of the classical format is refused unchanged (PQ-17), as
  `a_classical_profile_beside_its_message_store_is_refused_unchanged` and
  `a_classical_profile_is_told_by_ten_bytes_and_left_as_it_is` check.
- `monolith-protocol` `card::tests`
  `endpoint_set_rejects_empty_duplicate_and_oversized_input` and
  `endpoint_sets_compare_as_sets`: the card of Protocol v1 states one
  endpoint, so there is no set of them.
- `monolith-protocol` `card::tests::raw_card_helper_builds_valid_cards`:
  it tested a helper of the classical tests.
- `monolith-session` `resolver::tests`
  `dh_fails_without_a_key_and_with_short_buffers`,
  `dh_takes_the_key_from_the_front_of_a_longer_buffer` and
  `the_cipher_handles_short_buffers_without_output`: the buffer interface
  that `snow` asked of a resolver; the engine of Protocol v1 has fixed
  types for keys and outputs.
- `monolith-session` `resolver::tests`
  `the_resolver_serves_the_one_suite_and_nothing_else`: there is no
  resolver; the engine has one suite in its types.
- `monolith-storage` `record::tests` `identifiers_must_match_the_version`,
  `version_1_is_read_and_written_back_as_it_was` and
  `version_2_keeps_the_identifiers`: payload versions 1 and 2 were those
  of classical vaults, which are not read.

### 8.2 Metrics

What changed in the table of section 2 from Stage 2.1 to the end of
Stage 3:

| Metric | End of Stage 2.1 (abcb157) | Stage 3 | Class |
| --- | --- | --- | --- |
| Tests listed | 1521 (without the `fixtures` feature) | 1667 with `fixtures` (1492 at the tag) | improvement in count |
| Packages in `Cargo.lock` | 455 | 454: `snow` 0.10.3 removed | improvement |
| Packages in `fuzz/Cargo.lock` | 91 | 90 | improvement |
| Compiled dependencies of the workspace (normal, all targets) | 375 | 374 | improvement |
| Compiled dependencies of `monolith-identity`, `-protocol`, `-session` | 49 | 48 | improvement |
| `snow` | present | removed, with its resolver and its advisory exception | improvement |
| Vault | format 1 | format 2; a format 1 vault is refused unchanged | expected PQ regression (a profile of a classical build does not open) |
| CPU time, memory, binary size, latency | not yet measured | not yet measured | not yet measured (section 3) |

Sizes on the wire, structures and traffic are those of section 2; the
vectors are the same bytes.

### 8.3 Test results

On Windows x86_64, two jobs and two test threads, on a machine shared
with other work, on 2026-12-18. 616048d is the last commit that changes
code: c797a5b and 616048d add five tests, to `monolith-core` and
`monolith-protocol`, for the gaps the mutation runs found, and the
checks of the workspace and of the release build ran again on 616048d.
The other checks ran on be9fe21; what they cover changed after it only
in documentation comments (0e3d63e) and tests.

- `cargo test --workspace --locked --features monolith-ui/fixtures` on
  616048d, Rust 1.95.0: 87 test binaries and documentation runs, 1664
  passed, 0 failed, 3 ignored, in 32 minutes (on 4cb9792, before the
  five tests, 1659 passed). The three ignored tests are ignored at the
  baseline too: two need the private Tor network of `tests/tor-network`,
  one is a measurement of the vault's key derivation.
- `cargo +1.87 test --workspace --locked` on 616048d, in a target
  directory of its own: 87 binaries and documentation runs, 1554 passed,
  0 failed, 3 ignored (without the feature `fixtures`, as the `msrv` job
  runs it). `cargo +1.87 check --workspace --all-targets --locked`:
  passes.
- `cargo test --release --locked -p monolith-identity -p
  monolith-protocol -p monolith-session` on 616048d: 9 binaries, 575
  passed, 0 failed.
- `cargo clippy --workspace --all-targets --locked -- -D warnings` on
  616048d: no warning. `cargo fmt --all --check`: passes.
- `cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS="-D
  warnings"`: failed on be9fe21, on links from public documentation to
  items that are private or were removed with the classical session;
  passes on 0e3d63e, which fixes them, and on 616048d.
- `cargo build --locked -p monolith-desktop -p monolith-cli`: builds.
- `bash tests/fuzz-seeds.sh`: the fuzz project builds on nightly with
  `--locked`, and the 212 committed seeds of its 26 targets run once
  through their targets without a failure. That is a replay of the seeds,
  not fuzzing. `bash tests/fuzzing-refused.sh`: both programs refuse to
  build with `--cfg fuzzing`, alone and with the harness feature.
- `cargo deny check`: passes. `cargo audit`: nothing reported, on
  `Cargo.lock` and on `fuzz/Cargo.lock`.

The remote CI had not run on any commit of Stage 3 when this was
written. It ran on 9520cef, after the owner authorized the push, as run
50349556066: 15 of 15 jobs passed at the second attempt, the first having
failed only on the intermittent test M03 of the Phase 9 toolkit
(`STAGE3_INTEGRATION.md`, the paragraph after the introduction).

## 9. Stage 4

Stage 4 (2026-12-18 to 2026-12-19, `STAGE4_FRONTENDS.md`) gave the
front ends the lifecycle of identities and contacts. It changed no test
of the protocol, the session, the identity or the Tor adapter.

### 9.1 Every test of the end of Stage 3

`docs/regression/stage4-tests.tsv` has one row for every test function
of the workspace at 9520cef, the end of Stage 3, and one for every test
function added since. A test function is a function under `#[test]` or
`#[tokio::test]`, property tests included, found in the sources of both
commits file by file; its text is compared blanks aside. The columns are
the package, the file, the name, the class and the note. No documentation
example changed. The count of the tests `cargo test -- --list` lists is
in section 9.3.

- UNCHANGED: the same name in the same file, the same text.
- ADAPTED: the same name in the same file with its text changed, or
  renamed with what it checks, as the note says.
- REMOVED: nothing checks it any more.
- ADDED: new in Stage 4.

| Package | At 9520cef | Unchanged | Adapted | Removed | Added |
| --- | --- | --- | --- | --- | --- |
| `monolith-cli` | 2 | 2 | 0 | 0 | 15 |
| `monolith-core` | 481 | 481 | 0 | 0 | 8 |
| `monolith-desktop` | 73 | 72 | 1 | 0 | 7 |
| `monolith-identity` | 118 | 118 | 0 | 0 | 0 |
| `monolith-protocol` | 276 | 276 | 0 | 0 | 0 |
| `monolith-runtime` | 4 | 4 | 0 | 0 | 1 |
| `monolith-session` | 168 | 168 | 0 | 0 | 0 |
| `monolith-storage` | 103 | 103 | 0 | 0 | 1 |
| `monolith-tor` | 68 | 68 | 0 | 0 | 0 |
| `monolith-ui` | 135 | 134 | 1 | 0 | 15 |
| `monolith-ui-kit` | 148 | 148 | 0 | 0 | 0 |
| `monolith-ui-model` | 89 | 88 | 1 | 0 | 19 |
| all | 1665 | 1662 | 3 | 0 | 66 |

The three adapted tests: two build identities or contacts that now have
the fields of the lifecycle and assert what they did
(`window::tests::the_title_counts_what_waits_over_all_identities`,
`present::tests::names_fall_back_to_the_fingerprint`); one was renamed,
since the welcome screen and the settings no longer say that the profile
is the only copy once backups exist
(`the_profile_is_said_to_be_the_only_copy_at_creation_and_in_the_settings`,
now `the_profile_is_said_to_be_kept_here_and_in_backups_at_creation_and_in_the_settings`).
No test was removed or weakened.

Helpers changed under unchanged test functions, which the table does not
show: the runtime options of `monolith-core` `tests/runtime.rs`,
`tests/transfers.rs` and `tests/tor_network.rs` set
`key_changes_by_hand`. Since 47f2422 the runtime takes the steps of a
change of transport keys on its own once they are due (P4-10); these
tests take the steps by hand to look at a change between them, as every
change was taken before. The first full run of the tests of Stage 4
found `a_transfer_goes_on_over_a_session_of_the_new_key_of_its_contact`
failing every time at 47f2422 and after, and passing at bd2f6af: its
peer had finished the change on its own before the test switched it.
b26d17e sets the option there and in the test over the private Tor
network, which takes the same steps. The helpers of
`monolith-ui-model` `tests/properties.rs` answer and check the commands
of the lifecycle (`STAGE4_FRONTENDS.md` section 13).

### 9.2 Metrics

| Metric | End of Stage 3 (9520cef) | End of Stage 4 | Class |
| --- | --- | --- | --- |
| Test functions | 1665 | 1731 | improvement in count |
| Packages in `Cargo.lock` | 454 | 460: `rqrr`, `g2p`, `g2gen`, `g2poly`, `lru`, `foldhash` 0.2.0, for tests only | neutral: none in a release build |
| Packages in `fuzz/Cargo.lock` | 90 | 90 | unchanged |
| Compiled dependencies of the workspace (normal, all targets) | 374 | 374 | unchanged |
| Compiled dependencies of `monolith-cli` (normal, all targets) | 64 | 65: `unicode-segmentation`, through `monolith-ui-model` | expected: the words shared with the desktop |
| `snow` | absent | absent, banned by `cargo deny` and a structural test | improvement |
| Vault | format 2 | format 2; a backup is a copy of it | unchanged |
| CPU time, memory, binary size, latency | not yet measured | not yet measured | not yet measured (section 3) |

### 9.3 Test results

Local, Windows x86_64, two test threads (`STAGE4_FRONTENDS.md` section
20). On e28634d, `cargo test --workspace --features
monolith-ui/fixtures`: 1730 passed, 0 failed, 3 ignored (two need the
private Tor network, one is a measurement); with Rust 1.87 and without
the fixtures, 1605 passed, 0 failed, 3 ignored. On f633b8d, which
changed only the fixtures, a view test, the fuzz target of the UI model
and `deny.toml` after it, the tests of `monolith-ui`: 150 passed, 0
failed. No remote CI had run on Stage 4 when this was written. It ran
on e723e49, after the owner authorized the push, as run 50469042343: 15
of 15 jobs passed at the first attempt; Ubuntu 1594 passed, 0 failed, 3
ignored, on Rust 1.95.0, 1.100.1 and 1.87; Windows with the fixtures 1730
passed, 0 failed, 3 ignored; release 575 (`STAGE4_FRONTENDS.md` section
23.1). The first full run found one test of the core failing at every
commit from 47f2422 on, fixed in the test by b26d17e (section 9.1).

## 10. Stage 4.1

Stage 4.1 (2026-12-19 to 2026-12-20, `STAGE4_1_IMPLEMENTATION.md`)
implemented the recovery on the device of ADR 0021, and in the
completion of its phase B the confirmation of new connection keys of a
contact. It changed no test of the protocol, the session, the identity
crate or the Tor adapter.

### 10.1 Every test of the end of Stage 4

`docs/regression/stage4_1-tests.tsv` has one row for every test function
of the workspace at e723e49, the end of Stage 4, and one for every test
function added since, found and compared as in section 9.1, with the
same classes.

| Package | At e723e49 | Unchanged | Adapted | Removed | Added |
| --- | --- | --- | --- | --- | --- |
| `monolith-cli` | 17 | 16 | 1 | 0 | 5 |
| `monolith-core` | 489 | 478 | 11 | 0 | 85 |
| `monolith-desktop` | 80 | 79 | 1 | 0 | 2 |
| `monolith-identity` | 118 | 118 | 0 | 0 | 0 |
| `monolith-protocol` | 276 | 276 | 0 | 0 | 0 |
| `monolith-runtime` | 5 | 5 | 0 | 0 | 0 |
| `monolith-session` | 168 | 168 | 0 | 0 | 0 |
| `monolith-storage` | 104 | 101 | 3 | 0 | 5 |
| `monolith-tor` | 68 | 68 | 0 | 0 | 0 |
| `monolith-ui` | 150 | 147 | 3 | 0 | 9 |
| `monolith-ui-kit` | 148 | 148 | 0 | 0 | 0 |
| `monolith-ui-model` | 108 | 105 | 3 | 0 | 15 |
| all | 1731 | 1709 | 22 | 0 | 121 |

Of the 22 adapted tests, 17 keep their assertions: they follow a
function that gained an argument, build values with the new fields,
assert the sentence that replaces `FINISH_NONE` (which said that a
contact must answer), list the new sentences among the plain ASCII
words, refuse version 5 where they refused 4, count the largest
identity with the new records, or also assert that neither the salt nor
a digest of a removed contact is printed; two views of the settings
are drawn in a taller window, since each identity now shows its
connection code. Five assert what ADR 0021
changed: a restored identity finishes without a contact (T4), its
change of transport keys is switched at once, and a contact it held is
shown a second history only after the user ends the wait; one of them,
in the UI model, was renamed for it; one of them also asserts, since
the completion, that a contact in conflict shows no new connection keys
and that none can be confirmed for it. The note of each row says which.
No test was removed or weakened.

### 10.2 Metrics

| Metric | End of Stage 4 (e723e49) | End of Stage 4.1 | Class |
| --- | --- | --- | --- |
| Test functions | 1731 | 1852 | improvement in count |
| Packages in `Cargo.lock` | 460 | 460 | unchanged |
| Packages in `fuzz/Cargo.lock` | 90 | 90 | unchanged |
| Compiled dependencies of `monolith-runtime` | | `zeroize` added, already built for the workspace | neutral |
| `snow` | absent | absent | unchanged |
| Vault | payload 3 | payload 4; payload 3 read and written as 4 at its first change | expected |
| Room of an identity in the vault | | 6243 bytes more, 9 more per contact (`RESOURCE_LIMITS.md` section 14.4) | expected |
| CPU time, memory, binary size, latency | not yet measured | not yet measured | not yet measured (section 3) |

### 10.3 Test results

Local, on Windows x86_64, on 272a8bc, the last commit of code of the
stage after the completion of phase B (`STAGE4_1_IMPLEMENTATION.md`
section 14), in a clean worktree with a target directory of its own:
the workspace with the fixtures, 1851 passed, 0 failed, 3 ignored (two
need the private Tor network, one is a measurement), in 82 test
binaries and 12 runs of documentation tests; the release tests of the
identity, the protocol and the session, 575 passed; the workspace with
Rust 1.87, without the fixtures, 1717 passed, 0 failed, 3 ignored.
Every test of the table passed, unchanged, adapted or added. At 40bb0ac,
the code delivered at 08a9a11, the same runs gave 1831, 575 and 1700
passed.

`transfers_between_two_runtimes_follow_the_model`
(`monolith-core/tests/transfer_model.rs`, Phase 8, unchanged) failed
once in an earlier run of this stage, with a transfer still being sent
after the 48 hours of simulated time it is given. It did not fail again
in 243 replays of its case nor in 1152 new random sequences, on the
code of the stage and at e723e49 alike, and it passed in the runs above;
its cause is not found (`STAGE4_1_IMPLEMENTATION.md` section 15). It is
recorded here as an open intermittent failure of an unchanged test, not
as a regression of the stage. By the owner's decision it does not block
Stage 4.1; finding its cause is a mandatory activity of Stage 5, before
the public beta (`IMPLEMENTATION_PLAN.md`).

## 11. Stage 5A

Stage 5A (2026-12-21, `STAGE5A_TRANSFER_RELIABILITY.md`) found the cause
of the intermittent failure recorded in section 10.3, a defect of the
product since Phase 8, and fixed it. It changed no protocol, format,
vector, dependency or timeout.

### 11.1 Every test of the end of Stage 4.1

`docs/regression/stage5a-tests.tsv` has one row for every test function of
the workspace at da8f9c5, the end of Stage 4.1, and one for every test
function added since, with the classes of section 9.1.

| Package | At da8f9c5 | Unchanged | Adapted | Removed | Added |
| --- | --- | --- | --- | --- | --- |
| `monolith-core` | 574 | 573 | 1 | 0 | 7 |
| the other 11 | 1278 | 1278 | 0 | 0 | 0 |
| all | 1852 | 1851 | 1 | 0 | 7 |

The adapted test is `transfers_between_two_runtimes_follow_the_model`: its
strategy, its 32 cases and every assertion are the same, its body moved
into a function the new tests share, and the seed of its failure is saved
beside it, so that every run starts with that case.

### 11.2 Metrics

| Metric | End of Stage 4.1 (da8f9c5) | End of Stage 5A | Class |
| --- | --- | --- | --- |
| Test functions | 1852 | 1859 | improvement in count |
| Dependencies | | none added, removed or changed | unchanged |
| Worst-case memory a peer can influence (`RESOURCE_LIMITS.md` section 11) | about 163 MiB | about 195 MiB | expected: sessions whose write waits |
| CPU time, memory, binary size, latency | not yet measured | not yet measured | not yet measured (section 3) |

### 11.3 Test results

Local, on 8f2b001 (`STAGE5A_TRANSFER_RELIABILITY.md` section 11): the
workspace with the fixtures, 1858 passed, 0 failed, 3 ignored; the release
tests of the identity, the protocol, the session and the core, 1154
passed; the workspace with Rust 1.87, without the fixtures, 1724 passed,
0 failed, 3 ignored. Every test of the table passed.

`transfers_between_two_runtimes_follow_the_model` passes, with the case it
failed on in Stage 4.1 run first, for the reason found: the block of two
writes that it ran into is gone. It is no longer an open intermittent
failure.
