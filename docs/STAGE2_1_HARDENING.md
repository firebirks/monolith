# Protocol v1, Stage 2.1: security hardening

This document reports what Stage 2.1 did with the findings of the
independent audit of Stage 2. It is written for whoever checks the work:
every claim names the code, the test and the command that support it. It
makes no claim that Monolith is secure. Passing tests show that the tests
pass.

The audit report (`MONOLITH_STAGE2_INDEPENDENT_AUDIT.md`, 2026-12-14, on
commit 79cf344) and its two experiments are kept as they were delivered,
outside this repository. `AUD-nn` and `TG-n` are its numbers.

## 1. Summary

- The audit had 16 findings, one of medium severity, seven low, eight
  informational, and seven test gaps. All were examined. Ten findings are
  resolved in code, one is mitigated, one is resolved in the dependencies
  and one in the documents; three are properties of the design that are now
  stated and pinned by tests where a test can. No finding is open. Section
  7 has the matrix.
- The one finding of medium severity (AUD-01) is closed by the types: the
  responder has no value with which it could send, or take for a session,
  before the initiator confirmed its ML-KEM key and its credential verified
  with a key state of its log. The audit's counterexample (E2) is a
  permanent test, and the uses it needed no longer compile.
- The specification changed by one clause, the one the owner authorized
  (ADR 0020, section 16.2 rule 1). No message, no vector and no primitive
  changed.
- Nothing of Stage 3 was started. No program calls the new layer, and the
  classical session still runs the product.
- Some decisions can only be made by code that holds the responder's
  record of a contact. They are listed in section 11 as duties of Stage 3;
  the API hands them over under names that say so, and gives no value that
  looks as if they had been made.
- When the report was written nothing was pushed. The branch was pushed
  afterwards, and the whole workflow passed on abcb157 (run 50060124453, 15
  jobs of 15; section 10).

## 2. State of the repository

| | |
| --- | --- |
| Branch | `implementation/protocol-v1` |
| Start | 79cf344, the end of Stage 2, pushed |
| Code verified at the end | c18167d |
| After it | documents only: this report, `REGRESSION.md`, `SECURITY_INVARIANTS.md`, `STAGE2_REVIEW.md`, `TEST_PLAN.md`, `IMPLEMENTATION_PLAN.md` |
| Pushed | abcb157, after the report was written |
| Merged, tagged, released | nothing |
| Classical baseline | tag `baseline-classical` untouched; the classical crates changed only where section 8 says |

Commits, oldest first:

| Commit | Subject | Findings |
| --- | --- | --- |
| 5890e74 | Amend section 16.2 rule 1: an inception commits to a kit | AUD-06, E1 |
| fa16a29 | Give the responder a transport only with an authenticated initiator | AUD-01, 02, 03, 04, 11, 12, E2, part of TG-2 |
| 7798c79 | Check the shape of a log page against its place | AUD-05, part of AUD-16 and TG-3 |
| 8176000 | Refuse --cfg fuzzing in every program | AUD-07 |
| e81b6a0 | Take snow 0.10.3 and review the advisory exceptions for Rust 1.87 | AUD-08, AUD-15 |
| 9cd703c | Make no keys when HKDF fails and require hash states that clear themselves | AUD-09, AUD-10 |
| 0c78e1a | State what weak keys and a fetch answer give, and pin the card text | AUD-13, AUD-14, AUD-16 |
| a8905d4 | Replay a second handshake of clatter, with the roles exchanged | TG-1 |
| 6d46c69 | Run a subset of Wycheproof and CCTV on the libraries of the product | TG-4, part of TG-2 |
| e17ad66 | Test the edge cases of signatures, logs and key separation | TG-5 |
| fa2b6ae | Sign what the fuzz targets build and replay the seeds in CI | TG-3 |
| b098bc9 | Check the MSRV on Windows and test the cryptography in release in CI | TG-6 |
| d554c7d | Compare the ProVerif model with the engine and propose what comes next | TG-7 |
| c18167d | Test the count of the initiator's pages and two logs given as one | gaps found by the planted faults of section 10.1 |

## 3. What changed in the API

### 3.1 The responder

Before, `read_message_3`, then `check_payload(own_identity)`, then
`write_message_4`, which returned a `Transport`. The card and the
credential were readable after the second step.

Now each state is reachable only from the one before, and each is consumed
by its step:

| State | What it can do | What it cannot |
| --- | --- | --- |
| `Responder::new(&LocalCredential)` | read message 1, write message 2 | |
| `ResponderAwaitingMessage3` | read message 3, make checks 2 to 5 of section 4.4 and write message 4, in one step | say anything about the payload |
| `ResponderUnconfirmed` | `confirm(first frame)` | send; receive anything else; name the initiator |
| `ResponderConfirmed` | open the initiator's next frames; show the claimed identity, card and credential, under names that begin with `claimed_` | send; give a `Transport` |
| `authenticate(head)` gives `(Transport, AuthenticatedInitiator)` | a session | |
| `answer_behind_log(named, head)` gives `ResponderBehindLog` | send the pages of section 4.8 | receive; name an authenticated initiator |

`AuthenticatedInitiator` has private fields and one constructor,
`authenticate`. The `Transport` and the initiator it belongs to come out of
one call, as two values. Nothing in the types keeps them together
afterwards: a caller with two sessions can pair the transport of one with
the initiator of the other. (An earlier text of this report said it could
not.) On the initiator's side `read_message_4` returns the `Transport`
alone. One value that owns both, for both roles, is a duty of Stage 3
(section 11, item 11).

### 3.2 The local side and the dialed side

- `LocalCredential::new(keys, credential)` holds the local transport
  secret keys and the verified credential that states them, and refuses a
  pair that does not match. Both roles take their identity, keys, card and
  credential from it. The two `own_identity` parameters are gone, and so
  are the card and credential parameters of `write_message_3`.
- `initiator_start(&LocalCredential, &VerifiedCredential)` takes the
  dialed identity and the dialed keys from one verified statement and
  refuses the own identity.

### 3.3 Credentials

- `VerifiedCredential` is a type of its own. `Credential::verify_under`
  and `Credential::issue` are the only functions that make one. A decoded
  `Credential` cannot be dialed.
- `VerifiedCredential::position(&Card)` replaces `match_card` and returns
  `CardPosition`: `AtCard`, `LaterEpoch`, or `OtherKeyState`. The last one
  replaces a `Successor` that the function could not know to be one.
- `Credential::states_card` is the plain comparison that check 4 of
  section 4.4 needs.

### 3.4 Pages and fetch answers

- `LogPage::decode(bytes, PagePlace)` and `LogPage::of_log(log,
  PagePlace)` need the place the page belongs to: `At(from)`,
  `InitiatorFirst`, `InitiatorNext { from, count }` or `Update`.
  `LogPage::new`, which took any events, is gone.
- `FetchKeys::open_answer` reads the position from the request it is given
  and decodes the page for it. `seal_answer` takes the log and builds the
  page for the position of the request.

### 3.5 Other changes

- `Transport` erases both keys on its first failure; every later call is
  `EngineError::Ended`.
- `RecoveryKit::from_secret` and the key derivations of the engine return
  an error where they used to go on with zeros.
- `KeyState` holds the authority keys and the commitment of the head in
  one optional value.
- No longer public: `prologue`, `PROLOGUE_LEN`, `PROTOCOL_NAME`,
  `CipherState`, `Transport::send_state` and `receive_state`,
  `InitiatorReadyForMessage3::handshake_hash`,
  `ResponderReceivedMessage3`, `ResponderChecked`, `FETCH_SALT_LEN`,
  `MLKEM1024_CIPHERTEXT_LEN`. `MessageRandomness` and a chosen fetch nonce
  exist only under `cfg(test)` and `cfg(fuzzing)`.

## 4. What the types guarantee

Each line is something a caller cannot write, with the place that shows
it. The codes are those of `compile_fail` examples in the documentation of
the type, which `cargo test` runs. A stable `rustdoc` checks only that such
an example does not compile; a nightly one also compares the code, and did
on 2026-12-17 (section 10.1).

| Guarantee | Shown by |
| --- | --- |
| A responder cannot send after message 4 and before the first frame opened | `ResponderUnconfirmed`, E0599 |
| It cannot read who the initiator claims to be before that | `ResponderUnconfirmed`, E0599 |
| It cannot take the transport out of either state | `ResponderUnconfirmed`, `ResponderConfirmed`, E0616 |
| A first frame that failed cannot be tried again | `ResponderUnconfirmed`, E0382 |
| A responder cannot send to an initiator whose keys are confirmed and whose credential did not verify | `ResponderConfirmed`, E0599 |
| An `AuthenticatedInitiator` cannot be made from a credential that verified elsewhere | `AuthenticatedInitiator`, E0451 |
| Nothing but `verify_under` and `issue` declares a credential verified | `VerifiedCredential`, E0451 |
| An initiator cannot dial a credential that only decoded | `initiator_start`, E0308 |
| A page cannot be decoded without saying where it was sent | signature of `LogPage::decode` |
| A key state cannot have authority keys without a commitment, or the reverse | `KeyState`, private `Option<Live>` |
| An engine whose hash states do not clear themselves does not compile | constant assertion in `symmetric.rs` and `kit.rs` |

What the types do not guarantee: that the `KeyState` passed to
`authenticate` is the head of the log the responder holds. It is a state of
some valid log of that identity, because nothing else makes a `KeyState`,
and the credential verifies under it. Which log, and whether the record is
in conflict, only the holder of the record knows (section 11).

## 5. The amendment of the specification

Section 16.2 rule 1 requires, in addition, "a commitment that is not all
zero". ADR 0020 gives the reason and the consequences. It is the only
normative change; `PROTOCOL.md` lists it under its status line, and the
vector files and their digests are the same as before.

With it, zero authority keys, a zero commitment and abandonment go
together in every state of a valid log, and the abandonment of section 16.4
is the only way to reach them. The product and the lab's model refuse the
inception of experiment E1. No identity that any builder could have made is
affected.

Nothing else in the specification was found to need a change during this
stage, and none was applied. One question already recorded at the end of
Stage 2 stays open for the owner: what a page does for a log whose head has
sequence number 2^64 - 1 (`STAGE2_REVIEW.md` section 5). It needs 2^64
events and blocks nothing.

## 6. Experiments E1 and E2

Both were run by the auditor on 79cf344 and passed there, which means that
they showed the problem. The tree they ran in is kept with the audit
report (`experiments/tree`, `experiments/README.md`).

| | On 79cf344 | Now |
| --- | --- | --- |
| E1: an inception with a zero commitment, signed by its own keys | accepted; a state that is abandoned and has authority keys | refused with `LogError::Abandonment`. Test `an_inception_that_commits_to_nothing_is_refused`, `crates/monolith-identity/src/v1/tests.rs` |
| E2: an attacker with the initiator's X25519 secret, its card and its credential, and no ML-KEM secret | the responder reads the victim's identity and holds a transport that encrypts | message 3 still passes, as it must: nothing in it can show that the ML-KEM key is missing. The responder then has a `ResponderUnconfirmed`. The attacker cannot read message 4, and nothing the test sends confirms: made-up bytes, message 4 sent back, two first frames of the victim's own sessions. Test `with_x25519_broken_an_impersonator_of_the_initiator_is_never_confirmed`, `crates/monolith-session/src/v1/tests.rs` |

## 7. Findings

States: RESOLVED, the problem is gone and a test or a build shows it;
MITIGATED, reduced, with a residual that is stated; DOCUMENTED, a property
of the design that stays and is now stated; DEFERRED; REJECTED; OPEN. "S3"
says what Stage 3 has to do with it. The decision of each finding gives
its reason.

| Finding | Severity | State | Commit | Left to Stage 3 |
| --- | --- | --- | --- | --- |
| AUD-01 | medium | RESOLVED | fa16a29 | the right head, the record's checks |
| AUD-02 | low | RESOLVED | fa16a29 | nothing |
| AUD-03 | low | RESOLVED | fa16a29 | the head is still the head, no conflict |
| AUD-04 | low | RESOLVED in the API | fa16a29 | rule 2 of section 11.6 |
| AUD-05 | low | RESOLVED for the primitive | 7798c79 | the right place, the events of a connection |
| AUD-06 | low | RESOLVED | 5890e74 | nothing |
| AUD-07 | low | RESOLVED | 8176000 | nothing |
| AUD-08 | low | RESOLVED | e81b6a0 | removes `snow` |
| AUD-09 | informational | RESOLVED | 9cd703c | nothing |
| AUD-10 | informational | MITIGATED | 9cd703c | nothing |
| AUD-11 | informational | RESOLVED | fa16a29 | closes the stream |
| AUD-12 | informational | RESOLVED | fa16a29 | nothing |
| AUD-13 | informational | DOCUMENTED | 0c78e1a | nothing |
| AUD-14 | informational | DOCUMENTED | 0c78e1a | nothing else in an answer |
| AUD-15 | informational | RESOLVED, documents only | e81b6a0 | nothing |
| AUD-16 | informational | DOCUMENTED, page errors RESOLVED | 0c78e1a, 7798c79 | nothing |
| TG-1 | test gap | RESOLVED | a8905d4 | nothing |
| TG-2 | test gap | RESOLVED, one path DOCUMENTED | fa16a29, 6d46c69 | nothing |
| TG-3 | test gap | RESOLVED, a campaign DEFERRED | fa2b6ae, 7798c79 | nothing |
| TG-4 | test gap | RESOLVED | 6d46c69 | nothing |
| TG-5 | test gap | RESOLVED | e17ad66 | nothing |
| TG-6 | test gap | RESOLVED | b098bc9 | nothing |
| TG-7 | test gap | DOCUMENTED, new models DEFERRED | d554c7d | nothing |

Where section 10.1 lists a planted fault for a finding, the tests named
there fail without the fix.

### AUD-01 (medium): transport and claimed identity before key confirmation

- State: RESOLVED.
- Decision: the responder's states of section 3.1. The audit proposed one
  confirmation state that then gives the transport with the card and the
  credential. This goes one step further: confirmed keys are not an
  authenticated identity, so the transport comes only after the credential
  verified too.
- Files: `crates/monolith-session/src/v1/handshake.rs`.
- Tests: the one of E2;
  `only_the_initiator_s_first_frame_of_this_session_confirms`;
  `the_confirming_frame_is_kept_and_the_next_ones_follow`;
  `confirmed_keys_are_not_an_authenticated_identity`;
  `an_abandoned_initiator_is_not_authenticated`;
  `an_initiator_behind_its_own_log_gets_pages_and_no_session`; the
  `compile_fail` examples; the fuzz target `v1_handshake_responder`.
- Residual: `ResponderConfirmed` shows the claimed identity, card and
  credential, because the caller needs the identity to take the pages. The
  names and the documentation say that it is a claim.
- S3: passes the right head, makes the checks of section 11.

### AUD-02 (low): responder identity passed twice

- State: RESOLVED.
- Decision: two values that must be equal are one. The identity is taken
  once, from the `LocalCredential`, goes into the prologue, and is kept for
  check 5.
- Files: `handshake.rs`.
- Tests: `the_responder_checks_the_payload_of_message_3`;
  `a_message_1_for_another_identity_or_other_keys_fails`.
- Residual: none known. S3: none.

### AUD-03 (low): dialed identity and keys as separate parameters

- State: RESOLVED.
- Decision: `VerifiedCredential` for the dialed side, `LocalCredential`
  for the own side, the own identity refused. An identity and keys that
  come out of one signed statement cannot be paired wrongly, and the
  contact store needs the same type.
- Files: `handshake.rs`, `crates/monolith-protocol/src/v1/credential.rs`.
- Tests: `an_initiator_does_not_dial_its_own_identity`;
  `a_local_credential_states_the_local_transport_keys`; the `compile_fail`
  example of `initiator_start`.
- Residual: a `VerifiedCredential` says that a credential verified under a
  key state when it was made. It does not say that the state is still the
  head.
- S3: the rest of check 1 of section 4.4: the state is the head of the log
  held, and the contact is not in conflict.

### AUD-04 (low): a successor reported without rule 2

- State: RESOLVED in the API; the check itself belongs to Stage 3.
- Decision: the function cannot know whether the card's key state is an
  event of the log, so it no longer says so. `OtherKeyState` is neither a
  successor nor a refusal, and its documentation says what decides.
- Files: `credential.rs`.
- Tests: `credentials_are_judged_against_the_card`;
  `the_responder_wants_the_credential_at_the_card_s_position`.
- Residual: a caller can still read `OtherKeyState` wrongly. It has to
  write that in a match arm.
- S3: rule 2 of section 11.6 with the log the contact store holds.

### AUD-05 (low): the shape of a page not checkable

- State: RESOLVED for the primitive.
- Decision: the place is a parameter of the only decoder, and one function
  gives the shape for the sender and the receiver. The `expect_shape` that
  the audit proposed is a call that can be forgotten.
- Files: `crates/monolith-protocol/src/v1/page.rs`,
  `crates/monolith-session/src/v1/fetch.rs`.
- Tests: `a_page_asked_for_holds_every_event_it_can`;
  `the_pages_of_the_initiator_are_its_last_64_events_once_each`;
  `a_later_page_of_the_initiator_keeps_its_count_and_its_step`;
  `an_update_holds_the_last_seven_events`;
  `every_page_asked_for_at_the_head_goes_forward`;
  `a_page_at_the_end_of_the_numbers_has_a_shape`;
  `an_answer_holds_the_page_its_request_asks_for`; the fuzz targets
  `v1_log_page` and `v1_fetch`.
- Residual: the decoder can check the shape only against the count the page
  itself states.
- S3: passes the right place, counts the events of a connection, and
  compares the count with what it holds (section 17).

### AUD-06 (low): an inception that commits to nothing

- State: RESOLVED by the amendment of section 5, the check and the test.
- Decision: the clause the audit proposed. The two parts of the key state
  that must be present together are one optional value, so that the state
  the rule forbids cannot be built by another path either.
- Files: `docs/PROTOCOL.md`, `docs/adr/0020-inception-commits-to-a-kit.md`,
  `crates/monolith-identity/src/v1/event.rs`,
  `research/pq-lab/src/hybrid.rs`.
- Tests: E1; `authority_keys_commitment_and_abandonment_go_together`;
  `research/pq-lab/tests/protocol_vectors.rs`; the fuzz target
  `v1_key_event`, seed `built_inception_to_nothing.bin`.
- Residual: none known. S3: key states can be stored; the rule was decided
  before any exists.

### AUD-07 (low): `cfg(fuzzing)` refused only in the CLI

- State: RESOLVED.
- Decision: both fixes the audit offered, because each has a gap: a
  feature can be switched on from a command line, and a guard per program
  can be forgotten in a new one. `monolith-session`, on which
  every program depends, refuses the configuration unless its feature
  `fuzz-harness` is on; only `fuzz/Cargo.toml` turns it on, and alone it
  adds nothing. Each program also refuses the configuration itself.
- Files: `crates/monolith-session/src/lib.rs`,
  `crates/monolith-desktop/src/main.rs`, `crates/monolith-cli/src/main.rs`,
  `tests/fuzzing-refused.sh`, `.github/workflows/ci.yml`.
- Tests: the script makes the four builds and checks which guard refused
  each; `no_program_can_be_built_with_the_configuration_of_the_fuzz_targets`
  in `crates/monolith-core/tests/structure.rs`.
- Residual: whoever changes the source can remove a guard. S3: none.

### AUD-08 (low): stale reason for the ignored `snow` advisory

- State: RESOLVED.
- Decision: `snow` 0.10.3, which fixes RUSTSEC-2026-0626, and the
  exception is gone. It stays until Stage 3 removes it. The other
  exceptions that named Rust 1.85 were reviewed: two stay, for reasons that
  are true with Rust 1.87 (`deny.toml`, `.cargo/audit.toml`).
- Files: `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`, `deny.toml`,
  `.cargo/audit.toml`, `docs/DEPENDENCIES.md`.
- Tests: the classical handshake vectors and the whole classical suite with
  the new version; `cargo deny check`; `cargo audit`.
- Residual: `snow` keeps a second copy of each cipher key that it does not
  clear. It leaves with the classical session. The lab keeps 0.10.0, the
  version that wrote the historical vectors, and is not distributed.
- S3: removes `snow`.

### AUD-09 (informational): an HKDF failure would give known keys

- State: RESOLVED.
- Decision: the derivation returns an error and no kit, and the one of the
  engine does the same. The branch cannot be reached, but what it did if
  it were was a known key. The wrong comment is gone.
- Files: `crates/monolith-identity/src/v1/kit.rs`,
  `crates/monolith-session/src/v1/symmetric.rs`.
- Tests: `an_expansion_that_fails_gives_no_keys`, which asks for more than
  HKDF can give. In the kit the length is fixed and the error cannot be
  provoked; the type of the function shows that no key follows one.
- Residual: none known. S3: none.

### AUD-10 (informational): HMAC and HKDF state not cleared

- State: MITIGATED.
- Decision: the `zeroize` feature of `sha2` is on for the workspace, and a
  constant assertion that `Sha256` clears itself on drop makes identity and
  session fail to compile without it. The audit proposed the feature of
  `hmac`; the source of `hmac` 0.13.0 shows that it enables nothing that
  `sha2` does not.
- Files: `Cargo.toml`, `kit.rs`, `symmetric.rs`,
  `docs/CRYPTOGRAPHY.md` section 8.
- Tests: the assertion; with the feature removed, `monolith-identity` does
  not compile (E0277).
- Residual: `hmac` and `hkdf` leave on the stack the key block of an HMAC,
  the inner hash, and inside HKDF the pseudorandom key and the previous
  output block. No feature clears them. It matters to an adversary who
  reads the memory of the process. S3: none.

### AUD-11 (informational): a transport usable after a failed frame

- State: RESOLVED.
- Decision: optional in the audit; taken because the specification ends the
  session there and the change is small.
- Files: `handshake.rs`.
- Tests: `a_transport_message_that_does_not_open_ends_the_session`;
  `a_transport_ends_at_the_last_nonce`.
- Residual: none known. S3: closes the stream on the error.

### AUD-12 (informational): randomness before parsing, unused bytes

- State: RESOLVED.
- Decision: each step draws after its message passed every check, and
  message 4 draws the 32 bytes it uses.
- Files: `handshake.rs`.
- Tests: none observes the order of the draw; it is visible in
  `read_message_1_with` and `read_message_3_with`, where the random source
  is a closure called after the checks. The vectors pin the bytes used.
- Residual: none. S3: none.

### AUD-13 (informational): degenerate post-quantum keys accepted

- State: DOCUMENTED.
- Decision: no code. The standards accept such keys, a list of bad keys is
  never complete, and the owner of a key can give up its secret half more
  simply. The threat model says whom it weakens.
- Files: `docs/THREAT_MODEL.md`, adversary U.
- Tests: `degenerate_post_quantum_keys_pass_the_checks_of_the_standards`
  pins that Monolith makes the checks of the standards.
- Residual: an identity or a session with a party that made its keys so
  rests on X25519 or Ed25519 alone, and its peers are not told. S3: none.

### AUD-14 (informational): fetch answers and card holders

- State: DOCUMENTED.
- Decision: no code. Section 18 was accepted with this property.
- Files: `docs/THREAT_MODEL.md` section 9.
- Tests: `an_answer_opens_only_for_its_request_and_its_credential`.
- Residual: as stated there: no confidentiality against a holder of the
  card, no forward secrecy, no authentication of the sender.
- S3: puts nothing else in an answer.

### AUD-15 (informational): documentation drift

- State: RESOLVED. This one was about documents only.
- Decision: versions, `unsafe` counts and minimum Rust versions corrected.
- Files: `docs/DEPENDENCIES.md`, compared with `Cargo.lock` by a script
  that is not part of the repository.
- Residual: nothing keeps the file in step but review. S3: the same work
  when dependencies change.

### AUD-16 (informational): card text and encoding notes

- State: DOCUMENTED; the order of the page errors RESOLVED.
- Decision: the lower-case prefix and the capability of zeros stay. Section
  11.3 accepts letters in either case, and a rule against one capability
  value would be a new rule. `LogPage::decode` reads the suite before the
  number of events. The test counts the spare bits right.
- Files: `page.rs`, `crates/monolith-protocol/src/v1/tests.rs`.
- Tests: `card_text_is_parsed_as_specified`;
  `a_capability_of_zeros_is_a_capability`;
  `malformed_pages_are_refused_before_any_signature`.
- Residual: none known. S3: none.

### TG-1: one hybrid vector, one value of `m`

- State: RESOLVED.
- Decision: a second handshake by `clatter` 2.3.0 with the parties in each
  other's role, other ephemeral keys and three different encapsulation
  inputs. The audit also proposed payloads of other lengths. The pattern
  has none: the payloads of messages 1, 2 and 4 are empty and that of
  message 3 has one length.
- Files: `research/pq-lab/xcheck/src/main.rs`,
  `research/pq-lab/results/vectors/clatter-v1-exchanged.txt`.
- Tests:
  `the_recorded_handshake_with_roles_exchanged_replays_byte_for_byte`.
- Residual: both vectors come from one implementation, and which pattern,
  prologue and payloads it ran was this project's choice. The second one is
  not normative. S3: none.

### TG-2: paths never reached

- State: RESOLVED for three, DOCUMENTED for one.
- Decision: invalid static keys in message 3, the end of the counter
  through `Transport`, and an initiator with the responder's own identity
  have tests. A zero X25519 result cannot be reached: the keys that would
  give one fail section 10.2 first. The comment on `TransportSecretKeys::dh`
  says why, and the check stays.
- Tests: `invalid_static_keys_in_message_3_are_refused`;
  `a_transport_ends_at_the_last_nonce`;
  `the_responder_checks_the_payload_of_message_3`.
- Residual: the branch for a zero result is not tested. S3: none.

### TG-3: limits of the fuzz targets, and CI

- State: RESOLVED, with a campaign DEFERRED.
- Decision: `v1_key_event` and `v1_credential` build and sign their input
  from a short recipe and compare the outcome with the rules written a
  second time. `v1_card` and `v1_kit` add the check bytes. `v1_log_page`
  and `v1_fetch` build pages of every shape, up to 8 events. CI replays
  every committed seed and audits the lock file of the fuzz project.
- Files: `fuzz/fuzz_targets/v1_*.rs`, `fuzz/seeds/`,
  `crates/monolith-session/src/v1/seeds.rs`, `tests/fuzz-seeds.sh`,
  `.github/workflows/ci.yml`, `fuzz/README.md`.
- Evidence: with one rule removed from each of the event, credential and
  card checks, the committed seeds alone failed. Short runs under the
  address sanitizer found nothing (`fuzz/README.md`).
- Residual: the oracles were written by the same people from the same
  reading of the specification. The 10 minutes per target of Stage 2 have
  not been repeated on the changed targets.
- S3: none; the campaign is in section 10.

### TG-4: external vectors outside the product's tests

- State: RESOLVED.
- Decision: a script takes a subset of the pinned Wycheproof and CCTV
  files, and the product's tests run it on the library versions of the
  product. All 2949 cases ran once on the same versions, on 2026-12-17,
  without a disagreement. The threat model says in which sense each set of
  vectors is independent.
- Files: `research/pq-lab/vectors/subset.py`,
  `research/pq-lab/results/vectors/external-*.txt`,
  `crates/monolith-identity/src/v1/external.rs`,
  `crates/monolith-session/src/v1/external.rs`,
  `docs/THREAT_MODEL.md` section 12.1.
- Tests: the nine tests of the two modules.
- Residual: the vectors for events, credentials, cards, kits and the fetch
  come from the lab, other code by the same people. An error in their
  reading of the specification would be in both. S3: none.

### TG-5: identity edge cases

- State: RESOLVED.
- Decision: tests only. Every case was refused already; now tests hold it.
- Tests, in `crates/monolith-identity/src/v1/`:
  `an_ed25519_r_of_small_order_or_not_canonical_is_refused`;
  `a_malformed_ml_dsa_half_in_a_composite_is_refused`;
  `a_log_with_a_gap_or_an_event_of_another_identity_is_refused`;
  `keys_that_share_one_component_are_refused`;
  `a_sequence_number_past_the_last_is_refused`.
- Residual: none known. S3: none.

### TG-6: platforms and profiles

- State: RESOLVED in the workflow, run locally on Windows and passed in
  the CI (section 10).
- Decision: a check of the workspace with Rust 1.87 on Windows, and the
  tests of identity, protocol and session in the release profile. The whole
  workspace in release, or the whole suite with 1.87 on Windows, would cost
  the CI a build each for code that the other jobs already run.
- Files: `.github/workflows/ci.yml`.
- Residual: the release profile is tested on one platform in CI. S3:
  review when the programs link the layer.

### TG-7: limits of the formal model

- State: DOCUMENTED; new models DEFERRED.
- Decision: the results now say which queries carry over to the engine. In
  the model the responder accepts after the first frame; the engine now
  does too, by its types, so that difference is gone. The identity layer,
  the transcript hash, the prologue, several parties, later compromise and
  equivalence are outside the model, and five later models are proposed.
- Files: `research/pq-lab/formal/RESULTS.md`, `docs/THREAT_MODEL.md`
  section 12.1.
- Evidence: a comparison by reading. ProVerif was not run.
- Residual: no result of the model says anything about an identity's log,
  rotation, recovery or first contact. S3: none.

## 8. Dependencies

| Package | Before | Now | Why |
| --- | --- | --- | --- |
| `snow` | 0.10.0 | 0.10.3 | AUD-08 |
| `sha2`, feature `zeroize` | `monolith-session` only | the workspace | AUD-10 |
| `pin-project-lite` in `fuzz/Cargo.lock` | 0.2.17, yanked | 0.2.19 | TG-3, the lock is now audited |

No dependency was added. No `unsafe` was added: the workspace forbids it
(`Cargo.toml`, `unsafe_code = "forbid"`). The classical code changed in
`crates/monolith-desktop/src/main.rs` (the guard of AUD-07), in the
sentence of the guard of `monolith-cli` and in one structure test.

## 9. What became simpler

- The responder has as many states between message 2 and the transport as
  before, three, but the last two are now the two conditions of section
  4.9. Reading message 3 and writing message 4 were three calls and are
  one.
- The two parameters for the own identity and the two for the payload of
  message 3 are gone, and the two for the dialed side are one. What could
  be paired wrongly arrives as one value.
- One function gives the shape of a page for every place and both
  directions.
- "Abandoned" has one definition.
- Thirteen items are no longer public (section 3.5).

Not simplified, on purpose: the responder's ephemeral ML-KEM key of message
2 is still sent, checked and hashed though no secret comes from it, because
it belongs to the pattern that `clatter` ran and to the message format; the
token steps stay written out, without an interpreter; and the classical
session was left alone.

## 10. Checks

### 10.1 Run locally

On c18167d, Windows x86_64, Rust 1.95.0 unless stated, on 2026-12-17, two
build jobs and two test threads, the machine shared with other work.

| Check | Result |
| --- | --- |
| `cargo fmt --all --check` | passes |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | no warning |
| `cargo test --workspace --locked --jobs 2 --no-fail-fast -- --test-threads=2` | 1518 passed, 0 failed, 3 ignored, in 18 minutes. The three are ignored at the baseline too: two need the private Tor network, one is a measurement |
| of these, the tests in the `v1` modules | `monolith-identity` 55, `monolith-protocol` 21, `monolith-session` 52 |
| `cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS=-D warnings` | passes |
| `cargo +1.87 check --workspace --all-targets --locked` | passes |
| `cargo test --release --locked -p monolith-identity -p monolith-protocol -p monolith-session` | 571 passed, 0 failed |
| `bash tests/fuzz-seeds.sh` | 30 targets, every committed seed, no failure |
| `bash tests/fuzzing-refused.sh` | four builds, each refused by the guard expected |
| `cargo deny check`; `cargo audit`; `cargo audit --file fuzz/Cargo.lock` | pass; the exceptions are those of section 12 |
| `cargo build --locked -p monolith-desktop -p monolith-cli` | builds: the classical product |
| `cargo +nightly test --doc -p monolith-session -p monolith-protocol`, which compares the error codes | passes (on d554c7d; c18167d changes tests only) |
| `research/pq-lab`: `cargo test --release --locked` | 87 passed, 0 failed (on d554c7d, the same tree there) |
| The normative vectors | the files are unchanged since 79cf344; the tests that replay them are in the workspace run |

The workspace tests also passed on d554c7d, with the same numbers.

Planted faults: in a copy of the repository, one rule at a time was removed
and the `v1` tests of the crate that owns it were run. These are the rules
this stage wrote or moved, not a mutation campaign. Of 24, 20 were found at
once. Three were not, and each has a test since c18167d, with which it is
found; they are marked. One cannot be found, because the check is a second
one.

| Rule removed | Found by |
| --- | --- |
| AUD-01: the first frame must open | `only_the_initiator_s_first_frame_of_this_session_confirms`, the test of E2 |
| AUD-01: the credential states the keys Noise received | `the_responder_checks_the_payload_of_message_3` |
| Check 4: the card and the credential agree | `the_responder_checks_the_payload_of_message_3`, `the_responder_wants_the_credential_at_the_card_s_position` |
| Check 3: no capability in message 3 | nothing: the card has 145 bytes there, and one with a capability has 161, so it does not decode. The check repeats the specification |
| Section 4.8: an abandoned identity is not answered | `an_abandoned_initiator_is_not_authenticated` |
| Section 4.8: the state named is before the head | `an_initiator_behind_its_own_log_gets_pages_and_no_session` |
| Section 4.8: the credential verifies under the state named | the same |
| Section 4.8: both states are of one identity | the same, since c18167d |
| AUD-02: check 5, not the own identity | `the_responder_checks_the_payload_of_message_3` |
| AUD-03: a local credential states the local keys | `a_local_credential_states_the_local_transport_keys` |
| AUD-03: the own identity is not dialed | `an_initiator_does_not_dial_its_own_identity` |
| AUD-04: another key state is not a later epoch | `credentials_are_judged_against_the_card` |
| AUD-04: an older epoch is refused | the same |
| AUD-04: a card of another identity is refused | the same |
| AUD-05: a page has the shape of its place | four tests of `monolith-protocol::v1` |
| AUD-05: an answer is decoded for the position asked | `an_answer_holds_the_page_its_request_asks_for` |
| AUD-05: the initiator starts 64 events before its count | three tests of `monolith-protocol::v1` |
| AUD-05: a later page is 8 events after the one before | `a_later_page_of_the_initiator_keeps_its_count_and_its_step` |
| AUD-05: a later page keeps the count | the same, since c18167d |
| AUD-05: no page follows the last event | the same, since c18167d |
| AUD-06: an inception commits to something | E1 |
| AUD-11: a failure to seal ends the session | `a_transport_ends_at_the_last_nonce` |
| AUD-11: a failure to open ends the session | the same, `a_transport_message_that_does_not_open_ends_the_session` |
| AUD-16: the suite of a page is read | `malformed_pages_are_refused_before_any_signature` |

### 10.2 Not run, with the command

Nothing here is claimed as done. The CI, which this list named while nothing
was pushed, passed afterwards on abcb157 with the new jobs `test-release`,
`msrv-windows`, the seed replay and the audit of the fuzz lock, and with the
workspace tests on Linux (run 50060124453, 15 jobs of 15).

| Check | Why not | Command |
| --- | --- | --- |
| 10 minutes per fuzz target | no intensive campaign on a shared machine | in `fuzz/`: `cargo +nightly fuzz run <target> corpus/<target> seeds/<target> -- -malloc_limit_mb=64 -timeout=5 -max_total_time=600` for each `v1_*` target |
| Time, memory and binary size | no performance measurement on a shared machine | `REGRESSION.md` section 3 |
| New ProVerif or Tamarin models | not authorized for this stage | `research/pq-lab/formal/RESULTS.md`, "Proposals for a later campaign" |
| Constant time and fault injection | no tool or method in the project | `THREAT_MODEL.md` section 12.1 |

### 10.3 For a reviewer who wants to check the fixes

1. The counterexamples on the old code: in the audit's
   `experiments/tree`, the two commands of `experiments/README.md`.
2. The same attacks on this branch:

       cargo test --locked --jobs 2 -p monolith-identity --lib an_inception_that_commits_to_nothing -- --test-threads=2
       cargo test --locked --jobs 2 -p monolith-session --lib with_x25519_broken -- --test-threads=2

3. What must not compile:

       cargo test --locked --jobs 2 -p monolith-session --doc v1 -- --test-threads=2

   With `cargo +nightly` the error codes are compared too. To see an error
   itself, take the `compile_fail` mark off an example in `handshake.rs`.
4. The refused builds: `bash tests/fuzzing-refused.sh`. Taking either
   guard out makes it fail.
5. The seeds: `bash tests/fuzz-seeds.sh`, with a nightly toolchain.
6. The vectors: `docs/vectors/` is byte for byte what it was at 79cf344
   (`git diff 79cf344 -- docs/vectors` is empty). `STAGE2_REVIEW.md`
   section 3 says how to write them again; `clatter-v1-exchanged.txt` is
   written by the mode `v1-exchanged` of `xcheck`
   (`research/pq-lab/README.md`).
7. The external cases, all of them instead of the subset:
   `research/pq-lab/vectors/subset.py --all`, then the tests `external` of
   the two crates; `git checkout` brings the subset back.
8. The one change of the specification: `git diff 79cf344 --
   docs/PROTOCOL.md`.

Questions this report cannot answer and a reviewer can: whether the order
of checks in `read_message_3_with` matches section 4.4 in another reader's
eyes; whether `claimed_*` on `ResponderConfirmed` shows more than the page
taking of section 4.7 needs; whether a caller could use `ResponderBehindLog`
for anything but section 4.8.

## 11. What Stage 3 must do

These are the checks that need the responder's or the initiator's own
record. The engine does not make them and does not say that it did.

1. Before dialing: the key state of the dialed credential is still the head
   of the log held, and the contact is not in conflict (section 4.4, check
   1).
2. After message 4, as the responder: take the initiator's pages with
   `PagePlace::InitiatorFirst` and `next_of_initiator`, read every page and
   verify every event whatever is held, and only then call `authenticate`
   with the head that results from the own log of that identity, not from
   the pages alone (sections 4.7 and 17.2, S79, S81).
3. Refuse a record in conflict before `authenticate` and before
   `answer_behind_log` (section 11.6 rule 1, S76), and give
   `answer_behind_log` a state of the same log that its head ends.
4. Decide rule 2 of section 11.6 for `CardPosition::OtherKeyState` with the
   log held. Until then it is not a successor.
5. Count the events of a connection, and compare the count of a page with
   the log held (section 17).
6. End the connection on every error, with the same close and after the
   same work; timeouts for `ResponderAwaitingMessage3`,
   `ResponderUnconfirmed` and `ResponderConfirmed`.
7. Parse the frames: `confirm` and `open_next` take the ciphertext without
   its length field and give the plaintext of one frame.
8. Put nothing in a fetch answer but the log and the credential.
9. Remove the classical session, `snow` and its vectors' driver at one
   switch, with no mode that speaks both (`DESIGN_QUESTIONS.md` section
   17.9).
10. Write the row per test of the classical suite (`REGRESSION.md` section
    1) and take the measurements of its section 3.

The final review of this stage (2026-12-17) found this list incomplete for
the scope it states. These belong to it too:

11. One value that owns the transport and the verified credential of the
    peer it belongs to, for both roles, with no access that could pair them
    anew (section 3.1; the session of PROTOCOL.md section 7).
12. Message 3 only after the responder was admitted against the record as it
    is after message 2, held by the types and not by a comment (section 4.4,
    check 3; S50, S51).
13. After `authenticate`: the standing, the budgets and what the credential
    changes (section 6.2). An `AuthenticatedInitiator` is not an admitted
    peer.
14. Before the initiator is authenticated, only a conflict mark or the
    abandonment of an identity held may change; the pages and the credential
    are durable before the admission; an abandonment is stored, marked,
    withdraws the sessions and ends the connection without a check of the
    credential (sections 4.7, 16.3 and 16.4).
15. A fetch answer is checked against the identity expected and then against
    the card before it is stored or dialed. An answer that opens proves
    neither (sections 11.6, 17.2 and 18.4).
16. The responder's side of the fetch: the current credential and the one
    retired last, at most 8 answers on a stream, a request told from a
    message 1, the length checked before anything is read, the timeout
    (sections 18.2 to 18.5).
17. The pages for an initiator behind its log: LogPage alone, at most 64
    events, then Close; the initiator takes them only while it restores, as
    the first frames (section 4.8).
18. A stored `KeyState` is made again from the stored events. A decoder for
    it would be a decision of its own (section 16.3, S81).
19. `KitSheet::matches_head` before a rotation with a kit read from its QR
    code: `KeyEvent::rotation` compares the commitment, not the number and
    the digest (section 16.4, step 1).

## 12. Residual risks

- The vectors of the log, the credential, the card, the kit and the fetch
  and the code they test come from one reading of the specification
  (TG-4).
- The identity layer has no formal model (TG-7).
- `hmac` and `hkdf` leave key material on the stack (AUD-10), and values of
  `ml-kem` and `ml-dsa` that are `Copy` leave copies (`CRYPTOGRAPHY.md`
  section 8).
- The classical product still uses `snow`, which keeps an uncleared copy of
  a cipher key, until Stage 3. The owner decided on 2026-12-05 that no
  build of the classical product is distributed.
- `quick-xml` and `ttf-parser` keep their advisory exceptions, reviewed and
  due again on 2027-01-15. So do `zvariant`, `zvariant_derive` and
  `zbus_names` under the accessibility bridge: no vulnerability is known,
  they are unmaintained, and what replaces them needs Rust 1.89, as before.
  `deny.toml` gives each reason.
- A party that makes weak keys on purpose weakens what its peers have with
  it (AUD-13).

## 13. Conclusion

- **Implementation.** Complete for the scope of Stage 2.1. Every finding
  and every test gap has a decision, and the ones that asked for code have
  it.
- **Local criteria.** The sixteen acceptance criteria of the stage are met as
  far as a local run can show (the table below).
- **CI.** The whole workflow passed on the pushed branch at abcb157 (run
  50060124453, 15 jobs of 15).
- **Independent audit.** Started and not finished. On 2026-12-17 the owner
  accepted that it stays partial. The branch can be reviewed from c18167d or
  its documents-only successors with the evidence of section 10.3.
- **Stage 3.** Authorized by the owner on 2026-12-17
  (`IMPLEMENTATION_PLAN.md`). Section 11 is the list it has to satisfy, with
  the additions of the final review.

| Criterion | Where it is shown |
| --- | --- |
| 1. AUD-01 solved by invariants the API enforces | sections 3.1 and 4 |
| 2. E2 a permanent test | section 6 |
| 3. AUD-02 solved | section 7 |
| 4. AUD-03 and AUD-04 present nothing as verified that is not; what is left to Stage 3 is explicit | sections 3.2, 3.3, 4 and 11 |
| 5. AUD-05 solved in the primitives | section 7 |
| 6. AUD-06 solved by amendment, code and tests | section 5 |
| 7. E1 a permanent test | section 6 |
| 8. AUD-07 solved and checked | section 7; `tests/fuzzing-refused.sh` |
| 9. A documented decision for every other finding | section 7 |
| 10. TG-1 to TG-7 examined | section 7 |
| 11. The normative vectors pass | section 10.1 |
| 12. The workspace compiles with Rust 1.87 | section 10.1, on Windows |
| 13. The mandatory local tests pass | section 10.1 |
| 14. No `unsafe` | forbidden by the workspace; section 8 |
| 15. The classical product still builds | section 10.1 |
| 16. Nothing of Stage 3 | section 1; the diff since 79cf344 |
