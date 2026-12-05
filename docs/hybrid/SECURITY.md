# Monolith Protocol v1: security analysis (hybrid design)

Status: design, 2026-12-05, branch `design/hybrid-protocol`. It analyzes
`PROTOCOL.md` beside this file. Nothing here is implemented yet, and
nothing here is a proof. "The classical baseline" is the unreleased
design of `docs/PROTOCOL.md` that this protocol replaces (ADR 0016).

Why: the statements of NSA and NCSC of 2026-12-02 and 2026-12-03 leave
open whether 256-bit elliptic curves are weaker than assumed. They are
the reason for a precautionary revision, not evidence that X25519 or
Ed25519 is broken (`docs/POST_QUANTUM_RESEARCH.md` section 1). The design
assumes neither family broken and depends on neither holding.

Every statement carries one of these labels:

- **Fact**: read at a primary source (section 12 of
  `docs/POST_QUANTUM_RESEARCH.md`, and the sources of section 11 here).
- **Measured**: produced by `research/pq-lab`, with the test or program
  named. A passing test shows that the model behaves as the design says;
  it shows nothing about the cryptography.
- **Argued**: a reasoned claim with its assumptions stated, not proved.
- **Design**: a decision of this design.
- **Open**: not settled here.

## 1. Adversaries

1. **Algorithmic compromise of a family.** The adversary can solve the
   hard problem of X25519, Ed25519, ML-KEM or ML-DSA for any key it sees,
   in real time. The lab models it with oracles that give out the secret
   behind any public key of a broken family (`src/oracle.rs`).
2. **Key compromise.** The adversary holds specific secret keys: stolen
   transport keys, current authority keys, next authority keys, a backup,
   or the whole device.
3. **Implementation compromise.** A flaw in one implementation: a side
   channel, a wrong result, a skipped check. Against confidentiality and
   authenticity it acts like the compromise of the keys it touches, or of
   the family if it is systematic; a hybrid does not protect against a
   flaw in the code that combines the halves (the Noise engine, the
   composite verifier, the bundle checks).
4. **Tor.** Passive: Tor's own asymmetric cryptography is broken and the
   adversary sees everything Tor carries. Active: the adversary controls
   the transport: it drops, delays, reorders, replays, injects and
   redirects streams, including to onion services of its own.

## 2. Assumptions

- **Argued.** Noise's MixKey is HKDF keyed by the chaining key; mixing an
  X25519 result and an ML-KEM secret into one chain yields keys that are
  pseudorandom if either input is (a dual-PRF argument, the one RFC 9954
  makes for TLS). The PQNoise paper proves its KEM patterns in the fACCE
  model and states that the proof covers hybrid PQNoise protocols in
  general. No proof of this exact hybrid XK exists (Fact: none found).
- **Argued.** The transcript hash binds every public key and ciphertext:
  `e` keys and `ekem` ciphertexts by MixHash, `s` keys and `skem`
  ciphertexts by EncryptAndHash, the pre-message keys by MixHash, the
  prologue (version, suite, responder identity) first. This is what an
  X-Wing style combiner would add by hashing the ciphertext and keys.
- **Fact.** RFC 10073: the composite is EUF-CMA if either component is
  and SHA-512 is collision resistant; SUF-CMA is not claimed.
- **Fact.** FIPS 203 implicit rejection: a wrong ciphertext gives a
  pseudorandom secret, not an error; the lab's engines fail at the next
  AEAD check (Measured, `tests/hybrid_transcript.rs`).
- **Design.** SHA-256 for commitments and digests: collision resistance
  of 128 bits, second preimage 256 (Grover halves both against a quantum
  adversary to 85 and 128 bits respectively).

## 3. Properties under compromise

Rows are scenarios, columns properties. "holds" means as the design
claims it; "lost" means the adversary of the row defeats it. Evidence:
L = the lab's compromise matrix (`results/matrix-hybrid.txt`, construction
"Protocol v1 hybridXK ML-KEM-1024, hybrid card ML-DSA-87", properties
checked by `tests/matrix.rs`), T = a named test, A = argued.

Properties:

- **C**: confidentiality of messages, live and recorded.
- **Hp**: the initiator's identity hidden from a passive recorder.
- **Ha**: the initiator's identity hidden from an active adversary posing
  as the responder.
- **AuR**: the responder authenticated to the initiator.
- **AuI**: the initiator authenticated to the responder.
- **F**: no forgery of credentials or key events.
- **Ro**: only the pre-rotated keys can rotate the identity.
- **Fs**: sessions recorded before a later theft of long-term keys stay
  sealed.
- **An**: anonymity and unlinkability (who talks to whom, when).
- **Av**: availability.

| Scenario | C | Hp | Ha | AuR | AuI | F | Ro | Fs | An | Av |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| nothing broken | holds L | holds L | holds L | holds L | holds L | holds L | holds T | holds L | Tor | Tor |
| X25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds T | holds L | lost A | Tor |
| Ed25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds L | lost A (onion keys) | lost A (onion hijack) |
| X25519 + Ed25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds L | lost A | lost A |
| ML-KEM | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds L | Tor | Tor |
| ML-DSA | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds L | Tor | Tor |
| ML-KEM + ML-DSA | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds L | Tor | Tor |
| X25519 + ML-KEM | lost L | lost L | lost L | lost L | lost L | holds L | holds A | lost L | lost A | lost A |
| Ed25519 + ML-DSA | holds L | holds L | holds L | holds L (towards contacts that hold the keys) | holds L (idem) | lost L | lost A | holds L | lost A | lost A |
| all four | lost L | lost L | lost L | lost L | lost L | lost L | lost A | lost L | lost A | lost A |
| Tor passive, Monolith intact | holds A | holds A | holds A | holds A | holds A | holds A | holds A | holds A | lost A | Tor |
| Tor active (controls the transport) | holds T | holds A | holds A | holds T | holds T | holds T | holds A | holds A | lost A | lost A |
| responder's transport keys stolen | live sessions: lost to the thief posing as responder L | holds L | lost to the thief L | lost L | holds L | holds A | holds A | holds L | Tor | Tor |
| current authority keys stolen | holds A | holds A | holds A | holds A | holds A | lost A (until rotation) | holds T | holds A | Tor | Tor |
| current and next authority keys stolen | holds A | holds A | holds A | holds A | holds A | lost A | lost T (first seen decides) | holds A | Tor | Tor |
| whole device compromised | lost | lost | lost | lost | lost | lost | lost unless next keys are offline | lost for what the device kept | lost | lost |

Notes:

- "Tor" in a cell: the property is Tor's, not Monolith's (section 8).
- Ed25519 + ML-DSA broken: an adversary forges credentials and key
  events, including rotations, because every check of a signature fails
  at once. Sessions with contacts that already hold the identity's keys
  stay authenticated by the transport keys until a forged rotation or
  credential reaches them; F4 keeps a credential with new transport keys
  pending until the user confirms, as in the classical baseline, but a
  forged rotation of the authority keys is taken like a genuine one. That
  scenario is the analogue of a stolen identity key in the classical
  baseline.
- The thief of a responder's transport keys can answer in its name and
  read the initiator's card (L, row K of the matrix); as in the classical
  baseline the remedy is rotation, and stealing them gives no way to pass as the
  initiator (no key compromise impersonation, L).
- The first contact without a fetch (hybrid XXpsk0) gives the same row
  values in the lab (`results/matrix-hybrid.txt`), except that an observer
  who holds the card reads message 1, which is empty.

## 4. The combiner, the composite and the transcript

- **Combiner.** No standalone KEM combiner is used, and none is
  standardized for X25519 + ML-KEM-1024 (Fact: the IETF composite KEM
  draft pairs ML-KEM-1024 with P-384, P-521 and X448 only; X-Wing is
  ML-KEM-768 only). The two secrets meet in the Noise chaining key
  (section 2). Open: a proof for this pattern.
- **Order within messages.** `skem` comes first in message 1 and message
  4; in message 1 it puts the responder's ML-KEM static key into the
  chain before the payload, so message 1 is already sealed by both
  families of the responder (L: message 1 is readable only when both
  X25519 and ML-KEM fall, or with the responder's keys).
- **Composite.** Both components over one representative with a fixed
  label and a context per use; tested against mixing components of two
  signatures, keys of two identities, a component made outside the
  composite, a stripped signature and another context (T:
  `a_composite_signature_needs_both_components_from_the_same_keys`,
  `a_component_made_outside_the_composite_does_not_verify_inside_it`).
  The pair ML-DSA-87 + Ed25519 is not registered in RFC 10073 (Fact);
  the RFC's security argument does not depend on the pair (Argued).
- **No identifier depends on a signature.** Event digests, the identity
  and the key state cover signed bytes only, because the composite is not
  strongly unforgeable (T:
  `the_digest_of_an_event_does_not_depend_on_its_signature`).
- **Domain separation.** Every hash, signature context and signed
  structure has its own label (`PROTOCOL.md` section 2.1); no label of
  this protocol is a label of the classical baseline (T:
  `every_label_is_distinct_and_none_is_a_label_of_the_classical_baseline`).
- **Key confirmation.** The responder admits the initiator only after the
  initiator's first transport frame decrypts, because the initiator's KEM
  key is proven only by message 4.
- **Downgrade.** There is one suite and no negotiation; the version and
  suite are in the prologue, the protocol name and every signed
  structure; a client accepts nothing of the classical baseline, whose
  cards are refused by their length (T:
  `the_card_is_version_1_and_a_card_of_the_classical_baseline_is_refused`).
- **Ephemeral keys.** Generated per handshake from the operating system
  source, never stored or reused; the ML-KEM ephemeral of the responder is
  generated and sent although unused (the `clatter` pattern).
- **Transcript negatives** (T, `tests/hybrid_transcript.rs`): a bit changed at
  any sampled position of any message, a truncated or extended message,
  another prologue, another responder key of either family, a replayed
  message 1, a reflected message, and messages of two interleaved
  sessions each fail, at the message that was changed.

## 5. Implementation checks

- **Independent vectors** (T, `tests/vectors.rs`, from Wycheproof and
  CCTV at pinned commits): X25519 (518 cases; the 31 with an all-zero
  result refused as the product refuses them), Ed25519 strict (210; 8
  "acceptable" cases refused by strict verification), ChaCha20-Poly1305
  (316 with a 96-bit nonce), ML-KEM-1024 (100 key generations, 133
  encapsulations, 136 invalid keys refused, 202 decapsulation cases, all
  1040 CCTV modulus keys refused), ML-DSA-87 (241 verifications, 75
  signatures reproduced from seeds, 21 refusals).
- **A second implementation** (T, `tests/clatter_vectors.rs`): the
  handshake bytes agree with `clatter` 2.3.0, which also confirms the seed
  format d || z across `ml-kem` 0.2.3 and 0.3.3.
- **Not covered:** constant time, fault injection, the composite pair
  (no external vectors exist for it), and the `ctutils` hardening of
  RUSTSEC-2026-0385, which needs the releases that require Rust 1.87
  (ADR 0015).

## 6. The first contact

Measured across the private Tor network and the loopback (`bench_hybrid`,
`torprobe dial-hybrid`, recorded as `results/*-v2.*`): see the appendix of
`IMPLEMENTATION_PLAN.md` for the numbers this analysis quotes.

- **Fetch, then hybrid XK** (the design): one round trip more at the
  first contact; the fetch is answered only to a holder of the card, the
  answer is sealed under a key of the card and of the request, and the
  bundle is checked against the card before anything is stored.
  Redirecting the stream to another onion service gives a bundle that
  fails the check (T:
  `an_endpoint_that_is_not_the_identity_cannot_answer_for_it`).
- **Hybrid XXpsk0 without a fetch:** the PSK comes from the card, so the
  responder answers only a holder of the card; the responder's static
  keys and bundle travel in message 2, checked against the card before
  message 3 is written; `skem` precedes the initiator's static keys and
  card in message 3, so the initiator's identity is readable only by the
  holder of the responder's ML-KEM key. The lab finds the same rows as
  hybrid XK (L, with an attacker that presents the genuine public keys
  without their secrets). It saves one round trip at each first contact
  and costs a second pattern to specify, implement and analyze. Open
  (PQ-6).
- **No way to avoid both** the extra round trip and a second pattern was
  found that keeps the responder authenticated by both families before
  message 3: the initiator needs the responder's ML-KEM key before
  message 1, and the card cannot carry it and stay a QR code.

## 7. Probing and refusals

- Without the card, the endpoint answers neither a fetch request nor a
  handshake message 1 (T: `the_fetch_answers_only_a_holder_of_the_card`;
  message 1 needs both static keys of the responder). The fingerprint
  with the endpoint is not enough: the request needs the transport
  commitment.
- Every refusal ends the stream without an answer, as in the classical
  baseline (S35). A responder's cost per refused request: about 4
  microseconds for a fetch, 250 for a random message 1 (Measured,
  `results/bench-v2-windows.md`).

## 8. Tor

- Monolith's guarantees in the table of section 3 (C, Hp, Ha, AuR, AuI, F,
  Ro, Fs) do not depend on Tor's cryptography.
- An and Av are Tor's. With Tor's curves broken, an adversary links
  circuits, onion addresses and timing; with Ed25519 broken it can
  publish descriptors for an onion address and turn connections away. A
  redirected or hijacked endpoint fails the bundle check or the handshake,
  so it costs availability and shows that someone tries to connect; it
  does not authenticate anyone.
- Monolith Protocol v1 does not claim post-quantum anonymity and must
  not be described as giving it.

## 9. The invariants of the classical baseline in Monolith Protocol v1

The invariants S1 to S72 of `SECURITY_INVARIANTS.md` were written for the
classical baseline. They are carried over with their numbers; the table
says which hold unchanged and which the hybrid design extends. Their
tests are the regression baseline (`IMPLEMENTATION_PLAN.md` section 3).

| Invariant | Short | In Monolith Protocol v1 |
| --- | --- | --- |
| S1 to S6 | no clearnet, Tor only, no OS name resolution, no second Tor on Tails and Whonix, Tor configuration untouched, least-privilege control port | unchanged; the fetch uses the same stream to the same onion service |
| S8 | no connection to a third party on unauthenticated input | unchanged; the fetch goes only to the card's endpoint, and endpoints change only through a verified credential and the user (F4) |
| S7 | strangers never modify the contact store | unchanged; a fetched bundle is stored only for a contact the user creates by importing or accepting |
| S9 | identity changes never accepted silently | the identity is the inception digest and never changes; a rotation of the authority keys is a change of key state within the identity, verified by pre-rotation; duplicity puts the contact in conflict and requires the user (Design) |
| S33 | the keys of an identity are different keys | extended to every component: authority, next, transport and onion keys, both families |
| S36 | stale or contradicting cards open no session | extended to key states: a credential of a superseded key state, an older log, and a conflicting log open no session |
| S47 | a local party belongs to one identity | unchanged in shape; the party's credential is signed by its identity's current authority keys |
| S48 | a newer transport key replaces the active one only with continuity or the user | unchanged (F4); continuity comes from a hybrid session |
| S49 | sessions of a retired key deliver nothing | extended: sessions of a superseded key state are withdrawn too |
| S50 | admission against the state of that moment | unchanged |
| S51 | the local identity in message 3 only to a key that may learn it | strengthened: the responder is authenticated by both families before message 3 |
| S52 | every session ends at its deadlines | extended to the fetch: a stream that has not sent a full request within the handshake deadline ends |
| S38 | a capability admits a request and nothing else | unchanged; the capability is in the card, outside the signed credential |
| S39 to S46 | local identities separate | unchanged; the fetch of a service answers only for the identity of that service (S43), with that identity's credentials |
| S10 | strict upper bound on every read | bounded rather than fixed for message 3 and the fetch answer (`PROTOCOL.md` section 11) |
| S11 | explicit maxima | the new maxima are in `PROTOCOL.md` section 11 |
| S19 | application data only when authenticated | unchanged; for the responder "authenticated" now means after the initiator's first frame |
| S26, S27 | no unbounded buffering; bounded failure | unchanged; the largest unit is a 125 KB bundle |
| S30 | one encoding per signed structure | every structure of the protocol has a fixed layout (T: card, event, credential and bundle round trips and refusals) |
| S17 | randomness from the CSPRNG only | unchanged; also the fetch nonces and salts |
| S18 | no secrets in logs | unchanged; the new types are secret or identifying and get redacted `Debug` |
| S34 | session keys never leave the session | unchanged |
| S35 | a failure tells nothing but the close | extended to the fetch |
| S37 | session limits | unchanged |
| S31 | atomic critical changes | extended: a log, a credential and fetched keys are durable before they are used |
| S32 | no hidden traffic | unchanged; the fetch happens only as part of a dial the user caused |
| S12, S13, S14 to S16, S28, S29, S53 to S72 | queues, files, text, messages, transfers, desktop | unchanged |

Points the brief names:

- **Initiator identity:** S51 strengthened; Hp and Ha hold unless both
  key exchange families fall (L).
- **Deniability:** as in the classical baseline, none claimed; no
  signature is made during a session.
- **Separation of local identities and key isolation:** S39 to S46 and
  S33 extended.
- **Credential continuity, successors, withdrawal, simultaneous
  rotations:** F4 unchanged; key-state changes add withdrawal (S49) and
  conflict handling (`IDENTITY_LIFECYCLE.md`).
- **Replay:** handshake replays fail (T); fetch answers are bound to their
  request and to a fresh salt (T); older logs and credentials change
  nothing (T).
- **Invitations:** S38 unchanged.
- **Probing and indistinguishable refusals:** section 7.
- **Atomic persistence, limits, no clearnet, no identifying logs:** S31,
  S10 to S12, S1 to S3, S18.

New invariants proposed (numbered H1 to H6 here; they take S numbers when
`SECURITY_INVARIANTS.md` adopts them):

- **H1.** No path accepts a key, a card, a credential, a key event or a
  session on one family alone.
- **H2.** No identifier or digest covers signature bytes.
- **H3.** The fetch answers only a holder of the card, and its answer is
  sealed under a key that no other answer uses.
- **H4.** A contact in conflict trusts nothing of the identity until the
  user decides; no later log clears it.
- **H5.** A device never signs a key event at a sequence number it has
  seen signed (`IDENTITY_LIFECYCLE.md` section 5).
- **H6.** Every received ML-KEM key passes the FIPS 203 checks before it
  is used or stored.

## 10. Formal verification

- **Fact.** ProVerif has been used for KEM-based and hybrid protocols:
  Signal PQXDH (ProVerif and CryptoVerif), Rosenpass (ProVerif), Noise
  Explorer (ProVerif models of the classical Noise patterns). Tamarin was
  used for Apple PQ3.
- **Design.** The hybrid XK fits these tools: X25519 as a Diffie-Hellman
  equational theory, ML-KEM as encapsulation and decapsulation functions
  with a destructor, the composite as two signatures over one message,
  compromise of a family as a destructor that recovers a secret key from a
  public key, enabled per run.
- A ProVerif model is in `research/pq-lab/formal/hybrid_xk.pv`, with a
  script that makes the variants per broken family. It was written and
  not run: installing ProVerif on the development machine needs the
  owner's approval. Open.
- What a symbolic model cannot show: computational bounds, the quality of
  the dual-PRF combination, side channels, partial breaks.

## 11. Residual risks, and what an independent review must cover

Residual risks:

- No proof of the exact construction; the combiner argument and the
  PQNoise proof are the basis.
- The composite pair is not registered; there are no external vectors for
  it.
- Every post-quantum Rust implementation is unaudited (Fact, ADR 0015).
- KERI-style logs without witnesses: first seen decides, contacts can
  disagree, and a thief of current and next keys wins where it is seen
  first (`IDENTITY_LIFECYCLE.md`).
- More code than in the classical baseline in front of authentication:
  the fetch, the bundle parser, the log verifier.
- Tor's anonymity stays on Tor's curves.

An independent review must cover:

1. the hybrid XK token semantics and the Noise engine, against the
   specification and `clatter`;
2. the composite signature with its label, and every verification path
   (H1);
3. the key event log rules, duplicity handling and the backup rule;
4. the bundle checks and the fetch exchange, including probing and
   amplification;
5. the rules F1 to F5 of the classical baseline as carried over (still
   F-R2);
6. the dependency set and its constant-time properties;
7. the ProVerif model, once run.

Sources added for this analysis: RFC 10073
(https://www.rfc-editor.org/rfc/rfc10073.txt), FIPS 203 and FIPS 204
(nvlpubs.nist.gov), the IETF composite KEM draft
(https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/),
X-Wing (https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/),
Wycheproof (https://github.com/C2SP/wycheproof, commit c0cfeee) and CCTV
(https://github.com/C2SP/CCTV, commit b88c4b2), `clatter`
(https://github.com/jmlepisto/clatter), the KERI specification
(https://trustoverip.github.io/kswg-keri-specification).
