# Monolith Protocol v1: specification (hybrid design)

Status: design on the branch `design/hybrid-protocol`, 2026-12-05. Not
implemented yet. Monolith Protocol v1 is the protocol of Monolith's first
public release (ADR 0016); it replaces the classical baseline, the
unreleased design of `docs/PROTOCOL.md`, which the product crates still
implement. Where this text says "carried over", the rule of the classical
baseline applies unchanged, and the section of `docs/PROTOCOL.md` named
is its specification until the two documents are merged (Stage 1 of
`IMPLEMENTATION_PLAN.md`).

The decisions this document depends on are in `DESIGN_QUESTIONS.md`
section 17 and ADR 0016; the security analysis is in `SECURITY.md` beside
this file, the identity lifecycle in `IDENTITY_LIFECYCLE.md`, the choice
of libraries and of the minimum Rust version in
`docs/adr/0015-hybrid-cryptography.md`, and the way to the first release
in `IMPLEMENTATION_PLAN.md`.

The words MUST, MUST NOT and SHOULD are used as in RFC 2119.

The goal: the confidentiality and the authenticity of Monolith's own
sessions, cards and identities hold if either family of primitives, the
classical (X25519, Ed25519) or the post-quantum (ML-KEM, ML-DSA), holds.
The design does not assume that either family is broken; it is built so
that it does not depend on one of them holding. It does not claim
post-quantum anonymity: that is Tor's (`SECURITY.md` section 8).

The model of this specification in `research/pq-lab` (`src/hybrid.rs`,
`src/patterns.rs`) is what its tests and measurements run; where this text
and the model disagree, this text is the design and the model has a bug.

## 1. Relation to the classical baseline

- Monolith Protocol v1 replaces the classical baseline; the two never
  coexist in a release. A client MUST NOT accept or offer a card, a
  handshake or an identity of the classical baseline. There is no
  negotiation, no legacy mode and no fallback.
- Nothing of the classical baseline is migrated: no identity, card,
  contact, vault record or session. The classical baseline was never
  released.
- Every label of this protocol differs from every label of the classical
  baseline (section 2.1), so no signature, key or digest of one can be
  taken for one of the other.
- What does not depend on the primitives is carried over: frames,
  padding, message types, session states, the credential rules F1 to F5,
  the security invariants, persistence and the Tor integration
  (`SECURITY.md` section 9).

## 2. The suite

The protocol has exactly one suite, identifier `0x01`, and nothing
chooses a primitive separately.

| Role | Primitive | Standard |
| --- | --- | --- |
| Classical key exchange | X25519 | RFC 7748 |
| Post-quantum key exchange | ML-KEM-1024 | FIPS 203 |
| Classical signature | Ed25519, strict verification | RFC 8032 |
| Post-quantum signature | ML-DSA-87, pure, hedged | FIPS 204 |
| Composite signature | the construction of RFC 10073 over the pair ML-DSA-87 + Ed25519, label `COMPSIG-MLDSA87-Ed25519-SHA512-MONOLITH-V1` | RFC 10073 (construction only; see 2.2) |
| Handshake | `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256` | Noise revision 34; KEM tokens of PQNoise as `clatter` 2.3.0 implements them (section 9) |
| AEAD | ChaCha20-Poly1305 | RFC 8439 |
| Hash | SHA-256; SHA-512 inside the composite | FIPS 180-4 |
| Key derivation | HMAC-SHA256 HKDF of Noise | RFC 2104, Noise section 4.3 |

### 2.1 Hash with a label

`H(label, parts...)` is SHA-256 over the 2-byte big-endian length of
`label`, `label`, and the parts in order. Every part has a fixed length
in the place it is used, so concatenation is unambiguous. The labels:

| Label | Input | Output |
| --- | --- | --- |
| `MONOLITH-V1-EVENT-DIGEST` | the signed bytes of a key event | the event's digest; the inception's is the identity |
| `MONOLITH-V1-NEXT-KEYS` | suite, Ed25519 key, ML-DSA-87 key | the commitment to the next authority keys |
| `MONOLITH-V1-TRANSPORT` | suite, X25519 key, ML-KEM-1024 key | the transport commitment |
| `MONOLITH-V1-CARD-CHECK` | the card before its check bytes | 4 check bytes |
| `MONOLITH-V1-FETCH-MAC` | identity, transport commitment | the key of the fetch request's MAC |
| `MONOLITH-V1-FETCH-SEAL` | identity, transport commitment | the base key of fetch answers |
| `MONOLITH-V1-FETCH-RESPONSE` | base key, request, responder salt | the key of one answer |

Signed bytes start with their own labels: `MONOLITH-V1-KEY-EVENT` and
`MONOLITH-V1-CREDENTIAL`, followed by the suite byte. The handshake
prologue starts with `MONOLITH-V1-SESSION`.

Every label has the form `MONOLITH-V1-<NAME>`. The labels of the
classical baseline have the form `MONOLITH-<NAME>-V1`
(`MONOLITH-SESSION-V1`, `MONOLITH-CONTACT-CARD-V1`,
`MONOLITH-FINGERPRINT-V1`), so none is a label of this protocol. The
storage labels (`MONOLITH-VAULT-PAYLOAD-V1` and the message and transfer
store labels) belong to the storage layer, which is carried over with
them. Measured: `tests/hybrid.rs`,
`every_label_is_distinct_and_none_is_a_label_of_the_classical_baseline`.

### 2.2 The composite signature

Taken from RFC 10073 without change except the pair:

    M'   = Prefix || Label || len(ctx) || ctx || SHA-512(M)
    Prefix = "CompositeAlgorithmSignatures2025"
    sig  = ML-DSA-87.Sign(sk_pq, M', ctx = Label) || Ed25519.Sign(sk_ed, M')

- Valid only if both components verify; there is no mode that checks one.
- `ctx` separates the uses: `key-event` and `credential`.
- RFC 10073 defines ML-DSA-87 only with Ed448, P-384, brainpoolP384r1,
  P-521 and RSA, and Ed25519 only with ML-DSA-44 and ML-DSA-65. The pair
  here is therefore not a registered composite and has no OID; its label
  names Monolith so that it can never collide with a registered one. The
  alternatives are in `DESIGN_QUESTIONS.md` PQ-4.
- The two component keys are generated for the composite and MUST NOT be
  used for anything else (RFC 10073 forbids reuse).
- ML-DSA-87 signing is hedged (FIPS 204 section 3.4).
- RFC 10073 claims EUF-CMA if either component is EUF-CMA and does not
  claim SUF-CMA. The protocol therefore never identifies anything by the
  bytes of a signature: digests cover signed bytes only.

### 2.3 Input checks

- Every received X25519 key is checked as the classical baseline checks
  it (`docs/PROTOCOL.md` section 10.2, carried over); an all-zero DH
  result ends the handshake.
- Every received ML-KEM-1024 encapsulation key passes the FIPS 203
  section 7.2 checks (length, modulus) before it is used or stored.
  Measured: `ml-kem` 0.3.3 refuses all 1040 keys of the CCTV modulus list
  and the 136 modulus failures of Wycheproof (`tests/vectors.rs`).
- Every ML-KEM ciphertext passes the length check of FIPS 203 section 7.3;
  decapsulation uses implicit rejection and never branches on its result.
- Ed25519 is verified strictly (canonical S, canonical points, small-order
  keys refused), ML-DSA-87 as FIPS 204 decodes it.

## 3. Keys

An identity has three kinds of keys, generated independently from the
operating system's random source, each pair for one role only:

| Keys | Primitives | Role | Lifetime |
| --- | --- | --- | --- |
| Authority keys | Ed25519 + ML-DSA-87 | sign key events and credentials | one key state; replaced by pre-rotation (section 4) |
| Next authority keys | Ed25519 + ML-DSA-87 | committed to by the current state; become the authority keys at the next rotation | until that rotation |
| Transport keys | X25519 + ML-KEM-1024 | the Noise static keys | one credential epoch; replaced by rule F4, carried over |
| Onion service key | Ed25519 (Tor's) | reachability | as in the classical baseline |

What is stored is seeds: 32 bytes per Ed25519 key, the 32-byte ML-DSA
seed (FIPS 204 xi), 32 bytes per X25519 key, the 64-byte ML-KEM seed
(FIPS 203 d || z). FIPS 203 and 204 allow storing the seed and require it
to be protected like the private key.

Key separation (S33): no key, and no component of a hybrid key, serves
two roles or two identities. A credential whose transport keys equal an
authority key, or whose endpoint equals one, is invalid, as S33 requires
of the classical baseline's card.

## 4. The key event log

### 4.1 Events

| Field | Bytes |
| --- | --- |
| kind (0 inception, 1 rotation) | 1 |
| identity (all zero in the inception) | 32 |
| sequence number (0 for the inception) | 8 |
| previous event's digest (all zero in the inception) | 32 |
| authority Ed25519 key | 32 |
| authority ML-DSA-87 key | 2592 |
| next keys commitment (all zero: abandoned) | 32 |
| composite signature by this event's authority keys, ctx `key-event` | 4691 |

7420 bytes, one encoding. The signed bytes are `MONOLITH-V1-KEY-EVENT`,
the suite byte and the first seven fields. The event's digest is
`H(MONOLITH-V1-EVENT-DIGEST, signed bytes)`; the identity is the digest of
the inception.

### 4.2 Validity

A log is valid if and only if:

1. it has between 1 and `MAX_KEL_EVENTS` (16) events;
2. the first is an inception with sequence number 0 and zero identity and
   previous digest, signed by its own keys;
3. every later event is a rotation that names the identity, has the next
   sequence number and the previous event's digest, states authority keys
   whose commitment the previous event made, and is signed by those new
   keys;
4. nothing follows an event whose next commitment is zero.

The keys of the previous state play no part in a rotation: a thief of the
current authority keys cannot rotate (`tests/hybrid.rs`,
`a_thief_of_the_current_keys_cannot_rotate`).

### 4.3 What a contact holds

A contact holds the first valid log it saw of an identity, and:

- takes a longer valid log that agrees with every event it holds;
- ignores a shorter valid log that agrees (an older view);
- on a valid log that differs at any sequence number it holds, marks the
  record in conflict (duplicity) and trusts nothing of the identity until
  the user decides. The mark is not cleared by any later log.

`IDENTITY_LIFECYCLE.md` gives the semantics and the limits.

## 5. Credentials

A credential states, under one key state of the identity, the transport
keys, the epoch and the endpoint:

| Field | Bytes |
| --- | --- |
| identity | 32 |
| key state: digest of the head event it is signed under | 32 |
| epoch | 8 |
| X25519 transport key | 32 |
| ML-KEM-1024 transport key | 1568 |
| endpoint type (3: onion service v3) and length (32) | 2 |
| endpoint | 32 |
| composite signature, ctx `credential` | 4691 |

6397 bytes. The signed bytes are `MONOLITH-V1-CREDENTIAL`, the suite, the
identity, the key state, the epoch, the transport commitment
`H(MONOLITH-V1-TRANSPORT, suite, X25519 key, ML-KEM key)`, and the typed
endpoint. A credential is valid only if signed by the authority keys of
the state it names, and only that state is the head of the log it is
checked with. Epochs and successors follow rule F4 (`docs/PROTOCOL.md`
section 11.4, carried over), with "card" read as "credential".

Endpoints are typed so that a future onion address version needs a new
type, not a new layout.

## 6. The card

### 6.1 Binary form

| Field | Bytes |
| --- | --- |
| version (1) | 1 |
| suite (1) | 1 |
| identity | 32 |
| key state | 32 |
| transport commitment | 32 |
| epoch | 8 |
| endpoint type and length | 2 |
| endpoint | 32 |
| flags (bit 0: capability present) | 1 |
| invitation capability | 0 or 16 |
| check bytes | 4 |

145 bytes, 161 with a capability. Text form: `MONOLITH1:` and RFC 4648
base32 in upper case without padding: 242 or 268 characters, QR version 9
or 10 at error correction M (Measured; the classical baseline's card
needs 10 at M). The version byte and the "1" of the prefix are the
version of the protocol.

The card of the classical baseline has the same version byte and prefix,
and 171 or 187 bytes (284 or 310 characters). It is refused as a
malformed card by its length; nothing else handles it (T:
`the_card_is_version_1_and_a_card_of_the_classical_baseline_is_refused`).

### 6.2 What the card is

The card is the anchor a user hands over: the identity and commitments to
the current key state and transport keys, and where to reach them. It is
not signed:

- A signature only the full keys could check would add nothing before the
  keys are fetched, and every field is checked against the signed
  credential of the bundle before it is used.
- An Ed25519 signature that could be checked at once would be a check of
  one family. It would catch nothing the check bytes and the bundle do
  not, add 96 bytes (key and signature), and offer a path that accepts a
  card on one family. The protocol has none (PQ-5).
- The check bytes catch typing and copying errors, so that a mistyped
  card fails locally instead of sending the user to an endpoint that
  cannot answer. They are not a security check.
- The capability is a request token, as in the classical baseline (S38).
  It is not in the credential: cards that differ only in their capability
  are one statement. Changing it in transit makes a request fail; it
  cannot authenticate anything.

The fingerprint is the identity, shown in the classical baseline's form:
52 base32 characters in full, a 120-bit compact form (`docs/PROTOCOL.md`
section 10). A fingerprint covers every key of the identity's history
through the inception digest and the log's commitments.

## 7. The bundle

| Field | Bytes |
| --- | --- |
| suite | 1 |
| number of events n (1 to 16) | 1 |
| the log, inception first | 7420 x n |
| the current credential | 6397 |

13819 bytes with one event, 125119 with 16. Checked against a card, in
this order, before anything of it is used or stored:

1. length within bounds and equal to the length n implies; decoding;
2. the log is valid (section 4.2), its identity is the card's, and the
   card's key state is one of its events;
3. the identity is not abandoned;
4. the credential names the identity and the head of the log, and its
   composite signature verifies with the head's keys;
5. if the credential has the card's key state and epoch, its transport
   commitment and endpoint are the card's; a credential of the card's key
   state with a lower epoch is refused;
6. a newer key state or epoch than the card's is taken as a successor of
   the card and judged by F4 like any successor.

A bundle of another identity, a credential signed by other keys, keys
substituted under a valid signature, and a credential of a superseded
state are each refused (`tests/hybrid.rs`).

## 8. First contact

The initiator holds a card and not the full keys behind it. Before the
handshake, on the same stream:

### 8.1 Fetch request

    request = nonce (16 random bytes) || HMAC-SHA256(K_mac, nonce)
    K_mac   = H(MONOLITH-V1-FETCH-MAC, identity, transport commitment)

48 bytes. Only a holder of the card (or of its identity and transport
commitment together) can make it. The fingerprint alone is not enough.

### 8.2 Answer

The responder checks the MAC against the credentials it serves: the
current one and the one it retired last, as F4 lets a card of the retired
key fail only after the next retirement. If one matches:

    salt    = 16 random bytes
    K       = H(MONOLITH-V1-FETCH-RESPONSE,
                H(MONOLITH-V1-FETCH-SEAL, identity, transport commitment),
                request, salt)
    answer  = length (4 bytes) || salt || ChaCha20-Poly1305(K, nonce 0, ad = request, bundle)

Every answer has its own key, so no key and nonce pair seals two
plaintexts. If no credential matches, the responder answers nothing and
closes the stream, as on a failed handshake: a request without the card
is not told apart from a broken one, and probing the endpoint without the
card shows nothing more than the classical baseline shows (S35).

### 8.3 Telling a request from a handshake

A stream starts either with a fetch request or with handshake message 1,
whose length is fixed (3184 bytes). The responder reads 48 bytes and
checks them as a request. If the MAC verifies, it answers; otherwise the
48 bytes are the start of message 1 and it reads the rest. A false match
has probability 2^-256 for a given credential. No type byte is sent.

### 8.4 After the answer

The initiator bounds the answer (`Bundle::MAX_LEN` + 36 bytes), opens it,
checks the bundle against the card (section 7), stores the keys with the
contact durably (S31), and then sends handshake message 1 on the same
stream. A failure at any step ends the stream and stores nothing; the
user is told that the card and the keys at its endpoint do not match.

### 8.5 Rate limits

The responder counts fetch answers with the budget of unknown sessions
(`RESOURCE_LIMITS.md`, carried over): one answer per stream, the streams
of strangers bounded as in the classical baseline. An answer costs about
30 microseconds to make, an invalid request about 4 (Measured,
`results/bench-v2-windows.md`). The amplification is the bundle size over
the request size, inside Tor, towards card holders only.

## 9. The handshake

### 9.1 Pattern and tokens

    Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256

    <- s
    ...
    -> skem, e, es
    <- ekem, e, ee
    -> s, se
    <- skem

`s` and `e` stand for an X25519 key and an ML-KEM-1024 key together. The
tokens are processed exactly as `clatter` 2.3.0 processes them, following
PQNoise:

- `e`: send the X25519 public key in clear, MixHash it; then the ML-KEM
  public key in clear, MixHash it;
- `s`: EncryptAndHash the X25519 static key, then the ML-KEM static key;
- `ee`, `es`, `se`: MixKey(DH) as in Noise;
- `ekem`: encapsulate to the peer's ephemeral ML-KEM key, send the
  ciphertext in clear, MixHash it, MixKey the shared secret;
- `skem`: encapsulate to the peer's static ML-KEM key, EncryptAndHash the
  ciphertext, MixKeyAndHash the shared secret;
- pre-message `s`: MixHash the X25519 key, then the ML-KEM key.

Measured: the lab's engine gives the same bytes on the wire and the same
transport keys as `clatter` 2.3.0 for this pattern
(`tests/clatter_vectors.rs`), and the same bytes as `snow` 0.10.0 for
the classical XK (`tests/engine.rs`).

The responder's message 2 sends an ephemeral ML-KEM key that no one uses
(1568 bytes): `clatter` couples the two halves of `e`. The pattern is
taken as published rather than changed for those bytes.

### 9.2 Parameters

- Prologue, 52 bytes: `MONOLITH-V1-SESSION` (19), the suite (1), the
  responder's identity (32).
- The initiator's pre-known keys are the responder's transport keys from
  the verified bundle, never from the card alone.
- Message sizes: 3184, 3184, 1648 + payload, 1600 bytes.

### 9.3 Payloads

| Message | Payload |
| --- | --- |
| 1 | empty |
| 2 | empty |
| 3 | the initiator's card, and its bundle (section 9.4) |
| 4 | empty |

### 9.4 The initiator's bundle

The responder needs the initiator's log and credential to authenticate
the initiator's identity. Message 3 carries the initiator's bundle (13819
bytes with one event) unless the initiator knows the responder holds its
current key state and credential: after a completed session with the
responder under them. If the responder lacks them, it ends the handshake
and the initiator's next attempt carries the bundle. This is the one
case in which a retry changes what is sent; it changes nothing of the
cryptography (PQ-6).

The responder checks the bundle against the initiator's card as in
section 7, and then that the credential's transport commitment is the
commitment of the static keys the handshake carried in message 3.

### 9.5 Authentication and key confirmation

- After message 2 the initiator has authenticated the responder: message
  2 is readable only by a holder of both the responder's X25519 and
  ML-KEM static secrets (`es` in message 1 and `skem` in message 1).
- Message 3, with the initiator's identity, is sealed under keys that only
  that holder can compute. S51 holds: the local identity goes in message
  3 only after the responder was authenticated by both families, and only
  to a key that may learn it.
- The responder authenticates the initiator only when the initiator's
  first transport frame decrypts: the initiator's ML-KEM static key is
  proven by the `skem` of message 4. The responder MUST NOT admit the
  initiator, deliver anything from it or change any state for it before
  that frame. The initiator sends its first frame at once after reading
  message 4 (a Ping if it has nothing else).

### 9.6 What is not claimed

Deniability, as in the classical baseline: none. Identity hiding of the
responder: as in XK, its static keys are never sent; a passive observer
can check a candidate key only by holding it. Measured with the oracles
of the lab, per scenario: `SECURITY.md` section 3.

## 10. Sessions

Frames, padding, limits and message types are carried over
(`docs/PROTOCOL.md` sections 5 to 8), with these changes:

- EndpointUpdate (0x0031) carries, instead of a card, the events of the
  sender's log after the receiver's known head (at most 7) and the
  sender's current credential: at most 7 x 7420 + 6397 = 58337 bytes, one
  frame. The receiver applies the events by section 4.3 and the credential
  by F4.
- A session whose peer's key state was superseded (a rotation reached the
  receiver) is withdrawn, as a session of a retired transport key is
  (S49).

## 11. Limits

| Limit | Value |
| --- | --- |
| Key events in a log | 16 |
| Bundle | 125119 bytes |
| Fetch request | 48 bytes |
| Fetch answer | 4 + 16 + 125119 + 16 bytes |
| Handshake message 1, 2, 4 | 3184, 3184, 1600 bytes |
| Handshake message 3 | 1648 + 161 + 125119 bytes at most |
| Events in one EndpointUpdate | 7 |

Every read is bounded before allocation (S10); message 3 and the fetch
answer are bounded rather than fixed.

## 12. Open in this specification

- Whether message 3 always carries the bundle (simpler, up to 127 KB) or
  only when needed (section 9.4).
- Whether the first contact uses the fetch (section 8) or the hybrid
  XXpsk0 pattern that carries the bundle in message 2 without a fetch:
  measured equal in the compromise matrix, one round trip shorter, a
  second pattern to analyze (`SECURITY.md` section 6).
- The composite pair (section 2.2).
- How a log longer than 16 events continues (`IDENTITY_LIFECYCLE.md`
  section 7).
