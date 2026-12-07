# Monolith Protocol v1: specification (hybrid design)

Status: design on the branch `design/hybrid-protocol`, 2026-12-05, with
the decisions that closed Stage 0 (`DESIGN_QUESTIONS.md` section 17.4,
ADR 0017). Not implemented yet. Monolith Protocol v1 is the protocol of
Monolith's first public release (ADR 0016); it replaces the classical
baseline, the unreleased design of `docs/PROTOCOL.md`, which the product
crates still implement. Where this text says "carried over", the rule of
the classical baseline applies unchanged, and the section of
`docs/PROTOCOL.md` named is its specification until the two documents are
merged (Stage 1 of `IMPLEMENTATION_PLAN.md`).

The decisions this document depends on are in `DESIGN_QUESTIONS.md`
section 17 and ADRs 0016 and 0017; the security analysis is in
`SECURITY.md` beside this file, the identity lifecycle and the recovery
kit in `IDENTITY_LIFECYCLE.md`, the choice of libraries and of the minimum
Rust version in `docs/adr/0015-hybrid-cryptography.md`, and the way to the
first release in `IMPLEMENTATION_PLAN.md`.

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
  released. A profile a classical build left on a machine is recognized
  and left alone (`IMPLEMENTATION_PLAN.md` section 4, PQ-17).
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
| Post-quantum signature | ML-DSA-65, pure, hedged | FIPS 204 |
| Composite signature | `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48), label `COMPSIG-MLDSA65-Ed25519-SHA512` | RFC 10073 |
| Handshake | `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256` | Noise revision 34; KEM tokens of PQNoise as `clatter` 2.3.0 implements them (section 9) |
| AEAD | ChaCha20-Poly1305 | RFC 8439 |
| Hash | SHA-256; SHA-512 inside the composite | FIPS 180-4 |
| Key derivation | HMAC-SHA256 HKDF of Noise; HKDF-SHA256 for the recovery kit | RFC 2104, RFC 5869, Noise section 4.3 |

ML-DSA-65 is security category 3 and ML-KEM-1024 category 5. The pair is
the one RFC 10073 registers with Ed25519; the difference in category is
a recorded trade-off (`SECURITY.md` section 2, PQ-4).

### 2.1 Hash with a label

`H(label, parts...)` is SHA-256 over the 2-byte big-endian length of
`label`, `label`, and the parts in order. Every part has a fixed length
in the place it is used, so concatenation is unambiguous. The labels:

| Label | Input | Output |
| --- | --- | --- |
| `MONOLITH-V1-EVENT-DIGEST` | the signed bytes of a key event | the event's digest; the inception's is the identity |
| `MONOLITH-V1-NEXT-KEYS` | suite, composite public key (ML-DSA-65 key, then Ed25519 key) | the commitment to the next authority keys |
| `MONOLITH-V1-TRANSPORT` | suite, X25519 key, ML-KEM-1024 key | the transport commitment |
| `MONOLITH-V1-CARD-CHECK` | the card before its check bytes | 4 check bytes |
| `MONOLITH-V1-KIT-CHECK` | identity, kit secret | 4 check bytes of the recovery kit |
| `MONOLITH-V1-FETCH-MAC` | identity, transport commitment | the key of the fetch request's MAC |
| `MONOLITH-V1-FETCH-SEAL` | identity, transport commitment | the base key of fetch answers |
| `MONOLITH-V1-FETCH-RESPONSE` | base key, request, responder salt | the key of one answer |

`MONOLITH-V1-KIT-SEED` is the HKDF salt of the recovery kit (section 3).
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

RFC 10073, `id-MLDSA65-Ed25519-SHA512`, without change:

    M'     = Prefix || Label || len(ctx) || ctx || SHA-512(M)
    Prefix = "CompositeAlgorithmSignatures2025"
    Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"
    sig    = ML-DSA-65.Sign(sk_pq, M', ctx = Label) || Ed25519.Sign(sk_ed, M')

- `len(ctx)` is one byte. The public key is the ML-DSA-65 key then the
  Ed25519 key (1984 bytes), the signature the ML-DSA-65 signature then
  the Ed25519 signature (3373 bytes), the private key the 32-byte ML-DSA
  seed then the 32-byte Ed25519 private key (RFC 10073 sections 4.1 and
  4.2).
- Valid only if both components verify; there is no mode that checks one.
- `ctx` separates the uses: `key-event` and `credential`.
- The two component keys are made for the composite and MUST NOT be used
  for anything else (RFC 10073 section 3.1). The next authority keys are
  derived from the kit secret (section 3), which RFC 10073 section 3.1.1
  allows: a seed cryptographically expanded into the seeds of both
  components.
- ML-DSA-65 signing is hedged (FIPS 204 section 3.4).
- RFC 10073 claims EUF-CMA if either component is EUF-CMA and does not
  claim SUF-CMA. The protocol therefore never identifies anything by the
  bytes of a signature: digests cover signed bytes only.
- Measured: the test vector of RFC 10073 Appendix E for the pair verifies
  with and without its context; the private key gives the RFC's public
  key; the Ed25519 component made here equals the RFC's byte for byte,
  and a signature made here verifies under the RFC's public key
  (`tests/composite.rs`). ML-DSA-65 matches Wycheproof
  (`tests/vectors.rs`).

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
  keys refused), ML-DSA-65 as FIPS 204 decodes it.

## 3. Keys

An identity has these keys, each pair for one role only:

| Keys | Primitives | Role | Where | Lifetime |
| --- | --- | --- | --- | --- |
| Authority keys | ML-DSA-65 + Ed25519 | sign key events and credentials | the device | one key state; replaced at the next rotation |
| Next authority keys | ML-DSA-65 + Ed25519 | committed to by the current state; become the authority keys at the next rotation | the recovery kit only, once the user has confirmed it | until that rotation |
| Transport keys | X25519 + ML-KEM-1024 | the Noise static keys | the device | one credential epoch; replaced by rule F4, carried over |
| Onion service key | Ed25519 (Tor's) | reachability | the device | as in the classical baseline |

The current authority keys of the inception and the transport keys are
generated from the operating system's random source. The next authority
keys are derived from the recovery kit's secret, 32 bytes from the same
source:

    PRK     = HMAC-SHA256(key = "MONOLITH-V1-KIT-SEED", secret)
    seed_pq = HMAC-SHA256(PRK, "ML-DSA-65" || 0x01)
    seed_ed = HMAC-SHA256(PRK, "Ed25519" || 0x01)

that is HKDF-SHA256 (RFC 5869) with the label as salt and one 32-byte
output per component, each with its own info string.

What the device stores is seeds: the 32-byte ML-DSA seed (FIPS 204 xi)
and the 32-byte Ed25519 key of the current authority keys, 32 bytes per
X25519 key, the 64-byte ML-KEM seed (FIPS 203 d || z). FIPS 203 and 204
allow storing the seed and require it to be protected like the private
key. The device holds the kit's secret only from the making of a kit
until the user confirms it, never in a backup
(`IDENTITY_LIFECYCLE.md` section 5.2).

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
| authority keys: composite public key (ML-DSA-65, then Ed25519) | 1984 |
| next keys commitment (all zero: abandoned) | 32 |
| composite signature by this event's authority keys, ctx `key-event` | 3373 |

5462 bytes, one encoding. The signed bytes are `MONOLITH-V1-KEY-EVENT`,
the suite byte and the first six fields. The event's digest is
`H(MONOLITH-V1-EVENT-DIGEST, signed bytes)`; the identity is the digest of
the inception.

### 4.2 Validity

A log is valid if and only if:

1. the first event is an inception with sequence number 0 and zero
   identity and previous digest, signed by its own keys;
2. every later event is a rotation that names the identity, has the next
   sequence number and the previous event's digest, states authority keys
   whose commitment the previous event made, and is signed by those new
   keys;
3. nothing follows an event whose next commitment is zero.

A log has no length bound: the sequence number is 64 bits. A verifier
checks a log one event at a time from a state of fixed size (identity,
sequence number and digest of the last event, current keys, next
commitment, 2088 bytes); checking the next event needs nothing else. What
bounds the work is the page and the connection (section 7.4), not the
life of the identity.

The keys of the previous state play no part in a rotation: a thief of the
current authority keys cannot rotate (`tests/hybrid.rs`,
`a_thief_of_the_current_keys_cannot_rotate`).

### 4.3 What a contact holds

A contact holds, for each remote identity: the state at the head; every
event it accepted, with its digest (5494 bytes an event); a conflict
mark. The events are the evidence of what the contact accepted, to show
the user a duplicity, and a copy of the identity's log for its recovery
(`IDENTITY_LIFECYCLE.md` section 6.2, where the exchange is open).

- It takes a log that agrees with every event it holds and goes further.
- It ignores a log that agrees and stops earlier (an older view).
- On a valid event that differs from the one it holds at a sequence
  number, it marks the record in conflict (duplicity) and trusts nothing
  of the identity until the user decides. The mark is not cleared by any
  later log.

Section 7 gives the rules page by page; `IDENTITY_LIFECYCLE.md` gives the
semantics and the limits.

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
| composite signature, ctx `credential` | 3373 |

5079 bytes. The signed bytes are `MONOLITH-V1-CREDENTIAL`, the suite, the
identity, the key state, the epoch, the transport commitment
`H(MONOLITH-V1-TRANSPORT, suite, X25519 key, ML-KEM key)`, and the typed
endpoint. A credential is valid only if signed by the authority keys of
the state it names, and only if that state is the head of the log it is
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
  keys are fetched, and every field is checked against the log and the
  signed credential before it is used.
- An Ed25519 signature that could be checked at once would be a check of
  one family. It would catch nothing the check bytes, the log and the
  credential do not, add 96 bytes (key and signature), and offer a path
  that accepts a card on one family. The protocol has none (PQ-5).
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

## 7. Following a log

A log travels in pages, never whole: in fetch answers (section 8), after
handshake message 4 (section 9.4), and in sessions (section 10).

### 7.1 Pages

| Field | Bytes |
| --- | --- |
| suite | 1 |
| count: the number of events of the sender's log | 8 |
| n: the number of events in the page (1 to 8) | 1 |
| n consecutive events | 5462 x n |

At most 43706 bytes. A page is refused before any signature is checked
if its length is not the one n implies, n is 0 or above 8, its events are
not consecutive, or the last one's sequence number is not below count.

### 7.2 Taking a page

A contact that holds nothing of the identity takes only a page that
starts at the inception, whose digest MUST be the identity it expects
(the card's). A page that starts elsewhere makes it ask for the
inception.

A contact that holds the identity offers it every page, which is taken
whole or not at all:

1. If the page starts after the contact's head plus one, events are
   missing: it asks from its head.
2. Every event of the page is verified, held or not: an event whose
   digest the contact holds at its sequence number must still carry a
   valid signature by its own keys; a new event must follow the state
   (section 4.2).
3. A different event at a sequence number the contact holds is checked
   as a second history: a rotation of the identity, whose previous digest
   is the one held before it, whose keys are those the event before it
   committed to, and whose signature verifies. The commitment comes from
   the page's own previous event, which matched a held digest, or, at the
   contact's head, from the held state (the head's keys are the ones the
   event before it committed to). If it is a second history, the record
   is marked in conflict. If the page gives no event before the
   difference to check it against, the contact asks from up to seven
   events earlier; each such request starts strictly earlier, and one at
   the inception settles it.
4. A new event that does not follow the head, in a page that holds
   nothing before it, makes the contact ask from its head.
5. Otherwise the page is invalid and changes nothing.

Measured: two histories that part at sequence number 1 are found as
duplicity whichever is longer and however far each went (up to 12
events) (`tests/hybrid.rs`,
`a_history_that_parted_earlier_is_found_by_asking_back`); a forged
second event signed by keys that were never committed to is invalid and
does not mark a conflict.

### 7.3 The credential with the log

When the contact holds the sender's whole log (its count reaches the
page's count), the credential is checked against the card it came with,
in this order, before anything of it is used or stored:

1. the record is not in conflict;
2. the log is of the card's identity, and the card's key state is one of
   its events;
3. the identity is not abandoned;
4. the credential names the identity and the head of the log, and its
   composite signature verifies with the head's keys;
5. if the credential has the card's key state and epoch, its transport
   commitment and endpoint are the card's; a credential of the card's key
   state with a lower epoch is refused;
6. a newer key state or epoch than the card's is taken as a successor of
   the card and judged by F4 like any successor.

A log of another identity, a credential signed by other keys, keys
substituted under a valid signature, a credential of a superseded state,
and a credential under a head the contact has not reached are each
refused (`tests/hybrid.rs`).

### 7.4 Limits of a page and of a connection

- A page carries at most 8 events (43706 bytes): the most one page makes
  a contact verify is 8 composite signatures.
- A contact takes at most 64 events from one connection, repeated events
  included (about 350 KB, 57 new events when it starts from nothing with
  one event of overlap per request). Beyond that it stops reading pages
  on that connection.
- Progress of a fetch is kept: what the initiator verified stays with the
  contact its user is adding, durably (S31), and the next connection goes
  on from it. A responder keeps nothing of an initiator it has not
  authenticated (section 9.4). Nothing bounds the length of a log or the
  life of an identity.

Measured: a log of 70 events is taken by fetch over two connections (57
events, then the rest) (`tests/hybrid.rs`,
`a_log_has_no_length_bound_and_is_followed_across_connections`).

## 8. Fetch

The initiator of a first contact holds a card and not the keys behind
it. Before the handshake, on the same stream, it fetches the responder's
log and credential. The same exchange serves a contact whose handshake
failed because the keys it holds are no longer the responder's.

### 8.1 Fetch request

    request = nonce (16 random bytes) || from (8) || HMAC-SHA256(K_mac, nonce || from)
    K_mac   = H(MONOLITH-V1-FETCH-MAC, identity, transport commitment)

56 bytes. `from` is the sequence number the page asked for starts at.
Only a holder of the card (or of its identity and transport commitment
together) can make a request. The fingerprint alone is not enough.

### 8.2 Answer

The responder checks the MAC against the credentials it accepts: the
current one and the one it retired last, as F4 lets a card of the retired
key fail only after the next retirement. If one matches:

    salt    = 16 random bytes
    K       = H(MONOLITH-V1-FETCH-RESPONSE,
                H(MONOLITH-V1-FETCH-SEAL, identity, transport commitment),
                request, salt)
    answer  = length (4 bytes) || salt || ChaCha20-Poly1305(K, nonce 0, ad = request,
              page || current credential)

The page starts at `from`, or at the last event if `from` is past it, and
holds up to 8 events. Every answer has its own key, so no key and nonce
pair seals two plaintexts. If no credential matches, the responder
answers nothing and closes the stream, as on a failed handshake: a
request without the card is not told apart from a broken one, and
probing the endpoint without the card shows nothing more than the
classical baseline shows (S35). What the responder answers depends only
on the request and its own log.

### 8.3 Telling a request from a handshake

A stream starts with fetch requests or with handshake message 1, whose
length is fixed (3184 bytes). The responder reads 56 bytes and checks
them as a request. If the MAC verifies, it answers and reads again;
otherwise the 56 bytes are the start of message 1 and it reads the rest.
A false match has probability 2^-256 for a given credential. No type byte
is sent.

### 8.4 The initiator

The initiator asks from 0 at a first contact, and from the last event it
holds otherwise; after each answer it takes the page (section 7.2) and,
while the page's count is above what it holds, asks again from the last
event it holds (one event of overlap, so that the next page is checked
against what is held), or from where section 7.2 asks. When it holds the
whole log, it checks the credential of the last answer against the card
(section 7.3), stores the log and the keys with the contact durably
(S31), and sends handshake message 1 on the same stream. A failure at any
step ends the stream and stores nothing but kept progress; the user is
told that the card and the keys at its endpoint do not match. At the
limit of a connection (section 7.4) it ends the stream, keeps its
progress, and goes on at the next connection.

### 8.5 Rate limits

The responder counts fetch answers with the budget of unknown sessions
(`RESOURCE_LIMITS.md`, carried over), and answers at most 8 requests on
one stream: the limit of a connection, 64 events, in pages of 8. The
amplification is an answer of at most 48821
bytes for a request of 56, inside Tor, towards card holders only.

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
  a credential verified against its log, never from the card alone.
- Message sizes: 3184, 3184, 6872 and 1600 bytes, on every connection.

### 9.3 Payloads

| Message | Payload |
| --- | --- |
| 1 | empty |
| 2 | empty |
| 3 | the initiator's card without a capability (145 bytes) and its current credential (5079 bytes) |
| 4 | empty |

Message 3 is the same on a first contact and on a reconnection.

### 9.4 The initiator's log

After message 4 the initiator sends its log in pages (section 7.1): the
whole log from the inception, or its last 64 events if it is longer, in
pages of at most 8 events, with no overlap. The first page is the
initiator's first transport frame. What it sends is a function of its own
log alone; the responder states nothing about what it holds, so nothing
the initiator sends answers to it.

The responder:

1. before writing message 4, checks that the transport commitment of the
   credential in message 3 is the commitment of the static keys message 3
   carried, and ends the handshake otherwise. The check uses nothing the
   responder holds;
2. reads every page the initiator sends: the count of the first page
   gives their number (the smaller of the count and 64 events, in pages
   of 8), and every later page must carry the same count, or the
   handshake ends. It takes each page as section 7.2 says, from what
   it holds of the identity or from nothing, and verifies every event
   either way, including the pages after the one that brought it to the
   initiator's head;
3. after the last page, if it holds the initiator's whole log, checks
   the credential against the card of message 3 (section 7.3); only then
   is the initiator admitted;
4. before that point, sends nothing but the end of the connection on a
   failure, and changes nothing it holds; once the credential verifies,
   it stores the new events and the credential durably (S31) before it
   admits the initiator.

If the pages cannot be joined to what the responder holds (a log longer
than 64 events whose events before the last 64 the responder does not
hold), the responder reads every page all the same, then ends the
connection and keeps nothing. It never
dials the endpoint of the card of message 3, which nothing has verified
(S8). It takes such a log only by a fetch its own user causes: importing
the identity's card and dialing it (section 8), after which the
identity's connections complete. This one case is where the responder's
behaviour depends on what it holds (`SECURITY.md` section 7).

### 9.5 Authentication and key confirmation

- After message 2 the initiator has authenticated the responder: message
  2 is readable only by a holder of both the responder's X25519 and
  ML-KEM static secrets (`es` in message 1 and `skem` in message 1).
- Message 3, with the initiator's identity, is sealed under keys that only
  that holder can compute. S51 holds: the local identity goes in message
  3 only after the responder was authenticated by both families, and only
  to a key that may learn it.
- The responder authenticates the initiator's static keys only when the
  initiator's first transport frame decrypts: the initiator's ML-KEM
  static key is proven by the `skem` of message 4. It authenticates the
  initiator's identity only when the credential has verified against the
  log (section 9.4). The responder MUST NOT admit the initiator, deliver
  anything from it or change any state for it before both.

### 9.6 What is not claimed

Deniability, as in the classical baseline: none. Identity hiding of the
responder: as in XK, its static keys are never sent; a passive observer
can check a candidate key only by holding it. Measured with the oracles
of the lab, per scenario: `SECURITY.md` section 3. Traffic volume: a
first contact adds the fetch to the stream; the initiator's log adds 5462
bytes an event (at most 64 events) and 26 bytes a page on every
connection (`SECURITY.md` section 7).

## 10. Sessions

Frames, padding, limits and message types are carried over
(`docs/PROTOCOL.md` sections 5 to 8), with these changes:

- EndpointUpdate (0x0031) carries, instead of a card, the sender's
  current credential and the last page of its log (its last 8 events at
  most): at most 43706 + 5079 bytes, one frame. The receiver takes the
  page by section 7.2 and the credential by F4.
- LogRequest (a new type, numbered at Stage 1) asks the peer for the page
  of the peer's log that starts at a sequence number, when a page from it
  did not join what the receiver holds. The answer is a LogPage frame (a
  page). Both are sent only in an established session, after both
  identities are authenticated; the limit of a connection (section 7.4)
  applies.
- A session whose peer's key state was superseded (a rotation reached the
  receiver) is withdrawn, as a session of a retired transport key is
  (S49).

## 11. Limits

| Limit | Value |
| --- | --- |
| Events in a log | none (64-bit sequence number) |
| Events in a page | 8 |
| Page | 43706 bytes |
| Events taken from one connection | 64, repeated ones included |
| Fetch request | 56 bytes |
| Fetch answer | at most 4 + 16 + 43706 + 5079 + 16 = 48821 bytes |
| Fetch requests answered on one stream | 8 |
| Handshake messages 1 to 4 | 3184, 3184, 6872, 1600 bytes, fixed |
| Pages the initiator sends after message 4 | 8 at most (64 events) |
| EndpointUpdate | 43706 + 5079 bytes at most |
| Recovery kit | 109 bytes in its QR code, 58 characters typed |

Every read is bounded before allocation (S10); pages and fetch answers
are bounded rather than fixed.

## 12. Decided at the end of Stage 0

The questions this document left open were decided on 2026-12-05
(`DESIGN_QUESTIONS.md` section 17.4, ADR 0017):

- The composite pair: ML-DSA-65 + Ed25519, RFC 10073 as registered
  (PQ-4).
- First contact: the fetch on the same stream, then hybrid XK; the
  hybrid XXpsk0 alternative is not taken (PQ-6).
- Message 3: the card and the credential, always; the log in pages after
  message 4, always; nothing conditional (PQ-6).
- The log: no length bound; limits per page, per connection and per
  operation; verification page by page from a fixed state, with no
  checkpoint and no trusted party (PQ-13).
- The next keys: the offline recovery kit (PQ-9, `IDENTITY_LIFECYCLE.md`).

Open, to be specified at Stage 1:

- How a device whose log is behind its recovery kit (a backup older than
  the last rotation, or no backup) obtains the missing events, without a
  contact telling an unauthenticated party what it holds, and without a
  used kit leading to a second event (`IDENTITY_LIFECYCLE.md` section
  6.2).
- The number of the LogRequest and LogPage message types (section 10).
