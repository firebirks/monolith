# Monolith Protocol v1

Status: frozen specification, accepted by the owner on 2026-12-07 as the
end of Stage 1 of `IMPLEMENTATION_PLAN.md` (ADRs 0015 to 0019), written
from the hybrid design of Stage 0 (`DESIGN_QUESTIONS.md` section 17). A
change from here on needs an ADR and the owner's decision; the questions
still open are those of section 21. Monolith Protocol v1 is the protocol
of Monolith's first public release. It replaces the classical baseline,
the unreleased design that the product crates implemented until Stage 3
(2026-12-18, `STAGE3_INTEGRATION.md`); the specification of the classical
baseline stays readable at its commit, c9071fc (tag
`baseline-classical`).

Amendments since the freeze, each by an ADR and the owner's decision:
ADR 0020 (2026-12-14), section 16.2 rule 1: an inception's commitment is
not all zero.

Informative notes added since the freeze, by the owner's decision, which
change no rule: section 13.2 (2026-12-22, `DESIGN_QUESTIONS.md` section
17.16), on keeping a session going in both directions while writes wait.

This document defines the intended behavior and was written before the
code. A disagreement between it and the implementation is a bug to be
resolved, not a choice: neither a stale passage here nor an accident of
the code silently overrides the other. `STATUS.md`, while it exists,
says what is implemented.

The words MUST, MUST NOT and SHOULD are used as in RFC 2119. The padding
block size in section 5 is a parameter whose production value is not
decided. Open questions are listed in section 21.

Related documents: `CRYPTOGRAPHY.md` (primitives and their analysis),
`IDENTITY_LIFECYCLE.md` (rotation, the recovery kit, recovery and
backups), `RESOURCE_LIMITS.md` (every numeric limit),
`SECURITY_INVARIANTS.md`, `THREAT_MODEL.md`. The model of this protocol
in `research/pq-lab` (`src/hybrid.rs`, `src/patterns.rs`) is what the
measurements of the design ran; where this text and the model disagree,
this text is the protocol.

The goal: the confidentiality and the authenticity of Monolith's own
sessions, cards and identities hold if either family of primitives, the
classical (X25519, Ed25519) or the post-quantum (ML-KEM, ML-DSA), holds.
The protocol does not assume that either family is broken; it is built so
that it does not depend on one of them holding. It does not claim
post-quantum anonymity: that is Tor's (`THREAT_MODEL.md`).

Relation to the classical baseline:

- The two never coexist. A client MUST NOT accept or offer a card, a
  credential, a handshake or an identity of the classical baseline.
  There is no negotiation, no legacy mode and no fallback.
- Nothing of the classical baseline is migrated: no identity, card,
  contact, vault record or session. A profile left by a classical build
  is recognized by the 10 bytes of its vault header and left alone
  (`STORAGE.md`, PQ-17).
- Every label of this protocol differs from every label of the classical
  baseline (section 3), so no signature, key or digest of one can be
  taken for one of the other.

## 1. Overview

Two peers talk over one Tor stream. The initiator opens the stream to the
responder's Onion Service; nothing in the protocol depends on Tor beyond a
reliable ordered byte stream.

A connection goes through these steps:

1. An initiator that does not hold the responder's key event log and
   credential, or whose handshake failed with the ones it holds, first
   fetches them on the stream (section 18).
2. A hybrid Noise XK handshake of four fixed-size messages creates an
   encrypted channel and authenticates the transport keys of each side
   under both families of primitives. The responder is authenticated
   first (section 4).
3. The initiator sends its key event log in pages, and its credential
   binds its transport keys to its identity through that log (sections
   4.7, 11 and 16). The responder's credential was verified the same way
   before the initiator dialed.
4. Messages are exchanged as encrypted, padded frames (section 5), subject
   to the session state (section 7).

The protocol is spoken between two identities. An installation may hold
several local identities (`ARCHITECTURE.md` section 1.1); each speaks this
protocol as if it were alone, with its own keys, endpoints, cards,
capabilities and records. Wherever this document says "the local side",
its contacts, its records or its capabilities, it means those of one
local identity. A peer cannot tell from anything the protocol carries
whether other identities run beside the one it talks to, or how many, and
nothing in the protocol depends on it.

Design rules that hold throughout:

- A connection makes claims only about the identity of the peer that opened
  or accepted it. No message carries a third party's identity, address or
  key event.
- Every record has a fixed size or a length prefix with a stated maximum.
  Lengths are checked before anything is read or allocated.
- Every structure has exactly one valid encoding.
- Every signature is composite (section 10.5): valid only if both its
  components are. No path of the protocol accepts anything on the
  strength of one family.
- A violation of any rule in this document ends the session. The stream is
  closed without an error message; the peer is not told what was wrong.

## 2. Notation

- `u8`, `u16`, `u32`, `u64`: unsigned integers, big-endian.
- `[n]`: exactly n bytes.
- `bytes<a..b>`: a `u16` length L with a <= L <= b, followed by L bytes.
- `text<a..b>`: `bytes<a..b>` whose content is valid UTF-8 and passes the
  rules of section 9 for the field in question.
- `||`: concatenation.
- ASCII strings in double quotes are the bytes of the string without a
  terminator.
- `H(label, parts...)`: SHA-256 over the 2-byte big-endian length of
  `label`, `label`, and the parts in order. Every part has a fixed length
  in the place it is used, so the concatenation is unambiguous.

A message body is the concatenation of its fields in the order given. There
are no optional fields except where a presence byte is specified; a presence
byte is 0x00 or 0x01 and any other value is a violation. A body that is
longer or shorter than its fields require is a violation.

## 3. Protocol version and suite

There is no preamble and no version field on the wire. The first bytes on
the stream are a fetch request (section 18) or handshake message 1.

The version is part of the handshake prologue (section 4.1), as the label
`MONOLITH-V1-SESSION` followed by the suite byte. Both sides hash it into
the handshake. A peer that uses another label or suite fails the first
message, in the same way as a peer that uses another key.

- Nothing is negotiated, so nothing can be downgraded.
- A version mismatch cannot be told from any other handshake failure. An
  initiator never retries with another version on its own.
- A later version of the protocol, or an optional extension of this one,
  gets a new label. There are no feature bits.

The protocol has exactly one suite, identifier `0x01`. Nothing chooses a
primitive separately.

| Role | Primitive | Standard |
| --- | --- | --- |
| Classical key exchange | X25519 | RFC 7748 |
| Post-quantum key exchange | ML-KEM-1024 | FIPS 203 |
| Classical signature | Ed25519, strict verification | RFC 8032 |
| Post-quantum signature | ML-DSA-65, pure, hedged | FIPS 204 |
| Composite signature | `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48), label `COMPSIG-MLDSA65-Ed25519-SHA512` | RFC 10073 |
| Handshake | `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256` | Noise revision 34, with the KEM tokens of PQNoise as `clatter` 2.3.0 implements them (section 4) |
| AEAD | ChaCha20-Poly1305 | RFC 8439 |
| Hash | SHA-256; SHA-512 inside the composite | FIPS 180-4 |
| Key derivation | the HKDF of Noise (HMAC-SHA256); HKDF-SHA256 for the recovery kit | RFC 2104, RFC 5869 |

ML-DSA-65 is security category 3 and ML-KEM-1024 category 5. The pair is
the one RFC 10073 registers with Ed25519; the difference in category is
a recorded trade-off (`CRYPTOGRAPHY.md` section 1, PQ-4).

The labels of the protocol:

| Label | Use |
| --- | --- |
| `MONOLITH-V1-SESSION` | the handshake prologue (section 4.1) |
| `MONOLITH-V1-KEY-EVENT` | the signed bytes of a key event (section 16.1) |
| `MONOLITH-V1-EVENT-DIGEST` | `H` over those signed bytes: the event's digest; the inception's is the identity |
| `MONOLITH-V1-NEXT-KEYS` | `H` over the suite and a composite public key: the commitment to the rotation keys of the next kit |
| `MONOLITH-V1-CREDENTIAL` | the signed bytes of a credential (section 11.5) |
| `MONOLITH-V1-TRANSPORT` | `H` over the suite, the X25519 key and the ML-KEM-1024 key: the transport commitment |
| `MONOLITH-V1-CARD-CHECK` | `H` over the card before its check bytes: 4 check bytes (section 11.1) |
| `MONOLITH-V1-KIT-SEED` | the HKDF salt of the recovery kit (section 19) |
| `MONOLITH-V1-KIT-CHECK` | `H` over the identity and the kit secret: 4 check bytes of the recovery kit |
| `MONOLITH-V1-FETCH-MAC` | `H` over the identity and the transport commitment: the key of a fetch request's MAC (section 18) |
| `MONOLITH-V1-FETCH-SEAL` | `H` over the identity and the transport commitment: the base key of fetch answers |
| `MONOLITH-V1-FETCH-RESPONSE` | `H` over the base key, the request and the responder's salt: the key of one answer |

Every label has the form `MONOLITH-V1-<NAME>`. The labels of the
classical baseline have the form `MONOLITH-<NAME>-V1`
(`MONOLITH-SESSION-V1`, `MONOLITH-CONTACT-CARD-V1`,
`MONOLITH-FINGERPRINT-V1`), so none of them is a label of this protocol.
The storage labels (`MONOLITH-VAULT-PAYLOAD-V1` and those of the message
and transfer stores) belong to the storage layer (`STORAGE.md`).
## 4. Handshake

The handshake is the Noise protocol
`Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`: the XK pattern of the
Noise Protocol Framework, revision 34, in which `s` and `e` stand for an
X25519 key and an ML-KEM-1024 key together, with the KEM tokens of
PQNoise. The token semantics are those of `clatter` 2.3.0, which wrote the
handshake vectors of section 20. The initiator is the Noise initiator and
the responder the Noise responder. Nothing in this section redefines
Noise; it fixes the parameters and says what Monolith checks.

    hybridXK:
      <- s
      ...
      -> skem, e, es
      <- ekem, e, ee
      -> s, se
      <- skem

### 4.1 Parameters

Protocol name, 48 ASCII bytes:

    Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256

It is longer than a SHA-256 output, so the initial handshake hash is the
SHA-256 of the name (Noise section 5.2), and the chaining key starts equal
to it.

- DH: X25519 (RFC 7748). KEM: ML-KEM-1024 (FIPS 203): encapsulation keys
  and ciphertexts of 1568 bytes, shared secrets of 32 bytes. Cipher:
  ChaCha20-Poly1305 (RFC 8439), with the 96-bit nonce formed as 32 zero
  bits followed by the 64-bit counter in little-endian order. Hash:
  SHA-256, with HMAC-SHA256 in the Noise HKDF.
- Static keys: the transport keys of each side, an X25519 key and an
  ML-KEM-1024 key, which the side's credential states (section 11.5).
  They are long-term keys, replaced by the rules of section 11.4.
- Ephemeral keys: an X25519 key and an ML-KEM-1024 key on each side,
  generated for each handshake and discarded with it. The responder's
  ephemeral ML-KEM key is sent in message 2 and never used, because
  `clatter` couples the two halves of `e`; the pattern is taken as
  published rather than changed for those 1568 bytes.
- Pre-message: the responder's transport keys, which the initiator takes
  from a credential of the responder that it verified against the
  responder's key event log (section 11.6), never from a card alone.
- Prologue, 52 bytes:

      "MONOLITH-V1-SESSION"     19 bytes
      suite (0x01)               1 byte
      responder identity        32 bytes

  The initiator uses the identity of the contact it dials. The responder
  uses its own. Section 4.6 says why the identity is there.
- Payloads: empty in messages 1, 2 and 4. The payload of message 3 is the
  initiator's card and credential (section 4.4).
- No pre-shared key.

### 4.2 Messages

Every message has a fixed size, on every connection. Each is read as
exactly that many bytes. There is no length prefix and no variable part.

| Message | Direction | Size | Content |
| --- | --- | --- | --- |
| 1 | initiator -> responder | 3184 | KEM ciphertext to the responder's static ML-KEM key (1568), ephemeral X25519 key (32), ephemeral ML-KEM key (1568), tag of the empty payload (16) |
| 2 | responder -> initiator | 3184 | KEM ciphertext to the initiator's ephemeral ML-KEM key (1568), ephemeral X25519 key (32), ephemeral ML-KEM key (1568), tag of the empty payload (16) |
| 3 | initiator -> responder | 6872 | encrypted X25519 transport key (32 + 16), encrypted ML-KEM transport key (1568 + 16), encrypted card and credential (145 + 5079 + 16) |
| 4 | responder -> initiator | 1600 | encrypted KEM ciphertext to the initiator's static ML-KEM key (1568 + 16), tag of the empty payload (16) |

The keys and ciphertexts sent in clear must pass the checks of section
10.2 (X25519) and 10.3 (ML-KEM). The card in message 3 is the binary form
of section 11.1 without invitation capability, 145 bytes; the credential
is the binary form of section 11.5, 5079 bytes.

Processing, in the terms of the Noise specification, section 5, with the
KEM tokens:

    h = SHA-256(protocol name);  ck = h
    MixHash(prologue)
    MixHash(responder X25519 transport key)
    MixHash(responder ML-KEM transport key)

    message 1:  skem     (ct, ss) = Encaps(responder ML-KEM transport key)
                         EncryptAndHash(ct)   (no key yet: sent in clear)
                         MixKeyAndHash(ss)
                e        MixHash(initiator ephemeral X25519 key)
                         MixHash(initiator ephemeral ML-KEM key)
                es       MixKey(DH(initiator e, responder s))
                payload  EncryptAndHash(empty)

    message 2:  ekem     (ct, ss) = Encaps(initiator ephemeral ML-KEM key)
                         MixHash(ct)
                         MixKey(ss)
                e        MixHash(responder ephemeral X25519 key)
                         MixHash(responder ephemeral ML-KEM key)
                ee       MixKey(DH(responder e, initiator e))
                payload  EncryptAndHash(empty)

    message 3:  s        EncryptAndHash(initiator X25519 transport key)
                         EncryptAndHash(initiator ML-KEM transport key)
                se       MixKey(DH(initiator s, responder e))
                payload  EncryptAndHash(card || credential)

    message 4:  skem     (ct, ss) = Encaps(initiator ML-KEM transport key)
                         EncryptAndHash(ct)
                         MixKeyAndHash(ss)
                payload  EncryptAndHash(empty)

    Split():    first key    frames from initiator to responder
                second key   frames from responder to initiator

The receiver of a KEM ciphertext decapsulates it with the matching secret
key, with implicit rejection: a wrong ciphertext gives a pseudorandom
shared secret, and the failure shows only as a tag that does not verify.
An X25519 result of all zeros ends the handshake.

Measured in the lab: its engine gives the same bytes on the wire and the
same transport keys as `clatter` 2.3.0 for this pattern
(`research/pq-lab/tests/clatter_vectors.rs`), and the same bytes as
`snow` 0.10.0 for the classical XK (`tests/engine.rs`).

### 4.3 Order

    Initiator                                   Responder

      [fetch requests                   ---->
                                        <----   fetch answers]  (section 18)
      message 1                         ---->
                                                checks message 1
                                        <----   message 2
      checks message 2: the responder
        holds both transport keys of
        the credential that was dialed
      message 3                         ---->
                                                checks message 3
                                        <----   message 4
      checks message 4
      its log, in pages                 ---->
                                                takes the pages; checks the
                                                  credential with the log
      frames                            <--->   frames

The responder proves in message 2 that it holds both of its transport
keys: the tag of message 2 is under keys derived from `es` (its X25519 key)
and from the `skem` of message 1 (its ML-KEM key). The initiator sends its
transport keys, card and credential only after that, in message 3,
encrypted so that only that responder can read them.

The initiator's ML-KEM transport key is proven by nothing in the
handshake messages: message 4 is the responder's encapsulation to it. Only
the initiator's first frame after message 4, under keys that depend on
that encapsulation, shows that the initiator could decapsulate it, so the
responder takes the initiator's transport keys as authenticated only when
that frame decrypts. It takes the
initiator's identity as authenticated only when the credential of message
3 has verified with the initiator's log (section 4.7).

After message 4 both sides hold two cipher states, one per direction, and
the handshake hash `h`.

### 4.4 Checks

The initiator:

1. Before it sends anything: the credential it dials is one it holds of a
   contact, chosen by the rules of section 11.4, under the head of the
   log it holds of that contact (section 11.6); the contact is not in
   conflict and not abandoned (section 16.3); and its identity is not the
   initiator's own.
2. Message 2 is 3184 bytes, its ephemeral X25519 key is valid (section
   10.2), its ephemeral ML-KEM key and its KEM ciphertext pass the checks
   of section 10.3, and Noise accepts it. A message 2 that Noise accepts
   shows that the sender holds both transport keys of the dialed
   credential and used its identity in its prologue.
3. Before message 3, which carries its identity, card and credential: the
   responder is admitted against the record of the identity as it is then
   (section 6.2). Message 3 is written only if the peer may learn the
   initiator's identity: the keys it proved stand, at that moment, for an
   identity the initiator holds as a requested or accepted contact
   (section 6.2, last table). Otherwise message 3 is not sent, no session
   is made, and the initiator closes, as for a failed check 2. While
   message 3 is being written, a withdrawal of the session (section 11.4)
   ends the write and closes the stream. Bytes the stream accepted before
   that cannot be called back; what is prevented is everything after them.
   The first 48 bytes of message 3 carry the initiator's X25519 transport
   key, encrypted to the responder, and that key alone tells a responder
   who knows the initiator's credential who is dialing. In practice a
   local stream takes the 6872 bytes of message 3 in one write. Locally
   the reason a peer was refused is kept: a conflict is reported to the
   user as such, as in section 6.2. The peer sees only the stream close,
   as after a failed check 2.
4. Message 4 is 1600 bytes and Noise accepts it. The initiator has then
   authenticated the responder under both families, and sends its log
   (section 4.7).

If check 2 fails the initiator closes. It has sent 3184 bytes that carry
no identity. The responder's keys may have changed since the initiator
took them: the initiator fetches the responder's log and credential on a
new stream with the card it holds (section 18), and what verifies is
judged by section 11.4. If the fetch fails too, the failure is reported
to the user as an identity mismatch: the service at the contact's address
did not prove the contact's keys. An initiator cannot tell an impostor
from a contact whose keys changed beyond what it can follow, or from a
service that is not Monolith at all, and the interface says so. This is
never resolved automatically, and there is no option to continue. During
a rotation of the peer's transport keys the dial of an authorized
successor that fails is followed by a dial of the active credential and
is not reported (section 11.4); that is a new dial, not a way to go on
with this one.

The responder:

1. Message 1 is 3184 bytes (section 18.3 says how it is told from a fetch
   request), its ephemeral X25519 key is valid, its ephemeral ML-KEM key
   and its KEM ciphertext pass the checks of section 10.3, and Noise
   accepts it. A message 1 that Noise accepts shows that the sender knows
   the responder's transport keys and identity. These are not secrets;
   see section 4.6.
2. Message 3 is 6872 bytes and Noise accepts it. Noise then knows the
   initiator's transport keys, which must pass sections 10.2 and 10.3,
   and has verified that the initiator holds the X25519 one.
3. The payload is a valid card (section 11.2) that carries no invitation
   capability, followed by a credential that decodes (section 11.5).
4. The card and the credential agree: the same identity, key state, epoch
   and endpoint, and the card's transport commitment is the credential's.
   The credential's transport keys are byte for byte the keys Noise
   received in this message.
5. The identity is not the responder's own.

These checks use nothing the responder holds about the identity, so the
handshake behaves the same for every initiator with a well-formed message
3. The responder then writes message 4. The credential's signature can be
checked only with the initiator's log, which follows message 4 (section
4.7); what the responder holds about the identity is looked at only then.

### 4.5 Bounds and failures

- A side reads exactly the bytes of the message it expects: 3184 for
  messages 1 and 2, 6872 for message 3, 1600 for message 4. It reads
  nothing more before message 4 is complete. The pages of section 4.7
  are frames, read under the rules of section 5.
- The handshake, with the initiator's pages, must complete within
  `HANDSHAKE_TIMEOUT`, counted from the end of the last fetch answer on
  the stream, or from the start of the stream when there was none
  (section 18.5), and a log of more than one page within one stage more
  for each page that another follows: the deadline of P13, which
  `RESOURCE_LIMITS.md` section 4 sets (section 21).
- Any failure ends the handshake by closing the stream. Nothing is sent:
  Noise has no error messages and Monolith adds none. Every failure looks
  the same to the peer, whichever check failed. The one exception is
  after message 4 and is not a failure of the handshake (section 4.8).
- The cost a caller can impose on a responder: with a message 1 that
  Noise rejects, one ML-KEM decapsulation and one X25519 operation. With
  a valid message 1, one decapsulation, one encapsulation, two X25519
  operations and the generation of an ephemeral pair, and one pending
  handshake of at most `PENDING_HANDSHAKE_BYTES` until message 3 arrives
  or the timeout expires. With a valid message 3, one more X25519
  operation, one encapsulation and the checks of section 4.4; then the
  pages of at most `MAX_EVENTS_PER_CONNECTION` events, each one composite
  verification, and the verification of one credential.

### 4.6 What the keys in the handshake stand for

Noise authenticates transport keys. Three things bind them to identities.

The credential. An identity states its transport keys in a credential,
signed by the authority keys of the head of its key event log (section
11.5). The initiator holds the responder's credential, verified with its
log, before it dials. The responder receives the initiator's card and
credential in message 3, checks that the transport keys are the ones Noise
received, and verifies the credential with the initiator's log after
message 4.

The log. The identity is the digest of the first event of its log
(section 16), and every later key state is reached from it by events
signed with keys the previous state committed to. A credential counts only
under the head of the log, so a key that an identity rotated away from
speaks for it no more.

The prologue. A credential says that an identity vouches for transport
keys. It does not say that the holder of the transport keys agrees to be
that identity. Without something more, an identity could sign a
credential that names another party's endpoint and transport keys. A peer
that took it would reach the other party, complete the handshake, and
attribute the session to the wrong identity. The responder therefore puts
its own identity into the prologue, and the initiator the identity it
dialed. If they differ, message 1 fails. For the initiator's side the same
binding comes from message 3: the credential is inside the handshake, so
it is the holder of the transport keys who presents it.

Knowing a responder's transport keys and identity is not possession of a
secret: whoever holds its card can fetch them (section 18). A caller
without them gets no reply at all, which keeps a party that has only the
onion address from learning anything, and that is all it does. It is not
access control.

### 4.7 The initiator's log

After message 4 the initiator sends its key event log in pages (section
17.1): the whole log from the inception, or its last
`MAX_EVENTS_PER_CONNECTION` (64) events if it is longer, in pages of at
most `MAX_PAGE_EVENTS` (8) events, with no overlap, each page in one
LogPage frame (section 8.11). The first page is the initiator's first
frame. What it sends is a function of its own log alone, the same on a
first contact and on every reconnection; to a contact that section 19.3
calls pending, a device restored from a backup sends its log up to the key
state of the backup's credential, which it presents; the responder states
nothing about what it holds, so nothing the initiator sends answers to it.

The responder:

1. Reads every page the initiator sends. The count of the first page
   gives their number: the smaller of the count and 64 events, in pages
   of 8. Every later page must carry the same count, or the connection
   ends. It takes each page as section 17.2 says, from what it holds of
   the identity or from nothing, and verifies every event either way,
   including the pages after the one that brought it to the initiator's
   head.
2. After the last page, if it holds the initiator's whole log, checks the
   credential of message 3 against the card of message 3 and the log
   (section 11.6). Only then is the initiator admitted (section 6.2).
3. Before that point it sends nothing but the end of the connection on a
   failure, or the pages of section 4.8, and changes nothing it holds but
   a conflict mark or the abandonment of an identity it holds, which the
   events prove whoever brings them (sections 16.3 and 16.4). Once the credential verifies, it stores what the pages
   added to the log of an identity it holds, and the credential, durably,
   before it admits the initiator; for an identity it does not hold it
   keeps the verified log in memory with the session, for a request that
   may be queued (section 12).

If the pages extend the log of an identity the responder holds, as a
contact or as requested, to a head that commits to nothing, they are the
identity's abandonment (section 16.4). The responder takes them all the
same: it stores the events and marks the record abandoned in one durable
write (S31), and withdraws the identity's sessions (section 11.4). It does
not check the credential of message 3 against the head, because an
abandoned identity has no credential that counts; it admits nothing and,
after the last page, ends the connection, as on any failure. The pages of
an identity it does not hold are not taken: the credential fails section
11.6 and the responder keeps nothing.

If the pages cannot be joined to what the responder holds (a log longer
than 64 events whose events before the last 64 the responder does not
hold), the responder reads every page all the same, then ends the
connection and keeps nothing. It never dials the endpoint of the card of
message 3, which nothing has verified. It takes such a log only by a fetch
its own user causes: importing the identity's card and dialing it
(section 18), after which the identity's connections complete. This is
one of the two cases where what a responder does before admission depends
on what it holds, the other being section 4.8: an initiator whose log is
longer than 64 events learns whether the responder holds its earlier
events (`THREAT_MODEL.md` section 10.2).

### 4.8 Pages for an initiator behind its own log

An initiator restored from a backup may hold an older state of its own
log than its contacts hold (`IDENTITY_LIFECYCLE.md` section 6). Its
credential then names a key state that is no longer the head, and a
contact refuses it (section 11.6). Such a contact gives it the events it
is missing:

- When the credential of message 3 fails section 11.6 only because the
  key state it names is an event the responder holds of the identity
  other than the head, after every page agreed with what the responder
  holds and the credential's signature verified with the keys of that
  state, the responder sends the initiator the events of the identity's
  log that follow the last event of the initiator's pages, at most 64,
  in the pages of section 17.1, each in one LogPage frame (section 8.11)
  carrying the number of events the responder holds as its count. It
  then sends Close.
- It does so only if the record of the identity is not in conflict and
  not abandoned. It admits nothing, stores nothing and changes nothing.
- The initiator takes these pages only if it marked itself as restoring
  (`IDENTITY_LIFECYCLE.md` section 6.3), or dialed a contact that section
  19.3 calls pending, and only as the first frames from the responder;
  otherwise a LogPage frame there is a violation. It takes them as any
  page of its own log (section 17.2), from its log up to the key state
  of the credential it dialed with or, after its rotation, up to the head
  it rotated from, and connects again for the rest while the count is
  ahead of what it holds. The head it reaches is the furthest that
  contact holds, not necessarily the identity's; section 19.3 says when
  the device may rotate from it, and what it does when it rotated
  already.

Why this is allowed: the initiator proved that it holds the transport
keys that a credential of the identity, signed under a key state the
responder accepted, stated. The events are the identity's own, which the
identity hands to every holder of its card (section 18); what the
responder shows is that it holds the identity, to a holder of the
identity's keys. A peer that holds no such keys gets nothing more than
the end of the connection.

### 4.9 Authentication and key confirmation

- After message 2 the initiator has authenticated the responder: message
  2 is readable only by a holder of both of the responder's transport
  secret keys (`es` and the `skem` of message 1).
- Message 3, with the initiator's identity, is sealed under keys that only
  that holder can compute. S51 holds: the local identity goes into message
  3 only after the responder was authenticated by both families, and only
  to keys that may learn it.
- After message 4 the initiator knows that the responder processed
  message 3: the empty payload of message 4 is sealed under a key that
  depends on the chaining key after message 3 and on the secret of
  message 4. That confirms the responder's keys to the initiator; it
  confirms nothing about the initiator.
- The responder authenticates the initiator's transport keys only when the
  initiator's first frame after message 4 decrypts: that frame is the
  only proof that the initiator holds its static ML-KEM key, because its
  key depends on the secret the responder encapsulated to that key in
  message 4. It authenticates the
  initiator's identity only when the credential has verified with the log
  (section 4.7). It MUST NOT admit the initiator, deliver anything from it
  or change any state for it before both.

What is not claimed: deniability, as in the classical baseline, none.
Identity hiding of the responder: as in XK, its transport keys are never
sent; a passive observer can check a candidate key only by holding it.
Traffic volume: a first contact adds the fetch to the stream; the
initiator's log adds 7446 bytes an event, at most 64 events, on every
connection. A symbolic model of the handshake and its results are in
`research/pq-lab/formal/` (`CRYPTOGRAPHY.md` section 4.10).
## 5. Frames

After the handshake every transmission is a frame:

    u16 length || ciphertext[length]

`length` must satisfy

    1040 <= length <= 64528  and  (length - 16) mod 1024 == 0

No frame is accepted before the session is in `LogExchange` (section 7).
In `LogExchange` only LogPage frames are accepted, from the initiator,
and their `length` is the padded size of the page they carry. In
`AuthenticatedUnknown`, `length` must be exactly 1040, except for the
LogPage frames a responder sends to an initiator behind its own log
(section 4.8). A length that fails these checks is a violation and is
detected before the ciphertext is read.

The ciphertext is one Noise transport message: the plaintext encrypted with
the cipher state of that direction (section 4.2), nonces counting from
zero, empty associated data. A decryption failure is a violation. Frames
cannot be reordered, dropped or replayed without causing one, and a frame
of another session does not decrypt.

The plaintext is:

    u16 type || u16 body_length || body[body_length] || padding

- `padding` is zero bytes up to the next multiple of 1024. The plaintext
  length must equal `4 + body_length` rounded up to a multiple of 1024; more
  padding than necessary, or a non-zero padding byte, is a violation.
- `type` must be an assigned code (section 8). An unassigned code is a
  violation. There are no ignorable message types in this version; a type that
  is added later needs a new protocol label (section 3).
- The message must be legal in the current session state (section 7). This
  is checked before the body is parsed.

One frame carries one message. No message spans frames.

### 5.1 Frame parameters

Two numbers in this section are parameters, not constants of the design:

- P, the padding block. This document uses P = 1024. That value is
  provisional; ADR 0003 gives the trade-off and the alternatives.
- T, the number of bytes the session layer adds to each frame: 16, the
  authentication tag of a Noise transport message.

In terms of them:

- the plaintext length is a multiple of P, at least P, and at most the
  largest multiple of P that keeps `length` within 65535;
- `length` is the plaintext length plus T;
- before a session is confirmed, the plaintext is no longer than the padded
  size of the largest message that is legal then, the LogPage frames of
  sections 4.7 and 4.8 aside. That message is a ContactRequest of 806
  bytes, 810 with its header. For P = 1024 this is one block, which is
  where "exactly 1040" comes from.

A pair of values is usable only if P is larger than the 4-byte message
header, P + T is at most 65535, and the largest plaintext can hold every
message other than a FileChunk at its largest size. The largest of those is
a LogPage of 8 events, 59578 bytes; an EndpointUpdate is at most 57211
(section 8.8). An implementation refuses any other pair.

A FileChunk is cut to the frame: a full chunk carries as much data as the
largest body holds after the 16-byte transfer identifier and the 2-byte
length, and never more than 64490 bytes.

The limits 1040, 64528, 64512, 64508 and 64490 elsewhere in this document
are these rules evaluated for P = 1024 and T = 16. An implementation takes
P and T as parameters, so that changing either is a change of two numbers
and not of the frame decoder.

Padding hides the exact length of short messages from anyone who can see
ciphertext lengths on the path between the application and Tor. It is not a
defense against traffic analysis; see `THREAT_MODEL.md`, adversary L.

## 6. Identity authentication

### 6.1 Authentication by the handshake

The identity of each side is established by the handshake of section 4,
the credentials and the key event logs. There is no separate identity
proof and no message for one. Message code 0x0001 is not assigned.

- For the initiator, the peer's identity is the identity of the
  credential it dialed, which it verified with the peer's log before it
  dialed (section 11.6). Message 2 proved that the peer holds the
  transport keys of that credential.
- For the responder, the peer's identity is the identity of the card and
  credential of message 3, after the checks of section 4.4 and once the
  credential has verified with the initiator's log (section 4.7).

The signatures the protocol verifies are those of key events and
credentials, each composite (section 10.5). None is made during a
session: events and credentials are made when the identity rotates or
changes its transport keys or endpoint, and travel in pages, fetch
answers, message 3 and EndpointUpdate.

### 6.2 Result and standing

When the handshake and the checks of section 4.4 have succeeded and, on
the responder, the initiator's credential has verified with its log
(section 4.7), both sides are in `AuthenticatedUnknown`: the peer's
identity is proven, and whether the two are contacts has not yet been
confirmed on this session. Section 6.4 says how a session leaves that
state.

An initiator has no confirmation that the responder accepted its
credential until the first frame from the responder after its pages
decrypts. A responder can produce such a frame only if it processed
message 3.

Authentication says who the peer is. It does not say what the peer may
do. A peer with a valid credential that the local side has never seen,
has declined, has blocked or has deleted is authenticated exactly like a
contact, and is then handled by sections 6.4 and 12.

Each side decides the standing of the peer from its own record of the
identity and from the credential that stands for the peer on this
session. For a responder that is the credential presented in message 3.
For an initiator it is the credential it dialed. In both cases the
handshake proved that the peer holds the transport keys of that
credential, and the credential is under the head of the peer's log as
the side holds it.

For an identity held as a contact, the record includes its key event log
(section 16.3) and its credentials (section 11.4): the active credential,
whose transport keys stand for the contact, an authorized successor, a
pending successor, and the retired transport keys. The credential of the
session is compared with them. "Transport keys" below is the pair of an
X25519 key and an ML-KEM-1024 key; two credentials state the same
transport keys only if both keys are equal byte for byte. "Lower",
"greater", "older", "newer" and "the position of" refer to the order of
section 11.4: the sequence number of the key state first, then the epoch.

| Record of the identity | Credential of this session | Standing for this session |
| --- | --- | --- |
| none, declined or blocked | any valid credential | not a contact (section 12) |
| requested or accepted | the active transport keys, the active credential | as the record says |
| requested or accepted | the active transport keys, older than the active credential | as the record says; the credential is not taken (section 11.4) |
| requested or accepted | the active transport keys, newer than the active credential | as the record says; the credential becomes the active credential at once (section 11.4) |
| requested or accepted | the transport keys of the authorized successor, not older than the announced credential | as the record says; the successor is promoted and the previous transport keys retired (section 11.4) |
| requested or accepted | other transport keys, newer than the active credential and than the authorized successor | not a contact; the credential is held as the pending successor and shown to the user (section 11.4) |
| requested or accepted | the position of the active credential or of the authorized successor, with other transport keys or another endpoint | not a contact; reported to the user as a conflict |
| requested or accepted | other transport keys, older than the active credential or than the authorized successor, the retired transport keys, or a credential of the authorized transport keys older than the announced one | not a contact |

The credential of the session is under the head of the log: section 11.6
refuses every other before the table is read. The credentials held may be
under earlier key states; a credential under a later key state is newer
than every one under an earlier state, whatever their epochs. A responder
that refuses the credential of message 3 because it is under a key state
of the identity that is not the head makes no session; section 4.8 says
what it sends. A record in conflict (section 16.3) or of an abandoned
identity opens no session at all: the credential fails section 11.6, and
the initiator fails check 1 of section 4.4.

The last two rows of the table are the stale-credential rule. A
credential that is older than what the local side holds, or that
contradicts it, does not open a contact session, even though its
signature is valid and the peer holds its transport keys. The peer is
treated like any identity that is not a contact and sees the same generic
behavior (section 12.1); it is not told why. This keeps transport keys
that an identity has retired from being used against the contacts that
promoted their successor.

The row before them is the continuity rule. A valid signature of the
identity shows that the identity issued the credential. It does not by
itself make new transport keys the ones that stand for the contact: that
takes an announcement through the active transport keys or the user's
confirmation. A peer with new transport keys and no such announcement
sees what a stranger sees, and the active transport keys keep working.

The standing of a contact follows from the transport keys the peer
proved and the credentials as they are now, not from the credential
object alone: the holder of the active transport keys is the contact even
with an older credential of them under the head, and a credential of
other transport keys is not, whatever its signature.

The record is read when the peer is authenticated, not when a dial
begins, and the standing is decided and what the credential changes is
recorded in one step on the local contact state, with nothing in between
that waits. For an initiator that is after message 2. If the record
changed while the dial was in progress so that the proven keys no longer
stand for a contact, the initiator does not send message 3 and no session
exists (section 4.4, check 3).

A session already open loses its standing when the transport keys it was
authenticated with are retired, when the record of its identity follows a
rotation of the identity (section 16.3), or when the record is deleted,
blocked or marked in conflict: it is withdrawn, ends with Close, and
delivers nothing more (section 11.4).

What each standing means, as a responder, which learns the initiator's
identity from message 3, and as an initiator, which decides whether to
send its own in message 3:

| Standing for this session | Initiator sends message 3 | Session made | Contact session | Application data | Slot for strangers | Ends |
| --- | --- | --- | --- | --- | --- | --- |
| accepted or requested: the active transport keys, with a credential that contradicts no credential held | yes | yes | after confirmation (section 6.4) | after confirmation | no | at `UNKNOWN_SESSION_TIMEOUT` if not confirmed |
| accepted or requested: a proven authorized successor, promoted | yes | yes | after confirmation | after confirmation | no | as above |
| a pending successor | no | as responder only | no | no | yes | Close after the first message, or at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` |
| the retired transport keys | no | as responder only | no | no | yes | as above |
| a credential of other transport keys older than the active credential or than the authorized successor | no | as responder only | no | no | yes | as above |
| a credential that states something else at the position of the active credential or of the authorized successor | no | as responder only | no | no | yes | as above |
| no record | no | as responder only | no | no | yes | as above; a request is considered |
| declined | no | as responder only | no | no | yes | as above |
| blocked | no | as responder only | no | no | yes | as above |

A responder makes a session for every peer whose credential verifies
with its log, so that what it sends cannot be told apart by standing
(section 12.1); every row but the first two is the same session of a
stranger. An initiator sends message 3, and with it its identity, only
for the first two rows, so an outbound session is always one with a
contact and never takes a slot for strangers. A peer whose transport keys
are pending or retired, or whose record was deleted, declined or blocked
while the dial was in progress, learns nothing of the initiator from that
dial: a change before the admission gives no message 3, and one after it
withdraws the session, which stops the write of message 3 (section 4.4,
check 3).

Budgets are applied at this point according to the standing for this
session, not according to the record alone. A session whose standing is
requested or accepted counts against `MAX_CONTACT_SESSIONS`. Every other
session, that of a contact with a stale credential or pending transport
keys included, counts against `MAX_UNKNOWN_SESSIONS` and
`UNKNOWN_SESSION_RATE`; if the rate is exhausted, the local side closes.
(Monolith does not enforce that rate: `RESOURCE_LIMITS.md` section 6.)
Holders of a card who are not contacts therefore cannot use up
the room that contacts need, and the holder of retired transport keys
cannot use up the room or the rate of the identity they belonged to. They
can use up the room for other strangers; see `RESOURCE_LIMITS.md` section
12.

No other check is applied here. In particular a blocked identity is not
turned away at this point; it is handled like any other identity that is
not a contact (section 12), so that being blocked cannot be told from
being unknown.

### 6.3 Extensions

Monolith Protocol v1 has no optional extensions and no negotiation. An extension that
is added later is a new protocol label (section 3). Labels describe
protocol behavior only and are never used to convey platform, build or
product information.

### 6.4 Contact confirmation

What a side sends first in `AuthenticatedUnknown` depends only on what it
holds locally about the peer's identity, through the standing of section
6.2:

| Standing of the peer | First message |
| --- | --- |
| accepted contact | ContactAccept |
| requested (the user imported the peer's card; no acceptance seen yet) | ContactRequest |
| none, declined, blocked, or a contact whose credential is stale or whose transport keys are pending for this session | nothing |

A session becomes `AuthenticatedContact` on a side when both of these are
true: the side holds the peer as an accepted contact, and it has received
ContactAccept from the peer on this session. A side sends no message other
than ContactAccept, ContactRequest and Close before that.

A side that was confirmed before it sent its own ContactAccept, because it
held the peer as requested and the peer's ContactAccept arrived, sends its
ContactAccept next. Until that has gone out it sends nothing but Close:
the peer takes contact-only messages only after it has received the
ContactAccept of this side.

This is repeated on every session and costs one frame in each direction.
Its purpose is that no contact-only message is ever sent to a peer that
would reject it. If one side deleted the other, lost its state or restored
an old backup, the session does not get confirmed. The protocol does not
repair the disagreement itself: the side that still holds the contact keeps
offering ContactAccept and sees the contact as not confirmed until one of
the two users sends a new request.

Receiving, in `AuthenticatedUnknown`:

- ContactAccept from a peer held as accepted: confirmed, as above.
- ContactAccept from a peer held as requested: the peer accepted. Mark it
  accepted, send ContactAccept, and the session is confirmed.
- ContactRequest from a peer held as requested: both sides asked. Mark it
  accepted and send ContactAccept. The session is confirmed when the peer's
  ContactAccept arrives.
- ContactRequest from a peer held as accepted: the peer does not know yet,
  or has lost its record. ContactAccept was already sent; nothing more to
  do.
- Anything from a peer with no record, declined or blocked, or from a
  contact whose credential is stale or whose transport keys are pending
  for this session: section 12.

Before any of this, a ContactRequest is checked against the proven identity
(section 8.3). That check does not depend on the record of the peer.

A peer sends at most one ContactRequest on a session. A second one before
the session is confirmed is a protocol violation.

A session that is not confirmed within `UNKNOWN_SESSION_TIMEOUT` of the
handshake is closed with Close.

## 7. Session states

    Connecting -> Fetch -> CryptoHandshake
    Connecting -> CryptoHandshake -> LogExchange -> IdentityAuth
    IdentityAuth -> AuthenticatedUnknown -> AuthenticatedContact
    any state -> Closed
    LogExchange, AuthenticatedUnknown, AuthenticatedContact -> Closing -> Closed

| State | Meaning | Messages accepted from the peer |
| --- | --- | --- |
| Connecting | Stream being opened | none |
| Fetch | Fetch requests and answers are exchanged (section 18); the initiator does not yet hold the responder's log and credential, or checks them again | none (fetch requests and answers only) |
| CryptoHandshake | Noise handshake messages are exchanged; on the initiator, the standing of section 6.2 is applied after message 2 | none (the four fixed-size handshake messages only) |
| LogExchange | Noise handshake complete and the checks of section 4.4 passed; the initiator sends its log in pages (section 4.7) | on the responder, LogPage from the initiator; on the initiator, none |
| IdentityAuth | The responder checks the initiator's credential with its log (section 11.6), binds the identity to the session and applies the standing of section 6.2; the initiator passes through it at once | none |
| AuthenticatedUnknown | Peer's identity proven; contact relationship not confirmed on this session | ContactRequest, ContactAccept, Close; on a restoring initiator, LogPage as the first frames from the responder (section 4.8) |
| AuthenticatedContact | Both sides hold each other as accepted contacts and have said so on this session | every message type |
| Closing | Close sent; the stream is being shut down | none |
| Closed | Terminal | none |

A session never moves backwards, and every session that delivers
anything passes through `AuthenticatedUnknown`. The initiator moves from
`LogExchange` to `AuthenticatedUnknown` once its last page is written. The
responder moves from `LogExchange` to `IdentityAuth` once it has read the
number of pages the first one announced (section 4.7); it goes from
`LogExchange` to `Closing` only to send the pages of section 4.8, and to
`Closed` on any failure. The implementation of this table in the
classical baseline was `MessageType::may_be_received_in` and
`SessionState::can_transition_to` in `monolith-protocol`, with the logic
of sections 6.4 and 12 in `session::Session`; Stage 2 of
`IMPLEMENTATION_PLAN.md` brings them to this table.

A session enters `AuthenticatedUnknown` only for the identity that the
handshake and the log established (section 6.1), and only through a
completed handshake. The session ends if that identity is the local one,
and, on a session the local side opened, if it is any identity other than
the one that was dialed. An implementation does not let a caller move a
session into `AuthenticatedUnknown` by any other route.

A Close that is received ends the session at once: the receiver goes to
`Closed`. After a Close was sent or received, a side stops reading from the
stream. Bytes still in flight are dropped without being decoded.

A session leaves `AuthenticatedUnknown` within `UNKNOWN_SESSION_TIMEOUT`,
by confirmation or by closing.

The object that holds the logic of this table holds no key. The object
that exists only for a peer that completed a handshake, and the only one
that can read or write a frame, is the authenticated session of the
session layer. That is what the rest of an implementation holds.

### 7.1 Session limits

A session ends when the first of these is reached, and a new handshake
replaces it:

| Limit | Value |
| --- | --- |
| Age | 24 hours (`MAX_SESSION_LIFETIME`); 48 hours while a file transfer is active (`MAX_SESSION_LIFETIME_WITH_TRANSFER`), which a side may decline to use |
| Frames one side sends | 2^32 (`MAX_FRAMES_PER_DIRECTION`) |
| Ciphertext bytes one side sends | 2^40 (`MAX_BYTES_PER_DIRECTION`): the sum of the frame length fields |

Both sides apply the same values. They are constants of the protocol and
are not negotiated.

- A side that has reached a limit sends nothing but Close. Of the frame
  and byte limits it keeps one frame and 1040 bytes back, so that the
  Close always fits.
- Each side counts the age from the moment it completed the handshake, on
  its own clock. The two moments are up to one handshake apart.
- The longer age limit applies while a file transfer is active, and only
  if the transfer was already active when the session reached 24 hours. A
  transfer that would begin later does not extend the session, and no
  transfer is started on a session that is past 24 hours. When the
  transfer ends, the ordinary limit applies again, so a session past 24
  hours then sends nothing but Close. A side may close a session at 24
  hours whatever its transfers do: since Phase 8 they go on over the next
  session (section 13), and Monolith does so.
- A receiver takes frames until `SESSION_CLOSE_GRACE` after the age limit
  that applies. This lets the last frames that were sent in time, and the
  Close, arrive from a peer whose clock started a little later. A frame
  that arrives after that is a violation. So is a frame beyond the frame
  or byte limit.
- A side closes the session itself, with Close, when it reaches the age
  limit, also while it is waiting for the rest of a frame. A peer that
  sends a frame a byte at a time does not keep a session past its age.
- There is no rekey and no way to reset a counter. There is no session
  resumption.

How long one frame may take to arrive, and how long a session may go
without a complete frame, are local limits: `FRAME_READ_TIMEOUT` and
`IDLE_TIMEOUT` in `RESOURCE_LIMITS.md` section 4. A session that misses
one of them ends without a Close.

## 8. Messages

All sizes are body sizes. "States" lists where the message may be received.

| Code | Name | Body size | States |
| --- | --- | --- | --- |
| 0x0002 | Close | 0 | Unknown, Contact |
| 0x0003 | Ping | 8 | Contact |
| 0x0004 | Pong | 8 | Contact |
| 0x0010 | ContactRequest | 150 to 806 | Unknown, Contact |
| 0x0011 | ContactAccept | 0 | Unknown, Contact |
| 0x0020 | ChatMessage | 19 to 16402 | Contact |
| 0x0021 | MessageAck | 16 | Contact |
| 0x0030 | Profile | 4 to 1156 | Contact |
| 0x0031 | EndpointUpdate | 12535 to 57211 | Contact |
| 0x0032 | LogRequest | 8 | Contact |
| 0x0033 | LogPage | 7456 to 59578 | Log, Unknown, Contact (section 8.11) |
| 0x0040 | FileOffer | 27 to 281 | Contact |
| 0x0041 | FileAccept | 24 | Contact |
| 0x0042 | FileReject | 16 | Contact |
| 0x0043 | FileChunk | 19 to 64508 | Contact |
| 0x0044 | FileComplete | 48 | Contact |
| 0x0045 | FileAbort | 16 | Contact |

Code 0x0001 is not assigned. "Log" is `LogExchange`, "Unknown"
`AuthenticatedUnknown`, "Contact" `AuthenticatedContact`.

No message has a field that names a third party. The only identities,
endpoints and key events on the wire are the sender's own, inside
structures the sender's identity signed, with the one exception of the
pages of section 4.8, which are the receiver's own.

### 8.1 Close (0x0002)

Empty body. The sender will send nothing more and closes the stream after
writing the frame. The receiver stops processing and closes. Close carries
no reason. A stream that ends without Close is treated as a failure of the
transport; the effect on queued messages and transfers is the same.

Close is sent whenever a side ends a session on purpose: the user quits, a
session limit is reached, a duplicate session is resolved, or an
unconfirmed session is turned away (section 12). After a protocol violation
the stream is closed without it. Frames that arrive after Close was sent or
received are discarded without being processed.

### 8.2 Ping (0x0003) and Pong (0x0004)

    [8] nonce

A side that has received no frame for a randomized interval between
`PING_INTERVAL_MIN` and `PING_INTERVAL_MAX`, and wants to keep the session,
may send a Ping with a random nonce. The receiver answers every Ping with
a Pong carrying the same nonce. A Pong that does not match an outstanding
Ping is a violation. A Ping that is not answered within `PONG_TIMEOUT`
ends the session.

Monolith keeps no idle session (ADR 0009): it closes a session with
nothing to carry after `SESSION_LINGER`, and sends a Ping only to probe a
duplicate session (section 14), with `DUPLICATE_PROBE_TIMEOUT` for its
Pong. A session neither side uses ends at `IDLE_TIMEOUT` at the latest.
A session has at most one Ping of Monolith outstanding: a probe asked
while one is sends none, and the Pong of that one answers it. A Pong that
comes once the probe was decided still answers its Ping: it is taken and
dropped, and the decision stands. A Ping not answered within
`PONG_TIMEOUT` ends the session with Close. Both timeouts count only the
time the session is read (`RESOURCE_LIMITS.md` section 6): a wait of the
local side, for its store or before an acknowledgement, does not use them
up (`DESIGN_QUESTIONS.md` P7-6).

Since frames are read in order, a Pong also shows that the peer read
every frame written before the Ping it answers. Monolith uses that as a
barrier for file messages (section 13.1): it writes a Ping after a
message whose reading it needs to know of, or waits for the Pong of an
outstanding Ping and then writes one, and takes the Pong as proof. A
barrier is one more use of the one Ping outstanding.

### 8.3 ContactRequest (0x0010)

    [145]        card           the sender's card, no capability
    u8           has_capability 0x00 or 0x01
    [16]         capability     present only if has_capability is 0x01
    text<0..128> display_name
    text<0..512> introduction

`card` must be a valid card (section 11.2) that carries no capability of
its own, and its identity, key state, transport commitment, epoch and
endpoint must be those of the credential that authenticated the sender on
this session: for an initiator, the credential of message 3, so that the
card is byte for byte the card of message 3; for a responder, the
credential the initiator dialed. A request whose card fails these checks
is a protocol violation: the stream is closed and nothing is sent. The receiver makes this check before it looks
at what it holds about the sender, so the outcome is the same for a
stranger, a blocked identity and a contact.

`capability` is the invitation capability copied from the card of the peer
being asked (section 12): on a session the local side opened, the card
that was dialed; on one the peer opened, the card of the peer that the
local side holds. A request with any other capability is not sent. When
the user imports another card of the same identity that differs only in
its capability, that card becomes the held card (section 12.2).

Receiver behavior is in sections 6.4 and 12. The receiver's response to a
well-formed request from an identity it neither requested nor accepted is
always the same: it sends Close.

Received in `AuthenticatedContact`, a ContactRequest is validated in the
same way and then ignored.

### 8.4 ContactAccept (0x0011)

Empty body. Tells the peer that the sender holds it as an accepted contact.
Section 6.4 defines when it is sent and what it does. From an identity the
receiver neither requested nor accepted it has no effect and is answered
like a request that was dropped: with Close.

Received in `AuthenticatedContact`, a ContactAccept is ignored.

### 8.5 ChatMessage (0x0020)

    [16]           message_id
    text<1..16384> text

`message_id` is 16 bytes from the CSPRNG, chosen by the sender. It carries no
time or counter.

The receiver looks the identifier up among the messages it holds from
that contact record, and among the identifiers of received messages the
user deleted (the newest `MESSAGE_DEDUP_WINDOW` of them), in the same
step in which it would store the message (ADR 0008). If the identifier
is held, it stores nothing and, once the state that holds it is durable,
sends MessageAck again. If not, it stores the message with its
identifier, waits until that is durable, and only then sends
MessageAck. A message it cannot store (a limit, a failed write) is
not acknowledged; the sender keeps it and sends it again later.

The message store keeps all of this across restarts, so a message the
sender resends after a restart of the receiver is acknowledged and not
taken in a second time (ADR 0007).

No timestamp is transmitted. Each side records its own local time of
sending and receiving if it wants one.

### 8.6 MessageAck (0x0021)

    [16] message_id

The message with this identifier was received, validated and is durably
held in the receiver's message store. It says nothing about the message
having been displayed or read, or about a person being present.

The sender keeps a message queued until it is acknowledged on a session
of the contact record it was queued for, and resends unacknowledged
messages, in their original order, on the next session. It has one
message in flight per contact and sends the next one only once the
acknowledgement of the previous one is durable. An acknowledgement for an
identifier that no outbound message of that contact record has is
ignored, and so is a second one.

### 8.7 Profile (0x0030)

    text<0..128>  display_name
    text<0..1024> profile_text

Replaces the profile the receiver holds for this contact. Sent only to
accepted contacts: once after a session is confirmed, and again when the
sender's profile changes. The display name is a suggestion; it never
replaces the fingerprint and never overrides a name the local user
assigned. A Profile equal to the stored one causes no event.

Monolith does not use Profile yet. It is a message of this version that
Monolith accepts and does not act on, not one it lets through unchecked:
it is permitted only on a confirmed session of an accepted contact, its
texts must satisfy section 9, and one that fails either is a violation.
A valid one is then dropped: nothing is stored or shown, and no event is
raised (`DESIGN_QUESTIONS.md` P7-4).

### 8.8 EndpointUpdate (0x0031)

    [5079] credential   the sender's credential (section 11.5)
    page                the last events of the sender's log (section 17.1)

The page carries the sender's last min(7, count) events
(`MAX_UPDATE_EVENTS`: 8 events of 7446 bytes and the credential exceed
the largest message body of section 5.1 by 149 bytes), ending at the
head of its log (section 17.1); the credential is under that head, except after an
abandonment, when it is the sender's last credential, under an earlier
key state (section 16.4). A page that is not the
sender's own log (another identity), that does not end at its count, or a
credential of another identity, is a protocol violation.

The receiver takes the page as section 17.2 says, from the log it holds
of the sender. If the page does not join what it holds, it asks for the
missing pages with LogRequest (section 8.10), within the limits of
section 17.4, and keeps the credential until its log reaches the
credential's key state or the session ends. Once it holds the log up to
the credential's key state, it checks the credential: the credential
names the sender's identity and the head of the log, its composite
signature verifies with the head's authority keys, and its keys are
separate (section 11.6, rules 1 and 3 to 6). A credential that fails is a
protocol violation. A page that
shows a second history marks the record in conflict (section 16.3), and
the session is withdrawn.

The credential may state other transport keys than the ones this session
was authenticated with: that is how a successor is announced. Only a
session that was authenticated with the active transport keys of the
contact carries continuity (section 11.4). On any other the update
proves nothing and is ignored; such a session is normally withdrawn
already. On a session of the active transport keys the receiver compares
the credential with its credentials, by position (section 11.4: the key
state first, then the epoch):

- newer, the active transport keys: the credential becomes the active
  credential. The transport keys are unchanged; a new endpoint
  takes effect for dialing after the user confirms it;
- newer, other transport keys: the credential becomes the authorized
  successor, in place of an older one. The active transport
  keys stay active until the holder of the successor's transport keys
  proves them in a handshake;
- the position of the active credential, or of the authorized successor
  for its transport keys, with the same endpoint and transport keys:
  nothing to do. This is the normal case;
- the same position with another endpoint or other transport keys: the
  owner signed two statements at one position. Ignored, and reported to
  the user as an anomaly;
- older than the active credential, older than the authorized successor,
  or the retired transport keys: ignored and counted.

If the page brings the receiver's log of the sender to a head that
commits to nothing, the sender has abandoned its identity (section 16.4).
The credential is then checked only for naming the sender's identity: it
is under an earlier key state, and an abandoned identity has no other.
The receiver stores the events and marks the record abandoned in one
durable write (S31), withdraws every session of the sender, this one
included, and tells the user that the identity was ended by its owner.

If the page made the receiver follow a rotation of the sender (section
16.3), the credential is taken first, as above, and then every session of
the sender, this one included, is withdrawn (section 11.4): they were
authenticated under a key state that is no longer the head. The next
session is made under the new head.

A responder sends its current credential, with the last page of its log,
once after a session is confirmed. It sends nothing newer than the
backup's credential to a contact that section 19.3 calls pending. The
initiator's credential and log were presented in the handshake. Either
side sends an EndpointUpdate again if its credential or its log changes
during the session, and sends its successor credential while it changes
its transport keys. This is how a contact learns of a rotation, a new
endpoint, and a successor before it is used.

### 8.9 File transfer (0x0040 to 0x0045)

    FileOffer     [16] transfer_id || u64 size || text<1..255> filename
    FileAccept    [16] transfer_id || u64 offset
    FileReject    [16] transfer_id
    FileChunk     [16] transfer_id || bytes<1..64490> data
    FileComplete  [16] transfer_id || [32] sha256
    FileAbort     [16] transfer_id

Section 13 defines the exchange.

### 8.10 LogRequest (0x0032)

    u64 from

Asks the peer for the page of the peer's own log that starts at sequence
number `from`. A side sends it when a page from the peer did not join
what it holds (section 17.2): `from` is its head, or where section 17.2
asks.

- Only in `AuthenticatedContact`, so only after both identities were
  authenticated and the contact confirmed.
- At most one outstanding: a side sends a LogRequest only once the
  LogPage of its previous one was received. A second while one is
  outstanding is a violation.
- At most 8 on one session (`MAX_LOG_REQUESTS_PER_SESSION`), the budget
  of a session, `MAX_EVENTS_PER_SESSION`, in pages of 8. A ninth is a
  violation.

The receiver answers with a LogPage of its own log that starts at `from`,
or at its last event if `from` is past it, with up to 8 events. It answers
every LogRequest that the rules above allow, whatever it holds of the
requester.

### 8.11 LogPage (0x0033)

    page    a page of a log (section 17.1)

A LogPage is received in exactly three places:

- in `LogExchange`, on the responder: the initiator's pages after message
  4 (section 4.7). The frame length is the padded size of the page.
- in `AuthenticatedUnknown`, on an initiator that is restoring its
  identity from a backup: the pages of section 4.8, before any other
  frame from the responder. Anywhere else in this state it is a
  violation.
- in `AuthenticatedContact`: the answer to the receiver's outstanding
  LogRequest. A LogPage without an outstanding request is a violation.

A page must be of the log of the identity it concerns (the peer's own, or
in section 4.8 the receiver's own), and is taken by section 17.2. The
pages of `LogExchange` and of section 4.8 count against
`MAX_EVENTS_PER_CONNECTION`, those of a confirmed session, EndpointUpdate
included, against `MAX_EVENTS_PER_SESSION` (section 17.4).

## 9. Text rules

All text fields must be valid UTF-8. Every rule in this section is a
length in bytes, a count of scalar values, or membership in a list of code
points that is written out here. None of them refers to Unicode tables, so
the outcome does not depend on the Unicode version an implementation was
built with. Text that passes is kept and delivered byte for byte as it was
sent. No normalization form is required, and none is applied to anything
that is signed, sent or compared.

In addition:

Every text field rejects:

- U+0000 to U+0008, U+000B, U+000C, U+000E to U+001F, U+007F (C0 controls
  and DEL, except those allowed below);
- U+0080 to U+009F (C1 controls);
- U+2028 and U+2029 (line and paragraph separator);
- noncharacters (U+FDD0 to U+FDEF and the last two code points of each
  plane).

`ChatMessage.text`, `ContactRequest.introduction`, `Profile.profile_text`:

- U+0009 (tab) and U+000A (line feed) are allowed. U+000D is rejected;
  senders convert line endings to U+000A.
- No normalization is applied and none is required. The text is delivered
  as sent.
- Bidirectional and zero-width format characters are allowed, because
  right-to-left scripts and some emoji sequences need them. Containing their
  effect is the renderer's job (section 9.1).

`display_name` and `filename`:

- U+0009, U+000A and U+000D are rejected.
- Bidirectional controls are rejected: U+061C, U+200E, U+200F, U+202A to
  U+202E, U+2066 to U+2069.
- Code points with the Unicode property Default_Ignorable_Code_Point are
  rejected, except variation selectors. As of Unicode 16 that is, next to
  the bidirectional controls above: U+00AD, U+034F, U+115F, U+1160, U+17B4,
  U+17B5, U+180E, U+200B to U+200D, U+2060 to U+2065, U+206A to U+206F,
  U+3164, U+FEFF, U+FFA0, U+FFF0 to U+FFF8, U+1BCA0 to U+1BCA3, U+1D173 to
  U+1D17A, U+E0000 to U+E00FF, U+E01F0 to U+E0FFF. The list is fixed in
  this document; it does not change with the Unicode tables of a build.
- Variation selectors are allowed: U+180B to U+180D, U+180F, U+FE00 to
  U+FE0F, U+E0100 to U+E01EF. Emoji and some scripts need them, and they
  do not hide text.
- A few characters that are not ignorable by default but are drawn as
  nothing or as a blank are rejected: U+2800 (blank braille pattern),
  U+FFF9 to U+FFFB (interlinear annotation), U+FFFC (object replacement
  character).
- These rules remove the known ways to hide characters in a name. They do
  not make two names that look the same be the same; section 10 is what
  identifies a contact.
- U+0020 is the only whitespace character allowed. The others are
  rejected: U+00A0, U+1680, U+2000 to U+200A, U+202F, U+205F, U+3000, next
  to U+0085, U+2028 and U+2029, which every field rejects. The text must
  not begin or end with U+0020.
- `display_name`: at most 64 scalar values, counted in the text as sent.
  A name does not have to be in any normalization form. Two names that
  are drawn alike may differ in their bytes, and both are valid.
- `filename`: additionally rejects `/`, `\`, and the names `.` and `..`.
  Section 13.3 lists what the receiver does before it uses the name locally.

A sender applies the same rules to its own input, so a conforming peer never
triggers them.

A display name is not a security identity. It is never used for identity,
authentication, contact equality, authorization, duplicate detection or
protocol state; those use the identity (section 10). A front end may
normalize a copy of a name for drawing or for searching. That copy is never
signed, sent or used in a decision of the protocol.

### 9.1 Rendering

Protocol validation does not make text safe to draw. A front end must also:

- draw text with a plain-text widget; never interpret markup;
- isolate each peer-supplied string from surrounding UI text for
  bidirectional layout, so that its direction cannot spill over;
- apply the rendering limits in `RESOURCE_LIMITS.md` section 10;
- escape control and format characters when writing to a terminal;
- never treat a URL in text as anything but text.

## 10. Identity, keys and signatures

The identity is the digest of the first event of its key event log, the
inception (section 16.1): 32 bytes. Every later key of the identity is
reached from the inception by the commitments of the log, so the
identity stands for the whole history of its keys.

The fingerprint is the identity:

- Full form: the 32 bytes in base32 (RFC 4648 alphabet, upper case, no
  padding), 52 characters, shown in 13 groups of 4.
- Compact form: the first 15 bytes in base32, 24 characters, shown in 6
  groups of 4. It has 120 bits and is used where space is short. The full
  form is always available next to it in verification screens.

Fingerprints are compared out of band. A display name is never a
substitute. A rotation does not change the fingerprint.

### 10.1 Valid Ed25519 keys and signatures

A 32-byte string is a valid Monolith Ed25519 public key only when all of
these hold:

1. it is a compressed Edwards encoding that decompresses to a point of the
   curve;
2. the point is torsion-free: multiplying it by the order of the
   prime-order subgroup gives the identity element;
3. the point is not of small order.

Neither of the last two is sufficient alone. The identity element is
torsion-free, and only condition 3 rejects it. A point with a torsion
component that is not itself of small order passes condition 3, and only
condition 2 rejects it. The seven other points of small order fail both.
Together the conditions say that the key is a point of the prime-order
subgroup other than the identity element, which is what every honestly
generated key is.

A valid key has exactly one encoding: every non-canonical encoding of a
point of this curve is a point of small order or one with a torsion
component, so the conditions reject it.

The rule applies to the Ed25519 component of every authority key in a key
event (section 16.1) and to the Ed25519 master public key of an Onion
Service, as it appears in a credential and a card and in a v3 onion
address. Condition 2 is the test Tor applies to that key. It is stricter
than Ed25519 signature verification, which accepts every point that
decompresses; Monolith generates its keys itself and does not need to
accept keys made by other software.

Honest key generation never produces a point with a torsion component. If
such points were accepted, the holder of one secret could present up to
eight public keys, the honest one plus each point of small order, and
produce signatures that verify under each of them. Refusing them keeps
one secret from standing behind several keys, whatever verification
rules a later implementation uses.

An Ed25519 signature is valid if it verifies under the strict rules: the
scalar S is canonical (below the group order), R decodes canonically and
is not of small order, and the equation holds without the cofactor. The
Ed25519 component of a composite signature is checked this way.

### 10.2 Valid X25519 keys

A 32-byte string is a valid X25519 public key for Monolith only when both
of these hold:

1. It is the canonical encoding of a field element: read as a
   little-endian integer it is less than 2^255 - 19. The top bit of the
   last byte is therefore zero.
2. It is not one of the five points of small order:

       0000000000000000000000000000000000000000000000000000000000000000
       0100000000000000000000000000000000000000000000000000000000000000
       e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800
       5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157
       ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f

The rule applies to the X25519 transport key in a credential, to the
X25519 transport key an initiator sends in message 3, and to the
ephemeral X25519 keys in messages 1 and 2.

RFC 7748 accepts any 32 bytes as a public key: it ignores the top bit and
reduces the rest. Monolith requires the canonical form so that a key, and
with it a credential, has exactly one encoding. With a point of small
order the shared secret is zero whatever the private key is, so such a
point proves nothing about who holds it. Whether a point lies on the curve
or on its twist is not checked; X25519 is safe for both, and RFC 7748 asks
for no such check.

### 10.3 Valid ML-KEM-1024 keys and ciphertexts

- An encapsulation key is 1568 bytes and passes the modulus check of FIPS
  203 section 7.2: each of its 1024 coefficients, read as 12 bits, is
  below q = 3329, so that decoding and encoding it again gives the same
  bytes. The last 32 bytes (the seed rho) are not checked. A key that
  fails is refused before it is used or stored. The rule applies to the
  ML-KEM transport key in a credential and in message 3, and to the
  ephemeral ML-KEM keys in messages 1 and 2.
- A ciphertext is 1568 bytes (the check of FIPS 203 section 7.3).
- Decapsulation uses implicit rejection (FIPS 203, ML-KEM.Decaps): a wrong
  ciphertext gives a pseudorandom shared secret. An implementation does
  not branch on whether the ciphertext was valid, and nothing it sends or
  stores depends on it except through the handshake keys.
- A side keeps the 64-byte seed `d || z` of each of its own ML-KEM key
  pairs and expands the keys from it (FIPS 203, ML-KEM.KeyGen_internal).
  It never loads a decapsulation key from anywhere else, so the
  decapsulation key check of FIPS 203 section 7.3 does not arise.

### 10.4 ML-DSA-65 keys and signatures

- A public key is 1952 bytes; every string of that length decodes (FIPS
  204, pkDecode). A signature is 3309 bytes.
- A side keeps the 32-byte seed xi of each of its own key pairs and
  expands the keys from it (FIPS 204, ML-DSA.KeyGen_internal).
- Signing is pure ML-DSA (FIPS 204, ML-DSA.Sign), not HashML-DSA, with
  the context string of section 10.5, and hedged: 32 fresh random bytes
  for each signature (FIPS 204 section 3.4).
- Verification is ML-DSA.Verify of FIPS 204 with the same context
  string. A signature that does not decode (a malformed hint) or whose
  `z` is out of bounds is invalid.
- An implementation may bound the rejection loop of signing
  (ML-DSA.Sign_internal), at no fewer than 821 iterations: FIPS 204
  Appendix C, Table 3, gives 814, which NIST's list of updates to FIPS
  204 corrects to 821. On reaching the bound it keeps none of the
  intermediate values and makes no signature.

### 10.5 Composite signatures

Every signature of the protocol is a composite signature of RFC 10073,
`id-MLDSA65-Ed25519-SHA512`, without change. The signer computes, over a
message M and a context string ctx of at most 255 bytes:

    M'     = Prefix || Label || len(ctx) || ctx || SHA-512(M)
    Prefix = "CompositeAlgorithmSignatures2025"            32 bytes
    Label  = "COMPSIG-MLDSA65-Ed25519-SHA512"              30 bytes
    len(ctx)                                               1 byte

    signature = ML-DSA-65.Sign(sk_pq, M', context = Label)
                || Ed25519.Sign(sk_ed, M')

| Item | Encoding | Size |
| --- | --- | --- |
| Composite public key | ML-DSA-65 public key, then Ed25519 public key | 1984 |
| Composite signature | ML-DSA-65 signature, then Ed25519 signature | 3373 |
| Composite private key, as kept | the 32-byte ML-DSA-65 seed, then the 32-byte Ed25519 private key | 64 |

The contexts of the protocol are the ASCII strings `key-event` (key
events, section 16.1) and `credential` (credentials, section 11.5).

- A composite signature is valid only if both components are: the
  ML-DSA-65 signature over M' with the Label as its context (section
  10.4) and the Ed25519 signature over M' (section 10.1), each under its
  component of the public key. There is no mode that checks one. A
  signature that is not 3373 bytes is invalid.
- The Ed25519 component of the public key must be a valid key (section
  10.1); a key event that states another is invalid.
- The two component keys are made for the composite and are used for
  nothing else (RFC 10073 section 3.1).
- RFC 10073 claims EUF-CMA if either component is EUF-CMA and does not
  claim strong unforgeability. The protocol therefore never identifies
  anything by the bytes of a signature, never compares signatures, and
  computes every digest over signed bytes, never over a signature.

### 10.6 The keys of an identity

An identity has these keys, each pair for one role only:

| Keys | Primitives | Role | Where | Lifetime |
| --- | --- | --- | --- | --- |
| Authority keys | ML-DSA-65 + Ed25519, composite | sign the credentials of their key state; those of the inception also sign the inception, the one event an authority key signs | the device | one key state; replaced at the next rotation |
| Rotation keys | ML-DSA-65 + Ed25519, composite | committed to by the current state; sign the one event that leaves it, a rotation or an abandonment, which reveals them; never sign a credential and never become authority keys | the recovery kit only, once the user has confirmed it (section 19) | until that event |
| Transport keys | X25519 + ML-KEM-1024 | the Noise static keys of section 4 | the device | one credential epoch; replaced by the rules of section 11.4 |
| Onion service key | Ed25519 (Tor's) | reachability | the device | until the endpoint changes |

- The authority keys, of the inception and of every rotation, the
  transport keys and the onion service key are generated from the
  operating system's random source, each from bytes of its own. The
  rotation keys are derived from the recovery kit's secret (section 19).
  No key is derived from another, and no key is both an authority key and
  a rotation key (section 16.2).
- What a side keeps of a key pair is its seed: 32 bytes per X25519 key,
  64 bytes per ML-KEM key (`d || z`), 64 bytes per composite authority key
  pair. FIPS 203 and 204 allow keeping the seed and require it to be
  protected like the private key.
- Key separation (S33): no key, and no component of a composite or of a
  pair of transport keys, serves two roles or two identities. A credential
  shows the endpoint and the transport keys next to the authority keys of
  the head, so it can show a violation: section 11.6 refuses an endpoint
  that is the Ed25519 component of the head's authority keys, and an
  X25519 transport key that is the Montgomery form of that component or
  of the endpoint. The Montgomery form of an Ed25519 public key with
  coordinate y is u = (1 + y) / (1 - y) modulo 2^255 - 19, encoded in 32
  bytes, little-endian. An implementation refuses to sign such a
  credential. The rule catches a key that is reused on purpose or by a
  bug in key handling. It cannot catch keys derived from one secret by
  other means; `CRYPTOGRAPHY.md` requires the keys to be generated
  independently.

## 11. Card and credentials

A credential is a signed statement by an identity, under one key state:
"as of this epoch, my sessions are authenticated by these transport keys,
and I can be reached at this endpoint" (section 11.5). A card is the
anchor a user hands over: the identity, and commitments to the key state
and the transport keys of one credential, with where to reach them
(section 11.1). A card is not signed; everything in it is checked against
the identity's log and a signed credential before anything is used
(section 11.6).

There is one card format. A card is the same bytes however the user
distributes it: handed to one person, shown as a QR code, put on a website
or listed in a directory. The channel is the user's decision and is not
part of the protocol. An identity may issue several cards for one
credential that differ only in their invitation capability (section
12.2).

### 11.1 Binary form of a card

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version = 0x01 |
| 1 | 1 | suite = 0x01 |
| 2 | 32 | identity |
| 34 | 32 | key state: the digest of the event the credential is under |
| 66 | 32 | transport commitment of the credential |
| 98 | 8 | epoch of the credential (`u64`, at least 1) |
| 106 | 1 | endpoint type = 0x03 (Onion Service v3) |
| 107 | 1 | endpoint length = 32 |
| 108 | 32 | endpoint: the onion service key |
| 140 | 1 | flags |
| 141 | 0 or 16 | invitation capability |
| then | 4 | check bytes |

145 bytes long without a capability, 161 with one. `flags` bit 0 set means
the capability is present; bits 1 to 7 are zero. The check bytes are the
first 4 bytes of `H("MONOLITH-V1-CARD-CHECK", card before the check
bytes)`.

The transport commitment of a pair of transport keys is

    H("MONOLITH-V1-TRANSPORT", suite, X25519 key, ML-KEM-1024 key)

An endpoint of type 3 is the 32-byte Ed25519 public key of an Onion
Service v3. The address is derived from it as the Tor specification
defines:

    checksum = SHA3-256(".onion checksum" || onion_service_key || 0x03)[0..2]
    address  = base32(onion_service_key || checksum || 0x03) || ".onion"

Storing the key instead of the address means a card cannot carry a wrong
checksum or version byte. Endpoints are typed so that another kind of
endpoint needs a new type, not a new layout; type 3 with length 32 is the
only one of this version.

The card of the classical baseline had the same version byte and text
prefix, and 171 or 187 bytes. It is refused as malformed by its length;
nothing else handles it.

### 11.2 Validation of a card

In this order; the first failure rejects the card:

1. The length is 145 or 161 bytes.
2. `version` is 0x01 and `suite` is 0x01.
3. The endpoint type is 0x03 and its length 32.
4. The check bytes match.
5. `flags` is 0x00 with a length of 145, or 0x01 with a length of 161.
6. `epoch` is at least 1.
7. The endpoint is a valid onion service key (section 10.1).

A failure of rule 4 is reported to the user as a card that was copied or
typed wrongly. The check bytes catch typing and copying errors; they are
not a security check. A card that passes is an unverified claim: the
identity, key state, transport commitment, epoch and endpoint are taken
as true only when a credential that matches them verified with the
identity's log (section 11.6).

### 11.3 Text form of a card

    "MONOLITH1:" || base32(card)

Base32 uses the RFC 4648 alphabet without padding. The canonical form is
upper case, which lets a QR code use alphanumeric mode. A card is 242
characters long, 268 with a capability; its QR code is version 9 or 10
at error correction M.

Parsing: input longer than `MAX_CONTACT_CARD_TEXT_LEN` bytes is
rejected. ASCII space, tab, CR and LF are removed wherever they occur.
Letters are accepted in either case. Any other character, a wrong prefix,
or unused trailing bits that are not zero reject the input. The decoded
bytes are then validated as in 11.2.

The "1" in the prefix and the version byte are the version of the card.
A card of the classical baseline, 284 or 310 characters, fails rule 1 of
section 11.2.

A card is sensitive: whoever holds it can fetch the identity's log and
credential (section 18), can try to connect to the user's Onion Service,
and can tell from the attempt whether that endpoint is reachable at the
moment. Monolith does not hide endpoint availability from anyone who
holds the card. Cards and QR codes are produced locally, and Monolith
never uploads, publishes or registers a card anywhere itself. The user may
hand a card to one person or publish it; a published card is known, with
its endpoint, its commitments and its capability, to everyone who can
obtain it (section 12.2).

Why the card is not signed: a signature that only the full authority
keys could check would add nothing before the keys are fetched, and every
field is checked against the log and the signed credential before it is
used. A signature that could be checked at once would be a check of one
family; it would catch nothing the check bytes, the log and the
credential do not, and would offer a path that accepts a card on one
family, which the protocol has none of (PQ-5). The capability is not in
the credential: cards that differ only in their capability are one
statement, and changing it in transit makes a request fail but cannot
authenticate anything.

### 11.4 Epochs, endpoints and transport keys

A credential states the whole of what an identity publishes at one
moment: one pair of transport keys and one endpoint. A credential always
states the whole; there is no "add" or "remove".

Order. The credentials of one identity are ordered by position: first by
the sequence number of the event they are under, their key state, then,
under one key state, by epoch. The position is read in the log the
receiver holds: a credential whose key state is not an event of that log
has no position and is compared with nothing, so two credentials are only
ever compared within one verified history. Under each key state the
identity numbers its credentials from epoch 1, one more for each new
credential, which it signs each time its endpoint or its transport keys
change. In this section "older", "newer", "lower" and "greater" compare
positions, and two credentials are at the same position when they have
the same key state and the same epoch.

The key state comes first because the epoch is a counter that only a
holder of the state's authority keys advances, and a thief of those keys
can sign a credential with the largest epoch. Under a later key state,
which the thief cannot reach without the kit (section 16.2), every
credential of the owner is newer than anything signed under the states
before it, whatever its epoch, so an epoch planted under a superseded
state never blocks the owner once it has rotated. Within one key state the
epoch alone orders, and the rules below decide what a newer credential may
change.

Endpoints given to one contact only are not supported. A credential is a
bearer statement of the identity: nothing in it names the contact it was
made for, and every holder compares it with what it holds by one order per
identity. A credential made for Carol with epoch 6 is, for Bob who holds
epoch 5 under the same key state, a newer statement of the same identity,
and Bob would take it as such if he ever saw it. Per-contact endpoints
need a signed statement that is bound to its recipient or otherwise
namespaced, which is a later protocol version.

A credential counts only under the head of the identity's log as the
receiver holds it (section 11.6): a credential of a superseded key state
opens no session and is never dialed, whatever its epoch. What the
receiver keeps when it follows a rotation is given below, under
"Following a rotation".

A receiver holds two things per contact, and they change separately.

- Credential standing: which transport keys stand for the contact. This
  decides who is the contact in a session (section 6.2).
- Dial endpoint standing: the credential it dials, which is where
  Monolith connects to. This is the user's decision.

Credentials. A receiver holds, per contact:

- the active credential: the newest credential it accepted for the
  transport keys that stand for the contact. Those are the active
  transport keys; there is exactly one pair;
- at most one authorized successor: a newer credential with other
  transport keys that the identity announced through the active transport
  keys;
- at most one pending successor: a newer credential with other transport
  keys that arrived any other way;
- the retired transport keys: the pair that was active before the last
  change.

A valid signature by the identity shows that the identity issued a
credential. It is necessary for a credential to count, and it is not
sufficient to replace the active transport keys. The rules, rule F4
(`CRYPTOGRAPHY.md` section 5.2):

1. Rollback. A credential older than the active credential, a credential
   of other transport keys that is not newer than the authorized
   successor, a credential at the position of the active credential or of
   the authorized successor that states something else, a credential of
   the authorized transport keys older than the announced one, and a
   credential that states the retired transport keys change nothing,
   whatever path they took. They open no contact session, except an older
   credential of the active transport keys under the head presented in a
   handshake: its holder holds the transport keys that stand for the
   contact and is the contact, and the credential is not taken.
2. Endpoints. A newer credential with the active transport keys becomes
   the active credential at once, from any source: presented by the key
   holder in a handshake, received in an EndpointUpdate on a session of
   the active transport keys, fetched with a card the user imported, or
   brought by a card the user imported. The transport credential has not
   changed.
3. Continuity. A newer credential with other transport keys, received in
   an EndpointUpdate on a session that was authenticated with the active
   transport keys, becomes the authorized successor. The active
   transport keys stay active and their sessions keep working.
4. Promotion. When a handshake proves the transport keys of the
   authorized successor, with a credential not older than the announced
   one, the successor becomes the active credential and the previous
   transport keys are retired.
5. No continuity. A credential with other transport keys, newer than the
   active credential and than the authorized successor if there is one,
   that is presented in a handshake without an announcement, or that
   comes with a card the user imported for an accepted contact, becomes
   the pending successor. One the user imported replaces the pending one
   whatever its position; a presented one replaces it only when it is
   newer and never replaces one the user imported. So a credential
   planted by whoever copied the authority keys can neither keep out nor
   displace the user's own. The session it came with is not a contact
   session. It becomes the active credential only when the user confirms
   exactly that credential; the previous transport keys are then retired
   as in 4.
6. Requests. For an identity held as requested and not yet accepted, a
   card the user imports by hand is the user's choice of the card to use
   and its credential takes the place of the active one, with its
   capability; with other transport keys the previous ones are retired as
   in 4.
7. Retirement. When transport keys are retired, every session that was
   authenticated with them loses its standing and is withdrawn before
   anything else is done with the contact, the duplicate rule of section
   14 included. It ends with Close and delivers nothing more. A credential
   that states the retired transport keys never opens a contact session
   again, whatever its position. Only the pair retired last is remembered:
   a pair retired earlier is refused in its old credentials by their
   positions, and a newer credential that states it is new transport keys
   without continuity as in 5.

Following a rotation of the identity (section 16.3), deleting or blocking
the record of an identity, and marking it in conflict, withdraw its
sessions in the same way, a dial in progress included (section 4.4,
check 3).

Withdrawal concerns sessions that were admitted as a contact's. A session
whose standing was not a contact's, a stale or pending credential
included, is on the path of a stranger from the start and is left to it
(section 12.1): ending it early would tell the peer that its identity is
held as a contact.

The state is bounded: one active credential, one authorized and one
pending successor, one pair of retired transport keys per contact. A
newer announcement replaces the authorized successor and drops a pending
credential that is not newer than it; a pending credential is replaced as
rule 5 says. Promotion clears the authorized successor and drops a pending
credential that is not newer than the new active credential. Transport
keys dropped that way cannot be confirmed into place.

Following a rotation. When a receiver's head moves from a key state to a
later one (section 16.3), one or more rotations at once, what it holds per
contact changes as follows, in one durable write with the events (S31).
Only a credential under the new head counts from then on (section 11.6),
and only the holder of the new state's authority keys can sign one.

1. Active. The active transport keys stay the active transport keys: the
   pair that stands for the contact does not change with the authority
   keys. The active credential, under the previous state, is kept as the
   record of what the identity stated, but opens no session and is not
   dialed. A credential under the new head that states the active
   transport keys is newer and becomes the active credential (rule 2);
   until one arrives, or another pair takes their place by rule 4 or 5,
   the contact is not dialed and opens no contact session.
2. Authorized successor. Its transport keys stay authorized: the identity
   announced them through the active transport keys. Its credential,
   under the previous state, is not dialed. A handshake that proves those
   transport keys with a credential under the new head promotes them
   (rule 4), and a credential under the new head received in an
   EndpointUpdate on a session of the active transport keys replaces the
   announcement (rule 3). A successor that whoever copied the previous
   state's authority keys announced therefore stays powerless: it can
   never be promoted, because that party cannot sign under the new head.
3. Pending successor. It is dropped. It could become active only by the
   user's confirmation of exactly that credential, and a credential of a
   superseded key state is never put in place. The identity offers its
   transport keys again under the new head, and they are judged by rules
   3 to 5: authorized when they arrive through the active transport keys,
   pending otherwise, for the user to confirm.
4. Retired. The retired transport keys stay retired, whatever key state a
   later credential that states them is under.

Restoring a backup. A device restored from a backup holds the credentials
of the backup's time. It cannot know whether the identity signed later
credentials under the same key state, and the epoch it would use next may
already hold another statement, which every contact would refuse or report
(rule 1). It therefore signs no credential under the key state of its
backup. It presents the backup's credential unchanged, which opens contact
sessions wherever its key state is still the head and its transport keys
are still the active ones (rule 1; a device behind its own log gets the
missing events first, section 4.8), and it signs its next credential under
a new key state, after a rotation with the kit (section 16.4): there it
starts at epoch 1 and is newer than everything signed before. A change of
transport keys follows that rotation at once, and its new keys answer at
once. A contact that section 19.3 calls pending gets the new key state and
the successor only at a check of it, on a session of the old keys, and is
given the backup's credential and nothing newer while it is pending; a
contact that stops being pending otherwise (section 19.3) is reached as
this section says of any contact that missed the switch. Where the
backup's transport keys are no longer the active ones, the contact refuses
them (rule 1), and the device can only offer new transport keys, which
wait for the contact's user there (rule 5). A device restored from a
backup of an identity whose kit was declined cannot rotate, and can
therefore change neither its endpoint nor its transport keys; the user is
told so.

Every rule of this section is applied by one decision, whatever path the
credential took: a handshake in either direction, an EndpointUpdate, a
fetch, an import, a confirmation. Its outcome depends only on how the
credential relates to the credentials held (the same statement, an older
or newer credential of the active transport keys, the authorized
successor's transport keys, new transport keys, a conflict, stale) and on
that path, never on two separate checks that could disagree. An
authorized successor does not expire: whoever holds its transport keys
can make it the active one at any time until a newer announcement
replaces it, so an identity protects new transport keys from the moment
it announces them.

Dialing. A receiver dials a credential that states the active transport
keys, under the head of the log it holds. While it holds an authorized
successor under the head that states the endpoint the user confirmed, it
dials that credential first and the active one if the successor does not
answer. A pending successor and the retired transport keys are never
dialed; a successor that does not answer is not reported as an identity
mismatch, because the identity may not use it yet. A handshake in which
the successor answers promotes it as in rule 4. A newer active credential
with another endpoint takes effect for dialing when the user confirms it;
a card the user imports by hand is confirmed by that. Until then the
contact is not dialed. When a promotion leaves the endpoint that the user
confirmed unchanged, the promoted credential is dialed from then on.
Confirming where to connect never changes which transport keys stand for
the contact: a credential whose transport keys are pending or retired
cannot be confirmed for dialing.

A credential of another identity is a different contact, whatever display
name comes with it.

Two credentials of one identity at the same position must be identical
in transport keys and endpoint. If they are not, the identity has signed
two statements for one position; the receiver keeps what it has and
reports the conflict. A credential issued again under a new key state has
epoch 1 there (section 16.4), and is newer than every credential under
the states before. Cards may differ in their invitation capability; such
cards are not a conflict, and the capability plays no part in the
credentials of a contact.

A receiver that has no record of the identity cannot know that a
credential is stale: it has nothing to compare it with. At a first
contact the card the user imported stands for the active credential: its
transport keys are the active transport keys, and the credential the
initiator fetches (section 18.4) is judged against it by the rules above.
One that states the card's transport keys becomes the active credential
(rule 2). One with other transport keys becomes the pending successor
(rule 5): the contact is not dialed until the user confirms exactly that
credential, and the user is told that the keys at the card's endpoint are
not the ones the card states.

Changing the transport keys. An identity replaces its transport keys by
signing a newer credential that states the new keys. It does not give up
the old keys first:

1. The identity generates the new transport keys and signs the successor
   credential.
2. It keeps the old keys and goes on answering handshakes with them.
3. On every confirmed session made with the old keys it sends the
   successor credential in an EndpointUpdate. Each contact that receives
   it holds the new keys as authorized successor and dials them first
   from then on.
4. When it begins to open sessions with the new keys, it also answers with
   the new keys. It dials each contact's authorized successor first, if it
   holds one, and the contact's active credential otherwise. Each contact
   promotes the new keys in the first handshake that proves them, in
   either direction; the old keys are retired there, and the contact's
   sessions of the old keys end.
5. It keeps the old keys for opening sessions to contacts that have not
   promoted the new ones, and announces the successor to them there. A
   contact has promoted the keys once a session made with the new keys
   was confirmed. When all have, or when local policy says so, it drops
   the old keys.

The switch of step 4 does not wait for any confirmation. That matters
when two identities change their transport keys at the same time and
their first dials with the new keys cross: each side promotes the other's
new keys in the handshake it answers, withdraws the session it opened to
the other's old keys, and must then be reachable at its own new keys.
Answering with the new keys from step 4 on, and dialing a known successor
first, gives exactly that. As long as each side kept its old keys until
the successors were exchanged on a session of the old keys, both changes
complete in either order.

Between steps 1 and 5 the identity holds two pairs, and each contact holds
the old pair active and the new one authorized until it promotes it. After
a promotion only the new pair stands for the identity at that contact. A
responder answers with one pair at a time (section 21, P8): from step 4
on, a contact that never received the successor credential cannot dial
the identity, which reaches it with the old keys as in step 5.

The timing Monolith uses (`DESIGN_QUESTIONS.md` P4-10): one change of
transport keys at a time; step 1 stores the new keys and the successor
credential before anything is announced; step 4 is due once every accepted
contact was sent the successor, or when the user says so; after the
rotation that ends a recovery (section 19.3) it is due at once, and the
contacts that hold the old keys get the successor at a session the device
opens to them, as in step 5. The old keys are dropped once every accepted
contact confirmed a session made with the new keys, or when the user says
so; while a contact is pending (section 19.3), the device keeps the old
keys and the backup's credential to dial it. A user who drops them then
ends the wait for the contacts still pending (section 19.3), and is told
first which contacts those are and what it means for them. The switch
therefore never leaves an accepted contact without the successor
credential unless the user forces it. Each step reaches a peer only once
it is stored: the successor is announced, and the new keys answer, dial
and are handed out, only after the write that holds the step, so that a
crash never leaves a contact holding keys the identity lost.

If both identities of a contact give up their old keys before the
successor credentials were exchanged, neither can reach the other: each
dials keys the other no longer answers with, and new keys presented
without announcement are only pending. Nothing is taken over and no
session is a contact session. The recovery is a card handed over out of
band, which the user imports and confirms.

An identity that changes its endpoint during a change of transport keys
signs the new endpoint into a newer successor credential and announces
it again: a credential with the old keys at a position not below the
announced successor's drops or contradicts it (rules 1 and 2).

Against a contact that has promoted the successor, the old transport keys
are retired and useless. Against a party that has never seen the
identity, or still holds the old keys active, they still authenticate as
the identity, as long as a credential of them is under the head of the
identity's log as that party holds it. A rotation of the identity
(section 16.4) is what ends the authority of every credential under the
previous key state, at each contact it reaches.

Whoever copies the authority keys alone can sign credentials with
transport keys of its own and any epoch under the state of those keys.
Such a credential reaches a contact only as a pending successor: it gives
no standing, does not lock the holder of the active transport keys out,
and takes over only if the user confirms it. Whoever holds both the
authority keys and the active transport keys can announce a successor
through the active transport keys and is indistinguishable from the
identity; no rule here can tell the two apart, until the owner rotates
with the recovery kit (`IDENTITY_LIFECYCLE.md` section 6). The identity
itself cannot be replaced without becoming a new identity.

If every endpoint a contact knows has disappeared before an update reached
it, there is no way for the contact to learn the new endpoint from the
network. The user has to hand over a new card out of band.

### 11.5 Credentials

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 32 | identity |
| 32 | 32 | key state: the digest of the event the credential is under |
| 64 | 8 | epoch (`u64`, at least 1) |
| 72 | 32 | X25519 transport key |
| 104 | 1568 | ML-KEM-1024 transport key |
| 1672 | 1 | endpoint type = 0x03 |
| 1673 | 1 | endpoint length = 32 |
| 1674 | 32 | endpoint: the onion service key |
| 1706 | 3373 | composite signature (section 10.5), context `credential` |

5079 bytes, one encoding. The signed bytes are built field by field and
not by reference to the layout:

    "MONOLITH-V1-CREDENTIAL"     22 bytes
    suite (0x01)                  1 byte
    identity                     32 bytes
    key state                    32 bytes
    epoch                         8 bytes, big-endian
    transport commitment         32 bytes (section 11.1)
    endpoint type, length         2 bytes
    endpoint                     32 bytes

The transport keys enter the signed bytes through their commitment, so
that a card can be checked against the credential by its 32 bytes.

Decoding, in this order; the first failure rejects the credential:

1. The length is 5079 bytes.
2. The endpoint type is 0x03 and its length 32.
3. The epoch is at least 1.
4. The X25519 transport key is valid (section 10.2), the ML-KEM transport
   key is valid (section 10.3), and the endpoint is a valid onion service
   key (section 10.1).

A credential that decodes is still an unverified claim until section
11.6 has checked it.

### 11.6 Checking a credential

A credential is checked with the log the receiver holds of the identity,
complete up to the head the sender stated (section 17), and, where it
came with a card or was fetched or dialed with one, against that card. In
this order, before anything of it is used or stored; the first failure
refuses it:

1. The record of the identity is not in conflict (section 16.3).
2. With a card: the log is of the card's identity, and the card's key
   state is the digest of one of its events.
3. The identity is not abandoned: the head's commitment to the next
   rotation keys is not zero.
4. The credential names the identity of the log, and as its key state the
   digest of the head of the log.
5. Its composite signature, context `credential`, verifies over its
   signed bytes with the authority keys of the head.
6. Key separation (section 10.6): the endpoint is not the Ed25519
   component of the head's authority keys, and the X25519 transport key
   is not the Montgomery form of that component or of the endpoint.
7. With a card: if the credential is at the card's position, the card's
   key state and epoch, its transport commitment and endpoint are the
   card's. A credential older than the card is refused: under the card's
   key state, an epoch below the card's. (By rules 2 and 4 the card's key
   state is an event of the log at or below the head, so no credential
   that passes rule 4 is under an earlier state than the card's.)
8. A credential newer than the card, under a later key state or under
   the card's with a greater epoch, is a successor of the card, and the
   rules of section 11.4 judge it like any successor; at a first contact
   the card stands for the active credential.

A log of another identity, a credential signed by other keys, transport
keys or an endpoint substituted under a valid signature, a credential of
a superseded key state, and a credential under a head the receiver has
not reached are each refused.

A credential refused by rule 4 alone, because it names an event of the
log other than the head and verifies with that event's authority keys, is
the credential of a device behind its own log; a responder that receives
one in message 3 answers as section 4.8 says.

## 12. Contact requests and invitations

An invitation capability is 16 random bytes that the user's card may carry.
It is a bearer capability: it allows whoever holds it to attempt a contact
request to the owner of the card, and nothing else. It is an anti-spam
token. It is not an identity, it authenticates nobody, and it does not
replace the handshake: who a peer is comes from section 4 alone.
Its size is fixed. Capabilities are compared without an early exit on the
first difference. That is a best-effort property of the implementation,
not a claim that no timing side channel exists on any hardware; and
section 12.1 already excludes response times from what the protocol
promises.

Local policy has three modes:

- invitation (default): a request is surfaced only if it carries a
  capability that is currently valid;
- open: a request is surfaced with or without a capability;
- closed: no request is surfaced.

The capabilities a user currently accepts form the active set, of at most
`MAX_ACTIVE_INVITATIONS` members. A capability is valid while it is in
that set. Section 12.2 says what a capability means and how the cards that
carry one are used, section 12.3 what revoking one does.

Processing of the first message received in `AuthenticatedUnknown` from a
peer that is not a contact for this session: one the local side neither
requested nor accepted, or a contact whose credential is stale or whose
transport keys are pending (section 6.2).
Peers whose standing is requested or accepted are handled by section 6.4.

1. Validate the body, including that the card in a ContactRequest is the
   sender's own (section 8.3). A malformed message is a violation.
2. Send Close. This happens whether a request will be queued or dropped and
   whatever the reason, so the sender cannot tell the cases apart. A
   blocked sender sees exactly what a stranger with a bad invitation sees.
3. If the message is a ContactRequest, decide whether to queue it. The
   request is dropped if the sender is on the block list or the declined
   list, if the sender is a contact whose credential is stale or whose
   transport keys are pending, if the policy
   mode does not admit it, if it carries a capability that is not in the
   active set (compared in constant time with every member), if a request
   from this identity is already pending, if
   `MAX_PENDING_REQUESTS_PER_INVITATION`
   requests with the same capability (or, in open mode, with none) are
   already pending, or if the queue holds `MAX_PENDING_CONTACT_REQUESTS`
   entries. A ContactAccept is dropped.

The Close is written and the stream closed before the decision is taken,
so that the work of taking it happens after the last thing the sender can
observe.

If no message arrives within `UNKNOWN_FIRST_MESSAGE_TIMEOUT` of the
handshake, the session is closed with Close, as after a first message.
When `MAX_UNKNOWN_SESSIONS` such sessions exist and another peer
authenticates, the oldest one that has not yet sent its message is closed
to make room (`RESOURCE_LIMITS.md` section 5; implemented since Phase 4).
If none has stayed silent, the new peer is closed without a reply.

The quota per capability keeps one capability, leaked or published, from
filling the whole queue: requests that carry it occupy at most
`MAX_PENDING_REQUESTS_PER_INVITATION` entries at a time, however many
identities hold it.

A queued request holds the sender's identity, card, key event log and
credential, verified in the handshake (section 4.7), display name and
introduction. Nothing is written to the contact store. The user then
accepts, declines or blocks:

- accept: a contact is created from the card, the log and the credential
  of the request, with the identity pinned. The next session with that identity, in either direction,
  delivers ContactAccept (section 6.4).
- decline: the identity goes on the declined list and later requests from
  it are dropped. Nothing is sent. The list holds
  `MAX_DECLINED_IDENTITIES` entries; the oldest is dropped when it is full.
- block: the identity goes on the block list. Nothing is sent. Blocking an
  accepted contact also ends any session with it and removes it from the
  set of accepted contacts for the purpose of section 6.4.

The requester learns of an acceptance when a later session delivers
ContactAccept. It never learns of a decline or a block; from its side they
look like a request that is still pending.

The requesting side retries on the normal reconnect schedule and sends its
ContactRequest again on each session until it receives ContactAccept.

A peer that was deleted or blocked by the other side keeps sending
ContactAccept at the start of each session and never gets one back. Its
interface shows the contact as not confirmed, which is the same thing it
shows for a contact that is offline or has not accepted yet.

Before acceptance the requester receives no profile, no presence beyond the
fact that the Onion Service answered, and nothing about other contacts.

### 12.1 What a peer can observe about its standing

A peer must not be able to find out, from how Monolith answers it, whether
it is unknown, blocked, declined or a contact that was deleted. The table
gives what the local side does toward a peer that connected and proved an
identity, by the local record of that identity.

| Local record of the peer | Sent before the peer's first message | Answer to its ContactRequest | Answer to its ContactAccept | If it stays silent | Profile, endpoint update, application messages |
| --- | --- | --- | --- | --- | --- |
| none (never seen) | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
| blocked | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
| deleted former contact | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
| declined | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
| a contact that presented a stale or conflicting credential, or new transport keys without continuity (section 6.2) | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
| requested by the local user | ContactRequest | ContactAccept | ContactAccept | Close at `UNKNOWN_SESSION_TIMEOUT` | after confirmation |
| accepted, verified out of band | ContactAccept | nothing more | confirmed | Close at `UNKNOWN_SESSION_TIMEOUT` | after confirmation |
| accepted, not verified | ContactAccept | nothing more | confirmed | Close at `UNKNOWN_SESSION_TIMEOUT` | after confirmation |

For every row: the handshake is the same, a protocol violation ends the
stream with nothing sent, and Close has an empty body.

Requirements that follow:

- The first five rows are the same row. Message types, their number and
  order, and the conditions under which the session is closed must not
  depend on which of the five applies. The implementation takes one code
  path for them, and the record is consulted only to decide whether a
  request is put in the queue, which the peer cannot see.
- The last two rows are the same row. Whether the user has verified a
  contact is local information; no function that produces protocol output
  takes it as input.
- There is no message, field or code that states a reason. Nothing in the
  protocol says "blocked", "former contact" or "not in the contact list",
  and no such thing may be added for peers that are not confirmed contacts.
- An accepted contact that is blocked or deleted while a session is open
  sees Close, as for any other end of a session, and from then on the
  first row.
- A ContactRequest that carries the card of another identity is a protocol
  violation in every row.

What a peer can still learn, by design:

- An accepted peer learns that it is accepted, and a requested peer learns
  that it was requested. That is the purpose of those messages.
- A peer that was a contact and no longer gets ContactAccept knows that it
  is not confirmed. It cannot tell deletion from blocking, from a restored
  backup, or from the other side having lost its data.
- When the budget for strangers is full, the oldest peer of the first five
  rows that has not sent its message yet is closed to make room for a new
  one, and the new one is closed right after authentication only if no
  such peer is left. The last three rows are never closed for that. This
  separates the same two groups that the messages already separate. An
  evicted peer sees a Close as in its row, possibly before
  `UNKNOWN_FIRST_MESSAGE_TIMEOUT`, which tells it that the budget was
  under pressure and nothing about its record.

Timing is not part of this guarantee. The same steps are taken for the rows
that must look alike, but Monolith does not promise equal response times,
least of all over Tor. The goal is that the cases cannot be told apart by
what is sent, not by how long it took.

### 12.2 Invitation capabilities and cards

Meaning. Holding a capability means that the holder may attempt a contact
request to the owner of the card, and that in invitation mode the request
is considered. It does not mean that the holder is a particular identity.
A request comes from whatever identity completed the handshake (section
4), and the user still accepts, declines or blocks it. A capability is an
authorization to knock, not a proof of identity.

Monolith makes a capability from `INVITATION_CAPABILITY_LEN` (16) bytes of
operating system CSPRNG output. Its size and its place in the card
(section 11.1) are fixed; nothing in this section changes the wire format.

Distribution. Where a card goes is the user's decision: to one person, as
a QR code, on a website, in a public directory, or over any other channel.
The protocol does not assume that a capability stays confidential. A
capability in a card that was published is known to everyone who can
obtain that card, and no document or interface calls it secret after that.
What it still provides is that only holders of that card can send a
request that passes the invitation check. Knowing the onion address is not
enough; without the card a caller does not even get a handshake reply
(section 4).

Reuse. A card is not a one-time invitation. A capability is valid for any
number of requests from any number of identities until it is revoked; it
is not consumed by use. This version has no use counter, no single-use
capability and no expiry time. Any of them would need a later protocol
version. What bounds the use of one capability is the quota per
capability, the budgets and the rates (`RESOURCE_LIMITS.md` sections 5 and
6).

Several cards for one identity. An identity may issue several cards at the
same time that differ only in their capability, and therefore in their
check bytes. They state the same identity, key state, transport
commitment, endpoint and epoch, and each is a valid card on its own:

    identity
      +-- card A   capability A   published in directory A
      +-- card B   capability B   published somewhere else
      +-- card C   capability C   handed to one person

All of them identify the same identity, and the owner's active set holds
A, B and C. A receiver treats them as one statement of that identity
(section 11.4): they are not a conflict, and the capability is not part of
what it pins.

Importing another card of the same identity. If the user imports by hand
a valid card of an identity that is not an accepted contact, and the card
states the same key state, transport commitment, endpoint and epoch as
the card held
but carries a different capability (including none instead of one, or one
instead of none), the imported card replaces the held card, and later
requests carry its capability. A difference only in the capability is not
an identity, endpoint, transport keys or epoch change, and not a
conflict.
For an accepted contact such a card changes nothing: the contact
relationship does not depend on a capability, and changing or revoking
the capability it was introduced with leaves it as it is.

Directory cards. A user may make a card for one directory or one website
only, so that it can be withdrawn on its own later. Withdrawing it, by
revoking its capability, changes nothing about the identity, the transport
keys, the Onion Service or the accepted contacts. Monolith neither requires
nor trusts a directory. A directory is an optional means of discovery
outside the protocol, and Monolith has no directory client.

Removing a listing is not revocation. A card taken down from a directory
or a website is still held by everyone who copied it, with its capability.
Only revoking the capability locally (section 12.3) stops new requests
that carry it. No document or interface may suggest that removing a
listing withdraws a card. Neither of the two stops a holder from
connecting to the endpoint and seeing whether it is reachable (section
11.3); only a change of the endpoint does that.

Open cards. A card without a capability is an open card: holding it is
enough to attempt a request. In open mode such a request is considered,
subject to the budgets, the rates, the quota of requests without a
capability, and acceptance by the user. In invitation mode it is dropped.
Whether a card carries a capability is the user's choice. Monolith never
adds one to a card the user issued without one, and never removes one.
One identity may have cards with and cards without a capability in
circulation at the same time.

The mode applies to the identity, not to a card, because a request does
not say which card it was taken from. That decides what a capability is
worth:

- Open mode, public contact requests enabled: a capability is not needed
  for admission. A client that follows section 8.3 sends the capability
  of the card it holds, and a request with a revoked one is dropped; but
  nothing forces a client to send one, and a request without a capability
  is considered. Revoking a capability therefore cannot keep a peer from
  submitting a request through the open path.
- Invitation mode, public contact requests disabled: an unknown peer
  needs a capability that is in the active set. Revoking a capability
  then controls admission: the holders of that card, and only they, can
  no longer submit a request that is considered.

Cards made for one directory and revoked on their own are therefore most
useful in invitation mode. There is no wire field and no card type for
this distinction; it is local policy.

Epochs. A capability is not tied to an epoch. A ContactRequest carries the
capability but not the card it was taken from, so the receiver cannot tell
which card or which epoch it came from. When the identity changes its
transport keys or its endpoint, every card it has handed out or
published states the old ones, and a holder with nothing newer cannot
reach it with that card (section 11.4). New cards for the new epoch may
carry the capabilities of the old ones.

Labels. The user may give each capability a local label, such as
"Website", "Directory A" or "Private QR for Bob", to manage the set. A
label is local data. It is not part of the card, is not signed and is
never sent. Putting it into the card or onto the wire would need a
reviewed requirement and a new card version.

Handling. A capability remains a sensitive value inside Monolith even when
the user has published it (`CRYPTOGRAPHY.md` section 8, S18). Publishing
is a decision about where one card goes. It changes nothing in how
Monolith holds, compares, logs or erases capabilities.

### 12.3 The active set and revocation

The active set holds the capabilities the user currently accepts, at most
`MAX_ACTIVE_INVITATIONS`. A capability enters it when the user creates a
card with a new capability, and leaves it only when the user revokes it.
When the set is full, creating another capability fails, with an error
the user sees, until the user revokes one; Monolith never revokes or
evicts a capability by itself to make room. The maximum is a provisional
resource limit of Phase 4 (`RESOURCE_LIMITS.md` section 5).

Revoking a capability removes it from the active set. From then on a
request that carries it is dropped like one whose capability was never
issued. A request is checked against the set as it is when the request is
decided, which is after the Close (section 12, step 3).

A valid card is not an authorization. A card whose capability was revoked
is still a valid card, and the credential it leads to still verifies. It
still states the identity, its commitments and its endpoint, so its
holders can still fetch, connect and complete a handshake. It does not
show that its capability is accepted today. Only the owner's active set says that, and
the owner tells nobody.

Revocation decides about new requests and about nothing else. It does not

- delete or change an accepted contact, or a peer the user requested;
- end a session, or change how a session proceeds;
- rotate the identity, or change the transport keys or the Onion
  Service;
- remove message history.

A contact's authorization comes from the contact relationship and the
identity proven in the handshake (section 6.4), not from the capability
it used to ask. Sessions with contacts and with peers the user requested
never look at a capability.

Requests that are already in the queue passed admission before the
revocation. Revoking does not remove them; they stay until the user
accepts, declines or blocks them. Phase 4 offers, as a separate local
action, to revoke a capability and discard the pending requests that it
admitted. For that a pending request may record locally which capability
admitted it, preferably as a reference to the entry in the active set
rather than as a second copy of the capability. That record is local
data and is never sent to a peer.

No revocation oracle. A peer gets the same answer, Close, whether its
request carried no capability, one that was never issued, one that was
revoked, one taken from the card of another identity, or one of another
card of this identity, and whether its request was queued or dropped
(section 12.1). No message, field or code says "revoked", "expired" or
"unknown invitation", and none may be added for a peer that is not a
confirmed contact. A capability field that is not well formed (a presence
byte other than 0 or 1, or a body of the wrong length) makes the message
malformed, and the stream is closed with nothing sent, as for every
violation. That depends only on bytes the sender chose and tells it
nothing about the active set.

Inside Monolith the reason a request was dropped may be kept as a typed
value, for counters and for the user's own view. It carries no capability
bytes and no data of the peer, is never sent, and is never logged with
either (S18). Telling "revoked" from "never issued" would need a record of
revoked capabilities. Nothing in the protocol needs one, and this version
keeps none.

Local state. Revocation needs the active set: each member with its local
label, stored with the local identity that issued it (in the vault, or in
memory for an ephemeral identity). If the action that also discards
pending requests is offered, each pending request keeps a reference to
the entry that admitted it. A revoked capability is removed, not marked.
Every identity has its own set, and a request is compared only with the
set of the identity whose service it reached.

## 13. File transfer

Only between accepted contacts. Nothing is transferred that the receiving
user did not accept. A transfer is durable state of each side, not of a
session: it goes on over the next session after a session ends, and after
a restart of either side (`docs/adr/0013-file-transfer.md` gives the
reasons; ADR 0014 how each side stages the file).

A side writes a FileOffer, FileAccept, FileReject, FileAbort or
FileComplete only for state it holds durably: a peer may take any of
them as an answer that a crash of the side that wrote it does not take
back. A FileAccept never counts bytes that are not staged durably, and a
FileComplete of the receiver follows the durable record of the completion
(section 13.1).

Identity of a transfer and of its file:

- `transfer_id` is 16 random bytes chosen by the offerer. Each side keys
  a transfer by its local identity, the contact record (whose identifier
  is never reused), the direction and `transfer_id`; a contact made again
  for the same person inherits nothing. An offerer never uses an
  identifier the contact already has from it in either direction.
- `size` is the exact number of bytes of the file, at most
  `MAX_FILE_SIZE`. Zero is allowed. A receiver may set a lower limit of
  its own; Monolith's is `MAX_TRANSFER_SIZE`.
- `filename` is display data, never a path (section 13.3).
- The digest of FileComplete is the SHA-256 of the `size` bytes of the
  file.
- L, the full chunk size, is the largest chunk section 5.1 gives for the
  frame parameters, 64490 bytes for the working values.

### 13.1 Exchange

Each session keeps the set of transfer identifiers offered on it. A file
message whose identifier was not offered on the session is a violation,
and so is a second FileOffer of an identifier already offered on it. A
FileOffer under the identifier of a transfer the receiving side holds
for that contact as its own offer is a violation too, on any session:
an offerer draws its identifiers at random, so it never offers one of
the other side's. The offerer writes a file message only on a session on
which it offered the transfer.

    offerer                               receiver
    FileOffer(id, size, name)  ->
                                          from what it holds:
                               <-         nothing, FileAccept(id, offset),
                                          FileComplete(id, digest),
                                          FileReject(id) or FileAbort(id)
    FileChunk(id, data) ...    ->
                               <-         FileAccept(id, offset) ...
    FileComplete(id, digest)   ->
                               <-         FileComplete(id, digest)

- The offerer offers each transfer it has not finished, at most once per
  session, with the same identifier, size and name every time, on a
  session that is confirmed, is its preferred session for the contact and
  is the only one it has with the contact (section 14). It offers first
  the transfers being sent, then those it cancelled while the receiver
  could not be told, each followed at once by FileAbort, then those
  waiting for an answer, oldest first, at the pace of `FILE_OFFER_RATE`.
- The receiver answers an offer from what it holds for that key: a new
  offer is recorded and shown to the user, or answered with FileReject
  (above the receiver's size limit or its pending limit per contact,
  without a record), or with nothing (above its other limits, without a
  record); an offer the user has not decided: nothing; an accepted
  transfer not complete: `FileAccept(id, offset)`; a complete one:
  `FileComplete(id, digest)` with the digest it verified; a rejected or
  expired one: FileReject; a cancelled or failed one: FileAbort. An offer
  whose size or name differs from what the receiver holds for that key
  is a violation.
- An offer waits for the user for at most `FILE_OFFER_TIMEOUT` and then
  expires; it is answered with FileReject from then on.
- `FileAccept(id, offset)` says that the receiver accepted the transfer
  and holds its first `offset` bytes durably. `offset` is `min(n * L,
  size)` for a whole number n, and within a session the offsets the
  receiver sends for a transfer never decrease. The receiver sends it
  when the user accepts (offset 0), in answer to an offer, and as an
  acknowledgement of progress: once `FILE_PROGRESS_CHUNKS` more chunks
  are durable, or `FILE_PROGRESS_INTERVAL` after its last one when new
  data is durable. A FileAccept or FileReject that names no offer the
  receiving side made on the session is a violation, and so is an offset
  above the bytes the offerer sent.
- FileChunk is valid only from the offerer and only after a FileAccept of
  the transfer on the session. The first chunk of a session starts at the
  offset of that FileAccept; chunks follow each other with no gap and no
  overlap, and each carries exactly `min(L, bytes remaining)` bytes. The
  offerer never has more than `FILE_WINDOW_CHUNKS` chunks written beyond
  the last offset the receiver acknowledged on the session.
- The offerer sends `FileComplete(id, digest)` once per session for a
  transfer: after the last chunk, or at once if the FileAccept that
  answered its offer on the session has `offset` equal to `size`. It is
  valid only when the receiver holds exactly `size` bytes; with bytes
  missing it is a violation. A later FileAccept with `offset` equal to
  `size` asks for nothing.
- The receiver compares the SHA-256 of the bytes it holds with the
  digest. On a match it records the transfer as complete, durably, and
  only then answers `FileComplete(id, digest)`. On a mismatch it records
  the transfer as failed, discards what it received and answers
  FileAbort.
- The offerer compares the digest of a FileComplete from the receiver
  with its own. A match means that the file was delivered; anything else,
  FileAbort included, that it was not, and the offerer sends nothing
  further for it.
- Either side may cancel a transfer that is not complete with FileAbort,
  on a session on which it was offered. A receiver discards a FileAbort
  for a transfer it holds as complete.
- Each side remembers the identifiers of the last
  `MAX_ENDED_TRANSFER_IDS` transfers that ended on the session, for
  whatever reason, with the bytes the peer may still send for each. A
  file message that names one is discarded; a chunk beyond those bytes
  is a violation.
- The receiver binds a transfer to the session of its first offer, moves
  the binding only to a session registered later, and passes it to the
  latest live session the transfer was offered on when the bound session
  ends. File messages of the transfer on another session are discarded
  as messages that crossed an end, within the window.
- A side records the change of state a file message causes before it
  reads the next frame. A Pong that answers a Ping written after a
  message shows that the peer read and recorded it (section 8.2).

### 13.2 Scheduling and backpressure

The sender writes replies to what it read first, then waiting chat
messages, then decisions, offers, and at most one FileChunk; before each
chunk it takes the complete frames that have arrived. A waiting chat or
control message is written after at most one chunk, and waits behind at
most the window, which `MIN_TRANSFER_THROUGHPUT` sizes. The receiver
reads no frame while it writes a chunk or verifies a file. The window of
section 13.1 is the application-level flow control; the Tor stream adds
its own.

Implementation note (informative, not normative). This note adds no
requirement, and changes no rule of this section, of section 13.1 or of
any other; the words of RFC 2119 are not used in it. Both sides of a
session may write at the same moment, and the path between them holds a
bounded number of bytes in each direction, which the protocol does not
know. If neither side took bytes off the stream until its own write had
ended, two writes larger than what the path holds would wait for each
other until a local write timeout ended the session, and the session that
replaced it, with the same messages to send, could meet the same case. An
implementation keeps a session going in both directions whatever the path
holds; how it does so, and how it buffers, is its own choice.

Two things are kept apart. Taking bytes off the network stream lets the
peer's write go on. Reading a frame, in this section, means taking a
message and acting on it. The rule above that a receiver reads no frame
while it writes a chunk to its disk or verifies a file is about the order
of its own work on messages; it stays as it is, and says nothing about
taking bytes off the stream.

For reference, the behaviour of the Rust implementation of Monolith:
while a frame it writes waits for room in the stream, it takes what the
peer wrote into a buffer bounded at two of the largest frames
(`MAX_READ_AHEAD` in `RESOURCE_LIMITS.md`), and takes no message from it
until the write has ended; the receives that follow take those bytes, in
the order they arrived, before anything more is read. Nothing in that
buffer is acted on, and so nothing of it is staged on disk, before it is
taken as a message. A peer that fills the bound without reading gets no
more room, and the write ends at `FRAME_WRITE_TIMEOUT` (`RESOURCE_LIMITS.md`
section 4), as before. The reason and the evidence are in
`STAGE5A_TRANSFER_RELIABILITY.md`.

### 13.3 Receiver-side handling of the file

- Before accepting: the declared size must not exceed the receiver's
  limit, and the receiver reserves the space of the staged file with a
  margin (ADR 0014).
- Data is staged encrypted in a file whose name Monolith generates, in the
  profile directory, never in a folder of the user; an ephemeral
  installation stages in memory.
- The received filename is never used as a path. For a save-name
  suggestion the receiver additionally strips or replaces: leading and
  trailing dots and spaces, characters that are reserved on common
  filesystems (`< > : " | ? *`), and reserved device names (CON, NUL,
  COM1 and so on). If nothing usable remains, a generic name is used.
- A file is saved only when the user asks, in the folder the user chose:
  written to a temporary file with exclusive-create semantics, checked
  against the digest, synced, and given its final name without ever
  replacing an existing file.
- Nothing is opened, previewed, executed or type-sniffed. No MIME type is
  transmitted, and none would be trusted.

## 14. Duplicate sessions

Both peers may dial each other at the same time. The rule below is applied
only to sessions in `AuthenticatedContact`; an unauthenticated stream cannot
affect any other session.

Credential standing comes first. A session whose transport keys are no
longer the active transport keys of the contact has been withdrawn when
they were retired (section 11.4) and takes no part, and so has a session
made under a key state the contact has since rotated away from. The rule
is given, for each session, whether its transport keys are still the
active ones: a session whose keys are not loses, whatever the preference
below, and if neither pair is active both sessions are closed. Only
sessions of the active transport keys are compared by preference.

Identities are compared as 32-byte strings, lexicographically.

When a session with contact C becomes `AuthenticatedContact` and another
`AuthenticatedContact` session with C already exists:

- If the same side initiated both: keep the newer one, close the older.
  A side opens a second session only after it considers the first dead, so
  the older one is stale.
- If different sides initiated them: the preferred session is the one
  initiated by the side with the smaller identity.
  - If the preferred session is the newer one, keep it and close the older.
  - If the preferred session is the older one, it may be dead without this
    side having noticed. Send a Ping on it. If the Pong arrives within
    `DUPLICATE_PROBE_TIMEOUT`, keep it and close the newer one. If not,
    close it and keep the newer one.

The losing session is closed with Close. Messages that were not acknowledged
on it are resent on the surviving session; the receiver drops any it had
already received by identifier. Transfers on the losing session go on over
the session that stays (section 13).

When both sessions are alive, both ends reach the same result, because the
preference depends only on the two identities and on who initiated. When
one of them is dead, only the side that still holds it has a decision to
make, and the probe settles it.

To keep duplicates rare, a side does not dial a contact with whom it has an
authenticated session, and cancels a dial in progress when an inbound
session with that contact authenticates.

Before confirmation, an identity with no contact record, or one that is
declined or blocked, may have one `AuthenticatedUnknown` session; a second
one is closed. An identity held as requested or accepted may have one
unconfirmed session per direction, so that a simultaneous dial reaches
confirmation on both and the rule above decides. New authenticated sessions
per identity are rate limited (`CONTACT_SESSION_RATE`; Monolith counts
the inbound ones, `RESOURCE_LIMITS.md` section 6).

These slots and this rate are those of sessions whose standing is
requested or accepted. A session of a contact that presented a stale or
conflicting credential, or new transport keys without continuity (section
6.2), is counted with the sessions of identities that have no record. It
takes no slot and no rate from the identity's contact sessions, so neither
the holder of retired transport keys nor whoever copied the authority keys
alone can keep the identity itself out.

## 15. Reconnecting

Reconnect timing is local policy, given in `RESOURCE_LIMITS.md` section 7.
The protocol requires only that a peer tolerates the other side
reconnecting, and that neither side depends on the other's schedule.

## 16. Key event log

An identity is a log of key events. The first, the inception, defines
it; every later one, a rotation, moves the identity to the authority keys
that the event before it committed to. The authority keys of the last
event, the head, are the ones that sign credentials. The log has no
length bound and no trusted party: every holder verifies it from the
inception, one event at a time.

### 16.1 Events

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | kind: 0x00 inception, 0x01 rotation |
| 1 | 32 | identity (all zero in the inception) |
| 33 | 8 | sequence number (`u64`, 0 for the inception) |
| 41 | 32 | digest of the previous event (all zero in the inception) |
| 73 | 1984 | authority keys of the key state this event makes: a composite public key (section 10.5); all zero in an abandonment |
| 2057 | 1984 | rotation keys that the previous event committed to, revealed: a composite public key; all zero in the inception |
| 4041 | 32 | commitment to the rotation keys of the next kit (all zero: abandoned) |
| 4073 | 3373 | composite signature, context `key-event`: by the authority keys in the inception, by the revealed rotation keys in every later event |

7446 bytes, one encoding. The signed bytes are

    "MONOLITH-V1-KEY-EVENT"      21 bytes
    suite (0x01)                  1 byte
    the first seven fields     4073 bytes, as in the table

Two families of keys sign, and are never mixed (ADR 0019). The authority
keys of a key state, generated from the random source, sign the
credentials of that state (section 11.5); those of the inception also
sign the inception, the one event an authority key signs. The rotation
keys of a kit (section 19) sign one event only: the event that leaves the
state that committed to them, a rotation, which states new authority keys
and commits to the next kit, or an abandonment. That event reveals them.
They never sign a credential and never become authority keys.

The event's digest is `H("MONOLITH-V1-EVENT-DIGEST", signed bytes)`. The
identity is the digest of the inception. The commitment to a composite
public key is `H("MONOLITH-V1-NEXT-KEYS", suite, composite public key)`.

Decoding, in this order: the length is 7446 bytes; the kind is 0x00 or
0x01; each of the two key fields is all zero or has an Ed25519 component
that is a valid key (section 10.1). An event that decodes is still
unverified.

### 16.2 Validity

A log is valid if and only if:

1. the first event is an inception: kind 0x00, sequence number 0, an all
   zero identity, previous digest and rotation keys, authority keys that
   are not all zero and whose commitment is not the event's commitment,
   and a commitment that is not all zero, and a composite signature that
   verifies with those authority keys;
2. every later event is a rotation: kind 0x01, the identity of the log,
   the sequence number one above the event before it, that event's digest
   as its previous digest, rotation keys whose commitment is the one the
   event before it made, a composite signature that verifies with those
   rotation keys, and the keys kept apart:
   - the rotation keys share no component, ML-DSA-65 or Ed25519, with the
     authority keys of the event before it, and their commitment is not
     the event's commitment (a kit is used once);
   - the authority keys are all zero if and only if the commitment is all
     zero (an abandonment);
   - otherwise the authority keys share no component with the rotation
     keys or with the authority keys of the event before it, and their
     commitment is not the event's commitment;
3. no event follows an event whose commitment is all zero.

The authority keys play no part in a rotation. Whoever holds the
authority keys of a state, current or past, therefore signs no event:
neither a rotation past the head nor a second event at any state. Whoever
holds the rotation keys of a kit can sign the event that leaves the state
that committed to them, and a second one if that event exists (section
16.5). The checks need only the event and the state it leaves; reuse of
keys further back in the log is not checked, and keys from the random
source and fresh kits avoid it.
A log has no length bound;
the sequence number is 64 bits, and a sequence number that would pass
2^64 - 1 is invalid. A verifier checks a log one event at a time from a
state of fixed size: the identity, the sequence number and digest of the
head, the head's authority keys and its commitment, 2088 bytes. Checking
the next event needs nothing else. What bounds the work is the page and
the connection (section 17.4), not the life of the identity.

### 16.3 What a contact holds

For each identity it holds as a contact, or as requested, a side holds,
durably (S31): the state at the head; every event it accepted, with its
digest; a conflict mark; and, while it is following the log over several
connections, its progress. The events are the evidence of what it
accepted, to show the user a duplicity, and the identity's own log for a
device of that identity that is restoring (section 4.8).

- First seen. The first valid log seen is kept: from a fetch with a card
  the user imported (section 18), or from the pages of an initiator whose
  request the user accepted (section 12).
- Extension. A valid log that agrees with every held event and goes
  further is taken. The record then follows a rotation of the identity:
  every session of the identity made under the previous head is withdrawn
  (section 11.4), and only credentials under the new head open sessions
  from then on.
- Older view. A valid log that agrees and stops earlier changes nothing.
  A side never rolls back.
- Duplicity. A valid event that differs from the held one at a sequence
  number is evidence that one key state signed two histories. The record
  is marked in conflict, every session of the identity is withdrawn, the
  identity opens no session and no credential of it is taken until the
  user decides, and the user is shown both events. The mark is not
  cleared by any later log; the user may only delete the record. The
  events prove the duplicity whoever brings them, so the mark is set
  whatever the standing of the peer that brought them (section 4.7).
- Abandonment. A log whose head commits to nothing is abandoned: the
  record opens no session again, its credentials are refused (section
  11.6), and the user is told that the identity was ended by its owner.
  The terminal event is held with the others, durably, and like the
  conflict mark the abandonment is never undone by a later log (no event
  can follow it, section 16.2); the user may only delete the record. The
  terminal event proves itself, so it is taken whoever brings it.

Section 17 gives the rules page by page.

### 16.4 Rotation and abandonment

The identity rotates with its recovery kit (section 19). Its device:

1. checks the kit against the head of its own log: the commitment to the
   kit's rotation keys is the head's commitment, and, for a kit read
   from its QR code, the kit names the head's sequence number and digest.
   A kit that fails is refused, and nothing is signed;
2. makes a new kit, and new authority keys from the operating system's
   random source, never from a kit; and signs with the kit's rotation
   keys the rotation: kind 0x01, the identity, the head's sequence number
   plus one, the head's digest, the new authority keys, the kit's
   rotation keys, and the commitment to the new kit's rotation keys;
3. issues, signed with the new authority keys, its current credential
   again under the new head, with epoch 1
   there (the transport keys and the endpoint may stay, except after a
   theft: `IDENTITY_LIFECYCLE.md` section 6.2), or a successor credential
   with new transport keys, also with epoch 1; either is newer than every
   credential under the earlier states (section 11.4);
4. stores the event, the new authority keys, the new kit until the user
   confirms it, and the credential, in one durable write, before any of
   them answers, dials, is sent or is handed out (S31, S48);
5. sends the credential with the last page of its log in an EndpointUpdate
   (section 8.8) on every confirmed session, and presents both on every
   session it opens (sections 4.4 and 4.7), except to a contact that
   section 19.3 calls pending, which gets them only at a check of it.

Abandonment is an event of kind 0x01 that reveals the kit's rotation
keys, is signed by them, and states no authority keys and no commitment:
both are all zero. It needs the kit. After it the identity signs no
credential: the
terminal state has no use for one, since section 11.6 refuses every
credential of an abandoned identity.

Propagating an abandonment. The terminal event proves itself, and a
contact takes it from any path that carries pages of the identity's log.
The abandoning device therefore needs no new credential to propagate it;
it uses what it held before. A contact that section 19.3 calls pending is
sent the abandonment only at a check of it, with the rotation, and no
fetch answer under the backup's transport keys carries it:

1. Persistence. It stores the terminal event in one durable write before
   it is sent anywhere (S31). From then on it keeps the log, its last
   credential, the transport keys that credential states and its
   endpoint, and signs nothing, until the user removes the identity. The
   terminal event is never removed while the identity is kept.
2. Sessions. On every confirmed session it sends an EndpointUpdate with
   its last credential and the page of its log that ends at the terminal
   event (section 8.8), then ends the session with Close.
3. Dialing. It dials each accepted and requested contact with its last
   credential and sends the pages of its log after message 4, which end
   at the terminal event; the contact takes them and ends the connection
   (section 4.7). It dials a contact again, with the backoff of section
   15, until a connection has carried the last page, and stops when the
   user removes the identity.
4. Fetch. As a responder it answers fetch requests as section 18.2 says,
   with its last credential, and completes no handshake: after a message
   1 it closes the stream, as on a failed handshake. A contact whose dial
   fails then fetches (section 4.4), and the answer brings it the
   terminal event (section 18.4).
5. The user is told which contacts the abandonment has reached, that the
   others learn of it only when one of these paths reaches them, and that
   removing the identity stops it.

A contact that none of these paths reaches keeps the identity, which no
longer answers, and is not told: contacts do not pass each other's logs
on. The terminal event of an identity the contact holds as a contact or
as requested is the only thing a responder takes from an identity that
it does not admit (section 4.7).

A device signs an event only at the sequence number that follows the head
it holds, and never at a sequence number at which it has seen an event
signed. A device restored from a backup signs nothing until the conditions
of section 19.3 hold, which need no contact reached, and no credential
under the key state of its backup (section 11.4) (`IDENTITY_LIFECYCLE.md`
section 6.3). `IDENTITY_LIFECYCLE.md` gives the user's side of rotation,
the kit and recovery.

### 16.5 What the keys of a state can sign

Two properties are kept apart (`THREAT_MODEL.md` section 8, Ro and Hi):

- Extension (Ro). A rotation past the head needs the rotation keys whose
  commitment the head made. Those keys are on the kit and are published
  only by that rotation, so until the owner makes it nobody else holds
  even the public key to sign for, and finding a key with that commitment
  is a preimage of SHA-256. A thief of authority keys, current or past,
  and an adversary who breaks both signature families cannot extend the
  log: a contact that holds the head is moved past it only by the holder
  of the kit.
- A second history from published keys (Hi). Authority keys sign no
  event but the inception, so a thief of them, from the device or from a
  backup of any age, cannot make a second history. The rotation keys of
  every state before the head are published by the event that left it,
  and whoever holds their secret can sign another event in its place: a
  copy of a used kit sheet, at the state that sheet made, and, once both
  signature families are broken, anyone who holds the log, at every
  state from 1 to the head. The inception cannot be signed again: another
  inception is another identity.

What a second history does. A contact that holds the genuine event at
that sequence number marks the record in conflict (section 16.3): the
identity is lost there until the user decides, and the conflict is shown,
never hidden. A contact that holds the log only up to an earlier event
takes the second history as an extension, and follows whatever its
signer rotates to; so does a new contact whose card names an earlier key
state. A card that names the genuine state, or a later one, refuses it
(section 11.6, rule 2). The second history can commit to nothing, and a
contact behind it then takes it as an abandonment. At a contact that
follows it, its signer's credentials count; F4 still keeps other
transport keys pending until the user confirms them (section 11.4), and a
new endpoint for the active transport keys takes effect for dialing only
when the user confirms it. The owner's next rotation reaches that
contact as a second history and marks it in conflict.

A copy of a used kit sheet is the one way to make a second history
without breaking a signature family. With no witness and no gossip it
cannot be prevented while the kit alone recovers an identity: a contact
at a state that has not seen the event after it cannot tell that event
from another that the same rotation keys sign. The owner accepted this,
with the other counterexamples of ADR 0019, on 2026-12-07 (section 21,
P15). A used sheet signs no credential, but must still be destroyed
(section 19.3).

## 17. Following a log

A log travels in pages, never whole: in fetch answers (section 18), after
handshake message 4 (section 4.7), to a restoring initiator (section
4.8), in EndpointUpdate (section 8.8) and in LogPage (section 8.11).

### 17.1 Pages

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | suite = 0x01 |
| 1 | 8 | count: the number of events of the sender's log |
| 9 | 1 | n: the number of events in the page, 1 to 8 |
| 10 | 7446 x n | n consecutive events of the log |

At most 59578 bytes. A page is refused before any signature is checked if
its length is not 10 + 7446 x n, the suite is not 0x01, n is 0 or above 8,
an event does not decode (section 16.1), the events are not consecutive
by sequence number, or the last event's sequence number is not below the
count.

The page of a log at a sequence number `from` starts at `from`, or at the
last event if `from` is past it, and holds every event from there on, up
to 8: with s its first sequence number, min(8, count - s) events. Every
page has a shape fixed by where it is sent, and a page of another shape
is a violation that ends the connection:

- a fetch answer (section 18.2) and a LogPage that answers a LogRequest
  (section 8.10): the page of the sender's log at the sequence number
  asked;
- the initiator's pages after message 4 (section 4.7): the pages of its
  log at max(0, count - 64), then at each 8 events after it, every one
  with the same count;
- the pages of section 4.8: the pages of the responder's log at the
  sequence number that follows the last event of the initiator's pages,
  then at each 8 events after it, at most 64 events;
- an EndpointUpdate (section 8.8): the last min(7, count) events
  (`MAX_UPDATE_EVENTS`).

Because a page holds every event it can, a page asked for at the head a
side holds, from a sender whose count is above what the side holds,
carries at least one event past that head: every answer either takes the
side forward or decides (section 17.2). A sender cannot stall a side with
pages that add nothing.

### 17.2 Taking a page

Two checks are different, and a page needs both:

- The composite signature of an event shows that the holder of the keys
  that sign it (section 16.1) signed it. It does not show that the event
  is in the identity's history: whoever holds the rotation keys of a kit,
  the owner twice, a thief of the kit, or an adversary who broke both
  signature families, can sign any number of different events with valid
  signatures (section 16.5).
- Membership in a history is shown only by the chain from the inception:
  the identity is the digest of the inception, and every later event
  names the digest of the event before it and carries the keys that
  event committed to (section 16.2). An event is in the history a side
  holds when the side verified it in that chain, or when its digest is
  the digest of the event the side holds at its sequence number (the
  digest covers every field but the signature, S74).
- A complete history runs from the inception to the sender's count. The
  count is the sender's statement and proves nothing about events the
  side has not seen: the side holds the sender's log complete once it
  holds as many events as the count, and a sender may hold, or another
  history may have, events no page showed (section 19.3).

A side that holds nothing of the identity takes only a page that starts
at the inception, and whose inception's digest is the identity it expects
(the card's, or the one it dialed). It verifies the page as a log (section
16.2), event by event. A page that starts elsewhere makes it ask for the
page at 0.

A side that holds the identity offers it every page. The events of the
page are checked in order, each by the first rule below that applies to
it; the first event that makes the page invalid, makes the side ask, or
is a second history ends the check, and the events after it are not
checked. With p the sequence number of an event, and the head the last
event held:

1. If the record is in conflict, nothing is taken.
2. If the page starts after the head plus one, events are missing: the
   side asks for the page at the head.
3. An event at a held sequence number whose digest is the held digest is
   the held event, in the history by its digest. Its composite signature
   must still verify with the keys that sign it (section 16.1: the
   authority keys of the inception, the revealed rotation keys of a later
   event), so that a page carries
   only valid events; otherwise the page is invalid.
4. An event at a held sequence number p with another digest is checked as
   a second history. If p is 0, the page is invalid. If its previous
   digest is not the digest of the held event at p - 1: when it is the
   first event of the page, the page may come from a history that left
   this one before p, and the side asks for the page at p - 7 (at 0 if p
   is below 7); otherwise the page is invalid. If its previous digest is
   that digest, it is a second history if it is a rotation that names the
   identity and leaves the held event at p - 1 as section 16.2, rule 2,
   says: rotation keys with the commitment that event made, the keys kept
   apart from that event's authority keys, and a composite signature that
   verifies with the rotation keys; otherwise the page is invalid. For a
   second history the side marks the record in conflict and stores the
   event with the mark as its evidence, in one durable write (S31): the
   held event and this one are what the user is shown (section 16.3).
   Nothing of the page is taken.
5. An event past the head must follow, as section 16.2 says, the event
   before it: the head, or the event of the page before it once that one
   passed. If it does not, and it is the first event of the page, and its
   previous digest is not the head's digest, the side asks for the page
   at the head. Otherwise the page is invalid.
6. If every event passed, the new events are taken, with their digests,
   in one durable write (S31), and the head moves to the last of them. A
   page that adds nothing changes nothing; with a count below the held
   count it is an older view (section 16.3).

A page is therefore taken whole or not at all, and the side's state after
it is the state before it, that state with the page's new events, or that
state marked in conflict with one event as evidence. Only an event that
passes rule 4 as a second history sets the mark: an event that fails its
checks never does, whatever else the page holds, and an invalid page
changes nothing and ends the connection.

Each request of rule 4 starts strictly earlier than the page that caused
it, and one at the inception settles the question (rule 4 refuses a
second inception), so a history that parted at any depth is found within
p / 7 + 1 requests. Rule 5 asks at most once for a page: the answer at the
head starts at a held sequence number, where rules 3 and 4 decide.

The sender's log is complete at the side once the side holds as many
events as the page's count.

### 17.3 Asking for pages

Where a side asks for a page depends on the path:

- An initiator that fetches asks with a fetch request (section 18.4),
  `from` being where section 17.2 asks, or the head it holds.
- In a confirmed session a side asks with LogRequest (section 8.10).
- A responder taking the initiator's pages after message 4 does not ask:
  the initiator's pages are fixed by its own log (section 4.7). A page
  that would make it ask is not taken, and the next page is offered as
  any page. If the log is not complete after the last page, the
  responder ends the connection and keeps nothing but a conflict mark.
- A restoring initiator taking the pages of section 4.8 connects again
  for the rest while the count is above what it holds.

### 17.4 Limits of a page, a connection and a session

A side counts the events it takes in two budgets, one for the pages that
authenticate a peer and one for the pages of a confirmed session. They
are kept apart so that the pages of a handshake never use up what a
session needs: an initiator whose log has 64 events or more fills the
first budget in every handshake, and must still be able to announce a
rotation or a successor on the session that follows.

- A page carries at most 8 events (`MAX_PAGE_EVENTS`), 59578 bytes: the
  most one page makes a side verify is 8 composite signatures. The page
  of an EndpointUpdate carries at most 7 (`MAX_UPDATE_EVENTS`), so that
  with the credential it fits the largest message body (section 5.1).
- Before its session is confirmed, a side takes at most 64 events from
  one connection (`MAX_EVENTS_PER_CONNECTION`), repeated events included:
  fetch answers, the initiator's pages after message 4 and the pages of
  section 4.8. About 477 KB, and 57 new events when it starts from
  nothing with one event of overlap per request. Beyond it the side takes
  no more pages before the session is confirmed: a fetching initiator
  ends the stream, a responder reads at most 8 pages after message 4 (the
  most an initiator sends), and a restoring initiator connects again. The
  next connection starts a new count.
- On a confirmed session (`AuthenticatedContact`), a side takes at most
  64 events (`MAX_EVENTS_PER_SESSION`), repeated events included:
  EndpointUpdate pages and the LogPage answers to its LogRequest. The
  count starts at 0 when the session is confirmed, whatever the side took
  before on the connection. Beyond it a side sends no more LogRequest,
  and a side that receives an EndpointUpdate whose page would take its
  count above 64 does not take it and ends the session with Close; the
  next session starts a new count. An identity changes its log, its
  endpoint or its transport keys rarely, so a session that reaches the
  limit is either following a long log, which the next session goes on
  with, or a peer that sends pages to cost work, which the limit bounds.
- The work of one connection is therefore at most 128 composite
  verifications of events, 64 before admission and 64 after, and the
  verification of the credentials it carries.
- Progress of a fetch is kept: what an initiator verified stays with the
  contact its user is adding, durably (S31), and the next connection goes
  on from it. A responder keeps nothing of an initiator it has not
  authenticated (section 4.7). Nothing bounds the length of a log or the
  life of an identity.

## 18. Fetch

The initiator of a first contact holds a card, and not the log and
credential behind it. Before the handshake, on the same stream, it
fetches them from the responder. The same exchange serves a contact whose
handshake failed because the credential it holds is no longer the
responder's.

### 18.1 Fetch request

    nonce        [16]   random bytes
    from         u64    the sequence number the page asked for starts at
    tag          [32]   HMAC-SHA256(K_mac, nonce || from)

    K_mac = H("MONOLITH-V1-FETCH-MAC", identity, transport commitment)

56 bytes, with the identity and the transport commitment of the card the
initiator holds. Only a holder of the card, or of its identity and
transport commitment together, can make a request. The fingerprint alone
is not enough.

### 18.2 Answer

The responder computes the tag of the request under each credential it
accepts for fetching, the current one and the one whose transport keys it
retired last, and compares each in constant time. If one matches:

    K_seal = H("MONOLITH-V1-FETCH-SEAL", identity, transport commitment)
    salt   = 16 random bytes
    K      = H("MONOLITH-V1-FETCH-RESPONSE", K_seal, request, salt)

    answer = u32 length || salt || ChaCha20-Poly1305(K, nonce = 12 zero bytes,
                                                     ad = request,
                                                     page || credential)

with the identity and transport commitment of the credential that matched,
the page of its own log that starts at `from` (section 17.1), and its
current credential (after an abandonment, its last one, section 16.4).
`length` counts the bytes after it: 16 + the page + 5079 + 16, so it is
5121 + 7446 x n for a page of n events: from 12567 to 64689. Every answer
has its own key, so no key and nonce pair seals two plaintexts.

If no credential matches, the responder answers nothing and closes the
stream, as on a failed handshake: a request without the card is not told
apart from a broken one. What the responder answers depends only on the
request and on its own log and credentials.

A device that rotated after a restore, and still holds contacts that
section 19.3 calls pending, answers no request under the backup's
transport keys: such a request comes from a holder of a card of those
keys, which may be a pending contact, and the answer would show it the
new state. It reaches those contacts itself. Requests under the current
transport keys, which are new since the rotation, are answered as any.

### 18.3 Telling a request from a handshake

A stream starts with fetch requests or with handshake message 1, whose
length is fixed (3184 bytes). The responder reads 56 bytes and checks
them as a request. If the tag verifies under a credential, it answers and
reads 56 bytes again; otherwise the 56 bytes are the start of message 1
and it reads the 3128 bytes that follow. A false match has probability
2^-256 for a given credential. No type byte is sent. After
`MAX_FETCH_REQUESTS_PER_STREAM` (8) answers, the next 56 bytes are taken
as the start of message 1 without a check.

### 18.4 The initiator

The initiator asks from 0 at a first contact, and from the head it holds
otherwise. After each answer it checks `length` before it reads the rest
(it must be 5121 + 7446 x n with n from 1 to 8), opens the answer, and
takes the page (section 17.2). While the page's count is above what it
holds it asks again from its head (one event of overlap, so that the next
page is checked against what it holds), or from where section 17.2 asks.
When it holds the whole log, it checks the credential of the last answer
against the card (section 11.6), stores the log and the credential with
the contact durably (S31), and sends handshake message 1 on the same
stream. If the log's head commits to nothing, the identity is abandoned:
an initiator that holds the identity stores the events and marks the
record abandoned durably (section 16.3), and one at a first contact keeps
nothing; either ends the stream and tells the user that the identity was
ended by its owner.

A failure at any step ends the stream and stores nothing but kept
progress; the user is told that the card and the keys at its endpoint do
not match. At the limit of a connection (section 17.4) the initiator ends
the stream, keeps its progress, and goes on at the next connection.

### 18.5 Rate limits

A stream that fetches holds one of the `MAX_INBOUND_HANDSHAKES` slots from
its start, as every stream that is not yet authenticated does; the fetch
has no budget of its own (`RESOURCE_LIMITS.md` section 14.3). The
responder answers at most 8 requests on one stream: the limit of a
connection before admission, 64 events, in pages of 8. The amplification
is an answer of at most 64693 bytes, its length included, for a request of
56, inside Tor, towards card holders only. The fetch on a stream must end
within `FETCH_TIMEOUT` of the stream's start, and within one stage more
for each answer that asked for another (P13, `RESOURCE_LIMITS.md` section
4); `HANDSHAKE_TIMEOUT` then runs from the end of the last answer (section
4.5), so a stream holds its slot for at most the sum of the two before the
initiator is authenticated.

## 19. Recovery kit

The recovery kit holds the secret from which the rotation keys of a key
state are derived: the keys that sign the one event that leaves that state
(section 16.1), and nothing else. It is made with each key state, shown to
the user once as a QR code and as typed text, and kept offline. The device
holds the secret only from the making of a kit until the user confirms it,
and never in a backup (`IDENTITY_LIFECYCLE.md` section 5).

### 19.1 The rotation keys

The secret is 32 bytes from the operating system's random source. The
rotation keys are derived from it with HKDF-SHA256 (RFC 5869), the
label as salt and one 32-byte output per component:

    PRK     = HMAC-SHA256(key = "MONOLITH-V1-KIT-SEED", secret)
    seed_pq = HMAC-SHA256(PRK, "ML-DSA-65" || 0x01)
    seed_ed = HMAC-SHA256(PRK, "Ed25519" || 0x01)

`seed_pq` is the ML-DSA-65 seed xi and `seed_ed` the Ed25519 private key:
together the composite private key of section 10.5. RFC 10073 section
3.1.1 allows a seed expanded into the seeds of both components. The
commitment the state makes is to the composite public key of these keys
(section 16.1).

### 19.2 Forms of the kit

The QR form, 109 bytes:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version = 0x01 |
| 1 | 32 | identity |
| 33 | 8 | sequence number of the event that committed to the kit's keys |
| 41 | 32 | digest of that event |
| 73 | 32 | secret |
| 105 | 4 | check bytes: the first 4 bytes of `H("MONOLITH-V1-KIT-CHECK", identity, secret)` |

The typed form, 58 characters: the secret and the check bytes, 36 bytes,
in base32 (RFC 4648 alphabet, upper case, no padding). It names no event:
it is read for the head of the log the device holds, whose identity the
check bytes bind it to. On input, spaces and hyphens are removed, letters
are accepted in either case, and the unused trailing bits must be zero.

Decoding a QR form: the length is 109 bytes, the version is 0x01, and the
check bytes match. Decoding a typed form: 36 bytes after base32, and the
check bytes match for the identity of the log. A failure of the check
bytes is reported as a kit read or typed wrongly, or a kit of another
identity.

### 19.3 Use

A kit is used only to rotate or to abandon (section 16.4), and only if
the commitment to its rotation keys is the commitment of the head of the
log the device holds; a QR form must also name the head's sequence number
and digest. The event reveals the kit's rotation keys, which sign nothing
more: they never become authority keys and never sign a credential. The
sheet must still be destroyed, since whoever copies it can sign a second
event at the state it made (section 16.5); it is no longer a kit.

Recovery from a backup. A device restored from a backup does not know
whether the identity rotated after the backup. It obtains the events it
misses from its contacts as section 4.8 says: it dials them with the
backup's credential, and a contact that holds the identity sends the
events that follow the backup's log. What it learns this way is the
furthest head that the contacts it reached hold. That is a lower bound
of the identity's head, not a proof of it: a contact can be behind, a
rotation can have reached only contacts the device did not reach, and
this protocol has no witness, no gossip and no service that could show a
device that it holds the last event of its own log.

A contact shows the device a head in two ways, and in no other. A
contact of the backup (an identity the backup held as a contact) that
admits a session the device opened with the backup's credential shows
that its head is the key state of that credential (section 11.6). Any
contact that sends the pages of section 4.8 shows their count, with the
events, which prove themselves. A session the contact opened shows
nothing of what it holds (section 4.7), and a contact added after the
restore that admits the backup's credential shows only what the device
gave it.

The device rotates only when all of the following hold. They are
necessary; together they are still not sufficient, for the reason above.
None of them needs a contact reached: a device whose backup holds the
identity's head, with the kit of that head, can rotate offline.

1. Its log verifies from the inception (section 16.2), is the log of the
   backup's identity, and extends the backup's log.
2. Its head is the furthest any contact showed so far, or the backup's
   head if none showed one. The user is shown how many contacts showed
   a head and the head each gave, or that none did and the device
   rotates on what the backup and the user hold.
3. No contact showed a second history of the identity (section 17.2).
   If one did, it rotates nothing and the user is shown both events.
4. The commitment of its head is the commitment to the kit's rotation
   keys, and a QR form names that head's sequence number and digest. A
   kit whose keys have the commitment of an event below the head is a
   used kit and is refused. A kit that matches no event it holds was
   made for a head it has not learned: it keeps asking, and rotates
   nothing.
5. The user confirms that the kit is the last one made for the identity.
   The device cannot tell a used kit for a head that no contact holds
   from the current kit; only the user knows which sheet is the last.

With the rotation the device begins a change of transport keys
(section 11.4): it signs the credential of the new key state with the
old transport keys, for the sessions it opens to contacts that hold
them, and a successor with new transport keys, with which it answers
from then on; the switch does not wait.

Every contact the identity holds when it rotates is pending until it
is shown the rotation. To a pending contact the device gives the
backup's credential and its log up to that credential's key state, and
nothing newer, by any path: it dials it with that credential, sends it
no EndpointUpdate of anything newer, answers no fetch under the
backup's transport keys (section 18.2), and sends it no abandonment
(section 16.4). The device shows a pending contact the rotation only
at a check of it:

- on a session the device opened with the backup's credential, which
  the contact admitted: its head is the backup's key state, at or below
  the head the device rotated from;
- or, if the contact sent pages that agree with the device's log (they
  stop at or before the head it rotated from, or hold its rotation,
  which the contact was then shown before), on the session the device
  opens to it right after them, with the old transport keys and the
  credential of the new key state.

In the first case the device sends on that session the events after the
contact's head and the credential of the new key state. The contact that
takes them withdraws that session, which it admitted under the key state
they supersede (section 11.4, "Following a rotation of the identity"), so
the device sends the successor on the session it opens to the contact
right after, with the old transport keys and the credential of the new
key state. In the second case the session opened right after the pages is
the only one needed: the device opens it with the credential of the new
key state, sends there its log (section 4.7), which holds the events
after the contact's head, and sends the successor on that same session.
In both cases the successor is sent as on any session after a rotation
(section 11.4, step 5); then the contact is no longer pending.
It never shows the rotation on a session the contact opened, or on the
strength of an earlier check, and it shows it to no pending contact
before it dialed every pending contact once since the rotation, so that
a contact that holds a later event can show it first: as before, it
asks every contact it can reach, not only the first that answers.

If a pending contact sends events after the head the device rotated
from, the identity has two events at the next sequence number: the kit
was used, or someone else rotated first. The device takes the pages
against its log up to the head it rotated from (section 17.2). If it has
shown nothing signed since the restore to any peer, it drops all of it:
the events, the authority keys, the kits and the transport keys it made;
it takes the pages and is restoring again from the longer log, which only
the kit of its new head can rotate. The user is told which sheets
made since the restore no longer work, and which backups the device
saved since then hold the dropped state. If it has shown something, the identity is in
conflict with itself (section 16.3): it goes on with the contacts that
hold its rotation, shows nothing more to any pending contact, rotates no
more, and the user is shown both events.

The device shows its rotation to a peer when it sends an event signed
since the restore, or a credential under a key state made since, in a
handshake, an EndpointUpdate or a fetch answer, and when the user
exports a card of such a state. It records durably that it did so
before the first such bytes leave it. Answering a handshake under the
new transport keys shows nothing the initiator does not hold. Contacts
added after the rotation are not pending: they get the new state as
any contact does. A pending contact stays pending until it is shown
the rotation, and nothing else waits for it. It is no longer pending
once the user deletes or blocks it, and once it authenticates a
session with the new transport keys, which needs a card of the new
state that the user gave it. A contact the user deleted or blocked
while it was pending, and adds again while another contact is still
pending, is pending again; for that purpose alone the device keeps a
salted digest of its identity, and nothing else of it, until no
contact is pending, the user ends the wait or the rotation is dropped.
One added again after that is a contact added after the rotation. A
user who drops
the old transport keys (section 11.4) ends the wait: the contacts
still pending are no longer pending, and are reached without a check,
as section 11.4 says of contacts that did not promote, through the new
transport keys, which their users confirm (rule 5), or by a fetch with
their card (section 18.2). A backup saved while contacts are pending
holds them, and a device restored from it counts the rotation as
shown: it cannot know what was shown after the backup was saved.

If an event exists after the head the device rotated from, and no
pending contact showed it before the rotation was shown, the rotation
is a second event at a sequence number that some contacts hold. A
contact the identity held when it rotated is shown neither the rotation
nor anything after it once the device learned of the later event; a
contact that sees both, through another device or because it was added
after the rotation while it held the later event, marks the identity in
conflict (section 16.3) and keeps it so until its user decides. The
user is told; the identity is lost at the contacts that hold the later
event. A device with no backup holds no key that a contact accepts and
cannot learn the head; it cannot recover the identity
(`IDENTITY_LIFECYCLE.md` section 6.2).

## 20. Test vectors

The vectors of this version are two files. An implementation must
reproduce or verify every value in them; a disagreement is a bug of the
implementation, of the vectors or of this text, to be resolved before
anything is released.

| File | Written by | SHA-256 |
| --- | --- | --- |
| `docs/vectors/protocol-v1.txt` | `research/pq-lab/src/bin/vectors.rs` | `6fc7a3edae071380b6e4e641665fd5576ed58c45e9122aa1317f8fc42d4ae0f1` |
| `docs/vectors/handshake-v1.txt` | `clatter` 2.3.0, through `research/pq-lab/xcheck` in its `v1` mode | `9f010dc0b7d99c7f89b3d6fa67880b23fa3cdc925b287497387e1b49a316c15e` |

`protocol-v1.txt` holds two parties, a responder and an initiator, and a
fetch between them:

- the responder: the authority keys of its inception and of its
  rotation, and the secrets of two recovery kits; its inception, the
  rotation that reveals the rotation keys of the first kit and is signed
  by them, and an abandonment that reveals and is signed by those of the
  second (not part of its log); its credential under the rotation,
  signed by the rotation's authority keys, with epoch 1, the first under
  that key state; its card without and with
  a capability, binary and text; both kits, QR and typed; the pages of its
  log from 0 and from 1;
- the initiator: its inception, its credential under it with epoch 1, its
  card, its page from 0, and the payload of its message 3;
- the fetch: the initiator's request from 0 with the responder's card, and
  the responder's answer as it is on the wire, its length included.

`handshake-v1.txt` holds the handshake of section 4 between the two
parties, run by `clatter`, an implementation independent of the lab: the
prologue, messages 1 to 4, the handshake hash, the initiator's first
frame (its page, a LogPage) and the responder's (a ContactAccept).

Every input is the stream of a label: SHA-256 of the label and a 64-bit
big-endian counter, block after block, as many bytes as the input needs.
The labels are in the files and in `tests/protocol_vectors.rs` of the
lab. The transport keys are generated by `clatter` and by the lab from
the same streams, so the credentials state the keys of the handshake.
ML-DSA-65 signs the vectors with `rnd` all zero, the deterministic variant
of FIPS 204, so that every signature reproduces; the protocol signs
hedged (section 10.4), and verification does not depend on `rnd`.
Ed25519 is deterministic.

Values to check first:

    responder identity    0a015026ee8d75fe4e9d01b2ecf70a35
                          633f56a2e1316a6420226a040ad4d943
    responder rotation    311afcf3b783328b705233fcd2fb7433
                          54b251995ff5c045d1b224ea065ef59e
    responder transport commitment
                          bc4b3288e44c2368ccc7ee361c99326f
                          4f8d955c23015465c3493a4b302934f9
    initiator identity    d8e8f127ba347858e6448bb202ffb5b2
                          400d964ee3af4c056d857024c4d94cd6
    prologue              4d4f4e4f4c4954482d56312d53455353
                          494f4e010a015026ee8d75fe4e9d01b2
                          ecf70a35633f56a2e1316a6420226a04
                          0ad4d943
    handshake hash        fd6f6c7d6090189ba8efaa30eddd9189
                          518d699d67bbb57966f51b4fc921957a

The responder's card in text form:

    MONOLITH1:AEAQUAKQE3XI25P6J2OQDMXM64FDKYZ7K2ROCMLKMQQCE2QEBLKNSQZ
    RDL6PHN4DGKFXAURT7TJPW5BTKSZFDGK76XAELUNSETVAMXXVT26EWMUI4RGCG2GM
    Y7XDMHEZGJXU7DMVLQRQCVDFYNETUSZQFE2PSAAAAAAAAAAAAEBSBEU5NVXC5UM6K
    5RXEQ5NLQW53OZM64F7PQOYBOIVFADWS5UWWKG3AAPJOEUM

The lab checks both files in `tests/protocol_vectors.rs`: every
structure decodes, encodes back to the same bytes and verifies; every
derived value is derived again from its inputs; the handshake of
`clatter` gives the same bytes with the lab engine; and this section
names both files by their SHA-256. The RFC 10073 vector of the composite
pair, and the Wycheproof and CCTV vectors of ML-DSA-65 and ML-KEM-1024,
are checked in `tests/composite.rs` and `tests/vectors.rs`.

The vectors of the classical baseline are in its specification at commit
c9071fc; none of them is a vector of this version.

## 21. Open questions

P1. Padding block size. 1024 bytes is a judgment call between overhead and
    how much length information leaks. Needs review together with the
    traffic-analysis limits in the threat model.

P2. Whether a session should also be bound to the onion service key the
    connection was made to, by adding that key to the prologue. It would
    tie the session to the endpoint as well as the identity. It
    complicates endpoint migration, when a responder serves two endpoints
    for a while and has to know which one a stream arrived at. Currently
    not bound. A party that only forwards bytes between an initiator and
    the real responder is therefore not detected; it sees ciphertext
    only, and any change it makes ends the session.

P3. Closed. Epoch after restoring an old backup. Credentials are ordered
    by the sequence number of their key state, then by epoch, within the
    verified history the receiver holds, and epochs start at 1 under each
    key state (section 11.4). A restored device signs no credential under
    the key state of its backup; it rotates with the kit and starts at
    epoch 1 under the new state, which is newer than any credential of
    the earlier states, a credential with the largest epoch planted by a
    thief of their keys included. Section 11.4 gives what happens to the
    active, authorized, pending and retired credentials on a rotation.
    The proposal to advance the epoch by 2^32 is withdrawn. Decided
    2026-12-07 with the review of Stage 1.

P4. Whether a declined requester should, after all, receive a distinct
    signal. Currently it cannot tell a decline from a pending request, which
    means its client retries indefinitely at the capped interval.

P5. Whether to drop `Profile.profile_text` from this version.

P6. Receiver behavior when ChatMessage ordering matters across reconnects.
    The sender keeps one message in flight per contact and resends from
    the head of its queue (ADR 0007), so the receiver stores the sender's
    order. Nothing else is ordered: messages of the two directions are
    stored in the order each side took them.

P7. Closed. Display names had to be in Normalization Form C, which is
    decided with the tables of the Unicode version an implementation was
    built with, so two builds could disagree about a name and end a session
    over it. Normalization is no longer part of protocol validity: section
    9 uses only byte lengths, scalar counts and code point lists written
    out in this document. A front end may normalize for presentation.

P8. A period in which an identity answers handshakes for both its previous
    and its new transport keys. Revisited with the credential review of
    2026-10-02: a safe change of transport keys does need a bounded
    overlap, and section 11.4 has one. The identity holds both pairs,
    keeps answering with the old one until its contacts promoted the new
    one, and opens sessions with the new one. What is still not in this
    version is a responder that tries message 1 against two pairs, which
    would remove the window in which a contact on the other side of the
    switch cannot dial. With ML-KEM that costs a second decapsulation for
    every message 1.

P9. Whether the card in a ContactRequest is still needed, now that the
    initiator presents its card in the handshake. It is kept so that a
    request is complete in itself when it is queued, and required to be
    consistent with the handshake (section 8.3).

P10. Closed. Which capability a request carries when the user holds
    several cards of one identity. A card imported by hand that differs
    from the held card only in its capability replaces it, for a peer that
    is not an accepted contact (section 12.2). Decided 2026-10-02; the
    contact store implements it since Phase 4.

P11. Closed. Requests in the queue when the capability that admitted them
    is revoked. They stay; revocation decides about new requests only. A
    separate local action may revoke a capability and discard the requests
    it admitted (section 12.3). Decided 2026-10-02.

P12. Closed. Recovery without any backup. A device that holds the
    recovery kit and no backup holds no key that a contact accepts, so it
    cannot learn the head of its own log, and the typed kit names no
    event. Section 19.3 therefore makes such an identity unrecoverable:
    the user needs a backup of any age, which the pages of section 4.8
    bring up to date. The alternative was a credential signed with the
    kit's keys under the event the kit names, which a contact would
    accept as the proof of a kit for a state it holds. Decided by the
    owner on 2026-12-07: Monolith Protocol v1 does not support recovery
    without any backup, and message 3 is not changed to introduce it.

P13. `HANDSHAKE_TIMEOUT` for a log of many pages. The value of 30 s was
    set for the classical handshake. With events of 7446 bytes, a
    connection with the initiator's log of 8 events is about 75 KB, which
    takes about 7.5 s at the throughput floor of `RESOURCE_LIMITS.md`;
    one of 64 events is about 498 KB, which takes about 50 s there, and
    the longest log that fits 30 s at the floor has 37 events, so an
    identity with more events on a slow circuit fails at every attempt.
    A full fetch, 8 answers of up to 64693 bytes, takes about 52 s at the
    floor against a `FETCH_TIMEOUT` of 30 s. The choices: keep 30
    s, let the deadline grow with the number of pages the first page
    announces, or restart it per page; a longer deadline lets a flood
    hold the handshake slots longer, and `SESSION_CLOSE_GRACE` counts on a
    handshake of at most 30 s (`RESOURCE_LIMITS.md` section 14.2). Set at
    Stage 3 and measured across the private Tor network at Stage 5. The
    owner assigned it to Stage 3 on 2026-12-07 and prefers a deadline
    that grows with the volume of the log, under an absolute limit.
    Decided by the owner on 2026-12-17: a deadline by stages from the
    start of each phase, on a monotonic clock and never restarted. Each
    page that is complete, valid and the one due, and that another
    follows, gives the next one 6 s more, up to 72 s for the handshake;
    each fetch answer that asks for another gives the next one 7 s more,
    up to 79 s. Bytes of a page or of an answer move nothing. The values
    are local (`RESOURCE_LIMITS.md` sections 4 and 14.2) and are measured
    across the private Tor network at Stage 5.

P14. Storage of logs. Every contact holds the events of its identity
    (section 16.3), 7478 bytes each with its digest, and a queued request
    holds the requester's log, up to 64 events. Nothing bounds the events
    of an identity (PQ-13), and an identity can make events offline at
    the cost of one signature each. Where logs are kept, whether a
    queued request keeps the whole log, and the limits of the vault
    (`MAX_VAULT_FILE_LEN`, which 1000 contacts of one event already
    bring to about 14.6 MB of 16 MiB, 87 %; 1145 such contacts fit, and
    758 with two events each) are decided with the storage of
    Stage 3 (`RESOURCE_LIMITS.md` sections 14.3 and 14.4). The owner
    assigned it to Stage 3 on 2026-12-07 and is weighing a dedicated
    encrypted store with explicit quotas. Decided by the owner on
    2026-12-17: the logs are kept in the vault, which grows to 32 MiB; a
    contact keeps at most 256 events, a local quota of storage and not a
    limit of this protocol; 4 MiB of the vault are kept for the user's own
    changes; and the queued requests of one identity hold at most 4 MiB of
    logs. A verified log that does not fit is not kept: the contact keeps
    what it holds and opens no session until the log can be kept
    (`RESOURCE_LIMITS.md` section 14.4).

P15. Closed. A second event at a published state (section 16.5). In the
    first text of this version a rotation was signed only by the keys it
    introduced, which the kit derived and which then signed credentials,
    so the holder of a state's authority keys could sign a second event
    at that state. The options were (a) to keep it, (b) to sign each
    rotation also with the authority keys of the state before, and (c) to
    keep authority keys and rotation keys apart for good. Decided by the
    owner on 2026-12-07: (c), as sections 16.1, 16.2 and 16.4 specify,
    with the inception signed by its authority keys as the one
    exception, the checks of the keys kept apart, no proof of possession
    of new authority keys, `MAX_PAGE_EVENTS` 8 and `MAX_UPDATE_EVENTS` 7
    (ADR 0019). The owner accepted the counterexamples that remain, R1 to
    R6 of ADR 0019: a copy of a used kit sheet still makes a second
    history at the state it made; a copy of the current kit, or a device
    taken before its kit is confirmed, takes the identity over; stolen
    authority keys sign credentials under their state until the owner
    rotates; with both signature families broken, second histories and
    credentials at published states, but no extension past the head;
    and first seen stays local.
