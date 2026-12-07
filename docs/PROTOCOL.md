# Monolith protocol, version 1

Note (2026-12-05, ADR 0016): this document describes the classical
baseline, the unreleased design that the product crates implement today.
Monolith Protocol v1, the protocol of the first public release, is the
hybrid protocol of `docs/hybrid/`, which replaces it; where this document
says "version 1" it means the classical baseline. It stays as the
specification of the code until the hybrid protocol lands.

Status: the protocol core (framing, messages, text rules, session states,
contact confirmation, duplicate resolution) is implemented in
`monolith-protocol`. The session layer is decided in ADR 0002: Noise XK
with a transport key that the identity certifies in the contact card.
Sections 3, 4, 5, 6.1 to 6.3 and 7.1 specify it, section 11 gives the
contact card with the transport key, and `monolith-session` implements it.
The credential rules of section 11.4 are implemented in the `credential`
and `contact` modules of `monolith-protocol`, and the contact store of
`monolith-core` keeps them (Phase 4).

This document defines the intended behavior and was written before the
code. A disagreement between it and the implementation is a bug to be
resolved, not a choice: neither a stale passage here nor an accident of
the code silently overrides the other. `STATUS.md`, while it exists,
says what is implemented.

The padding block size in section 5 is a parameter whose production value
is not decided. Open questions are listed in section 17.

Related documents: `CRYPTOGRAPHY.md` (primitives, handshake analysis),
`RESOURCE_LIMITS.md` (every numeric limit), `SECURITY_INVARIANTS.md`.

## 1. Overview

Two peers talk over one Tor stream. The initiator opens the stream to the
responder's Onion Service; nothing in the protocol depends on Tor beyond a
reliable ordered byte stream.

A connection goes through these steps:

1. A Noise XK handshake of three fixed-size messages creates an encrypted
   channel and authenticates the transport key of each side. The
   responder is authenticated first (section 4).
2. The contact cards bind the transport keys to Monolith identities
   (sections 4.4, 6 and 11).
3. Messages are exchanged as encrypted, padded frames (section 5), subject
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
  or accepted it. No message carries a third party's identity or address.
- Every record has a fixed size or a length prefix with a stated maximum.
  Lengths are checked before anything is read or allocated.
- Every structure has exactly one valid encoding.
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

A message body is the concatenation of its fields in the order given. There
are no optional fields except where a presence byte is specified; a presence
byte is 0x00 or 0x01 and any other value is a violation. A body that is
longer or shorter than its fields require is a violation.

## 3. Protocol version

There is no preamble and no version field on the wire. The first bytes on
the stream are handshake message 1.

The version is part of the handshake prologue (section 4.1), as the label
`MONOLITH-SESSION-V1`. Both sides hash it into the handshake. A peer that
uses another label fails the first message, in the same way as a peer that
uses another key.

- Nothing is negotiated, so nothing can be downgraded.
- A version mismatch cannot be told from any other handshake failure. An
  initiator never retries with another version on its own.
- A later version of the protocol, or an optional extension of this one,
  gets a new label. There are no feature bits.

## 4. Handshake

The handshake is the Noise protocol `Noise_XK_25519_ChaChaPoly_SHA256`, as
defined by the Noise Protocol Framework, revision 34. The initiator is the
Noise initiator and the responder the Noise responder. Nothing in this
section redefines Noise; it fixes the parameters and says what Monolith
checks.

    XK:
      <- s
      ...
      -> e, es
      <- e, ee
      -> s, se

### 4.1 Parameters

Protocol name, 32 ASCII bytes:

    Noise_XK_25519_ChaChaPoly_SHA256

It is exactly as long as a SHA-256 output, so the initial handshake hash
is the name itself.

- DH: X25519 (RFC 7748). Cipher: ChaCha20-Poly1305 (RFC 8439), with the
  96-bit nonce formed as 32 zero bits followed by the 64-bit counter in
  little-endian order. Hash: SHA-256, with HMAC-SHA256 in the Noise HKDF.
- Static keys: the transport key of each side (section 10.2). The
  transport key of a responder is the one stated in its contact card
  (section 11). It is a long-term key.
- Ephemeral keys: generated for each handshake and discarded with it.
- Pre-message: the responder's transport public key, which the initiator
  takes from the contact card it holds for the identity it dials.
- Prologue, 51 bytes:

      "MONOLITH-SESSION-V1"            19 bytes
      responder identity public key    32 bytes

  The initiator uses the identity key of the contact it dials. The
  responder uses its own. Section 4.6 says why the identity key is there.
- Payloads: empty in messages 1 and 2. The payload of message 3 is the
  initiator's contact card (section 4.4).
- No pre-shared key.

### 4.2 Messages

Every message has a fixed size. Each is read as exactly that many bytes.
There is no length prefix and no variable part.

| Message | Direction | Size | Content |
| --- | --- | --- | --- |
| 1 | initiator -> responder | 48 | ephemeral public key (32), tag of the empty payload (16) |
| 2 | responder -> initiator | 48 | ephemeral public key (32), tag of the empty payload (16) |
| 3 | initiator -> responder | 235 | encrypted transport public key (32 + 16), encrypted contact card (171 + 16) |

The ephemeral public key in messages 1 and 2 is sent in clear and must be
a valid X25519 key (section 10.2). The card in message 3 is the binary
form of section 11.1 without invitation capability, which is 171 bytes in
version 1.

Processing, in the terms of the Noise specification, section 5:

    h = protocol name;  ck = h
    MixHash(prologue)
    MixHash(responder transport public key)

    message 1:  e                MixHash(e)
                es               MixKey(DH(initiator e, responder s))
                payload          EncryptAndHash(empty)

    message 2:  e                MixHash(e)
                ee               MixKey(DH(responder e, initiator e))
                payload          EncryptAndHash(empty)

    message 3:  s                EncryptAndHash(initiator transport public key)
                se               MixKey(DH(initiator s, responder e))
                payload          EncryptAndHash(card)

    Split():    first key        frames from initiator to responder
                second key       frames from responder to initiator

An X25519 result of all zeros ends the handshake.

### 4.3 Order

    Initiator                                   Responder

      message 1                         ---->
                                                checks message 1
                                        <----   message 2
      checks message 2: the responder
        holds the transport key of the
        identity that was dialed
      message 3                         ---->
                                                checks message 3 and the
                                                  card in it
      frames                            <--->   frames

The responder proves that it holds its transport key in message 2. The
initiator sends its transport key and its contact card only after that,
in message 3, encrypted so that only that responder can read them.

After message 3 both sides hold two cipher states, one per direction, and
the handshake hash `h`.

### 4.4 Checks

The initiator:

1. Before it sends anything: the card it dials is one it holds of a
   contact, chosen by the rules of section 11.4, and its identity is not
   the initiator's own.
2. Message 2 is 48 bytes, its ephemeral key is valid (section 10.2), and
   Noise accepts it. A message 2 that Noise accepts shows that the sender
   holds the transport key of the dialed card and used its identity key
   in its prologue.
3. Before message 3, which carries its identity and card: the responder
   is admitted against the record of the identity as it is then (section
   6.2). Message 3 is written only if the peer may learn the initiator's
   identity: the key it proved stands, at that moment, for an identity
   the initiator holds as a requested or accepted contact (section 6.2,
   last table). Otherwise message 3 is not sent, no session is made, and
   the initiator closes, as for a failed check 2. While message 3 is being
   written, a withdrawal of the session (section 11.4) ends the write and
   closes the stream. Bytes the stream accepted before that cannot be
   called back; what is prevented is everything after them. The first 48
   bytes of message 3 carry the initiator's transport key, encrypted to
   the responder, and that key alone tells a responder who knows the
   initiator's card who is dialing. In practice a local stream takes the
   235 bytes of message 3 in one write. Locally the reason a peer was
   refused is kept: a conflict is reported to the user as such, as in
   section 6.2. The peer sees only the stream close, as after a failed
   check 2.

If check 2 fails the initiator closes. It has sent 48 bytes that carry no
identity. The failure is reported to the user as an identity mismatch: the
service at the contact's address did not prove the contact's identity. An
initiator cannot tell an impostor from a contact whose transport key has
changed (section 11.4) or from a service that is not Monolith at all, and
the interface says so. This is never resolved automatically, and there is
no option to continue. During a rotation of the peer's key the dial of an
authorized successor that fails is followed by a dial of the active card
and is not reported (section 11.4); that is a new dial, not a way to go
on with this one.

The responder:

1. Message 1 is 48 bytes, its ephemeral key is valid, and Noise accepts
   it. A message 1 that Noise accepts shows that the sender knows the
   responder's transport public key and identity public key. Both are
   public data; see section 4.6.
2. Message 3 is 235 bytes and Noise accepts it. Noise then knows the
   initiator's transport public key and has verified that the initiator
   holds the matching private key.
3. The payload is a valid contact card (section 11.2) that carries no
   invitation capability.
4. The transport key in the card is byte for byte the transport key Noise
   authenticated in step 2.
5. The identity key in the card is not the responder's own.

When these hold, the initiator's identity is the identity key of the
card. The responder checks nothing else here. In particular it does not
look at its contacts, its block list or any other record of the identity,
so the handshake behaves the same for every initiator with a valid card.

What the responder holds about the identity is looked at afterwards, to
decide the standing of the peer for this session (section 6.2). That
includes the epoch of the card that was presented.

### 4.5 Bounds and failures

- A side reads exactly the bytes of the message it expects: 48 for
  message 1, 48 for message 2, 235 for message 3. It reads nothing more
  before the handshake is complete.
- The handshake must complete within `HANDSHAKE_TIMEOUT`.
- Any failure ends the handshake by closing the stream. Nothing is sent:
  Noise has no error messages and Monolith adds none. Every failure looks
  the same to the peer, whichever check failed.
- The cost a caller can impose: with a first message that Noise rejects,
  one X25519 operation. With a valid first message, two X25519 operations
  and one key generation, and one pending handshake until message 3
  arrives or the timeout expires. With a valid third message, one more
  X25519 operation and the validation of one contact card.

### 4.6 What the keys in the handshake stand for

Noise authenticates transport keys. Two things bind them to identities.

The contact card. An identity states its transport key in its card and
signs the card. The initiator holds the responder's card before it dials.
The responder receives the initiator's card in message 3 and checks that
its transport key is the one Noise authenticated.

The prologue. A card says that an identity vouches for a transport key. It
does not say that the holder of the transport key agrees to be that
identity. Without something more, an identity could sign a card that names
another party's endpoint and transport key. A peer that imported that card
would reach the other party, complete the handshake, and attribute the
session to the wrong identity. The responder therefore puts its own
identity key into the prologue, and the initiator the identity key of the
card it dialed. If they differ, message 1 fails. For the initiator's side
the same binding comes from message 3: the card is inside the handshake,
so it is the holder of the transport key who presents it.

Knowing a responder's transport key and identity key is not possession of
a secret. Both are in every contact card. A caller without them gets no
reply at all, which keeps a party that has only the onion address from
learning anything, and that is all it does. It is not access control.

## 5. Frames

After the handshake every transmission is a frame:

    u16 length || ciphertext[length]

`length` must satisfy

    1040 <= length <= 64528  and  (length - 16) mod 1024 == 0

and, while the session is in `AuthenticatedUnknown`, `length` must be
exactly 1040. No frame is accepted before that state. A length that fails
these checks is a violation and is detected before the ciphertext is read.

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
  violation. There are no ignorable message types in version 1; a type that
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
  size of the largest message that is legal then. That message is a
  ContactRequest of 832 bytes, 836 with its header. For P = 1024 this is
  one block, which is where "exactly 1040" comes from.

A pair of values is usable only if P is larger than the 4-byte message
header, P + T is at most 65535, and the largest plaintext can hold every
message other than a FileChunk at its largest size. The largest of those is
a ChatMessage of 16402 bytes. An implementation refuses any other pair.

A FileChunk is cut to the frame: a full chunk carries as much data as the
largest body holds after the 16-byte transfer identifier and the 2-byte
length, and never more than 64490 bytes.

The limits 1040, 64528, 64512, 64508 and 64490 elsewhere in this document
are these rules evaluated for P = 1024 and T = 16. An implementation takes
P and T as parameters, so that changing either is a change of two numbers
and not of the frame decoder.

Padding hides the exact length of short messages from anyone who can see
ciphertext lengths on the path between the application and Tor. It is not a
defense against traffic analysis; see `THREAT_MODEL.md`.

## 6. Identity authentication

### 6.1 Authentication by the handshake

The identity of each side is established by the handshake of section 4
and the contact cards. There is no separate identity proof and no message
for one. Message code 0x0001, which earlier drafts gave to such a message,
is not assigned. No signature is made or verified during a session other
than the signature of a contact card.

- For the initiator, the peer's identity is the identity of the card it
  dialed. Message 2 proved it.
- For the responder, the peer's identity is the identity key of the card
  in message 3, after the checks of section 4.4.

### 6.2 Result and standing

When the handshake and the checks of section 4.4 have succeeded, both
sides are in `AuthenticatedUnknown`: the peer's identity is proven, and
whether the two are contacts has not yet been confirmed on this session.
Section 6.4 says how a session leaves that state.

An initiator has no confirmation that the responder accepted message 3
until the first frame from the responder decrypts. A responder can
produce such a frame only if it processed message 3.

Authentication says who the peer is. It does not say what the peer may
do. A peer with a valid card that the local side has never seen, has
declined, has blocked or has deleted is authenticated exactly like a
contact, and is then handled by sections 6.4 and 12.

Each side decides the standing of the peer from its own record of the
identity and from the card that stands for the peer on this session. For
a responder that is the card presented in message 3. For an initiator it
is the card it dialed. In both cases the handshake proved that the peer
holds the transport key of that card.

For an identity held as a contact, the record includes its credentials
(section 11.4): the active card, whose transport key stands for the
contact, an authorized successor, a pending successor, and the retired
key. The card of the session is compared with them.

| Record of the identity | Card of this session | Standing for this session |
| --- | --- | --- |
| none, declined or blocked | any valid card | not a contact (section 12) |
| requested or accepted | the active key, the active card | as the record says |
| requested or accepted | the active key, a lower epoch | as the record says; the card is not taken (section 11.4) |
| requested or accepted | the active key, a greater epoch | as the record says; the card becomes the active card at once (section 11.4) |
| requested or accepted | the key of the authorized successor, not older than the announced card | as the record says; the successor is promoted and the previous key retired (section 11.4) |
| requested or accepted | another key, an epoch greater than those of the active card and of the authorized successor | not a contact; the card is held as the pending successor and shown to the user (section 11.4) |
| requested or accepted | the epoch of the active card or of the authorized successor, with another transport key or endpoint set | not a contact; reported to the user as a conflict |
| requested or accepted | another key with a lower epoch than the active card or than the authorized successor, the retired key, or a card of the authorized key older than the announced one | not a contact |

The last two rows are the stale-card rule. A card that is older than what
the local side holds, or that contradicts it, does not open a contact
session, even though its signature is valid and the peer holds its
transport key. The peer is treated like any identity that is not a contact
and sees the same generic behavior (section 12.1); it is not told why.
This keeps a transport key that an identity has retired from being used
against the contacts that promoted its successor.

The row before them is the continuity rule. A valid signature of the
identity shows that the identity issued the card. It does not by itself
make a new transport key the one that stands for the contact: that takes
an announcement through the active key or the user's confirmation. A
peer with a new key and no such announcement sees what a stranger sees,
and the active key keeps working.

The standing of a contact follows from the transport key the peer proved
and the credentials as they are now, not from the card object alone: the
holder of the active key is the contact even with an older card, and a
card of another key is not, whatever its signature.

The record is read when the peer is authenticated, not when a dial
begins, and the standing is decided and what the card changes is recorded
in one step on the local contact state, with nothing in between that
waits. For an initiator that is after message 2. If the record changed
while the dial was in progress so that the proven key no longer stands
for a contact, the initiator does not send message 3 and no session
exists (section 4.4, check 3).

A session already open loses its standing when the transport key it was
authenticated with is retired, or when the record of its identity is
deleted or blocked: it is withdrawn, ends with Close, and delivers nothing
more (section 11.4).

What each standing means, as a responder, which learns the initiator's
identity from message 3, and as an initiator, which decides whether to
send its own in message 3:

| Standing for this session | Initiator sends message 3 | Session made | Contact session | Application data | Slot for strangers | Ends |
| --- | --- | --- | --- | --- | --- | --- |
| accepted or requested: the active key, with a card that contradicts no card held | yes | yes | after confirmation (section 6.4) | after confirmation | no | at `UNKNOWN_SESSION_TIMEOUT` if not confirmed |
| accepted or requested: a proven authorized successor, promoted | yes | yes | after confirmation | after confirmation | no | as above |
| a pending successor | no | as responder only | no | no | yes | Close after the first message, or at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` |
| the retired key | no | as responder only | no | no | yes | as above |
| a card of another key older than the active card or than the authorized successor | no | as responder only | no | no | yes | as above |
| a card that states something else at the epoch of the active card or of the authorized successor | no | as responder only | no | no | yes | as above |
| no record | no | as responder only | no | no | yes | as above; a request is considered |
| declined | no | as responder only | no | no | yes | as above |
| blocked | no | as responder only | no | no | yes | as above |

A responder makes a session for every peer that completes the handshake,
so that what it sends cannot be told apart by standing (section 12.1);
every row but the first two is the same session of a stranger. An
initiator sends message 3, and with it its identity, only for the first
two rows, so an outbound session is always one with a contact and never
takes a slot for strangers. A peer whose key is pending or retired, or
whose record was deleted, declined or blocked while the dial was in
progress, learns nothing of the initiator from that dial: a change before
the admission gives no message 3, and one after it withdraws the session,
which stops the write of message 3 (section 4.4, check 3).

Budgets are applied at this point according to the standing for this
session, not according to the record alone. A session whose standing is
requested or accepted counts against `MAX_CONTACT_SESSIONS`. Every other
session, that of a contact with a stale card or a pending key included,
counts against
`MAX_UNKNOWN_SESSIONS` and `UNKNOWN_SESSION_RATE`; if the rate is
exhausted, the local side closes. (Monolith does not enforce that rate:
`RESOURCE_LIMITS.md` section 6.) Holders of a contact card who are not
contacts therefore cannot use up the room that contacts need, and the
holder of a retired key cannot use up the room or the rate of the identity
it belongs to. They can use up the room for other strangers; see
`RESOURCE_LIMITS.md` section 12.

No other check is applied here. In particular a blocked identity is not
turned away at this point; it is handled like any other identity that is
not a contact (section 12), so that being blocked cannot be told from being
unknown.

### 6.3 Extensions

Version 1 has no optional extensions and no negotiation. An extension that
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
| none, declined, blocked, or a contact whose card is stale or whose key is pending for this session | nothing |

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
  contact whose card is stale or whose key is pending for this session:
  section 12.

Before any of this, a ContactRequest is checked against the proven identity
(section 8.3). That check does not depend on the record of the peer.

A peer sends at most one ContactRequest on a session. A second one before
the session is confirmed is a protocol violation.

A session that is not confirmed within `UNKNOWN_SESSION_TIMEOUT` of the
handshake is closed with Close.

## 7. Session states

    Connecting -> CryptoHandshake -> IdentityAuth -> AuthenticatedUnknown
    AuthenticatedUnknown -> AuthenticatedContact
    any state -> Closed
    AuthenticatedUnknown, AuthenticatedContact -> Closing -> Closed

| State | Meaning | Messages accepted from the peer |
| --- | --- | --- |
| Connecting | Stream being opened | none |
| CryptoHandshake | Noise handshake messages are exchanged | none (the three fixed-size handshake messages only) |
| IdentityAuth | Noise handshake complete and the card checks of section 4.4 passed; the identity is being bound to the session and the standing of section 6.2 applied | none |
| AuthenticatedUnknown | Peer's identity proven; contact relationship not confirmed on this session | ContactRequest, ContactAccept, Close |
| AuthenticatedContact | Both sides hold each other as accepted contacts and have said so on this session | every message type |
| Closing | Close sent; the stream is being shut down | none |
| Closed | Terminal | none |

A session never moves backwards, and every session passes through
`AuthenticatedUnknown`. The implementation of this table is
`MessageType::may_be_received_in` and `SessionState::can_transition_to` in
`monolith-protocol`; the logic of sections 6.4 and 12 is `session::Session`.

A session enters `AuthenticatedUnknown` only for the identity that the
handshake established (section 6.1), and only through a completed
handshake. The session ends if that identity is the local one, and, on a
session the local side opened, if it is any identity other than the one
that was dialed. An implementation does not let a caller move a session
into `AuthenticatedUnknown` by any other route.

A Close that is received ends the session at once: the receiver goes to
`Closed`. After a Close was sent or received, a side stops reading from the
stream. Bytes still in flight are dropped without being decoded.

A session leaves `AuthenticatedUnknown` within `UNKNOWN_SESSION_TIMEOUT`,
by confirmation or by closing.

`Session` in `monolith-protocol` is the logic of this table and holds no
key. The object that exists only for a peer that completed a handshake,
and the only one that can read or write a frame, is `AuthenticatedSession`
in `monolith-session`. That is what the rest of an implementation holds.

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
| 0x0010 | ContactRequest | 176 to 832 | Unknown, Contact |
| 0x0011 | ContactAccept | 0 | Unknown, Contact |
| 0x0020 | ChatMessage | 19 to 16402 | Contact |
| 0x0021 | MessageAck | 16 | Contact |
| 0x0030 | Profile | 4 to 1156 | Contact |
| 0x0031 | EndpointUpdate | 171 | Contact |
| 0x0040 | FileOffer | 27 to 281 | Contact |
| 0x0041 | FileAccept | 24 | Contact |
| 0x0042 | FileReject | 16 | Contact |
| 0x0043 | FileChunk | 19 to 64508 | Contact |
| 0x0044 | FileComplete | 48 | Contact |
| 0x0045 | FileAbort | 16 | Contact |

Code 0x0001 is not assigned.

No message has a field that names a third party. The only identities and
endpoints on the wire are the sender's own, inside structures the sender
signed.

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

    [171]        card           the sender's contact card, no capability
    u8           has_capability 0x00 or 0x01
    [16]         capability     present only if has_capability is 0x01
    text<0..128> display_name
    text<0..512> introduction

`card` must be a valid contact card (section 11) whose identity key and
transport key are those the sender authenticated in the handshake of this
session, and it must not carry a capability of its own. If the sender is
the initiator, the card is byte for byte the card of message 3. A request
whose card fails these checks is a protocol violation: the stream is
closed and nothing is sent. The receiver makes this check before it looks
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

    [171] card   the sender's contact card, no capability

`card` must be a valid contact card whose identity key equals the sender's
proven identity; a card of another identity is a protocol violation. The
card may state another transport key than the one this session was
authenticated with: that is how a successor key is announced.

Only a session that was authenticated with the active key of the contact
carries continuity (section 11.4). On any other the update proves nothing
and is ignored; such a session is normally withdrawn already. On a session
of the active key the receiver compares the card with its credentials:

- greater epoch, the active key: the card becomes the active card. The
  transport credential is unchanged; a new endpoint set takes effect for
  dialing after the user confirms it;
- greater epoch, another key: the card becomes the authorized successor,
  in place of an older one. The active key stays active until the holder
  of the successor key proves it in a handshake;
- the epoch of the active card, or of the authorized successor for its
  key, with the same endpoint set and transport key: nothing to do. This
  is the normal case;
- the same epoch with a different endpoint set or transport key: the owner
  signed two statements with one epoch. Ignored, and reported to the user
  as an anomaly;
- a lower epoch, an epoch below the authorized successor, or the retired
  key: ignored and counted.

A responder sends its current card once after a session is confirmed. The
initiator's card was presented in the handshake. Either side sends its
card again if it changes during the session, and sends its successor card
while it rotates its transport key. This is how a contact learns a new
endpoint, and how a successor key is authorized before it is used.

### 8.9 File transfer (0x0040 to 0x0045)

    FileOffer     [16] transfer_id || u64 size || text<1..255> filename
    FileAccept    [16] transfer_id || u64 offset
    FileReject    [16] transfer_id
    FileChunk     [16] transfer_id || bytes<1..64490> data
    FileComplete  [16] transfer_id || [32] sha256
    FileAbort     [16] transfer_id

Section 13 defines the exchange.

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
protocol state; those use the identity key (section 10). A front end may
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

## 10. Identity fingerprint

    fingerprint = SHA-256("MONOLITH-FINGERPRINT-V1" || 0x01 || identity_public_key)

The byte 0x01 names the key type (Ed25519).

- Full form: the 32 bytes in base32 (RFC 4648 alphabet, upper case, no
  padding), 52 characters, shown in 13 groups of 4.
- Compact form: the first 15 bytes in base32, 24 characters, shown in 6
  groups of 4. It has 120 bits and is used where space is short. The full
  form is always available next to it in verification screens.

Fingerprints are compared out of band. A display name is never a substitute.

### 10.1 Valid keys and signatures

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

This is deliberately stricter than Ed25519 signature verification, which
accepts every point that decompresses. Monolith generates its identity
keys itself and does not need to accept identity keys made by other
software.

The same rule is used for identity keys and for the Ed25519 master public
key of an Onion Service, as it appears in a contact card and in a v3 onion
address. Condition 2 is the test Tor applies to that key.

Honest key generation never produces a point with a torsion component. If
such points were accepted, the holder of one secret could present up to
eight public keys, the honest one plus each point of small order, and
produce signatures that verify under each of them: with a few attempts
under strict verification, and with none under rules that multiply by the
cofactor. Refusing them keeps one secret from standing behind several
pinned identities, whatever verification rules a later implementation
uses.

A signature is valid if it verifies under the strict rules of the Ed25519
implementation: the scalar is canonical and the R component is not of small
order.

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

The rule applies to the transport key in a contact card, to the transport
key an initiator sends in message 3, and to the ephemeral keys in messages
1 and 2.

RFC 7748 accepts any 32 bytes as a public key: it ignores the top bit and
reduces the rest. Monolith requires the canonical form so that a key, and
with it a contact card, has exactly one encoding. With a point of small
order the shared secret is zero whatever the private key is, so such a
point proves nothing about who holds it. Whether a point lies on the curve
or on its twist is not checked; X25519 is safe for both, and RFC 7748 asks
for no such check.

A transport key is generated from 32 bytes of CSPRNG output of its own. It
is not derived from the identity key, and it is used for nothing but the
handshake of section 4.

## 11. Contact card

A contact card is a signed statement by an identity: "as of this epoch, my
sessions are authenticated by this transport key, and I can be reached at
this set of endpoints".

There is one card format. A card is the same bytes however the user
distributes it: handed to one person, shown as a QR code, put on a website
or listed in a directory. The channel is the user's decision and is not
part of the protocol. An identity may issue several cards at the same
time that differ only in their invitation capability (section 12.2).

### 11.1 Binary form

With n = `endpoint_count`:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | version = 0x01 |
| 1 | 32 | identity_public_key (Ed25519) |
| 33 | 32 | transport_public_key (X25519) |
| 65 | 8 | epoch (`u64`, at least 1) |
| 73 | 1 | endpoint_count (n) |
| 74 | 32 x n | endpoints: one onion_service_key each |
| 74 + 32n | 1 | flags |
| 75 + 32n | 0 or 16 | invitation_capability |
| then | 64 | signature |

`endpoint_count` is at least 1 and at most `MAX_ACTIVE_ENDPOINTS`. In
version 1 that maximum is 1, so every valid card has exactly one endpoint
and is 171 bytes long without a capability, 187 with one. The endpoints in
a card are distinct.

`transport_public_key` is the X25519 key with which the identity
authenticates its sessions (section 4).

`flags`: bit 0 set means `invitation_capability` is present. Bits 1 to 7 are
zero; a card with any of them set is invalid.

An `onion_service_key` is the 32-byte Ed25519 public key of an Onion
Service v3. The address is derived from it as the Tor specification
defines:

    checksum = SHA3-256(".onion checksum" || onion_service_key || 0x03)[0..2]
    address  = base32(onion_service_key || checksum || 0x03) || ".onion"

Storing the key instead of the address means a card cannot carry a wrong
checksum or version byte. Only version 3 services can be expressed.

The version byte is 0x01. Drafts of this document before the session layer
was decided described a card without the transport key, 139 or 155 bytes
long. No release produced such cards, and they are not valid.

### 11.1.1 Signed bytes

`signature` is an Ed25519 signature by `identity_public_key` over the
signed bytes of the card. The signed bytes are defined here, field by
field, and not by reference to the transport layout:

    "MONOLITH-CONTACT-CARD-V1"   24 bytes
    version                       1 byte
    identity_public_key          32 bytes
    transport_public_key         32 bytes
    epoch                         8 bytes, big-endian
    endpoint_count                1 byte
    endpoints                    32 bytes each, in card order
    flags                         1 byte
    invitation_capability         0 or 16 bytes

In version 1 these are the bytes of the binary form up to the signature,
after the prefix. An implementation still builds them with a function of
its own, separate from the transport encoder, so that a later change to
the transport layout cannot change what a signature means. With one
endpoint the signed bytes are 131 or 147 bytes long.

This is the only signature the identity key makes.

### 11.2 Validation

In this order; the first failure rejects the card:

1. Length is at least the size of the fixed fields.
2. `version` is 0x01.
3. `epoch` is at least 1.
4. `endpoint_count` is between 1 and `MAX_ACTIVE_ENDPOINTS`.
5. `flags` has no reserved bit set.
6. The length is exactly what `endpoint_count` and `flags` imply. There are
   no trailing bytes.
7. `identity_public_key` is a valid key (section 10.1).
8. `transport_public_key` is a valid X25519 key (section 10.2), and it is
   not the Montgomery form of `identity_public_key` or of an endpoint.
9. Every endpoint is a valid onion service key (section 10.1), no two are
   equal, and none is byte for byte equal to `identity_public_key`.
10. The signature is valid (section 10.1) over the signed bytes built from
    the decoded fields.

The decoder accepts exactly one encoding of a card, so the signed bytes
built from the decoded fields are determined by the received bytes and by
nothing else.

Key separation. A Monolith identity has three keys with three jobs:

    identity key    Ed25519   signs contact cards and nothing else
    transport key   X25519    authenticates sessions (section 4)
    onion key       Ed25519   reachability; used by Tor under Tor's rules

They belong to different cryptographic domains and are generated
independently. A key must never be used in two of them. A card states the
three public keys side by side, so it can show a violation: an endpoint
that is the identity key, or a transport key that is the identity key or
an endpoint key carried over to the other curve form. The Montgomery form
of an Ed25519 public key with coordinate y is u = (1 + y) / (1 - y) modulo
2^255 - 19, encoded in 32 bytes, little-endian. A card with such a
coincidence is invalid, and an implementation refuses to sign one. This is
invariant S33 in `SECURITY_INVARIANTS.md`.

The rule catches a key that is reused on purpose or by a bug in key
handling. It cannot catch keys derived from one secret by other means;
`CRYPTOGRAPHY.md` section 3 requires the keys to be generated
independently.

### 11.3 Text form

    "MONOLITH1:" || base32(card)

Base32 uses the RFC 4648 alphabet without padding. The canonical form is
upper case, which lets a QR code use alphanumeric mode. A card of version
1 is 284 characters long, 310 with a capability.

Parsing: input longer than `MAX_CONTACT_CARD_TEXT_LEN` bytes is
rejected. ASCII space, tab, CR and LF are removed wherever they occur.
Letters are accepted in either case. Any other character, a wrong prefix, or
unused trailing bits that are not zero reject the input. The decoded bytes
are then validated as in 11.2.

The "1" in the prefix is the version of the text encoding. A corrupted card
fails signature verification; no separate checksum is needed.

A contact card is sensitive: whoever holds it can try to connect to the
user's Onion Service, and can tell from the attempt whether that endpoint
is reachable at the moment. Monolith does not hide endpoint availability
from anyone who holds the card. Cards and QR codes are produced locally,
and Monolith never uploads, publishes or registers a card anywhere
itself. The user may hand a card to one person or publish it; a published
card is known, with its endpoints, its keys and its capability, to
everyone who can obtain it (section 12.2).

### 11.4 Epochs, endpoint sets and transport keys

A card states the whole of what an identity publishes at one moment: one
transport key and one set of endpoints. The epoch orders these statements.

An identity has a set of endpoints, not one endpoint. The model is

    identity -> transport key and endpoint set, as of an epoch

and version 1 limits the set to one member (`MAX_ACTIVE_ENDPOINTS` = 1).
The count field, the signed bytes and the epoch rule are already those of a
set, so that these can be supported later by raising the maximum, without
a new identity model or a new signature format:

- rotation, with the old and the new endpoint both valid for a while;
- endpoints used during a migration;
- temporary endpoints, which a later statement drops again.

None of these is implemented in version 1, and a version 1 card with more
than one endpoint is invalid.

Endpoints given to one contact only are not on this list. A version 1 card
is a bearer statement of the identity: nothing in it names the contact it
was made for, and every holder compares it with what it holds under one
epoch per identity. A card made for Carol with epoch 6 is, for Bob who
holds epoch 5, a newer statement of the same identity, and Bob would take
it as such if he ever saw it. Per-contact endpoints therefore need a signed
statement that is bound to its recipient or otherwise namespaced, which is
a later card version and not part of version 1.

The owner of an identity keeps a counter. Each time its endpoint set or
its transport key changes it increments the counter and signs a new card.
A card always states the whole set and the transport key; there is no
"add" or "remove".

A receiver holds two things per contact, and they change separately.

- Credential standing: which transport key stands for the contact. This
  decides who is the contact in a session (section 6.2).
- Dial endpoint standing: the card it dials, which is where Monolith
  connects to. This is the user's decision.

Credentials. A receiver holds, per contact:

- the active card: the newest card it accepted for the transport key that
  stands for the contact. The key is the active key; there is exactly one;
- at most one authorized successor: a newer card with another key that the
  identity announced through the active key;
- at most one pending successor: a newer card with another key that
  arrived any other way;
- the retired key: the key that was active before the last change.

A valid signature by the identity shows that the identity issued a card.
It is necessary for a card to count, and it is not sufficient to replace
the active key. The rules, rule F4 of `CRYPTOGRAPHY.md` section 5.2:

1. Rollback. A card older than the active card, a card of another key
   that is not newer than the authorized successor, a card with the epoch
   of the active card or of the authorized successor that states
   something else, a card of the authorized key older than the announced
   one, and a card that states the retired key change nothing, whatever
   path they took. They open no contact session, except an older card of
   the active key presented in a handshake: its holder holds the key that
   stands for the contact and is the contact, and the card is not taken.
2. Endpoints. A newer card with the active key becomes the active card at
   once, from any source: presented by the key holder in a handshake,
   received in an EndpointUpdate on a session of the active key, or
   imported by the user. The transport credential has not changed.
3. Continuity. A newer card with another key, received in an
   EndpointUpdate on a session that was authenticated with the active key,
   becomes the authorized successor. The active key stays active and its
   sessions keep working.
4. Promotion. When a handshake proves the key of the authorized successor,
   with a card not older than the announced one, the successor becomes the
   active card and the previous key is retired.
5. No continuity. A card with another key, newer than the active card
   and than the authorized successor if there is one, that is presented
   in a handshake without an announcement, or imported by hand for an
   accepted contact, becomes the pending successor. An imported card replaces the
   pending one whatever its epoch; a presented card replaces it only with
   a greater epoch and never replaces a card the user imported. So a card
   planted by whoever copied the identity key can neither keep out nor
   displace the user's own. The session it came with is not a contact
   session. It becomes the active card only when the user
   confirms exactly that card; the previous key is then retired as in 4.
6. Requests. For an identity held as requested and not yet accepted, a
   card the user imports by hand is the user's choice of the card to use
   and takes the place of the active one, with its capability; with
   another key the previous key is retired as in 4.
7. Retirement. When a key is retired, every session that was
   authenticated with it loses its standing and is withdrawn before
   anything else is done with the contact, the duplicate rule of section
   14 included. It ends with Close and delivers nothing more. A card that
   states the retired key never opens a contact session again, whatever
   its epoch. Only the key retired last is remembered: a key retired
   earlier is refused in its old cards by their epochs, and a newer card
   that states it is a new key without continuity as in 5.

Deleting or blocking the record of an identity withdraws its sessions in
the same way, a dial in progress included (section 4.4, check 3).

Withdrawal concerns sessions that were admitted as a contact's. A session
whose standing was not a contact's, a stale or pending key included, is on
the path of a stranger from the start and is left to it (section 12.1):
ending it early would tell the peer that its identity is held as a
contact.

The state is bounded: one active card, one authorized and one pending
successor, one retired key per contact. A newer announcement replaces the
authorized successor and drops a pending card that is not newer than it; a
pending card is replaced as rule 5 says. Promotion clears the authorized
successor and drops a pending card that is not newer than the new active
card. A key dropped that way cannot be confirmed into place.

Every rule of this section is applied by one decision, whatever path the
card took: a handshake in either direction, an EndpointUpdate, an import,
a confirmation. Its outcome depends only on how the card relates to the
credentials (the same statement, an older or newer card of the active
key, the authorized successor's key, a new key, a conflict, stale) and
on that path, never on two separate checks that could disagree. An authorized successor does not
expire: whoever holds its key can make it the active one at any time
until a newer announcement replaces it, so an identity protects a new key
from the moment it announces it.

Dialing. A receiver dials a card that states the active key. While it
holds an authorized successor that states the endpoint set the user
confirmed, it dials that card first and the active one if the successor
does not answer. A pending successor and the retired key are never
dialed; a successor that does not answer is not
reported as an identity mismatch, because the identity may not use it yet.
A handshake in which the successor answers promotes it as in rule 4. A
newer active card with another endpoint set takes effect for dialing when
the user confirms it; a card the user imports by hand is confirmed by
that.
Until then the contact is not dialed. When a promotion leaves the endpoint
set that the user confirmed unchanged, the promoted card is dialed from
then on. Confirming where to connect never changes which key stands for
the contact: a card whose key is pending or retired cannot be confirmed
for dialing.

A card with a different identity key is a different contact, whatever
display name comes with it.

Two cards of one identity with the same epoch must be identical in
transport key and endpoint set. If they are not, the identity has signed
two statements for one epoch; the receiver keeps what it has and reports
the conflict. They may differ in their invitation capability, and then in
their signature: an identity may issue several cards for one epoch, one
per capability (section 12.2). Such cards are not a conflict, and the
capability plays no part in the credentials of a contact.

A receiver that has no record of the identity cannot know that a card is
stale: it has nothing to compare it with.

Changing the transport key. An identity replaces its transport key by
signing a card with a greater epoch that states the new key. It does not
give up the old key first:

1. The identity generates the new key and signs the successor card.
2. It keeps the old key and goes on answering handshakes with it.
3. On every confirmed session made with the old key it sends the
   successor card in an EndpointUpdate. Each contact that receives it
   holds the new key as authorized successor and dials it first from then
   on.
4. When it begins to open sessions with the new key, it also answers with
   the new key. It dials each contact's authorized successor first, if it
   holds one, and the contact's active card otherwise. Each contact
   promotes the new key in the first handshake that proves it, in either
   direction; the old key is retired there, and the contact's sessions of
   the old key end.
5. It keeps the old key for opening sessions to contacts that have not
   promoted the new one, and announces the successor to them there. A
   contact has promoted the key once a session made with the new key was
   confirmed. When all have, or when local policy says so, it drops the
   old key.

The switch of step 4 does not wait for any confirmation. That matters when
two identities rotate at the same time and their first dials with the new
keys cross: each side promotes the other's new key in the handshake it
answers, withdraws the session it opened to the other's old key, and must
then be reachable at its own new key. Answering with the new key from
step 4 on, and dialing a known successor first, gives exactly that. As
long as each side kept its old key until the successors were exchanged on
a session of the old keys, both rotations complete in either order.

Between steps 1 and 5 the identity holds two keys, and each contact holds
the old key active and the new one authorized until it promotes it. After
a promotion only the new key stands for the identity at that contact. A
responder of version 1 answers with one key at a time (section 17, P8):
from step 4 on, a contact that never received the successor card cannot
dial the identity, which reaches it with the old key as in step 5.

The timing Monolith uses (`DESIGN_QUESTIONS.md` P4-10): one change of key
at a time; step 1 stores the new key and the successor card before
anything is announced; step 4 is due once every accepted contact was sent
the successor, or when the user says so; the old key is dropped once
every accepted contact confirmed a session made with the new key, or when
the user says so. The switch therefore never leaves an accepted contact
without the successor card unless the user forces it. Each step reaches
a peer only once it is stored: the successor is announced, and the new
key answers, dials and is handed out, only after the write that holds the
step, so that a crash never leaves a contact holding a key the identity
lost.

If both identities of a contact give up their old keys before the
successor cards were exchanged, neither can reach the other: each dials a
key the other no longer answers, and a new key presented without
announcement is only pending. Nothing is taken over and no session is a
contact session. In version 1 the recovery is a card handed over out of
band, which the user imports and confirms.

An identity that changes its endpoints during a rotation signs the new
endpoints into a successor card with a greater epoch and announces it
again: a card with the old key and an epoch not below the announced
successor's drops or contradicts it (rules 1 and 2).

There is no revocation. Against a contact that has promoted the successor,
the old key is retired and useless. Against a party that has never seen
the identity, or still holds the old key active, it still authenticates
as the identity.

Whoever copies the identity key alone can sign cards with keys of its own
and any epoch. Such a card reaches a contact only as a pending successor:
it gives no standing, does not lock the holder of the active key out, and
takes over only if the user confirms it. Whoever holds both the identity
key and the active transport key can announce a successor through the
active key and is indistinguishable from the identity; no rule here can
tell the two apart (`THREAT_MODEL.md`). The identity key itself cannot be
replaced without becoming a new identity.

If every endpoint a contact knows has disappeared before an update reached
it, there is no way for the contact to learn the new endpoint from the
network. The user has to hand over a new card out of band.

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
requested nor accepted, or a contact whose card is stale or whose key is
pending (section 6.2).
Peers whose standing is requested or accepted are handled by section 6.4.

1. Validate the body, including that the card in a ContactRequest is the
   sender's own (section 8.3). A malformed message is a violation.
2. Send Close. This happens whether a request will be queued or dropped and
   whatever the reason, so the sender cannot tell the cases apart. A
   blocked sender sees exactly what a stranger with a bad invitation sees.
3. If the message is a ContactRequest, decide whether to queue it. The
   request is dropped if the sender is on the block list or the declined
   list, if the sender is a contact whose card is stale or whose key is
   pending, if the policy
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

A queued request holds the sender's identity, card, display name and
introduction. Nothing is written to the contact store. The user then
accepts, declines or blocks:

- accept: a contact is created from the card in the request, with the
  identity pinned. The next session with that identity, in either direction,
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
| a contact that presented a stale or conflicting card, or a new key without continuity (section 6.2) | nothing | Close | Close | Close at `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | never |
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
is not consumed by use. Version 1 has no use counter, no single-use
capability and no expiry time. Any of them would need a later protocol
version. What bounds the use of one capability is the quota per
capability, the budgets and the rates (`RESOURCE_LIMITS.md` sections 5 and
6).

Several cards for one identity. An identity may issue several cards at the
same time that differ only in their capability, and therefore in their
signature. They state the same identity key, transport key, endpoint set
and epoch, and each is a valid card on its own:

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
states the same transport key, endpoint set and epoch as the card held
but carries a different capability (including none instead of one, or one
instead of none), the imported card replaces the held card, and later
requests carry its capability. A difference only in the capability is not
an identity, endpoint, transport key or epoch change, and not a conflict.
For an accepted contact such a card changes nothing: the contact
relationship does not depend on a capability, and changing or revoking
the capability it was introduced with leaves it as it is.

Directory cards. A user may make a card for one directory or one website
only, so that it can be withdrawn on its own later. Withdrawing it, by
revoking its capability, changes nothing about the identity, the transport
key, the Onion Service or the accepted contacts. Monolith neither requires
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
transport key or its endpoint set, every card it has handed out or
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

A signature is not an authorization. A card whose capability was revoked
is still a validly signed card. It proves that the identity issued it,
and it still states the identity's keys and endpoints, so its holders can
still connect and complete a handshake. It does not show that its
capability is accepted today. Only the owner's active set says that, and
the owner tells nobody.

Revocation decides about new requests and about nothing else. It does not

- delete or change an accepted contact, or a peer the user requested;
- end a session, or change how a session proceeds;
- revoke or change the identity key, the transport key or the Onion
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
revoked capabilities. Nothing in the protocol needs one, and version 1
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

Phase 8 amended this section in version 1, before any implementation of
the earlier exchange existed: FileAccept gained an offset (section 8.9),
and transfers outlive sessions. A peer that implements only the earlier
rules of Phase 7 answers every FileOffer with FileReject, never offers,
and so never receives a message whose layout or meaning changed.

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

Credential standing comes first. A session whose transport key is no
longer the active key of the contact has been withdrawn when the key was
retired (section 11.4) and takes no part. The rule is given, for each
session, whether its key is still the active one: a session whose key is
not loses, whatever the preference below, and if neither key is active
both sessions are closed. Only sessions of the active key are compared by
preference.

Identity keys are compared as 32-byte strings, lexicographically.

When a session with contact C becomes `AuthenticatedContact` and another
`AuthenticatedContact` session with C already exists:

- If the same side initiated both: keep the newer one, close the older.
  A side opens a second session only after it considers the first dead, so
  the older one is stale.
- If different sides initiated them: the preferred session is the one
  initiated by the side with the smaller identity key.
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
preference depends only on the two identity keys and on who initiated. When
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
conflicting card, or a new key without continuity (section 6.2), is
counted with the sessions of identities that have no record. It takes no
slot and no rate from the identity's contact sessions, so neither the
holder of a retired key nor whoever copied the identity key alone can keep
the identity itself out.

## 15. Reconnecting

Reconnect timing is local policy, given in `RESOURCE_LIMITS.md` section 7.
The protocol requires only that a peer tolerates the other side
reconnecting, and that neither side depends on the other's schedule.

## 16. Test vectors

### 16.1 Vectors

Every value below was produced by an implementation written independently
of the Rust code, from this document, RFC 7748, RFC 8032, RFC 8439 and the
Noise specification. The handshake was also reproduced with a Noise
library. All keys are test values and must never be used.

Two parties. R is the responder and I the initiator.

    R identity seed     9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
    R identity          d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
    R transport secret  77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a
    R transport         8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
    R endpoint          8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394

    I identity seed     4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb
    I identity          3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
    I transport secret  5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb
    I transport         de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f
    I endpoint          ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d1

The identity keys are tests 1 and 2 of RFC 8032 section 7.1. The transport
keys are the two key pairs of RFC 7748 section 6.1. The endpoints are the
Ed25519 public keys of the seeds that consist of 32 bytes 0x02 and 0x03.

Fingerprint of R's identity (section 10):

    full      YIRR UZHO JELC AIYD AIKQ AHCH XAGT EYDA AX3D VLUH 6WO3 ZSYJ BYYQ
    compact   YIRR UZHO JELC AIYD AIKQ AHCH

Montgomery form of R's identity key (section 11.2), which a card of R must
not state as its transport key:

    d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e

Contact card of R (section 11): epoch 1, one endpoint, no invitation.

    signed bytes (131)
               4d4f4e4f4c4954482d434f4e544143542d434152442d5631 01
               d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
               8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a
               0000000000000001 01
               8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394
               00

    signature  de2f9f4d97b9083972d602de79f255a8824e9400be6e57b841f02f1bd9b3c8fa
               13b89ba8aae47e229e3e49df1a422f57702d740f578452f1d7643c7321c94c03

    text form  MONOLITH1:AHLVVGABQKYQVN6VJP7NHSLEA45A5YLS6PNKMIZFV4BBU2HXA5IRV
               BJA6AEYSMFHKR2IW7O4WQ7POWQNX45A2JRYDL2OXJFJR2VJWTTKAAAAAAAAAAAA
               CAMBHF3Q5KD5C5PVNI2UM3BUY7WMZOGYVENU5Y32EXPWB5NY7SNTSQAN4L47JWL
               3SCBZOLLAFXTZ6JK2RASOSQAL43SXXBA7ALY33GZ4R6QTXCN2RKXEPYRJ4PSJ34
               NEEL2XOAWXID2XQRJPDV3EHRZSDSKMAM

The text form is one string of 284 characters; it is wrapped here for the
page, and the parser ignores the line breaks.

Contact card of I, as it appears in message 3 (171 bytes): epoch 1, one
endpoint, no invitation.

    013d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af466
    0cde9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b
    4f000000000000000101ed4928c628d1c2c6eae90338905995612959273a5c63
    f93636c14614ac8737d1007c98b9a384ab4a8dd22e7b752249ae282a5d4072de
    c9c640f2d1d59de1844e5f3192e3263077fd11c77b5afb9f9b80d2e2d77b1648
    7b43119b9746b95f2e2f0d

Handshake (section 4). I dials R. The ephemeral secret keys are fixed for
this vector:

    I ephemeral secret  1111111111111111111111111111111111111111111111111111111111111111
    I ephemeral         7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13
    R ephemeral secret  2222222222222222222222222222222222222222222222222222222222222222
    R ephemeral         0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20

    prologue (51)
               4d4f4e4f4c4954482d53455353494f4e2d5631
               d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a

    message 1 (48)
               7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13
               c4613ae914614af97813408bce932efc

    message 2 (48)
               0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20
               04bdc426ae5793c3d04345705141dfbc

    message 3 (235)
               30daabb09afb8c0ac3ab7397a17abdddbd1e51bb900dde33066249b26217d6e2
               9d6ab023301792b938bc608f195d252b8ab93333f1347d12417c36b28a88709f
               9bd9c35fc186e3137e0cf5821cc0fa8ecfed61861537004d0d158d40876abf47
               5886d070d79c147a6fdd424de135041ea7fb24b233841dc38611edb24427d4c5
               77d3025b18eba9a5467abb80bc931570f1055817fa7f4ab92d030b47fd845194
               3b221b2891bbd72e367b943a235f4972838c034bff66d46487e07c51fdb23786
               77a37b6f62792193522f75c3b4eb9aec237f8daf83e8ae9341f681ed2a618802
               db7d3684d5fc2968897ac9

    handshake hash h after message 3
               ef8f280b4bc4ccc6f2e5164984de6738f1b467a970841480f6ebdf61a69716a9

Frames (section 5). The first frame each side sends is a ContactAccept:
plaintext `00 11 00 00` and 1020 zero bytes, 1042 bytes on the wire with
the length prefix `04 10`. SHA-256 of those 1042 bytes:

    first frame of I    b11fcacca95b6d25e038cc84eadeea2ede1e5e881fb6aa3a6138f743ec659785
    first frame of R    d2e82f5edebfb960a8ef4e58c29889a741c481f0990ad048662965c612c7fb19
    second frame of I,
    same plaintext      990ee883b76ee5ed77d00281c72569765ad8afdccd36d2736b629fa47cdf7c5a

Strict verification (section 10.1): a signature whose R component is the
identity element. Verification by the plain Ed25519 equation accepts it for
this key and the message `message` (7 ASCII bytes); a conforming
implementation rejects it.

    seed       0707070707070707070707070707070707070707070707070707070707070707
    key        ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c
    signature  0100000000000000000000000000000000000000000000000000000000000000
               d4c5323131ff9683cfb3d30197c786c9043f1052d6c2d5293f19d6f36b911104

Key validity (section 10.1), as rules for building the inputs:

- a string that does not decompress is rejected, for example y = 2
  (`02` followed by 31 zero bytes);
- each of the eight points of small order is rejected, the identity
  element among them;
- a valid key plus any point of small order other than the identity
  element is rejected;
- every 32-byte string whose y coordinate is p + k for k from 0 to 18, with
  either sign bit, is rejected, and so is the identity element with the
  sign bit set;
- a key derived from a seed is accepted.

Each holds for identity keys and for onion service keys alike.

X25519 key validity (section 10.2): the five strings listed there are
rejected; so is any string whose value is 2^255 - 19 or more, for example
`ed` followed by 30 bytes `ff` and `7f`, and any string with the top bit
set; the transport keys above are accepted.

### 16.2 Vectors still to be produced

- onion address derivation from a key, with the Tor backend;
- frame encoding of every message type at minimum and maximum size.

## 17. Open questions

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

P3. Epoch after restoring an old backup. A restored identity may hold an
    epoch lower than one it issued later. Proposed handling: a restore
    advances the epoch by 2^32 before the next card is signed. Needs review.

P4. Whether a declined requester should, after all, receive a distinct
    signal. Currently it cannot tell a decline from a pending request, which
    means its client retries indefinitely at the capped interval.

P5. Whether to drop `Profile.profile_text` from version 1.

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
    and its new transport key. Revisited with the credential review of
    2026-10-02: a safe rotation does need a bounded overlap, and section
    11.4 has one. The identity holds both keys, keeps answering with the
    old one until its contacts promoted the new one, and opens sessions
    with the new one. What is still not in version 1 is a responder that
    tries message 1 against two keys, which would remove the window in
    which a contact on the other side of the switch cannot dial.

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
