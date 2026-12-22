# Resource limits

Every limit below is a constant in `crates/monolith-protocol/src/limits.rs`.
That module is the only place where such numbers are defined. This document
explains them; the two are changed together.

These are the limits of Monolith Protocol v1 (`PROTOCOL.md`). Written
before the code of Stages 2 and 3 of `IMPLEMENTATION_PLAN.md`; Stage 3
brought `limits.rs` and `v1/limits.rs` of `monolith-protocol` to this
document. Every named constant of `PROTOCOL.md` has a row here.
Limits that the design of the key event log adds are in section 14; the
sizes of the new messages are in sections 1 and 2.

Rule for all sizes: compare the declared size with the limit first, allocate
second. No allocation is sized by peer input that has not passed that
comparison.

The values are starting points chosen by analysis, not measurement. Later
benchmarks may move them. Lowering a limit is a compatible change only for
limits marked "local"; the others are part of the wire protocol. The costs
of the handshake in section 11.1 are measured in the research lab
(`research/pq-lab/results/bench-hybrid-windows.md`, one Windows machine).
The product has not been measured yet: the measurements wait for an idle
machine (`REGRESSION.md` section 3). Where this document says "not yet
measured on the product", the figure is the lab's, or there is none, and
nothing here fixes it.

Of the local limits, those of section 5 that bound what the vault and the
message store hold (identities, contacts, the blocked and the declined,
invitations, conversations, queues, forgotten identifiers, messages) are
also counts of their formats. A store is read and written up to the
ceilings of its format, which are these values as the format was made
with; the limits of the build bound only what is added. A later build may
lower one of them: a store above it is still read and kept, and nothing
more is added past the limit until it is below it again. Raising one
above its ceiling needs a new version of the format; the build refuses to
compile otherwise (`DESIGN_QUESTIONS.md` P7-5).

## 1. Wire sizes (protocol)

| Constant | Value | Notes |
| --- | --- | --- |
| `HANDSHAKE_PROLOGUE_LEN` | 52 | not sent: the label of 19 bytes, the suite byte and the responder's identity, hashed into the handshake by both sides |
| `HANDSHAKE_MSG1_LEN` | 3184 | fixed: KEM ciphertext to the responder's ML-KEM key (1568), ephemeral X25519 key (32), ephemeral ML-KEM key (1568), tag (16) |
| `HANDSHAKE_MSG2_LEN` | 3184 | fixed: the same, from the responder |
| `HANDSHAKE_MSG3_LEN` | 6872 | fixed: the initiator's two transport keys, its card and its credential, each encrypted, each with a tag |
| `HANDSHAKE_MSG4_LEN` | 1600 | fixed: KEM ciphertext to the initiator's ML-KEM key, encrypted (1584), tag (16) |
| `FETCH_REQUEST_LEN` | 56 | fixed: nonce (16), `from` (8), tag (32); section 14.1 |
| fetch answer | 12571 to 64693 | a length field of 4 bytes, then 5121 + 7446 x n for a page of n events, n from 1 to 8; section 14.1 |
| `FRAME_LENGTH_PREFIX_LEN` | 2 | big-endian |
| `FRAME_PADDING_BLOCK_LEN` | 1024 | plaintext is a multiple of this; provisional value, see ADR 0003 |
| `MIN_FRAME_CIPHERTEXT_LEN` | 1040 | one block plus tag |
| `MAX_FRAME_CIPHERTEXT_LEN` | 64528 | 63 blocks plus tag |
| `MAX_FRAME_PLAINTEXT_LEN` | 64512 | |
| `MESSAGE_HEADER_LEN` | 4 | type and body length |
| `MAX_MESSAGE_BODY_LEN` | 64508 | |

The handshake has no variable-size message, no length field and no
preamble (ADR 0002). A peer that has not completed the handshake can make
Monolith read, as responder, at most 8 fetch requests of 56 bytes, 3184
bytes of message 1 and, only after a message 1 that Noise accepted, 6872
bytes of message 3. As initiator it reads at most 8 fetch answers (each
at most 64693 bytes, its length field compared with 5121 + 7446 x n,
n from 1 to 8, before the rest is read), then 3184 bytes of message 2 and,
after message 3, 1600 bytes of message 4. Each handshake message is read
into an array of exactly its size. After message 4 the responder reads
the initiator's pages as frames, at most 8 (section 14.1), under the
frame rules below.

The frame ceiling follows from the session cipher: a Noise message is at most
65535 bytes. 63 padding blocks plus the tag is the largest multiple that fits.

State-dependent ceiling: in `AuthenticatedUnknown` the only legal messages
(ContactRequest, which is at most 806 bytes, ContactAccept, Close) fit in
one padding block, so in that state the frame length must be exactly 1040.
There are two exceptions, both LogPage frames (`PROTOCOL.md` sections 4.7,
4.8 and 5): in `LogExchange` the only frames accepted are the initiator's
pages, and their length is the padded size of the page, from 8208 bytes
(one event) to 60432 (eight); and a responder sends the pages of section
4.8 to an initiator that is behind its own log, which that initiator
takes in `AuthenticatedUnknown` before any other frame, at the same sizes.
Before `LogExchange` no frame is accepted at all. A peer gets the full
frame size only after the session is confirmed as a contact session.

## 2. Field sizes (protocol)

| Constant | Value | Initially proposed | Reason for the difference |
| --- | --- | --- | --- |
| `MAX_CHAT_TEXT_LEN` | 16384 | 32768 | Bounds the UI event queue at about 4 MiB instead of 8 MiB. 16 KiB is several pages of text. |
| `MAX_INTRODUCTION_TEXT_LEN` | 512 | 1024 | Text from an unknown peer; keeps a contact request inside one padding block: a ContactRequest is at most 806 bytes, 810 with its header. |
| `MAX_DISPLAY_NAME_LEN` | 128 bytes | 128 | Additionally at most 64 scalar values. |
| `MAX_PROFILE_TEXT_LEN` | 1024 | 2048 | No use for more in this version. |
| `MAX_FILENAME_LEN` | 255 | 255 | |
| `MAX_ACTIVE_ENDPOINTS` | 1 | - | Endpoints in one credential. The credential has exactly one typed endpoint (type 3, length 32), so the bound is the layout; the row stays so that a later endpoint type, which needs a new layout, has a number to change. |
| `MAX_CONTACT_CARD_LEN` | 161 | 8192 | Fixed layout: 145 bytes without an invitation capability, 161 with one. The card is the unsigned anchor. |
| credential | 5079 | - | One encoding: identity, key state, epoch, X25519 key (32), ML-KEM-1024 key (1568), endpoint and a composite signature (3373). |
| key event | 7446 | - | One encoding: authority keys (a composite public key of 1984), the rotation keys it reveals (1984, zero in the inception), commitment to the next rotation keys, composite signature (3373). |
| log page | 7456 to 59578 | - | 10 + 7446 x n bytes for n events, n from 1 to 8 (section 14.1). |
| LogRequest, LogPage | 8, 7456 to 59578 | - | Body sizes of messages 0x0032 and 0x0033. A LogPage of 8 events is the largest message other than a FileChunk, so it sets the lower bound on the largest frame (`PROTOCOL.md` section 5.1): 60432 bytes with padding. |
| ContactRequest | 150 to 806 | - | Body: the card (145), the capability flag and the capability (16) if present, a display name (at most 128 bytes) and an introduction (at most 512 bytes), each with a 2-byte length. |
| endpoint update | 12535 to 57211 | 4096 | EndpointUpdate carries a credential (5079) and a page of at most `MAX_UPDATE_EVENTS`, 7, events (7456 to 52132): 57360 bytes with padding. A page of 8 would not fit the largest message body with the credential (section 14.1). |
| `MAX_FILE_CHUNK_LEN` | 64490 | 65536 | A 64 KiB chunk cannot fit in a frame that is itself capped at 64 KiB. This is the largest chunk that fills a maximum frame. |
| handshake message | 3184 / 3184 / 6872 / 1600 | 8192 | Fixed sizes. |
| `MAX_CONTACT_CARD_TEXT_LEN` | 512 bytes | - | Input bound for the textual card parser. The longest valid card text is 268 characters (242 without a capability), so the bound leaves room for whitespace mixed into the text: spaces, tabs and line breaks are removed before decoding. The value is not changed from the classical baseline. |
| recovery kit | 109 bytes, 58 characters | - | QR form (version 7 at error correction M) and typed form; section 19.2 of `PROTOCOL.md`. Local to the user's screen and paper, not read from a peer. |
| `MAX_FILE_SIZE` | 4 GiB | - | Largest size an offer may declare on the wire, and the ceiling of the transfer store format. The field is 64 bits wide. Since Phase 8 the size Monolith sends or accepts is `MAX_TRANSFER_SIZE` (section 13). |
| `MAX_TRANSFER_SIZE` | 256 MiB | - | Local limit of a file sent or accepted, since Phase 8. It replaces `DEFAULT_MAX_FILE_SIZE` (1 GiB), which no longer exists. An offer above it is answered with FileReject. |

Identifiers: message and transfer identifiers are 16 random bytes, invitation
capabilities are 16 random bytes (`INVITATION_CAPABILITY_LEN`), ping nonces
are 8 bytes, the nonce of a fetch request is 16 random bytes. An identity
is 32 bytes, the digest of the inception of its log.

## 3. Session lifetime (protocol)

| Constant | Value |
| --- | --- |
| `MAX_SESSION_LIFETIME` | 24 hours |
| `MAX_SESSION_LIFETIME_WITH_TRANSFER` | 48 hours |
| `MAX_FRAMES_PER_DIRECTION` | 2^32 |
| `MAX_BYTES_PER_DIRECTION` | 2^40 |
| `SESSION_CLOSE_GRACE` | 120 seconds |

A session that reaches a limit is closed and replaced by a new handshake.
There is no in-band rekey; see `docs/CRYPTOGRAPHY.md` section 7. The nonce of
the session cipher is a 64-bit counter, so the frame limit leaves a factor of
2^32 before nonce exhaustion. At the maximum frame size the frame limit
alone would allow more than 2^40 bytes, so the byte limit is the one that
binds for bulk transfer: 1 TiB per direction per session.

How the limits are applied, by the session object itself
(`PROTOCOL.md` section 7.1):

- The earliest limit that is reached ends the session: age, frames in one
  direction, or ciphertext bytes in one direction.
- Frames and bytes are counted per direction. The bytes are the ciphertext
  of each frame, tag included, without the 2-byte length prefix. Plaintext
  is always less than that, so the byte limit bounds it as well.
- Sending: a message is refused when, after it, no room would be left for
  a Close. One frame and 1040 bytes are kept back for the Close, which is
  the only thing that can still be sent at the limit. At the age limit
  nothing but Close is sent.
- Receiving: a frame beyond the frame or byte limit is a protocol
  violation. So is a frame that arrives once `SESSION_CLOSE_GRACE` has
  passed after the age limit. The stream is closed and nothing is sent.
- The age is measured from the moment the handshake completed, on each
  side's own clock: message 4 on both sides, which is within the first
  stage of a handshake whatever the log (section 4). The two clocks start
  up to one handshake apart, which `HANDSHAKE_TIMEOUT` bounds at 30
  seconds, and a Close that is sent at the
  limit needs time to be written and to arrive. The grace covers both. It
  is the reason why the orderly end of a long session is not counted as a
  violation by the side whose clock is ahead.
- The age is measured with a monotonic clock. On Linux that clock does not
  advance while the machine is suspended, so the limits are in running
  time. A Tor stream rarely outlives a suspend.
- The limits are constants. No configuration changes them, in either
  direction: both ends of a session have to agree on them, and they are
  not negotiated. A local policy that wants shorter sessions closes them
  earlier. Tests of the session layer use lower values through a
  constructor that exists only in test builds.

A session that reaches 24 hours while a file transfer is active stays open
until the transfer ends, starts no new transfer, and is closed at 48 hours
whatever happens. A transfer that would begin after 24 hours does not
extend the session. A 4 GiB file needs under 50 KiB/s to finish in a day.

Phase 8 does not use the longer lifetime. A session ends at
`MAX_SESSION_LIFETIME` whatever its transfers do, and they go on over the
next session (`adr/0013-file-transfer.md`). `MAX_SESSION_LIFETIME_WITH_TRANSFER`
stays a constant of the protocol.

## 4. Timeouts (local)

| Constant | Value | Purpose |
| --- | --- | --- |
| `CONNECT_TIMEOUT` | 120 s | Outbound stream through Tor. Onion connections need a descriptor fetch, an introduction and a rendezvous. |
| `HANDSHAKE_TIMEOUT` | 30 s | From the end of the fetch (from stream open when there is none) to the end of the initiator's first page: four messages, then the first page (`PROTOCOL.md` section 4.5). This is the slowloris bound for unauthenticated streams: a handshake message or page that arrives later is refused, and a peer that sends a valid first message and then nothing holds its pending handshake for this long. |
| `LOG_PAGE_TIMEOUT` | 6 s | Each page of the initiator's log that is complete, valid and the one due, and that another follows, moves the deadline of the next one by this much, from the same start: `HANDSHAKE_TIMEOUT + 6 s x pages read`. Bytes of a page move nothing, and the deadline never begins again. 6 s is a full page, 60434 bytes, at `MIN_TRANSFER_THROUGHPUT` (section 14.2, P13). The initiator applies the same stages to its writes. |
| `MAX_HANDSHAKE_TIMEOUT` | 72 s | The deadline of the last of 8 pages, the most one connection carries. |
| `FETCH_TIMEOUT` | 30 s | From stream open to the end of the first fetch answer (`PROTOCOL.md` section 18.5). The handshake that follows has its own `HANDSHAKE_TIMEOUT`, from the end of the last answer. |
| `FETCH_ANSWER_TIMEOUT` | 7 s | Each answer that was taken and asks for another moves the deadline of the next one by this much, from the stream's start: `FETCH_TIMEOUT + 7 s x answers taken`. A full answer and a round trip at the floor (section 14.2, P13). |
| `MAX_FETCH_TIMEOUT` | 79 s | The deadline of the last of 8 answers. With the handshake after it, a stream holds a slot for at most 79 + 72 = 151 s before the initiator is authenticated. |
| `UNKNOWN_SESSION_TIMEOUT` | 20 s | Longest time in `AuthenticatedUnknown`, measured from authentication. Then the session is closed with Close. An initiator adds `LOG_PAGE_TIMEOUT` for each page it sent, 26 s to 68 s, since what it wrote last may still be on its way to the responder (section 14.2). A responder that answers an initiator behind its log (`PROTOCOL.md` section 4.8) writes its pages and Close within this time of the initiator's last page. |
| `UNKNOWN_FIRST_MESSAGE_TIMEOUT` | 10 s | A peer that is not a contact for the session must send its first message within this time, measured from authentication. Then the session is closed with Close. |
| `DUPLICATE_PROBE_TIMEOUT` | 10 s | Liveness probe of an older session during duplicate resolution. Counts only while the session is read (section 6). |
| `PING_INTERVAL_MIN` / `MAX` | 90 s / 150 s | Each interval is drawn uniformly from this range. |
| `PONG_TIMEOUT` | 60 s | A Ping not answered for this long ends the session. Counts only while the session is read (section 6). |
| `IDLE_TIMEOUT` | 240 s | No complete frame received, measured from the last complete frame or, before the first, from authentication. Bytes of a frame that is not complete do not count. The session ends without a Close. |
| `MESSAGE_ACK_TIMEOUT` | 60 s | A sender waits this long for the MessageAck of the message in flight. Then delivery is uncertain: the session is closed and the message is sent again on a later one (`adr/0007-delivery-semantics.md`). |
| `SESSION_LINGER` | 120 s | A confirmed session on which, for this long, no ChatMessage was sent or taken in and no MessageAck delivered a message, with nothing queued or in flight, is closed by the local side with Close (`adr/0009-session-manager.md`). A message held already and an acknowledgement of nothing do not count. |
| `FRAME_READ_TIMEOUT` | 60 s | From the first byte of a frame's length prefix to its last byte, an absolute deadline: later bytes of the same frame do not move it. The session ends without a Close. |
| `FRAME_WRITE_TIMEOUT` | 60 s | One frame write. |
| `FILE_OFFER_TIMEOUT` | 24 hours | An incoming offer the user has not decided expires after this, across sessions and restarts (it was 10 minutes while an offer lived and died with its session). The timeouts of transfers are in section 13. |
| `CONTROL_COMMAND_TIMEOUT` | 30 s | One Tor control command. |
| `CONTROL_CONNECT_TIMEOUT` | 10 s | Opening a control connection and authenticating on it. |
| `SOCKS_NEGOTIATION_TIMEOUT` | 10 s | Reaching the SOCKS endpoint and its greeting and authentication replies. The CONNECT reply, which waits for the Onion Service, has `CONNECT_TIMEOUT`. |
| `SHUTDOWN_TIMEOUT` | 5 s | `DEL_ONION` when a published service is closed; closing the control connection removes the service anyway. |
| `ACCEPT_BACKOFF` | 250 ms | Pause of an accept loop after it closed a stream for which no handshake slot was free. |

The timeouts are separate on purpose. A Tor that is still bootstrapping is
not an error of any of them: the status query reports it, and the
reconnect schedule of section 7 decides when to try again.

After the handshake, `AuthenticatedSession::deadline` gives the earliest
of the deadlines that apply to a session: the frame that has begun, the
idle limit, the age limit of section 3, while the session is in
`AuthenticatedUnknown` the two unknown-session limits, and a Close the
session logic decided after the first message of a peer that is not a
contact, which is due at once. `link::Link` waits for that moment
alongside the stream and a withdrawal, so each deadline fires while bytes
are awaited and does not depend on a frame completing; the Close after a
first message it writes before it returns the message. The frame and idle
deadlines end the session without a Close; the others end it with one, as
the local side ends a session on purpose. Whatever ends a link, it gives
back its slot of `MAX_UNKNOWN_SESSIONS` as soon as the Close, if any, is
written, within `FRAME_WRITE_TIMEOUT`.

## 5. Concurrency budgets (local)

| Constant | Value | Notes |
| --- | --- | --- |
| `MAX_INBOUND_HANDSHAKES` | 16 | Streams accepted from the Onion Service that are not yet authenticated: fetching, in the handshake, or sending their pages. |
| `PENDING_HANDSHAKE_BYTES` | 15.3 KiB, the lab's upper bound; not yet measured on the product | State of one pending inbound handshake, after a valid message 1 and until message 3 or the timeout (section 14.3). It is a budget, not a constant of the code: nothing sized by a peer is allocated for it. In the product the state is 400 bytes inline (`size_of`, Rust 1.95, x86_64); what it holds on the heap is not counted, since counting allocations needs `unsafe`, which the workspace forbids. |
| `MAX_UNKNOWN_SESSIONS` | 4 | Authenticated peers with no contact record, or declined or blocked, and contacts with a stale credential or pending transport keys for the session. |
| `MAX_CONTACT_SESSIONS` | 256 | Identities held as accepted or requested, inbound and outbound, confirmed or not. |
| `MAX_CONCURRENT_DIALS` | 4 | Outbound connection attempts. |
| `MAX_CONTACTS` | 1000 | |
| `MAX_BLOCKED_IDENTITIES` | 10000 | 32 bytes each. |
| `MAX_DECLINED_IDENTITIES` | 1024 | Oldest dropped when full. |
| `MAX_PENDING_CONTACT_REQUESTS` | 32 | One per identity. A queued request holds the sender's verified log, at most 64 events, until the user decides (section 14.3). |
| `MAX_PENDING_REQUESTS_PER_INVITATION` | 8 | Per capability, or for requests without one. |
| `MAX_ACTIVE_INVITATIONS` | 16 | Size of the active set (PROTOCOL.md 12.3). Kept in Phase 4, see below. |
| `MAX_UI_EVENTS` | 256 | Coalesced, see section 8. |
| `MAX_PENDING_FILE_OFFERS_PER_CONTACT` | 4 | Incoming offers waiting for the user. |
| `MAX_PENDING_FILE_OFFERS` | 16 | The same, per local identity since Phase 8. |
| `MAX_ACTIVE_TRANSFERS_PER_CONTACT` | 2 | Incoming transfers accepted and not complete, per contact. |
| `MAX_ACTIVE_TRANSFERS` | 4 | The same, per local identity since Phase 8. |
| `MAX_ENDED_TRANSFER_IDS` | 64 | Per session; lets messages that crossed an abort be discarded. |
| `FILE_FREE_SPACE_MARGIN` | 64 MiB | Free space required beyond the declared size. |
| `MAX_QUEUED_MESSAGES_PER_CONTACT` | 256 | Outbound, not yet acknowledged, per contact record. |
| `MAX_QUEUED_MESSAGES_PER_IDENTITY` | 1024 | Outbound, not yet acknowledged, all contacts of one local identity. |
| `MAX_QUEUED_MESSAGE_BYTES` | 8 MiB | Text queued, all identities together: half of the message store, so that a full queue leaves room to take messages in. |
| `MESSAGE_DEDUP_WINDOW` | 1024 | Identifiers of received messages the user deleted, kept per conversation so that a late retry is not taken in again. Messages that are held are found by their own identifiers. |
| `MAX_CONVERSATIONS_PER_IDENTITY` | 2048 | Conversations in the message store, those of deleted or blocked contacts included. |
| `MAX_CONVERSATION_STORE_LEN` | 4 MiB | Bytes the messages of one conversation take in the message store; one contact cannot fill it. |
| `MAX_STORED_MESSAGES` | 262144 | Messages in the message store, all conversations together. |

Tor applies one limit of its own in front of these: `MaxStreams=8` with
`MaxStreamsCloseCircuit` on every `ADD_ONION` (`TOR_CONTROL_SURFACE.md`). It
counts streams on one rendezvous circuit, not streams to the service as a
whole, and a circuit that goes over it is closed. It is defense in depth
only; the budgets above decide what Monolith accepts. The value is
provisional; its review with the real connection model and measurements
(`DESIGN_QUESTIONS.md` T3-6, C1) is still open after Phase 4, which did not
change it.

The handshake budget and the budget for strangers are two budgets. The
first counts streams that have not authenticated, whose peer is not known
yet; the second counts authenticated peers that are not contacts. When the
handshake budget is full, the new stream is closed at accept and the accept
loop pauses for `ACCEPT_BACKOFF`; no held stream is closed for it. A flood
can therefore keep the 16 slots full, each stream for at most
`HANDSHAKE_TIMEOUT` if it sends nothing valid, and a connection gets through only when it finds a
free slot. Closing the oldest unauthenticated stream for a new one, so that
a flood churns the slots instead of pinning them, is not implemented yet
(section 12).
Inbound floods do not affect outbound dials, which have their own budget, so
two contacts can still reach each other as long as one of the two Onion
Services is reachable.

When the budget for strangers is full and another one authenticates, the
oldest that has not yet sent its message is closed with a Close, and the
newcomer takes its slot (`crate::strangers` in the core, since Phase 4). A
stranger that has sent its message is not evicted: its message and the
eviction race on one state, and whichever comes first decides, so an
evicted stranger's message is never delivered. If every held slot belongs
to a stranger that has spoken, the newcomer is closed without anything
sent. Evicted links that have not ended yet are bounded by the same
number, so at most twice the budget exist at any moment; when that bound
is reached the newcomer is closed as well. A contact is never in this
budget and never evicted for a stranger. The deadlines of section 4 bound
how long a slot is held: `UNKNOWN_FIRST_MESSAGE_TIMEOUT` for a stranger
that sends nothing, and for one that does, until its first message and
the Close after it, written within `FRAME_WRITE_TIMEOUT`.

When the contact session budget is full, no further contact session is
accepted or dialed until one ends: an inbound contact is closed after its
admission, and a dial ends before message 3 is written. With more than 256
contacts online at the same time, some stay unreachable. The value is a
starting point to be measured, not a claim that 256 is enough for 1000
contacts.

When the pending-request queue is full, new requests are dropped and the user
is told once that the queue is full. Existing entries are not evicted; an
attacker must not be able to push a legitimate request out. At most 8
pending requests may share one invitation, so a leaked or published
invitation cannot fill the queue. A capability is reusable (PROTOCOL.md
12.2), so a card in a public directory can bring in requests faster than
the user handles them; from the ninth pending one on, its requests are
dropped like any other, and their senders retry on their next session.

The credentials of a contact are bounded by their definition
(PROTOCOL.md 11.4): one active credential, at most one authorized and one
pending successor, and the retired transport keys, so at most three
credentials of 5079 bytes each. A peer cannot grow them: a newer
announcement replaces the authorized successor and a newer pending
credential replaces the pending one. A session of retired transport keys
is withdrawn and frees its slot. Each link carries one withdrawal handle,
a flag and a wakeup, freed with the link. What a contact holds of the
log of an identity is not bounded by its definition: section 14.4.

The active set of invitation capabilities is bounded by
`MAX_ACTIVE_INVITATIONS`. Each request that carries a capability is
compared with every member, so the bound is also the work per request:
16 comparisons of 16 bytes. The set itself takes 256 bytes plus the local
labels. When it is full, a new capability can be created only after one
is revoked; nothing is revoked automatically. 16 is the value of Phase 0,
kept in Phase 4 (`DESIGN_QUESTIONS.md` P4-12): it bounds the work per
request and the size of the vault, and the contact store gave no reason
to change it. It has not been checked against how many cards users keep
in circulation.

### 5.1 Several local identities

Every value above is written for one local identity in one process. With
several (`ARCHITECTURE.md` section 1.1), a per-identity value must not be
multiplied by the number of identities without bound. Budgets fall into
three levels:

    process-wide     a ceiling for the whole process
      per identity   what one identity's peers can use
        per contact  what one peer of one identity can use

For example: inbound sockets of the process above the handshake slots of
one identity, above the requests of one peer.

- Per identity: what a peer can observe, so that load on one identity is
  not visible through another (`THREAT_MODEL.md` adversary S). That covers
  the inbound handshake slots, the budget for strangers, the pending
  request queue and its quota per capability, the active set of
  capabilities, the contact sessions, and the inbound rates of section 6.
- Process-wide: ceilings on the totals, such as open streams, memory,
  dials and transfers, sized so that they bind only when the process as a
  whole is under pressure. When one binds, its effect is shared by every
  identity, and that link is a residual risk.
- Per contact: the limits that are per contact today stay per pair of
  local and remote identity.

The values of Phase 4 (`DESIGN_QUESTIONS.md` P4-7), provisional like the
others:

| Constant | Value | Level |
| --- | --- | --- |
| `MAX_LOCAL_IDENTITIES` | 8 | process |
| `MAX_INBOUND_HANDSHAKES` | 16 | identity |
| `MAX_PROCESS_INBOUND_HANDSHAKES` | 32 | process |
| `MAX_UNKNOWN_SESSIONS` | 4 | identity |
| `MAX_CONTACT_SESSIONS` | 256 | identity |
| `MAX_PROCESS_CONTACT_SESSIONS` | 512 | process |
| `MAX_CONCURRENT_DIALS` | 4 | process |
| `MAX_PENDING_CONTACT_REQUESTS`, `MAX_PENDING_REQUESTS_PER_INVITATION` | 32, 8 | identity |
| `MAX_ACTIVE_INVITATIONS` | 16 | identity |
| `MAX_CONTACTS`, `MAX_BLOCKED_IDENTITIES`, `MAX_DECLINED_IDENTITIES` | as above | identity |

An inbound handshake takes a slot of its identity and one of the process,
and so does a contact session; `Budgets` holds the process ceilings and
each `LocalIdentity` its own. The budget for strangers, the request queue
and the active set exist per identity only. A process ceiling binds only
when several identities are busy at once; when it does, the refusal is
shared by all of them, which is the residual of `THREAT_MODEL.md`
adversary S.

What section 11 becomes with 8 identities: contact sessions are bounded by
the process ceiling, 512 sessions or about 64 MiB of buffers; handshakes
by 32; strangers by 4 per identity with as many evicted ones still
draining, 64 links in all; pending requests by 256 in all, each holding
the log of its sender, so up to about 117 MiB in all (section 14.3); each
identity has its control connection and listener. The contact lists are
per identity, so 8 identities may hold 8000 contacts, and the duplicate
windows of section 11, which the session manager will keep per contact,
could then reach about 125 MiB. A process-wide ceiling on contacts, or on
the windows, is not set yet; it comes with the session manager
(`DESIGN_QUESTIONS.md` section 11.3).

## 6. Rates (local)

Token buckets. "Burst" is the capacity, "per minute" the refill.

| Constant | Burst | Per minute | Scope | Enforced |
| --- | --- | --- | --- | --- |
| `INBOUND_CONNECTION_RATE` | 32 | 120 | All inbound streams. | no, see below |
| `UNKNOWN_SESSION_RATE` | 8 | 12 | All unknown identities together. | no, see below |
| `CHAT_MESSAGE_RATE` | 60 | 300 | Per contact. | since Phase 7 |
| `CONTROL_MESSAGE_RATE` | 120 | 600 | Per contact. Ping, Pong, MessageAck, EndpointUpdate, file control messages, and ContactRequest or ContactAccept received after confirmation. | since Phase 7 |
| `FILE_OFFER_RATE` | 4 | 6 | Per contact. | since Phase 7 |
| `PROFILE_UPDATE_RATE` | 8 | 8 | Per contact. Not below the session rate, because a profile is sent once per session. | since Phase 7 |
| `CONTACT_SESSION_RATE` | 6 | 6 | New authenticated sessions per identity. | since Phase 7, inbound sessions |

FileChunk is not rate limited by count. It is limited by the declared size
of an accepted transfer and by backpressure: Monolith stops reading from a
session while the disk writer or the UI queue is behind. Since Phase 8
FileOffer counts against `FILE_OFFER_RATE` and the other file messages
against `CONTROL_MESSAGE_RATE`; the bounds on chunks are in section 13.

How the rates are enforced since Phase 7 (`crate::rates` in the core,
`DESIGN_QUESTIONS.md` P7-8):

- A bucket starts full, gives its burst at once and then one token every
  60 s divided by its rate per minute. It is kept as one instant, the
  moment it would be full again, so it needs no timer; a bucket that is
  full holds nothing and is dropped.
- The four message rates are per contact record, across all its
  sessions, so a contact that reconnects does not start over, and count
  what arrives on a confirmed session. `CONTACT_SESSION_RATE` is per
  remote identity and counts inbound sessions whose standing is that of a
  contact record; a session this side dialed is not counted. Every bucket
  belongs to one local identity, and none is keyed by anything but what a
  session authenticated: under Tor there is no address to key by, and
  none is used.
- The message rates are enforced by waiting, not by disconnecting: when a
  bucket is empty, the session waits for its token before it handles the
  message and reads nothing meanwhile. A conforming sender therefore does
  not need to know the rates, and a sender that resends a full queue
  after a reconnect is slowed down, not cut off. A session that is closed
  while it waits ends at once, and the message is not handled; its
  sender keeps it. A session opened above `CONTACT_SESSION_RATE` is closed
  with Close once it is admitted, before its first message.
- What one contact sends or opens never slows another: no bucket is
  shared between contacts.
- The buckets live in memory. A restart starts every one full, which
  gives a contact one burst more; a peer cannot make Monolith restart.
- Memory: one instant for each bucket that is not full. When those of
  `MAX_CONTACTS` contacts are held, the full ones are dropped before
  another is added; a record that ends drops its message buckets. The
  bucket of the sessions a contact opens is keyed by its identity and
  stays, so that deleting and adding a contact again does not refill it.

The rates of streams and of strangers, `INBOUND_CONNECTION_RATE` and
`UNKNOWN_SESSION_RATE`, are not enforced. Before authentication nothing
tells one peer from another, and after it a fresh identity costs a
stranger a handful of signatures, made once and reused on every
connection (what an initiator sends is a function of its own log alone),
so each could only be one bucket for everyone, which a
single peer that keeps it empty would close to every other: for streams
that is every contact that dials in as well. What they would bound is
bounded already: streams by the handshake budget of section 5,
`FETCH_TIMEOUT` and `HANDSHAKE_TIMEOUT`, at the cost of section 11.1;
strangers by their
budget, the eviction of the oldest silent one and the quotas of the
request queue, which keep requests with a capability apart from those
without (one bucket for all strangers would let requests without a
capability shut out every invitation).

While Monolith is not reading from a session it cannot answer that peer's
Pings and does not see its Pongs. Its own Pong timer is suspended for that
time. The peer's is not, so a session whose reader stays paused for longer
than `PONG_TIMEOUT` is ended by the other side. That is intended: a
receiver that cannot keep up for a minute gives up the session and does not
buffer.

## 7. Reconnect schedule (local)

| Constant | Value |
| --- | --- |
| `RECONNECT_DELAY_INITIAL` | 10 s |
| `RECONNECT_BACKOFF_FACTOR` | 2 |
| `RECONNECT_DELAY_MAX` | 30 min |
| `LOCAL_TOR_RETRY_MAX` | 60 s |
| `RECONNECT_JITTER_PERCENT` | 50 |
| `RECONNECT_RESET_AFTER` | 60 s |
| `STARTUP_DIAL_SPREAD` | 60 s |

Delay sequence before jitter: 10 s, 20 s, 40 s, ... capped at 30 min. Each
delay is multiplied by a uniform random factor in [0.5, 1.5], in steps of
0.01, each as likely as the others (since Phase 7, P7-12). The delay is
reset after a session has stayed authenticated for 60 s.

Since Phase 4 the publication supervisor uses the same schedule to publish
the service of an identity again after Tor lost it: the first attempt
follows the loss after the first delay, each failure doubles it, and the
delay is reset once a publication stayed up for `RECONNECT_RESET_AFTER`.
There is no attempt without a delay. Since the beta its delays stop
growing at `LOCAL_TOR_RETRY_MAX`, 60 s, instead of 30 min: an attempt
reaches only the local Tor, and with the longer bound a service could stay
down for up to 45 minutes after Tor came back from a long absence, such as
Tor Browser closed for an afternoon. Dials to contacts keep the 30 min
bound, except after an attempt that the SOCKS endpoint of Tor did not
take (`TorError::SocksUnavailable`): nothing of it left the computer, so
the next follows on a schedule of its own bounded by `LOCAL_TOR_RETRY_MAX`,
and the schedule of the contact stays where it was.

Since Phase 5 the same schedule paces the dialing of contacts, and only of
a contact that has queued messages and no session
(`adr/0009-session-manager.md`): the first attempt follows the command
that queued the first message, the next ones the delays above after a
failure or after a session that ended with messages left, and the delay
starts over once a session of the contact stayed up for
`RECONNECT_RESET_AFTER`. At startup the first attempts are spread at random
over `STARTUP_DIAL_SPREAD`. A contact with nothing queued is not dialed.
Since the beta the user can ask for the next attempt at once ("Try now");
it ends the current delay once and changes neither the schedule after it
nor what dials on its own.

Since Phase 8 the same schedule also runs while a transfer needs a
session, and a dial made for transfers alone resets the delays only if
the session brought progress (section 13.4).

With 1000 offline contacts at the cap, a dial comes due about every 1.8 s
on average. Only 4 run at once. A dial that is due waits for a free slot in
order of due time, so when dials are slow (the timeout is 120 s) the retry
interval stretches; the number of concurrent attempts does not grow.
Because both sides dial, a contact that comes online reaches us promptly
even when our own retry timer is long.

## 8. UI event queue

The core sends events to a front end through one bounded queue of
`MAX_UI_EVENTS` entries. Since Phase 5 the runtime keeps this as a bounded
broadcast: events name what changed (a message by its conversation and
place, never its text), and one that reports stored state is raised once
the change is durable (ADR 0007); a front end that falls more than
`MAX_UI_EVENTS` behind is told how many it missed and reads the state
again with the queries. Nothing waits for a slow front
end, and nothing is lost by it: the state is in the message store. What
follows was the design before Phase 5 and still describes the events of
the contact store. Events that describe state (peer online, request
count, transfer progress) are coalesced: a newer event of the same kind for
the same subject replaces the queued one. Events that carry content (a chat
message) are not coalesced; when the queue is full the core stops reading
from the sessions that would produce more. A slow front end slows peers
down. It does not grow memory.

Notifications are counted, not listed: "3 new contact requests", never one
window or one desktop notification per request.

## 9. Local Tor replies and storage headers

| Constant | Value |
| --- | --- |
| `MAX_CONTROL_LINE_LEN` | 1024 |
| `MAX_CONTROL_REPLY_LINES` | 16 |
| `MAX_CONTROL_REPLY_LEN` | 4096 |
| `MAX_SOCKS_REPLY_LEN` | 262 |
| `ONION_MAX_STREAMS` | 8, per rendezvous circuit (section 5), provisional |
| `MAX_VAULT_FILE_LEN` | 32 MiB (section 14.4) |
| `VAULT_USER_RESERVE` | 4 MiB: the part of the vault that only the user's own changes may use (section 14.4) |
| `MAX_STORED_EVENTS_PER_CONTACT` | 256, a local quota of storage, not a limit of the protocol (section 14.4) |
| `MAX_QUEUED_REQUEST_LOG_BYTES` | 4 MiB per local identity (section 14.3) |
| `MAX_MESSAGE_STORE_FILE_LEN` | 16 MiB |
| `MESSAGE_STORE_PADDING_BLOCK_LEN` | 64 KiB |
| `MIN_KDF_MEMORY_KIB` / `DEFAULT` / `MAX` | 64 MiB / 256 MiB / 1 GiB |
| `MIN_KDF_ITERATIONS` / `DEFAULT` / `MAX` | 3 / 3 / 16 |
| `DEFAULT_KDF_PARALLELISM` / `MAX` | 4 / 8 |
| `VAULT_PADDING_BLOCK_LEN` | 64 KiB |
| `MAX_PASSPHRASE_LEN` | 1024 |

The KDF defaults are provisional until they have been benchmarked on the
target platforms (`STORAGE.md` section 3.3). The accepted range is not.

Tor is trusted more than a peer, but its replies are parsed with bounds all
the same. The vault header is bounded because whoever can write to the disk
could otherwise set a KDF memory cost that exhausts RAM at unlock.

## 10. Rendering limits

Independent of the protocol limits. They apply to what a front end draws.

| Constant | Value |
| --- | --- |
| `MAX_RENDERED_GRAPHEME_SCALARS` | 16 |
| `MAX_RENDERED_UNBROKEN_RUN` | 64 |
| `MAX_RENDERED_MESSAGE_LINES` | 200 |

A grapheme cluster with more scalar values than the limit is drawn as a
placeholder. A run without a break opportunity is broken by the renderer.
A message with more lines than the limit is collapsed behind an explicit
"show more" action.

### 10.1 The desktop client

Since Phase 6 (`DESKTOP.md`). Local limits of the client; none changes what
the runtime accepts.

| Limit | Value | Where |
| --- | --- | --- |
| Commands and updates waiting between the window and the bridge | 256 each way | `bridge.rs`; a command that does not fit waits in the window's queue, an update in the bridge |
| Jobs waiting for the disk thread | 16 | `files.rs`; one more fails at once |
| A card file read | 64 KiB, a regular file | `files.rs` |
| The settings file read | 64 KiB; a value 4096 bytes, one line | `config.rs` |
| A fallback font | 32 MiB | `system_fonts.rs` |
| Messages read at a time | 100; at most 2000 in a window | `monolith-ui-model` (`PAGE`, `MAX_WINDOW`) |
| A preview in the list | 120 characters laid out | `sidebar.rs` |
| A run without a break opportunity | broken where it meets the width of its bubble or box | `bubble.rs`, the text layout of egui; nothing is inserted into the text, so what is copied is what was sent (P7-14) |
| A local name typed | 64 characters and 128 bytes, those of `display_name` | `dialogs.rs`, `present.rs` (P7-14) |
| Notices shown at once | 3, each 5 seconds unless it is an error | `toast.rs` |
| A QR code | a card of at most 1200 bytes | `qr.rs`; a longer one is shown as text only. A card is at most 161 bytes, 268 characters as text, version 10 at error correction M; a recovery kit is 109 bytes, version 7 at M |

## 11. Worst-case budget

Memory that a peer can influence, with every budget full:

| Item | Bound |
| --- | --- |
| Contact sessions: 256 x (read buffer + write buffer, one frame each) | about 32 MiB |
| Contact sessions whose write waits for room: 256 x `MAX_READ_AHEAD` | about 32 MiB |
| Streams in the handshake: 16 x the largest of a fetch answer (64693 bytes), a pending handshake (`PENDING_HANDSHAKE_BYTES`, at most 15.3 KiB in the lab) and the initiator's log being read (64 events, 534 KiB peak in the lab) | about 8.3 MiB |
| Unconfirmed sessions: one frame of one block each, plus about 2 KiB of session state | under 1 MiB |
| The verified log of each unconfirmed stranger, in memory with its session: 4 held and 4 evicted still draining, 478592 bytes each (section 14.3) | about 3.7 MiB |
| Message store: the state in memory, and at a write a copy of it, its encoding and the sealed file (measured, P7-20) | 16 to 46 MiB between writes, more for many short messages; 64 to 100 MiB at a write |
| UI event queue: 256 events, none of them with message text | under 0.1 MiB |
| Active transfers: 4 x (one chunk + hash state) | about 0.3 MiB |
| Pending file offers | under 0.1 MiB |
| Pending requests: 32 x the verified log of the sender, 478592 bytes each (section 14.3) | about 14.6 MiB |
| Contacts with profiles, block and declined lists | about 2 MiB |
| Total | about 195 MiB |

The total does not include what an ephemeral installation stages in memory,
up to `MAX_EPHEMERAL_STAGED_BYTES`, 256 MiB (section 13.1). It is the
total of the classical baseline, 136 MiB, with the three rows that hold
logs added, the row of pending handshakes replaced, and since Stage 5A
the row of sessions whose write waits; it is for one local identity. The
queues of 8 identities hold logs up to about 117 MiB (section 5.1). The
figures of the lab are upper bounds for a responder, not yet measured on
the product.

The message store holds what the user queued and what contacts sent, up to
its bound (`MAX_MESSAGE_STORE_FILE_LEN`); a contact fills at most its
conversation (`MAX_CONVERSATION_STORE_LEN`). Full-size session buffers are
allocated when a session is confirmed as a contact session and freed when
it closes, so the typical footprint is far lower.

The identifiers that drop duplicates are those of the messages the store
holds and, per conversation, at most `MESSAGE_DEDUP_WINDOW` of received
messages the user deleted; they outlive sessions and restarts.

Not peer-influenced: the Argon2id working memory at vault unlock (256 MiB by
default, once, then released) and whatever the GUI toolkit uses.

Other resources:

- File descriptors: at most 16 + 4 + 256 session sockets, 4 dials, 1 control
  connection, 1 listener, 4 transfer files, a few storage files. Under 300,
  below the usual soft limit of 1024.
- Tasks: one per session and per dial, one writer per active transfer, and a
  fixed set of supervisors. Under 300. No task is spawned per message or
  per frame, and none is detached from its supervisor.
- Disk: an incoming transfer is accepted only if free space is at least the
  declared size plus `FILE_FREE_SPACE_MARGIN`. At most 4 transfers of at most
  `MAX_TRANSFER_SIZE` each are in progress, and the staged bytes are bound
  as section 13.2 says. The vault is capped at
  16 MiB, and so is the message store (`MAX_MESSAGE_STORE_FILE_LEN`);
  each is rewritten whole, under another name, so a write needs as much
  again while it runs.
- CPU: an inbound handshake costs one decapsulation, two encapsulations
  and three X25519 operations, of which the lab measured message 1 and
  message 2 at 0.3 ms (section 11.1); the pages after message 4 add up
  to 64 composite verifications, about 22 ms, and the credential one
  more. Streams are not rate limited (section 6); the handshake budget
  bounds how many are under way.
- A failed dial under the SOCKS proof (`SocksProof::ControlListeners`)
  ends the proof, so the next dial makes it again: one control connection
  to Tor, with SAFECOOKIE authentication and one `GETINFO`. Measured on
  loopback against the fake control port of the tests, release build, the
  proof adds about 1.8 ms to a failed dial (2.8 ms against 1.0 ms without
  it); a dial that fails over Tor takes seconds. Dials are paced by the
  delays of section 7 and `MAX_CONCURRENT_DIALS`, so a proof is made at
  most as often as a dial fails (P7-21).

### 11.1 Cost of a handshake

Measured in the research lab (`research/pq-lab/results/bench-hybrid-windows.md`),
release build, medians of 201 runs, on one Windows machine (AMD
processor, family 25 model 68) that was shared with other work: times
there vary by up to a factor of two between runs. The lab's engine gives
the same bytes as `clatter` 2.3.0 for this pattern (`PROTOCOL.md` section
4.2), but it is not the product, which has not been measured yet. The
numbers say what the order of magnitude is. They are not a
benchmark, and other hardware will differ. Where a cell says "not yet
measured", the lab has no figure for it and none is estimated here; the
product's own figures wait for an idle machine (`REGRESSION.md` section
3). The classical baseline, measured in the same way, cost a responder
about 0.3 ms for a full handshake, with one Ed25519 verification in it.

What a responder does for one inbound stream, by how far the peer gets:

| The peer sends | Operations | Time | Reply |
| --- | --- | --- | --- |
| nothing, or fewer than 56 bytes | none | none | none; closed at the timeout of section 14.2 |
| 56 bytes that are not a fetch request | the request's tag computed under each credential accepted for fetching, two at most | 0.003 ms | none; the 56 bytes are taken as the start of message 1 |
| a valid fetch request | the tag, then the page and the credential sealed | 0.011 ms for a page of 1 event; for a page of 8 events not yet measured | the answer, 12571 to 64693 bytes |
| a message 1 of 3184 bytes that Noise rejects | one ML-KEM decapsulation and one X25519 operation | 0.11 ms (a random message 1) | none |
| a valid message 1 | in all one decapsulation, one encapsulation, two X25519 operations and the generation of an ephemeral pair | 0.30 ms, with the writing of message 2 | message 2, 3184 bytes; a pending handshake until message 3 or `HANDSHAKE_TIMEOUT` |
| a valid message 3 | one more X25519 operation, one more encapsulation and the checks of `PROTOCOL.md` section 4.4 | not yet measured | message 4, 1600 bytes |
| the initiator's pages after message 4 | one composite verification (ML-DSA-65 and Ed25519) per event, of every event of every page, at most 8 pages of 8 events | 2.8 ms for a page of 8 events, whether the responder holds them or not; at most about 22 ms for 8 pages (8 x 2.8, derived) | none |
| then the credential | one composite verification | 0.18 ms | none; the session exists |

The lab measured whole exchanges as well, both sides together: a
reconnection, with the initiator's log of one event and its credential
verified, 2.09 ms; a first contact, with the fetch answer opened and
verified, the handshake and the initiator's page of one event and its
credential verified, 1.75 ms; an initiator following a log for one
connection, 64 events taken and 57 verified, 19.6 ms. A composite
signature takes 0.44 ms to make and 0.18 ms to verify. Sealing and
opening one frame of one block took about 0.004 ms in the classical
baseline, which uses the same session cipher.

Memory and bytes:

| Item | Value |
| --- | --- |
| Bytes on the wire for the four handshake messages | 3184 + 3184 + 6872 + 1600 = 14840 |
| The initiator's pages after them | 7472 bytes for a log of 1 event and 59594 for a page of 8 events, as the lab counts them: the page and the 16-byte tag, without padding. With the padding of section 1 a frame is 8208 and 60432 bytes. |
| A whole connection, initiator's log of 1 event | 22312 bytes in the lab, 23048 with padding |
| A whole connection, initiator's log of 64 events | at most about 498 KB: 14840 + 8 x 60432 = 498296 bytes of frames, derived |
| State of one pending inbound handshake | 15.3 KiB on the heap in the lab, with each state holding its own copy of the responder's keys, so an upper bound; the product shares them. `PENDING_HANDSHAKE_BYTES` is not yet measured on the product. |
| A log followed or read for one connection, 64 events taken | 534 KiB peak on the heap above what was held before (lab, the initiator side) |
| What a contact holds of an identity | the state, 2088 bytes, and 7478 bytes for each event: the event and its digest |
| State of one session, without frame buffers | about 2 KiB in the classical baseline; not yet measured on the product |

Consequences:

- A caller without the card can cost a responder one decapsulation and
  one X25519 operation per stream, 0.11 ms, and gets no protocol
  response. At 120 streams a minute that would be about 13 ms of
  processor time a minute; no inbound rate is enforced (section 6), so the
  bound is how fast Tor brings streams, 16 at a time at most.
- A caller with the card can have the responder seal up to 8 answers of
  at most 64693 bytes each for requests of 56 bytes, inside Tor, and can
  make it do the first half of a handshake, about 0.3 ms, and hold a
  pending handshake until `HANDSHAKE_TIMEOUT`. `MAX_INBOUND_HANDSHAKES`
  bounds the second at 16 x `PENDING_HANDSHAKE_BYTES`.
- A caller with the card and any identity of its own, which nothing
  checks before the pages, can make the responder verify up to 64 events
  and one credential, about 22 ms by the figures above, against 0.3 ms
  for the classical baseline. It makes its log once and sends the same
  log on every connection, so repeating costs it the 477 KB of the pages
  and no signature. The responder verifies every event whether it holds
  it or not (`PROTOCOL.md` section 4.7), so this work does not depend on
  what the responder holds. It is bounded by the 16 handshake slots, by
  `HANDSHAKE_TIMEOUT` and by the bytes the caller has to send through
  Tor. At 120 streams a minute that would be 2.6 s of processor time a
  minute, 4.4 percent of one core, if every stream sent 64 events; no
  stream rate is enforced, so the bound is how fast Tor brings them.
- The invitation capability is looked at only inside a ContactRequest,
  after a complete handshake and the verification of the initiator's
  log. A holder of a card who tries capabilities pays a full handshake
  with its pages and one request per attempt, and is bounded by the
  budget for unknown sessions; a capability has 128 bits and is not
  found by trying. Every attempt is answered with the same Close.
- Until message 4 the responder verifies no signature and does no work
  proportional to anything in a message: the checks of section 4.4 use
  nothing it holds. After message 4 its work is proportional to the
  number of events in the pages, at most 64, and to nothing else the
  caller chose.

### 11.2 Cost of the Tor adapter

Measured on the development machine of section 11.1 with a throwaway
program that is not in the repository: release build, the SOCKS and
control servers in a separate process so that only Monolith's own
allocations are counted, after one warm-up of the runtime. The machine was
busy with other work at the time, so the times give the order of
magnitude only.

| What | Allocations | Peak heap | Time |
| --- | --- | --- | --- |
| Parsing and interpreting a `PROTOCOLINFO` reply (133 bytes) | 13 | 2.3 KiB | 1.4 us |
| Parsing and interpreting an `ADD_ONION` reply (196 bytes) | 10 | 2.4 KiB | 37 us, most of it the key checks of the ServiceID |
| Decoding a SOCKS CONNECT reply | 0 | 0 | 15 ns |
| A SOCKS negotiation to an onion service | 10 | 256 bytes | |
| A status query: control connection, SAFECOOKIE, two GETINFO, SOCKS greeting | 40 | 2.7 KiB | |
| A publication | 41 | 2.8 KiB; 1.2 KiB held while the service is published | |
| `close` with `DEL_ONION` | 5 | 1.4 KiB | |
| An accepted inbound socket before its handshake | 2 | registration only; the stream value is 32 bytes | |

What a peer can make Monolith hold, by the bounds rather than by the
measurements:

- A control reply is at most `MAX_CONTROL_REPLY_LEN`, 4096 bytes, in
  lines of at most `MAX_CONTROL_LINE_LEN`; the parser's line buffer is
  allocated once per connection at 1028 bytes. A SOCKS reply is read into
  a fixed 262-byte array on the stack. Only Tor, not a peer, sends either.
- Inbound streams that have not authenticated: at most
  `MAX_INBOUND_HANDSHAKES`, 16, each with its socket, its task and a
  pending handshake of at most `PENDING_HANDSHAKE_BYTES` (section 11.1). A stream beyond that
  is closed at once, and the accept loop pauses for `ACCEPT_BACKOFF`.
- Outbound SOCKS negotiations: at most `MAX_CONCURRENT_DIALS`, 4.
- Control connections: one per published service, held while it is
  published, and one per status query while it runs. They are made by the
  local side, never by a peer.
- An authenticated session's link reads into one 4096-byte buffer and reads
  again only when the session has taken it.

## 12. What the limits do not prevent

An attacker who knows the Onion Service address can keep the handshake
budget full. Legitimate inbound connections then get through only when
they find a free slot, until the flood stops; dials of this side are not
affected (section 5). Tor's proof-of-work defense, where it is active, and the cap on
streams per circuit act before Monolith sees a stream; see
`docs/TOR_INTEGRATION.md`. Monolith does not claim to defeat targeted denial
of service against an Onion Service.

Since Phase 3 the network layer of the core enforces the budgets for
inbound handshakes (the accept loop), unknown sessions (`link::answer`
closes a stranger for whom no slot is free, and a link gives its slot back
when it ends) and dials (`link::dial` waits for a slot) with semaphores,
and every deadline of section 4: handshake, frame write, frame read,
idle, the unknown-session limits and the age limit. An outbound session
never takes a slot for strangers: a dial sends message 3, and makes a
session, only to a peer that stands for a contact (`PROTOCOL.md` section
4.4).
An accept loop survives listener errors such as too many open files: it
pauses for `ACCEPT_BACKOFF` and goes on while the service is published.
Phase 4 adds the policies that need contacts: closing the oldest silent
stranger for a new one and the contact session budget, per identity and
for the process. Phase 7 adds the rates of contacts (section 6).
Closing the oldest handshake for a new one is not implemented yet, and
the rates of streams and strangers are not enforced: a stream that finds
the handshake budget full is closed and the accept loop pauses for
`ACCEPT_BACKOFF`. The
session layer enforces what belongs to one stream: the message sizes, the
handshake timeout, the frame ceiling of the state, and the session limits
of section 3.

An attacker who also holds a contact card can complete handshakes with
throwaway identities, each with a log of its own made once, compete with
real strangers for the budget for strangers, make the responder verify
up to 64 events a connection (section 11.1), and fill the share of the pending-request queue that requests
without a capability have (section 5). Real requests without a
capability are then dropped until the user handles the queue; requests
that carry an invitation have shares of their own. Sessions with
identities the user holds as accepted or requested are counted
separately and are not affected. The remedy is to change the Onion
Service, after which the leaked card names an endpoint that does not
answer.

A contact can fill its conversation, `MAX_CONVERSATION_STORE_LEN`, and
several contacts the whole message store. Messages that do not fit are
not taken in and not acknowledged: their senders keep them and try again
later, and the user is told (`Event::MessageRefused`). Room is made only
by the user deleting conversations; nothing stored is dropped by itself.
Since Phase 7 the rates of section 6 bound how fast a contact does so.

Every message taken in rewrites the whole message store (`STORAGE.md`
section 5), up to `MAX_MESSAGE_STORE_FILE_LEN`, 16 MiB, encrypted, and is
acknowledged only once that write is done; a session takes its messages
in one at a time. One contact can so cause one write of the store per
message: after a burst of 60, at most 5 a second at `CHAT_MESSAGE_RATE`,
about 80 MiB of writes a second with a full store, until its
conversation is full. A message takes at least 36 bytes of it
(`ENTRY_OVERHEAD_LEN` and one byte of text), so that is at most about
116 000 writes, about 1.8 TiB with a full store, over six and a half
hours at the rate; what it sends past that is refused and costs no
write. Writes do not add up across contacts: a change made while a write
is under way is carried by the next one, so however many contacts send,
the store is written back to back at most, as fast as the disk takes
it. An EndpointUpdate that brings a newer credential or log writes the vault the same
way, within `CONTROL_MESSAGE_RATE`. The rates bound how fast a contact
writes; they do not make a write cheaper. A store that writes only what
changed (an append-only log, `DESIGN_QUESTIONS.md` 12.3) would, and is a
redesign of the store left for later (P7-9). Blocking the contact stops
it at once.

Whoever copied a contact's current authority keys, without its active
transport keys, can sign credentials that state other transport keys and
make sessions that present them. It cannot extend the identity's log
past the head: that needs the recovery kit (the second event it can sign
at the head is a matter of the log, `PROTOCOL.md` section 16.5, not of
these limits). Each is a session of a pending successor
(`PROTOCOL.md` section 6.2), counted with the strangers, so it competes
for `MAX_UNKNOWN_SESSIONS` and not for the room of the contact, and each
replaces at most the one pending credential held for that contact.

## 13. File transfers (Phase 8)

The limits of file transfer between accepted contacts
(`adr/0013-file-transfer.md`, `adr/0014-transfer-staging.md`). All are
local except `FILE_WINDOW_CHUNKS` and the chunk size, which both ends of a
session have to agree on. Every limit is checked before anything changes:
before a record is made, a blob is created or a byte is staged. A declared
size never causes an allocation; disk is reserved only after the user
accepted, and within the quotas below.

### 13.1 Memory

| Item | Bound |
| --- | --- |
| A chunk in flight | one frame: `MAX_FILE_CHUNK_LEN`, 64490 bytes, in a frame of at most `MAX_FRAME_CIPHERTEXT_LEN` |
| Staging a file | one segment buffer at a time, 64490 bytes plus its tag, and the hash state; neither side holds a whole file |
| Files staged or saved at a time | `MAX_STAGING_JOBS`, 1 |
| Ended identifiers per session | `MAX_ENDED_TRANSFER_IDS`, 64 |
| Ephemeral installation | the file is staged in memory, in the same format: the declared sizes of both directions together are at most `MAX_EPHEMERAL_STAGED_BYTES`, 256 MiB; each segment buffer is allocated, fallibly, when it is written |

The 256 MiB of an ephemeral installation is memory the peer can fill, but
only with what the user accepted or offered, up to that sum. It is not
counted in the total of section 11.

### 13.2 Disk and records

| Constant | Value | What it bounds |
| --- | --- | --- |
| `MAX_TRANSFER_SIZE` | 256 MiB | One file, sent or accepted. An offer above it is answered with FileReject and leaves no record. |
| `MAX_STAGED_OUTGOING_BYTES` | 1 GiB | Declared sizes of outgoing transfers not finished, per installation. |
| `MAX_STAGED_INCOMING_BYTES` | 1 GiB | Declared sizes of incoming transfers accepted, per installation. A complete one counts until the user saves or removes it. |
| `FILE_FREE_SPACE_MARGIN` | 64 MiB | Space every reservation leaves free: at least what the stores need to be written once more (16 + 1 + 16 MiB). |
| `MAX_TRANSFER_RECORDS_PER_CONTACT` | 16 | Records of one contact, ended ones included. |
| `MAX_TRANSFER_RECORDS` | 256 | Records of the installation. |
| `MAX_TRANSFER_STORE_FILE_LEN` | 1 MiB | The transfer store file. |
| `MAX_PENDING_FILE_OFFERS_PER_CONTACT` | 4 | Incoming offers waiting for the user, per contact. |
| `MAX_PENDING_FILE_OFFERS` | 16 | The same, per local identity. |
| `MAX_ACTIVE_TRANSFERS_PER_CONTACT` | 2 | Incoming transfers accepted and not complete, per contact. |
| `MAX_ACTIVE_TRANSFERS` | 4 | The same, per local identity. |
| `MAX_WAITING_OFFERS_PER_CONTACT` | 4 | Outgoing transfers not yet accepted, cancellations not yet told included, per contact. |
| `MAX_WAITING_OFFERS` | 16 | The same, per local identity. |

Enforcement is in `crate::transfers`, which holds the state of the
installation under one lock and checks each limit before it changes a
record. What an offer that is over a limit gets:

- Over `MAX_TRANSFER_SIZE` or `MAX_PENDING_FILE_OFFERS_PER_CONTACT`:
  FileReject, no record. The same offer gets the same answer every time.
- Over `MAX_PENDING_FILE_OFFERS`, `MAX_TRANSFER_RECORDS_PER_CONTACT` or
  `MAX_TRANSFER_RECORDS`: no answer and no record. The offerer repeats the
  offer on a later session.
- Acceptance by the user needs room in `MAX_STAGED_INCOMING_BYTES`, a free
  place among the active transfers, and the whole blob reserved on disk with
  `FILE_FREE_SPACE_MARGIN` left over. If any is missing the offer stays
  pending and the interface says why. An accepted transfer is never removed
  to make room for another.
- The offerer never refuses an acceptance because of its own limits; the
  limits of active transfers bind the side that accepts.

To make room among records, the store removes, oldest first: an ended
outgoing record; then an ended incoming record that ended more than
`TRANSFER_STALL_LIMIT` plus a day ago; then an ended incoming record
whose final answer the peer is known to have read. A record of a transfer
that is not ended, and one that says the peer is not known to have read a
decision or a cancellation, is never removed for this. If nothing can go,
an offer leaves no record and a file the user would send is refused with a
message that the list of transfers is full.

A blob is reserved at its full length when it is created, so the disk
needed by a transfer is known when it is accepted. A blob is
`32 + k * (40 + L)` bytes for k segments of L = 64490 bytes. The staged
copy is a second copy of the file, besides the place where it is saved.

### 13.3 Time

| Constant | Value | What it bounds |
| --- | --- | --- |
| `FILE_OFFER_TIMEOUT` | 24 hours | An incoming offer the user has not decided. Then the record is expired and the next offer of it gets FileReject. |
| `TRANSFER_STALL_LIMIT` | 7 days | A transfer that made no progress for this long fails, on either side. |
| `ENDED_TRANSFER_RETENTION` | 14 days | How long the record of an ended incoming transfer is kept, so that an offer repeated after a lost answer finds it. Above `TRANSFER_STALL_LIMIT`, so a receiver holds the record of any transfer an offerer may still offer. |
| `TRANSFER_PROGRESS_BYTES` | 4 MiB | Growth of a durable offset that counts as progress. A contact can reset the delays of the scheduler at most `size / TRANSFER_PROGRESS_BYTES` times per transfer, 64 for the largest file. |
| `TRANSFER_PROGRESS_RECORD_INTERVAL` | 1 hour | At most one write of the transfer store per transfer for its stall deadline. |
| `TRANSFER_HOLD` | 10 min | How long a receiver holds a transfer after a write of its blob failed for a full disk or a file held by another process. During the hold its offers are answered with nothing and it makes no dial. The user may resume it sooner. |
| `FILE_PROGRESS_CHUNKS` | 2 | Chunks made durable between two acknowledgements of a receiver. |
| `FILE_PROGRESS_INTERVAL` | 30 s | Longest time between two acknowledgements while data arrives; well below `IDLE_TIMEOUT`. |
| `TRANSFER_UNOFFERED_SESSIONS` | 3 | Sessions in a row on which the offerer did not offer an accepted transfer, after which the receiver fails it. |
| `TRANSFER_GRACE` | 60 s | Reading time a session must have spent as the only one of the contact to count for the rule above. Below `SESSION_LINGER`. |
| `MIN_TRANSFER_THROUGHPUT` | 10 KB/s | The floor the window is sized for. |

A session is not idle while a transfer on it made progress (a chunk read
or written, an offset acknowledged) within the last `SESSION_LINGER`.
Discarded messages are not activity.

### 13.4 Sessions and dials

The reconnect schedule of section 7 is unchanged: `RECONNECT_DELAY_INITIAL`
10 s, doubled after each failure up to `RECONNECT_DELAY_MAX` 30 min, each
delay multiplied by a random factor of 50 percent either way
(`RECONNECT_JITTER_PERCENT`), and reset after a session stayed up for
`RECONNECT_RESET_AFTER`. What Phase 8 adds is when a contact is dialed.

- The scheduler of a contact runs while a transfer needs a session. On the
  offerer: an offer not yet read, a transfer being sent, a cancellation not
  yet read. On the receiver: a transfer accepted and not complete, and a
  cancellation of its own not yet read.
- An offer waiting for the user, a rejection or an expiry not yet read, a
  final answer not yet read, and a transfer held after a failed write make
  no dial on either side. Cancelling or failing a transfer removes its
  claim.
- A dial made for transfers alone resets the delays only if the session
  brought progress to one of them, as `TRANSFER_PROGRESS_BYTES` defines
  it. Otherwise the delays keep growing, as after an acknowledgement
  timeout. A contact that accepts and then never sends, sends one chunk
  per session, or never answers, cannot make this side dial it every few
  minutes, which would tell it when this side is online. The test
  `a_dial_for_a_transfer_alone_that_brings_no_progress_is_repeated_with_growing_delays`
  covers this.
- An offer repeated, or an offset acknowledged again, is not progress.
- The offerer offers a transfer at most once per session, only on a
  session that is confirmed, is its preferred one for the contact and is
  the only one it has with the contact.
- A session ends at `MAX_SESSION_LIFETIME` whatever its transfers do.
  Transfers go on over the next session, from the offset the receiver
  holds.

### 13.5 Fairness

| Constant | Value | Notes |
| --- | --- | --- |
| `FILE_WINDOW_CHUNKS` | 4 | Chunks the offerer may have written beyond the last offset the receiver acknowledged on the session: about 252 KiB. With the window full it writes no chunk until a FileAccept moves the offset. |
| `MAX_READ_AHEAD` | 129060 bytes, two of the largest frames | What a session reads from its stream while a frame it writes waits for room. Local. |

The window is an obligation of the sender. The receiver does not end a
session for a chunk beyond it, because it cannot know which of its
acknowledgements the sender had read when it wrote the chunk: a check
against the last FileAccept it wrote would catch some breaches and prove
none. What the receiver checks bounds what a sender that ignores the window
gets:

- the length and the place of every chunk;
- nothing beyond the declared size: a chunk beyond it is a violation and
  ends the session;
- nothing staged beyond the blob reserved at acceptance;
- each chunk written before the next frame is read, so that the receiver's
  own writes go out between chunks.

A sender that ignores the window makes the receiver stage no more than the
declared size, which the user accepted and which is reserved already. It
gains speed in its own direction of the session and nothing else. A
sender that resumes from another offset than the one it was given puts
chunks of the right length in the wrong place; this shows at FileComplete
as a digest that does not match. The cost of that fault is bandwidth,
staging and one pass of hashing over the declared size, never a wrong file.
The test
`a_sender_that_ignores_the_window_stages_no_more_than_the_file_and_holds_up_no_chat`
covers the first case.

Order of writes in a session:

- Replies to what was read come first (Pong, MessageAck, file answers,
  FileAccept progress), then the head of the chat queue, then decisions
  and cancellations of the user, then offers at their pace, then at most
  one FileChunk.
- Before it writes a chunk the session task takes every complete frame
  that has arrived without waiting for one that has not. With transfers in
  both directions neither side stops reading.
- While a frame it writes waits for room in the stream, the session reads
  what the peer wrote, up to `MAX_READ_AHEAD` bytes, and takes no message
  from it; the receives that follow take it, in its order, before
  anything more is read. Without this, two sides that write at the same
  moment over a stream that holds less than their frames wait for each
  other until `FRAME_WRITE_TIMEOUT`, and may do so again on every session
  that follows (`STAGE5A_TRANSFER_RELIABILITY.md`). The limit holds a chunk and what
  can follow it before the task takes what arrived again. The memory is
  taken only while a write waits and goes back once the bytes were taken.
- A chat or control message waiting to be written goes out after at most
  one chunk, and waits behind at most the window. At `MIN_TRANSFER_THROUGHPUT`
  a full window takes about 26 s, below half of `MESSAGE_ACK_TIMEOUT`. The
  test `a_chat_message_waiting_while_chunks_go_out_is_written_after_at_most_one_chunk`
  covers it.
- One transfer per contact sends at a time, the oldest accepted first.
- The receiver writes each chunk before it reads the next frame, and
  reads no frame while it verifies a file.

Between contacts:

- No bucket is shared between contacts. A contact that is at its own limit
  is answered as section 13.2 says; its limit is not drawn from another
  contact's.
- A contact that floods chunks is bounded by the declared size of the
  transfer the user accepted, and the receiver reads a chunk only after it
  has written the one before. It holds up neither the chat nor the file of
  another contact. The test
  `a_contact_flooding_its_chunks_holds_up_neither_the_chat_nor_the_file_of_another`
  covers it.
- What a contact can make the receiver decrypt and hash is at most what it
  declared and the receiver accepted, once per transfer at completion, plus
  one pass over an accepted blob after each start of the installation. A
  digest mismatch fails the transfer for good.
- Offers above the pending limit of a contact are answered with FileReject
  and leave no record
  (`offers_above_the_pending_limit_of_a_contact_are_rejected_without_a_record`).
- Through lost sessions, repeated offers and a full disk, a receiver keeps
  one record and at most one staged file for what it accepted, never more
  bytes than the size, and neither writes nor dials more than a few times
  an hour while nothing can be written or no sender can be reached
  (`a_receiver_stays_bounded_through_lost_sessions_repeated_offers_and_a_full_disk`).

### 13.6 What the limits of transfers do not prevent

- Contacts can fill the pending offers of the identity
  (`MAX_PENDING_FILE_OFFERS`, 16) or the records of the installation, and so
  keep other offers from being taken in; those are answered with nothing
  and repeated by their senders. Blocking a contact cancels its transfers
  and removes their staged data.
- The user can be made to hold up to `MAX_STAGED_INCOMING_BYTES`, 1 GiB of
  disk, but only by accepting offers.
- A contact that accepts and then does not read holds an outgoing transfer
  and its staged copy until `TRANSFER_STALL_LIMIT`, 7 days, or until the
  user cancels it.
- Below `MIN_TRANSFER_THROUGHPUT` a chat acknowledgement can time out and
  end the session, which the transfer survives. Below about 25 KB/s a
  duplicate probe can wait behind the window past its timeout and close the
  session it probes, after which the transfer goes on over the other one.

## 14. Logs, pages and fetch (Monolith Protocol v1)

The limits that the key event log, the fetch and the initiator's pages
add (`PROTOCOL.md` sections 4.7, 8.8, 8.10, 8.11 and 16 to 18). The
sizes of the messages and structures are in sections 1 and 2. Every limit
is checked before anything is allocated or verified: a page is refused on
its length, suite, count and sequence numbers before a signature is
checked.

### 14.1 Counts and sizes (protocol)

| Constant | Value | What it bounds | Why |
| --- | --- | --- | --- |
| `MAX_PAGE_EVENTS` | 8 | Events in one page: 59578 bytes at most (10 + 7446 x 8). | The most one page makes a side verify is 8 composite signatures, 2.8 ms in the lab. Confirmed by the owner on 2026-12-07 (ADR 0019). |
| `MAX_UPDATE_EVENTS` | 7 | Events in the page of an EndpointUpdate: 52132 bytes at most, 57211 with the credential. | The credential (5079) and a page of 8 events (59578) would be 64657 bytes, more than `MAX_MESSAGE_BODY_LEN` (64508). A sender with more events sends the last 7; a receiver further behind asks for the rest with LogRequest (`PROTOCOL.md` section 8.8). Set by the owner on 2026-12-07 (ADR 0019). |
| `MAX_EVENTS_PER_CONNECTION` | 64 | Events one side takes from one connection before its session is confirmed (fetch answers, the pages after message 4, the pages for a device behind its log), repeated events included: 8 pages, 476624 bytes of pages, about 477 KB. | A side that starts from nothing and asks again with one event of overlap takes 57 new events (8 + 7 x 7). It bounds the work to about 20 ms (19.6 ms in the lab for 64 taken and 57 verified) and the memory to about 534 KiB. Beyond it a fetching initiator ends the stream, a responder reads at most 8 pages after message 4, and a restoring initiator connects again. |
| `MAX_EVENTS_PER_SESSION` | 64 | Events one side takes on one confirmed session, from EndpointUpdate pages and LogPage answers, repeated events included, counted from 0 when the session is confirmed. | Kept apart from the count before confirmation: an initiator whose log has 64 events or more fills that count in every handshake, and must still be able to send an EndpointUpdate. It bounds the work of a session to 64 composite verifications of events, about 20 ms. Beyond it a side sends no more LogRequest, and ends the session with Close on an EndpointUpdate whose page would pass it. |
| `MAX_FETCH_REQUESTS_PER_STREAM` | 8 | Fetch answers on one stream. The next 56 bytes are taken as the start of message 1 without a check. | The limit of a connection before admission, 64 events, in pages of 8. At most 8 x 64693 = 517544 bytes of answers a stream. |
| `MAX_LOG_REQUESTS_PER_SESSION` | 8 | LogRequest messages one side sends on one session, one outstanding at a time. A ninth is a violation. | `MAX_EVENTS_PER_SESSION` in pages of 8. The events of EndpointUpdate count against the same 64, so with an EndpointUpdate page the requests that can still be answered are fewer. |
| pages after message 4 | 8 | Pages the initiator sends, and the responder reads, after message 4: at most 64 events. The count of the first page gives their number; every later page carries the same count. | The initiator's log is a function of its own log alone (`PROTOCOL.md` section 4.7). |
| length of a log | none | Nothing bounds the number of events of a log. The sequence number is 64 bits, and one that would pass 2^64 - 1 is invalid. | A verifier checks one event at a time from a state of 2088 bytes (identity, sequence number and digest of the head, authority keys, commitment to the rotation keys). What bounds the work is the page and the connection, not the life of the identity. |
| fetch answer, amplification | 64693 bytes for 56 | Largest answer, its length field included, for one request, inside Tor, towards holders of the card only: a factor of 1155. | A page of 8 events (59578), the credential (5079), the salt (16), the tag (16) and the length field (4): 5121 + 7446 x 8 + 4 = 64693. |

All of these are part of the wire protocol. The sizes of the recovery
kit, the card and its text form (109 bytes and 58 characters; 145 and 161
bytes; 242 and 268 characters) are in section 2.

### 14.2 Time (local)

`HANDSHAKE_TIMEOUT`, `FETCH_TIMEOUT` and their stages are rows of section
4. They were set at Stage 3 (`PROTOCOL.md` section 21, P13, decided by the
owner on 2026-12-17); what follows is the reasoning, and what Stage 5
measures. Figures are arithmetic at the floor unless they say measured.

`FETCH_TIMEOUT`. A fetch is at most 8 round trips and,
at the limit, 517544 bytes of answers; a first contact with a log of one
event is one round trip of 12571 bytes. On the private Tor network a
first contact, fetch included, took a median of 306 ms and at most 392 ms
to the end of the handshake (20 runs, 37334 bytes, the design before ADR
0017, `research/pq-lab/results/tor-chutney-v2.csv`). The round trip of
an onion service on the public network was reported at a median of about
430 ms in November 2026 (`IMPLEMENTATION_PLAN.md` appendix, not measured
here), so 8 round trips take about 3.4 s. At the throughput floor of file
transfer, `MIN_TRANSFER_THROUGHPUT` of 10 KB/s (section 13.3), the 517544
bytes of a full fetch would take 52 s: more than 30 s, which holds 4 full
answers at the floor. A fetch that
ends at the timeout is not lost, because an initiator keeps what it
verified and goes on at the next connection (`PROTOCOL.md` section 18.4).
The value is also the time a stream may hold a handshake slot before the
handshake starts. A shorter value pins slots less and loses more fetches
of long logs.

`HANDSHAKE_TIMEOUT`. The value was chosen for three
messages of 331 bytes. It now covers four messages, which are 14840 bytes,
and on the responder the pages the initiator sends after message 4, which
`PROTOCOL.md` section 4.5 counts inside it. What the repository has:

- Bytes: a connection with the initiator's log of 1 event is 22312 bytes
  in the lab and 23048 with padding; with 8 events, 74434 and about
  75.3 KB; with 64 events, at most about 498 KB (section 11.1). A log
  has one event more than the identity has rotations, so an identity
  that never rotated sends one.
- Time across the private Tor network, in the design before ADR 0017
  (`tor-chutney-v2.csv` and `tor-chutney-run2.csv`, 20 handshakes each,
  medians, round trip about 50 ms): 9761 bytes, 112 ms (at most 157 ms);
  17055 bytes, 163 ms (at most 205 ms); 37334 bytes with the fetch,
  306 ms (at most 392 ms). A reconnection of the current design, about
  20 KB, was not measured there; the nearest rows are the 17055 bytes
  above. Nothing was measured for a connection with 8 pages, or on the
  public network. `IMPLEMENTATION_PLAN.md` says that Stage 5 measures the
  design across the private network.
- Arithmetic, not measurement: two round trips of 430 ms are 0.9 s. At the
  10 KB/s floor of section 13.3, 23 KB take 2.3 s, 75.3 KB take 7.5 s and
  498 KB take 50 s. So 30 s holds at the floor for logs of 37 events or
  fewer, and not for a log of 64 events. The responder keeps nothing of an
  initiator it has not authenticated (`PROTOCOL.md` section 4.7), so such
  an initiator on a slow circuit fails at every attempt.

The decision: a deadline by stages, under an absolute maximum. The
first stage is 30 s for the handshake and for the first fetch answer, as
before, so a log of up to 8 events and a fetch of one answer change
nothing. Each page that is complete, valid and the one due adds 6 s for
the next, and each fetch answer that asks for another adds 7 s, counted
from the same start on a monotonic clock:

| Log, events | Bytes | Pages | At the floor | Deadline | Slowest speed that passes |
| --- | --- | --- | --- | --- | --- |
| 1 | 23050 | 1 | 3.2 s | 30 s | 0.8 KB/s |
| 8 | 75274 | 1 | 8.4 s | 30 s | 2.6 KB/s |
| 37 | 294482 | 5 | 30.3 s | 54 s | 5.5 KB/s |
| 64 | 498312 | 8 | 50.7 s | 72 s | 7.0 KB/s |

| Fetch, events | Answers | Bytes | At the floor | Deadline |
| --- | --- | --- | --- | --- |
| 1 | 1 | 12627 | 1.7 s | 30 s |
| 8 | 1 | 64749 | 6.9 s | 30 s |
| 37 | 6 | 343818 | 37.0 s | 65 s |
| 57 or more | 8 | 517992 | 55.2 s | 79 s |

Bytes are with padding; the times include round trips of 430 ms. At every
stage about 20 s are left at the floor, and with round trips of 2 s the
longest log takes 53.8 s and the longest fetch 67.8 s, both inside.

The alternatives, and why not: 30 s fixed fails a log of 64 events at the
floor on every attempt, since the responder keeps nothing of an initiator
it has not authenticated; 72 s fixed lets a peer that sends a valid
message 1 and then nothing hold a slot 72 s; a deadline grown at once
from the count of the first page buys 72 s with one page; a deadline that
restarts per page lets one connection last up to 240 s.

What it costs. A peer that sends nothing valid holds a slot 30 s, as
before; to hold it longer it has to complete the handshake and send
signed events, a full page every 6 s. A holder of the card can hold a slot
with a fetch for up to 79 s and then 72 s more, 151 s, against 60 s before:
the flood of section 12 is no different in kind, as 16 streams every 30 s
already keep the slots full. Memory per slot is what it was (section
14.3), held up to 72 s. The initiator, whose last write ends when its
bytes are with the local Tor, waits for the responder 20 s more than the
time its pages may still need, 6 s each (section 4).

`SESSION_CLOSE_GRACE` is unchanged: both sides count the age of a session
from message 4, which is within the first stage whatever the log, so the
two clocks are at most 30 s apart and `HANDSHAKE_TIMEOUT` plus
`FRAME_WRITE_TIMEOUT` is 90 s, under 120 s. Constant assertions in
`monolith-protocol/src/v1/limits.rs` keep these relations, and the
session crate tests every stage with a clock of its own
(`v1/product/stages.rs`). Measured across the private Tor network at
Stage 5.

`FRAME_READ_TIMEOUT` and `FRAME_WRITE_TIMEOUT` apply to the pages as to
every frame; the handshake deadline is the tighter of the two.

### 14.3 Budgets and memory (local)

Fetch answers. A stream that fetches holds one of the
`MAX_INBOUND_HANDSHAKES` slots from its start, as every stream that is
not yet authenticated does, and the fetch has no budget of its own
(`PROTOCOL.md` section 18.5). The bounds are the 16 slots,
`MAX_FETCH_TIMEOUT`, 8 answers a stream and 64693 bytes an answer: about 8.3
MB for 16 streams at most. Fetching peers share the slots with every
other stream that is not yet authenticated, as section 12 describes for
a flood; they do not touch `MAX_UNKNOWN_SESSIONS` or
`MAX_CONTACT_SESSIONS`. The cost of an answer is in section 11.1:
0.003 ms to refuse a request, 0.011 ms to answer one with a page of 1
event, and not yet measured for a page of 8.

Events taken per connection and per session. Two counts, kept apart
(`PROTOCOL.md` section 17.4). `MAX_EVENTS_PER_CONNECTION` counts the
events a side takes on one stream before its session is confirmed: fetch
answers, the initiator's pages in `LogExchange` and the pages for a
device behind its log. `MAX_EVENTS_PER_SESSION` counts those it takes on
the confirmed session: EndpointUpdate pages and LogPage answers. Both
include repeated events, and each stops at 64 as section 14.1 says. One
count for both would not do: an initiator whose log has 64 events or
more fills it in every handshake, and its contacts could then never take
its EndpointUpdate. The work of a connection is at most 64 composite
verifications of events and one credential before admission, about 22
ms, and as much again on the session; a session that would pass its
count ends with Close and the next one starts from 0.

Memory held for a stranger's log. A responder that reads the pages of an
initiator it holds nothing of keeps the verified log, at most 64 events
of 7478 bytes with their digests, 478592 bytes, in memory with the session
and not in the stores (`PROTOCOL.md` section 4.7). It holds it as follows:

| Where | Bytes each | Held |
| --- | --- | --- |
| while the pages are read, in a handshake slot | 534 KiB peak in the lab (the figure of a side following a log; the responder's own is not yet measured) | up to `MAX_HANDSHAKE_TIMEOUT`, 72 s; 16 slots, 8.3 MiB |
| with an unconfirmed session of a stranger | 478592 | up to `UNKNOWN_FIRST_MESSAGE_TIMEOUT`, 10 s, then until a request is queued or dropped; 4 held and 4 evicted still draining, 3.7 MiB |
| in a queued request | 478592 | until the user accepts, declines or blocks it; `MAX_PENDING_CONTACT_REQUESTS`, 32, so 14.6 MiB for one identity, 116.8 MiB for the 256 of 8 identities |

The queue is the only one of these that is not bounded in time. It is
bounded by the count, 32 requests and 8 for one capability, and by
`MAX_QUEUED_REQUEST_LOG_BYTES`, 4 MiB of logs for one local identity
(P14, decided by the owner on 2026-12-17): 32 requests with logs of up to
17 events, or 8 with logs of 64, and 32 MiB for 8 identities instead of
116.8 MiB. A queued request holds the whole log, as `PROTOCOL.md` section
12 says; one whose log does not fit is refused as one that finds the
queue full. A request that is dropped frees its log at once, and an
accepted one stores it in the contact record (`PROTOCOL.md` section 16.3).

`PENDING_HANDSHAKE_BYTES`, the state of a pending inbound handshake, is
not yet measured on the product, where it is 400 bytes inline and an
uncounted part on the heap. The lab holds 15.3 KiB on the heap for one
state waiting
for message 3, with each state holding its own copy of the responder's
keys, so that is an upper bound; 16 of them are 245 KiB at most. Nothing
sized by a peer is allocated for it: the messages are fixed arrays.

### 14.4 Storage held for logs

Decided by the owner on 2026-12-17 (`PROTOCOL.md` section 21, P14): the
logs of the contacts are kept in the vault, with explicit quotas. One
file, written whole and replaced atomically, keeps a contact's events,
its credentials and its marks in the one durable write that
`PROTOCOL.md` sections 11.4 and 17.2 require, and a copy of that file
stays a complete backup (`STORAGE.md` section 7). A dedicated encrypted
archive was considered: it needs the same quotas, adds a format, a write
job, the states a crash leaves between two files and a backup of two
files, and with the logs alone in it the credentials could not change in
the same write as the events.

What a contact takes. The vault keeps events as they are, 7446 bytes,
and verifies them again when it is opened, so that only a valid log makes
a key state; digests and the head's state are not stored. With one event
and one credential a record is about 12.6 KB; three credentials and a
card waiting for its fetch bring it to about 22.9 KB. 1000 such contacts
of one event are about 12.6 MB, credentials 5.2 MB and logs 7.5 MB.

The quotas:

- `MAX_VAULT_FILE_LEN` is 32 MiB, so the payload is at most 32 MiB less
  64 KiB. The three stores together are 49 MiB, under
  `FILE_FREE_SPACE_MARGIN`.
- `VAULT_USER_RESERVE`, 4 MiB: a change that a peer causes (events, a
  credential) and a new contact (an accepted request, an imported card)
  are refused when the payload would pass 28 MiB less 64 KiB; the user's
  own changes (a rotation or abandonment of a local identity, a block, a
  removal, a decline, an invitation) may use the vault up to its end. A
  peer cannot leave the user unable to act.
- `MAX_STORED_EVENTS_PER_CONTACT`, 256 events (1.9 MB): a local quota of
  storage. The protocol sets no limit on the length of a log (PQ-13), and
  a later build can raise the quota with the same format.
- Every contact counts 7495 bytes more than its encoding, the room of one
  event, of the head of a log not kept and of the count of a head it
  showed a restoring identity (8 bytes, since payload version 4): the
  evidence of a second history, the mark of a log that did not fit or the
  head shown never needs room the contact was not given.

About 1460 contacts of one event fit within 28 MiB; with 1000 of them
there is room for about 1250 more events.

Beyond a quota. A longer log of a contact that is verified and does not
fit, by the quota of the contact or by the room left, is not kept, and
nothing else is lost:

- The log held stays whole. No event is dropped and no log is cut: the
  log held is a prefix of the log that was verified, as before.
- The record keeps the head of the log that did not fit, its count, its
  digest and whether it abandons the identity
  (`HeldIdentity::mark_not_kept`), inside the room the contact counts.
  Until the record holds a log that reaches that head it opens no
  session, is not dialed and takes no credential, since the keys of the
  log it holds may have been superseded; the user is told. A later log
  that fits is taken as any other and lifts the mark once it reaches the
  head.
- A log that abandons the identity and does not fit counts as its
  abandonment: the record opens no session again. The evidence of a
  second history is one event and is always kept: the record is marked in
  conflict as when there is room.
- Nothing is deleted: no contact, no event, no mark. Removing a contact
  stays the user's decision, which the reserve keeps possible.
- Nothing incomplete or unverified is kept: the mark records only what a
  verified log showed, and it can only close the record.
- For the local identities the user's own changes may use the whole
  vault; a rotation or abandonment that would not fit is refused before
  anything is signed, so that no signed event exists that the device
  could not keep (S77).

The state of a recovery on the device (payload version 4, Stage 4.1,
`STAGE4_1_RECOVERY.md` section 11) is the user's own:

- Each local identity counts 6243 bytes more, the state of version 4 at
  its largest but for the digests: the record of a recovery (the
  backup's credential, 5079 bytes, the head rotated from, `shown`, the
  round, the salt, and the lists of sheets and backups, at most 16 and
  32 entries, 261 bytes each), the record of a drop (531), the summary
  (7), the marks of the last backup (58) and the backup request (1).
  Like the change of transport keys, it is counted whether it is there
  or not, so the rotation that ends a recovery (T4) needs room only for
  its event, and that room is checked before anything is signed: a vault
  without it refuses the recovery as it refuses a move.
- Each contact counts 9 bytes more: 8 in its reserve, for the count of a
  head it showed, and one byte of flags in its encoding.
- A digest of a removed contact, 32 bytes, is counted in the write that
  removes the contact's record, which frees more than it takes, so a
  deletion or a block never fails for want of room. There are never more
  digests than contacts waiting at T4.
- The lists keep the most recent 16 sheets and 32 backups and count the
  earlier ones; the front ends say when a list is incomplete and by how
  many. Nothing of this state is cut to make room, and a contact added is
  refused at 28 MiB less 64 KiB as before.

The quotas are local and can be raised by a later build without a change
of the protocol: the format stores what fits, and the quota is checked
when a change is made, not when the vault is read.

The cost. The whole file is written at each change of the durable state,
not at each message. With a payload of 32 MiB less 64 KiB a write took
118 to 122 ms on the development machine (five writes, release build,
an SSD, 2026-12-17; seal, write, flush and rename), and opening it took
147 ms with the floor of the key derivation, before the logs are
verified. Verifying a log costs about 0.35 ms an event and 0.18 ms a
credential in the lab, about 1.4 s for a vault full of events. A write
holds about four copies of the payload in memory for its duration, about
130 MiB at the largest. On a slow USB stick at 10 MB/s the largest vault
takes about 3.4 s to write. A vault of 50 contacts is about 0.7 MB and
takes a few milliseconds.

### 14.5 What the limits of logs do not prevent

- A holder of a card and a log of its own can make a responder verify 64
  events a connection (section 11.1) as often as it can send 477 KB
  through Tor, and cannot be told from a contact before the credential
  verifies; a responder that holds nothing of it does the same work as
  one that holds all.
- A card holder can fetch up to 8 answers of 64693 bytes a stream. A
  card is a bearer anchor of the identity (`PROTOCOL.md` section 11.3):
  anyone who has it can do this, and Monolith does not hide it.
- An initiator whose log is longer than 64 events is read in full and
  then refused by a responder that does not hold its earlier events
  (`PROTOCOL.md` section 4.7). That responder does the work of the
  pages and keeps nothing.
- An initiator behind its own log gets up to 64 events from a contact
  that holds the identity (`PROTOCOL.md` section 4.8), once per
  connection and only after it proved the transport keys of a credential
  of the identity.
