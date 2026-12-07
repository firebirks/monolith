# Threat model

Note (2026-12-05, ADR 0016): this document was written for the classical
baseline, the unreleased design that the product crates implement today;
where it says "version 1" it means that design. Monolith Protocol v1, the
protocol of the first public release, is the hybrid protocol of
`docs/hybrid/`. It revises the limits here on post-quantum security, key
rotation and revocation (`docs/hybrid/SECURITY.md`); the rest of this
model applies to both until the document is rewritten at Stage 1 of
`docs/hybrid/IMPLEMENTATION_PLAN.md`.

Status: draft for review. This document says who Monolith defends against,
how, and where it does not. Section 6 lists the limits. They are part of the
design, not footnotes.

Invariant numbers (S1 and so on) refer to `SECURITY_INVARIANTS.md`.

## 1. What is protected

- Message and file content between two contacts.
- The identity private key, the transport private key and the Onion
  Service private key.
- The contact list: who the user's contacts are, and that two given
  identities are contacts of each other.
- The separation of the local identities of one installation in the
  protocol: what one identity's peers can learn about the others (adversary
  S).
- The user's network location, to the extent Tor protects it.
- The integrity of local state: contacts, pinned keys, endpoint epochs.
- The availability of the application under hostile input, within stated
  bounds.

## 2. Assumptions

- The operating system, the user account and the hardware are not
  compromised. Any process running as the same user is trusted to the same
  degree as Monolith.
- Tor works as designed, within its own threat model. Monolith adds nothing
  to Tor's anonymity and must not subtract from it.
- The cryptographic primitives in `CRYPTOGRAPHY.md` are sound, and the
  implementations used are correct. The session layer is Noise XK through
  the `snow` library. The rules that bind its keys to Monolith identities
  (`CRYPTOGRAPHY.md` section 5.2) are Monolith's own composition and have
  had no external review.
- The user keeps the storage passphrase secret, and hands out or publishes
  contact cards over channels that suit their own situation.
- A peer is hostile until it has been bounded, parsed, validated,
  authenticated and authorized, in that order. An accepted contact is
  authenticated, not trusted.

## 3. Principles

    The peer controls bytes.
    The peer does not control our memory.
    The peer does not control our filesystem.
    The peer does not control our contact list.
    The peer does not control Tor.
    The peer does not control our GUI.
    The peer does not define its own identity.
    The peer does not make us contact third parties.

## 4. Adversaries

### A. Unknown peer who knows the onion address

Can open streams to the Onion Service and send arbitrary bytes.

With the address alone, and no contact card:

- It gets no reply at all. The first handshake message is authenticated
  under the responder's transport key and identity key, which are in the
  contact card and nowhere else. A first message made without them fails,
  and the stream is closed without a byte being sent. This is probing
  resistance, not access control: both keys are public data, and anyone who
  obtains a card, from the user or from someone the user gave it to, is
  past this point.
- It learns that something accepts connections at the address. That is
  inherent in running a service at a known address. Nothing in the
  exchange names the protocol. What it can observe is a service that
  takes 48 bytes and closes the stream, which is a behavior someone who
  knows Monolith can recognize.
- It costs the responder one X25519 operation per attempt, within the
  budget for unauthenticated streams (C).

With the contact card (address, identity key, transport key, possibly an
invitation):

- Its first message is answered. That tells it that the holder of the
  transport key is live at that address. The answer is 48 bytes that
  contain no signature and nothing it could show to a third party as
  evidence.
- It can complete the handshake with a card of its own, as an identity of
  its choice, and send one contact request (S7). It gets no profile, no
  contact information, and no signal of acceptance or rejection (S23).
- A request without a currently valid invitation is dropped in the default
  mode. The peer cannot tell, and it cannot tell either whether the
  capability it sent was never issued, was revoked or belongs to another
  card (PROTOCOL.md 12.3).
- A card the user published, in a directory or on a website, puts everyone
  who can obtain it in this position, with its capability. Taking the
  listing down does not take back the copies. Revoking the capability
  stops new requests that carry it, in invitation mode; it does not stop
  holders from connecting and seeing whether the endpoint is reachable.
- It cannot find out its standing. An identity that is unknown, blocked,
  declined or a deleted former contact gets the same messages in the same
  order, and there is no response that names a reason (PROTOCOL.md 12.1).
  This is about what is sent. Response times are not equalized and are not
  claimed to be.
- It cannot use the card to pose as the user: that needs the transport
  private key.

Residual: presence. Whoever holds the card can tell when the user is online
by connecting. See section 6.

### B. Malicious accepted contact

Can do everything a contact can: send messages and file offers within the
rate limits, see the profile the user shares, see when a session is up,
send an endpoint update.

- Cannot exceed the per-contact limits of what is stored; a message
  above them is refused. Above its message rates it is slowed, not cut
  off, and never slows another contact; a session it opens above
  `CONTACT_SESSION_RATE` is closed (since Phase 7). Each message it
  sends that is taken in rewrites the message store; the rate bounds
  how often (`RESOURCE_LIMITS.md` section 12).
- Cannot make a file arrive without acceptance (S13), choose where it is
  written (S14), or have it opened (S16). What it can try with file
  transfers, and what answers it, is in T.
- Cannot change its own pinned identity (S9), and cannot roll back its
  endpoint or its transport key: a card older than the active one, or one
  that states the retired key, is not accepted, in an update or in a
  handshake (S36).
- Cannot learn anything about other contacts (S24).
- Can sign an endpoint binding that names an Onion Service it does not
  control. Monolith will dial it after the user confirms; the handshake
  fails because that service does not hold the contact's transport key. The
  effect is connection attempts on the normal reconnect schedule to an
  address of the contact's choosing, through Tor, for as long as the user
  keeps the contact.
- Can keep, publish or forward everything it receives, including the user's
  contact card. Can record when the user is online.

Residual: everything a conversation partner can do by nature.

### C. Many Tor connections to the Onion Service

- Unauthenticated streams are limited in number and in time; the oldest is
  to be evicted for a new one (today a stream beyond the budget is closed
  at accept). All handshake messages are fixed-size: 48, 48 and 235
  bytes.
- Authenticated peers that are not contacts have a small budget of their
  own; when it is full, the oldest one that has not sent its message is
  closed for a newcomer (Phase 4). Contacts are never in it.
- What one stream can cost before it is authenticated is bounded: one
  X25519 operation for a first message that fails; two more operations,
  one key generation and one pending handshake for one that verifies,
  which needs the contact card; one signature verification after a valid
  third message. A pending handshake ends at `HANDSHAKE_TIMEOUT`.
- The inbound rate is not capped: before authentication nothing tells
  one peer from another, so a global cap would let one peer shut the
  contacts out (`RESOURCE_LIMITS.md` section 6); the handshake budget
  bounds what streams hold.
- Tor's proof-of-work defense and a per-circuit stream cap are requested
  where available.

Residual: a sustained flood can keep legitimate inbound connections out.
Outbound dials are unaffected, so a contact pair stays reachable if either
side's service is. An attacker who holds a contact card can also keep the
small budget for strangers busy, which shuts out other strangers' requests
but not contacts. Monolith does not prevent targeted denial of service
against an Onion Service.

### D. Malformed, truncated, duplicated, reordered or oversized frames

- Lengths are validated before reading (S10). The largest unit ever held is
  one frame (S26). Fields have explicit maxima (S11).
- Frames are authenticated in order; duplication or reordering fails
  authentication and ends the session.
- Truncation ends the session; a partial message is never acted on.
- Decoders cannot panic by construction of the lints and are fuzzed (S27).

### E. Replay

- Within a session: cipher nonces are counters. A frame that is repeated,
  dropped or reordered fails authentication and ends the session.
- Across sessions: every key of a session depends on a fresh ephemeral key
  of each side. A recorded handshake message does not fit another
  handshake, and a recorded frame does not decrypt in another session. A
  recorded first message gets an answer from a new responder, because it
  contains nothing of the responder's; whoever replays it cannot read the
  answer or continue.
- Chat messages resent after a reconnect are dropped by identifier. The
  record of identifiers is in memory unless history is enabled, so after a
  restart of the receiver a resent message can be delivered twice.
- An old contact card cannot replace a newer one (strictly increasing
  epoch), and presented in a handshake to a party that holds a newer one
  it does not open a contact session (S36). A newer card with a new key
  does not replace the active key either unless it came through the
  active key or the user confirmed it (S48).
- An invitation capability can be used by anyone who holds it, any number
  of times, until it is revoked. That is its definition: it is a reusable
  bearer capability that allows a contact request and authenticates
  nobody. Once a card is published, its capability is public. Revoking it
  affects new requests only, never an accepted contact (PROTOCOL.md 12.2,
  12.3).

### F. Identity or profile impersonation

- An identity is a key. In a signed contact card it vouches for a
  transport key, and a peer proves in the handshake that it holds that
  transport key. Nothing a peer claims about itself is believed (S20, S21).
- A card says that an identity vouches for a key. It does not say that the
  key holder is that identity. An identity that signs a card naming another
  party's transport key gets no session out of it: the responder puts its
  own identity key into the handshake, and the first message fails
  (`CRYPTOGRAPHY.md` section 5.2, rule F2, half A). On the local side a
  party can only be made from the local identity key, so local code cannot
  pair the user's transport key with someone else's card either (half B,
  S47).
- An endpoint that does not prove a known contact's pinned keys is a hard
  failure with a warning (S9). Monolith cannot tell an impostor from a
  contact that replaced its transport key, or from a service that is not
  Monolith at all, and says so.
- A stranger using a contact's display name is shown as an unknown identity
  with its own fingerprint. Names are not unique and are never matched.
- Out-of-band verification compares the fingerprint. Verified and
  merely-pinned contacts are visibly different.

Residual: a user who accepts a request because of its display name without
looking at the fingerprint has accepted a stranger. An attacker can grind
keys so that a fingerprint agrees with a victim's in some characters;
comparison must cover the whole fingerprint.

### G. Contact-list confusion

- Unknown peers cannot write to the contact store (S7).
- Stored records are typed; text from peers is an opaque value and cannot
  add, split or alter records (S28).
- Deleting a contact does not create trust in a later identity with the
  same name.

### H. Learning whether A communicates with B

As a third party on the network:

- There is no message that asks about another identity (S24) and no
  behavior that depends on a claimed identity. Duplicate-session logic
  looks only at authenticated sessions (S22), and the attacker cannot
  authenticate as B.
- An unknown peer is treated the same whatever contact sessions exist. The
  only state unknown peers share is the budget for strangers, and that
  depends on other strangers alone.
- There is no back-connection to an address supplied by a peer (S8).

As someone who took over A's Onion Service key but not A's transport key:
an initiator reveals its identity only after the responder proved that it
holds the transport key. The attacker sees that connections arrive, not
from whom, and what it records does not become readable if it obtains the
transport key later.

As a contact of both A and B: it sees when each is online. It does not see
their sessions with each other.

As an observer of Tor traffic: see L.

Residual: correlation of online times and traffic by parties who can
observe both ends is outside what Monolith can address.

### I. Hostile filenames, files, Unicode, links, metadata

- Filenames are validated display strings, never paths (S14).
- Text is validated, rendered as plain text, isolated for bidirectional
  layout, and subject to rendering limits (S15).
- Display names reject bidirectional controls and invisible characters.
- Links are text. Nothing is fetched, previewed or opened (S16, S29).
- No MIME type, timestamp, client name or other metadata is transmitted, so
  there is none to trust.

Residual: a received file can be malicious. Monolith does not make it safe
to open. Filenames and received files in Phase 8 are treated in T.

### J. Attacker with the storage medium but not the passphrase

- The vault is encrypted and authenticated; the key is derived with
  Argon2id, never below RFC 9106's second setting (64 MiB, 3 passes, 4
  lanes); the parameters are bounded when read, so a changed header can
  neither weaken a vault nor make an unlock allocate without bound. Every
  header byte is authenticated with the payload, which is padded to
  steps of 64 KiB (`STORAGE.md` section 3, implemented in Phase 4).
- The vault directory must belong to the user and be closed to others,
  and one process holds it at a time.
- Ephemeral mode leaves nothing.
- History is off unless enabled.

Residual: offline guessing, as slow as the KDF makes it, so a weak
passphrase is a weak vault; the default cost is provisional until it is
measured on the target platforms. File sizes and modification times are
visible. Saved files are plaintext. Rollback to an older copy is
undetectable. A changed passphrase keeps the vault key, so an old copy
of the vault with the passphrase it had opens the key of later ones; the
rekey operation that would end that is not implemented. No secure
deletion: a replaced vault file can remain on the medium until it is
overwritten.

### K. Compromised Tor relay

Within the Tor threat model. A relay sees no content: Onion Service traffic
is encrypted end to end by Tor and again by the session layer. A relay
cannot impersonate a peer; that would need the peer's transport key. Guards and
directory relays see what Tor lets them see.

### L. Observer capable of traffic timing or correlation

Not defended. Padding to 1 KiB hides the exact size of short messages and
keepalives are randomized, which removes some trivial signals. An adversary
watching both ends of a Tor connection can correlate them.

### M. Compromised peer endpoint

Everything shared with that peer is exposed, including what was sent
earlier and stored there. Forward secrecy protects past sessions against
later key theft on the wire; it does nothing for data at a compromised
endpoint.

### N. Resource exhaustion

Every queue, count, rate and timeout is bounded (`RESOURCE_LIMITS.md`,
S12). A declared size never causes an allocation. Since Phase 8 a declared
size does reserve disk space, but only after the user accepted the
transfer and within `MAX_STAGED_INCOMING_BYTES`
(`RESOURCE_LIMITS.md` section 13). Streaming paths apply
backpressure. Peer-influenced memory has a computed ceiling.

### O. Local processes and other machines on a private network

- Local processes can reach the loopback listener without Tor. They are
  treated as any unknown peer. This is why authentication is mandatory.
- On non-Qubes Whonix, Workstations that share a Gateway share a network
  segment. Monolith binds one address, closes connections that do not come
  from the Gateway address before exchanging a byte, and installs a
  firewall rule that accepts the port from the Gateway only
  (`PLATFORM_WHONIX.md` section 4.5). These measures are untested. They
  stop an unprivileged process in another Workstation. They do not stop a
  compromised Workstation with root that impersonates the Gateway on the
  shared segment: it reaches the handshake as an unknown peer and, if it
  holds the user's contact card, can confirm that the identity runs on that
  virtual machine. Qubes-Whonix or a Gateway of its own closes this;
  Monolith cannot.
- File permissions keep other users out of the data directory.
- A process of the same user is inside the trust boundary (section 2).
- The Tor control endpoint is the one the user configured, a loopback
  address or a local socket, and so is the cookie file. A local process
  that took a TCP control port while Tor was down could otherwise act as
  Tor: name a cookie file it wrote itself, pass SAFECOOKIE for it, receive
  an existing onion key and hand back a service of its own. Monolith
  therefore reads only the configured cookie file, refuses an endpoint
  that names another (on Windows, where a file is named without case, a
  name that differs only in the case of ASCII letters is the same file),
  and refuses a cookie file that its group or others
  can write or that is not a regular file. Such a process cannot then
  prove knowledge of the real cookie and gets nothing beyond
  `PROTOCOLINFO`; it can still refuse service. Left over: a process that
  holds the configured TCP port while the real Tor listens elsewhere
  could relay the SAFECOOKIE exchange to that Tor and sit in the middle.
  The Unix socket of a system Tor, in a directory only Tor can write, is
  not open to this, and is the default. COOKIE authentication, which would
  send the contents of any named file, is not implemented.
  `--control-auth trusted-filter` takes whatever listens on the endpoint
  for Tor; it is meant for the platform adapters whose access control
  makes that true, and the CLI warns when it is used.
- The SOCKS endpoint is also the configured local one. A process that took
  it instead of Tor receives the onion name of each dial and the isolation
  token, and could relay the stream; the handshake then still fails unless
  the stream reaches the holder of the peer's transport key. Every queued
  message and every retry is a dial, so over time that process learns the
  user's contacts. A system Tor holds its port for as long as the system
  runs. Tor Browser, the default Tor on Windows, holds it only while it is
  open, and a stopped Tor anywhere frees it; loopback ports belong to the
  whole machine, so any local account can then take it. The desktop client
  therefore turns on the listener check (`SocksProof::ControlListeners`):
  a dial reaches the SOCKS endpoint only after the control endpoint passed
  SAFECOOKIE and Tor listed that SOCKS endpoint in
  `GETINFO net/listeners/socks`, in a proof at most 30 seconds old
  (`SOCKS_PROOF_LIFETIME`). A process without the cookie cannot pass
  SAFECOOKIE, and Tor does not list a port it does not hold, so a taken
  port gets nothing, not even a greeting; messages wait instead. A failed
  dial, a status query that finds either endpoint failing, and the loss of
  the control connection of a published service end a proof at once.
  Left over: a process that takes the port after Tor exits, while a proof
  still counts and before Monolith has seen any of these failures,
  receives the dials of that moment, for 30 seconds at most. While a
  service is published, Tor's exit closes its control connection, which
  ends the proof as soon as Monolith sees it. A process in the middle of
  the control connection, as in the previous point, could also forge the
  list. The check is off in the CLI, and on Tails and Whonix, where the
  platform's Tor holds the port for as long as the system runs and the
  control endpoint is an onion-grater filter that answers authentication
  itself.

### P. Compromised Monolith process

If a bug gives an attacker control of the process, the keys in memory are
lost. What the attacker can then do to Tor is limited to what the
platform's control port filter allows (S6). On Tails that is creating Onion
Services that point at one local port. On Whonix it is whatever the
Gateway's merged profile allows, to which Monolith's profile adds the same
thing for the Workstation's own port. On other Linux systems there is no
such limit.

### Q. Someone who obtained one private key of an identity

An identity has three keys with three jobs (`CRYPTOGRAPHY.md` section 3).
What each of them is worth alone:

- The Onion Service key: the holder can answer at the address. It cannot
  complete a handshake, so it learns that connections arrive and not from
  whom, and it can keep the real service from being reached.
- The transport key: the holder can open and answer sessions as the
  identity, towards every contact that holds this key active, and towards
  strangers. It cannot issue a card. The owner ends this by rotating
  (`PROTOCOL.md` section 11.4): it announces a successor on sessions of
  the old key and proves the new key to each contact, which then retires
  the old key and withdraws its sessions (S48, S49). The thief can also
  announce a successor of its own on a session it makes with the stolen
  key, but only a card signed by the identity key, which it does not
  hold. There is no revocation: a contact that has not promoted the
  successor still takes the old key for the identity.
- The identity key: the holder can sign cards with keys of its own and any
  epoch. Towards a contact that holds the identity, such a card arrives
  without continuity from the active key and is only a pending successor:
  it gives no standing, does not lock the holder of the active key out,
  and takes over only if the user confirms it (S48). Towards strangers,
  and towards a user who confirms, the thief is the identity. There is no
  recovery other than telling contacts out of band.
- A successor key the owner announced: it does not expire. Whoever obtains
  it before it is promoted can promote it at every contact that holds it
  as authorized, which retires the active key there. The owner protects a
  new key from the moment it announces it.
- The identity key and the active transport key together: the holder can
  announce a successor through the active key and prove it, which is
  exactly what the owner does. No rule of F1 to F5 can tell the two
  apart, and nothing in version 1 recovers from it except a new identity
  handed over out of band.

None of the three reveals past sessions. Their keys came from ephemeral
keys that no longer exist.

### R. Supply chain

Dependencies are few, pinned by `Cargo.lock`, checked against the RustSec
database and a licence and source policy in CI, and reviewed on update.
Releases are to be signed and reproducible where practical. No dependency
is fetched at run time.

### S. Someone who wants to link local identities

One installation may run several local identities (`ARCHITECTURE.md`
section 1.1). The attacker holds the cards of two of them, is a contact of
both, or watches the network, and wants to know whether they belong to one
installation.

What the protocol gives it: nothing. Each identity has its own three keys,
its own Onion Service, its own cards and capabilities and its own contact
state. No message, card or error names another local identity or says how
many there are (S39 to S46). A capability of one identity admits nothing
at another, and a peer that is a contact of A is a stranger to B unless B
accepted it as well. The streams of A and of B to the same peer use
different isolation tokens.

What can still link them:

- Presence. Identities in one process are online together: they come up
  when the process starts and disappear when it stops or loses Tor, and a
  holder of both cards can watch that (section 6).
- One Tor. All services of the process are published by one Tor instance,
  with the same guards and the same uptime. A party that can observe
  guards or availability can correlate them.
- Shared resources. Where two identities share a budget, the processor or
  the process itself, load put on one is visible through the other: a
  flood that fills a shared handshake budget, or a stall of the process,
  shows on both. Phase 4 gives each identity its own budgets for what a
  peer can observe (`RESOURCE_LIMITS.md` section 5.1); the process-wide
  ceilings behind them, and the processor, remain shared.
- Timing and traffic analysis by an observer of the network, as for any
  Tor user (L).
- The local system: a compromised operating system, or forensic access to
  the device, sees every identity (section 2, J, P). One vault holds every
  identity of an installation, so whoever opens it with its passphrase
  sees them all; separate data directories keep identities apart on
  disk.
- The user: the same display name, profile text, writing style or
  contacts, or cards published side by side.

Residual: several identities in one process are separated in the
protocol. They are not unlinkable, and Monolith does not claim that they
are. Monolith avoids creating links in the protocol; it cannot remove the
links that running them together creates.

### T. File transfers (Phase 8)

Since Phase 8 a user can send a file to an accepted contact and receive
one (`adr/0013-file-transfer.md`, `adr/0014-transfer-staging.md`). The
file goes over the authenticated session and Tor only, after the receiver
accepted it, and a transfer survives the loss of a session, a restart of
either side and a restart of Tor. Limits are in `RESOURCE_LIMITS.md`
section 13. This adversary adds to B and I, and to the local cases of J
and O.

What a received file is. A file that arrived is exactly what its sender
declared: the receiver computed the SHA-256 of the `size` bytes it staged
and it matched the digest the sender sent. That is the integrity of the
transfer. It says nothing about whether the content is safe, true or
wanted, and a contact can send a file with any content. Monolith never
opens, previews or executes a file, and starts no program for it (S16).
What the user does with the saved file is outside Monolith.

A hostile authenticated contact. It is authenticated, not trusted
(section 2). What it can try, and what answers it:

- A flood of offers. Each offer is checked against the pending limits
  per contact and per identity, the record limits and `FILE_OFFER_RATE`
  before a record is made. One above `MAX_TRANSFER_SIZE` or the pending
  limit of its contact is answered with FileReject and leaves no record;
  one above the limits of the identity or of the records is answered with
  nothing and leaves no record. Nothing of the file is stored or allocated
  before the user accepts.
- Chunks before acceptance, out of order, or beyond the size. They are
  protocol violations and end the session. Chunks beyond the window are
  not: the window is an obligation of the sender, the receiver cannot know
  which acknowledgements the sender had read, and it stages no more than
  the size the user accepted whatever the sender does. Each chunk is
  written before the next frame is read, so the receiver's own writes go
  out between chunks.
- A wrong digest, or chunks in the wrong place after a resume from another
  offset than the one given. The digest does not match at completion; the
  transfer fails for good and the bytes are never offered as a received
  file. The cost is bandwidth and work, bounded by the declared size. A
  segment that fails to authenticate in the staged blob counts as not
  written.
- Repeated offers. An offer of an identifier that is known gets the answer
  its record gives and allocates nothing. A second offer of an identifier
  on one session, a different size or name for a known identifier, and an
  offer that names an identifier this side offered, are violations.
  Progress is counted by growth of a durable offset, so repeating an offer
  or an acknowledgement does not reset the delays of the scheduler.
- Identifiers of another transfer. A transfer is keyed by the local
  identity, the contact record, the direction and the identifier. The same
  16 bytes from two contacts are two transfers, and a message that names
  an identifier not offered on the session is a violation.
- A contact that accepts and does nothing, or sends one chunk per session.
  The delays of dials grow unless a session brought progress, so it cannot
  make this side dial it often and learn when this side is online. A
  transfer without progress for `TRANSFER_STALL_LIMIT` fails.
- A flood of chunks to hold up other contacts. One transfer per contact
  sends at a time, a chat or control message is written after at most one
  chunk and waits behind at most the window, and no rate bucket is shared
  between contacts.

A crash at any point. A transfer is durable state, not state of a session.
A change that a file message causes is made durable before the next frame
is read, and an answer is written, an event raised and a command reported
done only once its record is durable. So the user is never shown, and the
peer never told, a state that a crash can take back. What the peer is not
known to have read is recorded as such and told again; a Ping and its Pong
are the proof that the peer read what came before. A crash between two
steps repeats a step and never makes a second transfer. Data staged but
not yet covered by a durable acknowledgement counts as not written and is
written again. A blob that no record names is removed at the next open. A
crash while a received file is saved leaves a file named
`monolith-partial-` and a record that says a save began; the user is told
at the next start. A write of the transfer store that fails stops all
sessions and transfers until the process starts again (S53).

Lost sessions and restarts of Tor. A session ends after any loss, and the
transfer goes on over the next one, from the offset the receiver holds
durably. The offerer offers again on every session, and the receiver
answers from its record. A restart of Tor is a lost session. A message
that names a transfer that ended on the session is discarded, not treated
as a violation, within the identifiers remembered per session
(`MAX_ENDED_TRANSFER_IDS`).

A contact deleted and made again. It inherits nothing: contact records
have identifiers that are never reused, so the transfers of the old record
are gone with their staged data, and an offer from the new record is a new
offer that the user decides. This holds for a contact the user deleted and
for one made again for the same person.

A blocked contact. Blocking ends its sessions and cancels every transfer of
the record; nothing is announced to the peer. The data staged for those
transfers is removed, and nothing staged for the contact is kept.

A peer of Phase 7. It never offers, and it answers every offer with
FileReject; a file message of a transfer it remembers is discarded. The
offerer marks the transfer rejected and never offers it again, and chat
goes on. No label or message type changed, so a peer of Phase 7 is not cut
off.

A rotation of the peer's key keeps the contact record, so its transfers go
on over the session of the new key.

Hostile filenames. A name is data, never a path, and Monolith builds no
path from it (S14). It is shown with invisible and control characters made
visible, not as they would render. What Monolith suggests for saving comes
from the name and is a suggestion: the user confirms the name and the folder, the file is
created under a visible temporary name, and the final name is made without
replacing anything that exists. A file is never saved over another.

The staged copy. A persistent installation keeps staged data and the
transfer store encrypted under keys derived from the vault key, and an
ephemeral one keeps them in memory under keys drawn at start and written
nowhere (S25). Whoever holds the medium sees the sizes of blobs to within
a segment of 64490 bytes, and the times of creation and last write. A
saved file is plaintext where the user put it (J).

Local attackers stay inside the existing model. A process of the same user
is trusted as Monolith is (section 2) and can read a saved file; it cannot
read staged data without the vault key. Another user is kept out by the
permissions of the data directory. Staged files are created without
following a link, and only names of the exact pattern of a blob are
treated as blobs.

Out of scope for transfers:

- Malware, or any other harmful or illegal content, in a file. Integrity
  is not safety. The user decides what to open, with what program, and on
  which machine.
- Traffic analysis of file sizes beyond what Tor hides. A transfer of a
  large file is a long burst of frames of the largest size, and its
  duration and volume are visible to an observer of the connection (L). The
  size of a file is also known to its peer from the offer.
- A contact that sends unwanted but well-formed files. The limits keep it
  from filling the disk or the interface, and the user declines or blocks.
  Nothing stops the user from receiving a file that the contact is
  entitled to offer.
- A contact that keeps a file it received, or the copy it staged, after the
  transfer.
- Secure deletion of staged data or of a saved file (J).

## 5. Lessons from TorChat

The 2015 analysis of TorChat (Viigipuu, Tallinn University of Technology)
ranked seven findings and described several more. Monolith shares no code
and no protocol with TorChat. The table records which structural property
removes each class, so that the class is hard to reintroduce.

| TorChat finding | Cause | What removes the class in Monolith |
| --- | --- | --- |
| No contact authorization; profile sent to anyone who pings | Contact and profile exchange ran before any consent | Only a user command creates a contact (S7). Unknown peers get one bounded request and no data (S23). |
| Communication confirmation through a spoofed ID | Behavior depended on a claimed address: "double connection" reply or a back-connection | A connection speaks only for an identity it proved. No claimed identities, no back-connection, no third-party fields (S8, S22, S24). |
| No length limits | Reader buffered until a newline; no field limits | Fixed-size handshake, length-prefixed frames checked before reading, per-field maxima, rendering limits (S10, S11, S26). |
| `profile_name` injection into the contact file | Line-based file assembled from peer text | Typed records, no text configuration built from peer input (S28). Names are not identifiers (S20). |
| Predictable handshake cookie | Non-cryptographic generator | One CSPRNG source (S17). Authentication is a key exchange with a key the identity signed for, not a shared random value. |
| Non-default Tor configuration, outdated bundled Tor | Application shipped and configured Tor | No bundled Tor, no Tor configuration (S4, S5). |
| Links clickable without warning | Chat text rendered as active content | Plain text only; copy, never open (S15, S16). |
| GUI impersonation with a lookalike address and the same name | Name shown as identity; contacts auto-added | Fingerprints in security-relevant UI; requests need acceptance; pinning (S9, S20). |
| File transfer auto-accepted, one window per file | No consent, unbounded UI state | Offer and explicit accept (S13); bounded offers; coalesced notifications. |
| `add_me` flooding | Unbounded requests | Bounded queue, one entry per identity, the budgets of strangers, optional invitation. No rate of strangers is enforced (`RESOURCE_LIMITS.md` section 6). |
| Restart detectable by a contact | Handshake value reused across connections | Every session uses fresh ephemeral keys. What a peer sees again from one session to the next is the contact card: the identity key, the transport key and the endpoint, none of which changes when Monolith restarts. |
| Plaintext traces on disk | Contact list, logs, queues, key in clear files | Encrypted vault, ephemeral mode, no log file, history off by default. |
| Removed contact reappears | Removal depended on a message to the peer | Deletion is local. A deleted peer is unknown again and must be accepted again. |
| Two connections per peer, file data accepted on either | Protocol structure | One authenticated session per peer; duplicates resolved after authentication. |
| No protocol documentation | | `PROTOCOL.md` is normative; code follows it. |

The thesis also notes that presence can be observed through the Onion
Service itself and that there is no fix. That applies to Monolith as well
and is listed below.

## 6. Limits and non-goals

Monolith does not claim any of the following, and its documentation and
interface must not suggest otherwise.

- It cannot eliminate Tor traffic-correlation risks. It is not designed
  against a global passive adversary.
- It cannot protect a user whose operating system is compromised.
- It cannot stop a user from revealing identifying information in a
  conversation.
- It cannot completely prevent targeted denial of service against an Onion
  Service.
- It cannot make a received file safe to open. A received file is exactly
  what its sender declared, and that says nothing about its content.
  Monolith never opens, previews or executes a file.
- It does not hide the size of a transferred file from an observer of the
  connection beyond what Tor hides, and it does not stop a contact from
  sending well-formed files the user does not want (T).
- It cannot hide a conversation from the two parties having it.
- It does not promise secure deletion on SSDs or modern filesystems.
- Reachability of the Onion Service reveals presence. Anyone who holds the
  contact card can attempt a connection and observe whether the endpoint is
  reachable. Monolith does not hide endpoint availability from card
  holders. Version 1 uses one Onion Service for all contacts, so every
  contact, and everyone a card was leaked to, can do this until the
  endpoint is rotated. The identity model allows a set of endpoints per
  identity (PROTOCOL.md 11.4), which leaves room for rotating endpoints
  later. Per-contact endpoints are not provided by the version 1 card: a
  card is a bearer statement, and one made for one contact would be a
  newer statement for any other that saw it. They need a recipient-bound
  card format first. None of that is in version 1.
- Endpoint rotation cannot notify contacts if every endpoint they know has
  disappeared before a signed update reached them. The recovery is a new
  contact card handed over out of band.
- A contact card is a capability to reach the user. Sharing or publishing
  it is the user's decision and cannot be undone except by rotating the
  endpoint. Removing a card from a directory or a website does not reach
  the copies already made. Revoking the invitation capability in it
  stops new contact requests that carry it; it does not stop its holders
  from connecting or from observing presence.
- Monolith cannot know whether a card it exported is still private. It
  treats every capability as possibly known to others once the card has
  left the device.
- Several local identities in one installation are separate in the
  protocol, not unlinkable. Shared presence, one Tor, shared resources,
  traffic analysis, local access and the user's own behavior can link
  them (adversary S). Perfect separation of personas is not claimed.
- Deniability is not a goal. No signature is made during a session, but
  contact cards are signed, and nothing was designed or analyzed to let a
  party deny a conversation.
- No post-quantum security. Sessions recorded today can be read by whoever
  breaks X25519 later.
- No recovery from a stolen identity key other than telling contacts out of
  band. Without the active transport key the thief's cards stay pending
  at contacts; with it the thief is indistinguishable from the identity
  (Q). A stolen transport key is replaced by rotation, which helps only
  towards contacts that promote the successor. There is no key revocation
  in version 1; revoking an invitation capability revokes no key.
- While an identity rotates its transport key, a responder answers with
  one key at a time: around the switch a contact on the other side of it
  cannot dial, and the identity reaches it from its side. If both sides
  of a contact give up their old keys before the successors were
  exchanged, the contact is reached again only with a card handed over
  out of band (`PROTOCOL.md` section 11.4).
- The session layer binds a session to an identity, not to the onion
  address that was dialed (PROTOCOL.md open question P2).
- The rules that bind the handshake to identities are Monolith's own and
  have not been reviewed by anyone outside the project.
- No offline delivery. If the two peers are never online together, nothing
  is delivered. There is no server.
- A decline is invisible to the requester, so a declined requester's client
  keeps retrying at a low rate.
- On Linux without a control port filter, Monolith's user has full control
  of Tor. Monolith restricts itself, but nothing outside it does.
- Secrets are not locked in RAM. Key types erase themselves when dropped,
  which is best effort; the Noise library does not erase what it holds
  itself, among it the chaining key of a handshake (`CRYPTOGRAPHY.md`
  section 8). On a system with unencrypted swap, key material can reach
  the disk.
- Tails and Whonix integration has not been tested yet. Until it has, the
  platform documents describe intent.
- On a non-Qubes Whonix Gateway shared with other Workstations, Monolith
  does not keep a compromised Workstation from reaching its listener. That
  configuration is not supported.
- Early releases have had no independent audit.

## 7. Sources

Accessed 2026-10-01.

- Rain Viigipuu, "Security Analysis of Instant Messenger TorChat", Master's
  thesis, Tallinn University of Technology, 2015.
  https://digikogu.taltech.ee/en/Item/46eb08f7-ed58-4a2f-abe6-5d645b33a260
- Tor design and threat model: https://spec.torproject.org/
- Gosling design document (separate identity and per-contact endpoints):
  https://gosling.technology/design-doc.xhtml
- Briar rendezvous protocol:
  https://code.briarproject.org/briar/briar-spec/-/blob/master/protocols/BRP.md
