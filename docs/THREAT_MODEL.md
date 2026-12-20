# Threat model

Status: specification, Stage 1 of `IMPLEMENTATION_PLAN.md`, written before
the code of Stages 2 and 3. This document says who Monolith Protocol v1
defends against, how, and where it does not. It is the model of the
protocol in `PROTOCOL.md`. Since Stage 3 (2026-12-18,
`STAGE3_INTEGRATION.md`) the product crates implement this protocol and
nothing else; the threat model of the classical baseline, the unreleased
design that it replaces, stays readable at its commit, c9071fc (tag
`baseline-classical`).
Section 6 lists the limits. They are part of the design, not footnotes.
Nothing here is a proof.

Invariant numbers (S1 and so on) refer to `SECURITY_INVARIANTS.md`. S1 to
S72 are the invariants of the classical baseline, carried over; S73 to S82
are new to this protocol:

- S73: no path accepts a key, a card, a credential, a key event or a
  session on one family alone.
- S74: no identifier or digest covers signature bytes.
- S75: a fetch answers only a holder of the card, and its answer is sealed
  under a key that no other answer uses.
- S76: a contact in conflict trusts nothing of the identity until the user
  decides; no later log clears it.
- S77: a device never signs a key event at a sequence number it has seen
  signed.
- S78: every received ML-KEM key passes the FIPS 203 checks before it is
  used or stored.
- S79: before the initiator is authenticated, nothing the responder sends
  depends on what it holds of the initiator, and every event the initiator
  sends is verified, held or not. It has two stated exceptions, the pages
  of `PROTOCOL.md` section 4.8 and the log longer than 64 events of section
  4.7; section 10.2 of this document explains both.
- S80: the device holds rotation keys only between the making of a kit
  and its confirmation or refusal; no backup holds them.
- S81: every event a contact takes is verified from the inception of its
  own copy of the log; no state is taken on trust (no checkpoint).
- S82: authority keys and rotation keys are kept apart: authority keys,
  from the random source, sign credentials and the inception only;
  rotation keys, from a kit, sign the one event that leaves their state
  and nothing else.

Statements about the hybrid construction carry one of these labels where
the evidence matters:

- Fact: read at a primary source (`POST_QUANTUM_RESEARCH.md` section 12,
  and the sources of section 13).
- Measured: produced by `research/pq-lab`, with the test or program named.
  A passing test shows that the model behaves as the design says; it shows
  nothing about the cryptography.
- Argued: a reasoned claim with its assumptions stated, not proved.
- Design: a decision of this design.
- Open: not settled here.

## 1. What is protected

- Message and file content between two contacts.
- The authority keys of an identity, the recovery kit, the transport
  private keys and the Onion Service private key.
- The contact list: who the user's contacts are, and that two given
  identities are contacts of each other.
- The key event log of an identity: that no one but its owner can extend
  it, and that a contact can tell two histories of it apart.
- The separation of the local identities of one installation in the
  protocol: what one identity's peers can learn about the others (adversary
  S).
- The user's network location, to the extent Tor protects it.
- The integrity of local state: contacts, the logs held of them, pinned
  keys, endpoint epochs.
- The availability of the application under hostile input, within stated
  bounds.

## 2. Assumptions

- The operating system, the user account and the hardware are not
  compromised. Any process running as the same user is trusted to the same
  degree as Monolith.
- Tor works as designed, within its own threat model. Monolith adds nothing
  to Tor's anonymity and must not subtract from it.
- The cryptographic primitives in `CRYPTOGRAPHY.md` are sound, and the
  implementations used are correct. Monolith does not assume that the
  classical family (X25519, Ed25519) or the post-quantum family (ML-KEM,
  ML-DSA) is broken, and does not depend on both holding: its
  confidentiality and authenticity hold if either family does
  (`PROTOCOL.md` section 1). The rules that bind the handshake keys to
  Monolith identities (`PROTOCOL.md` sections 4.6 and 11) are Monolith's
  own composition and have had no external review.
- Argued. Noise's MixKey is HKDF keyed by the chaining key; mixing an
  X25519 result and an ML-KEM secret into one chain yields keys that are
  pseudorandom if either input is (a dual-PRF argument, the one RFC 9954
  makes for TLS). The PQNoise paper proves its KEM patterns in the fACCE
  model and states that the proof covers hybrid PQNoise protocols in
  general. No proof of this exact hybrid XK exists (Fact: none found).
- Argued. The transcript hash binds every public key and ciphertext: `e`
  keys and `ekem` ciphertexts by MixHash, `s` keys and `skem` ciphertexts
  by EncryptAndHash, the pre-message keys by MixHash, the prologue
  (version, suite, responder identity) first. This is what an X-Wing style
  combiner would add by hashing the ciphertext and keys.
- Fact. RFC 10073: the composite signature is EUF-CMA if either component
  is and SHA-512 is collision resistant; SUF-CMA is not claimed. For that
  reason no identifier depends on signature bytes (S74).
- Fact. FIPS 203 implicit rejection: a wrong ciphertext gives a
  pseudorandom secret, not an error. The failure shows at the next AEAD
  check (Measured, `research/pq-lab/tests/hybrid_transcript.rs`).
- Design. SHA-256 for commitments and digests: collision resistance of 128
  bits and second preimage resistance of 256 bits against a classical
  adversary. Against a quantum adversary Grover's search leaves 128 bits
  of second preimage resistance. For collisions two measures differ. By
  query complexity the Brassard-Hoyer-Tapp algorithm needs about 2^85
  quantum queries, so about 85 bits (Fact). By effective cost, time and
  hardware together, it also needs about 2^85 entries of
  quantum-accessible memory, and no known quantum collision search costs
  less than classical parallel search, about 2^128 (Argued: Bernstein,
  SHARCS 2009 and 2017); the design takes about 128 bits by cost and
  claims no more than about 85 by queries. NIST's category 2 is defined
  by a collision search on SHA-256 or SHA3-256 (Fact). `CRYPTOGRAPHY.md`
  section 1.
- Design (PQ-4). ML-DSA-65 is NIST security category 3, ML-KEM-1024
  category 5. The signature is the weaker post-quantum half by that
  measure. It is the pair RFC 10073 registers with Ed25519, which gives a
  registered OID, label and test vector, and it saves 1958 bytes an event
  and 1318 a credential against ML-DSA-87. The confidentiality of recorded
  traffic, the goal that a future adversary can attack at leisure, rests
  on the key exchange, which keeps category 5. A forgery must be made
  before a signature is checked, against keys rotated at the owner's
  schedule.
- The user keeps the storage passphrase secret, keeps the recovery kit
  offline, and hands out or publishes contact cards over channels that
  suit their own situation.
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

- It gets no reply at all. A fetch request needs the identity and the
  transport commitment of the card, and the first handshake message is
  made under the responder's transport keys and identity, which are in the
  card, directly or through its commitments, and nowhere else. A request
  or a first message made without them fails, and the stream is closed
  without a byte being sent. This is probing resistance, not access
  control: whoever obtains a card, from the user or from someone the user
  gave it to, is past this point (section 9).
- It learns that something accepts connections at the address. That is
  inherent in running a service at a known address. Nothing in the
  exchange names the protocol. What it can observe is a service that reads
  up to 3184 bytes and closes the stream, which is a behavior someone who
  knows Monolith can recognize.
- It costs the responder, per refused attempt, about 2.6 microseconds for
  a fetch request and 112 for a random message 1 of the right length
  (Measured, `research/pq-lab/results/bench-hybrid-windows.md`), within
  the budget for unauthenticated streams (C).

With the contact card (address, identity, commitments to a key state and
to transport keys, possibly an invitation):

- It can fetch the identity's key event log and its current credential
  (section 9). Those are the identity's own statements; section 9 lists
  what they show.
- Its first message is answered. That tells it that the holder of the
  transport keys is live at that address. The answer is 3184 bytes that
  contain no signature and nothing it could show to a third party as
  evidence.
- It can complete the handshake with a card and a log of its own, as an
  identity of its choice, and send one contact request (S7). It gets no
  profile, no contact information, and no signal of acceptance or
  rejection (S23).
- A request without a currently valid invitation is dropped in the default
  mode. The peer cannot tell, and it cannot tell either whether the
  capability it sent was never issued, was revoked or belongs to another
  card (`PROTOCOL.md` section 12.3).
- A card the user published, in a directory or on a website, puts everyone
  who can obtain it in this position, with its capability. Taking the
  listing down does not take back the copies. Revoking the capability
  stops new requests that carry it, in invitation mode; it does not stop
  holders from connecting, fetching, and seeing whether the endpoint is
  reachable.
- It cannot find out its standing. An identity that is unknown, blocked,
  declined or a deleted former contact gets the same messages in the same
  order, and there is no response that names a reason (`PROTOCOL.md`
  section 12.1). This is about what is sent. Response times are not
  equalized and are not claimed to be. Section 10 states the two cases in
  which what a responder does before it admits a peer depends on what it
  holds.
- It cannot use the card to pose as the user: that needs the transport
  private keys, and a credential of the identity's authority keys to
  accompany them.

Residual: presence. Whoever holds the card can tell when the user is online
by connecting. See section 6.

### B. Malicious accepted contact

Can do everything a contact can: send messages and file offers within the
rate limits, see the profile the user shares, see when a session is up,
send an endpoint update, and send a log page or a credential of the
identity it holds as a contact (S24 keeps it from naming anyone else).

- Cannot exceed the per-contact limits of what is stored; a message
  above them is refused. Above its message rates it is slowed, not cut
  off, and never slows another contact; a session it opens above
  `CONTACT_SESSION_RATE` is closed (since Phase 7). Each message it
  sends that is taken in rewrites the message store; the rate bounds
  how often (`RESOURCE_LIMITS.md` section 12).
- Cannot make a file arrive without acceptance (S13), choose where it is
  written (S14), or have it opened (S16). What it can try with file
  transfers, and what answers it, is in T.
- Cannot change its own pinned identity (S9): the identity is the digest
  of its inception and never changes. It cannot roll back its endpoint,
  its transport keys or its key state: a credential older than the active
  one, one that states the retired transport keys, one under a superseded
  key state, and a log older than the one held are not accepted, in an
  update or in a handshake (S36).
- Cannot learn anything about other contacts (S24).
- Can sign an endpoint binding that names an Onion Service it does not
  control. Monolith will dial it after the user confirms; the handshake
  fails because that service does not hold the contact's transport keys.
  The effect is connection attempts on the normal reconnect schedule to
  an address of the contact's choosing, through Tor, for as long as the
  user keeps the contact.
- Can keep, publish or forward everything it receives, including the user's
  contact card. Can record when the user is online.
- Can show the user two histories of its own identity, which is duplicity
  and puts its record in conflict (Q); it cannot make the user take
  either without the user's decision.

Residual: everything a conversation partner can do by nature.

### C. Many Tor connections to the Onion Service

- Unauthenticated streams are limited in number and in time; the oldest is
  to be evicted for a new one (today a stream beyond the budget is closed
  at accept). All handshake messages are fixed-size: 3184, 3184, 6872 and
  1600 bytes. A fetch request is 56 bytes.
- Authenticated peers that are not contacts have a small budget of their
  own; when it is full, the oldest one that has not sent its message is
  closed for a newcomer (Phase 4). Contacts are never in it.
- What one stream can cost before it is authenticated is bounded
  (`PROTOCOL.md` section 4.5): one ML-KEM decapsulation and one X25519
  operation for a first message that fails; one decapsulation, one
  encapsulation, two X25519 operations, the generation of an ephemeral
  pair and one pending handshake of at most `PENDING_HANDSHAKE_BYTES` for
  one that verifies, which needs the contact card; after a valid third
  message, one more encapsulation and X25519 operation, and the
  verification of at most 64 events, each a composite verification
  (about 184 microseconds, Measured), and of one credential. A pending
  handshake ends at `HANDSHAKE_TIMEOUT`, or at the stage of the page that
  is due (`RESOURCE_LIMITS.md` section 4).
- A fetch costs the responder one MAC check per credential it accepts for
  fetching, and, for a valid request, a ChaCha20-Poly1305 seal of a page
  of at most 8 events. A stream gets at most 8 answers
  (`MAX_FETCH_REQUESTS_PER_STREAM`) and they count against the budget of
  unknown sessions. The amplification is an answer of at most 64693 bytes
  for a request of 56, towards card holders only, inside Tor
  (`PROTOCOL.md` section 18.5).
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
against an Onion Service. More code runs in front of authentication than
in the classical baseline: the fetch, the page parser and the log
verifier (section 12.1).

### D. Malformed, truncated, duplicated, reordered or oversized frames

- Lengths are validated before reading (S10). The largest unit ever held
  is one frame, or a fetch answer of 64693 bytes (S26). A log is read one
  page at a time, at most 8 events a page, 64 events a connection before
  admission and 64 a confirmed session. Fields have explicit maxima (S11).
- Frames are authenticated in order; duplication or reordering fails
  authentication and ends the session.
- Truncation ends the session; a partial message is never acted on.
- A page whose length, suite, count, event encoding or sequence is wrong is
  refused before any signature is checked; an invalid page changes nothing
  and ends the connection (`PROTOCOL.md` section 17).
- Decoders cannot panic by construction of the lints and are fuzzed (S27).

### E. Replay

- Within a session: cipher nonces are counters. A frame that is repeated,
  dropped or reordered fails authentication and ends the session.
- Across sessions: every key of a session depends on a fresh ephemeral key
  of each side, an X25519 key and an ML-KEM key. A recorded handshake
  message does not fit another handshake, and a recorded frame does not
  decrypt in another session. A recorded first message gets an answer from
  a new responder, because it contains nothing of the responder's;
  whoever replays it cannot read the answer or continue.
- A fetch answer is bound to its request and to a fresh salt of the
  responder, and each answer has its own key, so a recorded answer does
  not open under another request (S75).
- Chat messages resent after a reconnect are dropped by identifier. The
  record of identifiers is in memory unless history is enabled, so after a
  restart of the receiver a resent message can be delivered twice.
- An old credential cannot replace a newer one (credentials are ordered by
  key state, then epoch, `PROTOCOL.md` section 11.4), and an old log
  changes nothing: a side never rolls back. An old credential presented in
  a handshake to a party that holds a newer one does not open a contact
  session (S36). A newer credential with new transport keys does not
  replace the active keys either unless it came through the active keys or
  the user confirmed it (S48).
- An invitation capability can be used by anyone who holds it, any number
  of times, until it is revoked. That is its definition: it is a reusable
  bearer capability that allows a contact request and authenticates
  nobody. Once a card is published, its capability is public. Revoking it
  affects new requests only, never an accepted contact (`PROTOCOL.md`
  sections 12.2, 12.3).

### F. Identity or profile impersonation

- An identity is the digest of the inception of a key event log. Its
  authority keys sign credentials, and a credential vouches for transport
  keys under the head of that log; a peer proves in the handshake that it
  holds those transport keys. Nothing a peer claims about itself is
  believed (S20, S21).
- A credential says that an identity vouches for keys. It does not say
  that the key holder is that identity. An identity that signs a
  credential naming another party's transport keys gets no session out of
  it: the responder puts its own identity into the handshake prologue,
  and the first message fails (`PROTOCOL.md` section 4.6; rule F2, half
  A). On the local side a party can only be made from the local identity's
  keys, so local code cannot pair the user's transport keys with someone
  else's credential either (half B, S47). The initiator's side is bound by
  message 3, which carries its credential inside the handshake.
- An endpoint that does not prove a known contact's transport keys is a
  hard failure with a warning (S9), after a fetch with the card has been
  tried. Monolith cannot tell an impostor from a contact whose keys changed
  beyond what it can follow, or from a service that is not Monolith at
  all, and says so. A redirected stream, to an onion service of the
  attacker, gives a log or a credential that fails the check (Measured,
  test `an_endpoint_that_is_not_the_identity_cannot_answer_for_it`).
- A stranger using a contact's display name is shown as an unknown identity
  with its own fingerprint. Names are not unique and are never matched.
- Out-of-band verification compares the fingerprint. Verified and
  merely-pinned contacts are visibly different.

Residual: a user who accepts a request because of its display name without
looking at the fingerprint has accepted a stranger. An attacker can grind
inception events so that a fingerprint agrees with a victim's in some
characters; comparison must cover the whole fingerprint.

### G. Contact-list confusion

- Unknown peers cannot write to the contact store (S7). A log fetched
  with a card is stored only for a contact the user creates by importing
  or accepting, and a responder stores nothing of an initiator before its
  credential verifies.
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
  depends on other strangers alone. The two cases in which what a
  responder does depends on what it holds are in section 10.2.
- There is no back-connection to an address supplied by a peer (S8): a
  responder never dials the endpoint of a card it read in message 3.

As someone who took over A's Onion Service key but not A's transport keys:
an initiator reveals its identity only after the responder proved that it
holds both transport keys, by both families. The attacker sees that
connections arrive, not from whom, and what it records does not become
readable if it obtains the transport keys later.

As a contact of both A and B: it sees when each is online. It does not see
their sessions with each other.

As an observer of Tor traffic: see L and section 11.

Residual: correlation of online times and traffic by parties who can
observe both ends is outside what Monolith can address.

### I. Hostile filenames, files, Unicode, links, metadata

- Filenames are validated display strings, never paths (S14).
- Text is validated, rendered as plain text, isolated for bidirectional
  layout, and subject to rendering limits (S15).
- Display names reject bidirectional controls and invisible characters.
- Links are text. Nothing is fetched, previewed or opened (S16, S29).
- No MIME type, timestamp, client name or other metadata is transmitted, so
  there is none to trust. Key events carry no time.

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
- The vault holds the authority keys, the transport keys, the Onion
  Service key, the logs of the contacts and the credentials. It never
  holds rotation keys outside the window between the making of a
  recovery kit and its confirmation or refusal (S80).
- Ephemeral mode leaves nothing.
- History is off unless enabled.

Residual: offline guessing, as slow as the KDF makes it, so a weak
passphrase is a weak vault; the default cost is provisional until it is
measured on the target platforms. File sizes and modification times are
visible. Saved files are plaintext. Rollback to an older copy is
undetectable by the vault, and an older copy of the vault is a backup
(W). A changed passphrase keeps the vault key, so an old copy of the vault
with the passphrase it had opens the key of later ones; the rekey
operation that would end that is not implemented. No secure deletion: a
replaced vault file can remain on the medium until it is overwritten.

### K. Compromised Tor relay

Within the Tor threat model. A relay sees no content: Onion Service traffic
is encrypted end to end by Tor and again by the session layer. A relay
cannot impersonate a peer; that would need the peer's transport keys.
Guards and directory relays see what Tor lets them see.

### L. Observer capable of traffic timing or correlation

Not defended. Padding to 1 KiB hides the exact size of short messages and
keepalives are randomized, which removes some trivial signals. An adversary
watching both ends of a Tor connection can correlate them. The handshake
messages have fixed sizes, so a Monolith connection can be recognized by
the sizes of its first messages inside Tor. The volume a connection
carries after message 4 shows how long the initiator's own log is (7446
bytes an event, at most 64 events), which is not secret from its contacts;
padding it to a fixed size would cost 477 KB a connection.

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
backpressure. Peer-influenced memory has a computed ceiling. A log is
verified one event at a time from a state of fixed size, so a log of any
length costs no memory beyond the page in hand (Measured: following a log
for one connection, 64 events taken, peaks at 534 KiB on the heap,
`research/pq-lab/results/bench-hybrid-windows.md`). The log has no bound
on its length (PQ-13); what bounds the work is the page and the
connection.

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
  the stream reaches the holder of the peer's transport keys. Every queued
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
lost: the authority keys, the transport keys, the Onion Service key and,
during the window between the making of a kit and its confirmation, the
rotation keys. What the attacker can then do to Tor is limited to
what the platform's control port filter allows (S6). On Tails that is
creating Onion Services that point at one local port. On Whonix it is
whatever the Gateway's merged profile allows, to which Monolith's profile
adds the same thing for the Workstation's own port. On other Linux systems
there is no such limit.

### Q. Someone who obtained one private key of an identity, or its kit

An identity has these secrets, with these jobs (`PROTOCOL.md` section
10.6; `IDENTITY_LIFECYCLE.md` section 1):

- the authority keys (ML-DSA-65 and Ed25519), from the random source: they
  sign the credentials of the current key state, and those of the
  inception also sign the inception;
- the rotation keys, derived from the recovery kit: they sign the one
  event that leaves the current key state, a rotation or an abandonment,
  never a credential, and exist only on the kit once it is confirmed;
- the transport keys (an X25519 key and an ML-KEM-1024 key): they
  authenticate sessions;
- the Onion Service key: it answers at the address.

What each of them is worth alone:

- The Onion Service key: the holder can answer at the address. It cannot
  complete a handshake, so it learns that connections arrive and not from
  whom, and it can keep the real service from being reached.
- The transport keys: the holder can open and answer sessions as the
  identity, towards every contact that holds these keys active, and towards
  anyone who holds a card that commits to them. It cannot issue a
  credential. The owner ends this by changing transport keys
  (`PROTOCOL.md` section 11.4): it signs a successor credential, announces
  it on sessions of the old keys and proves the new keys to each contact,
  which then retires the old keys and withdraws its sessions (S48, S49).
  The thief can also announce a successor of its own on a session it
  makes with the stolen keys, but only with a credential signed by the
  authority keys, which it does not hold. There is no revocation: a
  contact that has not promoted the successor still takes the old keys for
  the identity.
- The current authority keys, from the device or from a backup: the holder
  can sign credentials with transport keys of its own and any epoch under
  that key state; every credential the owner signs under a later state is
  newer, whatever that epoch. Towards a contact that holds the identity,
  such a credential arrives without continuity from the active keys and is
  only a pending successor: it gives no standing, does not lock the holder
  of the active keys out, and takes over only if the user confirms it
  (S48). The holder can also make a card of its own, with its own
  endpoint, for people who do not hold the identity: they fetch a log and
  a credential that verify, and the thief is the identity to them. The
  holder signs no event: a rotation, an abandonment and a second event at
  any state all need rotation keys, which authority keys do not give
  (`PROTOCOL.md` section 16.2). The owner ends the theft by rotating with
  the kit; contacts that see the rotation then refuse every credential of
  the superseded key state. Contacts that never see it, and people the
  thief handed its own cards, keep taking the thief's credentials for
  the identity's.
- A successor the owner announced: its transport keys do not expire.
  Whoever obtains them before they are promoted can promote them at every
  contact that holds them as authorized, which retires the active keys
  there. The owner protects new transport keys from the moment it
  announces them.
- The authority keys and the active transport keys together: the holder
  can announce a successor through the active keys and prove it, which is
  exactly what the owner does. No rule of F1 to F5 can tell the two apart.
  The owner ends it by rotating with the kit, with the limits below.
- The recovery kit: a stolen kit is a takeover (see the next section). It
  also allows abandonment, an event that the kit signs and that states
  nothing: a thief of the kit can end the identity, and the contacts that
  see it mark the identity ended. A copy of a kit that the owner has
  already used signs no credential, but can sign a second event at the
  state it made (`PROTOCOL.md` section 16.5; R1 of ADR 0019).
- The authority keys and the kit together: the holder is the identity, and
  the owner cannot be told from it inside the protocol. Only another
  anchor helps (below).

None of these reveals past sessions. Their keys came from ephemeral keys
that no longer exist, and the ephemeral keys of both families are
generated per handshake and discarded with it.

#### Rotation: what pre-rotation gives and does not give

An identity is not tied for life to one key. The classical baseline had an
identity key that could never be rotated, and no recovery from its theft;
Monolith Protocol v1 has the key event log, with pre-rotation and an
offline kit (`PROTOCOL.md` section 16, `IDENTITY_LIFECYCLE.md`).

What it gives:

- The identity never changes, whatever its keys do: it is the digest of
  the inception.
- A thief of authority keys, current or past, signs no event: not a
  rotation past the head, not an abandonment, not a second event at any
  state. Authority keys play no part in a rotation, and rotation keys are
  not on the device once the kit is confirmed (S80) and are in no backup
  (Ro and Hi; `PROTOCOL.md` section 16.5).
- The owner can move to fresh keys at any time, at its schedule, and to
  recover from a theft of the device: whatever a thief holds of the old
  current keys stops being the head's at every contact that sees the
  rotation.
- A contact verifies every event from the inception (S81) and holds the
  evidence of what it accepted, so two histories of one identity that
  reach it are detected (duplicity) and blocked until the user decides
  (S76).
- Either cryptographic family alone cannot forge an event: every signature
  is composite.

What it does not give:

- No revocation. A contact that has not seen the rotation still takes the
  old key state, and its credentials, for the identity. Nothing tells it.
- No guaranteed reach for an abandonment. The abandoning device sends the
  terminal event on its sessions, dials its contacts with it and answers
  fetches with it until the user removes the identity (`PROTOCOL.md`
  section 16.4). A contact that it never reaches keeps the identity as a
  contact that no longer answers; contacts do not pass logs on.
- No witnesses. First seen is local: two contacts can first see two
  histories, and neither learns of the other unless they compare;
  Monolith's contacts do not gossip. Duplicity is detected only where both
  histories reach one contact.
- No protection against a copy of a used kit. A rotation reveals the
  kit's rotation keys, which sign nothing more, but whoever copied the
  sheet can still sign a second event at the state it made: contacts
  behind that state may follow it, contacts past it mark a conflict
  (`PROTOCOL.md` section 16.5). The sheet must be destroyed after use.
- No protection against the kit. Whoever reads the kit can rotate the
  identity to keys of its own; contacts that see its rotation first follow
  it, those that see both mark duplicity. The owner can only race it, or
  rotate pre-emptively when it suspects the kit was seen. This is the
  residual risk of a recovery that needs nothing but the kit.
- No rotation without the kit. The rotation keys exist only on the kit. A user
  who loses the kit, or declines it, has an identity that works but can
  never rotate or be abandoned, and the lost kit cannot be replaced.
  Between the making of a kit and its confirmation the device holds the
  rotation keys, so a theft of the device in that window gives the thief the
  chance to rotate first (S80).
- No recovery when every credential is compromised. When the current keys
  and the kit, or both families, are lost, the owner cannot be told apart
  from the adversary inside the protocol. Only another anchor helps: the
  user comparing fingerprints and talking out of band, and a new identity.
  KERI and TUF state the same limit; no source found claims to avoid it
  without witnesses or a threshold of independent keys.

### R. Supply chain

Dependencies are few, pinned by `Cargo.lock`, checked against the RustSec
database and a licence and source policy in CI, and reviewed on update.
Releases are to be signed and reproducible where practical. No dependency
is fetched at run time. Every post-quantum Rust implementation is
unaudited (Fact, ADR 0015), and the `ctutils` hardening of RUSTSEC-2026-0385
needs releases that require Rust 1.87, which is part of Stage 2 of
`IMPLEMENTATION_PLAN.md`.

### S. Someone who wants to link local identities

One installation may run several local identities (`ARCHITECTURE.md`
section 1.1). The attacker holds the cards of two of them, is a contact of
both, or watches the network, and wants to know whether they belong to one
installation.

What the protocol gives it: nothing. Each identity has its own key event
log and authority keys, its own recovery kit, its own transport keys and
Onion Service, its own cards and capabilities and its own contact state.
No message, card, credential or error names another local identity or says
how many there are (S39 to S46). A capability of one identity admits
nothing at another, and a peer that is a contact of A is a stranger to B
unless B accepted it as well. The fetch of a service answers only for the
identity of that service (S43). The streams of A and of B to the same peer
use different isolation tokens.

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

A rotation of the peer's transport keys or of its authority keys keeps the
contact record, so its transfers go on over the session of the new keys.
A contact marked in conflict has no session, and its transfers wait with
the record until the user decides (S76).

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

### U. A quantum adversary, or a break of a family of primitives

This is the adversary that Monolith Protocol v1 exists for. Two things can
happen to a family: a quantum computer breaks X25519 and Ed25519 (Shor's
algorithm), or a classical advance or an implementation fault breaks one
family or the other, or both. The design takes none of them as given and
depends on none not happening alone: every key exchange mixes an X25519
result and an ML-KEM secret into one chain, and every signature is
composite and valid only if both components are.

- Algorithmic compromise of a family. The adversary can solve the hard
  problem of X25519, Ed25519, ML-KEM or ML-DSA for any key it sees, in
  real time. The lab models it with oracles that give out the secret
  behind any public key of a broken family (`research/pq-lab/src/oracle.rs`).
  The results are in section 8.
- Harvest now, decrypt later. An adversary that records traffic today and
  breaks X25519 later learns nothing of a Monolith session by it: the
  session keys depend on an ML-KEM-1024 secret as well, which a quantum
  computer does not break by Shor's algorithm. The recording adversary
  also sees nothing of the initiator's identity (Hp), which is sealed by
  both families before it leaves. Whether a later advance breaks ML-KEM
  too is the assumption of section 2; if both fall, recorded sessions
  can be read (section 8, "all four"). What Monolith does not protect is
  what Tor carries on its own curves (section 11).
- The reason for the hybrid is precaution. The statements of NSA and NCSC
  of 2026-12-02 and 2026-12-03 leave open whether 256-bit elliptic curves
  are weaker than assumed. They are not evidence that X25519 or Ed25519
  is broken (`POST_QUANTUM_RESEARCH.md` section 1).
- Keys that are valid and weak. FIPS 203 and FIPS 204 accept public keys
  that no key generation gives. With an ML-DSA-65 key whose vector t1 is
  zero, anybody can make the ML-DSA half of a composite signature; what is
  encapsulated to an ML-KEM-1024 key whose vector t is zero can be read by
  anybody. Monolith accepts such keys: it makes the checks of the two
  standards and no others (`PROTOCOL.md` sections 10.3 and 10.4), a list of
  bad keys would never be complete, and the owner of a key can give up its
  secret half in simpler ways. The effect stays with the party that made
  the key: its own identity, or the sessions with it, then rest on the
  X25519 or Ed25519 half alone, and its peers are not told. Nobody can give
  such a key to somebody else. A device makes its keys from seeds
  (S17), the keys of an identity are in its log under composite signatures,
  the transport keys are in a credential under another, and the ephemeral
  keys are authenticated by the handshake. A statement about the hybrid
  security of an identity or a session therefore assumes that both its
  parties made their keys as specified.
- Not every property is protected. A quantum adversary that also breaks
  Tor's own curves links circuits and onion addresses (section 11).
  The identity log is signed by both families, so the log holds if either
  does; but with both Ed25519 and ML-DSA broken an adversary forges
  credentials, and second events at every published state, though no
  rotation past the head, whose keys the commitment hides (section 8, Ro
  and Hi).

### V. A flaw in one implementation

A side channel, a wrong result or a skipped check in one implementation
acts, against confidentiality and authenticity, like the compromise of
the keys it touches, or of the whole family if it is systematic. A hybrid
does not protect against a flaw in the code that combines the halves: the
Noise engine, the composite verifier, the log and credential checks. The
protocol is built so that no path accepts on one family alone (S73) and
every received ML-KEM key passes the FIPS 203 checks first (S78), and the
primitives are checked against independent vectors (section 12.1), but a
bug in the combination is not defended. Constant-time properties and fault injection
are not covered by any test of the project.

### W. Someone who has a backup, a device or a lost kit

This adversary is about the recovery of an identity: what a thief gets,
what the owner can do, and where recovery stops
(`IDENTITY_LIFECYCLE.md` sections 6 and 7).

| What the adversary holds | What it can do | What the owner can do |
| --- | --- | --- |
| the device before the kit is confirmed | rotate first; contacts that see its rotation first follow it | nothing within the identity: duplicity at contacts that saw the owner's rotation first, and a new identity, verified out of band |
| the device, kit confirmed | sign credentials with the current authority keys; answer as the identity with the transport keys; no event | rotate with the kit, which the device does not hold; afterwards credentials of the superseded state are refused |
| a backup | the keys of its time (the authority keys, the transport keys, the log of its time), never the kit: credentials under the backup's state, no event | rotate with the kit; the backup's keys stop speaking for the identity at every contact that sees the rotation |
| the kit | rotate first, with keys of its own; abandon the identity | race it. If the owner rotates first, the stolen sheet is a used kit: it signs no credential, but can sign a second event at the state the owner made, which contacts behind that state may follow and contacts past it mark as a conflict (R1 of ADR 0019) |
| the kit and the current keys | everything | nothing within the identity |

Threats that follow, each with its limit:

- A stolen kit is a takeover. It is the residual risk of a recovery that
  needs nothing but the kit. The kit is shown once, as a QR code and as
  typed text, and kept offline by the user; Monolith cannot know whether
  it was read.
- Without witnesses, first seen is local. A takeover by a thief of the
  kit, or a rotation by a device restored from a stale backup, produces a
  second history; contacts that see only one follow it, and duplicity is
  detected only where both reach one contact.
- A used kit with a backup behind it can lead to a second history
  (ADR 0021). A device restored from a backup signs no event at a head it
  does not hold (S77). It asks the contacts of the backup, which give it
  the events it misses (section 10.2), and finishes with a rotation under
  the kit of the furthest head it holds, on its own if no contact shows
  it a later one. If that kit was already used elsewhere, the rotation is
  a second event at that sequence number. It is shown to no contact the
  identity held before a check of that contact, after a first round of
  checks: a check that finds the later event first drops the recovery
  (nothing was shown, so nothing is lost but what the device made since
  the restore, which it lists for the user), and once something was
  shown the identity is in conflict with itself and the user is told.
  Offline, a used sheet with a backup behind it cannot be told from the
  newest (L2 in section 12.1). The furthest head shown is a lower bound,
  not a proof (`PROTOCOL.md` section 19.3); Monolith has no witnesses and
  no gossip.
- A stolen backup gives the current keys of its time. They speak for the
  identity until the owner's next rotation, which the owner then makes
  with the kit. A backup whose transport keys were retired at a contact
  is still enough there for the restoring device to get the missing
  events: the contact checks the credential with the key state it names,
  not with the standing of its transport keys. After a recovery the
  device answers at once with new transport keys, so contacts added after
  it never hold keys a thief of the backup holds. Each contact the
  identity held keeps the backup's keys until the device reaches it: a
  thief that runs the service with them is reached instead of the owner
  by such a contact that dials, and can compete for the Onion Service
  address for good (L5 in section 12.1).
- A device with no backup cannot recover. It holds no key that a contact
  accepts, so it cannot learn the head of its own log, and the typed kit
  names no event. Such an identity is lost; the user makes a new one
  (`PROTOCOL.md` section 21, P12). Monolith asks for a backup at the
  inception and after every rotation; any backup will do, however old.
- Every contact holds the whole log of the identities it follows
  (S81), which is how a restoring device gets it back, and why a backup
  need not be current.

## 5. Lessons from TorChat

The 2015 analysis of TorChat (Viigipuu, Tallinn University of Technology)
ranked seven findings and described several more. Monolith shares no code
and no protocol with TorChat. The table records which structural property
removes each class, so that the class is hard to reintroduce.

| TorChat finding | Cause | What removes the class in Monolith |
| --- | --- | --- |
| No contact authorization; profile sent to anyone who pings | Contact and profile exchange ran before any consent | Only a user command creates a contact (S7). Unknown peers get one bounded request and no data (S23). |
| Communication confirmation through a spoofed ID | Behavior depended on a claimed address: "double connection" reply or a back-connection | A connection speaks only for an identity it proved. No claimed identities, no back-connection, no third-party fields (S8, S22, S24). |
| No length limits | Reader buffered until a newline; no field limits | Fixed-size handshake, length-prefixed frames checked before reading, pages of at most 8 events, per-field maxima, rendering limits (S10, S11, S26). |
| `profile_name` injection into the contact file | Line-based file assembled from peer text | Typed records, no text configuration built from peer input (S28). Names are not identifiers (S20). |
| Predictable handshake cookie | Non-cryptographic generator | One CSPRNG source (S17). Authentication is a key exchange with transport keys the identity signed for, not a shared random value. |
| Non-default Tor configuration, outdated bundled Tor | Application shipped and configured Tor | No bundled Tor, no Tor configuration (S4, S5). |
| Links clickable without warning | Chat text rendered as active content | Plain text only; copy, never open (S15, S16). |
| GUI impersonation with a lookalike address and the same name | Name shown as identity; contacts auto-added | Fingerprints in security-relevant UI; requests need acceptance; pinning (S9, S20). |
| File transfer auto-accepted, one window per file | No consent, unbounded UI state | Offer and explicit accept (S13); bounded offers; coalesced notifications. |
| `add_me` flooding | Unbounded requests | Bounded queue, one entry per identity, the budgets of strangers, optional invitation. No rate of strangers is enforced (`RESOURCE_LIMITS.md` section 6). |
| Restart detectable by a contact | Handshake value reused across connections | Every session uses fresh ephemeral keys of both families. What a peer sees again from one session to the next is the identity, its credential and its log: the transport keys and the endpoint, none of which changes when Monolith restarts. |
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
  holders. Monolith Protocol v1 uses one Onion Service for all contacts,
  so every contact, and everyone a card was leaked to, can do this until
  the endpoint is rotated. The identity model allows a set of endpoints
  per identity (`PROTOCOL.md` section 11.4), which leaves room for
  rotating endpoints later. Per-contact endpoints are not provided by this
  version: a credential is a bearer statement, and one made for one
  contact would be a newer statement for any other that saw it. They need
  a recipient-bound credential format first. None of that is in this
  version.
- Endpoint rotation cannot notify contacts if every endpoint they know has
  disappeared before a signed update reached them. The recovery is a new
  contact card handed over out of band.
- A contact card is a capability to reach the user, and with it to fetch
  the identity's log and credential. Sharing or publishing it is the
  user's decision and cannot be undone except by rotating the endpoint.
  Removing a card from a directory or a website does not reach the copies
  already made. Revoking the invitation capability in it stops new contact
  requests that carry it; it does not stop its holders from connecting,
  fetching or observing presence.
- Monolith cannot know whether a card it exported is still private. It
  treats every capability as possibly known to others once the card has
  left the device.
- Several local identities in one installation are separate in the
  protocol, not unlinkable. Shared presence, one Tor, shared resources,
  traffic analysis, local access and the user's own behavior can link
  them (adversary S). Perfect separation of personas is not claimed.
- Deniability is not a goal. No signature is made during a session, but
  credentials and key events are signed, and nothing was designed or
  analyzed to let a party deny a conversation.
- No post-quantum anonymity. Monolith's own confidentiality and
  authentication hold if either family of primitives does, and are
  designed against recording and later decryption; who talks to whom, and
  when, is Tor's, on Tor's curves, and Monolith Protocol v1 does not
  claim post-quantum anonymity and must not be described as giving it
  (section 11).
- No revocation of a key state at a contact that has not seen the
  rotation, and no witnesses: first seen is local. A stolen kit is a
  takeover, a thief of the authority keys is stopped only where the
  owner's rotation arrives, and with the kit and the current keys both
  lost the owner cannot be told from the adversary (Q, W). A key that was
  never rotated cannot be rotated without the kit, and a lost kit cannot
  be replaced. Revoking an invitation capability revokes no key.
- A device with no backup cannot recover its identity (W).
- While an identity changes its transport keys, a responder answers with
  one pair of keys at a time: around the switch a contact on the other side
  of it cannot dial, and the identity reaches it from its side. If both
  sides of a contact give up their old keys before the successors were
  exchanged, the contact is reached again only with a card handed over out
  of band (`PROTOCOL.md` section 11.4).
- The session layer binds a session to an identity, not to the onion
  address that was dialed (`PROTOCOL.md` section 21, P2).
- What a responder does before it admits a peer depends on what it holds in
  two stated cases (section 10.2).
- The rules that bind the handshake to identities, and the log rules, are
  Monolith's own and have not been reviewed by anyone outside the project.
- No offline delivery. If the two peers are never online together, nothing
  is delivered. There is no server.
- A decline is invisible to the requester, so a declined requester's client
  keeps retrying at a low rate.
- On Linux without a control port filter, Monolith's user has full control
  of Tor. Monolith restricts itself, but nothing outside it does.
- Secrets are not locked in RAM. Key types erase themselves when dropped,
  which is best effort: copies the compiler made are not reached. The
  handshake engine of Protocol v1 is Monolith's own (ADR 0015) and erases
  the chaining key at `Split()` and the rest of the handshake state when
  the handshake ends; whether the post-quantum libraries clear their
  internal state is checked when they are taken in, at Stage 2
  (`CRYPTOGRAPHY.md` section 8). On a system with unencrypted swap, key
  material can reach the disk.
- Tails and Whonix integration has not been tested yet. Until it has, the
  platform documents describe intent.
- On a non-Qubes Whonix Gateway shared with other Workstations, Monolith
  does not keep a compromised Workstation from reaching its listener. That
  configuration is not supported.
- There has been no independent review (section 12.2). Monolith must not
  be described as fit for sensitive communication until there has.

## 7. Sources

The sources are listed in section 13.

## 8. Properties under compromise

Rows are scenarios, columns properties. "holds" means as the design
claims it; "lost" means the adversary of the row defeats it. Evidence: L =
the lab's compromise matrix (`research/pq-lab/results/matrix-hybrid.txt`,
construction "Protocol v1 hybridXK ML-KEM-1024, hybrid card ML-DSA-65",
properties checked by `research/pq-lab/tests/matrix.rs`), T = a named test
in `research/pq-lab/tests`, A = argued. The ProVerif results for the
handshake are in section 12.1.

Properties:

- **C**: confidentiality of messages, live and recorded.
- **Hp**: the initiator's identity hidden from a passive recorder.
- **Ha**: the initiator's identity hidden from an active adversary posing
  as the responder.
- **AuR**: the responder authenticated to the initiator.
- **AuI**: the initiator authenticated to the responder.
- **F**: no forgery of credentials or key events.
- **Ro**: the log is extended past its head only by the holder of the
  keys the head committed to: a new rotation needs keys that are still
  unknown and protected by the commitment, which only the kit gives.
- **Hi**: no second history is made from keys already published: no one
  but the owner signs an event at a sequence number that the identity
  already used. Authority keys sign no event but the inception. The
  rotation keys of every state before the head are published by the
  event that left it, and signed it, so whoever holds their secret, a
  copy of a used kit sheet, can sign another event there (`PROTOCOL.md`
  section 16.5). Hi holds while used sheets are destroyed and the
  signature families are unbroken.
- **Fs**: sessions recorded before a later theft of long-term keys stay
  sealed.
- **An**: anonymity and unlinkability (who talks to whom, when).
- **Av**: availability.

| Scenario | C | Hp | Ha | AuR | AuI | F | Ro | Hi | Fs | An | Av |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| nothing broken | holds L | holds L | holds L | holds L | holds L | holds L | holds T | holds T | holds L | Tor | Tor |
| X25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds T | holds T | holds L | lost A | Tor |
| Ed25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds A | holds L | lost A (onion keys) | lost A (onion hijack) |
| X25519 + Ed25519 | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds A | holds L | lost A | lost A |
| ML-KEM | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds A | holds L | Tor | Tor |
| ML-DSA | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds A | holds L | Tor | Tor |
| ML-KEM + ML-DSA | holds L | holds L | holds L | holds L | holds L | holds L | holds A | holds A | holds L | Tor | Tor |
| X25519 + ML-KEM | lost L | lost L | lost L | lost L | lost L | holds L | holds A | holds A | lost L | lost A | lost A |
| Ed25519 + ML-DSA | holds L with the right peer; lost to a peer taken as the identity by forgery (notes) | holds L | holds L | holds L towards contacts that hold the transport keys; lost A with a card the adversary made (notes) | holds L towards contacts that hold the transport keys; lost A towards a responder that does not hold the identity (notes) | lost L | holds A (the commitment hides the rotation keys of the next kit) | lost A (every published state from 1 on) | holds L | lost A | lost A |
| all four | lost L | lost L | lost L | lost L | lost L | lost L | holds A (the commitment hides the rotation keys of the next kit) | lost A | lost L | lost A | lost A |
| Tor passive, Monolith intact | holds A | holds A | holds A | holds A | holds A | holds A | holds A | holds A | holds A | lost A | Tor |
| Tor active (controls the transport) | holds T | holds A | holds A | holds T | holds T | holds T | holds A | holds A | holds A | lost A | lost A |
| responder's transport keys stolen | live sessions: lost to the thief posing as responder L | holds L | lost to the thief L | lost L | holds L | holds A | holds A | holds A | holds L | Tor | Tor |
| current authority keys stolen | holds A | holds A | holds A | holds A | holds A | lost A (until rotation) | holds T | holds T (authority keys sign no event) | holds A | Tor | Tor |
| recovery kit stolen | holds A | holds A | holds A | holds A | holds A | lost A (after its rotation) | lost A (first seen decides) | lost A (once the owner has used it, a copy signs a second event at the state it made) | holds A | Tor | Tor |
| current authority keys and the kit stolen | holds A | holds A | holds A | holds A | holds A | lost A | lost T (first seen decides) | lost T | holds A | Tor | Tor |
| whole device compromised, kit confirmed | lost | lost | lost | lost | lost | lost until the owner rotates with the kit | holds T | holds T (the device holds no rotation keys) | lost for what the device kept | lost | lost |
| whole device compromised, kit not yet confirmed | lost | lost | lost | lost | lost | lost | lost T (first seen decides) | lost T | lost for what the device kept | lost | lost |

Notes:

- "Tor" in a cell: the property is Tor's, not Monolith's (section 11).
- Ed25519 + ML-DSA broken: every check of a signature fails at once, so
  the adversary signs for any keys it can see. Two cases
  differ. It cannot rotate past the head (Ro holds): the keys the head
  committed to are not published until the owner rotates, so there is no
  public key to forge for, and finding one with that commitment is a
  preimage of SHA-256. It can make a second history from every published
  state from 1 on (Hi lost): contacts that hold the genuine event there
  mark the identity in conflict, and contacts behind that state, and new
  contacts whose card names an earlier state, may follow the second
  history (`PROTOCOL.md` section 16.5). It also forges credentials under
  any head it can see (F lost).
  Authentication and confidentiality. The handshake's keys come from the
  transport keys and the ephemeral keys, which the signatures do not
  protect but which this break does not touch: no recorded or live
  session with the right peer is opened (C and Fs hold), and towards a
  contact that holds the identity's active transport keys the peer of a
  session is the holder of those keys (AuR and AuI hold). A forged
  credential with other transport keys is pending at such a contact
  until the user confirms it (F4), and a forged endpoint for the active
  transport keys takes effect for dialing only once the user confirms it.
  Where no transport keys are held, the forgeries decide: a responder
  that does not hold the identity takes a forged card and credential in
  message 3 as the identity, so a contact request can come from an
  impostor, and an initiator that imports a card the adversary made for
  the identity, with its own transport commitment, reaches the
  adversary. What the adversary then reads is what is sent to it in
  those sessions. That scenario is the analogue of a stolen identity key
  in the classical baseline.
- The thief of a responder's transport keys can answer in its name and
  read the initiator's card (L, row K of the matrix); as in the classical
  baseline the remedy is rotation, and stealing them gives no way to pass
  as the initiator (no key compromise impersonation, L).
- The first contact without a fetch (hybrid XXpsk0) gives the same row
  values in the lab (`results/matrix-hybrid.txt`), except that an observer
  who holds the card reads message 1, which is empty. It is not taken
  (PQ-6).
- The rows of the device and the kit: `IDENTITY_LIFECYCLE.md` section 6;
  T: `a_stolen_device_is_recovered_from_the_kit_and_the_thief_is_left_behind`,
  `the_device_erases_the_rotation_keys_once_the_kit_is_confirmed`.

## 9. The first contact

Measured on the loopback and across the private Tor network
(`bench_hybrid`, `torprobe dial-hybrid`); the numbers quoted here are in
the appendix of `IMPLEMENTATION_PLAN.md` and in
`research/pq-lab/results/bench-hybrid-windows.md`.

- Fetch, then hybrid XK (the design, PQ-6): one round trip more at the
  first contact. The fetch is answered only to a holder of the card; each
  answer is sealed under a key of the card, the request and a fresh salt,
  and the log and credential are checked against the card before anything
  is stored (`PROTOCOL.md` section 18). Redirecting the stream to another
  onion service gives a log or a credential that fails the check (T:
  `an_endpoint_that_is_not_the_identity_cannot_answer_for_it`).
- Hybrid XXpsk0 without a fetch was measured equal in the compromise
  matrix and one round trip shorter; it would add a second pattern to
  specify, implement and analyze. Not taken (PQ-6).
- Message 3 and the initiator's log. Message 3 carries the initiator's
  card and credential on every connection, and the initiator's log follows
  message 4 in pages, from the inception, on every connection
  (`PROTOCOL.md` section 4.7). The initiator's identity is sealed by both
  families of the responder before it leaves (S51).

What a holder of the card can learn. The card is not a secret key, and
the fetch makes that concrete: with a card, anyone can obtain

- the identity's whole key event log (in pages of 8 events, 64 a
  connection): every authority public key the identity has had, its
  commitments to the next ones, and how many rotations it made;
- its current credential: the transport public keys, the epoch and the
  endpoint, and a signature of the authority keys over them;
- whether the endpoint is live and holds the transport keys at that
  moment, by the answer and its timing.

These are the identity's own statements, made to be given to whoever
holds its card; none of them is secret, and none names a contact. The card
holder gets nothing of the contact list, of the standing of any identity,
of the profile, or of any message. A card whose transport keys were
retired at the last change still gets an answer, with the current
credential: the responder accepts for fetching the current credential and
the one whose transport keys it retired last (`PROTOCOL.md` section 18.2),
so a holder of a card one change old learns the new transport keys and
endpoint; a card older than that gets nothing. What an observer of the
fetch inside Tor sees is the size of the answers (the number of events in
the page).

What the seal of an answer gives, and what it does not. The key of an
answer is made from the identity and the transport commitment, which are
in the card, and from the request and the salt, which are on the stream
(`PROTOCOL.md` section 18.2). It follows that

- an answer is confidential towards those who do not hold the card, and
  towards nobody else;
- it has no forward secrecy. Whoever records the bytes of a fetch, which
  takes a position inside the onion circuit or a break of Tor's
  encryption, opens every recorded answer made under a card once they get
  that card, however long after. Retiring the transport keys does not
  change it, and neither does anything either side erases;
- it authenticates nobody. Any holder of the card can seal an answer. What
  shows that a log and a credential are the identity's is their signatures
  and the chain from the inception (S81), checked after the answer opens;
- a recorded request can be sent again while its credential is accepted for
  fetching. The answer is a new one, under a new salt, and says no more
  than a holder of the card can ask for.

This is accepted because an answer holds only what the identity gives to
every holder of its card. Nothing else may be put in one: what needs
forward secrecy or an authenticated reader belongs in a session.

What a request costs the card holder's target is in C. The fetch answers
at most 8 requests a stream, counted with the budget of unknown sessions
(`PROTOCOL.md` section 18.5).

## 10. Probing, refusals and the state of contacts

### 10.1 Probing the endpoint

- Without the card, the endpoint answers neither a fetch request nor a
  handshake message 1 (T: `the_fetch_answers_only_a_holder_of_the_card`;
  message 1 needs both transport keys of the responder). The fingerprint
  with the endpoint is not enough: the request needs the transport
  commitment.
- Every refusal ends the stream without an answer, as in the classical
  baseline (S35). A responder's cost per refused request: about 2.6
  microseconds for a fetch request and 112 for a random message 1
  (Measured, `research/pq-lab/results/bench-hybrid-windows.md`).

### 10.2 What the responder reveals of what it holds

Whether a responder knows an identity, and at which state, is contact
information (who knows whom). The design keeps it from anyone the
responder has not authenticated, with two exceptions that it accepts.

The probe. Anyone who holds the card of an identity X can run the
handshake with a responder R using transport keys of its own, and put X's
card and a credential naming X in message 3. The credential's transport
commitment must be its own keys (R checks it before message 4), so its
signature is a forgery that R cannot reject before it has X's log.

Why message 4 is empty. An earlier version of the design had R state in
message 4 what it held of the initiator's log, so that the initiator sent
only what R lacked. That answers the probe: R would tell the prober
whether it knows X and at which state, before anything of the prober was
verified. Message 4 now carries nothing, and the initiator sends its whole
log, from the inception, whatever R holds (Design, PQ-6; T:
`what_the_initiator_sends_does_not_depend_on_what_the_responder_holds`).

R's work does not depend on what it holds. R reads every page the
initiator sends, their number fixed by the first page's count, and
verifies every event, the ones it holds included, before it checks the
credential; it sends nothing but the close of the connection before the
credential verifies (the exception below aside), and changes nothing it
holds but a conflict mark, which the events prove whoever brings them.
Without the first rule, a responder that holds the whole log would be done
after the first page and close earlier than one that holds nothing (T:
`a_responder_that_holds_the_whole_log_still_verifies_every_page`). A
prober sees the same close after the same work whether R knows X or not
(Argued: the costs differ by digest comparisons against composite
verifications; Measured: a page of 8 events costs 2.82 ms verified from
nothing and 2.78 ms offered to a contact that holds it,
`research/pq-lab/results/bench-hybrid-windows.md`).

Fetch. What the responder answers depends only on the request and its own
log (`PROTOCOL.md` section 18.2).

Traffic. The volume a connection carries depends on the length of the
initiator's own log and on nothing the responder holds (L).

Two cases in which what a responder does before admission does depend on
what it holds (`PROTOCOL.md` sections 4.7 and 4.8). They are the two
exceptions of S79. Both are accepted.

(a) A log longer than 64 events. An initiator sends the last 64 events of
a longer log (`PROTOCOL.md` section 4.7). A responder that holds nothing
of the identity, or nothing before those 64, cannot verify them from what
it holds: it reads every page all the same, then ends the connection and
keeps nothing, and a peer that sends such a log learns whether the
responder holds the early part of the log of X. A prober that holds the
card of X can fetch X's last events and send them; so a holder of a card
of a long-lived identity can learn whether R holds that identity.

- Why accepted. The events are the identity's own, which it hands to every
  card holder by the fetch, and the length of the log is not secret from
  its contacts. The alternatives are a connection whose cost grows with
  the life of the identity, or taking a state on trust, a checkpoint,
  which S81 rules out.
- Limits. It applies only to identities with more than 64 events, which
  are those that made 64 rotations or more. R never dials anything it
  read in message 3 (S8), admits nothing, and stores nothing of the
  unverified log; the prober learns it only from the timing of the close.
  A responder that holds an identity's whole log takes the same
  connection through to the credential's check. The responder takes such
  a log only by a fetch its own user causes, importing the identity's card
  and dialing it, after which the identity's connections complete.

(b) A peer behind its own log (`PROTOCOL.md` section 4.8). The owner
accepted this exchange and its leak with the review of Stage 1, provided
it is stated exactly (ADR 0018, decision 2); this is that statement.

Who can trigger it: a peer that holds R's card, sends pages of X's log
that agree with what R holds, and proves in the handshake the transport
keys of a credential of X signed under a key state that R holds of X and
that is not the head. Such a credential is held by a device of X restored
from an old backup, and by a thief of an old device or backup of X. It
can also be made, with transport keys of its own, by whoever holds the
authority keys of such a state: a thief of them, or, if both signature
families are broken, anyone who holds X's log, where those keys are
public.

What R reveals to that peer, exactly:

- that R holds a record of X, as a contact or as requested, that is
  neither in conflict nor abandoned: otherwise R sends only the close;
- R's count of X's log, which is the sequence number of the head R holds,
  and the events after the peer's last one, at most 64. Asked again
  later, it shows whether and when R followed X's rotations;
- nothing else: not R's credentials of X, not the standing of the peer's
  transport keys at R (R checks the credential against the key state it
  names, not against the standing of its transport keys), not R's other
  contacts, nothing of R's messages, and no admission: R admits nothing,
  stores nothing and changes nothing.

This is a device restored from an old backup, or a thief of an old device
or backup, or of old authority keys.

- Why accepted. The device must be able to get back its own log
  (`IDENTITY_LIFECYCLE.md` section 6.2; a device with no backup cannot,
  `PROTOCOL.md` section 21, P12). What R gives is the identity's own
  events, which the fetch gives to every card holder. What R shows beyond
  that is that it still holds the identity, to a holder of the identity's
  past transport keys, and the old contact list is in the backup that
  holder has anyway: the thief of an old device or backup already knows
  that R was a contact then.
- Limits. The peer must prove, in the handshake, the transport keys of a
  credential signed under a key state in R's log other than the head; a
  holder of the card alone, or of a credential it signed without the
  authority keys of such a state, gets nothing. The credential's
  signature is verified with the authority keys of the state it names, and
  every page of the peer agreed with what R holds. R does it only if the
  record is not in conflict and not abandoned. It sends at most 64 events,
  in pages of 8, and then Close. It admits nothing, stores nothing and
  changes nothing. A peer that holds no such keys gets nothing more than
  the end of the connection. What is new to a thief of an old device is
  that R still holds the identity now, and how far R has followed it.
- Cost. A thief of an old backup or device is no longer left without an
  answer from the contacts of the identity, which makes the contact list of
  that identity, as of the time of the backup, confirmable as current. A
  rotation does not end it: the state the stolen keys belong to stays an
  event of the log below the head, so a contact keeps answering a
  credential under it with the identity's later events, for as long as it
  holds the identity. What the thief gets stays the same: public events and
  whether the contact still holds the identity, never an admission.

Case (a) needs the card of the identity and nothing else; case (b) needs
transport keys of the identity that R once accepted. A peer with neither
learns nothing of what R holds.

## 11. Tor

- Monolith's guarantees in the table of section 8 (C, Hp, Ha, AuR, AuI, F,
  Ro, Hi, Fs) do not depend on Tor's cryptography.
- An and Av are Tor's. With Tor's curves broken, an adversary links
  circuits, onion addresses and timing; with Ed25519 broken it can
  publish descriptors for an onion address and turn connections away. A
  redirected or hijacked endpoint fails the log and credential checks or
  the handshake, so it costs availability and shows that someone tries to
  connect; it does not authenticate anyone.
- Monolith Protocol v1 does not claim post-quantum anonymity and must not
  be described as giving it. Who talks to whom, and when, is protected
  only as far as Tor protects it, and Tor's circuits and onion addresses
  rest on curves that a future adversary may break.
- Monolith adds nothing to Tor and does not subtract from it (section 2).
  What Monolith controls is that nothing it sends names the user to
  anyone who has not been authenticated by both families.

## 12. Residual risks, and what an independent review must cover

### 12.1 Residual risks

- No proof of the exact construction. The basis is the combiner argument
  (section 2), the PQNoise proof, and a symbolic model of the handshake,
  below.
- Formal verification. Fact: ProVerif has been used for KEM-based and
  hybrid protocols (Signal PQXDH, Rosenpass, Noise Explorer); Tamarin for
  Apple PQ3. Measured: a ProVerif model of the handshake is in
  `research/pq-lab/formal/hybrid_xk.pv`, run with ProVerif 2.05, with one
  file per set of broken families (`make-variants.sh`). With nothing
  broken, with X25519 broken and with ML-KEM broken, the secrecy of the
  initiator's identity and of the first frames and both correspondences
  (AuI, AuR, injective) are true, and the sanity queries show that both
  sides can finish: either family alone protects the handshake, in this
  model. With both broken, ProVerif finds the expected attack on the
  payload of message 3, with a trace. No counterexample was found where a
  family holds. Results, times, assumptions and limits:
  `research/pq-lab/formal/RESULTS.md`. The model leaves out signatures,
  the log, the credential's checks and the fetch (the responder accepts
  exactly the initiator's static keys, as a verified credential binds
  them), the transcript hash as associated data, and AEAD nonces. A
  positive result covers the handshake as modelled and nothing else: it is
  not a proof of the protocol. It concerns transport keys; about
  identities, their logs, rotation, recovery and the first contact the
  model says nothing. In the model the responder accepts only after the
  initiator's first frame. The engine holds to that order since Stage 2.1,
  where before it left it to its caller; `RESULTS.md` compares the two. A symbolic model cannot show computational
  bounds, the quality of the dual-PRF combination, side channels or
  partial breaks.
- Independent vectors. Measured, `research/pq-lab/tests/vectors.rs`, from
  Wycheproof and CCTV at pinned commits: X25519 (518 cases; the 31 with an
  all-zero result refused as the product refuses them), Ed25519 strict
  (210; 8 "acceptable" cases refused by strict verification),
  ChaCha20-Poly1305 (316 with a 96-bit nonce), ML-KEM-1024 (100 key
  generations, 133 encapsulations, 136 invalid keys refused, 202
  decapsulation cases, all 1040 CCTV modulus keys refused), ML-DSA-65
  (210 verifications, 84 signatures reproduced from seeds, 21 refusals or
  internal-interface cases). The composite is checked against the test
  vector of RFC 10073 Appendix E for `id-MLDSA65-Ed25519-SHA512`
  (`tests/composite.rs`): one vector, one key pair. The handshake bytes
  agree with `clatter` 2.3.0 (`tests/clatter_vectors.rs`). The product's
  tests run a subset of the Wycheproof and CCTV cases on the library
  versions of its own lock file (`v1/external.rs` in `monolith-identity`
  and `monolith-session`), and all 2949 cases of those files passed on the
  same versions on 2026-12-17. Not covered: constant time, fault
  injection, and the `ctutils` hardening of RUSTSEC-2026-0385.
- What independence the vectors have. Wycheproof, CCTV and the RFC
  10073 case are independent in both senses: other people read the
  standards and wrote the code. They cover primitives. `clatter` and
  `snow` are independent implementations of Noise, but which pattern,
  prologue and payloads they ran was this project's choice. The
  vectors of `PROTOCOL.md` section 20 for events, logs, credentials,
  cards, kits and the fetch come from the lab: other code than the
  product's, written by the same people from the same reading of the
  specification. If that reading is wrong, both agree on the error. Only a
  reader from outside finds it (section 12.2).
- One external test vector for the composite pair (RFC 10073 Appendix E).
- ML-DSA-65 is category 3 where ML-KEM-1024 is category 5 (section 2).
- Every post-quantum Rust implementation is unaudited (Fact, ADR 0015).
- KERI-style logs without witnesses: first seen decides, contacts can
  disagree, and a thief of the recovery kit wins where it is seen first
  (Q, W).
- A second history from a copy of a used kit sheet: it signs a second
  event at the state the sheet made, which contacts behind it may follow
  and contacts past it mark as a conflict (Hi; `PROTOCOL.md` section
  16.5). The owner accepted it, with the other counterexamples of ADR
  0019 (R1 to R6), on 2026-12-07.
- Before the kit is confirmed, the device holds the rotation keys; a user who
  declines the kit has an identity that can never rotate.
- The recovery on the device (ADR 0021, Stage 4.1;
  `STAGE4_1_RECOVERY.md` section 6 lists L1 to L11). Those that concern
  an adversary:
  - L2. Offline, a used sheet with a backup behind it cannot be told from
    the newest: the device signs a second history. It is caught at the
    first check of a contact that holds the later event, and dropped only
    if nothing was shown yet; otherwise the identity is in conflict with
    itself.
  - L5. The thief of the old device or of the backup keeps the backup's
    transport keys and the Onion Service key: a contact the identity held
    that dials it reaches only the thief, if the thief runs the service,
    until the identity reaches it; and the thief can compete for the
    Onion Service address for good. The front ends say it in one
    sentence (`words::NOT_TOLD_RISK`).
  - L7. A contact added after the rotation that already held the
    identity from elsewhere (added on the lost device after the backup,
    reached by a thief, or deleted or blocked as the last waiting contact
    and added again) is not told apart from a new contact; if it holds a
    later event, it marks a conflict when it is shown the rotation.
  - L9. The contacts the user stopped waiting for are shown the new state
    without a check, after a confirmation that lists them: if the sheet
    had been used, those that hold the later event mark a conflict. They
    get the new keys without continuity and accept them on their side
    (`PROTOCOL.md` section 11.4, rule 5). Neither front end of this
    version offers that acceptance: such a contact talks with the identity
    again only once its user deletes the record and adds the new card, a
    new record and a new conversation (`STAGE4_1_IMPLEMENTATION.md`,
    open problems).
  - L10. A later state made from a copy of the profile: a waiting contact
    can show the device pages that hold its own rotation and a later
    move. A recovered identity does not take them, the contact stays
    waiting and is shown nothing, and its status says what it showed.
  - L11. The digest of a removed contact hides its identity from a reader
    of the vault who does not know it; one who holds a candidate identity
    can test it, since the salt is in the same vault, and so can a reader
    of a backup saved while contacts wait.
- A responder that cannot join the last 64 events of a longer log, and a
  responder that sends the later events to a peer behind its own log,
  show it by what they do (section 10.2).
- More code than in the classical baseline in front of authentication:
  the fetch, the page parser, the log verifier.
- Tor's anonymity stays on Tor's curves (section 11).

### 12.2 Independent review

No reviewer has been engaged (PQ-2). The review gates no stage of
`IMPLEMENTATION_PLAN.md`. It is required before Monolith is described as
fit for sensitive communication, and until it is done and its findings are
closed or accepted in writing, no release, document or message of the
project says so, the beta included. An independent review must cover:

1. the hybrid XK token semantics and the Noise engine, against the
   specification and `clatter`;
2. the composite signature with its label, and every verification path
   (S73);
3. the key event log rules, the paging and follow rules, duplicity
   handling and the restore rule (S77, S81);
4. the credential checks and the fetch exchange, including probing,
   amplification and what the responder reveals of what it holds (S79,
   and the two cases of section 10.2);
5. the recovery kit: its derivation, its forms, the separation of
   authority keys and rotation keys (S80, S82) and what the user is told;
6. the rules F1 to F5 of the classical baseline as carried over (still
   F-R2);
7. the dependency set and its constant-time properties;
8. the ProVerif model, its simplifications and its results;
9. the changes of Stage 4.1 (`DESIGN_QUESTIONS.md` section 17.10): the
   amendment of the restore rule in `PROTOCOL.md` section 19.3 and S77,
   the recovery on the device without contacts, the check of the
   contacts of the backup before they are shown the new state, which
   contacts count as having shown a head, the state kept until then in
   the vault, and what the user is told of each.

The earlier the reviewer reads, the cheaper the findings: the specification
of Stage 1 is the first thing to hand over.

## 13. Sources

Accessed 2026-10-01, and for the entries added for Monolith Protocol v1,
2026-12.

- Rain Viigipuu, "Security Analysis of Instant Messenger TorChat", Master's
  thesis, Tallinn University of Technology, 2015.
  https://digikogu.taltech.ee/en/Item/46eb08f7-ed58-4a2f-abe6-5d645b33a260
- Tor design and threat model: https://spec.torproject.org/
- Gosling design document (separate identity and per-contact endpoints):
  https://gosling.technology/design-doc.xhtml
- Briar rendezvous protocol:
  https://code.briarproject.org/briar/briar-spec/-/blob/master/protocols/BRP.md
- RFC 10073 (https://www.rfc-editor.org/rfc/rfc10073.txt), FIPS 203 and
  FIPS 204 (nvlpubs.nist.gov), the IETF composite KEM draft
  (https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/),
  X-Wing (https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/),
  Wycheproof (https://github.com/C2SP/wycheproof, commit c0cfeee) and CCTV
  (https://github.com/C2SP/CCTV, commit b88c4b2), `clatter`
  (https://github.com/jmlepisto/clatter), the KERI specification
  (https://trustoverip.github.io/kswg-keri-specification).
