# Cryptography

Status: specification of Monolith Protocol v1, Stage 1 of
`IMPLEMENTATION_PLAN.md`, written before the code of Stages 2 and 3. The
product crates still implement the classical baseline, the unreleased
design that this protocol replaces (ADR 0016); its specification stays
readable at commit c9071fc (tag `baseline-classical`). Sections 3 to 5
describe what the crates will implement. Until then a disagreement
between this document and the code is a bug to be resolved, not a
choice. The vault of section 9 is specified in `STORAGE.md`; the message
store beside it and the encrypted staging of file transfers (sections
9.1 and 9.2) are implemented already, are not touched by the protocol,
and are described as they are (`adr/0008-message-store.md`,
`adr/0014-transfer-staging.md`).

Monolith defines no primitive, no key exchange, no KEM combiner and no
key schedule of its own. It uses the Noise Protocol Framework with the
KEM tokens of PQNoise, the composite signature of RFC 10073, X25519,
Ed25519, ML-KEM-1024 and ML-DSA-65 as specified, and standard hashes,
KDFs and AEADs through maintained implementations.

What Monolith does own is the composition: the binding between Noise
transport keys and Monolith identities, and the rules of the key event
log. They are the rules F1 to F5 and L1 to L6 of section 5.2. They follow
the method the Noise specification names for the first purpose, a
certificate over the static keys, and the method of KERI for the second,
pre-rotation, but they are Monolith's composition. Nobody outside the
project has reviewed them, and they have to be judged as what they are.

The goal of the design: the confidentiality and the authenticity of
Monolith's own sessions, credentials and identities hold if either family
of primitives, the classical (X25519, Ed25519) or the post-quantum
(ML-KEM, ML-DSA), holds. The protocol does not assume that either family
is broken, and does not depend on one of them holding. It does not claim
post-quantum anonymity: that is Tor's (section 5.5).

Tor provides anonymity and transport. Everything below is in addition to
Tor's own onion service encryption and does not replace any of it.

Labels used for the statements of this document: "Fact" is read at a
primary source (section 12); "Measured" is produced by the lab in
`research/pq-lab`, where a passing test shows that the model behaves as
the design says and shows nothing about the cryptography; "Argued" is a
reasoned claim with its assumptions stated and no proof; "Design" is a
decision of the design.

## 1. Primitives

The suite is the one of `PROTOCOL.md` section 3, identifier `0x01`.

| Purpose | Primitive | Implementation |
| --- | --- | --- |
| Session key exchange, classical | X25519, RFC 7748 | `x25519-dalek` |
| Session key exchange, post-quantum | ML-KEM-1024, FIPS 203 | RustCrypto `ml-kem` (ADR 0015) |
| Signatures, classical component | Ed25519, RFC 8032, PureEdDSA, strict verification | `ed25519-dalek` |
| Signatures, post-quantum component | ML-DSA-65, FIPS 204, pure (not HashML-DSA), hedged | RustCrypto `ml-dsa` (ADR 0015) |
| Signatures of the protocol | composite `id-MLDSA65-Ed25519-SHA512`, RFC 10073 | a transcription of RFC 10073 in the identity crate (ADR 0015) |
| Session handshake | `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`, Noise revision 34 with the KEM tokens of PQNoise | an engine for this one pattern in the session crate (ADR 0015, PQ-10) |
| Session cipher | ChaCha20-Poly1305, RFC 8439 | `chacha20poly1305` |
| Session hash and key derivation | SHA-256, HMAC-SHA256 in the Noise HKDF | `sha2`, `hmac` |
| Digests, commitments, labels | SHA-256 over a label (`PROTOCOL.md` section 2) | `sha2` |
| Prehash inside the composite | SHA-512 | `sha2` |
| Fetch request MAC | HMAC-SHA256 | `hmac` |
| Fetch answer | ChaCha20-Poly1305 under a key of its own | `chacha20poly1305` |
| Recovery kit derivation | HKDF-SHA256, RFC 5869, the label as salt | `hkdf` |
| Fingerprint, file digest | SHA-256 | `sha2` |
| Onion address checksum | SHA3-256 | `sha3` |
| Vault key derivation | Argon2id, RFC 9106 | `argon2` |
| Vault encryption | XChaCha20-Poly1305 | `chacha20poly1305` |
| Staged files of transfers | XChaCha20-Poly1305, one message for each segment | `chacha20poly1305` |
| Subkeys from the vault key, and from the staging key | HKDF-SHA256, RFC 5869 | `hkdf` |
| Randomness | operating system CSPRNG | `getrandom` |
| Secret comparison | constant time, best effort | `subtle` |
| Secret erasure | best effort | `zeroize` |

One suite. There is no second choice for any function, so there is
nothing to negotiate and nothing to downgrade. The version and the suite
are in the handshake prologue, the protocol name and every signed
structure (`PROTOCOL.md` section 3).

Why these.

- X25519 and Ed25519 are the classical half. They are mature, widely
  analyzed and implemented, and Monolith had chosen them before this
  protocol. They stay because the design depends on neither family
  alone: a flaw in the post-quantum implementations, all of which are
  young and unaudited (ADR 0015), must not by itself break the protocol.
- ML-KEM-1024 (PQ-3, the owner's brief) is NIST security category 5, the
  highest, for the key exchange. The confidentiality of recorded
  traffic, which a future adversary can attack at leisure, rests on the
  key exchange, so it gets the larger parameter set. The cost is 1568
  bytes for each key and each ciphertext.
- ML-DSA-65 with Ed25519 (PQ-4, ADR 0017) is the pair that RFC 10073
  registers as `id-MLDSA65-Ed25519-SHA512`, so the composite has a
  registered OID, a label and a test vector, and Monolith defines no
  composite construction of its own. ML-DSA-65 is category 3. ML-DSA-87,
  category 5, would add 1958 bytes to an event and 1318 to a credential
  and has no registered pair with Ed25519. The trade-off is recorded: the
  signature is the weaker post-quantum half by category. A forgery has to
  be made before a signature is checked, against keys that the owner
  rotates on its own schedule, where recorded traffic can be attacked
  at any time later.
- The composite is used for every signature, and no path accepts one
  component alone (S73). RFC 10073 claims that it is existentially
  unforgeable if either component is, and that SHA-512 is collision
  resistant; it does not claim strong unforgeability (Fact). The protocol
  therefore never identifies anything by the bytes of a signature (S74).
- ML-DSA-65 is pure ML-DSA with the composite's label as its context, not
  HashML-DSA, as RFC 10073 specifies. Signing is hedged: 32 fresh random
  bytes for each signature, the default of FIPS 204 section 3.4, which
  keeps a fault or a side channel in one signing from exposing the key
  as easily as a deterministic signature would. A signature is
  different each time it is made; nothing depends on reproducing one.
- ChaCha20-Poly1305 is the cipher of the classical baseline, with a
  256-bit key, which keeps 128 bits of security against a quantum
  adversary that attacks the key by search.
- SHA-256 is the hash of the handshake and of every digest and
  commitment. Against a classical adversary it has collision resistance
  of 128 bits and preimage and second preimage resistance of 256. Against
  a quantum adversary two measures give different numbers, and this
  document keeps them apart:
  - Query complexity, a theoretical count of evaluations of the hash.
    Grover's search finds a preimage or a second preimage in about 2^128
    evaluations made one after another. The Brassard-Hoyer-Tapp algorithm
    finds a collision of a 256-bit hash in about 2^85 quantum queries
    (Fact). In this measure the quantum collision resistance of SHA-256
    is about 85 bits.
  - Effective cost, the time and the hardware an attack needs together.
    Brassard-Hoyer-Tapp reaches 2^85 queries only with about 2^85
    entries of memory that the quantum computer reads in superposition.
    Counted as the product of time and hardware, no known quantum
    collision search costs less than classical parallel collision search
    (van Oorschot and Wiener), about 2^128 evaluations of SHA-256 (Argued:
    Bernstein, SHARCS 2009). The algorithm of Chailloux, Naya-Plasencia
    and Schrottenloher needs no such memory: about 2^102 steps on one
    quantum processor with about 2^51 entries of classical memory. It
    lowers the time of one processor below 2^128, not the product: with
    2^51 classical processors, parallel collision search takes about 2^77
    steps (Argued: Bernstein, 2017). NIST's call for post-quantum
    proposals defines its security category 2 by collision search on a
    256-bit hash, SHA-256 or SHA3-256, above category 1, key search on
    AES-128, and gives for a SHA3-256 collision a classical cost of 2^146
    gates and no quantum one (Fact).
  - Design. Monolith takes the collision resistance of SHA-256 as about
    128 bits by effective cost against both adversaries. It does not
    claim more than about 85 bits against a quantum adversary by query
    complexity; a quantum collision search below 2^128 in cost would
    change this. The Noise specification states no preference between
  SHA-256 and BLAKE2s; SHA-256 is the more widely analyzed and SHA-2 is
  in the dependency tree anyway. SHA-512 appears only where RFC 10073
  puts it.
- HKDF-SHA256 derives the keys of the recovery kit, as RFC 5869 defines
  it, with the label as salt. The Noise HKDF derives the session keys.

The storage primitives (Argon2id, XChaCha20-Poly1305, HKDF-SHA256) are
unchanged. XChaCha20-Poly1305 is used there because the nonces are drawn
at random for every write and a 24-byte nonce makes a collision
negligible.

Dependency selection is recorded in `DEPENDENCIES.md` for crates that are
in use, and in ADR 0002, ADR 0005 and ADR 0015 for the ones that are
selected and not yet added. A library is judged on audit history,
deployment history, cryptographic review, exposure of memory-unsafe code
to hostile input, parser complexity, dependency surface, maintenance and
published advisories. Being written in Rust, or containing C or assembly,
decides nothing by itself. No Rust implementation of ML-KEM, ML-DSA or a
post-quantum Noise has an independent audit (Fact, ADR 0015); the
libraries are taken at the releases that carry the constant-time
hardening of RUSTSEC-2026-0385, which need Rust 1.87 (PQ-11, decided,
section 11).

## 2. Randomness

Everything secret that is generated (authority seeds, transport seeds,
the kit secret, the onion key, ephemeral handshake keys and
encapsulation randomness, signing randomness, capabilities, identifiers,
isolation tokens) comes from the operating system CSPRNG. If the source
reports an error, the operation fails; there is no fallback generator. A
signature in particular is never made with a fixed or a weaker value
when the source fails. Non-cryptographic generators are banned by
`deny.toml`, and will be banned by lint once code exists that could call
one (S17).

The source is read through `getrandom` and nothing else, where a value is
made:

- the session crate: the ephemeral keys of a handshake (an X25519 key and
  an ML-KEM-1024 key pair on each side), the 32 bytes of randomness of
  each ML-KEM encapsulation, and the transport keys it generates. For an
  ML-KEM key pair the value drawn is the 64-byte seed `d || z`, and the
  keys are expanded from it (FIPS 203, ML-KEM.KeyGen_internal); for an
  X25519 key the 32-byte secret;
- the identity crate: the seeds of the authority keys of an inception
  (the 32-byte ML-DSA-65 seed xi and the 32-byte Ed25519 private key),
  the 32-byte secret of every recovery kit, the 32 bytes of hedging
  randomness of every ML-DSA-65 signature, the seeds of transport keys of
  new identities and of a rotation;
- the core: invitation capabilities and message identifiers; the nonce
  and the salt of a fetch (16 bytes each, `PROTOCOL.md` section 18),
  neither secret, drawn from the same source; and, none of them secret,
  the jitter of the delays between attempts to publish a service and
  between attempts to reach a contact, the spread of the first attempts
  at startup and the nonce of a Ping that probes a duplicate session;
- the storage crate: the salt, the vault key and the nonces of the vault
  and of the message store, and the identifiers of local identities and
  contact records; the nonce of the transfer store, the nonce of every
  segment written to a staged file, the identifiers of staged files and
  the keys of an ephemeral installation (section 9.1);
- the Tor crate: SOCKS isolation tokens and the client nonce of
  SAFECOOKIE;
- the development commands of the CLI: message identifiers.

In production there is no way to supply any of them from outside. A
value that is not secret falls back to a fixed one when the source
fails: the middle of the jitter, half the startup spread, a fixed probe
nonce. They only spread attempts in time or tell a live session from a
dead one; a session has at most one Ping outstanding, so its Pong is
told apart by the state of the session, not by its nonce. Every other
value fails its operation, the nonce and the salt of a fetch included.

Tests that need a reproducible handshake fix the ephemeral keys and the
encapsulation randomness. The means to do that is a second random source
that returns fixed bytes. It is compiled only into the tests of the
session crate and into builds made with `--cfg fuzzing`. That flag is
passed by `cargo fuzz` and by the CI job that checks that the fuzz
targets compile, and by nothing else. It is not a cargo feature, so no
crate in a dependency tree can switch it on. `monolith-session` refuses to
compile with it unless its feature `fuzz-harness` is enabled too, which
only the manifest of the fuzz project does; the feature alone adds no
code. Every program depends on that crate, and `monolith-cli` and
`monolith-desktop` refuse the flag themselves whatever the features are,
so no build of the application can contain the fixed source.
`tests/fuzzing-refused.sh` makes those builds in CI and checks that each
guard refuses them. No fixed source exists for the hedging randomness of a signature:
signatures are checked by verifying them, not by reproducing them.

Jitter for reconnect timing and ping intervals uses the operating system
source as well. It does not need to be unpredictable, but one source is
simpler to audit than two.

## 3. Keys of an identity

An identity has the keys of `PROTOCOL.md` section 10.6. Each pair belongs
to one role. The identity itself is not a key: it is the digest of the
first event of its key event log, 32 bytes, and stands for the whole
history of its keys.

| Key | Type | Used for | Used by |
| --- | --- | --- | --- |
| Authority keys | ML-DSA-65 + Ed25519, composite, from the CSPRNG | signing the credentials of their key state, and in the inception the inception; nothing else | Monolith, when a credential or the inception is issued |
| Rotation keys | ML-DSA-65 + Ed25519, composite, derived from a kit | committed to by the current key state; revealed by, and signing, the one event that leaves it (a rotation or an abandonment); never authority keys, never a credential | the recovery kit, offline |
| Transport keys | X25519 + ML-KEM-1024 | authenticating sessions, as the Noise static keys | the session layer, at every handshake |
| Onion key | Ed25519 | reachability of an Onion Service | Tor, under Tor's rules |

- What a side keeps of a key pair is its seed: 32 bytes for an X25519
  key, 64 bytes for an ML-KEM-1024 key (`d || z`), 64 bytes for a
  composite authority key pair (the ML-DSA-65 seed xi and the Ed25519
  private key). FIPS 203 and 204 allow keeping the seed instead of the
  expanded key; the seed is the private key and is protected as such. A
  side never loads an expanded decapsulation or signing key from
  anywhere else, so the checks that exist for that case do not arise
  (`PROTOCOL.md` sections 10.3 and 10.4).
- Independence of generation. The authority keys of the inception, the
  transport keys and the onion key are each generated from CSPRNG output
  of their own, and none is derived from another or from a shared seed;
  so are the authority keys of every later key state.
  The two components of a transport pair, and the two components of an
  authority pair, are made from separate bytes too. The one exception is
  the kit, below.
- The rotation keys are the only keys derived from a secret. The
  kit secret, 32 bytes from the CSPRNG, gives
  both components of the rotation key pair, by HKDF-SHA256 with the
  label as salt (`PROTOCOL.md` section 19.1):

      PRK     = HMAC-SHA256(key = "MONOLITH-V1-KIT-SEED", secret)
      seed_pq = HMAC-SHA256(PRK, "ML-DSA-65" || 0x01)
      seed_ed = HMAC-SHA256(PRK, "Ed25519" || 0x01)

  `seed_pq` is the ML-DSA-65 seed and `seed_ed` the Ed25519 private key.
  Each output is one HKDF block of 32 bytes; the info strings are
  distinct, so the two outputs are independent if HMAC-SHA256 is a PRF.
  This is a seed expanded into the seeds of both components, which RFC
  10073 section 3.1.1 allows. The derivation exists so that the kit is
  short enough to be typed (109 bytes in a QR code, 58 characters
  typed). It does not derive one key of the device from another: the
  kit secret is independent of every other secret, and nobody who holds
  only the keys of the device can compute the rotation keys. Whoever
  holds the kit secret holds both components of the rotation pair, which
  is what the kit is for. The commitment of the current key state is a
  SHA-256 digest of the rotation composite public key (`PROTOCOL.md`
  section 16.1),
  so the current key state shows nothing of the secret.
- The authority keys sign exactly two kinds of input: the signed bytes of
  a credential, which begin with `MONOLITH-V1-CREDENTIAL`, and, for the
  authority keys of the inception only, those of the inception, which
  begin with `MONOLITH-V1-KEY-EVENT`; each label has its own context
  string (`credential`, `key-event`). The rotation keys sign exactly one
  input, the signed bytes of the event that leaves their state. The two
  are never the same key: every verifier refuses an event whose rotation
  keys share a component with the authority keys before or after them,
  or whose authority keys are committed to as rotation keys (`PROTOCOL.md`
  section 16.2; S82). The authority keys are not needed to run a session,
  because no signature is made during one. An implementation can keep
  them locked while it is connected.
- The authority keys are used for signatures only. The Ed25519 component
  is never converted to a Curve25519 key and never used in a
  Diffie-Hellman operation, and the two components of the composite are
  made for it and used for nothing else (RFC 10073 section 3.1).
- The transport keys are used in the Noise handshake and for nothing
  else. The Noise specification asks for exactly that: a static key
  pair should not be used outside Noise. The X25519 key is used for
  Diffie-Hellman, the ML-KEM-1024 key for decapsulation.
- Key separation (S33) is extended to every component of every pair, in
  both families. Where a credential can show a violation it is enforced:
  an endpoint that is the Ed25519 component of the head's authority
  keys, and an X25519 transport key that is the Montgomery form of that
  component or of the endpoint, makes the credential invalid, and no such
  credential is signed (`PROTOCOL.md` sections 10.6 and 11.6). The rule
  catches a key that is reused on purpose or by a bug in key handling.
  It cannot catch keys derived from one secret by other means, which is
  why the keys are generated independently.
- Verification of Ed25519 signatures uses strict rules everywhere
  (`verify_strict`): the signature scalar must be canonical, and public
  keys or R values of small order are rejected. An Ed25519 public key is
  valid only if it decompresses, is torsion-free and is not of small
  order (`PROTOCOL.md` section 10.1). Both of the last two tests are
  needed: the identity element is torsion-free.
- An X25519 public key is valid only if it is canonically encoded and is
  not of small order (`PROTOCOL.md` section 10.2); an ML-KEM-1024
  encapsulation key only if it passes the modulus check of FIPS 203
  section 7.2 (section 10.3). This applies to transport keys and to the
  ephemeral keys received in a handshake.
- Private keys, seeds and the kit secret are stored only in the encrypted
  vault (persistent mode) or in memory (ephemeral mode), except the kit
  secret, which the device holds only from the making of a kit until the
  user confirms or refuses it, and which no backup holds (S80). They are
  never exported in plaintext, never logged, and held in types that
  zeroize on drop and whose `Debug` output shows nothing of the key.

What a stolen key allows (`IDENTITY_LIFECYCLE.md` section 6.1 has the
owner's side):

| Stolen | The thief can | The thief cannot |
| --- | --- | --- |
| Current authority keys (the device, or a backup) | sign credentials with transport keys of its own, until contacts see a rotation; at a contact that holds the active transport keys such a credential stays pending until the user confirms it (F4) | sign any key event: a rotation, an abandonment or a second event at any state (the rotation keys are not on the device once the kit is confirmed); read past sessions |
| Recovery kit | rotate the identity to keys of its own, first; contacts that see its rotation first follow it; abandon it; once the owner has used it, sign a second event at the state the owner made, which contacts behind that state may follow and contacts past it mark as a conflict (`PROTOCOL.md` section 16.5) | read past sessions; issue a credential before it rotates with it, or with a sheet the owner has used |
| Current authority keys and the kit | everything the identity can do: rotate, abandon, issue; indistinguishable from the owner inside the protocol | read past sessions |
| Transport keys | authenticate as the identity when it dials, and answer in its name when it is dialed, at contacts that still hold them active | issue credentials; read past sessions; act against a contact that has promoted a successor |
| Onion private key | receive the connections made to that address | complete a handshake; learn who connects |
| The whole device, kit not confirmed | rotate first, and everything above | read sessions it did not keep |

Revocation is rotation. A compromised transport key is replaced by a
successor credential and retired at each contact that promotes the
successor (`PROTOCOL.md` section 11.4). A compromised authority key is
replaced by a rotation with the kit, after which every credential of the
superseded key state is refused (S36). There is no other revocation, and
what each case leaves open is in section 5.5.

## 4. Session handshake

Pattern: hybrid XK, `Noise_hybridXK_25519+MLKEM1024_ChaChaPoly_SHA256`.

    <- s
    ...
    -> skem, e, es
    <- ekem, e, ee
    -> s, se
    <- skem

`s` and `e` stand for an X25519 key and an ML-KEM-1024 key together.
`PROTOCOL.md` section 4 gives the parameters, the processing rules and
the bytes, and is the normative text. In short:

- Prologue (52 bytes): the label `MONOLITH-V1-SESSION`, the suite byte and
  the responder's identity. It is hashed into `h`; it is not secret and
  is not mixed into keys.
- Static keys: the transport keys of each side, X25519 and ML-KEM-1024.
  The initiator takes the responder's from a credential of the responder
  that it verified against the responder's key event log, never from a
  card alone.
- Ephemeral keys: an X25519 key and an ML-KEM-1024 key on each side,
  generated per handshake, never stored, never reused.
- Payloads: empty in messages 1, 2 and 4; the initiator's card and
  credential in message 3.
- The four messages are exactly 3184, 3184, 6872 and 1600 bytes, 14840
  in all.

### 4.1 Why XK

The pattern is XK because the responder is authenticated by both
families before the initiator's identity leaves the initiator (S51). An
initiator dials identities it holds as contacts or has asked to become
contacts, and it knows the responder's transport keys beforehand, from
the credential it verified. Message 2 proves that the answering party
holds both of those keys. Only then does the initiator send its
transport keys, its card and its credential in message 3, encrypted so
that only that responder can read them. In a pattern in which the
initiator sends its static keys first (XX, or a pattern without
pre-messages), an active adversary at the endpoint would learn the
initiator's identity before the initiator had checked anything.

The cost is that the initiator must hold the responder's transport keys
before the first message. A first contact therefore starts with a fetch
on the same stream (`PROTOCOL.md` section 18, PQ-6). The lab measured a
variant without the fetch, hybrid XXpsk0, with the same compromise
matrix and one round trip less; it would add a second pattern to
specify, implement and analyze, and was not taken (PQ-6).

### 4.2 What each token contributes

The session keys come from a chain, the Noise chaining key `ck`, into
which every secret of the handshake is mixed by `MixKey` or
`MixKeyAndHash`, and every public value, key and ciphertext is mixed
into the handshake hash `h`. Each token adds one input:

| Token | Message | Mixes | What it gives |
| --- | --- | --- | --- |
| `skem` | 1 | the secret of an encapsulation to the responder's static ML-KEM key | the responder must hold that key to read anything after message 1: authentication of the responder under ML-KEM, and confidentiality to the holder of the static key |
| `e` | 1 | the initiator's ephemeral X25519 and ML-KEM public keys, into `h` | freshness and the ephemeral halves |
| `es` | 1 | X25519 between the initiator's ephemeral key and the responder's static key | the responder must hold the static X25519 key: authentication of the responder under X25519 |
| `ekem` | 2 | the secret of an encapsulation to the initiator's ephemeral ML-KEM key | an ephemeral post-quantum contribution that no static key opens: forward secrecy under ML-KEM |
| `e` | 2 | the responder's ephemeral X25519 and ML-KEM public keys, into `h` | freshness; the responder's ephemeral ML-KEM key is generated and sent but never used, because `clatter` couples the two halves of `e` |
| `ee` | 2 | X25519 between the two ephemeral keys | an ephemeral classical contribution: forward secrecy under X25519 |
| `s` | 3 | the initiator's static keys, encrypted into `h` | the initiator's keys, to the responder, sealed under keys of both families |
| `se` | 3 | X25519 between the initiator's static key and the responder's ephemeral key | the initiator must hold its static X25519 key |
| `skem` | 4 | the secret of an encapsulation, made by the responder, to the initiator's static ML-KEM key | the session keys depend on a secret that only the holder of the initiator's static ML-KEM key can decapsulate: authentication of the initiator under ML-KEM, which the responder obtains only when the initiator's first frame after message 4 decrypts. Message 4 is the responder's and proves nothing about the initiator |

Then `Split()` gives the key of each direction. The responder's proof of
both static keys is in the tag of message 2, which is under keys that
depend on `es` and on the `skem` of message 1. The initiator's proof of
its static X25519 key is the tag of the payload of message 3, under a key
that depends on `se`. Its static ML-KEM key is proven by nothing it sends
in the handshake: message 4 is the responder's encapsulation to that key.
The proof is the initiator's first frame after message 4, under a key
that depends on the secret of that encapsulation, so the responder takes
the initiator's transport keys as authenticated only when that frame
decrypts.

### 4.3 The combiner

- Design. No standalone KEM combiner is used, and none is standardized
  for X25519 with ML-KEM-1024 (Fact: the IETF composite KEM draft pairs
  ML-KEM-1024 with P-384, P-521 and X448 only, and X-Wing is ML-KEM-768
  only). The two families meet in the Noise chaining key, which is how
  Noise combines any two secrets: each `MixKey` is an HKDF keyed by the
  chaining key, with the new secret as input.
- Argued. Keys derived this way are pseudorandom if either input to the
  chain is, which is the dual-PRF argument made for hybrid key exchange
  in TLS: the output of an HKDF whose salt is secret and pseudorandom, or
  whose input key material is, is pseudorandom. The PQNoise paper proves
  its KEM patterns in the fACCE model and states that the proof covers
  hybrid PQNoise protocols in general. No proof of this exact hybrid XK
  exists (Fact: none found). The session keys of this pattern are
  pseudorandom if the adversary cannot compute at least one of the
  secrets mixed in, and the secrets of the two families are independent
  inputs.
- Argued. The transcript hash binds every public key and ciphertext: `e`
  keys and `ekem` ciphertexts by `MixHash`, `s` keys and `skem`
  ciphertexts by `EncryptAndHash`, the pre-message keys by `MixHash`, and
  the prologue (version, suite, responder identity) first. This is what a
  combiner such as X-Wing adds by hashing the ciphertext and the keys
  into its output, and here it is a property of Noise.
- Order within messages. `skem` comes first in message 1 and in message
  4. In message 1 it puts the responder's ML-KEM static key into the
  chain before the payload, so message 1 is already sealed by both
  families of the responder: it is readable only when both X25519 and
  ML-KEM fall, or with the responder's keys (Measured, the lab's matrix,
  `results/matrix-hybrid.txt`). Message 1 carries an empty payload, so
  nothing depends on this.
- ML-KEM implicit rejection. A wrong ciphertext decapsulates to a
  pseudorandom secret, not an error (FIPS 203). The failure shows only at
  the next AEAD check, as a tag that does not verify (Measured,
  `tests/hybrid_transcript.rs`). No code branches on it.
- Downgrade. There is one suite and no negotiation. The version and suite
  are in the prologue, the protocol name and every signed structure. A
  client accepts nothing of the classical baseline, whose cards are
  refused by their length.
- Open. A proof for this pattern, and for the combination of the two
  families in its chain.

### 4.4 Binding the identity: the prologue

Noise authenticates transport keys. A credential says that an identity
vouches for them. It does not say that the holder of the transport keys
agrees to be that identity. Without more, an identity could sign a
credential naming another party's endpoint and transport keys, and a
peer that took it would complete a handshake with that other party and
attribute the session to the wrong identity. This is the misbinding that
the SIGMA paper describes for certified Diffie-Hellman keys. The
responder therefore puts its own identity into the prologue, and the
initiator the identity it dialed. If they differ, message 1 fails. The
same binding for the initiator's side comes from message 3: the
credential is inside the handshake, so it is the holder of the transport
keys who presents it (rule F2, section 5.2).

### 4.5 Key confirmation

- After message 2 the initiator has authenticated the responder under
  both families: message 2 is readable only by a holder of both of the
  responder's transport secret keys.
- After message 4 the initiator knows that the responder processed
  message 3: the empty payload of message 4 is sealed under a key that
  depends on the chaining key after message 3 and on the secret of
  message 4, which only that responder holds. This is key confirmation
  of the responder to the initiator. It confirms nothing about the
  initiator.
- The responder has no key confirmation from the initiator until the
  initiator's first frame after message 4 decrypts: that frame is under a
  key that depends on the secret the responder encapsulated to the
  initiator's static ML-KEM key in message 4, so only the holder of that
  key can have sent it. The responder admits the initiator only after
  that frame and after the initiator's credential has verified with the
  initiator's log (`PROTOCOL.md` section 4.9). It delivers nothing from
  the initiator and changes no state for it before both.

### 4.6 What the handshake gives

In the terms of the Noise specification (section 7.7), the authentication
and confidentiality levels of the classical XK pattern apply to the
X25519 half. The lab's compromise matrix checks the hybrid pattern as
the design claims it (section 5.4). What each message gives, read from
the token table of section 4.2:

| Message | Sender authentication | Confidentiality for the recipient |
| --- | --- | --- |
| 1 | none | sealed to the responder's static keys of both families; its payload is empty, so it protects nothing |
| 2 | the sender holds both static transport keys of the responder, resistant to key compromise impersonation | to the initiator's ephemeral keys of both families |
| 3 | the sender holds the static X25519 key it presented | to the holder of the responder's static keys, with forward secrecy from `ee` and `ekem` |
| 4 and every frame | the sender holds the static ML-KEM key it presented (message 4), and then the session keys | to the initiator, with forward secrecy |

Identity hiding (section 7.8 of the specification): the initiator's
static keys and identity travel in message 3, encrypted with forward
secrecy to an authenticated party. The responder's transport keys are
not transmitted; a passive observer can check a candidate key only by
holding it. Whoever holds a responder's card can fetch its transport keys
and log, so this hides nothing from a card holder.

Published analyses of XK are Noise Explorer (symbolic) and the fACCE
analysis (computational). They cover the classical pattern, and do not
cover the hybrid pattern or the binding of keys to Monolith identities,
which is section 5. PQNoise covers the KEM patterns in general (section
4.3).

### 4.7 Checks of the implementation

What the lab ran, and what it did not (`research/pq-lab`; the numbers
are from the lab's tests, which show that a model behaves as the design
says and nothing about the cryptography):

- Independent vectors (Wycheproof and CCTV at pinned commits,
  `tests/vectors.rs`): X25519 (518 cases, the 31 with an all-zero result
  refused as the protocol refuses them), Ed25519 strict (210, 8
  "acceptable" cases refused by strict verification), ChaCha20-Poly1305
  (316 with a 96-bit nonce), ML-KEM-1024 (100 key generations, 133
  encapsulations, 136 invalid keys refused, 202 decapsulation cases, all
  1040 CCTV modulus keys refused), ML-DSA-65 (210 verifications, 84
  signatures reproduced from seeds, 21 refusals or internal-interface
  cases).
- The composite: the test vector of RFC 10073 Appendix E for
  `id-MLDSA65-Ed25519-SHA512` (`tests/composite.rs`). The RFC's signatures
  verify with and without their context, its private key gives its
  public key, the Ed25519 component made by the lab equals the RFC's byte
  for byte, and a signature made by the lab verifies under the RFC's key.
  The ML-DSA-65 component is hedged, so only its verification can be
  compared. It is one vector and one key pair. The composite also fails,
  as tested, for components of two signatures mixed, keys of two
  identities, a component made outside the composite, a stripped
  signature and another context.
- A second implementation (`tests/clatter_vectors.rs`): the lab's engine
  gives the same bytes on the wire and the same transport keys as
  `clatter` 2.3.0 for this pattern, which also confirms the seed format
  `d || z` across two releases of `ml-kem`; and the same bytes as `snow`
  0.10.0 for the classical XK (`tests/engine.rs`). The product engine is
  checked in CI against vectors recorded from both, written by a separate
  tool, so that neither library is a dependency of the product (ADR
  0015).
- Transcript negatives (`tests/hybrid_transcript.rs`): a bit changed at
  any sampled position of any message, a truncated or extended message,
  another prologue, another responder key of either family, a replayed
  message 1, a reflected message, and messages of two interleaved
  sessions each fail, at the message that was changed.
- Not covered: constant time, fault injection, and the `ctutils`
  hardening of RUSTSEC-2026-0385, which needs the releases that require
  Rust 1.87 (ADR 0015).

### 4.8 Cost

Measured on the loopback and across the private Tor network
(`bench_hybrid`, `torprobe dial-hybrid`); the figures are in the
appendix of `IMPLEMENTATION_PLAN.md`, and none is repeated here except
the ones that bear on abuse. A responder spends about 3 microseconds on a
refused fetch request and 110 on a random message 1; a page of 8 events
costs 2.82 ms to verify from nothing and 2.78 ms offered to a contact
that holds it (`results/bench-hybrid-windows.md`). The cost a caller can
impose, by message, is in `PROTOCOL.md` section 4.5.

### 4.9 What the handshake does not give

Deniability, as in the classical baseline: none. No signature is made
during a session, but a credential and a key event are signed statements,
and a peer that holds one can show it (section 5.5). The responder's
ephemeral ML-KEM key is 1568 bytes sent and never used. Traffic volume
shows the length of the initiator's log, 7446 bytes an event, at most 64
events a connection, to an observer inside Tor.

### 4.10 Formal verification

A symbolic model of the handshake, in ProVerif 2.05, is in
`research/pq-lab/formal/hybrid_xk.pv`; `make-variants.sh` writes a file
for each set of broken families. The results, times, assumptions and
limits are in `research/pq-lab/formal/RESULTS.md`, which is the source of
this section.

What the model covers. One honest initiator and one honest responder,
each with any number of sessions, and an attacker that controls the
network and knows both static public keys. X25519 is a group with the
commutation equation and no other; ML-KEM is a function of the public key
and the coins, recovered with the matching secret key; HKDF is two free
functions; ChaCha20-Poly1305 decrypts only with the key and associated
data it sealed with. A broken family is an attacker given every honest
secret key of that family, static and ephemeral. The queries:

- the payload of message 3 (the initiator's card and credential, which
  stand for its identity) is never known to the attacker;
- the initiator's first transport frame is never known to it;
- what the responder sends after it admitted the initiator is never
  known to it;
- injective correspondence for the responder: each time it admits an
  initiator with given static keys and its own keys, that initiator ran
  the handshake with it, a distinct run each time;
- the same for the initiator, which accepts after message 4;
- two sanity queries, which must be reachable, so that the correspondences
  do not hold only because a side never finishes.

Results (runs of 2026-12-05 and 2026-12-07):

| Broken family | Result |
| --- | --- |
| none | all five queries true; both sanity queries reachable |
| ML-KEM | the same |
| X25519 | queries 1 to 4 true in the run of 2026-12-07 (stopped at 40 minutes in query 5); query 5 true and both sanity queries reachable in the run of 2026-12-05, which used the default name arguments of ProVerif; both abstract the same process |
| both | ProVerif finds the attack with a trace on the payload of message 3 and on the first frame; the two other secrecy and correspondence queries are attacks too, but ProVerif could not rebuild a trace for them; it did not reach the rest |

So in this model, with either family's every honest secret given to the
attacker, the other family alone protects the handshake: the secrecy of
the initiator's identity and of the first frames, and both
correspondences. With both given, the model finds the expected attack,
which shows that the lines that break a family give the attacker the
power they should. No counterexample was found in a variant where a
family holds.

Abstractions. The responder's fresh names are declared with empty
argument lists, so that ProVerif represents each by the session alone;
this changes the abstraction, not the process, so a "true" stays valid,
and the price is precision: ProVerif may report an attack it cannot
rebuild as a trace ("cannot be proved"). HKDF is two free functions.
The associated data of each encryption is a constant naming its place in
the handshake, not the transcript hash; the chaining key, through which
every secret passes, still binds the handshake, but the transcript's
binding of the cleartext parts is not modelled separately.

Limits, as the results file states them. Signatures, the key event log,
the credential's checks, the card and the fetch are not modelled; the
responder accepts exactly the honest initiator's static keys, which is
what a verified credential binds, so a flaw in those checks is outside
what the model can find. The responder's unused ephemeral ML-KEM key and
the AEAD nonces are left out. Compromise of long-term keys during or
after a session is not modelled: forward secrecy and key compromise
impersonation come from the lab's matrix, not from ProVerif. Identity
hiding is modelled as the secrecy of the payloads; whether an observer
can tell two initiators apart was not queried. A symbolic model cannot
show computational bounds, the quality of the dual-PRF combination, side
channels or partial breaks. The result concerns this model of the
handshake. It is not a proof of the handshake as implemented and not a
proof of Monolith Protocol v1.

## 5. Identities

### 5.1 How an identity is bound to a session

Noise authenticates transport keys. The credential, under the head of the
identity's log, says whose they are.

- Towards the initiator: before it dials, the initiator holds the
  responder's key event log, verified from the inception, and a
  credential of the responder under the head of that log (`PROTOCOL.md`
  section 11.6), obtained with the card by the fetch of section 18 or
  kept from an earlier connection. It uses the transport keys in that
  credential. Message 2 proves that the answering party holds them.
- Towards the responder: the initiator sends its card and credential in
  message 3. The responder checks that the transport keys of the
  credential are the ones Noise received, and that the card agrees with
  the credential. After message 4 the initiator sends its log in pages,
  and the responder verifies every event, then the credential's signature
  with the authority keys of the head. Only then is the initiator
  admitted (`PROTOCOL.md` sections 4.4 and 4.7).

No signature is made during a session. The signatures involved are those
of the key events and of the credentials, made when the identity rotates
or changes its transport keys or its endpoint, each a composite
signature checked in full.

### 5.2 The rules Monolith owns

F1. The credential carries the transport keys, and its signature covers
    them, through the transport commitment, a SHA-256 digest of the
    suite and both keys. The credential is the certificate. The card
    is not signed: it is an anchor, the identity with commitments to a
    key state and to the transport keys, checked against the log and the
    credential before anything of it is used (`PROTOCOL.md` section
    11.6).

F2. The holder of the transport keys commits to the identity it acts as.
    A credential shows that an identity vouches for transport keys. It
    does not show that the holder of the keys agrees to be that identity.
    Without F2 the misbinding of section 4.4 is possible. F2 has two
    halves.

    A. Transcript binding. The prologue contains the responder's
       identity: the initiator hashes the identity it believes it is
       dialing and the responder its own, and message 1 fails when they
       differ.

    B. Local-state integrity. A local party, the identity, credential and
       transport private keys that a side brings to a handshake, cannot
       exist unless all belong to one local identity. The only way to
       make one signs the credential from the local authority keys for
       the transport keys that come with it; there is no way to adopt a
       credential from outside as the local one. Without B, local code
       could pair the local transport keys with another identity's
       credential, and the party would answer and initiate as that
       identity with the local keys, which half A cannot see.

    Neither half proves possession of the authority keys during a
    session. Noise proves possession of the transport keys; the signed
    credential provides the identity's authorization of them; half B
    keeps a side from adopting another identity's credential as its own.

F3. The initiator's card and credential travel inside the handshake, as
    the payload of message 3. The responder accepts the identity in them
    only if the card is valid and carries no invitation capability, the
    credential decodes, the two agree, the credential's transport keys
    are byte for byte the static keys Noise received, the identity is not
    the responder's own, and, after message 4, the credential verifies
    with the initiator's log. Because they are inside message 3, it is the
    holder of the transport keys who presents them; that is the
    initiator's half of F2.

F4. The order of credentials prevents rollback, and a newer credential
    takes over only through continuity or the user. The normative text is
    `PROTOCOL.md` section 11.4, which applies the rule to credentials
    under the head of the log. Credentials are ordered by the sequence
    number of their key state, then by epoch, within the verified history
    the receiver holds; epochs start at 1 under each key state, so a
    credential with the largest epoch, signed under a key state by
    whoever copied its authority keys, is older than every credential of
    a later state. In short: the local side holds, per
    contact, the active credential, whose transport keys stand for the
    contact, an authorized successor, a pending successor and the retired
    transport keys.

    - A credential older than the active one, one that contradicts the
      active credential or the authorized successor at its position, one
      of other transport keys not newer than the authorized successor, one
      of the authorized keys older than the announced one, and one that
      states the retired transport keys, does not open a contact session.
    - An older credential of the active transport keys does open one: its
      holder proves the keys that stand for the contact now. It is not
      taken, so the active credential never goes back to an older one.
    - A newer credential with the active transport keys is the active
      credential from then on.
    - A newer credential with other transport keys becomes trusted for
      the contact only through authenticated continuity, an
      EndpointUpdate on a session of the active keys followed by a
      handshake that proves the new keys, or through the user's explicit
      confirmation of exactly that credential. Any other newer one is
      pending and gives no standing.
    - Promotion retires the previous transport keys, and every session
      authenticated with them loses its standing before anything else,
      the duplicate rule included.
    - On a rotation the active transport keys and an authorized
      successor's keys stay, but only a credential under the new head
      puts them to use; a pending successor is dropped; the retired keys
      stay retired. A device restored from a backup signs no credential
      under its backup's key state; it rotates first.

    A credential counts only under the head of the identity's log as the
    receiver holds it (`PROTOCOL.md` section 11.6). An invitation
    capability in a card plays no part. A peer that is not a contact for a
    session is treated as any identity that is not a contact and is not
    told why. The rule is applied in one place, whatever path the
    credential took: an inbound or outbound handshake, an EndpointUpdate,
    a fetch, an import by the user or a confirmation, under the lock of
    the contact, so that a credential cannot be judged twice in two ways
    or against state that changed meanwhile, and a promotion withdraws
    the sessions of the retired keys in the same step.

F5. A transport key, an ephemeral key or a ciphertext that does not pass
    the validity rules is invalid: an X25519 key that is not canonically
    encoded or is of small order, an ML-KEM-1024 encapsulation key that
    fails the modulus check, a ciphertext that is not 1568 bytes, an
    Ed25519 key that is not a torsion-free point other than a point of
    small order. An X25519 result of all zeros ends the handshake. The
    Noise specification leaves all of this to the application
    (`PROTOCOL.md` sections 10.1 to 10.3).

The rules of the key event log (`PROTOCOL.md` sections 16 and 17;
`IDENTITY_LIFECYCLE.md`):

L1. A log is valid only if its inception verifies with its own authority
    keys and every later event is a rotation that reveals the rotation
    keys the event before it committed to and is signed with them, with
    the next sequence number and the previous event's digest, and with the
    keys kept apart (`PROTOCOL.md` section 16.2). Authority keys play no
    part in a rotation: whoever holds authority keys, current or past,
    signs no event. Whoever holds a copy of a used kit can sign a second
    event at the state it made, which contacts past it mark as duplicity
    (L3) and contacts behind it may follow (`PROTOCOL.md` section 16.5).
    The identity is the digest of the inception and never changes.

L2. First seen, extension, older view. A side takes the first valid log it
    sees; extends it with a valid log that agrees with every held event
    and goes further; and never rolls back: an older view that agrees
    changes nothing. A side verifies every event itself, from the
    inception, one event at a time from a state of fixed size, and takes
    no state on trust, no checkpoint (S81).

L3. Duplicity. A valid event that differs from the held one at a sequence
    number is evidence that one key state signed two histories. The record
    is marked in conflict, every session of the identity is withdrawn, no
    credential of it is taken, and the user is shown both events. The mark
    is not cleared by any later log; only the user may delete the record
    (S76).

L4. Abandonment. A rotation signed with the kit whose commitment is all
    zero ends the identity. It needs the kit. The record then opens no
    session and its credentials are refused. The terminal event proves
    itself and is taken whoever brings it: in an EndpointUpdate with the
    sender's last credential, in the pages after message 4, even from an
    initiator the responder does not admit, and in a fetch answer. No
    credential is signed under the terminal state (`PROTOCOL.md` section
    16.4).

L5. Withdrawal on rotation. When a side follows a rotation, every session
    of the identity made under the previous head is withdrawn, and only
    credentials under the new head open sessions (S36, S49 extended).

L6. Restore. A device never signs an event at a sequence number at which it
    has seen an event signed (S77), and a device restored from a backup
    signs nothing until it knows the head of its own log. A contact that
    holds the identity gives a restoring device the events it is missing:
    when the credential of message 3 fails only because the key state it
    names is an event of the identity other than the head, after the pages
    agreed with what the responder holds and the credential's signature
    verified with the keys of that state, the responder sends the events
    that follow, at most 64, and closes (`PROTOCOL.md` section 4.8). This
    is the exception to the rule that a responder sends nothing before it
    has admitted the initiator (S79); it shows a holder of the identity's
    past keys that the responder holds the identity, and nothing else.

### 5.3 What each party learns

| Party | Learns |
| --- | --- |
| Passive observer of the stream | Fixed-size handshake messages (3184, 3184, 6872 and 1600 bytes), then padded frames. Nothing readable. Inside Tor, only the two endpoints see the stream at all. |
| Active party without the responder's card | No Monolith protocol response. Neither a fetch request nor a handshake message 1 gets an answer, and the stream is closed (S35). What it observes is a service that takes bytes and closes the stream, and, at the Tor level, that the Onion Service is reachable. |
| Active party with the responder's card | The responder's key event log and current credential, by the fetch, which is the identity's own to hand to every holder of its card. That the holder of both transport keys is live at the address. No signature made for it, and nothing it could show to others. |
| Party that answers at the address without the transport keys | A message 1 it cannot use. The initiator stops at message 2 and has sent no identity. Obtaining the keys later reveals nothing from what was recorded. |
| Authenticated initiator the responder does not hold as a contact | That the responder takes its pages and credential and then closes or queues a request. Nothing about the contact list. |
| Authenticated responder | The initiator's card and credential, its transport keys and endpoint, and its log (the whole log, or its last 64 events if it is longer). |
| A prober who holds the card of an identity X, running a handshake with its own transport keys and X's card and a credential naming X in message 3 | Nothing about what the responder holds of X: the responder reads every page, verifies every event whether it holds it or not, and sends nothing but the close before the credential verifies. The one residue: for a log longer than 64 events, whether the responder holds its early part, from the timing of the close (`PROTOCOL.md` section 4.7, `THREAT_MODEL.md`). |

Order. The responder is authenticated in message 2, under both families.
The initiator reveals its transport keys and its identity in message 3,
after that, with forward secrecy. An initiator dials only identities it
holds as contacts or has asked to become contacts, and both receive its
card in any case, so the last rows disclose nothing new. Message 3 exists
only after the initiator's contact store admitted the authenticated
responder as such a contact: the session crate makes it in that
admission and nowhere else, and the initiator writes it only once the
state the admission depended on is durable and while the session has not
been withdrawn (S50, S51).

A responder's handshake does not depend on what it holds about the
initiator. Its messages, its timing up to message 3 and its failures are
the same for a contact, a stranger and a blocked identity, and message 4
is empty for the same reason: an earlier design in which the responder
stated in message 4 what it held of the initiator's log would have
answered the probe above (ADR 0017).

The invitation capability has no part in the handshake or in the rules of
section 5.2. It is looked at after the session is authenticated, only
inside a ContactRequest, and it decides only whether the request is
considered (`PROTOCOL.md` section 12). Holding it proves nothing about who
the holder is, and it is no substitute for the handshake. It is in the
card, outside the signed credential, so a credential does not show
that its identity still accepts a capability (`PROTOCOL.md` section
12.3).

### 5.4 Informal security argument

Each claim holds if either family holds, unless it says otherwise.

- Impersonating the responder needs both of the responder's transport
  private keys: message 2 is authenticated under keys that depend on the
  static X25519 key (`es`) and on the static ML-KEM key (`skem`). An
  adversary that has broken one family still needs the other key.
- Impersonating the initiator needs the transport private keys of a
  credential that verifies with the initiator's log: message 3 and
  message 4 are authenticated under keys that depend on both its static
  keys, and the credential must name them.
- Forging a credential or a key event needs a forgery of both components
  of a composite signature (S73). That is the only place where breaking
  both signature families defeats the protocol; breaking both key
  exchange families is what defeats confidentiality (section 5.5).
- Man in the middle. An attacker between A and B has to run its own
  handshake with each. Towards A it cannot produce message 2. Towards B it
  can only present a credential of its own, with a log of its own.
- Misbinding. Covered by F2 and F3.
- Replay. Each handshake uses new ephemeral keys of both families on both
  sides. A replayed message 1 is answered with a message 2 that only the
  original initiator could use. A replayed message 3 does not fit another
  responder ephemeral key. A frame of another session does not decrypt. A
  fetch answer is bound to its request and to a fresh salt; an older log
  or credential changes nothing.
- Reflection. Initiator and responder play different parts in the pattern,
  the prologue names the responder, and each side refuses its own
  identity.
- Key compromise impersonation. Someone who holds A's transport private
  keys cannot pose as B towards A; the pattern is resistant from message
  2 on (Measured, the lab's matrix).
- Stale credentials and takeover. F4 and L1 to L6, within the limits of
  section 5.5. A copied authority key alone gives newer credentials but
  not the standing of the contact: without continuity from the active
  keys they stay pending until the user confirms one, and it cannot
  rotate the identity.

Compromise of families, summarized from the lab's matrix
(`results/matrix-hybrid.txt`, `tests/matrix.rs`, Measured; the cells
marked A are Argued). "Holds" means as the design claims it; the
properties are those named in the rows of section 5.5.

| Broken | Handshake: confidentiality, identity hiding, authentication | Credentials and key events | Recorded sessions |
| --- | --- | --- | --- |
| nothing | holds | unforgeable | sealed |
| X25519 | holds | unforgeable | sealed |
| ML-KEM | holds | unforgeable | sealed |
| Ed25519 | holds | unforgeable | sealed |
| ML-DSA | holds | unforgeable | sealed |
| X25519 and ML-KEM | lost | unforgeable | lost |
| Ed25519 and ML-DSA | holds towards contacts that hold the transport keys; lost where the forgeries decide (below) | credentials and second events at published states forgeable; no rotation past the head | sealed |
| all four | lost | credentials and second events at published states forgeable; no rotation past the head | lost |

Anonymity and unlinkability are Tor's in every row (section 5.5). With
Ed25519 broken, an adversary can also publish descriptors for an onion
address and turn connections away, which costs availability and does not
authenticate anyone, because a redirected endpoint fails the log and
credential checks or the handshake. With both signature families broken,
the adversary signs for every key it can see: credentials under any
head, with the published authority keys, and a second event at every
published state from 1 on, with the rotation keys that the event after
it revealed, which contacts behind that state may follow and contacts
past it mark as duplicity. It cannot rotate past a head, whose rotation
keys the commitment
hides until the owner publishes them. Sessions with a contact that holds
the identity's active transport keys stay authenticated and sealed by
the transport and ephemeral keys; F4 keeps a credential with new
transport keys pending until the user confirms, as in the classical
baseline. A responder that does not hold the identity, and an initiator
that imports a card the adversary made, take the adversary for the
identity (`THREAT_MODEL.md` section 8). That scenario is the analogue of
a stolen identity key in the classical baseline.

### 5.5 What is not claimed

- Deniability. Monolith makes no deniability claim. A session contains no
  signature, but a credential and a key event are signed statements, and
  a peer that holds one can show it.
- Post-quantum anonymity. Tor's own onion service cryptography is
  classical. Monolith's guarantees (confidentiality, identity hiding,
  authentication, unforgeability of credentials and events, forward
  secrecy, that only the committed rotation keys can extend the log, that
  no second history is made from published keys) do not depend on Tor's
  cryptography. Anonymity, unlinkability and availability do: with Tor's
  curves broken, an adversary links circuits, onion addresses and timing,
  and can hijack an onion address. Monolith Protocol v1 does not claim
  post-quantum anonymity and must not be described as giving it
  (`THREAT_MODEL.md`, PQ-12).
- Both families broken. If X25519 and ML-KEM both fall, recorded and live
  sessions are readable; if Ed25519 and ML-DSA both fall, credentials and
  second events at every published state can be forged, and the identity
  can be taken over at contacts behind the forged state, at new contacts
  with an older card or a forged one, and at responders that do not hold
  it; a rotation past the head cannot be forged, since the commitment
  hides its keys. With all four broken, nothing else holds. This is the
  limit of a design that needs one family to hold.
- A flaw in the code that combines the halves. A hybrid does not protect
  against a flaw in the Noise engine, the composite verifier or the log
  and credential checks. A side channel or a wrong result in one
  implementation acts like the compromise of the keys it touches, or of
  the family if it is systematic.
- Rotation and recovery, and their limits (`IDENTITY_LIFECYCLE.md`
  sections 6 and 7). The classical baseline had no rotation of the
  identity key and no recovery from its theft. Monolith Protocol v1 has
  pre-rotation and the kit, with rotation keys kept apart from authority
  keys (ADR 0019), and claims these things and no more:
  - A stolen authority key with the kit safe and the active transport
    keys safe: the thief can sign newer credentials, and they reach
    contacts only as pending successors. They do not replace the active
    keys unless the user confirms one. The owner rotates with the kit,
    after which credentials of the superseded state are refused. Towards a
    party that holds no record of the identity, the thief is the
    identity until it learns better. The thief signs no key event.
  - A stolen kit is a takeover. Whoever reads it can rotate the identity
    to keys of its own; contacts that see its rotation first follow it,
    those that see both mark duplicity. The owner can only race it, or
    rotate pre-emptively when it suspects the kit was seen. A kit that the
    owner has used holds rotation keys that the log has revealed: they
    sign no credential, but a thief of the old sheet can sign a second
    event at the state the owner made, which contacts behind that state
    may follow (R1 of ADR 0019, accepted). Destroying the old sheet is
    the user's job.
  - Without witnesses, first seen is local. Two contacts can first see two
    histories, and neither learns of the other unless they compare;
    Monolith's contacts do not gossip. Duplicity is detected where both
    histories reach one contact.
  - When every credential is compromised (the current authority keys and
    the kit, or both families), the owner cannot be told apart from the
    adversary inside the protocol. Only another anchor helps: the user
    comparing fingerprints out of band, and a new identity. KERI and TUF
    state the same limit.
  - A device before its kit is confirmed holds the rotation keys; a theft
    in that time is a theft of the identity. A user who declines the kit
    has an identity that can never rotate, be recovered or be abandoned.
  - A stolen transport key alone authenticates as the identity towards any
    party that still holds it active. Rotating the transport keys retires
    it at each contact that promotes the successor; until then it works. A
    party that has never seen the identity, or never saw a newer
    credential, accepts a stale one: it has nothing to compare it with.
  - A stolen backup gives its thief the authority keys of its time, which
    sign credentials and no event, until the owner's next rotation. A
    device behind its own log is recovered with the kit and the events its
    contacts give it; with no backup at all there is no recovery (section
    11, P12).
  - After a recovery, the device's transport keys are those of the backup;
    the device therefore issues a credential with new transport keys.
  There is no automatic healing, and no revocation of an invitation
  capability in the key sense: revoking a capability (`PROTOCOL.md`
  section 12.3) is a local decision about which contact requests to
  consider, and it changes no key.
- Binding to the onion address. A session is not tied to the endpoint that
  was dialed (`PROTOCOL.md` open question P2). A party that forwards bytes
  between an initiator and the real responder is not detected. It learns
  nothing and can change nothing.
- Protection against a compromised endpoint. Keys in the memory of a
  compromised machine are compromised.
- An audit. Nobody outside the project has reviewed the composition, the
  rules F1 to F5 and L1 to L6, the hybrid engine, or Monolith's use of
  any library. No Rust implementation of the post-quantum primitives has
  an independent audit. The internal reviews are not an external review
  and not a formal verification (section 4.10). What an independent
  review must cover is listed in section 11.

## 6. Transport

- Each direction has its own cipher state from the Noise `Split()`.
- One frame is one Noise transport message: ChaCha20-Poly1305, 64-bit
  counter nonce starting at zero, empty associated data, a 16-byte tag.
- Frames are processed strictly in order on a reliable stream. A frame that
  fails authentication ends the session at once, so an attacker gets one
  forgery attempt per session.
- A frame that is replayed, dropped or reordered fails authentication,
  because the receiver's counter no longer matches. A frame of another
  session fails because the key differs.
- Length is the only thing visible outside the encryption, and it is
  quantized by padding (`PROTOCOL.md` section 5).
- Monolith adds no sequence numbers. Repetition at the level of messages
  is handled by the messages: a chat message that is sent again after a
  reconnect keeps its MessageId and is delivered once, and a credential
  that is sent again is judged by its key state and epoch.
- The frames after message 4 are protected by the keys of both families:
  the key of each direction is a function of every secret mixed in during
  the handshake (section 4.2). An adversary that cannot compute one of
  them does not know the key.

## 7. Session lifetime and rekeying

A session ends, and a new handshake replaces it, when the first of these is
reached:

| Limit | Value | Counted |
| --- | --- | --- |
| Age | 24 hours; 48 hours while a file transfer is active | from the end of the handshake, on each side's own clock |
| Frames | 2^32 | per direction |
| Ciphertext bytes | 2^40 | per direction, the sum of the frame length fields |

The plaintext carried is always less than the ciphertext: 16 bytes less
per frame.

The cipher forces none of these. A Noise cipher state allows 2^64 - 1
messages, and integrity does not wear out with volume because one failed
frame ends the session. The limits bound how long one set of keys is in
use and make a long-lived connection take new ephemeral keys regularly,
of both families. The age limit is the one that is reached in practice.
With the block size of 1024 the byte limit is reached before the frame
limit, at about 2^30 frames; the frame limit is the ceiling of the
counter whatever the block size is.

The age limit is deferred while a file transfer is active, so that the
clock does not cut a transfer off, but never beyond 48 hours in total. No
new transfer starts on a session that is past 24 hours, and a transfer
that begins later does not extend the session.

Both sides count. A receiver that sees its peer exceed the frame or byte
limit treats that as a violation. For the age it allows a grace of
`SESSION_CLOSE_GRACE` (120 seconds) past the limit before it does the
same: the two sides start their clocks up to one handshake apart, and the
Close that ends a session at its limit has to be taken as a Close, not as
a violation. The age is measured with a monotonic clock, which on Linux
does not advance while the machine is suspended.

The limits are constants of the protocol. Nothing negotiates them and no
configuration changes them.

There is no in-band rekey. The Noise `Rekey()` function is not used. A
reconnect is a complete new handshake with new ephemeral keys of both
families, which is simpler to reason about than a rekeyed session and
gives new forward secrecy. It costs 14840 bytes of handshake and the
initiator's log (7446 bytes an event, at most 64 events), a cost that
the 24-hour age limit makes small. The side that reaches a limit sends
Close and dials again; unacknowledged messages are resent on the new
session.

There is no session resumption, no pre-shared key and no data before the
handshake is complete.

Tests run with reduced values to exercise the path. The means to set
reduced values exists only in test builds of the session crate.

## 8. Forward secrecy and key lifetime

| Secret | Generated | Lifetime | Stored | Cloned | Erased |
| --- | --- | --- | --- | --- | --- |
| Authority seeds (ML-DSA-65 seed and Ed25519 key) | by Monolith, from the CSPRNG, at the inception and at every rotation | until the next rotation | vault, or memory in ephemeral mode | no | by its type on drop |
| Kit secret, and the rotation seeds derived from it | by Monolith, with each key state | until the user confirms or refuses the kit | on the device only until then (S80); never in a backup | no | on confirmation or refusal, and by its type on drop |
| X25519 transport private key | by Monolith, independently | until replaced by a newer credential under the rules of `PROTOCOL.md` section 11.4 | vault, or memory in ephemeral mode | one copy per handshake, into the engine | by its type on drop; the copy when the handshake ends |
| ML-KEM-1024 transport seed `d \|\| z` | by Monolith, independently | as the X25519 key; the decapsulation key is expanded from the seed when needed | vault, or memory in ephemeral mode | the expanded key for the handshake | by its type on drop; the copy when the handshake ends |
| Onion Service private key | by Tor or by Monolith | until the endpoint is retired | vault, or memory in ephemeral mode | no | by its type on drop |
| Ephemeral X25519 private key | per handshake | one handshake | never | no | when the handshake ends |
| Ephemeral ML-KEM-1024 seed and decapsulation key | per handshake | one handshake | never | no | when the handshake ends |
| X25519 results and ML-KEM shared secrets | per handshake | until mixed into the chaining key | never | no | when mixed |
| Chaining key | by the engine | from the first message until `Split()` | never | no | at `Split()`, as soon as the two cipher states are derived from it |
| Handshake hash | by the engine | the session object; it is not a secret (`PROTOCOL.md` section 4) | never | one copy, into the session object | not erased |
| Frame cipher keys | by the engine | one session: at most 24 hours, 48 with a file transfer, plus the grace of section 7 for receiving | never | no | when the session ends: on a violation, when a Close was received, when the local Close has been made, or when the stream is reported closed |
| Hedging randomness of a signature | per signature | one signature | never | no | after the signature |
| Fetch keys | derived from the card, per request | one answer | never | no | by its type on drop |
| Invitation capability | by Monolith | until revoked | vault, and inside every card that carries it | only by an explicit `clone`: with a card that carries it, and once into a session that sends a request with it | by its type on drop, every copy |
| Vault key | derived at unlock | while the vault is unlocked | never | no | by its type on drop |
| Message store key | derived from the vault key at unlock | while the vault is unlocked | never | no | by its type on drop |
| Transfer store key | derived from the vault key at unlock | while the vault is unlocked | never | no | by its type on drop |
| Staging key | derived from the vault key at unlock | while the vault is unlocked | never | no | by its type on drop |
| Blob key | derived from the staging key and the blob identifier | while a staged file is open | never | no | by its type on drop |
| Store and staging keys of an ephemeral installation | drawn at start | the process | never | no | by its type on drop |

Session keys and ephemeral keys are never written to storage. Types that
hold a secret do not derive `Debug`; that includes the records of the
vault that hold the stored secrets, whose `Debug` is written out and
prints none of them.

Forward secrecy. The session keys depend on two exchanges between
ephemeral keys, `ee` (X25519) and `ekem` (ML-KEM-1024), besides the
exchanges with the static keys. The ephemeral secrets are never stored
and are erased when the handshake ends. A later compromise of any
long-term key therefore does not reveal a recorded session:

- the transport keys of either side give `es`, `se` and both `skem`
  secrets, and not `ee` or `ekem`;
- the authority keys play no part in any session key, because no
  signature is made during a session and nothing of them is mixed into
  the chain;
- the onion key plays none either.

Harvest now, decrypt later. A recorded session, with its message 3 and
every frame, is sealed under keys that mix both families. An adversary
that records it today and gets a quantum computer, or a break of
X25519, later, still faces the ML-KEM-1024 half, whose ephemeral
decapsulation key exists only for the handshake; one that breaks
ML-KEM later still faces the X25519 half. Only both together reveal it
(Measured, the lab's matrix: the rows X25519 broken and ML-KEM broken
keep forward secrecy, the row with both lost it). An adversary that
holds the responder's transport keys at the time can pose as the
responder to an initiator that dials it and read what that initiator
sends, its card and credential included; the remedy is rotation, and
stealing the keys gives no way to pass as the initiator.

What the compromise of a key gives, in short: transport keys, the
ability to pose as the identity at contacts that hold them active, as
section 3 says, and nothing of the past; authority keys, credentials and
no rotation; the kit, a rotation, and the loss of the identity if the
thief is first seen; none of them, recorded sessions.

An invitation capability leaves the device inside every card that carries
it, and the user decides where that card goes: to one person, or published
for anyone (`PROTOCOL.md` section 12.2). A capability in a published card
is public, and Monolith does not call it secret. Inside Monolith it is
still handled as a sensitive value, whatever the user did with the card:
the device may hold capabilities that were never published, and a copy
left in freed memory would let a reader of that memory produce requests
that pass the invitation check until the user revokes it. Its type is
therefore not `Copy`. It is cloned only where an owner needs its own copy:
a card that carries it is cloned where a session keeps the card that
stands for its peer, and a session keeps the capability that a request to
its peer carries. `Clone` is written out, not derived. Each value
overwrites its 16 bytes when it is dropped. Monolith makes a best-effort
attempt to erase invitation capabilities when their owners are dropped:
the bytes a decoder read before they became a capability, copies the
compiler made and the text form of cards the user handed out are not
reached. The wire form is unchanged.

Erasure: Monolith's own types for private keys, seeds, the kit secret and
invitation capabilities zeroize on drop. The handshake engine holds the
chaining key, the results of its Diffie-Hellman operations, the ML-KEM
shared secrets, the outputs of HMAC and HKDF and the cipher
keys in types that clear their memory when they are dropped; this is a
requirement of the engine, because it is Monolith's own code and no
library's behavior can be pointed to (the classical baseline erased
through resolver types and left the rest of what `snow` held; `snow`
leaves the product, ADR 0015). The states of SHA-256, and those of HMAC
and HKDF, which are made of them, clear themselves through the `zeroize`
feature of `sha2`; the engine and the recovery kit do not compile without
it. What these libraries leave on the stack (`hmac` 0.13.0 and `hkdf`
0.13.0, read on 2026-12-17) no feature clears: the key block of an HMAC,
which is the key XOR a constant, the inner hash, and inside HKDF the
pseudorandom key and the previous output block. They are listed here as a
limit. A key schedule of Monolith's own would remove the last two and not
the first, which holds the same key. The chaining key is erased at `Split()`,
as soon as the two cipher states are derived from it, not when the
handshake object is dropped: the responder still has the initiator's
pages to read after message 4, and nothing of that needs the chaining
key. The rest of the handshake state is dropped when the handshake
completes or fails; what remains is the handshake hash `h`, which is not
secret (Noise revision 34, section 5). The transport state of a session is dropped
when the session ends, by the session object itself; it does not wait
until the caller lets go of that object. Whether the post-quantum
libraries clear their internal state, the expanded keys and the
intermediate values of a decapsulation or a signing, is not established
here and is not claimed; it is checked when they are taken in (Stage 2),
and a library that does not is wrapped or its residue is listed as a
limit.

The encoder of messages and vault records erases a buffer it outgrows and
what it holds when it is dropped, and the plaintext of a vault is held in
buffers that clear themselves. The other buffers that hold a capability or
message content are erased when dropped too: the bytes a signature
covers, made to sign a credential or an event and to verify one; the
encoded card a vault record copies, which may carry the capability of a
contact; the copies `ContactCard::to_text` and `ContactCard::from_text`
make on the way; and the plaintext of every frame a session seals or
opens, with the body it is made from. Message texts, once decoded, are not
erased: the runtime holds each as an ordinary string for as long as the
store keeps it, copies go to the front end and its widgets, and the store
has them on disk while the conversation is kept (P7-20). The base32
encoder and the normalization of a passphrase reserve their whole length
at once, so they leave no copies in buffers they outgrew. The CLI holds
the passphrase it reads from its file in a buffer that is erased. A local
identity that is deleted erases its copies of its secret bytes at once
(`SECURITY_INVARIANTS.md` S40).

In no case does erasure reach copies the compiler made, freed memory that
was reused, pages that were swapped out, or crash dumps. Nor does it reach
what Monolith hands to its caller or the user: a received message, with
its text and names, belongs to the caller once it is returned; the text
form of a card and the kit shown to the user are the user's to keep; and a
party given to a handshake keeps its transport keys until the handshake
drops them. Small values on the stack (the groups of the base32 codec, a
byte read while decoding) are not erased, and the standard library may
copy a file it reads into a buffer it grows. This is listed as a limit,
not hidden.

Secrets are not locked into RAM. Doing so needs `mlock`, which needs
`unsafe` or a dependency that wraps it. On a system with swap, secrets can
reach the swap device. Tails has no swap. The recommendation for other
systems is encrypted swap or none. `monolith doctor` is to report the
swap state; the command is not implemented yet.

## 9. Storage encryption

Specified in `STORAGE.md`. In short: Argon2id derives a key from the
passphrase, that key unwraps a random vault key, and the payload is
encrypted with XChaCha20-Poly1305 under a key that HKDF-SHA256 derives
from the vault key, with the whole header as associated data. The default
Argon2id setting is provisional until the measurement of `STORAGE.md`
section 3.3 is made on the four targets.

What the vault holds is changed by this protocol, and the format moves to
version 2 (PQ-17): per local identity, the seeds of the authority keys
(the ML-DSA-65 seed and the Ed25519 private key), the seed of the X25519
transport key, the seed `d || z` of the ML-KEM-1024 transport key, the
transport keys in rotation, the Onion Service private key, the key event
log and the credentials, with the contacts, the logs and credentials they
hold, and the invitation capabilities. It holds the kit secret and the
next seeds only from the making of a kit until the user confirms or
refuses it (S80), and never afterwards. The exact records are those of
`STORAGE.md`; this document fixes which secrets they must hold and for
how long, and that they are held as seeds, from which the key types are
rebuilt, because the key types themselves cannot be exported.

A profile made by a build of the classical baseline is not a profile of
this protocol (PQ-17). The vault keeps its magic `MNLTVLT\0`; a build of
Monolith Protocol v1 opening a profile reads the first 10 bytes of the
vault, magic and format version, and nothing else. Magic with version 1
is a profile of a classical build: the user is told, and nothing in it is
read further, migrated, changed or deleted. The build contains no reader
of the classical formats and no classical cryptographic code for it; the
recognition is a comparison of 10 bytes. No identity, key, contact or
message of the baseline is carried into this protocol.

The message store (`STORAGE.md` section 5) is a second container of the
same kind, encrypted with XChaCha20-Poly1305 under a key that HKDF-SHA256
derives from the vault key with its own label
(`MONOLITH-MESSAGE-STORE-V1`, apart from the label of the vault payload),
with its whole header as associated data and a random nonce for every
write. It has no passphrase and no KDF of its own; a passphrase change
that keeps the vault key keeps its key. Its payload is padded to a
multiple of `MESSAGE_STORE_PADDING_BLOCK_LEN`, so its length shows the
amount of history only to that granularity. The storage labels belong to
the storage layer and are not labels of the protocol
(`PROTOCOL.md` section 3).

### 9.1 Transfer store and staged files

Decided in Phase 8: `adr/0014-transfer-staging.md`. Specified in
`STORAGE.md` sections 5.1 to 5.5. Monolith still defines no primitive: each
segment of a staged file is an ordinary AEAD message, and the format fixes
what goes into its key, nonce and associated data.

Keys, all 32 bytes, derived with HKDF-SHA256 (RFC 5869, extract then
expand, no salt) and held in types that clear their memory on drop:

    store_key   = HKDF-SHA256(vault_key, info = "MONOLITH-TRANSFER-STORE-V1")
    staging_key = HKDF-SHA256(vault_key, info = "MONOLITH-TRANSFER-STAGING-V1")
    blob_key    = HKDF-SHA256(staging_key, info = "MONOLITH-TRANSFER-BLOB-V1" || blob_id)

`blob_id` is 16 bytes from `getrandom`, never zero. The key of a blob is
always derived from the `blob_id` of the record that names it, never from
bytes read from the blob, and a blob is never written under another key.
The three labels are apart from the labels of the vault payload and of the
message store. A change of passphrase keeps the vault key, so the staged
files stay readable; a rekeying of the vault would have to discard them. An
ephemeral installation draws `store_key` and `staging_key` from `getrandom`
when it starts and writes them nowhere.

The transfer store is a container of the kind of the message store:
XChaCha20-Poly1305 under `store_key`, the 48-byte header as associated
data, a random 24-byte nonce for every write.

A staged file is a header of 32 bytes, not encrypted, and segments of
64490 plaintext bytes (the last one padded with zero bytes). Each segment
is written as

    nonce (24 bytes) || XChaCha20-Poly1305(blob_key, nonce, plaintext, ad)

with a nonce drawn from `getrandom` for each write of the segment. A
segment written again, as the receiver does with the tail of a file after a
crash, gets a new nonce, so a key and a nonce never meet two plaintexts. The
associated data is

    ad = header (32 bytes) || u64 size || u64 index || u8 final

with all integers big-endian, `size` the declared size of the file taken
from the record, which the transfer store authenticates, `index` the
position of the segment, and `final` 1 for the last segment and 0 for the
others. The header holds the blob identifier and the segment length, so a
segment is bound to its blob, to the size of its file, to its place in it
and to whether it ends it.

What happens to a segment that is not the one written for its place:

- A segment moved to another place in the blob, taken from another blob,
  cut, or followed by data where the record says the file ends, fails to
  authenticate. So does one read under a size other than the record's, and
  a last segment that is not marked last.
- Bytes that the blob never sealed for that position, zero bytes of a
  reserved region or old data, fail to authenticate.
- A segment whose padding is not zero is refused, even if it
  authenticates.
- A blob in which no segment authenticates yet (a file of size zero, or an
  incoming transfer with nothing staged) is never authenticated as a
  whole: its header is matched against the record, and its length against
  the reserved length.
- A segment that fails to authenticate is never repaired or used. In an
  incoming blob that is being received it counts as not written, with every
  segment after it, and is written over; in any other blob it fails the
  transfer.

What the format hides is the content of the file and its exact size, which
shows only to within a segment; what it does not hide is in `STORAGE.md`
section 5.6. Test vectors of the blob and of the store, written from the
ADR alone, are in `crates/monolith-storage/tests/transfer_format.rs`, which
also checks that every segment the code writes has a nonce of its own and
that no plaintext shows in the file.

### 9.2 The digest of a file, and what it does and does not say

The digest of a transfer is the SHA-256 of the `size` bytes of the file,
never of the padding. The sender computes it while it stages the file. The
receiver, when the peer says the file is complete:

1. checks that it holds exactly `size` bytes, reads and authenticates
   every segment, and compares the SHA-256 of what it read with the digest
   it received;
2. only on a match records the transfer as complete, with the digest, and
   waits until that record is durable; on a mismatch it records the
   transfer as failed and never offers the bytes as a received file;
3. when the user saves the file, reads and hashes it again, segment by
   segment, and fails the save at the last byte unless the length and the
   digest are those of the record (`STORAGE.md` section 5.5).

The sender compares the digest it receives back with the one it staged
before it records the transfer as delivered, and records it as failed on a
mismatch.

Integrity and content safety are different properties. The checks above
mean that a received file is exactly the bytes its sender declared, in size
and in SHA-256, and that staging did not damage it. They say nothing about
what the bytes are: a file with the right digest may still be malicious.
The digest binds the file to the offer made over a session that
authenticates the contact; it is not a statement about the content. Monolith
never opens, previews or runs a received file, and does not guess its type
from its content (`adr/0013-file-transfer.md`, `PROTOCOL.md`). A saved file
is plaintext where the user put it, and whether to open it is the user's
decision.

## 10. Implementation rules

- Noise is driven only through one engine, in the session crate. It
  implements the processing rules of the Noise specification for the one
  pattern of section 4, with the tokens of `PROTOCOL.md` section 4.2, and
  nothing else: no pattern parser, no other primitive, no negotiation,
  and no KEM combiner of its own. No other Monolith code implements a
  Noise step or a key derivation. It is checked in CI against the
  recorded vectors of section 4.7. The owner chose this engine (PQ-10,
  section 11); if that is reopened, these rules apply to the library
  chosen.
- One crate holds every call to the engine. Contact logic, storage and
  front ends do not depend on it.
- The pattern string and the prologue label are constants, and a test
  asserts each.
- The handshake hash is read from the handshake state before it is
  converted to transport state.
- The only way to obtain a session that can send or receive a frame is a
  completed handshake. The object it returns owns the session logic of the
  protocol core; callers are not handed a session they could mark
  authenticated themselves. A responder does not admit the initiator
  before its first frame decrypts and its credential has verified with its
  log (section 4.5).
- Every signature is verified by one composite function, which checks the
  ML-DSA-65 component over M' with the Label as its context and the
  Ed25519 component over M', each under its component of the public key,
  and accepts only if both pass. No code path checks one component, and a
  signature that is not 3373 bytes is invalid (S73).
- Ed25519 verification is always `verify_strict`. A lint in `clippy.toml`
  bans the non-strict `verify` in Monolith crates; the one test that
  calls it on purpose says so. An Ed25519 public key that is not a
  torsion-free point other than a point of small order is refused
  (`PROTOCOL.md` section 10.1).
- Every X25519 public key that enters a Diffie-Hellman operation passes
  one function in the engine, which applies `PROTOCOL.md` section 10.2 and
  refuses an all-zero result.
- ML-KEM-1024: every encapsulation key received passes the modulus check
  of FIPS 203 section 7.2 before it is used or stored (S78); a ciphertext
  is exactly 1568 bytes. Decapsulation uses implicit rejection, and the
  code does not branch on whether a ciphertext was valid: a wrong
  ciphertext gives a pseudorandom secret, and the failure shows as a tag
  that does not verify. Nothing sent or stored depends on the outcome of
  a decapsulation except through the handshake keys. The side keeps the
  64-byte seed `d || z` and expands the keys from it; it loads no
  decapsulation key from anywhere else (`PROTOCOL.md` section 10.3).
- ML-DSA-65 signing is pure and hedged with fresh randomness from the
  operating system source for each signature; if the source fails, no
  signature is made (`PROTOCOL.md` section 10.4). A bound on the
  rejection loop of signing, if the library sets one, is at least 821
  iterations (FIPS 204 Appendix C, as NIST's list of updates corrects
  it). `ml-dsa` 0.1.1, the lab's, stops at 13107 iterations for
  ML-DSA-65 and then panics; the release taken at Stage 2 is checked
  again.
- Comparisons of secrets and of authentication values are constant time:
  the tag of a fetch request (compared against each credential the
  responder accepts for fetching, `PROTOCOL.md` section 18.2), the
  invitation capability, and the digests compared against a stored value
  that a peer chose. A comparison of public values (a digest of an event
  against a held event) needs none.
- No digest, identifier or commitment covers signature bytes: event
  digests, the identity, key states and credential commitments cover
  signed bytes only, and no code compares or hashes a signature to
  identify anything (S74). The composite is not strongly unforgeable.
- Seeds, the kit secret, shared secrets and ephemeral keys are held in
  types that zeroize on drop (section 8); a seed is never copied into a
  plain buffer that outlives its use.
- The fetch answers only a holder of the card, and its answer is sealed
  under a key that no other answer uses (S75): a fresh salt for every
  answer, so no key and nonce pair seals two plaintexts.
- A device never signs a key event at a sequence number at which it has
  seen an event signed, and after a restore signs nothing until it knows
  the head of its own log (S77, `IDENTITY_LIFECYCLE.md` section 6.3). A
  rotation and its new kit are durable before the new keys are used
  (S31).
- Before the initiator is authenticated, nothing the responder sends
  depends on what it holds of the initiator, and every event the
  initiator sends is verified, held or not, with the exceptions of
  `PROTOCOL.md` sections 4.7 and 4.8 (S79). Every event a contact takes
  is verified from the inception of its own copy of the log (S81).
- Test vectors with fixed keys are committed for every signed structure,
  for the fetch and for a complete handshake (`PROTOCOL.md` section 20).
  They were produced by an implementation that shares no code with
  Monolith, and the session crate has to reproduce them byte for byte.
  The vector of RFC 10073 Appendix E and the vectors of Monolith's own
  for its two contexts check the composite. Signatures are checked by
  verifying them, because ML-DSA signing is hedged.
- A handshake step consumes the object of the step before it. A step that
  fails leaves nothing to retry with and produces nothing to send.
- The post-quantum libraries are taken at releases that carry the
  constant-time hardening of RUSTSEC-2026-0385 (ADR 0015); they go
  through `cargo deny` and `cargo audit` like every crate.

## 11. Open points

### 11.1 Decisions and reviews

- PQ-10, the Noise engine. Decided by the owner on 2026-12-07 (ADR
  0015, decision 1): a dedicated engine in the session crate for the one
  hybrid XK pattern, checked byte for byte against `clatter` and `snow`,
  over `clatter` (unaudited, one maintainer, and a release line whose
  `ml-kem` cannot share a dependency graph with the one that has the
  constant-time fixes), a fork of `snow`, or `snow` (which has no ML-KEM
  and no static-KEM tokens). The decision accepts a small surface of
  Monolith's own code over a large foreign one, and the external review
  has to cover it. Reopen if `clatter` 3.x is published on a `ml-kem`
  with the hardening and audited, or `snow` adds the tokens under its
  audit.
- PQ-11, the minimum Rust version. Decided by the owner on 2026-12-07
  (ADR 0015, decision 4): 1.87, the lowest that takes the constant-time
  hardening of `ml-kem` and `ml-dsa`, with dependencies at releases that
  carry the fixes of RUSTSEC-2026-0385; on 1.85.1 the newest usable
  releases lack them. The archives are built with the pinned toolchain;
  building from source on Debian 13 needs a newer compiler than the
  distribution's.
- PQ-2, the independent review. No reviewer is engaged. The review gates
  no stage, and it is required before Monolith is described as fit for
  sensitive communication, the beta included; until then no release,
  document or message of the project says so. It has to cover:
  1. the hybrid XK token semantics and the Noise engine, against the
     specification and `clatter`;
  2. the composite signature with its label, and every verification path
     (S73);
  3. the key event log rules, the paging and follow rules, duplicity
     handling and the restore rule (S77, S81);
  4. the credential checks and the fetch exchange, including probing,
     amplification and what the responder reveals of what it holds (S79);
  5. the recovery kit: its derivation, its forms, the separation of
     authority keys and rotation keys (S80, S82) and what the user is
     told;
  6. the rules F1 to F5 as carried over from the classical baseline, and
     L1 to L6;
  7. the dependency set and its constant-time properties;
  8. the ProVerif model, its simplifications and its results.
  F-R2 of the classical baseline, that its rules have no external review,
  is this item.
- P12, recovery without any backup (`PROTOCOL.md` section 21). Decided
  by the owner on 2026-12-07: Monolith Protocol v1 does not support it,
  and message 3 is not changed to introduce it. A device that holds the
  kit and no backup holds no key that a contact accepts, so it cannot
  learn the head of its own log, and the typed kit names no event; such
  an identity is unrecoverable.
- P15, a second event at a published state (`PROTOCOL.md` sections 16.5
  and 21). Closed on 2026-12-07: rotation keys are kept apart from
  authority keys (ADR 0019); the owner accepted R1 to R6.
- P2, binding the session to the onion service key. Not bound; section
  5.5.
- P8, a responder that tries message 1 against two pairs of transport
  keys (it would cost a second ML-KEM decapsulation for every message 1),
  in `PROTOCOL.md` section 21. P3, the epoch after restoring an old
  backup, is closed there: credentials are ordered by key state, then
  epoch, and a restored device rotates before it signs a credential.
- PQ-12, what the documents and `monolith doctor` say about Tor once Tor
  ships post-quantum circuit handshakes. Anonymity stays on Tor's curves
  until then.

### 11.2 Residual risks

- No proof of the exact construction; the combiner argument, the PQNoise
  proof and a symbolic model of the handshake (section 4.10) are the
  basis.
- One external test vector for the composite pair (RFC 10073 Appendix E).
- ML-DSA-65 is category 3 where ML-KEM-1024 is category 5 (section 1).
- Every post-quantum Rust implementation is unaudited (ADR 0015). The
  constant-time properties, fault resistance and the erasure of their
  internal state are not established (sections 4.7 and 8).
- KERI-style logs without witnesses: first seen decides, contacts can
  disagree, and a thief of the recovery kit wins where it is seen first
  (section 5.5).
- A responder that cannot join the last 64 events of a longer log shows
  it by the timing of its close (section 5.3).
- More code than in the classical baseline stands in front of
  authentication: the fetch, the page parser, the log verifier.
- A stale credential is accepted by a party that never saw a newer one
  (`PROTOCOL.md` section 11.4); the old transport keys authenticate as
  the identity until a rotation reaches it.
- Tor's anonymity stays on Tor's curves.

The questions Q1 to Q11 of the classical baseline and its F-R1, F-R3,
F-R4 and F-R5 are closed or replaced: `snow` leaves the product, and
rotation and the kit replace the absence of revocation of the keys
(section 3).

## 12. Sources

Accessed 2026-10-01, and for the entries marked later, 2026-12-07.

- Noise Protocol Framework, revision 34: https://noiseprotocol.org/noise.html
  (5 processing rules, 7.7 payload security properties, 7.8 identity
  hiding, 12 and 14 on keys and application responsibilities)
- PQNoise: Angel, Dowling, Hulsing, Schwabe and Weber, "Post-Quantum
  Noise", ACM CCS 2022 (the KEM tokens and the fACCE proofs for KEM
  patterns): https://eprint.iacr.org/2022/539 ; later
- `clatter`, the library whose token semantics the handshake follows,
  version 2.3.0: https://github.com/jmlepisto/clatter ; later
- Noise Explorer: https://eprint.iacr.org/2018/766 ,
  https://noiseexplorer.com/patterns/XK/
- Flexible Authenticated and Confidential Channel Establishment:
  https://eprint.iacr.org/2019/436
- A Spectral Analysis of Noise:
  https://www.usenix.org/conference/usenixsecurity20/presentation/girol
- SIGMA: https://www.iacr.org/archive/crypto2003/27290399/27290399.pdf
- FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard
  (7.2 and 7.3 on the checks of keys and ciphertexts; ML-KEM.Decaps on
  implicit rejection): https://csrc.nist.gov/pubs/fips/203/final ; later.
  NIST's list of potential updates (errata) to FIPS 203 holds two
  editorial items, the value for i = 0 in the table of Appendix A and a
  comment in Algorithm 15, neither of which changes what ML-KEM
  computes: https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx ; later
- FIPS 204, Module-Lattice-Based Digital Signature Standard (3.4 on
  hedged signing; Appendix C on the bounds of loops):
  https://csrc.nist.gov/pubs/fips/204/final ; later. NIST's list of
  potential updates to FIPS 204, last updated 2026-07-31, holds
  editorial corrections (among them M' for M in sections 6.2 and 6.3,
  mu || w1 in section 3.3 as Algorithm 7 already has it, false rather
  than an error in Algorithm 3, the bound of UseHint, the description of
  Montgomery reduction in Appendix A) and one change of a requirement:
  the lowest allowed bound on the signing loop is 821 iterations, not
  814 (Table 3). None changes what ML-DSA computes or the vectors of
  `PROTOCOL.md` section 20: https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx ; later
- NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms,
  September 2025 (section 4.6 on combining the shared secrets of two
  schemes; the combiners it approves, in 4.6.2, come from SP 800-56C and
  SP 800-133). Monolith seeks no FIPS validation and claims no
  conformance to it: its combination is the chain of Noise's HKDF steps,
  argued as a dual PRF (RFC 9954 below):
  https://doi.org/10.6028/NIST.SP.800-227 ; later
- RFC 10073, Composite Module-Lattice-Based Digital Signature Algorithm
  (ML-DSA) for Use in X.509 Public Key Infrastructure, November 2026
  (3.1.1 on deriving both component keys from one seed, 9.2.2 on
  SUF-CMA, and the test vector of Appendix E):
  https://www.rfc-editor.org/rfc/rfc10073 ; later
- RFC 5869, HKDF: https://www.rfc-editor.org/rfc/rfc5869 ; later
- RFC 9954, Hybrid Key Exchange in TLS 1.3 (section 6: the concatenated
  secrets in the key schedule are a dual-PRF combiner, secure while
  either component is unbroken): https://www.rfc-editor.org/rfc/rfc9954 ;
  later
- NIST, Submission Requirements and Evaluation Criteria for the
  Post-Quantum Cryptography Standardization Process, 2016 (the security
  categories; category 2 is a collision search on SHA-256 or SHA3-256):
  https://csrc.nist.gov/CSRC/media/Projects/Post-Quantum-Cryptography/documents/call-for-proposals-final-dec-2016.pdf
  ; later
- A. Chailloux, M. Naya-Plasencia and A. Schrottenloher, "An Efficient
  Quantum Collision Search Algorithm and Implications on Symmetric
  Cryptography", ASIACRYPT 2017 (time about 2^(2n/5), quantum memory
  O(n), classical memory about 2^(n/5)): https://eprint.iacr.org/2017/847
  ; later
- P. C. van Oorschot and M. J. Wiener, "Parallel Collision Search with
  Cryptanalytic Applications", Journal of Cryptology 12 (1999), 1-28
- G. Brassard, P. Hoyer and A. Tapp, "Quantum cryptanalysis of hash and
  claw-free functions", LATIN 1998, LNCS 1380, 163-169, and "Quantum
  algorithm for the collision problem":
  https://arxiv.org/abs/quant-ph/9705002 ; later
- D. J. Bernstein, "Cost analysis of hash collisions: will quantum
  computers make SHARCS obsolete?", SHARCS 2009:
  https://cr.yp.to/papers.html#collisioncost , and "Quantum algorithms
  for collisions" (2017): https://blog.cr.yp.to/20171017-collisions.html
  ; later
- X25519, RFC 7748: https://www.rfc-editor.org/rfc/rfc7748
- ChaCha20 and Poly1305, RFC 8439: https://www.rfc-editor.org/rfc/rfc8439
- Ed25519, RFC 8032: https://www.rfc-editor.org/rfc/rfc8032
- Ed25519 strict verification:
  https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html
- Argon2, RFC 9106: https://www.rfc-editor.org/rfc/rfc9106
- XChaCha20-Poly1305:
  https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03
- KERI, Trust over IP specification (pre-rotation, duplicity, first seen,
  the limit when the root keys are captured):
  https://trustoverip.github.io/kswg-keri-specification ; later
- The IETF composite KEM draft (no combiner for X25519 with ML-KEM-1024):
  https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/ ;
  later
- X-Wing: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
  ; later
- Wycheproof: https://github.com/C2SP/wycheproof (commit c0cfeee) and
  CCTV: https://github.com/C2SP/CCTV (commit b88c4b2); later
- ProVerif 2.05: https://bblanche.gitlabpages.inria.fr/proverif/ ; later
- snow: https://github.com/mcginty/snow , its audit:
  https://github.com/trailofbits/publications/blob/master/reviews/2024-03-agilebits-snow-securityreview.pdf
  (of the classical baseline's library)

The sources for the comparison of session protocols are in ADR 0002; those
of the libraries and the hybrid decisions are in ADR 0015, ADR 0016 and
ADR 0017; the lab's measurements are in `research/pq-lab/results` and the
appendix of `IMPLEMENTATION_PLAN.md`.
