# Post-quantum and elliptic-curve resilience: research

Status: research on the branch `research/post-quantum`, 2026-12-04. Nothing
in this document is adopted. The production protocol, the beta candidate
and every crate of the product are unchanged. The decisions this research
leaves open are listed in `DESIGN_QUESTIONS.md` section 17.

Note (2026-12-05): this document is kept as written. In it, "version 1"
is the classical baseline and "version 2" a hybrid successor. Since ADR
0016 the hybrid protocol designed from this research is Monolith Protocol
v1 (`docs/PROTOCOL.md`), and the classical baseline is not released. Files of
`research/pq-lab` named here may since have been renamed
(`research/pq-lab/README.md`).

The goal is not to drop elliptic curves. It is that the security of
Monolith should not rest on elliptic curves alone. Monolith is not
post-quantum secure today, and nothing here makes it so; this document
gives what a decision needs.

Labels used below:

- **Confirmed**: read at the primary source during this research.
- **Reported**: from a secondary source, a search result, or a source that
  could not be opened.
- **Hypothesis**: a reading of the facts that the sources do not establish.
- **Scenario**: a threat assumed for analysis, whether or not it is real.
- **Measured**: produced by the prototypes in `research/pq-lab`, with the
  command and the output file named.

## 1. What happened, and what is known

| Date | Event | Status |
| --- | --- | --- |
| 2026-11-30 | Research papers describe a theoretical quantum attack on ML-KEM and ML-DSA. The UK NCSC said the work does not threaten them: turning it into a practical attack would need enormous resources. | Confirmed (The Record) |
| 2026-12-02 | NSA, CISA and the Office of the National Cyber Director say, in a joint statement, that recent cryptographic advances disclosed to them affect "some cryptography currently in use" and "do not present an immediate and widespread threat". NSA asks operators of the most sensitive US networks to move to post-quantum cryptography immediately. | Confirmed (The Hacker News, The Record) |
| 2026-12-02 | The NSA advisory asks for a cryptographic inventory that flags every elliptic curve other than P-384 and P-521. | Reported (press and the reading of Valsorda; the advisory itself was not read) |
| 2026-12-03 | NCSC CTO: the discovery concerns "other algorithms in use", is "not in the same ballpark" as the published papers; he declined to name the algorithms or to say whether quantum computers are involved; no immediate threat; the 2030 deadline for priority systems stands. | Confirmed (The Record) |
| 2026-12-03 | Chrome will stop trusting certificate authority keys that use ECDSA P-256 from 2027-03-15. Google Trust Services pauses ECDSA issuance until P-384 intermediates exist. The measure is about CA keys in the chain, not every use of P-256. | Confirmed (BleepingComputer, The Hacker News); Google's own post not read |
| 2026-12-03 | Filippo Valsorda reads the advisory as pointing to a classical (not quantum) attack that makes P-256 and Curve25519 (X25519, Ed25519) broken or significantly weaker than assumed; he considers ML-KEM and ML-DSA sound, and RSA and P-384 acceptable as a stopgap. | Confirmed that he wrote it; the content is a hypothesis |
| 2026-12-04 | Other cryptographers, among them Nadim Kobeissi and a former NSA cybersecurity director, disputed that reading in public. | Reported (VentureBeat, 2026-12-04) |
| 2026-12-04 | On the tor-relays list, Nick Mathewson: "the timeline has indeed been accelerated"; x448 "does indeed seem a likely candidate" for a short-term one-cell circuit-extension handshake (torspec #452); #453 to #456 concern post-quantum work. | Confirmed (Tor forum); the tickets could not be read |

Hypotheses consistent with these facts, none of them established:

- H1. A classical algorithm lowers the cost of the elliptic-curve discrete
  logarithm on 256-bit curves, P-256 and Curve25519 alike, without making
  it cheap for everyone.
- H2. The weakness is specific to P-256 (or to the NIST curves), and
  Curve25519 is not affected. A relay operator on the Tor forum states this
  as a possibility; nothing official supports or refutes it.
- H3. Nothing practical was found; the measures are policy hedging.

What matters for Monolith: it uses no P-256 anywhere. Every asymmetric
primitive it uses, and every one Tor uses for circuits and onion services,
is on Curve25519. Under H2 Monolith is untouched; under H1 every
asymmetric guarantee of Monolith and of Tor is in question. Nobody outside
the agencies knows which, and the cost of an attack, if one exists, is not
known either: a break that costs a nation state a day per key is a
targeted threat, one that costs a second per key is a mass threat.

## 2. Inventory, verified on the code

Read on `beta-preparation` at `4d3fcbf`. The branch `tails-adapter`
(`c9071fc`) changes the Tor control code and the Tails integration; its
diff against `4d3fcbf` touches no asymmetric primitive.

### 2.1 Crates

`Cargo.lock` holds these asymmetric crates and nothing else asymmetric:
`ed25519-dalek` 3.0.0, `x25519-dalek` 3.0.0, `curve25519-dalek` (their
common backend) and `snow` 0.10.0, which Monolith drives through its own
resolver with `snow`'s own crypto features off. There is no TLS stack, no
`ring`, `rustls`, `openssl`, `p256` or `rsa` in the tree. The rest is
symmetric: SHA-256, SHA3-256, HMAC, HKDF, Argon2id (which pulls BLAKE2b),
ChaCha20-Poly1305 and XChaCha20-Poly1305.

The Tor process is an indirect dependency with its own asymmetric
cryptography (section 2.3).

### 2.2 Every asymmetric use

| Component | Primitive | Where |
| --- | --- | --- |
| Identity key | Ed25519 seed, signing, strict verification; a key must be canonical, torsion-free and not of small order | `crates/monolith-identity/src/key.rs` (validity 48, `verify_strict` 83, `from_seed` 159, `sign` 174) |
| Contact card | Ed25519 signature over the signed bytes (`MONOLITH-CONTACT-CARD-V1`) | `crates/monolith-protocol/src/card.rs` (`sign` 246, `signed_bytes` 315 and 496, `decode` 345, `from_text` 430) |
| Key separation | the transport key must not be the Montgomery form of the identity or an endpoint key (S33) | `crates/monolith-identity/src/transport.rs:96`, `card.rs:198-243` |
| Fingerprint | SHA-256 over `MONOLITH-FINGERPRINT-V1`, a key-type byte 0x01 and the Ed25519 key; no asymmetric operation, but the identity is the Ed25519 key | `crates/monolith-identity/src/fingerprint.rs:20-56` |
| Invitations | a 16-byte random capability inside the signed card; no asymmetric operation of its own, it is as authentic as the card | `PROTOCOL.md` section 12.2 |
| Transport key | X25519 static key, certified by the card | `crates/monolith-identity/src/transport.rs:76`, `crates/monolith-session/src/key.rs:52` |
| Session handshake | Noise `XK_25519_ChaChaPoly_SHA256`; the resolver resolves only Curve25519; an all-zero DH result is refused | `crates/monolith-session/src/handshake.rs` (label 100, prologue 107, builder 118, initiator 233, responder 336), `resolver.rs` (DH 107, RNG 127, `diffie_hellman` 240-250) |
| Ephemeral keys | X25519, one per handshake, from the operating system source through the resolver | `resolver.rs:127` |
| Rotation | a successor transport key in a newer card, authorized by an EndpointUpdate on a session made with the active key (F4) | `crates/monolith-core/src/identity.rs` (`begin_rotation` 1440, `finish_rotation` 1607), `crates/monolith-protocol/src/credential.rs` |
| Card update | EndpointUpdate carries a newer signed card inside a session | `crates/monolith-protocol/src/session.rs:484-490` |
| Revocation | none in version 1, for any key | `CRYPTOGRAPHY.md` section 3 |
| Persistence | the vault keeps the identity seed, transport keys and the onion secret, under Argon2id and XChaCha20-Poly1305: symmetric only | `STORAGE.md`, `CRYPTOGRAPHY.md` section 9 |
| Restore | `Installation::restore_identity(IdentityKeys)` takes the seed, transport key, epoch, endpoint and onion secret; no front end calls it yet | `crates/monolith-core/src/identity.rs:1857`, `2429` |
| Onion service | an Ed25519 key that Tor makes (`NEW:ED25519-V3`) and Monolith keeps opaque in the vault; its public key is the card's endpoint; the address adds a SHA3-256 checksum | `crates/monolith-tor/src/control/command.rs:80-82`, `secret.rs:12-43`, `crates/monolith-identity/src/endpoint.rs`, `onion.rs` |
| Tor control | SAFECOOKIE, HMAC-SHA256: symmetric | `crates/monolith-tor` |

### 2.3 What Tor does, and Monolith depends on

Confirmed from the Tor specification and release notes read by this
research; the details of relay identity keys are reported.

- Links between relays: TLS, with the hybrid group X25519MLKEM768 since tor
  0.4.8.17 when built against OpenSSL 3.5 or later. Adoption was 44.57% of
  relays on 2026-06-17. This protects one hop of the link layer only.
- Circuits: the ntor and ntor-v3 handshakes, X25519.
- Onion services: the address is the Ed25519 identity key with a version
  byte and a checksum; descriptors are signed with keys blinded from it;
  introduction and rendezvous use X25519 (hs-ntor).
- Relay identities and descriptors: Ed25519 (and RSA for legacy identity).
  Reported.

### 2.4 What each scenario breaks

Properties: confidentiality (C), authenticity (Au), forward secrecy (FS),
anonymity (An), unlinkability (Un), deniability (De). "Holds" means the
property as `THREAT_MODEL.md` and `CRYPTOGRAPHY.md` claim it today.

| Scenario | Monolith application layer today | Tor layer |
| --- | --- | --- |
| A. X25519 broken | C lost for recorded and live sessions (an observer who gets the Noise bytes solves one ephemeral key and the rest follows); Au lost: whoever can solve the transport key of the card passes as either side (Measured, matrix row A); FS lost; the initiator's card in message 3 is readable, so who called whom is revealed (identity hiding lost). Cards still cannot be forged. | circuit and onion service handshakes fall: An and Un against whoever records or relays the traffic; TLS links with the hybrid group still hold one hop. |
| B. Ed25519 broken | Au of cards lost: anyone can issue a card in any identity with keys of its own (Measured, F). A party that has no card of the victim takes the forgery as the identity; a party that already has one holds the forged key only as a pending successor that the user must confirm (F4). Sessions with already known keys hold (C, FS hold). | onion services: an address can be hijacked (the attacker signs descriptors for it): Monolith sessions still fail without the transport key, so the effect is denial of service and the detection of who tries to connect; relay identities can be impersonated. |
| C. Both | everything of A and B: full impersonation, readable traffic, forged cards. | everything of A and B. |
| D. ML-KEM broken | nothing today (not used). | nothing today, except the post-quantum half of hybrid TLS links, which then rests on X25519. |
| E. ML-DSA broken | nothing today (not used). | nothing today. |
| F. Tor asymmetric crypto broken, Monolith's intact | C, Au, FS of messages hold. Lost: An and Un (who talks to whom and when, onion addresses linked to circuits), availability (hijacked onion addresses), presence. Monolith cannot restore these. | as A and B. |
| G. Record now, break later | under A or C: every recorded session that the recorder can extract from Tor's layers becomes readable, with its metadata. Today nothing in Monolith resists this. | under A: recorded circuits become readable, so whoever recorded them can strip Tor's layers. |
| H. Active, breaks classical primitives in real time | as C, live: man in the middle, impersonation, forged cards. Monolith has no defense today. | as C. |

De: Monolith claims no deniability (`CRYPTOGRAPHY.md` 5.5). Cards are
signed statements; sessions contain no signature. None of the scenarios
changes that.

Partial breaks (Scenario): if solving one key costs a lot, the attacker
chooses targets. The long-term keys are the best targets: the identity key,
the transport key and the onion key are public in every card, can be
attacked at leisure, and are solved once for good. The identity key cannot
be rotated in version 1, and there is no revocation. Ephemeral keys must be
solved one per session, and only if the traffic was recorded and extracted
from Tor.

## 3. Threat model, updated

Added to `THREAT_MODEL.md` as candidates, not adopted:

- **Adversary R (record now, decrypt later).** Records Tor traffic today
  and gains the ability to solve X25519 later. Goal: read past messages and
  learn past contacts. Today Monolith gives nothing against R beyond what
  Tor's own layers give, and they rest on the same curve.
- **Adversary K (real-time classical break).** Solves X25519 and Ed25519
  keys within the time of a handshake, for chosen targets or for all.
  Goal: impersonation and interception.
- **Adversary L (lattice break).** Solves ML-KEM or ML-DSA, the risk any
  post-quantum migration takes on. This is why every candidate below is
  hybrid: a construction must stay secure while either family holds.
- **Cost-graded targets.** The analysis distinguishes long-term public keys
  (cards) from ephemeral keys, and targeted from mass attacks.

Non-goals stay as they are: Monolith does not defend against a global
passive adversary, and application cryptography cannot restore anonymity
that the network layer lost (section 8).

## 4. Hybrid handshakes compared

### 4.1 The constructions

Sizes are Measured with the lab engine (`cargo run --release --bin bench`,
`research/pq-lab/results/bench-windows.md`), with message 3 carrying a
payload of the size of the initiator's card and what checks it. Latency
counts round trips; section 9.3 measures them across Tor.

| | Noise XK (today) | XKhfs | pqXK (PQNoise) | hybrid XK | hybrid IK | Signatures in the handshake (SIGMA style) |
| --- | --- | --- | --- | --- | --- | --- |
| Messages | 3 | 3 | 4 | 4 | 2 | 3 |
| Initiator sends data after | 1 RTT | 1 RTT | 2 RTT | 2 RTT | 1 RTT | 1 RTT |
| Responder has authenticated the initiator after | 1.5 RTT | 1.5 RTT | 2.5 RTT (key confirmation) | 2.5 RTT | 1.5 RTT | 1.5 RTT |
| Confidentiality holds if | X25519 holds | X25519 or ML-KEM holds | ML-KEM holds | X25519 or ML-KEM holds | X25519 or ML-KEM holds | per its key exchange |
| Authentication holds if | X25519 holds | X25519 holds | ML-KEM holds | X25519 or ML-KEM holds | X25519 or ML-KEM holds | the signature scheme holds |
| Initiator identity hidden from a later thief of the responder's keys | yes | yes | yes | yes | no | depends |
| Bytes with ML-KEM-768 (hybrid identity) | 347 (classical card) | 2651 (7945) | 5979 (11241) | 6091 (11353) | (11321) | about 2.7 KB plus 2 x (pk + signature) |
| Bytes with ML-KEM-1024 | | 3515 | | 15519 with ML-DSA-87 | | |
| Specification | Noise rev 34 | Noise HFS extension rev 1, 2018, "unofficial/unstable" | CCS 2022 paper | `clatter` crate; no specification | the lab's token order; none | TLS 1.3, SIGMA |
| Formal analysis | Noise Explorer, fACCE | none found | computational proofs in the paper (fACCE); anonymity and deniability only conjectured | none for the hybrid; the PQNoise proof says it covers hybrid PQNoise protocols in general | none | well studied in TLS; not for this composition |
| Rust implementation | `snow` | `snow` `hfs` feature, but only `Kyber1024` (pre-standard Kyber, not ML-KEM) | `clatter` | `clatter` 2.3.0 (`noise_hybrid_xk`) | `clatter` has hybrid patterns; the IK shape was not checked | none for Noise |
| Deniability | none claimed | none claimed | KEM authentication is implicit (more deniable than signatures); conjectured | as pqXK | as pqXK | lost: signed transcripts |

What the sources say about each (details and links in section 14):

- **XKhfs.** HFS adds an ephemeral KEM to a DH pattern "so that both this
  new algorithm and the DH algorithm would have to be broken to decrypt old
  traffic". It has no authentication role. In XKhfs the KEM secret is
  mixed in at message 2: message 1 is protected by X25519 alone, messages
  2 and 3 (the initiator's card) and all transport data by both. The
  extension names no KEM; `snow` knows only `Kyber1024`. Using `snow`'s HFS
  with ML-KEM would mean a suite named Kyber that runs ML-KEM, which this
  research rules out: every suite must name what it runs.
- **pqXK.** PQNoise replaces DH by KEMs. A static KEM key proves its
  holder only by decapsulating, so authenticating the initiator needs one
  more message from the responder and a key confirmation from the
  initiator. Its authentication rests on ML-KEM alone.
- **Hybrid XK.** The `clatter` crate's `noise_hybrid_xk` mixes an X25519
  and an ML-KEM exchange into one chaining key at every step: `-> skem, e,
  es / <- ekem, e, ee / -> s, se / <- skem`, where `e` and `s` stand for an
  X25519 key and an ML-KEM key together. Impersonating either side needs
  both static secrets; reading the traffic needs both families broken
  (Measured, section 9.2). It needs an ML-KEM static key in the card, and
  one more message than XK.
- **Hybrid IK.** The same idea with the initiator's static keys in the
  first message: two messages, XK's latency. Its cost is that the
  initiator's card is protected only by the responder's static keys, not
  by an ephemeral exchange: whoever later steals the responder's keys reads
  who called it (Measured, row K). Monolith's XK was chosen for exactly that
  identity hiding (`CRYPTOGRAPHY.md` section 4). Its token order here is
  the lab's; none of the sources gives it.
- **Signatures in the handshake.** Each side signs the transcript with a
  hybrid signature. Three messages, but each side sends its ML-DSA key and
  signature (5.3 KB with ML-DSA-65) in every handshake, and signed
  transcripts end any deniability. No analyzed Noise composition exists.
- **Deployed systems.** Signal PQXDH and SPQR, and Apple PQ3, are hybrid
  for confidentiality only; their authentication stays classical, on the
  argument that it cannot be attacked after the fact. That argument fails
  against adversary K. Rosenpass and post-quantum WireGuard authenticate
  with static KEM keys of one family (Classic McEliece), not hybrid.
  `libcrux-psq` (pre-1.0) authenticates the responder with known classical
  and post-quantum keys and the initiator with one of three alternatives.
  None of the systems found gives hybrid authentication of both sides; the
  hybrid XK shape of `clatter` is the closest, and it has no analysis of
  its own.
- **Combiners.** X-Wing (X25519 + ML-KEM-768, draft 11, individual
  submission) is a KEM combiner with a proof; it exists only for
  ML-KEM-768. The TLS hybrid design (RFC 9954) concatenates the secrets
  into the key schedule. Noise's MixKey is an HKDF step keyed by the
  chaining key, a dual-PRF style combiner; the ciphertexts and public keys
  are hashed into the transcript. That this is sound for these exact
  patterns is argued by the PQNoise paper for its protocols and is
  otherwise not proven (Hypothesis).

### 4.2 ML-KEM-768 or ML-KEM-1024

FIPS 203: ML-KEM-768 is category 3 (encapsulation key 1184 bytes,
ciphertext 1088), ML-KEM-1024 category 5 (1568 and 1568).

- Every deployed hybrid found uses ML-KEM-768 with X25519: TLS
  X25519MLKEM768 (RFC 10024), OpenSSH `mlkem768x25519-sha256`, X-Wing,
  age. A hybrid with ML-KEM-1024 exists in TLS only paired with P-384.
- ML-KEM-1024 adds 864 bytes to XKhfs, about 4 KB to the hybrid XK with
  ML-DSA-87, and about 20 microseconds per operation (Measured). Neither
  matters next to a Tor round trip.
- Under H1 the X25519 half may be weak, so the post-quantum half carries
  the security alone; category 3 is the level NIST equates with AES-192.
- CNSA 2.0 requires ML-KEM-1024 and ML-DSA-87 for US national security
  systems (Reported, from memory of the NSA publication of 2022; not read
  in this research).

The research gives no reason to prefer 1024 over 768 for Monolith's
threat model, and one reason to prefer 768 (agreement with every deployed
hybrid and with X-Wing). It is left open (PQ-3).

### 4.3 Payloads in every phase

Measured with the passive observer of the lab (section 9.2), in the
scenario "X25519 broken":

- XK: every payload readable.
- XKhfs: message 1 readable (protected by X25519 alone); messages 2 and 3
  and the transport data are not. Monolith sends nothing in message 1, so
  nothing is lost there, but a future payload in message 1 would not be
  protected.
- pqXK, hybrid XK, hybrid IK: nothing readable unless the KEM is broken as
  well.

With the responder's static keys stolen (row K), message 1 is readable in
every pattern; in hybrid IK that message carries the initiator's card.

### 4.4 Downgrade

Noise negotiates nothing, and Monolith adds no negotiation
(`PROTOCOL.md` section 3): the protocol name and the version label are
hashed into every key, so a peer that runs another suite fails the first
message. Downgrade can only come from outside the handshake: a client that
accepts an older card format, an older suite, or a classical-only card.
Section 7 keeps that door shut.

## 5. Hybrid identities

### 5.1 Parameter set

FIPS 204 sizes and the lab's costs (Measured, hedged signing, this
machine):

| Set | Category | Public key | Signature | Sign | Verify |
| --- | --- | ---: | ---: | ---: | ---: |
| ML-DSA-44 | 2 (1 with a random source under 192 bits) | 1312 | 2420 | about 0.2 ms | about 0.1 ms |
| ML-DSA-65 | 3 | 1952 | 3309 | about 0.4 ms | 0.1 to 0.2 ms |
| ML-DSA-87 | 5 | 2592 | 4627 | about 0.5 ms | 0.2 to 0.4 ms |

What decides it for Monolith:

- The identity key is the identity. It lives as long as the identity, is
  public in every card, and cannot be rotated or revoked in version 1. It
  is the key most worth attacking at leisure. That argues for a higher
  category than a session key needs.
- It signs rarely (when a card is issued) and is verified at import and
  once per handshake by the responder; the costs above do not matter.
- With the commitment card of section 6, the size does not reach the QR
  code. It reaches the bundle fetched once per contact and, unless cached,
  message 3 of every handshake.

ML-DSA-65 matches ML-KEM-768 at category 3; ML-DSA-87 is the CNSA 2.0
choice. ML-DSA-44 is the smallest and its category depends on the random
source. Left open (PQ-4), with 65 and 87 as the candidates.

### 5.2 Construction

- **Combiner.** The composite shape of RFC 10073 (Proposed Standard,
  November 2026): both components sign `M' = Prefix || Label || len(ctx)
  || ctx || SHA-512(M)`, the label names the exact pair and is also the
  ML-DSA context, and a signature is valid only if both components verify.
  RFC 10073 claims EUF-CMA if either component holds and does not claim
  SUF-CMA. Monolith should take the RFC's construction as it is, not
  invent its own; the lab implements its shape (`research/pq-lab/src/card.rs`).
- **Generation.** Two independent seeds from the operating system source,
  as today's three keys are independent (`CRYPTOGRAPHY.md` section 3). The
  component keys are made for the composite and never used alone (RFC
  10073 forbids reuse; reuse turns a stripped signature into a forgery).
- **Fingerprint.** SHA-256 over a new label, the suite identifier and both
  public keys with their lengths, all 256 bits shown in the full form. This
  follows OpenPGP v6, which hashes the algorithm identifier and the whole
  key material (RFC 9580). The compact form of 120 bits keeps its present
  role: a second preimage still costs 2^120; a collision costs 2^60 but
  helps only someone who makes both identities.
- **Binding identity to transport keys.** The composite signature covers
  the card's fields: both transport keys (X25519 and ML-KEM), the epoch,
  the endpoints and the capability, or commitments to them (section 6).
- **Proof of possession.** The identity keys prove possession by signing
  the card. The transport keys prove it in the handshake: X25519 by DH,
  ML-KEM by decapsulation (`skem`). The responder must not treat the
  initiator as authenticated before the key confirmation that the KEM
  patterns need (section 4.1).
- **Rotation.** Unchanged in shape: a successor transport pair in a newer
  card with a composite signature, authorized by an EndpointUpdate on a
  session made with the active keys. With hybrid sessions the
  authorization rests on both families.
- **Revocation.** Still none. A hybrid identity makes a later revocation
  mechanism possible without trusting one family, but none is designed
  here (PQ-9).
- **Backup and restore.** `IdentityKeys` grows by the ML-DSA seed (32
  bytes) and the ML-KEM transport seed (64 bytes). Seeds, not expanded
  keys, should be stored: ML-DSA expanded keys are 4 KB.
- **Several identities.** Each identity has its own keys of both families;
  no key is shared between identities or between roles (S39 extended).
- **Deniability.** Unchanged: cards are signed, sessions are not.
- **One key compromised.** Ed25519 alone or ML-DSA alone: no forgery
  (Measured, rows B and E of the hybrid card). Both: as today.

### 5.3 No path that trusts one family

Every place where Monolith accepts a key must require both signatures and
both transport keys, or the hybrid gains nothing:

1. Card import (text, file, QR).
2. A card received in an EndpointUpdate (successor).
3. A card received in message 3 (the initiator).
4. The fingerprint shown to the user.
5. Restore from a backup.
6. Any acceptance of a version 1 card or a version 1 session: this is a
   downgrade path, and section 7 removes it.
7. The onion address: Monolith does not use it to authenticate a peer (a
   session is bound to an identity, not to the endpoint dialed;
   `PROTOCOL.md` P2), so Tor's Ed25519 is not an authentication path of
   Monolith. It stays an availability path (section 8).
8. Ed25519 signature checked on a card before the post-quantum keys are
   fetched (section 6, layout "commitment and Ed25519 signature"): it may
   reject early, never accept.

Measured: with a classical card, a hybrid handshake still falls to card
forgery under scenario B (row "hybridXK, Ed25519 card"): the card is the
weak link.

### 5.4 Signatures in the handshake or KEM authentication

With KEM authentication the handshake carries no signature: the identity
keys sign only cards, as today, and deniability stays where it is. The
cost is one more message (section 4.1). Signatures in the handshake save
that message but send 5 to 7 KB of signature and key each way in every
handshake and sign every transcript. For Monolith the KEM path keeps the
present design (no signatures during a session) and is the one this
research measured as a candidate.

## 6. Cards and QR codes

### 6.1 Sizes

Measured (`bench`, card section). One endpoint and an invitation
capability; text form is a 10-character prefix and RFC 4648 base32 in
upper case, which QR alphanumeric mode carries; QR versions are the
smallest that hold the text, from the `qrcode` crate.

| Layout | Card bytes | Text | QR version at L / M / Q | Fetched once per contact |
| --- | ---: | ---: | --- | ---: |
| Version 1 today | 187 | 310 | 9 / 10 / 13 | 0 |
| Every key and both signatures, ML-DSA-44 + ML-KEM-768 | 5104 | 8177 | does not fit | 0 |
| Every key and both signatures, ML-DSA-65 + ML-KEM-768 | 6633 | 10623 | does not fit | 0 |
| Every key and both signatures, ML-DSA-87 + ML-KEM-1024 | 8975 | 14370 | does not fit | 0 |
| Commitment and Ed25519 signature | 220 | 362 | 10 / 11 / 14 | 4916 (44), 6445 (65), 8403 (87) |
| Commitments only | 124 | 209 | 7 / 8 / 10 | 5044 (44), 6573 (65), 8531 (87) |

The largest QR code (version 40, L) holds 4296 alphanumeric characters:
no full hybrid card fits at any error correction. A card that carries only
commitments is smaller than today's.

### 6.2 The commitment card

Two layouts were measured:

- **Commitment and Ed25519 signature (220 bytes).** The card has the
  Ed25519 identity key, the X25519 transport key, a 32-byte commitment to
  the ML-DSA identity key and the ML-KEM transport key, and an Ed25519
  signature. The bundle (ML-DSA key, ML-KEM key, ML-DSA signature over the
  same card) is fetched at first contact.
- **Commitments only (124 bytes).** The card has the identity commitment
  (the fingerprint), a commitment to the transport keys, the epoch, the
  endpoint, the flags and the capability; no signature. The bundle holds
  every key and the composite signature over the card's fields and the
  keys.

What has to hold, and how each design point answers it:

- **Binding commitment to identity.** The identity commitment is the
  fingerprint the user compares, computed over the suite and both identity
  keys. A bundle is accepted only if its keys hash to it.
- **Canonical encoding.** Every field of fixed length per suite, or with
  its length; the suite identifier fixes the parameter sets, so a key
  cannot be read under another set (OpenPGP v6 hashes the algorithm
  identifier for the same reason).
- **Domain separation.** Distinct labels for the fingerprint, the transport
  commitment, the card's signed bytes, the composite signature and the
  bundle, none shared with version 1.
- **Transcript binding.** The handshake prologue carries the version label
  and the responder's identity commitment, and the static keys of both
  sides are hashed into the transcript by the patterns. The initiator's
  card arrives in the handshake and is checked against the keys the
  handshake authenticated, as `responder_accepts` does in the lab.
- **Key substitution.** A bundle with other keys fails its hash; a card
  with another commitment is another identity, which only the fingerprint
  comparison can catch, exactly as today.
- **First contact.** Unchanged in nature: the first card is trusted as far
  as the channel it came through, or as far as the user compared the
  fingerprint. What changes is that the post-quantum keys are fetched
  online, from the endpoint the card names, before the first handshake.
- **Replay.** A bundle carries the card's epoch and is signed with it; an
  older bundle for a newer card fails. Epoch rules are those of
  `PROTOCOL.md` 11.4.
- **Downgrade.** The suite is in the card, in the fingerprint and in the
  protocol label; a client of suite 2 accepts nothing else.
- **Unknown key share.** Both identities are bound: the responder's by the
  prologue, the initiator's by its card checked against the handshake's
  static keys. A KEM-only pattern without that check would be exposed;
  the hybrid patterns with it are not, in the lab's model.
- **Invalid commitment.** Abort the contact, store nothing, tell the user
  the card and the keys at its endpoint do not match; no automatic retry
  beyond the dial plan's.
- **Denial of service.** The responder serves about 6.5 to 8.5 KB to
  anyone who holds its card and asks; the request is small, so there is
  an amplification of a few kilobytes, inside Tor and only towards card
  holders. The fetch must be rate limited like requests are, and the
  initiator must bound and hash the bundle before it parses any
  signature.

How the bundle is fetched is open (PQ-6): a request on the onion stream
before the handshake (simple; the bundle is public material, but it is
an unauthenticated exchange and a new parser in front of the handshake),
or a hybrid XX-shaped handshake at first contact in which the responder
sends its static keys encrypted and the initiator checks the commitment
(no separate step, more patterns to maintain). After first contact the
keys are cached with the contact, and message 3 can carry the small card
only, with the ML-DSA key and signature sent once.

### 6.3 Alternatives

- A long card as a file or a link instead of a QR code: 8 to 14 KB of
  text, which can be copied but not scanned.
- Several QR codes in sequence: complexity in the client for a rare
  operation.
- SLH-DSA, whose 32-byte public key fits in a card: its 7.8 to 17 KB
  signatures still travel at first contact, and its security rests on hash
  functions only, a different family from ML-DSA, which is attractive for
  long-term identities and heavy per handshake. Not measured.
- FN-DSA (Falcon): FIPS 206 not published on 2026-12-04, an 897-byte
  public key at the smallest set, no BUFF properties without hashing the
  public key in, and a thin Rust ecosystem. Not a candidate now.

## 7. Crypto-agility

Agility here means being able to replace a suite, not negotiating one.

- **Suites, few and fixed.** A suite fixes every primitive and parameter
  set: for example, suite 2 = X25519 + ML-KEM-768, Ed25519 + ML-DSA-65
  composite, ChaCha20-Poly1305, SHA-256, hybrid XK. No field chooses a
  primitive independently.
- **Bound everywhere.** The suite identifier is in the card (signed), in
  the fingerprint input, in the Noise protocol name and in the version
  label of the prologue; all of them are hashed into keys or signatures.
- **No negotiation, no fallback.** The initiator uses the suite of the card
  it holds; the responder answers its own suite only. A client never
  retries with another suite.
- **No version 1 compatibility.** Monolith has not been distributed, so no
  version 1 identity exists outside test machines. Accepting version 1 in
  a suite-2 client would be the downgrade path of section 5.3; nothing
  requires it. Beta testers who made identities on the current candidate
  would make new ones.
- **Card evolution.** Version byte 2, text prefix `MONOLITH2:`, endpoints
  as typed entries (a type byte and a length) so that a future onion
  address version needs no new card layout.
- **Identity migration.** A suite-1 identity cannot become a suite-2
  identity with the same fingerprint, since the fingerprint covers the new
  key. A cross-signature (the old Ed25519 key signs the new identity) is
  possible but is worth only what Ed25519 is worth when it is checked.
- **Deprecation.** A suite is deprecated by a release that warns, and
  removed by a later release; there is no automatic fallback to it.

## 8. Tor

### 8.1 What application cryptography can and cannot do

With a hybrid suite, Monolith's messages keep their confidentiality and
authenticity, and the initiator's identity stays hidden from the
recording, even if every asymmetric primitive of Tor is broken
(scenario F), within the limits of section 4. It cannot restore:

- anonymity and unlinkability (who talks to whom, when, from where);
- the availability of an onion address (an attacker who solves an onion
  key can publish descriptors for it, turning connections away and seeing
  who tries; the Monolith handshake then fails, it does not succeed);
- presence (the attacker sees when the real service is up).

### 8.2 State of Tor's migration

Confirmed unless marked:

- Proposal 355 (informational, 2025-03-06) compares post-quantum circuit
  handshakes: the ntor-v3 handshake is 180 bytes, PQ-KEM-1 1268, PQ-TR
  2452, the DSA variants up to 7713; all need relay messages split across
  cells (proposal 340, open).
- No proposal for post-quantum or non-Ed25519 onion services or for a new
  onion address version exists in the proposal index.
- Torspec #452 (short-term one-cell transitional handshakes, x448 likely)
  and #453 to #456 could not be read. Nothing public gives a design or a
  date.
- Latest stable tor: 0.4.9.18 (2026-12-02/03), without post-quantum
  circuits. Tails 7.18 ships 0.4.9.17 and updates tor with its releases;
  Debian 12 has 0.4.9.11, Debian 13 0.4.9.15; the tor version of the
  current Whonix release could not be established, and Whonix has been
  reported to lag.

### 8.3 Consequences for Monolith

- **Onion services and addresses.** Any onion key type other than
  Ed25519 means a new address format; the card's endpoint field (32
  bytes, version 3 only) could not express it. The typed endpoints of
  section 7 prepare for that without guessing the format.
- **Bootstrap.** Monolith uses the system's Tor and never bootstraps it.
  Nothing changes there.
- **Minimum versions.** Today Monolith refuses a Tor below 0.4.9.5 and
  recommends the latest. When Tor ships transitional or post-quantum
  circuit handshakes, the recommended version moves, and `monolith doctor`
  should say when the local Tor lacks them. Raising the refused minimum
  would cut off Tails and Whonix users until their releases follow.
- **Card compatibility.** Unaffected until Tor changes onion keys.
- **No changes to Tor.** None are proposed here.

## 9. Experiments

All in `research/pq-lab`, a separate cargo project that builds with Rust
1.85.1 (`cargo +1.85.1 build`, Measured). Windows 11, processor reported
as "AMD64 Family 25 Model 68" (16 threads), a machine shared with other
work: CPU times vary by up to a factor of two between runs, sizes do not.

### 9.1 The engine

The lab's Noise engine produces the same bytes and the same handshake
hash as `snow` 0.10.0 on `Noise_XK_25519_ChaChaPoly_SHA256` with fixed
keys (`tests/engine.rs`). Its HFS tokens follow `snow`'s code
(`handshakestate.rs`, `patterns.rs` `apply_hfs_modifier`) and the HFS
document; its KEM tokens follow PQNoise as described in section 4.1. They
are not checked against another implementation.

### 9.2 Compromise matrix

`cargo run --release --bin matrix`, output in `results/matrix.txt`,
properties in `tests/matrix.rs`. For each construction and scenario a
real session runs; then a passive observer replays the recorded session,
an active attacker tries to pass as each side, and an attacker tries to
forge a card, each with the secrets the oracles give for the broken
families. Each cell is run three times with fresh keys and must agree.
Legend: a digit is a handshake payload read, T the transport data read,
R and I an attacker accepted as responder or initiator, F a card forged.

| Construction | A: X25519 | B: Ed25519 | C: A+B | D: ML-KEM | E: ML-DSA | A+D | B+E | K: keys stolen |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| XK, Ed25519 card (today) | 123 T RI | F | 123 T RIF | - | - | 123 T RI | F | 1 R |
| XKhfs ML-KEM-768, Ed25519 card | 1 RI | F | 1 RIF | - | - | 123 T RI | F | 1 R |
| XKhfs ML-KEM-768, hybrid card | 1 RI | - | 1 RI | - | - | 123 T RI | F | 1 R |
| pqXK ML-KEM-768, hybrid card | - | - | - | 1234 T RI | - | 1234 T RI | F | 1 R |
| hybrid XK ML-KEM-768, Ed25519 card | - | F | F | - | - | 1234 T RI | F | 1 R |
| hybrid XK ML-KEM-768, hybrid card ML-DSA-65 | - | - | - | - | - | 1234 T RI | F | 1 R |
| hybrid XK ML-KEM-1024, hybrid card ML-DSA-87 | - | - | - | - | - | 1234 T RI | F | 1 R |
| hybrid IK ML-KEM-768, hybrid card ML-DSA-65 | - | - | - | - | - | 12 T RI | F | 1 R (1 is the card) |

Read with care:

- The oracle is a complete break of a family: it shows which families
  each property rests on, not how hard an attack is.
- XKhfs protects recorded traffic and not authentication; a hybrid card
  does not change that (row 3).
- KEM-only authentication (pqXK) falls to ML-KEM alone.
- A hybrid handshake with a classical card falls to card forgery.
- Only the hybrid XK and IK with a hybrid card hold in every scenario that
  leaves one family of each kind (key exchange, signature) intact.
- No construction resists a thief of the responder's keys answering in its
  name (R in row K), and none lets that thief pass as the initiator (no
  key compromise impersonation in the lab's attacker).

### 9.3 Sizes, CPU, memory, latency

`cargo run --release --bin bench`, output in `results/bench-windows.md`.

| Construction | Messages (bytes) | Cells of 498 | Initiator CPU | Responder CPU | Heap peak |
| --- | --- | ---: | ---: | ---: | ---: |
| XK, Ed25519 card (today) | 48 / 48 / 251 | 3 | 0.2 to 0.3 ms | 0.2 to 0.35 ms | 1 KiB |
| XKhfs ML-KEM-768 | 1248 / 1152 / 251 | 7 | 0.25 to 0.4 ms | 0.25 to 0.45 ms | 10 KiB |
| XKhfs ML-KEM-1024 | 1632 / 1632 / 251 | 9 | 0.3 to 0.5 ms | 0.3 to 0.5 ms | 14 KiB |
| hybrid XK ML-KEM-768, hybrid card ML-DSA-65 | 2336 / 1152 / 6745 / 1120 | 25 | 0.35 to 0.6 ms | 0.5 to 0.8 ms | 82 KiB |
| hybrid XK ML-KEM-1024, hybrid card ML-DSA-87 | 3200 / 1632 / 9087 / 1600 | 34 | 0.4 to 0.7 ms | 0.65 to 1.1 ms | 126 KiB |
| hybrid IK ML-KEM-768, hybrid card ML-DSA-65 | 9065 / 2256 | 24 | 0.4 to 0.65 ms | 0.6 to 0.95 ms | 85 KiB |

Message 3 of the hybrid card rows carries the 220-byte card with the
ML-DSA key and signature; with the keys cached after first contact it
would shrink by 5.3 KB (ML-DSA-65).

Primitive costs (median, microseconds): X25519 DH 47 to 50; Ed25519 sign
19, verify 42 to 48; ML-KEM-768 key generation 35, encapsulation 30,
decapsulation 37 to 40; ML-KEM-1024 55 to 58, 47, 57 to 60; ML-DSA-44,
-65, -87 sign 230, 410 to 430, 440 to 580, verify 85, 135 to 240, 220 to
400.

Across Tor: `tor/chutney-run.sh` in the image of the product's private
network test (tor 0.4.9.13, Chutney, three authorities, five relays, two
clients, nothing on the public network); 20 handshakes per construction,
each on a new stream to a v3 onion service; output in
`results/tor-chutney.csv`, with the same over the loopback in
`results/loopback.csv`. "Confirmed" is the time until the initiator has
the responder's reply to its first frame, which the responder sends only
after it has authenticated the initiator.

| Construction | Bytes | Handshake ms, median / p90 | Confirmed ms, median / p90 |
| --- | ---: | --- | --- |
| XK, Ed25519 card (today) | 347 | 136 / 140 | 256 / 276 |
| XKhfs ML-KEM-768 | 2651 | 136 / 180 | 232 / 240 |
| XKhfs ML-KEM-1024 | 3515 | 137 / 180 | 232 / 241 |
| XKhfs ML-KEM-768, hybrid card | 7945 | 138 / 180 | 244 / 284 |
| pqXK ML-KEM-768, hybrid card | 11241 | 276 / 280 | 310 / 364 |
| hybrid XK ML-KEM-768, hybrid card | 11353 | 272 / 276 | 292 / 332 |
| hybrid XK ML-KEM-1024, ML-DSA-87 | 15519 | 272 / 320 | 336 / 380 |

The run was made before the hybrid IK pattern was added to the lab, so it
has no row here; with two messages it has XK's round trips.

What it shows:

- Size does not show: 0.35 KB and 7.9 KB take the same time in three
  messages. Up to 34 cells fit well inside the initial congestion window of
  proposal 324 (124 cells), so no handshake here waits on flow control.
- Messages do: the four-message patterns take one more round trip on the
  circuit, about 100 to 140 ms in this private network, where all relays
  run on one machine.
- On the public network a round trip through an onion service circuit had
  a median of about 430 ms in November 2026 (OnionPerf, onion servers;
  300 to 750 ms by vantage point; Reported, values read from the published
  data by approximation). One more round trip is therefore about 0.3 to
  0.75 s per new session. Sessions last up to 24 hours and reconnect in the
  background, so the user sees it mainly on the first message after a
  reconnect. The first contact with a commitment card adds one more round
  trip for the bundle.

## 10. Residual risks

Of a hybrid suite, if one were adopted:

- **No analysis of the exact construction.** The hybrid XK shape has no
  proof of its own; the composite signature follows an RFC; the binding
  rules of Monolith (F1 to F5) were never reviewed externally (F-R2), and
  a version 2 adds rules (commitments, bundle). An external review is the
  missing piece, more than any primitive.
- **Implementations.** `ml-kem` and `ml-dsa` say they have never been
  independently audited; `ml-dsa` had a timing leak in signing
  (RUSTSEC-2025-0144, fixed before 0.1.0); `ml-dsa` depends on `ctutils`
  0.4, whose RUSTSEC-2026-0385 the product already ignores. `clatter` has
  no audit and one maintainer. A hybrid construction protects against a
  broken family, not against a broken implementation of either.
- **Minimum Rust version.** The newest releases that build with 1.85.1
  are `ml-kem` 0.3.3 and `ml-dsa` 0.1.1 (Measured); `ml-kem` 0.3.4,
  `ml-dsa` 0.1.2 and every `snow` release with the fix of
  RUSTSEC-2026-0626 need 1.87. Staying on 1.85.1 pins older releases of
  every one of them.
- **The Noise library.** `snow` has no ML-KEM and cannot be used for any
  candidate without a suite named Kyber. The candidates need `clatter`
  (unaudited, older RustCrypto versions than the product's, so duplicate
  crates), a fork, or an engine of Monolith's own (about 400 lines in the
  lab, but a security-critical component that needs review).
- **Tor.** Anonymity, unlinkability, availability and presence stay on
  Tor's curves until Tor migrates.
- **Endpoints.** Unchanged: a compromised machine loses everything.
- **Lattice risk.** ML-KEM and ML-DSA are young as deployed primitives;
  the hybrid is there for that.

## 11. Open questions

Listed in `DESIGN_QUESTIONS.md` section 17 as PQ-1 to PQ-12, with what
each depends on.

## 12. Proposal

A candidate for the owner's decision, not a decision. If Monolith is to
stop depending on elliptic curves alone, the research supports:

1. **Session: the hybrid XK shape.** X25519 and ML-KEM in every step,
   authentication by both static keys, the initiator's identity in message
   3 under ephemeral keys as today. It is the only measured shape that
   keeps XK's identity hiding and holds in every scenario that leaves one
   family of each kind; its cost is one more round trip and about 11 KB.
   Hybrid IK saves the round trip at the cost of that identity hiding;
   signatures in the handshake save it at the cost of size and
   deniability.
2. **Identity: Ed25519 + ML-DSA as an RFC 10073 composite,** both required
   on every path of section 5.3; ML-DSA-65 or -87 (PQ-4).
3. **Card: commitments,** so that the QR code stays at version 8 to 11, with
   the keys fetched once per contact and cached (PQ-5, PQ-6).
4. **One suite, no version 1 compatibility, no negotiation** (section 7).
5. **No change to Tor;** typed endpoints and a recommended Tor version that
   follows Tor's migration (section 8).
6. **Before any of it ships:** an external review of the construction and
   of Monolith's binding rules, and a decision on the Noise library and on
   the minimum Rust version (PQ-1, PQ-2, PQ-10).

## 13. Three paths

| | 1. Beta now, limits declared | 2. Hybrid confidentiality before the beta | 3. Full hybrid before the beta |
| --- | --- | --- | --- |
| What ships | the current candidate; `THREAT_MODEL.md`, `CRYPTOGRAPHY.md` and the beta notes say that the 256-bit curves Monolith and Tor use are publicly in doubt since 2026-12-02, with no public attack, and what each scenario of section 2.4 would cost | XKhfs-style hybrid key exchange (X25519 + ML-KEM-768); cards and authentication as today | the proposal of section 12 |
| Benefit | testers start now; nothing new to get wrong; the protocol work can be done without a deadline and reviewed | recorded sessions stay sealed if X25519 falls later (adversary R), including who called whom | confidentiality and authentication survive either family; cards keep a small QR code |
| Protects against | nothing new | R only; not K (authentication stays X25519 and Ed25519; Measured) | R and K, as far as section 10 allows |
| Risks | testers use classical-only cryptography; identities made in the beta are thrown away later | needs a Noise library with ML-KEM (not `snow`); a protocol change that the full hybrid will change again; a false sense of safety if it is read as "post-quantum" | the largest change since Phase 2: card format, fingerprint, identity creation, vault records, restore, session library, bundle fetch, tests and invariants; no external review in time; new code is the likelier source of a flaw than the curves |
| Complexity | documentation | session crate and one protocol version | session, protocol, identity, storage, core, UI and docs |
| Work left after it | the whole of 2 or 3, later | the whole of 3, and a second migration | external review, Tor follow-up |

The research does not choose. It notes that every deployed system it
found shipped hybrid confidentiality first and kept authentication
classical, on the argument that authentication cannot be attacked after
the fact; that argument holds against R and fails against K, and K is
exactly what the December statements leave open.

## 14. Sources

Read during this research on 2026-12-04 unless marked.

Events:

- The Record, UK cyber agency confirms new encryption threat:
  https://therecord.media/uk-cryptography-cyber-encryption
- The Hacker News, NSA urges immediate post-quantum migration:
  https://thehackernews.com/2026/12/nsa-urges-immediate-post-quantum.html
- BleepingComputer, Chrome and ECDSA P-256 CA certificates:
  https://www.bleepingcomputer.com/news/security/google-chrome-to-block-ecdsa-p-256-ca-certs-amid-cryptography-warnings/
- The Hacker News, Chrome to distrust P-256 CA keys:
  https://thehackernews.com/2026/12/google-chrome-to-distrust-p-256-ca-keys.html
- Filippo Valsorda, What to Make of the NSA Advisory:
  https://words.filippo.io/nsa-advisory/
- Tor forum, On the emergency deprecation of 256-bit elliptic curve
  cryptography:
  https://forum.torproject.org/t/tor-relays-on-the-emergency-deprecation-of-256-bit-elliptic-curve-cryptography/22728
- Tor forum, an operator's view of ticket 452:
  https://forum.torproject.org/t/256-bit-ecc-deprecation-ticket-452-operator-perspective-on-x448-1024-byte-cells/22734

Standards and specifications:

- FIPS 203 (ML-KEM): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
- FIPS 204 (ML-DSA): https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
- RFC 10073, Composite Module-Lattice-Based Digital Signature Algorithm
  (ML-DSA) for Use in X.509 Public Key Infrastructure:
  https://www.rfc-editor.org/rfc/rfc10073.html
- RFC 9955, Hybrid Signature Spectrums: https://www.rfc-editor.org/rfc/rfc9955.html
- RFC 9954, Hybrid Key Exchange in TLS 1.3:
  https://www.rfc-editor.org/rfc/rfc9954.html
- RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement
  Mechanisms for TLS 1.3 (X25519MLKEM768 among them):
  https://www.rfc-editor.org/rfc/rfc10024.html
- RFC 9580 (OpenPGP v6 fingerprints): https://www.rfc-editor.org/rfc/rfc9580.txt
- RFC 9980, Post-Quantum Cryptography in OpenPGP:
  https://www.rfc-editor.org/rfc/rfc9980.html
- X-Wing: https://eprint.iacr.org/2024/039 and
  https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- Noise Protocol Framework, revision 34: https://noiseprotocol.org/noise.html
- KEM-based Hybrid Forward Secrecy for Noise (HFS), revision 1:
  https://raw.githubusercontent.com/noiseprotocol/noise_hfs_spec/master/output/noise_hfs.pdf
- NIST post-quantum standardization (FIPS 206 status):
  https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization

Papers and analyses:

- Angel, Dowling, Hulsing, Schwabe, Weber, Post Quantum Noise (CCS 2022):
  https://eprint.iacr.org/2022/539 (read: the authors' copy,
  https://www.cryptojedi.org/papers/pqnoise-20220519.pdf)
- fACCE (flexible authenticated and confidential channel establishment):
  https://eprint.iacr.org/2019/436
- Bhargavan, Jacomme, Kiefer, Schmidt, formal analysis of PQXDH (USENIX
  Security 2024): https://www.usenix.org/system/files/usenixsecurity24-bhargavan.pdf
- Cremers, Duzlu, Fiedler, Fischlin, Janson, BUFFing signature schemes
  beyond unforgeability (IEEE S&P 2021):
  https://people.cispa.io/cas.cremers/downloads/papers/BUFFing-signatures-SP2021.pdf
- Bindel, Herath, McKague, Stebila, Transitioning to a quantum-resistant
  PKI: https://eprint.iacr.org/2017/460
- Giacon, Heuer, Poettering, KEM combiners: https://eprint.iacr.org/2018/024
- Hulsing, Ning, Schwabe, Weber, Zimmermann, Post-quantum WireGuard:
  https://eprint.iacr.org/2020/379
- Schwabe, Stebila, Wiggers, KEMTLS: https://eprint.iacr.org/2020/534
- Exclusive ownership of Fiat-Shamir signatures (ePrint 2025/900): could
  not be opened; to be read before relying on ML-DSA's exclusive
  ownership: https://eprint.iacr.org/2025/900

Deployed systems:

- Signal PQXDH: https://signal.org/docs/specifications/pqxdh/
- Signal SPQR: https://signal.org/blog/spqr/ and
  https://signal.org/docs/specifications/mlkembraid/
- Apple iMessage PQ3: https://security.apple.com/blog/imessage-pq3/
- Rosenpass: https://github.com/rosenpass/rosenpass and its whitepaper
- OpenSSH post-quantum: https://www.openssh.org/pq.html
- age: https://c2sp.org/age

Rust crates (crates.io and repositories, read 2026-12-04):

- `snow`: https://github.com/mcginty/snow (releases, `KemChoice`)
- `clatter`: https://github.com/jmlepisto/clatter and
  https://docs.rs/clatter/2.3.0/clatter/handshakepattern/fn.noise_hybrid_xk.html
- `ml-kem`: https://github.com/RustCrypto/KEMs/tree/master/ml-kem
- `ml-dsa`: https://docs.rs/ml-dsa/latest/ml_dsa/
- `libcrux`: https://github.com/cryspen/libcrux
- RustSec advisories: https://rustsec.org/advisories/ (RUSTSEC-2025-0144,
  RUSTSEC-2026-0626)

Tor:

- Proposal index: https://spec.torproject.org/proposals/BY_INDEX.html
- Proposal 355: https://spec.torproject.org/proposals/355-revisiting-pq.html
- Proposal 340: https://spec.torproject.org/proposals/340-packed-and-fragmented.html
- Proposal 324: https://spec.torproject.org/proposals/324-rtt-congestion-control.html
- Onion service protocol overview:
  https://spec.torproject.org/rend-spec/protocol-overview.html
- Post-quantum TLS on relays:
  https://forum.torproject.org/t/tor-relays-post-quantum-cryptography-in-tors-tls-layer-help-needed/21288
- tor 0.4.9.18 announcement:
  https://lists.torproject.org/mailman3/hyperkitty/list/tor-announce@lists.torproject.org/thread/ZK77EKGMPY6LEWCC2LDR37YUQAKOLXXY/
- Tails news: https://tails.net/news/index.en.html
- Debian tor package: https://tracker.debian.org/pkg/tor
- Whonix forum, tor version in Whonix 18:
  https://forums.whonix.org/t/old-tor-version-in-whonix-18/22719
- OnionPerf latency data (November 2026):
  https://metrics.torproject.org/onionperf-latencies.csv?start=2026-11-01&end=2026-12-02&server=onion
