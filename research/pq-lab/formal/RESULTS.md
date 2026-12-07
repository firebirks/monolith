# ProVerif results for the handshake of Monolith Protocol v1

Run on 2026-12-05 and 2026-12-07 (PQ-14, `docs/DESIGN_QUESTIONS.md`
section 17.4).

## What was run

- ProVerif 2.05, built from the source archive of the opam repository
  (SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`,
  the checksum opam records), with OCaml 5.2.1 in an opam 2.6.1 switch of
  the user's own, in the research WSL environment (Debian). No
  administrative rights were used; nothing was installed system-wide.
- The model `hybrid_xk.pv`, and the three variants that
  `make-variants.sh` writes from it: X25519 broken (`dh`), ML-KEM broken
  (`kem`), both broken (`both`). `none` is the model as it is. A broken
  family is an attacker given every honest secret key of that family,
  static and ephemeral (the lines tagged BREAK in the model).
- Each variant in its own process, two at a time, under a watchdog that
  stops it above 3 GB of memory or after 40 minutes. Times are wall
  clock on a shared four-core machine; memory is the peak resident size,
  with 1 GB taken as 10^6 KB as `/proc` reports it. The whole output of
  each run is in `out/<variant>.txt`, which is not kept in the
  repository.
- The responder's fresh names (`r2`, `er`, `r4`) are declared with an
  empty argument list (`new er[]: exponent`), so that ProVerif represents
  each by the session alone rather than by the session and every message
  received before it. This changes ProVerif's abstraction, not the
  process: a "true" stays valid, and the price is precision, an attack
  ProVerif may report without being able to rebuild it as a trace
  ("cannot be proved"). The runs of 2026-12-05 used the default
  arguments (below).

The queries, in the order ProVerif takes them: (1) `attacker(m3)`, (2)
`attacker(page)`, (3) `attacker(secretR)`, (4) the responder's
correspondence, (5) the initiator's, (6) and (7) the two sanity queries.

Runs of 2026-12-07, the model as committed:

| Variant | Answered | Time | Peak memory | How it ended |
|---|---|---|---|---|
| none | 1-5 true; 6, 7 false (reachable) | 1624 s | 1.0 GB | finished |
| kem | 1-5 true; 6, 7 false (reachable) | 1466 s | 0.9 GB | finished |
| dh | 1-4 true | 2402 s | 1.7 GB | stopped at 40 minutes in query 5 |
| both | 1, 2 false, with an attack trace; 3, 4 cannot be proved | 2401 s | 1.6 GB | stopped at 40 minutes in query 5 |

Queries 5 to 7 of `dh` were answered on 2026-12-05 with the default name
arguments: 5 true, 6 and 7 false (reachable), in 761 s and 2.1 GB. Both
representations abstract the same process, so those answers stand for
it; with the two together every query of `dh` is answered.

## What the queries say

- `not attacker(m3)`: the payload of message 3, the initiator's card and
  credential, is never known to the attacker. It stands for the
  initiator's identity (properties Hp and Ha of `docs/hybrid/SECURITY.md`
  section 3).
- `not attacker(page)`: the initiator's first transport frame, the first
  page of its log, likewise.
- `not attacker(secretR)`: what the responder sends after it has admitted
  the initiator (property C for the first message of the session).
- `inj-event(ResponderAccepts(...)) ==> inj-event(InitiatorDone(...))`:
  each time the responder admits an initiator with given static keys and
  its own keys, that initiator ran the handshake with the responder, a
  distinct run each time (AuI, with no replay).
- `inj-event(InitiatorAccepts(...)) ==> inj-event(ResponderRan(...))`:
  the same for the initiator, which accepts after message 4 (AuR).
- `event(ResponderAccepts(...))` and `event(InitiatorAccepts(...))`, the
  sanity queries: ProVerif must find them reachable ("false", with a
  trace). Had either been "true", the correspondences above would hold
  only because the side never finishes.

## What was found

- **Nothing broken, X25519 broken, ML-KEM broken: every query holds.**
  The initiator's identity, its first frame and the responder's first
  frame stay secret, and both correspondences hold, injectively; in each
  variant both sides can finish. With either family's every honest
  secret given to the attacker, the other family alone protects the
  handshake, in this model: both halves of the hybrid claim.
- **Both broken: the model finds the attack.** ProVerif rebuilt a trace
  in which the attacker, with the leaked keys, decrypts the payload of
  message 3, and one for the first frame. Queries 3 and 4 are attacks
  too, expected since the attacker then holds every key, but ProVerif
  did not rebuild a trace for them; it did not reach queries 5 to 7. The
  variant shows that the BREAK lines give the attacker the power they
  should.
- **No counterexample** in the variants where a family holds.
- **How the runs got there.** On 2026-12-05, with the default name
  arguments, only `dh` finished; `kem` and `both` were stopped at 40
  minutes and 4 GB in query 1, `none` after 7672 s and 3.5 GB in query 4
  (queries 1 to 3 true). Before that, two versions were stopped for
  memory: one with the transcript hash as associated data (8 GB in three
  minutes), one that modelled a break as a destructor from a public key
  to its secret (2 GB within the first query of each broken variant). On
  2026-12-07, the empty argument lists brought query 1 of `kem` from no
  answer in 40 minutes to an answer in 6 seconds and 80 MB.

## Assumptions

- Perfect cryptography in the symbolic sense: X25519 is a group with the
  commutation equation and no other; ML-KEM is a function of the public
  key and the coins, recovered with the matching secret key; HKDF is two
  free functions; ChaCha20-Poly1305 is an authenticated encryption that
  decrypts only with the key and associated data it sealed with.
- A broken family is an attacker who is given every honest secret key of
  that family, static and ephemeral; it knows the secrets of its own keys
  already. Partial breaks are not modelled.
- One honest initiator and one honest responder, each with any number of
  sessions (`!`), and an attacker that controls the network and knows
  both static public keys.

## Limits

- Signatures, the key event log, the credential's checks, the card and
  the fetch are not modelled. The responder accepts exactly the honest
  initiator's static keys, which is what a verified credential binds; a
  flaw in those checks is outside what the model can find.
- The associated data of each encryption is a constant naming its place
  in the handshake, not the transcript hash. The chaining key, through
  which every DH and KEM secret passes, still binds the handshake; the
  transcript's binding of the cleartext parts is not modelled
  separately.
- The responder's unused ephemeral ML-KEM key of message 2 and the AEAD
  nonces are left out.
- No compromise of long-term keys during or after a session: forward
  secrecy and key compromise impersonation are measured by the lab's
  matrix (`results/matrix-hybrid.txt`), not here.
- Identity hiding is modelled as the secrecy of the payloads; whether an
  observer can tell two initiators apart (an equivalence property) was
  not queried.
- The result concerns this model of the handshake. It is not a proof of
  the handshake as implemented, and not a proof of Monolith Protocol v1.
