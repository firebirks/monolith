# ProVerif results for the handshake of Monolith Protocol v1

Run on 2026-12-05 (PQ-14, `docs/DESIGN_QUESTIONS.md` section 17.4).

## What was run

- ProVerif 2.05, built from the source archive of the opam repository
  (SHA-256 `4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`,
  the checksum opam records), with OCaml 5.2.1 in an opam 2.6.1 switch of
  the user's own, in the research WSL environment (Debian). No
  administrative rights were used; nothing was installed system-wide.
- The model `hybrid_xk.pv`, and the three variants that
  `make-variants.sh` writes from it: X25519 broken (`dh`), ML-KEM broken
  (`kem`), both broken (`both`). `none` is the model as it is.
- Each variant in its own process, under a watchdog that stops it above a
  memory or time limit. The first runs were in parallel with a limit of
  2 GB; the later ones one after the other with 4.5 GB and 40 minutes,
  while the unbroken model ran beside them. Times are wall clock on a
  shared four-core machine; memory is the peak resident size, with 1 GB
  taken as 10^6 KB as `/proc` reports it. The whole output of each run is
  in `out/<variant>.txt`, which is not kept in the repository.
- A rerun was given only the queries its variant had not answered yet;
  the model is otherwise the same file. That the files run are the model
  of the repository with the BREAK lines of their variant uncommented,
  and with some queries removed, was checked by comparing them without
  comments.
- How a broken family is modelled changed during the runs. The first
  version gave the attacker a destructor from a public key of the family
  to its secret; on each of the three broken variants ProVerif passed the
  limit of 2 GB within its first query (after 726 to 1122 seconds) and
  was stopped. The variants now give the attacker every honest secret key
  of the broken family, static and ephemeral (the lines tagged BREAK in
  `hybrid_xk.pv`): the same power, since the attacker knows the secrets
  of its own keys.
- The first run of the unbroken model was lost in its fourth query: its
  watchdog was stopped by hand, and ProVerif, its child, with it.

The queries, in the order ProVerif takes them: (1) `attacker(m3)`, (2)
`attacker(page)`, (3) `attacker(secretR)`, (4) the responder's
correspondence, (5) the initiator's, (6) and (7) the two sanity queries.

| Variant | Run | Queries | Answered | Time | Peak memory | How it ended |
|---|---|---|---|---|---|---|
| none | 1 | 1-7 | 1, 2, 3 true | about 2300 s | not recorded | stopped by hand in query 4 |
| none | 2 | 4-7 | none | 7672 s | 3.5 GB | stopped by hand in query 4, as no longer needed (below) |
| dh | 1 | 1-7 | 1, 2, 3, 4 true | 1206 s | 2.0 GB (limit) | stopped by the watchdog in query 5 |
| dh | 2 | 5-7 | 5 true; 6, 7 false (reachable) | 761 s | 2.1 GB | finished |
| kem | 1 | 1-7 | none | 977 s | 2.0 GB (limit) | stopped by the watchdog in query 1 |
| kem | 2 | 1-7 | none | 2402 s | 4.0 GB | stopped at 40 minutes in query 1 |
| both | 1 | 1-7 | none | 621 s | 2.0 GB (limit) | stopped by the watchdog in query 1 |
| both | 2 | 1-7 | none | 2401 s | 3.7 GB | stopped at 40 minutes in query 1 |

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

- **X25519 broken (`dh`): every query answered.** The three secrecy
  queries and both correspondences are true, and both sanity events are
  reachable. With every honest X25519 secret, static and ephemeral, given
  to the attacker, the ML-KEM secrets alone keep the initiator's identity
  and the first frames secret, and keep both sides authenticated, in this
  model. This is the X25519 half of the hybrid claim.
- **The sanity traces are honest runs.** In both, the attacker passes
  each message on unchanged and uses none of the keys it was given; the
  correspondences are therefore not true merely because a side never
  finishes.
- **Nothing broken (`none`): queries 1 to 3 true by ProVerif; 4 to 7
  follow from `dh`, by argument, not by ProVerif.** The second run was
  stopped after 7672 s still in query 4. The `dh` file is the unbroken
  model with three outputs on a public channel added (the BREAK-DH
  lines), and nothing else; every trace of the unbroken model is a trace
  of `dh` in which the attacker receives those outputs and ignores them,
  with the same events. A secrecy or correspondence property true of
  `dh` is therefore true of the unbroken model; and the honest runs
  above, which use none of the added outputs, are traces of the unbroken
  model too.
- **ML-KEM broken (`kem`): not concluded.** Stopped at 40 minutes and
  4.0 GB, in query 1. There is no ProVerif result for the other half of
  the hybrid claim: that with ML-KEM broken, X25519 alone protects the
  handshake.
- **Both broken (`both`): not concluded.** Stopped at 40 minutes and
  3.7 GB, in query 1. The attack expected there, the attacker learning
  `m3`, was not shown, so these runs do not show either that the model
  finds the attack it should when both families fall.
- **No counterexample.** No security query was found false.
- Why `dh` finishes and the other variants do not was not investigated.
  An answer for `kem` and `both`, with more memory and time or with the
  model split per query, is left open; Stage 1 reruns the model if the
  handshake changes (`docs/hybrid/IMPLEMENTATION_PLAN.md` section 5).

## Assumptions

- Perfect cryptography in the symbolic sense: X25519 is a group with the
  commutation equation and no other; ML-KEM is a function of the public
  key and the coins, recovered with the matching secret key; HKDF is two
  free functions; ChaCha20-Poly1305 is an authenticated encryption that
  decrypts only with the key and associated data it sealed with.
- A broken family is an attacker who is given every honest secret key of
  that family, static and ephemeral (the BREAK lines); it knows the
  secrets of its own keys already. Partial breaks are not modelled.
- One honest initiator and one honest responder, each with any number of
  sessions (`!`), and an attacker that controls the network and knows
  both static public keys.

## Limits

- Signatures, the key event log, the credential's checks, the card and
  the fetch are not modelled. The responder accepts exactly the honest
  initiator's static keys, which is what a verified credential binds; a
  flaw in those checks is outside what the model can find.
- The associated data of each encryption is a constant naming its place
  in the handshake, not the transcript hash. With the hash, a first run
  took 8 GB of memory in three minutes and was stopped. The chaining key,
  through which every DH and KEM secret passes, still binds the
  handshake; the transcript's binding of the cleartext parts is not
  modelled separately.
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
