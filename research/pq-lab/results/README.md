# Results

The outputs the research document and the design of Monolith Protocol v1
quote. Measurements are kept as they were recorded; nothing in a recorded
file is edited afterwards.

## Names at the time of recording

Until 2026-12-05 the hybrid protocol was called "version 2" and the
classical design "version 1" (ADR 0016 records the change). Files
recorded before the change keep those names in their file names and
contents:

| File | Recorded as | Now called |
| --- | --- | --- |
| `bench-v2-windows.md` | the version 2 candidate | Monolith Protocol v1 (hybrid) |
| `tor-chutney-v2.csv`, `loopback-v2.csv` | rows `v2 first contact ...`, `v2 reconnection ...` | the hybrid protocol's first contact and reconnection; `v2 first contact without fetch` is the XXpsk0 alternative |
| `bench-windows.md`, `matrix.txt`, `tor-chutney.csv`, `tor-chutney-run2.csv`, `loopback.csv`, `loopback-run2.csv` | `v1 today`, `XK, Ed25519 card (today)` | the classical baseline |

The renaming changed only names. The labels of the protocol were renamed
with the same length (`MONOLITH-V2-*` to `MONOLITH-V1-*`, the prologue
`MONOLITH-SESSION-V2` to `MONOLITH-V1-SESSION`, the text form
`MONOLITH2:` to `MONOLITH1:`), so every size recorded stays exact.

`matrix-hybrid.txt` was `matrix-v2.txt`. It was run again after the
renaming (2026-12-05): apart from the three construction names, the
output is byte for byte the one recorded before. It was run once more
after the composite became ML-DSA-65 + Ed25519 (ADR 0017): the two
constructions of the protocol changed their names, and every outcome is
the one recorded before.

## The decisions that closed Stage 0 (ADR 0017)

`bench-v2-windows.md` and `*-v2.csv` measure the design before those
decisions: ML-DSA-87, a log of at most 16 events sent as a bundle, a
48-byte fetch request. `bench-hybrid-windows.md` measures the design
after them: ML-DSA-65 + Ed25519 as RFC 10073 registers it, log pages of
up to 8 events, message 3 with the card and the credential, message 4
empty, the initiator's log after it. The Tor runs were not repeated for
it.

`vectors/clatter-hybrid.txt` was written by `clatter` with a test
prologue that still reads `MONOLITH-SESSION-V2`; it is test data, not a
label of the protocol, and is kept so that the vectors reproduce.

`vectors/snow-xk.txt` (2026-12-14) was written by `snow` 0.10.0 through
`xsnow/`: two classical `Noise_XK_25519_ChaChaPoly_SHA256` handshakes
with transport messages in both directions, for the product's Protocol
v1 handshake engine to replay. Its first prologue has the shape of the
protocol's with an arbitrary identity; it is test data.

`vectors/clatter-v1-exchanged.txt` (2026-12-17) was written by `clatter`
through `xcheck/` in its `v1-exchanged` mode: the handshake of Protocol
v1 between the parties of `docs/vectors/protocol-v1.txt`, each in the
other's role. In `docs/vectors/handshake-v1.txt` both sides draw their
first encapsulation randomness from the same stream; here the three
encapsulations have three different inputs. The product's engine replays
both. It is not a vector of the specification.

`vectors/external-identity.txt` and `vectors/external-session.txt`
(2026-12-17) are cases of Wycheproof and CCTV that `vectors/subset.py`
chose from the pinned files and converted to one line each. The product's
tests run them on the library versions of its own lock file, which are
newer than the lab's (`crates/monolith-identity/src/v1/external.rs`,
`crates/monolith-session/src/v1/external.rs`). Wycheproof is under the
Apache License 2.0, whose text is in `vectors/LICENSE-wycheproof`; the
CCTV list is under CC0 1.0.
