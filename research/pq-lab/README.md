# pq-lab

Research prototypes for `docs/POST_QUANTUM_RESEARCH.md` and for Monolith
Protocol v1, the protocol of `docs/PROTOCOL.md`. Nothing here is
product code, nothing in the product depends on it, and it is a separate
cargo project (its own `[workspace]`), so the product's build, tests,
`cargo deny` and CI never see it. It builds with Rust 1.85.1, the
product's minimum today.

Names: "Monolith Protocol v1" is the hybrid protocol; "the classical
baseline" is the earlier design with X25519, Ed25519 and Noise XK, which
was never released (ADR 0016). Results recorded before 2026-12-05 use the
earlier names "version 2" and "version 1"; `results/README.md` maps them.

Passing these tests and experiments says nothing about the security of a
construction. They measure sizes and costs, and they check that each
construction behaves as its design says when one family of primitives is
replaced by an oracle that gives out secrets.

## Contents

- `src/prims.rs`: X25519, Ed25519 (strict verification), ML-KEM-768 and
  ML-KEM-1024 (`ml-kem` 0.3.3), ML-DSA-44, -65 and -87 (`ml-dsa` 0.1.1,
  hedged signing with a context string). Every key pair is registered with
  the oracle.
- `src/oracle.rs`: the compromise oracles. A family declared broken gives
  out the secret behind any of its public keys; a key marked stolen gives
  out its own.
- `src/noise.rs`: a small Noise engine (revision 34, X25519, ChaCha20-
  Poly1305, SHA-256) with the HFS tokens `e1` and `ekem1`, processed as
  `snow` 0.10.0 processes them, the static-KEM tokens of KEM-based Noise,
  and the hybrid tokens (`Epq`, `Ekem`, `SkemH`, `Psk`) as `clatter` 2.3.0
  processes them. `tests/engine.rs` checks it byte for byte against
  `snow` on XK, `tests/clatter_vectors.rs` against vectors `clatter` wrote
  for the hybrid XK and the hybrid XXpsk0.
- `src/patterns.rs`: XK (the classical baseline), XKhfs, pqXK, the hybrid
  XK shape of the research, a hybrid IK, and the two patterns of the
  design (`MONOLITH_HYBRID_XK`, the handshake of Monolith Protocol v1, and
  `MONOLITH_HYBRID_XX_PSK0`, its first-contact alternative) exactly as
  `clatter` defines them.
- `src/card.rs`: lab cards with a classical or a hybrid signature (the
  composite shape of RFC 10073), and the card layouts whose sizes and QR
  codes are measured.
- `src/scenario.rs`: honest sessions, a passive observer that replays a
  recorded session with the oracles, active impersonation of either side,
  and card forgery; the constructions and scenarios of the study.
- `src/hybrid.rs`: the model of Monolith Protocol v1: its labels, the
  composite signature `id-MLDSA65-Ed25519-SHA512` of RFC 10073, the key
  event log with authority keys apart from the rotation keys of the
  recovery kit (ADR 0019), the recovery kit, what a contact keeps,
  log pages and how a contact follows them, the credential, the compact
  card, the fetch exchange, the payload of message 3 and the pages the
  initiator sends after message 4; `tests/hybrid.rs` and
  `tests/hybrid_transcript.rs` test its rules and the handshake's
  negative cases, `tests/composite.rs` checks the composite against the
  RFC's test vector.
- `src/option_a.rs`: the log as Stage 1 first specified it, rotations
  signed only by the keys they introduce, which P15 replaced;
  `tests/p15.rs` runs it beside the protocol's log to show what option C
  changes, point by point.
- `src/bin/matrix.rs`: the compromise matrix.
- `src/bin/bench.rs`: primitive costs, handshake sizes, CPU time and heap,
  card sizes and QR versions (the research).
- `src/bin/bench_hybrid.rs`: sizes, first contact and reconnection costs,
  refusal costs and memory of Monolith Protocol v1.
- `src/bin/torprobe.rs` and `tor/`: handshakes timed over TCP and across a
  private Tor network (Chutney); `dial-hybrid` runs the flows of Monolith
  Protocol v1.
- `vectors/`: `fetch.sh` downloads Wycheproof and CCTV vectors at pinned
  commits and the text of RFC 10073, and checks their SHA-256;
  `tests/vectors.rs` and `tests/composite.rs` run them. `subset.py` takes
  from them the cases that the product's tests run.
- `xcheck/`: a project of its own that writes the `clatter` vectors of
  `results/vectors/` (it cannot share a dependency graph with `ml-kem` 0.3).
- `xsnow/`: a project of its own that writes `results/vectors/snow-xk.txt`,
  classical XK handshakes and transport messages run by `snow` 0.10.0.
  The product's Protocol v1 handshake engine replays them in its tests
  (`crates/monolith-session/src/v1/snow_vectors.rs`), so that its Noise
  core is checked against `snow` as well as `clatter`.
- `formal/`: a ProVerif model of the handshake of Monolith Protocol v1, a
  script for its variants per broken family, and `RESULTS.md`, the
  results of ProVerif 2.05 with their assumptions and limits.
- `results/`: the outputs the documents quote, with `results/README.md`.

## Running

    sh vectors/fetch.sh
    python vectors/subset.py
    cargo test --release
    cargo run --release --bin matrix > results/matrix-hybrid.txt
    cargo run --release --bin bench > results/bench-windows.md
    cargo run --release --bin bench_hybrid > results/bench-hybrid-windows.md
    (cd xcheck && cargo run --release > ../results/vectors/clatter-hybrid.txt)
    (cd xcheck && cargo run --release -- v1-exchanged ../../../docs/vectors/protocol-v1.txt > ../results/vectors/clatter-v1-exchanged.txt)
    (cd xsnow && cargo run --release > ../results/vectors/snow-xk.txt)

The Tor measurement runs in the image of the product's private network
test (Tor, Chutney and cargo), with nothing reaching the public network:

    docker run --rm -e CHUTNEY_PATH=/opt/chutney \
        -e PATH=/opt/chutney-venv/bin:/usr/local/cargo/bin:/usr/bin:/bin \
        -v <this directory>:/lab:ro -v <output directory>:/out \
        monolith-verify:phase7 bash /lab/tor/chutney-run.sh

It writes `tor-chutney.csv`, `loopback.csv` and their `-hybrid` versions.
The first copies in `results/` were recorded before the probe quoted its
first column; they were converted afterwards and their numbers are
unchanged. The second run (2026-12-05) is in `*-run2.csv` and, under the
names of its time, `*-v2.csv`.

## What the lab does not do

- No side-channel, constant-time or fault analysis.
- The research-era KEM tokens (`E1`, `Ekem1`, `Skem`) are not checked
  against another implementation, and the hybrid IK of the research is not
  checked against `clatter`'s; the tokens of Monolith Protocol v1 are.
- The research cards (`src/card.rs`) use the shape of RFC 10073, not the
  RFC: no OIDs, and their Ed25519 prefixes the context length to the
  message. The composite of `src/hybrid.rs` is the RFC's construction.
- The model has no transport for the log a recovering device obtains from
  a contact (`docs/PROTOCOL.md` section 4.8): its tests hand the log over
  directly.
- The oracle models a complete break of a family. Partial breaks (a cost
  per key that is high but feasible) are discussed in the document, not
  simulated.
