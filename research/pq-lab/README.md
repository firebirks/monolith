# pq-lab

Research prototypes for `docs/POST_QUANTUM_RESEARCH.md` and for the
version 2 candidate of `docs/v2/`. Nothing here is
product code, nothing in the product depends on it, and it is a separate
cargo project (its own `[workspace]`), so the product's build, tests,
`cargo deny` and CI never see it. It builds with Rust 1.85.1, the
product's minimum.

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
  `snow` 0.10.0 processes them, and the static-KEM tokens of KEM-based
  Noise, and the version 2 tokens (`Epq`, `Ekem`, `SkemH`, `Psk`) as
  `clatter` 2.3.0 processes them. `tests/engine.rs` checks it byte for
  byte against `snow` on XK, `tests/clatter_vectors.rs` against vectors
  `clatter` wrote for the version 2 hybrid XK and hybrid XXpsk0.
- `src/patterns.rs`: XK (today), XKhfs, pqXK, the hybrid XK shape of the
  `clatter` crate, a hybrid IK, and the two version 2 candidates
  (`V2_HYBRID_XK`, `V2_HYBRID_XX_PSK0`) exactly as `clatter` defines them.
- `src/card.rs`: lab cards with a classical or a hybrid signature (the
  composite shape of RFC 10073), and the card layouts whose sizes and QR
  codes are measured.
- `src/scenario.rs`: honest sessions, a passive observer that replays a
  recorded session with the oracles, active impersonation of either side,
  and card forgery; the constructions and scenarios of the study.
- `src/v2.rs`: the version 2 model: composite signature, key event log
  with pre-rotation, what a contact keeps, credential, compact card,
  bundle, fetch exchange; `tests/v2.rs` and `tests/v2_transcript.rs` test
  its rules and the handshake's negative cases.
- `src/bin/matrix.rs`: the compromise matrix.
- `src/bin/bench.rs`: primitive costs, handshake sizes, CPU time and heap,
  card sizes and QR versions.
- `src/bin/bench_v2.rs`: sizes, first contact and reconnection costs,
  refusal costs and memory of the version 2 candidate.
- `src/bin/torprobe.rs` and `tor/`: handshakes timed over TCP and across a
  private Tor network (Chutney); `dial-v2` runs the version 2 flows.
- `vectors/`: `fetch.sh` downloads Wycheproof and CCTV vectors at pinned
  commits and checks their SHA-256; `tests/vectors.rs` runs them.
- `xcheck/`: a project of its own that writes the `clatter` vectors of
  `results/vectors/` (it cannot share a dependency graph with `ml-kem` 0.3).
- `formal/`: a ProVerif model of the version 2 handshake and a script for
  its variants. Written, not run.
- `results/`: the outputs the research document quotes.

## Running

    sh vectors/fetch.sh
    cargo test --release
    cargo run --release --bin matrix > results/matrix-v2.txt
    cargo run --release --bin bench > results/bench-windows.md
    cargo run --release --bin bench_v2 > results/bench-v2-windows.md
    (cd xcheck && cargo run --release > ../results/vectors/clatter-hybrid.txt)

The Tor measurement runs in the image of the product's private network
test (Tor, Chutney and cargo), with nothing reaching the public network:

    docker run --rm -e CHUTNEY_PATH=/opt/chutney \
        -e PATH=/opt/chutney-venv/bin:/usr/local/cargo/bin:/usr/bin:/bin \
        -v <this directory>:/lab:ro -v <output directory>:/out \
        monolith-verify:phase7 bash /lab/tor/chutney-run.sh

It writes `tor-chutney.csv`, `loopback.csv` and their `-v2` versions. The
first copies in `results/` were recorded before the probe quoted its
first column; they were converted afterwards and their numbers are
unchanged. The second run (2026-12-05) is in `*-run2.csv` and `*-v2.csv`.

## What the lab does not do

- No side-channel, constant-time or fault analysis.
- The research-era KEM tokens (`E1`, `Ekem1`, `Skem`) are not checked
  against another implementation, and the hybrid IK of the research is not
  checked against `clatter`'s; the version 2 tokens are.
- The hybrid signature is the shape of RFC 10073, not the RFC: no OIDs,
  and the lab's Ed25519 prefixes the context length to the message.
- The oracle models a complete break of a family. Partial breaks (a cost
  per key that is high but feasible) are discussed in the document, not
  simulated.
