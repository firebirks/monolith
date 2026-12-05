# pq-lab

Research prototypes for `docs/POST_QUANTUM_RESEARCH.md`. Nothing here is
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
  Noise. `tests/engine.rs` checks it byte for byte against `snow` on XK.
- `src/patterns.rs`: XK (today), XKhfs, pqXK, the hybrid XK shape of the
  `clatter` crate, and a hybrid IK of the lab's own token order.
- `src/card.rs`: lab cards with a classical or a hybrid signature (the
  composite shape of RFC 10073), and the card layouts whose sizes and QR
  codes are measured.
- `src/scenario.rs`: honest sessions, a passive observer that replays a
  recorded session with the oracles, active impersonation of either side,
  and card forgery; the constructions and scenarios of the study.
- `src/bin/matrix.rs`: the compromise matrix.
- `src/bin/bench.rs`: primitive costs, handshake sizes, CPU time and heap,
  card sizes and QR versions.
- `src/bin/torprobe.rs` and `tor/`: handshakes timed over TCP and across a
  private Tor network (Chutney).
- `results/`: the outputs the research document quotes.

## Running

    cargo test --release
    cargo run --release --bin matrix > results/matrix.txt
    cargo run --release --bin bench > results/bench-windows.md

The Tor measurement runs in the image of the product's private network
test (Tor, Chutney and cargo), with nothing reaching the public network:

    docker run --rm -e CHUTNEY_PATH=/opt/chutney \
        -e PATH=/opt/chutney-venv/bin:/usr/local/cargo/bin:/usr/bin:/bin \
        -v <this directory>:/lab:ro -v <output directory>:/out \
        monolith-verify:phase7 bash /lab/tor/chutney-run.sh

It writes `tor-chutney.csv` and `loopback.csv`. The copies in `results/`
were recorded before the probe quoted its first column; they were
converted afterwards and their numbers are unchanged.

## What the lab does not do

- No side-channel, constant-time or fault analysis.
- The KEM tokens are not checked against another implementation, and the
  hybrid IK token order is the lab's, not a specification's.
- The hybrid signature is the shape of RFC 10073, not the RFC: no OIDs,
  and the lab's Ed25519 prefixes the context length to the message.
- The oracle models a complete break of a family. Partial breaks (a cost
  per key that is high but feasible) are discussed in the document, not
  simulated.
