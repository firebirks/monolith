#!/bin/bash
# Times the handshakes of the study across a private Tor network built with
# Chutney: torprobe dials, through client Tor A, an onion service that
# client Tor B publishes for a torprobe server. Then the same over the
# container's loopback, for comparison. Nothing reaches the public network.
#
# Needs: tor, Chutney at CHUTNEY_PATH, python3, cargo. Run in the image of
# the product's private network test, for example:
#
#     docker run --rm -v <lab>:/lab:ro -v <out>:/out <image> bash /lab/tor/chutney-run.sh
#
# ROUNDS (default 20) handshakes per construction. Results: /out/*.csv,
# with the flows of Monolith Protocol v1 (hybrid) in /out/*-hybrid.csv.

set -euo pipefail

lab=${LAB:-/lab}
out=${OUT:-/out}
rounds=${ROUNDS:-20}
export CARGO_TARGET_DIR=/tmp/pq-lab-target

cargo build --release --locked --manifest-path "$lab/Cargo.toml" --bin torprobe
probe=$CARGO_TARGET_DIR/release/torprobe

work=$(mktemp -d)
net=$work/net
chutney() { "$CHUTNEY_PATH/chutney" --data-dir "$net" "$@"; }
trap 'chutney stop >/dev/null 2>&1 || true; kill "${server:-0}" 2>/dev/null || true' EXIT

tor --version | head -1
chutney init --net-from-script-path "$lab/tor/two-clients"
chutney configure
chutney start
chutney wait_for_bootstrap

mapfile -t clients < <(find "$net" -maxdepth 2 -type d -name '[0-9][0-9][0-9]c' | sort)
a=${clients[0]}
b=${clients[1]}
socks=$(awk '/^SocksPort/ { print $2; exit }' "$a/torrc")
case "$socks" in *:*) ;; *) socks=127.0.0.1:$socks ;; esac

"$probe" serve 127.0.0.1:47777 &
server=$!
sleep 1
onion=$(python3 "$lab/tor/add_onion.py" "$b/control" "$b/control_auth_cookie" 47777)
echo "service $onion.onion, SOCKS of A at $socks"

# The descriptor takes a while to reach the HSDirs of a fresh network.
ready=no
for _ in $(seq 120); do
    if "$probe" dial "$socks" "$onion.onion" 80 1 >/dev/null 2>&1; then
        ready=yes
        break
    fi
    sleep 2
done
test "$ready" = yes || { echo "the service was never reached"; exit 1; }

# One warm-up pass, then the measured rounds; each round is a new stream.
"$probe" dial "$socks" "$onion.onion" 80 2 >/dev/null
"$probe" dial "$socks" "$onion.onion" 80 "$rounds" >"$out/tor-chutney.csv"
"$probe" dial direct 127.0.0.1 47777 "$rounds" >"$out/loopback.csv"
# The flows of Monolith Protocol v1: first contact (fetch, then the hybrid XK), a
# reconnection with the keys cached, and the first contact without a fetch.
"$probe" dial-hybrid "$socks" "$onion.onion" 80 2 >/dev/null
"$probe" dial-hybrid "$socks" "$onion.onion" 80 "$rounds" >"$out/tor-chutney-hybrid.csv"
"$probe" dial-hybrid direct 127.0.0.1 47777 "$rounds" >"$out/loopback-hybrid.csv"
echo "done: $(wc -l <"$out/tor-chutney.csv") lines"
