#!/bin/sh
# Writes the four variants of hybrid_xk.pv (nothing broken, X25519 broken,
# ML-KEM broken, both broken) and runs ProVerif on each, if it is there.
# Expected, if the model is right: every query true in the first three,
# and the secrecy and authentication queries false in the last.
set -eu
cd "$(dirname "$0")"
mkdir -p out
cp hybrid_xk.pv out/none.pv
sed -e 's/(\*BREAK-DH //; s/ BREAK-DH\*)//' hybrid_xk.pv >out/dh.pv
sed -e 's/(\*BREAK-KEM //; s/ BREAK-KEM\*)//' hybrid_xk.pv >out/kem.pv
sed -e 's/(\*BREAK-DH //; s/ BREAK-DH\*)//; s/(\*BREAK-KEM //; s/ BREAK-KEM\*)//' hybrid_xk.pv >out/both.pv
if command -v proverif >/dev/null 2>&1; then
    for v in none dh kem both; do
        echo "== $v"
        proverif out/$v.pv | grep -E '^RESULT'
    done
else
    echo "proverif not found: the variants are in out/"
fi
