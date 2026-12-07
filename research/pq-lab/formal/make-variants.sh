#!/bin/sh
# Writes the four variants of hybrid_xk.pv (nothing broken, X25519 broken,
# ML-KEM broken, both broken) and runs ProVerif on each, if it is there.
# Expected, if the model is right: every secrecy and authentication query
# true in the first three and false in the last; the two sanity queries
# (both sides can finish) false in all four. The whole output of each run
# is kept in out/<variant>.txt. A run takes 25 minutes or more and up to
# 2 GB; RESULTS.md records what each answered and in what time.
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
        start=$(date +%s)
        proverif out/$v.pv >out/$v.txt
        grep -E '^RESULT' out/$v.txt
        echo "($(($(date +%s) - start)) s)"
    done
else
    echo "proverif not found: the variants are in out/"
fi
