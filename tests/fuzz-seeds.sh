#!/usr/bin/env bash
# Runs every committed seed of every fuzz target once and checks that each
# target has seeds. It does not fuzz.
#
# A seed is valid input, so this reaches the assertions behind signatures,
# tags and check bytes, which a build of the targets alone does not. The
# targets are built without cargo-fuzz: no coverage instrumentation and no
# address sanitizer, neither of which a fixed input needs.
#
#     bash tests/fuzz-seeds.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export RUSTFLAGS="--cfg fuzzing"
case "$(uname -s)" in
    # The entry point is in libFuzzer; cargo-fuzz passes the same argument.
    MINGW* | MSYS*) RUSTFLAGS="$RUSTFLAGS -Clink-arg=/include:main" ;;
esac
# With an explicit target the flags do not reach build scripts and
# procedural macros.
host=$(rustc +nightly -vV | sed -n 's/^host: //p')
cargo +nightly build --manifest-path fuzz/Cargo.toml --bins --locked --target "$host"
out="${CARGO_TARGET_DIR:-fuzz/target}/$host/debug"

targets=$(sed -n 's/^name = "\(.*\)"$/\1/p' fuzz/Cargo.toml | grep -v '^monolith-fuzz$' | sort)
seeded=$(ls fuzz/seeds | sort)
if [ "$targets" != "$seeded" ]; then
    echo "fuzz/Cargo.toml and fuzz/seeds do not name the same targets:"
    diff <(echo "$targets") <(echo "$seeded") || true
    exit 1
fi

failed=0
for target in $targets; do
    seeds=(fuzz/seeds/"$target"/*)
    if output=$("$out/$target" -malloc_limit_mb=64 -timeout=60 "${seeds[@]}" 2>&1); then
        echo "$target: ${#seeds[@]} seeds"
    else
        echo "$target: FAILED"
        echo "$output" | tail -n 40
        failed=1
    fi
done
exit "$failed"
