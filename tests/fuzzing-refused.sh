#!/usr/bin/env bash
# Shows that no program of the workspace can be built with --cfg fuzzing,
# the configuration of cargo fuzz, under which the handshake takes fixed
# ephemeral keys (docs/CRYPTOGRAPHY.md section 2).
#
# Two guards are checked for every crate with a src/main.rs:
#
# 1. the one of monolith-session, which every program depends on, refuses
#    the configuration;
# 2. with the feature that only the fuzz project may enable, which lifts
#    the first guard, the program's own one still refuses it.
#
# A build that fails for another reason does not count. Run from anywhere;
# CARGO_BUILD_JOBS limits the jobs as usual.
set -u
cd "$(dirname "$0")/.." || exit 1

target="${CARGO_TARGET_DIR:-target}/fuzzing-refused"
failed=0

# refuses <name of the guard's crate> <text of its error> <cargo arguments>
refuses() {
    local crate=$1 text=$2 output
    shift 2
    if output=$(RUSTFLAGS="--cfg fuzzing" cargo check --locked --target-dir "$target" "$@" 2>&1); then
        echo "FAIL: built with --cfg fuzzing: $*"
        failed=1
    elif grep -qF "$text" <<<"$output" && grep -q "could not compile \`$crate\`" <<<"$output"; then
        echo "refused by $crate: $*"
    else
        echo "FAIL: not refused by the guard of $crate: $*"
        tail -n 20 <<<"$output"
        failed=1
    fi
}

programs=0
for main in crates/*/src/main.rs; do
    package=$(basename "${main%/src/main.rs}")
    programs=$((programs + 1))
    refuses monolith-session "only the fuzz project may be built with --cfg fuzzing" \
        -p "$package"
    refuses "$package" "a program must not be built with --cfg fuzzing" \
        -p "$package" -p monolith-session --features monolith-session/fuzz-harness
done

if [ "$programs" -lt 2 ]; then
    echo "FAIL: $programs programs found, expected the command line and the desktop"
    failed=1
fi
exit "$failed"
