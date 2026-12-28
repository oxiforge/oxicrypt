#!/usr/bin/env bash
# Run one fuzz target as a gate:
#
#   scripts/run-fuzz.sh [--seconds <n>] <target>
#
# It builds the target, prints `built: <target>`, and lets it run for the time
# `targets` states, with one worker and a limit on its memory. No build follows
# that line, so another may start there. A target of oxicrypt-ffi is then run
# once more on the corpus it made, built for coverage, and must have entered
# every function its script names.
#
# It fails when the target crashes, writes an artifact, ends before its time or
# runs no input but those it began with. `--seconds` gives another time, for a look at a target. Such a
# run is not the gate, so it never exits 0: it ends with 3 when all of it passed.
#
# The builds go to the target directory of Cargo. Everything else goes to a new
# directory below $TMPDIR, which must lie outside the source tree, or below
# /var/tmp without one. For a target of oxicrypt-ffi it holds a private signing key, which
# is deleted as soon as the target is signed. The directory is deleted at the end,
# except that the artifacts of a failure are kept, and their place is printed.
#
# Needs a nightly toolchain with llvm-tools, cargo-fuzz and python3.

set -euo pipefail

# The target, its package, its time in seconds and its memory in MB. The
# `tools/doc-guard` test `gate_scope_lists_match_cargo` compares this with the
# manifests of the fuzz crates.
targets='
aes_handles      oxicrypt-ffi      3600  2048
drbg_handles     oxicrypt-ffi      3600  2048
ecc_handles      oxicrypt-ffi      3600  1024
hash_handles     oxicrypt-ffi      3600  2048
module_settings  oxicrypt-ffi      3600  2048
rsa_handles      oxicrypt-ffi      3600  1024
estimators       oxicrypt-maxwell  45    4096
'

usage() { echo "usage: run-fuzz.sh [--seconds <n>] <target>" >&2; exit 2; }

short=""
if [ "${1:-}" = "--seconds" ]; then
    short="${2:-}"
    [[ "$short" =~ ^[1-9][0-9]*$ ]] || usage
    shift 2
fi
[ $# -eq 1 ] || usage
target="$1"
read -r package seconds memory < <(awk -v t="$target" '$1 == t { print $2, $3, $4 }' <<<"$targets") \
    || { echo "run-fuzz.sh: no such target: $target" >&2; exit 2; }
seconds="${short:-$seconds}"

cd "$(dirname "$0")/.."
crate="$PWD/crates/$package"
runner="$crate/fuzz/run-${target//_/-}.sh"
# cargo-fuzz adds its own flags to these.
unset RUSTFLAGS
# cargo-fuzz has no `--locked`, and would write the file anew.
cargo metadata --locked --format-version 1 --manifest-path "$crate/fuzz/Cargo.toml" >/dev/null \
    || { echo "FAILED: crates/$package/fuzz/Cargo.lock is out of date; commit the one a build writes" >&2; exit 1; }

parent="$(realpath -- "${TMPDIR:-/var/tmp}")"
case "$parent/" in
    "$(pwd -P)"/*) echo "FAILED: \$TMPDIR lies inside the source tree: $parent" >&2; exit 1 ;;
esac
dir="$(mktemp -d "$parent/oxicrypt-fuzz.XXXXXXXX")"
child=""
# The artifacts are all that is left after a failure, and nothing after a pass.
finish() {
    local status=$?
    trap - EXIT
    if [ -n "$child" ]; then
        kill "$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
    fi
    if [ -n "$(ls -A "$dir/artifacts" 2>/dev/null)" ]; then
        find "$dir" -mindepth 1 -maxdepth 1 ! -name artifacts -exec rm -rf -- {} +
        echo "the inputs that failed are in $dir/artifacts" >&2
    else
        rm -rf -- "$dir"
    fi
    exit "$status"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$dir/corpus" "$dir/artifacts"
if [ -x "$runner" ]; then
    "$runner" --build "$dir"
    rm -rf -- "$dir/keys"
    run=("$runner" --built "$dir")
else
    # Absolute, since the build starts in another folder.
    build="$(realpath -m -- "${CARGO_TARGET_DIR:-target}")/fuzz-$package"
    triple="$(rustc +nightly -vV | sed -n 's/^host: //p')"
    # So that the binary of an earlier build is never taken for this one's.
    rm -f -- "$build/$triple/release/$target"
    (cd "$crate" && cargo +nightly fuzz build "$target" --target-dir "$build")
    cp "$build/$triple/release/$target" "$dir/target"
    # libFuzzer writes to the first corpus and only reads the second.
    run=("$dir/target" "-artifact_prefix=$dir/artifacts/" "$dir/corpus")
    if [ -d "$crate/fuzz/seeds/$target" ]; then run+=("$crate/fuzz/seeds/$target"); fi
fi
echo "built: $target"

# In the background, so that a signal to this script ends the target as well. An
# input that is only slow is no artifact: a seed of the estimators can take over
# 10 seconds, and libFuzzer writes one for that unless told otherwise.
"${run[@]}" "-max_total_time=$seconds" "-rss_limit_mb=$memory" -print_final_stats=1 \
    "-report_slow_units=$seconds" >"$dir/log" 2>&1 &
child=$!
status=0
wait "$child" || status=$?
child=""
# libFuzzer prints a line for each input it keeps.
tail -n 40 "$dir/log"

fail() { echo "FAILED: $target $*" >&2; exit 1; }
[ "$status" -eq 0 ] || fail "ended with $status"
[ -z "$(ls -A "$dir/artifacts")" ] || fail "left an artifact"
read -r runs took < <(sed -nE 's/^Done ([0-9]+) runs in ([0-9]+) second\(s\)$/\1 \2/p' "$dir/log") \
    || fail "did not say how many inputs it ran"
# libFuzzer first runs the seeds and an empty input, and says so by `INITED`.
first="$(sed -nE 's/^#([0-9]+)[[:space:]]+INITED .*/\1/p' "$dir/log")"
[[ "$first" =~ ^[0-9]+$ && "$runs" -gt "$first" ]] || fail "ran $runs inputs, none beyond its seeds"
[ "$took" -ge "$seconds" ] || fail "ended after $took of $seconds seconds"
echo "$target ran $runs inputs in $took seconds"

if [ -x "$runner" ]; then "$runner" --built --coverage "$dir"; fi

if [ -n "$short" ]; then
    echo "SHORT RUN, not the gate: $target passed for $seconds seconds"
    exit 3
fi
