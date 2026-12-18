#!/usr/bin/env bash
# Builds, signs and runs the drbg_handles fuzz target against the static
# library.
#
#   run-drbg-handles.sh <dir> [libFuzzer argument ...]
#   run-drbg-handles.sh --coverage <dir>
#
# <dir> holds the run's state and must lie outside the source tree. The first
# run in it generates a key pair in <dir>/keys; later runs reuse it. The
# script then:
#
#   1. builds liboxicrypt_ffi.a, with the fault-injection feature and the
#      public half of the key, using the sanitizer and coverage flags
#      cargo-fuzz gives the target, so AddressSanitizer covers the library's
#      code as well as the target's;
#   2. builds the target with `cargo fuzz build`, linked against that archive;
#   3. copies it to <dir>/bin and signs the copy, because `oxi_init` refuses
#      an executable whose integrity slot was never written;
#   4. runs the copy on <dir>/corpus, writing crash inputs to <dir>/artifacts,
#      with the libFuzzer arguments given (for example -max_total_time=3600).
#
# `cargo fuzz run drbg_handles` cannot do this: it runs the target unsigned.
#
# --coverage builds both with -Cinstrument-coverage and no sanitizer, runs the
# signed copy once over <dir>/corpus, and writes <dir>/coverage/functions.txt:
# one `<calls> <function>` line, from `llvm-cov export`, per `oxi_drbg_*`,
# `_new_rbg` and typed-handle DRBG function include/oxicrypt.h declares. It
# exits non-zero, naming them, when any of those functions was never entered.
#
# The builds use $CARGO_TARGET_DIR when it is set, else `target/` in the
# repository, under a fuzz-drbg/ subdirectory. Requires a nightly toolchain,
# cargo-fuzz and, for --coverage, the llvm-tools component and python3.
set -euo pipefail

coverage=0
if [ "${1:-}" = "--coverage" ]; then
  coverage=1
  shift
fi
dir="${1:?usage: run-drbg-handles.sh [--coverage] <dir> [libFuzzer argument ...]}"
shift

fuzz_dir="$(cd "$(dirname "$0")" && pwd)"
ffi_dir="$(dirname "$fuzz_dir")"
repo="$(cd "$ffi_dir/../.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-$repo/target}/fuzz-drbg"
triple="$(rustc +nightly -vV | sed -n 's/^host: //p')"

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
case "$dir/" in
  "$repo"/*) echo "run-drbg-handles.sh: <dir> must lie outside $repo" >&2; exit 2 ;;
esac

if [ "$coverage" -eq 1 ]; then
  flavour=coverage
  lib_flags="-Cinstrument-coverage"
  fuzz_args=(--sanitizer none)
  # cargo-fuzz appends its own flags to these.
  fuzz_flags="-Cinstrument-coverage"
else
  flavour=asan
  # The flags `cargo fuzz build` passes for the address sanitizer, with debug
  # assertions and overflow checks, as it builds the target.
  lib_flags="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing \
-Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address \
-Cllvm-args=-sanitizer-coverage-stack-depth -Ccodegen-units=1 \
-Cdebug-assertions -Coverflow-checks -Cdebuginfo=line-tables-only"
  fuzz_args=()
  fuzz_flags=""
fi

cargo build --release --manifest-path "$repo/Cargo.toml" -p oxicrypt-integrity-sign \
  --target-dir "$target_dir/signer"
sign="$target_dir/signer/release/oxicrypt-integrity-sign"

if [ ! -f "$dir/keys/integrity-signing.key" ]; then
  "$sign" --keygen "$dir/keys"
fi

lib_target="$target_dir/lib-$flavour"
OXICRYPT_INTEGRITY_VERIFY_KEY="$dir/keys/integrity-verify.pub" RUSTFLAGS="$lib_flags" \
  cargo +nightly build --release --manifest-path "$repo/Cargo.toml" -p oxicrypt-ffi \
  --features fault-injection --target "$triple" --target-dir "$lib_target"

(cd "$ffi_dir" && OXICRYPT_FFI_STATICLIB_DIR="$lib_target/$triple/release" RUSTFLAGS="$fuzz_flags" \
  cargo +nightly fuzz build "${fuzz_args[@]}" drbg_handles --target-dir "$target_dir/fuzz-$flavour")

mkdir -p "$dir/bin" "$dir/corpus" "$dir/artifacts"
bin="$dir/bin/drbg_handles-$flavour"
cp "$target_dir/fuzz-$flavour/$triple/release/drbg_handles" "$bin.tmp"
"$sign" --sign --key "$dir/keys/integrity-signing.key" "$bin.tmp"
mv "$bin.tmp" "$bin"

if [ "$coverage" -eq 0 ]; then
  exec "$bin" -artifact_prefix="$dir/artifacts/" "$dir/corpus" "$@"
fi

tools="$(rustc +nightly --print sysroot)/lib/rustlib/$triple/bin"
mkdir -p "$dir/coverage"
rm -f "$dir/coverage/"*.profraw
LLVM_PROFILE_FILE="$dir/coverage/drbg_handles-%p.profraw" "$bin" -runs=0 \
  -artifact_prefix="$dir/artifacts/" "$dir/corpus"
"$tools/llvm-profdata" merge -sparse "$dir/coverage/"*.profraw -o "$dir/coverage/drbg_handles.profdata"
"$tools/llvm-cov" export -format=text -summary-only=false \
  -instr-profile="$dir/coverage/drbg_handles.profdata" "$bin" > "$dir/coverage/export.json"
python3 - "$dir/coverage/export.json" "$ffi_dir/include/oxicrypt.h" \
  "$dir/coverage/functions.txt" <<'EOF'
import json, re, sys
export, header, out = sys.argv[1:4]
declared = re.compile(
    r"^(?:int|void) (oxi_(?:drbg_[a-z0-9_]+|(?:hmac|hash|ctr)_drbg_[a-z0-9]+_[a-z0-9_]+))\(",
    re.MULTILINE,
)
expected = sorted(set(declared.findall(open(header).read())))
if not expected:
    sys.exit(f"{header} declares no DRBG function")
calls = dict.fromkeys(expected, 0)
for f in json.load(open(export))["data"][0]["functions"]:
    if f["name"] in calls:
        calls[f["name"]] += f["count"]
with open(out, "w") as w:
    for name in expected:
        print(calls[name], name, file=w)
        print(calls[name], name)
missing = [name for name in expected if calls[name] == 0]
print(f"{len(expected) - len(missing)} of {len(expected)} DRBG functions declared in {header} entered")
if missing:
    print("never entered:", *missing, sep="\n  ", file=sys.stderr)
    sys.exit(1)
EOF
