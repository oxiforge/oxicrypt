#!/usr/bin/env bash
# Builds, signs and runs one fuzz target against the static library. Run it
# through a target's own script, run-drbg-handles.sh, run-aes-handles.sh,
# run-hash-handles.sh, run-ecc-handles.sh, run-rsa-handles.sh or
# run-module-settings.sh, which sets these and passes its arguments on:
#
#   OXI_FUZZ_SCRIPT     the script's name, for messages
#   OXI_FUZZ_TARGET     the target's name in Cargo.toml
#   OXI_FUZZ_BUILD      the subdirectory of the Cargo target directory
#   OXI_FUZZ_FAMILY     what --coverage calls the functions it counts
#   OXI_FUZZ_FUNCTIONS  a Python regular expression for their names
#   OXI_FUZZ_OPTIONS    libFuzzer arguments for every run but --coverage, or
#                       empty; one given on the command line takes precedence
#   OXI_FUZZ_SEEDS      how many random 512-byte inputs an empty corpus starts
#                       with, 0 when unset
#
#   <script> <dir> [libFuzzer argument ...]
#   <script> --coverage <dir>
#   <script> --build <dir>
#   <script> --built [--coverage] <dir> [libFuzzer argument ...]
#
# --build makes the signed copies for both kinds of run and runs neither, and
# --built runs one of them without building it, so that builds can be kept apart
# from runs. After --build nothing reads <dir>/keys.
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
# `cargo fuzz run` cannot do this: it runs the target unsigned.
#
# --coverage builds both with -Cinstrument-coverage and no sanitizer, runs the
# signed copy once over <dir>/corpus, and writes <dir>/coverage/functions.txt:
# one `<calls> <function>` line, from `llvm-cov export`, per function of the
# family include/oxicrypt.h declares. It exits non-zero, naming them, when any
# of those functions was never entered.
#
# The builds use $CARGO_TARGET_DIR when it is set, else `target/` in the
# repository, under the $OXI_FUZZ_BUILD subdirectory. Requires a nightly
# toolchain, cargo-fuzz and, for --coverage, the llvm-tools component and
# python3.
set -euo pipefail

script="${OXI_FUZZ_SCRIPT:?run run-drbg-handles.sh, run-aes-handles.sh, run-hash-handles.sh, run-ecc-handles.sh, run-rsa-handles.sh or run-module-settings.sh}"
target="${OXI_FUZZ_TARGET:?}"
build="${OXI_FUZZ_BUILD:?}"
family="${OXI_FUZZ_FAMILY:?}"
functions="${OXI_FUZZ_FUNCTIONS:?}"
read -ra options <<< "${OXI_FUZZ_OPTIONS:-}"

coverage=0
build_it=1
run_it=1
while true; do
  case "${1:-}" in
    --coverage) coverage=1 ;;
    --build) run_it=0 ;;
    --built) build_it=0 ;;
    *) break ;;
  esac
  shift
done
dir="${1:?usage: $script [--build | --built] [--coverage] <dir> [libFuzzer argument ...]}"
shift

fuzz_dir="$(cd "$(dirname "$0")" && pwd)"
ffi_dir="$(dirname "$fuzz_dir")"
repo="$(cd "$ffi_dir/../.." && pwd)"
# Absolute, since one of the builds starts in another folder.
target_dir="$(realpath -m -- "${CARGO_TARGET_DIR:-$repo/target}")/$build"
triple="$(rustc +nightly -vV | sed -n 's/^host: //p')"

mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
case "$dir/" in
  "$repo"/*) echo "$script: <dir> must lie outside $repo" >&2; exit 2 ;;
esac

# Build the target for `coverage` or `asan`, and leave the signed copy in
# $dir/bin.
build_signed() {
  local flavour="$1" lib_flags fuzz_flags="" fuzz_args=() sign lib_target bin
  if [ "$flavour" = coverage ]; then
    lib_flags="-Cinstrument-coverage"
    fuzz_args=(--sanitizer none)
    # cargo-fuzz appends its own flags to these.
    fuzz_flags="-Cinstrument-coverage"
  else
    # The flags `cargo fuzz build` passes for the address sanitizer, with debug
    # assertions and overflow checks, as it builds the target.
    lib_flags="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares --cfg fuzzing \
-Cllvm-args=-simplifycfg-branch-fold-threshold=0 -Zsanitizer=address \
-Cllvm-args=-sanitizer-coverage-stack-depth -Ccodegen-units=1 \
-Cdebug-assertions -Coverflow-checks -Cdebuginfo=line-tables-only"
  fi

  cargo build --release --manifest-path "$repo/Cargo.toml" -p oxicrypt-integrity-sign \
    --target-dir "$target_dir/signer"
  sign="$target_dir/signer/release/oxicrypt-integrity-sign"

  if [ ! -f "$dir/keys/integrity-signing.key" ]; then
    "$sign" --keygen "$dir/keys"
  fi

  lib_target="$target_dir/lib-$flavour"
  # So that a build that puts them elsewhere fails here, and none of an earlier
  # build is taken for its own.
  rm -f -- "$lib_target/$triple/release/liboxicrypt_ffi.a" \
    "$target_dir/fuzz-$flavour/$triple/release/$target"
  OXICRYPT_INTEGRITY_VERIFY_KEY="$dir/keys/integrity-verify.pub" RUSTFLAGS="$lib_flags" \
    cargo +nightly build --release --manifest-path "$repo/Cargo.toml" -p oxicrypt-ffi \
    --features fault-injection --target "$triple" --target-dir "$lib_target"

  (cd "$ffi_dir" && OXICRYPT_FFI_STATICLIB_DIR="$lib_target/$triple/release" RUSTFLAGS="$fuzz_flags" \
    cargo +nightly fuzz build "${fuzz_args[@]}" "$target" --target-dir "$target_dir/fuzz-$flavour")

  bin="$dir/bin/$target-$flavour"
  cp "$target_dir/fuzz-$flavour/$triple/release/$target" "$bin.tmp"
  "$sign" --sign --key "$dir/keys/integrity-signing.key" "$bin.tmp"
  mv "$bin.tmp" "$bin"
}

mkdir -p "$dir/bin" "$dir/corpus" "$dir/artifacts"
if [ "$run_it" -eq 0 ]; then
  build_signed asan
  build_signed coverage
  exit 0
fi
if [ "$coverage" -eq 1 ]; then flavour=coverage; else flavour=asan; fi
if [ "$build_it" -eq 1 ]; then build_signed "$flavour"; fi
bin="$dir/bin/$target-$flavour"

if [ "$coverage" -eq 0 ]; then
  if [ -z "$(ls -A "$dir/corpus")" ]; then
    for ((i = 0; i < ${OXI_FUZZ_SEEDS:-0}; i++)); do
      head -c 512 /dev/urandom > "$dir/corpus/seed-$i"
    done
  fi
  exec "$bin" -artifact_prefix="$dir/artifacts/" "${options[@]}" "$dir/corpus" "$@"
fi

tools="$(rustc +nightly --print sysroot)/lib/rustlib/$triple/bin"
mkdir -p "$dir/coverage"
rm -f "$dir/coverage/"*.profraw
LLVM_PROFILE_FILE="$dir/coverage/$target-%p.profraw" "$bin" -runs=0 \
  -artifact_prefix="$dir/artifacts/" "$dir/corpus"
"$tools/llvm-profdata" merge -sparse "$dir/coverage/"*.profraw -o "$dir/coverage/$target.profdata"
"$tools/llvm-cov" export -format=text -summary-only=false \
  -instr-profile="$dir/coverage/$target.profdata" "$bin" > "$dir/coverage/export.json"
python3 - "$dir/coverage/export.json" "$ffi_dir/include/oxicrypt.h" \
  "$dir/coverage/functions.txt" "$family" "$functions" <<'EOF'
import json, re, sys
export, header, out, family, functions = sys.argv[1:6]
declared = re.compile(rf"^(?:int|void|uintptr_t) ({functions})\(", re.MULTILINE)
expected = sorted(set(declared.findall(open(header).read())))
if not expected:
    sys.exit(f"{header} declares no {family} function")
calls = dict.fromkeys(expected, 0)
for f in json.load(open(export))["data"][0]["functions"]:
    if f["name"] in calls:
        calls[f["name"]] += f["count"]
with open(out, "w") as w:
    for name in expected:
        print(calls[name], name, file=w)
        print(calls[name], name)
missing = [name for name in expected if calls[name] == 0]
print(f"{len(expected) - len(missing)} of {len(expected)} {family} functions declared in {header} entered")
if missing:
    print("never entered:", *missing, sep="\n  ", file=sys.stderr)
    sys.exit(1)
EOF
