#!/usr/bin/env bash
# run.sh <bundle-dir> [out-dir]: builds the program in library/ against the
# extracted bundle and runs it, writing its output files to <out-dir>, or to a
# temporary directory removed afterwards.
# run.sh <bundle-dir> decaps <dk-file> <ct-file>: builds it and runs its
# decaps mode.
#
# The program accepts only a library that trusts the key whose fingerprint it
# was built with: OXICRYPT_LIB_FINGERPRINT when that is set, otherwise the
# `verify key:` line of the bundle's BUILD-PROVENANCE.txt. The second shows
# that the bundle agrees with itself, not who signed it; README.md gives the
# fingerprint of the project's release key.
#
# In a checkout of the repository the `oxicrypt` crate is the checkout's own;
# anywhere else it is the version library/Cargo.toml names, from crates.io.
set -euo pipefail
usage() { printf 'usage: run.sh <bundle-dir> [out-dir]\n       run.sh <bundle-dir> decaps <dk-file> <ct-file>\n' >&2; exit 2; }
case $# in
    1 | 2) ;;
    4) [ "$2" = decaps ] || usage ;;
    *) usage ;;
esac
abs() {
    local d
    d="$(cd "$(dirname "$1")" && pwd)" || { echo "run.sh: no directory $(dirname "$1")" >&2; exit 2; }
    printf '%s/%s' "$d" "$(basename "$1")"
}
dir="$(cd "$1" && pwd)"
out=""
link=""
trap 'rm -rf ${link:+"$link"} ${out:+"$out"}' EXIT
if [ $# -eq 4 ]; then
    dk="$(abs "$3")"
    ct="$(abs "$4")"
    args=(decaps "$dk" "$ct")
elif [ $# -eq 2 ]; then
    args=("$(cd "$2" && pwd)")
else
    out="$(mktemp -d)"
    args=("$out")
fi

if [ -z "${OXICRYPT_LIB_FINGERPRINT:-}" ]; then
    provenance="$dir/BUILD-PROVENANCE.txt"
    [ -f "$provenance" ] || { echo "run.sh: $dir has no BUILD-PROVENANCE.txt; set OXICRYPT_LIB_FINGERPRINT" >&2; exit 2; }
    OXICRYPT_LIB_FINGERPRINT="$(tr -d '\r' < "$provenance" | sed -nE 's/^  verify key: (sha256:[0-9a-f]{64})$/\1/p' | sort -u)"
    [ "$(printf '%s\n' "$OXICRYPT_LIB_FINGERPRINT" | grep -c '^sha256:')" -eq 1 ] \
        || { echo "run.sh: $provenance does not name one verify key; set OXICRYPT_LIB_FINGERPRINT" >&2; exit 2; }
fi
export OXICRYPT_LIB_FINGERPRINT OXICRYPT_LIB_DIR="$dir"
unset OXICRYPT_LIB_UNPINNED OXICRYPT_LIB_OPTIONAL

# The physical path, so that a checkout reached through a link is found.
cd -P "$(dirname "$0")"
config=()
if [ -f ../../oxicrypt/Cargo.toml ]; then
    crate="$(cd -P ../../oxicrypt && pwd -P)"
    ! command -v cygpath >/dev/null 2>&1 || crate="$(cygpath -m "$crate")"
    config=(--config "patch.crates-io.oxicrypt.path=\"$crate\"")
fi
cd library

if command -v cygpath >/dev/null 2>&1; then
    # Windows finds the DLL through PATH.
    PATH="$dir:$PATH"
    dir="$(cygpath -w "$dir")"
    OXICRYPT_LIB_DIR="$dir"
    for i in "${!args[@]}"; do [ "${args[$i]}" = decaps ] || args[i]="$(cygpath -w "${args[$i]}")"; done
elif [ "$(uname -s)" = Darwin ]; then
    # Apple's linker could take the static archive for -loxicrypt_ffi, so the
    # crate refuses a directory that holds one, as the bundle does.
    link="$(mktemp -d)"
    cp -R "$dir"/liboxicrypt_ffi*.dylib "$link/"
    OXICRYPT_LIB_DIR="$link"
fi

cargo ${config[@]+"${config[@]}"} build --release
# Cargo only warns when the checkout's version is not the one Cargo.toml
# names, and takes the crate from crates.io. The lock file then says so.
if [ "${#config[@]}" -gt 0 ] && grep -q '^source = ' Cargo.lock; then
    echo "run.sh: library/Cargo.toml does not name the version of this checkout, so its crate was not built" >&2
    exit 1
fi
cargo ${config[@]+"${config[@]}"} run --release --quiet -- "$dir" "${args[@]}"
