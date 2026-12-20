#!/usr/bin/env bash
# run.sh [out-dir]: builds this program with the module compiled in, signs a
# copy of it and runs the copy, writing its output files to <out-dir>, or to a
# temporary directory removed afterwards.
#
# The key pair is generated for the run in a temporary directory and removed
# with it, so the signature shows that the steps work and nothing about who
# signed. The program cargo built stays unsigned and refuses to start.
#
# In a checkout of the repository the module crates and the signer are the
# checkout's own; anywhere else the crates are the versions Cargo.toml names,
# from crates.io, and the signer is the oxicrypt-integrity-sign on PATH.
#
# Linux only. Apple platforms and Windows need link settings, and Apple
# platforms code signatures, that docs/integrity-signing.md gives.
set -euo pipefail
[ $# -le 1 ] || { echo "usage: run.sh [out-dir]" >&2; exit 2; }
[ "$(uname -s)" = Linux ] || { echo "run.sh: Linux only; docs/integrity-signing.md gives the steps for other platforms" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
if [ $# -eq 1 ]; then
    out="$(cd "$1" && pwd)"
else
    out="$work/out"
    mkdir "$out"
fi
cd -P "$(dirname "$0")"

config=()
if [ -f ../../../crates/oxicrypt-module/Cargo.toml ]; then
    crates="$(cd -P ../../../crates && pwd -P)"
    for crate in $(sed -nE 's/^(oxicrypt-[a-z0-9-]+) = .*/\1/p' Cargo.toml); do
        config+=(--config "patch.crates-io.$crate.path=\"$crates/$crate\"")
    done
    signer=(cargo run --release --quiet --manifest-path "$crates/../tools/oxicrypt-integrity-sign/Cargo.toml" --)
else
    command -v oxicrypt-integrity-sign >/dev/null 2>&1 \
        || { echo "run.sh: no oxicrypt-integrity-sign on PATH; cargo install oxicrypt-integrity-sign" >&2; exit 2; }
    signer=(oxicrypt-integrity-sign)
fi

"${signer[@]}" --keygen "$work/keys" >&2
export OXICRYPT_INTEGRITY_VERIFY_KEY="$work/keys/integrity-verify.pub"
unset OXICRYPT_INTEGRITY_VERIFY_KEY_HEX
# Cargo names the program it built: a build target or a target directory set
# in its configuration moves it.
cargo ${config[@]+"${config[@]}"} build --release --message-format json-render-diagnostics > "$work/build.json"
program="$(sed -nE 's/.*"executable":"([^"]*)".*/\1/p' "$work/build.json")"
[ -f "$program" ] || { echo "run.sh: read '$program' from cargo's output as the program it built, and that is not a file" >&2; exit 1; }
# Cargo only warns when the checkout's version is not the one Cargo.toml
# names, and takes the crate from crates.io. The lock file then says so.
if [ "${#config[@]}" -gt 0 ] && grep -q '^source = ' Cargo.lock; then
    echo "run.sh: Cargo.toml does not name the version of this checkout, so its crates were not all built" >&2
    exit 1
fi
cp "$program" "$work/example"
"${signer[@]}" --sign --key "$work/keys/integrity-signing.key" "$work/example" >&2
"$work/example" "$out"
