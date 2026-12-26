#!/usr/bin/env bash
# Decide which optional gates a change needs, in one place.
#
# Prints `key=value` lines suitable for appending to $GITHUB_OUTPUT, and the
# same lines are readable by a human or by the pre-push hook:
#
#   rust=true|false      any Rust-relevant path other than a source file of
#                        `tools/doc-guard` changed
#   maxwell=true|false   anything oxicrypt-maxwell is BUILT FROM changed
#   bindings=true|false  anything the `oxicrypt` crate's linked tests depend
#                        on changed: the crate, any crate under crates/ (the
#                        C library and the module crates it links), the test
#                        vectors under vendor/, the signer, the signing and
#                        fixture scripts, the API manifest the library embeds,
#                        the gate that runs the fixture, or the build
#                        configuration
#   code=true|false      anything other than a listed document, the top-level
#                        README.md or a source file of `tools/doc-guard`
#                        changed. `false` means every changed path is one of
#                        those files, for which no build, doctest or Miri job
#                        is needed, or that no path changed
#   lint=true|false      `code`, or a source file of `tools/doc-guard` changed:
#                        the clippy job compiles those files too
#   readme=true|false    the top-level README.md changed. The release-scripts
#                        job runs the commands it states, so that job runs
#                        when `code` or `readme` is true
#   miri=<parts>         the parts of `scripts/run-miri.sh` to run, separated
#                        by spaces: those whose crates, or a crate they are
#                        built from, changed. Empty when none did
#   kani=<crates>        the crates to give `scripts/check-kani-proofs.sh`,
#                        chosen in the same way. Empty when none did, and that
#                        script takes an empty list for every crate, so a
#                        caller does not run it then
#
# Why a script rather than a `paths:` filter in the workflow, or a second copy
# of the regexes in YAML:
#
#   * A required check in a workflow skipped by GitHub's `paths:` filter never
#     reports at all — it sits at Pending and blocks the pull request forever.
#     `.github/workflows/ci.yml` instead reads the values this prints in two
#     ways. A job that reads no listed document may carry a job-level `if`: on
#     `code` when it reads neither README.md nor a source file of
#     `tools/doc-guard`, on `lint` when it also reads those source files, and
#     on `code` or `readme` when it also reads README.md. GitHub reports a job
#     skipped that way as successful. A job scoped by `rust`, `maxwell` or
#     `bindings` always runs and passes early inside a step, as does each part
#     of the `miri` job.
#
#   * `scripts/git-hooks/pre-push` reads its `bindings` decision from this
#     script rather than keeping its own copy. Two copies of a fail-closed rule
#     drift, and the drift is silent in the dangerous direction: a widened
#     local skip that CI does not share reads as a passing push.
#     `scripts/run-gates.py` asks it too. One file, three callers.
#
# Usage:
#   scripts/gate-scope.sh <base-ref> [head-ref]
#   scripts/gate-scope.sh                # no refs: everything is in scope
#   scripts/gate-scope.sh --paths        # classify the paths on stdin, one per
#                                        # line (the pre-push hook passes the
#                                        # working tree's uncommitted changes)
#
# FAIL-CLOSED IN EVERY DIRECTION. An absent base, an unresolvable ref, a diff
# that cannot be computed, or a changed crate this file has never heard of all
# resolve to `true`. The cost of a wrong `true` is wall-clock; the cost of a
# wrong `false` is an ungated change. Those are not comparable, and the code
# below never treats them as if they were.

set -uo pipefail

base="${1:-}"
head="${2:-HEAD}"

# What each part of `scripts/run-miri.sh`, and each crate of
# `scripts/check-kani-proofs.sh`, is built from: the name, then the crates
# without their `oxicrypt-` prefix, development dependencies included. The
# `ffi` lines hold the crates that the functions their tests and proofs reach
# are built from, not every crate the C library links: a fault that only
# compiling one of the others under Miri or Kani shows is left to the daily
# run and to the run of every proof before a release. The `tools/doc-guard`
# test `gate_scope_lists_match_cargo` compares both lists with Cargo's own.
miri_scope='
base     aes-accel imageread keccak-accel module platform sha sha-accel test-vectors zeroize
sha      imageread keccak-accel module sha sha-accel test-vectors zeroize
hmac     hmac imageread keccak-accel module sha sha-accel test-vectors zeroize
xof      imageread keccak-accel module sha sha-accel test-vectors xof zeroize
aes      aes aes-accel imageread module platform zeroize
records  aes aes-accel imageread module platform zeroize
cmac     aes aes-accel cmac imageread module platform zeroize
ffi      aes aes-accel cmac drbg entropy ffi hmac imageread integrity keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
'
kani_scope='
oxicrypt-aes     aes aes-accel imageread module platform zeroize
oxicrypt-cmac    aes aes-accel cmac imageread module platform zeroize
oxicrypt-ffi     aes aes-accel cmac drbg entropy ffi hmac imageread integrity keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
oxicrypt-module  imageread keccak-accel module sha sha-accel test-vectors zeroize
oxicrypt-sha     imageread keccak-accel module sha sha-accel test-vectors zeroize
'

# The names of the lines of the list $1, separated by spaces: every one when
# $2 is `all`, else those that name a crate of the space-separated list $2.
select_lines() {
    awk -v changed="$2" '
        BEGIN { n = split(changed, c, " "); for (i = 1; i <= n; i++) is[c[i]] = 1 }
        NF {
            hit = (changed == "all")
            for (i = 2; i <= NF; i++) if ($i in is) hit = 1
            if (hit) { printf "%s%s", sep, $1; sep = " " }
        }
    ' <<<"$1"
}

# Whether a source file of `tools/doc-guard` changed.
doc_guard=false

# $7 is the changed crates for the two lists. Without it, a full run selects
# every line and a run with nothing in scope selects none.
emit() {
    local crates="${7-}"
    if [ $# -lt 7 ] && [ "$4" = true ]; then crates=all; fi
    # A selection that failed is no decision, so nothing is printed.
    local miri kani
    miri="$(select_lines "$miri_scope" "$crates")" || exit 1
    kani="$(select_lines "$kani_scope" "$crates")" || exit 1
    echo "miri=$miri"
    echo "kani=$kani"
    echo "rust=$1"
    echo "maxwell=$2"
    echo "bindings=$3"
    echo "code=$4"
    echo "readme=$5"
    if [ "$4" = true ] || [ "$doc_guard" = true ]; then echo "lint=true"; else echo "lint=false"; fi
    [ -n "${6:-}" ] && echo "reason=$6"
    exit 0
}

if [ "$base" = "--paths" ]; then
    changed="$(cat)"
    if [ -z "$changed" ]; then
        emit false false false false false "no paths given"
    fi
elif [ -z "$base" ]; then
    # No base to compare against — a manual dispatch, a fresh clone, an
    # orphan branch. Everything is in scope; say why, so a full run is never
    # mistaken for a considered decision.
    emit true true true true true "no base ref supplied; nothing to narrow against"
else
    if ! git rev-parse --verify --quiet "$base" >/dev/null; then
        emit true true true true true "base ref '$base' does not resolve in this clone"
    fi

    merge_base="$(git merge-base "$base" "$head" 2>/dev/null || true)"
    if [ -z "$merge_base" ]; then
        # Deliberately NOT falling back to `git diff <base>`, which compares
        # against the WORKING TREE and answers a different question —
        # truthfully, which is what makes it dangerous.
        emit true true true true true "no merge base between '$base' and '$head'"
    fi

    # `--no-renames` lists both names of a moved file, so code moved to a
    # document's path still counts as code. `core.quotepath=off` prints a name
    # with letters outside ASCII as it is, so the patterns below match it.
    if ! changed="$(git -c core.quotepath=off diff --no-renames --name-only "$merge_base" "$head" 2>/dev/null)"; then
        emit true true true true true "could not compute the diff"
    fi

    # An empty diff is a real answer, not a failure: nothing changed, so no
    # optional gate can observe anything.
    if [ -z "$changed" ]; then
        emit false false false false false "no files changed between the merge base and the head"
    fi
fi

# Rust-relevance. A path-prefix proxy, deliberately coarse: a `.toml` under
# crates/ can change a build output (cbindgen.toml regenerates a shipped
# header), so narrowing this to `*.rs` would open a real hole to save minutes.
# The CI workflow is in scope too, so a change to a Rust job's own steps runs
# that job, and so is vendor/, whose test vectors the crates' tests read.
rust_re='^(crates|benches|acvp-harness|esv-harness|oxi|oxicrypt|tools|playground|vendor|xtask)/|^Cargo\.(toml|lock)$|^rust-toolchain\.toml$|^rustfmt\.toml$|^\.cargo/|^\.config/nextest\.toml$|^\.github/workflows/ci\.yml$'

# The paths that set maxwell=true: the crates oxicrypt-maxwell, -hmac,
# -integrity, -ml-dsa, -module, -sha, -test-vectors, -xof and -zeroize, which
# `cargo tree -p oxicrypt-maxwell` lists as its dependency closure together
# with oxicrypt-imageread. A change to oxicrypt-imageread, which is not in
# known_crates_re, sets every output true. Manifests, the lockfile,
# the toolchain pin and .cargo config are in it too — a codegen or toolchain
# change moves floating-point results, which is exactly what a <=1e-6 parity
# bound is sensitive to.
maxwell_closure_re='^crates/oxicrypt-(hmac|integrity|maxwell|ml-dsa|module|sha|test-vectors|xof|zeroize)/|^Cargo\.(toml|lock)$|^rust-toolchain\.toml$|^rustfmt\.toml$|^\.cargo/|^\.config/nextest\.toml$'

# What the `oxicrypt` crate's linked tests are built from: the crate; the C
# library, which links every module crate under crates/, its header and its
# embedded manifest; the test vectors under vendor/, which the linked tests
# read; the signer and the scripts that sign and build the
# fixture, and the library's delivered name, its staging and its staged load
# probe; the gate itself (this file, the pre-push hook and the CI workflow
# that run the fixture); and the build configuration, for the same reason as
# above.
bindings_re='^oxicrypt/|^crates/|^vendor/|^tools/oxicrypt-integrity-sign/|^scripts/(bindings-fixture|release-sign|release-signing-key|gate-scope|library-file-name)\.sh$|^scripts/git-hooks/pre-push$|^\.github/workflows/(ci|release-artifacts)\.yml$|^\.github/probes/staged-link\.c$|^docs/llm-api-manifest/llm-api\.yaml$|^Cargo\.(toml|lock)$|^rust-toolchain\.toml$|^\.cargo/'

# The crates this file has classified. A changed `crates/<name>/` path
# outside it is a crate this file has never seen, so it is treated as INSIDE
# the closure. Adding a crate therefore costs a full run until
# someone extends this list — it can never silently widen a skip.
known_crates_re='^crates/oxicrypt-(aes|aes-accel|cmac|dh|drbg|ecdh|ecdsa|eddsa|entropy|ffi|hmac|integrity|kdf|keccak-accel|lms|maxwell|ml-dsa|ml-kem|module|rsa|sha|sha-accel|slh-dsa|test-vectors|timer|tls-kdf|xmss|xof|zeroize)/'

# The documents that only the doc-guard tests and the acvp-evidence check
# read, and the `doc-guard` and `acvp-evidence` jobs always run. This is a list of what may be skipped for, so a path
# it does not name counts as code. `examples/` is left out because the release
# scripts run the commands its how-tos state. The top-level `README.md` is left
# out for the same reason and is matched by `readme_re` instead: of the jobs
# keyed on `code`, only the release-scripts job reads it, so a change to it
# sets `readme` rather than `code`.
#
# The three workflows named here only measure: no job of `ci.yml` but
# `doc-guard` reads them. `ci.yml` and `release-artifacts.yml` are left out,
# and so count as code: one holds the gates, the other builds what is released.
document_re='^(AGENTS|CHANGELOG|CLAUDE|CONTRIBUTING|ISA|ROADMAP|SECURITY)\.md$|^prd/[^/]+\.md$|^docs/.+\.md$|^docs/validation/acvp-demo-evidence\.json$|^\.github/workflows/(ct-timing|first-instantiate-latency|integrity-image-probe)\.yml$'

# The sources of `tools/doc-guard`. No other package is built from it, and the
# `doc-guard` job, which always runs, runs all of its tests, so a change to
# them needs that job, fmt and clippy. Its manifest is left out, and so counts
# as code: it can change the features other packages are built with.
doc_guard_re='^tools/doc-guard/src/.+\.rs$'

# A change to one of these selects every Miri part and every Kani crate: the
# build configuration, the test vectors, and what selects and runs the two.
every_line_re='^Cargo\.(toml|lock)$|^rust-toolchain\.toml$|^\.cargo/|^\.config/nextest\.toml$|^vendor/|^scripts/(gate-scope|run-miri|check-kani-proofs)\.sh$|^\.github/workflows/ci\.yml$'

# The top-level README alone. A README under `docs/` is a listed document and
# sets neither key; every other README, `examples/README.md` among them, is
# code.
readme_re='^README\.md$'

rust=false
maxwell=false
bindings=false
code=false
readme=false
unknown_crate=false
crates=""

while IFS= read -r f; do
    [ -z "$f" ] && continue
    # Git quotes a name that holds a quote, a backslash or a control character,
    # and no pattern below would match it.
    if [[ "$f" == '"'* ]]; then
        emit true true true true true "a changed path has a name that git quotes"
    fi
    if grep -qE "$doc_guard_re" <<<"$f"; then
        doc_guard=true
        continue
    fi
    grep -qE "$rust_re" <<<"$f" && rust=true
    grep -qE "$maxwell_closure_re" <<<"$f" && maxwell=true
    grep -qE "$bindings_re" <<<"$f" && bindings=true
    if grep -qE "$readme_re" <<<"$f"; then
        readme=true
    else
        grep -qE "$document_re" <<<"$f" || code=true
    fi
    if grep -qE "$every_line_re" <<<"$f"; then crates=all; fi
    case "$f" in
        crates/*)
            grep -qE "$known_crates_re" <<<"$f" || unknown_crate=true
            name="${f#crates/oxicrypt-}"
            [ "$crates" = all ] || crates="$crates ${name%%/*}"
            ;;
    esac
done <<<"$changed"

if [ "$unknown_crate" = true ]; then
    emit true true true true true "a changed crates/ path is outside the known workspace inventory"
fi

emit "$rust" "$maxwell" "$bindings" "$code" "$readme" "computed from $(wc -l <<<"$changed") changed path(s)" "$crates"
