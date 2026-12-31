#!/usr/bin/env bash
# Decide which gates a change needs, in one place.
#
# Prints `key=value` lines suitable for appending to $GITHUB_OUTPUT, and the
# same lines are readable by a human or by the pre-push hook:
#
#   packages=<names>     the packages whose tests the change can affect,
#                        separated by spaces, `all`, or `none`: those built from
#                        a changed one, itself among them, and those that read a
#                        changed file
#   tests=<filter>       the same choice as a cargo-nextest filter, for the four
#                        slices of the `test` job: without oxicrypt-maxwell,
#                        which has a job of its own, and without the packages
#                        that hold no test. `none` when nothing is left
#   maxwell=true|false   whether oxicrypt-maxwell is one of `packages`, for a
#                        change of more than comments
#   jobs=,<name>,...,    the jobs of `.github/workflows/ci.yml` that `job_scope`
#                        below names and the change needs, each between commas,
#                        and `miri` when it needs a part of that
#   bindings=true|false  whether `bindings` is one of `jobs`
#   miri=<parts>         the parts of `scripts/run-miri.sh` to run, separated
#                        by spaces. Empty when the change needs none
#   kani=<crates>        the crates to give `scripts/check-kani-proofs.sh`.
#                        Empty when the change needs none, and that script takes
#                        an empty list for every crate, so a caller does not run
#                        it then
#   fuzz=<targets>       the targets to give `scripts/run-fuzz.sh`, one a run.
#                        Empty when the change needs none
#
# A Rust file whose changes are comments alone counts for `packages`, `tests`,
# `jobs` and `bindings`, and for none of `miri`, `kani`, `fuzz` and `maxwell`,
# which take up to an hour and more, and whose builds hold the text of no
# comment. That is true of the Rust examples in documentation comments too: none
# of the four builds them, and `doctests`, one of `jobs`, does.
# `scripts/comments-only.py` compares the file at both ends of the change. A
# documentation comment where there was none, or none where there was one, counts
# as code, since it can stop a build. So does a file that is new, removed, moved
# or of another mode, or that it cannot follow. Without a commit to compare with,
# without Python, or when that script fails, every change counts as code.
#
# Why a script rather than a `paths:` filter in the workflow, or a second copy
# of the lists in YAML:
#
#   * A required check in a workflow skipped by GitHub's `paths:` filter never
#     reports at all — it sits at Pending and blocks the pull request forever.
#     `.github/workflows/ci.yml` instead reads the values this prints in two
#     ways. A job that `jobs` can leave out carries a job-level `if`, and GitHub
#     reports a job skipped that way as successful. A job scoped by `tests`,
#     `maxwell` or `bindings` always runs and passes early inside a step, as does
#     each part of the `miri` job. A step that tests one package asks this
#     script with `--unaffected` whether it may pass early.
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
#   scripts/gate-scope.sh --paths [<commit>]
#                                        # classify the paths on stdin, one per
#                                        # line (the pre-push hook passes the
#                                        # working tree's uncommitted changes),
#                                        # with the `Cargo.lock` and the Rust
#                                        # files of the working tree compared
#                                        # with those of <commit>, which may be a
#                                        # tree
#   scripts/gate-scope.sh --unaffected <package>...
#       succeeds, and says why, only when $PACKAGES, the value of `packages=`,
#       shows that the change affects none of these packages. Written
#       `if scripts/gate-scope.sh --unaffected <package>; then exit 0; fi`, so
#       that a script that cannot run, an empty $PACKAGES or a package this
#       file does not list leaves the step to run
#
# FAIL-CLOSED IN EVERY DIRECTION. An absent base, an unresolvable ref, a diff
# that cannot be computed, and a changed path that no list or pattern here names
# all select everything. The cost of running too much is wall-clock; the
# cost of running too little is an ungated change. Those are not comparable, and
# the code below never treats them as if they were.
#
# Three things are left to the daily run, which runs every job, but neither the
# Kani proofs nor the fuzz targets: a feature that a manifest turns on in a
# package it is built from, for a build of the whole workspace; an edit of a
# script or a workflow that breaks a job which the change does not select; and
# undefined behaviour that a change in one crate causes in the tests of another,
# for which `miri=` names no part.

set -uo pipefail

base="${1:-}"
head="${2:-HEAD}"

# The packages of the workspace: the name, the directory, then the packages it
# is built from directly, without their `oxicrypt-` prefix. Those after `+` are
# built for its own tests, examples and benches alone, so they do not reach the
# packages built from it. `tools/doc-guard` is left out: its job always runs all
# of its tests, and no package is built from it. The `tools/doc-guard` test
# `package_scope_matches_the_manifests` compares this list with the manifests.
package_scope='
acvp-harness             acvp-harness                   aes aes-accel cmac dh drbg ecdh ecdsa eddsa hmac integrity kdf keccak-accel lms ml-dsa ml-kem module rsa sha sha-accel slh-dsa tls-kdf xmss xof zeroize
oxicrypt-bench           benches                        aes cmac dh drbg ecdh ecdsa eddsa entropy hmac kdf lms maxwell ml-dsa ml-kem module rsa sha slh-dsa tls-kdf xmss xof
oxicrypt-aes-accel       crates/oxicrypt-aes-accel      zeroize
oxicrypt-aes             crates/oxicrypt-aes            aes-accel module platform zeroize
oxicrypt-cmac            crates/oxicrypt-cmac           aes module zeroize
oxicrypt-dh              crates/oxicrypt-dh             drbg module rsa zeroize
oxicrypt-drbg            crates/oxicrypt-drbg           aes entropy hmac module platform sha zeroize + aes-accel sha-accel
oxicrypt-ecdh            crates/oxicrypt-ecdh           ecdsa + drbg module
oxicrypt-ecdsa           crates/oxicrypt-ecdsa          drbg module sha zeroize
oxicrypt-eddsa           crates/oxicrypt-eddsa          drbg module sha zeroize
oxicrypt-entropy         crates/oxicrypt-entropy        hmac integrity module sha timer xof zeroize + drbg
oxicrypt-ffi             crates/oxicrypt-ffi            aes cmac dh drbg ecdh ecdsa eddsa hmac integrity kdf lms ml-dsa ml-kem module platform rsa sha slh-dsa tls-kdf xmss xof zeroize + aes-accel keccak-accel sha-accel test-vectors
oxicrypt-hmac            crates/oxicrypt-hmac           module sha test-vectors zeroize
oxicrypt-imageread       crates/oxicrypt-imageread
oxicrypt-integrity       crates/oxicrypt-integrity      hmac imageread ml-dsa module sha zeroize
oxicrypt-kdf             crates/oxicrypt-kdf            hmac module sha test-vectors zeroize
oxicrypt-keccak-accel    crates/oxicrypt-keccak-accel   zeroize + sha
oxicrypt-lms             crates/oxicrypt-lms            module sha xof
oxicrypt-maxwell         crates/oxicrypt-maxwell        hmac integrity module sha xof
oxicrypt-ml-dsa          crates/oxicrypt-ml-dsa         module sha xof zeroize + drbg
oxicrypt-ml-kem          crates/oxicrypt-ml-kem         module sha xof zeroize + drbg
oxicrypt-module          crates/oxicrypt-module         imageread platform zeroize + sha
oxicrypt-platform        crates/oxicrypt-platform       zeroize
oxicrypt-rsa             crates/oxicrypt-rsa            drbg module sha zeroize
oxicrypt-sha-accel       crates/oxicrypt-sha-accel      zeroize
oxicrypt-sha             crates/oxicrypt-sha            keccak-accel module sha-accel test-vectors zeroize
oxicrypt-slh-dsa         crates/oxicrypt-slh-dsa        module sha xof zeroize + drbg
oxicrypt-test-vectors    crates/oxicrypt-test-vectors
oxicrypt-timer           crates/oxicrypt-timer
oxicrypt-tls-kdf         crates/oxicrypt-tls-kdf        hmac kdf module zeroize
oxicrypt-xmss            crates/oxicrypt-xmss           module sha
oxicrypt-xof             crates/oxicrypt-xof            module sha test-vectors zeroize
oxicrypt-zeroize         crates/oxicrypt-zeroize
esv-harness              esv-harness                    acvp-harness entropy hmac integrity module sha xof
oxicrypt-cli             oxi                            aes drbg hmac integrity ml-dsa ml-kem module sha xof zeroize + integrity-sign
oxicrypt                 oxicrypt                       + drbg hmac kdf ml-dsa ml-kem module sha test-vectors tls-kdf
ct-validation            tools/ct-validation            aes cmac drbg ecdh ecdsa eddsa hmac module rsa
integrity-probe-so       tools/integrity-probe-so       integrity module + integrity-sign
integrity-probe          tools/integrity-probe          integrity module + integrity-sign
oxicrypt-integrity-sign  tools/oxicrypt-integrity-sign  drbg hmac integrity ml-dsa module sha xof zeroize
quickstarts              tools/quickstarts              aes drbg ecdh eddsa hmac integrity kdf module sha xof
xtask                    xtask
'

# The files outside its own directory that each package reads: the reader, then
# each file or folder. A change there selects the tests of the reader and of no
# package built from it, unless the path stands after `=`: that one is compiled
# into what the package builds, so it counts as a change to the package.
# `tools/doc-guard` reads them all and its job always runs. The `tools/doc-guard`
# test `package_readers_are_listed` compares this list with what the sources of
# each package name.
package_readers='
acvp-harness     =docs/llm-api-manifest/llm-api.yaml vendor/nist crates/oxicrypt-lms/tests/data crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
bench            acvp-harness/src/power_up.rs crates/oxicrypt-ffi/src/power_up.rs oxi/src/power_up.rs crates/oxicrypt-lms/tests/data
aes              vendor/nist crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
aes-accel        crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
cmac             crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
drbg             vendor/nist/cavp-drbg crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
ecdh             crates/oxicrypt-sha/tests/common
ecdsa            crates/oxicrypt-sha/tests/common
cli              =docs/llm-api-manifest/llm-api.yaml examples/README.md
esv-harness      =docs/llm-api-manifest/llm-api.yaml
ffi              =docs/llm-api-manifest/llm-api.yaml vendor/nist/acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5 crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
hmac             vendor/nist crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
integrity        vendor/nist/MANIFEST.toml
kdf              vendor/nist/acvp-server/gen-val/json-files
keccak-accel     crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
lms              vendor/nist/acvp-server/gen-val/json-files/LMS-sigVer-1.0
rsa              crates/oxicrypt-sha/tests/common
sha              vendor/nist docs/validation/validated-configuration.toml
sha-accel        crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
tls-kdf          vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627
xof              vendor/nist crates/oxicrypt-sha/tests/common docs/validation/validated-configuration.toml
oxicrypt         vendor/nist crates/oxicrypt-ffi/include crates/oxicrypt-ffi/src/abi_version.rs crates/oxicrypt-kdf/tests/data crates/oxicrypt-ml-kem/tests/data crates/oxicrypt-tls-kdf/tests/data keys README.md docs/llm-api-manifest/llm-api.yaml
ct-validation    =crates/oxicrypt-aes/src/xts_alpha.rs
integrity-probe  tools/integrity-probe-so/tests/padding tools/oxicrypt-integrity-sign/src/main.rs .github/probes
quickstarts      lama.yaml
'

# The jobs of `.github/workflows/ci.yml` that run for some changes only, and
# what each reads: a package whose tests it runs; `built:<package>`, one that it
# only builds, which a change to a test file does not reach; `*`, any package,
# and `built:*`, any but for its test files; and each other file or folder that
# its steps, or a script they run, name. The `miri` job is left to `miri_scope`.
# The class `Jobs` of `scripts/test_run_gates.py` compares this list with the
# steps.
job_scope='
accelerated      acvp-harness aes aes-accel cmac drbg ffi hmac keccak-accel sha sha-accel
bindings         oxicrypt built:ffi built:integrity-sign keys scripts/bindings-fixture.sh scripts/library-file-name.sh scripts/release-sign.sh scripts/release-signing-key.sh
build            built:* scripts/check-ct-eq-codegen.sh
c-integration    aes cmac drbg ffi hmac module built:integrity-sign crates/oxicrypt-ml-kem/tests/data crates/oxicrypt-tls-kdf/tests/data vendor/nist scripts/library-file-name.sh scripts/release-load-check.sh .github/probes/extent-tamper-offset.py .github/probes/ffi-operational.c .github/probes/flip-byte.py .github/probes/oxi-startup.sh
clippy          * tools/doc-guard docs/validation/validated-configuration.toml scripts/check-unsafe-safety-comments.sh scripts/fixtures/undocumented-unsafe.rs
doctests         built:*
fault-injection  cli ecdh ecdsa eddsa ml-dsa ml-kem rsa slh-dsa
features         entropy ml-dsa ml-kem slh-dsa
i686             aes
release-guard    entropy
release-scripts  built:cli built:ffi built:integrity-sign built:oxicrypt examples keys CHANGELOG.md README.md LICENSE-APACHE LICENSE-MIT lama.yaml docs/llm-api-manifest/llm-api.yaml acvp-harness/llm-api-draft.yaml esv-harness/llm-api-draft.yaml esv-harness/Cargo.toml scripts/android-device-check.sh scripts/attach-draft.sh scripts/bump-version.sh scripts/check-example-inputs.sh scripts/check-release-tag.sh scripts/library-file-name.sh scripts/list-caller-entropy-sites.sh scripts/release-archive-check.sh scripts/release-load-check.sh scripts/release-sign.sh scripts/release-signing-key.sh scripts/test-release-scripts.sh .github/probes/extent-tamper-offset.py .github/probes/ffi-operational.c .github/probes/flip-byte.py .github/probes/oxi-startup.sh
testing-interfaces  acvp-harness aes cli cmac ecdh ecdsa ffi ml-dsa ml-kem rsa slh-dsa
'

# The packages the slices of the `test` job leave out: oxicrypt-maxwell has a
# job of its own, and the others hold no test. The `tools/doc-guard` test
# `package_scope_matches_the_manifests` fails when one of those gains a test.
outside_the_slices=' oxicrypt-maxwell oxicrypt-bench oxicrypt-test-vectors '

if [ "$base" = "--unaffected" ]; then
    shift
    selected="${PACKAGES:-}"
    if [ "$selected" = all ] || [ $# -eq 0 ]; then exit 1; fi
    for package in "$@"; do
        if [ -z "$package" ]; then
            echo "an empty name is no package" >&2
            exit 1
        fi
    done
    # `packages=` is printed as names with one space between them. A value of
    # another form is no decision.
    if [[ ! "$selected" =~ ^[a-z0-9-]+(\ [a-z0-9-]+)*$ ]]; then
        echo "\$PACKAGES is not a list of packages" >&2
        exit 1
    fi
    if [ "$selected" = none ]; then names=("$1"); else read -r -a names <<<"$selected" || exit 1; fi
    # Neither is a name that no list holds, in the question or the answer.
    for package in "$@" "${names[@]}"; do
        found=false
        while read -r name _; do
            if [ "$name" = "$package" ]; then found=true; fi
        done <<<"$package_scope"
        if [ "$found" = false ]; then
            echo "$package is not a package scripts/gate-scope.sh lists" >&2
            exit 1
        fi
    done
    if [ "$selected" != none ]; then
        for package in "$@"; do
            for name in "${names[@]}"; do
                if [ "$name" = "$package" ]; then exit 1; fi
            done
        done
    fi
    echo "nothing $* is built from or reads changed — skipping (scripts/gate-scope.sh)"
    exit 0
fi

# The crates whose tests each part of `scripts/run-miri.sh` runs, without their
# `oxicrypt-` prefix. A change in a crate that those are built from selects no
# part of theirs, but for a file that `package_readers` says their tests read.
# The `tools/doc-guard` test `gate_scope_lists_match_cargo` compares the list
# with that script.
miri_scope='
base      aes-accel keccak-accel module platform sha-accel zeroize
sha       sha
hmac      hmac
xof       xof
aes       aes
records   aes
cmac      cmac
ffi       ffi
ecc_p256  ecdsa
ecc_p384  ecdsa
ecc_ecdh  ecdh ecdsa
ecc_c     ffi
rsa       ffi rsa
'
# The files outside every package that a part of `scripts/run-miri.sh` opens: the
# part, then each file or folder. Only a part that turns Miri's isolation off can
# open one. The `tools/doc-guard` test `miri_readers_are_listed` compares this
# list with that script and with the sources of the tests.
miri_readers='
rsa      vendor/nist/acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5
'
# What each crate of `scripts/check-kani-proofs.sh` and each target of
# `scripts/run-fuzz.sh` is built from: the name, then the crates without their
# `oxicrypt-` prefix, development dependencies included. The `oxicrypt-ffi` line,
# and the fuzz targets of `oxicrypt-ffi`, hold the crates that the functions they
# reach are built from, with those that starting the module needs, not every
# crate the C library links: a fault that only compiling one of the others under
# Kani shows is left to the run of every proof before a release, and the
# self-test of an algorithm that a target does not call is left to the tests of
# its crate. Those fuzz targets also hold the signer, which their script builds
# and runs. The `tools/doc-guard` test `gate_scope_lists_match_cargo` compares
# both lists with the sources and with Cargo's own.
kani_scope='
oxicrypt-aes     aes aes-accel imageread module platform zeroize
oxicrypt-cmac    aes aes-accel cmac imageread module platform zeroize
oxicrypt-ffi     aes aes-accel cmac drbg ecdh ecdsa entropy ffi hmac imageread integrity keccak-accel ml-dsa module platform rsa sha sha-accel test-vectors timer xof zeroize
oxicrypt-module  imageread keccak-accel module platform sha sha-accel test-vectors zeroize
oxicrypt-sha     imageread keccak-accel module platform sha sha-accel test-vectors zeroize
'
fuzz_scope='
aes_handles      aes aes-accel cmac drbg entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
drbg_handles     aes aes-accel drbg entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
ecc_handles      aes aes-accel drbg ecdh ecdsa entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
hash_handles     aes aes-accel cmac drbg entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
module_settings  aes aes-accel drbg entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform sha sha-accel test-vectors timer xof zeroize
rsa_handles      aes aes-accel drbg entropy ffi hmac imageread integrity integrity-sign keccak-accel ml-dsa module platform rsa sha sha-accel test-vectors timer xof zeroize
estimators       hmac imageread integrity keccak-accel maxwell ml-dsa module platform sha sha-accel test-vectors xof zeroize
'

# The names of the lines of the list $1, separated by spaces: every one when
# $2 is `all`, else those that name a word of the space-separated list $2.
select_lines() {
    awk -v changed="$2" '
        BEGIN { n = split(changed, c, " "); for (i = 1; i <= n; i++) is[c[i]] = 1 }
        NF {
            hit = (changed == "all")
            for (i = 1; i <= NF; i++) if ($i in is) hit = 1
            if (hit) { printf "%s%s", sep, $1; sep = " " }
        }
    ' <<<"$1"
}

# The first words of the lines of the list $2 that name one of the words $3, or a
# file or folder that holds one of the paths $1, each followed by a space. With
# $4, only the paths after `=` count.
naming() {
    awk -v words="${3:-}" -v marked="${4:-}" '
        BEGIN { n = split(words, w, " "); for (i = 1; i <= n; i++) is[w[i]] = 1 }
        FNR == NR { if ($0 != "") path[++paths] = $0; next }
        NF {
            hit = 0
            for (i = 2; i <= NF; i++) {
                if ($i in is) hit = 1
                name = $i
                if (!sub(/^=/, "", name) && marked != "") continue
                for (p = 1; p <= paths; p++)
                    if (path[p] == name || index(path[p], name "/") == 1) hit = 1
            }
            if (hit) printf "%s ", $1
        }
    ' <(printf '%s\n' "$1") - <<<"$2"
}

# The packages built from one of the space-separated names $1, themselves among
# them, without their `oxicrypt-` prefix.
built_from() {
    awk -v changed="$1" '
        BEGIN { n = split(changed, c, " "); for (i = 1; i <= n; i++) is[c[i]] = 1 }
        NF { line[++lines] = $0 }
        END {
            do {
                again = 0
                for (l = 1; l <= lines; l++) {
                    n = split(line[l], word, " ")
                    own = word[1]; sub(/^oxicrypt-/, "", own)
                    for (i = 3; i <= n && word[i] != "+"; i++) if ((word[i] in is) && !(own in is)) {
                        is[own] = 1; again = 1
                    }
                }
            } while (again)
            for (l = 1; l <= lines; l++) {
                split(line[l], word, " ")
                own = word[1]; sub(/^oxicrypt-/, "", own)
                if (own in is) printf "%s ", own
            }
        }
    ' <<<"$package_scope"
}

# The names of the packages whose tests a change reaches: those of the list $1,
# which holds every package whose build it reaches, those with a test built from
# one, and those of the list $2.
tested_with() {
    awk -v built="$1" -v read="$2" '
        BEGIN {
            n = split(built, c, " "); for (i = 1; i <= n; i++) is[c[i]] = 1
            n = split(read, c, " "); for (i = 1; i <= n; i++) own_only[c[i]] = 1
        }
        NF {
            own = $1; sub(/^oxicrypt-/, "", own)
            hit = (own in is) || (own in own_only)
            for (i = 3; i <= NF; i++) if ($i in is) hit = 1
            if (hit) { printf "%s%s", sep, $1; sep = " " }
        }
    ' <<<"$package_scope"
}

# Set `package` to the name, without its `oxicrypt-` prefix, of the package that
# holds the path $1, and `inside` to the path in it, or both to nothing.
find_package() {
    local name directory rest
    package=""
    inside=""
    while read -r name directory rest; do
        if [ -n "$name" ] && [[ "$1" == "$directory"/* ]]; then
            package="${name#oxicrypt-}"
            inside="${1#"$directory"/}"
            return
        fi
    done <<<"$package_scope" || emit_everything "could not read the list of the packages"
}

# What differs between the texts $1 and $2 of `Cargo.lock`: the name of each
# package without a source, which is one of this repository, whose entry changed,
# and `/outside` for anything else. A table starts at a line that begins with
# `[`, whatever is between it and the one before, and an entry that holds a line
# of another form than such a package has is `/outside`.
lock_changes() {
    awk '
        function keep() { if (table != "") { in_file[file, table] = 1; seen[table] = 1 } table = "" }
        FNR == 1 { keep(); file++ }
        /^\[/ { keep() }
        !/^[ \t]*$/ { table = table $0 "\n" }
        END {
            keep()
            own = "^\\[\\[package\\]\\]\nname = \"[^\"\n]+\"\nversion = \"[^\"\n]+\"\n(dependencies = \\[\n( \"[^\"\n]+\",\n)*\\]\n)?$"
            for (table in seen) {
                if (((1, table) in in_file) == ((2, table) in in_file)) continue
                name = "/outside"
                if (table ~ own) {
                    split(table, part, "\"")
                    name = part[2]
                }
                print name
            }
        }
    ' <(printf '%s\n' "$1") <(printf '%s\n' "$2")
}

# Add to `changed_packages` the packages whose entries of `Cargo.lock` the
# change altered, or fail when it altered another entry, or when that cannot be
# told.
only_own_lock_entries() {
    local before after changes name owner more=""
    [ -n "$lock_base" ] || return 1
    before="$(git show "$lock_base:Cargo.lock" 2>/dev/null)" && [ -n "$before" ] || return 1
    if [ -n "$lock_head" ]; then
        after="$(git show "$lock_head:Cargo.lock" 2>/dev/null)" || return 1
    else
        after="$(cat Cargo.lock 2>/dev/null)" || return 1
    fi
    [ -n "$after" ] || return 1
    changes="$(lock_changes "$before" "$after")" || return 1
    while read -r name; do
        [ -z "$name" ] && continue
        owner="$(awk -v name="$name" '$1 == name { print $1 }' <<<"$package_scope")"
        if [ -z "$owner" ] && [ "$name" != doc-guard ]; then return 1; fi
        more="$more ${owner#oxicrypt-}"
    done <<<"$changes" || return 1
    changed_packages="$changed_packages$more"
    code_packages="$code_packages$more"
}

# Print the paths among $1 that are Rust files whose changes, between `lock_base`
# and `lock_head`, are comments alone, or fail when that cannot be told.
comments_alone() {
    local script
    script="$(dirname "${BASH_SOURCE[0]}")/comments-only.py"
    python3 -I "$script" "$lock_base" ${lock_head:+"$lock_head"} <<<"$1" 2>/dev/null
}

# The cargo-nextest filter for the packages $1.
filter_of() {
    local package filter=""
    if [ "$1" = all ]; then
        echo "not package(oxicrypt-maxwell)"
        return
    fi
    for package in $1; do
        [[ "$outside_the_slices" == *" $package "* ]] && continue
        filter="${filter:+$filter or }package(=$package)"
    done
    echo "${filter:-none}"
}

# What the change touches. `changed` holds the paths, one a line.
# `changed_packages` holds the packages, without their `oxicrypt-` prefix, with a
# changed file that is not one of their tests, and `changed_tests` those with a
# changed test file. `commented` holds the Rust files whose changes are comments
# alone. `code`, `code_packages` and `code_tests` hold the same as the first
# three without those files, and `code_inside` the paths of `code` inside a
# package. `changed_fuzz` holds the fuzz targets whose code changed, and the
# packages whose fuzz folder did. The rest say what is selected whole.
# `Cargo.lock` and the Rust files are compared between `lock_base` and
# `lock_head`, or the working tree without one.
changed=""
changed_packages=""
changed_tests=""
commented=""
code=""
code_inside=""
code_packages=""
code_tests=""
changed_fuzz=""
every_package=false
every_miri=false
every_kani=false
every_fuzz=false
every_job=false
lock_base=""
lock_head=""

# Print the decision, with the reason $1, and stop.
emit() {
    # A selection that failed is no decision, so nothing is printed.
    local embedding built readers packages words package jobs miri kani fuzz opening part maxwell
    # First for the changes that are more than comments, for `maxwell` alone.
    embedding="$(naming "$code" "$package_readers" "" marked)" || exit 1
    built="$(built_from "$code_packages $embedding")" || exit 1
    readers="$(naming "$code" "$package_readers")" || exit 1
    packages="$(tested_with "$built" "$code_tests $readers")" || exit 1
    maxwell="$every_package"
    if [[ " $packages " == *" oxicrypt-maxwell "* ]]; then maxwell=true; fi

    embedding="$(naming "$changed" "$package_readers" "" marked)" || exit 1
    built="$(built_from "$changed_packages $embedding")" || exit 1
    readers="$(naming "$changed" "$package_readers")" || exit 1
    packages="$(tested_with "$built" "$changed_tests $readers")" || exit 1
    if [ "$every_package" = true ]; then
        packages="$(awk 'NF { print $1 }' <<<"$package_scope")" || exit 1
    fi

    # What the list of the jobs can name of the change, besides its paths.
    words=""
    if [ -n "$changed_packages$changed_tests" ]; then words="*"; fi
    if [ -n "$built" ]; then words="$words built:*"; fi
    for package in $built; do words="$words built:$package"; done
    for package in $packages; do words="$words ${package#oxicrypt-}"; done
    if [ "$every_job" = true ]; then
        jobs="$(awk 'NF { printf "%s ", $1 }' <<<"$job_scope")" || exit 1
    else
        jobs="$(naming "$changed" "$job_scope" "$words")" || exit 1
    fi
    if [ "$every_package" = true ]; then packages=all; fi

    # A file outside every package reaches no proof, no fuzz target and no Miri
    # part but those of `miri_readers`: under Miri's isolation a test cannot open
    # a file, and no test there looks at one compiled in.
    readers="$(naming "$code_inside" "$package_readers")" || exit 1
    opening="$(naming "$code" "$miri_readers")" || exit 1
    miri="$code_packages $code_tests $readers"
    kani="$code_packages"
    fuzz="$code_packages $changed_fuzz"
    if [ "$every_miri" = true ]; then miri=all; fi
    if [ "$every_kani" = true ]; then kani=all; fi
    if [ "$every_fuzz" = true ]; then fuzz=all; fi
    miri="$(select_lines "$miri_scope" "$miri")" || exit 1
    kani="$(select_lines "$kani_scope" "$kani")" || exit 1
    fuzz="$(select_lines "$fuzz_scope" "$fuzz")" || exit 1
    for part in $opening; do
        if [[ " $miri " != *" $part "* ]]; then miri="${miri:+$miri }$part"; fi
    done
    if [ -n "$miri" ]; then jobs="${jobs}miri "; fi

    echo "miri=$miri"
    echo "kani=$kani"
    echo "fuzz=$fuzz"
    echo "packages=${packages:-none}"
    echo "tests=$(filter_of "$packages")"
    echo "maxwell=$maxwell"
    if [[ " $jobs" == *" bindings "* ]]; then echo "bindings=true"; else echo "bindings=false"; fi
    echo "jobs=,${jobs// /,}"
    echo "reason=$1"
    exit 0
}

# Print a decision that runs everything, with the reason $1, and stop.
emit_everything() {
    every_package=true
    every_miri=true
    every_kani=true
    every_fuzz=true
    every_job=true
    emit "$1"
}

if [ "$base" = "--paths" ]; then
    # A read that fails is no empty change. With stdin closed, `cat` would read
    # the pipe of its own output. That case is seen when bash is given this file:
    # started by its own name, the script may find /dev/null there, which is an
    # empty change.
    if [ ! -e /dev/fd/0 ] || ! changed="$(cat)"; then
        emit_everything "could not read the paths"
    fi
    if [ -z "$changed" ]; then
        emit "no paths given"
    fi
    lock_base="${2:-}"
elif [ -z "$base" ]; then
    # No base to compare against — a manual dispatch, a fresh clone, an
    # orphan branch. Everything is in scope; say why, so a full run is never
    # mistaken for a considered decision.
    emit_everything "no base ref supplied; nothing to narrow against"
else
    if ! git rev-parse --verify --quiet "$base" >/dev/null; then
        emit_everything "base ref '$base' does not resolve in this clone"
    fi

    merge_base="$(git merge-base "$base" "$head" 2>/dev/null || true)"
    if [ -z "$merge_base" ]; then
        # Deliberately NOT falling back to `git diff <base>`, which compares
        # against the WORKING TREE and answers a different question —
        # truthfully, which is what makes it dangerous.
        emit_everything "no merge base between '$base' and '$head'"
    fi

    # `--no-renames` lists both names of a moved file, so code moved to a
    # document's path still counts as code. `core.quotepath=off` prints a name
    # with letters outside ASCII as it is, so the patterns below match it.
    if ! changed="$(git -c core.quotepath=off diff --no-renames --name-only "$merge_base" "$head" 2>/dev/null)"; then
        emit_everything "could not compute the diff"
    fi

    # An empty diff is a real answer, not a failure: nothing changed, so no
    # optional gate can observe anything.
    if [ -z "$changed" ]; then
        emit "no files changed between the merge base and the head"
    fi
    lock_base="$merge_base"
    lock_head="$head"
fi

# The paths inside a package that select everything: a toolchain or a Cargo
# configuration of its own. Every other path inside a package counts as the
# package, whatever its kind: a `.toml` can change a build output (cbindgen.toml
# regenerates a shipped header), and a `.md` can be embedded.
build_re='(^|/)(Cargo\.lock|rust-toolchain(\.toml)?|\.cargo/.+)$'

# The files of a package that only its tests, benches and examples are built
# from, so that no other package is, but for one that reads them. The
# `tools/doc-guard` test `test_files_are_built_for_tests_alone` holds each file
# this matches under `src/` to that.
test_file_re='^(tests|benches|examples)/|^src/(.+/)?([a-z0-9_]+_)?tests\.rs$'

# A fuzz crate is a workspace of its own below a package, so no gate but
# `scripts/run-fuzz.sh` builds it. A target's own source and script are the
# target's alone, and any other file there is every target's.
fuzz_re='^crates/oxicrypt-([a-z0-9-]+)/fuzz/(.+)$'
fuzz_file_re='^(fuzz_targets/([a-z0-9_]+)\.rs|run-([a-z0-9-]+)\.sh)$'

# The paths that no gate reads but `fmt`, `doc-guard`, `lama`, `acvp-evidence`
# and `cast-vectors`, whose jobs always run, unless a list above names them. This
# is a list of what may be skipped for, so a path that neither it nor a list names
# selects everything. `playground/` is a workspace of its own that no gate builds,
# `tools/acvp-gen/` generates vectors, and a vector under `vendor/` that no
# package names is read by none. A script or a workflow is tested by `doc-guard`
# and by the jobs that run it.
quiet_re='^(AGENTS|CHANGELOG|CLAUDE|CONTRIBUTING|ISA|ROADMAP|SECURITY)\.md$|^prd/[^/]+\.md$|^docs/.+\.md$|^docs/validation/acvp-demo-evidence\.json$|^docs/llm-api-manifest/coverage-baseline\.txt$|^rustfmt\.toml$|^playground/|^tools/(acvp-gen|doc-guard)/|^vendor/|^scripts/|^\.github/(workflows/[^/]+\.yml|probes/.+|PULL_REQUEST_TEMPLATE\.md)$'

paths="$(wc -l <<<"$changed")"
reason="computed from $paths changed path(s)"
if [ -n "$lock_base" ] && [[ "$changed"$'\n' == *.rs$'\n'* ]]; then
    if ! commented="$(comments_alone "$changed")"; then
        # What it printed before it failed is no answer.
        commented=""
        reason="$reason, those of comments counted as code: they could not be told apart"
    fi
fi

paths_read=0
while IFS= read -r f; do
    paths_read=$((paths_read + 1))
    [ -z "$f" ] && continue
    more_than_comments=true
    if [[ $'\n'"$commented"$'\n' == *$'\n'"$f"$'\n'* ]]; then more_than_comments=false; fi
    if [ "$more_than_comments" = true ]; then code="$code$f"$'\n'; fi
    # Git quotes a name that holds a quote, a backslash or a control character,
    # and no pattern below would match it.
    if [[ "$f" == '"'* ]]; then
        emit_everything "a changed path has a name that git quotes"
    fi
    if [[ "$f" =~ $fuzz_re ]]; then
        crate="${BASH_REMATCH[1]}"
        inside="${BASH_REMATCH[2]}"
        if [[ "$inside" == *.md || "$more_than_comments" = false ]]; then continue; fi
        if [[ "$inside" =~ $fuzz_file_re ]]; then
            target="${BASH_REMATCH[2]}${BASH_REMATCH[3]//-/_}"
            if grep -q "^$target " <<<"$fuzz_scope"; then crate="$target"; fi
        fi
        changed_fuzz="$changed_fuzz $crate"
        continue
    fi
    if [ "$f" = Cargo.lock ] && only_own_lock_entries; then continue; fi
    find_package "$f"
    if [ -n "$package" ]; then
        if [[ "$inside" =~ $build_re ]]; then
            emit_everything "a package has a build configuration of its own"
        fi
        if [ "$more_than_comments" = true ]; then code_inside="$code_inside$f"$'\n'; fi
        if [[ "$inside" =~ $test_file_re ]]; then
            changed_tests="$changed_tests $package"
            if [ "$more_than_comments" = true ]; then code_tests="$code_tests $package"; fi
        else
            changed_packages="$changed_packages $package"
            if [ "$more_than_comments" = true ]; then code_packages="$code_packages $package"; fi
        fi
        continue
    fi
    case "$f" in
        # Every job that runs tests with nextest reads it.
        .config/nextest.toml) every_package=true; every_miri=true; continue ;;
        scripts/run-miri.sh) every_miri=true ;;
        scripts/check-kani-proofs.sh) every_kani=true ;;
        scripts/run-fuzz.sh) every_fuzz=true ;;
    esac
    if [[ "$f" =~ $quiet_re ]]; then continue; fi
    if [ -n "$(naming "$f" "$package_readers$job_scope")" ]; then continue; fi
    # The build configuration, a crate this file has never seen, or anything
    # else no list names.
    emit_everything "no list says what reads $f"
done <<<"$changed"

# Bash writes a long here-string to a temporary file. When it cannot, the loop
# above does not run, and `paths` holds no number.
if ! [ "$paths_read" -eq "$paths" ] 2>/dev/null; then
    emit_everything "could not read every changed path"
fi

emit "$reason"
