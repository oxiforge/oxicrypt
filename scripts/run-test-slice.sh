#!/usr/bin/env bash
# Run one slice of the workspace's tests, for the `test` job of
# `.github/workflows/ci.yml`:
#
#   scripts/run-test-slice.sh <slice> <slices>
#
# $TESTS is the cargo-nextest filter that `scripts/gate-scope.sh` prints as
# `tests=`. Unset or empty, it is every test outside oxicrypt-maxwell, which has
# a job of its own: the package is left out rather than its slow tests by name,
# because a list of names goes stale when a test is added.
#
# The whole workspace is built whatever the filter. Cargo turns on for a package
# each feature that any package named in the command asks for, so naming fewer
# packages would build, and test, a package with other features.
#
# FAIL-CLOSED ON A RUN OF NOTHING. A partition that holds no test exits 0, which
# reads like a pass. So the tests are counted first: a filter that matches none
# fails, and so does an empty slice, unless fewer tests than slices are left.
# The counts come from `list`, not from the output of the run, and one line is
# printed for each test.

set -euo pipefail

if [[ ! "${1:-}" =~ ^[1-9][0-9]*$ || ! "${2:-}" =~ ^[1-9][0-9]*$ ]] || [ "$1" -gt "$2" ]; then
    echo "usage: run-test-slice.sh <slice> <slices>" >&2
    exit 2
fi
slice="$1"
slices="$2"
filter="${TESTS:-not package(oxicrypt-maxwell)}"

# How many tests `cargo nextest list` selects with the arguments given.
count() {
    local listed
    listed="$(cargo nextest list --workspace --message-format oneline --color never -E "$filter" "$@")" \
        || return 1
    awk 'NF { n++ } END { print n + 0 }' <<<"$listed"
}

total="$(count)" || { echo "the tests could not be listed" >&2; exit 1; }
if [ "$total" -eq 0 ]; then
    echo "the filter matches no test: $filter" >&2
    exit 1
fi
held="$(count --partition "slice:$slice/$slices")" || { echo "the slice could not be listed" >&2; exit 1; }
echo "slice $slice/$slices holds $held of the $total tests selected by: $filter"
if [ "$held" -eq 0 ]; then
    if [ "$total" -ge "$slice" ]; then
        echo "slice $slice/$slices holds no test, and there are enough for it" >&2
        exit 1
    fi
    echo "the other slices run them all, so this one has nothing to run — skipping (scripts/run-test-slice.sh)"
    exit 0
fi

# No parsing of the output here: nextest's own exit code is the verdict.
cargo nextest run --workspace --no-tests=fail -E "$filter" --partition "slice:$slice/$slices"
