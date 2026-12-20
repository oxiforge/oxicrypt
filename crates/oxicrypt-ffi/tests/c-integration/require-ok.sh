#!/usr/bin/env bash
# Runs one target of the Makefile beside this script and fails unless every
# named test printed its "<name>: OK" line. The Makefile runs the tests its
# lists name, so a target passes when a test is missing from its list; a test
# named here must have run and passed.
#
# usage: SIGNING_KEY=<file> require-ok.sh <target> <test>...
set -euo pipefail

if [ $# -lt 2 ]; then
  echo "usage: SIGNING_KEY=<file> $0 <target> <test>..." >&2
  exit 2
fi
target=$1
shift
log=$(mktemp)
trap 'rm -f "$log"' EXIT

make -C "$(dirname "$0")" SIGNING_KEY="$SIGNING_KEY" "$target" 2>&1 | tee "$log"
missing=0
for t in "$@"; do
  if ! grep -Eq "^${t}: OK" "$log"; then
    echo "$target did not pass $t" >&2
    missing=1
  fi
done
exit "$missing"
