#!/usr/bin/env bash
# Checks that every `unsafe` block in the DRBG's C interface, the platform
# crate and the shared pointer helpers carries a `SAFETY` comment, by running
#
#   cargo clippy -p oxicrypt-ffi -p oxicrypt-platform --all-targets \
#     [--target <triple>] [--features <list>] \
#     -- --force-warn clippy::undocumented_unsafe_blocks
#
# `--force-warn` reports the same blocks as `-W`, but keeps them warnings
# under `RUSTFLAGS="-D warnings"`, which CI sets, so that every other warning
# still fails the build while these are sorted below. It also ignores an
# `allow` of the lint in the source, so an `allow` cannot hide a block.
#
# Usage:
#
#   check-unsafe-safety-comments.sh [<triple>...]
#   check-unsafe-safety-comments.sh --classify <file>
#
# The first form checks the host and each target named. With no triple it
# checks the host, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc` and
# `aarch64-linux-android`. Each target's standard library must be installed
# (`rustup target add`); clippy type-checks without linking. Each target is
# checked twice: with default features, and with the `fault-injection`
# features CI's test jobs build these two crates with, since blocks in the
# DRBG tests compile only with them.
#
# When the host is Linux on x86_64, as CI's runner is, those targets
# between them compile every platform arm of `oxicrypt-platform` that holds
# an `unsafe` block: Linux through the host, macOS, Windows, and Android on
# aarch64, whose arms differ from Linux in the errno call. On another host
# the Linux arms are checked only when a Linux triple, such as
# `x86_64-unknown-linux-gnu`, is named. Not compiled, so not checked: code under
# `cfg(kani)`, which only the Kani verifier builds, code under `cfg(miri)`,
# which only Miri builds, and any arm for an
# operating system outside those four, none of which holds an `unsafe`
# block today.
#
# The second form classifies a saved `--message-format=json` stream by the
# same code as a run, for testing the classification on fixtures.
#
# A run fails when a warning of the lint names one of the watched files, or a
# line inside the body of one of the watched helper functions, and prints each
# such warning. A block written in a macro counts at every place along its
# expansion chain, so a macro used inside watched code fails even when it is
# written outside it. The total printed for each run counts every distinct
# warning of the lint, the watched ones included; the unwatched ones do not
# fail the check.
#
# It also fails, rather than passes, when clippy fails; when the stream does
# not parse; when it has other than exactly one `build-finished` message, or
# that message's `success` is not `true`; when a warning of the lint has
# other than one primary span, a span without a non-empty file name and
# integer line and column, or an `expansion` that is neither null nor an
# object holding a span; when a span names a path with a backslash, as a
# Windows host reports them, since the watch lists compare paths separated
# by `/` only; when a span names a path inside the repository that
# is not a file in it; when a watched file or helper cannot be found; and when a
# run reports no warning of the lint at all. `oxicrypt-ffi` has undocumented
# blocks outside the watched code, and they are the positive control that
# shows the lint ran; once they are all documented, this check needs another.

set -euo pipefail

cd "$(dirname "$0")/.."
root="$(pwd -P)"

lint='clippy::undocumented_unsafe_blocks'
features='oxicrypt-ffi/fault-injection,oxicrypt-platform/fault-injection'

# Whole files and directories: every warning in them counts.
watched_files=(
  crates/oxicrypt-ffi/src/rbg.rs
  crates/oxicrypt-ffi/src/drbg.rs
)
watched_dirs=(
  crates/oxicrypt-platform/
)

# The shared pointer helpers, as `file:function`. The list is the one
# `prd/drbg.md` gives under "Memory safety and verification".
watched_helpers=(
  crates/oxicrypt-ffi/src/aes.rs:span
  crates/oxicrypt-ffi/src/aes.rs:disjoint
  crates/oxicrypt-ffi/src/aes.rs:input
  crates/oxicrypt-ffi/src/lib.rs:slice_from_raw
)

for f in "${watched_files[@]}" "${watched_dirs[@]}"; do
  [ -e "$f" ] || { echo "watched path $f does not exist" >&2; exit 1; }
done

# Prints one line "<file> <first line> <last line> <function>" per helper,
# or fails naming the helper.
#
# A helper is found by its name, so the check follows it when lines move.
# Its file must hold exactly one line that defines a function of that name,
# at any indentation. The body is read from that line by counting braces,
# with line comments removed, and must close at a line that is a single `}`
# in column one, the layout rustfmt gives a top-level function. The count is
# exact only when the body holds no string or character literal and no
# block comment, so a body holding a `"`, a `'{'`, a `'}'` or a `/*` fails
# rather than being counted; so does a body whose count does not reach zero
# exactly at a column-one `}`.
helper_ranges() {
  local entry file name range
  for entry in "${watched_helpers[@]}"; do
    file="${entry%%:*}"
    name="${entry#*:}"
    if ! range="$(awk -v name="$name" -v q="'" '
      { line[NR] = $0 }
      $0 ~ ("^[ \t]*(pub(\\([a-z: ]+\\))? )?(const )?(unsafe )?(extern \"[A-Za-z-]+\" )?fn " name "[<(]") {
        defs++
        start = NR
      }
      END {
        if (defs == 0) { print "not found"; exit 1 }
        if (defs > 1) { print defs " definitions"; exit 1 }
        depth = 0
        opened = 0
        for (i = start; i <= NR; i++) {
          text = line[i]
          if (i == start) {
            sub(/extern "[A-Za-z-]+" /, "", text)
          }
          sub(/\/\/.*/, "", text)
          if (text ~ /"|\/\*/ || index(text, q "{" q) || index(text, q "}" q)) {
            print "a literal or block comment at line " i; exit 1
          }
          for (j = 1; j <= length(text); j++) {
            c = substr(text, j, 1)
            if (c == "{") { depth++; opened = 1 }
            if (c == "}") {
              depth--
              if (depth < 0) { print "unbalanced braces at line " i; exit 1 }
              if (opened && depth == 0) {
                if (line[i] != "}") {
                  print "body closes at line " i ", not at a column-one }"; exit 1
                }
                print start, i
                exit 0
              }
            }
          }
          if (opened && line[i] == "}" && depth != 0) {
            print "column-one } at line " i " with braces still open"; exit 1
          }
        }
        print "body never closes"; exit 1
      }
    ' "$file")"; then
      echo "helper $name in $file: $range" >&2
      return 1
    fi
    echo "$file $range $name"
  done
}

ranges_text="$(helper_ranges)" || exit 1
ranges_json="$(jq -R -s -c '
  split("\n") | map(select(length > 0) | split(" ")
    | {file: .[0], first: (.[1] | tonumber), last: (.[2] | tonumber), name: .[3]})
' <<<"$ranges_text")" || { echo "helper ranges did not parse" >&2; exit 1; }
files_json="$(printf '%s\n' "${watched_files[@]}" | jq -R -s -c 'split("\n") | map(select(length > 0))')"
dirs_json="$(printf '%s\n' "${watched_dirs[@]}" | jq -R -s -c 'split("\n") | map(select(length > 0))')"

# Validates the whole stream in one evaluation and prints one
# "SITE<TAB><file>" line per file inside the repository named by a span of
# the lint, which `classify` requires to exist; one
# "HIT<TAB><primary site><TAB><what>" line per distinct watched warning;
# then "TOTAL<TAB><distinct warnings><TAB><watched warnings>".
#
# Every file name, of a primary span or along an expansion chain, is made
# absolute against the repository root when relative, cleared of `.`,
# `..` and empty segments, and then made relative to the root when inside
# it, so it compares with the watch lists in one form. A file outside the
# root, such as the standard library or a registry crate, is kept as it is
# and can match nothing. Warnings are
# distinct by primary site; one written in a macro and used in several
# places shares that site, so the places found along all their expansion
# chains are merged before the site is judged.
# shellcheck disable=SC2016
classifier='
def norm:
  (if startswith("/") then . else $root + "/" + . end)
  | "/" + (split("/") | reduce .[] as $s ([];
      if $s == "" or $s == "." then .
      elif $s == ".." then (if length > 0 then .[:-1] else . end)
      else . + [$s] end) | join("/"))
  | if . == $root then {file: ., inside: true}
    elif startswith($root + "/") then {file: .[($root | length) + 1:], inside: true}
    else {file: ., inside: false} end;
def site:
  if (.file_name | type) != "string" or .file_name == ""
     or (.line_start | type) != "number" or (.line_start | floor) != .line_start
     or (.column_start | type) != "number" or (.column_start | floor) != .column_start
  then error("a span of a warning of the lint has no file name or no integer line and column")
  elif .file_name | contains("\\")
  then error("a span of a warning of the lint names \(.file_name), a path with a backslash; this check compares only paths separated by /, so it does not run on a host that reports others")
  else (.file_name | norm) + {line: .line_start, col: .column_start}
  end;
def chain:
  ., (if .expansion == null then empty
      elif (.expansion | type) == "object" and (.expansion.span | type) == "object"
           and ((.expansion.def_site_span | type) as $t | $t == "null" or $t == "object")
      then (.expansion.span | chain), (.expansion.def_site_span // empty | chain)
      else error("a span of a warning of the lint has a malformed expansion") end);
def hit:
  . as $x
  | if ($files | any(. == $x.file)) then $x.file
    elif ($dirs | any(. as $d | $x.file | startswith($d))) then $x.file
    else ([$ranges[] | select(.file == $x.file and .first <= $x.line and $x.line <= .last) | .name] | .[0])
    end;
. as $all
| [$all[] | select(type == "object" and .reason == "build-finished")] as $fin
| if ($fin | length) != 1 then error("\($fin | length) build-finished messages, not one")
  elif $fin[0].success != true then error("build-finished does not report success true")
  else . end
| [$all[] | select(type == "object" and .reason == "compiler-message"
                   and (.message.code.code? // null) == $lint)
   | .message.spans as $s
   | if ($s | type) != "array" then error("a warning of the lint has no span list") else . end
   | [$s[] | select(type == "object" and .is_primary == true)] as $p
   | if ($p | length) != 1 then error("a warning of the lint has \($p | length) primary spans, not one") else . end
   | [$p[0] | chain | site] as $c
   | {key: "\($c[0].file):\($c[0].line):\($c[0].col)",
      hits: [$c[] | . as $y | hit | select(. != null) | "\(.) via \($y.file):\($y.line)"],
      inside: [$c[] | select(.inside) | .file]}]
| group_by(.key) | map({key: .[0].key, hits: (map(.hits[]) | unique), inside: (map(.inside[]) | unique)}) as $u
| ([$u[].inside[]] | unique[] | "SITE\t\(.)"),
  ($u[] | select(.hits | length > 0) | "HIT\t\(.key)\t\(.hits | join(", "))"),
  "TOTAL\t\($u | length)\t\([$u[] | select(.hits | length > 0)] | length)"
'

# Classifies one saved stream; prints the result and returns non-zero on
# any failure.
classify() {
  local label="$1" stream="$2" result total named
  if ! result="$(jq -s -r --arg lint "$lint" --arg root "$root" \
    --argjson ranges "$ranges_json" --argjson files "$files_json" \
    --argjson dirs "$dirs_json" "$classifier" "$stream")"; then
    echo "FAIL $label: clippy output did not parse or failed validation" >&2
    return 1
  fi
  [ "$(awk -F'\t' '$1 == "TOTAL" { n++ } END { print n + 0 }' <<<"$result")" -eq 1 ] \
    || { echo "FAIL $label: classifier printed no single total" >&2; return 1; }
  local site missing=0
  while IFS= read -r site; do
    [ -f "$site" ] || { echo "FAIL $label: a warning of the lint names $site, inside the repository but not a file in it" >&2; missing=1; }
  done < <(awk -F'\t' '$1 == "SITE" { print $2 }' <<<"$result")
  [ "$missing" -eq 0 ] || return 1
  total="$(awk -F'\t' '$1 == "TOTAL" { print $2 }' <<<"$result")"
  named="$(awk -F'\t' '$1 == "TOTAL" { print $3 }' <<<"$result")"
  awk -F'\t' -v label="$label" '$1 == "HIT" {
    print "FAIL " label ": unsafe block without a SAFETY comment at " $2 " (" $3 ")"
  }' <<<"$result" >&2
  if [ "$total" -eq 0 ]; then
    echo "FAIL $label: no warning of $lint at all; the expected positive control, the undocumented blocks outside the watched code, is absent" >&2
    return 1
  fi
  echo "$label: $total warnings of $lint in all, $named in watched code"
  [ "$named" -eq 0 ]
}

if [ "${1:-}" = --classify ]; then
  [ "$#" -eq 2 ] || { echo "usage: $0 --classify <file>" >&2; exit 2; }
  classify "$2" "$2"
  exit
fi

if [ "$#" -gt 0 ]; then
  targets=(host "$@")
else
  targets=(host aarch64-apple-darwin x86_64-pc-windows-msvc aarch64-linux-android)
fi

scratch="$(mktemp -d)"
trap 'rm -rf -- "$scratch"' EXIT

status=0
for target in "${targets[@]}"; do
  target_args=()
  [ "$target" = host ] || target_args=(--target "$target")
  for feature_set in default fault-injection; do
    feature_args=()
    [ "$feature_set" = default ] || feature_args=(--features "$features")
    label="$target ($feature_set)"
    out="$scratch/clippy-$target-$feature_set.json"

    echo "== $label"
    # `${a[@]+"${a[@]}"}` expands an empty array to nothing; bash before 4.4
    # treats a plain `"${a[@]}"` of an empty array as unbound under `set -u`.
    if ! cargo clippy -p oxicrypt-ffi -p oxicrypt-platform --all-targets \
      ${target_args[@]+"${target_args[@]}"} ${feature_args[@]+"${feature_args[@]}"} \
      --message-format=json -- --force-warn "$lint" >"$out"; then
      echo "FAIL $label: cargo clippy failed" >&2
      status=1
      continue
    fi
    classify "$label" "$out" || status=1
  done
done

exit "$status"
