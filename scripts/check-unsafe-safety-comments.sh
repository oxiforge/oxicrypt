#!/usr/bin/env bash
# Checks that every `unsafe` block in the DRBG's, the AES, the digest, HMAC
# and SHAKE, the comparison, the ECDH key and the RSA verification C
# interface, the platform crate, the accelerated crates and the functions of
# `watched_helpers` carries a `SAFETY` comment, by running
#
#   cargo clippy -p oxicrypt-ffi -p oxicrypt-platform -p <accelerated crate>... \
#     --all-targets [--target <triple>] [--features <list>] \
#     -- --force-warn clippy::undocumented_unsafe_blocks
#
# and by reading the code clippy does not compile, as below. The accelerated
# crates are those `docs/validation/validated-configuration.toml` marks so.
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
# features CI's test jobs build these crates with, since blocks in the DRBG,
# AES, hash, comparison, ECDH and ECDSA tests compile only with them.
#
# When the host is Linux on x86_64, as CI's runner is, those targets
# between them compile every platform arm of `oxicrypt-platform` that holds
# an `unsafe` block: Linux through the host, macOS, Windows, and Android on
# aarch64, whose arms differ from Linux in the errno call. On another host
# the Linux arms are checked only when a Linux triple, such as
# `x86_64-unknown-linux-gnu`, is named. The `unsafe` blocks of the
# accelerated crates are compiled for x86_64 by the Windows target, on any
# host, and for aarch64 by the macOS and Android targets. Not compiled, so not
# checked: any arm for another architecture, or for an operating system
# outside those four, none of which holds an `unsafe` block.
#
# Clippy compiles neither code under `cfg(kani)`, which only the Kani
# verifier builds, nor code under `cfg(miri)`, which only Miri builds. The
# first form reads those items in the watched files as text, before it runs
# clippy, and fails when a line that opens an `unsafe` block is not directly
# below a comment that holds `SAFETY:`. `unsafe_under_cfg` says how.
#
# Before all of that the first form lints
# `scripts/fixtures/undocumented-unsafe.rs`, a file compiled into no crate
# that holds one `unsafe` block without a comment, and fails unless the lint
# reports exactly that block: the positive control that shows the lint fires.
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
# is not a file in it; when a watched file or helper cannot be found; when the
# definition's list of crates does not read, is not the only place that lists a
# crate, or marks none as accelerated; and when a run reports no warning of the
# lint at all. `oxicrypt-ffi` has undocumented blocks outside the watched code,
# which show that the lint ran in that run; once they are all documented, that
# last check has to go, and the fixture remains.

set -euo pipefail

cd "$(dirname "$0")/.."
root="$(pwd -P)"

lint='clippy::undocumented_unsafe_blocks'
features='oxicrypt-ffi/fault-injection,oxicrypt-platform/fault-injection'

# The accelerated crates, one name per line. The definition must hold one
# `crates` list, closed, whose every line has the one form the file states, and
# no line of a crate outside it.
definition='docs/validation/validated-configuration.toml'
accelerated="$(awk '
  function refuse(problem) {
    print FILENAME ":" FNR ": " problem > "/dev/stderr"
    bad = 1
  }
  /^crates = \[$/ && !lists++ { inside = 1; next }
  inside && /^\]$/ { inside = 0; next }
  inside {
    if ($0 !~ /^  \{ name = "[a-z0-9-]+", accelerated = (true|false), in_library = (true|false) \},$/) {
      refuse("not a line of the crate list")
    } else if (/ accelerated = true,/) {
      split($0, part, "\"")
      print part[2]
      found = 1
    }
    next
  }
  /^[ \t]*#/ { next }
  /^[ \t]*crates[ \t]*=/ { refuse("a second list of crates") }
  /accelerated[ \t]*=|in_library[ \t]*=/ { refuse("a crate outside the crate list") }
  END {
    if (inside) refuse("the crate list is not closed")
    exit bad || !found
  }
' "$definition")" || { echo "the accelerated crates were not read from $definition" >&2; exit 1; }

# The packages clippy checks.
packages=(-p oxicrypt-ffi -p oxicrypt-platform)

# Whole files and directories: every warning in them counts.
watched_files=(
  crates/oxicrypt-ffi/src/rbg.rs
  crates/oxicrypt-ffi/src/drbg.rs
  crates/oxicrypt-ffi/src/aes.rs
  crates/oxicrypt-ffi/src/hash.rs
  crates/oxicrypt-ffi/src/secret_eq.rs
  crates/oxicrypt-ffi/src/ecc.rs
  crates/oxicrypt-ffi/src/rsa.rs
)
watched_dirs=(
  crates/oxicrypt-ffi/src/aes/
  crates/oxicrypt-ffi/src/hash/
  crates/oxicrypt-ffi/src/ecc/
  crates/oxicrypt-ffi/src/rsa/
  crates/oxicrypt-platform/
)
while IFS= read -r name; do
  packages+=(-p "$name")
  watched_dirs+=("crates/$name/")
done <<<"$accelerated"

# Functions outside the watched files, as `file:function`: the shared pointer
# helpers, then functions of the C interface for ECDH, ECDSA and RSA
# verification. `prd/drbg.md` lists the helpers under "Memory safety and
# verification"; the others it names are in `crates/oxicrypt-ffi/src/aes.rs`.
# The same section of `prd/hash-and-hmac.md` adds `zero_out`.
watched_helpers=(
  crates/oxicrypt-ffi/src/lib.rs:slice_from_raw
  crates/oxicrypt-ffi/src/lib.rs:zero_out
  crates/oxicrypt-ffi/src/lib.rs:signed_message_ranges
  crates/oxicrypt-ffi/src/lib.rs:signed_message
  crates/oxicrypt-ffi/src/lib.rs:retired
  crates/oxicrypt-ffi/src/lib.rs:retired_sign_with_k
  crates/oxicrypt-ffi/src/lib.rs:retired_shared_secret
  crates/oxicrypt-ffi/src/lib.rs:retired_generate_keypair
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_derive_public_key
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_sign_with_k
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_verify
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_private_key_new_generate
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_private_key_free
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_private_key_public_key
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p256_private_key_sign_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_derive_public_key
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_sign_with_k
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_verify
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_private_key_new_generate
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_private_key_free
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_private_key_public_key
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdsa_p384_private_key_sign_sha384
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdh_p256_compute_shared_secret
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdh_p256_generate_keypair
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdh_p384_compute_shared_secret
  crates/oxicrypt-ffi/src/lib.rs:oxi_ecdh_p384_generate_keypair
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pkcs1_v15_verify_2048_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pkcs1_v15_verify_3072_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pkcs1_v15_verify_4096_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pss_verify_2048_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pss_verify_3072_sha256
  crates/oxicrypt-ffi/src/lib.rs:oxi_rsa_pss_verify_4096_sha256
)

for f in "${watched_files[@]}" "${watched_dirs[@]}"; do
  [ -e "$f" ] || { echo "watched path $f does not exist" >&2; exit 1; }
done

# Checks the `unsafe` blocks of the items and statements that a
# `#[cfg(...)]` naming `kani` or `miri` selects, in every watched file, and
# prints how many it found.
#
# An attribute runs to the line that closes its brackets, those inside strings
# not counted, so one that rustfmt splits over lines is read whole. What a
# `cfg` selects starts at the next line that is neither an attribute nor a
# comment. It ends at that line when the line ends in `;` or `,`. Otherwise it
# ends at the first later line at the attribute's own indentation that ends in
# `;` or `,`, or that is a closing `}` with at most other closing brackets
# after it, the layout rustfmt gives it. So the `)` that closes a parameter
# list before a `where` does not end a function. A line in between that opens
# an `unsafe` block must have a comment directly above it, and that comment
# must hold `SAFETY:`. The check fails when it does not; when the item is a
# module in another file, which it would not read; when the attribute negates
# or joins its terms with `any`, or an attribute has more on its last line;
# when the end is not found; and when no block is found at all, since `rbg.rs`
# and `aes.rs` each hold one in their Kani proofs.
unsafe_under_cfg() {
  local files
  files="$(find "${watched_files[@]}" "${watched_dirs[@]}" -type f -name '*.rs' | sort)"
  # shellcheck disable=SC2086
  awk '
    function bad(what) { print "FAIL " FILENAME ":" FNR ": " what > "/dev/stderr"; failed = 1 }
    function unfinished() {
      if (state != 0 || attr != "") { print "FAIL " last ": the end of a cfg item or attribute was not found" > "/dev/stderr"; failed = 1 }
      state = 0
      attr = ""
    }
    # Whether the brackets of `text` balance, those inside strings not counted.
    function closed(text) {
      gsub(/\\./, "", text)
      gsub(/"[^"]*"/, "", text)
      return gsub(/[[(]/, "", text) <= gsub(/[])]/, "", text)
    }
    FNR == 1 { unfinished(); last = FILENAME; above = "" }
    # Joins the lines of a `cfg`, and of any attribute below one that selects
    # an item, and acts on the whole.
    attr != "" || (state == 0 && /^[ \t]*#!?\[cfg\(/) || (state == 1 && /^[ \t]*#\[/) {
      attr = attr $0 " "
      if (!closed(attr)) next
      whole = attr
      attr = ""
      above = ""
      if (state == 1) {
        if (whole !~ /\] $/) bad("an attribute with more on its last line")
        next
      }
      if (whole !~ /[^a-z_](kani|miri)[^a-z_]/) next
      if (whole !~ /\] $/ || whole ~ /^[ \t]*#!/ || whole ~ /not\(|any\(/) { bad("a form of cfg this check does not read"); next }
      match(whole, /^[ \t]*/)
      indent = substr(whole, 1, RLENGTH)
      state = 1
      next
    }
    state == 1 {
      if ($0 ~ /^[ \t]*\/\//) { above = above $0; next }
      if ($0 ~ /^[ \t]*(pub(\([a-z: ]+\))? )?mod [a-z_0-9]+;/) bad("a cfg module in another file")
      state = 2
      first = 1
    }
    state == 2 {
      if ($0 ~ /^[ \t]*\/\//) { above = above $0; next }
      if ($0 ~ /unsafe[ \t]*\{/) {
        found++
        if (above !~ /SAFETY:/) bad("unsafe block without a SAFETY comment above it")
      } else if ($0 ~ /unsafe[ \t]*$/) bad("an unsafe block whose brace is on another line")
      above = ""
      if (first && $0 ~ /[;,]$/) state = 0
      else if (!first && $0 ~ ("^" indent "([^ \t].*[;,]|}[])}]*)$")) state = 0
      first = 0
    }
    END {
      unfinished()
      if (found == 0) { print "FAIL: no unsafe block under cfg(kani) or cfg(miri) was found; the positive control is absent" > "/dev/stderr"; failed = 1 }
      print "cfg(kani) and cfg(miri): " found + 0 " unsafe blocks read"
      exit failed
    }
  ' $files
}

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

# The lint reports the fixture's one block, by its line, and nothing else.
fixture='scripts/fixtures/undocumented-unsafe.rs'
check_fixture() {
  local expected reported
  expected="$(grep -nE '\bunsafe \{' "$fixture" | cut -d: -f1)" \
    || { echo "FAIL: $fixture is missing or holds no unsafe block; the positive control is absent" >&2; return 1; }
  if ! clippy-driver --edition 2024 --crate-type lib --emit metadata -o "$scratch/fixture.rmeta" \
    --error-format json --force-warn "$lint" "$fixture" 2>"$scratch/fixture.json"; then
    cat "$scratch/fixture.json" >&2
    echo "FAIL: clippy did not check $fixture" >&2
    return 1
  fi
  reported="$(jq -r --arg lint "$lint" '
    select(.code.code? == $lint) | .spans[] | select(.is_primary) | .line_start
  ' "$scratch/fixture.json")" || { echo "FAIL: clippy's output on $fixture did not parse" >&2; return 1; }
  if [ "$reported" != "$expected" ]; then
    echo "FAIL: the lint reports line(s) '${reported//$'\n'/ }' of $fixture, not its one unsafe block at '${expected//$'\n'/ }'" >&2
    return 1
  fi
  echo "$fixture: the lint reports its one undocumented block, line $expected"
}
check_fixture || exit 1

status=0
unsafe_under_cfg || status=1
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
    if ! cargo clippy "${packages[@]}" --all-targets \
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
