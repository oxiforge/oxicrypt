#!/usr/bin/env bash
# Bump every version literal in the workspace, and the changelog heading.
#
# Three files carry the version as a literal string, and they are easy to edit
# individually and get wrong — a stale `lama.yaml` or `llm-api.yaml` version is
# invisible until an agent reads a manifest that claims to describe a release it
# does not describe. This script is the single place that number changes.
#
#   ./scripts/bump-version.sh X.Y.Z
#   ./scripts/bump-version.sh X.Y.Z --date 2026-08-05   # override the date
#   ./scripts/bump-version.sh X.Y.Z --check             # report, change nothing
#
# The examples above are deliberately not a real version. A concrete one goes
# stale at the next release and then trips this script's own final guard, which
# is a false positive in the one check that must stay trustworthy.
#
# What it touches:
#   Cargo.toml                          [workspace.package] version
#   docs/llm-api-manifest/llm-api.yaml  library.version
#   lama.yaml                           library.version
#   */llm-api-draft.yaml                library.version (unquoted; optional)
#   esv-harness/Cargo.toml              its explicit dependency version
#   examples/rust/*/Cargo.toml          the crates.io versions of the examples
#   */Cargo.toml                        the API manifest link of each crate
#   CHANGELOG.md                        `## [Unreleased]` -> `## [X.Y.Z] - DATE`
#
# It then fails if a file still declares the old version, and lists, without
# failing, the lines that only mention it: a record of what a past release did
# keeps the number it was written with.
#
# Between the bump and the publication of the new crates, a copy of an example
# made outside the repository does not build, because crates.io does not hold
# the version its Cargo.toml names. Its run.sh in a checkout builds against the
# checkout's own crates and is not affected.
#
# It does NOT commit, tag, or push. Releases stay deliberate acts; see
# CONTRIBUTING.md § Releases.

set -euo pipefail

die() { echo "bump-version: $*" >&2; exit 1; }

[[ $# -ge 1 ]] || die "usage: bump-version.sh X.Y.Z [--date YYYY-MM-DD] [--check]"

new="$1"; shift
date_stamp=""
check_only=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --date)  [[ $# -ge 2 ]] || die "--date needs a value"; date_stamp="$2"; shift 2 ;;
        --check) check_only=true; shift ;;
        *)       die "unknown argument: $1" ;;
    esac
done

# Semver, no fourth component. The retired `.A` internal-build scheme was
# git-tag-only precisely because Cargo.toml cannot hold one.
[[ "$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] \
    || die "'$new' is not a semver X.Y.Z (optionally -prerelease)"

cd "$(git rev-parse --show-toplevel)" || die "not inside a git work tree"

CARGO=Cargo.toml
LLM=docs/llm-api-manifest/llm-api.yaml
LAMA=lama.yaml
CHANGELOG=CHANGELOG.md
for f in "$CARGO" "$LLM" "$LAMA" "$CHANGELOG"; do
    [[ -f "$f" ]] || die "missing $f — run from the oxicrypt workspace"
done

# Read the current version from the one authoritative place.
old="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$CARGO" | head -1)"
[[ -n "$old" ]] || die "could not read [workspace.package] version from $CARGO"

echo "bump-version: $old -> $new"
[[ "$old" == "$new" ]] && echo "bump-version: NOTE — already at $new; rewriting anyway to catch drifted files."

if [[ "$check_only" == "true" ]]; then
    echo "--- --check: no files written ---"
    grep -nE "version.*\"?${old//./\\.}\"?" "$CARGO" "$LLM" "$LAMA" || true
    grep -n '^## \[Unreleased\]' "$CHANGELOG" || echo "  ($CHANGELOG has no [Unreleased] heading)"
    exit 0
fi

# Each edit asserts its anchor matched EXACTLY ONCE before writing. A pattern
# that silently matches nothing leaves a stale literal behind and looks
# identical to a successful bump; a pattern that matches twice rewrites
# something it was never meant to.
bump_one() { # $1=file  $2=sed-address-pattern  $3=human name
    local file="$1" pattern="$2" what="$3" hits
    hits="$(grep -cE "$pattern" "$file" || true)"
    [[ "$hits" -eq 1 ]] || die "$what: pattern matched $hits times in $file (need exactly 1) — refusing to write"
    perl -i -pe "s/\Q$old\E/$new/ if /$pattern/" "$file"
    grep -qF "$new" "$file" || die "$what: rewrite did not take in $file"
    echo "  ok  $file  ($what)"
}

bump_one "$CARGO" "^version = \"${old//./\\.}\"" "[workspace.package] version"
bump_one "$LLM"   "^  version: \"${old//./\\.}\"" "llm-api manifest version"
bump_one "$LAMA"  "^  version: \"${old//./\\.}\"" "lama manifest version"

# [workspace.dependencies] carries one `version = "X"` per internal crate, so a
# packaged member records a registry requirement rather than a bare path (#196).
# These are the only `, version = "..."` occurrences in the tree; they all move
# together or `cargo package` records a version that was never published.
bump_dep_versions() { # $1=file  $2=human name
    local file="$1" what="$2" hits
    hits="$(grep -cE ", version = \"${old//./\\.}\" \}" "$file" || true)"
    [[ "$hits" -gt 0 ]] || die "$what: no dependency version literals matched in $file — refusing to report success"
    perl -i -pe "s/, version = \"\Q$old\E\" \}/, version = \"$new\" }/g" "$file"
    local after
    after="$(grep -cE ", version = \"${new//./\\.}\" \}" "$file" || true)"
    [[ "$after" -eq "$hits" ]] || die "$what: rewrote $after of $hits literals in $file"
    echo "  ok  $file  ($what, $hits literal(s))"
}

# Harness draft manifests write the version UNQUOTED, so the anchors above
# cannot match them. They went stale for a whole release before the final guard
# caught them; they are covered here rather than left to it. Optional by
# design — a draft that is deleted or promoted must not fail a release.
for draft in */llm-api-draft.yaml; do
    [[ -f "$draft" ]] || continue
    hits="$(grep -cE "^  version: ${old//./\\.}$" "$draft" || true)"
    [[ "$hits" -eq 1 ]] || die "draft manifest: pattern matched $hits times in $draft (need exactly 1) — refusing to write"
    perl -i -pe "s/^  version: \Q$old\E$/  version: $new/" "$draft"
    grep -qE "^  version: ${new//./\\.}$" "$draft" || die "draft manifest: rewrite did not take in $draft"
    echo "  ok  $draft  (draft manifest version)"
done

bump_dep_versions "$CARGO" "[workspace.dependencies] versions"
bump_dep_versions "esv-harness/Cargo.toml" "esv-harness explicit dependency version"

# The Rust examples are outside the workspace and name crates.io versions, as
# a program that copies them does. Every oxicrypt line of a manifest moves.
for manifest in examples/rust/library/Cargo.toml examples/rust/embedded/Cargo.toml; do
    [[ -f "$manifest" ]] || die "missing $manifest"
    deps="$(grep -cE '^oxicrypt[a-z0-9-]* = ' "$manifest" || true)"
    hits="$(grep -cE "^oxicrypt[a-z0-9-]* = \"${old//./\\.}\"\$" "$manifest" || true)"
    [[ "$hits" -gt 0 && "$hits" -eq "$deps" ]] \
        || die "example dependencies: $hits of $deps oxicrypt lines in $manifest name $old — refusing to write"
    perl -i -pe "s/^(oxicrypt[a-z0-9-]* = )\"\Q$old\E\"\$/\$1\"$new\"/" "$manifest"
    after="$(grep -cE "^oxicrypt[a-z0-9-]* = \"${new//./\\.}\"\$" "$manifest" || true)"
    [[ "$after" -eq "$deps" ]] || die "example dependencies: rewrote $after of $deps lines in $manifest"
    echo "  ok  $manifest  (example dependencies, $deps line(s))"
done

# Per-crate registry-discovery pointers. Every publishable crate carries a
# [package.metadata.lama] table whose `manifest` URL is pinned to the release
# tag, so an agent that found the crate on a registry fetches the manifest for
# that crate rather than whatever `main` happens to hold. Cargo strips
# [workspace] when packaging a member, so these cannot be factored out.
# `grep -r`, not `git grep`: an untracked new crate is invisible to git and
# would keep a stale pin while the final guard below still reported clean.
lama_ptr_files="$(grep -rlF "oxicrypt/v${old}/docs/llm-api-manifest" \
    --include=Cargo.toml . 2>/dev/null | sed 's|^\./||' | sort || true)"
if [[ -n "$lama_ptr_files" ]]; then
    # Pre-pass: validate EVERY file before writing ANY. An assertion inside
    # the write loop is honest but leaves a half-bumped tree when it fires,
    # and there is no rollback.
    while IFS= read -r f; do
        hits="$(grep -cF "oxicrypt/v${old}/docs/llm-api-manifest" "$f")"
        [[ "$hits" -eq 1 ]] \
            || die "lama registry pointer: matched $hits times in $f (need exactly 1) — refusing to write anything"
    done <<< "$lama_ptr_files"

    n=0
    while IFS= read -r f; do
        perl -i -pe "s|oxicrypt/v\Q$old\E/docs/llm-api-manifest|oxicrypt/v$new/docs/llm-api-manifest|" "$f"
        grep -qF "oxicrypt/v${new}/docs/llm-api-manifest" "$f" \
            || die "lama registry pointer: rewrite did not take in $f"
        n=$((n + 1))
    done <<< "$lama_ptr_files"
    echo "  ok  $n crate manifest(s)  (lama registry pointer)"
else
    echo "  --  no [package.metadata.lama] pointers carrying v$old found"
fi

# Changelog: rename the Unreleased heading and open a fresh one above it.
if grep -q '^## \[Unreleased\]' "$CHANGELOG"; then
    stamp="${date_stamp:-$(date +%F)}"
    [[ "$stamp" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || die "--date '$stamp' is not YYYY-MM-DD"
    # Rewrite only the FIRST occurrence. A `!$done++` guard in a per-line filter
    # is self-consuming — it fires on line 1 and is false by the time the heading
    # arrives — so the flag is set inside the match, not beside it.
    python3 - "$CHANGELOG" "$new" "$stamp" <<'PY'
import sys
path, new, stamp = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
old_head = "## [Unreleased]\n"
if s.count(old_head) != 1:
    sys.exit(f"changelog: '## [Unreleased]' appears {s.count(old_head)} times (need exactly 1)")
s = s.replace(old_head, f"## [Unreleased]\n\n## [{new}] - {stamp}\n", 1)
open(path, "w").write(s)
PY
    grep -q "^## \[$new\] - $stamp\$" "$CHANGELOG" || die "changelog heading rewrite did not take"
    echo "  ok  $CHANGELOG  (## [$new] - $stamp, fresh [Unreleased] above it)"
else
    echo "  --  $CHANGELOG  (no [Unreleased] heading; left alone)"
fi

# Positive control on the whole operation: no line outside the lock files, which
# cargo regenerates, may still declare the old version. Reporting success while
# a file still carries the old number is the failure this script exists to
# prevent.
#
# A declaration, in a file of any kind, is the version after `=` or `:`, quoted
# or not and with or without a requirement operator (`=X`, `^X`, `~X`, `>=X`);
# after `@` or `--version`, as a cargo command takes it; after `tag:` or `TAG=`,
# with its `v`; or in a link into the release tag's API manifest. Any other
# mention, `PREVIOUS_RELEASE := vX` among them, may be a record of a past
# release, which is right as it stands, so those are listed for a reader and do
# not fail the bump. A record worded like a declaration fails it, and is
# reworded. The changelog is all records.
#
# The lock pathspec is `*Cargo.lock`, not `Cargo.lock`: the latter is anchored
# at the repo root and misses `playground/Cargo.lock`, which is a real lock file
# outside the workspace. Run `cargo update --workspace` in the root AND in
# playground/ before trusting a clean result here.
echo "bump-version: checking for surviving '$old' literals..."
if [[ "$old" != "$new" ]]; then
    literal="${old//./\\.}"
    elsewhere=(':!*Cargo.lock' ':!CHANGELOG.md')
    mentions="$(git grep -nE "(^|[^0-9.])$literal([^0-9]|\$)" -- "${elsewhere[@]}" || true)"
    declares="([=:][[:space:]]*[\"']?[[:space:]]*[=^~<>]*[[:space:]]*|@|--version[[:space:]]+[\"']?|[Tt][Aa][Gg][\"']?[[:space:]]*[=:][[:space:]]*[\"']?v|oxicrypt/v)$literal([^0-9]|\$)"
    stale="$(git grep -nE "$declares" -- "${elsewhere[@]}" || true)"
    if [[ -n "$stale" ]]; then
        echo "$stale" >&2
        die "these lines still declare '$old' — the bump is incomplete"
    fi
    if [[ -n "$mentions" ]]; then
        echo "bump-version: these lines mention $old and declare no version. Leave a record of a past release as it is:"
        echo "$mentions"
    fi
fi
# Lockfiles are excluded from the scan above because they are generated and are
# legitimately stale until the refresh below. That makes the refresh list part
# of the guard rather than a footnote: a lockfile nobody refreshes keeps the old
# version with nothing reporting it. `playground` is its own workspace, so
# `--workspace` does not reach it, and its lock sat a release behind until this
# was spelled out.
echo "bump-version: clean. Refresh both lockfiles, then commit:"
echo "  cargo update --workspace"
echo "  cargo update --manifest-path playground/Cargo.toml   # standalone workspace"
