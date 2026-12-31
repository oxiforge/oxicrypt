# Contributing to oxicrypt

This document is the single source of truth for how work lands on `main`. It applies to maintainers, AI-pair commits, and external contributors equally.

## Branch model

oxicrypt uses **GitHub Flow + on-demand release branches**:

- `main` is always compilable, tested, and signed. Every commit on `main` is a candidate build.
- All work lands on `main` through pull requests. **No direct commits to `main`** — the project conventions document is the only file that ever lands directly, and only at the moment those conventions are first introduced.
- When stabilization is needed (CMVP validation, security audit, formal release window), cut a `release/X.Y` branch from `main`. Stabilize there. Merge fixes back to `main`. Drop the release branch when validation completes.

## One-time setup

Beyond a Rust toolchain, the hooks need **`jq`** on `PATH` (`scripts/check-internal-deps.sh` and the pre-push
doctest step use it); so do `scripts/check-unsafe-safety-comments.sh`, which CI's clippy job runs, and
`scripts/test-release-scripts.sh`. Without it the
internal-dependency check exits 2 naming the missing tool rather than reporting a
workspace defect, but the push is still refused.

**Your checkout must support symlinks.** Four crates embed the LAMA manifest and reach the canonical
`docs/llm-api-manifest/llm-api.yaml` through a symlink in their own package root, because
`cargo package` ships only what lies inside that root and materialises the symlink's content into
the published tarball. If git checks those out as plain text files — the default on Windows without
`core.symlinks`, and the reason this is worth stating — `include_str!` embeds the *target path*
instead of the manifest, and nothing about the build reports a problem:

```bash
git config core.symlinks true   # then re-checkout, e.g. `git checkout -- .`
```

`doc-guard`'s `embedded_lama_manifests_are_the_manifest` fails loudly in that state, comparing each
embedded copy byte-for-byte against the canonical file, so `cargo test` tells you rather than
`cargo publish` shipping it. Consumers of the **published** crates are unaffected — a tarball
contains no symlinks.

After cloning, activate the doc-sync pre-commit hook:

```bash
git config core.hooksPath scripts/git-hooks
```

The hook enforces two checks on every commit (see `scripts/git-hooks/pre-commit` for full rationale):

1. **LAMA manifest sync** — if a commit changes `pub fn|struct|enum|const|type|trait|static|union|mod` lines under `crates/*/src/`, `docs/llm-api-manifest/llm-api.yaml` must also be staged.
2. **Security policy sync** — if any file under `crates/*/src/` is staged, the Security Policy must have been modified since the last commit. That document is withheld from this repository (see `docs/security-policy/README.md`), so git cannot stage it and the check is on mtime instead. **If you do not have the Security Policy, this check is skipped entirely** — it never blocks you on a document you cannot read.

The hook can be bypassed with `git commit --no-verify`. The two checks differ in what a bypass is worth recording. **A manifest-sync bypass must be explained in the commit body** — "internal change, no manifest delta". **A security-policy bypass needs no note**; it is the normal case. Bypassing the manifest check silently is a contribution-flow violation; the rationale for the asymmetry is in the hook header cited above.

## Branch naming

Flat namespace, three prefixes:

- `feat/<short-name>` — new functionality (algorithms, capabilities, features)
- `fix/<scope>` — bug fixes
- `chore/<scope>` — non-functional repo work (docs, tooling, CI)

Examples: `feat/ml-kem-768`, `fix/hmac-mac-len-per-group`, `chore/contribution-conventions`.

Avoid deep slash-nested names; the flat form keeps `gh pr` and tab-completion fast.

## Commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <subject>

<body>
```

- **Type:** `feat`, `fix`, `chore`, `refactor`, `docs`, `test`, `perf`
- **Scope:** the affected crate or area (`acvp-harness`, `oxicrypt-aes`, `oxicrypt-ml-kem`, `repo`, etc.)
- **Subject:** imperative mood, ≤72 chars, no trailing period
- **Body:** what changed and why, complete enough to stand alone on `main`

## Local pre-PR gate stack

All of these must be clean before opening a PR.

The `oxicrypt` crate links a signed shared library, and its build script refuses to build it without
that library's verifying-key fingerprint. Run the workspace commands with `OXICRYPT_LIB_OPTIONAL=1`
exported, which builds the crate without linking the library and still runs its unit tests (the
pre-push hook and CI do the same). Its linked tests need a library built and signed for the run, so
they have their own row.

| Gate | Command |
|---|---|
| Build | `OXICRYPT_LIB_OPTIONAL=1 cargo build --release --workspace` |
| Tests | `OXICRYPT_LIB_OPTIONAL=1 cargo test --workspace --all-features --exclude oxicrypt-ml-dsa --exclude oxicrypt-ml-kem --exclude oxicrypt-slh-dsa`, then `cargo test -p oxicrypt-ml-dsa -p oxicrypt-ml-kem -p oxicrypt-slh-dsa` and the same with `--features testing-interfaces --tests`. Cargo unifies a feature across a workspace build, so the `compile_fail` doctests of the three post-quantum crates pass only per package. Then `cargo nextest run -p <package> --features fault-injection` for each of `oxicrypt-aes`, `oxicrypt-cmac`, `oxicrypt-drbg`, `oxicrypt-ecdh`, `oxicrypt-ecdsa`, `oxicrypt-eddsa`, `oxicrypt-ml-dsa`, `oxicrypt-ml-kem`, `oxicrypt-rsa`, `oxicrypt-slh-dsa` and `oxicrypt-cli`: these run the pairwise consistency failure and wipe tests, and need nextest because a fault seam is process-wide. Run the `oxicrypt-slh-dsa` ones with `--release`, the profile continuous integration runs them in. Without the Security Policy, export `OXICRYPT_SECURITY_POLICY_OPTIONAL=1` for this row (see below). |
| Clippy (strict) | `OXICRYPT_LIB_OPTIONAL=1 cargo clippy --all-targets --all-features --release -- -D warnings` |
| Clippy (aarch64) | `rustup target add aarch64-apple-darwin aarch64-unknown-linux-gnu`, then `OXICRYPT_LIB_OPTIONAL=1 cargo clippy --workspace --all-targets --target <triple> -- -D warnings` for each triple; type-checks only, no ARM hardware needed |
| Rustdocs | `OXICRYPT_LIB_OPTIONAL=1 cargo doc --no-deps --workspace` (no warnings) |
| The `oxicrypt` crate (when any path `scripts/gate-scope.sh` lists for the bindings changes; Linux only, as the fixture builds ELF only) | `d=$(mktemp -d); scripts/bindings-fixture.sh "$d"; . "$d/env.sh"`, then `cargo test -p oxicrypt` and `env -u OXICRYPT_LIB_FINGERPRINT OXICRYPT_LIB_UNPINNED=1 cargo test -p oxicrypt`; delete `$d`, which holds the run's private keys |
| Doc-sync hook | Activated via `git config core.hooksPath scripts/git-hooks` (one-time setup above) |
| Integrity-sign (harness rebuilds) | build with `OXICRYPT_INTEGRITY_VERIFY_KEY=<dir>/integrity-verify.pub`, then `./target/release/oxicrypt-integrity-sign --sign --key <dir>/integrity-signing.key ./target/release/acvp-harness`, with a pair from `oxicrypt-integrity-sign --keygen <dir>` outside the tree |

`-D warnings` promotes Clippy lints to errors. The project uses pedantic-tier lints; this gate is intentionally strict.

If a gate fails, fix the underlying issue rather than bypassing. The gate is the contract.

### How much of the nextest suite a push runs

None of it, unless you ask.

The pre-push hook always runs fmt, Clippy over all targets, **doctests**, the **release construction guard**, plus the containment, internal-dependency and LAMA checks, and builds a signed fixture library for the `oxicrypt` crate's tests when `scripts/gate-scope.sh` says the push needs them — about a minute against a warm target directory. Those catch the overwhelming majority of mistakes before a push, which is why a local hook exists at all.

`cargo nextest run --workspace` is **opt-in** as of 2026-08-10. CI is the gate of record: it runs on every pull request, narrowed to what the change needs, and once a day in full on `main` when `main` has changed, it slices the suite four ways, it isolates `oxicrypt-maxwell` in its own job, and it carries the feature-matrix configurations this hook structurally cannot — the hook tests default features only. It also cannot be bypassed with `--no-verify`.

`oxicrypt-maxwell` carries the SP 800-90B estimator tests anchored to the NIST EA reference datasets, and one of them exceeds 1300s on a CI runner. Isolating that package is why an ordinary pull request settles in about ten minutes rather than forty.

To run the suite locally anyway — before pushing, or while iterating:

```bash
OXICRYPT_PUSH_NEXTEST=full        git push    # the whole suite
OXICRYPT_PUSH_NEXTEST=no-maxwell  git push    # without the EA-anchored tail
cargo nextest run --profile quick             # no push involved
```

The choice is announced in the hook's output, and only a full run records a pass in the stamp cache — a narrower run is a real pass over a smaller set and must not satisfy a later push that needs the full one.

Which optional gates a change needs is decided by `scripts/gate-scope.sh`, called by CI and by the pre-push hook. It is deliberately one file rather than a copy here and a copy in the workflow: two copies of a fail-closed rule drift, and the drift is silent in the dangerous direction. Everything it cannot resolve — no base ref, no merge base, a crate outside the known inventory — resolves to running the gate.

On a pull request, the tests run for the crates the change can affect: each changed crate, those built from it, including crates that use it only in their tests, and those that read the changed file. A file that a crate builds only for its tests, benches or examples reaches that crate and those that read it. Each other job, Kani crate and fuzz target runs when the change reaches a crate or a file it uses. A Miri part runs when the change is in a crate whose tests it runs, or in a file that those tests read, such as `crates/oxicrypt-sha/tests/common/mod.rs`. It does not run for another change in a crate that they are built from. A Rust file whose changes are comments alone starts no Miri part, Kani crate or fuzz target and not `maxwell`, and every other check as any change does. A documentation comment added where there was none, or removed whole, counts as code. `fmt`, `lama`, `doc-guard`, `acvp-evidence` and `cast-vectors` run every time, because they read files from the whole repository or take seconds.

The script holds a list for each of these: `package_scope`, `package_readers`, `job_scope`, `miri_scope`, `kani_scope` and `fuzz_scope`. Tests in `tools/doc-guard` and in `scripts/test_run_gates.py` compare them with the manifests, the sources and the steps of the jobs, so a dependency, a read or a job you add fails until you list it. A path that no list or pattern names runs everything, as do the root `Cargo.toml`, the toolchain and an outside dependency in `Cargo.lock`. An entry of a workspace crate in `Cargo.lock` counts as a change to that crate.

Three kinds of fault can pass a pull request and are left to the daily run, which runs every job of `ci.yml`, but neither the Kani proofs nor the fuzz targets: one from a feature that a manifest turns on in another crate, one from an edit to a script or a workflow that breaks a step which the change does not select, and undefined behaviour that a change in one crate causes in the tests of another, which only Miri reports. A step or a slice left with nothing to run passes and says why, and a check keeps its name. A new push cancels the run of the pull request's earlier one.

`scripts/run-gates.py` runs the gates here. It reads the jobs from `.github/workflows/ci.yml`, asks `scripts/gate-scope.sh` what the change since `origin/main` needs, and runs that, so with no option it runs what the pull request will, and the Kani proofs and the fuzz targets, which continuous integration does not run:

```bash
scripts/run-gates.py --commit           # at each commit: lint, the document checks, the tests
scripts/run-gates.py                    # optional: also the slow checks the change reaches
scripts/run-gates.py --list             # the choice, not run
scripts/run-gates.py --base <commit>    # only what changed since a commit that passed
scripts/run-gates.py --only fmt,miri:aes
scripts/run-gates.py --skip kani,fuzz
scripts/run-gates.py --all              # every gate, each for every crate
scripts/run-gates.py --rerun            # also those that passed before
```

A gate that passed needs only what changed since. The script keeps the files each gate last passed on, and compares them with the files as they are, so an amended or rebased commit costs what it changed, and what `main` brought in counts. That pass no longer counts when the gate's commands, the environment, the toolchains, the scripts that choose and run it, an ignored file, or a file outside the tree that a gate reads, such as the Security Policy, differ. Then the gate needs what changed since the merge base. `--list` names each gate that is left out, with the reason.

`--commit` leaves the slow gates, listed as `FINAL` in the script, to the run without it. They stay owed, and that run does each once, for everything since it last passed. One run at a time works in a worktree, and a second one says so and stops.

**What to run, and when.**

| Checks | Who runs them | When |
|---|---|---|
| Formatting, lints, documents, tests | You: `scripts/run-gates.py --commit` | Before each commit |
| Each Kani proof or fuzz target that your branch edits. A change to comments alone does not count | You: `scripts/check-kani-proofs.sh <crate>` or `scripts/run-fuzz.sh <target>` | Once, when the branch is finished, just before you open the pull request. Not at each commit. Say in the pull request that the run passed |
| Every other CI job: Miri, the C tests, the other build configurations | CI | On your pull request |
| All Kani proofs and all fuzz targets, which are not in CI | A maintainer | Before each release |

A pull request merges when CI is green. No local run replaces that.

Each run prints the time its gates took and adds it to `run-gates-times.jsonl` in the git directory that the worktrees share. `scripts/run-gates.py --times` adds up those of the current branch by gate, and `--times all` those of every branch.

A fuzz gate, `fuzz:<target>`, is one of the slow ones: `scripts/run-fuzz.sh <target>` runs a target of `crates/oxicrypt-ffi/fuzz` for an hour, and `estimators` of `crates/oxicrypt-maxwell/fuzz` for 45 seconds. The targets are built one after the other and then run beside each other and beside the other gates, with one worker each. `scripts/run-fuzz.sh --seconds 60 <target>` is a look at a target and does not count as the gate.

A run exits 0 only when every gate the change needs passed, then or before. With `--commit` it says so of the commit gates, and its last line names the gates that wait. A gate whose inputs changed while it ran did not pass, so leave the tree alone until the run ends. When an option left one out, the run names that gate and exits 3, which is not a pass. It also exits 3 when it cannot read a file that a gate could, since it would not see an edit during the run. It needs PyYAML and the tools the jobs use: the stable and nightly toolchains, the nightly `miri` component, cargo-nextest, Kani, cargo-fuzz with the nightly `llvm-tools` component, and bun among them. Steps that need root are left out, so install the 32-bit C runtime for the `i686` gate yourself.

### SP 800-90B reference datasets (required for a meaningful test run)

The `oxicrypt-maxwell` entropy-estimator tests compare against the NIST EA v1.1.8 reference outputs
and need that project's 11 `.bin` datasets:

```
git clone https://github.com/usnistgov/SP800-90B_EntropyAssessment ~/repos/SP800-90B_EntropyAssessment
```

They are looked up at `$OXICRYPT_EA_DATA`, falling back to
`~/repos/SP800-90B_EntropyAssessment/bin`. Without them the estimator tests **skip rather than
fail**, so the suite goes green having compared nothing — `parity::tests::ea_dataset_suite_is_provisioned`
fails fast to tell you that has happened, naming what is missing.

If you genuinely cannot provision them, `OXICRYPT_EA_DATA_OPTIONAL=1` downgrades that check to a
warning. A run under that flag forfeits the parity evidence claim and must not be offered as
tests-pass evidence on a PR touching the estimators.

### The Security Policy (you almost certainly do not have it — that is fine)

The FIPS 140-3 Security Policy is withheld from this repository and held privately;
[`docs/security-policy/README.md`](docs/security-policy/README.md) explains why and how to request
access. **You need it for nothing, and one setting stands in for it.** Without the document, run the test row of the gate stack above with `OXICRYPT_SECURITY_POLICY_OPTIONAL=1` exported: `claim_table_matches_policy` of `oxicrypt-drbg` compares the crate's table of entropy claims with the policy's, and fails where the document is absent unless that variable is set. The `doc-guard` tests that assert the document's statements against the
workspace skip with or without it, and `doc_guard::tests::security_policy_is_provisioned` passes with a note saying so.

That gate only *fails* if your checkout claims to have the document — `$OXICRYPT_SECURITY_POLICY` is
set, or the sibling clone directory exists — and it is not readable. In a
scripted environment, set `OXICRYPT_SECURITY_POLICY_OPTIONAL=1`: it accepts a document that is absent, and a document that is present but cannot be read still fails.

The pre-commit hook's gem-capture check works the same way: with no policy on disk it is skipped and
says so, and never blocks you on a document you cannot read.

## Private-name containment (opt-in)

Some strings must not reach a public repository and also cannot be written into one: an employer's name, a client path, an internal hostname. A pattern committed to the repo would publish the very name it exists to suppress, and would match its own source file, so it could never pass.

The `pre-push` hook therefore reads a deny-list that lives **outside version control**, in your own clone:

| | |
|---|---|
| Location | `$OXICRYPT_CONTAINMENT_DENY` if set, otherwise `containment-deny` in the common git directory (`git rev-parse --git-common-dir`, which is `.git/` in a main checkout and is shared by its worktrees) |
| Format | One extended regex per line; `#` comments and blank lines ignored |
| Absent | Never configured: the check is **skipped**, loudly, and the push proceeds. Named by `$OXICRYPT_CONTAINMENT_DENY` but missing: the push **fails**. An empty `$OXICRYPT_CONTAINMENT_DENY` counts as unset and uses the default location. A list left in a worktree's own git directory (`git rev-parse --git-dir`) by an earlier version of this command is not read: the push fails and asks for it to be moved to the common git directory |

`.git/` is never tracked, so the file needs no `.gitignore` entry and cannot be committed by accident. Nobody adopts anyone else's list, and no list is ever shared.

Create it with your editor rather than a heredoc — typing the patterns at a shell prompt puts them in `~/.bash_history`, which is one of the channels this exists to protect:

```sh
$EDITOR "$(git rev-parse --git-common-dir)/containment-deny"
```

One extended regex per line, for example `/home/yourname/` or `internal\.example\.corp`.

If you use linked worktrees, note that `git rev-parse --git-dir` resolves to `.git/worktrees/<name>`, so each worktree has its own list and a new one starts empty.

Properties worth knowing, because each exists for a reason:

- **It scans binaries.** The leak that prompted this was found in a committed `.pyc`, where no text review would have surfaced it. A scanner that skips binary files reports clean while the worst instance sits in a compiled artefact.
- **It scans the commits being pushed, not your checked-out tree.** `git push origin other:main`, and a secret added in one commit and removed in the next, both reach the remote while `HEAD` is clean.
- **It scans paths as well as content.** A private name can appear only in a filename, which a content search never sees.
- **It runs before the tag short-circuit and the stamp cache.** Both of those skip the expensive cargo gates for states that cannot have changed the build — but a state gated before you wrote your deny-list has never been checked against it. A leak check that a cache can skip is not a leak check.
- **It never prints the pattern or the matched text** — only the deny-list *line number* and the files that matched. Echoing the string would write it into scrollback, CI logs, and shell history, reproducing the leak while reporting it. Note that a matching **filename** is printed, so a path that is itself sensitive will appear.
- **An invalid regex is a hard failure, not a skip.** `git grep` exits 128 on a bad pattern, which an ordinary `if` reads as "no match" — so a typo would disable that pattern for good while the hook reported success.

The hook runs a positive control, with the same flags as the real scan, before trusting a clean result: a string known to be present must match, so a broken scanner fails loudly instead of passing silently.

When a pattern matches, the hook names the deny-list line number. To find the content locally without the hook ever echoing the string:

```sh
git grep -n -E -f <(sed -n '<LINE>p' "$(git rev-parse --git-common-dir)/containment-deny")
```

This prevents **new** leaks in what you push. It says nothing about what is already in history; that is a separate sweep.

## Pull request flow

```
1. git checkout -b <type>/<scope>     # branch from main
2. <work>
3. git push -u origin <branch>
4. gh pr create --title "..." --body-file <file>   # the template gives the headings
5. Have the diff reviewed by someone who did not write it
6. Amend each accepted finding into the commit it corrects
7. git fetch origin && git rebase origin/main   # only if main has moved
8. git push --force-with-lease        # if step 6 or step 7 rewrote a commit
9. git checkout main && git merge --ff-only <branch> && git push origin main
10. git branch -d <branch> && git push origin --delete <branch> --no-verify
```

An external contributor pushes the branch to a fork and opens the pull request from it; a
maintainer does steps 9 and 10.

**Fast-forward, never the forge's merge button.** Every commit in this repository
is SSH-signed. `gh pr merge --squash` and `--rebase` both re-create the commit
*server-side*: the signature does not survive, and `main` gains an unsigned commit.
`--merge` preserves the parents' signatures but adds a merge commit signed by
GitHub's key rather than the author's. A fast-forward leaves on `main` only commits
their author signed.

**Related commits stay separate.** A branch is one arc of work and may hold several
commits, each with a message that stands alone, because the commits are the record
on `main`. A revision asked for in review is amended into the commit it corrects
while the branch is unmerged, never added as a follow-up commit.

⚠️ **Push a rewritten branch (step 8) BEFORE the fast-forward.** Amending or
rebasing rewrites the head SHA, and GitHub marks a PR merged only when the SHA it
is tracking becomes reachable from the base. Fast-forwarding un-pushed rewritten
commits lands the content and leaves the PR to close as *abandoned* — the change
ships, the review record does not.

### PR description structure

The description tells a reviewer what they are looking at. It is short, because the
commit messages carry the detail. Use `.github/PULL_REQUEST_TEMPLATE.md`:

1. **Summary** — what the change delivers, in two or three sentences, and what breaks for a caller if anything does
2. **Why** — one or two sentences
3. **Checks** — the checks that were run, with their results, and nothing that was not run

Then one `Closes #N` line for each issue the change resolves.

There is no file-by-file account: the diff and the commit messages give it. Scope boundaries and
deferrals belong in the review thread or an issue, not in the description. State what the change
does; let the diff and the issue tracker carry what it does not.

### Code-review gate

Every PR is reviewed before it merges by someone who did not write it. Each finding is either applied or answered with a reason in the PR thread. This is the third-party review that catches what the author is too close to see.

External contributors can ask for a maintainer's review in a comment on the pull request.

## Versioning and tagging

The workspace version lives in `Cargo.toml` under `[workspace.package].version`.

### Internal builds — retired

Per-merge `vX.Y.Z.A` tags are **no longer created**. Four exist (`v0.0.0.1` … `v0.1.0.1`), all from 2026-04-27, and none since; the convention was documented for three months after it stopped being practised.

It solved a problem the project no longer has. Its stated purpose was identifying which build is newest among several internal artifacts without parsing the commit log — `git describe` answers that better and for free:

```
$ git describe --tags HEAD
vX.Y.Z-18-gc7eaabd      # 18 commits past the vX.Y.Z tag, at commit c7eaabd
```

`Cargo.toml` never carried a fourth component and still does not; semver has no place for one.

### Releases

Releases are deliberate, separate acts. **Every version literal is bumped by `scripts/bump-version.sh`, not by hand**: the script's header lists the files, and editing them individually is how they drift apart:

1. Decide the release version `X.Y.Z` per [semver](https://semver.org/). Note that `0.x` is not a lesser kind of version: cargo treats a `0.x` **minor** bump as incompatible, so the pre-1.0 track already carries the "may break you" contract that a major bump carries above 1.0.
2. On a `chore/release-X.Y.Z` branch, measure the power-up times again with the commands of [`docs/power-up-performance.md`](docs/power-up-performance.md), and bring that document's figures and its reference-platform table up to date. A self-test is narrowed only on such a measurement.
3. On the same branch, run `./scripts/bump-version.sh X.Y.Z`. It rewrites `Cargo.toml`, `docs/llm-api-manifest/llm-api.yaml`, `lama.yaml` and the manifests of the Rust examples, renames the changelog's `## [Unreleased]` heading to `## [X.Y.Z] - YYYY-MM-DD`, fails if any file still declares the old version, and lists the lines that only mention it.
4. Open the PR, merge it signature-preserving.
5. Run every gate on the release commit: start the `ci` workflow by hand on `main` (`gh workflow run ci.yml --ref main`), which narrows nothing, and run `scripts/check-kani-proofs.sh` with no argument, which checks every crate. Then run `scripts/run-fuzz.sh <target>` for each target that script lists. Run `estimators` on its own. The others may run side by side, as far as memory allows: the script states each one's limit. Continuous integration runs neither Kani nor the fuzz targets.
6. Tag the release commit on `main` `vX.Y.Z` — annotated **and signed** — then `git push origin vX.Y.Z`.
7. Approve the release workflow's run under "Review deployments". It builds and signs the release tarballs for every platform and attaches them to a draft release for the tag.
8. Download the draft's files and test them. Run `scripts/android-device-check.sh` on the Android arm64 bundle with an arm64-v8a device ([`docs/integrity-signing.md`](docs/integrity-signing.md)). Write the release notes on the draft, with one line that says the device check passed and names the device's ABI, and publish it.

Pushing the tag starts the release workflow, which refuses a tag that is not annotated, not signed by a key in `keys/allowed-signers`, not on `main`, or whose `X.Y.Z` is not the workspace version. The workflow never publishes: the files tested from the draft are the files published. Publishing to crates.io is a separate step a maintainer runs after the release: 32 of the workspace's 42 members carry `publish = true` and go to crates.io. Note that crates.io reads the version from `Cargo.toml` at publish time and never sees a git tag.

`cargo publish` verifies each crate by building its packaged copy. The `oxicrypt` crate's build script refuses to build without a signed library's fingerprint, so publish it with `OXICRYPT_LIB_OPTIONAL=1` set, which lets the verification build it without linking a library (`OXICRYPT_LIB_OPTIONAL=1 cargo publish -p oxicrypt`); without it the verification fails with the build script's refusal.

### Tag scheme summary

| Kind | Format | Cargo.toml | Pushed to crates.io |
|---|---|---|---|
| Release | `vX.Y.Z` | matches | yes (when `publish = true`) |
| Release-stabilization branch | `release/X.Y` | unchanged on the branch | no |
| ~~Internal build~~ | ~~`vX.Y.Z.A`~~ | — | retired, see above |

## Rationale

Each rule in this document is here because it captures a discipline that compounds at the project boundaries: between commits, between PRs, between releases, between maintainers. If a rule seems to slow you down, that's usually the rule doing its job — discipline is friction with a payoff. If a rule is wrong, propose a `chore/contributing-update` PR that names what changed and why.
