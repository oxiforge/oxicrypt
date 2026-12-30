# Building oxicrypt

This document covers how to compile oxicrypt from source, the supported
platforms and toolchains, and the build options relevant to FIPS 140-3
validation.

## Prerequisites

oxicrypt requires **Rust 1.95 or later**. Install it via
[rustup](https://rustup.rs/):

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

No other build tools or system libraries are required. oxicrypt has zero
third-party dependencies — all cryptographic code is pure Rust, written
in-tree.

## Installing the git hooks

Enable the versioned hooks on a fresh clone. This activates the pre-commit
doc-sync guard that keeps `docs/llm-api-manifest/llm-api.yaml` in step with the
public API, and the pre-push gate suite:

```bash
git config core.hooksPath scripts/git-hooks
```

The hooks live under `scripts/git-hooks/` so they are reviewable in PRs rather
than hidden in each contributor's `.git/hooks/`.

## Compiling the workspace

```bash
git clone https://github.com/oxiforge/oxicrypt.git
cd oxicrypt
cargo build --workspace
```

This builds all 18 algorithm crates, the ACVP harness, and the
constant-time validation tool in debug mode.

### Release builds

```bash
cargo build --workspace --release
```

The release profile uses `opt-level = 3`, `codegen-units = 1` and
`lto = false`. The software integrity self-test
does not depend on reproducible output: each artifact is signed after it is
linked and verified against its own signature, so two builds that differ in
their bytes each verify against their own signature.

### Building individual crates

```bash
# Just the SHA crate
cargo build -p oxicrypt-sha

# Just the module crate
cargo build -p oxicrypt-module

# The ACVP harness
cargo build -p acvp-harness
```

## Supported platforms

oxicrypt is a software-only module. The core algorithm crates
(`oxicrypt-sha`, `oxicrypt-aes`, `oxicrypt-hmac`, etc.) are `no_std` and
build on any Rust target, and so does the module crate (`oxicrypt-module`).
The module compiles there but cannot become operational: on a target that
gives it no operating-system thread id (anything but Linux, Android, Darwin and
Windows), initialisation fails with `SelfTestFailed` naming
`oxicrypt_module::THREAD_ID_CHECK` and the module latches `Error`. The
integrity crate uses `std` for reading the module's own image.

### Tested configurations

| OS | Architecture | Rust toolchain | Status |
|----|-------------|---------------|--------|
| Ubuntu 22.04 | x86_64 | stable 1.95+ | Primary CI |
| macOS 14+ | aarch64 | stable 1.95+ | Tested |
| Windows 11 | x86_64 | stable 1.95+ | Tested |

Additional platforms can be declared as vendor-affirmed operational
environments. The certificate,
once issued, will list the exact tested configurations.

### Cross-compilation

The `no_std` algorithm crates cross-compile to any Rust target:

```bash
# ARM embedded (no_std)
rustup target add thumbv7em-none-eabihf
cargo build -p oxicrypt-sha --target thumbv7em-none-eabihf

# WebAssembly
rustup target add wasm32-unknown-unknown
cargo build -p oxicrypt-sha --target wasm32-unknown-unknown
```

The integrity crate requires `std` and is not available on `no_std`-only
targets.

## Running tests

The suite needs the toolchain, Python 3, Bash with awk and, on Linux, binutils.

- **The signed library.** The `oxicrypt` crate links it from `OXICRYPT_LIB_DIR`, and
  `scripts/bindings-fixture.sh` builds one on Linux. The commands below set `OXICRYPT_LIB_OPTIONAL=1` with no
  library directory, which leaves out the tests that link the library.
- **The SP 800-90B reference datasets,** which are public. Without them, a test of one dataset skips,
  and the tests that every dataset was compared fail and name what is missing.
  `OXICRYPT_EA_DATA_OPTIONAL=1` turns those failures into warnings, and the run then proves nothing
  about parity with the reference implementation (see [`../CONTRIBUTING.md`](../CONTRIBUTING.md)).
- **The Security Policy** is withheld. The `doc-guard` tests that read it skip where it is absent.
  `claim_table_matches_policy` of `oxicrypt-drbg` compares the crate's table of entropy claims with
  the policy's, and fails where the document is absent unless `OXICRYPT_SECURITY_POLICY_OPTIONAL=1`
  is set (see [`security-policy/README.md`](security-policy/README.md)).

```bash
# The test suite. The three post-quantum crates run on their own: cargo unifies
# a feature across a workspace build, so their compile_fail doctests pass only
# per package. OXICRYPT_SECURITY_POLICY_OPTIONAL=1 is for a checkout without the
# Security Policy: leave it out where the document is present.
OXICRYPT_LIB_OPTIONAL=1 OXICRYPT_SECURITY_POLICY_OPTIONAL=1 cargo test --workspace --exclude oxicrypt-ml-dsa --exclude oxicrypt-ml-kem --exclude oxicrypt-slh-dsa
cargo test -p oxicrypt-ml-dsa -p oxicrypt-ml-kem -p oxicrypt-slh-dsa
cargo test -p oxicrypt-ml-dsa -p oxicrypt-ml-kem -p oxicrypt-slh-dsa --features testing-interfaces --tests

# ACVP round-trip tests only
cargo test -p acvp-harness

# Individual crate tests
cargo test -p oxicrypt-sha
```

The workspace test suite includes 114 ACVP round-trip tests, 7 CAVP SHS
round-trip tests, an ACVP envelope test, and unit tests across all algorithm
crates.

## Linting

oxicrypt enforces strict linting rules appropriate for a cryptographic
module:

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

Key lint policies (configured in the workspace `Cargo.toml`):

- `clippy::pedantic` enabled globally
- `clippy::indexing_slicing` denied (prevents unchecked array indexing)
- `clippy::unwrap_used` and `clippy::expect_used` denied
- `clippy::panic` denied
- `clippy::arithmetic_side_effects` warned (side-channel hygiene)
- `unsafe_op_in_unsafe_fn` denied

## Software integrity signing

The module runs a pre-operational integrity test, and an artifact that links it
must be signed before it can become operational. The whole procedure — what to
assemble, when to sign, and what to do in test binaries that cannot be signed —
is in [`integrity-signing.md`](integrity-signing.md).

In short: generate a key pair once, outside the source tree, build the
artifact that will ship with the public half embedded, then sign it with the
private half after any stripping or compression.

```bash
cargo build --release -p oxicrypt-integrity-sign
./target/release/oxicrypt-integrity-sign --keygen ~/oxicrypt-keys
OXICRYPT_INTEGRITY_VERIFY_KEY=~/oxicrypt-keys/integrity-verify.pub cargo build --release -p acvp-harness
./target/release/oxicrypt-integrity-sign --sign --key ~/oxicrypt-keys/integrity-signing.key target/release/acvp-harness
```

On Apple platforms the artifact needs its own link settings and is code
signed both before and after the integrity signer, with `--reserved-against`
naming a reference code signed with the final identity and options. On Apple
silicon the operating system refuses a binary whose code signature is stale.
The section linked below gives the order and the link settings.

`cargo xtask sign <package> --key <signing key> --release` builds and signs in
one step, and code signs as well on an Apple target, with
`OXICRYPT_INTEGRITY_VERIFY_KEY` naming the public half; run it without
arguments to see the link settings each format needs. The full rule, including
iOS, is in
[`integrity-signing.md`](integrity-signing.md#apple-platforms-integrity-sign-then-code-sign).

## Generating rustdoc

```bash
cargo doc --workspace --no-deps
open target/doc/oxicrypt_module/index.html
```

Every crate's documentation follows a common template covering approved
services, power-up self-tests, sensitive security parameters, and
side-channel posture.

## Constant-time validation

```bash
# Every CSP-touching target (default 100k samples each; ccm_open_invalid takes them twice, secret_eq three times)
cargo run -p ct-validation --release

# Deep-dive a specific target
cargo run -p ct-validation --release -- --samples 500000 ecdsa_p256_scalar_invert

# Fail on WARN: a WARN is re-measured once at 500k samples, and a second WARN exits 1
cargo run -p ct-validation --release -- --strict ghash
```

A target times one primitive on two input classes, interleaved in one loop, and compares the two timing distributions with Welch's t-test. The first class is one fixed input; the second is drawn afresh on each call, as random bytes or from a set the target states. `--samples` counts both classes together. `ccm_open_invalid` runs the full sample count for each of its two shapes of malformed input, and for the second shape the drawn input is always the same. `secret_eq` compares 64-byte strings, equal against different in the first byte, different in the last byte and random, and gives a verdict for each of the three. The test runs at seven percentile crops, each cutting both classes at one value taken from the two classes pooled, and the largest `|t|` decides. Exit codes: 0 when every target is CLEAN (or WARN without `--strict`), 1 on a LEAK or a repeated WARN under `--strict`, 2 on a usage error, an unknown target or a module that did not start. The lowest samples of each class are dropped before the crops. When that or a crop leaves a class fewer than two samples, possible when `--samples` is very small, the run stops with no verdict for that target: the release binary aborts, which a Linux shell reports as 134.

The controls build with the `fixture` feature and run by name: `cargo run -p ct-validation --release --features fixture -- --strict cmac_verify_leaky` must exit 1, as must `ccm_open_invalid_leaky`, `xts_tweak_leaky`, `secret_eq_leaky`, `hmac_verify_leaky` and `tls13_open_padding_leaky`, and `-- --strict aa`, whose two classes are identical, is the baseline to read a LEAK against.

`scripts/check-ct-eq-codegen.sh <target>` reads the compiled `oxicrypt_module::ct_eq` in the static library of a release build and refuses every conditional branch but the test of the two lengths and those of its loop. It says nothing about time, and does not judge the code of `secret_eq`, which calls that function. A refusal is not by itself a leak: read the listing it prints. `--leaky` reads the control `secret_eq_leaky` instead and must exit 1. Its header gives the build commands, the branches it accepts, the exit codes and its limits. It needs `rustup component add llvm-tools`. CI runs both for each release target, and the release workflow runs the check on each library it builds.

The Security Policy holds the full methodology and verdict table;
[`security-policy/README.md`](security-policy/README.md) explains how to
request it.

## Directory structure

```
oxicrypt/
  Cargo.toml              Workspace root
  crates/                 15 algorithm and infrastructure crates
  acvp-harness/           ACVP vector dispatch and round-trip tests
  tools/
    ct-validation/        Constant-time timing harness
    acvp-gen/             KAT constant generator
  vendor/nist/            Vendored NIST test vectors (pinned commit)
  docs/
    security-policy/      Explains where the Security Policy lives (withheld)
    cavp-mapping/         CAVP vector traceability documents
```
