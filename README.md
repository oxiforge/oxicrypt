# oxicrypt

[![CI](https://github.com/oxiforge/oxicrypt/actions/workflows/ci.yml/badge.svg)](https://github.com/oxiforge/oxicrypt/actions/workflows/ci.yml)
[![integrity](https://github.com/oxiforge/oxicrypt/actions/workflows/integrity-image-probe.yml/badge.svg)](https://github.com/oxiforge/oxicrypt/actions/workflows/integrity-image-probe.yml)

Pure-Rust cryptographic module, built to FIPS 140-3 Level 1 and not yet validated.

oxicrypt implements FIPS-approved cryptographic algorithms in pure Rust
with `no_std` support, a formal module boundary, power-up self-tests, and
an ACVP test harness — targeting CAVP algorithm validation and CMVP module
validation through an accredited CST laboratory.

**Target:** FIPS 140-3 Level 1, following the current FIPS 140-3
Implementation Guidance. The IG revision and the section dates this module
reconciles against are stated once, in [`ISA.md` § Constraints](ISA.md#constraints).

**Ships three ways:** crates on crates.io for Rust, a signed, prebuilt shared
library with a C interface for seven platforms, which any language can load, and
the `oxi` command-line tool. All three are the same pure-Rust module; the
library's C interface is a thin exported layer, with no C code behind it.
Every release publishes all three: the library bundles and the CLI on the
[release page](https://github.com/oxiforge/oxicrypt/releases/latest), the
crates on crates.io.

## Quick start

Three ways in. Pick the one that matches what you want.

### Use it from Rust

There are two ways. [`examples/rust/`](examples/rust/) compares them and holds
a complete project to copy for each.

**Link the signed library (recommended).** The `oxicrypt` crate links your
program to the signed shared library of a release bundle, listed
[below](#use-the-library-from-any-language--no-rust-toolchain-needed), and
gives typed Rust over it. It contains no cryptographic code and depends on no
`oxicrypt-*` crate. The module stays in the library, which tests its own
integrity when it is initialised, so your program is never signed. Name the
project's release key when you build, and your program accepts only a library
that trusts it. In a new project (`cargo new my-app`), add the crate with
`cargo add oxicrypt` and put this in `src/main.rs`:

```rust
use oxicrypt::{Module, Profile};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let module = Module::init(Profile::Cnsa2)?;
    let digest = module.sha384(b"abc")?;
    println!("{digest:02x?}");
    Ok(())
}
```

Then, on Linux:

```bash
export OXICRYPT_LIB_DIR=<absolute path of the extracted bundle>
export OXICRYPT_LIB_FINGERPRINT=sha256:ef4ff23cd2cdd5c9aa97576f928e874b149017485b3a0e74e45aee1155f248fe
LD_LIBRARY_PATH="$OXICRYPT_LIB_DIR" cargo run
```

`LD_LIBRARY_PATH` tells the loader where the library is. The
[how-to](examples/rust/README.md#load-and-start-the-module) records the path in
your program instead, and covers macOS and Windows. A profile is the set of
algorithms the process may use, chosen once when the module starts
([table](docs/integration.md#what-the-library-is-and-is-not)). `Cnsa2` above
admits SHA-384 and not SHA-256; the how-to uses `Unrestricted`, which admits
every approved algorithm, because its first result is a SHA-256 digest.

The crate wraps part of the C functions, among them SHA-384, HKDF, PBKDF2, the
SP 800-108 KDFs, AES-256-GCM, HMAC-DRBG, ECDH and ECDSA verification on P-256
and P-384, RSA signature verification, ML-KEM-1024, ML-DSA-87, and the key
derivations and records of TLS 1.2 and 1.3.
[`oxicrypt/README.md`](oxicrypt/README.md) gives the run-time search path and
the build variables, and
[Building and signing your own module](docs/integrity-signing.md#from-rust-through-the-shared-library)
how to build and sign a library of your own for it.

**Compile the module into your program.** Take only the algorithms you need;
there is no aggregate crate to swallow whole. This takes ML-KEM, with the module,
its integrity test and the four algorithms that test uses:

```bash
cargo add oxicrypt-module oxicrypt-integrity oxicrypt-ml-kem \
    oxicrypt-sha oxicrypt-hmac oxicrypt-xof oxicrypt-ml-dsa
```

Your program starts the module, giving it the integrity test and the self-tests
of every algorithm it can reach:

```rust
fn main() -> Result<(), oxicrypt_module::Error> {
    let self_tests = [
        oxicrypt_sha::KATS,
        oxicrypt_hmac::KATS,
        oxicrypt_xof::KATS,
        oxicrypt_ml_dsa::KATS,
        oxicrypt_ml_kem::KATS,
    ]
    .concat();
    oxicrypt_module::initialize_with_tests(oxicrypt_integrity::KATS, &self_tests)?;
    println!("module started");
    Ok(())
}
```

`oxicrypt-integrity` is not optional. The module runs a pre-operational
integrity test before any algorithm will produce output: it verifies an ML-DSA-87
signature over its own image with a public key built into it. **Your program
carries no signature when it is first compiled: it runs, but the module in it
refuses to start until you sign it.** Generate a key pair once, outside your source
tree, build with its public half, and sign with its private half. Every later
`cargo build` or `cargo run` undoes the signature:

```bash
cargo install oxicrypt-integrity-sign
oxicrypt-integrity-sign --keygen ~/oxicrypt-keys        # once; prints the key's fingerprint
OXICRYPT_INTEGRITY_VERIFY_KEY=~/oxicrypt-keys/integrity-verify.pub cargo build --release
oxicrypt-integrity-sign --sign --key ~/oxicrypt-keys/integrity-signing.key target/release/my-app
codesign --force --sign - target/release/my-app   # Apple platforms only, after the line above
```

Building oxicrypt yourself and signing the result with your own key pair is a
fully supported path. The artifact is your module, and its self-test protects
it exactly as it would one signed by anyone else. The key's fingerprint,
printed by the signer and by `oxi --integrity`, tells you which key a binary
trusts. Keep the private key out of version control: anyone holding it can sign
a binary your builds accept.

Full recipe, from an empty directory to a running module:
[Building and signing your own module](docs/integrity-signing.md).

What the test covers on each executable format, and why:
[the integrity extent design record](docs/design/integrity-extent-v2.md).

### Use the library from any language — no Rust toolchain needed

Every release ships the module as a **signed, prebuilt shared library with a C
interface** for seven platforms: the pure-Rust module compiled once, exporting
plain C functions. Download the bundle for yours from the
[latest release](https://github.com/oxiforge/oxicrypt/releases/latest) and
load it from C, Python, Go, .NET, Java, Swift, Node or anything else that
can call a C function. Nothing to compile, nothing to sign.

| Platform | Bundle | Library inside |
|----------|--------|----------------|
| Linux x86_64 | `oxicrypt-ffi-<version>-linux-x86_64.tar.gz` | `liboxicrypt_ffi.so.4` |
| Linux aarch64 | `oxicrypt-ffi-<version>-linux-aarch64.tar.gz` | `liboxicrypt_ffi.so.4` |
| macOS Apple silicon | `oxicrypt-ffi-<version>-macos-aarch64.tar.gz` | `liboxicrypt_ffi.4.dylib` |
| macOS Intel | `oxicrypt-ffi-<version>-macos-x86_64.tar.gz` | `liboxicrypt_ffi.4.dylib` |
| Windows x86_64 | `oxicrypt-ffi-<version>-windows-x86_64.tar.gz` | `oxicrypt_ffi.dll` (+ `oxicrypt_ffi.dll.lib` import library, `oxicrypt_ffi.lib` static) |
| Android arm64-v8a | `oxicrypt-ffi-<version>-android-aarch64.tar.gz` | `liboxicrypt_ffi.so` |
| Android x86_64 | `oxicrypt-ffi-<version>-android-x86_64.tar.gz` | `liboxicrypt_ffi.so` |

Each bundle holds the shared library, the static library, the C header
`oxicrypt.h`, the licences, and `BUILD-PROVENANCE.txt`: the integrity
signature, the fingerprint of the release key, the commit and the CI run that
built it. A `.sha256` file sits beside every bundle.

The shared library **is the cryptographic module**: the same bytes a FIPS
140-3 validation would cover, should the module reach one. Loading it is how
oxicrypt is used from outside Rust. It verifies its own image when it starts,
so your program is never signed. That holds for the shared library only: a
program that links the static archive carries the module itself and must be
signed, which takes an archive built from source with your own key;
`BUILD-PROVENANCE.txt` gives the commands.

SHA-256 of `"abc"` from Python, with nothing installed but Python:

```python
import ctypes
lib = ctypes.CDLL("./liboxicrypt_ffi.so.4")   # macOS: liboxicrypt_ffi.4.dylib · Windows: oxicrypt_ffi.dll
lib.oxi_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint8)]
assert lib.oxi_init(0) == 0                   # power-up self-tests and the integrity test run here
out = (ctypes.c_uint8 * 32)()
assert lib.oxi_sha256(b"abc", 3, out) == 0    # any other value is an OxiResult error, and out is unwritten
print(bytes(out).hex())                       # ba7816bf…15ad
```

[`examples/python/`](examples/python/) continues from here to an ML-DSA-87 signature and an ML-KEM-1024 shared secret.

The same from C, linked against the extracted bundle directory `$DIR`:

```c
#include <stdio.h>
#include "oxicrypt.h"

int main(void) {
    if (oxi_init(0) != OXI_RESULT_OK) return 1;   /* the module refused to start */
    unsigned char out[32];
    if (oxi_sha256((const unsigned char *)"abc", 3, out) != OXI_RESULT_OK) return 1;   /* out is unwritten */
    for (int i = 0; i < 32; i++) printf("%02x", out[i]);
    printf("\n");
    return 0;
}
```

```bash
DIR=$PWD/oxicrypt-ffi-<version>-<platform>     # the extracted bundle
cc -o sha256_demo sha256_demo.c -I"$DIR" -L"$DIR" -loxicrypt_ffi -Wl,-rpath,"$DIR"
./sha256_demo
```

[`examples/c/`](examples/c/) continues from here to an ML-DSA-87 signature and an ML-KEM-1024 shared secret.

[`examples/`](examples/) holds seven such programs, in Rust, C, Python, Go,
Node.js, Java and C#, each continuing to an ML-DSA-87 signature and an ML-KEM-1024
shared secret, with the commands to build and run it against a bundle.

`oxi_init(0)` selects the unrestricted profile; `1` is CNSA 2.0. Every
function, its buffer sizes and its status codes are in the header and in
[the C ABI section](#c-abi-oxicrypt-ffi) below. To check whose key the
library trusts, run `oxicrypt-integrity-sign --verify` on it and compare the
verify-key fingerprint it prints, and the one in `BUILD-PROVENANCE.txt`, with
the project's release key
`sha256:ef4ff23cd2cdd5c9aa97576f928e874b149017485b3a0e74e45aee1155f248fe`
([`keys/release-integrity-verify.pub`](keys/release-integrity-verify.pub));
see [Release artifacts](docs/integrity-signing.md#release-artifacts).

### See it work — the CLI

The same release carries `oxi`, a command-line front end to the module, for
every platform but Android:

```bash
tar -xzf oxicrypt-cli-<version>-<platform>.tar.gz
cd oxicrypt-cli-<version>-<platform>
./oxi --integrity     # the module verifies its own image, and reports what it covered
./oxi selftest        # every self-test, named with the NIST vector it checks
```

Signed per platform, with a provenance record inside the tarball. `oxi` also
hashes, HMACs and generates random bytes — see [its README](oxi/README.md).

### Building from source

Compiling the workspace, building individual crates, running the ACVP
harness, and enabling the versioned git hooks are in
[`docs/building.md`](docs/building.md).

### Requirements

- **Rust 1.95+** (MSRV enforced in `Cargo.toml`; toolchain pinned via `rust-toolchain.toml`; workspace targets edition 2024)
- No third-party dependencies — all cryptography is pure Rust, written in-tree
- Builds on Linux, macOS, and Windows; the `no_std` core crates compile for any target with 64-bit atomics, and a module becomes operational on Linux, Android, macOS and Windows; the iOS code paths are neither built nor tested, and iOS is not supported

## Validation status

oxicrypt holds **no NIST certificate**. Three separate validations apply, at
different stages:

- **Algorithm testing (ACVP → CAVP): graded on the demo server, no
  certificate.** The harness runs sessions against NIST's ACVTS
  **demonstration** server, graded by NIST on the environment provided for
  that purpose. It does not produce a certificate: the production ACVTS is
  open only to NVLAP-accredited laboratories, and is the only route to a CAVP
  certificate.

  **The full grading record is published, not summarised:**
  [`docs/validation/ACVP-EVIDENCE.md`](docs/validation/ACVP-EVIDENCE.md) lists
  every vector set submitted for grading — **154 graded, 141 passed, 13
  failed**, across 78 distinct ACVP services and 20 algorithm families — each
  with the test session and vector set IDs NIST issued. Failures are listed
  alongside passes so the denominator is visible. The same record in
  machine-readable form is
  [`acvp-demo-evidence.json`](docs/validation/acvp-demo-evidence.json).

- **Module validation (CMVP): not submitted.** The module is built to the
  FIPS 140-3 Level 1 structure — defined cryptographic boundary, state
  machine, power-up self-tests, algorithm-profile gating — but it has not
  been submitted to a CST laboratory.

- **Entropy source (SP 800-90B → ESV): work in progress.** The module
  seeds every SP 800-90A DRBG itself: from the in-boundary SP 800-90B source
  in `oxicrypt-entropy` on an environment its assessed-environment table
  lists, and from the operating system's random generator everywhere else.
  `oxicrypt-entropy` makes no entropy claim and has not been run against
  NIST's ESV demo server.

If you want the approved algorithms implemented in pure Rust, that is what
this is. *Approved*, *vetted*, *validated* and *certified* are defined in
[`ISA.md` § Language](ISA.md#language). See the [Roadmap](#roadmap) for
sequencing.

## Algorithms

| Family | Algorithms | Standard |
|--------|-----------|----------|
| Hashing | SHA-2 (224/256/384/512/512-224/512-256), SHA-3 (224/256/384/512), SHAKE128, SHAKE256 | FIPS 180-4, FIPS 202 |
| MAC | HMAC over all 11 approved hashes, AES-CMAC (128/192/256) | FIPS 198-1, SP 800-38B |
| Symmetric | AES-128/192/256 in CBC, CTR, GCM, CCM, KW, KWP modes; XTS-AES-128/256 for storage; AES-128/256-GCM protection of TLS 1.2 and TLS 1.3 records, from Rust and from C; ECB is compiled only for testing, with the default-off `testing-interfaces` feature | FIPS 197, SP 800-38A/C/D/E/F, RFC 5288, RFC 8446 |
| DRBG | CTR_DRBG (AES-128/192/256), Hash_DRBG (SHA-256/384/512), HMAC_DRBG (SHA-256/384/512) | SP 800-90A Rev. 1 |
| KDF | SP 800-108r1 (counter/feedback/double-pipeline), SP 800-56C Rev 2 KDA-HKDF, TLS 1.2 KDF with the extended master secret (HMAC-SHA-256/384/512), TLS 1.3 KDF (HMAC-SHA-256/384), PBKDF2 | SP 800-108, SP 800-56Cr2, SP 800-132, SP 800-135r1, RFC 7627, RFC 8446 |
| SP 800-185 | cSHAKE, KMAC, TupleHash, ParallelHash (+ XOF variants) | SP 800-185 |
| RSA | RSA-2048/3072/4096 PKCS#1 v1.5 and PSS sign/verify, OAEP encrypt/decrypt, keygen with CRT + Bellcore | FIPS 186-5, SP 800-56Br2 |
| ECDSA | P-256 and P-384 sign/verify/keygen with DRBG-backed rejection sampling | FIPS 186-5 |
| ECDH | P-256 and P-384 ephemeral key generation and shared secret computation; a private key serves one agreement | SP 800-56Ar3 |
| EdDSA | Ed25519 deterministic sign/verify/keygen | RFC 8032, FIPS 186-5 §7.4, §7.6 and §7.7 |
| ML-KEM | ML-KEM-512/-768/-1024 keygen/encaps/decaps | FIPS 203 |
| ML-DSA | ML-DSA-44/-65/-87 sign/verify/keygen | FIPS 204 |
| SLH-DSA | SLH-DSA full family — SHA2 (128s/f, 192s/f, 256s/f) and SHAKE (128s/f, 192s/f, 256s/f) sign/verify/keygen | FIPS 205 |
| LMS | LMS signature verification across all 80 SP 800-208 parameter pairs (4 hash families × 5 tree heights × 4 Winternitz parameters), permitted in full under CNSA 2.0, Migration and Unrestricted and refused under CNSA 1.0 | SP 800-208 §4.1–§4.4, §8.2 (RFC 8554) |
| XMSS | XMSS signature verification (XMSS-SHA2_10_256) | SP 800-208 §8.2 (RFC 8391) |
| DH | DH-3072 key agreement and keygen (RFC 3526 Group 15) | SP 800-56Ar3, RFC 3526 |
| Integrity | ML-DSA-87 signature (FIPS 204) over the module's typed extent, every file-backed byte the loader maps, verified with a public key embedded at build time | ISO/IEC 19790:2012 §7.10.2.2 (technique CAST: IG 10.2.A) |

The self-test harness (`acvp-harness`) runs a known-answer test for every
algorithm at power-up. Its power-up self-tests include CAVP-sourced vectors (with 9 SP 800-90A §9.3
prediction-resistance DRBG KATs), plus 3 SP 800-90A §11.3 DRBG health
tests, each traceable to its published source.

## Architecture

oxicrypt is organized as a Cargo workspace with 31 crates — 18 algorithm
crates, a module crate, an SP 800-90B entropy-source crate, and 11 supporting
crates — plus tools:

```
crates/
  oxicrypt-module        State machine, algorithm-profile gating, self-test runner, comparison of secret values
  oxicrypt-integrity     Pre-operational software integrity check (§7.10.2.2)
  oxicrypt-sha           SHA-2 and SHA-3 hash families, and SHA-1 for HMAC
  oxicrypt-sha-accel     x86_64 SHA-NI SHA-256 compression, selected by the acceleration setting
  oxicrypt-keccak-accel  x86_64 AVX2 four-way Keccak-f[1600] permutation, selected by the acceleration setting
  oxicrypt-xof           SHAKE128, SHAKE256, cSHAKE, KMAC, TupleHash, ParallelHash
  oxicrypt-hmac          HMAC over all 11 approved hashes
  oxicrypt-cmac          AES-CMAC (SP 800-38B)
  oxicrypt-aes           AES block cipher and all approved modes, and AES-GCM protection of TLS 1.2 and TLS 1.3 records
  oxicrypt-aes-accel     x86_64 AES-NI block function and PCLMULQDQ GHASH multiplication, selected by the acceleration setting
  oxicrypt-drbg          CTR_DRBG, Hash_DRBG, HMAC_DRBG, each seeded by the module from the in-boundary entropy source or the operating system's generator
  oxicrypt-kdf           SP 800-108 KBKDF, HKDF, PBKDF2
  oxicrypt-tls-kdf       TLS 1.2 KDF with the extended master secret (RFC 7627) over HMAC-SHA-256/384/512 + TLS 1.3 KDF (RFC 8446 §7.1) over HMAC-SHA-256/384
  oxicrypt-rsa           RSA-2048/3072/4096 sign/verify/encrypt/decrypt/keygen with CRT + Bellcore
  oxicrypt-ecdsa         ECDSA P-256 + P-384 (FIPS 186-5)
  oxicrypt-ecdh          ECDH P-256 + P-384 (SP 800-56Ar3)
  oxicrypt-eddsa         Ed25519 (RFC 8032)
  oxicrypt-ml-kem        ML-KEM-512/-768/-1024 (FIPS 203)
  oxicrypt-ml-dsa        ML-DSA-44/-65/-87 (FIPS 204)
  oxicrypt-slh-dsa       SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f} (FIPS 205)
  oxicrypt-lms           LMS signature verification, 80 parameter pairs (SP 800-208 §8.2)
  oxicrypt-xmss          XMSS signature verification (SP 800-208 §8.2)
  oxicrypt-dh            Finite-field DH-3072 key agreement and keygen (RFC 3526 Group 15)
  oxicrypt-entropy       SP 800-90B entropy source the DRBG seed path draws from on an environment with a row in its seed table (jitter noise source, RCT/APT health tests, timer adequacy, SHA-256 conditioner; the claimed min-entropy per sample is set by the environment row)
  oxicrypt-imageread     The module's system calls: self-image reads, image path, page size, loaded-image lookup, range checks and import resolution for the integrity test; the thread id for the module's state gate
  oxicrypt-timer         Read-only CPU counter reads (serialized TSC / CNTVCT) for the entropy source
  oxicrypt-platform      The module's own platform calls: operating-system random generator, process id, and the process-aware spin cell behind the DRBG seed path
  oxicrypt-ffi           C ABI wrappers (cdylib + staticlib) with profile selection
  oxicrypt-test-vectors  Generated KAT constants from vendored NIST vectors
  oxicrypt-maxwell       Out-of-boundary SP 800-90B entropy-assessment tool (EA-parity estimators, IID battery, restart analysis)
  oxicrypt-zeroize       Volatile zeroization for sensitive security parameters

acvp-harness/           ACVP protocol handler with 83 registered algorithm handlers
benches/                Criterion benchmarks for hot paths (SHA, AES-GCM, HMAC, ECDSA, etc.)
tools/ct-validation/    dudect-style constant-time timing validation
tools/acvp-gen/         KAT constant generator from vendored vectors (Python)
tools/doc-guard/        Test-gate drift guard: doc-stated boundary/unsafe accounting vs the workspace as built
tools/oxicrypt-integrity-sign/  Generates the integrity key pair and signs a module artifact's integrity slot; published, installable with cargo install
tools/integrity-probe/  Out-of-boundary front end reporting the pre-operational integrity test's status indicator
tools/integrity-probe-so/  The same probe as a shared object, so a library verifies its own image rather than the host that loaded it
tools/quickstarts/      Compiles the quickstart examples carried in the LAMA manifest
esv-harness/            ESV protocol client for SP 800-90B entropy-source validation submissions
oxi/                    Command-line interface (crate `oxicrypt-cli`) — hash, HMAC, encrypt, generate random bytes
oxicrypt/               Rust interface (crate `oxicrypt`) to the signed C library, for programs that load the module rather than compile it in
xtask/                  Build automation: the one implementation of build-then-sign
```

`AGENTS.md` states which crates are inside the cryptographic boundary, and
`tools/doc-guard` checks that statement against the workspace: every crate
under `crates/` except `oxicrypt-ffi`, the C ABI, and `oxicrypt-maxwell`, the
entropy-assessment tool. The ACVP harness, the tools and the `oxicrypt` crate
are outside the boundary.

### Design principles

**Zero third-party dependencies in the default build.** Phase 1 requires
every line of cryptographic code in the default build to be written in-tree in
pure Rust. Dependencies are re-evaluated per-crate and must be justified in the
Security Policy before adoption; the only third-party dependency present is
gated behind a non-default, default-off performance feature and never enters the
CMVP validation-target default build graph: the `parallel` feature on the SLH-DSA and
lattice crates pulls in `rayon` for data-parallel keygen, justified in
the Security Policy (rules R75/R77/R83/R84/R85). See **Performance** below.

**`no_std` by default.** The core algorithm crates use `#![no_std]` with
`alloc` where necessary, so they compile for embedded and `wasm32` targets with
64-bit atomics. A module becomes operational on Linux, Android, macOS and
Windows, where it can record the initialising thread's id; the iOS code
paths are neither built nor tested, iOS is not supported, and on any other
target initialisation fails. The integrity crate and `oxicrypt-imageread`, the crate
through which it reads the module's own loaded image, use `std` for file I/O and
self-test orchestration; the module crate is `#![no_std]`. The parallel-capable crates
(`oxicrypt-slh-dsa`, `oxicrypt-ml-kem`, `oxicrypt-ml-dsa`) become `std` only
under their optional default-off `parallel` feature (rayon requires `std`); these crates
stay `no_std` in the default build.

**Constant-time discipline.** At Level 1, FIPS 140-3 does not require
side-channel resistance, but oxicrypt discloses its posture and actively
validates it. A dudect-style timing harness (`tools/ct-validation`) runs
Welch's t-test across twenty CSP-touching primitives. Two real timing leaks
were discovered and fixed by this harness. For the comparison of secret values,
`scripts/check-ct-eq-codegen.sh` also reads the compiled `ct_eq`.

Kani proofs, run by hand, cover single functions of AES (XTS and the TLS
records included), CMAC, the hash functions and `oxicrypt-module`, and the C
interface's checks of address ranges and of handles, not the whole module;
[`prd/aes.md`](prd/aes.md#memory-safety-and-verification),
[`prd/hash-and-hmac.md`](prd/hash-and-hmac.md#memory-safety-and-verification),
[`prd/module.md`](prd/module.md#memory-safety-and-verification),
[`prd/ecdh-ecdsa.md`](prd/ecdh-ecdsa.md#memory-safety-and-verification)
and [`prd/rsa.md`](prd/rsa.md#memory-safety-and-verification)
say what each covers and its limits. Under Miri, CI runs tests of AES and its TLS
records, CMAC, DRBG, hash, SHAKE and HMAC, of ECDSA, ECDH and RSA signature
verification, of the accelerated implementations, of the module's acceleration
setting and comparison of secret values, and of the zeroization and platform
crates. The C interface has
[fuzz targets](crates/oxicrypt-ffi/fuzz/) for its AES functions, those of the
TLS records included, its DRBG functions, its hash, HMAC and SHAKE functions,
its ECDH functions, its ECDSA and RSA verification functions, and its functions
that initialise the module, read its settings and compare secret values. The
entropy estimators of `oxicrypt-maxwell` have
[one](crates/oxicrypt-maxwell/fuzz/) too.

### Performance

**The acceleration setting.** The accelerated SHA-256 compression (SHA-NI),
four-way Keccak permutation (AVX2), AES block function (AES-NI) and GHASH
multiplication (PCLMULQDQ) are compiled into every build and are part of
the validated configuration. The module's acceleration setting, off by default,
selects them: `Acceleration::On` in Rust, or `oxi_init_accel(profile, 1)` in C,
turns it on for the life of the process. Each accelerated implementation is
self-tested at power-up and serves only after its own self-test has passed; on a
processor without its instructions the portable one runs. Results are the same
either way. No service of the library as shipped reaches the four-way
permutation.

**Performance feature.** The cargo feature below is **default-OFF,
non-validated, and byte-identical to the default build**. It exists purely for
throughput; its equivalence to the default build is argued structurally and
corroborated by KAT-on/off + determinism oracles per crate (Security Policy).

| Feature | Crate(s) | Effect | Brings in |
|---------|----------|--------|-----------|
| `parallel` | `oxicrypt-slh-dsa`, `oxicrypt-ml-kem`, `oxicrypt-ml-dsa` | `rayon` data-parallelism over independent keygen work (WOTS+ & FORS sweeps, matrix-Â expansion) | `rayon` (+ `std`) |

**Entropy-side measurements.** Conditioned-output throughput and the cost of a
full SP 800-90B assessment are recorded in
[`docs/entropy-performance.md`](docs/entropy-performance.md), with the reference
platform and the benchmarks that produce them. The headline: the two `iid_gate`
branches are more than two orders of magnitude apart, a non-IID assessment
running to tens of minutes. The IID figure is a best case rather than a typical
one — the §5.1 permutation battery exits early once its statistics are decided,
so it has no stated upper bound.

**Performance build** — enable the throughput feature in every crate that has it:

```sh
cargo build --release --features parallel
```

The feature does not turn the acceleration setting on. For accelerated SHA-256,
AES and GHASH the program initialises the module with it on: `initialize_with`
with `Acceleration::On` in Rust, or `oxi_init_accel(profile, 1)` in C.

Each crate's `parallel` feature may also be enabled individually.

**When `parallel` helps** (measured on an AMD Ryzen 7 4800H, 8c/8t; keygen,
criterion `--quick`): SLH-DSA ≈ 3.8–4.7×, ML-DSA ≈ 1.2–2.1×. It
does **not** speed up ML-KEM keygen (µs-scale matrix work — `rayon` fork/join
overhead dominates). Prefer
enabling `parallel` per-crate where it pays off rather than blanket-enabling it.

SHAKE and SHA-3 of one message have no accelerated path. The four-way
permutation speeds up four computations at once, through the batched sponge of
`oxicrypt-sha`; see the design-of-record at
[`docs/design/avx2-keccak.md`](docs/design/avx2-keccak.md).

## ACVP harness

The ACVP harness is a zero-dependency binary that processes NIST ACVP vector
sets end-to-end. It currently has 83 registered algorithm handlers covering
all test types the demo server is expected to send:

| Test type | Algorithms |
|-----------|-----------|
| AFT | All registered algorithms |
| MCT | SHA-1, SHA-2 family, SHA-3 family, AES-ECB, AES-CBC, cSHAKE-128/256, TupleHash-128/256, ParallelHash-128/256 |
| MVT | All 11 HMAC variants, KMAC-128/256, KMACXOF-128/256 |
| CTR | AES-CTR (counter-overflow/uniqueness) |
| VOT | SHAKE-128, SHAKE-256 |
| LDT | SHA-1, SHA-2 family, SHA-3 family |
| GDT | RSA SigVer, RSA SigGen |

114 ACVP round-trip tests plus 7 CAVP SHS round-trip tests check the answers
of the handlers they cover against the vendored answer fields byte-for-byte,
except that a GCM encryption must decrypt to the case's plaintext and that of
a Monte Carlo result only the entries the slice holds are compared, and
1 further test in `acvp-harness/tests/round_trip.rs` checks that a response
carries the request's `algorithm` and `revision` fields. The figures are the `#[test]` functions in
`acvp-harness/tests/round_trip.rs` and `acvp-harness/tests/shs_round_trip.rs`,
split by whether the name ends in `_round_trip`; `tools/doc-guard` recounts
them on every test run.

### Dispatching vectors

```bash
# ACVP-style JSON vectors
./target/debug/acvp-harness dispatch \
    vendor/nist/acvp-server/gen-val/json-files/SHA3-256-2.0/kat-slice.json \
    /tmp/sha3_response.json

# CAVP SHS .rsp byte vectors
./target/debug/acvp-harness dispatch-shs SHA-256 \
    vendor/nist/cavp-shs/shabytetestvectors/SHA256ShortMsg.rsp \
    /tmp/sha256_response.json
```

With `--acceleration on`, `dispatch`, `dispatch-shs` and `demo-run` compute
with the module's [acceleration setting](docs/api.md#the-acceleration-setting)
on; without it the setting is off. For each vector set they print the setting
and the accelerated implementations that served a call of the set. `dispatch`
and `dispatch-shs` print it on stdout:

```text
oxicrypt acvp-harness: acceleration=on implementations=sha-ni
```

`demo-run` prints the same pairs on stderr, after `[transport]`. `resubmit`
takes the flag too, but it replays a stored response and computes nothing: it
logs the stored run record, or that there is none for the set.

### ACVP demo-server session (end-to-end)

```bash
# Single-algorithm, single-mode session — the standard form
./target/debug/acvp-harness demo-run \
    --cert client.pem --key client.key --totp-secret <b64> \
    --algorithm ECDSA --mode sigGen

# Hardware-key (PKCS#11 / YubiKey) session — adds --pkcs11-key
./target/debug/acvp-harness demo-run \
    --cert client.pem --pkcs11-key 'pkcs11:object=...' --totp-secret <b64> \
    --algorithm ACVP-AES-CTR
```

The `demo-run` subcommand implements the full ACVP REST protocol: login
with a TOTP code, register a single algorithm/mode capability, fetch
the resulting vector sets, dispatch them through the registered handler,
submit answers, and poll for verdicts.

`--algorithm` and `--mode` scope each invocation to a single algorithm
and, where the algorithm has modes, a single one (such as keyGen or
sigVer). This matches the demo server's per-session etiquette — the documented
guidance from NIST is one vector set per session; back-to-back
multi-algo sessions trip a `/login` rate-limit on the second-plus
session, and the `--mode` filter exists to keep each session inside
that envelope. Plan multi-algorithm campaigns as a sequence of separate
`demo-run` invocations, one per algorithm/mode pair.

HTTPS with mutual TLS is provided by `curl(1)` for file-based PEM keys
(default) and OpenSSL `s_client` when a hardware key is supplied via
`--pkcs11-key` (the NIST CDN filters curl's TLS fingerprint when curl
signs CertVerify via PKCS#11; `s_client`'s handshake is accepted).
Override with `--http-backend curl|s_client` if needed. Session
transcripts stream to `acvp-session.json` (configurable with `--log`)
with incremental flush at registration and submit boundaries. The event
`vector_set_run` holds the acceleration setting and the implementations
that served each vector set.

### Submission persistence and resubmit

Long computes must survive submit failures: every `demo-run` vector set
gets a per-session directory `<sessions-dir>/<tsId>-<vsId>/` (default
`acvts-demo/sessions/`, configurable with `--sessions-dir`) holding
`prompt.json` (written at fetch), `response.json` (the exact POST body,
written after compute and **before** the first submit attempt),
`submit-status.txt` (`PENDING` → `SUBMITTED` → grader verdict or `POLL_TIMEOUT`), and
`run.json` (the acceleration setting and the implementations that served).
A second run of the same ids renames an earlier `response.json` and
`submit-status.txt` to `<name>.prev`. If the submit dies — for example on a TLS keep-alive broken pipe after a
long compute — the computed responses stay on disk in status `PENDING` and
the error names the recovery command:

```bash
# Replay the cached response.json byte-for-byte — no recompute
./target/debug/acvp-harness resubmit <tsId> <vsId> \
    --cert client.pem --key client.key --totp-secret <b64>
```

`resubmit` re-runs the cert/TOTP login (refreshing the cached
session-bound token from the directory's `token.txt`), POSTs the cached
bytes verbatim, polls the verdict, and advances `submit-status.txt`.

### Constant-time validation

```bash
# Run every target (default 100k samples each; ccm_open_invalid takes them twice, secret_eq three times)
cargo run -p ct-validation --release

# Deep-dive a specific target
cargo run -p ct-validation --release -- --samples 500000 ecdsa_p256_scalar_invert

# Fail on WARN: a WARN is re-measured once at 500k samples, and a second WARN exits 1
cargo run -p ct-validation --release -- --strict ghash
```

Verdicts: `|t| >= 5` is LEAK, `|t| >= 3` is WARN, else CLEAN. LEAK exits 1;
WARN exits 0, or 1 when it recurs under `--strict`. Full methodology and
verdict table are in §12.1 of the security policy.

A target times one primitive on two input classes, interleaved in one loop, and compares the two timing distributions with Welch's t-test. The first class is one fixed input; the second is drawn afresh on each call, as random bytes or from a set the target states. `--samples` counts both classes together. `ccm_open_invalid` runs the full sample count for each of its two shapes of malformed input, and for the second shape the drawn input is always the same. `secret_eq` compares 64-byte strings, equal against different in the first byte, different in the last byte and random, and gives a verdict for each of the three. The test runs at seven percentile crops, each cutting both classes at one value taken from the two classes pooled, and the largest `|t|` decides. Exit codes: 0 when every target is CLEAN (or WARN without `--strict`), 1 on a LEAK or a repeated WARN under `--strict`, 2 on a usage error, an unknown target or a module that did not start. The lowest samples of each class are dropped before the crops. When that or a crop leaves a class fewer than two samples, possible when `--samples` is very small, the run stops with no verdict for that target: the release binary aborts, which a Linux shell reports as 134.

The controls build with the `fixture` feature and run by name: `cargo run -p ct-validation --release --features fixture -- --strict cmac_verify_leaky` must exit 1, as must `ccm_open_invalid_leaky`, `xts_tweak_leaky`, `secret_eq_leaky`, `hmac_verify_leaky` and `tls13_open_padding_leaky`, and `-- --strict aa`, whose two classes are identical, is the baseline to read a LEAK against.

`scripts/check-ct-eq-codegen.sh <target>` reads the compiled `oxicrypt_module::ct_eq` in the static library of a release build and refuses every conditional branch but the test of the two lengths and those of its loop. It says nothing about time, and does not judge the code of `secret_eq`, which calls that function. A refusal is not by itself a leak: read the listing it prints. `--leaky` reads the control `secret_eq_leaky` instead and must exit 1. Its header gives the build commands, the branches it accepts, the exit codes and its limits. It needs `rustup component add llvm-tools`. CI runs both for each release target, and the release workflow runs the check on each library it builds.

## Documentation

**Rustdoc.** Every crate's `lib.rs` header follows a common template:
approved-services table, power-up self-tests, conditional self-tests,
sensitive security parameters, side-channel posture, and FIPS-module gating.
Build the full doc tree with:

```bash
cargo doc --workspace --no-deps
open target/doc/oxicrypt_module/index.html
```

**Security Policy (draft).** Withheld from this repository and held privately —
[`docs/security-policy/README.md`](docs/security-policy/README.md) explains why, what it
contains, and how to request access. It follows the SP 800-140Br1 Annex A section
order.

**CAVP traceability.** [`docs/cavp-mapping/`](docs/cavp-mapping/) maps every
KAT back to its published NIST source document with SHA-256 hashes of the
vendored vector files.

### Vector provenance

NIST `usnistgov/ACVP-Server` is vendored at pinned commit
`3611942ea10c070dd8bc6afec5682d56c307de8a` under `vendor/nist/` using a
slim-slice strategy — per-algorithm `kat-slice.json` files plus a
`MANIFEST.toml` carrying SHA-256 metadata and selected tgId/tcIds. A row
of `MANIFEST.toml` that names its own `commit` was cut from that commit
instead, and a file that a program `acvp-harness/tests/gen_*.rs` writes
holds this module's own answers. Each RSA row names its origin in
`source`, whatever folder its file is in: a file NIST published, vector
sets of NIST's ACVP demo server as `geomys/acvp-testdata` publishes them,
trimmed, a file of Wycheproof, or `module output`. A row with a second
origin names it in `source2`.
[`THIRD-PARTY-NOTICES.md`](vendor/nist/THIRD-PARTY-NOTICES.md) has the
terms that came with each publication and what was changed.
`PBKDF-1.0/kat-slice.json` is not issued by NIST:
`scripts/gen-kdf-vectors.py` computes it with Python's `hashlib`,
independently of the module, and its `MANIFEST.toml` row says so. The
long AES-GCM answers and the TLS 1.2 records under
`vendor/nist/independent/` are not issued by NIST either:
`scripts/gen-tls12-record-vectors.py` computes them with its own AES and
GHASH, once it has reproduced three cases of the NIST CAVP GCM set. A KAT
taken from a published example cites its source document: SP 800-38A
Appendix F, McGrew-Viega Appendix B, NIST's CMAC examples, RFC 3394 §4,
RFC 5649 §6, RFC 8448 §3, the NIST CAVP CCMVS vectors, and the ACVP-Server slim
slices. The AES single-block KATs and the CMAC KATs over a 40-byte
message cite none.

## Roadmap

**Phase 1 (complete)** — Foundation. Workspace structure, module state
machine, power-up self-test framework, core classical algorithms (SHA,
HMAC, AES, DRBG, KDF, ECDSA P-256, Ed25519, RSA-2048), ACVP harness,
integrity check, constant-time validation tooling.

**Phase 2 (complete)** — Full algorithm coverage. All 18 algorithm crates
are fully implemented: P-384 ECDSA/ECDH, RSA-3072/4096 (PKCS#1 v1.5,
PSS, OAEP, keygen with CRT + Bellcore verify-after-sign),
DH-3072 (RFC 3526 Group 15), ML-KEM-512/-768/-1024 (FIPS 203),
ML-DSA-44/-65/-87 (FIPS 204), SLH-DSA full family — SHA2 + SHAKE — (FIPS 205), LMS — verification across the SP 800-208 §4.1–§4.4 grid (80 pairs) — and XMSS
(SP 800-208). CNSA 2.0 / CNSA 1.0 / Migration algorithm-profile gating enforced
across all algorithm crates and the C ABI (`oxicrypt-ffi`). 83 ACVP
handlers, the power-up self-tests and 121 ACVP/CAVP round-trip tests, all
green at this release.

**Phase 3 (current)** — ACVP demo-server grading, gap resolution, and
preparation of the validation submission package. Status:
[Validation status](#validation-status).

**Phase 4 (next)** — CST lab engagement. CAVP algorithm certificates,
CMVP module submission, and lab review cycle.

**Phase 5 (future)** — Extensions. Performance hardening (a bitsliced
AES fallback), additional parameter sets and curves (Ed448, P-521), and
additional language bindings (Python, Go, Node).

## C ABI (`oxicrypt-ffi`)

The module exposes a C ABI for non-Rust consumers via the
`oxicrypt-ffi` crate. **You do not need to build it:** every release ships it
prebuilt and signed for seven platforms as `oxicrypt-ffi-<version>-<platform>.tar.gz`,
with the shared library, the static library, the header and a provenance
record inside. The
[Quick start](#use-the-library-from-any-language--no-rust-toolchain-needed)
has the download table and a working C and Python call; how the release
workflow builds, signs and checks each bundle is in
[Release artifacts](docs/integrity-signing.md#release-artifacts). The rest
of this section is the interface itself and how to build the library from
source.

The full design is documented in
[`docs/c-api-design.md`](docs/c-api-design.md); the cbindgen-generated
header lives at
[`crates/oxicrypt-ffi/include/oxicrypt.h`](crates/oxicrypt-ffi/include/oxicrypt.h).

All exported symbols use the `oxi_` prefix, except `lama_manifest`,
whose name is fixed by the LAMA specification. Status codes are
`OxiResult` discriminants (0 = `Ok`; non-zero values are distinct
failure modes — see `crates/oxicrypt-ffi/src/error.rs`). Each AES
mode has its own opaque key handle (`OxiAesGcmKey`, `OxiAesCcmKey`,
`OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesXtsKey`, `OxiAesKwKey` for KW and
KWP, `OxiAesCmacKey`), built from a 16-, 24- or 32-byte key, or for XTS
from the 32 or 64 bytes of its two keys, by its mode's `_key_new` and released by its `_key_free` (NULL-safe); a handle passed
to another mode's function returns `InvalidInput`. `oxi_aes_gcm_seal`
draws each 96-bit IV from a caller's DRBG handle and returns it.
`OxiAesTls13Key` and `OxiAesTls12Key` seal or open the records of one
direction of a TLS connection, from a 16- or 32-byte key. The handle holds the
sequence number and makes the IV of every record it seals from it.

A message that arrives in parts goes through a handle: `OxiHash` for the
ten SHA-2 and SHA-3 digests, `OxiHmac` for the seven HMACs, `OxiShake` for
SHAKE128 and SHAKE256. A constructor per algorithm makes it
(`oxi_sha256_new`, `oxi_hmac_sha384_new`, `oxi_shake256_new`), and it
computes one digest, one MAC or one output string: `oxi_hash_finalize` and
`oxi_hmac_finalize` end it, `oxi_hmac_verify` ends it with a check of a
received MAC instead, and `oxi_shake_squeeze` may be called again for the
next bytes. `oxi_hash_free`, `oxi_hmac_free` and `oxi_shake_free`
release it (NULL-safe).

Build the C library:

```bash
cargo build --release -p oxicrypt-ffi
# Outputs:
#   target/release/liboxicrypt_ffi.so   (cdylib — dynamic linking)
#   target/release/liboxicrypt_ffi.a    (staticlib — static linking)
```

The C interface has an ABI number, `oxi_abi_version()`, which changes only when
the interface breaks compatibility. The shared library's `SONAME` carries it
(`liboxicrypt_ffi.so.4` on Linux; on macOS the install name `@rpath/liboxicrypt_ffi.4.dylib`;
Android keeps the plain `liboxicrypt_ffi.so`, the only form an application packages),
so a program linked against it asks the loader for that file: deploy the library
under that name, with `liboxicrypt_ffi.so` as a link to it for the linker, as the
release tarballs do. `include/oxicrypt.h` defines the status codes as `OXI_RESULT_*`.

Building **from a git clone** requires symlink support in your checkout — the
crate reaches the LAMA manifest through one. See
[CONTRIBUTING.md § One-time setup](CONTRIBUTING.md#one-time-setup). This does not
apply to the crate as published on crates.io, where the file is a normal file.

Build the shared library with your public key embedded and sign it with
`oxicrypt-integrity-sign`, which writes the embedded integrity slot in place.
The module in an unsigned library refuses to start:

```bash
cargo build --release -p oxicrypt-integrity-sign
./target/release/oxicrypt-integrity-sign --keygen ~/oxicrypt-keys   # once
OXICRYPT_INTEGRITY_VERIFY_KEY=~/oxicrypt-keys/integrity-verify.pub cargo build --release -p oxicrypt-ffi
./target/release/oxicrypt-integrity-sign --sign --key ~/oxicrypt-keys/integrity-signing.key \
    --cdylib-target target/release/liboxicrypt_ffi.so
```

On Apple platforms, the library (or any binary you integrity-sign) is code
signed twice before the integrity signer and once after it. See
[`docs/integrity-signing.md`](docs/integrity-signing.md#apple-platforms-integrity-sign-then-code-sign)
for the commands.

The static archive is not signed. An archive is a build input rather
than a loadable image: the linker copies the slot into the consumer's
final binary, so a signature computed over the archive could never be
verified at runtime. A consumer linking `liboxicrypt_ffi.a` builds the archive
from source with `OXICRYPT_INTEGRITY_VERIFY_KEY` set to their own key, as
above, and signs the binary they produce. On
Linux and Android that binary must be linked with `-Wl,-z,now`: some C
compilers pass it by default and others do not, and the signer refuses a
binary linked without it.

C integration tests live at
`crates/oxicrypt-ffi/tests/c-integration/`. They run on Linux: the
Makefile links the shared library as a `.so`. It signs its own copies of
the release artifacts, so build the library with a key pair's public half and
the signer first, then pass the private half as `SIGNING_KEY`. The Makefile also
reads the public half, to check the fingerprint the library reports; it looks
for `integrity-verify.pub` beside `SIGNING_KEY`, where `--keygen` writes it, or
takes `VERIFY_KEY=<path>`:

```bash
cargo build --release -p oxicrypt-integrity-sign
./target/release/oxicrypt-integrity-sign --keygen ~/oxicrypt-keys   # once
OXICRYPT_INTEGRITY_VERIFY_KEY=~/oxicrypt-keys/integrity-verify.pub cargo build --release -p oxicrypt-ffi
make -C crates/oxicrypt-ffi/tests/c-integration SIGNING_KEY=~/oxicrypt-keys/integrity-signing.key test-cdylib
make -C crates/oxicrypt-ffi/tests/c-integration SIGNING_KEY=~/oxicrypt-keys/integrity-signing.key test-staticlib
make -C crates/oxicrypt-ffi/tests/c-integration SIGNING_KEY=~/oxicrypt-keys/integrity-signing.key test-unsigned
```

`test-unsigned` checks that `oxi_init` refuses an unsigned library and an
unsigned static executable, with a control that it succeeds against the
signed library.

The harness exercises the McGrew/Viega "GCM" reference Case 15
(AES-256) — the same vector the underlying primitive's power-up KAT
trusts — plus decrypt round-trip and tag-tamper rejection. The
companion `test_aes_modes` covers the AES-256 non-GCM mode suite
(CBC, CTR, CCM, CMAC, KW, KWP). Its CBC (SP 800-38A F.2.5), CTR
(F.5.5), CCM and KW (RFC 3394 §4.3 and §4.6) cases and its 16- and
40-byte CMAC cases use the vectors of the `oxicrypt-aes` and
`oxicrypt-cmac` self-tests. Its empty and 64-byte CMAC cases use
Examples #1 and #4 of NIST's CMAC-AES256 examples, which no self-test
runs, and its KWP cases are round trips and a tampered ciphertext.
`test_aes_xts` runs cases of NIST's `ACVP-AES-XTS` sample with a partial
last block for both key sizes and directions, and three more tests cover
the XTS key refusals, the data unit length and the data unit number.

The `oxicrypt-ffi` crate currently exposes:

| Family | Surface | Standard |
|--------|---------|----------|
| Module lifecycle | `oxi_init`, `oxi_init_accel`, `oxi_active_profile`, `oxi_active_acceleration`, `oxi_is_operational`, `oxi_implementation_count`, `oxi_implementation_info` | FIPS 140-3 |
| Comparison of secret values | `oxi_secret_eq`, for two byte strings of one length | None; not a security function |
| Hash | SHA-224/256/384/512, SHA-512/224, SHA-512/256 and SHA3-224/256/384/512, in one call (`oxi_sha256`) or through an `OxiHash` handle (`oxi_sha256_new`, `oxi_hash_update`, `oxi_hash_finalize`) | FIPS 180-4, FIPS 202 |
| HMAC | HMAC over SHA-256/384/512 and SHA3-224/256/384/512, in one call (`oxi_hmac_sha256`) or through an `OxiHmac` handle (`oxi_hmac_sha256_new`, `oxi_hmac_update`, `oxi_hmac_finalize`), and a check of a received MAC of the full length (`oxi_hmac_sha256_verify`, `oxi_hmac_verify`); keys of 14 to 65,536 bytes | FIPS 198-1 |
| SHAKE | SHAKE128/256, up to 65,536 bytes in one call (`oxi_shake128`, `oxi_shake256`) or an output of any length through an `OxiShake` handle (`oxi_shake256_new`, `oxi_shake_update`, `oxi_shake_squeeze`) | FIPS 202 §6.2 |
| AES-128/192/256 (one opaque key handle per mode) | GCM with a module-drawn IV, CCM, CBC, CTR, XTS (128 and 256 only), KW, KWP, CMAC — `oxi_aes_*` | FIPS 197, SP 800-38A/B/C/D/E/F |
| TLS records (AES-128/256-GCM) | One handle per direction that seals and opens whole records — `oxi_aes_tls13_*`, `oxi_aes_tls12_*` | RFC 8446 §5.2, RFC 5288 §3 |
| KDF | One-call HKDF, PBKDF2 and SP 800-108 counter / feedback / double-pipeline (SHA-256/384/512) + HKDF extract/expand for the TLS 1.3 key schedule (SHA-256/384; the SHA-512 pair is deprecated) + TLS 1.2 extended master secret / key expansion (SHA-256/384/512) + TLS 1.3 HKDF-Expand-Label / Derive-Secret (SHA-256/384) | SP 800-56C Rev. 2 §5, RFC 5869, SP 800-132, SP 800-108 Rev. 1, RFC 7627, RFC 5246 §6.3, RFC 8446 §7.1 |
| ECDSA | P-256 / P-384 stateless (`verify`, the deprecated `derive_public_key`, and `sign_with_k`, which refuses every call) + DRBG-driven handle (`new_generate`, `public_key`, `sign_sha*`, `free`) | FIPS 186-5, IG 10.3.A |
| EdDSA | Ed25519 sign / verify, and the deprecated seed-taking `oxi_ed25519_keygen` | RFC 8032, FIPS 186-5 §7.4, §7.6 and §7.7 |
| ECDH (opaque key handle) | P-256 / P-384 DRBG-driven keygen (`new_generate_rbg`) + `shared_secret`, which destroys the key, + `free`; the four functions on raw private keys refuse every call | SP 800-56Ar3, IG 10.3.A |
| DH | DH-3072 shared secret + DRBG-driven keygen | RFC 3526 Group 15, SP 800-56Ar3 |
| RSA (opaque key handle) | 2048/3072/4096 verify (PKCS#1 v1.5, PSS; SHA-256, SHA-384, SHA-512) + DRBG-driven keygen + sign + OAEP encrypt/decrypt + `n`/`e` accessors | FIPS 186-5, RFC 8017 |
| ML-KEM | ML-KEM-512/-768/-1024 keygen / encaps / decaps | FIPS 203 |
| ML-DSA | ML-DSA-44/-65/-87 keygen / sign / verify | FIPS 204 |
| SLH-DSA | SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f} DRBG-driven keygen (`_keygen_rbg`; the seed-taking `_keygen` is deprecated) / sign / verify | FIPS 205, IG 10.3.A |
| LMS | 82 verification entry points: `oxi_lms_verify` (LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4) + 80 per-pair `oxi_lms_<family>_m<N>_h<H>_w<W>_verify` + `oxi_lms_verify_any`, which verifies under whichever pair the public key names — byte-buffer pass-through | SP 800-208 §4.1–§4.4, §8.2, RFC 8554 |
| XMSS | XMSS-SHA2_10_256 verification — byte-buffer pass-through | SP 800-208 §8.2, RFC 8391 |
| HMAC-DRBG (opaque handle) | SHA-256 / -384 / -512 — `new`, `instantiate`, `reseed`, `generate`, `free` | SP 800-90A §10.1.2 |
| Hash-DRBG (opaque handle) | SHA-256 / -384 / -512 — same lifecycle | SP 800-90A §10.1.1 |
| CTR-DRBG (opaque handle) | AES-128 / -192 / -256 — same lifecycle, with distinct `_no_df` and `_df` derivation entry points per stage | SP 800-90A §10.2 |

Verify-style mismatches collapse to `OxiResult::TagMismatch = 22`
across every signature family (RSA, ECDSA, EdDSA, ML-DSA, SLH-DSA,
LMS, XMSS), AEAD, TLS records, KW and KWP, CMAC and HMAC, so a single
discriminant covers "well-formed-but-invalid signature/tag" everywhere a
verify result is exposed. The ECDSA and RSA functions return
`InvalidInput = 5` for an invalid public key, an `r` or `s` out of
range, or an RSA signature not below the modulus.
`oxi_secret_eq` returns `TagMismatch = 22` as well, for two strings that
differ.

Per-function signatures, parameter constraints, buffer sizes, and
the full `OxiResult` discriminant mapping live in
[`docs/llm-api-manifest/llm-api.yaml`](docs/llm-api-manifest/llm-api.yaml)
(full manifest) and the cbindgen-generated
[`crates/oxicrypt-ffi/include/oxicrypt.h`](crates/oxicrypt-ffi/include/oxicrypt.h).
The C ABI is hand-aligned with the Rust public API surface; for
algorithmic specification consult the upstream crate's rustdoc and
the security-policy `§4.8 C ABI` row.

## `oxi` CLI

A lightweight command-line tool that exposes the module's approved
services to the terminal. `oxi` runs the module's integrity test before it
does anything, so it must be signed: take it already signed from the
[releases page](https://github.com/oxiforge/oxicrypt/releases)
(`oxicrypt-cli-<version>-<platform>.tar.gz`), or build and sign it from a
checkout with `OXICRYPT_INTEGRITY_VERIFY_KEY` set:

```bash
cargo xtask sign oxicrypt-cli --release --key <dir>/integrity-signing.key
```

[`docs/integrity-signing.md`](docs/integrity-signing.md) explains the key pair
and the step. With a signed `oxi` on the path:

```bash
echo -n "abc" | oxi hash sha256                          # SHA-256 of stdin
echo -n "msg" | oxi hmac sha256 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b
oxi rand 32                                              # 32 bytes from HMAC_DRBG-SHA-256
oxi --lama                                               # the LAMA manifest

oxi ml-dsa keygen 87 --pk alice.pk --sk alice.sk
oxi ml-dsa sign 87 --sk alice.sk --sig message.sig message.txt
oxi ml-dsa verify 87 --pk alice.pk --sig message.sig message.txt

oxi ml-kem keygen 1024 --ek bob.ek --dk bob.dk
oxi ml-kem encaps 1024 --ek bob.ek --ct secret.ct        # prints the shared secret
oxi ml-kem decaps 1024 --dk bob.dk --ct secret.ct        # prints the same secret
```

- Keys, signatures and ciphertexts are raw bytes in the files you name, of the FIPS 203 and FIPS 204 sizes.
- The shared secret goes to the file named by `--ss`, or to stdout as 64 hex characters.
- `oxi ml-dsa verify` exits 5 when the signature is not valid, separate from 1 (the module failed) and 2 (bad arguments).

Every flag, the seed options, how outputs are written and every exit code are
in [`oxi/README.md`](oxi/README.md#signatures-and-key-establishment); what a
program around the module must do is in
[`docs/integration.md`](docs/integration.md).

## Runnable examples

Each algorithm crate ships a self-contained example. The AES-GCM example
lives in `oxicrypt-drbg`, because it draws its IV from a DRBG and
`oxicrypt-aes` cannot depend on `oxicrypt-drbg`:

```bash
cargo run -p oxicrypt-sha   --example sha256_hash
cargo run -p oxicrypt-hmac  --example hmac_sha256
cargo run -p oxicrypt-drbg  --example aes_gcm
cargo run -p oxicrypt-drbg  --example hmac_drbg
cargo run -p oxicrypt-ecdsa --example ecdsa_sign
cargo run -p oxicrypt-eddsa --example ed25519_sign
cargo run -p oxicrypt-ecdh  --example ecdh_p256
```

## Benchmarks

Criterion benchmarks cover the hot paths: SHA-1, SHA-2 (one-shot, and streaming
for SHA-256 and SHA-512), SHA3-256, HMAC-SHA-256 and HMAC-SHA-512, AES-256-GCM
and ECB, HMAC_DRBG-SHA-256 and Hash_DRBG-SHA-256, ECDSA P-256 and P-384
(sign/verify/keygen), Ed25519 (sign/verify), and ECDH P-256 and P-384.

```bash
# Run all benchmarks
cargo bench

# Run a specific benchmark group
cargo bench --bench hash
cargo bench --bench ecdsa
```

HTML reports are generated in `target/criterion/`.

Measured figures, with the reference platform and the command that reproduces
each, are recorded in two pages:
[`docs/power-up-performance.md`](docs/power-up-performance.md) for the time
each entry point spends on its power-up self-tests, including the integrity
test measured on a signed `oxi`, and
[`docs/entropy-performance.md`](docs/entropy-performance.md) for the entropy
source's start-up tests, conditioned-output throughput and SP 800-90B
assessment cost.

## LAMA — AI agent discovery

oxicrypt ships a [LAMA](https://github.com/lamaspec/lama) manifest so
AI coding agents can discover and correctly use the library without
hallucinating function names or missing constraints. All five discovery
vectors the specification defines are supported:

- **`lama.yaml`** at the repository root — capabilities summary for fast triage
- **`--lama` flag** on `oxi`, `acvp-harness` and `esv-harness` — the full manifest for
  the exact build, stamped with its git commit, printed before any initialisation
- **`lama_manifest()`** exported by the `oxicrypt-ffi` cdylib — the same manifest for
  C consumers, resolved as `const char *lama_manifest(void)`
- **`[package.metadata.lama]`** in every publishable crate — pointer for crates.io
  discovery, version-pinned to the release tag
- **Full manifest** at `docs/llm-api-manifest/llm-api.yaml` — every function, type,
  constraint, and pitfall

Commonly-used items are re-exported at each crate's root for natural import
paths: `use oxicrypt_sha::sha256`, `use oxicrypt_ecdsa::verify`,
`use oxicrypt_eddsa::Ed25519PrivateKey`.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or
  <http://opensource.org/licenses/MIT>)

at your option.

The third-party test vectors under `vendor/` keep their own terms.
[`vendor/nist/THIRD-PARTY-NOTICES.md`](vendor/nist/THIRD-PARTY-NOTICES.md)
prints those that came with them, and names the sources that state none.

The licences above grant rights in the code, not in the `oxicrypt`&trade; name.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual-licensed as above, without any additional terms
or conditions.
