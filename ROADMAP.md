# Roadmap — oxicrypt

Forward-looking work that is **not yet a deliverable**. Concrete, scoped work lives in
[GitHub Issues](https://github.com/oxiforge/oxicrypt/issues) (with `tier:` labels); release
history lives in git tags + `CHANGELOG.md`. This file holds only what is still upstream of an
issue — no status, no history. When an item is decomposed into actionable work it **becomes a
GitHub issue and is removed from here**.

## Ideas

*(speculative.)*

- **Module-side pieces for post-quantum disk encryption.** The data path of disk encryption, AES-256 in XTS mode (SP 800-38E), is already quantum-resistant; what is not is the key plumbing around the volume key: wrapping it toward a recovery or key-management service, and the integrity of the volume header. One module service would cover it: an ML-KEM-based wrap of a volume key. The on-disk format, the kernel or driver integration and the key-management protocol are a separate project.
- **Deductive verification of one primitive.** Verus proves that a Rust function meets a written specification for every input, where Kani checks inputs up to a bound. A pilot on one small, self-contained primitive would show what the proof costs to write and maintain. It follows the Kani work under Features.

## Designs

*(design-first epics — one-line pointers to their PRD under `prd/`; the first two entries below predate that rule and keep their `docs/design/` records.)*

- **AVX2/AVX-512 Keccak** — tracked in [#110](https://github.com/oxiforge/oxicrypt/issues/110); design-of-record at [`docs/design/avx2-keccak.md`](docs/design/avx2-keccak.md).
- **ESV submission client (`esv-harness`)** — design-of-record at [`docs/design/esv-harness.md`](docs/design/esv-harness.md).
- **DRBG family against SP 800-90A and the Implementation Guidance** — input handling, reseeding, self-tests, seeding and the C handles; PRD at [`prd/drbg.md`](prd/drbg.md).
- **AES family against SP 800-38A to 38F and the Implementation Guidance** — the module state check before output, failed encryptions, CCM failures, key construction, KWP lengths, the C order of checks and, last, AES-XTS; PRD at [`prd/aes.md`](prd/aes.md).
- **Key derivation in its approved domain** — HKDF, SP 800-108 and PBKDF2 refusals, identifiers, state re-check and C functions; PRD at [`prd/key-derivation-approved-services.md`](prd/key-derivation-approved-services.md).

## Features

- **ABI 5 cutover.** One change advances `OXI_ABI_VERSION` to 5, adds `abi/v5.txt`, and removes or changes everything listed here. Each crate review adds its ABI 5 deferrals to this entry.
  - Remove the twelve deprecated seed-taking SLH-DSA key generation functions: `oxi_slh_dsa_sha2_128s_keygen`, `oxi_slh_dsa_sha2_128f_keygen`, `oxi_slh_dsa_sha2_192s_keygen`, `oxi_slh_dsa_sha2_192f_keygen`, `oxi_slh_dsa_sha2_256s_keygen`, `oxi_slh_dsa_sha2_256f_keygen`, `oxi_slh_dsa_shake_128s_keygen`, `oxi_slh_dsa_shake_128f_keygen`, `oxi_slh_dsa_shake_192s_keygen`, `oxi_slh_dsa_shake_192f_keygen`, `oxi_slh_dsa_shake_256s_keygen`, `oxi_slh_dsa_shake_256f_keygen`.
  - Remove `oxi_ed25519_keygen`.
  - Remove `oxi_ecdsa_p256_sign_with_k` and `oxi_ecdsa_p384_sign_with_k`.
  - Remove `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`, and the deprecated `oxicrypt-kdf` functions behind them. Until then they derive nothing and return `AlgorithmRestricted` on every call.
  - Remove the 45 typed DRBG handle functions: `_new`, `_instantiate_from_module`, `_reseed_from_module`, `_generate` (`_generate_df` for CTR_DRBG) and `_free` for `oxi_hmac_drbg_{sha256,sha384,sha512}`, `oxi_hash_drbg_{sha256,sha384,sha512}` and `oxi_ctr_drbg_{aes128,aes192,aes256}`. The 16 ECDSA, ECDH, DH and RSA functions that take an `OxiHmacDrbgSha256` gain forms that take an `OxiDrbg` first, each in its own family's review.
- **Memory-safety evidence for every algorithm family.** Each family's PRD covers four checks: a `// SAFETY:` comment on every `unsafe` block, Kani proofs of the pointer, length and overlap checks at the C interface, a fuzz target over the family's exported C functions, and Miri over the tests it can run. The DRBGs are first. When every family is covered, `clippy::undocumented_unsafe_blocks` becomes a workspace lint and `clippy::missing_safety_doc` is enforced in `oxicrypt-ffi`.
- **A limit on `unsafe` in the cryptographic boundary.** `doc-guard` already checks which crates inside the boundary may contain `unsafe`. A recorded count for each of those crates, checked the same way, makes any increase a reviewed change.
- **Typed Rust wrappers for every exported function in the `oxicrypt` crate.** High priority. The
  `oxicrypt` crate is the Rust interface to the signed shared library: a program that uses it runs
  the validated module instead of compiling the module's crates into itself. The crate declares all
  358 exported C functions and offers a safe, typed Rust function for part of them. A Rust program
  reaches the rest only by building the `oxicrypt-*` crates in, and that program is not the
  validated module. With a wrapper for each exported function, the whole module is usable from safe
  Rust through the signed library, which decides whether a Rust project that needs the validated
  module can adopt it. The work adds no symbol to the library and changes nothing inside the
  cryptographic boundary. Wrappers arrive with each change that adds or alters an exported
  function, family by family; this entry is the functions no such change has reached.
- **Validate the estimator suite against real collected entropy data.** Parity for the
  SP 800-90B §6.3 estimators is proven against the reference tool's bundled datasets; before the
  suite's numbers back a live assessment it should also be exercised on real collected entropy
  (a source's own samples). Becomes one or more issues once scoped.
- **ARMv8 crypto-extension paths (SHA-Ext + AES-Ext).** The x86 SHA-NI / AES-NI acceleration
  paths exist; the aarch64 equivalents are pending an aarch64 CI runner — becomes an issue once
  the runner exists.
- **PKCS#11 provider crate (`oxicrypt-pkcs11`).** Deployment-surface work so oxicrypt can serve
  as a drop-in for HSM-offload integrations; becomes an issue when scoped.
- **AWS-LC interop test suite.** Run AWS-LC clients against oxicrypt and vice versa to flag
  conformance gaps; becomes an issue when scoped.
- **Supply-chain advisory integration.** `cargo audit` / RustSec hooks with FIPS-aware triage.
- **ARM SVE2 SIMD paths.** Lower priority; pick up when the first ARM customer asks.
- **Key generation that writes the key pair into caller-provided storage.** `keygen` in
  `oxicrypt-ml-kem`, `oxicrypt-ml-dsa` and `oxicrypt-slh-dsa` returns the key pair by value, so the
  compiler may leave copies of the private key in stack slots the crate does not zeroize. A form that
  writes into zeroizing storage the caller passes removes the copies made by the return. It changes
  the public Rust signature of all three crates, so it starts with a PRD covering the three together.
- **Report which test put the module in its error state.** `oxicrypt_module::enter_error_state`
  receives a reason from each of its callers. Stored and exposed through a query in Rust and C, it
  tells an operator which self-test or pairwise consistency test failed, beside the result code
  the failing call already returns.
- **Zeroize block copies and the message schedule in `oxicrypt-sha`.** The streaming types zeroize their
  state and buffer on drop. `update` and finalization also copy each block into a local, and the
  portable compression builds a message schedule from it. Neither is zeroized. Zeroizing both covers the
  hash layer under every caller that hashes a secret: HMAC, the DRBGs, ML-DSA, ML-KEM and SLH-DSA,
  whose standard asks that intermediate data be destroyed (FIPS 205 §3.1). It sits in the inner
  loop of every hash, so it starts with a PRD and a benchmark.
