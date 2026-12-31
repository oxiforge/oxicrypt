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

*(design-first epics — one-line pointers to their PRD under `prd/`; the entries below predate that rule and keep their `docs/design/` records.)*

- **ECDH and ECDSA on P-256 and P-384.** Requirements at [`prd/ecdh-ecdsa.md`](prd/ecdh-ecdsa.md). A first build delivers ECDH and signature verification, and a second delivers signing, key generation and key import.
- **RSA signatures and RSA-OAEP key transport at 2048, 3072 and 4096 bits.** Requirements at [`prd/rsa.md`](prd/rsa.md). A first build delivers signature verification with SHA-256, SHA-384 and SHA-512, and a second delivers key generation, key import, signing and key transport.
- **AVX2/AVX-512 Keccak** — design-of-record at [`docs/design/avx2-keccak.md`](docs/design/avx2-keccak.md). The batched sponge is in `oxicrypt-sha` and the AVX2 4-way permutation in `oxicrypt-keccak-accel`. What remains: an eight-way permutation, which is a new operation with its own portable implementation, self-tests, dispatch sites and callers ([`prd/module.md`](prd/module.md), "Adding an implementation").
- **ML-KEM and ML-DSA through key objects.** Requirements at [`prd/ml-kem-ml-dsa.md`](prd/ml-kem-ml-dsa.md): key objects checked once, ephemeral ML-KEM keys that one decapsulation consumes, import of a seed or an expanded key, hedged signing, streamed messages, self-tests of every parameter set, and the C functions with lengths and handles. It delivers the entry below for the batched matrix expansion, the two entries for these crates' digest and XOF sites, and, for these two crates, the entry for key generation into caller storage.
- **SLH-DSA through signing-key objects.** Requirements at [`prd/slh-dsa.md`](prd/slh-dsa.md): signing keys checked once, import of a private key, hedged signing, self-tests of four parameter sets, the C functions with lengths and handles, their Rust wrappers and the `oxi slh-dsa` commands. It delivers the entry below for this crate's digest and XOF sites and, for this crate, the entry for key generation into caller storage.
- **cSHAKE, KMAC, TupleHash and ParallelHash with limits and KMAC in C.** Requirements at [`prd/sp800-185.md`](prd/sp800-185.md): a 16-byte minimum for a KMAC key and 8 bytes for a tag, errors in place of panics, a state check before every output, KMAC verification inside the module, a self-test for each of the fourteen types, and KMAC functions for C callers with their Rust wrappers and the `oxi kmac` commands.
- **ML-DSA: the batched matrix expansion.** The ML-DSA review adds a self-test of the batched expansion and decides how that expansion is selected, before `accel-keccak` of `oxicrypt-ml-dsa` may be on in the validated configuration ([`prd/hash-and-hmac.md`](prd/hash-and-hmac.md), Open risk R8).
- **Accelerators outside the known list of IG 2.3.C.** The testing laboratory is asked whether the AVX2 four-way permutation and the carry-less GHASH multiplication, whose instructions the list does not name, are accelerators to claim, need a request to add them to the list, or are second implementations with nothing to claim ([`prd/module.md`](prd/module.md), Open risk R2).
- **ESV submission client (`esv-harness`)** — design-of-record at [`docs/design/esv-harness.md`](docs/design/esv-harness.md).

## Features

- **ABI 5 cutover.** One change advances `OXI_ABI_VERSION` to 5, adds `abi/v5.txt`, and removes or changes everything listed here. Each crate review adds its ABI 5 deferrals to this entry.
  - Remove the twelve deprecated seed-taking SLH-DSA key generation functions: `oxi_slh_dsa_sha2_128s_keygen`, `oxi_slh_dsa_sha2_128f_keygen`, `oxi_slh_dsa_sha2_192s_keygen`, `oxi_slh_dsa_sha2_192f_keygen`, `oxi_slh_dsa_sha2_256s_keygen`, `oxi_slh_dsa_sha2_256f_keygen`, `oxi_slh_dsa_shake_128s_keygen`, `oxi_slh_dsa_shake_128f_keygen`, `oxi_slh_dsa_shake_192s_keygen`, `oxi_slh_dsa_shake_192f_keygen`, `oxi_slh_dsa_shake_256s_keygen`, `oxi_slh_dsa_shake_256f_keygen`.
  - Remove the 36 further SLH-DSA functions that [`prd/slh-dsa.md`](prd/slh-dsa.md) deprecates: for each of the twelve parameter sets, from `sha2_128s` to `shake_256f`, `oxi_slh_dsa_sha2_128s_keygen_rbg`, `oxi_slh_dsa_sha2_128s_sign` and `oxi_slh_dsa_sha2_128s_verify`, the last of them `oxi_slh_dsa_shake_256f_verify`.
  - Remove the 24 ML-KEM and ML-DSA functions that [`prd/ml-kem-ml-dsa.md`](prd/ml-kem-ml-dsa.md) deprecates: for each of 512, 768 and 1024, `oxi_ml_kem_512_keygen_rbg`, `oxi_ml_kem_512_expand_key`, `oxi_ml_kem_512_encapsulate_rbg` and `oxi_ml_kem_512_decapsulate`, and for each of 44, 65 and 87, `oxi_ml_dsa_44_keygen_rbg`, `oxi_ml_dsa_44_expand_key`, `oxi_ml_dsa_44_sign` and `oxi_ml_dsa_44_verify`.
  - Remove `oxi_ed25519_keygen`.
  - Remove `oxi_ecdsa_p256_sign_with_k`, `oxi_ecdsa_p384_sign_with_k`, `oxi_ecdh_p256_generate_keypair`, `oxi_ecdh_p384_generate_keypair`, `oxi_ecdh_p256_compute_shared_secret` and `oxi_ecdh_p384_compute_shared_secret`. Until then they compute nothing and refuse every call.
  - Remove `oxi_ecdsa_p256_derive_public_key` and `oxi_ecdsa_p384_derive_public_key`.
  - Remove `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`, and the deprecated `oxicrypt-kdf` functions behind them. Until then they derive nothing and return `AlgorithmRestricted` on every call.
  - Remove the 45 typed DRBG handle functions: `_new`, `_instantiate_from_module`, `_reseed_from_module`, `_generate` (`_generate_df` for CTR_DRBG) and `_free` for `oxi_hmac_drbg_{sha256,sha384,sha512}`, `oxi_hash_drbg_{sha256,sha384,sha512}` and `oxi_ctr_drbg_{aes128,aes192,aes256}`. The 14 ECDSA, DH and RSA functions that take an `OxiHmacDrbgSha256` gain forms that take an `OxiDrbg` first, each in its own family's review.
- **Memory-safety evidence for every algorithm family.** Each family's PRD covers four checks: a `// SAFETY:` comment on every `unsafe` block, Kani proofs of the pointer, length and overlap checks at the C interface, a fuzz target over the family's exported C functions, and Miri over the tests it can run. The DRBGs are first. When every family is covered, `clippy::undocumented_unsafe_blocks` becomes a workspace lint and `clippy::missing_safety_doc` is enforced in `oxicrypt-ffi`.
- **A limit on `unsafe` in the cryptographic boundary.** `doc-guard` already checks which crates inside the boundary may contain `unsafe`. A recorded count for each of those crates, checked the same way, makes any increase a reviewed change.
- **Typed Rust wrappers for every exported function in the `oxicrypt` crate.** High priority. The
  `oxicrypt` crate is the Rust interface to the signed shared library: a program that uses it runs
  the validated module instead of compiling the module's crates into itself. The crate declares all
  435 exported C functions and offers a safe, typed Rust function for part of them. A Rust program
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
  paths exist; each aarch64 path arrives by the steps of "Adding an implementation" in
  [`prd/module.md`](prd/module.md), which include a CI job on an aarch64 runner — becomes an
  issue once the runner exists.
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
- **Digests and MACs written into caller storage in the remaining crates.** [`prd/hash-and-hmac.md`](prd/hash-and-hmac.md) adds forms of every hash, HMAC and SHAKE function that write into storage the caller owns and can zeroize, and moves key derivation, the DRBGs and the integrity test to them. Each crate below moves in the review of its own family, and its line is removed then.
  - `oxicrypt-entropy`: the conditioned-seed digest (`pipeline.rs:234`).
  - `oxicrypt-eddsa`: the Ed25519 digest sites (`ed25519.rs:81`, `:100`, `:111`).
  - `oxicrypt-ecdsa`: the ECDSA digest sites (`hash_message_to_scalar` in `p256_ecdsa.rs` and `p384_ecdsa.rs`).
  - `oxicrypt-rsa`: the RSA digest sites of signing, OAEP and the pairwise consistency test (`sha256_digest` in `pkcs1_v15.rs` and `mgf1_sha256` in `pss.rs`).
  - `oxicrypt-ml-kem`: its digest and XOF sites, and its calls of the hidden squeeze forms that return nothing, which move to a squeeze that returns `Result`.
  - `oxicrypt-ml-dsa`: its digest and XOF sites, and its calls of the hidden squeeze forms that return nothing, which move to a squeeze that returns `Result`.
  - `oxicrypt-slh-dsa`: its digest and XOF sites, and its calls of the hidden squeeze forms that return nothing, which move to a squeeze that returns `Result`.
  - `oxicrypt-lms`: its digest sites.
  - `oxicrypt-xmss`: its digest sites.
  - Remove the by-value `finalize` and `finalize_with` of the hash types in the release that follows the last of these moves.
  - Remove the hidden squeeze forms that return nothing (`Shake128::squeeze_with`, `Shake256::squeeze_with`, `Sponge4::squeeze_4`) in the same release. Until then a call out of order on one of them puts the module in its error state, because the form has no error to return.
