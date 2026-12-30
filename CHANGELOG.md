# Changelog

All notable changes to **oxicrypt** are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Release tags.** From 0.2.0 on, each release is tagged `vX.Y.Z`, and from 0.22.0 on each
> is also published to crates.io. 0.1.0 is tagged `v0.1.0.1` and folds in the `v0.0.0.A`
> internal-build tags before it.

## [Unreleased]

### Added

- Added a module-wide acceleration setting, off by default, fixed with the algorithm profile by the first initialisation in a process. With it on, SHA-224, SHA-256 and everything built on them use the x86-64 SHA extensions, `Sponge4` uses AVX2, AES in every mode uses the x86-64 AES instructions, and GCM multiplies with PCLMULQDQ, each on a processor that has the instructions and, for AVX2, an operating system that has enabled its registers. Results are the same under either setting.
- `oxicrypt_sha::IMPLEMENTATIONS` lists the accelerated and the portable implementation of the SHA-256 compression and of the four-way Keccak permutation, and `oxicrypt_aes::IMPLEMENTATIONS` those of the AES block function and of the GHASH multiplication. The `KATS` of each crate has a self-test of each, which runs at power-up where the processor can run that implementation; a mismatch fails the initialisation.
- `oxicrypt-module` has `Acceleration`, `initialize_with`, `acceleration()`, `Implementation`, `ImplementationStatus` and `implementation_status()`.
- `oxicrypt_module::secret_eq` compares two secret byte strings without stopping at the first difference, in every profile while the module is operational. It is not an approved security function, and it does not hide the lengths of the strings.
- The C functions `oxi_init_accel`, `oxi_active_acceleration`, `oxi_implementation_count` and `oxi_implementation_info`; `OXI_ABI_VERSION` stays 4.
- The C function `oxi_secret_eq` compares two secret byte strings of one length and returns `0` when they are equal and `TagMismatch = 22` when they differ. The code also stands for a verification that failed. `OXI_ABI_VERSION` stays 4.
- `Module::secret_eq` in the `oxicrypt` crate compares two secret byte strings and returns `Ok(true)` or `Ok(false)`; slices of different lengths are `Ok(false)`.
- The `oxicrypt` crate has `Acceleration`, `ImplementationInfo`, `ImplementationStatus`, `Module::init_with`, `Module::init_unpinned_with`, `Module::profile`, `Module::acceleration` and `Module::implementations`.
- `oxicrypt-zeroize` has `zeroize_m128` and `zeroize_m256` on x86-64.
- `oxicrypt-sha` has `finalize_into` on the ten SHA-2 and SHA-3 types and a one-shot `*_into` function for each, which write the digest into the caller's array only on success. Use the by-value forms for public input only.
- `Hmac::finalize_into` in `oxicrypt-hmac` consumes the object and writes the whole MAC into the caller's array.
- `Hmac::verify` in `oxicrypt-hmac` checks a received MAC of the full length, with the comparison made inside the module. It returns `MacError::Mismatch` for a wrong MAC and `MacError::Module` when the module refuses the call.
- `Tls13RecordKey` in `oxicrypt-aes` seals and opens whole TLS 1.3 records from Rust, under AES-128-GCM or AES-256-GCM, and builds each IV from its IV value and a sequence number it holds itself. It returns `KeyExhausted` after 23,726,566 sealed records, after a seal that fails once it has taken its number, and after a received record whose tag does not verify or that verifies and holds no content type. For a server that rejects early data, `set_open_key_skipping` sets a key that tolerates a bounded number of bytes whose tags do not verify, until a record opens.
- `Tls12RecordKey` in `oxicrypt-aes` seals and opens whole TLS 1.2 records from Rust, under AES-128-GCM or AES-256-GCM. A seal uses the 4-byte salt and the key's own sequence number as the IV, and writes the number into the record as its explicit nonce. The key returns `KeyExhausted` after 23,726,566 sealed records, after a seal that fails once it has taken its number, and after a received record whose tag does not verify.
- Added `OxiAesTls13Key` and `OxiAesTls12Key` to the C interface, with twelve functions that seal and open whole TLS 1.3 and TLS 1.2 records under AES-128-GCM or AES-256-GCM without the caller building a record's IV. `OXI_ABI_VERSION` stays 4.
- Four power-up self-tests, a seal and an open of one record for each TLS version, under AES-128-GCM for TLS 1.3 and AES-256-GCM for TLS 1.2. Every program that runs `oxicrypt_aes::KATS`, the C library included, runs them each time it starts. `oxi selftest` lists them in the group `aes`.
- `oxicrypt-xof` has `shake128_into` and `shake256_into`, and `into_reader` on `Shake128` and `Shake256`, which returns a `Shake128Reader` or `Shake256Reader` that can only squeeze.
- `oxicrypt-module`, `oxicrypt-sha`, `oxicrypt-hmac`, `oxicrypt-sha-accel`, `oxicrypt-keccak-accel` and `oxicrypt-aes-accel` have the cargo feature `fault-injection`, default off, for tests.
- C handles that take a message in parts: `OxiHash` for the ten SHA-2 and SHA-3 digests, `OxiHmac` for the seven HMACs and `OxiShake` for SHAKE128 and SHAKE256, with a constructor per algorithm (`oxi_sha256_new`, `oxi_hmac_sha256_new`, `oxi_shake128_new`), `_update`, `_finalize` or `oxi_shake_squeeze`, and `_free`.
- C functions that check a received HMAC of the full length: a one-call `oxi_hmac_<hash>_verify` for each of the seven HMACs, and `oxi_hmac_verify` on an `OxiHmac` handle. They return `0` for the right MAC and `TagMismatch = 22` for a wrong one, and never return the MAC they compute. `OXI_ABI_VERSION` stays 4.
- `oxi_shake128` and `oxi_shake256` write up to 65,536 bytes of SHAKE output in one call. `OXI_ABI_VERSION` stays 4.
- The `oxicrypt` crate adds to `Module` the methods `sha224`, `sha512`, `sha512_224`, `sha512_256` and `sha3_224` to `sha3_512`, an `_into` form of all ten digests, `hmac_sha256` to `hmac_sha3_512`, `shake128`, `shake256`, and `hash`, `hmac` and `shake`, which return a `Hash`, `Hmac` or `Shake`. A method that writes into the caller's storage zeroizes it on every error.
- A program that uses the `oxicrypt` crate can check a received HMAC of the full length in one call with `Module::hmac_sha256_verify`, or the method of any of the other six hashes, and check that of a message fed in parts with `Hmac::verify`.
- A program that uses the `oxicrypt` crate can seal and open whole TLS 1.3 and TLS 1.2 records under AES-128-GCM or AES-256-GCM, with the new key types `AesTls13Key` and `AesTls12Key`. `Module::aes_tls13_seal_key` and `Module::aes_tls13_open_key` make a key for one direction, `Module::aes_tls13_seal` and `Module::aes_tls13_open` take it for each record, and `Module::aes_tls13_records_left` returns how many records it has left. The five `aes_tls12_*` methods do the same for TLS 1.2.
- Added ECDH private-key handles to the C interface, `OxiEcdhP256PrivateKey` and `OxiEcdhP384PrivateKey`, with `oxi_ecdh_<curve>_private_key_new_generate_rbg`, which takes an `OxiDrbg`, `oxi_ecdh_<curve>_private_key_shared_secret` and `oxi_ecdh_<curve>_private_key_free`, where `<curve>` is `p256` or `p384`. The private key stays inside the library. Once the shared-secret call accepts a handle, it destroys the key whatever it returns, and sets the caller's pointer to NULL. `OXI_ABI_VERSION` stays 4.
- Added ECDH on P-256 and P-384 to the `oxicrypt` crate. `Module::ecdh_p256_generate` and `Module::ecdh_p384_generate` return a public key and the new type `EcdhP256PrivateKey` or `EcdhP384PrivateKey`, whose `ecdh_shared_secret` consumes the key and returns the new type `EcdhP256SharedSecret` or `EcdhP384SharedSecret`, zeroized on drop.
- Added ECDSA verification on P-256 with SHA-256 and on P-384 with SHA-384 to the `oxicrypt` crate, as `Module::ecdsa_p256_verify` and `Module::ecdsa_p384_verify`. They return `Error::SignatureInvalid` only for a signature that does not verify, and `Error::InvalidInput` for an invalid public key or an `r` or `s` out of range.
- Added `ecdsa_p256_signature_from_der`, `ecdsa_p256_signature_to_der` and their P-384 forms to the `oxicrypt` crate, which convert between a raw ECDSA signature and the DER encoding that TLS and certificates carry. Reading returns `Error::InvalidInput` for any but the shortest encoding.
- Added the module `ecdh` to `oxicrypt-ecdsa`, which holds the ECDH implementation. `oxicrypt-ecdh` offers the same items.
- Added the cargo feature `testing-interfaces`, default off, to `oxicrypt-ecdh` and `oxicrypt-ecdsa`, for algorithm testing.
- Added `Debug` to `EcdsaP256PrivateKey` and `EcdsaP384PrivateKey` in `oxicrypt-ecdsa`, which prints the type name alone.
- Added `EcdsaP384PrivateKey` to the root of `oxicrypt-ecdsa`.
- Added RSA signature verification with SHA-384 and SHA-512 to `oxicrypt-rsa`, beside SHA-256, for PKCS #1 v1.5 and PSS at 2048, 3072 and 4096 bits. The functions are `pkcs1_v15_verify_2048`, `pss_verify_2048` and the same for `_3072` and `_4096`, and the new type `RsaHash` selects the hash.
- Added three power-up self-tests to `oxicrypt-rsa`, one at each of 2048, 3072 and 4096 bits, which accept a known signature and refuse it with one bit changed. Every program that runs `oxicrypt_rsa::KATS`, the C library included, runs them each time it starts.
- Added RSA signature verification with SHA-384 and SHA-512 to the C interface, beside SHA-256, as `oxi_rsa_pkcs1_v15_verify_<bits>_<hash>` and `oxi_rsa_pss_verify_<bits>_<hash>`, where `<bits>` is `2048`, `3072` or `4096` and `<hash>` is `sha384` or `sha512`. They take the same arguments and return the same codes as the SHA-256 functions. `OXI_ABI_VERSION` stays 4.
- Added RSA signature verification to the `oxicrypt` crate, as `Module::rsa_pkcs1_v15_verify_2048`, `Module::rsa_pss_verify_2048` and the same for `_3072` and `_4096`, with the new type `RsaHash` to select SHA-256, SHA-384 or SHA-512. They return `Error::SignatureInvalid` only for a signature that does not verify, and `Error::InvalidInput` for an invalid modulus or exponent or a signature not below the modulus.
- Added the cargo feature `testing-interfaces`, default off, to `oxicrypt-rsa`, for algorithm testing.
- Added SHA2-384 and SHA2-512, beside SHA2-256, to the RSA signature verification that the ACVP harness registers and answers, at each modulus size.
- The ACVP harness takes `--acceleration off|on`, default off. For each vector set it computes, it reports the setting and the accelerated implementations that served it; a demo-server session also records them in its transcript and in `run.json` in the vector set's directory.

### Changed

- **Breaking:** the cargo features `accel-sha` and `accel-keccak` of `oxicrypt-sha` and `accel-aes` of `oxicrypt-aes` are removed, and a build that names one fails. The accelerated code is in every build; a program that relied on a feature runs portable code until it initialises with the acceleration setting on and with that crate's `KATS` among the self-tests. `accel-keccak` of `oxicrypt-ml-dsa` remains, and its batched matrix expansion uses AVX2 only with the setting on. Remove the three features from your `Cargo.toml`.
- **Breaking:** `sha256_compress_available` and `sha256_compress` of `oxicrypt-sha-accel` are replaced by `sha_ni::available` and `sha_ni::compress256`, and `keccak_f1600_x4_available` and `keccak_f1600_x4` of `oxicrypt-keccak-accel` by `avx2::available` and `avx2::permute_x4`. Each of the two that compute returns `false` until that implementation's self-test has passed in the process, as it does at a power-up that runs `oxicrypt_sha::KATS`.
- **Breaking:** in `oxicrypt-aes-accel`, `aes_block_available`, `encrypt_block` and `decrypt_block` are replaced by `aes_ni::available`, `aes_ni::encrypt_block` and `aes_ni::decrypt_block`, and `ghash_available` and `ghash_mul` by `pclmul::available` and `pclmul::ghash_mul`. The three that compute return `false` until that implementation's self-test has passed in the process, as it does at a power-up that runs `oxicrypt_aes::KATS`.
- Added zeroization of the working values of each accelerated implementation. Copies the compiler makes in processor registers or on the stack are not zeroized. The three accelerated crates now depend on `oxicrypt-zeroize`.
- `oxicrypt-module` now depends on `oxicrypt-zeroize` and `oxicrypt-platform`, and `oxicrypt-aes` on `oxicrypt-platform`.
- **Breaking:** the `oxicrypt` crate requires a library that exports `oxi_init_accel`; 0.28.0 does not. Link the library of this release.
- **Breaking:** `Module::init` and `Module::init_unpinned` request acceleration off and return `Error::AccelerationMismatch` when the library is already initialised with it on. Use `Module::init_with` or `Module::init_unpinned_with` to request it on.
- **Breaking:** `sha1` and `Sha1::new` return `Error::AlgorithmRestricted` in every profile, `Sha1::finalize` is removed, and the unrestricted profile no longer admits `Service::Sha1`. HMAC-SHA-1 and the key derivation over it remain available. Hash with a SHA-2 or SHA-3 function.
- **Breaking:** `oxi hash sha1` prints the module's refusal and exits with code 1. `oxi hmac sha1` still computes HMAC-SHA-1. Use `oxi hash` with a SHA-2 or SHA-3 function.
- **Breaking:** `Sponge::squeeze` in `oxicrypt-sha` returns `Result<(), Error>`. Use the output only on `Ok(())`.
- **Breaking:** `Sha3` compiles only for the rate and digest length of a SHA-3 function, and `Sponge<RATE>` and `Sponge4<RATE>` only for a rate that is a multiple of 8 from 8 to 192. Change a type that names another rate or length to one of these.
- **Breaking:** outside the operational and self-test states, `update` on a hash or XOF object, `finalize` on a SHAKE object, `Sponge::absorb` and `Sponge4::absorb_4` zeroize the object, and it gives no output: its output call returns an error, or zeros from `Sponge4::squeeze_4`. Check the result of the output call, and after `Sponge4::squeeze_4` the module state.
- **Breaking:** the output calls that return no `Result`, `Sponge4::squeeze_4` and the hidden `_with` forms, fill their output with zeros and put the module in its error state for a call out of order or on a refused object. Check the module state before you use the output of one.
- **Breaking:** `Sponge4::absorb_4` and `Sponge4::squeeze_4` refuse slices of unequal length in every build, and `squeeze_4` then also puts the module in its error state. In 0.28.0 only a debug build checked.
- **Breaking:** a SHA-2 message past its length bound, 2^61 − 1 bytes for SHA-224 and SHA-256 and 2^64 − 1 for the SHA-512 family, returns `Error::InvalidInput`. `Hmac::finalize_into` returns it for an HMAC message past the bound of its hash, SHA-1 having that of SHA-256, less the one block the key takes. Use the SHA-512 family or SHA-3 for a longer message.
- **Breaking:** the output calls of the hash, HMAC and SHAKE types return `Error::NotOperational`, and no output, when the module fails during the computation. Use an output only when its call returns `Ok`.
- **Breaking:** `Hmac::new` returns `Error::InvalidInput` for a key under 14 bytes or over 65,536 bytes. The seven `oxi_hmac_sha*` functions return `InvalidInput = 5` for one, and `oxi hmac` exits with code 1. Use a key of 14 to 65,536 bytes.
- **Breaking:** the 17 C digest and HMAC functions return `InvalidInput = 5`, where they returned `NullPointer = 10`, for a NULL data pointer with a non-zero length, and report any NULL output or key pointer before it. The seven HMAC functions return `NullPointer = 10` for a NULL key pointer whatever `key_len` is. Code that tests for one of these two codes must test for the new one.
- **Breaking:** the same 17 functions return `InvalidInput = 5` for an output that shares a byte with an input, so a digest or MAC can no longer be written over its message or key, and for a range that passes the end of the address space. Pass an output buffer apart from every input.
- **Breaking:** `oxi_sha224`, `oxi_sha256` and `oxi_hmac_sha256` return `InvalidInput = 5` for a message past the length bound. Use the SHA-384, SHA-512 or SHA-3 functions for a longer message.
- **Breaking:** `Hmac::finalize` and the hidden `Hmac::finalize_with` are removed. `Hmac::finalize_into`, which consumes the object, replaces `finalize`, and each MAC needs its own `Hmac::new`.
- **Breaking:** outside the operational and self-test states, `update` on an `Hmac` zeroizes the object, and its output call returns an error. Check the result of the output call.
- **Breaking:** `BlockHash` in `oxicrypt-hmac`, a hidden trait, is sealed, loses `Clone` and `block_finalize`, and gains `block_empty`, `block_refusal`, `block_refuse`, `block_finalize_into` and `block_finalize_in_place`. `prf_finalize` of the hidden trait `PrfHmac` in `oxicrypt-kdf` takes the object by value and writes the MAC into the caller's array. Use the public types of the two crates, not these traits.
- **Breaking:** in `oxicrypt-test-vectors`, the 33 root constants `HMAC_*_KEY`, `HMAC_*_MSG` and `HMAC_*_MAC_PREFIX` of the eleven HMACs (SHA-1, SHA-2, SHA-3) are removed; use `hmac_casts::HMAC_*_KEY`, `_MSG` and `_MAC`, with 14-byte keys, 32-byte messages and full-length MACs. The eleven `SHA*_MSG` and `SHA*_MD` pairs and `SHAKE128_MSG`, `SHAKE128_OUT`, `SHAKE256_MSG` and `SHAKE256_OUT` hold new vectors, with longer messages and 512-byte SHAKE outputs, so array types that name the old lengths no longer compile.
- Added zeroization of the MACs that `oxicrypt-kdf`, `oxicrypt-tls-kdf`, HMAC_DRBG and the C functions `oxi_hmac_sha*` compute internally.
- The power-up self-test of each HMAC function uses a 14-byte key and compares the whole MAC, with a vector computed independently of the module. The SHAKE128 and SHAKE256 self-tests run NIST's 1600-bit FIPS 202 examples, with 512 bytes of output. The self-test names say so.
- `oxicrypt-sha` zeroizes, in its portable code, the message schedule, the working variables and each buffered block of the hash functions, and the scratch arrays of the Keccak permutation.
- The power-up self-test of each hash function runs a NIST vector longer than one block (for SHA-3, than its rate), fed in two updates, and each self-test name gives its vector.
- `oxi selftest` runs the XOF self-tests before the HMAC self-tests.
- `oxicrypt-xof` zeroizes the block buffer of ParallelHash after each block, on a refused call and on drop, and the inner digest of each block.
- The C digest and HMAC functions compute into a buffer that is zeroized on return. The C header lists every code each of them returns, in the order it checks. It also names the codes it left out in 0.28.0 for `oxi_init` and for the instantiate, reseed and generate functions of `oxi_hmac_drbg_sha256`.
- `docs/llm-api-manifest/llm-api.yaml` has an entry with its errors for each public hash, HMAC and SHAKE function, in Rust and in C.
- The Python and C examples in the README check the code `oxi_sha256` returns.
- `HashAlg::digest_parts` in `oxicrypt-drbg` returns `Error::NotOperational`, and no digest, when the module fails during the computation.
- **Breaking:** the `oxicrypt` crate's build refuses a relative `OXICRYPT_LIB_DIR` and shows the path it would have read. Set an absolute path.
- The `oxicrypt` crate's build says, when it refuses for want of `OXICRYPT_LIB_FINGERPRINT`, where the project publishes its release key's fingerprint, and a build without `OXICRYPT_LIB_DIR` that links the library warns that the variable is not set (cargo shows a crates.io dependency's warning only with `-vv`).
- The ACVP harness registers large-data tests of 1, 2, 4 and 8 GiB for SHA-1, SHA-2 and SHA-3. Its HMAC registrations offer keys of 112 bits or more, and each function's full MAC length only.
- **Breaking:** `Service` in `oxicrypt-module` gains `Aes128GcmTls13 = 78`, `Aes128GcmTls12 = 79`, `Aes256GcmTls13 = 88` and `Aes256GcmTls12 = 89`, which identify AES-GCM protection of TLS records. A `match` that lists every variant needs all four. The CNSA profiles admit the two AES-256 ones only.
- **Breaking:** P-256 and P-384 key generation and signing, and the import of an ECDSA key with `from_bytes`, return `Error::Rbg(RbgError::OutputRejected)`, where they returned `Error::InvalidInput`, when the random bit generator gives 64 unusable outputs in a row. The C functions return the new code `RbgOutputRejected = 35`, where they returned `InvalidInput = 5`, and the `oxicrypt` crate has `Error::RbgOutputRejected` for it. `OXI_ABI_VERSION` stays 4. Handle the new error, and stop using that generator.
- **Breaking:** `RbgError` in `oxicrypt-module` gains `OutputRejected`. A `match` that lists every variant needs it.
- **Breaking:** P-256 and P-384 private keys and per-message secrets are one more than the random bit generator's output, as SP 800-56A Rev. 3 §5.6.1.2.2 prints the method; in 0.28.0 they were the output itself. The same generator output gives another key than in 0.28.0.
- The text of `Error::TagMismatch` in the `oxicrypt` crate is "authentication tag or MAC did not verify".
- **Breaking:** Made the modules `p256_field`, `p256_scalar`, `p256_point`, `p384_field`, `p384_scalar` and `p384_point` of `oxicrypt-ecdsa` private. Use the key types, `verify` and `derive_public_key`.
- **Breaking:** Removed the public functions `derive_public_key_internal`, `sign_with_k_internal`, `sample_scalar_internal`, `generate_p256_internal` and `generate_p384_internal` from `oxicrypt-ecdsa`. Use `derive_public_key`, and `generate`, `sign_sha256` or `sign_sha384` of the key types.
- **Breaking:** Removed the module `p384_stub` from `oxicrypt-ecdsa`. In place of its `keygen`, `sign` and `verify`, use `EcdsaP384PrivateKey::generate`, `EcdsaP384PrivateKey::sign_sha384` and `p384_ecdsa::verify`.
- **Breaking:** Moved `sign_with_k`, `verify_internal` and the key accessor `private_scalar` of `oxicrypt-ecdsa` behind the cargo feature `testing-interfaces`, default off. Sign with `sign_sha256` or `sign_sha384` of the key types.
- **Breaking:** Changed three functions of `oxicrypt-ecdsa` that need `testing-interfaces`: `sign_with_k` has no profile check, `verify_internal` returns `Result<(), SignatureError>`, where it returned `Result<bool, Error>`, and `private_scalar` returns a copy of the key, where it returned a reference. Match on the result of `verify_internal`, and zeroize the copy after use.
- **Breaking:** Removed `Clone` from `EcdsaP256PrivateKey` and `EcdsaP384PrivateKey` in `oxicrypt-ecdsa`; borrow or move the key instead.
- Added zeroization of P-256 and P-384 field elements, scalars and points when they are dropped, and of the arrays their arithmetic works in. Values the compiler keeps in processor registers, or spills from them to the stack, are not zeroized.
- Added the computation of `n·Q`, the last step of full public-key validation, to ECDH and ECDSA verification on P-256 and P-384. The accepted keys are the same, and each call takes longer.
- **Breaking:** Changed `p256_ecdsa::verify` and `p384_ecdsa::verify` in `oxicrypt-ecdsa` to return `Result<(), SignatureError>`, where they returned `Result<bool, Error>`. Replace `if verify(..)?` by a `match` on the result, and accept a signature only on `Ok(())`.
- **Breaking:** Changed `p256_ecdsa::verify` and `p384_ecdsa::verify` in `oxicrypt-ecdsa` to return `Err(SignatureError::Mismatch)`, where they returned `Ok(false)`, for a signature that does not verify.
- **Breaking:** Changed `p256_ecdsa::verify` and `p384_ecdsa::verify` in `oxicrypt-ecdsa` to return `Err(SignatureError::Module(Error::InvalidInput))`, where they returned `Ok(false)`, for an invalid public key or an `r` or `s` out of range.
- **Breaking:** Changed `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` to return `InvalidInput = 5`, where they returned `TagMismatch = 22`, for an invalid public key or an `r` or `s` out of range. Accept a signature only on `0`; code that tests for `22` alone must test for `5` too.
- **Breaking:** Changed `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` to return `InvalidInput = 5`, where they returned `NullPointer = 10`, for a NULL message pointer with a non-zero length. Code that tests for `10` in this case must test for `5`.
- **Breaking:** Changed `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` to report a NULL public key or signature before any other error, so a NULL signature with a message length above `SIZE_MAX / 2` returns `NullPointer = 10`, where it returned `InvalidInput = 5`. Code that tests for `5` in this case must test for `10`.
- **Breaking:** Changed `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify` to return `InvalidInput = 5` for a public key, message or signature that runs past the end of the address space. Pass lengths and pointers that lie in one allocation.
- **Breaking:** Changed ECDSA P-256 signing and verification, in Rust and in C, to refuse a message longer than 2^61 − 1 bytes with `InvalidInput`. In 0.28.0 such a message was hashed to a wrong digest. Use ECDSA P-384, which hashes with SHA-384, for a message of that length.
- Changed `p256_ecdsa::verify` and `p384_ecdsa::verify` in `oxicrypt-ecdsa`, and the C functions `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify`, to return `NotOperational` in place of their answer when the module fails during the call.
- **Breaking:** Changed `generate_keypair_p256` and `generate_keypair_p384` in `oxicrypt-ecdh` to return the private key as `EcdhP256PrivateKey` or `EcdhP384PrivateKey`. The types give no access to the bytes, cannot be made from bytes, are not `Clone`, and are zeroized on drop. Keep the key in its type and pass it to the shared-secret function.
- **Breaking:** Changed `compute_shared_secret_p256` and `compute_shared_secret_p384` in `oxicrypt-ecdh` to take that private key by value, so a key serves one agreement, and to return the shared secret as `SharedSecretP256` or `SharedSecretP384`, which is zeroized on drop; read it with `as_bytes()`.
- **Breaking:** Removed `generate_keypair_p256_internal` and `generate_keypair_p384_internal` from `oxicrypt-ecdh`, and put `compute_shared_secret_p256_internal` and `compute_shared_secret_p384_internal` behind the cargo feature `testing-interfaces`. Use the functions of the same names without `_internal`.
- **Breaking:** Changed `oxi_ecdh_p256_generate_keypair`, `oxi_ecdh_p384_generate_keypair`, `oxi_ecdh_p256_compute_shared_secret` and `oxi_ecdh_p384_compute_shared_secret` to compute nothing and return `AlgorithmRestricted = 6` under every profile, once their pointer and module state checks pass. The ECDH key handles replace them.
- **Breaking:** Changed `oxi_ecdsa_p256_sign_with_k` and `oxi_ecdsa_p384_sign_with_k` to sign nothing and return `AlgorithmRestricted = 6` under every profile, once their pointer and module state checks pass. The ECDSA key handles replace them.
- Changed ECDH key generation on P-256 and P-384 to validate its new public key in full as a separate test, before the pairwise consistency test. A failure returns `ConditionalTestFailed` with the reason `ECDH P-256 public-key validation` or `ECDH P-384 public-key validation`, and puts the module in its error state.
- Changed `compute_shared_secret_p256` and `compute_shared_secret_p384` in `oxicrypt-ecdh` to return `NotOperational` in place of their answer when the module fails during the call.
- **Breaking:** Removed `rsa_pkcs1_v15_verify_2048_sha256` and `rsa_pss_verify_2048_sha256` from `oxicrypt-rsa`, `pkcs1_v15_verify` and `pss_verify` from its modules `rsa3072` and `rsa4096`, and the four `_verify_` functions of `rsa_3072_4096_stub`. Use `pkcs1_v15_verify_<bits>` and `pss_verify_<bits>` with `RsaHash::Sha256`.
- **Breaking:** Changed the answers of RSA signature verification in `oxicrypt-rsa`. The new functions return `Err(SignatureError::Mismatch)`, where the old ones returned `Err(Error::InvalidInput)`, for a signature that does not verify, and `Err(SignatureError::Module(error))` for a refusal, with `Error::InvalidInput` for an invalid modulus or exponent, a signature not below the modulus or a message longer than the hash accepts. Match on `SignatureError`, and accept a signature only on `Ok(())`.
- **Breaking:** Removed `pkcs1_v15_verify_internal` and `pss_verify_internal` from the modules `rsa3072` and `rsa4096` of `oxicrypt-rsa`, and `ct_eq` from its module `pkcs1_v15`. Use `pkcs1_v15_verify_<bits>` and `pss_verify_<bits>`, and `oxicrypt_module::secret_eq` to compare secrets.
- **Breaking:** Changed RSA signature verification, in Rust and in C, to refuse a public exponent that is even or below 65537. In 0.28.0 a signature under such a key, 3 included, could verify. The C functions return `InvalidInput = 5` for one. Use a key whose exponent is odd and at least 65537.
- **Breaking:** Changed the six C functions `oxi_rsa_pkcs1_v15_verify_<bits>_sha256` and `oxi_rsa_pss_verify_<bits>_sha256` to return `InvalidInput = 5`, where they returned `TagMismatch = 22`, for an invalid modulus or a signature that is not below the modulus. Accept a signature only on `0`; code that tests for `22` alone must test for `5` too.
- **Breaking:** Changed the same six functions to return `InvalidInput = 5`, where they returned `NullPointer = 10`, for a NULL message pointer with a non-zero length. Code that tests for `10` in this case must test for `5`.
- **Breaking:** Changed the same six functions to report a NULL modulus or signature before any other error, so a NULL signature with a message length above `SIZE_MAX / 2` returns `NullPointer = 10`, where it returned `InvalidInput = 5`. Code that tests for `5` in this case must test for `10`.
- **Breaking:** Changed the same six functions to return `InvalidInput = 5` for a modulus, message or signature that runs past the end of the address space. Pass lengths and pointers that lie in one allocation.
- **Breaking:** Changed RSA signature verification, in Rust and in C, to refuse a message longer than its hash accepts, which is 2^61 − 1 bytes for SHA-256. In 0.28.0 such a message was hashed to a wrong digest, and a signature over that digest could verify. The C functions return `InvalidInput = 5` for one. Use signatures over SHA-384 or SHA-512 for a message of that length.
- Changed RSA signature verification, in Rust and in C, to return `NotOperational` in place of its answer when the module fails during the call.
- **Breaking:** Changed CNSA 1.0 and Migration to admit RSA signature verification with SHA-384 alone, at 3072 and 4096 bits; in 0.28.0 they admitted SHA-256 at those sizes. The four C functions for those sizes that verify with SHA-256 return `AlgorithmRestricted = 6` under both profiles. The new functions `oxi_rsa_pkcs1_v15_verify_<bits>_sha384` and `oxi_rsa_pss_verify_<bits>_sha384` serve both, where `<bits>` is `3072` or `4096`.
- **Breaking:** Renamed the six RSA verification services of `Service` in `oxicrypt-module` to name their hash, so `RsaPssVerify2048` is `RsaPssVerify2048Sha256`. The text each prints as also ends in the hash, such as `RSA-PSS-Verify-2048 (SHA-256)`. Their values are unchanged. Use the new names.
- **Breaking:** Added twelve RSA verification services with SHA-384 and SHA-512 to `Service` in `oxicrypt-module`, 156 to 159, 166 to 169 and 176 to 179. A `match` that lists every variant needs them.
- Changed the ACVP harness to stop with an error, where it reported `testPassed: false`, when the module refuses an RSA signature verification for a reason other than its inputs.

### Deprecated

- `oxi_ecdh_p256_generate_keypair` and `oxi_ecdh_p384_generate_keypair`, which generate nothing. Use `oxi_ecdh_p256_private_key_new_generate_rbg` and `oxi_ecdh_p384_private_key_new_generate_rbg`. They are removed at ABI 5.
- `oxi_ecdh_p256_compute_shared_secret` and `oxi_ecdh_p384_compute_shared_secret`, which compute nothing. Use `oxi_ecdh_p256_private_key_shared_secret` and `oxi_ecdh_p384_private_key_shared_secret`. They are removed at ABI 5.
- `oxi_ecdsa_p256_derive_public_key` and `oxi_ecdsa_p384_derive_public_key`, which take the private key as bytes. They have no replacement in this release and are removed at ABI 5.

### Fixed

- Corrected RSA-2048 PSS signing with a salt from the random bit generator (`RsaPrivateKey2048::sign_pss_sha256`, C `oxi_rsa_2048_sign_pss_sha256`): a key that holds Chinese Remainder Theorem (CRT) values signs with them, and a signature that does not verify under the public key is refused with `InvalidInput`. Releases through 0.28.0 signed with the private exponent `d` and returned the signature unchecked.
- Hardened the range check of a P-256 or P-384 private key or per-message secret, as a best effort to keep its steps the same for every value below the group order. In 0.28.0 the number of steps of the P-384 check can depend on the value.
- Corrected the crate description of `oxicrypt-ecdsa` to name P-256 and P-384, the curves it implements.
- Corrected initialisation in a child process forked while another thread ran the self-tests: it returns `Error::AlreadyFailed` at once, in C `NotOperational = 1`, and leaves the child's module in its error state. In 0.28.0 the call never returned.
- Stopped `oxicrypt-keccak-accel` from using AVX2 where the operating system or hypervisor has left the 256-bit registers disabled. In releases through 0.28.0, a build with `accel-keccak` stopped there with an illegal-instruction fault when the four-way permutation ran; it now runs the portable one.
- Refused a SHAKE, SP 800-185 or sponge call made out of order in every build, with `Error::InvalidInput` where the call returns a `Result`; release builds through 0.28.0 returned wrong bytes and reported success.
- Corrected reuse of an `Hmac`: in every release through 0.28.0, a second `finalize` on one object, with or without another `update`, returned a value that is not the HMAC of the data. `finalize_into` consumes the object, so such a call no longer compiles.
- Corrected the message length that SHA-384, SHA-512, SHA-512/224 and SHA-512/256 write into the padding: releases through 0.28.0 returned a wrong digest for a message of 2^61 bytes or more, and a wrong MAC for an HMAC message from 128 bytes less.
- The ACVP harness hides every PIN in a hardware-token key address that it prints on standard error. In 0.28.0, when the address held a PIN and a PIN file was also given, the file's PIN was printed in clear.
- Corrected the ACVP harness to refuse an RSA signature verification group that sets `conformance` (randomized messages), or a PSS group that asks for a salt length other than the hash's or a mask function other than MGF1. In 0.28.0 it ignored these fields and gave a verdict.
- Corrected the documentation of the DH-3072 shared secret and of the TLS 1.2 key derivation, in Rust and in C, to say that a TLS 1.2 caller strips the leading zero bytes of the shared secret before it passes it as the pre-master secret (RFC 5246 §8.1.2).
- Corrected the texts of `InvalidPayloadLength` and `LengthMismatch`, in `oxicrypt-aes` and in the `oxicrypt` crate, which now name each cause with the action that fixes it. In 0.28.0 an empty CBC input gave a text about a payload that is too long, and a KW input under 16 bytes, an empty KWP plaintext or an XTS input of the wrong length gave one about buffer lengths. The text of `KeyExhausted`, in `oxicrypt-module` and in the `oxicrypt` crate, now also covers a TLS record key closed by an earlier failure, and in the `oxicrypt` crate it also says to establish a new key.

## [0.28.0] - 2026-12-20

### Added

- `oxi_slh_dsa_<set>_keygen_rbg(rbg, pk_out, sk_out)` for each of the twelve SLH-DSA parameter sets generates a key pair from an `OxiDrbg` handle, and returns `RbgTooWeak = 31` for a DRBG below `8n` bits of strength. `OXI_ABI_VERSION` stays 4.
- SLH-DSA key generation runs a pairwise consistency test, checking the public half held in the private key against the public key, in Rust and in C. On failure it writes nothing, returns `ConditionalTestFailed = 3` and puts the module in its error state.
- `oxicrypt-slh-dsa` zeroizes the buffers of key generation, signing and verification (FIPS 205 §3.1), which costs about 5 to 8 percent more time on SHA2-128f and SHA2-256s.
- `oxicrypt-slh-dsa` has two cargo features, both default off and enabled by no shipped build: `testing-interfaces`, which compiles `keygen_internal` and `sign_internal`, and `fault-injection`, which compiles the `seam` module that makes the next pairwise consistency test fail.
- `scripts/check-slh-dsa-pct-call.sh <liboxicrypt_ffi.so>` checks that each of the twelve `oxi_slh_dsa_<set>_keygen_rbg` functions in an x86-64 release library calls the pairwise consistency comparison and branches on its result.
- `oxi_tls12_extended_master_secret_sha{256,384,512}` and `oxi_tls12_key_expansion_sha{256,384,512}` are six new C functions for the TLS 1.2 KDF. Key expansion returns `OutputTooLong = 12` for a `key_block_len` above 256, and the extended master secret returns `InvalidInput = 5` for a `pre_master_secret_len` under 14.
- `Module` in the `oxicrypt` crate has ten TLS methods: `tls12_extended_master_secret_sha{256,384,512}`, `tls12_key_expansion_sha{256,384,512}`, `tls13_hkdf_expand_label_sha256` and `tls13_hkdf_expand_label_sha384`, and `tls13_derive_secret_sha256` and `tls13_derive_secret_sha384`. They return `Error::InvalidInput` for a pre-master secret under 14 bytes, a TLS 1.3 secret shorter than the hash length, a `len` of 0, and, for the two Derive-Secret methods, a `len` or `transcript_hash` of other than the hash length.
- The `oxicrypt` crate has the `Tls12MasterSecret` type and the constants `TLS12_MASTER_SECRET_LEN`, `TLS12_KEY_BLOCK_MAX_LEN`, `TLS13_SHA256_MAX_OKM_LEN` and `TLS13_SHA384_MAX_OKM_LEN`.
- `Service` in `oxicrypt-module` has 21 KDF identifiers, one per KDF family and hash, at values 390 to 415: `HkdfSha224`, `HkdfSha512_224`, `HkdfSha512_256`, `HkdfSha3_224`, `HkdfSha3_256`, `HkdfSha3_384`, `HkdfSha3_512`, `KbkdfHmacSha1`, `KbkdfHmacSha224`, `KbkdfHmacSha512_224`, `KbkdfHmacSha512_256`, `KbkdfHmacSha3_224`, `KbkdfHmacSha3_256`, `KbkdfHmacSha3_384`, `KbkdfHmacSha3_512`, `Pbkdf2HmacSha512_224`, `Pbkdf2HmacSha512_256`, `Pbkdf2HmacSha3_224`, `Pbkdf2HmacSha3_256`, `Pbkdf2HmacSha3_384` and `Pbkdf2HmacSha3_512`. No CNSA profile admits any of them.
- `oxicrypt-kdf` has `Hkdf::derive(salt, ikm, info, okm)`, the HKDF key-derivation service (SP 800-56C Rev. 2 §5.1) in one call, over the ten HKDF hashes; the PRK stays inside the call and is zeroized before it returns.
- `oxicrypt-kdf` has the sealed traits `HkdfPrf`, `HkdfTls13Prf`, `KbkdfPrf` and `Pbkdf2Prf`, which name the service each family and hash is gated on.
- `oxicrypt-kdf` has the deprecated, hidden `hkdf_sha512_extract_deprecated` and `hkdf_sha512_expand_deprecated`, behind the deprecated C functions `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`. They derive nothing and are not an approved service: each returns `NotOperational` when the module is not operational and otherwise `AlgorithmRestricted` carrying `Service::HkdfSha512` under every profile, leaving its output as passed.
- Fifteen new C functions derive keys in one call, each over HMAC-SHA-256, HMAC-SHA-384 or HMAC-SHA-512: `oxi_hkdf_sha256`, `oxi_hkdf_sha384` and `oxi_hkdf_sha512` (HKDF, SP 800-56C Rev. 2 §5); `oxi_pbkdf2_hmac_sha256`, `oxi_pbkdf2_hmac_sha384` and `oxi_pbkdf2_hmac_sha512` (PBKDF2, SP 800-132); and `oxi_kbkdf_counter_hmac_sha256`, `oxi_kbkdf_counter_hmac_sha384`, `oxi_kbkdf_counter_hmac_sha512`, `oxi_kbkdf_feedback_hmac_sha256`, `oxi_kbkdf_feedback_hmac_sha384`, `oxi_kbkdf_feedback_hmac_sha512`, `oxi_kbkdf_double_pipeline_hmac_sha256`, `oxi_kbkdf_double_pipeline_hmac_sha384` and `oxi_kbkdf_double_pipeline_hmac_sha512` (SP 800-108 Rev. 1). Each returns `OutputTooLong = 12` above 255 hash lengths for HKDF or 16,320 bytes for the others, and leaves its output zeroed when the derivation fails or the module leaves the operational state. `OXI_ABI_VERSION` stays 4.
- `Module` in the `oxicrypt` crate has seventeen key-derivation methods. Fifteen wrap the fifteen new C functions and return `Okm`: `hkdf_sha{256,384,512}`, `pbkdf2_hmac_sha{256,384,512}`, `kbkdf_counter_hmac_sha{256,384,512}`, `kbkdf_feedback_hmac_sha{256,384,512}` and `kbkdf_double_pipeline_hmac_sha{256,384,512}`. Two are for the TLS 1.3 key schedule only: `hkdf_sha256_extract` returns an `HkdfSha256Prk`, and `hkdf_sha256_expand` returns `Okm`. Each method that takes an output length refuses one above its bound with `Error::OutputTooLong` before allocating.
- The `oxicrypt` crate has the `HkdfSha256Prk` type and the constants `HKDF_SHA256_PRK_LEN`, `HKDF_SHA256_MAX_OKM_LEN`, `HKDF_SHA512_MAX_OKM_LEN` and `KDF_MAX_OUT_LEN`.
- The constant-time harness `tools/ct-validation` has the target `ccm_open_invalid`, which compares the time `ccm_decrypt` takes to refuse a malformed input with the time it takes to refuse a wrong tag, and with the `fixture` feature the control `ccm_open_invalid_leaky`, which must report a leak.
- `GcmKey`, `CcmKey`, `CbcKey`, `CtrKey` and `KwKey` in `oxicrypt-aes` and `CmacKey` in `oxicrypt-cmac` have `new()` with no argument, which makes an empty key, and implement `Default`; `set_key` keys an empty key or replaces a set one (`CcmKey` also takes the tag length, `CmacKey` the MAC length), `set_key_with_count` does so on `GcmKey` and `CcmKey`, and `set_key_with_limit` on `GcmKey`. A setter zeroizes the key it replaces, changes nothing when it refuses its arguments, the profile or the module state at the call, and leaves the key empty when the module fails while it runs.
- In an operational module, every mode function of `oxicrypt-aes`, and `cmac` and `cmac_verify` in `oxicrypt-cmac`, return `InvalidInput` for a key that is not set, and `invocations()`, `tag_len()` and `mac_len()` read 0 from one.
- AES-XTS (SP 800-38E, IEEE Std 1619), which encrypts one sector or other data unit of storage at a time into a ciphertext of the same length, and authenticates nothing. `oxicrypt-aes` has `XtsKey`, `xts_encrypt` and `xts_decrypt`. A key is 32 bytes (XTS-AES-128) or 64 bytes (XTS-AES-256), and its data unit length of 16 bytes to 16 MiB is fixed when it is set. A key whose two halves are equal is refused with `InvalidInput`, and a data unit of another length with `LengthMismatch`.
- AES-XTS in C: the handle type `OxiAesXtsKey` and four functions, `oxi_aes_xts_key_new`, `oxi_aes_xts_key_free`, `oxi_aes_xts_encrypt` and `oxi_aes_xts_decrypt`. The data unit number is 16 bytes, least significant first. The library exports 362 functions, and `OXI_ABI_VERSION` stays 4.
- AES-XTS in the `oxicrypt` crate: the type `AesXtsKey` and the `Module` methods `aes_xts_key`, `aes_xts_encrypt` and `aes_xts_decrypt`, which take the data unit number as a `u128`.
- `Service` in `oxicrypt-module` has `Aes128Xts = 77` and `Aes256Xts = 87`. The CNSA profiles admit `Aes256Xts` only. A `match` that lists every variant of `Service` needs both.
- Two power-up self-tests, an XTS-AES-256 encryption and a decryption, each with a partial last block; the AES group holds 33 entries and `oxi selftest` reports `aes (33)`.
- The ACVP harness answers `ACVP-AES-XTS` revision 2.0.
- The constant-time harness `tools/ct-validation` has the target `xts_tweak`, the multiplication that gives AES-XTS the tweak of each block, and with the `fixture` feature the control `xts_tweak_leaky`, which must report a leak.
- `Module::sha256` and the constant `SHA256_LEN` in the `oxicrypt` crate, which wrap `oxi_sha256`.

### Changed

- **Breaking for Rust callers of `oxicrypt-kdf`:** `Hkdf::extract(salt, ikm, prk_out: &mut [u8; L])` writes the PRK to a caller buffer and `Hkdf::expand(prk: &[u8; L], info, okm)` takes it back; both exist for HMAC-SHA-256 and HMAC-SHA-384 only, are gated on `Service::Tls13KdfSha256` or `Service::Tls13KdfSha384`, and are refused under every CNSA profile.
- **Breaking for Rust callers of `oxicrypt-kdf`:** each KDF function is gated on the service of its own family and hash, so the 32 KDF identifiers decide what each profile admits.
- **Breaking for Rust callers of `oxicrypt-kdf`:** `Pbkdf2::derive` refuses with `InvalidInput` a password under 10 bytes, a salt under 16 bytes, fewer than 1,000 iterations and an output under 14 bytes; an iteration count of 0 no longer panics.
- **Breaking for Rust callers of `oxicrypt-kdf`:** the three SP 800-108 `derive` functions refuse with `InvalidInput` a key-derivation key under 14 bytes, a label containing `0x00` and an empty output, and refuse an output over 536,870,911 bytes with `OutputTooLong`; the feedback mode takes an IV of exactly the HMAC output length.
- **Breaking for Rust callers of `oxicrypt-kdf`:** `Hkdf::derive` refuses empty input keying material and an empty output with `InvalidInput`.
- **Breaking for C callers of HKDF under a CNSA profile:** `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha256_expand`, `oxi_hkdf_sha384_extract` and `oxi_hkdf_sha384_expand` are gated on `Service::Tls13KdfSha256` or `Service::Tls13KdfSha384`, so `Cnsa1`, `Cnsa2` and `Migration`, which admitted the SHA-384 pair, now refuse it with `AlgorithmRestricted = 6`. All four check the profile before writing to the output buffer, so a refused call leaves it as passed.
- **Breaking for C callers of `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`:** both derive nothing. After their pointer checks, `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` return `NotOperational = 1` when the module is not operational and otherwise `AlgorithmRestricted = 6` under every profile, `Unrestricted` included, leaving the output as passed; they returned the derived output before. Use `oxi_hkdf_sha512`. Their declarations and signatures are unchanged, and `OXI_ABI_VERSION` stays 4.
- **Breaking for C callers of HKDF-Extract and HKDF-Expand:** `oxi_hkdf_sha256_extract`, `oxi_hkdf_sha256_expand`, `oxi_hkdf_sha384_extract`, `oxi_hkdf_sha384_expand`, `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` return `InvalidInput = 5` for a buffer whose range runs past the top of the address space, `prk_out` and `okm_out` included, and for an output that shares a byte with an input. Both checks come before the module state is checked, and both leave the output as passed. The SHA-256 and SHA-384 extract functions also return `InvalidInput = 5` for an `ikm_len` of 0, after the profile check, leaving `prk_out` as passed; `Hkdf::extract` in `oxicrypt-kdf` and `hkdf_sha256_extract` and `hkdf_sha384_extract` in the `oxicrypt` crate refuse an empty `ikm` with `InvalidInput`. The SHA-256 and SHA-384 expand functions return `InvalidInput = 5` for an `okm_len` of 0, where they returned `Ok = 0`, after the profile check, leaving `okm_out` as passed; `Hkdf::expand` in `oxicrypt-kdf` refuses an empty `okm`, and `hkdf_sha256_expand` and `hkdf_sha384_expand` in the `oxicrypt` crate a `len` of 0, with `InvalidInput`. `OXI_ABI_VERSION` stays 4.
- **Breaking for Rust callers of the `oxicrypt` crate:** `HkdfPrk` is renamed `HkdfSha384Prk` and is held on the heap, so a move carries a pointer; `hkdf_sha384_extract` and `hkdf_sha384_expand` are gated on the TLS 1.3 KDF service, so under `Cnsa1`, `Cnsa2` and `Migration` they return `Error::AlgorithmRestricted`, and `hkdf_sha384` is the method to call there.
- `oxi_hkdf_sha256_extract` and `oxi_hkdf_sha384_extract` leave `prk_out` zeroed when the derivation fails or the module leaves the operational state before the PRK is copied, as the SHA-256 and SHA-384 expand functions already leave `okm_out`. The header contracts of all six name every code they return, and those of the four SHA-256 and SHA-384 functions state that they are for the TLS 1.3 key schedule only and name `oxi_hkdf_sha384` as the one-call HKDF a CNSA profile admits.
- Every C function that zeroizes a caller's output buffer on failure does so with volatile stores through `oxicrypt_zeroize`, which the compiler does not remove; codes and outputs are unchanged.
- Every `oxicrypt-kdf` function checks the module state again once the derivation completes, and zeroizes its output when that check or the derivation fails.
- The power-up self-tests of `oxicrypt-kdf` run the one-call HKDF derivation; `KATS` has 44 entries.
- The ACVP harness answers KDA-HKDF with the one-call derivation, and its TLS 1.3 KDF handler runs the module's `Hkdf::extract`.
- The ACVP harness registers PBKDF with 1,000 to 10,000 iterations and passwords of 10 to 128 characters, and registers KBKDF feedback and double-pipeline mode without a counter (`fixedDataOrder` `"none"`, `counterLength` 0) beside the 32-bit counter before the fixed data, with feedback taking no empty IV.

- **Breaking for Rust callers of `oxicrypt-slh-dsa`:** `keygen` takes a module DRBG, `keygen<R: oxicrypt_module::Rbg>(rbg: &mut R)`, of at least `8n` bits of strength and draws the seeds itself (FIPS 205 §10.1 Algorithm 21). `keygen(&xi)` no longer compiles: pass a DRBG, or call the deprecated `keygen_from_seed(&xi)`.
- **Breaking for Rust callers of `oxicrypt-slh-dsa`:** `keygen_internal` and `sign_internal` compile only with the `testing-interfaces` feature.
- The twelve seed-taking `oxi_slh_dsa_<set>_keygen` C functions can return `ConditionalTestFailed = 3`.
- The C header cites FIPS 205 §10.2.1 Algorithm 22 for SLH-DSA signing, §10.3 Algorithm 24 for verification, §10.2.1 and §10.3 for the 255-byte context limit on signing and verification, and §9.1 Algorithm 18 for seed-taking key generation, for all twelve parameter sets.
- The `oxicrypt-module` crate documentation cites FIPS 140-3 IG 2.4.C for the approved security service indicator.
- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** `tls12_extended_master_secret(pre_master_secret, session_hash: &[u8; L], master_secret_out: &mut [u8; 48])` writes the master secret to `master_secret_out`, returns `KdfError`, and refuses a `pre_master_secret` under 14 bytes with `KdfError::Module(Error::InvalidInput)`; the new `tls12_key_expansion` derives the key block and returns `KdfError::OutputTooLong` for a key block above 256 bytes.
- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** `tls13_hkdf_expand_label` and `tls13_derive_secret`, and their `_internal` forms, return `KdfError`; they refuse a secret shorter than the hash length and an empty `out` with `KdfError::Module(Error::InvalidInput)`, and `tls13_derive_secret` refuses an `out` or a transcript hash of other than `Hash.length` bytes the same way; `tls13_hkdf_expand_label` returns `KdfError::OutputTooLong` for an `out` above 255 hash lengths; each leaves `out` as passed. Successful outputs are unchanged.
- **Breaking for C callers of the TLS 1.3 KDF:** `oxi_tls13_hkdf_expand_label_sha256`, `oxi_tls13_hkdf_expand_label_sha384`, `oxi_tls13_derive_secret_sha256` and `oxi_tls13_derive_secret_sha384` return `InvalidInput = 5` for a buffer whose range runs past the top of the address space, an `out` that shares a byte with an input, a `secret_len` below the hash length (32 or 48) and an `out_len` of 0, where they returned `Ok = 0` for the last, and the two Derive-Secret functions also for an `out_len` or `transcript_hash_len` of other than the hash length. `oxi_tls13_hkdf_expand_label_sha256` and `oxi_tls13_hkdf_expand_label_sha384` return `OutputTooLong = 12` for an `out_len` above 255 hash lengths, in place of `InvalidInput = 5`. None of the four writes to `out` for `NotOperational = 1` before the derivation, `AlgorithmRestricted = 6` or `InvalidInput = 5`, where each zeroed it. Declarations and signatures are unchanged, and `OXI_ABI_VERSION` stays 4.
- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** the TLS 1.2 functions accept only HMAC-SHA-256, HMAC-SHA-384 and HMAC-SHA-512, and the TLS 1.3 functions only HMAC-SHA-256 and HMAC-SHA-384, checked at compile time. HMAC-SHA-1 is refused.
- **Breaking for Rust code naming `Service::Tls12Kdf` or `Service::Tls13Kdf`:** both are removed, and values 240 and 241 are reserved. The services are `Tls12KdfSha256`, `Tls12KdfSha384`, `Tls12KdfSha512`, `Tls13KdfSha256` and `Tls13KdfSha384`.
- The four TLS functions of `oxicrypt-tls-kdf` check the module state again once the derivation completes; a module that has left the operational state gets `NotOperational` and an output of zeros.
- The power-up self-test of the TLS 1.2 KDF runs the extended master secret and key expansion on a NIST sample vector.
- The ACVP harness answers the RFC 7627 TLS 1.2 KDF and the TLS 1.3 KDF, and no longer answers `kdf-components / tls / 1.0`.
- The ACVP harness's TLS 1.3 KDF answers are compared with 30 cases of the NIST ACVP sample for `TLS-v1.3 / KDF / RFC8446`, vendored under `vendor/nist/`, over SHA2-256 and SHA2-384 in every running mode.

- The seed path labels change. The jitter path is labelled `jitter source, environment row OE-1; assurance only on the tested machine` where it was `jitter source, assessed row OE-1`, and the label that ended `; timer adequacy not met` is removed. `oxi_entropy_on_demand_test`, `oxi selftest` and `oxicrypt_drbg::entropy_on_demand_test` report the new labels.
- `SeedPathReport::path` is `"environment-row"` where it was `"assessed"`.
- **Breaking for x86_64 Linux machines whose timer fails the entropy source's adequacy check:** the first DRBG instantiate or reseed returns `EntropyUnavailable` (C: `33`) and the module enters its error state, where it used to seed from the operating system's generator.
- A forked child overwrites its copy of the parent's seed state with zeros at its first use of the seed path, where it used to discard it without overwriting it, and every draw uses the seed state where it lies in its cell.
- Every module-seeded DRBG, Rust instance and C handle alike, reseeds itself from the seed path before it generates once it has produced 2^17 bits (16,384 bytes) since it was last seeded, the limit of SP 800-90C §5.3, as well as when its reseed counter reaches 2^48, so it reseeds far more often. On the jitter path each such reseed costs one conditioned block, about 1.56 ms in steady state, for each 16 KiB of output, and one block for each request larger than that. A request that crosses the limit completes. The caller's additional input goes into that reseed, and the generate that follows runs with none (SP 800-90A §9.3.2).
- **Breaking for Rust callers of `oxicrypt-drbg`:** `instantiate_from_module` on the nine DRBG types takes `&mut self`, builds the state in place and returns `Result<(), Error>`, where it returned the keyed instance by value. Create the instance with `new()` and instantiate it: `let mut drbg = HmacDrbgSha256::new(); drbg.instantiate_from_module(b"")?;`. A failed draw leaves the instance zeroized and uninstantiated, where it used to keep any earlier state.
- **Breaking for Rust callers of `oxicrypt-drbg`:** an instance seeded by `instantiate_from_module` and found in another process, as after `fork`, zeroizes its state and returns `Uninstantiated` from `generate` (`generate_df` on CTR_DRBG), `Rbg::fill` and `reseed_from_module` until it is instantiated again.
- **Breaking for Rust callers of `oxicrypt-drbg`:** CTR_DRBG's `generate_no_df` compiles only with the `testing-interfaces` feature, so a default build runs CTR_DRBG only with its derivation function; use `generate_df`. `debug_force_reseed_ceiling` on the nine DRBG types is no longer public.
- **Breaking for Rust callers of `oxicrypt-drbg`:** `generate` (`generate_df` on CTR_DRBG) accepts at most the additional input a reseed can hold beside its 32-byte draw, `MAX_MODULE_ADDITIONAL_INPUT`: 736 bytes for HMAC_DRBG, 680 for Hash_DRBG with SHA-256, 624 for Hash_DRBG with SHA-384 and SHA-512, and 160 for CTR_DRBG. A longer one returns `DrbgError::InputTooLong` before any draw or state change.
- **Breaking for Rust code implementing `HmacAlg`, `HashAlg` or `CipherFactory`:** the three traits are sealed, and only the nine algorithm types of `oxicrypt-drbg` implement them.
- **Breaking for Rust code implementing `oxicrypt_module::Rbg`:** an implementation fails to compile unless it also implements the hidden marker trait `NotApprovedOutsideWorkspaceSealed`. An implementation outside the oxicrypt workspace is not approved, and a service that takes an `Rbg` is approved only when it is one of the nine DRBGs of `oxicrypt-drbg`, seeded by the module.
- The power-up self-tests of `oxicrypt-drbg` no longer include the three CTR_DRBG known-answer tests without the derivation function.
- The power-up self-tests of `oxicrypt-drbg` use a personalization string and additional input (SP 800-90A §11.3.2 to §11.3.4). Each of the nine DRBGs gains two known-answer tests from the NIST CAVP DRBG vectors: one instantiates with a personalization string and generates with additional input, and one also reseeds with additional input before it generates. `KATS` has 39 entries. The vectors with an explicit reseed are extracted from `drbgvectors_pr_false.zip` into `vendor/nist/cavp-drbg/pr_false/`.
- The `aes_gcm` example moves from `oxicrypt-aes` to `oxicrypt-drbg` and draws its IV from a module-seeded HMAC_DRBG: `cargo run -p oxicrypt-drbg --example aes_gcm`.
- An `OxiDrbg` handle or typed DRBG handle whose instantiate fails at the draw is left uninstantiated, where it used to keep its earlier instantiation: after `Busy = 32` it returns `Uninstantiated = 8` until it is instantiated again, and after `EntropyUnavailable = 33` the module is in its error state and every call returns `NotOperational = 1` until the process restarts. `Drbg::instantiate` in the `oxicrypt` crate does the same.
- **Breaking for C callers of the typed DRBG functions:** the 27 typed `_instantiate_from_module`, `_reseed_from_module` and `_generate` (`_generate_df` on CTR_DRBG) functions check their arguments in the order `oxi_drbg_instantiate`, `oxi_drbg_reseed` and `oxi_drbg_generate` do, and return the same codes. A typed `_generate` returns `InvalidInput = 5`, where it returned `NullPointer = 10`, for a NULL additional input with a non-zero length, and `InvalidInput = 5`, where it returned `OutputTooLong = 12`, for an output length above `SIZE_MAX / 2`; it returns `NullPointer = 10` for a NULL output of length 0, where it returned `Ok = 0`. Each typed function returns `InvalidInput = 5` for an input or output range that passes the end of the address space or overlaps the handle, and a typed `_generate` for an output that overlaps the additional input. On a handle never instantiated, an input over the DRBG's limit returns `InvalidInput = 5`, where it returned `Uninstantiated = 8`. A typed `_generate` given a non-NULL additional input of length 0 generates as it does with no additional input, so its output for that call differs from before. No C symbol is added, removed or changed in signature, and `OXI_ABI_VERSION` stays 4.
- The nine typed DRBG `_new` functions return `Internal = 255`, leaving `*out` unchanged, when the handle cannot be allocated, where they aborted the process.
- `oxi_drbg_generate` returns `InvalidInput = 5` for an output or additional input range that passes the end of the address space.
- `oxi_drbg_instantiate`, given a handle inherited from another process with a personalization string over the DRBG's limit, returns `InvalidInput = 5` and leaves the handle as it was, where it reset the handle first.
- `Drbg::generate` in the `oxicrypt` crate passes every request to the library, which checks the module state and the DRBG's state before the request length: a request over `HMAC_DRBG_MAX_REQUEST_LEN` returns `Error::NotOperational` on a module that is not operational and `Error::Uninstantiated` on a DRBG never instantiated, where both returned `Error::OutputTooLong`.
- Corrected the instructions for signing a program that links the static library, in the README, `docs/integration.md` and each release archive's `BUILD-PROVENANCE.txt`: build the static library from source with the public half of your own key pair, because the signer refuses any key other than the one the library embeds.
- Corrected the Apple signing instructions in the README and `BUILD-PROVENANCE.txt`, which gave one `codesign` command: a library or program is code signed twice before the integrity signer and once after it, with the commands in `docs/integrity-signing.md`.
- Documented, in the README, `docs/integration.md` and `BUILD-PROVENANCE.txt`, that a program linking the static library on Linux or Android must be linked with `-Wl,-z,now`; the signer refuses one that is not. `docs/integration.md` also lists the system libraries to link on Linux.

- **Breaking for Rust callers of `oxicrypt-aes` and `oxicrypt-cmac`:** `ecb_encrypt`, `ecb_decrypt`, `mix_columns_internal`, `inv_mix_columns_internal`, `ghash_mul_portable_internal` and `kwp_check_internal` in `oxicrypt-aes`, and `subkeys_from_l_internal` in `oxicrypt-cmac`, compile only with the crate's new default-off `testing-interfaces` feature, which no shipped build enables.
- **Breaking for Rust code naming `CipherFactory` in `oxicrypt-drbg`:** `empty()` and `set_key(&mut cipher, key)` take the place of `from_key(key)`, and a key of the wrong length returns `InvalidInput`.
- `ccm_decrypt` in `oxicrypt-aes` does the work of a wrong tag on a malformed input, a nonce outside 7 to 13 bytes or a ciphertext too long for its nonce: it makes the same block-cipher calls over the same lengths before it returns `TagMismatch`.
- Every mode function of `oxicrypt-aes`, and `cmac` and `cmac_verify` in `oxicrypt-cmac`, read the module state again after their last computation, which for a function that verifies is the comparison or the integrity check, and return `NotOperational` if the module has failed by then, in place of `Ok` and of `TagMismatch`; `gcm_encrypt` then returns no IV and no tag, and an invocation charged to a `GcmKey` or `CcmKey` stays charged.
- A mode function of `oxicrypt-aes` that returns `NotOperational` after writing output zeroizes that output, which now includes the ciphertext of `cbc_encrypt`, `gcm_encrypt` and `ccm_encrypt` and the tag of `ccm_encrypt`, and `cmac` zeroizes its MAC.
- `cbc_decrypt`, `ctr`, `gcm_decrypt` and `ccm_decrypt` leave the output as the caller passed it when a block is refused before any output is written, in place of zeroizing it. `gcm_decrypt` and `ccm_decrypt` zeroize it when the module is found to have failed after a tag that did not verify, although nothing had been written to it.
- In C, `oxi_aes_cmac_verify` returns `NotOperational = 1` in place of `0` and of `TagMismatch = 22`, and `oxi_aes_gcm_open`, `oxi_aes_ccm_open` and the KW and KWP unwrap functions return `1` in place of `TagMismatch = 22`, when the module has failed after the comparison.
- **Breaking for Rust and C callers of AES-KWP (key wrap with padding):** KWP wrap accepts a plaintext of 1 to 2^32 − 8 bytes, where it accepted up to 2^32 − 1, and KWP unwrap accepts a ciphertext of 16 to 2^32 bytes, where it accepted longer ones, in both cipher directions.
- **Breaking for Rust and C callers of AES-KWP:** a plaintext over the limit returns `InvalidPayloadLength` (C: `26`), where one over 2^32 − 1 bytes returned `LengthMismatch` (C: `23`). A ciphertext over the limit whose length is a multiple of 8 returns `InvalidPayloadLength` before any cipher call, where the C functions returned `TagMismatch = 22` for one over 2^32 + 8 bytes.
- **Breaking for C callers of the AES functions:** a NULL pointer with a non-zero length returns `InvalidInput = 5`, where it returned `NullPointer = 10`, for every buffer that may be NULL with a length of 0: associated data, plaintext, ciphertext, a CCM nonce, a CMAC message, and the input and output of CBC, CTR, KW and KWP. Every other NULL pointer returns `10`: a key or DRBG handle, a buffer of fixed size, `written`, `out` of a `_key_new` or `_key_invocations`, and the `key` bytes of a `_key_new`, which with a `key_len` of 0 returned `5`. No C symbol of the AES functions is removed or changed in signature, and `OXI_ABI_VERSION` stays 4.
- **Breaking for C callers of the AES functions:** all pointers are checked before the module state. On a module that is not operational, a pointer fault (a NULL pointer that is not allowed, a range that overlaps another or passes the end of the address space, a length above `SIZE_MAX / 2`, a key handle of another mode) returns `5` or `10`, where all but a NULL key handle and a NULL `out` of a `_key_new` returned `NotOperational = 1`. A NULL pointer that returns `10` is reported ahead of any other pointer fault, where the call could return `5`.
- **Breaking for C callers of `oxi_aes_gcm_seal`:** the DRBG handle is checked before the lengths. With a plaintext over the limit, a handle in use returns `Busy = 32`, one that another process instantiated or was using at the fork `InvalidInput = 5` and one of a DRBG the active profile does not permit `AlgorithmRestricted = 6`, where each returned `InvalidPayloadLength = 26`. Associated data over its limit is still reported after the DRBG handle.
- **Breaking for C callers of `oxi_aes_ccm_open`:** a ciphertext too long for its nonce is processed as a wrong tag and adds to the key's invocation count what a wrong tag adds, where it was refused at once and added nothing. It still returns `TagMismatch = 22`, except that it returns `KeyExhausted = 34` when the count would pass the key's limit and `Internal = 255` when the output buffer cannot be allocated.
- The AES functions in C check lengths before they allocate a buffer for the output. Associated data over the GCM limit returns `InvalidAadLength = 27`, a nonce length `oxi_aes_ccm_seal` does not accept `InvalidNonceLength = 24`, a CBC length that is not a multiple of 16 `NotBlockAligned = 20`, and a KW length that is too short or not a multiple of 8 `LengthMismatch = 23`, where each returned `Internal = 255` when that buffer could not be allocated.
- The `oxi_aes_<mode>_key_new` functions, `_with_count` and `_with_limit` included, read the module state again before they write `*out`. When the module has failed by then, they zeroize the key, release the handle, leave `*out` unchanged and return `NotOperational = 1`.
- Documented in the header what a `Busy = 32` from `oxi_aes_gcm_seal` costs: no invocation of the key when the DRBG handle is in use, and one when the DRBG is due a reseed and finds the entropy source busy.
- The C header, the rustdoc and `docs/llm-api-manifest/llm-api.yaml` list the errors of every AES and CMAC function in the order the function checks them, and an error returned at several steps at each of them. Of the AES and CMAC functions in C, only the key constructors and `oxi_aes_gcm_seal` return `AlgorithmRestricted = 6`, and only `oxi_aes_gcm_seal` and `oxi_aes_gcm_open` return `InvalidAadLength = 27`. A key constructor given a key the active profile refuses, together with a tag length, MAC length, count or limit that is not valid, still returns `6`.
- `oxi selftest` prints new names for twelve self-tests: the three AES-ECB tests, the AES-GCM tests of McGrew and Viega's test cases 3, 9 and 15, and the six CMAC tests. The GCM names and the names of the CMAC tests over 16-byte messages cite the source of the example; the ECB names and the names of the CMAC tests over 40-byte messages cite none.
- The message of the `KeyExhausted` error, in `oxicrypt-module` and in the `oxicrypt` crate, says that the key cannot serve the call within its invocation limit, the bound its mode sets on the use of one key. An AES-CCM key that refuses a long message may still accept a shorter one.
- **Breaking for Rust callers of `Module::aes_gcm_seal` and `Module::aes_gcm_open` in the `oxicrypt` crate:** the library applies the GCM length limits, so an output that is not the input's length returns `Error::LengthMismatch`, where an input over a limit returned `Error::InvalidPayloadLength` or `Error::InvalidAadLength`.
- **Breaking for Rust callers of `Module::aes_gcm_open_vec` in the `oxicrypt` crate:** it returns the decrypted bytes in the new type `Plaintext`, where it returned `Vec<u8>`. `Plaintext` zeroizes them when dropped; read them with `as_bytes()`.
- **Breaking for Rust callers of the AES-GCM, CCM, CBC, CTR, KW and CMAC methods of `Module` in the `oxicrypt` crate:** when the module is not operational, for example after a failed self-test, an output, tag or MAC slice of the wrong size returns `Error::NotOperational`, where it returned `Error::LengthMismatch` or `Error::InvalidTagLength`. A plaintext given to `aes_gcm_seal_vec` or a ciphertext given to `aes_gcm_open_vec` that is over 2^36 − 32 bytes also returns `Error::NotOperational` then, where it returned `Error::InvalidPayloadLength`.
- The constant-time harness `tools/ct-validation` cuts both input classes at one value for each percentile crop, taken from the two classes pooled, so that two identical classes are not told apart by where each is cut. Its verdicts can differ from those of earlier versions on the same samples. A class left with fewer than two samples, by a crop or by the samples dropped before it, stops the run; earlier versions skipped such a crop.

### Deprecated

- The 45 functions of the nine typed DRBG handles, `oxi_<drbg>_new`, `_instantiate_from_module`, `_reseed_from_module`, `_generate` (`_generate_df` on CTR_DRBG) and `_free`. Use the `OxiDrbg` handle: `oxi_<drbg>_new_rbg`, `oxi_drbg_instantiate`, `oxi_drbg_reseed`, `oxi_drbg_generate` and `oxi_drbg_free`. They are removed at ABI 5.
- `keygen_from_seed` in `oxicrypt-slh-dsa`, which takes the seeds from the caller and is not the approved key generation service. Use `keygen` with a module DRBG.
- The twelve seed-taking `oxi_slh_dsa_<set>_keygen(seed, pk_out, sk_out)` C functions. Use `oxi_slh_dsa_<set>_keygen_rbg`. They are removed at ABI 5.
- `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand`, which are not an approved service and derive nothing. Use `oxi_hkdf_sha512(salt, salt_len, ikm, ikm_len, info, info_len, okm_out, okm_len)`. They are removed at ABI 5.
- `oxi_ecdsa_p256_sign_with_k` and `oxi_ecdsa_p384_sign_with_k`, which take the per-message secret from the caller. Use `oxi_ecdsa_p256_private_key_sign_sha256` and `oxi_ecdsa_p384_private_key_sign_sha384`. They are removed at ABI 5.
- `oxi_ed25519_keygen`, which takes the seed from the caller. It has no replacement in this ABI and is removed at ABI 5.

### Removed

- **Breaking for Rust callers of `oxicrypt-kdf`:** `HkdfSha1` and `hkdf_self_test_sha1` are removed, and HKDF over HMAC-SHA-1 does not compile; `Hkdf::from_prk` and `Hkdf::prk` are removed.
- **Breaking for Rust code naming `Service::HkdfSha1`:** it is removed, and value 120 is not reused.
- **Breaking for Rust code implementing `PrfHmac`:** its `KDF_SERVICE` constant is removed.
- **Breaking for Rust callers of `oxicrypt-tls-kdf`:** `tls12_prf`, `tls12_master_secret` and their `_internal` forms are removed.
- **Breaking for Rust code naming `Service::KbkdfCmacAes128`, `Service::KbkdfCmacAes192` or `Service::KbkdfCmacAes256`:** all three are removed, as no crate implements a CMAC-based KBKDF, and values 133, 134 and 135 are not reused. `KbkdfCmacAes256` is no longer in the `Cnsa1`, `Cnsa2` or `Migration` admitted sets.
- **Breaking for Rust callers of `oxicrypt-aes` and `oxicrypt-cmac`:** the constructors that take key bytes are removed, `new(key)`, `new_with_count` and `new_with_limit`, with the hidden `new_in_place` forms and `EcbKey::new(key)`; write `let mut key = GcmKey::new(); key.set_key(&key_bytes)?;`, with `set_key_with_count` or `set_key_with_limit` where a count or limit was passed.

## [0.27.0] - 2026-11-27

### Added

- The module seeds every DRBG itself: from the in-boundary SP 800-90B jitter source on an assessed operational environment, and from the operating system's random generator elsewhere, decided once per process; `oxi selftest` runs the source's on-demand test, prints an `entropy source` line naming the path in use, and counts it among the self-tests.
- C handle `OxiDrbg` for all nine SP 800-90A DRBGs, created by `oxi_hmac_drbg_sha256_new_rbg`, `oxi_hmac_drbg_sha384_new_rbg`, `oxi_hmac_drbg_sha512_new_rbg`, `oxi_hash_drbg_sha256_new_rbg`, `oxi_hash_drbg_sha384_new_rbg`, `oxi_hash_drbg_sha512_new_rbg`, `oxi_ctr_drbg_aes128_new_rbg`, `oxi_ctr_drbg_aes192_new_rbg` and `oxi_ctr_drbg_aes256_new_rbg`, and used through `oxi_drbg_instantiate`, `oxi_drbg_reseed`, `oxi_drbg_generate`, `oxi_drbg_strength_bits` and `oxi_drbg_free`; a call that finds the handle in use returns `Busy = 32` and changes nothing.
- `oxi_hmac_drbg_sha256_instantiate_from_module` and `oxi_hmac_drbg_sha256_reseed_from_module`, with the same pair for the SHA-384 and SHA-512 HMAC_DRBGs, the three Hash_DRBGs and the three CTR_DRBGs, each taking an optional personalization string or additional input and drawing the entropy from the module.
- `oxi_entropy_on_demand_test` runs the entropy source's on-demand test and reports a label naming the seed path.
- Result codes `OXI_RESULT_RBG_TOO_WEAK = 31`, `OXI_RESULT_BUSY = 32` and `OXI_RESULT_ENTROPY_UNAVAILABLE = 33`; `EntropyUnavailable` leaves the module in its error state.
- A DRBG handle instantiated in another process, as after `fork`, returns `InvalidInput = 5` until it is instantiated again with `_instantiate_from_module`.
- `oxicrypt-drbg` instantiates and reseeds every DRBG type from the module's seed path and exports `entropy_on_demand_test`; the forms taking caller-supplied entropy are behind the `testing-interfaces` feature.
- The `oxicrypt` Rust binding crate provides `Drbg`, `DrbgKind` and `Module::drbg` for the nine DRBGs, `Module::entropy_on_demand_test`, and the `Error` variants `RbgTooWeak`, `Busy` and `EntropyUnavailable`.
- The `oxicrypt-platform` crate, inside the module boundary, holds the module's operating-system random generator call, process id and the process-aware spin cell behind the DRBG seed path.
- The `Rbg` trait in `oxicrypt-module`, with `fill` and `strength_bits`, is the one interface through which services take randomness; all nine DRBG types in `oxicrypt-drbg` implement it and provide `instantiate_from_module` and `reseed_from_module`. `RbgError` states why a generator produced no output, and `Error::Rbg` and `Error::RbgTooWeak` carry the refusals.
- `oxicrypt_module::require_operational_for_output` checks the module state immediately before a service writes output, so a module that entered its error state during the call writes nothing.
- The release workflow extracts each CLI archive it builds and runs `oxi --integrity` and `oxi selftest --quiet` from the extracted bundle, requiring both pass lines and the leg's verify-key fingerprint. (#300)
- The release workflow runs the README's C and Python examples against each extracted library archive on the Linux, macOS and Windows legs, requiring the SHA-256 of `"abc"` from each. (#300)
- Loader examples in Go (cgo), Node.js (`koffi`), Java (Foreign Function & Memory API) and C# (P/Invoke) under `examples/`, each with a `run.sh <bundle-dir>`; the release workflow runs each one whose toolchain the leg's runner has, and fails if one the leg lists as required cannot run. (#301)
- Every shipped shared library's run-time imports, Android included, are checked against a committed allow-list in `scripts/release-imports/`; an import the list does not name fails the release build.
- `scripts/android-device-check.sh` loads a release's Android library on a connected device and requires the unsigned copy refused, the signed copy operational and the tampered copy refused. (#302)
- The CI `c-integration` job runs the unsigned, signed and tampered Linux x86_64 library through `release-load-check.sh library`, requiring integrity statuses 3, 1 and 2.
- `oxicrypt-aes` provides one key type per mode, `GcmKey`, `CcmKey`, `CbcKey`, `CtrKey`, `KwKey` and `CmacKey`, each built from 16, 24 or 32 key bytes, not `Clone`, and gated on its own service at construction and on every call.
- `gcm_encrypt` takes a caller-owned DRBG, generates the whole 96-bit IV from it (FIPS 140-3 IG C.H Scenario 2) and returns the IV with the tag in `GcmSealed`; `gcm_decrypt` takes the IV the encrypting party returned. (#295)
- A `GcmKey` counts its encryptions and refuses the one after 2^32 with `KeyExhausted` (C code 34), writing nothing and drawing no IV; `GcmKey::new_with_count` preloads the count, `GcmKey::new_with_limit` sets a smaller per-instance limit, and `GcmKey::invocations` reads it.
- AES-GCM encryption and decryption refuse a payload above 2^36 − 32 bytes with `InvalidPayloadLength` and associated data above 2^61 − 1 bytes with `InvalidAadLength` before any work. (#296)
- A `CcmKey` fixes its tag length at construction, one of 8, 10, 12, 14 or 16 bytes, counts its block-cipher invocations, preloads them with `CcmKey::new_with_count`, and returns `KeyExhausted` at 2^61.
- CCM decryption verifies the tag before writing any plaintext and returns the one error `TagMismatch` for every invalid input, including a nonce length outside 7 to 13.
- `cmac_verify` compares a received MAC with no early exit over the key's MAC length, and a `CmacKey` fixes its MAC length at construction, 8 to 16 bytes.
- Per-mode C key handles `OxiAesGcmKey`, `OxiAesCcmKey`, `OxiAesCbcKey`, `OxiAesCtrKey`, `OxiAesKwKey` and `OxiAesCmacKey`, and 34 `oxi_aes_*` functions: `_key_new` and `_key_free` per mode, the GCM `_with_count`, `_with_limit` and `_invocations` forms, `oxi_aes_gcm_seal` taking an `OxiDrbg`, and `oxi_aes_cmac_verify`. (#295)
- Every AES and CMAC key handle created through the C interface is constructed inside its own allocation, so the key schedule is expanded where it lives and the key is not moved by the module's code.
- The AES C functions refuse a NULL pointer with a non-zero length with `NullPointer = 10`, and a length above `isize::MAX` and overlapping buffers with `InvalidInput = 5`, write outputs only on success, and write nothing when a KW or KWP call fails.
- Eight AES power-up self-tests, among them three that require `TagMismatch` for a flipped GCM tag, CCM tag and KW check value; the AES group holds 31 entries and `oxi selftest` reports `aes (31)`.
- The constant-time harness `tools/ct-validation` takes `--strict`, which measures a `Warn` once more at 500,000 samples or more and exits 1 on a second `Warn`, and has five AES targets: `ghash`, `aes_gmul`, `cmac_subkey`, `kwp_unwrap` and `cmac_verify`.
- `tools/ct-validation` exits 2 with a message on a `--samples`, `--warmup` or `--seed` value that is not an unsigned integer, and on one of those flags given with no value.
- With the `fixture` feature the harness adds two controls, `cmac_verify_leaky`, which must report a leak, and `aa`, which verifies the same tag in both classes as a baseline.
- The `oxicrypt` binding crate provides `AesGcmKey`, `AesCcmKey`, `AesCbcKey`, `AesCtrKey`, `AesKwKey`, `AesCmacKey` and `GcmSealed`, and the `Module` methods `aes_gcm_key`, `aes_gcm_seal`, `aes_gcm_open`, `aes_ccm_key`, `aes_ccm_seal`, `aes_ccm_open`, `aes_cbc_key`, `aes_ctr_key`, `aes_kw_key`, the KW and KWP wrap and unwrap methods, `aes_cmac_key`, `aes_cmac` and `aes_cmac_verify`, with `Error::KeyExhausted`.
- The `oxicrypt` binding crate's `aes_ccm_open` and `aes_cmac_verify` return `Error::InvalidTagLength` for a tag or MAC slice whose length differs from the key's.
- `oxi ml-dsa keygen|sign|verify <44|65|87>` and `oxi ml-kem keygen|encaps|decaps <512|768|1024>` sign and verify with ML-DSA (FIPS 204) and establish a shared secret with ML-KEM (FIPS 203) from the command line. Keys, signatures and ciphertexts are raw bytes in the files named by `--pk`, `--sk`, `--sig`, `--ek`, `--dk` and `--ct`; an input of the wrong length is refused with the size expected. The message is a file operand or stdin, `--ctx HEX` sets the FIPS 204 context string, and the shared secret goes to `--ss FILE` or to stdout as 64 hex characters.
- `oxi ml-dsa keygen` and `oxi ml-kem keygen` draw their seed inside the module; `--seed HEX` (ML-DSA) or `--d HEX --z HEX` (ML-KEM) expands a key pair from a seed the caller holds, and `--seed-out FILE` writes the seed drawn. Encapsulation randomness is always drawn inside the module.
- `oxi` never replaces an output file on a filesystem with hard links: an existing path is refused before anything is written, and each output is written under a `.oxi-partial` name and linked into place. On a filesystem that refuses hard links the output is renamed into place after a second existence check, so the guarantee there is best effort, as the help text says. Secret files (`--sk`, `--dk`, `--ss`, `--seed-out`) are created owner-only, and outputs land in a fixed order. Exit codes: 0 success; 1 the module failed, including a key pair that failed its pairwise consistency test, or an output could not be written; 2 usage error, including a key that fails the FIPS 203 input checks; 5 (`ml-dsa verify` only) the signature is not valid.
- `oxi selftest` lists an `ml-kem (4)` group of ML-KEM-1024 self-tests, for 102 self-tests in all.
- Rust `keygen` in `oxicrypt-ml-dsa` and `oxicrypt-ml-kem`, and `encapsulate` in `oxicrypt-ml-kem`, take an `Rbg` (the module's random-bit-generator interface) and draw their randomness from it; `keygen_with_seed` also returns the seed drawn in a `Zeroizing` buffer, and `expand_key` rebuilds a key pair from a stored seed. A generator below the parameter set's security strength is refused.
- Every ML-DSA and ML-KEM key pair is checked by a pairwise consistency test before it is returned; a failure returns `Error::ConditionalTestFailed` and puts the module in its error state. `encapsulate` runs the FIPS 203 §7.2 encapsulation key check and `decapsulate` the §7.3 decapsulation key check; `check_encapsulation_key` and `check_decapsulation_key` report a failing key as `Ok(false)`.
- `oxicrypt_module::Service` gains `MlKem512ExpandKey` (660), `MlKem768ExpandKey` (661), `MlKem1024ExpandKey` (662), `MlDsa44ExpandKey` (663), `MlDsa65ExpandKey` (664) and `MlDsa87ExpandKey` (665), and the constants `PCT_MESSAGE` and `PCT_M` that the pairwise consistency tests sign and encapsulate.
- C functions `oxi_ml_dsa_{44,65,87}_keygen_rbg`, `oxi_ml_kem_{512,768,1024}_keygen_rbg` and `oxi_ml_kem_{512,768,1024}_encapsulate_rbg`, each drawing from an `OxiDrbg` handle, with `keygen_rbg` writing the seed to an optional `seed_out`; and `oxi_ml_dsa_{44,65,87}_expand_key` and `oxi_ml_kem_{512,768,1024}_expand_key`, expanding a key pair from a seed. A call that finds the handle in use returns `Busy = 32`; an encapsulation key failing the §7.2 check returns `InvalidInput = 5`.
- `crates/oxicrypt-ffi/abi/v4.txt` lists every exported C function, its parameter and return types and every status code at ABI 4.
- The `oxicrypt` Rust binding crate wraps ML-DSA-44, ML-DSA-65, ML-KEM-512 and ML-KEM-768 beside the existing ML-DSA-87 and ML-KEM-1024, each with `keygen(&mut Drbg)`, `keygen_with_seed`, `expand_key(&Seed)`, and `sign`/`verify` taking a context or `encapsulate`/`decapsulate`; the key, signature, ciphertext and seed sizes are constants (`ML_DSA_44_PUBLIC_KEY_LEN`, `ML_KEM_512_SEED_LEN` and the rest), with fixed-size array types for public keys, signatures, encapsulation keys and ciphertexts, a seed type per parameter set, `ML_DSA_MAX_CONTEXT_LEN` (255) and `OXI_ABI_VERSION` (4).
- The ACVP harness (the program that answers NIST's automated validation test vectors) registers ML-DSA `signatureInterfaces: ["internal", "external"]` with `preHash: ["pure"]` and a `contextLength` of 0 to 255 bytes, driving the public `verify` for the external groups, and registers the ML-KEM `encapsulationKeyCheck` (FIPS 203 §7.2) and `decapsulationKeyCheck` (§7.3); vector slices for both are under `vendor/nist/`.
- Six example programs under `examples/`, in C, Python, Go, Node.js, Java and C#, each with a how-to and a `run.sh <bundle-dir> [out-dir]`, that load the C library from a release bundle, construct a DRBG handle, generate an ML-DSA-87 key pair, sign and verify (and reject one flipped byte), then generate an ML-KEM-1024 key pair, encapsulate, decapsulate and compare the secrets. `scripts/check-example-inputs.sh` checks that the fixed message and byte positions agree across all six.
- `docs/integration.md`, the contract between the C library and the program that loads it: profiles, lifetime, return codes, where randomness comes from, handling keys and secrets, shipping the library, and what the `oxi` cross-check proves.
- The release check runs `oxi` from each extracted CLI archive through an ML-DSA-87 keygen, sign and verify and an ML-KEM-1024 keygen, encaps and decaps, requiring `decaps` to print the secret `encaps` printed. `scripts/release-archive-check.sh crosscheck <cli-archive> <library-archive>` checks each example's output files against the `oxi` tool of the same release in both directions: `oxi` verifies the program's signature and decapsulates its ciphertext, the program decapsulates `oxi`'s, and `oxi ml-dsa keygen 87 --seed` with a NIST ACVP seed must reproduce the vector's public key. The release workflow runs each example against every library it ships for a host it can execute on.

### Changed

- **Breaking:** `oxicrypt_aes::ModeError` is `#[non_exhaustive]`.
- A DRBG's `generate` reseeds from the module at the SP 800-90A reseed interval, so `ReseedRequired = 9` is not returned.
- ECDSA P-256 and P-384 key generation and signing, ECDH and finite-field DH key generation, RSA key generation, OAEP encryption and PSS signing, and Ed25519 key generation take any `Rbg` where they took an `HmacDrbgSha256`.
- `oxi rand` draws from a DRBG the module seeds from its own seed path.
- `oxicrypt-integrity-sign` key generation seeds its DRBG from the module's seed path.
- `scripts/git-hooks/pre-push` run with nothing on stdin scans `HEAD`, and runs no scan when every pushed ref is a deletion. (#299)
- Once a self-test places the module in its error state, `oxi selftest` reports every later self-test as not run (the rest of its group by name, later groups by count), leaves them out of the count, and exits 1.
- **Breaking:** the C ABI is 4: the shared library's file names are `liboxicrypt_ffi.so.4` on Linux and `liboxicrypt_ffi.4.dylib` on macOS, `oxi_abi_version()` returns 4, and the `oxicrypt` crate requires a library reporting ABI 4. A program linked against `liboxicrypt_ffi.so.3` does not load against the new library, and one that calls any of the nine removed ML-DSA and ML-KEM `keygen` and `encapsulate` functions fails to link against it.
- KW and KWP wrap and unwrap leave nothing in the output on failure: on an error after the service gates, Rust zeroizes every byte written to the caller's buffer and the C functions leave it unwritten.
- ECB, CBC and GCM decryption and CTR zeroize the caller's output when the module enters its error state during the operation, so no partial plaintext remains.
- CCM encryption refuses an invalid nonce, associated-data or payload length before charging the key's invocation count.
- The CTR counter block increments as one 128-bit big-endian integer, carrying across all 128 bits; the caller keeps counter blocks unique under a key and makes each CBC IV unpredictable (SP 800-38A Appendix B, Appendix C).
- `CCM_MAX_AAD_LEN` is the largest associated-data length CCM accepts, 2^64 - 2^16 - 1.
- GHASH, the MixColumns multiplication and the CMAC subkey derivation run without secret-dependent branches on the portable path.
- **Breaking:** RSA, ECDSA and ECDH key generation in the C library return `ConditionalTestFailed = 3`, where they returned `InvalidInput = 5`, when the pairwise consistency test fails, and the module is then in its error state.
- **Breaking:** the `oxicrypt` binding crate's `ML_KEM_1024_SEED_LEN` is 64, the `d ‖ z` seed `expand_key` takes, where it was 32.
- **Breaking:** Rust `keygen` in `oxicrypt-ml-dsa` and `oxicrypt-ml-kem`, and `encapsulate` in `oxicrypt-ml-kem`, take an `Rbg` in place of a caller-supplied seed; `expand_key` takes the place of key generation from a stored seed.
- The ML-DSA and ML-KEM internal forms `keygen_internal`, `sign_internal`, `encaps_internal` and `decaps_internal` are behind the `testing-interfaces` feature, default off.
- **Breaking:** `oxi hash` and `oxi hmac` print the file operand after the digest or tag, or `-` for stdin.
- Every `oxi` command that needs randomness, `rand` included, draws it from one HMAC_DRBG-SHA-256 that the module seeds from its own entropy source, instantiated with the personalization string `oxi`.

### Removed

- **Breaking:** the C DRBG instantiate and reseed functions that took caller-supplied entropy are removed: `oxi_hmac_drbg_*_instantiate` and `_reseed`, `oxi_hash_drbg_*_instantiate` and `_reseed`, and the CTR_DRBG `_instantiate_no_df`, `_instantiate_df`, `_reseed_no_df`, `_reseed_df` and `_generate_no_df` functions. The module seeds every DRBG itself; the `OxiDrbg` handle and the `_from_module` functions replace them.
- **Breaking:** the `oxicrypt` Rust binding crate does not provide `HmacDrbgSha256`, `Module::hmac_drbg_sha256` or `DrbgSeed`; use `Drbg` through `Module::drbg`.
- **Breaking:** the fourteen `oxi_aes256_*` C functions and `OxiAes256Key`; `oxi_aes_<mode>_key_new` with the per-mode handles replaces them, so an object built against the earlier header fails to link.
- **Breaking:** the `oxicrypt` binding's `Aes256Key`, `aes256_key`, `aes256_gcm_encrypt`, `aes256_gcm_decrypt` and the `AES256_*` constants; the per-mode key types and the `aes_*` methods replace them, and `aes_gcm_seal` takes a `Drbg` and returns the IV. (#295)
- **Breaking:** GCM encryption under a caller-supplied IV, in Rust and in C; `gcm_encrypt` and `oxi_aes_gcm_seal` replace it. (#295)
- **Breaking:** C functions `oxi_ml_dsa_44_keygen`, `oxi_ml_dsa_65_keygen`, `oxi_ml_dsa_87_keygen`, `oxi_ml_kem_512_keygen`, `oxi_ml_kem_768_keygen`, `oxi_ml_kem_1024_keygen`, `oxi_ml_kem_512_encapsulate`, `oxi_ml_kem_768_encapsulate` and `oxi_ml_kem_1024_encapsulate`, which took a caller-supplied seed. `_expand_key` takes the place of the seeded key generation; `_encapsulate_rbg` is the one encapsulation entry point.

### Fixed

- `oxicrypt-hmac` wipes its copy of the inner digest after the outer hash consumes it.
- `oxicrypt_aes::ctr` refuses an output shorter than its input with `LengthMismatch`.

## [0.26.1] - 2026-11-14

### Added

- Clippy with warnings denied runs for `aarch64-apple-darwin` and `aarch64-unknown-linux-gnu` in CI and the pre-push hook, type-checking only; `CONTRIBUTING.md` lists the command. (#294)
- `scripts/attach-draft.sh` reads the releases list again after creating a draft release until the draft appears, up to `ATTACH_LIST_ATTEMPTS` times (default 6) `ATTACH_LIST_DELAY` seconds apart (default 5), and refuses a non-numeric attempt count before creating anything. (#293)
- `scripts/test-release-scripts.sh` clears git's repository-local environment at start and re-runs itself under an inherited `GIT_DIR`, checking that the repository it names is untouched.

### Fixed

- The `oxicrypt-keccak-accel` test helpers used only by the AVX2 cross-path test are compiled only on x86_64, so clippy with warnings denied passes for aarch64 targets. (#287)

## [0.26.0] - 2026-10-21

- **Breaking:** HMAC_DRBG, Hash_DRBG and CTR_DRBG with a derivation function refuse an entropy
  input shorter than the instantiated security strength on instantiate, reseed and
  prediction-resistance generate, and a nonce shorter than half of it on instantiate: 32 and 16
  bytes for every Hash_DRBG and HMAC_DRBG variant, so SHA-384 callers that supplied 24-byte
  entropy or a 12-byte nonce are now refused, and the AES key length and half of it for CTR_DRBG.
  The refusals are `Error::EntropyInputTooShort`, `Error::NonceTooShort` and a new
  `DrbgError::EntropyInputTooShort` variant, which breaks exhaustive matches on `DrbgError`, and
  reach the C ABI as `OxiResult::EntropyInputTooShort` (29) and `OxiResult::NonceTooShort` (30).
  An instantiate refused by a length check leaves the DRBG uninstantiated. (#288)
- The `oxicrypt` crate gives a Rust program the module through its separately built and signed
  shared library, without compiling any module crate into the program. It never links the static
  archive: on Linux, Android and Windows it links the shared library by its exact file name, and on
  Apple targets, whose linker takes no exact name, it refuses a library directory that also holds
  the archive. It requires the library's verifying-key fingerprint, or an explicit opt-out, at
  build time. At initialisation it checks the library's ABI number, that the library is
  operational with its integrity indicator reading `Passed`, its fingerprint and its active
  profile. It wraps SHA-384, HKDF-SHA384, AES-256-GCM, HMAC_DRBG-SHA-256, ML-DSA-87 and ML-KEM-1024
  with fixed-size types, single-use seeds and secrets zeroed on drop. The crate is outside the
  cryptographic boundary.
- `oxi_abi_version()` returns the C interface's ABI number, 1, which is independent of the release
  version and changes only when the interface breaks compatibility; within a number, a newer
  library serves an older caller, not the reverse. The `oxicrypt` crate accepts any library that
  reports its ABI number and refuses another with `Error::LibraryAbi`. A library without
  `oxi_abi_version`, as every earlier release is, is accepted only at the crate's own release
  version, so any such library of a different release is refused. `abi/v1.txt` in `oxicrypt-ffi`
  records every exported function's parameter and return types and every status code at that
  number, and a test fails when one is removed or changed while the number stays, or when a
  recorded line is edited. Output sizes are not in that record.
- `oxicrypt.h` defines the status codes as `OXI_RESULT_*` constants of the `OxiResult` enum, with the
  values the C functions return.
- **Breaking for C programs linked against a cargo build of the library on Linux or macOS:** the
  shared library's `SONAME` is `liboxicrypt_ffi.so.<ABI>` on Linux, and its macOS install name
  `@rpath/liboxicrypt_ffi.<ABI>.dylib`, so a loader refuses a library of another ABI by name. Cargo
  still writes the plain `liboxicrypt_ffi.so`, so a program linked with `-loxicrypt_ffi` against
  `target/release` now records `liboxicrypt_ffi.so.1`, and the loader refuses to start it (`cannot
  open shared object file`, exit status 127) until the library is deployed under that name: copy
  the build output to the name `scripts/library-file-name.sh` prints and keep the plain name as a
  link to it. Release tarballs ship that layout, and the Windows tarball also ships the MSVC import
  library `oxicrypt_ffi.dll.lib`. Android keeps the plain `liboxicrypt_ffi.so`, the only form an
  application packages, and the Windows DLL keeps its name.
- The integrity signer signs Windows DLLs built with the GNU toolchain, reading the module's
  statics from the DWARF in the DLL when no program database of the name the DLL records is beside
  it (`NoDwarf`, `DwarfForm`, `DuplicateStatic`, `StaticOutsideImage`, `StaticUnlocated`,
  `StaticUnsized`). The four pinned statics are always located exactly or the DLL is refused. The
  other module statics are covered only on two assumptions the reader cannot check: that the
  compiler gives every static with storage a `DW_AT_location`, and that every module crate is
  built with full debug information; a static that breaks either is not seen, where a program
  database would list it. An image with neither a program database record nor DWARF is now
  refused as `NoDwarf` where it was `StaticsUnchecked`.
- Removed the `oxicrypt-pointer` placeholder crate. The `oxicrypt` crate name on crates.io passes
  to the Rust binding at its first publish, and the placeholder versions 1.40.3 and 0.0.1 are
  yanked then.

## [0.25.0] - 2026-10-17

- **Breaking: the pre-operational integrity test verifies an ML-DSA-87 signature** (FIPS 204)
  over the module's loaded image in place of the HMAC-SHA-256 of 0.24.0, one of the two approved
  integrity techniques ISO/IEC 19790 §7.5 permits at Security Level 2, with the module's own
  self-tested `ML-DSA.Verify_internal`. The signature is made under the context string
  `oxicrypt-integrity`. Its CASTs, ML-DSA-87 signature verification and SHA-256, run first in
  `oxicrypt_integrity::KATS`, and the test reports `CastNotRun` unless both have passed. The slot
  is format version 4, 64 KiB, and slots of earlier versions are refused: a binary you built and
  signed with an earlier version is signed again with this one, and one you received is replaced
  with a fresh copy from its publisher. Removed `oxicrypt_integrity::FIPS_INTEGRITY_KEY`,
  `mac_over_file_ranges`, `encode_hmac_hex` and `constant_time_eq`, and from
  `oxicrypt_integrity::slot` the constants `OFF_MAC`, `RANGE_ENTRY_SIZE` and `MAX_RANGES`.
  `slot::encode` takes the slot's fields and signature, and `slot::extent_len` takes entries.
  `SlotImage` loses `flags`, `slot_rva`, `mac` and `ranges` and gains `fields` and `signature`:
  `flags` and `slot_rva` move into `fields`, the extent is `fields.entries`, and the ML-DSA-87
  signature replaces the MAC. (#285)
- **Breaking:** `oxicrypt_integrity::SlotDefect` describes the version-4 slot: its range variants
  are renamed for entries (`NoEntries`, `TooManyEntries`, `EmptyEntry`, `EntryOverflow`,
  `EntryOutOfBounds`), new variants name the other defects, and it is `#[non_exhaustive]`.
  `oxicrypt_integrity::Unreadable` is `#[non_exhaustive]`, `Unreadable::AllMechanismsFailed` is
  removed, and new variants name the read that failed. A read of mapped memory that the environment
  refuses (on Linux and Android, readable or execute-only memory in the process) reports
  `Unreadable`, the test not performed, not slot damage. On Darwin and Windows,
  where the signature input is bounded by the image file's size, a file shorter than the slot's
  signed length reports `Unreadable::FileLength`. `oxicrypt_imageread::ReadError` gains
  `InvalidName` and `NoImage` and is `#[non_exhaustive]`. (#285)
- **The verifying key is a build-time input.** Set `OXICRYPT_INTEGRITY_VERIFY_KEY` (a 2,592-byte
  ML-DSA-87 public key file) or `OXICRYPT_INTEGRITY_VERIFY_KEY_HEX` (its 5,184 hex digits) when
  building. A key of any other length, an all-zero key and a hex value that is not UTF-8 stop the
  build. A build without either compiles, but the module reports `NoVerifyKey` and never becomes
  operational. (#285)
- **Breaking:** `oxicrypt-integrity-sign` signs with a key you generate. `--keygen <dir>` writes
  a key pair, atomically, outside any git work tree: the private key is the 32-byte ML-DSA-87
  key-generation seed, and reading it runs a pairwise consistency test. `--sign` requires
  `--key <signing key>`, signs deterministically, refuses with `SigningKeyAbsent` when the key is
  missing, unreadable or not the key the artifact embeds and with `NoVerifyKey` for an artifact
  built without one, and replaces an artifact only after the signed copy is synced and verified;
  signing through a symbolic link signs the file it names. It exits 3 when `--sign` is refused
  for its key and 4 when `--keygen` fails, and refuses `--key` outside `--sign` or given twice.
  `--show` and `--verify` print the verifying key's fingerprint, `--sign` and `--show` name the
  signature by its SHA-256, and `--show` names a slot defect, whether the slot's key matches the
  embedded key and whether the entries fit the slot. The library's `sign_image` and
  `write_extent` take the key, an `oxicrypt_integrity_sign::SigningKey`. The signer runs on
  Windows too, drawing from `BCryptGenRandom`. `--sign` reminds you to sign a PE image that
  carries a certificate table again with `signtool`, and `--loader` is refused for a Mach-O or
  PE image. (#285)
- **Breaking:** `IntegrityStatus::Mismatch` and `IntegrityError::Mismatch` are renamed
  `SignatureInvalid` (status 2). The status adds `NoVerifyKey` (8), `KeyMismatch` (9) for a slot
  signed for a different key, `SlotDamaged` (10) for a damaged slot, key record or bound import,
  whose remedy is replacing the artifact, and `Refused` (7) when the module refuses a primitive
  the test uses, which the status records rather than leaving `NotRun`. `SlotInvalid` (3) means
  only that the slot is the unsigned template the build emits, and `Unreadable` (4) that the
  test was not performed. No status prescribes signing: a never-signed build and a signed one
  whose slot was erased read the same, so `oxi`, the C ABI documentation and the guides advise
  signing only a binary you built yourself and otherwise obtaining a fresh copy.
  `oxicrypt_integrity::status_detail()` and the C function `oxi_integrity_status_detail()` give
  the failure in words, and
  `oxicrypt_integrity::verify_key_fingerprint()` and `oxi_integrity_key_fingerprint()`, which
  takes the buffer's length and returns `BufferTooSmall` for one under 32 bytes, give the
  fingerprint of the key the module trusts. (#285)
- `oxi --integrity` prints the key fingerprint, a `detail:` line and any start error. It starts
  the module with the same self-tests as every other command, exits 3 when the test was not
  performed or could not decide, naming the CAST when an integrity CAST failed, and exits 4
  naming the test when the image matches but a later self-test fails. (#285)
- **The integrity extent covers every file-backed byte the loader maps**: ELF on Linux (glibc)
  and Android (bionic) for x86-64 and AArch64, Mach-O dylibs on macOS for arm64 and x86_64, and
  PE32+ DLLs and EXEs on Windows for x86_64. The signer types each byte from the image's own
  relocation, fixup and import tables, records the loader for an ELF image (`--loader
  glibc|bionic` overrides it for `--sign`, `--verify` and `--show`), and `--show` reports the
  bytes and entries of each kind. The signed image ends where a Mach-O code signature or a PE
  certificate table begins, so a platform signature can be added after integrity signing.
  `docs/design/integrity-extent-v2.md` states the typing for each format. (#285)
- The integrity test no longer reads the backing file in place of the loaded image. On Linux
  and Android it reads through `/proc/self/mem` and then `process_vm_readv`, so a non-dumpable
  process still verifies itself, and a process without `/proc/self/maps` reports `Unreadable`.
  Initialised writable data is read from the image file the loader reports, including a library
  mapped from inside an APK and the image's own slice of a universal Mach-O file; thin dylibs are
  signed before `lipo` joins them. A second load of the same library, as by `dlmopen`, does not
  disturb the first one's test. `oxicrypt-imageread` reads the thread id through the `gettid`
  system call, so it links against glibc older than 2.30. (#285)
- `oxicrypt-integrity-sign` refuses, by name, an image whose layout it cannot type, and
  `docs/design/integrity-extent-v2.md` describes the refusals for each format. Among them are an
  ELF segment both writable and executable (`WritableExecutable`), the x86-64 PLT-rewrite tags
  (`PltRewrite`), and a PE TLS index or delay-load module handle in constant bytes (`TlsIndex`,
  `DelayLoadHandle`). It refuses an image in which a module static the module must start from
  zero-fill is file-backed (`FileBackedStatic`), and one whose module statics it cannot name
  (`StaticsUnchecked`). It reads them from the
  image's symbol table or, where that does not name them, from the debug file beside the
  artifact: the file an ELF `.gnu_debuglink` names, there or in `.debug/`, the dSYM whose
  `LC_UUID` is the image's, or the program database a PE CodeView record names, with its GUID
  and age; keep that file beside the artifact when signing. `--verify` verifies the signature
  before it classifies the image, names a slot typed for a different loader than the artifact
  declares (`LoaderMismatch`), and decodes every Mach-O chain word and PE import record against
  the signed table (`FixupMismatch`, `ImportMismatch`). (#285)
- `cargo xtask sign` builds, signs and verifies an artifact, and refuses, before building, an
  environment that lacks a link setting the format needs, naming each one missing: for Apple
  targets chained fixups, the zero-fill segment, unmerged globals on arm64
  (`-C llvm-args=-aarch64-enable-global-merge=false`), full debug information, a packed dSYM and
  a `MACOSX_DEPLOYMENT_TARGET` of at least 12.0 on arm64 and 13.0 on x86_64; for Windows `.bss`
  in a section of its own (`-C link-arg=/MERGE:.bss=.zbss`) and full debug information; for
  Android 16 KiB pages. (#285)
- **Release artifacts cover Android.** The release workflow
  builds the C library for Android arm64 and x86_64 beside Linux, macOS and Windows, and signs
  every shared library and `oxi` in its format's order; the static archive ships unsigned. Each
  shared library is loaded through `oxi_init` and each `oxi` run before release, on the runner
  that built it or, for Android x86_64, an emulator, except Android arm64, which is verified
  offline only. A release is signed with the project's release key, whose public half is
  `keys/release-integrity-verify.pub`, only for a published release whose `vX.Y.Z` (or
  `vX.Y.Z-suffix`) tag names a commit on `main`, and each provenance file records the key
  source, the key's fingerprint and the SHA-256 of the artifact's signature. (#285)
- The integrity check wipes the buffers it owns when they are dropped, and ML-DSA-87
  verification, key generation and signing wipe every intermediate they own, on every return
  path. (#285)
- While the power-up self-tests run, the guarded `*_internal` functions and output points are open
  only to the thread running them. A call from any other thread made while initialisation is
  running, or paused, returns `NotOperational` naming `SelfTest`; once the module is
  `Operational`, every thread is admitted. A service's check in `Operational` is one atomic load.
  A self-test that unwinds out of initialisation leaves the module in `Error`. The `parallel`
  builds of ML-KEM, ML-DSA and SLH-DSA check the module state once on the calling thread and pass
  the proof to their worker threads, which until the module is operational come from a pool each
  crate keeps for its own sweeps, so an application whose rayon workers all wait in `initialize`
  cannot starve the self-tests. (#285)
- **Breaking:** `oxicrypt_module::Error` is `#[non_exhaustive]`. Initialising a module whose
  initialisation failed returns the new `Error::AlreadyFailed` (formerly `NotOperational`), and
  runs no test: a failed initialisation is
  terminal until the process restarts. The C function `oxi_init` still returns `NotOperational`
  for it. A module that fails initialisation because a conditional self-test latched `Error`
  while the power-up tests ran stays in `Error`. `initialize` called from inside a self-test
  returns `NotOperational` naming `SelfTest`. A platform that gives the initialising thread no id
  the module can record fails initialisation with `SelfTestFailed` naming
  `oxicrypt_module::THREAD_ID_CHECK`, and `oxicrypt-module` does not compile for a target without
  64-bit atomics. (#285)
- **Breaking:** the module tests itself on demand by restarting.
  `oxicrypt_integrity::verify_loaded_image()` runs only inside the power-up self-tests; at any
  other time it runs nothing, changes no state and returns `IntegrityError::Module`, carrying
  `AlreadyInitialized` once the module is operational (a call before initialisation no longer
  latches `Error`). A failing `oxicrypt_integrity::ml_dsa_cast()` latches `Error` on every path,
  including a direct call on an operational module; a call the module refuses, before
  initialisation or from another thread during the self-tests, runs nothing and changes nothing.
  `oxi selftest` shows the integrity test's verdict from the process's start instead of running
  it again, and runs the algorithm self-tests again. (#285)

- Added LMS signature verification for all 80 (LMS, LM-OTS) parameter pairs of SP 800-208
  §4.1 (SHA-256), §4.2 (SHA-256/192), §4.3 (SHAKE256/256) and §4.4 (SHAKE256/192), each its own
  approved `Lms…Verify` service, with the service discriminants unchanged. (#281)
- Added four LMS known-answer self-tests to the power-up set, one per hash adapter (SHA-256 and
  SHAKE256 at N = 32 and N = 24). Each verifies a NIST ACVP sigVer vector marked valid and
  rejects one marked invalid, on the pair's H = 5, W = 1 instance. (#281)
- Added `oxicrypt_lms::verify_any` and the C function `oxi_lms_verify_any`, which verify an LMS
  signature under whichever of the 80 parameter pairs the public key's typecodes name. Input
  naming no pair is refused as `VerifyAnyError::Unroutable` (`InvalidInput = 5` in C), distinct
  from a signature that fails to verify (`VerificationFailed`, `TagMismatch = 22` in C). (#277)
- **Removed LMS key generation and signing.** SP 800-208 §8.1 confines both to hardware modules,
  so `oxicrypt-lms` offers verification only. A caller that generates keys or signs with
  `oxicrypt-lms` must move that work to a hardware module. Removed:
  - Rust: `keygen`, `keygen_internal`, `keygen_from_parts`, `sign`, `sign_internal`,
    `LmsPrivateKey`, `LmsSigningKey` and `PRIVATE_KEY_LEN`, from every per-pair module and from
    the crate root, and each per-pair module's `KATS`. The crate-level `oxicrypt_lms::KATS` holds
    the LMS self-tests.
  - The 80 `Lms…Sign` variants of `oxicrypt_module::Service`.
  - The `alloc` and `parallel` features of `oxicrypt-lms`, and with them its `rayon` and
    `oxicrypt-zeroize` dependencies. A build enabling `oxicrypt-lms/alloc` or
    `oxicrypt-lms/parallel` must drop the feature.
  - C ABI: `oxi_lms_keygen`, `oxi_lms_sign`, the 80 per-pair `oxi_lms_<pair>_keygen` and 80
    `oxi_lms_<pair>_sign` functions, and `OXI_LMS_PRIVATE_KEY_LEN`. `oxi_lms_verify` and the 80
    `oxi_lms_<pair>_verify` functions remain.
  - `acvp-harness`: the LMS `keyGen` and `sigGen` handlers, leaving 83 registered handlers. LMS
    `sigVer` is served under revisions `1.0` and `SP800-208`. (#281)
- Fixed `oxi_init` in the C library skipping the power-up self-tests of eight algorithm crates it
  links. It now also runs the known-answer tests for the XOFs (SHAKE, cSHAKE, KMAC, TupleHash and
  ParallelHash), CMAC, the KDFs, the TLS KDFs, ML-KEM, ML-DSA, SLH-DSA and XMSS, so the C library
  self-tests every approved algorithm crate it links, directly or through another dependency,
  before it becomes operational. (#284)
- Fixed `oxicrypt_module::initialize_with_profile` changing the active algorithm profile when
  called after the module was initialised, or while another call was running the power-up
  self-tests. Only the call that initialises the module sets the profile; every other call
  leaves it unchanged, as the `oxi_init` documentation states. (#285)
- Fixed the SLH-DSA power-up self-tests to the form FIPS 140-3 IG 10.3.A item 16 requires.
  `oxicrypt_slh_dsa::KATS` now holds six CASTs: key
  generation compared to a precomputed private key, deterministic signature generation compared
  to a precomputed signature, and verification, which must accept a fixed signature and reject it
  with one bit flipped, each on SLH-DSA-SHA2-128f and SLH-DSA-SHAKE-128f. The expected values are NIST ACVP-Server vectors, vendored under
  `vendor/nist/` and extracted by `scripts/slh_dsa_cast_extract.py`. **Removed** the
  per-parameter-set `KATS` constants (`slh_dsa_sha2_128f::KATS` and the eleven like it);
  `oxicrypt_slh_dsa::KATS` is the only SLH-DSA self-test slice. (#284)
- Fixed the ML-KEM power-up self-tests to compare against precomputed values, as FIPS 140-3
  IG 10.3.A item 14 requires. `oxicrypt_ml_kem::KATS` now holds four CASTs on ML-KEM-1024: key
  generation from fixed d and z compared to the expected decapsulation key and the encapsulation
  key it contains, encapsulation from a
  fixed encapsulation key and m compared to the expected ciphertext and shared secret, and
  decapsulation of a valid and of a modified ciphertext compared to the expected shared secret,
  which covers the implicit-rejection path. The expected values are NIST ACVP-Server vectors,
  vendored under `vendor/nist/` and extracted by `scripts/ml_kem_ml_dsa_pbkdf_cast_extract.py`.
  **Removed** the per-parameter-set `self_test`, `KAT_ENTRY` and `KATS` items of `ml_kem_512`,
  `ml_kem_768` and `ml_kem_1024`; `oxicrypt_ml_kem::KATS` is the only ML-KEM self-test slice.
  (#284)
- Fixed the ML-DSA power-up self-tests to compare against precomputed values, as FIPS 140-3
  IG 10.3.A item 15 requires. `oxicrypt_ml_dsa::KATS` now holds five CASTs. Three meet item 15 on
  ML-DSA-87 with NIST ACVP-Server vectors: key generation from a fixed ξ compared to the
  expected private key, deterministic signature generation compared byte for byte to the
  expected signature, and verification, which must accept a fixed valid signature and reject it
  with one bit of c̃ flipped. Two more follow the Note 23
  recommendation that signing CASTs cover the rejection-sampling paths, using NIST's list of
  rejection test cases: one on ML-DSA-87 that rejects on the z bound, the r0 bound and the
  number of hints, and one on ML-DSA-44 that also rejects on the ct0 bound. NIST publishes those
  cases as SHA-256 digests of the key pair and the signature, so these two compare digests.
  All vectors are vendored under `vendor/nist/`, with the ACVP ML-DSA specification
  draft-celi-acvp-ml-dsa-01 the rejection cases come from. **Removed** the per-parameter-set
  `self_test`, `KAT_ENTRY` and `KATS` items of `ml_dsa_44`, `ml_dsa_65` and `ml_dsa_87`;
  `oxicrypt_ml_dsa::KATS` is the only ML-DSA self-test slice. (#284)
- Fixed the PBKDF2 power-up self-test to use an iteration count of at least two, as FIPS 140-3
  IG 10.3.A item 8 requires. `oxicrypt_kdf::KATS` now holds one PBKDF2 CAST, a SP 800-132 master
  key derived with PBKDF2-HMAC-SHA2-224 from a NIST ACVP-Server vector with an iteration count of
  398, a 224-bit salt and a 240-bit key, in place of the two iteration-count-1 tests.
  **Removed** `pbkdf2_self_test_sha1` and `pbkdf2_self_test_sha256`, a breaking change for a caller
  of either; `pbkdf2_self_test_sha224`, documented in the API manifest, replaces them. (#284)
- Fixed integrity-signed binaries that macOS on Apple silicon refused to launch. Writing the
  integrity slot leaves the binary's code signature stale, so an Apple artifact is signed in this
  order: code sign, code sign again with the same identity and options, integrity sign with
  `--reserved-against` naming the first result, then code sign a final time with the same
  identity and options. `--reserved-against` measures which of the four load-command fields
  `codesign` rewrites and leaves those out of the extent, so the final code signature disturbs
  nothing the integrity signature covers; any other difference is refused (`ReservationDiff`).
  For a PE image that will be Authenticode-signed, the reference is the image as linked and the
  artifact the image after one `signtool` run. `--reserved-against` applies to `--sign` and
  `--show` of one Mach-O or PE artifact. `cargo xtask sign` follows that order for every Apple
  target,
  `oxicrypt-integrity-sign --sign` reminds you to code sign a Mach-O artifact, `oxi` names the step
  when it refuses to start, and the macOS release artifacts are code signed after integrity
  signing. (#280, reported by @seanok)
- Fixed the `acvp-harness` LMS `sigVer` handler failing a whole test group when one test case
  carried a signature of the wrong length for the group's parameter pair. That test case is now
  graded `testPassed: false`, as the XMSS and ML-DSA handlers grade a malformed signature, and a
  signature whose embedded typecodes are not the group's pair is likewise graded failed. A public
  key of the wrong length still fails the group. (#284)
- **Breaking: the module now refuses to produce output outside `SelfTest` and `Operational`, for
  objects built earlier as well as new ones.** Each output entry point checks the module state
  once per call and returns `Error::NotOperational` in `PowerOff`, `Error` and
  `IntegrityUnverified`, so an object built while the module was operational produces nothing
  after the module enters its error state. Changed signatures:
  - Every public `*_internal` function checks the new
    `oxicrypt_module::require_self_test_started` first and returns `Result`. The sampling and
    arithmetic helpers behind ECDSA, RSA and DH return the refusal as `NotOperational` rather
    than as `InvalidInput` or a failed verification.
  - `finalize` on the SHA-1, SHA-2 and SHA-3 hashers, `finalize` on `Hmac`, `squeeze` and
    `finalize_into` on the SHAKE, cSHAKE, KMAC, TupleHash and ParallelHash types, and `finalize`
    on the LMS hash adapters return `Result`. `update` and `absorb` stay infallible.
  - `encrypt_block` and `decrypt_block` on `Aes128Key`, `Aes192Key` and `Aes256Key`, and
    `oxicrypt_aes::ctr_xor` and `oxicrypt_cmac::cmac_tag`, return `Result`. The `BlockCipher`
    trait's methods are now `encrypt_block_with` and `decrypt_block_with`, which take a
    proof of the new type `SelfTestStarted`.
  - `oxicrypt_rsa::pss` and `oxicrypt_rsa::oaep` encode, decode and verify functions return
    `Result<Option<_>, Error>` or `Result<bool, Error>`.
  - `Conditioner::startup_kat` returns `Result<bool, Error>`.
  - The hidden traits `oxicrypt_hmac::BlockHash` and `oxicrypt_kdf::PrfHmac`, and the public
    traits `oxicrypt_drbg::HashAlg` and `oxicrypt_drbg::HmacAlg`, changed signatures.
  - The key accessors return `Result` and refuse outside `SelfTest` and `Operational`: the CSP
    accessors `private_scalar` (ECDSA P-256 and P-384), `seed` (Ed25519) and `prk` (HKDF), and
    the public-key accessors `public_key` (ECDSA P-256 and P-384, Ed25519) and `modulus_bytes`
    and `public_exponent` (RSA-2048, RSA-3072 and RSA-4096). The C functions that return a
    public key, modulus or exponent from a handle return `NotOperational = 1` in the same
    states.
  - The HKDF, SP 800-108, PBKDF2, TLS 1.2 PRF and TLS 1.3 HKDF-Expand-Label output functions
    zeroize the output buffer when they return an error, so a refusal partway through never
    leaves derived bytes behind.
  - `oxicrypt_rsa::keygen::generate_2048`, `keygen3072::generate_3072` and
    `keygen4096::generate_4096` are renamed `generate_2048_internal`, `generate_3072_internal`
    and `generate_4096_internal`, refuse outside `SelfTest` and `Operational`, and their modules
    are hidden; `KeygenError` gains a `Module` variant. The approved services are
    `RsaPrivateKey2048::generate` and its 3072-bit and 4096-bit counterparts. (#285)
- **Breaking:** new enum variants. `ModeError::Module`, `IntegrityError::Module`,
  `DrbgError::Module`, `EntropyError::Module`, `TimerError::Module` and `SourceError::Module` carry
  the module's refusal. `IntegrityError` is now `#[non_exhaustive]`. An entropy
  pipeline that meets a refusal reports `EntropyError::Module` and is not poisoned, where it
  previously reported `NotReady` or `ConditionerKat`; `JitterSource::new` reports
  `TimerError::Module` where it reported `TimerError::Unavailable`. (#285)
- **Breaking:** the public arithmetic modules `oxicrypt_ecdsa::{p256_point, p256_scalar,
  p384_point, p384_scalar}`, `oxicrypt_eddsa::{edwards, scalar}`, `oxicrypt_rsa::{mont*, bigint*,
  pkcs1_v15, pss, oaep}` and `oxicrypt_sha::keccak`, and the accelerator functions
  `oxicrypt_aes_accel::{encrypt_block, decrypt_block, ghash_mul}` and
  `oxicrypt_sha_accel::sha256_compress`, and the `oxicrypt_aes::modes::BlockCipher` trait, are
  hidden from the documentation. They are building
  blocks outside the module's service interface. (#285)
- **Breaking (C):** the AES functions of the C library, and the HMAC-DRBG `reseed` and
  `generate` functions, return `NotOperational = 1` once the module has left `Operational`, for
  handles created earlier. `oxi_integrity_status` can return `Refused = 7`. (#285)
- Fixed HKDF-Expand never returning in a release build when asked for exactly 255 blocks, the
  RFC 5869 maximum: its one-byte block counter wrapped to 0 after the last block, and the loop
  compared it with 255 again. (A debug build panicked on the overflow instead.) The SP 800-108
  counter-mode loop had the same shape at `u32::MAX` blocks. TLS 1.3 HKDF-Expand-Label and the
  Hash_DRBG derivation function now refuse more than 255 blocks with `InvalidInput`, where they
  previously wrapped their counter and returned output RFC 5869 and SP 800-90A do not define. (#285)
- `tls13_hkdf_expand_label` and `tls13_derive_secret` (and their C functions) refuse an output
  longer than 65535 bytes with `InvalidInput`; HkdfLabel previously stated a saturated length. (#285)
- `tls13_hkdf_expand_label` and `tls13_derive_secret` (and their C functions) refuse a label that
  is empty or longer than 249 bytes, or a context longer than 255 bytes, with `InvalidInput`; they
  previously truncated it silently into a different `HkdfLabel`. RFC 8446 §7.1 bounds the
  prefixed label to 7–255 bytes and the context to 0–255. (#285)
- Hash_DRBG zeroizes its working buffers (the seed material holding the entropy input, copies of
  `V`, and the derivation and generation blocks) on every return path, and PBKDF2 no longer
  increments its block counter past the last block. (#285)
- `EntropyRng` no longer prints its buffered conditioned output in its `Debug` output, and
  zeroizes that buffer as soon as it is drained, and when it is dropped or unwrapped. (#285)
- Fixed `maxwell independence` exiting successfully, with no input hash in its sidecar, when the
  module did not start; it now exits with a failure. The signer, `collect` and `maxwell` also
  run the XOF self-tests. (#285)
- Corrected `docs/api.md`, which listed `oxicrypt-zeroize`, `oxicrypt-sha-accel`,
  `oxicrypt-aes-accel`, `oxicrypt-timer` and `oxicrypt-entropy` as outside the cryptographic
  boundary. They are inside it. It now lists `oxicrypt-keccak-accel` and `oxicrypt-imageread`,
  and marks `oxicrypt-module` as `no_std` (#233).
- Corrected `SECURITY.md`, which listed the C ABI among the things inside the cryptographic
  boundary. It sits outside the boundary and remains in scope for reports (#233).
- The crate documentation of each in-boundary crate that uses `unsafe` points to the accounting in
  `AGENTS.md` and the Security Policy. Four of those crates listed the others and omitted
  `oxicrypt-imageread`, and `oxicrypt-imageread` had no pointer (#194).

## [0.24.0] - 2026-08-19

- **Renamed the release artifacts.** The C library archive is now
  `oxicrypt-ffi-<tag>-<platform>.tar.gz`, was `oxicrypt-<tag>-<platform>.tar.gz` through v0.23.2 — it
  is one delivery form of the module rather than the module, and the bare name said otherwise. A
  script that fetches the latest release by asset name must be updated; releases up to v0.23.2 keep
  their original names. (#274)
- Added the covered extent to `oxi --integrity`, reported where a comparison happened. (#274)
- Added the remaining six HMAC variants to `oxi hmac` — `sha512-224`, `sha512-256` and the four
  SHA3 sizes — so the command reaches every variant the power-up self-tests cover. (#274)
- Added `oxi selftest`, which runs the module's self-tests on demand and reports each one by name
  with the vector it is checked against, ending in an explicit indicator. A failure places the module
  in the error state. (#274)
- Added the remedy to the CLI's startup failure, which now names the two commands that fix it —
  installing the signer and running it against the binary. (#274)
- Added signed `oxi` binaries to the release artifacts, per platform, in their own tarball with a
  provenance record. (#274)
- Added the CLI's case to `docs/integrity-signing.md`, the one home for signing an artifact. (#274)
- Added `verify_image` to `oxicrypt-integrity-sign`, one implementation of the offline check, shared
  by the tool's `--verify` and the CLI's read-back. (#274)
- Added `oxicrypt-imageread`, which reads the module's own loaded image on Darwin and Windows
  through `mach_vm_read_overwrite` and `ReadProcessMemory`. Every other target, Linux and Android
  included, compiles to a stub. (#273)
- Completed the pre-operational integrity test on macOS and Windows. The signer could sign a Mach-O
  or PE artifact that the runtime had no way to verify, so the module never became operational on
  either. (#273)
- Changed the Darwin extent to begin at the first `__TEXT` section, excluding the Mach header and
  load-command table, which `codesign` rewrites. (#273)
- Added `Unreadable::SelfReadFailed`, reported when the kernel refuses to copy the module's own
  image. (#273)
- Changed the in-boundary unsafe accounting to six exception crates of twenty-eight, from five of
  twenty-seven. `oxicrypt-integrity` keeps `#![forbid(unsafe_code)]` on every target. (#273)
- Added a guard deriving each algorithm profile's membership from the three gating
  predicates and failing when the approved-services table or either manifest disagrees.
- Corrected the Rust version stated in the build documentation, which named 1.94 in four
  places where the workspace requires 1.95.
- Added a guard tying every Rust-version statement in the tree to `Cargo.toml` and
  `rust-toolchain.toml`, the two files that own those values.
- Added Mach-O and PE32+ classification to the integrity signer, which previously refused
  both formats by name. Each hashes the region its loader maps executable and non-writable.
- Added a check that `oxi`'s power-up inventory covers every algorithm crate its subcommands
  reach. The module requires an integrity group; it does not require this, so a subcommand
  added without its known-answer tests would have started.
- Added `docs/integrity-signing.md`, the one home for signing an artifact against the
  pre-operational integrity test. `docs/building.md`'s signing section named a build command
  that errors, a slot size 256 times smaller than the real one, and a MAC over the whole file.
- Added `oxi --integrity`, which reports the pre-operational integrity test's outcome and what
  to do about it. Handled before initialization, so it works on a binary that cannot start.
- Added `cargo xtask sign`, one implementation of build-then-sign shared by local builds and CI.
- Corrected `oxicrypt-cli`'s README and a comment in `oxi`, both of which said the CLI skips
  its power-up known-answer tests. It runs them, including the pre-operational integrity test,
  and therefore must be signed before it will start — which `cargo install` cannot do.
- Corrected the intra-doc links across the workspace, which pointed at private items and at
  bracketed text that is not a link. `cargo doc` now builds clean under `-D warnings`.
- Aligned the CNSA 2.0 profile with CNSSP-15 (March 2025) Annex B. The suite names AES-256,
  ML-KEM-1024, ML-DSA-87, SHA-384 or SHA-512, and the SP 800-208 stateful hash-based signatures;
  it names no Keccak-family hash or XOF for a software module, and SHA-3 appears there only for
  internal hardware functionality.
- Aligned the CNSA 1.0 profile with CNSSP-15 (October 2016) Annex B: AES-256, ECDH and ECDSA on
  P-384, SHA-384, and Diffie-Hellman and RSA at a minimum 3072-bit modulus, together with the
  supporting services those need at matching strength.
- Added `AlgorithmProfile::Migration`, the union of the two suites, for a deployment running
  classical and post-quantum algorithms side by side. It is not a CNSA profile; the C ABI selects
  it with profile `3`.
- Each profile membership cites the clause of CNSSP-15 that admits it, and a test asserts each
  profile's membership exactly, over every service, in both directions.
- Removed PBKDF2 and the TLS KDFs from both CNSA profiles. Neither edition of CNSSP-15 names a
  password-based or protocol-specific key derivation function, and neither is required in order to
  operate an algorithm the suites do name.

  **Consumers selecting a CNSA profile should read the two entries above as a behaviour change.**
  Services outside the suite as CNSSP-15 defines it now return `Error::AlgorithmRestricted` where
  earlier versions permitted them — under CNSA 1.0 that includes SHA-256, SHA-512 and their HMAC,
  DRBG and KDF variants, the post-quantum algorithms and the stateful hash-based schemes; under
  CNSA 2.0 it includes the Keccak-family hashes and XOFs. A deployment that needs the previous
  breadth selects `Migration`, or `Unrestricted` for anything beyond the two suites. (#265)
- Scoped `oxicrypt-xmss` to signature verification. **Breaking: `keygen`, `sign` and
  `XmssPrivateKey` are removed from the crate, and `oxi_xmss_keygen` and `oxi_xmss_sign` from the
  C ABI. (#264)**
- Aligned XMSS address encoding with RFC 8391. **Breaking: signatures at any leaf index other than
  zero verify differently than in earlier versions. (#264)**
- Added externally produced XMSS verification vectors from six independent sources, and made the
  power-up self-test a CAST over one of them. (#264)
- Removed the XMSS `keyGen` and `sigGen` ACVP handlers; `sigVer` remains. (#264)

- Added `oxicrypt_integrity::status()` and `IntegrityStatus`, reported across the C ABI as
  `oxi_integrity_status()`, retrieving the pre-operational integrity test's outcome separately from
  `initialize_with_tests` (#262).
- Aligned the release workflow with the signer's one-target interface, and its provenance record now
  states that the static archive ships unsigned (#262).
- Corrected the documents that placed `oxicrypt-ffi` inside the cryptographic boundary. It is
  outside, as Security Policy §1 and `doc-guard` both state (#262).
- Corrected the LAMA manifest, which described `oxicrypt-integrity-sign` as unpublished and omitted
  its seven public items (#262).
- Corrected two comments that said the integrity group cannot be skipped. It cannot be omitted (#262).
- Added a test for the empty-integrity-group refusal, which had a purpose-built control that no test
  invoked (#262).
- Hardened the `integrity-probe` tests against `ETXTBSY` under `cargo test`, which runs them in one
  process where `cargo nextest` gives each its own (#262).
- Added the three integrity `tools/` members to the README's workspace layout (#262).
- Added loader-invariant image verification to the pre-operational software integrity test. The
  module verifies the bytes the loader mapped from the signed artifact rather than the on-disk file,
  so a shared library verifies itself rather than the host process that loaded it. The signer writes
  the extent as a range table into a 16 KiB slot and computes the reference MAC offline from the
  file. **The slot format is not backward compatible: every artifact must be re-signed.** (#262).
- Required the pre-operational integrity test at initialization. `initialize_with_tests(integrity,
  tests)` and `initialize_with_profile` both take the integrity group as a parameter, and a module
  initialized with an empty group enters the new `IntegrityUnverified` state instead of becoming
  operational. No interface exists, at any visibility, to declare the test passed without running
  it. **Breaking: `initialize()` is removed; every caller passes `oxicrypt_integrity::KATS`.** (#262).
- Added `State::IntegrityUnverified` and `Error::IntegrityNotAttested`, reported across the C ABI as
  `OxiResult::IntegrityUnverified` (28) (#262).
- Added a four-value status indicator to the integrity test — `Mismatch`, `SlotInvalid`,
  `Unreadable`, `CastNotRun`. An environment that cannot supply the module's own bytes reports
  `Unreadable` and does not become operational (#262).
- Added the HMAC-SHA-256 CAST to `oxicrypt_integrity::KATS`, ahead of the integrity test. The test
  refuses to run before it has passed (#262).
- Added `oxicrypt-integrity-sign`, the signer, as its own published crate, moved out of
  `oxicrypt-integrity`. An oxicrypt build must be signed before it will run, so the signer installs
  with `cargo install oxicrypt-integrity-sign` and is also a library a build script can call. It is
  a build tool outside the cryptographic module and is not FIPS-validated (#262).
- Removed `--staticlib-target`. A static archive has no loadable image; the consumer signs the
  binary the archive is linked into (#262).
- Corrected the integrity test's citation to ISO/IEC 19790:2012 §7.10.2.2 across the crate metadata,
  README, `docs/api.md`, `oxicrypt-module` and the LAMA manifests. IG 10.3.A remains cited where it
  governs pairwise consistency tests and algorithm CASTs (#262).
- Corrected oxicrypt-slh-dsa's FIPS 205 citations, which named §9 internal functions for the
  external API, Algorithm 17 for internal key generation, §10 for the SHAKE and SHA-2
  instantiations, and a Table 5 the standard does not contain. (#242)

## [0.23.2] - 2026-08-12

- Corrected the description of the five in-boundary `unsafe` exception crates, which called them
  audited across 66 lines. Nothing in the repository records an audit; they are isolated so that
  they are readily auditable. The published `description` of `oxicrypt-aes-accel`,
  `oxicrypt-keccak-accel`, `oxicrypt-sha-accel` and `oxicrypt-timer` carried the claim to
  crates.io. `doc-guard`'s `UNSAFE_EXCEPTIONS` and the phrase it requires in `AGENTS.md` move with
  it. (#242)
- Removed the claim that the module is validated from 37 lines across the rustdoc, `README.md`,
  `ISA.md`, `docs/api.md`, `docs/building.md`, the LAMA manifest and four `Cargo.toml` files. The
  module targets FIPS 140-3 Level 1 and has not completed CMVP. Input validation, wrapper
  shape-checking and measured timing keep the word. (#242)

- Fixed a panic in the CTR_DRBG derivation function on combined `entropy || nonce ||
  personalization` inputs of 152 to 192 bytes, across `instantiate_df`, `reseed_df`,
  `generate_df` and their C ABI mirrors. (#250)
- Corrected twelve SP 800-108 citations in `oxicrypt-kdf`. That document numbers the modes §4.1
  counter, §4.2 feedback and §4.3 double-pipeline; its §5 is Key Hierarchy. (#242)
- Corrected `oxicrypt-kdf`'s counter-width documentation. SP 800-108r1 permits any `1 <= r <= 32`;
  the restriction to byte-aligned widths is this implementation's. (#242)
- Corrected three SP 800-56C Rev. 2 citations in `oxicrypt-kdf` that named sections which do not
  exist. (#242)
- Corrected `oxicrypt-drbg`'s conditional-self-test section, which described repetition-count and
  adaptive-proportion tests. Neither exists here, and both are SP 800-90B entropy-source tests. (#242)
- Corrected `oxicrypt-drbg`'s module-gating claim. Four of twenty-two public entry points gate; the
  instantiate paths do, reseed and generate do not. (#242)
- Corrected `oxicrypt-drbg`'s health-test attribution. SP 800-90A §11.3 does not require error-path
  or uninstantiate testing; these checks exceed it. (#242)

- Corrected `oxicrypt-dh`'s rejection-sampling rationale, which gave the acceptance probability as
  about 50%. Computed from the group's own `q`, rejection is about 2^-66. (#242)
- Corrected three SP 800-56Ar3 citations in `oxicrypt-dh` from §5.6.2.3.1 to §5.6.2.3.2. The crate
  implements partial public-key validation. (#242)
- Corrected the description of `oxicrypt-dh`'s self-test, whose negative case is the order-2 element
  `p - 1` rather than a tampered peer key. (#242)
- Removed `oxicrypt-ecdh`'s claim that its pairwise-consistency comparison is constant-time. It is
  the derived equality on a byte array. The scalar-multiplication timing claims stand: ct-validation
  measures both CDH paths. (#242)
- Added `AlgorithmRestricted` to both `oxicrypt-ecdh` shared-secret error lists. (#242)
- Corrected `oxicrypt-tls-kdf`, documented as the TLS 1.2 KDF under SP 800-135. It also implements
  the TLS 1.3 KDF, which that document does not cover. (#242)

- Corrected `oxicrypt-ml-kem`'s FIPS 203 citations, which carried the initial public draft's
  numbering. K-PKE is Algorithms 13-15 in §5 and the internal ML-KEM functions are 16-18 in §6. (#242)
- Corrected `oxicrypt-ml-kem`'s Barrett-reduction documentation. It reduces to approximately
  `(-q, q)`, not `[0, q)`: `barrett_reduce(-1)` returns `-1`. (#242)
- Corrected `oxicrypt-ml-kem`'s basemul documentation. Its output carries an extra `R^-1` factor,
  not `R`. (#242)
- Corrected `oxicrypt-ml-dsa`'s FIPS 204 citations. That document has no §8; the sampling
  algorithms are §7.3, and ExpandA/RejNTTPoly and ExpandS/RejBoundedPoly were transposed. (#242)
- Corrected `oxicrypt-ml-dsa`'s side-channel documentation, which claimed the norm checks have
  data-independent control flow. They return on the first out-of-bound coefficient. (#242)
- Removed the constant-time claims from `oxicrypt-ml-kem`. No ct-validation target measures either
  post-quantum crate. (#242)

- Corrected `oxicrypt-eddsa`'s documentation, which described reduction, `muladd`, scalar
  multiplication and point compression as still to come. All of them ship. (#242)
- Removed three constant-time claims from `oxicrypt-eddsa` that no measurement covers: the field
  module's blanket claim, `ct_eq`, and `decompress`. (#242)
- Corrected the standard citations across the symmetric crates. FIPS 180-4, FIPS 202, SP 800-38B
  and SP 800-185 hold no example vectors in the appendices these crates cited, and FIPS 197
  Appendix C is a pointer rather than a source. The known-answer values are unchanged. (#242)
- Corrected the FIPS 140-3 IG attributions in `oxicrypt-sha`, `oxicrypt-hmac` and `oxicrypt-cmac`.
  IG 10.3.A requires one CAST per algorithm family, not one per variant, and IG D.G is Key
  Transport Methods. (#242)
- Removed the constant-time claims from `oxicrypt-aes`, `oxicrypt-aes-accel`, `oxicrypt-cmac` and
  `oxicrypt-xof`. No ct-validation target measures AES, GHASH, HMAC, CMAC or the XOFs. (#242)
- Corrected `oxicrypt-aes`: ECB exists for the ACVP harness, not for CTR_DRBG, KW/KWP or CMAC;
  `KATS` holds 23 entries, not 12; AES-NI hardening ships behind `accel-aes`. (#242)
- Removed `oxicrypt-aes-accel`'s claim that its equivalence to the portable path is proven. The
  oracles exist but no gate enables `accel-aes`. (#242)
- Corrected the enumeration of the five `unsafe` exception crates in `oxicrypt-sha-accel`,
  `oxicrypt-keccak-accel` and `oxicrypt-aes-accel`. Each named a subset. (#242)

- Corrected the integrity crate's compliance citations. The module integrity test is governed by
  FIPS 140-3 IG 10.2.A and ISO/IEC 19790:2012 §7.10.2.2; IG 10.3.A covers algorithm self-tests and
  is retained only where the HMAC's own CAST is meant. (#242)
- Corrected the description of the integrity check, which said the MAC covers the exact file bytes.
  The 32-byte MAC field is zeroed before hashing. (#242)
- Corrected the provenance labels on the vendored ACVP vectors. `vendor/nist/MANIFEST.toml` records
  the digest of the upstream `internalProjection.json`, not of the vendored slice; the CAVP `.rsp`
  files are pinned. `tools/acvp-gen/generate.py` emits the corrected label. (#242)
- Corrected the enumeration of the five crates that use `unsafe` in `oxicrypt-timer` and
  `oxicrypt-zeroize`, and the count of `oxicrypt-zeroize`'s own functions and `unsafe` blocks. (#242)
- Corrected `oxicrypt-zeroize`'s zeroisation citation. There is no FIPS 140-3 IG 7.7; the
  requirement is ISO/IEC 19790:2012 §7.9.7. (#242)
- Removed `oxicrypt-pointer`'s claim that every crate requires module initialization. Six published
  crates do not depend on `oxicrypt-module`. (#242)
- Corrected four surviving FIPS 140-3 IG 7.7 citations in `oxicrypt-ml-kem` and `oxicrypt-ml-dsa`.
  Zeroising temporary SSPs is AS09.32 (ISO/IEC 19790:2012 §7.9.7). (#242)
- Removed the last two `audited` claims, in `oxicrypt-ml-kem` and `oxicrypt-rsa`. (#242)

## [0.23.1] - 2026-08-10

- Every published crate carries a README. crates.io rendered a blank page for all of them.
- Crates inherit `homepage`, `keywords` and `categories`. All three reached the registry unset.
- The post-quantum crates carry their own keywords instead of the workspace set.
- `oxicrypt-cli` no longer advertises an `encrypt` command. There is none.
- The C header, both LAMA manifests and the crate descriptions say the module targets
  FIPS 140-3 Level 1 rather than asserting it.

## [0.23.0] - 2026-08-09

### Fixed

- SLH-DSA is no longer permitted under the CNSA profiles. **Breaking: a CNSA 2.0 caller invoking an SLH-DSA service now receives `AlgorithmRestricted`.** (#229)

- The CNSA profiles permit all 160 LMS services, previously 16. (#228)

- Module lifecycle tests no longer race on the process-global state. (#230)

## [0.22.0] - 2026-08-07

### Added

- The 29 crates making up the module's public surface are published to crates.io. The workspace set `publish = false` throughout development, so the roster was implied rather than stated; it is now a `publish = true` default with an explicit `publish = false` on the seven in-repo tools — `acvp-harness`, `esv-harness`, `oxicrypt-bench`, `oxicrypt-maxwell`, `ct-validation`, `doc-guard` and `quickstarts` — which never reach a registry. The test applied is whether a third party would name the crate in their own `Cargo.toml`, plus anything transitively required by one that would (#196).

- Prebuilt C libraries are published as release attachments: `.so`/`.dylib`/`.dll`, `.a`/`.lib` and `oxicrypt.h` for linux x86_64/aarch64, macOS x86_64/aarch64 and windows x86_64, each with its integrity slot signed, a `BUILD-PROVENANCE.txt` recording the toolchain and integrity MACs, and a SHA-256 checksum. Consuming the module from C no longer requires a Rust toolchain, and the artifact a user links is the one that was built here rather than one they compiled themselves (#205).
- LAMA manifest conformance is checked mechanically on every push. `scripts/check-lama-manifests.sh` runs the specification's conformance linter over every manifest in the tree and fails on any finding; the pre-push hook applies it to the revisions being pushed, and a CI job mirrors it. The linter runs in strict mode, because four of its six rules are advisory upstream and never move an exit code — a gate on the default contract would enforce two rules while appearing to enforce all six. The linter is vendored byte-identically from upstream with its origin and checksum recorded in `scripts/lama-validate.provenance`, verified on every run, so a copy weakened in-tree fails rather than silently reporting nothing (#175).
- The quickstart examples carried in the LAMA manifest are compiled. Each lives as a file under `tools/quickstarts/examples/`, built by the existing `--all-targets` gate, and a test asserts the manifest's copy is byte-identical to it. The check runs both directions, so an example no capability claims fails too and a file cannot be built for nobody. The specification requires a quickstart to compile and run unmodified and nothing compiles a YAML file — of the seven in the specification's own reference adoption, five no longer built against the API they described. Eight of the fourteen capabilities carry one (#192).

### Changed

- The command-line interface publishes as `oxicrypt-cli`; the binary it installs is still `oxi`. The crate name `oxi` has been registered on crates.io by an unrelated project since 2018 and is not available. `cargo install oxicrypt-cli` yields an `oxi` command, and nothing changes for anyone building from this repository.

- The SHA digest and block sizes are re-exported at the crate root of `oxicrypt-sha`, algorithm-prefixed: `SHA256_DIGEST_SIZE`, `SHA384_BLOCK_SIZE` and so on for all seven algorithms. `oxicrypt_sha::DIGEST_SIZE` was the path a caller forms first and it could never resolve — `DIGEST_SIZE` is defined in six submodules with six different values, so the bare name has no correct answer. The prefixed form gives each size one meaning at the root and matches what `sha512_t` already did internally with `DIGEST_SIZE_224`; the module-scoped names are unchanged (#192).
- Test fixtures no longer carry the `pqclib` project name: 77 occurrences across 19 files. All were test-only and reached no shipped artifact — `strings` on the built `.so` returns none — so this changes no behaviour a caller can observe. The `CHANGELOG` entries recording the original rotation keep the old name, being the history of it (#193).
- **The LAMA manifest now describes only what reaches crates.io.** `acvp-harness` and `esv-harness` are ACVP and ESV protocol clients that drive validation rather than part of the surface a consumer links against, and neither can be named in anyone's `Cargo.toml` — yet the manifest carried 36 functions, 50 types and 32 constants for them. Those move to `acvp-harness/llm-api-draft.yaml` and `esv-harness/llm-api-draft.yaml`, kept rather than deleted because both describe real library surfaces that would need manifests of their own if either is split out. `oxi`, `doc-guard`, `ct-validation` and `oxicrypt-bench` gain `modules:` entries so that every workspace crate now has one and an absent crate is unambiguously a defect — the condition that would have caught #174. The coverage rule in `AGENTS.md` collapses to a single sentence with no exceptions list (#208).
- **The integrity key, the slot magics, and the self-test message constants no longer carry the `pqclib` project name.** `FIPS_INTEGRITY_KEY` is now `oxicrypt-fips140-3-integrity-key`, the slot magics are `0xfc OXICRYPT_FIPS_H` / `0xfd OXICRYPT_FIPS_F`, the two RSA power-up KAT messages and the three pairwise-consistency probe messages are `oxicrypt`-prefixed, and the pinned RSA signatures are regenerated to match. **Any binary signed with the previous key or magics will fail its power-up integrity check and must be re-signed** — `oxicrypt-integrity-sign --sign` is the same command as before. Rotating these after validation would require re-validation under IG 10.3.A, so this is the last point at which the change costs a re-sign and a test run rather than a submission (#193).
- The `FIPS_INTEGRITY_KEY` doc comment named a key the module did not use: it stated an `oxicrypt-` prefix against a `pqclib-` constant, and the literal it named was 34 bytes where the type is `[u8; 32]`, so its own arithmetic disproved it. The doc now states the compiled literal, and a test reads the doc comment out of the source and asserts both the literal and its stated byte count against the constant, so the two cannot drift apart again (#193).

### Fixed

- `r7_keygen_pinned_regression` asserted only that the public key re-derives from the private scalar and that the scalar is non-zero. Both hold for any valid keypair from any seed, so the test could not detect a change in DRBG consumption order — the one thing it exists to catch. Confirmed by mutating the seed, which produced an entirely different keypair and left the test green. It now pins the `(d, Q)` bytes, and the same mutation fails it (#214).
- The pre-push security-policy containment scan no longer fails when there is nothing to scan. Its revision loop appended an empty string as though it were a revision whenever the enumerated set was empty, so the array was never empty, the fallback to `HEAD` never fired, and the scan's positive control failed against a revision that does not exist. An up-to-date push and a manual invocation of the hook both hit it, the latter meaning the hook could not be exercised by hand at all. Empty and null revisions are now discarded, an empty set is reported and skipped rather than scanned, and a manual invocation falls back to `HEAD` as intended (#198).

## [0.21.0] - 2026-08-06

### Removed

- `docs/jent-concept-mapping.md` is withheld alongside the Security Policy. It maps jitter-entropy lineage vocabulary to oxicrypt's as-built names for a reviewer already fluent in that lineage, and two of its three columns cite the Security Policy's own rule numbering — so most of it read as references a public reader could not follow. The middle column describes the as-built entropy source, which is public and documented in `oxicrypt-entropy`'s rustdoc; nothing is withheld here for its own sake. `docs/security-policy/README.md` says where it went, and the containment guards deny it by name alongside the policy.
- The FIPS 140-3 Security Policy is no longer tracked in this repository. It is held privately and disclosed per person; `docs/security-policy/README.md` takes its place at the path, explaining what the document contains, why non-publication rather than a license is the instrument, the honest bounds of that protection, how to request access, and which assertions a clone without it does not run. The 14 `.rs` sources whose rustdoc points at policy sections keep their pointers, as do `crates/oxicrypt-ffi/include/oxicrypt.h` and `crates/oxicrypt-maxwell/Cargo.toml`: all are prose references inside comments rather than links, and the directory they name now serves the README that explains where the document went.

### Added

- `scripts/check-internal-deps.sh`, run by `pre-push` against the commits being pushed: a normal or build dependency on a workspace member must carry a version requirement, a dev-dependency on one must not, and a path dependency outside the workspace must carry one. It reads `cargo metadata` rather than manifest text, so sub-tables, multi-line inline tables, unspaced values and `package = "..."` renames all arrive normalised, and a crate is covered when it joins the workspace rather than when someone adds it to a list. Placed above the tag-only short-circuit and the stamp cache: a release tag is the push whose version literals were just rewritten, and a manifest-only edit changes no Rust, so a cached state would otherwise skip it. Requires `jq`, and says so by name rather than failing as a workspace defect when it is absent (#196).

- `doc-guard`: `embedded_files_live_inside_their_package_root` and `embedded_lama_manifests_are_the_manifest`. `cargo publish` uploads a tarball of the package directory and the registry never fetches from the repository, so an `include_str!` reaching outside the package root builds here and fails for every consumer — permanently, since a published version is immutable. The first guard asserts no embed escapes, workspace-wide rather than scoped to the crates destined for crates.io: a roster-conditional rule changes meaning when a `publish` flag moves, which is how `oxi` acquired a latent blocker the moment it joined the roster. The second compares each embedded manifest against the canonical file, because git on Windows without `core.symlinks` checks a symlink out as a text file holding the target path, which would otherwise be embedded and published as the manifest with nothing reporting an error (#196).

- `doc-guard`: the Security Policy is resolved at runtime rather than read from the tree. Precedence is `$OXICRYPT_SECURITY_POLICY` — the file, or a directory containing `security-policy.md` — then `~/repos/oxicrypt-policy/security-policy.md`. The five guards asserting its content skip when it is unreachable, so a clone without the document runs green. `policy_resolution_precedence_holds` pins that order against synthetic inputs, because a resolver that resolved nothing would be indistinguishable from a clean skip.
- `doc-guard`: `security_policy_is_provisioned` — the same shape as `ea_dataset_suite_is_provisioned`, for the same reason. A skip prints to a stream a passing test discards, so an unprovisioned checkout would otherwise report the same green result as one that asserted everything about the document a CST lab reads. It departs from that precedent in one way, deliberately: it fires on *claimed* provisioning rather than on absence. The datasets are public, so failing when they are missing is right there; this document cannot be obtained by an outside contributor at all, and failing on its absence would reintroduce as a single failure exactly the hard failures that removing it from the tree exists to prevent. A checkout claims the policy by setting `$OXICRYPT_SECURITY_POLICY` or by having the sibling clone directory on disk; either one with the document unreadable fails, naming the path and the five guards that did not run, and an ordinary clone passes with a note. `OXICRYPT_SECURITY_POLICY_OPTIONAL=1` withdraws the claim explicitly. Its own positive control requires each named guard to carry both a `#[test]` attribute and the skip call that makes it a policy guard, so neither a rename nor a silently de-tested guard leaves the list describing something that no longer runs — `#[ignore]` is the one edit it cannot see, and says so.
- `doc-guard`: `the_security_policy_is_not_in_the_public_tree` — the inverse of every other check here, asserting a document is absent rather than that one is correct. Two detectors: a file-name sweep, and a phrase already present in the guard's own source, which catches a copy restored under a different name. The phrase sweep asserts it finds exactly the one file that legitimately carries the phrase, so a walk that reached nothing fails rather than reporting a clean tree — an earlier form checked the phrase through a separate read and passed with the walk pointed at a non-existent root. `vendor/` is swept, unlike `target/`: it is committed content that ships. A copy reflowed as it was moved evades both detectors, and neither says anything about git history; the guard is a backstop against accident, not an adversary, and says so.
- `pre-push`: the same containment scan, duplicated ahead of the tag short-circuit and the stamp cache and scanning the commits being pushed. The doc-guard test only runs under `cargo nextest run --workspace`, which the hook's Tier A escape skips when a push touches no Rust-relevant path — and `docs/` is not Rust-relevant, so restoring the policy was precisely the push shape that skipped the guard against it. Same reasoning the deny-list scan above it already carries: a leak check a cache can skip is not a leak check.
- `oxicrypt-maxwell`: `ea_dataset_suite_is_provisioned` — a fast provisioning gate that fails when any of the 11 EA v1.1.8 reference datasets, or either git-tracked IID-gate oracle under `tests/data/`, is absent, naming which. 33 skip-on-absence arms across 15 files resolve their data through `resolve_datasets_dir` or a `tests/data/` helper and return quietly when the file is missing, so without them the parity table, every per-estimator anchor and the assessed-assembly parity passed having compared nothing. The gate states that shared precondition once and fails in milliseconds rather than leaving a green suite that proved nothing. The tracked fixtures are not covered by the opt-out — a checkout lacking them is broken, not unprovisioned (#137).

### Changed

- Internal dependencies carry a version requirement. `cargo package` strips a dependency's path and records a registry requirement, which needs a version, so every crate depending on another oxicrypt crate failed to package — 27 of the 35 workspace members. The 29 internally-depended-on crates are now declared once in root `[workspace.dependencies]` with both a path and a version, and 141 member declarations inherit them with `{ workspace = true }`. Dev-dependencies deliberately stay path-only: cargo drops those when packaging, and a version turns one into a registry requirement no first publish can satisfy — `oxicrypt-sha` and `oxicrypt-keccak-accel` dev-depend on each other, so it is also a cycle. `esv-harness` keeps an explicit `oxicrypt-entropy` declaration because it is the only member setting `default-features = false`, which an inherited dependency cannot express. `scripts/bump-version.sh` moves the new literals (#196).

- The crates.io roster is stated in the manifests rather than implied. `oxi` — the command-line interface, which `cargo install` is the distribution path for — moves onto crates.io; `acvp-harness`, `esv-harness` and `oxicrypt-bench` move off it, joining `oxi`'s former company of `doc-guard`, `ct-validation` and `oxicrypt-maxwell` as in-repo tooling that never reaches a registry. The test applied is whether a third party would name the crate in their own `Cargo.toml`, plus anything transitively required by one that would; 27 crates are forced by that closure and the rest were judgement. `oxicrypt-bench` depending on the never-published `oxicrypt-maxwell` was the one structural contradiction, and it dissolves rather than needing a fix.

- The four crates embedding the LAMA manifest reach it through a symlink in their own package root instead of a path climbing out of it. The canonical file stays at `docs/llm-api-manifest/llm-api.yaml`; `cargo package` materialises the symlink's content into the tarball, so there is still one copy in git and now a real file in every published crate. Without this, `oxicrypt-ffi` and `oxi` could not be built from crates.io at all (#196).

- The pre-commit doc-sync hook's security-policy check is keyed on modification time rather than staged-ness, and resolves the policy the same way `doc-guard` does. Git cannot stage a file it does not track, so the previous "is it staged?" test could no longer fire at all. When the policy is not provisioned — the normal case for an outside contributor, who has no access to it — the check is skipped and says so on stderr, rather than blocking a contributor on a document they cannot read.
- CI: the workspace test job sets `OXICRYPT_EA_DATA_OPTIONAL=1`. The EA reference datasets are not provisioned on the runner, so CI has never validated SP 800-90B estimator parity — every EA-anchored test skipped silently. The flag makes that pre-existing fact explicit in the workflow rather than hidden in the skips; it does not change what CI covers. Whether to provision the datasets there is #153 (#137).
- `oxicrypt-maxwell`: the EA parity test is now a full-suite gate — an absent reference dataset fails the run instead of skipping it, so a run that compared nothing no longer reports the same green result as one that compared all 11. The failure names the missing datasets and where they were expected; the per-dataset table and the passed/skipped/failed tally are written to stderr as evidence. A checkout without the EA v1.1.8 bundle can set `OXICRYPT_EA_DATA_OPTIONAL=1` to downgrade the completeness check to a warning that states the run is not evidence of full-suite parity. The evidence table is emitted before the pass/fail assertions, so a genuine parity failure still prints the per-estimator deltas that diagnose it. The `quick` profile still excludes the ~200 s parity test, so the fast inner loop keeps its latency — but the new provisioning gate does run under `quick`, so an unprovisioned checkout now fails there too rather than iterating against nothing. `AGENTS.md` and `CONTRIBUTING.md` document where the datasets come from (#137).

- `oxicrypt-bench`: `conditioned_output` and `maxwell` benchmarks behind a new opt-in `entropy-bench` feature, a `gen_noniid` example that reproduces the timed input, and `docs/entropy-performance.md` recording what they measured on the reference platform (entropy-crate ISC-88/ISC-89). `conditioned_output` times `EntropyPipeline::conditioned_block` end to end — noise-source sampling, the continuous health battery, and SHA-256 conditioning — against the real `raw-counter` jitter source, which is the only source a benchmark can construct because `NoiseSource` is sealed and the mocks are test-only. `maxwell` times a full `iid_gate` assessment on both branches, asserting each synthetic input routes as intended before measuring, so two figures from the same branch cannot pass as a result. The measured asymmetry is ~270x at 8-bit, comparing like with like: a 1 M-sample capture assesses in 8.99 s on the IID branch and 2417.75 s on the non-IID branch, both at 8-bit symbols. At the module's own 4-bit sample width the non-IID branch takes 1829.27 s, with no same-width IID figure to divide it by; widening the alphabet from 4 to 8 bits costs +32% wall-clock and +90% peak memory, so the default run uses 1 M for the former and 100 k for the latter, with `OXICRYPT_BENCH_MAXWELL_FULL=1` raising it. The documented figures carry their qualifiers: the conditioned-output number is a hot-loop steady state on a KVM guest and is not the pilot operational environment's figure; the IID assessment number is a best case, because the §5.1 permutation battery exits early once all 19 statistics are decided; and the IID assessment figure still uses 8-bit symbols, wider than the 4-bit samples this module's jitter source emits (#138).
- The dependencies the entropy benchmarks need are optional and gated on `entropy-bench` rather than plain dependencies of the bench crate. Cargo unifies features across an invocation, so a plain `oxicrypt-entropy = { features = ["raw-counter"] }` would enable `raw-counter` for every `--workspace` command — re-arming the live jitter tests that `scripts/git-hooks/pre-push` deliberately excludes for being load-dependent on a virtualized counter, making `raw_counter_unavailable_without_feature` assert nothing, and overriding `esv-harness`'s explicit `default-features = false` so an audited-`unsafe` crate would enter its binary. The default workspace graph is unchanged (#138).

### Changed

- `oxicrypt-maxwell`: `independence` reads tuple occupancy off the MCV histogram instead of a separate `BTreeSet` walk. `analyze` encoded the phase-0 pair and triplet streams a second time solely to feed that walk; the histogram `mcv_from_codes` already builds holds the same count as its nonzero-slot total, so both extra encodings and the set are gone. Reported occupancy is unchanged: with over-wide input refused at the top of `analyze`, no code can be dropped by the histogram's range guard, so the histogram's count and a plain distinct-count of the same codes coincide. Exact MCV counts and min-entropy are untouched (#127).

### Fixed

- `maxwell parity` no longer exits zero when it compared nothing: an all-skip or
  partially-skipped run is a failure unless `OXICRYPT_EA_DATA_OPTIONAL=1` is set for that
  invocation, and the closing verdict states in words whether the run is parity evidence
  (#154).
- `maxwell restart` no longer prints a FAILED verdict and exits zero; a rejected
  §3.1.4.3 sanity check or §3.1.4.2 validation gate now exits non-zero, matching
  `maxwell gate` (#154).
- `maxwell restart` refuses a degenerate restart matrix — an alphabet of one, or an
  `H_I` implying more equiprobable symbols than the matrix contains — instead of
  tripping a debug assertion (exit 101, no verdict) or, in release, drawing the
  §3.1.4.3 cutoff over symbols the data never contained. A non-finite `H_I` is
  rejected at parse (#154).
- `maxwell independence` refuses a dataset containing a sample wider than the declared
  `BITS_PER_SYMBOL` instead of assessing it, matching the NIST EA v1.1.8 reference. The
  tuple encoder does not mask, so an over-wide sample produced a code outside the
  `2^(k·bits)` alphabet which the histogram discarded while the denominator still
  counted it — the reported min-entropy was computed over a fraction of the data (93%
  of samples discarded at 4 bits/symbol over full-range bytes) and inflated by an
  arbitrary amount. `independence::analyze` now returns `Result` and the CLI exits
  non-zero, naming the widest sample and the index of the first offender; a refused run
  writes no evidence sidecar. A *narrower* observed width warns and continues (#152).

## [0.20.0] - 2026-07-25

### Added

- `acvp-harness`: LMS `sigGen` and `sigVer` registration under the ACVP `SP800-208` revision, alongside the existing `1.0` handlers — a distinct catalog service carrying a top-level `messageLength` domain (variable-length messages) that revision `1.0` does not have; there is no `keyGen` counterpart because key generation has no message. Verification and signing are unchanged: both group handlers already decode each test's `message` without a fixed-size assumption, so the same code paths serve both revisions. `LMS / sigVer / SP800-208` graded passed on the ACVTS demo server (320 cases across all 80 (lmsMode, lmOtsMode) pairs at 128/1024/8192-bit messages) (#143).
- `acvp-harness`: `--revision <rev>` filter for `demo-run`, narrowing registration to one ACVP revision when an `(algorithm, mode)` pair is served by handlers for several. It is how the caller says which revision was meant once a pair serves more than one — `--algorithm LMS --mode sigVer` matches both, which is refused rather than registered twice (see Fixed) (#143).
- `oxicrypt-entropy` (`collection` feature): `collect --claim <H>` — sets the per-OE min-entropy claim, constrained to the non-binary APT grid rows ({0.5, 1, 2, 4, 8}, derived from `APT_ALPHA30_NON_BINARY`); an off-grid or unparseable value is refused with a typed error naming the valid grid (never silently rounded to a neighbouring row), the claim is recorded in the dataset `metadata.json` (`claimed_h_steps`), and absence keeps the tool default (H = 1). α is unchanged. Out-of-boundary tooling; the validated library surface is unchanged (#126).
- `oxicrypt-entropy` (`collection` feature): `collect --characterization <N>` mode — captures, per boundary, a single contiguous `N`-sample run to `characterization.bin` under the characterization posture (health battery live, trips annotated, never dropped or stitched), with the versioned `metadata.json` sidecar marked `"characterization": true`. Backs the per-OE `maxwell independence` / `maxwell periodicity` evidence (ISC-120). Out-of-boundary tooling; the validated library surface and public entry point are unchanged.
- `oxicrypt-maxwell`: `independence` subcommand — 2D/3D (pairs/triplets) min-entropy independence evidence for the per-OE entropy assessment (ISC-121). Three legs: the full literal §6.3 estimator battery on the disjoint-pair stream at both phase offsets (`pair_suite_min/2`), confidence-bound tuple-MCV on pairs and triplets (multi-phase, triplets MCV-only), and a deterministic K=10 shuffled-baseline null; a claim-anchored FLAG (advisory-only below the 10 M precedent minimum), an `independence-results.json` sidecar, and pre-registered O1–O4 oracles (`docs/estimator-parity-tolerances.md`). Out-of-boundary analysis tool; no EA analog (evidence subcommand).
- `tools/doc-guard`: test-gate drift guard whose tests recompute the boundary/`unsafe` accounting from the workspace on disk (crate count, out-of-boundary set, `forbid(unsafe_code)` ratio, audited-exception names, exported-FFI-function count) and assert the values stated in `security-policy.md` §1/§9.2/§3.1, `AGENTS.md`, and `README.md` match (#101).
- `esv-harness`: new out-of-boundary ESV submission client for SP 800-90B entropy-source validation, driving the full ESVP 1.0 flow over `acvp-harness`'s curl(1)/mutual-TLS transport with zero network and zero third-party dependencies in every automated path. Authentication: ESVP login, single-token and bulk token refresh (tunable proactive margin, reactive 401/403 retry, TOTP-window-reuse retry, and a fresh-login fallback when a stale-token refresh is rejected). Registration: the entropy-source metadata payload builder (multi-OE, vetted SHA2-256 conditioning with a required CAVP validation number) plus the multi-OE response parser. Preflight (offline, before any server contact): a payload preflight drift-guarded against the vendored NIST metadata schema, and a data-file preflight — exactly 1,000,000 one-byte-per-sample symbols, symbols within the effective `min(bitsPerSample, 8)` width, the mandated 1000×1000 restart layout, and `DataFileSampleSize` consistency — checked against the module's own SP 800-90B constants so validator and dataset emitter cannot drift. Data files: the multipart upload builder (capitalized `DataFileSampleSize` for server v1.8), a bounded processing-status poll over all seven documented statuses that captures NIST's returned assessment as an independent entropy-assessment oracle, and a typed refusal of any conditioned-bits upload under vetted conditioning. Supporting documents: a PDF-only upload with the supporting-document-type enumeration. Certify: the full-submission, add-operating-environment, and update-PUD request builders enforcing exactly-one-EAR / exactly-one-PUD / at-most-one-attestation cardinality, distinct entropy-assessment ids, the required cross-program identifiers, and a non-IID assessment's restart-test-upload precondition. Session: a resumable per-submission store with an intent-then-outcome event log — each network step records its intent (locally-known data) before the call and its outcome after, both fsync'd, so an interrupted step resumes flagged for verification rather than blindly re-submitted; the log tolerates a torn final line, dedups registration replays, and validates every path component. `hminEstimate` is serialized exactly from the module's fixed-point min-entropy type (1/256-bit steps) as a finite decimal with no float on the claim path, round-tripped byte-for-byte through a lossless response reader whose status read rejects duplicate keys and whose poll absorbs a valid-JSON-but-not-envelope body under its transient budget. Uploads escape and validate multipart part names/filenames against header injection.

### Changed

- `oxicrypt-maxwell`: `independence` analysis allocates sparsely — the tuple-MCV histogram is sized by the codes present via a `HashMap` instead of a dense `2^(k·bits)` array (the 8-bit triplet leg no longer zeros a `1<<24`-slot array per phase, ~33× per run), tuple counts use the closed form `⌊(n−phase)/k⌋` instead of encoding the stream to read its length, and pair encoding writes `u8` directly; exact MCV counts and min-entropy are unchanged (#127).
- `oxicrypt-maxwell`: the periodicity screen's spectral-peak detector searches bins `>= SPECTRAL_MIN_BIN` (8), excluding the lowest bins from both the peak search and the mean-power denominator, so slow low-frequency drift no longer trips the screen; a periodic line at bin 8 or above is unaffected and the autocorrelation detector is unchanged (#102).
- `oxicrypt-lms` (`parallel` feature): `keygen_from_parts` (the ACVP/harness keyGen entry) derives the Merkle root from the parallel `build_node_table` leaf sweep, so a tall-tree keyGen under `--features oxicrypt-lms/parallel` runs multi-threaded instead of single-threaded; the root is byte-identical to the serial recursive `compute_root` by construction (R75). The CMVP-validated default build and the gated `keygen()` / `keygen_internal` remain serial. A parallel-vs-serial keyGen root-equality oracle is added at H=15 and (ignored, pre-submission) H=25 (#129).

### Fixed

- `acvp-harness`: `demo-run` refuses a capability set that registers the same `(algorithm, mode)` under two ACVP revisions, naming them, instead of silently emitting a vector set for each and re-grading coverage that already passed. Registering LMS under a second revision had doubled the long-standing `--algorithm LMS --mode sigVer` invocation from one vector set to two. The check is keyed on that duplicate rather than on a registration count, so several *modes* registering at once stays permitted — `--algorithm ECDSA` without `--mode` has always produced one vector set per mode — and so the remedy stays correct for a mode-less algorithm that gains a second revision, where the fix is `--revision` and demanding `--mode` would register nothing at all. Runs before the transport opens, so a refused invocation costs no login and no YubiKey touch (#144).
- `oxicrypt-entropy`: `collect` default claim uses the ratified `Alpha::DEFAULT` (2⁻³⁰) instead of the 2⁻²⁰ recommended-minimum constant (#126).
- `oxicrypt-entropy`: noise workload is per-round variable — hash-chain iterations (1–8) and steered walk touches (32–95, plus the 32 digest-addressed touches) derive from an XOR-fold of the last measured timer delta; dataset `collection_params` strings name the new workload; `ensure_varied` gains a hard distinct-delta floor of 2 (#125).
- `oxicrypt-entropy`: two-stage timer-adequacy check — bare reads gate monotonicity/coarseness; delta variety is gated on workload-measured deltas via a separate `workload_samples` knob (default 256); `TimerError::Inadequate` carries the measured `AdequacyReport`; `JitterSource` exposes `adequacy()` (workload signal) and `bare_adequacy()`; pre-push gate gains a fail-closed release-profile construction-guard step (#124).
- `security-policy.md`: §1 boundary accounting made explicit (29 library crates, two out-of-boundary, `oxicrypt-test-vectors` ruled in-boundary — its KAT constants compile into the power-up self-tests), resolving a latent §1-vs-§9.2 denominator contradiction; module-version field annotated as assigned-at-submission; §3.1 states the as-built 451-function FFI surface; Appendix B scoped to design/boundary rationale with release history pointed at `CHANGELOG.md`. `AGENTS.md` and `README.md` synced to the same accounting (#101).

## [0.19.0] - 2026-06-28

### Added

- `oxicrypt-keccak-accel`: new audited-unsafe crate carrying an x86_64 AVX2 4-way batched Keccak-f[1600] permutation (`keccak_f1600_x4` / `keccak_f1600_x4_available`), CPUID-gated and byte-exact to the portable `keccak_f1600` (1000-trial cross-path equality oracle against the real scalar permutation); the fifth audited in-boundary acceleration crate, default-off and out of the validated default build graph (#110).
- `oxicrypt-sha`: batched `Sponge4` four-way Keccak sponge API (`absorb_4` / `finalize_4` / `squeeze_4` over four equal-length streams); its single permutation point dispatches to the AVX2 4-way path behind the new default-off `accel-keccak` feature, byte-identical to four independent `Sponge`s (cross-path oracle, feature on and off) (#110).
- `oxicrypt-ml-dsa`: default-off `accel-keccak` feature batches `ExpandA` four independent SHAKE-128 cell streams at a time through `Sponge4` (the first in-boundary caller of the batched Keccak path); the crate stays `#![forbid(unsafe_code)]` and Â is byte-identical to the scalar build (direct accel-vs-scalar differential oracle for ML-DSA-44/65/87, feature on and off) (#110).

## [0.18.1] - 2026-06-24

### Changed

- `oxicrypt-maxwell`: relicensed back to the workspace `Apache-2.0 OR MIT`, reverting the 0.18.0 PolyForm Noncommercial license. It is commodity out-of-boundary tooling that competes with the free authoritative NIST `SP800-90B_EntropyAssessment` reference, so a noncommercial gate protected nothing while forfeiting adoption; `publish = false` is retained (it stays off crates.io as internal tooling — a publish-status choice independent of the license).

## [0.18.0] - 2026-06-24

### Added

- `oxicrypt-ffi`: C-ABI integration smoke test for the SP 800-90A DRBG families (`oxi_{hmac,hash,ctr}_drbg_*`) — full `new → instantiate → generate → reseed → generate → free` lifecycle per family with a non-trivial-output assertion and the documented `NullPointer` guard on a NULL handle (#98).
- `oxicrypt-aes-accel`: PCLMULQDQ-accelerated constant-time GCM GHASH multiply (`ghash_available` / `ghash_mul`), CPUID-gated (PCLMULQDQ + SSSE3 + SSE2) and dispatched from `oxicrypt-aes`'s `gf_mul` behind the default-off `accel-aes` feature; byte-exact to the portable schoolbook reduction (50 000-pair differential oracle + GCM KATs feature-on), fail-portable on absence, out of the validated default build graph (#109).

### Changed

- LAMA manifests (`lama.yaml`, `docs/llm-api-manifest/llm-api.yaml`): descriptions reduced to one declarative sentence each per the LAMA spec's declarative-not-narrative principle (the 287 remaining multi-sentence descriptions collapsed), and `library.version` stamped to 0.18.0; no API or structured-fact change (#116, #118).
- `oxicrypt-maxwell`: relicensed to **PolyForm Noncommercial 1.0.0** (`license-file` + `publish = false`), overriding the workspace `Apache-2.0 OR MIT`. Out-of-boundary tooling and a dependency-leaf with no in-tree dependents, so no library crate's licensing changes; noncommercial use is free, commercial use requires a separate license.

### Fixed

- `tools/acvp-gen`: the KAT-constant generator wrote to the dead `crates/fips-test-vectors/src/generated.rs` path (missed by the `pqclib → oxicrypt` rename), so it created a stray crate directory and never regenerated the live file; the output now targets `crates/oxicrypt-test-vectors/src/generated.rs` (#100).

## [0.17.0] - 2026-06-22

### Added

- `oxicrypt-xmss`: optional `parallel` feature (default off) — `rayon` fork-join over the recursive Merkle tree build for keygen throughput, byte-identical to the validated single-threaded build (security policy R83).
- `oxicrypt-ml-kem`: optional `parallel` feature (default off) — `rayon` row-disjoint expansion of the k×k matrix Â in `expand_a`, byte-identical to the validated single-threaded build (security policy R84).
- `oxicrypt-ml-dsa`: optional `parallel` feature (default off) — `rayon` row-disjoint expansion of the k×ℓ matrix Â in `expand_a`, byte-identical to the validated single-threaded build (security policy R85).
- `oxicrypt-entropy`: optional `rand-core` feature (default off) — `rand_core_compat::EntropyRng` exposes the pipeline's vetted conditioned output as a fallible `rand_core` 0.9 `TryRngCore` (+ `TryCryptoRng`), fail-closed and `no_std`-preserving. No new entropy claim — a convenience adapter over the existing `conditioned_block` output.

## [0.16.0] - 2026-06-19

Closes the SP 800-90B §5.1 compression statistic (statistic 18) in `oxicrypt-maxwell`, so the IID
permutation test now evaluates all nineteen statistics; adds post-quantum criterion benchmarks; and
refreshes the public-API and ACVP-mapping documentation (out-of-boundary tooling and docs only — the
cryptographic boundary is unchanged).

### Added
- **§5.1 compression statistic (statistic 18) in `oxicrypt-maxwell`:** previously a `NaN` sentinel
  excluded from the IID verdict, now computed bit-exactly. The samples are formatted as the NIST
  Entropy Assessment tool does (space-separated decimal text) and bzip2-compressed at level 5,
  matching `ea_iid -v -v -v` "Unpermuted result compression" byte-for-byte (rand1_short = 1611,
  rand4_short = 5520, rand8_short = 10987). All nineteen statistics now participate in the verdict.
- **Post-quantum criterion benchmarks:** ML-KEM, ML-DSA, SLH-DSA, and XMSS.

### Changed
- **`oxicrypt-maxwell`** centralizes the value-sorted-alphabet helper shared across estimators
  (EA-parity ≤ 1e-6 preserved).
- **Documentation:** `api.md` and `usage.md` refreshed to the current public-API surface
  (post-quantum, Diffie–Hellman, XOF families); the LAMA manifest gains full `oxicrypt-xof` coverage;
  per-family ACVP-algorithm → handler dispatch notes added.
- **First third-party dependency in the workspace:** the pure-Rust `bzip2` crate (libbz2-rs-sys
  backend — no C, no `bzip2-sys`), confined to the out-of-boundary `oxicrypt-maxwell` tool. The
  cryptographic boundary and `acvp-harness` remain dependency-free; the Security Policy records the
  scoping. With compression now scored per shuffle, the `oxicrypt-maxwell` permutation suite roughly
  doubles in wall-clock (≈490s → ≈972s) — the inherent cost of a complete nineteen-statistic §5.1
  verdict, matching the reference tool.

## [0.15.0] - 2026-06-17

Completes the SP 800-90B §6.3 multi-bit entropy assessment in `oxicrypt-maxwell`: the
literal-symbol track for every estimator EA computes on it, the assembled `H_original`, and
the per-symbol "Assessed min entropy" headline on the IID gate (out-of-boundary tooling).

### Added
- **`oxicrypt-maxwell` literal-symbol track (§6.3):** t-Tuple, LRS, MultiMCW, Lag, MultiMMC,
  and LZ78Y now compute a literal-track estimate for multi-bit data, each parity-checked against
  the NIST Entropy Assessment reference tool v1.1.8 within 1e-6. (Collision, Markov, and
  Compression have no distinct multi-bit literal value in EA and are correctly excluded.)
- **`h_original`:** the minimum over the MCV-literal and the six literal-track estimates.
- **Per-symbol assessed min-entropy on the IID gate:** `IidGateResult` gains an
  `AssessedMinEntropy { per_symbol, h_original, h_bitstring, word_size }` field beside the
  per-bit `min_entropy`. `iid_gate()` assembles the EA headline
  `min(H_original, H_bitstring × word_size)` per branch (MCV-literal `H_original` on the IID
  branch, the §6.3 literal-suite minimum on the non-IID branch), reproducing EA's "Assessed min
  entropy" line within 1e-6 on the multi-bit reference datasets, branch-matched (the gate's
  IID/non-IID verdict agrees with EA's per dataset).
- **`maxwell iid-gate` CLI:** reports both the per-bit routed value and the per-symbol assessed
  headline with its `min(...)` breakdown.

## [0.14.0] - 2026-06-15

SP 800-90B §5 IID permutation-testing battery + §3.1.4 restart analysis — closing the
two items the 0.13.0 entry deferred (Phase 0 pre-validation, out-of-boundary tooling).

### Added
- **`oxicrypt-maxwell` (out-of-boundary tooling):** the SP 800-90B §5.1 IID
  permutation-testing battery and the §3.1.4 restart-test row/column analysis. 18 of the
  19 §5.1 statistics are implemented and parity-checked against the NIST Entropy
  Assessment reference tool v1.1.8; the §5.1.11 bzip2 "compression" statistic is a
  documented STOP-AND-LEAVE — a NaN sentinel excluded from the verdict, because matching
  libbz2's compressed length bit-for-bit would require a C/third-party dependency the
  Phase-1 policy forbids, and the other 18 statistics determine the IID verdict on the
  bundled datasets. Plus the cleanup tail: t-Tuple/LRS CLI subcommands, the analytic
  min-entropy recovery path, a cargo-fuzz target, and EA-CLI documentation.

_PR #90._

## [0.13.0] - 2026-06-14

SP 800-90B raw-data collection + the complete non-IID min-entropy estimator suite (Phase 0 pre-validation).

### Added
- **`oxicrypt-entropy` (in-boundary):** raw-data collection mode — crate-private
  `RawCollector`, the 1,000,000-sample ESV wire format, and a vendored versioned
  metadata JSON schema (measured counter frequency); default-off `collection` feature
  and `collect` binary.
- **`oxicrypt-maxwell` (out-of-boundary tooling):** the SP 800-90B §6.3 per-OE
  acceptance gate; an FFT + autocorrelation periodicity screen; and the complete §6.3
  non-IID min-entropy estimator suite (Markov, Compression, t-Tuple, LRS, MultiMCW, Lag,
  MultiMMC, LZ78Y) — all matching the NIST Entropy Assessment reference tool v1.1.8 to
  ≤ 1e-6 bits on all 11 bundled datasets, most bit-exact.

_PR #89. Deferred (design-first): IID permutation-testing battery and the restart
row+column Section-5 analysis._

## [0.12.0] - 2026-06-12

SP 800-90B entropy-source subsystem (Wave 1+2) — first invocation of the
"new validation-track subsystem completion" minor-bump trigger.

### Added
- **`oxicrypt-entropy`:** sealed `NoiseSource` trait, cited 90B/90C constants, RCT/APT
  health tests with permanent poisoning, a CPU jitter source, and vetted SHA-256
  conditioning under the SP 800-90C full-entropy input margin.
- **`oxicrypt-timer`:** the fourth audited in-boundary `unsafe` crate (read-only CPU
  timer/counter intrinsics for the entropy source).

### Security
- Security-policy conformance gems R78–R82 and Appendix B added.

## [0.11.0] - 2026-05-17

### Added
- **LMS** expansion arc closeout — the full 80-pair parameter grid.

## [0.10.0] - 2026-05-16

SLH-DSA expansion arc closeout — the full FIPS 205 §11 stateless hash-based signature family.

### Added
- All **12 of 12** SLH-DSA parameter sets across SHA-2 and SHAKE families
  (`SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`), built from a single `slh_dsa_impl!` macro
  instantiated 12 times.
- C ABI exports for 36 `oxi_slh_dsa_*` entry points.
- NIST grading: 372 cases across 12 parameter sets × keyGen/sigGen/sigVer graded `passed`.

_PR #78 (merge `115ca45`)._

## [0.9.0] - 2026-05-15

ML-DSA family closeout.

### Added
- **ML-DSA-44** and **ML-DSA-65** alongside the ML-DSA-87 baseline, from a single
  `ml_dsa_impl!` macro source.
- R69 `make_hint` shortcut form (FIPS 204 fence-case conformance at `a0 == -γ_2 && w_1 != 0`).
- ACVTS grading: 3 sessions, 192 cases, all `passed` (keyGen 75/75, sigGen 72/72, sigVer 45/45).

_PR #75 (merge `8f80699`)._

## [0.8.0] - 2026-05-14

ML-KEM grid closeout.

### Added
- **ML-KEM-512** and **ML-KEM-768** alongside the ML-KEM-1024 baseline (FIPS 203 Table 2,
  3/3), all three generated from one declarative `ml_kem_impl!` macro template.
- C ABI per-variant symbols plus 3 C round-trip and implicit-rejection smoke tests.
- ACVTS grading: 180 cases (75 keyGen AFT + 75 encaps AFT + 30 decaps VAL implicit-rejection), `passed` first-try.

### Security
- Phase 2 zeroize coverage closed across all three variants; three CMVP gems captured
  (macro-template parameter-set integrity, intermediate-state zeroize ordering, PQ C ABI smoke-test precedent).

_PR #74 (merge `7acd239`)._

## [0.7.0] - 2026-05-14

RSA family closeout (capability-matrix Section 12, 6/6).

### Added
- **KTS-IFC OAEP** key-transport handler, completing the deferred OAEP arc. RSA modes now
  6/6 graded: sigVer, keyGen, sigGen, sigPrim, decPrim, OAEP.
- Live-graded clean first-try (3 groups / 30 cases across 2048/3072/4096 moduli, both kasRoles).

_PR #73 (merge `9b6040f`)._

## [0.6.0] - 2026-05-13

DRBG family closeout (capability-matrix Section 7, 3/3).

### Added
- **hashDRBG** and **hmacDRBG** (720 cases each across SHA2-{256,384,512} × PR-{true,false}),
  live-graded `passed` first-try.

### Fixed
- Per-mode `returnedBitsLen` capability-shape (draft-vassilev-acvp-drbg Table 4: per-mode
  minimum = hash output length — SHA2-256→256, SHA2-384→384, SHA2-512→512).

## [0.5.0] - 2026-05-13

KDF + KAS double-section closeout (Section 8 KDF 3/3, Section 13 KAS 2/2).

### Added
- **KBKDF** counter + feedback + double-pipeline modes, first-live-graded (1,300 cases across all 11 HMAC PRFs).
- **KAS-FFC-SSC** (25 cases: AFT responder + VAL initiator), generalised verbatim from the KAS-ECC-SSC dispatch pattern.

## [0.4.0] - 2026-05-12

### Changed
- Toolchain: `rust-version` 1.95, edition 2024, and a pinned `rust-toolchain.toml`.

_PR #69._

## [0.3.0] - 2026-05-11

SP 800-185 / XOF family closeout (capability-matrix Section 4, 10/10).

### Added
- **SHAKE-{128,256}**, **KMAC-{128,256}**, **cSHAKE-{128,256}**, **TupleHash-{128,256}**,
  and **ParallelHash-{128,256}** (TupleHash and ParallelHash unified onto the XOF path).
  2,010 new ACVTS test cases.

### Fixed
- Conformance gems R65–R68 (security-policy.md §11): cSHAKE non-empty `functionName` +
  `customizationHex` field-name; TupleHash/ParallelHash capability-shape completeness
  (`msgLen`, `hexCustomization`); TupleHash MCT tuple-field + digest carry-forward.

## [0.2.0] - 2026-05-09

C ABI arc completion and a permissive relicense.

### Added
- **C ABI** surface across SHA-3, HMAC-SHA, AES, SHA-2, KDF, ECDSA, and EdDSA
  (8-PR arc: foundation + AES, CMAC, HMAC-SHA, SHA-2, KDF, ECDSA, EdDSA; DRBG deferred).
- ACVTS bring-up of ML-KEM, SLH-DSA, ML-DSA, and LMS.
- Capability-matrix preflight artifact.

### Changed
- **Relicensed to `Apache-2.0 OR MIT`** (Rust-ecosystem default), retiring PolyForm
  Noncommercial 1.0.0 (PR #63).

### Fixed
- ML-KEM decaps implicit-rejection (PR #59).

## [0.1.0] - 2026-04-27

First minor release. Recognises the cumulative substance shipped on the pre-1.0
`v0.0.0.A` internal-build train — a contribution model, CI hygiene, an HMAC regression
fix, and the first new primitive (TLS 1.3 KDF) — and retires that train.

### Added
- **TLS 1.3 KDF** per RFC 8446 §7.1: `tls13_hkdf_expand_label_internal` and
  `tls13_derive_secret_internal` (`oxicrypt-tls-kdf`), with the matching ACVP
  `TLS-v1.3 / KDF / RFC8446` harness handler. Live-graded `passed` first-try
  (ACVTS session 724216).
- Contribution model: `CONTRIBUTING.md` (GitHub Flow, squash-merge, local gate stack),
  the PR template, the internal-build tagging convention (`vX.Y.Z.A`), and
  `scripts/tag-next-build.sh`.

### Fixed
- HMAC handlers read `macLen` per-test with group-level fallback, restoring 11 offline
  MVT round-trip tests (PR #1).
- CI hygiene: rustfmt drift across five files and two Rust 1.95 clippy regressions (PR #2).

### Changed
- Workspace version `0.0.0` → `0.1.0`.

[Unreleased]: https://github.com/oxiforge/oxicrypt/compare/v0.28.0...HEAD
[0.28.0]: https://github.com/oxiforge/oxicrypt/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/oxiforge/oxicrypt/compare/v0.26.1...v0.27.0
[0.26.1]: https://github.com/oxiforge/oxicrypt/compare/v0.26.0...v0.26.1
[0.26.0]: https://github.com/oxiforge/oxicrypt/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/oxiforge/oxicrypt/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/oxiforge/oxicrypt/compare/v0.23.2...v0.24.0
[0.23.2]: https://github.com/oxiforge/oxicrypt/compare/v0.23.1...v0.23.2
[0.23.1]: https://github.com/oxiforge/oxicrypt/compare/v0.23.0...v0.23.1
[0.23.0]: https://github.com/oxiforge/oxicrypt/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/oxiforge/oxicrypt/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/oxiforge/oxicrypt/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/oxiforge/oxicrypt/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/oxiforge/oxicrypt/compare/v0.18.1...v0.19.0
[0.18.1]: https://github.com/oxiforge/oxicrypt/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/oxiforge/oxicrypt/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/oxiforge/oxicrypt/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/oxiforge/oxicrypt/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/oxiforge/oxicrypt/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/oxiforge/oxicrypt/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/oxiforge/oxicrypt/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/oxiforge/oxicrypt/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/oxiforge/oxicrypt/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/oxiforge/oxicrypt/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/oxiforge/oxicrypt/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/oxiforge/oxicrypt/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/oxiforge/oxicrypt/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/oxiforge/oxicrypt/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/oxiforge/oxicrypt/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/oxiforge/oxicrypt/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/oxiforge/oxicrypt/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/oxiforge/oxicrypt/compare/v0.1.0.1...v0.2.0
[0.1.0]: https://github.com/oxiforge/oxicrypt/releases/tag/v0.1.0.1
