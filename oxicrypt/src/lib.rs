//! The Rust interface to `liboxicrypt_ffi`, the oxicrypt cryptographic module
//! delivered as a separately built and signed shared library.
//!
//! This crate is outside the module's cryptographic boundary and is not the
//! module itself: the module is the `oxicrypt-*` crates, built into that
//! library and signed. This crate contains no cryptographic code and links no
//! module crate: it declares the C functions of `liboxicrypt_ffi`, links the
//! program to that library, and gives typed Rust over the C calling
//! convention. The module is the library the
//! operating system's loader binds to the program; the library runs its own
//! integrity test and self-tests when it is initialised, whatever program
//! loaded it, so a program using this crate is never signed.
//!
//! # Getting a library
//!
//! Either download a signed release library and pin the project's
//! verifying-key fingerprint, or build the library from source and sign it
//! with a key of your own (`docs/integrity-signing.md` in the repository
//! gives the procedure per platform):
//!
//! ```text
//! oxicrypt-integrity-sign --keygen <dir>                  # once, outside any source tree
//! OXICRYPT_INTEGRITY_VERIFY_KEY=<dir>/integrity-verify.pub cargo build --release -p oxicrypt-ffi
//! oxicrypt-integrity-sign --sign --key <dir>/integrity-signing.key <library>
//! oxicrypt-integrity-sign --verify <library>
//! oxicrypt-integrity-sign --show <library>                # prints the fingerprint
//! ```
//!
//! Project release libraries are signed with the release key
//! `keys/release-integrity-verify.pub` of the repository, whose fingerprint
//! is `sha256:ef4ff23cd2cdd5c9aa97576f928e874b149017485b3a0e74e45aee1155f248fe`.
//!
//! # Building a program
//!
//! The build script reads, at build time only:
//!
//! - `OXICRYPT_LIB_DIR`: the absolute path of the directory holding the
//!   signed shared library (`liboxicrypt_ffi.so`, `liboxicrypt_ffi.dylib`,
//!   or on Windows the import library `oxicrypt_ffi.dll.lib` (MSVC) or
//!   `liboxicrypt_ffi.dll.a` (GNU)). A relative path is refused.
//!   The static archive `liboxicrypt_ffi.a` / `oxicrypt_ffi.lib` is never
//!   linked, because it would compile the module into the program. On
//!   Linux, Android and Windows the shared library is linked by its exact
//!   file name, so an archive beside it cannot be chosen, and the variable
//!   may be left unset to link a library from the linker's default paths by
//!   that name. Apple's linker takes no exact file name, so on macOS and iOS
//!   the library is linked as `-loxicrypt_ffi`, the variable is required,
//!   and a directory that also holds the static archive is refused.
//! - `OXICRYPT_LIB_FINGERPRINT=sha256:<64 hex digits>`: the fingerprint of the
//!   verifying key the library embeds. [`Module::init`] refuses a library
//!   that reports another, with [`Error::KeyFingerprint`].
//! - `OXICRYPT_LIB_UNPINNED=1`: the explicit opt-out from the pin. The crate
//!   then has [`Module::init_unpinned`] and no [`Module::init`].
//!
//! A build that links the library requires exactly one of the fingerprint
//! and the opt-out. `OXICRYPT_LIB_OPTIONAL=1` with no `OXICRYPT_LIB_DIR`
//! builds the crate without linking the library, for running this crate's
//! own unit tests only.
//!
//! The pin catches an honestly built library signed with another key. It does
//! not resist a library that lies about its fingerprint, which no code outside
//! the boundary can.
//!
//! # Running a program
//!
//! The loader resolves `liboxicrypt_ffi` before `main` runs. The crate cannot
//! set a run-time search path for a dependent program; set it in the
//! program's own build (its `build.rs` or `.cargo/config.toml`):
//!
//! ```text
//! # ELF (Linux): RUNPATH, which the loader's environment can still override
//! -C link-arg=-Wl,--enable-new-dtags -C link-arg=-Wl,-rpath,<dir>
//! # macOS
//! -C link-arg=-Wl,-rpath,<dir>
//! ```
//!
//! or deploy the library where the loader looks: on Windows, the
//! application's directory. When the library is missing, the loader refuses
//! to start the program with its own message, before any Rust code runs: on
//! Linux `error while loading shared libraries: liboxicrypt_ffi.so.<ABI>:
//! cannot open shared object file`, naming the library's delivered name, exit status
//! 127; on macOS `dyld: Library not
//! loaded`; on Windows a dialog or exit status `0xC0000135`
//! (`STATUS_DLL_NOT_FOUND`).
//!
//! # Checking a program
//!
//! The program must hold no module code of its own:
//!
//! - `oxicrypt-integrity-sign --show <program>` reports no integrity slot in
//!   it, and finds the slot in the library;
//! - `cargo tree -i oxicrypt-module`, run on the program's own dependency
//!   graph, prints nothing. A dependency that pulls module crates in would
//!   put an unsigned copy of module code beside the signed library.
//!
//! # Using the module
//!
//! [`Module::init`] initialises the loaded library once and returns a
//! [`Module`] token; every service is a method on it.
//!
//! ```no_run
//! # #[cfg(any(oxicrypt_pinned, doc))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use oxicrypt::{Module, Profile};
//!
//! let module = Module::init(Profile::Cnsa2)?;
//! let digest = module.sha384(b"abc")?;
//! assert_eq!(digest.len(), 48);
//! # Ok(())
//! # }
//! # #[cfg(not(any(oxicrypt_pinned, doc)))]
//! # fn main() {}
//! ```
//!
//! [`Module::init_with`] also names the module's acceleration setting, which
//! governs the implementations [`Module::implementations`] lists;
//! [`Module::init`] requests [`Acceleration::Off`]. The first initialisation
//! in a process fixes the profile and the setting. A later one that names
//! another profile is refused with [`Error::ProfileMismatch`], and one that
//! names the same profile and the other setting with
//! [`Error::AccelerationMismatch`]. [`Module::profile`] and
//! [`Module::acceleration`] read both back.
//!
//! The ten SHA-2 and SHA-3 digests, HMAC with seven of them and SHAKE128 and
//! SHAKE256 are methods named for the function ([`Module::sha384`],
//! [`Module::hmac_sha384`], [`Module::shake256`]). A digest is returned by
//! value for public input, or by the `_into` method of its name written into
//! the caller's storage, which is the form for a secret. A message that
//! arrives in parts goes through a [`struct@Hash`], [`Hmac`] or [`Shake`], started
//! by [`Module::hash`], [`Module::hmac`] and [`Module::shake`]. A received HMAC
//! of the full length is checked by the `_verify` method of its name
//! ([`Module::hmac_sha384_verify`]) or by [`Hmac::verify`], which return
//! [`Error::TagMismatch`] for a wrong one.
//!
//! ML-DSA (44, 65, 87) and ML-KEM (512, 768, 1024) key generation and ML-KEM
//! encapsulation take a [`Drbg`], from which the module draws the seeds and
//! `m`; the crate generates no randomness of its own. The module refuses a
//! DRBG whose security strength is below the parameter set's with
//! [`Error::RbgTooWeak`], and runs the pairwise consistency test on every key
//! pair it generates or expands. `keygen` keeps the seed inside the module;
//! `keygen_with_seed` also returns it, as [`MlDsa44Seed`], [`MlDsa65Seed`],
//! [`MlDsa87Seed`] (`ξ`, 32 bytes) or [`MlKem512Seed`], [`MlKem768Seed`],
//! [`MlKem1024Seed`] (`d ‖ z`, 64 bytes), and `expand_key` reproduces the
//! pair from it. A seed built with `from_bytes` is a private key imported
//! into the module.
//!
//! ECDH and ECDSA verification are on P-256 and P-384.
//! [`Module::ecdh_p256_generate`] and [`Module::ecdh_p384_generate`] take a
//! [`Drbg`] and return the public key for the peer with a private key that
//! stays inside the module, [`EcdhP256PrivateKey`] or [`EcdhP384PrivateKey`].
//! Its `ecdh_shared_secret` method consumes it and returns the shared secret,
//! [`EcdhP256SharedSecret`] or [`EcdhP384SharedSecret`], from which the caller
//! derives keys. [`Module::ecdsa_p256_verify`] and
//! [`Module::ecdsa_p384_verify`] take a raw signature `r || s`.
//! [`ecdsa_p256_signature_from_der`], [`ecdsa_p256_signature_to_der`] and
//! their P-384 forms convert it from and to the DER encoding TLS and
//! certificates carry.
//!
//! RSA signature verification is by PKCS #1 v1.5
//! ([`Module::rsa_pkcs1_v15_verify_2048`]) and PSS
//! ([`Module::rsa_pss_verify_2048`]), each also at 3072 and 4096 bits, with
//! the hash a [`RsaHash`] names. It takes the modulus and the public exponent,
//! not an encoded key. [`Profile::Cnsa1`] and [`Profile::Migration`] admit
//! SHA-384 at 3072 and 4096 bits alone, and [`Profile::Cnsa2`] no RSA.
//!
//! The TLS key derivations are methods named for their TLS version and hash:
//! the TLS 1.2 extended master secret (RFC 7627), returned as
//! [`Tls12MasterSecret`], and the TLS 1.2 key block, with HMAC-SHA-256,
//! HMAC-SHA-384 or HMAC-SHA-512; and TLS 1.3 HKDF-Expand-Label and
//! Derive-Secret (RFC 8446 §7.1) with HMAC-SHA-256 or HMAC-SHA-384. Each is
//! gated on the service of its version and hash, and is for use only within
//! the protocol of its own TLS version.
//! HKDF-Extract and HKDF-Expand with HMAC-SHA-256 or HMAC-SHA-384, returning
//! the PRK as [`HkdfSha256Prk`] or [`HkdfSha384Prk`], are part of the TLS 1.3
//! key derivation: gated on the TLS 1.3 service of their hash and for the
//! TLS 1.3 key schedule only.
//! The general key derivations are methods named for their family and hash,
//! each gated on the service of that family and hash: HKDF in one call
//! (SP 800-56C Rev. 2 §5, RFC 5869), which never returns the PRK; PBKDF2
//! (SP 800-132); and the SP 800-108 Rev. 1 KDFs in counter, feedback and
//! double-pipeline mode; each with HMAC-SHA-256, HMAC-SHA-384 or
//! HMAC-SHA-512, returning [`Okm`].
//! AES keys are handles of one mode each ([`AesGcmKey`], [`AesCcmKey`],
//! [`AesCbcKey`], [`AesCtrKey`], [`AesXtsKey`], [`AesKwKey`], [`AesCmacKey`]),
//! built from 16, 24 or 32 key bytes, or for AES-XTS from the 32 or 64 of its
//! two keys. AES-GCM encryption takes a [`Drbg`], from which the
//! module draws each 96-bit IV, and returns the IV with the tag in
//! [`GcmSealed`]. Where a C function takes an output, tag or MAC without its
//! length, the AES method checks the slice's size, and on a module that is
//! not operational it returns [`Error::NotOperational`] in place of the size
//! error.
//! The records of a TLS connection have keys of their own, [`AesTls13Key`]
//! and [`AesTls12Key`], one for each direction, built from 16 or 32 key bytes
//! to seal or to open. A key holds the sequence number, and one call seals or
//! opens a whole record under AES-GCM ([`Module::aes_tls13_seal`],
//! [`Module::aes_tls13_open`] and the same two for TLS 1.2).
//! The module's DRBGs are reached through [`Drbg`], which the module seeds
//! from its own entropy source when [`Drbg::instantiate`] and
//! [`Drbg::reseed`] are called; [`Module::entropy_on_demand_test`] runs that
//! source's on-demand test.
//!
//! [`Module::secret_eq`] compares two secret byte strings, such as a received
//! MAC and the expected one, without an exit at the first difference. The
//! lengths of the two strings are not hidden. The comparison is not an
//! approved security function.
//!
//! Secrets the crate returns zero themselves when dropped (see
//! [`HkdfSha256Prk`], [`HkdfSha384Prk`], [`Okm`], [`Tls12MasterSecret`], the ML-DSA secret keys, the ML-KEM
//! decapsulation keys, [`SharedSecret`], [`EcdhP256SharedSecret`],
//! [`EcdhP384SharedSecret`] and the seed types), as does the
//! [`Plaintext`] of [`Module::aes_gcm_open_vec`]; an output is
//! exposed only when the library returned status 0.
//!
//! # Compile-time guarantees
//!
//! Each parameter set has its own seed type, so a seed of one set cannot
//! reach another set's key expansion:
//!
//! ```compile_fail,E0308
//! fn crossed(m: oxicrypt::Module, seed: &oxicrypt::MlKem768Seed) {
//!     let _ = m.ml_kem_1024_expand_key(seed);
//! }
//! ```
//!
//! ```compile_fail,E0308
//! fn crossed(m: oxicrypt::Module, seed: &oxicrypt::MlDsa87Seed) {
//!     let _ = m.ml_dsa_65_expand_key(seed);
//! }
//! ```
//!
//! The same calls, used as intended, compile:
//!
//! ```
//! fn matched(
//!     m: oxicrypt::Module,
//!     kem: &oxicrypt::MlKem768Seed,
//!     dsa: &oxicrypt::MlDsa87Seed,
//!     rbg: &mut oxicrypt::Drbg,
//! ) -> Result<(), oxicrypt::Error> {
//!     let (ek, _dk) = m.ml_kem_768_expand_key(kem)?;
//!     let _ = m.ml_kem_768_encapsulate(&ek, rbg)?;
//!     let (_ek, _dk, seed) = m.ml_kem_1024_keygen_with_seed(rbg)?;
//!     let _ = m.ml_kem_1024_expand_key(&seed)?;
//!     let _ = m.ml_dsa_87_expand_key(dsa)?;
//!     let (_pk, _sk, seed) = m.ml_dsa_65_keygen_with_seed(rbg)?;
//!     let _ = m.ml_dsa_65_expand_key(&seed)?;
//!     Ok(())
//! }
//! ```
//!
//! Each AES mode has its own key type, so a key of one mode cannot reach
//! another mode's call:
//!
//! ```compile_fail,E0308
//! fn crossed(m: oxicrypt::Module, k: &oxicrypt::AesCtrKey, out: &mut [u8]) {
//!     let _ = m.aes_cbc_encrypt(k, &[0; 16], &[0; 16], out);
//! }
//! ```
//!
//! while the same call with a key of its own mode compiles:
//!
//! ```
//! fn matched(m: oxicrypt::Module, k: &oxicrypt::AesCbcKey, out: &mut [u8]) {
//!     let _ = m.aes_cbc_encrypt(k, &[0; 16], &[0; 16], out);
//! }
//! ```
//!
//! [`Error`], [`Profile`] and [`IntegrityStatus`] are `#[non_exhaustive]`, so
//! a later release can add a variant without breaking a caller; a `match`
//! outside this crate needs a wildcard arm:
//!
//! ```compile_fail,E0004
//! fn name(p: oxicrypt::Profile) -> i32 {
//!     match p {
//!         oxicrypt::Profile::Unrestricted => 0,
//!         oxicrypt::Profile::Cnsa2 => 1,
//!         oxicrypt::Profile::Cnsa1 => 2,
//!         oxicrypt::Profile::Migration => 3,
//!         oxicrypt::Profile::Unknown(n) => n,
//!     }
//! }
//! ```
//!
//! ```compile_fail,E0004
//! fn ok(s: oxicrypt::IntegrityStatus) -> bool {
//!     use oxicrypt::IntegrityStatus as S;
//!     match s {
//!         S::Passed => true,
//!         S::NotRun | S::SignatureInvalid | S::SlotInvalid | S::Unreadable | S::CastNotRun
//!         | S::UnknownRecord | S::Refused | S::NoVerifyKey | S::KeyMismatch | S::SlotDamaged
//!         | S::Unknown(_) => false,
//!     }
//! }
//! ```
//!
//! ```compile_fail,E0004
//! fn retry(e: &oxicrypt::Error) -> bool {
//!     use oxicrypt::Error as E;
//!     match e {
//!         E::ReseedRequired => true,
//!         E::NotOperational | E::SelfTestFailed | E::ConditionalTestFailed
//!         | E::AlreadyInitialized | E::InvalidInput | E::AlgorithmRestricted
//!         | E::NotImplemented | E::Uninstantiated | E::NullPointer | E::BufferTooSmall
//!         | E::OutputTooLong | E::NotBlockAligned | E::InvalidIvLength | E::TagMismatch
//!         | E::LengthMismatch | E::InvalidNonceLength | E::InvalidTagLength
//!         | E::InvalidPayloadLength | E::InvalidAadLength | E::IntegrityUnverified
//!         | E::EntropyInputTooShort | E::NonceTooShort | E::RbgTooWeak | E::Busy
//!         | E::EntropyUnavailable | E::KeyExhausted | E::RbgOutputRejected
//!         | E::Internal | E::SignatureInvalid | E::Unknown(_)
//!         | E::LibraryAbi { .. } | E::LibraryVersion { .. }
//!         | E::ProfileMismatch { .. } | E::AccelerationMismatch { .. }
//!         | E::KeyFingerprint { .. } => false,
//!     }
//! }
//! ```
//!
//! ```
//! fn name(p: oxicrypt::Profile) -> i32 {
//!     match p {
//!         oxicrypt::Profile::Cnsa2 => 1,
//!         other => other.code(),
//!     }
//! }
//! ```
//!
//! # Wrapped C functions
//!
//! The safe layer of this release links to exactly these functions of the C
//! ABI and looks `oxi_abi_version` up at run time; it reaches no other.
//!
//! <!-- wrapped:begin -->
//! - `lama_manifest`
//! - `oxi_init_accel`
//! - `oxi_active_profile`
//! - `oxi_active_acceleration`
//! - `oxi_implementation_count`
//! - `oxi_implementation_info`
//! - `oxi_is_operational`
//! - `oxi_integrity_status`
//! - `oxi_integrity_status_detail`
//! - `oxi_integrity_key_fingerprint`
//! - `oxi_sha224`
//! - `oxi_sha256`
//! - `oxi_sha384`
//! - `oxi_sha512`
//! - `oxi_sha512_224`
//! - `oxi_sha512_256`
//! - `oxi_sha3_224`
//! - `oxi_sha3_256`
//! - `oxi_sha3_384`
//! - `oxi_sha3_512`
//! - `oxi_hmac_sha256`
//! - `oxi_hmac_sha384`
//! - `oxi_hmac_sha512`
//! - `oxi_hmac_sha3_224`
//! - `oxi_hmac_sha3_256`
//! - `oxi_hmac_sha3_384`
//! - `oxi_hmac_sha3_512`
//! - `oxi_shake128`
//! - `oxi_shake256`
//! - `oxi_sha224_new`
//! - `oxi_sha256_new`
//! - `oxi_sha384_new`
//! - `oxi_sha512_new`
//! - `oxi_sha512_224_new`
//! - `oxi_sha512_256_new`
//! - `oxi_sha3_224_new`
//! - `oxi_sha3_256_new`
//! - `oxi_sha3_384_new`
//! - `oxi_sha3_512_new`
//! - `oxi_hash_update`
//! - `oxi_hash_finalize`
//! - `oxi_hash_free`
//! - `oxi_hmac_sha256_new`
//! - `oxi_hmac_sha384_new`
//! - `oxi_hmac_sha512_new`
//! - `oxi_hmac_sha3_224_new`
//! - `oxi_hmac_sha3_256_new`
//! - `oxi_hmac_sha3_384_new`
//! - `oxi_hmac_sha3_512_new`
//! - `oxi_hmac_update`
//! - `oxi_hmac_finalize`
//! - `oxi_hmac_free`
//! - `oxi_shake128_new`
//! - `oxi_shake256_new`
//! - `oxi_shake_update`
//! - `oxi_shake_squeeze`
//! - `oxi_shake_free`
//! - `oxi_hmac_sha256_verify`
//! - `oxi_hmac_sha384_verify`
//! - `oxi_hmac_sha512_verify`
//! - `oxi_hmac_sha3_224_verify`
//! - `oxi_hmac_sha3_256_verify`
//! - `oxi_hmac_sha3_384_verify`
//! - `oxi_hmac_sha3_512_verify`
//! - `oxi_hmac_verify`
//! - `oxi_hkdf_sha256_extract`
//! - `oxi_hkdf_sha256_expand`
//! - `oxi_hkdf_sha384_extract`
//! - `oxi_hkdf_sha384_expand`
//! - `oxi_hkdf_sha256`
//! - `oxi_hkdf_sha384`
//! - `oxi_hkdf_sha512`
//! - `oxi_pbkdf2_hmac_sha256`
//! - `oxi_pbkdf2_hmac_sha384`
//! - `oxi_pbkdf2_hmac_sha512`
//! - `oxi_kbkdf_counter_hmac_sha256`
//! - `oxi_kbkdf_counter_hmac_sha384`
//! - `oxi_kbkdf_counter_hmac_sha512`
//! - `oxi_kbkdf_feedback_hmac_sha256`
//! - `oxi_kbkdf_feedback_hmac_sha384`
//! - `oxi_kbkdf_feedback_hmac_sha512`
//! - `oxi_kbkdf_double_pipeline_hmac_sha256`
//! - `oxi_kbkdf_double_pipeline_hmac_sha384`
//! - `oxi_kbkdf_double_pipeline_hmac_sha512`
//! - `oxi_tls12_extended_master_secret_sha256`
//! - `oxi_tls12_extended_master_secret_sha384`
//! - `oxi_tls12_extended_master_secret_sha512`
//! - `oxi_tls12_key_expansion_sha256`
//! - `oxi_tls12_key_expansion_sha384`
//! - `oxi_tls12_key_expansion_sha512`
//! - `oxi_tls13_hkdf_expand_label_sha256`
//! - `oxi_tls13_hkdf_expand_label_sha384`
//! - `oxi_tls13_derive_secret_sha256`
//! - `oxi_tls13_derive_secret_sha384`
//! - `oxi_aes_gcm_key_new`
//! - `oxi_aes_gcm_key_new_with_count`
//! - `oxi_aes_gcm_key_new_with_limit`
//! - `oxi_aes_gcm_key_invocations`
//! - `oxi_aes_gcm_key_free`
//! - `oxi_aes_gcm_seal`
//! - `oxi_aes_gcm_open`
//! - `oxi_aes_ccm_key_new`
//! - `oxi_aes_ccm_key_new_with_count`
//! - `oxi_aes_ccm_key_invocations`
//! - `oxi_aes_ccm_key_free`
//! - `oxi_aes_ccm_seal`
//! - `oxi_aes_ccm_open`
//! - `oxi_aes_cbc_key_new`
//! - `oxi_aes_cbc_key_free`
//! - `oxi_aes_cbc_encrypt`
//! - `oxi_aes_cbc_decrypt`
//! - `oxi_aes_ctr_key_new`
//! - `oxi_aes_ctr_key_free`
//! - `oxi_aes_ctr`
//! - `oxi_aes_kw_key_new`
//! - `oxi_aes_kw_key_free`
//! - `oxi_aes_kw_wrap`
//! - `oxi_aes_kw_unwrap`
//! - `oxi_aes_kwp_wrap`
//! - `oxi_aes_kwp_unwrap`
//! - `oxi_aes_kw_wrap_inverse`
//! - `oxi_aes_kw_unwrap_inverse`
//! - `oxi_aes_kwp_wrap_inverse`
//! - `oxi_aes_kwp_unwrap_inverse`
//! - `oxi_aes_cmac_key_new`
//! - `oxi_aes_cmac_key_free`
//! - `oxi_aes_cmac`
//! - `oxi_aes_cmac_verify`
//! - `oxi_aes_xts_key_new`
//! - `oxi_aes_xts_key_free`
//! - `oxi_aes_xts_encrypt`
//! - `oxi_aes_xts_decrypt`
//! - `oxi_aes_tls13_seal_key_new`
//! - `oxi_aes_tls13_open_key_new`
//! - `oxi_aes_tls13_seal`
//! - `oxi_aes_tls13_open`
//! - `oxi_aes_tls13_key_records_left`
//! - `oxi_aes_tls13_key_free`
//! - `oxi_aes_tls12_seal_key_new`
//! - `oxi_aes_tls12_open_key_new`
//! - `oxi_aes_tls12_seal`
//! - `oxi_aes_tls12_open`
//! - `oxi_aes_tls12_key_records_left`
//! - `oxi_aes_tls12_key_free`
//! - `oxi_hmac_drbg_sha256_new_rbg`
//! - `oxi_hmac_drbg_sha384_new_rbg`
//! - `oxi_hmac_drbg_sha512_new_rbg`
//! - `oxi_hash_drbg_sha256_new_rbg`
//! - `oxi_hash_drbg_sha384_new_rbg`
//! - `oxi_hash_drbg_sha512_new_rbg`
//! - `oxi_ctr_drbg_aes128_new_rbg`
//! - `oxi_ctr_drbg_aes192_new_rbg`
//! - `oxi_ctr_drbg_aes256_new_rbg`
//! - `oxi_drbg_instantiate`
//! - `oxi_drbg_reseed`
//! - `oxi_drbg_generate`
//! - `oxi_drbg_strength_bits`
//! - `oxi_drbg_free`
//! - `oxi_entropy_on_demand_test`
//! - `oxi_secret_eq`
//! - `oxi_ml_dsa_44_keygen_rbg`
//! - `oxi_ml_dsa_44_expand_key`
//! - `oxi_ml_dsa_44_sign`
//! - `oxi_ml_dsa_44_verify`
//! - `oxi_ml_dsa_65_keygen_rbg`
//! - `oxi_ml_dsa_65_expand_key`
//! - `oxi_ml_dsa_65_sign`
//! - `oxi_ml_dsa_65_verify`
//! - `oxi_ml_dsa_87_keygen_rbg`
//! - `oxi_ml_dsa_87_expand_key`
//! - `oxi_ml_dsa_87_sign`
//! - `oxi_ml_dsa_87_verify`
//! - `oxi_ml_kem_512_keygen_rbg`
//! - `oxi_ml_kem_512_expand_key`
//! - `oxi_ml_kem_512_encapsulate_rbg`
//! - `oxi_ml_kem_512_decapsulate`
//! - `oxi_ml_kem_768_keygen_rbg`
//! - `oxi_ml_kem_768_expand_key`
//! - `oxi_ml_kem_768_encapsulate_rbg`
//! - `oxi_ml_kem_768_decapsulate`
//! - `oxi_ml_kem_1024_keygen_rbg`
//! - `oxi_ml_kem_1024_expand_key`
//! - `oxi_ml_kem_1024_encapsulate_rbg`
//! - `oxi_ml_kem_1024_decapsulate`
//! - `oxi_ecdh_p256_private_key_new_generate_rbg`
//! - `oxi_ecdh_p256_private_key_shared_secret`
//! - `oxi_ecdh_p256_private_key_free`
//! - `oxi_ecdh_p384_private_key_new_generate_rbg`
//! - `oxi_ecdh_p384_private_key_shared_secret`
//! - `oxi_ecdh_p384_private_key_free`
//! - `oxi_ecdsa_p256_verify`
//! - `oxi_ecdsa_p384_verify`
//! - `oxi_rsa_pkcs1_v15_verify_2048_sha256`
//! - `oxi_rsa_pkcs1_v15_verify_2048_sha384`
//! - `oxi_rsa_pkcs1_v15_verify_2048_sha512`
//! - `oxi_rsa_pss_verify_2048_sha256`
//! - `oxi_rsa_pss_verify_2048_sha384`
//! - `oxi_rsa_pss_verify_2048_sha512`
//! - `oxi_rsa_pkcs1_v15_verify_3072_sha256`
//! - `oxi_rsa_pkcs1_v15_verify_3072_sha384`
//! - `oxi_rsa_pkcs1_v15_verify_3072_sha512`
//! - `oxi_rsa_pss_verify_3072_sha256`
//! - `oxi_rsa_pss_verify_3072_sha384`
//! - `oxi_rsa_pss_verify_3072_sha512`
//! - `oxi_rsa_pkcs1_v15_verify_4096_sha256`
//! - `oxi_rsa_pkcs1_v15_verify_4096_sha384`
//! - `oxi_rsa_pkcs1_v15_verify_4096_sha512`
//! - `oxi_rsa_pss_verify_4096_sha256`
//! - `oxi_rsa_pss_verify_4096_sha384`
//! - `oxi_rsa_pss_verify_4096_sha512`
//! <!-- wrapped:end -->
//!
//! # Versions
//!
//! The C interface has an ABI number, independent of the release version,
//! that changes only when the interface breaks compatibility. This crate was
//! built against [`OXI_ABI_VERSION`]; [`Module::init`] calls the library's
//! `oxi_abi_version` before initialising it and refuses any other number with
//! [`Error::LibraryAbi`]. Within one ABI number, compatibility runs one way:
//! a library of a later release serves this crate, while an older release
//! of the same number may lack a function this crate calls, and the program
//! then fails at load (immediate binding) rather than through the number.
//! The function is looked up at run time, not linked, and only in the image
//! the library was loaded from: a library that predates it still loads, and
//! is then held to the exact-version rule, its API manifest's version equal
//! to this crate's, else [`Error::LibraryVersion`].
//!
//! | crate built against | accepts |
//! |---|---|
//! | ABI 4 | a library reporting ABI 4 that exports every function the crate calls; a library without `oxi_abi_version` only at the crate's own release version |
//!
//! On Linux the library's `SONAME` is `liboxicrypt_ffi.so.<ABI>` and on macOS
//! its install name is `@rpath/liboxicrypt_ffi.<ABI>.dylib`: the loader asks
//! for that file, so deploy the library under that name, with the plain name
//! (`liboxicrypt_ffi.so`, `liboxicrypt_ffi.dylib`) as a link to it for the
//! linker, which `OXICRYPT_LIB_DIR` must hold. On Android the `SONAME` is the
//! plain `liboxicrypt_ffi.so`, the only form an application packages.
#![deny(clippy::undocumented_unsafe_blocks)]

mod error;
mod hash;
mod module;
mod ops;
mod platform;
mod secret;
mod sys;
mod tls_record;

#[cfg(test)]
mod tests;

pub use error::{DetailError, Error, InitError, Site};
pub use hash::{Hash, HashKind, Hmac, HmacKind, Shake, ShakeKind};
pub use module::{
    Acceleration, Fingerprint, ImplementationInfo, ImplementationStatus, IntegrityStatus, Module,
    Profile,
};
pub use ops::{
    AesCbcKey, AesCcmKey, AesCmacKey, AesCtrKey, AesGcmKey, AesKwKey, AesXtsKey, Drbg, DrbgKind,
    EcdhP256PrivateKey, EcdhP384PrivateKey, GcmSealed, RsaHash, ecdsa_p256_signature_from_der,
    ecdsa_p256_signature_to_der, ecdsa_p384_signature_from_der, ecdsa_p384_signature_to_der,
};
pub use secret::{
    EcdhP256SharedSecret, EcdhP384SharedSecret, HkdfSha256Prk, HkdfSha384Prk, MlDsa44SecretKey,
    MlDsa44Seed, MlDsa65SecretKey, MlDsa65Seed, MlDsa87SecretKey, MlDsa87Seed,
    MlKem512DecapsulationKey, MlKem512Seed, MlKem768DecapsulationKey, MlKem768Seed,
    MlKem1024DecapsulationKey, MlKem1024Seed, Okm, Plaintext, SharedSecret, Tls12MasterSecret,
};
pub use tls_record::{AesTls12Key, AesTls13Key};

/// The ABI number of the C interface this crate was built against.
pub const OXI_ABI_VERSION: i32 = 4;

/// SHA-224 digest length.
pub const SHA224_LEN: usize = 28;
/// SHA-256 digest and HMAC-SHA-256 MAC length.
pub const SHA256_LEN: usize = 32;
/// SHA-384 digest and HMAC-SHA-384 MAC length.
pub const SHA384_LEN: usize = 48;
/// SHA-512 digest and HMAC-SHA-512 MAC length.
pub const SHA512_LEN: usize = 64;
/// SHA-512/224 digest length.
pub const SHA512_224_LEN: usize = 28;
/// SHA-512/256 digest length.
pub const SHA512_256_LEN: usize = 32;
/// SHA3-224 digest and HMAC-SHA3-224 MAC length.
pub const SHA3_224_LEN: usize = 28;
/// SHA3-256 digest and HMAC-SHA3-256 MAC length.
pub const SHA3_256_LEN: usize = 32;
/// SHA3-384 digest and HMAC-SHA3-384 MAC length.
pub const SHA3_384_LEN: usize = 48;
/// SHA3-512 digest and HMAC-SHA3-512 MAC length.
pub const SHA3_512_LEN: usize = 64;
/// HKDF-SHA256 pseudorandom key length.
pub const HKDF_SHA256_PRK_LEN: usize = 32;
/// HKDF-SHA384 pseudorandom key length.
pub const HKDF_SHA384_PRK_LEN: usize = 48;
/// The longest HKDF-SHA256 output, 255 × 32 bytes (RFC 5869 §2.3).
pub const HKDF_SHA256_MAX_OKM_LEN: usize = 8_160;
/// The longest HKDF-SHA384 output, 255 × 48 bytes (RFC 5869 §2.3).
pub const HKDF_SHA384_MAX_OKM_LEN: usize = 12_240;
/// The longest HKDF-SHA512 output, 255 × 64 bytes (RFC 5869 §2.3).
pub const HKDF_SHA512_MAX_OKM_LEN: usize = 16_320;
/// The longest output of the PBKDF2 and SP 800-108 KBKDF methods: the
/// largest the library stages for any key derivation, 255 × 64 bytes.
pub const KDF_MAX_OUT_LEN: usize = 16_320;
/// TLS 1.2 master secret length (RFC 5246 §8.1).
pub const TLS12_MASTER_SECRET_LEN: usize = 48;
/// The longest TLS 1.2 key block the module derives, twice the 128 bytes of
/// the largest RFC 5246 §6.3 cipher suite.
pub const TLS12_KEY_BLOCK_MAX_LEN: usize = 256;
/// The longest TLS 1.3 HKDF-Expand-Label output with HMAC-SHA-256,
/// 255 × 32 bytes (RFC 5869 §2.3).
pub const TLS13_SHA256_MAX_OKM_LEN: usize = 8_160;
/// The longest TLS 1.3 HKDF-Expand-Label output with HMAC-SHA-384,
/// 255 × 48 bytes (RFC 5869 §2.3).
pub const TLS13_SHA384_MAX_OKM_LEN: usize = 12_240;
/// AES-GCM IV length, the 96 bits the module draws for each encryption
/// (SP 800-38D §8.2.2).
pub const AES_GCM_IV_LEN: usize = 12;
/// AES-GCM tag length.
pub const AES_GCM_TAG_LEN: usize = 16;
/// The module's bound on the bytes HMAC_DRBG combines in one seeding call:
/// the size of the buffer `oxicrypt-drbg` assembles them in, far below
/// SP 800-90A's own limits. The module supplies 48 of them at instantiate,
/// so a personalization string longer than 720 bytes is refused.
pub const HMAC_DRBG_MAX_PROVIDED_LEN: usize = 768;
/// The most bytes one [`Drbg::generate`] call returns (SP 800-90A Tables 2
/// and 3).
pub const HMAC_DRBG_MAX_REQUEST_LEN: usize = 65_536;
/// ML-DSA-44 key-generation seed `ξ` length.
pub const ML_DSA_44_SEED_LEN: usize = 32;
/// ML-DSA-44 public key length.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = 1_312;
/// ML-DSA-44 secret key length.
pub const ML_DSA_44_SECRET_KEY_LEN: usize = 2_560;
/// ML-DSA-44 signature length.
pub const ML_DSA_44_SIGNATURE_LEN: usize = 2_420;
/// ML-DSA-65 key-generation seed `ξ` length.
pub const ML_DSA_65_SEED_LEN: usize = 32;
/// ML-DSA-65 public key length.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1_952;
/// ML-DSA-65 secret key length.
pub const ML_DSA_65_SECRET_KEY_LEN: usize = 4_032;
/// ML-DSA-65 signature length.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3_309;
/// ML-DSA-87 key-generation seed `ξ` length.
pub const ML_DSA_87_SEED_LEN: usize = 32;
/// ML-DSA-87 public key length.
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2_592;
/// ML-DSA-87 secret key length.
pub const ML_DSA_87_SECRET_KEY_LEN: usize = 4_896;
/// ML-DSA-87 signature length.
pub const ML_DSA_87_SIGNATURE_LEN: usize = 4_627;
/// The longest ML-DSA context string, for every parameter set (FIPS 204
/// §5.2).
pub const ML_DSA_MAX_CONTEXT_LEN: usize = 255;
/// [`ML_DSA_MAX_CONTEXT_LEN`], under the ML-DSA-87 name.
pub const ML_DSA_87_MAX_CONTEXT_LEN: usize = ML_DSA_MAX_CONTEXT_LEN;
/// ML-KEM-512 key-generation seed `d ‖ z` length.
pub const ML_KEM_512_SEED_LEN: usize = 64;
/// ML-KEM-512 encapsulation key length.
pub const ML_KEM_512_ENCAPSULATION_KEY_LEN: usize = 800;
/// ML-KEM-512 decapsulation key length.
pub const ML_KEM_512_DECAPSULATION_KEY_LEN: usize = 1_632;
/// ML-KEM-512 ciphertext length.
pub const ML_KEM_512_CIPHERTEXT_LEN: usize = 768;
/// ML-KEM-768 key-generation seed `d ‖ z` length.
pub const ML_KEM_768_SEED_LEN: usize = 64;
/// ML-KEM-768 encapsulation key length.
pub const ML_KEM_768_ENCAPSULATION_KEY_LEN: usize = 1_184;
/// ML-KEM-768 decapsulation key length.
pub const ML_KEM_768_DECAPSULATION_KEY_LEN: usize = 2_400;
/// ML-KEM-768 ciphertext length.
pub const ML_KEM_768_CIPHERTEXT_LEN: usize = 1_088;
/// ML-KEM-1024 key-generation seed `d ‖ z` length.
pub const ML_KEM_1024_SEED_LEN: usize = 64;
/// ML-KEM-1024 encapsulation key length.
pub const ML_KEM_1024_ENCAPSULATION_KEY_LEN: usize = 1_568;
/// ML-KEM-1024 decapsulation key length.
pub const ML_KEM_1024_DECAPSULATION_KEY_LEN: usize = 3_168;
/// ML-KEM-1024 ciphertext length.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = 1_568;
/// ML-KEM shared secret length, the same for every parameter set.
pub const ML_KEM_SHARED_SECRET_LEN: usize = 32;
/// [`ML_KEM_SHARED_SECRET_LEN`], under the ML-KEM-1024 name.
pub const ML_KEM_1024_SHARED_SECRET_LEN: usize = ML_KEM_SHARED_SECRET_LEN;

/// An ML-DSA-44 public key.
pub type MlDsa44PublicKey = [u8; ML_DSA_44_PUBLIC_KEY_LEN];
/// An ML-DSA-44 signature.
pub type MlDsa44Signature = [u8; ML_DSA_44_SIGNATURE_LEN];
/// An ML-DSA-65 public key.
pub type MlDsa65PublicKey = [u8; ML_DSA_65_PUBLIC_KEY_LEN];
/// An ML-DSA-65 signature.
pub type MlDsa65Signature = [u8; ML_DSA_65_SIGNATURE_LEN];
/// An ML-DSA-87 public key.
pub type MlDsa87PublicKey = [u8; ML_DSA_87_PUBLIC_KEY_LEN];
/// An ML-DSA-87 signature.
pub type MlDsa87Signature = [u8; ML_DSA_87_SIGNATURE_LEN];
/// An ML-KEM-512 encapsulation key.
pub type MlKem512EncapsulationKey = [u8; ML_KEM_512_ENCAPSULATION_KEY_LEN];
/// An ML-KEM-512 ciphertext.
pub type MlKem512Ciphertext = [u8; ML_KEM_512_CIPHERTEXT_LEN];
/// An ML-KEM-768 encapsulation key.
pub type MlKem768EncapsulationKey = [u8; ML_KEM_768_ENCAPSULATION_KEY_LEN];
/// An ML-KEM-768 ciphertext.
pub type MlKem768Ciphertext = [u8; ML_KEM_768_CIPHERTEXT_LEN];
/// An ML-KEM-1024 encapsulation key.
pub type MlKem1024EncapsulationKey = [u8; ML_KEM_1024_ENCAPSULATION_KEY_LEN];
/// An ML-KEM-1024 ciphertext.
pub type MlKem1024Ciphertext = [u8; ML_KEM_1024_CIPHERTEXT_LEN];
