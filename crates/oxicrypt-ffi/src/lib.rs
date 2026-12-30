//! C ABI wrappers for oxicrypt approved services.
//!
//! This crate provides `extern "C"` entry points that language
//! bindings (Python, Go, Node, etc.) can call via their FFI
//! mechanisms. The underlying Rust implementations remain pure-
//! Rust, `no_std`-friendly, and inside the FIPS 140-3 cryptographic
//! boundary; this crate is a thin translation layer that sits
//! outside that boundary.
//!
//! # Symbol prefix
//!
//! Every function exported by this crate uses the `oxi_` prefix
//! (e.g. `oxi_init`, `oxi_sha256`), with one deliberate exception:
//! [`lama_manifest`], whose name and signature are fixed by the LAMA
//! specification so a consuming agent can resolve it without guessing.
//! It performs no cryptographic work. The prefix is short, namespaced,
//! and consistent — see `docs/c-api-design.md` for the design
//! rationale.
//!
//! # Status codes
//!
//! Every function with an `int` status returns an [`OxiResult`]
//! discriminant; `oxi_abi_version`, `oxi_active_profile`,
//! `oxi_active_acceleration`, `oxi_implementation_count`,
//! `oxi_is_operational` and `oxi_integrity_status` return a value of their
//! own, `lama_manifest` a string, and the `_free` functions nothing.
//! `OxiResult::Ok = 0` is success; non-zero values are
//! distinct failure modes banded by source crate. See [`OxiResult`]
//! for the full mapping.
//!
//! # Output buffers
//!
//! Output buffers are caller-allocated. The caller must ensure
//! they are at least as large as the documented minimum size.
//!
//! # Safety
//!
//! All functions in this crate that take pointers are `unsafe`
//! because they accept raw pointers from C callers. A caller must
//! pass each pointer either null or valid for reads, or writes, of
//! the length it supplies beside it. A null pointer with a non-zero
//! length is refused with `NullPointer = 10`, except by the AES
//! functions, where the pointer may be null with length 0, by the DRBG
//! functions for an optional input, and by the digest, HMAC, SHAKE, ECDSA
//! verification and RSA verification functions for the message: these refuse
//! it with `InvalidInput = 5`; a null pointer with
//! length 0 is an empty input where the function's documentation says
//! so. A length outside the documented bounds is refused with the code
//! the function's own documentation names.
//!
//! # Initialisation
//!
//! The module must be initialised by calling [`oxi_init`] or
//! [`oxi_init_accel`] before
//! any cryptographic function. This runs all power-up KATs.
//! Calling a cryptographic function before init returns
//! [`OxiResult::NotOperational`].
//!
//! # Algorithm profiles
//!
//! [`oxi_init`] accepts a profile selector:
//!
//! | Value | Profile |
//! |-------|---------|
//! | `0`   | Unrestricted (all approved algorithms) |
//! | `1`   | CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87, LMS, XMSS) |
//! | `2`   | CNSA 1.0 (AES-256, SHA-384, P-384, RSA ≥ 3072, DH ≥ 3072) |
//! | `3`   | Migration — both suites at once; not a CNSA profile |
//!
//! Unknown profile codes return [`OxiResult::InvalidInput`].
//! Once a profile is active, calling a restricted algorithm returns
//! [`OxiResult::AlgorithmRestricted`].
//! [`oxi_active_profile`] queries the current profile;
//! [`oxi_is_operational`] queries the module state.
//!
//! # Acceleration setting
//!
//! [`oxi_init_accel`] takes the acceleration setting beside the profile:
//! 0 for off, which [`oxi_init`] selects, and 1 for on.
//! [`oxi_active_acceleration`] queries it, and [`oxi_implementation_count`]
//! and [`oxi_implementation_info`] list the implementations it governs.
//!
//! # Comparison of secret values
//!
//! [`oxi_secret_eq`] compares two secret byte strings of one length, such as
//! a received MAC and the expected one, without an exit at the first
//! difference. The lengths of the strings are not hidden. It is not an
//! approved security function, and every profile offers it. A received HMAC
//! of the full length is checked by the `_verify` function of its hash, such
//! as [`oxi_hmac_sha256_verify`], or by [`oxi_hmac_verify`] on a handle.

// This crate is the FFI boundary — unsafe is required by definition.
#![allow(unsafe_code, clippy::missing_safety_doc)]

#[cfg(test)]
mod abi_tests;
mod aes;
mod drbg;
mod ecc;
mod error;
mod handle;
mod hash;
mod kdf;
mod power_up;
mod pq;
#[cfg(test)]
mod pq_tests;
mod rbg;
mod rsa;
mod secret_eq;
#[cfg(test)]
mod settings_tests;
#[cfg(feature = "fault-injection")]
mod test_api;
#[cfg(test)]
mod test_process;
mod tls12;
mod tls13;

include!("abi_version.rs");
pub use aes::{
    OxiAesCbcKey, OxiAesCcmKey, OxiAesCmacKey, OxiAesCtrKey, OxiAesGcmKey, OxiAesKwKey,
    OxiAesTls12Key, OxiAesTls13Key, OxiAesXtsKey, oxi_aes_cbc_decrypt, oxi_aes_cbc_encrypt,
    oxi_aes_cbc_key_free, oxi_aes_cbc_key_new, oxi_aes_ccm_key_free, oxi_aes_ccm_key_invocations,
    oxi_aes_ccm_key_new, oxi_aes_ccm_key_new_with_count, oxi_aes_ccm_open, oxi_aes_ccm_seal,
    oxi_aes_cmac, oxi_aes_cmac_key_free, oxi_aes_cmac_key_new, oxi_aes_cmac_verify, oxi_aes_ctr,
    oxi_aes_ctr_key_free, oxi_aes_ctr_key_new, oxi_aes_gcm_key_free, oxi_aes_gcm_key_invocations,
    oxi_aes_gcm_key_new, oxi_aes_gcm_key_new_with_count, oxi_aes_gcm_key_new_with_limit,
    oxi_aes_gcm_open, oxi_aes_gcm_seal, oxi_aes_kw_key_free, oxi_aes_kw_key_new, oxi_aes_kw_unwrap,
    oxi_aes_kw_unwrap_inverse, oxi_aes_kw_wrap, oxi_aes_kw_wrap_inverse, oxi_aes_kwp_unwrap,
    oxi_aes_kwp_unwrap_inverse, oxi_aes_kwp_wrap, oxi_aes_kwp_wrap_inverse, oxi_aes_tls12_key_free,
    oxi_aes_tls12_key_records_left, oxi_aes_tls12_open, oxi_aes_tls12_open_key_new,
    oxi_aes_tls12_seal, oxi_aes_tls12_seal_key_new, oxi_aes_tls13_key_free,
    oxi_aes_tls13_key_records_left, oxi_aes_tls13_open, oxi_aes_tls13_open_key_new,
    oxi_aes_tls13_seal, oxi_aes_tls13_seal_key_new, oxi_aes_xts_decrypt, oxi_aes_xts_encrypt,
    oxi_aes_xts_key_free, oxi_aes_xts_key_new,
};
pub use drbg::{
    OxiCtrDrbgAes128, OxiCtrDrbgAes192, OxiCtrDrbgAes256, OxiHashDrbgSha256, OxiHashDrbgSha384,
    OxiHashDrbgSha512, OxiHmacDrbgSha256, OxiHmacDrbgSha384, OxiHmacDrbgSha512,
    oxi_ctr_drbg_aes128_free, oxi_ctr_drbg_aes128_generate_df,
    oxi_ctr_drbg_aes128_instantiate_from_module, oxi_ctr_drbg_aes128_new,
    oxi_ctr_drbg_aes128_reseed_from_module, oxi_ctr_drbg_aes192_free,
    oxi_ctr_drbg_aes192_generate_df, oxi_ctr_drbg_aes192_instantiate_from_module,
    oxi_ctr_drbg_aes192_new, oxi_ctr_drbg_aes192_reseed_from_module, oxi_ctr_drbg_aes256_free,
    oxi_ctr_drbg_aes256_generate_df, oxi_ctr_drbg_aes256_instantiate_from_module,
    oxi_ctr_drbg_aes256_new, oxi_ctr_drbg_aes256_reseed_from_module, oxi_hash_drbg_sha256_free,
    oxi_hash_drbg_sha256_generate, oxi_hash_drbg_sha256_instantiate_from_module,
    oxi_hash_drbg_sha256_new, oxi_hash_drbg_sha256_reseed_from_module, oxi_hash_drbg_sha384_free,
    oxi_hash_drbg_sha384_generate, oxi_hash_drbg_sha384_instantiate_from_module,
    oxi_hash_drbg_sha384_new, oxi_hash_drbg_sha384_reseed_from_module, oxi_hash_drbg_sha512_free,
    oxi_hash_drbg_sha512_generate, oxi_hash_drbg_sha512_instantiate_from_module,
    oxi_hash_drbg_sha512_new, oxi_hash_drbg_sha512_reseed_from_module, oxi_hmac_drbg_sha256_free,
    oxi_hmac_drbg_sha256_generate, oxi_hmac_drbg_sha256_instantiate_from_module,
    oxi_hmac_drbg_sha256_new, oxi_hmac_drbg_sha256_reseed_from_module, oxi_hmac_drbg_sha384_free,
    oxi_hmac_drbg_sha384_generate, oxi_hmac_drbg_sha384_instantiate_from_module,
    oxi_hmac_drbg_sha384_new, oxi_hmac_drbg_sha384_reseed_from_module, oxi_hmac_drbg_sha512_free,
    oxi_hmac_drbg_sha512_generate, oxi_hmac_drbg_sha512_instantiate_from_module,
    oxi_hmac_drbg_sha512_new, oxi_hmac_drbg_sha512_reseed_from_module,
};
pub use ecc::{
    OxiEcdhP256PrivateKey, OxiEcdhP384PrivateKey, oxi_ecdh_p256_private_key_free,
    oxi_ecdh_p256_private_key_new_generate_rbg, oxi_ecdh_p256_private_key_shared_secret,
    oxi_ecdh_p384_private_key_free, oxi_ecdh_p384_private_key_new_generate_rbg,
    oxi_ecdh_p384_private_key_shared_secret,
};
pub use error::OxiResult;
pub use hash::{
    OxiHash, OxiHmac, OxiShake, oxi_hash_finalize, oxi_hash_free, oxi_hash_update,
    oxi_hmac_finalize, oxi_hmac_free, oxi_hmac_sha3_224, oxi_hmac_sha3_224_new,
    oxi_hmac_sha3_224_verify, oxi_hmac_sha3_256, oxi_hmac_sha3_256_new, oxi_hmac_sha3_256_verify,
    oxi_hmac_sha3_384, oxi_hmac_sha3_384_new, oxi_hmac_sha3_384_verify, oxi_hmac_sha3_512,
    oxi_hmac_sha3_512_new, oxi_hmac_sha3_512_verify, oxi_hmac_sha256, oxi_hmac_sha256_new,
    oxi_hmac_sha256_verify, oxi_hmac_sha384, oxi_hmac_sha384_new, oxi_hmac_sha384_verify,
    oxi_hmac_sha512, oxi_hmac_sha512_new, oxi_hmac_sha512_verify, oxi_hmac_update, oxi_hmac_verify,
    oxi_sha3_224, oxi_sha3_224_new, oxi_sha3_256, oxi_sha3_256_new, oxi_sha3_384, oxi_sha3_384_new,
    oxi_sha3_512, oxi_sha3_512_new, oxi_sha224, oxi_sha224_new, oxi_sha256, oxi_sha256_new,
    oxi_sha384, oxi_sha384_new, oxi_sha512, oxi_sha512_224, oxi_sha512_224_new, oxi_sha512_256,
    oxi_sha512_256_new, oxi_sha512_new, oxi_shake_free, oxi_shake_squeeze, oxi_shake_update,
    oxi_shake128, oxi_shake128_new, oxi_shake256, oxi_shake256_new,
};
pub use rbg::{
    OxiDrbg, oxi_ctr_drbg_aes128_new_rbg, oxi_ctr_drbg_aes192_new_rbg, oxi_ctr_drbg_aes256_new_rbg,
    oxi_drbg_free, oxi_drbg_generate, oxi_drbg_instantiate, oxi_drbg_reseed,
    oxi_drbg_strength_bits, oxi_entropy_on_demand_test, oxi_hash_drbg_sha256_new_rbg,
    oxi_hash_drbg_sha384_new_rbg, oxi_hash_drbg_sha512_new_rbg, oxi_hmac_drbg_sha256_new_rbg,
    oxi_hmac_drbg_sha384_new_rbg, oxi_hmac_drbg_sha512_new_rbg,
};
pub use rsa::{
    oxi_rsa_pkcs1_v15_verify_2048_sha384, oxi_rsa_pkcs1_v15_verify_2048_sha512,
    oxi_rsa_pkcs1_v15_verify_3072_sha384, oxi_rsa_pkcs1_v15_verify_3072_sha512,
    oxi_rsa_pkcs1_v15_verify_4096_sha384, oxi_rsa_pkcs1_v15_verify_4096_sha512,
    oxi_rsa_pss_verify_2048_sha384, oxi_rsa_pss_verify_2048_sha512, oxi_rsa_pss_verify_3072_sha384,
    oxi_rsa_pss_verify_3072_sha512, oxi_rsa_pss_verify_4096_sha384, oxi_rsa_pss_verify_4096_sha512,
};
pub use secret_eq::oxi_secret_eq;
#[cfg(feature = "fault-injection")]
pub use test_api::{
    oxi_test_corrupt_next_dk_ml_kem, oxi_test_corrupt_next_key, oxi_test_corrupt_next_pk_ecdh,
    oxi_test_corrupt_next_pk_ecdsa, oxi_test_corrupt_next_pk_ml_dsa, oxi_test_corrupt_next_pk_rsa,
    oxi_test_corrupt_next_pk_slh_dsa, oxi_test_fail_before_final_check, oxi_test_fail_next_alloc,
    oxi_test_fail_next_draw_busy, oxi_test_fail_next_draw_entropy, oxi_test_fail_next_on_demand,
    oxi_test_hold_busy, oxi_test_hold_hash, oxi_test_hold_hmac, oxi_test_hold_shake,
    oxi_test_hold_tls12_key, oxi_test_hold_tls13_key, oxi_test_is_parked,
    oxi_test_last_freed_bytes_zero, oxi_test_park_before_output, oxi_test_poison_entropy,
    oxi_test_release_parked, oxi_test_set_seed_stream, oxi_test_set_tls12_sequence,
    oxi_test_set_tls13_sequence,
};

use crate::error::{OxiResult as R, status_kdf, status_module, status_signature};
use crate::handle::OxiHandle;
use crate::rbg::{DrbgKind, optional_input, optional_range, out_of_range, write_out};
use core::ffi::{c_char, c_int};
#[cfg(test)]
use kat_tests::initialize_with;
#[cfg(not(test))]
use oxicrypt_module::initialize_with;
use oxicrypt_rsa::RsaHash::Sha256;
use oxicrypt_rsa::{
    pkcs1_v15_verify_2048, pkcs1_v15_verify_3072, pkcs1_v15_verify_4096, pss_verify_2048,
    pss_verify_3072, pss_verify_4096,
};

// ── Helpers ──────────────────────────────────────────────────────

/// Build a `&[u8]` from a raw pointer and length, returning
/// [`OxiResult::NullPointer`] on null with non-zero length.
///
/// The returned slice is borrowed for the unbounded lifetime `'a`,
/// chosen by the caller. Sound usage requires the caller to confine
/// `'a` to the FFI call's stack frame so the slice can never escape
/// the underlying C-side buffer's lifetime.
///
/// # Safety
///
/// The caller must ensure the pointer is valid for `len` bytes.
unsafe fn slice_from_raw<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], c_int> {
    if ptr.is_null() && len > 0 {
        return Err(R::NullPointer as c_int);
    }
    // A slice cannot span more than `isize::MAX` bytes; refusing the length
    // here keeps `from_raw_parts` within its contract for every caller.
    if len > isize::MAX.unsigned_abs() {
        return Err(R::InvalidInput as c_int);
    }
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: `ptr` is non-NULL for a non-zero length after the first check,
    // valid for reads of `len` bytes by contract, and `len` is at most
    // `isize::MAX`.
    Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
}

/// One byte over the longest HKDF-Expand output with a 32-byte hash,
/// 255 blocks (RFC 5869 §2.3).
const STAGE_CAP_SHA256: usize = 255 * 32 + 1;
/// One byte over the longest HKDF-Expand output with a 48-byte hash.
const STAGE_CAP_SHA384: usize = 255 * 48 + 1;

/// Zeroizes the caller's `len` bytes at `out` through
/// [`oxicrypt_zeroize::zeroize`]. A function that fails calls it on a caller buffer, so no partial
/// or earlier result survives the failure. Zeroizing writes no output, so it
/// does not go through [`write_out`]'s re-check and runs in every module
/// state.
///
/// # Safety
///
/// `out` must be valid for writes of `len` bytes. It may be NULL only when
/// `len` is 0.
unsafe fn zero_out(out: *mut u8, len: usize) {
    if len > 0 && !out.is_null() {
        // SAFETY: `out` is non-NULL and valid for writes of `len` bytes by
        // contract, and the slice lives only for this call.
        let caller = unsafe { core::slice::from_raw_parts_mut(out, len) };
        oxicrypt_zeroize::zeroize(caller);
    }
}

/// Runs `fill` on a staging buffer of this crate, `len` bytes, outside the
/// module boundary, then writes the buffer to the caller's `out` through
/// [`write_out`] and zeroizes it (unproven: no test observes the staging
/// buffer).
///
/// `fill` returns a status code, and any code but `Ok` is returned
/// unchanged. `cap` is one byte over the longest output `fill` serves, so a
/// `len` of `cap` or more is a request refused for its length: it is staged
/// at `cap` bytes, `fill` refuses the staged request with the code it
/// returns for the full one without the full length being allocated, and
/// nothing is written to `out`. A shorter request that fails, in `fill` or
/// in the write, leaves `out` zeroized for `len` bytes.
///
/// # Safety
///
/// `out` must be valid for writes of `len` bytes. It may be NULL only when
/// `len` is 0.
unsafe fn staged_output(
    out: *mut u8,
    len: usize,
    cap: usize,
    fill: impl FnOnce(&mut [u8]) -> c_int,
) -> c_int {
    let mut buf = vec![0u8; len.min(cap)];
    let mut code = fill(&mut buf);
    if code == R::Ok as c_int {
        code = if buf.len() == len {
            // SAFETY: `out` is valid for writes of `len` bytes by contract,
            // `buf` holds `len` bytes, and `buf` is this function's own
            // allocation, so the two do not overlap.
            match unsafe { write_out(out, &buf) } {
                Ok(()) => R::Ok as c_int,
                Err(e) => e as c_int,
            }
        } else {
            R::Internal as c_int
        };
    }
    oxicrypt_zeroize::zeroize(&mut buf);
    if code != R::Ok as c_int && len < cap {
        // SAFETY: `out` is valid for writes of `len` bytes, or `len` is 0,
        // by contract.
        unsafe { zero_out(out, len) };
    }
    code
}

// ── Module lifecycle ─────────────────────────────────────────────

/// The integrity self-test and the algorithm self-tests [`oxi_init_accel`]
/// passes to `initialize_with`, in that order.
///
/// The algorithm self-tests are the `KATS` of every approved algorithm crate
/// this library links, listed in `power_up.rs`. `kat_tests` reads
/// the library's resolved dependency graph and fails if a linked algorithm
/// crate is missing, and checks that `oxi_init` passes exactly this pair.
///
/// The integrity self-test (`oxicrypt_integrity::KATS`) is the required
/// integrity argument to `initialize_with`. `oxicrypt_integrity`
/// verifies the artifact that contains it — it locates its slot by that
/// slot's own runtime address, so a cdylib verifies itself rather than
/// its host.
///
/// The integrity slot ships in the cdylib and staticlib (forced via
/// the `_SLOT_REF` static below) and the shared library is sign-able
/// with `oxicrypt-integrity-sign --cdylib-target …`.
fn power_up_set() -> (
    &'static [oxicrypt_module::KatEntry],
    Vec<oxicrypt_module::KatEntry>,
) {
    (oxicrypt_integrity::KATS, power_up::algorithm_self_tests())
}

/// Force the integrity slot into the cdylib/staticlib output.
///
/// `oxicrypt_integrity::FIPS_INTEGRITY_SLOT` is `#[used]` in its own
/// crate, but the rlib-to-cdylib linker may still drop unreferenced
/// symbols during dead-code elimination. The explicit `&'static`
/// reference here creates an actual code-level pointer to the slot, so
/// that the linker keeps it. The slot's presence in the artifact is
/// established by `oxicrypt-integrity-sign` finding it.
#[used]
static _SLOT_REF: &oxicrypt_integrity::IntegritySlot = &oxicrypt_integrity::FIPS_INTEGRITY_SLOT;

/// The LAMA manifest, embedded at compile time and NUL-terminated so it
/// can be handed to C without an allocation or a runtime file read.
static LAMA_MANIFEST: &str = concat!(include_str!("../llm-api.yaml"), "\0");

/// Return the LAMA API manifest as a NUL-terminated UTF-8 string with
/// static lifetime.
///
/// This is the shared-library half of LAMA discovery: an agent that has
/// loaded the `.so` / `.dylib` / `.dll` resolves this symbol and reads the
/// manifest describing every `oxi_*` entry point, rather than inferring
/// the API from the header. The specification fixes both the name and the
/// signature — `const char *lama_manifest(void)` — so this is the one
/// exported symbol in this crate that does **not** carry the `oxi_`
/// prefix: a name an agent has to guess would defeat the purpose.
///
/// See <https://github.com/lamaspec/lama/blob/main/SPEC.md> §"Discovery".
///
/// The returned pointer is valid for the lifetime of the loaded library
/// and must not be freed. The manifest is metadata about the binary, not
/// a service it provides, so this requires no initialisation and is
/// callable before [`oxi_init`] and regardless of module state.
///
/// # Safety
///
/// No pointers in; always safe to call. The caller must treat the result
/// as read-only and must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn lama_manifest() -> *const core::ffi::c_char {
    LAMA_MANIFEST.as_ptr().cast::<core::ffi::c_char>()
}

/// Return the ABI number of this C interface.
///
/// The number is independent of the release version. It changes only when
/// the interface breaks compatibility (a function removed, a parameter or
/// return type changed, or an output size changed) and never when functions
/// are added. Compatibility within a number runs one way: a library returning
/// N serves a caller built against an earlier release of ABI N, but a caller
/// that uses a function added later in ABI N cannot load an older library of
/// the same number, which lacks it. The library's `SONAME` on Linux
/// (`liboxicrypt_ffi.so.<N>`) and its macOS install name follow the number;
/// Android keeps the plain `liboxicrypt_ffi.so`.
///
/// A query about the interface, not a service: it requires no
/// initialisation and is callable before [`oxi_init`] and in any module
/// state. A library that predates this function does not export it.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_abi_version() -> c_int {
    OXI_ABI_VERSION
}

/// Initialise the FIPS module with the given algorithm profile,
/// running all power-up KATs.
///
/// `profile` selects the algorithm-restriction level:
///
/// - `0` — Unrestricted (all approved algorithms available)
/// - `1` — CNSA 2.0 (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87,
///   LMS, XMSS)
/// - `2` — CNSA 1.0 (AES-256, SHA-384, P-384, RSA ≥ 3072, DH ≥ 3072)
/// - `3` — Migration (both suites at once; not a CNSA profile)
///
/// Any other value returns [`OxiResult::InvalidInput`] without
/// performing initialisation, rather than silently defaulting an unknown
/// code to a profile.
///
/// Initialisation happens once per process, and **the first init's
/// outcome is authoritative**. A later call runs no self-test: it
/// returns [`OxiResult::Ok`] while the module is operational, and
/// [`OxiResult::NotOperational`] once it is in its error state, which is
/// terminal until the process restarts. A call made while another is
/// running the self-tests waits for them, then does the same. A call in a
/// child process forked while another thread ran the self-tests does not
/// wait: it returns [`OxiResult::NotOperational`] at once, and the module
/// in the child is in its error state. The child is recognised by its
/// process id: one that has the id of the process that began the self-tests,
/// as in another process-id namespace, is not recognised, and the call may
/// not return. The active profile is the one the first successful call
/// selected; a later call passing a *different* profile selector is
/// accepted and the *original* profile remains active. Callers that need to
/// verify which profile is in effect must call [`oxi_active_profile`] after
/// `oxi_init` returns.
///
/// This is [`oxi_init_accel`] with the acceleration setting 0, off. A
/// caller that needs to know the setting in force, because another
/// component of the process may have initialised the module first, calls
/// [`oxi_active_acceleration`].
///
/// One initialiser must be called before any cryptographic `oxi_*`
/// function. Returns `0` on success or a non-zero `OxiResult` discriminant:
/// - [`OxiResult::InvalidInput`] — `profile` is not 0 to 3. This is checked
///   first, whatever the module state.
/// - [`OxiResult::SelfTestFailed`] — a self-test this call ran failed, which
///   puts the module in its error state.
/// - [`OxiResult::NotOperational`] — the module is in its error state: an
///   earlier or concurrent initialisation failed, or a conditional
///   self-test or the entropy source has, whether before this call or
///   while it ran the self-tests, or this process was forked while another
///   thread ran them.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_init(profile: c_int) -> c_int {
    oxi_init_accel(profile, 0)
}

/// Initialise the FIPS module with the given algorithm profile and
/// acceleration setting, running all power-up KATs.
///
/// `profile` takes the values [`oxi_init`] lists. `acceleration` governs the
/// implementations [`oxi_implementation_info`] lists:
///
/// - `0` — off: every operation runs its portable implementation
/// - `1` — on: every operation runs the first of its accelerated
///   implementations, in list order, whose own self-test has passed in this
///   process, and its portable implementation when there is none
///
/// As with the profile, the first successful init fixes the setting for the
/// life of the process, and a later call that names another setting changes
/// nothing. [`oxi_active_acceleration`] reads the setting in force.
///
/// The two arguments are checked first, in this order, whatever the module
/// state:
/// - [`OxiResult::InvalidInput`] — `profile` is not 0 to 3.
/// - [`OxiResult::InvalidInput`] — `acceleration` is not 0 or 1.
///
/// The module state decides the rest. A call that finds the module
/// operational or in its error state runs no self-test, and one made while
/// another is running the self-tests waits for them and runs none. A call in
/// a child process forked while another thread ran the self-tests does not
/// wait and runs none:
/// - [`OxiResult::Ok`] — the module is operational, through this call or an
///   earlier or concurrent one.
/// - [`OxiResult::SelfTestFailed`] — a self-test this call ran failed, which
///   puts the module in its error state.
/// - [`OxiResult::NotOperational`] — the module is in its error state: an
///   earlier or concurrent initialisation failed, or a conditional
///   self-test or the entropy source has, whether before this call or
///   while it ran the self-tests, or this process was forked while another
///   thread ran them.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_init_accel(profile: c_int, acceleration: c_int) -> c_int {
    // A library built for fault-injection testing arms the seams named in
    // `OXI_FAULT`; a value it cannot arm is ignored.
    #[cfg(feature = "fault-injection")]
    let _ = oxicrypt_drbg::seam::arm_from_env(std::env::var("OXI_FAULT").ok().as_deref());
    let p = match profile {
        0 => oxicrypt_module::AlgorithmProfile::Unrestricted,
        1 => oxicrypt_module::AlgorithmProfile::Cnsa2,
        2 => oxicrypt_module::AlgorithmProfile::Cnsa1,
        3 => oxicrypt_module::AlgorithmProfile::Migration,
        _ => return R::InvalidInput as c_int,
    };
    let a = match acceleration {
        0 => oxicrypt_module::Acceleration::Off,
        1 => oxicrypt_module::Acceleration::On,
        _ => return R::InvalidInput as c_int,
    };
    // A second call on an operational module returns before
    // `power_up_set` allocates a list `initialize_with` would
    // discard.
    if oxicrypt_module::is_operational() {
        return R::Ok as c_int;
    }
    let (integrity, tests) = power_up_set();
    match initialize_with(integrity, &tests, p, a) {
        Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => R::Ok as c_int,
        Err(e) => status_module(Err(e)),
    }
}

/// Query the active algorithm profile.
///
/// Returns:
/// - `0` — Unrestricted, which is also the value before initialisation and
///   once a failed one has returned
/// - `1` — CNSA 2.0
/// - `2` — CNSA 1.0
/// - `3` — Migration (CNSA 1.0 + CNSA 2.0)
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_active_profile() -> c_int {
    match oxicrypt_module::active_profile() {
        oxicrypt_module::AlgorithmProfile::Unrestricted => 0,
        oxicrypt_module::AlgorithmProfile::Cnsa2 => 1,
        oxicrypt_module::AlgorithmProfile::Cnsa1 => 2,
        oxicrypt_module::AlgorithmProfile::Migration => 3,
    }
}

/// Query the acceleration setting in force.
///
/// Accepted in every module state. Returns:
/// - `0` — off, which is also the value before initialisation and once a
///   failed one has returned
/// - `1` — on
///
/// While an initialisation that selected on is failing, because the module
/// entered its error state during the self-tests, another thread can read
/// `1` until that call returns.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_active_acceleration() -> c_int {
    match oxicrypt_module::acceleration() {
        oxicrypt_module::Acceleration::Off => 0,
        oxicrypt_module::Acceleration::On => 1,
    }
}

/// The module's implementation lists.
fn implementation_lists() -> &'static [&'static [oxicrypt_module::Implementation]] {
    power_up::IMPLEMENTATIONS
}

/// The number of implementations [`oxi_implementation_info`] lists.
///
/// Accepted in every module state. It is fixed for a build of the library
/// and may differ between two, so a caller reads it rather than assuming a
/// value.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_implementation_count() -> usize {
    implementation_count_in(implementation_lists())
}

/// The body of [`oxi_implementation_count`], over the lists it is given.
fn implementation_count_in(lists: &[&[oxicrypt_module::Implementation]]) -> usize {
    lists.iter().map(|list| list.len()).sum()
}

/// Describe one implementation of an operation that has more than one.
///
/// `index` runs from 0 to [`oxi_implementation_count`] less one. The entries
/// of one operation are adjacent, in the order the module tries them, the
/// portable one last. On success this writes:
///
/// - `*algorithm` — the name of the operation
/// - `*name` — the name of the implementation, `portable` for the portable
///   one
/// - `*status` — `0`, not tested: the processor cannot run it, and it is not
///   used; `1`, its own self-test passed in this process and the operation
///   runs another implementation; `2`, its self-test passed and the
///   operation runs it under the setting in force
///
/// Both names are NUL-terminated strings that live as long as the loaded
/// library and must not be freed or written.
///
/// Returns, in the order checked, and on any code but `0` nothing is
/// written:
/// - [`OxiResult::NullPointer`] — `algorithm`, `name` or `status` is null.
/// - [`OxiResult::InvalidInput`] — `index` is not below the count.
/// - [`OxiResult::NotOperational`] — the module is not operational.
/// - [`OxiResult::Ok`] — the three values were written.
///
/// # Safety
///
/// `algorithm`, `name` and `status` must each be NULL or valid and aligned
/// for the write of one value of its type, and no two of them may overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_implementation_info(
    index: usize,
    algorithm: *mut *const c_char,
    name: *mut *const c_char,
    status: *mut c_int,
) -> c_int {
    // SAFETY: the three pointers are NULL or valid and aligned for one write
    // by this function's contract, which is the callee's.
    unsafe { implementation_info_in(implementation_lists(), index, algorithm, name, status) }
}

/// The body of [`oxi_implementation_info`], over the lists it is given.
///
/// # Safety
///
/// As [`oxi_implementation_info`].
unsafe fn implementation_info_in(
    lists: &[&[oxicrypt_module::Implementation]],
    index: usize,
    algorithm: *mut *const c_char,
    name: *mut *const c_char,
    status: *mut c_int,
) -> c_int {
    if algorithm.is_null() || name.is_null() || status.is_null() {
        return R::NullPointer as c_int;
    }
    // The implementations of one operation are all in one slice, so the
    // slice that holds the entry is the list its status is computed over.
    let entry = lists
        .iter()
        .flat_map(|list| list.iter().map(move |entry| (*list, entry)))
        .nth(index);
    let Some((list, entry)) = entry else {
        return R::InvalidInput as c_int;
    };
    let value = match oxicrypt_module::implementation_status(list, entry) {
        Ok(oxicrypt_module::ImplementationStatus::NotTested) => 0,
        Ok(oxicrypt_module::ImplementationStatus::Tested) => 1,
        Ok(oxicrypt_module::ImplementationStatus::Selected) => 2,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: each pointer is non-NULL after the first check, and so valid
    // and aligned for the write of one value by contract.
    unsafe {
        algorithm.write(entry.algorithm.as_ptr());
        name.write(entry.name.as_ptr());
        status.write(value);
    }
    R::Ok as c_int
}

/// Kani proofs of `oxi_implementation_info` and of the argument checks of the
/// ECDSA verifications, run by `cargo kani -p oxicrypt-ffi`. The proof for the
/// RSA verifications is in `rsa.rs` and uses this module's check.
#[cfg(kani)]
pub(crate) mod proofs {
    use super::{R, oxi_implementation_info, signed_message_ranges};
    use core::ffi::{CStr, c_char, c_int};
    use core::ptr::{null_mut, without_provenance};
    use oxicrypt_module::{Error, Implementation, State};

    fn any_answer() -> bool {
        kani::any()
    }

    const fn entry(name: &'static CStr, accelerated: bool) -> Implementation {
        Implementation {
            algorithm: c"op",
            name,
            accelerated,
            tested: any_answer,
            self_test: "a self-test",
        }
    }

    static LIST: [Implementation; 2] = [entry(c"a", true), entry(c"portable", false)];
    static LISTS: [&[Implementation]; 1] = [&LIST];

    /// Stands in for the module's list: two entries whose `tested` returns
    /// any value.
    fn two_entries() -> &'static [&'static [Implementation]] {
        &LISTS
    }

    /// Stands in for the state check: any module state.
    fn any_state() -> Result<(), Error> {
        let current = match kani::any::<u8>() {
            0 => return Ok(()),
            1 => State::PowerOff,
            2 => State::SelfTest,
            3 => State::IntegrityUnverified,
            _ => State::Error,
        };
        Err(Error::NotOperational { current })
    }

    /// For every index and every combination of NULL and non-NULL
    /// out-pointers, over any module state: a NULL returns `NullPointer`,
    /// before an index past the list returns `InvalidInput`; after a call
    /// that does not return 0 each target holds the value it held before;
    /// and after one that does they hold the entry's own strings and a
    /// status of 0, 1 or 2. Only the final values are compared, so a write
    /// that was undone before the call returned would not show.
    #[kani::proof]
    #[kani::stub(oxicrypt_module::require_operational, any_state)]
    #[kani::stub(super::implementation_lists, two_entries)]
    #[kani::unwind(12)]
    fn implementation_info_writes_only_on_success() {
        let index: usize = kani::any();
        let null: [bool; 3] = kani::any();
        let before: (*const c_char, *const c_char, c_int) = (
            without_provenance(kani::any()),
            without_provenance(kani::any()),
            kani::any(),
        );
        let (mut algorithm, mut name, mut status) = before;
        // SAFETY: each pointer is NULL or that of a live local of its type.
        let code = unsafe {
            oxi_implementation_info(
                index,
                if null[0] {
                    null_mut()
                } else {
                    &raw mut algorithm
                },
                if null[1] { null_mut() } else { &raw mut name },
                if null[2] { null_mut() } else { &raw mut status },
            )
        };
        if null[0] || null[1] || null[2] {
            assert!(code == R::NullPointer as c_int);
        } else if index >= LIST.len() {
            assert!(code == R::InvalidInput as c_int);
        } else {
            assert!(code == R::Ok as c_int || code == R::NotOperational as c_int);
        }
        if code == R::Ok as c_int {
            assert!(algorithm == LIST[index].algorithm.as_ptr());
            assert!(name == LIST[index].name.as_ptr());
            assert!((0..=2).contains(&status));
        } else {
            assert!((algorithm, name, status) == before);
        }
    }

    /// [`signed_message_ranges`] is `NullPointer` exactly for a NULL key or
    /// signature, and otherwise `Ok` exactly when no range is longer than
    /// `isize::MAX` or passes the top of the address space and the message
    /// is not NULL with a length. A message of `isize::MAX` bytes is
    /// accepted, and one a byte longer is not.
    pub(crate) fn signed_message_ranges_are_the_contract<const K: usize, const S: usize>() {
        let check = |key, msg, msg_len, sig| {
            signed_message_ranges::<K, S>(
                without_provenance(key),
                without_provenance(msg),
                msg_len,
                without_provenance(sig),
            )
        };
        let longest = isize::MAX.unsigned_abs();
        let fits = |addr: usize, len: usize| {
            len <= longest && addr as u128 + len as u128 <= usize::MAX as u128
        };
        let (key, msg, msg_len, sig): (usize, usize, usize, usize) = kani::any();
        let expected = if key == 0 || sig == 0 {
            Err(R::NullPointer)
        } else if fits(key, K) && fits(sig, S) && fits(msg, msg_len) && (msg != 0 || msg_len == 0) {
            Ok(())
        } else {
            Err(R::InvalidInput)
        };
        assert!(check(key, msg, msg_len, sig) == expected);
        assert!(check(1, 1, longest, 1) == Ok(()));
        assert!(check(1, 1, longest + 1, 1) == Err(R::InvalidInput));
    }

    /// The pointer and length checks of the two ECDSA verifications accept
    /// exactly the arguments the contract states.
    ///
    /// Bound: none. Every address and the length of the message are any
    /// `usize` of the 64-bit target the proof runs on.
    #[kani::proof]
    fn ecdsa_verify_arguments_are_checked() {
        signed_message_ranges_are_the_contract::<65, 64>();
        signed_message_ranges_are_the_contract::<97, 96>();
    }
}

/// Query whether the module is in the `Operational` state.
///
/// Returns `1` if the module has completed power-up self-tests
/// without failure and is currently servicing approved cryptographic
/// requests, `0` otherwise (any other state: `PowerOff`, `SelfTest`,
/// `Error`, `IntegrityUnverified`).
///
/// This is a query, not a gate: each service makes its own state check,
/// which returns `NotOperational = 1` outside the operational state,
/// in the order its contract states. The query exists so C callers can present a
/// clear "module ready" signal without needing to make a
/// cryptographic call to discover the state.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_is_operational() -> c_int {
    c_int::from(oxicrypt_module::is_operational())
}

/// Returns the pre-operational integrity test's status indicator.
///
/// | Value | Meaning |
/// |---|---|
/// | 0 | `NotRun` — the test has not run in this process |
/// | 1 | `Passed` — the signature over the image verified |
/// | 2 | `SignatureInvalid` — the image does not match its signature |
/// | 3 | `SlotInvalid` — the slot is the unsigned template, as in an unsigned build or a signed one whose slot was overwritten; not on its own a reason to sign (see the remedies below) |
/// | 4 | `Unreadable` — the test was **not performed**; do not sign, and obtain a fresh copy if it persists |
/// | 5 | `CastNotRun` — the test was reached before its CASTs passed |
/// | 6 | `Unknown` — the record held a value this module never writes |
/// | 7 | `Refused` — the module refused a primitive, so the test was **not performed** |
/// | 8 | `NoVerifyKey` — the library carries no verifying key, as in a key-less build or a signed one whose key was zeroed; as for 3 |
/// | 9 | `KeyMismatch` — the slot was signed for a different key than the library embeds |
/// | 10 | `SlotDamaged` — the slot, the key record or a bound import is damaged; do not re-sign |
///
/// Remedies: no value is on its own a reason to sign the library. If you
/// built it from source yourself and have not signed it yet, sign it with
/// your own key; if you received it from anyone else, do not sign it and
/// obtain a fresh copy from its publisher. For 2, 9 and 10, never sign it
/// again.
///
/// This exists because `oxi_init` cannot carry the distinction: a
/// failing self-test returns [`OxiResult::SelfTestFailed`] whatever the
/// cause, so `SignatureInvalid` and `Unreadable` are indistinguishable from
/// its return value alone. An operator and a test laboratory must be able
/// to tell those apart — a corrupt module from
/// one signed for another key, one built without a key, and an environment
/// that could not supply the module's own bytes — and this query is how
/// that is retrieved.
///
/// The value latches on the first run and nothing is re-run here, so a
/// later call cannot revise it and this is safe to call from the error
/// state.
///
/// # Safety
///
/// No pointers; always safe to call.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_integrity_status() -> c_int {
    oxicrypt_integrity::status() as c_int
}

/// Writes the fingerprint of the verifying key this library embeds: the
/// SHA-256 of the encoded ML-DSA-87 public key, 32 bytes, to `out`.
///
/// The fingerprint names the signer this build trusts: a project release
/// embeds the project key, a source build the builder's own. It is recorded
/// when the integrity test reads the key, so it is available after
/// [`oxi_init`] whether or not the test passed, and it equals the
/// fingerprint `oxicrypt-integrity-sign --show` prints for the file.
///
/// Returns:
/// - [`OxiResult::Ok`] — the fingerprint was written to `out[0..32]`.
/// - [`OxiResult::NullPointer`] — `out` is null.
/// - [`OxiResult::BufferTooSmall`] — `out_len` is less than 32. Nothing is
///   written.
/// - [`OxiResult::NotOperational`] — no fingerprint is known, and nothing
///   is written. The integrity test has not read a key. `oxi_integrity_status`
///   gives the reason: `NotRun` when no initialiser has reached the
///   integrity test, for example because none has been called or an earlier
///   self-test failed, `Unreadable` or `SlotDamaged` when the key record could not be
///   read or is malformed, `NoVerifyKey` when the library embeds no key, and
///   `Refused` when the module refused to hash the key.
///
/// # Safety
///
/// A non-NULL `out` must be valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_integrity_key_fingerprint(out: *mut u8, out_len: usize) -> c_int {
    if out.is_null() {
        return R::NullPointer as c_int;
    }
    if out_len < 32 {
        return R::BufferTooSmall as c_int;
    }
    match oxicrypt_integrity::verify_key_fingerprint() {
        Some(fp) => {
            // SAFETY: `out` is non-null and the caller guarantees it is valid
            // for `out_len` >= 32 bytes; `fp` is a local 32-byte array.
            unsafe { core::ptr::copy_nonoverlapping(fp.as_ptr(), out, fp.len()) };
            R::Ok as c_int
        }
        None => R::NotOperational as c_int,
    }
}

/// Writes the integrity test's failure in words, NUL-terminated UTF-8, to
/// `out`: the cause the status value cannot carry, such as which slot
/// defect, which memory route's error, or which lengths disagreed.
///
/// `*written` always receives the number of bytes the text needs including
/// its NUL, or 0 when there is none, so a caller can pass `out_len` 0 to
/// size the buffer first.
///
/// Returns:
/// - [`OxiResult::Ok`] — the text and its NUL were written.
/// - [`OxiResult::NullPointer`] — `written` is null, or `out` is null with a
///   non-zero `out_len`; in the second case `*written` still receives the
///   size.
/// - [`OxiResult::BufferTooSmall`] — `out_len` is less than `*written`.
///   Nothing is written to `out`.
/// - [`OxiResult::NotOperational`] — the boot sequence's integrity test has
///   not failed in this process, so there is no text; `*written` is 0.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `out` for writes of `out_len` bytes
/// and `written` for the write of one `usize`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_integrity_status_detail(
    out: *mut u8,
    out_len: usize,
    written: *mut usize,
) -> c_int {
    if written.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(detail) = oxicrypt_integrity::status_detail() else {
        // SAFETY: `written` is non-null and valid for one `usize`.
        unsafe { written.write(0) };
        return R::NotOperational as c_int;
    };
    let needed = detail.len().saturating_add(1);
    // SAFETY: as above. Written before any other refusal, so a caller
    // always learns the size it needs.
    unsafe { written.write(needed) };
    if out.is_null() && out_len != 0 {
        return R::NullPointer as c_int;
    }
    if out_len < needed {
        return R::BufferTooSmall as c_int;
    }
    // SAFETY: `out` is non-null (out_len >= needed > 0) and valid for
    // `out_len` >= `needed` bytes; the text and its NUL fit.
    unsafe {
        core::ptr::copy_nonoverlapping(detail.as_ptr(), out, detail.len());
        out.add(detail.len()).write(0);
    }
    R::Ok as c_int
}

// ── ECDSA (FIPS 186-5) ───────────────────────────────────────────

// ── ECDSA P-256 ──────────────────────────────────────────────────

/// Derive the uncompressed SEC1 public key for an ECDSA P-256 private
/// scalar (FIPS 186-5 §6.2.1).
///
/// `d_ptr` must point to exactly 32 bytes (the private scalar). On
/// success, writes 65 bytes (`0x04 || X(32) || Y(32)`) into
/// `public_key_out`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
/// `InvalidInput = 5` if the scalar is outside `[1, n-1]`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// service.
///
/// Deprecated, with no replacement in this release. The function takes the
/// private key as bytes and runs no pairwise consistency test on it. It is
/// removed at ABI 5, the next ABI number.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `d_ptr` for reads of 32 bytes and
/// `public_key_out` for writes of 65 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_derive_public_key(
    d_ptr: *const u8,
    public_key_out: *mut u8,
) -> c_int {
    // SAFETY: `d_ptr` is valid for reads of 32 bytes by contract, and the
    // slice is not used after this call.
    let d = match unsafe { slice_from_raw(d_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if public_key_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(d_arr) = <&[u8; 32]>::try_from(d) else {
        return R::Internal as c_int;
    };
    let pk = match oxicrypt_ecdsa::p256_ecdsa::derive_public_key(d_arr) {
        Ok(p) => p,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `public_key_out` is valid for writes of 65 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(public_key_out, &pk[..65]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// The answer of a retired function, which computes nothing and reads none
/// of its arguments' memory: `NullPointer` when a range is refused with it,
/// `InvalidInput` for any other refused range or an overlap, `NotOperational`
/// for a module that is not operational, and `AlgorithmRestricted` for every
/// other call, whatever the profile.
fn retired<const N: usize>(ranges: [Result<aes::Span, R>; N]) -> c_int {
    let checked = aes::accepted(Ok(()), ranges)
        .and_then(|()| oxicrypt_module::require_operational().map_err(R::from));
    match checked {
        Ok(()) => R::AlgorithmRestricted as c_int,
        Err(e) => e as c_int,
    }
}

/// [`retired`] for an ECDSA signature under a caller's `k`: `d`, `k` and half
/// the signature are `N` bytes each.
fn retired_sign_with_k<const N: usize>(
    d: *const u8,
    msg: *const u8,
    msg_len: usize,
    k: *const u8,
    sig_out: *mut u8,
) -> c_int {
    use aes::Null::RequiredWithLength;
    retired([
        aes::span(d, N, false, RequiredWithLength),
        aes::span(msg, msg_len, false, RequiredWithLength),
        aes::span(k, N, false, RequiredWithLength),
        aes::span(sig_out, N.saturating_mul(2), true, RequiredWithLength),
    ])
}

/// Retired: signs nothing. It takes the private key and the per-message
/// secret `k` of an ECDSA P-256 signature from the caller.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `d_ptr`, `k_ptr` or `sig_out` is NULL, or `msg_ptr`
///   is NULL with a non-zero `msg_len`.
/// - `InvalidInput = 5`: `msg_len` exceeds `SIZE_MAX / 2`, a range runs past
///   the end of the address space, or the 64 bytes at `sig_out` overlap the
///   message or the 32 bytes at `d_ptr` or `k_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile. From
///   this function the code means that the function is retired.
///
/// `sig_out` is never written.
///
/// Deprecated: use [`oxi_ecdsa_p256_private_key_sign_sha256`] on a key handle,
/// which draws `k` from a DRBG inside the module. FIPS 186-5 §A.3 derives
/// `k` from the output of an approved DRBG, and this function could not check
/// where a caller's `k` came from. It is removed at ABI 5, the next ABI
/// number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_sign_with_k(
    d_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    k_ptr: *const u8,
    sig_out: *mut u8,
) -> c_int {
    retired_sign_with_k::<32>(d_ptr, msg_ptr, msg_len, k_ptr, sig_out)
}

/// Verify an ECDSA P-256 signature over `msg` against the public key
/// at `public_key_ptr` (FIPS 186-5 §6.4.2).
///
/// `public_key_ptr` must point to exactly 65 bytes (uncompressed SEC1)
/// and `sig_ptr` to exactly 64 bytes (`r || s`).
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the public key fails validation, `r` or `s` is
///   outside `[1, n-1]`, or the message is longer than 2^61 − 1 bytes
///   (unproven: no test hashes one of 2^61 bytes here).
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `public_key_ptr` and `sig_ptr` must each be NULL or valid for reads of
/// the length above, and `msg_ptr` NULL or valid for reads of `msg_len`
/// bytes. No other thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_verify(
    public_key_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the pointers are the caller's, valid by contract for the
    // lengths this passes or infers.
    match unsafe { signed_message(public_key_ptr, msg_ptr, msg_len, sig_ptr) } {
        Ok((key, msg, sig)) => status_signature(oxicrypt_ecdsa::p256_ecdsa::verify(key, msg, sig)),
        Err(e) => e as c_int,
    }
}

/// The public key, message and signature of a verification: the ECDSA public
/// key or the RSA modulus.
type SignedMessage<'a, const K: usize, const S: usize> = (&'a [u8; K], &'a [u8], &'a [u8; S]);

/// Checks the pointers and lengths of an ECDSA or RSA verification: a NULL
/// key or signature, then the ranges, of which the message may be NULL with
/// length 0.
fn signed_message_ranges<const K: usize, const S: usize>(
    key: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> Result<(), R> {
    if key.is_null() || sig.is_null() {
        return Err(R::NullPointer);
    }
    if out_of_range(key, K) || out_of_range(sig, S) {
        return Err(R::InvalidInput);
    }
    optional_range(msg, msg_len)
}

/// The arguments of an ECDSA or RSA verification, borrowed from the caller
/// once [`signed_message_ranges`] accepts them.
///
/// # Safety
///
/// `key` must be NULL or valid for reads of `K` bytes, `sig` NULL or valid
/// for reads of `S`, and `msg` NULL or valid for reads of `msg_len`, all for
/// `'a`.
unsafe fn signed_message<'a, const K: usize, const S: usize>(
    key: *const u8,
    msg: *const u8,
    msg_len: usize,
    sig: *const u8,
) -> Result<SignedMessage<'a, K, S>, R> {
    signed_message_ranges::<K, S>(key, msg, msg_len, sig)?;
    // SAFETY: `msg` is NULL or valid for reads of `msg_len` bytes for `'a`
    // by contract.
    let msg = unsafe { optional_input(msg, msg_len) }?;
    // SAFETY: both are non-NULL after the first line, valid for reads of `K`
    // and `S` bytes for `'a` by contract, and a byte array has alignment 1.
    let (key, sig) = unsafe { (&*key.cast::<[u8; K]>(), &*sig.cast::<[u8; S]>()) };
    Ok((key, msg, sig))
}

// ── ECDSA P-384 ──────────────────────────────────────────────────

/// Derive the uncompressed SEC1 public key for an ECDSA P-384 private
/// scalar (FIPS 186-5 §6.2.1).
///
/// `d_ptr` must point to exactly 48 bytes. On success, writes 97
/// bytes (`0x04 || X(48) || Y(48)`) into `public_key_out`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
/// `InvalidInput = 5` if the scalar is outside `[1, n-1]`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// service.
///
/// Deprecated, with no replacement in this release. The function takes the
/// private key as bytes and runs no pairwise consistency test on it. It is
/// removed at ABI 5, the next ABI number.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `d_ptr` for reads of 48 bytes and
/// `public_key_out` for writes of 97 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_derive_public_key(
    d_ptr: *const u8,
    public_key_out: *mut u8,
) -> c_int {
    // SAFETY: `d_ptr` is valid for reads of 48 bytes by contract, and the
    // slice is not used after this call.
    let d = match unsafe { slice_from_raw(d_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if public_key_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(d_arr) = <&[u8; 48]>::try_from(d) else {
        return R::Internal as c_int;
    };
    let pk = match oxicrypt_ecdsa::p384_ecdsa::derive_public_key(d_arr) {
        Ok(p) => p,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `public_key_out` is valid for writes of 97 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(public_key_out, &pk[..97]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Retired: signs nothing. It takes the private key and the per-message
/// secret `k` of an ECDSA P-384 signature from the caller.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `d_ptr`, `k_ptr` or `sig_out` is NULL, or `msg_ptr`
///   is NULL with a non-zero `msg_len`.
/// - `InvalidInput = 5`: `msg_len` exceeds `SIZE_MAX / 2`, a range runs past
///   the end of the address space, or the 96 bytes at `sig_out` overlap the
///   message or the 48 bytes at `d_ptr` or `k_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile. From
///   this function the code means that the function is retired.
///
/// `sig_out` is never written.
///
/// Deprecated: use [`oxi_ecdsa_p384_private_key_sign_sha384`] on a key handle,
/// which draws `k` from a DRBG inside the module. FIPS 186-5 §A.3 derives
/// `k` from the output of an approved DRBG, and this function could not check
/// where a caller's `k` came from. It is removed at ABI 5, the next ABI
/// number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_sign_with_k(
    d_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    k_ptr: *const u8,
    sig_out: *mut u8,
) -> c_int {
    retired_sign_with_k::<48>(d_ptr, msg_ptr, msg_len, k_ptr, sig_out)
}

/// Verify an ECDSA P-384 signature over `msg` against the public key
/// at `public_key_ptr` (FIPS 186-5 §6.4.2).
///
/// `public_key_ptr` must point to exactly 97 bytes (uncompressed SEC1)
/// and `sig_ptr` to exactly 96 bytes (`r || s`).
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `public_key_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit the
///   service.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the public key fails validation, or `r` or `s` is
///   outside `[1, n-1]`.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `public_key_ptr` and `sig_ptr` must each be NULL or valid for reads of
/// the length above, and `msg_ptr` NULL or valid for reads of `msg_len`
/// bytes. No other thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_verify(
    public_key_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the pointers are the caller's, valid by contract for the
    // lengths this passes or infers.
    match unsafe { signed_message(public_key_ptr, msg_ptr, msg_len, sig_ptr) } {
        Ok((key, msg, sig)) => status_signature(oxicrypt_ecdsa::p384_ecdsa::verify(key, msg, sig)),
        Err(e) => e as c_int,
    }
}

// ── HKDF-Extract and HKDF-Expand (RFC 5869 §2.2, §2.3) ───────────
//
// The PRK is the whole HKDF state between extract and expand
// (RFC 5869 §2), so it crosses the interface as bytes, not a handle.

/// The checks of the SHA-256 and SHA-384 HKDF-Extract symbols before any work: the span
/// of `salt`, `ikm` and the `L` bytes of `prk_out`, in that order;
/// `prk_out` disjoint from both inputs; `admit`; then an `ikm_len` of 0,
/// refused here so that `prk_out` is left untouched.
fn hkdf_extract_checks<const L: usize>(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    prk_out: *mut u8,
    service: oxicrypt_module::Service,
) -> Result<(), R> {
    aes::disjoint(&[
        aes::span(salt, salt_len, false, aes::Null::RequiredWithLength)?,
        aes::span(ikm, ikm_len, false, aes::Null::RequiredWithLength)?,
        aes::span(prk_out, L, true, aes::Null::RequiredWithLength)?,
    ])?;
    pq::admit(service)?;
    if ikm_len == 0 {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// The checks of the SHA-256 and SHA-384 HKDF-Expand symbols before any work: the span
/// of the `L` bytes of `prk`, of `info` and of `okm_out`, in that order;
/// `okm_out` disjoint from both inputs; then `admit`.
fn hkdf_expand_checks<const L: usize>(
    prk: *const u8,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
    service: oxicrypt_module::Service,
) -> Result<(), R> {
    aes::disjoint(&[
        aes::span(prk, L, false, aes::Null::RequiredWithLength)?,
        aes::span(info, info_len, false, aes::Null::RequiredWithLength)?,
        aes::span(okm_out, okm_len, true, aes::Null::RequiredWithLength)?,
    ])?;
    pq::admit(service)
}

/// The body of the SHA-256 and SHA-384 HKDF-Extract symbols: `extract` computes the
/// `L`-byte PRK into a staging buffer of this crate, which is copied to `prk_out` through
/// [`write_out`]. A failed `extract` or a refused copy leaves `prk_out`
/// zeroized for its `L` bytes.
///
/// # Safety
///
/// `salt` and `ikm` must each be NULL or valid for reads of their length,
/// and `prk_out` NULL or valid for writes of `L` bytes.
unsafe fn hkdf_extract_symbol<const L: usize>(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    prk_out: *mut u8,
    service: oxicrypt_module::Service,
    extract: impl FnOnce(Option<&[u8]>, &[u8], &mut [u8; L]) -> Result<(), oxicrypt_kdf::KdfError>,
) -> c_int {
    if let Err(e) = hkdf_extract_checks::<L>(salt, salt_len, ikm, ikm_len, prk_out, service) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with `prk_out`;
    // each is valid for its length by contract.
    let (salt, ikm) = unsafe { (aes::input(salt, salt_len), aes::input(ikm, ikm_len)) };
    let salt = if salt.is_empty() { None } else { Some(salt) };
    let mut prk = oxicrypt_zeroize::Zeroizing::new([0u8; L]);
    let code = match extract(salt, ikm, &mut prk) {
        // SAFETY: `prk_out` is valid for writes of `L` bytes by contract,
        // and the local `prk` does not overlap it.
        Ok(()) => match unsafe { write_out(prk_out, &prk[..]) } {
            Ok(()) => return R::Ok as c_int,
            Err(e) => e,
        },
        Err(e) => R::from(e),
    };
    // SAFETY: `prk_out` is non-NULL and valid for writes of `L` bytes by
    // contract.
    unsafe { zero_out(prk_out, L) };
    code as c_int
}

/// The body of the SHA-256 and SHA-384 HKDF-Expand symbols: after the checks of
/// [`hkdf_expand_checks`], an `okm_len` of 0 is refused with
/// `InvalidInput`, then an `okm_len` of `cap` or more with `OutputTooLong`;
/// `expand` writes `okm_len` bytes into a staged buffer with a cap of
/// `cap`, one byte over the longest output, which [`staged_output`] copies
/// to `okm_out`. A failed `expand` or
/// a refused copy leaves `okm_out` zeroized for its `okm_len` bytes.
///
/// # Safety
///
/// `prk` must be NULL or valid for reads of `L` bytes, `info` NULL or valid
/// for reads of `info_len` bytes, and `okm_out` NULL or valid for writes of
/// `okm_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn hkdf_expand_symbol<const L: usize>(
    prk: *const u8,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
    service: oxicrypt_module::Service,
    cap: usize,
    expand: impl FnOnce(&[u8; L], &[u8], &mut [u8]) -> Result<(), oxicrypt_kdf::KdfError>,
) -> c_int {
    if let Err(e) = hkdf_expand_checks::<L>(prk, info, info_len, okm_out, okm_len, service) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with `okm_out`;
    // each is valid for its length by contract.
    let (prk, info) = unsafe { (aes::input(prk, L), aes::input(info, info_len)) };
    let Ok(prk) = <&[u8; L]>::try_from(prk) else {
        return R::Internal as c_int;
    };
    if okm_len == 0 {
        return R::InvalidInput as c_int;
    }
    // Refused here, not inside staging, so a module that leaves the
    // operational state after `admit` cannot turn it into `NotOperational`
    // with `okm_out` untouched.
    if okm_len >= cap {
        return R::OutputTooLong as c_int;
    }
    // SAFETY: `okm_out` passed `span` and `disjoint` above with an `okm_len`
    // that is not 0, so it is non-NULL and shares no byte with an input; it
    // is valid for writes of `okm_len` bytes by contract.
    unsafe {
        staged_output(okm_out, okm_len, cap, |okm| {
            status_kdf(expand(prk, info, okm))
        })
    }
}

// ── HKDF-SHA-256 ─────────────────────────────────────────────────

/// HKDF-Extract with HMAC-SHA-256 (RFC 5869 §2.2), for the TLS 1.3 key
/// schedule only (RFC 8446 §7.1): `PRK = HMAC-SHA-256(salt, ikm)`, written to
/// `prk_out`.
///
/// Buffers: `salt_ptr`, `salt_len` readable bytes, any length, with length 0
/// the default salt of 32 zero bytes; `ikm_ptr`, `ikm_len` readable bytes;
/// `prk_out`, 32 writable bytes.
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
/// profile refuses, and `Migration` with them: HKDF over SHA-256 is refused
/// under `Cnsa1`, `Cnsa2` and `Migration` in every form. All three admit the
/// one-call [`oxi_hkdf_sha384`]; `Cnsa2` and `Migration` also admit
/// [`oxi_hkdf_sha512`].
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
///   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `ikm_len` is 0.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `prk_out` then holds zeros for its 32 bytes.
///
/// Every refusal before the last leaves `prk_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
/// length, and `prk_out` NULL or valid for writes of 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha256_extract(
    salt_ptr: *const u8,
    salt_len: usize,
    ikm_ptr: *const u8,
    ikm_len: usize,
    prk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `hkdf_extract_symbol`'s contract, which is this function's.
    unsafe {
        hkdf_extract_symbol::<32>(
            salt_ptr,
            salt_len,
            ikm_ptr,
            ikm_len,
            prk_out,
            oxicrypt_module::Service::Tls13KdfSha256,
            oxicrypt_kdf::HkdfSha256::extract,
        )
    }
}

/// HKDF-Expand with HMAC-SHA-256 (RFC 5869 §2.3), for the TLS 1.3 key
/// schedule only (RFC 8446 §7.1): `okm_len` bytes expanded from the PRK at
/// `prk_ptr` with the `info_ptr` bytes, written to `okm_out`.
///
/// Buffers: `prk_ptr`, 32 readable bytes; `info_ptr`, `info_len` readable
/// bytes; `okm_out`, `okm_len` writable bytes, 1 to 8,160 (255 × 32).
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`, which every CNSA
/// profile refuses, and `Migration` with them: HKDF over SHA-256 is refused
/// under `Cnsa1`, `Cnsa2` and `Migration` in every form. All three admit the
/// one-call [`oxi_hkdf_sha384`]; `Cnsa2` and `Migration` also admit
/// [`oxi_hkdf_sha512`].
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
///   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `okm_len` is 0.
/// - `OutputTooLong = 12`: `okm_len` exceeds 8,160.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `okm_out` then holds zeros for its `okm_len` bytes.
///
/// Every refusal before the last leaves `okm_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// `prk_ptr` must be NULL or valid for reads of 32 bytes, `info_ptr` NULL or
/// valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
/// writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha256_expand(
    prk_ptr: *const u8,
    info_ptr: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `hkdf_expand_symbol`'s contract, which is this function's.
    unsafe {
        hkdf_expand_symbol::<32>(
            prk_ptr,
            info_ptr,
            info_len,
            okm_out,
            okm_len,
            oxicrypt_module::Service::Tls13KdfSha256,
            STAGE_CAP_SHA256,
            oxicrypt_kdf::HkdfSha256::expand,
        )
    }
}

// ── HKDF-SHA-384 ─────────────────────────────────────────────────

/// HKDF-Extract with HMAC-SHA-384 (RFC 5869 §2.2), for the TLS 1.3 key
/// schedule only (RFC 8446 §7.1): `PRK = HMAC-SHA-384(salt, ikm)`, written to
/// `prk_out`.
///
/// Buffers: `salt_ptr`, `salt_len` readable bytes, any length, with length 0
/// the default salt of 48 zero bytes; `ikm_ptr`, `ikm_len` readable bytes;
/// `prk_out`, 48 writable bytes.
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
/// profile refuses, and `Migration` with them. Under `Cnsa1`, `Cnsa2` and
/// `Migration` call [`oxi_hkdf_sha384`], the one-call HKDF.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
///   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `ikm_len` is 0.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `prk_out` then holds zeros for its 48 bytes.
///
/// Every refusal before the last leaves `prk_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
/// length, and `prk_out` NULL or valid for writes of 48 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha384_extract(
    salt_ptr: *const u8,
    salt_len: usize,
    ikm_ptr: *const u8,
    ikm_len: usize,
    prk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `hkdf_extract_symbol`'s contract, which is this function's.
    unsafe {
        hkdf_extract_symbol::<48>(
            salt_ptr,
            salt_len,
            ikm_ptr,
            ikm_len,
            prk_out,
            oxicrypt_module::Service::Tls13KdfSha384,
            oxicrypt_kdf::HkdfSha384::extract,
        )
    }
}

/// HKDF-Expand with HMAC-SHA-384 (RFC 5869 §2.3), for the TLS 1.3 key
/// schedule only (RFC 8446 §7.1): `okm_len` bytes expanded from the PRK at
/// `prk_ptr` with the `info_ptr` bytes, written to `okm_out`.
///
/// Buffers: `prk_ptr`, 48 readable bytes; `info_ptr`, `info_len` readable
/// bytes; `okm_out`, `okm_len` writable bytes, 1 to 12,240 (255 × 48).
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`, which every CNSA
/// profile refuses, and `Migration` with them. Under `Cnsa1`, `Cnsa2` and
/// `Migration` call [`oxi_hkdf_sha384`], the one-call HKDF.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
///   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `okm_len` is 0.
/// - `OutputTooLong = 12`: `okm_len` exceeds 12,240.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `okm_out` then holds zeros for its `okm_len` bytes.
///
/// Every refusal before the last leaves `okm_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// `prk_ptr` must be NULL or valid for reads of 48 bytes, `info_ptr` NULL or
/// valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
/// writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha384_expand(
    prk_ptr: *const u8,
    info_ptr: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `hkdf_expand_symbol`'s contract, which is this function's.
    unsafe {
        hkdf_expand_symbol::<48>(
            prk_ptr,
            info_ptr,
            info_len,
            okm_out,
            okm_len,
            oxicrypt_module::Service::Tls13KdfSha384,
            STAGE_CAP_SHA384,
            oxicrypt_kdf::HkdfSha384::expand,
        )
    }
}

// ── HKDF-SHA-512 ─────────────────────────────────────────────────

/// Deprecated HKDF-Extract with HMAC-SHA-512, which derives nothing and
/// returns `AlgorithmRestricted = 6` under every profile, `Unrestricted`
/// included.
///
/// Deprecated: use [`oxi_hkdf_sha512`], which runs HKDF-Extract and
/// HKDF-Expand in one call and never releases the PRK. SP 800-56C Rev. 2
/// §5.3 says of the key-derivation key that "Its value shall not be an
/// output of the key-derivation procedure", and the TLS 1.3 KDF component
/// (FIPS 140-3 IG 2.4.B) runs only over SHA-256 and SHA-384, the hashes of
/// the RFC 8446 §B.4 cipher suites, so this function is not an approved
/// service, and the module has no non-approved mode to run it in. It is
/// removed at ABI 5, the next ABI number.
///
/// Buffers: `salt_ptr`, `salt_len` readable bytes; `ikm_ptr`, `ikm_len`
/// readable bytes; `prk_out`, 64 writable bytes. None is read or written.
///
/// Returns the first of, in this order, and never `Ok = 0`:
/// - Each pointer, in parameter order: `NullPointer = 10` when `salt_ptr` or
///   `ikm_ptr` is NULL with a non-zero length or `prk_out` is NULL;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `salt_len` or `ikm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `prk_out` shares a byte with `salt_ptr` or `ikm_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`, under every profile.
///
/// Every result leaves `prk_out` untouched and allocates nothing.
/// That nothing is allocated is unproven: no test counts allocations in
/// this function.
///
/// # Safety
///
/// Each of `salt_ptr` and `ikm_ptr` must be NULL or valid for reads of its
/// length, and `prk_out` NULL or valid for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha512_extract(
    salt_ptr: *const u8,
    salt_len: usize,
    ikm_ptr: *const u8,
    ikm_len: usize,
    prk_out: *mut u8,
) -> c_int {
    if let Err(e) =
        aes::span(salt_ptr, salt_len, false, aes::Null::RequiredWithLength).and_then(|salt| {
            aes::disjoint(&[
                salt,
                aes::span(ikm_ptr, ikm_len, false, aes::Null::RequiredWithLength)?,
                aes::span(prk_out, 64, true, aes::Null::RequiredWithLength)?,
            ])
        })
    {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with `prk_out`;
    // each is valid for its length by contract.
    let (salt, ikm) = unsafe { (aes::input(salt_ptr, salt_len), aes::input(ikm_ptr, ikm_len)) };
    let salt = if salt.is_empty() { None } else { Some(salt) };
    #[allow(deprecated)]
    let result = oxicrypt_kdf::hkdf_sha512_extract_deprecated(salt, ikm, &mut [0; 64]);
    deprecated_refusal(result)
}

/// The code of a deprecated SHA-512 function from the result of the Rust
/// function behind it, which refuses every call; `Internal` if it ever
/// returned `Ok`, so no call of the C function returns `Ok = 0`.
fn deprecated_refusal(result: Result<(), oxicrypt_kdf::KdfError>) -> c_int {
    match result {
        Err(e) => R::from(e) as c_int,
        Ok(()) => R::Internal as c_int,
    }
}

/// Deprecated HKDF-Expand with HMAC-SHA-512, which derives nothing and
/// returns `AlgorithmRestricted = 6` under every profile, `Unrestricted`
/// included.
///
/// Deprecated: use [`oxi_hkdf_sha512`], which runs HKDF-Extract and
/// HKDF-Expand in one call and never takes the PRK from the caller. Its PRK
/// is the output of [`oxi_hkdf_sha512_extract`], which SP 800-56C Rev. 2
/// §5.3 forbids ("Its value shall not be an output of the key-derivation
/// procedure"), and the TLS 1.3 KDF component (FIPS 140-3 IG 2.4.B) runs
/// only over SHA-256 and SHA-384, the hashes of the RFC 8446 §B.4 cipher
/// suites, so this function is not an approved service, and the module has
/// no non-approved mode to run it in. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `prk_ptr`, 64 readable bytes; `info_ptr`, `info_len` readable
/// bytes; `okm_out`, `okm_len` writable bytes. None is read or written.
///
/// Returns the first of, in this order, and never `Ok = 0`:
/// - Each pointer, in parameter order: `NullPointer = 10` when `prk_ptr` is
///   NULL, or `info_ptr` or `okm_out` is NULL with a non-zero length;
///   `InvalidInput = 5` when its range runs past the top of the address
///   space or `info_len` or `okm_len` exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `prk_ptr` or `info_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`, under every profile, for every other
///   `okm_len`.
///
/// Every result leaves `okm_out` untouched and allocates nothing.
/// That nothing is allocated is unproven: no test counts allocations in
/// this function.
///
/// # Safety
///
/// `prk_ptr` must be NULL or valid for reads of 64 bytes, `info_ptr` NULL or
/// valid for reads of `info_len` bytes, and `okm_out` NULL or valid for
/// writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha512_expand(
    prk_ptr: *const u8,
    info_ptr: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    if let Err(e) = aes::span(prk_ptr, 64, false, aes::Null::RequiredWithLength).and_then(|prk| {
        aes::disjoint(&[
            prk,
            aes::span(info_ptr, info_len, false, aes::Null::RequiredWithLength)?,
            aes::span(okm_out, okm_len, true, aes::Null::RequiredWithLength)?,
        ])
    }) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with `okm_out`;
    // each is valid for its length by contract.
    let (prk, info) = unsafe { (aes::input(prk_ptr, 64), aes::input(info_ptr, info_len)) };
    let Ok(prk) = <&[u8; 64]>::try_from(prk) else {
        return R::Internal as c_int;
    };
    #[allow(deprecated)]
    let result = oxicrypt_kdf::hkdf_sha512_expand_deprecated(prk, info, &mut []);
    deprecated_refusal(result)
}

// ── HKDF, PBKDF2 and SP 800-108 (SP 800-56C Rev. 2 §5, SP 800-132, ──
// ── SP 800-108 Rev. 1) ───────────────────────────────────────────
//
// HMAC-SHA-256, HMAC-SHA-384 and HMAC-SHA-512 only. The bodies are in
// `kdf.rs`.

/// HKDF with HMAC-SHA-256 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
/// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
/// `info` to `okm_len` bytes. The intermediate key is never written to
/// caller memory. It is zeroized before the function returns (unproven: no
/// test observes the cleared memory).
///
/// Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
/// default salt of 32 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
/// bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
/// writable bytes, 1 to 8,160 (255 × 32).
///
/// Gated on the service `HKDF-SHA-256`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `HKDF-SHA-256`.
/// - `InvalidInput = 5`: `ikm_len` is 0.
/// - `InvalidInput = 5`: `okm_len` is 0.
/// - `OutputTooLong = 12`: `okm_len` exceeds 8,160.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `okm_out` then holds zeros for its `okm_len` bytes.
///
/// Every refusal before the last leaves `okm_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
/// length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha256(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `hkdf`'s contract, which is this
    // function's.
    unsafe {
        kdf::hkdf::<oxicrypt_hmac::HmacSha256, 32>(
            salt, salt_len, ikm, ikm_len, info, info_len, okm_out, okm_len,
        )
    }
}

/// HKDF with HMAC-SHA-384 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
/// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
/// `info` to `okm_len` bytes. The intermediate key is never written to
/// caller memory. It is zeroized before the function returns (unproven: no
/// test observes the cleared memory).
///
/// Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
/// default salt of 48 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
/// bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
/// writable bytes, 1 to 12,240 (255 × 48).
///
/// Gated on the service `HKDF-SHA-384`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `HKDF-SHA-384`.
/// - `InvalidInput = 5`: `ikm_len` is 0.
/// - `InvalidInput = 5`: `okm_len` is 0.
/// - `OutputTooLong = 12`: `okm_len` exceeds 12,240.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `okm_out` then holds zeros for its `okm_len` bytes.
///
/// Every refusal before the last leaves `okm_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
/// length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha384(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `hkdf`'s contract, which is this
    // function's.
    unsafe {
        kdf::hkdf::<oxicrypt_hmac::HmacSha384, 48>(
            salt, salt_len, ikm, ikm_len, info, info_len, okm_out, okm_len,
        )
    }
}

/// HKDF with HMAC-SHA-512 in one call (SP 800-56C Rev. 2 §5, RFC 5869):
/// HKDF-Extract of `ikm` under `salt`, then HKDF-Expand of the result with
/// `info` to `okm_len` bytes. The intermediate key is never written to
/// caller memory. It is zeroized before the function returns (unproven: no
/// test observes the cleared memory).
///
/// Buffers: `salt`, `salt_len` readable bytes, any length, with length 0 the
/// default salt of 64 zero bytes (RFC 5869 §2.2); `ikm`, `ikm_len` readable
/// bytes, at least 1; `info`, `info_len` readable bytes; `okm_out`, `okm_len`
/// writable bytes, 1 to 16,320 (255 × 64).
///
/// Gated on the service `HKDF-SHA-512`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `okm_out` shares a byte with `salt`, `ikm` or `info`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `HKDF-SHA-512`.
/// - `InvalidInput = 5`: `ikm_len` is 0.
/// - `InvalidInput = 5`: `okm_len` is 0.
/// - `OutputTooLong = 12`: `okm_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `okm_out` then holds zeros for its `okm_len` bytes.
///
/// Every refusal before the last leaves `okm_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `salt`, `ikm` and `info` must be NULL or valid for reads of its
/// length, and `okm_out` NULL or valid for writes of `okm_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_hkdf_sha512(
    salt: *const u8,
    salt_len: usize,
    ikm: *const u8,
    ikm_len: usize,
    info: *const u8,
    info_len: usize,
    okm_out: *mut u8,
    okm_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `hkdf`'s contract, which is this
    // function's.
    unsafe {
        kdf::hkdf::<oxicrypt_hmac::HmacSha512, 64>(
            salt, salt_len, ikm, ikm_len, info, info_len, okm_out, okm_len,
        )
    }
}

/// PBKDF2 with HMAC-SHA-256 (SP 800-132 §5.3): the master key of `key_len`
/// bytes from `password` and `salt` over `iterations` iterations. Keys derived
/// from passwords are for storage applications only.
///
/// Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
/// `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
/// 14 to 16,320. `iterations` is at least 1,000.
///
/// Gated on the service `PBKDF2-HMAC-SHA-256`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `PBKDF2-HMAC-SHA-256`.
/// - `InvalidInput = 5`: `password_len` is below 10.
/// - `InvalidInput = 5`: `salt_len` is below 16.
/// - `InvalidInput = 5`: `iterations` is below 1,000.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `OutputTooLong = 12`: `key_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `key_out` then holds zeros for its `key_len` bytes.
///
/// Every refusal before the last leaves `key_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `password` and `salt` must be NULL or valid for reads of its length,
/// and `key_out` NULL or valid for writes of `key_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_pbkdf2_hmac_sha256(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    key_out: *mut u8,
    key_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `pbkdf2`'s contract, which is this
    // function's.
    unsafe {
        kdf::pbkdf2::<oxicrypt_hmac::HmacSha256, 32>(
            password,
            password_len,
            salt,
            salt_len,
            iterations,
            key_out,
            key_len,
        )
    }
}

/// PBKDF2 with HMAC-SHA-384 (SP 800-132 §5.3): the master key of `key_len`
/// bytes from `password` and `salt` over `iterations` iterations. Keys derived
/// from passwords are for storage applications only.
///
/// Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
/// `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
/// 14 to 16,320. `iterations` is at least 1,000.
///
/// Gated on the service `PBKDF2-HMAC-SHA-384`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `PBKDF2-HMAC-SHA-384`.
/// - `InvalidInput = 5`: `password_len` is below 10.
/// - `InvalidInput = 5`: `salt_len` is below 16.
/// - `InvalidInput = 5`: `iterations` is below 1,000.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `OutputTooLong = 12`: `key_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `key_out` then holds zeros for its `key_len` bytes.
///
/// Every refusal before the last leaves `key_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `password` and `salt` must be NULL or valid for reads of its length,
/// and `key_out` NULL or valid for writes of `key_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_pbkdf2_hmac_sha384(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    key_out: *mut u8,
    key_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `pbkdf2`'s contract, which is this
    // function's.
    unsafe {
        kdf::pbkdf2::<oxicrypt_hmac::HmacSha384, 48>(
            password,
            password_len,
            salt,
            salt_len,
            iterations,
            key_out,
            key_len,
        )
    }
}

/// PBKDF2 with HMAC-SHA-512 (SP 800-132 §5.3): the master key of `key_len`
/// bytes from `password` and `salt` over `iterations` iterations. Keys derived
/// from passwords are for storage applications only.
///
/// Buffers: `password`, `password_len` readable bytes, at least 10; `salt`,
/// `salt_len` readable bytes, at least 16; `key_out`, `key_len` writable bytes,
/// 14 to 16,320. `iterations` is at least 1,000.
///
/// Gated on the service `PBKDF2-HMAC-SHA-512`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_out` shares a byte with `password` or `salt`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `PBKDF2-HMAC-SHA-512`.
/// - `InvalidInput = 5`: `password_len` is below 10.
/// - `InvalidInput = 5`: `salt_len` is below 16.
/// - `InvalidInput = 5`: `iterations` is below 1,000.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `OutputTooLong = 12`: `key_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `key_out` then holds zeros for its `key_len` bytes.
///
/// Every refusal before the last leaves `key_out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `password` and `salt` must be NULL or valid for reads of its length,
/// and `key_out` NULL or valid for writes of `key_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_pbkdf2_hmac_sha512(
    password: *const u8,
    password_len: usize,
    salt: *const u8,
    salt_len: usize,
    iterations: u32,
    key_out: *mut u8,
    key_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `pbkdf2`'s contract, which is this
    // function's.
    unsafe {
        kdf::pbkdf2::<oxicrypt_hmac::HmacSha512, 64>(
            password,
            password_len,
            salt,
            salt_len,
            iterations,
            key_out,
            key_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-256, in counter mode, with a
/// 32-bit counter before the fixed data: `out_len` bytes derived from `key`
/// with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
/// output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-256`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-256`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_counter_hmac_sha256(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_counter`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_counter::<oxicrypt_hmac::HmacSha256, 32>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-384, in counter mode, with a
/// 32-bit counter before the fixed data: `out_len` bytes derived from `key`
/// with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
/// output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-384`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-384`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_counter_hmac_sha384(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_counter`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_counter::<oxicrypt_hmac::HmacSha384, 48>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.1 KDF with HMAC-SHA-512, in counter mode, with a
/// 32-bit counter before the fixed data: `out_len` bytes derived from `key`
/// with the fixed data `label || 0x00 || context || [L]_32`, `[L]_32` the
/// output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-512`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-512`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_counter_hmac_sha512(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_counter`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_counter::<oxicrypt_hmac::HmacSha512, 64>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-256, in feedback mode, with no
/// counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
/// data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
/// bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
/// readable bytes, exactly 32; `label`, `label_len` readable bytes, with no
/// 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
/// writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-256`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
///   `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-256`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `iv_len` is not 32.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
/// of its length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_feedback_hmac_sha256(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_feedback`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_feedback::<oxicrypt_hmac::HmacSha256, 32>(
            key,
            key_len,
            iv,
            iv_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-384, in feedback mode, with no
/// counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
/// data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
/// bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
/// readable bytes, exactly 48; `label`, `label_len` readable bytes, with no
/// 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
/// writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-384`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
///   `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-384`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `iv_len` is not 48.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
/// of its length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_feedback_hmac_sha384(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_feedback`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_feedback::<oxicrypt_hmac::HmacSha384, 48>(
            key,
            key_len,
            iv,
            iv_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.2 KDF with HMAC-SHA-512, in feedback mode, with no
/// counter and the IV `K(0)`: `out_len` bytes derived from `key` with the fixed
/// data `label || 0x00 || context || [L]_32`, `[L]_32` the output length in
/// bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `iv`, `iv_len`
/// readable bytes, exactly 64; `label`, `label_len` readable bytes, with no
/// 0x00 byte; `context`, `context_len` readable bytes; `out`, `out_len`
/// writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-512`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `iv`, `label` or
///   `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-512`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `iv_len` is not 64.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `iv`, `label` and `context` must be NULL or valid for reads
/// of its length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_feedback_hmac_sha512(
    key: *const u8,
    key_len: usize,
    iv: *const u8,
    iv_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_feedback`'s contract, which is this
    // function's.
    unsafe {
        kdf::kbkdf_feedback::<oxicrypt_hmac::HmacSha512, 64>(
            key,
            key_len,
            iv,
            iv_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-256, in double-pipeline mode,
/// with no counter: `out_len` bytes derived from `key` with the fixed data
/// `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-256`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-256`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_double_pipeline_hmac_sha256(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_double_pipeline`'s contract, which
    // is this function's.
    unsafe {
        kdf::kbkdf_double_pipeline::<oxicrypt_hmac::HmacSha256, 32>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-384, in double-pipeline mode,
/// with no counter: `out_len` bytes derived from `key` with the fixed data
/// `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-384`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-384`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_double_pipeline_hmac_sha384(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_double_pipeline`'s contract, which
    // is this function's.
    unsafe {
        kdf::kbkdf_double_pipeline::<oxicrypt_hmac::HmacSha384, 48>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

/// The SP 800-108 Rev. 1 §4.3 KDF with HMAC-SHA-512, in double-pipeline mode,
/// with no counter: `out_len` bytes derived from `key` with the fixed data
/// `label || 0x00 || context || [L]_32`, `[L]_32` the output length in bits.
///
/// Buffers: `key`, `key_len` readable bytes, at least 14; `label`, `label_len`
/// readable bytes, with no 0x00 byte; `context`, `context_len` readable bytes;
/// `out`, `out_len` writable bytes, 1 to 16,320.
///
/// Gated on the service `KBKDF-HMAC-SHA-512`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL with
///   a non-zero length; `InvalidInput = 5` when its range runs past the top of
///   the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with `key`, `label` or `context`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `KBKDF-HMAC-SHA-512`.
/// - `InvalidInput = 5`: `key_len` is below 14.
/// - `InvalidInput = 5`: `label` contains a 0x00 byte.
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 16,320.
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is written
/// only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each of `key`, `label` and `context` must be NULL or valid for reads of its
/// length, and `out` NULL or valid for writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_kbkdf_double_pipeline_hmac_sha512(
    key: *const u8,
    key_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `kbkdf_double_pipeline`'s contract, which
    // is this function's.
    unsafe {
        kdf::kbkdf_double_pipeline::<oxicrypt_hmac::HmacSha512, 64>(
            key,
            key_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    }
}

// ── TLS 1.2 KDF (RFC 7627 §4, RFC 5246 §6.3) ─────────────────────
//
// SHA-256, SHA-384 and SHA-512 only: SP 800-135 Rev. 1 §4.2.2 approves the
// TLS 1.2 KDF when P_HASH uses one of the three. The master secret is
// derived only with the extended master secret (FIPS 140-3 IG D.Q).

/// The TLS 1.2 extended master secret with HMAC-SHA-256 (RFC 7627 §4):
/// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-256.
///
/// Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
/// least 14; `session_hash`, 32 readable bytes, the SHA-256 hash of the
/// handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.
///
/// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
/// shared secret without its leading zero bytes, which the caller strips
/// (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
/// §5.10).
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
///   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
///   past the top of the address space or `pre_master_secret_len` exceeds
///   `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `master_secret_out` shares a byte with
///   `pre_master_secret` or `session_hash`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
///   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the master secret is copied;
///   `master_secret_out` then holds zeros for its 48 bytes.
///
/// Every refusal before the last leaves `master_secret_out` untouched. The
/// master secret is written only on success; the caller then owns it and
/// zeroizes it when the session no longer needs it.
///
/// # Safety
///
/// `session_hash` must be NULL or point to exactly 32 readable bytes, and
/// `master_secret_out` NULL or point to exactly 48 writable bytes: the
/// function has no length to check them against, so this is the caller's
/// obligation.
/// `pre_master_secret` must be NULL or valid for reads of
/// `pre_master_secret_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_extended_master_secret_sha256(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `extended_master_secret`'s contract, which
    // is this function's.
    unsafe {
        tls12::extended_master_secret::<oxicrypt_hmac::HmacSha256, 32>(
            pre_master_secret,
            pre_master_secret_len,
            session_hash,
            master_secret_out,
        )
    }
}

/// The TLS 1.2 extended master secret with HMAC-SHA-384 (RFC 7627 §4):
/// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-384.
///
/// Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
/// least 14; `session_hash`, 48 readable bytes, the SHA-384 hash of the
/// handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.
///
/// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
/// shared secret without its leading zero bytes, which the caller strips
/// (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
/// §5.10).
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
///   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
///   past the top of the address space or `pre_master_secret_len` exceeds
///   `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `master_secret_out` shares a byte with
///   `pre_master_secret` or `session_hash`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
///   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the master secret is copied;
///   `master_secret_out` then holds zeros for its 48 bytes.
///
/// Every refusal before the last leaves `master_secret_out` untouched. The
/// master secret is written only on success; the caller then owns it and
/// zeroizes it when the session no longer needs it.
///
/// # Safety
///
/// `session_hash` must be NULL or point to exactly 48 readable bytes, and
/// `master_secret_out` NULL or point to exactly 48 writable bytes: the
/// function has no length to check them against, so this is the caller's
/// obligation.
/// `pre_master_secret` must be NULL or valid for reads of
/// `pre_master_secret_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_extended_master_secret_sha384(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `extended_master_secret`'s contract, which
    // is this function's.
    unsafe {
        tls12::extended_master_secret::<oxicrypt_hmac::HmacSha384, 48>(
            pre_master_secret,
            pre_master_secret_len,
            session_hash,
            master_secret_out,
        )
    }
}

/// The TLS 1.2 extended master secret with HMAC-SHA-512 (RFC 7627 §4):
/// `PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-512.
///
/// Buffers: `pre_master_secret`, `pre_master_secret_len` readable bytes, at
/// least 14; `session_hash`, 64 readable bytes, the SHA-512 hash of the
/// handshake messages (RFC 7627 §3); `master_secret_out`, 48 writable bytes.
///
/// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
/// shared secret without its leading zero bytes, which the caller strips
/// (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
/// §5.10).
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `session_hash` or `master_secret_out` is NULL, or `pre_master_secret`
///   is NULL with a non-zero length; `InvalidInput = 5` when its range runs
///   past the top of the address space or `pre_master_secret_len` exceeds
///   `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `master_secret_out` shares a byte with
///   `pre_master_secret` or `session_hash`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-512)`.
/// - `InvalidInput = 5`: `pre_master_secret_len` is below 14 (SP 800-131A
///   Rev. 2, Table 9), 0 with `pre_master_secret` NULL included.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the master secret is copied;
///   `master_secret_out` then holds zeros for its 48 bytes.
///
/// Every refusal before the last leaves `master_secret_out` untouched. The
/// master secret is written only on success; the caller then owns it and
/// zeroizes it when the session no longer needs it.
///
/// # Safety
///
/// `session_hash` must be NULL or point to exactly 64 readable bytes, and
/// `master_secret_out` NULL or point to exactly 48 writable bytes: the
/// function has no length to check them against, so this is the caller's
/// obligation.
/// `pre_master_secret` must be NULL or valid for reads of
/// `pre_master_secret_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_extended_master_secret_sha512(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `extended_master_secret`'s contract, which
    // is this function's.
    unsafe {
        tls12::extended_master_secret::<oxicrypt_hmac::HmacSha512, 64>(
            pre_master_secret,
            pre_master_secret_len,
            session_hash,
            master_secret_out,
        )
    }
}

/// The TLS 1.2 key block with HMAC-SHA-256 (RFC 5246 §6.3):
/// `PRF(master_secret, "key expansion", server_random || client_random)`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-256, cut to `key_block_len`
/// bytes, which the caller divides into the session's MAC keys, encryption
/// keys and IVs.
///
/// Buffers: `master_secret`, 48 readable bytes; `server_random` and
/// `client_random`, 32 readable bytes each; `key_block_out`,
/// `key_block_len` writable bytes, 1 to 256.
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-256)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `master_secret`, `server_random` or `client_random` is NULL, or
///   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
///   its range runs past the top of the address space or `key_block_len`
///   exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_block_out` shares a byte with
///   `master_secret`, `server_random` or `client_random`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `key_block_len` is 0, whether or not
///   `key_block_out` is NULL.
/// - `OutputTooLong = 12`: `key_block_len` exceeds 256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the key block is copied; `key_block_out` then
///   holds zeros for its `key_block_len` bytes.
///
/// Every refusal before the last leaves `key_block_out` untouched. The key
/// block is written only on success. A failed call leaves `master_secret`
/// as the caller passed it.
///
/// # Safety
///
/// `master_secret` must be NULL or point to exactly 48 readable bytes, and
/// each of `server_random` and `client_random` be NULL or point to exactly
/// 32 readable bytes: the function has no length to check them against, so
/// this is the caller's obligation. `key_block_out` must be NULL or valid for
/// writes of `key_block_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_key_expansion_sha256(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `key_expansion`'s contract, which is this
    // function's.
    unsafe {
        tls12::key_expansion::<oxicrypt_hmac::HmacSha256, 32>(
            master_secret,
            server_random,
            client_random,
            key_block_out,
            key_block_len,
        )
    }
}

/// The TLS 1.2 key block with HMAC-SHA-384 (RFC 5246 §6.3):
/// `PRF(master_secret, "key expansion", server_random || client_random)`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-384, cut to `key_block_len`
/// bytes, which the caller divides into the session's MAC keys, encryption
/// keys and IVs.
///
/// Buffers: `master_secret`, 48 readable bytes; `server_random` and
/// `client_random`, 32 readable bytes each; `key_block_out`,
/// `key_block_len` writable bytes, 1 to 256.
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-384)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `master_secret`, `server_random` or `client_random` is NULL, or
///   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
///   its range runs past the top of the address space or `key_block_len`
///   exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_block_out` shares a byte with
///   `master_secret`, `server_random` or `client_random`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `key_block_len` is 0, whether or not
///   `key_block_out` is NULL.
/// - `OutputTooLong = 12`: `key_block_len` exceeds 256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the key block is copied; `key_block_out` then
///   holds zeros for its `key_block_len` bytes.
///
/// Every refusal before the last leaves `key_block_out` untouched. The key
/// block is written only on success. A failed call leaves `master_secret`
/// as the caller passed it.
///
/// # Safety
///
/// `master_secret` must be NULL or point to exactly 48 readable bytes, and
/// each of `server_random` and `client_random` be NULL or point to exactly
/// 32 readable bytes: the function has no length to check them against, so
/// this is the caller's obligation. `key_block_out` must be NULL or valid for
/// writes of `key_block_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_key_expansion_sha384(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `key_expansion`'s contract, which is this
    // function's.
    unsafe {
        tls12::key_expansion::<oxicrypt_hmac::HmacSha384, 48>(
            master_secret,
            server_random,
            client_random,
            key_block_out,
            key_block_len,
        )
    }
}

/// The TLS 1.2 key block with HMAC-SHA-512 (RFC 5246 §6.3):
/// `PRF(master_secret, "key expansion", server_random || client_random)`,
/// with the PRF of RFC 5246 §5 over HMAC-SHA-512, cut to `key_block_len`
/// bytes, which the caller divides into the session's MAC keys, encryption
/// keys and IVs.
///
/// Buffers: `master_secret`, 48 readable bytes; `server_random` and
/// `client_random`, 32 readable bytes each; `key_block_out`,
/// `key_block_len` writable bytes, 1 to 256.
///
/// Gated on the service `TLS 1.2 KDF (HMAC-SHA-512)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when
///   `master_secret`, `server_random` or `client_random` is NULL, or
///   `key_block_out` is NULL with a non-zero length; `InvalidInput = 5` when
///   its range runs past the top of the address space or `key_block_len`
///   exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `key_block_out` shares a byte with
///   `master_secret`, `server_random` or `client_random`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.2 KDF (HMAC-SHA-512)`.
/// - `InvalidInput = 5`: `key_block_len` is 0, whether or not
///   `key_block_out` is NULL.
/// - `OutputTooLong = 12`: `key_block_len` exceeds 256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the derivation or before the key block is copied; `key_block_out` then
///   holds zeros for its `key_block_len` bytes.
///
/// Every refusal before the last leaves `key_block_out` untouched. The key
/// block is written only on success. A failed call leaves `master_secret`
/// as the caller passed it.
///
/// # Safety
///
/// `master_secret` must be NULL or point to exactly 48 readable bytes, and
/// each of `server_random` and `client_random` be NULL or point to exactly
/// 32 readable bytes: the function has no length to check them against, so
/// this is the caller's obligation. `key_block_out` must be NULL or valid for
/// writes of `key_block_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls12_key_expansion_sha512(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `key_expansion`'s contract, which is this
    // function's.
    unsafe {
        tls12::key_expansion::<oxicrypt_hmac::HmacSha512, 64>(
            master_secret,
            server_random,
            client_random,
            key_block_out,
            key_block_len,
        )
    }
}

// ── TLS 1.3 KDF (RFC 8446 §7.1) ──────────────────────────────────
//
// SHA-256 and SHA-384 only: no TLS 1.3 cipher suite of RFC 8446 §B.4
// uses SHA-512.

// ── TLS 1.3 HKDF-Expand-Label ────────────────────────────────────

/// Run HKDF-Expand-Label per RFC 8446 §7.1 with HMAC-SHA-256.
///
/// Builds the HkdfLabel wire structure
/// `length || "tls13 " + label || context` and runs HKDF-Expand
/// (RFC 5869 §2.3) to fill `out` with `out_len` bytes.
///
/// Buffers: `secret_ptr`, `secret_len` readable bytes, at least 32;
/// `label_ptr`, `label_len` readable bytes, 1 to 249; `context_ptr`,
/// `context_len` readable bytes, at most 255; `out`, `out_len` writable
/// bytes, 1 to 8,160 (255 × 32).
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
///   with a non-zero length; `InvalidInput = 5` when its range runs past the
///   top of the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
///   the context.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `secret_len` is below 32 (RFC 5869 §2.3).
/// - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or the
///   context is longer than 255 bytes (RFC 8446 §7.1).
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 8,160 (RFC 5869 §2.3).
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each pointer must be NULL or valid for its length: reads of `secret_len`,
/// `label_len` and `context_len` bytes, writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls13_hkdf_expand_label_sha256(
    secret_ptr: *const u8,
    secret_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `tls13`'s contract, which is this
    // function's.
    unsafe {
        tls13::tls13::<oxicrypt_hmac::HmacSha256, 32>(
            tls13::Derivation::ExpandLabel,
            secret_ptr,
            secret_len,
            label_ptr,
            label_len,
            context_ptr,
            context_len,
            out,
            out_len,
        )
    }
}

/// Run HKDF-Expand-Label per RFC 8446 §7.1 with HMAC-SHA-384.
///
/// Builds the HkdfLabel wire structure
/// `length || "tls13 " + label || context` and runs HKDF-Expand
/// (RFC 5869 §2.3) to fill `out` with `out_len` bytes.
///
/// Buffers: `secret_ptr`, `secret_len` readable bytes, at least 48;
/// `label_ptr`, `label_len` readable bytes, 1 to 249; `context_ptr`,
/// `context_len` readable bytes, at most 255; `out`, `out_len` writable
/// bytes, 1 to 12,240 (255 × 48).
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
///   with a non-zero length; `InvalidInput = 5` when its range runs past the
///   top of the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
///   the context.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `secret_len` is below 48 (RFC 5869 §2.3).
/// - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or the
///   context is longer than 255 bytes (RFC 8446 §7.1).
/// - `InvalidInput = 5`: `out_len` is 0.
/// - `OutputTooLong = 12`: `out_len` exceeds 12,240 (RFC 5869 §2.3).
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each pointer must be NULL or valid for its length: reads of `secret_len`,
/// `label_len` and `context_len` bytes, writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls13_hkdf_expand_label_sha384(
    secret_ptr: *const u8,
    secret_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    context_ptr: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `tls13`'s contract, which is this
    // function's.
    unsafe {
        tls13::tls13::<oxicrypt_hmac::HmacSha384, 48>(
            tls13::Derivation::ExpandLabel,
            secret_ptr,
            secret_len,
            label_ptr,
            label_len,
            context_ptr,
            context_len,
            out,
            out_len,
        )
    }
}

// ── TLS 1.3 Derive-Secret ────────────────────────────────────────

/// Run Derive-Secret per RFC 8446 §7.1 with HMAC-SHA-256.
///
/// Equivalent to `HKDF-Expand-Label(secret, label, transcript_hash,
/// Hash.length)`. The caller computes `Hash(messages)` (the running
/// transcript hash) and passes it as `transcript_hash`.
///
/// Buffers: `secret_ptr`, `secret_len` readable bytes, at least 32;
/// `label_ptr`, `label_len` readable bytes, 1 to 249; `transcript_hash_ptr`,
/// `transcript_hash_len` readable bytes, exactly 32; `out`, `out_len`
/// writable bytes, exactly 32.
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-256)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
///   with a non-zero length; `InvalidInput = 5` when its range runs past the
///   top of the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
///   the transcript hash.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-256)`.
/// - `InvalidInput = 5`: `secret_len` is below 32 (RFC 5869 §2.3).
/// - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or
///   `transcript_hash_len` is not 32, `Hash.length` (RFC 8446 §7.1).
/// - `InvalidInput = 5`: `out_len` is not 32, `Hash.length`, 0 included
///   (RFC 8446 §7.1).
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each pointer must be NULL or valid for its length: reads of `secret_len`,
/// `label_len` and `transcript_hash_len` bytes, writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls13_derive_secret_sha256(
    secret_ptr: *const u8,
    secret_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    transcript_hash_ptr: *const u8,
    transcript_hash_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `tls13`'s contract, which is this
    // function's.
    unsafe {
        tls13::tls13::<oxicrypt_hmac::HmacSha256, 32>(
            tls13::Derivation::DeriveSecret,
            secret_ptr,
            secret_len,
            label_ptr,
            label_len,
            transcript_hash_ptr,
            transcript_hash_len,
            out,
            out_len,
        )
    }
}

/// Run Derive-Secret per RFC 8446 §7.1 with HMAC-SHA-384.
///
/// Equivalent to `HKDF-Expand-Label(secret, label, transcript_hash,
/// Hash.length)`. The caller computes `Hash(messages)` (the running
/// transcript hash) and passes it as `transcript_hash`.
///
/// Buffers: `secret_ptr`, `secret_len` readable bytes, at least 48;
/// `label_ptr`, `label_len` readable bytes, 1 to 249; `transcript_hash_ptr`,
/// `transcript_hash_len` readable bytes, exactly 48; `out`, `out_len`
/// writable bytes, exactly 48.
///
/// Gated on the service `TLS 1.3 KDF (HMAC-SHA-384)`.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL
///   with a non-zero length; `InvalidInput = 5` when its range runs past the
///   top of the address space or its length exceeds `SIZE_MAX / 2`.
/// - `InvalidInput = 5`: `out` shares a byte with the secret, the label or
///   the transcript hash.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   `TLS 1.3 KDF (HMAC-SHA-384)`.
/// - `InvalidInput = 5`: `secret_len` is below 48 (RFC 5869 §2.3).
/// - `InvalidInput = 5`: the label is empty or longer than 249 bytes, or
///   `transcript_hash_len` is not 48, `Hash.length` (RFC 8446 §7.1).
/// - `InvalidInput = 5`: `out_len` is not 48, `Hash.length`, 0 included
///   (RFC 8446 §7.1).
/// - `NotOperational = 1`: the derivation fails, or the module leaves the
///   operational state during the derivation or before the output is copied;
///   `out` then holds zeros for its `out_len` bytes.
///
/// Every refusal before the last leaves `out` untouched. The output is
/// written only on success; the caller then owns it and zeroizes it.
///
/// # Safety
///
/// Each pointer must be NULL or valid for its length: reads of `secret_len`,
/// `label_len` and `transcript_hash_len` bytes, writes of `out_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_tls13_derive_secret_sha384(
    secret_ptr: *const u8,
    secret_len: usize,
    label_ptr: *const u8,
    label_len: usize,
    transcript_hash_ptr: *const u8,
    transcript_hash_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every pointer meets `tls13`'s contract, which is this
    // function's.
    unsafe {
        tls13::tls13::<oxicrypt_hmac::HmacSha384, 48>(
            tls13::Derivation::DeriveSecret,
            secret_ptr,
            secret_len,
            label_ptr,
            label_len,
            transcript_hash_ptr,
            transcript_hash_len,
            out,
            out_len,
        )
    }
}

// ── EdDSA Ed25519 (RFC 8032, FIPS 186-5 §7) ──────────────────────

/// Derive the Ed25519 public key from a 32-byte seed (RFC 8032 §5.1.5).
///
/// Reads exactly 32 bytes from `seed_ptr`. Writes the 32-byte
/// compressed-Edwards-point public key into `public_key_out`. The same
/// seed gives the same public key; nothing is drawn.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` if a pointer is NULL,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// Ed25519 key generation.
///
/// Deprecated, with no replacement in this ABI. FIPS 186-5 §A.2.3 obtains
/// the seed from an approved DRBG, and this function cannot check where a
/// caller's seed came from. It is removed at ABI 5, the next ABI number.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `seed_ptr` for reads of 32 bytes and
/// `public_key_out` for writes of 32 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ed25519_keygen(seed_ptr: *const u8, public_key_out: *mut u8) -> c_int {
    let seed = match unsafe { slice_from_raw(seed_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if public_key_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(seed_arr) = <&[u8; 32]>::try_from(seed) else {
        return R::Internal as c_int;
    };
    let pk = match oxicrypt_eddsa::ed25519::keygen(seed_arr) {
        Ok(p) => p,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `public_key_out` is valid for writes of 32 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(public_key_out, &pk[..32]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with Ed25519 using the 32-byte seed (RFC 8032 §5.1.6).
///
/// Reads exactly 32 bytes from `seed_ptr`. Writes 64 bytes
/// (`R(32) || S(32)`) into `sig_out`. Signing is deterministic: the
/// nonce is derived from the secret and the message (RFC 8032 §5.1.6), so
/// the same `(seed, msg)` gives the same signature.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` if `seed_ptr` or
/// `sig_out` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
/// `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit Ed25519
/// signing.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `seed_ptr` for reads of 32 bytes,
/// `msg_ptr` of `msg_len` bytes, and `sig_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ed25519_sign(
    seed_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let seed = match unsafe { slice_from_raw(seed_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(seed_arr) = <&[u8; 32]>::try_from(seed) else {
        return R::Internal as c_int;
    };
    let sig = match oxicrypt_eddsa::ed25519::sign(seed_arr, msg) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 64 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..64]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an Ed25519 signature over `msg` (RFC 8032 §5.1.7).
///
/// Reads exactly 32 bytes from `public_key_ptr` and exactly 64 bytes
/// from `sig_ptr`.
///
/// Returns `Ok = 0` for a valid signature, `TagMismatch = 22` for any
/// verification failure (an invalid public key or a malformed signature
/// included), `NullPointer = 10` if `public_key_ptr` or `sig_ptr` is NULL
/// or `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput = 5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational = 1` when the module is
/// not operational, or `AlgorithmRestricted = 6` when the active profile
/// does not admit the service.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `public_key_ptr` of 32
/// bytes, `msg_ptr` of `msg_len` bytes and `sig_ptr` of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ed25519_verify(
    public_key_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(public_key_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk_arr) = <&[u8; 32]>::try_from(pk) else {
        return R::Internal as c_int;
    };
    let Ok(sig_arr) = <&[u8; 64]>::try_from(sig) else {
        return R::Internal as c_int;
    };
    match oxicrypt_eddsa::ed25519::verify(pk_arr, msg, sig_arr) {
        Ok(true) => R::Ok as c_int,
        Ok(false) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── ECDH (SP 800-56Ar3 §5.7.1.2) ─────────────────────────────────
//
// The key handles and the services on them are in `ecc.rs`. The four
// functions here are retired: they stay declared until ABI 5 and compute
// nothing, because their signatures carry a raw private key.

/// [`retired`] for a shared secret from a private key of `N` bytes and a
/// public key of `P`.
fn retired_shared_secret<const N: usize, const P: usize>(
    d: *const u8,
    peer: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    use aes::Null::Required;
    retired([
        aes::span(d, N, false, Required),
        aes::span(peer, P, false, Required),
        aes::span(shared_secret_out, N, true, Required),
    ])
}

/// [`retired`] for a key pair written as a private key of `N` bytes and a
/// public key of `P`.
fn retired_generate_keypair<const N: usize, const P: usize>(
    drbg: *mut OxiHmacDrbgSha256,
    private_out: *mut u8,
    public_out: *mut u8,
) -> c_int {
    use aes::Null::Required;
    retired([
        aes::span(drbg, size_of::<OxiHmacDrbgSha256>(), true, Required),
        aes::span(private_out, N, true, Required),
        aes::span(public_out, P, true, Required),
    ])
}

/// Retired: computes nothing. Its signature takes a P-256 private key as
/// bytes.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: a pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   the 32 bytes at `shared_secret_out` overlap the 32 at `d_ptr` or the 65
///   at `peer_public_key_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile. From
///   this function the code means that the function is retired.
///
/// `shared_secret_out` is never written.
///
/// Deprecated: use [`oxi_ecdh_p256_private_key_shared_secret`], whose key
/// handle keeps the private key inside the library and serves one
/// computation. It is removed at ABI 5, the next ABI number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p256_compute_shared_secret(
    d_ptr: *const u8,
    peer_public_key_ptr: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    retired_shared_secret::<32, 65>(d_ptr, peer_public_key_ptr, shared_secret_out)
}

/// Retired: computes nothing. Its signature takes a P-384 private key as
/// bytes.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: a pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   the 48 bytes at `shared_secret_out` overlap the 48 at `d_ptr` or the 97
///   at `peer_public_key_ptr`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile. From
///   this function the code means that the function is retired.
///
/// `shared_secret_out` is never written.
///
/// Deprecated: use [`oxi_ecdh_p384_private_key_shared_secret`], whose key
/// handle keeps the private key inside the library and serves one
/// computation. It is removed at ABI 5, the next ABI number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p384_compute_shared_secret(
    d_ptr: *const u8,
    peer_public_key_ptr: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    retired_shared_secret::<48, 97>(d_ptr, peer_public_key_ptr, shared_secret_out)
}

/// Retired: generates nothing. Its signature returns a P-256 private key to
/// the caller as bytes.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: a pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   two of the DRBG handle, the 32 bytes at `private_out` and the 65 at
///   `public_out` overlap.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile and in
///   whatever state the DRBG is. From this function the code means that the
///   function is retired.
///
/// Neither output is ever written, and the DRBG is not used.
///
/// Deprecated: use [`oxi_ecdh_p256_private_key_new_generate_rbg`], which
/// keeps the private key in a handle inside the library. It is removed at
/// ABI 5, the next ABI number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p256_generate_keypair(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    private_out: *mut u8,
    public_out: *mut u8,
) -> c_int {
    retired_generate_keypair::<32, 65>(drbg, private_out, public_out)
}

/// Retired: generates nothing. Its signature returns a P-384 private key to
/// the caller as bytes.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: a pointer is NULL.
/// - `InvalidInput = 5`: a range runs past the end of the address space, or
///   two of the DRBG handle, the 48 bytes at `private_out` and the 97 at
///   `public_out` overlap.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: every other call, under every profile and in
///   whatever state the DRBG is. From this function the code means that the
///   function is retired.
///
/// Neither output is ever written, and the DRBG is not used.
///
/// Deprecated: use [`oxi_ecdh_p384_private_key_new_generate_rbg`], which
/// keeps the private key in a handle inside the library. It is removed at
/// ABI 5, the next ABI number.
///
/// # Safety
///
/// None: no pointer is read or written.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdh_p384_generate_keypair(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    private_out: *mut u8,
    public_out: *mut u8,
) -> c_int {
    retired_generate_keypair::<48, 97>(drbg, private_out, public_out)
}

// ── DH-3072 (RFC 3526 Group 15, SP 800-56Ar3 §5.7.1.1) ───────────

/// Compute the SP 800-56Ar3 §5.7.1.1 finite-field DH shared secret
/// over RFC 3526 Group 15 (3072-bit safe prime): `Z = y^x mod p`.
///
/// Reads exactly 384 bytes from `x_ptr` (the caller's private key,
/// big-endian, in `[1, q − 1]` where `q = (p − 1) / 2`) and exactly
/// 384 bytes from `peer_public_key_ptr` (the peer's public key, big-
/// endian, in `[2, p − 2]`). Writes 384 bytes (the raw shared
/// secret `Z`) into `shared_secret_out`.
///
/// The shared secret is the **raw** FFC-DH output.
///
/// The caller MUST protect `Z` as a secret key, but MUST NOT use it directly
/// as one: it MUST derive keys from `Z` with a key-derivation method that
/// SP 800-56C Rev. 2 approves. The module offers two. Its one-call HKDF is
/// the §5 two-step KDF, with HMAC as the extraction MAC. Its TLS 1.2 KDF, an
/// SP 800-135 Rev. 1 method that SP 800-56C Rev. 2 §6 approves, takes as the
/// pre-master secret `Z` without its leading zero bytes, which the caller
/// strips (RFC 5246 §8.1.2). The SP 800-108 KBKDF does not extract from
/// `Z`: it expands from a key-derivation key, which SP 800-108 Rev. 1 §4
/// requires to be a cryptographic key.
///
/// The peer public key undergoes SP 800-56Ar3 §5.6.2.3.2 partial
/// validation (`2 ≤ y ≤ p − 2`). Returns `Ok = 0` on success,
/// `NullPointer = 10` if a pointer is NULL, `InvalidInput = 5` if the peer
/// key fails that validation, `x` is outside `[1, q − 1]` or the shared
/// secret is 0 or 1 (SP 800-56Ar3 §5.7.1.1 step 2, whose third value,
/// `p − 1`, no accepted `x` and `y` give), `NotOperational = 1`
/// when the module is not operational, or `AlgorithmRestricted = 6` when
/// the active profile does not admit the service.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `x_ptr` and `peer_public_key_ptr`
/// for reads of 384 bytes and `shared_secret_out` for writes of 384 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_dh3072_compute_shared_secret(
    x_ptr: *const u8,
    peer_public_key_ptr: *const u8,
    shared_secret_out: *mut u8,
) -> c_int {
    let x = match unsafe { slice_from_raw(x_ptr, 384) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let y = match unsafe { slice_from_raw(peer_public_key_ptr, 384) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if shared_secret_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(x_arr) = <&[u8; 384]>::try_from(x) else {
        return R::Internal as c_int;
    };
    let Ok(y_arr) = <&[u8; 384]>::try_from(y) else {
        return R::Internal as c_int;
    };
    let z = match oxicrypt_dh::compute_shared_secret_3072(x_arr, y_arr) {
        Ok(z) => z,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `shared_secret_out` is valid for writes of 384 bytes by
    // contract, and the local `z` does not overlap it.
    if let Err(e) = unsafe { write_out(shared_secret_out, &z[..384]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Generate a DH-3072 key pair `(private_key, public_key)` from the
/// caller-supplied DRBG handle (RFC 3526 Group 15, SP 800-56Ar3
/// §5.6.1.1).
///
/// The private key `x` is sampled from `[1, q − 1]` via HMAC-DRBG-
/// SHA-256 rejection sampling. The public key is `y = 2^x mod p`. On
/// success, writes the 384-byte big-endian `x` into `private_out` and
/// the 384-byte big-endian `y` into `public_out`. The DRBG handle is
/// advanced (its `(K, V, reseed_counter)` state mutates) by the
/// rejection-sampling loop.
///
/// The caller is responsible for: (a) allocating the handle via
/// [`oxi_hmac_drbg_sha256_new`]; (b) having the handle instantiated
/// with [`oxi_hmac_drbg_sha256_instantiate_from_module`], which seeds
/// it from the module's seed path, before this call; (c) freeing it via
/// [`oxi_hmac_drbg_sha256_free`] after use; and (d) making no two calls
/// on the same handle at the same time, because every call changes the
/// DRBG's state.
///
/// Returns `Ok = 0` on success, otherwise, in this order:
/// `NullPointer = 10` if a pointer is NULL; `InvalidInput = 5` for a DRBG
/// handle instantiated by another process and `Uninstantiated = 8` for one
/// with no current instantiation, both checked before the module state;
/// `NotOperational = 1` if the module is not operational;
/// `AlgorithmRestricted = 6` if the active profile blocks DH-3072; the
/// DRBG's codes when it produces no output (`Busy = 32`,
/// `EntropyUnavailable = 33`, `NotOperational = 1`); and `InvalidInput = 5`
/// when rejection sampling exhausts its attempts. On a failure nothing is
/// written, except that a refused second copy zeroes the private key
/// already copied.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. Each of `private_out` and `public_out` must
/// be NULL or valid for writes of 384 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_dh3072_generate_keypair(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    private_out: *mut u8,
    public_out: *mut u8,
) -> c_int {
    if drbg.is_null() || private_out.is_null() || public_out.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let (x, y) = match oxicrypt_dh::generate_keypair_3072(drbg_ref) {
        Ok(pair) => pair,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `private_out` is valid for writes of 384 bytes by contract,
    // and the local `x` does not overlap it.
    if let Err(e) = unsafe { write_out(private_out, &x[..384]) } {
        return e as c_int;
    }
    // SAFETY: `public_out` is valid for writes of 384 bytes by contract,
    // and the local `y` does not overlap it.
    if let Err(e) = unsafe { write_out(public_out, &y[..384]) } {
        // SAFETY: `private_out` is valid for writes of 384 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(private_out, 384) };
        return e as c_int;
    }
    R::Ok as c_int
}

// ── RSA verify (FIPS 186-5 §5.4, RFC 8017 §8) ────────────────────

// ── RSA-2048 PKCS#1 v1.5 verify ──────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
/// key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
///
/// Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes
/// the public exponent `e` as a `uint64_t`, reads `msg_len` bytes
/// from `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
///   PKCS#1 v1.5 verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_2048_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        rsa::verify(
            pkcs1_v15_verify_2048,
            Sha256,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

// ── RSA-2048 PSS verify ──────────────────────────────────────────

/// Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
/// SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
///
/// Reads exactly 256 bytes from `n_ptr` (modulus, big-endian), takes the
/// public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
/// `msg_ptr`, and reads exactly 256 bytes from `sig_ptr`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-2048
///   PSS verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_2048_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { rsa::verify(pss_verify_2048, Sha256, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

// ── RSA-3072 PKCS#1 v1.5 verify ──────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
/// key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
///
/// Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
/// public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
/// `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
///   PKCS#1 v1.5 verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_3072_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        rsa::verify(
            pkcs1_v15_verify_3072,
            Sha256,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

// ── RSA-3072 PSS verify ──────────────────────────────────────────

/// Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
/// SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
///
/// Reads exactly 384 bytes from `n_ptr` (modulus, big-endian), takes the
/// public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
/// `msg_ptr`, and reads exactly 384 bytes from `sig_ptr`. PSS parameters:
/// `emBits = 3071`, `emLen = 384`, `sLen = hLen = 32`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-3072
///   PSS verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_3072_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { rsa::verify(pss_verify_3072, Sha256, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

// ── RSA-4096 PKCS#1 v1.5 verify ──────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
/// key, SHA-256 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
///
/// Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
/// public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
/// `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
///   PKCS#1 v1.5 verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_4096_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        rsa::verify(
            pkcs1_v15_verify_4096,
            Sha256,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

// ── RSA-4096 PSS verify ──────────────────────────────────────────

/// Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
/// SHA-256 as both message hash and MGF1 hash, salt length 32 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
///
/// Reads exactly 512 bytes from `n_ptr` (modulus, big-endian), takes the
/// public exponent `e` as a `uint64_t`, reads `msg_len` bytes from
/// `msg_ptr`, and reads exactly 512 bytes from `sig_ptr`. PSS parameters:
/// `emBits = 4095`, `emLen = 512`, `sLen = hLen = 32`.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.
/// - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,
///   `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the
///   address space.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit RSA-4096
///   PSS verification with SHA-256.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, the signature is not below the modulus, or the
///   message is longer than 2^61 − 1 bytes.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_4096_sha256(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { rsa::verify(pss_verify_4096, Sha256, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

// ── ML-DSA-87 (FIPS 204) ─────────────────────────────────────────

/// ML-DSA-87 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
/// the caller's DRBG handle, expands the key pair and runs the pairwise
/// consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written.
///
/// Buffers: `pk_out`, 2592 writable bytes; `sk_out`, 4896 writable bytes;
/// `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes ξ and returns only the pair. Otherwise ξ is written to
/// `seed_out`, and [`oxi_ml_dsa_87_expand_key`] reproduces the pair from
/// it; ξ computes the secret key and needs the same protection (FIPS 204
/// §3.6.3).
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-87
///   key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_87_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_dsa::ml_dsa_87 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            pk_out,
            sk_out,
            seed_out,
            oxicrypt_module::Service::MlDsa87Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-DSA-87 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). A seed that did not come from
/// [`oxi_ml_dsa_87_keygen_rbg`] is a private key imported into the module.
///
/// Buffers: `seed_ptr`, 32 bytes; `pk_out`, 2592 writable bytes; `sk_out`,
/// 4896 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with the seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-87
///   key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_87_expand_key(
    seed_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key::<32, 0, _, _>(
            seed_ptr,
            core::ptr::null(),
            pk_out,
            sk_out,
            oxicrypt_module::Service::MlDsa87ExpandKey,
            |xi, _| oxicrypt_ml_dsa::ml_dsa_87::expand_key(xi),
        )
    })
}

/// Sign a message with ML-DSA-87 (FIPS 204 §5.2 Algorithm 2).
///
/// Reads exactly 4896 bytes from `sk_ptr`, `msg_len` bytes from
/// `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
/// 4627-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
/// `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (FIPS 204 §3.4): the same
/// `(sk, msg, ctx)` gives the same signature on every call.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
/// `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
/// when the module is not operational, `AlgorithmRestricted = 6` when the
/// active profile does not admit the parameter set's signing, and
/// `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
/// exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
/// bound.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 4896 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 4627 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_87_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 4896) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(sk_arr) = <&[u8; 4896]>::try_from(sk) else {
        return R::Internal as c_int;
    };
    let sig = match oxicrypt_ml_dsa::sign(sk_arr, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 4627 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..4627]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an ML-DSA-87 signature (FIPS 204 §5.3 Algorithm 3).
///
/// Reads exactly 2592 bytes from `pk_ptr`, `msg_len` bytes from
/// `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 4627 bytes from
/// `sig_ptr`. Pass `ctx_len = 0` for the empty context.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::TagMismatch = 22` for any verification failure
/// (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
/// §5.3), `NullPointer = 10` if `pk_ptr` or
/// `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
/// length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
/// `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// parameter set's verification.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 2592 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 4627 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_87_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 2592) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 4627) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk_arr) = <&[u8; 2592]>::try_from(pk) else {
        return R::Internal as c_int;
    };
    let Ok(sig_arr) = <&[u8; 4627]>::try_from(sig) else {
        return R::Internal as c_int;
    };
    match oxicrypt_ml_dsa::verify(pk_arr, msg, ctx, sig_arr) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── ML-DSA-44 (FIPS 204) ─────────────────────────────────────────

/// ML-DSA-44 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
/// the caller's DRBG handle, expands the key pair and runs the pairwise
/// consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written.
///
/// Buffers: `pk_out`, 1312 writable bytes; `sk_out`, 2560 writable bytes;
/// `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes ξ and returns only the pair. Otherwise ξ is written to
/// `seed_out`, and [`oxi_ml_dsa_44_expand_key`] reproduces the pair from
/// it; ξ computes the secret key and needs the same protection (FIPS 204
/// §3.6.3).
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-44
///   key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_44_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_dsa::ml_dsa_44 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            pk_out,
            sk_out,
            seed_out,
            oxicrypt_module::Service::MlDsa44Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-DSA-44 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). A seed that did not come from
/// [`oxi_ml_dsa_44_keygen_rbg`] is a private key imported into the module.
///
/// Buffers: `seed_ptr`, 32 bytes; `pk_out`, 1312 writable bytes; `sk_out`,
/// 2560 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with the seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-44
///   key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_44_expand_key(
    seed_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key::<32, 0, _, _>(
            seed_ptr,
            core::ptr::null(),
            pk_out,
            sk_out,
            oxicrypt_module::Service::MlDsa44ExpandKey,
            |xi, _| oxicrypt_ml_dsa::ml_dsa_44::expand_key(xi),
        )
    })
}

/// Sign a message with ML-DSA-44 (FIPS 204 §5.2 Algorithm 2).
///
/// Reads exactly 2560 bytes from `sk_ptr`, `msg_len` bytes from
/// `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
/// 2420-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
/// `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (FIPS 204 §3.4): the same
/// `(sk, msg, ctx)` gives the same signature on every call.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
/// `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
/// when the module is not operational, `AlgorithmRestricted = 6` when the
/// active profile does not admit the parameter set's signing, and
/// `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
/// exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
/// bound.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 2560 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 2420 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_44_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 2560) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(sk_arr) = <&[u8; 2560]>::try_from(sk) else {
        return R::Internal as c_int;
    };
    let sig = match oxicrypt_ml_dsa::ml_dsa_44::sign(sk_arr, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 2420 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..2420]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an ML-DSA-44 signature (FIPS 204 §5.3 Algorithm 3).
///
/// Reads exactly 1312 bytes from `pk_ptr`, `msg_len` bytes from
/// `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 2420 bytes from
/// `sig_ptr`. Pass `ctx_len = 0` for the empty context.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::TagMismatch = 22` for any verification failure
/// (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
/// §5.3), `NullPointer = 10` if `pk_ptr` or
/// `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
/// length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
/// `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// parameter set's verification.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 1312 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 2420 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_44_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 1312) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 2420) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk_arr) = <&[u8; 1312]>::try_from(pk) else {
        return R::Internal as c_int;
    };
    let Ok(sig_arr) = <&[u8; 2420]>::try_from(sig) else {
        return R::Internal as c_int;
    };
    match oxicrypt_ml_dsa::ml_dsa_44::verify(pk_arr, msg, ctx, sig_arr) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── ML-DSA-65 (FIPS 204) ─────────────────────────────────────────

/// ML-DSA-65 key generation (FIPS 204 Algorithm 1): draws the seed ξ from
/// the caller's DRBG handle, expands the key pair and runs the pairwise
/// consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written.
///
/// Buffers: `pk_out`, 1952 writable bytes; `sk_out`, 4032 writable bytes;
/// `seed_out`, 32 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes ξ and returns only the pair. Otherwise ξ is written to
/// `seed_out`, and [`oxi_ml_dsa_65_expand_key`] reproduces the pair from
/// it; ξ computes the secret key and needs the same protection (FIPS 204
/// §3.6.3).
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-65
///   key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_65_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_dsa::ml_dsa_65 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            pk_out,
            sk_out,
            seed_out,
            oxicrypt_module::Service::MlDsa65Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-DSA-65 key expansion from a stored seed ξ (FIPS 204 Algorithm 6),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). A seed that did not come from
/// [`oxi_ml_dsa_65_keygen_rbg`] is a private key imported into the module.
///
/// Buffers: `seed_ptr`, 32 bytes; `pk_out`, 1952 writable bytes; `sk_out`,
/// 4032 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with the seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit ML-DSA-65
///   key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_65_expand_key(
    seed_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key::<32, 0, _, _>(
            seed_ptr,
            core::ptr::null(),
            pk_out,
            sk_out,
            oxicrypt_module::Service::MlDsa65ExpandKey,
            |xi, _| oxicrypt_ml_dsa::ml_dsa_65::expand_key(xi),
        )
    })
}

/// Sign a message with ML-DSA-65 (FIPS 204 §5.2 Algorithm 2).
///
/// Reads exactly 4032 bytes from `sk_ptr`, `msg_len` bytes from
/// `msg_ptr`, and `ctx_len` bytes from `ctx_ptr`. Writes the
/// 3309-byte signature into `sig_out`. Pass `ctx_len = 0` (with any
/// `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (FIPS 204 §3.4): the same
/// `(sk, msg, ctx)` gives the same signature on every call.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL `sk_ptr` or
/// `sig_out` or a NULL pointer with a non-zero length, `NotOperational = 1`
/// when the module is not operational, `AlgorithmRestricted = 6` when the
/// active profile does not admit the parameter set's signing, and
/// `InvalidInput = 5` when `msg_len` exceeds `PTRDIFF_MAX`, `ctx_len`
/// exceeds 255 (FIPS 204 §5.2) or the signing loop reaches its iteration
/// bound.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 4032 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 3309 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_65_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 4032) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Ok(sk_arr) = <&[u8; 4032]>::try_from(sk) else {
        return R::Internal as c_int;
    };
    let sig = match oxicrypt_ml_dsa::ml_dsa_65::sign(sk_arr, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 3309 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..3309]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an ML-DSA-65 signature (FIPS 204 §5.3 Algorithm 3).
///
/// Reads exactly 1952 bytes from `pk_ptr`, `msg_len` bytes from
/// `msg_ptr`, `ctx_len` bytes from `ctx_ptr`, and 3309 bytes from
/// `sig_ptr`. Pass `ctx_len = 0` for the empty context.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::TagMismatch = 22` for any verification failure
/// (a malformed signature included) or if `ctx_len` exceeds 255 (FIPS 204
/// §5.3), `NullPointer = 10` if `pk_ptr` or
/// `sig_ptr` is NULL or `msg_ptr` or `ctx_ptr` is NULL with a non-zero
/// length, `InvalidInput = 5` if `msg_len` or `ctx_len` exceeds
/// `PTRDIFF_MAX`, `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// parameter set's verification.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 1952 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 3309 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_dsa_65_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 1952) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 3309) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk_arr) = <&[u8; 1952]>::try_from(pk) else {
        return R::Internal as c_int;
    };
    let Ok(sig_arr) = <&[u8; 3309]>::try_from(sig) else {
        return R::Internal as c_int;
    };
    match oxicrypt_ml_dsa::ml_dsa_65::verify(pk_arr, msg, ctx, sig_arr) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── ML-KEM-1024 (FIPS 203) ───────────────────────────────────────

/// ML-KEM-1024 key generation (FIPS 203 Algorithm 19): draws the seeds d
/// and z from the caller's DRBG handle, expands the key pair and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
/// is written.
///
/// Buffers: `ek_out`, 1568 writable bytes; `dk_out`, 3168 writable bytes;
/// `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
/// to `seed_out`, d first, and [`oxi_ml_kem_1024_expand_key`] reproduces
/// the pair from it; the seed computes the decapsulation key and needs the
/// same protection.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-1024 key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_1024_keygen_rbg(
    rbg: *mut OxiDrbg,
    ek_out: *mut u8,
    dk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_kem::ml_kem_1024 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            ek_out,
            dk_out,
            seed_out,
            oxicrypt_module::Service::MlKem1024Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-KEM-1024 key expansion from a stored seed (FIPS 203 Algorithm 16),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
/// implicit-rejection seed; the two are not interchangeable. A seed that
/// did not come from [`oxi_ml_kem_1024_keygen_rbg`] is a private key
/// imported into the module.
///
/// Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 1568 writable
/// bytes; `dk_out`, 3168 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with a seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-1024 key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the encapsulation key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_1024_expand_key(
    d_ptr: *const u8,
    z_ptr: *const u8,
    ek_out: *mut u8,
    dk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key(
            d_ptr,
            z_ptr,
            ek_out,
            dk_out,
            oxicrypt_module::Service::MlKem1024ExpandKey,
            oxicrypt_ml_kem::ml_kem_1024::expand_key,
        )
    })
}

/// ML-KEM-1024 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
/// §7.2), draws m from the caller's DRBG handle and encapsulates against
/// `ek`.
///
/// Buffers: `ek_ptr`, 1568 bytes; `ss_out`, 32 writable bytes; `ct_out`,
/// 1568 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
///   output or with the handle, or `ek` shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-1024 encapsulation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
///   drawn.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the shared secret already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_1024_encapsulate_rbg(
    ek_ptr: *const u8,
    rbg: *mut OxiDrbg,
    ss_out: *mut u8,
    ct_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `encapsulate_rbg`'s contract, which is
    // this function's.
    aes::code(unsafe {
        pq::encapsulate_rbg(
            ek_ptr,
            rbg,
            ss_out,
            ct_out,
            oxicrypt_module::Service::MlKem1024Encaps,
            oxicrypt_ml_kem::ml_kem_1024::encapsulate::<DrbgKind>,
        )
    })
}

/// ML-KEM-1024 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
/// §7.3) and decapsulates `ct` under it.
///
/// Buffers: `dk_ptr`, 3168 bytes; `ct_ptr`, 1568 bytes; `ss_out`, 32
/// writable bytes. A ciphertext that does not match `dk` is not an error:
/// implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
/// shared secret derived from `z` and `ct`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
/// range runs past the top of the address space,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// ML-KEM-1024 decapsulation, and `InvalidInput = 5` when `dk` fails the
/// §7.3 hash check. The shared secret is written only on success.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_1024_decapsulate(
    dk_ptr: *const u8,
    ct_ptr: *const u8,
    ss_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `decapsulate`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::decapsulate(
            dk_ptr,
            ct_ptr,
            ss_out,
            oxicrypt_module::Service::MlKem1024Decaps,
            oxicrypt_ml_kem::ml_kem_1024::decapsulate,
        )
    })
}

// ── ML-KEM-512 (FIPS 203) ────────────────────────────────────────

/// ML-KEM-512 key generation (FIPS 203 Algorithm 19): draws the seeds d
/// and z from the caller's DRBG handle, expands the key pair and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
/// is written.
///
/// Buffers: `ek_out`, 800 writable bytes; `dk_out`, 1632 writable bytes;
/// `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
/// to `seed_out`, d first, and [`oxi_ml_kem_512_expand_key`] reproduces
/// the pair from it; the seed computes the decapsulation key and needs the
/// same protection.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-512 key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_512_keygen_rbg(
    rbg: *mut OxiDrbg,
    ek_out: *mut u8,
    dk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_kem::ml_kem_512 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            ek_out,
            dk_out,
            seed_out,
            oxicrypt_module::Service::MlKem512Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-KEM-512 key expansion from a stored seed (FIPS 203 Algorithm 16),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
/// implicit-rejection seed; the two are not interchangeable. A seed that
/// did not come from [`oxi_ml_kem_512_keygen_rbg`] is a private key
/// imported into the module.
///
/// Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 800 writable
/// bytes; `dk_out`, 1632 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with a seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-512 key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the encapsulation key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_512_expand_key(
    d_ptr: *const u8,
    z_ptr: *const u8,
    ek_out: *mut u8,
    dk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key(
            d_ptr,
            z_ptr,
            ek_out,
            dk_out,
            oxicrypt_module::Service::MlKem512ExpandKey,
            oxicrypt_ml_kem::ml_kem_512::expand_key,
        )
    })
}

/// ML-KEM-512 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
/// §7.2), draws m from the caller's DRBG handle and encapsulates against
/// `ek`.
///
/// Buffers: `ek_ptr`, 800 bytes; `ss_out`, 32 writable bytes; `ct_out`,
/// 768 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
///   output or with the handle, or `ek` shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-512 encapsulation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
///   drawn.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the shared secret already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_512_encapsulate_rbg(
    ek_ptr: *const u8,
    rbg: *mut OxiDrbg,
    ss_out: *mut u8,
    ct_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `encapsulate_rbg`'s contract, which is
    // this function's.
    aes::code(unsafe {
        pq::encapsulate_rbg(
            ek_ptr,
            rbg,
            ss_out,
            ct_out,
            oxicrypt_module::Service::MlKem512Encaps,
            oxicrypt_ml_kem::ml_kem_512::encapsulate::<DrbgKind>,
        )
    })
}

/// ML-KEM-512 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
/// §7.3) and decapsulates `ct` under it.
///
/// Buffers: `dk_ptr`, 1632 bytes; `ct_ptr`, 768 bytes; `ss_out`, 32
/// writable bytes. A ciphertext that does not match `dk` is not an error:
/// implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
/// shared secret derived from `z` and `ct`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
/// range runs past the top of the address space,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// ML-KEM-512 decapsulation, and `InvalidInput = 5` when `dk` fails the
/// §7.3 hash check. The shared secret is written only on success.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_512_decapsulate(
    dk_ptr: *const u8,
    ct_ptr: *const u8,
    ss_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `decapsulate`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::decapsulate(
            dk_ptr,
            ct_ptr,
            ss_out,
            oxicrypt_module::Service::MlKem512Decaps,
            oxicrypt_ml_kem::ml_kem_512::decapsulate,
        )
    })
}

// ── ML-KEM-768 (FIPS 203) ────────────────────────────────────────

/// ML-KEM-768 key generation (FIPS 203 Algorithm 19): draws the seeds d
/// and z from the caller's DRBG handle, expands the key pair and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
/// is written.
///
/// Buffers: `ek_out`, 1184 writable bytes; `dk_out`, 2400 writable bytes;
/// `seed_out`, 64 writable bytes or NULL. With `seed_out` NULL the module
/// zeroizes d and z and returns only the pair. Otherwise `d ‖ z` is written
/// to `seed_out`, d first, and [`oxi_ml_kem_768_expand_key`] reproduces
/// the pair from it; the seed computes the decapsulation key and needs the
/// same protection.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `ek_out` or `dk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with another output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-768 key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused later copy
/// zeroes the outputs already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_768_keygen_rbg(
    rbg: *mut OxiDrbg,
    ek_out: *mut u8,
    dk_out: *mut u8,
    seed_out: *mut u8,
) -> c_int {
    use oxicrypt_ml_kem::ml_kem_768 as set;
    // SAFETY: every pointer meets `keygen_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_rbg(
            rbg,
            ek_out,
            dk_out,
            seed_out,
            oxicrypt_module::Service::MlKem768Keygen,
            set::keygen::<DrbgKind>,
            set::keygen_with_seed::<DrbgKind>,
        )
    })
}

/// ML-KEM-768 key expansion from a stored seed (FIPS 203 Algorithm 16),
/// with the pairwise consistency test run on the pair before anything is
/// written (FIPS 140-3 IG 10.3.A). `d` is the K-PKE seed and `z` the
/// implicit-rejection seed; the two are not interchangeable. A seed that
/// did not come from [`oxi_ml_kem_768_keygen_rbg`] is a private key
/// imported into the module.
///
/// Buffers: `d_ptr` and `z_ptr`, 32 bytes each; `ek_out`, 1184 writable
/// bytes; `dk_out`, 2400 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with a seed or with the
///   other output.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-768 key expansion.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the encapsulation key already copied.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_768_expand_key(
    d_ptr: *const u8,
    z_ptr: *const u8,
    ek_out: *mut u8,
    dk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `expand_key`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::expand_key(
            d_ptr,
            z_ptr,
            ek_out,
            dk_out,
            oxicrypt_module::Service::MlKem768ExpandKey,
            oxicrypt_ml_kem::ml_kem_768::expand_key,
        )
    })
}

/// ML-KEM-768 encapsulation (FIPS 203 Algorithm 20): checks `ek` (FIPS 203
/// §7.2), draws m from the caller's DRBG handle and encapsulates against
/// `ek`.
///
/// Buffers: `ek_ptr`, 1184 bytes; `ss_out`, 32 writable bytes; `ct_out`,
/// 1088 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when it is NULL,
///   `InvalidInput = 5` when its range runs past the top of the address
///   space.
/// - `InvalidInput = 5`: an output shares a byte with `ek`, with the other
///   output or with the handle, or `ek` shares a byte with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   ML-KEM-768 encapsulation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `InvalidInput = 5`: `ek` fails the §7.2 modulus check; nothing is
///   drawn.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation; `Busy = 32` when its reseed waits too long
///   on a seed path another thread holds; `EntropyUnavailable = 33` when
///   the entropy source fails during that reseed.
/// - `NotOperational = 1`: the module leaves the operational state before
///   the outputs are copied.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the shared secret already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_768_encapsulate_rbg(
    ek_ptr: *const u8,
    rbg: *mut OxiDrbg,
    ss_out: *mut u8,
    ct_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `encapsulate_rbg`'s contract, which is
    // this function's.
    aes::code(unsafe {
        pq::encapsulate_rbg(
            ek_ptr,
            rbg,
            ss_out,
            ct_out,
            oxicrypt_module::Service::MlKem768Encaps,
            oxicrypt_ml_kem::ml_kem_768::encapsulate::<DrbgKind>,
        )
    })
}

/// ML-KEM-768 decapsulation (FIPS 203 Algorithm 21): checks `dk` (FIPS 203
/// §7.3) and decapsulates `ct` under it.
///
/// Buffers: `dk_ptr`, 2400 bytes; `ct_ptr`, 1088 bytes; `ss_out`, 32
/// writable bytes. A ciphertext that does not match `dk` is not an error:
/// implicit rejection (FIPS 203 §6.3) returns `Ok = 0` with a pseudorandom
/// shared secret derived from `z` and `ct`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `InvalidInput = 5` when `ss_out` shares a byte with `dk` or `ct` or a
/// range runs past the top of the address space,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// ML-KEM-768 decapsulation, and `InvalidInput = 5` when `dk` fails the
/// §7.3 hash check. The shared secret is written only on success.
///
/// # Safety
///
/// Every non-NULL buffer must be valid for its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ml_kem_768_decapsulate(
    dk_ptr: *const u8,
    ct_ptr: *const u8,
    ss_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `decapsulate`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::decapsulate(
            dk_ptr,
            ct_ptr,
            ss_out,
            oxicrypt_module::Service::MlKem768Decaps,
            oxicrypt_ml_kem::ml_kem_768::decapsulate,
        )
    })
}

// ── SLH-DSA key generation from a DRBG handle (FIPS 205) ─────────

/// SLH-DSA-SHA2-128s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2128sKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_128s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHA2-128f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2128fKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_128f::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHA2-192s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2192sKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_192s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHA2-192f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2192fKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_192f::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHA2-256s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2256sKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_256s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHA2-256f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaSha2256fKeygen,
            oxicrypt_slh_dsa::slh_dsa_sha2_256f::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-128s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake128sKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_128s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-128f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 16 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 32 writable bytes; `sk_out`, 64 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31` is not returned: it would need a DRBG below 128
///   bits of security strength, and no `OxiDrbg` is.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake128fKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_128f::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-192s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake192sKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_192s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-192f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 24 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 48 writable bytes; `sk_out`, 96 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 192 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake192fKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_192f::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-256s key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256s key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256s_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake256sKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_256s::keygen::<DrbgKind>,
        )
    })
}

/// SLH-DSA-SHAKE-256f key generation (FIPS 205 §10.1 Algorithm 21): draws
/// `SK.seed`, `SK.prf` and `PK.seed` from the caller's DRBG handle as three
/// requests of 32 bytes each, builds the pair with Algorithm 18 and runs the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written. The private key holds the three seeds; no other seed is output.
///
/// Buffers: `pk_out`, 64 writable bytes; `sk_out`, 128 writable bytes.
///
/// Returns `Ok = 0` on success, otherwise the first of, in this order:
/// - Each pointer, in parameter order: `NullPointer = 10` when `rbg`,
///   `pk_out` or `sk_out` is NULL, `InvalidInput = 5` when a range runs
///   past the top of the address space.
/// - `InvalidInput = 5`: an output shares a byte with the other output or
///   with the handle.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256f key generation, or the handle's DRBG.
/// - `InvalidInput = 5`: the handle was instantiated by another process, or
///   was in use by a thread of another process at a `fork`.
/// - `Busy = 32`: the handle is in use by another call.
/// - `RbgTooWeak = 31`: the DRBG's security strength is below 256 bits;
///   nothing is drawn.
/// - The DRBG's codes: `Uninstantiated = 8` for a handle with
///   no current instantiation;
///   `Busy = 32` when its reseed waits too long on a seed
///   path another thread holds; `EntropyUnavailable = 33` when the entropy
///   source fails during that reseed, which puts the module in its error
///   state; `NotOperational = 1` when the module leaves the operational
///   state during the call.
/// - `ConditionalTestFailed = 3`: the pairwise consistency test failed.
///   The module has entered its error state.
///
/// On a failure nothing is written, except that a refused second copy
/// zeroes the public key already copied.
///
/// # Safety
///
/// `rbg` must be NULL or a live handle from a `_new_rbg` function, and
/// every non-NULL buffer valid for writes of its stated length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256f_keygen_rbg(
    rbg: *mut OxiDrbg,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    // SAFETY: every pointer meets `keygen_pair_rbg`'s contract, which is this
    // function's.
    aes::code(unsafe {
        pq::keygen_pair_rbg(
            rbg,
            pk_out,
            sk_out,
            oxicrypt_module::Service::SlhDsaShake256fKeygen,
            oxicrypt_slh_dsa::slh_dsa_shake_256f::keygen::<DrbgKind>,
        )
    })
}

// ── SLH-DSA-SHA2-256s (FIPS 205) ─────────────────────────────────

/// Generate an SLH-DSA-SHA2-256s key pair from a 96-byte
/// caller-supplied seed (FIPS 205 §9.1 Algorithm 18), and run the
/// pairwise consistency test on it (FIPS 140-3 IG 10.3.A) before anything
/// is written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_256s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Reads exactly 96 bytes from `xi_ptr`, internally framed as
/// `SK.seed ‖ SK.prf ‖ PK.seed`. Writes the 64-byte public key
/// into `pk_out` and the 128-byte secret key into `sk_out`. The three
/// 32-byte components have distinct roles and are not interchangeable:
/// SK.seed derives the secret values, SK.prf keys the message
/// randomizer, and PK.seed separates the hash calls of one key pair
/// from another's (FIPS 205 §9.1).
///
/// Returns `OxiResult::Ok = 0` on success, `NullPointer = 10` for a NULL
/// pointer, `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-256s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
/// `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_256s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 64 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..64]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 128 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 64 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 64) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-256s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 29 792-byte signature into
/// `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 29 792 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 128) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_256s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 29_792 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..29_792]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-256s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 29 792 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 29 792 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 29_792) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_256s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── SLH-DSA — the other SHA-2 parameter sets (FIPS 205) ──────────

/// Generate an SLH-DSA-SHA2-128s key pair from a 48-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16;
/// pk=32, sk=64), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_128s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-128s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
/// `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_128s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 32 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..32]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 64 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 32 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 32) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-128s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 7 856-byte signature into
/// `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 7 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_128s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 7_856 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..7_856]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-128s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 7 856 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 7 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 7_856) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_128s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHA2-128f key pair from a 48-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16,
/// fast variant; pk=32, sk=64), and run the pairwise consistency test on it
/// (FIPS 140-3 IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_128f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-128f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
/// `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_128f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 32 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..32]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 64 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 32 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 32) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-128f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 17 088-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 17 088 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_128f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 17_088 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..17_088]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-128f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 17 088 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-128f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 17 088 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_128f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 17_088) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_128f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHA2-192s key pair from a 72-byte caller-supplied
/// seed (FIPS 205 §9.1 Algorithm 18; n=24), and run the pairwise
/// consistency test on it (FIPS 140-3 IG 10.3.A) before anything is
/// written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_192s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Reads 72 bytes from `xi_ptr` (`SK.seed ‖ SK.prf ‖ PK.seed`,
/// 3 × 24 bytes). Writes the 48-byte pk into `pk_out` and the
/// 96-byte sk into `sk_out`.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-192s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
/// `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 72) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_192s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 48 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..48]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 96 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 48 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 48) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-192s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 16 224-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 16 224 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_192s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 16_224 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..16_224]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-192s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 16 224 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 16 224 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 16_224) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_192s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHA2-192f key pair from a 72-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24,
/// fast variant), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_192f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-192f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
/// `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 72) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_192f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 48 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..48]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 96 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 48 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 48) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-192f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 35 664-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 35 664 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_192f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 35_664 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..35_664]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-192f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 35 664 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-192f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 35 664 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_192f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 35_664) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_192f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHA2-256f key pair from a 96-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32,
/// fast variant), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_sha2_256f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHA2-256f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
/// `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_sha2_256f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 64 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..64]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 128 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 64 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 64) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHA2-256f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 49 856-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 49 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 128) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_sha2_256f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 49_856 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..49_856]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHA2-256f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 49 856 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHA2-256f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 49 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_sha2_256f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 49_856) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_sha2_256f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── SLH-DSA — the SHAKE parameter sets (FIPS 205) ────────────────

/// Generate an SLH-DSA-SHAKE-128s key pair from a 48-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16),
/// and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
/// before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_128s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 48 bytes; `pk_out`, 32 writable bytes; `sk_out`, 64
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-128s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
/// `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_128s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 32 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..32]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 64 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 32 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 32) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-128s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 7 856-byte signature into
/// `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 7 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_128s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 7_856 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..7_856]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-128s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 7 856 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 7 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 7_856) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_128s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHAKE-128f key pair from a 48-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=16,
/// fast variant), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_128f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 48 bytes; `pk_out`, 32 writable bytes; `sk_out`, 64
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-128f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 48 bytes,
/// `pk_out` for writes of 32 bytes and `sk_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_128f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 32 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..32]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 64 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 32 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 32) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-128f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 64 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 17 088-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 17 088 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_128f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 17_088 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..17_088]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-128f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 32 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 17 088 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-128f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 32 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 17 088 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_128f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 32) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 17_088) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_128f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHAKE-192s key pair from a 72-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24),
/// and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
/// before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_192s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-192s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
/// `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 72) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_192s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 48 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..48]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 96 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 48 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 48) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-192s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 16 224-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 16 224 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_192s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 16_224 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..16_224]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-192s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 16 224 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 16 224 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 16_224) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_192s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHAKE-192f key pair from a 72-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=24,
/// fast variant), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_192f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 72 bytes; `pk_out`, 48 writable bytes; `sk_out`, 96
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-192f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 72 bytes,
/// `pk_out` for writes of 48 bytes and `sk_out` for writes of 96 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 72) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_192f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 48 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..48]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 96 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 48 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 48) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-192f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 96 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 35 664-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 96 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 35 664 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_192f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 35_664 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..35_664]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-192f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 48 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 35 664 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-192f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 35 664 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_192f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 48) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 35_664) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_192f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHAKE-256s key pair from a 96-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32),
/// and run the pairwise consistency test on it (FIPS 140-3 IG 10.3.A)
/// before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_256s_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-256s key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
/// `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256s_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_256s::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 64 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..64]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 128 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 64 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 64) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-256s (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 29 792-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256s signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 29 792 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256s_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 128) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_256s::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 29_792 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..29_792]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-256s signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 29 792 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256s verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 29 792 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256s_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 29_792) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_256s::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Generate an SLH-DSA-SHAKE-256f key pair from a 96-byte caller-supplied
/// seed `SK.seed ‖ SK.prf ‖ PK.seed` (FIPS 205 §9.1 Algorithm 18; n=32,
/// fast variant), and run the pairwise consistency test on it (FIPS 140-3
/// IG 10.3.A) before anything is written.
///
/// Deprecated: use [`oxi_slh_dsa_shake_256f_keygen_rbg`], which draws the
/// seeds inside the module (FIPS 205 §10.1 Algorithm 21). FIPS 205 §9
/// requires the module to generate the seeds, so this function is not the
/// approved key generation service. It is removed at ABI 5, the next ABI
/// number.
///
/// Buffers: `xi_ptr`, 96 bytes; `pk_out`, 64 writable bytes; `sk_out`, 128
/// writable bytes.
///
/// Returns `Ok = 0` on success, `NullPointer = 10` for a NULL pointer,
/// `NotOperational = 1` when the module is not operational,
/// `AlgorithmRestricted = 6` when the active profile does not admit
/// SLH-DSA-SHAKE-256f key generation, and `ConditionalTestFailed = 3` when
/// the pairwise consistency test fails, which puts the module in its error
/// state. On a failure nothing is written, except that a refused second
/// copy zeroes the public key already copied.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `xi_ptr` for reads of 96 bytes,
/// `pk_out` for writes of 64 bytes and `sk_out` for writes of 128 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256f_keygen(
    xi_ptr: *const u8,
    pk_out: *mut u8,
    sk_out: *mut u8,
) -> c_int {
    let xi = match unsafe { slice_from_raw(xi_ptr, 96) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if pk_out.is_null() || sk_out.is_null() {
        return R::NullPointer as c_int;
    }
    #[allow(deprecated)]
    let (pk, sk) = match oxicrypt_slh_dsa::slh_dsa_shake_256f::keygen_from_seed(xi) {
        Ok((pk, sk)) => (pk, oxicrypt_zeroize::Zeroizing::new(sk)),
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `pk_out` is valid for writes of 64 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(pk_out, &pk[..64]) } {
        return e as c_int;
    }
    // SAFETY: `sk_out` is valid for writes of 128 bytes by contract,
    // and the local `sk` does not overlap it.
    if let Err(e) = unsafe { write_out(sk_out, sk.as_slice()) } {
        // SAFETY: `pk_out` is valid for writes of 64 bytes by contract;
        // the output already written there does not survive the failure.
        unsafe { zero_out(pk_out, 64) };
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign a message with SLH-DSA-SHAKE-256f (FIPS 205 §10.2.1 Algorithm 22,
/// external `slh_sign`).
///
/// Reads exactly 128 bytes from `sk_ptr`, `msg_len` bytes from `msg_ptr`,
/// and `ctx_len` bytes from `ctx_ptr`. Writes the 49 856-byte signature
/// into `sig_out`. Pass `ctx_len = 0` (with any `ctx_ptr`) for the empty
/// context.
///
/// Signing is the deterministic variant (opt_rand = PK.seed in FIPS 205
/// Algorithm 19, `slh_sign_internal`): the same `(sk, msg, ctx)` gives the
/// same signature on every call.
///
/// Returns `Ok = 0` on success, otherwise:
/// - `NullPointer = 10`: `sk_ptr` or `sig_out` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`, or
///   `ctx_len` exceeds 255 (FIPS 205 §10.2.1).
/// - `NotOperational = 1`: the module is not operational, or leaves the
///   operational state before the signature is copied out.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256f signing.
///
/// The signature is written only on success.
///
/// # Safety
///
/// Each non-NULL pointer must be valid: `sk_ptr` for reads of 128 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes, and `sig_out`
/// for writes of 49 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256f_sign(
    sk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_out: *mut u8,
) -> c_int {
    let sk = match unsafe { slice_from_raw(sk_ptr, 128) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let sig = match oxicrypt_slh_dsa::slh_dsa_shake_256f::sign(sk, msg, ctx) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 49_856 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..49_856]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Verify an SLH-DSA-SHAKE-256f signature (FIPS 205 §10.3 Algorithm 24,
/// external `slh_verify`).
///
/// Reads exactly 64 bytes from `pk_ptr`, `msg_len` bytes from `msg_ptr`,
/// `ctx_len` bytes from `ctx_ptr`, and 49 856 bytes from `sig_ptr`. Pass
/// `ctx_len = 0` for the empty context.
///
/// Returns `Ok = 0` for a valid signature, otherwise:
/// - `NullPointer = 10`: `pk_ptr` or `sig_ptr` is NULL, or `msg_ptr` or
///   `ctx_ptr` is NULL with a non-zero length.
/// - `InvalidInput = 5`: `msg_len` or `ctx_len` exceeds `PTRDIFF_MAX`.
/// - `NotOperational = 1`: the module is not operational.
/// - `AlgorithmRestricted = 6`: the active profile does not admit
///   SLH-DSA-SHAKE-256f verification.
/// - `TagMismatch = 22`: the signature does not verify, or `ctx_len`
///   exceeds 255 (FIPS 205 §10.3).
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 64 bytes,
/// `msg_ptr` of `msg_len` bytes, `ctx_ptr` of `ctx_len` bytes and `sig_ptr`
/// of 49 856 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_slh_dsa_shake_256f_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    ctx_ptr: *const u8,
    ctx_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, 64) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let ctx = match unsafe { slice_from_raw(ctx_ptr, ctx_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, 49_856) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_slh_dsa::slh_dsa_shake_256f::verify(pk, msg, ctx, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── LMS / XMSS — SP 800-208 stateful hash-based signatures ──────
//
// Verification only: SP 800-208 §8.1 confines key generation and
// signing to hardware modules.

/// Length of an LMS public key with M = 32, in bytes (56), as `oxi_lms_verify` takes.
pub const OXI_LMS_PUBLIC_KEY_LEN: usize = 56;

/// Length of an LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4 signature in bytes (2508), as
/// `oxi_lms_verify` takes.
pub const OXI_LMS_SIGNATURE_LEN: usize = 2508;

/// Length of an XMSS-SHA2_10_256 public key in bytes (68).
pub const OXI_XMSS_PUBLIC_KEY_LEN: usize = 68;

/// Length of an XMSS-SHA2_10_256 signature in bytes (2500).
pub const OXI_XMSS_SIGNATURE_LEN: usize = 2500;

/// Verify an LMS signature under LMS_SHA256_M32_H10 / LMOTS_SHA256_N32_W4
/// (SP 800-208 §4.1). [`oxi_lms_verify_any`] takes any of the 80 pairs.
///
/// Reads the 56-byte public key from `pk_ptr`, `msg_len` bytes from
/// `msg_ptr`, and the 2508-byte signature from `sig_ptr`.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::TagMismatch = 22` for any verification failure
/// (a malformed key or signature included), `NullPointer = 10` if `pk_ptr`
/// or `sig_ptr` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
/// `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the set.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe { slice_from_raw(pk_ptr, OXI_LMS_PUBLIC_KEY_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe { slice_from_raw(sig_ptr, OXI_LMS_SIGNATURE_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; OXI_LMS_PUBLIC_KEY_LEN]>::try_from(pk_slice) else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; OXI_LMS_SIGNATURE_LEN]>::try_from(sig_slice) else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h10_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature under whichever of the 80 SP 800-208
/// §4.1–§4.4 parameter pairs its public key names.
///
/// Reads the LMS and LM-OTS typecodes from the first 8 bytes of the
/// `pk_len`-byte public key and verifies under the pair they name.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::InvalidInput = 5` when the input names no pair (fewer than
/// 8 public-key bytes, a typecode pair outside the 80, or a `pk_len` or
/// `sig_len` that is not the named pair's), `OxiResult::TagMismatch = 22`
/// when the named pair's verifier rejects the signature,
/// `NullPointer = 10` if a pointer is NULL with a non-zero length,
/// `InvalidInput = 5` also if a length exceeds `PTRDIFF_MAX`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the
/// named pair.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of `pk_len`
/// bytes, `msg_ptr` of `msg_len` bytes and `sig_ptr` of `sig_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_verify_any(
    pk_ptr: *const u8,
    pk_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> c_int {
    let pk = match unsafe { slice_from_raw(pk_ptr, pk_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig = match unsafe { slice_from_raw(sig_ptr, sig_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    match oxicrypt_lms::verify_any(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_lms::VerifyAnyError::Unroutable) => R::InvalidInput as c_int,
        Err(oxicrypt_lms::VerifyAnyError::VerificationFailed) => R::TagMismatch as c_int,
        Err(oxicrypt_lms::VerifyAnyError::Module(e)) => R::from(e) as c_int,
    }
}

// ── SHA-256 / M=32 family (SP 800-208 §4.1) — 20 pairs, verify only ──

/// Verify an LMS signature for the SHA-256 M=32 H=5 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 8684-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8684 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h5_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h5_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h5_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h5_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=5 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4460-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4460 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h5_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h5_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h5_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h5_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=5 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2348-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2348 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h5_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h5_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h5_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h5_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=5 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1292-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1292 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h5_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h5_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h5_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h5_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h5_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=10 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 8844-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8844 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h10_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h10_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h10_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h10_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=10 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4620-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4620 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h10_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h10_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h10_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h10_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=10 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2508-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h10_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h10_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h10_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h10_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=10 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1452-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1452 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h10_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h10_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h10_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h10_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h10_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=15 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9004-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9004 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h15_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h15_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h15_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h15_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=15 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4780-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4780 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h15_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h15_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h15_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h15_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=15 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2668-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2668 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h15_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h15_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h15_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h15_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=15 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1612-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1612 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h15_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h15_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h15_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h15_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h15_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=20 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9164-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9164 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h20_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h20_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h20_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h20_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=20 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4940-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4940 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h20_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h20_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h20_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h20_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=20 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2828-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2828 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h20_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h20_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h20_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h20_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=20 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1772-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1772 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h20_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h20_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h20_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h20_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h20_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=25 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9324-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9324 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h25_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h25_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h25_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h25_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=25 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 5100-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5100 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h25_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h25_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h25_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h25_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=25 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2988-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2988 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h25_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h25_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h25_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h25_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=32 H=25 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1932-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.1.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1932 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m32_h25_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m32_h25_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m32_h25_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m32_h25_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m32_h25_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── SHA-256 / M=24 family (SP 800-208 §4.2) — 20 pairs, verify only ──

/// Verify an LMS signature for the SHA-256 M=24 H=5 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 4956-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4956 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h5_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h5_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h5_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h5_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=5 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2580-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2580 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h5_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h5_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h5_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h5_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=5 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1380-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1380 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h5_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h5_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h5_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h5_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=5 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 780-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 780 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h5_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h5_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h5_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h5_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h5_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=10 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5076-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5076 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h10_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h10_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h10_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h10_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=10 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2700-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2700 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h10_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h10_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h10_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h10_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=10 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1500-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1500 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h10_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h10_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h10_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h10_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=10 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 900-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 900 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h10_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h10_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h10_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h10_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h10_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=15 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5196-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5196 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h15_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h15_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h15_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h15_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=15 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2820-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2820 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h15_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h15_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h15_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h15_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=15 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1620-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1620 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h15_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h15_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h15_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h15_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=15 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1020-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1020 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h15_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h15_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h15_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h15_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h15_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=20 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5316-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5316 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h20_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h20_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h20_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h20_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=20 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2940-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2940 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h20_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h20_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h20_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h20_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=20 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1740-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1740 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h20_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h20_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h20_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h20_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=20 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1140-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1140 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h20_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h20_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h20_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h20_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h20_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=25 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5436-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5436 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h25_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h25_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h25_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h25_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=25 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 3060-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 3060 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h25_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h25_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h25_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h25_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=25 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1860-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1860 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h25_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h25_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h25_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h25_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHA-256 M=24 H=25 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1260-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.2.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1260 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_sha256_m24_h25_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_sha256_m24_h25_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_sha256_m24_h25_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_sha256_m24_h25_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_sha256_m24_h25_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── SHAKE-256 / M=32 family (SP 800-208 §4.3) — 20 pairs, verify only ──

/// Verify an LMS signature for the SHAKE-256 M=32 H=5 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 8684-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8684 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h5_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h5_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h5_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h5_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=5 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4460-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4460 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h5_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h5_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h5_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h5_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=5 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2348-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2348 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h5_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h5_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h5_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h5_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=5 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1292-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1292 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h5_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h5_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h5_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h5_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h5_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=10 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 8844-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 8844 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h10_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h10_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h10_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h10_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=10 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4620-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4620 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h10_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h10_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h10_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h10_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=10 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2508-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2508 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h10_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h10_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h10_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h10_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=10 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1452-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1452 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h10_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h10_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h10_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h10_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h10_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=15 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9004-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9004 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h15_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h15_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h15_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h15_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=15 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4780-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4780 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h15_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h15_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h15_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h15_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=15 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2668-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2668 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h15_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h15_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h15_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h15_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=15 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1612-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1612 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h15_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h15_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h15_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h15_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h15_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=20 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9164-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9164 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h20_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h20_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h20_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h20_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=20 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 4940-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4940 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h20_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h20_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h20_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h20_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=20 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2828-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2828 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h20_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h20_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h20_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h20_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=20 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1772-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1772 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h20_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h20_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h20_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h20_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h20_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=25 W=1 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 9324-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 9324 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h25_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h25_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h25_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h25_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=25 W=2 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 5100-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5100 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h25_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h25_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h25_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h25_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=25 W=4 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 2988-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2988 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h25_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h25_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h25_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h25_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=32 H=25 W=8 variant.
///
/// Reads 56-byte pk, `msg_len`-byte message, and
/// 1932-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.3.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 56 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1932 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m32_h25_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m32_h25_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m32_h25_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m32_h25_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m32_h25_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── SHAKE-256 / M=24 family (SP 800-208 §4.4) — 20 pairs, verify only ──

/// Verify an LMS signature for the SHAKE-256 M=24 H=5 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 4956-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 4956 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h5_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h5_w1::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h5_w1::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h5_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=5 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2580-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2580 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h5_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h5_w2::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h5_w2::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h5_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=5 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1380-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1380 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h5_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h5_w4::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h5_w4::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h5_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=5 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 780-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 780 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h5_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe {
        slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h5_w8::PUBLIC_KEY_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe {
        slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h5_w8::SIGNATURE_LEN)
    } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h5_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h5_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=10 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5076-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5076 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h10_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h10_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h10_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h10_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=10 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2700-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2700 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h10_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h10_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h10_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h10_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=10 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1500-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1500 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h10_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h10_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h10_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h10_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=10 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 900-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 900 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h10_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h10_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h10_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h10_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h10_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=15 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5196-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5196 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h15_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h15_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h15_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h15_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=15 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2820-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2820 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h15_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h15_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h15_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h15_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=15 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1620-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1620 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h15_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h15_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h15_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h15_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=15 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1020-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1020 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h15_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h15_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h15_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h15_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h15_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=20 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5316-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5316 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h20_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h20_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h20_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h20_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=20 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 2940-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2940 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h20_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h20_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h20_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h20_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=20 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1740-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1740 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h20_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h20_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h20_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h20_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=20 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1140-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1140 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h20_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h20_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h20_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h20_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h20_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=25 W=1 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 5436-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 5436 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h25_w1_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h25_w1::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h25_w1::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w1::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w1::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h25_w1::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=25 W=2 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 3060-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 3060 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h25_w2_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h25_w2::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h25_w2::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w2::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w2::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h25_w2::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=25 W=4 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1860-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1860 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h25_w4_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h25_w4::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h25_w4::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w4::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w4::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h25_w4::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an LMS signature for the SHAKE-256 M=24 H=25 W=8 variant.
///
/// Reads 48-byte pk, `msg_len`-byte message, and
/// 1260-byte signature. Returns `Ok=0` for a valid signature,
/// `TagMismatch=22` on any verification failure, a malformed key or
/// signature included, `NullPointer=10` if `pk_ptr` or `sig_ptr` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`, `InvalidInput=5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, `NotOperational=1` when the module is
/// not operational, or `AlgorithmRestricted=6` when the active profile does
/// not admit the set.
/// Spec: SP 800-208 §4.4.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 48 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 1260 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_lms_shake_m24_h25_w8_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice =
        match unsafe { slice_from_raw(pk_ptr, oxicrypt_lms::lms_shake_m24_h25_w8::PUBLIC_KEY_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice =
        match unsafe { slice_from_raw(sig_ptr, oxicrypt_lms::lms_shake_m24_h25_w8::SIGNATURE_LEN) }
        {
            Ok(s) => s,
            Err(e) => return e,
        };
    let Ok(pk) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w8::PUBLIC_KEY_LEN]>::try_from(pk_slice)
    else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; oxicrypt_lms::lms_shake_m24_h25_w8::SIGNATURE_LEN]>::try_from(sig_slice)
    else {
        return R::Internal as c_int;
    };
    match oxicrypt_lms::lms_shake_m24_h25_w8::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// Verify an XMSS signature under XMSS-SHA2_10_256 (SP 800-208,
/// RFC 8391).
///
/// Reads the 68-byte public key from `pk_ptr`, `msg_len` bytes from
/// `msg_ptr`, and the 2500-byte signature from `sig_ptr`.
///
/// Returns `OxiResult::Ok = 0` for a valid signature,
/// `OxiResult::TagMismatch = 22` for any verification failure
/// (a malformed key or signature included), `NullPointer = 10` if `pk_ptr`
/// or `sig_ptr` is NULL or `msg_ptr` is NULL with a non-zero `msg_len`,
/// `InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX`,
/// `NotOperational = 1` when the module is not operational, or
/// `AlgorithmRestricted = 6` when the active profile does not admit the set.
///
/// # Safety
///
/// Each non-NULL pointer must be valid for reads: `pk_ptr` of 68 bytes,
/// `msg_ptr` of `msg_len` bytes and `sig_ptr` of 2500 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_xmss_verify(
    pk_ptr: *const u8,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    let pk_slice = match unsafe { slice_from_raw(pk_ptr, OXI_XMSS_PUBLIC_KEY_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let sig_slice = match unsafe { slice_from_raw(sig_ptr, OXI_XMSS_SIGNATURE_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Ok(pk) = <&[u8; OXI_XMSS_PUBLIC_KEY_LEN]>::try_from(pk_slice) else {
        return R::Internal as c_int;
    };
    let Ok(sig) = <&[u8; OXI_XMSS_SIGNATURE_LEN]>::try_from(sig_slice) else {
        return R::Internal as c_int;
    };
    match oxicrypt_xmss::verify(pk, msg, sig) {
        Ok(()) => R::Ok as c_int,
        Err(oxicrypt_module::Error::InvalidInput) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

// ── ECDSA private-key handles (FIPS 186-5 §A.2.2, IG 10.3.A) ─────
//
// `_new_generate` is the only constructor, so every handle holds a key
// that passed its pairwise consistency test.

/// Opaque ECDSA P-256 private-key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// cbindgen:opaque
pub struct OxiEcdsaP256PrivateKey {
    inner: OxiHandle<oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey>,
}

impl OxiEcdsaP256PrivateKey {
    /// Returns `None` only for a finalised handle, and this handle has no
    /// `_finalize` entry point, only `_free` via Drop.
    pub(crate) fn inner_ref(&self) -> Option<&oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey> {
        self.inner.as_ref()
    }
}

/// Opaque ECDSA P-384 private-key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// cbindgen:opaque
pub struct OxiEcdsaP384PrivateKey {
    inner: OxiHandle<oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey>,
}

impl OxiEcdsaP384PrivateKey {
    pub(crate) fn inner_ref(&self) -> Option<&oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey> {
        self.inner.as_ref()
    }
}

// ── ECDSA P-256 private key ──────────────────────────────────────

/// Allocate a new ECDSA P-256 private-key handle, generating its
/// private scalar via the FIPS 186-5 §A.2.2 rejection sampler on
/// `drbg`, deriving its public key, and running the IG 10.3.A
/// pairwise consistency test against a fixed probe message before
/// returning.
///
/// On success, writes a heap-allocated handle pointer through
/// `out_key` and returns `OxiResult::Ok = 0`. The caller owns the
/// handle and MUST release it with
/// [`oxi_ecdsa_p256_private_key_free`].
///
/// Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
/// `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
/// another process and `Uninstantiated = 8` for one with no
/// current instantiation, both checked before the module state;
/// `NotOperational = 1` when the module is not operational;
/// `AlgorithmRestricted = 6` when the active
/// profile does not admit ECDSA P-256 key generation; the DRBG's codes
/// when it produces no output (`Busy = 32`, `EntropyUnavailable = 33`,
/// `NotOperational = 1`); `RbgOutputRejected = 35` when the scalar
/// sampler has rejected 64 draws; and `ConditionalTestFailed = 3` when the
/// pairwise consistency test fails, after which the module is in its
/// error state. On any failure `*out_key` is unchanged.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. `out_key` must be NULL or valid for the
/// write of one `*mut OxiEcdsaP256PrivateKey`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_private_key_new_generate(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    out_key: *mut *mut OxiEcdsaP256PrivateKey,
) -> c_int {
    if drbg.is_null() || out_key.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let key = match oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey::generate(drbg_ref) {
        Ok(k) => k,
        Err(e) => return R::from(e) as c_int,
    };
    let boxed = Box::new(OxiEcdsaP256PrivateKey {
        inner: OxiHandle::new(key),
    });
    // SAFETY: `out_key` is non-NULL here and valid for the write by contract.
    unsafe { *out_key = Box::into_raw(boxed) };
    R::Ok as c_int
}

/// Free an ECDSA P-256 private-key handle. NULL-safe.
///
/// After this call the caller's pointer is dangling; the caller
/// SHOULD set their pointer to NULL to avoid use-after-free.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by
/// [`oxi_ecdsa_p256_private_key_new_generate`] that has not yet
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_private_key_free(key: *mut OxiEcdsaP256PrivateKey) {
    if key.is_null() {
        return;
    }
    // SAFETY: `key` is non-NULL here and by contract the `Box` that the
    // constructor made into a pointer, released once.
    drop(unsafe { Box::from_raw(key) });
}

/// Copy the uncompressed SEC1 public key (`0x04 || X(32) || Y(32)`,
/// 65 bytes) from an ECDSA P-256 private-key handle into the caller
/// buffer.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle from
/// [`oxi_ecdsa_p256_private_key_new_generate`]. `public_key_out` must be
/// NULL or valid for writes of 65 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_private_key_public_key(
    key: *const OxiEcdsaP256PrivateKey,
    public_key_out: *mut u8,
) -> c_int {
    if key.is_null() || public_key_out.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `key` is non-NULL here and a live handle by contract, and this
    // function only reads it.
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let pk = match key_ref.public_key() {
        Ok(v) => v,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: `public_key_out` is valid for writes of 65 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(public_key_out, &pk[..65]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with ECDSA P-256 + SHA-256 under the private-key
/// handle, sampling a fresh per-signature nonce `k` from `drbg` via
/// the FIPS 186-5 §A.3.2 rejection sampler. If the sampled `k`
/// produces `r == 0` or `s == 0` (mathematically possible but
/// astronomically unlikely; on the order of `2^(-256)` per draw),
/// the call draws a fresh `k`, for at most 8 draws in all, before
/// returning `OxiResult::InvalidInput = 5`. The bound and the result
/// code are unproven: no test reaches them.
///
/// On success, writes 64 bytes (`r(32) || s(32)`) into `sig_out`.
///
/// Returns `OxiResult::NullPointer = 10` if `key`, `drbg` or `sig_out` is
/// NULL, or `msg_ptr` is NULL with a non-zero `msg_len`. Returns
/// `OxiResult::InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX` or 8
/// draws of `k` give no non-zero `(r, s)`, and
/// `OxiResult::RbgOutputRejected = 35` if the nonce sampler has rejected 64
/// outputs of the DRBG for one `k`. Returns the DRBG's codes
/// when it produces no output during nonce sampling: `Busy = 32` when its
/// reseed waits too long on a seed path another thread holds;
/// `EntropyUnavailable = 33` when the entropy source fails during that
/// reseed, which puts the module in its error state; `NotOperational = 1`
/// when the module leaves the operational state during the call. Returns
/// `OxiResult::NotOperational = 1` if the FIPS module is not in the
/// `Operational` state. Returns `OxiResult::AlgorithmRestricted = 6`
/// if the active profile does not admit ECDSA P-256 signing.
///
/// Returns `OxiResult::Uninstantiated = 8` if the DRBG handle has no
/// current instantiation, and `OxiResult::InvalidInput = 5` if it was
/// instantiated by another process; both are checked before the module state.
///
/// # Safety
///
/// `key` must be NULL or a live handle from
/// [`oxi_ecdsa_p256_private_key_new_generate`]. `drbg` must be NULL or a
/// live handle from [`oxi_hmac_drbg_sha256_new`]; the caller MUST serialise
/// concurrent calls on the same `drbg` pointer, because every call mutates
/// the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
/// `msg_len` bytes, and a non-NULL `sig_out` for writes of 64 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p256_private_key_sign_sha256(
    key: *const OxiEcdsaP256PrivateKey,
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || drbg.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `msg_ptr` is valid for reads of `msg_len` bytes by contract,
    // and the slice is not used after this call.
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: `key` is non-NULL here and a live handle by contract, and
    // signing only reads it.
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let sig = match key_ref.sign_sha256(drbg_ref, msg) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 64 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..64]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

// ── ECDSA P-384 private key ──────────────────────────────────────

/// Allocate a new ECDSA P-384 private-key handle, generating its
/// private scalar via the FIPS 186-5 §A.2.2 rejection sampler on
/// `drbg`, deriving its public key, and running the IG 10.3.A
/// pairwise consistency test before returning.
///
/// On success, writes a heap-allocated handle pointer through `out_key`
/// and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
/// release it with [`oxi_ecdsa_p384_private_key_free`].
///
/// Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
/// `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
/// another process and `Uninstantiated = 8` for one with no
/// current instantiation, both checked before the module state;
/// `NotOperational = 1` when the module is not operational;
/// `AlgorithmRestricted = 6` when the active
/// profile does not admit ECDSA P-384 key generation; the DRBG's codes
/// when it produces no output (`Busy = 32`, `EntropyUnavailable = 33`,
/// `NotOperational = 1`); `RbgOutputRejected = 35` when the scalar
/// sampler has rejected 64 draws; and `ConditionalTestFailed = 3` when the
/// pairwise consistency test fails, after which the module is in its
/// error state. On any failure `*out_key` is unchanged.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. `out_key` must be NULL or valid for the
/// write of one `*mut OxiEcdsaP384PrivateKey`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_private_key_new_generate(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    out_key: *mut *mut OxiEcdsaP384PrivateKey,
) -> c_int {
    if drbg.is_null() || out_key.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let key = match oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey::generate(drbg_ref) {
        Ok(k) => k,
        Err(e) => return R::from(e) as c_int,
    };
    let boxed = Box::new(OxiEcdsaP384PrivateKey {
        inner: OxiHandle::new(key),
    });
    // SAFETY: `out_key` is non-NULL here and valid for the write by contract.
    unsafe { *out_key = Box::into_raw(boxed) };
    R::Ok as c_int
}

/// Free an ECDSA P-384 private-key handle. NULL-safe.
///
/// After this call the caller's pointer is dangling; the caller
/// SHOULD set their pointer to NULL to avoid use-after-free.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by
/// [`oxi_ecdsa_p384_private_key_new_generate`] that has not yet
/// been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_private_key_free(key: *mut OxiEcdsaP384PrivateKey) {
    if key.is_null() {
        return;
    }
    // SAFETY: `key` is non-NULL here and by contract the `Box` that the
    // constructor made into a pointer, released once.
    drop(unsafe { Box::from_raw(key) });
}

/// Copy the uncompressed SEC1 public key (`0x04 || X(48) || Y(48)`,
/// 97 bytes) from an ECDSA P-384 private-key handle into the caller
/// buffer.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle from
/// [`oxi_ecdsa_p384_private_key_new_generate`]. `public_key_out` must be
/// NULL or valid for writes of 97 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_private_key_public_key(
    key: *const OxiEcdsaP384PrivateKey,
    public_key_out: *mut u8,
) -> c_int {
    if key.is_null() || public_key_out.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `key` is non-NULL here and a live handle by contract, and this
    // function only reads it.
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let pk = match key_ref.public_key() {
        Ok(v) => v,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: `public_key_out` is valid for writes of 97 bytes by contract,
    // and the local `pk` does not overlap it.
    if let Err(e) = unsafe { write_out(public_key_out, &pk[..97]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with ECDSA P-384 + SHA-384 under the private-key
/// handle, sampling a fresh per-signature nonce `k` from `drbg`
/// (unproven: no test compares two signatures) via the FIPS 186-5 §A.3.2
/// rejection sampler. If the sampled `k` produces `r == 0` or `s == 0`, the call draws a fresh `k`, for at most 8 draws
/// in all, before returning `OxiResult::InvalidInput = 5`. The bound and
/// the result code are unproven: no test reaches them.
///
/// On success, writes 96 bytes (`r(48) || s(48)`) into `sig_out`.
///
/// Returns `OxiResult::NullPointer = 10` if `key`, `drbg` or `sig_out` is
/// NULL, or `msg_ptr` is NULL with a non-zero `msg_len`. Returns
/// `OxiResult::InvalidInput = 5` if `msg_len` exceeds `PTRDIFF_MAX` or 8
/// draws of `k` give no non-zero `(r, s)`, and
/// `OxiResult::RbgOutputRejected = 35` if the nonce sampler has rejected 64
/// outputs of the DRBG for one `k`. Returns the DRBG's codes when it produces
/// no output during nonce sampling: `Busy = 32` when its reseed waits too
/// long on a seed path another thread holds; `EntropyUnavailable = 33`
/// when the entropy source fails during that reseed, which puts the module
/// in its error state; `NotOperational = 1` when the module leaves the
/// operational state during the call. Returns `OxiResult::NotOperational
/// = 1` if the FIPS module is not in the `Operational` state.
/// Returns `OxiResult::AlgorithmRestricted = 6` if the active profile does
/// not admit ECDSA P-384 signing.
///
/// Returns `OxiResult::Uninstantiated = 8` if the DRBG handle has no
/// current instantiation, and `OxiResult::InvalidInput = 5` if it was
/// instantiated by another process; both are checked before the module state.
///
/// # Safety
///
/// `key` must be NULL or a live handle from
/// [`oxi_ecdsa_p384_private_key_new_generate`]. `drbg` must be NULL or a
/// live handle from [`oxi_hmac_drbg_sha256_new`]; the caller MUST serialise
/// concurrent calls on the same `drbg` pointer, because every call mutates
/// the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
/// `msg_len` bytes, and a non-NULL `sig_out` for writes of 96 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_ecdsa_p384_private_key_sign_sha384(
    key: *const OxiEcdsaP384PrivateKey,
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || drbg.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `msg_ptr` is valid for reads of `msg_len` bytes by contract,
    // and the slice is not used after this call.
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    // SAFETY: `key` is non-NULL here and a live handle by contract, and
    // signing only reads it.
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let sig = match key_ref.sign_sha384(drbg_ref, msg) {
        Ok(s) => s,
        Err(e) => return R::from(e) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 96 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..96]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

// ── RSA private-key handles (FIPS 186-5, RFC 8017 §8, IG 10.3.A) ─
//
// `_new_generate` is the only constructor, so every handle holds a key
// that passed its pairwise consistency test. The handle exposes `n` and
// `e` and no private component.

/// Opaque RSA-2048 private-key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time: its only constructor
/// runs the test, so no handle exists that has not passed it.
///
/// cbindgen:opaque
pub struct OxiRsaPrivateKey2048 {
    inner: OxiHandle<oxicrypt_rsa::RsaPrivateKey2048>,
}

impl OxiRsaPrivateKey2048 {
    /// Returns `None` only for a finalised handle, and this handle has no
    /// `_finalize` entry point, only `_free` via Drop.
    pub(crate) fn inner_ref(&self) -> Option<&oxicrypt_rsa::RsaPrivateKey2048> {
        self.inner.as_ref()
    }
}

/// Opaque RSA-3072 private-key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// cbindgen:opaque
pub struct OxiRsaPrivateKey3072 {
    inner: OxiHandle<oxicrypt_rsa::rsa3072::RsaPrivateKey3072>,
}

impl OxiRsaPrivateKey3072 {
    pub(crate) fn inner_ref(&self) -> Option<&oxicrypt_rsa::rsa3072::RsaPrivateKey3072> {
        self.inner.as_ref()
    }
}

/// Opaque RSA-4096 private-key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// cbindgen:opaque
pub struct OxiRsaPrivateKey4096 {
    inner: OxiHandle<oxicrypt_rsa::rsa4096::RsaPrivateKey4096>,
}

impl OxiRsaPrivateKey4096 {
    pub(crate) fn inner_ref(&self) -> Option<&oxicrypt_rsa::rsa4096::RsaPrivateKey4096> {
        self.inner.as_ref()
    }
}

// ── RSA-2048 ─────────────────────────────────────────────────────

/// Allocate a new RSA-2048 private-key handle, generating a fresh
/// keypair via FIPS 186-5 §A.1.3 probable-prime generation, with the
/// §B.3.1 Miller-Rabin test, on `drbg`,
/// then running the IG 10.3.A pairwise consistency test on the CRT
/// path (sign a fixed probe, verify with the public exponent) before
/// returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
/// `65537`.
///
/// On success, writes a heap-allocated handle pointer through
/// `out_key` and returns `OxiResult::Ok = 0`. The caller owns the
/// handle and MUST release it with [`oxi_rsa_2048_private_key_free`].
///
/// Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
/// `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
/// another process and `Uninstantiated = 8` for one with no
/// current instantiation, both checked before the module state;
/// `NotOperational = 1` when the module is not operational;
/// `AlgorithmRestricted = 6` when the active
/// profile does not admit RSA-2048 key generation; `InvalidInput = 5`
/// when `e` is even or below 65537 (unproven: no test separates the two
/// conditions); the DRBG's codes when it produces no output (`Busy = 32`,
/// `EntropyUnavailable = 33`, `NotOperational = 1`); `InvalidInput = 5` when prime
/// sampling exceeds its retry budget; and
/// `ConditionalTestFailed = 3` when the pairwise consistency test fails,
/// after which the module is in its error state. On any failure
/// `*out_key` is unchanged.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. `out_key` must be NULL or valid for the
/// write of one `*mut OxiRsaPrivateKey2048`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_private_key_new_generate(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    e: u64,
    out_key: *mut *mut OxiRsaPrivateKey2048,
) -> c_int {
    if drbg.is_null() || out_key.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let key = match oxicrypt_rsa::RsaPrivateKey2048::generate(drbg_ref, e) {
        Ok(k) => k,
        Err(err) => return R::from(err) as c_int,
    };
    let boxed = Box::new(OxiRsaPrivateKey2048 {
        inner: OxiHandle::new(key),
    });
    unsafe { *out_key = Box::into_raw(boxed) };
    R::Ok as c_int
}

/// Free an RSA-2048 private-key handle. NULL-safe.
///
/// After this call the caller's pointer is dangling.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by
/// [`oxi_rsa_2048_private_key_new_generate`] that has not yet been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_private_key_free(key: *mut OxiRsaPrivateKey2048) {
    if key.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(key) });
}

/// Copy the public modulus `n` (256 bytes, big-endian) from an
/// RSA-2048 private-key handle into the caller buffer.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
/// for writes of 256 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_modulus(
    key: *const OxiRsaPrivateKey2048,
    modulus_out: *mut u8,
) -> c_int {
    if key.is_null() || modulus_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let n = match key_ref.modulus_bytes() {
        Ok(v) => v,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: `modulus_out` is valid for writes of 256 bytes by contract,
    // and the local `n` does not overlap it.
    if let Err(e) = unsafe { write_out(modulus_out, &n[..256]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Copy the public exponent `e` from an RSA-2048 private-key handle
/// into the caller-supplied `uint64_t*`.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `e_out` must be NULL or valid for
/// the write of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_public_exponent(
    key: *const OxiRsaPrivateKey2048,
    e_out: *mut u64,
) -> c_int {
    if key.is_null() || e_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let e = match key_ref.public_exponent() {
        Ok(e) => e,
        Err(err) => return status_module(Err(err)),
    };
    unsafe { *e_out = e };
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-2048
/// private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2).
/// Deterministic — signing the same `(key, msg)` twice produces
/// byte-identical signatures.
///
/// On success, writes 256 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
/// bytes, the signing primitive rejects the key, or the signature does not
/// verify under the public key;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`; or
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-2048
/// PKCS#1 v1.5 signing. The signature is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
/// for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 256
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_sign_pkcs1_v15_sha256(
    key: *const OxiRsaPrivateKey2048,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let sig = match key_ref.sign_pkcs1_v15_sha256(msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 256 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..256]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PSS SHA-256 under the RSA-2048 private-
/// key handle, sampling a fresh 32-byte salt from `drbg` per call
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
///
/// On success, writes 256 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
/// NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
/// if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
/// handle has no current instantiation, and `InvalidInput = 5` if it was
/// instantiated by another process, both checked before the module state;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`;
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-2048
/// PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
/// `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
/// if the message is longer than 2^61 − 1 bytes, the signing primitive
/// rejects the key, or the signature does not verify under the public key.
/// The signature is written only on success.
///
/// # Safety
///
/// `key` and `drbg` must each be NULL or a live handle; the caller MUST
/// serialise concurrent calls on the same `drbg` pointer, because every call
/// mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
/// `msg_len` bytes, and a non-NULL `sig_out` for writes of 256 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_sign_pss_sha256(
    key: *const OxiRsaPrivateKey2048,
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || drbg.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let sig = match key_ref.sign_pss_sha256(drbg_ref, msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 256 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..256]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-2048
/// public key `(n, e)`, sampling a fresh 32-byte seed from `drbg`
/// per call (RFC 8017 §7.1). The ciphertext is fixed at 256 bytes
/// regardless of message length. Maximum plaintext length is 190
/// bytes (`k − 2·hLen − 2` with `k = 256`, `hLen = 32`).
///
/// On success, writes 256 bytes into `ct_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
/// NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
/// `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
/// `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
/// `InvalidInput = 5` if it was instantiated by another process, both
/// checked before the module state; `NotOperational = 1` if the module is
/// not operational; `AlgorithmRestricted = 6` if the active profile does
/// not admit RSA-2048 OAEP; the DRBG's codes when it produces no output
/// (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
/// `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
/// 190. The ciphertext is written only on success.
///
/// `e` is not checked: it must be odd and at least 65537. With `e = 1` the
/// output is the encoded message, which anyone can decode.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle, not in use by another call. Each
/// other non-NULL pointer must be valid: `n_ptr` for reads of 256 bytes, the
/// big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
/// `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
/// and `ct_out` for writes of 256 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_oaep_encrypt_sha256(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    n_ptr: *const u8,
    e: u64,
    label_ptr: *const u8,
    label_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    ct_out: *mut u8,
) -> c_int {
    if drbg.is_null() || n_ptr.is_null() || ct_out.is_null() {
        return R::NullPointer as c_int;
    }
    let n = match unsafe { slice_from_raw(n_ptr, 256) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(n_arr) = <&[u8; 256]>::try_from(n) else {
        return R::Internal as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let ct = match oxicrypt_rsa::rsa_oaep_encrypt_2048_sha256(drbg_ref, n_arr, e, label, msg) {
        Ok(c) => c,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `ct_out` is valid for writes of 256 bytes by contract,
    // and the local `ct` does not overlap it.
    if let Err(e) = unsafe { write_out(ct_out, &ct[..256]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-2048
/// private-key handle (RFC 8017 §7.1). The ciphertext is fixed at
/// 256 bytes; the recovered plaintext length is variable in
/// `[0, 190]` and reported through `out_actual_len`.
///
/// `out_max_len` must be ≥ 190 (the maximum possible plaintext for
/// RSA-2048 OAEP-SHA-256). On success, the recovered plaintext is
/// written into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.
///
/// Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
/// `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
/// `label_len`; `InvalidInput = 5` if `out_max_len` is below 190 or
/// `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
/// `Operational` state, including for a handle created before the module
/// entered `Error`; or `AlgorithmRestricted = 6` if the active profile
/// does not admit RSA-2048 OAEP. A ciphertext not below the modulus, a
/// private-key operation whose result fails its check against the public
/// key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
/// malformed `PS`, missing `0x01` delimiter, wrong label) return
/// `InvalidInput = 5`, whichever check failed. That their timing does not
/// distinguish the checks is unproven: the timing test measures valid
/// encodings only. Nothing is written to `out_ptr` or
/// `out_actual_len` on a failure.
///
/// # Safety
///
/// `key` must be NULL or a live handle. Each other non-NULL pointer must be
/// valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
/// 256 bytes, `out_ptr` for writes of `out_max_len` bytes, and
/// `out_actual_len` for the write of one `uintptr_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_2048_oaep_decrypt_sha256(
    key: *const OxiRsaPrivateKey2048,
    label_ptr: *const u8,
    label_len: usize,
    ct_ptr: *const u8,
    out_ptr: *mut u8,
    out_max_len: usize,
    out_actual_len: *mut usize,
) -> c_int {
    if key.is_null() || ct_ptr.is_null() || out_ptr.is_null() || out_actual_len.is_null() {
        return R::NullPointer as c_int;
    }
    if out_max_len < oxicrypt_rsa::oaep::MAX_MSG_LEN {
        return R::InvalidInput as c_int;
    }
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let ct = match unsafe { slice_from_raw(ct_ptr, 256) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(ct_arr) = <&[u8; 256]>::try_from(ct) else {
        return R::Internal as c_int;
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let mut buf = [0u8; oxicrypt_rsa::oaep::MAX_MSG_LEN];
    let code = match key_ref.decrypt_oaep_sha256(label, ct_arr, &mut buf) {
        Ok(actual) => match buf.get(..actual) {
            // SAFETY: `out_ptr` is valid for writes of `out_max_len` bytes
            // by contract, `out_max_len` is at least `buf.len()` >=
            // `plain.len()`, and the local `buf` does not overlap it.
            Some(plain) => match unsafe { write_out(out_ptr, plain) } {
                Ok(()) => {
                    // SAFETY: `out_actual_len` is non-NULL and valid for
                    // one `uintptr_t` by contract.
                    unsafe { *out_actual_len = actual };
                    R::Ok as c_int
                }
                Err(e) => e as c_int,
            },
            None => R::Internal as c_int,
        },
        Err(err) => R::from(err) as c_int,
    };
    oxicrypt_zeroize::zeroize(&mut buf);
    code
}

// ── RSA-3072 ─────────────────────────────────────────────────────

/// Allocate a new RSA-3072 private-key handle, generating a fresh keypair
/// via FIPS 186-5 §A.1.3 probable-prime generation, with the §B.3.1
/// Miller-Rabin test, on `drbg`, then running
/// the IG 10.3.A pairwise consistency test on the CRT path before
/// returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
/// `65537`.
///
/// On success, writes a heap-allocated handle pointer through `out_key`
/// and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
/// release it with [`oxi_rsa_3072_private_key_free`].
///
/// Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
/// `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
/// another process and `Uninstantiated = 8` for one with no
/// current instantiation, both checked before the module state;
/// `NotOperational = 1` when the module is not operational;
/// `AlgorithmRestricted = 6` when the active
/// profile does not admit RSA-3072 key generation; `InvalidInput = 5`
/// when `e` is even or below 65537 (unproven: the tests of the refusal do
/// not check the code); the DRBG's codes when it produces no output
/// (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`);
/// `InvalidInput = 5` when prime
/// sampling exceeds its retry budget; and
/// `ConditionalTestFailed = 3` when the pairwise consistency test fails,
/// after which the module is in its error state. On any failure
/// `*out_key` is unchanged.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. `out_key` must be NULL or valid for the
/// write of one `*mut OxiRsaPrivateKey3072`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_private_key_new_generate(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    e: u64,
    out_key: *mut *mut OxiRsaPrivateKey3072,
) -> c_int {
    if drbg.is_null() || out_key.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let key = match oxicrypt_rsa::rsa3072::RsaPrivateKey3072::generate(drbg_ref, e) {
        Ok(k) => k,
        Err(err) => return R::from(err) as c_int,
    };
    let boxed = Box::new(OxiRsaPrivateKey3072 {
        inner: OxiHandle::new(key),
    });
    unsafe { *out_key = Box::into_raw(boxed) };
    R::Ok as c_int
}

/// Free an RSA-3072 private-key handle. NULL-safe.
///
/// After this call the caller's pointer is dangling.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by
/// [`oxi_rsa_3072_private_key_new_generate`] that has not yet been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_private_key_free(key: *mut OxiRsaPrivateKey3072) {
    if key.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(key) });
}

/// Copy the public modulus `n` (384 bytes, big-endian) from an RSA-3072
/// private-key handle into the caller buffer.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
/// for writes of 384 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_modulus(
    key: *const OxiRsaPrivateKey3072,
    modulus_out: *mut u8,
) -> c_int {
    if key.is_null() || modulus_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let n = match key_ref.modulus_bytes() {
        Ok(v) => v,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: `modulus_out` is valid for writes of 384 bytes by contract,
    // and the local `n` does not overlap it.
    if let Err(e) = unsafe { write_out(modulus_out, &n[..384]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Copy the public exponent `e` from an RSA-3072 private-key handle into
/// the caller-supplied `uint64_t*`.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `e_out` must be NULL or valid for
/// the write of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_public_exponent(
    key: *const OxiRsaPrivateKey3072,
    e_out: *mut u64,
) -> c_int {
    if key.is_null() || e_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let e = match key_ref.public_exponent() {
        Ok(e) => e,
        Err(err) => return status_module(Err(err)),
    };
    unsafe { *e_out = e };
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-3072
/// private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2). Deterministic:
/// signing the same `(key, msg)` twice produces byte-identical signatures.
///
/// On success, writes 384 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
/// bytes, the signing primitive rejects the key, or the signature does not
/// verify under the public key;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`; or
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-3072
/// PKCS#1 v1.5 signing. The signature is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
/// for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 384
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_sign_pkcs1_v15_sha256(
    key: *const OxiRsaPrivateKey3072,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let sig = match key_ref.sign_pkcs1_v15_sha256(msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 384 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..384]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PSS SHA-256 under the RSA-3072 private-key
/// handle, sampling a fresh 32-byte salt from `drbg` per call (FIPS 186-5
/// §5.4 / RFC 8017 §8.1).
///
/// On success, writes 384 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
/// NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
/// if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
/// handle has no current instantiation, and `InvalidInput = 5` if it was
/// instantiated by another process, both checked before the module state;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`;
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-3072
/// PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
/// `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
/// if the message is longer than 2^61 − 1 bytes, the signing primitive
/// rejects the key, or the signature does not verify under the public key.
/// The signature is written only on success.
///
/// # Safety
///
/// `key` and `drbg` must each be NULL or a live handle; the caller MUST
/// serialise concurrent calls on the same `drbg` pointer, because every call
/// mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
/// `msg_len` bytes, and a non-NULL `sig_out` for writes of 384 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_sign_pss_sha256(
    key: *const OxiRsaPrivateKey3072,
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || drbg.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let sig = match key_ref.sign_pss_sha256(drbg_ref, msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 384 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..384]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-3072
/// public key `(n, e)`, DRBG-sampled seed. Maximum plaintext length
/// is 318 bytes (`k − 2·hLen − 2` with `k = 384`, `hLen = 32`).
/// Ciphertext is fixed at 384 bytes (RFC 8017 §7.1).
///
/// On success, writes 384 bytes into `ct_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
/// NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
/// `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
/// `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
/// `InvalidInput = 5` if it was instantiated by another process, both
/// checked before the module state; `NotOperational = 1` if the module is
/// not operational; `AlgorithmRestricted = 6` if the active profile does
/// not admit RSA-3072 OAEP; the DRBG's codes when it produces no output
/// (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
/// `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
/// 318. The ciphertext is written only on success.
///
/// `e` is not checked: it must be odd and at least 65537. With `e = 1` the
/// output is the encoded message, which anyone can decode.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle, not in use by another call. Each
/// other non-NULL pointer must be valid: `n_ptr` for reads of 384 bytes, the
/// big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
/// `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
/// and `ct_out` for writes of 384 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_oaep_encrypt_sha256(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    n_ptr: *const u8,
    e: u64,
    label_ptr: *const u8,
    label_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    ct_out: *mut u8,
) -> c_int {
    if drbg.is_null() || n_ptr.is_null() || ct_out.is_null() {
        return R::NullPointer as c_int;
    }
    let n = match unsafe { slice_from_raw(n_ptr, 384) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(n_arr) = <&[u8; 384]>::try_from(n) else {
        return R::Internal as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let ct = match oxicrypt_rsa::rsa3072::oaep_encrypt(drbg_ref, n_arr, e, label, msg) {
        Ok(c) => c,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `ct_out` is valid for writes of 384 bytes by contract,
    // and the local `ct` does not overlap it.
    if let Err(e) = unsafe { write_out(ct_out, &ct[..384]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-3072
/// private-key handle (RFC 8017 §7.1). The ciphertext is fixed at 384
/// bytes; the recovered plaintext length is variable in `[0, 318]` and
/// reported through `out_actual_len`.
///
/// `out_max_len` must be ≥ 318 (the maximum possible plaintext for
/// RSA-3072 OAEP-SHA-256). On success, the recovered plaintext is written
/// into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.
///
/// Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
/// `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
/// `label_len`; `InvalidInput = 5` if `out_max_len` is below 318 or
/// `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
/// `Operational` state, including for a handle created before the module
/// entered `Error`; or `AlgorithmRestricted = 6` if the active profile
/// does not admit RSA-3072 OAEP. A ciphertext not below the modulus, a
/// private-key operation whose result fails its check against the public
/// key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
/// malformed `PS`, missing `0x01` delimiter, wrong label) return
/// `InvalidInput = 5`, whichever check failed. That their timing does not
/// distinguish the checks is unproven: the timing test measures valid
/// encodings only. Nothing is written to `out_ptr` or
/// `out_actual_len` on a failure.
///
/// # Safety
///
/// `key` must be NULL or a live handle. Each other non-NULL pointer must be
/// valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
/// 384 bytes, `out_ptr` for writes of `out_max_len` bytes, and
/// `out_actual_len` for the write of one `uintptr_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_3072_oaep_decrypt_sha256(
    key: *const OxiRsaPrivateKey3072,
    label_ptr: *const u8,
    label_len: usize,
    ct_ptr: *const u8,
    out_ptr: *mut u8,
    out_max_len: usize,
    out_actual_len: *mut usize,
) -> c_int {
    if key.is_null() || ct_ptr.is_null() || out_ptr.is_null() || out_actual_len.is_null() {
        return R::NullPointer as c_int;
    }
    if out_max_len < oxicrypt_rsa::rsa3072::OAEP_MAX_MSG_LEN {
        return R::InvalidInput as c_int;
    }
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let ct = match unsafe { slice_from_raw(ct_ptr, 384) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(ct_arr) = <&[u8; 384]>::try_from(ct) else {
        return R::Internal as c_int;
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let mut buf = [0u8; oxicrypt_rsa::rsa3072::OAEP_MAX_MSG_LEN];
    let code = match key_ref.decrypt_oaep_sha256(label, ct_arr, &mut buf) {
        Ok(actual) => match buf.get(..actual) {
            // SAFETY: `out_ptr` is valid for writes of `out_max_len` bytes
            // by contract, `out_max_len` is at least `buf.len()` >=
            // `plain.len()`, and the local `buf` does not overlap it.
            Some(plain) => match unsafe { write_out(out_ptr, plain) } {
                Ok(()) => {
                    // SAFETY: `out_actual_len` is non-NULL and valid for
                    // one `uintptr_t` by contract.
                    unsafe { *out_actual_len = actual };
                    R::Ok as c_int
                }
                Err(e) => e as c_int,
            },
            None => R::Internal as c_int,
        },
        Err(err) => R::from(err) as c_int,
    };
    oxicrypt_zeroize::zeroize(&mut buf);
    code
}

// ── RSA-4096 ─────────────────────────────────────────────────────

/// Allocate a new RSA-4096 private-key handle, generating a fresh keypair
/// via FIPS 186-5 §A.1.3 probable-prime generation, with the §B.3.1
/// Miller-Rabin test, on `drbg`, then running
/// the IG 10.3.A pairwise consistency test on the CRT path before
/// returning. `e` must be odd and in `[65537, 2^64)`; in practice, pass
/// `65537`.
///
/// On success, writes a heap-allocated handle pointer through `out_key`
/// and returns `OxiResult::Ok = 0`. The caller owns the handle and MUST
/// release it with [`oxi_rsa_4096_private_key_free`].
///
/// Returns, in this order: `NullPointer = 10` for a NULL `drbg` or
/// `out_key`; `InvalidInput = 5` for a DRBG handle instantiated by
/// another process and `Uninstantiated = 8` for one with no
/// current instantiation, both checked before the module state;
/// `NotOperational = 1` when the module is not operational;
/// `AlgorithmRestricted = 6` when the active
/// profile does not admit RSA-4096 key generation; `InvalidInput = 5`
/// when `e` is even or below 65537 (unproven: the tests of the refusal do
/// not check the code); the DRBG's codes when it produces no output
/// (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`);
/// `InvalidInput = 5` when prime
/// sampling exceeds its retry budget; and
/// `ConditionalTestFailed = 3` when the pairwise consistency test fails,
/// after which the module is in its error state. On any failure
/// `*out_key` is unchanged.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle from [`oxi_hmac_drbg_sha256_new`],
/// not in use by another call. `out_key` must be NULL or valid for the
/// write of one `*mut OxiRsaPrivateKey4096`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_private_key_new_generate(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    e: u64,
    out_key: *mut *mut OxiRsaPrivateKey4096,
) -> c_int {
    if drbg.is_null() || out_key.is_null() {
        return R::NullPointer as c_int;
    }
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let key = match oxicrypt_rsa::rsa4096::RsaPrivateKey4096::generate(drbg_ref, e) {
        Ok(k) => k,
        Err(err) => return R::from(err) as c_int,
    };
    let boxed = Box::new(OxiRsaPrivateKey4096 {
        inner: OxiHandle::new(key),
    });
    unsafe { *out_key = Box::into_raw(boxed) };
    R::Ok as c_int
}

/// Free an RSA-4096 private-key handle. NULL-safe.
///
/// After this call the caller's pointer is dangling.
///
/// # Safety
///
/// `key` must be either NULL or a pointer previously returned by
/// [`oxi_rsa_4096_private_key_new_generate`] that has not yet been
/// freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_private_key_free(key: *mut OxiRsaPrivateKey4096) {
    if key.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(key) });
}

/// Copy the public modulus `n` (512 bytes, big-endian) from an RSA-4096
/// private-key handle into the caller buffer.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `modulus_out` must be NULL or valid
/// for writes of 512 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_modulus(
    key: *const OxiRsaPrivateKey4096,
    modulus_out: *mut u8,
) -> c_int {
    if key.is_null() || modulus_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let n = match key_ref.modulus_bytes() {
        Ok(v) => v,
        Err(e) => return status_module(Err(e)),
    };
    // SAFETY: `modulus_out` is valid for writes of 512 bytes by contract,
    // and the local `n` does not overlap it.
    if let Err(e) = unsafe { write_out(modulus_out, &n[..512]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Copy the public exponent `e` from an RSA-4096 private-key handle into
/// the caller-supplied `uint64_t*`.
///
/// Returns `OxiResult::Ok = 0` on success;
/// `OxiResult::NullPointer = 10` if either pointer is NULL.
///
/// Returns `OxiResult::NotOperational = 1` outside the `Operational`
/// state, including for a handle created before the module entered
/// `Error`.
///
/// # Safety
///
/// `key` must be NULL or a live handle. `e_out` must be NULL or valid for
/// the write of one `uint64_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_public_exponent(
    key: *const OxiRsaPrivateKey4096,
    e_out: *mut u64,
) -> c_int {
    if key.is_null() || e_out.is_null() {
        return R::NullPointer as c_int;
    }
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let e = match key_ref.public_exponent() {
        Ok(e) => e,
        Err(err) => return status_module(Err(err)),
    };
    unsafe { *e_out = e };
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PKCS#1-v1.5 SHA-256 under the RSA-4096
/// private-key handle (FIPS 186-5 §5.4 / RFC 8017 §8.2). Deterministic:
/// signing the same `(key, msg)` twice produces byte-identical signatures.
///
/// On success, writes 512 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key` or `sig_out` is NULL or
/// `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5` if
/// `msg_len` exceeds `PTRDIFF_MAX`, the message is longer than 2^61 − 1
/// bytes, the signing primitive rejects the key, or the signature does not
/// verify under the public key;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`; or
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-4096
/// PKCS#1 v1.5 signing. The signature is written only on success.
///
/// # Safety
///
/// `key` must be NULL or a live handle. A non-NULL `msg_ptr` must be valid
/// for reads of `msg_len` bytes, and a non-NULL `sig_out` for writes of 512
/// bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_sign_pkcs1_v15_sha256(
    key: *const OxiRsaPrivateKey4096,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let sig = match key_ref.sign_pkcs1_v15_sha256(msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 512 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..512]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Sign `msg` with RSASSA-PSS SHA-256 under the RSA-4096 private-key
/// handle, sampling a fresh 32-byte salt from `drbg` per call (FIPS 186-5
/// §5.4 / RFC 8017 §8.1).
///
/// On success, writes 512 bytes into `sig_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `key`, `drbg` or `sig_out` is
/// NULL or `msg_ptr` is NULL with a non-zero `msg_len`; `InvalidInput = 5`
/// if `msg_len` exceeds `PTRDIFF_MAX`; `Uninstantiated = 8` if the DRBG
/// handle has no current instantiation, and `InvalidInput = 5` if it was
/// instantiated by another process, both checked before the module state;
/// `NotOperational = 1` outside the `Operational` state, including for a
/// handle created before the module entered `Error`;
/// `AlgorithmRestricted = 6` if the active profile does not admit RSA-4096
/// PSS signing; the DRBG's codes when it produces no output (`Busy = 32`,
/// `EntropyUnavailable = 33`, `NotOperational = 1`); or `InvalidInput = 5`
/// if the message is longer than 2^61 − 1 bytes, the signing primitive
/// rejects the key, or the signature does not verify under the public key.
/// The signature is written only on success.
///
/// # Safety
///
/// `key` and `drbg` must each be NULL or a live handle; the caller MUST
/// serialise concurrent calls on the same `drbg` pointer, because every call
/// mutates the DRBG's state. A non-NULL `msg_ptr` must be valid for reads of
/// `msg_len` bytes, and a non-NULL `sig_out` for writes of 512 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_sign_pss_sha256(
    key: *const OxiRsaPrivateKey4096,
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_out: *mut u8,
) -> c_int {
    if key.is_null() || drbg.is_null() || sig_out.is_null() {
        return R::NullPointer as c_int;
    }
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let sig = match key_ref.sign_pss_sha256(drbg_ref, msg) {
        Ok(s) => s,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `sig_out` is valid for writes of 512 bytes by contract,
    // and the local `sig` does not overlap it.
    if let Err(e) = unsafe { write_out(sig_out, &sig[..512]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Encrypt `msg` with RSAES-OAEP SHA-256 against the RSA-4096
/// public key `(n, e)`, DRBG-sampled seed. Maximum plaintext length
/// is 446 bytes (`k − 2·hLen − 2` with `k = 512`, `hLen = 32`).
/// Ciphertext is fixed at 512 bytes (RFC 8017 §7.1).
///
/// On success, writes 512 bytes into `ct_out` and returns `Ok = 0`.
/// Otherwise returns `NullPointer = 10` if `drbg`, `n_ptr` or `ct_out` is
/// NULL, or `label_ptr` or `msg_ptr` is NULL with a non-zero length;
/// `InvalidInput = 5` if `label_len` or `msg_len` exceeds `PTRDIFF_MAX`;
/// `Uninstantiated = 8` if the DRBG handle has no current instantiation, and
/// `InvalidInput = 5` if it was instantiated by another process, both
/// checked before the module state; `NotOperational = 1` if the module is
/// not operational; `AlgorithmRestricted = 6` if the active profile does
/// not admit RSA-4096 OAEP; the DRBG's codes when it produces no output
/// (`Busy = 32`, `EntropyUnavailable = 33`, `NotOperational = 1`); or
/// `InvalidInput = 5` if the modulus is rejected or `msg_len` exceeds
/// 446. The ciphertext is written only on success.
///
/// `e` is not checked: it must be odd and at least 65537. With `e = 1` the
/// output is the encoded message, which anyone can decode.
///
/// # Safety
///
/// `drbg` must be NULL or a live handle, not in use by another call. Each
/// other non-NULL pointer must be valid: `n_ptr` for reads of 512 bytes, the
/// big-endian modulus; `label_ptr` for reads of `label_len` bytes (use
/// `NULL`/`0` for the empty label); `msg_ptr` for reads of `msg_len` bytes;
/// and `ct_out` for writes of 512 bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_oaep_encrypt_sha256(
    drbg: *mut crate::drbg::OxiHmacDrbgSha256,
    n_ptr: *const u8,
    e: u64,
    label_ptr: *const u8,
    label_len: usize,
    msg_ptr: *const u8,
    msg_len: usize,
    ct_out: *mut u8,
) -> c_int {
    if drbg.is_null() || n_ptr.is_null() || ct_out.is_null() {
        return R::NullPointer as c_int;
    }
    let n = match unsafe { slice_from_raw(n_ptr, 512) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let msg = match unsafe { slice_from_raw(msg_ptr, msg_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(n_arr) = <&[u8; 512]>::try_from(n) else {
        return R::Internal as c_int;
    };
    // SAFETY: `drbg` is a live handle nothing else reaches during this
    // call, by contract; the borrow ends with this function.
    let drbg_ref = match unsafe { crate::drbg::typed_drbg_access(drbg) } {
        Ok(d) => d,
        Err(e) => return e as c_int,
    };
    let ct = match oxicrypt_rsa::rsa4096::oaep_encrypt(drbg_ref, n_arr, e, label, msg) {
        Ok(c) => c,
        Err(err) => return R::from(err) as c_int,
    };
    // SAFETY: `ct_out` is valid for writes of 512 bytes by contract,
    // and the local `ct` does not overlap it.
    if let Err(e) = unsafe { write_out(ct_out, &ct[..512]) } {
        return e as c_int;
    }
    R::Ok as c_int
}

/// Decrypt an RSAES-OAEP SHA-256 ciphertext under the RSA-4096
/// private-key handle (RFC 8017 §7.1). The ciphertext is fixed at 512
/// bytes; the recovered plaintext length is variable in `[0, 446]` and
/// reported through `out_actual_len`.
///
/// `out_max_len` must be ≥ 446 (the maximum possible plaintext for
/// RSA-4096 OAEP-SHA-256). On success, the recovered plaintext is written
/// into `out_ptr[0..*out_actual_len]` and `Ok = 0` is returned.
///
/// Otherwise returns `NullPointer = 10` if `key`, `ct_ptr`, `out_ptr` or
/// `out_actual_len` is NULL, or `label_ptr` is NULL with a non-zero
/// `label_len`; `InvalidInput = 5` if `out_max_len` is below 446 or
/// `label_len` exceeds `PTRDIFF_MAX`; `NotOperational = 1` outside the
/// `Operational` state, including for a handle created before the module
/// entered `Error`; or `AlgorithmRestricted = 6` if the active profile
/// does not admit RSA-4096 OAEP. A ciphertext not below the modulus, a
/// private-key operation whose result fails its check against the public
/// key, and all OAEP decode failures (bad `Y` byte, `lHash'` mismatch,
/// malformed `PS`, missing `0x01` delimiter, wrong label) return
/// `InvalidInput = 5`, whichever check failed. That their timing does not
/// distinguish the checks is unproven: the timing test measures valid
/// encodings only. Nothing is written to `out_ptr` or
/// `out_actual_len` on a failure.
///
/// # Safety
///
/// `key` must be NULL or a live handle. Each other non-NULL pointer must be
/// valid: `label_ptr` for reads of `label_len` bytes, `ct_ptr` for reads of
/// 512 bytes, `out_ptr` for writes of `out_max_len` bytes, and
/// `out_actual_len` for the write of one `uintptr_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_4096_oaep_decrypt_sha256(
    key: *const OxiRsaPrivateKey4096,
    label_ptr: *const u8,
    label_len: usize,
    ct_ptr: *const u8,
    out_ptr: *mut u8,
    out_max_len: usize,
    out_actual_len: *mut usize,
) -> c_int {
    if key.is_null() || ct_ptr.is_null() || out_ptr.is_null() || out_actual_len.is_null() {
        return R::NullPointer as c_int;
    }
    if out_max_len < oxicrypt_rsa::rsa4096::OAEP_MAX_MSG_LEN {
        return R::InvalidInput as c_int;
    }
    let label = match unsafe { slice_from_raw(label_ptr, label_len) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let ct = match unsafe { slice_from_raw(ct_ptr, 512) } {
        Ok(s) => s,
        Err(err) => return err,
    };
    let Ok(ct_arr) = <&[u8; 512]>::try_from(ct) else {
        return R::Internal as c_int;
    };
    let Some(key_ref) = (unsafe { (*key).inner_ref() }) else {
        return R::NotOperational as c_int;
    };
    let mut buf = [0u8; oxicrypt_rsa::rsa4096::OAEP_MAX_MSG_LEN];
    let code = match key_ref.decrypt_oaep_sha256(label, ct_arr, &mut buf) {
        Ok(actual) => match buf.get(..actual) {
            // SAFETY: `out_ptr` is valid for writes of `out_max_len` bytes
            // by contract, `out_max_len` is at least `buf.len()` >=
            // `plain.len()`, and the local `buf` does not overlap it.
            Some(plain) => match unsafe { write_out(out_ptr, plain) } {
                Ok(()) => {
                    // SAFETY: `out_actual_len` is non-NULL and valid for
                    // one `uintptr_t` by contract.
                    unsafe { *out_actual_len = actual };
                    R::Ok as c_int
                }
                Err(e) => e as c_int,
            },
            None => R::Internal as c_int,
        },
        Err(err) => R::from(err) as c_int,
    };
    oxicrypt_zeroize::zeroize(&mut buf);
    code
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::panic)]
mod lms_verify_any_tests {
    use super::{R, oxi_lms_verify_any};
    use crate::test_process::in_own_process;
    use core::ffi::c_int;
    use oxicrypt_lms::lms_sha256_m32_h5_w1 as pair;

    /// A public key naming LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W1, with
    /// the LM-OTS typecode replaced by `lmots`.
    fn pk(lmots: u32) -> [u8; pair::PUBLIC_KEY_LEN] {
        let mut pk = [0u8; pair::PUBLIC_KEY_LEN];
        pk[..4].copy_from_slice(&pair::LMS_TYPE.to_be_bytes());
        pk[4..8].copy_from_slice(&lmots.to_be_bytes());
        pk
    }

    fn call(pk: &[u8], sig: &[u8]) -> c_int {
        unsafe {
            oxi_lms_verify_any(
                pk.as_ptr(),
                pk.len(),
                core::ptr::null(),
                0,
                sig.as_ptr(),
                sig.len(),
            )
        }
    }

    /// The module is not initialised in this test's process, so a routed
    /// pair reaches its gate and returns `NotOperational`. Input naming no
    /// pair returns `InvalidInput` without reaching any gate.
    #[test]
    fn unroutable_input_is_invalid_input_and_routed_input_reaches_the_gate() {
        if !in_own_process(
            "lms_verify_any_tests::unroutable_input_is_invalid_input_and_routed_input_reaches_the_gate",
        ) {
            return;
        }
        let sig = [0u8; pair::SIGNATURE_LEN];
        assert_eq!(
            call(&pk(pair::LMOTS_TYPE), &sig),
            R::NotOperational as c_int
        );
        // LMOTS_SHA256_N24_W1 under an N = 32 LMS typecode: no such pair.
        assert_eq!(call(&pk(0x0000_0005), &sig), R::InvalidInput as c_int);
        assert_eq!(
            call(&pk(pair::LMOTS_TYPE), &sig[..sig.len() - 1]),
            R::InvalidInput as c_int
        );
        assert_eq!(
            call(&pk(pair::LMOTS_TYPE)[..7], &sig),
            R::InvalidInput as c_int
        );
    }

    /// The module is not initialised in this test's process, so the
    /// positive control reaches the gate and returns `NotOperational`.
    #[test]
    fn null_buffer_with_nonzero_length_is_null_pointer() {
        if !in_own_process("lms_verify_any_tests::null_buffer_with_nonzero_length_is_null_pointer")
        {
            return;
        }
        let pk = pk(pair::LMOTS_TYPE);
        let msg = [0u8; 16];
        let sig = [0u8; pair::SIGNATURE_LEN];
        let null = core::ptr::null();
        let rc = |pk: *const u8, msg: *const u8, sig: *const u8| unsafe {
            oxi_lms_verify_any(pk, pair::PUBLIC_KEY_LEN, msg, 16, sig, pair::SIGNATURE_LEN)
        };
        assert_eq!(
            rc(null, msg.as_ptr(), sig.as_ptr()),
            R::NullPointer as c_int
        );
        assert_eq!(rc(pk.as_ptr(), null, sig.as_ptr()), R::NullPointer as c_int);
        assert_eq!(rc(pk.as_ptr(), msg.as_ptr(), null), R::NullPointer as c_int);
        // Positive control: the same buffers, none NULL, reach the gate.
        assert_eq!(
            rc(pk.as_ptr(), msg.as_ptr(), sig.as_ptr()),
            R::NotOperational as c_int
        );
    }

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// CNSA 1.0 permits no LMS service, so a routable key reaches the
    /// named pair's gate and returns `AlgorithmRestricted`, while input
    /// naming no pair still returns `InvalidInput`.
    #[test]
    fn routable_key_under_cnsa1_is_algorithm_restricted() {
        if !in_own_process("lms_verify_any_tests::routable_key_under_cnsa1_is_algorithm_restricted")
        {
            return;
        }
        match oxicrypt_module::initialize_with_profile(
            UNSIGNED_TEST_BINARY,
            oxicrypt_lms::KATS,
            oxicrypt_module::AlgorithmProfile::Cnsa1,
        ) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
        assert!(oxicrypt_module::is_operational());
        let sig = [0u8; pair::SIGNATURE_LEN];
        assert_eq!(
            call(&pk(pair::LMOTS_TYPE), &sig),
            R::AlgorithmRestricted as c_int
        );
        assert_eq!(call(&pk(0x0000_0005), &sig), R::InvalidInput as c_int);
    }
}

#[cfg(test)]
#[allow(clippy::panic, clippy::expect_used)]
mod kat_tests {
    use super::{oxi_init, oxi_init_accel, power_up_set};
    use oxicrypt_module::{Acceleration, AlgorithmProfile, Error, KatEntry};
    use std::collections::BTreeSet;
    use std::sync::{Mutex, PoisonError};

    /// Linked `oxicrypt-*` crates that publish no algorithm KATs, each
    /// with the reason it is not in the power-up set.
    const NOT_ALGORITHM_CRATES: &[(&str, &str)] = &[
        (
            "oxicrypt_module",
            "the self-test runner and state machine; it implements no algorithm",
        ),
        (
            "oxicrypt_integrity",
            "its KAT is the separate integrity argument to initialize_with",
        ),
        (
            "oxicrypt_imageread",
            "reads the module's own image for the integrity test; it implements no algorithm",
        ),
        (
            "oxicrypt_zeroize",
            "zeroizes secret buffers; it implements no algorithm",
        ),
        (
            "oxicrypt_sha_accel",
            "an accelerated SHA-256 compression; its self-test is an entry of oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_keccak_accel",
            "an accelerated four-way Keccak permutation; its self-test is an entry of \
             oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_aes_accel",
            "an accelerated AES block function and GHASH multiplication; their self-tests are \
             entries of oxicrypt_aes's KATS",
        ),
        (
            "oxicrypt_test_vectors",
            "vector data that algorithm crates' KATs read; it implements no algorithm",
        ),
        (
            "oxicrypt_entropy",
            "the SP 800-90B entropy source behind the DRBG seed path; its start-up health \
             tests and conditioner known-answer test run when the seed path first starts the \
             source (SP 800-90B section 4.3), a failure is a module failure, and its \
             conditioning function's algorithm test is oxicrypt_sha's",
        ),
        (
            "oxicrypt_timer",
            "reads the CPU counter for the entropy source; it implements no algorithm",
        ),
        (
            "oxicrypt_platform",
            "the module's own platform calls for the seed path; it implements no algorithm",
        ),
    ];

    /// Each algorithm crate's own `KATS` slice, keyed by the crate's path
    /// as written. `stringify!` takes the key from the same path the slice
    /// is read through, so a key cannot name a different crate's slice.
    macro_rules! kats_by_crate {
        ($($krate:ident),* $(,)?) => {
            &[$((stringify!($krate), $krate::KATS)),*]
        };
    }

    const KATS_BY_CRATE: &[(&str, &[KatEntry])] = kats_by_crate![
        oxicrypt_sha,
        oxicrypt_xof,
        oxicrypt_hmac,
        oxicrypt_kdf,
        oxicrypt_aes,
        oxicrypt_cmac,
        oxicrypt_drbg,
        oxicrypt_ecdsa,
        oxicrypt_eddsa,
        oxicrypt_ecdh,
        oxicrypt_tls_kdf,
        oxicrypt_dh,
        oxicrypt_rsa,
        oxicrypt_ml_kem,
        oxicrypt_ml_dsa,
        oxicrypt_slh_dsa,
        oxicrypt_lms,
        oxicrypt_xmss,
    ];

    /// The names of the integrity and algorithm self-tests the most recent
    /// initialiser passed to the module.
    static PASSED: Mutex<Option<(Vec<&'static str>, Vec<&'static str>)>> = Mutex::new(None);

    /// The profile and the setting the most recent initialiser passed to the
    /// module.
    static SELECTED: Mutex<Option<(AlgorithmProfile, Acceleration)>> = Mutex::new(None);

    fn names(kats: &[KatEntry]) -> Vec<&'static str> {
        kats.iter().map(|k| k.name).collect()
    }

    /// `oxi_init_accel` calls this in place of
    /// `oxicrypt_module::initialize_with` in this crate's tests. It
    /// records what it was given, then forwards the call unchanged.
    pub(super) fn initialize_with(
        integrity: &[KatEntry],
        tests: &[KatEntry],
        profile: AlgorithmProfile,
        acceleration: Acceleration,
    ) -> Result<(), Error> {
        *PASSED.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((names(integrity), names(tests)));
        *SELECTED.lock().unwrap_or_else(PoisonError::into_inner) = Some((profile, acceleration));
        oxicrypt_module::initialize_with(integrity, tests, profile, acceleration)
    }

    /// Every workspace package in this crate's normal-dependency closure with
    /// default features, on every target platform, except this crate
    /// itself, with hyphens mapped to underscores so they compare against
    /// crate paths. A dependency enabled only by a non-default feature is not
    /// read. A package from outside the
    /// workspace is not an `oxicrypt` crate and is not returned.
    ///
    /// Read from Cargo's resolved dependency graph, so a dependency declared
    /// in a sub-table, under `[target.*]` or under another name, and a crate
    /// linked only through another dependency, are all included. The `cargo`
    /// that built this test runs it, offline and against the committed
    /// `Cargo.lock`.
    fn linked_packages() -> BTreeSet<String> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        let out = std::process::Command::new(cargo)
            .args([
                "tree",
                "--offline",
                "--locked",
                "--manifest-path",
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                "-p",
                env!("CARGO_PKG_NAME"),
                "-e",
                "normal",
                "--target",
                "all",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .output()
            .expect("cargo tree could not be run");
        assert!(
            out.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
            .canonicalize()
            .expect("the workspace root is readable");
        String::from_utf8(out.stdout)
            .expect("cargo tree printed non-UTF-8")
            .lines()
            .filter(|l| {
                // `name vX.Y.Z (/path/to/package)`; a registry or git
                // package prints no path and is not a workspace crate.
                l.split_once(" (")
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .and_then(|(dir, _)| std::path::Path::new(dir).canonicalize().ok())
                    .is_some_and(|dir| dir.starts_with(&root))
            })
            .filter_map(|l| l.split_whitespace().next())
            .filter(|p| *p != env!("CARGO_PKG_NAME"))
            .map(|p| p.replace('-', "_"))
            .collect()
    }

    /// Whether `kats` begins with every self-test of the hash functions, then
    /// of the XOFs, then of HMAC, each crate's in its own order.
    fn starts_with_the_hash_family(kats: &[KatEntry]) -> bool {
        let family = [oxicrypt_sha::KATS, oxicrypt_xof::KATS, oxicrypt_hmac::KATS].concat();
        !family.is_empty() && names(kats).starts_with(&names(&family))
    }

    /// `oxi_init` tests the hash functions, the XOFs and HMAC before every
    /// algorithm built on them.
    #[test]
    fn power_up_set_tests_the_hash_family_first() {
        let (_, kats) = power_up_set();
        assert!(starts_with_the_hash_family(&kats));

        // A list with another algorithm first, or with HMAC before the XOFs.
        let drbg_first = [oxicrypt_drbg::KATS, &kats[..]].concat();
        assert!(!starts_with_the_hash_family(&drbg_first));
        let hmac_second = [oxicrypt_sha::KATS, oxicrypt_hmac::KATS, oxicrypt_xof::KATS].concat();
        assert!(!starts_with_the_hash_family(&hmac_second));
    }

    /// `oxi_init` runs what `power_up_set` returns. Every approved
    /// algorithm crate this library links must have all of its KATs in
    /// that set, each exactly once, and nothing else may be in it.
    ///
    /// The linked set is the library's resolved dependency graph, so
    /// linking an algorithm crate, directly or through another
    /// dependency, without adding its `KATS` to `power_up.rs` fails here.
    /// Entries are attributed to a crate by membership in that crate's
    /// own `KATS` slice, matched by name; names are checked unique across
    /// all slices first so that one crate's entry cannot stand in for
    /// another's.
    #[test]
    fn power_up_set_covers_every_linked_algorithm_crate() {
        let linked = linked_packages();
        assert!(
            linked.contains("oxicrypt_module") && linked.len() >= 10,
            "read {linked:?} from cargo tree; the dependency reader is broken"
        );

        let mut all_names = BTreeSet::new();
        for (krate, slice) in KATS_BY_CRATE {
            assert!(!slice.is_empty(), "{krate} publishes an empty KATS slice");
            for kat in *slice {
                assert!(
                    all_names.insert(kat.name),
                    "KAT name {} is not unique across crates",
                    kat.name
                );
            }
        }

        let (integrity, kats) = power_up_set();
        assert_eq!(names(integrity), names(oxicrypt_integrity::KATS));
        let mut run = BTreeSet::new();
        for kat in &kats {
            assert!(run.insert(kat.name), "{} runs twice at oxi_init", kat.name);
        }

        for (krate, reason) in NOT_ALGORITHM_CRATES {
            assert!(!reason.is_empty());
            assert!(
                linked.contains(*krate),
                "the exemption names {krate}, which this library no longer links; remove it"
            );
        }

        let exempt: BTreeSet<&str> = NOT_ALGORITHM_CRATES.iter().map(|(c, _)| *c).collect();
        let mut expected = 0usize;
        let mut not_self_tested = Vec::new();
        for krate in linked.iter().filter(|c| !exempt.contains(c.as_str())) {
            let Some((_, slice)) = KATS_BY_CRATE.iter().find(|(k, _)| k == krate) else {
                panic!(
                    "{krate} is linked but KATS_BY_CRATE has no entry for it; \
                     add its KATS here and to power_up.rs"
                );
            };
            expected += slice.len();
            if slice.iter().any(|k| !run.contains(k.name)) {
                not_self_tested.push(krate.as_str());
            }
        }
        assert!(
            not_self_tested.is_empty(),
            "linked but missing from oxi_init's power-up set: {not_self_tested:?}"
        );
        assert_eq!(
            kats.len(),
            expected,
            "oxi_init runs KATs from a crate that is not a linked algorithm crate"
        );
    }

    /// `oxi_init` hands the module exactly the pair `power_up_set` returns.
    ///
    /// The module is process-global, so this runs in a process of its own:
    /// an `oxi_init` that found the module already operational would not
    /// call it, and the failed call leaves the module in its error state.
    #[test]
    fn oxi_init_passes_its_power_up_set_to_the_module() {
        if !crate::test_process::in_own_process(
            "kat_tests::oxi_init_passes_its_power_up_set_to_the_module",
        ) {
            return;
        }
        // The integrity test fails in an unsigned test binary, so the call
        // itself fails; what it passed is recorded first.
        let _ = oxi_init(0);
        let (integrity, tests) = PASSED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .expect("oxi_init did not call initialize_with");
        let (want_integrity, want_tests) = power_up_set();
        assert_eq!(integrity, names(want_integrity));
        assert_eq!(tests, names(&want_tests));
        assert!(!tests.is_empty());
    }

    /// Each initialiser hands the module the profile and the setting its
    /// codes name, and `oxi_init` hands it `Off`.
    #[test]
    fn the_initialisers_pass_the_profile_and_the_setting_they_name() {
        if !crate::test_process::in_own_process(
            "kat_tests::the_initialisers_pass_the_profile_and_the_setting_they_name",
        ) {
            return;
        }
        let selected = || {
            SELECTED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        };
        // The first call fails, on the integrity test of an unsigned binary,
        // so every later one reaches the module too.
        for (code, profile) in [
            (0, AlgorithmProfile::Unrestricted),
            (1, AlgorithmProfile::Cnsa2),
            (2, AlgorithmProfile::Cnsa1),
            (3, AlgorithmProfile::Migration),
        ] {
            let _ = oxi_init(code);
            assert_eq!(selected(), Some((profile, Acceleration::Off)));
            let _ = oxi_init_accel(code, 0);
            assert_eq!(selected(), Some((profile, Acceleration::Off)));
            let _ = oxi_init_accel(code, 1);
            assert_eq!(selected(), Some((profile, Acceleration::On)));
        }
    }
}

#[cfg(test)]
mod lama_tests {
    use super::LAMA_MANIFEST;

    /// The fingerprint query checks its buffer before anything else, and
    /// writes nothing when no fingerprint is known. Its value against a real
    /// key is checked by `tests/c-integration/test_integrity_unsigned.c`.
    #[test]
    fn the_fingerprint_query_checks_its_buffer() {
        // SAFETY: a null pointer is refused before any write.
        assert_eq!(
            unsafe { crate::oxi_integrity_key_fingerprint(core::ptr::null_mut(), 32) },
            crate::OxiResult::NullPointer as core::ffi::c_int
        );
        let mut short = [0xaau8; 31];
        // SAFETY: `short` is valid for 31 bytes, the length passed.
        assert_eq!(
            unsafe { crate::oxi_integrity_key_fingerprint(short.as_mut_ptr(), short.len()) },
            crate::OxiResult::BufferTooSmall as core::ffi::c_int
        );
        assert_eq!(short, [0xaa; 31], "a short buffer is not written");
        if oxicrypt_integrity::verify_key_fingerprint().is_none() {
            let mut exact = [0xaau8; 32];
            // SAFETY: `exact` is valid for 32 bytes.
            assert_eq!(
                unsafe { crate::oxi_integrity_key_fingerprint(exact.as_mut_ptr(), exact.len()) },
                crate::OxiResult::NotOperational as core::ffi::c_int
            );
            assert_eq!(exact, [0xaa; 32]);
        }
    }

    /// The detail query sizes its output and refuses a short buffer.
    #[test]
    fn the_detail_query_reports_its_size() {
        let mut written = usize::MAX;
        // SAFETY: a null `written` is refused before any write.
        assert_eq!(
            unsafe {
                crate::oxi_integrity_status_detail(core::ptr::null_mut(), 0, core::ptr::null_mut())
            },
            crate::OxiResult::NullPointer as core::ffi::c_int
        );
        // SAFETY: `out` is null with length 0, `written` is a live local.
        let rc = unsafe {
            crate::oxi_integrity_status_detail(core::ptr::null_mut(), 0, &raw mut written)
        };
        match oxicrypt_integrity::status_detail() {
            None => {
                assert_eq!(rc, crate::OxiResult::NotOperational as core::ffi::c_int);
                assert_eq!(written, 0);
            }
            Some(text) => {
                assert_eq!(rc, crate::OxiResult::BufferTooSmall as core::ffi::c_int);
                assert_eq!(written, text.len() + 1);
            }
        }
    }

    /// The embedded manifest must not contain either integrity-slot magic.
    ///
    /// The artifact's integrity slot is located by scanning its on-disk
    /// bytes for a header/footer magic pair, and a second match anywhere in
    /// the file makes the signer refuse the artifact as ambiguous, a hard
    /// failure.
    ///
    /// Both magics lead with `0xfc` / `0xfd`, which are not legal UTF-8 lead
    /// bytes, and the manifest is valid UTF-8, so the manifest cannot
    /// contain either. This test fails if a change to the magics or to the
    /// embedding breaks that.
    #[test]
    fn embedded_manifest_carries_neither_integrity_magic() {
        let bytes = LAMA_MANIFEST.as_bytes();
        let hdr = &oxicrypt_integrity::SLOT_HEADER_MAGIC;
        let ftr = &oxicrypt_integrity::SLOT_FOOTER_MAGIC;
        assert!(
            !bytes.windows(hdr.len()).any(|w| w == hdr),
            "embedded LAMA manifest contains SLOT_HEADER_MAGIC"
        );
        assert!(
            !bytes.windows(ftr.len()).any(|w| w == ftr),
            "embedded LAMA manifest contains SLOT_FOOTER_MAGIC"
        );

        // Positive control: the same scan finds a sequence that IS present, so
        // a silently broken search cannot pass as a clean result.
        let present = b"lama: ";
        assert!(
            bytes.windows(present.len()).any(|w| w == present),
            "the scan found nothing at all — the probe is broken, not the manifest"
        );
    }

    /// The manifest is NUL-terminated exactly once, at the end.
    #[test]
    fn embedded_manifest_is_nul_terminated_once() {
        let bytes = LAMA_MANIFEST.as_bytes();
        // The first NUL must be the last byte: an interior one would truncate
        // the document silently for any C consumer calling strlen.
        assert_eq!(bytes.iter().position(|b| *b == 0), Some(bytes.len() - 1));
        assert_eq!(bytes.last(), Some(&0u8));
    }
}

#[cfg(test)]
#[allow(clippy::panic)]
mod partial_output_tests {
    use super::*;
    use crate::rbg::WRITES_BEFORE_REFUSAL;
    use core::ptr;

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// Makes the module operational.
    fn setup() {
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    /// Each HMAC function returns `InvalidInput` for a key of 13 bytes and
    /// leaves its output untouched, and gives a 14-byte key's MAC.
    #[test]
    fn hmac_key_under_fourteen_bytes_is_invalid_input() {
        type Function = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut u8) -> c_int;

        setup();
        let cases: [(Function, usize); 7] = [
            (oxi_hmac_sha256, 32),
            (oxi_hmac_sha384, 48),
            (oxi_hmac_sha512, 64),
            (oxi_hmac_sha3_224, 28),
            (oxi_hmac_sha3_256, 32),
            (oxi_hmac_sha3_384, 48),
            (oxi_hmac_sha3_512, 64),
        ];
        let key = [0x0B_u8; 14];
        for (hmac, len) in cases {
            let mut out = [0xA5_u8; 64];
            // SAFETY: the key, the data and `out` are locals of at least the
            // lengths passed, and `out` holds the longest MAC.
            let mut call = |key_len: usize| unsafe {
                hmac(key.as_ptr(), key_len, b"abc".as_ptr(), 3, out.as_mut_ptr())
            };
            assert_eq!(call(13), R::InvalidInput as c_int);
            assert_eq!(out, [0xA5_u8; 64]);
            // SAFETY: as above.
            let accepted = unsafe { hmac(key.as_ptr(), 14, b"abc".as_ptr(), 3, out.as_mut_ptr()) };
            assert_eq!(accepted, R::Ok as c_int);
            assert!(out.iter().take(len).any(|&b| b != 0xA5));
            assert!(out.iter().skip(len).all(|&b| b == 0xA5));
        }
        // RFC 4231 test case 1.
        let (key, data, mut out) = ([0x0B_u8; 20], b"Hi There", [0_u8; 32]);
        // SAFETY: as above.
        let accepted =
            unsafe { oxi_hmac_sha256(key.as_ptr(), 20, data.as_ptr(), 8, out.as_mut_ptr()) };
        assert_eq!(accepted, R::Ok as c_int);
        assert_eq!(
            out,
            [
                0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
                0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
                0x2e, 0x32, 0xcf, 0xf7,
            ]
        );
    }

    /// `oxi_rsa_2048_sign_pss_sha256` writes a signature that verifies over
    /// the message it was given, and leaves its output untouched when the
    /// DRBG handle has no instantiation.
    #[test]
    fn rsa_2048_pss_signature_verifies_and_a_refusal_writes_nothing() {
        setup();
        let mut drbg = ptr::null_mut();
        let mut fresh = ptr::null_mut();
        let mut key = ptr::null_mut();
        let mut modulus = [0_u8; 256];
        let mut signature = [0xA5_u8; 256];
        let mut untouched = [0xA5_u8; 256];
        let msg = b"rsa2048 pss through c";
        // SAFETY: the three handles are live from their constructors to
        // their `_free` calls, and every buffer outlives the calls and has the
        // size the function reads or writes.
        unsafe {
            assert_eq!(crate::drbg::oxi_hmac_drbg_sha256_new(&raw mut drbg), 0);
            assert_eq!(crate::drbg::oxi_hmac_drbg_sha256_new(&raw mut fresh), 0);
            assert_eq!(
                crate::drbg::oxi_hmac_drbg_sha256_instantiate_from_module(drbg, ptr::null(), 0),
                0
            );
            assert_eq!(
                oxi_rsa_2048_private_key_new_generate(drbg, 65537, &raw mut key),
                0
            );
            assert_eq!(oxi_rsa_2048_modulus(key, modulus.as_mut_ptr()), 0);
            let sign = |drbg, out: &mut [u8; 256]| {
                oxi_rsa_2048_sign_pss_sha256(key, drbg, msg.as_ptr(), msg.len(), out.as_mut_ptr())
            };
            assert_eq!(sign(fresh, &mut untouched), R::Uninstantiated as c_int);
            assert_eq!(sign(drbg, &mut signature), R::Ok as c_int);
            assert_eq!(
                oxi_rsa_pss_verify_2048_sha256(
                    modulus.as_ptr(),
                    65537,
                    msg.as_ptr(),
                    msg.len(),
                    signature.as_ptr()
                ),
                R::Ok as c_int
            );
            oxi_rsa_2048_private_key_free(key);
            crate::drbg::oxi_hmac_drbg_sha256_free(fresh);
            crate::drbg::oxi_hmac_drbg_sha256_free(drbg);
        }
        assert_eq!(untouched, [0xA5_u8; 256]);
    }

    /// A two-output key generation whose second write is refused zeroizes
    /// the first output: no private key survives a failed call.
    #[test]
    fn second_write_refused_zeroizes_first_output() {
        setup();
        let mut drbg = ptr::null_mut();
        let mut private = [0xA5_u8; 384];
        let mut public = [0x5A_u8; 384];
        // SAFETY: `drbg` is a writable local and the handle is live from
        // `_new` to `_free`; both key buffers are writable locals of the
        // sizes the function writes.
        let (healthy, refused) = unsafe {
            assert_eq!(crate::drbg::oxi_hmac_drbg_sha256_new(&raw mut drbg), 0);
            assert_eq!(
                crate::drbg::oxi_hmac_drbg_sha256_instantiate_from_module(drbg, ptr::null(), 0),
                0
            );
            let healthy =
                oxi_dh3072_generate_keypair(drbg, private.as_mut_ptr(), public.as_mut_ptr());
            let written = private.iter().any(|&b| b != 0xA5 && b != 0);
            assert!(written, "the healthy call wrote no private key");
            private = [0xA5_u8; 384];
            WRITES_BEFORE_REFUSAL.set(Some(1));
            let refused =
                oxi_dh3072_generate_keypair(drbg, private.as_mut_ptr(), public.as_mut_ptr());
            crate::drbg::oxi_hmac_drbg_sha256_free(drbg);
            (healthy, refused)
        };
        assert_eq!(healthy, R::Ok as c_int);
        assert_eq!(refused, R::NotOperational as c_int);
        assert_eq!(
            WRITES_BEFORE_REFUSAL.get(),
            None,
            "the refusal was not reached"
        );
        assert!(
            private.iter().all(|&b| b == 0),
            "the first output survived the failed second write"
        );
    }

    /// A staged single output whose write is refused zeroizes the caller's
    /// buffer.
    #[test]
    fn staged_output_refused_zeroizes_out() {
        setup();
        let mut out = [0xA5_u8; 16];
        WRITES_BEFORE_REFUSAL.set(Some(0));
        // SAFETY: `out` is a writable local of 16 bytes.
        let code = unsafe {
            staged_output(out.as_mut_ptr(), out.len(), 17, |buf| {
                buf.fill(7);
                R::Ok as c_int
            })
        };
        assert_eq!(code, R::NotOperational as c_int);
        assert!(out.iter().all(|&b| b == 0), "{out:?}");
        out = [0xA5_u8; 16];
        // SAFETY: as above.
        let code = unsafe {
            staged_output(out.as_mut_ptr(), out.len(), 17, |buf| {
                buf.fill(7);
                R::InvalidInput as c_int
            })
        };
        assert_eq!(code, R::InvalidInput as c_int);
        assert!(out.iter().all(|&b| b == 0), "{out:?}");
        // SAFETY: as above.
        let code = unsafe {
            staged_output(out.as_mut_ptr(), out.len(), 17, |buf| {
                buf.fill(7);
                R::Ok as c_int
            })
        };
        assert_eq!(code, R::Ok as c_int);
        assert!(out.iter().all(|&b| b == 7), "{out:?}");
    }

    /// A request of `cap` bytes or more is refused for its length and writes
    /// nothing to the caller's buffer: at `cap`, where `fill` refuses the
    /// length, and above it, where the request is staged at `cap` and even a
    /// `fill` that accepts the staged buffer is refused.
    #[test]
    fn staged_output_length_refusal_writes_nothing() {
        setup();
        let cases = [
            (17, R::OutputTooLong as c_int),
            (32, R::OutputTooLong as c_int),
            (32, R::Ok as c_int),
        ];
        for (len, fill_code) in cases {
            let mut out = [0xA5_u8; 32];
            // SAFETY: `out` is a writable local of at least `len` bytes.
            let code = unsafe {
                staged_output(out.as_mut_ptr(), len, 17, |buf| {
                    assert_eq!(buf.len(), 17, "the request was not staged at cap");
                    buf.fill(7);
                    fill_code
                })
            };
            assert_ne!(code, R::Ok as c_int, "len {len}");
            assert!(out.iter().all(|&b| b == 0xA5), "len {len}: {out:?}");
        }
    }

    /// A request below `cap` whose `fill` fails leaves the caller's buffer
    /// zeroized for its length and no further.
    #[test]
    fn staged_output_failed_fill_zeroizes_len_bytes() {
        setup();
        let mut out = [0xA5_u8; 32];
        // SAFETY: `out` is a writable local of 32 bytes.
        let code = unsafe {
            staged_output(out.as_mut_ptr(), 16, 17, |buf| {
                buf.fill(7);
                R::InvalidInput as c_int
            })
        };
        assert_eq!(code, R::InvalidInput as c_int);
        assert!(out[..16].iter().all(|&b| b == 0), "{out:?}");
        assert!(out[16..].iter().all(|&b| b == 0xA5), "{out:?}");
    }

    type Tls13 = unsafe extern "C" fn(
        *const u8,
        usize,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut u8,
        usize,
    ) -> c_int;

    /// When the state check before the copy refuses it, each TLS 1.3
    /// function returns `NotOperational = 1` and its output holds zeros for
    /// `out_len` bytes, the hash length `H`, and nothing past them is
    /// written; with no refusal, the same call writes its output. The
    /// context is `H` bytes, the transcript-hash length Derive-Secret takes.
    #[test]
    fn tls13_copy_refused_zeroes_output() {
        setup();
        let functions: [(&str, Tls13, usize); 4] = [
            (
                "oxi_tls13_hkdf_expand_label_sha256",
                oxi_tls13_hkdf_expand_label_sha256,
                32,
            ),
            (
                "oxi_tls13_hkdf_expand_label_sha384",
                oxi_tls13_hkdf_expand_label_sha384,
                48,
            ),
            (
                "oxi_tls13_derive_secret_sha256",
                oxi_tls13_derive_secret_sha256,
                32,
            ),
            (
                "oxi_tls13_derive_secret_sha384",
                oxi_tls13_derive_secret_sha384,
                48,
            ),
        ];
        let secret = [0x11_u8; 48];
        let label = b"c hs traffic";
        let context = [0x22_u8; 48];
        let mut ran = 0_usize;
        for refused in [true, false] {
            for (name, f, h) in functions {
                let mut buf = [0xA5_u8; 64];
                WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                // SAFETY: `secret` and `label` are locals of the length
                // passed with each, `context` holds at least the `h` bytes
                // passed, and `buf` at least the `h` bytes requested.
                let code = unsafe {
                    f(
                        secret.as_ptr(),
                        secret.len(),
                        label.as_ptr(),
                        label.len(),
                        context.as_ptr(),
                        h,
                        buf.as_mut_ptr(),
                        h,
                    )
                };
                let left = WRITES_BEFORE_REFUSAL.replace(None);
                let (out, guard) = buf.split_at(h);
                assert!(guard.iter().all(|&b| b == 0xA5), "{name}: {buf:?}");
                if refused {
                    assert_eq!(code, R::NotOperational as c_int, "{name}");
                    assert_eq!(left, None, "{name}: the refusal was not reached");
                    assert!(out.iter().all(|&b| b == 0), "{name}: {out:?}");
                } else {
                    assert_eq!(code, R::Ok as c_int, "{name}");
                    assert!(
                        out.iter().any(|&b| b != 0xA5 && b != 0),
                        "{name}: the control wrote no output"
                    );
                }
                ran += 1;
            }
        }
        assert_eq!(ran, 8, "not every case ran");
    }
}
