//! RSA signature verification in the C interface (FIPS 186-5 §5.4, RFC 8017
//! §8): the body of all eighteen functions, and the twelve with SHA-384 and
//! SHA-512. The six with SHA-256 are in `lib.rs`.

use core::ffi::c_int;

use oxicrypt_rsa::RsaHash::{self, Sha384, Sha512};
use oxicrypt_rsa::{
    SignatureError, pkcs1_v15_verify_2048, pkcs1_v15_verify_3072, pkcs1_v15_verify_4096,
    pss_verify_2048, pss_verify_3072, pss_verify_4096,
};

use crate::error::status_signature;
use crate::signed_message;

/// A verification function of `oxicrypt_rsa` for a modulus of `K` bytes.
type Verify<const K: usize> =
    fn(RsaHash, &[u8; K], u64, &[u8], &[u8; K]) -> Result<(), SignatureError>;

/// Checks the pointers and lengths as [`signed_message`] does, then calls
/// `function` and gives the code of its answer.
///
/// # Safety
///
/// `n` and `signature` must each be NULL or valid for reads of `K` bytes, and
/// `message` NULL or valid for reads of `message_len` bytes. No other thread
/// may write any of the three during the call.
pub(crate) unsafe fn verify<const K: usize>(
    function: Verify<K>,
    hash: RsaHash,
    n: *const u8,
    e: u64,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    match unsafe { signed_message(n, message, message_len, signature) } {
        Ok((n, message, signature)) => status_signature(function(hash, n, e, message, signature)),
        Err(e) => e as c_int,
    }
}

// ── RSA-2048 ─────────────────────────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
/// key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_2048_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_2048,
            Sha384,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 2048-bit RSA public
/// key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_2048_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_2048,
            Sha512,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
/// SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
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
///   PSS verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_2048_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_2048, Sha384, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

/// Verify an RSASSA-PSS signature with a 2048-bit RSA public key,
/// SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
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
///   PSS verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_2048_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_2048, Sha512, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

// ── RSA-3072 ─────────────────────────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
/// key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_3072_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_3072,
            Sha384,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 3072-bit RSA public
/// key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_3072_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_3072,
            Sha512,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
/// SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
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
///   PSS verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_3072_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_3072, Sha384, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

/// Verify an RSASSA-PSS signature with a 3072-bit RSA public key,
/// SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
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
///   PSS verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_3072_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_3072, Sha512, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

// ── RSA-4096 ─────────────────────────────────────────────────────

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
/// key, SHA-384 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_4096_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_4096,
            Sha384,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PKCS#1-v1.5 signature with a 4096-bit RSA public
/// key, SHA-512 hash (FIPS 186-5 §5.4 / RFC 8017 §8.2).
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
///   PKCS#1 v1.5 verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pkcs1_v15_verify_4096_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe {
        verify(
            pkcs1_v15_verify_4096,
            Sha512,
            n_ptr,
            e,
            msg_ptr,
            msg_len,
            sig_ptr,
        )
    }
}

/// Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
/// SHA-384 as both message hash and MGF1 hash, salt length 48 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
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
///   PSS verification with SHA-384.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_4096_sha384(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_4096, Sha384, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

/// Verify an RSASSA-PSS signature with a 4096-bit RSA public key,
/// SHA-512 as both message hash and MGF1 hash, salt length 64 bytes
/// (FIPS 186-5 §5.4 / RFC 8017 §8.1).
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
///   PSS verification with SHA-512.
/// - `NotOperational = 1`: the module leaves the operational state during
///   the verification, whichever answer it was.
/// - `InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is
///   even or below 65537, or the signature is not below the modulus.
/// - `TagMismatch = 22`: the signature does not verify.
/// - `Ok = 0`: the signature is valid.
///
/// # Safety
///
/// `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the length
/// above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No other
/// thread may write any of the three during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_rsa_pss_verify_4096_sha512(
    n_ptr: *const u8,
    e: u64,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    unsafe { verify(pss_verify_4096, Sha512, n_ptr, e, msg_ptr, msg_len, sig_ptr) }
}

#[cfg(kani)]
mod proofs {
    use crate::proofs::signed_message_ranges_are_the_contract;

    /// The pointer and length checks of the eighteen functions, which all go
    /// through [`super::verify`], accept exactly the arguments the contract
    /// states, at each of the three sizes.
    ///
    /// Bound: none. Every address and the length of the message are any
    /// `usize` of the 64-bit target the proof runs on.
    #[kani::proof]
    fn rsa_verify_arguments_are_checked() {
        signed_message_ranges_are_the_contract::<256, 256>();
        signed_message_ranges_are_the_contract::<384, 384>();
        signed_message_ranges_are_the_contract::<512, 512>();
    }
}

#[cfg(test)]
mod signatures;
/// The tests of the eighteen functions.
#[cfg(test)]
mod verify_tests;
