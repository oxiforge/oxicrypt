//! C ABI error codes and mapping from per-crate Error types.
//!
//! Each Rust error variant maps to an `OxiResult` discriminant.
//! `OxiResult::Internal = 255` is for memory that could not be allocated
//! and for cases that should not happen.
//!
//! Discriminants are banded by source crate so reviewers can locate
//! the originating failure mode at a glance:
//!
//! - 0:           Success
//! - 1-7:         `oxicrypt_module::Error` variants
//! - 8-9:         `oxicrypt_drbg::DrbgError` and `oxicrypt_module::RbgError` variants
//! - 10-12:       null pointer and buffer too small (FFI layer); output too long
//!   (FFI layer, `oxicrypt_kdf`, `oxicrypt_drbg`, `oxicrypt_module::RbgError`)
//! - 20-27:       `oxicrypt_aes::ModeError` variants; `TagMismatch` is also
//!   `oxicrypt_hmac::MacError::Mismatch`,
//!   `oxicrypt_ecdsa::SignatureError::Mismatch`,
//!   `oxicrypt_rsa::SignatureError::Mismatch`, a signature of another family
//!   that does not verify, and two strings that `oxi_secret_eq` finds unequal
//! - 28-30:       `IntegrityUnverified`
//!   (`oxicrypt_module::Error`), then the DRBG minimum-length refusals
//!   `EntropyInputTooShort` and `NonceTooShort`
//! - 31-33:       random bit generator refusals: `RbgTooWeak`
//!   (`oxicrypt_module::Error::RbgTooWeak`), then `Busy` and
//!   `EntropyUnavailable` (`oxicrypt_module::RbgError` variants; `Busy` is
//!   also returned for a DRBG, hash, HMAC, SHAKE or TLS record key handle
//!   another thread is using)
//! - 34:          `KeyExhausted` (`oxicrypt_module::Error`), a call that the
//!   key's invocation limit does not allow, or one on a closed TLS record key
//! - 35:          `RbgOutputRejected` (`oxicrypt_module::RbgError`): the P-256
//!   or P-384 scalar sampler rejected every draw it may make
//! - 255:         `Internal`: memory that could not be allocated, and every
//!   case that should not happen
//!
//! Two AES codes are mapped but returned by no exported function,
//! `InvalidIvLength = 21` and `InvalidTagLength = 25`: the C interface takes
//! no IV length, and the tag or MAC length is the key's.
//!
//! Three DRBG codes are mapped but returned by no exported function:
//! `ReseedRequired = 9`, `EntropyInputTooShort = 29` and
//! `NonceTooShort = 30`. They are unreachable because the C interface takes no
//! entropy input or nonce. Every C DRBG instantiate and reseed function
//! draws from the module's seed path, which supplies a full-length
//! entropy input and nonce, and a module-seeded DRBG reseeds itself at
//! its reseed interval. The forms that return these codes take a
//! caller-supplied entropy input and nonce: the `oxicrypt_drbg` testing
//! interface used by the CAVP tests (its `testing-interfaces` feature),
//! which this crate does not call.

use core::ffi::c_int;

/// C ABI status code returned by every `oxi_*` function that returns an `int`
/// status: `Ok = 0` is success, and non-zero values are distinct failure
/// modes.
///
/// These functions return a value of their own instead, never an `OxiResult`:
/// `oxi_abi_version` (the ABI number), `oxi_active_profile` (a profile code),
/// `oxi_active_acceleration` (the acceleration setting, 0 or 1),
/// `oxi_implementation_count` (a count), `oxi_is_operational` (1 or 0) and
/// `oxi_integrity_status` (the integrity indicator). `lama_manifest` returns
/// a string, and the `_free` functions return nothing.
///
/// Layout is fixed (`#[repr(C)]`) so the C-side typedef has stable
/// discriminants across cbindgen regenerations.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum OxiResult {
    /// Operation succeeded.
    Ok = 0,

    // Module-level errors (oxicrypt_module::Error)
    /// The module is not in its `Operational` state: call `oxi_init`, or restart the process if
    /// a self-test has failed.
    NotOperational = 1,
    /// Power-up self-test failed during init. Module is in terminal `Error` state.
    SelfTestFailed = 2,
    /// A conditional self-test failed during operation: a pairwise consistency test, or the
    /// validation of a new ECDH public key. The module is in its error state.
    ConditionalTestFailed = 3,
    /// Reserved for a repeated initialisation. No function of this ABI returns it: a repeated
    /// `oxi_init` returns `Ok = 0` while the module is operational and `NotOperational = 1`
    /// otherwise.
    AlreadyInitialized = 4,
    /// An argument the function does not accept: an invalid domain element (scalar, point), a
    /// length out of range or above `SIZE_MAX / 2`, overlapping ranges, a range past the top of
    /// the address space, a key handle of another mode, or a DRBG handle inherited across
    /// `fork`. An `oxi_aes_*_key_new*` function returns it for a key length other than 16, 24 or
    /// 32, for AES-XTS other than 32 or 64, for a TLS record key other than 16 or 32, and for a
    /// tag length, MAC length, data unit length, count or limit out of range;
    /// `oxi_aes_xts_key_new` also returns it for a key whose two halves are equal. A TLS record
    /// function returns it for a key handle that another process built or that was built for the
    /// other direction, for a content type of 0 to seal under TLS 1.3, and for a TLS 1.3 record
    /// that verifies and holds no content type, which closes the key. The ECDSA `_verify`
    /// functions return it for a public key that fails validation and for an `r` or `s` out of
    /// range. The RSA `_verify` functions return it for an invalid modulus or exponent and for a
    /// signature not below the modulus. The AES functions, the DRBG functions for their optional
    /// inputs, and the digest, HMAC, SHAKE, ECDSA `_verify` and RSA `_verify` functions for the
    /// message return it for a NULL pointer with a non-zero length where the pointer may be NULL
    /// with a length of 0. The ECDH shared-secret functions return it for a key handle of another
    /// type.
    ///
    /// The digest, HMAC and SHAKE functions also return it for:
    ///
    /// - a hash, HMAC or SHAKE handle of another type or kind;
    /// - a finalized hash or HMAC handle, and an update of a SHAKE handle after its first squeeze;
    /// - a hash, HMAC or SHAKE handle that another thread was using at a `fork`, in the child;
    /// - an HMAC key shorter than 14 bytes, or longer than 65,536;
    /// - a received MAC whose length is not that of the handle's MAC;
    /// - a message past the length bound of the SHA-2 function.
    InvalidInput = 5,
    /// The active algorithm profile does not admit the service, or the DRBG passed to it. The
    /// profile cannot change without a process restart. A retired function returns this code
    /// under every profile.
    AlgorithmRestricted = 6,
    /// A service the module names but does not provide.
    NotImplemented = 7,

    // DRBG errors (oxicrypt_drbg::DrbgError): state preconditions, kept
    // apart from `InvalidInput = 5` because the caller recovers
    // differently (`Uninstantiated` calls for an `instantiate`).
    /// The DRBG handle has no current instantiation: no `instantiate` has succeeded on it, or a
    /// later one failed after it had discarded the earlier state.
    Uninstantiated = 8,
    /// The DRBG's reseed counter passed the SP 800-90A Tables 2 and 3 reseed
    /// interval and the DRBG cannot reseed itself. No exported function
    /// returns it: every C DRBG handle is seeded by the module and
    /// reseeds itself at the interval. It is returned by `generate` on an
    /// `oxicrypt_drbg` instance instantiated through the testing interface
    /// with a caller-supplied entropy input, which does not reseed itself at
    /// the interval.
    ReseedRequired = 9,

    // FFI-layer errors, and the output bound shared by several crates
    /// Caller passed a NULL pointer where one is required, or a NULL pointer with a non-zero
    /// length. The AES functions, the DRBG functions for their optional inputs, and the digest,
    /// HMAC, SHAKE, ECDSA `_verify` and RSA `_verify` functions for the message return
    /// `InvalidInput = 5` in the second case.
    NullPointer = 10,
    /// Caller-allocated output buffer is smaller than the documented minimum. For AES-KWP,
    /// `out_cap` is below the wrapped length or, once the key has verified, below the unwrapped
    /// length. For `oxi_hash_finalize` and `oxi_hmac_finalize`, `out_cap` is below the length of
    /// the digest or MAC. For a TLS record seal, `record_cap` is below the length of the record,
    /// and for an open, `content_cap` is below that of the decrypted body. Nothing is written to
    /// that buffer; `oxi_integrity_status_detail` still writes the size it needs to `*written`.
    BufferTooSmall = 11,
    /// Output bound exceeded. It is returned for:
    ///
    /// - a DRBG `generate` request above 65,536 bytes, `2^19` bits
    ///   (SP 800-90A Rev. 1 Tables 2 and 3, `max_number_of_bits_per_request`),
    ///   from `oxi_drbg_generate`, `oxi_hmac_drbg_<hash>_generate`,
    ///   `oxi_hash_drbg_<hash>_generate` and `oxi_ctr_drbg_<aes>_generate_df`;
    /// - an HKDF output above `255 * HashLen` bytes (RFC 5869 §2.3), from
    ///   `oxi_hkdf_<hash>`, `oxi_hkdf_sha256_expand` and
    ///   `oxi_hkdf_sha384_expand`;
    /// - an HKDF-Expand-Label output above `255 * HashLen` bytes (RFC 5869
    ///   §2.3), from `oxi_tls13_hkdf_expand_label_<hash>`;
    /// - a TLS 1.2 key block above 256 bytes, from
    ///   `oxi_tls12_key_expansion_<hash>`;
    /// - a PBKDF2 or SP 800-108 output above the C functions' 16,320-byte
    ///   maximum, from `oxi_pbkdf2_hmac_<hash>` and each `oxi_kbkdf_*`
    ///   function;
    /// - a SHAKE request above 65,536 bytes, from `oxi_shake128`,
    ///   `oxi_shake256` and `oxi_shake_squeeze`.
    ///
    /// A DRBG request can be split into several calls, and a longer SHAKE
    /// output comes from successive `oxi_shake_squeeze` calls on one handle.
    /// A KDF request cannot be split: a
    /// second call with the same inputs returns the same bytes, so the
    /// remedy there is an output within the maximum.
    OutputTooLong = 12,

    // AES-mode errors (oxicrypt_aes::ModeError)
    /// An AES-CBC input is not a multiple of 16 bytes. An empty one returns
    /// `InvalidPayloadLength = 26`.
    NotBlockAligned = 20,
    /// An IV length is not the mode's. No exported function returns it: the
    /// C interface takes no IV length.
    InvalidIvLength = 21,
    /// Cryptographic verification mismatched, or two compared strings differ.
    ///
    /// Covers the tag of AES-GCM, AES-CCM and a TLS record, a CMAC, an HMAC,
    /// the integrity check value of AES-KW and AES-KWP, and signature
    /// verification by every signature `_verify` function. For ECDSA and RSA
    /// it means only that the signature does not verify: an invalid public
    /// key, an `r` or `s` out of range or an RSA signature not below the
    /// modulus is `InvalidInput = 5`. The semantic is uniform: "the
    /// cryptographic verification primitive ran cleanly but the result
    /// disagrees with the claimed value." Distinct from
    /// [`OxiResult::InvalidInput`] (= 5), which signals input that failed
    /// to decode BEFORE any cryptographic comparison. `oxi_aes_ccm_open`
    /// also returns it for a nonce outside 7 to 13 bytes and for a
    /// ciphertext too long for its nonce. The AES functions write no
    /// output when they return this code.
    ///
    /// `oxi_secret_eq` returns it for two strings that it finds unequal.
    TagMismatch = 22,
    /// An AES-KW or AES-KWP input is too short or not a multiple of 8
    /// bytes: a KW plaintext below 16 bytes, a KW ciphertext below 24, a
    /// KWP ciphertext below 16, or any of these that is not a multiple of
    /// 8; or an empty KWP plaintext. Or an AES-XTS input is not of the
    /// key's data unit length. Or a TLS record to open is shorter than its
    /// 5-byte header, or its length field is under the least its version
    /// allows or is not the length of what follows the header.
    LengthMismatch = 23,
    /// `oxi_aes_ccm_seal` was given a nonce outside 7 to 13 bytes.
    /// `oxi_aes_ccm_open` returns `TagMismatch = 22` for one.
    InvalidNonceLength = 24,
    /// A tag or MAC length is not the key's. No exported function returns
    /// it: the C interface takes the length from the key, and a constructor
    /// given a length its mode does not allow returns `InvalidInput = 5`.
    InvalidTagLength = 25,
    /// An AES input is longer than the mode allows: a GCM text above
    /// 2^36 − 32 bytes, an `oxi_aes_ccm_seal` payload of 2^(8 × (15 − n))
    /// bytes or more under a nonce of n bytes, a KW plaintext of 2^54
    /// semiblocks of 8 bytes or more, a KW ciphertext above 2^54
    /// semiblocks, a KWP plaintext above 2^32 − 8 bytes or a KWP ciphertext
    /// above 2^32. Or the content and padding of a TLS record are above 2^14
    /// bytes together, or the length field of one to open is above 2^14 + 17
    /// in TLS 1.3 or 2^14 + 24 in TLS 1.2. Or an AES-CBC input is empty.
    InvalidPayloadLength = 26,
    /// The associated data of an AES-GCM call is longer than 2^61 − 1
    /// bytes. No AES-CCM function returns it: associated data above
    /// `SIZE_MAX / 2` bytes returns `InvalidInput = 5`.
    InvalidAadLength = 27,
    /// The module was initialised without the pre-operational software
    /// integrity test, so it was never verified against its integrity
    /// signature. Distinct from `SelfTestFailed`: no test failed, none ran.
    IntegrityUnverified = 28,
    /// A DRBG instantiate or reseed was given an entropy input shorter than
    /// the minimum for the instantiated security strength (SP 800-90A Rev. 1
    /// Tables 2 and 3). No exported function returns it: the C
    /// interface takes no entropy input, and the module's seed path supplies
    /// a full-length one. It is returned by the `oxicrypt_drbg` testing
    /// interface's caller-entropy forms: HMAC_DRBG and Hash_DRBG
    /// `instantiate` and `reseed`, and CTR_DRBG `instantiate_df` and
    /// `reseed_df`. Distinct from `InvalidInput = 5`, which an over-long
    /// input returns, as does CTR_DRBG `instantiate_no_df` or `reseed_no_df`
    /// seed material that is not exactly `seedlen` bytes.
    EntropyInputTooShort = 29,
    /// A DRBG instantiate was given a nonce shorter than half the
    /// instantiated security strength, the module's nonce floor
    /// (permitted by SP 800-90A Rev. 1 §9.1 step 8; a shorter nonce that
    /// would meet only the uniqueness condition of §8.6.7 is refused). No
    /// exported function returns it: the C interface takes no
    /// nonce, and the module's seed path supplies a full-length one. It is
    /// returned by the `oxicrypt_drbg` testing interface's caller-nonce
    /// forms: HMAC_DRBG and Hash_DRBG `instantiate`, and CTR_DRBG
    /// `instantiate_df`.
    NonceTooShort = 30,
    /// The random bit generator handed to a service has a security strength
    /// below what that service requires. Pass a DRBG of a higher strength.
    RbgTooWeak = 31,
    /// The DRBG handle, or the TLS record key, hash, HMAC or SHAKE handle, is
    /// in use by another call, or the module's seed path was held by another
    /// thread for longer than its wait bound. No output was written; retry
    /// after a pause. A call that finds the handle in use changes nothing.
    /// When the seed path was busy, an `oxi_aes_gcm_seal`
    /// whose DRBG was due a reseed has spent one invocation of its key, and
    /// an instantiation leaves its DRBG handle uninstantiated.
    Busy = 32,
    /// The entropy source failed while seeding or testing. The module has
    /// entered its error state, and every later service returns
    /// `NotOperational = 1` until the process restarts.
    EntropyUnavailable = 33,
    /// The key cannot serve the call within the number of invocations its
    /// mode permits under one key. Nothing was written and no IV was
    /// generated; establish a new key. An AES-GCM key has reached its limit,
    /// 2^32 encryptions (SP 800-38D §8.3) or the lower limit it was given,
    /// and stays exhausted. An AES-CCM key refuses a call that would take its
    /// count past 2^61 block-cipher invocations (SP 800-38C §5.1) and leaves
    /// the count as it was, so a shorter message may still succeed. A TLS
    /// record key has sealed 23,726,566 records or opened 2^64 − 1, or an
    /// earlier failure has closed it, and it stays so.
    KeyExhausted = 34,
    /// The DRBG passed to a P-256 or P-384 key generation or signature gave
    /// 64 outputs in a row outside the range a private key or per-message
    /// secret is made from. A working DRBG does not do this: stop using that
    /// handle. Nothing was written, and the module stays operational.
    RbgOutputRejected = 35,

    /// Memory could not be allocated, for the handle in a constructor or for
    /// the buffer in which an operation stages its output, as every AES
    /// operation but `oxi_aes_cmac_verify` and the three functions that write
    /// SHAKE output do. Or a case that should not
    /// happen, including an error variant this mapping does not name.
    Internal = 255,
}

impl From<oxicrypt_module::Error> for OxiResult {
    fn from(e: oxicrypt_module::Error) -> Self {
        match e {
            // A repeated initialisation of a module whose first one failed:
            // the module is not operational.
            oxicrypt_module::Error::NotOperational { .. }
            | oxicrypt_module::Error::AlreadyFailed => OxiResult::NotOperational,
            oxicrypt_module::Error::SelfTestFailed { .. } => OxiResult::SelfTestFailed,
            oxicrypt_module::Error::ConditionalTestFailed { .. } => {
                OxiResult::ConditionalTestFailed
            }
            oxicrypt_module::Error::AlreadyInitialized => OxiResult::AlreadyInitialized,
            oxicrypt_module::Error::InvalidInput => OxiResult::InvalidInput,
            oxicrypt_module::Error::AlgorithmRestricted { .. } => OxiResult::AlgorithmRestricted,
            oxicrypt_module::Error::NotImplemented => OxiResult::NotImplemented,
            oxicrypt_module::Error::IntegrityNotAttested => OxiResult::IntegrityUnverified,
            oxicrypt_module::Error::EntropyInputTooShort => OxiResult::EntropyInputTooShort,
            oxicrypt_module::Error::NonceTooShort => OxiResult::NonceTooShort,
            oxicrypt_module::Error::Rbg(rbg) => match rbg {
                oxicrypt_module::RbgError::Uninstantiated => OxiResult::Uninstantiated,
                oxicrypt_module::RbgError::ReseedRequired => OxiResult::ReseedRequired,
                oxicrypt_module::RbgError::RequestTooLong => OxiResult::OutputTooLong,
                oxicrypt_module::RbgError::EntropyUnavailable => OxiResult::EntropyUnavailable,
                oxicrypt_module::RbgError::NotOperational => OxiResult::NotOperational,
                oxicrypt_module::RbgError::Busy => OxiResult::Busy,
                oxicrypt_module::RbgError::OutputRejected => OxiResult::RbgOutputRejected,
            },
            oxicrypt_module::Error::RbgTooWeak => OxiResult::RbgTooWeak,
            oxicrypt_module::Error::KeyExhausted => OxiResult::KeyExhausted,
            // `oxicrypt_module::Error` is non-exhaustive, so a variant it
            // adds later reaches this arm and reports `Internal` until it is
            // mapped above.
            _ => OxiResult::Internal,
        }
    }
}

impl From<oxicrypt_aes::ModeError> for OxiResult {
    fn from(e: oxicrypt_aes::ModeError) -> Self {
        match e {
            oxicrypt_aes::ModeError::NotBlockAligned => OxiResult::NotBlockAligned,
            oxicrypt_aes::ModeError::InvalidIvLength => OxiResult::InvalidIvLength,
            oxicrypt_aes::ModeError::TagMismatch => OxiResult::TagMismatch,
            oxicrypt_aes::ModeError::LengthMismatch => OxiResult::LengthMismatch,
            oxicrypt_aes::ModeError::InvalidNonceLength => OxiResult::InvalidNonceLength,
            oxicrypt_aes::ModeError::InvalidTagLength => OxiResult::InvalidTagLength,
            oxicrypt_aes::ModeError::InvalidPayloadLength => OxiResult::InvalidPayloadLength,
            oxicrypt_aes::ModeError::InvalidAadLength => OxiResult::InvalidAadLength,
            oxicrypt_aes::ModeError::Rbg(e) => OxiResult::from(oxicrypt_module::Error::Rbg(e)),
            oxicrypt_aes::ModeError::RbgTooWeak => OxiResult::RbgTooWeak,
            oxicrypt_aes::ModeError::Module(e) => OxiResult::from(e),
            // `oxicrypt_aes::ModeError` is non-exhaustive, so a variant it
            // adds later reaches this arm and reports `Internal` until it is
            // mapped above.
            _ => OxiResult::Internal,
        }
    }
}

impl From<oxicrypt_hmac::MacError> for OxiResult {
    fn from(e: oxicrypt_hmac::MacError) -> Self {
        match e {
            oxicrypt_hmac::MacError::Mismatch => OxiResult::TagMismatch,
            oxicrypt_hmac::MacError::Module(e) => OxiResult::from(e),
            // `oxicrypt_hmac::MacError` is non-exhaustive, so a variant it
            // adds later reaches this arm and reports `Internal` until it is
            // mapped above.
            _ => OxiResult::Internal,
        }
    }
}

impl From<oxicrypt_ecdsa::SignatureError> for OxiResult {
    fn from(e: oxicrypt_ecdsa::SignatureError) -> Self {
        match e {
            oxicrypt_ecdsa::SignatureError::Mismatch => OxiResult::TagMismatch,
            oxicrypt_ecdsa::SignatureError::Module(e) => OxiResult::from(e),
            // `oxicrypt_ecdsa::SignatureError` is non-exhaustive, so a
            // variant it adds later reaches this arm and reports `Internal`
            // until it is mapped above.
            _ => OxiResult::Internal,
        }
    }
}

impl From<oxicrypt_rsa::SignatureError> for OxiResult {
    fn from(e: oxicrypt_rsa::SignatureError) -> Self {
        match e {
            oxicrypt_rsa::SignatureError::Mismatch => OxiResult::TagMismatch,
            oxicrypt_rsa::SignatureError::Module(e) => OxiResult::from(e),
            // `oxicrypt_rsa::SignatureError` is non-exhaustive, so a variant
            // it adds later reaches this arm and reports `Internal` until it
            // is mapped above.
            _ => OxiResult::Internal,
        }
    }
}

/// Convert the answer of an ECDSA or RSA verification into the C `int` status
/// code.
pub(crate) fn status_signature<E>(r: Result<(), E>) -> c_int
where
    OxiResult: From<E>,
{
    r.map_or_else(OxiResult::from, |()| OxiResult::Ok) as c_int
}

/// Convert a `Result<(), oxicrypt_module::Error>` into the C `int` status code.
pub(crate) fn status_module(r: Result<(), oxicrypt_module::Error>) -> c_int {
    match r {
        Ok(()) => OxiResult::Ok as c_int,
        Err(e) => OxiResult::from(e) as c_int,
    }
}

impl From<oxicrypt_kdf::KdfError> for OxiResult {
    fn from(e: oxicrypt_kdf::KdfError) -> Self {
        match e {
            oxicrypt_kdf::KdfError::Module(m) => OxiResult::from(m),
            oxicrypt_kdf::KdfError::OutputTooLong => OxiResult::OutputTooLong,
        }
    }
}

/// Convert a `Result<(), oxicrypt_kdf::KdfError>` into the C `int` status code.
pub(crate) fn status_kdf(r: Result<(), oxicrypt_kdf::KdfError>) -> c_int {
    match r {
        Ok(()) => OxiResult::Ok as c_int,
        Err(e) => OxiResult::from(e) as c_int,
    }
}

impl From<oxicrypt_drbg::DrbgError> for OxiResult {
    fn from(e: oxicrypt_drbg::DrbgError) -> Self {
        match e {
            oxicrypt_drbg::DrbgError::Uninstantiated => OxiResult::Uninstantiated,
            oxicrypt_drbg::DrbgError::ReseedRequired => OxiResult::ReseedRequired,
            // The SP 800-90A Tables 2 and 3 bounds on the personalization string
            // and additional input, and CTR_DRBG's seed-length mismatch,
            // share `InvalidInput = 5` with the module's own input refusal
            // because the caller's recovery is the same.
            oxicrypt_drbg::DrbgError::InputTooLong
            | oxicrypt_drbg::DrbgError::InvalidSeedLength => OxiResult::InvalidInput,
            // SP 800-90A Tables 2 and 3 max_number_of_bits_per_request.
            oxicrypt_drbg::DrbgError::RequestTooLong => OxiResult::OutputTooLong,
            oxicrypt_drbg::DrbgError::EntropyInputTooShort => OxiResult::EntropyInputTooShort,
            oxicrypt_drbg::DrbgError::Module(m) => OxiResult::from(m),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_error_maps_to_distinct_oxi_results() {
        // `AlreadyFailed` shares `NotOperational` by design. The list is
        // kept by hand, so a variant the module adds is not caught here.
        let mappings = [
            (
                OxiResult::from(oxicrypt_module::Error::NotOperational {
                    current: oxicrypt_module::State::PowerOff,
                }),
                OxiResult::NotOperational,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::SelfTestFailed { test: "test_kat" }),
                OxiResult::SelfTestFailed,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::ConditionalTestFailed {
                    reason: "drbg_crngt",
                }),
                OxiResult::ConditionalTestFailed,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::AlreadyInitialized),
                OxiResult::AlreadyInitialized,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::AlreadyFailed),
                OxiResult::NotOperational,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::InvalidInput),
                OxiResult::InvalidInput,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::NotImplemented),
                OxiResult::NotImplemented,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::AlgorithmRestricted {
                    service: oxicrypt_module::Service::Sha256,
                }),
                OxiResult::AlgorithmRestricted,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::IntegrityNotAttested),
                OxiResult::IntegrityUnverified,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::EntropyInputTooShort),
                OxiResult::EntropyInputTooShort,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::NonceTooShort),
                OxiResult::NonceTooShort,
            ),
            (
                OxiResult::from(oxicrypt_module::Error::KeyExhausted),
                OxiResult::KeyExhausted,
            ),
        ];
        assert_eq!(mappings.len(), 12, "one case per variant named above");
        for (got, expected) in mappings {
            assert_ne!(got, OxiResult::Internal);
            assert_eq!(got, expected);
        }
    }

    #[test]
    fn rbg_error_codes_map() {
        use oxicrypt_module::{Error, RbgError};
        let mappings = [
            (Error::Rbg(RbgError::Uninstantiated), 8),
            (Error::Rbg(RbgError::ReseedRequired), 9),
            (Error::Rbg(RbgError::RequestTooLong), 12),
            (Error::Rbg(RbgError::EntropyUnavailable), 33),
            (Error::Rbg(RbgError::NotOperational), 1),
            (Error::Rbg(RbgError::Busy), 32),
            (Error::RbgTooWeak, 31),
        ];
        assert_eq!(mappings.len(), 7);
        for (error, code) in mappings {
            assert_eq!(OxiResult::from(error) as i32, code, "{error:?}");
        }
        assert_eq!(OxiResult::RbgTooWeak as i32, 31);
        assert_eq!(OxiResult::Busy as i32, 32);
        assert_eq!(OxiResult::EntropyUnavailable as i32, 33);
        assert_eq!(
            OxiResult::from(oxicrypt_drbg::DrbgError::InputTooLong) as i32,
            5
        );
        assert_eq!(
            OxiResult::from(oxicrypt_drbg::DrbgError::RequestTooLong) as i32,
            12
        );
    }

    #[test]
    fn rbg_output_rejected_is_35() {
        use oxicrypt_module::{Error, RbgError};
        let code = OxiResult::from(Error::Rbg(RbgError::OutputRejected));
        assert_eq!(code as i32, 35);
    }

    #[test]
    fn drbg_entropy_too_short_maps_apart_from_too_long() {
        assert_eq!(
            OxiResult::from(oxicrypt_drbg::DrbgError::EntropyInputTooShort),
            OxiResult::EntropyInputTooShort
        );
        assert_eq!(
            OxiResult::from(oxicrypt_drbg::DrbgError::InputTooLong),
            OxiResult::InvalidInput
        );
        assert_eq!(OxiResult::EntropyInputTooShort as i32, 29);
        assert_eq!(OxiResult::NonceTooShort as i32, 30);
    }

    #[test]
    fn aes_mode_error_maps_to_distinct_oxi_results() {
        let mappings = [
            (
                OxiResult::from(oxicrypt_aes::ModeError::TagMismatch),
                OxiResult::TagMismatch,
            ),
            (
                OxiResult::from(oxicrypt_aes::ModeError::InvalidIvLength),
                OxiResult::InvalidIvLength,
            ),
            (
                OxiResult::from(oxicrypt_aes::ModeError::LengthMismatch),
                OxiResult::LengthMismatch,
            ),
            (
                OxiResult::from(oxicrypt_aes::ModeError::Module(
                    oxicrypt_module::Error::KeyExhausted,
                )),
                OxiResult::KeyExhausted,
            ),
            (
                OxiResult::from(oxicrypt_aes::ModeError::Rbg(
                    oxicrypt_module::RbgError::EntropyUnavailable,
                )),
                OxiResult::EntropyUnavailable,
            ),
        ];
        for (got, expected) in mappings {
            assert_eq!(got, expected);
        }
        assert_eq!(OxiResult::KeyExhausted as i32, 34);
        assert_eq!(OxiResult::EntropyUnavailable as i32, 33);
    }

    /// Every `ModeError` variant that `oxicrypt_aes::mode_error_variants`
    /// yields has the code written for it here, so none of them reaches the
    /// wildcard arm that reports `Internal = 255`. A variant added to the
    /// enum does not compile until that function has an arm for it, and is
    /// compared here only if an arm yields it.
    #[test]
    fn every_aes_mode_error_variant_maps_below_internal() {
        use oxicrypt_aes::ModeError;
        use oxicrypt_module::{Error, RbgError};
        let expected: [(ModeError, i32); 11] = [
            (ModeError::NotBlockAligned, 20),
            (ModeError::InvalidIvLength, 21),
            (ModeError::TagMismatch, 22),
            (ModeError::LengthMismatch, 23),
            (ModeError::InvalidNonceLength, 24),
            (ModeError::InvalidTagLength, 25),
            (ModeError::InvalidPayloadLength, 26),
            (ModeError::InvalidAadLength, 27),
            (ModeError::Rbg(RbgError::Busy), 32),
            (ModeError::RbgTooWeak, 31),
            (ModeError::Module(Error::InvalidInput), 5),
        ];
        let mapped: Vec<(ModeError, i32)> = oxicrypt_aes::mode_error_variants()
            .map(|error| (error, OxiResult::from(error) as i32))
            .collect();
        assert_eq!(mapped, expected);
    }

    /// A MAC that does not verify is code 22, and a refusal of the module
    /// keeps its own code.
    #[test]
    fn mac_error_maps_to_distinct_oxi_results() {
        use oxicrypt_hmac::MacError;
        use oxicrypt_module::Error;
        let mappings = [
            (MacError::Mismatch, 22),
            (MacError::Module(Error::InvalidInput), 5),
            (MacError::Module(Error::KeyExhausted), 34),
        ];
        for (error, expected) in mappings {
            assert_eq!(OxiResult::from(error) as i32, expected);
        }
    }

    /// A signature that does not verify is code 22, and an invalid key or
    /// malformed signature keeps the code of the module's refusal.
    #[test]
    fn signature_error_maps_to_distinct_oxi_results() {
        use oxicrypt_ecdsa::SignatureError as Ecdsa;
        use oxicrypt_module::Error;
        use oxicrypt_rsa::SignatureError as Rsa;
        assert_eq!(OxiResult::from(Ecdsa::Mismatch) as i32, 22);
        assert_eq!(OxiResult::from(Rsa::Mismatch) as i32, 22);
        for (error, expected) in [(Error::InvalidInput, 5), (Error::KeyExhausted, 34)] {
            assert_eq!(OxiResult::from(Ecdsa::Module(error)) as i32, expected);
            assert_eq!(OxiResult::from(Rsa::Module(error)) as i32, expected);
        }
    }

    #[test]
    fn status_helpers_convert_results() {
        let module_ok: Result<(), oxicrypt_module::Error> = Ok(());
        assert_eq!(status_module(module_ok), 0);
        let module_err: Result<(), oxicrypt_module::Error> =
            Err(oxicrypt_module::Error::InvalidInput);
        assert_eq!(status_module(module_err), OxiResult::InvalidInput as i32);
    }

    #[test]
    fn kdf_error_maps_to_distinct_oxi_results() {
        assert_eq!(
            OxiResult::from(oxicrypt_kdf::KdfError::OutputTooLong),
            OxiResult::OutputTooLong
        );
        assert_eq!(
            OxiResult::from(oxicrypt_kdf::KdfError::Module(
                oxicrypt_module::Error::InvalidInput
            )),
            OxiResult::InvalidInput
        );
        let kdf_ok: Result<(), oxicrypt_kdf::KdfError> = Ok(());
        assert_eq!(status_kdf(kdf_ok), 0);
        let kdf_err: Result<(), oxicrypt_kdf::KdfError> =
            Err(oxicrypt_kdf::KdfError::OutputTooLong);
        assert_eq!(status_kdf(kdf_err), OxiResult::OutputTooLong as i32);
    }
}
