//! TLS 1.2 KDF per SP 800-135 Rev. 1 §4.2.2 with the extended master
//! secret of RFC 7627, and the TLS 1.3 KDF (HKDF-Expand-Label,
//! Derive-Secret) per RFC 8446 §7.1.
//!
//! # Approved services
//!
//! | Service | Printed name | Hash | Functions |
//! |---|---|---|---|
//! | `Service::Tls12KdfSha256` | `TLS 1.2 KDF (HMAC-SHA-256)` | SHA-256 | [`tls12_extended_master_secret`], [`tls12_key_expansion`] |
//! | `Service::Tls12KdfSha384` | `TLS 1.2 KDF (HMAC-SHA-384)` | SHA-384 | [`tls12_extended_master_secret`], [`tls12_key_expansion`] |
//! | `Service::Tls12KdfSha512` | `TLS 1.2 KDF (HMAC-SHA-512)` | SHA-512 | [`tls12_extended_master_secret`], [`tls12_key_expansion`] |
//! | `Service::Tls13KdfSha256` | `TLS 1.3 KDF (HMAC-SHA-256)` | SHA-256 | [`tls13_hkdf_expand_label`], [`tls13_derive_secret`] |
//! | `Service::Tls13KdfSha384` | `TLS 1.3 KDF (HMAC-SHA-384)` | SHA-384 | [`tls13_hkdf_expand_label`], [`tls13_derive_secret`] |
//!
//! Each function in the table above is generic over the HMAC `P` and gated on
//! `P::SERVICE`, the service of its TLS version and that hash. The hash is
//! fixed at compile time: the TLS 1.2 functions take a [`Tls12Prf`], which
//! is implemented for `HmacSha256`, `HmacSha384` and `HmacSha512` only, and
//! the TLS 1.3 functions a [`Tls13Prf`], implemented for `HmacSha256` and
//! `HmacSha384` only. Both traits are sealed. Each function in the table
//! above checks, in order, that the module is `Operational`
//! ([`Error::NotOperational`]), that the active algorithm profile admits
//! `P::SERVICE` ([`Error::AlgorithmRestricted`]), and then its inputs.
//!
//! The derivation functions return [`KdfError`]: a module error arrives as
//! [`KdfError::Module`], and an output longer than the function's maximum
//! as [`KdfError::OutputTooLong`]. The two self-tests return
//! [`SelfTestFailure`].
//!
//! The TLS 1.2 KDF is the RFC 7627 form only. The crate offers no
//! derivation of a master secret without the extended master secret, and
//! no TLS 1.2 PRF over a caller-chosen label:
//!
//! ```compile_fail,E0425
//! use oxicrypt_hmac::HmacSha256;
//! let mut key_block = [0u8; 64];
//! let _ = oxicrypt_tls_kdf::tls12_master_secret::<HmacSha256, 32>(
//!     &[1u8; 48], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 32], &mut key_block,
//! );
//! ```
//!
//! ```compile_fail,E0425
//! use oxicrypt_hmac::HmacSha256;
//! let mut key_block = [0u8; 64];
//! let _ = oxicrypt_tls_kdf::tls12_master_secret_internal::<HmacSha256, 32>(
//!     &[1u8; 48], &[2u8; 32], &[3u8; 32], &[4u8; 32], &[5u8; 32], &mut key_block,
//! );
//! ```
//!
//! ```compile_fail,E0425
//! use oxicrypt_hmac::HmacSha256;
//! let mut out = [0u8; 48];
//! let _ = oxicrypt_tls_kdf::tls12_prf::<HmacSha256, 32>(
//!     &[1u8; 48], b"any label", &[2u8; 64], &mut out,
//! );
//! ```
//!
//! ```compile_fail,E0603
//! use oxicrypt_hmac::HmacSha256;
//! let mut out = [0u8; 48];
//! let _ = oxicrypt_tls_kdf::tls12_prf_internal::<HmacSha256, 32>(
//!     &[1u8; 48], b"any label", &[&[2u8; 64][..]], &mut out,
//! );
//! ```
//!
//! The RFC 7627 derivation compiles:
//!
//! ```
//! use oxicrypt_hmac::HmacSha256;
//! let mut master_secret = [0u8; 48];
//! let _ = oxicrypt_tls_kdf::tls12_extended_master_secret::<HmacSha256, 32>(
//!     &[1u8; 48], &[2u8; 32], &mut master_secret,
//! );
//! ```
//!
//! None of the four names can be imported, whatever its signature:
//!
//! ```compile_fail,E0432
//! use oxicrypt_tls_kdf::tls12_master_secret;
//! ```
//!
//! ```compile_fail,E0432
//! use oxicrypt_tls_kdf::tls12_master_secret_internal;
//! ```
//!
//! ```compile_fail,E0432
//! use oxicrypt_tls_kdf::tls12_prf;
//! ```
//!
//! ```compile_fail,E0603
//! use oxicrypt_tls_kdf::tls12_prf_internal;
//! ```
//!
//! The same import of the RFC 7627 derivation compiles:
//!
//! ```
//! use oxicrypt_tls_kdf::tls12_extended_master_secret;
//! ```
//!
//! # Algorithm
//!
//! ```text
//! PRF(secret, label, seed) = P_hash(secret, label ‖ seed)
//!
//! P_hash(secret, seed) = HMAC(secret, A(1) ‖ seed) ‖
//!                         HMAC(secret, A(2) ‖ seed) ‖ …
//! A(0) = seed
//! A(i) = HMAC(secret, A(i−1))
//!
//! master_secret = PRF(pre_master_secret, "extended master secret",
//!                     session_hash)[0..47]                    (RFC 7627 §4)
//! key_block     = PRF(master_secret, "key expansion",
//!                     server_random ‖ client_random)          (RFC 5246 §6.3)
//! ```
//!
//! # Sizes
//!
//! | Value | Size |
//! |---|---|
//! | Pre-master secret | at least 14 bytes (112 bits, SP 800-131A Rev. 2 Table 9) |
//! | Session hash | `H` bytes: 32, 48 or 64 for SHA-256, SHA-384, SHA-512 |
//! | Master secret | 48 bytes ([`MASTER_SECRET_LEN`]) |
//! | Each random | 32 bytes |
//! | Key block | 1 to 256 bytes |
//! | TLS 1.3 secret | at least `H` bytes (RFC 5869 §2.3) |
//! | TLS 1.3 label | 1 to 249 bytes |
//! | TLS 1.3 context | 0 to 255 bytes |
//! | HKDF-Expand-Label output | 1 to 255 × `H` bytes |
//! | Derive-Secret transcript hash and output | exactly `H` bytes (RFC 8446 §7.1) |
//!
//! # Secrets
//!
//! Every function checks the module state again once its derivation
//! completes (ISO/IEC 19790 §7.3.3). The TLS 1.2 functions derive the
//! master secret and the key block in an [`oxicrypt_zeroize::Zeroizing`]
//! buffer, which zeroizes on drop, and copy it to `master_secret_out` or
//! `key_block_out` only once that check passes. The TLS 1.3 functions
//! derive into `out`. When the derivation or that check fails, the caller's
//! buffer holds zeros for its full length when the function returns. Every
//! refusal decided before the derivation starts, the state, profile, input
//! and output-length checks, leaves it as the caller passed it.
//!
//! # Self-tests
//!
//! [`KATS`] holds two power-up known-answer tests, both over HMAC-SHA-256:
//! [`self_test`] derives the extended master secret and a 64-byte key block
//! and compares both with group 1, case 1 of the NIST ACVP sample vectors
//! for `TLS-v1.2 / KDF / RFC7627`; [`tls13_self_test`] derives
//! the RFC 8448 §3 client handshake traffic secret with HKDF-Expand-Label
//! and again with Derive-Secret, and compares both with the published
//! value. That each makes its comparison, rather than returning
//! `Ok(())`, is unproven: the tests check that both pass and that the TLS
//! 1.2 comparison fails on a flipped bit, not that a self-test calls it.
#![no_std]
#![forbid(unsafe_code)]

use oxicrypt_kdf::{KdfError, PrfHmac};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started,
};
use oxicrypt_zeroize::Zeroizing;

// ── Hash bounds ───────────────────────────────────────────────────

mod sealed {
    /// Supertrait of [`super::Tls12Prf`] and [`super::Tls13Prf`].
    #[allow(unreachable_pub)] // deliberately unreachable outside the crate — that IS the seal
    pub trait Sealed {}
}

/// An HMAC the TLS 1.2 KDF runs over: HMAC-SHA-256, HMAC-SHA-384 or
/// HMAC-SHA-512 (SP 800-135 Rev. 1 §4.2.2), the hashes ACVP tests for
/// `TLS-v1.2 / KDF / RFC7627`.
///
/// Sealed: code outside this crate cannot implement it, and a TLS 1.2
/// derivation over any other HMAC does not compile.
///
/// ```compile_fail,E0277
/// use oxicrypt_hmac::HmacSha1;
/// let mut key_block = [0u8; 64];
/// let _ = oxicrypt_tls_kdf::tls12_key_expansion::<HmacSha1, 20>(
///     &[1u8; 48], &[2u8; 32], &[3u8; 32], &mut key_block,
/// );
/// ```
///
/// ```compile_fail,E0277
/// use oxicrypt_hmac::HmacSha224;
/// let mut key_block = [0u8; 64];
/// let _ = oxicrypt_tls_kdf::tls12_key_expansion::<HmacSha224, 28>(
///     &[1u8; 48], &[2u8; 32], &[3u8; 32], &mut key_block,
/// );
/// ```
///
/// ```compile_fail,E0277
/// use oxicrypt_hmac::HmacSha3_256;
/// let mut key_block = [0u8; 64];
/// let _ = oxicrypt_tls_kdf::tls12_key_expansion::<HmacSha3_256, 32>(
///     &[1u8; 48], &[2u8; 32], &[3u8; 32], &mut key_block,
/// );
/// ```
///
/// The same call over HMAC-SHA-256 compiles:
///
/// ```
/// use oxicrypt_hmac::HmacSha256;
/// let mut key_block = [0u8; 64];
/// let _ = oxicrypt_tls_kdf::tls12_key_expansion::<HmacSha256, 32>(
///     &[1u8; 48], &[2u8; 32], &[3u8; 32], &mut key_block,
/// );
/// ```
///
/// An implementation outside the crate does not compile:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// trait OwnPrf<const L: usize>: PrfHmac<L> {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl oxicrypt_tls_kdf::Tls12Prf<32> for Outside {
///     const SERVICE: Service = Service::Tls12KdfSha256;
/// }
/// ```
///
/// The same type implementing a trait of the same shape defined beside it
/// compiles:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// trait OwnPrf<const L: usize>: PrfHmac<L> {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<32> for Outside {
///     const SERVICE: Service = Service::Tls12KdfSha256;
/// }
/// ```
pub trait Tls12Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The service a public TLS 1.2 function over this HMAC is gated on.
    const SERVICE: Service;
}

/// An HMAC the TLS 1.3 KDF runs over: HMAC-SHA-256 or HMAC-SHA-384, the
/// hashes ACVP tests for `TLS-v1.3 / KDF / RFC8446`.
///
/// Sealed: code outside this crate cannot implement it, and a TLS 1.3
/// derivation over any other HMAC does not compile.
///
/// ```compile_fail,E0277
/// use oxicrypt_hmac::HmacSha1;
/// let mut out = [0u8; 32];
/// let _ = oxicrypt_tls_kdf::tls13_hkdf_expand_label::<HmacSha1, 20>(
///     &[1u8; 32], b"key", b"", &mut out,
/// );
/// ```
///
/// ```compile_fail,E0277
/// use oxicrypt_hmac::HmacSha512;
/// let mut out = [0u8; 32];
/// let _ = oxicrypt_tls_kdf::tls13_hkdf_expand_label::<HmacSha512, 64>(
///     &[1u8; 32], b"key", b"", &mut out,
/// );
/// ```
///
/// The same call over HMAC-SHA-256 compiles:
///
/// ```
/// use oxicrypt_hmac::HmacSha256;
/// let mut out = [0u8; 32];
/// let _ = oxicrypt_tls_kdf::tls13_hkdf_expand_label::<HmacSha256, 32>(
///     &[1u8; 32], b"key", b"", &mut out,
/// );
/// ```
///
/// An implementation outside the crate does not compile:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// trait OwnPrf<const L: usize>: PrfHmac<L> {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl oxicrypt_tls_kdf::Tls13Prf<32> for Outside {
///     const SERVICE: Service = Service::Tls13KdfSha256;
/// }
/// ```
///
/// The same type implementing a trait of the same shape defined beside it
/// compiles:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// trait OwnPrf<const L: usize>: PrfHmac<L> {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<32> for Outside {
///     const SERVICE: Service = Service::Tls13KdfSha256;
/// }
/// ```
pub trait Tls13Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The service a public TLS 1.3 function over this HMAC is gated on.
    const SERVICE: Service;
}

impl sealed::Sealed for oxicrypt_hmac::HmacSha256 {}
impl sealed::Sealed for oxicrypt_hmac::HmacSha384 {}
impl sealed::Sealed for oxicrypt_hmac::HmacSha512 {}

impl Tls12Prf<32> for oxicrypt_hmac::HmacSha256 {
    const SERVICE: Service = Service::Tls12KdfSha256;
}
impl Tls12Prf<48> for oxicrypt_hmac::HmacSha384 {
    const SERVICE: Service = Service::Tls12KdfSha384;
}
impl Tls12Prf<64> for oxicrypt_hmac::HmacSha512 {
    const SERVICE: Service = Service::Tls12KdfSha512;
}

impl Tls13Prf<32> for oxicrypt_hmac::HmacSha256 {
    const SERVICE: Service = Service::Tls13KdfSha256;
}
impl Tls13Prf<48> for oxicrypt_hmac::HmacSha384 {
    const SERVICE: Service = Service::Tls13KdfSha384;
}

// ── TLS 1.2 PRF (RFC 5246 §5) ─────────────────────────────────────

/// Fills `out` with `PRF(secret, label, seed)`, where `seed` is the
/// concatenation of its parts. On `Err`, `out` holds whatever blocks were
/// written before the failure.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn tls12_prf_internal<P: PrfHmac<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    seed: &[&[u8]],
    out: &mut [u8],
) -> Result<(), Error> {
    // A(0) = label ‖ seed
    // A(i) = HMAC(secret, A(i−1))
    let mut a = Zeroizing::new([0u8; L]);
    let mut mac = P::prf_new(secret)?;
    mac.prf_update(label);
    for part in seed {
        mac.prf_update(part);
    }
    mac.prf_finalize(&mut a)?;

    let mut offset = 0;
    while offset < out.len() {
        // P_i = HMAC(secret, A(i) ‖ label ‖ seed)
        let mut mac = P::prf_new(secret)?;
        mac.prf_update(&*a);
        mac.prf_update(label);
        for part in seed {
            mac.prf_update(part);
        }
        let mut p = Zeroizing::new([0u8; L]);
        mac.prf_finalize(&mut p)?;

        let remaining = out.len() - offset;
        let to_copy = if remaining < L { remaining } else { L };
        out[offset..offset + to_copy].copy_from_slice(&p[..to_copy]);
        offset += to_copy;

        // A(i+1) = HMAC(secret, A(i)), only when another block follows,
        // so no fallible step runs after the final output is written.
        if offset < out.len() {
            let mut mac_a = P::prf_new(secret)?;
            mac_a.prf_update(&*a);
            mac_a.prf_finalize(&mut a)?;
        }
    }
    Ok(())
}

// ── TLS 1.2 KDF, RFC 7627 ─────────────────────────────────────────

/// Master-secret length per RFC 5246 §8.1 — always 48 bytes.
pub const MASTER_SECRET_LEN: usize = 48;

/// The longest key block, 256 bytes: twice the 128 bytes RFC 5246 §6.3
/// names as the most its suites require. The SHA-384 suites defined since
/// need 160 (two 48-byte MAC keys and two 32-byte keys).
const KEY_BLOCK_MAX_LEN: usize = 256;

/// The shortest pre-master secret, 14 bytes: the pre-master secret keys the
/// PRF's HMAC, and SP 800-131A Rev. 2 Table 9 disallows HMAC keys of less
/// than 112 bits.
const PRE_MASTER_SECRET_MIN_LEN: usize = 14;

/// [`tls12_extended_master_secret`] without the approved-service gate, for
/// the power-up self-test and the ACVP harness. Not an approved service.
///
/// # Errors
///
/// The first check that fails decides the result. The first two leave
/// `master_secret_out` as the caller passed it.
///
/// 1. `KdfError::Module(Error::NotOperational)` unless
///    [`require_self_test_started`] admits the call: in `Operational`, or
///    in `SelfTest` on the thread running the power-up self-tests.
/// 2. `KdfError::Module(Error::InvalidInput)` if `pre_master_secret` is
///    shorter than 14 bytes, the empty one included.
/// 3. The PRF's error, or `KdfError::Module(Error::NotOperational)` if
///    [`require_self_test_started`] refuses once the derivation completes;
///    `master_secret_out` then holds zeros for its full length.
pub fn tls12_extended_master_secret_internal<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), KdfError> {
    require_self_test_started()?;
    tls12_extended_master_secret_checked::<P, L>(
        require_self_test_started,
        pre_master_secret,
        session_hash,
        master_secret_out,
    )
}

/// A module-state check a derivation makes once it completes, before the
/// function returns (ISO/IEC 19790 §7.3.3).
type OutputCheck = fn() -> Result<(), Error>;

/// Body of [`tls12_extended_master_secret`] and its `_internal` form, from
/// the input check on. `output_check` runs after the derivation and before
/// the copy; on a failure of the derivation or of `output_check`,
/// `master_secret_out` is zeroized.
fn tls12_extended_master_secret_checked<P: Tls12Prf<L>, const L: usize>(
    output_check: OutputCheck,
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), KdfError> {
    if pre_master_secret.len() < PRE_MASTER_SECRET_MIN_LEN {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    let mut master_secret = Zeroizing::new([0u8; MASTER_SECRET_LEN]);
    match tls12_prf_internal::<P, L>(
        pre_master_secret,
        b"extended master secret",
        &[session_hash],
        &mut *master_secret,
    )
    .and_then(|()| output_check())
    {
        Ok(()) => {
            master_secret_out.copy_from_slice(&*master_secret);
            Ok(())
        }
        Err(e) => {
            oxicrypt_zeroize::zeroize(master_secret_out);
            Err(KdfError::Module(e))
        }
    }
}

/// Writes the TLS 1.2 master secret with the extended master secret
/// (RFC 7627 §4) to `master_secret_out`:
///
/// `master_secret = PRF(pre_master_secret, "extended master secret", session_hash)[0..47]`
///
/// `session_hash` is the hash of the handshake messages under the PRF's
/// own hash (RFC 7627 §3), so it is `L` bytes. The caller owns the 48-byte
/// master secret in `master_secret_out` and zeroizes it when the session
/// no longer needs it.
///
/// After a finite-field Diffie-Hellman agreement, `pre_master_secret` is the
/// shared secret without its leading zero bytes, which the caller strips
/// (RFC 5246 §8.1.2). After ECDH it is the whole shared secret (RFC 8422
/// §5.10).
///
/// Gated on `P::SERVICE`: `TLS 1.2 KDF (HMAC-SHA-256)`,
/// `TLS 1.2 KDF (HMAC-SHA-384)` or `TLS 1.2 KDF (HMAC-SHA-512)`.
///
/// # Errors
///
/// The first check that fails decides the result. The first three leave
/// `master_secret_out` as the caller passed it.
///
/// 1. `KdfError::Module(Error::NotOperational)` if the module is not
///    `Operational`.
/// 2. `KdfError::Module(Error::AlgorithmRestricted)` carrying `P::SERVICE`
///    if the active profile does not admit it.
/// 3. `KdfError::Module(Error::InvalidInput)` if `pre_master_secret` is
///    shorter than 14 bytes, the empty one included (SP 800-131A Rev. 2
///    Table 9: HMAC keys of less than 112 bits are disallowed).
/// 4. The PRF's error, or `KdfError::Module(Error::NotOperational)` if the
///    module leaves `Operational` during the derivation or before the
///    master secret is copied, checked again with
///    [`oxicrypt_module::require_operational_for_output`];
///    `master_secret_out` then holds zeros for its full length.
pub fn tls12_extended_master_secret<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), KdfError> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
    tls12_extended_master_secret_checked::<P, L>(
        require_operational_for_output,
        pre_master_secret,
        session_hash,
        master_secret_out,
    )
}

/// [`tls12_key_expansion`] without the approved-service gate, for the
/// power-up self-test and the ACVP harness. Not an approved service.
///
/// # Errors
///
/// The first check that fails decides the result. The first three leave
/// `key_block_out` as the caller passed it.
///
/// 1. `KdfError::Module(Error::NotOperational)` unless
///    [`require_self_test_started`] admits the call: in `Operational`, or
///    in `SelfTest` on the thread running the power-up self-tests.
/// 2. `KdfError::Module(Error::InvalidInput)` if `key_block_out` is empty.
/// 3. [`KdfError::OutputTooLong`] if `key_block_out` is longer than 256
///    bytes.
/// 4. The PRF's error, or `KdfError::Module(Error::NotOperational)` if
///    [`require_self_test_started`] refuses once the derivation completes;
///    `key_block_out` then holds zeros for its full length.
pub fn tls12_key_expansion_internal<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), KdfError> {
    require_self_test_started()?;
    tls12_key_expansion_checked::<P, L>(
        require_self_test_started,
        master_secret,
        server_random,
        client_random,
        key_block_out,
    )
}

/// Body of [`tls12_key_expansion`] and its `_internal` form, from the input
/// check on. `output_check` runs after the derivation and before the copy;
/// on a failure of the derivation or of `output_check`, `key_block_out` is
/// zeroized.
fn tls12_key_expansion_checked<P: Tls12Prf<L>, const L: usize>(
    output_check: OutputCheck,
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), KdfError> {
    if key_block_out.is_empty() {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    let mut key_block = Zeroizing::new([0u8; KEY_BLOCK_MAX_LEN]);
    let Some(staged) = key_block.get_mut(..key_block_out.len()) else {
        return Err(KdfError::OutputTooLong);
    };
    // RFC 5246 §6.3: the seed is server_random + client_random.
    match tls12_prf_internal::<P, L>(
        master_secret,
        b"key expansion",
        &[server_random, client_random],
        staged,
    )
    .and_then(|()| output_check())
    {
        Ok(()) => {
            key_block_out.copy_from_slice(staged);
            Ok(())
        }
        Err(e) => {
            oxicrypt_zeroize::zeroize(key_block_out);
            Err(KdfError::Module(e))
        }
    }
}

/// Fills `key_block_out` with the TLS 1.2 key block (RFC 5246 §6.3):
///
/// `key_block = PRF(master_secret, "key expansion", server_random ‖ client_random)`
///
/// `key_block_out` is 1 to 256 bytes; the caller cuts it into the
/// session's MAC keys, encryption keys and IVs.
///
/// Gated on `P::SERVICE`: `TLS 1.2 KDF (HMAC-SHA-256)`,
/// `TLS 1.2 KDF (HMAC-SHA-384)` or `TLS 1.2 KDF (HMAC-SHA-512)`.
///
/// # Errors
///
/// The first check that fails decides the result. The first four leave
/// `key_block_out` as the caller passed it.
///
/// 1. `KdfError::Module(Error::NotOperational)` if the module is not
///    `Operational`.
/// 2. `KdfError::Module(Error::AlgorithmRestricted)` carrying `P::SERVICE`
///    if the active profile does not admit it.
/// 3. `KdfError::Module(Error::InvalidInput)` if `key_block_out` is empty.
/// 4. [`KdfError::OutputTooLong`] if `key_block_out` is longer than 256
///    bytes.
/// 5. The PRF's error, or `KdfError::Module(Error::NotOperational)` if the
///    module leaves `Operational` during the derivation or before the key
///    block is copied, checked again with
///    [`oxicrypt_module::require_operational_for_output`]; `key_block_out`
///    then holds zeros for its full length.
pub fn tls12_key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), KdfError> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
    tls12_key_expansion_checked::<P, L>(
        require_operational_for_output,
        master_secret,
        server_random,
        client_random,
        key_block_out,
    )
}

// ── TLS 1.3 KDF (RFC 8446 §7.1) ──────────────────────────────────

/// Maximum HkdfLabel wire size on the stack. Per RFC 8446 §7.1:
/// `uint16 length` (2) + `opaque label<7..255>` (1 + ≤255) +
/// `opaque context<0..255>` (1 + ≤255).
const HKDF_LABEL_SCRATCH: usize = 2 + 1 + 255 + 1 + 255;

/// Rows 3 and 4 of the TLS 1.3 refusal order: a `secret` shorter than `L`
/// bytes, and a label or context outside the RFC 8446 §7.1 bounds.
///
/// RFC 5869 §2.3 takes a PRK of "at least HashLen octets", and RFC 8446
/// §7.1 passes `Secret` to HKDF-Expand as that PRK. `opaque label<7..255> =
/// "tls13 " + Label` and `opaque context<0..255>`, so Label is 1 to 249
/// bytes and the context at most 255; a value outside those bounds is
/// refused rather than truncated into a different HkdfLabel.
fn tls13_secret_label_context<const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
) -> Result<(), KdfError> {
    if secret.len() < L {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    if label.is_empty() || label.len() > 255 - 6 || context.len() > 255 {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    Ok(())
}

/// Rows 3 to 6 of [`tls13_hkdf_expand_label`], rows 2 to 5 of its
/// `_internal` form.
#[allow(clippy::arithmetic_side_effects)]
fn tls13_expand_label_inputs<const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &[u8],
) -> Result<(), KdfError> {
    tls13_secret_label_context::<L>(secret, label, context)?;
    if out.is_empty() {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    // RFC 5869 §2.3: HKDF-Expand numbers its blocks with one byte, so the
    // output is at most 255 blocks.
    if out.len() > 255 * L {
        return Err(KdfError::OutputTooLong);
    }
    Ok(())
}

/// Rows 3 to 5 of [`tls13_derive_secret`], rows 2 to 4 of its `_internal`
/// form. RFC 8446 §7.1 defines Derive-Secret as HKDF-Expand-Label over
/// `Transcript-Hash(Messages)` to `Hash.length` bytes, so the transcript hash
/// and the output are each exactly `L` bytes.
fn tls13_derive_secret_inputs<const L: usize>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &[u8],
) -> Result<(), KdfError> {
    tls13_secret_label_context::<L>(secret, label, transcript_hash)?;
    if transcript_hash.len() != L || out.len() != L {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    Ok(())
}

/// [`tls13_hkdf_expand_label`] without the approved-service gate, for the
/// power-up self-test and the ACVP harness. Not an approved service.
///
/// # Errors
///
/// The first check that fails decides the result. Rows 1 to 5 leave `out`
/// as the caller passed it; rows 6 and 7 leave it zeroized for its full
/// length.
///
/// 1. `KdfError::Module(Error::NotOperational)` unless
///    [`require_self_test_started`] admits the call: in `Operational`, or
///    in `SelfTest` on the thread running the power-up self-tests.
/// 2. `KdfError::Module(Error::InvalidInput)` if `secret` is shorter than
///    `L` bytes, the empty secret included.
/// 3. `KdfError::Module(Error::InvalidInput)` if `label` is empty or longer
///    than 249 bytes, or `context` is longer than 255 bytes.
/// 4. `KdfError::Module(Error::InvalidInput)` if `out` is empty.
/// 5. [`KdfError::OutputTooLong`] if `out` is longer than 255 × `L` bytes.
/// 6. The PRF's error.
/// 7. `KdfError::Module(Error::NotOperational)` if
///    [`require_self_test_started`] refuses once the derivation completes.
pub fn tls13_hkdf_expand_label_internal<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    require_self_test_started()?;
    tls13_expand_label_inputs::<L>(secret, label, context, out)?;
    tls13_hkdf_expand_label_checked::<P, L>(require_self_test_started, secret, label, context, out)
}

/// Body of the two TLS 1.3 functions and their `_internal` forms, called
/// once their inputs are checked. The output is derived into `out`, and
/// `output_check` runs after the derivation; on any failure `out` is
/// zeroized for its full length before the function returns.
fn tls13_hkdf_expand_label_checked<P: Tls13Prf<L>, const L: usize>(
    output_check: OutputCheck,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    let result = tls13_hkdf_expand_label_no_zeroize::<P, L>(secret, label, context, out)
        .and_then(|()| output_check().map_err(KdfError::Module));
    if result.is_err() {
        oxicrypt_zeroize::zeroize(out);
    }
    result
}

/// HKDF-Expand-Label into `out`, expanding through
/// `oxicrypt_kdf::hkdf_expand_internal`, which zeroizes `out` on a PRF
/// error and whose `KdfError` is returned unchanged.
/// [`tls13_hkdf_expand_label_checked`] zeroizes `out` on every `Err`.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn tls13_hkdf_expand_label_no_zeroize<P: PrfHmac<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    let mut scratch = [0u8; HKDF_LABEL_SCRATCH];
    // Every caller has refused an `out` longer than 255 × `L` bytes (at most
    // 12,240), a label longer than 249 bytes and a context longer than 255,
    // so none of these three conversions fails for it.
    let Ok(length) = u16::try_from(out.len()) else {
        return Err(KdfError::Module(Error::InvalidInput));
    };
    scratch[0..2].copy_from_slice(&length.to_be_bytes());
    let Ok(full_label_len) = u8::try_from(6 + label.len()) else {
        return Err(KdfError::Module(Error::InvalidInput));
    };
    let Ok(context_len) = u8::try_from(context.len()) else {
        return Err(KdfError::Module(Error::InvalidInput));
    };
    scratch[2] = full_label_len;
    scratch[3..9].copy_from_slice(b"tls13 ");
    scratch[9..9 + label.len()].copy_from_slice(label);
    let context_off = 9 + label.len();
    scratch[context_off] = context_len;
    scratch[context_off + 1..context_off + 1 + context.len()].copy_from_slice(context);
    let info_len = context_off + 1 + context.len();
    let info = &scratch[..info_len];
    oxicrypt_kdf::hkdf_expand_internal::<P, L>(secret, info, out)
}

/// [`tls13_derive_secret`] without the approved-service gate, for the
/// power-up self-test and the ACVP harness. Not an approved service.
///
/// # Errors
///
/// The first check that fails decides the result. Rows 1 to 4 leave `out`
/// as the caller passed it; rows 5 and 6 leave it zeroized.
///
/// 1. `KdfError::Module(Error::NotOperational)` unless
///    [`require_self_test_started`] admits the call: in `Operational`, or
///    in `SelfTest` on the thread running the power-up self-tests.
/// 2. `KdfError::Module(Error::InvalidInput)` if `secret` is shorter than
///    `L` bytes, the empty secret included.
/// 3. `KdfError::Module(Error::InvalidInput)` if `label` is empty or longer
///    than 249 bytes, or `transcript_hash` is not exactly `L` bytes.
/// 4. `KdfError::Module(Error::InvalidInput)` if `out` is not exactly `L`
///    bytes.
/// 5. The PRF's error.
/// 6. `KdfError::Module(Error::NotOperational)` if
///    [`require_self_test_started`] refuses once the derivation completes.
pub fn tls13_derive_secret_internal<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    require_self_test_started()?;
    tls13_derive_secret_inputs::<L>(secret, label, transcript_hash, out)?;
    tls13_hkdf_expand_label_checked::<P, L>(
        require_self_test_started,
        secret,
        label,
        transcript_hash,
        out,
    )
}

/// HKDF-Expand-Label per RFC 8446 §7.1.
///
/// Builds the HkdfLabel wire structure
/// `length || "tls13 " + label || context` and runs HKDF-Expand
/// (RFC 5869 §2.3) to fill `out`.
///
/// Gated on `P::SERVICE`: `TLS 1.3 KDF (HMAC-SHA-256)` or
/// `TLS 1.3 KDF (HMAC-SHA-384)`.
///
/// # Errors
///
/// The first check that fails decides the result. Rows 1 to 6 leave `out`
/// as the caller passed it; rows 7 and 8 leave it zeroized for its full
/// length.
///
/// 1. `KdfError::Module(Error::NotOperational)` if the module is not in
///    the `Operational` state.
/// 2. `KdfError::Module(Error::AlgorithmRestricted)` carrying `P::SERVICE`
///    if the active profile does not admit it.
/// 3. `KdfError::Module(Error::InvalidInput)` if `secret` is shorter than
///    `L` bytes, the empty secret included (RFC 5869 §2.3: the PRK is "at
///    least HashLen octets").
/// 4. `KdfError::Module(Error::InvalidInput)` if `label` is empty or longer
///    than 249 bytes, or `context` is longer than 255 bytes (RFC 8446
///    §7.1).
/// 5. `KdfError::Module(Error::InvalidInput)` if `out` is empty.
/// 6. [`KdfError::OutputTooLong`] if `out` is longer than 255 × `L` bytes
///    (RFC 5869 §2.3).
/// 7. The PRF's error.
/// 8. `KdfError::Module(Error::NotOperational)` if the module leaves
///    `Operational` during the derivation or by the time it completes,
///    checked again after it with
///    [`oxicrypt_module::require_operational_for_output`].
pub fn tls13_hkdf_expand_label<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
    tls13_expand_label_inputs::<L>(secret, label, context, out)?;
    tls13_hkdf_expand_label_checked::<P, L>(
        require_operational_for_output,
        secret,
        label,
        context,
        out,
    )
}

/// Derive-Secret per RFC 8446 §7.1:
///
/// ```text
/// Derive-Secret(secret, label, messages)
///   = HKDF-Expand-Label(secret, label, Hash(messages), Hash.length)
/// ```
///
/// The caller computes `Hash(messages)`, the running transcript hash, and
/// passes it as `transcript_hash`. The transcript hash and `out` are each
/// `Hash.length` bytes, `L`.
///
/// Gated on `P::SERVICE`: `TLS 1.3 KDF (HMAC-SHA-256)` or
/// `TLS 1.3 KDF (HMAC-SHA-384)`.
///
/// # Errors
///
/// The first check that fails decides the result. Rows 1 to 5 leave `out`
/// as the caller passed it; rows 6 and 7 leave it zeroized for its full
/// length.
///
/// 1. `KdfError::Module(Error::NotOperational)` if the module is not in
///    the `Operational` state.
/// 2. `KdfError::Module(Error::AlgorithmRestricted)` carrying `P::SERVICE`
///    if the active profile does not admit it.
/// 3. `KdfError::Module(Error::InvalidInput)` if `secret` is shorter than
///    `L` bytes, the empty secret included (RFC 5869 §2.3).
/// 4. `KdfError::Module(Error::InvalidInput)` if `label` is empty or longer
///    than 249 bytes, or `transcript_hash` is not exactly `Hash.length`
///    bytes (RFC 8446 §7.1).
/// 5. `KdfError::Module(Error::InvalidInput)` if `out` is not exactly
///    `Hash.length` bytes, the empty and the over-long included.
/// 6. The PRF's error.
/// 7. `KdfError::Module(Error::NotOperational)` if the module leaves
///    `Operational` during the derivation or by the time it completes,
///    checked again after it with
///    [`oxicrypt_module::require_operational_for_output`].
pub fn tls13_derive_secret<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) -> Result<(), KdfError> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
    tls13_derive_secret_inputs::<L>(secret, label, transcript_hash, out)?;
    tls13_hkdf_expand_label_checked::<P, L>(
        require_operational_for_output,
        secret,
        label,
        transcript_hash,
        out,
    )
}

// ── Power-up KATs ─────────────────────────────────────────────────

// NIST ACVP sample vectors, `TLS-v1.2 / KDF / RFC7627`, group 1
// (SHA2-256, 512-bit key block), case 1.

const TLS12_KAT_PRE_MASTER_SECRET: [u8; 48] = [
    0x75, 0xbf, 0x0f, 0x2b, 0x5c, 0x20, 0x58, 0x81, 0x3c, 0x4b, 0xf6, 0x6e, 0xae, 0x41, 0x6c, 0x57,
    0xcc, 0x05, 0xb7, 0xf7, 0xd6, 0x31, 0xbc, 0x24, 0x00, 0xfe, 0x43, 0x72, 0xb2, 0x27, 0x1c, 0x8d,
    0x94, 0x94, 0x7b, 0x0e, 0x38, 0x03, 0x87, 0xd3, 0xb4, 0xda, 0xc4, 0x0f, 0x26, 0x9d, 0xeb, 0x9d,
];

const TLS12_KAT_SESSION_HASH: [u8; 32] = [
    0x15, 0xd4, 0xa2, 0x22, 0x1a, 0x31, 0xeb, 0xd0, 0x96, 0x26, 0xe5, 0x39, 0xa1, 0xe1, 0x36, 0x81,
    0x1b, 0xbd, 0x03, 0x93, 0x53, 0x01, 0x9d, 0xec, 0x59, 0x94, 0x8b, 0x3c, 0x18, 0x65, 0xbc, 0xd8,
];

const TLS12_KAT_CLIENT_RANDOM: [u8; 32] = [
    0x4a, 0x36, 0x79, 0x5a, 0x51, 0x47, 0xce, 0x96, 0xf3, 0x3b, 0x1d, 0x2e, 0xf5, 0xdb, 0x04, 0x9b,
    0x7e, 0xa8, 0xf8, 0xf5, 0xd0, 0xc2, 0xe7, 0xd8, 0xcb, 0x8f, 0xec, 0x51, 0x3a, 0xfe, 0xbb, 0xfd,
];

const TLS12_KAT_SERVER_RANDOM: [u8; 32] = [
    0x5e, 0x70, 0x3d, 0xa4, 0x83, 0xa3, 0x0b, 0x7f, 0xe0, 0xe7, 0xde, 0xc6, 0x1e, 0x7f, 0xb2, 0x42,
    0xd8, 0xa1, 0x55, 0x23, 0x52, 0xc9, 0x15, 0xa7, 0x94, 0xca, 0x82, 0x04, 0xd8, 0x55, 0xeb, 0xc9,
];

const TLS12_KAT_MASTER_SECRET: [u8; 48] = [
    0x4e, 0xc3, 0x86, 0x63, 0xd2, 0xce, 0xfe, 0x30, 0xed, 0xa0, 0xf3, 0x09, 0x57, 0x64, 0x99, 0x53,
    0xa5, 0x43, 0x7d, 0x37, 0xcd, 0xbc, 0x40, 0x94, 0x08, 0xda, 0x44, 0xf3, 0x0b, 0xd8, 0xd9, 0xf2,
    0x80, 0xe0, 0x7e, 0xe5, 0x52, 0x33, 0xaf, 0xa6, 0x9e, 0x1c, 0x90, 0xd8, 0xa2, 0x42, 0x39, 0xe3,
];

const TLS12_KAT_KEY_BLOCK: [u8; 64] = [
    0xb7, 0x5c, 0x26, 0x0a, 0xb1, 0x16, 0x59, 0x21, 0x09, 0xaa, 0x4d, 0x11, 0x59, 0x3a, 0xd9, 0xff,
    0xe9, 0x84, 0x5d, 0x6b, 0x3c, 0xb2, 0x44, 0x1f, 0xd5, 0xd9, 0x32, 0xc6, 0x49, 0xcd, 0x89, 0xda,
    0xca, 0x41, 0xb3, 0x9e, 0x48, 0x7c, 0x6b, 0x2b, 0xa0, 0xba, 0x9d, 0xe9, 0x93, 0xfe, 0x56, 0xb9,
    0xac, 0xff, 0x6e, 0x9b, 0xfb, 0xfe, 0x16, 0xd9, 0xfd, 0x07, 0x62, 0x04, 0xd6, 0xfb, 0xa2, 0xe4,
];

/// Derives the TLS 1.2 KAT's master secret and key block through
/// [`tls12_extended_master_secret_internal`] and
/// [`tls12_key_expansion_internal`], and compares them with the expected
/// values given.
fn tls12_kat_compare(
    expected_master_secret: &[u8; 48],
    expected_key_block: &[u8; 64],
) -> Result<(), SelfTestFailure> {
    use oxicrypt_hmac::HmacSha256;
    let mut master_secret = Zeroizing::new([0u8; MASTER_SECRET_LEN]);
    tls12_extended_master_secret_internal::<HmacSha256, 32>(
        &TLS12_KAT_PRE_MASTER_SECRET,
        &TLS12_KAT_SESSION_HASH,
        &mut master_secret,
    )
    .map_err(|_| SelfTestFailure)?;
    if *master_secret != *expected_master_secret {
        return Err(SelfTestFailure);
    }
    let mut key_block = Zeroizing::new([0u8; 64]);
    tls12_key_expansion_internal::<HmacSha256, 32>(
        &master_secret,
        &TLS12_KAT_SERVER_RANDOM,
        &TLS12_KAT_CLIENT_RANDOM,
        &mut *key_block,
    )
    .map_err(|_| SelfTestFailure)?;
    if *key_block != *expected_key_block {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Power-up known-answer test for the TLS 1.2 KDF with HMAC-SHA-256.
///
/// Derives the extended master secret and then a 64-byte key block through
/// the `_internal` forms, which run the same derivation code as the
/// approved functions, and compares both
/// with group 1, case 1 of the NIST ACVP sample vectors for
/// `TLS-v1.2 / KDF / RFC7627`.
pub fn self_test() -> Result<(), SelfTestFailure> {
    tls12_kat_compare(&TLS12_KAT_MASTER_SECRET, &TLS12_KAT_KEY_BLOCK)
}

/// RFC 8448 §3 (1-RTT handshake) PRK for the client handshake-traffic-secret
/// expansion. Pinned reference for the TLS 1.3 KDF KAT.
const TLS13_KAT_PRK: [u8; 32] = [
    0x1d, 0xc8, 0x26, 0xe9, 0x36, 0x06, 0xaa, 0x6f, 0xdc, 0x0a, 0xad, 0xc1, 0x2f, 0x74, 0x1b, 0x01,
    0x04, 0x6a, 0xa6, 0xb9, 0x9f, 0x69, 0x1e, 0xd2, 0x21, 0xa9, 0xf0, 0xca, 0x04, 0x3f, 0xbe, 0xac,
];

/// RFC 8448 §3 transcript hash — `SHA-256(ClientHello || ServerHello)`.
const TLS13_KAT_TRANSCRIPT_HASH: [u8; 32] = [
    0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7, 0x42, 0x8c, 0x58, 0xed,
    0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f, 0x02, 0xed, 0x06, 0x3c, 0xf0, 0xe1, 0xca, 0xd8,
];

/// RFC 8448 §3 expected client handshake-traffic-secret (32 bytes).
const TLS13_KAT_EXPECTED: [u8; 32] = [
    0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab, 0xf4, 0x5e, 0x2d, 0x8f,
    0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21,
];

/// Power-up known-answer test for TLS 1.3 KDF (HKDF-Expand-Label and
/// Derive-Secret) over HMAC-SHA-256.
///
/// Exercises both `tls13_hkdf_expand_label_internal` and
/// `tls13_derive_secret_internal` against the RFC 8448 §3 client
/// handshake-traffic-secret derivation: HKDF-Expand-Label with label
/// `"c hs traffic"` and `SHA-256(ClientHello || ServerHello)` as the
/// context, expanding to a 32-byte output. Because the output is
/// exactly `Hash.length`, `tls13_derive_secret_internal` must produce
/// byte-identical bytes to `tls13_hkdf_expand_label_internal` for the
/// same inputs (RFC 8446 §7.1); the KAT compares both with the expected
/// value.
pub fn tls13_self_test() -> Result<(), SelfTestFailure> {
    use oxicrypt_hmac::HmacSha256;
    let mut via_expand = [0u8; 32];
    tls13_hkdf_expand_label_internal::<HmacSha256, 32>(
        &TLS13_KAT_PRK,
        b"c hs traffic",
        &TLS13_KAT_TRANSCRIPT_HASH,
        &mut via_expand,
    )
    .map_err(|_| SelfTestFailure)?;
    if via_expand != TLS13_KAT_EXPECTED {
        return Err(SelfTestFailure);
    }
    let mut via_derive = [0u8; 32];
    tls13_derive_secret_internal::<HmacSha256, 32>(
        &TLS13_KAT_PRK,
        b"c hs traffic",
        &TLS13_KAT_TRANSCRIPT_HASH,
        &mut via_derive,
    )
    .map_err(|_| SelfTestFailure)?;
    if via_derive != TLS13_KAT_EXPECTED {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Power-up KATs exported by this crate.
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "TLS 1.2 KDF KAT (RFC 7627 extended master secret and key expansion, HMAC-SHA-256; NIST ACVP TLS-v1.2 RFC7627 sample group 1, case 1)",
        run: self_test,
    },
    KatEntry {
        name: "TLS 1.3 KDF KAT (HKDF-Expand-Label + Derive-Secret, RFC 8446 §7.1; RFC 8448 §3 vector)",
        run: tls13_self_test,
    },
];

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    extern crate std;
    use super::*;
    use crate::test_support::{acvp_tls12_cases, hex, start_module};
    use oxicrypt_hmac::{HmacSha256, HmacSha384, HmacSha512};
    use std::vec::Vec;

    /// HKDF-Expand-Label refuses a label or context outside the RFC 8446
    /// §7.1 bounds instead of truncating it, leaving `out` as passed, and
    /// accepts the bounds themselves.
    #[test]
    fn expand_label_refuses_out_of_range_label_and_context() {
        start_module();
        let secret = [0x0b; 32];
        let mut out = [0u8; 32];
        let long_label = [b'a'; 250];
        let long_context = [0u8; 256];
        let cases = [
            (&b""[..], &b""[..]),
            (&long_label[..], &b""[..]),
            (&b"key"[..], &long_context[..]),
        ];
        assert_eq!(cases.len(), 3);
        for (label, context) in cases {
            let mut out = [0xa5u8; 32];
            assert_eq!(
                tls13_hkdf_expand_label_internal::<HmacSha256, 32>(
                    &secret, label, context, &mut out
                ),
                Err(KdfError::Module(Error::InvalidInput))
            );
            assert_eq!(out, [0xa5u8; 32]);
            let mut out = [0xa5u8; 32];
            assert_eq!(
                tls13_hkdf_expand_label::<HmacSha256, 32>(&secret, label, context, &mut out),
                Err(KdfError::Module(Error::InvalidInput))
            );
            assert_eq!(out, [0xa5u8; 32]);
        }
        tls13_hkdf_expand_label_internal::<HmacSha256, 32>(
            &secret,
            &long_label[..249],
            &long_context[..255],
            &mut out,
        )
        .unwrap();
    }

    /// HKDF-Expand-Label finishes at 255 blocks, the most its one-byte
    /// counter numbers, and refuses one byte more with `OutputTooLong`,
    /// leaving `out` as passed.
    #[test]
    fn expand_label_reaches_255_blocks_and_refuses_more() {
        start_module();
        let secret = [0x0b; 32];
        let mut out = [0u8; 255 * 32];
        tls13_hkdf_expand_label_internal::<HmacSha256, 32>(&secret, b"max", b"", &mut out).unwrap();
        assert_ne!(&out[254 * 32..], &[0u8; 32][..]);
        let mut too_long = [0xa5u8; 255 * 32 + 1];
        assert_eq!(
            tls13_hkdf_expand_label_internal::<HmacSha256, 32>(&secret, b"max", b"", &mut too_long),
            Err(KdfError::OutputTooLong)
        );
        assert!(too_long.iter().all(|&b| b == 0xa5));
        let mut too_long = [0xa5u8; 255 * 32 + 1];
        assert_eq!(
            tls13_hkdf_expand_label::<HmacSha256, 32>(&secret, b"max", b"", &mut too_long),
            Err(KdfError::OutputTooLong)
        );
        assert!(too_long.iter().all(|&b| b == 0xa5));
    }

    /// Over SHA-256, an output of 255 × 32 + 1 bytes returns
    /// `KdfError::OutputTooLong` from `tls13_hkdf_expand_label` and its
    /// `_internal` form, and `KdfError::Module(Error::InvalidInput)`, an
    /// output other than 32 bytes, from the two Derive-Secret functions;
    /// each leaves `out` as passed. A 31-byte secret returns
    /// `KdfError::Module(Error::InvalidInput)` from
    /// `tls13_hkdf_expand_label`, also leaving `out` as passed.
    #[test]
    fn tls13_output_bound_code() {
        type Call = fn(&[u8], &mut [u8]) -> Result<(), KdfError>;
        start_module();
        let secret = [0x0b; 32];
        let mut out = std::vec![0xa5u8; 255 * 32 + 1];
        let calls: [Call; 4] = [
            |s, o| tls13_hkdf_expand_label::<HmacSha256, 32>(s, b"key", b"", o),
            |s, o| tls13_hkdf_expand_label_internal::<HmacSha256, 32>(s, b"key", b"", o),
            |s, o| tls13_derive_secret::<HmacSha256, 32>(s, b"derived", &[0x22; 32], o),
            |s, o| tls13_derive_secret_internal::<HmacSha256, 32>(s, b"derived", &[0x22; 32], o),
        ];
        assert_eq!(calls.len(), 4);
        let expected = [
            KdfError::OutputTooLong,
            KdfError::OutputTooLong,
            KdfError::Module(Error::InvalidInput),
            KdfError::Module(Error::InvalidInput),
        ];
        for (call, expected) in calls.into_iter().zip(expected) {
            out.fill(0xa5);
            assert_eq!(call(&secret, &mut out), Err(expected));
            assert_eq!(out.len(), 255 * 32 + 1);
            assert!(out.iter().all(|&b| b == 0xa5));
        }
        let mut short_secret_out = [0xa5u8; 32];
        assert_eq!(
            tls13_hkdf_expand_label::<HmacSha256, 32>(
                &secret[..31],
                b"key",
                b"",
                &mut short_secret_out
            ),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert_eq!(short_secret_out, [0xa5u8; 32]);
    }

    #[test]
    fn prf_produces_output() {
        start_module();
        let secret = [0x0bu8; 16];
        let label = b"test label";
        let seed = [0xaau8; 32];
        let mut out = [0u8; 64];
        tls12_prf_internal::<HmacSha256, 32>(&secret, label, &[&seed], &mut out).unwrap();
        assert_ne!(out, [0u8; 64]);
    }

    #[test]
    fn self_test_passes() {
        start_module();
        self_test().unwrap();
    }

    #[test]
    fn tls13_self_test_passes() {
        start_module();
        tls13_self_test().unwrap();
    }

    #[test]
    fn prf_deterministic() {
        start_module();
        let secret = [0x01u8; 48];
        let label = b"key expansion";
        let seed = [0xffu8; 64];
        let mut out1 = [0u8; 128];
        let mut out2 = [0u8; 128];
        tls12_prf_internal::<HmacSha256, 32>(&secret, label, &[&seed], &mut out1).unwrap();
        tls12_prf_internal::<HmacSha256, 32>(&secret, label, &[&seed], &mut out2).unwrap();
        assert_eq!(out1, out2);
    }

    /// RFC 8448 §3 (1-RTT handshake), client handshake-traffic-secret
    /// expansion: HKDF-Expand-Label using "c hs traffic" + transcript
    /// hash of `ClientHello || ServerHello`.
    #[test]
    fn tls13_hkdf_expand_label_rfc8448_c_hs_traffic() {
        start_module();
        let prk: [u8; 32] = [
            0x1d, 0xc8, 0x26, 0xe9, 0x36, 0x06, 0xaa, 0x6f, 0xdc, 0x0a, 0xad, 0xc1, 0x2f, 0x74,
            0x1b, 0x01, 0x04, 0x6a, 0xa6, 0xb9, 0x9f, 0x69, 0x1e, 0xd2, 0x21, 0xa9, 0xf0, 0xca,
            0x04, 0x3f, 0xbe, 0xac,
        ];
        let transcript_hash: [u8; 32] = [
            0x86, 0x0c, 0x06, 0xed, 0xc0, 0x78, 0x58, 0xee, 0x8e, 0x78, 0xf0, 0xe7, 0x42, 0x8c,
            0x58, 0xed, 0xd6, 0xb4, 0x3f, 0x2c, 0xa3, 0xe6, 0xe9, 0x5f, 0x02, 0xed, 0x06, 0x3c,
            0xf0, 0xe1, 0xca, 0xd8,
        ];
        let expected: [u8; 32] = [
            0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab, 0xf4, 0x5e,
            0x2d, 0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e,
            0x27, 0xa5, 0x5a, 0x21,
        ];
        let mut out = [0u8; 32];
        tls13_hkdf_expand_label_internal::<HmacSha256, 32>(
            &prk,
            b"c hs traffic",
            &transcript_hash,
            &mut out,
        )
        .unwrap();
        assert_eq!(out, expected);
    }

    /// `tls13_derive_secret_internal(secret, label, transcript_hash)`
    /// is defined as `HKDF-Expand-Label(secret, label, transcript_hash,
    /// HashLen)`. With output sized to the hash length, the two must
    /// produce identical bytes for the same inputs (RFC 8446 §7.1).
    #[test]
    fn tls13_derive_secret_matches_expand_label_with_hashlen_output() {
        start_module();
        let secret = [0x42u8; 32];
        let label = b"derived";
        let transcript_hash = [0xa5u8; 32];
        let mut via_derive = [0u8; 32];
        let mut via_expand = [0u8; 32];
        tls13_derive_secret_internal::<HmacSha256, 32>(
            &secret,
            label,
            &transcript_hash,
            &mut via_derive,
        )
        .unwrap();
        tls13_hkdf_expand_label_internal::<HmacSha256, 32>(
            &secret,
            label,
            &transcript_hash,
            &mut via_expand,
        )
        .unwrap();
        assert_eq!(via_derive, via_expand);
    }

    /// The three TLS 1.3 self-test constants are the RFC 8448 §3 values for
    /// `derive secret "tls13 c hs traffic"`: PRK, hash and expanded.
    #[test]
    fn tls13_kat_values_are_rfc_8448() {
        let prk = hex("1d c8 26 e9 36 06 aa 6f dc 0a ad c1 2f 74 1b 01 \
             04 6a a6 b9 9f 69 1e d2 21 a9 f0 ca 04 3f be ac");
        let hash = hex("86 0c 06 ed c0 78 58 ee 8e 78 f0 e7 42 8c 58 ed \
             d6 b4 3f 2c a3 e6 e9 5f 02 ed 06 3c f0 e1 ca d8");
        let expanded = hex("b3 ed db 12 6e 06 7f 35 a7 80 b3 ab f4 5e \
             2d 8f 3b 1a 95 07 38 f5 2e 96 00 74 6a 0e 27 a5 5a 21");
        assert_eq!(prk.len(), 32);
        assert_eq!(hash.len(), 32);
        assert_eq!(expanded.len(), 32);
        assert_eq!(&TLS13_KAT_PRK[..], &prk[..]);
        assert_eq!(&TLS13_KAT_TRANSCRIPT_HASH[..], &hash[..]);
        assert_eq!(&TLS13_KAT_EXPECTED[..], &expanded[..]);
    }

    /// One of the four TLS 1.3 functions, called as
    /// `(secret, label, context or transcript hash, out)`.
    type Tls13Fn = fn(&[u8], &[u8], &[u8], &mut [u8]) -> Result<(), KdfError>;

    /// The four TLS 1.3 functions over `P`: each with its name and whether
    /// it is a Derive-Secret function.
    fn tls13_forms<P: Tls13Prf<L>, const L: usize>() -> [(&'static str, bool, Tls13Fn); 4] {
        [
            (
                "tls13_hkdf_expand_label",
                false,
                tls13_hkdf_expand_label::<P, L>,
            ),
            (
                "tls13_hkdf_expand_label_internal",
                false,
                tls13_hkdf_expand_label_internal::<P, L>,
            ),
            ("tls13_derive_secret", true, tls13_derive_secret::<P, L>),
            (
                "tls13_derive_secret_internal",
                true,
                tls13_derive_secret_internal::<P, L>,
            ),
        ]
    }

    /// The secret, label and context (or transcript hash) of a TLS 1.3 call.
    type Tls13Inputs<'a> = (&'a [u8], &'a [u8], &'a [u8]);

    /// Calls `f` into a `len`-byte `out` filled with `0xa5` and asserts that
    /// it returns `expected` and leaves `out` as passed.
    fn refused_untouched(
        what: &str,
        f: Tls13Fn,
        (secret, label, context): Tls13Inputs<'_>,
        len: usize,
        expected: KdfError,
    ) {
        let mut out = std::vec![0xa5u8; len];
        assert_eq!(f(secret, label, context, &mut out), Err(expected), "{what}");
        assert_eq!(out.len(), len, "{what}");
        assert!(out.iter().all(|&b| b == 0xa5), "{what}: out written");
    }

    /// Each of the four TLS 1.3 functions over `P` refuses an empty label, a
    /// 250-byte label, a 256-byte context, a secret of `L` − 1 bytes, an
    /// empty `out` and an `out` of 255 × `L` + 1 bytes, each with its row's error,
    /// leaving `out` as passed. Returns the number of calls checked.
    fn refusals_leave_out_untouched<P: Tls13Prf<L>, const L: usize>() -> usize {
        let invalid = KdfError::Module(Error::InvalidInput);
        let secret = [0x0bu8; L];
        let transcript_hash = [0x22u8; L];
        let long_label = [b'a'; 250];
        let long_context = [0u8; 256];
        let mut calls = 0;
        for (name, derive, f) in tls13_forms::<P, L>() {
            let over_long = if derive {
                invalid
            } else {
                KdfError::OutputTooLong
            };
            let cases: [(&str, Tls13Inputs<'_>, usize, KdfError); 6] = [
                ("empty label", (&secret, b"", &transcript_hash), L, invalid),
                (
                    "250-byte label",
                    (&secret, &long_label, &transcript_hash),
                    L,
                    invalid,
                ),
                (
                    "256-byte context",
                    (&secret, b"key", &long_context),
                    L,
                    invalid,
                ),
                (
                    "secret of L - 1 bytes",
                    (&secret[..L - 1], b"key", &transcript_hash),
                    L,
                    invalid,
                ),
                ("empty out", (&secret, b"key", &transcript_hash), 0, invalid),
                (
                    "out of 255 * L + 1 bytes",
                    (&secret, b"key", &transcript_hash),
                    255 * L + 1,
                    over_long,
                ),
            ];
            for (case, inputs, len, expected) in cases {
                refused_untouched(&std::format!("{name}, {case}"), f, inputs, len, expected);
                calls += 1;
            }
        }
        calls
    }

    /// Set in the child process that checks the public TLS 1.3 functions
    /// under `Cnsa2`.
    const TLS13_CNSA2_CHILD: &str = "OXICRYPT_TLS_KDF_TLS13_CNSA2_CHILD";

    /// The text the `Cnsa2` child prints once its checks have passed.
    const TLS13_CNSA2_MARKER: &str = "tls13 cnsa2 child checked 8 calls";

    /// Under `Cnsa2`, the public TLS 1.3 functions over `P` return
    /// `AlgorithmRestricted` carrying `P::SERVICE`, for valid input and for
    /// a secret of `L` − 1 bytes, leaving `out` as passed. Returns the number
    /// of calls checked.
    fn restricted_untouched<P: Tls13Prf<L>, const L: usize>() -> usize {
        let restricted = KdfError::Module(Error::AlgorithmRestricted {
            service: P::SERVICE,
        });
        let secret = [0x0bu8; L];
        let transcript_hash = [0x22u8; L];
        let mut calls = 0;
        for (name, _, f) in tls13_forms::<P, L>() {
            if name.ends_with("_internal") {
                continue;
            }
            for (case, secret) in [
                ("valid input", &secret[..]),
                ("short secret", &secret[..L - 1]),
            ] {
                refused_untouched(
                    &std::format!("{name} under Cnsa2, {case}"),
                    f,
                    (secret, b"key", &transcript_hash),
                    L,
                    restricted,
                );
                calls += 1;
            }
        }
        calls
    }

    /// The four TLS 1.3 functions, for SHA-256 and SHA-384, leave `out` as
    /// passed on every input refusal, an over-long output being
    /// `OutputTooLong` from HKDF-Expand-Label and `InvalidInput` from
    /// Derive-Secret. In a process of its own under `Cnsa2`, the public pair
    /// returns `AlgorithmRestricted` with `out` as passed.
    #[test]
    #[allow(
        clippy::print_stdout,
        reason = "the child reports its checks to the parent"
    )]
    fn tls13_refusals_leave_out_untouched() {
        if std::env::var_os(TLS13_CNSA2_CHILD).is_some() {
            oxicrypt_module::initialize_with_profile(
                crate::test_support::UNSIGNED_TEST_BINARY,
                &[],
                oxicrypt_module::AlgorithmProfile::Cnsa2,
            )
            .unwrap();
            let calls =
                restricted_untouched::<HmacSha256, 32>() + restricted_untouched::<HmacSha384, 48>();
            assert_eq!(calls, 8);
            std::println!("{TLS13_CNSA2_MARKER}");
            return;
        }
        start_module();
        let calls = refusals_leave_out_untouched::<HmacSha256, 32>()
            + refusals_leave_out_untouched::<HmacSha384, 48>();
        assert_eq!(calls, 48);

        let test = std::format!(
            "{}::tls13_refusals_leave_out_untouched",
            module_path!().split_once("::").unwrap().1
        );
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test.as_str(), "--exact", "--test-threads=1", "--nocapture"])
            .env(TLS13_CNSA2_CHILD, "1")
            .output()
            .unwrap();
        let stdout = std::string::String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains(TLS13_CNSA2_MARKER)
                && stdout.contains("test result: ok. 1 passed"),
            "the Cnsa2 child did not pass:\n{stdout}{}",
            std::string::String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Each HKDF-Expand-Label form over `P`, given a secret, label or context
    /// fault together with an `out` of 255 × `L` + 1 bytes, refuses with the
    /// fault's `InvalidInput` and not `OutputTooLong`, leaving `out` as
    /// passed. Returns the number of calls checked.
    fn inputs_before_over_long<P: Tls13Prf<L>, const L: usize>() -> usize {
        let invalid = KdfError::Module(Error::InvalidInput);
        let secret = [0x0bu8; L];
        let long_label = [b'a'; 250];
        let long_context = [0u8; 256];
        let mut calls = 0;
        for (name, derive, f) in tls13_forms::<P, L>() {
            if derive {
                continue;
            }
            let cases: [(&str, Tls13Inputs<'_>); 4] = [
                ("secret of L - 1 bytes", (&secret[..L - 1], b"key", b"")),
                ("empty label", (&secret, b"", b"")),
                ("250-byte label", (&secret, &long_label, b"")),
                ("256-byte context", (&secret, b"key", &long_context)),
            ];
            for (case, inputs) in cases {
                refused_untouched(
                    &std::format!("{name}, {case}, out of 255 * L + 1 bytes"),
                    f,
                    inputs,
                    255 * L + 1,
                    invalid,
                );
                calls += 1;
            }
        }
        calls
    }

    /// Each TLS 1.3 function over `P`, or each public one if `public_only`,
    /// given a secret of `L` − 1 bytes, a 256-byte context or transcript
    /// hash, an empty `out` or an `out` of 255 × `L` + 1 bytes, returns
    /// `gate(P::SERVICE)` and not the input's refusal, leaving `out` as
    /// passed. Returns the number of calls checked.
    fn gate_before_inputs<P: Tls13Prf<L>, const L: usize>(
        public_only: bool,
        gate: fn(Service) -> Error,
    ) -> usize {
        let expected = KdfError::Module(gate(P::SERVICE));
        let secret = [0x0bu8; L];
        let transcript_hash = [0x22u8; L];
        let long_context = [0u8; 256];
        let mut calls = 0;
        for (name, _, f) in tls13_forms::<P, L>() {
            if public_only && name.ends_with("_internal") {
                continue;
            }
            let cases: [(&str, Tls13Inputs<'_>, usize); 4] = [
                (
                    "secret of L - 1 bytes",
                    (&secret[..L - 1], b"key", &transcript_hash),
                    L,
                ),
                ("256-byte context", (&secret, b"key", &long_context), L),
                ("empty out", (&secret, b"key", &transcript_hash), 0),
                (
                    "out of 255 * L + 1 bytes",
                    (&secret, b"key", &transcript_hash),
                    255 * L + 1,
                ),
            ];
            for (case, inputs, len) in cases {
                refused_untouched(&std::format!("{name}, {case}"), f, inputs, len, expected);
                calls += 1;
            }
        }
        calls
    }

    /// Set in a child process of [`tls13_refusal_order`] to the module
    /// condition it checks: `power_off` or `cnsa2`.
    const TLS13_ORDER_CHILD: &str = "OXICRYPT_TLS_KDF_TLS13_ORDER_CHILD";

    /// The text a child of [`tls13_refusal_order`] prints once its checks
    /// have passed.
    fn tls13_order_marker(child: &str, calls: usize) -> std::string::String {
        std::format!("tls13 refusal order child {child} checked {calls} calls")
    }

    /// The TLS 1.3 functions refuse a call carrying two faults with the
    /// earlier row's error, leaving `out` as passed, for SHA-256 and
    /// SHA-384: HKDF-Expand-Label refuses a secret, label or context fault
    /// before an over-long `out`; in a process where the module is in
    /// `PowerOff`, every form returns `NotOperational` before an input
    /// refusal; and in a process under `Cnsa2`, each public form returns
    /// `AlgorithmRestricted` before an input refusal.
    #[test]
    #[allow(
        clippy::print_stdout,
        reason = "each child reports its checks to the parent"
    )]
    fn tls13_refusal_order() {
        if let Some(child) = std::env::var_os(TLS13_ORDER_CHILD) {
            let child = child.into_string().unwrap();
            let calls = match child.as_str() {
                "power_off" => {
                    let gate: fn(Service) -> Error = |_| Error::NotOperational {
                        current: oxicrypt_module::State::PowerOff,
                    };
                    gate_before_inputs::<HmacSha256, 32>(false, gate)
                        + gate_before_inputs::<HmacSha384, 48>(false, gate)
                }
                "cnsa2" => {
                    oxicrypt_module::initialize_with_profile(
                        crate::test_support::UNSIGNED_TEST_BINARY,
                        &[],
                        oxicrypt_module::AlgorithmProfile::Cnsa2,
                    )
                    .unwrap();
                    let gate: fn(Service) -> Error =
                        |service| Error::AlgorithmRestricted { service };
                    gate_before_inputs::<HmacSha256, 32>(true, gate)
                        + gate_before_inputs::<HmacSha384, 48>(true, gate)
                }
                other => panic!("unknown child {other}"),
            };
            std::println!("{}", tls13_order_marker(&child, calls));
            return;
        }
        start_module();
        let calls = inputs_before_over_long::<HmacSha256, 32>()
            + inputs_before_over_long::<HmacSha384, 48>();
        assert_eq!(calls, 16);

        let test = std::format!(
            "{}::tls13_refusal_order",
            module_path!().split_once("::").unwrap().1
        );
        let children = [("power_off", 32), ("cnsa2", 16)];
        assert_eq!(children.len(), 2);
        for (child, calls) in children {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([test.as_str(), "--exact", "--test-threads=1", "--nocapture"])
                .env(TLS13_ORDER_CHILD, child)
                .output()
                .unwrap();
            let stdout = std::string::String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success()
                    && stdout.contains(&tls13_order_marker(child, calls))
                    && stdout.contains("test result: ok. 1 passed"),
                "child {child} did not check {calls} calls:\n{stdout}{}",
                std::string::String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    /// Each of the four TLS 1.3 functions over `P` refuses a secret of 0 and
    /// `L` − 1 bytes and an empty `out` with `InvalidInput`, leaving `out`
    /// as passed, and succeeds with an `L`-byte secret into a 1-byte `out`
    /// (HKDF-Expand-Label) or an `L`-byte `out` (Derive-Secret). Returns the
    /// number of calls checked.
    fn secret_and_output_minimums<P: Tls13Prf<L>, const L: usize>() -> usize {
        let invalid = KdfError::Module(Error::InvalidInput);
        let secret = [0x0bu8; L];
        let transcript_hash = [0x22u8; L];
        let mut calls = 0;
        for (name, derive, f) in tls13_forms::<P, L>() {
            let accepted = if derive { L } else { 1 };
            for (case, secret, len) in [
                ("empty secret", &secret[..0], accepted),
                ("secret of L - 1 bytes", &secret[..L - 1], accepted),
                ("empty out", &secret[..], 0),
            ] {
                refused_untouched(
                    &std::format!("{name}, {case}"),
                    f,
                    (secret, b"key", &transcript_hash),
                    len,
                    invalid,
                );
                calls += 1;
            }
            let mut out = std::vec![0xa5u8; accepted];
            assert_eq!(
                f(&secret, b"key", &transcript_hash, &mut out),
                Ok(()),
                "{name}"
            );
            calls += 1;
        }
        calls
    }

    /// The TLS 1.3 secret and output minimums, for SHA-256 and SHA-384. The
    /// successes over SHA-256 are compared with answers computed
    /// independently, with Python's `hmac`, from RFC 8446 §7.1 and RFC 5869
    /// §2.3 over `TLS13_KAT_PRK`, the label `c hs traffic` and
    /// `TLS13_KAT_TRANSCRIPT_HASH`: `15` for a 1-byte HKDF-Expand-Label
    /// output, and the RFC 8448 §3 value `TLS13_KAT_EXPECTED` for 32 bytes.
    /// The output length is encoded in `HkdfLabel`, so the 1-byte output is
    /// not a prefix of the 32-byte one.
    #[test]
    fn tls13_secret_and_output_minimums() {
        start_module();
        let calls = secret_and_output_minimums::<HmacSha256, 32>()
            + secret_and_output_minimums::<HmacSha384, 48>();
        assert_eq!(calls, 32);

        let inputs = (
            &TLS13_KAT_PRK[..],
            &b"c hs traffic"[..],
            &TLS13_KAT_TRANSCRIPT_HASH[..],
        );
        let mut compared = 0;
        for (name, derive, f) in tls13_forms::<HmacSha256, 32>() {
            let mut lengths: Vec<(usize, &[u8])> = std::vec![(32, &TLS13_KAT_EXPECTED[..])];
            if !derive {
                lengths.push((1, &[0x15][..]));
            }
            for (len, answer) in lengths {
                let mut out = std::vec![0u8; len];
                assert_eq!(f(inputs.0, inputs.1, inputs.2, &mut out), Ok(()), "{name}");
                assert_eq!(&out[..], answer, "{name}, {len} bytes");
                compared += 1;
            }
        }
        assert_eq!(compared, 6);
        assert_ne!(TLS13_KAT_EXPECTED[0], 0x15);
    }

    /// The two Derive-Secret functions over `P` refuse an `out` of `L` − 1
    /// and `L` + 1 bytes, and a transcript hash of 0, `L` − 1 and `L` + 1
    /// bytes, with `InvalidInput`, leaving `out` as passed. Returns the
    /// number of calls checked.
    fn derive_secret_lengths<P: Tls13Prf<L>, const L: usize>() -> usize {
        let invalid = KdfError::Module(Error::InvalidInput);
        let secret = [0x0bu8; L];
        let transcript_hash = std::vec![0x22u8; L + 1];
        let mut calls = 0;
        for (name, derive, f) in tls13_forms::<P, L>() {
            if !derive {
                continue;
            }
            for (case, hash_len, out_len) in [
                ("out of L - 1 bytes", L, L - 1),
                ("out of L + 1 bytes", L, L + 1),
                ("empty transcript hash", 0, L),
                ("transcript hash of L - 1 bytes", L - 1, L),
                ("transcript hash of L + 1 bytes", L + 1, L),
            ] {
                refused_untouched(
                    &std::format!("{name}, {case}"),
                    f,
                    (&secret, b"derived", &transcript_hash[..hash_len]),
                    out_len,
                    invalid,
                );
                calls += 1;
            }
        }
        calls
    }

    /// Derive-Secret's lengths, for SHA-256 and SHA-384. Control: with an
    /// `out` and a transcript hash of exactly 32 bytes, each SHA-256
    /// Derive-Secret function returns the RFC 8448 §3 `c hs traffic` value.
    #[test]
    fn tls13_derive_secret_lengths() {
        start_module();
        let calls =
            derive_secret_lengths::<HmacSha256, 32>() + derive_secret_lengths::<HmacSha384, 48>();
        assert_eq!(calls, 20);
        let mut controls = 0;
        for (name, derive, f) in tls13_forms::<HmacSha256, 32>() {
            if !derive {
                continue;
            }
            let mut out = [0u8; 32];
            assert_eq!(
                f(
                    &TLS13_KAT_PRK,
                    b"c hs traffic",
                    &TLS13_KAT_TRANSCRIPT_HASH,
                    &mut out
                ),
                Ok(()),
                "{name}"
            );
            assert_eq!(out, TLS13_KAT_EXPECTED, "{name}");
            controls += 1;
        }
        assert_eq!(controls, 2);
    }

    /// Runs one NIST case through the two public TLS 1.2 functions and
    /// returns the master secret and key block.
    fn derive_public<P: Tls12Prf<L>, const L: usize>(
        case: &crate::test_support::Tls12Case,
    ) -> ([u8; MASTER_SECRET_LEN], Vec<u8>) {
        let session_hash: [u8; L] = case.session_hash.as_slice().try_into().unwrap();
        let server_random: [u8; 32] = case.server_random.as_slice().try_into().unwrap();
        let client_random: [u8; 32] = case.client_random.as_slice().try_into().unwrap();
        let mut master_secret = [0u8; MASTER_SECRET_LEN];
        tls12_extended_master_secret::<P, L>(
            &case.pre_master_secret,
            &session_hash,
            &mut master_secret,
        )
        .unwrap();
        let mut key_block = std::vec![0u8; case.key_block.len()];
        tls12_key_expansion::<P, L>(
            &master_secret,
            &server_random,
            &client_random,
            &mut key_block,
        )
        .unwrap();
        (master_secret, key_block)
    }

    /// The public TLS 1.2 functions return `masterSecret` and `keyBlock` for
    /// all 18 NIST ACVP sample cases of `TLS-v1.2 / KDF / RFC7627`.
    #[test]
    fn tls12_nist_sample_vectors() {
        start_module();
        let cases = acvp_tls12_cases();
        assert_eq!(cases.len(), 18);
        for hash in ["SHA2-256", "SHA2-384", "SHA2-512"] {
            assert_eq!(cases.iter().filter(|c| c.hash_alg == hash).count(), 6);
        }
        let mut compared = 0;
        for case in &cases {
            let (master_secret, key_block) = match case.hash_alg.as_str() {
                "SHA2-256" => derive_public::<HmacSha256, 32>(case),
                "SHA2-384" => derive_public::<HmacSha384, 48>(case),
                "SHA2-512" => derive_public::<HmacSha512, 64>(case),
                other => panic!("unexpected hashAlg {other}"),
            };
            assert_eq!(
                &master_secret[..],
                &case.master_secret[..],
                "masterSecret, group {} case {}",
                case.tg_id,
                case.tc_id
            );
            assert_eq!(
                key_block, case.key_block,
                "keyBlock, group {} case {}",
                case.tg_id, case.tc_id
            );
            compared += 1;
        }
        assert_eq!(compared, 18);
    }

    /// Runs one independent vector through the two public TLS 1.2 functions:
    /// the master secret, the 256-byte key block in full, and the key block at
    /// every length from 1 to 256, each length a call of its own. A vector
    /// whose pre-master secret is shorter than 14 bytes is refused by the
    /// extended master secret, leaving the output as passed, and its key
    /// block is derived from the vector's own master secret. Returns the
    /// number of key-block lengths compared.
    fn compare_independent<P: Tls12Prf<L>, const L: usize>(
        v: &crate::test_support::Tls12Vector,
    ) -> usize {
        let session_hash: [u8; L] = v.session_hash.as_slice().try_into().unwrap();
        let server_random: [u8; 32] = v.server_random.as_slice().try_into().unwrap();
        let client_random: [u8; 32] = v.client_random.as_slice().try_into().unwrap();
        let what = (v.hash.as_str(), v.pre_master_secret.len());
        let sentinel = [0xa5u8; MASTER_SECRET_LEN];
        let mut master_secret = sentinel;
        let derived = tls12_extended_master_secret::<P, L>(
            &v.pre_master_secret,
            &session_hash,
            &mut master_secret,
        );
        if v.pre_master_secret.len() < PRE_MASTER_SECRET_MIN_LEN {
            assert_eq!(
                derived,
                Err(KdfError::Module(Error::InvalidInput)),
                "{what:?}"
            );
            assert_eq!(master_secret, sentinel, "{what:?}");
            master_secret = v.master_secret.as_slice().try_into().unwrap();
        } else {
            assert_eq!(derived, Ok(()), "{what:?}");
        }
        assert_eq!(&master_secret[..], &v.master_secret[..], "{what:?}");
        assert_eq!(v.key_block.len(), 256, "{what:?}");
        let mut lengths = 0;
        for len in 1..=256 {
            let mut key_block = std::vec![0u8; len];
            tls12_key_expansion::<P, L>(
                &master_secret,
                &server_random,
                &client_random,
                &mut key_block,
            )
            .unwrap();
            assert_eq!(&key_block[..], &v.key_block[..len], "{what:?}, {len} bytes");
            lengths += 1;
        }
        lengths
    }

    /// The public TLS 1.2 functions agree with the vectors in
    /// `tests/data/tls12_kdf_vectors.json`, for each hash and pre-master
    /// secrets of 14, 48, 129 and 512 bytes; the 1-byte pre-master secret
    /// of each hash is refused, and key expansion from its vector's master
    /// secret agrees with its key block. The file was written by
    /// `scripts/gen-tls12-kdf-vectors.py`, which computes the vectors with a
    /// standard-library HMAC.
    #[test]
    fn tls12_independent_vectors() {
        start_module();
        let vectors = crate::test_support::independent_tls12_vectors();
        assert_eq!(vectors.len(), 15);
        let mut shapes: Vec<(&str, usize)> = vectors
            .iter()
            .map(|v| (v.hash.as_str(), v.pre_master_secret.len()))
            .collect();
        shapes.sort_unstable();
        let mut expected = Vec::new();
        for hash in ["SHA2-256", "SHA2-384", "SHA2-512"] {
            for len in [1, 14, 48, 129, 512] {
                expected.push((hash, len));
            }
        }
        assert_eq!(shapes, expected);
        let mut compared = 0;
        for v in &vectors {
            compared += match v.hash.as_str() {
                "SHA2-256" => compare_independent::<HmacSha256, 32>(v),
                "SHA2-384" => compare_independent::<HmacSha384, 48>(v),
                "SHA2-512" => compare_independent::<HmacSha512, 64>(v),
                other => panic!("unexpected hash {other}"),
            };
        }
        assert_eq!(compared, 15 * 256);
    }

    /// The two public TLS 1.2 functions and their `_internal` forms refuse an
    /// empty pre-master secret and an empty key block with `InvalidInput`
    /// and a 257-byte key block with `OutputTooLong`, and leave the output
    /// buffer as it was.
    fn refusals<P: Tls12Prf<L>, const L: usize>() -> usize {
        let session_hash = [0x11u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let mut checked = 0;
        let pattern: [u8; MASTER_SECRET_LEN] = core::array::from_fn(|i| i.to_le_bytes()[0] ^ 0xa5);
        let mut out = pattern;
        assert_eq!(
            tls12_extended_master_secret::<P, L>(&[], &session_hash, &mut out),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert_eq!(out, pattern);
        assert_eq!(
            tls12_extended_master_secret_internal::<P, L>(&[], &session_hash, &mut out),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert_eq!(out, pattern);
        checked += 2;
        for (len, refusal) in [
            (0usize, KdfError::Module(Error::InvalidInput)),
            (257, KdfError::OutputTooLong),
        ] {
            let pattern: Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0xa5).collect();
            let mut out = pattern.clone();
            assert_eq!(
                tls12_key_expansion::<P, L>(&master_secret, &randoms.0, &randoms.1, &mut out),
                Err(refusal)
            );
            assert_eq!(out.len(), len);
            assert_eq!(out, pattern);
            assert_eq!(
                tls12_key_expansion_internal::<P, L>(
                    &master_secret,
                    &randoms.0,
                    &randoms.1,
                    &mut out
                ),
                Err(refusal)
            );
            assert_eq!(out.len(), len);
            assert_eq!(out, pattern);
            checked += 2;
        }
        checked
    }

    #[test]
    fn tls12_refusals() {
        start_module();
        assert_eq!(refusals::<HmacSha256, 32>(), 6);
        assert_eq!(refusals::<HmacSha384, 48>(), 6);
        assert_eq!(refusals::<HmacSha512, 64>(), 6);
    }

    /// Calls both TLS 1.2 functions and their `_internal` forms at every
    /// boundary length; a panic fails the test.
    fn boundary_inputs<P: Tls12Prf<L>, const L: usize>() -> usize {
        let session_hash = [0x11u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let mut calls = 0;
        for len in [0usize, 1, 13, 14, 128, 129, 4096] {
            let pre_master_secret = std::vec![0x5au8; len];
            let expected_ok = len >= PRE_MASTER_SECRET_MIN_LEN;
            let mut public_out = [0u8; MASTER_SECRET_LEN];
            let mut internal_out = [0u8; MASTER_SECRET_LEN];
            let public = tls12_extended_master_secret::<P, L>(
                &pre_master_secret,
                &session_hash,
                &mut public_out,
            );
            let internal = tls12_extended_master_secret_internal::<P, L>(
                &pre_master_secret,
                &session_hash,
                &mut internal_out,
            );
            assert_eq!(public.is_ok(), expected_ok, "pre-master secret of {len}");
            assert_eq!(public, internal);
            assert_eq!(public_out, internal_out);
            if !expected_ok {
                assert_eq!(public, Err(KdfError::Module(Error::InvalidInput)));
            }
            calls += 2;
        }
        for len in [0usize, 1, 255, 256, 257] {
            let expected_ok = len != 0 && len <= 256;
            let mut public = std::vec![0u8; len];
            let mut internal = std::vec![0u8; len];
            let r1 =
                tls12_key_expansion::<P, L>(&master_secret, &randoms.0, &randoms.1, &mut public);
            let r2 = tls12_key_expansion_internal::<P, L>(
                &master_secret,
                &randoms.0,
                &randoms.1,
                &mut internal,
            );
            assert_eq!(r1.is_ok(), expected_ok, "key block of {len}");
            assert_eq!(r1, r2);
            assert_eq!(public, internal);
            if len == 0 {
                assert_eq!(r1, Err(KdfError::Module(Error::InvalidInput)));
            }
            if len > KEY_BLOCK_MAX_LEN {
                assert_eq!(r1, Err(KdfError::OutputTooLong));
            }
            calls += 2;
        }
        calls
    }

    #[test]
    fn tls12_boundary_inputs_do_not_panic() {
        start_module();
        assert_eq!(boundary_inputs::<HmacSha256, 32>(), 24);
        assert_eq!(boundary_inputs::<HmacSha384, 48>(), 24);
        assert_eq!(boundary_inputs::<HmacSha512, 64>(), 24);
    }

    /// `tls12_extended_master_secret` and its `_internal` form refuse a
    /// pre-master secret of 0 and 13 bytes with `InvalidInput`, leaving
    /// `master_secret_out` as passed, and accept 14 bytes. Returns the
    /// number of calls checked.
    fn pre_master_minimum<P: Tls12Prf<L>, const L: usize>() -> usize {
        type Ems<const L: usize> =
            fn(&[u8], &[u8; L], &mut [u8; MASTER_SECRET_LEN]) -> Result<(), KdfError>;
        let forms: [Ems<L>; 2] = [
            tls12_extended_master_secret::<P, L>,
            tls12_extended_master_secret_internal::<P, L>,
        ];
        let session_hash = [0x11u8; L];
        let sentinel = [0xa5u8; MASTER_SECRET_LEN];
        let mut calls = 0;
        for ems in forms {
            for len in [0usize, 13] {
                let mut out = sentinel;
                assert_eq!(
                    ems(&std::vec![0x5au8; len], &session_hash, &mut out),
                    Err(KdfError::Module(Error::InvalidInput)),
                    "{len}-byte pre-master secret"
                );
                assert_eq!(out, sentinel, "{len}-byte pre-master secret");
                calls += 1;
            }
            let mut out = sentinel;
            assert_eq!(ems(&[0x5au8; 14], &session_hash, &mut out), Ok(()));
            assert_ne!(out, sentinel);
            calls += 1;
        }
        calls
    }

    #[test]
    fn tls12_pre_master_minimum() {
        start_module();
        assert_eq!(pre_master_minimum::<HmacSha256, 32>(), 6);
        assert_eq!(pre_master_minimum::<HmacSha384, 48>(), 6);
        assert_eq!(pre_master_minimum::<HmacSha512, 64>(), 6);
    }

    /// `tls12_key_expansion` and its `_internal` form fill a 256-byte
    /// `key_block_out`, and refuse a 257-byte one with `OutputTooLong` and
    /// an empty one with `InvalidInput`, each refusal leaving the buffer as
    /// passed. Returns the number of calls checked.
    fn key_block_too_long<P: Tls12Prf<L>, const L: usize>() -> usize {
        type Expand =
            fn(&[u8; MASTER_SECRET_LEN], &[u8; 32], &[u8; 32], &mut [u8]) -> Result<(), KdfError>;
        let forms: [Expand; 2] = [
            tls12_key_expansion::<P, L>,
            tls12_key_expansion_internal::<P, L>,
        ];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let mut calls = 0;
        for expand in forms {
            let mut longest = [0xa5u8; 256];
            assert_eq!(
                expand(&master_secret, &randoms.0, &randoms.1, &mut longest),
                Ok(())
            );
            assert!(longest.iter().any(|&b| b != 0xa5), "256-byte key block");
            calls += 1;
            for (len, refusal) in [
                (257, KdfError::OutputTooLong),
                (0, KdfError::Module(Error::InvalidInput)),
            ] {
                let mut out = std::vec![0xa5u8; len];
                assert_eq!(
                    expand(&master_secret, &randoms.0, &randoms.1, &mut out),
                    Err(refusal),
                    "{len}-byte key block"
                );
                assert_eq!(out.len(), len);
                assert!(out.iter().all(|&b| b == 0xa5), "{len}-byte key block");
                calls += 1;
            }
        }
        calls
    }

    #[test]
    fn tls12_key_block_too_long() {
        start_module();
        assert_eq!(key_block_too_long::<HmacSha256, 32>(), 6);
        assert_eq!(key_block_too_long::<HmacSha384, 48>(), 6);
        assert_eq!(key_block_too_long::<HmacSha512, 64>(), 6);
    }

    /// The self-test's inputs and expected values are group 1, case 1 of the
    /// vendored NIST sample vectors: SHA2-256 and a 64-byte key block.
    #[test]
    fn tls12_kat_is_nist_case_1() {
        let cases = acvp_tls12_cases();
        assert_eq!(cases.len(), 18);
        let case = &cases[0];
        assert_eq!((case.tg_id, case.tc_id), (1, 1));
        assert_eq!(case.hash_alg, "SHA2-256");
        assert_eq!(case.key_block.len(), 64);
        assert_eq!(
            &TLS12_KAT_PRE_MASTER_SECRET[..],
            &case.pre_master_secret[..]
        );
        assert_eq!(&TLS12_KAT_SESSION_HASH[..], &case.session_hash[..]);
        assert_eq!(&TLS12_KAT_CLIENT_RANDOM[..], &case.client_random[..]);
        assert_eq!(&TLS12_KAT_SERVER_RANDOM[..], &case.server_random[..]);
        assert_eq!(&TLS12_KAT_MASTER_SECRET[..], &case.master_secret[..]);
        assert_eq!(&TLS12_KAT_KEY_BLOCK[..], &case.key_block[..]);
    }

    /// The self-test's comparison passes on the expected values and fails
    /// with any single bit flipped in either of them.
    #[test]
    fn tls12_kat_detects_one_flipped_bit() {
        start_module();
        assert_eq!(
            tls12_kat_compare(&TLS12_KAT_MASTER_SECRET, &TLS12_KAT_KEY_BLOCK),
            Ok(())
        );
        let mut flips = 0;
        for byte in 0..TLS12_KAT_MASTER_SECRET.len() {
            for bit in 0..8 {
                let mut master_secret = TLS12_KAT_MASTER_SECRET;
                master_secret[byte] ^= 1 << bit;
                assert_eq!(
                    tls12_kat_compare(&master_secret, &TLS12_KAT_KEY_BLOCK),
                    Err(SelfTestFailure)
                );
                flips += 1;
            }
        }
        for byte in 0..TLS12_KAT_KEY_BLOCK.len() {
            for bit in 0..8 {
                let mut key_block = TLS12_KAT_KEY_BLOCK;
                key_block[byte] ^= 1 << bit;
                assert_eq!(
                    tls12_kat_compare(&TLS12_KAT_MASTER_SECRET, &key_block),
                    Err(SelfTestFailure)
                );
                flips += 1;
            }
        }
        assert_eq!(flips, (48 + 64) * 8);
    }

    /// `KATS` holds the TLS 1.2 and TLS 1.3 self-tests, in that order, under
    /// their names. That `self_test` passes the expected constants to
    /// `tls12_kat_compare` is unproven: a `self_test` that returned `Ok(())`
    /// without the comparison would pass every test. The comparison itself
    /// is tested by `tls12_kat_detects_one_flipped_bit`.
    #[test]
    fn tls12_kats_has_two_entries() {
        assert_eq!(KATS.len(), 2);
        assert!(KATS[0].name.starts_with("TLS 1.2 KDF KAT "));
        assert!(KATS[1].name.starts_with("TLS 1.3 KDF KAT "));
        let tls12: fn() -> Result<(), SelfTestFailure> = self_test;
        let tls13: fn() -> Result<(), SelfTestFailure> = tls13_self_test;
        assert!(core::ptr::fn_addr_eq(KATS[0].run, tls12));
        assert!(core::ptr::fn_addr_eq(KATS[1].run, tls13));
        assert!(!core::ptr::fn_addr_eq(tls12, tls13));
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod test_support {
    extern crate std;
    use oxicrypt_module::{KatEntry, initialize_with_tests, require_self_test_started};
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::vec::Vec;

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    pub(crate) const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// Brings the module to `Operational` under the `Unrestricted` profile,
    /// so that a test can call the public functions and the `*_internal`
    /// functions. A second call in the same process is a no-op.
    pub(crate) fn start_module() {
        let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        assert_eq!(require_self_test_started(), Ok(()));
    }

    /// Decodes hexadecimal digits, ignoring whitespace.
    pub(crate) fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => panic!("not a hex digit: {b:#x}"),
            })
            .collect();
        assert_eq!(digits.len() % 2, 0, "odd number of hex digits");
        digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
    }

    /// Workspace-relative path of the vendored NIST sample vectors.
    const TLS12_SLICE_PATH: &str =
        "vendor/nist/acvp-server/gen-val/json-files/TLS-v1.2-KDF-RFC7627/kat-slice.json";

    /// One case of the vendored `TLS-v1.2 / KDF / RFC7627` sample vectors.
    pub(crate) struct Tls12Case {
        pub(crate) tg_id: i64,
        pub(crate) tc_id: i64,
        pub(crate) hash_alg: String,
        pub(crate) pre_master_secret: Vec<u8>,
        pub(crate) session_hash: Vec<u8>,
        pub(crate) client_random: Vec<u8>,
        pub(crate) server_random: Vec<u8>,
        pub(crate) master_secret: Vec<u8>,
        pub(crate) key_block: Vec<u8>,
    }

    /// The cases of the vendored sample vectors.
    pub(crate) fn acvp_tls12_cases() -> Vec<Tls12Case> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(TLS12_SLICE_PATH);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let root = parse(&text);
        assert_eq!(root.get("algorithm").str(), "TLS-v1.2");
        assert_eq!(root.get("mode").str(), "KDF");
        assert_eq!(root.get("revision").str(), "RFC7627");
        let mut cases = Vec::new();
        for group in root.get("testGroups").arr() {
            let key_block_bits = group.get("keyBlockLength").num();
            for test in group.get("tests").arr() {
                let case = Tls12Case {
                    tg_id: group.get("tgId").num(),
                    tc_id: test.get("tcId").num(),
                    hash_alg: group.get("hashAlg").str().to_string(),
                    pre_master_secret: hex(test.get("preMasterSecret").str()),
                    session_hash: hex(test.get("sessionHash").str()),
                    client_random: hex(test.get("clientRandom").str()),
                    server_random: hex(test.get("serverRandom").str()),
                    master_secret: hex(test.get("masterSecret").str()),
                    key_block: hex(test.get("keyBlock").str()),
                };
                assert_eq!(
                    i64::try_from(case.key_block.len()).unwrap() * 8,
                    key_block_bits
                );
                cases.push(case);
            }
        }
        cases
    }

    /// Path of the independent TLS 1.2 vectors, relative to this crate.
    const TLS12_INDEPENDENT_PATH: &str = "tests/data/tls12_kdf_vectors.json";

    /// One vector of `tests/data/tls12_kdf_vectors.json`.
    pub(crate) struct Tls12Vector {
        pub(crate) hash: String,
        pub(crate) pre_master_secret: Vec<u8>,
        pub(crate) session_hash: Vec<u8>,
        pub(crate) server_random: Vec<u8>,
        pub(crate) client_random: Vec<u8>,
        pub(crate) master_secret: Vec<u8>,
        pub(crate) key_block: Vec<u8>,
    }

    /// The vectors of `tests/data/tls12_kdf_vectors.json`, each checked
    /// against the lengths the file states for it.
    pub(crate) fn independent_tls12_vectors() -> Vec<Tls12Vector> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(TLS12_INDEPENDENT_PATH);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let root = parse(&text);
        let mut vectors = Vec::new();
        for v in root.get("vectors").arr() {
            let vector = Tls12Vector {
                hash: v.get("hash").str().to_string(),
                pre_master_secret: hex(v.get("pre_master_secret").str()),
                session_hash: hex(v.get("session_hash").str()),
                server_random: hex(v.get("server_random").str()),
                client_random: hex(v.get("client_random").str()),
                master_secret: hex(v.get("master_secret").str()),
                key_block: hex(v.get("key_block").str()),
            };
            let stated = |key: &str| usize::try_from(v.get(key).num()).unwrap();
            assert_eq!(
                vector.pre_master_secret.len(),
                stated("pre_master_secret_len")
            );
            assert_eq!(vector.session_hash.len(), stated("session_hash_len"));
            assert_eq!(vector.key_block.len(), stated("key_block_len"));
            vectors.push(vector);
        }
        vectors
    }

    // ── Minimal JSON reader ─────────────────────────────────────────
    //
    // The vector files use only objects, arrays, strings without escapes,
    // integers and booleans. The reader panics on `null`, a fraction, a
    // string escape and a truncated document (the `rejects_*` tests below).
    // It is not a full JSON validator.

    #[derive(Debug)]
    enum Json {
        Obj(BTreeMap<String, Json>),
        Arr(Vec<Json>),
        Str(String),
        Num(i64),
        Bool,
    }

    impl Json {
        fn get(&self, key: &str) -> &Json {
            match self {
                Json::Obj(m) => m.get(key).unwrap_or_else(|| panic!("missing key {key}")),
                other => panic!("not an object: {other:?}"),
            }
        }
        fn str(&self) -> &str {
            match self {
                Json::Str(s) => s,
                other => panic!("not a string: {other:?}"),
            }
        }
        fn num(&self) -> i64 {
            match self {
                Json::Num(n) => *n,
                other => panic!("not a number: {other:?}"),
            }
        }
        fn arr(&self) -> &[Json] {
            match self {
                Json::Arr(a) => a,
                other => panic!("not an array: {other:?}"),
            }
        }
    }

    struct Reader<'a> {
        b: &'a [u8],
        i: usize,
    }

    impl Reader<'_> {
        fn ws(&mut self) {
            while self.b[self.i].is_ascii_whitespace() {
                self.i += 1;
            }
        }
        fn expect(&mut self, c: u8) {
            self.ws();
            assert_eq!(self.b[self.i], c, "unexpected byte at {}", self.i);
            self.i += 1;
        }
        fn value(&mut self) -> Json {
            self.ws();
            match self.b[self.i] {
                b'{' => {
                    self.i += 1;
                    let mut m = BTreeMap::new();
                    self.ws();
                    if self.b[self.i] == b'}' {
                        self.i += 1;
                        return Json::Obj(m);
                    }
                    loop {
                        let Json::Str(k) = self.value() else {
                            panic!("object key is not a string at {}", self.i)
                        };
                        self.expect(b':');
                        let v = self.value();
                        assert!(m.insert(k, v).is_none(), "duplicate key");
                        self.ws();
                        let c = self.b[self.i];
                        self.i += 1;
                        match c {
                            b',' => {}
                            b'}' => return Json::Obj(m),
                            _ => panic!("bad object separator at {}", self.i),
                        }
                    }
                }
                b'[' => {
                    self.i += 1;
                    let mut a = Vec::new();
                    self.ws();
                    if self.b[self.i] == b']' {
                        self.i += 1;
                        return Json::Arr(a);
                    }
                    loop {
                        a.push(self.value());
                        self.ws();
                        let c = self.b[self.i];
                        self.i += 1;
                        match c {
                            b',' => {}
                            b']' => return Json::Arr(a),
                            _ => panic!("bad array separator at {}", self.i),
                        }
                    }
                }
                b'"' => {
                    self.i += 1;
                    let start = self.i;
                    while self.b[self.i] != b'"' {
                        assert_ne!(self.b[self.i], b'\\', "escapes are not expected");
                        self.i += 1;
                    }
                    let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
                    self.i += 1;
                    Json::Str(s.to_string())
                }
                b't' if self.b[self.i..].starts_with(b"true") => {
                    self.i += 4;
                    Json::Bool
                }
                b'f' if self.b[self.i..].starts_with(b"false") => {
                    self.i += 5;
                    Json::Bool
                }
                b'0'..=b'9' | b'-' => {
                    let start = self.i;
                    self.i += 1;
                    while self.b[self.i].is_ascii_digit() {
                        self.i += 1;
                    }
                    let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
                    Json::Num(s.parse().unwrap())
                }
                c => panic!("unexpected byte {c:#x} at {}", self.i),
            }
        }
    }

    fn parse(text: &str) -> Json {
        let mut r = Reader {
            b: text.as_bytes(),
            i: 0,
        };
        let v = r.value();
        while r.i < r.b.len() {
            assert!(r.b[r.i].is_ascii_whitespace(), "trailing bytes at {}", r.i);
            r.i += 1;
        }
        v
    }

    #[test]
    #[should_panic(expected = "unexpected byte 0x6e")]
    fn rejects_null() {
        parse(r#"{"a": null}"#);
    }

    #[test]
    #[should_panic(expected = "bad array separator")]
    fn rejects_fraction() {
        parse("[1.5]");
    }

    #[test]
    #[should_panic(expected = "escapes are not expected")]
    fn rejects_string_escape() {
        parse(r#"["a\"b"]"#);
    }

    #[test]
    #[should_panic(expected = "out of bounds")]
    fn rejects_truncated_document() {
        parse(r#"{"a": [1"#);
    }
}

/// The TLS functions return `NotOperational` and leave zeros in their output
/// when the module refuses an HMAC part-way through a derivation. A stand-in
/// PRF fails at each HMAC position in turn, the last included. For TLS 1.2
/// the private PRF helper, which does not zeroize, is the control: on the
/// same inputs it leaves the blocks written before the failure in place.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod zeroize_on_error_tests {
    extern crate std;
    use super::{
        MASTER_SECRET_LEN, Tls12Prf, Tls13Prf, sealed, tls12_extended_master_secret,
        tls12_extended_master_secret_internal, tls12_key_expansion, tls12_key_expansion_internal,
        tls12_prf_internal, tls13_derive_secret, tls13_derive_secret_internal,
        tls13_hkdf_expand_label, tls13_hkdf_expand_label_internal,
        tls13_hkdf_expand_label_no_zeroize,
    };
    use crate::test_support::start_module;
    use oxicrypt_kdf::{KdfError, PrfHmac};
    use oxicrypt_module::{Error, Service, State, enter_error_state, state};
    use std::vec::Vec;

    /// Output length of the stand-in PRF.
    const L: usize = 32;

    /// The refusal the stand-in returns, as an HMAC does when the module
    /// leaves `Operational`.
    const REFUSAL: Error = Error::NotOperational {
        current: State::Error,
    };

    /// Where in its HMAC computation the stand-in acts: `New` and
    /// `Finalize` return [`REFUSAL`] there.
    #[derive(Clone, Copy, Debug)]
    enum Stage {
        New,
        Finalize,
        /// Puts the module in its error state and then finalizes
        /// successfully.
        EnterError,
    }

    std::thread_local! {
        /// HMAC computations started since the last reset.
        static CALLS: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
        /// `prf_finalize` calls since the last reset.
        static FINALIZES: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
        /// The HMAC computation the stand-in acts in, counted from 1; 0 for
        /// none.
        static FAIL_AT: core::cell::Cell<u32> = const { core::cell::Cell::new(0) };
        static FAIL_STAGE: core::cell::Cell<Stage> = const { core::cell::Cell::new(Stage::New) };
    }

    /// A PRF whose every output is `0x5a` bytes and whose `FAIL_AT`-th
    /// computation acts at `FAIL_STAGE` as [`Stage`] describes.
    struct FailingPrf {
        n: u32,
    }

    fn reset(fail_at: u32, stage: Stage) {
        CALLS.with(|c| c.set(0));
        FINALIZES.with(|c| c.set(0));
        FAIL_AT.with(|c| c.set(fail_at));
        FAIL_STAGE.with(|c| c.set(stage));
    }

    fn fails(n: u32, stage: Stage) -> bool {
        FAIL_AT.with(core::cell::Cell::get) == n
            && matches!(
                (FAIL_STAGE.with(core::cell::Cell::get), stage),
                (Stage::New, Stage::New)
                    | (Stage::Finalize, Stage::Finalize)
                    | (Stage::EnterError, Stage::EnterError)
            )
    }

    impl PrfHmac<L> for FailingPrf {
        fn prf_new(_key: &[u8]) -> Result<Self, Error> {
            let n = CALLS.with(|c| {
                c.set(c.get() + 1);
                c.get()
            });
            if fails(n, Stage::New) {
                Err(REFUSAL)
            } else {
                Ok(Self { n })
            }
        }
        fn prf_update(&mut self, _data: &[u8]) {}
        fn prf_finalize(self, out: &mut [u8; L]) -> Result<(), Error> {
            FINALIZES.with(|c| c.set(c.get() + 1));
            if fails(self.n, Stage::EnterError) {
                enter_error_state("output re-check test");
            }
            if fails(self.n, Stage::Finalize) {
                Err(REFUSAL)
            } else {
                *out = [0x5a; L];
                Ok(())
            }
        }
    }

    impl sealed::Sealed for FailingPrf {}
    impl Tls12Prf<L> for FailingPrf {
        const SERVICE: Service = Service::Tls12KdfSha256;
    }
    impl Tls13Prf<L> for FailingPrf {
        const SERVICE: Service = Service::Tls13KdfSha256;
    }

    /// Runs `run` once with no failure and returns how many HMAC
    /// computations it made.
    fn hmac_count(run: impl Fn() -> Result<(), KdfError>) -> u32 {
        reset(0, Stage::New);
        run().unwrap();
        CALLS.with(core::cell::Cell::get)
    }

    /// Runs `run` with a failure at each HMAC position and stage in turn,
    /// checking each result with `check`, and returns the number of runs.
    fn each_failure(
        positions: u32,
        run: impl Fn() -> Result<(), KdfError>,
        check: impl Fn(u32, Stage),
    ) -> u32 {
        let mut runs = 0;
        for n in 1..=positions {
            for stage in [Stage::New, Stage::Finalize] {
                reset(n, stage);
                assert_eq!(
                    run(),
                    Err(KdfError::Module(REFUSAL)),
                    "failure at HMAC {n}, {stage:?}"
                );
                check(n, stage);
                runs += 1;
            }
        }
        runs
    }

    /// Calls the private PRF helper, which does not zeroize, into a
    /// `len`-byte buffer with a failure at each HMAC position from 3 to
    /// `last` and each stage, and asserts that output is left behind each
    /// time. Returns the number of runs.
    fn prf_controls(secret: &[u8], label: &[u8], seed: &[&[u8]], len: usize, last: u32) -> u32 {
        let mut controls = 0;
        for n in 3..=last {
            for stage in [Stage::New, Stage::Finalize] {
                let mut raw = std::vec![0u8; len];
                reset(n, stage);
                assert_eq!(
                    tls12_prf_internal::<FailingPrf, L>(secret, label, seed, &mut raw),
                    Err(REFUSAL)
                );
                assert!(
                    raw.iter().any(|&b| b != 0),
                    "control wrote nothing before a failure at HMAC {n}, {stage:?}"
                );
                controls += 1;
            }
        }
        controls
    }

    #[test]
    fn tls12_outputs_zeroized_on_error() {
        start_module();
        let session_hash = [0x11u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);

        // Extended master secret, gated and `_internal`: 48 bytes is two
        // blocks, four HMACs.
        let ms_out = core::cell::RefCell::new([0xa5u8; MASTER_SECRET_LEN]);
        let ems = |internal: bool| {
            let mut out = ms_out.borrow_mut();
            *out = [0xa5u8; MASTER_SECRET_LEN];
            if internal {
                tls12_extended_master_secret_internal::<FailingPrf, L>(
                    &[0x01; 48],
                    &session_hash,
                    &mut out,
                )
            } else {
                tls12_extended_master_secret::<FailingPrf, L>(&[0x01; 48], &session_hash, &mut out)
            }
        };
        let mut runs = 0;
        for internal in [false, true] {
            let positions = hmac_count(|| ems(internal));
            assert_eq!(positions, 4);
            let zero_after = |n: u32, stage: Stage| {
                let out = ms_out.borrow();
                assert_eq!(out.len(), MASTER_SECRET_LEN);
                assert!(
                    out.iter().all(|&b| b == 0),
                    "master secret not zero after a failure at HMAC {n}, {stage:?}, \
                     internal: {internal}"
                );
            };
            runs += each_failure(positions, || ems(internal), zero_after);
        }
        assert_eq!(runs, 16);

        // Control: the private PRF helper does not zeroize, so a failure
        // after the first block of the master secret is written leaves
        // output behind.
        let ms_controls = prf_controls(
            &[0x01; 48],
            b"extended master secret",
            &[&session_hash],
            MASTER_SECRET_LEN,
            4,
        );
        assert_eq!(ms_controls, 4);

        // Key expansion, gated and `_internal`: 256 bytes is eight blocks,
        // sixteen HMACs.
        let out = core::cell::RefCell::new([0xa5u8; 256]);
        let expand = |internal: bool| {
            let mut out = out.borrow_mut();
            *out = [0xa5u8; 256];
            let (server, client) = (&randoms.0, &randoms.1);
            if internal {
                tls12_key_expansion_internal::<FailingPrf, L>(
                    &master_secret,
                    server,
                    client,
                    &mut *out,
                )
            } else {
                tls12_key_expansion::<FailingPrf, L>(&master_secret, server, client, &mut *out)
            }
        };
        let mut runs = 0;
        for internal in [false, true] {
            let positions = hmac_count(|| expand(internal));
            assert_eq!(positions, 16);
            let zero_after = |n: u32, stage: Stage| {
                let out = out.borrow();
                assert_eq!(out.len(), 256);
                assert!(
                    out.iter().all(|&b| b == 0),
                    "key block not zero after a failure at HMAC {n}, {stage:?}, \
                     internal: {internal}"
                );
            };
            runs += each_failure(positions, || expand(internal), zero_after);
        }
        assert_eq!(runs, 64);

        // Control: the private PRF helper does not zeroize, so a failure
        // after the first block is written (HMAC 1 is A(1), HMAC 2 is the
        // first block) leaves output behind.
        let controls = prf_controls(
            &master_secret,
            b"key expansion",
            &[&randoms.0, &randoms.1],
            256,
            16,
        );
        assert_eq!(controls, 28);
    }

    #[test]
    fn tls13_outputs_zeroized_on_error() {
        start_module();
        let secret = [0x01u8; L];
        // HKDF-Expand-Label into 128 bytes is four blocks, four HMACs.
        // Derive-Secret writes the first `L` bytes, one block, one HMAC.
        let out = core::cell::RefCell::new([0xa5u8; 128]);
        let zero_after = |n: u32, stage: Stage| {
            let out = out.borrow();
            assert_eq!(out.len(), 128);
            assert!(
                out.iter().all(|&b| b == 0),
                "output not zero after a failure at HMAC {n}, {stage:?}"
            );
        };
        let derive_zero_after = |n: u32, stage: Stage| {
            let out = out.borrow();
            assert!(
                out[..L].iter().all(|&b| b == 0),
                "Derive-Secret output not zero after a failure at HMAC {n}, {stage:?}"
            );
            assert!(
                out[L..].iter().all(|&b| b == 0xa5),
                "past the output, HMAC {n}"
            );
        };
        let expand = || {
            let mut out = out.borrow_mut();
            *out = [0xa5u8; 128];
            tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"key", b"", &mut *out)
        };
        let derive = || {
            let mut out = out.borrow_mut();
            *out = [0xa5u8; 128];
            let out = &mut out[..L];
            tls13_derive_secret::<FailingPrf, L>(&secret, b"derived", &[0x22; L], &mut *out)
        };
        let expand_internal = || {
            let mut out = out.borrow_mut();
            *out = [0xa5u8; 128];
            tls13_hkdf_expand_label_internal::<FailingPrf, L>(&secret, b"key", b"", &mut *out)
        };
        let derive_internal = || {
            let mut out = out.borrow_mut();
            *out = [0xa5u8; 128];
            let out = &mut out[..L];
            tls13_derive_secret_internal::<FailingPrf, L>(
                &secret, b"derived", &[0x22; L], &mut *out,
            )
        };
        let mut runs = 0;
        let expand_check: &dyn Fn(u32, Stage) = &zero_after;
        for (run, check, expected_positions) in [
            (
                &expand as &dyn Fn() -> Result<(), KdfError>,
                expand_check,
                4,
            ),
            (&expand_internal, expand_check, 4),
            (&derive, &derive_zero_after, 1),
            (&derive_internal, &derive_zero_after, 1),
        ] {
            let positions = hmac_count(run);
            assert_eq!(positions, expected_positions);
            runs += each_failure(positions, run, check);
        }
        // Two runs, one per stage, at each HMAC position.
        assert_eq!(runs, 20);

        // An input the entry checks refuse leaves `out` as passed.
        let mut refused = [0xa5u8; 128];
        assert_eq!(
            tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"", b"", &mut refused),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert!(refused.iter().all(|&b| b == 0xa5));
        let mut refused = [0xa5u8; 128];
        assert_eq!(
            tls13_derive_secret::<FailingPrf, L>(&secret, b"", &[0x22; L], &mut refused),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert!(refused.iter().all(|&b| b == 0xa5));

        // The body without the crate's zeroization writes output when no
        // HMAC fails, and still holds zeros after a failure at HMAC 2 or
        // later, because `oxicrypt_kdf::hkdf_expand_internal` zeroizes `out`
        // on a PRF error.
        let mut raw = [0u8; 128];
        reset(0, Stage::New);
        tls13_hkdf_expand_label_no_zeroize::<FailingPrf, L>(&secret, b"key", b"", &mut raw)
            .unwrap();
        assert!(raw.iter().any(|&b| b != 0));
        let mut controls = 0;
        for n in 2..=4 {
            for stage in [Stage::New, Stage::Finalize] {
                let mut raw = [0xa5u8; 128];
                reset(n, stage);
                assert_eq!(
                    tls13_hkdf_expand_label_no_zeroize::<FailingPrf, L>(
                        &secret, b"key", b"", &mut raw
                    ),
                    Err(KdfError::Module(REFUSAL))
                );
                assert!(
                    raw.iter().all(|&b| b == 0),
                    "output not zero after a failure at HMAC {n}, {stage:?}"
                );
                controls += 1;
            }
        }
        assert_eq!(controls, 6);
    }

    /// `tls13_hkdf_expand_label` makes one `prf_finalize` per output block,
    /// and refuses an empty output with `InvalidInput` making none.
    #[test]
    fn tls13_expand_counts_blocks() {
        start_module();
        let secret = [0x01u8; L];
        let mut out = [0u8; 4 * L];
        reset(0, Stage::New);
        assert_eq!(
            tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"key", b"", &mut out[..0]),
            Err(KdfError::Module(Error::InvalidInput))
        );
        assert_eq!(FINALIZES.with(core::cell::Cell::get), 0);
        let mut runs = 0;
        for blocks in 1..=4usize {
            let len = blocks * L - 3;
            reset(0, Stage::New);
            tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"key", b"", &mut out[..len])
                .unwrap();
            assert_eq!(
                FINALIZES.with(core::cell::Cell::get) as usize,
                blocks,
                "{len} bytes"
            );
            runs += 1;
        }
        assert_eq!(runs, 4);
    }

    /// Set in a child process to the function its output re-check case
    /// calls.
    const RECHECK_CASE: &str = "OXICRYPT_TLS_KDF_OUTPUT_RECHECK_CASE";

    /// Byte the output is filled with before each call.
    const RECHECK_PATTERN: u8 = 0xa5;

    /// Calls the named function over the stand-in PRF into an output
    /// filled with [`RECHECK_PATTERN`], and returns its result and output.
    fn recheck_call(name: &str) -> (Result<(), KdfError>, Vec<u8>) {
        let secret = [0x01u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let (pms, hash) = ([0x01u8; 48], [0x11u8; L]);
        let mut ms = [RECHECK_PATTERN; MASTER_SECRET_LEN];
        // Derive-Secret takes an output of exactly `L` bytes.
        let out_len = if name.starts_with("tls13_derive_secret") {
            L
        } else {
            128
        };
        let mut out = std::vec![RECHECK_PATTERN; out_len];
        let result = match name {
            "tls12_extended_master_secret" => {
                tls12_extended_master_secret::<FailingPrf, L>(&pms, &hash, &mut ms)
            }
            "tls12_extended_master_secret_internal" => {
                tls12_extended_master_secret_internal::<FailingPrf, L>(&pms, &hash, &mut ms)
            }
            "tls12_key_expansion" => tls12_key_expansion::<FailingPrf, L>(
                &master_secret,
                &randoms.0,
                &randoms.1,
                &mut out,
            ),
            "tls12_key_expansion_internal" => tls12_key_expansion_internal::<FailingPrf, L>(
                &master_secret,
                &randoms.0,
                &randoms.1,
                &mut out,
            ),
            "tls13_hkdf_expand_label" => {
                tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"key", b"", &mut out)
            }
            "tls13_hkdf_expand_label_internal" => {
                tls13_hkdf_expand_label_internal::<FailingPrf, L>(&secret, b"key", b"", &mut out)
            }
            "tls13_derive_secret" => {
                tls13_derive_secret::<FailingPrf, L>(&secret, b"derived", &[0x22; L], &mut out)
            }
            "tls13_derive_secret_internal" => tls13_derive_secret_internal::<FailingPrf, L>(
                &secret, b"derived", &[0x22; L], &mut out,
            ),
            other => panic!("unknown output re-check case {other}"),
        };
        if name.starts_with("tls12_extended_master_secret") {
            (result, ms.to_vec())
        } else {
            (result, out)
        }
    }

    const RECHECK_CASES: [&str; 8] = [
        "tls12_extended_master_secret",
        "tls12_extended_master_secret_internal",
        "tls12_key_expansion",
        "tls12_key_expansion_internal",
        "tls13_hkdf_expand_label",
        "tls13_hkdf_expand_label_internal",
        "tls13_derive_secret",
        "tls13_derive_secret_internal",
    ];

    /// The text a child prints once its case has passed.
    fn recheck_marker(name: &str) -> std::string::String {
        std::format!("output re-check case {name} passed")
    }

    /// Runs one case in this process: the module enters its error state
    /// during the last HMAC computation, which then completes, so the
    /// derivation finishes and only the check after it can refuse.
    fn output_recheck_case(name: &str) {
        start_module();
        let (ok, written) = recheck_call(name);
        assert_eq!(ok, Ok(()), "{name}");
        assert!(
            written.iter().any(|&b| b != RECHECK_PATTERN),
            "{name}: not written"
        );
        let positions = hmac_count(|| recheck_call(name).0);
        assert!(positions > 0, "{name}");

        reset(positions, Stage::EnterError);
        let (result, out) = recheck_call(name);
        assert_eq!(CALLS.with(core::cell::Cell::get), positions, "{name}");
        assert_eq!(state(), State::Error, "{name}");
        assert_eq!(
            result,
            Err(KdfError::Module(Error::NotOperational {
                current: State::Error
            })),
            "{name}"
        );
        assert!(!out.is_empty(), "{name}");
        assert!(out.iter().all(|&b| b == 0), "{name}: output not zero");
    }

    /// Each TLS function, gated and `_internal`, refuses with
    /// `NotOperational` and leaves its output zeroized when the module
    /// leaves `Operational` as the derivation completes. The
    /// state change is one-way, so each case runs in a process of its own.
    #[test]
    #[allow(
        clippy::print_stdout,
        reason = "the child reports its case to the parent"
    )]
    fn output_recheck_zeroizes_output() {
        if let Some(name) = std::env::var_os(RECHECK_CASE) {
            let name = name.into_string().unwrap();
            output_recheck_case(&name);
            std::println!("{}", recheck_marker(&name));
            return;
        }
        let test = std::format!(
            "{}::output_recheck_zeroizes_output",
            module_path!().split_once("::").unwrap().1
        );
        let mut ran = 0;
        let mut failed = Vec::new();
        for name in RECHECK_CASES {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([test.as_str(), "--exact", "--test-threads=1", "--nocapture"])
                .env(RECHECK_CASE, name)
                .output()
                .unwrap();
            let stdout = std::string::String::from_utf8_lossy(&out.stdout);
            if !(out.status.success()
                && stdout.contains(&recheck_marker(name))
                && stdout.contains("test result: ok. 1 passed"))
            {
                failed.push(std::format!(
                    "case {name} did not pass in its own process:\n{stdout}{}",
                    std::string::String::from_utf8_lossy(&out.stderr)
                ));
            }
            ran += 1;
        }
        assert_eq!(ran, 8);
        assert!(
            failed.is_empty(),
            "{} of 8 cases failed:\n{failed:#?}",
            failed.len()
        );
    }
}
