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
//! | Pre-master secret | at least 1 byte |
//! | Session hash | `H` bytes: 32, 48 or 64 for SHA-256, SHA-384, SHA-512 |
//! | Master secret | 48 bytes ([`MASTER_SECRET_LEN`]) |
//! | Each random | 32 bytes |
//! | Key block | 1 to 256 bytes |
//! | TLS 1.3 label | 1 to 249 bytes |
//! | TLS 1.3 context | 0 to 255 bytes |
//! | TLS 1.3 output | 1 to 255 × `H` bytes |
//!
//! # Secrets
//!
//! Every function checks the module state again once its derivation
//! completes (ISO/IEC 19790 §7.3.3). The TLS 1.2 functions derive the
//! master secret and the key block in an [`oxicrypt_zeroize::Zeroizing`]
//! buffer, which zeroizes on drop, and copy it to `master_secret_out` or
//! `key_block_out` only once that check passes. The TLS 1.3 functions
//! derive into `out`. When the derivation or that check fails, the caller's
//! buffer holds zeros for its full length when the function returns. A
//! TLS 1.2 refusal decided before the derivation starts, and a TLS 1.3
//! refusal by the entry checks, leave it as the caller passed it.
//!
//! # Self-tests
//!
//! [`KATS`] holds two power-up known-answer tests, both over HMAC-SHA-256:
//! [`self_test`] derives the extended master secret and a 64-byte key block
//! and compares both with group 1, case 1 of the NIST ACVP sample vectors
//! for `TLS-v1.2 / KDF / RFC7627`; [`tls13_self_test`] runs
//! HKDF-Expand-Label and Derive-Secret on the RFC 8448 §3 client handshake
//! traffic secret. That each makes its comparison, rather than returning
//! `Ok(())`, is unproven: the tests check that both pass and that the TLS
//! 1.2 comparison fails on a flipped bit, not that a self-test calls it.
#![no_std]
#![forbid(unsafe_code)]

use oxicrypt_kdf::PrfHmac;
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
///     fn prf_finalize(&mut self) -> Result<[u8; 32], Error> { Ok([0; 32]) }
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
///     fn prf_finalize(&mut self) -> Result<[u8; 32], Error> { Ok([0; 32]) }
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
///     fn prf_finalize(&mut self) -> Result<[u8; 32], Error> { Ok([0; 32]) }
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
///     fn prf_finalize(&mut self) -> Result<[u8; 32], Error> { Ok([0; 32]) }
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
    let mut a = Zeroizing::new({
        let mut mac = P::prf_new(secret)?;
        mac.prf_update(label);
        for part in seed {
            mac.prf_update(part);
        }
        mac.prf_finalize()?
    });

    let mut offset = 0;
    while offset < out.len() {
        // P_i = HMAC(secret, A(i) ‖ label ‖ seed)
        let mut mac = P::prf_new(secret)?;
        mac.prf_update(&*a);
        mac.prf_update(label);
        for part in seed {
            mac.prf_update(part);
        }
        let p = Zeroizing::new(mac.prf_finalize()?);

        let remaining = out.len() - offset;
        let to_copy = if remaining < L { remaining } else { L };
        out[offset..offset + to_copy].copy_from_slice(&p[..to_copy]);
        offset += to_copy;

        // A(i+1) = HMAC(secret, A(i)), only when another block follows,
        // so no fallible step runs after the final output is written.
        if offset < out.len() {
            let mut mac_a = P::prf_new(secret)?;
            mac_a.prf_update(&*a);
            *a = mac_a.prf_finalize()?;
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

/// [`tls12_extended_master_secret`] without the approved-service gate, for
/// the power-up self-test and the ACVP harness. Not an approved service.
///
/// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
/// admits the call: in `Operational`, or in `SelfTest` on the thread
/// running the power-up self-tests. Otherwise as
/// [`tls12_extended_master_secret`], from its input check on, with
/// [`require_self_test_started`] as the check before the output is copied.
pub fn tls12_extended_master_secret_internal<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), Error> {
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
) -> Result<(), Error> {
    if pre_master_secret.is_empty() {
        return Err(Error::InvalidInput);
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
            Err(e)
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
/// Gated on `P::SERVICE`: `TLS 1.2 KDF (HMAC-SHA-256)`,
/// `TLS 1.2 KDF (HMAC-SHA-384)` or `TLS 1.2 KDF (HMAC-SHA-512)`.
///
/// # Errors
///
/// The first check that fails decides the result. The first three leave
/// `master_secret_out` as the caller passed it.
///
/// 1. [`Error::NotOperational`] if the module is not `Operational`.
/// 2. [`Error::AlgorithmRestricted`] carrying `P::SERVICE` if the active
///    profile does not admit it.
/// 3. [`Error::InvalidInput`] if `pre_master_secret` is empty.
/// 4. [`Error::NotOperational`] if the module leaves `Operational` during
///    the derivation or before the master secret is copied, checked again
///    with [`oxicrypt_module::require_operational_for_output`];
///    `master_secret_out` then holds zeros for its full length.
pub fn tls12_extended_master_secret<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8; L],
    master_secret_out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), Error> {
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
/// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
/// admits the call: in `Operational`, or in `SelfTest` on the thread
/// running the power-up self-tests. Otherwise as [`tls12_key_expansion`],
/// from its input check on, with [`require_self_test_started`] as the check
/// before the output is copied.
pub fn tls12_key_expansion_internal<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), Error> {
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
) -> Result<(), Error> {
    let mut key_block = Zeroizing::new([0u8; KEY_BLOCK_MAX_LEN]);
    let Some(staged) = key_block.get_mut(..key_block_out.len()) else {
        return Err(Error::InvalidInput);
    };
    if staged.is_empty() {
        return Err(Error::InvalidInput);
    }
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
            Err(e)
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
/// The first check that fails decides the result. The first three leave
/// `key_block_out` as the caller passed it.
///
/// 1. [`Error::NotOperational`] if the module is not `Operational`.
/// 2. [`Error::AlgorithmRestricted`] carrying `P::SERVICE` if the active
///    profile does not admit it.
/// 3. [`Error::InvalidInput`] if `key_block_out` is empty or longer than
///    256 bytes.
/// 4. [`Error::NotOperational`] if the module leaves `Operational` during
///    the derivation or before the key block is copied, checked again with
///    [`oxicrypt_module::require_operational_for_output`]; `key_block_out`
///    then holds zeros for its full length.
pub fn tls12_key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: &[u8; MASTER_SECRET_LEN],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    key_block_out: &mut [u8],
) -> Result<(), Error> {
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

/// [`tls13_hkdf_expand_label`] without the approved-service gate, for the
/// power-up self-test and the ACVP harness. Not an approved service.
///
/// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
/// admits the call: in `Operational`, or in `SelfTest` on the thread
/// running the power-up self-tests. Otherwise as
/// [`tls13_hkdf_expand_label`], from its input check on, with
/// [`require_self_test_started`] as the check after the derivation.
pub fn tls13_hkdf_expand_label_internal<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    require_self_test_started()?;
    tls13_hkdf_expand_label_checked::<P, L>(require_self_test_started, secret, label, context, out)
}

/// Body of the two TLS 1.3 functions and their `_internal` forms, from the
/// input check on. The output is derived into `out`, and `output_check`
/// runs after the derivation; on any failure `out` is zeroized for its full
/// length before the function returns.
fn tls13_hkdf_expand_label_checked<P: Tls13Prf<L>, const L: usize>(
    output_check: OutputCheck,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let result = tls13_hkdf_expand_label_no_zeroize::<P, L>(secret, label, context, out)
        .and_then(|()| output_check());
    if result.is_err() {
        oxicrypt_zeroize::zeroize(out);
    }
    result
}

/// HKDF-Expand-Label into `out`, expanding through
/// `oxicrypt_kdf::hkdf_expand_internal`, which zeroizes `out` on a PRF
/// error. [`tls13_hkdf_expand_label_checked`] zeroizes `out` on every
/// `Err`.
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
fn tls13_hkdf_expand_label_no_zeroize<P: PrfHmac<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    // RFC 8446 §7.1: `opaque label<7..255> = "tls13 " + Label` and
    // `opaque context<0..255>`, so Label is 1 to 249 bytes and the context
    // at most 255. A value outside those bounds is refused rather than
    // truncated into a different HkdfLabel.
    if label.is_empty() || label.len() > 255 - 6 || context.len() > 255 {
        return Err(Error::InvalidInput);
    }
    let mut scratch = [0u8; HKDF_LABEL_SCRATCH];
    let Ok(length) = u16::try_from(out.len()) else {
        return Err(Error::InvalidInput);
    };
    scratch[0..2].copy_from_slice(&length.to_be_bytes());
    // The bounds checked above make both length bytes fit in a `u8`.
    let Ok(full_label_len) = u8::try_from(6 + label.len()) else {
        return Err(Error::InvalidInput);
    };
    let Ok(context_len) = u8::try_from(context.len()) else {
        return Err(Error::InvalidInput);
    };
    scratch[2] = full_label_len;
    scratch[3..9].copy_from_slice(b"tls13 ");
    scratch[9..9 + label.len()].copy_from_slice(label);
    let context_off = 9 + label.len();
    scratch[context_off] = context_len;
    scratch[context_off + 1..context_off + 1 + context.len()].copy_from_slice(context);
    let info_len = context_off + 1 + context.len();
    let info = &scratch[..info_len];

    // RFC 5869 §2.3: HKDF-Expand numbers its blocks with one byte, so the
    // output is at most 255 blocks.
    if out.len() > 255 * L {
        return Err(Error::InvalidInput);
    }
    oxicrypt_kdf::hkdf_expand_internal::<P, L>(secret, info, out).map_err(|e| match e {
        oxicrypt_kdf::KdfError::Module(e) => e,
        oxicrypt_kdf::KdfError::OutputTooLong => Error::InvalidInput,
    })
}

/// [`tls13_derive_secret`] without the approved-service gate, for the
/// power-up self-test and the ACVP harness. Not an approved service.
///
/// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
/// admits the call: in `Operational`, or in `SelfTest` on the thread
/// running the power-up self-tests. Otherwise as [`tls13_derive_secret`],
/// from its input check on, with [`require_self_test_started`] as the check
/// after the derivation.
pub fn tls13_derive_secret_internal<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    require_self_test_started()?;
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
/// The first check that fails decides the result. The first two leave
/// `out` as the caller passed it; the others leave it zeroized for its
/// full length.
///
/// 1. [`Error::NotOperational`] if the module is not in the
///    `Operational` state.
/// 2. [`Error::AlgorithmRestricted`] carrying `P::SERVICE` if the active
///    profile does not admit it.
/// 3. [`Error::InvalidInput`] if `label` is empty or longer than 249 bytes,
///    if `context` is longer than 255 bytes, if `out` is longer than 255
///    blocks of `L` bytes (RFC 8446 §7.1, RFC 5869 §2.3), or if `out` is
///    empty.
/// 4. [`Error::NotOperational`] if the module leaves `Operational` during
///    the derivation or by the time it completes, checked again after it
///    with [`oxicrypt_module::require_operational_for_output`].
pub fn tls13_hkdf_expand_label<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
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
/// passes it as `transcript_hash`; `out` is `Hash.length` bytes in TLS 1.3
/// use.
///
/// Gated on `P::SERVICE`: `TLS 1.3 KDF (HMAC-SHA-256)` or
/// `TLS 1.3 KDF (HMAC-SHA-384)`.
///
/// # Errors
///
/// As [`tls13_hkdf_expand_label`], with `transcript_hash` as the context:
///
/// 1. [`Error::NotOperational`] if the module is not in the
///    `Operational` state.
/// 2. [`Error::AlgorithmRestricted`] carrying `P::SERVICE` if the active
///    profile does not admit it.
/// 3. [`Error::InvalidInput`] if `label` is empty or longer than 249 bytes,
///    if `transcript_hash` is longer than 255 bytes, or if `out` is empty
///    or longer than 255 blocks of `L` bytes.
/// 4. [`Error::NotOperational`] if the module leaves `Operational` during
///    the derivation or by the time it completes, checked again after it
///    with [`oxicrypt_module::require_operational_for_output`].
pub fn tls13_derive_secret<P: Tls13Prf<L>, const L: usize>(
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    require_operational()?;
    require_allowed(P::SERVICE)?;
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
    /// §7.1 bounds instead of truncating it, zeroizing `out`, and accepts the
    /// bounds themselves.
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
                Err(Error::InvalidInput)
            );
            assert_eq!(out, [0u8; 32]);
            let mut out = [0xa5u8; 32];
            assert_eq!(
                tls13_hkdf_expand_label::<HmacSha256, 32>(&secret, label, context, &mut out),
                Err(Error::InvalidInput)
            );
            assert_eq!(out, [0u8; 32]);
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
    /// counter numbers, and refuses one byte more, zeroizing `out`.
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
            Err(Error::InvalidInput)
        );
        assert!(too_long.iter().all(|&b| b == 0));
        let mut too_long = [0xa5u8; 255 * 32 + 1];
        assert_eq!(
            tls13_hkdf_expand_label::<HmacSha256, 32>(&secret, b"max", b"", &mut too_long),
            Err(Error::InvalidInput)
        );
        assert!(too_long.iter().all(|&b| b == 0));
    }

    /// An output of 255 × 32 + 1 bytes over SHA-256 returns
    /// `Error::InvalidInput`, the code of the crate's own length check, from
    /// both TLS 1.3 functions and their `_internal` forms.
    #[test]
    fn tls13_output_bound_code() {
        type Call = fn(&[u8], &mut [u8]) -> Result<(), Error>;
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
        for call in calls {
            out.fill(0xa5);
            assert_eq!(call(&secret, &mut out), Err(Error::InvalidInput));
            assert_eq!(out.len(), 255 * 32 + 1);
            assert!(out.iter().all(|&b| b == 0));
        }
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
    /// every length from 1 to 256, each length a call of its own. Returns the
    /// number of key-block lengths compared.
    fn compare_independent<P: Tls12Prf<L>, const L: usize>(
        v: &crate::test_support::Tls12Vector,
    ) -> usize {
        let session_hash: [u8; L] = v.session_hash.as_slice().try_into().unwrap();
        let server_random: [u8; 32] = v.server_random.as_slice().try_into().unwrap();
        let client_random: [u8; 32] = v.client_random.as_slice().try_into().unwrap();
        let what = (v.hash.as_str(), v.pre_master_secret.len());
        let mut master_secret = [0u8; MASTER_SECRET_LEN];
        tls12_extended_master_secret::<P, L>(
            &v.pre_master_secret,
            &session_hash,
            &mut master_secret,
        )
        .unwrap();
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
    /// secrets of 1, 48, 129 and 512 bytes. The file was written by
    /// `scripts/gen-tls12-kdf-vectors.py`, which computes the vectors with a
    /// standard-library HMAC.
    #[test]
    fn tls12_independent_vectors() {
        start_module();
        let vectors = crate::test_support::independent_tls12_vectors();
        assert_eq!(vectors.len(), 12);
        let mut shapes: Vec<(&str, usize)> = vectors
            .iter()
            .map(|v| (v.hash.as_str(), v.pre_master_secret.len()))
            .collect();
        shapes.sort_unstable();
        let mut expected = Vec::new();
        for hash in ["SHA2-256", "SHA2-384", "SHA2-512"] {
            for len in [1, 48, 129, 512] {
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
        assert_eq!(compared, 12 * 256);
    }

    /// The two public TLS 1.2 functions and their `_internal` forms refuse an
    /// empty pre-master secret and a key block of 0 or 257 bytes with
    /// `InvalidInput`, and leave the output buffer as it was.
    fn refusals<P: Tls12Prf<L>, const L: usize>() -> usize {
        let session_hash = [0x11u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let mut checked = 0;
        let pattern: [u8; MASTER_SECRET_LEN] = core::array::from_fn(|i| i.to_le_bytes()[0] ^ 0xa5);
        let mut out = pattern;
        assert_eq!(
            tls12_extended_master_secret::<P, L>(&[], &session_hash, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(out, pattern);
        assert_eq!(
            tls12_extended_master_secret_internal::<P, L>(&[], &session_hash, &mut out),
            Err(Error::InvalidInput)
        );
        assert_eq!(out, pattern);
        checked += 2;
        for len in [0usize, 257] {
            let pattern: Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0xa5).collect();
            let mut out = pattern.clone();
            assert_eq!(
                tls12_key_expansion::<P, L>(&master_secret, &randoms.0, &randoms.1, &mut out),
                Err(Error::InvalidInput)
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
                Err(Error::InvalidInput)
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
        for len in [0usize, 1, 128, 129, 4096] {
            let pre_master_secret = std::vec![0x5au8; len];
            let expected_ok = len != 0;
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
                assert_eq!(public, Err(Error::InvalidInput));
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
            if !expected_ok {
                assert_eq!(r1, Err(Error::InvalidInput));
            }
            calls += 2;
        }
        calls
    }

    #[test]
    fn tls12_boundary_inputs_do_not_panic() {
        start_module();
        assert_eq!(boundary_inputs::<HmacSha256, 32>(), 20);
        assert_eq!(boundary_inputs::<HmacSha384, 48>(), 20);
        assert_eq!(boundary_inputs::<HmacSha512, 64>(), 20);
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
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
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
    use oxicrypt_kdf::PrfHmac;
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
        fn prf_finalize(&mut self) -> Result<[u8; L], Error> {
            FINALIZES.with(|c| c.set(c.get() + 1));
            if fails(self.n, Stage::EnterError) {
                enter_error_state("output re-check test");
            }
            if fails(self.n, Stage::Finalize) {
                Err(REFUSAL)
            } else {
                Ok([0x5a; L])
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
    fn hmac_count(run: impl Fn() -> Result<(), Error>) -> u32 {
        reset(0, Stage::New);
        run().unwrap();
        CALLS.with(core::cell::Cell::get)
    }

    /// Runs `run` with a failure at each HMAC position and stage in turn,
    /// checking each result with `check`, and returns the number of runs.
    fn each_failure(
        positions: u32,
        run: impl Fn() -> Result<(), Error>,
        check: impl Fn(u32, Stage),
    ) -> u32 {
        let mut runs = 0;
        for n in 1..=positions {
            for stage in [Stage::New, Stage::Finalize] {
                reset(n, stage);
                assert_eq!(run(), Err(REFUSAL), "failure at HMAC {n}, {stage:?}");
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
        // 128 bytes is four blocks, four HMACs.
        let out = core::cell::RefCell::new([0xa5u8; 128]);
        let zero_after = |n: u32, stage: Stage| {
            let out = out.borrow();
            assert_eq!(out.len(), 128);
            assert!(
                out.iter().all(|&b| b == 0),
                "output not zero after a failure at HMAC {n}, {stage:?}"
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
            tls13_derive_secret_internal::<FailingPrf, L>(
                &secret, b"derived", &[0x22; L], &mut *out,
            )
        };
        let mut runs = 0;
        for run in [
            &expand as &dyn Fn() -> Result<(), Error>,
            &derive,
            &expand_internal,
            &derive_internal,
        ] {
            let positions = hmac_count(run);
            assert_eq!(positions, 4);
            runs += each_failure(positions, run, zero_after);
        }
        assert_eq!(runs, 32);

        // An input the derivation refuses zeroizes `out` as well.
        let mut refused = [0xa5u8; 128];
        assert_eq!(
            tls13_hkdf_expand_label::<FailingPrf, L>(&secret, b"", b"", &mut refused),
            Err(Error::InvalidInput)
        );
        assert!(refused.iter().all(|&b| b == 0));
        let mut refused = [0xa5u8; 128];
        assert_eq!(
            tls13_derive_secret::<FailingPrf, L>(&secret, b"", &[0x22; L], &mut refused),
            Err(Error::InvalidInput)
        );
        assert!(refused.iter().all(|&b| b == 0));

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
                    Err(REFUSAL)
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
            Err(Error::InvalidInput)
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
    fn recheck_call(name: &str) -> (Result<(), Error>, Vec<u8>) {
        let secret = [0x01u8; L];
        let master_secret = [0x22u8; MASTER_SECRET_LEN];
        let randoms = ([0x33u8; 32], [0x44u8; 32]);
        let (pms, hash) = ([0x01u8; 48], [0x11u8; L]);
        let mut ms = [RECHECK_PATTERN; MASTER_SECRET_LEN];
        let mut out = std::vec![RECHECK_PATTERN; 128];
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
            Err(Error::NotOperational {
                current: State::Error
            }),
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
