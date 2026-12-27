//! ECDH per SP 800-56Ar3.
//!
//! # Approved services
//!
//! | Service | Standard | Entry point |
//! |---------|----------|-------------|
//! | P-256 ECC CDH shared secret | SP 800-56Ar3 §5.7.1.2 | [`compute_shared_secret_p256`] |
//! | P-384 ECC CDH shared secret | SP 800-56Ar3 §5.7.1.2 | [`compute_shared_secret_p384`] |
//!
//! Both curves implement the SP 800-56Ar3 §5.7.1.2 "Elliptic Curve
//! Cryptography Cofactor Diffie-Hellman (ECC CDH) Primitive":
//!
//! ```text
//!   Z = x( d_A * Q_B )
//! ```
//!
//! where `d_A` is the caller's static or ephemeral private key,
//! `Q_B` is the peer's public key, and `Z` is the big-endian
//! x-coordinate of the resulting point (32 bytes for P-256, 48
//! bytes for P-384). This crate does not bundle a KDF, so `Z` is
//! returned raw.
//!
//! `Z` is not a key: before using it as keying material, the caller MUST
//! derive keys from it with a key-derivation method SP 800-56C Rev. 2
//! approves. The module offers two. Its one-call HKDF is the §5 two-step
//! KDF, with HMAC as the extraction MAC. Its TLS 1.2 KDF, an SP 800-135
//! Rev. 1 method that SP 800-56C Rev. 2 §6 approves, takes `Z` as the
//! pre-master secret. The SP 800-108 KBKDF does not extract from `Z`: it
//! expands from a key-derivation key, which SP 800-108 Rev. 1 §4 requires
//! to be a cryptographic key.
//!
//! # Public-key validation
//!
//! Peer public keys are subject to **full** public-key validation
//! per SP 800-56Ar3 §5.6.2.3.3. The key is the uncompressed SEC1
//! encoding `0x04 || X || Y`, and the four steps run in this order:
//! non-identity, coordinate canonicality (`0 ≤ X, Y < p`), the on-curve
//! equation `y² ≡ x³ − 3x + b (mod p)`, and `n·Q`, computed, equal to
//! the identity. A peer key that fails a step causes the compute
//! function to return an error *without* multiplying by `d`.
//!
//! # Power-up self-tests
//!
//! [`self_test`] runs the RFC 5903 §8.1 ECDH-P-256 test vector and
//! [`self_test_p384`] runs the RFC 5903 §8.2 ECDH-P-384 test vector,
//! each in both directions (`d_i * Q_r` and `d_r * Q_i`) and also
//! checks that a tampered peer key is rejected by public-key
//! validation.
//!
//! # Conditional self-tests
//!
//! Full peer-public-key validation per SP 800-56Ar3 §5.6.2.3.3 is
//! a conditional test that runs on every ECDH call for both curves.
//! Private-scalar canonicality (`1 ≤ d < n`) is checked alongside.
//!
//! Key generation on either curve runs the pairwise consistency test
//! (ISO/IEC 19790 §7.10.3.3, FIPS 140-3 IG 10.3.A) before the pair is
//! returned: ECDH from the new private key against the RFC 5903
//! responder public key, and from the RFC 5903 responder private key
//! against the new public key, must give the same `Z`. On a mismatch the
//! function zeroizes the pair and both secrets (unproven: no test
//! observes the cleared memory), puts the module in its
//! error state, and returns [`Error::ConditionalTestFailed`] with the
//! reason `ECDH P-256 pairwise consistency` or
//! `ECDH P-384 pairwise consistency`; every service then returns
//! [`Error::NotOperational`] until the process restarts.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Compiles the `seam` module, whose `corrupt_next_pk` makes the next key
//! generation's pairwise consistency test fail, for the tests of that
//! failure path. No shipped build enables it.
//!
//! # Sensitive security parameters
//!
//! - **Private key `d`** (`[u8; 32]` for P-256, `[u8; 48]` for
//!   P-384) — CSP. Decoded into a `Scalar` / `Scalar384`, which
//!   `oxicrypt-ecdsa` zeroizes on drop at the end of the call; the
//!   caller owns the byte array.
//! - **Shared secret `Z`** (`[u8; 32]` for P-256, `[u8; 48]`
//!   for P-384) — CSP. Returned raw; the caller derives keys from
//!   it, as stated above, before using it as keying material.
//! - **Peer public key `Q`** — public. Subject to full validation.
//!
//! # Side-channel posture
//!
//! The scalar multiplication is the ladder of `p256_point` /
//! `p384_point`, whose source has no branch or index on `d`; those
//! modules say what is unproven of the compiled code. The
//! `ecdh_p256_cdh` and `ecdh_p384_cdh` targets of `tools/ct-validation`
//! time each primitive. Public-key validation branches only on public
//! data.
//!
//! # FIPS module gating
//!
//! Public entry points gate on
//! [`oxicrypt_module::require_operational`]; hidden `*_internal`
//! primitives skip that gate so the power-up KATs can run while
//! the module is still in `SelfTest`. They call
//! [`oxicrypt_module::require_self_test_started`] instead, so they return
//! `NotOperational` unless the module is `Operational`, or is in `SelfTest`
//! on the thread running the power-up self-tests.
#![no_std]
#![forbid(unsafe_code)]
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use oxicrypt_ecdsa::p256_field::Fp;
use oxicrypt_ecdsa::p256_point::Point;
use oxicrypt_ecdsa::p256_scalar::Scalar;
use oxicrypt_ecdsa::p384_field::Fp384;
use oxicrypt_ecdsa::p384_point::Point384;
use oxicrypt_ecdsa::p384_scalar::Scalar384;
use oxicrypt_module::{
    Error, KatEntry, Rbg, SelfTestFailure, Service, require_allowed, require_operational,
    require_self_test_started,
};

/// The test seam for key generation; available with the
/// `fault-injection` feature or in the crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
pub mod seam;

/// Length of a P-256 private-key scalar in bytes.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of an uncompressed SEC1 public-key encoding.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of the raw ECDH shared secret `Z` in bytes.
pub const SHARED_SECRET_LEN: usize = 32;
/// Security strength, in bits, a random bit generator must report
/// through [`Rbg::strength_bits`] before a P-256 key pair is generated
/// from it: the strength SP 800-57 Part 1 Rev. 5 Table 2 assigns to ECC
/// with `f` = 256.
pub const RBG_STRENGTH_BITS: u32 = 128;

// ------------------------------------------------------------------
// Core primitive (no operational gate)
// ------------------------------------------------------------------

/// Compute the SP 800-56Ar3 §5.7.1.2 ECC CDH primitive for P-256:
/// `Z = x( d * Q )`.
///
/// Returns [`Error::InvalidInput`] when `d` is not a valid non-zero scalar mod `n`,
/// when `Q` fails SP 800-56Ar3 §5.6.2.3.3 public-key validation, or
/// when the scalar multiplication yields the point at infinity (the
/// "`Z` is the identity" shall-fail case in §5.7.1.2). This function
/// skips the operational and profile gates so it can be called from the
/// power-up KAT runner; production callers should use
/// [`compute_shared_secret_p256`] instead.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn compute_shared_secret_p256_internal(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    peer_pk: &[u8; PUBLIC_KEY_LEN],
) -> Result<[u8; SHARED_SECRET_LEN], Error> {
    require_self_test_started()?;
    compute_shared_secret_p256_internal_unguarded(d_bytes, peer_pk).ok_or(Error::InvalidInput)
}

/// Body of [`compute_shared_secret_p256_internal`], run once its guard has passed.
fn compute_shared_secret_p256_internal_unguarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    peer_pk: &[u8; PUBLIC_KEY_LEN],
) -> Option<[u8; SHARED_SECRET_LEN]> {
    // Caller private key must be a canonical non-zero scalar in
    // [1, n-1]. The ECDH primitive itself doesn't require d != 0,
    // but Z = 0 * Q = O would be rejected below anyway; failing here
    // returns early with a clearer reason.
    //
    // `d`, the point and its coordinates are written where they stay, so
    // that no move leaves a copy of them behind.
    let mut d = Scalar::ZERO;
    Scalar::from_bytes_into(d_bytes, &mut d)?;
    if d.is_zero() == 1 {
        return None;
    }

    // Peer public key: full SP 800-56Ar3 §5.6.2.3.3 validation.
    let q = Point::from_sec1_uncompressed_validated(peer_pk)?;

    let mut z_point = Point::identity();
    q.mul_into(&d, &mut z_point);

    // SP 800-56Ar3 §5.7.1.2 step 2: if the result is the identity,
    // output "error". It is not reached: Q has the prime order n, and d
    // is in [1, n-1].
    let mut zx = Fp::ZERO;
    let mut zy = Fp::ZERO;
    z_point.to_affine_into(&mut zx, &mut zy)?;
    Some(zx.to_bytes())
}

// ------------------------------------------------------------------
// Public, gated entry point
// ------------------------------------------------------------------

/// Compute the P-256 ECDH shared secret `Z = x(d * Q)`.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// [`Error::AlgorithmRestricted`] if the active profile does not allow
/// ECDH-P-256, or [`Error::InvalidInput`]
/// if `d` is not a valid non-zero scalar or `peer_pk` fails SP
/// 800-56Ar3 §5.6.2.3.3 public-key validation.
pub fn compute_shared_secret_p256(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    peer_pk: &[u8; PUBLIC_KEY_LEN],
) -> Result<[u8; SHARED_SECRET_LEN], Error> {
    require_operational()?;
    require_allowed(Service::EcdhP256)?;
    compute_shared_secret_p256_internal(d_bytes, peer_pk)
}

// ------------------------------------------------------------------
// P-384 constants
// ------------------------------------------------------------------

/// Length of a P-384 private-key scalar in bytes.
pub const P384_PRIVATE_KEY_LEN: usize = 48;
/// Length of an uncompressed SEC1 P-384 public-key encoding.
pub const P384_PUBLIC_KEY_LEN: usize = 97;
/// Length of the raw P-384 ECDH shared secret `Z` in bytes.
pub const P384_SHARED_SECRET_LEN: usize = 48;
/// Security strength, in bits, a random bit generator must report
/// through [`Rbg::strength_bits`] before a P-384 key pair is generated
/// from it: the strength SP 800-57 Part 1 Rev. 5 Table 2 assigns to ECC
/// with `f` = 384.
pub const P384_RBG_STRENGTH_BITS: u32 = 192;

// ------------------------------------------------------------------
// P-384 core primitive (no operational gate)
// ------------------------------------------------------------------

/// Compute the SP 800-56Ar3 §5.7.1.2 ECC CDH primitive for P-384:
/// `Z = x( d * Q )`.
///
/// Returns [`Error::InvalidInput`] when `d` is not a valid non-zero scalar mod `n`,
/// when `Q` fails SP 800-56Ar3 §5.6.2.3.3 public-key validation, or
/// when the scalar multiplication yields the point at infinity.
/// Skips the operational and profile gates for use from the power-up KAT
/// runner; production callers should use
/// [`compute_shared_secret_p384`] instead.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn compute_shared_secret_p384_internal(
    d_bytes: &[u8; P384_PRIVATE_KEY_LEN],
    peer_pk: &[u8; P384_PUBLIC_KEY_LEN],
) -> Result<[u8; P384_SHARED_SECRET_LEN], Error> {
    require_self_test_started()?;
    compute_shared_secret_p384_internal_unguarded(d_bytes, peer_pk).ok_or(Error::InvalidInput)
}

/// Body of [`compute_shared_secret_p384_internal`], run once its guard has passed.
fn compute_shared_secret_p384_internal_unguarded(
    d_bytes: &[u8; P384_PRIVATE_KEY_LEN],
    peer_pk: &[u8; P384_PUBLIC_KEY_LEN],
) -> Option<[u8; P384_SHARED_SECRET_LEN]> {
    // Each secret is written where it stays, as in the P-256 primitive.
    let mut d = Scalar384::ZERO;
    Scalar384::from_bytes_into(d_bytes, &mut d)?;
    if d.is_zero() == 1 {
        return None;
    }

    let q = Point384::from_sec1_uncompressed_validated(peer_pk)?;
    let mut z_point = Point384::identity();
    q.mul_into(&d, &mut z_point);
    let mut zx = Fp384::ZERO;
    let mut zy = Fp384::ZERO;
    z_point.to_affine_into(&mut zx, &mut zy)?;
    Some(zx.to_bytes())
}

// ------------------------------------------------------------------
// P-384 public, gated entry point
// ------------------------------------------------------------------

/// Compute the P-384 ECDH shared secret `Z = x(d * Q)`.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// [`Error::AlgorithmRestricted`] if the active profile does not allow
/// ECDH-P-384, or [`Error::InvalidInput`]
/// if `d` is not a valid non-zero scalar or `peer_pk` fails SP
/// 800-56Ar3 §5.6.2.3.3 public-key validation.
pub fn compute_shared_secret_p384(
    d_bytes: &[u8; P384_PRIVATE_KEY_LEN],
    peer_pk: &[u8; P384_PUBLIC_KEY_LEN],
) -> Result<[u8; P384_SHARED_SECRET_LEN], Error> {
    require_operational()?;
    require_allowed(Service::EcdhP384)?;
    compute_shared_secret_p384_internal(d_bytes, peer_pk)
}

// ------------------------------------------------------------------
// Power-up known-answer test (RFC 5903 §8.1, ECDH P-256)
// ------------------------------------------------------------------

/// Initiator's private key `d_i` from RFC 5903 §8.1.
const KAT_D_I: [u8; 32] = [
    0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f, 0x70, 0xa2, 0x92, 0xda, 0xa2, 0x31, 0x6d, 0xe5,
    0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49, 0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d, 0x14, 0x33,
];

/// Initiator's uncompressed SEC1 public key `Q_i` (`0x04 || x_i || y_i`).
const KAT_Q_I: [u8; 65] = [
    0x04, //
    0xda, 0xd0, 0xb6, 0x53, 0x94, 0x22, 0x1c, 0xf9, 0xb0, 0x51, 0xe1, 0xfe, 0xca, 0x57, 0x87, 0xd0,
    0x98, 0xdf, 0xe6, 0x37, 0xfc, 0x90, 0xb9, 0xef, 0x94, 0x5d, 0x0c, 0x37, 0x72, 0x58, 0x11, 0x80,
    0x52, 0x71, 0xa0, 0x46, 0x1c, 0xdb, 0x82, 0x52, 0xd6, 0x1f, 0x1c, 0x45, 0x6f, 0xa3, 0xe5, 0x9a,
    0xb1, 0xf4, 0x5b, 0x33, 0xac, 0xcf, 0x5f, 0x58, 0x38, 0x9e, 0x05, 0x77, 0xb8, 0x99, 0x0b, 0xb3,
];

/// Responder's private key `d_r` from RFC 5903 §8.1.
const KAT_D_R: [u8; 32] = [
    0xc6, 0xef, 0x9c, 0x5d, 0x78, 0xae, 0x01, 0x2a, 0x01, 0x11, 0x64, 0xac, 0xb3, 0x97, 0xce, 0x20,
    0x88, 0x68, 0x5d, 0x8f, 0x06, 0xbf, 0x9b, 0xe0, 0xb2, 0x83, 0xab, 0x46, 0x47, 0x6b, 0xee, 0x53,
];

/// Responder's uncompressed SEC1 public key `Q_r`.
const KAT_Q_R: [u8; 65] = [
    0x04, //
    0xd1, 0x2d, 0xfb, 0x52, 0x89, 0xc8, 0xd4, 0xf8, 0x12, 0x08, 0xb7, 0x02, 0x70, 0x39, 0x8c, 0x34,
    0x22, 0x96, 0x97, 0x0a, 0x0b, 0xcc, 0xb7, 0x4c, 0x73, 0x6f, 0xc7, 0x55, 0x44, 0x94, 0xbf, 0x63,
    0x56, 0xfb, 0xf3, 0xca, 0x36, 0x6c, 0xc2, 0x3e, 0x81, 0x57, 0x85, 0x4c, 0x13, 0xc5, 0x8d, 0x6a,
    0xac, 0x23, 0xf0, 0x46, 0xad, 0xa3, 0x0f, 0x83, 0x53, 0xe7, 0x4f, 0x33, 0x03, 0x98, 0x72, 0xab,
];

/// Expected shared secret `Z` (x-coordinate of `d_i * Q_r == d_r * Q_i`).
const KAT_Z: [u8; 32] = [
    0xd6, 0x84, 0x0f, 0x6b, 0x42, 0xf6, 0xed, 0xaf, 0xd1, 0x31, 0x16, 0xe0, 0xe1, 0x25, 0x65, 0x20,
    0x2f, 0xef, 0x8e, 0x9e, 0xce, 0x7d, 0xce, 0x03, 0x81, 0x24, 0x64, 0xd0, 0x4b, 0x94, 0x42, 0xde,
];

// ------------------------------------------------------------------
// P-384 power-up known-answer test (RFC 5903 §8.2, ECDH P-384)
// ------------------------------------------------------------------

/// Initiator's private key `d_i` from RFC 5903 §8.2.
const KAT_P384_D_I: [u8; 48] = [
    0x09, 0x9f, 0x3c, 0x70, 0x34, 0xd4, 0xa2, 0xc6, 0x99, 0x88, 0x4d, 0x73, 0xa3, 0x75, 0xa6, 0x7f,
    0x76, 0x24, 0xef, 0x7c, 0x6b, 0x3c, 0x0f, 0x16, 0x06, 0x47, 0xb6, 0x74, 0x14, 0xdc, 0xe6, 0x55,
    0xe3, 0x5b, 0x53, 0x80, 0x41, 0xe6, 0x49, 0xee, 0x3f, 0xae, 0xf8, 0x96, 0x78, 0x3a, 0xb1, 0x94,
];

/// Initiator's uncompressed SEC1 public key `Q_i` (`0x04 || x_i || y_i`).
const KAT_P384_Q_I: [u8; 97] = [
    0x04, 0x66, 0x78, 0x42, 0xd7, 0xd1, 0x80, 0xac, 0x2c, 0xde, 0x6f, 0x74, 0xf3, 0x75, 0x51, 0xf5,
    0x57, 0x55, 0xc7, 0x64, 0x5c, 0x20, 0xef, 0x73, 0xe3, 0x16, 0x34, 0xfe, 0x72, 0xb4, 0xc5, 0x5e,
    0xe6, 0xde, 0x3a, 0xc8, 0x08, 0xac, 0xb4, 0xbd, 0xb4, 0xc8, 0x87, 0x32, 0xae, 0xe9, 0x5f, 0x41,
    0xaa, 0x94, 0x82, 0xed, 0x1f, 0xc0, 0xee, 0xb9, 0xca, 0xfc, 0x49, 0x84, 0x62, 0x5c, 0xcf, 0xc2,
    0x3f, 0x65, 0x03, 0x21, 0x49, 0xe0, 0xe1, 0x44, 0xad, 0xa0, 0x24, 0x18, 0x15, 0x35, 0xa0, 0xf3,
    0x8e, 0xeb, 0x9f, 0xcf, 0xf3, 0xc2, 0xc9, 0x47, 0xda, 0xe6, 0x9b, 0x4c, 0x63, 0x45, 0x73, 0xa8,
    0x1c,
];

/// Responder's private key `d_r` from RFC 5903 §8.2.
const KAT_P384_D_R: [u8; 48] = [
    0x41, 0xcb, 0x07, 0x79, 0xb4, 0xbd, 0xb8, 0x5d, 0x47, 0x84, 0x67, 0x25, 0xfb, 0xec, 0x3c, 0x94,
    0x30, 0xfa, 0xb4, 0x6c, 0xc8, 0xdc, 0x50, 0x60, 0x85, 0x5c, 0xc9, 0xbd, 0xa0, 0xaa, 0x29, 0x42,
    0xe0, 0x30, 0x83, 0x12, 0x91, 0x6b, 0x8e, 0xd2, 0x96, 0x0e, 0x4b, 0xd5, 0x5a, 0x74, 0x48, 0xfc,
];

/// Responder's uncompressed SEC1 public key `Q_r`.
const KAT_P384_Q_R: [u8; 97] = [
    0x04, 0xe5, 0x58, 0xdb, 0xef, 0x53, 0xee, 0xcd, 0xe3, 0xd3, 0xfc, 0xcf, 0xc1, 0xae, 0xa0, 0x8a,
    0x89, 0xa9, 0x87, 0x47, 0x5d, 0x12, 0xfd, 0x95, 0x0d, 0x83, 0xcf, 0xa4, 0x17, 0x32, 0xbc, 0x50,
    0x9d, 0x0d, 0x1a, 0xc4, 0x3a, 0x03, 0x36, 0xde, 0xf9, 0x6f, 0xda, 0x41, 0xd0, 0x77, 0x4a, 0x35,
    0x71, 0xdc, 0xfb, 0xec, 0x7a, 0xac, 0xf3, 0x19, 0x64, 0x72, 0x16, 0x9e, 0x83, 0x84, 0x30, 0x36,
    0x7f, 0x66, 0xee, 0xbe, 0x3c, 0x6e, 0x70, 0xc4, 0x16, 0xdd, 0x5f, 0x0c, 0x68, 0x75, 0x9d, 0xd1,
    0xff, 0xf8, 0x3f, 0xa4, 0x01, 0x42, 0x20, 0x9d, 0xff, 0x5e, 0xaa, 0xd9, 0x6d, 0xb9, 0xe6, 0x38,
    0x6c,
];

/// Expected P-384 shared secret `Z` (x-coordinate of
/// `d_i * Q_r == d_r * Q_i`).
const KAT_P384_Z: [u8; 48] = [
    0x11, 0x18, 0x73, 0x31, 0xc2, 0x79, 0x96, 0x2d, 0x93, 0xd6, 0x04, 0x24, 0x3f, 0xd5, 0x92, 0xcb,
    0x9d, 0x0a, 0x92, 0x6f, 0x42, 0x2e, 0x47, 0x18, 0x75, 0x21, 0x28, 0x7e, 0x71, 0x56, 0xc5, 0xc4,
    0xd6, 0x03, 0x13, 0x55, 0x69, 0xb9, 0xe9, 0xd0, 0x9c, 0xf5, 0xd4, 0xa2, 0x70, 0xf5, 0x97, 0x46,
];

// ------------------------------------------------------------------
// DRBG-driven key-pair generation
// ------------------------------------------------------------------

/// The `reason` of the P-256 pairwise consistency failure.
const P256_PCT_REASON: &str = "ECDH P-256 pairwise consistency";

/// The `reason` of the P-384 pairwise consistency failure.
const P384_PCT_REASON: &str = "ECDH P-384 pairwise consistency";

/// The pairwise consistency test of a new P-256 pair (ISO/IEC 19790
/// §7.10.3.3, FIPS 140-3 IG 10.3.A): `true` iff `ECDH(d, Q_KAT_R)` and
/// `ECDH(d_KAT_R, q)` give the same `Z`, against the RFC 5903 §8.1
/// responder pair. A `q` that fails public-key validation is
/// inconsistent. Both secrets are zeroized before it returns (unproven:
/// no test observes the cleared memory).
fn pairwise_consistency_p256(d: &[u8; PRIVATE_KEY_LEN], q: &[u8; PUBLIC_KEY_LEN]) -> bool {
    let Some(mut z_a) = compute_shared_secret_p256_internal_unguarded(d, &KAT_Q_R) else {
        return false;
    };
    let Some(mut z_b) = compute_shared_secret_p256_internal_unguarded(&KAT_D_R, q) else {
        oxicrypt_zeroize::zeroize(&mut z_a);
        return false;
    };
    // `==` is not constant time. The two secrets differ only when the
    // test fails, so its timing reveals nothing beyond the outcome.
    let consistent = z_a == z_b;
    oxicrypt_zeroize::zeroize(&mut z_a);
    oxicrypt_zeroize::zeroize(&mut z_b);
    consistent
}

/// The pairwise consistency test of a new P-384 pair, as
/// [`pairwise_consistency_p256`] against the RFC 5903 §8.2 responder
/// pair.
fn pairwise_consistency_p384(
    d: &[u8; P384_PRIVATE_KEY_LEN],
    q: &[u8; P384_PUBLIC_KEY_LEN],
) -> bool {
    let Some(mut z_a) = compute_shared_secret_p384_internal_unguarded(d, &KAT_P384_Q_R) else {
        return false;
    };
    let Some(mut z_b) = compute_shared_secret_p384_internal_unguarded(&KAT_P384_D_R, q) else {
        oxicrypt_zeroize::zeroize(&mut z_a);
        return false;
    };
    let consistent = z_a == z_b;
    oxicrypt_zeroize::zeroize(&mut z_a);
    oxicrypt_zeroize::zeroize(&mut z_b);
    consistent
}

/// Zeroizes both halves of a pair that failed the pairwise consistency
/// test (unproven: no test observes the cleared memory), then puts the
/// module in its error state (ISO/IEC 19790 §7.10.3.3, FIPS 140-3
/// IG 10.3.A), and returns the error to report.
fn pairwise_consistency_failed(d: &mut [u8], q: &mut [u8], reason: &'static str) -> Error {
    oxicrypt_zeroize::zeroize(d);
    oxicrypt_zeroize::zeroize(q);
    oxicrypt_module::enter_error_state(reason);
    Error::ConditionalTestFailed { reason }
}

/// Generate a fresh ECDH P-256 key pair `(d, Q)` and run the
/// pairwise consistency test before returning it.
///
/// `d` is sampled from `[1, n − 1]` via the FIPS 186-5 §A.2.2
/// rejection sampler in
/// [`oxicrypt_ecdsa::p256_keygen::generate_p256_internal`]. `Q` is
/// the uncompressed SEC1 encoding `0x04 || X(32) || Y(32)` of
/// `d · G`. The test is an ECDH round trip against the RFC 5903 §8.1
/// responder pair: `ECDH(d, Q_KAT_R)` and `ECDH(d_KAT_R, Q)` must agree.
///
/// `drbg` is a random bit generator implementing [`Rbg`].
///
/// Returns [`Error::RbgTooWeak`] before any draw when the random bit
/// generator reports less than [`RBG_STRENGTH_BITS`], [`Error::Rbg`]
/// when it produces no output, or 64 outputs in a row that the scalar
/// sampler rejects. On a pairwise consistency mismatch it
/// zeroizes the pair (unproven: no test observes the cleared memory),
/// puts the module in its error state and returns
/// [`Error::ConditionalTestFailed`] with the reason
/// `ECDH P-256 pairwise consistency`. Skips the operational and profile
/// gates so power-up callers and the gated public wrapper can both
/// reach it.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
#[doc(hidden)]
pub fn generate_keypair_p256_internal<R: Rbg>(
    drbg: &mut R,
) -> Result<([u8; PRIVATE_KEY_LEN], [u8; PUBLIC_KEY_LEN]), Error> {
    require_self_test_started()?;
    keygen_p256(drbg, take_corrupt_next_pk())
}

/// Whether the test seam armed this key generation, read and cleared
/// before any check that can fail, so that an early error cannot leave it
/// armed (the `_internal` forms read it after their state guard, which
/// must come first); `false` in a build without the seam.
fn take_corrupt_next_pk() -> bool {
    #[cfg(any(test, feature = "fault-injection"))]
    {
        seam::take_corrupt_next_pk()
    }
    #[cfg(not(any(test, feature = "fault-injection")))]
    {
        false
    }
}

/// The body of [`generate_keypair_p256_internal`]. The module state is
/// checked again after the pairwise consistency test, so a pair is not
/// returned once another thread has put the module in its error state.
fn keygen_p256<R: Rbg>(
    drbg: &mut R,
    #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_variables))] corrupt: bool,
) -> Result<([u8; PRIVATE_KEY_LEN], [u8; PUBLIC_KEY_LEN]), Error> {
    require_self_test_started()?;
    if drbg.strength_bits() < RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    let (mut d, mut q) = oxicrypt_ecdsa::p256_keygen::generate_p256_internal(drbg)?;
    #[cfg(any(test, feature = "fault-injection"))]
    if corrupt {
        q[1] ^= 0xFF;
    }
    if !pairwise_consistency_p256(&d, &q) {
        return Err(pairwise_consistency_failed(&mut d, &mut q, P256_PCT_REASON));
    }
    if let Err(e) = require_self_test_started() {
        oxicrypt_zeroize::zeroize(&mut d);
        oxicrypt_zeroize::zeroize(&mut q);
        return Err(e);
    }
    Ok((d, q))
}

/// Generate a fresh ECDH P-256 key pair, gated on the FIPS module
/// operational state and active algorithm profile. `drbg` is a random
/// bit generator implementing [`Rbg`].
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// [`Error::AlgorithmRestricted`] if the active profile does not
/// allow ECDH-P-256, [`Error::RbgTooWeak`] before any draw if the
/// random bit generator reports less than [`RBG_STRENGTH_BITS`],
/// [`Error::Rbg`] if the random bit generator produces no output, or 64
/// outputs in a row that the scalar sampler rejects, or
/// [`Error::ConditionalTestFailed`] with the reason
/// `ECDH P-256 pairwise consistency` if the pairwise consistency test
/// fails (FIPS 140-3 IG 10.3.A), after which the module is in its error
/// state.
pub fn generate_keypair_p256<R: Rbg>(
    drbg: &mut R,
) -> Result<([u8; PRIVATE_KEY_LEN], [u8; PUBLIC_KEY_LEN]), Error> {
    let corrupt = take_corrupt_next_pk();
    require_operational()?;
    require_allowed(Service::EcdhP256)?;
    keygen_p256(drbg, corrupt)
}

/// Generate a fresh ECDH P-384 key pair `(d, Q)` and run the
/// pairwise consistency test before returning it.
///
/// Mirrors [`generate_keypair_p256_internal`] for the P-384 curve:
/// 48-byte scalar, 97-byte uncompressed SEC1 public key, and the
/// RFC 5903 §8.2 responder pair for the test. A mismatch fails with
/// [`Error::ConditionalTestFailed`] and the reason
/// `ECDH P-384 pairwise consistency`, after which the module is in its
/// error state.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[doc(hidden)]
pub fn generate_keypair_p384_internal<R: Rbg>(
    drbg: &mut R,
) -> Result<([u8; P384_PRIVATE_KEY_LEN], [u8; P384_PUBLIC_KEY_LEN]), Error> {
    require_self_test_started()?;
    keygen_p384(drbg, take_corrupt_next_pk())
}

/// The body of [`generate_keypair_p384_internal`]. The module state is
/// checked again after the pairwise consistency test, so a pair is not
/// returned once another thread has put the module in its error state.
fn keygen_p384<R: Rbg>(
    drbg: &mut R,
    #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_variables))] corrupt: bool,
) -> Result<([u8; P384_PRIVATE_KEY_LEN], [u8; P384_PUBLIC_KEY_LEN]), Error> {
    require_self_test_started()?;
    if drbg.strength_bits() < P384_RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    let (mut d, mut q) = oxicrypt_ecdsa::p384_keygen::generate_p384_internal(drbg)?;
    #[cfg(any(test, feature = "fault-injection"))]
    if corrupt {
        q[1] ^= 0xFF;
    }
    if !pairwise_consistency_p384(&d, &q) {
        return Err(pairwise_consistency_failed(&mut d, &mut q, P384_PCT_REASON));
    }
    if let Err(e) = require_self_test_started() {
        oxicrypt_zeroize::zeroize(&mut d);
        oxicrypt_zeroize::zeroize(&mut q);
        return Err(e);
    }
    Ok((d, q))
}

/// Generate a fresh ECDH P-384 key pair, gated on the FIPS module
/// operational state and active algorithm profile.
///
/// # Errors
///
/// Same shape as [`generate_keypair_p256`], with
/// [`P384_RBG_STRENGTH_BITS`] as the strength the random bit generator
/// must report and `ECDH P-384 pairwise consistency` as the reason of a
/// pairwise consistency failure.
pub fn generate_keypair_p384<R: Rbg>(
    drbg: &mut R,
) -> Result<([u8; P384_PRIVATE_KEY_LEN], [u8; P384_PUBLIC_KEY_LEN]), Error> {
    let corrupt = take_corrupt_next_pk();
    require_operational()?;
    require_allowed(Service::EcdhP384)?;
    keygen_p384(drbg, corrupt)
}

/// Power-up known-answer test for ECDH P-384. Runs the RFC 5903
/// §8.2 vector in both directions and checks that flipping a byte
/// of the peer key causes rejection.
pub fn self_test_p384() -> Result<(), SelfTestFailure> {
    let z1 = compute_shared_secret_p384_internal(&KAT_P384_D_I, &KAT_P384_Q_R)
        .map_err(|_| SelfTestFailure)?;
    if z1 != KAT_P384_Z {
        return Err(SelfTestFailure);
    }

    let z2 = compute_shared_secret_p384_internal(&KAT_P384_D_R, &KAT_P384_Q_I)
        .map_err(|_| SelfTestFailure)?;
    if z2 != KAT_P384_Z {
        return Err(SelfTestFailure);
    }

    let mut tampered = KAT_P384_Q_R;
    tampered[96] ^= 0x01;
    if !matches!(
        compute_shared_secret_p384_internal(&KAT_P384_D_I, &tampered),
        Err(Error::InvalidInput)
    ) {
        return Err(SelfTestFailure);
    }

    Ok(())
}

// ------------------------------------------------------------------
// P-256 power-up known-answer test (RFC 5903 §8.1, ECDH P-256)
// ------------------------------------------------------------------

/// Power-up known-answer test for ECDH P-256. Runs the RFC 5903
/// §8.1 vector in both directions and checks that flipping a byte
/// of the peer key causes rejection.
pub fn self_test() -> Result<(), SelfTestFailure> {
    let z1 =
        compute_shared_secret_p256_internal(&KAT_D_I, &KAT_Q_R).map_err(|_| SelfTestFailure)?;
    if z1 != KAT_Z {
        return Err(SelfTestFailure);
    }

    let z2 =
        compute_shared_secret_p256_internal(&KAT_D_R, &KAT_Q_I).map_err(|_| SelfTestFailure)?;
    if z2 != KAT_Z {
        return Err(SelfTestFailure);
    }

    let mut tampered = KAT_Q_R;
    tampered[64] ^= 0x01;
    if !matches!(
        compute_shared_secret_p256_internal(&KAT_D_I, &tampered),
        Err(Error::InvalidInput)
    ) {
        return Err(SelfTestFailure);
    }

    Ok(())
}

/// Power-up KATs exported by this crate.
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "ECDH-P256 KAT (RFC 5903 §8.1 both directions + tamper, SP 800-56Ar3)",
        run: self_test,
    },
    KatEntry {
        name: "ECDH-P384 KAT (RFC 5903 §8.2 both directions + tamper, SP 800-56Ar3)",
        run: self_test_p384,
    },
];

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;
    use oxicrypt_module::KatEntry;

    /// Stands in for the pre-operational integrity test.
    ///
    /// A `cargo test` binary is never signed, so the real integrity test
    /// cannot pass inside one. The module requires an integrity group to
    /// initialise at all, so a test that needs a gated service declares
    /// this stub — visibly, at the call site — rather than the module
    /// offering any way to skip the requirement.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    fn init_with_tests(tests: &[KatEntry]) -> Result<(), oxicrypt_module::Error> {
        oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, tests)
    }

    /// Brings the module out of `PowerOff` so that a test can call the
    /// `*_internal` functions, which refuse until the self-tests have
    /// started. A second call in the same process is a no-op.
    fn start_module() {
        let _ = init_with_tests(&[]);
        assert_eq!(oxicrypt_module::require_self_test_started(), Ok(()));
    }

    #[test]
    fn kat_initiator_to_responder_matches_rfc5903() {
        start_module();
        let z = compute_shared_secret_p256_internal(&KAT_D_I, &KAT_Q_R).unwrap();
        assert_eq!(z, KAT_Z);
    }

    #[test]
    fn kat_responder_to_initiator_matches_rfc5903() {
        start_module();
        let z = compute_shared_secret_p256_internal(&KAT_D_R, &KAT_Q_I).unwrap();
        assert_eq!(z, KAT_Z);
    }

    #[test]
    fn rejects_tampered_peer_key_x() {
        start_module();
        let mut tampered = KAT_Q_R;
        tampered[1] ^= 0x01;
        assert_eq!(
            compute_shared_secret_p256_internal(&KAT_D_I, &tampered),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn rejects_tampered_peer_key_y() {
        start_module();
        let mut tampered = KAT_Q_R;
        tampered[64] ^= 0x01;
        assert_eq!(
            compute_shared_secret_p256_internal(&KAT_D_I, &tampered),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn rejects_peer_key_with_wrong_header() {
        start_module();
        let mut bad = KAT_Q_R;
        bad[0] = 0x02;
        assert_eq!(
            compute_shared_secret_p256_internal(&KAT_D_I, &bad),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn rejects_identity_peer_key_encoding() {
        start_module();
        let mut encoding = [0u8; 65];
        encoding[0] = 0x04;
        assert_eq!(
            compute_shared_secret_p256_internal(&KAT_D_I, &encoding),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn rejects_zero_private_key() {
        start_module();
        let zero = [0u8; 32];
        assert_eq!(
            compute_shared_secret_p256_internal(&zero, &KAT_Q_R),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn rejects_private_key_equal_to_n() {
        start_module();
        let n_bytes: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        assert_eq!(
            compute_shared_secret_p256_internal(&n_bytes, &KAT_Q_R),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn self_test_passes() {
        start_module();
        self_test().unwrap();
    }

    #[test]
    fn public_api_gated_on_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdh-p256",
            run: self_test,
        }]);
        let z = compute_shared_secret_p256(&KAT_D_I, &KAT_Q_R).expect("module operational");
        assert_eq!(z, KAT_Z);
    }

    // ── P-384 tests ──────────────────────────────────────────────

    #[test]
    fn p384_kat_initiator_to_responder_matches_rfc5903() {
        start_module();
        let z = compute_shared_secret_p384_internal(&KAT_P384_D_I, &KAT_P384_Q_R).unwrap();
        assert_eq!(z, KAT_P384_Z);
    }

    #[test]
    fn p384_kat_responder_to_initiator_matches_rfc5903() {
        start_module();
        let z = compute_shared_secret_p384_internal(&KAT_P384_D_R, &KAT_P384_Q_I).unwrap();
        assert_eq!(z, KAT_P384_Z);
    }

    #[test]
    fn p384_rejects_tampered_peer_key_x() {
        start_module();
        let mut tampered = KAT_P384_Q_R;
        tampered[1] ^= 0x01;
        assert_eq!(
            compute_shared_secret_p384_internal(&KAT_P384_D_I, &tampered),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn p384_rejects_tampered_peer_key_y() {
        start_module();
        let mut tampered = KAT_P384_Q_R;
        tampered[96] ^= 0x01;
        assert_eq!(
            compute_shared_secret_p384_internal(&KAT_P384_D_I, &tampered),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn p384_rejects_peer_key_with_wrong_header() {
        start_module();
        let mut bad = KAT_P384_Q_R;
        bad[0] = 0x02;
        assert_eq!(
            compute_shared_secret_p384_internal(&KAT_P384_D_I, &bad),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn p384_rejects_identity_peer_key_encoding() {
        start_module();
        let mut encoding = [0u8; 97];
        encoding[0] = 0x04;
        assert_eq!(
            compute_shared_secret_p384_internal(&KAT_P384_D_I, &encoding),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn p384_rejects_zero_private_key() {
        start_module();
        let zero = [0u8; 48];
        assert_eq!(
            compute_shared_secret_p384_internal(&zero, &KAT_P384_Q_R),
            Err(Error::InvalidInput)
        );
    }

    #[test]
    fn p384_self_test_passes() {
        start_module();
        self_test_p384().unwrap();
    }

    #[test]
    fn p384_public_api_gated_on_operational() {
        let _ = init_with_tests(&[
            KatEntry {
                name: "ecdh-p256",
                run: self_test,
            },
            KatEntry {
                name: "ecdh-p384",
                run: self_test_p384,
            },
        ]);
        let z =
            compute_shared_secret_p384(&KAT_P384_D_I, &KAT_P384_Q_R).expect("module operational");
        assert_eq!(z, KAT_P384_Z);
    }

    // ── DRBG-driven keygen tests (P-256) ─────────────────────────

    fn instantiated_drbg() -> oxicrypt_drbg::HmacDrbgSha256 {
        // A module-seeded DRBG requires the module to be
        // operational. Each test that builds a DRBG first
        // ensures the module is past power-up self-test by
        // registering at least the ECDH KATs. `initialize_with_tests`
        // is idempotent so multiple test invocations are safe.
        let _ = init_with_tests(&[
            KatEntry {
                name: "ecdh-p256",
                run: self_test,
            },
            KatEntry {
                name: "ecdh-p384",
                run: self_test_p384,
            },
        ]);
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"ecdh-keygen-test")
            .expect("DRBG instantiate");
        drbg
    }

    #[test]
    fn keygen_p256_produces_well_formed_pair() {
        let mut drbg = instantiated_drbg();
        let (d, q) = generate_keypair_p256_internal(&mut drbg).expect("keygen");
        assert_ne!(d, [0u8; PRIVATE_KEY_LEN], "private key is zero");
        assert_eq!(q[0], 0x04, "public key is not SEC1-uncompressed");
        let scalar = Scalar::from_bytes(&d).expect("d is canonical");
        assert_eq!(scalar.is_zero(), 0, "scalar zero after canonicalization");
    }

    #[test]
    fn keygen_p256_pct_roundtrip_against_rfc5903_peer() {
        start_module();
        let mut drbg = instantiated_drbg();
        let (d_new, q_new) = generate_keypair_p256_internal(&mut drbg).expect("keygen");

        let z_a = compute_shared_secret_p256_internal(&d_new, &KAT_Q_R)
            .expect("ECDH new->RFC5903 succeeds");
        let z_b = compute_shared_secret_p256_internal(&KAT_D_R, &q_new)
            .expect("ECDH RFC5903->new succeeds");
        assert_eq!(z_a, z_b, "PCT roundtrip mismatch");
    }

    #[test]
    fn pairwise_consistency_rejects_a_mismatched_or_invalid_public_key() {
        start_module();
        assert!(pairwise_consistency_p256(&KAT_D_I, &KAT_Q_I));
        assert!(!pairwise_consistency_p256(&KAT_D_I, &KAT_Q_R));
        let mut off_curve = KAT_Q_I;
        off_curve[1] ^= 0xFF;
        assert!(!pairwise_consistency_p256(&KAT_D_I, &off_curve));

        assert!(pairwise_consistency_p384(&KAT_P384_D_I, &KAT_P384_Q_I));
        assert!(!pairwise_consistency_p384(&KAT_P384_D_I, &KAT_P384_Q_R));
        let mut off_curve = KAT_P384_Q_I;
        off_curve[1] ^= 0xFF;
        assert!(!pairwise_consistency_p384(&KAT_P384_D_I, &off_curve));
    }

    #[test]
    fn keygen_p256_public_api_gated_on_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdh-p256",
            run: self_test,
        }]);
        let mut drbg = instantiated_drbg();
        let (d, q) = generate_keypair_p256(&mut drbg).expect("module operational");
        assert_ne!(d, [0u8; PRIVATE_KEY_LEN]);
        assert_eq!(q[0], 0x04);
    }

    // ── DRBG-driven keygen tests (P-384) ─────────────────────────

    #[test]
    fn keygen_p384_produces_well_formed_pair() {
        let mut drbg = instantiated_drbg();
        let (d, q) = generate_keypair_p384_internal(&mut drbg).expect("keygen");
        assert_ne!(d, [0u8; P384_PRIVATE_KEY_LEN], "private key is zero");
        assert_eq!(q[0], 0x04, "public key is not SEC1-uncompressed");
        let scalar = Scalar384::from_bytes(&d).expect("d is canonical");
        assert_eq!(scalar.is_zero(), 0, "scalar zero after canonicalization");
    }

    #[test]
    fn keygen_p384_pct_roundtrip_against_rfc5903_peer() {
        let mut drbg = instantiated_drbg();
        let (d_new, q_new) = generate_keypair_p384_internal(&mut drbg).expect("keygen");

        let z_a = compute_shared_secret_p384_internal(&d_new, &KAT_P384_Q_R)
            .expect("ECDH new->RFC5903 succeeds");
        let z_b = compute_shared_secret_p384_internal(&KAT_P384_D_R, &q_new)
            .expect("ECDH RFC5903->new succeeds");
        assert_eq!(z_a, z_b, "PCT roundtrip mismatch");
    }

    #[test]
    fn keygen_p384_public_api_gated_on_operational() {
        let _ = init_with_tests(&[
            KatEntry {
                name: "ecdh-p256",
                run: self_test,
            },
            KatEntry {
                name: "ecdh-p384",
                run: self_test_p384,
            },
        ]);
        let mut drbg = instantiated_drbg();
        let (d, q) = generate_keypair_p384(&mut drbg).expect("module operational");
        assert_ne!(d, [0u8; P384_PRIVATE_KEY_LEN]);
        assert_eq!(q[0], 0x04);
    }

    /// An [`Rbg`] reporting a strength the caller chooses; `fill` counts
    /// the call and refuses, so a call that draws from it fails with
    /// [`Error::Rbg`].
    struct ReportsStrength {
        bits: u32,
        calls: usize,
    }

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ReportsStrength {}

    impl Rbg for ReportsStrength {
        fn fill(&mut self, _out: &mut [u8]) -> Result<(), oxicrypt_module::RbgError> {
            self.calls += 1;
            Err(oxicrypt_module::RbgError::Uninstantiated)
        }

        fn strength_bits(&self) -> u32 {
            self.bits
        }
    }

    #[test]
    fn keygen_refuses_an_rbg_below_each_curve_strength_before_drawing() {
        let _ = instantiated_drbg();
        let drew = Error::Rbg(oxicrypt_module::RbgError::Uninstantiated);
        for (bits, expected, calls) in [(127, Error::RbgTooWeak, 0), (128, drew, 1)] {
            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(generate_keypair_p256(&mut rbg), Err(expected));
            assert_eq!(rbg.calls, calls, "P-256 at {bits} bits");
        }
        for (bits, expected, calls) in [(191, Error::RbgTooWeak, 0), (192, drew, 1)] {
            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(generate_keypair_p384(&mut rbg), Err(expected));
            assert_eq!(rbg.calls, calls, "P-384 at {bits} bits");
        }
    }

    #[test]
    fn keygen_p256_accepts_a_128_bit_rbg_that_p384_refuses() {
        let _ = instantiated_drbg();
        let mut weak = oxicrypt_drbg::CtrDrbgAes128::new();
        weak.instantiate_from_module(b"ecdh-p384-weak")
            .expect("DRBG instantiate");
        assert_eq!(weak.strength_bits(), 128);
        assert_eq!(generate_keypair_p384(&mut weak), Err(Error::RbgTooWeak));
        let (d, _) = generate_keypair_p256(&mut weak).expect("128 bits meet P-256");
        assert_ne!(d, [0u8; PRIVATE_KEY_LEN]);
    }

    #[test]
    fn keygen_p384_accepts_a_256_bit_rbg() {
        let _ = instantiated_drbg();
        let mut strong = oxicrypt_drbg::CtrDrbgAes256::new();
        strong
            .instantiate_from_module(b"ecdh-p384-ctr256")
            .expect("DRBG instantiate");
        assert_eq!(strong.strength_bits(), 256);
        let (d, q) = generate_keypair_p384(&mut strong).expect("keygen");
        assert_ne!(d, [0u8; P384_PRIVATE_KEY_LEN]);
        assert_eq!(q[0], 0x04);
    }
}
