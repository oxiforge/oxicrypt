//! ECDSA with P-256 and SHA-256 per FIPS 186-5 §6.4.
//!
//! The entry points:
//!
//!   * [`EcdsaP256PrivateKey`] — a private key that the module generates
//!     or imports, and signing with it.
//!   * [`verify`] — verify an `(r, s)` signature against a public key
//!     per FIPS 186-5 §6.4.2.
//!   * [`derive_public_key`] — given a 32-byte private scalar `d`,
//!     compute the uncompressed SEC1 public key `[04 || X || Y]`.
//!     It draws nothing and runs no pairwise consistency test, so it is
//!     not key generation.
//!
//! Each service of the three gates on
//! [`oxicrypt_module::require_operational`] and
//! [`oxicrypt_module::require_allowed`], but `public_key`, which calls
//! [`oxicrypt_module::require_self_test_started`]. [`self_test`] and the
//! testing interfaces call that one too. It admits a call when the module is
//! `Operational`, or is in `SelfTest` on the thread running the power-up
//! self-tests. SHA-256 is reached through
//! [`oxicrypt_sha::sha256::Sha256::new_internal`], which admits the same
//! calls.
//!
//! # Testing interfaces
//!
//! `sign_with_k`, `verify_internal`, `validate_public_key`, `scalar_mul`,
//! `scalar_invert` and `EcdsaP256PrivateKey::private_scalar` exist only with
//! the `testing-interfaces` feature, for ACVP and the constant-time harness.
//! None is an approved service. Without the feature none of the six
//! compiles, and each block below is a `compile_fail` test; with the feature
//! on, as a workspace build that includes the ACVP harness has it, each
//! block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p256_ecdsa::sign_with_k(&[1; 32], b"message", &[2; 32]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p256_ecdsa::verify_internal(&[4; 65], b"message", &[1; 64]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p256_ecdsa::validate_public_key(&[4; 65]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p256_ecdsa::scalar_mul(&[1; 32]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p256_ecdsa::scalar_invert(&[1; 32]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! fn read(key: &oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey) {
//!     let _ = key.private_scalar();
//! }
//! ```

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use oxicrypt_module::{
    Error, Rbg, SelfTestFailure, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started,
};
use oxicrypt_sha::sha256::Sha256;
use oxicrypt_zeroize::Zeroizing;

use crate::SignatureError;
use crate::p256_field::Fp;
use crate::p256_keygen::{generate_p256_internal, sample_scalar_internal};
use crate::p256_point::Point;
use crate::p256_scalar::Scalar;

/// Length of a P-256 private-key scalar in bytes.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of an uncompressed SEC1 public-key encoding
/// (`0x04 || X || Y`).
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of a serialized ECDSA signature `r || s`.
pub const SIGNATURE_LEN: usize = 64;

// ------------------------------------------------------------------
// The primitives, private to the crate
// ------------------------------------------------------------------

/// Derive the uncompressed SEC1 public key for a private scalar
/// `d_bytes`. Returns [`Error::InvalidInput`] if `d_bytes` does not encode a valid
/// non-zero scalar mod `n`.
///
/// The common work of [`derive_public_key`], key generation, import and the
/// power-up self-test, which runs in `SelfTest`.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
pub(crate) fn derive_public_key_guarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    require_self_test_started()?;
    derive_public_key_unguarded(d_bytes).ok_or(Error::InvalidInput)
}

/// Body of [`derive_public_key_guarded`], run once its guard has passed.
pub(crate) fn derive_public_key_unguarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
) -> Option<[u8; PUBLIC_KEY_LEN]> {
    let mut d = Scalar::ZERO;
    Scalar::from_bytes_into(d_bytes, &mut d)?;
    if d.is_zero() == 1 {
        return None;
    }
    let mut q = Point::identity();
    Point::generator().mul_into(&d, &mut q);
    encode_public_key(&q)
}

/// Sign `msg` under private key `d_bytes` using the explicitly
/// provided per-message secret `k_bytes`. Returns [`Error::InvalidInput`] if any of
/// the inputs are out of range or if the resulting `r` or `s`
/// happens to be zero (caller should retry with a fresh `k`, as
/// FIPS 186-5 §6.4.1 specifies).
///
/// `k` **must** be a fresh secret for every signature — reusing or
/// leaking `k` leaks `d`. That discipline is the caller's
/// responsibility in this layer; [`EcdsaP256PrivateKey::sign_sha256`]
/// draws a fresh `k` from a random bit generator.
///
/// Returns [`Error::NotOperational`] unless the module is `Operational`,
/// or is in `SelfTest` on the thread running the power-up self-tests.
fn sign_guarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; 32],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    require_self_test_started()?;
    sign_unguarded(d_bytes, msg, k_bytes)?.ok_or(Error::InvalidInput)
}

/// Body of [`sign_guarded`], run once its guard has passed.
fn sign_unguarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; 32],
) -> Result<Option<[u8; SIGNATURE_LEN]>, Error> {
    // Every secret value computed from `d` or `k` is written in place, so
    // that no move leaves a copy of it behind. `r` is public.
    let mut d = Scalar::ZERO;
    if Scalar::from_bytes_into(d_bytes, &mut d).is_none() || d.is_zero() == 1 {
        return Ok(None);
    }
    let mut k = Scalar::ZERO;
    if Scalar::from_bytes_into(k_bytes, &mut k).is_none() || k.is_zero() == 1 {
        return Ok(None);
    }

    // FIPS 186-5 §6.4.1: e from SHA-256(msg), r = x(k·G) mod n,
    // s = k⁻¹(e + r·d) mod n.
    let e = hash_message_to_scalar(msg)?;

    let mut big_r = Point::identity();
    Point::generator().mul_into(&k, &mut big_r);
    let mut x1 = Fp::ZERO;
    let mut y1 = Fp::ZERO;
    if big_r.to_affine_into(&mut x1, &mut y1).is_none() {
        return Ok(None);
    }
    let x1_bytes = x1.to_bytes();
    let r = Scalar::from_bytes_reduced(&x1_bytes);
    if r.is_zero() == 1 {
        return Ok(None);
    }

    let mut k_inv = Scalar::ZERO;
    k.invert_into(&mut k_inv);
    let mut rd = Scalar::ZERO;
    r.mul_into(&d, &mut rd);
    let mut sum = Scalar::ZERO;
    e.add_into(&rd, &mut sum);
    let mut s = Scalar::ZERO;
    k_inv.mul_into(&sum, &mut s);
    if s.is_zero() == 1 {
        return Ok(None);
    }

    let mut sig = [0u8; SIGNATURE_LEN];
    sig[..32].copy_from_slice(&r.to_bytes());
    sig[32..].copy_from_slice(&s.to_bytes());
    Ok(Some(sig))
}

/// [`verify`] without its gate.
///
/// The check at its start and the final state check are
/// [`oxicrypt_module::require_self_test_started`], so it answers in
/// `Operational`, and in `SelfTest` on the thread running the power-up
/// self-tests, and otherwise returns [`Error::NotOperational`].
fn verify_guarded(
    pk_bytes: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    let held = verify_unchecked(pk_bytes, msg, sig);
    crate::verification_held();
    require_self_test_started()?;
    held
}

/// The work of [`verify`] and [`verify_guarded`], which check the module
/// state before it and again before they return its result.
fn verify_unchecked(
    pk_bytes: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), SignatureError> {
    // FIPS 186-5 §6.4.2. The numbers are its steps; it asks for the
    // validity of the public key before them.
    let q = decode_public_key(pk_bytes).ok_or(Error::InvalidInput)?;

    // 1. r and s are in [1, n-1].
    let mut r_bytes = Zeroizing::new([0u8; 32]);
    let mut s_bytes = Zeroizing::new([0u8; 32]);
    r_bytes.copy_from_slice(&sig[..32]);
    s_bytes.copy_from_slice(&sig[32..]);
    let r = Scalar::from_bytes(&r_bytes).ok_or(Error::InvalidInput)?;
    let s = Scalar::from_bytes(&s_bytes).ok_or(Error::InvalidInput)?;
    if r.is_zero() == 1 || s.is_zero() == 1 {
        return Err(Error::InvalidInput.into());
    }

    // 2 and 3. e from SHA-256(msg).
    let e = hash_message_to_scalar(msg)?;

    // 4 and 5. w = s^-1 mod n, u1 = e*w, u2 = r*w.
    let w = s.invert();
    let u1 = e.mul(&w);
    let u2 = r.mul(&w);

    // 6. (x1, y1) = u1*G + u2*Q. Reject the identity.
    let p1 = Point::generator().mul(&u1);
    let p2 = q.mul(&u2);
    let sum = point_add(p1, &p2);
    let (x1, _y1) = sum.to_affine().ok_or(SignatureError::Mismatch)?;

    // 7 to 9. Accept iff (x1 mod n) == r.
    let x1_bytes = Zeroizing::new(x1.to_bytes());
    let x1_mod_n = Scalar::from_bytes_reduced(&x1_bytes);
    if x1_mod_n.ct_eq(&r) == 1 {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

// ------------------------------------------------------------------
// Testing interfaces
// ------------------------------------------------------------------

/// Sign `msg` with private key `d` and per-message secret `k`, for vectors
/// that fix both. Compiled with the `testing-interfaces` feature. It is not
/// an approved service.
///
/// # Errors
///
/// In this order: [`Error::NotOperational`] unless the module is
/// `Operational`, or is in `SelfTest` on the thread running the power-up
/// self-tests; [`Error::InvalidInput`] if `d` or `k` is not in `[1, n-1]`,
/// `r` or `s` is zero, or the message is longer than SHA-256 accepts
/// (unproven: no test hashes one of 2^61 bytes here).
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn sign_with_k(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; 32],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    require_self_test_started()?;
    sign_guarded(d_bytes, msg, k_bytes)
}

/// [`verify`] without its profile gate, for ACVP. Compiled with the
/// `testing-interfaces` feature. It is not an approved service.
///
/// # Errors
///
/// Those of [`verify`] but [`Error::AlgorithmRestricted`]. It answers in
/// `Operational`, and in `SelfTest` on the thread running the power-up
/// self-tests.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn verify_internal(
    pk_bytes: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(pk_bytes, msg, sig)
}

/// The full public-key validation of SP 800-56A Rev. 3 §5.6.2.3.3 alone, on
/// `0x04 || X || Y`, for ACVP key verification. Compiled with the
/// `testing-interfaces` feature. It is not an approved service.
///
/// # Errors
///
/// In this order: [`Error::NotOperational`] unless the module is
/// `Operational`, or is in `SelfTest` on the thread running the power-up
/// self-tests; the same when the module enters its error state during the
/// call, whatever the answer was; [`Error::InvalidInput`] if the key fails a
/// step.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn validate_public_key(pk_bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<(), Error> {
    require_self_test_started()?;
    let valid = decode_public_key(pk_bytes).map(drop);
    crate::verification_held();
    require_self_test_started()?;
    valid.ok_or(Error::InvalidInput)
}

/// Multiplies the base point by `k_bytes` mod `n` and gives the product to
/// `black_box`, for the constant-time harness. It accepts every input, and
/// the source does not branch on it. Compiled with the `testing-interfaces`
/// feature. It is not an approved service.
///
/// # Errors
///
/// [`Error::NotOperational`] unless the module is `Operational`, or is in
/// `SelfTest` on the thread running the power-up self-tests.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn scalar_mul(k_bytes: &[u8; PRIVATE_KEY_LEN]) -> Result<(), Error> {
    require_self_test_started()?;
    let product = core::hint::black_box(base_point_multiple(k_bytes));
    #[cfg(test)]
    tests::LAST_PRODUCT.set(encode_public_key(&product));
    drop(product);
    Ok(())
}

/// `(k mod n) · G`.
#[cfg(any(test, feature = "testing-interfaces"))]
fn base_point_multiple(k_bytes: &[u8; PRIVATE_KEY_LEN]) -> Point {
    Point::generator().mul(&Scalar::from_bytes_reduced(k_bytes))
}

/// Inverts `a_bytes` mod `n` and gives the inverse to `black_box`, for the
/// constant-time harness. It accepts every input, and the source does not
/// branch on it. Compiled with the `testing-interfaces` feature. It is not an
/// approved service.
///
/// # Errors
///
/// As [`scalar_mul`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn scalar_invert(a_bytes: &[u8; PRIVATE_KEY_LEN]) -> Result<(), Error> {
    require_self_test_started()?;
    let inverted = core::hint::black_box(inverse(a_bytes));
    #[cfg(test)]
    tests::LAST_INVERSE.set(inverted.to_bytes());
    drop(inverted);
    Ok(())
}

/// `(a mod n)^-1 mod n`, and zero for a multiple of `n`.
#[cfg(any(test, feature = "testing-interfaces"))]
fn inverse(a_bytes: &[u8; PRIVATE_KEY_LEN]) -> Scalar {
    Scalar::from_bytes_reduced(a_bytes).invert()
}

// ------------------------------------------------------------------
// Public gated entry points
// ------------------------------------------------------------------

/// Derive the uncompressed SEC1 public key for private scalar `d`.
///
/// # Errors
///
/// In this order: [`Error::NotOperational`] unless the module is
/// `Operational`; [`Error::AlgorithmRestricted`] when the active profile
/// does not admit P-256 key generation; [`Error::InvalidInput`] if `d` is
/// not in `[1, n-1]`.
pub fn derive_public_key(d_bytes: &[u8; PRIVATE_KEY_LEN]) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    require_operational()?;
    require_allowed(Service::EcdsaP256Keygen)?;
    derive_public_key_guarded(d_bytes)
}

/// Verify an ECDSA signature per FIPS 186-5 §6.4.2. `Ok(())` means that
/// `sig` is a valid signature of `msg` under `pk_bytes`.
///
/// # Errors
///
/// Returns the first of, in this order:
///
/// - [`SignatureError::Module`] with [`Error::NotOperational`] unless the
///   module is `Operational`, or with [`Error::AlgorithmRestricted`] when
///   the active profile does not admit the service.
/// - [`SignatureError::Module`] with [`Error::NotOperational`] when the
///   module leaves `Operational` during the call, whatever the answer was.
/// - [`SignatureError::Module`] with [`Error::InvalidInput`] when the public
///   key fails validation, `r` or `s` is outside `[1, n-1]`, or the message
///   is longer than SHA-256 accepts (unproven: no test hashes one of 2^61
///   bytes here).
/// - [`SignatureError::Mismatch`] when the signature does not verify.
pub fn verify(
    pk_bytes: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), SignatureError> {
    require_operational()?;
    require_allowed(Service::EcdsaP256Verify)?;
    let held = verify_unchecked(pk_bytes, msg, sig);
    crate::verification_held();
    require_operational_for_output()?;
    held
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

/// Hash `msg` with SHA-256 and reduce the resulting 32-byte digest
/// mod `n`. The digest and `n` are both 256 bits long, so FIPS 186-5
/// §6.4.1 step 2a truncates nothing.
fn hash_message_to_scalar(msg: &[u8]) -> Result<Scalar, Error> {
    let mut h = Sha256::new_internal()?;
    h.update(msg);
    let mut digest = h.finalize()?;
    let e = Scalar::from_bytes_reduced(&digest);
    oxicrypt_zeroize::zeroize(&mut digest);
    Ok(e)
}

/// Encode a Jacobian point as the uncompressed SEC1 public-key
/// format `0x04 || X || Y`. Returns `None` if the point is the
/// identity.
fn encode_public_key(q: &Point) -> Option<[u8; PUBLIC_KEY_LEN]> {
    let mut ax = Fp::ZERO;
    let mut ay = Fp::ZERO;
    q.to_affine_into(&mut ax, &mut ay)?;
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&ax.to_bytes());
    out[33..65].copy_from_slice(&ay.to_bytes());
    Some(out)
}

/// Decode an uncompressed SEC1 public-key encoding with full SP
/// 800-56Ar3 §5.6.2.3.3 public-key validation. Delegates to
/// [`Point::from_sec1_uncompressed_validated`]. A key that fails it gives
/// `None`, and `verify` returns [`Error::InvalidInput`].
fn decode_public_key(pk_bytes: &[u8; PUBLIC_KEY_LEN]) -> Option<Point> {
    Point::from_sec1_uncompressed_validated(pk_bytes)
}

/// The sum of two points, for public operands: it branches on the identity,
/// and so does [`Point::add_mixed`], which it calls with `p2` in affine
/// form.
fn point_add(p1: Point, p2: &Point) -> Point {
    let Some((ax, ay)) = p2.to_affine() else {
        return p1;
    };
    p1.add_mixed(&ax, &ay)
}

// ------------------------------------------------------------------
// EcdsaP256PrivateKey handle (DRBG keygen + PCT + random-k sign)
// ------------------------------------------------------------------

/// Fixed probe message used by the IG 10.3.A pairwise consistency
/// test.
const PCT_PROBE_MSG: &[u8] = b"oxicrypt-ecdsa-p256-pct";

/// The `reason` of a pairwise consistency failure in key generation.
const PCT_REASON: &str = "ECDSA P-256 pairwise consistency";

/// A P-256 ECDSA private key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// The handle carries both the private scalar `d` and its derived
/// uncompressed SEC1 public key `Q`. The public key stored here is the
/// one the test verified against, so a later call to `sign_sha256` is
/// consistent with `public_key()`.
///
/// Both constructors sign a fixed probe with a nonce drawn from the
/// caller's random bit generator and verify it under the derived public
/// key. A failure in [`Self::generate`] is a conditional self-test
/// failure that puts the module in its error state and produces no
/// handle.
///
/// Without the `testing-interfaces` feature it has no accessor for `d`.
/// `Debug` prints the type name alone, and it is neither `Copy` nor `Clone`.
pub struct EcdsaP256PrivateKey {
    d: [u8; PRIVATE_KEY_LEN],
    q: [u8; PUBLIC_KEY_LEN],
}

crate::wipe::assert_not_implemented!(
    EcdsaP256PrivateKey: Clone, PartialEq, Eq, core::hash::Hash, core::fmt::Display,
    core::ops::Deref, AsRef<[u8]>,
);

impl core::fmt::Debug for EcdsaP256PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdsaP256PrivateKey")
    }
}

impl EcdsaP256PrivateKey {
    /// Import a private key from its 32-byte scalar representation,
    /// derive the public key, and run the IG 10.3.A pairwise
    /// consistency test, whose nonce is drawn from `drbg`, a random
    /// bit generator implementing [`Rbg`]. Returns
    /// `Error::InvalidInput` if `d` is out of range, if public-key
    /// derivation fails, or if the PCT sign-verify round-trip fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-256 key generation, [`Error::RbgTooWeak`] before
    /// any draw if the random bit generator reports less than
    /// [`crate::p256_keygen::RBG_STRENGTH_BITS`], [`Error::Rbg`] if the random
    /// bit generator produces no output, or 64 outputs in a row that the
    /// sampler of the nonce rejects, or [`Error::InvalidInput`] on
    /// any of the construction / PCT failure modes above.
    pub fn from_bytes<R: Rbg>(
        drbg: &mut R,
        d_bytes: &[u8; PRIVATE_KEY_LEN],
    ) -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::EcdsaP256Keygen)?;
        Self::from_bytes_internal(drbg, d_bytes)
    }

    /// Generate a fresh P-256 private key via the FIPS 186-5 §A.2.2
    /// rejection sampler on `drbg`, a random bit generator
    /// implementing [`Rbg`], derive its public key, and run the
    /// IG 10.3.A pairwise consistency test.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-256 key generation, [`Error::RbgTooWeak`] before
    /// any draw if the random bit generator reports less than
    /// [`crate::p256_keygen::RBG_STRENGTH_BITS`], [`Error::Rbg`] if the random
    /// bit generator produces no output, or 64 outputs in a row that the
    /// sampler rejects, or [`Error::ConditionalTestFailed`]
    /// with the reason `ECDSA P-256 pairwise consistency` if the pairwise
    /// consistency test fails (ISO/IEC 19790 §7.10.3.3, FIPS 140-3
    /// IG 10.3.A). On that failure the pair is zeroized (unproven: no
    /// test observes the cleared memory) and the module enters its error
    /// state, after which every service returns [`Error::NotOperational`].
    pub fn generate<R: Rbg>(drbg: &mut R) -> Result<Self, Error> {
        let corrupt = crate::take_corrupt_next_pk();
        require_operational()?;
        require_allowed(Service::EcdsaP256Keygen)?;
        Self::generate_internal(drbg, corrupt)
    }

    /// Sign `msg` with SHA-256 under this private key, sampling a
    /// fresh per-signature nonce `k` from `drbg`, a random bit
    /// generator implementing [`Rbg`], via the FIPS 186-5 §A.3.2
    /// rejection sampler. If the sampled `k` produces `r == 0` or
    /// `s == 0` (mathematically possible but astronomically
    /// unlikely), the call retries with a fresh draw up to a small cap.
    /// The buffer of each `k` is zeroized after its use, on every exit
    /// (unproven: no test observes the cleared memory). Copies of `k` that
    /// the compiler makes on the stack are not zeroized.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-256 signing, [`Error::RbgTooWeak`] before
    /// any draw if the random bit generator reports less than
    /// [`crate::p256_keygen::RBG_STRENGTH_BITS`], [`Error::Rbg`] if the random
    /// bit generator produces no output, or 64 outputs in a row that the
    /// sampler rejects, or [`Error::InvalidInput`] if no `k` within the cap
    /// gives a non-zero `r` and `s`, or the message is longer than SHA-256
    /// accepts (unproven: no test hashes one of 2^61 bytes here).
    pub fn sign_sha256<R: Rbg>(
        &self,
        drbg: &mut R,
        msg: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        require_operational()?;
        require_allowed(Service::EcdsaP256Sign)?;
        self.sign_sha256_internal(drbg, msg)
    }

    /// Return the uncompressed SEC1 public key this handle commits to.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), so a key built before a failure outputs nothing after it.
    pub fn public_key(&self) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
        require_self_test_started()?;
        Ok(self.q)
    }

    /// A copy of the private scalar `d`, big-endian, for ACVP key
    /// generation, which reports it. The caller zeroizes the copy. Compiled
    /// with the `testing-interfaces` feature. It is not an approved service.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests).
    #[cfg(any(test, feature = "testing-interfaces"))]
    #[doc(hidden)]
    pub fn private_scalar(&self) -> Result<[u8; PRIVATE_KEY_LEN], Error> {
        require_self_test_started()?;
        Ok(self.d)
    }

    // -- internal helpers, reached after a gate or guard has passed --

    fn from_bytes_internal<R: Rbg>(
        drbg: &mut R,
        d_bytes: &[u8; PRIVATE_KEY_LEN],
    ) -> Result<Self, Error> {
        let pk = derive_public_key_guarded(d_bytes)?;
        let handle = EcdsaP256PrivateKey { d: *d_bytes, q: pk };
        if !handle.pairwise_consistency(drbg)? {
            return Err(Error::InvalidInput);
        }
        Ok(handle)
    }

    /// Generates the pair and runs the pairwise consistency test. The
    /// module state is checked again after the test, so a pair is not
    /// returned once another thread has put the module in its error state.
    fn generate_internal<R: Rbg>(
        drbg: &mut R,
        #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_variables))]
        corrupt: bool,
    ) -> Result<Self, Error> {
        let (mut d, q) = generate_p256_internal(drbg)?;
        #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_mut))]
        let mut handle = EcdsaP256PrivateKey { d, q };
        oxicrypt_zeroize::zeroize(&mut d);
        #[cfg(any(test, feature = "fault-injection"))]
        if corrupt {
            handle.q[1] ^= 0xFF;
        }
        if !handle.pairwise_consistency(drbg)? {
            return Err(handle.pairwise_consistency_failed());
        }
        require_operational()?;
        Ok(handle)
    }

    /// The pairwise consistency test (ISO/IEC 19790 §7.10.3.3, FIPS 140-3
    /// IG 10.3.A): signs [`PCT_PROBE_MSG`] with a nonce drawn from `drbg`
    /// and verifies the signature under the handle's public key. `false`
    /// when the signature does not verify, when the public key fails
    /// validation, or when no nonce within
    /// [`MAX_SIGN_RETRIES`] draws yields a signature. Each nonce is
    /// zeroized after its use (unproven: no test observes the cleared
    /// memory).
    fn pairwise_consistency<R: Rbg>(&self, drbg: &mut R) -> Result<bool, Error> {
        for _ in 0..MAX_SIGN_RETRIES {
            let mut k = sample_scalar_internal(drbg)?;
            let signed = sign_guarded(&self.d, PCT_PROBE_MSG, &k);
            oxicrypt_zeroize::zeroize(&mut k);
            match signed {
                Ok(sig) => {
                    return crate::pair_agrees(verify_guarded(&self.q, PCT_PROBE_MSG, &sig));
                }
                // A zero `r` or `s`: FIPS 186-5 §6.4.1 draws a fresh `k`.
                Err(Error::InvalidInput) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Wipes both halves of a generated pair that failed the pairwise
    /// consistency test (unproven: no test observes the cleared memory),
    /// then puts the module in its error state (ISO/IEC 19790 §7.10.3.3,
    /// FIPS 140-3 IG 10.3.A), and returns the error to report.
    fn pairwise_consistency_failed(mut self) -> Error {
        oxicrypt_zeroize::zeroize(&mut self.q);
        drop(self);
        oxicrypt_module::enter_error_state(PCT_REASON);
        Error::ConditionalTestFailed { reason: PCT_REASON }
    }

    fn sign_sha256_internal<R: Rbg>(
        &self,
        drbg: &mut R,
        msg: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        for _ in 0..MAX_SIGN_RETRIES {
            let mut k = sample_scalar_internal(drbg)?;
            let signed = sign_guarded(&self.d, msg, &k);
            oxicrypt_zeroize::zeroize(&mut k);
            match signed {
                Ok(sig) => return Ok(sig),
                // A zero `r` or `s`: FIPS 186-5 §6.4.1 draws a fresh `k`.
                Err(Error::InvalidInput) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::InvalidInput)
    }
}

impl Drop for EcdsaP256PrivateKey {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.d);
    }
}

/// Bound on the number of fresh-`k` retries inside a single sign
/// (or PCT) call. With P-256 the probability that any one draw
/// yields `r == 0` or `s == 0` is on the order of `2^(−256)`, so a
/// chain of 8 failures is a DRBG fault, not bad luck.
const MAX_SIGN_RETRIES: usize = 8;

// ------------------------------------------------------------------
// Power-up known-answer test
// ------------------------------------------------------------------

/// Private key `d` from RFC 6979 §A.2.5 (P-256, SHA-256).
const KAT_D: [u8; 32] = [
    0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6, 0x93,
    0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f, 0x67, 0x21,
];

/// Per-message secret `k` from RFC 6979 §A.2.5 (P-256, SHA-256,
/// message "sample"). Not derived via RFC 6979's HMAC construction
/// in this code — the value is pinned here and the sign primitive
/// consumes it as given.
const KAT_K: [u8; 32] = [
    0xa6, 0xe3, 0xc5, 0x7d, 0xd0, 0x1a, 0xbe, 0x90, 0x08, 0x65, 0x38, 0x39, 0x83, 0x55, 0xdd, 0x4c,
    0x3b, 0x17, 0xaa, 0x87, 0x33, 0x82, 0xb0, 0xf2, 0x4d, 0x61, 0x29, 0x49, 0x3d, 0x8a, 0xad, 0x60,
];

/// KAT message: the ASCII bytes of "sample", per RFC 6979 §A.2.5.
const KAT_MSG: &[u8] = b"sample";

/// Expected uncompressed SEC1 public key for [`KAT_D`]: `U` from
/// RFC 6979 §A.2.5.
const KAT_PUBLIC_KEY: [u8; 65] = [
    0x04, //
    // Ux
    0x60, 0xfe, 0xd4, 0xba, 0x25, 0x5a, 0x9d, 0x31, 0xc9, 0x61, 0xeb, 0x74, 0xc6, 0x35, 0x6d, 0x68,
    0xc0, 0x49, 0xb8, 0x92, 0x3b, 0x61, 0xfa, 0x6c, 0xe6, 0x69, 0x62, 0x2e, 0x60, 0xf2, 0x9f, 0xb6,
    // Uy
    0x79, 0x03, 0xfe, 0x10, 0x08, 0xb8, 0xbc, 0x99, 0xa4, 0x1a, 0xe9, 0xe9, 0x56, 0x28, 0xbc, 0x64,
    0xf2, 0xf1, 0xb2, 0x0c, 0x2d, 0x7e, 0x9f, 0x51, 0x77, 0xa3, 0xc2, 0x94, 0xd4, 0x46, 0x22, 0x99,
];

/// Expected `r || s` signature for `(KAT_D, KAT_MSG, KAT_K)`.
const KAT_SIGNATURE: [u8; 64] = [
    // r
    0xef, 0xd4, 0x8b, 0x2a, 0xac, 0xb6, 0xa8, 0xfd, 0x11, 0x40, 0xdd, 0x9c, 0xd4, 0x5e, 0x81, 0xd6,
    0x9d, 0x2c, 0x87, 0x7b, 0x56, 0xaa, 0xf9, 0x91, 0xc3, 0x4d, 0x0e, 0xa8, 0x4e, 0xaf, 0x37, 0x16,
    // s
    0xf7, 0xcb, 0x1c, 0x94, 0x2d, 0x65, 0x7c, 0x41, 0xd4, 0x36, 0xc7, 0xa1, 0xb6, 0xe2, 0x9f, 0x65,
    0xf3, 0xe9, 0x00, 0xdb, 0xb9, 0xaf, 0xf4, 0x06, 0x4d, 0xc4, 0xab, 0x2f, 0x84, 0x3a, 0xcd, 0xa8,
];

/// Power-up known-answer test for ECDSA P-256 / SHA-256. Runs the
/// RFC 6979 §A.2.5 "sample" vector through all three primitives
/// (public-key derivation, sign with fixed `k`, verify) and checks a
/// tampered signature is rejected. Wired into the module state
/// machine via a [`oxicrypt_module::KatEntry`].
///
/// # Errors
///
/// [`SelfTestFailure`] when an answer differs, the altered signature is not
/// refused as a mismatch, or the module is neither `Operational` nor in
/// `SelfTest` on this thread.
pub fn self_test() -> Result<(), SelfTestFailure> {
    let pk = derive_public_key_guarded(&KAT_D).map_err(|_| SelfTestFailure)?;
    if pk != KAT_PUBLIC_KEY {
        return Err(SelfTestFailure);
    }
    let sig = sign_guarded(&KAT_D, KAT_MSG, &KAT_K).map_err(|_| SelfTestFailure)?;
    if sig != KAT_SIGNATURE {
        return Err(SelfTestFailure);
    }
    let answer = verify_guarded(&KAT_PUBLIC_KEY, KAT_MSG, &KAT_SIGNATURE);
    #[cfg(any(test, feature = "fault-injection"))]
    let answer = crate::seam::self_test_answer(crate::seam::SelfTestSignature::Stored, answer);
    answer.map_err(|_| SelfTestFailure)?;

    // The altered `r` is still in range, so the arithmetic refuses it.
    let mut tampered = KAT_SIGNATURE;
    tampered[0] ^= 0x01;
    let answer = verify_guarded(&KAT_PUBLIC_KEY, KAT_MSG, &tampered);
    #[cfg(any(test, feature = "fault-injection"))]
    let answer = crate::seam::self_test_answer(crate::seam::SelfTestSignature::Altered, answer);
    match answer {
        Err(SignatureError::Mismatch) => Ok(()),
        _ => Err(SelfTestFailure),
    }
}

// ------------------------------------------------------------------
// Tests
// ------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::p256_keygen::tests::{Draws, small};
    use core::cell::Cell;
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

    /// A key for a test of another step than key generation: a generated one,
    /// or the known-answer pair under Miri, for the cost of a generation
    /// under interpretation.
    fn any_key<R: Rbg>(rbg: &mut R) -> EcdsaP256PrivateKey {
        if cfg!(miri) {
            return EcdsaP256PrivateKey {
                d: KAT_D,
                q: KAT_PUBLIC_KEY,
            };
        }
        EcdsaP256PrivateKey::generate(rbg).expect("generate ok")
    }

    /// Under Miri `tests` do not run, for their cost under interpretation.
    fn init_with_tests(tests: &[KatEntry]) -> Result<(), oxicrypt_module::Error> {
        #[cfg(miri)]
        crate::p256_keygen::tests::replace_the_seed_draw();
        let tests = if cfg!(miri) { &[] } else { tests };
        oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, tests)
    }

    /// Brings the module out of `PowerOff` so that a test can call the
    /// functions that refuse until the self-tests have started. A second
    /// call in the same process is a no-op.
    fn start_module() {
        let _ = init_with_tests(&[]);
        assert_eq!(oxicrypt_module::require_self_test_started(), Ok(()));
    }

    #[test]
    fn kat_public_key_matches_rfc6979() {
        start_module();
        let pk = derive_public_key_guarded(&KAT_D).unwrap();
        assert_eq!(pk, KAT_PUBLIC_KEY);
    }

    #[test]
    fn kat_signature_matches_rfc6979() {
        start_module();
        let sig = sign_with_k(&KAT_D, KAT_MSG, &KAT_K).unwrap();
        assert_eq!(sig, KAT_SIGNATURE);
    }

    /// The group order, big-endian.
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];

    /// `N` with its last byte raised by `by`, which carries nothing.
    fn above_n(by: u8) -> [u8; 32] {
        let mut value = N;
        value[31] = value[31].checked_add(by).unwrap();
        value
    }

    #[test]
    fn derive_public_key_refuses_zero_n_and_above() {
        start_module();
        for refused in [[0; 32], N, above_n(1), [0xff; 32]] {
            assert_eq!(derive_public_key(&refused), Err(Error::InvalidInput));
        }
        let mut last = N;
        last[31] -= 1;
        // Not under Miri, where the test of the known public key computes one.
        assert!(cfg!(miri) || derive_public_key(&last).is_ok());
    }

    #[test]
    fn validate_public_key_answers() {
        start_module();
        let flipped = |at: usize, bits: u8| {
            let mut key = KAT_PUBLIC_KEY;
            key[at] ^= bits;
            key
        };
        let mut identity = [0; 65];
        identity[0] = 0x04;
        let mut x_above_p = KAT_PUBLIC_KEY;
        x_above_p[1..33].fill(0xff);
        // The same point, with `y` written as 1 and as `p + 1`.
        let mut y_is_one = [0; 65];
        y_is_one[0] = 0x04;
        y_is_one[1..33].copy_from_slice(&X_WHERE_Y_IS_ONE);
        y_is_one[64] = 1;
        let mut y_above_p = y_is_one;
        y_above_p[33..].copy_from_slice(&P_PLUS_ONE);
        let invalid = Err(Error::InvalidInput);
        for (name, key, answer) in [
            ("valid", KAT_PUBLIC_KEY, Ok(())),
            ("y = 1", y_is_one, Ok(())),
            ("y = p + 1", y_above_p, invalid),
            ("coordinates zero", identity, invalid),
            ("x above p", x_above_p, invalid),
            ("off the curve by x", flipped(32, 1), invalid),
            ("off the curve by y", flipped(64, 1), invalid),
        ] {
            // One valid key under Miri, for the cost of each.
            if cfg!(miri) && name == "valid" {
                continue;
            }
            assert_eq!(validate_public_key(&key), answer, "{name}");
        }
        for bits in 1..=u8::MAX {
            let key = flipped(0, bits);
            assert_eq!(validate_public_key(&key), invalid, "byte {:#x}", key[0]);
        }
    }

    /// The x-coordinate of a point of the curve whose y-coordinate is 1.
    const X_WHERE_Y_IS_ONE: [u8; 32] = [
        0x09, 0xe7, 0x8d, 0x4e, 0xf6, 0x0d, 0x05, 0xf7, 0x50, 0xf6, 0x63, 0x62, 0x09, 0x09, 0x2b,
        0xc4, 0x3c, 0xbd, 0xd6, 0xb4, 0x7e, 0x11, 0xa9, 0xde, 0x20, 0xa9, 0xfe, 0xb2, 0xa5, 0x0b,
        0xb9, 0x6c,
    ];

    /// The field prime plus 1, big-endian.
    const P_PLUS_ONE: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00,
    ];

    std::thread_local! {
        /// The point the last [`scalar_mul`] on this thread computed, and
        /// `None` for the identity.
        pub(super) static LAST_PRODUCT: Cell<Option<[u8; 65]>> = const { Cell::new(None) };
        /// The scalar the last [`scalar_invert`] on this thread computed.
        pub(super) static LAST_INVERSE: Cell<[u8; 32]> = const { Cell::new([0; 32]) };
    }

    /// The two operations the constant-time harness times are the ones their
    /// names say, on an input reduced mod `n`.
    #[test]
    fn timed_operations_compute_on_the_reduced_input() {
        start_module();
        // Each cell starts from a value that no input gives.
        let product = |k: &[u8; 32]| {
            LAST_PRODUCT.set(Some([0; 65]));
            assert_eq!(scalar_mul(k), Ok(()));
            LAST_PRODUCT.get()
        };
        let inverted = |a: &[u8; 32]| {
            LAST_INVERSE.set([0xff; 32]);
            assert_eq!(scalar_invert(a), Ok(()));
            LAST_INVERSE.get()
        };
        let one: [u8; 32] = small(1);
        let largest = Scalar::from_bytes_reduced(&[0xff; 32]).to_bytes();
        // One multiplication under Miri, for the cost of each.
        assert_eq!(product(&N), None);
        if !cfg!(miri) {
            let generator = derive_public_key(&one).unwrap();
            assert_eq!(product(&KAT_D), Some(KAT_PUBLIC_KEY));
            assert_eq!(product(&one), Some(generator));
            assert_eq!(product(&above_n(1)), Some(generator));
            assert_eq!(product(&[0; 32]), None);
            assert_eq!(product(&[0xff; 32]), derive_public_key(&largest).ok());
        }
        for zero in [[0; 32], N] {
            assert_eq!(inverted(&zero), [0; 32]);
        }
        let two: [u8; 32] = small(2);
        for (a, reduced) in [(KAT_D, KAT_D), (above_n(1), one), (above_n(2), two)] {
            let inverse = Scalar::from_bytes(&inverted(&a)).unwrap();
            let a = Scalar::from_bytes(&reduced).unwrap();
            assert_eq!(a.mul(&inverse).to_bytes(), one);
        }
        assert_eq!(inverted(&[0xff; 32]), inverted(&largest));
    }

    #[test]
    fn debug_prints_the_type_name_alone() {
        start_module();
        let key = EcdsaP256PrivateKey {
            d: KAT_D,
            q: KAT_PUBLIC_KEY,
        };
        assert_eq!(std::format!("{key:?}"), "EcdsaP256PrivateKey");
        assert_eq!(std::format!("{key:#?}"), "EcdsaP256PrivateKey");
        assert_eq!(key.private_scalar(), Ok(KAT_D));
    }

    #[test]
    fn sign_with_k_refuses_zero_n_and_above() {
        start_module();
        for refused in [[0; 32], N, above_n(1), [0xff; 32]] {
            assert_eq!(
                sign_with_k(&refused, KAT_MSG, &KAT_K),
                Err(Error::InvalidInput)
            );
            assert_eq!(
                sign_with_k(&KAT_D, KAT_MSG, &refused),
                Err(Error::InvalidInput)
            );
        }
    }

    #[test]
    fn verify_answers() {
        let invalid = Err(SignatureError::Module(Error::InvalidInput));
        let mismatch = Err(SignatureError::Mismatch);
        let with_r = |r: &[u8; 32]| {
            let mut sig = KAT_SIGNATURE;
            sig[..32].copy_from_slice(r);
            sig
        };
        let with_s = |s: &[u8; 32]| {
            let mut sig = KAT_SIGNATURE;
            sig[32..].copy_from_slice(s);
            sig
        };
        let flipped = |at: usize| {
            let mut sig = KAT_SIGNATURE;
            sig[at] ^= 1;
            sig
        };
        let key_flipped = |at: usize, bits: u8| {
            let mut key = KAT_PUBLIC_KEY;
            key[at] ^= bits;
            key
        };

        start_module();
        // With Q = G, s = 1 and r = −e, u1·G + u2·Q = e·G − e·G, which is
        // the identity.
        let mut one = [0; 32];
        one[31] = 1;
        // Under Miri the cases that compute do not run, so neither does this.
        let generator = if cfg!(miri) {
            KAT_PUBLIC_KEY
        } else {
            derive_public_key_guarded(&one).unwrap()
        };
        let minus_e = hash_message_to_scalar(KAT_MSG).unwrap().neg().to_bytes();
        let mut identity = with_r(&minus_e);
        identity[32..].copy_from_slice(&one);

        // Several blocks of SHA-256 and part of one more.
        let long = [0x5a; 300];
        let mut changed = long;
        changed[299] ^= 1;
        let long_signature = if cfg!(miri) {
            KAT_SIGNATURE
        } else {
            sign_guarded(&KAT_D, &long, &KAT_K).unwrap()
        };

        let key = KAT_PUBLIC_KEY;
        let cases = [
            ("valid", key, KAT_MSG, KAT_SIGNATURE, Ok(())),
            (
                "changed message",
                key,
                b"not sample",
                KAT_SIGNATURE,
                mismatch,
            ),
            ("changed r", key, KAT_MSG, flipped(31), mismatch),
            ("changed s", key, KAT_MSG, flipped(63), mismatch),
            ("another key", generator, KAT_MSG, KAT_SIGNATURE, mismatch),
            ("identity result", generator, KAT_MSG, identity, mismatch),
            ("long message", key, &long, long_signature, Ok(())),
            ("long, altered", key, &changed, long_signature, mismatch),
            ("long, cut", key, &long[..299], long_signature, mismatch),
            ("r = 0", key, KAT_MSG, with_r(&[0; 32]), invalid),
            ("s = 0", key, KAT_MSG, with_s(&[0; 32]), invalid),
            ("r = n", key, KAT_MSG, with_r(&N), invalid),
            ("s = n", key, KAT_MSG, with_s(&N), invalid),
            ("r above n", key, KAT_MSG, with_r(&[0xff; 32]), invalid),
            ("s above n", key, KAT_MSG, with_s(&[0xff; 32]), invalid),
            (
                "off-curve key",
                key_flipped(64, 1),
                KAT_MSG,
                KAT_SIGNATURE,
                invalid,
            ),
            (
                "wrong first byte",
                key_flipped(0, 6),
                KAT_MSG,
                KAT_SIGNATURE,
                invalid,
            ),
        ];
        assert_eq!(cases.len(), 17);
        for (name, key, msg, sig, answer) in &cases {
            // The refusals of 0 and of a key alone under Miri, by the service,
            // for the cost of the arithmetic and of the key's validation.
            if cfg!(miri) {
                if *answer == invalid && !name.ends_with('n') {
                    assert_eq!(verify(key, msg, sig), *answer, "{name}");
                }
                continue;
            }
            assert_eq!(verify(key, msg, sig), *answer, "{name}");
            assert_eq!(verify_internal(key, msg, sig), *answer, "{name}, internal");
        }
    }

    #[test]
    fn self_test_passes() {
        start_module();
        self_test().unwrap();
    }

    /// The self-test fails when the stored signature is refused, and when the
    /// altered one gets any answer but a mismatch.
    #[test]
    fn self_test_needs_both_answers() {
        use crate::seam::{SelfTestSignature, answer_in_self_test, disarm, fail_self_test};
        start_module();
        for (signature, answer) in [
            (SelfTestSignature::Stored, Err(SignatureError::Mismatch)),
            (SelfTestSignature::Altered, Ok(())),
            (
                SelfTestSignature::Altered,
                Err(SignatureError::Module(Error::InvalidInput)),
            ),
        ] {
            answer_in_self_test(signature, answer);
            assert_eq!(self_test(), Err(SelfTestFailure), "{answer:?}");
            assert_eq!(self_test(), Ok(()), "the switch is cleared");
        }
        fail_self_test();
        disarm();
        assert_eq!(self_test(), Ok(()));
    }

    /// Each entry of `KATS` names its own curve and computes on the points of
    /// that one alone.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn each_known_answer_test_is_of_its_own_curve() {
        use crate::wipe::{WipedLimbs, wiped};
        let used = || [WipedLimbs::Point, WipedLimbs::Point384].map(|p| wiped(p) > 0);
        assert_eq!(crate::KATS.len(), 2);
        for (entry, curve, expected) in [
            (0, "ECDSA-P256 KAT ", [true, false]),
            (1, "ECDSA-P384 KAT ", [false, true]),
        ] {
            assert!(crate::KATS[entry].name.starts_with(curve), "entry {entry}");
            // The counters are the thread's.
            let on_new_thread = std::thread::spawn(move || {
                start_module();
                assert_eq!((crate::KATS[entry].run)(), Ok(()));
                used()
            });
            assert_eq!(on_new_thread.join().unwrap(), expected, "entry {entry}");
        }
    }

    #[test]
    fn public_api_gated_on_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        // Under Miri the two known-answer tests make these calls, or the ones
        // behind them.
        if !cfg!(miri) {
            let pk = derive_public_key(&KAT_D).expect("module operational");
            assert_eq!(pk, KAT_PUBLIC_KEY);
            let sig = sign_with_k(&KAT_D, KAT_MSG, &KAT_K).expect("sign ok");
            assert_eq!(sig, KAT_SIGNATURE);
        }
        assert_eq!(verify(&KAT_PUBLIC_KEY, KAT_MSG, &KAT_SIGNATURE), Ok(()));
    }

    // --------------------------------------------------------------
    // DRBG-backed keygen + PCT + random-k sign
    // --------------------------------------------------------------

    fn pct_drbg(personalization: &[u8]) -> oxicrypt_drbg::HmacDrbgSha256 {
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(personalization)
            .expect("drbg instantiates");
        drbg
    }

    /// Two consecutive 32-byte generate calls, with no additional
    /// input, of HMAC_DRBG-SHA-256 (SP 800-90A Rev. 1 §10.1.2): the
    /// scalar `d` keygen draws, then the nonce `k` its pairwise
    /// consistency test draws. The instance is instantiated from the
    /// ASCII bytes of `oxicrypt-r7-ecdsa-entropy-input` (31 bytes)
    /// joined to `oxicrypt-r7-ecdsa-nonce` (23 bytes), split into a
    /// 32-byte entropy input (the first 32 bytes of the joined string)
    /// and a 22-byte nonce (the remaining bytes), with personalization
    /// string `r7-keygen-pinned`. The split leaves the seed material,
    /// `entropy || nonce || personalization`, equal to the three
    /// strings concatenated in that order, so any SP 800-90A
    /// HMAC_DRBG-SHA-256 implementation seeded with that string and
    /// asked for two 32-byte outputs regenerates the 64 bytes.
    static PINNED_KEYGEN_STREAM: [u8; 64] = [
        0x7a, 0xcd, 0x58, 0x6a, 0x22, 0x6d, 0x77, 0x61, 0xac, 0x38, 0xad, 0x16, 0x0b, 0xce, 0x29,
        0xfd, 0xe8, 0xb0, 0xdd, 0xf5, 0x99, 0x47, 0xb6, 0x97, 0x92, 0xe8, 0xf6, 0xd9, 0x1f, 0x74,
        0xee, 0xe0, 0xc7, 0xba, 0x2c, 0x73, 0x93, 0x95, 0x4a, 0x04, 0xdb, 0x10, 0x00, 0xcd, 0x67,
        0xf2, 0xe3, 0xa8, 0x9d, 0xe3, 0x2e, 0x9e, 0x85, 0x4e, 0x6a, 0xff, 0xa6, 0x50, 0xbc, 0x2a,
        0x9f, 0xac, 0xd7, 0x63,
    ];

    #[test]
    fn rbg_at_128_bits_meets_the_p256_strength() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::CtrDrbgAes128::new();
        drbg.instantiate_from_module(b"p256-ctr128")
            .expect("drbg instantiates");
        let sk = any_key(&mut drbg);
        let sig = sk.sign_sha256(&mut drbg, b"p256 ctr128").expect("sign ok");
        // Not verified under Miri, where `public_api_gated_on_operational`
        // verifies.
        if cfg!(miri) {
            return;
        }
        assert_eq!(
            verify(&sk.public_key().unwrap(), b"p256 ctr128", &sig),
            Ok(())
        );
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
    fn rbg_below_128_bits_is_refused_by_every_drawing_entry_before_drawing() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::CtrDrbgAes128::new();
        drbg.instantiate_from_module(b"p256-refusal")
            .expect("drbg instantiates");
        let sk = any_key(&mut drbg);
        let drew = Error::Rbg(oxicrypt_module::RbgError::Uninstantiated);
        for (bits, expected, calls) in [(127, Error::RbgTooWeak, 0), (128, drew, 1)] {
            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(
                EcdsaP256PrivateKey::generate(&mut rbg).err(),
                Some(expected)
            );
            assert_eq!(rbg.calls, calls, "generate at {bits} bits");

            // Not under Miri, for the cost of a public key.
            if !cfg!(miri) {
                let mut rbg = ReportsStrength { bits, calls: 0 };
                assert_eq!(
                    EcdsaP256PrivateKey::from_bytes(&mut rbg, &KAT_D).err(),
                    Some(expected)
                );
                assert_eq!(rbg.calls, calls, "from_bytes at {bits} bits");
            }

            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(sk.sign_sha256(&mut rbg, b"p256 refusal"), Err(expected));
            assert_eq!(rbg.calls, calls, "sign_sha256 at {bits} bits");
        }
    }

    #[test]
    fn a_rejected_nonce_sampler_leaves_the_module_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let rejected = Error::Rbg(oxicrypt_module::RbgError::OutputRejected);

        // The first draw makes `d`; the nonce of the pairwise consistency
        // test gets the 64 rejected ones.
        let mut rbg = Draws {
            draws: &[small(4), [0xff; PRIVATE_KEY_LEN]],
            calls: 0,
        };
        assert_eq!(
            EcdsaP256PrivateKey::generate(&mut rbg).err(),
            Some(rejected)
        );
        assert_eq!(rbg.calls, 65);
        assert!(oxicrypt_module::is_operational());

        let mut drbg = pct_drbg(b"p256-rejected-nonce");
        let sk = any_key(&mut drbg);
        let mut rbg = Draws {
            draws: &[[0xff; PRIVATE_KEY_LEN]],
            calls: 0,
        };
        assert_eq!(sk.sign_sha256(&mut rbg, b"p256 rejected"), Err(rejected));
        assert_eq!(rbg.calls, 64);
        assert!(oxicrypt_module::is_operational());
    }

    #[test]
    fn keygen_output_is_pinned_for_a_fixed_stream() {
        // `EXPECTED_D` is the first 32 bytes of the stream plus one, and
        // `EXPECTED_Q` is `d · G` as OpenSSL computes it. They fail when
        // key generation draws in another order, which a check that holds
        // for every valid pair does not see.
        const EXPECTED_D: [u8; PRIVATE_KEY_LEN] = [
            0x7a, 0xcd, 0x58, 0x6a, 0x22, 0x6d, 0x77, 0x61, 0xac, 0x38, 0xad, 0x16, 0x0b, 0xce,
            0x29, 0xfd, 0xe8, 0xb0, 0xdd, 0xf5, 0x99, 0x47, 0xb6, 0x97, 0x92, 0xe8, 0xf6, 0xd9,
            0x1f, 0x74, 0xee, 0xe1,
        ];
        const EXPECTED_Q: [u8; PUBLIC_KEY_LEN] = [
            0x04, 0x36, 0xaa, 0x11, 0x32, 0xaa, 0x54, 0x05, 0x70, 0x04, 0x6b, 0x07, 0xe8, 0xf1,
            0x57, 0x1d, 0x69, 0x42, 0x1b, 0x7d, 0x7e, 0xb2, 0x8d, 0x16, 0x82, 0xf5, 0x9d, 0x32,
            0xda, 0x10, 0x31, 0xa1, 0x15, 0xfb, 0xb0, 0xc0, 0xbc, 0xf8, 0x47, 0x49, 0xae, 0x5b,
            0xbf, 0xc3, 0xa3, 0x6c, 0xc0, 0xa7, 0xfd, 0x47, 0xb2, 0x9e, 0x11, 0x7a, 0xe2, 0x0f,
            0x60, 0x64, 0x2e, 0xe8, 0x42, 0xe2, 0xf2, 0x28, 0xf6,
        ];

        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::testing::FixedStream::new(&PINNED_KEYGEN_STREAM, 256);
        let sk = EcdsaP256PrivateKey::generate(&mut drbg).expect("generate ok");

        let drawn = sk.private_scalar().unwrap();
        assert_eq!(drawn, EXPECTED_D, "keygen d drift");
        assert_eq!(sk.public_key().unwrap(), EXPECTED_Q, "keygen Q drift");

        let d = Scalar::from_bytes(&drawn).expect("scalar in range");
        assert_eq!(d.is_zero(), 0);
        // The key is not derived again under Miri, for the cost of a
        // multiplication.
        if cfg!(miri) {
            return;
        }
        let pk_rederived = derive_public_key_guarded(&drawn).expect("rederive ok");
        assert_eq!(sk.public_key().unwrap(), pk_rederived);
    }

    #[test]
    fn generate_then_sign_and_verify_roundtrips() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"roundtrip");
        let sk = EcdsaP256PrivateKey::generate(&mut drbg).expect("generate ok");
        let msg = b"oxicrypt: random-k sign and verify";
        let sig = sk.sign_sha256(&mut drbg, msg).expect("sign ok");
        assert_eq!(verify(&sk.public_key().unwrap(), msg, &sig), Ok(()));
    }

    #[test]
    fn sign_sha256_randomizes_across_calls() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"randomises");
        let sk = any_key(&mut drbg);
        let msg = b"oxicrypt: drbg must randomise k per call";
        let sig1 = sk.sign_sha256(&mut drbg, msg).expect("sign #1");
        let sig2 = sk.sign_sha256(&mut drbg, msg).expect("sign #2");
        assert_ne!(sig1, sig2, "DRBG-backed sigs must differ on fresh k");
        // Not verified under Miri, where `public_api_gated_on_operational`
        // verifies.
        if cfg!(miri) {
            return;
        }
        assert_eq!(verify(&sk.public_key().unwrap(), msg, &sig1), Ok(()));
        assert_eq!(verify(&sk.public_key().unwrap(), msg, &sig2), Ok(()));
    }

    #[test]
    fn from_bytes_of_the_kat_scalar_derives_its_public_key_and_signs() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"from-bytes");
        let sk = EcdsaP256PrivateKey::from_bytes(&mut drbg, &KAT_D).expect("from_bytes + PCT");
        assert_eq!(sk.public_key().unwrap(), KAT_PUBLIC_KEY);

        let sig = sk
            .sign_sha256(&mut drbg, b"probe-message")
            .expect("sign ok");
        assert_eq!(
            verify(&sk.public_key().unwrap(), b"probe-message", &sig),
            Ok(())
        );
    }

    #[test]
    fn from_bytes_rejects_zero_scalar() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"reject-zero");
        let zero = [0u8; PRIVATE_KEY_LEN];
        match EcdsaP256PrivateKey::from_bytes(&mut drbg, &zero) {
            Err(Error::InvalidInput) => {}
            Err(e) => panic!("wrong error: {e:?}"),
            Ok(_) => panic!("zero scalar must be rejected"),
        }
    }

    #[test]
    fn from_bytes_rejects_scalar_equal_to_n() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"reject-n");
        match EcdsaP256PrivateKey::from_bytes(&mut drbg, &N) {
            Err(Error::InvalidInput) => {}
            Err(e) => panic!("wrong error: {e:?}"),
            Ok(_) => panic!("scalar == n must be rejected"),
        }
    }

    #[test]
    fn pairwise_consistency_rejects_a_foreign_public_key() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"pct-tampered");
        let honest = EcdsaP256PrivateKey::generate(&mut drbg).expect("honest generate ok");
        let decoy = EcdsaP256PrivateKey::generate(&mut drbg).expect("decoy generate ok");

        // Built through the raw struct, which skips the constructors'
        // test, so that the test itself is what rejects the pair.
        let forged = EcdsaP256PrivateKey {
            d: honest.private_scalar().unwrap(),
            q: decoy.public_key().unwrap(),
        };
        assert_eq!(
            forged.pairwise_consistency(&mut drbg),
            Ok(false),
            "PCT must reject an inconsistent (d, Q) handle"
        );
        assert_eq!(honest.pairwise_consistency(&mut drbg), Ok(true));
    }

    #[test]
    fn sample_scalar_produces_in_range_values() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p256-sha256",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"sampler-range");
        for _ in 0..32 {
            let bytes = crate::p256_keygen::sample_scalar_internal(&mut drbg)
                .expect("sampler must succeed");
            let s = Scalar::from_bytes(&bytes).expect("scalar in range");
            assert_eq!(s.is_zero(), 0);
        }
    }
}
