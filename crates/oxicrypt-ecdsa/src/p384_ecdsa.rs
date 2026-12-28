//! ECDSA with P-384 and SHA-384 per FIPS 186-5 §6.4.
//!
//! The entry points:
//!
//!   * [`EcdsaP384PrivateKey`] — a private key that the module generates
//!     or imports, and signing with it.
//!   * [`verify`] — verify an `(r, s)` signature against a public key
//!     per FIPS 186-5 §6.4.2.
//!   * [`derive_public_key`] — given a 48-byte private scalar `d`,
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
//! self-tests.
//!
//! # Testing interfaces
//!
//! `sign_with_k`, `verify_internal`, `validate_public_key`, `scalar_mul`,
//! `scalar_invert` and `EcdsaP384PrivateKey::private_scalar` exist only with
//! the `testing-interfaces` feature, for ACVP and the constant-time harness.
//! None is an approved service. Without the feature none of the six
//! compiles, and each block below is a `compile_fail` test; with the feature
//! on, as a workspace build that includes the ACVP harness has it, each
//! block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p384_ecdsa::sign_with_k(&[1; 48], b"message", &[2; 48]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p384_ecdsa::verify_internal(&[4; 97], b"message", &[1; 96]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p384_ecdsa::validate_public_key(&[4; 97]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p384_ecdsa::scalar_mul(&[1; 48]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::p384_ecdsa::scalar_invert(&[1; 48]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! fn read(key: &oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey) {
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
use oxicrypt_sha::sha384::Sha384;

use crate::SignatureError;
use crate::p384_field::Fp384;
use crate::p384_keygen::{generate_p384_internal, sample_scalar_internal};
use crate::p384_point::Point384;
use crate::p384_scalar::Scalar384;

/// Length of a P-384 private-key scalar in bytes.
pub const PRIVATE_KEY_LEN: usize = 48;
/// Length of an uncompressed SEC1 public-key encoding
/// (`0x04 || X || Y`).
pub const PUBLIC_KEY_LEN: usize = 97;
/// Length of a serialized ECDSA signature `r || s`.
pub const SIGNATURE_LEN: usize = 96;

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
    let mut d = Scalar384::ZERO;
    Scalar384::from_bytes_into(d_bytes, &mut d)?;
    if d.is_zero() == 1 {
        return None;
    }
    let mut q = Point384::identity();
    Point384::generator().mul_into(&d, &mut q);
    encode_public_key(&q)
}

/// Sign `msg` under private key `d_bytes` using the explicitly
/// provided per-message secret `k_bytes`.
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
fn sign_guarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; PRIVATE_KEY_LEN],
) -> Result<[u8; SIGNATURE_LEN], Error> {
    require_self_test_started()?;
    sign_unguarded(d_bytes, msg, k_bytes)?.ok_or(Error::InvalidInput)
}

/// Body of [`sign_guarded`], run once its guard has passed.
fn sign_unguarded(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; PRIVATE_KEY_LEN],
) -> Result<Option<[u8; SIGNATURE_LEN]>, Error> {
    // Every secret value computed from `d` or `k` is written in place, so
    // that no move leaves a copy of it behind. `r` is public.
    let mut d = Scalar384::ZERO;
    if Scalar384::from_bytes_into(d_bytes, &mut d).is_none() || d.is_zero() == 1 {
        return Ok(None);
    }
    let mut k = Scalar384::ZERO;
    if Scalar384::from_bytes_into(k_bytes, &mut k).is_none() || k.is_zero() == 1 {
        return Ok(None);
    }

    // FIPS 186-5 §6.4.1: e from SHA-384(msg), r = x(k·G) mod n,
    // s = k⁻¹(e + r·d) mod n.
    let e = hash_message_to_scalar(msg)?;

    let mut big_r = Point384::identity();
    Point384::generator().mul_into(&k, &mut big_r);
    let mut x1 = Fp384::ZERO;
    let mut y1 = Fp384::ZERO;
    if big_r.to_affine_into(&mut x1, &mut y1).is_none() {
        return Ok(None);
    }
    let x1_bytes = x1.to_bytes();
    let r = Scalar384::from_bytes_reduced(&x1_bytes);
    if r.is_zero() == 1 {
        return Ok(None);
    }

    let mut k_inv = Scalar384::ZERO;
    k.invert_into(&mut k_inv);
    let mut rd = Scalar384::ZERO;
    r.mul_into(&d, &mut rd);
    let mut sum = Scalar384::ZERO;
    e.add_into(&rd, &mut sum);
    let mut s = Scalar384::ZERO;
    k_inv.mul_into(&sum, &mut s);
    if s.is_zero() == 1 {
        return Ok(None);
    }

    let mut sig = [0u8; SIGNATURE_LEN];
    sig[..48].copy_from_slice(&r.to_bytes());
    sig[48..].copy_from_slice(&s.to_bytes());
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
    let q = decode_public_key(pk_bytes).ok_or(Error::InvalidInput)?;

    let mut r_bytes = [0u8; 48];
    let mut s_bytes = [0u8; 48];
    r_bytes.copy_from_slice(&sig[..48]);
    s_bytes.copy_from_slice(&sig[48..]);
    let r = Scalar384::from_bytes(&r_bytes).ok_or(Error::InvalidInput)?;
    let s = Scalar384::from_bytes(&s_bytes).ok_or(Error::InvalidInput)?;
    if r.is_zero() == 1 || s.is_zero() == 1 {
        return Err(Error::InvalidInput.into());
    }

    let e = hash_message_to_scalar(msg)?;

    let w = s.invert();
    let u1 = e.mul(&w);
    let u2 = r.mul(&w);

    let p1 = Point384::generator().mul(&u1);
    let p2 = q.mul(&u2);
    let sum = point_add(p1, &p2);
    let (x1, _y1) = sum.to_affine().ok_or(SignatureError::Mismatch)?;

    let x1_bytes = x1.to_bytes();
    let x1_mod_n = Scalar384::from_bytes_reduced(&x1_bytes);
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
/// or `r` or `s` is zero.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn sign_with_k(
    d_bytes: &[u8; PRIVATE_KEY_LEN],
    msg: &[u8],
    k_bytes: &[u8; PRIVATE_KEY_LEN],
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
fn base_point_multiple(k_bytes: &[u8; PRIVATE_KEY_LEN]) -> Point384 {
    Point384::generator().mul(&Scalar384::from_bytes_reduced(k_bytes))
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
fn inverse(a_bytes: &[u8; PRIVATE_KEY_LEN]) -> Scalar384 {
    Scalar384::from_bytes_reduced(a_bytes).invert()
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
/// does not admit P-384 key generation; [`Error::InvalidInput`] if `d` is
/// not in `[1, n-1]`.
pub fn derive_public_key(d_bytes: &[u8; PRIVATE_KEY_LEN]) -> Result<[u8; PUBLIC_KEY_LEN], Error> {
    require_operational()?;
    require_allowed(Service::EcdsaP384Keygen)?;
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
///   key fails validation, or `r` or `s` is outside `[1, n-1]`.
/// - [`SignatureError::Mismatch`] when the signature does not verify.
pub fn verify(
    pk_bytes: &[u8; PUBLIC_KEY_LEN],
    msg: &[u8],
    sig: &[u8; SIGNATURE_LEN],
) -> Result<(), SignatureError> {
    require_operational()?;
    require_allowed(Service::EcdsaP384Verify)?;
    let held = verify_unchecked(pk_bytes, msg, sig);
    crate::verification_held();
    require_operational_for_output()?;
    held
}

// ------------------------------------------------------------------
// Helpers
// ------------------------------------------------------------------

/// Hash `msg` with SHA-384 and reduce the 48-byte digest mod `n`. The
/// digest and `n` are both 384 bits long, so FIPS 186-5 §6.4.1 step 2a
/// truncates nothing.
fn hash_message_to_scalar(msg: &[u8]) -> Result<Scalar384, Error> {
    let mut h = Sha384::new_internal()?;
    h.update(msg);
    let digest = h.finalize()?;
    Ok(Scalar384::from_bytes_reduced(&digest))
}

/// Encode a Jacobian point as uncompressed SEC1 `0x04 || X || Y`.
fn encode_public_key(q: &Point384) -> Option<[u8; PUBLIC_KEY_LEN]> {
    let mut ax = Fp384::ZERO;
    let mut ay = Fp384::ZERO;
    q.to_affine_into(&mut ax, &mut ay)?;
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out[0] = 0x04;
    out[1..49].copy_from_slice(&ax.to_bytes());
    out[49..97].copy_from_slice(&ay.to_bytes());
    Some(out)
}

/// Decode an uncompressed SEC1 public key with SP 800-56Ar3
/// §5.6.2.3.3 public-key validation.
fn decode_public_key(pk_bytes: &[u8; PUBLIC_KEY_LEN]) -> Option<Point384> {
    Point384::from_sec1_uncompressed_validated(pk_bytes)
}

/// The sum of two points, for public operands: it branches on the identity,
/// and so does [`Point384::add_mixed`], which it calls with `p2` in affine
/// form.
fn point_add(p1: Point384, p2: &Point384) -> Point384 {
    let Some((ax, ay)) = p2.to_affine() else {
        return p1;
    };
    p1.add_mixed(&ax, &ay)
}

// ------------------------------------------------------------------
// EcdsaP384PrivateKey handle
// ------------------------------------------------------------------

/// Fixed probe message for the IG 10.3.A pairwise consistency test.
const PCT_PROBE_MSG: &[u8] = b"oxicrypt-ecdsa-p384-pct";

/// The `reason` of a pairwise consistency failure in key generation.
const PCT_REASON: &str = "ECDSA P-384 pairwise consistency";

/// A P-384 ECDSA private key handle that has passed an IG 10.3.A
/// pairwise consistency test at construction time.
///
/// A failure of the test in [`Self::generate`] puts the module in its
/// error state and produces no handle.
///
/// Without the `testing-interfaces` feature it has no accessor for `d`.
/// `Debug` prints the type name alone, and it is neither `Copy` nor `Clone`.
pub struct EcdsaP384PrivateKey {
    d: [u8; PRIVATE_KEY_LEN],
    q: [u8; PUBLIC_KEY_LEN],
}

crate::wipe::assert_not_implemented!(
    EcdsaP384PrivateKey: Clone, PartialEq, Eq, core::hash::Hash, core::fmt::Display,
    core::ops::Deref, AsRef<[u8]>,
);

impl core::fmt::Debug for EcdsaP384PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdsaP384PrivateKey")
    }
}

impl EcdsaP384PrivateKey {
    /// Import a private key from its 48-byte scalar representation,
    /// derive the public key, and run the IG 10.3.A PCT, whose nonce
    /// is drawn from `drbg`, a random bit generator implementing
    /// [`Rbg`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the module is not
    /// operational, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-384 key generation, [`Error::RbgTooWeak`] before any
    /// draw if `drbg` reports less than
    /// [`crate::p384_keygen::RBG_STRENGTH_BITS`],
    /// [`Error::Rbg`] if it produces no output, or 64 outputs in a row
    /// that the sampler of the nonce rejects, or
    /// [`Error::InvalidInput`] if `d` is out of range or the PCT fails.
    pub fn from_bytes<R: Rbg>(
        drbg: &mut R,
        d_bytes: &[u8; PRIVATE_KEY_LEN],
    ) -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::EcdsaP384Keygen)?;
        Self::from_bytes_internal(drbg, d_bytes)
    }

    /// Generate a fresh P-384 private key via FIPS 186-5 §A.2.2 from
    /// `drbg`, a random bit generator implementing [`Rbg`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the module is not
    /// operational, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-384 key generation, [`Error::RbgTooWeak`] before any
    /// draw if `drbg` reports less than
    /// [`crate::p384_keygen::RBG_STRENGTH_BITS`],
    /// [`Error::Rbg`] if it produces no output, or 64 outputs in a row
    /// that the sampler rejects, or [`Error::ConditionalTestFailed`]
    /// with the reason `ECDSA P-384 pairwise consistency` if the pairwise
    /// consistency test fails (ISO/IEC 19790 §7.10.3.3, FIPS 140-3
    /// IG 10.3.A). On that failure the pair is zeroized (unproven: no
    /// test observes the cleared memory) and the module enters its error
    /// state, after which every service returns [`Error::NotOperational`].
    pub fn generate<R: Rbg>(drbg: &mut R) -> Result<Self, Error> {
        let corrupt = crate::take_corrupt_next_pk();
        require_operational()?;
        require_allowed(Service::EcdsaP384Keygen)?;
        Self::generate_internal(drbg, corrupt)
    }

    /// Sign `msg` with SHA-384, sampling a fresh nonce from `drbg`, a
    /// random bit generator implementing [`Rbg`]. The buffer of each nonce is
    /// zeroized after its use, on every exit (unproven: no test observes the
    /// cleared memory). Copies of the nonce that the compiler makes on the
    /// stack are not zeroized.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] if the module is not
    /// operational, [`Error::AlgorithmRestricted`] when the active profile
    /// does not admit P-384 signing, [`Error::RbgTooWeak`] before any draw if
    /// `drbg` reports less than [`crate::p384_keygen::RBG_STRENGTH_BITS`],
    /// [`Error::Rbg`] if it produces no output, or 64 outputs in a row
    /// that the sampler rejects, or [`Error::InvalidInput`] if no `k`
    /// within the retry cap gives a non-zero `r` and `s`.
    pub fn sign_sha384<R: Rbg>(
        &self,
        drbg: &mut R,
        msg: &[u8],
    ) -> Result<[u8; SIGNATURE_LEN], Error> {
        require_operational()?;
        require_allowed(Service::EcdsaP384Sign)?;
        self.sign_sha384_internal(drbg, msg)
    }

    /// Return the uncompressed SEC1 public key.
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

    // -- internal helpers --

    fn from_bytes_internal<R: Rbg>(
        drbg: &mut R,
        d_bytes: &[u8; PRIVATE_KEY_LEN],
    ) -> Result<Self, Error> {
        let pk = derive_public_key_guarded(d_bytes)?;
        let handle = EcdsaP384PrivateKey { d: *d_bytes, q: pk };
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
        let (mut d, q) = generate_p384_internal(drbg)?;
        #[cfg_attr(not(any(test, feature = "fault-injection")), allow(unused_mut))]
        let mut handle = EcdsaP384PrivateKey { d, q };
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

    fn sign_sha384_internal<R: Rbg>(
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
                Err(Error::InvalidInput) => {}
                Err(e) => return Err(e),
            }
        }
        Err(Error::InvalidInput)
    }
}

impl Drop for EcdsaP384PrivateKey {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.d);
    }
}

const MAX_SIGN_RETRIES: usize = 8;

// ------------------------------------------------------------------
// Power-up known-answer test
// ------------------------------------------------------------------

const KAT_D: [u8; 48] = [
    0x0b, 0x6b, 0x19, 0xcd, 0x8e, 0x8a, 0x8b, 0x6c, 0x3a, 0xc6, 0xf3, 0xa7, 0xde, 0x1a, 0x2c, 0x5b,
    0xfa, 0x74, 0x16, 0x8e, 0xc5, 0xd5, 0x93, 0x05, 0xd9, 0xe1, 0xe7, 0xb4, 0x1b, 0x7b, 0x0a, 0xce,
    0x4f, 0xa0, 0xac, 0x7c, 0x4d, 0x84, 0xea, 0xe4, 0x48, 0x49, 0xed, 0x9d, 0x9e, 0x32, 0xd0, 0xa1,
];

/// KAT per-message secret `k`.
const KAT_K: [u8; 48] = [
    0x7a, 0x1a, 0x7e, 0x52, 0x79, 0x7f, 0xc8, 0xca, 0xaa, 0x43, 0x5d, 0x2a, 0x4d, 0xac, 0xe3, 0x91,
    0x58, 0x50, 0x4b, 0xf2, 0x04, 0xfb, 0xe1, 0x9f, 0x14, 0xdb, 0xb4, 0x27, 0xfa, 0xee, 0x50, 0xae,
    0x6a, 0xdf, 0xcf, 0x86, 0x2c, 0x1a, 0xc2, 0xf3, 0xc2, 0xc5, 0xa0, 0xbf, 0x3d, 0x53, 0xd0, 0x67,
];

const KAT_MSG: &[u8] = b"sample";

/// Expected uncompressed SEC1 public key for [`KAT_D`].
const KAT_PUBLIC_KEY: [u8; 97] = [
    0x04, // Qx
    0xb8, 0x72, 0x25, 0x2d, 0x38, 0x0c, 0x0d, 0xaf, 0x3c, 0xe4, 0x23, 0xdf, 0x1e, 0x0c, 0x4a, 0x47,
    0xd3, 0x92, 0x17, 0x82, 0xd7, 0x8b, 0x5f, 0x9c, 0xf0, 0x9e, 0xd7, 0x05, 0x30, 0xdc, 0x34, 0x2e,
    0x05, 0x09, 0x2a, 0xeb, 0x08, 0xe8, 0x5f, 0x37, 0xa3, 0x4b, 0x64, 0xf1, 0x8a, 0xac, 0x3b, 0xb1,
    // Qy
    0xce, 0x3d, 0xba, 0x74, 0x03, 0x4d, 0xdf, 0xea, 0xea, 0x4f, 0xe7, 0x91, 0xa2, 0xf4, 0xca, 0xb7,
    0x4e, 0x2f, 0x9f, 0x07, 0xeb, 0xb8, 0x74, 0x8e, 0x8a, 0x47, 0xbc, 0xef, 0xb2, 0xaa, 0x1f, 0x24,
    0x5f, 0xc8, 0xad, 0xf0, 0x2f, 0x79, 0x3d, 0x44, 0xc6, 0x9d, 0x43, 0x6a, 0xc2, 0x16, 0xa7, 0xa8,
];

/// Expected signature `r || s`.
const KAT_SIGNATURE: [u8; 96] = [
    // r
    0xf6, 0x4c, 0x88, 0x75, 0x60, 0xb7, 0xb0, 0x6e, 0x5b, 0xd3, 0xc3, 0x0c, 0x2f, 0x82, 0xa3, 0xae,
    0x01, 0xeb, 0x6d, 0x0a, 0xcf, 0x0b, 0x6a, 0xfc, 0x76, 0x20, 0x8c, 0x59, 0x9c, 0xb1, 0x0f, 0xfc,
    0xbb, 0x8c, 0x50, 0xc1, 0x7e, 0x80, 0xa7, 0xfc, 0x25, 0xd3, 0x7f, 0xf9, 0x5a, 0x4e, 0xe7, 0x7d,
    // s
    0x50, 0x96, 0x3c, 0xe4, 0xa0, 0x59, 0xfc, 0xb7, 0x91, 0xdf, 0xa2, 0xf7, 0xbc, 0xc7, 0x60, 0x20,
    0x99, 0x55, 0x53, 0x55, 0xa8, 0x10, 0xbc, 0x5e, 0xad, 0x16, 0x43, 0x66, 0xee, 0x54, 0x3c, 0xd2,
    0xbf, 0xc1, 0x8d, 0x02, 0x67, 0xde, 0xac, 0x98, 0xfb, 0xd9, 0x03, 0xe1, 0x9d, 0x23, 0x4f, 0x39,
];

/// Power-up known-answer test for ECDSA P-384 / SHA-384.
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
    fn any_key<R: Rbg>(rbg: &mut R) -> EcdsaP384PrivateKey {
        if cfg!(miri) {
            return EcdsaP384PrivateKey {
                d: KAT_D,
                q: KAT_PUBLIC_KEY,
            };
        }
        EcdsaP384PrivateKey::generate(rbg).expect("generate ok")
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
    fn kat_public_key_matches() {
        start_module();
        let pk = derive_public_key_guarded(&KAT_D).unwrap();
        assert_eq!(pk, KAT_PUBLIC_KEY);
    }

    #[test]
    fn kat_signature_matches() {
        start_module();
        let sig = sign_with_k(&KAT_D, KAT_MSG, &KAT_K).unwrap();
        assert_eq!(sig, KAT_SIGNATURE);
    }

    /// The group order, big-endian.
    const N: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37,
        0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc,
        0xc5, 0x29, 0x73,
    ];

    /// `N` with its last byte raised by `by`, which carries nothing.
    fn above_n(by: u8) -> [u8; 48] {
        let mut value = N;
        value[47] = value[47].checked_add(by).unwrap();
        value
    }

    #[test]
    fn derive_public_key_refuses_zero_n_and_above() {
        start_module();
        for refused in [[0; 48], N, above_n(1), [0xff; 48]] {
            assert_eq!(derive_public_key(&refused), Err(Error::InvalidInput));
        }
        let mut last = N;
        last[47] -= 1;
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
        let mut identity = [0; 97];
        identity[0] = 0x04;
        let mut x_above_p = KAT_PUBLIC_KEY;
        x_above_p[1..49].fill(0xff);
        // The same point, with `y` written as 1 and as `p + 1`.
        let mut y_is_one = [0; 97];
        y_is_one[0] = 0x04;
        y_is_one[1..49].copy_from_slice(&X_WHERE_Y_IS_ONE);
        y_is_one[96] = 1;
        let mut y_above_p = y_is_one;
        y_above_p[49..].copy_from_slice(&P_PLUS_ONE);
        let invalid = Err(Error::InvalidInput);
        for (name, key, answer) in [
            ("valid", KAT_PUBLIC_KEY, Ok(())),
            ("y = 1", y_is_one, Ok(())),
            ("y = p + 1", y_above_p, invalid),
            ("coordinates zero", identity, invalid),
            ("x above p", x_above_p, invalid),
            ("off the curve by x", flipped(48, 1), invalid),
            ("off the curve by y", flipped(96, 1), invalid),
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
    const X_WHERE_Y_IS_ONE: [u8; 48] = [
        0x22, 0x61, 0xb2, 0xbf, 0x60, 0x5c, 0x22, 0xf2, 0xf3, 0xae, 0xf6, 0x33, 0x87, 0x19, 0xb2,
        0xc4, 0x86, 0x38, 0x8a, 0xd5, 0x24, 0x07, 0x19, 0xa5, 0x25, 0x73, 0x15, 0x96, 0x9e, 0xf0,
        0x1b, 0xa2, 0x7f, 0x0a, 0x10, 0x4c, 0x89, 0x70, 0x47, 0x73, 0xa8, 0x1f, 0xda, 0xbe, 0xe6,
        0xab, 0x5c, 0x78,
    ];

    /// The field prime plus 1, big-endian.
    const P_PLUS_ONE: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00,
    ];

    std::thread_local! {
        /// The point the last [`scalar_mul`] on this thread computed, and
        /// `None` for the identity.
        pub(super) static LAST_PRODUCT: Cell<Option<[u8; 97]>> = const { Cell::new(None) };
        /// The scalar the last [`scalar_invert`] on this thread computed.
        pub(super) static LAST_INVERSE: Cell<[u8; 48]> = const { Cell::new([0; 48]) };
    }

    /// The two operations the constant-time harness times are the ones their
    /// names say, on an input reduced mod `n`.
    #[test]
    fn timed_operations_compute_on_the_reduced_input() {
        start_module();
        // Each cell starts from a value that no input gives.
        let product = |k: &[u8; 48]| {
            LAST_PRODUCT.set(Some([0; 97]));
            assert_eq!(scalar_mul(k), Ok(()));
            LAST_PRODUCT.get()
        };
        let inverted = |a: &[u8; 48]| {
            LAST_INVERSE.set([0xff; 48]);
            assert_eq!(scalar_invert(a), Ok(()));
            LAST_INVERSE.get()
        };
        let one: [u8; 48] = small(1);
        let largest = Scalar384::from_bytes_reduced(&[0xff; 48]).to_bytes();
        // One multiplication under Miri, for the cost of each.
        assert_eq!(product(&N), None);
        if !cfg!(miri) {
            let generator = derive_public_key(&one).unwrap();
            assert_eq!(product(&KAT_D), Some(KAT_PUBLIC_KEY));
            assert_eq!(product(&one), Some(generator));
            assert_eq!(product(&above_n(1)), Some(generator));
            assert_eq!(product(&[0; 48]), None);
            assert_eq!(product(&[0xff; 48]), derive_public_key(&largest).ok());
        }
        for zero in [[0; 48], N] {
            assert_eq!(inverted(&zero), [0; 48]);
        }
        let two: [u8; 48] = small(2);
        for (a, reduced) in [(KAT_D, KAT_D), (above_n(1), one), (above_n(2), two)] {
            let inverse = Scalar384::from_bytes(&inverted(&a)).unwrap();
            let a = Scalar384::from_bytes(&reduced).unwrap();
            assert_eq!(a.mul(&inverse).to_bytes(), one);
        }
        assert_eq!(inverted(&[0xff; 48]), inverted(&largest));
    }

    #[test]
    fn debug_prints_the_type_name_alone() {
        start_module();
        let key = EcdsaP384PrivateKey {
            d: KAT_D,
            q: KAT_PUBLIC_KEY,
        };
        assert_eq!(std::format!("{key:?}"), "EcdsaP384PrivateKey");
        assert_eq!(std::format!("{key:#?}"), "EcdsaP384PrivateKey");
        assert_eq!(key.private_scalar(), Ok(KAT_D));
    }

    #[test]
    fn sign_with_k_refuses_zero_n_and_above() {
        start_module();
        for refused in [[0; 48], N, above_n(1), [0xff; 48]] {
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
        let with_r = |r: &[u8; 48]| {
            let mut sig = KAT_SIGNATURE;
            sig[..48].copy_from_slice(r);
            sig
        };
        let with_s = |s: &[u8; 48]| {
            let mut sig = KAT_SIGNATURE;
            sig[48..].copy_from_slice(s);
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
        let mut one = [0; 48];
        one[47] = 1;
        // Under Miri the cases that compute do not run, so neither does this.
        let generator = if cfg!(miri) {
            KAT_PUBLIC_KEY
        } else {
            derive_public_key_guarded(&one).unwrap()
        };
        let minus_e = hash_message_to_scalar(KAT_MSG).unwrap().neg().to_bytes();
        let mut identity = with_r(&minus_e);
        identity[48..].copy_from_slice(&one);

        // Several blocks of SHA-384 and part of one more.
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
            ("changed r", key, KAT_MSG, flipped(47), mismatch),
            ("changed s", key, KAT_MSG, flipped(95), mismatch),
            ("another key", generator, KAT_MSG, KAT_SIGNATURE, mismatch),
            ("identity result", generator, KAT_MSG, identity, mismatch),
            ("long message", key, &long, long_signature, Ok(())),
            ("long, altered", key, &changed, long_signature, mismatch),
            ("long, cut", key, &long[..299], long_signature, mismatch),
            ("r = 0", key, KAT_MSG, with_r(&[0; 48]), invalid),
            ("s = 0", key, KAT_MSG, with_s(&[0; 48]), invalid),
            ("r = n", key, KAT_MSG, with_r(&N), invalid),
            ("s = n", key, KAT_MSG, with_s(&N), invalid),
            ("r above n", key, KAT_MSG, with_r(&[0xff; 48]), invalid),
            ("s above n", key, KAT_MSG, with_s(&[0xff; 48]), invalid),
            (
                "off-curve key",
                key_flipped(96, 1),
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
        use crate::seam::{SelfTestSignature, answer_in_self_test};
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
    }

    #[test]
    fn public_api_gated_on_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
            run: self_test,
        }]);
        let pk = derive_public_key(&KAT_D).expect("module operational");
        assert_eq!(pk, KAT_PUBLIC_KEY);
        let sig = sign_with_k(&KAT_D, KAT_MSG, &KAT_K).expect("sign ok");
        assert_eq!(sig, KAT_SIGNATURE);
        assert_eq!(verify(&KAT_PUBLIC_KEY, KAT_MSG, &KAT_SIGNATURE), Ok(()));
    }

    fn pct_drbg(personalization: &[u8]) -> oxicrypt_drbg::HmacDrbgSha256 {
        let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
        drbg.instantiate_from_module(personalization)
            .expect("drbg instantiates");
        drbg
    }

    #[test]
    fn generate_then_sign_and_verify_roundtrips() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"p384-roundtrip");
        let sk = EcdsaP384PrivateKey::generate(&mut drbg).expect("generate ok");
        let msg = b"oxicrypt P-384: random-k sign and verify";
        let sig = sk.sign_sha384(&mut drbg, msg).expect("sign ok");
        assert_eq!(verify(&sk.public_key().unwrap(), msg, &sig), Ok(()));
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
    fn pairwise_consistency_rejects_a_foreign_public_key() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
            run: self_test,
        }]);
        let mut drbg = pct_drbg(b"pct-tampered");
        let honest = EcdsaP384PrivateKey::generate(&mut drbg).expect("honest generate ok");
        let decoy = EcdsaP384PrivateKey::generate(&mut drbg).expect("decoy generate ok");

        // Built through the raw struct, which skips the constructors'
        // test, so that the test itself is what rejects the pair.
        let forged = EcdsaP384PrivateKey {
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
    fn rbg_below_p384_strength_is_refused_before_drawing() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
            run: self_test,
        }]);
        let sk = any_key(&mut pct_drbg(b"p384-strong"));
        let drew = Error::Rbg(oxicrypt_module::RbgError::Uninstantiated);
        for (bits, expected, calls) in [(191, Error::RbgTooWeak, 0), (192, drew, 1)] {
            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(
                EcdsaP384PrivateKey::generate(&mut rbg).err(),
                Some(expected)
            );
            assert_eq!(rbg.calls, calls, "generate at {bits} bits");

            // Not under Miri, for the cost of a public key.
            if !cfg!(miri) {
                let mut rbg = ReportsStrength { bits, calls: 0 };
                assert_eq!(
                    EcdsaP384PrivateKey::from_bytes(&mut rbg, &KAT_D).err(),
                    Some(expected)
                );
                assert_eq!(rbg.calls, calls, "from_bytes at {bits} bits");
            }

            let mut rbg = ReportsStrength { bits, calls: 0 };
            assert_eq!(sk.sign_sha384(&mut rbg, b"p384 refusal"), Err(expected));
            assert_eq!(rbg.calls, calls, "sign_sha384 at {bits} bits");
        }
    }

    #[test]
    fn a_rejected_nonce_sampler_leaves_the_module_operational() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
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
            EcdsaP384PrivateKey::generate(&mut rbg).err(),
            Some(rejected)
        );
        assert_eq!(rbg.calls, 65);
        assert!(oxicrypt_module::is_operational());

        let mut drbg = pct_drbg(b"p384-rejected-nonce");
        let sk = any_key(&mut drbg);
        let mut rbg = Draws {
            draws: &[[0xff; PRIVATE_KEY_LEN]],
            calls: 0,
        };
        assert_eq!(sk.sign_sha384(&mut rbg, b"p384 rejected"), Err(rejected));
        assert_eq!(rbg.calls, 64);
        assert!(oxicrypt_module::is_operational());
    }

    #[test]
    fn rbg_at_256_bits_passes_the_p384_strength_check() {
        let _ = init_with_tests(&[KatEntry {
            name: "ecdsa-p384-sha384",
            run: self_test,
        }]);
        let mut drbg = oxicrypt_drbg::CtrDrbgAes256::new();
        drbg.instantiate_from_module(b"p384-ctr256")
            .expect("drbg instantiates");
        assert_eq!(drbg.strength_bits(), 256);
        let sk = any_key(&mut drbg);
        let sig = sk.sign_sha384(&mut drbg, b"p384 ctr256").expect("sign ok");
        // Not verified under Miri, for the cost of it.
        if cfg!(miri) {
            return;
        }
        assert_eq!(
            verify(&sk.public_key().unwrap(), b"p384 ctr256", &sig),
            Ok(())
        );
    }
}
