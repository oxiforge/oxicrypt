//! ECDH key agreement on P-256 and P-384: the shared-secret computation of
//! the Ephemeral Unified Model, C(2e, 0s, ECC CDH), of SP 800-56A Rev. 3
//! §6.1.2.2. The crate `oxicrypt-ecdh` offers these items under the same
//! names.
//!
//! | Service | Standard | Entry point |
//! |---------|----------|-------------|
//! | P-256 key-pair generation | SP 800-56A Rev. 3 §5.6.1.2.2 | [`generate_keypair_p256`] |
//! | P-256 shared secret `Z` | SP 800-56A Rev. 3 §5.7.1.2 | [`compute_shared_secret_p256`] |
//! | P-384 key-pair generation | SP 800-56A Rev. 3 §5.6.1.2.2 | [`generate_keypair_p384`] |
//! | P-384 shared secret `Z` | SP 800-56A Rev. 3 §5.7.1.2 | [`compute_shared_secret_p384`] |
//!
//! A private key serves one computation (§5.6.3.3): the call takes the key,
//! which has no constructor from bytes, no accessor and no copy, and wipes
//! it on every return. The caller gives `Z` to an approved key derivation
//! of SP 800-56C and to nothing else (§5.8).
//!
//! # Self-tests
//!
//! [`KATS`] holds one power-up known-answer test per curve, on the vectors
//! of RFC 5903 §8.1 and §8.2.
//!
//! Key generation runs full validation (SP 800-56A Rev. 3 §5.6.2.3.3) on the
//! public key it made and then the pairwise consistency test (ISO/IEC 19790
//! §7.10.3.3, FIPS 140-3 IG 10.3.A): `Z` from the new private key and the
//! public key of an RFC 5903 pair equals `Z` from the private key of that
//! pair and the new public key. When either fails, the pair is wiped and the
//! module enters its error state.
//!
//! # Zeroization
//!
//! A key, a [`SharedSecretP256`], a [`SharedSecretP384`] and every value
//! computed on the way to them are wiped on drop. What the compiler keeps
//! in a register, or spills from one to the stack, is not zeroized: on
//! P-256 such spills can hold all of `Z`. The caller's own move of a
//! returned key or `Z` can leave a copy that nothing wipes.
//!
//! # Testing interfaces
//!
//! `compute_shared_secret_p256_internal` and
//! `compute_shared_secret_p384_internal`, which take the private key as
//! bytes, and the module `self_test_vectors` exist only with the
//! `testing-interfaces` feature. Without it none of the three compiles, and
//! each block below is a `compile_fail` test; with the feature on, as a
//! workspace build that includes the ACVP harness has it, each block is an
//! ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::ecdh::compute_shared_secret_p256_internal(&[1; 32], &[4; 65]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::ecdh::compute_shared_secret_p384_internal(&[1; 48], &[4; 97]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0433")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_ecdsa::ecdh::self_test_vectors::P256_SHARED_SECRET;
//! ```

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use oxicrypt_module::{
    Error, KatEntry, Rbg, SelfTestFailure, Service, ct_eq, enter_error_state, require_allowed,
    require_operational, require_operational_for_output, require_self_test_started,
};

use crate::p256_field::Fp;
use crate::p256_point::Point;
use crate::p256_scalar::Scalar;
use crate::p384_field::Fp384;
use crate::p384_point::Point384;
use crate::p384_scalar::Scalar384;
use crate::wipe::{WipedLimbs, assert_not_implemented, wipe_bytes};
use crate::{p256_ecdsa, p256_keygen, p384_ecdsa, p384_keygen};

/// The test seam for the ECDH services and self-tests; available with the
/// `fault-injection` feature or in the crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
#[doc(hidden)]
pub mod seam;

/// Length of a P-256 private key in bytes.
pub const PRIVATE_KEY_LEN: usize = 32;
/// Length of an uncompressed SEC1 P-256 public key, `0x04 || X || Y`.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Length of the P-256 shared secret `Z` in bytes.
pub const SHARED_SECRET_LEN: usize = 32;
/// Security strength, in bits, a random bit generator must report through
/// [`Rbg::strength_bits`] before a P-256 key pair is generated from it.
pub const RBG_STRENGTH_BITS: u32 = p256_keygen::RBG_STRENGTH_BITS;

/// Length of a P-384 private key in bytes.
pub const P384_PRIVATE_KEY_LEN: usize = 48;
/// Length of an uncompressed SEC1 P-384 public key, `0x04 || X || Y`.
pub const P384_PUBLIC_KEY_LEN: usize = 97;
/// Length of the P-384 shared secret `Z` in bytes.
pub const P384_SHARED_SECRET_LEN: usize = 48;
/// Security strength, in bits, a random bit generator must report through
/// [`Rbg::strength_bits`] before a P-384 key pair is generated from it.
pub const P384_RBG_STRENGTH_BITS: u32 = p384_keygen::RBG_STRENGTH_BITS;

// ------------------------------------------------------------------
// Keys and shared secrets
// ------------------------------------------------------------------

/// The private key of one P-256 key agreement, made by
/// [`generate_keypair_p256`] and consumed by [`compute_shared_secret_p256`].
///
/// It has no constructor from bytes and no accessor, `Debug` prints the type
/// name alone, and its bytes are wiped on drop. It is not `Clone`:
///
/// ```compile_fail,E0277
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<oxicrypt_ecdsa::ecdh::EcdhP256PrivateKey>();
/// ```
pub struct EcdhP256PrivateKey {
    /// `d`, big-endian, in `[1, n − 1]`.
    d: [u8; PRIVATE_KEY_LEN],
}

/// The private key of one P-384 key agreement, made by
/// [`generate_keypair_p384`] and consumed by [`compute_shared_secret_p384`].
///
/// It has no constructor from bytes and no accessor, `Debug` prints the type
/// name alone, and its bytes are wiped on drop. It is not `Clone`:
///
/// ```compile_fail,E0277
/// fn needs_clone<T: Clone>() {}
/// needs_clone::<oxicrypt_ecdsa::ecdh::EcdhP384PrivateKey>();
/// ```
pub struct EcdhP384PrivateKey {
    /// `d`, big-endian, in `[1, n − 1]`.
    d: [u8; P384_PRIVATE_KEY_LEN],
}

/// The shared secret `Z` of a P-256 key agreement, the input of a key
/// derivation of SP 800-56C.
///
/// `Debug` prints the type name alone, and its bytes are wiped on drop.
pub struct SharedSecretP256 {
    z: [u8; SHARED_SECRET_LEN],
}

/// The shared secret `Z` of a P-384 key agreement, the input of a key
/// derivation of SP 800-56C.
///
/// `Debug` prints the type name alone, and its bytes are wiped on drop.
pub struct SharedSecretP384 {
    z: [u8; P384_SHARED_SECRET_LEN],
}

impl SharedSecretP256 {
    /// `Z`, the x-coordinate of the shared point, big-endian.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.z
    }
}

impl SharedSecretP384 {
    /// `Z`, the x-coordinate of the shared point, big-endian.
    pub fn as_bytes(&self) -> &[u8; P384_SHARED_SECRET_LEN] {
        &self.z
    }
}

impl Drop for EcdhP256PrivateKey {
    #[inline]
    fn drop(&mut self) {
        wipe_bytes(WipedLimbs::EcdhP256Key, &mut self.d);
    }
}

impl Drop for EcdhP384PrivateKey {
    #[inline]
    fn drop(&mut self) {
        wipe_bytes(WipedLimbs::EcdhP384Key, &mut self.d);
    }
}

impl Drop for SharedSecretP256 {
    #[inline]
    fn drop(&mut self) {
        wipe_bytes(WipedLimbs::SharedSecretP256, &mut self.z);
    }
}

impl Drop for SharedSecretP384 {
    #[inline]
    fn drop(&mut self) {
        wipe_bytes(WipedLimbs::SharedSecretP384, &mut self.z);
    }
}

impl core::fmt::Debug for EcdhP256PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdhP256PrivateKey")
    }
}

impl core::fmt::Debug for EcdhP384PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EcdhP384PrivateKey")
    }
}

impl core::fmt::Debug for SharedSecretP256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecretP256")
    }
}

impl core::fmt::Debug for SharedSecretP384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SharedSecretP384")
    }
}

/// The traits none of the four types implements.
macro_rules! assert_no_copy_and_no_view {
    ($($listed:ty),+ $(,)?) => {
        $(assert_not_implemented!(
            $listed: Clone, PartialEq, Eq, core::hash::Hash, core::fmt::Display,
            core::ops::Deref, AsRef<[u8]>,
        );)+
    };
}

assert_no_copy_and_no_view!(
    EcdhP256PrivateKey,
    EcdhP384PrivateKey,
    SharedSecretP256,
    SharedSecretP384,
);

// ------------------------------------------------------------------
// The primitive
// ------------------------------------------------------------------

/// The ECC CDH primitive of SP 800-56A Rev. 3 §5.7.1.2 on P-256: writes
/// `x(d · q)`, big-endian, to `z`.
///
/// `None` when `d` is not in `[1, n − 1]` or the product is the identity. A
/// validated `q` has order `n`, so the second is not reached.
fn primitive_p256(
    d: &[u8; PRIVATE_KEY_LEN],
    q: &Point,
    z: &mut [u8; SHARED_SECRET_LEN],
) -> Option<()> {
    // Every value computed from `d` is written where it stays, so that no
    // move leaves a copy of it behind.
    let mut scalar = Scalar::ZERO;
    Scalar::from_bytes_into(d, &mut scalar)?;
    if scalar.is_zero() == 1 {
        return None;
    }
    let mut product = Point::identity();
    q.mul_into(&scalar, &mut product);
    let mut x = Fp::ZERO;
    let mut y = Fp::ZERO;
    product.to_affine_into(&mut x, &mut y)?;
    x.to_bytes_into(z);
    Some(())
}

/// [`primitive_p256`] on P-384.
fn primitive_p384(
    d: &[u8; P384_PRIVATE_KEY_LEN],
    q: &Point384,
    z: &mut [u8; P384_SHARED_SECRET_LEN],
) -> Option<()> {
    let mut scalar = Scalar384::ZERO;
    Scalar384::from_bytes_into(d, &mut scalar)?;
    if scalar.is_zero() == 1 {
        return None;
    }
    let mut product = Point384::identity();
    q.mul_into(&scalar, &mut product);
    let mut x = Fp384::ZERO;
    let mut y = Fp384::ZERO;
    product.to_affine_into(&mut x, &mut y)?;
    x.to_bytes_into(z);
    Some(())
}

/// Validates `peer_public_key` in full (SP 800-56A Rev. 3 §5.6.2.3.3) and
/// writes the shared secret of `d` and it to `z`. `None` when the key fails
/// validation or [`primitive_p256`] gives none.
fn agree_p256(
    d: &[u8; PRIVATE_KEY_LEN],
    peer_public_key: &[u8; PUBLIC_KEY_LEN],
    z: &mut [u8; SHARED_SECRET_LEN],
) -> Option<()> {
    let q = Point::from_sec1_uncompressed_validated(peer_public_key)?;
    primitive_p256(d, &q, z)
}

/// [`agree_p256`] on P-384.
fn agree_p384(
    d: &[u8; P384_PRIVATE_KEY_LEN],
    peer_public_key: &[u8; P384_PUBLIC_KEY_LEN],
    z: &mut [u8; P384_SHARED_SECRET_LEN],
) -> Option<()> {
    let q = Point384::from_sec1_uncompressed_validated(peer_public_key)?;
    primitive_p384(d, &q, z)
}

/// The P-256 primitive on a private key the caller supplies, for ACVP
/// vectors and the constant-time harness. Compiled with the
/// `testing-interfaces` feature. It is not an approved service.
///
/// # Errors
///
/// In this order: [`Error::NotOperational`] unless the module is
/// `Operational`, or is in `SelfTest` on the thread running the power-up
/// self-tests; the same when the module enters its error state during the
/// call, whatever the answer was; [`Error::InvalidInput`] when the public key
/// fails full validation or `d` is not in `[1, n − 1]`.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn compute_shared_secret_p256_internal(
    d: &[u8; PRIVATE_KEY_LEN],
    peer_public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<[u8; SHARED_SECRET_LEN], Error> {
    require_self_test_started()?;
    // Copied and not moved, as in `compute_shared_secret_p256`.
    let mut secret = SharedSecretP256 {
        z: [0; SHARED_SECRET_LEN],
    };
    let agreed = agree_p256(d, peer_public_key, &mut secret.z);
    shared_secret_held();
    require_self_test_started()?;
    agreed.ok_or(Error::InvalidInput)?;
    Ok(secret.z)
}

/// The P-384 primitive on a private key the caller supplies, with the
/// contract of [`compute_shared_secret_p256_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn compute_shared_secret_p384_internal(
    d: &[u8; P384_PRIVATE_KEY_LEN],
    peer_public_key: &[u8; P384_PUBLIC_KEY_LEN],
) -> Result<[u8; P384_SHARED_SECRET_LEN], Error> {
    require_self_test_started()?;
    // Copied and not moved, as in `compute_shared_secret_p256`.
    let mut secret = SharedSecretP384 {
        z: [0; P384_SHARED_SECRET_LEN],
    };
    let agreed = agree_p384(d, peer_public_key, &mut secret.z);
    shared_secret_held();
    require_self_test_started()?;
    agreed.ok_or(Error::InvalidInput)?;
    Ok(secret.z)
}

// ------------------------------------------------------------------
// The shared-secret services
// ------------------------------------------------------------------

/// Computes the shared secret `Z` of `key` and the peer's public key,
/// `0x04 || X || Y`, and destroys `key` whatever the result is.
///
/// ```
/// use oxicrypt_ecdsa::ecdh::{compute_shared_secret_p256, generate_keypair_p256};
/// use oxicrypt_module::{Error, Rbg};
///
/// fn agree<R: Rbg>(rbg: &mut R, peer: &[u8; 65]) -> Result<[u8; 65], Error> {
///     let (key, public_key) = generate_keypair_p256(rbg)?;
///     let z = compute_shared_secret_p256(key, peer)?;
///     // `z.as_bytes()` goes to a key derivation, `public_key` to the peer.
///     Ok(public_key)
/// }
/// ```
///
/// A key cannot be used again:
///
/// ```compile_fail,E0382
/// use oxicrypt_ecdsa::ecdh::{compute_shared_secret_p256, generate_keypair_p256};
/// use oxicrypt_module::{Error, Rbg};
///
/// fn agree<R: Rbg>(rbg: &mut R, peer: &[u8; 65]) -> Result<[u8; 65], Error> {
///     let (key, public_key) = generate_keypair_p256(rbg)?;
///     let z = compute_shared_secret_p256(key, peer)?;
///     let again = compute_shared_secret_p256(key, peer)?;
///     Ok(public_key)
/// }
/// ```
///
/// # Errors
///
/// Returns the first of, in this order:
///
/// - [`Error::NotOperational`] unless the module is `Operational`.
/// - [`Error::AlgorithmRestricted`] when the active profile does not admit
///   [`Service::EcdhP256`].
/// - [`Error::NotOperational`] when the module leaves `Operational` during
///   the call, whatever the answer was.
/// - [`Error::InvalidInput`] when the peer's public key fails full
///   validation (SP 800-56A Rev. 3 §5.6.2.3.3).
#[expect(
    clippy::needless_pass_by_value,
    reason = "the call ends the key: its `Drop` runs here"
)]
pub fn compute_shared_secret_p256(
    key: EcdhP256PrivateKey,
    peer_public_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<SharedSecretP256, Error> {
    require_operational()?;
    require_allowed(Service::EcdhP256)?;
    // Returning `secret` itself would leave its bytes in this frame: a
    // moved value is not dropped. Its bytes are copied into the answer
    // instead, and its `Drop` wipes them here on every return (unproven: no
    // test here reads the stack).
    let mut secret = SharedSecretP256 {
        z: [0; SHARED_SECRET_LEN],
    };
    let agreed = agree_p256(&key.d, peer_public_key, &mut secret.z);
    shared_secret_held();
    require_operational_for_output()?;
    agreed.ok_or(Error::InvalidInput)?;
    Ok(SharedSecretP256 { z: secret.z })
}

/// Computes the shared secret `Z` of `key` and the peer's public key,
/// `0x04 || X || Y`, and destroys `key` whatever the result is.
///
/// A key cannot be used again, as with [`compute_shared_secret_p256`]:
///
/// ```compile_fail,E0382
/// use oxicrypt_ecdsa::ecdh::{compute_shared_secret_p384, generate_keypair_p384};
/// use oxicrypt_module::{Error, Rbg};
///
/// fn agree<R: Rbg>(rbg: &mut R, peer: &[u8; 97]) -> Result<[u8; 97], Error> {
///     let (key, public_key) = generate_keypair_p384(rbg)?;
///     let z = compute_shared_secret_p384(key, peer)?;
///     let again = compute_shared_secret_p384(key, peer)?;
///     Ok(public_key)
/// }
/// ```
///
/// # Errors
///
/// Those of [`compute_shared_secret_p256`] in the same order, with
/// [`Service::EcdhP384`] as the service.
#[expect(
    clippy::needless_pass_by_value,
    reason = "the call ends the key: its `Drop` runs here"
)]
pub fn compute_shared_secret_p384(
    key: EcdhP384PrivateKey,
    peer_public_key: &[u8; P384_PUBLIC_KEY_LEN],
) -> Result<SharedSecretP384, Error> {
    require_operational()?;
    require_allowed(Service::EcdhP384)?;
    // Copied and not moved, as in `compute_shared_secret_p256`.
    let mut secret = SharedSecretP384 {
        z: [0; P384_SHARED_SECRET_LEN],
    };
    let agreed = agree_p384(&key.d, peer_public_key, &mut secret.z);
    shared_secret_held();
    require_operational_for_output()?;
    agreed.ok_or(Error::InvalidInput)?;
    Ok(SharedSecretP384 { z: secret.z })
}

/// Marks the point at which a shared secret or a refusal is held and the
/// final state check has not run. Nothing in a build without the seam.
fn shared_secret_held() {
    #[cfg(any(test, feature = "fault-injection"))]
    seam::shared_secret_held();
}

// ------------------------------------------------------------------
// Key-pair generation
// ------------------------------------------------------------------

/// The `reason` when a new P-256 public key fails its validation.
const P256_VALIDATION_REASON: &str = "ECDH P-256 public-key validation";
/// The `reason` of a P-256 pairwise consistency failure.
const P256_PAIRWISE_REASON: &str = "ECDH P-256 pairwise consistency";
/// The `reason` when a new P-384 public key fails its validation.
const P384_VALIDATION_REASON: &str = "ECDH P-384 public-key validation";
/// The `reason` of a P-384 pairwise consistency failure.
const P384_PAIRWISE_REASON: &str = "ECDH P-384 pairwise consistency";

/// The pairwise consistency test of a P-256 pair: whether `Z` from `d` and
/// the public key of the RFC 5903 §8.1 responder equals `Z` from the
/// responder's private key and `q`.
fn pair_agrees_p256(d: &[u8; PRIVATE_KEY_LEN], q: &Point) -> bool {
    let vectors = &P256_VECTORS;
    let mut from_d = SharedSecretP256 {
        z: [0; SHARED_SECRET_LEN],
    };
    let mut from_q = SharedSecretP256 {
        z: [0; SHARED_SECRET_LEN],
    };
    agree_p256(d, &vectors.responder_public, &mut from_d.z).is_some()
        && primitive_p256(&vectors.responder_private, q, &mut from_q.z).is_some()
        && ct_eq(&from_d.z, &from_q.z)
}

/// The pairwise consistency test of a P-384 pair, as [`pair_agrees_p256`]
/// with the RFC 5903 §8.2 responder.
fn pair_agrees_p384(d: &[u8; P384_PRIVATE_KEY_LEN], q: &Point384) -> bool {
    let vectors = &P384_VECTORS;
    let mut from_d = SharedSecretP384 {
        z: [0; P384_SHARED_SECRET_LEN],
    };
    let mut from_q = SharedSecretP384 {
        z: [0; P384_SHARED_SECRET_LEN],
    };
    agree_p384(d, &vectors.responder_public, &mut from_d.z).is_some()
        && primitive_p384(&vectors.responder_private, q, &mut from_q.z).is_some()
        && ct_eq(&from_d.z, &from_q.z)
}

/// Generates a P-256 key pair for one key agreement: the private key, and
/// the public key `0x04 || X || Y` for the peer.
///
/// # Errors
///
/// Returns the first of, in this order:
///
/// - [`Error::NotOperational`] unless the module is `Operational`.
/// - [`Error::AlgorithmRestricted`] when the active profile does not admit
///   [`Service::EcdhP256`].
/// - [`Error::RbgTooWeak`], before any draw, when `rbg` reports less than
///   [`RBG_STRENGTH_BITS`].
/// - [`Error::Rbg`] with the generator's own error when a draw fails, or
///   with [`OutputRejected`](oxicrypt_module::RbgError::OutputRejected)
///   after 64 draws that the sampler rejects. The module stays operational.
/// - [`Error::ConditionalTestFailed`] when the new public key fails full
///   validation, with the reason `ECDH P-256 public-key validation`, or the
///   pair fails the pairwise consistency test, with the reason
///   `ECDH P-256 pairwise consistency`. The module is then in its error
///   state.
/// - [`Error::NotOperational`] when the module leaves `Operational` during
///   the call.
///
/// What was drawn, the private key and the public key are wiped before an
/// error returns.
pub fn generate_keypair_p256<R: Rbg>(
    rbg: &mut R,
) -> Result<(EcdhP256PrivateKey, [u8; PUBLIC_KEY_LEN]), Error> {
    #[cfg(any(test, feature = "fault-injection"))]
    let fault = seam::take_key_fault();
    require_operational()?;
    require_allowed(Service::EcdhP256)?;
    if rbg.strength_bits() < RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    let mut make_pair = |d: &mut [u8; PRIVATE_KEY_LEN], q: &mut [u8; PUBLIC_KEY_LEN]| {
        let failed = |reason| Error::ConditionalTestFailed { reason };
        #[cfg(any(test, feature = "fault-injection"))]
        if fault == Some(seam::KeyFault::RejectedDraws) {
            p256_keygen::sample_scalar_into(&mut seam::AllOnes, d)?;
        }
        p256_keygen::sample_scalar_into(rbg, d)?;
        *q = p256_ecdsa::derive_public_key_unguarded(d).ok_or(failed(P256_VALIDATION_REASON))?;
        #[cfg(any(test, feature = "fault-injection"))]
        seam::corrupt_public_key(fault, q, &P256_VECTORS.initiator_public);
        let point =
            Point::from_sec1_uncompressed_validated(q).ok_or(failed(P256_VALIDATION_REASON))?;
        if !pair_agrees_p256(d, &point) {
            return Err(failed(P256_PAIRWISE_REASON));
        }
        require_operational_for_output()
    };

    // `d` is copied into the answer and not moved, as `Z` is in
    // `compute_shared_secret_p256`: the `Drop` of `key` wipes it here on
    // every return (unproven in the same way). `returned_pair_p256` makes
    // the copy.
    let mut key = EcdhP256PrivateKey {
        d: [0; PRIVATE_KEY_LEN],
    };
    let mut q = [0; PUBLIC_KEY_LEN];
    if let Err(e) = make_pair(&mut key.d, &mut q) {
        wipe_bytes(WipedLimbs::EcdhPublicKey, &mut q);
        if let Error::ConditionalTestFailed { reason } = e {
            enter_error_state(reason);
        }
        return Err(e);
    }
    returned_pair_p256(&key.d, &q)
}

/// The answer of [`generate_keypair_p256`].
///
/// The compiler can put a tuple together on the stack before it copies it
/// into the answer, and nothing wipes that copy. So the pair is made with a
/// zero key, and `d` is written into the answer afterwards (unproven: no
/// test here reads the stack). The function is not inlined, so that its code
/// is the same for every generator.
#[inline(never)]
fn returned_pair_p256(
    d: &[u8; PRIVATE_KEY_LEN],
    q: &[u8; PUBLIC_KEY_LEN],
) -> Result<(EcdhP256PrivateKey, [u8; PUBLIC_KEY_LEN]), Error> {
    let zero = EcdhP256PrivateKey {
        d: [0; PRIVATE_KEY_LEN],
    };
    let mut pair = Ok((zero, *q));
    if let Ok((key, _)) = &mut pair {
        key.d = *d;
    }
    pair
}

/// Generates a P-384 key pair for one key agreement: the private key, and
/// the public key `0x04 || X || Y` for the peer.
///
/// # Errors
///
/// Those of [`generate_keypair_p256`] in the same order, with
/// [`Service::EcdhP384`] as the service, [`P384_RBG_STRENGTH_BITS`] as the
/// strength, and the reasons `ECDH P-384 public-key validation` and
/// `ECDH P-384 pairwise consistency`.
///
/// What was drawn, the private key and the public key are wiped before an
/// error returns.
pub fn generate_keypair_p384<R: Rbg>(
    rbg: &mut R,
) -> Result<(EcdhP384PrivateKey, [u8; P384_PUBLIC_KEY_LEN]), Error> {
    #[cfg(any(test, feature = "fault-injection"))]
    let fault = seam::take_key_fault();
    require_operational()?;
    require_allowed(Service::EcdhP384)?;
    if rbg.strength_bits() < P384_RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    let mut make_pair = |d: &mut [u8; P384_PRIVATE_KEY_LEN], q: &mut [u8; P384_PUBLIC_KEY_LEN]| {
        let failed = |reason| Error::ConditionalTestFailed { reason };
        #[cfg(any(test, feature = "fault-injection"))]
        if fault == Some(seam::KeyFault::RejectedDraws) {
            p384_keygen::sample_scalar_into(&mut seam::AllOnes, d)?;
        }
        p384_keygen::sample_scalar_into(rbg, d)?;
        *q = p384_ecdsa::derive_public_key_unguarded(d).ok_or(failed(P384_VALIDATION_REASON))?;
        #[cfg(any(test, feature = "fault-injection"))]
        seam::corrupt_public_key(fault, q, &P384_VECTORS.initiator_public);
        let point =
            Point384::from_sec1_uncompressed_validated(q).ok_or(failed(P384_VALIDATION_REASON))?;
        if !pair_agrees_p384(d, &point) {
            return Err(failed(P384_PAIRWISE_REASON));
        }
        require_operational_for_output()
    };

    // Copied and not moved, as in `generate_keypair_p256`.
    let mut key = EcdhP384PrivateKey {
        d: [0; P384_PRIVATE_KEY_LEN],
    };
    let mut q = [0; P384_PUBLIC_KEY_LEN];
    if let Err(e) = make_pair(&mut key.d, &mut q) {
        wipe_bytes(WipedLimbs::EcdhPublicKey, &mut q);
        if let Error::ConditionalTestFailed { reason } = e {
            enter_error_state(reason);
        }
        return Err(e);
    }
    returned_pair_p384(&key.d, &q)
}

/// The answer of [`generate_keypair_p384`], as [`returned_pair_p256`].
#[inline(never)]
fn returned_pair_p384(
    d: &[u8; P384_PRIVATE_KEY_LEN],
    q: &[u8; P384_PUBLIC_KEY_LEN],
) -> Result<(EcdhP384PrivateKey, [u8; P384_PUBLIC_KEY_LEN]), Error> {
    let zero = EcdhP384PrivateKey {
        d: [0; P384_PRIVATE_KEY_LEN],
    };
    let mut pair = Ok((zero, *q));
    if let Ok((key, _)) = &mut pair {
        key.d = *d;
    }
    pair
}

// ------------------------------------------------------------------
// Power-up self-tests
// ------------------------------------------------------------------

/// The two key pairs of an RFC 5903 §8 example and their shared secret, for
/// private keys of `N` bytes and public keys of `PK`.
struct Vectors<const N: usize, const PK: usize> {
    initiator_private: [u8; N],
    initiator_public: [u8; PK],
    responder_private: [u8; N],
    responder_public: [u8; PK],
    shared_secret: [u8; N],
}

/// RFC 5903 §8.1.
const P256_VECTORS: Vectors<PRIVATE_KEY_LEN, PUBLIC_KEY_LEN> = Vectors {
    initiator_private: [
        0xc8, 0x8f, 0x01, 0xf5, 0x10, 0xd9, 0xac, 0x3f, 0x70, 0xa2, 0x92, 0xda, 0xa2, 0x31, 0x6d,
        0xe5, 0x44, 0xe9, 0xaa, 0xb8, 0xaf, 0xe8, 0x40, 0x49, 0xc6, 0x2a, 0x9c, 0x57, 0x86, 0x2d,
        0x14, 0x33,
    ],
    initiator_public: [
        0x04, //
        0xda, 0xd0, 0xb6, 0x53, 0x94, 0x22, 0x1c, 0xf9, 0xb0, 0x51, 0xe1, 0xfe, 0xca, 0x57, 0x87,
        0xd0, 0x98, 0xdf, 0xe6, 0x37, 0xfc, 0x90, 0xb9, 0xef, 0x94, 0x5d, 0x0c, 0x37, 0x72, 0x58,
        0x11, 0x80, //
        0x52, 0x71, 0xa0, 0x46, 0x1c, 0xdb, 0x82, 0x52, 0xd6, 0x1f, 0x1c, 0x45, 0x6f, 0xa3, 0xe5,
        0x9a, 0xb1, 0xf4, 0x5b, 0x33, 0xac, 0xcf, 0x5f, 0x58, 0x38, 0x9e, 0x05, 0x77, 0xb8, 0x99,
        0x0b, 0xb3,
    ],
    responder_private: [
        0xc6, 0xef, 0x9c, 0x5d, 0x78, 0xae, 0x01, 0x2a, 0x01, 0x11, 0x64, 0xac, 0xb3, 0x97, 0xce,
        0x20, 0x88, 0x68, 0x5d, 0x8f, 0x06, 0xbf, 0x9b, 0xe0, 0xb2, 0x83, 0xab, 0x46, 0x47, 0x6b,
        0xee, 0x53,
    ],
    responder_public: [
        0x04, //
        0xd1, 0x2d, 0xfb, 0x52, 0x89, 0xc8, 0xd4, 0xf8, 0x12, 0x08, 0xb7, 0x02, 0x70, 0x39, 0x8c,
        0x34, 0x22, 0x96, 0x97, 0x0a, 0x0b, 0xcc, 0xb7, 0x4c, 0x73, 0x6f, 0xc7, 0x55, 0x44, 0x94,
        0xbf, 0x63, //
        0x56, 0xfb, 0xf3, 0xca, 0x36, 0x6c, 0xc2, 0x3e, 0x81, 0x57, 0x85, 0x4c, 0x13, 0xc5, 0x8d,
        0x6a, 0xac, 0x23, 0xf0, 0x46, 0xad, 0xa3, 0x0f, 0x83, 0x53, 0xe7, 0x4f, 0x33, 0x03, 0x98,
        0x72, 0xab,
    ],
    shared_secret: [
        0xd6, 0x84, 0x0f, 0x6b, 0x42, 0xf6, 0xed, 0xaf, 0xd1, 0x31, 0x16, 0xe0, 0xe1, 0x25, 0x65,
        0x20, 0x2f, 0xef, 0x8e, 0x9e, 0xce, 0x7d, 0xce, 0x03, 0x81, 0x24, 0x64, 0xd0, 0x4b, 0x94,
        0x42, 0xde,
    ],
};

/// RFC 5903 §8.2.
const P384_VECTORS: Vectors<P384_PRIVATE_KEY_LEN, P384_PUBLIC_KEY_LEN> = Vectors {
    initiator_private: [
        0x09, 0x9f, 0x3c, 0x70, 0x34, 0xd4, 0xa2, 0xc6, 0x99, 0x88, 0x4d, 0x73, 0xa3, 0x75, 0xa6,
        0x7f, 0x76, 0x24, 0xef, 0x7c, 0x6b, 0x3c, 0x0f, 0x16, 0x06, 0x47, 0xb6, 0x74, 0x14, 0xdc,
        0xe6, 0x55, 0xe3, 0x5b, 0x53, 0x80, 0x41, 0xe6, 0x49, 0xee, 0x3f, 0xae, 0xf8, 0x96, 0x78,
        0x3a, 0xb1, 0x94,
    ],
    initiator_public: [
        0x04, //
        0x66, 0x78, 0x42, 0xd7, 0xd1, 0x80, 0xac, 0x2c, 0xde, 0x6f, 0x74, 0xf3, 0x75, 0x51, 0xf5,
        0x57, 0x55, 0xc7, 0x64, 0x5c, 0x20, 0xef, 0x73, 0xe3, 0x16, 0x34, 0xfe, 0x72, 0xb4, 0xc5,
        0x5e, 0xe6, 0xde, 0x3a, 0xc8, 0x08, 0xac, 0xb4, 0xbd, 0xb4, 0xc8, 0x87, 0x32, 0xae, 0xe9,
        0x5f, 0x41, 0xaa, //
        0x94, 0x82, 0xed, 0x1f, 0xc0, 0xee, 0xb9, 0xca, 0xfc, 0x49, 0x84, 0x62, 0x5c, 0xcf, 0xc2,
        0x3f, 0x65, 0x03, 0x21, 0x49, 0xe0, 0xe1, 0x44, 0xad, 0xa0, 0x24, 0x18, 0x15, 0x35, 0xa0,
        0xf3, 0x8e, 0xeb, 0x9f, 0xcf, 0xf3, 0xc2, 0xc9, 0x47, 0xda, 0xe6, 0x9b, 0x4c, 0x63, 0x45,
        0x73, 0xa8, 0x1c,
    ],
    responder_private: [
        0x41, 0xcb, 0x07, 0x79, 0xb4, 0xbd, 0xb8, 0x5d, 0x47, 0x84, 0x67, 0x25, 0xfb, 0xec, 0x3c,
        0x94, 0x30, 0xfa, 0xb4, 0x6c, 0xc8, 0xdc, 0x50, 0x60, 0x85, 0x5c, 0xc9, 0xbd, 0xa0, 0xaa,
        0x29, 0x42, 0xe0, 0x30, 0x83, 0x12, 0x91, 0x6b, 0x8e, 0xd2, 0x96, 0x0e, 0x4b, 0xd5, 0x5a,
        0x74, 0x48, 0xfc,
    ],
    responder_public: [
        0x04, //
        0xe5, 0x58, 0xdb, 0xef, 0x53, 0xee, 0xcd, 0xe3, 0xd3, 0xfc, 0xcf, 0xc1, 0xae, 0xa0, 0x8a,
        0x89, 0xa9, 0x87, 0x47, 0x5d, 0x12, 0xfd, 0x95, 0x0d, 0x83, 0xcf, 0xa4, 0x17, 0x32, 0xbc,
        0x50, 0x9d, 0x0d, 0x1a, 0xc4, 0x3a, 0x03, 0x36, 0xde, 0xf9, 0x6f, 0xda, 0x41, 0xd0, 0x77,
        0x4a, 0x35, 0x71, //
        0xdc, 0xfb, 0xec, 0x7a, 0xac, 0xf3, 0x19, 0x64, 0x72, 0x16, 0x9e, 0x83, 0x84, 0x30, 0x36,
        0x7f, 0x66, 0xee, 0xbe, 0x3c, 0x6e, 0x70, 0xc4, 0x16, 0xdd, 0x5f, 0x0c, 0x68, 0x75, 0x9d,
        0xd1, 0xff, 0xf8, 0x3f, 0xa4, 0x01, 0x42, 0x20, 0x9d, 0xff, 0x5e, 0xaa, 0xd9, 0x6d, 0xb9,
        0xe6, 0x38, 0x6c,
    ],
    shared_secret: [
        0x11, 0x18, 0x73, 0x31, 0xc2, 0x79, 0x96, 0x2d, 0x93, 0xd6, 0x04, 0x24, 0x3f, 0xd5, 0x92,
        0xcb, 0x9d, 0x0a, 0x92, 0x6f, 0x42, 0x2e, 0x47, 0x18, 0x75, 0x21, 0x28, 0x7e, 0x71, 0x56,
        0xc5, 0xc4, 0xd6, 0x03, 0x13, 0x55, 0x69, 0xb9, 0xe9, 0xd0, 0x9c, 0xf5, 0xd4, 0xa2, 0x70,
        0xf5, 0x97, 0x46,
    ],
};

/// The vectors the self-tests of this module use, for the tests that check
/// them. Compiled with the `testing-interfaces` feature.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub mod self_test_vectors {
    use super::{P256_VECTORS, P384_VECTORS};

    /// The initiator's private key of RFC 5903 §8.1.
    pub const P256_INITIATOR_PRIVATE: [u8; 32] = P256_VECTORS.initiator_private;
    /// The initiator's public key of RFC 5903 §8.1.
    pub const P256_INITIATOR_PUBLIC: [u8; 65] = P256_VECTORS.initiator_public;
    /// The responder's private key of RFC 5903 §8.1.
    pub const P256_RESPONDER_PRIVATE: [u8; 32] = P256_VECTORS.responder_private;
    /// The responder's public key of RFC 5903 §8.1.
    pub const P256_RESPONDER_PUBLIC: [u8; 65] = P256_VECTORS.responder_public;
    /// The shared secret of RFC 5903 §8.1.
    pub const P256_SHARED_SECRET: [u8; 32] = P256_VECTORS.shared_secret;

    /// The initiator's private key of RFC 5903 §8.2.
    pub const P384_INITIATOR_PRIVATE: [u8; 48] = P384_VECTORS.initiator_private;
    /// The initiator's public key of RFC 5903 §8.2.
    pub const P384_INITIATOR_PUBLIC: [u8; 97] = P384_VECTORS.initiator_public;
    /// The responder's private key of RFC 5903 §8.2.
    pub const P384_RESPONDER_PRIVATE: [u8; 48] = P384_VECTORS.responder_private;
    /// The responder's public key of RFC 5903 §8.2.
    pub const P384_RESPONDER_PUBLIC: [u8; 97] = P384_VECTORS.responder_public;
    /// The shared secret of RFC 5903 §8.2.
    pub const P384_SHARED_SECRET: [u8; 48] = P384_VECTORS.shared_secret;
}

/// The known-answer test of `Z` on P-256: both directions of `vectors`, and
/// the refusal of the responder's public key with its last byte changed.
fn known_answer_p256(
    vectors: &Vectors<PRIVATE_KEY_LEN, PUBLIC_KEY_LEN>,
) -> Result<(), SelfTestFailure> {
    require_self_test_started().map_err(|_| SelfTestFailure)?;
    for (d, peer) in [
        (&vectors.initiator_private, &vectors.responder_public),
        (&vectors.responder_private, &vectors.initiator_public),
    ] {
        let mut z = [0; SHARED_SECRET_LEN];
        agree_p256(d, peer, &mut z).ok_or(SelfTestFailure)?;
        #[cfg(any(test, feature = "fault-injection"))]
        seam::corrupt_known_answer(&mut z);
        if !ct_eq(&z, &vectors.shared_secret) {
            return Err(SelfTestFailure);
        }
    }
    let mut altered = vectors.responder_public;
    altered[PUBLIC_KEY_LEN - 1] ^= 1;
    #[cfg(test)]
    seam::keep_known_answer_key(&mut altered);
    let mut z = [0; SHARED_SECRET_LEN];
    match agree_p256(&vectors.initiator_private, &altered, &mut z) {
        Some(()) => Err(SelfTestFailure),
        None => Ok(()),
    }
}

/// [`known_answer_p256`] on P-384.
fn known_answer_p384(
    vectors: &Vectors<P384_PRIVATE_KEY_LEN, P384_PUBLIC_KEY_LEN>,
) -> Result<(), SelfTestFailure> {
    require_self_test_started().map_err(|_| SelfTestFailure)?;
    for (d, peer) in [
        (&vectors.initiator_private, &vectors.responder_public),
        (&vectors.responder_private, &vectors.initiator_public),
    ] {
        let mut z = [0; P384_SHARED_SECRET_LEN];
        agree_p384(d, peer, &mut z).ok_or(SelfTestFailure)?;
        #[cfg(any(test, feature = "fault-injection"))]
        seam::corrupt_known_answer(&mut z);
        if !ct_eq(&z, &vectors.shared_secret) {
            return Err(SelfTestFailure);
        }
    }
    let mut altered = vectors.responder_public;
    altered[P384_PUBLIC_KEY_LEN - 1] ^= 1;
    #[cfg(test)]
    seam::keep_known_answer_key(&mut altered);
    let mut z = [0; P384_SHARED_SECRET_LEN];
    match agree_p384(&vectors.initiator_private, &altered, &mut z) {
        Some(()) => Err(SelfTestFailure),
        None => Ok(()),
    }
}

/// The power-up known-answer test of ECDH on P-256: the vectors of RFC 5903
/// §8.1 in both directions, and the refusal of an altered public key.
///
/// # Errors
///
/// [`SelfTestFailure`] when an answer differs, the altered key is accepted,
/// or the module is neither `Operational` nor in `SelfTest` on this thread.
pub fn self_test() -> Result<(), SelfTestFailure> {
    known_answer_p256(&P256_VECTORS)
}

/// The power-up known-answer test of ECDH on P-384: the vectors of RFC 5903
/// §8.2 in both directions, and the refusal of an altered public key.
///
/// # Errors
///
/// As [`self_test`].
pub fn self_test_p384() -> Result<(), SelfTestFailure> {
    known_answer_p384(&P384_VECTORS)
}

/// The power-up known-answer tests of ECDH.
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

#[cfg(test)]
pub(crate) mod tests;

/// The shared-secret call wipes the key's bytes on every return: a valid
/// peer key, an invalid one, a refusing profile, and each state check.
#[cfg(all(test, feature = "fault-injection"))]
#[test]
fn key_is_wiped_on_every_return() {
    tests::key_is_wiped_on_every_return();
}
