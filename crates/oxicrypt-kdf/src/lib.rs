//! Key derivation functions built on approved HMAC PRFs.
//!
//! # Scope
//!
//! This crate ships:
//!
//!   - **HKDF** per RFC 5869, approved under SP 800-56C Rev. 2 §5 as the
//!     two-step KDF, in one call that never releases the PRK
//!     ([`Hkdf::derive`]), over the ten HMAC variants other than
//!     HMAC-SHA-1. [`Hkdf::extract`] and [`Hkdf::expand`] exist for
//!     HMAC-SHA-256 and HMAC-SHA-384 only, for the TLS 1.3 key schedule
//!     (RFC 8446 §7.1), and are gated on the TLS 1.3 KDF services.
//!   - **SP 800-108 Rev. 1 KBKDF in Counter Mode** ([`Sp800_108Counter`]),
//!     with a 32-bit big-endian counter placed before the fixed
//!     input string and the output length encoded as a 32-bit
//!     big-endian bit count.
//!   - **SP 800-108 Rev. 1 KBKDF in Feedback Mode** ([`Sp800_108Feedback`]),
//!     per §4.2, in the counterLocation="none" form:
//!     `K(0) = IV; K(i) = PRF(K_IN, K(i-1) || FixedData)`.
//!   - **SP 800-108 Rev. 1 KBKDF in Double-Pipeline Iteration Mode**
//!     ([`Sp800_108DoublePipeline`]), per §4.3, in the
//!     counterLocation="none" form:
//!     `A(0) = FixedData; A(i) = PRF(K_IN, A(i-1));`
//!     `K(i) = PRF(K_IN, A(i) || FixedData)`.
//!   - **PBKDF2** per SP 800-132 / RFC 8018 §5.2 ([`Pbkdf2`]),
//!     password-based key derivation iterating HMAC.
//!
//! SP 800-108 and PBKDF2 are parameterised by one of the 11 HMAC
//! variants that [`oxicrypt_hmac`] exposes (SHA-1, SHA-2 family,
//! SHA-512/t truncated family, SHA-3 family).
//!
//! # Inputs
//!
//! Each public derivation refuses, with an error and never a panic, an
//! input outside its approved domain:
//!
//! - [`Pbkdf2::derive`]: a password under 10 bytes, a salt under 16 bytes
//!   (SP 800-132 §5.1), fewer than 1,000 iterations (§5.2) and an output
//!   under 14 bytes (§5).
//! - The SP 800-108 `derive` functions: a key-derivation key under 14 bytes
//!   (SP 800-131A Rev. 2 §8), a label containing `0x00`, an empty output,
//!   and in feedback mode an IV of any length but `L` (SP 800-108 Rev. 1
//!   §4 and §6.4).
//! - [`Hkdf::derive`]: empty input keying material and an empty output.
//! - [`Hkdf::extract`]: empty input keying material.
//!
//! # Power-up self-tests
//!
//! [`KATS`] has 44 entries: the ten HKDF variants, each running the
//! one-call derivation; the eleven SP 800-108 variants in each of the
//! three modes; and one PBKDF2 CAST on HMAC-SHA2-224, all driven by fixed
//! compile-time inputs. IG 10.3.A requires only one CAST per KBKDF,
//! covering a single mode-and-PRF option. The PBKDF2 CAST uses a NIST
//! ACVP-Server vector whose iteration count is 398, which IG 10.3.A item 8
//! permits.
//!
//! # Sensitive security parameters
//!
//! - **Input keying material (IKM)** of HKDF, supplied by the caller,
//!   which zeroizes it.
//! - **Pseudorandom key (PRK).** [`Hkdf::derive`] holds it in a zeroizing
//!   local and never writes it to caller memory. [`Hkdf::extract`] writes
//!   it to the caller's buffer, which the caller then owns and zeroizes.
//! - **SP 800-108 key-derivation key (`K_IN`)** and **PBKDF2 password**,
//!   supplied by the caller, not retained beyond the call.
//! - **Output keying material**, written to a caller buffer. A refusal
//!   before the derivation leaves the buffer as passed; a failed
//!   derivation or a failed state re-check zeroizes it for its full
//!   length.
//!
//! # FIPS module gating and algorithm profiles
//!
//! Every public KDF function calls
//! [`oxicrypt_module::require_operational`] and
//! [`oxicrypt_module::require_allowed`] with the service of its family and
//! hash ([`HkdfPrf::SERVICE`], [`HkdfTls13Prf::TLS13_SERVICE`],
//! [`KbkdfPrf::SERVICE`], [`Pbkdf2Prf::SERVICE`]), and re-checks the
//! module state with [`oxicrypt_module::require_operational_for_output`]
//! before its output is released. The self-tests run the hidden and
//! crate-private `*_internal` functions, which make neither gate check
//! and re-check the state with [`require_self_test_started`];
//! [`hkdf_expand_internal`] leaves the re-check to its callers.
#![no_std]
#![forbid(unsafe_code)]
#![allow(
    // KDF loops walk compile-time fixed-size buffers; bounds-checked
    // slice indexing is the clear idiom here.
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    // HkdfSha512_224 / HkdfSha512_256 mirror the NIST spec names.
    non_camel_case_types
)]

mod pbkdf2_cast_vector;

use core::marker::PhantomData;

use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};
use oxicrypt_zeroize::Zeroizing;

/// The state re-check a private body makes after its derivation and before
/// its output is released: [`require_operational_for_output`] for the
/// public functions, [`require_self_test_started`] for the hidden and
/// crate-private ones.
type OutputCheck = fn() -> Result<(), Error>;

/// Runs `fill` on `out` and zeroizes `out` for its full length when it
/// fails.
fn zeroize_on_error(
    out: &mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), KdfError>,
) -> Result<(), KdfError> {
    let result = fill(out);
    if result.is_err() {
        oxicrypt_zeroize::zeroize(out);
    }
    result
}

/// Runs `fill` on `out`, then `output_check`, and zeroizes `out` for its
/// full length when either fails (ISO/IEC 19790 §7.3.3, output inhibited
/// in the error state).
fn derive_then_check(
    output_check: OutputCheck,
    out: &mut [u8],
    fill: impl FnOnce(&mut [u8]) -> Result<(), KdfError>,
) -> Result<(), KdfError> {
    zeroize_on_error(out, |out| {
        fill(out)?;
        output_check()?;
        Ok(())
    })
}

// ----------------------------------------------------------------------
// PRF traits
// ----------------------------------------------------------------------

mod sealed {
    /// Supertrait of the four public PRF traits. It is not nameable outside
    /// the crate, so no type outside it can implement them.
    pub trait Sealed {}
}

/// Length-parameterised PRF view of an HMAC instantiation.
///
/// `L` is the PRF output length in bytes. The KDFs need the MAC length,
/// not the hash's block size, so this trait erases `B` from
/// [`oxicrypt_hmac::Hmac<H, B, L>`].
///
/// This trait is `#[doc(hidden)]` and is not part of the crate's
/// semver commitment.
#[doc(hidden)]
pub trait PrfHmac<const L: usize>: Sized {
    /// Construct an HMAC keyed with `key`, without the operational and
    /// profile gates (used by both the public API's already-gated
    /// callers and by boot-time KATs).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), and when the hashing of the key finds the module outside
    /// the operational and self-test states; the HMAC is built by its
    /// `new_internal` constructor.
    fn prf_new(key: &[u8]) -> Result<Self, Error>;
    /// Absorb more input.
    fn prf_update(&mut self, data: &[u8]);
    /// Finalise and write the `L`-byte MAC into `out`, which is unchanged on
    /// an error. It makes no state check after the computation: the caller
    /// does, before it releases an output made from the MAC.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call: in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests. Returns [`Error::InvalidInput`] when the input passed the
    /// length bound of the hash.
    fn prf_finalize(self, out: &mut [u8; L]) -> Result<(), Error>;
}

/// An HMAC HKDF runs over: every HMAC variant but HMAC-SHA-1, which no HKDF
/// capability the module registers covers. Sealed.
///
/// ```compile_fail,E0277
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha1, 20>::derive(None, b"ikm", b"", &mut [0; 20]);
/// ```
///
/// The same call over HMAC-SHA-256 compiles:
///
/// ```
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha256, 32>::derive(None, b"ikm", b"", &mut [0; 32]);
/// ```
///
/// A type outside the crate cannot implement it, because it does not
/// implement the private sealing supertrait and cannot name it to do so:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl oxicrypt_kdf::HkdfPrf<32> for Outside {
///     const SERVICE: Service = Service::HkdfSha256;
/// }
/// ```
///
/// The same type and trait shape compile against a sealing trait it can
/// name:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// mod sealed {
///     pub trait Sealed {}
/// }
/// trait OwnPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl sealed::Sealed for Outside {}
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<32> for Outside {
///     const SERVICE: Service = Service::HkdfSha256;
/// }
/// ```
pub trait HkdfPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The HKDF service of this hash, the one [`Hkdf::derive`] is gated on.
    const SERVICE: Service;
}

/// An HMAC the separate HKDF-Extract and HKDF-Expand run over: HMAC-SHA-256
/// or HMAC-SHA-384, the hashes ACVP tests for `TLS-v1.3 / KDF / RFC8446`.
/// Sealed through [`HkdfPrf`].
///
/// ```compile_fail,E0599
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha512, 64>::extract(None, b"ikm", &mut [0; 64]);
/// ```
///
/// The same call over HMAC-SHA-384 compiles:
///
/// ```
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha384, 48>::extract(None, b"ikm", &mut [0; 48]);
/// ```
///
/// ```compile_fail,E0599
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha224, 28>::extract(None, b"ikm", &mut [0; 28]);
/// ```
///
/// ```compile_fail,E0599
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha3_256, 32>::extract(None, b"ikm", &mut [0; 32]);
/// ```
///
/// ```compile_fail,E0599
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha224, 28>::expand(&[0; 28], b"", &mut [0; 28]);
/// ```
///
/// ```compile_fail,E0599
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha3_256, 32>::expand(&[0; 32], b"", &mut [0; 32]);
/// ```
///
/// The same call over HMAC-SHA-384 compiles:
///
/// ```
/// let _ = oxicrypt_kdf::Hkdf::<oxicrypt_hmac::HmacSha384, 48>::expand(&[0; 48], b"", &mut [0; 48]);
/// ```
///
/// A type outside the crate cannot implement it, because it cannot implement
/// [`HkdfPrf`], whose private sealing supertrait it does not implement and
/// cannot name:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::{HkdfPrf, HkdfTls13Prf, PrfHmac};
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl PrfHmac<64> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 64]) -> Result<(), Error> { Ok(()) }
/// }
/// impl HkdfPrf<64> for Outside {
///     const SERVICE: Service = Service::HkdfSha512;
/// }
/// impl HkdfTls13Prf<64> for Outside {
///     const TLS13_SERVICE: Service = Service::HkdfSha512;
/// }
/// ```
///
/// The same type and trait shapes compile against a sealing trait it can
/// name:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// mod sealed {
///     pub trait Sealed {}
/// }
/// trait OwnPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
///     const SERVICE: Service;
/// }
/// trait OwnTls13Prf<const L: usize>: OwnPrf<L> {
///     const TLS13_SERVICE: Service;
/// }
/// struct Outside;
/// impl sealed::Sealed for Outside {}
/// impl PrfHmac<64> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 64]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<64> for Outside {
///     const SERVICE: Service = Service::HkdfSha512;
/// }
/// impl OwnTls13Prf<64> for Outside {
///     const TLS13_SERVICE: Service = Service::HkdfSha512;
/// }
/// ```
pub trait HkdfTls13Prf<const L: usize>: HkdfPrf<L> {
    /// The TLS 1.3 KDF service of this hash, the one [`Hkdf::extract`] and
    /// [`Hkdf::expand`] are gated on.
    const TLS13_SERVICE: Service;
}

/// An HMAC the SP 800-108 KDFs run over: all eleven variants. Sealed.
///
/// A type outside the crate cannot implement it, because it does not
/// implement the private sealing supertrait and cannot name it to do so:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl oxicrypt_kdf::KbkdfPrf<32> for Outside {
///     const SERVICE: Service = Service::KbkdfHmacSha256;
/// }
/// ```
///
/// The same type and trait shape compile against a sealing trait it can
/// name:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// mod sealed {
///     pub trait Sealed {}
/// }
/// trait OwnPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl sealed::Sealed for Outside {}
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<32> for Outside {
///     const SERVICE: Service = Service::KbkdfHmacSha256;
/// }
/// ```
pub trait KbkdfPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The KBKDF service of this hash, shared by the three modes.
    const SERVICE: Service;
}

/// An HMAC PBKDF2 runs over: all eleven variants. Sealed.
///
/// A type outside the crate cannot implement it, because it does not
/// implement the private sealing supertrait and cannot name it to do so:
///
/// ```compile_fail,E0277
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl oxicrypt_kdf::Pbkdf2Prf<32> for Outside {
///     const SERVICE: Service = Service::Pbkdf2HmacSha256;
/// }
/// ```
///
/// The same type and trait shape compile against a sealing trait it can
/// name:
///
/// ```
/// use oxicrypt_kdf::PrfHmac;
/// use oxicrypt_module::{Error, Service};
/// mod sealed {
///     pub trait Sealed {}
/// }
/// trait OwnPrf<const L: usize>: PrfHmac<L> + sealed::Sealed {
///     const SERVICE: Service;
/// }
/// struct Outside;
/// impl sealed::Sealed for Outside {}
/// impl PrfHmac<32> for Outside {
///     fn prf_new(_key: &[u8]) -> Result<Self, Error> { Ok(Self) }
///     fn prf_update(&mut self, _data: &[u8]) {}
///     fn prf_finalize(self, _out: &mut [u8; 32]) -> Result<(), Error> { Ok(()) }
/// }
/// impl OwnPrf<32> for Outside {
///     const SERVICE: Service = Service::Pbkdf2HmacSha256;
/// }
/// ```
pub trait Pbkdf2Prf<const L: usize>: PrfHmac<L> + sealed::Sealed {
    /// The PBKDF2 service of this hash.
    const SERVICE: Service;
}

macro_rules! impl_prf_hmac {
    ($hmac_type:ty, $L:expr) => {
        impl sealed::Sealed for $hmac_type {}

        impl PrfHmac<$L> for $hmac_type {
            fn prf_new(key: &[u8]) -> Result<Self, Error> {
                <$hmac_type>::new_internal(key)
            }
            fn prf_update(&mut self, data: &[u8]) {
                <$hmac_type>::update(self, data);
            }
            fn prf_finalize(self, out: &mut [u8; $L]) -> Result<(), Error> {
                let started = require_self_test_started_token()?;
                self.finalize_into_with(&started, out)
            }
        }
    };
}

/// Implements [`KbkdfPrf`] and [`Pbkdf2Prf`] for an HMAC type, and
/// [`HkdfPrf`] when an HKDF service is given.
macro_rules! impl_kdf_services {
    ($hmac_type:ty, $L:expr, $kbkdf:ident, $pbkdf2:ident $(, $hkdf:ident)?) => {
        impl_prf_hmac!($hmac_type, $L);
        impl KbkdfPrf<$L> for $hmac_type {
            const SERVICE: Service = Service::$kbkdf;
        }
        impl Pbkdf2Prf<$L> for $hmac_type {
            const SERVICE: Service = Service::$pbkdf2;
        }
        $(
            impl HkdfPrf<$L> for $hmac_type {
                const SERVICE: Service = Service::$hkdf;
            }
        )?
    };
}

impl_kdf_services!(oxicrypt_hmac::HmacSha1, 20, KbkdfHmacSha1, Pbkdf2HmacSha1);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha224,
    28,
    KbkdfHmacSha224,
    Pbkdf2HmacSha224,
    HkdfSha224
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha256,
    32,
    KbkdfHmacSha256,
    Pbkdf2HmacSha256,
    HkdfSha256
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha384,
    48,
    KbkdfHmacSha384,
    Pbkdf2HmacSha384,
    HkdfSha384
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha512,
    64,
    KbkdfHmacSha512,
    Pbkdf2HmacSha512,
    HkdfSha512
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha512_224,
    28,
    KbkdfHmacSha512_224,
    Pbkdf2HmacSha512_224,
    HkdfSha512_224
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha512_256,
    32,
    KbkdfHmacSha512_256,
    Pbkdf2HmacSha512_256,
    HkdfSha512_256
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha3_224,
    28,
    KbkdfHmacSha3_224,
    Pbkdf2HmacSha3_224,
    HkdfSha3_224
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha3_256,
    32,
    KbkdfHmacSha3_256,
    Pbkdf2HmacSha3_256,
    HkdfSha3_256
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha3_384,
    48,
    KbkdfHmacSha3_384,
    Pbkdf2HmacSha3_384,
    HkdfSha3_384
);
impl_kdf_services!(
    oxicrypt_hmac::HmacSha3_512,
    64,
    KbkdfHmacSha3_512,
    Pbkdf2HmacSha3_512,
    HkdfSha3_512
);

impl HkdfTls13Prf<32> for oxicrypt_hmac::HmacSha256 {
    const TLS13_SERVICE: Service = Service::Tls13KdfSha256;
}
impl HkdfTls13Prf<48> for oxicrypt_hmac::HmacSha384 {
    const TLS13_SERVICE: Service = Service::Tls13KdfSha384;
}

// ----------------------------------------------------------------------
// Error type
// ----------------------------------------------------------------------

/// Errors surfaced by the KDF services.
///
/// `Module` wraps an [`Error`] from the module boundary: `NotOperational`,
/// `AlgorithmRestricted`, or `InvalidInput` for an input outside the
/// function's approved domain. `OutputTooLong` is returned when the
/// requested output exceeds the function's maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfError {
    /// The module refused the call.
    Module(Error),
    /// The requested output exceeds the function's maximum.
    OutputTooLong,
}

impl core::fmt::Display for KdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Module(e) => write!(f, "module error: {e}"),
            Self::OutputTooLong => write!(
                f,
                "requested output exceeds the function's maximum (for HKDF, \
                 255 * HashLen bytes, RFC 5869 §2.3); reduce the output length \
                 or use a hash with a larger digest"
            ),
        }
    }
}

impl From<Error> for KdfError {
    fn from(value: Error) -> Self {
        Self::Module(value)
    }
}

// ----------------------------------------------------------------------
// Generic HKDF core
// ----------------------------------------------------------------------

/// The largest HKDF output in bytes: 255 blocks of `L` (RFC 5869 §2.3).
const fn hkdf_max_okm_len(l: usize) -> usize {
    255 * l
}

/// HKDF over the HMAC `P`, whose output length is `L` bytes.
///
/// Zero-sized: HKDF keeps no state between calls.
pub struct Hkdf<P: HkdfPrf<L>, const L: usize> {
    _m: PhantomData<fn() -> P>,
}

impl<P: HkdfPrf<L>, const L: usize> Hkdf<P, L> {
    /// One-call HKDF (SP 800-56C Rev. 2 §5, RFC 5869 §2): HKDF-Extract
    /// `PRK = HMAC(salt, ikm)`, then HKDF-Expand of `PRK` and `info` into
    /// `okm`. The PRK is held in a zeroizing local and is never written to
    /// caller memory.
    ///
    /// A `None` salt means `L` zero bytes (RFC 5869 §2.2). An empty salt
    /// gives the same result, because HMAC pads a short key with zeros
    /// (FIPS 198-1 §4).
    ///
    /// Gated on [`HkdfPrf::SERVICE`], the HKDF service of the hash.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `ikm` is empty, or `okm`
    ///   is empty.
    /// - [`KdfError::OutputTooLong`]: `okm` is longer than 255 × `L` bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `okm` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `okm` as passed.
    pub fn derive(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        okm: &mut [u8],
    ) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::SERVICE)?;
        if ikm.is_empty() || okm.is_empty() {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        if okm.len() > hkdf_max_okm_len(L) {
            return Err(KdfError::OutputTooLong);
        }
        Self::derive_checked(require_operational_for_output, salt, ikm, info, okm)
    }

    /// One-call HKDF for the power-up self-tests, without the gate.
    pub(crate) fn derive_internal(
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        okm: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if okm.len() > hkdf_max_okm_len(L) {
            return Err(KdfError::OutputTooLong);
        }
        if okm.is_empty() {
            return Ok(());
        }
        Self::derive_checked(require_self_test_started, salt, ikm, info, okm)
    }

    /// Body of every one-call derivation.
    fn derive_checked(
        output_check: OutputCheck,
        salt: Option<&[u8]>,
        ikm: &[u8],
        info: &[u8],
        okm: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, okm, |okm| {
            let zero_salt = [0u8; L];
            let mut mac = P::prf_new(salt.unwrap_or(&zero_salt[..]))?;
            mac.prf_update(ikm);
            let mut prk = Zeroizing::new([0u8; L]);
            mac.prf_finalize(&mut prk)?;
            hkdf_expand_internal::<P, L>(&prk[..], info, okm)
        })
    }

    /// Body of every HKDF-Extract.
    fn extract_checked(
        output_check: OutputCheck,
        salt: Option<&[u8]>,
        ikm: &[u8],
        prk_out: &mut [u8; L],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, prk_out, |prk_out| {
            let zero_salt = [0u8; L];
            let mut mac = P::prf_new(salt.unwrap_or(&zero_salt[..]))?;
            mac.prf_update(ikm);
            let mut prk = Zeroizing::new([0u8; L]);
            mac.prf_finalize(&mut prk)?;
            prk_out.copy_from_slice(&prk[..]);
            Ok(())
        })
    }

    /// Body of every HKDF-Expand.
    fn expand_checked(
        output_check: OutputCheck,
        prk: &[u8; L],
        info: &[u8],
        okm: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, okm, |okm| {
            hkdf_expand_internal::<P, L>(prk, info, okm)
        })
    }
}

impl<P: HkdfTls13Prf<L>, const L: usize> Hkdf<P, L> {
    /// HKDF-Extract (RFC 5869 §2.2), `PRK = HMAC(salt, ikm)`, written to
    /// `prk_out`, for the TLS 1.3 key schedule (RFC 8446 §7.1) only. The
    /// caller then owns the PRK and zeroizes it. For any other use,
    /// [`Hkdf::derive`] is the approved HKDF service.
    ///
    /// A `None` salt means `L` zero bytes (RFC 5869 §2.2); an empty salt
    /// gives the same result (FIPS 198-1 §4).
    ///
    /// Gated on [`HkdfTls13Prf::TLS13_SERVICE`], `TLS 1.3 KDF (HMAC-SHA-256)`
    /// or `TLS 1.3 KDF (HMAC-SHA-384)`, which no CNSA profile admits.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `ikm` is empty.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `prk_out` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `prk_out` as passed.
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8], prk_out: &mut [u8; L]) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::TLS13_SERVICE)?;
        if ikm.is_empty() {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        Self::extract_checked(require_operational_for_output, salt, ikm, prk_out)
    }

    /// HKDF-Expand (RFC 5869 §2.3) of `prk` and `info` into `okm`, for the
    /// TLS 1.3 key schedule (RFC 8446 §7.1) only. For any other use,
    /// [`Hkdf::derive`] is the approved HKDF service.
    ///
    /// Gated on [`HkdfTls13Prf::TLS13_SERVICE`], `TLS 1.3 KDF (HMAC-SHA-256)`
    /// or `TLS 1.3 KDF (HMAC-SHA-384)`, which no CNSA profile admits.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `okm` is empty.
    /// - [`KdfError::OutputTooLong`]: `okm` is longer than 255 × `L` bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `okm` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `okm` as passed.
    pub fn expand(prk: &[u8; L], info: &[u8], okm: &mut [u8]) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::TLS13_SERVICE)?;
        if okm.is_empty() {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        if okm.len() > hkdf_max_okm_len(L) {
            return Err(KdfError::OutputTooLong);
        }
        Self::expand_checked(require_operational_for_output, prk, info, okm)
    }
}

/// Deprecated HKDF-Extract over HMAC-SHA-512, which derives nothing.
/// HKDF-Extract over SHA-512 is not an approved service and the module has
/// no non-approved mode to run it in, so every call is refused under every
/// profile, `Unrestricted` included. Its only caller is the deprecated C
/// function `oxi_hkdf_sha512_extract`; both are removed at ABI 5. Use
/// [`Hkdf::derive`] over HMAC-SHA-512.
///
/// # Errors
///
/// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
///   operational.
/// - Otherwise `KdfError::Module(Error::AlgorithmRestricted { service:
///   Service::HkdfSha512 })`, under every profile.
///
/// No PRF is called and `prk_out` is left as passed.
#[doc(hidden)]
#[deprecated(note = "use `HkdfSha512::derive`; serves `oxi_hkdf_sha512_extract` until ABI 5")]
pub fn hkdf_sha512_extract_deprecated(
    salt: Option<&[u8]>,
    ikm: &[u8],
    prk_out: &mut [u8; 64],
) -> Result<(), KdfError> {
    require_operational()?;
    deprecated_extract::<oxicrypt_hmac::HmacSha512, 64>(salt, ikm, prk_out)
}

/// Deprecated HKDF-Expand over HMAC-SHA-512, which derives nothing.
/// HKDF-Expand over SHA-512 is not an approved service and the module has
/// no non-approved mode to run it in, so every call is refused under every
/// profile, `Unrestricted` included. Its only caller is the deprecated C
/// function `oxi_hkdf_sha512_expand`; both are removed at ABI 5. Use
/// [`Hkdf::derive`] over HMAC-SHA-512.
///
/// # Errors
///
/// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
///   operational.
/// - Otherwise `KdfError::Module(Error::AlgorithmRestricted { service:
///   Service::HkdfSha512 })`, under every profile.
///
/// No PRF is called and `okm` is left as passed.
#[doc(hidden)]
#[deprecated(note = "use `HkdfSha512::derive`; serves `oxi_hkdf_sha512_expand` until ABI 5")]
pub fn hkdf_sha512_expand_deprecated(
    prk: &[u8; 64],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), KdfError> {
    require_operational()?;
    deprecated_expand::<oxicrypt_hmac::HmacSha512, 64>(prk, info, okm)
}

/// What [`hkdf_sha512_extract_deprecated`] does once the module is
/// operational, over the PRF `P`: `AlgorithmRestricted` carrying
/// `P::SERVICE`, under every profile. It reads no input and writes no
/// output. Generic so that a stand-in PRF shows it makes no PRF call
/// (`deprecated_sha512_calls_no_prf`).
fn deprecated_extract<P: HkdfPrf<L>, const L: usize>(
    salt: Option<&[u8]>,
    ikm: &[u8],
    prk_out: &mut [u8; L],
) -> Result<(), KdfError> {
    let _ = (salt, ikm, prk_out);
    Err(KdfError::Module(Error::AlgorithmRestricted {
        service: P::SERVICE,
    }))
}

/// What [`hkdf_sha512_expand_deprecated`] does once the module is
/// operational, over the PRF `P`, as [`deprecated_extract`].
fn deprecated_expand<P: HkdfPrf<L>, const L: usize>(
    prk: &[u8; L],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), KdfError> {
    let _ = (prk, info, okm);
    Err(KdfError::Module(Error::AlgorithmRestricted {
        service: P::SERVICE,
    }))
}

/// HKDF-Expand (RFC 5869 §2.3), `T(i) = HMAC(PRK, T(i−1) || info || i)`,
/// the one HKDF-Expand loop of the module, shared with `oxicrypt-tls-kdf`.
/// Not an approved service, and it makes no state re-check: its callers
/// do.
///
/// # Errors
///
/// The first of, in this order:
/// - `KdfError::Module(Error::NotOperational { .. })` unless
///   [`require_self_test_started`] admits the call; `okm` untouched.
/// - `KdfError::Module(Error::InvalidInput)`: `okm` is empty.
/// - [`KdfError::OutputTooLong`]: `okm` is longer than 255 × `L` bytes;
///   `okm` untouched.
/// - The PRF's error; `okm` then holds zeros.
#[doc(hidden)]
pub fn hkdf_expand_internal<P: PrfHmac<L>, const L: usize>(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
) -> Result<(), KdfError> {
    require_self_test_started()?;
    if okm.is_empty() {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    if okm.len() > hkdf_max_okm_len(L) {
        return Err(KdfError::OutputTooLong);
    }
    zeroize_on_error(okm, |okm| {
        let mut t_prev = Zeroizing::new([0u8; L]);
        // The length check above bounds the block count by 255, so the
        // single-byte counter numbers every block.
        for (counter, block_out) in (1..=u8::MAX).zip(okm.chunks_mut(L)) {
            let mut mac = P::prf_new(prk)?;
            if counter > 1 {
                mac.prf_update(&t_prev[..]);
            }
            mac.prf_update(info);
            mac.prf_update(&[counter]);
            mac.prf_finalize(&mut t_prev)?;
            block_out.copy_from_slice(&t_prev[..block_out.len()]);
        }
        Ok(())
    })
}

// ----------------------------------------------------------------------
// Public type aliases — one HKDF per HMAC variant but HMAC-SHA-1
// ----------------------------------------------------------------------

/// HKDF-SHA-224 (L=28).
pub type HkdfSha224 = Hkdf<oxicrypt_hmac::HmacSha224, 28>;
/// HKDF-SHA-256 (L=32).
pub type HkdfSha256 = Hkdf<oxicrypt_hmac::HmacSha256, 32>;
/// HKDF-SHA-384 (L=48).
pub type HkdfSha384 = Hkdf<oxicrypt_hmac::HmacSha384, 48>;
/// HKDF-SHA-512 (L=64).
pub type HkdfSha512 = Hkdf<oxicrypt_hmac::HmacSha512, 64>;
/// HKDF-SHA-512/224 (L=28).
pub type HkdfSha512_224 = Hkdf<oxicrypt_hmac::HmacSha512_224, 28>;
/// HKDF-SHA-512/256 (L=32).
pub type HkdfSha512_256 = Hkdf<oxicrypt_hmac::HmacSha512_256, 32>;
/// HKDF-SHA3-224 (L=28).
pub type HkdfSha3_224 = Hkdf<oxicrypt_hmac::HmacSha3_224, 28>;
/// HKDF-SHA3-256 (L=32).
pub type HkdfSha3_256 = Hkdf<oxicrypt_hmac::HmacSha3_256, 32>;
/// HKDF-SHA3-384 (L=48).
pub type HkdfSha3_384 = Hkdf<oxicrypt_hmac::HmacSha3_384, 48>;
/// HKDF-SHA3-512 (L=64).
pub type HkdfSha3_512 = Hkdf<oxicrypt_hmac::HmacSha3_512, 64>;

// ----------------------------------------------------------------------
// Power-up KATs
// ----------------------------------------------------------------------
//
// Each HKDF variant runs a NIST ACVP-Server `KDA-HKDF-Sp800-56Cr2` vector
// (SP 800-56C Rev. 2 §5 two-step KDF; the hybrid shared secret
// Z' = Z || T is permitted by §2) through the one-call derivation, which
// covers HKDF-Extract and HKDF-Expand together (IG 10.3.A, a two-step KDF
// CAST with its auxiliary function):
//
//     OKM = HKDF(SALT, IKM = Z || T, FIXED_INFO, L = KEY_OUT.len())
//
// and compares `OKM` with the expected DKM of the ACVP-Server projection.
// FixedInfo is pre-encoded by `tools/acvp-gen/generate.py`; SP 800-56C
// Rev. 2 defers its format to SP 800-56A and SP 800-56B.

/// Power-up KAT macro for an HKDF variant driven by a NIST ACVP-Server
/// `KDA-HKDF-Sp800-56Cr2` vector.
macro_rules! kda_hkdf_kat_fn {
    ($name:ident, $alias:ty, $salt:path, $ikm:path, $fixed_info:path, $key_out:path) => {
        /// Power-up KAT for an HKDF variant against a NIST ACVP-Server
        /// `KDA-HKDF-Sp800-56Cr2` (hybrid) test vector, run through the
        /// one-call derivation.
        pub fn $name() -> Result<(), SelfTestFailure> {
            hkdf_kat_check(&$key_out, |out| {
                <$alias>::derive_internal(Some(&$salt), &$ikm, &$fixed_info, out)
            })
        }
    };
}

/// Body of every HKDF power-up KAT: runs `derive` into 128 bytes and
/// compares them byte for byte with `expected`, which must be the full
/// 128-byte answer.
fn hkdf_kat_check(
    expected: &[u8],
    derive: impl FnOnce(&mut [u8]) -> Result<(), KdfError>,
) -> Result<(), SelfTestFailure> {
    // `KEY_OUT` is the full expected DKM, 128 bytes at the pinned commit. An
    // `expected` of any other length, a truncated one included, fails.
    let mut out = [0u8; 128];
    if expected.len() != out.len() {
        return Err(SelfTestFailure);
    }
    if derive(&mut out).is_err() {
        return Err(SelfTestFailure);
    }
    if out[..] == *expected {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

kda_hkdf_kat_fn!(
    hkdf_self_test_sha224,
    HkdfSha224,
    oxicrypt_test_vectors::HKDF_SHA2_224_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_224_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_224_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_224_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha256,
    HkdfSha256,
    oxicrypt_test_vectors::HKDF_SHA2_256_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_256_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_256_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_256_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha384,
    HkdfSha384,
    oxicrypt_test_vectors::HKDF_SHA2_384_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_384_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_384_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_384_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha512,
    HkdfSha512,
    oxicrypt_test_vectors::HKDF_SHA2_512_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_512_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_512_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_512_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha512_224,
    HkdfSha512_224,
    oxicrypt_test_vectors::HKDF_SHA2_512_224_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_512_224_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_512_224_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_512_224_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha512_256,
    HkdfSha512_256,
    oxicrypt_test_vectors::HKDF_SHA2_512_256_SALT,
    oxicrypt_test_vectors::HKDF_SHA2_512_256_IKM,
    oxicrypt_test_vectors::HKDF_SHA2_512_256_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA2_512_256_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha3_224,
    HkdfSha3_224,
    oxicrypt_test_vectors::HKDF_SHA3_224_SALT,
    oxicrypt_test_vectors::HKDF_SHA3_224_IKM,
    oxicrypt_test_vectors::HKDF_SHA3_224_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA3_224_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha3_256,
    HkdfSha3_256,
    oxicrypt_test_vectors::HKDF_SHA3_256_SALT,
    oxicrypt_test_vectors::HKDF_SHA3_256_IKM,
    oxicrypt_test_vectors::HKDF_SHA3_256_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA3_256_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha3_384,
    HkdfSha3_384,
    oxicrypt_test_vectors::HKDF_SHA3_384_SALT,
    oxicrypt_test_vectors::HKDF_SHA3_384_IKM,
    oxicrypt_test_vectors::HKDF_SHA3_384_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA3_384_KEY_OUT
);
kda_hkdf_kat_fn!(
    hkdf_self_test_sha3_512,
    HkdfSha3_512,
    oxicrypt_test_vectors::HKDF_SHA3_512_SALT,
    oxicrypt_test_vectors::HKDF_SHA3_512_IKM,
    oxicrypt_test_vectors::HKDF_SHA3_512_FIXED_INFO,
    oxicrypt_test_vectors::HKDF_SHA3_512_KEY_OUT
);

// ======================================================================
// SP 800-108 Rev. 1 KBKDF — Counter Mode
// ======================================================================
//
// Counter Mode, per SP 800-108 Rev. 1 §4.1, derives key material from
// a key-derivation key `K_IN` using:
//
//     K(i) = PRF(K_IN, [i]_32 || Label || 0x00 || Context || [L]_32)
//
// where:
//
//   * [i]_32 is the 32-bit big-endian iteration counter, starting at 1
//   * Label and Context are caller-supplied byte strings
//   * 0x00 is the separation indicator (SP 800-108r1 §4), which the
//     public functions always include
//   * [L]_32 is the output length **in bits**, 32-bit big-endian
//
// The public counter-mode function fixes the counter width and the length
// encoding at 32 bits.

/// The shortest key-derivation key the public SP 800-108 functions accept,
/// in bytes: SP 800-131A Rev. 2 §8, "The length of the key-derivation key
/// shall be at least 112 bits."
const KBKDF_MIN_KEY_LEN: usize = 14;

/// The longest output the public SP 800-108 functions produce, in bytes:
/// the largest whose bit length `[L]_32` holds, ⌊(2^32 − 1) / 8⌋.
const KBKDF_MAX_OUT_LEN: usize = 536_870_911;

/// The key check of the public SP 800-108 functions.
fn check_kbkdf_key(key: &[u8]) -> Result<(), KdfError> {
    if key.len() < KBKDF_MIN_KEY_LEN {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    Ok(())
}

/// The label and output checks of the public SP 800-108 functions, in
/// their order; returns `[L]_32`, the output length in bits.
///
/// A label without `0x00` makes the fixed data one-to-one: its first
/// `0x00` ends the label and its last four bytes are `[L]_32`
/// (SP 800-108 Rev. 1 §6.4).
fn check_kbkdf_label_and_output(label: &[u8], out_len: usize) -> Result<[u8; 4], KdfError> {
    if label.contains(&0x00) || out_len == 0 {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    if out_len > KBKDF_MAX_OUT_LEN {
        return Err(KdfError::OutputTooLong);
    }
    let Some(bits) = out_len.checked_mul(8).and_then(|b| u32::try_from(b).ok()) else {
        return Err(KdfError::OutputTooLong);
    };
    Ok(bits.to_be_bytes())
}

/// Generic SP 800-108 Rev. 1 KBKDF in Counter Mode.
///
/// `P` is the PRF (an HMAC instantiation) and `L` is the PRF output
/// length in bytes. Users talk to the type aliases below
/// ([`Sp800_108CounterHmacSha256`], etc.). The struct itself is
/// zero-sized — KBKDF has no state to carry between calls.
pub struct Sp800_108Counter<P: KbkdfPrf<L>, const L: usize> {
    _m: PhantomData<fn() -> P>,
}

impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Counter<P, L> {
    /// Derives `out.len()` bytes from `key`, `label` and `context`:
    /// `K(i) = PRF(key, [i]_32 || label || 0x00 || context || [L]_32)`.
    ///
    /// Gated on [`KbkdfPrf::SERVICE`], the KBKDF service of the hash.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `key` is shorter than 14
    ///   bytes, `label` contains a `0x00` byte, or `out` is empty.
    /// - [`KdfError::OutputTooLong`]: `out` is longer than 536,870,911
    ///   bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `out` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `out` as passed.
    pub fn derive(
        key: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::SERVICE)?;
        check_kbkdf_key(key)?;
        let l_bytes = check_kbkdf_label_and_output(label, out.len())?;
        Self::derive_checked(
            require_operational_for_output,
            key,
            &[label, &[0x00], context, &l_bytes],
            out,
        )
    }

    /// Counter-mode derivation over a pre-built `fixed_data` blob, exactly
    /// as NIST ACVP-Server `KDF-1.0` Counter Mode vectors provide it
    /// (counter before fixed data, counter length 32 bits). Not an approved
    /// service: it makes none of [`Self::derive`]'s input checks.
    ///
    /// # Errors
    ///
    /// - `KdfError::Module(Error::NotOperational { .. })` unless
    ///   [`require_self_test_started`] admits the call; `out` untouched.
    /// - [`KdfError::OutputTooLong`]: the block count exceeds 2^32 − 1;
    ///   `out` holds zeros (unproven: no test makes an output that long).
    /// - The PRF's error, or `NotOperational` from the re-check; `out`
    ///   holds zeros.
    ///
    /// An empty `out` returns `Ok(())`.
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(
        key: &[u8],
        fixed_data: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if out.is_empty() {
            return Ok(());
        }
        if u32::try_from(out.len().div_ceil(L)).is_err() {
            oxicrypt_zeroize::zeroize(out);
            return Err(KdfError::OutputTooLong);
        }
        Self::derive_checked(require_self_test_started, key, &[fixed_data], out)
    }

    /// Body of every counter-mode derivation. `fixed_data` is the ordered
    /// list of slices that together form the fixed data following the
    /// 32-bit counter in each PRF input.
    fn derive_checked(
        output_check: OutputCheck,
        key: &[u8],
        fixed_data: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, out, |out| {
            for (i, block_out) in (1..=u32::MAX).zip(out.chunks_mut(L)) {
                let mut mac = P::prf_new(key)?;
                mac.prf_update(&i.to_be_bytes());
                for piece in fixed_data {
                    mac.prf_update(piece);
                }
                let mut block = Zeroizing::new([0u8; L]);
                mac.prf_finalize(&mut block)?;
                block_out.copy_from_slice(&block[..block_out.len()]);
            }
            Ok(())
        })
    }
}

// ----------------------------------------------------------------------
// Public type aliases — one counter-mode KBKDF per approved HMAC
// ----------------------------------------------------------------------

/// SP 800-108 Counter Mode over HMAC-SHA-1.
pub type Sp800_108CounterHmacSha1 = Sp800_108Counter<oxicrypt_hmac::HmacSha1, 20>;
/// SP 800-108 Counter Mode over HMAC-SHA-224.
pub type Sp800_108CounterHmacSha224 = Sp800_108Counter<oxicrypt_hmac::HmacSha224, 28>;
/// SP 800-108 Counter Mode over HMAC-SHA-256.
pub type Sp800_108CounterHmacSha256 = Sp800_108Counter<oxicrypt_hmac::HmacSha256, 32>;
/// SP 800-108 Counter Mode over HMAC-SHA-384.
pub type Sp800_108CounterHmacSha384 = Sp800_108Counter<oxicrypt_hmac::HmacSha384, 48>;
/// SP 800-108 Counter Mode over HMAC-SHA-512.
pub type Sp800_108CounterHmacSha512 = Sp800_108Counter<oxicrypt_hmac::HmacSha512, 64>;
/// SP 800-108 Counter Mode over HMAC-SHA-512/224.
pub type Sp800_108CounterHmacSha512_224 = Sp800_108Counter<oxicrypt_hmac::HmacSha512_224, 28>;
/// SP 800-108 Counter Mode over HMAC-SHA-512/256.
pub type Sp800_108CounterHmacSha512_256 = Sp800_108Counter<oxicrypt_hmac::HmacSha512_256, 32>;
/// SP 800-108 Counter Mode over HMAC-SHA3-224.
pub type Sp800_108CounterHmacSha3_224 = Sp800_108Counter<oxicrypt_hmac::HmacSha3_224, 28>;
/// SP 800-108 Counter Mode over HMAC-SHA3-256.
pub type Sp800_108CounterHmacSha3_256 = Sp800_108Counter<oxicrypt_hmac::HmacSha3_256, 32>;
/// SP 800-108 Counter Mode over HMAC-SHA3-384.
pub type Sp800_108CounterHmacSha3_384 = Sp800_108Counter<oxicrypt_hmac::HmacSha3_384, 48>;
/// SP 800-108 Counter Mode over HMAC-SHA3-512.
pub type Sp800_108CounterHmacSha3_512 = Sp800_108Counter<oxicrypt_hmac::HmacSha3_512, 64>;

// ----------------------------------------------------------------------
// SP 800-108 Counter Mode power-up KATs
// ----------------------------------------------------------------------
//
// Every KAT below is sourced from NIST ACVP-Server `KDF-1.0`
// (`gen-val/json-files/KDF/internalProjection.json`) via the
// `oxicrypt-test-vectors` crate. Each vector provides a pre-built
// `fixedData` blob, a `keyIn` of the PRF's natural key length, and a
// (potentially truncated) `keyOut`. Consumers run
// [`Sp800_108Counter::derive_with_fixed_data_internal`] with the
// vendored inputs, derive `KEY_OUT.len()` bytes and compare them
// against the expected `KEY_OUT` slice, matching the ACVP harness
// behaviour.
//
// The canonical ACVP-Server commit hash and the SHA-256 of the upstream
// `internalProjection.json` each slice was cut from are recorded in
// `vendor/nist/MANIFEST.toml`.

macro_rules! kbkdf_kat_fn {
    ($name:ident, $alias:ty, $key_in:path, $fixed_data:path, $key_out:path) => {
        /// Power-up KAT for this SP 800-108 Counter Mode variant.
        ///
        /// Sourced from NIST ACVP-Server `KDF-1.0` via
        /// `oxicrypt-test-vectors`; runs the derivation with the vendored
        /// `fixedData` blob, derives `KEY_OUT.len()` bytes and compares
        /// them against the expected output.
        pub fn $name() -> Result<(), SelfTestFailure> {
            let key_out: &[u8] = &$key_out;
            // ACVP KDF-1.0 keyOut is often shorter than one PRF block.
            // Deriving exactly `key_out.len()` bytes exercises the
            // truncated final block.
            let mut out = [0u8; 64];
            let Some(slice) = out.get_mut(..key_out.len()) else {
                return Err(SelfTestFailure);
            };
            if <$alias>::derive_with_fixed_data_internal(&$key_in, &$fixed_data, slice).is_err() {
                return Err(SelfTestFailure);
            }
            if slice == key_out {
                Ok(())
            } else {
                Err(SelfTestFailure)
            }
        }
    };
}

kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha1,
    Sp800_108CounterHmacSha1,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha224,
    Sp800_108CounterHmacSha224,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha256,
    Sp800_108CounterHmacSha256,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha384,
    Sp800_108CounterHmacSha384,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha512,
    Sp800_108CounterHmacSha512,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha512_224,
    Sp800_108CounterHmacSha512_224,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha512_256,
    Sp800_108CounterHmacSha512_256,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha3_224,
    Sp800_108CounterHmacSha3_224,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha3_256,
    Sp800_108CounterHmacSha3_256,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha3_384,
    Sp800_108CounterHmacSha3_384,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_KEY_OUT
);
kbkdf_kat_fn!(
    kbkdf_counter_self_test_sha3_512,
    Sp800_108CounterHmacSha3_512,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_KEY_OUT
);

/// The checks of the hidden feedback and double-pipeline
/// `derive_with_counter_internal` functions, in their order, for a
/// non-empty output.
///
/// `counter_length_bits` must be one of `{8, 16, 24, 32}`. SP 800-108r1
/// permits any `1 <= r <= 32`; this implementation restricts `r` to
/// byte-aligned widths, the set ACVP KDF-1.0 exercises. Any other value
/// returns `KdfError::Module(Error::InvalidInput)`. `out_len * 8` must fit
/// in 32 bits, and the block count `ceil(out_len / L)` in
/// `2^counter_length_bits - 1`, so no counter value exceeds its field;
/// otherwise `KdfError::OutputTooLong` is returned.
fn validate_counter_params<const L: usize>(
    counter_length_bits: u32,
    out_len: usize,
) -> Result<(), KdfError> {
    if !matches!(counter_length_bits, 8 | 16 | 24 | 32) {
        return Err(KdfError::Module(Error::InvalidInput));
    }
    let Some(bit_len) = out_len.checked_mul(8) else {
        return Err(KdfError::OutputTooLong);
    };
    if u32::try_from(bit_len).is_err() {
        return Err(KdfError::OutputTooLong);
    }
    let n = out_len.div_ceil(L) as u64;
    let max_counter: u64 = (1u64 << counter_length_bits) - 1;
    if n > max_counter {
        return Err(KdfError::OutputTooLong);
    }
    Ok(())
}

/// The offset in `i.to_be_bytes()` at which the right-aligned counter of
/// `counter_length_bits` bits (8, 16, 24 or 32) begins.
const fn counter_offset(counter_length_bits: u32) -> usize {
    match counter_length_bits {
        8 => 3,
        16 => 2,
        24 => 1,
        _ => 0,
    }
}

/// The output-length check of the hidden feedback and double-pipeline
/// fixed-data functions: `out_len * 8` must fit in 32 bits.
fn check_bit_length(out_len: usize) -> Result<(), KdfError> {
    match out_len.checked_mul(8).map(u32::try_from) {
        Some(Ok(_)) => Ok(()),
        _ => Err(KdfError::OutputTooLong),
    }
}

// ======================================================================
// SP 800-108 Rev. 1 Feedback Mode (§4.2, counterLocation="none")
// ======================================================================
//
// Recurrence:
//     K(0) = IV
//     K(i) = PRF(K_IN, K(i-1) || FixedData)       for i = 1..n
//     KDF output = K(1) || K(2) || ... truncated to the requested
//                  bit length.
//
// The public [`Sp800_108Feedback::derive`] builds FixedData as
// `Label || 0x00 || Context || [L]_32` (SP 800-108 Rev. 1 §4).
// [`derive_with_fixed_data_internal`] takes a pre-built FixedData as
// NIST ACVP-Server KDF-1.0 vectors supply it.

/// Generic SP 800-108 Rev. 1 KBKDF in Feedback Mode (counterLocation=none).
///
/// `P` is the PRF (an HMAC instantiation) and `L` is the PRF output
/// length in bytes. Users talk to the type aliases below
/// ([`Sp800_108FeedbackHmacSha256`], etc.). The struct itself is
/// zero-sized — KBKDF Feedback has no state to carry between calls;
/// callers supply the IV explicitly on every derivation.
pub struct Sp800_108Feedback<P: KbkdfPrf<L>, const L: usize> {
    _m: PhantomData<fn() -> P>,
}

impl<P: KbkdfPrf<L>, const L: usize> Sp800_108Feedback<P, L> {
    /// Derives `out.len()` bytes from `key`, `iv`, `label` and `context`:
    /// `K(0) = iv`, `K(i) = PRF(key, K(i−1) || label || 0x00 || context ||
    /// [L]_32)`.
    ///
    /// `iv` is exactly `L` bytes. SP 800-108 Rev. 1 §4 leaves its length to
    /// the application; fixing it makes the first PRF input one-to-one.
    ///
    /// Gated on [`KbkdfPrf::SERVICE`], the KBKDF service of the hash.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `key` is shorter than 14
    ///   bytes, `iv` is not exactly `L` bytes, `label` contains a `0x00`
    ///   byte, or `out` is empty.
    /// - [`KdfError::OutputTooLong`]: `out` is longer than 536,870,911
    ///   bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `out` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `out` as passed.
    pub fn derive(
        key: &[u8],
        iv: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::SERVICE)?;
        check_kbkdf_key(key)?;
        if iv.len() != L {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        let l_bytes = check_kbkdf_label_and_output(label, out.len())?;
        Self::derive_checked(
            require_operational_for_output,
            key,
            iv,
            &[label, &[0x00], context, &l_bytes],
            out,
        )
    }

    /// Feedback-mode derivation over a pre-built `fixed_data` blob, exactly
    /// as NIST ACVP-Server `KDF-1.0` Feedback Mode vectors provide it
    /// (counterLocation "none"). Not an approved service: it makes none of
    /// [`Self::derive`]'s input checks.
    ///
    /// # Errors
    ///
    /// - `KdfError::Module(Error::NotOperational { .. })` unless
    ///   [`require_self_test_started`] admits the call; `out` untouched.
    /// - [`KdfError::OutputTooLong`]: `out.len() * 8` does not fit in 32
    ///   bits; `out` holds zeros.
    /// - The PRF's error, or `NotOperational` from the re-check; `out`
    ///   holds zeros.
    ///
    /// An empty `out` returns `Ok(())`.
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(
        key: &[u8],
        iv: &[u8],
        fixed_data: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if out.is_empty() {
            return Ok(());
        }
        zeroize_on_error(out, |out| check_bit_length(out.len()))?;
        Self::derive_checked(require_self_test_started, key, iv, &[fixed_data], out)
    }

    /// Feedback-mode variant without the gates, with an explicit per-iteration
    /// counter, exactly as SP 800-108r1 §4.2 specifies for
    /// `counterLocation = "before fixed data"`. The recurrence is
    ///
    /// ```text
    /// K(1) = PRF(K, IV || [1]_r || FixedData)
    /// K(i) = PRF(K, K(i-1) || [i]_r || FixedData)   for i = 2..n
    /// ```
    ///
    /// where `r = counter_length_bits` and `[i]_r` is the big-endian
    /// encoding of the iteration counter into the rightmost `r / 8`
    /// bytes of a 32-bit field. This is the wire shape ACVP-Server
    /// `KDF-1.0` prompts feedback groups with —
    /// `derive_with_fixed_data_internal` (r=0) is the
    /// `counterLocation = "none"` form. Not an approved service.
    ///
    /// SP 800-108r1 permits any counter width `1 <= r <= 32`; this
    /// implementation takes the byte-aligned widths 8, 16, 24 and 32.
    ///
    /// # Errors
    ///
    /// - `KdfError::Module(Error::NotOperational { .. })` unless
    ///   [`require_self_test_started`] admits the call; `out` untouched.
    /// - `KdfError::Module(Error::InvalidInput)`: `counter_length_bits` is
    ///   not 8, 16, 24 or 32; `out` holds zeros.
    /// - [`KdfError::OutputTooLong`]: `out.len() * 8` does not fit in 32
    ///   bits, or the block count exceeds 2^`counter_length_bits` − 1;
    ///   `out` holds zeros.
    /// - The PRF's error, or `NotOperational` from the re-check; `out`
    ///   holds zeros.
    ///
    /// An empty `out` returns `Ok(())`.
    #[doc(hidden)]
    pub fn derive_with_counter_internal(
        key: &[u8],
        iv: &[u8],
        fixed_data: &[u8],
        counter_length_bits: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if out.is_empty() {
            return Ok(());
        }
        zeroize_on_error(out, |out| {
            validate_counter_params::<L>(counter_length_bits, out.len())
        })?;
        Self::derive_with_counter_checked(
            require_self_test_started,
            key,
            iv,
            fixed_data,
            counter_length_bits,
            out,
        )
    }

    /// Body of the counter-bearing feedback derivation:
    /// `K(1) = PRF(K, IV || [1]_r || FixedData)`,
    /// `K(i) = PRF(K, K(i-1) || [i]_r || FixedData)`.
    fn derive_with_counter_checked(
        output_check: OutputCheck,
        key: &[u8],
        iv: &[u8],
        fixed_data: &[u8],
        counter_length_bits: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        let offset = counter_offset(counter_length_bits);
        derive_then_check(output_check, out, |out| {
            let mut prev = Zeroizing::new([0u8; L]);
            for (i, block_out) in (1..=u32::MAX).zip(out.chunks_mut(L)) {
                let mut mac = P::prf_new(key)?;
                mac.prf_update(if i == 1 { iv } else { &prev[..] });
                mac.prf_update(&i.to_be_bytes()[offset..]);
                mac.prf_update(fixed_data);
                mac.prf_finalize(&mut prev)?;
                block_out.copy_from_slice(&prev[..block_out.len()]);
            }
            Ok(())
        })
    }

    /// Body of every feedback derivation in the form with no counter:
    /// `K(0) = iv`, `K(i) = PRF(key, K(i−1) || fixed data)`. `fixed_data`
    /// is the ordered list of slices that together form the fixed data.
    fn derive_checked(
        output_check: OutputCheck,
        key: &[u8],
        iv: &[u8],
        fixed_data: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, out, |out| {
            let mut prev = Zeroizing::new([0u8; L]);
            for (i, block_out) in out.chunks_mut(L).enumerate() {
                let mut mac = P::prf_new(key)?;
                mac.prf_update(if i == 0 { iv } else { &prev[..] });
                for piece in fixed_data {
                    mac.prf_update(piece);
                }
                mac.prf_finalize(&mut prev)?;
                block_out.copy_from_slice(&prev[..block_out.len()]);
            }
            Ok(())
        })
    }
}

// ----------------------------------------------------------------------
// Public type aliases — one feedback-mode KBKDF per approved HMAC
// ----------------------------------------------------------------------

/// SP 800-108 Feedback Mode over HMAC-SHA-1.
pub type Sp800_108FeedbackHmacSha1 = Sp800_108Feedback<oxicrypt_hmac::HmacSha1, 20>;
/// SP 800-108 Feedback Mode over HMAC-SHA-224.
pub type Sp800_108FeedbackHmacSha224 = Sp800_108Feedback<oxicrypt_hmac::HmacSha224, 28>;
/// SP 800-108 Feedback Mode over HMAC-SHA-256.
pub type Sp800_108FeedbackHmacSha256 = Sp800_108Feedback<oxicrypt_hmac::HmacSha256, 32>;
/// SP 800-108 Feedback Mode over HMAC-SHA-384.
pub type Sp800_108FeedbackHmacSha384 = Sp800_108Feedback<oxicrypt_hmac::HmacSha384, 48>;
/// SP 800-108 Feedback Mode over HMAC-SHA-512.
pub type Sp800_108FeedbackHmacSha512 = Sp800_108Feedback<oxicrypt_hmac::HmacSha512, 64>;
/// SP 800-108 Feedback Mode over HMAC-SHA-512/224.
pub type Sp800_108FeedbackHmacSha512_224 = Sp800_108Feedback<oxicrypt_hmac::HmacSha512_224, 28>;
/// SP 800-108 Feedback Mode over HMAC-SHA-512/256.
pub type Sp800_108FeedbackHmacSha512_256 = Sp800_108Feedback<oxicrypt_hmac::HmacSha512_256, 32>;
/// SP 800-108 Feedback Mode over HMAC-SHA3-224.
pub type Sp800_108FeedbackHmacSha3_224 = Sp800_108Feedback<oxicrypt_hmac::HmacSha3_224, 28>;
/// SP 800-108 Feedback Mode over HMAC-SHA3-256.
pub type Sp800_108FeedbackHmacSha3_256 = Sp800_108Feedback<oxicrypt_hmac::HmacSha3_256, 32>;
/// SP 800-108 Feedback Mode over HMAC-SHA3-384.
pub type Sp800_108FeedbackHmacSha3_384 = Sp800_108Feedback<oxicrypt_hmac::HmacSha3_384, 48>;
/// SP 800-108 Feedback Mode over HMAC-SHA3-512.
pub type Sp800_108FeedbackHmacSha3_512 = Sp800_108Feedback<oxicrypt_hmac::HmacSha3_512, 64>;

// ----------------------------------------------------------------------
// SP 800-108 Feedback Mode power-up KATs
// ----------------------------------------------------------------------
//
// Each KAT below is sourced from NIST ACVP-Server `KDF-1.0`
// (`gen-val/json-files/KDF/internalProjection.json`) via the
// `oxicrypt-test-vectors` crate. Each vector provides `keyIn`, `iv`
// (non-zero-length), a pre-built `fixedData` blob, and a
// (potentially truncated) `keyOut`. Consumers run
// [`Sp800_108Feedback::derive_with_fixed_data_internal`] with the
// vendored inputs, derive `KEY_OUT.len()` bytes and compare them
// against the expected `KEY_OUT` slice.

macro_rules! kbkdf_feedback_kat_fn {
    ($name:ident, $alias:ty, $key_in:path, $iv:path, $fixed_data:path, $key_out:path) => {
        /// Power-up KAT for this SP 800-108 Feedback Mode variant.
        ///
        /// Sourced from NIST ACVP-Server `KDF-1.0` via
        /// `oxicrypt-test-vectors`; runs the derivation with the
        /// vendored `iv` and `fixedData` blob, derives `KEY_OUT.len()`
        /// bytes and compares them against the expected output.
        pub fn $name() -> Result<(), SelfTestFailure> {
            let key_out: &[u8] = &$key_out;
            let mut out = [0u8; 64];
            let Some(slice) = out.get_mut(..key_out.len()) else {
                return Err(SelfTestFailure);
            };
            if <$alias>::derive_with_fixed_data_internal(&$key_in, &$iv, &$fixed_data, slice)
                .is_err()
            {
                return Err(SelfTestFailure);
            }
            if slice == key_out {
                Ok(())
            } else {
                Err(SelfTestFailure)
            }
        }
    };
}

kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha1,
    Sp800_108FeedbackHmacSha1,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha224,
    Sp800_108FeedbackHmacSha224,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha256,
    Sp800_108FeedbackHmacSha256,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha384,
    Sp800_108FeedbackHmacSha384,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha512,
    Sp800_108FeedbackHmacSha512,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha512_224,
    Sp800_108FeedbackHmacSha512_224,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha512_256,
    Sp800_108FeedbackHmacSha512_256,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha3_224,
    Sp800_108FeedbackHmacSha3_224,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha3_256,
    Sp800_108FeedbackHmacSha3_256,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha3_384,
    Sp800_108FeedbackHmacSha3_384,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_FB_KEY_OUT
);
kbkdf_feedback_kat_fn!(
    kbkdf_feedback_self_test_sha3_512,
    Sp800_108FeedbackHmacSha3_512,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_FB_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_FB_IV,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_FB_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_FB_KEY_OUT
);

// ======================================================================
// SP 800-108 Rev. 1 Double-Pipeline Iteration Mode (§4.3,
// counterLocation="none")
// ======================================================================
//
// Recurrence:
//     A(0) = FixedData
//     A(i) = PRF(K_IN, A(i-1))
//     K(i) = PRF(K_IN, A(i) || FixedData)
//     KDF output = K(1) || K(2) || ... truncated to the requested
//                  bit length.
//
// Per SP 800-108 §4.3 the inner pipeline `A` is seeded from the
// fixed input (not from an IV), so this mode does not take an IV
// parameter. ACVP KDF-1.0 double-pipeline test groups still carry
// an `iv` field in each test case, but that field is unused in the
// counterLocation="none" form; it is not fed into the derivation
// and is not materialised as a compile-time constant here.

/// Generic SP 800-108 Rev. 1 KBKDF in Double-Pipeline Iteration Mode
/// (counterLocation=none).
///
/// `P` is the PRF (an HMAC instantiation) and `L` is the PRF output
/// length in bytes. Users talk to the type aliases below
/// ([`Sp800_108DoublePipelineHmacSha256`], etc.).
pub struct Sp800_108DoublePipeline<P: KbkdfPrf<L>, const L: usize> {
    _m: PhantomData<fn() -> P>,
}

impl<P: KbkdfPrf<L>, const L: usize> Sp800_108DoublePipeline<P, L> {
    /// Derives `out.len()` bytes from `key`, `label` and `context`, with
    /// fixed data `label || 0x00 || context || [L]_32`:
    /// `A(0) = fixed data`, `A(i) = PRF(key, A(i−1))`,
    /// `K(i) = PRF(key, A(i) || fixed data)`.
    ///
    /// Gated on [`KbkdfPrf::SERVICE`], the KBKDF service of the hash.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `key` is shorter than 14
    ///   bytes, `label` contains a `0x00` byte, or `out` is empty.
    /// - [`KdfError::OutputTooLong`]: `out` is longer than 536,870,911
    ///   bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `out` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `out` as passed.
    pub fn derive(
        key: &[u8],
        label: &[u8],
        context: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::SERVICE)?;
        check_kbkdf_key(key)?;
        let l_bytes = check_kbkdf_label_and_output(label, out.len())?;
        Self::derive_checked(
            require_operational_for_output,
            key,
            &[label, &[0x00], context, &l_bytes],
            out,
        )
    }

    /// Double-pipeline derivation over a pre-built `fixed_data` blob,
    /// exactly as NIST ACVP-Server `KDF-1.0` Double-Pipeline Iteration Mode
    /// vectors provide it (counterLocation "none"). Not an approved
    /// service: it makes none of [`Self::derive`]'s input checks.
    ///
    /// # Errors
    ///
    /// - `KdfError::Module(Error::NotOperational { .. })` unless
    ///   [`require_self_test_started`] admits the call; `out` untouched.
    /// - [`KdfError::OutputTooLong`]: `out.len() * 8` does not fit in 32
    ///   bits; `out` holds zeros.
    /// - The PRF's error, or `NotOperational` from the re-check; `out`
    ///   holds zeros.
    ///
    /// An empty `out` returns `Ok(())`.
    #[doc(hidden)]
    pub fn derive_with_fixed_data_internal(
        key: &[u8],
        fixed_data: &[u8],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if out.is_empty() {
            return Ok(());
        }
        zeroize_on_error(out, |out| check_bit_length(out.len()))?;
        Self::derive_checked(require_self_test_started, key, &[fixed_data], out)
    }

    /// Double-pipeline-iteration variant without the gates, with an explicit
    /// per-iteration counter, exactly as SP 800-108r1 §4.3 specifies
    /// for `counterLocation = "before fixed data"`. The recurrence is
    ///
    /// ```text
    /// A(1) = PRF(K, FixedData)
    /// A(i) = PRF(K, A(i-1))                         for i = 2..n
    /// K(i) = PRF(K, A(i) || [i]_r || FixedData)     for i = 1..n
    /// ```
    ///
    /// where `r = counter_length_bits` and `[i]_r` is the big-endian
    /// encoding of the iteration counter into the rightmost `r / 8`
    /// bytes of a 32-bit field. Note the asymmetry: the inner `A`
    /// chain is counter-free (counter only enters the output `K`
    /// PRF). This is the wire shape ACVP-Server `KDF-1.0` prompts
    /// double-pipeline groups with —
    /// `derive_with_fixed_data_internal` (r=0) is the
    /// `counterLocation = "none"` form. Not an approved service.
    ///
    /// SP 800-108r1 permits any counter width `1 <= r <= 32`; this
    /// implementation takes the byte-aligned widths 8, 16, 24 and 32.
    ///
    /// # Errors
    ///
    /// - `KdfError::Module(Error::NotOperational { .. })` unless
    ///   [`require_self_test_started`] admits the call; `out` untouched.
    /// - `KdfError::Module(Error::InvalidInput)`: `counter_length_bits` is
    ///   not 8, 16, 24 or 32; `out` holds zeros.
    /// - [`KdfError::OutputTooLong`]: `out.len() * 8` does not fit in 32
    ///   bits, or the block count exceeds 2^`counter_length_bits` − 1;
    ///   `out` holds zeros.
    /// - The PRF's error, or `NotOperational` from the re-check; `out`
    ///   holds zeros.
    ///
    /// An empty `out` returns `Ok(())`.
    #[doc(hidden)]
    pub fn derive_with_counter_internal(
        key: &[u8],
        fixed_data: &[u8],
        counter_length_bits: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if out.is_empty() {
            return Ok(());
        }
        zeroize_on_error(out, |out| {
            validate_counter_params::<L>(counter_length_bits, out.len())
        })?;
        Self::derive_with_counter_checked(
            require_self_test_started,
            key,
            fixed_data,
            counter_length_bits,
            out,
        )
    }

    /// Body of the counter-bearing double-pipeline derivation:
    /// `A(1) = PRF(K, FixedData)`, `A(i) = PRF(K, A(i-1))`,
    /// `K(i) = PRF(K, A(i) || [i]_r || FixedData)`. The counter enters the
    /// `K` computation only, never `A`.
    fn derive_with_counter_checked(
        output_check: OutputCheck,
        key: &[u8],
        fixed_data: &[u8],
        counter_length_bits: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        let offset = counter_offset(counter_length_bits);
        derive_then_check(output_check, out, |out| {
            let mut a = Zeroizing::new([0u8; L]);
            let mut k = Zeroizing::new([0u8; L]);
            for (i, block_out) in (1..=u32::MAX).zip(out.chunks_mut(L)) {
                let mut mac = P::prf_new(key)?;
                mac.prf_update(if i == 1 { fixed_data } else { &a[..] });
                mac.prf_finalize(&mut a)?;

                let mut mac = P::prf_new(key)?;
                mac.prf_update(&a[..]);
                mac.prf_update(&i.to_be_bytes()[offset..]);
                mac.prf_update(fixed_data);
                mac.prf_finalize(&mut k)?;
                block_out.copy_from_slice(&k[..block_out.len()]);
            }
            Ok(())
        })
    }

    /// Body of every double-pipeline derivation in the form with no
    /// counter. `fixed_data` is the ordered list of slices that together
    /// form the fixed data, which is also `A(0)`.
    fn derive_checked(
        output_check: OutputCheck,
        key: &[u8],
        fixed_data: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, out, |out| {
            let mut a = Zeroizing::new([0u8; L]);
            let mut k = Zeroizing::new([0u8; L]);
            for (i, block_out) in out.chunks_mut(L).enumerate() {
                let mut mac = P::prf_new(key)?;
                if i == 0 {
                    for piece in fixed_data {
                        mac.prf_update(piece);
                    }
                } else {
                    mac.prf_update(&a[..]);
                }
                mac.prf_finalize(&mut a)?;

                let mut mac = P::prf_new(key)?;
                mac.prf_update(&a[..]);
                for piece in fixed_data {
                    mac.prf_update(piece);
                }
                mac.prf_finalize(&mut k)?;
                block_out.copy_from_slice(&k[..block_out.len()]);
            }
            Ok(())
        })
    }
}

// ----------------------------------------------------------------------
// Public type aliases — one double-pipeline KBKDF per approved HMAC
// ----------------------------------------------------------------------

/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-1.
pub type Sp800_108DoublePipelineHmacSha1 = Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha1, 20>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-224.
pub type Sp800_108DoublePipelineHmacSha224 = Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha224, 28>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-256.
pub type Sp800_108DoublePipelineHmacSha256 = Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha256, 32>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-384.
pub type Sp800_108DoublePipelineHmacSha384 = Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha384, 48>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-512.
pub type Sp800_108DoublePipelineHmacSha512 = Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha512, 64>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-512/224.
pub type Sp800_108DoublePipelineHmacSha512_224 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha512_224, 28>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA-512/256.
pub type Sp800_108DoublePipelineHmacSha512_256 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha512_256, 32>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA3-224.
pub type Sp800_108DoublePipelineHmacSha3_224 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha3_224, 28>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA3-256.
pub type Sp800_108DoublePipelineHmacSha3_256 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha3_256, 32>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA3-384.
pub type Sp800_108DoublePipelineHmacSha3_384 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha3_384, 48>;
/// SP 800-108 Double-Pipeline Iteration Mode over HMAC-SHA3-512.
pub type Sp800_108DoublePipelineHmacSha3_512 =
    Sp800_108DoublePipeline<oxicrypt_hmac::HmacSha3_512, 64>;

// ----------------------------------------------------------------------
// SP 800-108 Double-Pipeline Iteration Mode power-up KATs
// ----------------------------------------------------------------------

macro_rules! kbkdf_dp_kat_fn {
    ($name:ident, $alias:ty, $key_in:path, $fixed_data:path, $key_out:path) => {
        /// Power-up KAT for this SP 800-108 Double-Pipeline Iteration
        /// Mode variant.
        ///
        /// Sourced from NIST ACVP-Server `KDF-1.0` via
        /// `oxicrypt-test-vectors`; runs the derivation with the
        /// vendored `fixedData` blob, derives `KEY_OUT.len()` bytes and
        /// compares them against the expected output.
        pub fn $name() -> Result<(), SelfTestFailure> {
            let key_out: &[u8] = &$key_out;
            let mut out = [0u8; 64];
            let Some(slice) = out.get_mut(..key_out.len()) else {
                return Err(SelfTestFailure);
            };
            if <$alias>::derive_with_fixed_data_internal(&$key_in, &$fixed_data, slice).is_err() {
                return Err(SelfTestFailure);
            }
            if slice == key_out {
                Ok(())
            } else {
                Err(SelfTestFailure)
            }
        }
    };
}

kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha1,
    Sp800_108DoublePipelineHmacSha1,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA_1_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha224,
    Sp800_108DoublePipelineHmacSha224,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_224_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha256,
    Sp800_108DoublePipelineHmacSha256,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_256_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha384,
    Sp800_108DoublePipelineHmacSha384,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_384_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha512,
    Sp800_108DoublePipelineHmacSha512,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha512_224,
    Sp800_108DoublePipelineHmacSha512_224,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_224_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha512_256,
    Sp800_108DoublePipelineHmacSha512_256,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA2_512_256_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha3_224,
    Sp800_108DoublePipelineHmacSha3_224,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_224_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha3_256,
    Sp800_108DoublePipelineHmacSha3_256,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_256_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha3_384,
    Sp800_108DoublePipelineHmacSha3_384,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_384_KBKDF_DP_KEY_OUT
);
kbkdf_dp_kat_fn!(
    kbkdf_dp_self_test_sha3_512,
    Sp800_108DoublePipelineHmacSha3_512,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_DP_KEY_IN,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_DP_FIXED_DATA,
    oxicrypt_test_vectors::HMAC_SHA3_512_KBKDF_DP_KEY_OUT
);

// ======================================================================
// PBKDF2 — SP 800-132
// ======================================================================
//
// PBKDF2 (Password-Based Key Derivation Function 2, RFC 8018 §5.2,
// approved under SP 800-132) iterates HMAC to derive a key from a
// password and salt:
//
//     DK = T1 || T2 || ... || Tdklen/hlen
//     Ti = F(Password, Salt, c, i)
//     F(Password, Salt, c, i) = U1 ^ U2 ^ ... ^ Uc
//     U1 = PRF(Password, Salt || INT(i))
//     Uj = PRF(Password, U_{j-1})
//
// INT(i) is a 4-byte big-endian encoding of the block index (1-based).

/// PBKDF2 instance, generic over the HMAC PRF.
///
/// Keys derived from passwords are for storage applications only. FIPS
/// 140-3 IG D.N: "keys derived from passwords, as shown in SP 800-132, may
/// only be used in storage applications."
///
/// `P` is a [`Pbkdf2Prf`] implementation (e.g. [`oxicrypt_hmac::HmacSha256`]),
/// `L` is the PRF output length in bytes.
///
/// # Usage
///
/// ```ignore
/// let mut dk = [0u8; 32];
/// Pbkdf2HmacSha256::derive(b"a password of 10 bytes or more", &salt_16_or_more, 10_000, &mut dk)?;
/// ```
pub struct Pbkdf2<P: Pbkdf2Prf<L>, const L: usize> {
    _m: PhantomData<fn() -> P>,
}

/// The shortest password [`Pbkdf2::derive`] accepts, in bytes. SP 800-132
/// Appendix A.1: "Passwords shorter than 10 characters are usually
/// considered to be weak."
const PBKDF2_MIN_PASSWORD_LEN: usize = 10;

/// The shortest salt [`Pbkdf2::derive`] accepts, in bytes. SP 800-132
/// §5.1: "The length of the randomly-generated portion of the salt shall
/// be at least 128 bits." The whole salt is held to it.
const PBKDF2_MIN_SALT_LEN: usize = 16;

/// The lowest iteration count [`Pbkdf2::derive`] accepts. SP 800-132 §5.2:
/// "A minimum iteration count of 1,000 is recommended."
const PBKDF2_MIN_ITERATIONS: u32 = 1_000;

/// The shortest output [`Pbkdf2::derive`] produces, in bytes. SP 800-132
/// §5: "The kLen value shall be at least 112 bits in length."
const PBKDF2_MIN_OUT_LEN: usize = 14;

impl<P: Pbkdf2Prf<L>, const L: usize> Pbkdf2<P, L> {
    /// Derives the SP 800-132 master key, `out.len()` bytes, from
    /// `password`, `salt` and `iterations` (SP 800-132 §5.3,
    /// RFC 8018 §5.2).
    ///
    /// Keys derived from passwords are for storage applications only.
    ///
    /// Gated on [`Pbkdf2Prf::SERVICE`], the PBKDF2 service of the hash,
    /// which no CNSA profile admits.
    ///
    /// # Errors
    ///
    /// The first of, in this order:
    /// - `KdfError::Module(Error::NotOperational { .. })`: the module is not
    ///   operational.
    /// - `KdfError::Module(Error::AlgorithmRestricted { .. })`: the active
    ///   profile does not admit the service.
    /// - `KdfError::Module(Error::InvalidInput)`: `password` is shorter than
    ///   10 bytes, `salt` is shorter than 16 bytes, `iterations` is below
    ///   1,000, or `out` is shorter than 14 bytes.
    /// - [`KdfError::OutputTooLong`]: `out` is longer than (2^32 − 1) × `L`
    ///   bytes.
    /// - The PRF's error, or `NotOperational` when the module leaves
    ///   `Operational` before the output is released; `out` then holds
    ///   zeros.
    ///
    /// Every refusal before the derivation leaves `out` as passed.
    pub fn derive(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_operational()?;
        require_allowed(P::SERVICE)?;
        if password.len() < PBKDF2_MIN_PASSWORD_LEN
            || salt.len() < PBKDF2_MIN_SALT_LEN
            || iterations < PBKDF2_MIN_ITERATIONS
            || out.len() < PBKDF2_MIN_OUT_LEN
        {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        if u32::try_from(out.len().div_ceil(L)).is_err() {
            return Err(KdfError::OutputTooLong);
        }
        Self::derive_checked(
            require_operational_for_output,
            password,
            salt,
            iterations,
            out,
        )
    }

    /// PBKDF2 for the power-up CAST, without the gate and without the
    /// iteration floor, which IG 10.3.A item 8 does not apply to a CAST.
    pub(crate) fn derive_internal(
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        require_self_test_started()?;
        if iterations == 0 {
            return Err(KdfError::Module(Error::InvalidInput));
        }
        Self::derive_checked(require_self_test_started, password, salt, iterations, out)
    }

    /// Body of every PBKDF2 derivation:
    /// `T_i = U_1 ^ … ^ U_c`, `U_1 = PRF(password, salt || INT(i))`,
    /// `U_j = PRF(password, U_{j−1})`.
    fn derive_checked(
        output_check: OutputCheck,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), KdfError> {
        derive_then_check(output_check, out, |out| {
            for (block_idx, block_out) in (1..=u32::MAX).zip(out.chunks_mut(L)) {
                let mut mac = P::prf_new(password)?;
                mac.prf_update(salt);
                mac.prf_update(&block_idx.to_be_bytes());
                let mut u_prev = Zeroizing::new([0u8; L]);
                mac.prf_finalize(&mut u_prev)?;
                let mut xor_fold = Zeroizing::new(*u_prev);
                for _ in 1..iterations {
                    let mut mac = P::prf_new(password)?;
                    mac.prf_update(&u_prev[..]);
                    mac.prf_finalize(&mut u_prev)?;
                    for (t, u) in xor_fold.iter_mut().zip(u_prev.iter()) {
                        *t ^= u;
                    }
                }
                block_out.copy_from_slice(&xor_fold[..block_out.len()]);
            }
            Ok(())
        })
    }
}

// ----------------------------------------------------------------------
// Public type aliases — one PBKDF2 per approved HMAC
// ----------------------------------------------------------------------

/// PBKDF2 with HMAC-SHA-1.
pub type Pbkdf2HmacSha1 = Pbkdf2<oxicrypt_hmac::HmacSha1, 20>;
/// PBKDF2 with HMAC-SHA-224.
pub type Pbkdf2HmacSha224 = Pbkdf2<oxicrypt_hmac::HmacSha224, 28>;
/// PBKDF2 with HMAC-SHA-256.
pub type Pbkdf2HmacSha256 = Pbkdf2<oxicrypt_hmac::HmacSha256, 32>;
/// PBKDF2 with HMAC-SHA-384.
pub type Pbkdf2HmacSha384 = Pbkdf2<oxicrypt_hmac::HmacSha384, 48>;
/// PBKDF2 with HMAC-SHA-512.
pub type Pbkdf2HmacSha512 = Pbkdf2<oxicrypt_hmac::HmacSha512, 64>;
/// PBKDF2 with HMAC-SHA-512/224.
pub type Pbkdf2HmacSha512_224 = Pbkdf2<oxicrypt_hmac::HmacSha512_224, 28>;
/// PBKDF2 with HMAC-SHA-512/256.
pub type Pbkdf2HmacSha512_256 = Pbkdf2<oxicrypt_hmac::HmacSha512_256, 32>;
/// PBKDF2 with HMAC-SHA3-224.
pub type Pbkdf2HmacSha3_224 = Pbkdf2<oxicrypt_hmac::HmacSha3_224, 28>;
/// PBKDF2 with HMAC-SHA3-256.
pub type Pbkdf2HmacSha3_256 = Pbkdf2<oxicrypt_hmac::HmacSha3_256, 32>;
/// PBKDF2 with HMAC-SHA3-384.
pub type Pbkdf2HmacSha3_384 = Pbkdf2<oxicrypt_hmac::HmacSha3_384, 48>;
/// PBKDF2 with HMAC-SHA3-512.
pub type Pbkdf2HmacSha3_512 = Pbkdf2<oxicrypt_hmac::HmacSha3_512, 64>;

// ----------------------------------------------------------------------
// PBKDF2 power-up KATs
// ----------------------------------------------------------------------

/// Power-up CAST for PBKDF2 (SP 800-132), on PBKDF2-HMAC-SHA2-224.
///
/// Derives a master key from a fixed password, salt and iteration count
/// with SP 800-132 §5.3 and compares it byte for byte to the expected
/// value from NIST ACVP-Server `PBKDF-1.0` (see `pbkdf2_cast_vector`).
/// The inputs meet FIPS 140-3 IG 10.3.A item 8: the iteration count is
/// 398, at least two ("The Iteration Count parameter does not need to be
/// among those supported by the module in the approved mode"), and the
/// 53-byte password, 224-bit salt and 240-bit master key are lengths
/// [`Pbkdf2::derive`] accepts. It runs through the crate-private
/// derivation, which does not apply the iteration floor of 1,000.
/// HMAC-SHA2-224, the PRF, has its own power-up CAST in `oxicrypt-hmac`.
pub fn pbkdf2_self_test_sha224() -> Result<(), SelfTestFailure> {
    use pbkdf2_cast_vector::pbkdf2_hmac_sha2_224 as v;
    let mut mk = [0u8; v::DERIVED_KEY.len()];
    Pbkdf2HmacSha224::derive_internal(&v::PASSWORD, &v::SALT, v::ITERATIONS, &mut mk)
        .map_err(|_| SelfTestFailure)?;
    if mk == v::DERIVED_KEY {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

// ======================================================================
// Power-up KAT inventory
// (HKDF + SP 800-108 Counter + Feedback + Double-Pipeline + PBKDF2)
// ======================================================================

/// Power-up self-tests of this crate, run by the module's power-up
/// sequence: one per HKDF variant, one per SP 800-108 mode and PRF, and
/// one PBKDF2 CAST. The KBKDF entries exceed IG 10.3.A, which requires
/// one KBKDF CAST covering a single mode-and-PRF option.
pub const KATS: &[KatEntry] = &[
    // --- HKDF (SP 800-56C Rev 2 Two-Step KDA-HKDF, hybrid) -----------
    KatEntry {
        name: "HKDF-SHA-224 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha224,
    },
    KatEntry {
        name: "HKDF-SHA-256 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha256,
    },
    KatEntry {
        name: "HKDF-SHA-384 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha384,
    },
    KatEntry {
        name: "HKDF-SHA-512 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha512,
    },
    KatEntry {
        name: "HKDF-SHA-512/224 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha512_224,
    },
    KatEntry {
        name: "HKDF-SHA-512/256 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha512_256,
    },
    KatEntry {
        name: "HKDF-SHA3-224 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha3_224,
    },
    KatEntry {
        name: "HKDF-SHA3-256 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha3_256,
    },
    KatEntry {
        name: "HKDF-SHA3-384 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha3_384,
    },
    KatEntry {
        name: "HKDF-SHA3-512 KAT (NIST ACVP-Server KDA-HKDF-Sp800-56Cr2, hybrid)",
        run: hkdf_self_test_sha3_512,
    },
    // --- SP 800-108 Counter Mode KBKDF (11 entries) ------------------
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-1 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha1,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha224,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha256,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha384,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha512,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-512/224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha512_224,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA-512/256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha512_256,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA3-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha3_224,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA3-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha3_256,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA3-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha3_384,
    },
    KatEntry {
        name: "SP 800-108 Counter HMAC-SHA3-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_counter_self_test_sha3_512,
    },
    // --- SP 800-108 Feedback Mode KBKDF (11 entries) -----------------
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-1 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha1,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha224,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha256,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha384,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha512,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-512/224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha512_224,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA-512/256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha512_256,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA3-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha3_224,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA3-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha3_256,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA3-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha3_384,
    },
    KatEntry {
        name: "SP 800-108 Feedback HMAC-SHA3-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_feedback_self_test_sha3_512,
    },
    // --- SP 800-108 Double-Pipeline Iteration Mode KBKDF (11 entries) -
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-1 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha1,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha224,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha256,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha384,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha512,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-512/224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha512_224,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA-512/256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha512_256,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA3-224 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha3_224,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA3-256 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha3_256,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA3-384 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha3_384,
    },
    KatEntry {
        name: "SP 800-108 Double-Pipeline HMAC-SHA3-512 KAT (NIST ACVP-Server KDF-1.0, truncated)",
        run: kbkdf_dp_self_test_sha3_512,
    },
    // --- PBKDF2 (SP 800-132) -----------------------------------------------
    KatEntry {
        name: "PBKDF2-HMAC-SHA2-224 CAST (SP 800-132 master key, NIST ACVP-Server PBKDF-1.0)",
        run: pbkdf2_self_test_sha224,
    },
];

// ----------------------------------------------------------------------
// Unit tests
// ----------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{
        HkdfSha3_256, HkdfSha256, HkdfSha512, KdfError, Pbkdf2HmacSha1, Pbkdf2HmacSha256,
        Pbkdf2HmacSha512, Sp800_108CounterHmacSha3_256, Sp800_108CounterHmacSha256,
        Sp800_108DoublePipelineHmacSha3_256, Sp800_108DoublePipelineHmacSha256,
        Sp800_108FeedbackHmacSha3_256, Sp800_108FeedbackHmacSha256, hkdf_self_test_sha3_224,
        hkdf_self_test_sha3_256, hkdf_self_test_sha3_384, hkdf_self_test_sha3_512,
        hkdf_self_test_sha224, hkdf_self_test_sha256, hkdf_self_test_sha384, hkdf_self_test_sha512,
        hkdf_self_test_sha512_224, hkdf_self_test_sha512_256, kbkdf_counter_self_test_sha1,
        kbkdf_counter_self_test_sha3_224, kbkdf_counter_self_test_sha3_256,
        kbkdf_counter_self_test_sha3_384, kbkdf_counter_self_test_sha3_512,
        kbkdf_counter_self_test_sha224, kbkdf_counter_self_test_sha256,
        kbkdf_counter_self_test_sha384, kbkdf_counter_self_test_sha512,
        kbkdf_counter_self_test_sha512_224, kbkdf_counter_self_test_sha512_256,
        kbkdf_dp_self_test_sha1, kbkdf_dp_self_test_sha3_224, kbkdf_dp_self_test_sha3_256,
        kbkdf_dp_self_test_sha3_384, kbkdf_dp_self_test_sha3_512, kbkdf_dp_self_test_sha224,
        kbkdf_dp_self_test_sha256, kbkdf_dp_self_test_sha384, kbkdf_dp_self_test_sha512,
        kbkdf_dp_self_test_sha512_224, kbkdf_dp_self_test_sha512_256,
        kbkdf_feedback_self_test_sha1, kbkdf_feedback_self_test_sha3_224,
        kbkdf_feedback_self_test_sha3_256, kbkdf_feedback_self_test_sha3_384,
        kbkdf_feedback_self_test_sha3_512, kbkdf_feedback_self_test_sha224,
        kbkdf_feedback_self_test_sha256, kbkdf_feedback_self_test_sha384,
        kbkdf_feedback_self_test_sha512, kbkdf_feedback_self_test_sha512_224,
        kbkdf_feedback_self_test_sha512_256, pbkdf2_self_test_sha224,
    };

    // RFC 5869 §A.1 Test Case 1, an independently published vector for
    // the public HKDF functions. NIST coverage of HKDF-SHA-256 is the
    // power-up KAT (KDA-HKDF-Sp800-56Cr2).
    const RFC5869_IKM: [u8; 22] = [0x0b; 22];
    const RFC5869_SALT: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    const RFC5869_INFO: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    const RFC5869_SHA256_PRK: [u8; 32] = [
        0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf, 0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba,
        0x63, 0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31, 0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2,
        0xb3, 0xe5,
    ];
    const RFC5869_SHA256_OKM: [u8; 42] = [
        0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f,
        0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4,
        0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
    ];

    // Local fixed inputs for the cross-check KBKDF unit tests below.
    // These do not participate in the power-up KAT, which pulls its
    // vector from `oxicrypt_test_vectors`; these tests exercise the
    // public API with stable,
    // non-NIST inputs to prove determinism, domain separation, and
    // the SP 800-108 §4.1 bit-length binding.
    const KBKDF_KAT_KEY: [u8; 20] = [0x0b; 20];
    const KBKDF_KAT_LABEL: &[u8] = b"oxicrypt KBKDF counter";
    const KBKDF_KAT_CONTEXT: &[u8] = b"fips-kdf self test";
    use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests};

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

    fn ensure_initialized() {
        const ALL: &[KatEntry] = super::KATS;
        let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, ALL);
    }

    #[test]
    fn boot_self_tests_all_pass() {
        ensure_initialized();
        assert!(hkdf_self_test_sha224().is_ok());
        assert!(hkdf_self_test_sha256().is_ok());
        assert!(hkdf_self_test_sha384().is_ok());
        assert!(hkdf_self_test_sha512().is_ok());
        assert!(hkdf_self_test_sha512_224().is_ok());
        assert!(hkdf_self_test_sha512_256().is_ok());
        assert!(hkdf_self_test_sha3_224().is_ok());
        assert!(hkdf_self_test_sha3_256().is_ok());
        assert!(hkdf_self_test_sha3_384().is_ok());
        assert!(hkdf_self_test_sha3_512().is_ok());
    }

    #[test]
    fn hkdf_sha256_rfc5869_test_case_1_public_api() {
        ensure_initialized();
        let ikm = RFC5869_IKM;
        let mut prk = [0u8; 32];
        HkdfSha256::extract(Some(&RFC5869_SALT), &ikm, &mut prk).unwrap();
        assert_eq!(prk, RFC5869_SHA256_PRK);
        let mut okm = [0u8; 42];
        HkdfSha256::expand(&prk, &RFC5869_INFO, &mut okm).unwrap();
        assert_eq!(okm, RFC5869_SHA256_OKM);
        let mut okm = [0u8; 42];
        HkdfSha256::derive(Some(&RFC5869_SALT), &ikm, &RFC5869_INFO, &mut okm).unwrap();
        assert_eq!(okm, RFC5869_SHA256_OKM);
    }

    #[test]
    fn hkdf_empty_salt_is_none_equivalent_to_zero_salt() {
        ensure_initialized();
        // RFC 5869 §2.2: a `None` salt is `HashLen` zero bytes.
        let ikm = RFC5869_IKM;
        let zero = [0u8; 32];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        HkdfSha256::extract(None, &ikm, &mut a).unwrap();
        HkdfSha256::extract(Some(&zero), &ikm, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn hkdf_expand_output_too_long_is_rejected() {
        ensure_initialized();
        // 256 * 32 = 8192 > 255 * 32 = 8160.
        let mut okm = [0u8; 256 * 32];
        match HkdfSha256::expand(&RFC5869_SHA256_PRK, &RFC5869_INFO, &mut okm) {
            Err(KdfError::OutputTooLong) => {}
            Err(other) => panic!("expected OutputTooLong, got other err: {other:?}"),
            Ok(()) => panic!("expected OutputTooLong, got Ok"),
        }
    }

    #[test]
    fn hkdf_expand_empty_okm_is_refused() {
        ensure_initialized();
        let mut okm: [u8; 0] = [];
        assert_eq!(
            HkdfSha256::expand(&RFC5869_SHA256_PRK, &RFC5869_INFO, &mut okm),
            Err(KdfError::Module(Error::InvalidInput))
        );
    }

    #[test]
    fn hkdf_sha3_256_short_derive_deterministic() {
        ensure_initialized();
        // The SHA-3 PRF path with an output shorter than L.
        let ikm = RFC5869_IKM;
        let mut a = [0u8; 10];
        let mut b = [0u8; 10];
        HkdfSha3_256::derive(Some(&RFC5869_SALT), &ikm, &RFC5869_INFO, &mut a).unwrap();
        HkdfSha3_256::derive(Some(&RFC5869_SALT), &ikm, &RFC5869_INFO, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn hkdf_sha512_derive_is_deterministic() {
        ensure_initialized();
        let ikm = RFC5869_IKM;
        let mut a = [0u8; 100];
        let mut b = [0u8; 100];
        HkdfSha512::derive(Some(&RFC5869_SALT), &ikm, &RFC5869_INFO, &mut a).unwrap();
        HkdfSha512::derive(Some(&RFC5869_SALT), &ikm, &RFC5869_INFO, &mut b).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn kdferror_wraps_module_errors() {
        ensure_initialized();
        // Confirm the From impl plumbs a module error through.
        let e: KdfError = Error::NotOperational {
            current: State::PowerOff,
        }
        .into();
        assert!(matches!(e, KdfError::Module(_)));
    }

    // ----- SP 800-108 Counter Mode --------------------------------------

    #[test]
    fn kbkdf_counter_boot_self_tests_all_pass() {
        ensure_initialized();
        assert!(kbkdf_counter_self_test_sha1().is_ok());
        assert!(kbkdf_counter_self_test_sha224().is_ok());
        assert!(kbkdf_counter_self_test_sha256().is_ok());
        assert!(kbkdf_counter_self_test_sha384().is_ok());
        assert!(kbkdf_counter_self_test_sha512().is_ok());
        assert!(kbkdf_counter_self_test_sha512_224().is_ok());
        assert!(kbkdf_counter_self_test_sha512_256().is_ok());
        assert!(kbkdf_counter_self_test_sha3_224().is_ok());
        assert!(kbkdf_counter_self_test_sha3_256().is_ok());
        assert!(kbkdf_counter_self_test_sha3_384().is_ok());
        assert!(kbkdf_counter_self_test_sha3_512().is_ok());
    }

    #[test]
    fn kbkdf_counter_public_api_is_deterministic() {
        ensure_initialized();
        // Correctness is the power-up KAT's, on NIST ACVP-Server vectors;
        // this checks the public function is deterministic and non-zero.
        let mut a = [0u8; 42];
        let mut b = [0u8; 42];
        Sp800_108CounterHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108CounterHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 42]);
    }

    #[test]
    fn kbkdf_counter_short_output_truncates_last_block() {
        ensure_initialized();
        ensure_initialized();
        let mut full = [0u8; 32];
        Sp800_108CounterHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut full,
        )
        .unwrap();
        // 17 bytes is under one 32-byte HMAC-SHA-256 output, so one
        // iteration runs, but [L]_32 is 136 bits instead of 256 (SP 800-108
        // Rev. 1 §4.1), so the short output is not a prefix of the full one.
        let mut short = [0u8; 17];
        Sp800_108CounterHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut short,
        )
        .unwrap();
        assert_ne!(&short[..], &full[..17]);
    }

    #[test]
    fn kbkdf_counter_empty_output_is_refused() {
        ensure_initialized();
        let mut empty: [u8; 0] = [];
        assert_eq!(
            Sp800_108CounterHmacSha256::derive(
                &KBKDF_KAT_KEY,
                KBKDF_KAT_LABEL,
                KBKDF_KAT_CONTEXT,
                &mut empty,
            ),
            Err(KdfError::Module(Error::InvalidInput))
        );
    }

    #[test]
    fn kbkdf_counter_sha3_multi_block() {
        ensure_initialized();
        // SHA3-256 has L=32, so 42 bytes requires n=2 blocks —
        // exercises the counter increment path under a sponge PRF.
        ensure_initialized();
        let mut a = [0u8; 42];
        let mut b = [0u8; 42];
        Sp800_108CounterHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108CounterHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn kbkdf_counter_distinct_contexts_diverge() {
        ensure_initialized();
        // Domain separation: changing Context must produce different
        // output for the same (K, Label, L).
        ensure_initialized();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        Sp800_108CounterHmacSha256::derive(&KBKDF_KAT_KEY, KBKDF_KAT_LABEL, b"ctx A", &mut a)
            .unwrap();
        Sp800_108CounterHmacSha256::derive(&KBKDF_KAT_KEY, KBKDF_KAT_LABEL, b"ctx B", &mut b)
            .unwrap();
        assert_ne!(a, b);
    }

    // ----- SP 800-108 Feedback Mode -------------------------------------

    /// An IV of `L` bytes for the SHA-256 and SHA3-256 feedback tests.
    const KBKDF_FB_IV: [u8; 32] = [0x5a; 32];

    #[test]
    fn kbkdf_feedback_boot_self_tests_all_pass() {
        ensure_initialized();
        assert!(kbkdf_feedback_self_test_sha1().is_ok());
        assert!(kbkdf_feedback_self_test_sha224().is_ok());
        assert!(kbkdf_feedback_self_test_sha256().is_ok());
        assert!(kbkdf_feedback_self_test_sha384().is_ok());
        assert!(kbkdf_feedback_self_test_sha512().is_ok());
        assert!(kbkdf_feedback_self_test_sha512_224().is_ok());
        assert!(kbkdf_feedback_self_test_sha512_256().is_ok());
        assert!(kbkdf_feedback_self_test_sha3_224().is_ok());
        assert!(kbkdf_feedback_self_test_sha3_256().is_ok());
        assert!(kbkdf_feedback_self_test_sha3_384().is_ok());
        assert!(kbkdf_feedback_self_test_sha3_512().is_ok());
    }

    #[test]
    fn kbkdf_feedback_public_api_is_deterministic() {
        ensure_initialized();
        let mut a = [0u8; 42];
        let mut b = [0u8; 42];
        Sp800_108FeedbackHmacSha256::derive(
            &KBKDF_KAT_KEY,
            &KBKDF_FB_IV,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108FeedbackHmacSha256::derive(
            &KBKDF_KAT_KEY,
            &KBKDF_FB_IV,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 42]);
    }

    #[test]
    fn kbkdf_feedback_distinct_ivs_diverge() {
        ensure_initialized();
        // Per SP 800-108 §4.2, the IV seeds K(0), so different IVs
        // must produce different outputs for the same (K, fixed data).
        ensure_initialized();
        let iv_a = [0x11u8; 32];
        let iv_b = [0x22u8; 32];
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        Sp800_108FeedbackHmacSha256::derive(
            &KBKDF_KAT_KEY,
            &iv_a,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108FeedbackHmacSha256::derive(
            &KBKDF_KAT_KEY,
            &iv_b,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn kbkdf_feedback_sha3_multi_block() {
        ensure_initialized();
        let mut a = [0u8; 80];
        let mut b = [0u8; 80];
        Sp800_108FeedbackHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            &KBKDF_FB_IV,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108FeedbackHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            &KBKDF_FB_IV,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    // ----- SP 800-108 Double-Pipeline Iteration Mode --------------------

    #[test]
    fn kbkdf_dp_boot_self_tests_all_pass() {
        ensure_initialized();
        assert!(kbkdf_dp_self_test_sha1().is_ok());
        assert!(kbkdf_dp_self_test_sha224().is_ok());
        assert!(kbkdf_dp_self_test_sha256().is_ok());
        assert!(kbkdf_dp_self_test_sha384().is_ok());
        assert!(kbkdf_dp_self_test_sha512().is_ok());
        assert!(kbkdf_dp_self_test_sha512_224().is_ok());
        assert!(kbkdf_dp_self_test_sha512_256().is_ok());
        assert!(kbkdf_dp_self_test_sha3_224().is_ok());
        assert!(kbkdf_dp_self_test_sha3_256().is_ok());
        assert!(kbkdf_dp_self_test_sha3_384().is_ok());
        assert!(kbkdf_dp_self_test_sha3_512().is_ok());
    }

    #[test]
    fn kbkdf_dp_public_api_is_deterministic() {
        ensure_initialized();
        let mut a = [0u8; 42];
        let mut b = [0u8; 42];
        Sp800_108DoublePipelineHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108DoublePipelineHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 42]);
    }

    #[test]
    fn kbkdf_dp_distinct_contexts_diverge() {
        ensure_initialized();
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        Sp800_108DoublePipelineHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            b"ctx A",
            &mut a,
        )
        .unwrap();
        Sp800_108DoublePipelineHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            b"ctx B",
            &mut b,
        )
        .unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn kbkdf_dp_sha3_multi_block() {
        ensure_initialized();
        let mut a = [0u8; 80];
        let mut b = [0u8; 80];
        Sp800_108DoublePipelineHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut a,
        )
        .unwrap();
        Sp800_108DoublePipelineHmacSha3_256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut b,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn kbkdf_three_modes_yield_distinct_output() {
        ensure_initialized();
        // The three SP 800-108 modes must yield distinct output for
        // the same (K, Label, Context, L) because their recurrences
        // differ. Guards against accidental mode crosswiring.
        ensure_initialized();
        let mut c = [0u8; 32];
        let mut f = [0u8; 32];
        let mut d = [0u8; 32];
        Sp800_108CounterHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut c,
        )
        .unwrap();
        Sp800_108FeedbackHmacSha256::derive(
            &KBKDF_KAT_KEY,
            &KBKDF_FB_IV,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut f,
        )
        .unwrap();
        Sp800_108DoublePipelineHmacSha256::derive(
            &KBKDF_KAT_KEY,
            KBKDF_KAT_LABEL,
            KBKDF_KAT_CONTEXT,
            &mut d,
        )
        .unwrap();
        assert_ne!(c, f);
        assert_ne!(c, d);
        assert_ne!(f, d);
    }

    // ==================================================================
    // PBKDF2 tests
    // ==================================================================

    #[test]
    fn pbkdf2_self_test_passes() {
        ensure_initialized();
        pbkdf2_self_test_sha224().unwrap();
    }

    #[test]
    fn pbkdf2_sha1_rfc6070_c2() {
        ensure_initialized();
        // RFC 6070 Test Case 2: P="password", S="salt", c=2, dkLen=20
        let expected: [u8; 20] = [
            0xea, 0x6c, 0x01, 0x4d, 0xc7, 0x2d, 0x6f, 0x8c, 0xcd, 0x1e, 0xd9, 0x2a, 0xce, 0x1d,
            0x41, 0xf0, 0xd8, 0xde, 0x89, 0x57,
        ];
        let mut dk = [0u8; 20];
        Pbkdf2HmacSha1::derive_internal(b"password", b"salt", 2, &mut dk).unwrap();
        assert_eq!(dk, expected);
    }

    #[test]
    fn pbkdf2_sha256_c4096() {
        ensure_initialized();
        // P="password", S="salt", c=4096, dkLen=32 (SHA-256)
        let expected: [u8; 32] = [
            0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d, 0xb6, 0x84, 0x5c,
            0x4c, 0x8d, 0x96, 0x28, 0x93, 0xa0, 0x01, 0xce, 0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73,
            0xaa, 0x98, 0x13, 0x4a,
        ];
        let mut dk = [0u8; 32];
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt", 4096, &mut dk).unwrap();
        assert_eq!(dk, expected);
    }

    #[test]
    fn pbkdf2_sha512_c1() {
        ensure_initialized();
        // P="password", S="salt", c=1, dkLen=64 (SHA-512)
        let expected: [u8; 64] = [
            0x86, 0x7f, 0x70, 0xcf, 0x1a, 0xde, 0x02, 0xcf, 0xf3, 0x75, 0x25, 0x99, 0xa3, 0xa5,
            0x3d, 0xc4, 0xaf, 0x34, 0xc7, 0xa6, 0x69, 0x81, 0x5a, 0xe5, 0xd5, 0x13, 0x55, 0x4e,
            0x1c, 0x8c, 0xf2, 0x52, 0xc0, 0x2d, 0x47, 0x0a, 0x28, 0x5a, 0x05, 0x01, 0xba, 0xd9,
            0x99, 0xbf, 0xe9, 0x43, 0xc0, 0x8f, 0x05, 0x02, 0x35, 0xd7, 0xd6, 0x8b, 0x1d, 0xa5,
            0x5e, 0x63, 0xf7, 0x3b, 0x60, 0xa5, 0x7f, 0xce,
        ];
        let mut dk = [0u8; 64];
        Pbkdf2HmacSha512::derive_internal(b"password", b"salt", 1, &mut dk).unwrap();
        assert_eq!(dk, expected);
    }

    #[test]
    fn pbkdf2_multi_block_output() {
        ensure_initialized();
        // Output longer than one HMAC block requires multiple blocks.
        // SHA-256 output is 32 bytes; request 48 bytes → 2 PBKDF2 blocks.
        let mut dk = [0u8; 48];
        Pbkdf2HmacSha256::derive_internal(b"pass", b"sa", 1, &mut dk).unwrap();
        // Block 2 was written.
        assert_ne!(&dk[32..], &[0u8; 16]);
    }

    #[test]
    fn pbkdf2_deterministic() {
        ensure_initialized();
        let mut dk1 = [0u8; 32];
        let mut dk2 = [0u8; 32];
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt", 2, &mut dk1).unwrap();
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt", 2, &mut dk2).unwrap();
        assert_eq!(dk1, dk2);
    }

    #[test]
    fn pbkdf2_different_passwords_differ() {
        ensure_initialized();
        let mut dk1 = [0u8; 32];
        let mut dk2 = [0u8; 32];
        Pbkdf2HmacSha256::derive_internal(b"pass-a", b"salt", 1, &mut dk1).unwrap();
        Pbkdf2HmacSha256::derive_internal(b"pass-b", b"salt", 1, &mut dk2).unwrap();
        assert_ne!(dk1, dk2);
    }

    #[test]
    fn pbkdf2_different_salts_differ() {
        ensure_initialized();
        let mut dk1 = [0u8; 32];
        let mut dk2 = [0u8; 32];
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt-a", 1, &mut dk1).unwrap();
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt-b", 1, &mut dk2).unwrap();
        assert_ne!(dk1, dk2);
    }

    #[test]
    fn pbkdf2_different_iterations_differ() {
        ensure_initialized();
        let mut dk1 = [0u8; 32];
        let mut dk2 = [0u8; 32];
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt", 1, &mut dk1).unwrap();
        Pbkdf2HmacSha256::derive_internal(b"password", b"salt", 2, &mut dk2).unwrap();
        assert_ne!(dk1, dk2);
    }

    // ── Smoke tests for SP 800-108r1 counter-bearing primitives ─────
    //
    // Shape only: `derive_with_counter_internal` accepts
    // `counter_length_bits` 32 and refuses widths outside
    // `{8, 16, 24, 32}`. No vector in this crate checks the
    // counter-bearing forms.

    #[test]
    fn kbkdf_feedback_counter_internal_smoke_h32() {
        ensure_initialized();
        let key = [0x42u8; 32];
        let iv = [0x11u8; 32];
        // Arbitrary fixed-data blob; smoke test exercises the call
        // path, not the value.
        let fixed_data = b"label\x00context\x00\x00\x01\x00";
        let mut out = [0u8; 32];
        Sp800_108FeedbackHmacSha256::derive_with_counter_internal(
            &key, &iv, fixed_data, 32, &mut out,
        )
        .unwrap();
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn kbkdf_dp_counter_internal_smoke_h32() {
        ensure_initialized();
        let key = [0x42u8; 32];
        let fixed_data = b"label\x00context\x00\x00\x01\x00";
        let mut out = [0u8; 32];
        Sp800_108DoublePipelineHmacSha256::derive_with_counter_internal(
            &key, fixed_data, 32, &mut out,
        )
        .unwrap();
        assert_ne!(out, [0u8; 32]);
    }

    #[test]
    fn kbkdf_feedback_counter_rejects_invalid_h() {
        ensure_initialized();
        let key = [0x42u8; 32];
        let iv = [0x11u8; 32];
        let fixed_data: &[u8] = b"x";
        let mut out = [0u8; 16];
        for h in [0u32, 1, 7, 9, 17, 31, 33, 64] {
            let err = Sp800_108FeedbackHmacSha256::derive_with_counter_internal(
                &key, &iv, fixed_data, h, &mut out,
            )
            .unwrap_err();
            assert!(matches!(err, KdfError::Module(Error::InvalidInput)));
        }
    }

    #[test]
    fn kbkdf_dp_counter_rejects_invalid_h() {
        ensure_initialized();
        let key = [0x42u8; 32];
        let fixed_data: &[u8] = b"x";
        let mut out = [0u8; 16];
        for h in [0u32, 1, 7, 9, 17, 31, 33, 64] {
            let err = Sp800_108DoublePipelineHmacSha256::derive_with_counter_internal(
                &key, fixed_data, h, &mut out,
            )
            .unwrap_err();
            assert!(matches!(err, KdfError::Module(Error::InvalidInput)));
        }
    }

    #[test]
    fn kdf_kats_has_44_entries() {
        assert_eq!(super::KATS.len(), 44);
    }

    #[test]
    fn hkdf_cast_fails_on_wrong_answer() {
        ensure_initialized();
        let run = |expected: &[u8]| {
            super::hkdf_kat_check(expected, |out| {
                HkdfSha256::derive_internal(
                    Some(&oxicrypt_test_vectors::HKDF_SHA2_256_SALT),
                    &oxicrypt_test_vectors::HKDF_SHA2_256_IKM,
                    &oxicrypt_test_vectors::HKDF_SHA2_256_FIXED_INFO,
                    out,
                )
            })
        };
        let right = oxicrypt_test_vectors::HKDF_SHA2_256_KEY_OUT;
        assert_eq!(run(&right), Ok(()));
        let mut wrong = right;
        if let Some(b) = wrong.last_mut() {
            *b ^= 0x01;
        }
        assert_eq!(run(&wrong), Err(oxicrypt_module::SelfTestFailure));
        assert_eq!(run(&right[..0]), Err(oxicrypt_module::SelfTestFailure));
        assert_eq!(run(&right[..127]), Err(oxicrypt_module::SelfTestFailure));
    }

    #[test]
    fn pbkdf2_zero_iterations() {
        ensure_initialized();
        let refused = Err(KdfError::Module(Error::InvalidInput));
        let mut out = [0x5au8; 14];
        assert_eq!(
            Pbkdf2HmacSha256::derive(b"0123456789", &[1; 16], 0, &mut out),
            refused
        );
        assert_eq!(out, [0x5a; 14]);
        assert_eq!(
            Pbkdf2HmacSha256::derive_internal(b"0123456789", &[1; 16], 0, &mut out),
            refused
        );
        assert_eq!(out, [0x5a; 14]);
    }

    /// `hkdf_expand_internal` and `Hkdf::expand` give the RFC 5869 §A.1
    /// Test Case 1 output, and `Hkdf::expand` makes one `prf_finalize` per
    /// output block.
    #[test]
    fn hkdf_expand_internal_is_the_expand() {
        use crate::test_support::{L, StandIn, finalizes, reset};
        ensure_initialized();
        let mut a = [0u8; 42];
        let mut b = [0u8; 42];
        super::hkdf_expand_internal::<oxicrypt_hmac::HmacSha256, 32>(
            &RFC5869_SHA256_PRK,
            &RFC5869_INFO,
            &mut a,
        )
        .unwrap();
        HkdfSha256::expand(&RFC5869_SHA256_PRK, &RFC5869_INFO, &mut b).unwrap();
        assert_eq!(a, RFC5869_SHA256_OKM);
        assert_eq!(b, RFC5869_SHA256_OKM);

        for blocks in 1..=4usize {
            let mut okm = [0u8; 4 * L];
            let len = blocks * L - 3;
            reset(0, 0);
            super::Hkdf::<StandIn, L>::expand(&[1; L], b"info", &mut okm[..len]).unwrap();
            assert_eq!(finalizes() as usize, blocks, "{len} bytes");
        }
    }

    /// An SP 800-108 `derive` as `(key, iv, label, context, out)`; the
    /// counter and double-pipeline modes ignore `iv`.
    type KbkdfCall = fn(&[u8], &[u8], &[u8], &[u8], &mut [u8]) -> Result<(), KdfError>;

    /// Runs `derive` on buffers at and around its thresholds: a 13-byte key
    /// and an empty output refused, a 14-byte key with 1 byte accepted, and
    /// 536,870,912 bytes refused with `OutputTooLong` and left as passed.
    fn kbkdf_threshold_case<const L: usize>(what: &str, derive: KbkdfCall, big: &mut [u8]) {
        const SENT: [u8; 4096] = [0xA5; 4096];
        let iv = [9u8; L];
        let invalid = Err(KdfError::Module(Error::InvalidInput));
        let mut small = [0x5au8; 32];
        assert_eq!(
            derive(&[7; 13], &iv, b"l", b"c", &mut small),
            invalid,
            "{what}: key 13"
        );
        assert_eq!(small, [0x5a; 32], "{what}: key 13 output");
        assert_eq!(
            derive(&[7; 14], &iv, b"l", b"c", &mut []),
            invalid,
            "{what}: empty"
        );
        let mut one = [0u8; 1];
        assert_eq!(
            derive(&[7; 14], &iv, b"l", b"c", &mut one),
            Ok(()),
            "{what}: 1 byte"
        );
        assert_eq!(
            derive(&[7; 14], &iv, b"l", b"c", big),
            Err(KdfError::OutputTooLong),
            "{what}: 536,870,912 bytes"
        );
        assert!(
            big.chunks_exact(SENT.len()).all(|c| c == SENT),
            "{what}: output changed on refusal"
        );
    }

    #[test]
    fn kbkdf_thresholds() {
        extern crate std;
        use super::{Sp800_108Counter, Sp800_108DoublePipeline, Sp800_108Feedback};
        use crate::test_support::{L, StandIn, finalizes, reset};
        ensure_initialized();
        let mut big = std::vec![0xA5u8; 536_870_912];
        macro_rules! modes {
            ($($hmac:ident, $l:literal;)*) => {$(
                kbkdf_threshold_case::<$l>(
                    concat!("counter ", stringify!($hmac)),
                    |k, _iv, l, c, o| Sp800_108Counter::<oxicrypt_hmac::$hmac, $l>::derive(k, l, c, o),
                    &mut big,
                );
                kbkdf_threshold_case::<$l>(
                    concat!("feedback ", stringify!($hmac)),
                    |k, iv, l, c, o| Sp800_108Feedback::<oxicrypt_hmac::$hmac, $l>::derive(k, iv, l, c, o),
                    &mut big,
                );
                kbkdf_threshold_case::<$l>(
                    concat!("double pipeline ", stringify!($hmac)),
                    |k, _iv, l, c, o| {
                        Sp800_108DoublePipeline::<oxicrypt_hmac::$hmac, $l>::derive(k, l, c, o)
                    },
                    &mut big,
                );
            )*};
        }
        modes! {
            HmacSha1, 20;
            HmacSha224, 28;
            HmacSha256, 32;
            HmacSha384, 48;
            HmacSha512, 64;
            HmacSha512_224, 28;
            HmacSha512_256, 32;
            HmacSha3_224, 28;
            HmacSha3_256, 32;
            HmacSha3_384, 48;
            HmacSha3_512, 64;
        }

        // Control: one byte less passes every length check and reaches the
        // PRF, which the stand-in stops at its first call.
        reset(1, 0);
        let max = big.get_mut(..536_870_911).unwrap();
        assert!(matches!(
            Sp800_108Counter::<StandIn, L>::derive(&[7; 14], b"l", b"c", max),
            Err(KdfError::Module(Error::ConditionalTestFailed { .. }))
        ));
        assert_eq!(finalizes(), 1);
    }
}

/// A PRF stand-in for the crate's unit tests, which reaches every private
/// body, and the process isolation for tests that change the module state.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod test_support {
    extern crate std;
    use super::{HkdfPrf, HkdfTls13Prf, KbkdfPrf, Pbkdf2Prf, PrfHmac, sealed};
    use core::cell::Cell;
    use oxicrypt_module::{Error, KatEntry, Service, enter_error_state, initialize_with_tests};

    /// Output length of the stand-in PRF.
    pub(crate) const L: usize = 16;

    std::thread_local! {
        static FINALIZES: Cell<u32> = const { Cell::new(0) };
        static FAIL_AT: Cell<u32> = const { Cell::new(0) };
        static ERROR_AT: Cell<u32> = const { Cell::new(0) };
    }

    /// Clears the call count. The `fail_at`-th `prf_finalize` from here
    /// fails, and the `error_at`-th puts the module in its error state; 0
    /// means never.
    pub(crate) fn reset(fail_at: u32, error_at: u32) {
        FINALIZES.set(0);
        FAIL_AT.set(fail_at);
        ERROR_AT.set(error_at);
    }

    /// The `prf_finalize` calls since the last [`reset`].
    pub(crate) fn finalizes() -> u32 {
        FINALIZES.get()
    }

    /// A PRF whose output depends on its key and input and is never all
    /// zeros.
    pub(crate) struct StandIn {
        acc: [u8; L],
    }

    impl sealed::Sealed for StandIn {}
    impl HkdfPrf<L> for StandIn {
        const SERVICE: Service = Service::HkdfSha256;
    }
    impl HkdfTls13Prf<L> for StandIn {
        const TLS13_SERVICE: Service = Service::Tls13KdfSha256;
    }
    impl KbkdfPrf<L> for StandIn {
        const SERVICE: Service = Service::KbkdfHmacSha256;
    }
    impl Pbkdf2Prf<L> for StandIn {
        const SERVICE: Service = Service::Pbkdf2HmacSha256;
    }

    impl PrfHmac<L> for StandIn {
        fn prf_new(key: &[u8]) -> Result<Self, Error> {
            let mut prf = Self { acc: [0x3c; L] };
            prf.prf_update(key);
            Ok(prf)
        }
        fn prf_update(&mut self, data: &[u8]) {
            for (i, d) in data.iter().enumerate() {
                let a = &mut self.acc[i % L];
                *a = a.rotate_left(1) ^ d;
            }
            for a in &mut self.acc {
                *a = a.wrapping_add(0x5b);
            }
        }
        fn prf_finalize(self, out: &mut [u8; L]) -> Result<(), Error> {
            let n = FINALIZES.get() + 1;
            FINALIZES.set(n);
            if n == FAIL_AT.get() {
                return Err(Error::ConditionalTestFailed {
                    reason: "stand-in PRF",
                });
            }
            if n == ERROR_AT.get() {
                enter_error_state("stand-in PRF");
            }
            *out = self.acc;
            out[0] |= 1;
            Ok(())
        }
    }

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    pub(crate) const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// Brings the module to `Operational` under `Unrestricted`.
    pub(crate) fn start() {
        let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    }

    /// Set in a child process that runs one test, or one case of it.
    const CHILD: &str = "OXICRYPT_KDF_UNIT_CHILD";

    /// Runs `body(i)` for each `i` in `0..cases`, each in a process of its
    /// own that runs only the test at `path`. The module state is
    /// process-global and each transition is one-way.
    pub(crate) fn isolated_cases(path: &str, cases: usize, body: impl Fn(usize)) {
        if let Ok(i) = std::env::var(CHILD) {
            body(i.parse().unwrap());
            return;
        }
        for i in 0..cases {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([path, "--exact", "--test-threads=1"])
                .env(CHILD, std::format!("{i}"))
                .output()
                .unwrap();
            let stdout = std::string::String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("test result: ok. 1 passed"),
                "{path} case {i} did not pass in its own process:\n{stdout}{}",
                std::string::String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

/// Every derivation re-checks the module state after deriving and before
/// releasing output, through its private body, and zeroizes the output
/// when the re-check fails. The stand-in PRF puts the module in its error
/// state during the last PRF call; each case runs in a process of its own.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod output_recheck_tests {
    use super::{
        Hkdf, KdfError, Pbkdf2, Sp800_108Counter, Sp800_108DoublePipeline, Sp800_108Feedback,
    };
    use crate::test_support::{L, StandIn, finalizes, isolated_cases, reset, start};
    use oxicrypt_module::{Error, State};

    type Case = (&'static str, usize, fn(&mut [u8]) -> Result<(), KdfError>);

    fn prk(out: &mut [u8]) -> &mut [u8; L] {
        <&mut [u8; L]>::try_from(out).unwrap()
    }

    /// Seven public functions, five hidden and two crate-private ones.
    const CASES: [Case; 14] = [
        ("Hkdf::derive", 4 * L, |o| {
            Hkdf::<StandIn, L>::derive(None, b"ikm", b"info", o)
        }),
        ("Hkdf::extract", L, |o| {
            Hkdf::<StandIn, L>::extract(None, b"ikm", prk(o))
        }),
        ("Hkdf::expand", 4 * L, |o| {
            Hkdf::<StandIn, L>::expand(&[1; L], b"info", o)
        }),
        ("Sp800_108Counter::derive", 4 * L, |o| {
            Sp800_108Counter::<StandIn, L>::derive(&[7; 14], b"label", b"ctx", o)
        }),
        ("Sp800_108Feedback::derive", 4 * L, |o| {
            Sp800_108Feedback::<StandIn, L>::derive(&[7; 14], &[9; L], b"label", b"ctx", o)
        }),
        ("Sp800_108DoublePipeline::derive", 4 * L, |o| {
            Sp800_108DoublePipeline::<StandIn, L>::derive(&[7; 14], b"label", b"ctx", o)
        }),
        ("Pbkdf2::derive", 2 * L, |o| {
            Pbkdf2::<StandIn, L>::derive(b"0123456789", &[1; 16], 1_000, o)
        }),
        (
            "Sp800_108Counter::derive_with_fixed_data_internal",
            4 * L,
            |o| {
                Sp800_108Counter::<StandIn, L>::derive_with_fixed_data_internal(
                    &[7; 14], b"fixed", o,
                )
            },
        ),
        (
            "Sp800_108Feedback::derive_with_fixed_data_internal",
            4 * L,
            |o| {
                Sp800_108Feedback::<StandIn, L>::derive_with_fixed_data_internal(
                    &[7; 14], &[9; L], b"fixed", o,
                )
            },
        ),
        (
            "Sp800_108DoublePipeline::derive_with_fixed_data_internal",
            4 * L,
            |o| {
                Sp800_108DoublePipeline::<StandIn, L>::derive_with_fixed_data_internal(
                    &[7; 14], b"fixed", o,
                )
            },
        ),
        (
            "Sp800_108Feedback::derive_with_counter_internal",
            4 * L,
            |o| {
                Sp800_108Feedback::<StandIn, L>::derive_with_counter_internal(
                    &[7; 14], &[9; L], b"fixed", 32, o,
                )
            },
        ),
        (
            "Sp800_108DoublePipeline::derive_with_counter_internal",
            4 * L,
            |o| {
                Sp800_108DoublePipeline::<StandIn, L>::derive_with_counter_internal(
                    &[7; 14], b"fixed", 32, o,
                )
            },
        ),
        ("Hkdf::derive_internal", 4 * L, |o| {
            Hkdf::<StandIn, L>::derive_internal(None, b"ikm", b"info", o)
        }),
        ("Pbkdf2::derive_internal", 2 * L, |o| {
            Pbkdf2::<StandIn, L>::derive_internal(b"pw", b"salt", 2, o)
        }),
    ];

    #[test]
    fn output_recheck() {
        assert_eq!(CASES.len(), 14);
        isolated_cases("output_recheck_tests::output_recheck", CASES.len(), |i| {
            let (name, len, call) = CASES[i];
            start();
            let mut out = [0xA5u8; 4 * L];
            let out = &mut out[..len];

            // Control: with no state change during the call it succeeds and
            // writes a non-zero output.
            reset(0, 0);
            assert_eq!(call(out), Ok(()), "{name}: control");
            assert!(out.iter().any(|&b| b != 0), "{name}: control output");
            let last = finalizes();
            assert!(last >= 1, "{name}: no PRF call");

            out.fill(0xA5);
            reset(0, last);
            assert_eq!(
                call(out),
                Err(KdfError::Module(Error::NotOperational {
                    current: State::Error
                })),
                "{name}"
            );
            assert_eq!(finalizes(), last, "{name}: PRF calls");
            assert!(out.iter().all(|&b| b == 0), "{name}: output not zeroed");
        });
    }
}

/// The crate-private derivations in each module state, one process per
/// state.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod private_gates {
    extern crate std;
    use super::{HkdfSha256, KdfError, Pbkdf2HmacSha256};
    use crate::test_support::{UNSIGNED_TEST_BINARY, isolated_cases};
    use oxicrypt_module::{Error, KatEntry, SelfTestFailure, State, initialize_with_tests, state};

    /// `Hkdf::derive_internal` and `Pbkdf2::derive_internal` with valid
    /// inputs (`false`) or inputs each refuses in `Operational` (`true`).
    fn calls(bad: bool) -> [Result<(), KdfError>; 2] {
        let okm_len = if bad { 255 * 32 + 1 } else { 32 };
        let iterations = u32::from(!bad);
        [
            HkdfSha256::derive_internal(None, b"ikm", b"info", &mut std::vec![0; okm_len]),
            Pbkdf2HmacSha256::derive_internal(b"pw", b"salt", iterations, &mut [0; 14]),
        ]
    }

    fn refused(current: State) -> [Result<(), KdfError>; 2] {
        let r = Err(KdfError::Module(Error::NotOperational { current }));
        [r, r]
    }

    fn run(path: &str, body: fn()) {
        isolated_cases(path, 1, |_| body());
    }

    #[test]
    fn power_off() {
        run("private_gates::power_off", || {
            assert_eq!(state(), State::PowerOff);
            assert_eq!(calls(true), refused(State::PowerOff));
        });
    }

    #[test]
    fn error() {
        run("private_gates::error", || {
            let failing = [KatEntry {
                name: "failing self-test",
                run: || Err(SelfTestFailure),
            }];
            assert!(initialize_with_tests(UNSIGNED_TEST_BINARY, &failing).is_err());
            assert_eq!(calls(true), refused(State::Error));
        });
    }

    #[test]
    fn integrity_unverified() {
        run("private_gates::integrity_unverified", || {
            assert_eq!(
                initialize_with_tests(&[], &[]),
                Err(Error::IntegrityNotAttested)
            );
            assert_eq!(calls(true), refused(State::IntegrityUnverified));
        });
    }

    #[test]
    fn self_test() {
        run("private_gates::self_test", || {
            let probe = [KatEntry {
                name: "crate-private derivations in SelfTest",
                run: || {
                    let here = calls(false) == [Ok(()), Ok(())];
                    let elsewhere = std::thread::spawn(|| calls(false))
                        .join()
                        .is_ok_and(|r| r == refused(State::SelfTest));
                    if state() == State::SelfTest && here && elsewhere {
                        Ok(())
                    } else {
                        Err(SelfTestFailure)
                    }
                },
            }];
            initialize_with_tests(UNSIGNED_TEST_BINARY, &probe).unwrap();
        });
    }

    /// Control: in `Operational` both run with valid inputs.
    #[test]
    fn operational_control() {
        run("private_gates::operational_control", || {
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
            assert_eq!(calls(false), [Ok(()), Ok(())]);
        });
    }
}

/// The hidden feedback and double-pipeline fixed-data functions refuse an
/// output whose length in bits does not fit in 32 bits, and zeroize it.
/// The stand-in PRF fails at its first call, so a function that skips the
/// length check returns the PRF's error instead; one byte shorter, each
/// does return it.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod hidden_bit_length_tests {
    extern crate std;
    use super::{KdfError, Sp800_108DoublePipeline, Sp800_108Feedback};
    use crate::test_support::{L, StandIn, isolated_cases, reset, start};
    use oxicrypt_module::Error;

    /// The shortest output whose length in bits does not fit in 32 bits.
    const OVER: usize = 1 << 29;

    fn refused_zeroed(what: &str, f: impl Fn(&mut [u8]) -> Result<(), KdfError>) {
        start();
        let mut out = std::vec![0u8; OVER];
        out[0] = 0xA5;
        out[OVER - 1] = 0xA5;
        reset(1, 0);
        assert_eq!(f(&mut out), Err(KdfError::OutputTooLong), "{what}");
        assert!(
            out[0] == 0 && out[OVER - 1] == 0,
            "{what}: output not zeroized"
        );
        reset(1, 0);
        let prf_failed = Err(KdfError::Module(Error::ConditionalTestFailed {
            reason: "stand-in PRF",
        }));
        assert_eq!(f(&mut out[..OVER - 1]), prf_failed, "{what}: control");
    }

    #[test]
    fn feedback() {
        isolated_cases("hidden_bit_length_tests::feedback", 1, |_| {
            refused_zeroed("feedback", |o| {
                Sp800_108Feedback::<StandIn, L>::derive_with_fixed_data_internal(
                    &[7; L], &[9; L], b"fixed", o,
                )
            });
        });
    }

    #[test]
    fn double_pipeline() {
        isolated_cases("hidden_bit_length_tests::double_pipeline", 1, |_| {
            refused_zeroed("double pipeline", |o| {
                Sp800_108DoublePipeline::<StandIn, L>::derive_with_fixed_data_internal(
                    &[7; L], b"fixed", o,
                )
            });
        });
    }
}

/// A derivation that fails zeroizes its output: the stand-in PRF fails at
/// each `prf_finalize` position in turn, the last included, on an output
/// filled with a sentinel beforehand.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod wipe_on_error_tests {
    use super::{
        Hkdf, KdfError, Pbkdf2, Sp800_108Counter, Sp800_108DoublePipeline, Sp800_108Feedback,
    };
    use crate::test_support::{L, StandIn, finalizes, reset, start};

    type Call = fn(&mut [u8]) -> Result<(), KdfError>;

    fn prk(out: &mut [u8]) -> &mut [u8; L] {
        <&mut [u8; L]>::try_from(out).unwrap()
    }

    /// Runs `call` on a sentinel-filled output of `len` bytes with the
    /// stand-in failing at each position from 1 to the number of
    /// `prf_finalize` calls a successful run makes, and asserts an error
    /// and an all-zero output each time. Unless `one_call`, it also asserts
    /// that the last position comes after the call that produced block 1,
    /// which a run with an output of one block shows.
    fn check(what: &str, len: usize, one_call: bool, call: Call) {
        start();
        let mut buf = [0u8; 4 * L];
        reset(0, 0);
        assert_eq!(call(&mut buf[..len]), Ok(()), "{what}: successful run");
        let total = finalizes();
        if one_call {
            assert_eq!(total, 1, "{what}: PRF calls");
        } else {
            reset(0, 0);
            assert_eq!(call(&mut buf[..L]), Ok(()), "{what}: one block");
            let block_1 = finalizes();
            assert!(
                block_1 < total,
                "{what}: the last call ({total}) does not follow block 1 ({block_1})"
            );
        }
        for at in 1..=total {
            let out = &mut buf[..len];
            out.fill(0xA5);
            reset(at, 0);
            assert!(
                call(out).is_err(),
                "{what}: no error with a failure at {at}"
            );
            assert!(
                out.iter().all(|&b| b == 0),
                "{what}: output left after a failure at {at}"
            );
        }
    }

    #[test]
    fn hkdf_derive() {
        check("Hkdf::derive", 4 * L, false, |o| {
            Hkdf::<StandIn, L>::derive(None, b"ikm", b"info", o)
        });
    }

    #[test]
    fn hkdf_extract() {
        check("Hkdf::extract", L, true, |o| {
            Hkdf::<StandIn, L>::extract(None, b"ikm", prk(o))
        });
    }

    #[test]
    fn hkdf_expand() {
        check("Hkdf::expand", 4 * L, false, |o| {
            Hkdf::<StandIn, L>::expand(&[1; L], b"info", o)
        });
    }

    #[test]
    fn kbkdf_counter() {
        check("Sp800_108Counter::derive", 4 * L, false, |o| {
            Sp800_108Counter::<StandIn, L>::derive(&[7; 14], b"label", b"ctx", o)
        });
    }

    #[test]
    fn kbkdf_feedback() {
        check("Sp800_108Feedback::derive", 4 * L, false, |o| {
            Sp800_108Feedback::<StandIn, L>::derive(&[7; 14], &[9; L], b"label", b"ctx", o)
        });
    }

    #[test]
    fn kbkdf_double_pipeline() {
        check("Sp800_108DoublePipeline::derive", 4 * L, false, |o| {
            Sp800_108DoublePipeline::<StandIn, L>::derive(&[7; 14], b"label", b"ctx", o)
        });
    }

    #[test]
    fn pbkdf2() {
        check("Pbkdf2::derive", 2 * L, false, |o| {
            Pbkdf2::<StandIn, L>::derive(b"0123456789", &[1; 16], 1_000, o)
        });
    }
}

/// The deprecated SHA-512 extract and expand derive nothing: over a
/// stand-in PRF their shared bodies make no PRF call and leave the output
/// as passed, and the two public functions refuse with
/// `AlgorithmRestricted` carrying `HkdfSha512` under `Unrestricted`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, deprecated)]
mod deprecated_sha512_tests {
    use super::{Hkdf, KdfError, deprecated_expand, deprecated_extract};
    use crate::test_support::{L, StandIn, finalizes, reset, start};
    use oxicrypt_module::{Error, Service};

    #[test]
    fn deprecated_sha512_calls_no_prf() {
        start();
        // Control: the stand-in counts the calls a derivation makes.
        reset(0, 0);
        Hkdf::<StandIn, L>::expand(&[1; L], b"info", &mut [0; L]).unwrap();
        assert_eq!(finalizes(), 1, "control: the stand-in counts its calls");

        let stand_in = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::HkdfSha256,
        }));
        let mut prk = [0xA5u8; L];
        reset(0, 0);
        assert_eq!(
            deprecated_extract::<StandIn, L>(Some(b"salt"), b"ikm", &mut prk),
            stand_in
        );
        assert_eq!(finalizes(), 0, "extract: PRF calls");
        assert_eq!(prk, [0xA5; L], "extract: output changed");
        let mut okm = [0xA5u8; 4 * L];
        reset(0, 0);
        assert_eq!(
            deprecated_expand::<StandIn, L>(&[1; L], b"info", &mut okm),
            stand_in
        );
        assert_eq!(finalizes(), 0, "expand: PRF calls");
        assert_eq!(okm, [0xA5; 4 * L], "expand: output changed");

        let restricted = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::HkdfSha512,
        }));
        let mut prk = [0xA5u8; 64];
        assert_eq!(
            super::hkdf_sha512_extract_deprecated(None, b"ikm", &mut prk),
            restricted
        );
        assert_eq!(prk, [0xA5; 64], "hkdf_sha512_extract_deprecated: output");
        let mut okm = [0xA5u8; 64];
        assert_eq!(
            super::hkdf_sha512_expand_deprecated(&[1; 64], b"info", &mut okm),
            restricted
        );
        assert_eq!(okm, [0xA5; 64], "hkdf_sha512_expand_deprecated: output");
    }
}
