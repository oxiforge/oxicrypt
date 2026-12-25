//! HMAC for every approved SHA variant, per FIPS 198-1.
//!
//! HMAC is the Keyed-Hash Message Authentication Code defined in
//! FIPS 198-1, built on top of any approved hash function `H` with
//! block size `B` and output size `L`:
//!
//! ```text
//!     HMAC(K, text) = H( (K0 XOR opad) || H( (K0 XOR ipad) || text ) )
//! ```
//!
//! where `K0` is the key normalized to exactly `B` bytes:
//!
//! ```text
//!     K0 = H(K) || 0x00..   if len(K) >  B
//!     K0 = K    || 0x00..   if len(K) <= B
//! ```
//!
//! and `ipad = 0x36..` and `opad = 0x5c..` are the inner/outer
//! padding strings (each `B` bytes).
//!
//! # Approved variants
//!
//! One type alias over the generic [`Hmac`] for each hash function of
//! FIPS 180-4 and FIPS 202 the module implements:
//!
//!   - HMAC-SHA-1, HMAC-SHA-224, HMAC-SHA-256
//!   - HMAC-SHA-384, HMAC-SHA-512
//!   - HMAC-SHA-512/224, HMAC-SHA-512/256
//!   - HMAC-SHA3-224, HMAC-SHA3-256, HMAC-SHA3-384, HMAC-SHA3-512
//!
//! # Key and message length
//!
//! [`Hmac::new`] accepts a key of 14 to 65,536 bytes. A key longer than the
//! block size is hashed first. The message bound is that of the hash less
//! the `B` bytes of the padded key: 2^61 − 65 bytes for SHA-1, SHA-224 and
//! SHA-256 and 2^64 − 129 for the SHA-512 family. A longer message yields
//! [`Error::InvalidInput`] and no MAC. HMAC over SHA-3 has no bound a message
//! can reach.
//!
//! The MAC is always the whole `L` bytes. [`Hmac::finalize_into`] writes it
//! into the caller's storage, and [`Hmac::verify`] checks a received one. No
//! function returns or verifies a truncated MAC.
//!
//! # Power-up self-tests
//!
//! [`KATS`] holds one known-answer test per variant: a 14-byte key, the
//! shortest [`Hmac::new`] accepts, a 32-byte message, and the whole MAC
//! compared. NIST publishes no such case, so the vectors are computed by
//! `scripts/gen-hash-cast-vectors.py`, which shares no code with the module
//! and first reproduces an ACVP-Server case of each variant. Verification has
//! no self-test of its own: it computes the MAC with the code these tests run.
//!
//! # Sensitive security parameters
//!
//! - **HMAC key** — CSP. Provided by the caller as a byte slice, which the
//!   caller zeroizes. `K0`, the two padded keys and the digest of a long key
//!   are zeroized before the constructor returns, on every path.
//! - **Keyed state** — CSP. An [`Hmac`] holds the two hash states keyed with
//!   the padded keys. It cannot be cloned or printed, and each state zeroizes
//!   itself when it drops. Copies the compiler makes when it moves an object
//!   are outside what the code can zeroize.
//! - **Inner digest** — CSP, zeroized before the output or verify call
//!   returns.
//! - **Computed MAC of a verification** — CSP. [`Hmac::verify`] compares it
//!   with the received MAC and does not return it. It is zeroized before the
//!   call returns, whatever the answer.
//!
//! # FIPS module gating
//!
//! [`Hmac::new`] gates on [`oxicrypt_module::require_operational`] and
//! [`oxicrypt_module::require_allowed`]. An update reads the module state
//! before it compresses, and [`Hmac::finalize_into`] checks it before and
//! after the computation. [`Hmac::verify`] checks it before the computation
//! and after the comparison, before it gives either answer. The key derivation
//! functions, HMAC_DRBG and the self-tests use hidden forms that also run
//! during the power-up self-tests.
//!
//! # Approval basis
//!
//! HMAC is an approved MAC per FIPS 198-1 and an
//! approved PRF per SP 800-108. HMAC-SHA-1 remains approved
//! for MAC and KDF use even though SHA-1 is disallowed for
//! digital signature generation (SP 800-131A Rev. 2).
//!
//! # The `fault-injection` feature (default OFF)
//!
//! Test entry points: a message length preset, and a read of the two hash
//! states and the phase in place. It turns on the feature of the same name
//! in `oxicrypt-module` and `oxicrypt-sha`.
#![no_std]
#![forbid(unsafe_code)]
#![allow(
    // `k0[..L]` relies on `L <= B`, which holds for every implementation of
    // the sealed trait, and `k0[..key.len()]` follows a check of the length.
    clippy::indexing_slicing,
    // `HmacSha512_224` / `HmacSha512_256` mirror the spec names.
    non_camel_case_types
)]

#[cfg(test)]
extern crate std;

// The shared test helpers name this crate as an integration test does.
#[cfg(test)]
extern crate self as oxicrypt_hmac;

#[cfg(test)]
#[path = "../tests/macs/mod.rs"]
#[allow(clippy::unwrap_used, clippy::panic)]
mod common;
#[cfg(doctest)]
mod doctests;
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]
mod tests;

use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, SelfTestStarted, Service, require_allowed,
    require_operational, require_operational_for_output, require_self_test_started_token,
};
use oxicrypt_test_vectors::hmac_casts as vectors;
use oxicrypt_zeroize::Zeroizing;

// ----------------------------------------------------------------------
// BlockHash trait
// ----------------------------------------------------------------------

mod sealed {
    /// Keeps [`super::BlockHash`] to the hash types of this crate's aliases.
    pub trait Sealed {}
}

/// The hash function under an [`Hmac`], with block size `B` and output
/// length `L` in bytes (FIPS 198-1 §2.3).
///
/// It is public only so that [`Hmac`] can name it as a bound, and sealed:
/// use the type aliases ([`HmacSha256`], etc.).
#[doc(hidden)]
pub trait BlockHash<const B: usize, const L: usize>: Sized + sealed::Sealed {
    /// The service of this HMAC variant.
    const HMAC_SERVICE: Service;
    /// A new hasher, through the hash's `new_internal`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call.
    fn block_new() -> Result<Self, Error>;
    /// The initial state, with no read of the module state.
    fn block_empty() -> Self;
    /// Reads the module state and absorbs `data`, or zeroizes the hasher
    /// where it lies and refuses it.
    fn block_update(&mut self, data: &[u8]);
    /// The error of a refused hasher.
    fn block_refusal(&self) -> Option<Error>;
    /// Zeroizes the hasher where it lies and leaves it refused.
    fn block_refuse(&mut self);
    /// Writes the digest, zeroizes the hasher where it lies and leaves it
    /// refused.
    ///
    /// # Errors
    ///
    /// Those of the hash's `finalize_in_place`; `out` is then unchanged.
    fn block_finalize_in_place(
        &mut self,
        started: &SelfTestStarted,
        out: &mut [u8; L],
    ) -> Result<(), Error>;
    /// Writes the digest and drops the hasher.
    ///
    /// # Errors
    ///
    /// Those of the hash's `finalize_into_with`; `out` is then unchanged.
    fn block_finalize_into(self, started: &SelfTestStarted, out: &mut [u8; L])
    -> Result<(), Error>;
}

// ----------------------------------------------------------------------
// Generic HMAC core
// ----------------------------------------------------------------------

/// The shortest key [`Hmac::new`] accepts, in bytes: 112 bits.
const MIN_KEY: usize = 14;

/// The longest key [`Hmac::new`] accepts, in bytes.
const MAX_KEY: usize = 65_536;

const IPAD_BYTE: u8 = 0x36;
const OPAD_BYTE: u8 = 0x5c;

/// What an [`Hmac`] can do next.
#[derive(Clone, Copy)]
enum Phase {
    Unkeyed,
    Keyed,
    /// Every finalize and verify returns this error.
    Refused(Error),
}

/// The error of [`Hmac::verify`].
///
/// The enum is non-exhaustive: a caller outside this crate matches it with
/// a wildcard arm, which a variant added in a later release reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacError {
    /// The received MAC is not the MAC of the message under the key.
    Mismatch,
    /// The module refused the operation and gives no answer about the MAC,
    /// for example [`Error::NotOperational`] once it has entered the error
    /// state.
    Module(Error),
}

impl From<Error> for MacError {
    fn from(e: Error) -> Self {
        Self::Module(e)
    }
}

impl core::fmt::Display for MacError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mismatch => write!(
                f,
                "the MAC did not verify; the message or the MAC was modified, \
                 or the key is wrong"
            ),
            Self::Module(e) => write!(f, "the module refused the operation: {e}"),
        }
    }
}

/// The MAC a verification computes. The `Zeroizing` that holds it wipes it.
struct ComputedMac<const L: usize>([u8; L]);

impl<const L: usize> AsMut<[u8]> for ComputedMac<L> {
    fn as_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Runs after the destructor of the `Zeroizing` around it, and counts the
/// wipe if that left zeros.
#[cfg(any(test, feature = "fault-injection"))]
impl<const L: usize> Drop for ComputedMac<L> {
    fn drop(&mut self) {
        oxicrypt_sha::seam::count_wipe(
            oxicrypt_sha::seam::Wipe::ComputedMac,
            self.0.iter().all(|byte| *byte == 0),
        );
    }
}

/// Generic HMAC construction over any [`BlockHash`].
///
/// It holds the inner hasher, which has absorbed `K0 XOR ipad`, and the
/// outer hasher, which has absorbed `K0 XOR opad`. The two are CSPs: an
/// `Hmac` cannot be cloned or printed, and zeroizes both when it drops.
///
/// ```
/// # fn mac(key: &[u8], data: &[u8]) -> Result<[u8; 32], oxicrypt_module::Error> {
/// let mut mac = oxicrypt_hmac::HmacSha256::new(key)?;
/// mac.update(data);
/// let mut tag = [0u8; 32];
/// mac.finalize_into(&mut tag)?;
/// # Ok(tag)
/// # }
/// ```
pub struct Hmac<H: BlockHash<B, L>, const B: usize, const L: usize> {
    inner: H,
    outer: H,
    phase: Phase,
}

impl<H: BlockHash<B, L>, const B: usize, const L: usize> Hmac<H, B, L> {
    /// Creates an HMAC instance keyed with `key`.
    ///
    /// The key is at least 14 bytes: SP 800-131A Rev. 2 §10 disallows a key
    /// under 112 bits for HMAC generation. It is at most 65,536 bytes, the
    /// longest key the module is tested with.
    ///
    /// # Errors
    ///
    /// In this order, returns [`Error::NotOperational`] unless the module is
    /// operational, [`Error::AlgorithmRestricted`] under a profile that does
    /// not permit this variant, and [`Error::InvalidInput`] for a key under
    /// 14 or over 65,536 bytes. The first also comes when the hashing of the
    /// key finds the module outside the operational and self-test states.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        Self::admit(key)?;
        Self::new_internal(key)
    }

    /// Constructor without the operational and profile gates and without a
    /// check of the key length, for the power-up self-tests and for the
    /// algorithm crates that compose HMAC, each of which keeps its own rule
    /// for the key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call, and
    /// when the hashing of the key finds the module outside the operational
    /// and self-test states.
    #[doc(hidden)]
    pub fn new_internal(key: &[u8]) -> Result<Self, Error> {
        let started = require_self_test_started_token()?;
        let mut mac = Self::empty();
        mac.absorb_key(&started, key)?;
        Ok(mac)
    }

    /// An object without a key, built without a read of the module state.
    /// [`Self::set_key`] keys it; any other use refuses it.
    #[doc(hidden)]
    #[must_use]
    pub fn empty() -> Self {
        Self {
            inner: H::block_empty(),
            outer: H::block_empty(),
            phase: Phase::Unkeyed,
        }
    }

    /// Keys an object from [`Self::empty`] where it lies, so that no keyed
    /// state is moved.
    ///
    /// # Errors
    ///
    /// Those of [`Self::new`], in the same order, and
    /// [`Error::InvalidInput`] for an object that is not unkeyed. The object
    /// is then as it was.
    #[doc(hidden)]
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), Error> {
        Self::admit(key)?;
        let Phase::Unkeyed = self.phase else {
            return Err(Error::InvalidInput);
        };
        let started = require_self_test_started_token()?;
        self.absorb_key(&started, key)
    }

    /// The checks of [`Self::new`] and [`Self::set_key`].
    fn admit(key: &[u8]) -> Result<(), Error> {
        require_operational()?;
        require_allowed(H::HMAC_SERVICE)?;
        if !(MIN_KEY..=MAX_KEY).contains(&key.len()) {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    /// Keys an unkeyed object where it lies (FIPS 198-1 §4, steps 1 to 4
    /// and 7).
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] when the hashing of the key finds the
    /// module outside the operational and self-test states. The object is
    /// then unkeyed, and any keyed state it held is zeroized.
    fn absorb_key(&mut self, started: &SelfTestStarted, key: &[u8]) -> Result<(), Error> {
        let mut k0 = Zeroizing::new([0u8; B]);
        if key.len() > B {
            let mut digest = Zeroizing::new([0u8; L]);
            let mut hash = H::block_empty();
            hash.block_update(key);
            hash.block_finalize_in_place(started, &mut digest)?;
            k0[..L].copy_from_slice(&*digest);
        } else {
            k0[..key.len()].copy_from_slice(key);
        }

        let mut inner_key = Zeroizing::new([0u8; B]);
        let mut outer_key = Zeroizing::new([0u8; B]);
        for ((inner, outer), k) in inner_key.iter_mut().zip(outer_key.iter_mut()).zip(&*k0) {
            *inner = k ^ IPAD_BYTE;
            *outer = k ^ OPAD_BYTE;
        }
        #[cfg(any(test, feature = "fault-injection"))]
        oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::InnerKey);
        self.inner.block_update(&*inner_key);
        #[cfg(any(test, feature = "fault-injection"))]
        oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::OuterKey);
        self.outer.block_update(&*outer_key);
        match self.inner.block_refusal().or(self.outer.block_refusal()) {
            None => {
                self.phase = Phase::Keyed;
                Ok(())
            }
            Some(why) => {
                self.unkey();
                Err(why)
            }
        }
    }

    /// Makes the object one from [`Self::empty`]. The drop of its two hash
    /// states zeroizes them where they lie.
    fn unkey(&mut self) {
        *self = Self::empty();
    }

    /// Feeds `data` into the HMAC.
    ///
    /// Outside the operational and self-test states, or when `data` takes
    /// the message past the length bound of the hash, it compresses nothing,
    /// zeroizes the object and refuses it; the output or verify call returns
    /// the error.
    pub fn update(&mut self, data: &[u8]) {
        match self.phase {
            Phase::Refused(_) => {}
            Phase::Unkeyed => self.phase = Phase::Refused(Error::InvalidInput),
            Phase::Keyed => {
                // The inner hash makes the one read of the module state. A
                // refusal has zeroized it.
                self.inner.block_update(data);
                if let Some(why) = self.inner.block_refusal() {
                    self.outer.block_refuse();
                    self.phase = Phase::Refused(why);
                }
            }
        }
    }

    /// Writes the MAC, all `L` bytes of it, into `out`. After an error `out`
    /// holds no output. To check a received MAC, use [`Self::verify`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// before and after the computation, or when an update found it outside
    /// the operational and self-test states, and [`Error::InvalidInput`]
    /// when the message passed the length bound of the hash.
    pub fn finalize_into(mut self, out: &mut [u8; L]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        self.finalize_in_place(&started, out)?;
        #[cfg(any(test, feature = "fault-injection"))]
        oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::Release);
        if let Err(e) = require_operational_for_output() {
            oxicrypt_zeroize::zeroize(out);
            return Err(e);
        }
        Ok(())
    }

    /// Checks that `mac`, a received MAC, is the MAC of the data fed to this
    /// object under its key. To make a MAC, use [`Self::finalize_into`].
    ///
    /// `mac` is the full MAC, all `L` bytes of it. A truncated MAC is not
    /// verified: an array of another length does not compile. The key has the
    /// bounds [`Self::new`] gives, 14 to 65,536 bytes, for a verification as
    /// for a MAC that is made, and the message has the length bound of the
    /// hash.
    ///
    /// The computed MAC is not returned. `oxicrypt_module::ct_eq` compares it
    /// with `mac`, and its documentation says what is known of the time that
    /// takes. The module counts no failed verifications.
    ///
    /// ```
    /// # fn check(
    /// #     key: &[u8],
    /// #     data: &[u8],
    /// #     received: &[u8; 32],
    /// # ) -> Result<(), oxicrypt_hmac::MacError> {
    /// let mut mac = oxicrypt_hmac::HmacSha256::new(key)?;
    /// mac.update(data);
    /// mac.verify(received)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`MacError::Module`], which says nothing about `mac`, with
    /// [`Error::NotOperational`] unless the module is operational before the
    /// computation and after the comparison, or when an update found it
    /// outside the operational and self-test states, and with
    /// [`Error::InvalidInput`] when the message passed the length bound of
    /// the hash. Returns [`MacError::Mismatch`] when `mac` is not the MAC of
    /// the message under the key.
    pub fn verify(mut self, mac: &[u8; L]) -> Result<(), MacError> {
        let started = require_self_test_started_token()?;
        let mut computed = Zeroizing::new(ComputedMac([0u8; L]));
        self.finalize_in_place(&started, &mut computed.0)?;
        let equal = oxicrypt_module::ct_eq(&computed.0, mac);
        #[cfg(any(test, feature = "fault-injection"))]
        oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::Release);
        require_operational_for_output()?;
        if equal {
            Ok(())
        } else {
            Err(MacError::Mismatch)
        }
    }

    /// [`Self::finalize_into`] for a caller that holds proof of its own
    /// state check and makes the release check itself.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the message passed the length
    /// bound of the hash or the object has no key, and
    /// [`Error::NotOperational`] when an update found the module outside the
    /// operational and self-test states. `out` is then unchanged.
    #[doc(hidden)]
    pub fn finalize_into_with(
        mut self,
        started: &SelfTestStarted,
        out: &mut [u8; L],
    ) -> Result<(), Error> {
        self.finalize_in_place(started, out)
    }

    /// [`Self::finalize_into_with`] for an object that cannot be moved: it
    /// zeroizes both hash states where they lie and leaves the object
    /// refused, whether it succeeds or not.
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into_with`], and [`Error::InvalidInput`] on an
    /// object already finalized or verified. An object that
    /// [`Self::verify_in_place`] refused at entry keeps that
    /// [`Error::NotOperational`], and this function returns it.
    #[doc(hidden)]
    pub fn finalize_in_place(
        &mut self,
        started: &SelfTestStarted,
        out: &mut [u8; L],
    ) -> Result<(), Error> {
        let result = self.compute(started, out);
        if result.is_err() {
            self.inner.block_refuse();
            self.outer.block_refuse();
        }
        self.phase = Phase::Refused(result.err().unwrap_or(Error::InvalidInput));
        result
    }

    /// [`Self::verify`] for an object that cannot be moved: it zeroizes both
    /// hash states where they lie and leaves the object refused, whatever it
    /// returns.
    ///
    /// # Errors
    ///
    /// As [`Self::verify`], and [`MacError::Module`] with
    /// [`Error::InvalidInput`] on an object that has no key or is already
    /// finalized or verified. An object refused before its MAC was computed
    /// keeps that refusal, and a later call that the module state admits
    /// returns it.
    #[doc(hidden)]
    pub fn verify_in_place(&mut self, mac: &[u8; L]) -> Result<(), MacError> {
        let started = require_self_test_started_token().map_err(|why| self.refuse(why))?;
        let mut computed = Zeroizing::new(ComputedMac([0u8; L]));
        self.finalize_in_place(&started, &mut computed.0)?;
        let equal = oxicrypt_module::ct_eq(&computed.0, mac);
        #[cfg(any(test, feature = "fault-injection"))]
        oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::Release);
        require_operational_for_output()?;
        if equal {
            Ok(())
        } else {
            Err(MacError::Mismatch)
        }
    }

    /// Zeroizes both hash states where they lie, refuses the object with
    /// `why` and returns it.
    fn refuse(&mut self, why: Error) -> Error {
        self.inner.block_refuse();
        self.outer.block_refuse();
        self.phase = Phase::Refused(why);
        why
    }

    /// FIPS 198-1 §4, steps 6, 8 and 9. A hasher it finalizes is zeroized.
    fn compute(&mut self, started: &SelfTestStarted, out: &mut [u8; L]) -> Result<(), Error> {
        match self.phase {
            Phase::Keyed => {}
            Phase::Unkeyed => return Err(Error::InvalidInput),
            Phase::Refused(why) => return Err(why),
        }
        let mut inner_digest = Zeroizing::new([0u8; L]);
        self.inner
            .block_finalize_in_place(started, &mut inner_digest)?;
        self.outer.block_update(&*inner_digest);
        self.outer.block_finalize_in_place(started, out)
    }
}

/// Test entry points.
#[cfg(any(test, feature = "fault-injection"))]
impl<H: BlockHash<B, L>, const B: usize, const L: usize> Hmac<H, B, L> {
    /// The inner and the outer hasher where they lie.
    #[doc(hidden)]
    pub fn hashers(&self) -> [&H; 2] {
        [&self.inner, &self.outer]
    }

    /// The name of the phase: `unkeyed`, `keyed` or `refused`.
    #[doc(hidden)]
    pub fn phase(&self) -> &'static str {
        match self.phase {
            Phase::Unkeyed => "unkeyed",
            Phase::Keyed => "keyed",
            Phase::Refused(_) => "refused",
        }
    }
}

// ----------------------------------------------------------------------
// BlockHash impls for each approved oxicrypt-sha type
// ----------------------------------------------------------------------

macro_rules! impl_block_hash {
    ($t:ty, $b:expr, $l:expr, $service:expr) => {
        impl sealed::Sealed for $t {}
        impl BlockHash<$b, $l> for $t {
            const HMAC_SERVICE: Service = $service;
            fn block_new() -> Result<Self, Error> {
                <$t>::new_internal()
            }
            fn block_empty() -> Self {
                <$t>::initial_state()
            }
            fn block_update(&mut self, data: &[u8]) {
                <$t>::update(self, data);
            }
            fn block_refusal(&self) -> Option<Error> {
                <$t>::refusal(self)
            }
            fn block_refuse(&mut self) {
                <$t>::refuse_in_place(self);
            }
            fn block_finalize_in_place(
                &mut self,
                started: &SelfTestStarted,
                out: &mut [u8; $l],
            ) -> Result<(), Error> {
                <$t>::finalize_in_place(self, started, out)
            }
            fn block_finalize_into(
                self,
                started: &SelfTestStarted,
                out: &mut [u8; $l],
            ) -> Result<(), Error> {
                <$t>::finalize_into_with(self, started, out)
            }
        }
    };
}

impl_block_hash!(oxicrypt_sha::sha1::Sha1, 64, 20, Service::HmacSha1);
impl_block_hash!(oxicrypt_sha::sha224::Sha224, 64, 28, Service::HmacSha224);
impl_block_hash!(oxicrypt_sha::sha256::Sha256, 64, 32, Service::HmacSha256);
impl_block_hash!(oxicrypt_sha::sha384::Sha384, 128, 48, Service::HmacSha384);
impl_block_hash!(oxicrypt_sha::sha512::Sha512, 128, 64, Service::HmacSha512);
impl_block_hash!(
    oxicrypt_sha::sha512_t::Sha512_224,
    128,
    28,
    Service::HmacSha512_224
);
impl_block_hash!(
    oxicrypt_sha::sha512_t::Sha512_256,
    128,
    32,
    Service::HmacSha512_256
);
impl_block_hash!(oxicrypt_sha::sha3::Sha3<144, 28>, 144, 28, Service::HmacSha3_224);
impl_block_hash!(oxicrypt_sha::sha3::Sha3<136, 32>, 136, 32, Service::HmacSha3_256);
impl_block_hash!(oxicrypt_sha::sha3::Sha3<104, 48>, 104, 48, Service::HmacSha3_384);
impl_block_hash!(oxicrypt_sha::sha3::Sha3<72, 64>, 72, 64, Service::HmacSha3_512);

/// Gives an HMAC over a hash with a message length bound the test entry
/// point that reaches it.
macro_rules! preset_message_len {
    ($($t:ty),+ $(,)?) => {$(
        #[cfg(any(test, feature = "fault-injection"))]
        impl $t {
            /// Sets the byte count of the inner hash, which includes the
            /// `B` bytes of the padded key, to `bytes`, for a test at the
            /// length bound.
            #[doc(hidden)]
            pub fn preset_message_len(&mut self, bytes: u64) {
                self.inner.preset_message_len(bytes);
            }
        }
    )+};
}

preset_message_len!(
    HmacSha1,
    HmacSha224,
    HmacSha256,
    HmacSha384,
    HmacSha512,
    HmacSha512_224,
    HmacSha512_256,
);

// ----------------------------------------------------------------------
// Public type aliases
// ----------------------------------------------------------------------

/// HMAC-SHA-1 (B=64, L=20).
pub type HmacSha1 = Hmac<oxicrypt_sha::sha1::Sha1, 64, 20>;
/// HMAC-SHA-224 (B=64, L=28).
pub type HmacSha224 = Hmac<oxicrypt_sha::sha224::Sha224, 64, 28>;
/// HMAC-SHA-256 (B=64, L=32).
pub type HmacSha256 = Hmac<oxicrypt_sha::sha256::Sha256, 64, 32>;
/// HMAC-SHA-384 (B=128, L=48).
pub type HmacSha384 = Hmac<oxicrypt_sha::sha384::Sha384, 128, 48>;
/// HMAC-SHA-512 (B=128, L=64).
pub type HmacSha512 = Hmac<oxicrypt_sha::sha512::Sha512, 128, 64>;
/// HMAC-SHA-512/224 (B=128, L=28).
pub type HmacSha512_224 = Hmac<oxicrypt_sha::sha512_t::Sha512_224, 128, 28>;
/// HMAC-SHA-512/256 (B=128, L=32).
pub type HmacSha512_256 = Hmac<oxicrypt_sha::sha512_t::Sha512_256, 128, 32>;
/// HMAC-SHA3-224 (B=144, L=28). B is the rate, per NIST CAVP.
pub type HmacSha3_224 = Hmac<oxicrypt_sha::sha3::Sha3<144, 28>, 144, 28>;
/// HMAC-SHA3-256 (B=136, L=32).
pub type HmacSha3_256 = Hmac<oxicrypt_sha::sha3::Sha3<136, 32>, 136, 32>;
/// HMAC-SHA3-384 (B=104, L=48).
pub type HmacSha3_384 = Hmac<oxicrypt_sha::sha3::Sha3<104, 48>, 104, 48>;
/// HMAC-SHA3-512 (B=72, L=64).
pub type HmacSha3_512 = Hmac<oxicrypt_sha::sha3::Sha3<72, 64>, 72, 64>;

// ----------------------------------------------------------------------
// Power-up self-tests
// ----------------------------------------------------------------------

/// Whether the MAC of `msg` under `key` is `mac`.
fn vector_self_test<H: BlockHash<B, L>, const B: usize, const L: usize>(
    key: &[u8],
    msg: &[u8],
    mac: &[u8; L],
) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut hmac = Hmac::<H, B, L>::new_internal(key).map_err(|_| SelfTestFailure)?;
    hmac.update(msg);
    let mut out = [0u8; L];
    hmac.finalize_into_with(&started, &mut out)
        .map_err(|_| SelfTestFailure)?;
    if out == *mac {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

/// Power-up known-answer test of HMAC-SHA-1.
pub fn self_test_sha1() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha1::Sha1, 64, 20>(
        &vectors::HMAC_SHA_1_KEY,
        &vectors::HMAC_SHA_1_MSG,
        &vectors::HMAC_SHA_1_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-224.
pub fn self_test_sha224() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha224::Sha224, 64, 28>(
        &vectors::HMAC_SHA2_224_KEY,
        &vectors::HMAC_SHA2_224_MSG,
        &vectors::HMAC_SHA2_224_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-256.
pub fn self_test_sha256() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha256::Sha256, 64, 32>(
        &vectors::HMAC_SHA2_256_KEY,
        &vectors::HMAC_SHA2_256_MSG,
        &vectors::HMAC_SHA2_256_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-384.
pub fn self_test_sha384() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha384::Sha384, 128, 48>(
        &vectors::HMAC_SHA2_384_KEY,
        &vectors::HMAC_SHA2_384_MSG,
        &vectors::HMAC_SHA2_384_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-512.
pub fn self_test_sha512() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha512::Sha512, 128, 64>(
        &vectors::HMAC_SHA2_512_KEY,
        &vectors::HMAC_SHA2_512_MSG,
        &vectors::HMAC_SHA2_512_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-512/224.
pub fn self_test_sha512_224() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha512_t::Sha512_224, 128, 28>(
        &vectors::HMAC_SHA2_512_224_KEY,
        &vectors::HMAC_SHA2_512_224_MSG,
        &vectors::HMAC_SHA2_512_224_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA-512/256.
pub fn self_test_sha512_256() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha512_t::Sha512_256, 128, 32>(
        &vectors::HMAC_SHA2_512_256_KEY,
        &vectors::HMAC_SHA2_512_256_MSG,
        &vectors::HMAC_SHA2_512_256_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA3-224.
pub fn self_test_sha3_224() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha3::Sha3<144, 28>, 144, 28>(
        &vectors::HMAC_SHA3_224_KEY,
        &vectors::HMAC_SHA3_224_MSG,
        &vectors::HMAC_SHA3_224_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA3-256.
pub fn self_test_sha3_256() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha3::Sha3<136, 32>, 136, 32>(
        &vectors::HMAC_SHA3_256_KEY,
        &vectors::HMAC_SHA3_256_MSG,
        &vectors::HMAC_SHA3_256_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA3-384.
pub fn self_test_sha3_384() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha3::Sha3<104, 48>, 104, 48>(
        &vectors::HMAC_SHA3_384_KEY,
        &vectors::HMAC_SHA3_384_MSG,
        &vectors::HMAC_SHA3_384_MAC,
    )
}

/// Power-up known-answer test of HMAC-SHA3-512.
pub fn self_test_sha3_512() -> Result<(), SelfTestFailure> {
    vector_self_test::<oxicrypt_sha::sha3::Sha3<72, 64>, 72, 64>(
        &vectors::HMAC_SHA3_512_KEY,
        &vectors::HMAC_SHA3_512_MSG,
        &vectors::HMAC_SHA3_512_MAC,
    )
}

/// The power-up self-tests of this crate, in the order they run. Each name
/// gives the ACVP-Server case that anchors the generator of its vector.
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "HMAC-SHA-1 KAT (independent vector, anchor ACVP-Server HMAC-SHA-1-1.0 tcId 301)",
        run: self_test_sha1,
    },
    KatEntry {
        name: "HMAC-SHA-224 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-224-1.0 tcId 526)",
        run: self_test_sha224,
    },
    KatEntry {
        name: "HMAC-SHA-256 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-256-1.0 tcId 751)",
        run: self_test_sha256,
    },
    KatEntry {
        name: "HMAC-SHA-384 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-384-1.0 tcId 826)",
        run: self_test_sha384,
    },
    KatEntry {
        name: "HMAC-SHA-512 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-512-1.0 tcId 451)",
        run: self_test_sha512,
    },
    KatEntry {
        name: "HMAC-SHA-512/224 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-512-224-1.0 tcId 751)",
        run: self_test_sha512_224,
    },
    KatEntry {
        name: "HMAC-SHA-512/256 KAT (independent vector, anchor ACVP-Server HMAC-SHA2-512-256-1.0 tcId 526)",
        run: self_test_sha512_256,
    },
    KatEntry {
        name: "HMAC-SHA3-224 KAT (independent vector, anchor ACVP-Server HMAC-SHA3-224-1.0 tcId 601)",
        run: self_test_sha3_224,
    },
    KatEntry {
        name: "HMAC-SHA3-256 KAT (independent vector, anchor ACVP-Server HMAC-SHA3-256-1.0 tcId 451)",
        run: self_test_sha3_256,
    },
    KatEntry {
        name: "HMAC-SHA3-384 KAT (independent vector, anchor ACVP-Server HMAC-SHA3-384-1.0 tcId 376)",
        run: self_test_sha3_384,
    },
    KatEntry {
        name: "HMAC-SHA3-512 KAT (independent vector, anchor ACVP-Server HMAC-SHA3-512-1.0 tcId 376)",
        run: self_test_sha3_512,
    },
];
