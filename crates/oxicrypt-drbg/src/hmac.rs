//! HMAC_DRBG — NIST SP 800-90A Rev. 1 §10.1.2.
//!
//! Implements HMAC_DRBG over the approved SHA-2 digests covered by
//! this module: SHA-256, SHA-384, and SHA-512. The mechanism is
//! parameterised over a [`HmacAlg`] trait abstraction so that
//! different digests share a single `HmacDrbg<H>` state machine.
//!
//! The `HMAC_DRBG_Update` helper (§10.1.2.2) is implemented directly.
//! It and the generate output loop (`V = HMAC(Key, V)`, §10.1.2.5 step
//! 4) are the only places the underlying HMAC primitive is invoked.
//!
//! Working state (`Key`, `V`) is stored in fixed-size buffers sized
//! to the largest supported digest (SHA-512 = 64 bytes). Each
//! variant only reads/writes the leftmost `OUTLEN` bytes.
//!
//! Power-up KATs reach HMAC through the `new_internal` constructors from
//! `oxicrypt-hmac`, which skip the operational gate and refuse unless
//! [`oxicrypt_module::require_self_test_started`] admits the call: in
//! `Operational`, or in `SelfTest` on the thread running the power-up
//! self-tests.
//!
//! # Testing interfaces
//!
//! The forms that take the entropy input from the caller
//! (`instantiate`, `reseed` and `generate_pr`) exist only with the
//! `testing-interfaces` feature, for the CAVP tests that supply the
//! entropy input. Production code seeds through
//! [`HmacDrbg::instantiate_from_module`] and reseeds through
//! [`HmacDrbg::reseed_from_module`]. Without the feature none of the
//! three compiles, and each block below is a `compile_fail` test; with the
//! feature on, as a workspace build that includes the CAVP harness has it,
//! each block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HmacDrbgSha256::new();
//! let _ = d.instantiate(&[0; 32], &[0; 16], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HmacDrbgSha256::new();
//! let _ = d.reseed(&[0; 32], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HmacDrbgSha256::new();
//! let mut out = [0u8; 32];
//! let _ = d.generate_pr(&[0; 32], &[], &mut out);
//! ```

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::manual_is_multiple_of,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use core::marker::PhantomData;

use oxicrypt_hmac::{HmacSha256, HmacSha384, HmacSha512};
use oxicrypt_module::{
    Error, Rbg, RbgError, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};

use crate::ctr::{
    DrbgError, Gate, MODULE_DRAW_LEN, MODULE_NONCE_LEN, MODULE_SEED_LEN, SeedDraw, add_output_bits,
    auto_reseed_due, draw_instantiate_seed, draw_reseed_entropy, rbg_error,
};
use crate::wipe::{Wiped, WipedBuffer};

/// Maximum HMAC output length across supported algorithms (SHA-512).
const MAX_OUTLEN: usize = 64;
/// Upper bound in bytes on `entropy || nonce || personalization_string`
/// at instantiate and on `entropy || additional_input` at reseed.
pub const HMAC_DRBG_MAX_PROVIDED: usize = 768;
/// SP 800-90A Table 2 reseed interval for HMAC_DRBG: 2^48 requests.
const HMAC_DRBG_RESEED_INTERVAL: u64 = 1u64 << 48;
/// Maximum output bytes per single `generate` call.
const HMAC_DRBG_MAX_BITS_PER_REQ: usize = 1 << 16;
/// Instantiated security strength in bytes (256 bits): the highest
/// strength SP 800-57 Part 1 assigns HMAC over SHA-256, SHA-384 and
/// SHA-512, and the only strength this crate instantiates.
const SECURITY_STRENGTH: usize = 32;
/// The instantiated security strength in bits.
const STRENGTH_BITS: u32 = (SECURITY_STRENGTH * 8) as u32;
/// Minimum entropy input length in bytes for instantiate and reseed:
/// the security strength (SP 800-90A Rev. 1 Table 2 `min_length`).
const MIN_ENTROPY_LEN: usize = SECURITY_STRENGTH;
/// Minimum nonce length in bytes for instantiate: half the security
/// strength. This floor is the module's nonce check, which SP 800-90A
/// Rev. 1 §9.1 step 8 permits; a nonce of this length can carry the
/// `security_strength / 2` bits of entropy that §8.6.7(a) asks for.
/// §8.6.7(b) also accepts a shorter value that repeats no more often
/// than a random string of that length would; the module refuses it.
/// The strength is even, so the division is exact.
#[allow(clippy::integer_division)]
const MIN_NONCE_LEN: usize = SECURITY_STRENGTH / 2;

/// Trait describing a concrete HMAC variant used by HMAC_DRBG.
///
/// An impl must provide a stateless one-shot HMAC:
/// `mac(key, parts)` computes `HMAC_H(key, parts[0] || parts[1] || ...)`
/// and writes exactly `OUTLEN` bytes to `out`.
///
/// Sealed: [`HmacSha256Alg`], [`HmacSha384Alg`] and [`HmacSha512Alg`] are
/// its only implementations, and a type outside this crate cannot
/// implement it:
///
/// ```compile_fail,E0277
/// use oxicrypt_drbg::HmacAlg;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl HmacAlg for Outside {
///     const OUTLEN: usize = 32;
///     const DRBG_SERVICE: Service = Service::HmacDrbgSha256;
///     fn mac(_key: &[u8], _parts: &[&[u8]], _out: &mut [u8]) -> Result<(), Error> { Ok(()) }
/// }
/// ```
pub trait HmacAlg: crate::sealed::Sealed {
    /// HMAC output length in bytes.
    const OUTLEN: usize;
    /// The FIPS module service gate associated with this HMAC algorithm.
    const DRBG_SERVICE: Service;
    /// Compute `HMAC(key, parts concatenated)` into `out[..OUTLEN]`.
    ///
    /// `out.len()` must be `>= OUTLEN`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests); the HMAC is built by `oxicrypt-hmac`'s `new_internal`.
    fn mac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error>;
}

/// `HmacAlg` over HMAC-SHA-256.
pub struct HmacSha256Alg;
/// `HmacAlg` over HMAC-SHA-384.
pub struct HmacSha384Alg;
/// `HmacAlg` over HMAC-SHA-512.
pub struct HmacSha512Alg;

impl crate::sealed::Sealed for HmacSha256Alg {}
impl crate::sealed::Sealed for HmacSha384Alg {}
impl crate::sealed::Sealed for HmacSha512Alg {}

impl HmacAlg for HmacSha256Alg {
    const OUTLEN: usize = 32;
    const DRBG_SERVICE: Service = Service::HmacDrbgSha256;
    fn mac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut h = HmacSha256::new_internal(key)?;
        for p in parts {
            h.update(p);
        }
        let mut tag = Wiped::<32>::new(WipedBuffer::HmacTag);
        h.finalize_into_with(&started, &mut tag.bytes)?;
        out[..32].copy_from_slice(&tag.bytes);
        Ok(())
    }
}

impl HmacAlg for HmacSha384Alg {
    const OUTLEN: usize = 48;
    const DRBG_SERVICE: Service = Service::HmacDrbgSha384;
    fn mac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut h = HmacSha384::new_internal(key)?;
        for p in parts {
            h.update(p);
        }
        let mut tag = Wiped::<48>::new(WipedBuffer::HmacTag);
        h.finalize_into_with(&started, &mut tag.bytes)?;
        out[..48].copy_from_slice(&tag.bytes);
        Ok(())
    }
}

impl HmacAlg for HmacSha512Alg {
    const OUTLEN: usize = 64;
    const DRBG_SERVICE: Service = Service::HmacDrbgSha512;
    fn mac(key: &[u8], parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut h = HmacSha512::new_internal(key)?;
        for p in parts {
            h.update(p);
        }
        let mut tag = Wiped::<64>::new(WipedBuffer::HmacTag);
        h.finalize_into_with(&started, &mut tag.bytes)?;
        out[..64].copy_from_slice(&tag.bytes);
        Ok(())
    }
}

/// HMAC_DRBG instance parameterised by an [`HmacAlg`].
///
/// Only DRBG code changes the state (FIPS 140-3 IG D.L). In a build
/// without the `fault-injection` feature, no function outside this crate
/// can set the reseed counter. With that feature, `set_reseed_counter` is
/// a test seam that can.
///
/// ```compile_fail,E0624
/// let mut d = oxicrypt_drbg::HmacDrbgSha256::new();
/// d.debug_force_reseed_ceiling();
/// ```
pub struct HmacDrbg<H: HmacAlg> {
    key: [u8; MAX_OUTLEN],
    v: [u8; MAX_OUTLEN],
    reseed_counter: u64,
    /// Bits generated since the last instantiate or reseed (SP 800-90C
    /// §5.3).
    output_bits: u64,
    instantiated: bool,
    /// Set by [`HmacDrbg::instantiate_from_module`]: the instance reseeds
    /// itself from the seed path at the output limit and the reseed
    /// interval.
    module_seeded: bool,
    /// The id of the process that seeded the instance from the module, or
    /// 0. A module-seeded instance found in another process is zeroized.
    process_id: u64,
    _marker: PhantomData<H>,
}

/// HMAC_DRBG over HMAC-SHA-256.
pub type HmacDrbgSha256 = HmacDrbg<HmacSha256Alg>;
/// HMAC_DRBG over HMAC-SHA-384.
pub type HmacDrbgSha384 = HmacDrbg<HmacSha384Alg>;
/// HMAC_DRBG over HMAC-SHA-512.
pub type HmacDrbgSha512 = HmacDrbg<HmacSha512Alg>;

impl<H: HmacAlg> HmacDrbg<H> {
    /// The longest personalization string
    /// [`Self::instantiate_from_module`] accepts: [`HMAC_DRBG_MAX_PROVIDED`]
    /// less the 32-byte entropy input and 16-byte nonce the module draws.
    pub const MAX_MODULE_PERSONALIZATION: usize = HMAC_DRBG_MAX_PROVIDED - MODULE_SEED_LEN;
    /// The longest additional input [`Self::reseed_from_module`] and
    /// [`Self::generate`] accept: [`HMAC_DRBG_MAX_PROVIDED`] less the
    /// 32-byte entropy input the module draws.
    pub const MAX_MODULE_ADDITIONAL_INPUT: usize = HMAC_DRBG_MAX_PROVIDED - MODULE_DRAW_LEN;

    /// Create an empty, uninstantiated HMAC_DRBG slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: [0u8; MAX_OUTLEN],
            v: [0u8; MAX_OUTLEN],
            reseed_counter: 0,
            output_bits: 0,
            instantiated: false,
            module_seeded: false,
            process_id: 0,
            _marker: PhantomData,
        }
    }

    /// HMAC_DRBG Instantiate seeded by the module — SP 800-90A §10.1.2.3.
    ///
    /// Zeroizes any earlier state, draws a 32-byte entropy input and a
    /// 16-byte nonce from the module's seed path, as two 32-byte requests,
    /// and builds the state in place at the 256-bit security strength. No
    /// copy of the keyed state is returned. The instance reseeds itself
    /// from the seed path before the first generate that follows 2^17 bits
    /// of output since it was last seeded (SP 800-90C §5.3), and when its
    /// reseed counter reaches the SP 800-90A Table 2 interval.
    ///
    /// The instance records the calling process's id. In another process,
    /// as after a fork, [`Self::generate`], [`Rbg::fill`] and
    /// [`Self::reseed_from_module`] zeroize the state and return
    /// `Uninstantiated` until the instance is instantiated again.
    ///
    /// # Errors
    ///
    /// - [`Error::NotOperational`] unless the module is operational, and
    ///   [`Error::AlgorithmRestricted`] when the active profile does not
    ///   allow this DRBG. Both are checked before any draw.
    /// - [`Error::InvalidInput`] when `personalization` is longer than
    ///   [`Self::MAX_MODULE_PERSONALIZATION`], before any draw.
    ///
    /// A refusal for any of these leaves the instance unchanged.
    ///
    /// - [`Error::Rbg`] with the seed path's [`RbgError`] when a draw
    ///   fails: `EntropyUnavailable` (the module has entered its error
    ///   state), `Busy` (retry after a pause) or `NotOperational`.
    ///
    /// A failure at or after the draw leaves the instance zeroized and
    /// uninstantiated.
    pub fn instantiate_from_module(&mut self, personalization: &[u8]) -> Result<(), Error> {
        require_operational()?;
        require_allowed(H::DRBG_SERVICE)?;
        if personalization.len() > Self::MAX_MODULE_PERSONALIZATION {
            return Err(Error::InvalidInput);
        }
        self.uninstantiate();
        let result = self.seed_from_module(personalization);
        if result.is_err() {
            self.uninstantiate();
        }
        result
    }

    /// The draw and the in-place build of [`Self::instantiate_from_module`],
    /// on a zeroized instance.
    fn seed_from_module(&mut self, personalization: &[u8]) -> Result<(), Error> {
        let mut entropy = SeedDraw::new();
        let mut nonce = SeedDraw::new();
        draw_instantiate_seed(&mut entropy, &mut nonce)?;
        self.instantiate_internal(&entropy[..], &nonce[..MODULE_NONCE_LEN], personalization)?;
        self.module_seeded = true;
        self.process_id = oxicrypt_platform::process_id();
        Ok(())
    }

    /// Zeroizes a module-seeded instance found in a process other than the
    /// one that seeded it, as after a fork, so the caller's next check
    /// returns `Uninstantiated`.
    fn drop_if_inherited(&mut self) {
        if self.module_seeded && self.process_id != oxicrypt_platform::process_id() {
            self.uninstantiate();
        }
    }

    /// HMAC_DRBG Reseed seeded by the module — SP 800-90A §10.1.2.4, with
    /// a 32-byte entropy input drawn from the seed path.
    ///
    /// # Errors
    ///
    /// - [`Error::NotOperational`] and [`Error::AlgorithmRestricted`] as
    ///   for [`Self::instantiate_from_module`].
    /// - [`Error::Rbg`]`(`[`RbgError::Uninstantiated`]`)` on an
    ///   uninstantiated instance, and on a module-seeded instance in a
    ///   process other than the one that seeded it, which is zeroized
    ///   first.
    /// - [`Error::InvalidInput`] when `additional_input` is longer than
    ///   [`Self::MAX_MODULE_ADDITIONAL_INPUT`], before any draw.
    /// - [`Error::Rbg`] with the seed path's [`RbgError`] when the draw
    ///   fails.
    ///
    /// A refusal for `InvalidInput` or `Busy` leaves the instance
    /// unchanged and usable.
    pub fn reseed_from_module(&mut self, additional_input: &[u8]) -> Result<(), Error> {
        require_operational()?;
        require_allowed(H::DRBG_SERVICE)?;
        self.drop_if_inherited();
        if !self.instantiated {
            return Err(Error::Rbg(RbgError::Uninstantiated));
        }
        if additional_input.len() > Self::MAX_MODULE_ADDITIONAL_INPUT {
            return Err(Error::InvalidInput);
        }
        self.reseed_with_draw(additional_input)
            .map_err(|e| Error::Rbg(rbg_error(e)))
    }

    /// Draws a reseed entropy input and reseeds with it.
    fn reseed_with_draw(&mut self, additional_input: &[u8]) -> Result<(), DrbgError> {
        let mut entropy = SeedDraw::new();
        draw_reseed_entropy(&mut entropy)?;
        self.reseed_internal(&entropy[..], additional_input)
    }

    /// The reseed a module-seeded instance runs at the output limit or the
    /// reseed interval, with the generate request's additional input. The
    /// profile was checked at instantiate, so only the module state is.
    fn auto_reseed(&mut self, additional_input: &[u8]) -> Result<(), DrbgError> {
        require_operational()?;
        self.reseed_with_draw(additional_input)
    }

    /// Sets the SP 800-90A reseed counter. A test seam.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn set_reseed_counter(&mut self, counter: u64) {
        self.reseed_counter = counter;
    }

    /// `HMAC_DRBG_Update(provided_data, Key, V)` — SP 800-90A §10.1.2.2.
    ///
    /// `provided_data == None` corresponds to the "Null" case where
    /// only the first pair of HMAC calls runs.
    fn update(&mut self, provided_data: Option<&[u8]>) -> Result<(), Error> {
        let outlen = H::OUTLEN;
        // Step 1: K = HMAC(K, V || 0x00 || provided_data)
        let sep0 = [0x00u8];
        let mut new_key = oxicrypt_zeroize::Zeroizing::new([0u8; MAX_OUTLEN]);
        let mut v_slice = Wiped::<MAX_OUTLEN>::new(WipedBuffer::HmacUpdateV);
        v_slice.bytes[..outlen].copy_from_slice(&self.v[..outlen]);
        let pd_empty: &[u8] = &[];
        let pd = provided_data.unwrap_or(pd_empty);
        H::mac(
            &self.key[..outlen],
            &[&v_slice.bytes[..outlen], &sep0, pd],
            &mut new_key[..outlen],
        )?;
        self.key[..outlen].copy_from_slice(&new_key[..outlen]);

        // Step 2: V = HMAC(K, V)
        let mut new_v = oxicrypt_zeroize::Zeroizing::new([0u8; MAX_OUTLEN]);
        H::mac(
            &self.key[..outlen],
            &[&v_slice.bytes[..outlen]],
            &mut new_v[..outlen],
        )?;
        self.v[..outlen].copy_from_slice(&new_v[..outlen]);

        // Step 3: If provided_data is Null, return.
        if provided_data.is_none() {
            return Ok(());
        }

        // Step 4: K = HMAC(K, V || 0x01 || provided_data)
        let sep1 = [0x01u8];
        let mut v_slice2 = Wiped::<MAX_OUTLEN>::new(WipedBuffer::HmacUpdateV);
        v_slice2.bytes[..outlen].copy_from_slice(&self.v[..outlen]);
        H::mac(
            &self.key[..outlen],
            &[&v_slice2.bytes[..outlen], &sep1, pd],
            &mut new_key[..outlen],
        )?;
        self.key[..outlen].copy_from_slice(&new_key[..outlen]);

        // Step 5: V = HMAC(K, V)
        H::mac(
            &self.key[..outlen],
            &[&v_slice2.bytes[..outlen]],
            &mut new_v[..outlen],
        )?;
        self.v[..outlen].copy_from_slice(&new_v[..outlen]);
        Ok(())
    }

    /// HMAC_DRBG Instantiate — SP 800-90A §10.1.2.3.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational and
    /// [`Error::AlgorithmRestricted`] when the active profile does not allow
    /// this DRBG, both before any length check. These two refusals leave the
    /// DRBG as it was.
    ///
    /// Returns [`Error::EntropyInputTooShort`] when `entropy` is shorter
    /// than 32 bytes, the 256-bit security strength (SP 800-90A Rev. 1
    /// Table 2 `min_length`), and [`Error::NonceTooShort`] when `nonce`
    /// is shorter than 16 bytes, the module's nonce floor (see
    /// `MIN_NONCE_LEN`). Personalization never counts toward either
    /// minimum. An over-long combined input returns
    /// [`Error::InvalidInput`] even when one of them is also short. A
    /// refusal by any of these length checks leaves the DRBG
    /// uninstantiated, and so does [`Error::NotOperational`] when the module
    /// fails during the computation.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn instantiate(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<(), Error> {
        require_operational()?;
        require_allowed(H::DRBG_SERVICE)?;
        self.instantiate_internal(entropy, nonce, personalization)
    }

    /// The instantiate core, used by the module-seeded instantiate and the
    /// power-up self-tests.
    pub(crate) fn instantiate_internal(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<(), Error> {
        // Any refusal below leaves no instantiation behind: a failed
        // re-instantiate must not leave the earlier seed usable.
        self.uninstantiate();
        let total = entropy
            .len()
            .checked_add(nonce.len())
            .and_then(|n| n.checked_add(personalization.len()))
            .ok_or(Error::InvalidInput)?;
        if total > HMAC_DRBG_MAX_PROVIDED {
            return Err(Error::InvalidInput);
        }
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(Error::EntropyInputTooShort);
        }
        if nonce.len() < MIN_NONCE_LEN {
            return Err(Error::NonceTooShort);
        }
        let outlen = H::OUTLEN;
        // Key = 0x00^outlen, V = 0x01^outlen.
        self.key = [0u8; MAX_OUTLEN];
        self.v = [0u8; MAX_OUTLEN];
        for i in 0..outlen {
            self.v[i] = 0x01;
        }
        // seed_material = entropy || nonce || pers
        let mut seed_material = oxicrypt_zeroize::Zeroizing::new([0u8; HMAC_DRBG_MAX_PROVIDED]);
        seed_material[..entropy.len()].copy_from_slice(entropy);
        seed_material[entropy.len()..entropy.len() + nonce.len()].copy_from_slice(nonce);
        let off = entropy.len() + nonce.len();
        seed_material[off..off + personalization.len()].copy_from_slice(personalization);
        // (Key, V) = Update(seed_material, Key, V)
        let seed = &seed_material[..total];
        // On instantiate `provided_data` is the seed material, never
        // Null, so the update runs both rounds (§10.1.2.2 step 3).
        self.update(Some(seed))?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        self.instantiated = true;
        Ok(())
    }

    /// HMAC_DRBG Reseed — SP 800-90A §10.1.2.4.
    ///
    /// # Errors
    ///
    /// Returns [`DrbgError::Uninstantiated`] before any length check,
    /// [`DrbgError::InputTooLong`] when `entropy || additional_input` is
    /// over-long, and otherwise [`DrbgError::EntropyInputTooShort`] when
    /// `entropy` is shorter than 32 bytes, the 256-bit security strength
    /// (SP 800-90A Rev. 1 Table 2 `min_length`). Additional input never
    /// counts toward the minimum. Returns [`DrbgError::Module`] when the
    /// module refuses the HMAC.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn reseed(&mut self, entropy: &[u8], additional_input: &[u8]) -> Result<(), DrbgError> {
        self.reseed_internal(entropy, additional_input)
    }

    /// The reseed core, used by the module-seeded reseed and the power-up
    /// self-tests.
    pub(crate) fn reseed_internal(
        &mut self,
        entropy: &[u8],
        additional_input: &[u8],
    ) -> Result<(), DrbgError> {
        if !self.instantiated {
            return Err(DrbgError::Uninstantiated);
        }
        let total = entropy
            .len()
            .checked_add(additional_input.len())
            .ok_or(DrbgError::InputTooLong)?;
        if total > HMAC_DRBG_MAX_PROVIDED {
            return Err(DrbgError::InputTooLong);
        }
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(DrbgError::EntropyInputTooShort);
        }
        let mut seed_material = oxicrypt_zeroize::Zeroizing::new([0u8; HMAC_DRBG_MAX_PROVIDED]);
        seed_material[..entropy.len()].copy_from_slice(entropy);
        seed_material[entropy.len()..entropy.len() + additional_input.len()]
            .copy_from_slice(additional_input);
        self.update(Some(&seed_material[..total]))?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        Ok(())
    }

    /// HMAC_DRBG Generate — SP 800-90A §10.1.2.5.
    ///
    /// `Some(&[])` is the Null additional input, the same call as `None`.
    /// When a module-seeded instance is due a reseed, the additional input
    /// goes into that reseed and the generate runs with none (§9.3.2).
    ///
    /// # Errors
    ///
    /// In this order, each before any draw or state change:
    /// [`DrbgError::Module`] unless the module is operational,
    /// [`DrbgError::Uninstantiated`] (also for a module-seeded instance in
    /// a process other than the one that seeded it, which is zeroized
    /// first), [`DrbgError::RequestTooLong`] for
    /// more than 65,536 bytes, and [`DrbgError::InputTooLong`] for an
    /// additional input longer than [`Self::MAX_MODULE_ADDITIONAL_INPUT`].
    /// Then the automatic reseed's errors, or [`DrbgError::ReseedRequired`]
    /// past the reseed interval on an instance that does not reseed
    /// itself, and [`DrbgError::Module`] when the module is found not
    /// operational after the last computation. `out` is zeroized on every
    /// error.
    pub fn generate(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.generate_gated(
            require_operational,
            require_operational_for_output,
            additional_input,
            out,
        )
    }

    /// [`Self::generate`] for the power-up self-tests, which run while the
    /// module is in `SelfTest`: gated by
    /// [`oxicrypt_module::require_self_test_started`] at entry and again
    /// after the last computation. Not a service.
    pub(crate) fn generate_internal(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.generate_gated(
            require_self_test_started,
            require_self_test_started,
            additional_input,
            out,
        )
    }

    /// Runs `entry`, then the generate body with `output` as its re-check
    /// after the last computation, and wipes `out` on any error.
    pub(crate) fn generate_gated(
        &mut self,
        entry: Gate,
        output: Gate,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        // An empty additional input is the Null input (SP 800-90A §10.1.2.2).
        let additional_input = additional_input.filter(|ai| !ai.is_empty());
        let result = entry()
            .map_err(DrbgError::Module)
            .and_then(|()| self.generate_unwiped(output, additional_input, out));
        if result.is_err() {
            // A failed call leaves no generated bytes in the caller's buffer.
            oxicrypt_zeroize::zeroize(out);
        }
        result
    }

    /// Body of [`Self::generate`]; the caller wipes `out` if it fails.
    fn generate_unwiped(
        &mut self,
        output: Gate,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        // Before the automatic reseed, which would otherwise rekey an
        // inherited state.
        self.drop_if_inherited();
        if !self.instantiated {
            return Err(DrbgError::Uninstantiated);
        }
        if out.len() > HMAC_DRBG_MAX_BITS_PER_REQ {
            return Err(DrbgError::RequestTooLong);
        }
        // SP 800-90A §9.3.1 step 4, before the reseed can draw.
        if additional_input.is_some_and(|ai| ai.len() > Self::MAX_MODULE_ADDITIONAL_INPUT) {
            return Err(DrbgError::InputTooLong);
        }
        let mut additional_input = additional_input;
        if self.module_seeded
            && auto_reseed_due(
                self.output_bits,
                self.reseed_counter,
                HMAC_DRBG_RESEED_INTERVAL,
            )
        {
            // §9.3.2: the reseed takes the additional input, and the
            // generate that follows takes none.
            self.auto_reseed(additional_input.take().unwrap_or_default())?;
        }
        if self.reseed_counter > HMAC_DRBG_RESEED_INTERVAL {
            return Err(DrbgError::ReseedRequired);
        }
        if let Some(ai) = additional_input {
            // Step 2: if additional_input != Null, Update.
            self.update(Some(ai))?;
        }

        // Step 3/4: produce bytes by V = HMAC(K, V).
        let outlen = H::OUTLEN;
        let mut produced = 0usize;
        let mut v_tmp = Wiped::<MAX_OUTLEN>::new(WipedBuffer::HmacGenerateInput);
        while produced < out.len() {
            v_tmp.bytes[..outlen].copy_from_slice(&self.v[..outlen]);
            let mut new_v = Wiped::<MAX_OUTLEN>::new(WipedBuffer::HmacGenerateBlock);
            H::mac(
                &self.key[..outlen],
                &[&v_tmp.bytes[..outlen]],
                &mut new_v.bytes[..outlen],
            )?;
            self.v[..outlen].copy_from_slice(&new_v.bytes[..outlen]);
            let take = core::cmp::min(outlen, out.len() - produced);
            out[produced..produced + take].copy_from_slice(&self.v[..take]);
            produced += take;
        }

        // Step 6: (Key, V) = Update(additional_input, Key, V)
        self.update(additional_input)?;
        self.reseed_counter += 1;
        self.output_bits = add_output_bits(self.output_bits, out.len());
        #[cfg(test)]
        crate::seam::record_state_written();
        #[cfg(test)]
        crate::seam::apply_output_flip(out);

        // ISO/IEC 19790 §7.3.3 b): no output once the module has failed.
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::output_checkpoint();
        output()?;
        Ok(())
    }

    /// HMAC_DRBG Generate with prediction resistance —
    /// SP 800-90A §9.3.1 step 7.
    ///
    /// Equivalent to `reseed(entropy, additional_input)` followed by
    /// `generate(None, out)`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::reseed`], which leave `out` as it was, then
    /// those of [`Self::generate`], which zeroize it.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn generate_pr(
        &mut self,
        entropy: &[u8],
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.reseed_internal(entropy, additional_input)?;
        self.generate(None, out)
    }

    /// The prediction-resistant generate for the power-up self-tests:
    /// [`Self::reseed_internal`], then [`Self::generate_internal`]. Not a
    /// service.
    pub(crate) fn generate_pr_internal(
        &mut self,
        entropy: &[u8],
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.reseed_internal(entropy, additional_input)?;
        self.generate_internal(None, out)
    }

    /// Zeroise the instance and mark it uninstantiated.
    ///
    /// Clears `Key` and `V`, as the drop does (SP 800-90A §9.4).
    pub fn uninstantiate(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.key);
        oxicrypt_zeroize::zeroize(&mut self.v);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.output_bits));
        self.reseed_counter = 0;
        self.instantiated = false;
        self.module_seeded = false;
        self.process_id = 0;
    }

    /// Whether every field holds its uninstantiated value: `Key` and `V`
    /// all zero, the counters zero, no flag set and no process recorded.
    #[cfg(test)]
    pub(crate) fn is_zeroized(&self) -> bool {
        self.key.iter().chain(self.v.iter()).all(|&b| b == 0)
            && self.reseed_counter == 0
            && self.output_bits == 0
            && !self.instantiated
            && !self.module_seeded
            && self.process_id == 0
    }

    /// Health-test helper: force the reseed counter above the
    /// SP 800-90A §10.1.2 ceiling so the next `generate` call
    /// returns [`DrbgError::ReseedRequired`]. Used only by the
    /// §11.3 power-up health tests.
    pub(crate) fn debug_force_reseed_ceiling(&mut self) {
        self.reseed_counter = HMAC_DRBG_RESEED_INTERVAL + 1;
    }
}

impl<H: HmacAlg> oxicrypt_module::NotApprovedOutsideWorkspaceSealed for HmacDrbg<H> {}

/// `fill` is [`HmacDrbg::generate`] with no additional input.
impl<H: HmacAlg> Rbg for HmacDrbg<H> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        self.generate(None, out).map_err(rbg_error)
    }

    fn strength_bits(&self) -> u32 {
        STRENGTH_BITS
    }
}

impl<H: HmacAlg> Default for HmacDrbg<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: HmacAlg> Drop for HmacDrbg<H> {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.key);
        oxicrypt_zeroize::zeroize(&mut self.v);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.output_bits));
        #[cfg(test)]
        crate::seam::record_drop(&self.key, &self.v, self.output_bits);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len(), N * 2, "hex length mismatch");
        let mut out = [0u8; N];
        let mut i = 0;
        while i < N {
            let hi = hex_nib(bytes[2 * i]);
            let lo = hex_nib(bytes[2 * i + 1]);
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        out
    }

    const fn hex_nib(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => 0xff,
        }
    }

    // NIST CAVP HMAC_DRBG no-reseed SHA-256 Count=0.
    #[test]
    fn cavp_hmac_drbg_sha256_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("ca851911349384bffe89de1cbdc46e6831e44d34a4fb935ee285dd14b71a7488");
        let nonce: [u8; 16] = hex_to_bytes("659ba96c601dc69fc902940805ec0ca8");
        let expected: [u8; 128] = hex_to_bytes(
            "e528e9abf2dece54d47c7e75e5fe302149f817ea9fb4bee6f4199697d04d5b89d54fbb978a15b5c443c9ec21036d2460b6f73ebad0dc2aba6e624abf07745bc107694bb7547bb0995f70de25d6b29e2d3011bb19d27676c07162c8b5ccde0668961df86803482cb37ed6d5c0bb8d50cf1f50d476aa0458bdaba806f48be9dcb8",
        );
        let mut drbg = HmacDrbgSha256::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 128];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn hmac_drbg_sha256_runs_the_selected_compression() {
        crate::test_support::served_as_selected(
            module_path!(),
            "hmac_drbg_sha256_runs_the_selected_compression",
            crate::test_support::SHA_NI,
            cavp_hmac_drbg_sha256_count0,
        );
    }

    #[test]
    fn cavp_hmac_drbg_sha384_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("a1dc2dfeda4f3a1124e0e75ebfbe5f98cac11018221dda3fdcf8f9125d68447a");
        let nonce: [u8; 16] = hex_to_bytes("bae5ea27166540515268a493a96b5187");
        let expected: [u8; 192] = hex_to_bytes(
            "228293e59b1e4545a4ff9f232616fc5108a1128debd0f7c20ace837ca105cbf24c0dac1f9847dafd0d0500721ffad3c684a992d110a549a264d14a8911c50be8cd6a7e8fac783ad95b24f64fd8cc4c8b649eac2b15b363e30df79541a6b8a1caac238949b46643694c85e1d5fcbcd9aaae6260acee660b8a79bea48e079ceb6a5eaf4993a82c3f1b758d7c53e3094eeac63dc255be6dcdcc2b51e5ca45d2b20684a5a8fa5806b96f8461ebf51bc515a7dd8c5475c0e70f2fd0faf7869a99ab6c",
        );
        let mut drbg = HmacDrbgSha384::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 192];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    // Consistency check for §9.3.1 prediction-resistance generate:
    // `generate_pr(e, ai, out)` must produce the same output as
    // explicit `reseed(e, ai)` followed by `generate(None, out)`.
    #[test]
    fn generate_pr_matches_reseed_then_generate() {
        crate::test_support::start_module();
        let entropy: [u8; 32] = [0x11u8; 32];
        let nonce: [u8; 16] = [0x22u8; 16];
        let reseed_e: [u8; 32] = [0x33u8; 32];
        let reseed_ai: [u8; 8] = [0x44u8; 8];

        let mut a = HmacDrbgSha256::new();
        a.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out_a = [0u8; 64];
        a.generate_pr(&reseed_e, &reseed_ai, &mut out_a).unwrap();

        let mut b = HmacDrbgSha256::new();
        b.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        b.reseed(&reseed_e, &reseed_ai).unwrap();
        let mut out_b = [0u8; 64];
        b.generate(None, &mut out_b).unwrap();

        assert_eq!(out_a, out_b);
    }

    #[test]
    fn cavp_hmac_drbg_sha512_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("35049f389a33c0ecb1293238fd951f8ffd517dfde06041d32945b3e26914ba15");
        let nonce: [u8; 16] = hex_to_bytes("f7328760be6168e6aa9fb54784989a11");
        let expected: [u8; 256] = hex_to_bytes(
            "e76491b0260aacfded01ad39fbf1a66a88284caa5123368a2ad9330ee48335e3c9c9ba90e6cbc9429962d60c1a6661edcfaa31d972b8264b9d4562cf18494128a092c17a8da6f3113e8a7edfcd4427082bd390675e9662408144971717303d8dc352c9e8b95e7f35fa2ac9f549b292bc7c4bc7f01ee0a577859ef6e82d79ef23892d167c140d22aac32b64ccdfeee2730528a38763b24227f91ac3ffe47fb11538e435307e77481802b0f613f370ffb0dbeab774fe1efbb1a80d01154a9459e73ad361108bbc86b0914f095136cbe634555ce0bb263618dc5c367291ce0825518987154fe9ecb052b3f0a256fcc30cc14572531c9628973639beda456f2bddf6",
        );
        let mut drbg = HmacDrbgSha512::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 256];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    /// Instantiates `drbg` with `entropy_len` bytes of entropy input and
    /// `nonce_len` bytes of nonce.
    fn instantiate_with<A: HmacAlg>(
        drbg: &mut HmacDrbg<A>,
        entropy_len: usize,
        nonce_len: usize,
    ) -> Result<(), Error> {
        let material = [0x5au8; 64];
        drbg.instantiate_internal(&material[..entropy_len], &material[..nonce_len], &[])
    }

    /// SP 800-90A Rev. 1 Table 2 `min_length` (32 bytes at the 256-bit
    /// security strength) and the module's nonce floor (16 bytes, half the
    /// strength; see `MIN_NONCE_LEN`), each
    /// checked one byte below, exactly at, and with an empty input.
    fn assert_minimums_enforced<A: HmacAlg>() {
        crate::test_support::start_module();
        let fresh = HmacDrbg::<A>::new;

        // Instantiate: entropy input.
        let mut d = fresh();
        assert_eq!(
            instantiate_with(&mut d, 31, 16),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(
            instantiate_with(&mut d, 0, 16),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(instantiate_with(&mut d, 32, 16), Ok(()));

        // Instantiate: nonce.
        let mut d = fresh();
        assert_eq!(instantiate_with(&mut d, 32, 15), Err(Error::NonceTooShort));
        assert!(!d.instantiated);
        assert_eq!(instantiate_with(&mut d, 32, 0), Err(Error::NonceTooShort));
        assert!(!d.instantiated);
        assert_eq!(instantiate_with(&mut d, 32, 16), Ok(()));

        // Reseed, directly and through prediction-resistance generate.
        let entropy = [0x6bu8; 32];
        assert_eq!(
            d.reseed(&entropy[..31], &[]),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(d.reseed(&[], &[]), Err(DrbgError::EntropyInputTooShort));
        assert_eq!(d.reseed(&entropy, &[]), Ok(()));
        let mut out = [0u8; 16];
        assert_eq!(
            d.generate_pr(&entropy[..31], &[], &mut out),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(d.generate_pr(&entropy, &[], &mut out), Ok(()));
    }

    /// Personalization and additional input never count toward the
    /// entropy or nonce minimum; an over-long input keeps its over-long
    /// error when the entropy input or nonce is also short; reseeding an
    /// uninstantiated DRBG reports `Uninstantiated` first; with both
    /// entropy input and nonce short, instantiate reports the entropy
    /// input; and an instantiate refused by a length check leaves the
    /// DRBG uninstantiated.
    fn assert_extras_and_precedence<A: HmacAlg>() {
        crate::test_support::start_module();
        let material = [0x5au8; 64];
        let extra = [0x7cu8; 64];
        let long = [0x3cu8; 800];
        let mut out = [0u8; 16];

        let mut d = HmacDrbg::<A>::new();
        assert_eq!(d.reseed(&[], &[]), Err(DrbgError::Uninstantiated));
        assert_eq!(
            d.reseed(&material[..32], &[]),
            Err(DrbgError::Uninstantiated)
        );
        assert_eq!(
            d.instantiate_internal(&material[..31], &material[..16], &extra),
            Err(Error::EntropyInputTooShort)
        );
        assert_eq!(
            d.instantiate_internal(&material[..32], &material[..15], &extra),
            Err(Error::NonceTooShort)
        );
        assert_eq!(
            d.instantiate_internal(&material[..31], &material[..15], &[]),
            Err(Error::EntropyInputTooShort)
        );
        // entropy || nonce || personalization one byte past the bound.
        let pers_len = HMAC_DRBG_MAX_PROVIDED + 1 - 31 - 16;
        assert_eq!(
            d.instantiate_internal(&material[..31], &material[..16], &long[..pers_len]),
            Err(Error::InvalidInput)
        );
        let pers_len = HMAC_DRBG_MAX_PROVIDED + 1 - 32 - 15;
        assert_eq!(
            d.instantiate_internal(&material[..32], &material[..15], &long[..pers_len]),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);

        d.instantiate_internal(&material[..32], &material[..16], &extra)
            .unwrap();
        assert_eq!(
            d.reseed(&material[..31], &extra),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(
            d.generate_pr(&material[..31], &extra, &mut out),
            Err(DrbgError::EntropyInputTooShort)
        );
        let ai_len = HMAC_DRBG_MAX_PROVIDED + 1 - 31;
        assert_eq!(
            d.reseed(&material[..31], &long[..ai_len]),
            Err(DrbgError::InputTooLong)
        );

        // A refused re-instantiate discards the earlier instantiation
        // and erases its working state.
        assert_eq!(
            d.instantiate_internal(&material[..31], &material[..16], &[]),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert!(d.key.iter().all(|&b| b == 0));
        assert!(d.v.iter().all(|&b| b == 0));
        assert_eq!(d.reseed_counter, 0);
        assert_eq!(d.generate(None, &mut out), Err(DrbgError::Uninstantiated));
        d.instantiate_internal(&material[..32], &material[..16], &[])
            .unwrap();
        let pers_len = HMAC_DRBG_MAX_PROVIDED + 1 - 32 - 16;
        assert_eq!(
            d.instantiate_internal(&material[..32], &material[..16], &long[..pers_len]),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);
        assert_eq!(d.generate(None, &mut out), Err(DrbgError::Uninstantiated));
    }

    #[test]
    fn hmac_drbg_sha256_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<HmacSha256Alg>();
        assert_extras_and_precedence::<HmacSha256Alg>();
    }

    #[test]
    fn hmac_drbg_sha384_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<HmacSha384Alg>();
        assert_extras_and_precedence::<HmacSha384Alg>();
    }

    #[test]
    fn hmac_drbg_sha512_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<HmacSha512Alg>();
        assert_extras_and_precedence::<HmacSha512Alg>();
    }

    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::vec::Vec;

    use crate::seam;

    /// The byte `i` of seed-path request number `call`.
    fn pattern_byte(call: usize, i: usize) -> u8 {
        (i as u8) ^ ((call as u8).wrapping_mul(0x40)) ^ 0x5A
    }

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the signature is the seam's draw type"
    )]
    fn fixed_draw(out: &mut [u8]) -> Result<(), RbgError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = pattern_byte(0, i);
        }
        Ok(())
    }

    /// The sizes of the requests [`recording_draw`] has served.
    static SIZES: Mutex<Vec<usize>> = Mutex::new(Vec::new());

    fn sizes() -> MutexGuard<'static, Vec<usize>> {
        SIZES.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records each request's size and fills request `n` with
    /// `pattern_byte(n, _)`, counting from the last clear of [`SIZES`].
    #[allow(
        clippy::unnecessary_wraps,
        reason = "the signature is the seam's draw type"
    )]
    fn recording_draw(out: &mut [u8]) -> Result<(), RbgError> {
        let mut sizes = sizes();
        let call = sizes.len();
        sizes.push(out.len());
        for (i, b) in out.iter_mut().enumerate() {
            *b = pattern_byte(call, i);
        }
        Ok(())
    }

    fn pattern(call: usize) -> [u8; 32] {
        core::array::from_fn(|i| pattern_byte(call, i))
    }

    /// Serializes the test, resets the seams, makes the module
    /// operational and installs [`fixed_draw`].
    fn seeded_module() -> MutexGuard<'static, ()> {
        let guard = crate::test_support::serial();
        seam::clear_all();
        crate::test_support::start_module();
        seam::set_get_entropy(fixed_draw);
        guard
    }

    macro_rules! module_seeding_tests {
        ($ty:ty, $rbg:ident, $inst:ident, $limits:ident, $add_max:expr) => {
            #[test]
            fn $rbg() {
                let _serial = seeded_module();
                let mut a = <$ty>::new();
                let mut b = <$ty>::new();
                let mut c = <$ty>::new();
                for d in [&mut a, &mut b, &mut c] {
                    d.instantiate_from_module(b"").unwrap();
                }
                let mut out_a = [0u8; 80];
                let mut out_b = [0u8; 80];
                let mut out_c = [0u8; 80];
                a.fill(&mut out_a).unwrap();
                b.fill(&mut out_b).unwrap();
                c.generate(None, &mut out_c).unwrap();
                assert!(out_a.iter().any(|&x| x != 0));
                assert_eq!(out_a, out_b);
                assert_eq!(out_a, out_c);
                assert_eq!(a.strength_bits(), 256);
                let mut fresh = <$ty>::new();
                let mut buf = [0xA5u8; 32];
                assert_eq!(fresh.fill(&mut buf), Err(RbgError::Uninstantiated));
                assert_eq!(buf, [0u8; 32]);
                seam::clear_all();
            }

            #[test]
            fn $inst() {
                let _serial = seeded_module();
                let before = seam::draw_count();
                let mut drbg = <$ty>::new();
                drbg.instantiate_from_module(b"app").unwrap();
                assert_eq!(seam::draw_count(), before + 2);
                let mut out = [0u8; 32];
                drbg.generate(None, &mut out).unwrap();
                assert!(out.iter().any(|&x| x != 0));
                seam::clear_all();
            }

            #[test]
            fn $limits() {
                let _serial = seeded_module();
                let max_p = <$ty>::MAX_MODULE_PERSONALIZATION;
                let max_a = <$ty>::MAX_MODULE_ADDITIONAL_INPUT;
                assert_eq!(max_p, 720);
                assert_eq!(max_a, $add_max);
                let long = [0x11u8; 1024];

                let before = seam::draw_count();
                let mut drbg = <$ty>::new();
                let refused = drbg.instantiate_from_module(&long[..max_p + 1]);
                assert_eq!(refused, Err(Error::InvalidInput));
                assert_eq!(seam::draw_count(), before);
                drbg.instantiate_from_module(&long[..max_p]).unwrap();

                let before = seam::draw_count();
                assert_eq!(
                    drbg.reseed_from_module(&long[..max_a + 1]),
                    Err(Error::InvalidInput)
                );
                assert_eq!(seam::draw_count(), before);
                assert_eq!(drbg.reseed_from_module(&long[..max_a]), Ok(()));
                assert_eq!(seam::draw_count(), before + 1);
                seam::clear_all();
            }
        };
    }

    module_seeding_tests!(
        HmacDrbgSha256,
        rbg_trait_hmac_sha256,
        instantiate_from_module_hmac_sha256,
        input_limits_hmac_sha256,
        736
    );
    module_seeding_tests!(
        HmacDrbgSha384,
        rbg_trait_hmac_sha384,
        instantiate_from_module_hmac_sha384,
        input_limits_hmac_sha384,
        736
    );
    module_seeding_tests!(
        HmacDrbgSha512,
        rbg_trait_hmac_sha512,
        instantiate_from_module_hmac_sha512,
        input_limits_hmac_sha512,
        736
    );

    #[test]
    fn seed_draws_are_sized_and_wiped() {
        let _serial = seeded_module();
        seam::set_get_entropy(recording_draw);
        sizes().clear();
        let wiped = seam::wiped_draw_count();
        let mut drbg = HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"perso").unwrap();
        assert_eq!(*sizes(), [32, 32]);
        // Both requests were wiped when the instantiate returned, the second
        // in full, including the 16 bytes beyond the nonce.
        assert_eq!(seam::wiped_draw_count(), wiped + 2);
        sizes().clear();
        drbg.reseed_from_module(b"").unwrap();
        assert_eq!(*sizes(), [32]);
        assert_eq!(seam::wiped_draw_count(), wiped + 3);
        assert_eq!(seam::unwiped_draw_count(), 0);

        let (first, second) = (pattern(0), pattern(1));
        let mut reference = HmacDrbgSha256::new();
        reference
            .instantiate_internal(&first, &second[..16], b"perso")
            .unwrap();
        reference.reseed(&pattern(0), b"").unwrap();
        // Control: the whole second request as the nonce gives other output.
        let mut whole = HmacDrbgSha256::new();
        whole
            .instantiate_internal(&first, &second, b"perso")
            .unwrap();
        whole.reseed(&pattern(0), b"").unwrap();

        let mut out = [0u8; 64];
        let mut expected = [0u8; 64];
        let mut other = [0u8; 64];
        drbg.generate(None, &mut out).unwrap();
        reference.generate(None, &mut expected).unwrap();
        whole.generate(None, &mut other).unwrap();
        assert_eq!(out, expected);
        assert_ne!(out, other);
        seam::clear_all();
    }

    #[test]
    fn auto_reseed_at_interval() {
        let _serial = seeded_module();
        let mut drbg = HmacDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        drbg.set_reseed_counter(HMAC_DRBG_RESEED_INTERVAL);
        let before = seam::draw_count();
        let mut out = [0u8; 32];
        drbg.fill(&mut out).unwrap();
        assert_eq!(drbg.reseed_counter, 2);
        assert_eq!(seam::draw_count(), before + 1);

        // Control: a caller-seeded instance at the same count does not
        // reseed.
        let mut caller = HmacDrbgSha256::new();
        caller
            .instantiate_internal(&pattern(0), &pattern(1)[..16], b"")
            .unwrap();
        caller.set_reseed_counter(HMAC_DRBG_RESEED_INTERVAL);
        let before = seam::draw_count();
        caller.fill(&mut out).unwrap();
        assert_eq!(caller.reseed_counter, HMAC_DRBG_RESEED_INTERVAL + 1);
        assert_eq!(seam::draw_count(), before);
        seam::clear_all();
    }

    #[test]
    fn caller_seeded_reports_reseed_required() {
        let _serial = crate::test_support::serial();
        crate::test_support::start_module();
        let mut drbg = HmacDrbgSha256::new();
        drbg.instantiate_internal(&pattern(0), &pattern(1)[..16], b"")
            .unwrap();
        drbg.set_reseed_counter(HMAC_DRBG_RESEED_INTERVAL + 1);
        let mut out = [0u8; 32];
        assert_eq!(
            drbg.generate(None, &mut out),
            Err(DrbgError::ReseedRequired)
        );
        assert_eq!(drbg.fill(&mut out), Err(RbgError::ReseedRequired));
    }
}
