//! Hash_DRBG — NIST SP 800-90A Rev. 1 §10.1.1.
//!
//! Implements Hash_DRBG over the approved SHA-2 digests covered by
//! this module: SHA-256 (`seedlen = 440`), SHA-384 (`seedlen = 888`),
//! and SHA-512 (`seedlen = 888`). The module seeds every instance:
//! [`HashDrbg::instantiate_from_module`] draws the entropy input and nonce
//! from the module's seed path, and [`HashDrbg::reseed_from_module`] draws
//! fresh entropy input from it.
//!
//! The derivation function `Hash_df` from §10.3.1 is implemented
//! internally; no external KDF is used.
//!
//! # Implementation notes
//!
//! * Working state is held in fixed-size buffers sized to the
//!   largest supported seedlen (111 bytes). Each variant only uses
//!   the leftmost `SEEDLEN` bytes.
//! * Integer arithmetic modulo `2^(8 * SEEDLEN)` is performed
//!   byte-at-a-time with explicit carry, matching the big-endian
//!   representation SP 800-90A specifies.
//! * The reseed interval is hardcoded at `2^48`, the value SP 800-90A
//!   Table 2 gives for every hash variant.
//! * Hash algorithm hand-off uses the `_internal` constructors and the
//!   `finalize_into_with` forms of `oxicrypt-sha`, which skip the
//!   operational gate so that DRBG self-tests can run during `SelfTest`.
//!   Each digest call takes the token those forms need, and reads the
//!   module state again before it copies the digest out. Either read
//!   returns `NotOperational` unless the module is `Operational`, or is in
//!   `SelfTest` on the thread running the power-up self-tests.
//!
//! # Testing interfaces
//!
//! The forms that take the entropy input from the caller
//! (`instantiate`, `reseed` and `generate_pr`) exist only with the
//! `testing-interfaces` feature, for the CAVP tests that supply the
//! entropy input. Production code seeds through
//! [`HashDrbg::instantiate_from_module`] and reseeds through
//! [`HashDrbg::reseed_from_module`]. Without the feature none of the
//! three compiles, and each block below is a `compile_fail` test; with the
//! feature on, as a workspace build that includes the CAVP harness has it,
//! each block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HashDrbgSha256::new();
//! let _ = d.instantiate(&[0; 32], &[0; 16], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HashDrbgSha256::new();
//! let _ = d.reseed(&[0; 32], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::HashDrbgSha256::new();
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
    clippy::many_single_char_names,
    clippy::range_plus_one
)]

use core::marker::PhantomData;

use oxicrypt_module::{
    Error, Rbg, RbgError, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};
use oxicrypt_sha::sha256::Sha256;
use oxicrypt_sha::sha384::Sha384;
use oxicrypt_sha::sha512::Sha512;

use crate::ctr::{
    DrbgError, Gate, MODULE_DRAW_LEN, MODULE_NONCE_LEN, MODULE_SEED_LEN, SeedDraw, add_output_bits,
    auto_reseed_due, draw_instantiate_seed, draw_reseed_entropy, rbg_error,
};

/// Maximum digest length across all supported algorithms (SHA-512).
const MAX_OUTLEN: usize = 64;
/// Maximum seedlen across all supported algorithms (SHA-384/512 = 111).
const MAX_SEEDLEN: usize = 111;
/// Upper bound on the total length of `entropy || nonce || personalization`
/// (or `0x01 || V || entropy || additional_input`) buffered for a single
/// `Hash_df` call.
pub const HASH_DRBG_MAX_DF_INPUT: usize = 768;
/// Maximum output bytes per `generate` call (2^19 bits = 64 KiB).
const HASH_DRBG_MAX_BITS_PER_REQ: usize = 1 << 16;
/// SP 800-90A Table 2 reseed interval.
const HASH_DRBG_RESEED_INTERVAL: u64 = 1u64 << 48;
/// Instantiated security strength in bytes (256 bits): the highest
/// strength SP 800-57 Part 1 assigns SHA-256, SHA-384 and SHA-512 for
/// random bit generation, and the only strength this crate
/// instantiates.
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

/// Trait describing a concrete SHA-2 flavour used by Hash_DRBG.
///
/// Sealed: [`Sha256Alg`], [`Sha384Alg`] and [`Sha512Alg`] are its only
/// implementations, and a type outside this crate cannot implement it:
///
/// ```compile_fail,E0277
/// use oxicrypt_drbg::HashAlg;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl HashAlg for Outside {
///     const OUTLEN: usize = 32;
///     const SEEDLEN: usize = 55;
///     const DRBG_SERVICE: Service = Service::HashDrbgSha256;
///     fn digest_parts(_parts: &[&[u8]], _out: &mut [u8]) -> Result<(), Error> { Ok(()) }
/// }
/// ```
pub trait HashAlg: crate::sealed::Sealed {
    /// Digest length in bytes (`outlen` in SP 800-90A).
    const OUTLEN: usize;
    /// Seed length in bytes (SP 800-90A Table 2: 440 bits for SHA-1
    /// through SHA-256, 888 bits for SHA-384 / SHA-512).
    const SEEDLEN: usize;
    /// The FIPS module service gate associated with this hash algorithm.
    const DRBG_SERVICE: Service;
    /// Hash the concatenation of `parts` and write exactly `OUTLEN`
    /// bytes into `out`.
    ///
    /// # Panics
    ///
    /// Panics if `out` is shorter than `OUTLEN`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`], with `out` unwritten, unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), both at entry and after the digest is computed.
    fn digest_parts(parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error>;
}

/// `HashAlg` implementation for SHA-256.
pub struct Sha256Alg;
/// `HashAlg` implementation for SHA-384.
pub struct Sha384Alg;
/// `HashAlg` implementation for SHA-512.
pub struct Sha512Alg;

impl crate::sealed::Sealed for Sha256Alg {}
impl crate::sealed::Sealed for Sha384Alg {}
impl crate::sealed::Sealed for Sha512Alg {}

/// The state read between the last computation of a digest and its copy into
/// the caller's buffer.
fn recheck_state() -> Result<(), Error> {
    #[cfg(test)]
    oxicrypt_sha::seam::reach(oxicrypt_sha::seam::Checkpoint::Release);
    require_self_test_started()
}

impl HashAlg for Sha256Alg {
    const OUTLEN: usize = 32;
    const SEEDLEN: usize = 55; // 440 bits
    const DRBG_SERVICE: Service = Service::HashDrbgSha256;
    fn digest_parts(parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut ctx = Sha256::new_internal()?;
        for p in parts {
            ctx.update(p);
        }
        let mut digest = Wiped([0; 32]);
        ctx.finalize_into_with(&started, &mut digest.0)?;
        recheck_state()?;
        out[..32].copy_from_slice(&digest);
        Ok(())
    }
}

impl HashAlg for Sha384Alg {
    const OUTLEN: usize = 48;
    const SEEDLEN: usize = 111; // 888 bits
    const DRBG_SERVICE: Service = Service::HashDrbgSha384;
    fn digest_parts(parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut ctx = Sha384::new_internal()?;
        for p in parts {
            ctx.update(p);
        }
        let mut digest = Wiped([0; 48]);
        ctx.finalize_into_with(&started, &mut digest.0)?;
        recheck_state()?;
        out[..48].copy_from_slice(&digest);
        Ok(())
    }
}

impl HashAlg for Sha512Alg {
    const OUTLEN: usize = 64;
    const SEEDLEN: usize = 111; // 888 bits
    const DRBG_SERVICE: Service = Service::HashDrbgSha512;
    fn digest_parts(parts: &[&[u8]], out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut ctx = Sha512::new_internal()?;
        for p in parts {
            ctx.update(p);
        }
        let mut digest = Wiped([0; 64]);
        ctx.finalize_into_with(&started, &mut digest.0)?;
        recheck_state()?;
        out[..64].copy_from_slice(&digest);
        Ok(())
    }
}

/// Hash_DRBG instance parameterised by a [`HashAlg`].
///
/// Only DRBG code changes the state (FIPS 140-3 IG D.L). In a build
/// without the `fault-injection` feature, no function outside this crate
/// can set the reseed counter. With that feature, `set_reseed_counter` is
/// a test seam that can.
///
/// ```compile_fail,E0624
/// let mut d = oxicrypt_drbg::HashDrbgSha256::new();
/// d.debug_force_reseed_ceiling();
/// ```
pub struct HashDrbg<H: HashAlg> {
    /// Working state `V`, big-endian `SEEDLEN`-byte integer.
    v: [u8; MAX_SEEDLEN],
    /// Working state `C`, big-endian `SEEDLEN`-byte integer.
    c: [u8; MAX_SEEDLEN],
    reseed_counter: u64,
    /// Bits generated since the last instantiate or reseed (SP 800-90C
    /// §5.3).
    output_bits: u64,
    instantiated: bool,
    /// Set by [`HashDrbg::instantiate_from_module`]: the instance reseeds
    /// itself from the seed path at the output limit and the reseed
    /// interval.
    module_seeded: bool,
    /// The id of the process that seeded the instance from the module, or
    /// 0. A module-seeded instance found in another process is zeroized.
    process_id: u64,
    _marker: PhantomData<H>,
}

/// Hash_DRBG over SHA-256.
pub type HashDrbgSha256 = HashDrbg<Sha256Alg>;
/// Hash_DRBG over SHA-384.
pub type HashDrbgSha384 = HashDrbg<Sha384Alg>;
/// Hash_DRBG over SHA-512.
pub type HashDrbgSha512 = HashDrbg<Sha512Alg>;

impl<H: HashAlg> HashDrbg<H> {
    /// The longest personalization string
    /// [`Self::instantiate_from_module`] accepts: [`HASH_DRBG_MAX_DF_INPUT`]
    /// less the 32-byte entropy input and 16-byte nonce the module draws.
    pub const MAX_MODULE_PERSONALIZATION: usize = HASH_DRBG_MAX_DF_INPUT - MODULE_SEED_LEN;
    /// The longest additional input [`Self::reseed_from_module`] and
    /// [`Self::generate`] accept: [`HASH_DRBG_MAX_DF_INPUT`] less the reseed's `0x01 || V` prefix of
    /// `1 + SEEDLEN` bytes and the 32-byte entropy input the module draws.
    pub const MAX_MODULE_ADDITIONAL_INPUT: usize =
        HASH_DRBG_MAX_DF_INPUT - 1 - H::SEEDLEN - MODULE_DRAW_LEN;

    /// Create an empty, uninstantiated Hash_DRBG slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            v: [0u8; MAX_SEEDLEN],
            c: [0u8; MAX_SEEDLEN],
            reseed_counter: 0,
            output_bits: 0,
            instantiated: false,
            module_seeded: false,
            process_id: 0,
            _marker: PhantomData,
        }
    }

    /// Hash_DRBG Instantiate seeded by the module — SP 800-90A §10.1.1.2.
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

    /// Hash_DRBG Reseed seeded by the module — SP 800-90A §10.1.1.3, with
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

    /// Hash_DRBG Instantiate — SP 800-90A §10.1.1.2.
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
        if total > HASH_DRBG_MAX_DF_INPUT {
            return Err(Error::InvalidInput);
        }
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(Error::EntropyInputTooShort);
        }
        if nonce.len() < MIN_NONCE_LEN {
            return Err(Error::NonceTooShort);
        }
        let mut seed_material = Wiped([0u8; HASH_DRBG_MAX_DF_INPUT]);
        seed_material[..entropy.len()].copy_from_slice(entropy);
        seed_material[entropy.len()..entropy.len() + nonce.len()].copy_from_slice(nonce);
        let off = entropy.len() + nonce.len();
        seed_material[off..off + personalization.len()].copy_from_slice(personalization);

        // seed = Hash_df(seed_material, seedlen)
        hash_df::<H>(&seed_material[..total], &mut self.v[..H::SEEDLEN])?;
        // C = Hash_df(0x00 || V, seedlen)
        let mut prefixed = Wiped([0u8; 1 + MAX_SEEDLEN]);
        prefixed[0] = 0x00;
        prefixed[1..1 + H::SEEDLEN].copy_from_slice(&self.v[..H::SEEDLEN]);
        hash_df::<H>(&prefixed[..1 + H::SEEDLEN], &mut self.c[..H::SEEDLEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        self.instantiated = true;
        Ok(())
    }

    /// Hash_DRBG Reseed — SP 800-90A §10.1.1.3.
    ///
    /// # Errors
    ///
    /// Returns [`DrbgError::Uninstantiated`] before any length check,
    /// [`DrbgError::InputTooLong`] when `entropy || additional_input` is
    /// over-long, and otherwise [`DrbgError::EntropyInputTooShort`] when
    /// `entropy` is shorter than 32 bytes, the 256-bit security strength
    /// (SP 800-90A Rev. 1 Table 2 `min_length`). Additional input never
    /// counts toward the minimum. Returns [`DrbgError::Module`] when the
    /// module refuses the computation.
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
        let total = 1usize
            .checked_add(H::SEEDLEN)
            .and_then(|n| n.checked_add(entropy.len()))
            .and_then(|n| n.checked_add(additional_input.len()))
            .ok_or(DrbgError::InputTooLong)?;
        if total > HASH_DRBG_MAX_DF_INPUT {
            return Err(DrbgError::InputTooLong);
        }
        if entropy.len() < MIN_ENTROPY_LEN {
            return Err(DrbgError::EntropyInputTooShort);
        }
        let mut seed_material = Wiped([0u8; HASH_DRBG_MAX_DF_INPUT]);
        seed_material[0] = 0x01;
        seed_material[1..1 + H::SEEDLEN].copy_from_slice(&self.v[..H::SEEDLEN]);
        let mut off = 1 + H::SEEDLEN;
        seed_material[off..off + entropy.len()].copy_from_slice(entropy);
        off += entropy.len();
        seed_material[off..off + additional_input.len()].copy_from_slice(additional_input);

        hash_df::<H>(&seed_material[..total], &mut self.v[..H::SEEDLEN])?;
        let mut prefixed = Wiped([0u8; 1 + MAX_SEEDLEN]);
        prefixed[0] = 0x00;
        prefixed[1..1 + H::SEEDLEN].copy_from_slice(&self.v[..H::SEEDLEN]);
        hash_df::<H>(&prefixed[..1 + H::SEEDLEN], &mut self.c[..H::SEEDLEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        Ok(())
    }

    /// Hash_DRBG Generate — SP 800-90A §10.1.1.4.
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
        // An empty additional input is the Null input (SP 800-90A §10.1.1.4).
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
        if out.len() > HASH_DRBG_MAX_BITS_PER_REQ {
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
                HASH_DRBG_RESEED_INTERVAL,
            )
        {
            // §9.3.2: the reseed takes the additional input, and the
            // generate that follows takes none.
            self.auto_reseed(additional_input.take().unwrap_or_default())?;
        }
        if self.reseed_counter > HASH_DRBG_RESEED_INTERVAL {
            return Err(DrbgError::ReseedRequired);
        }

        // Step 2: if additional_input != Null: w = Hash(0x02 || V || ai)
        if let Some(ai) = additional_input {
            let mut w = Wiped([0u8; MAX_OUTLEN]);
            let prefix = [0x02u8];
            H::digest_parts(&[&prefix, &self.v[..H::SEEDLEN], ai], &mut w[..H::OUTLEN])?;
            // V = (V + w) mod 2^(8*SEEDLEN)
            add_into_be(&mut self.v[..H::SEEDLEN], &w[..H::OUTLEN]);
        }

        // Step 3: returned_bits = Hashgen(requested, V)
        self.hashgen(out)?;

        // Step 4: H = Hash(0x03 || V)
        let mut h = Wiped([0u8; MAX_OUTLEN]);
        let prefix = [0x03u8];
        H::digest_parts(&[&prefix, &self.v[..H::SEEDLEN]], &mut h[..H::OUTLEN])?;

        // Step 5: V = (V + H + C + reseed_counter) mod 2^(8*SEEDLEN)
        add_into_be(&mut self.v[..H::SEEDLEN], &h[..H::OUTLEN]);
        let c_copy_len = H::SEEDLEN;
        let mut c_tmp = Wiped([0u8; MAX_SEEDLEN]);
        c_tmp[..c_copy_len].copy_from_slice(&self.c[..c_copy_len]);
        add_into_be(&mut self.v[..H::SEEDLEN], &c_tmp[..c_copy_len]);
        let rc_be = self.reseed_counter.to_be_bytes();
        add_into_be(&mut self.v[..H::SEEDLEN], &rc_be);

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

    /// Hash_DRBG Generate with prediction resistance —
    /// SP 800-90A §9.3.1 step 7.
    ///
    /// Equivalent to `reseed(entropy, additional_input)` followed by
    /// `generate(None, out)`, matching §9.3.1 steps 7.1, 7.4
    /// and 8, where the additional input is consumed by the reseed
    /// and the subsequent generate is invoked with a Null additional
    /// input.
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

    /// Zeroise and mark the instance uninstantiated.
    ///
    /// Clears `V` and `C`, as the drop does (SP 800-90A §9.4).
    pub fn uninstantiate(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.v);
        oxicrypt_zeroize::zeroize(&mut self.c);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.output_bits));
        self.reseed_counter = 0;
        self.instantiated = false;
        self.module_seeded = false;
        self.process_id = 0;
    }

    /// Whether every field holds its uninstantiated value: `V` and `C` all
    /// zero, the counters zero, no flag set and no process recorded.
    #[cfg(test)]
    pub(crate) fn is_zeroized(&self) -> bool {
        self.v.iter().chain(self.c.iter()).all(|&b| b == 0)
            && self.reseed_counter == 0
            && self.output_bits == 0
            && !self.instantiated
            && !self.module_seeded
            && self.process_id == 0
    }

    /// Health-test helper: force the reseed counter above the
    /// SP 800-90A §10.1.1 ceiling so the next `generate` call
    /// returns [`DrbgError::ReseedRequired`]. Used only by the
    /// §11.3 power-up health tests.
    pub(crate) fn debug_force_reseed_ceiling(&mut self) {
        self.reseed_counter = HASH_DRBG_RESEED_INTERVAL + 1;
    }

    /// `Hashgen(requested_bytes, V)` — SP 800-90A §10.1.1.4 step 3.
    fn hashgen(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let mut data = Wiped([0u8; MAX_SEEDLEN]);
        data[..H::SEEDLEN].copy_from_slice(&self.v[..H::SEEDLEN]);
        let mut produced = 0usize;
        let mut block = Wiped([0u8; MAX_OUTLEN]);
        while produced < out.len() {
            H::digest_parts(&[&data[..H::SEEDLEN]], &mut block[..H::OUTLEN])?;
            let take = core::cmp::min(H::OUTLEN, out.len() - produced);
            out[produced..produced + take].copy_from_slice(&block[..take]);
            produced += take;
            // data = (data + 1) mod 2^(8*SEEDLEN)
            increment_be(&mut data[..H::SEEDLEN]);
        }
        Ok(())
    }
}

impl<H: HashAlg> oxicrypt_module::NotApprovedOutsideWorkspaceSealed for HashDrbg<H> {}

/// `fill` is [`HashDrbg::generate`] with no additional input.
impl<H: HashAlg> Rbg for HashDrbg<H> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        self.generate(None, out).map_err(rbg_error)
    }

    fn strength_bits(&self) -> u32 {
        STRENGTH_BITS
    }
}

impl<H: HashAlg> Default for HashDrbg<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H: HashAlg> Drop for HashDrbg<H> {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.v);
        oxicrypt_zeroize::zeroize(&mut self.c);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.output_bits));
        #[cfg(test)]
        crate::seam::record_drop(&self.v, &self.c, self.output_bits);
    }
}

/// A secret-bearing working buffer (entropy input, a copy of `V`, a
/// derivation block), zeroized when it goes out of scope on success and on
/// an early return alike.
struct Wiped<const N: usize>([u8; N]);

impl<const N: usize> core::ops::Deref for Wiped<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> core::ops::DerefMut for Wiped<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl<const N: usize> Drop for Wiped<N> {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.0);
        #[cfg(test)]
        wipe_witness::record(self.0.iter().all(|&b| b == 0));
    }
}

/// What the last `Drop` of a [`Wiped`] on this thread left in its buffer,
/// read by the drop itself while the buffer is still owned.
#[cfg(test)]
mod wipe_witness {
    extern crate std;

    std::thread_local! {
        static LAST: core::cell::Cell<Option<bool>> = const { core::cell::Cell::new(None) };
    }

    pub(super) fn record(zeroed: bool) {
        LAST.with(|c| c.set(Some(zeroed)));
    }

    /// `Some(true)` when the last drop left its buffer all zero.
    pub(super) fn take() -> Option<bool> {
        LAST.with(core::cell::Cell::take)
    }
}

/// `Hash_df(input_string, no_of_bits_to_return)` — SP 800-90A §10.3.1.
///
/// Writes exactly `out.len()` derived bytes. `out.len()` must be at
/// most 255 × `OUTLEN` (the counter in Hash_df is a single byte).
pub(crate) fn hash_df<H: HashAlg>(input: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let no_bytes = out.len();
    // The one-byte counter covers at most 255 blocks.
    if no_bytes > 255 * H::OUTLEN {
        return Err(Error::InvalidInput);
    }
    let no_bits_be = ((no_bytes as u32) * 8).to_be_bytes();
    let mut counter: u8 = 1;
    let mut produced = 0usize;
    let mut block = Wiped([0u8; MAX_OUTLEN]);
    while produced < no_bytes {
        let counter_byte = [counter];
        H::digest_parts(
            &[&counter_byte, &no_bits_be, input],
            &mut block[..H::OUTLEN],
        )?;
        let take = core::cmp::min(H::OUTLEN, no_bytes - produced);
        out[produced..produced + take].copy_from_slice(&block[..take]);
        produced += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// `dst = (dst + src) mod 2^(8*dst.len())` interpreted as big-endian.
///
/// `src` may be shorter than `dst`; it is right-aligned (most
/// significant bytes of the sum are taken from `dst` untouched plus
/// any carry).
fn add_into_be(dst: &mut [u8], src: &[u8]) {
    let dst_len = dst.len();
    let src_len = src.len();
    let mut carry: u16 = 0;
    // Walk from least significant (end) toward most significant (start).
    let common = core::cmp::min(dst_len, src_len);
    for i in 0..common {
        let di = dst_len - 1 - i;
        let si = src_len - 1 - i;
        let sum = u16::from(dst[di]) + u16::from(src[si]) + carry;
        dst[di] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    // Propagate carry into the remaining MSBs of dst.
    if dst_len > src_len {
        let mut i = dst_len - common;
        while carry != 0 && i > 0 {
            i -= 1;
            let sum = u16::from(dst[i]) + carry;
            dst[i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
    }
    // Any remaining carry is silently dropped, implementing the
    // `mod 2^(8*dst_len)` reduction.
}

/// Increment a big-endian integer in place, wrapping at 2^(8*len).
fn increment_be(buf: &mut [u8]) {
    let mut i = buf.len();
    while i > 0 {
        i -= 1;
        let (next, carry) = buf[i].overflowing_add(1);
        buf[i] = next;
        if !carry {
            return;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Dropping a working buffer that holds data leaves it all zero.
    #[test]
    fn dropping_a_wiped_buffer_zeroes_it() {
        let _ = super::wipe_witness::take();
        drop(super::Wiped([0xa5u8; 55]));
        assert_eq!(super::wipe_witness::take(), Some(true));
        // Control: nothing dropped, nothing recorded.
        assert_eq!(super::wipe_witness::take(), None);
    }

    /// A module that fails while a digest is computed gets no digest from a
    /// direct call of `digest_parts`.
    #[test]
    fn digest_parts_rechecks_the_state() {
        use crate::common::{ensure_initialized, isolated_case};
        use oxicrypt_sha::seam::{Checkpoint, fail_module_at};

        fn case<A: HashAlg>(name: &str) {
            isolated_case(
                module_path!(),
                "digest_parts_rechecks_the_state",
                name,
                || {
                    ensure_initialized();
                    let mut out = [0x5a_u8; 64];
                    A::digest_parts(&[b"a", b"bc"], &mut out).unwrap();
                    assert_ne!(out, [0x5a; 64]);

                    let mut out = [0x5a_u8; 64];
                    fail_module_at(Checkpoint::Release);
                    assert_eq!(
                        A::digest_parts(&[b"a", b"bc"], &mut out),
                        Err(Error::NotOperational {
                            current: oxicrypt_module::State::Error
                        })
                    );
                    assert_eq!(out, [0x5a; 64]);
                },
            );
        }
        case::<Sha256Alg>("SHA-256");
        case::<Sha384Alg>("SHA-384");
        case::<Sha512Alg>("SHA-512");
    }

    /// Hash_df finishes at 255 blocks, the most its one-byte counter
    /// numbers, and refuses one byte more.
    #[test]
    fn hash_df_reaches_255_blocks_and_refuses_more() {
        crate::test_support::start_module();
        let mut out = [0u8; 255 * 32];
        hash_df::<Sha256Alg>(b"input", &mut out).unwrap();
        assert_ne!(&out[254 * 32..], &[0u8; 32][..]);
        let mut too_long = [0u8; 255 * 32 + 1];
        assert_eq!(
            hash_df::<Sha256Alg>(b"input", &mut too_long),
            Err(Error::InvalidInput)
        );
    }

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

    // CAVP Hash_DRBG no-reseed SHA-256 [EntropyInputLen=256 NonceLen=128
    // PersonalizationStringLen=0 AdditionalInputLen=0 ReturnedBitsLen=1024]
    // COUNT = 0
    #[test]
    fn cavp_hash_drbg_sha256_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("a65ad0f345db4e0effe875c3a2e71f42c7129d620ff5c119a9ef55f05185e0fb");
        let nonce: [u8; 16] = hex_to_bytes("8581f9317517276e06e9607ddbcbcc2e");
        let expected: [u8; 128] = hex_to_bytes(
            "d3e160c35b99f340b2628264d1751060e0045da383ff57a57d73a673d2b8d80daaf6a6c35a91bb4579d73fd0c8fed111b0391306828adfed528f018121b3febdc343e797b87dbb63db1333ded9d1ece177cfa6b71fe8ab1da46624ed6415e51ccde2c7ca86e283990eeaeb91120415528b2295910281b02dd431f4c9f70427df",
        );
        let mut drbg = HashDrbgSha256::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 128];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn hash_drbg_sha256_runs_the_selected_compression() {
        crate::test_support::served_as_selected(
            module_path!(),
            "hash_drbg_sha256_runs_the_selected_compression",
            crate::test_support::SHA_NI,
            cavp_hash_drbg_sha256_count0,
        );
    }

    #[test]
    fn cavp_hash_drbg_sha384_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("9ef0b00381d6c8c54d08fcadc6f5ef331134bb986373f65c6a14f553bcb6c55d");
        let nonce: [u8; 16] = hex_to_bytes("9fce26ada7b1de39590312bd9d81c4f5");
        let expected: [u8; 192] = hex_to_bytes(
            "663ffb625e62c4eb67d7177a6abb808a9f68c2d5840f19992c11ea3a635d05b537fae1f1746c1314e1a75e141c2e094187d17b9daae1442e41d3a0d1fea94d8ef9d840111379a52e6c7ffafa7ee83b244ced129613d5b8bb089e7ea25de1c29897735cf95695043a648a2ef6fd4aa74ce8328a5550da8ddb51f98adcdc108e455603f6f18f5a50016f3e8ebcb244a16bc6b6e554a7546153c12f522c75ca5f1017e01da36650e6203f30ed5c3da3b6078736465eecb400eeaaa2c876e37564d8",
        );
        let mut drbg = HashDrbgSha384::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 192];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_hash_drbg_sha512_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("6b50a7d8f8a55d7a3df8bb40bcc3b722d8708de67fda010b03c4c84d72096f8c");
        let nonce: [u8; 16] = hex_to_bytes("3ec649cc6256d9fa31db7a2904aaf025");
        let expected: [u8; 256] = hex_to_bytes(
            "95b7f17e9802d3577392c6a9c08083b67dd1292265b5f42d237f1c55bb9b10bfcfd82c77a378b8266a0099143b3c2d64611eeeb69acdc055957c139e8b190c7a06955f2c797c2778de940396a501f40e91396acf8d7e45ebdbb53bbf8c975230d2f0ff9106c76119ae498e7fbc03d90f8e4c51627aed5c8d4263d5d2b978873a0de596ee6dc7f7c29e37eee8b34c90dd1cf6a9ddb22b4cbd086b14b35de93da2d5cb1806698cbd7bbb67bfe3d31fd2d1dbd2a1e058a3eb99d7e51f1a938eed5e1c1de23a6b4345d3191409f92f39b3670d8dbfb635d8e6a36932d81033d1448d63b403ddf88e121b6e819ac381226c1321e4b08644f6727c368c5a9f7a4b3ee2",
        );
        let mut drbg = HashDrbgSha512::new();
        drbg.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 256];
        drbg.generate(None, &mut out).unwrap();
        drbg.generate(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    // Consistency check for §9.3.1 prediction-resistance generate.
    #[test]
    fn generate_pr_matches_reseed_then_generate() {
        crate::test_support::start_module();
        let entropy: [u8; 32] = [0x11u8; 32];
        let nonce: [u8; 16] = [0x22u8; 16];
        let reseed_e: [u8; 32] = [0x33u8; 32];
        let reseed_ai: [u8; 12] = [0x44u8; 12];

        let mut a = HashDrbgSha256::new();
        a.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        let mut out_a = [0u8; 80];
        a.generate_pr(&reseed_e, &reseed_ai, &mut out_a).unwrap();

        let mut b = HashDrbgSha256::new();
        b.instantiate_internal(&entropy, &nonce, &[]).unwrap();
        b.reseed(&reseed_e, &reseed_ai).unwrap();
        let mut out_b = [0u8; 80];
        b.generate(None, &mut out_b).unwrap();

        assert_eq!(out_a, out_b);
    }

    #[test]
    fn add_into_be_basic() {
        crate::test_support::start_module();
        let mut dst = [0x00u8, 0x00, 0xff];
        let src = [0x02u8];
        add_into_be(&mut dst, &src);
        assert_eq!(dst, [0x00, 0x01, 0x01]);
    }

    #[test]
    fn add_into_be_wraps() {
        crate::test_support::start_module();
        let mut dst = [0xffu8, 0xff, 0xff];
        let src = [0x01u8];
        add_into_be(&mut dst, &src);
        assert_eq!(dst, [0x00, 0x00, 0x00]);
    }

    /// Instantiates `drbg` with `entropy_len` bytes of entropy input and
    /// `nonce_len` bytes of nonce.
    fn instantiate_with<A: HashAlg>(
        drbg: &mut HashDrbg<A>,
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
    fn assert_minimums_enforced<A: HashAlg>() {
        crate::test_support::start_module();
        let fresh = HashDrbg::<A>::new;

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
    fn assert_extras_and_precedence<A: HashAlg>() {
        crate::test_support::start_module();
        let material = [0x5au8; 64];
        let extra = [0x7cu8; 64];
        let long = [0x3cu8; 800];
        let mut out = [0u8; 16];

        let mut d = HashDrbg::<A>::new();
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
        let pers_len = HASH_DRBG_MAX_DF_INPUT + 1 - 31 - 16;
        assert_eq!(
            d.instantiate_internal(&material[..31], &material[..16], &long[..pers_len]),
            Err(Error::InvalidInput)
        );
        let pers_len = HASH_DRBG_MAX_DF_INPUT + 1 - 32 - 15;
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
        let ai_len = (HASH_DRBG_MAX_DF_INPUT - 1 - A::SEEDLEN) + 1 - 31;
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
        assert!(d.v.iter().all(|&b| b == 0));
        assert!(d.c.iter().all(|&b| b == 0));
        assert_eq!(d.reseed_counter, 0);
        assert_eq!(d.generate(None, &mut out), Err(DrbgError::Uninstantiated));
        d.instantiate_internal(&material[..32], &material[..16], &[])
            .unwrap();
        let pers_len = HASH_DRBG_MAX_DF_INPUT + 1 - 32 - 16;
        assert_eq!(
            d.instantiate_internal(&material[..32], &material[..16], &long[..pers_len]),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);
        assert_eq!(d.generate(None, &mut out), Err(DrbgError::Uninstantiated));
    }

    #[test]
    fn hash_drbg_sha256_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<Sha256Alg>();
        assert_extras_and_precedence::<Sha256Alg>();
    }

    #[test]
    fn hash_drbg_sha384_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<Sha384Alg>();
        assert_extras_and_precedence::<Sha384Alg>();
    }

    #[test]
    fn hash_drbg_sha512_enforces_minimum_entropy_and_nonce() {
        assert_minimums_enforced::<Sha512Alg>();
        assert_extras_and_precedence::<Sha512Alg>();
    }

    use std::sync::MutexGuard;

    use crate::seam;

    #[allow(
        clippy::unnecessary_wraps,
        reason = "the signature is the seam's draw type"
    )]
    fn fixed_draw(out: &mut [u8]) -> Result<(), RbgError> {
        for (i, b) in out.iter_mut().enumerate() {
            *b = (i as u8) ^ 0x5A;
        }
        Ok(())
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
        HashDrbgSha256,
        rbg_trait_hash_sha256,
        instantiate_from_module_hash_sha256,
        input_limits_hash_sha256,
        680
    );
    module_seeding_tests!(
        HashDrbgSha384,
        rbg_trait_hash_sha384,
        instantiate_from_module_hash_sha384,
        input_limits_hash_sha384,
        624
    );
    module_seeding_tests!(
        HashDrbgSha512,
        rbg_trait_hash_sha512,
        instantiate_from_module_hash_sha512,
        input_limits_hash_sha512,
        624
    );

    #[test]
    fn auto_reseed_at_interval() {
        let _serial = seeded_module();
        let mut drbg = HashDrbgSha256::new();
        drbg.instantiate_from_module(b"").unwrap();
        drbg.set_reseed_counter(HASH_DRBG_RESEED_INTERVAL);
        let before = seam::draw_count();
        let mut out = [0u8; 32];
        drbg.fill(&mut out).unwrap();
        assert_eq!(drbg.reseed_counter, 2);
        assert_eq!(seam::draw_count(), before + 1);

        // Control: a caller-seeded instance at the same count does not
        // reseed.
        let mut caller = HashDrbgSha256::new();
        caller
            .instantiate_internal(&[0x11; 32], &[0x22; 16], b"")
            .unwrap();
        caller.set_reseed_counter(HASH_DRBG_RESEED_INTERVAL);
        let before = seam::draw_count();
        caller.fill(&mut out).unwrap();
        assert_eq!(caller.reseed_counter, HASH_DRBG_RESEED_INTERVAL + 1);
        assert_eq!(seam::draw_count(), before);
        seam::clear_all();
    }

    /// The generate body the prediction-resistant generate runs admits a
    /// caller-seeded instance at the reseed interval and refuses it one
    /// past, with no output left in the caller's buffer. The
    /// prediction-resistant generate reseeds first, so the same counter
    /// does not refuse it.
    #[test]
    fn generate_pr_internal_reseed_bound() {
        let _serial = seeded_module();
        let mut drbg = HashDrbgSha256::new();
        drbg.instantiate_internal(&[0x11; 32], &[0x22; 16], b"")
            .unwrap();
        let mut out = [0xa5u8; 32];

        drbg.set_reseed_counter(HASH_DRBG_RESEED_INTERVAL);
        assert_eq!(drbg.generate_internal(None, &mut out), Ok(()));
        assert_eq!(drbg.reseed_counter, HASH_DRBG_RESEED_INTERVAL + 1);
        out = [0xa5u8; 32];
        assert_eq!(
            drbg.generate_internal(None, &mut out),
            Err(DrbgError::ReseedRequired)
        );
        assert_eq!(out, [0u8; 32]);

        assert_eq!(
            drbg.generate_pr_internal(&[0x33; 32], b"", &mut out),
            Ok(())
        );
        assert_eq!(drbg.reseed_counter, 2);
        assert_ne!(out, [0u8; 32]);
        seam::clear_all();
    }
}
