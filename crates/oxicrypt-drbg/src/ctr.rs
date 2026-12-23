//! CTR_DRBG — NIST SP 800-90A Rev. 1 §10.2
//!
//! Implements the Counter mode DRBG with AES-128 / AES-192 / AES-256 as
//! the underlying block cipher. The service runs the "use derivation
//! function" variant (§10.2.1.3.2, §10.2.1.4.2, §10.2.1.5.2). The "no
//! derivation function" variant (§10.2.1.3.1, §10.2.1.4.1, §10.2.1.5.1)
//! exists only as testing interfaces.
//!
//! The derivation function `Block_Cipher_df` from §10.3.2 (with BCC
//! from §10.3.3) is implemented internally; no other KDFs are used.
//!
//! # Design notes
//!
//! * State is held in fixed-size arrays sized to the largest approved
//!   variant (AES-256, `seedlen = 48`). This keeps the crate `no_std`
//!   and alloc-free.
//! * The DRBG state is parameterised over a [`CipherFactory`] trait,
//!   and three type aliases [`CtrDrbgAes128`], [`CtrDrbgAes192`], and
//!   [`CtrDrbgAes256`] are exposed for the concrete key sizes.
//! * The reseed interval is hardcoded at 2^48, the maximum permitted
//!   by SP 800-90A Table 3. Consumers are still free to reseed more
//!   often.
//!
//! # Testing interfaces
//!
//! The forms that take the entropy input from the caller
//! (`instantiate_no_df`, `instantiate_df`, `reseed_no_df`, `reseed_df`,
//! `generate_no_df_pr` and `generate_df_pr`), and `generate_no_df`, which
//! runs on an instance seeded through the derivation function without
//! applying it to the additional input, exist only with the
//! `testing-interfaces` feature, for the CAVP tests. Production code seeds
//! through [`CtrDrbg::instantiate_from_module`], reseeds through
//! [`CtrDrbg::reseed_from_module`] and generates through
//! [`CtrDrbg::generate_df`]. Without the feature none of the seven
//! compiles, and each block below is a `compile_fail` test; with the
//! feature on, as a workspace build that includes the CAVP harness has it,
//! each block is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let _ = d.instantiate_no_df(&[0; 48]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let _ = d.instantiate_df(&[0; 32], &[0; 16], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let _ = d.reseed_no_df(&[0; 48]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let _ = d.reseed_df(&[0; 32], &[]);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let mut out = [0u8; 16];
//! let _ = d.generate_no_df_pr(&[0; 48], &mut out);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let mut out = [0u8; 16];
//! let _ = d.generate_df_pr(&[0; 32], &[], &mut out);
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0599")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
//! let mut out = [0u8; 16];
//! let _ = d.generate_no_df(None, &mut out);
//! ```

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::needless_range_loop,
    clippy::manual_is_multiple_of,
    clippy::unused_self,
    clippy::similar_names,
    clippy::many_single_char_names
)]

use core::marker::PhantomData;

use oxicrypt_aes::EcbKey;
use oxicrypt_aes::modes::BlockCipher;
use oxicrypt_module::{
    Error, Rbg, RbgError, SelfTestStarted, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};
use oxicrypt_zeroize::Zeroizing;

use crate::seed::get_entropy;
use crate::wipe::{Wiped, WipedBuffer};

/// AES block size in bytes (`outlen` in SP 800-90A terminology).
const OUTLEN: usize = 16;
/// Maximum key length across all supported variants (AES-256).
const MAX_KEY_LEN: usize = 32;
/// Maximum `seedlen` (`keylen + outlen`) across supported variants.
const MAX_SEED_LEN: usize = MAX_KEY_LEN + OUTLEN;
/// Upper bound on the length of any single byte string the DF is asked
/// to process (`entropy || nonce || personalization_string`).
pub const MAX_DF_INPUT: usize = 192;
/// Smallest working block that holds the IV, the `L || N` header, the
/// largest admissible input and the `0x80` separator.
const DF_SCRATCH_MIN: usize = OUTLEN + 8 + MAX_DF_INPUT + 1;
/// Scratch length for the `Block_Cipher_df` working block `IV || S`,
/// where `S = L || N || input_string || 0x80` zero-padded to a multiple
/// of `outlen` (SP 800-90A §10.3.2 steps 4 and 5).
///
/// Derived from [`MAX_DF_INPUT`] rather than written as a literal, so
/// a change to the bound carries the buffer with it. That the buffer is
/// large enough for every admissible input is established by
/// `df_accepts_every_length_up_to_max_df_input`, which walks the whole
/// range; the assertion below restates the requirement independently of
/// the derivation, so a literal too small for the largest admissible
/// input fails to compile.
const DF_SCRATCH_LEN: usize = DF_SCRATCH_MIN.div_ceil(OUTLEN) * OUTLEN;
// The `0x80` separator lands one past the last input byte, so the block
// must extend beyond `IV || L || N || input` at the largest admissible
// input. Written from the field widths rather than from
// `DF_SCRATCH_MIN`, so a mis-stated `DF_SCRATCH_MIN` does not satisfy it
// by construction.
const _: () = assert!(DF_SCRATCH_LEN > OUTLEN + 4 + 4 + MAX_DF_INPUT);
/// SP 800-90A Table 3: maximum reseed interval for CTR_DRBG is `2^48`.
const RESEED_INTERVAL: u64 = 1u64 << 48;

/// Errors returned by the CTR_DRBG API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrbgError {
    /// Generate was called before Instantiate, or after an error
    /// transitioned the state to an unusable condition.
    Uninstantiated,
    /// `reseed_counter` exceeds the 2^48 reseed interval (step 1 of the
    /// generate process, SP 800-90A §10.1.1.4, §10.1.2.5 and §10.2.1.5);
    /// the caller must reseed before requesting more output.
    ReseedRequired,
    /// Caller passed more input bytes than the DRBG buffers:
    /// [`MAX_DF_INPUT`] for CTR_DRBG,
    /// [`HASH_DRBG_MAX_DF_INPUT`](crate::HASH_DRBG_MAX_DF_INPUT) for
    /// Hash_DRBG, [`HMAC_DRBG_MAX_PROVIDED`](crate::HMAC_DRBG_MAX_PROVIDED)
    /// for HMAC_DRBG, or an additional input longer than the type's
    /// `MAX_MODULE_ADDITIONAL_INPUT`.
    InputTooLong,
    /// `no_df` path: seed material was not exactly `seedlen` bytes.
    InvalidSeedLength,
    /// Reseed entropy input is shorter than the minimum entropy input
    /// length (`min_length`) for the instantiated security strength
    /// (SP 800-90A Rev. 1 §8.6.3, Tables 2 and 3). Distinct from
    /// [`DrbgError::InputTooLong`].
    EntropyInputTooShort,
    /// Requested output length exceeds `2^19` bits (SP 800-90A
    /// Table 3 `max_number_of_bits_per_request`).
    RequestTooLong,
    /// The module refused the call: it is not in a state in which the
    /// DRBG's underlying primitive may run (wraps
    /// [`oxicrypt_module::Error`]).
    Module(Error),
}

impl From<Error> for DrbgError {
    fn from(value: Error) -> Self {
        Self::Module(value)
    }
}

/// Maps a [`DrbgError`] onto the [`RbgError`] an [`Rbg`] reports.
///
/// `InputTooLong`, `InvalidSeedLength` and `EntropyInputTooShort` cannot
/// arise from [`Rbg::fill`], which passes no input and whose seed path
/// sets every length; they map to [`RbgError::RequestTooLong`]. The match
/// has no wildcard, so a new [`DrbgError`] variant fails to compile here.
pub fn rbg_error(e: DrbgError) -> RbgError {
    match e {
        DrbgError::Uninstantiated => RbgError::Uninstantiated,
        DrbgError::ReseedRequired => RbgError::ReseedRequired,
        DrbgError::RequestTooLong
        | DrbgError::InputTooLong
        | DrbgError::InvalidSeedLength
        | DrbgError::EntropyInputTooShort => RbgError::RequestTooLong,
        DrbgError::Module(Error::Rbg(e)) => e,
        DrbgError::Module(_) => RbgError::NotOperational,
    }
}

/// Bytes in each request a module-seeded instantiate or reseed makes of
/// the seed path, and the entropy input it uses: the 256-bit security
/// strength, which covers every DRBG type.
pub(crate) const MODULE_DRAW_LEN: usize = 32;
/// Bytes of the second instantiate request used as the nonce: half the
/// 256-bit security strength (SP 800-90A Rev. 1 §8.6.7).
pub(crate) const MODULE_NONCE_LEN: usize = 16;
/// Bytes of entropy input and nonce a module-seeded instantiate uses.
pub(crate) const MODULE_SEED_LEN: usize = MODULE_DRAW_LEN + MODULE_NONCE_LEN;

/// Bits of output after which a module-seeded instance reseeds before its
/// next generate: 2^17, 16,384 bytes (SP 800-90C §5.3). A request that
/// crosses the limit completes (§5.2.3).
pub(crate) const RESEED_OUTPUT_BITS: u64 = 1 << 17;

/// The output limit in force: [`RESEED_OUTPUT_BITS`], or the value a test
/// set through the seam.
/// The build without test seams has only the last line, which every test
/// build also reaches while the seam holds its default.
pub(crate) fn reseed_output_bits() -> u64 {
    #[cfg(any(test, feature = "fault-injection"))]
    if let Some(bits) = crate::seam::changed_reseed_output_bits() {
        return bits;
    }
    RESEED_OUTPUT_BITS
}

/// `count` with a request of `len` bytes added, in bits.
pub(crate) fn add_output_bits(count: u64, len: usize) -> u64 {
    let bits = u64::try_from(len).map_or(u64::MAX, |n| n.saturating_mul(8));
    count.saturating_add(bits)
}

/// Whether a module-seeded instance must reseed before it generates: its
/// output since it was last seeded has reached the output limit, or its
/// reseed counter the reseed interval.
pub(crate) fn auto_reseed_due(output_bits: u64, reseed_counter: u64, interval: u64) -> bool {
    output_bits >= reseed_output_bits() || reseed_counter >= interval
}

/// A module-state check a generate runs at entry and again after its last
/// computation, before it returns success.
pub(crate) type Gate = fn() -> Result<(), Error>;

/// The body of a CTR_DRBG generate, run after the entry gate with the
/// output gate as its re-check.
type GenerateBody<F> = fn(&mut CtrDrbg<F>, Gate, Option<&[u8]>, &mut [u8]) -> Result<(), DrbgError>;

/// One seed-path request, wiped on drop.
pub(crate) struct SeedDraw(Zeroizing<[u8; MODULE_DRAW_LEN]>);

impl SeedDraw {
    pub(crate) fn new() -> Self {
        Self(Zeroizing::new([0u8; MODULE_DRAW_LEN]))
    }
}

impl core::ops::Deref for SeedDraw {
    type Target = [u8; MODULE_DRAW_LEN];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl core::ops::DerefMut for SeedDraw {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for SeedDraw {
    fn drop(&mut self) {
        // Wiped here as well as by `Zeroizing`, so the test seam reads the
        // bytes after a wipe: the inner wrapper's own wipe runs after this.
        oxicrypt_zeroize::zeroize(self.0.as_mut_slice());
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::record_draw_dropped(self.0.iter().all(|&b| b == 0));
    }
}

/// Draws the entropy input and the nonce of a module-seeded instantiate
/// into the caller's `entropy` and `nonce`, as two requests of
/// [`MODULE_DRAW_LEN`] bytes. The nonce is the leading
/// [`MODULE_NONCE_LEN`] bytes of the second request. Both buffers wipe on
/// drop, so a failed second draw also wipes the first.
pub(crate) fn draw_instantiate_seed(
    entropy: &mut SeedDraw,
    nonce: &mut SeedDraw,
) -> Result<(), Error> {
    get_entropy(entropy.as_mut_slice()).map_err(Error::Rbg)?;
    let second = get_entropy(nonce.as_mut_slice());
    #[cfg(any(test, feature = "fault-injection"))]
    let second = if crate::seam::take_second_draw_fault() {
        oxicrypt_zeroize::zeroize(nonce.as_mut_slice());
        oxicrypt_module::enter_error_state("entropy source");
        Err(RbgError::EntropyUnavailable)
    } else {
        second
    };
    second.map_err(Error::Rbg)
}

/// Draws one reseed entropy input of [`MODULE_DRAW_LEN`] bytes into the
/// caller's `entropy`.
pub(crate) fn draw_reseed_entropy(entropy: &mut SeedDraw) -> Result<(), DrbgError> {
    get_entropy(entropy.as_mut_slice()).map_err(|e| DrbgError::Module(Error::Rbg(e)))
}

impl core::fmt::Display for DrbgError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Uninstantiated => write!(
                f,
                "DRBG has not been instantiated; call instantiate_from_module() first"
            ),
            Self::ReseedRequired => write!(
                f,
                "DRBG reseed counter has reached the 2^48 limit (SP 800-90A Rev. 1 \
                 Tables 2 and 3); call reseed_from_module() before generating more output"
            ),
            Self::InputTooLong => write!(
                f,
                "input exceeds the maximum derivation-function buffer ({MAX_DF_INPUT} bytes); \
                 reduce the combined length of entropy + nonce + personalization"
            ),
            Self::InvalidSeedLength => write!(
                f,
                "seed material length does not match the required seedlen for this \
                 DRBG instantiation; check CipherFactory::SEED_LEN for the expected size"
            ),
            Self::EntropyInputTooShort => write!(
                f,
                "entropy input is shorter than the minimum for the instantiated security \
                 strength (SP 800-90A Rev. 1 Tables 2 and 3)"
            ),
            Self::RequestTooLong => write!(
                f,
                "requested output exceeds 2^19 bits (65536 bytes) per call \
                 (SP 800-90A Table 3); split into multiple generate() calls"
            ),
            Self::Module(e) => write!(f, "{e}"),
        }
    }
}

/// Factory / constants bundle describing a concrete CTR_DRBG
/// parameterisation (which AES variant, which seedlen).
///
/// The instantiated security strength is `KEY_LEN * 8` bits: the
/// highest strength SP 800-57 Part 1 assigns the AES key size, which is
/// the only strength this crate instantiates (128, 192 or 256 bits).
///
/// Sealed: [`Aes128Factory`], [`Aes192Factory`] and [`Aes256Factory`] are
/// its only implementations, and a type outside this crate cannot
/// implement it:
///
/// ```compile_fail,E0277
/// use oxicrypt_aes::EcbKey;
/// use oxicrypt_drbg::CipherFactory;
/// use oxicrypt_module::{Error, Service};
/// struct Outside;
/// impl CipherFactory for Outside {
///     const KEY_LEN: usize = 32;
///     const SEED_LEN: usize = 48;
///     const DRBG_SERVICE: Service = Service::CtrDrbgAes256;
///     type Cipher = EcbKey;
///     fn empty() -> EcbKey { EcbKey::new() }
///     fn set_key(cipher: &mut EcbKey, key: &[u8]) -> Result<(), Error> { cipher.set_key(key) }
/// }
/// ```
pub trait CipherFactory: crate::sealed::Sealed {
    /// Key length in bytes (`keylen`).
    const KEY_LEN: usize;
    /// Seed length in bytes (`keylen + outlen`).
    const SEED_LEN: usize;
    /// The FIPS module service gate associated with this cipher factory.
    const DRBG_SERVICE: Service;
    /// Concrete `BlockCipher` implementation that holds the key.
    type Cipher: BlockCipher;
    /// A block cipher that holds no key. It refuses every block with
    /// [`Error::InvalidInput`] until [`CipherFactory::set_key`] succeeds.
    fn empty() -> Self::Cipher;
    /// Keys `cipher` where it lies with exactly `KEY_LEN` bytes of key
    /// material, through the AES crate's non-service setter,
    /// `EcbKey::set_key`. A key it already holds is zeroized first.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call (in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests), and [`Error::InvalidInput`] unless `key` is `KEY_LEN`
    /// bytes, both of which leave `cipher` as it was. If the module fails
    /// while the key is expanded, `cipher` is left without a key and
    /// [`Error::NotOperational`] is returned.
    fn set_key(cipher: &mut Self::Cipher, key: &[u8]) -> Result<(), Error>;
}

/// `CipherFactory` implementation for AES-128.
pub struct Aes128Factory;
/// `CipherFactory` implementation for AES-192.
pub struct Aes192Factory;
/// `CipherFactory` implementation for AES-256.
pub struct Aes256Factory;

impl crate::sealed::Sealed for Aes128Factory {}
impl crate::sealed::Sealed for Aes192Factory {}
impl crate::sealed::Sealed for Aes256Factory {}

impl CipherFactory for Aes128Factory {
    const KEY_LEN: usize = 16;
    const SEED_LEN: usize = 32;
    const DRBG_SERVICE: Service = Service::CtrDrbgAes128;
    type Cipher = EcbKey;
    fn empty() -> Self::Cipher {
        EcbKey::new()
    }
    fn set_key(cipher: &mut Self::Cipher, key: &[u8]) -> Result<(), Error> {
        set_key_of_len(cipher, key, Self::KEY_LEN)
    }
}

impl CipherFactory for Aes192Factory {
    const KEY_LEN: usize = 24;
    const SEED_LEN: usize = 40;
    const DRBG_SERVICE: Service = Service::CtrDrbgAes192;
    type Cipher = EcbKey;
    fn empty() -> Self::Cipher {
        EcbKey::new()
    }
    fn set_key(cipher: &mut Self::Cipher, key: &[u8]) -> Result<(), Error> {
        set_key_of_len(cipher, key, Self::KEY_LEN)
    }
}

impl CipherFactory for Aes256Factory {
    const KEY_LEN: usize = 32;
    const SEED_LEN: usize = 48;
    const DRBG_SERVICE: Service = Service::CtrDrbgAes256;
    type Cipher = EcbKey;
    fn empty() -> Self::Cipher {
        EcbKey::new()
    }
    fn set_key(cipher: &mut Self::Cipher, key: &[u8]) -> Result<(), Error> {
        set_key_of_len(cipher, key, Self::KEY_LEN)
    }
}

/// The body of each factory's [`CipherFactory::set_key`]. The module state
/// is checked before the length, so a module that is not operational reports
/// that first.
fn set_key_of_len(cipher: &mut EcbKey, key: &[u8], key_len: usize) -> Result<(), Error> {
    require_self_test_started()?;
    if key.len() != key_len {
        return Err(Error::InvalidInput);
    }
    cipher.set_key(key)
}

/// CTR_DRBG instance parameterised by a [`CipherFactory`].
///
/// The working state is (`Key`, `V`, `reseed_counter`) as defined in
/// SP 800-90A §10.2.1. Instances are not `Clone` because duplicating
/// DRBG state can cause catastrophic repetition of output.
///
/// Only DRBG code changes the state (FIPS 140-3 IG D.L). In a build
/// without the `fault-injection` feature, no function outside this crate
/// can set the reseed counter. With that feature, `set_reseed_counter` is
/// a test seam that can.
///
/// ```compile_fail,E0624
/// let mut d = oxicrypt_drbg::CtrDrbgAes256::new();
/// d.debug_force_reseed_ceiling();
/// ```
pub struct CtrDrbg<F: CipherFactory> {
    /// Key material. Only the first `F::KEY_LEN` bytes are live.
    key: [u8; MAX_KEY_LEN],
    /// 16-byte counter value `V`.
    v: [u8; OUTLEN],
    /// SP 800-90A reseed counter, starting at 1 after Instantiate.
    reseed_counter: u64,
    /// Bits generated since the last instantiate or reseed (SP 800-90C
    /// §5.3).
    output_bits: u64,
    /// Set to `true` after a successful Instantiate.
    instantiated: bool,
    /// Set by [`CtrDrbg::instantiate_from_module`]: the instance reseeds
    /// itself from the seed path at the output limit and the reseed
    /// interval.
    module_seeded: bool,
    /// The id of the process that seeded the instance from the module, or
    /// 0. A module-seeded instance found in another process is zeroized.
    process_id: u64,
    _marker: PhantomData<F>,
}

/// CTR_DRBG with AES-128 as the underlying block cipher.
pub type CtrDrbgAes128 = CtrDrbg<Aes128Factory>;
/// CTR_DRBG with AES-192 as the underlying block cipher.
pub type CtrDrbgAes192 = CtrDrbg<Aes192Factory>;
/// CTR_DRBG with AES-256 as the underlying block cipher.
pub type CtrDrbgAes256 = CtrDrbg<Aes256Factory>;

impl<F: CipherFactory> CtrDrbg<F> {
    /// `use df` minimum entropy input length in bytes: the security
    /// strength (SP 800-90A Rev. 1 Table 3 `min_length`).
    const MIN_ENTROPY_LEN: usize = F::KEY_LEN;
    /// `use df` minimum nonce length in bytes for instantiate: half the
    /// security strength. This floor is the module's nonce check, which SP 800-90A
    /// Rev. 1 §9.1 step 8 permits; a nonce of this length can carry the
    /// `security_strength / 2` bits of entropy that §8.6.7(a) asks for.
    /// §8.6.7(b) also accepts a shorter value that repeats no more often
    /// than a random string of that length would; the module refuses it.
    /// Every AES key length is even, so the division is exact.
    #[allow(clippy::integer_division)]
    const MIN_NONCE_LEN: usize = F::KEY_LEN / 2;
    /// The instantiated security strength in bits, `KEY_LEN * 8`.
    const STRENGTH_BITS: u32 = {
        let bits = F::KEY_LEN * 8;
        assert!(bits <= 256);
        bits as u32
    };

    /// The longest personalization string
    /// [`Self::instantiate_from_module`] accepts: [`MAX_DF_INPUT`] less
    /// the 32-byte entropy input and 16-byte nonce the module draws.
    pub const MAX_MODULE_PERSONALIZATION: usize = MAX_DF_INPUT - MODULE_SEED_LEN;
    /// The longest additional input [`Self::reseed_from_module`] and
    /// [`Self::generate_df`] accept:
    /// [`MAX_DF_INPUT`] less the 32-byte entropy input the module draws.
    pub const MAX_MODULE_ADDITIONAL_INPUT: usize = MAX_DF_INPUT - MODULE_DRAW_LEN;

    /// Create an empty, uninstantiated CTR_DRBG slot.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: [0u8; MAX_KEY_LEN],
            v: [0u8; OUTLEN],
            reseed_counter: 0,
            output_bits: 0,
            instantiated: false,
            module_seeded: false,
            process_id: 0,
            _marker: PhantomData,
        }
    }

    /// CTR_DRBG Instantiate seeded by the module, `use df` variant
    /// (§10.2.1.3.2).
    ///
    /// Zeroizes any earlier state, draws a 32-byte entropy input and a
    /// 16-byte nonce from the module's seed path, as two 32-byte requests,
    /// and builds the state in place at the AES key size's security
    /// strength. No copy of the keyed state is returned. The instance
    /// reseeds itself from the seed path before the first generate that
    /// follows 2^17 bits of output since it was last seeded
    /// (SP 800-90C §5.3), and when its reseed counter reaches the
    /// SP 800-90A Table 3 interval.
    ///
    /// The instance records the calling process's id. In another process,
    /// as after a fork, [`Self::generate_df`], [`Rbg::fill`] and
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
        require_allowed(F::DRBG_SERVICE)?;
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
        self.instantiate_df_internal(&entropy[..], &nonce[..MODULE_NONCE_LEN], personalization)?;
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

    /// CTR_DRBG Reseed seeded by the module, `use df` variant
    /// (§10.2.1.4.2), with a 32-byte entropy input drawn from the seed
    /// path.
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
        require_allowed(F::DRBG_SERVICE)?;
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
        self.reseed_df_internal(&entropy[..], additional_input)
    }

    /// The reseed a module-seeded instance runs at the output limit or the
    /// reseed interval, with the generate request's additional input. The
    /// profile was checked at instantiate, so only the module state is.
    fn auto_reseed(&mut self, additional_input: &[u8]) -> Result<(), DrbgError> {
        require_operational()?;
        self.reseed_with_draw(additional_input)
    }

    /// The steps every generate takes before its algorithm, after the entry
    /// gate: the instance is instantiated, the request and additional-input
    /// lengths, and the automatic reseed if one is due. `exact_len` is the
    /// length a present additional input must have, `SEED_LEN` for `no df`.
    /// Returns the additional input the algorithm takes, which is none
    /// after an automatic reseed.
    fn generate_prologue<'a>(
        &mut self,
        additional_input: Option<&'a [u8]>,
        exact_len: Option<usize>,
        out_len: usize,
    ) -> Result<Option<&'a [u8]>, DrbgError> {
        // Before the automatic reseed, which would otherwise rekey an
        // inherited state.
        self.drop_if_inherited();
        if !self.instantiated {
            return Err(DrbgError::Uninstantiated);
        }
        if out_len > (1 << 16) {
            return Err(DrbgError::RequestTooLong);
        }
        // SP 800-90A §9.3.1 step 4, before the reseed can draw.
        if additional_input.is_some_and(|ai| ai.len() > Self::MAX_MODULE_ADDITIONAL_INPUT) {
            return Err(DrbgError::InputTooLong);
        }
        if let (Some(ai), Some(len)) = (additional_input, exact_len)
            && ai.len() != len
        {
            return Err(DrbgError::InvalidSeedLength);
        }
        let mut additional_input = additional_input;
        if self.module_seeded
            && auto_reseed_due(self.output_bits, self.reseed_counter, RESEED_INTERVAL)
        {
            // §9.3.2: the reseed takes the additional input, and the
            // generate that follows takes none.
            self.auto_reseed(additional_input.take().unwrap_or_default())?;
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(DrbgError::ReseedRequired);
        }
        Ok(additional_input)
    }

    /// Sets the SP 800-90A reseed counter. A test seam.
    #[cfg(any(test, feature = "fault-injection"))]
    pub fn set_reseed_counter(&mut self, counter: u64) {
        self.reseed_counter = counter;
    }

    /// CTR_DRBG Instantiate, `no df` variant (§10.2.1.3.1).
    ///
    /// `seed_material` is `entropy_input XOR personalization_string`, the
    /// string padded with zeros to `SEED_LEN`, and has length exactly
    /// `SEED_LEN` bytes. Callers using this
    /// variant are responsible for ensuring the entropy source
    /// provides full-entropy input of the required length.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational and
    /// [`Error::AlgorithmRestricted`] when the active profile does not allow
    /// this DRBG, both of which leave the DRBG as it was, then
    /// [`Error::InvalidInput`] when `seed_material` is not `SEED_LEN` bytes,
    /// which leaves it uninstantiated, as does [`Error::NotOperational`] when
    /// the module fails during the computation.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn instantiate_no_df(&mut self, seed_material: &[u8]) -> Result<(), Error> {
        require_operational()?;
        require_allowed(F::DRBG_SERVICE)?;
        self.instantiate_no_df_internal(seed_material)
    }

    /// The `no df` instantiate core, which only the testing interfaces and
    /// the unit tests reach.
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub(crate) fn instantiate_no_df_internal(&mut self, seed_material: &[u8]) -> Result<(), Error> {
        // Any refusal below leaves no instantiation behind: a failed
        // re-instantiate must not leave the earlier seed usable.
        self.uninstantiate();
        if seed_material.len() != F::SEED_LEN {
            return Err(Error::InvalidInput);
        }
        // Key = 0, V = 0
        for b in &mut self.key[..F::KEY_LEN] {
            *b = 0;
        }
        self.v = [0u8; OUTLEN];
        // (Key, V) = CTR_DRBG_Update(seed_material, Key, V)
        let mut provided = Zeroizing::new([0u8; MAX_SEED_LEN]);
        provided[..F::SEED_LEN].copy_from_slice(seed_material);
        self.update(&provided[..F::SEED_LEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        self.instantiated = true;
        Ok(())
    }

    /// CTR_DRBG Instantiate, `use df` variant (§10.2.1.3.2).
    ///
    /// Runs `Block_Cipher_df(entropy || nonce || personalization, seedlen)`
    /// to derive the initial seed material. The concatenated input
    /// must fit in [`MAX_DF_INPUT`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational and
    /// [`Error::AlgorithmRestricted`] when the active profile does not allow
    /// this DRBG, both before any length check. These two refusals leave the
    /// DRBG as it was.
    ///
    /// Returns [`Error::EntropyInputTooShort`] when `entropy` is shorter
    /// than `KEY_LEN` bytes, the security strength (SP 800-90A Rev. 1
    /// Table 3 `min_length`), and [`Error::NonceTooShort`] when `nonce`
    /// is shorter than `KEY_LEN / 2` bytes, the module's nonce floor
    /// (see `MIN_NONCE_LEN`). Personalization never counts toward either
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
    pub fn instantiate_df(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<(), Error> {
        require_operational()?;
        require_allowed(F::DRBG_SERVICE)?;
        self.instantiate_df_internal(entropy, nonce, personalization)
    }

    /// The `use df` instantiate core, used by the module-seeded instantiate
    /// and the power-up self-tests.
    pub(crate) fn instantiate_df_internal(
        &mut self,
        entropy: &[u8],
        nonce: &[u8],
        personalization: &[u8],
    ) -> Result<(), Error> {
        // Any refusal below leaves no instantiation behind: a failed
        // re-instantiate must not leave the earlier seed usable.
        self.uninstantiate();
        // Build seed_material = entropy || nonce || personalization
        let total = entropy
            .len()
            .checked_add(nonce.len())
            .and_then(|n| n.checked_add(personalization.len()))
            .ok_or(Error::InvalidInput)?;
        if total > MAX_DF_INPUT {
            return Err(Error::InvalidInput);
        }
        if entropy.len() < Self::MIN_ENTROPY_LEN {
            return Err(Error::EntropyInputTooShort);
        }
        if nonce.len() < Self::MIN_NONCE_LEN {
            return Err(Error::NonceTooShort);
        }
        let mut seed_material = Zeroizing::new([0u8; MAX_DF_INPUT]);
        seed_material[..entropy.len()].copy_from_slice(entropy);
        seed_material[entropy.len()..entropy.len() + nonce.len()].copy_from_slice(nonce);
        let offset = entropy.len() + nonce.len();
        seed_material[offset..offset + personalization.len()].copy_from_slice(personalization);

        let mut derived = Zeroizing::new([0u8; MAX_SEED_LEN]);
        self.block_cipher_df(&seed_material[..total], &mut derived[..F::SEED_LEN])
            .map_err(|e| match e {
                DrbgError::Module(e) => e,
                _ => Error::InvalidInput,
            })?;

        for b in &mut self.key[..F::KEY_LEN] {
            *b = 0;
        }
        self.v = [0u8; OUTLEN];
        self.update(&derived[..F::SEED_LEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        self.instantiated = true;
        Ok(())
    }

    /// CTR_DRBG Reseed, `no df` variant (§10.2.1.4.1).
    ///
    /// # Errors
    ///
    /// Returns [`DrbgError::Uninstantiated`], then
    /// [`DrbgError::InvalidSeedLength`] when `seed_material` is not
    /// `SEED_LEN` bytes, and [`DrbgError::Module`] when the module refuses
    /// the computation.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn reseed_no_df(&mut self, seed_material: &[u8]) -> Result<(), DrbgError> {
        self.reseed_no_df_internal(seed_material)
    }

    /// The `no df` reseed core. Only the testing interfaces reach it: the
    /// module seeds and reseeds through the `use df` variant.
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub(crate) fn reseed_no_df_internal(&mut self, seed_material: &[u8]) -> Result<(), DrbgError> {
        if !self.instantiated {
            return Err(DrbgError::Uninstantiated);
        }
        if seed_material.len() != F::SEED_LEN {
            return Err(DrbgError::InvalidSeedLength);
        }
        let mut provided = Zeroizing::new([0u8; MAX_SEED_LEN]);
        provided[..F::SEED_LEN].copy_from_slice(seed_material);
        self.update(&provided[..F::SEED_LEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        Ok(())
    }

    /// CTR_DRBG Reseed, `use df` variant (§10.2.1.4.2).
    ///
    /// # Errors
    ///
    /// Returns [`DrbgError::Uninstantiated`] before any length check,
    /// [`DrbgError::InputTooLong`] when `entropy || additional_input`
    /// exceeds [`MAX_DF_INPUT`], and otherwise
    /// [`DrbgError::EntropyInputTooShort`] when `entropy` is shorter than
    /// `KEY_LEN` bytes, the security strength (SP 800-90A Rev. 1 Table 3
    /// `min_length`). Additional input never counts toward the minimum.
    /// Returns [`DrbgError::Module`] when the module refuses the computation.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn reseed_df(&mut self, entropy: &[u8], additional_input: &[u8]) -> Result<(), DrbgError> {
        self.reseed_df_internal(entropy, additional_input)
    }

    /// The `use df` reseed core, used by the module-seeded reseed and the
    /// power-up self-tests.
    pub(crate) fn reseed_df_internal(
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
        if total > MAX_DF_INPUT {
            return Err(DrbgError::InputTooLong);
        }
        if entropy.len() < Self::MIN_ENTROPY_LEN {
            return Err(DrbgError::EntropyInputTooShort);
        }
        let mut seed_material = Zeroizing::new([0u8; MAX_DF_INPUT]);
        seed_material[..entropy.len()].copy_from_slice(entropy);
        seed_material[entropy.len()..entropy.len() + additional_input.len()]
            .copy_from_slice(additional_input);

        let mut derived = Zeroizing::new([0u8; MAX_SEED_LEN]);
        self.block_cipher_df(&seed_material[..total], &mut derived[..F::SEED_LEN])?;
        self.update(&derived[..F::SEED_LEN])?;
        self.reseed_counter = 1;
        self.output_bits = 0;
        Ok(())
    }

    /// CTR_DRBG Generate, `no df` variant (§10.2.1.5.1).
    ///
    /// If `additional_input` is present and not empty it must be exactly
    /// `SEED_LEN` bytes. `Some(&[])` is the Null additional input, the
    /// same call as `None`.
    ///
    /// # Errors
    ///
    /// In the order of [`Self::generate_df`]: [`DrbgError::Module`] unless
    /// the module is operational, [`DrbgError::Uninstantiated`],
    /// [`DrbgError::RequestTooLong`] for more than 65,536 bytes and
    /// [`DrbgError::InputTooLong`], and after that check
    /// [`DrbgError::InvalidSeedLength`] for a wrong non-empty length, each
    /// before any draw or state change. Then the automatic reseed's errors
    /// or [`DrbgError::ReseedRequired`], and [`DrbgError::Module`] when the
    /// module is found not operational after the last computation. `out` is
    /// zeroized on every error.
    ///
    /// A testing interface for the CAVP tests: available only with the
    /// `testing-interfaces` feature. On an instance seeded through the
    /// derivation function it would take additional input without applying
    /// that function, which neither variant of SP 800-90A specifies, so
    /// production code generates through [`Self::generate_df`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn generate_no_df(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.generate_gated(
            require_operational,
            require_operational_for_output,
            Self::generate_no_df_unwiped,
            additional_input,
            out,
        )
    }

    /// Runs `entry`, then `body` with `output` as its re-check after the
    /// last computation, and wipes `out` on any error.
    pub(crate) fn generate_gated(
        &mut self,
        entry: Gate,
        output: Gate,
        body: GenerateBody<F>,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        // An empty additional input is the Null input (SP 800-90A
        // §10.2.1.5.1, §10.2.1.5.2).
        let additional_input = additional_input.filter(|ai| !ai.is_empty());
        let result = entry()
            .map_err(DrbgError::Module)
            .and_then(|()| body(self, output, additional_input, out));
        if result.is_err() {
            // A failed call leaves no generated bytes in the caller's buffer.
            oxicrypt_zeroize::zeroize(out);
        }
        result
    }

    /// Body of [`Self::generate_no_df`]; the caller wipes `out` if it fails.
    #[cfg(any(test, feature = "testing-interfaces"))]
    fn generate_no_df_unwiped(
        &mut self,
        output: Gate,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        let additional_input =
            self.generate_prologue(additional_input, Some(F::SEED_LEN), out.len())?;

        let mut addl = Zeroizing::new([0u8; MAX_SEED_LEN]);
        let have_addl = match additional_input {
            Some(ai) => {
                addl[..F::SEED_LEN].copy_from_slice(ai);
                self.update(&addl[..F::SEED_LEN])?;
                true
            }
            None => false,
        };

        self.generate_blocks(out)?;

        // Final Update with additional_input (or zeros if not provided).
        if !have_addl {
            for b in &mut addl[..F::SEED_LEN] {
                *b = 0;
            }
        }
        self.update(&addl[..F::SEED_LEN])?;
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

    /// CTR_DRBG Generate, `use df` variant (§10.2.1.5.2).
    ///
    /// `additional_input` may be any length up to
    /// [`Self::MAX_MODULE_ADDITIONAL_INPUT`]; it is passed through
    /// `Block_Cipher_df` before being mixed in. `Some(&[])` is the Null
    /// additional input, the same call as `None`. When a module-seeded
    /// instance is due a reseed, the additional input goes into that reseed
    /// and the generate runs with none (§9.3.2).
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
    pub fn generate_df(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.generate_gated(
            require_operational,
            require_operational_for_output,
            Self::generate_df_unwiped,
            additional_input,
            out,
        )
    }

    /// [`Self::generate_df`] for the power-up self-tests, which run while
    /// the module is in `SelfTest`: gated by
    /// [`oxicrypt_module::require_self_test_started`] at entry and again
    /// after the last computation. Not a service.
    pub(crate) fn generate_df_internal(
        &mut self,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.generate_gated(
            require_self_test_started,
            require_self_test_started,
            Self::generate_df_unwiped,
            additional_input,
            out,
        )
    }

    /// Body of [`Self::generate_df`]; the caller wipes `out` if it fails.
    pub(crate) fn generate_df_unwiped(
        &mut self,
        output: Gate,
        additional_input: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        let additional_input = self.generate_prologue(additional_input, None, out.len())?;

        let mut addl = Zeroizing::new([0u8; MAX_SEED_LEN]);
        let have_addl = match additional_input {
            Some(ai) => {
                self.block_cipher_df(ai, &mut addl[..F::SEED_LEN])?;
                self.update(&addl[..F::SEED_LEN])?;
                true
            }
            None => false,
        };

        self.generate_blocks(out)?;

        if !have_addl {
            for b in &mut addl[..F::SEED_LEN] {
                *b = 0;
            }
        }
        self.update(&addl[..F::SEED_LEN])?;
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

    /// CTR_DRBG Generate with prediction resistance, `no df` variant —
    /// SP 800-90A §9.3.1 step 7 (`prediction_resistance_request = True`).
    ///
    /// Equivalent to `reseed_no_df(seed_material)` immediately
    /// followed by `generate_no_df(None, out)`, matching
    /// §9.3.1 steps 7.1, 7.4 and 8, where the additional input
    /// supplied by the caller is consumed by the reseed and the
    /// subsequent generate is invoked with a Null additional input.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::reseed_no_df`], which leave `out` as it was,
    /// then those of [`Self::generate_no_df`], which zeroize it.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn generate_no_df_pr(
        &mut self,
        seed_material: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.reseed_no_df_internal(seed_material)?;
        self.generate_no_df(None, out)
    }

    /// CTR_DRBG Generate with prediction resistance, `use df` variant —
    /// SP 800-90A §9.3.1 step 7.
    ///
    /// Equivalent to `reseed_df(entropy, additional_input)` followed
    /// by `generate_df(None, out)`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::reseed_df`], which leave `out` as it was, then
    /// those of [`Self::generate_df`], which zeroize it.
    ///
    /// A testing interface for the CAVP tests, which supply the entropy
    /// input: available only with the `testing-interfaces` feature.
    /// Production code seeds through [`Self::instantiate_from_module`] and
    /// reseeds through [`Self::reseed_from_module`].
    #[cfg(any(test, feature = "testing-interfaces"))]
    pub fn generate_df_pr(
        &mut self,
        entropy: &[u8],
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.reseed_df_internal(entropy, additional_input)?;
        self.generate_df(None, out)
    }

    /// The prediction-resistant `use df` generate for the power-up
    /// self-tests: [`Self::reseed_df_internal`], then
    /// [`Self::generate_df_internal`]. Not a service.
    pub(crate) fn generate_df_pr_internal(
        &mut self,
        entropy: &[u8],
        additional_input: &[u8],
        out: &mut [u8],
    ) -> Result<(), DrbgError> {
        self.reseed_df_internal(entropy, additional_input)?;
        self.generate_df_internal(None, out)
    }

    /// Zeroise and mark the instance uninstantiated.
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
    /// SP 800-90A §10.2.1 ceiling so the next `generate*` call
    /// returns [`DrbgError::ReseedRequired`]. Used only by the
    /// §11.3 power-up health tests.
    pub(crate) fn debug_force_reseed_ceiling(&mut self) {
        self.reseed_counter = RESEED_INTERVAL + 1;
    }

    /// CTR_DRBG_Update — SP 800-90A §10.2.1.2.
    ///
    /// `provided_data` must be exactly `SEED_LEN` bytes long.
    fn update(&mut self, provided_data: &[u8]) -> Result<(), Error> {
        debug_assert_eq!(provided_data.len(), F::SEED_LEN);
        let started = require_self_test_started_token()?;
        let mut cipher = F::empty();
        F::set_key(&mut cipher, &self.key[..F::KEY_LEN])?;
        let mut temp = Zeroizing::new([0u8; MAX_SEED_LEN]);
        let mut produced = 0usize;
        while produced < F::SEED_LEN {
            increment_counter(&mut self.v);
            let mut block = Zeroizing::new([0u8; OUTLEN]);
            block.copy_from_slice(&self.v);
            cipher.encrypt_block_with(&started, &mut block)?;
            let take = core::cmp::min(OUTLEN, F::SEED_LEN - produced);
            temp[produced..produced + take].copy_from_slice(&block[..take]);
            produced += take;
        }
        // temp XOR= provided_data
        for i in 0..F::SEED_LEN {
            temp[i] ^= provided_data[i];
        }
        // Key = leftmost(temp, keylen)
        self.key[..F::KEY_LEN].copy_from_slice(&temp[..F::KEY_LEN]);
        // V = rightmost(temp, outlen)
        self.v
            .copy_from_slice(&temp[F::KEY_LEN..F::KEY_LEN + OUTLEN]);
        Ok(())
    }

    /// Core output-generation loop from §10.2.1.5.
    fn generate_blocks(&mut self, out: &mut [u8]) -> Result<(), Error> {
        let started = require_self_test_started_token()?;
        let mut cipher = F::empty();
        F::set_key(&mut cipher, &self.key[..F::KEY_LEN])?;
        let mut produced = 0usize;
        while produced < out.len() {
            increment_counter(&mut self.v);
            let mut block = Wiped::<OUTLEN>::new(WipedBuffer::CtrGenerateBlock);
            block.bytes.copy_from_slice(&self.v);
            cipher.encrypt_block_with(&started, &mut block.bytes)?;
            let take = core::cmp::min(OUTLEN, out.len() - produced);
            out[produced..produced + take].copy_from_slice(&block.bytes[..take]);
            produced += take;
        }
        Ok(())
    }

    /// Block_Cipher_df — SP 800-90A §10.3.2.
    ///
    /// Writes exactly `out.len()` derived bytes. `out.len()` must be
    /// at most `F::SEED_LEN`, which is at most `MAX_SEED_LEN`.
    fn block_cipher_df(&self, input: &[u8], out: &mut [u8]) -> Result<(), DrbgError> {
        if input.len() > MAX_DF_INPUT {
            return Err(DrbgError::InputTooLong);
        }
        let started = require_self_test_started_token()?;
        let no_bits_return_bytes = out.len();
        debug_assert!(no_bits_return_bytes <= MAX_SEED_LEN);

        // S = L || N || input || 0x80, padded to outlen multiple.
        let mut s_buf = Zeroizing::new([0u8; DF_SCRATCH_LEN]);
        // s_buf[0..16] is IV (filled later per iteration).
        let mut idx = OUTLEN;
        // L (4 bytes BE) = input length
        let l = input.len() as u32;
        s_buf[idx..idx + 4].copy_from_slice(&l.to_be_bytes());
        idx += 4;
        // N (4 bytes BE) = number_of_bits_to_return / 8
        let n = no_bits_return_bytes as u32;
        s_buf[idx..idx + 4].copy_from_slice(&n.to_be_bytes());
        idx += 4;
        s_buf[idx..idx + input.len()].copy_from_slice(input);
        idx += input.len();
        s_buf[idx] = 0x80;
        idx += 1;
        // Zero-pad S to a multiple of OUTLEN.
        while (idx - OUTLEN) % OUTLEN != 0 {
            s_buf[idx] = 0;
            idx += 1;
        }
        let s_len = idx - OUTLEN;
        let total_bcc_in = OUTLEN + s_len;

        // K = 0x00 01 02 .. (keylen bytes)
        let mut k = [0u8; MAX_KEY_LEN];
        for i in 0..F::KEY_LEN {
            k[i] = i as u8;
        }
        let mut k_cipher = F::empty();
        F::set_key(&mut k_cipher, &k[..F::KEY_LEN])?;

        // temp = BCC outputs, length = keylen + outlen
        let mut temp = Zeroizing::new([0u8; MAX_SEED_LEN]);
        let mut block = Zeroizing::new([0u8; OUTLEN]);
        let mut produced = 0usize;
        let mut i: u32 = 0;
        let target = F::SEED_LEN; // produce keylen + outlen
        while produced < target {
            // IV = i (4 bytes BE) || 00..00 (outlen - 4)
            s_buf[..4].copy_from_slice(&i.to_be_bytes());
            for b in &mut s_buf[4..OUTLEN] {
                *b = 0;
            }
            bcc(&k_cipher, &started, &s_buf[..total_bcc_in], &mut block)?;
            let take = core::cmp::min(OUTLEN, target - produced);
            temp[produced..produced + take].copy_from_slice(&block[..take]);
            produced += take;
            i += 1;
        }

        // K' = leftmost(temp, keylen), X = select(temp, keylen, outlen)
        let mut k2_cipher = F::empty();
        F::set_key(&mut k2_cipher, &temp[..F::KEY_LEN])?;
        let mut x = Zeroizing::new([0u8; OUTLEN]);
        x.copy_from_slice(&temp[F::KEY_LEN..F::KEY_LEN + OUTLEN]);

        let mut out_produced = 0usize;
        while out_produced < no_bits_return_bytes {
            k2_cipher.encrypt_block_with(&started, &mut x)?;
            let take = core::cmp::min(OUTLEN, no_bits_return_bytes - out_produced);
            out[out_produced..out_produced + take].copy_from_slice(&x[..take]);
            out_produced += take;
        }
        Ok(())
    }
}

impl<F: CipherFactory> oxicrypt_module::NotApprovedOutsideWorkspaceSealed for CtrDrbg<F> {}

/// `fill` is [`CtrDrbg::generate_df`] with no additional input.
impl<F: CipherFactory> Rbg for CtrDrbg<F> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        self.generate_df(None, out).map_err(rbg_error)
    }

    fn strength_bits(&self) -> u32 {
        Self::STRENGTH_BITS
    }
}

impl<F: CipherFactory> Default for CtrDrbg<F> {
    fn default() -> Self {
        Self::new()
    }
}

impl<F: CipherFactory> Drop for CtrDrbg<F> {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize(&mut self.key);
        oxicrypt_zeroize::zeroize(&mut self.v);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.output_bits));
        #[cfg(test)]
        crate::seam::record_drop(&self.key, &self.v, self.output_bits);
    }
}

/// BCC — SP 800-90A §10.3.3, written into `out`, which holds the chaining
/// value throughout. `data` length must be a multiple of 16.
fn bcc<B: BlockCipher>(
    cipher: &B,
    started: &SelfTestStarted,
    data: &[u8],
    out: &mut [u8; OUTLEN],
) -> Result<(), Error> {
    debug_assert_eq!(data.len() % OUTLEN, 0);
    *out = [0u8; OUTLEN];
    let mut i = 0usize;
    while i < data.len() {
        for j in 0..OUTLEN {
            out[j] ^= data[i + j];
        }
        cipher.encrypt_block_with(started, out)?;
        i += OUTLEN;
    }
    Ok(())
}

/// Increment a 16-byte counter as a big-endian 128-bit integer,
/// wrapping at 2^128 (the `(V + 1) mod 2^outlen_bits` step in
/// §10.2.1.2).
fn increment_counter(v: &mut [u8; OUTLEN]) {
    let mut i = OUTLEN;
    while i > 0 {
        i -= 1;
        let (next, carry) = v[i].overflowing_add(1);
        v[i] = next;
        if !carry {
            return;
        }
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

    /// Each factory refuses the AES key lengths of the other two, and the
    /// key its cipher holds still works.
    #[test]
    fn factory_set_key_refuses_other_key_lengths() {
        fn check<F: CipherFactory>() {
            let encrypt = |cipher: &F::Cipher| {
                let started = require_self_test_started_token().unwrap();
                let mut block = [0x99u8; 16];
                cipher.encrypt_block_with(&started, &mut block).unwrap();
                block
            };
            let mut cipher = F::empty();
            F::set_key(&mut cipher, &[0x71; 32][..F::KEY_LEN]).unwrap();
            let before = encrypt(&cipher);
            let others = [16, 24, 32].into_iter().filter(|&len| len != F::KEY_LEN);
            assert_eq!(others.clone().count(), 2);
            for len in others {
                assert_eq!(
                    F::set_key(&mut cipher, &[0x2c; 32][..len]),
                    Err(Error::InvalidInput),
                    "{len} bytes for a {}-byte key",
                    F::KEY_LEN
                );
                assert_eq!(encrypt(&cipher), before, "{len} bytes");
            }
        }
        crate::test_support::start_module();
        check::<Aes128Factory>();
        check::<Aes192Factory>();
        check::<Aes256Factory>();
    }

    #[test]
    fn cavp_ctr_drbg_aes128_no_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("ce50f33da5d4c1d3d4004eb35244b7f2cd7f2e5076fbf6780a7ff634b249a5fc");
        let expected: [u8; 64] = hex_to_bytes(
            "6545c0529d372443b392ceb3ae3a99a30f963eaf313280f1d1a1e87f9db373d361e75d18018266499cccd64d9bbb8de0185f213383080faddec46bae1f784e5a",
        );
        let mut drbg = CtrDrbgAes128::new();
        drbg.instantiate_no_df_internal(&entropy).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_no_df(None, &mut out).unwrap();
        drbg.generate_no_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_ctr_drbg_aes192_no_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 40] = hex_to_bytes(
            "f1ef7eb311c850e189be229df7e6d68f1795aa8e21d93504e75abe78f041395873540386812a9a2a",
        );
        let expected: [u8; 64] = hex_to_bytes(
            "6bb0aa5b4b97ee83765736ad0e9068dfef0ccfc93b71c1d3425302ef7ba4635ffc09981d262177e208a7ec90a557b6d76112d56c40893892c3034835036d7a69",
        );
        let mut drbg = CtrDrbgAes192::new();
        drbg.instantiate_no_df_internal(&entropy).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_no_df(None, &mut out).unwrap();
        drbg.generate_no_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_ctr_drbg_aes256_no_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 48] = hex_to_bytes(
            "df5d73faa468649edda33b5cca79b0b05600419ccb7a879ddfec9db32ee494e5531b51de16a30f769262474c73bec010",
        );
        let expected: [u8; 64] = hex_to_bytes(
            "d1c07cd95af8a7f11012c84ce48bb8cb87189e99d40fccb1771c619bdf82ab2280b1dc2f2581f39164f7ac0c510494b3a43c41b7db17514c87b107ae793e01c5",
        );
        let mut drbg = CtrDrbgAes256::new();
        drbg.instantiate_no_df_internal(&entropy).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_no_df(None, &mut out).unwrap();
        drbg.generate_no_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_ctr_drbg_aes128_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 16] = hex_to_bytes("890eb067acf7382eff80b0c73bc872c6");
        let nonce: [u8; 8] = hex_to_bytes("aad471ef3ef1d203");
        let expected: [u8; 64] = hex_to_bytes(
            "a5514ed7095f64f3d0d3a5760394ab42062f373a25072a6ea6bcfd8489e94af6cf18659fea22ed1ca0a9e33f718b115ee536b12809c31b72b08ddd8be1910fa3",
        );
        let mut drbg = CtrDrbgAes128::new();
        drbg.instantiate_df_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_df(None, &mut out).unwrap();
        drbg.generate_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_ctr_drbg_aes192_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 24] = hex_to_bytes("c35c2fa2a89d52a11fa32aa96c95b8f1c9a8f9cb245a8b40");
        let nonce: [u8; 16] = hex_to_bytes("f3a6e5a7fbd9d3c68e277ba9ac9bbb00");
        let expected: [u8; 64] = hex_to_bytes(
            "8c2e72abfd9bb8284db79e17a43a3146cd7694e35249fc3383914a7117f41368e6d4f148ff49bf29076b5015c59f457945662e3d3503843f4aa5a3df9a9df10d",
        );
        let mut drbg = CtrDrbgAes192::new();
        drbg.instantiate_df_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_df(None, &mut out).unwrap();
        drbg.generate_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn cavp_ctr_drbg_aes256_df_count0() {
        crate::test_support::start_module();
        let entropy: [u8; 32] =
            hex_to_bytes("36401940fa8b1fba91a1661f211d78a0b9389a74e5bccfece8d766af1a6d3b14");
        let nonce: [u8; 16] = hex_to_bytes("496f25b0f1301b4f501be30380a137eb");
        let expected: [u8; 64] = hex_to_bytes(
            "5862eb38bd558dd978a696e6df164782ddd887e7e9a6c9f3f1fbafb78941b535a64912dfd224c6dc7454e5250b3d97165e16260c2faf1cc7735cb75fb4f07e1d",
        );
        let mut drbg = CtrDrbgAes256::new();
        drbg.instantiate_df_internal(&entropy, &nonce, &[]).unwrap();
        let mut out = [0u8; 64];
        drbg.generate_df(None, &mut out).unwrap();
        drbg.generate_df(None, &mut out).unwrap();
        assert_eq!(out, expected);
    }

    #[test]
    fn ctr_drbg_aes256_runs_the_selected_block_function() {
        crate::test_support::served_as_selected(
            module_path!(),
            "ctr_drbg_aes256_runs_the_selected_block_function",
            crate::test_support::AES_NI,
            cavp_ctr_drbg_aes256_df_count0,
        );
    }

    // Consistency check for §9.3.1 prediction-resistance generate:
    // both `no df` and `use df` paths must satisfy
    // generate_pr(e, ai) == reseed(e, ai) + generate(None).
    #[test]
    fn generate_df_pr_matches_reseed_then_generate() {
        crate::test_support::start_module();
        let entropy: [u8; 16] = [0x11u8; 16];
        let nonce: [u8; 8] = [0x22u8; 8];
        let reseed_e: [u8; 16] = [0x33u8; 16];
        let reseed_ai: [u8; 8] = [0x44u8; 8];

        let mut a = CtrDrbgAes128::new();
        a.instantiate_df_internal(&entropy, &nonce, &[]).unwrap();
        let mut out_a = [0u8; 48];
        a.generate_df_pr(&reseed_e, &reseed_ai, &mut out_a).unwrap();

        let mut b = CtrDrbgAes128::new();
        b.instantiate_df_internal(&entropy, &nonce, &[]).unwrap();
        b.reseed_df(&reseed_e, &reseed_ai).unwrap();
        let mut out_b = [0u8; 48];
        b.generate_df(None, &mut out_b).unwrap();

        assert_eq!(out_a, out_b);
    }

    #[test]
    fn generate_no_df_pr_matches_reseed_then_generate() {
        crate::test_support::start_module();
        // AES-128 no df: seed_material must be exactly SEED_LEN = 32 bytes.
        let seed_init: [u8; 32] = [0xaau8; 32];
        let seed_reseed: [u8; 32] = [0xbbu8; 32];

        let mut a = CtrDrbgAes128::new();
        a.instantiate_no_df_internal(&seed_init).unwrap();
        let mut out_a = [0u8; 48];
        a.generate_no_df_pr(&seed_reseed, &mut out_a).unwrap();

        let mut b = CtrDrbgAes128::new();
        b.instantiate_no_df_internal(&seed_init).unwrap();
        b.reseed_no_df(&seed_reseed).unwrap();
        let mut out_b = [0u8; 48];
        b.generate_no_df(None, &mut out_b).unwrap();

        assert_eq!(out_a, out_b);
    }

    #[test]
    fn counter_increment_wraps_carry() {
        crate::test_support::start_module();
        let mut v = [0xffu8; OUTLEN];
        increment_counter(&mut v);
        assert_eq!(v, [0u8; OUTLEN]);
    }

    /// Every combined input length the public guard accepts must be
    /// processed, not panicked on. Covers the band from the minimum
    /// entropy input (and, for instantiate, nonce) up to `MAX_DF_INPUT`
    /// on the two entry points that reach `block_cipher_df` with it, and
    /// the whole `0..=MAX_MODULE_ADDITIONAL_INPUT` band for generate.
    #[test]
    fn df_accepts_every_length_up_to_max_df_input() {
        crate::test_support::start_module();
        let material = [0x5au8; MAX_DF_INPUT];
        let nonce = [0xa5u8; 16];
        for len in 0..=MAX_DF_INPUT {
            // instantiate_df: entropy || nonce || personalization, with
            // the AES-256 minimums of 32 and 16 bytes.
            let mut a = CtrDrbgAes256::new();
            if len >= 32 + 16 {
                let r = a.instantiate_df_internal(&material[..len - 16], &nonce, &[]);
                assert!(r.is_ok(), "instantiate_df rejected len={len}");
            } else {
                a.instantiate_df_internal(&material[..32], &nonce, &[])
                    .unwrap();
            }

            // reseed_df: entropy || additional_input
            if len >= 32 {
                let r = a.reseed_df(&material[..len], &[]);
                assert!(r.is_ok(), "reseed_df rejected len={len}");
            }

            // generate_df: additional_input alone
            if len <= CtrDrbgAes256::MAX_MODULE_ADDITIONAL_INPUT {
                let mut out = [0u8; 32];
                let r = a.generate_df(Some(&material[..len]), &mut out);
                assert!(r.is_ok(), "generate_df rejected len={len}");
            }
        }
    }

    /// One byte past the guard is refused by the length check on every
    /// path, before the derivation function is reached.
    #[test]
    fn df_rejects_one_byte_over_max_df_input() {
        crate::test_support::start_module();
        let material = [0x5au8; MAX_DF_INPUT + 1];

        let mut a = CtrDrbgAes256::new();
        assert_eq!(
            a.instantiate_df_internal(&material[..MAX_DF_INPUT + 1 - 16], &[0x22u8; 16], &[]),
            Err(Error::InvalidInput)
        );

        a.instantiate_df_internal(&[0x11u8; 48], &[0x22u8; 16], &[])
            .unwrap();
        assert_eq!(a.reseed_df(&material, &[]), Err(DrbgError::InputTooLong));

        let mut out = [0u8; 32];
        assert_eq!(
            a.generate_df(Some(&material), &mut out),
            Err(DrbgError::InputTooLong)
        );
    }

    /// Instantiates `drbg` (`use df`) with `entropy_len` bytes of
    /// entropy input and `nonce_len` bytes of nonce.
    fn instantiate_df_with<F: CipherFactory>(
        drbg: &mut CtrDrbg<F>,
        entropy_len: usize,
        nonce_len: usize,
    ) -> Result<(), Error> {
        let material = [0x5au8; 64];
        drbg.instantiate_df_internal(&material[..entropy_len], &material[..nonce_len], &[])
    }

    /// SP 800-90A Rev. 1 Table 3 `use df` `min_length` (`min_entropy`
    /// bytes, the security strength) and the module's nonce floor
    /// (`min_nonce` bytes, half the strength; see `MIN_NONCE_LEN`), each checked one byte below, exactly at,
    /// and with an empty input.
    fn assert_df_minimums_enforced<F: CipherFactory>(min_entropy: usize, min_nonce: usize) {
        crate::test_support::start_module();

        // Instantiate: entropy input.
        let mut d = CtrDrbg::<F>::new();
        assert_eq!(
            instantiate_df_with(&mut d, min_entropy - 1, min_nonce),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(
            instantiate_df_with(&mut d, 0, min_nonce),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(instantiate_df_with(&mut d, min_entropy, min_nonce), Ok(()));

        // Instantiate: nonce.
        let mut d = CtrDrbg::<F>::new();
        assert_eq!(
            instantiate_df_with(&mut d, min_entropy, min_nonce - 1),
            Err(Error::NonceTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(
            instantiate_df_with(&mut d, min_entropy, 0),
            Err(Error::NonceTooShort)
        );
        assert!(!d.instantiated);
        assert_eq!(instantiate_df_with(&mut d, min_entropy, min_nonce), Ok(()));

        // Reseed, directly and through prediction-resistance generate.
        let entropy = [0x6bu8; 32];
        assert_eq!(
            d.reseed_df(&entropy[..min_entropy - 1], &[]),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(d.reseed_df(&[], &[]), Err(DrbgError::EntropyInputTooShort));
        assert_eq!(d.reseed_df(&entropy[..min_entropy], &[]), Ok(()));
        let mut out = [0u8; 16];
        assert_eq!(
            d.generate_df_pr(&entropy[..min_entropy - 1], &[], &mut out),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(
            d.generate_df_pr(&entropy[..min_entropy], &[], &mut out),
            Ok(())
        );
    }

    /// The `use df` counterpart of the Hash_DRBG and HMAC_DRBG
    /// `assert_extras_and_precedence`: extras never count toward a
    /// minimum, over-long keeps its error, `Uninstantiated` is reported
    /// first on reseed, entropy is reported before nonce, and an
    /// instantiate refused by a length check leaves the DRBG
    /// uninstantiated.
    fn assert_df_extras_and_precedence<F: CipherFactory>(min_entropy: usize, min_nonce: usize) {
        crate::test_support::start_module();
        let material = [0x5au8; 64];
        let extra = [0x7cu8; 64];
        let long = [0x3cu8; MAX_DF_INPUT + 1];
        let mut out = [0u8; 16];
        let (e, n) = (min_entropy, min_nonce);

        let mut d = CtrDrbg::<F>::new();
        assert_eq!(d.reseed_df(&[], &[]), Err(DrbgError::Uninstantiated));
        assert_eq!(
            d.reseed_df(&material[..e], &[]),
            Err(DrbgError::Uninstantiated)
        );
        assert_eq!(
            d.instantiate_df_internal(&material[..e - 1], &material[..n], &extra),
            Err(Error::EntropyInputTooShort)
        );
        assert_eq!(
            d.instantiate_df_internal(&material[..e], &material[..n - 1], &extra),
            Err(Error::NonceTooShort)
        );
        assert_eq!(
            d.instantiate_df_internal(&material[..e - 1], &material[..n - 1], &[]),
            Err(Error::EntropyInputTooShort)
        );
        assert_eq!(
            d.instantiate_df_internal(
                &material[..e - 1],
                &material[..n],
                &long[..MAX_DF_INPUT + 1 - (e - 1) - n]
            ),
            Err(Error::InvalidInput)
        );
        assert_eq!(
            d.instantiate_df_internal(
                &material[..e],
                &material[..n - 1],
                &long[..MAX_DF_INPUT + 1 - e - (n - 1)]
            ),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);

        d.instantiate_df_internal(&material[..e], &material[..n], &extra)
            .unwrap();
        assert_eq!(
            d.reseed_df(&material[..e - 1], &extra),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(
            d.generate_df_pr(&material[..e - 1], &extra, &mut out),
            Err(DrbgError::EntropyInputTooShort)
        );
        assert_eq!(
            d.reseed_df(&material[..e - 1], &long[..MAX_DF_INPUT + 1 - (e - 1)]),
            Err(DrbgError::InputTooLong)
        );

        // A refused re-instantiate discards the earlier instantiation
        // and erases its working state.
        assert_eq!(
            d.instantiate_df_internal(&material[..e - 1], &material[..n], &[]),
            Err(Error::EntropyInputTooShort)
        );
        assert!(!d.instantiated);
        assert!(d.key.iter().all(|&b| b == 0));
        assert!(d.v.iter().all(|&b| b == 0));
        assert_eq!(d.reseed_counter, 0);
        assert_eq!(
            d.generate_df(None, &mut out),
            Err(DrbgError::Uninstantiated)
        );
        d.instantiate_df_internal(&material[..e], &material[..n], &[])
            .unwrap();
        assert_eq!(
            d.instantiate_df_internal(&material[..e], &material[..n], &long),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);

        // The same holds for a refused `no df` re-instantiate.
        let mut d = CtrDrbg::<F>::new();
        d.instantiate_df_internal(&material[..e], &material[..n], &[])
            .unwrap();
        assert_eq!(
            d.instantiate_no_df_internal(&material[..F::SEED_LEN - 1]),
            Err(Error::InvalidInput)
        );
        assert!(!d.instantiated);
        assert_eq!(
            d.generate_no_df(None, &mut out),
            Err(DrbgError::Uninstantiated)
        );
    }

    /// Formats `value` into a fixed buffer.
    fn display_into<'a>(value: &dyn core::fmt::Display, buf: &'a mut [u8; 256]) -> &'a str {
        struct Writer<'b> {
            buf: &'b mut [u8; 256],
            len: usize,
        }
        impl core::fmt::Write for Writer<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                let end = self.len + s.len();
                if end > self.buf.len() {
                    return Err(core::fmt::Error);
                }
                self.buf[self.len..end].copy_from_slice(s.as_bytes());
                self.len = end;
                Ok(())
            }
        }
        let mut w = Writer { buf, len: 0 };
        core::fmt::write(&mut w, format_args!("{value}")).unwrap();
        let len = w.len;
        core::str::from_utf8(&buf[..len]).unwrap()
    }

    #[test]
    fn drbg_error_entropy_too_short_display_names_the_minimum() {
        let mut a = [0u8; 256];
        let mut b = [0u8; 256];
        let msg = display_into(&DrbgError::EntropyInputTooShort, &mut a);
        assert!(
            msg.contains("entropy input is shorter than the minimum"),
            "{msg}"
        );
        assert_ne!(msg, display_into(&DrbgError::InputTooLong, &mut b));
    }

    #[test]
    fn ctr_drbg_aes128_df_enforces_minimum_entropy_and_nonce() {
        assert_df_minimums_enforced::<Aes128Factory>(16, 8);
        assert_df_extras_and_precedence::<Aes128Factory>(16, 8);
    }

    #[test]
    fn ctr_drbg_aes192_df_enforces_minimum_entropy_and_nonce() {
        assert_df_minimums_enforced::<Aes192Factory>(24, 12);
        assert_df_extras_and_precedence::<Aes192Factory>(24, 12);
    }

    #[test]
    fn ctr_drbg_aes256_df_enforces_minimum_entropy_and_nonce() {
        assert_df_minimums_enforced::<Aes256Factory>(32, 16);
        assert_df_extras_and_precedence::<Aes256Factory>(32, 16);
    }

    /// `no df` keeps Table 3's `min_length = max_length = seedlen`:
    /// one byte short, one byte long and empty are refused, exactly
    /// `seedlen` is accepted, on instantiate and reseed.
    fn assert_no_df_seedlen_enforced<F: CipherFactory>(seedlen: usize) {
        crate::test_support::start_module();
        let material = [0x5au8; 49];
        let mut d = CtrDrbg::<F>::new();
        for len in [0, seedlen - 1, seedlen + 1] {
            assert_eq!(
                d.instantiate_no_df_internal(&material[..len]),
                Err(Error::InvalidInput)
            );
            assert!(!d.instantiated);
        }
        assert_eq!(d.instantiate_no_df_internal(&material[..seedlen]), Ok(()));
        for len in [0, seedlen - 1, seedlen + 1] {
            assert_eq!(
                d.reseed_no_df(&material[..len]),
                Err(DrbgError::InvalidSeedLength)
            );
        }
        assert_eq!(d.reseed_no_df(&material[..seedlen]), Ok(()));
    }

    #[test]
    fn ctr_drbg_no_df_requires_exactly_seedlen() {
        assert_no_df_seedlen_enforced::<Aes128Factory>(32);
        assert_no_df_seedlen_enforced::<Aes192Factory>(40);
        assert_no_df_seedlen_enforced::<Aes256Factory>(48);
    }

    #[test]
    fn rbg_error_mapping_is_total() {
        assert_eq!(
            rbg_error(DrbgError::Uninstantiated),
            RbgError::Uninstantiated
        );
        assert_eq!(
            rbg_error(DrbgError::ReseedRequired),
            RbgError::ReseedRequired
        );
        assert_eq!(
            rbg_error(DrbgError::RequestTooLong),
            RbgError::RequestTooLong
        );
        assert_eq!(
            rbg_error(DrbgError::Module(Error::Rbg(RbgError::Busy))),
            RbgError::Busy
        );
        assert_eq!(
            rbg_error(DrbgError::Module(Error::InvalidInput)),
            RbgError::NotOperational
        );
        assert_eq!(rbg_error(DrbgError::InputTooLong), RbgError::RequestTooLong);
        assert_eq!(
            rbg_error(DrbgError::InvalidSeedLength),
            RbgError::RequestTooLong
        );
        assert_eq!(
            rbg_error(DrbgError::EntropyInputTooShort),
            RbgError::RequestTooLong
        );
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
        ($ty:ty, $rbg:ident, $inst:ident, $limits:ident, $bits:expr) => {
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
                c.generate_df(None, &mut out_c).unwrap();
                assert!(out_a.iter().any(|&x| x != 0));
                assert_eq!(out_a, out_b);
                assert_eq!(out_a, out_c);
                assert_eq!(a.strength_bits(), $bits);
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
                drbg.generate_df(None, &mut out).unwrap();
                assert!(out.iter().any(|&x| x != 0));
                seam::clear_all();
            }

            #[test]
            fn $limits() {
                let _serial = seeded_module();
                let max_p = <$ty>::MAX_MODULE_PERSONALIZATION;
                let max_a = <$ty>::MAX_MODULE_ADDITIONAL_INPUT;
                assert_eq!(max_p, 144);
                assert_eq!(max_a, 160);
                let long = [0x11u8; 256];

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
        CtrDrbgAes128,
        rbg_trait_ctr_aes128,
        instantiate_from_module_ctr_aes128,
        input_limits_ctr_aes128,
        128
    );
    module_seeding_tests!(
        CtrDrbgAes192,
        rbg_trait_ctr_aes192,
        instantiate_from_module_ctr_aes192,
        input_limits_ctr_aes192,
        192
    );
    module_seeding_tests!(
        CtrDrbgAes256,
        rbg_trait_ctr_aes256,
        instantiate_from_module_ctr_aes256,
        input_limits_ctr_aes256,
        256
    );

    type Body = fn(&mut CtrDrbgAes256, Option<&[u8]>, &mut [u8]) -> Result<(), DrbgError>;

    /// Both generate bodies, by name.
    const BODIES: [(&str, Body); 2] = [
        ("df", CtrDrbgAes256::generate_df),
        ("no df", CtrDrbgAes256::generate_no_df),
    ];

    #[test]
    fn auto_reseed_at_interval() {
        let _serial = seeded_module();
        let mut drbg = CtrDrbgAes256::new();
        drbg.instantiate_from_module(b"").unwrap();
        let mut out = [0u8; 32];
        for (name, body) in BODIES {
            drbg.set_reseed_counter(RESEED_INTERVAL);
            let before = seam::draw_count();
            body(&mut drbg, None, &mut out).unwrap();
            assert_eq!(drbg.reseed_counter, 2, "{name}");
            assert_eq!(seam::draw_count(), before + 1, "{name}");
        }

        // Control: a caller-seeded instance at the same count does not
        // reseed, through either body.
        let mut caller = CtrDrbgAes256::new();
        caller
            .instantiate_df_internal(&[0x11; 32], &[0x22; 16], b"")
            .unwrap();
        for (name, body) in BODIES {
            caller.set_reseed_counter(RESEED_INTERVAL);
            let before = seam::draw_count();
            body(&mut caller, None, &mut out).unwrap();
            assert_eq!(caller.reseed_counter, RESEED_INTERVAL + 1, "{name}");
            assert_eq!(seam::draw_count(), before, "{name}");
        }
        seam::clear_all();
    }

    /// `body` admits a caller-seeded instance at the reseed interval and
    /// refuses it one past with `ReseedRequired`, leaving no output in the
    /// caller's buffer.
    fn assert_reseed_bound(name: &str, body: Body) {
        let _serial = seeded_module();
        let mut caller = CtrDrbgAes256::new();
        caller
            .instantiate_df_internal(&[0x11; 32], &[0x22; 16], b"")
            .unwrap();
        let mut out = [0xa5u8; 32];

        caller.set_reseed_counter(RESEED_INTERVAL);
        assert_eq!(body(&mut caller, None, &mut out), Ok(()), "{name}");
        assert_eq!(caller.reseed_counter, RESEED_INTERVAL + 1, "{name}");
        out = [0xa5u8; 32];
        assert_eq!(
            body(&mut caller, None, &mut out),
            Err(DrbgError::ReseedRequired),
            "{name}"
        );
        assert_eq!(out, [0u8; 32], "{name}");
        seam::clear_all();
    }

    #[test]
    fn generate_df_reseed_bound() {
        assert_reseed_bound("df", CtrDrbgAes256::generate_df);
    }

    #[test]
    fn generate_no_df_reseed_bound() {
        assert_reseed_bound("no df", CtrDrbgAes256::generate_no_df);
    }
}
