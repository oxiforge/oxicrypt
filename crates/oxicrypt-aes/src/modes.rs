//! AES modes of operation: ECB, CBC, CTR, GCM.
//!
//! # Scope
//!
//! Implements four modes over the raw AES block cipher
//! from [`crate::block`]:
//!
//!   * **ECB** — SP 800-38A §6.1. Encrypt / decrypt whole-block
//!     messages with no chaining. It is not a service: its functions are
//!     testing interfaces.
//!   * **CBC** — SP 800-38A §6.2. Requires a 16-byte IV, which the
//!     caller makes unpredictable to an adversary before the message is
//!     encrypted (SP 800-38A Appendix C), and a block-aligned plaintext
//!     (no padding mode baked in here).
//!   * **CTR** — SP 800-38A §6.5. Uses a 16-byte initial counter
//!     block and increments the whole 128-bit counter block as one
//!     big-endian integer (SP 800-38A Appendix B), unlike GCM, which
//!     increments only the low 32 bits (`inc32`).
//!   * **GCM** — SP 800-38D. 96-bit IV and 128-bit tag only; longer
//!     IV forms and shorter tags are not implemented.
//!
//! Each public mode function takes the key type bound to its mode and
//! is gated on that mode's service for the key's size; it then calls an
//! ungated core, parameterised over [`BlockCipher`], which the power-up
//! self-tests call directly, except that the ECB ones run the block
//! cipher itself. The same core runs over AES-128, AES-192
//! and AES-256.
//!
//! # Testing interfaces
//!
//! `ecb_encrypt` and `ecb_decrypt`, for the ACVP tests and the
//! benchmarks, and `ghash_mul_portable_internal`, for the constant-time
//! harness, exist only with the `testing-interfaces` feature. Without the
//! feature none of the three compiles, and each block below is a
//! `compile_fail` test; with the feature on, each is an ordinary doctest:
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! fn encrypt(key: &oxicrypt_aes::EcbKey, out: &mut [u8; 16]) {
//!     let _ = oxicrypt_aes::ecb_encrypt(key, &[0; 16], out);
//! }
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! fn decrypt(key: &oxicrypt_aes::EcbKey, out: &mut [u8; 16]) {
//!     let _ = oxicrypt_aes::ecb_decrypt(key, &[0; 16], out);
//! }
//! ```
//!
#![cfg_attr(not(feature = "testing-interfaces"), doc = "```compile_fail,E0425")]
#![cfg_attr(feature = "testing-interfaces", doc = "```")]
//! let _ = oxicrypt_aes::modes::ghash_mul_portable_internal(&mut [0; 16], &[0; 16]);
//! ```

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::manual_is_multiple_of,
    clippy::needless_range_loop,
    clippy::many_single_char_names
)]

#[cfg(any(test, feature = "testing-interfaces"))]
use oxicrypt_module::require_self_test_started;
use oxicrypt_module::{
    Acceleration, Error, Rbg, RbgError, SelfTestStarted, acceleration, ct_eq, require_allowed,
    require_operational, require_operational_for_output, require_self_test_started_token,
};
use oxicrypt_zeroize::{Zeroizing, zeroize};

use core::sync::atomic::{AtomicU64, Ordering};

use crate::observe;
use crate::wipe::{WipedBlock, WipedBuffer, wipe_gcm_iv};

#[cfg(any(test, feature = "testing-interfaces"))]
use crate::block::ECB_SERVICES;
use crate::block::{
    BLOCK_SIZE, CBC_SERVICES, CTR_SERVICES, EcbKey, GCM_SERVICES, KeySchedule, KeySize,
};

/// Minimal block-cipher primitive used by mode code.
///
/// Its methods are the per-block path for a mode function that checked
/// the module state once at its own entry point and holds the proof.
/// Each method checks the module state again on entry, so a proof held
/// across a transition to the error state drives no further blocks.
#[doc(hidden)]
pub trait BlockCipher {
    /// Block size in bytes. Always 16 for AES.
    const BLOCK_SIZE: usize = BLOCK_SIZE;
    /// Encrypt a 16-byte block in place.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call: in
    /// `Operational`, or in `SelfTest` on the thread running the power-up
    /// self-tests.
    #[doc(hidden)]
    fn encrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error>;
    /// Decrypt a 16-byte block in place.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless
    /// [`oxicrypt_module::require_self_test_started`] admits the call.
    #[doc(hidden)]
    fn decrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error>;
}

impl BlockCipher for KeySchedule {
    fn encrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        Self::encrypt_block_with(self, started, block)
    }
    fn decrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        Self::decrypt_block_with(self, started, block)
    }
}

impl BlockCipher for EcbKey {
    fn encrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        self.schedule.encrypt_block_with(started, block)
    }
    fn decrypt_block_with(
        &self,
        started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        self.schedule.decrypt_block_with(started, block)
    }
}

/// An AES key bound to CBC (SP 800-38A §6.2).
///
/// Moving a key after [`CbcKey::set_key`] may leave a copy of its schedule
/// at the old address, which nothing zeroizes. Set the key where it will
/// stay.
///
/// A key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::CbcKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::CbcKey::new();
/// let k2 = &k;
/// ```
pub struct CbcKey {
    pub(crate) schedule: KeySchedule,
}

impl CbcKey {
    /// An empty key: it holds no key bytes, and [`cbc_encrypt`] and
    /// [`cbc_decrypt`] refuse it with [`Error::InvalidInput`] until
    /// [`CbcKey::set_key`] succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schedule: KeySchedule::new(),
        }
    }

    /// Sets a key of 16, 24 or 32 bytes, expanding its schedule where this
    /// value lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set. After them the old schedule is zeroized before the new one is
    /// expanded.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16, 24 or 32
    /// bytes, and [`Error::AlgorithmRestricted`] when the active profile
    /// does not permit AES-CBC at that key size. The module state is read
    /// again after the expansion: if the module has failed, the key is left
    /// empty and [`Error::NotOperational`] is returned.
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), Error> {
        self.schedule.set_for(key, CBC_SERVICES)
    }
}

impl Default for CbcKey {
    fn default() -> Self {
        Self::new()
    }
}

/// An AES key bound to CTR (SP 800-38A §6.5).
///
/// Moving a key after [`CtrKey::set_key`] may leave a copy of its schedule
/// at the old address, which nothing zeroizes. Set the key where it will
/// stay.
///
/// A key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::CtrKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::CtrKey::new();
/// let k2 = &k;
/// ```
pub struct CtrKey {
    pub(crate) schedule: KeySchedule,
}

impl CtrKey {
    /// An empty key: it holds no key bytes, and [`ctr`] refuses it with
    /// [`Error::InvalidInput`] until [`CtrKey::set_key`] succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schedule: KeySchedule::new(),
        }
    }

    /// Sets a key of 16, 24 or 32 bytes, expanding its schedule where this
    /// value lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set. After them the old schedule is zeroized before the new one is
    /// expanded.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16, 24 or 32
    /// bytes, and [`Error::AlgorithmRestricted`] when the active profile
    /// does not permit AES-CTR at that key size. The module state is read
    /// again after the expansion: if the module has failed, the key is left
    /// empty and [`Error::NotOperational`] is returned.
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), Error> {
        self.schedule.set_for(key, CTR_SERVICES)
    }
}

impl Default for CtrKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The number of encryptions SP 800-38D §8.3 permits under one key whose
/// IVs are generated by the RBG-based construction of §8.2.2.
const GCM_INVOCATION_LIMIT: u64 = 1 << 32;

/// An AES key bound to GCM (SP 800-38D).
///
/// The key counts its encryptions. [`gcm_encrypt`] reserves one invocation
/// before it draws an IV and returns [`ModeError::Module`] carrying
/// [`Error::KeyExhausted`] once the count has reached the key's limit, 2^32
/// (SP 800-38D §8.3) or the share set by [`GcmKey::set_key_with_limit`]. The
/// reservation is not released when the IV draw fails, and [`gcm_decrypt`]
/// does not count.
///
/// The limit applies to the key bytes, which the module sees only within
/// one instance. An operator who uses the same key in several processes or
/// across a restart sums their counts ([`GcmKey::invocations`],
/// [`GcmKey::set_key_with_count`]) and establishes a new key before the sum
/// reaches 2^32, or gives each instance a share with
/// [`GcmKey::set_key_with_limit`] whose sum is at most 2^32. The same key
/// bytes must never be set as a key of another mode.
///
/// Moving a key after it is set may leave a copy of its schedule at the old
/// address, which nothing zeroizes. Set the key where it will stay.
///
/// A key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::GcmKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::GcmKey::new();
/// let k2 = &k;
/// ```
pub struct GcmKey {
    pub(crate) schedule: KeySchedule,
    pub(crate) invocations: AtomicU64,
    pub(crate) limit: u64,
}

impl GcmKey {
    /// An empty key: it holds no key bytes, and [`gcm_encrypt`] and
    /// [`gcm_decrypt`] refuse it with [`Error::InvalidInput`] until one of
    /// the setters succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schedule: KeySchedule::new(),
            invocations: AtomicU64::new(0),
            limit: 0,
        }
    }

    /// Sets a key of 16, 24 or 32 bytes, with a count of 0 and a limit of
    /// 2^32 encryptions, expanding its schedule where this value lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set, with its count and limit as they were. After them the old
    /// schedule is zeroized before the new one is expanded.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16, 24 or 32
    /// bytes, and [`Error::AlgorithmRestricted`] when the active profile
    /// does not permit AES-GCM at that key size. The module state is read
    /// again after the expansion: if the module has failed, the key is left
    /// empty and [`Error::NotOperational`] is returned.
    pub fn set_key(&mut self, key: &[u8]) -> Result<(), Error> {
        self.set(key, 0, GCM_INVOCATION_LIMIT)
    }

    /// Sets a key as [`GcmKey::set_key`] does, with its count starting at
    /// `used`: the encryptions an earlier instance of the same key bytes
    /// performed, as read from [`GcmKey::invocations`].
    ///
    /// # Errors
    ///
    /// Those of [`GcmKey::set_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`] for the length of
    /// `key` and [`Error::AlgorithmRestricted`]. The last check before the
    /// key is changed returns [`Error::InvalidInput`] when `used` is above
    /// 2^32. A module that fails during the expansion leaves the key empty
    /// and returns [`Error::NotOperational`].
    pub fn set_key_with_count(&mut self, key: &[u8], used: u64) -> Result<(), Error> {
        self.set(key, used, GCM_INVOCATION_LIMIT)
    }

    /// Sets a key as [`GcmKey::set_key`] does, with a count of 0 and a
    /// limit of `limit` encryptions: this instance's share of the 2^32
    /// permitted under the key bytes.
    ///
    /// # Errors
    ///
    /// Those of [`GcmKey::set_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`] for the length of
    /// `key` and [`Error::AlgorithmRestricted`]. The last check before the
    /// key is changed returns [`Error::InvalidInput`] when `limit` is 0 or
    /// above 2^32. A module that fails during the expansion leaves the key
    /// empty and returns [`Error::NotOperational`].
    pub fn set_key_with_limit(&mut self, key: &[u8], limit: u64) -> Result<(), Error> {
        self.set(key, 0, limit)
    }

    /// The number of encryptions reserved under this key, including any
    /// preloaded by [`GcmKey::set_key_with_count`]; 0 when no key is set.
    pub fn invocations(&self) -> u64 {
        self.invocations.load(Ordering::Relaxed)
    }

    /// The body of every setter.
    fn set(&mut self, key: &[u8], used: u64, limit: u64) -> Result<(), Error> {
        let size = KeySize::admit(key.len(), GCM_SERVICES)?;
        if used > GCM_INVOCATION_LIMIT || limit == 0 || limit > GCM_INVOCATION_LIMIT {
            return Err(Error::InvalidInput);
        }
        self.invocations = AtomicU64::new(0);
        self.limit = 0;
        self.schedule
            .set(key, size, require_operational_for_output)?;
        self.invocations = AtomicU64::new(used);
        self.limit = limit;
        Ok(())
    }

    /// Reserves one invocation, or refuses once the count has reached the
    /// limit. The compare-and-swap makes the check and the increment one
    /// step, so concurrent callers can never reserve past the limit.
    fn reserve_invocation(&self) -> Result<(), ModeError> {
        // The count guards no other memory, so the atomicity of the
        // read-modify-write is all the ordering it needs.
        let mut used = self.invocations.load(Ordering::Relaxed);
        loop {
            if used >= self.limit {
                return Err(ModeError::Module(Error::KeyExhausted));
            }
            match self.invocations.compare_exchange_weak(
                used,
                used + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => used = current,
            }
        }
    }
}

impl Default for GcmKey {
    fn default() -> Self {
        Self::new()
    }
}

/// Errors returned by mode APIs.
///
/// The enum is non-exhaustive: a caller outside this crate matches it with
/// a wildcard arm, which a variant added in a later release reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModeError {
    /// ECB/CBC: the input length is not a multiple of the block size, or
    /// the output length differs from the input length.
    NotBlockAligned,
    /// GCM: IV length is not 12 bytes (only the 96-bit IV form is
    /// implemented).
    InvalidIvLength,
    /// GCM/CCM: the authentication tag did not verify, that of a TLS record
    /// included; for a CCM decryption also a nonce outside 7 to 13 bytes or
    /// a ciphertext too long for its nonce. CMAC: the MAC did not verify.
    /// KW/KWP: the integrity check value did not verify.
    TagMismatch,
    /// A length that does not fit the call, for one of these causes:
    ///
    /// - the output buffer is not the length the function writes (CTR, GCM,
    ///   CCM, KW, XTS, a KWP unwrap or a CMAC) or is shorter than that (a
    ///   KWP wrap or a TLS record);
    /// - the KW input is under its minimum (16 bytes to wrap, 24 to unwrap)
    ///   or not a multiple of 8 bytes, the KWP ciphertext is under 16 bytes
    ///   or not a multiple of 8, or the KWP plaintext is empty (SP 800-38F
    ///   §5.3.1 Table 1);
    /// - the XTS input is not as long as the key's data unit;
    /// - a TLS record is shorter than its 5-byte header, or its length field
    ///   disagrees with the record or is under the minimum (17 in TLS 1.3,
    ///   24 in TLS 1.2).
    LengthMismatch,
    /// CCM: nonce length is outside the SP 800-38C range (7..=13).
    InvalidNonceLength,
    /// CCM/CMAC: the tag or MAC buffer's length is not the one the key was
    /// set for.
    InvalidTagLength,
    /// An input of a length the mode does not process, for one of these
    /// causes:
    ///
    /// - the input is longer than its mode permits (a GCM text over
    ///   2^36 − 32 bytes (SP 800-38D §5.2.1.1), a CCM plaintext of
    ///   2^(8 × (15 − n)) bytes or more under an n-byte nonce (SP 800-38C
    ///   Appendix A.1), a KW plaintext of 2^54 semiblocks of 8 bytes or
    ///   more, a KW ciphertext over 2^54 semiblocks, a KWP plaintext over
    ///   2^32 − 8 bytes or with a wrapped length the platform cannot hold,
    ///   or a KWP ciphertext over 2^32 bytes (SP 800-38F §5.3.1 Table 1));
    /// - the ECB or CBC input is empty (SP 800-38A Appendix A);
    /// - the content and padding of a TLS record are over 2^14 bytes
    ///   together, or the length field of a record to open is over its
    ///   limit (2^14 + 17 in TLS 1.3, 2^14 + 24 in TLS 1.2) (RFC 8446 §5.4,
    ///   RFC 5246 §6.2.1).
    InvalidPayloadLength,
    /// GCM: associated data is longer than 2^61 − 1 bytes (SP 800-38D
    /// §5.2.1.1). No CCM function returns it: CCM's limit,
    /// [`CCM_MAX_AAD_LEN`](crate::ccm::CCM_MAX_AAD_LEN), is above the
    /// length of any slice.
    InvalidAadLength,
    /// The random bit generator produced no output; its own error is
    /// carried unchanged.
    Rbg(RbgError),
    /// The random bit generator's security strength is below the 96 bits
    /// the GCM IV requires.
    RbgTooWeak,
    /// The module refused the operation, for example
    /// [`Error::NotOperational`] once it has entered the error state.
    Module(Error),
}

impl From<Error> for ModeError {
    fn from(e: Error) -> Self {
        Self::Module(e)
    }
}

/// One value of every [`ModeError`] variant, in declaration order, the
/// payload variants carrying [`RbgError::Busy`] and [`Error::InvalidInput`].
///
/// The successor of each value is an exhaustive `match` inside this crate,
/// so a variant added to the enum does not compile until that match has an
/// arm for it. The compiler does not check that an arm yields the variant,
/// and one that no arm yields is missing from the iterator. A crate that
/// maps the non-exhaustive enum iterates this to check each variant yielded.
#[doc(hidden)]
pub fn mode_error_variants() -> impl Iterator<Item = ModeError> {
    core::iter::successors(Some(ModeError::NotBlockAligned), |e| match e {
        ModeError::NotBlockAligned => Some(ModeError::InvalidIvLength),
        ModeError::InvalidIvLength => Some(ModeError::TagMismatch),
        ModeError::TagMismatch => Some(ModeError::LengthMismatch),
        ModeError::LengthMismatch => Some(ModeError::InvalidNonceLength),
        ModeError::InvalidNonceLength => Some(ModeError::InvalidTagLength),
        ModeError::InvalidTagLength => Some(ModeError::InvalidPayloadLength),
        ModeError::InvalidPayloadLength => Some(ModeError::InvalidAadLength),
        ModeError::InvalidAadLength => Some(ModeError::Rbg(RbgError::Busy)),
        ModeError::Rbg(_) => Some(ModeError::RbgTooWeak),
        ModeError::RbgTooWeak => Some(ModeError::Module(Error::InvalidInput)),
        ModeError::Module(_) => None,
    })
}

impl core::fmt::Display for ModeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotBlockAligned => write!(
                f,
                "input length is not a multiple of 16 bytes (AES block size); \
                 pad or use a streaming mode (CTR/GCM/CCM)"
            ),
            Self::InvalidIvLength => write!(
                f,
                "GCM IV must be exactly 12 bytes (96 bits); \
                 pass a 12-byte nonce"
            ),
            Self::TagMismatch => write!(
                f,
                "authentication tag did not verify; \
                 the ciphertext or AAD was modified, or the key/nonce is wrong"
            ),
            Self::LengthMismatch => write!(
                f,
                "the output buffer is not the length the function writes (CTR, GCM, \
                 CCM, KW, XTS, a KWP unwrap or a CMAC) or is shorter than that (a \
                 KWP wrap or a TLS record): pass an output buffer of the length \
                 the function documents; \
                 the KW input is under its minimum (16 bytes to wrap, 24 to unwrap) \
                 or not a multiple of 8 bytes, the KWP ciphertext is under 16 bytes \
                 or not a multiple of 8, or the KWP plaintext is empty: pass an \
                 input of a permitted length, or wrap with KWP, which takes a \
                 plaintext of 1 byte or more; \
                 the XTS input is not as long as the key's data unit: pass one \
                 whole data unit, or set the key for another data unit length; \
                 a TLS record is shorter than its 5-byte header, or its length field \
                 disagrees with the record or is under the minimum (17 in TLS 1.3, \
                 24 in TLS 1.2): pass one whole record with its header, or reject \
                 the record received"
            ),
            Self::InvalidNonceLength => write!(
                f,
                "CCM nonce must be 7..=13 bytes (SP 800-38C Appendix A.1); \
                 pass a nonce in that range"
            ),
            Self::InvalidTagLength => write!(
                f,
                "CCM tag buffer length must equal the key's tag length; \
                 pass a tag buffer of the length the key was built with"
            ),
            Self::InvalidPayloadLength => write!(
                f,
                "the input is longer than its mode permits (a GCM text over \
                 2^36 - 32 bytes, a CCM plaintext of 2^(8 * (15 - n)) bytes or more \
                 under an n-byte nonce, a KW plaintext of 2^54 semiblocks of 8 \
                 bytes or more, a KW ciphertext over 2^54 semiblocks, a KWP \
                 plaintext over 2^32 - 8 bytes or with a wrapped length the \
                 platform cannot hold, or a KWP ciphertext over 2^32 bytes): split \
                 the data before encrypting it, or give CCM a shorter nonce; \
                 the ECB or CBC input is empty: pass at least one 16-byte block; \
                 the content and padding of a TLS record are over 2^14 bytes \
                 together, or the length field of a record to open is over its \
                 limit (2^14 + 17 in TLS 1.3, 2^14 + 24 in TLS 1.2): seal the \
                 content in several records, use less padding, or reject the record \
                 received"
            ),
            Self::InvalidAadLength => write!(
                f,
                "associated data exceeds the mode's maximum \
                 (CCM: 2^64 - 2^16 - 1 bytes; GCM: 2^61 - 1 bytes); \
                 reduce the AAD length"
            ),
            Self::Rbg(e) => write!(f, "the random bit generator produced no output: {e}"),
            Self::RbgTooWeak => write!(
                f,
                "random bit generator strength is below the 96 bits the GCM IV \
                 requires; pass one of the module's DRBGs"
            ),
            Self::Module(e) => write!(f, "the module refused the operation: {e}"),
        }
    }
}

/// The final state check of a mode function, on the `result` of its
/// computation: the module state is read again before an output or a
/// verdict is released (ISO/IEC 19790 §7.3.3).
///
/// On a module that has failed, `clear` zeroizes the output and
/// [`Error::NotOperational`] replaces a [`ModeError::TagMismatch`] as it
/// does a success. Any other error ended the call before it had a verdict,
/// and is returned as it is.
pub(crate) fn release<T>(
    result: Result<T, ModeError>,
    clear: impl FnOnce(),
) -> Result<T, ModeError> {
    if !matches!(result, Ok(_) | Err(ModeError::TagMismatch)) {
        return result;
    }
    observe::computed();
    if let Err(e) = require_operational_for_output() {
        clear();
        return Err(e.into());
    }
    result
}

/// The error of a block refused with `e` after `written` bytes of `output`
/// were written: `output` is zeroized, or left as it was when nothing had
/// been written to it.
pub(crate) fn refused_block(e: Error, written: usize, output: &mut [u8]) -> ModeError {
    if written != 0 {
        zeroize(output);
    }
    e.into()
}

/// ECB-encrypt `input` into `output`. Both buffers must have the
/// same length and that length must be a non-zero multiple of 16.
///
/// Not a service of the module: available only with the
/// `testing-interfaces` feature, for the ACVP tests and the benchmarks.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, [`Error::InvalidInput`] when no key
/// is set, or [`Error::AlgorithmRestricted`] when the active profile does
/// not permit AES-ECB at the key's size, which [`EcbKey::set_key`] does not
/// check; [`ModeError::InvalidPayloadLength`] when `input` is empty; and
/// [`ModeError::NotBlockAligned`] when the lengths differ or are not a
/// multiple of 16. These errors leave `output` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `output` is then zeroized, or left as it was when no block
/// had been written.
#[cfg(any(test, feature = "testing-interfaces"))]
pub fn ecb_encrypt(key: &EcbKey, input: &[u8], output: &mut [u8]) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(ECB_SERVICES)?)?;
    let result = ecb_encrypt_core(&key.schedule, input, output);
    release(result, || zeroize(output))
}

/// [`ecb_encrypt`] without the gates, over any block cipher, so that a
/// test can run it over one that fails.
#[cfg(any(test, feature = "testing-interfaces"))]
pub(crate) fn ecb_encrypt_core<B: BlockCipher>(
    cipher: &B,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if input.is_empty() {
        return Err(ModeError::InvalidPayloadLength);
    }
    if input.len() != output.len() || input.len() % BLOCK_SIZE != 0 {
        return Err(ModeError::NotBlockAligned);
    }
    let mut blk = WipedBlock::new(WipedBuffer::EcbBlock);
    let mut i = 0;
    while i < input.len() {
        blk.bytes.copy_from_slice(&input[i..i + 16]);
        cipher
            .encrypt_block_with(started, &mut blk.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        output[i..i + 16].copy_from_slice(&blk.bytes);
        i += 16;
    }
    Ok(())
}

/// ECB-decrypt `input` into `output`, under the length rules of
/// [`ecb_encrypt`].
///
/// Not a service of the module: available only with the
/// `testing-interfaces` feature, for the ACVP tests.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, [`Error::InvalidInput`] when no key
/// is set, or [`Error::AlgorithmRestricted`] when the active profile does
/// not permit AES-ECB at the key's size, which [`EcbKey::set_key`] does not
/// check; [`ModeError::InvalidPayloadLength`] when `input` is empty; and
/// [`ModeError::NotBlockAligned`] when the lengths differ or are not a
/// multiple of 16. These errors leave `output` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `output` is then zeroized, or left as it was when no block
/// had been written.
#[cfg(any(test, feature = "testing-interfaces"))]
pub fn ecb_decrypt(key: &EcbKey, input: &[u8], output: &mut [u8]) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(ECB_SERVICES)?)?;
    let result = ecb_decrypt_core(&key.schedule, input, output);
    release(result, || zeroize(output))
}

/// [`ecb_decrypt`] without the gates, over any block cipher, so that a
/// test can run it over one that fails.
#[cfg(any(test, feature = "testing-interfaces"))]
pub(crate) fn ecb_decrypt_core<B: BlockCipher>(
    cipher: &B,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if input.is_empty() {
        return Err(ModeError::InvalidPayloadLength);
    }
    if input.len() != output.len() || input.len() % BLOCK_SIZE != 0 {
        return Err(ModeError::NotBlockAligned);
    }
    let mut blk = WipedBlock::new(WipedBuffer::EcbBlock);
    let mut i = 0;
    while i < input.len() {
        blk.bytes.copy_from_slice(&input[i..i + 16]);
        cipher
            .decrypt_block_with(started, &mut blk.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        output[i..i + 16].copy_from_slice(&blk.bytes);
        i += 16;
    }
    Ok(())
}

/// The CBC plaintext and ciphertext length check (SP 800-38A §5.2). Not a
/// service of the module: it reads a length and no key, for the CBC
/// functions and the C interface.
///
/// # Errors
///
/// In this order: [`ModeError::InvalidPayloadLength`] for a `text_len` of
/// 0, and [`ModeError::NotBlockAligned`] for one that is not a multiple of
/// 16.
#[doc(hidden)]
pub fn check_cbc_len(text_len: usize) -> Result<(), ModeError> {
    if text_len == 0 {
        return Err(ModeError::InvalidPayloadLength);
    }
    if text_len % BLOCK_SIZE != 0 {
        return Err(ModeError::NotBlockAligned);
    }
    Ok(())
}

/// CBC-encrypt `plaintext` into `ciphertext_out` with a 16-byte IV.
/// Lengths must match and be a non-zero multiple of 16. No padding is
/// applied.
///
/// The IV must be unpredictable to an adversary before the message is
/// encrypted (SP 800-38A Appendix C). Choosing it so is the caller's
/// duty: this function encrypts under whatever IV it is given.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; [`ModeError::InvalidPayloadLength`] when `plaintext` is
/// empty; and [`ModeError::NotBlockAligned`] when the lengths differ or are
/// not a multiple of 16. These errors leave `ciphertext_out` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `ciphertext_out` is then zeroized, or left as it was when
/// no block had been written.
pub fn cbc_encrypt(
    key: &CbcKey,
    iv: &[u8; 16],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(CBC_SERVICES)?)?;
    let result = cbc_encrypt_core(&key.schedule, iv, plaintext, ciphertext_out);
    release(result, || zeroize(ciphertext_out))
}

/// [`cbc_encrypt`] without the service gates, for the power-up self-tests.
pub(crate) fn cbc_encrypt_core<B: BlockCipher>(
    cipher: &B,
    iv: &[u8; 16],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    check_cbc_len(input.len())?;
    if input.len() != output.len() {
        return Err(ModeError::NotBlockAligned);
    }
    let mut prev = *iv;
    let mut blk = WipedBlock::new(WipedBuffer::CbcBlock);
    let mut i = 0;
    while i < input.len() {
        for j in 0..16 {
            blk.bytes[j] = input[i + j] ^ prev[j];
        }
        cipher
            .encrypt_block_with(started, &mut blk.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        output[i..i + 16].copy_from_slice(&blk.bytes);
        prev = blk.bytes;
        i += 16;
    }
    Ok(())
}

/// CBC-decrypt `ciphertext` into `plaintext_out`, under the length rules
/// of [`cbc_encrypt`].
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; [`ModeError::InvalidPayloadLength`] when `ciphertext` is
/// empty; and [`ModeError::NotBlockAligned`] when the lengths differ or are
/// not a multiple of 16. These errors leave `plaintext_out` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `plaintext_out` is then zeroized, or left as it was when
/// no block had been written.
pub fn cbc_decrypt(
    key: &CbcKey,
    iv: &[u8; 16],
    ciphertext: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(CBC_SERVICES)?)?;
    let result = cbc_decrypt_core(&key.schedule, iv, ciphertext, plaintext_out);
    release(result, || zeroize(plaintext_out))
}

/// [`cbc_decrypt`] without the service gates, for the power-up self-tests.
pub(crate) fn cbc_decrypt_core<B: BlockCipher>(
    cipher: &B,
    iv: &[u8; 16],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    check_cbc_len(input.len())?;
    if input.len() != output.len() {
        return Err(ModeError::NotBlockAligned);
    }
    let mut prev = *iv;
    let mut blk = WipedBlock::new(WipedBuffer::CbcBlock);
    let mut i = 0;
    while i < input.len() {
        blk.bytes.copy_from_slice(&input[i..i + 16]);
        let cipher_in = blk.bytes;
        cipher
            .decrypt_block_with(started, &mut blk.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        for j in 0..16 {
            blk.bytes[j] ^= prev[j];
        }
        output[i..i + 16].copy_from_slice(&blk.bytes);
        prev = cipher_in;
        i += 16;
    }
    Ok(())
}

/// Increment a 16-byte counter block by treating the final 4 bytes
/// as a big-endian counter. Matches the GCM convention.
#[inline]
fn inc32(ctr: &mut [u8; 16]) {
    let mut c = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]);
    c = c.wrapping_add(1);
    let b = c.to_be_bytes();
    ctr[12] = b[0];
    ctr[13] = b[1];
    ctr[14] = b[2];
    ctr[15] = b[3];
}

/// CTR encrypt/decrypt (the same operation) using `counter` as the
/// initial counter block (SP 800-38A §6.5).
///
/// Each successive counter block is the previous one plus one, the whole
/// 128-bit block taken as one big-endian integer, so a carry out of any
/// byte propagates into the next (SP 800-38A Appendix B.1, incrementing
/// all 128 bits).
/// GCM differs: its `inc32` increments only the low 32 bits.
///
/// The counter blocks must be distinct across every message encrypted
/// under one key (SP 800-38A Appendix B). Choosing initial counter
/// blocks whose ranges do not overlap is the caller's duty.
///
/// `output` must be exactly `input.len()` bytes.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; and [`ModeError::LengthMismatch`] when `output` is shorter or
/// longer than `input`. These errors leave `output` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `output` is then zeroized, or left as it was when no block
/// had been written.
pub fn ctr(
    key: &CtrKey,
    counter: &[u8; 16],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(CTR_SERVICES)?)?;
    let result = ctr_core(&key.schedule, counter, input, output);
    release(result, || zeroize(output))
}

/// [`ctr`] without the service gates, for the power-up self-tests.
pub(crate) fn ctr_core<B: BlockCipher>(
    cipher: &B,
    counter: &[u8; 16],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if input.len() != output.len() {
        return Err(ModeError::LengthMismatch);
    }
    let mut ctr = WipedBlock::new(WipedBuffer::CtrCounter);
    let mut ks = WipedBlock::new(WipedBuffer::CtrKeystream);
    ctr.bytes = *counter;
    let mut i = 0;
    while i < input.len() {
        ks.bytes = ctr.bytes;
        cipher
            .encrypt_block_with(started, &mut ks.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        let take = core::cmp::min(16, input.len() - i);
        for j in 0..take {
            output[i + j] = input[i + j] ^ ks.bytes[j];
        }
        inc128_for_ctr(&mut ctr.bytes);
        i += 16;
    }
    Ok(())
}

/// Full 128-bit big-endian increment (SP 800-38A Appendix B.1). The
/// Appendix F.5 vectors never carry out of the low 32 bits, so they do
/// not distinguish this from GCM's [`inc32`].
fn inc128_for_ctr(ctr: &mut [u8; 16]) {
    let mut carry: u16 = 1;
    let mut i = 16;
    while i > 0 {
        i -= 1;
        let s = u16::from(ctr[i]) + carry;
        ctr[i] = (s & 0xff) as u8;
        carry = s >> 8;
        if carry == 0 {
            break;
        }
    }
}

/// GHASH multiplication in GF(2^128) with polynomial
/// `x^128 + x^7 + x^2 + x + 1` (SP 800-38D §6.3 Algorithm 1): `x`
/// becomes `x · h`.
///
/// Blocks are read in the GCM bit order, in which bit 0 of byte 0 is the
/// coefficient of `1`. This is the portable implementation, to which the
/// tests compare the accelerated ones that [`gf_mul`] runs.
///
/// H and the accumulator are secret (SP 800-38D §5.3), so each
/// conditional step of Algorithm 1, the XOR of V into Z on a bit of `x`
/// and the XOR of R into V on the bit shifted out of V, is applied under
/// a mask of all ones or all zeros taken from that bit rather than under
/// a branch. Both masks pass through [`core::hint::black_box`] because
/// without it the compiler can turn the masked XOR of V into Z back into a
/// branch on the bit of `x`. V and Z are held in storage that wipes them,
/// and the product is written into `x`, which the caller holds as the
/// guarded accumulator.
pub(crate) fn gf_mul_portable(x: &mut [u8; 16], h: &[u8; 16]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_run(crate::seam::Run::PortableMultiplication);
    let mut z = WipedBlock::new(WipedBuffer::GcmGhashOperand);
    let mut v = WipedBlock::new(WipedBuffer::GcmGhashOperand);
    v.bytes.copy_from_slice(h);
    for i in 0..128 {
        let bit = (x[i / 8] >> (7 - (i % 8))) & 1;
        let take = core::hint::black_box(0u8.wrapping_sub(bit));
        for k in 0..16 {
            z.bytes[k] ^= v.bytes[k] & take;
        }
        // SP 800-38D §6.3 Algorithm 1 step 3: V = V >> 1, then V ^= R
        // (R = 11100001 || 0^120) when the bit shifted out was 1.
        let lsb = v.bytes[15] & 1;
        let mut carry: u8 = 0;
        for k in 0..16 {
            let b = v.bytes[k];
            v.bytes[k] = (b >> 1) | carry;
            carry = (b & 1) << 7;
        }
        v.bytes[0] ^= 0xe1 & core::hint::black_box(0u8.wrapping_sub(lsb));
    }
    x.copy_from_slice(&z.bytes);
}

/// The portable GHASH multiplication, `x` becoming `x · h`, for the
/// constant-time harness: available only with the `testing-interfaces`
/// feature.
///
/// Not a service of the module: it exists only so that the timing of the
/// portable multiplication can be measured directly, and it is hidden
/// from the documented API.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call: in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn ghash_mul_portable_internal(x: &mut [u8; 16], h: &[u8; 16]) -> Result<(), Error> {
    require_self_test_started()?;
    gf_mul_portable(x, h);
    Ok(())
}

/// The GHASH multiplication, `x` becoming `x · h`: the dispatch site of the
/// operation. With the acceleration setting on it runs the first accelerated
/// implementation, in the order of [`crate::IMPLEMENTATIONS`], whose
/// self-test passed at power-up. Otherwise it runs [`gf_mul_portable`]. Only
/// with the setting on does it hold a product of its own to wipe.
pub(crate) fn gf_mul(x: &mut [u8; 16], h: &[u8; 16]) {
    if acceleration() == Acceleration::On {
        let mut out = WipedBlock::new(WipedBuffer::GcmGhashOperand);
        if oxicrypt_aes_accel::pclmul::ghash_mul(x, h, &mut out.bytes) {
            x.copy_from_slice(&out.bytes);
            return;
        }
    }
    gf_mul_portable(x, h);
}

/// Accumulate `data` into `y` by XOR-then-multiply-by-H with `multiply`,
/// padding the final partial block with zero bytes on the right (SP 800-38D
/// §7.1 steps 4 and 5, §7.2 steps 5 and 6).
fn ghash_update<M: Fn(&mut [u8; 16], &[u8; 16])>(
    multiply: &M,
    y: &mut [u8; 16],
    h: &[u8; 16],
    data: &[u8],
) {
    let mut i = 0;
    while i < data.len() {
        let take = core::cmp::min(16, data.len() - i);
        let mut blk = [0u8; 16];
        blk[..take].copy_from_slice(&data[i..i + take]);
        for k in 0..16 {
            y[k] ^= blk[k];
        }
        multiply(y, h);
        i += 16;
    }
}

/// Longest GCM plaintext or ciphertext, in bytes: 2^39 − 256 bits
/// (SP 800-38D §5.2.1.1), so the 32-bit block counter cannot wrap.
const GCM_MAX_TEXT_LEN: u64 = (1 << 36) - 32;

/// Longest GCM associated data, in bytes: the whole bytes within 2^64 − 1
/// bits (SP 800-38D §5.2.1.1), so the GHASH length block cannot overflow.
const GCM_MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// Least security strength, in bits, of a generator that may produce a
/// 96-bit GCM IV.
const GCM_IV_MIN_STRENGTH_BITS: u32 = 96;

/// The GCM length check of SP 800-38D §5.2.1.1, for the associated data and
/// for the plaintext or ciphertext. Not a service of the module: it reads
/// two lengths and no key, for the GCM functions and the C interface.
///
/// # Errors
///
/// In this order: [`ModeError::InvalidPayloadLength`] for a `text_len`
/// above 2^36 − 32 bytes, and [`ModeError::InvalidAadLength`] for an
/// `aad_len` above 2^61 − 1 bytes.
#[doc(hidden)]
pub fn check_gcm_lengths(aad_len: usize, text_len: usize) -> Result<(), ModeError> {
    if text_len as u64 > GCM_MAX_TEXT_LEN {
        return Err(ModeError::InvalidPayloadLength);
    }
    if aad_len as u64 > GCM_MAX_AAD_LEN {
        return Err(ModeError::InvalidAadLength);
    }
    Ok(())
}

/// The IV and tag of one GCM encryption, both public once the encryption
/// has run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GcmSealed {
    /// The 96-bit IV drawn from the generator passed in for this encryption.
    pub iv: [u8; 12],
    /// The 128-bit authentication tag.
    pub tag: [u8; 16],
}

/// AES-GCM authenticated encryption (SP 800-38D §7.1) under an IV drawn
/// from `drbg`.
///
/// The 96-bit IV is one 12-byte draw from `drbg`, the whole IV being
/// random (SP 800-38D §8.2.2). It is held in zeroizing storage until the
/// encryption has consumed it and is then returned in [`GcmSealed`] with
/// the 128-bit tag. The approved sources for `drbg` are the DRBG types of
/// the `oxicrypt-drbg` crate; any other [`Rbg`] implementation is outside
/// the approved service. `ciphertext_out` must be as long as `plaintext`.
///
/// # Errors
///
/// Checked in this order, each before any output is written:
/// [`ModeError::Module`] carrying [`Error::NotOperational`] unless the
/// module is `Operational`, or [`Error::InvalidInput`] when no key is set;
/// [`ModeError::InvalidPayloadLength`] for a plaintext longer than
/// 2^36 − 32 bytes and [`ModeError::InvalidAadLength`] for associated data
/// longer than 2^61 − 1 bytes; [`ModeError::LengthMismatch`] when
/// `ciphertext_out` is not as long as `plaintext`;
/// [`ModeError::RbgTooWeak`] when `drbg`'s security strength is below
/// 96 bits; [`ModeError::Module`] carrying [`Error::KeyExhausted`], before
/// any IV is drawn, when the key's invocation count has reached its limit
/// (see [`GcmKey`]); and [`ModeError::Rbg`] carrying the generator's own
/// error when it produces no IV, for example [`RbgError::Uninstantiated`].
/// The invocation reserved before the draw is not released when the draw
/// or the encryption fails.
///
/// A module that enters its error state after the draw ends the encryption
/// with [`Error::NotOperational`], at the next block or at the state check
/// after the tag is computed. No IV and no tag are then returned, and
/// `ciphertext_out` is zeroized, or left as it was when no block had been
/// written.
///
/// No public function encrypts with GCM under an IV the caller supplies
/// whole for each call; the fixed-IV core the power-up self-test uses is
/// private to this crate:
///
/// ```compile_fail,E0603
/// let key = oxicrypt_aes::EcbKey::new();
/// let (mut ct, mut tag) = ([0u8; 16], [0u8; 16]);
/// let iv = [0u8; 12];
/// let mul = |_: &mut [u8; 16], _: &[u8; 16]| {};
/// let pt = [0u8; 16];
/// let _ = oxicrypt_aes::modes::gcm_encrypt_core(&key, &mul, &iv, b"", &pt, &mut ct, &mut tag);
/// ```
pub fn gcm_encrypt<R: Rbg>(
    key: &GcmKey,
    drbg: &mut R,
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
) -> Result<GcmSealed, ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(GCM_SERVICES)?)?;
    check_gcm_lengths(aad.len(), plaintext.len())?;
    if plaintext.len() != ciphertext_out.len() {
        return Err(ModeError::LengthMismatch);
    }
    if drbg.strength_bits() < GCM_IV_MIN_STRENGTH_BITS {
        return Err(ModeError::RbgTooWeak);
    }
    key.reserve_invocation()?;
    let mut iv = Zeroizing::new([0u8; 12]);
    let sealed = gcm_seal_under(&key.schedule, drbg, &mut iv, aad, plaintext, ciphertext_out);
    wipe_gcm_iv(&mut iv);
    sealed
}

/// Draws the IV into `iv`, encrypts under it and makes the final state
/// check, so that the tag is copied out of its zeroizing storage only once
/// that check has passed. The caller wipes `iv` after this returns, on
/// success and on every error.
fn gcm_seal_under<B: BlockCipher, R: Rbg>(
    cipher: &B,
    drbg: &mut R,
    iv: &mut Zeroizing<[u8; 12]>,
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
) -> Result<GcmSealed, ModeError> {
    drbg.fill(&mut iv[..]).map_err(ModeError::Rbg)?;
    let mut tag = WipedBlock::new(WipedBuffer::GcmSealTag);
    let result = gcm_encrypt_core(
        cipher,
        &gf_mul,
        &iv[..],
        aad,
        plaintext,
        ciphertext_out,
        &mut tag.bytes,
    );
    release(result, || zeroize(ciphertext_out))?;
    Ok(GcmSealed {
        iv: **iv,
        tag: tag.bytes,
    })
}

/// GCM encryption under a caller-supplied IV, without the service gates,
/// for the power-up self-tests and [`gcm_encrypt`]. The blocks go through
/// `cipher` and the GHASH multiplications through `multiply`, so that the
/// self-test of one implementation runs the code of the service.
pub(crate) fn gcm_encrypt_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    iv: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8; 16],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if iv.len() != 12 {
        return Err(ModeError::InvalidIvLength);
    }
    if plaintext.len() != ciphertext_out.len() {
        return Err(ModeError::LengthMismatch);
    }

    // SP 800-38D §7.1 step 1: H = CIPH_K(0^128).
    let mut h = WipedBlock::new(WipedBuffer::GcmHashKey);
    cipher.encrypt_block_with(started, &mut h.bytes)?;

    // SP 800-38D §7.1 step 2, 96-bit IV: J0 = IV || 0^31 || 1.
    let mut j0 = WipedBlock::new(WipedBuffer::GcmPreCounterBlock);
    j0.bytes[..12].copy_from_slice(iv);
    j0.bytes[15] = 0x01;

    // SP 800-38D §7.1 step 3: C = GCTR_K(inc32(J0), P).
    let mut counter = WipedBlock::new(WipedBuffer::GcmCounter);
    let mut ks = WipedBlock::new(WipedBuffer::GcmKeystream);
    counter.bytes = j0.bytes;
    inc32(&mut counter.bytes);
    let mut i = 0;
    while i < plaintext.len() {
        ks.bytes = counter.bytes;
        cipher
            .encrypt_block_with(started, &mut ks.bytes)
            .map_err(|e| refused_block(e, i, ciphertext_out))?;
        let take = core::cmp::min(16, plaintext.len() - i);
        for j in 0..take {
            ciphertext_out[i + j] = plaintext[i + j] ^ ks.bytes[j];
        }
        inc32(&mut counter.bytes);
        i += 16;
    }

    // SP 800-38D §7.1 steps 4 and 5: S = GHASH_H(A || 0^v || C || 0^u ||
    // [len(A)]_64 || [len(C)]_64).
    let mut y = WipedBlock::new(WipedBuffer::GcmGhashState);
    ghash_final(multiply, &mut y.bytes, &h.bytes, aad, ciphertext_out);

    // SP 800-38D §7.1 step 6: T = GCTR_K(J0, S), one block, so
    // CIPH_K(J0) XOR S.
    let mut ej0 = WipedBlock::new(WipedBuffer::GcmTagMask);
    let mut tag = WipedBlock::new(WipedBuffer::GcmTag);
    ej0.bytes = j0.bytes;
    cipher
        .encrypt_block_with(started, &mut ej0.bytes)
        .map_err(|e| refused_block(e, i, ciphertext_out))?;
    for k in 0..16 {
        tag.bytes[k] = ej0.bytes[k] ^ y.bytes[k];
    }
    tag_out.copy_from_slice(&tag.bytes);
    Ok(())
}

/// S = GHASH_H(A || 0^v || C || 0^u || [len(A)]_64 || [len(C)]_64)
/// (SP 800-38D §7.1 step 5, §7.2 step 6), accumulated into `y`, which
/// starts at zero, by `multiply`.
fn ghash_final<M: Fn(&mut [u8; 16], &[u8; 16])>(
    multiply: &M,
    y: &mut [u8; 16],
    h: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) {
    ghash_update(multiply, y, h, aad);
    ghash_update(multiply, y, h, ciphertext);
    let mut lenblk = [0u8; 16];
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    lenblk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    lenblk[8..16].copy_from_slice(&ct_bits.to_be_bytes());
    for k in 0..16 {
        y[k] ^= lenblk[k];
    }
    multiply(y, h);
}

/// AES-GCM authenticated decryption, in which `oxicrypt_module::ct_eq`
/// compares the tag (SP 800-38D §7.2). Returns `Ok(())` only if the tag
/// verifies.
///
/// The tag is verified before any plaintext is computed, so no plaintext is
/// written to `plaintext_out` unless the tag verifies. `iv` is the IV the
/// encrypting party returned in [`GcmSealed`], and `plaintext_out` must be
/// as long as `ciphertext`.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; then, before any key material is used,
/// [`ModeError::InvalidPayloadLength`] for a ciphertext longer than
/// 2^36 − 32 bytes and [`ModeError::InvalidAadLength`] for associated data
/// longer than 2^61 − 1 bytes; [`ModeError::InvalidIvLength`] when `iv` is not 12
/// bytes; [`ModeError::LengthMismatch`] when `plaintext_out` is not as
/// long as `ciphertext`; and [`ModeError::TagMismatch`] when the tag does
/// not verify. These errors leave `plaintext_out` as it was.
///
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`]. A block refused before any plaintext was
/// written leaves `plaintext_out` as it was, and one refused later
/// zeroizes it. The state is read again after the tag comparison and any
/// decryption: a refusal there replaces the success or the refusal of a
/// wrong tag, and zeroizes `plaintext_out` in both cases.
pub fn gcm_decrypt(
    key: &GcmKey,
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(GCM_SERVICES)?)?;
    check_gcm_lengths(aad.len(), ciphertext.len())?;
    let result = gcm_decrypt_core(
        &key.schedule,
        &gf_mul,
        iv,
        aad,
        ciphertext,
        tag,
        plaintext_out,
    );
    release(result, || zeroize(plaintext_out))
}

/// [`gcm_decrypt`] without the service gates, for the power-up self-tests,
/// with the `cipher` and `multiply` of [`gcm_encrypt_core`].
pub(crate) fn gcm_decrypt_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    iv: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if iv.len() != 12 {
        return Err(ModeError::InvalidIvLength);
    }
    if ciphertext.len() != plaintext_out.len() {
        return Err(ModeError::LengthMismatch);
    }

    let mut h = WipedBlock::new(WipedBuffer::GcmHashKey);
    cipher.encrypt_block_with(started, &mut h.bytes)?;

    let mut j0 = WipedBlock::new(WipedBuffer::GcmPreCounterBlock);
    j0.bytes[..12].copy_from_slice(iv);
    j0.bytes[15] = 0x01;

    // SP 800-38D §7.2 computes P before comparing tags; the tag is
    // checked first here so that a forged message writes no plaintext.
    let mut y = WipedBlock::new(WipedBuffer::GcmGhashState);
    ghash_final(multiply, &mut y.bytes, &h.bytes, aad, ciphertext);

    let mut ej0 = WipedBlock::new(WipedBuffer::GcmTagMask);
    let mut computed_tag = WipedBlock::new(WipedBuffer::GcmTag);
    ej0.bytes = j0.bytes;
    cipher.encrypt_block_with(started, &mut ej0.bytes)?;
    for k in 0..16 {
        computed_tag.bytes[k] = ej0.bytes[k] ^ y.bytes[k];
    }

    if !ct_eq(&computed_tag.bytes, tag) {
        return Err(ModeError::TagMismatch);
    }

    // SP 800-38D §7.2 step 4: P = GCTR_K(inc32(J0), C).
    let mut counter = WipedBlock::new(WipedBuffer::GcmCounter);
    let mut ks = WipedBlock::new(WipedBuffer::GcmKeystream);
    counter.bytes = j0.bytes;
    inc32(&mut counter.bytes);
    let mut i = 0;
    while i < ciphertext.len() {
        ks.bytes = counter.bytes;
        cipher
            .encrypt_block_with(started, &mut ks.bytes)
            .map_err(|e| refused_block(e, i, plaintext_out))?;
        let take = core::cmp::min(16, ciphertext.len() - i);
        for j in 0..take {
            plaintext_out[i + j] = ciphertext[i + j] ^ ks.bytes[j];
        }
        inc32(&mut counter.bytes);
        i += 16;
    }
    Ok(())
}

/// Kani proofs of the GCM and CBC length limits and of the two counter
/// increments, run by `cargo kani -p oxicrypt-aes`.
#[cfg(kani)]
pub(crate) mod proofs {
    use super::{ModeError, check_cbc_len, check_gcm_lengths, inc32, inc128_for_ctr};
    use core::mem::discriminant;

    /// Whether `a` and `b` are the same result. Errors are compared by their
    /// variant, which is the whole comparison here: every error these proofs
    /// expect is a variant that holds no value. Derived equality also
    /// compares the text [`ModeError::Module`] can hold, a loop the verifier
    /// finds no bound for.
    pub(crate) fn same<T: PartialEq>(a: &Result<T, ModeError>, b: &Result<T, ModeError>) -> bool {
        match (a, b) {
            (Ok(a), Ok(b)) => a == b,
            (Err(a), Err(b)) => discriminant(a) == discriminant(b),
            _ => false,
        }
    }

    /// The GCM limits are those of SP 800-38D §5.2.1.1, in bits:
    /// len(P) <= 2^39 − 256 and len(A) <= 2^64 − 1. The text is checked
    /// first.
    ///
    /// Bound: none. The two lengths are any `usize` of the 64-bit target the
    /// proof runs on, which holds both limits.
    #[kani::proof]
    fn gcm_length_limits() {
        let (aad, text): (usize, usize) = kani::any();
        let expected = if text as u128 * 8 > (1 << 39) - 256 {
            Err(ModeError::InvalidPayloadLength)
        } else if aad as u128 * 8 > (1 << 64) - 1 {
            Err(ModeError::InvalidAadLength)
        } else {
            Ok(())
        };
        assert!(same(&check_gcm_lengths(aad, text), &expected));
    }

    /// A CBC text is one or more whole blocks of 128 bits (SP 800-38A §5.2).
    ///
    /// Bound: none. The length is any `usize` of the 64-bit target the proof
    /// runs on.
    #[kani::proof]
    fn cbc_length_limits() {
        let len: usize = kani::any();
        let expected = match (len, len as u128 * 8 % 128) {
            (0, _) => Err(ModeError::InvalidPayloadLength),
            (_, 0) => Ok(()),
            _ => Err(ModeError::NotBlockAligned),
        };
        assert!(same(&check_cbc_len(len), &expected));
    }

    /// `inc32` is inc_32 of SP 800-38D §6.2: the leftmost 96 bits as they
    /// were, then int(LSB_32(X)) + 1 mod 2^32.
    ///
    /// Bound: none. The block is any of the 2^128.
    #[kani::proof]
    fn inc32_is_its_definition() {
        let block: [u8; 16] = kani::any();
        let x = u128::from_be_bytes(block);
        let low = x % (1 << 32);
        let mut out = block;
        inc32(&mut out);
        assert!(u128::from_be_bytes(out) == (x - low) + (low + 1) % (1 << 32));
    }

    /// `inc128_for_ctr` is the standard incrementing function of SP 800-38A
    /// Appendix B.1 over the whole block: x + 1 mod 2^128.
    ///
    /// Bound: none. The block is any of the 2^128, and the loop runs at most
    /// once for each of its 16 bytes.
    #[kani::proof]
    #[kani::unwind(17)]
    fn inc128_is_its_definition() {
        let block: [u8; 16] = kani::any();
        let x = u128::from_be_bytes(block);
        let mut out = block;
        inc128_for_ctr(&mut out);
        let expected = if x == u128::MAX { 0 } else { x + 1 };
        assert!(u128::from_be_bytes(out) == expected);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod tests {
    use super::{
        CbcKey, CtrKey, GCM_MAX_AAD_LEN, GCM_MAX_TEXT_LEN, GcmKey, ModeError, cbc_decrypt,
        cbc_encrypt, check_gcm_lengths, ctr, ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt,
        gf_mul,
    };
    use crate::block::EcbKey;
    use oxicrypt_module::{Rbg, RbgError};
    use std::vec::Vec;

    /// A generator whose every output byte is one more than the last, so
    /// consecutive draws differ.
    struct CountingRbg(u8);

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for CountingRbg {}

    impl Rbg for CountingRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            for b in out {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// A generator that returns the same bytes on every draw.
    struct ConstantRbg;

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ConstantRbg {}

    impl Rbg for ConstantRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            out.fill(0x5c);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// A generator that writes to the buffer and returns its error.
    struct FailingRbg(RbgError);

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for FailingRbg {}

    impl Rbg for FailingRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            out.fill(0x5a);
            Err(self.0)
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// A generator reporting a security strength of 80 bits.
    struct WeakRbg;

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for WeakRbg {}

    impl Rbg for WeakRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            out.fill(0x5c);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            80
        }
    }

    /// Output bytes no encryption of [`PT`] under [`KEY`] produces in the
    /// tests below, so an untouched buffer is recognisable.
    const SENTINEL: u8 = 0xa5;
    const KEY: [u8; 32] = [0x66; 32];
    const PT: [u8; 37] = [0x99; 37];

    /// Two encryptions of [`PT`] under one key, returning each IV and
    /// whether each decrypts back to [`PT`] under that key.
    fn two_encryptions<R: Rbg>(drbg: &mut R) -> ([[u8; 12]; 2], [bool; 2]) {
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        let aad = [0x88u8; 13];
        let mut ivs = [[0u8; 12]; 2];
        let mut round_trips = [false; 2];
        for i in 0..2 {
            let mut ct = [0u8; 37];
            let sealed = gcm_encrypt(&k, drbg, &aad, &PT, &mut ct).unwrap();
            let mut back = [0u8; 37];
            gcm_decrypt(&k, &sealed.iv, &aad, &ct, &sealed.tag, &mut back).unwrap();
            ivs[i] = sealed.iv;
            round_trips[i] = back == PT;
        }
        (ivs, round_trips)
    }

    /// The two GHASH multiplications of the GCM specification's Test Case 2
    /// (H, C, X1 and the final GHASH value), through the harness entry.
    #[test]
    fn ghash_mul_portable_matches_test_case_2() {
        crate::test_support::start_module();
        let h = [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        let mut y = [
            0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
            0xfe, 0x78,
        ];
        super::ghash_mul_portable_internal(&mut y, &h).unwrap();
        let x1 = [
            0x5e, 0x2e, 0xc7, 0x46, 0x91, 0x70, 0x62, 0x88, 0x2c, 0x85, 0xb0, 0x68, 0x53, 0x53,
            0xde, 0xb7,
        ];
        assert_eq!(y, x1);
        y[15] ^= 0x80;
        super::ghash_mul_portable_internal(&mut y, &h).unwrap();
        let ghash = [
            0xf3, 0x8c, 0xbb, 0x1a, 0xd6, 0x92, 0x23, 0xdc, 0xc3, 0x45, 0x7a, 0xe5, 0xb6, 0xb0,
            0xf8, 0x85,
        ];
        assert_eq!(y, ghash);
    }

    /// Two encryptions under one key draw different 12-byte IVs, and each
    /// IV decrypts its own ciphertext. A generator with a constant output
    /// yields equal IVs, so the inequality is what the test checks.
    #[test]
    fn gcm_ivs_differ_and_decrypt() {
        crate::test_support::start_module();
        let (ivs, round_trips) = two_encryptions(&mut CountingRbg(1));
        assert_ne!(ivs[0], ivs[1]);
        assert_eq!(round_trips, [true, true]);
        assert_eq!(ivs[0], [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);

        let (constant, _) = two_encryptions(&mut ConstantRbg);
        assert_eq!(constant[0], constant[1]);
    }

    /// The bounds are SP 800-38D §5.2.1.1's, in bytes, and the shared
    /// check admits each bound and refuses one byte past it.
    #[test]
    fn gcm_length_limits() {
        assert_eq!(GCM_MAX_TEXT_LEN * 8, (1u64 << 39) - 256);
        assert_eq!(GCM_MAX_AAD_LEN, u64::MAX / 8);
        assert_eq!(GCM_MAX_AAD_LEN, (1u64 << 61) - 1);

        assert_eq!(check_gcm_lengths(0, 0), Ok(()));
        #[cfg(target_pointer_width = "64")]
        {
            let aad = usize::try_from(GCM_MAX_AAD_LEN).unwrap();
            let text = usize::try_from(GCM_MAX_TEXT_LEN).unwrap();
            assert_eq!(check_gcm_lengths(aad, text), Ok(()));
            assert_eq!(
                check_gcm_lengths(0, text + 1),
                Err(ModeError::InvalidPayloadLength)
            );
            assert_eq!(
                check_gcm_lengths(aad + 1, 0),
                Err(ModeError::InvalidAadLength)
            );
            assert_eq!(
                check_gcm_lengths(usize::MAX, usize::MAX),
                Err(ModeError::InvalidPayloadLength)
            );
        }

        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        let mut ct = [SENTINEL; 37];
        let sealed = gcm_encrypt(&k, &mut CountingRbg(0), b"aad", &PT, &mut ct).unwrap();
        let mut back = [0u8; 37];
        assert_eq!(
            gcm_decrypt(&k, &sealed.iv, b"aad", &ct, &sealed.tag, &mut back),
            Ok(())
        );
        assert_eq!(back, PT);
    }

    /// A generator that fails, or one too weak for a 96-bit
    /// IV, is refused with its error before anything is written; an
    /// instantiated generator succeeds.
    #[test]
    fn drbg_refusal_before_output() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        for e in [
            RbgError::Uninstantiated,
            RbgError::EntropyUnavailable,
            RbgError::NotOperational,
        ] {
            let mut ct = [SENTINEL; 37];
            assert_eq!(
                gcm_encrypt(&k, &mut FailingRbg(e), b"", &PT, &mut ct),
                Err(ModeError::Rbg(e))
            );
            assert_eq!(ct, [SENTINEL; 37], "{e:?}");
        }

        let mut ct = [SENTINEL; 37];
        assert_eq!(
            gcm_encrypt(&k, &mut WeakRbg, b"", &PT, &mut ct),
            Err(ModeError::RbgTooWeak)
        );
        assert_eq!(ct, [SENTINEL; 37]);

        let mut ct = [SENTINEL; 37];
        assert!(gcm_encrypt(&k, &mut CountingRbg(0), b"", &PT, &mut ct).is_ok());
        assert_ne!(ct, [SENTINEL; 37]);
    }

    /// A generator that counts the draws made from it.
    #[derive(Default)]
    struct TallyRbg {
        draws: usize,
    }

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for TallyRbg {}

    impl Rbg for TallyRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            self.draws += 1;
            out.fill(0x3c);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    const LIMIT: u64 = 1 << 32;
    const EXHAUSTED: ModeError = ModeError::Module(oxicrypt_module::Error::KeyExhausted);

    /// One encryption of [`PT`] under `k` into a sentinel-filled buffer,
    /// returning the result and whether the buffer is still untouched.
    fn encrypt_once<R: Rbg>(k: &GcmKey, drbg: &mut R) -> (Result<(), ModeError>, bool) {
        let mut ct = [SENTINEL; 37];
        let result = gcm_encrypt(k, drbg, b"", &PT, &mut ct).map(|_| ());
        (result, ct == [SENTINEL; 37])
    }

    /// A key preloaded to 2^32 − 1 encryptions performs the 2^32th and
    /// refuses every later one before drawing an IV or writing output. The
    /// exhausted key still decrypts, and decryption does not count.
    #[test]
    fn gcm_key_exhausts_at_2_32() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key_with_count(&KEY, LIMIT - 1).unwrap();
        let mut drbg = TallyRbg::default();
        let mut ct = [SENTINEL; 37];
        let sealed = gcm_encrypt(&k, &mut drbg, b"", &PT, &mut ct).unwrap();
        assert_eq!(drbg.draws, 1);
        assert_eq!(k.invocations(), LIMIT);

        for _ in 0..2 {
            assert_eq!(encrypt_once(&k, &mut drbg), (Err(EXHAUSTED), true));
            assert_eq!(drbg.draws, 1, "an IV was drawn under an exhausted key");
            assert_eq!(k.invocations(), LIMIT);
        }

        let mut back = [0u8; 37];
        gcm_decrypt(&k, &sealed.iv, b"", &ct, &sealed.tag, &mut back).unwrap();
        assert_eq!(back, PT);
        assert_eq!(k.invocations(), LIMIT);
    }

    /// Threads reserving under one key, each until it is refused, together
    /// take exactly the key's share and no more.
    #[test]
    fn gcm_count_is_atomic_under_threads() {
        const THREADS: usize = 16;
        const SHARE: u64 = 100_000;
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key_with_limit(&KEY, SHARE).unwrap();
        let start = std::sync::Barrier::new(THREADS);
        let taken: std::vec::Vec<u64> = std::thread::scope(|s| {
            let handles: std::vec::Vec<_> = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        let mut ok = 0u64;
                        start.wait();
                        loop {
                            match k.reserve_invocation() {
                                Ok(()) => ok += 1,
                                Err(e) => {
                                    assert_eq!(e, EXHAUSTED);
                                    break ok;
                                }
                            }
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(taken.len(), THREADS);
        assert_eq!(taken.iter().sum::<u64>(), SHARE);
        assert_eq!(k.invocations(), SHARE);
    }

    /// Threads encrypting through [`gcm_encrypt`] under one key with a
    /// share, each until it is refused, together perform exactly the share
    /// of encryptions, and the next encryption is refused with its output
    /// untouched.
    #[test]
    fn gcm_encrypt_share_is_exact_under_threads() {
        const THREADS: usize = 8;
        const SHARE: u64 = 256;
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key_with_limit(&KEY, SHARE).unwrap();
        let start = std::sync::Barrier::new(THREADS);
        let sealed: std::vec::Vec<u64> = std::thread::scope(|s| {
            let handles: std::vec::Vec<_> = (0..THREADS)
                .map(|_| {
                    s.spawn(|| {
                        let mut drbg = CountingRbg(0);
                        let mut ok = 0u64;
                        start.wait();
                        loop {
                            match encrypt_once(&k, &mut drbg).0 {
                                Ok(()) => ok += 1,
                                Err(e) => {
                                    assert_eq!(e, EXHAUSTED);
                                    break ok;
                                }
                            }
                        }
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert_eq!(sealed.len(), THREADS);
        assert_eq!(sealed.iter().sum::<u64>(), SHARE);
        assert_eq!(k.invocations(), SHARE);
        assert_eq!(
            encrypt_once(&k, &mut CountingRbg(0)),
            (Err(EXHAUSTED), true)
        );
    }

    /// The ciphertext of [`PT`] padded with zeros to 48 bytes under ECB
    /// with [`KEY`], the key of [`crate::test_support::FailAt`].
    fn ecb_ciphertext() -> [u8; 48] {
        let mut key = EcbKey::new();
        key.set_key(&KEY).unwrap();
        let mut pt = [0u8; 48];
        pt[..37].copy_from_slice(&PT);
        let mut ct = [0u8; 48];
        super::ecb_encrypt_core(&key, &pt, &mut ct).unwrap();
        ct
    }

    /// A module error on the second block of an ECB decryption leaves the
    /// caller's buffer all zero, although the first block was written.
    #[test]
    fn ecb_decrypt_error_zeroizes_output() {
        use crate::test_support::{FAILED, FailAt};
        crate::test_support::start_module();
        let mut cipher = FailAt::new(2);
        cipher.set_key();
        let mut out = [SENTINEL; 48];
        let r = super::ecb_decrypt_core(&cipher, &ecb_ciphertext(), &mut out);
        assert_eq!(r, Err(ModeError::Module(FAILED)));
        assert_eq!(cipher.calls.get(), 2);
        assert_eq!(out, [0u8; 48]);
    }

    /// A module error on the second block of a CBC decryption leaves the
    /// caller's buffer all zero, although the first block was written.
    #[test]
    fn cbc_decrypt_error_zeroizes_output() {
        use crate::test_support::{FAILED, FailAt};
        crate::test_support::start_module();
        let mut cipher = FailAt::new(2);
        cipher.set_key();
        let mut out = [SENTINEL; 48];
        let r = super::cbc_decrypt_core(&cipher, &[0x0f; 16], &ecb_ciphertext(), &mut out);
        assert_eq!(r, Err(ModeError::Module(FAILED)));
        assert_eq!(cipher.calls.get(), 2);
        assert_eq!(out, [0u8; 48]);
    }

    /// A module error on the second keystream block of CTR leaves the
    /// caller's buffer all zero, although the first block was written.
    #[test]
    fn ctr_error_zeroizes_output() {
        use crate::test_support::{FAILED, FailAt};
        crate::test_support::start_module();
        let mut cipher = FailAt::new(2);
        cipher.set_key();
        let mut out = [SENTINEL; 37];
        let r = super::ctr_core(&cipher, &[0xf0; 16], &PT, &mut out);
        assert_eq!(r, Err(ModeError::Module(FAILED)));
        assert_eq!(cipher.calls.get(), 2);
        assert_eq!(out, [0u8; 37]);
    }

    /// A module error on the second GCTR block of a GCM decryption whose
    /// tag verified leaves the caller's buffer all zero, although the
    /// first block was written. Calls 1 and 2 compute H and CIPH_K(J0).
    #[test]
    fn gcm_decrypt_error_after_tag_zeroizes_output() {
        use crate::test_support::{FAILED, FailAt};
        crate::test_support::start_module();
        let mut key = EcbKey::new();
        key.set_key(&KEY).unwrap();
        let iv = [0x2d; 12];
        let mut ct = [0u8; 37];
        let mut tag = [0u8; 16];
        super::gcm_encrypt_core(&key, &gf_mul, &iv, b"aad", &PT, &mut ct, &mut tag).unwrap();

        let mut cipher = FailAt::new(4);
        cipher.set_key();
        let mut out = [SENTINEL; 37];
        let r = super::gcm_decrypt_core(&cipher, &gf_mul, &iv, b"aad", &ct, &tag, &mut out);
        assert_eq!(r, Err(ModeError::Module(FAILED)));
        assert_eq!(cipher.calls.get(), 4);
        assert_eq!(out, [0u8; 37]);

        let mut back = [0u8; 37];
        let r = super::gcm_decrypt_core(&key, &gf_mul, &iv, b"aad", &ct, &tag, &mut back);
        assert_eq!((r, back), (Ok(()), PT));
    }

    /// The count starts at 0, rises by one per encryption, ignores
    /// decryption, and starts at the preloaded value when one is given.
    #[test]
    fn gcm_count_readable_and_preloadable() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        assert_eq!(k.invocations(), 0);
        let mut drbg = CountingRbg(0);
        let mut ct = [0u8; 37];
        let mut last = None;
        for i in 1..=3 {
            last = Some(gcm_encrypt(&k, &mut drbg, b"", &PT, &mut ct).unwrap());
            assert_eq!(k.invocations(), i);
        }
        let sealed = last.unwrap();
        let mut back = [0u8; 37];
        gcm_decrypt(&k, &sealed.iv, b"", &ct, &sealed.tag, &mut back).unwrap();
        assert_eq!(k.invocations(), 3);

        let mut preloaded = GcmKey::new();
        preloaded.set_key_with_count(&KEY, 7).unwrap();
        assert_eq!(preloaded.invocations(), 7);
        assert_eq!(encrypt_once(&preloaded, &mut drbg).0, Ok(()));
        assert_eq!(preloaded.invocations(), 8);
    }

    /// A limit above 2^32 or of 0 and a preload above 2^32 are refused; a
    /// key preloaded to 2^32 is set and refuses its first encryption; a
    /// key with a share of three performs three and refuses the fourth.
    #[test]
    fn gcm_key_limit_and_count() {
        crate::test_support::start_module();
        let refused = Err(oxicrypt_module::Error::InvalidInput);
        let mut full = GcmKey::new();
        assert_eq!(full.set_key_with_limit(&KEY, LIMIT + 1), refused);
        assert_eq!(full.set_key_with_limit(&KEY, 0), refused);
        assert_eq!(full.set_key_with_count(&KEY, LIMIT + 1), refused);
        assert_eq!(full.set_key_with_count(&KEY, u64::MAX), refused);
        assert_eq!(full.set_key_with_limit(&KEY, LIMIT), Ok(()));

        let mut drbg = TallyRbg::default();
        full.set_key_with_count(&KEY, LIMIT).unwrap();
        assert_eq!(full.invocations(), LIMIT);
        assert_eq!(encrypt_once(&full, &mut drbg), (Err(EXHAUSTED), true));
        assert_eq!(drbg.draws, 0);

        let mut share = GcmKey::new();
        share.set_key_with_limit(&KEY, 3).unwrap();
        for _ in 0..3 {
            assert_eq!(encrypt_once(&share, &mut drbg).0, Ok(()));
        }
        assert_eq!(encrypt_once(&share, &mut drbg), (Err(EXHAUSTED), true));
        assert_eq!(drbg.draws, 3);
        assert_eq!(share.invocations(), 3);
    }

    /// An encryption that fails after its invocation is reserved leaves the
    /// invocation spent; one refused before the reservation (a buffer of
    /// the wrong length, a generator too weak) spends nothing.
    #[test]
    fn gcm_failed_encryption_spends_invocation() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key_with_limit(&KEY, 2).unwrap();

        let mut short = [SENTINEL; 36];
        assert_eq!(
            gcm_encrypt(&k, &mut CountingRbg(0), b"", &PT, &mut short),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(encrypt_once(&k, &mut WeakRbg).0, Err(ModeError::RbgTooWeak));
        assert_eq!(k.invocations(), 0);

        assert_eq!(
            encrypt_once(&k, &mut FailingRbg(RbgError::Uninstantiated)),
            (Err(ModeError::Rbg(RbgError::Uninstantiated)), true)
        );
        assert_eq!(k.invocations(), 1);

        assert_eq!(encrypt_once(&k, &mut CountingRbg(0)).0, Ok(()));
        assert_eq!(k.invocations(), 2);
        assert_eq!(
            encrypt_once(&k, &mut CountingRbg(0)),
            (Err(EXHAUSTED), true)
        );
    }

    #[test]
    fn ecb_roundtrip_aes128_single_block() {
        crate::test_support::start_module();
        let key = [0u8; 16];
        let mut k = EcbKey::new();
        k.set_key(&key).unwrap();
        let pt = [0x00; 16];
        let mut ct = [0u8; 16];
        let mut back = [0u8; 16];
        ecb_encrypt(&k, &pt, &mut ct).unwrap();
        ecb_decrypt(&k, &ct, &mut back).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn cbc_roundtrip_aes128() {
        crate::test_support::start_module();
        let key = [0x11u8; 16];
        let mut k = CbcKey::new();
        k.set_key(&key).unwrap();
        let iv = [0x22u8; 16];
        let pt = [0xaau8; 32];
        let mut ct = [0u8; 32];
        let mut back = [0u8; 32];
        cbc_encrypt(&k, &iv, &pt, &mut ct).unwrap();
        cbc_decrypt(&k, &iv, &ct, &mut back).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn ctr_roundtrip_aes128() {
        crate::test_support::start_module();
        let key = [0x33u8; 16];
        let mut k = CtrKey::new();
        k.set_key(&key).unwrap();
        let icb = [0x44u8; 16];
        let pt = [0x55u8; 37];
        let mut ct = [0u8; 37];
        let mut back = [0u8; 37];
        ctr(&k, &icb, &pt, &mut ct).unwrap();
        ctr(&k, &icb, &ct, &mut back).unwrap();
        assert_eq!(back, pt);
    }

    /// SP 800-38A Appendix A: ECB and CBC take a positive number of
    /// blocks, so an empty input is refused; one block is accepted.
    #[test]
    fn ecb_cbc_refuse_empty() {
        crate::test_support::start_module();
        let (mut ecb, mut cbc) = (EcbKey::new(), CbcKey::new());
        ecb.set_key(&[0x11u8; 16]).unwrap();
        cbc.set_key(&[0x22u8; 16]).unwrap();
        let iv = [0x33u8; 16];
        let mut empty: [u8; 0] = [];
        assert_eq!(
            ecb_encrypt(&ecb, &[], &mut empty),
            Err(ModeError::InvalidPayloadLength)
        );
        assert_eq!(
            ecb_decrypt(&ecb, &[], &mut empty),
            Err(ModeError::InvalidPayloadLength)
        );
        assert_eq!(
            cbc_encrypt(&cbc, &iv, &[], &mut empty),
            Err(ModeError::InvalidPayloadLength)
        );
        assert_eq!(
            cbc_decrypt(&cbc, &iv, &[], &mut empty),
            Err(ModeError::InvalidPayloadLength)
        );
        let block = [0x44u8; 16];
        let mut out = [0u8; 16];
        assert_eq!(ecb_encrypt(&ecb, &block, &mut out), Ok(()));
        assert_eq!(ecb_decrypt(&ecb, &block, &mut out), Ok(()));
        assert_eq!(cbc_encrypt(&cbc, &iv, &block, &mut out), Ok(()));
        assert_eq!(cbc_decrypt(&cbc, &iv, &block, &mut out), Ok(()));
    }

    /// An output shorter or longer than the input is refused before any
    /// byte is written; equal lengths succeed.
    #[test]
    fn ctr_short_output_is_length_mismatch() {
        crate::test_support::start_module();
        let mut k = CtrKey::new();
        k.set_key(&[0x33u8; 16]).unwrap();
        let icb = [0x44u8; 16];
        let pt = [0x55u8; 37];
        let mut short = [0xA5u8; 36];
        assert_eq!(
            ctr(&k, &icb, &pt, &mut short),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(short, [0xA5u8; 36]);
        let mut long = [0xA5u8; 38];
        assert_eq!(
            ctr(&k, &icb, &pt, &mut long),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(long, [0xA5u8; 38]);
        let mut exact = [0u8; 37];
        assert_eq!(ctr(&k, &icb, &pt, &mut exact), Ok(()));
        assert_ne!(exact, [0u8; 37]);
    }

    #[test]
    fn gcm_roundtrip_aes128() {
        crate::test_support::start_module();
        let key = [0x66u8; 16];
        let mut k = GcmKey::new();
        k.set_key(&key).unwrap();
        let aad = [0x88u8; 13];
        let pt = [0x99u8; 37];
        let mut ct = [0u8; 37];
        let mut back = [0u8; 37];
        let sealed = gcm_encrypt(&k, &mut CountingRbg(0x77), &aad, &pt, &mut ct).unwrap();
        gcm_decrypt(&k, &sealed.iv, &aad, &ct, &sealed.tag, &mut back).unwrap();
        assert_eq!(back, pt);
    }

    #[test]
    fn gcm_detects_tag_tamper() {
        crate::test_support::start_module();
        let key = [0u8; 16];
        let mut k = GcmKey::new();
        k.set_key(&key).unwrap();
        let pt = [0u8; 16];
        let mut ct = [0u8; 16];
        let mut back = [0u8; 16];
        let mut sealed = gcm_encrypt(&k, &mut CountingRbg(0), &[], &pt, &mut ct).unwrap();
        sealed.tag[0] ^= 1;
        assert!(gcm_decrypt(&k, &sealed.iv, &[], &ct, &sealed.tag, &mut back).is_err());
    }

    /// A generator whose one draw is the 12 bytes it holds.
    struct GivenIv([u8; 12]);

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for GivenIv {}

    impl Rbg for GivenIv {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            out.copy_from_slice(&self.0);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// One vector of `gcm-long-messages.json`.
    #[derive(Default)]
    struct LongMessage {
        key: Vec<u8>,
        iv: [u8; 12],
        aad: Vec<u8>,
        plaintext_len: usize,
        ciphertext: Vec<u8>,
        tag: [u8; 16],
    }

    /// The vectors of `gcm-long-messages.json`, which holds one
    /// `"field": value` on a line and `tag` at the end of a vector.
    fn long_messages() -> Vec<LongMessage> {
        use crate::xts::vectors::{unhex, vendored};

        let mut vectors = Vec::new();
        let mut vector = LongMessage::default();
        for line in vendored("independent/gcm-long-messages.json").lines() {
            let Some((name, value)) = line.trim().split_once(": ") else {
                continue;
            };
            let value = value.trim_end_matches(',').trim_matches('"');
            match name.trim_matches('"') {
                "key" => vector.key = unhex(value),
                "iv" => vector.iv = unhex(value).try_into().unwrap(),
                "aad" => vector.aad = unhex(value),
                "plaintext_len" => vector.plaintext_len = value.parse().unwrap(),
                "ciphertext" => vector.ciphertext = unhex(value),
                "tag" => {
                    vector.tag = unhex(value).try_into().unwrap();
                    vectors.push(core::mem::take(&mut vector));
                }
                _ => {}
            }
        }
        vectors
    }

    /// Both functions reproduce the answers of
    /// `scripts/gen-tls12-record-vectors.py`, which shares no code with this
    /// crate, for a message of 257 blocks and 9 bytes under each key size.
    /// The block counter carries out of its low byte at the 255th block. A
    /// failure lists each answer that differs.
    #[test]
    #[cfg_attr(miri, ignore = "reads a vector file, which Miri's isolation refuses")]
    fn gcm_long_message() {
        crate::test_support::start_module();
        let mut key_lens = Vec::new();
        let mut wrong = Vec::new();
        for v in long_messages() {
            assert_eq!(v.plaintext_len, 257 * 16 + 9);
            assert_eq!(v.ciphertext.len(), v.plaintext_len);
            assert_eq!(v.aad.len(), 20);
            let pt: Vec<u8> = (0..251).cycle().take(v.plaintext_len).collect();
            let mut k = GcmKey::new();
            k.set_key(&v.key).unwrap();

            let mut ct = std::vec![SENTINEL; v.plaintext_len];
            let sealed = gcm_encrypt(&k, &mut GivenIv(v.iv), &v.aad, &pt, &mut ct).unwrap();
            assert_eq!(sealed.iv, v.iv);
            let mut back = std::vec![SENTINEL; v.plaintext_len];
            let opened = gcm_decrypt(&k, &v.iv, &v.aad, &v.ciphertext, &v.tag, &mut back);
            for (what, holds) in [
                ("ciphertext", ct == v.ciphertext),
                ("tag", sealed.tag == v.tag),
                ("tag accepted", opened == Ok(())),
                ("plaintext", back == pt),
            ] {
                if !holds {
                    wrong.push((v.key.len(), what));
                }
            }
            key_lens.push(v.key.len());
        }
        assert_eq!(wrong, [], "(key bytes, answer) that differ");
        assert_eq!(key_lens, [16, 24, 32]);
    }

    /// A tag with any one bit flipped is refused with `TagMismatch` and the
    /// output holds its fill. A failure lists each case as the byte and the
    /// bit of the tag.
    #[test]
    fn gcm_decrypt_compares_every_tag_bit() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        assert!(PT.iter().all(|&b| b != SENTINEL));
        let mut ct = [0u8; 37];
        let sealed = gcm_encrypt(&k, &mut CountingRbg(1), b"aad", &PT, &mut ct).unwrap();
        let mut back = [SENTINEL; 37];
        let opened = gcm_decrypt(&k, &sealed.iv, b"aad", &ct, &sealed.tag, &mut back);
        assert_eq!((opened, back), (Ok(()), PT));

        let mut cases = 0;
        let mut not_refused = Vec::new();
        let mut output_changed = Vec::new();
        for byte in 0..sealed.tag.len() {
            for bit in 0..8 {
                let mut tag = sealed.tag;
                tag[byte] ^= 1 << bit;
                let mut out = [SENTINEL; 37];
                let result = gcm_decrypt(&k, &sealed.iv, b"aad", &ct, &tag, &mut out);
                if result != Err(ModeError::TagMismatch) {
                    not_refused.push((byte, bit));
                }
                if out != [SENTINEL; 37] {
                    output_changed.push((byte, bit));
                }
                cases += 1;
            }
        }
        assert_eq!(not_refused, [], "(byte, bit) not refused");
        assert_eq!(output_changed, [], "(byte, bit) with the output changed");
        assert_eq!(cases, 128);
    }

    /// An empty ciphertext opens under its own tag and is refused with
    /// `TagMismatch` under a wrong one, with and without associated data.
    #[test]
    fn gcm_empty_ciphertext_wrong_tag() {
        crate::test_support::start_module();
        let mut k = GcmKey::new();
        k.set_key(&KEY).unwrap();
        for aad in [&b""[..], b"aad"] {
            let sealed = gcm_encrypt(&k, &mut CountingRbg(1), aad, &[], &mut []).unwrap();
            let open = |tag| gcm_decrypt(&k, &sealed.iv, aad, &[], tag, &mut []);
            assert_eq!(open(&sealed.tag), Ok(()), "{aad:?}");
            let mut wrong = sealed.tag;
            wrong[7] ^= 0x10;
            assert_eq!(open(&wrong), Err(ModeError::TagMismatch), "{aad:?}");
        }
    }

    /// The drawn IV is held in a `Zeroizing<[u8; 12]>` buffer that is
    /// wiped before return: the production code passes that buffer to this
    /// function, whose parameter type is fixed here, so a change of the
    /// buffer's storage type does not compile. The core also copies the IV
    /// into the pre-counter block, which the crate's intermediate
    /// zeroization covers.
    const _: fn(&mut oxicrypt_zeroize::Zeroizing<[u8; 12]>) = crate::wipe::wipe_gcm_iv;

    /// The IV buffer is wiped through the crate's wipe seam on the success
    /// path, when the generator fails, and when the module enters its
    /// error state after the IV is drawn and before it is used. Each case
    /// runs in a process of its own so that the counter it reads counts
    /// only its own encryption.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn iv_bytes_never_outside_zeroizing_storage() {
        use crate::wipe::{WipedBuffer, seam::wipes};
        use oxicrypt_module::{Error, State, enter_error_state};

        /// Draws a good IV, then puts the module into its error state, so
        /// the encryption fails after generation.
        struct ErrorAfterDraw;

        impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ErrorAfterDraw {}

        impl Rbg for ErrorAfterDraw {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
                out.fill(0x5c);
                enter_error_state("GCM IV wipe test");
                Ok(())
            }

            fn strength_bits(&self) -> u32 {
                256
            }
        }

        crate::test_support::isolated(
            "modes::tests::iv_bytes_never_outside_zeroizing_storage",
            &["success", "rbg-failure", "error-after-draw", "too-weak"],
            |setting| {
                crate::test_support::start_module();
                let mut k = GcmKey::new();
                k.set_key(&KEY).unwrap();
                let mut ct = [SENTINEL; 37];
                assert_eq!(wipes(WipedBuffer::GcmIv), 0);
                let (result, expected_wipes) = match setting {
                    "success" => (
                        gcm_encrypt(&k, &mut CountingRbg(0), b"", &PT, &mut ct).map(|_| ()),
                        1,
                    ),
                    "rbg-failure" => (
                        gcm_encrypt(
                            &k,
                            &mut FailingRbg(RbgError::Uninstantiated),
                            b"",
                            &PT,
                            &mut ct,
                        )
                        .map(|_| ()),
                        1,
                    ),
                    "error-after-draw" => (
                        gcm_encrypt(&k, &mut ErrorAfterDraw, b"", &PT, &mut ct).map(|_| ()),
                        1,
                    ),
                    _ => (
                        gcm_encrypt(&k, &mut WeakRbg, b"", &PT, &mut ct).map(|_| ()),
                        0,
                    ),
                };
                let expected = match setting {
                    "success" => Ok(()),
                    "rbg-failure" => Err(ModeError::Rbg(RbgError::Uninstantiated)),
                    "error-after-draw" => Err(ModeError::Module(Error::NotOperational {
                        current: State::Error,
                    })),
                    _ => Err(ModeError::RbgTooWeak),
                };
                assert_eq!(result, expected, "{setting}");
                assert_eq!(wipes(WipedBuffer::GcmIv), expected_wipes, "{setting}");
                if setting != "success" {
                    assert_eq!(ct, [SENTINEL; 37], "{setting}");
                }
            },
        );
    }

    #[cfg(feature = "fault-injection")]
    mod intermediates {
        use super::{
            CbcKey, CountingRbg, CtrKey, GcmKey, KEY, ModeError, PT, SENTINEL, cbc_decrypt,
            cbc_encrypt, ctr, ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt,
        };
        use crate::block::EcbKey;
        use crate::ccm::ccm_decrypt_core;
        use crate::kw::{kw_wrap_core, kw_wrap_inverse_core, kwp_wrap_core, kwp_wrap_inverse_core};
        use crate::modes::{ctr_core, ecb_decrypt_core, gcm_encrypt_core, gf_mul};
        use crate::seam::{FailurePoint, fail_at};
        use crate::test_support::{FAILED, FailAt};
        use crate::wipe::WipedBuffer::{self, *};
        use crate::wipe::seam::wipes;
        use crate::xts::{Direction, xts_core};
        use crate::{
            CcmKey, KwKey, Tls12RecordKey, Tls13RecordKey, XtsKey, ccm_decrypt, ccm_encrypt,
            kw_unwrap, kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse,
            kwp_wrap, kwp_wrap_inverse, tls12_record, tls13_record, xts_decrypt, xts_encrypt,
        };
        use oxicrypt_module::{Rbg, RbgError, enter_error_state};
        use std::format;
        use std::vec::Vec;

        /// A new [`WipedBuffer`] variant does not compile until it has an
        /// arm here, which names its position in the list.
        fn design() -> [WipedBuffer; 33] {
            let design = [
                GcmIv,
                GcmHashKey,
                GcmPreCounterBlock,
                GcmCounter,
                GcmKeystream,
                GcmGhashState,
                GcmTagMask,
                GcmTag,
                CcmEncryptMacState,
                CcmEncryptTagMask,
                CcmEncryptKeystream,
                CcmMacState,
                CcmBlock,
                KwWrapBlock,
                KwBlock,
                KwUnwrapOutput,
                KwRegister,
                CtrCounter,
                CtrKeystream,
                KeyExpansionWord,
                GcmGhashOperand,
                KwWrapOutput,
                CcmPlaintextBlock,
                EcbBlock,
                CbcBlock,
                GcmSealTag,
                XtsTweak,
                XtsBlock,
                XtsStolen,
                RecordIvValue,
                RecordNonce,
                RecordPlaintext,
                RoundKeys,
            ];
            for (i, buffer) in design.into_iter().enumerate() {
                let position = match buffer {
                    GcmIv => 0,
                    GcmHashKey => 1,
                    GcmPreCounterBlock => 2,
                    GcmCounter => 3,
                    GcmKeystream => 4,
                    GcmGhashState => 5,
                    GcmTagMask => 6,
                    GcmTag => 7,
                    CcmEncryptMacState => 8,
                    CcmEncryptTagMask => 9,
                    CcmEncryptKeystream => 10,
                    CcmMacState => 11,
                    CcmBlock => 12,
                    KwWrapBlock => 13,
                    KwBlock => 14,
                    KwUnwrapOutput => 15,
                    KwRegister => 16,
                    CtrCounter => 17,
                    CtrKeystream => 18,
                    KeyExpansionWord => 19,
                    GcmGhashOperand => 20,
                    KwWrapOutput => 21,
                    CcmPlaintextBlock => 22,
                    EcbBlock => 23,
                    CbcBlock => 24,
                    GcmSealTag => 25,
                    XtsTweak => 26,
                    XtsBlock => 27,
                    XtsStolen => 28,
                    RecordIvValue => 29,
                    RecordNonce => 30,
                    RecordPlaintext => 31,
                    RoundKeys => 32,
                };
                assert_eq!(position, i, "{buffer:?}");
            }
            design
        }

        /// The wipes of one identity that a path must make.
        #[derive(Clone, Copy)]
        enum Expect {
            /// The path builds a known number of guards of the identity,
            /// one per guard, or none when it exits before building one.
            Exactly(u64),
            /// The count depends on how far the work ran (the key
            /// expansion wipes one word per expanded word).
            AtLeastOnce,
        }
        use Expect::{AtLeastOnce, Exactly};

        const GCM_SEAL: &[(WipedBuffer, Expect)] = &[
            (GcmIv, Exactly(1)),
            (GcmHashKey, Exactly(1)),
            (GcmPreCounterBlock, Exactly(1)),
            (GcmCounter, Exactly(1)),
            (GcmKeystream, Exactly(1)),
            (GcmGhashState, Exactly(1)),
            (GcmGhashOperand, AtLeastOnce),
            (GcmTagMask, Exactly(1)),
            (GcmTag, Exactly(1)),
            (GcmSealTag, Exactly(1)),
        ];
        const GCM_OPEN: &[(WipedBuffer, Expect)] = &[
            (GcmHashKey, Exactly(1)),
            (GcmPreCounterBlock, Exactly(1)),
            (GcmGhashState, Exactly(1)),
            (GcmGhashOperand, AtLeastOnce),
            (GcmTagMask, Exactly(1)),
            (GcmTag, Exactly(1)),
            (GcmCounter, Exactly(1)),
            (GcmKeystream, Exactly(1)),
        ];
        const GCM_MISMATCH: &[(WipedBuffer, Expect)] = &[
            (GcmHashKey, Exactly(1)),
            (GcmPreCounterBlock, Exactly(1)),
            (GcmGhashState, Exactly(1)),
            (GcmGhashOperand, AtLeastOnce),
            (GcmTagMask, Exactly(1)),
            (GcmTag, Exactly(1)),
            (GcmCounter, Exactly(0)),
            (GcmKeystream, Exactly(0)),
        ];
        const GCM_GCTR_ERROR: &[(WipedBuffer, Expect)] = &[
            (GcmHashKey, Exactly(1)),
            (GcmPreCounterBlock, Exactly(1)),
            (GcmCounter, Exactly(1)),
            (GcmKeystream, Exactly(1)),
            (GcmGhashState, Exactly(0)),
            (GcmGhashOperand, Exactly(0)),
            (GcmTagMask, Exactly(0)),
            (GcmTag, Exactly(0)),
            (GcmSealTag, Exactly(0)),
        ];
        const CCM_SEAL: &[(WipedBuffer, Expect)] = &[
            (CcmEncryptMacState, Exactly(1)),
            (CcmEncryptTagMask, Exactly(1)),
            (CcmEncryptKeystream, Exactly(1)),
            (CcmPlaintextBlock, Exactly(1)),
        ];
        /// `ccm_open` holds one MAC state and three 16-byte blocks.
        const CCM_OPEN: &[(WipedBuffer, Expect)] = &[
            (CcmMacState, Exactly(1)),
            (CcmBlock, Exactly(3)),
            (CcmPlaintextBlock, Exactly(0)),
        ];
        const CTR: &[(WipedBuffer, Expect)] =
            &[(CtrCounter, Exactly(1)), (CtrKeystream, Exactly(1))];
        const ECB: &[(WipedBuffer, Expect)] = &[(EcbBlock, Exactly(1))];
        const CBC: &[(WipedBuffer, Expect)] = &[(CbcBlock, Exactly(1))];
        const WRAP: &[(WipedBuffer, Expect)] = &[
            (KwWrapBlock, Exactly(1)),
            (KwRegister, Exactly(1)),
            (KwWrapOutput, Exactly(0)),
        ];
        const WRAP_REFUSED: &[(WipedBuffer, Expect)] = &[
            (KwWrapBlock, Exactly(1)),
            (KwRegister, Exactly(1)),
            (KwWrapOutput, Exactly(1)),
        ];
        /// A wrap length refusal returns before the wrap writes anything.
        const WRAP_LENGTH_REFUSED: &[(WipedBuffer, Expect)] = &[
            (KwWrapBlock, Exactly(0)),
            (KwRegister, Exactly(0)),
            (KwWrapOutput, Exactly(0)),
        ];
        const UNWRAP: &[(WipedBuffer, Expect)] = &[(KwBlock, Exactly(1)), (KwRegister, Exactly(1))];
        const UNWRAP_REFUSED: &[(WipedBuffer, Expect)] = &[
            (KwBlock, Exactly(1)),
            (KwRegister, Exactly(1)),
            (KwUnwrapOutput, Exactly(1)),
        ];
        const XTS: &[(WipedBuffer, Expect)] = &[
            (XtsTweak, Exactly(1)),
            (XtsBlock, Exactly(1)),
            (XtsStolen, Exactly(0)),
        ];
        /// A partial last block takes the tweaks of two blocks at once.
        const XTS_PARTIAL: &[(WipedBuffer, Expect)] = &[
            (XtsTweak, Exactly(2)),
            (XtsBlock, Exactly(1)),
            (XtsStolen, Exactly(1)),
        ];
        const RECORD_SEAL: &[(WipedBuffer, Expect)] =
            &[(RecordNonce, Exactly(1)), (RecordPlaintext, Exactly(1))];
        /// A TLS 1.2 seal takes the caller's content as its plaintext and
        /// makes no copy of it.
        const RECORD_SEAL_TLS12: &[(WipedBuffer, Expect)] = RECORD_OPEN;
        const RECORD_OPEN: &[(WipedBuffer, Expect)] =
            &[(RecordNonce, Exactly(1)), (RecordPlaintext, Exactly(0))];
        /// The module error is detected on entry to the GCM core, before
        /// H or J0 is built.
        const GCM_MODULE_ERROR: &[(WipedBuffer, Expect)] = &[
            (GcmIv, Exactly(1)),
            (GcmSealTag, Exactly(1)),
            (GcmHashKey, Exactly(0)),
            (GcmPreCounterBlock, Exactly(0)),
        ];

        type Wrap = fn(&KwKey, &[u8], &mut [u8]) -> Result<usize, ModeError>;

        type CoreWrap = fn(&FailAt, &[u8], &mut [u8]) -> Result<(), ModeError>;

        struct ErrorAfterDraw;

        impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for ErrorAfterDraw {}

        impl Rbg for ErrorAfterDraw {
            fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
                out.fill(0x5c);
                enter_error_state("intermediate wipe test");
                Ok(())
            }

            fn strength_bits(&self) -> u32 {
                256
            }
        }

        fn path(name: &str, expected: &[(WipedBuffer, Expect)], body: impl FnOnce()) {
            let before: Vec<u64> = expected.iter().map(|(b, _)| wipes(*b)).collect();
            body();
            for (&(buffer, expect), before) in expected.iter().zip(before) {
                let made = wipes(buffer) - before;
                match expect {
                    Exactly(n) => assert_eq!(made, n, "{name}: {buffer:?} wiped {made} times"),
                    AtLeastOnce => assert!(made >= 1, "{name}: {buffer:?} was not wiped"),
                }
            }
        }

        fn gcm_paths(gcm: &GcmKey) {
            let mut ct = [0u8; 37];
            let mut sealed = None;
            path("GCM encrypt", GCM_SEAL, || {
                sealed = Some(gcm_encrypt(gcm, &mut CountingRbg(0), b"aad", &PT, &mut ct));
            });
            let sealed = sealed.unwrap().unwrap();
            path("GCM decrypt", GCM_OPEN, || {
                let mut back = [0u8; 37];
                let r = gcm_decrypt(gcm, &sealed.iv, b"aad", &ct, &sealed.tag, &mut back);
                assert_eq!((r, back), (Ok(()), PT));
            });
            path("GCM decrypt, tag mismatch", GCM_MISMATCH, || {
                let mut bad = sealed.tag;
                bad[0] ^= 1;
                let mut back = [0u8; 37];
                let r = gcm_decrypt(gcm, &sealed.iv, b"aad", &ct, &bad, &mut back);
                assert_eq!(r, Err(ModeError::TagMismatch));
            });
            // Call 1 computes H; call 3 is the second GCTR block.
            path("GCM encrypt, cipher error mid-GCTR", GCM_GCTR_ERROR, || {
                let mut cipher = FailAt::new(3);
                cipher.set_key();
                let mut ct = [0u8; 37];
                let mut tag = [0u8; 16];
                let iv = [0x2d; 12];
                let r = gcm_encrypt_core(&cipher, &gf_mul, &iv, b"aad", &PT, &mut ct, &mut tag);
                assert_eq!(r, Err(ModeError::Module(FAILED)));
            });
        }

        fn ccm_paths(ccm: &CcmKey) {
            let nonce = [0x1cu8; 13];
            let mut ct = [0u8; 37];
            let mut tag = [0u8; 16];
            path("CCM encrypt", CCM_SEAL, || {
                let r = ccm_encrypt(ccm, &nonce, b"aad", &PT, &mut ct, &mut tag);
                assert_eq!(r, Ok(()));
            });
            path("CCM decrypt", CCM_OPEN, || {
                let mut back = [0u8; 37];
                let r = ccm_decrypt(ccm, &nonce, b"aad", &ct, &tag, &mut back);
                assert_eq!((r, back), (Ok(()), PT));
            });
            path("CCM decrypt, tag mismatch", CCM_OPEN, || {
                let mut bad = tag;
                bad[0] ^= 1;
                let mut back = [0u8; 37];
                let r = ccm_decrypt(ccm, &nonce, b"aad", &ct, &bad, &mut back);
                assert_eq!(r, Err(ModeError::TagMismatch));
            });
            // Calls 1 and 2 MAC B0 and the associated data, call 3 is the
            // first keystream block and call 4 MACs the first payload
            // block.
            path("CCM decrypt, cipher error mid-CBC-MAC", CCM_OPEN, || {
                let mut cipher = FailAt::new(4);
                cipher.set_key();
                let mut back = [SENTINEL; 37];
                let r = ccm_decrypt_core(&cipher, &nonce, b"aad", &ct, &tag, &mut back);
                assert_eq!(r, Err(ModeError::Module(FAILED)));
                assert_eq!(cipher.calls.get(), 4);
                assert_eq!(back, [SENTINEL; 37]);
            });
        }

        fn ctr_paths(key: &CtrKey) {
            let counter = [0xf0u8; 16];
            path("CTR", CTR, || {
                let mut ct = [0u8; 37];
                assert_eq!(ctr(key, &counter, &PT, &mut ct), Ok(()));
            });
            path("CTR, cipher error mid-stream", CTR, || {
                let mut cipher = FailAt::new(2);
                cipher.set_key();
                let mut ct = [0u8; 37];
                let r = ctr_core(&cipher, &counter, &PT, &mut ct);
                assert_eq!(r, Err(ModeError::Module(FAILED)));
            });
        }

        fn ecb_cbc_paths(ecb: &EcbKey, cbc: &CbcKey) {
            let pt = [0x3eu8; 48];
            let iv = [0x0fu8; 16];
            let mut ct = [0u8; 48];
            path("ECB encrypt", ECB, || {
                assert_eq!(ecb_encrypt(ecb, &pt, &mut ct), Ok(()));
            });
            path("ECB decrypt", ECB, || {
                let mut back = [0u8; 48];
                assert_eq!((ecb_decrypt(ecb, &ct, &mut back), back), (Ok(()), pt));
            });
            path("ECB decrypt, cipher error mid-stream", ECB, || {
                let mut cipher = FailAt::new(2);
                cipher.set_key();
                let mut back = [SENTINEL; 48];
                let r = ecb_decrypt_core(&cipher, &ct, &mut back);
                assert_eq!(r, Err(ModeError::Module(FAILED)));
            });
            path("CBC encrypt", CBC, || {
                assert_eq!(cbc_encrypt(cbc, &iv, &pt, &mut ct), Ok(()));
            });
            path("CBC decrypt", CBC, || {
                let mut back = [0u8; 48];
                let r = cbc_decrypt(cbc, &iv, &ct, &mut back);
                assert_eq!((r, back), (Ok(()), pt));
            });
        }

        fn kw_paths(kw: &KwKey) {
            let wraps: [(&str, Wrap, Wrap, usize); 6] = [
                (
                    "KW",
                    |k, p, c| kw_wrap(k, p, c).map(|()| p.len() + 8),
                    |k, c, p| kw_unwrap(k, c, p).map(|()| p.len()),
                    24,
                ),
                (
                    "KW inverse",
                    |k, p, c| kw_wrap_inverse(k, p, c).map(|()| p.len() + 8),
                    |k, c, p| kw_unwrap_inverse(k, c, p).map(|()| p.len()),
                    24,
                ),
                ("KWP", kwp_wrap, kwp_unwrap, 24),
                ("KWP inverse", kwp_wrap_inverse, kwp_unwrap_inverse, 24),
                ("KWP one block", kwp_wrap, kwp_unwrap, 5),
                (
                    "KWP inverse one block",
                    kwp_wrap_inverse,
                    kwp_unwrap_inverse,
                    5,
                ),
            ];
            for (name, wrap, unwrap, len) in wraps {
                let key_data = [0xc3u8; 24];
                let mut wrapped = [0u8; 32];
                let mut n = 0;
                path(&format!("{name} wrap"), WRAP, || {
                    n = wrap(kw, &key_data[..len], &mut wrapped).unwrap();
                });
                let wrapped = &mut wrapped[..n];
                path(&format!("{name} unwrap"), UNWRAP, || {
                    let mut out = [0u8; 24];
                    let got = unwrap(kw, wrapped, &mut out[..n - 8]).unwrap();
                    assert_eq!(&out[..got], &key_data[..len], "{name}");
                });
                wrapped[0] ^= 1;
                path(
                    &format!("{name} unwrap, ICV failure"),
                    UNWRAP_REFUSED,
                    || {
                        let mut out = [0u8; 24];
                        let r = unwrap(kw, wrapped, &mut out[..n - 8]);
                        assert_eq!(r, Err(ModeError::TagMismatch), "{name}");
                    },
                );
            }

            let cores: [(&str, CoreWrap); 4] = [
                ("KW", kw_wrap_core::<FailAt>),
                ("KW inverse", kw_wrap_inverse_core::<FailAt>),
                ("KWP", kwp_wrap_core::<FailAt>),
                ("KWP inverse", kwp_wrap_inverse_core::<FailAt>),
            ];
            for (name, wrap) in cores {
                path(
                    &format!("{name} wrap, cipher error mid-W"),
                    WRAP_REFUSED,
                    || {
                        let mut cipher = FailAt::new(2);
                        cipher.set_key();
                        let mut wrapped = [SENTINEL; 32];
                        let r = wrap(&cipher, &[0xc3u8; 24], &mut wrapped);
                        assert_eq!(r, Err(ModeError::Module(FAILED)), "{name}");
                    },
                );
            }

            // A 24-byte plaintext wraps to 32 bytes; a 31-byte output is
            // the wrong size for KW and too short for KWP.
            let refusals: [(&str, Wrap); 4] = [
                ("KW", |k, p, c| kw_wrap(k, p, c).map(|()| 0)),
                ("KW inverse", |k, p, c| kw_wrap_inverse(k, p, c).map(|()| 0)),
                ("KWP", kwp_wrap),
                ("KWP inverse", kwp_wrap_inverse),
            ];
            for (name, wrap) in refusals {
                path(
                    &format!("{name} wrap, output length refused"),
                    WRAP_LENGTH_REFUSED,
                    || {
                        let mut wrapped = [SENTINEL; 31];
                        let r = wrap(kw, &[0xc3u8; 24], &mut wrapped);
                        assert_eq!(r, Err(ModeError::LengthMismatch), "{name}");
                        assert_eq!(wrapped, [SENTINEL; 31], "{name}");
                    },
                );
            }
        }

        /// A TLS 1.3 record sealed and opened, one whose tag does not
        /// verify, and a cipher error at the second block of a seal.
        fn record_paths() {
            const CONTENT: &[u8; 37] = &PT;
            let iv = [0x1c; 12];
            let (mut sealing, mut opening) = (Tls13RecordKey::new(), Tls13RecordKey::new());
            sealing.set_seal_key(&KEY, &iv).unwrap();
            opening.set_open_key(&KEY, &iv).unwrap();
            let mut record = [0u8; 5 + 37 + 1 + 16];
            path("TLS 1.3 seal", RECORD_SEAL, || {
                let sealed = sealing.seal(23, CONTENT, 0, &mut record);
                assert_eq!(sealed, Ok(record.len()));
            });
            path("TLS 1.3 open", RECORD_OPEN, || {
                let opened = opening.open(&record, &mut [0u8; 38]);
                assert_eq!(opened, Ok((23, 37)));
            });
            path("TLS 1.3 open, tag mismatch", RECORD_OPEN, || {
                let opened = opening.open(&record, &mut [0u8; 38]);
                assert_eq!(opened, Err(ModeError::TagMismatch));
            });
            // Call 1 computes H; call 3 is the second GCTR block.
            path("TLS 1.3 seal, cipher error mid-GCTR", RECORD_SEAL, || {
                let mut cipher = FailAt::new(3);
                cipher.set_key();
                let sealed =
                    tls13_record::seal_core(&cipher, &gf_mul, &iv, 0, 23, CONTENT, &mut record);
                assert_eq!(sealed, Err(ModeError::Module(FAILED)));
            });
            path("TLS 1.3 key drop", &[(RecordIvValue, Exactly(1))], || {
                drop(sealing);
            });
        }

        /// The counterpart of [`record_paths`] for TLS 1.2.
        fn tls12_record_paths() {
            const CONTENT: &[u8; 37] = &PT;
            let salt = [0x1c; 4];
            let (mut sealing, mut opening) = (Tls12RecordKey::new(), Tls12RecordKey::new());
            sealing.set_seal_key(&KEY, &salt).unwrap();
            opening.set_open_key(&KEY, &salt).unwrap();
            let mut record = [0u8; 5 + 8 + 37 + 16];
            path("TLS 1.2 seal", RECORD_SEAL_TLS12, || {
                let sealed = sealing.seal(23, CONTENT, &mut record);
                assert_eq!(sealed, Ok(record.len()));
            });
            path("TLS 1.2 open", RECORD_OPEN, || {
                let opened = opening.open(&record, &mut [0u8; 37]);
                assert_eq!(opened, Ok((23, 37)));
            });
            path("TLS 1.2 open, tag mismatch", RECORD_OPEN, || {
                let opened = opening.open(&record, &mut [0u8; 37]);
                assert_eq!(opened, Err(ModeError::TagMismatch));
            });
            // Call 1 computes H; call 3 is the second GCTR block.
            path(
                "TLS 1.2 seal, cipher error mid-GCTR",
                RECORD_SEAL_TLS12,
                || {
                    let mut cipher = FailAt::new(3);
                    cipher.set_key();
                    let sealed = tls12_record::seal_core(
                        &cipher,
                        &gf_mul,
                        &salt,
                        0,
                        23,
                        CONTENT,
                        &mut record,
                    );
                    assert_eq!(sealed, Err(ModeError::Module(FAILED)));
                },
            );
            path("TLS 1.2 key drop", &[(RecordIvValue, Exactly(1))], || {
                drop(sealing);
            });
        }

        /// Sets `key` for data units of `len` bytes.
        fn set_xts_key(key: &mut XtsKey, len: usize) {
            key.set_key(&[[0x71; 32], [0x2c; 32]].concat(), len)
                .unwrap();
        }

        /// XTS in `direction` over a data unit of `len` bytes, 32 to 48: a
        /// success, and a refusal of each block call on the data in turn.
        /// The refusal of the first leaves the caller's output as it was.
        /// Each later one comes after a block is written, and leaves the
        /// output zero.
        fn xts_paths(direction: Direction, len: usize) {
            let wiped = if len % 16 == 0 { XTS } else { XTS_PARTIAL };
            let mut key = XtsKey::new();
            set_xts_key(&mut key, len);
            let input = &[0x99u8; 48][..len];
            let name = format!("XTS {direction:?}, {len} bytes");
            path(&name, wiped, || {
                assert_eq!(xts(direction, &key, input, &mut [0u8; 48][..len]), Ok(()));
            });
            for refused in 1..=len.div_ceil(16) as u64 {
                let name = format!("{name}, data block call {refused} refused");
                // The first block is whole and comes before any stealing.
                let wiped = if refused == 1 { XTS } else { wiped };
                path(&name, wiped, || {
                    let (mut data, mut tweak) = (FailAt::new(refused), FailAt::new(u64::MAX));
                    data.set_key();
                    tweak.set_key();
                    let mut out = [SENTINEL; 48];
                    let r = xts_core(direction, &data, &tweak, &[7; 16], input, &mut out[..len]);
                    assert_eq!(r, Err(ModeError::Module(FAILED)), "{name}");
                    let calls = (data.calls.get(), tweak.calls.get());
                    assert_eq!(calls, (refused, 1), "{name}");
                    let left = if refused == 1 { SENTINEL } else { 0 };
                    assert!(out[..len].iter().all(|&b| b == left), "{name}: {out:?}");
                });
            }
        }

        fn xts(
            direction: Direction,
            key: &XtsKey,
            input: &[u8],
            out: &mut [u8],
        ) -> Result<(), ModeError> {
            match direction {
                Direction::Encrypt => xts_encrypt(key, 7, input, out),
                Direction::Decrypt => xts_decrypt(key, 7, input, out),
            }
        }

        /// The tweak, the working block and the stolen bytes of XTS are
        /// wiped in each direction, with and without a partial last block:
        /// on success, when the cipher refuses any one block of the data,
        /// the last of the two that the stolen bytes pass between included,
        /// and when the final state check refuses the result. A refused
        /// block leaves the output zero, or as it was when no block had been
        /// written. Each setting runs in a process of its
        /// own, whose module the last of these fails.
        #[test]
        fn xts_intermediates_zeroized() {
            crate::test_support::isolated(
                "modes::tests::intermediates::xts_intermediates_zeroized",
                &["encrypt 48", "encrypt 45", "decrypt 48", "decrypt 45"],
                |setting| {
                    let (direction, len) = setting.split_once(' ').unwrap();
                    let direction = match direction {
                        "encrypt" => Direction::Encrypt,
                        _ => Direction::Decrypt,
                    };
                    let len: usize = len.parse().unwrap();
                    crate::test_support::start_module();
                    xts_paths(direction, len);

                    let mut key = XtsKey::new();
                    set_xts_key(&mut key, len);
                    let wiped = if len % 16 == 0 { XTS } else { XTS_PARTIAL };
                    path(&format!("XTS {setting}, refused at the end"), wiped, || {
                        fail_at(FailurePoint::Computed, 0);
                        let mut out = [SENTINEL; 48];
                        let r = xts(direction, &key, &[0x99; 48][..len], &mut out[..len]);
                        assert_eq!(r, Err(ModeError::Module(FAILED)), "{setting}");
                    });
                },
            );
        }

        /// The secret intermediates of the ECB, CBC, CTR, GCM, CCM, KW, KWP,
        /// XTS and TLS record paths are wiped through the seam (SP 800-38A
        /// §6.1, §6.2 and §6.5, SP 800-38D §5.3, SP 800-38C §6, SP 800-38F
        /// §6, IEEE Std 1619-2007 §5, RFC 8446 §5.3, RFC 5288 §3). The exits
        /// driven are: success of every operation; a GCM, a CCM and a record
        /// tag mismatch; a KW and KWP ICV failure in each direction; a cipher
        /// error mid-stream in ECB decryption and CTR, mid-GCTR in GCM
        /// encryption and in a seal, mid-CBC-MAC in CCM decryption, at each
        /// data block of an XTS data unit with a partial block and mid-W in
        /// each KW and KWP wrap; a KW and KWP wrap length refusal in each
        /// direction, which wipes nothing; the setting of a key and the drop
        /// of one, each of which wipes its round-key schedule once; and a
        /// module error after the GCM IV draw. Not driven: the other
        /// parameter and length refusals, which return before any guard is
        /// built; cipher errors in ECB encryption, CBC, GCM decryption, CCM
        /// encryption, the CCM output pass, the GCM tag mask and KW and KWP
        /// unwrap. Each path is checked against the counters read just before
        /// it, for an exact count where the path's guards are known and at
        /// least one where the count depends on the work done. The paths run
        /// in sequence in one process of their own, the module error last
        /// because the error state is terminal. The run then fails naming any
        /// listed identity that no path wiped.
        #[test]
        fn intermediates_zeroized_on_all_paths() {
            crate::test_support::isolated(
                "modes::tests::intermediates::intermediates_zeroized_on_all_paths",
                &["all paths"],
                |_| {
                    crate::test_support::start_module();
                    let (mut gcm, mut ccm, mut kw) = (GcmKey::new(), CcmKey::new(), KwKey::new());
                    let (mut ctr_key, mut cbc) = (CtrKey::new(), CbcKey::new());
                    path(
                        "key expansion",
                        &[(KeyExpansionWord, AtLeastOnce), (RoundKeys, Exactly(5))],
                        || {
                            gcm.set_key(&KEY).unwrap();
                            ccm.set_key(&KEY, 16).unwrap();
                            kw.set_key(&KEY).unwrap();
                            ctr_key.set_key(&KEY).unwrap();
                            cbc.set_key(&KEY).unwrap();
                        },
                    );
                    let mut ecb = EcbKey::new();
                    ecb.set_key(&KEY).unwrap();
                    gcm_paths(&gcm);
                    ccm_paths(&ccm);
                    ctr_paths(&ctr_key);
                    ecb_cbc_paths(&ecb, &cbc);
                    path("key drop", &[(RoundKeys, Exactly(1))], || drop(ecb));
                    kw_paths(&kw);
                    for direction in [Direction::Encrypt, Direction::Decrypt] {
                        xts_paths(direction, 45);
                    }
                    record_paths();
                    tls12_record_paths();
                    path(
                        "GCM encrypt, module error after the IV draw",
                        GCM_MODULE_ERROR,
                        || {
                            let mut ct = [SENTINEL; 37];
                            let r = gcm_encrypt(&gcm, &mut ErrorAfterDraw, b"aad", &PT, &mut ct);
                            assert_eq!(r.map(|_| ()), Err(ModeError::Module(FAILED)));
                            assert_eq!(ct, [SENTINEL; 37]);
                        },
                    );

                    let unwiped: Vec<WipedBuffer> =
                        design().into_iter().filter(|b| wipes(*b) == 0).collect();
                    assert!(unwiped.is_empty(), "never wiped: {unwiped:?}");
                },
            );
        }
    }
}

/// The accelerated and portable GHASH multiplications give the same product.
/// The test turns the acceleration setting on in a process of its own.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod ghash_accel_oracle {
    use super::{gf_mul, gf_mul_portable};
    use crate::seam::{Run, runs};
    use crate::test_support::accelerated;
    use oxicrypt_aes_accel::pclmul;

    /// The product through the dispatch site, which must run no portable
    /// multiplication.
    fn dispatched(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
        let mut out = *x;
        let before = runs(Run::PortableMultiplication);
        gf_mul(&mut out, y);
        assert_eq!(runs(Run::PortableMultiplication), before);
        out
    }

    /// Tiny self-contained xorshift128+ PRNG — deterministic, no extra
    /// dependency, reproducible from a fixed seed. Good enough to spray
    /// the GF(2^128) input space for the oracle.
    struct XorShift128p {
        s0: u64,
        s1: u64,
    }

    impl XorShift128p {
        fn new(seed: u64) -> Self {
            // SplitMix64-style seeding so a single u64 seed yields a
            // well-mixed 128-bit state (avoids the all-zero fixed point).
            let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut next = || {
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut x = z;
                x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                x ^ (x >> 31)
            };
            Self {
                s0: next(),
                s1: next(),
            }
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.s0;
            let y = self.s1;
            self.s0 = y;
            x ^= x << 23;
            self.s1 = x ^ y ^ (x >> 17) ^ (y >> 26);
            self.s1.wrapping_add(y)
        }

        fn fill_block(&mut self) -> [u8; 16] {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&self.next_u64().to_le_bytes());
            b[8..].copy_from_slice(&self.next_u64().to_le_bytes());
            b
        }
    }

    const CASES: usize = 50_000;

    #[test]
    fn accel_ghash_matches_portable_byte_exact() {
        accelerated(
            "modes::ghash_accel_oracle::accel_ghash_matches_portable_byte_exact",
            "pclmul",
            [pclmul::available, pclmul::tested],
            compare_products,
        );
    }

    fn compare_products() {
        let mut rng = XorShift128p::new(0x0C1C_8A54_6A45_5701);

        // A handful of structured edge cases up front, then the random
        // spray. Edge cases stress the reduction's lane-crossing and
        // high-bit handling.
        let edge: &[([u8; 16], [u8; 16])] = &[
            ([0u8; 16], [0u8; 16]),
            ([0xFFu8; 16], [0xFFu8; 16]),
            (
                [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ),
            (
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (
                [0xFFu8; 16],
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
        ];
        for (x, y) in edge {
            let mut want = *x;
            gf_mul_portable(&mut want, y);
            assert_eq!(
                dispatched(x, y),
                want,
                "GHASH accel != portable on edge case x={x:02x?} y={y:02x?}"
            );
        }

        for i in 0..CASES {
            let x = rng.fill_block();
            let y = rng.fill_block();
            let mut want = x;
            gf_mul_portable(&mut want, &y);
            assert_eq!(
                dispatched(&x, &y),
                want,
                "GHASH accel != portable at random case {i}: x={x:02x?} y={y:02x?}"
            );
        }
    }
}
