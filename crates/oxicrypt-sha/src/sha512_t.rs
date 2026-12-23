//! SHA-512/224 and SHA-512/256 per FIPS 180-4 §6.6 and §6.7: SHA-512 with
//! other initial hash values, truncated to 28 and 32 bytes.

use crate::CAST_SPLIT;
use crate::refusal::{Refusal, fail_by_value_form};
use crate::sha512::{BLOCK_SIZE as SHA512_BLOCK, Sha512State};
use oxicrypt_module::{
    Error, SelfTestFailure, SelfTestStarted, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};

// ========================================================================
// SHA-512/224
// ========================================================================

/// Output length of SHA-512/224 in bytes.
pub const DIGEST_SIZE_224: usize = 28;

/// Input block length of SHA-512/224 in bytes, the same as SHA-512.
pub const BLOCK_SIZE_224: usize = SHA512_BLOCK;

/// SHA-512/224 initial hash value (FIPS 180-4 §5.3.6.1).
const H0_224: [u64; 8] = [
    0x8c3d_37c8_1954_4da2,
    0x73e1_9966_89dc_d4d6,
    0x1dfa_b7ae_32ff_9c82,
    0x679d_d514_582f_9fcf,
    0x0f6d_2b69_7bd4_4da8,
    0x77e3_6f73_04c4_8942,
    0x3f9d_85a8_6a1d_36c8,
    0x1112_e6ad_91d6_92a1,
];

/// SHA-512/224 streaming hasher.
///
/// A message is at most 2^64 − 1 bytes.
#[derive(Clone)]
pub struct Sha512_224 {
    inner: Sha512State,
}

impl Sha512_224 {
    /// Creates a new SHA-512/224 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha512_224`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha512_224)?;
        Ok(Self::new_unguarded())
    }

    /// Constructor without the operational and profile gates, for the
    /// power-up self-test and for algorithm crates that compose this hash.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
    /// admits the call.
    #[doc(hidden)]
    pub fn new_internal() -> Result<Self, Error> {
        require_self_test_started()?;
        Ok(Self::new_unguarded())
    }

    /// The initial state, built without a read of the module state.
    #[doc(hidden)]
    #[must_use]
    pub const fn initial_state() -> Self {
        Self::new_unguarded()
    }

    /// The initial state. It checks no module state.
    pub(crate) const fn new_unguarded() -> Self {
        Self {
            inner: Sha512State::with_iv(H0_224),
        }
    }

    /// Feeds `data` into the hasher.
    ///
    /// Outside the operational and self-test states, or when `data` takes
    /// the message past 2^64 − 1 bytes, it compresses nothing, zeroizes the
    /// hasher and refuses it; the output call returns the error.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Writes the 28-byte digest into `out`, only on success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// before and after the computation, or when an update found it outside
    /// the operational and self-test states, and [`Error::InvalidInput`]
    /// when the message passed 2^64 − 1 bytes.
    pub fn finalize_into(mut self, out: &mut [u8; DIGEST_SIZE_224]) -> Result<(), Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_operational_for_output()?;
        self.inner.write(out);
        Ok(())
    }

    /// Returns the 28-byte digest. It is for public input; for a secret use
    /// [`Self::finalize_into`].
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into`], except that it also returns a digest on
    /// the thread running the power-up self-tests.
    pub fn finalize(mut self) -> Result<[u8; DIGEST_SIZE_224], Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_self_test_started()?;
        let mut out = [0u8; DIGEST_SIZE_224];
        self.inner.write(&mut out);
        Ok(out)
    }

    /// [`Self::finalize_into`] for a caller that holds proof of its own
    /// state check and makes the release check itself.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the message passed 2^64 − 1
    /// bytes and [`Error::NotOperational`] when an update found the module
    /// outside the operational and self-test states. `out` is then
    /// unchanged.
    #[doc(hidden)]
    pub fn finalize_into_with(
        mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; DIGEST_SIZE_224],
    ) -> Result<(), Error> {
        self.inner.pad()?;
        self.inner.write(out);
        Ok(())
    }

    /// [`Self::finalize_into_with`] for a hasher that cannot be moved: it
    /// zeroizes the hasher where it lies and leaves it refused.
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into_with`], and [`Error::InvalidInput`] on a
    /// hasher this function has already finalized.
    #[doc(hidden)]
    pub fn finalize_in_place(
        &mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; DIGEST_SIZE_224],
    ) -> Result<(), Error> {
        self.inner.pad()?;
        self.inner.write(out);
        self.inner.refuse(Refusal::Input);
        Ok(())
    }

    /// The error of a refused hasher.
    #[doc(hidden)]
    #[must_use]
    pub fn refusal(&self) -> Option<Error> {
        self.inner.refused.map(Refusal::error)
    }

    /// Zeroizes the hasher where it lies and leaves it refused.
    #[doc(hidden)]
    pub fn refuse_in_place(&mut self) {
        self.inner.refuse(Refusal::Input);
    }

    /// The by-value form of [`Self::finalize_into_with`]. It is for public
    /// input; for a secret use [`Self::finalize_into_with`].
    ///
    /// For a hasher that refuses it returns zeros and puts the module in its
    /// error state.
    #[doc(hidden)]
    #[must_use]
    pub fn finalize_with(mut self, _started: &SelfTestStarted) -> [u8; DIGEST_SIZE_224] {
        let mut out = [0u8; DIGEST_SIZE_224];
        if self.inner.pad().is_ok() {
            self.inner.write(&mut out);
        } else {
            fail_by_value_form();
        }
        out
    }

    /// Sets the byte counter to `bytes` and the buffer to `bytes` modulo
    /// the block length zero bytes, for a test at the length bound.
    #[cfg(any(test, feature = "fault-injection"))]
    #[doc(hidden)]
    pub fn preset_message_len(&mut self, bytes: u64) {
        self.inner.preset_message_len(bytes);
    }
}

impl core::fmt::Debug for Sha512_224 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512_224").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
crate::seam::inspect_inner!(Sha512_224);

/// One-shot SHA-512/224. It is for public input; for a secret use
/// [`sha512_224_into`].
///
/// # Errors
///
/// As [`sha512_224_into`].
pub fn sha512_224(data: &[u8]) -> Result<[u8; DIGEST_SIZE_224], Error> {
    let mut h = Sha512_224::new()?;
    h.update(data);
    let mut out = [0u8; DIGEST_SIZE_224];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA-512/224 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha512_224`].
pub fn sha512_224_into(data: &[u8], out: &mut [u8; DIGEST_SIZE_224]) -> Result<(), Error> {
    let mut h = Sha512_224::new()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA-512/224, over a NIST CAVP
/// long-message vector (`SHA512_224LongMsg.rsp`, Len=2608).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test_224() -> Result<(), SelfTestFailure> {
    vector_self_test_224(
        &oxicrypt_test_vectors::SHA_512_224_MSG,
        &oxicrypt_test_vectors::SHA_512_224_MD,
    )
}

/// [`self_test_224`] over the message `msg` with the digest `md`.
pub(crate) fn vector_self_test_224(
    msg: &[u8],
    md: &[u8; DIGEST_SIZE_224],
) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha512_224::new_internal().map_err(|_| SelfTestFailure)?;
    let (head, tail) = msg.split_at_checked(CAST_SPLIT).ok_or(SelfTestFailure)?;
    h.update(head);
    h.update(tail);
    let mut digest = [0u8; DIGEST_SIZE_224];
    h.finalize_into_with(&started, &mut digest)
        .map_err(|_| SelfTestFailure)?;
    if digest == *md {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

// ========================================================================
// SHA-512/256
// ========================================================================

/// Output length of SHA-512/256 in bytes.
pub const DIGEST_SIZE_256: usize = 32;

/// Input block length of SHA-512/256 in bytes, the same as SHA-512.
pub const BLOCK_SIZE_256: usize = SHA512_BLOCK;

/// SHA-512/256 initial hash value (FIPS 180-4 §5.3.6.2).
const H0_256: [u64; 8] = [
    0x2231_2194_fc2b_f72c,
    0x9f55_5fa3_c84c_64c2,
    0x2393_b86b_6f53_b151,
    0x9638_7719_5940_eabd,
    0x9628_3ee2_a88e_ffe3,
    0xbe5e_1e25_5386_3992,
    0x2b01_99fc_2c85_b8aa,
    0x0eb7_2ddc_81c5_2ca2,
];

/// SHA-512/256 streaming hasher.
///
/// A message is at most 2^64 − 1 bytes.
#[derive(Clone)]
pub struct Sha512_256 {
    inner: Sha512State,
}

impl Sha512_256 {
    /// Creates a new SHA-512/256 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha512_256`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha512_256)?;
        Ok(Self::new_unguarded())
    }

    /// Constructor without the operational and profile gates, for the
    /// power-up self-test and for algorithm crates that compose this hash.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
    /// admits the call.
    #[doc(hidden)]
    pub fn new_internal() -> Result<Self, Error> {
        require_self_test_started()?;
        Ok(Self::new_unguarded())
    }

    /// The initial state, built without a read of the module state.
    #[doc(hidden)]
    #[must_use]
    pub const fn initial_state() -> Self {
        Self::new_unguarded()
    }

    /// The initial state. It checks no module state.
    pub(crate) const fn new_unguarded() -> Self {
        Self {
            inner: Sha512State::with_iv(H0_256),
        }
    }

    /// Feeds `data` into the hasher.
    ///
    /// Outside the operational and self-test states, or when `data` takes
    /// the message past 2^64 − 1 bytes, it compresses nothing, zeroizes the
    /// hasher and refuses it; the output call returns the error.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Writes the 32-byte digest into `out`, only on success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// before and after the computation, or when an update found it outside
    /// the operational and self-test states, and [`Error::InvalidInput`]
    /// when the message passed 2^64 − 1 bytes.
    pub fn finalize_into(mut self, out: &mut [u8; DIGEST_SIZE_256]) -> Result<(), Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_operational_for_output()?;
        self.inner.write(out);
        Ok(())
    }

    /// Returns the 32-byte digest. It is for public input; for a secret use
    /// [`Self::finalize_into`].
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into`], except that it also returns a digest on
    /// the thread running the power-up self-tests.
    pub fn finalize(mut self) -> Result<[u8; DIGEST_SIZE_256], Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_self_test_started()?;
        let mut out = [0u8; DIGEST_SIZE_256];
        self.inner.write(&mut out);
        Ok(out)
    }

    /// [`Self::finalize_into`] for a caller that holds proof of its own
    /// state check and makes the release check itself.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the message passed 2^64 − 1
    /// bytes and [`Error::NotOperational`] when an update found the module
    /// outside the operational and self-test states. `out` is then
    /// unchanged.
    #[doc(hidden)]
    pub fn finalize_into_with(
        mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; DIGEST_SIZE_256],
    ) -> Result<(), Error> {
        self.inner.pad()?;
        self.inner.write(out);
        Ok(())
    }

    /// [`Self::finalize_into_with`] for a hasher that cannot be moved: it
    /// zeroizes the hasher where it lies and leaves it refused.
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into_with`], and [`Error::InvalidInput`] on a
    /// hasher this function has already finalized.
    #[doc(hidden)]
    pub fn finalize_in_place(
        &mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; DIGEST_SIZE_256],
    ) -> Result<(), Error> {
        self.inner.pad()?;
        self.inner.write(out);
        self.inner.refuse(Refusal::Input);
        Ok(())
    }

    /// The error of a refused hasher.
    #[doc(hidden)]
    #[must_use]
    pub fn refusal(&self) -> Option<Error> {
        self.inner.refused.map(Refusal::error)
    }

    /// Zeroizes the hasher where it lies and leaves it refused.
    #[doc(hidden)]
    pub fn refuse_in_place(&mut self) {
        self.inner.refuse(Refusal::Input);
    }

    /// The by-value form of [`Self::finalize_into_with`]. It is for public
    /// input; for a secret use [`Self::finalize_into_with`].
    ///
    /// For a hasher that refuses it returns zeros and puts the module in its
    /// error state.
    #[doc(hidden)]
    #[must_use]
    pub fn finalize_with(mut self, _started: &SelfTestStarted) -> [u8; DIGEST_SIZE_256] {
        let mut out = [0u8; DIGEST_SIZE_256];
        if self.inner.pad().is_ok() {
            self.inner.write(&mut out);
        } else {
            fail_by_value_form();
        }
        out
    }

    /// Sets the byte counter to `bytes` and the buffer to `bytes` modulo
    /// the block length zero bytes, for a test at the length bound.
    #[cfg(any(test, feature = "fault-injection"))]
    #[doc(hidden)]
    pub fn preset_message_len(&mut self, bytes: u64) {
        self.inner.preset_message_len(bytes);
    }
}

impl core::fmt::Debug for Sha512_256 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512_256").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
crate::seam::inspect_inner!(Sha512_256);

/// One-shot SHA-512/256. It is for public input; for a secret use
/// [`sha512_256_into`].
///
/// # Errors
///
/// As [`sha512_256_into`].
pub fn sha512_256(data: &[u8]) -> Result<[u8; DIGEST_SIZE_256], Error> {
    let mut h = Sha512_256::new()?;
    h.update(data);
    let mut out = [0u8; DIGEST_SIZE_256];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA-512/256 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha512_256`].
pub fn sha512_256_into(data: &[u8], out: &mut [u8; DIGEST_SIZE_256]) -> Result<(), Error> {
    let mut h = Sha512_256::new()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA-512/256, over a NIST CAVP
/// long-message vector (`SHA512_256LongMsg.rsp`, Len=2608).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test_256() -> Result<(), SelfTestFailure> {
    vector_self_test_256(
        &oxicrypt_test_vectors::SHA_512_256_MSG,
        &oxicrypt_test_vectors::SHA_512_256_MD,
    )
}

/// [`self_test_256`] over the message `msg` with the digest `md`.
pub(crate) fn vector_self_test_256(
    msg: &[u8],
    md: &[u8; DIGEST_SIZE_256],
) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha512_256::new_internal().map_err(|_| SelfTestFailure)?;
    let (head, tail) = msg.split_at_checked(CAST_SPLIT).ok_or(SelfTestFailure)?;
    h.update(head);
    h.update(tail);
    let mut digest = [0u8; DIGEST_SIZE_256];
    h.finalize_into_with(&started, &mut digest)
        .map_err(|_| SelfTestFailure)?;
    if digest == *md {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Sha512_224, Sha512_256, self_test_224, self_test_256};
    use crate::common::{digest_of, ensure_initialized, hex};

    /// The message of the NIST two-block examples.
    const TWO_BLOCK: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                               hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

    #[test]
    fn self_tests_pass() {
        ensure_initialized();
        self_test_224().unwrap();
        self_test_256().unwrap();
    }

    #[test]
    fn sha512_224_kat_abc() {
        // NIST SHA-512/224 one-block example.
        assert_eq!(
            digest_of::<Sha512_224>(&[b"abc"]),
            hex("4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa")
        );
    }

    #[test]
    fn sha512_256_kat_abc() {
        // NIST SHA-512/256 one-block example.
        assert_eq!(
            digest_of::<Sha512_256>(&[b"abc"]),
            hex("53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
        );
    }

    #[test]
    fn sha512_224_empty_string() {
        // NIST CAVP SHA512_224ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha512_224>(&[b""]),
            hex("6ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4")
        );
    }

    #[test]
    fn sha512_256_empty_string() {
        // NIST CAVP SHA512_256ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha512_256>(&[b""]),
            hex("c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a")
        );
    }

    #[test]
    fn sha512_224_two_block() {
        // NIST SHA-512/224 two-block example.
        assert_eq!(
            digest_of::<Sha512_224>(&[TWO_BLOCK]),
            hex("23fec5bb94d60b23308192640b0c453335d664734fe40e7268674af9")
        );
    }

    #[test]
    fn sha512_256_two_block() {
        // NIST SHA-512/256 two-block example.
        assert_eq!(
            digest_of::<Sha512_256>(&[TWO_BLOCK]),
            hex("3928e184fb8690f840da3988121d31be65cb9d3ef83ee6146feac861e19b563a")
        );
    }
}
