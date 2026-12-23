//! SHA-224 per FIPS 180-4 §6.3: SHA-256 with another initial hash value,
//! truncated to 28 bytes.

use crate::CAST_SPLIT;
use crate::refusal::{Refusal, fail_by_value_form};
use crate::sha256::{BLOCK_SIZE as SHA256_BLOCK, Sha256State};
use oxicrypt_module::{
    Error, SelfTestFailure, SelfTestStarted, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};

/// Output length of SHA-224 in bytes.
pub const DIGEST_SIZE: usize = 28;

/// Input block length of SHA-224 in bytes, the same as SHA-256.
pub const BLOCK_SIZE: usize = SHA256_BLOCK;

/// SHA-224 initial hash value H(0) from FIPS 180-4 §5.3.2.
const H0: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
];

/// SHA-224 streaming hasher.
///
/// A message is at most 2^61 − 1 bytes.
#[derive(Clone)]
pub struct Sha224 {
    inner: Sha256State,
}

impl Sha224 {
    /// Creates a new SHA-224 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha224`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha224)?;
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
            inner: Sha256State::with_iv(H0),
        }
    }

    /// Feeds `data` into the hasher.
    ///
    /// Outside the operational and self-test states, or when `data` takes
    /// the message past 2^61 − 1 bytes, it compresses nothing, zeroizes the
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
    /// when the message passed 2^61 − 1 bytes.
    pub fn finalize_into(mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), Error> {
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
    pub fn finalize(mut self) -> Result<[u8; DIGEST_SIZE], Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_self_test_started()?;
        let mut out = [0u8; DIGEST_SIZE];
        self.inner.write(&mut out);
        Ok(out)
    }

    /// [`Self::finalize_into`] for a caller that holds proof of its own
    /// state check and makes the release check itself.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] when the message passed 2^61 − 1
    /// bytes and [`Error::NotOperational`] when an update found the module
    /// outside the operational and self-test states. `out` is then
    /// unchanged.
    #[doc(hidden)]
    pub fn finalize_into_with(
        mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; DIGEST_SIZE],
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
        out: &mut [u8; DIGEST_SIZE],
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
    pub fn finalize_with(mut self, _started: &SelfTestStarted) -> [u8; DIGEST_SIZE] {
        let mut out = [0u8; DIGEST_SIZE];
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

impl core::fmt::Debug for Sha224 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha224").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
crate::seam::inspect_inner!(Sha224);

/// One-shot SHA-224. It is for public input; for a secret use
/// [`sha224_into`].
///
/// # Errors
///
/// As [`sha224_into`].
pub fn sha224(data: &[u8]) -> Result<[u8; DIGEST_SIZE], Error> {
    let mut h = Sha224::new()?;
    h.update(data);
    let mut out = [0u8; DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA-224 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation, [`Error::AlgorithmRestricted`] under a
/// profile that does not permit [`Service::Sha224`] and
/// [`Error::InvalidInput`] when `data` is longer than 2^61 − 1 bytes.
pub fn sha224_into(data: &[u8], out: &mut [u8; DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha224::new()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA-224, over a NIST CAVP long-message
/// vector (`SHA224LongMsg.rsp`, Len=1304).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test() -> Result<(), SelfTestFailure> {
    vector_self_test(
        &oxicrypt_test_vectors::SHA_224_MSG,
        &oxicrypt_test_vectors::SHA_224_MD,
    )
}

/// [`self_test`] over the message `msg` with the digest `md`.
pub(crate) fn vector_self_test(msg: &[u8], md: &[u8; DIGEST_SIZE]) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha224::new_internal().map_err(|_| SelfTestFailure)?;
    let (head, tail) = msg.split_at_checked(CAST_SPLIT).ok_or(SelfTestFailure)?;
    h.update(head);
    h.update(tail);
    let mut digest = [0u8; DIGEST_SIZE];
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
    use super::{Sha224, self_test};
    use crate::common::{digest_of, ensure_initialized, hex};

    #[test]
    fn self_test_passes() {
        ensure_initialized();
        self_test().unwrap();
    }

    #[test]
    fn kat_abc() {
        // NIST SHA-224 one-block example.
        assert_eq!(
            digest_of::<Sha224>(&[b"abc"]),
            hex("23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
        );
    }

    #[test]
    fn kat_two_block() {
        // NIST SHA-224 two-block example.
        assert_eq!(
            digest_of::<Sha224>(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            hex("75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525")
        );
    }

    #[test]
    fn kat_empty_string() {
        // NIST CAVP SHA224ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha224>(&[b""]),
            hex("d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f")
        );
    }
}
