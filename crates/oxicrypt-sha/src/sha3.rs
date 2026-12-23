//! SHA3-224, SHA3-256, SHA3-384 and SHA3-512 per FIPS 202 §6.1, over the
//! sponge of `keccak`.

use crate::CAST_SPLIT;
use crate::keccak::Sponge;
use crate::refusal::{Refusal, fail_by_value_form};
use oxicrypt_module::{
    Error, SelfTestFailure, SelfTestStarted, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};

/// Domain-separation byte of the SHA-3 hash functions (FIPS 202 §B.2).
const SHA3_DOMAIN: u8 = 0x06;

/// Whether FIPS 202 §6.1 defines a SHA-3 hash function with this rate and
/// digest length.
const fn is_sha3(rate: usize, out: usize) -> bool {
    matches!(
        (rate, out),
        (SHA3_224_RATE, SHA3_224_DIGEST_SIZE)
            | (SHA3_256_RATE, SHA3_256_DIGEST_SIZE)
            | (SHA3_384_RATE, SHA3_384_DIGEST_SIZE)
            | (SHA3_512_RATE, SHA3_512_DIGEST_SIZE)
    )
}

/// SHA-3 streaming hasher with a rate of `RATE` bytes and a digest of `OUT`
/// bytes. Use it by its aliases [`Sha3_224`], [`Sha3_256`], [`Sha3_384`] and
/// [`Sha3_512`]; other parameters do not compile.
#[derive(Clone)]
pub struct Sha3<const RATE: usize, const OUT: usize> {
    inner: Sponge<RATE>,
}

impl<const RATE: usize, const OUT: usize> Sha3<RATE, OUT> {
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
        const {
            assert!(
                is_sha3(RATE, OUT),
                "FIPS 202 defines no SHA-3 hash function with this rate and digest length"
            );
        }
        Self {
            inner: Sponge::new(),
        }
    }

    /// Feeds `data` into the hasher.
    ///
    /// Outside the operational and self-test states it permutes nothing,
    /// zeroizes the hasher and refuses it; the output call returns the
    /// error.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.absorb(data);
    }

    /// Writes the digest into `out`, only on success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// before and after the computation, or when an update found it outside
    /// the operational and self-test states.
    pub fn finalize_into(mut self, out: &mut [u8; OUT]) -> Result<(), Error> {
        let _started = require_self_test_started_token()?;
        self.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_operational_for_output()?;
        self.inner.squeeze(out)
    }

    /// Returns the digest. It is for public input; for a secret use
    /// [`Self::finalize_into`].
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_into`], except that it also returns a digest on
    /// the thread running the power-up self-tests.
    pub fn finalize(mut self) -> Result<[u8; OUT], Error> {
        let _started = require_self_test_started_token()?;
        self.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_self_test_started()?;
        let mut out = [0u8; OUT];
        self.inner.squeeze(&mut out)?;
        Ok(out)
    }

    /// [`Self::finalize_into`] for a caller that holds proof of its own
    /// state check and makes the release check itself.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] when an update found the module
    /// outside the operational and self-test states. `out` is then
    /// unchanged.
    #[doc(hidden)]
    pub fn finalize_into_with(
        mut self,
        _started: &SelfTestStarted,
        out: &mut [u8; OUT],
    ) -> Result<(), Error> {
        self.pad()?;
        self.inner.squeeze(out)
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
        out: &mut [u8; OUT],
    ) -> Result<(), Error> {
        self.pad()?;
        self.inner.squeeze(out)?;
        self.inner.refuse(Refusal::Input);
        Ok(())
    }

    /// The error of a refused hasher.
    #[doc(hidden)]
    #[must_use]
    pub fn refusal(&self) -> Option<Error> {
        self.inner.refusal().map(Refusal::error)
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
    pub fn finalize_with(self, started: &SelfTestStarted) -> [u8; OUT] {
        let mut out = [0u8; OUT];
        if self.finalize_into_with(started, &mut out).is_err() {
            fail_by_value_form();
        }
        out
    }

    /// Pads and permutes, or returns the error of a refused hasher.
    fn pad(&mut self) -> Result<(), Error> {
        self.inner.finalize(SHA3_DOMAIN);
        self.inner.check_squeezing()
    }
}

impl<const RATE: usize, const OUT: usize> core::fmt::Debug for Sha3<RATE, OUT> {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha3").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl<const RATE: usize, const OUT: usize> crate::seam::Inspect for Sha3<RATE, OUT> {
    fn chaining(&self) -> std::vec::Vec<u8> {
        self.inner.chaining()
    }
    fn buffer(&self) -> std::vec::Vec<u8> {
        self.inner.buffer()
    }
    fn fill(&self) -> usize {
        self.inner.fill()
    }
    fn counted(&self) -> u64 {
        self.inner.counted()
    }
}

/// The known-answer test of each SHA-3 function, over the message `msg` with
/// the digest `md`.
pub(crate) fn vector_self_test<const RATE: usize, const OUT: usize>(
    msg: &[u8],
    md: &[u8; OUT],
) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha3::<RATE, OUT>::new_internal().map_err(|_| SelfTestFailure)?;
    let (head, tail) = msg.split_at_checked(CAST_SPLIT).ok_or(SelfTestFailure)?;
    h.update(head);
    h.update(tail);
    let mut digest = [0u8; OUT];
    h.finalize_into_with(&started, &mut digest)
        .map_err(|_| SelfTestFailure)?;
    if digest == *md {
        Ok(())
    } else {
        Err(SelfTestFailure)
    }
}

// ========================================================================
// SHA3-224
// ========================================================================

/// Output length of SHA3-224 in bytes.
pub const SHA3_224_DIGEST_SIZE: usize = 28;

/// Rate of SHA3-224 in bytes (FIPS 202 Table 3).
pub const SHA3_224_RATE: usize = 144;

/// SHA3-224 streaming hasher.
pub type Sha3_224 = Sha3<SHA3_224_RATE, SHA3_224_DIGEST_SIZE>;

impl Sha3_224 {
    /// Creates a new SHA3-224 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha3_224`].
    pub fn new_224() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha3_224)?;
        Ok(Self::new_unguarded())
    }
}

/// One-shot SHA3-224. It is for public input; for a secret use
/// [`sha3_224_into`].
///
/// # Errors
///
/// As [`sha3_224_into`].
pub fn sha3_224(data: &[u8]) -> Result<[u8; SHA3_224_DIGEST_SIZE], Error> {
    let mut h = Sha3_224::new_224()?;
    h.update(data);
    let mut out = [0u8; SHA3_224_DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA3-224 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha3_224`].
pub fn sha3_224_into(data: &[u8], out: &mut [u8; SHA3_224_DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha3_224::new_224()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA3-224, over a NIST ACVP-Server vector
/// (`SHA3-224-2.0`, tcId 107).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test_224() -> Result<(), SelfTestFailure> {
    vector_self_test::<SHA3_224_RATE, SHA3_224_DIGEST_SIZE>(
        &oxicrypt_test_vectors::SHA3_224_MSG,
        &oxicrypt_test_vectors::SHA3_224_MD,
    )
}

// ========================================================================
// SHA3-256
// ========================================================================

/// Output length of SHA3-256 in bytes.
pub const SHA3_256_DIGEST_SIZE: usize = 32;

/// Rate of SHA3-256 in bytes (FIPS 202 Table 3).
pub const SHA3_256_RATE: usize = 136;

/// SHA3-256 streaming hasher.
pub type Sha3_256 = Sha3<SHA3_256_RATE, SHA3_256_DIGEST_SIZE>;

impl Sha3_256 {
    /// Creates a new SHA3-256 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha3_256`].
    pub fn new_256() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha3_256)?;
        Ok(Self::new_unguarded())
    }
}

/// One-shot SHA3-256. It is for public input; for a secret use
/// [`sha3_256_into`].
///
/// # Errors
///
/// As [`sha3_256_into`].
pub fn sha3_256(data: &[u8]) -> Result<[u8; SHA3_256_DIGEST_SIZE], Error> {
    let mut h = Sha3_256::new_256()?;
    h.update(data);
    let mut out = [0u8; SHA3_256_DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA3-256 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha3_256`].
pub fn sha3_256_into(data: &[u8], out: &mut [u8; SHA3_256_DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha3_256::new_256()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA3-256, over a NIST ACVP-Server vector
/// (`SHA3-256-2.0`, tcId 434).
///
/// # Errors
///
/// As [`self_test_224`].
pub fn self_test_256() -> Result<(), SelfTestFailure> {
    vector_self_test::<SHA3_256_RATE, SHA3_256_DIGEST_SIZE>(
        &oxicrypt_test_vectors::SHA3_256_MSG,
        &oxicrypt_test_vectors::SHA3_256_MD,
    )
}

// ========================================================================
// SHA3-384
// ========================================================================

/// Output length of SHA3-384 in bytes.
pub const SHA3_384_DIGEST_SIZE: usize = 48;

/// Rate of SHA3-384 in bytes (FIPS 202 Table 3).
pub const SHA3_384_RATE: usize = 104;

/// SHA3-384 streaming hasher.
pub type Sha3_384 = Sha3<SHA3_384_RATE, SHA3_384_DIGEST_SIZE>;

impl Sha3_384 {
    /// Creates a new SHA3-384 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha3_384`].
    pub fn new_384() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha3_384)?;
        Ok(Self::new_unguarded())
    }
}

/// One-shot SHA3-384. It is for public input; for a secret use
/// [`sha3_384_into`].
///
/// # Errors
///
/// As [`sha3_384_into`].
pub fn sha3_384(data: &[u8]) -> Result<[u8; SHA3_384_DIGEST_SIZE], Error> {
    let mut h = Sha3_384::new_384()?;
    h.update(data);
    let mut out = [0u8; SHA3_384_DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA3-384 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha3_384`].
pub fn sha3_384_into(data: &[u8], out: &mut [u8; SHA3_384_DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha3_384::new_384()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA3-384, over a NIST ACVP-Server vector
/// (`SHA3-384-2.0`, tcId 160).
///
/// # Errors
///
/// As [`self_test_224`].
pub fn self_test_384() -> Result<(), SelfTestFailure> {
    vector_self_test::<SHA3_384_RATE, SHA3_384_DIGEST_SIZE>(
        &oxicrypt_test_vectors::SHA3_384_MSG,
        &oxicrypt_test_vectors::SHA3_384_MD,
    )
}

// ========================================================================
// SHA3-512
// ========================================================================

/// Output length of SHA3-512 in bytes.
pub const SHA3_512_DIGEST_SIZE: usize = 64;

/// Rate of SHA3-512 in bytes (FIPS 202 Table 3).
pub const SHA3_512_RATE: usize = 72;

/// SHA3-512 streaming hasher.
pub type Sha3_512 = Sha3<SHA3_512_RATE, SHA3_512_DIGEST_SIZE>;

impl Sha3_512 {
    /// Creates a new SHA3-512 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha3_512`].
    pub fn new_512() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha3_512)?;
        Ok(Self::new_unguarded())
    }
}

/// One-shot SHA3-512. It is for public input; for a secret use
/// [`sha3_512_into`].
///
/// # Errors
///
/// As [`sha3_512_into`].
pub fn sha3_512(data: &[u8]) -> Result<[u8; SHA3_512_DIGEST_SIZE], Error> {
    let mut h = Sha3_512::new_512()?;
    h.update(data);
    let mut out = [0u8; SHA3_512_DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA3-512 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha3_512`].
pub fn sha3_512_into(data: &[u8], out: &mut [u8; SHA3_512_DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha3_512::new_512()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA3-512, over a NIST ACVP-Server vector
/// (`SHA3-512-2.0`, tcId 210).
///
/// # Errors
///
/// As [`self_test_224`].
pub fn self_test_512() -> Result<(), SelfTestFailure> {
    vector_self_test::<SHA3_512_RATE, SHA3_512_DIGEST_SIZE>(
        &oxicrypt_test_vectors::SHA3_512_MSG,
        &oxicrypt_test_vectors::SHA3_512_MD,
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        Sha3_224, Sha3_256, Sha3_384, Sha3_512, self_test_224, self_test_256, self_test_384,
        self_test_512,
    };
    use crate::common::{digest_of, ensure_initialized, hex};

    #[test]
    fn self_tests_pass() {
        ensure_initialized();
        self_test_224().unwrap();
        self_test_256().unwrap();
        self_test_384().unwrap();
        self_test_512().unwrap();
    }

    #[test]
    fn sha3_224_kat_abc() {
        // NIST SHA3-224 example.
        assert_eq!(
            digest_of::<Sha3_224>(&[b"abc"]),
            hex("e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf")
        );
    }

    #[test]
    fn sha3_256_kat_abc() {
        // NIST SHA3-256 example.
        assert_eq!(
            digest_of::<Sha3_256>(&[b"abc"]),
            hex("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
        );
    }

    #[test]
    fn sha3_384_kat_abc() {
        // NIST SHA3-384 example.
        assert_eq!(
            digest_of::<Sha3_384>(&[b"abc"]),
            hex(
                "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b2\
                 98d88cea927ac7f539f1edf228376d25"
            )
        );
    }

    #[test]
    fn sha3_512_kat_abc() {
        // NIST SHA3-512 example.
        assert_eq!(
            digest_of::<Sha3_512>(&[b"abc"]),
            hex(
                "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e\
                 10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
            )
        );
    }

    #[test]
    fn empty_string() {
        // NIST SHA-3 examples, 0-bit message.
        assert_eq!(
            digest_of::<Sha3_224>(&[b""]),
            hex("6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7")
        );
        assert_eq!(
            digest_of::<Sha3_256>(&[b""]),
            hex("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        );
        assert_eq!(
            digest_of::<Sha3_384>(&[b""]),
            hex(
                "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2a\
                 c3713831264adb47fb6bd1e058d5f004"
            )
        );
        assert_eq!(
            digest_of::<Sha3_512>(&[b""]),
            hex(
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a6\
                 15b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
            )
        );
    }
}
