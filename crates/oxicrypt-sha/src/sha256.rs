//! SHA-256 per FIPS 180-4 §6.2, and the streaming state and compression
//! function it shares with SHA-224.
//!
//! The compression has more than one implementation, listed in
//! [`crate::IMPLEMENTATIONS`]. The module's acceleration setting, off by
//! default, selects among them.
//!
//! The lint allows cover the index arithmetic of FIPS 180-4, whose bounds
//! are constants or the buffer length, always below the block length.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use crate::CAST_SPLIT;
use crate::refusal::{Refusal, admit_absorb, extended_len, fail_by_value_form};
use oxicrypt_module::{
    Acceleration, Error, SelfTestFailure, SelfTestStarted, Service, acceleration, require_allowed,
    require_operational, require_operational_for_output, require_self_test_started,
    require_self_test_started_token,
};

/// Output length of SHA-256 in bytes.
pub const DIGEST_SIZE: usize = 32;

/// Input block length of SHA-256 in bytes.
pub const BLOCK_SIZE: usize = 64;

/// The longest message in bytes; its length in bits fits the 64-bit length
/// field (FIPS 180-4 §5.1.1).
pub(crate) const MAX_MESSAGE: u64 = (1 << 61) - 1;

/// Initial hash value H(0) from FIPS 180-4 §5.3.3.
pub(crate) const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Round constants K from FIPS 180-4 §4.2.2.
#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
    0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
    0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
    0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
    0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
    0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
    0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
    0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
    0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
    0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
    0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
    0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
    0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
    0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
    0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
    0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
];

// Logical functions (FIPS 180-4 §4.1.2).

#[inline]
fn ch(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (!x & z)
}

#[inline]
fn maj(x: u32, y: u32, z: u32) -> u32 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
fn big_sigma0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline]
fn big_sigma1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline]
fn small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
fn small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

// ------------------------------------------------------------------------
// Streaming state of SHA-224 and SHA-256
// ------------------------------------------------------------------------

/// The streaming state of SHA-224 and SHA-256, which differ in the initial
/// hash value and in how many words of `state` they write.
#[derive(Clone)]
pub(crate) struct Sha256State {
    state: [u32; 8],
    /// The bytes not yet compressed, then zeros.
    buffer: [u8; BLOCK_SIZE],
    buffer_len: usize,
    total_len: u64,
    pub(crate) refused: Option<Refusal>,
}

impl Sha256State {
    pub(crate) const fn with_iv(iv: [u32; 8]) -> Self {
        Self {
            state: iv,
            buffer: [0; BLOCK_SIZE],
            buffer_len: 0,
            total_len: 0,
            refused: None,
        }
    }

    /// Absorbs `data`, or refuses the object when the module state does not
    /// admit it or the message would pass [`MAX_MESSAGE`].
    pub(crate) fn update(&mut self, data: &[u8]) {
        if self.refused.is_some() {
            return;
        }
        if let Err(why) = admit_absorb() {
            self.refuse(why);
            return;
        }
        match extended_len(self.total_len, data.len(), MAX_MESSAGE) {
            Ok(total) => self.total_len = total,
            Err(why) => {
                self.refuse(why);
                return;
            }
        }

        let (head, data) =
            data.split_at(data.len().min((BLOCK_SIZE - self.buffer_len) % BLOCK_SIZE));
        self.buffer[self.buffer_len..self.buffer_len + head.len()].copy_from_slice(head);
        self.buffer_len += head.len();
        if self.buffer_len == BLOCK_SIZE {
            self.compress_buffer();
        }

        let (blocks, tail) = data.as_chunks::<BLOCK_SIZE>();
        for block in blocks {
            compress256(&mut self.state, block);
        }
        if !tail.is_empty() {
            self.buffer[..tail.len()].copy_from_slice(tail);
            self.buffer_len = tail.len();
        }
    }

    /// Pads and compresses the last blocks (FIPS 180-4 §5.1.1), leaving the
    /// digest in `state`, or returns the error of a refused object.
    pub(crate) fn pad(&mut self) -> Result<(), Error> {
        if let Some(why) = self.refused {
            return Err(why.error());
        }
        self.buffer[self.buffer_len] = 0x80;
        if self.buffer_len >= BLOCK_SIZE - 8 {
            self.compress_buffer();
        }
        self.buffer[BLOCK_SIZE - 8..].copy_from_slice(&(self.total_len * 8).to_be_bytes());
        self.compress_buffer();
        Ok(())
    }

    /// Writes the leading words of `state` that `out` has room for.
    pub(crate) fn write(&self, out: &mut [u8]) {
        for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.state) {
            *bytes = word.to_be_bytes();
        }
    }

    /// Zeroizes the state where it lies and refuses it.
    pub(crate) fn refuse(&mut self, why: Refusal) {
        self.wipe();
        self.refused = Some(why);
    }

    /// Compresses the buffer and zeroizes it.
    fn compress_buffer(&mut self) {
        compress256(&mut self.state, &self.buffer);
        oxicrypt_zeroize::zeroize(&mut self.buffer);
        self.buffer_len = 0;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Block,
            self.buffer.iter().all(|b| *b == 0),
        );
    }

    fn wipe(&mut self) {
        oxicrypt_zeroize::zeroize_u32(&mut self.state);
        oxicrypt_zeroize::zeroize(&mut self.buffer);
        oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.total_len));
        self.buffer_len = 0;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Object,
            crate::seam::Inspect::reads_zero(self),
        );
    }

    #[cfg(any(test, kani, feature = "fault-injection"))]
    #[allow(clippy::cast_possible_truncation)]
    pub(crate) fn preset_message_len(&mut self, bytes: u64) {
        self.total_len = bytes;
        self.buffer = [0; BLOCK_SIZE];
        self.buffer_len = (bytes % BLOCK_SIZE as u64) as usize;
    }
}

impl Drop for Sha256State {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl crate::seam::Inspect for Sha256State {
    fn chaining(&self) -> std::vec::Vec<u8> {
        self.state.iter().flat_map(|w| w.to_be_bytes()).collect()
    }
    fn buffer(&self) -> std::vec::Vec<u8> {
        self.buffer.to_vec()
    }
    fn fill(&self) -> usize {
        self.buffer_len
    }
    fn counted(&self) -> u64 {
        self.total_len
    }
}

// ------------------------------------------------------------------------
// SHA-256 public type
// ------------------------------------------------------------------------

/// SHA-256 streaming hasher.
///
/// A message is at most 2^61 − 1 bytes.
#[derive(Clone)]
pub struct Sha256 {
    inner: Sha256State,
}

impl Sha256 {
    /// Creates a new SHA-256 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha256`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha256)?;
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

    /// The initial state, for a caller holding proof that the module's
    /// self-tests have started.
    ///
    /// It makes no state load: the caller obtains the proof once, outside any
    /// loop that calls this.
    #[doc(hidden)]
    #[must_use]
    pub const fn new_with(_started: &SelfTestStarted) -> Self {
        Self::new_unguarded()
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

    /// Writes the 32-byte digest into `out`, only on success.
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

    /// Returns the 32-byte digest. It is for public input; for a secret use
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
    // Inlined so a caller's timed region runs the finalization body
    // itself, with no call into this wrapper.
    #[allow(clippy::inline_always)]
    #[inline(always)]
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

impl core::fmt::Debug for Sha256 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
crate::seam::inspect_inner!(Sha256);

// ------------------------------------------------------------------------
// Compression function (FIPS 180-4 §6.2.2)
// ------------------------------------------------------------------------

/// The SHA-256 compression function over one block: the dispatch site of the
/// operation. With the acceleration setting on it runs the first accelerated
/// implementation, in the order of [`crate::IMPLEMENTATIONS`], whose
/// self-test passed at power-up. Otherwise it runs the portable one.
pub(crate) fn compress256(state: &mut [u32; 8], block: &[u8; BLOCK_SIZE]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_calls(crate::seam::Function::Sha256, 1);

    if acceleration() == Acceleration::On && oxicrypt_sha_accel::sha_ni::compress256(state, block) {
        return;
    }
    compress256_portable(state, block);
}

/// Every named intermediate of one compression, zeroized when it drops.
struct Scratch {
    /// The message schedule W.
    w: [u32; 64],
    /// The working variables a to h.
    v: [u32; 8],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize_u32(&mut self.w);
        oxicrypt_zeroize::zeroize_u32(&mut self.v);
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Sha256Scratch,
            self.w.iter().chain(&self.v).all(|w| *w == 0),
        );
    }
}

/// Portable SHA-256 compression.
pub(crate) fn compress256_portable(state: &mut [u32; 8], block: &[u8; BLOCK_SIZE]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_run(crate::seam::Run::PortableCompression);
    let mut s = Scratch {
        w: [0; 64],
        v: *state,
    };
    for (word, bytes) in s.w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..64 {
        s.w[i] = small_sigma1(s.w[i - 2])
            .wrapping_add(s.w[i - 7])
            .wrapping_add(small_sigma0(s.w[i - 15]))
            .wrapping_add(s.w[i - 16]);
    }

    for i in (0..64).step_by(8) {
        round(&mut s, i, [0, 1, 2, 3, 4, 5, 6, 7]);
        round(&mut s, i + 1, [7, 0, 1, 2, 3, 4, 5, 6]);
        round(&mut s, i + 2, [6, 7, 0, 1, 2, 3, 4, 5]);
        round(&mut s, i + 3, [5, 6, 7, 0, 1, 2, 3, 4]);
        round(&mut s, i + 4, [4, 5, 6, 7, 0, 1, 2, 3]);
        round(&mut s, i + 5, [3, 4, 5, 6, 7, 0, 1, 2]);
        round(&mut s, i + 6, [2, 3, 4, 5, 6, 7, 0, 1]);
        round(&mut s, i + 7, [1, 2, 3, 4, 5, 6, 7, 0]);
    }

    for (h, v) in state.iter_mut().zip(&s.v) {
        *h = h.wrapping_add(*v);
    }
}

/// Round `i`, with the positions of the working variables a to h in `v`. The
/// positions rotate from round to round in place of the words.
// Inlined so that the positions are constants, not data passed to a call.
#[allow(clippy::inline_always, clippy::many_single_char_names)]
#[inline(always)]
fn round(s: &mut Scratch, i: usize, [a, b, c, d, e, f, g, h]: [usize; 8]) {
    // T1, then the new e, then the new a.
    s.v[h] = s.v[h]
        .wrapping_add(big_sigma1(s.v[e]))
        .wrapping_add(ch(s.v[e], s.v[f], s.v[g]))
        .wrapping_add(K[i])
        .wrapping_add(s.w[i]);
    s.v[d] = s.v[d].wrapping_add(s.v[h]);
    s.v[h] = s.v[h]
        .wrapping_add(big_sigma0(s.v[a]))
        .wrapping_add(maj(s.v[a], s.v[b], s.v[c]));
}

/// One-shot SHA-256. It is for public input; for a secret use
/// [`sha256_into`].
///
/// # Errors
///
/// As [`sha256_into`].
pub fn sha256(data: &[u8]) -> Result<[u8; DIGEST_SIZE], Error> {
    let mut h = Sha256::new()?;
    h.update(data);
    let mut out = [0u8; DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA-256 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation, [`Error::AlgorithmRestricted`] under a
/// profile that does not permit [`Service::Sha256`] and
/// [`Error::InvalidInput`] when `data` is longer than 2^61 − 1 bytes.
pub fn sha256_into(data: &[u8], out: &mut [u8; DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha256::new()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA-256, over a NIST CAVP long-message
/// vector (`SHA256LongMsg.rsp`, Len=1304).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test() -> Result<(), SelfTestFailure> {
    vector_self_test(
        &oxicrypt_test_vectors::SHA_256_MSG,
        &oxicrypt_test_vectors::SHA_256_MD,
    )
}

/// [`self_test`] over the message `msg` with the digest `md`, `pub` for the
/// test that fails the module with a corrupted vector.
#[doc(hidden)]
pub fn vector_self_test(msg: &[u8], md: &[u8; DIGEST_SIZE]) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha256::new_internal().map_err(|_| SelfTestFailure)?;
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
    use super::{BLOCK_SIZE, H0, MAX_MESSAGE, Sha256, compress256, self_test};
    use crate::common::{digest_of, ensure_initialized, hex, length_bound_arms};
    use oxicrypt_module::require_self_test_started_token;

    #[test]
    fn self_test_passes() {
        ensure_initialized();
        self_test().unwrap();
    }

    #[test]
    fn kat_abc_matches_nist_example() {
        // NIST SHA-256 one-block example.
        assert_eq!(
            digest_of::<Sha256>(&[b"abc"]),
            hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn kat_empty_string() {
        // NIST CAVP SHA256ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha256>(&[b""]),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn kat_two_block_message() {
        // NIST SHA-256 two-block example.
        assert_eq!(
            digest_of::<Sha256>(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            hex("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    #[test]
    fn length_bound_refuses_without_digest() {
        ensure_initialized();
        // At the bound, 2^61 − 1 bytes, the length field holds
        // 2^64 − 8 bits. The last three blocks are written by hand.
        let mut state = H0;
        let mut block = [0u8; BLOCK_SIZE];
        block[63] = 0xa5;
        compress256(&mut state, &block);
        block = [0xa5; BLOCK_SIZE];
        block[63] = 0x80;
        compress256(&mut state, &block);
        block = [0; BLOCK_SIZE];
        block[56..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf8]);
        compress256(&mut state, &block);
        let expected: std::vec::Vec<u8> = state.iter().flat_map(|w| w.to_be_bytes()).collect();

        let mut h = Sha256::new().unwrap();
        h.preset_message_len(MAX_MESSAGE - 64);
        h.update(&[0xa5; BLOCK_SIZE]);
        let mut out = [0u8; 32];
        h.finalize_into_with(&require_self_test_started_token().unwrap(), &mut out)
            .unwrap();
        assert_eq!(out[..], expected);

        length_bound_arms::<Sha256>(
            module_path!(),
            "length_bound_refuses_without_digest",
            MAX_MESSAGE,
        );
    }
}

/// The accelerated and portable compression functions give the same result.
/// Each test turns the acceleration setting on in a process of its own.
#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod accel_oracle_tests {
    use super::{BLOCK_SIZE, DIGEST_SIZE, H0, Sha256, compress256, compress256_portable};
    use crate::common::{accel, digest_of, initialize_under, isolated};
    use crate::seam::{Run, runs};
    use oxicrypt_module::Acceleration;
    use oxicrypt_sha_accel::sha_ni;

    /// Runs `body` with the setting on, unless the processor lacks the
    /// instructions and no one requires them.
    fn accelerated(name: &str, body: fn()) {
        isolated(module_path!(), name, || {
            initialize_under(Acceleration::On);
            if accel::runs("sha-ni", sha_ni::available) {
                assert!(sha_ni::tested());
                body();
            }
        });
    }

    type CompressFn = fn(&mut [u32; 8], &[u8; BLOCK_SIZE]);

    /// Message lengths about the first padding boundary and the first two
    /// block boundaries, and two long ones.
    const LENGTHS: [usize; 12] = [0, 1, 55, 56, 63, 64, 65, 127, 128, 129, 1000, 10000];

    fn fill_pattern(buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(167).wrapping_add((i >> 8) as u8);
        }
    }

    /// The SHA-256 digest of `msg` computed through `compress`.
    fn digest_via(compress: CompressFn, msg: &[u8]) -> [u8; DIGEST_SIZE] {
        let mut state = H0;
        let (blocks, rem) = msg.as_chunks::<BLOCK_SIZE>();
        for block in blocks {
            compress(&mut state, block);
        }
        let mut block = [0u8; BLOCK_SIZE];
        block[..rem.len()].copy_from_slice(rem);
        block[rem.len()] = 0x80;
        if rem.len() + 1 > BLOCK_SIZE - 8 {
            compress(&mut state, &block);
            block = [0u8; BLOCK_SIZE];
        }
        let bit_len = (msg.len() as u64).wrapping_mul(8);
        block[BLOCK_SIZE - 8..].copy_from_slice(&bit_len.to_be_bytes());
        compress(&mut state, &block);
        let mut out = [0u8; DIGEST_SIZE];
        for (chunk, word) in out.chunks_exact_mut(4).zip(state.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Through the dispatch site, which runs no portable compression here.
    #[test]
    fn accel_and_portable_digests_agree_across_block_boundaries() {
        accelerated(
            "accel_and_portable_digests_agree_across_block_boundaries",
            || {
                let mut buf = [0u8; 10000];
                fill_pattern(&mut buf);
                for &len in &LENGTHS {
                    let msg = &buf[..len];
                    let before = runs(Run::PortableCompression);
                    let dispatched = digest_via(compress256, msg);
                    assert_eq!(runs(Run::PortableCompression), before);
                    assert_eq!(dispatched, digest_via(compress256_portable, msg), "{len}");
                }
            },
        );
    }

    /// On chained blocks, and on random states with random blocks.
    #[test]
    fn accel_compression_matches_portable_state_for_state() {
        accelerated("accel_compression_matches_portable_state_for_state", || {
            let mut buf = [0u8; BLOCK_SIZE * 17];
            fill_pattern(&mut buf);
            let mut accel_state = H0;
            let mut portable_state = H0;
            for block in buf.as_chunks::<BLOCK_SIZE>().0 {
                assert!(sha_ni::compress256(&mut accel_state, block));
                compress256_portable(&mut portable_state, block);
                assert_eq!(accel_state, portable_state);
            }

            let mut seed = 0x5eed_0256u32;
            let mut next = || {
                // xorshift32
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed
            };
            for _ in 0..1000 {
                let mut accel_state: [u32; 8] = core::array::from_fn(|_| next());
                let block: [u8; BLOCK_SIZE] = core::array::from_fn(|_| next() as u8);
                let mut portable_state = accel_state;
                assert!(sha_ni::compress256(&mut accel_state, &block));
                compress256_portable(&mut portable_state, &block);
                assert_eq!(accel_state, portable_state);
            }
        });
    }

    #[test]
    fn streaming_matches_one_shot_under_accel_dispatch() {
        accelerated("streaming_matches_one_shot_under_accel_dispatch", || {
            let mut buf = [0u8; 10000];
            fill_pattern(&mut buf);
            for &len in &LENGTHS {
                let msg = &buf[..len];
                let mut pieces = std::vec::Vec::new();
                let mut rest = msg;
                for chunk_len in [1usize, 7, 13, 64, 65, 128].iter().cycle() {
                    if rest.is_empty() {
                        break;
                    }
                    let (piece, tail) = rest.split_at(rest.len().min(*chunk_len));
                    pieces.push(piece);
                    rest = tail;
                }
                assert_eq!(
                    digest_of::<Sha256>(&pieces),
                    digest_of::<Sha256>(&[msg]),
                    "streaming divergence at len={len}"
                );
            }
        });
    }
}
