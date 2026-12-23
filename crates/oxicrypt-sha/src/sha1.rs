//! SHA-1 per FIPS 180-4 §6.1, for HMAC-SHA-1 only.
//!
//! The module offers no SHA-1 digest: [`Sha1::new`] and [`sha1`] return
//! [`Error::AlgorithmRestricted`] in every profile. The remaining forms
//! serve `oxicrypt-hmac` and the power-up self-test.
//!
//! See `sha256.rs` for the reason for the lint allows.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use crate::CAST_SPLIT;
use crate::refusal::{Refusal, admit_absorb, extended_len, fail_by_value_form};
use oxicrypt_module::{
    Error, SelfTestFailure, SelfTestStarted, Service, require_allowed, require_operational,
    require_self_test_started, require_self_test_started_token,
};

/// Output length of SHA-1 in bytes.
pub const DIGEST_SIZE: usize = 20;

/// Input block length of SHA-1 in bytes.
pub const BLOCK_SIZE: usize = 64;

/// The longest message in bytes; its length in bits fits the 64-bit length
/// field (FIPS 180-4 §5.1.1).
const MAX_MESSAGE: u64 = (1 << 61) - 1;

/// Initial hash value H(0) from FIPS 180-4 §5.3.1.
const H0: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

/// Round constants K(t) from FIPS 180-4 §4.2.1, one for each 20 rounds.
const K: [u32; 4] = [0x5a82_7999, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6];

// Round functions (FIPS 180-4 §4.1.1).

#[inline]
fn ch(b: u32, c: u32, d: u32) -> u32 {
    (b & c) ^ (!b & d)
}

#[inline]
fn parity(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}

#[inline]
fn maj(b: u32, c: u32, d: u32) -> u32 {
    (b & c) ^ (b & d) ^ (c & d)
}

/// SHA-1 streaming hasher for HMAC-SHA-1. Only the hidden calls
/// `oxicrypt-hmac` uses give its digest.
///
/// A message is at most 2^61 − 1 bytes.
#[derive(Clone)]
pub struct Sha1 {
    state: [u32; 5],
    /// The bytes not yet compressed, then zeros.
    buffer: [u8; BLOCK_SIZE],
    buffer_len: usize,
    total_len: u64,
    refused: Option<Refusal>,
}

impl Sha1 {
    /// Refuses: no profile permits SHA-1 as a digest.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational,
    /// and otherwise [`Error::AlgorithmRestricted`] naming
    /// [`Service::Sha1`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha1)?;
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
            state: H0,
            buffer: [0; BLOCK_SIZE],
            buffer_len: 0,
            total_len: 0,
            refused: None,
        }
    }

    /// Feeds `data` into the hasher.
    ///
    /// Outside the operational and self-test states, or when `data` takes
    /// the message past 2^61 − 1 bytes, it compresses nothing, zeroizes the
    /// hasher and refuses it; the output call returns the error.
    pub fn update(&mut self, data: &[u8]) {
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
            compress(&mut self.state, block);
        }
        if !tail.is_empty() {
            self.buffer[..tail.len()].copy_from_slice(tail);
            self.buffer_len = tail.len();
        }
    }

    /// Writes the digest into `out`, for a caller that holds proof of its
    /// own state check and makes the release check itself.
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
        self.pad()?;
        self.write(out);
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
        self.pad()?;
        self.write(out);
        self.refuse(Refusal::Input);
        Ok(())
    }

    /// The error of a refused hasher.
    #[doc(hidden)]
    #[must_use]
    pub fn refusal(&self) -> Option<Error> {
        self.refused.map(Refusal::error)
    }

    /// Zeroizes the hasher where it lies and leaves it refused.
    #[doc(hidden)]
    pub fn refuse_in_place(&mut self) {
        self.refuse(Refusal::Input);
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
        if self.pad().is_ok() {
            self.write(&mut out);
        } else {
            fail_by_value_form();
        }
        out
    }

    /// Sets the byte counter to `bytes` and the buffer to `bytes` modulo
    /// the block length zero bytes, for a test at the length bound.
    #[cfg(any(test, kani, feature = "fault-injection"))]
    #[doc(hidden)]
    #[allow(clippy::cast_possible_truncation)]
    pub fn preset_message_len(&mut self, bytes: u64) {
        self.total_len = bytes;
        self.buffer = [0; BLOCK_SIZE];
        self.buffer_len = (bytes % BLOCK_SIZE as u64) as usize;
    }

    /// Pads and compresses the last blocks (FIPS 180-4 §5.1.1), leaving the
    /// digest in `state`.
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

    pub(crate) fn write(&self, out: &mut [u8; DIGEST_SIZE]) {
        for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(&self.state) {
            *bytes = word.to_be_bytes();
        }
    }

    /// Compresses the buffer and zeroizes it.
    fn compress_buffer(&mut self) {
        compress(&mut self.state, &self.buffer);
        oxicrypt_zeroize::zeroize(&mut self.buffer);
        self.buffer_len = 0;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Block,
            self.buffer.iter().all(|b| *b == 0),
        );
    }

    fn refuse(&mut self, why: Refusal) {
        self.wipe();
        self.refused = Some(why);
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
}

impl core::fmt::Debug for Sha1 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha1").finish_non_exhaustive()
    }
}

impl Drop for Sha1 {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl crate::seam::Inspect for Sha1 {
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

/// Every named intermediate of one compression, zeroized when it drops.
struct Scratch {
    /// The message schedule W.
    w: [u32; 80],
    /// The working variables a to e.
    v: [u32; 5],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize_u32(&mut self.w);
        oxicrypt_zeroize::zeroize_u32(&mut self.v);
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Sha1Scratch,
            self.w.iter().chain(&self.v).all(|w| *w == 0),
        );
    }
}

/// SHA-1 compression function over one block (FIPS 180-4 §6.1.2).
fn compress(state: &mut [u32; 5], block: &[u8; BLOCK_SIZE]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_calls(crate::seam::Function::Sha1, 1);

    let mut s = Scratch {
        w: [0; 80],
        v: *state,
    };
    for (word, bytes) in s.w.iter_mut().zip(block.as_chunks::<4>().0) {
        *word = u32::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        s.w[i] = (s.w[i - 3] ^ s.w[i - 8] ^ s.w[i - 14] ^ s.w[i - 16]).rotate_left(1);
    }

    for i in (0..20).step_by(5) {
        five_rounds(&mut s, i, ch, K[0]);
    }
    for i in (20..40).step_by(5) {
        five_rounds(&mut s, i, parity, K[1]);
    }
    for i in (40..60).step_by(5) {
        five_rounds(&mut s, i, maj, K[2]);
    }
    for i in (60..80).step_by(5) {
        five_rounds(&mut s, i, parity, K[3]);
    }

    for (h, v) in state.iter_mut().zip(&s.v) {
        *h = h.wrapping_add(*v);
    }
}

/// Rounds `i` to `i + 4` with the function `f` and the constant `k`, after
/// which each working variable is back at its position.
#[inline]
fn five_rounds(s: &mut Scratch, i: usize, f: impl Fn(u32, u32, u32) -> u32 + Copy, k: u32) {
    round(s, i, [0, 1, 2, 3, 4], f, k);
    round(s, i + 1, [4, 0, 1, 2, 3], f, k);
    round(s, i + 2, [3, 4, 0, 1, 2], f, k);
    round(s, i + 3, [2, 3, 4, 0, 1], f, k);
    round(s, i + 4, [1, 2, 3, 4, 0], f, k);
}

/// Round `i`, with the positions of the working variables a to e in `v`. The
/// positions rotate from round to round in place of the words.
// Inlined so that the positions are constants, not data passed to a call.
#[allow(clippy::inline_always, clippy::many_single_char_names)]
#[inline(always)]
fn round(
    s: &mut Scratch,
    i: usize,
    [a, b, c, d, e]: [usize; 5],
    f: impl Fn(u32, u32, u32) -> u32,
    k: u32,
) {
    s.v[e] = s.v[e]
        .wrapping_add(s.v[a].rotate_left(5))
        .wrapping_add(f(s.v[b], s.v[c], s.v[d]))
        .wrapping_add(k)
        .wrapping_add(s.w[i]);
    s.v[b] = s.v[b].rotate_left(30);
}

/// Refuses: no profile permits SHA-1 as a digest.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational, and
/// otherwise [`Error::AlgorithmRestricted`] naming [`Service::Sha1`].
pub fn sha1(_data: &[u8]) -> Result<[u8; DIGEST_SIZE], Error> {
    Sha1::new()?;
    Err(Error::AlgorithmRestricted {
        service: Service::Sha1,
    })
}

/// Power-up known-answer test of SHA-1, over a NIST CAVP long-message
/// vector (`SHA1LongMsg.rsp`, Len=1304).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test() -> Result<(), SelfTestFailure> {
    vector_self_test(
        &oxicrypt_test_vectors::SHA_1_MSG,
        &oxicrypt_test_vectors::SHA_1_MD,
    )
}

/// [`self_test`] over the message `msg` with the digest `md`.
pub(crate) fn vector_self_test(msg: &[u8], md: &[u8; DIGEST_SIZE]) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha1::new_internal().map_err(|_| SelfTestFailure)?;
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
    use super::{BLOCK_SIZE, H0, MAX_MESSAGE, Sha1, compress, self_test};
    use crate::common::{digest_of, ensure_initialized, hex, length_bound_arms};
    use oxicrypt_module::require_self_test_started_token;

    #[test]
    fn self_test_passes() {
        ensure_initialized();
        self_test().unwrap();
    }

    #[test]
    fn kat_abc() {
        // NIST SHA-1 one-block example.
        assert_eq!(
            digest_of::<Sha1>(&[b"abc"]),
            hex("a9993e364706816aba3e25717850c26c9cd0d89d")
        );
    }

    #[test]
    fn kat_empty_string() {
        // NIST CAVP SHA1ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha1>(&[b""]),
            hex("da39a3ee5e6b4b0d3255bfef95601890afd80709")
        );
    }

    #[test]
    fn kat_two_block() {
        // NIST SHA-1 two-block example.
        assert_eq!(
            digest_of::<Sha1>(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]),
            hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1")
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
        compress(&mut state, &block);
        block = [0xa5; BLOCK_SIZE];
        block[63] = 0x80;
        compress(&mut state, &block);
        block = [0; BLOCK_SIZE];
        block[56..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf8]);
        compress(&mut state, &block);
        let expected: std::vec::Vec<u8> = state.iter().flat_map(|w| w.to_be_bytes()).collect();

        let mut h = Sha1::new_internal().unwrap();
        h.preset_message_len(MAX_MESSAGE - 64);
        h.update(&[0xa5; BLOCK_SIZE]);
        let mut out = [0u8; 20];
        h.finalize_into_with(&require_self_test_started_token().unwrap(), &mut out)
            .unwrap();
        assert_eq!(out[..], expected);

        length_bound_arms::<Sha1>(
            module_path!(),
            "length_bound_refuses_without_digest",
            MAX_MESSAGE,
        );
    }
}
