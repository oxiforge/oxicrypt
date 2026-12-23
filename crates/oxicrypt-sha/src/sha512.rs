//! SHA-512 per FIPS 180-4 §6.4, and the streaming state and compression
//! function it shares with SHA-384, SHA-512/224 and SHA-512/256.
//!
//! See `sha256.rs` for the reason for the lint allows.
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use crate::CAST_SPLIT;
use crate::refusal::{Refusal, admit_absorb, extended_len, fail_by_value_form};
use oxicrypt_module::{
    Error, SelfTestFailure, SelfTestStarted, Service, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};

/// Output length of SHA-512 in bytes.
pub const DIGEST_SIZE: usize = 64;

/// Input block length of SHA-512 in bytes.
pub const BLOCK_SIZE: usize = 128;

/// The longest message in bytes, the bound of the byte counter. FIPS 180-4
/// §5.1.2 allows up to 2^128 − 1 bits.
pub(crate) const MAX_MESSAGE: u64 = u64::MAX;

/// Bytes of the big-endian message length that ends the last block
/// (FIPS 180-4 §5.1.2).
const LEN_FIELD: usize = 16;

/// SHA-512 initial hash value H(0) from FIPS 180-4 §5.3.5.
const H0: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Round constants K from FIPS 180-4 §4.2.3.
#[rustfmt::skip]
const K: [u64; 80] = [
    0x428a_2f98_d728_ae22, 0x7137_4491_23ef_65cd, 0xb5c0_fbcf_ec4d_3b2f, 0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538, 0x59f1_11f1_b605_d019, 0x923f_82a4_af19_4f9b, 0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242, 0x1283_5b01_4570_6fbe, 0x2431_85be_4ee4_b28c, 0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f, 0x80de_b1fe_3b16_96b1, 0x9bdc_06a7_25c7_1235, 0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2, 0xefbe_4786_384f_25e3, 0x0fc1_9dc6_8b8c_d5b5, 0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275, 0x4a74_84aa_6ea6_e483, 0x5cb0_a9dc_bd41_fbd4, 0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab, 0xa831_c66d_2db4_3210, 0xb003_27c8_98fb_213f, 0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2, 0xd5a7_9147_930a_a725, 0x06ca_6351_e003_826f, 0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc, 0x2e1b_2138_5c26_c926, 0x4d2c_6dfc_5ac4_2aed, 0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de, 0x766a_0abb_3c77_b2a8, 0x81c2_c92e_47ed_aee6, 0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364, 0xa81a_664b_bc42_3001, 0xc24b_8b70_d0f8_9791, 0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218, 0xd699_0624_5565_a910, 0xf40e_3585_5771_202a, 0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8, 0x1e37_6c08_5141_ab53, 0x2748_774c_df8e_eb99, 0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63, 0x4ed8_aa4a_e341_8acb, 0x5b9c_ca4f_7763_e373, 0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc, 0x78a5_636f_4317_2f60, 0x84c8_7814_a1f0_ab72, 0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28, 0xa450_6ceb_de82_bde9, 0xbef9_a3f7_b2c6_7915, 0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c, 0xd186_b8c7_21c0_c207, 0xeada_7dd6_cde0_eb1e, 0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba, 0x0a63_7dc5_a2c8_98a6, 0x113f_9804_bef9_0dae, 0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84, 0x32ca_ab7b_40c7_2493, 0x3c9e_be0a_15c9_bebc, 0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6, 0x597f_299c_fc65_7e2a, 0x5fcb_6fab_3ad6_faec, 0x6c44_198c_4a47_5817,
];

// Logical functions (FIPS 180-4 §4.1.3).

#[inline]
fn ch(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (!x & z)
}

#[inline]
fn maj(x: u64, y: u64, z: u64) -> u64 {
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// Every named intermediate of one compression, zeroized when it drops.
struct Scratch {
    /// The message schedule W.
    w: [u64; 80],
    /// The working variables a to h.
    v: [u64; 8],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize_u64(&mut self.w);
        oxicrypt_zeroize::zeroize_u64(&mut self.v);
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Sha512Scratch,
            self.w.iter().chain(&self.v).all(|w| *w == 0),
        );
    }
}

/// SHA-512 compression function over one block (FIPS 180-4 §6.4.2).
fn compress512(state: &mut [u64; 8], block: &[u8; BLOCK_SIZE]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_calls(crate::seam::Function::Sha512, 1);

    let mut s = Scratch {
        w: [0; 80],
        v: *state,
    };
    for (word, bytes) in s.w.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_be_bytes(*bytes);
    }
    for i in 16..80 {
        s.w[i] = small_sigma1(s.w[i - 2])
            .wrapping_add(s.w[i - 7])
            .wrapping_add(small_sigma0(s.w[i - 15]))
            .wrapping_add(s.w[i - 16]);
    }

    for i in (0..80).step_by(8) {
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

// ------------------------------------------------------------------------
// Streaming state of the four 64-bit functions
// ------------------------------------------------------------------------

/// The streaming state of SHA-384, SHA-512, SHA-512/224 and SHA-512/256,
/// which differ in the initial hash value and in how much of `state` they
/// write.
#[derive(Clone)]
pub(crate) struct Sha512State {
    state: [u64; 8],
    /// The bytes not yet compressed, then zeros.
    buffer: [u8; BLOCK_SIZE],
    buffer_len: usize,
    total_len: u64,
    pub(crate) refused: Option<Refusal>,
}

impl Sha512State {
    pub(crate) const fn with_iv(iv: [u64; 8]) -> Self {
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
            compress512(&mut self.state, block);
        }
        if !tail.is_empty() {
            self.buffer[..tail.len()].copy_from_slice(tail);
            self.buffer_len = tail.len();
        }
    }

    /// Pads and compresses the last blocks (FIPS 180-4 §5.1.2), leaving the
    /// digest in `state`, or returns the error of a refused object.
    pub(crate) fn pad(&mut self) -> Result<(), Error> {
        if let Some(why) = self.refused {
            return Err(why.error());
        }
        self.buffer[self.buffer_len] = 0x80;
        if self.buffer_len >= BLOCK_SIZE - LEN_FIELD {
            self.compress_buffer();
        }
        self.buffer[BLOCK_SIZE - LEN_FIELD..]
            .copy_from_slice(&(u128::from(self.total_len) * 8).to_be_bytes());
        self.compress_buffer();
        Ok(())
    }

    /// Writes the leading bytes of `state` that `out` has room for.
    pub(crate) fn write(&self, out: &mut [u8]) {
        for (bytes, word) in out.chunks_mut(8).zip(&self.state) {
            bytes.copy_from_slice(&word.to_be_bytes()[..bytes.len()]);
        }
    }

    /// Zeroizes the state where it lies and refuses it.
    pub(crate) fn refuse(&mut self, why: Refusal) {
        self.wipe();
        self.refused = Some(why);
    }

    /// Compresses the buffer and zeroizes it.
    fn compress_buffer(&mut self) {
        compress512(&mut self.state, &self.buffer);
        oxicrypt_zeroize::zeroize(&mut self.buffer);
        self.buffer_len = 0;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Block,
            self.buffer.iter().all(|b| *b == 0),
        );
    }

    fn wipe(&mut self) {
        oxicrypt_zeroize::zeroize_u64(&mut self.state);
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

impl Drop for Sha512State {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl crate::seam::Inspect for Sha512State {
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
// SHA-512 public type
// ------------------------------------------------------------------------

/// SHA-512 streaming hasher.
///
/// A message is at most 2^64 − 1 bytes.
#[derive(Clone)]
pub struct Sha512 {
    inner: Sha512State,
}

impl Sha512 {
    /// Creates a new SHA-512 hasher.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// and [`Error::AlgorithmRestricted`] under a profile that does not
    /// permit [`Service::Sha512`].
    pub fn new() -> Result<Self, Error> {
        require_operational()?;
        require_allowed(Service::Sha512)?;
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
    /// self-tests have started, such as a worker thread of a call that
    /// checked the module state once at its own entry point.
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
            inner: Sha512State::with_iv(H0),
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

    /// Writes the 64-byte digest into `out`, only on success.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless the module is operational
    /// before and after the computation, or when an update found it outside
    /// the operational and self-test states, and [`Error::InvalidInput`]
    /// when the message passed 2^64 − 1 bytes.
    pub fn finalize_into(mut self, out: &mut [u8; DIGEST_SIZE]) -> Result<(), Error> {
        let _started = require_self_test_started_token()?;
        self.inner.pad()?;
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::reach(crate::seam::Checkpoint::Release);
        require_operational_for_output()?;
        self.inner.write(out);
        Ok(())
    }

    /// Returns the 64-byte digest. It is for public input; for a secret use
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
    /// Returns [`Error::InvalidInput`] when the message passed 2^64 − 1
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

impl core::fmt::Debug for Sha512 {
    /// Prints the type name and none of the state.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512").finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "fault-injection"))]
crate::seam::inspect_inner!(Sha512);

/// One-shot SHA-512. It is for public input; for a secret use
/// [`sha512_into`].
///
/// # Errors
///
/// As [`sha512_into`].
pub fn sha512(data: &[u8]) -> Result<[u8; DIGEST_SIZE], Error> {
    let mut h = Sha512::new()?;
    h.update(data);
    let mut out = [0u8; DIGEST_SIZE];
    h.finalize_into(&mut out)?;
    Ok(out)
}

/// One-shot SHA-512 of `data` into `out`, written only on success.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless the module is operational
/// before and after the computation and [`Error::AlgorithmRestricted`]
/// under a profile that does not permit [`Service::Sha512`].
pub fn sha512_into(data: &[u8], out: &mut [u8; DIGEST_SIZE]) -> Result<(), Error> {
    let mut h = Sha512::new()?;
    h.update(data);
    h.finalize_into(out)
}

/// Power-up known-answer test of SHA-512, over a NIST CAVP long-message
/// vector (`SHA512LongMsg.rsp`, Len=2608).
///
/// # Errors
///
/// Returns [`SelfTestFailure`] when the digest differs, or when
/// [`require_self_test_started_token`] refuses the call.
pub fn self_test() -> Result<(), SelfTestFailure> {
    vector_self_test(
        &oxicrypt_test_vectors::SHA_512_MSG,
        &oxicrypt_test_vectors::SHA_512_MD,
    )
}

/// [`self_test`] over the message `msg` with the digest `md`.
pub(crate) fn vector_self_test(msg: &[u8], md: &[u8; DIGEST_SIZE]) -> Result<(), SelfTestFailure> {
    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;
    let mut h = Sha512::new_internal().map_err(|_| SelfTestFailure)?;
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
    use super::{BLOCK_SIZE, H0, Sha512, Sha512State, compress512, self_test};
    use crate::common::{digest_of, ensure_initialized, hex, length_bound_arms};
    use oxicrypt_module::require_self_test_started_token;

    #[test]
    fn self_test_passes() {
        ensure_initialized();
        self_test().unwrap();
    }

    #[test]
    fn kat_abc() {
        // NIST SHA-512 one-block example.
        assert_eq!(
            digest_of::<Sha512>(&[b"abc"]),
            hex(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
    }

    #[test]
    fn kat_two_block() {
        // NIST SHA-512 two-block example.
        assert_eq!(
            digest_of::<Sha512>(
                &[b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn\
                  hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"]
            ),
            hex(
                "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
                 501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
            )
        );
    }

    #[test]
    fn kat_empty_string() {
        // NIST CAVP SHA512ShortMsg, Len=0.
        assert_eq!(
            digest_of::<Sha512>(&[b""]),
            hex(
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
                 47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
            )
        );
    }

    #[test]
    fn length_bound_refuses_without_digest() {
        ensure_initialized();
        // At the bound, 2^64 − 1 bytes, the length field holds
        // 2^67 − 8 bits. The last three blocks are written by hand.
        let mut state = H0;
        let mut block = [0u8; BLOCK_SIZE];
        block[127] = 0xa5;
        compress512(&mut state, &block);
        block = [0xa5; BLOCK_SIZE];
        block[127] = 0x80;
        compress512(&mut state, &block);
        block = [0; BLOCK_SIZE];
        block[112..].copy_from_slice(&[
            0, 0, 0, 0, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf8,
        ]);
        compress512(&mut state, &block);
        let mut expected = [0u8; 64];
        Sha512State::with_iv(state).write(&mut expected);

        let mut h = Sha512::new().unwrap();
        h.preset_message_len(u64::MAX - 128);
        h.update(&[0xa5; BLOCK_SIZE]);
        let mut out = [0u8; 64];
        h.finalize_into_with(&require_self_test_started_token().unwrap(), &mut out)
            .unwrap();
        assert_eq!(out, expected);

        length_bound_arms::<Sha512>(
            module_path!(),
            "length_bound_refuses_without_digest",
            u64::MAX,
        );
    }
}
