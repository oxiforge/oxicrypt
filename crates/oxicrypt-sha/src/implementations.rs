//! One self-test for each implementation of the SHA-256 compression and of
//! the four-way permutation, an entry of [`crate::KATS`] each.
//!
//! An entry runs its implementation whatever the acceleration setting, and
//! an accelerated implementation serves only after its entry has passed.
//! Before the self-tests start and after the module has failed, an entry
//! fails and runs nothing. The SHA-224 and SHA-256 self-tests run through the dispatch site
//! `sha256::compress256`.

use crate::keccak::{LANES, Sponge4, permute4_portable};
use crate::sha256::{BLOCK_SIZE, H0, compress256_portable};
use core::sync::atomic::{AtomicBool, Ordering};
use oxicrypt_module::{SelfTestFailure, require_self_test_started};
use oxicrypt_test_vectors as vectors;

/// Whether the self-test of the portable compression has passed.
static COMPRESSION_PORTABLE: AtomicBool = AtomicBool::new(false);

/// Whether the self-test of the portable four-way permutation has passed.
static PERMUTATION_PORTABLE: AtomicBool = AtomicBool::new(false);

pub(crate) fn compression_portable_tested() -> bool {
    COMPRESSION_PORTABLE.load(Ordering::Relaxed)
}

pub(crate) fn permutation_portable_tested() -> bool {
    PERMUTATION_PORTABLE.load(Ordering::Relaxed)
}

/// The state check of each entry: neither the compression functions nor
/// [`Sponge4`]'s shared code reads the module state.
fn require_started() -> Result<(), SelfTestFailure> {
    require_self_test_started().map_err(|_| SelfTestFailure)
}

/// The result of the self-test of an accelerated implementation. `None` says
/// that the processor cannot run it, so nothing was computed.
fn outcome(passed: Option<bool>) -> Result<(), SelfTestFailure> {
    match passed {
        Some(false) => Err(SelfTestFailure),
        Some(true) | None => Ok(()),
    }
}

/// [`outcome`] for a portable implementation, which `tested` then reports.
fn record(passed: bool, tested: &AtomicBool) -> Result<(), SelfTestFailure> {
    if !passed {
        return Err(SelfTestFailure);
    }
    tested.store(true, Ordering::Relaxed);
    Ok(())
}

// ------------------------------------------------------------------------
// The SHA-256 compression
// ------------------------------------------------------------------------

/// A padded message in whole blocks, and its digest.
pub(crate) struct CompressionVector {
    pub blocks: [[u8; BLOCK_SIZE]; 3],
    pub digest: [u8; 32],
}

/// The vector of the SHA-256 self-test, its 163-byte message padded as FIPS
/// 180-4 §5.1.1 says.
pub(crate) const COMPRESSION_VECTOR: CompressionVector = CompressionVector {
    blocks: padded(&vectors::SHA_256_MSG),
    digest: vectors::SHA_256_MD,
};

/// `msg`, the bit 1 and zeros, with the length in bits as the last eight
/// bytes. Only for a message these take to exactly `N` blocks.
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division
)]
const fn padded<const N: usize>(msg: &[u8]) -> [[u8; BLOCK_SIZE]; N] {
    let len = N * BLOCK_SIZE;
    assert!(msg.len() + 9 <= len && msg.len() + 9 + BLOCK_SIZE > len);
    let mut blocks = [[0; BLOCK_SIZE]; N];
    let bits = (msg.len() as u64 * 8).to_be_bytes();
    let mut i = 0;
    while i < len {
        let byte = if i < msg.len() {
            msg[i]
        } else if i == msg.len() {
            0x80
        } else if i >= len - 8 {
            bits[i + 8 - len]
        } else {
            0
        };
        blocks[i / BLOCK_SIZE][i % BLOCK_SIZE] = byte;
        i += 1;
    }
    blocks
}

impl CompressionVector {
    /// Whether `compress`, run over the blocks from the initial hash value,
    /// gives the eight words of the digest.
    fn matches(&self, compress: impl Fn(&mut [u32; 8], &[u8; BLOCK_SIZE])) -> bool {
        let mut state = H0;
        for block in &self.blocks {
            compress(&mut state, block);
        }
        let (words, _) = self.digest.as_chunks::<4>();
        state.map(u32::to_be_bytes) == *words
    }
}

/// The SHA-256 compression on the SHA extensions of x86-64, over `vector`.
pub(crate) fn compression_sha_ni(vector: &CompressionVector) -> Result<(), SelfTestFailure> {
    outcome(oxicrypt_sha_accel::sha_ni::self_test(|compress| {
        vector.matches(|state, block| {
            #[cfg(any(test, feature = "fault-injection"))]
            crate::seam::count_run(crate::seam::Run::AcceleratedCompression);
            compress(state, block);
        })
    }))
}

/// The portable SHA-256 compression, over `vector`.
pub(crate) fn compression_portable(vector: &CompressionVector) -> Result<(), SelfTestFailure> {
    record(vector.matches(compress256_portable), &COMPRESSION_PORTABLE)
}

pub(crate) fn self_test_compression_sha_ni() -> Result<(), SelfTestFailure> {
    require_started()?;
    compression_sha_ni(&COMPRESSION_VECTOR)
}

pub(crate) fn self_test_compression_portable() -> Result<(), SelfTestFailure> {
    require_started()?;
    compression_portable(&COMPRESSION_VECTOR)
}

// ------------------------------------------------------------------------
// The four-way Keccak-p[1600,24]
// ------------------------------------------------------------------------

/// The rate of SHAKE128 in bytes.
const SHAKE128_RATE: usize = 168;

/// The length of each message, above the rate.
const MSG_LEN: usize = 200;

/// The length of each output, above the rate.
const OUT_LEN: usize = 512;

/// Four SHAKE128 messages of one length and their outputs.
#[derive(Clone, Copy)]
pub(crate) struct PermutationVector<'a> {
    pub msgs: [&'a [u8; MSG_LEN]; 4],
    pub outs: [&'a [u8; OUT_LEN]; 4],
}

/// The vector of the SHAKE128 self-test, and three computed by
/// `scripts/gen-hash-cast-vectors.py`.
pub(crate) const PERMUTATION_VECTOR: PermutationVector<'static> = {
    let [msg1, msg2, msg3] = &vectors::shake_casts::SHAKE128_X4_MSGS;
    let [out1, out2, out3] = &vectors::shake_casts::SHAKE128_X4_OUTS;
    PermutationVector {
        msgs: [&vectors::SHAKE128_MSG, msg1, msg2, msg3],
        outs: [&vectors::SHAKE128_OUT, out1, out2, out3],
    }
};

impl PermutationVector<'_> {
    /// Whether the four-way sponge, on `permute`, gives the four outputs.
    fn matches(&self, permute: impl Fn(&mut [[u64; LANES]; 4])) -> bool {
        let mut sponge = Sponge4::<SHAKE128_RATE>::new();
        sponge.absorb_with(self.msgs.map(<[u8; MSG_LEN]>::as_slice), &permute);
        sponge.finalize_with(0x1f, &permute);
        let mut outs = [[0; OUT_LEN]; 4];
        sponge.squeeze_with(outs.each_mut().map(<[u8; OUT_LEN]>::as_mut_slice), &permute);
        outs.each_ref() == self.outs
    }
}

/// The four-way permutation on AVX2, over `vector`.
pub(crate) fn permutation_avx2(vector: &PermutationVector<'_>) -> Result<(), SelfTestFailure> {
    outcome(oxicrypt_keccak_accel::avx2::self_test(|permute| {
        vector.matches(|states| {
            #[cfg(any(test, feature = "fault-injection"))]
            crate::seam::count_run(crate::seam::Run::AcceleratedPermutation);
            permute(states);
        })
    }))
}

/// The portable permutation on each of four states, over `vector`.
pub(crate) fn permutation_portable(vector: &PermutationVector<'_>) -> Result<(), SelfTestFailure> {
    record(vector.matches(permute4_portable), &PERMUTATION_PORTABLE)
}

pub(crate) fn self_test_permutation_avx2() -> Result<(), SelfTestFailure> {
    require_started()?;
    permutation_avx2(&PERMUTATION_VECTOR)
}

pub(crate) fn self_test_permutation_portable() -> Result<(), SelfTestFailure> {
    require_started()?;
    permutation_portable(&PERMUTATION_VECTOR)
}

#[cfg(test)]
mod tests;
