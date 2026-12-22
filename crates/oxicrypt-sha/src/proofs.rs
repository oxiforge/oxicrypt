//! Kani proofs of the message counter and the padding of SHA-1 and SHA-2,
//! run by `cargo kani -p oxicrypt-sha`. The proof of the sponge is in
//! `keccak`.

use crate::refusal::extended_len;
use crate::sha1::Sha1;
use crate::sha256::{self, Sha256State};
use crate::sha512::{self, Sha512State};

/// The counter takes `added` more bytes exactly when the sum, which cannot
/// wrap as a `u128`, is at most the bound of the hash function.
///
/// Bound: none. The counter and the bound are any `u64` and the addition any
/// `usize`.
#[kani::proof]
fn sha2_counter_refuses_exactly_past_bound() {
    let (total, added, max): (u64, usize, u64) = kani::any();
    let sum = u128::from(total) + added as u128;
    match extended_len(total, added, max) {
        Ok(len) => assert!(sum <= u128::from(max) && u128::from(len) == sum),
        Err(_) => assert!(sum > u128::from(max)),
    }
}

/// The length field of a 64-byte block.
fn field_64(block: &[u8; 64]) -> [u32; 2] {
    let (words, _) = block.as_chunks::<4>();
    [u32::from_be_bytes(words[14]), u32::from_be_bytes(words[15])]
}

/// Stands in for the SHA-1 compression function: counts its calls in the
/// first word and keeps the length field of the last block in the next two.
fn record_sha1(state: &mut [u32; 5], block: &[u8; 64]) {
    state[0] += 1;
    [state[1], state[2]] = field_64(block);
}

/// [`record_sha1`] for SHA-256.
fn record_sha256(state: &mut [u32; 8], block: &[u8; 64]) {
    state[0] += 1;
    [state[1], state[2]] = field_64(block);
}

/// [`record_sha1`] for SHA-512, with the 16-byte length field.
fn record_sha512(state: &mut [u64; 8], block: &[u8; 128]) {
    let (words, _) = block.as_chunks::<8>();
    state[0] += 1;
    state[1] = u64::from_be_bytes(words[14]);
    state[2] = u64::from_be_bytes(words[15]);
}

/// Stands in for the byte-by-byte volatile writes of the zeroizing function,
/// over a buffer of one block at most.
fn copy_zeros(buf: &mut [u8]) {
    buf.copy_from_slice(&[0; sha512::BLOCK_SIZE][..buf.len()]);
}

fn word_32(out: &[u8], i: usize) -> u64 {
    u64::from(u32::from_be_bytes(out.as_chunks::<4>().0[i]))
}

/// Requires the padding of `total` bytes to have compressed `blocks` blocks,
/// two exactly when the buffered bytes leave no room for the length field
/// of a `block`-byte block, and the last to end in the length in bits.
fn assert_padded(blocks: u64, field: u128, total: u64, block: u64) {
    let two = total % block >= block - block / 8;
    assert!(blocks == if two { 2 } else { 1 });
    assert!(field == u128::from(total) * 8);
}

/// Padding writes inside the buffer, or it would panic, and yields one or
/// two blocks, for SHA-1, for the 64-byte block of SHA-2 and for its
/// 128-byte block.
///
/// Bound: the message length is any the hash function accepts, so the
/// buffered length is any below the block length. The buffered bytes are
/// zeros. The compression functions are replaced by stubs, which record the
/// calls and the length field, and the byte-wise zeroizing function by one
/// that copies zeros. No loop runs more than eight times.
#[kani::proof]
#[kani::stub(crate::sha1::compress, record_sha1)]
#[kani::stub(crate::sha256::compress256, record_sha256)]
#[kani::stub(crate::sha512::compress512, record_sha512)]
#[kani::stub(oxicrypt_zeroize::zeroize, copy_zeros)]
#[kani::unwind(9)]
fn sha2_padding_stays_in_buffer() {
    let total: u64 = kani::any();

    if total <= sha256::MAX_MESSAGE {
        let mut h = Sha1::new_unguarded();
        let (mut before, mut out) = ([0; 20], [0; 20]);
        h.write(&mut before);
        h.preset_message_len(total);
        assert!(h.pad().is_ok());
        h.write(&mut out);
        let field = u128::from(word_32(&out, 1) << 32 | word_32(&out, 2));
        assert_padded(word_32(&out, 0) - word_32(&before, 0), field, total, 64);

        let mut h = Sha256State::with_iv([0; 8]);
        let mut out = [0; 32];
        h.preset_message_len(total);
        assert!(h.pad().is_ok());
        h.write(&mut out);
        let field = u128::from(word_32(&out, 1) << 32 | word_32(&out, 2));
        assert_padded(word_32(&out, 0), field, total, 64);
    }

    let mut h = Sha512State::with_iv([0; 8]);
    let mut out = [0; 24];
    h.preset_message_len(total);
    assert!(h.pad().is_ok());
    h.write(&mut out);
    let words = out.as_chunks::<8>().0;
    let field =
        u128::from(u64::from_be_bytes(words[1])) << 64 | u128::from(u64::from_be_bytes(words[2]));
    assert_padded(u64::from_be_bytes(words[0]), field, total, 128);
}
