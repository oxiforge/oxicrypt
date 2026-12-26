//! AES Counter with CBC-MAC (CCM) per NIST SP 800-38C.
//!
//! # Scope
//!
//! Implements the full SP 800-38C authenticated encryption construction
//! (CCM-AE / CCM-AD) over the `BlockCipher` trait so the same code runs
//! across AES-128 / AES-192 / AES-256. The formatting and counter
//! generation functions follow Appendix A verbatim:
//!
//!   * **Formatting (`NonceBlock::b0` + `ccm_mac_header`)** —
//!     Appendix A.2. The first formatting block `B0` packs the
//!     `Adata`/`Tlen`/`L` flags, the nonce `N`, and the plaintext
//!     length in bytes, `Q = [p]_{8L}`. Associated data is prefixed with a
//!     length encoding that is 2 bytes, 6 bytes (`0xFFFE` prefix), or
//!     10 bytes (`0xFFFF` prefix) depending on its length.
//!   * **Counter block (`NonceBlock::ctr`)** — Appendix A.3. The counter
//!     block has the same L/Nlen layout as `B0`, with the low L bytes
//!     holding the counter value i (starting at 0).
//!
//! Encryption proceeds in two passes per SP 800-38C §6.1
//! "Generation-Encryption Process":
//!
//!   1. Format the CBC-MAC input as
//!      `B0 || format(A) || zeropad(P)` and CBC-MAC it with IV = 0
//!      to obtain `Y_r` and the MAC `T = MSB_Tlen(Y_r)`.
//!   2. Derive the CTR keystream starting from block index 1 and XOR
//!      it with the plaintext. The tag output is the encrypted MAC,
//!      `T XOR MSB_Tlen(S0)`, where `S0 = CIPH_K(Ctr_0)`.
//!
//! Decryption (§6.2 "Decryption-Verification Process") verifies
//! first. Each payload block is decrypted into a 16-byte local and
//! absorbed into the CBC-MAC there, `oxicrypt_module::ct_eq` compares the
//! recomputed tag with the transmitted tag, and only when they are equal
//! does a second CTR pass write the plaintext to the caller's buffer.
//! No payload is written to that buffer before the tag has verified, so an
//! unverified payload is never revealed (§6.2), and a module that fails
//! after the first byte is written, or before the state check that ends
//! the call, leaves the buffer zeroized. The locals holding
//! decrypted payload or MAC state are wiped on every exit.
//!
//! Decryption returns the one error [`ModeError::TagMismatch`] for every
//! invalid input, so the returned error does not tell a tag that does not
//! verify from a malformed input (§6.2). A malformed input, one with a
//! nonce length outside 7 to 13 or a payload too long for the nonce's
//! length field, is charged and processed as a wrong tag over the same
//! lengths is: the same verification pass runs, under a fixed 7-byte
//! nonce, and its result is discarded. The `ccm_open_invalid` target of the
//! constant-time harness `tools/ct-validation` times the whole call and
//! compares the two on the machine that runs it. The S-box lookups depend
//! on the nonce, so the time of any two nonces can differ by them,
//! malformed or not. A well-formed input runs the full MAC pass regardless
//! of where the tag differs; no target varies where a wrong CCM tag
//! differs.
//!
//! The tag length is fixed per key (SP 800-38C §5.3): [`CcmKey::set_key`]
//! takes it, and every call under the key produces or checks a tag of
//! that length.
//!
//! # Invocation limit
//!
//! SP 800-38C §5.1 limits the block-cipher invocations under one key to
//! 2^61. A [`CcmKey`] charges each encryption and decryption the
//! invocations its lengths fix, a failed decryption included, before any
//! work, and refuses an operation that would take the count past 2^61
//! with [`ModeError::Module`] carrying
//! [`Error::KeyExhausted`]. SP 800-38C Appendix B also bounds the number
//! of INVALID results under one key. The module does not count them: the
//! operator counts each [`ModeError::TagMismatch`] that [`ccm_decrypt`]
//! returns under a key and stops using the key at the bound the
//! application sets.
//!
//! # Parameter validation
//!
//! The call sites enforce the conditions of SP 800-38C Appendix A.1 on the
//! byte lengths `n` of the nonce, `t` of the MAC, `p` of the payload and `a`
//! of the associated data:
//!
//!   * `n` ∈ {7, 8, 9, 10, 11, 12, 13}.
//!   * `t` ∈ {8, 10, 12, 14, 16}: 64 bits or more, since shorter tags need
//!     the analysis of SP 800-38C Appendix B.
//!   * `p` < `2^(8*(15 - n))` (equivalently, `p` must be representable in
//!     the L-byte length field `Q`).
//!   * `a` at most [`CCM_MAX_AAD_LEN`], 2^64 − 2^16 − 1, within the
//!     `a < 2^64` of Appendix A.1; the 10-byte `0xFFFF`-prefixed encoding
//!     covers `a` from 2^32.
//!
//! `t` is checked when the key is set, with [`Error::InvalidInput`]; a tag
//! of another length is [`ModeError::InvalidTagLength`]. On encryption an
//! out-of-range `n` or `p` returns its own [`ModeError`], on decryption
//! [`ModeError::TagMismatch`].

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::integer_division,
    clippy::manual_is_multiple_of,
    clippy::needless_range_loop
)]

use core::sync::atomic::{AtomicU64, Ordering};

use oxicrypt_module::{
    Error, SelfTestStarted, ct_eq, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started_token,
};

use oxicrypt_zeroize::zeroize;

use crate::block::{CCM_SERVICES, KeySchedule, KeySize};
use crate::modes::{BlockCipher, ModeError, refused_block, release};
use crate::observe;
use crate::wipe::{WipedBlock, WipedBuffer};

/// AES block size in bytes. Always 16 for AES.
const B: usize = 16;

/// Valid nonce-length interval per SP 800-38C Appendix A.1.
const NLEN_MIN: usize = 7;
const NLEN_MAX: usize = 13;

/// The nonce of the verification pass over a malformed decryption input.
/// Its 8-byte length field holds every payload length.
const SUBSTITUTE_NONCE: [u8; NLEN_MIN] = [0; NLEN_MIN];

/// Valid tag-length set (bytes, not bits): the SP 800-38C Appendix A.1
/// set less the 32- and 48-bit tags, which Appendix B admits only with
/// an analysis of the application.
const fn tlen_valid(tlen: usize) -> bool {
    matches!(tlen, 8 | 10 | 12 | 14 | 16)
}

/// The block-cipher invocations SP 800-38C §5.1 permits under one key.
const CCM_INVOCATION_LIMIT: u64 = 1 << 61;

/// An AES key bound to CCM (SP 800-38C), with its tag length.
///
/// The key charges every encryption and decryption under it the
/// block-cipher invocations that SP 800-38C's formatting fixes for its
/// lengths, a failed decryption charged in full, and refuses an
/// operation whose charge would take the total past 2^61
/// (SP 800-38C §5.1) with [`ModeError::Module`] carrying
/// [`Error::KeyExhausted`], before doing any of it.
///
/// The limit applies to the key bytes, which the module sees only within
/// one instance. An operator who uses the same key in several processes
/// or across a restart sums their counts ([`CcmKey::invocations`],
/// [`CcmKey::set_key_with_count`]) and establishes a new key before the sum
/// reaches 2^61.
///
/// Moving a key after it is set may leave a copy of its schedule at the old
/// address, which nothing zeroizes. Set the key where it will stay.
///
/// A key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::CcmKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::CcmKey::new();
/// let k2 = &k;
/// ```
pub struct CcmKey {
    pub(crate) schedule: KeySchedule,
    pub(crate) tag_len: usize,
    pub(crate) invocations: AtomicU64,
}

impl CcmKey {
    /// An empty key: it holds no key bytes, and [`ccm_encrypt`] and
    /// [`ccm_decrypt`] refuse it with [`Error::InvalidInput`] until one of
    /// the setters succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            schedule: KeySchedule::new(),
            tag_len: 0,
            invocations: AtomicU64::new(0),
        }
    }

    /// Sets a key of 16, 24 or 32 bytes, with a tag length of `tag_len`
    /// bytes, one of 8, 10, 12, 14 or 16, and an invocation count of 0,
    /// expanding its schedule where this value lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set, with its tag length and count as they were. After them the
    /// old schedule is zeroized before the new one is expanded.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16, 24 or 32
    /// bytes, [`Error::AlgorithmRestricted`] when the active profile does
    /// not permit AES-CCM at that key size, and [`Error::InvalidInput`]
    /// unless `tag_len` is in the set above. The module state is read again
    /// after the expansion: if the module has failed, the key is left empty
    /// and [`Error::NotOperational`] is returned.
    pub fn set_key(&mut self, key: &[u8], tag_len: usize) -> Result<(), Error> {
        self.set(key, tag_len, 0)
    }

    /// Sets a key as [`CcmKey::set_key`] does, with its count starting at
    /// `used`: the block-cipher invocations an earlier instance of the same
    /// key bytes performed, as read from [`CcmKey::invocations`].
    ///
    /// # Errors
    ///
    /// Those of [`CcmKey::set_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`] for the length of
    /// `key`, [`Error::AlgorithmRestricted`], and [`Error::InvalidInput`]
    /// for `tag_len`. The last check before the key is changed returns
    /// [`Error::InvalidInput`] when `used` is above 2^61. A module that
    /// fails during the expansion leaves the key empty and returns
    /// [`Error::NotOperational`].
    pub fn set_key_with_count(
        &mut self,
        key: &[u8],
        tag_len: usize,
        used: u64,
    ) -> Result<(), Error> {
        self.set(key, tag_len, used)
    }

    /// The number of block-cipher invocations reserved under this key,
    /// including any preloaded by [`CcmKey::set_key_with_count`]; 0 when no
    /// key is set.
    pub fn invocations(&self) -> u64 {
        self.invocations.load(Ordering::Relaxed)
    }

    /// The body of every setter.
    fn set(&mut self, key: &[u8], tag_len: usize, used: u64) -> Result<(), Error> {
        let size = KeySize::admit(key.len(), CCM_SERVICES)?;
        if !tlen_valid(tag_len) || used > CCM_INVOCATION_LIMIT {
            return Err(Error::InvalidInput);
        }
        self.tag_len = 0;
        self.invocations = AtomicU64::new(0);
        self.schedule
            .set(key, size, require_operational_for_output)?;
        self.tag_len = tag_len;
        self.invocations = AtomicU64::new(used);
        Ok(())
    }

    /// The tag length in bytes, one of 8, 10, 12, 14 or 16, fixed when the
    /// key is set: the length [`ccm_encrypt`] writes and [`ccm_decrypt`]
    /// verifies. 0 when no key is set.
    pub const fn tag_len(&self) -> usize {
        self.tag_len
    }

    /// Reserves `cost` invocations, or refuses when the count would pass
    /// the limit. The compare-and-swap makes the check and the addition
    /// one step. No test runs it from more than one thread.
    fn reserve_invocations(&self, cost: u64) -> Result<(), ModeError> {
        // The count guards no other memory, so the atomicity of the
        // read-modify-write is all the ordering it needs.
        let mut used = self.invocations.load(Ordering::Relaxed);
        loop {
            let Some(total) = used
                .checked_add(cost)
                .filter(|&total| total <= CCM_INVOCATION_LIMIT)
            else {
                return Err(ModeError::Module(Error::KeyExhausted));
            };
            match self.invocations.compare_exchange_weak(
                used,
                total,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => used = current,
            }
        }
    }
}

impl Default for CcmKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The direction of a CCM operation, which fixes its payload passes.
#[derive(Clone, Copy)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// The block-cipher invocations one CCM operation over `aad_len` bytes of
/// associated data and `payload_len` bytes of payload makes, the count
/// SP 800-38C §5.1 bounds per key, by the formatting of Appendix A.2 and
/// the steps of §6.1 and §6.2. A decryption costs one payload pass more
/// than an encryption because [`ccm_open`] verifies first: its MAC pass
/// computes the keystream of every payload block to decrypt that block
/// for the CBC-MAC, and its output pass computes that keystream again
/// once the tag has verified.
fn invocation_cost(aad_len: usize, payload_len: usize, direction: Direction) -> u64 {
    let aad_len = aad_len as u64;
    let a_enc: u64 = if aad_len == 0 {
        0
    } else if aad_len < (1 << 16) - (1 << 8) {
        2
    } else if aad_len < 1 << 32 {
        6
    } else {
        10
    };
    let aad_blocks = a_enc.saturating_add(aad_len).div_ceil(B as u64);
    let payload_blocks = (payload_len as u64).div_ceil(B as u64);
    let payload_passes: u64 = match direction {
        Direction::Encrypt => 2,
        Direction::Decrypt => 3,
    };
    1u64.saturating_add(aad_blocks)
        .saturating_add(payload_blocks.saturating_mul(payload_passes))
        .saturating_add(1)
}

/// Whether `nonce_len` is in the set of SP 800-38C Appendix A.1.
const fn nonce_len_valid(nonce_len: usize) -> bool {
    NLEN_MIN <= nonce_len && nonce_len <= NLEN_MAX
}

/// Whether a payload of `payload_len` bytes is too long for the length
/// field that a nonce of `nonce_len` bytes leaves: `payload_len` must be below
/// `2^(8L)` with `L = 15 - nonce_len` (SP 800-38C Appendix A.1). `false` for a
/// nonce length outside 7 to 13, which has no payload limit.
fn ccm_payload_too_long(nonce_len: usize, payload_len: usize) -> bool {
    let nlen = nonce_len.clamp(NLEN_MIN, NLEN_MAX);
    // At L = 8 the shift is 64, which needs the wider type.
    let over = (payload_len as u128) >> (8 * (B - 1 - nlen)) != 0;
    over & nonce_len_valid(nonce_len)
}

/// The nonce and payload length check of a CCM encryption (SP 800-38C
/// Appendix A.1). Not a service of the module: it reads two lengths and no
/// key, for [`ccm_encrypt`] and the C interface. [`ccm_decrypt`] reports a
/// fault of the nonce or payload length as a wrong tag.
///
/// # Errors
///
/// In this order: [`ModeError::InvalidNonceLength`] for a `nonce_len`
/// outside 7 to 13, and [`ModeError::InvalidPayloadLength`] for a
/// `payload_len` of
/// 2^(8 × (15 − `nonce_len`)) bytes or more.
#[doc(hidden)]
pub fn check_ccm_lengths(nonce_len: usize, payload_len: usize) -> Result<(), ModeError> {
    if !nonce_len_valid(nonce_len) {
        return Err(ModeError::InvalidNonceLength);
    }
    if ccm_payload_too_long(nonce_len, payload_len) {
        return Err(ModeError::InvalidPayloadLength);
    }
    Ok(())
}

/// The counter block Ctr_0 (SP 800-38C Appendix A.3) as a big-endian
/// integer. `B0` and every other counter block differ from it only in the
/// flags and the length field, so each is one OR away whatever the nonce
/// length.
///
/// ```text
/// Ctr_0[0]         = L-1     // bits 0..2 only; upper bits reserved=0
/// Ctr_0[1..1+Nlen] = N
/// Ctr_0[1+Nlen..16] = 0
/// ```
#[derive(Clone, Copy)]
struct NonceBlock(u128);

impl NonceBlock {
    /// Formats a nonce of 7 to 13 bytes.
    fn new(nonce: &[u8]) -> Self {
        Self::select(nonce, 0)
    }

    /// Formats `nonce` when `malformed` is 0, and [`SUBSTITUTE_NONCE`]
    /// when it is 1, whatever the length of `nonce`.
    ///
    /// Both are read and one is kept by a mask. The same bytes of the
    /// block are written for every nonce, and which bytes of `nonce` are
    /// read depends on its length only.
    fn select(nonce: &[u8], malformed: u8) -> Self {
        let nonce: &[u8] = if nonce.is_empty() { &[0] } else { nonce };
        let last = nonce.len() - 1;
        let substitute = 0u8.wrapping_sub(malformed);
        let substitute_len = 0usize.wrapping_sub(usize::from(malformed));
        let nlen = (nonce.len() & !substitute_len) | (NLEN_MIN & substitute_len);

        let mut block = [0u8; B];
        block[0] = (B - 2 - nlen) as u8;
        for k in 0..NLEN_MAX {
            let own = nonce[core::cmp::min(k, last)];
            let fixed = SUBSTITUTE_NONCE[core::cmp::min(k, NLEN_MIN - 1)];
            let within = 0u8.wrapping_sub(u8::from(k < nlen));
            block[1 + k] = ((own & !substitute) | (fixed & substitute)) & within;
        }
        Self(u128::from_be_bytes(block))
    }

    /// Build the `B0` formatting block per SP 800-38C Appendix A.2.1, for
    /// a `plen` the length field holds.
    ///
    /// ```text
    /// B0[0]   = flags
    ///         = (Adata?64:0)                // bit 6
    ///         | (((t-2)/2) << 3)            // bits 3..5, t the MAC's bytes
    ///         | (L-1)                       // bits 0..2
    /// B0[1..1+n] = N    // n bytes
    /// B0[1+n..16] = Q   // the payload's byte length, L bytes big-endian
    /// ```
    fn b0(self, adata_present: bool, tlen: usize, plen: u64) -> [u8; B] {
        let a_flag: u8 = if adata_present { 0x40 } else { 0 };
        let t_flag: u8 = (((tlen as u8) - 2) / 2) << 3;
        let mut b0 = (self.0 | u128::from(plen)).to_be_bytes();
        b0[0] |= a_flag | t_flag;
        b0
    }

    /// Build the counter block `Ctr_i` per SP 800-38C Appendix A.3, whose
    /// trailing L bytes are `[i]_{8L}`, for an `i` the length field holds.
    fn ctr(self, i: u64) -> [u8; B] {
        (self.0 | u128::from(i)).to_be_bytes()
    }
}

fn xor_block(acc: &mut [u8; B], other: &[u8; B]) {
    for k in 0..B {
        acc[k] ^= other[k];
    }
}

/// Absorb a single partial-or-full block (already zero-padded) into
/// the running CBC-MAC state.
fn cbc_mac_block<B2: BlockCipher>(
    cipher: &B2,
    started: &SelfTestStarted,
    y: &mut [u8; B],
    block: &[u8; B],
) -> Result<(), Error> {
    xor_block(y, block);
    cipher.encrypt_block_with(started, y)
}

/// Compute the raw CBC-MAC tag `Y_r` over `B0 || format(A) ||
/// zeropad(P)` into `y`, per SP 800-38C §6.1 steps 1 to 3.
fn ccm_mac<C: BlockCipher>(
    cipher: &C,
    started: &SelfTestStarted,
    nonce: NonceBlock,
    aad: &[u8],
    plaintext: &[u8],
    tlen: usize,
    y: &mut [u8; B],
) -> Result<(), Error> {
    ccm_mac_header(cipher, started, nonce, aad, plaintext.len(), tlen, y)?;

    // Absorb the plaintext, zero-padded to a block boundary.
    let mut blk = WipedBlock::new(WipedBuffer::CcmPlaintextBlock);
    let mut off = 0;
    while plaintext.len() - off >= B {
        blk.bytes.copy_from_slice(&plaintext[off..off + B]);
        cbc_mac_block(cipher, started, y, &blk.bytes)?;
        off += B;
    }
    let rem = plaintext.len() - off;
    if rem > 0 {
        blk.bytes = [0u8; B];
        blk.bytes[..rem].copy_from_slice(&plaintext[off..]);
        cbc_mac_block(cipher, started, y, &blk.bytes)?;
    }
    Ok(())
}

/// The encoding of `alen`, the byte length of associated data that is not
/// empty, at the start of a zero block, and the encoding's length in bytes
/// (SP 800-38C Appendix A.2.2): 2 bytes if `alen` < 2^16 − 2^8, otherwise
/// 6 bytes (`0xFFFE || alen_be32`) if `alen` < 2^32, otherwise 10 bytes
/// (`0xFFFF || alen_be64`).
fn aad_length_prefix(alen: u64) -> ([u8; B], usize) {
    let mut block = [0u8; B];
    let prefix_len: usize;
    if alen < (1u64 << 16) - (1u64 << 8) {
        block[..2].copy_from_slice(&(alen as u16).to_be_bytes());
        prefix_len = 2;
    } else if alen < (1u64 << 32) {
        block[..2].copy_from_slice(&[0xff, 0xfe]);
        block[2..6].copy_from_slice(&(alen as u32).to_be_bytes());
        prefix_len = 6;
    } else {
        block[..2].copy_from_slice(&[0xff, 0xff]);
        block[2..10].copy_from_slice(&alen.to_be_bytes());
        prefix_len = 10;
    }
    (block, prefix_len)
}

/// Run the CBC-MAC over `B0 || format(A)` into `y`, the blocks of
/// SP 800-38C §6.1 step 1 that precede the payload, so that
/// encryption and decryption format it byte for byte identically.
fn ccm_mac_header<C: BlockCipher>(
    cipher: &C,
    started: &SelfTestStarted,
    nonce: NonceBlock,
    aad: &[u8],
    plen: usize,
    tlen: usize,
    y: &mut [u8; B],
) -> Result<(), Error> {
    // Y0 = B0
    *y = nonce.b0(!aad.is_empty(), tlen, plen as u64);
    cipher.encrypt_block_with(started, y)?;

    // Absorb associated data per §A.2.2.
    if !aad.is_empty() {
        // First partial block: [length_prefix || leading AAD bytes].
        let (mut first, prefix_len) = aad_length_prefix(aad.len() as u64);
        let take = core::cmp::min(B - prefix_len, aad.len());
        first[prefix_len..prefix_len + take].copy_from_slice(&aad[..take]);
        cbc_mac_block(cipher, started, y, &first)?;

        let mut off = take;
        while aad.len() - off >= B {
            let mut blk = [0u8; B];
            blk.copy_from_slice(&aad[off..off + B]);
            cbc_mac_block(cipher, started, y, &blk)?;
            off += B;
        }
        let rem = aad.len() - off;
        if rem > 0 {
            let mut blk = [0u8; B];
            blk[..rem].copy_from_slice(&aad[off..]);
            cbc_mac_block(cipher, started, y, &blk)?;
        }
    }
    Ok(())
}

/// Longest CCM associated data, in bytes: 2^64 − 2^16 − 1.
///
/// SP 800-38C Appendix A.1 allows any byte length `a < 2^64`. The module
/// accepts at most this many bytes, so that the formatted associated data (a length
/// prefix of up to 10 octets, the data, and up to 15 octets of zero
/// padding) has a length that fits in a `u64`. The margin is deliberately
/// far larger than the 25 octets that needs. No slice is longer, so
/// neither [`ccm_encrypt`] nor [`ccm_decrypt`] ever refuses a call for the
/// length of its associated data.
///
/// ```
/// assert_eq!(oxicrypt_aes::ccm::CCM_MAX_AAD_LEN, u64::MAX - (1 << 16));
/// ```
pub const CCM_MAX_AAD_LEN: u64 = u64::MAX - (1 << 16);

/// Validate the parameter matrix from SP 800-38C Appendix A.1 and return the
/// corresponding `ModeError` variant on any failure.
fn validate_params(
    nonce_len: usize,
    aad_len: usize,
    plaintext_len: usize,
    tlen: usize,
) -> Result<(), ModeError> {
    check_ccm_lengths(nonce_len, plaintext_len)?;
    if !tlen_valid(tlen) {
        return Err(ModeError::InvalidTagLength);
    }
    if aad_too_long(aad_len) {
        return Err(ModeError::InvalidAadLength);
    }
    Ok(())
}

/// Whether `aad_len` is above [`CCM_MAX_AAD_LEN`].
const fn aad_too_long(aad_len: usize) -> bool {
    (aad_len as u64) > CCM_MAX_AAD_LEN
}

/// 1 when [`validate_params`] refuses a nonce, associated data or payload
/// of these lengths, 0 when it accepts all three.
///
/// The three limits are joined by `|` and not by `||`, so the source skips
/// none of them when another is passed; within the nonce limit, `&&` may
/// skip the upper bound for a nonce below the lower one. `black_box` is a
/// hint to the compiler not to split the decryption into a path for each
/// result. Neither guarantees that the compiled code has no branch.
fn malformed(nonce_len: usize, aad_len: usize, payload_len: usize) -> u8 {
    let fault = !nonce_len_valid(nonce_len)
        | ccm_payload_too_long(nonce_len, payload_len)
        | aad_too_long(aad_len);
    core::hint::black_box(u8::from(fault))
}

/// Encrypt and authenticate `plaintext` under CCM.
///
/// Writes the ciphertext, `plaintext.len()` bytes, into `ciphertext_out`
/// and the tag into `tag_out`, whose length must be the key's tag length.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; [`ModeError::InvalidTagLength`] when `tag_out` is not the
/// key's tag length; [`ModeError::LengthMismatch`] when `ciphertext_out` is
/// not the plaintext's length; [`ModeError::InvalidNonceLength`] for a
/// nonce outside 7 to 13 bytes and [`ModeError::InvalidPayloadLength`] for
/// a plaintext its length field cannot represent (SP 800-38C Appendix A.1);
/// and [`ModeError::Module`] carrying [`Error::KeyExhausted`] when the
/// encryption's invocations would take the key's count past 2^61. A call
/// refused with any of these errors spends none of the key's count and
/// leaves both outputs as they were.
///
/// A module that enters its error state during the encryption ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the tag is written, with the charge spent. `ciphertext_out` and
/// `tag_out` are then zeroized, or left as they were when nothing had been
/// written.
pub fn ccm_encrypt(
    key: &CcmKey,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(CCM_SERVICES)?)?;
    if tag_out.len() != key.tag_len() {
        return Err(ModeError::InvalidTagLength);
    }
    if ciphertext_out.len() != plaintext.len() {
        return Err(ModeError::LengthMismatch);
    }
    validate_params(nonce.len(), aad.len(), plaintext.len(), key.tag_len())?;
    key.reserve_invocations(invocation_cost(
        aad.len(),
        plaintext.len(),
        Direction::Encrypt,
    ))?;
    let result = ccm_encrypt_core(
        &key.schedule,
        nonce,
        aad,
        plaintext,
        ciphertext_out,
        tag_out,
    );
    release(result, || {
        zeroize(ciphertext_out);
        zeroize(tag_out);
    })
}

/// [`ccm_encrypt`] without the service gates, for the power-up
/// self-tests. The tag length is `tag_out.len()`.
pub(crate) fn ccm_encrypt_core<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
    tag_out: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    let tlen = tag_out.len();
    validate_params(nonce.len(), aad.len(), plaintext.len(), tlen)?;
    if ciphertext_out.len() != plaintext.len() {
        return Err(ModeError::LengthMismatch);
    }

    let mut y = WipedBlock::new(WipedBuffer::CcmEncryptMacState);
    let mut s0 = WipedBlock::new(WipedBuffer::CcmEncryptTagMask);
    let mut s = WipedBlock::new(WipedBuffer::CcmEncryptKeystream);
    let nonce = NonceBlock::new(nonce);
    ccm_mac(cipher, started, nonce, aad, plaintext, tlen, &mut y.bytes)?;

    // Keystream block 0 is used to mask the tag.
    s0.bytes = nonce.ctr(0);
    cipher.encrypt_block_with(started, &mut s0.bytes)?;

    // CTR-encrypt plaintext into ciphertext_out starting from block 1.
    let mut off = 0usize;
    let mut i: u64 = 1;
    while off < plaintext.len() {
        s.bytes = nonce.ctr(i);
        if let Err(e) = cipher.encrypt_block_with(started, &mut s.bytes) {
            if off != 0 {
                zeroize(tag_out);
            }
            return Err(refused_block(e, off, ciphertext_out));
        }
        let take = core::cmp::min(B, plaintext.len() - off);
        for k in 0..take {
            ciphertext_out[off + k] = plaintext[off + k] ^ s.bytes[k];
        }
        off += take;
        i += 1;
    }

    // The tag output: T XOR MSB_Tlen(S0), with the MAC T = MSB_Tlen(Y).
    for k in 0..tlen {
        tag_out[k] = y.bytes[k] ^ s0.bytes[k];
    }
    Ok(())
}

/// Decrypt and verify a CCM ciphertext.
///
/// `ciphertext` is the encrypted payload and `tag` the transmitted tag,
/// the encrypted MAC, whose length must be the key's tag length. On success writes
/// the recovered plaintext, `ciphertext.len()` bytes, into
/// `plaintext_out`.
///
/// The tag is verified before any byte is written: the payload is
/// decrypted block by block into a local for the CBC-MAC, and only after
/// `oxicrypt_module::ct_eq` finds the recomputed tag equal is it
/// decrypted again into `plaintext_out`.
///
/// Every invalid input returns the one error [`ModeError::TagMismatch`],
/// so the returned error does not tell apart a nonce length outside 7 to
/// 13, a payload length the nonce's length field cannot represent, and a
/// tag that does not verify (SP 800-38C §6.2). The first two, a malformed
/// input, do the work of the third: the same charge and the same
/// block-cipher calls over the same lengths, under a fixed 7-byte nonce
/// whose result is discarded even when the tag matches. The
/// `ccm_open_invalid` target of the constant-time harness
/// `tools/ct-validation` times the whole call and compares a malformed
/// input with a wrong tag, on the machine that runs it. A well-formed
/// input runs the full MAC pass regardless of where the tag differs; no
/// target varies where a wrong CCM tag differs. An empty
/// `ciphertext` with a tag is accepted and decrypts to an empty payload
/// once the tag verifies, departing from §6.2 step 1, which rejects
/// `Clen = Tlen`, because this crate's encryption of an empty payload
/// produces the encrypted MAC alone, `T XOR MSB_Tlen(S0)`.
///
/// The decryption is charged the invocations of [`ccm_encrypt`] for the
/// same lengths and one more per payload block, for the keystream of the
/// verification pass, whatever its result. Each [`ModeError::TagMismatch`] is
/// an INVALID result that the operator counts under SP 800-38C
/// Appendix B.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; [`ModeError::InvalidTagLength`] when `tag` is not the key's
/// tag length; [`ModeError::LengthMismatch`] when `plaintext_out` is not the
/// ciphertext's length; [`ModeError::Module`] carrying
/// [`Error::KeyExhausted`] when the decryption's invocations would take
/// the key's count past 2^61; and [`ModeError::TagMismatch`] for every
/// invalid input. The buffer errors are returned before the invocations
/// are charged, and an invalid input after it. All of these
/// errors leave `plaintext_out` as it was.
///
/// A module that enters its error state during the decryption ends it with
/// [`Error::NotOperational`], with the charge spent. A block refused before
/// any plaintext was written leaves `plaintext_out` as it was, and one
/// refused later zeroizes it. The state is read again after the tag
/// comparison and any second pass: a refusal there replaces the success or
/// the refusal of an invalid input, and zeroizes `plaintext_out` in both
/// cases.
pub fn ccm_decrypt(
    key: &CcmKey,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.schedule.service(CCM_SERVICES)?)?;
    if tag.len() != key.tag_len() {
        return Err(ModeError::InvalidTagLength);
    }
    if plaintext_out.len() != ciphertext.len() {
        return Err(ModeError::LengthMismatch);
    }
    key.reserve_invocations(invocation_cost(
        aad.len(),
        ciphertext.len(),
        Direction::Decrypt,
    ))?;
    let result = ccm_decrypt_core(&key.schedule, nonce, aad, ciphertext, tag, plaintext_out);
    release(result, || zeroize(plaintext_out))
}

/// [`ccm_decrypt`] without the service gates, for the power-up
/// self-tests. The tag length is `tag.len()`, refused with
/// [`ModeError::InvalidTagLength`] when no key can have it.
pub(crate) fn ccm_decrypt_core<C: BlockCipher>(
    cipher: &C,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    observe::decryption_started();
    let started = &require_self_test_started_token()?;
    if !tlen_valid(tag.len()) {
        return Err(ModeError::InvalidTagLength);
    }
    if plaintext_out.len() != ciphertext.len() {
        return Err(ModeError::LengthMismatch);
    }
    ccm_open(cipher, started, nonce, aad, ciphertext, tag, plaintext_out)
}

/// The verification and decryption of [`ccm_decrypt_core`], over a tag
/// and an output of valid lengths: SP 800-38C §6.2 steps 3 to 10 with the
/// payload held block by block in a local, then the CTR pass into
/// `plaintext_out` once the tag has verified.
///
/// §6.2 asks that a fault of step 7, a malformed input, not be told by
/// timing from one of step 10, a tag that does not match. A malformed
/// input therefore runs the same steps under [`SUBSTITUTE_NONCE`], and its
/// fault joins the result of the tag comparison.
fn ccm_open<C: BlockCipher>(
    cipher: &C,
    started: &SelfTestStarted,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    let tlen = tag.len();
    let plen = ciphertext.len();
    let mut y = WipedBlock::new(WipedBuffer::CcmMacState);
    let mut keystream = WipedBlock::new(WipedBuffer::CcmBlock);
    let mut payload = WipedBlock::new(WipedBuffer::CcmBlock);
    let mut expected = WipedBlock::new(WipedBuffer::CcmBlock);

    let malformed = malformed(nonce.len(), aad.len(), plen);
    let nonce = NonceBlock::select(nonce, malformed);
    ccm_mac_header(cipher, started, nonce, aad, plen, tlen, &mut y.bytes)?;
    let mut off = 0usize;
    let mut i: u64 = 1;
    while off < plen {
        keystream.bytes = nonce.ctr(i);
        cipher.encrypt_block_with(started, &mut keystream.bytes)?;
        let take = core::cmp::min(B, plen - off);
        payload.bytes = [0u8; B];
        for k in 0..take {
            payload.bytes[k] = ciphertext[off + k] ^ keystream.bytes[k];
        }
        cbc_mac_block(cipher, started, &mut y.bytes, &payload.bytes)?;
        off += take;
        i += 1;
    }

    expected.bytes = nonce.ctr(0);
    cipher.encrypt_block_with(started, &mut expected.bytes)?;
    xor_block(&mut expected.bytes, &y.bytes);
    // A malformed input never verifies, even when its tag matches under the
    // substitute nonce. `black_box` is a hint to the compiler not to test
    // the flag ahead of the comparison and skip the work whose result it
    // would discard.
    let differs = u8::from(!ct_eq(&expected.bytes[..tlen], tag));
    let refused = core::hint::black_box(differs | malformed);
    let verified = refused == 0;
    observe::tag_compared(verified);
    if !verified {
        return Err(ModeError::TagMismatch);
    }

    let mut off = 0usize;
    let mut i: u64 = 1;
    while off < plen {
        keystream.bytes = nonce.ctr(i);
        // The blocks already written are verified, but the caller is handed
        // no partial payload.
        cipher
            .encrypt_block_with(started, &mut keystream.bytes)
            .map_err(|e| refused_block(e, off, plaintext_out))?;
        let take = core::cmp::min(B, plen - off);
        for k in 0..take {
            plaintext_out[off + k] = ciphertext[off + k] ^ keystream.bytes[k];
        }
        observe::output_written(take);
        off += take;
        i += 1;
    }
    Ok(())
}

/// Kani proofs of the CCM limits and of the blocks of SP 800-38C Appendix A,
/// run by `cargo kani -p oxicrypt-aes`.
#[cfg(kani)]
mod proofs {
    use super::{B, ModeError, NonceBlock, check_ccm_lengths, malformed, validate_params};
    use crate::modes::proofs::same;

    /// The CCM limits: a nonce of 7 to 13 bytes, a payload under 2^(8q)
    /// bytes for q = 15 − n, associated data of at most 2^64 − 2^16 − 1
    /// bytes and a tag of 8, 10, 12, 14 or 16 bytes. Each is refused with its
    /// own error, and [`malformed`] flags exactly a nonce, a payload or
    /// associated data that the encryption refuses.
    ///
    /// Every accepted set of lengths is one SP 800-38C Appendix A.1 allows:
    /// n in 7..=13 with n + q = 15, p below 2^(8q), a below 2^64 and t in
    /// {4, 6, 8, 10, 12, 14, 16}.
    ///
    /// Bound: none. The four lengths are any `usize` of the 64-bit target
    /// the proof runs on.
    #[kani::proof]
    fn ccm_length_limits() {
        let (nonce, aad, payload, tag): (usize, usize, usize, usize) = kani::any();
        let nonce_ok = 7 <= nonce && nonce <= 13;
        let payload_ok = nonce_ok && (payload as u128) < 1u128 << (8 * (15 - nonce));
        let aad_ok = aad as u128 <= (1u128 << 64) - (1 << 16) - 1;
        let tag_ok = tag == 8 || tag == 10 || tag == 12 || tag == 14 || tag == 16;
        let lengths = if !nonce_ok {
            Err(ModeError::InvalidNonceLength)
        } else if !payload_ok {
            Err(ModeError::InvalidPayloadLength)
        } else {
            Ok(())
        };
        assert!(same(&check_ccm_lengths(nonce, payload), &lengths));
        let all = if lengths.is_err() {
            lengths
        } else if !tag_ok {
            Err(ModeError::InvalidTagLength)
        } else if !aad_ok {
            Err(ModeError::InvalidAadLength)
        } else {
            Ok(())
        };
        assert!(same(&validate_params(nonce, aad, payload, tag), &all));
        let accepted = nonce_ok && payload_ok && aad_ok;
        assert!(malformed(nonce, aad, payload) == u8::from(!accepted));
    }

    /// Any nonce of 7 to 13 bytes, as an array and a length, and any integer
    /// its length field of q = 15 − n octets holds.
    fn nonce_and_field() -> ([u8; 13], usize, u64) {
        let (nonce, len, field): ([u8; 13], usize, u64) = kani::any();
        kani::assume(7 <= len && len <= 13);
        kani::assume(u128::from(field) < 1u128 << (8 * (15 - len)));
        (nonce, len, field)
    }

    /// Reads `block` back by the layout B0 and the counter blocks share
    /// (SP 800-38C Appendix A, Tables 2 and 3): q from bits 0 to 2 of octet
    /// 0, the nonce in octets 1 to 15 − q, and the integer in the last q
    /// octets. Asserts the nonce and returns octet 0 without q, and the
    /// integer.
    fn decode(block: [u8; B], nonce: &[u8; 13], len: usize) -> (u8, u128) {
        let q = usize::from(block[0] % 8) + 1;
        assert!(q == 15 - len);
        for k in 0..13 {
            assert!(k >= len || block[1 + k] == nonce[k]);
        }
        let field = u128::from_be_bytes(block) % (1u128 << (8 * q));
        (block[0] / 8, field)
    }

    /// B0 decodes to the associated-data flag, the tag length, the nonce and
    /// the payload length it was built from (SP 800-38C Appendix A.2.1,
    /// Tables 1 and 2), with its Reserved bit 0.
    ///
    /// Bound: the nonce lengths and tag lengths the module offers, and the
    /// payload lengths the length field of each holds, which are the calls
    /// `validate_params` accepts. Every nonce and payload length among them
    /// is covered.
    #[kani::proof]
    #[kani::unwind(14)]
    fn ccm_b0_decodes() {
        let (nonce, len, plen) = nonce_and_field();
        let (adata, tlen): (bool, usize) = kani::any();
        kani::assume(tlen == 8 || tlen == 10 || tlen == 12 || tlen == 14 || tlen == 16);
        let block = NonceBlock::new(&nonce[..len]).b0(adata, tlen, plen);
        let (flags, q_field) = decode(block, &nonce, len);
        // Octet 0 without its low three bits: [(t - 2) / 2] in three bits,
        // then Adata, then Reserved.
        assert!(2 * usize::from(flags % 8) + 2 == tlen);
        assert!((flags / 8) % 2 == u8::from(adata));
        assert!(flags / 16 == 0);
        assert!(q_field == u128::from(plen));
    }

    /// Each counter block decodes to the nonce and the counter it was built
    /// from (SP 800-38C Appendix A.3, Tables 3 and 4), with bits 3 to 7 of
    /// its first octet 0.
    ///
    /// Bound: the nonce lengths the module offers, and the counters the
    /// length field of each holds. The counter of a payload `validate_params`
    /// accepts is at most its length in blocks, so it is among them.
    #[kani::proof]
    #[kani::unwind(14)]
    fn ccm_counter_block_decodes() {
        let (nonce, len, counter) = nonce_and_field();
        let block = NonceBlock::new(&nonce[..len]).ctr(counter);
        let (flags, i) = decode(block, &nonce, len);
        assert!(flags == 0);
        assert!(i == u128::from(counter));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{CcmKey, ccm_decrypt, ccm_decrypt_core, ccm_encrypt, ccm_encrypt_core};
    use crate::block::KeySchedule;
    use crate::modes::{BlockCipher, ModeError};
    use core::cell::Cell;
    use oxicrypt_module::{Error, SelfTestStarted};
    use std::vec::Vec;

    // Shared CAVP parameters for all three keysize tests.
    // [Alen=32, Nlen=13, Tlen=16, Plen=16], Count=160.

    // CAVP CCMVS CCM-VPT, AES-128. Source: VPT128.rsp Count=160.
    #[test]
    fn cavp_vpt128_plen16_count160() {
        crate::test_support::start_module();
        let key: [u8; 16] = [
            0x70, 0x01, 0x0e, 0xd9, 0x0e, 0x61, 0x86, 0xec, 0xad, 0x41, 0xf0, 0xd3, 0xc7, 0xc4,
            0x2f, 0xf8,
        ];
        let nonce: [u8; 13] = [
            0xa5, 0xf4, 0xf4, 0x98, 0x6e, 0x98, 0x47, 0x29, 0x65, 0xf5, 0xab, 0xcc, 0x4b,
        ];
        let aad: [u8; 32] = [
            0x3f, 0xec, 0x0e, 0x5c, 0xc2, 0x4d, 0x67, 0x13, 0x94, 0x37, 0xcb, 0xc8, 0x11, 0x24,
            0x14, 0xfc, 0x8d, 0xac, 0xcd, 0x1a, 0x94, 0xb4, 0x9a, 0x4c, 0x76, 0xe2, 0xd3, 0x93,
            0x03, 0x54, 0x73, 0x17,
        ];
        let pt: [u8; 16] = [
            0xbe, 0x32, 0x2f, 0x58, 0xef, 0xa7, 0xf8, 0xc6, 0x8a, 0x63, 0x5e, 0x0b, 0x9c, 0xce,
            0x77, 0xf2,
        ];
        let expected_ct: [u8; 32] = [
            0x8e, 0x44, 0x25, 0xae, 0x57, 0x39, 0x74, 0xf0, 0xf0, 0x69, 0x3a, 0x18, 0x8b, 0x52,
            0x58, 0x12, 0xee, 0xf0, 0x8e, 0x3f, 0xb1, 0x5f, 0x42, 0x27, 0xe0, 0xd9, 0x89, 0xa4,
            0xd5, 0x87, 0xa8, 0xcf,
        ];
        let mut k = CcmKey::new();
        k.set_key(&key, 16).unwrap();
        let mut out = [0u8; 32];
        let (ct, tag) = out.split_at_mut(16);
        ccm_encrypt(&k, &nonce, &aad, &pt, ct, tag).unwrap();
        assert_eq!(out, expected_ct);
        let mut dec = [0u8; 16];
        let (ct, tag) = expected_ct.split_at(16);
        ccm_decrypt(&k, &nonce, &aad, ct, tag, &mut dec).unwrap();
        assert_eq!(dec, pt);
    }

    // CAVP CCMVS CCM-VPT, AES-192. Source: VPT192.rsp Count=160.
    #[test]
    fn cavp_vpt192_plen16_count160() {
        crate::test_support::start_module();
        let key: [u8; 24] = [
            0x68, 0x73, 0xf1, 0xc6, 0xc3, 0x09, 0x75, 0xaf, 0xf6, 0xf0, 0x84, 0x70, 0x26, 0x43,
            0x21, 0x13, 0x0a, 0x6e, 0x59, 0x84, 0xad, 0xe3, 0x24, 0xe9,
        ];
        let nonce: [u8; 13] = [
            0x7c, 0x4d, 0x2f, 0x7c, 0xec, 0x04, 0x36, 0x1f, 0x18, 0x7f, 0x07, 0x26, 0xd5,
        ];
        let aad: [u8; 32] = [
            0x77, 0x74, 0x3b, 0x5d, 0x83, 0xa0, 0x0d, 0x2c, 0x8d, 0x5f, 0x7e, 0x10, 0x78, 0x15,
            0x31, 0xb4, 0x96, 0xe0, 0x9f, 0x3b, 0xc9, 0x29, 0x5d, 0x7a, 0xe9, 0x79, 0x9e, 0x64,
            0x66, 0x8e, 0xf8, 0xc5,
        ];
        let pt: [u8; 16] = [
            0x50, 0x51, 0xa0, 0xb0, 0xb6, 0x76, 0x6c, 0xd6, 0xea, 0x29, 0xa6, 0x72, 0x76, 0x9d,
            0x40, 0xfe,
        ];
        let expected_ct: [u8; 32] = [
            0x0c, 0xe5, 0xac, 0x8d, 0x6b, 0x25, 0x6f, 0xb7, 0x58, 0x0b, 0xf6, 0xac, 0xc7, 0x64,
            0x26, 0xaf, 0x40, 0xbc, 0xe5, 0x8f, 0xd4, 0xcd, 0x65, 0x48, 0xdf, 0x90, 0xa0, 0x33,
            0x7c, 0x84, 0x20, 0x04,
        ];
        let mut k = CcmKey::new();
        k.set_key(&key, 16).unwrap();
        let mut out = [0u8; 32];
        let (ct, tag) = out.split_at_mut(16);
        ccm_encrypt(&k, &nonce, &aad, &pt, ct, tag).unwrap();
        assert_eq!(out, expected_ct);
        let mut dec = [0u8; 16];
        let (ct, tag) = expected_ct.split_at(16);
        ccm_decrypt(&k, &nonce, &aad, ct, tag, &mut dec).unwrap();
        assert_eq!(dec, pt);
    }

    // CAVP CCMVS CCM-VPT, AES-256. Source: VPT256.rsp Count=160.
    #[test]
    fn cavp_vpt256_plen16_count160() {
        crate::test_support::start_module();
        let key: [u8; 32] = [
            0xee, 0x8c, 0xe1, 0x87, 0x16, 0x97, 0x79, 0xd1, 0x3e, 0x44, 0x3d, 0x64, 0x28, 0xe3,
            0x8b, 0x38, 0xb5, 0x5d, 0xfb, 0x90, 0xf0, 0x22, 0x8a, 0x8a, 0x4e, 0x62, 0xf8, 0xf5,
            0x35, 0x80, 0x6e, 0x62,
        ];
        let nonce: [u8; 13] = [
            0x12, 0x16, 0x42, 0xc4, 0x21, 0x8b, 0x39, 0x1c, 0x98, 0xe6, 0x26, 0x9c, 0x8a,
        ];
        let aad: [u8; 32] = [
            0x71, 0x8d, 0x13, 0xe4, 0x75, 0x22, 0xac, 0x4c, 0xdf, 0x3f, 0x82, 0x80, 0x63, 0x98,
            0x0b, 0x6d, 0x45, 0x2f, 0xcd, 0xcd, 0x6e, 0x1a, 0x19, 0x04, 0xbf, 0x87, 0xf5, 0x48,
            0xa5, 0xfd, 0x5a, 0x05,
        ];
        let pt: [u8; 16] = [
            0xd1, 0x5f, 0x98, 0xf2, 0xc6, 0xd6, 0x70, 0xf5, 0x5c, 0x78, 0xa0, 0x66, 0x48, 0x33,
            0x2b, 0xc9,
        ];
        let expected_ct: [u8; 32] = [
            0xcc, 0x17, 0xbf, 0x87, 0x94, 0xc8, 0x43, 0x45, 0x7d, 0x89, 0x93, 0x91, 0x89, 0x8e,
            0xd2, 0x2a, 0x6f, 0x9d, 0x28, 0xfc, 0xb6, 0x42, 0x34, 0xe1, 0xcd, 0x79, 0x3c, 0x41,
            0x44, 0xf1, 0xda, 0x50,
        ];
        let mut k = CcmKey::new();
        k.set_key(&key, 16).unwrap();
        let mut out = [0u8; 32];
        let (ct, tag) = out.split_at_mut(16);
        ccm_encrypt(&k, &nonce, &aad, &pt, ct, tag).unwrap();
        assert_eq!(out, expected_ct);
        let mut dec = [0u8; 16];
        let (ct, tag) = expected_ct.split_at(16);
        ccm_decrypt(&k, &nonce, &aad, ct, tag, &mut dec).unwrap();
        assert_eq!(dec, pt);
    }

    // Tamper rejection: flipping a ciphertext bit must return
    // TagMismatch and leave the output buffer unwritten.
    #[test]
    fn ccm_rejects_bit_flip() {
        crate::test_support::start_module();
        let key: [u8; 16] = [
            0x70, 0x01, 0x0e, 0xd9, 0x0e, 0x61, 0x86, 0xec, 0xad, 0x41, 0xf0, 0xd3, 0xc7, 0xc4,
            0x2f, 0xf8,
        ];
        let nonce: [u8; 13] = [
            0xa5, 0xf4, 0xf4, 0x98, 0x6e, 0x98, 0x47, 0x29, 0x65, 0xf5, 0xab, 0xcc, 0x4b,
        ];
        let aad: [u8; 32] = [
            0x3f, 0xec, 0x0e, 0x5c, 0xc2, 0x4d, 0x67, 0x13, 0x94, 0x37, 0xcb, 0xc8, 0x11, 0x24,
            0x14, 0xfc, 0x8d, 0xac, 0xcd, 0x1a, 0x94, 0xb4, 0x9a, 0x4c, 0x76, 0xe2, 0xd3, 0x93,
            0x03, 0x54, 0x73, 0x17,
        ];
        let mut ct: [u8; 32] = [
            0x8e, 0x44, 0x25, 0xae, 0x57, 0x39, 0x74, 0xf0, 0xf0, 0x69, 0x3a, 0x18, 0x8b, 0x52,
            0x58, 0x12, 0xee, 0xf0, 0x8e, 0x3f, 0xb1, 0x5f, 0x42, 0x27, 0xe0, 0xd9, 0x89, 0xa4,
            0xd5, 0x87, 0xa8, 0xcf,
        ];
        ct[0] ^= 0x01;
        let mut k = CcmKey::new();
        k.set_key(&key, 16).unwrap();
        let mut dec = [0xA5u8; 16];
        let (ct, tag) = ct.split_at(16);
        let err = ccm_decrypt(&k, &nonce, &aad, ct, tag, &mut dec).unwrap_err();
        assert_eq!(err, ModeError::TagMismatch);
        assert_eq!(dec, [0xA5u8; 16]);
    }

    const KEY: [u8; 16] = [0x2b; 16];
    const NONCE: [u8; 13] = [0x1c; 13];
    const SENTINEL: u8 = 0xA5;
    const LIMIT: u64 = 1 << 61;
    const EXHAUSTED: ModeError = ModeError::Module(oxicrypt_module::Error::KeyExhausted);

    /// A key's cipher that counts the block-cipher calls made through it.
    struct Counting<'a> {
        inner: &'a KeySchedule,
        calls: Cell<u64>,
    }

    impl<'a> Counting<'a> {
        fn new(k: &'a CcmKey) -> Self {
            Self {
                inner: &k.schedule,
                calls: Cell::new(0),
            }
        }
    }

    impl BlockCipher for Counting<'_> {
        fn encrypt_block_with(
            &self,
            started: &SelfTestStarted,
            block: &mut [u8; 16],
        ) -> Result<(), Error> {
            self.calls.set(self.calls.get() + 1);
            self.inner.encrypt_block_with(started, block)
        }
        fn decrypt_block_with(
            &self,
            started: &SelfTestStarted,
            block: &mut [u8; 16],
        ) -> Result<(), Error> {
            self.calls.set(self.calls.get() + 1);
            self.inner.decrypt_block_with(started, block)
        }
    }

    /// The block-cipher calls a successful encryption of `pt` makes.
    fn encrypt_calls(k: &CcmKey, aad: &[u8], pt: &[u8]) -> u64 {
        let cipher = Counting::new(k);
        let mut ct = std::vec![0u8; pt.len()];
        let mut tag = std::vec![0u8; k.tag_len()];
        ccm_encrypt_core(&cipher, &NONCE, aad, pt, &mut ct, &mut tag).unwrap();
        cipher.calls.get()
    }

    /// The block-cipher calls a successful decryption of `ct` makes.
    fn decrypt_calls(k: &CcmKey, aad: &[u8], ct: &[u8], tag: &[u8]) -> u64 {
        let cipher = Counting::new(k);
        let mut out = std::vec![0u8; ct.len()];
        ccm_decrypt_core(&cipher, &NONCE, aad, ct, tag, &mut out).unwrap();
        cipher.calls.get()
    }

    /// Encrypts `pt` under `k`, returning the ciphertext and the tag.
    fn seal(k: &CcmKey, aad: &[u8], pt: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut ct = std::vec![0u8; pt.len()];
        let mut tag = std::vec![0u8; k.tag_len()];
        ccm_encrypt(k, &NONCE, aad, pt, &mut ct, &mut tag).unwrap();
        (ct, tag)
    }

    /// The decrypted payload reaches the caller's buffer only after the
    /// tag has compared equal, and never on a mismatch; the 16-byte locals
    /// holding MAC state or decrypted payload are wiped on both exits.
    /// Each case runs in a process of its own so that the counters it
    /// reads count only its own decryption.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn ccm_decrypt_writes_nothing_before_tag_check() {
        use crate::observe::seam::writes;
        use crate::wipe::{WipedBuffer, seam::wipes};

        crate::test_support::isolated(
            "ccm::tests::ccm_decrypt_writes_nothing_before_tag_check",
            &["matching", "mismatching"],
            |setting| {
                crate::test_support::start_module();
                // With the acceleration setting on the self-tests have run.
                let started = (
                    writes(),
                    [WipedBuffer::CcmMacState, WipedBuffer::CcmBlock].map(wipes),
                );
                let written = || (writes().0 - started.0.0, writes().1 - started.0.1);
                let mut k = CcmKey::new();
                k.set_key(&KEY, 16).unwrap();
                let pt = [0x3cu8; 37];
                let (ct, mut tag) = seal(&k, b"header", &pt);
                if setting == "mismatching" {
                    tag[15] ^= 0x80;
                }
                assert_eq!(written(), (0, 0));
                let mut out = [SENTINEL; 37];
                let result = ccm_decrypt(&k, &NONCE, b"header", &ct, &tag, &mut out);
                if setting == "matching" {
                    assert_eq!(result, Ok(()));
                    assert_eq!(written(), (0, 37), "written before the tag check");
                    assert_eq!(out, pt);
                } else {
                    assert_eq!(result, Err(ModeError::TagMismatch));
                    assert_eq!(written(), (0, 0), "written on a mismatch");
                    assert_eq!(out, [SENTINEL; 37]);
                }
                let [states, blocks] = started.1;
                assert_eq!(wipes(WipedBuffer::CcmMacState) - states, 1, "{setting}");
                assert_eq!(wipes(WipedBuffer::CcmBlock) - blocks, 3, "{setting}");
            },
        );
    }

    /// Every validity fault of a decryption's input returns
    /// `TagMismatch` with the output unwritten, while the caller's buffer
    /// errors and encryption's errors stay distinct. A ciphertext shorter
    /// than the tag has no form here, since the tag is passed apart from
    /// the ciphertext and its length is checked against the key.
    #[test]
    fn ccm_decrypt_one_error_for_all_invalid_inputs() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let (ct, tag) = seal(&k, b"aad", &[0x77u8; 20]);
        let mut out = [SENTINEL; 20];
        for nonce_len in [0, 6, 14, 16] {
            let nonce = [0x1cu8; 16];
            assert_eq!(
                ccm_decrypt(&k, &nonce[..nonce_len], b"aad", &ct, &tag, &mut out),
                Err(ModeError::TagMismatch),
                "nonce length {nonce_len}"
            );
        }
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 1;
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &ct, &bad_tag, &mut out),
            Err(ModeError::TagMismatch)
        );
        assert_eq!(out, [SENTINEL; 20]);

        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &ct, &tag, &mut out[..19]),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &ct, &tag[..15], &mut out),
            Err(ModeError::InvalidTagLength)
        );
        assert_eq!(out, [SENTINEL; 20]);
        assert_eq!(ccm_decrypt(&k, &NONCE, b"aad", &ct, &tag, &mut out), Ok(()));

        let pt = [0x77u8; 20];
        let mut ct_out = [0u8; 20];
        let mut tag_out = [0u8; 16];
        assert_eq!(
            ccm_encrypt(&k, &NONCE[..6], b"aad", &pt, &mut ct_out, &mut tag_out),
            Err(ModeError::InvalidNonceLength)
        );
        // A 13-byte nonce leaves a 2-byte length field, so 2^16 bytes of
        // payload cannot be represented.
        let long = std::vec![0u8; 1 << 16];
        let mut long_ct = std::vec![0u8; 1 << 16];
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"aad", &long, &mut long_ct, &mut tag_out),
            Err(ModeError::InvalidPayloadLength)
        );
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"aad", &pt, &mut ct_out[..19], &mut tag_out),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"aad", &pt, &mut ct_out, &mut tag_out[..15]),
            Err(ModeError::InvalidTagLength)
        );
    }

    /// A ciphertext of 2^16 bytes, which the 2-byte length field of a 13-byte
    /// nonce cannot represent, returns the `TagMismatch` of the other invalid
    /// inputs with the output unwritten.
    #[test]
    fn ccm_decrypt_one_error_for_all_invalid_inputs_long_payload() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let long = std::vec![0u8; 1 << 16];
        let mut out = std::vec![SENTINEL; 1 << 16];
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &long, &[0u8; 16], &mut out),
            Err(ModeError::TagMismatch)
        );
        assert!(out.iter().all(|&b| b == SENTINEL));
    }

    /// A malformed input makes the block-cipher calls of a wrong tag over
    /// the same lengths, is charged the same, returns the same error and
    /// leaves the output untouched: nonces of 0, 6, 14 and 64 bytes, and
    /// 65,536 bytes of ciphertext with a 13-byte nonce, whose 2-byte length
    /// field cannot hold that length. So does one whose tag matches under
    /// the substitute nonce. It runs in a process of its own so that the
    /// call counter counts only its own operations.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn ccm_malformed_same_work() {
        use crate::observe::seam::block_calls;

        /// A refused decryption's block-cipher calls and charge.
        fn refused(k: &CcmKey, nonce: &[u8], aad: &[u8], ct: &[u8], tag: &[u8]) -> (u64, u64) {
            let mut out = std::vec![SENTINEL; ct.len()];
            let (calls, charged) = (block_calls(), k.invocations());
            assert_eq!(
                ccm_decrypt(k, nonce, aad, ct, tag, &mut out),
                Err(ModeError::TagMismatch),
                "nonce length {}",
                nonce.len()
            );
            let work = (block_calls() - calls, k.invocations() - charged);
            assert!(out.iter().all(|&b| b == SENTINEL), "{}", nonce.len());
            work
        }

        crate::test_support::isolated(
            "ccm::tests::ccm_malformed_same_work",
            &["every shape"],
            |_| {
                crate::test_support::start_module();
                let mut k = CcmKey::new();
                k.set_key(&KEY, 16).unwrap();
                let nonces = [0x1cu8; 64];
                let wrong_tag = [0x5au8; 16];

                // 20 bytes of AAD under a 2-byte length prefix are 2
                // blocks, and 37 bytes of payload are 3.
                let (aad, ct) = ([0xadu8; 20], [0xc7u8; 37]);
                let expected = (2 + 2 + 2 * 3, 2 + 2 + 3 * 3);
                let mismatch = refused(&k, &NONCE, &aad, &ct, &wrong_tag);
                assert_eq!(mismatch, expected, "wrong tag");
                for nonce_len in [0, 6, 14, 64] {
                    assert_eq!(
                        refused(&k, &nonces[..nonce_len], &aad, &ct, &wrong_tag),
                        expected,
                        "nonce length {nonce_len}"
                    );
                }

                let substitute = &super::SUBSTITUTE_NONCE;
                let (mut sealed, mut tag) = ([0u8; 37], [0u8; 16]);
                ccm_encrypt(&k, substitute, &aad, &ct, &mut sealed, &mut tag).unwrap();
                let mut out = [0u8; 37];
                ccm_decrypt(&k, substitute, &aad, &sealed, &tag, &mut out).unwrap();
                assert_eq!(
                    refused(&k, &nonces[..6], &aad, &sealed, &tag),
                    expected,
                    "a tag that matches under the substitute nonce"
                );

                let long = std::vec![0xc7u8; 65_536];
                let expected = (2 + 2 + 2 * 4096, 2 + 2 + 3 * 4096);
                let mismatch = refused(&k, &NONCE[..12], &aad, &long, &wrong_tag);
                assert_eq!(mismatch, expected, "wrong tag, 65,536 bytes");
                assert_eq!(
                    refused(&k, &NONCE, &aad, &long, &wrong_tag),
                    expected,
                    "65,536 bytes with a 13-byte nonce"
                );
            },
        );
    }

    /// `malformed` is 1 for every nonce length outside 7 to 13, for the
    /// smallest payload that the length field of each nonce length from 8
    /// to 13 cannot hold and for associated data one byte above the limit,
    /// and 0 at the largest value of each that is accepted. The 8-byte
    /// field of a 7-byte nonce holds every `usize`. A 32-bit `usize` holds
    /// the limits of the 12- and 13-byte nonces only.
    #[test]
    fn ccm_malformed_flags_each_limit() {
        use super::malformed;

        for nonce_len in (0..=14).chain([64]) {
            let expected = u8::from(!(7..=13).contains(&nonce_len));
            assert_eq!(malformed(nonce_len, 0, 0), expected, "nonce {nonce_len}");
        }
        // L = 15 - 13 = 2, then L = 15 - 12 = 3.
        for (nonce_len, limit) in [(13, 1usize << 16), (12, 1 << 24)] {
            assert_eq!(malformed(nonce_len, 0, limit - 1), 0, "nonce {nonce_len}");
            assert_eq!(malformed(nonce_len, 0, limit), 1, "nonce {nonce_len}");
        }
        assert_eq!(malformed(7, 0, usize::MAX), 0);
        #[cfg(target_pointer_width = "64")]
        {
            // L = 4 to 7.
            for (nonce_len, limit) in [
                (11, 1usize << 32),
                (10, 1 << 40),
                (9, 1 << 48),
                (8, 1 << 56),
            ] {
                assert_eq!(malformed(nonce_len, 0, limit - 1), 0, "nonce {nonce_len}");
                assert_eq!(malformed(nonce_len, 0, limit), 1, "nonce {nonce_len}");
            }
            let limit = super::CCM_MAX_AAD_LEN as usize;
            assert_eq!(malformed(7, limit, 0), 0);
            assert_eq!(malformed(7, limit + 1, 0), 1);
        }
    }

    /// The block of a malformed input is that of the substitute nonce,
    /// whatever the bytes and the length of the nonce it came with.
    #[test]
    fn ccm_malformed_input_takes_the_substitute_nonce() {
        use super::{NonceBlock, SUBSTITUTE_NONCE};

        let expected = NonceBlock::new(&SUBSTITUTE_NONCE).0;
        let nonce: [u8; 64] = core::array::from_fn(|i| i as u8 + 1);
        for len in (0..=14).chain([64]) {
            let block = NonceBlock::select(&nonce[..len], 1).0;
            assert_eq!(block, expected, "nonce length {len}");
        }
    }

    /// Asserts that a message of `len` bytes sealed under the substitute
    /// nonce verifies when opened with that nonce, and returns
    /// `TagMismatch` with the output untouched when opened with a nonce of
    /// each length in `malformed`, though the tag matches in the pass the
    /// malformed input runs.
    fn assert_substitute_nonce_never_verifies(len: usize, malformed: &[usize]) {
        use super::SUBSTITUTE_NONCE;

        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let nonces = [0u8; 14];
        let pt = std::vec![0x77u8; len];
        let mut ct = std::vec![0u8; len];
        let mut tag = [0u8; 16];
        ccm_encrypt(&k, &SUBSTITUTE_NONCE, b"aad", &pt, &mut ct, &mut tag).unwrap();

        let mut out = std::vec![SENTINEL; len];
        for &nonce_len in malformed {
            assert_eq!(
                ccm_decrypt(&k, &nonces[..nonce_len], b"aad", &ct, &tag, &mut out),
                Err(ModeError::TagMismatch),
                "{len} bytes, nonce length {nonce_len}"
            );
            assert!(out.iter().all(|&b| b == SENTINEL), "{len}, {nonce_len}");
        }
        assert_eq!(
            ccm_decrypt(&k, &SUBSTITUTE_NONCE, b"aad", &ct, &tag, &mut out),
            Ok(()),
            "{len} bytes under the substitute nonce"
        );
        assert_eq!(out, pt);
    }

    /// A nonce length outside 7 to 13 never verifies.
    #[test]
    fn ccm_substitute_nonce_never_verifies() {
        assert_substitute_nonce_never_verifies(20, &[0, 6, 14]);
    }

    /// A payload too long for a 13-byte nonce never verifies.
    #[test]
    fn ccm_substitute_nonce_never_verifies_long_payload() {
        assert_substitute_nonce_never_verifies(65_536, &[13]);
    }

    /// At every tag length a key can be set for, a tag with any one bit
    /// flipped is refused with `TagMismatch` and the output holds its fill.
    /// A failure lists each case as the tag length, the byte and the bit.
    #[test]
    fn ccm_decrypt_compares_every_tag_bit() {
        crate::test_support::start_module();
        let pt = [0x77u8; 20];
        assert!(pt.iter().all(|&b| b != SENTINEL));
        let mut cases = 0;
        let mut not_refused = Vec::new();
        let mut output_changed = Vec::new();
        for tag_len in [8, 10, 12, 14, 16] {
            let mut k = CcmKey::new();
            k.set_key(&KEY, tag_len).unwrap();
            let (ct, tag) = seal(&k, b"aad", &pt);
            assert_eq!(tag.len(), tag_len);
            let mut back = [SENTINEL; 20];
            let opened = ccm_decrypt(&k, &NONCE, b"aad", &ct, &tag, &mut back);
            assert_eq!((opened, back), (Ok(()), pt), "tag length {tag_len}");

            for byte in 0..tag_len {
                for bit in 0..8 {
                    let mut flipped = tag.clone();
                    flipped[byte] ^= 1 << bit;
                    let mut out = [SENTINEL; 20];
                    let result = ccm_decrypt(&k, &NONCE, b"aad", &ct, &flipped, &mut out);
                    if result != Err(ModeError::TagMismatch) {
                        not_refused.push((tag_len, byte, bit));
                    }
                    if out != [SENTINEL; 20] {
                        output_changed.push((tag_len, byte, bit));
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!(not_refused, [], "(tag length, byte, bit) not refused");
        assert_eq!(
            output_changed,
            [],
            "(tag length, byte, bit) with the output changed"
        );
        assert_eq!(cases, 480);
    }

    /// Tags shorter than 64 bits are refused when the key is set, 64 bits
    /// being the shortest accepted.
    #[test]
    fn ccm_key_refuses_short_tag() {
        crate::test_support::start_module();
        let refused = Err(oxicrypt_module::Error::InvalidInput);
        let mut k = CcmKey::new();
        for tag_len in [0, 2, 4, 6, 7] {
            assert_eq!(k.set_key(&KEY, tag_len), refused, "{tag_len}");
            assert_eq!(k.set_key_with_count(&KEY, tag_len, 0), refused, "{tag_len}");
        }
        k.set_key(&KEY, 8).unwrap();
        let (ct, tag) = seal(&k, b"", b"payload");
        assert_eq!(tag.len(), 8);
        let mut out = [0u8; 7];
        assert_eq!(ccm_decrypt(&k, &NONCE, b"", &ct, &tag, &mut out), Ok(()));
        assert_eq!(&out, b"payload");
    }

    /// An empty payload encrypts to the tag alone (`Clen = Tlen`), which
    /// decrypts to an empty payload once the tag verifies. A tag one byte
    /// short of the key's tag length is refused.
    #[test]
    fn ccm_empty_payload_round_trip() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let (ct, tag) = seal(&k, b"aad", b"");
        assert!(ct.is_empty());
        assert_eq!(tag.len(), 16);
        assert_eq!(ccm_decrypt(&k, &NONCE, b"aad", &[], &tag, &mut []), Ok(()));
        let mut bad = tag.clone();
        bad[7] ^= 0x10;
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &[], &bad, &mut []),
            Err(ModeError::TagMismatch)
        );
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"aad", &[], &tag[..15], &mut []),
            Err(ModeError::InvalidTagLength)
        );
    }

    /// With neither payload nor associated data the tag is still checked: a
    /// wrong tag and one a byte short of the key's tag length are refused.
    #[test]
    fn ccm_empty_payload_and_aad_round_trip() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let (ct, tag) = seal(&k, b"", b"");
        assert!(ct.is_empty());
        assert_eq!(tag.len(), 16);
        let open = |tag: &[u8]| ccm_decrypt(&k, &NONCE, b"", &[], tag, &mut []);
        assert_eq!(open(&tag), Ok(()));
        let mut bad = tag.clone();
        bad[7] ^= 0x10;
        assert_eq!(open(&bad), Err(ModeError::TagMismatch));
        assert_eq!(open(&tag[..15]), Err(ModeError::InvalidTagLength));
    }

    /// Each operation is charged the block-cipher calls that a successful
    /// operation of its direction and lengths makes, counted through
    /// [`Counting`]: with no AAD, with AAD under the 2-byte length encoding,
    /// with an empty payload, with a partial block, on a failed
    /// decryption and on an invalid input. The charge of the 10-byte
    /// encoding is checked against a constant, and the caller's buffer
    /// errors spend nothing.
    #[test]
    fn ccm_invocation_accounting() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let mut spent = 0u64;
        let mut charge = |k: &CcmKey| {
            let now = k.invocations();
            let delta = now - spent;
            spent = now;
            delta
        };

        let pt = [1u8; 32];
        let (ct, tag) = seal(&k, b"", &pt);
        assert_eq!(charge(&k), encrypt_calls(&k, b"", &pt), "encrypt, no AAD");
        let mut out = [0u8; 32];
        ccm_decrypt(&k, &NONCE, b"", &ct, &tag, &mut out).unwrap();
        assert_eq!(
            charge(&k),
            decrypt_calls(&k, b"", &ct, &tag),
            "decrypt, no AAD"
        );

        let aad2 = [2u8; 15];
        let pt = [3u8; 5];
        let (ct, tag) = seal(&k, &aad2, &pt);
        assert_eq!(
            charge(&k),
            encrypt_calls(&k, &aad2, &pt),
            "2-byte AAD encoding, partial block"
        );
        let mut out = [0u8; 5];
        ccm_decrypt(&k, &NONCE, &aad2, &ct, &tag, &mut out).unwrap();
        let full = decrypt_calls(&k, &aad2, &ct, &tag);
        assert_eq!(charge(&k), full, "decrypt, partial block");
        let mut bad = tag.clone();
        bad[3] ^= 4;
        assert_eq!(
            ccm_decrypt(&k, &NONCE, &aad2, &ct, &bad, &mut out),
            Err(ModeError::TagMismatch)
        );
        assert_eq!(charge(&k), full, "failed decryption");
        assert_eq!(
            ccm_decrypt(&k, &NONCE[..6], &aad2, &ct, &tag, &mut out),
            Err(ModeError::TagMismatch)
        );
        assert_eq!(charge(&k), full, "invalid input");

        let (empty, empty_tag) = seal(&k, &aad2, b"");
        assert_eq!(
            charge(&k),
            encrypt_calls(&k, &aad2, b""),
            "encrypt, empty payload"
        );
        ccm_decrypt(&k, &NONCE, &aad2, &empty, &empty_tag, &mut []).unwrap();
        assert_eq!(
            charge(&k),
            decrypt_calls(&k, &aad2, &empty, &empty_tag),
            "decrypt, empty payload"
        );

        // A 2^32-byte AAD is too large to pass, so the charge of the
        // 10-byte encoding is reserved directly; its length does not fit a
        // 32-bit `usize`, so the case runs on 64-bit targets only.
        #[cfg(target_pointer_width = "64")]
        {
            let cost = super::invocation_cost(1 << 32, 0, super::Direction::Encrypt);
            assert_eq!(cost, 268_435_459);
            k.reserve_invocations(cost).unwrap();
            assert_eq!(charge(&k), 268_435_459, "10-byte AAD encoding");
        }

        let before = k.invocations();
        let mut out = [0u8; 5];
        assert_eq!(
            ccm_decrypt(&k, &NONCE, &aad2, &ct, &tag, &mut out[..4]),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(
            ccm_decrypt(&k, &NONCE, &aad2, &ct, &tag[..8], &mut out),
            Err(ModeError::InvalidTagLength)
        );
        let mut tag_out = [0u8; 16];
        assert_eq!(
            ccm_encrypt(&k, &NONCE, &aad2, &[0u8; 5], &mut out[..4], &mut tag_out),
            Err(ModeError::LengthMismatch)
        );
        assert_eq!(k.invocations(), before);
    }

    /// [`ccm_invocation_accounting`] for 0xFF00 bytes of AAD, the shortest
    /// that takes the 6-byte length encoding.
    #[test]
    fn ccm_invocation_accounting_long_aad() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let aad = std::vec![6u8; 0xff00];
        let (ct, tag) = seal(&k, &aad, b"");
        let sealed = k.invocations();
        assert_eq!(sealed, encrypt_calls(&k, &aad, b""), "encrypt");
        ccm_decrypt(&k, &NONCE, &aad, &ct, &tag, &mut []).unwrap();
        assert_eq!(
            k.invocations() - sealed,
            decrypt_calls(&k, &aad, &ct, &tag),
            "decrypt"
        );
    }

    /// A key preloaded to 2^61 less one operation's invocations performs
    /// that operation and refuses the next with its output untouched and
    /// its count unchanged, in each direction; a preload above 2^61 is
    /// refused.
    #[test]
    fn ccm_key_exhausts_at_2_61() {
        crate::test_support::start_module();
        let pt = [9u8; 16];
        let mut probe = CcmKey::new();
        probe.set_key(&KEY, 16).unwrap();
        let cost = encrypt_calls(&probe, b"", &pt);
        let mut k = CcmKey::new();
        k.set_key_with_count(&KEY, 16, LIMIT - cost).unwrap();
        let (ct, tag) = seal(&k, b"", &pt);
        assert_eq!(k.invocations(), LIMIT);
        let decrypt_cost = decrypt_calls(&probe, b"", &ct, &tag);

        let mut ct_out = [SENTINEL; 16];
        let mut tag_out = [SENTINEL; 16];
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"", &pt, &mut ct_out, &mut tag_out),
            Err(EXHAUSTED)
        );
        assert_eq!((ct_out, tag_out), ([SENTINEL; 16], [SENTINEL; 16]));
        let mut out = [SENTINEL; 16];
        assert_eq!(
            ccm_decrypt(&k, &NONCE, b"", &ct, &tag, &mut out),
            Err(EXHAUSTED)
        );
        assert_eq!(out, [SENTINEL; 16]);
        assert_eq!(k.invocations(), LIMIT);

        let mut exact = CcmKey::new();
        exact
            .set_key_with_count(&KEY, 16, LIMIT - decrypt_cost)
            .unwrap();
        assert_eq!(
            ccm_decrypt(&exact, &NONCE, b"", &ct, &tag, &mut out),
            Ok(())
        );
        assert_eq!(out, pt);
        assert_eq!(exact.invocations(), LIMIT);

        let mut out = [SENTINEL; 16];
        let mut short = CcmKey::new();
        short
            .set_key_with_count(&KEY, 16, LIMIT - decrypt_cost + 1)
            .unwrap();
        assert_eq!(
            ccm_decrypt(&short, &NONCE, b"", &ct, &tag, &mut out),
            Err(EXHAUSTED)
        );
        assert_eq!(out, [SENTINEL; 16]);
        assert_eq!(short.invocations(), LIMIT - decrypt_cost + 1);

        let mut full = CcmKey::new();
        assert_eq!(
            full.set_key_with_count(&KEY, 16, LIMIT + 1),
            Err(oxicrypt_module::Error::InvalidInput)
        );
        full.set_key_with_count(&KEY, 16, LIMIT).unwrap();
        assert_eq!(full.invocations(), LIMIT);
    }

    /// A nonce length outside 7 to 13 and a payload too long for the
    /// nonce's length field are refused before the encryption is charged,
    /// so the key's count is unchanged.
    #[test]
    fn ccm_encrypt_parameter_error_spends_nothing() {
        crate::test_support::start_module();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let pt = [0x77u8; 20];
        let mut ct = [0u8; 20];
        let mut tag = [0u8; 16];
        for nonce_len in [0, 6, 14] {
            let nonce = [0x1cu8; 14];
            assert_eq!(
                ccm_encrypt(&k, &nonce[..nonce_len], b"aad", &pt, &mut ct, &mut tag),
                Err(ModeError::InvalidNonceLength),
                "{nonce_len}"
            );
            assert_eq!(k.invocations(), 0, "{nonce_len}");
        }
        let long = std::vec![0u8; 1 << 16];
        let mut long_ct = std::vec![0u8; 1 << 16];
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"aad", &long, &mut long_ct, &mut tag),
            Err(ModeError::InvalidPayloadLength)
        );
        assert_eq!(k.invocations(), 0);
        assert_eq!(
            ccm_encrypt(&k, &NONCE, b"aad", &pt, &mut ct, &mut tag),
            Ok(())
        );
        assert_ne!(k.invocations(), 0);
    }

    /// The encoding of the associated-data length at each end of the three
    /// cases of SP 800-38C Appendix A.2.2, but for the top of the third, and
    /// of a length in the third whose eight bytes all differ, with zeros
    /// after it in the block.
    #[test]
    fn ccm_aad_length_prefix() {
        let cases: [(u64, &[u8]); 6] = [
            (1, &[0x00, 0x01]),
            (0xFEFF, &[0xFE, 0xFF]),
            (0xFF00, &[0xFF, 0xFE, 0x00, 0x00, 0xFF, 0x00]),
            ((1 << 32) - 1, &[0xFF, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF]),
            (1 << 32, &[0xFF, 0xFF, 0, 0, 0, 1, 0, 0, 0, 0]),
            (0x0102_0304_0506_0708, &[0xFF, 0xFF, 1, 2, 3, 4, 5, 6, 7, 8]),
        ];
        for (alen, encoding) in cases {
            let mut block = [0u8; 16];
            block[..encoding.len()].copy_from_slice(encoding);
            assert_eq!(
                super::aad_length_prefix(alen),
                (block, encoding.len()),
                "{alen:#x}"
            );
        }
    }

    /// The associated-data length encoding switches at 2^16 − 2^8 bytes
    /// (SP 800-38C Appendix A.2.2): 0xFEFF bytes take the two-octet
    /// encoding and 0xFF00 bytes the six-octet `0xFFFE` encoding. Each tag
    /// of an empty payload is checked against a CBC-MAC computed here over
    /// B0 and the associated data formatted with the expected encoding, the
    /// tag decrypts, and each direction is charged the invocations of that
    /// encoding's block count.
    #[test]
    fn ccm_aad_length_encoding_boundary() {
        crate::test_support::start_module();
        let started = oxicrypt_module::require_self_test_started_token().unwrap();
        let mut k = CcmKey::new();
        k.set_key(&KEY, 16).unwrap();
        let cases: [(usize, &[u8]); 2] = [
            (0xFEFF, &[0xFE, 0xFF]),
            (0xFF00, &[0xFF, 0xFE, 0x00, 0x00, 0xFF, 0x00]),
        ];
        for (aad_len, encoding) in cases {
            let aad = std::vec![0x5du8; aad_len];
            let mut formatted = encoding.to_vec();
            formatted.extend_from_slice(&aad);
            formatted.resize(formatted.len().div_ceil(16) * 16, 0);

            // B0: Adata, t = 16 and q = 2 give the flags 0x79; Q = 0.
            let mut y = [0u8; 16];
            y[0] = 0x79;
            y[1..14].copy_from_slice(&NONCE);
            k.schedule.encrypt_block_with(&started, &mut y).unwrap();
            for block in formatted.chunks_exact(16) {
                for (a, b) in y.iter_mut().zip(block) {
                    *a ^= b;
                }
                k.schedule.encrypt_block_with(&started, &mut y).unwrap();
            }
            let mut s0 = [0u8; 16];
            s0[0] = 0x01;
            s0[1..14].copy_from_slice(&NONCE);
            k.schedule.encrypt_block_with(&started, &mut s0).unwrap();
            let expected: Vec<u8> = y.iter().zip(&s0).map(|(a, b)| a ^ b).collect();

            let before = k.invocations();
            let (ct, tag) = seal(&k, &aad, b"");
            assert_eq!(tag, expected, "{aad_len:#x}");
            let blocks = (formatted.len() / 16) as u64;
            assert_eq!(k.invocations() - before, 1 + blocks + 1, "{aad_len:#x}");
            assert_eq!(
                ccm_decrypt(&k, &NONCE, &aad, &ct, &tag, &mut []),
                Ok(()),
                "{aad_len:#x}"
            );
            assert_eq!(
                k.invocations() - before,
                2 * (1 + blocks + 1),
                "{aad_len:#x}"
            );
        }
    }

    /// The AAD bound is inclusive: `CCM_MAX_AAD_LEN` bytes are accepted and
    /// one more is refused with `InvalidAadLength`.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn validate_params_aad_bound() {
        let max = usize::try_from(super::CCM_MAX_AAD_LEN).unwrap();
        assert_eq!(super::validate_params(13, max, 0, 16), Ok(()));
        assert_eq!(
            super::validate_params(13, max.checked_add(1).unwrap(), 0, 16),
            Err(ModeError::InvalidAadLength)
        );
    }
}
