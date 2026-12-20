//! Multiplication by the primitive element α of XTS-AES (IEEE Std
//! 1619-2007 §5.2).
//!
//! This file uses nothing of the crate, because the constant-time harness
//! `tools/ct-validation` compiles it by its path to measure it.

/// Multiplies the tweak block `t` by α in GF(2^128), where byte 0 holds the
/// lowest coefficients: each byte shifts left by one bit with the carry
/// going to the next, and a carry out of byte 15 is reduced by XORing 0x87
/// (135) into byte 0.
///
/// `t` is secret, so the reduction is applied under a mask of all ones or
/// all zeros. The mask passes through [`core::hint::black_box`] so that the
/// compiler does not turn it back into a branch on the carry. That the
/// compiled code has no such branch is not guaranteed; the target
/// `xts_tweak` of the harness measures it.
pub(crate) fn mul_alpha(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in t.iter_mut() {
        let out = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = out;
    }
    t[0] ^= 0x87 & core::hint::black_box(0u8.wrapping_sub(carry));
}
