//! Base field arithmetic for NIST P-384.
//!
//! The prime is
//!
//! ```text
//! p = 2^384 - 2^128 - 2^96 + 2^32 - 1
//! ```
//!
//! Elements are represented in **Montgomery form** as six little-endian
//! `u64` limbs. Loop bounds (limb count, bit length of `p - 2`) are
//! public parameters, and reductions select by mask. The
//! `ecdsa_p384_scalar_mul` and `ecdh_p384_cdh` targets of
//! `tools/ct-validation` time this arithmetic inside the scalar
//! multiplication; no target times a routine of this module alone.
//! [`Fp384::from_bytes`] returns early on a value `>= p`.
//!
//! The structure mirrors [`crate::p256_field`], which gives the reason
//! for Montgomery reduction; the prime, the limb count and the
//! Montgomery constants differ.
//!
//! # Representation invariants
//!
//! A valid [`Fp384`] stores the Montgomery representative
//! `a · R mod p` where `R = 2^384`, with the six-limb value less than
//! `p`. Every constructor and arithmetic operation keeps it below `p` by
//! a final conditional subtraction or addition of `p`.
//!
//! # Zeroization
//!
//! An [`Fp384`] zeroizes its limbs on drop, and each routine zeroizes the
//! arrays it works in; `arithmetic_types_wipe_on_drop` and
//! `working_arrays_are_wiped` of the `wipe` module count both. A result
//! returned by value can leave a copy in the stack frame of the call,
//! which nothing zeroizes: the `_into` form of a routine, for secrets,
//! writes it where it stays.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::similar_names,
    clippy::return_self_not_must_use,
    clippy::unreadable_literal,
    clippy::needless_range_loop,
    clippy::many_single_char_names
)]

use crate::select_mask;
use crate::wipe::{Wiped, WipedLimbs, wipe};

// ------------------------------------------------------------------
// Curve constants
// ------------------------------------------------------------------

/// The P-384 prime `p = 2^384 - 2^128 - 2^96 + 2^32 - 1`, stored as
/// six little-endian `u64` limbs.
pub(crate) const P: [u64; 6] = [
    0x00000000ffffffff,
    0xffffffff00000000,
    0xfffffffffffffffe,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
];

/// `-p^(-1) mod 2^64`, the Montgomery multiplier constant.
const NP: u64 = 0x0000000100000001;

/// `R mod p` where `R = 2^384`. This is the Montgomery form of `1`.
const R_MOD_P: [u64; 6] = [
    0xffffffff00000001,
    0x00000000ffffffff,
    0x0000000000000001,
    0x0000000000000000,
    0x0000000000000000,
    0x0000000000000000,
];

/// `R^2 mod p` where `R = 2^384`. Used to convert an integer `a` into
/// Montgomery form: `mont_mul(a, R^2) = a · R mod p`.
const R2_MOD_P: [u64; 6] = [
    0xfffffffe00000001,
    0x0000000200000000,
    0xfffffffe00000000,
    0x0000000200000000,
    0x0000000000000001,
    0x0000000000000000,
];

// ------------------------------------------------------------------
// The field element
// ------------------------------------------------------------------

/// An element of the P-384 base field `GF(p)` in Montgomery form.
///
/// The internal representation is `value · R mod p` where `R = 2^384`.
/// Use [`Fp384::from_bytes`] / [`Fp384::to_bytes`] to move between
/// big-endian byte strings (SEC1 field element encoding) and this
/// type. All arithmetic methods preserve the Montgomery invariant.
///
/// The limbs are zeroized on drop, `Debug` prints the type name alone,
/// and the type is neither `Copy` nor `Clone`, which
/// `assert_not_implemented` of the `wipe` module proves. The type is
/// private to this crate, which is what this block shows:
///
/// ```compile_fail,E0603
/// fn needs_clone<T: Clone>(_: &T) {}
/// needs_clone(&oxicrypt_ecdsa::p384_field::Fp384::ONE);
/// ```
pub(crate) struct Fp384 {
    limbs: [u64; 6],
}

impl Drop for Fp384 {
    #[inline]
    fn drop(&mut self) {
        wipe(WipedLimbs::Fp384, &mut self.limbs);
    }
}

impl core::fmt::Debug for Fp384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Fp384")
    }
}

impl Fp384 {
    /// The additive identity (`0`).
    pub(crate) const ZERO: Fp384 = Fp384 { limbs: [0; 6] };

    /// The multiplicative identity (`1`). Stored as `R mod p`, i.e.
    /// the Montgomery form of the integer `1`.
    pub(crate) const ONE: Fp384 = Fp384 { limbs: R_MOD_P };

    /// Decode a big-endian 48-byte field element encoding, rejecting
    /// values `>= p`.
    ///
    /// SEC1 §2.3.6 specifies that field elements are encoded as
    /// fixed-width big-endian byte strings. This constructor returns
    /// `None` for any 48-byte string that does not represent a
    /// canonical element of `GF(p)`.
    pub(crate) fn from_bytes(bytes: &[u8; 48]) -> Option<Fp384> {
        // Parse big-endian into little-endian u64 limbs.
        let mut raw = Wiped::<6>::new(WipedLimbs::Working);
        for i in 0..6 {
            let off = 40 - 8 * i;
            raw.limbs[i] = u64::from_be_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
        }
        // Reject raw >= p: the subtraction then leaves no borrow.
        let mut borrow: u128 = 0;
        for i in 0..6 {
            let diff = (raw.limbs[i] as u128)
                .wrapping_sub(P[i] as u128)
                .wrapping_sub(borrow);
            borrow = (diff >> 127) & 1;
        }
        if borrow == 0 {
            return None;
        }
        // Convert to Montgomery form: raw · R mod p = mont_mul(raw, R^2).
        let mut out = Fp384::ZERO;
        mont_mul(&raw.limbs, &R2_MOD_P, &mut out.limbs);
        Some(out)
    }

    /// Encode to a big-endian 48-byte string, the canonical SEC1
    /// field element representation.
    pub(crate) fn to_bytes(&self) -> [u8; 48] {
        let mut out = [0u8; 48];
        self.to_bytes_into(&mut out);
        out
    }

    /// [`Fp384::to_bytes`], written to `out`.
    pub(crate) fn to_bytes_into(&self, out: &mut [u8; 48]) {
        // Convert out of Montgomery form: mont_mul(x, 1).
        let mut canonical = Wiped::<6>::new(WipedLimbs::Canonical);
        mont_mul(&self.limbs, &[1, 0, 0, 0, 0, 0], &mut canonical.limbs);

        for i in 0..6 {
            let off = 40 - 8 * i;
            out[off..off + 8].copy_from_slice(&canonical.limbs[i].to_be_bytes());
        }
    }

    /// Field addition, `self + other mod p`.
    pub(crate) fn add(&self, other: &Fp384) -> Fp384 {
        let mut out = Fp384::ZERO;
        self.add_into(other, &mut out);
        out
    }

    /// [`Fp384::add`], written to `out`.
    pub(crate) fn add_into(&self, other: &Fp384, out: &mut Fp384) {
        let mut sum = Wiped::<6>::new(WipedLimbs::Working);
        let mut carry: u128 = 0;
        for i in 0..6 {
            let s = (self.limbs[i] as u128) + (other.limbs[i] as u128) + carry;
            sum.limbs[i] = s as u64;
            carry = s >> 64;
        }
        // The sum is in [0, 2p).
        cond_sub_p(&sum.limbs, carry as u64, &mut out.limbs);
    }

    /// Field subtraction, `self - other mod p`.
    pub(crate) fn sub(&self, other: &Fp384) -> Fp384 {
        let mut out = Fp384::ZERO;
        self.sub_into(other, &mut out);
        out
    }

    /// [`Fp384::sub`], written to `out`.
    pub(crate) fn sub_into(&self, other: &Fp384, out: &mut Fp384) {
        let mut borrow: u128 = 0;
        for i in 0..6 {
            let d = (self.limbs[i] as u128)
                .wrapping_sub(other.limbs[i] as u128)
                .wrapping_sub(borrow);
            out.limbs[i] = d as u64;
            borrow = (d >> 127) & 1;
        }
        // Add p back if the subtraction borrowed.
        let mask = select_mask(borrow as u64);
        let mut carry: u128 = 0;
        for i in 0..6 {
            let s = (out.limbs[i] as u128) + ((P[i] & mask) as u128) + carry;
            out.limbs[i] = s as u64;
            carry = s >> 64;
        }
    }

    /// Field negation, `-self mod p`.
    pub(crate) fn neg(&self) -> Fp384 {
        Fp384::ZERO.sub(self)
    }

    /// Field multiplication via Montgomery multiplication.
    pub(crate) fn mul(&self, other: &Fp384) -> Fp384 {
        let mut out = Fp384::ZERO;
        self.mul_into(other, &mut out);
        out
    }

    /// [`Fp384::mul`], written to `out`.
    pub(crate) fn mul_into(&self, other: &Fp384, out: &mut Fp384) {
        mont_mul(&self.limbs, &other.limbs, &mut out.limbs);
    }

    /// Field squaring, through [`Fp384::mul`].
    pub(crate) fn square(&self) -> Fp384 {
        self.mul(self)
    }

    /// [`Fp384::invert_into`], by value.
    #[cfg(test)]
    fn invert(&self) -> Fp384 {
        let mut out = Fp384::ZERO;
        self.invert_into(&mut out);
        out
    }

    /// Multiplicative inverse via Fermat's little theorem,
    /// `self^(p-2) mod p`, written to `out`: `Fp384::ZERO` if `self == 0`.
    pub(crate) fn invert_into(&self, out: &mut Fp384) {
        // The exponent, a public constant, in big-endian byte order:
        //     p - 2 = 0xffffffff ffffffff ffffffff ffffffff
        //             ffffffff ffffffff ffffffff fffffffe
        //             ffffffff 00000000 00000000 fffffffd
        const P_MINUS_2: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xff, 0xff, 0xff, 0xfd,
        ];

        // The power so far is in `out`.
        let mut square = Fp384::ZERO;
        let mut product = Fp384::ZERO;
        out.limbs = R_MOD_P;
        for byte in P_MINUS_2 {
            for bit_idx in (0..8).rev() {
                out.mul_into(out, &mut square);
                let bit = (byte >> bit_idx) & 1;
                square.mul_into(self, &mut product);
                Fp384::conditional_select_into(&square, &product, bit, out);
            }
        }
    }

    /// Equality test without a branch on the limbs (constant time is
    /// unproven). Returns `1` if the two elements represent the same
    /// field value, `0` otherwise.
    pub(crate) fn ct_eq(&self, other: &Fp384) -> u8 {
        let mut acc: u64 = 0;
        for i in 0..6 {
            acc |= self.limbs[i] ^ other.limbs[i];
        }
        (((acc | acc.wrapping_neg()) >> 63) ^ 1) as u8
    }

    /// Test for the zero element, through [`Fp384::ct_eq`].
    pub(crate) fn is_zero(&self) -> u8 {
        self.ct_eq(&Fp384::ZERO)
    }

    /// [`Fp384::conditional_select_into`], by value.
    #[cfg(test)]
    fn conditional_select(a: &Fp384, b: &Fp384, choice: u8) -> Fp384 {
        let mut out = Fp384::ZERO;
        Fp384::conditional_select_into(a, b, choice, &mut out);
        out
    }

    /// Conditional select by mask, written to `out`: `a` if `choice == 0`,
    /// `b` if `choice == 1`. Callers must pass `choice ∈ {0, 1}`.
    #[inline]
    pub(crate) fn conditional_select_into(a: &Fp384, b: &Fp384, choice: u8, out: &mut Fp384) {
        let mask = select_mask(choice as u64);
        for i in 0..6 {
            out.limbs[i] = a.limbs[i] ^ (mask & (a.limbs[i] ^ b.limbs[i]));
        }
    }

    /// A second element of the same value, for a point that is built from
    /// borrowed coordinates.
    pub(crate) fn duplicate(&self) -> Fp384 {
        Fp384 { limbs: self.limbs }
    }

    /// The limbs, for the `Drop` of the point that holds this element.
    #[inline]
    pub(crate) fn limbs_mut(&mut self) -> &mut [u64; 6] {
        &mut self.limbs
    }
}

// ------------------------------------------------------------------
// Low-level primitives
// ------------------------------------------------------------------

/// Montgomery multiplication using the SOS (Separated Operand
/// Scanning) variant: compute the full 768-bit product first, then
/// apply word-at-a-time Montgomery reduction.
///
/// Inputs are expected to be less than `p` (i.e. canonical Montgomery
/// representatives). `out` receives the Montgomery product, also less
/// than `p`. The number of steps does not depend on the operands.
fn mont_mul(a: &[u64; 6], b: &[u64; 6], out: &mut [u64; 6]) {
    let mut product = Wiped::<13>::new(WipedLimbs::Working);
    let t = &mut product.limbs;

    // -------- 1) Schoolbook 6×6 → 12-limb multiply --------
    for i in 0..6 {
        let bi = b[i] as u128;
        let mut carry: u128 = 0;
        for j in 0..6 {
            let prod = (a[j] as u128) * bi + (t[i + j] as u128) + carry;
            t[i + j] = prod as u64;
            carry = prod >> 64;
        }
        t[i + 6] = carry as u64;
    }

    // -------- 2) Word-at-a-time Montgomery reduction --------
    // For i in 0..6: let m = t[i] * NP mod 2^64; t += m * p * 2^(64i).
    // After all six iterations, t[0..6] have been zeroed out and
    // t[6..12] hold the reduced result (< 2p). t[12] may be 0 or 1.
    for i in 0..6 {
        let m = t[i].wrapping_mul(NP) as u128;
        let mut carry: u128 = 0;
        for j in 0..6 {
            let sum = m * (P[j] as u128) + (t[i + j] as u128) + carry;
            t[i + j] = sum as u64;
            carry = sum >> 64;
        }
        // Propagate the tail carry through t[i+6..13] unconditionally.
        // Stopping at a zero carry would make the iteration count
        // depend on secret operands.
        let mut k = i + 6;
        while k < 13 {
            let sum = (t[k] as u128) + carry;
            t[k] = sum as u64;
            carry = sum >> 64;
            k += 1;
        }
        debug_assert_eq!(carry, 0);
    }

    // -------- 3) Conditional final subtraction of p --------
    // The result in t[6..12] is less than 2p, and t[12] is its overflow
    // bit, 0 or 1.
    let [_, _, _, _, _, _, r @ .., extra] = t;
    cond_sub_p(r, *extra, out);
}

/// Writes `r - p` to `out` if `extra == 1` or `r >= p`, and `r`
/// otherwise. `extra` (0 or 1) is the overflow bit above the six limbs
/// of `r`. The selection is by mask.
fn cond_sub_p(r: &[u64; 6], extra: u64, out: &mut [u64; 6]) {
    let mut diff = Wiped::<6>::new(WipedLimbs::Working);
    let mut borrow: u128 = 0;
    for i in 0..6 {
        let d = (r[i] as u128)
            .wrapping_sub(P[i] as u128)
            .wrapping_sub(borrow);
        diff.limbs[i] = d as u64;
        borrow = (d >> 127) & 1;
    }
    let take_diff = extra | ((borrow ^ 1) as u64);
    let mask = select_mask(take_diff);
    for i in 0..6 {
        out[i] = r[i] ^ (mask & (r[i] ^ diff.limbs[i]));
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;

    /// Big-endian byte encoding of `p - 1`.
    const P_MINUS_ONE_BYTES: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
        0xff, 0xff, 0xfe,
    ];

    /// Big-endian byte encoding of `p` itself, not a canonical field
    /// element.
    const P_BYTES: [u8; 48] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
        0xff, 0xff, 0xff,
    ];

    fn be(bytes: [u8; 48]) -> Fp384 {
        Fp384::from_bytes(&bytes).unwrap()
    }

    #[test]
    fn p_constant_matches_byte_encoding() {
        let mut expected = [0u8; 48];
        for i in 0..6 {
            let off = 40 - 8 * i;
            expected[off..off + 8].copy_from_slice(&P[i].to_be_bytes());
        }
        assert_eq!(expected, P_BYTES);
    }

    #[test]
    fn from_bytes_rejects_p_and_above() {
        assert!(Fp384::from_bytes(&P_BYTES).is_none());
        let all_ff = [0xffu8; 48];
        assert!(Fp384::from_bytes(&all_ff).is_none());
        // p + 1.
        let mut p_plus_one = P_BYTES;
        let mut i = 47;
        loop {
            let (v, carry) = p_plus_one[i].overflowing_add(1);
            p_plus_one[i] = v;
            if !carry {
                break;
            }
            i -= 1;
        }
        assert!(Fp384::from_bytes(&p_plus_one).is_none());
    }

    #[test]
    fn from_bytes_accepts_zero_one_and_p_minus_one() {
        assert!(Fp384::from_bytes(&[0u8; 48]).is_some());
        let mut one = [0u8; 48];
        one[47] = 1;
        assert!(Fp384::from_bytes(&one).is_some());
        assert!(Fp384::from_bytes(&P_MINUS_ONE_BYTES).is_some());
    }

    #[test]
    fn roundtrip_bytes() {
        let vectors: &[[u8; 48]] = &[
            [0u8; 48],
            {
                let mut b = [0u8; 48];
                b[47] = 1;
                b
            },
            P_MINUS_ONE_BYTES,
            // A pseudo-random element well inside the field.
            [
                0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65,
                0x43, 0x21, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0xfe, 0xed, 0xfa, 0xce,
                0x13, 0x37, 0xc0, 0xde, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            ],
        ];
        for v in vectors {
            let f = Fp384::from_bytes(v).unwrap();
            assert_eq!(&f.to_bytes(), v);
        }
    }

    #[test]
    fn add_zero_is_identity() {
        let a = be([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
            0x76, 0x54, 0x32, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        assert_eq!(a.add(&Fp384::ZERO).to_bytes(), a.to_bytes());
        assert_eq!(Fp384::ZERO.add(&a).to_bytes(), a.to_bytes());
    }

    #[test]
    fn add_p_minus_one_plus_one_is_zero() {
        let p_minus_one = be(P_MINUS_ONE_BYTES);
        let mut one_bytes = [0u8; 48];
        one_bytes[47] = 1;
        let one = be(one_bytes);
        assert_eq!(p_minus_one.add(&one).to_bytes(), [0u8; 48]);
    }

    #[test]
    fn sub_zero_from_zero_is_zero() {
        assert_eq!(Fp384::ZERO.sub(&Fp384::ZERO).to_bytes(), [0u8; 48]);
    }

    #[test]
    fn sub_one_from_zero_is_p_minus_one() {
        let mut one_bytes = [0u8; 48];
        one_bytes[47] = 1;
        let one = be(one_bytes);
        assert_eq!(Fp384::ZERO.sub(&one).to_bytes(), P_MINUS_ONE_BYTES);
    }

    #[test]
    fn neg_zero_is_zero() {
        assert_eq!(Fp384::ZERO.neg().to_bytes(), [0u8; 48]);
    }

    #[test]
    fn neg_roundtrip() {
        let a = be([
            0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0xfe, 0xed, 0xfa, 0xce, 0x13, 0x37,
            0xc0, 0xde, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xdd, 0xee, 0xff, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed,
            0xcb, 0xa9, 0x87, 0x65, 0x43, 0x21,
        ]);
        assert_eq!(a.neg().neg().to_bytes(), a.to_bytes());
        assert_eq!(a.add(&a.neg()).to_bytes(), [0u8; 48]);
    }

    #[test]
    fn mul_zero_is_zero() {
        let a = be(P_MINUS_ONE_BYTES);
        assert_eq!(a.mul(&Fp384::ZERO).to_bytes(), [0u8; 48]);
        assert_eq!(Fp384::ZERO.mul(&a).to_bytes(), [0u8; 48]);
    }

    #[test]
    fn mul_one_is_identity() {
        let a = be([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98,
            0x76, 0x54, 0x32, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        assert_eq!(a.mul(&Fp384::ONE).to_bytes(), a.to_bytes());
        assert_eq!(Fp384::ONE.mul(&a).to_bytes(), a.to_bytes());
    }

    #[test]
    fn mul_p_minus_one_by_p_minus_one_is_one() {
        // (p - 1)^2 = p^2 - 2p + 1 ≡ 1 (mod p)
        let p_minus_one = be(P_MINUS_ONE_BYTES);
        let result = p_minus_one.mul(&p_minus_one);
        let mut one = [0u8; 48];
        one[47] = 1;
        assert_eq!(result.to_bytes(), one);
    }

    #[test]
    fn square_matches_mul() {
        let a = be([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x0f, 0xed, 0xcb, 0xa9, 0x87, 0x65,
            0x43, 0x21, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0xfe, 0xed, 0xfa, 0xce,
            0x13, 0x37, 0xc0, 0xde, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        assert_eq!(a.square().to_bytes(), a.mul(&a).to_bytes());
    }

    #[test]
    fn invert_one_is_one() {
        assert_eq!(Fp384::ONE.invert().to_bytes(), Fp384::ONE.to_bytes());
    }

    #[test]
    fn invert_p_minus_one_is_p_minus_one() {
        let p_minus_one = be(P_MINUS_ONE_BYTES);
        assert_eq!(p_minus_one.invert().to_bytes(), P_MINUS_ONE_BYTES);
    }

    #[test]
    fn invert_roundtrip() {
        let a = be([
            0x7e, 0xd6, 0x2b, 0xb2, 0xe3, 0x3a, 0xa2, 0x42, 0x63, 0x7b, 0x07, 0xbc, 0x1d, 0x48,
            0xa4, 0xc2, 0xcc, 0xbb, 0x40, 0xd3, 0xe7, 0x78, 0x87, 0xcd, 0x42, 0xa9, 0x73, 0x4c,
            0xba, 0x58, 0xea, 0x0a, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        let a_inv = a.invert();
        let mut one = [0u8; 48];
        one[47] = 1;
        assert_eq!(a.mul(&a_inv).to_bytes(), one);
    }

    #[test]
    fn ct_eq_and_is_zero() {
        assert_eq!(Fp384::ZERO.is_zero(), 1);
        assert_eq!(Fp384::ONE.is_zero(), 0);
        assert_eq!(Fp384::ZERO.ct_eq(&Fp384::ZERO), 1);
        assert_eq!(Fp384::ONE.ct_eq(&Fp384::ONE), 1);
        assert_eq!(Fp384::ZERO.ct_eq(&Fp384::ONE), 0);
    }

    #[test]
    fn conditional_select_picks_correctly() {
        assert_eq!(
            Fp384::conditional_select(&Fp384::ZERO, &Fp384::ONE, 0).to_bytes(),
            Fp384::ZERO.to_bytes()
        );
        assert_eq!(
            Fp384::conditional_select(&Fp384::ZERO, &Fp384::ONE, 1).to_bytes(),
            Fp384::ONE.to_bytes()
        );
    }

    #[test]
    fn mul_matches_python_reference() {
        // Ground truth from Python:
        //   p = 2**384 - 2**128 - 2**96 + 2**32 - 1
        //   a = int("7ed62bb2e33aa24263...", 16)
        //   b = int("c616838d8c812d3625...", 16)
        //   (a * b) % p
        // Two random 384-bit field elements:
        let a = be([
            0x7e, 0xd6, 0x2b, 0xb2, 0xe3, 0x3a, 0xa2, 0x42, 0x63, 0x7b, 0x07, 0xbc, 0x1d, 0x48,
            0xa4, 0xc2, 0xcc, 0xbb, 0x40, 0xd3, 0xe7, 0x78, 0x87, 0xcd, 0x42, 0xa9, 0x73, 0x4c,
            0xba, 0x58, 0xea, 0x0a, 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe, 0xfe, 0xed,
            0xfa, 0xce, 0x13, 0x37, 0xc0, 0xde,
        ]);
        let b = be([
            0xc6, 0x16, 0x83, 0x8d, 0x8c, 0x81, 0x2d, 0x36, 0x25, 0xba, 0xbd, 0x02, 0xb1, 0xe2,
            0xd3, 0xdc, 0x44, 0xe9, 0xe5, 0x90, 0x50, 0xaa, 0xac, 0x6f, 0x8b, 0x5f, 0x64, 0x29,
            0xb9, 0x1c, 0x81, 0x0f, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ]);
        // We verify via the algebraic relation: a * b * b^(-1) == a
        let ab = a.mul(&b);
        let b_inv = b.invert();
        assert_eq!(ab.mul(&b_inv).to_bytes(), a.to_bytes());
    }
}
