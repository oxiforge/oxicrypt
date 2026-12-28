//! Points on NIST P-384 in Jacobian coordinates.
//!
//! P-384 is the short-Weierstrass curve
//!
//! ```text
//! y^2 = x^3 + a·x + b   (mod p)
//! ```
//!
//! with `a = -3 mod p` and `b` the 384-bit constant from SP 800-186.
//! Doubling uses the `a = -3` formulas `dbl-2001-b`, and mixed addition the
//! formulas `madd-2007-bl`, of the Explicit-Formulas Database (EFD).
//!
//! A point is stored as three [`Fp384`] coordinates `(X, Y, Z)`. The
//! affine representative is `(X · Z^-2, Y · Z^-3)`. The point at
//! infinity is `Z = 0`.
//!
//! # Secret scalars
//!
//! [`Point384::mul`] and [`Point384::mul_into`] are the only operations
//! here that take a secret scalar. They double and add for every bit and
//! select by mask: the source has no branch or index on the scalar, and
//! `select_mask` keeps the compiler from making one of the mask, as far as
//! `black_box` does. That the compiled code has none is unproven: no test
//! reads it. The `ecdsa_p384_scalar_mul` and `ecdh_p384_cdh` targets of
//! `tools/ct-validation` time it. The other operations may branch on their
//! operands, as each states.
//!
//! # Zeroization
//!
//! A [`Point384`] zeroizes its coordinates on drop, and the multiplication
//! its copy of the scalar; `arithmetic_types_wipe_on_drop` and
//! `scalar_copy_of_a_multiplication_is_wiped` of the `wipe` module count
//! both. A result returned by value can leave a copy in the stack frame of
//! the call, which nothing zeroizes: [`Point384::mul_into`] and
//! [`Point384::to_affine_into`], for secrets, write it where it stays.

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

use core::mem::ManuallyDrop;

use crate::in_place::in_place;
use crate::p384_field::Fp384;
use crate::p384_scalar::{N, Scalar384};
use crate::signed_digits::signed_digits;
use crate::wipe::{Wiped, WipedLimbs, wipe};

/// The curve constant `b` for P-384, big-endian SEC1 encoding. Pinned
/// from SP 800-186.
pub(crate) const B_BYTES: [u8; 48] = [
    0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
    0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
    0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef,
];

/// Generator `G.x` for P-384, big-endian SEC1 encoding.
const G_X_BYTES: [u8; 48] = [
    0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
    0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
    0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7,
];

/// Generator `G.y` for P-384, big-endian SEC1 encoding.
const G_Y_BYTES: [u8; 48] = [
    0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
    0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
    0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f,
];

/// A point on P-384 in Jacobian coordinates.
///
/// The limbs of the three coordinates are zeroized on drop, `Debug` prints
/// the type name alone, and the type is neither `Copy` nor `Clone`, which
/// `assert_not_implemented` of the `wipe` module proves. The type is
/// private to this crate, which is what this block shows:
///
/// ```compile_fail,E0603
/// fn needs_clone<T: Clone>(_: &T) {}
/// needs_clone(&oxicrypt_ecdsa::p384_point::Point384::generator());
/// ```
pub(crate) struct Point384 {
    // `ManuallyDrop`, so that the point's own `Drop` wipes each coordinate
    // once and the coordinate's does not wipe it again.
    x: ManuallyDrop<Fp384>,
    y: ManuallyDrop<Fp384>,
    z: ManuallyDrop<Fp384>,
}

impl Drop for Point384 {
    #[inline]
    fn drop(&mut self) {
        for coordinate in [&mut self.x, &mut self.y, &mut self.z] {
            wipe(WipedLimbs::Point384, coordinate.limbs_mut());
        }
    }
}

impl core::fmt::Debug for Point384 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Point384")
    }
}

impl Point384 {
    /// The point `(x, y, z)`.
    #[inline]
    const fn new(x: Fp384, y: Fp384, z: Fp384) -> Point384 {
        Point384 {
            x: ManuallyDrop::new(x),
            y: ManuallyDrop::new(y),
            z: ManuallyDrop::new(z),
        }
    }

    /// The point at infinity, `Z = 0`, with `X = Y = 1`.
    pub(crate) const fn identity() -> Point384 {
        Point384::new(Fp384::ONE, Fp384::ONE, Fp384::ZERO)
    }

    /// The generator `G`, decoded from its SEC1 byte constants. Both are
    /// less than `p`, so the fallback to `Fp384::ZERO` is not reached.
    pub(crate) fn generator() -> Point384 {
        let x = Fp384::from_bytes(&G_X_BYTES).unwrap_or(Fp384::ZERO);
        let y = Fp384::from_bytes(&G_Y_BYTES).unwrap_or(Fp384::ZERO);
        Point384::new(x, y, Fp384::ONE)
    }

    /// Test for the point at infinity, without a branch. Returns `1` if
    /// `self` is the identity, `0` otherwise.
    pub(crate) fn is_identity(&self) -> u8 {
        self.z.is_zero()
    }

    /// Convert to affine coordinates `(x, y)` via a single field
    /// inversion. Returns `None` if `self` is the identity, and returns
    /// early then, so the time tells whether the point is the identity.
    ///
    /// For public coordinates; [`Point384::to_affine_into`] is for secret
    /// ones.
    pub(crate) fn to_affine(&self) -> Option<(Fp384, Fp384)> {
        let mut out = Some((Fp384::ZERO, Fp384::ZERO));
        let (x, y) = out.as_mut()?;
        self.to_affine_into(x, y)?;
        out
    }

    /// [`Point384::to_affine`], written to `x` and `y`, which the identity
    /// leaves as they were.
    #[must_use]
    pub(crate) fn to_affine_into(&self, x: &mut Fp384, y: &mut Fp384) -> Option<()> {
        if self.is_identity() == 1 {
            return None;
        }
        let mut zinv = Fp384::ZERO;
        self.z.invert_into(&mut zinv);
        in_place! { Fp384:
            zinv2 = zinv * zinv;
            zinv3 = zinv2 * zinv;
        }
        self.x.mul_into(&zinv2, x);
        self.y.mul_into(&zinv3, y);
        Some(())
    }

    /// Jacobian doubling with the `a = -3` optimization (EFD
    /// `dbl-2001-b`).
    pub(crate) fn double(&self) -> Point384 {
        let mut out = Point384::identity();
        self.double_into(&mut out);
        out
    }

    /// [`Point384::double`], written to `out`.
    fn double_into(&self, out: &mut Point384) {
        let Point384 { x, y, z } = self;
        in_place! { Fp384:
            delta = z * z;
            gamma = y * y;
            beta = x * gamma;

            t0 = x - delta;
            t1 = x + delta;
            t2 = t0 * t1;
            two_t2 = t2 + t2;
            alpha = two_t2 + t2;

            alpha2 = alpha * alpha;
            two_beta = beta + beta;
            four_beta = two_beta + two_beta;
            eight_beta = four_beta + four_beta;

            yz = y + z;
            yz2 = yz * yz;
            yz2_less_gamma = yz2 - gamma;
        }
        alpha2.sub_into(&eight_beta, &mut out.x);
        yz2_less_gamma.sub_into(&delta, &mut out.z);

        let x3 = &out.x;
        in_place! { Fp384:
            gamma2 = gamma * gamma;
            two_gamma2 = gamma2 + gamma2;
            four_gamma2 = two_gamma2 + two_gamma2;
            eight_gamma2 = four_gamma2 + four_gamma2;
            four_beta_less_x3 = four_beta - x3;
            product = alpha * four_beta_less_x3;
        }
        product.sub_into(&eight_gamma2, &mut out.y);
    }

    /// Jacobian mixed addition `self + other` where `other` is in
    /// affine form (`Z2 = 1`): the EFD `madd-2007-bl` formulas, with
    /// `double` for equal points, the identity for a point and its
    /// negation, and `other` when `self` is the identity.
    ///
    /// It branches on those cases, so it is for public operands. A secret
    /// scalar goes through [`Point384::mul`], which does not call it.
    pub(crate) fn add_mixed(&self, other_x: &Fp384, other_y: &Fp384) -> Point384 {
        if self.is_identity() == 1 {
            return Point384::new(other_x.duplicate(), other_y.duplicate(), Fp384::ONE);
        }

        let z1z1 = self.z.square();
        let u2 = other_x.mul(&z1z1);
        let s2 = other_y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let r_raw = s2.sub(&self.y);

        if h.is_zero() == 1 {
            if r_raw.is_zero() == 1 {
                return self.double();
            }
            return Point384::identity();
        }

        let hh = h.square();
        let i = {
            let two = hh.add(&hh);
            two.add(&two)
        };
        let j = h.mul(&i);
        let r = r_raw.add(&r_raw);
        let v = self.x.mul(&i);

        let x3 = {
            let r2 = r.square();
            let two_v = v.add(&v);
            r2.sub(&j).sub(&two_v)
        };
        let y3 = {
            let v_minus_x3 = v.sub(&x3);
            let rvx = r.mul(&v_minus_x3);
            let two_y1_j = {
                let y1j = self.y.mul(&j);
                y1j.add(&y1j)
            };
            rvx.sub(&two_y1_j)
        };
        let z3 = {
            let z1_plus_h = self.z.add(&h);
            z1_plus_h.square().sub(&z1z1).sub(&hh)
        };

        Point384::new(x3, y3, z3)
    }

    /// Jacobian mixed addition for the ladder of [`Point384::mul`], written
    /// to `out`, without a branch on the identity.
    /// `Point::add_mixed_ct` of [`crate::p256_point`] gives the reason,
    /// and the one case in which the result is wrong.
    fn add_mixed_ct(&self, other_x: &Fp384, other_y: &Fp384, out: &mut Point384) {
        let Point384 { x, y, z } = self;
        in_place! { Fp384:
            z1z1 = z * z;
            u2 = other_x * z1z1;
            y2_z1 = other_y * z;
            s2 = y2_z1 * z1z1;
            h = u2 - x;
            r_raw = s2 - y;

            hh = h * h;
            two_hh = hh + hh;
            i = two_hh + two_hh;
            j = h * i;
            r = r_raw + r_raw;
            v = x * i;

            r2 = r * r;
            r2_less_j = r2 - j;
            two_v = v + v;
            x3 = r2_less_j - two_v;

            v_less_x3 = v - x3;
            r_v_less_x3 = r * v_less_x3;
            y1_j = y * j;
            two_y1_j = y1_j + y1_j;
            y3 = r_v_less_x3 - two_y1_j;

            z1_plus_h = z + h;
            square = z1_plus_h * z1_plus_h;
            square_less_z1z1 = square - z1z1;
            z3 = square_less_z1z1 - hh;
        }

        // `(other_x, other_y, 1)` when `self` is the identity.
        let identity = self.is_identity();
        Fp384::conditional_select_into(&x3, other_x, identity, &mut out.x);
        Fp384::conditional_select_into(&y3, other_y, identity, &mut out.y);
        Fp384::conditional_select_into(&z3, &Fp384::ONE, identity, &mut out.z);
    }

    /// Scalar multiplication `[k] self`, the left-to-right binary ladder.
    ///
    /// Each of the 384 iterations doubles the accumulator, adds `self` to
    /// it with `add_mixed_ct`, and selects between the two by mask on
    /// the scalar bit, so the sequence of operations does not depend on `k`.
    ///
    /// `self` must be public: it is converted to affine form first, and an
    /// identity returns early.
    ///
    /// For a public result; [`Point384::mul_into`] is for a secret one.
    pub(crate) fn mul(&self, k: &Scalar384) -> Point384 {
        let mut out = Point384::identity();
        self.mul_into(k, &mut out);
        out
    }

    /// [`Point384::mul`], written to `out`, whatever `out` held. An identity
    /// `self` gives the identity.
    pub(crate) fn mul_into(&self, k: &Scalar384, out: &mut Point384) {
        *out = Point384::identity();
        let Some((ax, ay)) = self.to_affine() else {
            return;
        };

        let mut canonical = Wiped::new(WipedLimbs::Canonical);
        k.write_canonical(&mut canonical);

        // The accumulator is in `out`.
        let mut doubled = Point384::identity();
        let mut sum = Point384::identity();
        for limb in canonical.limbs.iter().rev() {
            for bit_idx in (0..64).rev() {
                out.double_into(&mut doubled);
                let bit = ((limb >> bit_idx) & 1) as u8;
                doubled.add_mixed_ct(&ax, &ay, &mut sum);
                Point384::conditional_select_into(&doubled, &sum, bit, out);
            }
        }
    }

    /// Conditional select by mask on three coordinates, written to `out`:
    /// `a` if `choice == 0`, `b` if `choice == 1`. Callers must pass
    /// `choice ∈ {0, 1}`.
    #[inline]
    fn conditional_select_into(a: &Point384, b: &Point384, choice: u8, out: &mut Point384) {
        Fp384::conditional_select_into(&a.x, &b.x, choice, &mut out.x);
        Fp384::conditional_select_into(&a.y, &b.y, choice, &mut out.y);
        Fp384::conditional_select_into(&a.z, &b.z, choice, &mut out.z);
    }

    /// `multiplier · (x, y)` for a public multiplier and a public point on
    /// the curve: it branches on both. It doubles for each signed digit of
    /// the multiplier, and adds `(x, y)` for a 1 and `(x, -y)` for a −1.
    /// [`Point384::add_mixed`] handles every sum it can meet.
    fn mul_public(x: &Fp384, y: &Fp384, multiplier: &[u64; 6]) -> Point384 {
        let minus_y = y.neg();
        let mut acc = Point384::identity();
        for digit in signed_digits(*multiplier) {
            acc = acc.double();
            match digit {
                1 => acc = acc.add_mixed(x, y),
                -1 => acc = acc.add_mixed(x, &minus_y),
                _ => {}
            }
        }
        acc
    }

    /// `n · (x, y)` for a public point on the curve, with `n` the group
    /// order.
    fn mul_by_order(x: &Fp384, y: &Fp384) -> Point384 {
        #[cfg(test)]
        let order = crate::seam::order_check::multiplier(N);
        #[cfg(not(test))]
        let order = N;
        Self::mul_public(x, y, &order)
    }

    /// The P-384 curve constant `b`. `B_BYTES` is less than `p`, so the
    /// fallback to `Fp384::ZERO` is not reached.
    fn b_constant() -> Fp384 {
        Fp384::from_bytes(&B_BYTES).unwrap_or(Fp384::ZERO)
    }

    /// On-curve check for an affine point `(x, y)`. Returns `1` iff
    /// `y^2 ≡ x^3 - 3·x + b (mod p)`, `0` otherwise.
    ///
    /// It is step 3 of the public-key validation of SP 800-56Ar3
    /// §5.6.2.3.3, whose inputs are public.
    pub(crate) fn is_on_curve_affine(x: &Fp384, y: &Fp384) -> u8 {
        let lhs = y.square();
        let x2 = x.square();
        let three = Fp384::ONE.add(&Fp384::ONE).add(&Fp384::ONE);
        let x2_minus_3 = x2.sub(&three);
        let x_cubed_minus_3x = x.mul(&x2_minus_3);
        let rhs = x_cubed_minus_3x.add(&Self::b_constant());
        lhs.ct_eq(&rhs)
    }

    /// Decode an uncompressed SEC1 public key `0x04 || X || Y` with the
    /// full public-key validation of SP 800-56Ar3 §5.6.2.3.3, whose four
    /// steps run in this order and stop at the first failure:
    ///
    ///   1. `Q` is not the identity: the first byte is `0x04`, and the
    ///      coordinates are not both zero.
    ///   2. `x_Q` and `y_Q` are in `[0, p-1]`.
    ///   3. `y^2 ≡ x^3 - 3·x + b (mod p)`.
    ///   4. `n·Q`, computed, is the identity.
    ///
    /// Returns the decoded [`Point384`] with `Z = 1`, or `None` when a
    /// step fails.
    pub(crate) fn from_sec1_uncompressed_validated(pk_bytes: &[u8; 97]) -> Option<Point384> {
        Self::decode_validated(pk_bytes)
    }

    /// Body of [`Point384::from_sec1_uncompressed_validated`], for an
    /// encoding of any length. One of another length, such as the one-byte
    /// identity or a compressed point, is refused.
    fn decode_validated(encoding: &[u8]) -> Option<Point384> {
        #[cfg(test)]
        crate::seam::order_check::begin(1);
        let [0x04, coordinates @ ..] = encoding else {
            return None;
        };
        let (x_bytes, y_bytes) = coordinates.split_first_chunk::<48>()?;
        let y_bytes: &[u8; 48] = y_bytes.try_into().ok()?;
        if coordinates.iter().all(|&byte| byte == 0) {
            return None;
        }
        #[cfg(test)]
        crate::seam::order_check::begin(2);
        let x = Fp384::from_bytes(x_bytes)?;
        let y = Fp384::from_bytes(y_bytes)?;
        #[cfg(test)]
        crate::seam::order_check::begin(3);
        if Self::is_on_curve_affine(&x, &y) != 1 {
            return None;
        }
        #[cfg(test)]
        crate::seam::order_check::begin(4);
        if Self::mul_by_order(&x, &y).is_identity() != 1 {
            return None;
        }
        Some(Point384::new(x, y, Fp384::ONE))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::seam::order_check;

    fn fp(bytes: [u8; 48]) -> Fp384 {
        Fp384::from_bytes(&bytes).unwrap()
    }

    fn sc(bytes: [u8; 48]) -> Scalar384 {
        Scalar384::from_bytes(&bytes).unwrap()
    }

    fn small(k: u64) -> Scalar384 {
        let mut b = [0u8; 48];
        b[40..48].copy_from_slice(&k.to_be_bytes());
        Scalar384::from_bytes(&b).unwrap()
    }

    const G1_X: [u8; 48] = G_X_BYTES;
    const G1_Y: [u8; 48] = G_Y_BYTES;

    const G2_X: [u8; 48] = [
        0x08, 0xd9, 0x99, 0x05, 0x7b, 0xa3, 0xd2, 0xd9, 0x69, 0x26, 0x00, 0x45, 0xc5, 0x5b, 0x97,
        0xf0, 0x89, 0x02, 0x59, 0x59, 0xa6, 0xf4, 0x34, 0xd6, 0x51, 0xd2, 0x07, 0xd1, 0x9f, 0xb9,
        0x6e, 0x9e, 0x4f, 0xe0, 0xe8, 0x6e, 0xbe, 0x0e, 0x64, 0xf8, 0x5b, 0x96, 0xa9, 0xc7, 0x52,
        0x95, 0xdf, 0x61,
    ];
    const G2_Y: [u8; 48] = [
        0x8e, 0x80, 0xf1, 0xfa, 0x5b, 0x1b, 0x3c, 0xed, 0xb7, 0xbf, 0xe8, 0xdf, 0xfd, 0x6d, 0xba,
        0x74, 0xb2, 0x75, 0xd8, 0x75, 0xbc, 0x6c, 0xc4, 0x3e, 0x90, 0x4e, 0x50, 0x5f, 0x25, 0x6a,
        0xb4, 0x25, 0x5f, 0xfd, 0x43, 0xe9, 0x4d, 0x39, 0xe2, 0x2d, 0x61, 0x50, 0x1e, 0x70, 0x0a,
        0x94, 0x0e, 0x80,
    ];

    const G3_X: [u8; 48] = [
        0x07, 0x7a, 0x41, 0xd4, 0x60, 0x6f, 0xfa, 0x14, 0x64, 0x79, 0x3c, 0x7e, 0x5f, 0xdc, 0x7d,
        0x98, 0xcb, 0x9d, 0x39, 0x10, 0x20, 0x2d, 0xcd, 0x06, 0xbe, 0xa4, 0xf2, 0x40, 0xd3, 0x56,
        0x6d, 0xa6, 0xb4, 0x08, 0xbb, 0xae, 0x50, 0x26, 0x58, 0x0d, 0x02, 0xd7, 0xe5, 0xc7, 0x05,
        0x00, 0xc8, 0x31,
    ];
    const G3_Y: [u8; 48] = [
        0xc9, 0x95, 0xf7, 0xca, 0x0b, 0x0c, 0x42, 0x83, 0x7d, 0x0b, 0xbe, 0x96, 0x02, 0xa9, 0xfc,
        0x99, 0x85, 0x20, 0xb4, 0x1c, 0x85, 0x11, 0x5a, 0xa5, 0xf7, 0x68, 0x4c, 0x0e, 0xdc, 0x11,
        0x1e, 0xac, 0xc2, 0x4a, 0xbd, 0x6b, 0xe4, 0xb5, 0xd2, 0x98, 0xb6, 0x5f, 0x28, 0x60, 0x0a,
        0x2f, 0x1d, 0xf1,
    ];

    const G4_X: [u8; 48] = [
        0x13, 0x82, 0x51, 0xcd, 0x52, 0xac, 0x92, 0x98, 0xc1, 0xc8, 0xaa, 0xd9, 0x77, 0x32, 0x1d,
        0xeb, 0x97, 0xe7, 0x09, 0xbd, 0x0b, 0x4c, 0xa0, 0xac, 0xa5, 0x5d, 0xc8, 0xad, 0x51, 0xdc,
        0xfc, 0x9d, 0x15, 0x89, 0xa1, 0x59, 0x7e, 0x3a, 0x51, 0x20, 0xe1, 0xef, 0xd6, 0x31, 0xc6,
        0x3e, 0x18, 0x35,
    ];
    const G4_Y: [u8; 48] = [
        0xca, 0xca, 0xe2, 0x98, 0x69, 0xa6, 0x2e, 0x16, 0x31, 0xe8, 0xa2, 0x81, 0x81, 0xab, 0x56,
        0x61, 0x6d, 0xc4, 0x5d, 0x91, 0x8a, 0xbc, 0x09, 0xf3, 0xab, 0x0e, 0x63, 0xcf, 0x79, 0x2a,
        0xa4, 0xdc, 0xed, 0x73, 0x87, 0xbe, 0x37, 0xbb, 0xa5, 0x69, 0x54, 0x9f, 0x1c, 0x02, 0xb2,
        0x70, 0xed, 0x67,
    ];

    const G5_X: [u8; 48] = [
        0x11, 0xde, 0x24, 0xa2, 0xc2, 0x51, 0xc7, 0x77, 0x57, 0x3c, 0xac, 0x5e, 0xa0, 0x25, 0xe4,
        0x67, 0xf2, 0x08, 0xe5, 0x1d, 0xbf, 0xf9, 0x8f, 0xc5, 0x4f, 0x66, 0x61, 0xcb, 0xe5, 0x65,
        0x83, 0xb0, 0x37, 0x88, 0x2f, 0x4a, 0x1c, 0xa2, 0x97, 0xe6, 0x0a, 0xbc, 0xdb, 0xc3, 0x83,
        0x6d, 0x84, 0xbc,
    ];
    const G5_Y: [u8; 48] = [
        0x8f, 0xa6, 0x96, 0xc7, 0x74, 0x40, 0xf9, 0x2d, 0x0f, 0x58, 0x37, 0xe9, 0x0a, 0x00, 0xe7,
        0xc5, 0x28, 0x4b, 0x44, 0x77, 0x54, 0xd5, 0xde, 0xe8, 0x8c, 0x98, 0x65, 0x33, 0xb6, 0x90,
        0x1a, 0xeb, 0x31, 0x77, 0x68, 0x6d, 0x0a, 0xe8, 0xfb, 0x33, 0x18, 0x44, 0x14, 0xab, 0xe6,
        0xc1, 0x71, 0x3a,
    ];

    const G10_X: [u8; 48] = [
        0xa6, 0x69, 0xc5, 0x56, 0x3b, 0xd6, 0x7e, 0xec, 0x67, 0x8d, 0x29, 0xd6, 0xef, 0x4f, 0xde,
        0x86, 0x4f, 0x37, 0x2d, 0x90, 0xb7, 0x9b, 0x9e, 0x88, 0x93, 0x1d, 0x5c, 0x29, 0x29, 0x12,
        0x38, 0xcc, 0xed, 0x8e, 0x85, 0xab, 0x50, 0x7b, 0xf9, 0x1a, 0xa9, 0xcb, 0x2d, 0x13, 0x18,
        0x66, 0x58, 0xfb,
    ];
    const G10_Y: [u8; 48] = [
        0xa9, 0x88, 0xb7, 0x2a, 0xe7, 0xc1, 0x27, 0x9f, 0x22, 0xd9, 0x08, 0x3d, 0xb5, 0xf0, 0xec,
        0xdd, 0xf7, 0x01, 0x19, 0x55, 0x0c, 0x18, 0x3c, 0x31, 0xc5, 0x02, 0xdf, 0x78, 0xc3, 0xb7,
        0x05, 0xa8, 0x29, 0x6d, 0x81, 0x95, 0x24, 0x82, 0x88, 0xd9, 0x97, 0x78, 0x4f, 0x6a, 0xb7,
        0x3a, 0x21, 0xdd,
    ];

    fn assert_affine_eq(p: &Point384, x: [u8; 48], y: [u8; 48]) {
        let (ax, ay) = p.to_affine().expect("point is not identity");
        assert_eq!(ax.to_bytes(), x);
        assert_eq!(ay.to_bytes(), y);
    }

    #[test]
    fn generator_is_on_curve() {
        let gx = fp(G1_X);
        let gy = fp(G1_Y);
        assert_eq!(Point384::is_on_curve_affine(&gx, &gy), 1);
    }

    #[test]
    fn generator_double_gives_2g() {
        let two_g = Point384::generator().double();
        assert_affine_eq(&two_g, G2_X, G2_Y);
    }

    #[test]
    fn generator_double_and_add_gives_3g() {
        let g = Point384::generator();
        let two_g = g.double();
        let gx = fp(G1_X);
        let gy = fp(G1_Y);
        let three_g = two_g.add_mixed(&gx, &gy);
        assert_affine_eq(&three_g, G3_X, G3_Y);
    }

    #[test]
    fn identity_plus_g_is_g() {
        let gx = fp(G1_X);
        let gy = fp(G1_Y);
        let result = Point384::identity().add_mixed(&gx, &gy);
        assert_affine_eq(&result, G1_X, G1_Y);
    }

    #[test]
    fn add_mixed_point_to_its_negation_is_identity() {
        let g = Point384::generator();
        let gx = fp(G1_X);
        let gy_neg = fp(G1_Y).neg();
        let result = g.add_mixed(&gx, &gy_neg);
        assert_eq!(result.is_identity(), 1);
    }

    #[test]
    fn add_mixed_point_to_itself_is_double() {
        let g = Point384::generator();
        let gx = fp(G1_X);
        let gy = fp(G1_Y);
        let via_add = g.add_mixed(&gx, &gy);
        let via_double = g.double();
        let (ax1, ay1) = via_add.to_affine().unwrap();
        let (ax2, ay2) = via_double.to_affine().unwrap();
        assert_eq!(ax1.to_bytes(), ax2.to_bytes());
        assert_eq!(ay1.to_bytes(), ay2.to_bytes());
    }

    #[test]
    fn scalar_mul_by_zero_is_identity() {
        let g = Point384::generator();
        assert_eq!(g.mul(&Scalar384::ZERO).is_identity(), 1);
    }

    #[test]
    fn scalar_mul_by_one_is_point() {
        let g = Point384::generator();
        let one_g = g.mul(&Scalar384::ONE);
        assert_affine_eq(&one_g, G1_X, G1_Y);
    }

    /// `5 · g`, or `2 · g` by doubling under Miri, for the cost of a
    /// multiplication under interpretation.
    fn fresh_multiple(g: &Point384) -> Point384 {
        if cfg!(miri) {
            g.double()
        } else {
            g.mul(&small(5))
        }
    }

    #[test]
    fn results_written_to_a_used_place() {
        let g = Point384::generator();
        let mut out = fresh_multiple(&g);
        g.mul_into(&small(2), &mut out);
        assert_affine_eq(&out, G2_X, G2_Y);
        Point384::identity().mul_into(&small(2), &mut out);
        assert_eq!(out.is_identity(), 1);

        let (mut x, mut y) = (fp(G3_X), fp(G3_Y));
        assert!(
            Point384::identity()
                .to_affine_into(&mut x, &mut y)
                .is_none()
        );
        assert_eq!((x.to_bytes(), y.to_bytes()), (G3_X, G3_Y));
        assert!(g.to_affine_into(&mut x, &mut y).is_some());
        assert_eq!((x.to_bytes(), y.to_bytes()), (G1_X, G1_Y));
    }

    #[test]
    fn scalar_mul_matches_small_multiples() {
        let g = Point384::generator();
        // One multiple under Miri, for the cost of each.
        if cfg!(miri) {
            assert_affine_eq(&g.mul(&small(10)), G10_X, G10_Y);
            return;
        }
        assert_affine_eq(&g.mul(&small(1)), G1_X, G1_Y);
        assert_affine_eq(&g.mul(&small(2)), G2_X, G2_Y);
        assert_affine_eq(&g.mul(&small(3)), G3_X, G3_Y);
        assert_affine_eq(&g.mul(&small(4)), G4_X, G4_Y);
        assert_affine_eq(&g.mul(&small(5)), G5_X, G5_Y);
        assert_affine_eq(&g.mul(&small(10)), G10_X, G10_Y);
    }

    #[test]
    fn on_curve_accepts_small_multiples() {
        for (x_bytes, y_bytes) in [
            (G2_X, G2_Y),
            (G3_X, G3_Y),
            (G4_X, G4_Y),
            (G5_X, G5_Y),
            (G10_X, G10_Y),
        ] {
            let x = fp(x_bytes);
            let y = fp(y_bytes);
            assert_eq!(Point384::is_on_curve_affine(&x, &y), 1);
        }
    }

    #[test]
    fn on_curve_rejects_tampered_point() {
        let gx = fp(G1_X);
        let mut gy_bytes = G1_Y;
        gy_bytes[47] ^= 0x01;
        let gy = fp(gy_bytes);
        assert_eq!(Point384::is_on_curve_affine(&gx, &gy), 0);
    }

    #[test]
    fn validated_decoder_accepts_generator() {
        let mut pk = [0u8; 97];
        pk[0] = 0x04;
        pk[1..49].copy_from_slice(&G1_X);
        pk[49..97].copy_from_slice(&G1_Y);
        assert!(Point384::from_sec1_uncompressed_validated(&pk).is_some());
    }

    #[test]
    fn validated_decoder_rejects_off_curve() {
        let mut pk = [0u8; 97];
        pk[0] = 0x04;
        pk[1..49].copy_from_slice(&G1_X);
        let mut bad_y = G1_Y;
        bad_y[47] ^= 0x01;
        pk[49..97].copy_from_slice(&bad_y);
        assert!(Point384::from_sec1_uncompressed_validated(&pk).is_none());
    }

    #[test]
    fn mul_by_order_is_the_identity() {
        let g = Point384::generator();
        if cfg!(miri) {
            // One point by the order alone, for the cost of each.
            let (x, y) = g.to_affine().unwrap();
            assert_eq!(Point384::mul_by_order(&x, &y).is_identity(), 1);
            return;
        }
        // G, 2G, ..., 17G.
        let points: [(Fp384, Fp384); 17] =
            core::array::from_fn(|i| g.mul(&small(i as u64 + 1)).to_affine().unwrap());
        let (mut above, mut below) = (N, N);
        above[0] += 1;
        below[0] -= 1;
        for (x, y) in &points {
            assert_eq!(Point384::mul_by_order(x, y).is_identity(), 1);
            let next = Point384::mul_public(x, y, &above);
            assert_affine_eq(&next, x.to_bytes(), y.to_bytes());
            let previous = Point384::mul_public(x, y, &below);
            assert_affine_eq(&previous, x.to_bytes(), y.neg().to_bytes());
            let short = order_check::one_short(|| Point384::mul_by_order(x, y));
            assert_eq!(short.is_identity(), 0);
        }
    }

    #[test]
    fn decoder_refusals() {
        let encode = |tag: u8, x: &[u8; 48], y: &[u8; 48]| {
            let mut encoding = [tag; 97];
            encoding[1..49].copy_from_slice(x);
            encoding[49..].copy_from_slice(y);
            encoding
        };
        let compressed = |tag: u8| {
            let mut encoding = [tag; 49];
            encoding[1..].copy_from_slice(&G1_X);
            encoding
        };
        let mut p = [0u8; 48];
        for (bytes, limb) in p.chunks_exact_mut(8).zip(crate::p384_field::P.iter().rev()) {
            bytes.copy_from_slice(&limb.to_be_bytes());
        }
        let mut p_plus_one = p;
        for byte in p_plus_one.iter_mut().rev() {
            let (sum, carried) = byte.overflowing_add(1);
            *byte = sum;
            if !carried {
                break;
            }
        }
        let mut one = [0u8; 48];
        one[47] = 1;
        // `y^2 = b`, so `(0, y_of_x_0)` is on the curve, and with `x = p`
        // the range check alone refuses it. `(x_of_y_1, 1)` is on the curve
        // too, and `y = p + 1` does the same for `y`; no point has `y = 0`,
        // which would make its order 2.
        let y_of_x_0: [u8; 48] = [
            0xc3, 0x06, 0x61, 0x0f, 0xb0, 0xae, 0x5a, 0x15, 0x9c, 0xf4, 0x5c, 0x06, 0x06, 0x9f,
            0x22, 0xa6, 0xc5, 0xeb, 0x36, 0x41, 0xc6, 0x02, 0xd4, 0x2d, 0xea, 0x2c, 0x4b, 0x4f,
            0x75, 0x55, 0x07, 0x93, 0x40, 0x6d, 0x80, 0xd2, 0xb9, 0x1a, 0xd5, 0x4f, 0x90, 0x48,
            0xbd, 0x48, 0x7a, 0xf1, 0xad, 0xe1,
        ];
        let x_of_y_1: [u8; 48] = [
            0x22, 0x61, 0xb2, 0xbf, 0x60, 0x5c, 0x22, 0xf2, 0xf3, 0xae, 0xf6, 0x33, 0x87, 0x19,
            0xb2, 0xc4, 0x86, 0x38, 0x8a, 0xd5, 0x24, 0x07, 0x19, 0xa5, 0x25, 0x73, 0x15, 0x96,
            0x9e, 0xf0, 0x1b, 0xa2, 0x7f, 0x0a, 0x10, 0x4c, 0x89, 0x70, 0x47, 0x73, 0xa8, 0x1f,
            0xda, 0xbe, 0xe6, 0xab, 0x5c, 0x78,
        ];
        let mut off_curve_y = G1_Y;
        off_curve_y[47] ^= 1;
        let valid = encode(0x04, &G1_X, &G1_Y);
        let mut long = [0u8; 98];
        long[..97].copy_from_slice(&valid);

        // Each with the steps the decoder begins, as digits.
        let refused: [(&str, &[u8], u32); 16] = [
            ("empty", &[], 1),
            ("identity", &[0x00], 1),
            ("first byte alone", &[0x04], 1),
            ("first byte 0x00", &encode(0x00, &G1_X, &G1_Y), 1),
            ("first byte 0x05", &encode(0x05, &G1_X, &G1_Y), 1),
            ("hybrid", &encode(0x06, &G1_X, &G1_Y), 1),
            ("compressed, even y", &compressed(0x02), 1),
            ("compressed, odd y", &compressed(0x03), 1),
            ("one byte short", &valid[..96], 1),
            ("one byte long", &long, 1),
            ("(0, 0)", &encode(0x04, &[0; 48], &[0; 48]), 1),
            ("x = p", &encode(0x04, &p, &G1_Y), 12),
            ("y = p", &encode(0x04, &G1_X, &p), 12),
            ("x = p for 0", &encode(0x04, &p, &y_of_x_0), 12),
            ("y = p + 1 for 1", &encode(0x04, &x_of_y_1, &p_plus_one), 12),
            ("off the curve", &encode(0x04, &G1_X, &off_curve_y), 123),
        ];
        for (name, encoding, expected) in refused {
            let before = order_check::calls();
            let (point, steps) = order_check::steps(|| Point384::decode_validated(encoding));
            assert!(point.is_none(), "{name}");
            assert_eq!(steps, expected, "{name}");
            assert_eq!(order_check::calls(), before, "{name}");
        }

        // The last alone under Miri, for the cost of each.
        let left_out = if cfg!(miri) { 2 } else { 0 };
        for accepted in [
            valid,
            encode(0x04, &[0; 48], &y_of_x_0),
            encode(0x04, &x_of_y_1, &one),
        ]
        .into_iter()
        .skip(left_out)
        {
            let before = order_check::calls();
            let (point, steps) =
                order_check::steps(|| Point384::from_sec1_uncompressed_validated(&accepted));
            assert!(point.is_some());
            assert_eq!(steps, 1234);
            assert_eq!(order_check::calls(), before + 1);
        }
        // Every point of the curve has order `n`, so only another
        // multiplier shows that the decoder acts on the result.
        assert!(order_check::one_short(|| Point384::decode_validated(&valid)).is_none());
    }

    #[test]
    fn scalar_mul_by_n_minus_one_is_minus_g() {
        let n_minus_one: [u8; 48] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81,
            0xf4, 0x37, 0x2d, 0xdf, 0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec,
            0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x72,
        ];
        let r = Point384::generator().mul(&sc(n_minus_one));
        let (ax, ay) = r.to_affine().unwrap();
        assert_eq!(ax.to_bytes(), G1_X);
        let minus_gy = fp(G1_Y).neg();
        assert_eq!(ay.to_bytes(), minus_gy.to_bytes());
    }
}
