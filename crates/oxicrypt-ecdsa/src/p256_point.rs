//! Points on NIST P-256 in Jacobian coordinates.
//!
//! P-256 is the short-Weierstrass curve
//!
//! ```text
//! y^2 = x^3 + a·x + b   (mod p)
//! ```
//!
//! with `a = -3 mod p` and `b` the 256-bit constant from SP 800-186.
//! Doubling uses the `a = -3` formulas `dbl-2001-b`, and mixed addition the
//! formulas `madd-2007-bl`, of the Explicit-Formulas Database (EFD).
//!
//! A point is stored as three [`Fp`] coordinates `(X, Y, Z)`. The
//! affine representative is `(X · Z^-2, Y · Z^-3)`. The point at
//! infinity is `Z = 0`.
//!
//! # Secret scalars
//!
//! [`Point::mul`] and [`Point::mul_into`] are the only operations here
//! that take a secret scalar. They double and add for every bit and select
//! by mask: the source has no branch or index on the scalar, and
//! `select_mask` keeps the compiler from making one of the mask, as far as
//! `black_box` does. That the compiled code has none is unproven: no test
//! reads it. The `ecdsa_p256_scalar_mul` and `ecdh_p256_cdh` targets of
//! `tools/ct-validation` time it. The other operations may branch on their
//! operands, as each states.
//!
//! # Zeroization
//!
//! A [`Point`] zeroizes its coordinates on drop, and the multiplication
//! its copy of the scalar; `arithmetic_types_wipe_on_drop` and
//! `scalar_copy_of_a_multiplication_is_wiped` of the `wipe` module count
//! both. A result returned by value can leave a copy in the stack frame of
//! the call, which nothing zeroizes: [`Point::mul_into`] and
//! [`Point::to_affine_into`], for secrets, write it where it stays.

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
use crate::p256_field::Fp;
use crate::p256_scalar::{N, Scalar};
use crate::signed_digits::signed_digits;
use crate::wipe::{Wiped, WipedLimbs, wipe};

/// The curve constant `b` for P-256, big-endian SEC1 encoding. Pinned
/// from SP 800-186. Used by [`Point::is_on_curve_affine`] and
/// [`Point::from_sec1_uncompressed_validated`] to enforce membership
/// in the curve group during SP 800-56Ar3 public-key validation.
pub(crate) const B_BYTES: [u8; 32] = [
    0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
    0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b,
];

/// Generator `G.x` for P-256, big-endian SEC1 encoding.
const G_X_BYTES: [u8; 32] = [
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
];

/// Generator `G.y` for P-256, big-endian SEC1 encoding.
const G_Y_BYTES: [u8; 32] = [
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
];

/// A point on P-256 in Jacobian coordinates.
///
/// The limbs of the three coordinates are zeroized on drop, `Debug` prints
/// the type name alone, and the type is neither `Copy` nor `Clone`, which
/// `assert_not_implemented` of the `wipe` module proves. The type is
/// private to this crate, which is what this block shows:
///
/// ```compile_fail,E0603
/// fn needs_clone<T: Clone>(_: &T) {}
/// needs_clone(&oxicrypt_ecdsa::p256_point::Point::generator());
/// ```
pub(crate) struct Point {
    // `ManuallyDrop`, so that the point's own `Drop` wipes each coordinate
    // once and the coordinate's does not wipe it again.
    x: ManuallyDrop<Fp>,
    y: ManuallyDrop<Fp>,
    z: ManuallyDrop<Fp>,
}

impl Drop for Point {
    #[inline]
    fn drop(&mut self) {
        for coordinate in [&mut self.x, &mut self.y, &mut self.z] {
            wipe(WipedLimbs::Point, coordinate.limbs_mut());
        }
    }
}

impl core::fmt::Debug for Point {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Point")
    }
}

impl Point {
    /// The point `(x, y, z)`.
    #[inline]
    const fn new(x: Fp, y: Fp, z: Fp) -> Point {
        Point {
            x: ManuallyDrop::new(x),
            y: ManuallyDrop::new(y),
            z: ManuallyDrop::new(z),
        }
    }

    /// The point at infinity, `Z = 0`, with `X = Y = 1`.
    pub(crate) const fn identity() -> Point {
        Point::new(Fp::ONE, Fp::ONE, Fp::ZERO)
    }

    /// The generator `G`, decoded from its SEC1 byte constants. Both are
    /// less than `p`, so the fallback to `Fp::ZERO` is not reached.
    pub(crate) fn generator() -> Point {
        let x = Fp::from_bytes(&G_X_BYTES).unwrap_or(Fp::ZERO);
        let y = Fp::from_bytes(&G_Y_BYTES).unwrap_or(Fp::ZERO);
        Point::new(x, y, Fp::ONE)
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
    /// For public coordinates; [`Point::to_affine_into`] is for secret
    /// ones.
    pub(crate) fn to_affine(&self) -> Option<(Fp, Fp)> {
        let mut out = Some((Fp::ZERO, Fp::ZERO));
        let (x, y) = out.as_mut()?;
        self.to_affine_into(x, y)?;
        out
    }

    /// [`Point::to_affine`], written to `x` and `y`, which the identity
    /// leaves as they were.
    #[must_use]
    pub(crate) fn to_affine_into(&self, x: &mut Fp, y: &mut Fp) -> Option<()> {
        if self.is_identity() == 1 {
            return None;
        }
        let mut zinv = Fp::ZERO;
        self.z.invert_into(&mut zinv);
        in_place! { Fp:
            zinv2 = zinv * zinv;
            zinv3 = zinv2 * zinv;
        }
        self.x.mul_into(&zinv2, x);
        self.y.mul_into(&zinv3, y);
        Some(())
    }

    /// Jacobian doubling with the `a = -3` optimization (EFD
    /// `dbl-2001-b`). The double of the identity is the identity, since
    /// `Z3 = 2·Y·Z` is zero when `Z` is.
    pub(crate) fn double(&self) -> Point {
        let mut out = Point::identity();
        self.double_into(&mut out);
        out
    }

    /// [`Point::double`], written to `out`.
    fn double_into(&self, out: &mut Point) {
        //   delta = Z^2
        //   gamma = Y^2
        //   beta  = X * gamma
        //   alpha = 3 * (X - delta) * (X + delta)
        //   X3 = alpha^2 - 8*beta
        //   Z3 = (Y + Z)^2 - gamma - delta
        //   Y3 = alpha * (4*beta - X3) - 8*gamma^2
        let Point { x, y, z } = self;
        in_place! { Fp:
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
        in_place! { Fp:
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
    /// scalar goes through [`Point::mul`], which does not call it.
    pub(crate) fn add_mixed(&self, other_x: &Fp, other_y: &Fp) -> Point {
        if self.is_identity() == 1 {
            return Point::new(other_x.duplicate(), other_y.duplicate(), Fp::ONE);
        }

        //   Z1Z1 = Z1^2
        //   U2   = X2 * Z1Z1
        //   S2   = Y2 * Z1 * Z1Z1
        //   H    = U2 - X1
        //   HH   = H^2
        //   I    = 4 * HH
        //   J    = H * I
        //   r    = 2 * (S2 - Y1)
        //   V    = X1 * I
        //   X3 = r^2 - J - 2*V
        //   Y3 = r*(V - X3) - 2*Y1*J
        //   Z3 = (Z1 + H)^2 - Z1Z1 - HH
        let z1z1 = self.z.square();
        let u2 = other_x.mul(&z1z1);
        let s2 = other_y.mul(&self.z).mul(&z1z1);
        let h = u2.sub(&self.x);
        let r_raw = s2.sub(&self.y);

        // Exceptional cases: H == 0 means U2 == X1 (same affine x).
        // If r_raw is also zero, we're adding the point to itself →
        // double. Otherwise, we're adding the point to its negation →
        // identity.
        if h.is_zero() == 1 {
            if r_raw.is_zero() == 1 {
                return self.double();
            }
            return Point::identity();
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

        Point::new(x3, y3, z3)
    }

    /// Jacobian mixed addition for the ladder of [`Point::mul`], written to
    /// `out`: always computes the EFD `madd-2007-bl` formula of
    /// [`Point::add_mixed`], then selects `other` by mask when `self` is the
    /// identity. The accumulator of the ladder is the identity until the
    /// first set bit of the scalar, so a branch there, as
    /// [`Point::add_mixed`] has, would make the time depend on the scalar's
    /// leading zero bits.
    ///
    /// The result is wrong when `self` is `other`: the formula gives the
    /// identity, where [`add_mixed`](Self::add_mixed) doubles. With a scalar
    /// below `n` the ladder does not reach that: the doubled accumulator is
    /// an even multiple of the point, at most `n − 1`, and the smallest even
    /// multiple equal to the point is `n + 1`.
    fn add_mixed_ct(&self, other_x: &Fp, other_y: &Fp, out: &mut Point) {
        let Point { x, y, z } = self;
        in_place! { Fp:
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
        Fp::conditional_select_into(&x3, other_x, identity, &mut out.x);
        Fp::conditional_select_into(&y3, other_y, identity, &mut out.y);
        Fp::conditional_select_into(&z3, &Fp::ONE, identity, &mut out.z);
    }

    /// Scalar multiplication `[k] self`, the left-to-right binary ladder.
    ///
    /// Each of the 256 iterations doubles the accumulator, adds `self` to
    /// it with `add_mixed_ct`, and selects between the two by mask on
    /// the scalar bit, so the sequence of operations does not depend on `k`.
    ///
    /// `self` must be public: it is converted to affine form first, and an
    /// identity returns early.
    ///
    /// For a public result; [`Point::mul_into`] is for a secret one.
    pub(crate) fn mul(&self, k: &Scalar) -> Point {
        let mut out = Point::identity();
        self.mul_into(k, &mut out);
        out
    }

    /// [`Point::mul`], written to `out`, whatever `out` held. An identity
    /// `self` gives the identity.
    pub(crate) fn mul_into(&self, k: &Scalar, out: &mut Point) {
        *out = Point::identity();
        let Some((ax, ay)) = self.to_affine() else {
            return;
        };

        let mut canonical = Wiped::new(WipedLimbs::Canonical);
        k.write_canonical(&mut canonical);

        // The accumulator is in `out`.
        let mut doubled = Point::identity();
        let mut sum = Point::identity();
        for limb in canonical.limbs.iter().rev() {
            for bit_idx in (0..64).rev() {
                out.double_into(&mut doubled);
                let bit = ((limb >> bit_idx) & 1) as u8;
                doubled.add_mixed_ct(&ax, &ay, &mut sum);
                Point::conditional_select_into(&doubled, &sum, bit, out);
            }
        }
    }

    /// Conditional select by mask on three coordinates, written to `out`:
    /// `a` if `choice == 0`, `b` if `choice == 1`. Callers must pass
    /// `choice ∈ {0, 1}`.
    #[inline]
    fn conditional_select_into(a: &Point, b: &Point, choice: u8, out: &mut Point) {
        Fp::conditional_select_into(&a.x, &b.x, choice, &mut out.x);
        Fp::conditional_select_into(&a.y, &b.y, choice, &mut out.y);
        Fp::conditional_select_into(&a.z, &b.z, choice, &mut out.z);
    }

    /// `multiplier · (x, y)` for a public multiplier and a public point on
    /// the curve: it branches on both. It doubles for each signed digit of
    /// the multiplier, and adds `(x, y)` for a 1 and `(x, -y)` for a −1.
    /// [`Point::add_mixed`] handles every sum it can meet.
    fn mul_public(x: &Fp, y: &Fp, multiplier: &[u64; 4]) -> Point {
        let minus_y = y.neg();
        let mut acc = Point::identity();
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
    fn mul_by_order(x: &Fp, y: &Fp) -> Point {
        #[cfg(test)]
        let order = crate::seam::order_check::multiplier(N);
        #[cfg(not(test))]
        let order = N;
        Self::mul_public(x, y, &order)
    }

    /// The P-256 curve constant `b`. `B_BYTES` is less than `p`, so the
    /// fallback to `Fp::ZERO` is not reached.
    fn b_constant() -> Fp {
        Fp::from_bytes(&B_BYTES).unwrap_or(Fp::ZERO)
    }

    /// On-curve check for an affine point `(x, y)`. Returns `1` iff
    /// `y^2 ≡ x^3 - 3·x + b (mod p)`, `0` otherwise.
    ///
    /// It is step 3 of the public-key validation of SP 800-56Ar3
    /// §5.6.2.3.3, whose inputs are public.
    pub(crate) fn is_on_curve_affine(x: &Fp, y: &Fp) -> u8 {
        // lhs = y^2
        let lhs = y.square();
        // rhs = x^3 - 3x + b = x*(x^2 - 3) + b
        let x2 = x.square();
        let three = Fp::ONE.add(&Fp::ONE).add(&Fp::ONE);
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
    /// Returns the decoded [`Point`] with `Z = 1`, or `None` when a step
    /// fails.
    pub(crate) fn from_sec1_uncompressed_validated(pk_bytes: &[u8; 65]) -> Option<Point> {
        Self::decode_validated(pk_bytes)
    }

    /// Body of [`Point::from_sec1_uncompressed_validated`], for an
    /// encoding of any length. One of another length, such as the one-byte
    /// identity or a compressed point, is refused.
    fn decode_validated(encoding: &[u8]) -> Option<Point> {
        #[cfg(test)]
        crate::seam::order_check::begin(1);
        let [0x04, coordinates @ ..] = encoding else {
            return None;
        };
        let (x_bytes, y_bytes) = coordinates.split_first_chunk::<32>()?;
        let y_bytes: &[u8; 32] = y_bytes.try_into().ok()?;
        if coordinates.iter().all(|&byte| byte == 0) {
            return None;
        }
        #[cfg(test)]
        crate::seam::order_check::begin(2);
        let x = Fp::from_bytes(x_bytes)?;
        let y = Fp::from_bytes(y_bytes)?;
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
        Some(Point::new(x, y, Fp::ONE))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::seam::order_check;

    /// Helper: decode a big-endian hex-like byte array into an `Fp`.
    fn fp(bytes: [u8; 32]) -> Fp {
        Fp::from_bytes(&bytes).unwrap()
    }

    fn sc(bytes: [u8; 32]) -> Scalar {
        Scalar::from_bytes(&bytes).unwrap()
    }

    /// Small integer as a 32-byte big-endian scalar.
    fn small(k: u64) -> Scalar {
        let mut b = [0u8; 32];
        b[24..32].copy_from_slice(&k.to_be_bytes());
        Scalar::from_bytes(&b).unwrap()
    }

    /// Expected affine coordinates for small multiples of `G`,
    /// computed in Python via `(k * G)` on the reference curve.
    const G1_X: [u8; 32] = G_X_BYTES;
    const G1_Y: [u8; 32] = G_Y_BYTES;

    const G2_X: [u8; 32] = [
        0x7c, 0xf2, 0x7b, 0x18, 0x8d, 0x03, 0x4f, 0x7e, 0x8a, 0x52, 0x38, 0x03, 0x04, 0xb5, 0x1a,
        0xc3, 0xc0, 0x89, 0x69, 0xe2, 0x77, 0xf2, 0x1b, 0x35, 0xa6, 0x0b, 0x48, 0xfc, 0x47, 0x66,
        0x99, 0x78,
    ];
    const G2_Y: [u8; 32] = [
        0x07, 0x77, 0x55, 0x10, 0xdb, 0x8e, 0xd0, 0x40, 0x29, 0x3d, 0x9a, 0xc6, 0x9f, 0x74, 0x30,
        0xdb, 0xba, 0x7d, 0xad, 0xe6, 0x3c, 0xe9, 0x82, 0x29, 0x9e, 0x04, 0xb7, 0x9d, 0x22, 0x78,
        0x73, 0xd1,
    ];

    const G3_X: [u8; 32] = [
        0x5e, 0xcb, 0xe4, 0xd1, 0xa6, 0x33, 0x0a, 0x44, 0xc8, 0xf7, 0xef, 0x95, 0x1d, 0x4b, 0xf1,
        0x65, 0xe6, 0xc6, 0xb7, 0x21, 0xef, 0xad, 0xa9, 0x85, 0xfb, 0x41, 0x66, 0x1b, 0xc6, 0xe7,
        0xfd, 0x6c,
    ];
    const G3_Y: [u8; 32] = [
        0x87, 0x34, 0x64, 0x0c, 0x49, 0x98, 0xff, 0x7e, 0x37, 0x4b, 0x06, 0xce, 0x1a, 0x64, 0xa2,
        0xec, 0xd8, 0x2a, 0xb0, 0x36, 0x38, 0x4f, 0xb8, 0x3d, 0x9a, 0x79, 0xb1, 0x27, 0xa2, 0x7d,
        0x50, 0x32,
    ];

    const G4_X: [u8; 32] = [
        0xe2, 0x53, 0x4a, 0x35, 0x32, 0xd0, 0x8f, 0xbb, 0xa0, 0x2d, 0xde, 0x65, 0x9e, 0xe6, 0x2b,
        0xd0, 0x03, 0x1f, 0xe2, 0xdb, 0x78, 0x55, 0x96, 0xef, 0x50, 0x93, 0x02, 0x44, 0x6b, 0x03,
        0x08, 0x52,
    ];
    const G4_Y: [u8; 32] = [
        0xe0, 0xf1, 0x57, 0x5a, 0x4c, 0x63, 0x3c, 0xc7, 0x19, 0xdf, 0xee, 0x5f, 0xda, 0x86, 0x2d,
        0x76, 0x4e, 0xfc, 0x96, 0xc3, 0xf3, 0x0e, 0xe0, 0x05, 0x5c, 0x42, 0xc2, 0x3f, 0x18, 0x4e,
        0xd8, 0xc6,
    ];

    const G5_X: [u8; 32] = [
        0x51, 0x59, 0x0b, 0x7a, 0x51, 0x51, 0x40, 0xd2, 0xd7, 0x84, 0xc8, 0x56, 0x08, 0x66, 0x8f,
        0xdf, 0xef, 0x8c, 0x82, 0xfd, 0x1f, 0x5b, 0xe5, 0x24, 0x21, 0x55, 0x4a, 0x0d, 0xc3, 0xd0,
        0x33, 0xed,
    ];
    const G5_Y: [u8; 32] = [
        0xe0, 0xc1, 0x7d, 0xa8, 0x90, 0x4a, 0x72, 0x7d, 0x8a, 0xe1, 0xbf, 0x36, 0xbf, 0x8a, 0x79,
        0x26, 0x0d, 0x01, 0x2f, 0x00, 0xd4, 0xd8, 0x08, 0x88, 0xd1, 0xd0, 0xbb, 0x44, 0xfd, 0xa1,
        0x6d, 0xa4,
    ];

    const G10_X: [u8; 32] = [
        0xce, 0xf6, 0x6d, 0x6b, 0x2a, 0x3a, 0x99, 0x3e, 0x59, 0x12, 0x14, 0xd1, 0xea, 0x22, 0x3f,
        0xb5, 0x45, 0xca, 0x6c, 0x47, 0x1c, 0x48, 0x30, 0x6e, 0x4c, 0x36, 0x06, 0x94, 0x04, 0xc5,
        0x72, 0x3f,
    ];
    const G10_Y: [u8; 32] = [
        0x87, 0x86, 0x62, 0xa2, 0x29, 0xaa, 0xae, 0x90, 0x6e, 0x12, 0x3c, 0xdd, 0x9d, 0x3b, 0x4c,
        0x10, 0x59, 0x0d, 0xed, 0x29, 0xfe, 0x75, 0x1e, 0xee, 0xca, 0x34, 0xbb, 0xaa, 0x44, 0xaf,
        0x07, 0x73,
    ];

    fn assert_affine_eq(p: &Point, x: [u8; 32], y: [u8; 32]) {
        let (ax, ay) = p.to_affine().expect("point is not identity");
        assert_eq!(ax.to_bytes(), x);
        assert_eq!(ay.to_bytes(), y);
    }

    #[test]
    fn generator_is_on_curve_as_2g_via_double() {
        let two_g = Point::generator().double();
        assert_affine_eq(&two_g, G2_X, G2_Y);
    }

    #[test]
    fn generator_double_and_add_gives_3g() {
        let g = Point::generator();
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
        let result = Point::identity().add_mixed(&gx, &gy);
        assert_affine_eq(&result, G1_X, G1_Y);
    }

    #[test]
    fn add_mixed_point_to_its_negation_is_identity() {
        let g = Point::generator();
        // -G has x = G.x and y = -G.y.
        let gx = fp(G1_X);
        let gy_neg = fp(G1_Y).neg();
        let result = g.add_mixed(&gx, &gy_neg);
        assert_eq!(result.is_identity(), 1);
    }

    #[test]
    fn add_mixed_point_to_itself_is_double() {
        let g = Point::generator();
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
        let g = Point::generator();
        assert_eq!(g.mul(&Scalar::ZERO).is_identity(), 1);
    }

    #[test]
    fn scalar_mul_by_one_is_point() {
        let g = Point::generator();
        let one_g = g.mul(&Scalar::ONE);
        assert_affine_eq(&one_g, G1_X, G1_Y);
    }

    /// `5 · g`, or `2 · g` by doubling under Miri, for the cost of a
    /// multiplication under interpretation.
    fn fresh_multiple(g: &Point) -> Point {
        if cfg!(miri) {
            g.double()
        } else {
            g.mul(&small(5))
        }
    }

    #[test]
    fn results_written_to_a_used_place() {
        let g = Point::generator();
        let mut out = fresh_multiple(&g);
        g.mul_into(&small(2), &mut out);
        assert_affine_eq(&out, G2_X, G2_Y);
        Point::identity().mul_into(&small(2), &mut out);
        assert_eq!(out.is_identity(), 1);

        let (mut x, mut y) = (fp(G3_X), fp(G3_Y));
        assert!(Point::identity().to_affine_into(&mut x, &mut y).is_none());
        assert_eq!((x.to_bytes(), y.to_bytes()), (G3_X, G3_Y));
        assert!(g.to_affine_into(&mut x, &mut y).is_some());
        assert_eq!((x.to_bytes(), y.to_bytes()), (G1_X, G1_Y));
    }

    #[test]
    fn scalar_mul_matches_small_multiples() {
        let g = Point::generator();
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
    fn on_curve_accepts_generator() {
        let gx = fp(G1_X);
        let gy = fp(G1_Y);
        assert_eq!(Point::is_on_curve_affine(&gx, &gy), 1);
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
            assert_eq!(Point::is_on_curve_affine(&x, &y), 1);
        }
    }

    #[test]
    fn on_curve_rejects_tampered_point() {
        let gx = fp(G1_X);
        let mut gy_bytes = G1_Y;
        gy_bytes[31] ^= 0x01;
        let gy = fp(gy_bytes);
        assert_eq!(Point::is_on_curve_affine(&gx, &gy), 0);
    }

    #[test]
    fn on_curve_rejects_zero_point() {
        // (0, 0) is not on the curve: 0 ≠ 0 + 0 + b.
        assert_eq!(Point::is_on_curve_affine(&Fp::ZERO, &Fp::ZERO), 0);
    }

    #[test]
    fn validated_decoder_accepts_generator() {
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        pk[1..33].copy_from_slice(&G1_X);
        pk[33..65].copy_from_slice(&G1_Y);
        assert!(Point::from_sec1_uncompressed_validated(&pk).is_some());
    }

    #[test]
    fn validated_decoder_rejects_off_curve() {
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        pk[1..33].copy_from_slice(&G1_X);
        let mut bad_y = G1_Y;
        bad_y[31] ^= 0x01;
        pk[33..65].copy_from_slice(&bad_y);
        assert!(Point::from_sec1_uncompressed_validated(&pk).is_none());
    }

    #[test]
    fn validated_decoder_rejects_wrong_header() {
        let mut pk = [0u8; 65];
        pk[0] = 0x02; // compressed — not supported
        pk[1..33].copy_from_slice(&G1_X);
        pk[33..65].copy_from_slice(&G1_Y);
        assert!(Point::from_sec1_uncompressed_validated(&pk).is_none());
    }

    #[test]
    fn validated_decoder_rejects_zero_zero() {
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        // x and y already zero.
        assert!(Point::from_sec1_uncompressed_validated(&pk).is_none());
    }

    #[test]
    fn validated_decoder_rejects_non_canonical_x() {
        // x = p is not canonical — Fp::from_bytes rejects it.
        let mut pk = [0u8; 65];
        pk[0] = 0x04;
        let p_bytes: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff,
        ];
        pk[1..33].copy_from_slice(&p_bytes);
        pk[33..65].copy_from_slice(&G1_Y);
        assert!(Point::from_sec1_uncompressed_validated(&pk).is_none());
    }

    #[test]
    fn mul_by_order_is_the_identity() {
        let g = Point::generator();
        if cfg!(miri) {
            // One point by the order alone, for the cost of each.
            let (x, y) = g.to_affine().unwrap();
            assert_eq!(Point::mul_by_order(&x, &y).is_identity(), 1);
            return;
        }
        // G, 2G, ..., 17G.
        let points: [(Fp, Fp); 17] =
            core::array::from_fn(|i| g.mul(&small(i as u64 + 1)).to_affine().unwrap());
        let (mut above, mut below) = (N, N);
        above[0] += 1;
        below[0] -= 1;
        for (x, y) in &points {
            assert_eq!(Point::mul_by_order(x, y).is_identity(), 1);
            let next = Point::mul_public(x, y, &above);
            assert_affine_eq(&next, x.to_bytes(), y.to_bytes());
            let previous = Point::mul_public(x, y, &below);
            assert_affine_eq(&previous, x.to_bytes(), y.neg().to_bytes());
            let short = order_check::one_short(|| Point::mul_by_order(x, y));
            assert_eq!(short.is_identity(), 0);
        }
    }

    #[test]
    fn decoder_refusals() {
        let encode = |tag: u8, x: &[u8; 32], y: &[u8; 32]| {
            let mut encoding = [tag; 65];
            encoding[1..33].copy_from_slice(x);
            encoding[33..].copy_from_slice(y);
            encoding
        };
        let compressed = |tag: u8| {
            let mut encoding = [tag; 33];
            encoding[1..].copy_from_slice(&G1_X);
            encoding
        };
        let mut p = [0u8; 32];
        for (bytes, limb) in p.chunks_exact_mut(8).zip(crate::p256_field::P.iter().rev()) {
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
        let mut one = [0u8; 32];
        one[31] = 1;
        // `y^2 = b`, so `(0, y_of_x_0)` is on the curve, and with `x = p`
        // the range check alone refuses it. `(x_of_y_1, 1)` is on the curve
        // too, and `y = p + 1` does the same for `y`; no point has `y = 0`,
        // which would make its order 2.
        let y_of_x_0: [u8; 32] = [
            0x66, 0x48, 0x5c, 0x78, 0x0e, 0x2f, 0x83, 0xd7, 0x24, 0x33, 0xbd, 0x5d, 0x84, 0xa0,
            0x6b, 0xb6, 0x54, 0x1c, 0x2a, 0xf3, 0x1d, 0xae, 0x87, 0x17, 0x28, 0xbf, 0x85, 0x6a,
            0x17, 0x4f, 0x93, 0xf4,
        ];
        let x_of_y_1: [u8; 32] = [
            0x09, 0xe7, 0x8d, 0x4e, 0xf6, 0x0d, 0x05, 0xf7, 0x50, 0xf6, 0x63, 0x62, 0x09, 0x09,
            0x2b, 0xc4, 0x3c, 0xbd, 0xd6, 0xb4, 0x7e, 0x11, 0xa9, 0xde, 0x20, 0xa9, 0xfe, 0xb2,
            0xa5, 0x0b, 0xb9, 0x6c,
        ];
        let mut off_curve_y = G1_Y;
        off_curve_y[31] ^= 1;
        let valid = encode(0x04, &G1_X, &G1_Y);
        let mut long = [0u8; 66];
        long[..65].copy_from_slice(&valid);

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
            ("one byte short", &valid[..64], 1),
            ("one byte long", &long, 1),
            ("(0, 0)", &encode(0x04, &[0; 32], &[0; 32]), 1),
            ("x = p", &encode(0x04, &p, &G1_Y), 12),
            ("y = p", &encode(0x04, &G1_X, &p), 12),
            ("x = p for 0", &encode(0x04, &p, &y_of_x_0), 12),
            ("y = p + 1 for 1", &encode(0x04, &x_of_y_1, &p_plus_one), 12),
            ("off the curve", &encode(0x04, &G1_X, &off_curve_y), 123),
        ];
        for (name, encoding, expected) in refused {
            let before = order_check::calls();
            let (point, steps) = order_check::steps(|| Point::decode_validated(encoding));
            assert!(point.is_none(), "{name}");
            assert_eq!(steps, expected, "{name}");
            assert_eq!(order_check::calls(), before, "{name}");
        }

        // The last alone under Miri, for the cost of each.
        let left_out = if cfg!(miri) { 2 } else { 0 };
        for accepted in [
            valid,
            encode(0x04, &[0; 32], &y_of_x_0),
            encode(0x04, &x_of_y_1, &one),
        ]
        .into_iter()
        .skip(left_out)
        {
            let before = order_check::calls();
            let (point, steps) =
                order_check::steps(|| Point::from_sec1_uncompressed_validated(&accepted));
            assert!(point.is_some());
            assert_eq!(steps, 1234);
            assert_eq!(order_check::calls(), before + 1);
        }
        // Every point of the curve has order `n`, so only another
        // multiplier shows that the decoder acts on the result.
        assert!(order_check::one_short(|| Point::decode_validated(&valid)).is_none());
    }

    #[test]
    fn scalar_mul_by_n_minus_one_is_minus_g() {
        // (n - 1) * G = -G, which has (x, -y) in affine form.
        let n_minus_one: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x50,
        ];
        let r = Point::generator().mul(&sc(n_minus_one));
        let (ax, ay) = r.to_affine().unwrap();
        assert_eq!(ax.to_bytes(), G1_X);
        let minus_gy = fp(G1_Y).neg();
        assert_eq!(ay.to_bytes(), minus_gy.to_bytes());
    }
}
