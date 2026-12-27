//! The non-adjacent form of a public integer, for the multiplication by
//! the group order in public-key validation.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]

/// The non-adjacent form of `k`, an integer in little-endian limbs: digits
/// 1, 0 and −1, no two neighbours non-zero, most significant first. There
/// are `64·L + 1` of them, leading zeros included.
///
/// The digit of weight `2^i` is bit `i + 1` of `3k` less bit `i + 1` of
/// `k`. `k` is public: the digits are for a loop that branches on them.
pub(crate) fn signed_digits<const L: usize>(k: [u64; L]) -> impl Iterator<Item = i8> {
    let mut triple = k;
    let mut above: u128 = 0;
    for limb in &mut triple {
        above += u128::from(*limb) * 3;
        *limb = above as u64;
        above >>= 64;
    }
    // Bit `i` of `limbs`, above which lies the limb `top`.
    let bit = |limbs: &[u64; L], top: u64, i: usize| {
        ((limbs.get(i >> 6).unwrap_or(&top) >> (i & 63)) & 1) as i8
    };
    (1..=64 * L + 1)
        .rev()
        .map(move |i| bit(&triple, above as u64, i) - bit(&k, 0, i))
}

#[cfg(test)]
mod tests {
    use super::signed_digits;

    /// The digits of `k` stand for `k`, no two neighbours are non-zero, and
    /// `non_zero` of them are not zero.
    fn check<const L: usize>(k: [u64; L], non_zero: usize) {
        let mut value = [0u64; 8];
        let (mut previous, mut count, mut length) = (0, 0, 0);
        for digit in signed_digits(k) {
            assert!((-1..=1).contains(&digit));
            assert!(previous == 0 || digit == 0, "neighbours are non-zero");
            // value = 2·value + digit
            let mut carry = i128::from(digit);
            for limb in &mut value {
                carry += i128::from(*limb) * 2;
                *limb = carry as u64;
                carry >>= 64;
            }
            assert_eq!(carry, 0, "the value is negative");
            previous = digit;
            count += usize::from(digit != 0);
            length += 1;
        }
        assert_eq!(value.get(..L), Some(&k[..]));
        assert!(value.iter().skip(L).all(|&limb| limb == 0));
        assert_eq!((count, length), (non_zero, 64 * L + 1));
    }

    #[test]
    fn signed_digits_stand_for_the_order() {
        check(crate::p256_scalar::N, 49);
        check(crate::p384_scalar::N, 69);
        // The widest value of each length, whose triple passes its limbs.
        check([u64::MAX; 4], 2);
        check([u64::MAX; 6], 2);
        check([0; 4], 0);
    }
}
