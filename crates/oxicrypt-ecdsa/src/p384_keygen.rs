//! P-384 key generation, and the sampler that produces the private key
//! `d` that key generation makes and the per-message secret `k` that
//! signing with a random bit generator draws.
//!
//! The sampler is the one [`crate::p256_keygen`] describes, on draws of
//! 48 bytes. A draw is rejected with probability below `2^(−190)`.
//!
//! [`RBG_STRENGTH_BITS`] is all that another crate can name here.

use oxicrypt_module::{Error, Rbg, RbgError, require_self_test_started};

use crate::p384_ecdsa::{PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, derive_public_key_guarded};
use crate::wipe::{WipedLimbs, wipe_bytes};

/// The most draws the sampler makes in one call.
const MAX_SAMPLE_ATTEMPTS: usize = 64;

/// `n − 2`, big-endian: the largest draw the sampler accepts.
const N_MINUS_2: [u8; PRIVATE_KEY_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf, //
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, //
    0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x71, //
];

/// Security strength, in bits, a random bit generator must report
/// through [`Rbg::strength_bits`] before a P-384 scalar is drawn from
/// it: the strength SP 800-57 Part 1 Rev. 5 Table 2 assigns to ECC
/// with `f` = 384.
pub const RBG_STRENGTH_BITS: u32 = 192;

/// Draws an integer in `[1, n − 1]` from `drbg`, big-endian, for a
/// private key or a per-message secret.
///
/// Checks neither the approved-service gate nor the profile: a caller
/// that is a service has checked both.
///
/// # Errors
///
/// In this order: [`Error::NotOperational`] unless the module is
/// `Operational`, or is in `SelfTest` on the thread running the power-up
/// self-tests; [`Error::RbgTooWeak`], before any draw, if `drbg` reports
/// less than [`RBG_STRENGTH_BITS`]; [`Error::Rbg`] with the generator's
/// own error if a draw fails; [`Error::Rbg`] with
/// [`RbgError::OutputRejected`] after 64 rejected draws. The module stays
/// operational after a rejection.
pub(crate) fn sample_scalar_internal<R: Rbg>(drbg: &mut R) -> Result<[u8; PRIVATE_KEY_LEN], Error> {
    require_self_test_started()?;
    if drbg.strength_bits() < RBG_STRENGTH_BITS {
        return Err(Error::RbgTooWeak);
    }
    // The scalar is written into the value that is returned.
    let mut scalar = Ok([0u8; PRIVATE_KEY_LEN]);
    if let Ok(out) = &mut scalar
        && let Err(e) = sample_scalar_into(drbg, out)
    {
        scalar = Err(e);
    }
    scalar
}

/// Draws the scalar of [`sample_scalar_internal`] into `out`, for a caller
/// that has made the checks of that function.
///
/// Each draw is made in `out`. A rejected one, and what a failed `fill`
/// left, is wiped before the next draw and before the error returns, so an
/// error leaves `out` zero.
pub(crate) fn sample_scalar_into<R: Rbg>(
    drbg: &mut R,
    out: &mut [u8; PRIVATE_KEY_LEN],
) -> Result<(), Error> {
    for _ in 0..MAX_SAMPLE_ATTEMPTS {
        let filled = drbg.fill(out);
        if filled.is_ok() && at_most_n_minus_2(out) {
            add_one(out);
            return Ok(());
        }
        wipe_bytes(WipedLimbs::Draw, out);
        filled.map_err(Error::Rbg)?;
    }
    Err(Error::Rbg(RbgError::OutputRejected))
}

/// Whether `draw`, big-endian, is at most `n − 2`: `(n − 2) − draw`
/// leaves no borrow. Reads every byte, so that the time does not depend
/// on where the two differ (unproven: no timing target measures it).
fn at_most_n_minus_2(draw: &[u8; PRIVATE_KEY_LEN]) -> bool {
    let mut borrow = 0u16;
    for (limit, byte) in N_MINUS_2.iter().zip(draw).rev() {
        let difference = u16::from(*limit)
            .wrapping_sub(u16::from(*byte))
            .wrapping_sub(borrow);
        borrow = difference >> 15;
    }
    borrow == 0
}

/// Adds 1 to `draw`, big-endian. It is at most `n − 2`, so nothing is
/// carried out of the first byte.
fn add_one(draw: &mut [u8; PRIVATE_KEY_LEN]) {
    let mut carry = 1u16;
    for byte in draw.iter_mut().rev() {
        let [high, low] = u16::from(*byte).wrapping_add(carry).to_be_bytes();
        *byte = low;
        // `black_box` asks the compiler not to end the loop at the byte
        // that takes the carry.
        carry = core::hint::black_box(u16::from(high));
    }
}

/// Generates a P-384 key pair: `d` from the sampler, big-endian, and the
/// uncompressed SEC1 encoding of `d · G`.
///
/// Runs no pairwise consistency test (FIPS 140-3 IG 10.3.A): the caller
/// runs the one of its algorithm before the pair is used or returned.
///
/// # Errors
///
/// Those of [`sample_scalar_internal`]. When the derivation of the public
/// key fails, `d` is zeroized before the error returns (unproven: no test
/// observes the cleared memory).
pub(crate) fn generate_p384_internal<R: Rbg>(
    drbg: &mut R,
) -> Result<([u8; PRIVATE_KEY_LEN], [u8; PUBLIC_KEY_LEN]), Error> {
    require_self_test_started()?;
    let mut d = sample_scalar_internal(drbg)?;
    match derive_public_key_guarded(&d) {
        Ok(pk) => Ok((d, pk)),
        Err(e) => {
            oxicrypt_zeroize::zeroize(&mut d);
            Err(e)
        }
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::p256_keygen::tests::{Draws, RejectedThenError, bytes, small, start_module};
    use core::cmp::Ordering;

    const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                     c7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    const N_LESS_1: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                            c7634d81f4372ddf581a0db248b0a77aecec196accc52972";
    const N_LESS_2: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
                            c7634d81f4372ddf581a0db248b0a77aecec196accc52971";

    #[test]
    fn sampler_returns_draw_plus_one() {
        start_module();
        // The first draw, the scalar, and the draws made. The second draw
        // is 0x04ff, which carries into the last byte but one.
        let mut second = small(0xff);
        second[PRIVATE_KEY_LEN - 2] = 0x04;
        let mut after_second = small(0x00);
        after_second[PRIVATE_KEY_LEN - 2] = 0x05;
        let cases = [
            (small(0), small(1), 1),
            (small(1), small(2), 1),
            (bytes(N_LESS_2), bytes(N_LESS_1), 1),
            (bytes(N_LESS_1), after_second, 2),
            (bytes(N), after_second, 2),
            ([0xff; PRIVATE_KEY_LEN], after_second, 2),
        ];
        let mut ran = 0;
        for (first, scalar, calls) in cases {
            let mut rbg = Draws {
                draws: &[first, second],
                calls: 0,
            };
            assert_eq!(sample_scalar_internal(&mut rbg), Ok(scalar), "case {ran}");
            assert_eq!(rbg.calls, calls, "draws of case {ran}");
            ran += 1;
        }
        assert_eq!(ran, 6);
    }

    #[test]
    fn a_generator_error_after_a_rejected_draw_is_returned() {
        start_module();
        let mut rbg = RejectedThenError { calls: 0 };
        assert_eq!(
            sample_scalar_internal(&mut rbg),
            Err(Error::Rbg(RbgError::ReseedRequired))
        );
        assert_eq!(rbg.calls, 2);
    }

    /// Arrays of one length compare in Rust as the big-endian integers they
    /// hold.
    #[test]
    fn the_bound_reads_every_byte() {
        let bound: [u8; PRIVATE_KEY_LEN] = bytes(N_LESS_2);
        for i in 0..PRIVATE_KEY_LEN {
            for value in 0..=u8::MAX {
                let mut draw = bound;
                draw[i] = value;
                assert_eq!(at_most_n_minus_2(&draw), draw <= bound, "byte {i} {value}");
                // Where the bound has 0xff, only larger bytes after it show
                // that byte `i` decides.
                draw[i + 1..].fill(0xff);
                assert_eq!(at_most_n_minus_2(&draw), draw <= bound, "from {i} {value}");
            }
        }
    }

    #[test]
    fn a_carry_reaches_every_byte() {
        for ones in 0..PRIVATE_KEY_LEN {
            let last = PRIVATE_KEY_LEN - 1 - ones;
            let mut draw = core::array::from_fn(|i| if i > last { 0xff } else { 7 });
            let sum: [u8; PRIVATE_KEY_LEN] = core::array::from_fn(|i| match i.cmp(&last) {
                Ordering::Less => 7,
                Ordering::Equal => 8,
                Ordering::Greater => 0,
            });
            add_one(&mut draw);
            assert_eq!(draw, sum, "carry into byte {last}");
        }
    }

    #[test]
    fn sampler_exhaustion_returns_output_rejected() {
        start_module();
        let mut rbg = Draws {
            draws: &[[0xff; PRIVATE_KEY_LEN]],
            calls: 0,
        };
        assert_eq!(
            sample_scalar_internal(&mut rbg),
            Err(Error::Rbg(RbgError::OutputRejected))
        );
        assert_eq!(rbg.calls, 64);
        assert!(oxicrypt_module::is_operational());
    }
}
