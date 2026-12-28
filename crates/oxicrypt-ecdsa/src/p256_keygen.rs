//! P-256 key generation, and the sampler that produces the private key
//! `d` that key generation makes and the per-message secret `k` that
//! signing with a random bit generator draws.
//!
//! # Sampler
//!
//! SP 800-56A Rev. 3 §5.6.1.2.2 as printed: a draw `c` of the byte
//! length of `n` is accepted when it is at most `n − 2`, and the result
//! is `c + 1`; a larger draw is discarded and a new one made. FIPS 186-5
//! §A.2.2 (`d`) and §A.3.2 (`k`) convert a draw in the same way.
//!
//! A draw is rejected with probability below `2^(−32)`, since
//! `2^256 − n < 2^224`. The bound of 64 draws ends the call when the
//! generator does not work.
//!
//! [`RBG_STRENGTH_BITS`] is all that another crate can name here.

use oxicrypt_module::{Error, Rbg, RbgError, require_self_test_started};

use crate::p256_ecdsa::{PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, derive_public_key_guarded};
use crate::wipe::{WipedLimbs, wipe_bytes};

/// The most draws the sampler makes in one call.
const MAX_SAMPLE_ATTEMPTS: usize = 64;

/// `n − 2`, big-endian: the largest draw the sampler accepts.
const N_MINUS_2: [u8; PRIVATE_KEY_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, //
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, //
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, //
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x4f, //
];

/// Security strength, in bits, a random bit generator must report
/// through [`Rbg::strength_bits`] before a P-256 scalar is drawn from
/// it: the strength SP 800-57 Part 1 Rev. 5 Table 2 assigns to ECC
/// with `f` = 256.
pub const RBG_STRENGTH_BITS: u32 = 128;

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

/// Generates a P-256 key pair: `d` from the sampler, big-endian, and the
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
pub(crate) fn generate_p256_internal<R: Rbg>(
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
#[allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]
pub(crate) mod tests {
    use super::*;
    use core::cmp::Ordering;
    use oxicrypt_module::KatEntry;

    /// An [`Rbg`] that serves `draws` in order, then the last of them
    /// again, and counts the calls.
    pub(crate) struct Draws<'a, const N: usize> {
        pub(crate) draws: &'a [[u8; N]],
        pub(crate) calls: usize,
    }

    impl<const N: usize> oxicrypt_module::NotApprovedOutsideWorkspaceSealed for Draws<'_, N> {}

    impl<const N: usize> Rbg for Draws<'_, N> {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            let draw = self.draws.get(self.calls).or(self.draws.last()).unwrap();
            out.copy_from_slice(draw);
            self.calls += 1;
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// An [`Rbg`] whose first output is all ones and whose every later call
    /// fails with [`RbgError::ReseedRequired`]; counts the calls.
    pub(crate) struct RejectedThenError {
        pub(crate) calls: usize,
    }

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for RejectedThenError {}

    impl Rbg for RejectedThenError {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
            self.calls += 1;
            if self.calls > 1 {
                return Err(RbgError::ReseedRequired);
            }
            out.fill(0xff);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// Brings the module to `Operational`. The unsigned test binary has no
    /// integrity signature to verify, so its integrity group is a stub.
    pub(crate) fn start_module() {
        const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
            name: "integrity not verifiable in an unsigned test binary",
            run: || Ok(()),
        }];
        let _ = oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
        assert!(oxicrypt_module::is_operational());
    }

    /// Replaces the seed path's draw for Miri, which cannot run the entropy
    /// source's counter reads: each draw gives another byte pattern.
    #[cfg(miri)]
    pub(crate) fn replace_the_seed_draw() {
        use core::sync::atomic::{AtomicU8, Ordering};
        fn draw(out: &mut [u8]) -> Result<(), RbgError> {
            static DRAWS: AtomicU8 = AtomicU8::new(0);
            let mut x = DRAWS.fetch_add(1, Ordering::SeqCst);
            for byte in out {
                x = x.wrapping_mul(29).wrapping_add(113);
                *byte = x;
            }
            Ok(())
        }
        oxicrypt_drbg::seam::set_get_entropy(draw);
    }

    /// `N` bytes from the hexadecimal string `hex`.
    pub(crate) fn bytes<const N: usize>(hex: &str) -> [u8; N] {
        assert_eq!(hex.len(), 2 * N);
        core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    /// The integer `value`, big-endian in `N` bytes.
    pub(crate) fn small<const N: usize>(value: u8) -> [u8; N] {
        core::array::from_fn(|i| if i == N - 1 { value } else { 0 })
    }

    const N: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    const N_LESS_1: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
    const N_LESS_2: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f";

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
