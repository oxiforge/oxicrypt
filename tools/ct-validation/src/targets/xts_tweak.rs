//! ct-validation target: the multiplication by α that gives XTS-AES the
//! tweak of each block from the one before it (IEEE Std 1619-2007 §5.2).
//!
//! The secret is the tweak block T. T · α reduces when the top bit of T is
//! set, so an implementation that branches on that bit takes a time that
//! depends on it. Each call multiplies `CHAIN` times.
//!
//! Fixed class = T with only its lowest bit set, every call, for which no
//! multiplication of the chain reduces.
//! Random class = a fresh T per call, for which half of them do.

// `mul_alpha` is private to `oxicrypt-aes`, which gives no testing interface
// for it. Its file uses nothing of that crate, so it is compiled here by its
// path: what is measured is the module's own source, and not a copy of it.
#[path = "../../../../crates/oxicrypt-aes/src/xts_alpha.rs"]
mod xts_alpha;

use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;

/// Multiplications per measured call. Below 128, so that the fixed T
/// reaches no reduction.
const CHAIN: usize = 64;

/// The tweak block 1: α^n for n below 128 is one set bit.
const FIXED_T: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// A multiplication of a tweak block by α in place.
pub(super) type MulFn = fn(&mut [u8; 16]);

/// Panics unless `mul` shifts a carry into the next byte and reduces
/// α^127 · α to x^7 + x^2 + x + 1, so that a wrong function is never
/// measured.
pub(super) fn preflight(mul: MulFn) {
    let mut t = [0u8; 16];
    t[0] = 0x81;
    mul(&mut t);
    assert_eq!((t[0], t[1]), (0x02, 0x01), "ct-validation: carry lost");
    let mut t = FIXED_T;
    for _ in 0..128 {
        mul(&mut t);
    }
    let mut reduced = [0u8; 16];
    reduced[0] = 0x87;
    assert_eq!(t, reduced, "ct-validation: wrong reduction");
}

/// Measure `mul` under the paired-class protocol and return the cropped
/// t-test report.
pub(super) fn run_mul(name: &'static str, mul: MulFn, cfg: &RunConfig) -> VerdictReport {
    preflight(mul);
    let target = Box::new(move |secret: &[u8]| {
        let mut t = [0u8; 16];
        t.copy_from_slice(secret);
        for _ in 0..CHAIN {
            mul(&mut t);
        }
        std::hint::black_box(&t);
    });

    run_target(name, &FIXED_T, target, cfg)
}

/// Measure `oxicrypt-aes`'s `mul_alpha` and return the cropped t-test
/// report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    run_mul("xts_tweak", xts_alpha::mul_alpha, cfg)
}

#[cfg(test)]
#[test]
fn preflight_passes() {
    preflight(xts_alpha::mul_alpha);
}
