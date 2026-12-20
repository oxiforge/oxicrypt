//! Control target for [`super::xts_tweak`]: the same classes and the same
//! chain with a multiplication by α that branches on the carry. The harness
//! must report it as not constant-time; built only with the `fixture`
//! feature.

use super::xts_tweak::{MulFn, run_mul};
use crate::measure::RunConfig;
use crate::stats::VerdictReport;

/// The multiplication by α with the reduction under a branch. `black_box`
/// in its arm keeps the compiler from making it a conditional move.
fn mul_alpha_branching(t: &mut [u8; 16]) {
    let mut carry = 0u8;
    for byte in t.iter_mut() {
        let out = *byte >> 7;
        *byte = (*byte << 1) | carry;
        carry = out;
    }
    if carry == 1 {
        t[0] ^= std::hint::black_box(0x87);
    }
}

/// Measure the branching multiplication under the paired-class protocol
/// and return the cropped t-test report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    let mul: MulFn = mul_alpha_branching;
    run_mul("xts_tweak_leaky", mul, cfg)
}

#[cfg(test)]
#[test]
fn preflight_passes() {
    super::xts_tweak::preflight(mul_alpha_branching);
}
