//! ct-validation target: [`oxicrypt_ecdsa::p256_ecdsa::scalar_invert`], the
//! inverse mod the P-256 group order.
//!
//! ECDSA signing computes `k^(-1) mod n` with it. The inverse is a power by
//! Fermat's theorem whose exponent `n − 2` is a **public** constant, so the
//! sequence of multiplications is the same for every operand. The target
//! checks that the time of those multiplications does not depend on the
//! limbs of the operand.
//!
//! The function reduces its input mod `n` and refuses none, so every timed
//! call does the same work.

use super::short_scalar;
use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;
use oxicrypt_ecdsa::p256_ecdsa::{PRIVATE_KEY_LEN, scalar_invert};

const FIXED_SCALAR: [u8; PRIVATE_KEY_LEN] = short_scalar();

/// Measure [`scalar_invert`] under the paired-class protocol and return the
/// cropped t-test report.
///
/// # Panics
///
/// When the module refuses the call: a refusal is not the work to time.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    assert_eq!(scalar_invert(&FIXED_SCALAR), Ok(()));
    let target = Box::new(|secret: &[u8]| {
        let mut a = [0u8; PRIVATE_KEY_LEN];
        a.copy_from_slice(secret);
        let _ = std::hint::black_box(scalar_invert(&a));
    });

    run_target("ecdsa_p256_scalar_invert", &FIXED_SCALAR, target, cfg)
}
