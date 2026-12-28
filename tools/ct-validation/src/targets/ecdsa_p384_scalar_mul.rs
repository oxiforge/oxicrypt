//! ct-validation target: [`oxicrypt_ecdsa::p384_ecdsa::scalar_mul`], the
//! P-384 scalar multiplication of the base point.
//!
//! ECDSA signing computes `k · G` with it, and ECDH computes `d · Q` with the
//! same routine on another point.
//!
//! Fixed class = `short_scalar`, same every call.
//! Random class = fresh 48-byte scalar per call.
//!
//! The function reduces its input mod `n` and refuses none, so every timed
//! call does the same work.

use super::short_scalar;
use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;
use oxicrypt_ecdsa::p384_ecdsa::{PRIVATE_KEY_LEN, scalar_mul};

const FIXED_SCALAR: [u8; PRIVATE_KEY_LEN] = short_scalar();

/// Measure [`scalar_mul`] under the paired-class protocol and return the
/// cropped t-test report.
///
/// # Panics
///
/// When the module refuses the call: a refusal is not the work to time.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    assert_eq!(scalar_mul(&FIXED_SCALAR), Ok(()));
    let target = Box::new(|secret: &[u8]| {
        let mut k = [0u8; PRIVATE_KEY_LEN];
        k.copy_from_slice(secret);
        let _ = std::hint::black_box(scalar_mul(&k));
    });

    run_target("ecdsa_p384_scalar_mul", &FIXED_SCALAR, target, cfg)
}
