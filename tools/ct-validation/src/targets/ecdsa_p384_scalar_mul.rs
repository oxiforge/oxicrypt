//! ct-validation target: [`oxicrypt_ecdsa::p384_ecdsa::scalar_mul`], the
//! P-384 scalar multiplication of the base point.
//!
//! ECDSA signing computes `k · G` with it, and ECDH computes `d · Q` with the
//! same routine on another point.
//!
//! Fixed class = one fixed scalar, same every call.
//! Random class = fresh 48-byte scalar per call.
//!
//! The function reduces its input mod `n` and refuses none, so every timed
//! call does the same work.

use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;
use oxicrypt_ecdsa::p384_ecdsa::{PRIVATE_KEY_LEN, scalar_mul};

/// Fixed scalar. Any non-zero canonical scalar works.
const FIXED_SCALAR: [u8; PRIVATE_KEY_LEN] = [
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0,
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
];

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
