//! ct-validation target: [`oxicrypt_ecdh::compute_shared_secret_p256_internal`].
//!
//! The target times the whole call: the state checks, the validation of the
//! peer's public key (SP 800-56A Rev. 3 §5.6.2.3.3), the scalar
//! multiplication and the conversion of the point to its x-coordinate. A
//! clean verdict says that the timing of the call showed no dependence on
//! `d`. It does not show that the call has no branch on `d`.
//!
//! The peer's public key is that of RFC 5903, which the ECDH P-256 power-up
//! self-test uses, in every call. Only the private scalar `d` differs
//! between the fixed and the random class.

use super::short_scalar;
use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;
use oxicrypt_ecdh::{PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, compute_shared_secret_p256_internal};

/// RFC 5903 §8.1 responder public key `Q_r`.
const PEER_PK: [u8; PUBLIC_KEY_LEN] = [
    0x04, //
    0xd1, 0x2d, 0xfb, 0x52, 0x89, 0xc8, 0xd4, 0xf8, 0x12, 0x08, 0xb7, 0x02, 0x70, 0x39, 0x8c, 0x34,
    0x22, 0x96, 0x97, 0x0a, 0x0b, 0xcc, 0xb7, 0x4c, 0x73, 0x6f, 0xc7, 0x55, 0x44, 0x94, 0xbf, 0x63,
    0x56, 0xfb, 0xf3, 0xca, 0x36, 0x6c, 0xc2, 0x3e, 0x81, 0x57, 0x85, 0x4c, 0x13, 0xc5, 0x8d, 0x6a,
    0xac, 0x23, 0xf0, 0x46, 0xad, 0xa3, 0x0f, 0x83, 0x53, 0xe7, 0x4f, 0x33, 0x03, 0x98, 0x72, 0xab,
];

const FIXED_D: [u8; PRIVATE_KEY_LEN] = short_scalar();

/// The private key of one call. The first byte is cleared, so the scalar is
/// below 2^248 and so below n, and the last bit is set, so it is not zero: no
/// call is refused.
fn private_key(secret: &[u8]) -> [u8; PRIVATE_KEY_LEN] {
    let mut d = [0u8; PRIVATE_KEY_LEN];
    d.copy_from_slice(secret);
    d[0] = 0;
    d[31] |= 1;
    d
}

/// Measure [`compute_shared_secret_p256_internal`] under the
/// paired-class protocol and return the cropped t-test report.
///
/// # Panics
///
/// When the module refuses a first call, made before the measurement: a refusal
/// is not the work to time.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    assert!(compute_shared_secret_p256_internal(&private_key(&FIXED_D), &PEER_PK).is_ok());
    let target = Box::new(|secret: &[u8]| {
        let r = compute_shared_secret_p256_internal(&private_key(secret), &PEER_PK);
        let _ = std::hint::black_box(r);
    });

    run_target("ecdh_p256_cdh", &FIXED_D, target, cfg)
}
