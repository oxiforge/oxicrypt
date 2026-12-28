//! ct-validation target: [`oxicrypt_ecdh::compute_shared_secret_p384_internal`].
//!
//! The target times the whole call: the state checks, the validation of the
//! peer's public key (SP 800-56A Rev. 3 §5.6.2.3.3), the scalar
//! multiplication and the conversion of the point to its x-coordinate. A
//! clean verdict says that the timing of the call showed no dependence on
//! `d`. It does not show that the call has no branch on `d`.
//!
//! The peer's public key is that of RFC 5903 §8.2, which the ECDH P-384
//! power-up self-test uses, in every call. Only the private scalar `d`
//! differs between the fixed and the random class.

use super::short_scalar;
use crate::measure::{RunConfig, run_target};
use crate::stats::VerdictReport;
use oxicrypt_ecdh::{
    P384_PRIVATE_KEY_LEN, P384_PUBLIC_KEY_LEN, compute_shared_secret_p384_internal,
};

/// RFC 5903 §8.2 responder public key `Q_r`.
const PEER_PK: [u8; P384_PUBLIC_KEY_LEN] = [
    0x04, 0xe5, 0x58, 0xdb, 0xef, 0x53, 0xee, 0xcd, 0xe3, 0xd3, 0xfc, 0xcf, 0xc1, 0xae, 0xa0, 0x8a,
    0x89, 0xa9, 0x87, 0x47, 0x5d, 0x12, 0xfd, 0x95, 0x0d, 0x83, 0xcf, 0xa4, 0x17, 0x32, 0xbc, 0x50,
    0x9d, 0x0d, 0x1a, 0xc4, 0x3a, 0x03, 0x36, 0xde, 0xf9, 0x6f, 0xda, 0x41, 0xd0, 0x77, 0x4a, 0x35,
    0x71, 0xdc, 0xfb, 0xec, 0x7a, 0xac, 0xf3, 0x19, 0x64, 0x72, 0x16, 0x9e, 0x83, 0x84, 0x30, 0x36,
    0x7f, 0x66, 0xee, 0xbe, 0x3c, 0x6e, 0x70, 0xc4, 0x16, 0xdd, 0x5f, 0x0c, 0x68, 0x75, 0x9d, 0xd1,
    0xff, 0xf8, 0x3f, 0xa4, 0x01, 0x42, 0x20, 0x9d, 0xff, 0x5e, 0xaa, 0xd9, 0x6d, 0xb9, 0xe6, 0x38,
    0x6c,
];

const FIXED_D: [u8; P384_PRIVATE_KEY_LEN] = short_scalar();

/// The private key of one call. The first byte is cleared, so the scalar is
/// below 2^376 and so below n, and the last bit is set, so it is not zero: no
/// call is refused.
fn private_key(secret: &[u8]) -> [u8; P384_PRIVATE_KEY_LEN] {
    let mut d = [0u8; P384_PRIVATE_KEY_LEN];
    d.copy_from_slice(secret);
    d[0] = 0;
    d[47] |= 1;
    d
}

/// Measure [`compute_shared_secret_p384_internal`] under the
/// paired-class protocol and return the cropped t-test report.
///
/// # Panics
///
/// When the module refuses a first call, made before the measurement: a refusal
/// is not the work to time.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    assert!(compute_shared_secret_p384_internal(&private_key(&FIXED_D), &PEER_PK).is_ok());
    let target = Box::new(|secret: &[u8]| {
        let r = compute_shared_secret_p384_internal(&private_key(secret), &PEER_PK);
        let _ = std::hint::black_box(r);
    });

    run_target("ecdh_p384_cdh", &FIXED_D, target, cfg)
}
