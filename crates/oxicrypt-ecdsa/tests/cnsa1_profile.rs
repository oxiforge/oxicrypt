//! ECDSA under the CNSA 1.0 profile, which admits P-384 and not P-256: the
//! P-256 `derive_public_key` is refused whatever its input, the P-384 one
//! answers, and with the `testing-interfaces` feature the testing interfaces
//! of both curves answer, since none has a profile gate.
//!
//! Kept in its own test binary because the profile is process-global.

#![allow(clippy::unwrap_used)]

use oxicrypt_ecdsa::{p256_ecdsa, p384_ecdsa};
use oxicrypt_module::{AlgorithmProfile, Error, KatEntry, Service, initialize_with_profile};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// The P-384 public key of the private key whose 48 bytes are all 1.
const P384_KEY: [u8; 97] = [
    0x04, 0x43, 0xe3, 0xaf, 0x2a, 0x0d, 0xb9, 0x08, 0x67, 0x50, 0x97, 0x68, 0x77, 0x65, 0x0f, 0x42,
    0x6d, 0x21, 0x57, 0xa4, 0x5e, 0x10, 0xde, 0x64, 0x6f, 0xf8, 0x57, 0x19, 0x8b, 0x22, 0x6d, 0xf0,
    0xd4, 0xb2, 0x24, 0x34, 0x08, 0xe0, 0x3b, 0xa7, 0x11, 0xd9, 0xc3, 0x4c, 0x51, 0xcb, 0x34, 0x44,
    0x13, 0xdd, 0x12, 0xe3, 0xce, 0xa2, 0x0d, 0x51, 0x12, 0xf0, 0x6b, 0x08, 0x31, 0xd2, 0xea, 0x13,
    0x9b, 0xa3, 0x40, 0x61, 0xf8, 0x31, 0x0e, 0x97, 0x44, 0xfd, 0x18, 0xd9, 0x15, 0xef, 0x34, 0xf6,
    0xf2, 0xc6, 0x70, 0xe3, 0x4c, 0x63, 0xee, 0xb8, 0x0b, 0xcc, 0x61, 0x3e, 0xcb, 0x91, 0xf2, 0xc1,
    0x96,
];

#[test]
fn cnsa1_refuses_p256_derivation_and_admits_the_rest() {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa1).unwrap();
    assert_eq!(oxicrypt_module::active_profile(), AlgorithmProfile::Cnsa1);

    // The profile's refusal comes before that of a private key out of range.
    let restricted = Err(Error::AlgorithmRestricted {
        service: Service::EcdsaP256Keygen,
    });
    for d in [[1; 32], [0; 32]] {
        assert_eq!(p256_ecdsa::derive_public_key(&d), restricted);
    }
    assert_eq!(p384_ecdsa::derive_public_key(&[1; 48]), Ok(P384_KEY));

    #[cfg(feature = "testing-interfaces")]
    testing_interfaces_answer();
}

#[cfg(feature = "testing-interfaces")]
fn testing_interfaces_answer() {
    /// The P-256 public key of the private key whose 32 bytes are all 1.
    const P256_KEY: [u8; 65] = [
        0x04, 0x6f, 0xf0, 0x3b, 0x94, 0x92, 0x41, 0xce, 0x1d, 0xad, 0xd4, 0x35, 0x19, 0xe6, 0x96,
        0x0e, 0x0a, 0x85, 0xb4, 0x1a, 0x69, 0xa0, 0x5c, 0x32, 0x81, 0x03, 0xaa, 0x2b, 0xce, 0x15,
        0x94, 0xca, 0x16, 0x3c, 0x4f, 0x75, 0x3a, 0x55, 0xbf, 0x01, 0xdc, 0x53, 0xf6, 0xc0, 0xb0,
        0xc7, 0xee, 0xe7, 0x8b, 0x40, 0xc6, 0xff, 0x7d, 0x25, 0xa9, 0x6e, 0x22, 0x82, 0xb9, 0x89,
        0xce, 0xf7, 0x1c, 0x14, 0x4a,
    ];

    let sig = p256_ecdsa::sign_with_k(&[1; 32], b"message", &[2; 32]).unwrap();
    assert_eq!(
        p256_ecdsa::verify_internal(&P256_KEY, b"message", &sig),
        Ok(())
    );
    assert_eq!(p256_ecdsa::validate_public_key(&P256_KEY), Ok(()));
    assert_eq!(p256_ecdsa::scalar_mul(&[1; 32]), Ok(()));
    assert_eq!(p256_ecdsa::scalar_invert(&[1; 32]), Ok(()));

    let sig = p384_ecdsa::sign_with_k(&[1; 48], b"message", &[2; 48]).unwrap();
    assert_eq!(
        p384_ecdsa::verify_internal(&P384_KEY, b"message", &sig),
        Ok(())
    );
    assert_eq!(p384_ecdsa::validate_public_key(&P384_KEY), Ok(()));
    assert_eq!(p384_ecdsa::scalar_mul(&[1; 48]), Ok(()));
    assert_eq!(p384_ecdsa::scalar_invert(&[1; 48]), Ok(()));
}
