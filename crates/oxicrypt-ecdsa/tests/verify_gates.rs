//! `verify` on each curve is gated on its own service, and checks the module
//! state before the profile.
//!
//! The error state is process-global and one-way, so the binary holds this
//! one test.

#![allow(clippy::unwrap_used)]

use oxicrypt_ecdsa::{SignatureError, p256_ecdsa, p384_ecdsa};
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, Service, State, enter_error_state, initialize_with_profile,
};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

#[test]
fn verify_checks_the_state_before_the_profile() {
    let p256 = || p256_ecdsa::verify(&[0; 65], b"message", &[0; 64]);
    let p384 = || p384_ecdsa::verify(&[0; 97], b"message", &[0; 96]);
    let restricted = |service| {
        Err(SignatureError::Module(Error::AlgorithmRestricted {
            service,
        }))
    };

    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
    assert_eq!(p256(), restricted(Service::EcdsaP256Verify));
    assert_eq!(p384(), restricted(Service::EcdsaP384Verify));

    enter_error_state("test");
    let failed = Err(SignatureError::Module(Error::NotOperational {
        current: State::Error,
    }));
    assert_eq!(p256(), failed, "P-256 in the error state");
    assert_eq!(p384(), failed, "P-384 in the error state");
}
