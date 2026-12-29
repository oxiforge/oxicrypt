//! `RsaPrivateKey2048::sign_pss_sha256` checks the module state before it
//! draws: in the error state it returns `NotOperational` itself, not the
//! generator's refusal.
//!
//! The error state is terminal for the process, so this file holds one test.

#![allow(clippy::unwrap_used)]

use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

#[test]
fn pss_signing_is_refused_in_the_error_state() {
    initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"rsa2048-pss-state").unwrap();
    let key = oxicrypt_rsa::RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
    assert!(key.sign_pss_sha256(&mut drbg, b"state").is_ok());

    oxicrypt_module::enter_error_state("rsa-2048-pss-state-gate");
    assert_eq!(
        key.sign_pss_sha256(&mut drbg, b"state"),
        Err(Error::NotOperational {
            current: State::Error
        })
    );
}
