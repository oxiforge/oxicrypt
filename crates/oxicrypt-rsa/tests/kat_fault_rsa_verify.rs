//! A power-up self-test of verification that fails makes the initialisation
//! return its name and leaves the module in its error state, at each modulus
//! size.
//!
//! The error state is process-global and one-way, so every case runs in a
//! process of its own, under `cargo nextest` and `cargo test` alike.

#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, state};
use oxicrypt_rsa::KATS;
use oxicrypt_rsa::seam::fail_self_test;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Initialises with every self-test of the crate, once without a fault and
/// once with the one of `modulus_bytes`.
fn kat_fault(test: &str, modulus_bytes: usize, bits: &str) {
    isolated::isolated_case(module_path!(), test, "no fault", || {
        assert_eq!(initialize_with_tests(UNSIGNED_TEST_BINARY, KATS), Ok(()));
        assert_eq!(state(), State::Operational);
    });
    isolated::isolated_case(module_path!(), test, "fault", || {
        fail_self_test(modulus_bytes);
        let Err(Error::SelfTestFailed { test: failed }) =
            initialize_with_tests(UNSIGNED_TEST_BINARY, KATS)
        else {
            unreachable!("the faulted self-test passed");
        };
        assert!(
            failed.starts_with(&format!("RSA-{bits} verify KAT ")),
            "{failed}"
        );
        assert_eq!(state(), State::Error);
    });
}

#[test]
fn kat_fault_rsa_verify_2048() {
    kat_fault("kat_fault_rsa_verify_2048", 256, "2048");
}

#[test]
fn kat_fault_rsa_verify_3072() {
    kat_fault("kat_fault_rsa_verify_3072", 384, "3072");
}

#[test]
fn kat_fault_rsa_verify_4096() {
    kat_fault("kat_fault_rsa_verify_4096", 512, "4096");
}
