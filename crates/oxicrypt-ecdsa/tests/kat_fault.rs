//! A power-up self-test of ECDSA that fails.
//!
//! The module state is process-global and its error state is one-way, so
//! every case runs in a child process of its own.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

use oxicrypt_ecdsa::KATS;
use oxicrypt_ecdsa::seam::fail_self_test;
use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, state};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// The entry `entry` of `KATS` is of `curve`. Initialisation with that
/// self-test succeeds, and with a verification in it that answers wrongly
/// returns its name and leaves the module in its error state.
fn kat_fault(test: &str, entry: usize, curve: &str) {
    let kat = KATS[entry];
    assert!(kat.name.starts_with(curve));
    isolated::isolated_case(module_path!(), test, "no fault", || {
        assert_eq!(initialize_with_tests(UNSIGNED_TEST_BINARY, &[kat]), Ok(()));
    });
    isolated::isolated_case(module_path!(), test, "fault", || {
        fail_self_test();
        assert_eq!(
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[kat]),
            Err(Error::SelfTestFailed { test: kat.name })
        );
        assert_eq!(state(), State::Error);
    });
}

#[test]
fn kat_fault_p256() {
    kat_fault("kat_fault_p256", 0, "ECDSA-P256 ");
}

#[test]
fn kat_fault_p384() {
    kat_fault("kat_fault_p384", 1, "ECDSA-P384 ");
}
