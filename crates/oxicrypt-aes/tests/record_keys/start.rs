//! Module start-up for the integration tests of the record keys, each of
//! which runs its cases in processes of their own.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

#[path = "../../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;
pub use isolated::isolated_case;

use oxicrypt_module::{AlgorithmProfile, KatEntry, initialize_with_profile};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Makes a module that nothing has initialized operational under `profile`.
pub fn start(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
}
