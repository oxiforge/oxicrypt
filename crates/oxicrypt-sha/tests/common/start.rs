//! Module start-up under an acceleration setting, for the tests of the
//! crates whose algorithms run accelerated implementations. The including
//! module declares `accel.rs`, beside this file, as `accel`.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub, clippy::panic)]

use super::accel;
use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Error, Implementation, KatEntry, acceleration, initialize_with,
};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// The setting the algorithm tests run under. It is on in a run that names
/// accelerated implementations to require, so that such a run repeats the
/// algorithm tests on them. In any other run it is off, unless the test
/// turned it on before.
pub fn setting() -> Acceleration {
    if accel::is_set() {
        Acceleration::On
    } else {
        acceleration()
    }
}

/// Makes the module operational under `setting`, unless a test of this
/// process already did, with the self-tests of `lists`: the `KATS` of a crate
/// each, with its `IMPLEMENTATIONS`.
pub fn start(setting: Acceleration, lists: &[(&[KatEntry], &[Implementation])]) {
    // Miri cannot run a probe, so there the accelerated implementations stay
    // untested.
    let skipped = |test: &KatEntry| {
        cfg!(miri)
            && lists
                .iter()
                .flat_map(|(_, implementations)| implementations.iter())
                .any(|entry| entry.accelerated && entry.self_test == test.name)
    };
    let tests: std::vec::Vec<KatEntry> = lists
        .iter()
        .flat_map(|(tests, _)| tests.iter())
        .filter(|test| !skipped(test))
        .copied()
        .collect();
    match initialize_with(
        UNSIGNED_TEST_BINARY,
        &tests,
        AlgorithmProfile::Unrestricted,
        setting,
    ) {
        Ok(()) | Err(Error::AlreadyInitialized) => {}
        Err(e) => panic!("{e}"),
    }
    // An earlier start-up of this process may have asked for the other.
    assert_eq!(acceleration(), setting);
}
