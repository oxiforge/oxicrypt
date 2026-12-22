//! Module start-up and one-process-per-case execution for the tests of
//! `oxicrypt-sha`, `oxicrypt-hmac`, `oxicrypt-xof` and `oxicrypt-drbg`. The module state is
//! process-global and each transition is one-way, so a test that needs
//! another state than `Operational` runs in a process of its own.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub, unused_imports)]

pub mod accel;
mod isolated;
pub use isolated::{isolated, isolated_case};

use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Error, KatEntry, State, acceleration, enter_error_state,
    initialize_with, initialize_with_tests, state,
};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Makes the module operational, unless a test of this process already did.
/// The acceleration setting is on in a run that names accelerated
/// implementations to require, so that such a run repeats the algorithm
/// tests on them. In any other run it is off, unless the test turned it on
/// before.
pub fn ensure_initialized() {
    if accel::is_set() {
        initialize_under(Acceleration::On);
    } else if acceleration() == Acceleration::Off {
        initialize_under(Acceleration::Off);
    }
}

/// Makes the module operational under `setting`, unless a test of this
/// process already did.
pub fn initialize_under(setting: Acceleration) {
    // Miri cannot run a probe, so there the accelerated implementations stay
    // untested.
    let skipped = |test: &KatEntry| {
        cfg!(miri)
            && oxicrypt_sha::IMPLEMENTATIONS
                .iter()
                .any(|entry| entry.accelerated && entry.self_test == test.name)
    };
    let tests: std::vec::Vec<KatEntry> = oxicrypt_sha::KATS
        .iter()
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

/// Every profile with a name for its case.
pub const PROFILES: [(&str, AlgorithmProfile); 4] = [
    ("unrestricted", AlgorithmProfile::Unrestricted),
    ("cnsa2", AlgorithmProfile::Cnsa2),
    ("cnsa1", AlgorithmProfile::Cnsa1),
    ("migration", AlgorithmProfile::Migration),
];

/// The states in which no service runs, with a name for each case.
pub const REFUSING: [(&str, State); 3] = [
    ("power-off", State::PowerOff),
    ("error", State::Error),
    ("integrity-unverified", State::IntegrityUnverified),
];

/// Puts a module no one has initialized in one of the [`REFUSING`] states.
pub fn enter(wanted: State) {
    match wanted {
        State::PowerOff => {}
        State::Error => {
            ensure_initialized();
            enter_error_state("test");
        }
        State::IntegrityUnverified => {
            assert_eq!(
                initialize_with_tests(&[], &[]),
                Err(Error::IntegrityNotAttested)
            );
        }
        _ => panic!("not a refusing state"),
    }
    assert_eq!(state(), wanted);
}
