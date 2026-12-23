//! Module start-up and one-process-per-case execution for the tests of
//! `oxicrypt-sha`, `oxicrypt-hmac`, `oxicrypt-xof` and `oxicrypt-drbg`. The module state is
//! process-global and each transition is one-way, so a test that needs
//! another state than `Operational` runs in a process of its own.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub, unused_imports)]

pub mod accel;
mod isolated;
pub mod start;
pub use isolated::{isolated, isolated_case};
pub use start::UNSIGNED_TEST_BINARY;

use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Error, State, enter_error_state, initialize_with_tests, state,
};

/// Makes the module operational under [`start::setting`], unless a test of
/// this process already did.
pub fn ensure_initialized() {
    initialize_under(start::setting());
}

/// Makes the module operational under `setting`, with the self-tests of the
/// hash functions, unless a test of this process already did.
pub fn initialize_under(setting: Acceleration) {
    start::start(
        setting,
        &[(oxicrypt_sha::KATS, oxicrypt_sha::IMPLEMENTATIONS)],
    );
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
