//! `Hmac::new` checks the module state and then the profile, for each of the
//! eleven variants.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{Mac, REFUSING, UNSIGNED_TEST_BINARY, each_mac, ensure_initialized, enter};
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, SelfTestFailure, Service, State, enter_error_state,
    initialize_with_profile, initialize_with_tests,
};

const NAME: &str = "new_checks_state_then_profile";

/// Requires `T::new` to return the error `expected` gives for its service, or
/// to succeed for `None`.
fn gated<T: Mac>(expected: &dyn Fn(Service) -> Option<Error>) {
    assert_eq!(
        T::gated(T::VECTOR[0]).err(),
        expected(T::SERVICE),
        "{}",
        T::NAME
    );
}

fn all_refuse(current: State) {
    let refused = |_| Some(Error::NotOperational { current });
    assert_eq!(each_mac!(gated(&refused)), 11);
}

fn refuse_in_self_test() -> Result<(), SelfTestFailure> {
    all_refuse(State::SelfTest);
    std::thread::spawn(|| all_refuse(State::SelfTest))
        .join()
        .map_err(|_| SelfTestFailure)
}

#[test]
fn new_checks_state_then_profile() {
    for (case, state) in REFUSING {
        common::isolated_case(module_path!(), NAME, case, || {
            enter(state);
            all_refuse(state);
        });
    }
    common::isolated_case(module_path!(), NAME, "self-test", || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "services refuse in SelfTest",
                run: refuse_in_self_test,
            }],
        )
        .unwrap();
    });

    // CNSA 1.0 permits HMAC-SHA-384 alone of the eleven.
    common::isolated_case(module_path!(), NAME, "profile", || {
        initialize_with_profile(
            UNSIGNED_TEST_BINARY,
            oxicrypt_hmac::KATS,
            AlgorithmProfile::Cnsa1,
        )
        .unwrap();
        let refused = std::cell::Cell::new(0);
        let expected = |service| {
            (service != Service::HmacSha384).then(|| {
                refused.set(refused.get() + 1);
                Error::AlgorithmRestricted { service }
            })
        };
        each_mac!(gated(&expected));
        assert_eq!(refused.get(), 10);

        // The state is checked before the profile.
        enter_error_state("test");
        all_refuse(State::Error);
    });

    common::isolated_case(module_path!(), NAME, "operational", || {
        ensure_initialized();
        each_mac!(gated(&|_| None));
    });
}
