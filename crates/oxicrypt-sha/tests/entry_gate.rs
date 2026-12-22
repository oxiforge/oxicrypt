//! The constructor and the two one-shot functions of each of the ten
//! digests check the module state and then the profile, and write nothing
//! when either refuses.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "digests/mod.rs"]
mod common;

use common::{
    PATTERN, PublicDigest, REFUSING, UNSIGNED_TEST_BINARY, each_public, ensure_initialized, enter,
    isolated_case,
};
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, SelfTestFailure, Service, State, enter_error_state,
    initialize_with_profile, initialize_with_tests,
};

const NAME: &str = "every_function_checks_state_then_profile";

/// Calls the three functions of `T` and requires each to return the error
/// `expected` gives for its service, or to succeed for `None`.
fn gated<T: PublicDigest>(expected: &dyn Fn(Service) -> Option<Error>, seen: &mut usize) {
    let error = expected(T::SERVICE);
    let (msg, md) = T::VECTOR;
    assert_eq!(T::gated().err(), error, "{}", T::NAME);
    match T::one_shot(msg) {
        Ok(digest) => assert!(error.is_none() && digest == md, "{}", T::NAME),
        Err(e) => assert_eq!(Some(e), error, "{}", T::NAME),
    }
    let mut out = vec![PATTERN; T::LEN];
    match T::one_shot_into(msg, &mut out) {
        Ok(()) => assert!(error.is_none() && out == md, "{}", T::NAME),
        Err(e) => {
            assert_eq!(Some(e), error, "{}", T::NAME);
            assert_eq!(out, vec![PATTERN; T::LEN], "{}", T::NAME);
        }
    }
    *seen += 3;
}

/// Requires all 30 functions to refuse for the module state `current`.
fn all_refuse(current: State) {
    let mut seen = 0;
    each_public!(gated(
        &|_| Some(Error::NotOperational { current }),
        &mut seen
    ));
    assert_eq!(seen, 30);
}

fn refuse_in_self_test() -> Result<(), SelfTestFailure> {
    all_refuse(State::SelfTest);
    std::thread::spawn(|| all_refuse(State::SelfTest))
        .join()
        .map_err(|_| SelfTestFailure)
}

#[test]
fn every_function_checks_state_then_profile() {
    for (case, state) in REFUSING {
        isolated_case(module_path!(), NAME, case, || {
            enter(state);
            all_refuse(state);
        });
    }
    isolated_case(module_path!(), NAME, "self-test", || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "services refuse in SelfTest",
                run: refuse_in_self_test,
            }],
        )
        .unwrap();
    });

    // CNSA 1.0 permits SHA-384 alone of the ten.
    isolated_case(module_path!(), NAME, "profile", || {
        initialize_with_profile(
            UNSIGNED_TEST_BINARY,
            oxicrypt_sha::KATS,
            AlgorithmProfile::Cnsa1,
        )
        .unwrap();
        let refused = std::cell::Cell::new(0);
        let expected = |service| {
            (service != Service::Sha384).then(|| {
                refused.set(refused.get() + 3);
                Error::AlgorithmRestricted { service }
            })
        };
        each_public!(gated(&expected, &mut 0));
        assert_eq!(refused.get(), 27);

        // The state is checked before the profile.
        enter_error_state("test");
        all_refuse(State::Error);
    });

    isolated_case(module_path!(), NAME, "operational", || {
        ensure_initialized();
        each_public!(gated(&|_| None, &mut 0));
    });
}
