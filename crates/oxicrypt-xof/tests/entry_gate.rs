//! `Shake128::new`, `Shake256::new` and the four one-shot functions check the
//! module state and then the profile, and write nothing when either refuses.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
mod common;

use common::{PROFILES, REFUSING, UNSIGNED_TEST_BINARY, ensure_initialized, enter, isolated_case};
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, SelfTestFailure, Service, State, enter_error_state,
    initialize_with_profile, initialize_with_tests,
};
use oxicrypt_xof::{Shake128, Shake256, shake128, shake128_into, shake256, shake256_into};

const NAME: &str = "every_function_checks_state_then_profile";

type Call = fn() -> Result<(), Error>;

/// Calls `into` and requires a refusal to leave its output unchanged.
fn unwritten(into: fn(&[u8], &mut [u8]) -> Result<(), Error>) -> Result<(), Error> {
    let mut out = [0x5a; 200];
    let result = into(b"abc", &mut out);
    assert_eq!(out == [0x5a; 200], result.is_err());
    result
}

/// The six functions, each with its service.
const FUNCTIONS: [(Service, Call); 6] = [
    (Service::Shake128, || Shake128::new().map(drop)),
    (Service::Shake256, || Shake256::new().map(drop)),
    (Service::Shake128, || shake128::<32>(b"abc").map(drop)),
    (Service::Shake256, || shake256::<32>(b"abc").map(drop)),
    (Service::Shake128, || unwritten(shake128_into)),
    (Service::Shake256, || unwritten(shake256_into)),
];

fn all_refuse(current: State) {
    for (service, call) in FUNCTIONS {
        assert_eq!(
            call(),
            Err(Error::NotOperational { current }),
            "{service:?}"
        );
    }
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
    for (case, profile) in PROFILES {
        if profile == AlgorithmProfile::Unrestricted {
            continue;
        }
        isolated_case(module_path!(), NAME, case, || {
            initialize_with_profile(UNSIGNED_TEST_BINARY, oxicrypt_xof::KATS, profile).unwrap();
            for (service, call) in FUNCTIONS {
                assert_eq!(call(), Err(Error::AlgorithmRestricted { service }));
            }
            // The state is checked before the profile.
            enter_error_state("test");
            all_refuse(State::Error);
        });
    }
    isolated_case(module_path!(), NAME, "operational", || {
        ensure_initialized();
        for (service, call) in FUNCTIONS {
            assert_eq!(call(), Ok(()), "{service:?}");
        }
    });
}
