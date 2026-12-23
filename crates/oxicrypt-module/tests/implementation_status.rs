//! `implementation_status` over a list built here: before initialization,
//! after a failed one and under each setting; and the module after an
//! implementation's self-test failed.
//!
//! Every test runs in a fresh process of its own (see [`isolated`]).

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::ffi::CStr;

use common::{UNSIGNED_TEST_BINARY, isolated};
use oxicrypt_module::ImplementationStatus::{NotTested, Selected, Tested};
use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Error, Implementation, ImplementationStatus, KatEntry,
    SelfTestFailure, State, acceleration, implementation_status, initialize_with,
};

fn yes() -> bool {
    true
}

fn no() -> bool {
    false
}

const fn entry(
    algorithm: &'static CStr,
    name: &'static CStr,
    accelerated: bool,
    tested: fn() -> bool,
) -> Implementation {
    Implementation {
        algorithm,
        name,
        accelerated,
        tested,
        self_test: "a self-test",
    }
}

/// Three operations: two tested accelerated implementations; one untested
/// accelerated implementation; and an untested portable implementation
/// beside a tested accelerated one.
const LIST: [Implementation; 7] = [
    entry(c"one", c"one-a", true, yes),
    entry(c"one", c"one-b", true, yes),
    entry(c"one", c"portable", false, yes),
    entry(c"two", c"two-a", true, no),
    entry(c"two", c"portable", false, yes),
    entry(c"three", c"three-a", true, yes),
    entry(c"three", c"portable", false, no),
];

fn statuses() -> Vec<Result<ImplementationStatus, Error>> {
    LIST.iter()
        .map(|entry| implementation_status(&LIST, entry))
        .collect()
}

fn initialize(tests: &[KatEntry], acceleration: Acceleration) -> Result<(), Error> {
    initialize_with(
        UNSIGNED_TEST_BINARY,
        tests,
        AlgorithmProfile::Unrestricted,
        acceleration,
    )
}

fn refused_in(current: State) -> [Result<ImplementationStatus, Error>; 7] {
    [Err(Error::NotOperational { current }); 7]
}

#[test]
fn refused_before_initialization() {
    isolated("refused_before_initialization", || {
        assert_eq!(statuses(), refused_in(State::PowerOff));
    });
}

#[test]
fn refused_after_a_failed_initialization() {
    isolated("refused_after_a_failed_initialization", || {
        let failing = [KatEntry {
            name: "fails",
            run: || Err(SelfTestFailure),
        }];
        assert_eq!(
            initialize(&failing, Acceleration::On),
            Err(Error::SelfTestFailed { test: "fails" })
        );
        assert_eq!(statuses(), refused_in(State::Error));
    });
}

/// The self-tests of the hash functions, that of an accelerated
/// implementation failing: the module does not fall back to the portable one.
#[test]
fn failed_implementation_self_test() {
    isolated("failed_implementation_self_test", || {
        let list = oxicrypt_sha::IMPLEMENTATIONS;
        let failing = list.iter().find(|entry| entry.accelerated).unwrap();
        let mut inventory = oxicrypt_sha::KATS.to_vec();
        let entry = inventory
            .iter_mut()
            .find(|kat| kat.name == failing.self_test)
            .unwrap();
        entry.run = || Err(SelfTestFailure);

        assert_eq!(
            initialize(&inventory, Acceleration::On),
            Err(Error::SelfTestFailed {
                test: failing.self_test
            })
        );
        let current = State::Error;
        assert_eq!(
            oxicrypt_sha::sha256(b"abc"),
            Err(Error::NotOperational { current })
        );
        assert_eq!(
            implementation_status(list, failing),
            Err(Error::NotOperational { current })
        );
        assert_eq!(acceleration(), Acceleration::Off);
    });
}

#[test]
fn off_selects_each_tested_portable_entry() {
    isolated("off_selects_each_tested_portable_entry", || {
        initialize(&[], Acceleration::Off).unwrap();
        assert_eq!(
            statuses(),
            [
                Tested, Tested, Selected, NotTested, Selected, Tested, NotTested
            ]
            .map(Ok)
        );
    });
}

#[test]
fn on_selects_the_first_tested_entry_of_each_operation() {
    isolated(
        "on_selects_the_first_tested_entry_of_each_operation",
        || {
            initialize(&[], Acceleration::On).unwrap();
            assert_eq!(
                statuses(),
                [
                    Selected, Tested, Tested, NotTested, Selected, Selected, NotTested
                ]
                .map(Ok)
            );
        },
    );
}

#[test]
fn three_implementations_of_one_operation() {
    const ONE_OPERATION: [Implementation; 3] = [
        entry(c"one", c"one-a", true, no),
        entry(c"one", c"one-b", true, yes),
        entry(c"one", c"portable", false, yes),
    ];
    isolated("three_implementations_of_one_operation", || {
        initialize(&[], Acceleration::On).unwrap();
        assert_eq!(
            ONE_OPERATION
                .each_ref()
                .map(|entry| implementation_status(&ONE_OPERATION, entry)),
            [NotTested, Selected, Tested].map(Ok)
        );
    });
}
