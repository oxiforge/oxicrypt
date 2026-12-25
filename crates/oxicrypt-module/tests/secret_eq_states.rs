//! `secret_eq` in each module state, where a refused call compares nothing,
//! under each profile, and when the module fails between the comparison and
//! the final state check.
//!
//! Every test runs in a fresh process of its own (see [`isolated`]).

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Mutex;

use common::{UNSIGNED_TEST_BINARY, isolated};
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, SelfTestFailure, State, active_profile, enter_error_state,
    initialize_with_profile, seam, secret_eq, state,
};

/// Pairs of strings, and whether they are equal.
const PAIRS: [(&[u8], &[u8], bool); 6] = [
    (b"", b"", true),
    (b"0123456789abcdef", b"0123456789abcdef", true),
    (b"0123456789abcdef", b"1123456789abcdef", false),
    (b"0123456789abcdef", b"0123456789abcdee", false),
    (b"0123456789abcdef", b"0123456789abcde", false),
    (b"", b"0", false),
];

/// What `secret_eq` returned for each of [`PAIRS`], and the accumulators that
/// the calls wiped: one for each comparison of strings of equal length.
type Calls = (Vec<Result<bool, Error>>, Option<u64>);

/// The calls made inside a self-test.
static IN_SELF_TEST: Mutex<Calls> = Mutex::new((Vec::new(), None));

fn calls() -> Calls {
    let before = seam::wipes();
    let answers = PAIRS.iter().map(|(a, b, _)| secret_eq(a, b)).collect();
    (answers, seam::wipes().checked_sub(before))
}

/// Every call refused before it compared anything.
fn refusals(current: State) -> Calls {
    let refused = PAIRS
        .iter()
        .map(|_| Err(Error::NotOperational { current }))
        .collect();
    (refused, Some(0))
}

fn initialize(tests: &[KatEntry], profile: AlgorithmProfile) -> Result<(), Error> {
    initialize_with_profile(UNSIGNED_TEST_BINARY, tests, profile)
}

/// Compares on the thread that runs the self-tests.
fn compares_in_self_test() -> Result<(), SelfTestFailure> {
    if state() != State::SelfTest {
        return Err(SelfTestFailure);
    }
    *IN_SELF_TEST.lock().unwrap() = calls();
    Ok(())
}

#[test]
fn refuses_in_power_off() {
    isolated("refuses_in_power_off", || {
        assert_eq!(state(), State::PowerOff);
        assert_eq!(calls(), refusals(State::PowerOff));
    });
}

#[test]
fn refuses_in_self_test() {
    isolated("refuses_in_self_test", || {
        let compares = [KatEntry {
            name: "compares",
            run: compares_in_self_test,
        }];
        assert_eq!(
            initialize(&compares, AlgorithmProfile::Unrestricted),
            Ok(())
        );
        assert_eq!(*IN_SELF_TEST.lock().unwrap(), refusals(State::SelfTest));
    });
}

#[test]
fn refuses_in_error() {
    isolated("refuses_in_error", || {
        assert_eq!(initialize(&[], AlgorithmProfile::Unrestricted), Ok(()));
        enter_error_state("the state under test");
        assert_eq!(calls(), refusals(State::Error));
    });
}

#[test]
fn refuses_in_integrity_unverified() {
    isolated("refuses_in_integrity_unverified", || {
        assert_eq!(
            initialize_with_profile(&[], &[], AlgorithmProfile::Unrestricted),
            Err(Error::IntegrityNotAttested)
        );
        assert_eq!(calls(), refusals(State::IntegrityUnverified));
    });
}

/// Every answer in an operational module under `profile`.
fn answers_under(profile: AlgorithmProfile) {
    assert_eq!(initialize(&[], profile), Ok(()));
    assert_eq!(active_profile(), profile);
    let expected = PAIRS.iter().map(|(_, _, equal)| Ok(*equal)).collect();
    let compared = PAIRS.iter().filter(|(a, b, _)| a.len() == b.len()).count();
    assert_eq!(calls(), (expected, u64::try_from(compared).ok()));
}

#[test]
fn answers_under_unrestricted() {
    isolated("answers_under_unrestricted", || {
        answers_under(AlgorithmProfile::Unrestricted);
    });
}

#[test]
fn answers_under_cnsa2() {
    isolated("answers_under_cnsa2", || {
        answers_under(AlgorithmProfile::Cnsa2);
    });
}

#[test]
fn answers_under_cnsa1() {
    isolated("answers_under_cnsa1", || {
        answers_under(AlgorithmProfile::Cnsa1);
    });
}

#[test]
fn answers_under_migration() {
    isolated("answers_under_migration", || {
        answers_under(AlgorithmProfile::Migration);
    });
}

/// The module fails after the comparison of `a` and `b`, which are `equal`,
/// and the refusal replaces the answer. That the refused call wiped one
/// accumulator shows that it made the comparison before its final state
/// check.
fn failure_replaces_the_answer(a: &[u8], b: &[u8], equal: bool) {
    assert_eq!(initialize(&[], AlgorithmProfile::Unrestricted), Ok(()));
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(secret_eq(a, b), Ok(equal));
    seam::fail_after_comparison();
    assert_eq!(state(), State::Operational);
    let before = seam::wipes();
    assert_eq!(
        secret_eq(a, b),
        Err(Error::NotOperational {
            current: State::Error
        })
    );
    assert_eq!(
        seam::wipes().checked_sub(before),
        Some(1),
        "comparisons of the refused call"
    );
}

#[test]
fn failure_after_the_comparison_replaces_equal() {
    isolated("failure_after_the_comparison_replaces_equal", || {
        failure_replaces_the_answer(b"0123456789abcdef", b"0123456789abcdef", true);
    });
}

#[test]
fn failure_after_the_comparison_replaces_unequal() {
    isolated("failure_after_the_comparison_replaces_unequal", || {
        failure_replaces_the_answer(b"0123456789abcdef", b"0123456789abcdee", false);
    });
}
