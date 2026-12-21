//! The acceleration setting through the public interface: when it is stored,
//! what it reads in each module state, and that the first initialization
//! decides it.
//!
//! Every test runs in a fresh process of its own (see [`isolated`]).

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{UNSIGNED_TEST_BINARY, isolated};
use oxicrypt_module::{
    Acceleration, AlgorithmProfile, Error, KatEntry, SelfTestFailure, State, acceleration,
    active_profile, enter_error_state, initialize_with, initialize_with_profile,
    initialize_with_tests, state,
};

/// What a self-test of the inventory observed.
static OBSERVED: Mutex<Option<(Acceleration, Acceleration)>> = Mutex::new(None);

/// What a call made by a self-test returned.
static REENTRANT: Mutex<Option<Result<(), Error>>> = Mutex::new(None);

/// Set immediately before the second thread calls the initializer.
static SECOND_CALLS: AtomicBool = AtomicBool::new(false);

/// Holds the first call inside its self-tests until the second is made.
#[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
fn waits_for_the_second_call() -> Result<(), SelfTestFailure> {
    while !SECOND_CALLS.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    // The flag precedes the call; give the call time to reach the module
    // while this one is still running its self-tests.
    std::thread::sleep(std::time::Duration::from_millis(50));
    Ok(())
}

/// Reads the setting on the initializing thread and on another.
#[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
fn observes_the_setting() -> Result<(), SelfTestFailure> {
    let other = std::thread::spawn(acceleration).join().unwrap();
    *OBSERVED.lock().unwrap() = Some((acceleration(), other));
    Ok(())
}

/// Enters the error state and reports success, so that every self-test
/// passes and the final transition fails.
#[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
fn latches_error_then_passes() -> Result<(), SelfTestFailure> {
    enter_error_state("a conditional self-test fired during initialisation");
    Ok(())
}

/// Calls the initializer again, on the thread that runs the self-tests.
#[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
fn initializes_again() -> Result<(), SelfTestFailure> {
    *REENTRANT.lock().unwrap() = Some(on(&[]));
    Ok(())
}

fn entry(name: &'static str, run: fn() -> Result<(), SelfTestFailure>) -> [KatEntry; 1] {
    [KatEntry { name, run }]
}

/// Initializes under CNSA 2.0 with the setting on.
fn on(tests: &[KatEntry]) -> Result<(), Error> {
    initialize_with(
        UNSIGNED_TEST_BINARY,
        tests,
        AlgorithmProfile::Cnsa2,
        Acceleration::On,
    )
}

fn off() -> Result<(), Error> {
    initialize_with(
        UNSIGNED_TEST_BINARY,
        &[],
        AlgorithmProfile::Unrestricted,
        Acceleration::Off,
    )
}

#[test]
fn off_until_every_self_test_has_passed_then_on() {
    isolated("off_until_every_self_test_has_passed_then_on", || {
        assert_eq!(acceleration(), Acceleration::Off);
        assert_eq!(on(&entry("observes", observes_the_setting)), Ok(()));
        assert_eq!(
            *OBSERVED.lock().unwrap(),
            Some((Acceleration::Off, Acceleration::Off))
        );
        assert_eq!(acceleration(), Acceleration::On);
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
    });
}

#[test]
fn initialize_with_profile_selects_off() {
    isolated("initialize_with_profile_selects_off", || {
        assert_eq!(
            initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2),
            Ok(())
        );
        assert_eq!(acceleration(), Acceleration::Off);
    });
}

#[test]
fn initialize_with_tests_selects_off() {
    isolated("initialize_with_tests_selects_off", || {
        assert_eq!(initialize_with_tests(UNSIGNED_TEST_BINARY, &[]), Ok(()));
        assert_eq!(acceleration(), Acceleration::Off);
    });
}

#[test]
fn a_failed_self_test_leaves_it_off() {
    isolated("a_failed_self_test_leaves_it_off", || {
        assert_eq!(
            on(&entry("fails", || Err(SelfTestFailure))),
            Err(Error::SelfTestFailed { test: "fails" })
        );
        assert_eq!(acceleration(), Acceleration::Off);
        assert_eq!(on(&[]), Err(Error::AlreadyFailed));
        assert_eq!(acceleration(), Acceleration::Off);
    });
}

#[test]
fn a_failed_final_transition_resets_profile_and_setting() {
    isolated(
        "a_failed_final_transition_resets_profile_and_setting",
        || {
            assert_eq!(
                on(&entry("latches", latches_error_then_passes)),
                Err(Error::NotOperational {
                    current: State::Error
                })
            );
            assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);
            assert_eq!(acceleration(), Acceleration::Off);
        },
    );
}

#[test]
fn the_first_setting_stays() {
    isolated("the_first_setting_stays", || {
        assert_eq!(on(&[]), Ok(()));
        assert_eq!(off(), Err(Error::AlreadyInitialized));
        assert_eq!(acceleration(), Acceleration::On);
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
    });
}

/// A second thread names the other setting and profile while the first
/// call's self-test is blocked. It waits for that call's outcome and changes
/// neither.
#[test]
fn a_concurrent_call_does_not_change_the_setting() {
    isolated("a_concurrent_call_does_not_change_the_setting", || {
        let first = std::thread::spawn(|| on(&entry("waits", waits_for_the_second_call)));
        while state() != State::SelfTest {
            std::thread::yield_now();
        }
        SECOND_CALLS.store(true, Ordering::Release);
        let second = off();
        assert_eq!(first.join().unwrap(), Ok(()));
        assert_eq!(second, Err(Error::AlreadyInitialized));
        assert_eq!(acceleration(), Acceleration::On);
        assert_eq!(active_profile(), AlgorithmProfile::Cnsa2);
    });
}

#[test]
fn an_empty_integrity_list_leaves_it_off() {
    isolated("an_empty_integrity_list_leaves_it_off", || {
        assert_eq!(
            initialize_with(&[], &[], AlgorithmProfile::Cnsa2, Acceleration::On),
            Err(Error::IntegrityNotAttested)
        );
        assert_eq!(state(), State::IntegrityUnverified);
        assert_eq!(acceleration(), Acceleration::Off);
    });
}

/// The inner call names `On` and the outer one `Off`, so a setting the inner
/// call stored would show.
#[test]
fn a_call_from_a_self_test_stores_nothing() {
    isolated("a_call_from_a_self_test_stores_nothing", || {
        assert_eq!(
            initialize_with(
                UNSIGNED_TEST_BINARY,
                &[
                    entry("initializes again", initializes_again),
                    entry("observes", observes_the_setting),
                ]
                .concat(),
                AlgorithmProfile::Unrestricted,
                Acceleration::Off,
            ),
            Ok(())
        );
        assert_eq!(
            *REENTRANT.lock().unwrap(),
            Some(Err(Error::NotOperational {
                current: State::SelfTest
            }))
        );
        assert_eq!(
            *OBSERVED.lock().unwrap(),
            Some((Acceleration::Off, Acceleration::Off))
        );
        assert_eq!(acceleration(), Acceleration::Off);
        assert_eq!(active_profile(), AlgorithmProfile::Unrestricted);
    });
}
