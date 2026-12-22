//! `Hmac::finalize_into` checks the module state before it computes: a
//! refused call compresses nothing, writes nothing and zeroizes the object it
//! consumed.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{
    Counted, Mac, UNSIGNED_TEST_BINARY, each_counted, each_mac, ensure_initialized, enter, fed,
    isolated, isolated_case, pattern_out,
};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
    require_self_test_started_token,
};
use oxicrypt_sha::seam::{Wipe, all_calls, wipes};

/// Requires `finalize_into` to refuse `mac` for the module state `current`.
fn assert_refused<T: Mac>(mac: T, current: State) {
    let (calls, objects) = (all_calls(), wipes(Wipe::Object));
    let mut out = pattern_out::<T>();
    assert_eq!(
        mac.into(&mut out),
        Err(Error::NotOperational { current }),
        "{}",
        T::NAME
    );
    assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
    // The two hash states.
    assert_eq!(wipes(Wipe::Object), objects + 2, "{}", T::NAME);
    assert_eq!(all_calls(), calls, "{} compressed", T::NAME);
}

type Later = Vec<Box<dyn FnOnce()>>;

/// A keyed object, one already finalized and one without a key, each checked
/// once the module has failed.
fn queue<T: Mac + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let keyed = fed::<T>();
    let mut finished = fed::<T>();
    finished
        .in_place(&started, &mut pattern_out::<T>())
        .unwrap();
    later.push(Box::new(move || {
        assert_refused(keyed, State::Error);
        assert_refused(finished, State::Error);
        assert_refused(T::unkeyed(), State::Error);
    }));
}

fn queue_past_bound<T: Counted + 'static>(later: &mut Later) {
    let mut mac = fed::<T>();
    mac.preset(T::HASH_BOUND);
    mac.feed(&[1]);
    later.push(Box::new(move || assert_refused(mac, State::Error)));
}

#[test]
fn output_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "output_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut later = Later::new();
            assert_eq!(each_mac!(queue(&mut later)), 11);
            assert_eq!(each_counted!(queue_past_bound(&mut later)), 7);
            enter_error_state("test");
            for check in later {
                check();
            }
        },
    );
}

fn unkeyed_refused<T: Mac>(current: State) {
    assert_refused(T::unkeyed(), current);
}

#[test]
fn output_refuses_before_initialization_and_unverified() {
    for (case, state) in common::REFUSING {
        if state == State::Error {
            continue;
        }
        isolated_case(
            module_path!(),
            "output_refuses_before_initialization_and_unverified",
            case,
            || {
                enter(state);
                assert_eq!(each_mac!(unkeyed_refused(state)), 11);
            },
        );
    }
}

fn refused_on_another_thread<T: Mac + Send + 'static>() {
    let mac = fed::<T>();
    std::thread::spawn(|| assert_refused(mac, State::SelfTest))
        .join()
        .unwrap();
}

fn refuse_in_self_test() -> Result<(), SelfTestFailure> {
    match each_mac!(refused_on_another_thread()) {
        11 => Ok(()),
        _ => Err(SelfTestFailure),
    }
}

#[test]
fn output_refuses_on_another_thread_during_the_self_tests() {
    isolated(
        module_path!(),
        "output_refuses_on_another_thread_during_the_self_tests",
        || {
            initialize_with_tests(
                UNSIGNED_TEST_BINARY,
                &[KatEntry {
                    name: "output on another thread in SelfTest",
                    run: refuse_in_self_test,
                }],
            )
            .unwrap();
        },
    );
}

fn returns_known_answer<T: Mac>() {
    let mut out = pattern_out::<T>();
    fed::<T>().into(&mut out).unwrap();
    assert_eq!(out, T::VECTOR[2], "{}", T::NAME);
}

#[test]
fn output_returns_while_operational() {
    isolated(module_path!(), "output_returns_while_operational", || {
        ensure_initialized();
        assert_eq!(each_mac!(returns_known_answer()), 11);
    });
}
