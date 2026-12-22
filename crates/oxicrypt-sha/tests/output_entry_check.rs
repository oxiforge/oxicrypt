//! `finalize_into` and `finalize` on the ten digests check the module state
//! before they compute: a refused call compresses nothing, writes nothing
//! and zeroizes the object it consumed.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "digests/mod.rs"]
mod common;

use common::{
    Counted, PATTERN, PublicDigest, UNSIGNED_TEST_BINARY, each_public, ensure_initialized,
    isolated, isolated_case, pattern,
};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
    require_self_test_started_token,
};
use oxicrypt_sha::seam::{Wipe, all_calls, wipes};

/// Requires both output methods to refuse `h` for the module state `current`.
fn assert_refused<T: PublicDigest>(h: T, current: State) {
    let refused = Error::NotOperational { current };
    let (calls, objects) = (all_calls(), wipes(Wipe::Object));
    let copy = h.clone();
    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(h.into(&mut out), Err(refused), "{}", T::NAME);
    assert_eq!(out, vec![PATTERN; T::LEN], "{}", T::NAME);
    assert_eq!(wipes(Wipe::Object), objects + 1, "{}", T::NAME);
    assert_eq!(copy.by_value(), Err(refused), "{}", T::NAME);
    assert_eq!(wipes(Wipe::Object), objects + 2, "{}", T::NAME);
    assert_eq!(all_calls(), calls, "{} compressed", T::NAME);
}

type Later = Vec<Box<dyn FnOnce()>>;

/// An absorbed object, and one already refused for its input, both checked
/// once the module has failed.
fn queue<T: PublicDigest + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let mut h = T::internal().unwrap();
    h.feed(&pattern(T::BLOCK + 3));
    let mut finished = h.clone();
    finished.in_place(&started, &mut vec![0; T::LEN]).unwrap();
    later.push(Box::new(move || {
        assert_refused(h, State::Error);
        assert_refused(finished, State::Error);
    }));
}

fn queue_past_bound<T: PublicDigest + Counted + 'static>(later: &mut Later) {
    let mut h = T::internal().unwrap();
    h.preset(T::BOUND);
    h.feed(&[1]);
    later.push(Box::new(move || assert_refused(h, State::Error)));
}

#[test]
fn output_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "output_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut later = Later::new();
            assert_eq!(each_public!(queue(&mut later)), 10);
            queue_past_bound::<oxicrypt_sha::Sha224>(&mut later);
            queue_past_bound::<oxicrypt_sha::Sha256>(&mut later);
            queue_past_bound::<oxicrypt_sha::Sha384>(&mut later);
            queue_past_bound::<oxicrypt_sha::Sha512>(&mut later);
            queue_past_bound::<oxicrypt_sha::Sha512_224>(&mut later);
            queue_past_bound::<oxicrypt_sha::Sha512_256>(&mut later);
            enter_error_state("test");
            for check in later {
                check();
            }
        },
    );
}

fn initial_refused<T: PublicDigest>(current: State) {
    assert_refused(T::initial(), current);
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
                common::enter(state);
                assert_eq!(each_public!(initial_refused(state)), 10);
            },
        );
    }
}

fn by_value_returns<T: PublicDigest>() {
    let mut h = T::internal().unwrap();
    h.feed(T::VECTOR.0);
    assert_eq!(h.by_value().unwrap(), T::VECTOR.1, "{}", T::NAME);
}

fn refused_on_another_thread() -> Result<(), SelfTestFailure> {
    assert_eq!(each_public!(by_value_returns()), 10);
    std::thread::spawn(|| {
        assert_eq!(each_public!(initial_refused(State::SelfTest)), 10);
    })
    .join()
    .map_err(|_| SelfTestFailure)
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
                    run: refused_on_another_thread,
                }],
            )
            .unwrap();
        },
    );
}

fn returns_known_answer<T: PublicDigest>() {
    let mut out = vec![0; T::LEN];
    let mut h = T::gated().unwrap();
    h.feed(T::VECTOR.0);
    h.into(&mut out).unwrap();
    assert_eq!(out, T::VECTOR.1, "{}", T::NAME);
}

#[test]
fn output_returns_while_operational() {
    isolated(module_path!(), "output_returns_while_operational", || {
        ensure_initialized();
        assert_eq!(each_public!(by_value_returns()), 10);
        assert_eq!(each_public!(returns_known_answer()), 10);
    });
}
