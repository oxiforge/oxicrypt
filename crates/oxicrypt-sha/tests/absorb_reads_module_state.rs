//! An absorbing call reads the module state before it compresses: it runs in
//! the self-test and operational states on any thread, and in any other
//! compresses nothing, zeroizes the object and refuses it.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]

#[path = "digests/mod.rs"]
mod common;

use common::{
    Digest, PATTERN, PublicDigest, UNSIGNED_TEST_BINARY, each_digest, each_public,
    ensure_initialized, isolated, pattern,
};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
    require_self_test_started_token,
};
use oxicrypt_sha::keccak::{Sponge, Sponge4};
use oxicrypt_sha::seam::{Inspect, all_calls};

const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// Work to do once the module has failed.
type Later = Vec<Box<dyn FnOnce()>>;

/// Absorbs while the module is operational; the queued check updates the
/// object after it failed.
fn queue<T: Digest + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let mut h = T::internal().unwrap();
    h.feed(&pattern(T::BLOCK + 3));
    assert!(!h.reads_zero());
    later.push(Box::new(move || {
        let before = all_calls();
        for _ in 0..2 {
            h.feed(&pattern(2 * T::BLOCK));
            assert_eq!(all_calls(), before, "{} compressed", T::NAME);
            assert!(h.reads_zero(), "{}", T::NAME);
        }
        let mut out = vec![PATTERN; T::LEN];
        assert_eq!(h.clone().into_with(&started, &mut out), Err(FAILED));
        assert_eq!(h.in_place(&started, &mut out), Err(FAILED));
        assert_eq!(out, vec![PATTERN; T::LEN], "{}", T::NAME);
    }));
}

fn queue_public<T: PublicDigest + 'static>(later: &mut Later) {
    let h = T::internal().unwrap();
    later.push(Box::new(move || {
        let mut h = h;
        h.feed(b"abc");
        assert_eq!(h.clone().by_value(), Err(FAILED));
        let mut out = vec![PATTERN; T::LEN];
        assert_eq!(h.into(&mut out), Err(FAILED));
        assert_eq!(out, vec![PATTERN; T::LEN], "{}", T::NAME);
    }));
}

#[test]
fn absorb_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "absorb_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut later = Later::new();
            assert_eq!(each_digest!(queue(&mut later)), 11);
            assert_eq!(each_public!(queue_public(&mut later)), 10);
            let mut sponge = Sponge::<136>::new_internal().unwrap();
            sponge.absorb(b"abc");
            let mut sponge4 = Sponge4::<136>::new_internal().unwrap();
            sponge4.absorb_4([b"abc"; 4]);

            enter_error_state("test");
            for check in later {
                check();
            }
            let before = all_calls();
            sponge.absorb(&pattern(300));
            assert!(sponge.reads_zero());
            let mut out = [PATTERN; 40];
            assert_eq!(sponge.squeeze(&mut out), Err(FAILED));
            assert_eq!(out, [PATTERN; 40]);
            sponge4.absorb_4([&pattern(300); 4]);
            assert!(sponge4.reads_zero());
            assert_eq!(all_calls(), before);
        },
    );
}

fn absorbs_on_another_thread<T: Digest + Send + 'static>() {
    let started = require_self_test_started_token().unwrap();
    let h = std::thread::spawn(|| {
        let mut h = T::initial();
        h.feed(T::VECTOR.0);
        h
    })
    .join()
    .unwrap();
    assert_eq!(h.with(&started), T::VECTOR.1, "{}", T::NAME);
}

fn absorb_in_self_test() -> Result<(), SelfTestFailure> {
    assert_eq!(each_digest!(absorbs_on_another_thread()), 11);
    Ok(())
}

#[test]
fn absorb_runs_on_any_thread_during_the_self_tests() {
    isolated(
        module_path!(),
        "absorb_runs_on_any_thread_during_the_self_tests",
        || {
            initialize_with_tests(
                UNSIGNED_TEST_BINARY,
                &[KatEntry {
                    name: "absorb on another thread in SelfTest",
                    run: absorb_in_self_test,
                }],
            )
            .unwrap();
        },
    );
}

fn initial_state_absorbs_nothing<T: Digest>() {
    let mut h = T::initial();
    h.feed(&pattern(T::BLOCK + 3));
    assert_eq!(all_calls(), 0, "{} compressed", T::NAME);
    assert!(h.reads_zero(), "{}", T::NAME);
}

#[test]
fn absorb_refuses_before_initialization_and_unverified() {
    for (case, state) in common::REFUSING {
        if state == State::Error {
            continue;
        }
        common::isolated_case(
            module_path!(),
            "absorb_refuses_before_initialization_and_unverified",
            case,
            || {
                common::enter(state);
                assert_eq!(each_digest!(initial_state_absorbs_nothing()), 11);
            },
        );
    }
}
