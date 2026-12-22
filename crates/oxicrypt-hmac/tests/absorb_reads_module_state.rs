//! `Hmac::update` reads the module state before it compresses: it runs in the
//! self-test and operational states on any thread, and in any other
//! compresses nothing, zeroizes both hash states and refuses the object.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]

#[path = "macs/mod.rs"]
mod common;

use common::{
    FAILED, Mac, UNSIGNED_TEST_BINARY, counting, each_mac, ensure_initialized, fed, isolated,
    pattern_out,
};
use oxicrypt_module::{
    KatEntry, SelfTestFailure, enter_error_state, initialize_with_tests,
    require_self_test_started_token,
};
use oxicrypt_sha::seam::all_calls;

/// Work to do once the module has failed.
type Later = Vec<Box<dyn FnOnce()>>;

/// Absorbs while the module is operational; the queued check updates the
/// object after it failed.
fn queue<T: Mac + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let mut objects = [fed::<T>(), fed::<T>(), fed::<T>()];
    assert!(!objects[0].reads_zero());
    later.push(Box::new(move || {
        for mac in &mut objects {
            let before = all_calls();
            for _ in 0..2 {
                mac.feed(&counting(2 * T::BLOCK));
                assert_eq!(all_calls(), before, "{} compressed", T::NAME);
                assert!(mac.reads_zero(), "{}", T::NAME);
                assert_eq!(mac.phase_name(), "refused");
            }
        }
        let [into, into_with, mut in_place] = objects;
        let mut out = pattern_out::<T>();
        assert_eq!(into.into(&mut out), Err(FAILED), "{}", T::NAME);
        assert_eq!(into_with.into_with(&started, &mut out), Err(FAILED));
        assert_eq!(in_place.in_place(&started, &mut out), Err(FAILED));
        assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
        assert!(in_place.reads_zero(), "{}", T::NAME);
    }));
}

#[test]
fn update_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "update_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut later = Later::new();
            assert_eq!(each_mac!(queue(&mut later)), 11);
            enter_error_state("test");
            for check in later {
                check();
            }
        },
    );
}

fn absorbs_on_another_thread<T: Mac + Send + 'static>() {
    let started = require_self_test_started_token().unwrap();
    let [key, msg, expected] = T::VECTOR;
    let mut mac = T::internal(key).unwrap();
    let mac = std::thread::spawn(move || {
        mac.feed(msg);
        mac
    })
    .join()
    .unwrap();
    let mut out = pattern_out::<T>();
    mac.into_with(&started, &mut out).unwrap();
    assert_eq!(out, expected, "{}", T::NAME);
}

fn absorb_in_self_test() -> Result<(), SelfTestFailure> {
    assert_eq!(each_mac!(absorbs_on_another_thread()), 11);
    Ok(())
}

#[test]
fn update_runs_on_any_thread_during_the_self_tests() {
    isolated(
        module_path!(),
        "update_runs_on_any_thread_during_the_self_tests",
        || {
            initialize_with_tests(
                UNSIGNED_TEST_BINARY,
                &[KatEntry {
                    name: "update on another thread in SelfTest",
                    run: absorb_in_self_test,
                }],
            )
            .unwrap();
        },
    );
}
