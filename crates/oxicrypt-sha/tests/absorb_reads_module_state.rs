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
use oxicrypt_sha::seam::{Inspect, admissions, all_calls};
use oxicrypt_test_vectors::{SHAKE128_MSG, SHAKE128_OUT};

const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// Work to do once the module has failed.
type Later = Vec<Box<dyn FnOnce()>>;

/// Requires `absorb`, one absorbing call, to read the module state once.
fn reads_once(absorb: impl FnOnce()) {
    let before = admissions();
    absorb();
    assert_eq!(admissions() - before, 1);
}

/// Absorbs while the module is operational; the queued check updates the
/// object after it failed.
fn queue<T: Digest + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    let mut h = T::internal().unwrap();
    reads_once(|| h.feed(&pattern(2 * T::BLOCK + 3)));
    assert!(!h.reads_zero());
    later.push(Box::new(move || {
        let before = all_calls();
        reads_once(|| h.feed(&pattern(2 * T::BLOCK)));
        assert_eq!(all_calls(), before, "{} compressed", T::NAME);
        assert!(h.reads_zero(), "{}", T::NAME);
        // A refused object may ignore a later update without a read.
        h.feed(&pattern(2 * T::BLOCK));
        assert_eq!(all_calls(), before, "{} compressed", T::NAME);
        assert!(h.reads_zero(), "{}", T::NAME);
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
            reads_once(|| sponge.absorb(&pattern(300)));
            let mut sponge4 = Sponge4::<136>::new_internal().unwrap();
            reads_once(|| sponge4.absorb_4([&pattern(300); 4]));

            enter_error_state("test");
            for check in later {
                check();
            }
            let before = all_calls();
            for _ in 0..2 {
                reads_once(|| sponge.absorb(&pattern(300)));
                assert!(sponge.reads_zero());
                reads_once(|| sponge4.absorb_4([&pattern(300); 4]));
                assert!(sponge4.reads_zero());
            }
            let mut out = [PATTERN; 40];
            assert_eq!(sponge.squeeze(&mut out), Err(FAILED));
            assert_eq!(out, [PATTERN; 40]);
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

/// The two sponges at the rate of SHAKE128, over its NIST message.
fn sponges_absorb_on_another_thread() {
    let mut sponge = Sponge::<168>::new_internal().unwrap();
    let mut sponge4 = Sponge4::<168>::new_internal().unwrap();
    let (mut sponge, mut sponge4) = std::thread::spawn(move || {
        sponge.absorb(&SHAKE128_MSG);
        sponge4.absorb_4([SHAKE128_MSG.as_slice(); 4]);
        (sponge, sponge4)
    })
    .join()
    .unwrap();

    let mut out = [0; SHAKE128_OUT.len()];
    sponge.finalize(0x1f);
    sponge.squeeze(&mut out).unwrap();
    assert_eq!(out, SHAKE128_OUT);
    let mut outs = [[0; SHAKE128_OUT.len()]; 4];
    sponge4.finalize_4(0x1f);
    sponge4.squeeze_4(outs.each_mut().map(<[u8; _]>::as_mut_slice));
    assert_eq!(outs, [SHAKE128_OUT; 4]);
}

fn absorb_in_self_test() -> Result<(), SelfTestFailure> {
    assert_eq!(each_digest!(absorbs_on_another_thread()), 11);
    sponges_absorb_on_another_thread();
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
