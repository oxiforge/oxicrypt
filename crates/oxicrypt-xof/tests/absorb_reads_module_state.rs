//! `update` and `finalize` of a SHAKE object read the module state before
//! they permute: they run in the self-test and operational states on any
//! thread, and in any other permute nothing, zeroize the object and refuse
//! it. The wipe counter stands for the state reading zero: it counts only a
//! wipe that left zeros.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::unnecessary_wraps
)]

#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
mod common;

use common::{UNSIGNED_TEST_BINARY, ensure_initialized, isolated, isolated_case};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
};
use oxicrypt_sha::seam::{Function, Wipe, admissions, calls, wipes};
use oxicrypt_xof::{Shake128, Shake256};

const PATTERN: u8 = 0x5a;

/// Requires `$call` to read the module state once, whatever the number of
/// blocks it absorbs.
macro_rules! assert_reads_once {
    ($call:expr) => {
        let before = admissions();
        $call;
        assert_eq!(admissions() - before, 1);
    };
}

/// Requires `$call` on `$object`, made after the module failed, and an
/// update after it to permute nothing and to leave the object zeroized and
/// refused.
macro_rules! assert_refused {
    ($object:ident, $call:expr) => {
        let permutations = calls(Function::Keccak);
        let zeroized = wipes(Wipe::Object);
        assert_reads_once!($call);
        assert_eq!(calls(Function::Keccak), permutations);
        assert!(wipes(Wipe::Object) > zeroized);
        let zeroized = wipes(Wipe::Object);
        $object.update(&[1; 400]);
        assert_eq!(calls(Function::Keccak), permutations);
        assert!(wipes(Wipe::Object) > zeroized);
        let mut out = [PATTERN; 40];
        assert_eq!(
            $object.squeeze(&mut out),
            Err(Error::NotOperational {
                current: State::Error
            })
        );
        assert_eq!(out, [PATTERN; 40]);
    };
}

macro_rules! refusal_case {
    ($count:ident, $type:ident) => {
        isolated_case(
            module_path!(),
            "absorb_refuses_after_the_module_failed",
            stringify!($type),
            || {
                ensure_initialized();
                let mut updated = $type::new().unwrap();
                updated.update(b"abc");
                let mut finalized = updated.clone();
                let mut whole = updated.clone();
                assert_reads_once!(whole.update(&[1; 400]));
                assert_reads_once!(whole.finalize());

                enter_error_state("test");
                assert_refused!(updated, updated.update(&[1; 400]));
                assert_refused!(finalized, finalized.finalize());
            },
        );
        $count += 1;
    };
}

#[test]
fn absorb_refuses_after_the_module_failed() {
    let mut types = 0;
    refusal_case!(types, Shake128);
    refusal_case!(types, Shake256);
    assert_eq!(types, 2);
}

/// Requires 32 bytes of output of "abc", absorbed and padded on a thread that
/// does not run the self-tests, to equal those of the thread that does.
macro_rules! absorbs_on_another_thread {
    ($count:ident, $type:ident) => {
        let mut here = $type::new_internal().unwrap();
        let mut there = here.clone();
        let mut there = std::thread::spawn(move || {
            there.update(b"abc");
            there.finalize();
            there
        })
        .join()
        .unwrap();
        here.update(b"abc");
        here.finalize();

        let (mut expected, mut out) = ([0; 32], [0; 32]);
        here.squeeze(&mut expected).unwrap();
        there.squeeze(&mut out).unwrap();
        assert_eq!(out, expected);
        $count += 1;
    };
}

fn absorb_in_self_test() -> Result<(), SelfTestFailure> {
    let mut types = 0;
    absorbs_on_another_thread!(types, Shake128);
    absorbs_on_another_thread!(types, Shake256);
    assert_eq!(types, 2);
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
