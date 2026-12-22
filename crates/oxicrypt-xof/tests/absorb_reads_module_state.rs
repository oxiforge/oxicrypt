//! `update` and `finalize` of a SHAKE object read the module state before
//! they permute: they run in the self-test and operational states on any
//! thread, and in any other permute nothing, zeroize the object and refuse
//! it. The wipe counter stands for the state reading zero: it counts only a
//! wipe that left zeros.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
mod common;

use common::{UNSIGNED_TEST_BINARY, ensure_initialized, isolated};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
};
use oxicrypt_sha::seam::{Function, Wipe, calls, wipes};
use oxicrypt_xof::{Shake128, Shake256};

const PATTERN: u8 = 0x5a;

/// Requires `$call` on `$object`, made after the module failed, to permute
/// nothing and to leave the object zeroized and refused.
macro_rules! assert_refused {
    ($object:ident, $call:expr) => {
        let (permutations, zeroized) = (calls(Function::Keccak), wipes(Wipe::Object));
        $call;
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

#[test]
fn absorb_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "absorb_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut a = Shake128::new().unwrap();
            let mut b = Shake256::new().unwrap();
            a.update(b"abc");
            b.update(b"abc");
            let (mut c, mut d) = (a.clone(), b.clone());

            enter_error_state("test");
            assert_refused!(a, a.update(&[1; 400]));
            assert_refused!(b, b.update(&[1; 400]));
            assert_refused!(c, c.finalize());
            assert_refused!(d, d.finalize());
        },
    );
}

/// The 32 bytes of SHAKE128 and of SHAKE256 of "abc", absorbed and padded on
/// a thread that does not run the self-tests.
fn absorb_in_self_test() -> Result<(), SelfTestFailure> {
    let (mut a, mut b) = (
        Shake128::new_internal().map_err(|_| SelfTestFailure)?,
        Shake256::new_internal().map_err(|_| SelfTestFailure)?,
    );
    let (mut on_thread_a, mut on_thread_b) = (a.clone(), b.clone());
    let (mut on_thread_a, mut on_thread_b) = std::thread::spawn(move || {
        on_thread_a.update(b"abc");
        on_thread_a.finalize();
        on_thread_b.update(b"abc");
        on_thread_b.finalize();
        (on_thread_a, on_thread_b)
    })
    .join()
    .map_err(|_| SelfTestFailure)?;
    a.update(b"abc");
    a.finalize();
    b.update(b"abc");
    b.finalize();

    let (mut expected, mut out) = ([0; 32], [0; 32]);
    a.squeeze(&mut expected).map_err(|_| SelfTestFailure)?;
    on_thread_a.squeeze(&mut out).map_err(|_| SelfTestFailure)?;
    assert_eq!(out, expected);
    b.squeeze(&mut expected).map_err(|_| SelfTestFailure)?;
    on_thread_b.squeeze(&mut out).map_err(|_| SelfTestFailure)?;
    assert_eq!(out, expected);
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
