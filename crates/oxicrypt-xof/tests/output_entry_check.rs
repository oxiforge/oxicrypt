//! `squeeze` on the SHAKE types checks the module state before it permutes
//! and before it looks at the order of the calls.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
mod common;

use common::{UNSIGNED_TEST_BINARY, ensure_initialized, isolated};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
};
use oxicrypt_sha::seam::{Function, calls};
use oxicrypt_xof::{Shake128, Shake256};

const PATTERN: u8 = 0x5a;

/// Requires a squeeze longer than the rate to refuse for the module state
/// `$current` with nothing permuted and nothing written.
macro_rules! assert_refused {
    ($object:expr, $current:expr) => {
        let mut out = [PATTERN; 400];
        let before = calls(Function::Keccak);
        assert_eq!(
            $object.squeeze(&mut out),
            Err(Error::NotOperational { current: $current })
        );
        assert_eq!(calls(Function::Keccak), before);
        assert_eq!(out, [PATTERN; 400]);
    };
}

#[test]
fn squeeze_refuses_after_the_module_failed() {
    isolated(
        module_path!(),
        "squeeze_refuses_after_the_module_failed",
        || {
            ensure_initialized();
            let mut a = Shake128::new().unwrap();
            let mut b = Shake256::new().unwrap();
            // Never finalized, so also out of order.
            let (mut c, mut d) = (a.clone(), b.clone());
            a.finalize();
            b.finalize();
            a.squeeze(&mut [0; 400]).unwrap();
            b.squeeze(&mut [0; 400]).unwrap();
            enter_error_state("test");
            assert_refused!(a, State::Error);
            assert_refused!(b, State::Error);
            assert_refused!(c, State::Error);
            assert_refused!(d, State::Error);
        },
    );
}

fn refused_on_another_thread() -> Result<(), SelfTestFailure> {
    let mut a = Shake128::new_internal().map_err(|_| SelfTestFailure)?;
    let mut b = Shake256::new_internal().map_err(|_| SelfTestFailure)?;
    a.finalize();
    b.finalize();
    let (mut c, mut d) = (a.clone(), b.clone());
    a.squeeze(&mut [0; 400]).map_err(|_| SelfTestFailure)?;
    b.squeeze(&mut [0; 400]).map_err(|_| SelfTestFailure)?;
    std::thread::spawn(move || {
        assert_refused!(c, State::SelfTest);
        assert_refused!(d, State::SelfTest);
    })
    .join()
    .map_err(|_| SelfTestFailure)
}

#[test]
fn squeeze_refuses_on_another_thread_during_the_self_tests() {
    isolated(
        module_path!(),
        "squeeze_refuses_on_another_thread_during_the_self_tests",
        || {
            initialize_with_tests(
                UNSIGNED_TEST_BINARY,
                &[KatEntry {
                    name: "squeeze on another thread in SelfTest",
                    run: refused_on_another_thread,
                }],
            )
            .unwrap();
        },
    );
}
