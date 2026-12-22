//! `squeeze` and `into_reader` of the SHAKE types, and `squeeze` of the
//! readers, check the module state before they permute and before they look
//! at the order of the calls.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "../../oxicrypt-sha/tests/common/mod.rs"]
mod common;

use common::{UNSIGNED_TEST_BINARY, ensure_initialized, isolated, isolated_case};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
};
use oxicrypt_sha::seam::{Function, Wipe, calls, wipes};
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

/// Requires `into_reader` to refuse for the module state `$current` with
/// nothing permuted and the object zeroized.
macro_rules! assert_no_reader {
    ($object:expr, $current:expr) => {
        let object = $object;
        let (permutations, zeroized) = (calls(Function::Keccak), wipes(Wipe::Object));
        assert_eq!(
            object.into_reader().map(drop),
            Err(Error::NotOperational { current: $current })
        );
        assert_eq!(calls(Function::Keccak), permutations);
        assert_eq!(wipes(Wipe::Object), zeroized + 1);
    };
}

/// Every output call of `$type` once the module failed: on objects in order,
/// one that is never finalized and one finalized twice.
macro_rules! after_failure {
    ($type:ident) => {
        isolated_case(
            module_path!(),
            "output_refuses_after_the_module_failed",
            stringify!($type),
            || {
                ensure_initialized();
                let mut absorbing = $type::new().unwrap();
                absorbing.update(b"abc");
                let mut squeezing = absorbing.clone();
                squeezing.finalize();
                squeezing.squeeze(&mut [0; 400]).unwrap();
                let mut refused = squeezing.clone();
                refused.finalize();
                let mut reader = absorbing.clone().into_reader().unwrap();
                reader.squeeze(&mut [0; 400]).unwrap();

                enter_error_state("test");
                assert_refused!(reader, State::Error);
                for x in [&mut absorbing, &mut squeezing, &mut refused] {
                    assert_refused!(x, State::Error);
                    assert_no_reader!(x.clone(), State::Error);
                }
            },
        );
    };
}

#[test]
fn output_refuses_after_the_module_failed() {
    after_failure!(Shake128);
    after_failure!(Shake256);
}

macro_rules! on_another_thread {
    ($type:ident) => {
        let mut x = $type::new_internal().map_err(|_| SelfTestFailure)?;
        let absorbing = x.clone();
        x.finalize();
        let mut squeezing = x.clone();
        x.squeeze(&mut [0; 400]).map_err(|_| SelfTestFailure)?;
        std::thread::spawn(move || {
            assert_refused!(squeezing, State::SelfTest);
            assert_no_reader!(absorbing, State::SelfTest);
        })
        .join()
        .map_err(|_| SelfTestFailure)?;
    };
}

fn refused_on_another_thread() -> Result<(), SelfTestFailure> {
    on_another_thread!(Shake128);
    on_another_thread!(Shake256);
    Ok(())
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

#[test]
fn output_returns_while_operational() {
    macro_rules! returns {
        ($type:ident) => {
            let mut x = $type::new().unwrap();
            x.update(b"abc");
            let mut reader = x.clone().into_reader().unwrap();
            x.finalize();
            let (mut a, mut b) = ([0; 400], [0; 400]);
            x.squeeze(&mut a).unwrap();
            reader.squeeze(&mut b).unwrap();
            assert_ne!(a, [0; 400]);
            assert_eq!(a, b);
        };
    }
    isolated(module_path!(), "output_returns_while_operational", || {
        ensure_initialized();
        returns!(Shake128);
        returns!(Shake256);
    });
}
