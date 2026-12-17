//! A representative `*_internal` function of `oxicrypt-xof` calls
//! `oxicrypt_module::require_self_test_started`, which admits a call in
//! `Operational`, and in `SelfTest` only on the thread running the power-up
//! self-tests. These tests show it refused in `PowerOff`, `Error` and
//! `IntegrityUnverified`, and admitted on the thread running the self-tests.
//!
//! The module state is process-global and each transition is one-way, so
//! every test here runs in a fresh process of its own (see [`isolated`]),
//! under `cargo nextest` and `cargo test` alike.

#![allow(clippy::unwrap_used, clippy::panic)]

use oxicrypt_module::{Error, KatEntry, SelfTestFailure, State, initialize_with_tests, state};

/// Set in the child process that runs one test on its own.
const CHILD: &str = "OXICRYPT_STATE_GUARD_CHILD";

/// Runs `body` in a process of its own.
///
/// The module state is process-global and each transition is one-way, so
/// each state needs a fresh process. Under a runner that shares one process
/// between tests, the test re-executes this binary for itself alone and
/// checks that exactly that test ran and passed there.
fn isolated(name: &str, body: impl FnOnce()) {
    if std::env::var_os(CHILD).is_some() {
        body();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{name} did not pass in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Calls a representative `*_internal` function.
fn probe() -> Result<(), Error> {
    oxicrypt_xof::Shake128::new_internal().map(|_| ())
}

fn assert_refused(expected: State) {
    assert_eq!(state(), expected);
    assert_eq!(probe(), Err(Error::NotOperational { current: expected }));
}

#[test]
fn internal_refuses_in_power_off() {
    isolated("internal_refuses_in_power_off", || {
        assert_refused(State::PowerOff);
    });
}

#[test]
fn internal_refuses_in_error_after_failed_init() {
    isolated("internal_refuses_in_error_after_failed_init", || {
        let failing = [KatEntry {
            name: "failing self-test",
            run: || Err(SelfTestFailure),
        }];
        assert!(initialize_with_tests(UNSIGNED_TEST_BINARY, &failing).is_err());
        assert_refused(State::Error);
    });
}

#[test]
fn internal_refuses_in_integrity_unverified() {
    isolated("internal_refuses_in_integrity_unverified", || {
        assert_eq!(
            initialize_with_tests(&[], &[]),
            Err(Error::IntegrityNotAttested)
        );
        assert_refused(State::IntegrityUnverified);
    });
}

/// The power-up self-tests reach the internals in `SelfTest`: the probe
/// passes there, and so does every CAST in the crate's inventory.
#[test]
fn internal_admits_self_test_and_casts_run() {
    isolated("internal_admits_self_test_and_casts_run", || {
        let probe_in_self_test = [KatEntry {
            name: "internal admits SelfTest",
            run: || {
                if state() != State::SelfTest {
                    return Err(SelfTestFailure);
                }
                probe().map_err(|_| SelfTestFailure)
            },
        }];
        let mut inventory = probe_in_self_test.to_vec();
        inventory.extend_from_slice(oxicrypt_xof::KATS);
        initialize_with_tests(UNSIGNED_TEST_BINARY, &inventory).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state(), State::Operational);
    });
}

/// An object built while the module is operational produces no output
/// once the module has entered the error state.
#[test]
fn live_object_refuses_output_after_error() {
    isolated("live_object_refuses_output_after_error", || {
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state(), State::Operational);
        let mut shake = oxicrypt_xof::Shake256::new().unwrap();
        shake.update(b"message");
        shake.finalize();
        let mut kmac = oxicrypt_xof::Kmac256::new(&[0x0b; 32], b"").unwrap();
        kmac.update(b"message");
        oxicrypt_module::enter_error_state("live-object refusal test");
        let refused = Err(Error::NotOperational {
            current: State::Error,
        });
        let mut out = [0u8; 32];
        assert_eq!(shake.squeeze(&mut out), refused);
        assert_eq!(kmac.finalize_into(&mut out), refused);
        assert_eq!(out, [0u8; 32]);
    });
}
