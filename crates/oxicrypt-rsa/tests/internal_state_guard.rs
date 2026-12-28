//! A representative `*_internal` function of `oxicrypt-rsa`, and with the
//! `testing-interfaces` feature each function it compiles, calls
//! `oxicrypt_module::require_self_test_started`, which admits a call in
//! `Operational`, and in `SelfTest` only on the thread running the power-up
//! self-tests. These tests show them refused in `PowerOff`, `Error` and
//! `IntegrityUnverified` and on another thread in `SelfTest`, and admitted on
//! the thread running the self-tests.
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
/// each state needs a fresh process. Unless it is already the child, the
/// test re-executes this binary for itself alone and checks that exactly
/// that test ran and passed there.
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

/// Calls a representative `*_internal` function and, with the
/// `testing-interfaces` feature, each function it compiles. In each result
/// any outcome other than a refusal, including the primitive rejecting its
/// input, means the guard admitted the call.
fn probes() -> Vec<Result<(), Error>> {
    #[allow(unused_mut, reason = "only the feature adds to it")]
    let mut answers = vec![
        match oxicrypt_rsa::rsa_pkcs1_v15_verify_2048_sha256_internal(
            &[0u8; 256],
            65537,
            b"",
            &[0u8; 256],
        ) {
            Err(e @ Error::NotOperational { .. }) => Err(e),
            _ => Ok(()),
        },
    ];
    #[cfg(feature = "testing-interfaces")]
    {
        use oxicrypt_rsa::{
            RsaHash, SignatureError, pkcs1_v15_verify_2048_internal,
            pkcs1_v15_verify_3072_internal, pkcs1_v15_verify_4096_internal,
            pss_verify_2048_internal, pss_verify_3072_internal, pss_verify_4096_internal,
        };
        macro_rules! verify {
            ($($function:ident $len:literal),*) => {
                [$($function(RsaHash::Sha384, &[0xff; $len], 65537, b"", &[0; $len])),*]
            };
        }
        let verified = verify!(
            pkcs1_v15_verify_2048_internal 256,
            pkcs1_v15_verify_3072_internal 384,
            pkcs1_v15_verify_4096_internal 512,
            pss_verify_2048_internal 256,
            pss_verify_3072_internal 384,
            pss_verify_4096_internal 512
        );
        answers.extend(verified.map(|answer| match answer {
            Err(SignatureError::Module(e @ Error::NotOperational { .. })) => Err(e),
            _ => Ok(()),
        }));
    }
    let expected = if cfg!(feature = "testing-interfaces") {
        7
    } else {
        1
    };
    assert_eq!(answers.len(), expected);
    answers
}

/// Exists only with the feature: a run that passes it had the six testing
/// interfaces among its probes.
#[cfg(feature = "testing-interfaces")]
#[test]
fn testing_interfaces_are_probed() {
    isolated("testing_interfaces_are_probed", || {
        let refused = Err(Error::NotOperational {
            current: State::PowerOff,
        });
        assert_eq!(probes(), [refused; 7]);
    });
}

fn assert_refused(expected: State) {
    assert_eq!(state(), expected);
    for answer in probes() {
        assert_eq!(answer, Err(Error::NotOperational { current: expected }));
    }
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
/// passes there, and so does every self-test in the crate's `KATS`.
#[test]
fn internal_admits_self_test_and_casts_run() {
    isolated("internal_admits_self_test_and_casts_run", || {
        let probe_in_self_test = [KatEntry {
            name: "internal admits SelfTest",
            run: || {
                if state() != State::SelfTest {
                    return Err(SelfTestFailure);
                }
                let elsewhere = std::thread::spawn(probes).join();
                let refused = elsewhere.is_ok_and(|answers| answers.iter().all(Result::is_err));
                if !refused {
                    return Err(SelfTestFailure);
                }
                probes()
                    .into_iter()
                    .collect::<Result<(), Error>>()
                    .map_err(|_| SelfTestFailure)
            },
        }];
        let mut inventory = probe_in_self_test.to_vec();
        inventory.extend_from_slice(oxicrypt_rsa::KATS);
        initialize_with_tests(UNSIGNED_TEST_BINARY, &inventory).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(state(), State::Operational);
    });
}
