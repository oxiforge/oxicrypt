//! A module that fails before a shared secret is released, and a power-up
//! self-test that fails.
//!
//! The module state is process-global and its error state is one-way, so
//! every case runs in a child process of its own (see [`in_own_processes`]),
//! under `cargo nextest` and `cargo test` alike.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdh::seam::{fail_after_shared_secret, fail_self_test};
use oxicrypt_ecdh::{
    KATS, compute_shared_secret_p256, compute_shared_secret_p384, generate_keypair_p256,
    generate_keypair_p384,
};
use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, state};

#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

/// Set in a child process to its parent and the case it runs.
const CHILD: &str = "OXICRYPT_ECDH_SERVICE_FAULT_CASE";

/// Runs each of `cases` in a child process that runs `test` alone.
///
/// Panics when [`CHILD`] was left in the environment, as
/// [`isolated::case_from_parent`] says.
fn in_own_processes(test: &str, cases: &[(&str, fn())]) {
    if let Ok(value) = std::env::var(CHILD) {
        let only = isolated::case_from_parent(CHILD, &value);
        let (_, case) = cases.iter().find(|(name, _)| *name == only).unwrap();
        case();
        return;
    }
    for (name, _) in cases {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test)
            .args(isolated::CHILD_ARGS)
            .env(CHILD, isolated::value_for_child(name))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{test} ({name}) did not pass in its own process:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// What a service returns in the error state.
const IN_ERROR_STATE: Error = Error::NotOperational {
    current: State::Error,
};

/// The module fails between the computation and the release: the call
/// returns `NotOperational` with no `Z`, for a valid peer key and for an
/// invalid one. Without the fault the same call gives `Z`, or
/// `InvalidInput`.
macro_rules! refused {
    ($generate:ident, $shared:ident, $valid:literal) => {
        || {
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
            let mut drbg = HmacDrbgSha256::new();
            drbg.instantiate_from_module(b"service-faults").unwrap();
            let (_, mut peer) = $generate(&mut drbg).unwrap();
            if !$valid {
                *peer.last_mut().unwrap() ^= 1;
            }
            let (key, _) = $generate(&mut drbg).unwrap();
            let unfaulted = $shared(key, &peer);
            if $valid {
                assert!(unfaulted.is_ok());
            } else {
                assert_eq!(unfaulted.err(), Some(Error::InvalidInput));
            }
            let (key, _) = $generate(&mut drbg).unwrap();
            fail_after_shared_secret();
            assert_eq!(state(), State::Operational);
            assert_eq!($shared(key, &peer).err(), Some(IN_ERROR_STATE));
            assert_eq!(state(), State::Error);
        }
    };
}

#[test]
fn shared_secret_refused_after_error_state() {
    in_own_processes(
        "shared_secret_refused_after_error_state",
        &[
            (
                "p256, valid peer",
                refused!(generate_keypair_p256, compute_shared_secret_p256, true),
            ),
            (
                "p256, invalid peer",
                refused!(generate_keypair_p256, compute_shared_secret_p256, false),
            ),
            (
                "p384, valid peer",
                refused!(generate_keypair_p384, compute_shared_secret_p384, true),
            ),
            (
                "p384, invalid peer",
                refused!(generate_keypair_p384, compute_shared_secret_p384, false),
            ),
        ],
    );
}

/// Initialisation with the self-test `entry` of `KATS`, which the fault
/// makes fail, returns its name and leaves the module in its error state.
fn faulted_initialisation(entry: usize) {
    let test = KATS[entry];
    fail_self_test();
    assert_eq!(
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[test]),
        Err(Error::SelfTestFailed { test: test.name })
    );
    assert_eq!(state(), State::Error);
}

/// Without the fault, initialisation with that self-test succeeds.
fn initialisation(entry: usize) {
    assert_eq!(
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[KATS[entry]]),
        Ok(())
    );
}

#[test]
fn kat_fault_p256() {
    assert!(KATS[0].name.starts_with("ECDH-P256 "));
    in_own_processes(
        "kat_fault_p256",
        &[
            ("no fault", || initialisation(0)),
            ("fault", || faulted_initialisation(0)),
        ],
    );
}

#[test]
fn kat_fault_p384() {
    assert!(KATS[1].name.starts_with("ECDH-P384 "));
    in_own_processes(
        "kat_fault_p384",
        &[
            ("no fault", || initialisation(1)),
            ("fault", || faulted_initialisation(1)),
        ],
    );
}
