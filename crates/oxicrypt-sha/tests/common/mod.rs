//! Module start-up and one-process-per-case execution for the tests of
//! `oxicrypt-sha`, `oxicrypt-hmac`, `oxicrypt-xof` and `oxicrypt-drbg`. The module state is
//! process-global and each transition is one-way, so a test that needs
//! another state than `Operational` runs in a process of its own.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub)]

use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, State, enter_error_state, initialize_with_tests, state,
};

/// Set, to the name of the case, in the child process that runs it.
const CHILD: &str = "OXICRYPT_TEST_CASE";

/// The arguments the child is started with, after the test's name.
const CHILD_ARGS: [&str; 2] = ["--exact", "--test-threads=1"];

/// Runs `body` in a process of its own, as the case `case` of the test
/// `name` in the module `module` (`module_path!()`).
///
/// In the parent it re-executes this binary for that one test and checks
/// that exactly it ran and passed. In the child it runs the body of the
/// case the child was started for and skips the others.
pub fn isolated_case(module: &str, name: &str, case: &str, body: impl FnOnce()) {
    if let Some(wanted) = std::env::var_os(CHILD) {
        // The parent's own arguments. A variable inherited from the shell
        // would otherwise skip every case and pass.
        assert!(
            CHILD_ARGS
                .iter()
                .all(|arg| std::env::args().any(|a| a == *arg)),
            "{CHILD} is set in a process this test did not start"
        );
        if wanted == case {
            body();
        }
        return;
    }
    let test = match module.split_once("::") {
        Some((_, path)) => std::format!("{path}::{name}"),
        None => std::string::String::from(name),
    };
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(&test)
        .args(CHILD_ARGS)
        .env(CHILD, case)
        .output()
        .unwrap();
    let stdout = std::string::String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{test} [{case}] did not pass in its own process:\n{stdout}{}",
        std::string::String::from_utf8_lossy(&out.stderr)
    );
}

/// [`isolated_case`] for a test with one case.
pub fn isolated(module: &str, name: &str, body: impl FnOnce()) {
    isolated_case(module, name, "only", body);
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Makes the module operational, unless a test of this process already did.
pub fn ensure_initialized() {
    match initialize_with_tests(UNSIGNED_TEST_BINARY, oxicrypt_sha::KATS) {
        Ok(()) | Err(Error::AlreadyInitialized) => {}
        Err(e) => panic!("{e}"),
    }
}

/// Every profile with a name for its case.
pub const PROFILES: [(&str, AlgorithmProfile); 4] = [
    ("unrestricted", AlgorithmProfile::Unrestricted),
    ("cnsa2", AlgorithmProfile::Cnsa2),
    ("cnsa1", AlgorithmProfile::Cnsa1),
    ("migration", AlgorithmProfile::Migration),
];

/// The states in which no service runs, with a name for each case.
pub const REFUSING: [(&str, State); 3] = [
    ("power-off", State::PowerOff),
    ("error", State::Error),
    ("integrity-unverified", State::IntegrityUnverified),
];

/// Puts a module no one has initialized in one of the [`REFUSING`] states.
pub fn enter(wanted: State) {
    match wanted {
        State::PowerOff => {}
        State::Error => {
            ensure_initialized();
            enter_error_state("test");
        }
        State::IntegrityUnverified => {
            assert_eq!(
                initialize_with_tests(&[], &[]),
                Err(Error::IntegrityNotAttested)
            );
        }
        _ => panic!("not a refusing state"),
    }
    assert_eq!(state(), wanted);
}
