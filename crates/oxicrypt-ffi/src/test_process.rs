//! Runs one unit test in a process of its own.
//!
//! The module's state belongs to the process: it is initialised once, under
//! one algorithm profile, and its error state is one-way. The seed path, the
//! fault-injection seams and the `oxi_test_*` arms and counters are shared by
//! every thread too. `cargo test` runs all of this crate's unit tests in one
//! process, on several threads, so a test that needs the module
//! uninitialised or under a profile other than `Unrestricted`, that takes it
//! out of the operational state, or that sets or reads process-wide test
//! state starts with [`in_own_process`].

#![allow(clippy::panic)]

/// Set in the child process that runs one test on its own.
const CHILD: &str = "OXICRYPT_STATE_GUARD_CHILD";

/// Whether the calling test runs its body in this process.
///
/// In the child process started for a test, this returns `true`. Anywhere
/// else it runs the test `name`, written as its path without the crate name,
/// alone in a child process of the same test binary; panics unless the child
/// ran exactly one test and that test passed; and returns `false`. A test
/// calls it first and returns at once on `false`.
pub(crate) fn in_own_process(name: &str) -> bool {
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    run_alone(name, "1");
    false
}

/// Runs the calling test once for each of `cases`, each time in a process
/// of its own.
///
/// In a child process this returns the case that process is to run.
/// Anywhere else it runs the test `name` alone in a child process for each
/// case, as [`in_own_process`] does, and returns `None`. A test calls it
/// first and returns at once on `None`.
#[cfg(feature = "fault-injection")]
pub(crate) fn case_in_own_process<'a>(name: &str, cases: &[&'a str]) -> Option<&'a str> {
    if let Some(case) = std::env::var_os(CHILD) {
        let case = cases.iter().find(|c| case == **c);
        return Some(case.unwrap_or_else(|| panic!("{name}: an unknown case")));
    }
    assert!(!cases.is_empty(), "{name}: no case to run");
    for case in cases {
        run_alone(name, case);
    }
    None
}

/// Runs the test `name` alone in a child process of this test binary, with
/// [`CHILD`] set to `value`, and panics unless it passed there.
fn run_alone(name: &str, value: &str) {
    let exe = std::env::current_exe().unwrap_or_else(|e| panic!("no test binary path: {e}"));
    let out = std::process::Command::new(exe)
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, value)
        .output()
        .unwrap_or_else(|e| panic!("{name}: the child process did not start: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{name} ({value}) did not pass in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
