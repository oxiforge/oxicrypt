//! What the integration tests of this crate share.

use std::time::{Duration, Instant};

use oxicrypt_module::KatEntry;

/// Set in the child process that runs one test on its own.
const CHILD: &str = "OXICRYPT_MODULE_TEST_CHILD";

/// How long a child process may take, covering every wait inside it.
const CHILD_DEADLINE: Duration = Duration::from_mins(1);

/// Runs `body` in a process of its own.
///
/// The module state is process-global and each transition is one-way.
/// Unless it is already the child, the test
/// re-executes this binary for itself alone and checks that exactly that
/// test ran and passed there. A child that has not finished within
/// [`CHILD_DEADLINE`] is killed and the test fails, so a regression that hangs
/// is reported rather than stalling the run.
pub(crate) fn isolated(name: &str, body: impl FnOnce()) {
    if std::env::var_os(CHILD).is_some() {
        body();
        return;
    }
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > CHILD_DEADLINE {
            child.kill().unwrap();
            panic!("{name} did not finish in its own process within {CHILD_DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let out = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{name} did not pass in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub(crate) const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];
