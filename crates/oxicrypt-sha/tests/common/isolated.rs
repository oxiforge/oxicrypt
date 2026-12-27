//! Runs a test case in a process of its own.

// Each test target uses a part of this file.
#![allow(dead_code, unreachable_pub, clippy::unwrap_used)]

/// Set in the child process that runs a case, to the process that started it
/// and the name of the case.
pub const CHILD: &str = "OXICRYPT_TEST_CASE";

/// Before the name of a case on the line the child writes once its body has
/// returned.
const RAN: &str = "ran the case ";

/// The arguments the child is started with, after the test's name.
pub const CHILD_ARGS: [&str; 2] = ["--exact", "--test-threads=1"];

/// What the variable of a child holds: this process and the case to run.
pub fn value_for_child(case: &str) -> std::string::String {
    std::format!("{}:{case}", std::process::id())
}

/// The case in `value`, which `variable` holds in a child.
///
/// Panics unless this process has [`CHILD_ARGS`] among its arguments and the
/// value holds its parent's identifier or, where a process cannot tell that,
/// any identifier. This stops a variable left in the environment, which
/// could name no case of the test, or one of several, so that the test would
/// pass without the others. It does not stop a program that starts the test
/// with these arguments and its own identifier.
pub fn case_from_parent<'a>(variable: &str, value: &'a str) -> &'a str {
    let (parent, case) = value.split_once(':').unwrap_or_default();
    #[cfg(unix)]
    let is_from_parent = parent.parse() == Ok(std::os::unix::process::parent_id());
    #[cfg(not(unix))]
    let is_from_parent = !parent.is_empty();
    assert!(
        is_from_parent
            && CHILD_ARGS
                .iter()
                .all(|arg| std::env::args().any(|a| a == *arg)),
        "{variable} does not hold a value for this process"
    );
    case
}

/// Runs `body` in a process of its own, as the case `case` of the test
/// `name` in the module `module` (`module_path!()`).
///
/// In the parent it re-executes this binary for that one test and checks
/// that exactly it ran and passed, and that `body` ran. In the child it runs
/// the body of the case the child was started for and skips the others.
pub fn isolated_case(module: &str, name: &str, case: &str, body: impl FnOnce()) {
    if let Ok(value) = std::env::var(CHILD) {
        if case_from_parent(CHILD, &value) == case {
            body();
            // Written to the handle: the test harness keeps what a passing
            // test prints with `println!`.
            let line = std::format!("\n{RAN}{case}\n");
            std::io::Write::write_all(&mut std::io::stdout(), line.as_bytes()).unwrap();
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
        .env(CHILD, value_for_child(case))
        .output()
        .unwrap();
    let stdout = std::string::String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{test} [{case}] did not pass in its own process:\n{stdout}{}",
        std::string::String::from_utf8_lossy(&out.stderr)
    );
    let ran = std::format!("{RAN}{case}");
    assert!(
        stdout.lines().any(|line| line == ran),
        "{test} [{case}] ran no such case in its own process:\n{stdout}"
    );
}

/// [`isolated_case`] for a test with one case.
pub fn isolated(module: &str, name: &str, body: impl FnOnce()) {
    isolated_case(module, name, "only", body);
}
