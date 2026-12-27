//! `isolated_case`, on which the tests of the module states stand, fails when
//! its child process runs no case, and a child refuses a case that its parent
//! did not give it.

#![allow(clippy::unwrap_used)]

#[path = "common/isolated.rs"]
mod isolated;

use isolated::{CHILD, CHILD_ARGS, case_from_parent, isolated_case, value_for_child};

/// Starts a child for the case `wanted`, in which the test offers `offered`,
/// and gives the message of the failure, if it failed.
fn failure(name: &str, wanted: &str, offered: &str) -> Option<String> {
    if std::env::var_os(CHILD).is_some() {
        isolated_case(module_path!(), name, offered, || {});
        return None;
    }
    std::panic::catch_unwind(|| isolated_case(module_path!(), name, wanted, || {}))
        .err()
        .map(|why| *why.downcast::<String>().unwrap())
}

#[test]
fn a_case_that_ran_passes() {
    let failed = failure("a_case_that_ran_passes", "first", "first");
    assert_eq!(failed, None);
}

#[test]
fn a_child_that_ran_no_case_fails() {
    let failed = failure("a_child_that_ran_no_case_fails", "first", "second");
    if std::env::var_os(CHILD).is_none() {
        let failed = failed.unwrap();
        assert!(failed.contains("[first] ran no such case"), "{failed}");
    }
}

#[test]
fn a_child_refuses_a_case_its_parent_did_not_give() {
    const VALUE: &str = "OXICRYPT_TEST_VALUE";
    if let Ok(value) = std::env::var(VALUE) {
        assert_eq!(case_from_parent(VALUE, &value), "first");
        return;
    }
    let given = value_for_child("first");
    let mut cases = vec![
        ("the parent's own", given.clone(), &CHILD_ARGS[..], true),
        ("no parent", "first".to_owned(), &CHILD_ARGS, false),
        ("an empty parent", ":first".to_owned(), &CHILD_ARGS, false),
        ("no arguments", given.clone(), &[], false),
        ("the first alone", given.clone(), &CHILD_ARGS[..1], false),
        ("the second alone", given, &CHILD_ARGS[1..], false),
    ];
    // Elsewhere a process cannot tell its parent's identifier.
    if cfg!(unix) {
        let other = format!("{}:first", std::process::id() ^ 1);
        cases.push(("another process", other, &CHILD_ARGS, false));
    }
    for (what, value, args, accepted) in cases {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("a_child_refuses_a_case_its_parent_did_not_give")
            .args(args)
            .env(VALUE, value)
            // With it, a child's panic message would not be on its stdout.
            .env_remove("RUST_TEST_NOCAPTURE")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let result = if accepted {
            "test result: ok. 1 passed"
        } else {
            "OXICRYPT_TEST_VALUE does not hold a value for this process"
        };
        assert_eq!(out.status.success(), accepted, "{what}:\n{stdout}");
        assert!(stdout.contains(result), "{what}:\n{stdout}");
    }
}
