//! `isolated_case`, on which the tests of the module states stand, fails when
//! its child process runs no case.

#![allow(clippy::unwrap_used)]

#[path = "common/isolated.rs"]
mod isolated;

use isolated::{CHILD, isolated_case};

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
