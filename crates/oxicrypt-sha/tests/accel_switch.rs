//! The two functions through which tests read `OXI_REQUIRE_ACCEL` reject a
//! name that no implementation list holds. The variable is that of the
//! process, so each case is a process of its own.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/accel.rs"]
mod accel;

use std::process::Command;

const TEST: &str = "each_reader_of_the_switch_rejects_an_unknown_name";

/// Set, to the function to call, in the child process.
const READER: &str = "OXICRYPT_TEST_READER";

const UNKNOWN: &str = "no-such-implementation";

/// Calls `reader` in a process with `value` in the switch. Returns whether
/// the test passed there, and what it wrote.
fn call(reader: &str, value: &str) -> (bool, String) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([TEST, "--exact", "--nocapture"])
        .env(READER, reader)
        .env(accel::SWITCH, value)
        .output()
        .unwrap();
    let written = [out.stdout, out.stderr].concat();
    let written = String::from_utf8_lossy(&written).into_owned();
    assert!(written.contains("running 1 test"), "{written}");
    (out.status.success(), written)
}

#[test]
fn each_reader_of_the_switch_rejects_an_unknown_name() {
    if let Some(reader) = std::env::var_os(READER) {
        match reader.to_str() {
            Some("is_set") => assert!(accel::is_set()),
            Some("runs") => assert!(accel::runs(UNKNOWN, || true)),
            _ => panic!("no reader {}", reader.display()),
        }
        return;
    }
    for reader in ["is_set", "runs"] {
        let (passed, written) = call(reader, &accel::listed().join(","));
        assert!(passed, "{reader} with every name:\n{written}");
        let (passed, written) = call(reader, UNKNOWN);
        assert!(!passed, "{reader} took {UNKNOWN}");
        let why = format!("names {UNKNOWN:?}, which no implementation list holds");
        assert!(written.contains(&why), "{reader}:\n{written}");
    }
}
