//! A module that refuses a public-key validation ends the keyVer group with
//! its error, on both curves: the refusal is no `testPassed` value.
//!
//! The handler is called without `dispatch::process`, which refuses a failed
//! module before any handler runs. The error state is process-global and
//! one-way, so the binary holds this one test.

#![allow(clippy::unwrap_used, clippy::panic)]

use acvp_harness::dispatch::{self, DispatchError};
use acvp_harness::{ensure_initialized, json};
use oxicrypt_module::{Error, State};

#[test]
fn ecdsa_keyver_of_a_failed_module_is_an_error() {
    ensure_initialized().unwrap();
    let registry = dispatch::with_default_handlers();
    let handler = registry.find("ECDSA", Some("keyVer"), "FIPS186-5").unwrap();
    let send = |curve: &str, width: usize| {
        let field = "11".repeat(width);
        let group = format!(
            r#"{{"tgId": 1, "testType": "AFT", "curve": "{curve}",
                 "tests": [{{"tcId": 1, "qx": "{field}", "qy": "{field}"}}]}}"#
        );
        handler.handle_group(&json::parse(&group).unwrap())
    };
    let curves = [("P-256", 32), ("P-384", 48)];

    // In an operational module the same group has a verdict.
    for (curve, width) in curves {
        assert!(send(curve, width).is_ok(), "{curve}");
    }
    oxicrypt_module::enter_error_state("test");
    for (curve, width) in curves {
        match send(curve, width) {
            Err(DispatchError::Module(Error::NotOperational {
                current: State::Error,
            })) => {}
            other => panic!("{curve}: {other:?}"),
        }
    }
}
