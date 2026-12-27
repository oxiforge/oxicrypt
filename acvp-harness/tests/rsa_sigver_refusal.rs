//! A module that refuses an RSA verification ends the sigVer group with its
//! error, for both schemes at each size: the refusal is no `testPassed` value.
//!
//! The handler is called without `dispatch::process`, which refuses a failed
//! module before any handler runs. The error state is process-global and
//! one-way, so the binary holds this one test.

#![allow(clippy::unwrap_used, clippy::panic)]

use acvp_harness::dispatch::{self, DispatchError};
use acvp_harness::{ensure_initialized, json};
use oxicrypt_module::{Error, State};

#[test]
fn rsa_sigver_of_a_failed_module_is_an_error() {
    ensure_initialized().unwrap();
    let registry = dispatch::with_default_handlers();
    let handler = registry.find("RSA", Some("sigVer"), "FIPS186-5").unwrap();
    let send = |scheme: &str, len: usize| {
        let (bits, n, signature) = (len * 8, "ff".repeat(len), "11".repeat(len));
        let group = format!(
            r#"{{"tgId": 1, "testType": "GDT", "sigType": "{scheme}", "hashAlg": "SHA2-256",
                 "modulo": {bits}, "n": "{n}", "e": "010001",
                 "tests": [{{"tcId": 1, "message": "00", "signature": "{signature}"}}]}}"#
        );
        handler.handle_group(&json::parse(&group).unwrap())
    };
    let schemes = ["pkcs1v1.5", "pss"];
    // The lengths of a modulus in bytes.
    let functions = schemes.map(|scheme| [256, 384, 512].map(|len| (scheme, len)));

    // In an operational module the same group has a verdict.
    for (scheme, len) in functions.into_iter().flatten() {
        assert!(send(scheme, len).is_ok(), "{scheme} {len}");
    }
    oxicrypt_module::enter_error_state("test");
    for (scheme, len) in functions.into_iter().flatten() {
        match send(scheme, len) {
            Err(DispatchError::Module(Error::NotOperational {
                current: State::Error,
            })) => {}
            other => panic!("{scheme} {len}: {other:?}"),
        }
    }
}
