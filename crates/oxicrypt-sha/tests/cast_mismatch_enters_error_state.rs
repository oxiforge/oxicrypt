//! A power-up self-test whose vector does not match fails the module, and
//! the error names it.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{UNSIGNED_TEST_BINARY, isolated_case};
use oxicrypt_module::{Error, KatEntry, SelfTestFailure, State, initialize_with_tests, state};
use oxicrypt_sha::{KATS, sha256};
use oxicrypt_test_vectors::{SHA_256_MD, SHA_256_MSG};

const NAME: &str = "cast_mismatch_enters_error_state";

/// The SHA-256 self-test over a vector with one byte of its digest changed.
fn corrupted() -> Result<(), SelfTestFailure> {
    let mut md = SHA_256_MD;
    md[31] ^= 0x01;
    sha256::vector_self_test(&SHA_256_MSG, &md)
}

#[test]
fn cast_mismatch_enters_error_state() {
    isolated_case(module_path!(), NAME, "corrupted", || {
        let mut kats = KATS.to_vec();
        let entry = kats
            .iter_mut()
            .find(|entry| entry.name.starts_with("SHA-256 "))
            .unwrap();
        let test = entry.name;
        *entry = KatEntry {
            name: test,
            run: corrupted,
        };
        assert_eq!(
            initialize_with_tests(UNSIGNED_TEST_BINARY, &kats),
            Err(Error::SelfTestFailed { test })
        );
        assert_eq!(
            oxicrypt_sha::sha256(b"abc"),
            Err(Error::NotOperational {
                current: State::Error
            })
        );
    });

    isolated_case(module_path!(), NAME, "unchanged", || {
        assert_eq!(initialize_with_tests(UNSIGNED_TEST_BINARY, KATS), Ok(()));
        assert_eq!(state(), State::Operational);
        assert!(oxicrypt_sha::sha256(b"abc").is_ok());
    });
}
