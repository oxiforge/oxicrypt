//! The SHA-1 self-test runs at power-up under every profile.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/mod.rs"]
mod common;

use common::{PROFILES, UNSIGNED_TEST_BINARY, isolated_case};
use oxicrypt_module::initialize_with_profile;
use oxicrypt_sha::seam::{Function, calls};

#[test]
fn sha1_cast_runs_under_every_profile() {
    for (case, profile) in PROFILES {
        isolated_case(
            module_path!(),
            "sha1_cast_runs_under_every_profile",
            case,
            || {
                assert_eq!(calls(Function::Sha1), 0);
                initialize_with_profile(UNSIGNED_TEST_BINARY, oxicrypt_sha::KATS, profile).unwrap();
                assert!(calls(Function::Sha1) > 0);
            },
        );
    }
}
