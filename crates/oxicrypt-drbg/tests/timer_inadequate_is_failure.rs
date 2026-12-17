//! On an environment with a row, a timer that fails its adequacy check is
//! an entropy failure (IG 9.3.A 1(b)): the instantiate returns
//! `EntropyUnavailable`, the module enters its error state, the operating
//! system's generator is not called, and the next call on another service
//! returns `NotOperational`. The module state is process-global and its
//! error state is terminal, so this test runs in a process of its own.
//!
//! The row's timer is the raw CPU counter, which exists only on the
//! architectures this file is compiled for.

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#![allow(clippy::unwrap_used, reason = "test assertions panic by design")]

use oxicrypt_drbg::seam;
use oxicrypt_drbg::{HashDrbgSha512, HmacDrbgSha256};
use oxicrypt_module::{Error, KatEntry, RbgError, initialize_with_tests, is_operational};

/// Stands in for the pre-operational integrity test, which cannot pass in
/// an unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

#[test]
#[allow(clippy::print_stderr, reason = "a skipped run reports why")]
fn timer_inadequate_is_failure() {
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational());

    // The counter sees a draw from the operating system's generator.
    seam::clear_all();
    seam::force_operating_system_path();
    assert!(HmacDrbgSha256::new().instantiate_from_module(b"").is_ok());
    assert!(seam::os_draw_count() > 0);

    // With the fault not armed, the same call succeeds on the row's path.
    seam::clear_all();
    seam::force_assessed_path();
    let control = HmacDrbgSha256::new().instantiate_from_module(b"").err();
    if control == Some(Error::Rbg(RbgError::EntropyUnavailable)) {
        // A run that must cover the environment-row path sets this
        // variable, and a skip there is a failure.
        assert!(
            std::env::var("OXI_REQUIRE_ASSESSED_PATH").as_deref() != Ok("1"),
            "OXI_REQUIRE_ASSESSED_PATH=1, but this machine's timer failed the adequacy check"
        );
        eprintln!("skipped: this machine's timer failed the adequacy check");
        return;
    }
    assert_eq!(control, None);
    assert_eq!(seam::os_draw_count(), 0);

    seam::clear_all();
    seam::force_assessed_path();
    seam::force_timer_inadequate(true);
    let failed = HmacDrbgSha256::new().instantiate_from_module(b"").err();
    assert_eq!(failed, Some(Error::Rbg(RbgError::EntropyUnavailable)));
    assert_eq!(seam::os_draw_count(), 0, "the operating system was asked");
    assert!(!is_operational());
    assert_eq!(oxicrypt_drbg::seed_path_label(), "undecided");

    let next = HashDrbgSha512::new().instantiate_from_module(b"").err();
    assert!(
        matches!(next, Some(Error::NotOperational { .. })),
        "{next:?}"
    );
}
