//! A child forked while another thread draws from the seed path overwrites
//! its copy of the parent's jitter state with zeros: the reset run by the
//! child's first draw finds every byte of the seed cell's storage zero
//! before it marks the cell empty. With the timer forced to fail, a draw
//! succeeds only from a state left in the cell, so the child's first draw
//! must fail. The seed state and the
//! module state are process-global, so this test runs in a process of its
//! own.
//!
//! The environment-row path's jitter source reads the raw CPU counter,
//! which exists only on the architectures this file is compiled for.

#![cfg(all(unix, any(target_arch = "x86_64", target_arch = "aarch64")))]
#![allow(clippy::unwrap_used, reason = "test assertions panic by design")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use oxicrypt_drbg::seam;
use oxicrypt_module::{KatEntry, RbgError, initialize_with_tests, is_operational};
use oxicrypt_platform::testing::{ForkResult, fork_for_test, wait_for_child};

/// Stands in for the pre-operational integrity test, which cannot pass in
/// an unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

#[test]
#[allow(clippy::print_stderr, reason = "a skipped run reports why")]
fn seed_cell_fork() {
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational());
    seam::clear_all();
    seam::force_assessed_path();
    let mut out = [0_u8; 32];
    if seam::draw(&mut out) == Err(RbgError::EntropyUnavailable) {
        assert!(
            std::env::var("OXI_REQUIRE_ASSESSED_PATH").as_deref() != Ok("1"),
            "OXI_REQUIRE_ASSESSED_PATH=1, but this machine's timer failed the adequacy check"
        );
        eprintln!("skipped: this machine's timer failed the adequacy check");
        return;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let drawer = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            let mut block = [0_u8; 32];
            while !stop.load(Ordering::SeqCst) {
                let _ = seam::draw(&mut block);
            }
        })
    };

    // A panic in the child does not reach this process, so the child
    // reports through its exit code: 0 passed, 1 the first draw did not
    // fail, 2 a byte of the parent's state survived the reset's zeros.
    let child = thread::spawn(move || match fork_for_test() {
        ForkResult::Child => {
            seam::force_assessed_path();
            seam::force_timer_inadequate(true);
            let mut block = [0_u8; 32];
            if seam::draw(&mut block) != Err(RbgError::EntropyUnavailable) {
                std::process::exit(1);
            }
            let wiped = seam::seed_cell_reset_was_zero() == Some(true);
            std::process::exit(if wiped { 0 } else { 2 });
        }
        ForkResult::Parent { child } => child,
    })
    .join()
    .unwrap();
    stop.store(true, Ordering::SeqCst);
    drawer.join().unwrap();
    assert!(child > 0, "fork failed");
    assert_eq!(wait_for_child(child), 0);
    assert!(is_operational());
}
