//! The seed state is built once per process, on first use. Concurrent
//! first uses construct it once, a held cell makes other draws return
//! `Busy` after the spin bound, and a forked child whose parent held the
//! cell rebuilds its own. The seed state and the module state are
//! process-global, so this test runs in a process of its own.
//!
//! The environment-row path's jitter source reads the raw CPU counter,
//! which exists only on the architectures this file is compiled for.

#![cfg(all(unix, any(target_arch = "x86_64", target_arch = "aarch64")))]
#![allow(clippy::unwrap_used, reason = "test assertions panic by design")]

use std::sync::{Arc, Barrier};
use std::thread;

use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_drbg::seam;
use oxicrypt_module::{Error, KatEntry, RbgError, initialize_with_tests, is_operational};
use oxicrypt_platform::testing::{ForkResult, fork_for_test, wait_for_child};

/// Stands in for the pre-operational integrity test, which cannot pass in
/// an unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// The number of threads that instantiate at once.
const RACERS: usize = 16;

/// The seed-path label of the path under the first environment row.
const ROW_LABEL: &str = "jitter source, environment row OE-1; assurance only on the tested machine";

#[test]
#[allow(clippy::print_stderr, reason = "a skipped run reports why")]
fn seed_state_is_built_once_and_survives_fork() {
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational());
    seam::clear_all();
    seam::force_assessed_path();

    // The forced row still runs the timer-adequacy check, and a timer that
    // fails it is an entropy failure. The rest of this test covers the
    // environment-row path only.
    let mut probe = [0_u8; 32];
    if seam::draw(&mut probe) == Err(RbgError::EntropyUnavailable) {
        // A run that must cover the environment-row path sets this
        // variable, and a skip there is a failure.
        assert!(
            std::env::var("OXI_REQUIRE_ASSESSED_PATH").as_deref() != Ok("1"),
            "OXI_REQUIRE_ASSESSED_PATH=1, but the timer failed the adequacy check"
        );
        eprintln!(
            "skipped: this machine's timer failed the adequacy check, so the \
             environment-row path cannot be built"
        );
        return;
    }
    seam::clear_all();
    seam::force_assessed_path();

    // Concurrent first uses: one builds the state, the rest are served by
    // it or give up with `Busy` while it is being built.
    let start = Arc::new(Barrier::new(RACERS));
    let racers: Vec<_> = (0..RACERS)
        .map(|_| {
            let start = Arc::clone(&start);
            thread::spawn(move || {
                start.wait();
                HmacDrbgSha256::new().instantiate_from_module(b"").err()
            })
        })
        .collect();
    let results: Vec<Option<Error>> = racers.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results.len(), RACERS);
    assert!(
        results
            .iter()
            .all(|r| r.is_none() || *r == Some(Error::Rbg(RbgError::Busy))),
        "{results:?}"
    );
    assert!(results.iter().any(Option::is_none), "{results:?}");
    assert_eq!(seam::construction_count(), 1);
    assert!(is_operational());

    assert_eq!(oxicrypt_drbg::seed_path_label(), ROW_LABEL);

    // A held cell: another thread's draw spins out and returns `Busy`.
    let held = seam::hold_seed_cell();
    let blocked = thread::spawn(|| HmacDrbgSha256::new().instantiate_from_module(b"").err())
        .join()
        .unwrap();
    assert_eq!(blocked, Some(Error::Rbg(RbgError::Busy)));

    // Fork while the cell is held. The guard lives on this thread, which
    // the child does not run, so the child never releases it; the child's
    // first draw must rebuild the cell instead. A panic in the child does
    // not reach this process, so the child reports through its exit code.
    let child = thread::spawn(|| match fork_for_test() {
        ForkResult::Child => {
            let served = HmacDrbgSha256::new().instantiate_from_module(b"").is_ok();
            let rebuilt = seam::construction_count() == 2;
            std::process::exit(i32::from(!(served && rebuilt)));
        }
        ForkResult::Parent { child } => child,
    })
    .join()
    .unwrap();
    drop(held);
    assert!(child > 0, "fork failed");
    assert_eq!(wait_for_child(child), 0);

    // The parent's state is unchanged and serves again once released.
    assert!(HmacDrbgSha256::new().instantiate_from_module(b"").is_ok());
    assert_eq!(seam::construction_count(), 1);
}
