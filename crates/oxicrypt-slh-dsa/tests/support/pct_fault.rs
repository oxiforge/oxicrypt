//! The body of the `pct_fault_slh_dsa_*` tests. Each binary holds one test,
//! because a failed pairwise consistency test puts the module in its error
//! state, which is process-global and terminal.

use oxicrypt_drbg::HmacDrbgSha512;
use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, is_operational, state};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// A parameter set's `keygen`, reduced to its outcome.
pub(crate) type Keygen = fn(&mut HmacDrbgSha512) -> Result<(), Error>;

/// Brings the module up and checks that `keygen` succeeds from a module
/// DRBG of 256-bit strength. Then arms the fault with `arm`, and checks that
/// `keygen` returns `ConditionalTestFailed { reason }`, that the module is in
/// its error state, and that the next `keygen` returns `NotOperational`.
pub(crate) fn run(reason: &'static str, arm: fn(), keygen: Keygen) {
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational());
    let mut rbg = HmacDrbgSha512::new();
    rbg.instantiate_from_module(b"slh-dsa pct fault").unwrap();
    assert_eq!(
        keygen(&mut rbg),
        Ok(()),
        "keygen while operational and unarmed"
    );

    arm();
    assert_eq!(
        keygen(&mut rbg),
        Err(Error::ConditionalTestFailed { reason })
    );
    assert_eq!(state(), State::Error);
    assert_eq!(
        keygen(&mut rbg),
        Err(Error::NotOperational {
            current: State::Error
        })
    );
}
