//! `keygen` and `keygen_from_seed` of every parameter set refuse before the
//! module is initialised, and under a profile that does not admit SLH-DSA,
//! and `keygen` draws nothing from its RBG in either case.
//!
//! The module state and its profile are process-global and are set once,
//! so the one test below runs both cases in a fixed order: first in
//! `PowerOff`, then after initialising under CNSA 2.0, which admits no
//! SLH-DSA parameter set.

#![allow(clippy::unwrap_used)]

use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, Rbg, RbgError, initialize_with_profile, is_operational,
};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// An RBG of 256-bit strength that counts its `fill` calls.
struct CountingRbg {
    fills: usize,
}

impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for CountingRbg {}

impl Rbg for CountingRbg {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        self.fills = self.fills.saturating_add(1);
        out.fill(0x5a);
        Ok(())
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// Expands `$check!(<set module>)` once for each of the twelve parameter
/// sets.
macro_rules! for_each_set {
    ($check:ident) => {
        $check!(slh_dsa_sha2_128s);
        $check!(slh_dsa_sha2_128f);
        $check!(slh_dsa_sha2_192s);
        $check!(slh_dsa_sha2_192f);
        $check!(slh_dsa_sha2_256s);
        $check!(slh_dsa_sha2_256f);
        $check!(slh_dsa_shake_128s);
        $check!(slh_dsa_shake_128f);
        $check!(slh_dsa_shake_192s);
        $check!(slh_dsa_shake_192f);
        $check!(slh_dsa_shake_256s);
        $check!(slh_dsa_shake_256f);
    };
}

#[test]
fn keygen_is_behind_both_service_gates() {
    assert!(!is_operational());
    macro_rules! not_operational {
        ($set:ident) => {{
            use oxicrypt_slh_dsa::$set as set;
            let name = stringify!($set);
            let mut rbg = CountingRbg { fills: 0 };
            let result = set::keygen(&mut rbg);
            assert!(
                matches!(result, Err(Error::NotOperational { .. })),
                "{name}"
            );
            assert_eq!(rbg.fills, 0, "{name}: drew before the state gate");
            #[allow(deprecated)]
            let result = set::keygen_from_seed(&[0x5a; 3 * set::N]);
            assert!(
                matches!(result, Err(Error::NotOperational { .. })),
                "{name}"
            );
        }};
    }
    for_each_set!(not_operational);

    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
    assert!(is_operational());
    macro_rules! restricted {
        ($set:ident) => {{
            use oxicrypt_slh_dsa::$set as set;
            let name = stringify!($set);
            let mut rbg = CountingRbg { fills: 0 };
            let result = set::keygen(&mut rbg);
            assert!(
                matches!(result, Err(Error::AlgorithmRestricted { .. })),
                "{name}"
            );
            assert_eq!(rbg.fills, 0, "{name}: drew before the profile gate");
            #[allow(deprecated)]
            let result = set::keygen_from_seed(&[0x5a; 3 * set::N]);
            assert!(
                matches!(result, Err(Error::AlgorithmRestricted { .. })),
                "{name}"
            );
        }};
    }
    for_each_set!(restricted);
}
