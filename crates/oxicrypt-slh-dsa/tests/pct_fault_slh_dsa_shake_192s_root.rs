//! SLH-DSA-SHAKE-192s key generation with `PK.root` corrupted fails its
//! pairwise consistency test (FIPS 140-3 IG 10.3.A).

#![allow(clippy::unwrap_used)]

#[path = "support/pct_fault.rs"]
mod pct_fault;

use oxicrypt_slh_dsa::{seam, slh_dsa_shake_192s as set};

#[test]
fn pct_fault_slh_dsa_shake_192s_root() {
    pct_fault::run(
        "SLH-DSA-SHAKE-192s pairwise consistency",
        seam::corrupt_next_pk_root,
        |rbg| set::keygen(rbg).map(drop),
    );
}
