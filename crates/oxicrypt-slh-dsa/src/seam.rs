//! Test seams for the key-generation services, compiled only with the
//! `fault-injection` feature or in this crate's own tests.
//!
//! The armed corruption is process-global: one value, shared by the twelve
//! parameter sets. It is consumed by the first key generation in the
//! process, through `keygen` or `keygen_from_seed` of any set, that reaches
//! its pairwise consistency test. A call refused before that test (by a
//! service gate, a weak RBG, a failed draw or a seed of the wrong length)
//! leaves it armed. With nothing armed, key generation takes its production
//! path unchanged.

use core::sync::atomic::{AtomicU8, Ordering};

/// Nothing armed.
const DISARMED: u8 = 0;
/// [`corrupt_next_pk_seed`] armed.
const PK_SEED: u8 = 1;
/// [`corrupt_next_pk_root`] armed.
const PK_ROOT: u8 = 2;

static CORRUPT_NEXT_PK: AtomicU8 = AtomicU8::new(DISARMED);

/// Arms the next key generation in the process, of any parameter set, that
/// reaches its pairwise consistency test, to flip every bit of byte 1 of
/// the public key, inside `PK.seed`, before that test. The test then fails,
/// and the module enters its error state. A call refused before the test
/// leaves the seam armed. Disarms [`corrupt_next_pk_root`].
pub fn corrupt_next_pk_seed() {
    arm(&CORRUPT_NEXT_PK, PK_SEED);
}

/// Arms the next key generation in the process, of any parameter set, that
/// reaches its pairwise consistency test, to flip every bit of byte `n + 1`
/// of the public key, inside `PK.root`, before that test. The test then
/// fails, and the module enters its error state. A call refused before the
/// test leaves the seam armed. Disarms [`corrupt_next_pk_seed`].
pub fn corrupt_next_pk_root() {
    arm(&CORRUPT_NEXT_PK, PK_ROOT);
}

/// Disarms [`corrupt_next_pk_seed`] and [`corrupt_next_pk_root`].
pub fn disarm() {
    arm(&CORRUPT_NEXT_PK, DISARMED);
}

/// The public-key byte an armed seam flips.
#[cfg_attr(test, derive(Debug, PartialEq))]
pub(crate) enum PkCorruption {
    /// Byte 1, inside `PK.seed`.
    Seed,
    /// Byte `n + 1`, inside `PK.root`.
    Root,
}

/// The corruption armed for this call, if any; disarms the seam.
pub(crate) fn take_corrupt_next_pk() -> Option<PkCorruption> {
    take(&CORRUPT_NEXT_PK)
}

/// Stores `value` in `cell`, replacing whatever was armed.
fn arm(cell: &AtomicU8, value: u8) {
    cell.store(value, Ordering::SeqCst);
}

/// The corruption `cell` holds, if any; leaves `cell` disarmed.
fn take(cell: &AtomicU8) -> Option<PkCorruption> {
    match cell.swap(DISARMED, Ordering::SeqCst) {
        PK_SEED => Some(PkCorruption::Seed),
        PK_ROOT => Some(PkCorruption::Root),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{AtomicU8, DISARMED, PK_ROOT, PK_SEED, PkCorruption, arm, take};

    /// The arming and taking that the public seam functions and
    /// `take_corrupt_next_pk` perform, on a cell of the test's own: the
    /// process-global cell is taken by every key generation that the
    /// crate's other unit tests run in parallel, so arming it here would
    /// fail one of theirs.
    #[test]
    fn the_seam_is_taken_once_and_the_last_arming_wins() {
        let cell = AtomicU8::new(DISARMED);
        assert_eq!(take(&cell), None);

        arm(&cell, PK_SEED);
        assert_eq!(take(&cell), Some(PkCorruption::Seed));
        assert_eq!(take(&cell), None);

        arm(&cell, PK_ROOT);
        assert_eq!(take(&cell), Some(PkCorruption::Root));
        assert_eq!(take(&cell), None);

        arm(&cell, PK_SEED);
        arm(&cell, PK_ROOT);
        assert_eq!(take(&cell), Some(PkCorruption::Root));
        assert_eq!(take(&cell), None);

        arm(&cell, PK_ROOT);
        arm(&cell, PK_SEED);
        assert_eq!(take(&cell), Some(PkCorruption::Seed));

        arm(&cell, PK_SEED);
        arm(&cell, DISARMED);
        assert_eq!(take(&cell), None);
    }
}
