//! Observation of a CCM decryption's output writes, of block-cipher calls,
//! of key expansions and of calls of the TLS record cores, and the points at
//! which a test fails the module.
//!
//! Every block-cipher call under an expanded key schedule reports itself
//! with [`block_ciphered`]. With the `fault-injection` feature the calls
//! are counted, so a test can compare the work of two operations.
//!
//! [`schedule_expanded`], [`wrap_started`], [`block_called`] and
//! [`computed`] each report a [`FailurePoint`], at which
//! [`fail_at`](crate::seam::fail_at) puts the module into its error state,
//! in this crate's own tests and with the `fault-injection` feature. In any
//! other build they do nothing.
//!
//! [`ccm_decrypt`](crate::ccm_decrypt) marks the start of each decryption
//! with [`decryption_started`], reports each run of bytes it writes to the
//! caller's output with [`output_written`] and the result of its tag
//! comparison with [`tag_compared`]. The seam counts the writes the decrypt
//! path reports through it, not writes to the slice. With the
//! `fault-injection` feature it splits the reported bytes into those before
//! and after a comparison that returned equal in the same decryption, so a
//! test can observe that no output precedes verification. Without the
//! feature the calls do nothing.
//!
//! The expansion of a key schedule reports itself with
//! [`schedule_cleared`], between the zeroization of the old schedule and
//! the expansion of the new one. In a unit test the call records whether
//! the schedule's bytes are zero (`setting`). In any other build it does
//! nothing. In a unit test [`schedule_expanded`], which follows the
//! expansion, also counts the expansions of a thread. A TLS record key
//! reports itself as [`schedule_cleared`] does with
//! [`record_key_cleared`], which also reads the IV value, between those two
//! steps of a setter and at the end of its drop.
//!
//! The four cores that seal and open TLS records report each call with
//! [`record_core_entered`]. With the `fault-injection` feature the calls of
//! a thread are counted and the place of the last is kept, so a test can
//! see that two callers enter one core. Without it the call does nothing.

use crate::block::KeySchedule;
#[cfg(any(test, feature = "fault-injection"))]
use crate::seam::{FailurePoint, reached};

pub(crate) fn record_key_cleared(schedule: &KeySchedule, iv: &[u8]) {
    #[cfg(test)]
    setting::record_key_cleared(schedule.bytes(), iv);
    #[cfg(not(test))]
    let _ = (schedule, iv);
}

pub(crate) fn schedule_cleared(schedule: &[u8]) {
    #[cfg(test)]
    setting::cleared(schedule);
    #[cfg(not(test))]
    let _ = schedule;
}

pub(crate) fn schedule_expanded() {
    #[cfg(test)]
    setting::expanded();
    #[cfg(any(test, feature = "fault-injection"))]
    reached(FailurePoint::KeyExpanded);
}

pub(crate) fn wrap_started() {
    #[cfg(any(test, feature = "fault-injection"))]
    reached(FailurePoint::WrapStarted);
}

pub(crate) fn block_called() {
    #[cfg(any(test, feature = "fault-injection"))]
    reached(FailurePoint::BlockCall);
}

pub(crate) fn computed() {
    #[cfg(any(test, feature = "fault-injection"))]
    reached(FailurePoint::Computed);
}

pub(crate) fn block_ciphered() {
    #[cfg(feature = "fault-injection")]
    seam::ciphered();
}

pub(crate) fn decryption_started() {
    #[cfg(feature = "fault-injection")]
    seam::started();
}

pub(crate) fn output_written(len: usize) {
    #[cfg(feature = "fault-injection")]
    seam::written(len);
    #[cfg(not(feature = "fault-injection"))]
    let _ = len;
}

pub(crate) fn tag_compared(equal: bool) {
    #[cfg(feature = "fault-injection")]
    seam::compared(equal);
    #[cfg(not(feature = "fault-injection"))]
    let _ = equal;
}

#[cfg_attr(feature = "fault-injection", track_caller)]
pub(crate) fn record_core_entered() {
    #[cfg(feature = "fault-injection")]
    seam::record_core_entered(core::panic::Location::caller());
}

/// Process-global write and block-cipher call counters, and the calls of
/// the TLS record cores on each thread.
#[cfg(feature = "fault-injection")]
pub(crate) mod seam {
    use core::cell::Cell;
    use core::panic::Location;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    std::thread_local! {
        static RECORD_CORES: Cell<(u64, Option<&'static Location<'static>>)> =
            const { Cell::new((0, None)) };
    }

    pub(super) fn record_core_entered(place: &'static Location<'static>) {
        let (calls, _) = RECORD_CORES.get();
        RECORD_CORES.set((calls.saturating_add(1), Some(place)));
    }

    /// The calls of a TLS record core made on this thread since the last
    /// call of this function, and the place in the source at which the last
    /// of them reported itself. The place tells one core from another, and
    /// from a copy of it.
    #[cfg(test)]
    pub(crate) fn take_record_core_calls() -> (u64, Option<&'static Location<'static>>) {
        RECORD_CORES.take()
    }

    static VERIFIED: AtomicBool = AtomicBool::new(false);
    static BEFORE: AtomicU64 = AtomicU64::new(0);
    static AFTER: AtomicU64 = AtomicU64::new(0);
    static BLOCK_CALLS: AtomicU64 = AtomicU64::new(0);

    pub(super) fn ciphered() {
        BLOCK_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    /// The block-cipher calls made in this process so far, under every
    /// key and in both cipher directions.
    #[cfg(test)]
    pub(crate) fn block_calls() -> u64 {
        BLOCK_CALLS.load(Ordering::SeqCst)
    }

    pub(super) fn started() {
        VERIFIED.store(false, Ordering::SeqCst);
    }

    pub(super) fn written(len: usize) {
        let counter = if VERIFIED.load(Ordering::SeqCst) {
            &AFTER
        } else {
            &BEFORE
        };
        counter.fetch_add(len as u64, Ordering::SeqCst);
    }

    pub(super) fn compared(equal: bool) {
        if equal {
            VERIFIED.store(true, Ordering::SeqCst);
        }
    }

    /// The output bytes written in this process so far: those written
    /// before, and those written after, the tag comparison of their own
    /// decryption returned equal.
    #[cfg(test)]
    pub(crate) fn writes() -> (u64, u64) {
        (BEFORE.load(Ordering::SeqCst), AFTER.load(Ordering::SeqCst))
    }
}

/// What the unit tests observe of a key being set, per thread.
#[cfg(test)]
pub(crate) mod setting {
    use core::cell::Cell;

    std::thread_local! {
        static CLEARED: Cell<Option<bool>> = const { Cell::new(None) };
        static RECORD_KEY: Cell<Option<[bool; 2]>> = const { Cell::new(None) };
        static EXPANSIONS: Cell<u64> = const { Cell::new(0) };
    }

    pub(super) fn expanded() {
        EXPANSIONS.set(EXPANSIONS.get().saturating_add(1));
    }

    /// The key schedules expanded on this thread.
    pub(crate) fn expansions() -> u64 {
        EXPANSIONS.get()
    }

    pub(super) fn record_key_cleared(schedule: &[u8], iv: &[u8]) {
        RECORD_KEY.set(Some(
            [schedule, iv].map(|bytes| bytes.iter().all(|&b| b == 0)),
        ));
    }

    /// Whether every byte of the schedule and every byte of the IV value was
    /// zero when a record key on this thread last reported itself, or `None`
    /// when none has since the last call.
    #[cfg(feature = "fault-injection")]
    pub(crate) fn take_record_key_cleared() -> Option<[bool; 2]> {
        RECORD_KEY.take()
    }

    pub(super) fn cleared(schedule: &[u8]) {
        let before = CLEARED.get().unwrap_or(true);
        CLEARED.set(Some(before && schedule.iter().all(|&b| b == 0)));
    }

    /// Whether every byte of the schedule was zero when each expansion on
    /// this thread since the last call began, or `None` when none began.
    pub(crate) fn take_cleared() -> Option<bool> {
        CLEARED.take()
    }
}

#[cfg(all(test, feature = "fault-injection"))]
mod tests {
    use super::{decryption_started, output_written, seam::writes, tag_compared};

    /// A write that the second of two decryptions reports before its own
    /// comparison counts as before verification, though the first
    /// decryption's tag compared equal.
    #[test]
    fn verification_does_not_carry_into_the_next_decryption() {
        crate::test_support::isolated(
            "observe::tests::verification_does_not_carry_into_the_next_decryption",
            &["two decryptions"],
            |_| {
                decryption_started();
                tag_compared(true);
                output_written(3);
                decryption_started();
                output_written(2);
                assert_eq!(writes(), (2, 3));
            },
        );
    }
}
