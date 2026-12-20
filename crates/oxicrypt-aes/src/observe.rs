//! Observation of a CCM decryption's output writes, of block-cipher calls
//! and of key expansions.
//!
//! Every block-cipher call under an expanded key schedule reports itself
//! with [`block_ciphered`]. With the `fault-injection` feature the calls
//! are counted, so a test can compare the work of two operations.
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
//! the expansion of the new one, and with [`schedule_expanded`], between
//! the expansion and the second read of the module state. In a unit test
//! the first records whether the schedule's bytes are zero, and the second
//! fails the module on request (`setting`). In any other build the calls do
//! nothing.

pub(crate) fn schedule_cleared(schedule: &[u8]) {
    #[cfg(test)]
    setting::cleared(schedule);
    #[cfg(not(test))]
    let _ = schedule;
}

pub(crate) fn schedule_expanded() {
    #[cfg(test)]
    setting::expanded();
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

/// Process-global write and block-cipher call counters.
#[cfg(feature = "fault-injection")]
pub(crate) mod seam {
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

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

    /// The output bytes written in this process so far, as the count
    /// before any tag comparison returned equal and the count after.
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
        static FAIL: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn cleared(schedule: &[u8]) {
        CLEARED.set(Some(schedule.iter().all(|&b| b == 0)));
    }

    pub(super) fn expanded() {
        if FAIL.take() {
            oxicrypt_module::enter_error_state("failure injected during a key expansion");
        }
    }

    /// Whether every schedule byte was zero when the last expansion on this
    /// thread began, or `None` when none began since the last call.
    pub(crate) fn take_cleared() -> Option<bool> {
        CLEARED.take()
    }

    /// Puts the module into its error state at the end of the next
    /// expansion on this thread, before the state is read again.
    pub(crate) fn fail_next() {
        FAIL.set(true);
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
