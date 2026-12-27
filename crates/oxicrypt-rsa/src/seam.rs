//! The test seams for key generation, signature verification and the power-up
//! self-tests of verification, compiled only with the `fault-injection`
//! feature or in this crate's own tests.
//!
//! [`corrupt_next_pk`](crate::seam::corrupt_next_pk) is process-global:
//! one flag, shared by RSA-2048, RSA-3072 and RSA-4096, read and cleared at
//! the entry of the next key generation in the process whichever size it
//! is. With the flag clear, key generation takes its production path
//! unchanged.
//!
//! The fault keeps `n` full-width and odd, so it passes the modulus shape
//! checks and reaches the arithmetic of the pairwise consistency test: the
//! CRT signature is recombined from `p` and `q`, which no longer match `n`,
//! and the Bellcore verify-after-sign check, `s^e mod n` compared with the
//! encoded message, refuses it. That check is the equation the outer
//! verification computes, so no corruption of `n` reaches the outer
//! verification without first failing it.
//!
//! [`fail_after_verification`](crate::seam::fail_after_verification) and
//! [`preset_message_len`](crate::seam::preset_message_len) belong to the
//! calling thread and are shared by both schemes and every size. The six
//! verification functions, their testing interfaces and the power-up
//! self-tests of verification reach them; a pairwise consistency test does
//! not. [`fail_self_test`](crate::seam::fail_self_test) belongs to the
//! calling thread too, and to one modulus size.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};

static CORRUPT_NEXT_PK: AtomicBool = AtomicBool::new(false);

std::thread_local! {
    static FAIL_AFTER_VERIFICATION: Cell<bool> = const { Cell::new(false) };
    static MESSAGE_LEN: Cell<Option<u64>> = const { Cell::new(None) };
    static FAIL_SELF_TEST: Cell<Option<usize>> = const { Cell::new(None) };
}

#[cfg(test)]
std::thread_local! {
    static VERIFICATIONS: Cell<u32> = const { Cell::new(0) };
}

/// The number of verifications whose result this thread has held; clears it.
#[cfg(test)]
pub(crate) fn take_verifications() -> u32 {
    VERIFICATIONS.take()
}

/// Arms the next key generation in the process, through the `generate` of
/// any modulus size, to flip bit 0 of byte 0 of the big-endian modulus `n`
/// before its pairwise consistency test. The test then fails, and the
/// module enters its error state.
pub fn corrupt_next_pk() {
    CORRUPT_NEXT_PK.store(true, Ordering::SeqCst);
}

/// Disarms [`corrupt_next_pk`].
pub fn disarm() {
    CORRUPT_NEXT_PK.store(false, Ordering::SeqCst);
}

/// Whether [`corrupt_next_pk`] armed this call; clears the flag.
pub(crate) fn take_corrupt_next_pk() -> bool {
    CORRUPT_NEXT_PK.swap(false, Ordering::SeqCst)
}

/// Makes the next verification on this thread put the module in its error
/// state once its result is held and before its final state check, whatever
/// the result is.
pub fn fail_after_verification() {
    FAIL_AFTER_VERIFICATION.set(true);
}

/// Marks the point at which the result is held, and fails the module if
/// [`fail_after_verification`] armed the thread.
pub(crate) fn verification_held() {
    #[cfg(test)]
    VERIFICATIONS.set(VERIFICATIONS.get().wrapping_add(1));
    if FAIL_AFTER_VERIFICATION.replace(false) {
        oxicrypt_module::enter_error_state("simulated fault");
    }
}

/// Makes the next verification on this thread that hashes its message hash
/// it as if `bytes` bytes had come before it, for a test at the longest
/// message a hash accepts.
pub fn preset_message_len(bytes: u64) {
    MESSAGE_LEN.set(Some(bytes));
}

/// The length [`preset_message_len`] set on this thread; clears it.
pub(crate) fn take_message_len() -> Option<u64> {
    MESSAGE_LEN.take()
}

/// Makes the next power-up self-test of verification on this thread with a
/// modulus of `modulus_bytes` bytes (256, 384 or 512) read its stored
/// signature with one bit changed, so that the test fails. The self-tests of
/// the other sizes leave the fault armed.
pub fn fail_self_test(modulus_bytes: usize) {
    FAIL_SELF_TEST.set(Some(modulus_bytes));
}

/// The stored signature of a self-test, with bit 0 of its first byte changed
/// if [`fail_self_test`] armed the thread for its length; that clears it.
pub(crate) fn known_signature<const K: usize>(mut signature: [u8; K]) -> [u8; K] {
    if FAIL_SELF_TEST.get() == Some(K) {
        FAIL_SELF_TEST.set(None);
        if let Some(first) = signature.first_mut() {
            *first ^= 1;
        }
    }
    signature
}
