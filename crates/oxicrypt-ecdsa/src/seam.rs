//! The test seams for key generation, verification and the power-up
//! self-tests of ECDSA, compiled only with the `fault-injection` feature or
//! in this crate's own tests.
//!
//! [`corrupt_next_pk`](crate::seam::corrupt_next_pk) is process-global:
//! one flag, shared by P-256 and P-384, read and cleared at the entry of
//! the next key generation in the process whichever curve it is. With the
//! flag clear, key generation takes its production path unchanged.
//!
//! The fault makes the encoded public key fail point decoding, so the
//! pairwise consistency test exercised is the path where verification
//! rejects the key.
//!
//! [`fail_after_verification`](crate::seam::fail_after_verification) is a
//! flag of the calling thread, shared by both curves and cleared by the next
//! verification, or validation by `validate_public_key`, that reaches it.
//! [`fail_self_test`](crate::seam::fail_self_test) is one too, cleared by the
//! next power-up self-test of ECDSA that makes the verification it is for.
//!
//! In this crate's own tests the `order_check` module also records the
//! steps public-key validation begins, counts its `n·Q` computations, and
//! can make them use `n − 1`.

use core::cell::Cell;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::SignatureError;

/// The two signatures a power-up self-test verifies.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfTestSignature {
    /// The stored one, which verifies.
    Stored,
    /// The stored one with a bit changed, which is a mismatch.
    Altered,
}

/// What a verification answers.
type Answer = Result<(), SignatureError>;

static CORRUPT_NEXT_PK: AtomicBool = AtomicBool::new(false);

std::thread_local! {
    static FAIL_AFTER_VERIFICATION: Cell<bool> = const { Cell::new(false) };
    static SELF_TEST_ANSWER: Cell<Option<(SelfTestSignature, Answer)>> =
        const { Cell::new(None) };
}

/// Arms the next key generation in the process, through
/// `EcdsaP256PrivateKey::generate` or `EcdsaP384PrivateKey::generate`, to
/// flip every bit of byte 1 of the encoded public key, the first byte of
/// its x-coordinate, before its pairwise consistency test. The test then
/// fails, and the module enters its error state.
pub fn corrupt_next_pk() {
    CORRUPT_NEXT_PK.store(true, Ordering::SeqCst);
}

/// Disarms [`corrupt_next_pk`], and [`fail_self_test`] for this thread.
pub fn disarm() {
    CORRUPT_NEXT_PK.store(false, Ordering::SeqCst);
    SELF_TEST_ANSWER.set(None);
}

/// Whether [`corrupt_next_pk`] armed this call; clears the flag.
pub(crate) fn take_corrupt_next_pk() -> bool {
    CORRUPT_NEXT_PK.swap(false, Ordering::SeqCst)
}

/// Makes the next verification on this thread put the module in its error
/// state once its result is held and before its final state check, whatever
/// the result is. The verification inside a pairwise consistency test
/// counts as one, and so does a call of `validate_public_key`, a testing
/// interface.
pub fn fail_after_verification() {
    FAIL_AFTER_VERIFICATION.set(true);
}

/// Marks the point at which the result is held, and fails the module if
/// [`fail_after_verification`] armed the thread.
pub(crate) fn verification_held() {
    if FAIL_AFTER_VERIFICATION.replace(false) {
        oxicrypt_module::enter_error_state("simulated fault");
    }
}

/// Makes the next power-up self-test of ECDSA on this thread, of either
/// curve, fail: the verification of its stored signature answers
/// [`SignatureError::Mismatch`].
pub fn fail_self_test() {
    let mismatch = Err(SignatureError::Mismatch);
    SELF_TEST_ANSWER.set(Some((SelfTestSignature::Stored, mismatch)));
}

/// Makes the next power-up self-test of ECDSA on this thread get `answer`
/// from its verification of `signature`.
#[cfg(test)]
pub(crate) fn answer_in_self_test(signature: SelfTestSignature, answer: Answer) {
    SELF_TEST_ANSWER.set(Some((signature, answer)));
}

/// What a power-up self-test reads as the answer of its verification of
/// `signature`: `answer`, or the wrong one if the thread is armed for that
/// signature, which clears it.
pub(crate) fn self_test_answer(signature: SelfTestSignature, answer: Answer) -> Answer {
    match SELF_TEST_ANSWER.get() {
        Some((armed, wrong)) if armed == signature => {
            SELF_TEST_ANSWER.set(None);
            wrong
        }
        _ => answer,
    }
}

/// The steps of public-key validation and its computations of `n·Q`,
/// recorded per thread and for both curves together.
#[cfg(test)]
pub(crate) mod order_check {
    use core::cell::Cell;

    std::thread_local! {
        static CALLS: Cell<u64> = const { Cell::new(0) };
        static ONE_SHORT: Cell<bool> = const { Cell::new(false) };
        static STEPS: Cell<u32> = const { Cell::new(0) };
    }

    /// Records that public-key validation begins its step `number`, 1 to
    /// 4 as `from_sec1_uncompressed_validated` numbers them.
    pub(crate) fn begin(number: u32) {
        STEPS.with(|steps| steps.set(steps.get().saturating_mul(10).saturating_add(number)));
    }

    /// The steps a decoding on this thread began, in order, as the decimal
    /// digits of one number: 12 when it stopped in step 2.
    pub(crate) fn steps<T>(call: impl FnOnce() -> T) -> (T, u32) {
        STEPS.with(|steps| steps.set(0));
        let result = call();
        (result, STEPS.with(Cell::get))
    }

    /// Counts a computation of `n·Q` and returns the multiplier it uses:
    /// the odd `order`, or `order - 1` inside [`one_short`].
    pub(crate) fn multiplier<const L: usize>(mut order: [u64; L]) -> [u64; L] {
        CALLS.with(|calls| calls.set(calls.get().saturating_add(1)));
        if ONE_SHORT.with(Cell::get)
            && let Some(low) = order.first_mut()
        {
            *low ^= 1;
        }
        order
    }

    /// The computations of `n·Q` on this thread so far.
    pub(crate) fn calls() -> u64 {
        CALLS.with(Cell::get)
    }

    /// Runs `call` with `n − 1` in place of `n` on this thread.
    pub(crate) fn one_short<T>(call: impl FnOnce() -> T) -> T {
        ONE_SHORT.with(|flag| flag.set(true));
        let result = call();
        ONE_SHORT.with(|flag| flag.set(false));
        result
    }
}
