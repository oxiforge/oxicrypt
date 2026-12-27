//! The test seam for the ECDH services and self-tests, compiled only with
//! the `fault-injection` feature or in this crate's own tests.
//!
//! Every switch belongs to the calling thread, serves both curves, and is
//! cleared by the call that takes it. It shares no switch with the
//! [seam for ECDSA](crate::seam).
//!
//! The three switches for key generation exclude each other: the last one
//! set applies. The next key generation takes it at its entry, so one that
//! is refused at its gate clears it too.

use core::cell::Cell;

use oxicrypt_module::{NotApprovedOutsideWorkspaceSealed, Rbg, RbgError};

/// What the next key generation meets.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KeyFault {
    /// The public key of another pair, which is a valid one.
    OtherPublicKey,
    /// A public key that is not a point of the curve.
    InvalidPublicKey,
    /// A generator whose every output the sampler rejects.
    RejectedDraws,
}

std::thread_local! {
    static KEY_FAULT: Cell<Option<KeyFault>> = const { Cell::new(None) };
    static FAIL_AFTER_SHARED_SECRET: Cell<bool> = const { Cell::new(false) };
    static FAIL_SELF_TEST: Cell<bool> = const { Cell::new(false) };
    #[cfg(test)]
    static KEEP_KNOWN_ANSWER_KEY: Cell<bool> = const { Cell::new(false) };
}

/// Makes the next key generation on this thread fail its pairwise
/// consistency test: the public key becomes that of another pair after it
/// is derived. It passes its validation, and the two shared secrets of the
/// test differ. The module enters its error state.
pub fn corrupt_next_pk() {
    KEY_FAULT.set(Some(KeyFault::OtherPublicKey));
}

/// Makes the next key generation on this thread fail the validation of its
/// own public key: one byte of the x-coordinate changes after the key is
/// derived. The module enters its error state.
pub fn fail_own_key_validation() {
    KEY_FAULT.set(Some(KeyFault::InvalidPublicKey));
}

/// Makes the next key generation on this thread return
/// [`RbgError::OutputRejected`]: its sampler draws from a generator whose
/// outputs are all ones, not from the caller's.
pub fn reject_draws() {
    KEY_FAULT.set(Some(KeyFault::RejectedDraws));
}

/// Makes the next shared-secret computation on this thread put the module in
/// its error state once its result is held and before its final state check,
/// whatever the result is. The testing interfaces that take the private key
/// as bytes are such computations too.
pub fn fail_after_shared_secret() {
    FAIL_AFTER_SHARED_SECRET.set(true);
}

/// Makes the next known-answer test on this thread fail: one byte of the
/// first shared secret it computes changes before the comparison.
pub fn fail_self_test() {
    FAIL_SELF_TEST.set(true);
}

/// Clears every switch of this thread.
pub fn disarm() {
    KEY_FAULT.set(None);
    FAIL_AFTER_SHARED_SECRET.set(false);
    FAIL_SELF_TEST.set(false);
    #[cfg(test)]
    KEEP_KNOWN_ANSWER_KEY.set(false);
}

/// Makes the next known-answer test on this thread meet a valid key where
/// it expects the refusal of an altered one.
#[cfg(test)]
pub(super) fn accept_altered_key() {
    KEEP_KNOWN_ANSWER_KEY.set(true);
}

/// Undoes the change of the last byte of `altered` if
/// [`accept_altered_key`] armed the thread.
#[cfg(test)]
pub(super) fn keep_known_answer_key(altered: &mut [u8]) {
    if KEEP_KNOWN_ANSWER_KEY.replace(false)
        && let Some(byte) = altered.last_mut()
    {
        *byte ^= 1;
    }
}

/// The fault of the key generation that calls this; clears it.
pub(super) fn take_key_fault() -> Option<KeyFault> {
    KEY_FAULT.take()
}

/// Applies `fault` to the encoded public key `q`, with `other` the public
/// key of another pair.
pub(super) fn corrupt_public_key<const N: usize>(
    fault: Option<KeyFault>,
    q: &mut [u8; N],
    other: &[u8; N],
) {
    match fault {
        Some(KeyFault::OtherPublicKey) => *q = *other,
        Some(KeyFault::InvalidPublicKey) => {
            if let Some(byte) = q.get_mut(1) {
                *byte ^= 0xFF;
            }
        }
        Some(KeyFault::RejectedDraws) | None => {}
    }
}

/// Marks the point at which the shared secret or the refusal is held, and
/// fails the module if [`fail_after_shared_secret`] armed the thread.
pub(super) fn shared_secret_held() {
    if FAIL_AFTER_SHARED_SECRET.replace(false) {
        oxicrypt_module::enter_error_state("simulated fault");
    }
}

/// Changes one byte of `z` if [`fail_self_test`] armed the thread.
pub(super) fn corrupt_known_answer(z: &mut [u8]) {
    if FAIL_SELF_TEST.replace(false)
        && let Some(byte) = z.first_mut()
    {
        *byte ^= 1;
    }
}

/// A generator whose every output is all ones.
pub(super) struct AllOnes;

impl NotApprovedOutsideWorkspaceSealed for AllOnes {}

impl Rbg for AllOnes {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        out.fill(0xFF);
        Ok(())
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// The bytes the ECDH services wiped on one thread, each kind counted when
/// the wipe left all of the value zero.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WipedBytes {
    /// Of an [`EcdhP256PrivateKey`](super::EcdhP256PrivateKey).
    pub p256_private_key: usize,
    /// Of an [`EcdhP384PrivateKey`](super::EcdhP384PrivateKey).
    pub p384_private_key: usize,
    /// Of a [`SharedSecretP256`](super::SharedSecretP256).
    pub p256_shared_secret: usize,
    /// Of a [`SharedSecretP384`](super::SharedSecretP384).
    pub p384_shared_secret: usize,
    /// Of a draw that made no scalar.
    pub draw: usize,
    /// Of the public key of a pair that was not returned.
    pub public_key: usize,
}

/// The bytes `call` wiped on this thread.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub fn wiped_by<T>(call: impl FnOnce() -> T) -> (T, WipedBytes) {
    use crate::wipe::{WipedLimbs, wiped};
    const KINDS: [WipedLimbs; 6] = [
        WipedLimbs::EcdhP256Key,
        WipedLimbs::EcdhP384Key,
        WipedLimbs::SharedSecretP256,
        WipedLimbs::SharedSecretP384,
        WipedLimbs::Draw,
        WipedLimbs::EcdhPublicKey,
    ];
    let before = KINDS.map(wiped);
    let result = call();
    let mut after = KINDS.map(wiped);
    for (count, earlier) in after.iter_mut().zip(before) {
        *count = count.saturating_sub(earlier);
    }
    let [
        p256_private_key,
        p384_private_key,
        p256_shared_secret,
        p384_shared_secret,
        draw,
        public_key,
    ] = after;
    let wiped = WipedBytes {
        p256_private_key,
        p384_private_key,
        p256_shared_secret,
        p384_shared_secret,
        draw,
        public_key,
    };
    (result, wiped)
}
