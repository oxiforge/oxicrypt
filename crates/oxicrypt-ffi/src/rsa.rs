//! The body of the RSA signature verification functions of the C interface.

use core::ffi::c_int;

use oxicrypt_rsa::{RsaHash, SignatureError};

use crate::error::status_signature;
use crate::signed_message;

/// A verification function of `oxicrypt_rsa` for a modulus of `K` bytes.
type Verify<const K: usize> =
    fn(RsaHash, &[u8; K], u64, &[u8], &[u8; K]) -> Result<(), SignatureError>;

/// Checks the pointers and lengths as [`signed_message`] does, then calls
/// `function` and gives the code of its answer.
///
/// # Safety
///
/// `n` and `signature` must each be NULL or valid for reads of `K` bytes, and
/// `message` NULL or valid for reads of `message_len` bytes. No other thread
/// may write any of the three during the call.
pub(crate) unsafe fn verify<const K: usize>(
    function: Verify<K>,
    hash: RsaHash,
    n: *const u8,
    e: u64,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
) -> c_int {
    // SAFETY: the contract is this function's own.
    match unsafe { signed_message(n, message, message_len, signature) } {
        Ok((n, message, signature)) => status_signature(function(hash, n, e, message, signature)),
        Err(e) => e as c_int,
    }
}

/// The tests of the functions that call [`verify`].
#[cfg(test)]
mod verify_tests;
