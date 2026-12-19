//! Control target for [`super::ccm_open_invalid`]: the same shapes,
//! classes and call through an `OpenFn`, to a decryption that differs
//! from [`oxicrypt_aes::ccm_decrypt`] only in refusing a malformed input
//! before any block-cipher call. The harness must report it as not
//! constant-time; built only with the `fixture` feature.
//!
//! The leak it must report is that of a refusal which skips the whole
//! pass. It does not show that the harness would detect a difference of a
//! single block-cipher call; the unit test `ccm_malformed_same_work` of
//! `oxicrypt-aes` checks the calls by count.

use super::ccm_open_invalid::{OpenFn, run_shapes};
use crate::measure::RunConfig;
use crate::stats::VerdictReport;
use oxicrypt_aes::{CcmKey, ModeError, ccm_decrypt};

/// [`ccm_decrypt`] with an early refusal of a nonce outside 7 to 13 bytes
/// and of a ciphertext too long for the nonce's length field.
fn open_early_exit(
    key: &CcmKey,
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    if !(7..=13).contains(&nonce.len())
        || (ciphertext.len() as u128) >> (8 * (15 - nonce.len())) != 0
    {
        return Err(ModeError::TagMismatch);
    }
    ccm_decrypt(key, nonce, aad, ciphertext, tag, plaintext_out)
}

/// Measure the early refusal on both shapes and return the report with
/// the smaller worst |t|, so that a leak means that each shape was told
/// from a wrong tag.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    let open: OpenFn = open_early_exit;
    let [nonce, payload] = run_shapes("ccm_open_invalid_leaky", open, cfg);
    if payload.worst_abs_t < nonce.worst_abs_t {
        payload
    } else {
        nonce
    }
}
