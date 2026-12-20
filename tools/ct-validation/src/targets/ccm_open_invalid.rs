//! ct-validation target: [`oxicrypt_aes::ccm_decrypt`] of a malformed
//! input (SP 800-38C §6.2).
//!
//! §6.2 asks that a refusal at step 7, a malformed input, not be told
//! from one at step 10, a tag that does not match, "for example, from the
//! timing of the error message". The claim is that the time of a refused
//! decryption does not tell the two apart. Both classes are refused with
//! the same error, over the same associated data, ciphertext and tag, so
//! they differ only in the nonce length. Success against refusal is not
//! compared: the caller sees which it was.
//!
//! There are two shapes of malformed input, each measured on its own. The
//! secret is the nonce length in both. Fixed class, in both = a nonce of
//! seven zero bytes, whose 8-byte length field holds every length, and a
//! wrong tag, every call.
//!
//! - Nonce length. Random class = a nonce of 0, 6, 14 or 64 bytes, chosen
//!   per call.
//! - Payload length, over 65,536 bytes of ciphertext. Random class = a
//!   13-byte nonce, whose 2-byte length field does not hold that length,
//!   every call.
//!
//! Seven zero bytes are also the nonce [`ccm_decrypt`] processes a
//! malformed input under, so both classes put the same blocks through the
//! cipher under the same key.
//!
//! Measured: whether the path differs, that is the length checks, the
//! choice of the nonce, the number of block-cipher calls and the
//! comparison. Not measured: the effect of the nonce's bytes on the time of
//! the cipher, whose S-box lookups depend on them. A well-formed input
//! under another nonce puts other blocks through the cipher, and a verdict
//! here does not say that its time equals that of a malformed input.

use crate::measure::{DrawFn, RunConfig, run_target_drawn};
use crate::stats::VerdictReport;
use core::cell::Cell;
use oxicrypt_aes::{CcmKey, ModeError, ccm_decrypt, ccm_encrypt};

const KEY: [u8; 16] = [0x2b; 16];

/// The bytes every nonce is a prefix of.
const NONCE: [u8; 64] = [0; 64];

/// The nonce length of the wrong tag: with [`NONCE`], the nonce
/// [`ccm_decrypt`] processes a malformed input under.
const VALID_LEN: u8 = 7;

const AAD: [u8; 20] = [0xad; 20];

const TAG_LEN: usize = 16;

/// A decryption with the signature of [`ccm_decrypt`].
pub(crate) type OpenFn =
    fn(&CcmKey, &[u8], &[u8], &[u8], &[u8], &mut [u8]) -> Result<(), ModeError>;

/// One kind of malformed input.
struct Shape {
    ciphertext_len: usize,
    /// The nonce lengths that make the input malformed.
    malformed: &'static [u8],
}

const SHAPES: [Shape; 2] = [
    Shape {
        ciphertext_len: 37,
        malformed: &[0, 6, 14, 64],
    },
    Shape {
        ciphertext_len: 65_536,
        malformed: &[13],
    },
];

/// Measure `open` on one shape under the paired-class protocol, reported
/// as `name`.
fn run_shape(name: &'static str, open: OpenFn, shape: &Shape, cfg: &RunConfig) -> VerdictReport {
    let mut key = CcmKey::new();
    key.set_key(&KEY, TAG_LEN).expect("CCM key");
    let plaintext = vec![0x77u8; shape.ciphertext_len];
    let mut ciphertext = vec![0u8; shape.ciphertext_len];
    let mut tag = [0u8; TAG_LEN];
    let mut out = vec![0u8; shape.ciphertext_len];
    let valid = &NONCE[..usize::from(VALID_LEN)];
    ccm_encrypt(&key, valid, &AAD, &plaintext, &mut ciphertext, &mut tag).expect("CCM seal");
    assert_eq!(
        open(&key, valid, &AAD, &ciphertext, &tag, &mut out),
        Ok(()),
        "ct-validation: {name} refused the correct tag"
    );
    tag[0] ^= 1;
    for &len in shape.malformed.iter().chain([&VALID_LEN]) {
        let nonce = &NONCE[..usize::from(len)];
        assert_eq!(
            open(&key, nonce, &AAD, &ciphertext, &tag, &mut out),
            Err(ModeError::TagMismatch),
            "ct-validation: {name} accepted a {len}-byte nonce"
        );
    }

    let open = std::hint::black_box(open);
    let other_result = Cell::new(false);
    let target = Box::new(|secret: &[u8]| {
        let nonce = &NONCE[..usize::from(secret[0])];
        let r = std::hint::black_box(open(&key, nonce, &AAD, &ciphertext, &tag, &mut out));
        // Written on every call of either class, whatever the result.
        other_result.set(other_result.get() | !matches!(r, Err(ModeError::TagMismatch)));
    });
    let draw: DrawFn<'_> = Box::new(|raw, input| {
        input[0] = shape.malformed[usize::from(raw[0]) % shape.malformed.len()];
    });
    let report = run_target_drawn(name, &[VALID_LEN], draw, target, cfg);
    assert!(
        !other_result.get(),
        "ct-validation: {name} returned a result other than TagMismatch while it was timed"
    );
    report
}

/// Measure `open` on each shape in turn, in the order nonce length,
/// payload length.
pub(crate) fn run_shapes(name: &'static str, open: OpenFn, cfg: &RunConfig) -> [VerdictReport; 2] {
    SHAPES.map(|shape| run_shape(name, open, &shape, cfg))
}

/// Measure [`ccm_decrypt`] on both shapes and return the report with the
/// larger worst |t|, which bounds the other.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    let [nonce, payload] = run_shapes("ccm_open_invalid", ccm_decrypt, cfg);
    if payload.worst_abs_t > nonce.worst_abs_t {
        payload
    } else {
        nonce
    }
}
