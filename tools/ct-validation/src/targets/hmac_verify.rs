//! ct-validation target: `Hmac::verify` of `oxicrypt-hmac`, for
//! HMAC-SHA-256.
//!
//! The claim is that the time does not show whether the received MAC is
//! the right one. The secret is the received MAC; the key and the message
//! are fixed.
//!
//! Fixed class = the right MAC, every call.
//! Random class = the right MAC with its first byte changed, by a random
//! difference.
//!
//! The two classes get different answers. Up to the second read of the
//! counter, the code around the call does the same work for both. The object to verify is keyed and fed the message
//! before the counter is read, in every iteration and with no regard to its
//! class. The timed region takes that object, calls the verification and
//! stores the answer whole. The check that follows the second read depends on
//! the class; a wrong answer, or a refusal, stops the run.

use crate::measure::{DrawFn, RunConfig, run_target_checked};
use crate::stats::VerdictReport;
use core::cell::Cell;
use oxicrypt_hmac::{HmacSha256, MacError};

const MAC_LEN: usize = 32;
const KEY: [u8; 32] = [0x0b; 32];
const MESSAGE: [u8; 32] = [0x6b; 32];

/// A verification with the signature of `HmacSha256::verify`.
pub(crate) type VerifyFn = fn(HmacSha256, &[u8; MAC_LEN]) -> Result<(), MacError>;

/// An object keyed with [`KEY`] that has absorbed [`MESSAGE`].
fn fed() -> HmacSha256 {
    let mut mac = HmacSha256::new(&KEY).expect("HMAC key");
    mac.update(&MESSAGE);
    mac
}

/// Fills `input` with `right`, its first byte changed by a difference taken
/// from the random bytes `raw`.
fn change_first_byte(right: &[u8; MAC_LEN], raw: &[u8], input: &mut [u8]) {
    input.copy_from_slice(right);
    input[0] ^= raw[0] | 1;
}

/// Measure `verify` on the classes of this module, reported as `name`.
pub(crate) fn run_verify(name: &'static str, verify: VerifyFn, cfg: &RunConfig) -> VerdictReport {
    let mut right = [0u8; MAC_LEN];
    fed().finalize_into(&mut right).expect("HMAC");
    assert_eq!(
        verify(fed(), &right),
        Ok(()),
        "ct-validation: {name} refused the right MAC"
    );

    let verify = std::hint::black_box(verify);
    let ready = Cell::new(None);
    let answer = Cell::new(Ok(()));
    let draw: DrawFn<'_> = Box::new(|raw, input| {
        change_first_byte(&right, raw, input);
        ready.set(Some(fed()));
    });
    let target = Box::new(|secret: &[u8]| {
        let mac = secret.try_into().expect("the length of the fixed class");
        let object = ready.take().expect("one object for each call");
        answer.set(verify(object, mac));
    });
    let mut wrong = 0usize;
    let check = |class: u8| {
        let due = if class == 0 {
            Ok(())
        } else {
            Err(MacError::Mismatch)
        };
        wrong += usize::from(answer.get() != due);
    };
    let report = run_target_checked(name, &right, draw, target, check, cfg);
    assert_eq!(
        wrong, 0,
        "ct-validation: {name} gave wrong answers while it was timed"
    );
    report
}

/// Measure `HmacSha256::verify` under the paired-class protocol and return
/// the cropped t-test report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    run_verify("hmac_verify", HmacSha256::verify, cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    const CFG: RunConfig = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };

    #[test]
    fn the_random_class_differs_in_the_first_byte_only() {
        let right = [0x5c; MAC_LEN];
        for byte in 0..=u8::MAX {
            let mut input = [0; MAC_LEN];
            change_first_byte(&right, &[byte; MAC_LEN], &mut input);
            assert_ne!(input[0], right[0]);
            assert_eq!(input[1..], right[1..]);
        }
    }

    #[test]
    fn hmac_verify_answers_every_sample() {
        crate::targets::start_module();
        assert_eq!(run(&CFG).target, "hmac_verify");
    }

    /// The preflight makes the first call and the warm-up the next ten, so
    /// the wrong answer falls on a sample.
    #[test]
    #[should_panic(expected = "gave wrong answers while it was timed")]
    fn one_wrong_verification_stops_the_run() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        crate::targets::start_module();
        let wrong_once: VerifyFn = |object, mac| {
            let answer = object.verify(mac);
            if CALLS.fetch_add(1, Ordering::Relaxed) == 200 {
                return answer.map_or(Ok(()), |()| Err(MacError::Mismatch));
            }
            answer
        };
        run_verify("wrong_once", wrong_once, &CFG);
    }
}
