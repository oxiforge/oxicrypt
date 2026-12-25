//! Control target for [`super::hmac_verify`]: the same classes and the same
//! work around the call, to a verification that compares the computed MAC
//! with the received one by a loop that stops at the first difference. The
//! harness must report it as not constant-time; built only with the
//! `fixture` feature.
//!
//! It differs from `HmacSha256::verify` in two more ways, each the same for
//! both classes: `finalize_into` reads the module state once more, before
//! the comparison, and the computed MAC is not zeroized.
//!
//! The right MAC is read to its last byte, and one that differs in its first
//! byte no further than that.

use super::hmac_verify::run_verify;
use super::secret_eq_leaky::ct_eq_leaky;
use crate::measure::RunConfig;
use crate::stats::VerdictReport;
use oxicrypt_hmac::{HmacSha256, MacError};
use oxicrypt_module::require_operational;

/// `HmacSha256::verify` with an early-exit comparison.
fn verify_early_exit(mac: HmacSha256, received: &[u8; 32]) -> Result<(), MacError> {
    let mut computed = [0u8; 32];
    mac.finalize_into(&mut computed)?;
    let equal = ct_eq_leaky(&computed, received);
    require_operational()?;
    if equal {
        Ok(())
    } else {
        Err(MacError::Mismatch)
    }
}

/// Measure the early-exit verification under the paired-class protocol and
/// return the cropped t-test report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    run_verify("hmac_verify_leaky", verify_early_exit, cfg)
}

#[cfg(test)]
#[test]
fn leaky_verification_answers_every_sample() {
    super::start_module();
    let cfg = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };
    assert_eq!(run(&cfg).target, "hmac_verify_leaky");
}
