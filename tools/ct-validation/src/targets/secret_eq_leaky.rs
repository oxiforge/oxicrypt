//! Control target for [`super::secret_eq`]: the same three pairs of classes
//! and the same state checks around a comparison that stops at the first
//! difference. The harness must report it as not constant-time; built only
//! with the `fixture` feature.
//!
//! The leak it must report is in the pairs `secret_eq_leaky_first_byte` and
//! `secret_eq_leaky_random`. Strings that differ in the last byte only are
//! read to the end, as equal ones are, so `secret_eq_leaky_last_byte` need
//! not leak.
//!
//! `scripts/check-ct-eq-codegen.sh --leaky` reads the compiled
//! [`ct_eq_leaky`] and must refuse it.

use super::secret_eq::{Pair, run_pair};
use crate::measure::RunConfig;
use crate::stats::VerdictReport;
use oxicrypt_module::{Error, require_operational};

/// Whether `a` and `b` hold the same bytes, answered at the first
/// difference.
// Public and not inlined, so that its compiled code has a symbol.
#[inline(never)]
#[must_use]
pub fn ct_eq_leaky(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for (x, y) in a.iter().zip(b) {
        // `black_box` keeps the compiler from comparing many bytes at once.
        if std::hint::black_box(x ^ y) != 0 {
            return false;
        }
    }
    true
}

fn secret_eq_leaky(a: &[u8], b: &[u8]) -> Result<bool, Error> {
    require_operational()?;
    let equal = ct_eq_leaky(a, b);
    require_operational()?;
    Ok(equal)
}

/// Measure the early exit on one pair of classes, reported as `name`.
pub(crate) fn run(name: &'static str, pair: Pair, cfg: &RunConfig) -> VerdictReport {
    run_pair(name, secret_eq_leaky, pair, cfg)
}

#[cfg(test)]
#[test]
fn leaky_comparison_answers_as_equality_does() {
    super::start_module();
    let cfg = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };
    for pair in [Pair::FirstByte, Pair::LastByte, Pair::Random] {
        run("secret_eq_leaky", pair, &cfg);
    }
    assert!(!ct_eq_leaky(b"a", b"ab"));
}
