//! ct-validation target: [`oxicrypt_module::secret_eq`] over two strings
//! of 64 bytes, the longest MAC the module produces.
//!
//! The claim is that the time depends on the length of the strings and not
//! on whether, or where, they differ. It is measured over three pairs of
//! classes, each with a verdict of its own. The secret is the second
//! string; the first is fixed.
//!
//! Fixed class, in each pair = the two strings are equal, every call.
//! Random class:
//!
//! - `secret_eq_first_byte` = they differ in the first byte only, by a
//!   random difference.
//! - `secret_eq_last_byte` = they differ in the last byte only, by a random
//!   difference.
//! - `secret_eq_random` = the second string is random.
//!
//! The answer of every call is checked after the counter has been read. A
//! wrong one, or a refusal, stops the run.

use crate::measure::{DrawFn, RunConfig, run_target_checked};
use crate::stats::VerdictReport;
use core::cell::Cell;
use oxicrypt_module::{Error, secret_eq};

const LEN: usize = 64;

/// The first string, and the second in the fixed class.
const EXPECTED: [u8; LEN] = [0x5c; LEN];

/// A comparison with the signature of [`secret_eq`].
pub(crate) type EqFn = fn(&[u8], &[u8]) -> Result<bool, Error>;

/// How the strings of the random class differ.
#[derive(Clone, Copy)]
pub(crate) enum Pair {
    FirstByte,
    LastByte,
    Random,
}

impl Pair {
    /// Fills `input` with a string that differs from [`EXPECTED`], from the
    /// random bytes `raw`. A random string equals it with probability 2^-512.
    fn draw(self, raw: &[u8], input: &mut [u8]) {
        let at = match self {
            Pair::FirstByte => 0,
            Pair::LastByte => LEN - 1,
            Pair::Random => return input.copy_from_slice(raw),
        };
        input.copy_from_slice(&EXPECTED);
        input[at] ^= raw[at] | 1;
    }
}

/// Measure `eq` on one pair of classes, reported as `name`.
pub(crate) fn run_pair(name: &'static str, eq: EqFn, pair: Pair, cfg: &RunConfig) -> VerdictReport {
    let first = EXPECTED;
    assert_eq!(
        eq(&first, &EXPECTED),
        Ok(true),
        "ct-validation: {name} refused, or found equal strings different"
    );

    let eq = std::hint::black_box(eq);
    let answer = Cell::new(Ok(true));
    let target = Box::new(|secret: &[u8]| {
        answer.set(eq(std::hint::black_box(&first), secret));
    });
    let draw: DrawFn<'_> = Box::new(move |raw, input| pair.draw(raw, input));
    let mut wrong = 0usize;
    let check = |class: u8| wrong += usize::from(answer.get() != Ok(class == 0));
    let report = run_target_checked(name, &EXPECTED, draw, target, check, cfg);
    assert_eq!(
        wrong, 0,
        "ct-validation: {name} gave wrong answers while it was timed"
    );
    report
}

/// Measure [`secret_eq`] on one pair of classes, reported as `name`.
pub(crate) fn run(name: &'static str, pair: Pair, cfg: &RunConfig) -> VerdictReport {
    run_pair(name, secret_eq, pair, cfg)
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
    fn each_pair_differs_where_it_says() {
        for byte in 0..=u8::MAX {
            let raw = [byte; LEN];
            let differ = |pair: Pair| {
                let mut input = [0; LEN];
                pair.draw(&raw, &mut input);
                (0..LEN)
                    .filter(|&i| input[i] != EXPECTED[i])
                    .collect::<Vec<_>>()
            };
            assert_eq!(differ(Pair::FirstByte), [0]);
            assert_eq!(differ(Pair::LastByte), [LEN - 1]);
            let mut input = [0; LEN];
            Pair::Random.draw(&raw, &mut input);
            assert_eq!(input, raw);
        }
    }

    #[test]
    fn secret_eq_answers_every_sample() {
        crate::targets::start_module();
        for pair in [Pair::FirstByte, Pair::LastByte, Pair::Random] {
            run("secret_eq", pair, &CFG);
        }
    }

    #[test]
    #[should_panic(expected = "gave wrong answers while it was timed")]
    fn one_wrong_answer_stops_the_run() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let wrong_once: EqFn = |a, b| {
            let wrong = CALLS.fetch_add(1, Ordering::Relaxed) == 200;
            Ok((a == b) != wrong)
        };
        run_pair("wrong_once", wrong_once, Pair::LastByte, &CFG);
    }
}
