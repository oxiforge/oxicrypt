//! Welch's two-sample t-test on the timings of two input classes, after
//! percentile crops that cut both classes at one value. The comparison of
//! two input classes by that test is the method of Reparaz et al., "dude,
//! is my code constant time?" (EuroS&P 2017); [`cropped_report`] states
//! the rule of the crops.
//!
//! All math here is floating-point; there are no secrets in this
//! module, so it is deliberately non-constant-time.

/// Classification of a t-test result against the harness's thresholds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// `|t| < 3.0`. No leak observable at the current sample budget.
    /// Collecting more samples might still uncover one; this is an
    /// *absence-of-evidence* result, not proof of constant-time.
    Clean,
    /// `3.0 ≤ |t| < 5.0`. Suspicious. Could be a slow-converging
    /// leak, could be measurement noise. Re-run with more samples.
    Warn,
    /// `|t| ≥ 5.0`. Clear leak — the fixed and random classes
    /// produce statistically-separated timing distributions.
    Leak,
}

impl Verdict {
    /// Classify a raw t-statistic against the harness's thresholds.
    #[must_use]
    pub fn from_t(t: f64) -> Verdict {
        let abs = t.abs();
        if abs >= 5.0 {
            Verdict::Leak
        } else if abs >= 3.0 {
            Verdict::Warn
        } else {
            Verdict::Clean
        }
    }

    /// "Worse" verdict wins — used when merging multiple
    /// percentile-cropped results.
    #[must_use]
    pub fn worst(self, other: Verdict) -> Verdict {
        match (self, other) {
            (Verdict::Leak, _) | (_, Verdict::Leak) => Verdict::Leak,
            (Verdict::Warn, _) | (_, Verdict::Warn) => Verdict::Warn,
            _ => Verdict::Clean,
        }
    }

    /// The process exit code for a run whose final verdict is `self`:
    /// `Leak` exits 1, `Warn` exits 1 under `strict` and 0 otherwise, and
    /// `Clean` exits 0.
    #[must_use]
    pub fn exit_code(self, strict: bool) -> i32 {
        match self {
            Verdict::Clean => 0,
            Verdict::Warn => i32::from(strict),
            Verdict::Leak => 1,
        }
    }
}

/// Full result record for one target's measurement run.
#[derive(Debug, Clone)]
pub struct VerdictReport {
    /// Short human-readable target identifier, e.g. `rsa_mont2048_pow_secret`.
    pub target: &'static str,
    /// Number of measurements per class actually fed into the t-test
    /// (pre-cropping). `samples_total / 2` because half goes to each
    /// class.
    pub n_per_class: usize,
    /// The worst-case t-statistic across all percentile crops.
    pub worst_abs_t: f64,
    /// The percentile of the pooled samples at whose value both classes
    /// were cut when `worst_abs_t` was observed. `1.0` means "no cropping
    /// applied".
    pub worst_crop: f64,
    /// Overall verdict — worst-case across all crops.
    pub verdict: Verdict,
}

/// Compute Welch's two-sample t-statistic for two samples of equal
/// length.
///
/// Returns `0.0` if either sample count is below 2.
///
/// When the standard error is zero, as for two constant samples, the
/// statistic is `0.0` if the means are equal and otherwise infinite with
/// the sign of the difference of the means: two classes that never vary
/// but differ are a separation, not an absence of one.
///
/// When the standard error is not finite, because a variance overflowed
/// or a sample holds an infinity, the statistic is likewise `0.0` if the
/// means are equal and otherwise infinite with the sign of their
/// difference.
#[must_use]
pub fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let na = a.len();
    let nb = b.len();
    if na < 2 || nb < 2 {
        return 0.0;
    }
    let (ma, va) = mean_var(a);
    let (mb, vb) = mean_var(b);
    let denom = (va / (na as f64) + vb / (nb as f64)).sqrt();
    if denom == 0.0 {
        return signed_separation(ma - mb);
    }
    if !denom.is_finite() {
        return signed_separation(ma - mb);
    }
    (ma - mb) / denom
}

/// `0.0` for a zero difference of means, else an infinity with its sign.
fn signed_separation(difference: f64) -> f64 {
    if difference == 0.0 {
        0.0
    } else {
        f64::INFINITY.copysign(difference)
    }
}

/// Sample mean and **sample** (Bessel-corrected) variance.
fn mean_var(xs: &[f64]) -> (f64, f64) {
    let n = xs.len() as f64;
    let mean = xs.iter().sum::<f64>() / n;
    let var = xs.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0);
    (mean, var)
}

/// The shares of the pooled samples that [`cropped_report`] keeps, one
/// test each; `1.0` keeps all of them.
const CROPS: [f64; 7] = [1.0, 0.999, 0.995, 0.99, 0.975, 0.95, 0.9];

/// The samples of each class at or below one value, the percentile `p` of
/// `pooled`. All three slices are sorted ascending, and `pooled` holds the
/// samples of both classes. Samples equal to the value are kept, in both
/// classes.
fn crop<'a>(fixed: &'a [f64], random: &'a [f64], pooled: &[f64], p: f64) -> (&'a [f64], &'a [f64]) {
    let rank = ((pooled.len() as f64) * p) as usize;
    let cut = pooled[rank.max(1) - 1];
    let kept = |class: &'a [f64]| &class[..class.partition_point(|x| x.total_cmp(&cut).is_le())];
    (kept(fixed), kept(random))
}

/// Run Welch's test at a battery of percentile crops and return the
/// worst (highest `|t|`) result. `samples_fixed` and `samples_random`
/// are consumed by value — we sort their copies internally — so the
/// caller doesn't have to pre-sort.
///
/// The lowest samples of each class are dropped first, the same number
/// from each: 1% of the fixed class, and at least one. Each crop then cuts
/// both classes at one value, a percentile of the two classes pooled, and
/// each class keeps its samples at or below it.
///
/// One value is used because the slow samples are few. A cut taken from
/// each class by itself falls among them at a different place in each, so
/// one class keeps slower samples than the other, and the difference of
/// the two means then holds the difference of the two cuts. Welch's
/// standard error does not count that, so two identical classes would
/// often be reported as different.
///
/// A crop does not show every difference. When one class is slow more
/// often than the other, and not slower otherwise, a cut below the slow
/// samples leaves two like distributions, and only the number of samples
/// each class keeps differs, which is not tested. Such a difference shows
/// only at the crops that keep slow samples, and the crop at 1.0 always
/// does.
///
/// # Panics
///
/// Panics when the samples dropped first, or a crop, leave fewer than two
/// samples of a class, which Welch's test cannot use. A crop removes at
/// most a tenth of the pooled samples, so that needs a class with few
/// samples or with far fewer than the other.
#[must_use]
pub fn cropped_report(
    target: &'static str,
    mut samples_fixed: Vec<f64>,
    mut samples_random: Vec<f64>,
) -> VerdictReport {
    // Sort ascending so we can crop tails. NaN is not expected here
    // (we feed f64 counts derived from integer clock ticks). One with its
    // sign bit set sorts below every number and is among the lowest
    // samples dropped; any other sorts above every number, and the crops
    // below 1.0 take it first. The crop at 1.0 cuts nothing.
    samples_fixed.sort_by(f64::total_cmp);
    samples_random.sort_by(f64::total_cmp);

    // Drop the lowest samples of each class first, as many from each as
    // 1% of the fixed class and at least one — those are usually
    // impossibly-fast measurements where the CPU pipelined the
    // entire target into a previous instruction's shadow.
    let drop_low = (samples_fixed.len() / 100).max(1);
    let fixed_base = samples_fixed.get(drop_low..).unwrap_or_default();
    let random_base = samples_random.get(drop_low..).unwrap_or_default();
    assert!(
        fixed_base.len() >= 2 && random_base.len() >= 2,
        "ct-validation: {target}: dropping the lowest {drop_low} leaves {} fixed and {} random samples",
        fixed_base.len(),
        random_base.len()
    );
    let mut pooled = [fixed_base, random_base].concat();
    pooled.sort_by(f64::total_cmp);

    let mut worst_abs_t = 0.0_f64;
    let mut worst_crop = 1.0_f64;
    for p in CROPS {
        let (cropped_f, cropped_r) = crop(fixed_base, random_base, &pooled, p);
        assert!(
            cropped_f.len() >= 2 && cropped_r.len() >= 2,
            "ct-validation: {target}: the crop at {p} leaves {} fixed and {} random samples",
            cropped_f.len(),
            cropped_r.len()
        );
        let t = welch_t(cropped_f, cropped_r);
        if t.abs() > worst_abs_t {
            worst_abs_t = t.abs();
            worst_crop = p;
        }
    }

    VerdictReport {
        target,
        n_per_class: samples_fixed.len(),
        worst_abs_t,
        worst_crop,
        verdict: Verdict::from_t(worst_abs_t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// When fixed and random samples are drawn from the same
    /// deterministic sequence, Welch's t should be exactly zero.
    #[test]
    fn welch_t_zero_for_identical_inputs() {
        let xs: Vec<f64> = (0..1000).map(|i| i as f64).collect();
        let t = welch_t(&xs, &xs);
        assert!(
            t.abs() < 1e-12,
            "t should be 0 for identical inputs, got {t}"
        );
    }

    /// Two constant samples with different means give an infinite
    /// statistic signed by the difference, which the verdict classifies as
    /// a leak; two identical constant samples give zero.
    #[test]
    fn welch_t_constant_samples() {
        let low = [5.0_f64; 100];
        let high = [7.0_f64; 100];
        assert_eq!(welch_t(&high, &low).to_bits(), f64::INFINITY.to_bits());
        assert_eq!(welch_t(&low, &high).to_bits(), f64::NEG_INFINITY.to_bits());
        assert_eq!(Verdict::from_t(welch_t(&high, &low)), Verdict::Leak);
        assert_eq!(welch_t(&low, &low).to_bits(), 0.0f64.to_bits());
    }

    /// A standard error that is not finite gives zero for equal means and
    /// a signed infinity otherwise. Alternating ±1e308 has a mean of 0 and
    /// a variance that overflows to infinity; a sample holding an infinity
    /// has an infinite mean and a variance that is not a number.
    #[test]
    fn welch_t_non_finite_standard_error() {
        let spread = [1e308_f64, -1e308, 1e308, -1e308];
        let (mean, var) = mean_var(&spread);
        assert_eq!((mean, var), (0.0, f64::INFINITY));
        let one = [1.0_f64; 4];
        assert_eq!(welch_t(&spread, &spread).to_bits(), 0.0f64.to_bits());
        assert_eq!(
            welch_t(&spread, &one).to_bits(),
            f64::NEG_INFINITY.to_bits()
        );
        assert_eq!(welch_t(&one, &spread).to_bits(), f64::INFINITY.to_bits());

        let infinite = [f64::INFINITY, 0.0, 0.0, 0.0];
        assert!(mean_var(&infinite).1.is_nan());
        assert_eq!(welch_t(&infinite, &one).to_bits(), f64::INFINITY.to_bits());
        assert_eq!(
            welch_t(&one, &infinite).to_bits(),
            f64::NEG_INFINITY.to_bits()
        );
    }

    /// Classic textbook fixture: two small hand-computed samples.
    /// Sample A: [30, 31, 29, 32, 30], mean=30.4, sample var=1.3
    /// Sample B: [28, 27, 29, 26, 28], mean=27.6, sample var=1.3
    /// se = sqrt(1.3/5 + 1.3/5) = sqrt(0.52) ≈ 0.7211
    /// t  = (30.4 − 27.6) / 0.7211 ≈ 3.8828
    #[test]
    fn welch_t_matches_hand_computed_fixture() {
        let a = [30.0_f64, 31.0, 29.0, 32.0, 30.0];
        let b = [28.0_f64, 27.0, 29.0, 26.0, 28.0];
        let t = welch_t(&a, &b);
        // Hand-computed expected value, allow a small FP tolerance.
        assert!((t - 3.8828).abs() < 1e-3, "unexpected t = {t}");
    }

    /// Strongly-separated samples should land in Leak.
    #[test]
    fn verdict_classifies_large_t_as_leak() {
        // 200 samples drawn from two well-separated means. Using an
        // LCG so the test stays deterministic.
        let mut rng: u64 = 0x1234_5678_9abc_def0;
        let mut next = || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (rng >> 33) as u32
        };
        let fixed: Vec<f64> = (0..200).map(|_| 100.0 + f64::from(next() % 10)).collect();
        let random: Vec<f64> = (0..200).map(|_| 200.0 + f64::from(next() % 10)).collect();
        let report = cropped_report("fixture_leak", fixed, random);
        assert_eq!(report.verdict, Verdict::Leak);
        assert!(report.worst_abs_t > 50.0);
    }

    /// Samples from the same distribution should land in Clean.
    #[test]
    fn verdict_classifies_small_t_as_clean() {
        let mut rng: u64 = 0xdead_beef_cafe_babe;
        let mut next = || {
            rng = rng
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (rng >> 33) as u32
        };
        let fixed: Vec<f64> = (0..1000).map(|_| f64::from(next() % 1000)).collect();
        let random: Vec<f64> = (0..1000).map(|_| f64::from(next() % 1000)).collect();
        let report = cropped_report("fixture_clean", fixed, random);
        assert_eq!(
            report.verdict,
            Verdict::Clean,
            "uniform-same-distribution gave t = {}",
            report.worst_abs_t,
        );
    }

    /// Samples a class in the synthetic runs below.
    const N: usize = 5_000;
    /// Standard deviation of the fast group, in ticks.
    const FAST_SD: f64 = 50.0;
    /// Share of the samples in the slow group.
    const SLOW: f64 = 0.06;
    /// Bounds of the slow group's delay, uniform between them, in ticks.
    const SLOW_DELAY: (f64, f64) = (3_000.0, 11_000.0);

    /// Two classes of `N` samples from one distribution: a fast group
    /// about 29,700 ticks and a slow group, the shape measured for a
    /// decryption of a few blocks. The random class's fast samples are
    /// `fast_shift` ticks slower and its slow samples `slow_shift`.
    fn two_groups(seed: u64, fast_shift: f64, slow_shift: f64) -> (Vec<f64>, Vec<f64>) {
        // SplitMix64, as a number in 0 to 1.
        let mut state = seed;
        let mut uniform = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
        };
        let mut class = |fast_shift: f64, slow_shift: f64| -> Vec<f64> {
            (0..N)
                .map(|_| {
                    // Twelve uniforms sum to a near-normal of deviation 1.
                    let normal = (0..12).map(|_| uniform()).sum::<f64>() - 6.0;
                    let fast = 29_700.0 + FAST_SD * normal;
                    if uniform() < SLOW {
                        let (low, high) = SLOW_DELAY;
                        fast + low + (high - low) * uniform() + slow_shift
                    } else {
                        fast + fast_shift
                    }
                })
                .collect()
        };
        (class(0.0, 0.0), class(fast_shift, slow_shift))
    }

    /// The standard error of the difference of the two classes' fast
    /// groups, in ticks.
    fn fast_standard_error() -> f64 {
        FAST_SD * (2.0 / (N as f64 * (1.0 - SLOW))).sqrt()
    }

    /// Two classes of one distribution give no `Leak` over 200 seeds, and
    /// no more than 11 `Warn`.
    ///
    /// A sound t reaches 3 with probability 0.0027, so one of seven crops
    /// does with at most 0.0189, 3.8 of 200 runs. The count of a binomial
    /// of 200 runs at 0.0189 is above 11 with probability below 0.001.
    #[test]
    fn identical_classes_with_a_slow_group_are_not_told_apart() {
        let mut warn = 0;
        let mut leak = 0;
        for seed in 0..200 {
            let (fixed, random) = two_groups(seed, 0.0, 0.0);
            match cropped_report("identical", fixed, random).verdict {
                Verdict::Clean => {}
                Verdict::Warn => warn += 1,
                Verdict::Leak => leak += 1,
            }
        }
        assert!(leak == 0 && warn <= 11, "{leak} LEAK and {warn} WARN");
    }

    /// Every sample of one class slower by 10 standard errors of the fast
    /// groups' difference, about 10 ticks in 29,700, is a `Leak`.
    ///
    /// Ten is twice the threshold. The crop at 0.9 removes the slow group
    /// and about the top twentieth of the fast one. That takes about a
    /// sixth from the shift and a tenth from the standard error, so the
    /// expected t is about 9, and one below 5 is near 4 standard
    /// deviations away.
    #[test]
    fn small_shift_of_one_class_is_a_leak() {
        let shift = 10.0 * fast_standard_error();
        for seed in 0..20 {
            let (fixed, random) = two_groups(seed, shift, shift);
            let report = cropped_report("shifted", fixed, random);
            assert_eq!(report.verdict, Verdict::Leak, "seed {seed}: {report:?}");
        }
    }

    /// The same shift in the fast group alone is a `Leak`, and the crop at
    /// 0.9, which removes the slow group, decides it.
    #[test]
    fn shift_of_the_fast_group_alone_is_a_leak() {
        let shift = 10.0 * fast_standard_error();
        for seed in 0..20 {
            let (fixed, random) = two_groups(seed, shift, 0.0);
            let report = cropped_report("fast group", fixed, random);
            assert_eq!(report.verdict, Verdict::Leak, "seed {seed}: {report:?}");
            let decided_at = report.worst_crop.to_bits();
            assert_eq!(decided_at, 0.9_f64.to_bits(), "seed {seed}: {report:?}");
        }
    }

    /// A shift in the slow group alone is a `Leak`, though the crop at 0.9
    /// removes every slow sample of both classes.
    ///
    /// The shift, about 5,900 ticks, moves the mean of the whole class by
    /// 10 standard errors of the difference of two unshifted, uncropped
    /// classes. It also spreads the class it moves, so the expected t
    /// without a crop is about 7. The crops at 0.975 and 0.95 find more: the
    /// one value they cut at keeps fewer slow samples of the shifted class.
    /// A slow sample's delay has the mean square `(a^2 + ab + b^2) / 3` for
    /// bounds `a` and `b`.
    #[test]
    fn shift_of_the_slow_group_alone_is_a_leak() {
        let (a, b) = SLOW_DELAY;
        let mean = SLOW * (a + b) / 2.0;
        let variance = FAST_SD.powi(2) + SLOW * (a * a + a * b + b * b) / 3.0 - mean.powi(2);
        let shift = 10.0 * (2.0 * variance / N as f64).sqrt() / SLOW;
        for seed in 0..20 {
            let (fixed, random) = two_groups(seed, 0.0, shift);
            let report = cropped_report("slow group", fixed, random);
            assert_eq!(report.verdict, Verdict::Leak, "seed {seed}: {report:?}");
        }
    }

    /// A class wholly slower than the other is a `Leak`, and every crop
    /// keeps enough of both classes to find it.
    #[test]
    fn wholly_slower_class_is_a_leak_at_every_crop() {
        let fast: Vec<f64> = (0..1000).map(|i| f64::from(1_000 + i % 100)).collect();
        let slow: Vec<f64> = (0..1000).map(|i| f64::from(2_000 + i % 100)).collect();
        for (fixed, random) in [(&fast, &slow), (&slow, &fast)] {
            let report = cropped_report("slower", fixed.clone(), random.clone());
            assert_eq!(report.verdict, Verdict::Leak, "{report:?}");

            let sorted = |class: &[f64]| {
                let mut class = class.to_vec();
                class.sort_by(f64::total_cmp);
                class
            };
            let (f, r) = (sorted(fixed), sorted(random));
            let pooled = sorted(&[fixed.as_slice(), random].concat());
            for p in CROPS {
                let (f, r) = crop(&f, &r, &pooled, p);
                let kept = f.len() + r.len();
                assert!(f.len() >= 800 && r.len() >= 800, "crop {p}");
                assert!(kept as f64 >= 2_000.0 * p, "crop {p} kept {kept}");
                assert!(welch_t(f, r).abs() >= 5.0, "crop {p}");
            }
        }
    }

    /// A crop that would leave a class too few samples to test stops the
    /// run and is not passed over.
    #[test]
    #[should_panic(expected = "the crop at 0.975 leaves 1000 fixed and 0 random samples")]
    fn crop_that_empties_a_class_is_refused() {
        let fixed: Vec<f64> = (0..1_010).map(|i| f64::from(i % 100)).collect();
        let random: Vec<f64> = (0..30).map(|_| 5_000.0).collect();
        let _ = cropped_report("uneven", fixed, random);
    }

    /// A class with fewer than two samples left once the lowest are
    /// dropped stops the run with a message that gives the counts, whether
    /// it is the fixed or the random class, empty or only short.
    #[test]
    fn class_too_short_after_the_low_cut_is_refused() {
        for (fixed, random, dropped, left) in [
            (0, 20, 1, (0, 19)),
            (20, 0, 1, (19, 0)),
            (2, 20, 1, (1, 19)),
            (20, 2, 1, (19, 1)),
            (1_010, 5, 10, (1_000, 0)),
        ] {
            let stop = std::panic::catch_unwind(|| {
                cropped_report("short", vec![1.0; fixed], vec![1.0; random])
            })
            .expect_err("a class is too short");
            assert_eq!(
                stop.downcast_ref::<String>().map(String::as_str),
                Some(
                    format!(
                        "ct-validation: short: dropping the lowest {dropped} leaves {} fixed and {} random samples",
                        left.0, left.1
                    )
                    .as_str()
                )
            );
        }
    }

    /// The crops are these seven. A missing one would hide the separations
    /// that only it finds.
    #[test]
    fn crops_are_the_seven_levels() {
        let levels = [1.0_f64, 0.999, 0.995, 0.99, 0.975, 0.95, 0.9];
        assert_eq!(
            CROPS.map(f64::to_bits).as_slice(),
            levels.map(f64::to_bits).as_slice(),
            "{CROPS:?}"
        );
    }

    /// The cut is the sample whose rank is the crop's share of the pooled
    /// count, rounded down. With 1 to 20 pooled and no ties, 0.9 cuts at
    /// 18, 0.975 at 19 and 1.0 at 20.
    #[test]
    fn cut_is_at_the_rank_rounded_down() {
        let fixed: Vec<f64> = (0..10).map(|i| f64::from(2 * i + 1)).collect();
        let random: Vec<f64> = (0..10).map(|i| f64::from(2 * i + 2)).collect();
        let pooled: Vec<f64> = (1..=20).map(f64::from).collect();
        for (p, kept) in [(0.9, (9, 9)), (0.975, (10, 9)), (1.0, (10, 10))] {
            let (f, r) = crop(&fixed, &random, &pooled, p);
            assert_eq!((f.len(), r.len()), kept, "crop {p}");
        }
    }

    /// Samples equal to the cut are kept, in both classes: at 0.9 the cut
    /// falls among the 2s, which are the top fifth of each class.
    #[test]
    fn ties_at_the_cut_are_kept_in_both_classes() {
        let class = [[1.0; 80].as_slice(), &[2.0; 20]].concat();
        let mut pooled = [class.as_slice(), &class].concat();
        pooled.sort_by(f64::total_cmp);
        let (fixed, random) = crop(&class, &class, &pooled, 0.9);
        assert_eq!((fixed.len(), random.len()), (100, 100));

        // With a tenth of 3s above them, the 2s stay and the 3s go.
        let class = [[1.0; 75].as_slice(), &[2.0; 15], &[3.0; 10]].concat();
        let mut pooled = [class.as_slice(), &class].concat();
        pooled.sort_by(f64::total_cmp);
        let (fixed, random) = crop(&class, &class, &pooled, 0.9);
        assert_eq!((fixed.len(), random.len()), (90, 90));
    }

    #[test]
    fn verdict_worst_is_monotone() {
        assert_eq!(Verdict::Clean.worst(Verdict::Warn), Verdict::Warn);
        assert_eq!(Verdict::Warn.worst(Verdict::Clean), Verdict::Warn);
        assert_eq!(Verdict::Leak.worst(Verdict::Clean), Verdict::Leak);
        assert_eq!(Verdict::Clean.worst(Verdict::Leak), Verdict::Leak);
        assert_eq!(Verdict::Leak.worst(Verdict::Warn), Verdict::Leak);
    }

    #[test]
    fn exit_code_fails_warn_only_under_strict() {
        assert_eq!(Verdict::Clean.exit_code(false), 0);
        assert_eq!(Verdict::Warn.exit_code(false), 0);
        assert_eq!(Verdict::Leak.exit_code(false), 1);
        assert_eq!(Verdict::Clean.exit_code(true), 0);
        assert_eq!(Verdict::Warn.exit_code(true), 1);
        assert_eq!(Verdict::Leak.exit_code(true), 1);
    }
}
