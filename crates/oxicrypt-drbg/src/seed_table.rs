//! The environment rows: the classes of target whose seed comes from the
//! in-boundary SP 800-90B jitter source, and the labels every surface uses
//! to name the seed path.
//!
//! Each row mirrors one row of the Security Policy's §9.3.0 table, and the
//! `claim_table_matches_policy` test compares the two.

use oxicrypt_entropy::h::MinEntropy;
use oxicrypt_entropy::jitter::JitterSource;
use oxicrypt_entropy::pipeline::EntropyPipeline;
use oxicrypt_entropy::source::TimerSource;
use oxicrypt_entropy::timer::PlatformTimer;

use crate::seed::SourceKind;

/// One environment row.
#[derive(Debug)]
pub(crate) struct EnvRow {
    /// The `target_arch` the row covers.
    pub(crate) arch: &'static str,
    /// The `target_os` the row covers.
    pub(crate) os: &'static str,
    /// The timer the jitter source reads on this target.
    pub(crate) timer: TimerSource,
    /// The claimed min-entropy per sample, never below [`MIN_CLAIM`].
    pub(crate) claimed_h: MinEntropy,
    /// The SP 800-90B source the row draws from.
    pub(crate) source: SourceKind,
    /// The row id in the Security Policy's §9.3.0 table.
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "read by the test that compares the table with the Security Policy"
        )
    )]
    pub(crate) policy_ref: &'static str,
    /// The label every surface uses for the jitter path under this row.
    pub(crate) label: &'static str,
}

/// The lowest min-entropy per sample any row may claim.
pub(crate) const MIN_CLAIM: MinEntropy = MinEntropy::from_fraction_floor_const(1, 2);

/// The environment rows, in Security Policy order.
pub(crate) const ROWS: &[EnvRow] = &[EnvRow {
    arch: "x86_64",
    os: "linux",
    timer: TimerSource::RawCounter,
    claimed_h: MinEntropy::from_fraction_floor_const(1, 2),
    source: SourceKind::Jitter,
    policy_ref: "OE-1",
    label: LABEL_ROW_OE_1,
}];

/// The number of labels a decided seed path can report: one per row, and
/// the operating-system path's.
#[cfg(any(test, feature = "fault-injection"))]
const DECIDED_LABELS: usize = ROWS.len().saturating_add(1);

/// Every label a decided seed path can report, the operating-system path's
/// first and then each environment row's in table order. `"undecided"`,
/// the label before any draw has decided the path, is not among them.
#[cfg(any(test, feature = "fault-injection"))]
pub(crate) const SEED_PATH_LABELS: [&str; DECIDED_LABELS] = decided_labels();

#[cfg(any(test, feature = "fault-injection"))]
#[allow(
    clippy::indexing_slicing,
    reason = "evaluated only at compile time, where an index out of range fails the build"
)]
const fn decided_labels() -> [&'static str; DECIDED_LABELS] {
    let mut labels = [LABEL_OPERATING_SYSTEM; DECIDED_LABELS];
    let mut i = 0;
    while i < ROWS.len() {
        labels[i.saturating_add(1)] = ROWS[i].label;
        i = i.saturating_add(1);
    }
    labels
}

/// Whether every row claims at least [`MIN_CLAIM`].
const fn rows_meet_floor(mut rows: &[EnvRow]) -> bool {
    while let [row, rest @ ..] = rows {
        if row.claimed_h.steps() < MIN_CLAIM.steps() {
            return false;
        }
        rows = rest;
    }
    true
}

const _: () = assert!(
    rows_meet_floor(ROWS),
    "an environment row claims less than 1/2 bit of min-entropy per sample"
);

/// The label of the operating-system path, taken when no row matches the
/// target.
pub(crate) const LABEL_OPERATING_SYSTEM: &str =
    "operating-system generator (untested operational environment, IG 9.3.A AC2)";

/// The label of the jitter path under row `OE-1`. A row names a class of
/// machines and the module cannot tell the tested machine from another of
/// that class, so the label says where the assurance holds.
pub(crate) const LABEL_ROW_OE_1: &str =
    "jitter source, environment row OE-1; assurance only on the tested machine";

/// Why the seed path is the operating system's generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OsReason {
    /// No row matches the running target.
    NoRow,
}

/// The seed path decided for this process.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SeedChoice {
    /// The jitter source, under the matching row.
    Assessed(&'static EnvRow),
    /// The operating system's generator.
    Os(OsReason),
}

impl SeedChoice {
    /// The path name a [`crate::SeedPathReport`] carries.
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Assessed(_) => "environment-row",
            Self::Os(_) => "operating-system",
        }
    }

    /// The label every surface uses for this path.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Assessed(row) => row.label,
            Self::Os(OsReason::NoRow) => LABEL_OPERATING_SYSTEM,
        }
    }
}

/// The jitter pipeline the environment-row path draws from.
pub(crate) type Pipeline = EntropyPipeline<JitterSource<'static, PlatformTimer>>;

/// The process's seed-path decision and, on the environment-row path, its
/// started pipeline.
pub(crate) struct SeedState {
    /// The decided path.
    pub(crate) choice: SeedChoice,
    /// The started pipeline, present on the environment-row path.
    pub(crate) pipeline: Option<Pipeline>,
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::print_stderr,
        reason = "test assertions panic by design, and a skipped policy check is reported on stderr"
    )]

    use std::path::PathBuf;
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::{MIN_CLAIM, OsReason, ROWS, SeedChoice};
    use oxicrypt_entropy::h::MinEntropy;
    use oxicrypt_entropy::source::TimerSource;

    #[test]
    fn seed_labels() {
        let row = ROWS.first().unwrap();
        assert_eq!(row.policy_ref, "OE-1");
        let jitter = SeedChoice::Assessed(row);
        assert_eq!(
            jitter.label(),
            "jitter source, environment row OE-1; assurance only on the tested machine"
        );
        assert_eq!(jitter.path(), "environment-row");
        let report = crate::SeedPathReport::of(jitter);
        assert_eq!(report.path, "environment-row");
        assert_eq!(report.label, jitter.label());
        let os = SeedChoice::Os(OsReason::NoRow);
        assert_eq!(
            os.label(),
            "operating-system generator (untested operational environment, IG 9.3.A AC2)"
        );
        assert_eq!(os.path(), "operating-system");
        assert_eq!(crate::SeedPathReport::of(os).path, "operating-system");
        assert_eq!(super::SEED_PATH_LABELS, [os.label(), jitter.label()]);
    }

    /// The Security Policy, resolved as `tools/doc-guard` resolves it.
    fn policy_path() -> PathBuf {
        if let Some(value) = std::env::var("OXICRYPT_SECURITY_POLICY")
            .ok()
            .filter(|v| !v.is_empty())
        {
            let path = PathBuf::from(value);
            return if path.is_dir() {
                path.join("security-policy.md")
            } else {
                path
            };
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home)
            .join("repos/oxicrypt-policy")
            .join("security-policy.md")
    }

    fn timer_name(timer: TimerSource) -> &'static str {
        match timer {
            TimerSource::RawCounter => "raw counter",
            TimerSource::OsNanoClock => "os nanosecond clock",
            TimerSource::InternalTimerThread => "internal timer thread",
        }
    }

    /// Parses `num/den` into the value `from_fraction_floor_const` gives.
    fn parse_h(text: &str) -> MinEntropy {
        let (num, den) = text
            .split_once('/')
            .unwrap_or_else(|| panic!("H `{text}` is not a fraction num/den"));
        MinEntropy::from_fraction_floor_const(
            num.trim().parse().unwrap(),
            den.trim().parse().unwrap(),
        )
    }

    /// The `(id, arch, os, timer, H)` rows of the §9.3 environment table.
    fn policy_rows(policy: &str) -> Vec<(String, String, String, String, u32)> {
        let mut lines = policy.lines();
        lines
            .by_ref()
            .find(|line| line.starts_with('#') && line.contains("9.3"))
            .expect("the Security Policy has a §9.3 heading");
        lines
            .by_ref()
            .find(|line| line.trim() == "| id | arch | os | timer | H |")
            .expect("§9.3 holds the `| id | arch | os | timer | H |` table");
        let separator = lines.next().expect("the table has a separator row");
        assert!(
            separator.starts_with("|---"),
            "unexpected separator {separator:?}"
        );
        lines
            .take_while(|line| line.trim_start().starts_with('|'))
            .map(|line| {
                let cells: Vec<&str> = line
                    .trim()
                    .trim_matches('|')
                    .split('|')
                    .map(str::trim)
                    .collect();
                assert_eq!(cells.len(), 5, "row {line:?} does not have five cells");
                (
                    cells[0].to_string(),
                    cells[1].to_string(),
                    cells[2].to_string(),
                    cells[3].to_string(),
                    parse_h(cells[4]).steps(),
                )
            })
            .collect()
    }

    #[test]
    fn claim_table_matches_policy() {
        assert!(!ROWS.is_empty());
        for row in ROWS {
            assert!(
                row.claimed_h >= MIN_CLAIM,
                "row {} claims below 1/2",
                row.policy_ref
            );
        }

        let path = policy_path();
        let Ok(policy) = std::fs::read_to_string(&path) else {
            let optional =
                std::env::var("OXICRYPT_SECURITY_POLICY_OPTIONAL").is_ok_and(|v| v == "1");
            assert!(
                optional,
                "the Security Policy is not readable at {}; set OXICRYPT_SECURITY_POLICY, or \
                 OXICRYPT_SECURITY_POLICY_OPTIONAL=1 to skip this comparison",
                path.display()
            );
            std::eprintln!(
                "SKIP claim_table_matches_policy: the Security Policy is not provisioned at {}",
                path.display()
            );
            return;
        };

        let mut from_policy = policy_rows(&policy);
        let mut from_table: Vec<_> = ROWS
            .iter()
            .map(|row| {
                (
                    row.policy_ref.to_string(),
                    row.arch.to_string(),
                    row.os.to_string(),
                    timer_name(row.timer).to_string(),
                    row.claimed_h.steps(),
                )
            })
            .collect();
        from_policy.sort();
        from_table.sort();
        assert_eq!(from_table, from_policy);
    }
}
