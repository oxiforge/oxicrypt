//! The test switch `OXI_REQUIRE_ACCEL`: a comma-separated list of names of
//! accelerated implementations whose tests must run. On a processor without
//! the instructions of an implementation, its tests return early unless the
//! variable names it, and then they fail. Only test code reads the variable.

// Each test target uses a part of this file.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic
)]

use std::string::{String, ToString};
use std::vec::Vec;

pub const SWITCH: &str = "OXI_REQUIRE_ACCEL";

/// The value of the switch, if it is set.
fn switch() -> Option<String> {
    std::env::var_os(SWITCH).map(|v| v.into_string().expect("UTF-8"))
}

/// The names in `variable`. It panics on a name that `listed` does not hold.
fn required<'a>(variable: Option<&'a str>, listed: &[String]) -> Vec<&'a str> {
    let names: Vec<&str> = variable.map_or_else(Vec::new, |v| v.split(',').collect());
    for wanted in &names {
        assert!(
            listed.iter().any(|known| known == wanted),
            "{SWITCH} names {wanted:?}, which no implementation list holds"
        );
    }
    names
}

/// Whether `variable` requires an implementation of `listed`.
fn requires_any(variable: Option<&str>, listed: impl FnOnce() -> Vec<String>) -> bool {
    // An unset switch needs no list, which Miri could not read.
    variable.is_some() && !required(variable, &listed()).is_empty()
}

/// Whether the switch is set. It panics on a name no list holds.
pub fn is_set() -> bool {
    requires_any(switch().as_deref(), listed)
}

/// The names of the accelerated implementations the module lists, read from
/// the validated-configuration definition, which `tools/doc-guard` holds to
/// the `IMPLEMENTATIONS` lists.
pub fn listed() -> Vec<String> {
    let definition = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .map(|dir| dir.join("docs/validation/validated-configuration.toml"))
        .find(|path| path.is_file())
        .expect("the validated-configuration definition");
    let text = std::fs::read_to_string(definition).unwrap();
    let list = text
        .split_once("\nimplementations = [\n")
        .and_then(|(_, rest)| rest.split_once("\n]"))
        .expect("the list of implementations")
        .0;
    let names: Vec<String> = list
        .lines()
        .filter(|line| line.contains("module = "))
        .map(|line| {
            line.split_once("name = \"")
                .and_then(|(_, rest)| rest.split_once('"'))
                .expect("a name")
                .0
                .to_string()
        })
        .collect();
    assert!(!names.is_empty());
    names
}

/// Whether a test of the implementation `name` runs its body: when `probe`
/// answers `true`. With a `false` answer it panics if `variable` names the
/// implementation. A name in `variable` that is not in `listed` always
/// panics.
pub fn decide(
    variable: Option<&str>,
    name: &str,
    listed: &[String],
    probe: impl FnOnce() -> bool,
) -> bool {
    let required = required(variable, listed);
    if probe() {
        return true;
    }
    assert!(
        !required.contains(&name),
        "{SWITCH} requires {name}, and this processor does not have its instructions"
    );
    false
}

/// [`decide`] over the environment variable and the module's lists.
pub fn runs(name: &str, probe: impl FnOnce() -> bool) -> bool {
    decide(switch().as_deref(), name, &listed(), probe)
}

/// The body of `require_accel_fails_when_probe_is_false` in each accelerated
/// crate: [`decide`] with a probe that is false, over a list built here, and
/// the names that it and [`requires_any`] reject.
pub fn check_decide() {
    let listed = ["one".to_string(), "two".to_string()];
    let panics = |variable: &str, probe: bool| {
        std::panic::catch_unwind(|| decide(Some(variable), "one", &listed, || probe)).is_err()
    };
    assert!(!decide(None, "one", &listed, || false));
    assert!(decide(None, "one", &listed, || true));
    assert!(!decide(Some("two"), "one", &listed, || false));
    assert!(decide(Some("one"), "one", &listed, || true));
    for variable in ["one", "one,two", "two,one"] {
        assert!(panics(variable, false), "{variable}");
    }
    let any = |variable: Option<&str>| {
        std::panic::catch_unwind(|| requires_any(variable, || listed.to_vec())).ok()
    };
    assert_eq!(any(None), Some(false));
    assert_eq!(any(Some("two,one")), Some(true));
    for variable in ["three", "one,three", "1", ""] {
        assert!(panics(variable, true), "{variable}");
        assert!(panics(variable, false), "{variable}");
        assert_eq!(any(Some(variable)), None, "{variable}");
    }
}
