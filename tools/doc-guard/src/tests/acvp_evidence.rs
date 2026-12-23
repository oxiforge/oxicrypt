//! The record of algorithm testing against the harness's registration and the
//! validated-configuration definition. The rules: every graded vector set has
//! a passing run under each acceleration setting, and a run names only
//! implementations its algorithm reaches. The published record is held to the
//! rules on a row. The rules on the whole record are checked on a constructed
//! one, and on the published one by a test that is ignored until its runs
//! exist; until then it may lack runs and nothing else.

use super::acceleration_sites::COUNTER_READER;
use super::hash_sources::{changed, collapsed};
use super::validated_configuration::Definition;
use super::{BTreeSet, Path, fs, read_source, source_root};
use acvp_harness::acceleration::REACHES;
use acvp_harness::dispatch::with_default_handlers;
use acvp_harness::json::{self, JsonValue};
use std::process::Command;

const EVIDENCE: &str = "docs/validation/acvp-demo-evidence.json";
const PAGE: &str = "docs/validation/ACVP-EVIDENCE.md";
const GENERATOR: &str = "scripts/gen-acvp-evidence-md.py";

/// The registered algorithms that no vector set can be requested for, each
/// with the reason.
const NOT_GRADED: [(&str, &str); 1] = [("XMSS", "the demonstration server does not advertise it")];

/// A registered vector set, and the operations with accelerated
/// implementations that it reaches.
struct Service {
    algorithm: String,
    mode: Option<String>,
    revision: String,
    /// Whether the record has to have runs of it.
    is_graded: bool,
    /// Those that every test group reaches.
    always: Vec<String>,
    /// Those that some test groups reach.
    sometimes: Vec<String>,
}

impl Service {
    fn reaches(&self, operation: &String) -> bool {
        self.always.contains(operation) || self.sometimes.contains(operation)
    }
}

/// The vector sets the harness has a handler for.
fn services() -> Vec<Service> {
    let mut out = Vec::new();
    with_default_handlers().for_each_handler(|handler| {
        let algorithm = handler.algorithm();
        let is_graded = handler.acvp_capabilities().is_some()
            && !NOT_GRADED.iter().any(|(name, _)| *name == algorithm);
        let reach = REACHES
            .iter()
            .find(|r| (r.algorithm, r.mode) == (algorithm, handler.mode()));
        let owned = |operations: &[&str]| operations.iter().map(|o| (*o).to_owned()).collect();
        out.push(Service {
            algorithm: algorithm.to_owned(),
            mode: handler.mode().map(str::to_owned),
            revision: handler.revision().to_owned(),
            is_graded,
            always: reach.map_or_else(Vec::new, |r| owned(r.always)),
            sometimes: reach.map_or_else(Vec::new, |r| owned(r.sometimes)),
        });
    });
    out
}

fn text<'a>(row: &'a JsonValue, field: &str) -> Option<&'a str> {
    row.get(field).and_then(JsonValue::as_str)
}

fn rows(record: &JsonValue) -> &[JsonValue] {
    let rows = record.get("sessions").and_then(JsonValue::as_array);
    rows.expect("the record has rows")
}

/// The accelerated implementations of `operation`, in list order.
fn accelerated<'a>(definition: &'a Definition, operation: &str) -> Vec<&'a str> {
    definition
        .implementations
        .iter()
        .filter(|i| i.module.is_some() && i.operation == operation)
        .map(|i| i.name.as_str())
        .collect()
}

/// The last day of the results computed before the harness had the
/// acceleration setting. They cannot say under which setting they ran.
const BEFORE_THE_SETTING: &str = "2026-12-21";

/// Whether `row` was graded up to [`BEFORE_THE_SETTING`], its date being of
/// the form `dddd-dd-dd`. It counts as a run under neither setting.
fn is_before_the_setting(row: &JsonValue) -> bool {
    text(row, "graded_on").is_some_and(|day| {
        let has_the_form = day.len() == 10
            && day.bytes().enumerate().all(|(at, byte)| match at {
                4 | 7 => byte == b'-',
                _ => byte.is_ascii_digit(),
            });
        has_the_form && day <= BEFORE_THE_SETTING
    })
}

/// Whether `row` is of LMS or of the TLS 1.2 key derivation of RFC 5246,
/// `kdf-components` / `tls` / `1.0`. The harness has fewer LMS modes than it
/// had, and no handler of the other by design (`prd/tls-kdf.md`); the graded
/// rows stay as history.
fn is_of_a_removed_handler(row: &JsonValue) -> bool {
    let of = |field: &str, value: &str| text(row, field) == Some(value);
    of("algorithm", "LMS")
        || of("algorithm", "kdf-components") && of("mode", "tls") && of("revision", "1.0")
}

/// What is wrong in `row`: its algorithm, mode and revision together, which
/// one of `services` has, its setting, and its names. A row of
/// [`is_before_the_setting`] has no setting and no names, and one of
/// [`is_of_a_removed_handler`] too needs no service.
fn row_faults(row: &JsonValue, services: &[Service], definition: &Definition) -> Vec<String> {
    let id = row.get("vector_set_id").and_then(JsonValue::as_i64);
    let what = format!("vector set {}", id.unwrap_or_default());
    let is_old = is_before_the_setting(row);
    if is_old && states_a_run(row) {
        return vec![format!(
            "{what} states a run and was graded before the setting existed"
        )];
    }
    let Some(service) = services.iter().find(|service| is_of(row, service)) else {
        if is_old && is_of_a_removed_handler(row) {
            return Vec::new();
        }
        return vec![format!("{what} is of no vector set the harness registers")];
    };
    if is_old {
        return Vec::new();
    }
    let setting = text(row, "acceleration");
    if !matches!(setting, Some("off" | "on")) {
        return vec![format!("{what} names no setting")];
    }
    let served = row
        .get("implementations_served")
        .and_then(JsonValue::as_array)
        .and_then(|names| names.iter().map(JsonValue::as_str).collect());
    let Some(served): Option<Vec<&str>> = served else {
        return vec![format!("{what} does not say which implementations served")];
    };
    let mut out = Vec::new();
    for (at, name) in served.iter().enumerate() {
        if served[..at].contains(name) {
            out.push(format!("{what} names {name} twice"));
            continue;
        }
        // An excluded implementation may be named: a run made before the
        // exclusion stays true. The row does not say when it was made, so a
        // later run that names one is not found here.
        let entry = definition
            .implementations
            .iter()
            .chain(&definition.excluded)
            .find(|i| i.module.is_some() && i.name == *name);
        match entry {
            None => out.push(format!(
                "{what} names {name}, which the definition does not"
            )),
            Some(entry) if !service.reaches(&entry.operation) => out.push(format!(
                "{what} names {name}, and its algorithm does not reach the operation"
            )),
            Some(_) if setting == Some("off") => {
                out.push(format!("{what} names {name} with the setting off"));
            }
            Some(_) => {}
        }
    }
    if setting == Some("on") {
        for operation in &service.always {
            let known = accelerated(definition, operation);
            if !known.is_empty() && !known.iter().any(|name| served.contains(name)) {
                out.push(format!(
                    "{what} runs with the setting on and names no implementation of {operation}"
                ));
            }
        }
    }
    out
}

/// Whether `row` is a run of `service`.
fn is_of(row: &JsonValue, service: &Service) -> bool {
    text(row, "algorithm") == Some(&service.algorithm)
        && text(row, "mode") == service.mode.as_deref()
        && text(row, "revision") == Some(&service.revision)
}

/// Whether `row` states anything of how its vector set was computed.
fn states_a_run(row: &JsonValue) -> bool {
    ["acceleration", "implementations_served"]
        .iter()
        .any(|field| row.get(field).is_some())
}

/// What is wrong in the rows of `record` that state how their vector set was
/// computed, and how many those are.
fn stated_faults(
    record: &JsonValue,
    services: &[Service],
    definition: &Definition,
) -> (usize, Vec<String>) {
    let stated: Vec<_> = rows(record).iter().filter(|r| states_a_run(r)).collect();
    let faults = stated
        .iter()
        .flat_map(|row| row_faults(row, services, definition));
    (stated.len(), faults.collect())
}

/// What is wrong in `record`: the faults of each row, and each graded service
/// that has no passing run under a setting. A service of which some test groups
/// reach an operation has a passing run that names an implementation of it.
fn record_faults(record: &JsonValue, services: &[Service], definition: &Definition) -> Vec<String> {
    let mut out = Vec::new();
    for row in rows(record) {
        out.extend(row_faults(row, services, definition));
    }
    for service in services.iter().filter(|service| service.is_graded) {
        let mode = service.mode.as_deref().unwrap_or("no mode");
        let what = format!("{} {mode} {}", service.algorithm, service.revision);
        let passing = |setting: &str| -> Vec<&JsonValue> {
            rows(record)
                .iter()
                .filter(|row| is_of(row, service))
                .filter(|row| text(row, "disposition") == Some("passed"))
                .filter(|row| text(row, "acceleration") == Some(setting))
                .filter(|row| !is_before_the_setting(row))
                .collect()
        };
        for setting in ["off", "on"] {
            if passing(setting).is_empty() {
                out.push(format!(
                    "{what} has no passing run with the setting {setting}"
                ));
            }
        }
        for operation in &service.sometimes {
            let known = accelerated(definition, operation);
            let named = passing("on").iter().any(|row| {
                let served = row.get("implementations_served");
                let served = served.and_then(JsonValue::as_array).unwrap_or_default();
                served
                    .iter()
                    .any(|name| name.as_str().is_some_and(|name| known.contains(&name)))
            });
            if !known.is_empty() && !named {
                out.push(format!("no passing run of {what} names one of {operation}"));
            }
        }
    }
    out
}

/// A row of `service`, as the record writes it.
fn row(id: usize, service: &Service, setting: &str, served: &[&str]) -> String {
    let mode = service
        .mode
        .as_ref()
        .map_or_else(String::new, |mode| format!(r#""mode": "{mode}", "#));
    format!(
        r#"{{"vector_set_id": {id}, "algorithm": "{}", {mode}"revision": "{}", "disposition": "passed", "acceleration": "{setting}", "implementations_served": {served:?}}}"#,
        service.algorithm, service.revision
    )
}

/// The first accelerated implementation of each of `operations`.
fn first_of_each<'a>(definition: &'a Definition, operations: &[String]) -> Vec<&'a str> {
    operations
        .iter()
        .filter_map(|operation| accelerated(definition, operation).first().copied())
        .collect()
}

/// The rows of a record that has every run the rules ask for, one per graded
/// service and setting. For a service of which some test groups reach an
/// operation, it has another that names only what every group reaches.
fn complete_rows(services: &[Service], definition: &Definition) -> Vec<String> {
    let mut out = Vec::new();
    for service in services.iter().filter(|service| service.is_graded) {
        let always = first_of_each(definition, &service.always);
        let every = [
            &always[..],
            &first_of_each(definition, &service.sometimes)[..],
        ]
        .concat();
        out.push(row(out.len(), service, "off", &[]));
        out.push(row(out.len(), service, "on", &every));
        if !service.sometimes.is_empty() {
            out.push(row(out.len(), service, "on", &always));
        }
    }
    out
}

/// `rows` as a record.
fn record(rows: &[String]) -> JsonValue {
    json::parse(&format!(r#"{{"sessions": [{}]}}"#, rows.join(", "))).expect("the record parses")
}

/// Runs the generator of the tree at `root` with `arguments`. Returns whether
/// it succeeded, and what it wrote.
fn generate(root: &Path, arguments: &[&str]) -> (bool, String) {
    let out = Command::new("python3")
        .arg(root.join(GENERATOR))
        .args(arguments)
        .output()
        .expect("python3 runs");
    let written = [out.stdout, out.stderr].concat();
    (
        out.status.success(),
        String::from_utf8_lossy(&written).into_owned(),
    )
}

/// The registered vector sets, and a record that has every run the rules ask
/// for, to break one rule at a time.
struct Fixture {
    definition: Definition,
    services: Vec<Service>,
    complete: Vec<String>,
}

impl Fixture {
    /// The definition is that of the tree with nothing excluded, so that the
    /// rules have an implementation of each operation to be broken with.
    fn new() -> Self {
        let mut definition = Definition::read();
        let excluded = std::mem::take(&mut definition.excluded);
        definition.implementations.extend(excluded);
        let services = services();
        let complete = complete_rows(&services, &definition);
        Self {
            definition,
            services,
            complete,
        }
    }

    fn faults(&self, rows: &[String]) -> Vec<String> {
        record_faults(&record(rows), &self.services, &self.definition)
    }

    /// The first graded service that is `wanted`.
    fn find(&self, what: &str, wanted: impl Fn(&Service) -> bool) -> &Service {
        let mut graded = self.services.iter().filter(|service| service.is_graded);
        let service = graded.find(|service| wanted(service));
        service.unwrap_or_else(|| panic!("no service {what}"))
    }

    /// A service of which every test group reaches the same operations.
    fn reaching(&self) -> &Service {
        self.find("reaches an operation", |s| {
            !s.always.is_empty() && s.sometimes.is_empty()
        })
    }

    /// A service that reaches no operation.
    fn plain(&self) -> &Service {
        self.find("reaches none", |s| {
            s.always.is_empty() && s.sometimes.is_empty()
        })
    }

    /// The place of the first row of `service` under `setting`.
    fn at(&self, service: &Service, setting: &str) -> usize {
        let row = row(0, service, setting, &[]);
        let (_, row) = row.split_once(", ").expect("the id is first");
        let (start, _) = row.split_once("[]").expect("the names are last");
        let at = self.complete.iter().position(|row| row.contains(start));
        at.unwrap_or_else(|| panic!("no row with {start}"))
    }

    /// The faults of the record without the row `at`.
    fn without(&self, at: usize) -> Vec<String> {
        let mut rows = self.complete.clone();
        rows.remove(at);
        self.faults(&rows)
    }

    /// The faults of the record with `from` in the row `at` made `to`.
    fn with(&self, at: usize, from: &str, to: &str) -> Vec<String> {
        let mut rows = self.complete.clone();
        rows[at] = changed(&rows[at], from, to);
        self.faults(&rows)
    }

    /// The faults of the record with a row more.
    fn adding(&self, service: &Service, setting: &str, served: &[&str]) -> Vec<String> {
        let mut rows = self.complete.clone();
        rows.push(row(rows.len(), service, setting, served));
        self.faults(&rows)
    }

    /// The names that the row `at` gives, as it writes them.
    fn names(&self, at: usize) -> &str {
        let (_, names) = self.complete[at]
            .split_once("served\": ")
            .expect("the names are last");
        names
    }
}

fn assert_one(found: &[String], expected: &str) {
    assert!(
        matches!(found, [fault] if fault.contains(expected)),
        "{expected:?} is not the one fault of {found:#?}"
    );
}

/// A service without a passing run under a setting, and a run that does not
/// say how it was computed.
fn assert_missing_runs_are_found(fixture: &Fixture) {
    let plain = fixture.plain();
    for service in [fixture.reaching(), plain] {
        for setting in ["off", "on"] {
            let at = fixture.at(service, setting);
            let expected = format!("has no passing run with the setting {setting}");
            assert_one(&fixture.without(at), &expected);
            let failed = fixture.with(at, "\"passed\"", "\"failed\"");
            assert_one(&failed, &expected);
        }
    }
    let at = fixture.at(plain, "on");
    for (from, to) in [
        ("\"acceleration\": \"on\", ", ""),
        ("\"acceleration\": \"on\"", "\"acceleration\": \"auto\""),
    ] {
        let found = fixture.with(at, from, to);
        assert_eq!(found.len(), 2, "{found:#?}");
        assert!(found[0].contains("names no setting"), "{found:#?}");
        assert!(found[1].contains("has no passing run"), "{found:#?}");
    }
    assert_one(
        &fixture.with(at, ", \"implementations_served\": []", ""),
        "does not say which implementations served",
    );
}

/// A run with the setting on that names no implementation of an operation
/// every test group of its algorithm reaches: none at all, and none of one
/// operation of several, in a service that has others some groups reach. And
/// an operation that some test groups reach and no run names.
fn assert_missing_names_are_found(fixture: &Fixture) {
    let reaching = fixture.reaching();
    let at = fixture.at(reaching, "on");
    assert_one(
        &fixture.with(at, fixture.names(at), "[]}"),
        &format!("names no implementation of {}", reaching.always[0]),
    );
    let several = fixture.find("always reaches two operations", |s| {
        s.always.len() > 1 && !s.sometimes.is_empty()
    });
    let last = several.always.last().expect("an operation");
    let name = accelerated(&fixture.definition, last)[0];
    assert_one(
        &fixture.with(fixture.at(several, "on"), &format!(", {name:?}"), ""),
        &format!("names no implementation of {last}"),
    );
    for service in fixture.services.iter().filter(|service| service.is_graded) {
        let [operation] = &service.sometimes[..] else {
            assert!(service.sometimes.is_empty(), "the control takes one");
            continue;
        };
        let at = fixture.at(service, "on");
        let always = first_of_each(&fixture.definition, &service.always);
        assert_one(
            &fixture.with(at, fixture.names(at), &format!("{always:?}}}")),
            &format!("names one of {operation}"),
        );
    }
}

/// A run that names an implementation its algorithm does not reach, one that
/// is not accelerated, one twice, or any with the setting off, and a run of no
/// registered vector set. One of an algorithm that is registered and not
/// graded keeps the rules on its names like another.
fn assert_wrong_names_are_found(fixture: &Fixture) {
    let expected = "does not reach the operation";
    let entries = fixture.definition.implementations.iter();
    for entry in entries.filter(|i| i.module.is_some()) {
        let other = fixture.find("does not reach it", |s| !s.reaches(&entry.operation));
        assert_one(&fixture.adding(other, "off", &[&entry.name]), expected);
    }
    let at = fixture.at(fixture.reaching(), "on");
    for field in ["algorithm", "revision"] {
        let from = format!("\"{field}\": \"");
        let mut rows = fixture.complete.clone();
        rows.push(changed(&rows[at], &from, &format!("{from}x")));
        assert_one(
            &fixture.faults(&rows),
            "is of no vector set the harness registers",
        );
    }
    let mut ungraded = fixture.services.iter().filter(|s| !s.is_graded);
    let ungraded = ungraded.find(|s| !s.always.is_empty());
    let ungraded = ungraded.expect("a service that is not graded reaches an operation");
    let names = first_of_each(&fixture.definition, &ungraded.always);
    let right = fixture.adding(ungraded, "on", &names);
    assert_eq!(right, Vec::<String>::new());
    assert_one(
        &fixture.adding(ungraded, "on", &[]),
        "names no implementation of",
    );
    assert_one(
        &fixture.adding(fixture.plain(), "on", &["portable"]),
        "names portable, which the definition does not",
    );
    let reaching = fixture.reaching();
    let name = accelerated(&fixture.definition, &reaching.always[0])[0];
    assert_one(
        &fixture.adding(reaching, "off", &[name]),
        "with the setting off",
    );
    assert_one(
        &fixture.adding(reaching, "on", &[name, name]),
        &format!("names {name} twice"),
    );
}

/// A row graded before the harness had the setting is no fault and no run,
/// and one that states a run is a fault and no run. One graded a day later or
/// without a date of the form, and one that no service matches and no removed
/// handler served, have every rule.
fn assert_old_rows_are_no_runs(fixture: &Fixture) {
    const RUN: &str = "\"acceleration\": \"off\", \"implementations_served\": []";
    let plain = fixture.plain();
    let old = format!("\"graded_on\": \"{BEFORE_THE_SETTING}\"");
    let later = "\"graded_on\": \"2026-12-22\"";
    // The faults of the complete record and a plain row under `off`, changed.
    let faults = |changes: &[(&str, &str)]| {
        let mut rows = fixture.complete.clone();
        let mut added = row(rows.len(), plain, "off", &[]);
        for (from, to) in changes {
            added = changed(&added, from, to);
        }
        rows.push(added);
        fixture.faults(&rows)
    };
    assert_eq!(faults(&[(RUN, &old)]), Vec::<String>::new());
    assert_one(&faults(&[(RUN, later)]), "names no setting");
    for no_date in ["          ", "2026-1-222", "2026-12-2x", "20261-2-21"] {
        let undated = format!("\"graded_on\": \"{no_date}\"");
        assert_one(&faults(&[(RUN, &undated)]), "names no setting");
    }
    let relabelled = "states a run and was graded before the setting existed";
    for run in [RUN, "\"acceleration\": \"off\""] {
        assert_one(&faults(&[(RUN, &format!("{old}, {run}"))]), relabelled);
    }

    let set = |algorithm: &str, mode: Option<&str>, revision: &str| {
        let mode = mode.map_or_else(String::new, |mode| format!("\"mode\": \"{mode}\", "));
        format!("\"{algorithm}\", {mode}\"revision\": \"{revision}\"")
    };
    let is = set(&plain.algorithm, plain.mode.as_deref(), &plain.revision);
    let unregistered = "is of no vector set the harness registers";
    for (algorithm, mode, revision) in [("LMS", "keyGen", "1.0"), ("kdf-components", "tls", "1.0")]
    {
        let removed = set(algorithm, Some(mode), revision);
        let removed_is = (is.as_str(), removed.as_str());
        assert_eq!(faults(&[(RUN, &old), removed_is]), Vec::<String>::new());
        assert_one(&faults(&[(RUN, later), removed_is]), unregistered);
        assert_one(&faults(&[removed_is]), unregistered);
    }
    for (algorithm, mode, revision) in [
        ("x", "tls", "1.0"),
        ("kdf-components", "ssh", "1.0"),
        ("kdf-components", "tls", "2.0"),
    ] {
        let other = set(algorithm, Some(mode), revision);
        assert_one(&faults(&[(RUN, &old), (&is, &other)]), unregistered);
    }

    let at = fixture.at(plain, "off");
    let missing = "has no passing run with the setting off";
    assert_one(&fixture.with(at, RUN, &old), missing);
    let found = fixture.with(at, RUN, &format!("{old}, {RUN}"));
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(found[0].contains(relabelled), "{found:#?}");
    assert!(found[1].contains(missing), "{found:#?}");
}

/// `record` with `run`, a setting and names, in the rows that `wanted` picks,
/// graded when the harness had the setting, and nothing of a run in the
/// others.
fn restated(
    record: &JsonValue,
    run: (&str, &[&str]),
    mut wanted: impl FnMut(&JsonValue) -> bool,
) -> JsonValue {
    let string = |text: &str| JsonValue::String(text.to_owned());
    let mut out = record.clone();
    let JsonValue::Object(fields) = &mut out else {
        panic!("the record is no object");
    };
    let sessions = fields.iter_mut().find(|(name, _)| name == "sessions");
    let Some((_, JsonValue::Array(rows))) = sessions else {
        panic!("the record has no rows");
    };
    for row in rows {
        let is_wanted = wanted(row);
        let JsonValue::Object(fields) = row else {
            panic!("a row is no object");
        };
        fields.retain(|(name, _)| name != "acceleration" && name != "implementations_served");
        if is_wanted {
            let names = run.1.iter().map(|name| string(name)).collect();
            fields.retain(|(name, _)| name != "graded_on");
            fields.push(("graded_on".to_owned(), string("2026-12-22")));
            fields.push(("acceleration".to_owned(), string(run.0)));
            fields.push(("implementations_served".to_owned(), JsonValue::Array(names)));
        }
    }
    out
}

/// Picks the first row of `algorithm`.
fn first_of(algorithm: &'static str) -> impl FnMut(&JsonValue) -> bool {
    let mut is_found = false;
    move |row| {
        let is_it = !is_found && text(row, "algorithm") == Some(algorithm);
        is_found |= is_it;
        is_it
    }
}

/// Each row of the published record that states a run keeps the rules on a
/// row. The rules on the whole record are those of
/// [`acvp_evidence_records_both_settings_as_published`].
#[test]
fn acvp_evidence_rows_keep_the_rules() {
    let published = read_source(EVIDENCE);
    let record = json::parse(&published).expect("the record parses");
    let services = services();
    let definition = Definition::read();
    let (stated, faults) = stated_faults(&record, &services, &definition);
    assert_eq!(faults, Vec::<String>::new());
    // No row is passed over: the record's own count of its rows, and the rows
    // that hold the field in its text.
    let summary = record.get("summary").expect("the record has a summary");
    let graded = summary.get("vector_sets_graded");
    let graded = graded.and_then(JsonValue::as_i64).expect("a count");
    assert!(graded > 0);
    assert_eq!(i64::try_from(rows(&record).len()), Ok(graded));
    assert_eq!(stated, published.matches("\"acceleration\":").count());

    // The rules find a wrong row of the published file, whatever it states,
    // and pass a right one.
    let fixture = Fixture::new();
    let faults = |algorithm, run: (&str, &[&str])| {
        let copy = restated(&record, run, first_of(algorithm));
        let (stated, faults) = stated_faults(&copy, &services, &fixture.definition);
        assert_eq!(stated, 1, "{algorithm}");
        faults
    };
    let entries = fixture.definition.implementations.iter();
    for entry in entries.filter(|i| i.module.is_some()) {
        assert_one(
            &faults("SHA2-512", ("on", &[&entry.name])),
            "does not reach the operation",
        );
    }
    assert_one(&faults("SHA2-256", ("on", &[])), "names no implementation");
    assert_eq!(faults("SHA2-512", ("on", &[])), Vec::<String>::new());
    let sha256 = fixture.find("is SHA2-256", |s| s.algorithm == "SHA2-256");
    let names = first_of_each(&fixture.definition, &sha256.always);
    assert_eq!(faults("SHA2-256", ("on", &names)), Vec::<String>::new());
}

/// What the generator writes for `record`, in a copy of its files.
fn page_of(record: &JsonValue) -> String {
    let copy = std::env::temp_dir().join(format!("oxicrypt-evidence-{}", std::process::id()));
    for dir in ["scripts", "docs/validation"] {
        fs::create_dir_all(copy.join(dir)).expect("a directory in the copy");
    }
    // The page of another record, which the generator's check has to refuse.
    for (file, content) in [
        (GENERATOR, read_source(GENERATOR)),
        (PAGE, format!("{}\n", read_source(PAGE))),
        (EVIDENCE, json::to_pretty_string(record)),
    ] {
        fs::write(copy.join(file), content).expect("a file in the copy");
    }
    assert!(!generate(&copy, &["--check"]).0);
    let (made, written) = generate(&copy, &[]);
    assert!(made, "{written}");
    let page = fs::read_to_string(copy.join(PAGE)).expect("the page of the copy");
    fs::remove_dir_all(&copy).expect("the copy is removed");
    page
}

/// A record with every run passes, and one that breaks a rule fails on that
/// rule. `ACVP-EVIDENCE.md` is what its generator makes of the record.
#[test]
fn acvp_evidence_records_both_settings() {
    let fixture = Fixture::new();
    assert_eq!(fixture.faults(&fixture.complete), Vec::<String>::new());
    assert_missing_runs_are_found(&fixture);
    assert_missing_names_are_found(&fixture);
    assert_wrong_names_are_found(&fixture);
    assert_old_rows_are_no_runs(&fixture);

    let (made, written) = generate(&source_root(), &["--check"]);
    assert!(made, "{written}");
    // The page shows the runs of the rows that state one, and says how many
    // do: none, some or all.
    let record = json::parse(&read_source(EVIDENCE)).expect("the record parses");
    let count = rows(&record).len();
    let name = accelerated(&fixture.definition, &fixture.reaching().always[0])[0];
    let run = ("on", &[name][..]);
    let cells = format!("| on | `{name}` |");
    let not_stated = "| not stated | not stated |";
    let page = page_of(&restated(&record, run, |_| false));
    assert!(page.contains("No graded vector set states the module's"));
    assert_eq!(page.matches(&cells).count(), 0);
    assert_eq!(page.matches("not stated").count(), 0);
    let page = page_of(&restated(&record, run, first_of("SHA2-256")));
    assert!(page.contains(&format!("1 of {count} graded vector sets state")));
    assert!(page.contains("The table marks the rest as not stated."));
    assert_eq!(page.matches(&cells).count(), 1);
    assert_eq!(page.matches(not_stated).count(), count - 1);
    let page = page_of(&restated(&record, run, |_| true));
    assert!(page.contains(&format!("All {count} graded vector sets state")));
    assert_eq!(page.matches(&cells).count(), count);
    assert_eq!(page.matches("not stated").count(), 0);
}

/// The published record has no fault but runs it lacks: each is one that a
/// record without rows has.
#[test]
fn acvp_evidence_records_both_settings_or_lacks_runs() {
    let published = json::parse(&read_source(EVIDENCE)).expect("the record parses");
    let services = services();
    let definition = Definition::read();
    let lacking = record_faults(&record(&[]), &services, &definition);
    assert!(!lacking.is_empty());
    let mut faults = record_faults(&published, &services, &definition);
    faults.retain(|fault| !lacking.contains(fault));
    assert_eq!(faults, Vec::<String>::new());
}

/// The published record has every run the rules of
/// [`acvp_evidence_records_both_settings`] ask for.
#[test]
#[ignore = "the published record states no run under either setting until the vector sets are \
            graded under both"]
fn acvp_evidence_records_both_settings_as_published() {
    let record = json::parse(&read_source(EVIDENCE)).expect("the record parses");
    let faults = record_faults(&record, &services(), &Definition::read());
    assert_eq!(faults, Vec::<String>::new());
}

/// What is wrong in how the harness's table of served-call counters, in
/// `source`, pairs the names of the definition with their modules.
fn counter_faults(definition: &Definition, source: &str) -> Vec<String> {
    let source = collapsed(source);
    let table = source
        .split_once("SERVED: &[Counter] = &[")
        .and_then(|(_, rest)| rest.split_once("];"))
        .map_or("", |(table, _)| table);
    let found: BTreeSet<(String, String)> = table
        .split("(\"")
        .skip(1)
        .filter_map(|entry| {
            let (name, rest) = entry.split_once("\", ")?;
            let (counter, _) = rest.split_once(')')?;
            Some((name.to_owned(), counter.to_owned()))
        })
        .collect();
    let counters = |entries: &[super::validated_configuration::Implementation]| {
        entries
            .iter()
            .filter_map(|i| Some((i.name.clone(), format!("{}::served", i.module.as_ref()?))))
            .collect::<BTreeSet<_>>()
    };
    let due = counters(&definition.implementations);
    let excluded = counters(&definition.excluded);
    let missing = due.difference(&found);
    let mut out: Vec<String> = missing
        .map(|(name, counter)| format!("the harness does not read {counter} for {name}"))
        .collect();
    for (name, counter) in found.difference(&due).filter(|e| !excluded.contains(e)) {
        out.push(format!("the harness reads {counter} for {name}"));
    }
    out
}

/// The harness reads, for the name of each accelerated implementation, the
/// counter of that implementation's module.
#[test]
fn the_harness_reads_the_counter_of_each_implementation() {
    let definition = Definition::read();
    let source = read_source(COUNTER_READER);
    assert_eq!(counter_faults(&definition, &source), Vec::<String>::new());
    for entry in &definition.implementations {
        let Some(module) = &entry.module else {
            continue;
        };
        let counter = format!("{module}::served");
        let other = changed(&source, &counter, "other::served");
        assert_eq!(
            counter_faults(&definition, &other),
            [
                format!("the harness does not read {counter} for {}", entry.name),
                format!("the harness reads other::served for {}", entry.name),
            ]
        );
    }
}
