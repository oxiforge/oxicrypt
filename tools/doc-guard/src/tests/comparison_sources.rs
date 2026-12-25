//! The source of the module's comparison of byte strings, what its three
//! forms document, and the Miri runs of its tests, against "Comparing secret
//! values" of `prd/module.md`; and the Miri runs of the hash handle and TLS
//! record key tests.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::{bodies, changed, collapsed};
use super::slh_dsa_buffers::{blank_comments_and_literals, keyword_at, matching_close};
use super::{
    FFI_HEADER, MODULE_IMPL, header_contract, read_source, returns_bullets, rustdoc_above,
};

const MODULE_LIB: &str = "crates/oxicrypt-module/src/lib.rs";

/// All that stands before the fold: the one exit a length may cause, since it
/// is not secret, and the accumulator.
const OPENING: &str = "{ if a.len() != b.len() { return false; } let mut difference = [0u8; 1];";

/// The fold, over every pair of bytes and with nothing else in it.
const FOLD: &str = "for (x, y) in a.iter().zip(b) { \
                    let [folded] = core::hint::black_box(&mut difference); \
                    *folded |= x ^ y; }";

/// The wipe of the accumulator, with the end of the statement before it, so
/// that no attribute stands on the wipe.
const WIPE: &str = "; oxicrypt_zeroize::zeroize(&mut difference);";

/// Where a word of `words` stands in `code`, in order.
pub(super) fn keywords(code: &str, words: &[&str]) -> Vec<usize> {
    let mut found: Vec<usize> = words
        .iter()
        .flat_map(|word| code.match_indices(word).map(move |(at, _)| (at, *word)))
        .filter(|(at, word)| keyword_at(code, *at, word))
        .map(|(at, _)| at)
        .collect();
    found.sort_unstable();
    found
}

/// What in `code` can leave it early or choose between two paths.
pub(super) fn branches(code: &str) -> Vec<&'static str> {
    let words = ["return", "break", "continue", "if", "match"];
    let words = words
        .into_iter()
        .filter(|word| !keywords(code, &[word]).is_empty());
    let operators = ["&&", "||", "?"];
    words
        .chain(operators.into_iter().filter(|op| code.contains(op)))
        .collect()
}

/// What keeps the `ct_eq` of `src` from being [`OPENING`], one loop that is
/// [`FOLD`], and an end that has no branch and makes [`WIPE`] once. Test
/// attributes are read as code.
fn exit_faults(src: &str) -> Vec<String> {
    let code = blank_comments_and_literals(src);
    let found = bodies(&code, "ct_eq");
    let [body] = found[..] else {
        return vec![format!("{} functions named ct_eq", found.len())];
    };
    let body = collapsed(body);
    let loops = keywords(&body, &["for", "while", "loop"]);
    let [start] = loops[..] else {
        return vec![format!("{} loops", loops.len())];
    };
    let end = body[start..]
        .find('{')
        .and_then(|open| matching_close(&body, start + open))
        .expect("a loop has a block");
    let (before, fold, after) = (&body[..start], &body[start..=end], &body[end + 1..]);

    let mut faults = Vec::new();
    if before.trim_end() != OPENING {
        faults.push(format!("before the loop: {before}"));
    }
    if fold != FOLD {
        faults.push(format!("the loop: {fold}"));
    }
    for what in branches(after) {
        faults.push(format!("`{what}` after the loop"));
    }
    let wipes = after.matches(WIPE).count();
    if wipes != 1 {
        faults.push(format!("{wipes} wipes after the loop"));
    }
    faults
}

/// A `ct_eq` that has one exit after its fold.
const COMPLIANT: &str = "
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = [0u8; 1];
    for (x, y) in a.iter().zip(b) {
        // no return, break, if or match
        let [folded] = core::hint::black_box(&mut difference);
        *folded |= x ^ y;
    }
    let acc = core::hint::black_box(&difference)[0];
    let equal = u16::from(acc).wrapping_sub(1) >> 15;
    oxicrypt_zeroize::zeroize(&mut difference);
    equal == 1
}
";

#[test]
fn ct_eq_has_one_exit_after_the_fold() {
    assert_eq!(
        exit_faults(&read_source(MODULE_LIB)),
        Vec::<String>::new(),
        "{MODULE_LIB}"
    );

    assert_eq!(exit_faults(COMPLIANT), Vec::<String>::new());
    let pairs = "a.iter().zip(b)";
    let fold = "*folded |= x ^ y;";
    let wipe = "oxicrypt_zeroize::zeroize(&mut difference);";
    let answer = "equal == 1";
    let declared = "let mut difference";
    // Each change, and the start of the one fault it causes.
    for (from, to, expected) in [
        (fold, "if x != y { return false; }", "the loop: "),
        (fold, "*folded |= x ^ y; break;", "the loop: "),
        (fold, "*folded |= (x ^ y) & 0x7f;", "the loop: "),
        (pairs, "a.iter().zip(b).take(20)", "the loop: "),
        (
            pairs,
            "a.iter().zip(b).take(a.iter().zip(b).position(|(x, y)| x != y)\
             .map_or(a.len(), |at| at + 1))",
            "the loop: ",
        ),
        (
            declared,
            "let a = a.get(..20).unwrap_or(a); let mut difference",
            "before the loop: ",
        ),
        (
            declared,
            "if a.first() != b.first() { return false; } let mut difference",
            "before the loop: ",
        ),
        (
            answer,
            "if acc == 0 { true } else { false }",
            "`if` after the loop",
        ),
        (
            answer,
            "equal == 1 && a.len() == b.len()",
            "`&&` after the loop",
        ),
        (wipe, "difference = [0];", "0 wipes after the loop"),
        (
            wipe,
            "#[cfg(test)] oxicrypt_zeroize::zeroize(&mut difference);",
            "0 wipes after the loop",
        ),
        (answer, "for _ in a {} equal == 1", "2 loops"),
        ("fn ct_eq(", "fn other(", "0 functions named ct_eq"),
    ] {
        let faults = exit_faults(&changed(COMPLIANT, from, to));
        assert!(
            matches!(&faults[..], [fault] if fault.starts_with(expected)),
            "{to}: {faults:?}"
        );
    }
}

// ----- the header contracts -----

/// What the header states about one function: its parameters, the start of
/// each bullet of its return codes in the order the function checks, with
/// words of the bullet's condition, and sentences found anywhere in the
/// comment.
struct HeaderContract {
    name: &'static str,
    params: &'static str,
    codes: &'static [(&'static str, &'static str)],
    says: &'static [&'static str],
}

const HEADER_CONTRACTS: [HeaderContract; 1] = [HeaderContract {
    name: "oxi_secret_eq",
    params: "const uint8_t *a, const uint8_t *b, uintptr_t len",
    codes: &[
        ("`NullPointer = 10`: ", "`a` or `b` is NULL"),
        ("`InvalidInput = 5`: ", "`len` exceeds `SIZE_MAX / 2`"),
        ("`NotOperational = 1`: ", "the module is not operational"),
        (
            "`NotOperational = 1`: ",
            "leaves the operational state while the strings are compared",
        ),
        ("`Ok = 0`: ", "the strings are equal"),
        ("`TagMismatch = 22`: ", "the strings differ"),
    ],
    says: &[
        "Returns the first of, in this order:",
        "A `len` of 0 compares two empty strings, which are equal.",
        "The function writes nothing, so the two ranges may overlap",
    ],
}];

/// What the documentation of `OXI_RESULT_TAG_MISMATCH` says of the function.
const TAG_MISMATCH_NAMES: &str =
    "`oxi_secret_eq` returns it for two strings that it finds unequal.";

fn header_contract_faults(header: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for contract in &HEADER_CONTRACTS {
        let name = contract.name;
        let Some((comment, params)) = header_contract(header, name) else {
            faults.push(format!("{name}: no one declaration with a comment"));
            continue;
        };
        if collapsed(params) != contract.params {
            faults.push(format!("{name}: takes ({params})"));
        }
        let stated = returns_bullets(comment);
        let agrees = stated.len() == contract.codes.len()
            && stated
                .iter()
                .zip(contract.codes)
                .all(|(bullet, (code, words))| bullet.starts_with(code) && bullet.contains(words));
        if !agrees {
            faults.push(format!("{name}: states {stated:?}"));
        }
        let text = collapsed(comment);
        for due in contract.says.iter().filter(|due| !text.contains(*due)) {
            faults.push(format!("{name}: does not say `{due}`"));
        }
    }
    let tag_mismatch = header
        .split_once("OXI_RESULT_TAG_MISMATCH = 22,")
        .and_then(|(before, _)| before.rsplit("/*").next())
        .unwrap_or_default();
    if !collapsed(tag_mismatch).contains(TAG_MISMATCH_NAMES) {
        faults.push("OXI_RESULT_TAG_MISMATCH: does not name oxi_secret_eq".to_owned());
    }
    faults
}

#[test]
fn module_header_contracts_list_every_code() {
    let header = read_source(FFI_HEADER);
    assert_eq!(header_contract_faults(&header), Vec::<String>::new());

    let (at_null, at_range) = (
        " - `NullPointer = 10`: `a` or `b` is NULL, whatever `len` is.\n",
        " - `InvalidInput = 5`: `len` exceeds `SIZE_MAX / 2`, or a range runs past\n   \
         the end of the address space.\n",
    );
    let left = " - `NotOperational = 1`: the module leaves the operational state while the\n   \
                strings are compared, whichever answer it was.\n";
    // Each change, and the start of the one fault it causes.
    for (from, to, expected) in [
        (at_null, String::new(), "oxi_secret_eq: states"),
        (at_range, String::new(), "oxi_secret_eq: states"),
        (left, String::new(), "oxi_secret_eq: states"),
        (
            &format!("{at_null}{at_range}"),
            format!("{at_range}{at_null}"),
            "oxi_secret_eq: states",
        ),
        (
            " - `TagMismatch = 22`: the strings differ.\n",
            String::new(),
            "oxi_secret_eq: states",
        ),
        (
            " - `Ok = 0`: the strings are equal.\n",
            " - `Ok = 0`: the strings are equal.\n - `Busy = 32`: another call runs.\n".to_owned(),
            "oxi_secret_eq: states",
        ),
        (
            "so the two ranges may overlap",
            "but the two ranges must not overlap".to_owned(),
            "oxi_secret_eq: does not say",
        ),
        (
            "int oxi_secret_eq(",
            "int oxi_other(".to_owned(),
            "oxi_secret_eq: no one declaration",
        ),
        (
            "`oxi_secret_eq` returns it for two strings",
            "`oxi_other` returns it for two strings".to_owned(),
            "OXI_RESULT_TAG_MISMATCH: ",
        ),
    ] {
        let faults = header_contract_faults(&changed(&header, from, &to));
        assert!(
            matches!(&faults[..], [fault] if fault.starts_with(expected)),
            "{from}: {faults:?}"
        );
    }
}

// ----- what is not hidden -----

const NOT_HIDDEN: &str = "lengths of the two strings are not hidden";

/// The forms of the comparison whose documentation does not say
/// [`NOT_HIDDEN`]. The sources are the module's, that of `Module::secret_eq`
/// and the C header.
fn forms_silent_on_lengths(module: &str, binding: &str, header: &str) -> Vec<&'static str> {
    let documented = [
        (
            "oxicrypt_module::secret_eq",
            rustdoc_above(module, "", "pub fn secret_eq("),
        ),
        (
            "Module::secret_eq",
            rustdoc_above(binding, MODULE_IMPL, "pub fn secret_eq("),
        ),
        (
            "oxi_secret_eq",
            header_contract(header, "oxi_secret_eq").map(|(comment, _)| collapsed(comment)),
        ),
    ];
    documented
        .into_iter()
        .filter(|(_, doc)| !doc.as_ref().is_some_and(|doc| doc.contains(NOT_HIDDEN)))
        .map(|(form, _)| form)
        .collect()
}

#[test]
fn secret_eq_docs_state_lengths_are_not_hidden() {
    let sources = [MODULE_LIB, "oxicrypt/src/ops.rs", FFI_HEADER].map(read_source);
    let silent =
        |[module, binding, header]: &[String; 3]| forms_silent_on_lengths(module, binding, header);
    assert_eq!(silent(&sources), Vec::<&str>::new());

    // The same words elsewhere in the file do not stand in for the statement.
    let forms = [
        "oxicrypt_module::secret_eq",
        "Module::secret_eq",
        "oxi_secret_eq",
    ];
    for (at, form) in forms.into_iter().enumerate() {
        let mut fixture = sources.clone();
        fixture[at] = fixture[at].replace("two strings are not hidden", "two strings are hidden");
        assert_ne!(fixture[at], sources[at], "{form}");
        fixture[at].push_str("\n/// The lengths of the two strings are not hidden.\n");
        assert_eq!(silent(&fixture), [form]);
    }
}

// ----- the Miri runs -----

const WORKFLOW: &str = ".github/workflows/ci.yml";

/// The keys of the `miri` job other than its name and its steps. None of
/// them lets the job pass after a failed step.
const MIRI_JOB_KEYS: &str = "runs-on: ubuntu-latest needs: scope \
     if: ${{ !cancelled() && needs.scope.outputs.code != 'false' }}";

/// One step of the `miri` job that runs named tests.
struct MiriRun {
    crate_name: &'static str,
    /// The step, comments left out and whitespace collapsed, around the parts
    /// that may change. Every command that makes it fail closed is here: on a
    /// failed run, and on a filter that matches no test.
    step: &'static [&'static str],
    /// Whether the parts found between those of `step` select a filter.
    selects: fn(&[&str], &str) -> bool,
    filters: &'static [&'static str],
}

const MIRI_RUNS: [MiriRun; 3] = [
    MiriRun {
        crate_name: "oxicrypt-aes",
        // The tests skipped are part of the form: each starts a child
        // process, and another name here would leave a test out.
        step: &[
            "- run: | set -eo pipefail for filter in ",
            "; do cargo +nightly miri test -p oxicrypt-aes --features fault-injection --lib \
             -- \"$filter\" \
             --skip record_key_self_tests \
             --skip record_key_failed_opens \
             --skip record_key_limit \
             --skip record_key_wipes \
             --skip tls12_length_refusals_call_no_cipher \
             --skip tls13_open_length_refusals_call_no_cipher 2>&1 \
             | tee /tmp/miri-records.log \
             grep -Eq \"test result: ok\\. [1-9][0-9]* passed\" /tmp/miri-records.log \
             || { echo \"no $filter test of oxicrypt-aes passed under Miri\" >&2; exit 1; } \
             done",
        ],
        selects: |found, filter| matches!(found, [list] if in_word_list(list, filter)),
        filters: &["tls13_", "tls12_", "record_key"],
    },
    MiriRun {
        crate_name: "oxicrypt-module",
        step: &[
            "- run: | set -o pipefail for filter in ",
            "; do cargo +nightly miri test -p oxicrypt-module --lib -- \"$filter\" 2>&1 \
             | tee /tmp/miri-module.log \
             grep -Eq \"test result: ok\\. [1-9][0-9]* passed\" /tmp/miri-module.log \
             || { echo \"no $filter test of oxicrypt-module passed under Miri\" >&2; exit 1; } \
             done",
        ],
        selects: |found, filter| matches!(found, [list] if in_word_list(list, filter)),
        filters: &["ct_eq"],
    },
    MiriRun {
        crate_name: "oxicrypt-ffi",
        step: &[
            "- run: | set -euo pipefail \
             args=(-p oxicrypt-ffi --features fault-injection --lib) skip='",
            "' listed=\"$(cargo +nightly miri test \"${args[@]}\" -- --list)\" \
             tests=\"$(sed -n 's/: test$//p' <<<\"$listed\" | grep -E '",
            "' | grep -Ev \"$skip\" || true)\" for m in ",
            "; do n=\"$(grep -c \"^$m::\" <<<\"$tests\" || true)\" \
             [ \"$n\" -gt 0 ] || { echo \"no $m:: test to run under Miri\" >&2; exit 1; } \
             echo \"$m:: $n tests\" done for t in ",
            "; do grep -Fxq \"$t\" <<<\"$tests\" \
             || { echo \"$t is not among the tests to run under Miri\" >&2; exit 1; } done \
             export OXICRYPT_STATE_GUARD_CHILD=1 \
             export MIRIFLAGS=-Zmiri-env-forward=OXICRYPT_STATE_GUARD_CHILD \
             for t in $tests; do \
             out=\"$(cargo +nightly miri test \"${args[@]}\" -- \"$t\" --exact --test-threads=1 2>&1)\" \
             || { echo \"$out\"; echo \"$t failed under Miri\" >&2; exit 1; } \
             grep -q \"test result: ok\\. 1 passed\" <<<\"$out\" \
             || { echo \"$out\"; echo \"$t did not run under Miri\" >&2; exit 1; } \
             echo \"passed under Miri: $t\" done",
        ],
        selects: |found, filter| match found {
            [skip, pattern, list, required] => {
                // The one form of pattern that is read: the modules whose
                // tests are in `tests`, then whole module names, from the
                // start of a test's path.
                let listed = pattern
                    .strip_prefix("^((")
                    .and_then(|rest| rest.strip_suffix(")::"))
                    .and_then(|rest| rest.split_once(")::tests|"))
                    .is_some_and(|(names, whole)| {
                        names
                            .split('|')
                            .any(|name| filter.strip_suffix("::tests") == Some(name))
                            || whole.split('|').any(|name| name == filter)
                    });
                // The tests named, and whether the step itself must find them
                // in Miri's own list, which leaves out a test that is not
                // compiled under Miri.
                let (named, checked): (&[&str], bool) = match filter {
                    HASH_TESTS => (&HOLD_TESTS, true),
                    RECORD_TESTS => (&RECORD_HOLD_TESTS, true),
                    _ => (&COMPARISON_TESTS, false),
                };
                let kept = skipped_tests(skip).is_some_and(|skipped| {
                    named.iter().all(|test| {
                        let path = format!("{filter}::{test}");
                        !skipped.contains(&path) && (!checked || in_word_list(required, &path))
                    })
                });
                listed && kept && in_word_list(list, filter)
            }
            _ => false,
        },
        filters: &["secret_eq::tests", HASH_TESTS, RECORD_TESTS],
    },
];

/// The TLS record key tests of `oxicrypt-ffi`, of which some run under Miri.
const RECORD_TESTS: &str = "aes::record_tests";

/// The test of [`RECORD_TESTS`] whose fault only Miri reports: two threads
/// sealing on one handle.
const RECORD_HOLD_TESTS: [&str; 1] = ["tls_record_two_sealers"];

/// The hash, HMAC and SHAKE tests of `oxicrypt-ffi` that run under Miri.
const HASH_TESTS: &str = "hash::tests";

/// The tests of [`HASH_TESTS`] whose fault only Miri reports: two threads on
/// one handle, and a hold released before the work under it is done.
const HOLD_TESTS: [&str; 2] = ["threads_share_a_handle", "hmac_verify_holds_its_handle"];

/// The source of `oxi_secret_eq` and its tests.
const FFI_SECRET_EQ: &str = "crates/oxicrypt-ffi/src/secret_eq.rs";

/// Every test of `secret_eq::tests` in `oxicrypt-ffi`, all run under Miri.
const COMPARISON_TESTS: [&str; 4] = [
    "secret_eq_refuses_null_first",
    "secret_eq_refuses_a_bad_range_before_the_state",
    "secret_eq_refuses_before_the_module_is_operational",
    "secret_eq_refuses_in_the_error_state",
];

/// The tests that `pattern` matches, or `None` when it is not of the one
/// form that is read: `^(test|module::(test|test))$`, each a plain path.
fn skipped_tests(pattern: &str) -> Option<Vec<String>> {
    let plain = |path: &str| {
        !path.is_empty()
            && path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_:".contains(c))
    };
    let mut rest = pattern.strip_prefix("^(")?.strip_suffix(")$")?;
    let mut tests = Vec::new();
    loop {
        let end = rest.find(['|', '(']).unwrap_or(rest.len());
        let (path, after) = rest.split_at(end);
        if !plain(path) {
            return None;
        }
        let after = if let Some(group) = after.strip_prefix('(') {
            let (names, after) = group.split_once(')')?;
            for name in names.split('|') {
                if !plain(name) {
                    return None;
                }
                tests.push(format!("{path}{name}"));
            }
            after
        } else {
            tests.push(path.to_owned());
            after
        };
        if after.is_empty() {
            return Some(tests);
        }
        rest = after.strip_prefix('|')?;
    }
}

/// Where the tests of `mod tests` in `source` are not [`COMPARISON_TESTS`],
/// each under `#[test]` and no other attribute.
fn comparison_test_faults(source: &str) -> Vec<String> {
    let code = collapsed(&blank_comments_and_literals(source));
    let opening = "} #[cfg(test)] mod tests { use super::*;";
    let Some(tests) = code.find(opening).and_then(|at| {
        let open = at + opening.find('{')?;
        Some(&code[open..=matching_close(&code, open)?])
    }) else {
        return vec!["no mod tests under cfg(test) alone".to_owned()];
    };
    let mut faults: Vec<String> = COMPARISON_TESTS
        .iter()
        .filter(|name| {
            let test = format!(" #[test] fn {name}() {{");
            !tests
                .split_once(&test)
                .is_some_and(|(before, _)| before.ends_with(['}', ';']))
        })
        .map(|name| format!("{name} is not a test"))
        .collect();
    let count = tests.matches("#[test]").count();
    if count != COMPARISON_TESTS.len() {
        faults.push(format!("{count} tests"));
    }
    faults
}

/// Whether `word` is one of the words of `list`, which holds nothing but
/// names and paths.
fn in_word_list(list: &str, word: &str) -> bool {
    list.chars()
        .all(|c| c.is_ascii_alphanumeric() || "_: ".contains(c))
        && list.split(' ').any(|w| w == word)
}

/// The parts of `text` between the pieces of `template`, which must be all
/// the rest of it.
fn between<'a>(text: &'a str, template: &[&str]) -> Option<Vec<&'a str>> {
    let (first, rest) = template.split_first()?;
    let mut text = text.strip_prefix(first)?;
    let mut found = Vec::new();
    for piece in rest {
        let (part, after) = text.split_once(piece)?;
        found.push(part);
        text = after;
    }
    text.is_empty().then_some(found)
}

/// What keeps the `miri` job of `workflow` from running each filter of
/// [`MIRI_RUNS`], failing closed.
fn miri_faults(workflow: &str) -> Vec<String> {
    // The job's lines, comments and blank lines left out.
    let job: Vec<&str> = workflow
        .lines()
        .skip_while(|line| *line != "  miri:")
        .skip(1)
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .take_while(|line| line.starts_with("   "))
        .collect();
    let Some(at) = job.iter().position(|line| *line == "    steps:") else {
        return vec!["no miri job with steps".to_owned()];
    };
    let mut faults = Vec::new();
    // A default shell without `-e` lets a step go on after a failed command.
    // In the job, `defaults` is a key that MIRI_JOB_KEYS does not have.
    if workflow.lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(key, _)| key.trim_end().trim_matches(['"', '\'']) == "defaults")
    }) {
        faults.push("the workflow sets defaults".to_owned());
    }
    let keys: Vec<&str> = job[..at]
        .iter()
        .filter(|line| !line.starts_with("    name: "))
        .copied()
        .collect();
    let keys = collapsed(&keys.join(" "));
    if keys != MIRI_JOB_KEYS {
        faults.push(format!("the miri job has the keys {keys}"));
    }
    let mut steps: Vec<String> = Vec::new();
    for line in &job[at + 1..] {
        // A line that a backslash ends goes on in the next.
        let line = line.strip_suffix('\\').unwrap_or(line);
        match steps.last_mut() {
            Some(step) if !line.starts_with("      - ") => {
                step.push(' ');
                step.push_str(line);
            }
            _ => steps.push(line.to_owned()),
        }
    }
    let steps: Vec<String> = steps.iter().map(|step| collapsed(step)).collect();
    for run in &MIRI_RUNS {
        let name = run.crate_name;
        let found: Vec<Vec<&str>> = steps
            .iter()
            .filter_map(|step| between(step, run.step))
            .collect();
        let [found] = &found[..] else {
            faults.push(format!("{name}: {} steps of the form", found.len()));
            continue;
        };
        for filter in run.filters.iter().filter(|f| !(run.selects)(found, f)) {
            faults.push(format!("{name}: {filter} is not selected"));
        }
    }
    faults
}

#[test]
fn comparison_tests_are_the_named_ones() {
    let source = read_source(FFI_SECRET_EQ);
    assert_eq!(comparison_test_faults(&source), Vec::<String>::new());

    for name in COMPARISON_TESTS {
        let test = format!("    #[test]\n    fn {name}() {{");
        let gone = format!("{name} is not a test");
        for to in [
            format!("    fn {name}() {{"),
            format!("    // #[test]\n    fn {name}() {{"),
        ] {
            let faults = comparison_test_faults(&changed(&source, &test, &to));
            assert_eq!(faults, [gone.as_str(), "3 tests"], "{to}");
        }
        for to in [
            format!("    #[test]\n    fn {name}_none() {{"),
            format!("    #[test]\n    #[ignore]\n    fn {name}() {{"),
            format!("    #[cfg(windows)]\n    #[test]\n    fn {name}() {{"),
        ] {
            let faults = comparison_test_faults(&changed(&source, &test, &to));
            assert_eq!(faults, [gone.as_str()], "{to}");
        }
    }
    let first = "    #[test]\n    fn secret_eq_refuses_null_first() {";
    let more = format!("    #[test]\n    fn another() {{}}\n\n{first}");
    assert_eq!(
        comparison_test_faults(&changed(&source, first, &more)),
        ["5 tests"]
    );
    let off = changed(
        &source,
        "#[cfg(test)]\nmod tests {",
        "#[cfg(all(test, windows))]\nmod tests {",
    );
    assert_eq!(
        comparison_test_faults(&off),
        ["no mod tests under cfg(test) alone"]
    );
}

/// Those of `tests` that `source` does not hold as a test.
fn missing_hold_tests<'a>(source: &str, tests: &[&'a str]) -> Vec<&'a str> {
    tests
        .iter()
        .copied()
        .filter(|name| !source.contains(&format!("\n#[test]\nfn {name}() {{")))
        .collect()
}

#[test]
fn hold_tests_are_there_to_be_selected() {
    for (file, tests) in [
        ("crates/oxicrypt-ffi/src/hash/tests.rs", &HOLD_TESTS[..]),
        (
            "crates/oxicrypt-ffi/src/aes/record_tests.rs",
            &RECORD_HOLD_TESTS,
        ),
    ] {
        let source = read_source(file);
        assert_eq!(missing_hold_tests(&source, tests), Vec::<&str>::new());
        for name in tests {
            let ignored = format!("#[ignore]\nfn {name}() {{");
            let source = changed(&source, &format!("fn {name}() {{"), &ignored);
            assert_eq!(missing_hold_tests(&source, tests), [*name]);
        }
    }
}

const NO_RECORD_TESTS: &str = "oxicrypt-ffi: aes::record_tests is not selected";
const NO_RECORD_STEP: &str = "oxicrypt-aes: 0 steps of the form";

/// Changes to the Miri runs of the TLS record key tests: the text replaced,
/// what replaces it, and the one fault it causes.
const RECORD_RUN_CHANGES: [(&str, &str, &str); 21] = [
    // A filter removed, or in part.
    (
        "in tls13_ tls12_ record_key; do",
        "in tls12_ record_key; do",
        "oxicrypt-aes: tls13_ is not selected",
    ),
    (
        "in tls13_ tls12_ record_key; do",
        "in tls13_ record_key; do",
        "oxicrypt-aes: tls12_ is not selected",
    ),
    (
        "in tls13_ tls12_ record_key; do",
        "in tls13_ tls12_; do",
        "oxicrypt-aes: record_key is not selected",
    ),
    (
        "--skip record_key_limit ",
        "--skip record_key_ ",
        NO_RECORD_STEP,
    ),
    (
        "|aes::record_tests|settings_tests)::'",
        "|settings_tests)::'",
        NO_RECORD_TESTS,
    ),
    (
        " aes::record_tests rbg::tests ",
        " rbg::tests ",
        NO_RECORD_TESTS,
    ),
    (
        "skip='^(",
        "skip='^(aes::record_tests::tls_record_two_sealers|",
        NO_RECORD_TESTS,
    ),
    // A filter that matches no test.
    (
        "in tls13_ tls12_ record_key; do",
        "in tls13_ tls12_ record_key_none; do",
        "oxicrypt-aes: record_key is not selected",
    ),
    (
        "|aes::record_tests|settings_tests)::'",
        "|aes::record_tests_none|settings_tests)::'",
        NO_RECORD_TESTS,
    ),
    // A test that the step no longer looks for in Miri's list.
    (
        " aes::record_tests::tls_record_two_sealers; do",
        "; do",
        NO_RECORD_TESTS,
    ),
    (
        "in hash::tests::threads_share_a_handle ",
        "in ",
        "oxicrypt-ffi: hash::tests is not selected",
    ),
    (
        " hash::tests::hmac_verify_holds_its_handle aes::",
        " aes::",
        "oxicrypt-ffi: hash::tests is not selected",
    ),
    (
        "|| { echo \"$t is not among the tests to run under Miri\" >&2; exit 1; }",
        "|| true",
        "oxicrypt-ffi: 0 steps of the form",
    ),
    // A default shell without `-e`.
    (
        "\njobs:\n",
        "\ndefaults:\n  run:\n    shell: 'bash {0}'\n\njobs:\n",
        "the workflow sets defaults",
    ),
    (
        "\njobs:\n",
        "\n\"defaults\": { run: { shell: 'bash {0}' } }\n\njobs:\n",
        "the workflow sets defaults",
    ),
    (
        "\n  miri:\n",
        "\n  miri:\n    defaults:\n      run:\n        shell: 'bash {0}'\n",
        "the miri job has the keys defaults: run: shell: 'bash {0}' runs-on: ubuntu-latest needs: \
         scope if: ${{ !cancelled() && needs.scope.outputs.code != 'false' }}",
    ),
    // An exit status not read.
    (
        "          set -eo pipefail\n          for filter in tls13_",
        "          set -o pipefail\n          for filter in tls13_",
        NO_RECORD_STEP,
    ),
    (
        "          set -eo pipefail\n          for filter in tls13_",
        "          set -e\n          for filter in tls13_",
        NO_RECORD_STEP,
    ),
    (
        "      - run: |\n          set -eo pipefail\n          for filter in tls13_",
        "      - continue-on-error: true\n        run: |\n          set -eo pipefail\n          for filter in tls13_",
        NO_RECORD_STEP,
    ),
    (
        "| tee /tmp/miri-records.log\n",
        "| tee /tmp/miri-records.log || true\n",
        NO_RECORD_STEP,
    ),
    (
        "|| { echo \"no $filter test of oxicrypt-aes passed under Miri\" >&2; exit 1; }",
        "|| true",
        NO_RECORD_STEP,
    ),
];

#[test]
fn miri_job_runs_the_named_tests() {
    let workflow = read_source(WORKFLOW);
    assert_eq!(miri_faults(&workflow), Vec::<String>::new());

    let module_log = "| tee /tmp/miri-module.log\n";
    let module_check = "|| { echo \"no $filter test of oxicrypt-module passed under Miri\" >&2; \
                        exit 1; }";
    let module_step = "      - run: |\n          set -o pipefail\n          for filter in ";
    let ffi_run = "|| { echo \"$out\"; echo \"$t failed under Miri\" >&2; exit 1; }";
    let ffi_empty = "|| { echo \"no $m:: test to run under Miri\" >&2; exit 1; }";
    let ffi_none = "|| { echo \"$out\"; echo \"$t did not run under Miri\" >&2; exit 1; }";
    let not_module = "oxicrypt-module: ct_eq is not selected";
    let not_ffi = "oxicrypt-ffi: secret_eq::tests is not selected";
    let not_hash = "oxicrypt-ffi: hash::tests is not selected";
    let changed_module = "oxicrypt-module: 0 steps of the form";
    let changed_ffi = "oxicrypt-ffi: 0 steps of the form";
    // Each change, and the one fault it causes.
    for (from, to, expected) in [
        // A filter removed, or in part.
        (" ct_eq; do", "; do", not_module),
        (" ct_eq; do", " # ct_eq; do", not_module),
        (" ct_eq; do", " ct_eq_none; do", not_module),
        ("|secret_eq)::tests", ")::tests", not_ffi),
        ("|secret_eq)::tests", "|secret_eq_none)::tests", not_ffi),
        ("hash::tests secret_eq::tests ", "hash::tests ", not_ffi),
        (
            "skip='^(",
            "skip='^(secret_eq::tests::secret_eq_refuses_null_first|",
            not_ffi,
        ),
        (
            "skip='^(",
            "skip='^(secret_eq::tests::(none|secret_eq_refuses_in_the_error_state)|",
            not_ffi,
        ),
        ("|hash|secret_eq)::tests", "|secret_eq)::tests", not_hash),
        (
            " hash::tests secret_eq::tests ",
            " secret_eq::tests ",
            not_hash,
        ),
        (
            "skip='^(",
            "skip='^(hash::tests::threads_share_a_handle|",
            not_hash,
        ),
        (
            "skip='^(",
            "skip='^(hash::tests::(none|hmac_verify_holds_its_handle)|",
            not_hash,
        ),
        // An exit status not read.
        (
            module_step,
            "      - run: |\n          for filter in ",
            changed_module,
        ),
        (
            module_step,
            "      - continue-on-error: true\n        run: |\n          set -o pipefail\n          for filter in ",
            changed_module,
        ),
        (
            module_log,
            "| tee /tmp/miri-module.log || true\n",
            changed_module,
        ),
        (module_check, "|| true", changed_module),
        (ffi_run, "|| true", changed_ffi),
        (ffi_empty, "|| true", changed_ffi),
        (ffi_none, "|| true", changed_ffi),
    ]
    .into_iter()
    .chain(RECORD_RUN_CHANGES)
    {
        let faults = miri_faults(&changed(&workflow, from, to));
        assert_eq!(faults, [expected], "{from} -> {to}");
    }
    // A skip pattern that is not a list of whole names keeps no test.
    let no_ffi_test = [not_ffi, not_hash, NO_RECORD_TESTS];
    for (from, to) in [
        ("skip='^(", "skip='^(.*bad_range.*|"),
        ("skip='^(", "skip='^(rbg::tests::none|.*null_first|"),
        ("skip='^(", "skip='^(secret_..::tests::(.*)|"),
        ("skip='^(", "skip='bad_range|^("),
        ("a_wrong_tag)$'", "a_wrong_tag)$|bad_range'"),
        ("a_wrong_tag)$'", "a_wrong_tag|)'"),
    ] {
        let faults = miri_faults(&changed(&workflow, from, to));
        assert_eq!(faults, no_ffi_test, "{from} -> {to}");
    }

    let (before, job) = workflow
        .split_once("\n  miri:\n")
        .expect("the workflow has a miri job");
    for key in ["    continue-on-error: true\n", "    strategy: {}\n"] {
        let faults = miri_faults(&format!("{before}\n  miri:\n{key}{job}"));
        assert!(
            matches!(&faults[..], [fault] if fault.starts_with("the miri job has the keys")),
            "{key}: {faults:?}"
        );
    }
    assert_eq!(
        miri_faults(&changed(&workflow, "\n  miri:\n", "\n  other:\n")),
        ["no miri job with steps"]
    );
}
