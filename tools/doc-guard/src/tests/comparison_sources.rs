//! The source of the module's comparison of byte strings, what its three
//! forms document, against "Comparing secret values" of `prd/module.md`; and
//! that the tests `scripts/run-miri.sh` requires by name are there.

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

// ----- the tests that run under Miri -----

/// The TLS record key tests of `oxicrypt-ffi`, of which some run under Miri.
pub(super) const RECORD_TESTS: &str = "aes::record_tests";

/// The test of [`RECORD_TESTS`] whose fault only Miri reports: two threads
/// sealing on one handle.
pub(super) const RECORD_HOLD_TESTS: [&str; 1] = ["tls_record_two_sealers"];

/// The hash, HMAC and SHAKE tests of `oxicrypt-ffi` that run under Miri.
pub(super) const HASH_TESTS: &str = "hash::tests";

/// The tests of [`HASH_TESTS`] whose fault only Miri reports: two threads on
/// one handle, and a hold released before the work under it is done.
pub(super) const HOLD_TESTS: [&str; 2] = ["threads_share_a_handle", "hmac_verify_holds_its_handle"];

/// The source of `oxi_secret_eq` and its tests.
const FFI_SECRET_EQ: &str = "crates/oxicrypt-ffi/src/secret_eq.rs";

/// Every test of `secret_eq::tests` in `oxicrypt-ffi`, all run under Miri.
pub(super) const COMPARISON_TESTS: [&str; 4] = [
    "secret_eq_refuses_null_first",
    "secret_eq_refuses_a_bad_range_before_the_state",
    "secret_eq_refuses_before_the_module_is_operational",
    "secret_eq_refuses_in_the_error_state",
];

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
