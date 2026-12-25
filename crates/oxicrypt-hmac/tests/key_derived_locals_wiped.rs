//! Every byte array the HMAC construction computes on its way to the MAC is
//! key-derived. This scan reads the crate's production source and requires
//! each `[0u8; N]` it builds to be bound, where it is built, to a
//! `Zeroizing` local of its function. Its drop then wipes the array on every
//! path out. An array that carries a public value has its function named
//! in [`PUBLIC`]. The functions of [`PINNED`] bind nothing but what it lists.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "a source scan over a file of known size, run only as a test"
)]

mod pinned;

use pinned::PINNED;
use std::fs;
use std::path::Path;

/// The functions whose plain array holds no secret: the self-tests compare
/// the MAC of a published vector.
const PUBLIC: &[&str] = &["vector_self_test"];

/// The code lines of `source`, each with its number and the function it is
/// in.
fn code_lines(source: &str) -> Vec<(usize, String, &str)> {
    let mut function = String::new();
    let mut out = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        if let Some((_, rest)) = code.split_once("fn ") {
            function = rest
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
        }
        out.push((index + 1, function.clone(), code));
    }
    out
}

/// The arrays of `source` that are neither built in a zeroizing local nor
/// listed as public.
fn unwiped(source: &str) -> Vec<(String, usize)> {
    code_lines(source)
        .into_iter()
        .filter(|(_, function, code)| {
            let array = code.contains("[0u8;") || code.contains("[0;");
            array && !PUBLIC.contains(&function.as_str()) && !zeroizing(code)
        })
        .map(|(line, function, _)| (function, line))
        .collect()
}

/// Whether `code` binds one new array, plain or as the `ComputedMac` of a
/// verification, to a zeroizing local.
fn zeroizing(code: &str) -> bool {
    code.strip_prefix("let mut ")
        .and_then(|rest| rest.split_once(" = Zeroizing::new("))
        .is_some_and(|(name, array)| {
            name.chars().all(|c| c.is_alphanumeric() || c == '_')
                && matches!(
                    array,
                    "[0u8; B]);" | "[0u8; L]);" | "ComputedMac([0u8; L]));"
                )
        })
}

/// Whether `code` has the keyword `let`.
fn binds(code: &str) -> bool {
    code.split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|word| word == "let")
}

/// The code lines with a `let` in each function of [`PINNED`] where they
/// differ from its list.
fn unlisted(source: &str) -> Vec<(&'static str, Vec<String>)> {
    let lines = code_lines(source);
    PINNED
        .iter()
        .filter_map(|row| {
            let found: Vec<String> = lines
                .iter()
                .filter(|(_, function, code)| function == row.function && binds(code))
                .map(|(_, _, code)| (*code).to_string())
                .collect();
            (found != row.lets).then_some((row.function, found))
        })
        .collect()
}

fn library() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs");
    fs::read_to_string(path).expect("read src/lib.rs")
}

#[test]
fn every_key_derived_local_is_zeroizing() {
    let source = library();
    assert_eq!(unwiped(&source), [], "an array the drop does not wipe");
    assert_eq!(unlisted(&source), [], "a `let` the table does not list");
}

/// A wipe by hand, on one branch or on all, is not accepted.
#[test]
fn the_scan_flags_every_other_way_to_hold_an_array() {
    let source = library();
    let zeroizing = "let mut k0 = Zeroizing::new([0u8; B]);";
    assert!(source.contains(zeroizing));
    for planted in [
        "let mut k0 = [0u8; B];",
        "let mut k0 = [0u8; B]; if key.len() > B { oxicrypt_zeroize::zeroize(&mut k0); }",
        "let mut k0 = [0u8; B]; oxicrypt_zeroize::zeroize(&mut k0);",
        "let k0 = *Zeroizing::new([0u8; B]);",
        "let mut k0 = pad([0u8; B]);",
    ] {
        let changed = source.replace(zeroizing, planted);
        let found = unwiped(&changed);
        assert_eq!(found.len(), 1, "{planted}");
        assert_eq!(found[0].0, "absorb_key", "{planted}");
    }

    let zeroizing = "let mut computed = Zeroizing::new(ComputedMac([0u8; L]));";
    for planted in [
        "let mut computed = ComputedMac([0u8; L]);",
        "let mut computed = ComputedMac([0u8; L]); oxicrypt_zeroize::zeroize(&mut computed.0);",
    ] {
        let found = unwiped(&source.replace(zeroizing, planted));
        let functions: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(functions, ["verify", "verify_in_place"], "{planted}");
    }
}

/// A copy that is built from no `[0u8; N]` is still a `let`.
#[test]
fn the_scan_flags_every_other_let() {
    let source = library();
    for (from, to, function) in [
        (
            "let mut inner_key = Zeroizing::new([0u8; B]);",
            "let mut inner_key = [IPAD_BYTE; B];",
            "absorb_key",
        ),
        (
            "        self.phase = Phase::Keyed;\n",
            "        let copy = *k0;\n        self.phase = Phase::Keyed;\n",
            "absorb_key",
        ),
        (
            "        self.outer.block_update(&*inner_digest);\n",
            "        if let digest = *inner_digest { self.outer.block_update(&digest); }\n",
            "compute",
        ),
        (
            "let result = self.compute(started, out);",
            "let result = self.compute(started, out); let mac = *out;",
            "finalize_in_place",
        ),
    ] {
        assert_eq!(source.matches(from).count(), 1, "{from}");
        let found = unlisted(&source.replace(from, to));
        assert_eq!(found.len(), 1, "{to}");
        assert_eq!(found[0].0, function, "{to}");
    }

    // The two verify functions hold the same comparison.
    let compared = "let equal = oxicrypt_module::ct_eq(&computed.0, mac);";
    assert_eq!(source.matches(compared).count(), 2);
    let copied = format!("let copy = computed.0; {compared}");
    let found: Vec<&str> = unlisted(&source.replace(compared, &copied))
        .into_iter()
        .map(|(function, _)| function)
        .collect();
    assert_eq!(found, ["verify", "verify_in_place"]);
}
