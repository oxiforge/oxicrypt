//! The source of the module's comparison of byte strings, against "Comparing
//! secret values" of `prd/module.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::{bodies, changed, collapsed};
use super::read_source;
use super::slh_dsa_buffers::{blank_comments_and_literals, keyword_at, matching_close};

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
fn keywords(code: &str, words: &[&str]) -> Vec<usize> {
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
fn branches(code: &str) -> Vec<&'static str> {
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
