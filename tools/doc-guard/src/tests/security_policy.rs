//! The Security Policy's statements on hashing, HMAC, SHAKE, acceleration and
//! RSA verification, against the "Security Policy" sections of
//! `prd/hash-and-hmac.md`, `prd/module.md`, `prd/aes.md` and `prd/rsa.md` and
//! against the code.
//!
//! A statement is data: the passages and tables that carry it, each given by
//! a few words. A count, a bound or a list that the code holds is read there.
//! The checks find words in order. They do not read what the sentences around
//! them mean.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets and counts of a file held in memory, which cannot overflow usize"
)]

use super::acceleration_sites::text;
use super::byte_comparisons::families_not_moved;
use super::hash_casts::{CASTS, Cast, HMAC_CASTS, SHAKE_CASTS, array_of};
use super::hash_docs::MACS;
use super::hash_sources::{collapsed, production_code};
use super::slh_dsa_buffers::{matching_close, split_top_level};
use super::validated_configuration::{DEFINITION, Definition, Implementation};
use super::{
    abi_inventory, gate_services, is_inventory_fn_line, named_fn_body, policy_section, read_policy,
    read_source, read_source_dir, service_owning_crates, skip_without_policy, table_rows,
};
use acvp_harness::handlers::caps;
use acvp_harness::json::{self, JsonValue};
use std::collections::BTreeMap;
use std::ops::Range;

const HASH_PRD: &str = "prd/hash-and-hmac.md";
const MODULE_PRD: &str = "prd/module.md";

// ----- the reader -----

/// Ends a sentence in the text [`one_line_blocks`] returns.
const SENTENCE: char = '\x1e';

/// The policy in lower case, with each paragraph, list item, table row,
/// heading and fenced figure on one line, and [`SENTENCE`] between the
/// sentences of all but the last two. A numbered item begins after a blank
/// line or another numbered item, and any other line of digits continues.
fn one_line_blocks(policy: &str) -> String {
    let numbered = |line: &str| {
        let rest = line.trim_start_matches(|c: char| c.is_ascii_digit());
        rest.len() < line.len() && rest.starts_with(". ")
    };
    let mut blocks: Vec<String> = Vec::new();
    let (mut fenced, mut open) = (false, false);
    for line in policy.lines().map(str::trim) {
        let fence = line.starts_with("```");
        let heading = !fenced && line.starts_with('#');
        let row = !fenced && line.starts_with('|');
        let item = ["- ", "* ", "+ "].iter().any(|m| line.starts_with(m))
            || numbered(line) && blocks.last().is_some_and(|block| numbered(block));
        let begins = !fenced && (!open || heading || row || fence || item);
        match blocks.last_mut() {
            Some(block) if !begins && !line.is_empty() => {
                block.push(' ');
                block.push_str(line);
            }
            _ => blocks.push(line.to_owned()),
        }
        fenced ^= fence;
        open = fenced || !(heading || row || fence || line.is_empty());
    }
    for block in &mut blocks {
        if !["#", "```"].iter().any(|m| block.starts_with(m)) {
            *block = with_sentence_ends(block);
        }
    }
    blocks.join("\n").to_lowercase()
}

/// `block` with [`SENTENCE`] before each sentence but the first. One starts
/// outside a code span, with a capital or one of `` ` `` `§` `*` `(` `[`,
/// after white space and a full stop that is not of an abbreviation. Between
/// the stop and the white space `*`, `)` and `"` may stand.
fn with_sentence_ends(block: &str) -> String {
    let mut out = String::new();
    let mut code = false;
    for (at, c) in block.char_indices() {
        let before = block[..at].trim_end();
        let last = before.trim_end_matches(['*', ')', '"']);
        if !code
            && (c.is_uppercase() || "`§*([".contains(c))
            && before.len() < at
            && last.ends_with('.')
            && !["e.g.", "i.e.", "resp.", "cf."]
                .iter()
                .any(|a| last.ends_with(a))
        {
            out.push(SENTENCE);
        }
        code ^= c == '`';
        out.push(c);
    }
    out
}

/// The section numbered `number` (`"4.2"`), or the whole policy before its
/// change log for `""`.
fn section<'a>(policy: &'a str, number: &str) -> &'a str {
    if number.is_empty() {
        return policy.split("\n## appendix b").next().unwrap_or(policy);
    }
    let heading = if number.contains('.') {
        format!("### {number} ")
    } else {
        format!("## {number}. ")
    };
    policy_section(policy, &heading).unwrap_or_default()
}

/// Where `words` stand in `text`: as whole words and numbers, so that neither
/// `10` nor `0,5` nor `512/0` holds `0`. A trailing `*` stands for any ending.
fn find(text: &str, words: &str) -> Option<(usize, usize)> {
    let (words, open) = words
        .strip_suffix('*')
        .map_or((words, false), |stem| (stem, true));
    assert!(!words.is_empty(), "no words to look for");
    let name = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
    let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
    let joint = |c: Option<char>| c.is_some_and(|c| ",./".contains(c));
    let joined = |inner: Option<char>, outer: &mut dyn Iterator<Item = char>| {
        let (first, second) = (outer.next(), outer.next());
        name(inner) && name(first) || digit(inner) && joint(first) && digit(second)
    };
    text.match_indices(words)
        .map(|(at, _)| (at, at + words.len()))
        .find(|&(start, end)| {
            !joined(words.chars().next(), &mut text[..start].chars().rev())
                && (open || !joined(words.chars().next_back(), &mut text[end..].chars()))
        })
}

/// The first of `words` that `text` does not hold after the ones before it.
fn first_missing<'a>(text: &str, words: &'a [String]) -> Option<(usize, &'a str)> {
    let mut from = 0;
    for (i, word) in words.iter().enumerate() {
        match find(&text[from..], word) {
            Some((_, end)) => from += end,
            None => return Some((i, word)),
        }
    }
    None
}

/// Words that stand in one sentence, in this order.
type Clause = Vec<String>;

/// The clauses of `spec`, which writes `a + b / c` for the words `a` and `b`
/// of one sentence and the word `c` of any.
fn clauses(spec: &str) -> Vec<Clause> {
    let words = |clause: &str| clause.split(" + ").map(str::to_lowercase).collect();
    spec.split(" / ").map(words).collect()
}

/// What `block` lacks of `clauses`: each clause no sentence holds, by number,
/// with the word that is missing where most are found.
fn lacks(block: &str, clauses: &[Clause]) -> Vec<(usize, String)> {
    clauses
        .iter()
        .enumerate()
        .filter_map(|(i, clause)| {
            let missing = block.split(SENTENCE).map(|s| first_missing(s, clause));
            let missing: Option<Vec<(usize, &str)>> = missing.collect();
            let word = missing?.into_iter().max_by_key(|(at, _)| *at)?.1;
            Some((i, format!("{word:?} of {:?}", clause.join(" + "))))
        })
        .collect()
}

/// A block of a section that holds every clause.
struct Passage {
    section: &'static str,
    clauses: Vec<Clause>,
}

fn p(section: &'static str, spec: impl AsRef<str>) -> Passage {
    let clauses = clauses(spec.as_ref());
    Passage { section, clauses }
}

/// What `section` lacks of `passage`, which must stand there once.
fn passage_faults(section: &str, passage: &Passage) -> Vec<String> {
    let mut blocks: Vec<Vec<(usize, String)>> = section
        .lines()
        .map(|block| lacks(block, &passage.clauses))
        .collect();
    blocks.sort_by_key(Vec::len);
    match blocks.iter().filter(|missing| missing.is_empty()).count() {
        1 => Vec::new(),
        0 => blocks.first().map_or_else(
            || vec![format!("there is no §{}", passage.section)],
            |nearest| {
                let words = nearest.iter();
                words
                    .map(|(_, word)| format!("§{} lacks {word}", passage.section))
                    .collect()
            },
        ),
        n => vec![format!(
            "§{} has {n} blocks with {:?}",
            passage.section, passage.clauses
        )],
    }
}

/// A table of a section with exactly these rows, in this order. It is found
/// by the first `keys` cells of its rows, which are given whole; each other
/// cell is given by its clauses.
struct Table {
    section: &'static str,
    keys: usize,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// Which of `lines` are the tables that have a row of this one.
    fn found(&self, lines: &[&str]) -> Vec<Range<usize>> {
        let mut next = 0;
        lines
            .split(|line| !line.starts_with('|'))
            .filter_map(|table| {
                let at = next..next + table.len();
                next = at.end + 1;
                let is_own = |row: &Vec<String>| {
                    self.rows
                        .iter()
                        .any(|own| row.iter().take(self.keys).eq(own.iter().take(self.keys)))
                };
                let found = table_rows(&table.join("\n")).iter().any(is_own);
                found.then_some(at)
            })
            .collect()
    }

    fn faults(&self, section: &str) -> Vec<String> {
        let lines: Vec<&str> = section.lines().collect();
        let tables = self.found(&lines);
        let [table] = tables.as_slice() else {
            let key = &self.rows[0][0];
            return vec![format!(
                "§{} has {} tables of {key:?}, not one",
                self.section,
                tables.len()
            )];
        };
        let mut rows = table_rows(&lines[table.clone()].join("\n"));
        if rows.len() + 1 != table.len() || rows.len() != self.rows.len() + 1 {
            return vec![format!(
                "§{}: {} rows for {} of the code",
                self.section,
                rows.len() - 1,
                self.rows.len()
            )];
        }
        let mut out = Vec::new();
        for r in 1..rows.len() {
            let own = &self.rows[r - 1];
            if rows[r].len() != own.len() || rows[0].len() != own.len() {
                out.push(format!("row {r} has {} cells", rows[r].len()));
                continue;
            }
            for (c, wanted) in own.iter().enumerate() {
                // "The same" stands for the cell above, in a row of the same operation.
                if rows[r][c] == "the same" && rows[r][0] == rows[r - 1][0] {
                    rows[r][c] = rows[r - 1][c].clone();
                }
                let holds = if c < self.keys {
                    rows[r][c] == *wanted
                } else {
                    lacks(&rows[r][c], &clauses(wanted)).is_empty()
                };
                if !holds {
                    out.push(format!("row {r}, cell {c} is not {wanted:?}"));
                }
            }
        }
        out
    }
}

/// A rule that words alone do not express: what the policy breaks of it.
type Rule = fn(&str) -> Vec<String>;

/// One statement of the policy.
#[derive(Default)]
struct Statement {
    /// The start of its heading or clause in the PRD, or, in
    /// `aes_statements`, a name of its own.
    name: &'static str,
    passages: Vec<Passage>,
    tables: Vec<Table>,
    /// Passages that must not stand in their section.
    never: Vec<Passage>,
    rule: Option<Rule>,
}

fn statement(name: &'static str, passages: Vec<Passage>) -> Statement {
    Statement {
        name,
        passages,
        ..Statement::default()
    }
}

fn holds_forbidden(section: &str, passage: &Passage) -> bool {
    section
        .lines()
        .any(|block| lacks(block, &passage.clauses).is_empty())
}

/// What the policy, in the form of [`one_line_blocks`], breaks of `statement`.
fn faults(policy: &str, statement: &Statement) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for passage in &statement.passages {
        out.extend(passage_faults(section(policy, passage.section), passage));
    }
    for table in &statement.tables {
        out.extend(table.faults(section(policy, table.section)));
    }
    for passage in &statement.never {
        if holds_forbidden(section(policy, passage.section), passage) {
            out.push(format!("it says {:?}", passage.clauses));
        }
    }
    out.extend(statement.rule.map(|rule| rule(policy)).unwrap_or_default());
    out
}

// ----- each part of a statement fails without its words -----

/// `text` without `words`, wherever they stand.
fn without(text: &str, words: &str) -> String {
    let mut out = text.to_owned();
    while let Some((start, end)) = find(&out, words) {
        out.replace_range(start..end, "");
    }
    out
}

/// `lines` with those at `at` replaced by `copy`.
fn replaced(lines: &[&str], at: Range<usize>, copy: &str) -> String {
    let mut lines = lines.to_vec();
    lines.splice(at, copy.lines());
    lines.join("\n")
}

/// Copies of `block`, each without one word of one of `clauses` in the
/// sentences that hold the clause, which the copy must then lack.
fn without_each_word(block: &str, clauses: &[Clause]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, clause) in clauses.iter().enumerate() {
        for word in clause {
            let sentences: Vec<String> = block
                .split(SENTENCE)
                .map(|s| match first_missing(s, clause) {
                    None => without(s, word),
                    Some(_) => s.to_owned(),
                })
                .collect();
            let copy = sentences.join(&SENTENCE.to_string());
            assert!(
                lacks(&copy, clauses).iter().any(|(at, _)| *at == i),
                "{copy:?} holds {clause:?} without {word:?}"
            );
            out.push(copy);
        }
    }
    out
}

/// Requires the passage to be missed without any one of its words.
fn assert_words_count(section: &str, passage: &Passage) {
    let lines: Vec<&str> = section.lines().collect();
    let at = lines
        .iter()
        .position(|block| lacks(block, &passage.clauses).is_empty())
        .expect("the passage was found");
    for copy in without_each_word(lines[at], &passage.clauses) {
        let copy = replaced(&lines, at..at + 1, &copy);
        assert!(!passage_faults(&copy, passage).is_empty(), "{copy}");
    }
}

/// Removes each row, each key and each word of the other cells, adds a cell
/// to each row and adds a second table, and requires the fault of that change.
fn assert_cells_count(section: &str, table: &Table) {
    let lines: Vec<&str> = section.lines().collect();
    let at = table.found(&lines)[0].clone();
    let fails = |at: Range<usize>, copy: &str, fault: &str| {
        let faults = table.faults(&replaced(&lines, at, copy));
        // A table without its only row is not found.
        let told = |f: &String| f.contains(fault) || f.contains("has 0 tables");
        assert!(faults.iter().any(told), "{fault}: {copy}: {faults:?}");
    };
    let second = format!("\n{}", lines[at.clone()].join("\n"));
    fails(at.end..at.end, &second, "2 tables");
    for (r, own) in table.rows.iter().enumerate() {
        let line = at.start + r + 2;
        let row = line..line + 1;
        fails(row.clone(), "", " rows for ");
        fails(row.clone(), &format!("{} more |", lines[line]), "cells");
        let cells = &table_rows(lines[line])[0];
        for (c, cell) in cells.iter().enumerate() {
            let copies = if c < table.keys || cell == "the same" {
                vec!["-".to_owned()]
            } else {
                without_each_word(cell, &clauses(&own[c]))
            };
            for copy in copies {
                let mut cells = cells.clone();
                cells[c] = copy;
                let copy = format!("| {} |", cells.join(" | "));
                fails(row.clone(), &copy, &format!("row {}, cell {c} ", r + 1));
            }
        }
    }
}

/// Asserts that the policy makes every statement, that each passage fails
/// without any one of its words and each table on a changed row, key or cell,
/// and that each forbidden passage would be found. A `rule` has its controls
/// in tests of its own.
fn assert_statements_hold(policy: &str, statements: &[Statement]) {
    let policy = one_line_blocks(policy);
    let found: Vec<String> = statements
        .iter()
        .map(|s| (s.name, faults(&policy, s)))
        .filter(|(_, faults)| !faults.is_empty())
        .map(|(name, faults)| format!("{name}\n    {}", faults.join("\n    ")))
        .collect();
    assert!(
        found.is_empty(),
        "the Security Policy fails {} of {} statements:\n{}",
        found.len(),
        statements.len(),
        found.join("\n")
    );
    for statement in statements {
        for passage in &statement.passages {
            assert_words_count(section(&policy, passage.section), passage);
        }
        for table in &statement.tables {
            assert_cells_count(section(&policy, table.section), table);
        }
        for passage in &statement.never {
            let clauses = passage.clauses.iter().map(|clause| clause.join(" "));
            let block = clauses.collect::<Vec<_>>().join(&SENTENCE.to_string());
            assert!(holds_forbidden(&block.replace('*', ""), passage));
            assert!(!section(&policy, passage.section).is_empty());
        }
    }
}

// ----- the PRDs -----

/// The bullets of the "Security Policy" section of `prd`: heading and text.
fn prd_bullets(prd: &str) -> Vec<(String, String)> {
    policy_section(&read_source(prd), "## Security Policy")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.strip_prefix("- **")?.split_once(".** "))
        .map(|(heading, body)| (heading.to_owned(), body.to_owned()))
        .collect()
}

/// The rules of a bullet: what ends in a full stop or a semicolon, the text
/// in parentheses left out.
fn rules_of(body: &str) -> Vec<String> {
    let mut plain = String::new();
    let mut depth = 0usize;
    for c in body.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    collapsed(&plain)
        .replace(" ;", ";")
        .replace(" .", ".")
        .trim_end_matches('.')
        .replace("; ", ". ")
        .split(". ")
        .map(ToOwned::to_owned)
        .collect()
}

/// Asserts that `statements` are those of the PRD, one each, in its order.
fn assert_named_by(statements: &[Statement], prd: &[String], count: usize) {
    assert_eq!(prd.len(), count, "the PRD names {prd:#?}");
    assert_eq!(statements.len(), count);
    for (statement, named) in statements.iter().zip(prd) {
        assert!(
            named.starts_with(statement.name),
            "{:?} is not {named:?}",
            statement.name
        );
    }
}

/// An entry of the known list of IG 2.3.C, as `prd/module.md` quotes it.
struct Known {
    accelerator: String,
    /// The processor families and the micro-architectures it names. Empty
    /// where the quotation leaves them out: no processor is then of the entry.
    families: Vec<String>,
    architectures: Vec<String>,
}

fn known_list() -> Vec<Known> {
    let names = |list: &str| -> Vec<String> {
        list.replace(" or ", ",")
            .replace(" and ", ",")
            .split(',')
            .map(|name| name.trim().trim_end_matches(" series").to_lowercase())
            .filter(|name| !name.is_empty())
            .collect()
    };
    let list: Vec<Known> = table_rows(&read_source(MODULE_PRD))
        .iter()
        .filter(|row| row[0].starts_with("The known list:"))
        .map(|row| {
            let quoted = row[2].split('"').nth(1).expect("a quotation");
            let (processors, accelerator) = quoted.split_once("PAA = ").expect("an accelerator");
            let (families, architectures) = processors
                .split_once(" with ")
                .and_then(|(f, rest)| Some((f, rest.split_once(" micro-architectures")?.0)))
                .unwrap_or_default();
            Known {
                accelerator: accelerator.to_lowercase(),
                families: names(families),
                architectures: names(architectures),
            }
        })
        .collect();
    assert!(!list.is_empty(), "{MODULE_PRD} quotes no known list");
    list
}

// ----- what the code holds -----

/// Every entry of the implementation lists, in list order.
fn implementations() -> Vec<Implementation> {
    let stated = Definition::read().implementations;
    let compiled: Vec<(&str, &str)> = oxicrypt_sha::IMPLEMENTATIONS
        .iter()
        .chain(oxicrypt_aes::IMPLEMENTATIONS)
        .map(|i| (text(i.algorithm), text(i.name)))
        .collect();
    let listed: Vec<(&str, &str)> = stated
        .iter()
        .map(|i| (i.operation.as_str(), i.name.as_str()))
        .collect();
    assert_eq!(compiled, listed, "the lists differ from {DEFINITION}");
    stated
}

/// The first two words of an operation's name: `AES block`.
fn short(operation: &str) -> String {
    let words: Vec<&str> = operation.split([' ', '[']).take(2).collect();
    words.join(" ").trim_end_matches("-p").to_owned()
}

/// A condition an accelerated implementation's probe reads.
struct Condition {
    /// Its constant in the probe.
    probe: &'static str,
    /// The target feature it reports, if it reports one.
    feature: &'static str,
    words: &'static str,
    /// Whether the instructions name the accelerator. The others are the
    /// vector registers it works in.
    accelerator: bool,
}

const fn condition(
    probe: &'static str,
    feature: &'static str,
    words: &'static str,
    accelerator: bool,
) -> Condition {
    Condition {
        probe,
        feature,
        words,
        accelerator,
    }
}

const CONDITIONS: [Condition; 10] = [
    condition("AES", "aes", "AES-NI", true),
    condition("AVX", "avx", "AVX", false),
    condition("AVX2", "avx2", "AVX2", true),
    condition("OSXSAVE", "", "operating system has enabled", false),
    condition("PCLMULQDQ", "pclmulqdq", "PCLMULQDQ", true),
    condition("SHA", "sha", "SHA extensions", true),
    condition("SSE2", "sse2", "SSE2", false),
    condition("SSE41", "sse4.1", "SSE4.1", false),
    condition("SSSE3", "ssse3", "SSSE3", false),
    condition("VECTOR_STATE", "", "register state", false),
];

/// The conditions the probe of the accelerated module `path` reads. Every
/// target feature its functions are compiled for must be among them.
fn conditions(path: &str) -> Vec<&'static Condition> {
    let (krate, module) = path.split_once("::").expect("a module path");
    let src = read_source(&format!("crates/{}/src/lib.rs", krate.replace('_', "-")));
    let code = production_code(&src);
    let open = code
        .find(&format!("pub mod {module} {{"))
        .map(|at| at + "pub mod  ".len() + module.len())
        .expect("the module is in its crate's `lib.rs`");
    let end = matching_close(&code, open).expect("the module ends");
    let code = &code[open..end];
    let probe = named_fn_body(code, "has_instructions").expect("a probe");
    let found: Vec<&Condition> = probe
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|name| name.starts_with(|c: char| c.is_ascii_uppercase()))
        .map(|name| {
            CONDITIONS
                .iter()
                .find(|known| known.probe == name)
                .unwrap_or_else(|| panic!("{path}: `{name}` is no known condition"))
        })
        .collect();
    let features = target_features(code, &src[open..end]);
    assert!(!features.is_empty(), "{path} enables no target feature");
    for feature in features {
        assert!(
            found.iter().any(|known| known.feature == feature),
            "{path}: `{feature}` is not probed"
        );
    }
    found
}

/// The features of every `target_feature` attribute of `code`, whose literals
/// are read from `src`, the same text with nothing blanked.
fn target_features(code: &str, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, name) in code.match_indices("target_feature") {
        let open = at + name.len();
        let end = matching_close(code, open).expect("the attribute has its arguments");
        assert!(code[..at].ends_with("#["), "not an attribute");
        for argument in src[open + 1..end].split_inclusive("\",") {
            let argument = argument.trim().trim_end_matches(',');
            let list = argument
                .strip_prefix("enable = \"")
                .and_then(|rest| rest.strip_suffix('"'))
                .unwrap_or_else(|| panic!("{argument:?} is not `enable = \"…\"`"));
            out.extend(list.split(',').map(ToOwned::to_owned));
        }
    }
    out
}

/// The accelerated implementations: the entry, its crate, and the
/// instructions that name its accelerator.
fn accelerated() -> Vec<(Implementation, String, Vec<&'static str>)> {
    implementations()
        .into_iter()
        .filter_map(|entry| {
            let path = entry.module.clone()?;
            let krate = path.split("::").next()?.replace('_', "-");
            let named = conditions(&path).into_iter().filter(|c| c.accelerator);
            let named = named.map(|c| c.words).collect();
            Some((entry, krate, named))
        })
        .collect()
}

/// The names in the `KATS` list of `krate`: from the crate where this one
/// depends on it, else from its source, where every element of the list must
/// be written out. The source of `oxicrypt-ecdh`'s list is the module of
/// `oxicrypt-ecdsa` it re-exports. A name that is not a literal directly
/// after its field is returned empty: it counts, and [`tested`] refuses it.
fn self_tests(krate: &str) -> Vec<String> {
    let compiled = match krate {
        "oxicrypt_sha" => oxicrypt_sha::KATS,
        "oxicrypt_aes" => oxicrypt_aes::KATS,
        _ => {
            let source = match krate {
                "oxicrypt_ecdsa" => read_source("crates/oxicrypt-ecdsa/src/lib.rs"),
                "oxicrypt_ecdh" => read_source("crates/oxicrypt-ecdsa/src/ecdh.rs"),
                _ => read_source_dir(&format!("crates/{}/src", krate.replace('_', "-"))),
            };
            return listed_self_tests(&source).unwrap_or_else(|e| panic!("{krate}: {e}"));
        }
    };
    compiled.iter().map(|k| k.name.to_owned()).collect()
}

fn listed_self_tests(src: &str) -> Result<Vec<String>, String> {
    let code = production_code(src);
    let open = code.find("pub const KATS: ").ok_or("no `KATS`")?;
    let open = open + code[open..].find("= &[").ok_or("no list")? + 3;
    let end = matching_close(&code, open).ok_or("an open list")?;
    let elements = split_top_level(&code[open + 1..end]);
    if let Some(other) = elements
        .iter()
        .find(|e| !e.trim().starts_with("KatEntry {"))
    {
        return Err(format!("`{}` is not written out", other.trim()));
    }
    let names: Vec<String> = code[open..end]
        .match_indices("name:")
        .map(|(at, field)| {
            let value = src[open + at + field.len()..].trim_start();
            let literal = value.strip_prefix('"').and_then(|v| v.split('"').next());
            literal.unwrap_or_default().to_owned()
        })
        .collect();
    (names.len() == elements.len())
        .then_some(names)
        .ok_or_else(|| "an entry without its name".to_owned())
}

/// The crates whose `KATS` the text `code` names.
fn kats_crates(code: &str) -> Vec<String> {
    code.split("::KATS")
        .filter_map(|before| {
            before
                .rsplit(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
        })
        .filter(|krate| krate.starts_with("oxicrypt"))
        .map(ToOwned::to_owned)
        .collect()
}

/// A self-test of an algorithm: the function as printed, the words of the
/// source of its vector, and the start of its vector's constants.
struct Tested {
    printed: String,
    source: String,
    row: &'static str,
}

/// The self-tests of `krate` that `casts` lists, first in its `KATS`.
fn tested(krate: &str, casts: &[Cast]) -> Vec<Tested> {
    self_tests(krate)
        .iter()
        .zip(casts)
        .map(|(name, cast)| {
            let (printed, source) = name.split_once(" KAT (").expect("a KAT and its source");
            let words: Vec<&str> = source.trim_end_matches(')').split(' ').collect();
            let source = match words.as_slice() {
                [.., set, "tcId", case] => format!("`{set}` + tcId {case}"),
                [.., file, bits] if bits.starts_with("Len=") => {
                    format!("`{file}.rsp` + {}", bits.replace('=', " = "))
                }
                [.., example] => format!("`{example}`"),
                [] => unreachable!("a split has a part"),
            };
            Tested {
                printed: printed.to_owned(),
                source,
                row: cast.row,
            }
        })
        .collect()
}

fn hashes() -> Vec<Tested> {
    tested("oxicrypt_sha", &CASTS)
}

fn shakes() -> Vec<Tested> {
    tested("oxicrypt_xof", &SHAKE_CASTS)
}

fn hmacs() -> Vec<Tested> {
    tested("oxicrypt_hmac", &HMAC_CASTS)
}

/// The text of the value of the constant `name` in the code `code`.
fn constant<'a>(code: &'a str, name: &str) -> &'a str {
    code.split_once(&format!("const {name}: "))
        .and_then(|(_, rest)| rest.split_once("= "))
        .and_then(|(_, value)| value.split(';').next())
        .unwrap_or_else(|| panic!("no constant `{name}`"))
}

fn number(code: &str, name: &str) -> usize {
    let value = constant(code, name).replace('_', "");
    value.parse().unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The length of the vector `name`, as the policy writes it: `1,080 bytes`.
fn vector_bytes(vectors: &str, name: &str) -> String {
    vectors
        .split_once(&format!("const {name}: [u8; "))
        .and_then(|(_, rest)| rest.split(']').next()?.parse().ok())
        .map_or_else(
            || panic!("no vector `{name}`"),
            |n| format!("{} bytes", grouped(n)),
        )
}

/// `n` as the policy writes it: `65,536`.
fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn range((from, to): (usize, usize)) -> String {
    format!("{} to {}", grouped(from), grouped(to))
}

/// The shortest and longest HMAC key the service accepts.
fn hmac_keys() -> (usize, usize) {
    let code = production_code(&read_source("crates/oxicrypt-hmac/src/lib.rs"));
    (number(&code, "MIN_KEY"), number(&code, "MAX_KEY"))
}

/// The longest message of the hash in `file`, less `block` bytes, as the
/// policy writes it.
fn longest_message(file: &str, block: usize) -> String {
    let code = production_code(&read_source(&format!("crates/oxicrypt-sha/src/{file}.rs")));
    let bits = match constant(&code, "MAX_MESSAGE") {
        "u64::MAX" => "64",
        value => value
            .strip_prefix("(1 << ")
            .and_then(|rest| rest.strip_suffix(") - 1"))
            .unwrap_or_else(|| panic!("`{file}`: {value} is no power of two less one")),
    };
    format!("2^{bits} − {} bytes", block + 1)
}

/// The exported C functions.
fn c_functions() -> Vec<String> {
    read_source(&abi_inventory())
        .lines()
        .filter(|line| is_inventory_fn_line(line))
        .filter_map(|line| line.split('(').next())
        .map(ToOwned::to_owned)
        .collect()
}

/// A clause for each C function that serves the algorithm `stem` through the
/// handle `kind`.
fn c_names(stem: &str, kind: &str) -> String {
    let handle = format!("oxi_{kind}_");
    let own = ["", "_new", "_verify"].map(|end| format!("oxi_{stem}{end}"));
    let names: Vec<String> = c_functions()
        .iter()
        .filter(|name| {
            own.contains(name)
                || name
                    .strip_prefix(&handle)
                    .is_some_and(|call| !call.contains('_') && !call.starts_with("sha"))
        })
        .map(|name| format!("`{name}`"))
        .collect();
    // An HMAC has two more, one of its own and one on the handle, which
    // verify a received MAC.
    let count = if kind == "hmac" { 7 } else { 5 };
    assert_eq!(names.len(), count, "{stem}: {names:?}");
    names.join(" / ")
}

/// The two ends of the one range `key` of a registration, in bytes. Every
/// whole byte between them must be registered.
fn registered(capability: &JsonValue, key: &str) -> (usize, usize) {
    let Some([range]) = capability.get(key).and_then(JsonValue::as_array) else {
        panic!("`{key}` is not one range");
    };
    let bytes = |name| {
        let bits = range.get(name).and_then(JsonValue::as_u64);
        let bits = usize::try_from(bits.expect("a number")).expect("a length");
        assert!(bits.is_multiple_of(8), "`{key}`: {name} {bits}");
        bits >> 3
    };
    assert_eq!(bytes("increment"), 1, "`{key}` leaves lengths out");
    (bytes("min"), bytes("max"))
}

/// The IG section `id` and its date in the list of `isa` that `heading`
/// opens, as the policy writes them.
fn section_date(isa: &str, heading: &str, id: &str) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (_, list) = isa
        .split_once(&format!("- **{heading}:**"))
        .expect("the list");
    let list = list.split("\n\n").next().unwrap_or(list);
    let list = list.split("\n  - **").next().unwrap_or(list);
    // Dotted parts, the last of them a capital: `C.D`, `2.4.A`.
    let is_section = |word: &str| {
        let part = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric());
        word.rsplit_once('.').is_some_and(|(chapter, last)| {
            chapter.split('.').all(part) && matches!(last.as_bytes(), [b'A'..=b'Z'])
        })
    };
    let date = list
        .split_whitespace()
        .skip_while(|word| *word != id)
        .skip(1)
        .take_while(|word| !is_section(word))
        .find_map(|word| word.strip_prefix("(20")?.get(..8))
        .unwrap_or_else(|| panic!("{heading:?} gives no date for {id}"));
    let numbers: Vec<usize> = date.split('-').filter_map(|n| n.parse().ok()).collect();
    let [year, month, day] = numbers[..] else {
        panic!("{id}: {date}");
    };
    format!("{id} ({} {day}, 20{year})", MONTHS[month - 1])
}

// ----- `prd/module.md` -----

/// The word of a claim cell that claims nothing.
const NO_CLAIM: &str = "not used";

/// The rows of the environment table whose accelerator the known list does
/// not name for the processor of the row.
fn unfounded_claims(policy: &str) -> Vec<String> {
    let lines: Vec<&str> = section(policy, "1.4").lines().collect();
    let tables: Vec<Vec<Vec<String>>> = lines
        .split(|line| !line.starts_with('|'))
        .map(|table| table_rows(&table.join("\n")))
        .filter(|rows| rows.first().is_some_and(|h| h.contains(&"paa".to_owned())))
        .collect();
    let [table] = tables.as_slice() else {
        return vec![format!("§1.4 has {} tables of accelerators", tables.len())];
    };
    let column = |name: &str| table[0].iter().position(|h| h == name);
    let (Some(processor), Some(claim)) = (column("processor"), column("paa")) else {
        return vec!["§1.4 names no processors".to_owned()];
    };
    let list = known_list();
    let founded = |row: &Vec<String>| {
        if row.len() != table[0].len() || row[claim] == NO_CLAIM {
            return row.len() == table[0].len();
        }
        let holds = |names: &[String]| names.iter().any(|n| find(&row[processor], n).is_some());
        let claims: Vec<&str> = row[claim].split(", ").collect();
        claims.iter().all(|claim| {
            !claim.is_empty()
                && list.iter().any(|known| {
                    find(&known.accelerator, claim).is_some()
                        && holds(&known.families)
                        && holds(&known.architectures)
                })
        })
    };
    if table.len() < 2 {
        return vec!["§1.4 lists no environment".to_owned()];
    }
    let rows = table.iter().skip(1).filter(|row| !founded(row));
    rows.map(|row| format!("the known list does not bear out {row:?}"))
        .collect()
}

/// The words of the known list on the instructions `name`.
fn listing(name: &str) -> &'static str {
    let name = name.to_lowercase();
    if known_list().iter().any(|k| k.accelerator.contains(&name)) {
        "names"
    } else {
        "no entry"
    }
}

/// A clause for each accelerated implementation of `owner`: its operation,
/// its instructions, and whether the known list names them.
fn accelerators_of(owner: &str) -> String {
    let clauses: Vec<String> = accelerated()
        .iter()
        .filter(|(entry, ..)| entry.owner == owner)
        .flat_map(|(entry, _, named)| {
            let operation = short(&entry.operation);
            named
                .iter()
                .map(move |name| format!("{operation} + {name} + {}", listing(name)))
        })
        .collect();
    assert!(!clauses.is_empty(), "{owner} has no accelerator");
    clauses.join(" / ")
}

fn accelerator_statement() -> Statement {
    let accelerated = accelerated();
    let mut components = vec!["components + boundary".to_owned()];
    let mut figure = Vec::new();
    for (_, krate, named) in &accelerated {
        for name in named {
            components.push(format!("`{krate}` + uses + {name}"));
            components.push(match listing(name) {
                "names" => format!("known list + names + {name} + no entry"),
                none => format!("known list + {none} + {name}"),
            });
            // The words of a name may stand on different lines of a figure.
            figure.push(format!(
                "{krate} + processor + {}",
                name.replace(' ', " + ")
            ));
        }
    }
    let families = [
        accelerators_of("oxicrypt-sha"),
        accelerators_of("oxicrypt-aes"),
        "claimed + on a tested processor whose family and micro-architecture the list names"
            .to_owned(),
        "instructions the list does not name + not claim*".to_owned(),
    ];
    Statement {
        rule: Some(unfounded_claims),
        ..statement(
            "Processor accelerators",
            vec![
                p("1.4", families.join(" / ")),
                p("2.1", format!("``` / {}", figure.join(" / "))),
                p("2.1", components.join(" / ")),
            ],
        )
    }
}

/// The table of implementations: the lists, with the setting, each condition
/// of the probe and the self-test for an accelerated entry. What the probe
/// asks of the operating system follows each instruction, so that the name of
/// a register state does not stand for the instructions.
fn implementation_table() -> Table {
    let holds = |entry: &Implementation| {
        let Some(path) = &entry.module else {
            return "other case".to_owned();
        };
        let mut probed = conditions(path);
        probed.sort_by_key(|c| c.probe);
        probed.dedup_by_key(|c| c.probe);
        let (system, reported): (Vec<_>, Vec<_>) =
            probed.into_iter().partition(|c| c.feature.is_empty());
        let mut last: Vec<&str> = system.iter().map(|c| c.words).collect();
        last.push("self-test has passed");
        let last = last.join(" + ");
        let clause = |c: &&Condition| format!("setting is on + processor + {} + {last}", c.words);
        let clauses: Vec<String> = reported.iter().map(clause).collect();
        clauses.join(" / ")
    };
    implementations_table("4.4", holds)
}

fn implementations_table(section: &'static str, cell: impl Fn(&Implementation) -> String) -> Table {
    let rows = implementations().into_iter().map(|entry| {
        let cell = cell(&entry);
        vec![
            entry.operation.to_lowercase(),
            format!("`{}`", entry.name),
            cell,
        ]
    });
    Table {
        section,
        keys: 2,
        rows: rows.collect(),
    }
}

/// What the self-test of `entry` computes.
fn computation(entry: &Implementation) -> String {
    match short(&entry.operation).as_str() {
        "SHA-256 compression" => "message of the SHA-256 CAST + initial hash value + eight words",
        "Four-way Keccak" => "four SHAKE128 + four messages + whole",
        "AES block" => {
            "one block + encrypted + decrypted / AES-256-GCM + known answer + this + block encryption"
        }
        "GHASH multiplication" => "AES-256-GCM + known answer + this + multiplication",
        other => panic!("no self-test is described for {other}"),
    }
    .to_owned()
}

/// The clauses of a sum of self-tests: `counted`, and one more for each
/// implementation.
fn and_each_implementation(counted: &str) -> String {
    format!("{counted} + plus + implementation / {counted} + one + per implementation")
}

/// Every total of the self-tests: as a sum, and never with the entries of
/// the implementations counted in.
fn self_test_totals() -> (Vec<Passage>, Vec<Passage>) {
    let more = implementations().len();
    let algorithms = |krate: &String| {
        let own = krate.replace('_', "-");
        let entries = implementations().iter().filter(|i| i.owner == own).count();
        (self_tests(krate).len() - entries, entries)
    };
    let lists = array_of(
        &read_source("crates/oxicrypt-ffi/src/power_up.rs"),
        "ALGORITHM_SELF_TESTS",
    );
    let linked = kats_crates(&lists);
    let mut passages = Vec::new();
    let mut never = Vec::new();
    for krate in &linked {
        let (n, entries) = algorithms(krate);
        let mut spec = format!("`{krate}::KATS` + {n} entr*");
        if entries > 0 {
            spec = and_each_implementation(&spec);
            never.push(p("", format!("`{krate}::KATS` + {} entr*", n + entries)));
        }
        passages.push(p("10.1", spec));
    }
    let sum = |crates: &[String]| crates.iter().map(|k| algorithms(k).0).sum::<usize>();
    let tool = production_code(&read_source("oxi/src/power_up.rs"));
    let run = kats_crates(named_fn_body(&tool, "inventory").expect("a list"));
    let tool = sum(&run);
    let library = sum(&linked);
    let integrity = self_tests("oxicrypt_integrity").len();
    // `oxi selftest` adds the entropy source's on-demand test.
    let (library_all, tool_all) = (library + integrity, tool + integrity + 1);
    passages.push(p(
        "10.1",
        [
            format!("{} + slices + {library} algorithm self-tests", linked.len()),
            format!("{} + slices + {tool} algorithm self-tests", run.len()),
            format!("on-demand test + {tool_all}"),
            format!("{library_all} power-up self-tests + {library} algorithm self-tests"),
        ]
        .map(|counted| and_each_implementation(&counted))
        .join(" / "),
    ));
    for total in [library, tool, library_all, tool_all] {
        for counted in ["algorithm", "power-up", "self-test*"] {
            never.push(p("10.1", format!("{} {counted}", total + more)));
        }
    }
    never.push(p("10.1", format!("on-demand test + {}", tool_all + more)));
    (passages, never)
}

fn implementation_test_statement() -> Statement {
    let (mut passages, never) = self_test_totals();
    passages.push(p(
        "10.1",
        "accelerated implementation + runs only after its own self-test has passed in the process \
         / processor cannot run + not tested and never run \
         / `oxicrypt_module::implementation_status` + `oxi_implementation_info()`",
    ));
    Statement {
        tables: vec![implementations_table("10.1", computation)],
        never,
        ..statement("Self-tests per implementation", passages)
    }
}

/// The counts the documents write in words.
const COUNTS: [&str; 10] = [
    "no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
];

fn configuration_statement() -> Statement {
    let definition = Definition::read();
    let triples: Vec<String> = definition
        .triples()
        .map(|triple| format!("target triples + `{triple}`"))
        .collect();
    let on: Vec<_> = definition
        .features
        .iter()
        .filter(|f| !f.on.is_empty())
        .collect();
    let mut stated = vec![
        format!("`{DEFINITION}`"),
        "every other + feature + off".to_owned(),
        "single-threaded + creates no thread".to_owned(),
    ];
    for feature in &on {
        assert_eq!(
            feature.on.len(),
            triples.len(),
            "`{}` is on in part",
            feature.name
        );
        stated.push(format!(
            "{} + feature* + on + {} targets + `{}` + `{}`",
            COUNTS[on.len()],
            COUNTS[triples.len()],
            feature.name,
            feature.owner
        ));
    }
    let owners = |name: &str| {
        let owners = definition.features.iter().filter(|f| f.name == name);
        let owners: Vec<&str> = owners.map(|f| f.owner.as_str()).collect();
        assert!(!owners.is_empty(), "{DEFINITION} has no feature `{name}`");
        owners
    };
    let mut excluded = vec!["`fault-injection` + feature + excluded".to_owned()];
    for owner in owners("testing-interfaces") {
        excluded.push(format!("`testing-interfaces` + `{owner}` + excluded"));
    }
    for owner in owners("fault-injection") {
        excluded.push(format!("in + `{owner}` + compiles"));
    }
    statement(
        "The validated configuration",
        vec![
            p("6", triples.join(" / ")),
            p("6", stated.join(" / ")),
            p("6", excluded.join(" / ")),
        ],
    )
}

/// The limit on registers, unless one sentence of the policy states it and
/// no other block speaks of clearing registers. A variable that a standard
/// calls a register does not count: the word is then in the singular.
fn register_limits(policy: &str) -> Vec<String> {
    let cleared = |sentence: &str| {
        ["registers", "register contents"]
            .iter()
            .any(|w| find(sentence, w).is_some())
            && ["clear*", "zeroiz*", "wip*", "eras*"]
                .iter()
                .any(|w| find(sentence, w).is_some())
    };
    let blocks: Vec<&str> = section(policy, "")
        .lines()
        .filter(|block| block.split(SENTENCE).any(cleared))
        .collect();
    let limit = &clauses("processor registers + not cleared")[0];
    let limits = blocks
        .iter()
        .flat_map(|block| block.split(SENTENCE))
        .filter(|sentence| first_missing(sentence, limit).is_none())
        .count();
    if blocks.len() == 1 && limits == 1 {
        return Vec::new();
    }
    vec![format!(
        "{limits} sentences state the limit on registers, and {} blocks speak of it",
        blocks.len()
    )]
}

/// The release targets on which the timing of `secret_eq` was measured. §12.3
/// names every other one.
const TIMED: [&str; 5] = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
    "x86_64-pc-windows-msvc",
];

/// What the two lists of §12.3 name too much or too little: a family stands
/// in `- **name:**` and a release target in a `` - `triple` ``. The families
/// are those with a comparison that `byte_comparisons_are_listed` holds as not
/// moved to `oxicrypt_module::ct_eq`.
fn uncovered_lists(policy: &str) -> Vec<String> {
    let listed = |open: &str, close: &str| -> Vec<String> {
        section(policy, "12.3")
            .lines()
            .filter_map(|block| block.strip_prefix(open)?.split_once(close))
            .map(|(name, _)| name.to_owned())
            .collect()
    };
    let definition = Definition::read();
    let triples: Vec<&str> = definition.triples().collect();
    assert!(TIMED.iter().all(|timed| triples.contains(timed)));
    let families = families_not_moved();
    let families: Vec<String> = families.iter().map(|f| f.to_lowercase()).collect();
    let targets: Vec<String> = triples
        .iter()
        .filter(|triple| !TIMED.contains(triple))
        .map(|triple| (*triple).to_owned())
        .collect();
    [
        ("families", listed("- **", ":**"), families),
        ("release targets", listed("- `", "`"), targets),
    ]
    .into_iter()
    .filter_map(|(what, mut named, mut held)| {
        named.sort();
        held.sort();
        (named != held).then(|| format!("§12.3 names the {what} {named:?}, not {held:?}"))
    })
    .collect()
}

/// The claim that a comparison of secret values does not show them by its
/// time, with what it does not cover.
fn timing_statement() -> Statement {
    Statement {
        never: vec![p(
            "1.2",
            "§7.12 mitigation of other attacks + no mitigation claimed",
        )],
        rule: Some(uncovered_lists),
        ..statement(
            "Mitigation of other attacks",
            vec![
                p(
                    "12.3",
                    "attack + recovery of a secret value + time a comparison takes",
                ),
                p(
                    "12.3",
                    "`oxicrypt_module::ct_eq` + time + depends on the length + not on their contents \
                     / same function + callers + `oxicrypt_module::secret_eq` + `oxi_secret_eq`",
                ),
                p(
                    "12.3",
                    "timing measurement + three pairs of classes + equal + first byte + last byte \
                     + random \
                     / compiled code + refuses + conditional branch \
                     / control + must be reported as a leak",
                ),
                p(
                    "12.3",
                    "measurement + only for the processors and the compiler it ran on \
                     / lengths + not hidden \
                     / family + listed below + not covered",
                ),
                p(
                    "12.3",
                    "operator + compares a received secret + `oxicrypt_module::secret_eq` \
                     + `oxi_secret_eq` + never + byte-by-byte comparison \
                     / received hmac + full length + `verify` + in c + `oxi_hmac_<hash>_verify` \
                     + `oxi_hmac_verify` + makes the comparison",
                ),
                p(
                    "4.2",
                    "comparison of secret values + not a security function \
                     + no approved-service indicator",
                ),
                p(
                    "4.6",
                    "`oxicrypt_module::ct_eq` + outside the defined service interface \
                     / hidden from the documentation + takes no key + holds no state \
                     / services make the state checks around it + rust caller \
                     + no service of the module + no state check",
                ),
            ],
        )
    }
}

/// The statements of `prd/module.md`.
fn module_statements() -> Vec<Statement> {
    vec![
        statement(
            "The acceleration setting",
            vec![
                p(
                    "4.4",
                    "acceleration setting + two values + off and on / off + default + portable",
                ),
                p(
                    "4.4",
                    "`oxicrypt_module::acceleration()` + `oxi_active_acceleration()` \
                     / setting + chosen at initialization + `oxicrypt_module::initialize_with( \
                     + `oxi_init_accel( \
                     / fixed + life of the process + later call + no environment variable",
                ),
            ],
        ),
        accelerator_statement(),
        Statement {
            tables: vec![implementation_table()],
            ..statement("Implementations per algorithm", Vec::new())
        },
        statement(
            "Both executions tested",
            vec![p(
                "1.4",
                "no build + differs + by acceleration + setting + chooses",
            )],
        ),
        implementation_test_statement(),
        configuration_statement(),
        Statement {
            rule: Some(register_limits),
            ..statement(
                "Register contents",
                vec![p(
                    "9.2",
                    "accelerated + zeroizes + working values + in memory + before + returns \
                     / values + processor registers + not cleared",
                )],
            )
        },
        timing_statement(),
    ]
}

// ----- `prd/hash-and-hmac.md` -----

/// The algorithm `printed` as the functions of the interfaces name it:
/// `sha512_224`, `hmac_sha3_256`.
fn stem(printed: &str) -> String {
    printed
        .to_lowercase()
        .replace("sha-", "sha")
        .replace(['-', '/'], "_")
}

/// The row of a service: its algorithm cell, its Rust functions in the order
/// of the row, and its C functions.
fn service_row(printed: &str, rust: &str, c: &str) -> Passage {
    p("4.2", format!("| {printed} | / {rust} / {c}"))
}

fn service_rows() -> Statement {
    let mut passages = vec![p("4.2", "streaming + SHA-2 + SHA-3 + HMAC + SHAKE")];
    for Tested { printed, .. } in hashes().iter().filter(|t| t.printed != "SHA-1") {
        let stem = stem(printed);
        let kind = stem.as_str();
        // The SHA-3 types are one generic type with a constructor per length.
        let new = stem
            .strip_prefix("sha3_")
            .map_or("`new`".to_owned(), |bits| format!("`new_{bits}`"));
        let rust = format!(
            "`oxicrypt_sha::{stem}` + `{stem}_into` + {kind}` + {new} + `update` + `finalize` \
             + `finalize_into`"
        );
        passages.push(service_row(printed, &rust, &c_names(&stem, "hash")));
    }
    for Tested { printed, .. } in shakes() {
        let stem = stem(&printed);
        let rust = format!(
            "| U | / `oxicrypt_xof::{stem}` + `{stem}_into` + `{stem}` + `new` + `update` \
             + `finalize` + `squeeze` + `into_reader`"
        );
        passages.push(service_row(&printed, &rust, &c_names(&stem, "shake")));
    }
    let (min, _) = hmac_keys();
    for Tested { printed, .. } in hmacs() {
        let stem = stem(&printed);
        let kind = stem.replacen('_', "", 1);
        let rust = format!(
            "`oxicrypt_hmac::{kind}` + `new` + `update` + `finalize_into` + `verify` \
             + at least {min} bytes"
        );
        let c = if MACS.contains(&stem.trim_start_matches("hmac_")) {
            c_names(&stem, "hmac")
        } else {
            "no C function".to_owned()
        };
        passages.push(service_row(&printed, &rust, &c));
    }
    passages.push(p(
        "4.2",
        "SHA-1 + only inside + HMAC-SHA-1 + KBKDF + PBKDF2",
    ));
    Statement {
        never: vec![p("4.2", "| SHA-1")],
        ..statement("Service rows", passages)
    }
}

/// The 24 self-tests: a row for each of a hash or HMAC, and one passage for
/// the two of SHAKE.
fn self_test_rows() -> Statement {
    let vectors = production_code(&read_source_dir("crates/oxicrypt-test-vectors/src"));
    let bytes = |test: &Tested, part: &str| vector_bytes(&vectors, &format!("{}_{part}", test.row));
    let (hashes, shakes, hmacs) = (hashes(), shakes(), hmacs());
    assert_eq!(hashes.len() + shakes.len() + hmacs.len(), 24);
    let one = |lengths: Vec<[String; 2]>| {
        assert!(lengths.windows(2).all(|w| w[0] == w[1]), "{lengths:?}");
        lengths.into_iter().next().expect("a self-test")
    };
    let [shake_message, output] = one(shakes
        .iter()
        .map(|t| [bytes(t, "MSG"), bytes(t, "OUT")])
        .collect());
    let [key, message] = one(hmacs
        .iter()
        .map(|t| [bytes(t, "KEY"), bytes(t, "MSG")])
        .collect());
    let shake_names: Vec<&str> = shakes.iter().map(|t| t.printed.as_str()).collect();
    let shake_sources: Vec<&str> = shakes.iter().map(|t| t.source.as_str()).collect();
    let split = number(
        &production_code(&read_source("crates/oxicrypt-sha/src/lib.rs")),
        "CAST_SPLIT",
    );
    let hash_rows = hashes.iter().map(|t| {
        vec![
            t.printed.to_lowercase(),
            bytes(t, "MSG"),
            bytes(t, "MD"),
            t.source.clone(),
        ]
    });
    let hmac_rows = hmacs
        .iter()
        .map(|t| vec![t.printed.to_lowercase(), bytes(t, "MAC"), t.source.clone()]);
    Statement {
        tables: vec![
            Table {
                section: "10.1",
                keys: 1,
                rows: hash_rows.collect(),
            },
            Table {
                section: "10.1",
                keys: 1,
                rows: hmac_rows.collect(),
            },
        ],
        ..statement(
            "Self-test rows",
            vec![
                p(
                    "10.1",
                    format!(
                        "each hash function + one CAST + NIST-issued case \
                         / two updates + {split} bytes / whole digest + compared"
                    ),
                ),
                p(
                    "10.1",
                    format!(
                        "{} + each + one CAST + NIST + {} + message of {shake_message} \
                         + output of {output} + whole output",
                        shake_names.join(" + "),
                        shake_sources.join(" + ")
                    ),
                ),
                p(
                    "10.1",
                    format!(
                        "each + HMAC + one CAST + key of {key} + message of {message} \
                         / whole MAC + compared / independent generator \
                         / NIST + case + anchor"
                    ),
                ),
                p(
                    "10.1",
                    "hash CASTs + first + SHAKE + HMAC / integrity group + exception",
                ),
            ],
        )
    }
}

fn tested_domains() -> Statement {
    let mac = caps::hmac_capability("", 0);
    let [sha2, sha3] = [caps::sha2_capability("", 0), caps::sha3_capability("", 0)];
    let shake = caps::shake_capability("");
    let message = registered(&shake, "messageLength");
    let large = |capability: &JsonValue| -> Vec<String> {
        capability
            .get("performLargeDataTest")
            .and_then(JsonValue::as_array)
            .expect("the large lengths")
            .iter()
            .filter_map(|n| Some(n.as_i64()?.to_string()))
            .collect()
    };
    for hash in [&sha2, &sha3] {
        assert_eq!(registered(hash, "messageLength"), message);
    }
    assert_eq!(large(&sha2), large(&sha3));
    let large = large(&sha2);
    let (last, first) = large.split_last().expect("a large length");
    let output = registered(&shake, "outputLen");
    let shorter: Vec<String> = (0..output.0).map(|n| n.to_string()).collect();
    let keys = registered(&mac, "keyLen");
    assert_eq!(keys, hmac_keys(), "the keys registered and accepted");
    statement(
        "Tested domains",
        vec![p(
            "4.2",
            format!(
                "HMAC key + registered for algorithm testing + {} bits \
                 / hash + SHAKE + messages + {} bytes + {} and {last} GiB + accept every length \
                 / SHAKE outputs + registered + {} bytes + accept + {} byte + above {} bytes \
                 / differences + registered + accepted",
                range((keys.0 * 8, keys.1 * 8)),
                range(message),
                first.join(", "),
                range(output),
                shorter.join(" and "),
                grouped(output.1)
            ),
        )],
    )
}

/// The bound of a message for each hash, and for HMAC, whose padded key takes
/// a block of it.
fn length_rules() -> Statement {
    use oxicrypt_sha::{SHA1_BLOCK_SIZE, SHA256_BLOCK_SIZE, SHA512_BLOCK_SIZE};
    let short_mac = longest_message("sha256", SHA256_BLOCK_SIZE);
    assert_eq!(longest_message("sha1", SHA1_BLOCK_SIZE), short_mac);
    statement(
        "Length rules",
        vec![
            p(
                "4.2",
                format!(
                    "SHA-224 + SHA-256 + {} + SHA-512 + {} \
                     / messages are whole bytes / past its bound + no digest / SHA-3 + no length bound",
                    longest_message("sha256", 0),
                    longest_message("sha512", 0)
                ),
            ),
            p(
                "4.2",
                format!(
                    "messages are whole bytes \
                     / {short_mac} + HMAC-SHA-1 + HMAC-SHA-224 + HMAC-SHA-256 + {} + SHA-512 \
                     / past it + no MAC / HMAC + SHA-3 + no length bound",
                    longest_message("sha512", SHA512_BLOCK_SIZE)
                ),
            ),
        ],
    )
}

fn guidance_sections() -> Statement {
    const LIMITED: [(&str, &str); 6] = [
        ("Resolution of", "2.4.A"),
        ("Resolution of", "10.3.B"),
        ("Resolutions 1 and 2a of", "C.C"),
        ("Additional Comment 7 of", "C.K"),
        ("Resolutions C.1 to C.3 and C.5 of", "C.L"),
        ("Resolution 2 of", "C.M"),
    ];
    let isa = read_source("ISA.md");
    let whole = section_date(&isa, "Reconciled at the section's current date", "C.D");
    let limited: Vec<String> = LIMITED
        .iter()
        .map(|(what, id)| {
            let dated = section_date(&isa, "Cited, with no reconciliation on record", id);
            format!("{what} {dated}")
        })
        .collect();
    statement(
        "IG sections",
        vec![p(
            "4.2",
            format!(
                "{whole} + read whole / only the resolutions + {} / no reconciliation + whole",
                limited.join(" + ")
            ),
        )],
    )
}

/// This family's rows of the two tables of implementations, its accelerators,
/// and that no service reaches the four-way permutation.
fn hash_acceleration() -> Statement {
    let mut passages = vec![p("1.4", accelerators_of("oxicrypt-sha"))];
    for entry in implementations()
        .iter()
        .filter(|i| i.owner == "oxicrypt-sha")
    {
        for section in ["10.1", "4.4"] {
            passages.push(p(
                section,
                format!("| {} | `{}` |", entry.operation, entry.name),
            ));
        }
    }
    let four_way = accelerated()
        .into_iter()
        .find(|(entry, ..)| short(&entry.operation) == "Four-way Keccak")
        .expect("an accelerated four-way permutation");
    passages.push(p(
        "2.1",
        format!(
            "`{}` + no service + validated configuration + reaches",
            four_way.1
        ),
    ));
    statement("Acceleration", passages)
}

fn ssp_table() -> Statement {
    statement(
        "SSP table",
        vec![
            p(
                "9.1",
                format!(
                    "HMAC key + {} bytes + CSP + inner + outer + never duplicated + zeroed \
                     + finalize + `Drop`",
                    range(hmac_keys())
                ),
            ),
            p(
                "9.1",
                "hash + SHAKE + Rust object + CSP / zeroed + finalize + `Drop`",
            ),
            p(
                "9.1",
                "hash, HMAC + SHAKE + C handle + CSP + zeroized + finalize + `_free`",
            ),
        ],
    )
}

fn zeroization_statements() -> [Statement; 3] {
    [
        statement(
            "HMAC key statement",
            vec![
                p(
                    "9.2",
                    "inner + outer / key + after construction + only + hash states",
                ),
                p(
                    "9.2",
                    "no copy + block + schedule + working variable + after it returns \
                     / compression + zeroized before the function returns / HMAC key",
                ),
                p(
                    "9.2",
                    "every named local + functions + `oxicrypt_zeroize` + compiler does not remove \
                     + before the function returns on every path",
                ),
                p(
                    "9.2",
                    "move + register + spill + temporary + cannot clear / inline*",
                ),
            ],
        ),
        statement(
            "Integrity test temporaries",
            vec![p(
                "5.1",
                "SHA-256 + Keccak + zeroizes + intermediates \
                 + fingerprint + computed into zeroized storage / limit + §9.2",
            )],
        ),
        statement(
            "Sponge and hash state coverage",
            vec![
                p(
                    "9.2",
                    "Drop for Sponge + coverage \
                     / scratch + permutation + zeroized + each permutation",
                ),
                p("9.2", "hash type + `Drop` + zeroizes + `state` + `buffer`"),
                p("9.2", "portable + SHA-2 + Keccak + no copy"),
                p(
                    "9.2",
                    "accelerated SHA-256 + accelerated four-way Keccak + same rule + zeroized \
                     + before the function returns + same limit",
                ),
            ],
        ),
    ]
}

/// What a verification of a received MAC does, and which C functions report
/// its answer. [`service_rows`] holds the names in each row.
fn hmac_verification() -> Statement {
    statement(
        "HMAC verification",
        vec![
            p(
                "4.2",
                "verifies + full length only \
                 / computes + with the code that generates one + compares + `oxicrypt_module::ct_eq` \
                 + never outputs the computed mac + reads the module state \
                 + before it returns either answer \
                 / counts no failed verifications \
                 / truncated mac + computes the mac + truncates + compares \
                 + `oxicrypt_module::secret_eq` + `oxi_secret_eq`",
            ),
            p(
                "4.8",
                "hmac verification + reads the module state again + before it returns either answer",
            ),
            p(
                "4.9",
                "received mac + does not verify + `oxi_hmac_<hash>_verify` + `oxi_hmac_verify`",
            ),
        ],
    )
}

fn state_checks() -> Statement {
    statement(
        "State checks",
        vec![
            p(
                "4.6",
                "`update` + hash types + module state before + compute \
                 / `update` + HMAC types + same + `finalize` + SHAKE object",
            ),
            p(
                "4.6",
                "one-shot + `finalize` + `finalize_into` + hash types + again after the last \
                 computation \
                 / `finalize_into` + HMAC \
                 + `shake128_into` + `shake256_into` \
                 + every `squeeze` + two reads",
            ),
            p("4.8", "output function + module state again + copies"),
            p(
                "4.8",
                "every + constructor + squeeze + reads the module state before it computes \
                 / update + finalize + handle + reads",
            ),
        ],
    )
}

fn indicator() -> Statement {
    let only = "acknowledges that call only";
    statement(
        "Indicator",
        vec![
            p(
                "4.2",
                format!(
                    "success return + one-shot + finalize call / constructor + update + {only} \
                     / digest + only on success"
                ),
            ),
            p(
                "4.2",
                format!(
                    "success return + one-shot + squeeze call / constructor + update + {only} \
                     / error + no output"
                ),
            ),
            p(
                "4.2",
                format!(
                    "success return + `finalize_into` / `new` + update + {only} / error + no MAC"
                ),
            ),
            p(
                "4.8",
                format!(
                    "error + unwritten / success return + one-shot + `oxi_hash_finalize` \
                     + `oxi_hmac_finalize` + `oxi_hmac_verify` + `oxi_shake_squeeze` \
                     + constructor + update + {only}"
                ),
            ),
        ],
    )
}

/// The statements on the functions that are no service and on the C
/// interface.
fn interface_statements() -> [Statement; 2] {
    [
        statement(
            "Outside the service interface",
            vec![
                p("4.6", "outside + service interface + `Sponge` + `Sponge4`"),
                p(
                    "4.6",
                    "hidden constructors \
                     + `new_internal` + `new_with` \
                     + `initial_state` + `empty` \
                     + `finalize_with` + `finalize_into_with` \
                     + `finalize_in_place` + `squeeze_with` + not services \
                     / take + proof \
                     / service that calls them is responsible for the state checks",
                ),
            ],
        ),
        statement(
            "C interface accounting",
            vec![p(
                "3.1",
                format!(
                    "{} exported functions + `{}`",
                    c_functions().len(),
                    abi_inventory()
                ),
            )],
        ),
    ]
}

/// The statements of `prd/hash-and-hmac.md` without the two bullets of usage
/// rules, whose rules are statements of their own.
fn hash_statements() -> Vec<Statement> {
    assert!(
        !c_functions()
            .iter()
            .any(|name| name.starts_with("oxi_sha1"))
    );
    let mut out = Vec::from(zeroization_statements());
    out.extend([
        hash_acceleration(),
        service_rows(),
        ssp_table(),
        self_test_rows(),
        hmac_verification(),
        tested_domains(),
        state_checks(),
        statement(
            "SHA-1 usage rule",
            vec![p(
                "4.2",
                "`oxicrypt_sha::sha1` + every profile + no C function \
                 / standalone + digest + not a service + approved + non-approved",
            )],
        ),
        length_rules(),
        indicator(),
    ]);
    out.extend(interface_statements());
    out.push(guidance_sections());
    out
}

/// A rule of §4.2.
fn rule(name: &'static str, spec: impl AsRef<str>) -> Statement {
    statement(name, vec![p("4.2", spec)])
}

/// The HMAC usage rules, one for each clause of the bullet.
fn hmac_rules() -> Vec<Statement> {
    vec![
        rule(
            "Keys under 112 bits are refused",
            format!(
                "`new` + key of {} bytes + refuses any other + generation + verification",
                range(hmac_keys())
            ),
        ),
        rule(
            "the hidden constructor",
            "hidden + `new_internal` + no length + each + services + own key rule",
        ),
        rule(
            "There is no legacy verification service",
            "module + no legacy verification service",
        ),
        rule(
            "The 14-byte check enforces a key's length",
            "check enforces + length + not its strength \
             / operator provides a key whose security strength meets or exceeds + data \
             + generates + SP 800-133 + secret",
        ),
        rule(
            "An HMAC key is not used for another purpose",
            "operator + key + no other purpose + 198-1 + item 8",
        ),
        rule(
            "A key longer than the block size",
            "key longer than the block + reduced to + digest + before use",
        ),
        rule(
            "The module returns full-length MACs",
            "module returns + whole MAC / no truncated",
        ),
        rule(
            "no truncated HMAC is validated",
            "no truncated + none + validated \
             / truncates does so outside the module's services + keeps the leftmost bits + at \
             least 32",
        ),
        rule(
            "the operator bounds failed verifications",
            "IG C.L Resolution C.5 \
             / limits + failed verifications / operator + failed verifications + each key + changes + key + before \
             + number + failed verifications + reaches + Table 1 + C.L",
        ),
        rule(
            "HMAC-SHA-1 is approved at full length",
            format!(
                "HMAC-SHA-1 + approved + full length + {} bytes",
                oxicrypt_sha::SHA1_DIGEST_SIZE
            ),
        ),
    ]
}

/// The SHAKE usage rules, one for each clause of the bullet.
fn shake_rules() -> Vec<Statement> {
    vec![
        rule(
            "SHAKE128 and SHAKE256 are standalone services",
            "SHAKE128 and SHAKE256 are standalone services",
        ),
        rule(
            "they are not hash functions",
            "SHAKE + not a hash function \
             / not used inside HMAC + DRBG + key derivation function",
        ),
        rule(
            "outputs of different lengths",
            "outputs + different lengths over one message are prefixes of one another",
        ),
        rule(
            "a short output gives less security strength",
            "output of `d` + `d/2` + collision + `d` bits + preimage + function's name \
             / at most + bits + collision",
        ),
        rule("output is in whole bytes", "output is in whole bytes"),
    ]
}

// ----- `prd/aes.md` -----

/// What the AES statement on processor acceleration requires, and that no
/// sentence of the policy denies the acceleration.
fn aes_statements() -> [Statement; 4] {
    let owner = "oxicrypt-aes";
    let entries = oxicrypt_aes::IMPLEMENTATIONS.len();
    let algorithms = oxicrypt_aes::KATS.len() - entries;
    let compiled = accelerated();
    let compiled = compiled
        .iter()
        .map(|(_, krate, _)| p("2.1", format!("- `{krate}` + compiled into every build")));
    let blocks = implementations()
        .into_iter()
        .filter(|entry| short(&entry.operation) == "AES block");
    let blocks = blocks.map(|e| p("10.1", format!("| {} | `{}` |", e.operation, e.name)));
    let mut answers: Vec<Passage> = blocks.collect();
    assert!(answers.len() > 1);
    answers.push(p(
        "10.1",
        "each implementation of the AES block function + known answer + authenticated + its own",
    ));
    [
        statement(
            "AES-NI accelerates the block function",
            vec![p(
                "1.4",
                format!(
                    "{} / GHASH + carry-less + PCLMULQDQ",
                    accelerators_of(owner)
                ),
            )],
        ),
        Statement {
            tables: vec![implementations_table("10.1", computation)],
            ..statement(
                "each block implementation runs a GCM known answer of its own",
                answers,
            )
        },
        Statement {
            never: vec![p(
                "",
                format!("`oxicrypt_aes::KATS` + {} entr*", algorithms + entries),
            )],
            ..statement(
                "the total is a sum",
                vec![p(
                    "10.1",
                    and_each_implementation(&format!(
                        "`oxicrypt_aes::KATS` + {algorithms} entries"
                    )),
                )],
            )
        },
        Statement {
            never: vec![
                p("", "module + claims no + accelerat*"),
                p("", "module + not claim + accelerat*"),
                p("", "accelerated crate* + outside"),
                p("", "accel* + boundary + only"),
            ],
            ..statement("no sentence denies the acceleration", compiled.collect())
        },
    ]
}

// ----- `prd/rsa.md`, verification -----

/// A verification service of `oxicrypt-rsa`. Its name gives the scheme, the size
/// and the hash.
struct RsaVerification {
    /// The name of the `Service` variant.
    service: String,
    discriminant: u32,
    /// Whether the scheme is PSS, else PKCS #1 v1.5.
    pss: bool,
    bits: String,
    /// The number in the name of the hash.
    hash: String,
}

/// Every verification service that `oxicrypt-module` gives to `oxicrypt-rsa`.
fn rsa_verifications() -> Vec<RsaVerification> {
    let (services, _) = service_owning_crates();
    let found: Vec<RsaVerification> = services
        .into_iter()
        .filter(|(_, (owner, _))| owner == "oxicrypt-rsa")
        .filter_map(|(service, (_, discriminant))| {
            let (scheme, of) = service.strip_prefix("Rsa")?.split_once("Verify")?;
            let (bits, hash) = of.split_once("Sha").expect("a size and a hash");
            assert!(["Pss", "Pkcs1v15"].contains(&scheme), "{service}");
            Some(RsaVerification {
                pss: scheme == "Pss",
                bits: bits.to_owned(),
                hash: hash.to_owned(),
                discriminant,
                service: service.clone(),
            })
        })
        .collect();
    let distinct = |of: fn(&RsaVerification) -> &str| {
        let mut values: Vec<&str> = found.iter().map(of).collect();
        values.sort_unstable();
        values.dedup();
        values.len()
    };
    // Each scheme at each size with each hash.
    let sizes = distinct(|v| &v.bits);
    assert_eq!(found.len(), 2 * sizes * distinct(|v| &v.hash));
    assert!(sizes > 1);
    found
}

/// `"a, b and c"` for the sizes of `services`, in order.
fn rsa_sizes<'a>(services: impl Iterator<Item = &'a RsaVerification>) -> String {
    let mut sizes: Vec<&str> = services.map(|v| v.bits.as_str()).collect();
    sizes.sort_unstable();
    sizes.dedup();
    let (last, others) = sizes.split_last().expect("a size");
    format!("{} and {last}", others.join(", "))
}

/// A fault when §4.2 has more or fewer rows for RSA verification than there are
/// services.
fn rsa_verification_rows(policy: &str) -> Vec<String> {
    let rows = section(policy, "4.2").lines().filter(|line| {
        let label = line.split('|').nth(1).unwrap_or_default().trim();
        label.starts_with("rsa-") && label.contains(" verify")
    });
    let (rows, services) = (rows.count(), rsa_verifications().len());
    if rows == services {
        return Vec::new();
    }
    vec![format!("§4.2 has {rows} rows for {services} services")]
}

/// The row of §4.2 for `v`, which `Cnsa1` and `Migration` admit or do not.
fn rsa_verification_row(v: &RsaVerification, admitted: bool) -> Passage {
    let (label, scheme, name) = if v.pss {
        ("PSS", "RSASSA-PSS", "pss")
    } else {
        ("PKCS#1 v1.5", "RSASSA-PKCS1-v1_5", "pkcs1_v15")
    };
    let profiles = if admitted { "U, C1, M" } else { "U" };
    let RsaVerification {
        service,
        discriminant,
        bits,
        hash,
        ..
    } = v;
    p(
        "4.2",
        format!(
            "| RSA-{bits} {label} verify (SHA-{hash}) | + {scheme} with SHA-{hash} \
             + | {profiles} | + `{name}_verify_{bits}` + `RsaHash::Sha{hash}` \
             + `oxi_rsa_{name}_verify_{bits}_sha{hash}` + `Service::{service}` ({discriminant})"
        ),
    )
}

/// The statements of `prd/rsa.md` that concern verification, each named by
/// the start of its bullet.
fn rsa_verification_statements() -> [Statement; 7] {
    let services = rsa_verifications();
    let (cnsa1, cnsa2) = (
        gate_services("is_cnsa1_allowed"),
        gate_services("is_cnsa2_allowed"),
    );
    let admitted: Vec<&RsaVerification> = services
        .iter()
        .filter(|v| cnsa1.contains(&v.service))
        .collect();
    assert!(admitted.iter().all(|v| v.hash == "384"));
    assert!(services.iter().all(|v| !cnsa2.contains(&v.service)));
    let rows = services
        .iter()
        .map(|v| rsa_verification_row(v, cnsa1.contains(&v.service)));
    let sizes = rsa_sizes(services.iter());
    [
        Statement {
            rule: Some(rsa_verification_rows),
            ..statement("Service rows", rows.collect())
        },
        statement(
            "The indicator",
            vec![p(
                "4.2",
                "indicator + RSA verification / indicator of each of these services \
                 + success return + module state \
                 / verification returns `SignatureError::Mismatch` + `TagMismatch = 22` + not valid \
                 + answer of the approved service + not a refusal \
                 / `InvalidInput`, 5 in C + public key + refused + no signature was checked",
            )],
        ),
        statement(
            "Self-tests",
            vec![p(
                "10.1",
                format!(
                    "one KAT of the verification services at each of {sizes} bits + PKCS#1 v1.5 \
                     + SHA-256 + NIST + must verify + changed must not \
                     / code of the verification services + `oxicrypt_rsa::KATS` ({} entries)",
                    self_tests("oxicrypt_rsa").len()
                ),
            )],
        ),
        statement(
            "CNSA 1.0",
            vec![p(
                "4.9",
                format!(
                    "| RSA verify / `Cnsa1` and `Migration` admit + with SHA-384 at {} bits \
                     + `AlgorithmRestricted = 6` + under `Cnsa2` all",
                    rsa_sizes(admitted.iter().copied())
                ),
            )],
        ),
        statement(
            "SSP rows",
            vec![p(
                "9.1",
                "| RSA public key `(n, e)` of a signature to verify | PSP | `oxicrypt-rsa` | \
                 + verification functions + not retained by the module",
            )],
        ),
        statement(
            "Result codes",
            vec![
                p(
                    "4.9",
                    "RSA verification returns `TagMismatch = 22` + does not verify \
                     + `InvalidInput = 5` + input it refuses",
                ),
                p(
                    "4.9",
                    format!(
                        "RSA verify + `pkcs1_v15_verify_<bits>` + `pss_verify_<bits>` + {sizes} bits \
                         / `SignatureError::Mismatch` + below the modulus + does not verify \
                         + `SignatureError::Module(Error::InvalidInput)` + public key was refused \
                         / first to `TagMismatch = 22` + second to `InvalidInput = 5`"
                    ),
                ),
            ],
        ),
        statement(
            "The certificate path",
            vec![p(
                "11.3",
                "RSA verification / checks the form of a public key \
                 / not check + modulus is a product of two primes \
                 / operator obtains assurance / certificate path supplies it",
            )],
        ),
    ]
}

// ----- the tests -----

/// Every statement of the module's PRD.
#[test]
fn policy_acceleration_statements() {
    let statements = module_statements();
    let named: Vec<String> = prd_bullets(MODULE_PRD).into_iter().map(|b| b.0).collect();
    assert_named_by(&statements, &named, 8);
    let Some(policy) = read_policy() else {
        skip_without_policy("policy_acceleration_statements");
        return;
    };
    assert_statements_hold(&policy, &statements);

    // A family or a release target more or less in the lists of §12.3.
    let lists = |from: &str, to: &str| {
        assert_eq!(policy.matches(from).count(), 1, "{from:?}");
        uncovered_lists(&one_line_blocks(&policy.replace(from, to))).len()
    };
    let family = "\n- **EdDSA:**";
    let more = format!("\n- **HMAC:** none{family}");
    assert_eq!(lists(family, family), 0);
    assert_eq!(lists(family, "\n- "), 1);
    assert_eq!(lists(family, &more), 1);
    let target = "\n- `aarch64-linux-android`";
    assert_eq!(lists(target, "\n- "), 1);
    assert_eq!(lists(target, &format!("\n- `{}`{target}", TIMED[0])), 1);

    let again = format!("Registers are never zeroized.\n\n{policy}");
    assert_eq!(register_limits(&one_line_blocks(&again)).len(), 1);
}

/// The two bullets of `prd/hash-and-hmac.md` that are lists of rules.
const RULES: [&str; 2] = ["HMAC usage rules", "SHAKE usage rules"];

/// Every statement of `prd/hash-and-hmac.md` but the usage rules.
#[test]
fn policy_hash_statements() {
    let statements = hash_statements();
    let named: Vec<String> = prd_bullets(HASH_PRD).into_iter().map(|b| b.0).collect();
    assert_eq!(named.len(), 18, "{named:#?}");
    let named: Vec<String> = named
        .into_iter()
        .filter(|heading| !RULES.iter().any(|rules| heading.starts_with(rules)))
        .collect();
    assert_named_by(&statements, &named, 16);
    let Some(policy) = read_policy() else {
        skip_without_policy("policy_hash_statements");
        return;
    };
    assert_statements_hold(&policy, &statements);
}

/// Every usage rule of HMAC and of SHAKE.
#[test]
fn policy_hash_usage_rules() {
    let bullets = prd_bullets(HASH_PRD);
    let rules = [(hmac_rules(), 10), (shake_rules(), 5)];
    for (name, (statements, count)) in RULES.iter().zip(&rules) {
        let (_, body) = bullets
            .iter()
            .find(|(heading, _)| heading.starts_with(name))
            .expect("the bullet of the rules");
        assert_named_by(statements, &rules_of(body), *count);
    }
    let Some(policy) = read_policy() else {
        skip_without_policy("policy_hash_usage_rules");
        return;
    };
    let all: Vec<Statement> = rules.into_iter().flat_map(|(rules, _)| rules).collect();
    assert_statements_hold(&policy, &all);
}

/// The statement of the AES family's PRD on processor acceleration.
#[test]
fn policy_aes_acceleration_statement() {
    let statements = aes_statements();
    let bullets = prd_bullets("prd/aes.md");
    let named = |b: &&(String, String)| b.0.starts_with("Processor acceleration");
    assert_eq!(bullets.iter().filter(named).count(), 1);
    let Some(policy) = read_policy() else {
        skip_without_policy("policy_aes_acceleration_statement");
        return;
    };
    assert_statements_hold(&policy, &statements);
}

/// The statements of `prd/rsa.md` on signature verification, with a row of
/// §4.2 for each verification service.
#[test]
fn policy_rsa_verification_statements() {
    let statements = rsa_verification_statements();
    // The heading of a bullet here is part of its first sentence or ends one.
    let prd = read_source("prd/rsa.md");
    let bullets = policy_section(&prd, "## Security Policy").expect("the section");
    for Statement { name, .. } in &statements {
        let heading = format!("- **{name}");
        let named = bullets.lines().filter(|line| line.starts_with(&heading));
        assert_eq!(named.count(), 1, "{name}");
    }
    let Some(policy) = read_policy() else {
        skip_without_policy("policy_rsa_verification_statements");
        return;
    };
    assert_statements_hold(&policy, &statements);

    // The row or the paragraph of each statement removed, and a row more.
    let policy = one_line_blocks(&policy);
    for statement in &statements {
        for passage in &statement.passages {
            let own = section(&policy, passage.section);
            let holds = |line: &&str| lacks(line, &passage.clauses).is_empty();
            let block = own.lines().find(holds).expect("the block of the passage");
            let without = policy.replacen(&format!("{block}\n"), "", 1);
            assert!(without.len() < policy.len(), "{block}");
            assert!(!faults(&without, statement).is_empty(), "{block}");
        }
    }
    let row = section(&policy, "4.2")
        .lines()
        .find(|line| line.starts_with("| rsa-2048 pss verify"))
        .expect("a row of RSA verification");
    let other = row.replace("rsa-2048", "rsa-1024");
    let more = policy.replacen(row, &format!("{row}\n{other}"), 1);
    assert_eq!(rsa_verification_rows(&policy).len(), 0);
    assert_eq!(rsa_verification_rows(&more).len(), 1);
}

/// The documents that state totals of the AES self-tests.
#[derive(Clone)]
struct TotalsStated {
    /// `crates/oxicrypt-aes/src/lib.rs`.
    header: String,
    /// `docs/llm-api-manifest/llm-api.yaml`.
    manifest: String,
    policy: Option<String>,
}

/// The self-tests of one mode that must pass and those that must be
/// rejected, at 128, 192 and 256 bits of key.
type BySize = [[usize; 2]; 3];

/// The self-tests called `names`, by the mode the table of the crate header
/// has a row for.
fn self_tests_by_mode(names: &[&str]) -> BTreeMap<String, BySize> {
    let mut modes: BTreeMap<String, BySize> = BTreeMap::new();
    for name in names {
        let (before, rest) = name.split_once("AES-").expect("a self-test of AES");
        let (size, rest) = rest.split_at(3);
        let size = ["128", "192", "256"].iter().position(|s| *s == size);
        let mode = if before == "XTS-" {
            "XTS".to_owned()
        } else if let Some((mode, _)) = rest.split_once(" record KAT") {
            format!("{} record", mode[1..].replacen(' ', ", ", 1))
        } else {
            rest[1..].split(' ').next().expect("a mode").to_owned()
        };
        let counts = &mut modes.entry(mode).or_default()[size.expect("a key size")];
        counts[usize::from(name.contains("rejected"))] += 1;
    }
    modes
}

/// A cell of that table: a count, a count and "`n` negative", or a dash.
fn counts_of_cell(cell: &str) -> Option<[usize; 2]> {
    if cell == "-" {
        return Some([0, 0]);
    }
    let (positive, negative) = match cell.split_once(" + ") {
        Some((positive, negative)) => (positive, negative.strip_suffix(" negative")?),
        None => (cell, "0"),
    };
    Some([positive.parse().ok()?, negative.parse().ok()?])
}

/// Each row of the table in `header` that differs from `modes`, and each
/// mode without a row.
fn table_faults(header: &[&str], modes: &BTreeMap<String, BySize>) -> Vec<String> {
    let table: Vec<&str> = header
        .iter()
        .skip_while(|line| **line != "| Mode | AES-128 | AES-192 | AES-256 | Entries |")
        .skip(2)
        .take_while(|line| line.starts_with('|'))
        .copied()
        .collect();
    let mut missing = modes.clone();
    let mut out = Vec::new();
    for row in table_rows(&table.join("\n")) {
        let given = missing.remove(&row[0]).map(|sizes| {
            let entries = sizes.iter().flatten().sum::<usize>();
            let mut cells = sizes.map(Some).to_vec();
            cells.push(Some([entries, 0]));
            cells
        });
        let stated: Vec<_> = row[1..].iter().map(|cell| counts_of_cell(cell)).collect();
        if given.as_ref() != Some(&stated) {
            out.push(format!("{row:?}, the names of the entries give {given:?}"));
        }
    }
    out.extend(missing.keys().map(|mode| format!("no row {mode:?}")));
    out
}

/// The TLS version and the cipher of each self-test of a TLS record, as the
/// manifest writes them.
fn record_ciphers(names: &[&str]) -> Vec<String> {
    let records = names.iter().filter(|name| name.contains(" record KAT"));
    records
        .map(|name| {
            let (cipher, rest) = name.split_once(" TLS ").expect("a TLS version");
            let (version, _) = rest.split_once(' ').expect("a TLS version");
            format!("TLS {version} under {cipher}")
        })
        .collect()
}

/// What `stated` says of the AES algorithm self-tests and their `names` do
/// not bear out, after the name of its document. It reads:
///
/// - in the crate header, the two totals, every row of the table, and the
///   counts in words of the XTS, TLS record, AES-256 KW and negative entries;
/// - in the manifest entry, every count, and the cipher of each TLS version;
/// - in §10.1 of the policy, the entries, the positive and the negative ones,
///   the rejected-tag cases, and the sums over the crates.
fn total_faults(names: &[&str], stated: &TotalsStated) -> Vec<String> {
    let count = |words: &[&str]| {
        let holds_all = |name: &&&str| words.iter().all(|word| name.contains(word));
        names.iter().filter(holds_all).count()
    };
    let total = names.len();
    let negative = count(&["rejected"]);
    let positive = total - negative;
    let modes = self_tests_by_mode(names);
    let known_answers = |mode: &str| {
        let sizes = modes.get(mode).copied().unwrap_or_default();
        COUNTS[sizes.iter().map(|size| size[0]).sum::<usize>()]
    };
    let mut out = Vec::new();
    let mut require = |document: &str, text: &str, words: &str| {
        if !text.contains(words) {
            out.push(format!("{document}: no {words:?}"));
        }
    };

    let header: Vec<&str> = stated
        .header
        .lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .map(str::trim)
        .collect();
    let counts = format!("{positive} positive and {negative} negative");
    let prose = header.join(" ");
    for words in [
        format!("this table, {counts}"),
        format!("Of the {} XTS entries one", known_answers("XTS")),
        format!(
            "Of the {} entries of each TLS version one",
            known_answers("GCM, TLS 1.3 record")
        ),
        format!(
            "Of the {} entries of each TLS version one",
            known_answers("GCM, TLS 1.2 record")
        ),
        format!(
            "The KW entries at AES-256 are {} RFC 3394 vectors and {} inverse-cipher vector,",
            COUNTS[count(&["AES-256-KW KAT (RFC 3394"])],
            COUNTS[count(&["AES-256-KW inverse-cipher"])]
        ),
        format!("The {} negative entries pass", COUNTS[negative]),
    ] {
        require("lib.rs", &prose, &words);
    }

    let entry = stated
        .manifest
        .split("\n  - name: ")
        .find(|entry| entry.starts_with("KATS\n    module: oxicrypt-aes\n"))
        .unwrap_or_default();
    let value = format!("value: \"{total} algorithm self-tests, then one entry per entry");
    require("llm-api.yaml", entry, &value);
    let both_directions = ["ECB", "CBC", "CTR", "GCM", "CCM"]
        .map(|mode| format!("{} {mode}", known_answers(mode)))
        .join(", ");
    for words in [
        format!(
            "this crate, {positive} known-answer tests ({both_directions}, {} KW and {} KWP, \
             each in both directions",
            known_answers("KW"),
            known_answers("KWP")
        ),
        format!(
            "{} XTS-AES-256 encryption and {} decryption",
            COUNTS[count(&["XTS-AES-256", ", encrypt,"])],
            COUNTS[count(&["XTS-AES-256", ", decrypt,"])]
        ),
        format!(") and {} rejection tests (", COUNTS[negative]),
    ] {
        require("llm-api.yaml", entry, &words);
    }
    for words in record_ciphers(names) {
        require("llm-api.yaml", entry, &words);
    }
    let table = table_faults(&header, &modes);
    out.extend(
        table
            .iter()
            .map(|fault| format!("lib.rs, the table: {fault}")),
    );

    if let Some(policy) = &stated.policy {
        let (mut passages, never) = self_test_totals();
        passages.push(p(
            "10.1",
            format!(
                "{} rejected-tag cases + `oxicrypt_aes::KATS` + {total} entries, {counts}",
                COUNTS[negative]
            ),
        ));
        let totals = Statement {
            never,
            ..statement("Totals of the self-tests", passages)
        };
        let found = faults(&one_line_blocks(policy), &totals);
        out.extend(found.iter().map(|fault| format!("the policy: {fault}")));
    }
    out
}

/// Words and table rows of the crate header, each with a wrong form.
const HEADER_CHANGES: [(&str, &str); 8] = [
    ("Of the two XTS entries", "Of the one XTS entries"),
    ("Of the two entries of each", "Of the one entries of each"),
    ("at AES-256 are three", "at AES-256 are two"),
    ("The three negative entries", "The two negative entries"),
    ("| CTR | 1 | 1 | 2 | 4 |", "| CTR | 1 | 2 | 1 | 4 |"),
    (
        "| 1 | 1 | 2 + 1 negative | 5 |\n//! | KW ",
        "| 1 | 1 | 3 | 4 |\n//! | KW ",
    ),
    ("1.3 record | 2 | - | 0 |", "1.3 record | 0 | - | 2 |"),
    ("1.2 record | 0 | - | 2 |", "1.2 record | 2 | - | 0 |"),
];

/// Words of the manifest entry, each with a wrong form.
const MANIFEST_CHANGES: [(&str, &str); 12] = [
    ("tests (three ECB, three CBC", "tests (two ECB, three CBC"),
    ("three CBC, four CTR", "two CBC, four CTR"),
    ("four CTR, four GCM", "three CTR, four GCM"),
    ("four GCM, four CCM", "three GCM, four CCM"),
    ("four CCM, seven KW", "three CCM, seven KW"),
    ("seven KW and three KWP", "six KW and three KWP"),
    ("KW and three KWP", "KW and two KWP"),
    ("one XTS-AES-256 encryption", "two XTS-AES-256 encryption"),
    (
        "encryption and one decryption",
        "encryption and two decryption",
    ),
    ("three rejection tests", "two rejection tests"),
    ("TLS 1.3 under AES-128-GCM", "TLS 1.3 under AES-256-GCM"),
    ("TLS 1.2 under AES-256-GCM", "TLS 1.2 under AES-128-GCM"),
];

/// The constant of the AES group and what [`total_faults`] reads in the crate
/// header, the manifest entry and §10.1 of the policy agree with the list.
#[test]
fn self_test_totals_agree() {
    let total = number(
        &read_source("crates/oxicrypt-aes/src/kat.rs"),
        "ALGORITHM_SELF_TESTS",
    );
    assert_eq!(
        oxicrypt_aes::KATS.len(),
        total + oxicrypt_aes::IMPLEMENTATIONS.len(),
        "`ALGORITHM_SELF_TESTS` is not the count of the list"
    );
    let entries = &oxicrypt_aes::KATS[..total];
    let names: Vec<&str> = entries.iter().map(|entry| entry.name).collect();
    // The manifest and the crate header give each version one of each.
    for record in ["TLS 1.3 record KAT", "TLS 1.2 record KAT"] {
        for direction in [", seal)", ", open)"] {
            let is_it = |name: &&&str| name.contains(record) && name.ends_with(direction);
            assert_eq!(names.iter().filter(is_it).count(), 1, "{record}{direction}");
        }
    }
    let stated = TotalsStated {
        header: read_source("crates/oxicrypt-aes/src/lib.rs"),
        manifest: read_source("docs/llm-api-manifest/llm-api.yaml"),
        policy: read_policy(),
    };
    let found = total_faults(&names, &stated);
    assert!(found.is_empty(), "{}", found.join("\n"));

    // Each count one less, and each key size changed, in one document is
    // found there and nowhere else.
    let assert_named = |document: &str, changed: &TotalsStated| {
        let found = total_faults(&names, changed);
        assert!(!found.is_empty(), "{document}: a changed count passes");
        assert!(found.iter().all(|f| f.starts_with(document)), "{found:#?}");
    };
    // The policy, slow to read, is left out where it is not what changes.
    let without_policy = TotalsStated {
        policy: None,
        ..stated.clone()
    };
    for (from, to) in HEADER_CHANGES {
        let mut changed = without_policy.clone();
        changed.header = with_changed(&changed.header, from, to);
        assert_named("lib.rs", &changed);
    }
    for (from, to) in MANIFEST_CHANGES {
        let mut changed = without_policy.clone();
        changed.manifest = with_changed(&changed.manifest, from, to);
        assert_named("llm-api.yaml", &changed);
    }
    for (before, after) in [
        ("self-tests of this table, ", " positive"),
        ("| XTS | 0 | - | 2 | ", " |"),
    ] {
        let mut changed = stated.clone();
        changed.header = with_one_less(&changed.header, before, after);
        assert_named("lib.rs", &changed);
    }
    let aes = "module: oxicrypt-aes\n    type: \"&[KatEntry]\"\n    value: \"";
    for (before, after) in [
        (aes, " algorithm self-tests"),
        ("for this crate, ", " known-answer tests (three ECB"),
    ] {
        let mut changed = stated.clone();
        changed.manifest = with_one_less(&changed.manifest, before, after);
        assert_named("llm-api.yaml", &changed);
    }
    let Some(policy) = &stated.policy else {
        skip_without_policy("self_test_totals_agree");
        return;
    };
    for (before, after) in [
        ("`oxicrypt_aes::KATS` (", " entries, "),
        (" entries, ", " positive and "),
        ("algorithm slices above: ", " algorithm self-tests"),
        ("`oxicrypt_ml_kem`: ", " algorithm self-tests"),
        ("on-demand test (§10.3): ", ", plus one"),
        ("likewise run ", " power-up self-tests each"),
        ("self-tests each, the ", " algorithm self-tests"),
    ] {
        let mut changed = stated.clone();
        changed.policy = Some(with_one_less(policy, before, after));
        assert_named("the policy", &changed);
    }
    let mut changed = stated.clone();
    let (from, to) = ("three rejected-tag cases", "two rejected-tag cases");
    changed.policy = Some(with_changed(policy, from, to));
    assert_named("the policy", &changed);
}

/// `text` with its one `from` made `to`.
fn with_changed(text: &str, from: &str, to: &str) -> String {
    assert_eq!(text.matches(from).count(), 1, "{from:?}");
    text.replace(from, to)
}

/// `text` with the one number that stands between `before` and `after` made
/// one less.
fn with_one_less(text: &str, before: &str, after: &str) -> String {
    let numbers: Vec<(Range<usize>, usize)> = text
        .match_indices(before)
        .filter_map(|(at, _)| {
            let start = at + before.len();
            let rest = &text[start..];
            let digits = rest.find(|c: char| !c.is_ascii_digit())?;
            let number = rest[..digits].parse().ok()?;
            let stands = rest[digits..].starts_with(after);
            stands.then_some((start..start + digits, number))
        })
        .collect();
    let [(at, number)] = numbers.as_slice() else {
        panic!("{} numbers between {before:?} and {after:?}", numbers.len());
    };
    let mut changed = text.to_owned();
    changed.replace_range(at.clone(), &(number - 1).to_string());
    changed
}

/// The matching of words, sentences and blocks, on a text of its own.
#[test]
fn words_are_found_in_order_and_whole() {
    for (text, words, found) in [
        ("from 0 to 9", "0 to 9", true),
        ("from 10 to 9", "0 to 9", false),
        ("from 5,0 to 9", "0 to 9", false),
        ("at least 320", "at least 32", false),
        ("at least 32,5", "at least 32", false),
        ("at least 32, or 5", "at least 32", true),
        ("a sha-512/224 b", "sha-512", false),
        ("the offer", "off", false),
        ("the offer", "off*", true),
    ] {
        assert_eq!(find(text, words).is_some(), found, "{text:?} {words:?}");
    }

    let text = one_line_blocks(
        "## 1. One\n\nThe red\nfox runs. The **dog.** Sleeps.\n\n1. a cat\n2. a hen\n* a cow\n\
         ```text\n# one\n| two\n```\n| a | b |\n",
    );
    let count = |spec: &str| passage_faults(&text, &p("", spec)).len();
    assert_eq!(count("red + fox / sleeps"), 0);
    assert_eq!(count("fox + red"), 1);
    assert_eq!(count("runs + dog"), 1);
    assert_eq!(count("cat / hen"), 1);
    assert_eq!(count("hen / cow"), 1);
    assert_eq!(count("one + two"), 0);
    assert_eq!(count("a"), 1, "more than one block");
    assert!(section(&text, "1").contains("sleeps"));
    let absent = section(&text, "2");
    assert_eq!(passage_faults(absent, &p("2", "red")).len(), 1);

    assert_eq!(
        rules_of("One; the second (IG C.L; x). SP 800-133 is third (y)."),
        ["One", "the second", "SP 800-133 is third"]
    );
}

/// Where a sentence ends and where a numbered item begins.
#[test]
fn sentences_and_items_are_split_where_they_end() {
    for (text, one) in [
        ("Red e.g. Blue", true),
        ("Red i.e. Blue", true),
        ("Red (resp. `x` blue)", true),
        ("Red cf. [1] blue", true),
        ("The red `x. Y` blue", true),
        ("Red 1. blue", true),
        ("Red of level\n3. blue", true),
        ("Red. Blue", false),
        ("Red.  Blue", false),
        ("Red. (Blue)", false),
        ("Red. [1] Blue", false),
        ("Red `x`. `y` blue", false),
        ("(Red.) Blue", false),
        ("**Red.** Blue", false),
        ("| Red. Blue |", false),
        ("1. Red\n2. Blue", false),
    ] {
        let blocks = one_line_blocks(text);
        let missing = passage_faults(&blocks, &p("", "red + blue"));
        assert_eq!(missing.is_empty(), one, "{text:?}");
    }
}

/// The two rules that are no list of words, and the reading of tables, on
/// texts of their own.
#[test]
fn claims_registers_and_tables_are_read_whole() {
    let claims = |processor: &str, claim: &str| {
        let text = format!(
            "### 1.4 Rows\n\n| System | Processor | PAA |\n|---|---|---|\n\
             | s | {processor} | {claim} |\n"
        );
        unfounded_claims(&one_line_blocks(&text)).len()
    };
    assert_eq!(claims("", NO_CLAIM), 0);
    assert_eq!(claims("Ryzen 1, Zen 9", "SHA Extensions"), 0);
    for (processor, claim) in [
        ("Ryzen 1", "SHA Extensions"),
        ("Zen 9", "SHA Extensions"),
        ("Xeon, Zen 9", "SHA Extensions"),
        ("", "SHA Extensions"),
        ("Ryzen 1, Zen 9", "AVX2"),
        ("Ryzen 1, Zen 9", "SHA Extensions, AVX2"),
        ("Ryzen 1, Zen 9", ""),
    ] {
        assert_eq!(claims(processor, claim), 1, "{processor:?} {claim:?}");
    }
    assert_eq!(unfounded_claims("").len(), 1);

    let limits = |text: &str| register_limits(&one_line_blocks(text)).len();
    let limit = "Processor registers are not cleared.";
    assert_eq!(limits(limit), 0);
    assert_eq!(limits(""), 1);
    assert_eq!(limits(&format!("{limit} {limit}")), 1);
    assert_eq!(limits(&format!("{limit}\n\nAll registers are wiped.")), 1);
    assert_eq!(limits(&format!("{limit}\n\nThe register A is wiped.")), 0);
    assert_eq!(limits(&format!("{limit}\n\n## Appendix B\n{limit}")), 0);

    let table = Table {
        section: "1",
        keys: 1,
        rows: vec![
            vec!["a".to_owned(), "x + y".to_owned()],
            vec!["a".to_owned(), "x".to_owned()],
        ],
    };
    let faults = |rows: &str| {
        let text = one_line_blocks(&format!("## 1. T\n\n| K | V |\n|---|---|\n{rows}"));
        table.faults(&text).len()
    };
    assert_eq!(faults("| A | x, y |\n| A | The same |\n"), 0);
    assert_eq!(faults("| A | y, x |\n| A | x |\n"), 1);
    assert_eq!(faults("| A | x, y |\n| B | The same |\n"), 2);
    assert_eq!(faults("| A | x, y |\n"), 1);
}

/// The controls change the text that matched, not an earlier text like it,
/// and hold for a table of one row.
#[test]
fn controls_change_what_matched() {
    assert_words_count(&one_line_blocks("Turkey\n\nKey"), &p("", "key"));
    let table = Table {
        section: "",
        keys: 1,
        rows: vec![vec!["a".to_owned(), "x + y".to_owned()]],
    };
    let rows = "| K | V |\n|---|---|\n| A | x, y |";
    assert_cells_count(
        &one_line_blocks(&format!("```\n{rows}\n```\n\n{rows}")),
        &table,
    );
}

/// The readers of the code take no comment for code and no part for the
/// whole.
#[test]
fn values_are_read_from_code_alone() {
    let code = production_code("// const N: usize = 1;\nconst N: usize = 2_0;\n");
    assert_eq!(number(&code, "N"), 20);

    let features = |attribute: &str| {
        let src = format!("{attribute} fn f() {{}}");
        target_features(&production_code(&src), &src)
    };
    let one = features("#[target_feature(enable = \"a,b\")]");
    assert_eq!(one, ["a", "b"]);
    let two = features("#[target_feature(enable = \"a\", enable = \"b\")]");
    assert_eq!(two, one);
    let split = features("#[target_feature(enable = \"a\")]\n#[target_feature(\nenable = \"b\")]");
    assert_eq!(split, one);

    let entry = "KatEntry { name: \"n\", run: f }";
    let list = |elements: &str| {
        listed_self_tests(&format!("pub const KATS: &[KatEntry] = &[{elements}];"))
    };
    let two = vec!["n".to_owned(); 2];
    assert_eq!(list(&format!("{entry}, {entry}")), Ok(two));
    // Two lists in one crate, each read as its own.
    for (krate, algorithm) in [("oxicrypt_ecdsa", "ECDSA-"), ("oxicrypt_ecdh", "ECDH-")] {
        let names = self_tests(krate);
        assert!(!names.is_empty() && names.iter().all(|n| n.starts_with(algorithm)));
    }
    // `oxicrypt-ecdh` has no list of its own that the first would hide.
    assert!(!read_source("crates/oxicrypt-ecdh/src/lib.rs").contains("const KATS"));
    assert!(list(&format!("{entry}, EXTRA")).is_err());
    for name in [
        "/* \"n\" */ N",
        "/* \"n\" */ \"m\"",
        "concat!(\"n\", \"m\")",
    ] {
        let read = list(&entry.replace("\"n\"", name));
        assert_eq!(read, Ok(vec![String::new()]), "{name}");
    }

    let range = |increment: u32| format!(r#"{{"min": 8, "max": 80, "increment": {increment}}}"#);
    let ends = |domain: String| {
        let capability = json::parse(&format!(r#"{{"len": [{domain}]}}"#)).expect("JSON");
        std::panic::catch_unwind(|| registered(&capability, "len")).ok()
    };
    assert_eq!(ends(range(8)), Some((1, 10)));
    assert_eq!(ends(range(16)), None);
    assert_eq!(ends(format!("{}, {}", range(8), range(8))), None);

    let isa = "- **L:** A.B Name (2020-01-02), A.C Name, 1.2.A (2021-03-04), 1.2.B, 1.2.C \
               (2021-03-04)\n\nA.E (2022-05-06)";
    assert_eq!(section_date(isa, "L", "A.B"), "A.B (January 2, 2020)");
    assert_eq!(section_date(isa, "L", "1.2.A"), "1.2.A (March 4, 2021)");
    for id in ["A.C", "1.2.B,", "A.E"] {
        assert!(std::panic::catch_unwind(|| section_date(isa, "L", id)).is_err());
    }
}
