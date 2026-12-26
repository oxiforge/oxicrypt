//! The comparisons of byte strings in the crates inside the cryptographic
//! boundary, against "One comparison in the module" of `prd/module.md`: each
//! is `oxicrypt_module::ct_eq` or stands in the table of [`table`].
//!
//! The scan reads source text and does not know types. It reports a
//! comparison unless the text shows that an operand is a single value: a
//! literal, a length, the result of arithmetic, a variant of an enumeration,
//! a cast to a scalar type, a call of a function that returns one, or a name
//! that every declaration in reach gives one. A scalar type is here one other
//! than `u8`. A name bound without a type is not shown to be a single value.
//! What is not a comparison of byte strings and is reported all the same
//! stands in the table too.
//!
//! These forms it does not see:
//!
//! - an order: `<`, `<=`, `>`, `>=`, a sort, a search in a sorted list;
//! - a pattern: a `match`, `matches!` or `if let` on bytes;
//! - a difference that is not an exclusive-or, such as a subtraction, and
//!   one written into a buffer that is folded or tested afterwards;
//! - bytes made into another number first: `a[i] as u32 == b[i] as u32`,
//!   arithmetic on them, or a function that reads them and returns a number;
//! - a byte compared with a literal;
//! - a comparison made by code of another crate that is called by a name of
//!   its own, or written by a macro from another crate.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

#[path = "byte_comparisons_table.rs"]
mod table;

use super::hash_sources::{changed, collapsed, production_code, workspace_sources};
use super::slh_dsa_buffers::{
    blank_comments_and_literals, functions, ident_at, keyword_at, matching_close, split_top_level,
};
use super::validated_configuration::Definition;
use super::{BTreeMap, BTreeSet, repo_root};
use table::TABLE;

/// The file and the name of the module's one comparison of byte strings.
const THE_COMPARISON: (&str, &str) = ("crates/oxicrypt-module/src/lib.rs", "ct_eq");

/// What a comparison of the table is.
enum Kind {
    /// It tests several conditions in one pass and is no equality of two
    /// strings. The document of its family has reviewed it and keeps it.
    Reviewed { document: &'static str },
    /// It compares numbers: field elements, scalars, big integers, or single
    /// samples and time differences.
    Number,
    /// Both operands are public, or hold no bytes at all.
    Public,
    /// It compares bytes that depend on a secret, or that are not shown to be
    /// public, with code of its own. `document` moves it to the module's
    /// comparison; `None` when that document is not yet written.
    NotMoved {
        family: &'static str,
        document: Option<&'static str>,
    },
}

/// The comparisons of one function.
struct Entry {
    file: &'static str,
    /// `<item>` for code outside a function. Functions of one name in one
    /// file share an entry.
    function: &'static str,
    /// Each comparison as the code writes it, as often as it stands there.
    compared: &'static [&'static str],
    kind: Kind,
    /// Where the operands come from.
    reason: &'static str,
}

/// The families that have a comparison the module's one has not replaced.
pub(super) fn families_not_moved() -> BTreeSet<&'static str> {
    TABLE
        .iter()
        .filter_map(|entry| match entry.kind {
            Kind::NotMoved { family, .. } => Some(family),
            _ => None,
        })
        .collect()
}

// ----- the code read -----

/// Sources by their path from the root.
pub(super) type Files = BTreeMap<String, String>;

/// The code of `src` with comments, literals, tests and proofs blanked, every
/// byte offset kept.
fn shipped_code(src: &str) -> String {
    production_code(&src.replace("cfg(kani)", "cfg(test)"))
}

/// A module that a file declares without a body.
struct Module {
    /// Where its code can stand: the file its `path` attribute names, or the
    /// two that its name allows.
    files: Vec<String>,
    /// The directory of its own modules, with a final `/`, when its name
    /// gives it.
    dir: Option<String>,
    /// Whether it is no test and no proof.
    shipped: bool,
}

impl Module {
    fn holds(&self, file: &str) -> bool {
        self.files.iter().any(|own| own == file)
            || self.dir.as_ref().is_some_and(|dir| file.starts_with(dir))
    }
}

/// `path` with each `..` applied.
fn resolved(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            ".." => drop(out.pop()),
            "." | "" => {}
            _ => out.push(part),
        }
    }
    out.join("/")
}

/// The modules that `src`, the text of `file`, declares without a body.
fn modules(file: &str, src: &str) -> Vec<Module> {
    let all = blank_comments_and_literals(src);
    let shipped = shipped_code(src);
    let (dir, name) = file.rsplit_once('/').expect("a file in a directory");
    let stem = name.trim_end_matches(".rs");
    let own = if ["lib", "main", "mod"].contains(&stem) {
        dir.to_owned()
    } else {
        format!("{dir}/{stem}")
    };
    let declared: Vec<(usize, &str, usize)> = all
        .match_indices("mod ")
        .filter(|(at, _)| keyword_at(&all, *at, "mod"))
        .map(|(at, word)| (at, ident_at(&all, at + word.len())))
        .map(|(at, name)| (at, name, at + "mod ".len() + name.len()))
        .collect();
    let mut out = Vec::new();
    for (at, name, end) in &declared {
        if !all[*end..].starts_with(';') {
            continue;
        }
        let around: Vec<&str> = declared
            .iter()
            .filter(|(start, _, open)| {
                start < at
                    && all[*open..].starts_with(" {")
                    && matching_close(&all, open + 1).is_some_and(|close| close > *at)
            })
            .map(|(_, name, _)| *name)
            .collect();
        let head = all[..*at].rfind([';', '{', '}']).map_or(0, |p| p + 1);
        let named = all[head..*at]
            .find("path = ")
            .and_then(|p| src[head + p..*at].split('"').nth(1));
        let parent = if named.is_some() && around.is_empty() {
            dir.to_owned()
        } else {
            resolved(&format!("{own}/{}", around.join("/")))
        };
        let (files, dir) = named.map_or_else(
            || {
                let path = format!("{parent}/{name}");
                let files = vec![format!("{path}.rs"), format!("{path}/mod.rs")];
                (files, Some(format!("{path}/")))
            },
            |named| (vec![resolved(&format!("{parent}/{named}"))], None),
        );
        out.push(Module {
            files,
            dir,
            shipped: !shipped[*at..*end].trim().is_empty(),
        });
    }
    out
}

/// The sources of `files` that are code of `crates`. Fails on a file that is
/// declared both as a test or proof and as shipped code.
pub(super) fn shipped_files<'a>(files: &'a Files, crates: &[&str]) -> BTreeMap<&'a str, &'a str> {
    let inside = files
        .iter()
        .filter(|(file, _)| {
            crates
                .iter()
                .any(|name| file.starts_with(&format!("crates/{name}/src/")))
        })
        .map(|(file, src)| (file.as_str(), src.as_str()))
        .collect();
    shipped_sources(inside)
}

/// Those of `inside`, the sources of one package or more, that are neither a
/// test nor a proof. Fails as [`shipped_files`] does.
pub(super) fn shipped_sources<'a>(
    inside: BTreeMap<&'a str, &'a str>,
) -> BTreeMap<&'a str, &'a str> {
    let declared: Vec<(&str, Module)> = inside
        .iter()
        .flat_map(|(file, src)| modules(file, src).into_iter().map(|module| (*file, module)))
        .collect();
    let is_test = |file: &str| {
        declared
            .iter()
            .any(|(_, module)| !module.shipped && module.holds(file))
    };
    for (by, module) in &declared {
        for file in &module.files {
            let both = module.shipped && !is_test(by) && is_test(file);
            assert!(
                !both || !inside.contains_key(file.as_str()),
                "{file} is a test module and also shipped code, by {by}"
            );
        }
    }
    inside
        .into_iter()
        .filter(|(file, _)| !is_test(file))
        .collect()
}

// ----- what an operand is -----

/// The types of which a value is no byte string. `u8` is not here: byte by
/// byte is how a string is compared.
const SCALARS: [&str; 18] = [
    "bool",
    "char",
    "i8",
    "i16",
    "i32",
    "i64",
    "i128",
    "isize",
    "u16",
    "u32",
    "u64",
    "u128",
    "usize",
    "AtomicBool",
    "AtomicU8",
    "AtomicU32",
    "AtomicU64",
    "AtomicUsize",
];

/// The methods whose result is a number: a length, a count of bits or
/// elements, and the value of an atomic.
const COUNTS: [&str; 6] = [
    "len",
    "count",
    "load",
    "leading_zeros",
    "trailing_zeros",
    "count_ones",
];

/// The keywords that open an expression with a block.
const BLOCKS: [&str; 5] = ["unsafe", "if", "match", "loop", "const"];

fn is_scalar_type(ty: &str) -> bool {
    SCALARS.contains(&ty.trim().trim_start_matches('&').trim())
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// The names declared in a text, each with whether every declaration of it is
/// of a type of [`SCALARS`].
#[derive(Default)]
struct Declared {
    /// Constants, fields, parameters and bindings with a type.
    values: BTreeMap<String, bool>,
    /// Functions, by the type they return.
    results: BTreeMap<String, bool>,
}

impl Declared {
    fn in_all<'a>(texts: impl IntoIterator<Item = &'a str>) -> Self {
        let mut out = Self::default();
        let add = |names: &mut BTreeMap<String, bool>, name: &str, ty: &str| {
            let scalar = is_scalar_type(ty);
            names
                .entry(name.to_owned())
                .and_modify(|all| *all &= scalar)
                .or_insert(scalar);
        };
        for text in texts {
            for (at, colon) in text.match_indices(": ") {
                let name = text[..at].rsplit(|c| !is_word(c)).next().unwrap_or("");
                if !name.is_empty() {
                    let rest = &text[at + colon.len()..];
                    let end = rest.find([',', ')', ';', '=', '{', '}', '|', '>', '\n']);
                    add(&mut out.values, name, &rest[..end.unwrap_or(rest.len())]);
                }
            }
            for (name, returns, ..) in functions(text) {
                add(&mut out.results, &name, &returns);
            }
        }
        out
    }
}

/// The names that `code`, a function, binds without a type: by `let` or
/// `for`, as a parameter of a closure, or in an arm of a `match`.
fn bound_without_type(code: &str) -> BTreeSet<&str> {
    let mut patterns = Vec::new();
    for (word, ends) in [("let ", [" = ", ";"]), ("for ", [" in ", "{"])] {
        for (at, _) in code.match_indices(word) {
            let rest = &code[at + word.len()..];
            let end = ends.iter().filter_map(|end| rest.find(end)).min();
            if keyword_at(code, at, word.trim_end()) {
                patterns.push(&rest[..end.unwrap_or(0)]);
            }
        }
    }
    for (at, _) in code.match_indices('|') {
        let rest = &code[at + 1..];
        // The bar that opens the parameters stands before their first one.
        if rest.starts_with(|c: char| is_word(c) || "&(".contains(c)) {
            patterns.push(&rest[..rest.find('|').unwrap_or(0)]);
        }
    }
    for (at, _) in code.match_indices(" => ") {
        let start = code[..at].rfind(['{', '}', ';', '\n']);
        patterns.push(&code[start.map_or(0, |p| p + 1)..at]);
    }
    let mut out = BTreeSet::new();
    for pattern in patterns {
        for part in pattern.split([',', '(', ')', '|', '{', '}', '[', ']']) {
            let name = part
                .trim()
                .trim_start_matches(['&', ' '])
                .trim_start_matches("mut ");
            if !name.is_empty() && name.chars().all(is_word) {
                out.insert(name);
            }
        }
    }
    out
}

/// Whether the words of `text` that are not inside brackets hold one of the
/// binary operators whose result is a number.
fn is_arithmetic(text: &str) -> bool {
    let mut depth = 0usize;
    let mut words = Vec::new();
    for word in text.split(' ') {
        if depth == 0 {
            words.push(word);
        }
        for c in word.chars() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    let operators = ["+", "-", "*", "/", "%", "&", "|", "<<", ">>", "<", ">"];
    words.iter().any(|word| operators.contains(word))
}

/// Whether `operand` is shown to be a single value. `local` is what its
/// function declares and `all` what the scanned files do.
fn is_single(operand: &str, local: &Declared, all: &Declared) -> bool {
    let text = collapsed(operand);
    let text = text.trim_start_matches(['*', '&', '!', '-']).trim();
    let literal = |c: char| c.is_ascii_digit() || c == '\'' || c == '"';
    // An operand ends at a brace, so a block leaves it empty or leaves a
    // keyword and what follows it.
    if text.is_empty() || BLOCKS.iter().any(|word| keyword_at(text, 0, word)) {
        return false;
    }
    if text.starts_with(literal) || text.starts_with("b'") {
        return true;
    }
    for wrapper in ["Some(", "Ok(", "Err(", "("] {
        let open = wrapper.len() - 1;
        if text.starts_with(wrapper) && matching_close(text, open) == Some(text.len() - 1) {
            let inner = &text[open + 1..text.len() - 1];
            return split_top_level(inner)
                .iter()
                .all(|part| is_single(part, local, all));
        }
    }
    if ["None", "true", "false"].contains(&text) || is_arithmetic(text) {
        return true;
    }
    if let Some((_, ty)) = text.rsplit_once(" as ") {
        return is_scalar_type(ty);
    }
    let call = text
        .strip_suffix(')')
        .and_then(|_| {
            text.match_indices('(')
                .find(|(open, _)| matching_close(text, *open) == Some(text.len() - 1))
        })
        .map(|(open, _)| open);
    let path = &text[..call.unwrap_or(text.len())];
    let name = path.rsplit(|c| !is_word(c)).next().unwrap_or("");
    if call.is_some() {
        return COUNTS.contains(&name) || all.results.get(name) == Some(&true);
    }
    // A path to a name in camel case is a variant: a constant is in capitals.
    if path.contains("::")
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.contains(|c: char| c.is_ascii_lowercase())
    {
        return true;
    }
    if path == name
        && let Some(single) = local.values.get(name)
    {
        return *single;
    }
    // Any other name of a value that stands alone is bound without a type.
    if path == name && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
        return false;
    }
    all.values.get(name) == Some(&true)
}

// ----- the comparisons -----

/// Parts of the name of a function that compares byte strings.
const NAMES: [&str; 5] = ["ct_eq", "eq8", "bytes_eq", "bytes_equal", "difference"];

/// The methods that compare a value with another, or with its elements.
const METHODS: [&str; 13] = [
    "eq",
    "ne",
    "eq_by",
    "eq_ignore_ascii_case",
    "cmp",
    "cmp_by",
    "partial_cmp",
    "partial_cmp_by",
    "starts_with",
    "ends_with",
    "strip_prefix",
    "strip_suffix",
    "contains",
];

/// A comparison: the function it stands in and the text of it.
type Site = (String, String);

/// The keywords an expression can follow.
const KEYWORDS: [&str; 8] = [
    "if", "while", "return", "match", "in", "else", "let", "break",
];

/// Where the expression that ends at `at` in `code` starts.
fn operand_start(code: &str, at: usize) -> usize {
    let b = code.as_bytes();
    let (mut depth, mut i) = (0usize, at);
    while i > 0 {
        let introduced = KEYWORDS.iter().any(|word| {
            b[..i].ends_with(word.as_bytes()) && keyword_at(code, i - word.len(), word)
        });
        if depth == 0 && introduced {
            break;
        }
        let c = b[i - 1];
        let before = i.checked_sub(2).map_or(b' ', |p| b[p]);
        match c {
            b')' | b']' => depth += 1,
            b'(' | b'[' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            b'(' | b'[' | b'{' | b'}' | b';' | b',' | b'=' => break,
            b'&' if before == b'&' => break,
            // The end of a closure's parameters, or of `||`.
            b'|' if before != b' ' || b.get(i) != Some(&b' ') || before == b'|' => break,
            b'>' if before == b'=' => break,
            _ => {}
        }
        i -= 1;
    }
    i
}

/// Where the expression that starts at `at` in `code` ends.
fn operand_end(code: &str, at: usize) -> usize {
    let b = code.as_bytes();
    let (mut depth, mut i) = (0usize, at);
    while i < b.len() {
        match b[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            b')' | b']' | b'{' | b'}' | b';' | b',' | b'=' => break,
            b'&' | b'|' if b.get(i + 1) == Some(&b[i]) => break,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Whether the `^` at `at` joins two values, neither of them a literal.
fn is_difference(code: &str, at: usize) -> bool {
    let before = code[..at].trim_end();
    let word = before.rsplit(|c| !is_word(c)).next().unwrap_or("");
    // The number of a tuple field is no literal.
    let field = before[..before.len() - word.len()].ends_with('.');
    let after = code[at + 1..].trim_start();
    let digit = |text: &str| text.starts_with(|c: char| c.is_ascii_digit());
    !after.starts_with('=') && !digit(after) && (field || !digit(word))
}

/// A function: its name, and where it starts and ends, the signature
/// included.
type Span = (String, usize, usize);

/// The functions of `code`. One that a macro names has the macro's name for
/// it, `$name`.
fn spans(code: &str) -> Vec<Span> {
    functions(code)
        .into_iter()
        .map(|(name, _, open, end)| {
            let head = code[..open].rfind("fn ").unwrap_or(open);
            let name = if name.is_empty() {
                format!("${}", ident_at(code, head + "fn $".len()))
            } else {
                name
            };
            (name, head, end)
        })
        .collect()
}

/// The innermost of `spans` around `at`.
fn within(spans: &[Span], at: usize) -> Option<&Span> {
    spans
        .iter()
        .filter(|(_, head, end)| *head < at && at < *end)
        .min_by_key(|(_, head, end)| end - head)
}

/// The statements of `code` that fold a difference into an accumulator, or
/// give a name to one that a later statement folds.
fn folds(code: &str, spans: &[Span]) -> BTreeSet<(usize, usize)> {
    let ends = [';', '{', '}'];
    let joins = |statement: &str| statement.contains(" |= ") || statement.contains(" | ");
    let mut out = BTreeSet::new();
    for (at, _) in code.match_indices('^') {
        if !is_difference(code, at) {
            continue;
        }
        let start = code[..at].rfind(ends).map_or(0, |p| p + 1);
        let end = code[at..].find(ends).map_or(code.len(), |p| at + p);
        let statement = collapsed(&code[start..end]);
        if joins(&statement) {
            out.insert((start, end));
            continue;
        }
        let (Some((target, _)), Some((_, _, last))) =
            (statement.split_once(" = "), within(spans, at))
        else {
            continue;
        };
        // A name, with its type or without; not a place in a buffer.
        let name = target.trim_start_matches("let ").trim_start_matches("mut ");
        let name = name.split(": ").next().unwrap_or("");
        if !name.chars().all(is_word) {
            continue;
        }
        let folded = code[end..*last]
            .split(ends)
            .filter(|later| later.contains('|') && later.contains(name))
            .map(collapsed)
            .any(|later| joins(&later) && later.split(|c| !is_word(c)).any(|w| w == name));
        if folded {
            out.insert((start, end));
        }
    }
    out
}

/// The comparisons of `src`. `all` is what the scanned files declare.
fn sites(src: &str, all: &Declared) -> Vec<Site> {
    let code = shipped_code(src);
    let spans = spans(&code);
    let owner =
        |at: usize| within(&spans, at).map_or("<item>".to_owned(), |(name, ..)| name.clone());
    // What the function around `at` declares.
    let declared_at = |at: usize| {
        within(&spans, at).map_or_else(Declared::default, |(_, head, end)| {
            let body = &code[*head..*end];
            let mut declared = Declared::in_all([body]);
            for name in bound_without_type(body) {
                declared.values.insert(name.to_owned(), false);
            }
            declared
        })
    };
    // The source of a range of the code, without a comment inside it.
    let text = |from: usize, to: usize| {
        let written = &src[from..to];
        let bare = !written.contains("//") && !written.contains("/*");
        collapsed(if bare { written } else { &code[from..to] })
    };
    let mut out: Vec<Site> = Vec::new();

    for (name, ..) in &spans {
        if NAMES.iter().any(|part| name.contains(part)) {
            out.push((name.clone(), format!("fn {name}")));
        }
    }

    for operator in ["==", "!="] {
        for (at, _) in code.match_indices(operator) {
            let (from, to) = (operand_start(&code, at), operand_end(&code, at + 2));
            let local = declared_at(at);
            let sides = [text(from, at), text(at + 2, to)];
            let differs = code[from..to]
                .match_indices('^')
                .any(|(p, _)| is_difference(&code, from + p));
            if differs || !sides.iter().any(|side| is_single(side, &local, all)) {
                let compared = sides.join(&format!(" {operator} "));
                out.push((owner(at), compared.trim().to_owned()));
            }
        }
    }

    for method in METHODS {
        for call in [format!(".{method}("), format!("::{method}(")] {
            for (at, _) in code.match_indices(&call) {
                let open = at + call.len() - 1;
                let close = matching_close(&code, open).unwrap_or(open);
                let from = operand_start(&code, at);
                let argument = text(open + 1, close);
                let receiver = code[from..at].trim_start().trim_start_matches('!');
                let range =
                    method == "contains" && receiver.starts_with('(') && receiver.contains("..");
                if !range && !is_single(&argument, &declared_at(at), all) {
                    out.push((owner(at), text(from, close + 1)));
                }
            }
        }
    }

    for (at, name) in ["assert_eq!", "assert_ne!"]
        .iter()
        .flat_map(|name| code.match_indices(name))
    {
        let open = at + name.len();
        let close = matching_close(&code, open).unwrap_or(open);
        let inside = text(open + 1, close);
        let local = declared_at(at);
        let sides = split_top_level(&inside);
        if !sides
            .iter()
            .take(2)
            .any(|side| is_single(side, &local, all))
        {
            out.push((owner(at), format!("{name}({inside})")));
        }
    }

    for (start, end) in folds(&code, &spans) {
        out.push((owner(end - 1), text(start, end)));
    }
    out
}

/// The comparisons of the files of `crates`, by file and function, each list
/// in order. That of the module is left out.
fn found_in(files: &Files, crates: &[&str]) -> BTreeMap<(String, String), Vec<String>> {
    let shipped = shipped_files(files, crates);
    let codes: Vec<String> = shipped.values().map(|src| shipped_code(src)).collect();
    let all = Declared::in_all(codes.iter().map(String::as_str));
    let mut out: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for (file, src) in shipped {
        for (function, compared) in sites(src, &all) {
            if (file, function.as_str()) != THE_COMPARISON {
                out.entry((file.to_owned(), function))
                    .or_default()
                    .push(compared);
            }
        }
    }
    for compared in out.values_mut() {
        compared.sort();
    }
    out
}

/// Where the comparisons of `files` are not those of [`TABLE`].
fn listing_faults(files: &Files, crates: &[&str]) -> Vec<String> {
    let mut found = found_in(files, crates);
    let mut faults = Vec::new();
    for entry in TABLE {
        let place = (entry.file.to_owned(), entry.function.to_owned());
        let name = format!("{} {}", entry.file, entry.function);
        let mut listed: Vec<&str> = entry.compared.to_vec();
        listed.sort_unstable();
        let Some(mut there) = found.remove(&place) else {
            faults.push(format!("{name}: in the table and not in the code"));
            continue;
        };
        for compared in listed {
            match there.iter().position(|text| text == compared) {
                Some(at) => drop(there.remove(at)),
                None => faults.push(format!("{name}: `{compared}` is not in the code")),
            }
        }
        for compared in there {
            faults.push(format!("{name}: `{compared}` is not in the table"));
        }
    }
    for ((file, function), compared) in found {
        for compared in compared {
            faults.push(format!(
                "{file} {function}: `{compared}` is not in the table"
            ));
        }
    }
    faults
}

// ----- the tests -----

const HMAC_LIB: &str = "crates/oxicrypt-hmac/src/lib.rs";
const MODES: &str = "crates/oxicrypt-aes/src/modes.rs";

/// Every comparison of byte strings in the crates of the
/// validated-configuration definition is the module's one or stands in the
/// table, and every entry of the table stands in the code.
#[test]
fn byte_comparisons_are_listed() {
    let files: Files = workspace_sources().into_iter().collect();
    let definition = Definition::read();
    let crates: Vec<&str> = definition.crates().collect();
    for name in &crates {
        assert!(!shipped_files(&files, &[name]).is_empty(), "{name}");
    }
    let faults = listing_faults(&files, &crates);
    assert!(
        faults.is_empty(),
        "the comparisons of the module are not as listed:\n  {}",
        faults.join("\n  ")
    );

    let with = |file: &str, from: &str, to: &str| {
        let mut out = files.clone();
        out.insert(file.to_owned(), changed(&files[file], from, to));
        listing_faults(&out, &crates)
    };
    let next = "\nfn vector_self_test<";
    let plant = |code: &str| with(HMAC_LIB, next, &format!("\n{code}\n{next}"));
    let tag = "if !ct_eq(&computed_tag.bytes, tag) {";
    let own_loop = "let mut d = 0u8; for k in 0..16 { d |= computed_tag.bytes[k] ^ tag[k]; } \
                    if d != 0 {";
    let known = "if out == *mac {";

    let unlisted = |file: &str, site: &str| format!("{file} {site} is not in the table");
    // A comparison of its own in the HMAC crate, under a name and without one.
    assert_eq!(
        plant(
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut d = 0u8;
                for (x, y) in a.iter().zip(b) { d |= x ^ y; }
                d == 0
            }"
        ),
        ["ct_eq: `d |= x ^ y`", "ct_eq: `fn ct_eq`"].map(|site| unlisted(HMAC_LIB, site))
    );
    assert_eq!(
        plant("fn same(a: &[u8], b: &[u8]) -> bool { a == b }"),
        [unlisted(HMAC_LIB, "same: `a == b`")]
    );
    // A GCM decryption with its own loop.
    assert_eq!(
        with(MODES, tag, own_loop),
        [unlisted(
            MODES,
            "gcm_decrypt_core: `d |= computed_tag.bytes[k] ^ tag[k]`"
        )]
    );
    // One more comparison in a function that has an entry.
    assert_eq!(
        with(HMAC_LIB, known, "if key == msg && out == *mac {"),
        [unlisted(HMAC_LIB, "vector_self_test: `key == msg`")]
    );
    // Entries whose comparison or whose function is gone.
    assert_eq!(
        with(HMAC_LIB, known, "if oxicrypt_module::ct_eq(&out, mac) {"),
        [format!(
            "{HMAC_LIB} vector_self_test: in the table and not in the code"
        )]
    );
    let cbc = "crates/oxicrypt-aes/src/kat.rs";
    assert_eq!(
        with(cbc, "if ct != CBC128_CT {", "if ct.is_empty() {"),
        [format!(
            "{cbc} self_test_cbc_aes128: `ct != CBC128_CT` is not in the code"
        )]
    );
}

/// What the scan reports and what it does not, on code of a few lines.
#[test]
fn byte_comparison_scan_reads_each_form() {
    let found = |body: &str| -> Vec<String> {
        let code = format!(
            "const LIMIT: usize = 4;
            struct Tag {{ bytes: [u8; 4], len: usize }}
            fn check(a: &[u8], b: &[u8; 4], tag: &Tag, n: usize) -> bool {{ {body} }}"
        );
        let all = Declared::in_all([code.as_str()]);
        let sites = sites(&code, &all);
        assert!(sites.iter().all(|(function, _)| function == "check"));
        sites.into_iter().map(|(_, compared)| compared).collect()
    };
    for (body, compared) in [
        ("a == b", "a == b"),
        ("if a != &b[..] { return false; } true", "a != &b[..]"),
        ("n == LIMIT && a[..4] == *b", "a[..4] == *b"),
        ("tag.bytes == *b", "tag.bytes == *b"),
        ("a.first_chunk() == Some(b)", "a.first_chunk() == Some(b)"),
        ("a.eq(b)", "a.eq(b)"),
        ("a[..4].eq(b)", "a[..4].eq(b)"),
        ("!a.ne(b)", "!a.ne(b)"),
        ("<[u8]>::eq(a, b)", "<[u8]>::eq(a, b)"),
        ("a.iter().eq(b.iter())", "a.iter().eq(b.iter())"),
        ("a.cmp(b).is_eq()", "a.cmp(b)"),
        ("a.starts_with(b)", "a.starts_with(b)"),
        ("a.iter().zip(b).all(|(x, y)| x == y)", "x == y"),
        (
            "for i in 0..n { if a[i] != b[i] { return false; } } true",
            "a[i] != b[i]",
        ),
        ("a.iter().zip(b).all(|(x, y)| x ^ y == 0)", "x ^ y == 0"),
        ("assert_eq!(a, b); true", "assert_eq!(a, b)"),
        ("a == b\"four\"", "a == b\"four\""),
        (
            "a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0",
            "a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0",
        ),
        (
            "let mut d = 0; for i in 0..n { let e = a[i] ^ b[i]; d |= e; } d == 0",
            "let e = a[i] ^ b[i]",
        ),
        (
            "let d = (a[0] ^ b[0]) | (a[1] ^ b[1]); d == 0",
            "let d = (a[0] ^ b[0]) | (a[1] ^ b[1])",
        ),
        // A named difference that an assignment folds.
        (
            "let mut d = 0; for i in 0..n { let e = a[i] ^ b[i]; d = d | e; } d == 0",
            "let e = a[i] ^ b[i]",
        ),
        (
            "let mut d = 0; for i in 0..n { let e: u8 = a[i] ^ b[i]; d = e | d; } d == 0",
            "let e: u8 = a[i] ^ b[i]",
        ),
        (
            "let (mut d, mut e) = (0, 0); for i in 0..n { e = a[i] ^ b[i]; d |= e; } d == 0",
            "e = a[i] ^ b[i]",
        ),
        // The fields of a tuple.
        (
            "let mut d = 0; for p in a.iter().zip(b) { d |= p.0 ^ p.1; } d == 0",
            "d |= p.0 ^ p.1",
        ),
        // A block as an operand.
        ("a == { b }", "a =="),
        ("a == &{ b }", "a == &"),
        ("unsafe { a.as_ptr().read() } != b[0]", "!= b[0]"),
        ("b[0] != unsafe { a.as_ptr().read() }", "b[0] != unsafe"),
        ("*b == match n { _ => a }", "*b == match n"),
        ("if n == 0 { a } else { b } == a", "== a"),
        // A name without a type, although one of its name has a type
        // elsewhere, or in the function itself.
        ("let bytes = a; let len = b; len == bytes", "len == bytes"),
        ("let n = a; n == b", "n == b"),
        ("a.iter().zip(b).all(|(n, len)| n == len)", "n == len"),
        (
            "for (len, n) in a.iter().zip(b) { if len != n { return false; } } true",
            "len != n",
        ),
        (
            "match a.first() { Some(n) => n == b, None => false }",
            "n == b",
        ),
    ] {
        // The statement of a fold can be reported as a comparison as well.
        let found = found(body);
        assert!(
            !found.is_empty() && found.iter().all(|text| text == compared),
            "{body}: {found:?}"
        );
    }
    for body in [
        "oxicrypt_module::ct_eq(a, b)",
        "a.len() == b.len() && n == tag.len && n != LIMIT",
        "a[0] == 0x04 && a[1] == b'x' && n % 8 == LIMIT",
        "(1..=LIMIT).contains(&n) && a.first().copied() == None",
        "assert_eq!(a.len(), n); true",
        "tag.len as u64 == u64::MAX",
        "// a == b\n true",
        "let c = a[0] ^ b[0]; c > 1",
        "let c = a[0] ^ 1; let d = c | 2; d > 1",
        "let c: usize = a.len(); c == n",
    ] {
        assert_eq!(found(body), Vec::<String>::new(), "{body}");
    }
}

/// Tests and proofs are not read, in the file or in one of their own. Shipped
/// code is, whatever the name of a test module beside it.
#[test]
fn byte_comparison_scan_leaves_out_test_modules_only() {
    let same = "fn same(a: &[u8], b: &[u8]) -> bool { a == b }";
    let root = format!(
        "mod kept; #[cfg(test)] mod checks; #[cfg(kani)] mod proofs;
        #[cfg(test)] mod tests {{ {same} }}
        mod inner {{ #[cfg(test)] mod deep; }}"
    );
    let mut files = Files::from([("crates/one/src/lib.rs".to_owned(), root)]);
    for file in [
        "one/src/kept.rs",
        "one/src/checks.rs",
        "one/src/proofs.rs",
        "one/src/inner/deep.rs",
        "two/src/lib.rs",
    ] {
        files.insert(format!("crates/{file}"), same.to_owned());
    }
    let places: Vec<(String, String)> = found_in(&files, &["one"]).into_keys().collect();
    assert_eq!(
        places,
        [("crates/one/src/kept.rs".to_owned(), "same".to_owned())]
    );

    // Two files of one directory, and what the root says of them.
    let read = |root: &str| -> Vec<String> {
        let files: Files = [("lib", root), ("tag", same), ("other", same)]
            .map(|(file, src)| (format!("crates/one/src/{file}.rs"), src.to_owned()))
            .into();
        found_in(&files, &["one"])
            .into_keys()
            .map(|(file, _)| file)
            .collect()
    };
    let tag = "crates/one/src/tag.rs";
    let other = "crates/one/src/other.rs";
    // The test module `tag` is in another file, inside the crate or outside.
    for (root, left) in [
        ("#[cfg(test)] #[path = \"other.rs\"] mod tag;", vec![tag]),
        (
            "#[cfg(test)] #[path = \"../tests/tag.rs\"] mod tag;",
            vec![other, tag],
        ),
        (
            "mod deep { #[cfg(test)] #[path = \"../other.rs\"] mod tag; }",
            vec![tag],
        ),
    ] {
        assert_eq!(read(root), left, "{root}");
    }
    // One file as a test module and as shipped code.
    for root in [
        "#[cfg(test)] #[path = \"tag.rs\"] mod checks; mod tag;",
        "#[cfg(test)] mod tag; #[path = \"tag.rs\"] mod kept;",
    ] {
        let refused = std::panic::catch_unwind(|| read(root));
        let refused = refused.expect_err(root);
        let message = refused.downcast_ref::<String>().expect("a message");
        assert!(
            message.starts_with(&format!("{tag} is a test module and also shipped")),
            "{message}"
        );
    }
}

/// What the table may hold: a reason in each entry, documents that exist, the
/// two comparisons of ECDH among those not moved, and in the AES, CMAC and
/// HMAC crates no comparison of secret bytes but the one named here.
#[test]
fn byte_comparison_table_keeps_its_rules() {
    let mut places = BTreeSet::new();
    let mut secret = Vec::new();
    let mut ecdh = Vec::new();
    for entry in TABLE {
        let name = format!("{} {}", entry.file, entry.function);
        assert!(places.insert((entry.file, entry.function)), "{name}: twice");
        assert!(!entry.compared.is_empty(), "{name}: no comparison");
        assert!(entry.reason.ends_with('.'), "{name}: no reason");
        let document = match entry.kind {
            Kind::Reviewed { document } => Some(document),
            Kind::NotMoved { document, .. } => document,
            Kind::Number | Kind::Public => continue,
        };
        if let Some(document) = document {
            assert!(repo_root().join(document).is_file(), "{name}: {document}");
        }
        let family = ["aes", "cmac", "hmac"]
            .iter()
            .any(|name| entry.file.starts_with(&format!("crates/oxicrypt-{name}/")));
        if family {
            secret.push((entry.function, document));
        }
        if entry.file.starts_with("crates/oxicrypt-ecdh/")
            && let Kind::NotMoved { family, .. } = entry.kind
        {
            ecdh.push((family, entry.function, entry.compared));
        }
    }
    assert_eq!(secret, [("kwp_icv_fault", Some("prd/aes.md"))]);
    let equal: &[&str] = &["z_a == z_b"];
    assert_eq!(
        ecdh,
        [
            ("ECDH", "pairwise_consistency_p256", equal),
            ("ECDH", "pairwise_consistency_p384", equal),
        ]
    );
}
