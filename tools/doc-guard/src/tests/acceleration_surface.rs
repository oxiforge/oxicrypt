//! The interfaces, names and tests of the acceleration setting against the
//! rule that a later implementation, on any architecture, renames and recounts
//! nothing ("Adding an implementation" in `prd/module.md`).

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::slh_dsa_buffers::{
    blank_comments_and_literals, first_top_level, ident_at, item_after, keyword_at, matching_close,
    split_top_level,
};
use super::validated_configuration::Definition;
use super::{
    BTreeSet, Path, PathBuf, abi_inventory, code_tokens, fs, named_fn_body, read_source,
    source_root,
};
use std::ops::Range;
use std::rc::Rc;

/// Words that name an architecture or an instruction set.
const ARCHITECTURE_WORDS: [&str; 18] = [
    "x86", "x64", "arm", "aarch", "neon", "sve", "avx", "sse", "sha_ni", "shani", "aesni",
    "aes_ni", "vaes", "clmul", "pclmul", "vpclmul", "pmull", "riscv",
];

/// Where the tests are whose every name is held to the rule, whichever tests
/// the criteria select: those of the module crate, of the C interface to the
/// setting and of the `oxicrypt` crate.
const NAMED_TESTS: [&str; 3] = [
    "crates/oxicrypt-module",
    "crates/oxicrypt-ffi/src/settings_tests.rs",
    "oxicrypt",
];

/// The start of the criteria block in `ISA.md` that names the tests.
const CRITERIA: &str = "**The accelerated implementations are compiled into the module";

/// The one test in which a family writes the names of its implementations. Any
/// other may name one alone, the one whose module it calls: a later
/// implementation does not change it ([`own_implementation`]).
const FAMILY_TABLE_TEST: &str = "family_implementation_table";

/// `name` in lower case, with `_` where a capital follows another character
/// than a capital: `AesNi` and `aes_ni` both read `aes_ni`.
fn snake_case(name: &str) -> String {
    let mut out = String::new();
    let mut previous_is_lower = false;
    for c in name.chars() {
        if c.is_ascii_uppercase() && previous_is_lower {
            out.push('_');
        }
        previous_is_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// The architecture word that starts `name` or one of its parts, so that
/// `passed` does not hold `sse`. `arm` is one only as a whole part or before a
/// digit or `v`, so that `armed` is none.
fn architecture_word(name: &str) -> Option<&'static str> {
    let name = format!("_{}", snake_case(name).replace("::", "_"));
    ARCHITECTURE_WORDS.into_iter().find(|word| {
        name.split(&format!("_{word}")).skip(1).any(|rest| {
            *word != "arm"
                || rest.is_empty()
                || rest.starts_with(|c: char| c == '_' || c == 'v' || c.is_ascii_digit())
        })
    })
}

/// The names the `pub use` declarations of `code` export: the last segment of
/// each path, or its alias.
fn exported_names(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, word) in code.match_indices("pub use ") {
        let end = code[at..].find(';').map_or(code.len(), |end| at + end);
        let tokens = code_tokens(&code[at + word.len()..end]);
        for (index, token) in tokens.iter().enumerate() {
            let is_name = token.starts_with(|c: char| c.is_alphabetic() || c == '_');
            let is_last = !matches!(tokens.get(index + 1), Some(&(":" | "as")));
            if is_name && is_last && *token != "as" {
                out.push((*token).to_owned());
            }
        }
    }
    out
}

/// The names of the public items of `code`, methods included.
fn public_items(code: &str) -> Vec<String> {
    const KINDS: [&str; 10] = [
        "const", "enum", "fn", "macro", "mod", "static", "struct", "trait", "type", "union",
    ];
    let mut out = Vec::new();
    for (at, _) in code.match_indices("pub ") {
        if !keyword_at(code, at, "pub") {
            continue;
        }
        let words: Vec<&str> = code[at + 4..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .take(5)
            .collect();
        // The last leading keyword is the kind: `const fn f` is a function.
        let kinds = words.iter().take_while(|w| {
            KINDS.contains(w) || matches!(**w, "unsafe" | "async" | "extern" | "mut")
        });
        let count = kinds.count();
        if count > 0
            && let Some(name) = words.get(count)
        {
            out.push((*name).to_owned());
        }
    }
    out
}

/// The variants of the enum `name` that `code` declares, or none.
fn enum_variants(code: &str, name: &str) -> Vec<String> {
    let Some(at) = code
        .match_indices("enum ")
        .map(|(at, word)| at + word.len())
        .find(|&at| keyword_at(code, at, name))
    else {
        return Vec::new();
    };
    let Some(open) = code[at..].find('{').map(|p| at + p) else {
        return Vec::new();
    };
    let end = matching_close(code, open).unwrap_or(code.len());
    split_top_level(&code[open + 1..end])
        .into_iter()
        .filter_map(|variant| {
            let mut rest = variant.trim_start();
            while rest.starts_with('#') {
                rest = rest[matching_close(rest, 1)? + 1..].trim_start();
            }
            Some(ident_at(rest, 0).to_owned())
        })
        .collect()
}

/// The package of a command the criteria give for every crate concerned.
const EACH_CRATE: &str = "<crate>";

/// A `cargo test` command of the criteria: where the tests are, and the
/// part of a name that selects them.
#[derive(Debug, Default, PartialEq, Eq)]
struct TestCommand {
    /// Empty for every member of the workspace.
    packages: Vec<String>,
    is_library: bool,
    /// The integration test file the command names.
    file: Option<String>,
    features: Vec<String>,
    filter: Option<String>,
    /// The words this reader does not know.
    unknown: Vec<String>,
}

/// The `cargo test` commands in the criteria of the block of `isa`. The block
/// ends at the first line that is not a criterion.
fn named_test_commands(isa: &str) -> Vec<TestCommand> {
    let Some(start) = isa.find(CRITERIA) else {
        return Vec::new();
    };
    isa[start..]
        .lines()
        .skip_while(|line| !line.starts_with("- ["))
        .take_while(|line| line.starts_with("- ["))
        .flat_map(|line| line.split('`').skip(1).step_by(2))
        .filter_map(|span| {
            let (before, arguments) = span.split_once("cargo test ")?;
            let mut words = arguments.split_whitespace();
            let mut command = TestCommand::default();
            command
                .unknown
                .extend(before.split_whitespace().map(str::to_owned));
            while let Some(word) = words.next() {
                match word {
                    "--workspace" => {}
                    "-p" => command.packages.extend(words.next().map(str::to_owned)),
                    "--lib" => command.is_library = true,
                    "--test" => command.file = words.next().map(str::to_owned),
                    "--features" => {
                        let named = words.next().unwrap_or("").split(',');
                        command.features.extend(named.map(str::to_owned));
                    }
                    _ if word.starts_with('-') || command.filter.is_some() => {
                        command.unknown.push(word.to_owned());
                    }
                    _ => command.filter = Some(word.to_owned()),
                }
            }
            Some(command)
        })
        .collect()
}

/// Whether a build of the tests with `features` meets the predicate of a
/// `cfg`; `None` when that depends on the target or on a flag of the build.
fn is_met(predicate: &str, features: &[String]) -> Option<bool> {
    let predicate = predicate.trim();
    let list = |operator: &str| {
        let inner = predicate.strip_prefix(operator)?.strip_suffix(')')?;
        let each = split_top_level(inner);
        Some(each.into_iter().map(|p| is_met(p, features)).collect())
    };
    let all_or_any = |met: Vec<Option<bool>>, decisive: bool| {
        if met.contains(&Some(decisive)) {
            Some(decisive)
        } else {
            (!met.contains(&None)).then_some(!decisive)
        }
    };
    if let Some(met) = list("all(") {
        all_or_any(met, false)
    } else if let Some(met) = list("any(") {
        all_or_any(met, true)
    } else if let Some(met) = list("not(") {
        met.first().copied().flatten().map(|met| !met)
    } else if let Some(feature) = predicate.strip_prefix("feature = ") {
        Some(features.iter().any(|f| f == feature.trim_matches('"')))
    } else {
        match predicate {
            "test" => Some(true),
            "kani" | "miri" => Some(false),
            _ => None,
        }
    }
}

/// The parts of a file under a `cfg` that a build of its tests with `features`
/// does not meet. A part only some architectures or systems compile is not
/// among them. `code` is `text` with comments and literals blanked.
fn left_out(text: &str, code: &str, features: &[String]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for (marker, is_inner) in [("#[cfg(", false), ("#![cfg(", true)] {
        for (at, _) in code.match_indices(marker) {
            let open = at + marker.len() - 1;
            let Some(close) = matching_close(code, open) else {
                continue;
            };
            if is_met(&text[open + 1..close], features) != Some(false) {
                continue;
            }
            if is_inner {
                out.push(0..code.len());
            } else if item_after(code, close + 2).is_some() {
                let end = first_top_level(code, close + 2, b"{;").unwrap_or(code.len());
                out.push(at..matching_close(code, end).unwrap_or(end));
            }
        }
    }
    out
}

/// The functions `code` marks `#[test]`: the offset and the name of each. The
/// name a macro takes as a parameter keeps its `$`.
fn test_functions(code: &str) -> Vec<(usize, &str)> {
    code.match_indices("#[test]")
        .filter_map(|(at, _)| {
            let start = at + code[at..].find("fn ")? + 3;
            let sigil = usize::from(code[start..].starts_with('$'));
            let len = sigil + ident_at(code, start + sigil).len();
            Some((at, &code[start..start + len]))
        })
        .collect()
}

/// What each invocation in `code` of the macro defined around `at` gives for
/// its parameter `parameter`, and the offset of that invocation; nothing for
/// a repeated parameter.
fn macro_arguments<'a>(code: &'a str, at: usize, parameter: &str) -> Vec<(usize, &'a str)> {
    let arguments = |from: usize| {
        let open = from + code[from..].find('(')?;
        Some(split_top_level(
            &code[open + 1..matching_close(code, open)?],
        ))
    };
    let definition = "macro_rules! ";
    let Some(start) = code[..at].rfind(definition) else {
        return Vec::new();
    };
    let name = ident_at(code, start + definition.len());
    let declared = format!("{parameter}:");
    let Some(index) = arguments(start).and_then(|parameters| {
        parameters
            .iter()
            .position(|p| p.trim().starts_with(&declared))
    }) else {
        return Vec::new();
    };
    code.match_indices(&format!("{name}!("))
        .filter(|&(call, _)| keyword_at(code, call, name))
        .filter_map(|(call, _)| Some((call, arguments(call)?.get(index)?.trim())))
        .collect()
}

/// The names of the inline modules of `code` around `at`, outermost first.
fn inline_modules(code: &str, at: usize) -> Vec<String> {
    code[..at]
        .match_indices("mod ")
        .filter(|&(start, _)| keyword_at(code, start, "mod"))
        .filter_map(|(start, word)| {
            let name = ident_at(code, start + word.len());
            let open = start + word.len() + name.len() + 1;
            let is_around = code.as_bytes().get(open) == Some(&b'{')
                && matching_close(code, open).is_some_and(|close| at < close);
            is_around.then(|| name.to_owned())
        })
        .collect()
}

/// The tests that a build with `features` has of a file, the module `modules`
/// of its target: the path the test harness gives each, the offset of its
/// `#[test]`, and its name in `code`, which is `text` with comments and
/// literals blanked.
fn test_paths<'a>(
    text: &str,
    code: &'a str,
    modules: &[String],
    features: &[String],
) -> Vec<(String, usize, &'a str)> {
    let left_out = left_out(text, code, features);
    let is_compiled = |at: usize| !left_out.iter().any(|part| part.contains(&at));
    let mut out = Vec::new();
    for (at, function) in test_functions(code) {
        // An attribute may stand between `#[test]` and the function.
        if !is_compiled(at + code[at..].find("fn ").unwrap_or(0)) {
            continue;
        }
        let mut names = macro_arguments(code, at, function);
        if names.is_empty() {
            names.push((at, function));
        }
        for (named_at, name) in names.into_iter().filter(|&(at, _)| is_compiled(at)) {
            let mut path = [modules, &inline_modules(code, named_at)].concat();
            path.push(name.to_owned());
            out.push((path.join("::"), at, function));
        }
    }
    out
}

/// The files of the modules that a build with `features` has of `file`, the
/// module `modules` of its target, and the path of each module.
fn module_files(
    file: &Path,
    text: &str,
    code: &str,
    modules: &[String],
    features: &[String],
) -> Vec<(PathBuf, Vec<String>)> {
    let parent = file.parent().unwrap_or(file);
    let directory = if modules.is_empty() || file.ends_with("mod.rs") {
        parent.to_owned()
    } else {
        file.with_extension("")
    };
    let left_out = left_out(text, code, features);
    code.match_indices("mod ")
        .filter(|&(at, _)| {
            keyword_at(code, at, "mod") && !left_out.iter().any(|part| part.contains(&at))
        })
        .filter_map(|(at, word)| {
            let name = ident_at(code, at + word.len());
            let after = &code[at + word.len() + name.len()..];
            if name.is_empty() || !after.starts_with(';') {
                return None;
            }
            let inline = inline_modules(code, at);
            let attributes = code[..at].rfind([';', '{', '}']).map_or(0, |p| p + 1);
            let named = text[attributes..at].split("#[path = \"").nth(1);
            let file = if let Some(path) = named.and_then(|rest| rest.split('"').next()) {
                parent.join(path)
            } else {
                let directory = directory.join(inline.iter().collect::<PathBuf>());
                let file = directory.join(format!("{name}.rs"));
                if file.is_file() {
                    file
                } else {
                    directory.join(name).join("mod.rs")
                }
            };
            Some((file, [modules, &inline, &[name.to_owned()]].concat()))
        })
        .collect()
}

/// The constants `code` declares: the offset and name of each, and where its
/// value stands. `KATS` and `IMPLEMENTATIONS` are the lists themselves.
fn constants(code: &str) -> Vec<(usize, &str, Range<usize>)> {
    code.match_indices("const ")
        .filter(|&(at, _)| keyword_at(code, at, "const"))
        .filter_map(|(at, word)| {
            let name = ident_at(code, at + word.len());
            let after = at + word.len() + name.len();
            if !code[after..].starts_with(':') || matches!(name, "KATS" | "IMPLEMENTATIONS") {
                return None;
            }
            let end = first_top_level(code, after, b";")?;
            let value = after + code[after..end].find(" = ")? + 3;
            Some((at, name, value..end))
        })
        .collect()
}

/// A test of a command: the path the test harness gives it, and its body as
/// it stands and with comments and literals blanked, each constant of its
/// file replaced by the value.
struct Test {
    path: String,
    body: Option<(String, String)>,
    /// The code of its body with no constant replaced.
    written: String,
    /// The `use` declarations of its file.
    imports: Rc<str>,
}

/// The tests that `command` selects in `file`, the module `modules` of a
/// target, and in the files of its modules.
fn selected_tests(file: &Path, modules: &[String], command: &TestCommand) -> Vec<Test> {
    let text = fs::read_to_string(file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
    let code = blank_comments_and_literals(&text);
    let constants = constants(&code);
    let imports: Rc<str> = code
        .match_indices("use ")
        .filter(|&(at, _)| keyword_at(&code, at, "use"))
        .filter_map(|(at, _)| code[at..].split(';').next())
        .collect::<Vec<_>>()
        .join(";")
        .into();
    let filter = command.filter.as_deref().unwrap_or("");
    let mut out: Vec<Test> = test_paths(&text, &code, modules, &command.features)
        .into_iter()
        .filter(|(path, ..)| path.contains(filter))
        .map(|(path, at, function)| Test {
            path,
            body: test_body(&text, &code, at, function, &constants),
            written: test_body(&text, &code, at, function, &[]).map_or_else(String::new, |b| b.1),
            imports: Rc::clone(&imports),
        })
        .collect();
    for (file, modules) in module_files(file, &text, &code, modules, &command.features) {
        out.extend(selected_tests(&file, &modules, command));
    }
    out
}

/// Whether the tokens of `operand` end in a count of implementations or of
/// self-tests. `counts` names the locals that hold such a count and `lists`
/// those that hold a list of implementations.
fn is_count(operand: &str, counts: &[&str], lists: &[&str]) -> bool {
    let mut tokens = code_tokens(operand);
    while tokens.last() == Some(&"}") {
        tokens.pop();
    }
    if let Some(call) = tokens.strip_suffix(&[".", "len", "(", ")"]) {
        return call.last().is_some_and(|last| {
            matches!(*last, "KATS" | "IMPLEMENTATIONS")
                || lists.contains(last)
                || call.contains(&"implementations")
        });
    }
    tokens.ends_with(&["oxi_implementation_count", "(", ")"])
        || tokens.last().is_some_and(|last| counts.contains(last))
            && tokens.iter().rev().nth(1) != Some(&".")
}

fn is_integer(token: Option<&&str>) -> bool {
    token.is_some_and(|t| t.starts_with(|c: char| c.is_ascii_digit()))
}

/// Whether `text` starts with an integer and adds no call to it, as the sum
/// of a number and the length of a list does.
fn is_fixed(text: &str) -> bool {
    let tokens = code_tokens(text);
    is_integer(tokens.first()) && !tokens.contains(&"(")
}

/// The comparisons in `code`, comments and literals blanked, of a count of
/// implementations or of self-tests with an integer literal.
fn literal_count_comparisons(code: &str) -> Vec<String> {
    const BOUNDARIES: [char; 5] = [',', ';', '&', '|', '{'];
    let (mut counts, mut lists) = (Vec::new(), Vec::new());
    for (at, _) in code.match_indices("let ") {
        let pattern = code[at + 4..].trim_start();
        let name = ident_at(pattern.strip_prefix("mut ").unwrap_or(pattern), 0);
        let end = first_top_level(code, at, b";").unwrap_or(code.len());
        let Some((_, value)) = code[at..end].split_once('=') else {
            continue;
        };
        let tokens = code_tokens(value);
        let is_alias = tokens.last().is_some_and(|last| {
            matches!(*last, "KATS" | "IMPLEMENTATIONS") || lists.contains(last)
        });
        if is_count(value, &[], &lists) {
            counts.push(name);
        } else if is_alias || tokens.contains(&"implementations") {
            lists.push(name);
        }
    }
    let shown = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = Vec::new();
    for (at, word) in code
        .match_indices("assert_eq!(")
        .chain(code.match_indices("assert_ne!("))
    {
        let open = at + word.len() - 1;
        let end = matching_close(code, open).unwrap_or(code.len());
        let arguments = split_top_level(&code[open + 1..end]);
        let [a, b, ..] = arguments.as_slice() else {
            continue;
        };
        if is_count(a, &counts, &lists) && is_fixed(b)
            || is_count(b, &counts, &lists) && is_fixed(a)
        {
            out.push(shown(&code[at..(end + 1).min(code.len())]));
        }
    }
    for operator in [" == ", " != ", " <= ", " >= ", " < ", " > "] {
        for (at, _) in code.match_indices(operator) {
            let left = code[..at].rsplit(BOUNDARIES).next().unwrap_or("");
            let after = &code[at + operator.len()..];
            let right = after.split(BOUNDARIES).next().unwrap_or("");
            // A closing parenthesis that is not the operand's own ends it.
            let mut depth = 0i32;
            let own = right.find(|c| {
                depth += i32::from(c == '(') - i32::from(c == ')');
                depth < 0
            });
            let right = &right[..own.unwrap_or(right.len())];
            if is_count(left, &counts, &lists) && is_fixed(right)
                || is_integer(code_tokens(left).last()) && is_count(right, &counts, &lists)
            {
                out.push(shown(&format!("{left}{operator}{right}")));
            }
        }
    }
    out
}

/// Whether a string literal in `text` is `name`, or a comma-separated list with
/// `name` in it. `code` is `text` with comments and literals blanked. A line
/// from `//` on is not read.
fn is_in_a_literal(name: &str, text: &str, code: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let line = text[..at].rsplit('\n').next().unwrap_or("");
        code.as_bytes().get(at) == Some(&b' ')
            && !line.contains("//")
            && text[..at].trim_end().ends_with(['"', ','])
            && text[at + name.len()..].trim_start().starts_with(['"', ','])
    })
}

/// The implementation that the test `path` is a test of: the one its body
/// names, when that is one alone and the test calls its module, by a path or
/// through the `imports` of its file, or stands in it. `implementations` holds
/// the name and the module of each.
fn own_implementation<'a>(
    path: &str,
    imports: &str,
    text: &str,
    code: &str,
    implementations: &[(&'a str, &str)],
) -> Option<&'a str> {
    let mut named = implementations
        .iter()
        .filter(|(name, _)| is_in_a_literal(name, text, code));
    let &(name, module) = named.next()?;
    let is_its_own = path.split("::").any(|part| part == module)
        || enters(module, code)
        || enters(module, imports);
    (named.next().is_none() && is_its_own).then_some(name)
}

/// Whether `code` holds a path through `module`.
fn enters(module: &str, code: &str) -> bool {
    let tokens = code_tokens(code);
    tokens.windows(3).any(|w| w == [module, ":", ":"])
}

/// The implementations whose module the test `path` calls by a path in its
/// body `code`, without its own: `own`, or else the one in whose module it
/// stands, or else the first it calls. A test of every implementation takes
/// them from a table in a constant, which is not in `code`.
fn other_calls<'a>(
    path: &str,
    code: &str,
    own: Option<&str>,
    implementations: &[(&'a str, &str)],
) -> Vec<&'a str> {
    let stands_in = |module: &str| path.split("::").any(|part| part == module);
    let around = implementations.iter().find(|(_, m)| stands_in(m));
    let called = implementations.iter().filter(|(_, m)| enters(m, code));
    let mut called: Vec<&str> = called.map(|(name, _)| *name).collect();
    let own = own.or(around.map(|(name, _)| *name));
    let own = own.or(called.first().copied());
    called.retain(|name| own != Some(*name));
    called
}

/// What makes a test, or a documentation example, depend on which
/// implementations exist. `text` is its source and `code` the same with
/// comments and literals blanked. `implementations` are the names it must not
/// hold.
fn fixed_set_faults(what: &str, text: &str, code: &str, implementations: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = literal_count_comparisons(code)
        .into_iter()
        .map(|found| format!("{what} compares a count with a literal: {found}"))
        .collect();
    if what != FAMILY_TABLE_TEST {
        out.extend(
            implementations
                .iter()
                .filter(|name| is_in_a_literal(name, text, code))
                .map(|name| format!("{what} names the implementation {name}")),
        );
    }
    out
}

/// The code blocks in the `///` and `//!` comments of `source`, joined.
fn documentation_examples(source: &str) -> String {
    let mut inside = false;
    let mut out = String::new();
    for line in source.lines().map(str::trim_start) {
        let Some(text) = line.strip_prefix("//!").or(line.strip_prefix("///")) else {
            inside = false;
            continue;
        };
        if text.trim_start().starts_with("```") {
            inside = !inside;
        } else if inside {
            out.push_str(text);
            out.push('\n');
        }
    }
    out
}

/// Whether the module `module` carries the name of `operation`, letters and
/// digits compared.
fn named_for_operation(module: &str, operation: &str) -> bool {
    let plain = |text: &str| -> String {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let (module, operation) = (plain(module), plain(operation));
    operation.starts_with(&module) || module.starts_with(&operation)
}

/// Every `.rs` file at or under `path` and its text, build output left out.
fn rust_files(path: &Path) -> Vec<(PathBuf, String)> {
    if path.is_file() {
        let text =
            fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        return vec![(path.to_owned(), text)];
    }
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| {
            p.is_dir() && !p.ends_with("target") || p.extension().is_some_and(|ext| ext == "rs")
        })
        .flat_map(|p| rust_files(&p))
        .collect()
}

/// The names that must hold no architecture word: the C exports and status
/// codes, and the public items, setting values and errors of the two crates.
fn interface_faults(inventory: &str, crates: &[(&str, String)]) -> Vec<String> {
    let mut names: Vec<String> = inventory
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split(['(', ' ']).next().unwrap_or(line).to_owned())
        .collect();
    let mut out = Vec::new();
    for (name, source) in crates {
        let code = blank_comments_and_literals(source);
        names.extend(public_items(&code));
        names.extend(exported_names(&code));
        for each in ["Acceleration", "ImplementationStatus", "Error"] {
            let variants = enum_variants(&code, each);
            if variants.is_empty() {
                out.push(format!("{name} declares no enum {each}"));
            }
            if each == "Acceleration" && variants.len() != 2 {
                out.push(format!(
                    "{name}: Acceleration has the values {variants:?}, not two"
                ));
            }
            names.extend(variants.iter().map(|variant| format!("{each}::{variant}")));
        }
    }
    out.extend(names.iter().filter_map(|name| {
        architecture_word(name).map(|word| format!("the name {name} holds `{word}`"))
    }));
    out
}

/// The members of the workspace at `root`: the name of each, its directory
/// and its manifest.
fn members(root: &Path) -> Vec<(String, PathBuf, String)> {
    let read = |directory: &Path| {
        fs::read_to_string(directory.join("Cargo.toml"))
            .unwrap_or_else(|e| panic!("read the manifest in {}: {e}", directory.display()))
    };
    let workspace = read(root);
    let (_, list) = workspace.split_once("members = [").expect("a member list");
    let list = list.split(']').next().unwrap_or("");
    list.split('"')
        .skip(1)
        .step_by(2)
        .map(|member| {
            let directory = root.join(member);
            let manifest = read(&directory);
            let name = manifest.split("name = \"").nth(1).unwrap_or("");
            let name = name.split('"').next().unwrap_or("").to_owned();
            (name, directory, manifest)
        })
        .collect()
}

/// The root files of the targets of a package that `command` tests, without a
/// target whose `required-features` the command does not name.
fn target_roots(directory: &Path, manifest: &str, command: &TestCommand) -> Vec<PathBuf> {
    let files_in = |name: &str| -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(directory.join(name)) else {
            return Vec::new();
        };
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    let library = directory.join("src/lib.rs");
    let roots = match &command.file {
        Some(file) => vec![directory.join("tests").join(format!("{file}.rs"))],
        None if command.is_library => vec![library],
        None => {
            let mut roots = vec![library, directory.join("src/main.rs")];
            roots.extend(files_in("src/bin"));
            roots.extend(files_in("tests"));
            roots
        }
    };
    let lacks_a_feature = |root: &Path| {
        let name = format!("name = \"{}\"", root.file_stem().unwrap().to_string_lossy());
        manifest
            .split("[[")
            .skip(1)
            .filter(|target| target.lines().any(|line| line == name))
            .filter_map(|target| target.split_once("required-features = ["))
            .filter_map(|(_, list)| list.split(']').next())
            .flat_map(|list| list.split('"').skip(1).step_by(2))
            .any(|feature| !command.features.iter().any(|f| f == feature))
    };
    roots
        .into_iter()
        .filter(|root| root.is_file() && root.extension().is_some_and(|ext| ext == "rs"))
        .filter(|root| !lacks_a_feature(root))
        .collect()
}

/// The names of the tests in `code` that hold an architecture word.
fn test_name_faults(code: &str) -> Vec<String> {
    test_functions(code)
        .into_iter()
        .filter_map(|(_, name)| {
            architecture_word(name).map(|word| format!("the test {name} holds `{word}`"))
        })
        .collect()
}

/// What is wrong in the tests that the criteria in `isa` name, read in the
/// tree at `root`, and the names of the tests read. A command that selects no
/// test there is a fault. [`EACH_CRATE`] stands for the crates with a list or
/// for the accelerated crates, and must select a test in every one of them.
///
/// The tests are those `cargo test` lists, an ignored one and one that a
/// single architecture compiles among them. Not read are a documentation
/// example, a test made by a macro of another file, the name of one that a
/// macro takes as a repeated parameter or in brackets or braces, and what a
/// test takes from a `static`, a helper function or a constant of another
/// file.
fn named_test_faults(
    root: &Path,
    isa: &str,
    definition: &Definition,
) -> (Vec<String>, BTreeSet<String>) {
    let implementations: Vec<(&str, &str)> = definition
        .implementations
        .iter()
        .filter_map(|i| Some((i.name.as_str(), i.module.as_ref()?.rsplit("::").next()?)))
        .collect();
    let owners = definition.implementations.iter().map(|i| i.owner.as_str());
    let groups: [BTreeSet<&str>; 2] = [owners.collect(), definition.accelerated_crates().collect()];
    assert!(groups.iter().all(|group| !group.is_empty()));
    let members = members(root);

    let mut faults = Vec::new();
    let mut read = BTreeSet::new();
    for command in &named_test_commands(isa) {
        if !command.unknown.is_empty() {
            faults.push(format!("{command:?} of ISA.md holds words not read"));
            continue;
        }
        for name in command.filter.iter().chain(&command.file) {
            if let Some(word) = architecture_word(name) {
                faults.push(format!(
                    "ISA.md names the test {name}, which holds `{word}`"
                ));
            }
        }
        let is_for_each = command.packages.iter().any(|p| p == EACH_CRATE);
        let mut selecting = BTreeSet::new();
        for (package, directory, manifest) in &members {
            let is_named = command.packages.is_empty()
                || command.packages.contains(package)
                || is_for_each && groups.iter().any(|group| group.contains(package.as_str()));
            if !is_named {
                continue;
            }
            // The self-tests of a crate without a list hold none of an
            // implementation, so their count is not one a later one changes.
            let has_plain_kats = !groups[0].contains(package.as_str())
                && rust_files(&directory.join("src"))
                    .iter()
                    .any(|(_, text)| text.contains("\npub const KATS: "));
            for test in target_roots(directory, manifest, command)
                .iter()
                .flat_map(|target| selected_tests(target, &[], command))
            {
                selecting.insert(package.as_str());
                let name = test.path.rsplit("::").next().unwrap_or(&test.path);
                if let Some(word) = architecture_word(name) {
                    faults.push(format!("the test {name} holds `{word}`"));
                }
                let Some((body, blanked)) = &test.body else {
                    faults.push(format!("the body of the test {name} is not found"));
                    continue;
                };
                let own =
                    own_implementation(&test.path, &test.imports, body, blanked, &implementations);
                let refused: Vec<&str> = implementations
                    .iter()
                    .map(|&(name, _)| name)
                    .filter(|name| own != Some(*name))
                    .collect();
                faults.extend(
                    other_calls(&test.path, &test.written, own, &implementations)
                        .iter()
                        .map(|other| format!("{name} calls the module of another, {other}")),
                );
                let blanked = if has_plain_kats {
                    blanked.replace("KATS", "kats")
                } else {
                    blanked.clone()
                };
                faults.extend(fixed_set_faults(name, body, &blanked, &refused));
                read.insert(name.to_owned());
            }
        }
        if is_for_each && !groups.iter().any(|group| group.is_subset(&selecting)) {
            faults.push(format!(
                "a crate that {command:?} of ISA.md stands for has no test it selects: only \
                 {selecting:?} have"
            ));
        } else if selecting.is_empty() {
            faults.push(format!("no test is selected by {command:?} of ISA.md"));
        }
    }
    (faults, read)
}

#[test]
fn acceleration_surface_is_architecture_neutral() {
    let root = source_root();
    let definition = Definition::read();
    let source = |dir: &str| {
        let files = rust_files(&root.join(dir));
        let texts: Vec<String> = files.into_iter().map(|(_, text)| text).collect();
        texts.join("\n")
    };
    let mut faults = interface_faults(
        &read_source(&abi_inventory()),
        &[
            ("oxicrypt-module", source("crates/oxicrypt-module/src")),
            ("oxicrypt", source("oxicrypt/src")),
        ],
    );

    let implementations: Vec<&str> = definition
        .implementations
        .iter()
        .map(|i| i.name.as_str())
        .filter(|name| *name != "portable")
        .collect();
    let (test_faults, read) = named_test_faults(&root, &read_source("ISA.md"), &definition);
    faults.extend(test_faults);
    for place in NAMED_TESTS {
        let code = blank_comments_and_literals(&source(place));
        assert!(!test_functions(&code).is_empty(), "{place} holds no test");
        faults.extend(test_name_faults(&code));
    }
    for witness in [
        "acceleration_surface_is_architecture_neutral",
        "implementation_count_is_the_sum_of_the_lists",
    ] {
        assert!(read.contains(witness), "{witness} is not among {read:?}");
    }

    let owners: BTreeSet<&str> = definition
        .implementations
        .iter()
        .map(|i| i.owner.as_str())
        .collect();
    for owner in owners {
        for (_, text) in rust_files(&root.join("crates").join(owner).join("src")) {
            let examples = documentation_examples(&text);
            let code = blank_comments_and_literals(&examples);
            let what = format!("a documentation example of {owner}");
            faults.extend(fixed_set_faults(&what, &examples, &code, &implementations));
        }
    }

    let operations: Vec<&str> = definition
        .implementations
        .iter()
        .map(|i| i.operation.as_str())
        .collect();
    for name in definition.accelerated_crates() {
        let text = read_source(&format!("crates/{name}/src/lib.rs"));
        faults.extend(module_name_faults(name, &text, &operations));
    }

    faults.sort();
    faults.dedup();
    assert!(
        faults.is_empty(),
        "a name, a count or a test would change with an added implementation:\n  {}",
        faults.join("\n  ")
    );
}

/// The body of the first function `name` after `at`, in `text` and in `code`,
/// the same with comments and literals blanked. A name in `constants` is
/// replaced by the value, in both alike: that of the last declaration before
/// the test, or else of the first after it.
fn test_body(
    text: &str,
    code: &str,
    at: usize,
    name: &str,
    constants: &[(usize, &str, Range<usize>)],
) -> Option<(String, String)> {
    let body = named_fn_body(&code[at..], name)?;
    let offset = |part: &str| part.as_ptr() as usize - code.as_ptr() as usize;
    let mut from = offset(body);
    let end = from + body.len();
    let mut out = (String::new(), String::new());
    let mut copy = |part: Range<usize>| {
        out.0.push_str(&text[part.clone()]);
        out.1.push_str(&code[part]);
    };
    for token in code_tokens(body) {
        let mut declared = constants.iter().filter(|(_, name, _)| *name == token);
        let before = declared.clone().rfind(|(start, ..)| *start < at);
        if let Some((.., value)) = before.or_else(|| declared.next()) {
            copy(from..offset(token));
            copy(value.clone());
            from = offset(token) + token.len();
        }
    }
    copy(from..end);
    Some(out)
}

/// The public modules of the accelerated crate `name`, whose `lib.rs` is
/// `text`, that carry the name of one of `operations`.
fn module_name_faults(name: &str, text: &str, operations: &[&str]) -> Vec<String> {
    let code = blank_comments_and_literals(text);
    code.match_indices("pub mod ")
        .map(|(at, word)| ident_at(&code, at + word.len()))
        .filter_map(|module| {
            let operation = operations.iter().find(|o| named_for_operation(module, o))?;
            Some(format!(
                "the module {module} of {name} is named for the operation {operation}"
            ))
        })
        .collect()
}

mod controls {
    use super::*;

    const INVENTORY: &str =
        "# x86 in a comment\noxi_init_accel(int, int) -> int\nOXI_RESULT_OK = 0\n";
    const CRATE: &str = "
/// On x86-64.
pub enum Acceleration { Off = 0, /// The arm.
 On = 1 }
pub enum ImplementationStatus { #[doc(hidden)] NotTested, Tested }
pub enum Error { Failed { test: u8 }, Other(u8) }
pub const fn acceleration() -> Acceleration { Acceleration::Off }
fn x86_only() {}
";

    #[test]
    fn architecture_word_in_an_interface_is_reported() {
        let faults = |inventory: &str, source: &str| {
            interface_faults(inventory, &[("oxicrypt-module", source.to_owned())])
        };
        assert_eq!(faults(INVENTORY, CRATE), Vec::<String>::new());
        assert_eq!(
            faults(
                &format!("{INVENTORY}oxi_init_accel_x86(int) -> int\n"),
                CRATE
            ),
            ["the name oxi_init_accel_x86 holds `x86`"]
        );
        assert_eq!(
            faults(&INVENTORY.replace("RESULT_OK", "RESULT_NO_AVX"), CRATE),
            ["the name OXI_RESULT_NO_AVX holds `avx`"]
        );
        assert_eq!(
            faults(INVENTORY, &CRATE.replace("On = 1", "On = 1, Avx2 = 2")),
            [
                "oxicrypt-module: Acceleration has the values [\"Off\", \"On\", \"Avx2\"], not two",
                "the name Acceleration::Avx2 holds `avx`"
            ]
        );
        assert_eq!(
            faults(
                INVENTORY,
                &CRATE.replace("fn acceleration", "fn aes_ni_acceleration")
            ),
            ["the name aes_ni_acceleration holds `aes_ni`"]
        );
        assert_eq!(
            faults(INVENTORY, &CRATE.replace("Tested }", "Tested, ShaNi }")),
            ["the name ImplementationStatus::ShaNi holds `sha_ni`"]
        );
        assert_eq!(
            faults(INVENTORY, &CRATE.replace("enum Error", "enum Fault")),
            ["oxicrypt-module declares no enum Error"]
        );
    }

    #[test]
    fn architecture_word_is_a_whole_part_or_starts_one() {
        for (name, word) in [
            ("clmul_dispatch", "clmul"),
            ("uses_vpclmul", "vpclmul"),
            ("ghash_pmull", "pmull"),
            ("VaesKey", "vaes"),
            ("on_arm", "arm"),
            ("arm64_path", "arm"),
            ("armv8_path", "arm"),
        ] {
            assert_eq!(architecture_word(name), Some(word), "{name}");
        }
        for name in ["armed", "is_armed_once", "passed", "charm"] {
            assert_eq!(architecture_word(name), None, "{name}");
        }
        assert_eq!(
            test_name_faults("#[test]\nfn sha_ni_dispatch() {}\n#[test]\nfn dispatch() {}"),
            ["the test sha_ni_dispatch holds `sha_ni`"]
        );
    }

    #[test]
    fn exported_name_is_the_last_segment_or_the_alias() {
        assert_eq!(
            exported_names(
                "pub use a::x86::{b, c as Avx, d::{e}};\nuse f::neon;\npub use g::*;\npub use h;"
            ),
            ["b", "Avx", "e", "h"]
        );
        let source = format!("{CRATE}pub use a::Setting as NeonSetting;\n");
        assert_eq!(
            interface_faults(INVENTORY, &[("oxicrypt-module", source)]),
            ["the name NeonSetting holds `neon`"]
        );
    }

    #[test]
    fn tests_are_read_from_the_criteria_block_alone() {
        let isa = format!(
            "- [ ] `cargo test -p before --lib before`\n{CRITERIA} and more.** `cargo test -p a b`\n\n\
             - [ ] ISC-1: `cargo test -p doc-guard --lib one`, `cargo test -p <crate> --features f \
             --test two`; `cargo test --workspace`\n\n**Next.**\n- [ ] `cargo test -p x --lib after`\n"
        );
        let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            named_test_commands(&isa),
            [
                TestCommand {
                    packages: owned(&["doc-guard"]),
                    is_library: true,
                    filter: Some("one".to_owned()),
                    ..TestCommand::default()
                },
                TestCommand {
                    packages: owned(&[EACH_CRATE]),
                    features: owned(&["f"]),
                    file: Some("two".to_owned()),
                    ..TestCommand::default()
                },
                TestCommand::default(),
            ]
        );
        assert_eq!(named_test_commands("no block"), []);
    }

    /// The tests and the faults of the one command `cargo test {arguments}`.
    fn of_command(arguments: &str) -> (Vec<String>, BTreeSet<String>) {
        let isa = format!("{CRITERIA}.**\n- [ ] `cargo test {arguments}`\n");
        named_test_faults(&source_root(), &isa, &Definition::read())
    }

    /// Each pair of commands selects a test and then none, as `cargo test`
    /// does: by the filter, the target, the feature a test or a target needs,
    /// the package, and every crate the placeholder stands for.
    #[test]
    fn command_that_selects_no_test_is_reported() {
        for (selects, selects_none) in [
            (
                "-p doc-guard --lib acceleration_surface::controls::command_that",
                "-p doc-guard --lib no_such_test",
            ),
            (
                "-p oxicrypt-sha-accel --test tested_state eight_threads",
                "-p oxicrypt-sha-accel --lib eight_threads",
            ),
            (
                "-p oxicrypt-aes --features fault-injection --lib dispatch_sites_keep",
                "-p oxicrypt-aes --lib dispatch_sites_keep",
            ),
            (
                "-p oxicrypt-aes --features fault-injection --lib output_tests::final_state",
                "-p oxicrypt-aes --lib output_tests::final_state",
            ),
            (
                "-p oxicrypt-sha --features fault-injection --test entry_gate",
                "-p oxicrypt-sha --test entry_gate",
            ),
            (
                "--workspace acceleration_surface_is_architecture_neutral",
                "-p oxicrypt-sha acceleration_surface_is_architecture_neutral",
            ),
            (
                "-p <crate> --lib kats_hold_one_entry_per_implementation",
                "-p <crate> --lib implementation_self_test_shapes",
            ),
            (
                "-p <crate> --lib a_false_probe_runs_no_check",
                "-p <crate> --lib a_false_probe_runs_no_check_twice",
            ),
        ] {
            assert_eq!(of_command(selects).0, Vec::<String>::new(), "{selects}");
            let found = of_command(selects_none).0;
            assert_eq!(found.len(), 1, "{selects_none}: {found:?}");
            assert!(found[0].contains("of ISA.md"), "{found:?}");
        }
        let (_, read) = of_command("-p oxicrypt-sha --lib");
        assert!(read.contains("family_implementation_table"), "{read:?}");
    }

    #[test]
    fn command_with_an_unknown_word_is_reported() {
        let known = "-p oxicrypt-sha --lib family_implementation_table";
        assert_eq!(of_command(known).0, Vec::<String>::new());
        for unknown in [
            "--package oxicrypt-sha --lib family_implementation_table",
            "-p oxicrypt-sha --all-features --lib family_implementation_table",
            "-p oxicrypt-sha --lib family_implementation_table another",
            "-p oxicrypt-sha --lib -- family_implementation_table",
        ] {
            let (found, read) = of_command(unknown);
            assert!(
                matches!(&found[..], [fault] if fault.ends_with("holds words not read")),
                "{unknown}: {found:?}"
            );
            assert!(read.is_empty(), "{unknown}");
        }
        let isa = format!("{CRITERIA}.**\n- [ ] `A=1 cargo test {known}`\n");
        assert_eq!(named_test_commands(&isa)[0].unknown, ["A=1"]);
    }

    #[test]
    fn test_path_holds_the_modules_and_the_name_a_macro_is_given() {
        let code = "macro_rules! pair { ($t:ty, $a:ident, $b:ident) => {\n\
                    #[test] fn $a() {} #[test] fn $b() {} } }\n\
                    mod x { pair!(u8, one, two); }\nmod y { mod z { #[test]\nfn three() {} } }\n\
                    #[test]\nfn four() {}\n";
        let paths = |modules: &[&str], code: &str| -> Vec<String> {
            let modules: Vec<String> = modules.iter().map(|m| (*m).to_owned()).collect();
            let found = test_paths(code, code, &modules, &[]);
            found.into_iter().map(|(path, ..)| path).collect()
        };
        assert_eq!(
            paths(&[], code),
            ["x::one", "x::two", "y::z::three", "four"]
        );
        assert_eq!(
            paths(&["a", "b"], code),
            [
                "a::b::x::one",
                "a::b::x::two",
                "a::b::y::z::three",
                "a::b::four"
            ]
        );
        // The macro in a module, and its invocation outside.
        let outside = code.replace("macro_rules", "mod m { macro_rules");
        let outside = outside.replace("mod x {", "} mod x {");
        assert_eq!(paths(&[], &outside), paths(&[], code));
        assert_eq!(
            paths(&["a"], &code.replace("pair!(", "other!("))[0],
            "a::$a"
        );
    }

    #[test]
    fn test_under_an_unmet_cfg_is_left_out() {
        let names = |cfg: &str, features: &[&str]| {
            let features: Vec<String> = features.iter().map(|f| (*f).to_owned()).collect();
            [
                format!("{cfg}\n#[test]\nfn t() {{}}\n"),
                format!("#[test]\n{cfg}\nfn t() {{}}\n"),
                format!("{cfg}\nmod m {{ #[test]\nfn t() {{}} }}\n"),
                format!("{}\n#[test]\nfn t() {{}}\n", cfg.replace("#[", "#![")),
            ]
            .map(|text| {
                let code = blank_comments_and_literals(&text);
                test_paths(&text, &code, &[], &features).len()
            })
        };
        for (cfg, features, is_compiled) in [
            ("#[cfg(feature = \"f\")]", &["f"][..], true),
            ("#[cfg(feature = \"f\")]", &["g"], false),
            ("#[cfg(not(feature = \"f\"))]", &["f"], false),
            ("#[cfg(all(test, feature = \"f\"))]", &[], false),
            ("#[cfg(any(test, feature = \"f\"))]", &[], true),
            ("#[cfg(kani)]", &[], false),
            ("#[cfg(target_arch = \"x86_64\")]", &[], true),
            ("#[cfg(not(target_arch = \"x86_64\"))]", &[], true),
            ("#[cfg(all(unix, feature = \"f\"))]", &[], false),
        ] {
            assert_eq!(names(cfg, features), [usize::from(is_compiled); 4], "{cfg}");
        }
        // The next item is its own.
        let text = "#[cfg(feature = \"f\")]\nfn helper() {}\n#[test]\nfn t() {}\n";
        let code = blank_comments_and_literals(text);
        assert_eq!(test_paths(text, &code, &[], &[]).len(), 1);
    }

    /// A count or a name moved into a constant of the file is read as if it
    /// stood in the test.
    #[test]
    fn constant_of_the_file_is_read_in_the_test() {
        let faults = |constants: &str, body: &str| {
            let text = format!("{constants}\n#[test]\nfn t() {{ {body} }}\n");
            let code = blank_comments_and_literals(&text);
            let at = code.find("#[test]").unwrap();
            let (body, blanked) =
                test_body(&text, &code, at, "t", &super::constants(&code)).unwrap();
            let implementations = [("fast-one", "fast_one"), ("fast-two", "fast_two")];
            let own = own_implementation("tests::t", "", &body, &blanked, &implementations);
            let refused = implementations.map(|(name, _)| name);
            let refused: Vec<&str> = refused.into_iter().filter(|n| own != Some(*n)).collect();
            fixed_set_faults("t", &body, &blanked, &refused).len()
        };
        let one = "const NAME: &str = \"fast-one\";";
        let both = "const NAMES: [&str; 2] = [\"fast-one\", \"fast-two\"];";
        for (constants, body, expected) in [
            (
                "const TOTAL: usize = 37;",
                "assert_eq!(KATS.len(), TOTAL);",
                1,
            ),
            (
                "const TOTAL: usize = 37;",
                "assert!(KATS.len() >= TOTAL);",
                1,
            ),
            (
                "const BASE: usize = 33;",
                "assert_eq!(KATS.len(), BASE + IMPLEMENTATIONS.len());",
                0,
            ),
            (one, "f(NAME, fast_one::available);", 0),
            ("", "f(\"fast-one\", fast_one::available);", 0),
            (one, "f(NAME);", 1),
            (one, "f(NAME, fast_two::available);", 1),
            (one, "f(NAME, fast_one::available); g(\"fast-two\");", 2),
            (
                both,
                "for name in NAMES { f(name, fast_one::available); }",
                2,
            ),
        ] {
            assert_eq!(faults(constants, body), expected, "{constants} {body}");
        }
    }

    /// A test in the module of an implementation may name it, and one whose
    /// file imports the functions of that module.
    #[test]
    fn test_in_the_module_of_an_implementation_may_name_it() {
        let own = |path: &str, imports: &str| {
            let text = "f(\"fast-one\");";
            let code = blank_comments_and_literals(text);
            own_implementation(path, imports, text, &code, &[("fast-one", "fast_one")])
        };
        assert_eq!(own("fast_one::tests::t", ""), Some("fast-one"));
        assert_eq!(own("fast_ones::tests::t", ""), None);
        assert_eq!(own("t", "use a::fast_one::{b, c}"), Some("fast-one"));
        assert_eq!(own("t", "use a::fast_ones::{b, c}"), None);
    }

    /// A test may call the module of one implementation: the one it names, or
    /// stands in, or calls alone.
    #[test]
    fn call_of_a_second_implementation_is_reported() {
        let others = |path: &str, code: &str, own: Option<&str>| {
            let implementations = [("fast-one", "fast_one"), ("fast-two", "fast_two")];
            other_calls(path, code, own, &implementations)
        };
        let (one, two) = ("fast_one::f();", "a::fast_two::f();");
        let both = format!("{one} {two}");
        let nothing = Vec::<&str>::new();
        assert_eq!(others("t", one, None), nothing);
        assert_eq!(others("t", two, None), nothing);
        assert_eq!(others("t", &both, None), ["fast-two"]);
        assert_eq!(others("t", &both, Some("fast-two")), ["fast-one"]);
        assert_eq!(others("t", two, Some("fast-one")), ["fast-two"]);
        assert_eq!(others("fast_two::tests::t", two, None), nothing);
        assert_eq!(others("fast_two::tests::t", one, None), ["fast-one"]);
    }

    #[test]
    fn fixed_count_or_name_in_a_test_is_reported() {
        let faults = |test: &str, body: &str| {
            fixed_set_faults(
                test,
                body,
                &blank_comments_and_literals(body),
                &["fast-one"],
            )
        };
        for body in [
            "assert_eq!(KATS.len(), 37);",
            "assert_eq!(37usize, crate::KATS.len(), \"why\");",
            "assert_ne!(super::IMPLEMENTATIONS.len(), 4);",
            "assert_eq!(oxi_implementation_count(), 4);",
            "assert_eq!(unsafe { oxi_implementation_count() }, 4);",
            "assert_eq!(module.implementations().unwrap().len(), 4);",
            "let list = module.implementations().unwrap();\nassert_eq!(list.len(), 4);",
            "let count = oxi_implementation_count();\nassert_eq!(count, 4);",
            "assert!(KATS.len() == 37);",
            "assert!(ready && 37 <= KATS.len());",
            "if IMPLEMENTATIONS.len() > 3 { f() }",
            "let list = KATS;\nassert_eq!(list.len(), 37);",
            "let mut list: &[Implementation] = &crate::IMPLEMENTATIONS;\nassert!(list.len() == 4);",
            "let a = KATS; let b = a;\nassert_eq!(b.len(), 37);",
            "let names = [\"fast-one\"];",
            "f(c\"fast-one\");",
            "require(\"other, fast-one\");",
            "require(\"fast-one,other\");",
        ] {
            assert_eq!(faults("a_test", body).len(), 1, "{body}");
        }
        for body in [
            "assert_eq!(KATS.len(), ALGORITHM_SELF_TESTS + IMPLEMENTATIONS.len());",
            "assert_eq!(oxi_implementation_count(), sum);",
            "assert_eq!(OPTIONAL_INPUT_KATS.len(), 18);",
            "assert_eq!(list.len(), 4);",
            "// assert_eq!(KATS.len(), 37); fast-one",
            "f(\"assert_eq!(KATS.len(), 37)\");",
            "let list = m.implementations().unwrap(); assert_eq!(code, 0);",
            "let list = f(KATS); assert_eq!(list.len(), 4);",
            "f(\"fast-one-more\", \"a fast-one\");",
        ] {
            assert_eq!(faults("a_test", body), Vec::<String>::new(), "{body}");
        }
        let call = "if fast::available() { f(a, fast, \"fast_b\") }";
        assert!(!is_in_a_literal(
            "fast",
            call,
            &blank_comments_and_literals(call)
        ));
        assert_eq!(
            faults(FAMILY_TABLE_TEST, "f(\"fast-one\");"),
            Vec::<String>::new()
        );
        let longer = format!("no_{FAMILY_TABLE_TEST}");
        assert_eq!(faults(&longer, "f(\"fast-one\");").len(), 1);
    }

    #[test]
    fn documentation_examples_are_the_fenced_lines() {
        let source =
            "//! text\n//! ```\n//! a();\n//! ```\n//! b\n/// ```rust\n/// c();\n/// ```\nd();\n";
        assert_eq!(documentation_examples(source), " a();\n c();\n");
    }

    #[test]
    fn module_named_for_an_operation_is_reported() {
        let found = |module: &str| {
            module_name_faults(
                "oxicrypt-sha-accel",
                &format!("pub mod {module} {{ }}\nmod sha256_private {{ }}"),
                &["SHA-256 compression"],
            )
        };
        assert_eq!(found("sha_ni"), Vec::<String>::new());
        assert_eq!(
            found("sha256_compress"),
            [
                "the module sha256_compress of oxicrypt-sha-accel is named for the operation \
                 SHA-256 compression"
            ]
        );
    }
}
