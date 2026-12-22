//! The interfaces, names and tests of the acceleration setting against the
//! rule that a later implementation, on any architecture, renames and recounts
//! nothing ("Adding an implementation" in `prd/module.md`).

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::slh_dsa_buffers::{
    blank_comments_and_literals, first_top_level, ident_at, keyword_at, matching_close,
    split_top_level,
};
use super::validated_configuration::Definition;
use super::{
    BTreeSet, Path, PathBuf, abi_version, code_tokens, fs, named_fn_body, read_source, source_root,
};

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

/// The one test in which a family writes the names of its implementations.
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

/// A `cargo test` command of the criteria: where the tests are, and the
/// part of a name that selects them.
#[derive(Debug, PartialEq, Eq)]
struct TestCommand {
    /// `None` for a command the criteria give for every crate concerned.
    package: Option<String>,
    /// The integration test file the command names.
    file: Option<String>,
    filter: Option<String>,
}

/// The `cargo test` commands in the criteria of the block of `isa` that select
/// tests by a name or a file. The block ends at the first line that is not a
/// criterion.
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
            let mut words = span.strip_prefix("cargo test ")?.split_whitespace();
            let mut command = TestCommand {
                package: None,
                file: None,
                filter: None,
            };
            while let Some(word) = words.next() {
                match word {
                    "--" => break,
                    "-p" => {
                        command.package =
                            words.next().filter(|p| *p != "<crate>").map(str::to_owned);
                    }
                    "--test" => command.file = words.next().map(str::to_owned),
                    "--features" => _ = words.next(),
                    _ if word.starts_with('-') => {}
                    _ => command.filter = Some(word.to_owned()),
                }
            }
            (command.file.is_some() || command.filter.is_some()).then_some(command)
        })
        .collect()
}

/// The names of the functions `code` marks `#[test]`.
fn test_functions(code: &str) -> Vec<&str> {
    code.match_indices("#[test]")
        .filter_map(|(at, _)| {
            let start = at + code[at..].find("fn ")? + 3;
            Some(ident_at(code, start))
        })
        .collect()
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
        let literal = |text: &str| is_integer(code_tokens(text).first());
        if is_count(a, &counts, &lists) && literal(b) || is_count(b, &counts, &lists) && literal(a)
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
            if is_count(left, &counts, &lists) && is_integer(code_tokens(right).first())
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

/// What makes a test, or a documentation example, depend on which
/// implementations exist. `text` is its source and `code` the same with
/// comments and literals blanked.
fn fixed_set_faults(what: &str, text: &str, code: &str, implementations: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = literal_count_comparisons(code)
        .into_iter()
        .map(|found| format!("{what} compares a count with a literal: {found}"))
        .collect();
    if !what.ends_with(FAMILY_TABLE_TEST) {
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

/// The text of every `.rs` file at or under `path`, build output left out.
fn rust_files(path: &Path) -> Vec<String> {
    if path.is_file() {
        return vec![
            fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display())),
        ];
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

/// The directories of the package `name`, or of every crate under `crates/`.
fn package_directories(root: &Path, name: Option<&str>) -> Vec<PathBuf> {
    let candidates = match name {
        None => fs::read_dir(root.join("crates"))
            .expect("crates/ is readable")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect(),
        Some("oxicrypt-cli") => vec![root.join("oxi")],
        Some(name) => ["crates", "", "tools"]
            .map(|parent| root.join(parent).join(name))
            .to_vec(),
    };
    candidates
        .into_iter()
        .filter(|dir| dir.join("Cargo.toml").is_file())
        .collect()
}

/// The names of the tests in `code` that hold an architecture word.
fn test_name_faults(code: &str) -> Vec<String> {
    test_functions(code)
        .into_iter()
        .filter_map(|name| {
            architecture_word(name).map(|word| format!("the test {name} holds `{word}`"))
        })
        .collect()
}

/// What is wrong in the tests the criteria name that exist in the tree at
/// `root`, and the names of the tests read.
fn named_test_faults(root: &Path, implementations: &[&str]) -> (Vec<String>, BTreeSet<String>) {
    let mut faults = Vec::new();
    let mut read = BTreeSet::new();
    for TestCommand {
        package,
        file,
        filter,
    } in &named_test_commands(&read_source("ISA.md"))
    {
        for name in filter.iter().chain(file) {
            if let Some(word) = architecture_word(name) {
                faults.push(format!(
                    "ISA.md names the test {name}, which holds `{word}`"
                ));
            }
        }
        for directory in package_directories(root, package.as_deref()) {
            let files = match file {
                Some(file) => rust_files(&directory.join("tests").join(format!("{file}.rs"))),
                None => rust_files(&directory),
            };
            for text in files {
                let code = blank_comments_and_literals(&text);
                let selected = test_functions(&code)
                    .into_iter()
                    .filter(|name| filter.as_ref().is_none_or(|f| name.contains(f.as_str())));
                for name in selected {
                    if let Some(word) = architecture_word(name) {
                        faults.push(format!("the test {name} holds `{word}`"));
                    }
                    let (Some(body), Some(blanked)) =
                        (test_body(&text, &code, name), named_fn_body(&code, name))
                    else {
                        faults.push(format!("the body of the test {name} is not found"));
                        continue;
                    };
                    faults.extend(fixed_set_faults(name, body, blanked, implementations));
                    read.insert(name.to_owned());
                }
            }
        }
    }
    (faults, read)
}

#[test]
fn acceleration_surface_is_architecture_neutral() {
    let root = source_root();
    let definition = Definition::read();
    let source = |dir: &str| rust_files(&root.join(dir)).join("\n");
    let mut faults = interface_faults(
        &read_source(&format!("crates/oxicrypt-ffi/abi/v{}.txt", abi_version())),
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
    let (test_faults, read) = named_test_faults(&root, &implementations);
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
        for text in rust_files(&root.join("crates").join(owner).join("src")) {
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

/// The body in `text` of the function `name`, found in `code`, the same text
/// with comments and literals blanked.
fn test_body<'a>(text: &'a str, code: &str, name: &str) -> Option<&'a str> {
    let body = named_fn_body(code, name)?;
    let start = body.as_ptr() as usize - code.as_ptr() as usize;
    text.get(start..start + body.len())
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
            ("pclmul_dispatch", "pclmul"),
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
             --test two`; `cargo test -p ffi --lib`\n\n**Next.**\n- [ ] `cargo test -p x --lib after`\n"
        );
        let command =
            |package: Option<&str>, file: Option<&str>, filter: Option<&str>| TestCommand {
                package: package.map(str::to_owned),
                file: file.map(str::to_owned),
                filter: filter.map(str::to_owned),
            };
        assert_eq!(
            named_test_commands(&isa),
            [
                command(Some("doc-guard"), None, Some("one")),
                command(None, Some("two"), None)
            ]
        );
        assert_eq!(named_test_commands("no block"), []);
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
        let call = "if pclmul::available() { f(a, pclmul, \"pclmul_b\") }";
        assert!(!is_in_a_literal(
            "pclmul",
            call,
            &blank_comments_and_literals(call)
        ));
        assert_eq!(
            faults(FAMILY_TABLE_TEST, "f(\"fast-one\");"),
            Vec::<String>::new()
        );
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
