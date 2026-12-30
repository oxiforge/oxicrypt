//! The accelerated implementations of the library, their dispatch sites and
//! self-tests, and the documents that describe them, against the rules of
//! `prd/module.md`.
//!
//! The checks read source text. They cover the accelerated crates that the
//! validated-configuration definition places in the library, and each takes
//! the files it reads as an argument, so that its controls run it over a
//! changed copy.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::{
    bodies, calls, changed, collapsed, owner, production_code, workspace_sources,
};
use super::slh_dsa_buffers::{
    blank_comments_and_literals, first_top_level, functions, ident_at, keyword_at, matching_close,
    split_top_level, unwiped_fields,
};
use super::validated_configuration::Definition;
use super::{BTreeMap, BTreeSet, fs, read_source, repo_root};
use oxicrypt_module::{Implementation, KatEntry};
use std::ffi::CStr;

const SHA_LIB: &str = "crates/oxicrypt-sha/src/lib.rs";
const SHA256: &str = "crates/oxicrypt-sha/src/sha256.rs";
const KECCAK: &str = "crates/oxicrypt-sha/src/keccak.rs";
const SELF_TESTS: &str = "crates/oxicrypt-sha/src/implementations.rs";
const SHA_ACCEL: &str = "crates/oxicrypt-sha-accel/src/lib.rs";
const KECCAK_ACCEL: &str = "crates/oxicrypt-keccak-accel/src/lib.rs";
const BLOCK: &str = "crates/oxicrypt-aes/src/block.rs";
const MODES: &str = "crates/oxicrypt-aes/src/modes.rs";
const AES_SELF_TESTS: &str = "crates/oxicrypt-aes/src/implementations.rs";
const AES_ACCEL: &str = "crates/oxicrypt-aes-accel/src/lib.rs";
const KDF: &str = "crates/oxicrypt-kdf/src/lib.rs";

/// Sources by their path from the root.
type Files = BTreeMap<String, String>;

fn workspace() -> Files {
    workspace_sources().into_iter().collect()
}

/// `files` with `from` in `file` made `to`.
fn with(files: &Files, file: &str, from: &str, to: &str) -> Files {
    let mut out = files.clone();
    out.insert(file.to_owned(), changed(&files[file], from, to));
    out
}

/// Whether every line of `file` is test code.
fn is_test_file(file: &str) -> bool {
    file.contains("/tests/") || file.ends_with("/tests.rs")
}

/// The production code of the files under `prefix`.
fn code_under<'a>(files: &'a Files, prefix: &str) -> Vec<(&'a str, String)> {
    files
        .iter()
        .filter(|(file, _)| file.starts_with(prefix) && !is_test_file(file))
        .map(|(file, src)| (file.as_str(), production_code(src)))
        .collect()
}

/// The production code of the files that name `krate`, or are of its package.
/// Outside its own crate an accelerated function is called by a path that
/// starts with the crate's name, so no other file can hold a call of one.
fn code_naming<'a>(files: &'a Files, krate: &str) -> Vec<(&'a str, String)> {
    let own = format!("crates/{}/", krate.replace('_', "-"));
    files
        .iter()
        .filter(|(file, _)| !is_test_file(file))
        .filter(|(file, src)| file.starts_with(&own) || src.contains(krate))
        .map(|(file, src)| (file.as_str(), production_code(src)))
        .collect()
}

fn assert_faults(found: &[String], expected: &str) {
    assert!(
        found.iter().any(|fault| fault.contains(expected)),
        "{expected:?} is not in {found:#?}"
    );
}

// ----- the implementations -----

/// An accelerated implementation: a public module of an accelerated crate.
struct Accelerated {
    /// As the definition and the code write it: `oxicrypt_sha_accel::sha_ni`.
    path: String,
    /// Its serving functions: the public functions besides the four that every
    /// module has.
    serving: Vec<String>,
}

impl Accelerated {
    /// The functions that run the implementation: the self-test and the
    /// serving ones.
    fn reaching(&self) -> Vec<String> {
        let mut out = self.serving.clone();
        out.push("self_test".to_owned());
        out
    }
}

/// The accelerated crate `name` as Rust writes it.
fn rust_name(name: &str) -> String {
    name.replace('-', "_")
}

/// The accelerated modules of the library's crates.
fn modules(definition: &Definition, files: &Files) -> Vec<Accelerated> {
    let mut out = Vec::new();
    for name in definition.accelerated_library_crates() {
        let code = production_code(&files[&format!("crates/{name}/src/lib.rs")]);
        for (at, word) in code.match_indices("pub mod ") {
            let module = ident_at(&code, at + word.len());
            let open = at + code[at..].find('{').expect("the module is in the file");
            let end = matching_close(&code, open).expect("the module closes");
            let serving = code[open..end]
                .match_indices("pub fn ")
                .map(|(p, word)| ident_at(&code[open..end], p + word.len()).to_owned())
                .filter(|f| !["available", "tested", "self_test", "served"].contains(&f.as_str()))
                .collect();
            out.push(Accelerated {
                path: format!("{}::{module}", rust_name(name)),
                serving,
            });
        }
    }
    out
}

/// Whether the definition lists the implementation at `module`. It must have
/// the module, listed or excluded: an excluded one has no entry and no
/// dispatch call that a changed copy could break.
fn is_listed(definition: &Definition, module: &str) -> bool {
    let holds = |entry: &super::validated_configuration::Implementation| {
        entry.module.as_deref() == Some(module)
    };
    let listed = definition.implementations.iter().any(holds);
    assert!(
        listed || definition.excluded.iter().any(holds),
        "the definition has no {module}"
    );
    listed
}

/// The lists of one crate, as the library compiles them.
#[derive(Clone)]
struct Lists {
    owner: &'static str,
    implementations: Vec<Implementation>,
    kats: Vec<KatEntry>,
}

/// The lists of every crate that has them.
fn lists() -> Vec<Lists> {
    vec![
        Lists {
            owner: "oxicrypt-sha",
            implementations: oxicrypt_sha::IMPLEMENTATIONS.to_vec(),
            kats: oxicrypt_sha::KATS.to_vec(),
        },
        Lists {
            owner: "oxicrypt-aes",
            implementations: oxicrypt_aes::IMPLEMENTATIONS.to_vec(),
            kats: oxicrypt_aes::KATS.to_vec(),
        },
    ]
}

pub(super) fn text(name: &CStr) -> &str {
    name.to_str().expect("a name in UTF-8")
}

/// The path that `field` holds in the first struct literal after `anchor` in
/// the sources of the crate `name`. A function pointer of a list does not say
/// which function it is, and its source does.
fn path_after(files: &Files, name: &str, anchor: &str, field: &str) -> String {
    let src = format!("crates/{name}/src/");
    files
        .iter()
        .filter(|(file, _)| file.starts_with(&src) && !is_test_file(file))
        .find_map(|(_, text)| {
            let (_, rest) = text.split_once(anchor)?;
            let (_, rest) = rest.split('}').next()?.split_once(field)?;
            Some(rest.split(',').next()?.trim().to_owned())
        })
        .unwrap_or_default()
}

/// The crates that have a list, by the definition.
fn owners(definition: &Definition) -> BTreeSet<&str> {
    definition
        .implementations
        .iter()
        .map(|i| i.owner.as_str())
        .collect()
}

/// The bodies of the function `run` of the crate `name`, by the last segment
/// of its path, and of each function of the same files it calls.
fn reached(files: &Files, name: &str, run: &str) -> String {
    let code = code_under(files, &format!("crates/{name}/src/"));
    let function = run.rsplit("::").next().unwrap_or(run);
    let mut out = String::new();
    for (_, text) in &code {
        for body in bodies(text, function) {
            out.push_str(body);
            for (callee, ..) in functions(text) {
                if !calls(body, &callee).is_empty() {
                    out.extend(bodies(text, &callee));
                }
            }
        }
    }
    out
}

fn self_test_faults(definition: &Definition, lists: &[Lists], files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    let have: BTreeSet<&str> = lists.iter().map(|l| l.owner).collect();
    if have != owners(definition) {
        out.push(format!("the crates with lists are {have:?}"));
    }
    for list in lists {
        let name = list.owner;
        let stated: Vec<_> = definition
            .implementations
            .iter()
            .filter(|i| i.owner == name)
            .collect();
        let found: Vec<_> = list
            .implementations
            .iter()
            .map(|e| (text(e.algorithm), text(e.name), e.accelerated))
            .collect();
        let due: Vec<_> = stated
            .iter()
            .map(|i| (i.operation.as_str(), i.name.as_str(), i.module.is_some()))
            .collect();
        if due != found {
            out.push(format!(
                "the list of {name} is {found:?}, and the definition's {due:?}"
            ));
        }
        for (entry, stated) in list.implementations.iter().zip(&stated) {
            let what = text(entry.name);
            if let Some(module) = &stated.module {
                let reads = path_after(files, name, &format!("name: c\"{what}\""), "tested: ");
                if reads != format!("{module}::tested") {
                    out.push(format!(
                        "{name}: {what} reads {reads}, not that of {module}"
                    ));
                }
            }
            let named = list.kats.iter().filter(|k| k.name == entry.self_test);
            let named = named.count();
            if named != 1 {
                out.push(format!(
                    "{name}: {what} names {:?}, which {named} entries of `KATS` have",
                    entry.self_test
                ));
                continue;
            }
            let anchor = format!("name: \"{}\"", entry.self_test);
            let body = reached(files, name, &path_after(files, name, &anchor, "run: "));
            let runs: Vec<&String> = definition
                .implementations
                .iter()
                .filter_map(|i| i.module.as_ref())
                .filter(|module| body.contains(&format!("{module}::self_test(")))
                .collect();
            if runs != stated.module.iter().collect::<Vec<_>>() {
                out.push(format!(
                    "{name}: the self-test of {what} runs that of {runs:?}"
                ));
            }
        }
    }
    let listed: BTreeSet<&String> = definition
        .implementations
        .iter()
        .filter_map(|i| i.module.as_ref())
        .collect();
    for module in modules(definition, files) {
        if !listed.contains(&module.path) {
            let called = callers(files, &module.path, &module.serving);
            out.extend(called.map(|call| format!("{call}, which no entry stands for")));
        }
    }
    out
}

/// Each call in `files` of one of the `functions` of the module `path`.
fn callers(files: &Files, path: &str, functions: &[String]) -> impl Iterator<Item = String> {
    let krate = path.split("::").next().unwrap_or(path);
    let mut out = Vec::new();
    for (file, code) in code_naming(files, krate) {
        for function in functions {
            if code.contains(&format!("{path}::{function}(")) {
                out.push(format!("{file} calls {path}::{function}"));
            }
        }
    }
    out.into_iter()
}

/// Every entry of a list names one entry of its crate's `KATS`, which runs
/// the self-test of that implementation; the lists are the definition's; and
/// no dispatch site calls an implementation no list holds.
#[test]
fn every_implementation_has_its_self_test() {
    let definition = Definition::read();
    let files = workspace();
    let compiled = lists();
    let faults = self_test_faults(&definition, &compiled, &files);
    assert_eq!(faults, Vec::<String>::new());
    assert_wrong_self_tests_are_found(&definition, &compiled, &files);
}

/// The rules on the entries and the self-tests find each fault planted in the
/// tree, whatever `definition` excludes from it.
fn assert_wrong_self_tests_are_found(definition: &Definition, compiled: &[Lists], files: &Files) {
    let changed_list = |change: fn(&mut Lists)| {
        let mut copy = compiled.to_vec();
        change(&mut copy[0]);
        self_test_faults(definition, &copy, files)
    };
    assert_faults(
        &changed_list(|list| list.implementations[0].self_test = "no such entry"),
        "which 0 entries",
    );
    assert_faults(
        &changed_list(|list| list.implementations[0].name = c"sha"),
        "the list of oxicrypt-sha is",
    );
    let changed_source = |from: &str, to: &str| {
        let copy = with(files, SHA_LIB, from, to);
        self_test_faults(definition, compiled, &copy)
    };
    if is_listed(definition, "oxicrypt_sha_accel::sha_ni") {
        assert_faults(
            &changed_source(
                "run: implementations::self_test_compression_sha_ni",
                "run: implementations::self_test_compression_portable",
            ),
            "the self-test of sha-ni runs that of []",
        );
        assert_faults(
            &changed_source(
                "tested: oxicrypt_sha_accel::sha_ni::tested",
                "tested: oxicrypt_sha_accel::other::tested",
            ),
            "sha-ni reads oxicrypt_sha_accel::other::tested",
        );
        let mut unlisted = Definition::read();
        unlisted.implementations.retain(|i| i.module.is_none());
        assert_faults(
            &self_test_faults(&unlisted, compiled, files),
            "sha256.rs calls oxicrypt_sha_accel::sha_ni::compress256, which no entry stands for",
        );
    }
    let [pclmul, aes_ni] = ["oxicrypt_aes_accel::pclmul", "oxicrypt_aes_accel::aes_ni"];
    if is_listed(definition, pclmul) {
        let other_self_test = with(
            files,
            AES_SELF_TESTS,
            &format!("{pclmul}::self_test("),
            &format!("{aes_ni}::self_test("),
        );
        // The rule compares with the listed modules, so one that is excluded
        // is not named as the one that runs.
        let runs = if is_listed(definition, aes_ni) {
            format!("[{aes_ni:?}]")
        } else {
            "[]".to_owned()
        };
        assert_faults(
            &self_test_faults(definition, compiled, &other_self_test),
            &format!("oxicrypt-aes: the self-test of pclmul runs that of {runs}"),
        );
    }
}

/// The first statement of an implementation self-test of `oxicrypt-aes`, and
/// the body of the function it calls, white space collapsed.
const STATE_CHECK: &str = "require_started()?;";
const STATE_CHECK_BODY: &str = "{ require_self_test_started().map_err(|_| SelfTestFailure) }";

/// The `entries` of the source `src` whose first statement is not the check of
/// the module state, and the function of that check when it does another thing.
/// An attribute on the statement makes it another one.
fn state_check_faults(src: &str, entries: &[String]) -> Vec<String> {
    let code = blank_comments_and_literals(src);
    let mut out = Vec::new();
    let checks = bodies(&code, "require_started");
    if !matches!(checks[..], [body] if collapsed(body) == STATE_CHECK_BODY) {
        out.push(format!("require_started is {checks:?}"));
    }
    for entry in entries {
        let found = bodies(&code, entry);
        if found.is_empty() {
            out.push(format!("{entry:?} is not in the source"));
        }
        for body in found {
            if !body[1..].trim_start().starts_with(STATE_CHECK) {
                out.push(format!("{entry} does not check the module state first"));
            }
        }
    }
    out
}

/// The functions that `KATS` of the crate of `list` runs for the entries of
/// its `IMPLEMENTATIONS`, without their module.
fn self_test_functions(files: &Files, list: &Lists) -> Vec<String> {
    let run = |entry: &Implementation| {
        let anchor = format!("name: \"{}\"", entry.self_test);
        let path = path_after(files, list.owner, &anchor, "run: ");
        path.rsplit("::").next().unwrap_or_default().to_owned()
    };
    list.implementations.iter().map(run).collect()
}

/// Each implementation self-test of `oxicrypt-aes` checks the module state
/// before it reads the probe, expands a key or runs its implementation.
#[test]
fn implementation_self_tests_check_the_module_state_first() {
    let files = workspace();
    let compiled = lists();
    let list = compiled.iter().find(|list| list.owner == "oxicrypt-aes");
    let entries = self_test_functions(&files, list.expect("the lists of oxicrypt-aes"));
    assert!(!entries.is_empty());
    let definition = Definition::read();
    for (module, function) in [
        (Some("oxicrypt_aes_accel::aes_ni"), "self_test_block_aes_ni"),
        (None, "self_test_block_portable"),
        (
            Some("oxicrypt_aes_accel::pclmul"),
            "self_test_multiplication_pclmul",
        ),
        (None, "self_test_multiplication_portable"),
    ] {
        if module.is_none_or(|module| is_listed(&definition, module)) {
            assert!(entries.iter().any(|entry| entry == function), "{function}");
        }
    }
    let faults = state_check_faults(&files[AES_SELF_TESTS], &entries);
    assert_eq!(faults, Vec::<String>::new());
}

#[test]
fn a_late_or_missing_state_check_is_found() {
    let helper = "fn require_started() -> Result<(), SelfTestFailure> {
        require_self_test_started().map_err(|_| SelfTestFailure)
    }";
    let faults = |helper: &str, body: &str| {
        let src = format!(
            "{helper}
            fn first() -> Result<(), SelfTestFailure> {{ require_started()?; run() }}
            fn second() -> Result<(), SelfTestFailure> {{ {body} }}"
        );
        state_check_faults(&src, &["first".to_owned(), "second".to_owned()])
    };
    for body in [
        "require_started()?; outcome(self_test(|run| run()))",
        "// The state comes first.\n require_started()?;\n run()",
        "/* The state. */ require_started()?; run()",
    ] {
        assert_eq!(faults(helper, body), Vec::<String>::new(), "{body}");
    }
    for body in [
        "run()",
        "if available() { require_started()?; } run()",
        "outcome(self_test(|run| { require_started()?; run() }))",
        "let vector = VECTOR; require_started()?; run()",
        "// require_started()?;\n run()",
        "/* require_started()?; */ run()",
        "\"require_started()?;\"; run()",
        "#[cfg(test)] require_started()?; run()",
        "let _ = require_started(); run()",
    ] {
        assert_eq!(
            faults(helper, body),
            ["second does not check the module state first"],
            "{body}"
        );
    }

    let checked = "require_started()?; run()";
    let conditional = "fn require_started() -> Result<(), SelfTestFailure> {
        if available() { require_self_test_started().map_err(|_| SelfTestFailure) } else { Ok(()) }
    }";
    for helper in [conditional, ""] {
        assert_faults(&faults(helper, checked), "require_started is");
    }
    assert_faults(
        &state_check_faults(helper, &["third".to_owned()]),
        "\"third\" is not in the source",
    );
}

/// Where an implementation the definition excludes is still reached: a list
/// that holds it, and a call of its self-test or of one of its serving
/// functions. An entry of `KATS` can run the self-test only through a call.
fn excluded_faults(definition: &Definition, lists: &[Lists], files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    let modules = modules(definition, files);
    for entry in &definition.excluded {
        let name = &entry.name;
        let path = entry.module.as_ref().expect("an excluded entry has one");
        for list in lists {
            if list.implementations.iter().any(|i| text(i.name) == name) {
                out.push(format!("the list of {} holds {name}", list.owner));
            }
        }
        let module = modules.iter().find(|module| module.path == *path);
        let module = module.unwrap_or_else(|| panic!("no accelerated crate has {path}"));
        out.extend(callers(files, path, &module.reaching()));
    }
    out
}

/// `definition` with the entry of the module `path` moved to the excluded
/// ones, and the entry's name. `None` when it is there already.
fn excluding(mut definition: Definition, path: &str) -> Option<(Definition, String)> {
    let is_it =
        |i: &super::validated_configuration::Implementation| i.module.as_deref() == Some(path);
    let Some(at) = definition.implementations.iter().position(is_it) else {
        assert!(
            definition.excluded.iter().any(is_it),
            "the definition has no entry of {path}"
        );
        return None;
    };
    let entry = definition.implementations.remove(at);
    let name = entry.name.clone();
    definition.excluded.push(entry);
    Some((definition, name))
}

/// `lists` without the entry of `name` and its self-test.
fn unlisted(lists: &[Lists], name: &str) -> Vec<Lists> {
    let mut lists = lists.to_vec();
    for list in &mut lists {
        let entry = list.implementations.iter().find(|i| text(i.name) == name);
        if let Some(self_test) = entry.map(|i| i.self_test) {
            list.kats.retain(|kat| kat.name != self_test);
        }
        list.implementations.retain(|i| text(i.name) != name);
    }
    lists
}

/// `files` without the calls of the `functions` of the module `path`.
fn uncalled(files: &Files, path: &str, functions: &[String]) -> Files {
    let mut files = files.clone();
    for function in functions {
        let call = format!("{path}::{function}(");
        for source in files.values_mut().filter(|src| src.contains(&call)) {
            *source = source.replace(&call, "removed(");
        }
    }
    files
}

/// Nothing reaches what `stated` excludes, and each implementation it does not
/// exclude is found when it is excluded in the definition alone, or with its
/// entry, its self-test or one call left.
fn assert_exclusions_hold(stated: impl Fn() -> Definition, compiled: &[Lists], files: &Files) {
    assert_eq!(
        excluded_faults(&stated(), compiled, files),
        Vec::<String>::new()
    );
    for module in modules(&stated(), files) {
        // One that is excluded has nothing to leave: the check above is of it.
        let Some((definition, name)) = excluding(stated(), &module.path) else {
            continue;
        };
        let removed = unlisted(compiled, &name);
        let whole = compiled.to_vec();
        let functions = module.reaching();
        let none = uncalled(files, &module.path, &functions);
        let owner = definition.excluded.last().map(|entry| &entry.owner);
        let owner = owner.expect("the entry that was moved");
        let in_list = format!("the list of {owner} holds {name}");
        let calls: Vec<String> = functions
            .iter()
            .map(|function| format!(" calls {}::{function}", module.path))
            .collect();
        let every = [&[in_list.clone()][..], &calls].concat();

        let mut trees = vec![
            (&removed, none.clone(), Vec::new()),
            (&whole, none, vec![in_list]),
            (&whole, files.clone(), every),
        ];
        for (function, call) in functions.iter().zip(calls) {
            let mut others = functions.clone();
            others.retain(|other| other != function);
            let tree = uncalled(files, &module.path, &others);
            trees.push((&removed, tree, vec![call]));
        }
        for (lists, files, left) in trees {
            let faults = excluded_faults(&definition, lists, &files);
            let is_found = |due: &String| faults.iter().any(|fault| fault.ends_with(due));
            let is_each = left.len() == faults.len() && left.iter().all(is_found);
            assert!(is_each, "{name}: {left:?} is not {faults:?}");
        }
    }
}

/// An excluded implementation stands in no list, and nothing calls its
/// self-test or a serving function of it. The same is asked of a copy of the
/// tree for each implementation the definition does not exclude, with it
/// excluded as `prd/module.md` says. The function that ran its self-test goes
/// with the entry of `KATS`: unused, it would not pass the lints. In each copy
/// the rules on the entries, the self-tests and the calls hold, and find what
/// is planted.
#[test]
fn an_excluded_implementation_is_reached_by_nothing() {
    let files = workspace();
    let compiled = lists();
    assert_exclusions_hold(Definition::read, &compiled, &files);
    for module in modules(&Definition::read(), &files) {
        let Some((definition, name)) = excluding(Definition::read(), &module.path) else {
            continue;
        };
        let lists = unlisted(&compiled, &name);
        let tree = uncalled(&files, &module.path, &module.reaching());
        let mut faults = self_test_faults(&definition, &lists, &tree);
        faults.extend(call_faults(&definition, &tree));
        faults.extend(sponge4_faults(&definition, &tree));
        assert_eq!(faults, Vec::<String>::new());
        assert_wrong_self_tests_are_found(&definition, &lists, &tree);
        assert_wrong_calls_are_found(&definition, &tree);
        let excluded = || {
            let copy = excluding(Definition::read(), &module.path);
            copy.expect("the definition has an entry of it").0
        };
        assert_exclusions_hold(excluded, &lists, &tree);
    }
}

// ----- the calls -----

/// The one file outside the accelerated crates, tests aside, that reads their
/// served-call counters: the ACVP harness's, which names the implementations
/// that served a vector set.
pub(super) const COUNTER_READER: &str = "acvp-harness/src/acceleration.rs";

/// What is wrong in how `files` use the accelerated modules. Outside its own
/// crate a module is named by its full path alone, so that no import or
/// alias hides a call.
fn call_faults(definition: &Definition, files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    let modules = modules(definition, files);
    let lists = &definition.implementations;
    let owned = |module: &Accelerated, file: &str| {
        lists.iter().any(|i| {
            i.module.as_ref() == Some(&module.path)
                && file.starts_with(&format!("crates/{}/", i.owner))
        })
    };
    let mut self_tests: BTreeSet<String> = BTreeSet::new();
    let mut sites: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();

    for name in definition.accelerated_library_crates() {
        let own = format!("crates/{name}/");
        let krate = rust_name(name);
        for (file, text) in code_naming(files, &krate) {
            if file.starts_with(&own) {
                if text.contains("acceleration()") {
                    out.push(format!("{file} reads the setting"));
                }
                for (callee, caller) in [("has_instructions", "probe"), ("probe", "available")] {
                    for at in calls(&text, callee) {
                        if owner(&text, at) != caller {
                            out.push(format!("{file}: {} calls {callee}", owner(&text, at)));
                        }
                    }
                }
                continue;
            }
            for (at, _) in text.match_indices(&krate) {
                let path: String = text[at..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == ':')
                    .collect();
                let function = owner(&text, at);
                let known = modules
                    .iter()
                    .find_map(|m| Some((m, path.strip_prefix(&m.path)?.strip_prefix("::")?)));
                let Some((module, item)) = known else {
                    out.push(format!("{file}: {function} names {path}"));
                    continue;
                };
                let place = format!("{file}: {function} calls {path}");
                match item {
                    "available" | "tested" => {}
                    "served" if file == COUNTER_READER => {}
                    "self_test" => {
                        if !self_tests.insert(module.path.clone()) {
                            out.push(format!("{place}, and so does another place"));
                        }
                        if !owned(module, file) {
                            out.push(format!("{place}, outside the crate that lists it"));
                        }
                    }
                    _ if module.serving.iter().any(|f| f == item) => {
                        let before = collapsed(&text[..at]);
                        let guarded = GUARDS.iter().any(|guard| before.ends_with(guard));
                        let after_another = before.ends_with(") ||");
                        if !owned(module, file) || !(guarded || after_another) {
                            out.push(format!("{place}, and is no dispatch site"));
                            continue;
                        }
                        sites
                            .entry((file.to_owned(), function))
                            .or_default()
                            .push(module.path.clone());
                    }
                    _ => out.push(format!("{file}: {function} names {path}")),
                }
            }
        }
    }

    // A site tries every accelerated implementation of its operation, in
    // list order, and each is tried somewhere.
    let mut tried = BTreeSet::new();
    for ((file, function), order) in &sites {
        tried.extend(order.iter().cloned());
        let operation = lists
            .iter()
            .find(|i| i.module.as_ref() == order.first())
            .map(|i| &i.operation);
        let due: Vec<String> = lists
            .iter()
            .filter(|i| Some(&i.operation) == operation)
            .filter_map(|i| i.module.clone())
            .collect();
        if *order != due {
            out.push(format!("{file}: {function} tries {order:?}, not {due:?}"));
        }
    }
    for entry in lists {
        if let Some(module) = &entry.module
            && !tried.contains(module)
        {
            out.push(format!("no dispatch site tries {module}"));
        }
    }
    out
}

/// The code that stands before the first serving call of a dispatch site. The
/// second makes the block the call writes to, with the setting on alone.
const GUARDS: [&str; 2] = [
    "if acceleration() == Acceleration::On &&",
    "if acceleration() == Acceleration::On { \
     let mut out = WipedBlock::new(WipedBuffer::GcmGhashOperand); if",
];

/// The manifest of the workspace and of each package with a source in `files`.
fn manifests(files: &Files) -> Files {
    let packages: BTreeSet<&str> = files
        .keys()
        .filter_map(|file| Some(file.split_once("/src/")?.0))
        .collect();
    packages
        .iter()
        .map(|package| format!("{package}/Cargo.toml"))
        .chain(["Cargo.toml".to_owned()])
        .filter_map(|file| {
            let text = fs::read_to_string(repo_root().join(&file)).ok()?;
            Some((file, text))
        })
        .collect()
}

/// The manifests that give an accelerated crate another name.
fn rename_faults(definition: &Definition, manifests: &Files) -> Vec<String> {
    let mut out = Vec::new();
    for (file, text) in manifests {
        let text: String = text.split_whitespace().collect();
        let text = text.replace('\'', "\"");
        for name in definition.accelerated_library_crates() {
            if text.contains(&format!("package=\"{name}\"")) {
                out.push(format!("{file} renames {name}"));
            }
        }
    }
    out
}

/// Outside test code a serving function is called only at a dispatch site of
/// its operation, which reads the setting first; a `self_test` is called once,
/// in the crate that lists the implementation; a probe's decision only by its
/// probe.
///
/// The scan reads the crates by their names. A dependency renamed with
/// `package =` would hide a call from it, so no manifest may rename one. It
/// skips test files by their name alone, `tests.rs` or a `tests` directory.
#[test]
fn accelerated_functions_are_called_only_at_dispatch() {
    let definition = Definition::read();
    let files = workspace();
    assert_eq!(call_faults(&definition, &files), Vec::<String>::new());

    let manifests = manifests(&files);
    assert!(manifests.contains_key("Cargo.toml"));
    assert!(manifests.contains_key("crates/oxicrypt-sha/Cargo.toml"));
    assert_eq!(rename_faults(&definition, &manifests), Vec::<String>::new());
    for (file, section) in [
        ("Cargo.toml", "\n[workspace.dependencies]\n"),
        ("crates/oxicrypt-kdf/Cargo.toml", "\n[dependencies]\n"),
    ] {
        for quote in ['"', '\''] {
            let renamed =
                format!("{section}fast = {{ package = {quote}oxicrypt-sha-accel{quote} }}\n");
            assert_faults(
                &rename_faults(&definition, &with(&manifests, file, section, &renamed)),
                &format!("{file} renames oxicrypt-sha-accel"),
            );
        }
    }

    assert_wrong_calls_are_found(&definition, &files);
}

/// The rules on the calls find each fault planted in `files`, whatever
/// `definition` excludes from them.
fn assert_wrong_calls_are_found(definition: &Definition, files: &Files) {
    let planted = |file: &str, body: &str| {
        let mut copy = files.clone();
        copy.insert(file.to_owned(), format!("{}\n{body}\n", files[file]));
        call_faults(definition, &copy)
    };
    let call = "oxicrypt_sha_accel::sha_ni::compress256(&mut s, &b)";
    assert_faults(
        &planted(KDF, &format!("fn planted() {{ {call}; }}")),
        "oxicrypt-kdf/src/lib.rs: planted calls oxicrypt_sha_accel::sha_ni::compress256, and is \
         no dispatch site",
    );
    assert_faults(
        &planted(
            KDF,
            &format!(
                "fn planted() {{ if acceleration() == Acceleration::On && {call} {{ return; }} }}"
            ),
        ),
        "planted calls oxicrypt_sha_accel::sha_ni::compress256, and is no dispatch site",
    );
    assert_faults(
        &planted(KDF, "use oxicrypt_sha_accel::sha_ni as fast;"),
        "names oxicrypt_sha_accel::sha_ni",
    );
    assert_faults(
        &planted(
            KDF,
            "fn planted() { oxicrypt_sha_accel::sha_ni::served(); }",
        ),
        "planted names oxicrypt_sha_accel::sha_ni::served",
    );
    assert_faults(
        &planted(
            SHA256,
            "fn planted() { oxicrypt_sha_accel::sha_ni::self_test(|_| true); }",
        ),
        // Of an excluded one there is no other place, and none is right.
        if is_listed(definition, "oxicrypt_sha_accel::sha_ni") {
            "and so does another place"
        } else {
            "outside the crate that lists it"
        },
    );
    assert_faults(
        &planted(SHA_ACCEL, "fn planted() { sha_ni::has_instructions(w); }"),
        "planted calls has_instructions",
    );
    assert_faults(
        &planted(SHA_ACCEL, "fn planted() { acceleration() == On; }"),
        "reads the setting",
    );
    assert_unread_settings_are_found(definition, files);
}

/// The dispatch sites: the file, the serving function, the function that
/// calls it, and whether that is the only site of its implementation.
const SITES: [(&str, &str, &str, bool); 5] = [
    (
        SHA256,
        "oxicrypt_sha_accel::sha_ni::compress256",
        "compress256",
        true,
    ),
    (
        KECCAK,
        "oxicrypt_keccak_accel::avx2::permute_x4",
        "permute4",
        true,
    ),
    (
        BLOCK,
        "oxicrypt_aes_accel::aes_ni::encrypt_block",
        "encrypt_block_with",
        false,
    ),
    (
        BLOCK,
        "oxicrypt_aes_accel::aes_ni::decrypt_block",
        "decrypt_block_with",
        false,
    ),
    (
        MODES,
        "oxicrypt_aes_accel::pclmul::ghash_mul",
        "gf_mul",
        true,
    ),
];

/// Without the read of the setting a call is at no dispatch site.
fn assert_unread_settings_are_found(definition: &Definition, files: &Files) {
    for (file, call, site, only_site) in SITES {
        let (module, _) = call.rsplit_once("::").expect("a path");
        if !is_listed(definition, module) {
            continue;
        }
        let src = &files[file];
        let at = src.find(&format!("{call}(")).expect("the site calls it");
        let guard = src[..at]
            .rfind("acceleration() == Acceleration::On")
            .expect("the site reads the setting");
        let mut unread = files.clone();
        unread.insert(file.to_owned(), format!("{}{}", &src[..guard], &src[at..]));
        let found = call_faults(definition, &unread);
        assert_faults(
            &found,
            &format!("{site} calls {call}, and is no dispatch site"),
        );
        if only_site {
            assert_faults(&found, &format!("no dispatch site tries {module}"));
        }
    }
}

// ----- the working values -----

/// Types a function of an accelerated crate may take or return by value. A
/// limit of the scan: a scalar parameter is not checked for what is passed in
/// it.
const SCALARS: [&str; 7] = ["bool", "i32", "u8", "u32", "u64", "usize", "()"];

/// The locals named `round` that may stand outside an aggregate: the
/// function, the binding as it is written, and every other use of the name.
/// Each counts rounds and holds no secret. A scalar type alone says nothing: a
/// `u64` can hold half a key.
const COUNTERS: [(&str, &str, [&str; 3]); 2] = [
    (
        "crates/oxicrypt-aes-accel/src/lib.rs: encrypt_on_aes_instructions",
        "mut round: usize = 1",
        ["while round < rk.len() - 1 {", "&rk[round]", "round += 1;"],
    ),
    (
        "crates/oxicrypt-aes-accel/src/lib.rs: decrypt_on_aes_instructions",
        "mut round: usize = rk.len() - 2",
        ["while round > 0 {", "&rk[round]", "round -= 1;"],
    ),
];

/// The parameters of the function whose body starts at `body` in `text`, each
/// as its pattern and type.
fn parameters(text: &str, body: usize) -> Vec<(String, String)> {
    let at = text[..body].rfind("fn ").unwrap_or(0);
    let Some(open) = text[at..].find('(').map(|p| at + p) else {
        return Vec::new();
    };
    let close = matching_close(text, open).unwrap_or(open);
    split_top_level(&text[open + 1..close])
        .into_iter()
        .map(|part| {
            let (name, ty) = part.split_once(':').unwrap_or((part, ""));
            (collapsed(name), collapsed(ty))
        })
        .collect()
}

/// The functions of `text` with a `target_feature` attribute, as the offsets
/// of their bodies.
fn target_feature_functions(text: &str) -> BTreeSet<usize> {
    let all = functions(text);
    text.match_indices("#[target_feature")
        .filter_map(|(at, _)| {
            all.iter()
                .map(|(_, _, start, _)| *start)
                .filter(|start| *start > at)
                .min()
        })
        .collect()
}

/// `code`, with literals blanked, without the attribute that stands on every
/// item of the x86-64 code. It removes no wipe on the one architecture that
/// has the code.
fn on_x86_64(code: &str) -> String {
    let attribute = blank_comments_and_literals("#[cfg(target_arch = \"x86_64\")]");
    code.replace(&attribute, "")
}

/// Every value outside a zeroized aggregate that the functions carrying
/// `target_feature` in the accelerated crates of the library, and the
/// functions of the same crate they call, take or bind. An aggregate is looked
/// up by its name in the whole crate, so aggregate names are unique in a
/// crate.
fn working_value_faults(definition: &Definition, files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    for name in definition.accelerated_library_crates() {
        let prefix = format!("crates/{name}/src/");
        // The files of the crate as one text, so that a helper is found in
        // whichever file it stands, and where each file starts in it.
        let mut text = String::new();
        let mut starts = Vec::new();
        for (file, code) in code_under(files, &prefix) {
            starts.push((text.len(), file));
            text.push_str(&on_x86_64(&code));
            text.push('\n');
        }
        // The aggregates and their destructors, with every other attribute in
        // place: a wipe under one is not in every build.
        let whole: String = files
            .iter()
            .filter(|(file, _)| file.starts_with(&prefix) && !is_test_file(file))
            .map(|(_, src)| on_x86_64(&blank_comments_and_literals(src)))
            .collect();
        // Either keeps a destructor from running. No crate needs one, so the
        // name is refused wherever it stands, an import under another name
        // included. The scan refuses these two names and no other way to skip
        // a destructor.
        for word in ["forget", "ManuallyDrop"] {
            if whole
                .match_indices(word)
                .any(|(at, _)| keyword_at(&whole, at, word))
            {
                out.push(format!("{name} names `{word}`"));
            }
        }
        let all = functions(&text);
        let mut due = target_feature_functions(&text);
        if due.is_empty() {
            out.push(format!("no function of {name} carries `target_feature`"));
        }
        loop {
            let more: Vec<usize> = all
                .iter()
                .filter(|(_, _, start, _)| !due.contains(start))
                .filter(|(callee, ..)| {
                    all.iter()
                        .filter(|(_, _, start, _)| due.contains(start))
                        .any(|(_, _, start, end)| !calls(&text[*start..*end], callee).is_empty())
                })
                .map(|(_, _, start, _)| *start)
                .collect();
            if more.is_empty() {
                break;
            }
            due.extend(more);
        }
        for (function, returns, start, end) in &all {
            if !due.contains(start) {
                continue;
            }
            let file = starts.iter().rfind(|(at, _)| at < start);
            let place = format!("{}: {function}", file.map_or("", |(_, file)| file));
            if !returns.is_empty() && !SCALARS.contains(&returns.as_str()) {
                out.push(format!("{place} returns {returns}"));
            }
            for (parameter, ty) in parameters(&text, *start) {
                if !ty.starts_with('&') && !SCALARS.contains(&ty.as_str()) {
                    out.push(format!("{place} takes {parameter} by value, a {ty}"));
                }
            }
            out.extend(binding_faults(&place, &whole, &text[*start..*end]));
        }
    }
    out
}

/// The bindings of `body` that hold anything but one of [`COUNTERS`] or an
/// aggregate that `whole`, the text of the crate, zeroizes on drop in every
/// build.
fn binding_faults(place: &str, whole: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, word) in body.match_indices("let ") {
        if !keyword_at(body, at, "let") {
            continue;
        }
        let end = first_top_level(body, at, b"{;").unwrap_or(body.len());
        let statement = collapsed(&body[at + word.len()..end]);
        let counter = COUNTERS
            .iter()
            .find(|(function, binding, _)| (*function, *binding) == (place, &statement));
        if let Some((_, binding, uses)) = counter {
            let mut rest = collapsed(body).replacen(binding, ";", 1);
            for known in uses {
                rest = rest.replace(known, ";");
            }
            if rest
                .match_indices("round")
                .any(|(at, _)| keyword_at(&rest, at, "round"))
            {
                out.push(format!("{place} uses round as more than a counter"));
            }
            continue;
        }
        let (pattern, value) = statement.split_once('=').unwrap_or((&statement, ""));
        let aggregate = value.trim();
        let is_literal = body.as_bytes().get(end) == Some(&b'{')
            && aggregate.starts_with(|c: char| c.is_ascii_uppercase())
            && ident_at(aggregate, 0).len() == aggregate.len();
        if !is_literal {
            out.push(format!("{place} binds {pattern}outside an aggregate"));
            continue;
        }
        // Another of the name, in any module, would be taken for this one.
        let declared = format!("struct {aggregate}");
        let of_the_name = whole
            .match_indices(&declared)
            .filter(|(at, _)| ident_at(whole, at + "struct ".len()) == aggregate)
            .count();
        if of_the_name > 1 {
            out.push(format!(
                "{place}: {of_the_name} structs are named {aggregate}"
            ));
        }
        for (name, field) in unwiped_fields(whole, aggregate) {
            out.push(format!("{place}: {name} does not zeroize {field}"));
        }
    }
    // A loop, a match or a closure binds a value as a `let` does. A loop here
    // runs over numbers.
    for (at, _) in body.match_indices("for ") {
        if !keyword_at(body, at, "for") {
            continue;
        }
        let head = &body[at..body[at..].find('{').map_or(body.len(), |p| at + p)];
        let over = head.split_once(" in ").map_or("", |(_, over)| over);
        // The two calls that make a range of numbers from numbers.
        let numbers = over.replace("black_box(", "(").replace(".step_by(", "(");
        let is_numbers =
            !over.is_empty() && !numbers.contains(|c: char| c.is_ascii_lowercase() || c == '&');
        if !is_numbers {
            out.push(format!("{place} loops over {}", over.trim()));
        }
    }
    for word in ["match", "if let", "while let", "move"] {
        if body
            .match_indices(word)
            .any(|(at, _)| keyword_at(body, at, word))
        {
            out.push(format!("{place} holds a `{word}`"));
        }
    }
    if body.contains('|') {
        out.push(format!("{place} holds a closure"));
    }
    out
}

/// A function on processor instructions keeps every working value in one
/// aggregate that is zeroized when it drops, and so do the functions it calls.
///
/// This checks the form of the source: what is bound, taken by value and
/// zeroized. It cannot see the copies the compiler makes in registers and on
/// the stack, which only the compiled code shows.
#[test]
fn accelerated_code_keeps_working_values_in_a_zeroized_aggregate() {
    let definition = Definition::read();
    let files = workspace();
    assert_eq!(
        working_value_faults(&definition, &files),
        Vec::<String>::new()
    );

    let faults = |file: &str, from: &str, to: &str| {
        working_value_faults(&definition, &with(&files, file, from, to))
    };
    let round = "fn round<const FROM: usize, const TO: usize>(s: &mut Working, round: usize) {";
    for (planted, fault) in [
        (
            "let t: __m256i = s.row[0];",
            "round binds t: __m256i outside an aggregate",
        ),
        ("let t = s.row[0];", "round binds t outside an aggregate"),
        ("for t in s.row { f(t); }", "round loops over s.row"),
    ] {
        assert_faults(
            &faults(KECCAK_ACCEL, round, &format!("{round} {planted}")),
            fault,
        );
    }
    assert_values_outside_the_block_aggregate_are_found(&definition, &files);
    // A wipe that only a test build compiles, and none.
    for (file, aggregate, wipe, field) in [
        (
            SHA_ACCEL,
            "Working",
            "zeroize_m128(&mut self.saved);",
            "saved",
        ),
        (
            KECCAK_ACCEL,
            "Working",
            "zeroize_m256(&mut self.row);",
            "row",
        ),
        (
            AES_ACCEL,
            "BlockWorking",
            "zeroize_m128(&mut self.key);",
            "key",
        ),
        (
            AES_ACCEL,
            "ProductWorking",
            "zeroize_m128(&mut self.factors);",
            "factors",
        ),
    ] {
        let wipe = format!("oxicrypt_zeroize::{wipe}");
        for other in [format!("#[cfg(test)]\n{wipe}"), String::new()] {
            assert_faults(
                &faults(file, &wipe, &other),
                &format!("{aggregate} does not zeroize {field}"),
            );
        }
    }
    // A wipe of a part of a field.
    let whole = "zeroize_m256(self.lanes.as_flattened_mut());";
    for part in [
        "zeroize_m256(&mut <[[_; LANES]]>::as_flattened_mut(&mut self.lanes)[..25]);",
        "zeroize_m256(&mut self.lanes.as_flattened_mut()[..25]);",
        "zeroize_m256(&mut self.lanes[0]);",
        "zeroize_m256(first(&mut self.lanes));",
    ] {
        assert_faults(
            &faults(KECCAK_ACCEL, whole, part),
            "Working does not zeroize lanes",
        );
    }
    assert_faults(
        &faults(
            SHA_ACCEL,
            "fn schedule<const AT: usize>(s: &mut Working)",
            "fn schedule<const AT: usize>(s: &mut Working, w: __m128i)",
        ),
        "schedule takes w by value, a __m128i",
    );
    assert_faults(
        &faults(
            SHA_ACCEL,
            "fn word(block: &[u8; 64], i: usize)",
            "fn word(block: [u8; 64], i: usize)",
        ),
        "word takes block by value",
    );
    let mut unread = files.clone();
    unread.insert(KECCAK_ACCEL.to_owned(), String::new());
    assert_faults(
        &working_value_faults(&definition, &unread),
        "no function of oxicrypt-keccak-accel carries `target_feature`",
    );
}

/// The scan of the AES block function, with a value or a destructor changed.
fn assert_values_outside_the_block_aggregate_are_found(definition: &Definition, files: &Files) {
    let decryption = "fn decrypt_on_aes_instructions(rk: &[[u8; 16]], block: &mut [u8; 16]) {";
    let half = "u64::from_le_bytes(bytes.as_chunks::<8>().0[i])";
    let last = "store(&s.state[0], block);";
    for (from, to, fault) in [
        // The round keys the decryption derives, in an array of their own.
        (
            decryption,
            format!("{decryption} let mut keys = [_mm_setzero_si128(); 15];"),
            "decrypt_on_aes_instructions binds mut keys outside an aggregate",
        ),
        // Half a key or block in a scalar of its own.
        (
            half,
            format!("let word: u64 = {half}; word"),
            "half binds word: u64 outside an aggregate",
        ),
        // A counter with another value.
        (
            "let mut round: usize = 1;",
            "let mut round: usize = usize::from(block[0]);".to_owned(),
            "encrypt_on_aes_instructions binds mut round: usize outside an aggregate",
        ),
        // Half a round key in a counter, by an assignment and by a pattern.
        (
            "round += 1;",
            "round += 1; round = half(&rk[1], 0) as usize;".to_owned(),
            "encrypt_on_aes_instructions uses round as more than a counter",
        ),
        (
            "round -= 1;",
            "round -= 1; (round, _) = (half(&rk[1], 0) as usize, 0);".to_owned(),
            "decrypt_on_aes_instructions uses round as more than a counter",
        ),
        // An aggregate whose destructor does not run, for one key size.
        (
            last,
            format!("{last} if rk.len() == 13 {{ core::mem::forget(s); }}"),
            "oxicrypt-aes-accel names `forget`",
        ),
        (
            last,
            format!("{last} if rk.len() == 13 {{ core::mem::ManuallyDrop::new(s); }}"),
            "oxicrypt-aes-accel names `ManuallyDrop`",
        ),
    ] {
        assert_faults(
            &working_value_faults(definition, &with(files, AES_ACCEL, from, &to)),
            fault,
        );
    }
}

/// The scan of the aggregates takes the files of a crate together: it follows
/// a call into another file, and refuses a second aggregate of a name, which
/// it would check against the first one's destructor.
#[test]
fn the_aggregate_scan_reads_a_crate_as_a_whole() {
    let definition = Definition::read();
    let files = workspace();
    let mut namesake = files.clone();
    namesake.insert(
        "crates/oxicrypt-sha-accel/src/other.rs".to_owned(),
        "struct Working {\n    w: [__m128i; 4],\n}\n\n#[target_feature(enable = \"sha\")]\n\
         fn other() {\n    let mut s = Working { w: ZERO };\n    f(&mut s);\n}\n"
            .to_owned(),
    );
    assert_faults(
        &working_value_faults(&definition, &namesake),
        "src/other.rs: other: 2 structs are named Working",
    );
    let mut sibling = with(
        &files,
        SHA_ACCEL,
        "fn word(block: &[u8; 64], i: usize)",
        "fn other_word(block: &[u8; 64], i: usize)",
    );
    sibling.insert(
        "crates/oxicrypt-sha-accel/src/words.rs".to_owned(),
        "pub(super) fn word(block: &[u8; 64], i: usize) -> i32 {\n    \
         let words = [0i32; 16];\n    words[i]\n}\n"
            .to_owned(),
    );
    assert_faults(
        &working_value_faults(&definition, &sibling),
        "src/words.rs: word binds words outside an aggregate",
    );
}

// ----- the test switch and the jobs -----

const SWITCH: &str = "OXI_REQUIRE_ACCEL";

/// The jobs of the workflow `text`: the name and the lines of each.
fn jobs(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let body = text.split_once("\njobs:\n").map_or("", |(_, body)| body);
    for line in body.lines() {
        let is_key = line.starts_with("  ") && !line.starts_with("   ") && line.ends_with(':');
        if is_key && !line.trim_start().starts_with('#') {
            out.push((line.trim().trim_end_matches(':').to_owned(), String::new()));
        } else if let Some((_, job)) = out.last_mut()
            && !line.trim_start().starts_with('#')
        {
            job.push_str(line);
            job.push('\n');
        }
    }
    out
}

/// The start of the script of a step whose commands fail when they pass no
/// test, the space collapsed.
const RAN: &str = "set -euo pipefail ran() { \
    if scripts/gate-scope.sh --unaffected \"$5\"; then return 0; fi \"$@\" --color never 2>&1 | tee \"$RUNNER_TEMP/ran.log\" \
    grep -Eq \"test result: ok\\. [1-9][0-9]* passed\" \"$RUNNER_TEMP/ran.log\" \
    || { echo \"no test passed: $*\" >&2; return 1; } }";

/// The one test target a command may name in place of a package's tests.
const DISPATCH_TEST: &str = "dispatch_follows_the_setting_and_the_tested_state";

/// The command that tests which implementations the ACVP harness names. The
/// harness's manifest turns the counters on.
const HARNESS_TEST: &str = "ran cargo test --release -p acvp-harness --test acceleration_evidence";

/// Whether `step`, the text after its dash, holds a name and a script and no
/// other key, and the script is [`RAN`] followed by nothing but commands it
/// runs. Another line or key could end the script early or excuse a failure.
fn fails_without_tests(step: &str) -> bool {
    const COMMAND: &str = "ran cargo test ";
    let mut lines = step.lines().filter(|line| !line.trim().is_empty());
    let named = lines.next().is_some_and(|line| line.starts_with("name: "));
    let runs = lines.next() == Some("        run: |");
    let script: Vec<String> = lines.map(collapsed).collect();
    let first = script
        .iter()
        .position(|line| line.starts_with(COMMAND))
        .unwrap_or(script.len());
    let (start, commands) = script.split_at(first);
    named && runs && start.join(" ") == RAN && commands.iter().all(|c| c.starts_with(COMMAND))
}

/// The packages whose tests the job `text` runs with the counters on. A
/// command counts when it runs one package in a step that
/// [`fails_without_tests`] and has no argument but those read here: another
/// could run no test, or some of them.
fn tested_packages(job: &str, text: &str, out: &mut Vec<String>) -> BTreeSet<String> {
    let mut tested = BTreeSet::new();
    for step in text.replace("\\\n", " ").split("\n      - ") {
        let checks = fails_without_tests(step);
        for line in step.lines() {
            if !line.contains("cargo test ") || !line.contains("--features fault-injection") {
                continue;
            }
            let command = collapsed(line);
            let Some(arguments) = command.strip_prefix("ran cargo test ").filter(|_| checks) else {
                out.push(format!("{job} does not check that tests ran: {command}"));
                continue;
            };
            let arguments = arguments
                .replace("--release", "")
                .replace("--features fault-injection", "");
            match arguments.split_whitespace().collect::<Vec<_>>()[..] {
                ["-p", package @ "oxicrypt-ffi", "--test", DISPATCH_TEST] | ["-p", package] => {
                    tested.insert(package.to_owned());
                }
                _ => out.push(format!("{job} does not run every test: {command}")),
            }
        }
    }
    tested
}

/// What is wrong in how the jobs of `workflow` require the accelerated
/// implementations of the definition.
fn runner_faults(definition: &Definition, workflow: &str) -> Vec<String> {
    let mut out = Vec::new();
    let listed: Vec<_> = definition
        .implementations
        .iter()
        .filter_map(|i| Some((i, i.module.as_ref()?)))
        .collect();
    let mut required = BTreeSet::new();
    for (job, text) in jobs(workflow) {
        let Some(line) = text.lines().find(|line| line.contains(SWITCH)) else {
            continue;
        };
        let value = line.split_once(':').map_or("", |(_, value)| value);
        let names: Vec<&str> = value.trim().trim_matches('"').split(',').collect();
        let first = text
            .split_once("    steps:\n")
            .and_then(|(_, steps)| steps.split("\n      - ").next())
            .unwrap_or_default();
        if !first.contains("/proc/cpuinfo") {
            out.push(format!(
                "{job}: the first step does not print the processor's flags"
            ));
        }
        let tested = tested_packages(&job, &text, &mut out);
        let joined = text.replace("\\\n", " ");
        let harness_runs = joined.split("\n      - ").any(|step| {
            fails_without_tests(step) && step.lines().any(|line| line.trim() == HARNESS_TEST)
        });
        if !harness_runs {
            out.push(format!("{job} does not run: {HARNESS_TEST}"));
        }
        for name in names {
            let Some((entry, module)) = listed.iter().find(|(i, _)| i.name == name) else {
                out.push(format!("{job} requires {name}, which no list holds"));
                continue;
            };
            required.insert(name.to_owned());
            let krate = module
                .split("::")
                .next()
                .unwrap_or(module)
                .replace('_', "-");
            for package in [krate.as_str(), &entry.owner, "oxicrypt-ffi"] {
                if !tested.contains(package) {
                    out.push(format!("{job} requires {name} and does not test {package}"));
                }
            }
        }
    }
    for (entry, _) in &listed {
        if !required.contains(&entry.name) {
            out.push(format!("no job requires {}", entry.name));
        }
    }
    out
}

/// Every accelerated implementation is required by a job that prints its
/// runner's processor flags first and runs the tests of the accelerated crate
/// and of the crate with the dispatch sites, the dispatch test of the library
/// and [`HARNESS_TEST`].
#[test]
fn every_accelerated_implementation_is_required_on_a_runner() {
    let definition = Definition::read();
    let dir = repo_root().join(".github/workflows");
    let workflow: String = fs::read_dir(&dir)
        .expect("the workflows are readable")
        .filter_map(Result::ok)
        .map(|entry| fs::read_to_string(entry.path()).expect("a readable workflow"))
        .filter(|text| text.contains(SWITCH))
        .collect();
    assert_eq!(runner_faults(&definition, &workflow), Vec::<String>::new());

    let faults = |from: &str, to: &str| runner_faults(&definition, &changed(&workflow, from, to));
    let accelerated = definition
        .implementations
        .iter()
        .rfind(|i| i.module.is_some());
    let last = &accelerated.expect("the definition lists one").name;
    assert_faults(
        &faults(&format!(",{last}\""), "\""),
        &format!("no job requires {last}"),
    );
    assert_faults(
        &faults(&format!("{last}\""), &format!("{last},other\"")),
        "requires other, which no list holds",
    );
    if is_listed(&definition, "oxicrypt_keccak_accel::avx2") {
        assert_faults(
            &faults(" -p oxicrypt-keccak-accel", ""),
            "and does not test oxicrypt-keccak-accel",
        );
    }
    for left_out in [" --no-run", " one_test"] {
        assert_faults(
            &faults(HARNESS_TEST, &format!("{HARNESS_TEST}{left_out}")),
            &format!("does not run: {HARNESS_TEST}"),
        );
    }
    // A command that builds the tests alone, one that filters them, one whose
    // count nothing checks, and a check that accepts a run of none.
    let command = "ran cargo test --release -p oxicrypt-aes-accel --features fault-injection";
    for left_out in [
        " --no-run",
        " one_test",
        " -- one_test",
        " --lib",
        " -p oxicrypt-aes",
    ] {
        let found = faults(command, &format!("{command}{left_out}"));
        assert_faults(
            &found,
            &format!("does not run every test: {command}{left_out}"),
        );
        assert_faults(&found, "and does not test oxicrypt-aes-accel");
    }
    assert_faults(
        &faults(command, command.trim_start_matches("ran ")),
        "does not check that tests ran: cargo test --release -p oxicrypt-aes-accel",
    );
    let check = "            grep -Eq \"test result: ok\\. [1-9][0-9]* passed\" \
                 \"$RUNNER_TEMP/ran.log\"";
    assert_faults(
        &faults(check, &check.replace("[1-9][0-9]*", "[0-9]+")),
        "does not check that tests ran: ran cargo test",
    );
    // A line that ends the script, lets a failure pass or replaces the check,
    // and a key that skips the step or excuses it, before and after the script.
    let script = "        run: |\n          set -euo pipefail\n          ran() {";
    let line = format!("          {command}\n");
    for (from, to) in [
        (line.as_str(), format!("          exit 0\n{line}")),
        (&line, format!("          set +e\n{line}")),
        (
            &line,
            format!("          ran() {{ \"$@\" || true; }}\n{line}"),
        ),
        (&line, format!("{line}          exit 0\n")),
        (script, format!("        if: false\n{script}")),
        (script, format!("        continue-on-error: true\n{script}")),
        (
            &format!("          {HARNESS_TEST}\n"),
            format!("          {HARNESS_TEST}\n        if: false\n"),
        ),
    ] {
        assert_faults(
            &faults(from, &to),
            "does not check that tests ran: ran cargo test",
        );
    }
    assert_faults(
        &faults("/proc/cpuinfo", "/dev/null"),
        "does not print the processor's flags",
    );
    let added = changed(
        &read_source("docs/validation/validated-configuration.toml"),
        "\nimplementations = [\n",
        "\nimplementations = [\n  { crate = \"oxicrypt-sha\", operation = \"SHA-256 compression\", \
         name = \"new\", module = \"oxicrypt_sha_accel::new\" },\n",
    );
    let added = Definition::parse(&added).expect("the changed definition reads");
    assert_faults(&runner_faults(&added, &workflow), "no job requires new");
}

/// The files whose production code holds the name of the test switch as a
/// string.
fn switch_faults(files: &Files) -> Vec<String> {
    files
        .iter()
        .filter(|(file, _)| !is_test_file(file))
        .filter(|(_, src)| src.contains(SWITCH))
        .filter(|(_, src)| {
            // An identifier in place of the string is not blanked with the
            // literals, and is where it stood.
            let marked = src.replace(&format!("\"{SWITCH}\""), &format!("_{SWITCH}_"));
            production_code(&marked).contains(SWITCH)
        })
        .map(|(file, _)| file.clone())
        .collect()
}

#[test]
fn require_accel_is_read_by_tests_only() {
    const MODULE: &str = "crates/oxicrypt-module/src/lib.rs";
    let files = workspace();
    assert_eq!(switch_faults(&files), Vec::<String>::new());
    assert!(
        files
            .iter()
            .any(|(file, src)| is_test_file(file) && src.contains(&format!("\"{SWITCH}\""))),
        "no test reads the switch"
    );
    let planted = |text: &str| {
        let mut copy = files.clone();
        copy.insert(MODULE.to_owned(), format!("{}\n{text}\n", files[MODULE]));
        switch_faults(&copy)
    };
    let read = "fn planted() { std::env::var(\"OXI_REQUIRE_ACCEL\"); }";
    assert_eq!(planted(read), [MODULE]);
    assert!(planted(&format!("#[cfg(test)]\n{read}")).is_empty());
}

// ----- the features of the accelerated crates -----

/// What `fault-injection` of an accelerated crate may compile, as the start of
/// the item or statement under the attribute.
const COUNTER: [&str; 4] = [
    "use core::sync::atomic::AtomicU64;",
    "static SERVED: AtomicU64 = AtomicU64::new(0);",
    "SERVED.fetch_add(1, Ordering::Relaxed);",
    "pub fn served() -> u64 { SERVED.load(Ordering::Relaxed) }",
];

fn gate_faults(files: &Files, manifests: &Files, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let manifest = &manifests[name];
    let features = manifest
        .split_once("\n[features]\n")
        .map_or("", |(_, rest)| rest.split("\n[").next().unwrap_or(rest));
    let declared: Vec<&str> = features
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    if declared != ["fault-injection = []"] {
        out.push(format!("{name} declares the features {declared:?}"));
    }
    let gate = "#[cfg(any(test, feature = \"fault-injection\"))]";
    let prefix = format!("crates/{name}/src/");
    let mut counted = BTreeSet::new();
    for (file, src) in files.iter().filter(|(file, _)| file.starts_with(&prefix)) {
        let gates: Vec<usize> = src.match_indices(gate).map(|(at, _)| at).collect();
        // A test may ask what the build enables, which is no cargo feature.
        let enabled = if is_test_file(file) {
            src.matches("target_feature =").count()
        } else {
            0
        };
        if src.matches("feature =").count() != gates.len() + enabled {
            out.push(format!("{file} holds another `cfg` of a feature"));
        }
        for at in gates {
            let mut rest = src[at + gate.len()..].trim_start();
            while rest.starts_with('#') {
                let end = matching_close(rest, 1).map_or(rest.len(), |end| end + 1);
                rest = rest[end..].trim_start();
            }
            let item = collapsed(rest);
            match COUNTER.iter().find(|part| item.starts_with(**part)) {
                Some(part) => _ = counted.insert(*part),
                None => out.push(format!(
                    "{file} gates {}",
                    item.chars().take(60).collect::<String>()
                )),
            }
        }
    }
    if counted.len() != COUNTER.len() {
        out.push(format!("{name} compiles {counted:?} alone"));
    }
    out
}

/// The one feature of an accelerated crate compiles the served-call counter
/// and its reader, and nothing else.
#[test]
fn accelerated_crates_gate_only_their_counter() {
    let definition = Definition::read();
    let files = workspace();
    let manifests: Files = definition
        .accelerated_library_crates()
        .map(|name| {
            (
                name.to_owned(),
                read_source(&format!("crates/{name}/Cargo.toml")),
            )
        })
        .collect();
    assert!(!manifests.is_empty());
    for name in manifests.keys() {
        assert_eq!(gate_faults(&files, &manifests, name), Vec::<String>::new());
    }

    let name = "oxicrypt-sha-accel";
    let gated = with(
        &files,
        SHA_ACCEL,
        "    fn record_probe(",
        "    #[cfg(any(test, feature = \"fault-injection\"))]\n    fn record_probe(",
    );
    assert_faults(
        &gate_faults(&gated, &manifests, name),
        "gates fn record_probe(",
    );
    let other = with(
        &files,
        SHA_ACCEL,
        "    fn record_probe(",
        "    #[cfg(feature = \"fault-injection\")]\n    fn record_probe(",
    );
    assert_faults(
        &gate_faults(&other, &manifests, name),
        "holds another `cfg` of a feature",
    );
    let features = with(
        &manifests,
        name,
        "fault-injection = []",
        "fault-injection = []\nfast = []",
    );
    assert_faults(
        &gate_faults(&files, &features, name),
        "declares the features",
    );
}

// ----- the documents -----

/// What each document says of the accelerated code: words that stand together
/// in one sentence, each an alternative list, and what it is.
const STATEMENTS: [(&str, &[&[&str]]); 5] = [
    ("compiled in", &[&["compiled into every build"]]),
    (
        "in the validated configuration",
        &[&["part of the validated configuration"]],
    ),
    (
        "selected by the setting, off by default",
        &[&["acceleration setting, off by default"]],
    ),
    (
        "how to turn it on",
        &[&["Acceleration::On", "oxi_init_accel"]],
    ),
    (
        "self-tested at power-up",
        &[&["self-test"], &["power-up"], &["serves only after"]],
    ),
];

/// Words that would contradict the statements.
const CONTRADICTIONS: [&str; 9] = [
    "not compiled into",
    "accel-aes",
    "accel-sha",
    "accel-xof",
    "feature-gated",
    "feature default off",
    "not in the validated",
    "no acceleration crate",
    "only via the default-off",
];

/// The documents, and whether each may name a feature `accel-keccak`: that of
/// `oxicrypt-ml-dsa`, in the design record.
const DOCUMENTS: [(&str, bool); 5] = [
    ("README.md", false),
    ("docs/power-up-performance.md", false),
    ("docs/api.md", false),
    ("AGENTS.md", false),
    ("docs/design/avx2-keccak.md", true),
];

/// `text` in one line, comment markers and code marks removed.
fn prose(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(|line| line.strip_prefix("//!").unwrap_or(line))
        .collect();
    collapsed(&lines.join(" ").replace(['`', '*'], ""))
}

fn statement_faults(document: &str, text: &str, names_feature: bool) -> Vec<String> {
    let text = prose(text);
    let sentences: Vec<&str> = text.split(". ").collect();
    let mut out: Vec<String> = STATEMENTS
        .iter()
        .filter(|(_, words)| {
            !sentences.iter().any(|sentence| {
                words
                    .iter()
                    .all(|any| any.iter().any(|word| sentence.contains(word)))
            })
        })
        .map(|(what, _)| format!("{document} does not say: {what}"))
        .collect();
    let lower = text.to_lowercase();
    out.extend(
        CONTRADICTIONS
            .iter()
            .filter(|words| lower.contains(*words))
            .map(|words| format!("{document} says {words:?}")),
    );
    if !names_feature && lower.contains("accel-keccak") {
        out.push(format!("{document} says \"accel-keccak\""));
    }
    out
}

/// The crate documentation at the head of a `lib.rs`.
fn crate_docs(src: &str) -> String {
    src.lines()
        .take_while(|line| line.starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Each document of `DOCUMENTS`, and the crate documentation of each
/// accelerated crate in the library, says that the accelerated code is
/// compiled in and part of the validated configuration, that the acceleration
/// setting selects it and is off by default, how to turn the setting on, and
/// that an implementation serves only after its self-test.
///
/// It looks for named phrases: those of `STATEMENTS` must stand in each
/// document and those of `CONTRADICTIONS` in none. It does not read what the
/// sentences around them mean.
#[test]
fn acceleration_documents_agree() {
    let mut faults = Vec::new();
    for (document, names_feature) in DOCUMENTS {
        faults.extend(statement_faults(
            document,
            &read_source(document),
            names_feature,
        ));
    }
    let definition = Definition::read();
    for name in definition.accelerated_library_crates() {
        let file = format!("crates/{name}/src/lib.rs");
        faults.extend(statement_faults(
            &file,
            &crate_docs(&read_source(&file)),
            false,
        ));
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));

    let api = read_source("docs/api.md");
    let unset = changed(
        &api,
        "acceleration setting, off by\ndefault, selects",
        "acceleration setting selects",
    );
    assert_eq!(
        statement_faults("api", &unset, false),
        ["api does not say: selected by the setting, off by default"]
    );
    let denied = changed(
        &api,
        "compiled into every build",
        "not compiled into every build",
    );
    assert_eq!(
        statement_faults("api", &denied, false),
        ["api says \"not compiled into\""]
    );
    for words in [
        "The code is feature-gated.",
        "See `accel-aes`.",
        "See `accel-sha`.",
        "See `accel-keccak`.",
    ] {
        assert_eq!(
            statement_faults("api", &format!("{api}\n{words}\n"), false).len(),
            1,
            "{words}"
        );
    }
}

// ----- the four-way sponge -----

/// Words of the absorb, pad and squeeze code.
const SPONGE_WORK: [&str; 6] = [
    "xor_byte",
    "read_run",
    "next_run",
    "RATE_BYTES",
    "self.states",
    "self.offset",
];

/// The public calls of `Sponge4`, each with the shared function it calls.
const SPONGE_CALLS: [(&str, &str); 3] = [
    ("absorb_4", "absorb_with"),
    ("finalize_4", "finalize_with"),
    ("squeeze_4", "squeeze_with"),
];

fn sponge4_faults(definition: &Definition, files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    let text = production_code(&files[KECCAK]);
    let start = text
        .find("impl<const RATE_BYTES: usize> Sponge4<")
        .unwrap_or(0);
    let open = start + text[start..].find('{').unwrap_or(0);
    let sponge = &text[start..matching_close(&text, open).unwrap_or(text.len())];
    for (call, shared) in SPONGE_CALLS {
        let public = bodies(sponge, call);
        let [body] = public.as_slice() else {
            out.push(format!("`Sponge4` has {} functions {call}", public.len()));
            continue;
        };
        for word in SPONGE_WORK.iter().filter(|word| body.contains(**word)) {
            out.push(format!("{call} holds sponge code of its own: {word}"));
        }
        let passes = calls(body, shared)
            .iter()
            .filter(|at| {
                let open = **at + shared.len();
                let end = matching_close(body, open).unwrap_or(open);
                body[..end].trim_end().ends_with("permute4")
            })
            .count();
        if passes != 1 || body.matches("permute4").count() != 1 {
            out.push(format!("{call} does not call {shared} once, with permute4"));
        }
        if bodies(sponge, shared).len() != 1 {
            out.push(format!("`Sponge4` has not one {shared}"));
        }
    }
    // The four-way self-tests reach the permutation through those functions.
    let tests = production_code(&files[SELF_TESTS]);
    let at = tests.find("impl PermutationVector").unwrap_or(0);
    let vector = bodies(&tests[at..], "matches")
        .first()
        .copied()
        .unwrap_or("");
    for (call, shared) in SPONGE_CALLS {
        if calls(vector, shared).len() != 1 || !calls(vector, call).is_empty() {
            out.push(format!(
                "the four-way self-test does not call {shared} once"
            ));
        }
    }
    let mut entries = vec!["permutation_portable"];
    if is_listed(definition, "oxicrypt_keccak_accel::avx2") {
        entries.push("permutation_avx2");
    }
    for entry in entries {
        let body = bodies(&tests, entry).first().copied().unwrap_or("");
        if calls(body, "matches").len() != 1 || body.contains("Sponge4") {
            out.push(format!("{entry} does not run the four-way vector"));
        }
    }
    if !calls(&tests, "permute4").is_empty() || tests.contains("::permute4,") {
        out.push("a self-test runs through the dispatch site".to_owned());
    }
    out
}

/// The absorb, pad and squeeze code of `Sponge4` stands once, in functions
/// that take the permutation, and the four-way self-tests run through it.
#[test]
fn sponge4_code_is_written_once() {
    let files = workspace();
    let definition = Definition::read();
    let faults = |files: &Files| sponge4_faults(&definition, files);
    assert_eq!(faults(&files), Vec::<String>::new());

    let squeeze = "        self.squeeze_with(outs, permute4);";
    let second = "        for (state, out) in self.states.iter().zip(&mut outs) {\n            \
                  read_run(state, 0, out);\n        }";
    assert_faults(
        &faults(&with(&files, KECCAK, squeeze, second)),
        "squeeze_4 holds sponge code of its own: read_run",
    );
    assert_faults(
        &faults(&with(
            &files,
            KECCAK,
            "self.absorb_with(inputs, permute4);",
            "self.absorb_with(inputs, permute4_portable);",
        )),
        "absorb_4 does not call absorb_with once, with permute4",
    );
    assert_faults(
        &faults(&with(
            &files,
            SELF_TESTS,
            "sponge.finalize_with(0x1f, &permute);",
            "sponge.finalize_4(0x1f);",
        )),
        "the four-way self-test does not call finalize_with once",
    );
}

// ----- the GCM cores -----

const GCM_CORES: [&str; 2] = ["gcm_encrypt_core", "gcm_decrypt_core"];

/// The functions of the counter, GHASH and tag code, each with the functions
/// that may call it. The last caller of `inc32` is a proof, which only Kani
/// compiles.
const GCM_WORK: [(&str, &[&str]); 4] = [
    (
        "inc32",
        &[GCM_CORES[0], GCM_CORES[1], "inc32_is_its_definition"],
    ),
    ("ghash_final", &GCM_CORES),
    ("ghash_update", &["ghash_final"]),
    ("multiply", &["ghash_update", "ghash_final"]),
];

/// The functions of the two GCM services and of the self-test entries, by
/// their file.
const GCM_CALLERS: [(&str, &str); 6] = [
    (MODES, "gcm_encrypt"),
    (MODES, "gcm_seal_under"),
    (MODES, "gcm_decrypt"),
    (AES_SELF_TESTS, "gcm_matches"),
    (AES_SELF_TESTS, "block_matches"),
    (AES_SELF_TESTS, "multiplication_matches"),
];

/// Where `name` stands in `text` as a whole identifier.
fn named(text: &str, name: &str) -> Vec<usize> {
    text.match_indices(name)
        .map(|(at, _)| at)
        .filter(|&at| keyword_at(text, at, name))
        .collect()
}

fn gcm_core_faults(files: &Files) -> Vec<String> {
    let mut out = Vec::new();
    let modes = production_code(&files[MODES]);
    let tests = production_code(&files[AES_SELF_TESTS]);
    let text = |file: &str| if file == MODES { &modes } else { &tests };

    for core in GCM_CORES {
        let found = bodies(&modes, core);
        let [body] = found.as_slice() else {
            out.push(format!("{} functions are named {core}", found.len()));
            continue;
        };
        for at in named(body, "encrypt_block_with") {
            let receiver = body[..at].trim_end().trim_end_matches('.').trim_end();
            if !receiver.ends_with("cipher") {
                out.push(format!("{core} encrypts a block with another cipher"));
            }
        }
        if calls(body, "ghash_final").len() != 1 {
            out.push(format!("{core} does not call ghash_final once"));
        }
    }
    for (work, callers) in GCM_WORK {
        for file in [MODES, AES_SELF_TESTS] {
            for at in calls(text(file), work) {
                let caller = owner(text(file), at);
                // A self-test's own `multiply` is the one under test.
                let own = work == "multiply" && file == AES_SELF_TESTS;
                if !callers.contains(&caller.as_str()) && !own {
                    out.push(format!("{file}: {caller} calls {work}"));
                }
            }
        }
    }
    // The dispatch site is named where a service passes it to a core.
    for at in named(&modes, "gf_mul") {
        let caller = owner(&modes, at);
        let is_definition = modes[..at].trim_end().ends_with("fn");
        if !is_definition && !["gcm_seal_under", "gcm_decrypt"].contains(&caller.as_str()) {
            out.push(format!("{caller} names gf_mul"));
        }
    }
    if !named(&tests, "gf_mul").is_empty() {
        out.push("a self-test of an implementation names gf_mul".to_owned());
    }
    for (file, caller) in GCM_CALLERS {
        let found = bodies(text(file), caller);
        let [body] = found.as_slice() else {
            out.push(format!("{file} has {} functions {caller}", found.len()));
            continue;
        };
        for word in ["^", "encrypt_block_with", "WipedBuffer::GcmCounter"] {
            if body.contains(word) {
                out.push(format!("{caller} holds GCM code of its own: {word}"));
            }
        }
        let due: &[&str] = match caller {
            "gcm_encrypt" => &["gcm_seal_under"],
            "gcm_seal_under" => &["gcm_encrypt_core"],
            "gcm_decrypt" => &["gcm_decrypt_core"],
            "gcm_matches" => &GCM_CORES,
            _ => &["gcm_matches"],
        };
        for callee in due {
            if calls(body, callee).len() != 1 {
                out.push(format!("{caller} does not call {callee} once"));
            }
        }
    }
    out
}

/// The counter, GHASH and tag code of GCM stands once, in two cores that take
/// the block cipher and the multiplication, and the GCM services and the
/// self-test of each implementation run it through them.
#[test]
fn gcm_cores_are_written_once() {
    let files = workspace();
    assert_eq!(gcm_core_faults(&files), Vec::<String>::new());

    for (file, from, to, fault) in [
        // A core that takes the site in place of its parameter.
        (
            MODES,
            "ghash_final(multiply, &mut y.bytes, &h.bytes, aad, ciphertext_out);",
            "ghash_final(&gf_mul, &mut y.bytes, &h.bytes, aad, ciphertext_out);",
            "gcm_encrypt_core names gf_mul",
        ),
        (
            MODES,
            "        multiply(y, h);",
            "        gf_mul(y, h);",
            "ghash_update names gf_mul",
        ),
        (
            MODES,
            "cipher.encrypt_block_with(started, &mut h.bytes)?;",
            "schedule.encrypt_block_with(started, &mut h.bytes)?;",
            "gcm_encrypt_core encrypts a block with another cipher",
        ),
        // Code of the mode outside the cores.
        (
            MODES,
            "    release(result, || zeroize(ciphertext_out))?;",
            "    ghash_final(&gf_mul, &mut y, &h, aad, ciphertext_out);\n    \
             release(result, || zeroize(ciphertext_out))?;",
            "gcm_seal_under calls ghash_final",
        ),
        (
            MODES,
            "    release(result, || zeroize(plaintext_out))\n}\n\n/// [`gcm_decrypt`]",
            "    plaintext_out[0] ^= ks[0];\n    \
             release(result, || zeroize(plaintext_out))\n}\n\n/// [`gcm_decrypt`]",
            "gcm_decrypt holds GCM code of its own: ^",
        ),
        (
            AES_SELF_TESTS,
            "gcm_encrypt_core(cipher,",
            "gcm_encrypt_copy(cipher,",
            "gcm_matches does not call gcm_encrypt_core once",
        ),
        (
            AES_SELF_TESTS,
            "gcm_matches(gcm, &mut cipher, gf_mul_portable)",
            "gcm_matches(gcm, &mut cipher, gf_mul)",
            "a self-test of an implementation names gf_mul",
        ),
    ] {
        assert_faults(&gcm_core_faults(&with(&files, file, from, to)), fault);
    }
}
