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

/// The lists of one crate, as the library compiles them.
#[derive(Clone)]
struct Lists {
    owner: &'static str,
    implementations: Vec<Implementation>,
    kats: Vec<KatEntry>,
}

/// The lists of every crate that has them.
fn lists() -> Vec<Lists> {
    vec![Lists {
        owner: "oxicrypt-sha",
        implementations: oxicrypt_sha::IMPLEMENTATIONS.to_vec(),
        kats: oxicrypt_sha::KATS.to_vec(),
    }]
}

fn text(name: &CStr) -> &str {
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
    for Accelerated { path, serving } in modules(definition, files) {
        for function in &serving {
            for (file, text) in code_under(files, "") {
                if text.contains(&format!("{path}::{function}(")) && !listed.contains(&path) {
                    out.push(format!(
                        "{file} calls {path}::{function}, which no entry stands for"
                    ));
                }
            }
        }
    }
    out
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

    let changed_list = |change: fn(&mut Lists)| {
        let mut copy = compiled.clone();
        change(&mut copy[0]);
        self_test_faults(&definition, &copy, &files)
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
        let copy = with(&files, SHA_LIB, from, to);
        self_test_faults(&definition, &compiled, &copy)
    };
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
        &self_test_faults(&unlisted, &compiled, &files),
        "sha256.rs calls oxicrypt_sha_accel::sha_ni::compress256, which no entry stands for",
    );
}

// ----- the calls -----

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
        for (file, text) in code_under(files, "") {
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
                        let guarded = before.ends_with("if acceleration() == Acceleration::On &&");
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

    let planted = |file: &str, body: &str| {
        let mut copy = files.clone();
        copy.insert(file.to_owned(), format!("{}\n{body}\n", files[file]));
        call_faults(&definition, &copy)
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
            SHA256,
            "fn planted() { oxicrypt_sha_accel::sha_ni::self_test(|_| true); }",
        ),
        "and so does another place",
    );
    assert_faults(
        &planted(SHA_ACCEL, "fn planted() { sha_ni::has_instructions(w); }"),
        "planted calls has_instructions",
    );
    assert_faults(
        &planted(SHA_ACCEL, "fn planted() { acceleration() == On; }"),
        "reads the setting",
    );
    for (file, site, module) in [
        (SHA256, "compress256", "oxicrypt_sha_accel::sha_ni"),
        (KECCAK, "permute4", "oxicrypt_keccak_accel::avx2"),
    ] {
        let unread = with(
            &files,
            file,
            "if acceleration() == Acceleration::On && ",
            "if ",
        );
        assert_faults(
            &call_faults(&definition, &unread),
            &format!("{site} calls {module}"),
        );
        assert_faults(
            &call_faults(&definition, &unread),
            &format!("no dispatch site tries {module}"),
        );
    }
}

// ----- the working values -----

/// Types a function of an accelerated crate may take or bind by value.
const SCALARS: [&str; 7] = ["bool", "i32", "u8", "u32", "u64", "usize", "()"];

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

/// The bindings of `body` that hold anything but a scalar or an aggregate that
/// `whole`, the text of the crate, zeroizes on drop in every build.
fn binding_faults(place: &str, whole: &str, body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, word) in body.match_indices("let ") {
        if !keyword_at(body, at, "let") {
            continue;
        }
        let end = first_top_level(body, at, b"{;").unwrap_or(body.len());
        let statement = collapsed(&body[at + word.len()..end]);
        let (pattern, value) = statement.split_once('=').unwrap_or((&statement, ""));
        let annotation = pattern.split_once(':').map(|(_, ty)| ty.trim());
        if annotation.is_some_and(|ty| SCALARS.contains(&ty)) {
            continue;
        }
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
    // A wipe that only a test build compiles.
    for (file, wipe, field) in [
        (SHA_ACCEL, "zeroize_m128(&mut self.saved);", "saved"),
        (KECCAK_ACCEL, "zeroize_m256(&mut self.row);", "row"),
    ] {
        let wipe = format!("oxicrypt_zeroize::{wipe}");
        assert_faults(
            &faults(file, &wipe, &format!("#[cfg(test)]\n{wipe}")),
            &format!("Working does not zeroize {field}"),
        );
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
    assert_faults(
        &faults(
            SHA_ACCEL,
            "oxicrypt_zeroize::zeroize_m128(&mut self.saved);",
            "",
        ),
        "Working does not zeroize saved",
    );
    let mut unread = files.clone();
    unread.insert(KECCAK_ACCEL.to_owned(), String::new());
    assert_faults(
        &working_value_faults(&definition, &unread),
        "no function of oxicrypt-keccak-accel carries `target_feature`",
    );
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
        // The packages of the steps that test with the counters on.
        let tested: BTreeSet<&str> = text
            .lines()
            .filter(|l| l.contains("cargo test ") && l.contains("--features fault-injection"))
            .flat_map(|l| l.split(" -p ").skip(1))
            .filter_map(|rest| rest.split_whitespace().next())
            .collect();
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
/// runner's processor flags first and tests the accelerated crate, the crate
/// with the dispatch sites and the dispatch test of the library.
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
    assert_faults(
        &faults(" -p oxicrypt-keccak-accel", ""),
        "and does not test oxicrypt-keccak-accel",
    );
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

/// Words that would contradict the statements. `accel-aes` is the feature of
/// a crate that is not yet in the library.
const CONTRADICTIONS: [&str; 8] = [
    "not compiled into",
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

/// Every document that describes the accelerated code says that it is compiled
/// in and part of the validated configuration, that the acceleration setting
/// selects it and is off by default, how to turn the setting on, and that an
/// implementation serves only after its self-test.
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

fn sponge4_faults(files: &Files) -> Vec<String> {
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
    for entry in ["permutation_avx2", "permutation_portable"] {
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
    assert_eq!(sponge4_faults(&files), Vec::<String>::new());

    let squeeze = "        self.squeeze_with(outs, permute4);";
    let second = "        for (state, out) in self.states.iter().zip(&mut outs) {\n            \
                  read_run(state, 0, out);\n        }";
    assert_faults(
        &sponge4_faults(&with(&files, KECCAK, squeeze, second)),
        "squeeze_4 holds sponge code of its own: read_run",
    );
    assert_faults(
        &sponge4_faults(&with(
            &files,
            KECCAK,
            "self.absorb_with(inputs, permute4);",
            "self.absorb_with(inputs, permute4_portable);",
        )),
        "absorb_4 does not call absorb_with once, with permute4",
    );
    assert_faults(
        &sponge4_faults(&with(
            &files,
            SELF_TESTS,
            "sponge.finalize_with(0x1f, &permute);",
            "sponge.finalize_4(0x1f);",
        )),
        "the four-way self-test does not call finalize_with once",
    );
}
