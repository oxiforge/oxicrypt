//! The tables of `profile_refusals_name_the_service` in `oxicrypt-aes` and
//! `oxicrypt-cmac`, against the functions of each crate that check a service
//! ("Tests of refusals and of long messages" of `prd/aes.md`).
//!
//! A public function checks a service when its body names `require_allowed`
//! or reads the schedule's `service`, or when it calls a private function
//! that does, through any number of private functions. The scan reads source
//! text.
//!
//! A method call counts unless the text shows that its receiver has another
//! type. A type is read from a parameter, from `let` with a type or with one
//! call `Type::f(…)`, taken to return a `Type`, or from the fields of that
//! name. It is the last segment of a path, with or without references,
//! lifetimes and `mut` before it, and one that an `impl` block of the crate
//! names. Any other form is an unknown type, and the call counts.
//!
//! Not seen are a check under another name or written by a macro, a private
//! function passed as a value, and the type of a name that a pattern or a
//! closure binds again.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::byte_comparisons::{Files, shipped_files};
use super::comparison_sources::keywords;
use super::hash_sources::{calls, changed, collapsed, workspace_sources};
use super::record_keys::default_build;
use super::slh_dsa_buffers::{
    blank_comments_and_literals, functions, ident_at, matching_close, split_top_level,
};
use super::{BTreeMap, BTreeSet, impl_spans, pub_fn_sites};

/// A crate and the file that holds its table and its test.
struct Table {
    crate_name: &'static str,
    file: &'static str,
}

const TABLES: [Table; 2] = [
    Table {
        crate_name: "oxicrypt-aes",
        file: "crates/oxicrypt-aes/src/profile_tests.rs",
    },
    Table {
        crate_name: "oxicrypt-cmac",
        file: "crates/oxicrypt-cmac/src/lib.rs",
    },
];

// ----- the functions of a crate -----

struct Function {
    /// The type of its `impl` block, or empty.
    owner: String,
    name: String,
    /// Declared `pub`, without a restriction.
    public: bool,
    /// From `fn` up to the body.
    head: String,
    body: String,
}

impl Function {
    /// `Type::name`, or the name alone.
    fn path(&self) -> String {
        if self.owner.is_empty() {
            self.name.clone()
        } else {
            format!("{}::{}", self.owner, self.name)
        }
    }

    /// Whether the function checks a service itself.
    fn checks(&self) -> bool {
        let packed: String = self.body.split_whitespace().collect();
        !keywords(&self.body, &["require_allowed"]).is_empty()
            || packed.contains("schedule.service(")
    }

    /// The types that the function shows for its parameter or variable
    /// `name`, one for each parameter and `let` of that name.
    fn local_types(&self, name: &str) -> Vec<Option<String>> {
        let mut types = Vec::new();
        for at in keywords(&self.head, &[name]) {
            let rest = self.head[at + name.len()..].trim_start();
            if let Some(ty) = rest.strip_prefix(':') {
                let end = end_of_type(ty);
                types.push(type_name(&ty[..end]));
            }
        }
        for at in keywords(&self.body, &[name]) {
            let before = self.body[..at].trim_end();
            let before = before.strip_suffix(" mut").unwrap_or(before);
            if last_ident(before.trim_end()) != "let" {
                continue;
            }
            let rest = self.body[at + name.len()..].trim_start();
            types.push(if let Some(ty) = rest.strip_prefix(':') {
                type_name(ty.split(['=', ';']).next().unwrap_or_default())
            } else {
                rest.strip_prefix('=').and_then(called_type)
            });
        }
        types
    }
}

/// Where the type that `text` starts with ends: at the first comma or closing
/// parenthesis outside its own brackets.
fn end_of_type(text: &str) -> usize {
    let mut depth = 0_usize;
    for (at, c) in text.char_indices() {
        match c {
            '(' | '[' | '<' => depth += 1,
            ')' | ',' if depth == 0 => return at,
            '>' if text[..at].ends_with('-') => {}
            ')' | ']' | '>' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    text.len()
}

/// The last segment of the path that the type `ty` is, without its generic
/// arguments and the references, lifetimes and `mut` before it. `None` for a
/// type of any other form.
fn type_name(ty: &str) -> Option<String> {
    let mut ty = ty.trim();
    while let Some(target) = ty.strip_prefix('&') {
        ty = target.trim_start();
        if let Some(lifetime) = ty.strip_prefix('\'') {
            ty = lifetime[ident_at(lifetime, 0).len()..].trim_start();
        }
        if let Some(target) = ty.strip_prefix("mut ") {
            ty = target.trim_start();
        }
    }
    if let Some(open) = ty.find('<') {
        if matching_close(ty, open) != Some(ty.len() - 1) {
            return None;
        }
        ty = ty[..open].trim_end();
    }
    let name = last_ident(ty);
    let is_path = ty.split("::").all(|part| ident_at(part, 0) == part);
    (is_path && !name.is_empty()).then(|| name.to_owned())
}

/// `Type` when `value` is one call `Type::f(…)` up to a semicolon, with or
/// without a path before the type.
fn called_type(value: &str) -> Option<String> {
    let open = value.find('(')?;
    let close = matching_close(value, open)?;
    let (ty, _) = value[..open].rsplit_once("::")?;
    let is_whole = value[close + 1..].trim_start().starts_with(';');
    is_whole.then(|| type_name(ty)).flatten()
}

/// The functions of `code` with a body.
fn functions_of(code: &str) -> Vec<Function> {
    let blocks = impl_spans(code);
    let public: Vec<usize> = pub_fn_sites(code).into_iter().map(|(at, _)| at).collect();
    functions(code)
        .into_iter()
        .map(|(name, _, start, end)| {
            let at = code[..start]
                .rfind(&format!("fn {name}"))
                .expect("a function is declared before its body");
            let owner = blocks
                .iter()
                .filter(|(open, close, _)| *open < start && start < *close)
                .min_by_key(|(open, close, _)| close - open)
                .map_or_else(String::new, |(_, _, ty)| ty.clone());
            Function {
                owner,
                name,
                public: public.contains(&at),
                head: code[at..start].to_owned(),
                body: code[start..=end].to_owned(),
            }
        })
        .collect()
}

/// What the source of a crate shows of its types.
struct Types {
    /// The types with an `impl` block that holds a function.
    owners: BTreeSet<String>,
    /// The type of each field, by field name.
    fields: Vec<(String, Option<String>)>,
}

impl Types {
    /// Whether a value of one of the types `shown` can be an `owner`. A type
    /// that is not read, or that is none of the crate's, can be any type, and
    /// so can a value for which no type is shown.
    fn may_be(&self, shown: &[Option<String>], owner: &str) -> bool {
        shown.is_empty()
            || shown.iter().any(|ty| match ty {
                Some(ty) => ty == owner || !self.owners.contains(ty),
                None => true,
            })
    }
}

/// The types that the fields of the structs of `code` have, by field name.
fn field_types(code: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for at in keywords(code, &["struct"]) {
        let Some(open) = code[at..].find(['{', ';', '(']).map(|p| at + p) else {
            continue;
        };
        if !code[open..].starts_with('{') {
            continue;
        }
        let close = matching_close(code, open).expect("a struct is closed");
        // The arrow of a function type is no closing bracket.
        let body = code[open + 1..close].replace("->", "  ");
        for field in split_top_level(&body) {
            // The path of `pub(in a::b)` has colons of its own.
            let field = field.replace("::", "\0");
            if let Some((name, ty)) = field.split_once(':') {
                let ty = type_name(&ty.replace('\0', "::"));
                out.push((last_ident(name.trim_end()).to_owned(), ty));
            }
        }
    }
    out
}

/// The identifier that `text` ends with, or empty.
fn last_ident(text: &str) -> &str {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let start = text.trim_end_matches(is_word).len();
    &text[start..]
}

/// Whether a call in `from` can be one of `to`.
fn may_call(from: &Function, to: &Function, types: &Types) -> bool {
    calls(&from.body, &to.name).into_iter().any(|at| {
        let before = from.body[..at].trim_end();
        if let Some(path) = before.strip_suffix("::") {
            return match last_ident(path) {
                "Self" => from.owner == to.owner,
                "" => true,
                module if module.starts_with(|c: char| c.is_lowercase()) => to.owner.is_empty(),
                ty => types.may_be(&[Some(ty.to_owned())], &to.owner),
            };
        }
        let Some(receiver) = before.strip_suffix('.') else {
            return to.owner.is_empty();
        };
        let receiver = receiver.trim_end();
        let name = last_ident(receiver);
        if name == "self" {
            return from.owner == to.owner;
        }
        let holder = receiver[..receiver.len() - name.len()].trim_end();
        let shown = if holder.ends_with('.') && !holder.ends_with("..") {
            let of_name = types.fields.iter().filter(|(field, _)| field == name);
            of_name.map(|(_, ty)| ty.clone()).collect()
        } else {
            from.local_types(name)
        };
        !to.owner.is_empty() && types.may_be(&shown, &to.owner)
    })
}

/// The paths of the public functions of `functions` that check a service,
/// and the private ones that check one for no function.
fn checking(functions: &[Function], types: &Types) -> (BTreeSet<String>, Vec<String>) {
    let mut found: BTreeSet<usize> = (0..functions.len())
        .filter(|&at| functions[at].checks())
        .collect();
    let mut open: Vec<usize> = found.iter().copied().collect();
    let mut unused = Vec::new();
    while let Some(at) = open.pop() {
        let private = &functions[at];
        if private.public {
            continue;
        }
        let callers: Vec<usize> = (0..functions.len())
            .filter(|&by| by != at && may_call(&functions[by], private, types))
            .collect();
        if callers.is_empty() {
            unused.push(private.path());
        }
        open.extend(callers.into_iter().filter(|&by| found.insert(by)));
    }
    let public = found.into_iter().map(|at| &functions[at]);
    let public = public.filter(|f| f.public).map(Function::path).collect();
    (public, unused)
}

// ----- the tables -----

/// The rows of the table in `src`: the name each states, and its code. Rows
/// in comments are not read.
fn rows(src: &str) -> Vec<(String, String)> {
    let code = blank_comments_and_literals(src);
    let table = code
        .split_once("const CHECKING_FUNCTIONS: ")
        .and_then(|(before, rest)| Some((before.len(), rest.find("= [")?)))
        .map(|(before, value)| before + "const CHECKING_FUNCTIONS: ".len() + value + 2);
    let Some(open) = table else {
        return Vec::new();
    };
    let close = matching_close(&code, open).expect("the table is closed");
    row_spans(&code, open, close)
        .into_iter()
        .map(|(start, end)| {
            let name = src[start..=end].split('"').nth(1).unwrap_or_default();
            (name.to_owned(), code[start..=end].to_owned())
        })
        .collect()
}

/// The spans of the arguments of each `row` between `open` and `close`.
fn row_spans(code: &str, open: usize, close: usize) -> Vec<(usize, usize)> {
    calls(&code[open..close], "row")
        .into_iter()
        .map(|at| open + at + "row".len())
        .filter_map(|start| Some((start, matching_close(code, start)?)))
        .collect()
}

/// The test that runs a table, up to its body. No other attribute stands on
/// it, so it is ignored under Miri alone.
const TEST: &str = "#[test] #[cfg_attr(miri, ignore = )] fn profile_refusals_name_the_service() {";

/// What keeps the table of `table` from holding exactly the public functions
/// of its crate that check a service, each called by its row.
fn table_faults(files: &Files, table: &Table) -> Vec<String> {
    let mut faults = Vec::new();
    let codes: Vec<String> = shipped_files(files, &[table.crate_name])
        .into_values()
        .map(default_build)
        .collect();
    let functions: Vec<Function> = codes.iter().flat_map(|code| functions_of(code)).collect();
    let types = Types {
        owners: functions.iter().map(|f| f.owner.clone()).collect(),
        fields: codes.iter().flat_map(|code| field_types(code)).collect(),
    };
    let (public, unused) = checking(&functions, &types);
    for path in unused {
        faults.push(format!("{path}: checks a service and has no caller"));
    }

    let src = &files[table.file];
    let mut listed: BTreeMap<String, usize> = BTreeMap::new();
    for (path, code) in rows(src) {
        let (ty, name) = path.rsplit_once("::").unwrap_or(("", &path));
        if calls(&code, name).is_empty() || (!ty.is_empty() && keywords(&code, &[ty]).is_empty()) {
            faults.push(format!("{path}: its row does not call it"));
        }
        *listed.entry(path).or_default() += 1;
    }
    for (path, times) in &listed {
        if *times > 1 {
            faults.push(format!("{path}: has {times} rows"));
        }
        if !public.contains(path) {
            faults.push(format!("{path}: has a row and checks no service"));
        }
    }
    for path in public.iter().filter(|path| !listed.contains_key(*path)) {
        faults.push(format!("{path}: checks a service and has no row"));
    }

    let code = collapsed(&blank_comments_and_literals(src));
    let run = code.split_once(TEST).is_some_and(|(before, body)| {
        let body = body.split("#[test]").next().unwrap_or(body);
        before.trim_end().ends_with(['}', ';']) && body.contains("in &CHECKING_FUNCTIONS {")
    });
    if !run {
        faults.push(format!("{}: no test runs the table", table.file));
    }
    faults
}

/// The table of each crate holds every public function of the crate that
/// checks a service, and no other. Without any one of its rows, the function
/// of that row is the one fault.
#[test]
fn aes_profile_tables_hold_every_checking_function() {
    let files: Files = workspace_sources().into_iter().collect();
    for (table, functions) in TABLES.iter().zip([37, 3]) {
        assert_eq!(table_faults(&files, table), Vec::<String>::new());
        assert_eq!(rows(&files[table.file]).len(), functions, "{}", table.file);
    }

    // Every row, taken out in turn.
    for table in &TABLES {
        let src = &files[table.file];
        for (path, _) in rows(src) {
            let gone = changed(src, &format!("row(\"{path}\""), "gone(\"\"");
            let mut without = files.clone();
            without.insert(table.file.to_owned(), gone);
            assert_eq!(
                table_faults(&without, table),
                [format!("{path}: checks a service and has no row")]
            );
        }
    }
}

const KW: &str = "crates/oxicrypt-aes/src/kw.rs";
const MODES: &str = "crates/oxicrypt-aes/src/modes.rs";
const TLS12: &str = "crates/oxicrypt-aes/src/tls12_record.rs";
const RECORD_KEY: &str = "crates/oxicrypt-aes/src/record_key.rs";
const CMAC: &str = "crates/oxicrypt-cmac/src/cmac.rs";

/// Code that calls `RecordKey::require_usable`, which checks a service, on a
/// receiver whose type stands in each form, and the function that makes the
/// call. The last three forms are not read.
const RECEIVERS: [(&str, &str); 8] = [
    (
        "pub fn path(k: &crate::record_key::RecordKey<4>) { k.require_usable(D, S)?; }",
        "path",
    ),
    (
        "pub fn lifetime<'a>(k: &'a RecordKey<4>) { k.require_usable(D, S)?; }",
        "lifetime",
    ),
    (
        "pub fn exclusive<'a>(k: &'a mut RecordKey<4>) { k.require_usable(D, S)?; }",
        "exclusive",
    ),
    (
        "struct Holder { inner: crate::record_key::RecordKey<4> }\n\
         impl Holder { pub fn field(&self) { self.inner.require_usable(D, S)?; } }",
        "Holder::field",
    ),
    (
        "pub fn constructed() {\n\
         let k = record_key::RecordKey::new(); k.require_usable(D, S)?; }",
        "constructed",
    ),
    (
        "pub fn generic(k: Box<RecordKey<4>>) { k.require_usable(D, S)?; }",
        "generic",
    ),
    (
        "pub fn opaque(k: &impl Deref<Target = RecordKey<4>>) { k.require_usable(D, S)?; }",
        "opaque",
    ),
    (
        "pub fn chained() { let k = CbcKey::new().inner(); k.require_usable(D, S)?; }",
        "chained",
    ),
];

/// Asserts that each of [`RECEIVERS`], added to the crate, is one fault that
/// names its function.
fn assert_receivers_are_named(files: &Files) {
    let mut wrong = Vec::new();
    for (code, path) in RECEIVERS {
        let mut fixture = files.clone();
        let source = format!("{}\n{code}\n", files[RECORD_KEY]);
        fixture.insert(RECORD_KEY.to_owned(), source);
        let faults = table_faults(&fixture, &TABLES[0]);
        if faults != [format!("{path}: checks a service and has no row")] {
            wrong.push((path, faults));
        }
    }
    assert_eq!(wrong, [], "(function, faults)");
}

/// Each way a table can fall short of the crate, in a changed copy of its
/// sources, is reported as one fault that names the function, or the file
/// whose test does not run the table.
#[test]
fn aes_profile_tables_faults_are_named() {
    let files: Files = workspace_sources().into_iter().collect();
    assert_receivers_are_named(&files);
    let [aes, cmac] = &TABLES;
    let [kw_wrap, set_key] = ["pub fn kw_wrap(", "    pub fn set_key("];
    let left = "    pub const fn records_left(";
    // Each change to a file, by what is put before a text of it or in its
    // place, and the one fault it causes.
    for (table, file, from, to, expected) in [
        // A new function that makes the check itself.
        (
            aes,
            KW,
            kw_wrap,
            format!("pub fn added() {{ require_allowed(S)?; }}\n{kw_wrap}"),
            "added: checks a service and has no row",
        ),
        (
            aes,
            KW,
            kw_wrap,
            format!("pub fn added(k: &K) {{ gate(k.schedule\n.service(S)); }}\n{kw_wrap}"),
            "added: checks a service and has no row",
        ),
        (
            cmac,
            CMAC,
            "fn cmac_core(",
            "pub fn added() { require_allowed(S)?; }\nfn cmac_core(".to_owned(),
            "added: checks a service and has no row",
        ),
        // One that makes it through a private function, or through two.
        (
            aes,
            MODES,
            set_key,
            format!("    pub fn set_other(&mut self) {{ self.schedule.set_for(k, S) }}\n{set_key}"),
            "CbcKey::set_other: checks a service and has no row",
        ),
        (
            aes,
            TLS12,
            left,
            format!("    pub fn added(&mut self) {{ self.key.require_usable(D, S)?; }}\n{left}"),
            "Tls12RecordKey::added: checks a service and has no row",
        ),
        (
            aes,
            KW,
            kw_wrap,
            format!(
                "fn first() {{ require_allowed(S)?; }}\nfn second() {{ first()?; }}\n\
                 pub fn added() {{ crate::kw::second()?; }}\n{kw_wrap}"
            ),
            "added: checks a service and has no row",
        ),
        // A private one that nothing calls, such as a method of a trait.
        (
            aes,
            RECORD_KEY,
            "impl<const IV: usize> Drop for",
            "impl T for X { fn hidden(&self) { require_allowed(S)?; } }\n\
             impl<const IV: usize> Drop for"
                .to_owned(),
            "X::hidden: checks a service and has no caller",
        ),
        // A function that no longer checks.
        (
            cmac,
            CMAC,
            "    require_allowed(key.service.ok_or(Error::InvalidInput)?)?;\n    if mac.len()",
            "    if mac.len()".to_owned(),
            "cmac_verify: has a row and checks no service",
        ),
        // A row that calls another function than it names.
        (
            aes,
            aes.file,
            "kw_wrap_inverse(&kw(key)",
            "kw_wrap(&kw(key)".to_owned(),
            "kw_wrap_inverse: its row does not call it",
        ),
        (
            aes,
            aes.file,
            "Tls12RecordKey::new().set_open_key(",
            "Tls13RecordKey::new().set_open_key(".to_owned(),
            "Tls12RecordKey::set_open_key: its row does not call it",
        ),
        // A test that does not run, and one that leaves out the first row.
        (
            aes,
            aes.file,
            "#[cfg_attr(miri, ignore = \"starts a child process\")]",
            "#[ignore]".to_owned(),
            "crates/oxicrypt-aes/src/profile_tests.rs: no test runs the table",
        ),
        (
            cmac,
            cmac.file,
            "in &CHECKING_FUNCTIONS {",
            "in &CHECKING_FUNCTIONS[1..] {".to_owned(),
            "crates/oxicrypt-cmac/src/lib.rs: no test runs the table",
        ),
    ] {
        let mut fixture = files.clone();
        fixture.insert(file.to_owned(), changed(&files[file], from, &to));
        assert_eq!(table_faults(&fixture, table), [expected], "{to}");
    }
}
