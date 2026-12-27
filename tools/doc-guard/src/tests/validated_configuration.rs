//! The build of the library against its definition,
//! `docs/validation/validated-configuration.toml`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::slh_dsa_buffers::{
    blank_comments_and_literals, first_top_level, ident_at, keyword_at, matching_close,
    split_top_level,
};
use super::{BTreeMap, BTreeSet, OUT_OF_BOUNDARY, Path, PathBuf, fs, read_source, source_root};

pub(super) const DEFINITION: &str = "docs/validation/validated-configuration.toml";
const WORKFLOW: &str = ".github/workflows/release-artifacts.yml";
const CARGO_CONFIG: &str = ".cargo/config.toml";
const CI: &str = ".github/workflows/ci.yml";

/// The step of [`CI`] that reads the compiled comparison of each release target.
const COMPARISON_STEP: &str = "- name: Compiled comparison of secret values, with its control";

/// The package the library is built from.
const LIBRARY: &str = "oxicrypt-ffi";

/// Crates whose purpose is to run work on threads they create.
const THREAD_POOL_CRATES: [&str; 6] = [
    "async-std",
    "rayon",
    "rayon-core",
    "scoped_threadpool",
    "threadpool",
    "tokio",
];

/// Flags of `grep` and of PowerShell commands that start as Cargo's `-F` does.
const OTHER_FLAGS: [&str; 3] = ["grep -F ", "-First ", "-FilePath "];

/// The arguments of `include!` that name a file a build script writes and that
/// holds data alone: the integrity test's verifying key.
const GENERATED_FILES: [&str; 1] = [r#"concat!(env!("OUT_DIR"), "/verify_key.rs")"#];

// ----- reading the definition -----

/// The part of TOML the definition uses: strings without escapes, booleans,
/// arrays and inline tables.
#[derive(Debug)]
enum Value {
    Text(String),
    Flag(bool),
    List(Vec<Value>),
    Table(BTreeMap<String, Value>),
}

/// `text` after any whitespace, newlines and `#` comments.
fn skip_blank(text: &str) -> &str {
    let mut rest = text.trim_start();
    while rest.starts_with('#') {
        rest = rest.find('\n').map_or("", |end| &rest[end..]).trim_start();
    }
    rest
}

/// `text` after `expected`, or an error naming what stands there.
fn after<'a>(text: &'a str, expected: &str) -> Result<&'a str, String> {
    let rest = skip_blank(text);
    rest.strip_prefix(expected).ok_or_else(|| {
        let found: String = rest.chars().take(40).collect();
        format!("`{expected}` expected at {found:?}")
    })
}

fn parse_entry(text: &str) -> Result<(String, Value, &str), String> {
    let rest = skip_blank(text);
    let key = ident_at(rest, 0);
    if key.is_empty() {
        let found: String = rest.chars().take(40).collect();
        return Err(format!("a key expected at {found:?}"));
    }
    let (value, rest) = parse_value(after(&rest[key.len()..], "=")?)?;
    Ok((key.to_owned(), value, rest))
}

fn insert(table: &mut BTreeMap<String, Value>, key: String, value: Value) -> Result<(), String> {
    if table.contains_key(&key) {
        return Err(format!("`{key}` is given twice"));
    }
    table.insert(key, value);
    Ok(())
}

fn parse_value(text: &str) -> Result<(Value, &str), String> {
    let rest = skip_blank(text);
    if let Some(quote) = rest.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let body = &rest[1..];
        let end = body.find(quote).ok_or("a string is not closed")?;
        let value = &body[..end];
        if value.contains(['\\', '\n']) {
            return Err(format!("an escape or a newline in the string {value:?}"));
        }
        return Ok((Value::Text(value.to_owned()), &body[end + 1..]));
    }
    if let Some(mut rest) = rest.strip_prefix('[') {
        let mut items = Vec::new();
        loop {
            rest = skip_blank(rest);
            if let Some(rest) = rest.strip_prefix(']') {
                return Ok((Value::List(items), rest));
            }
            let (item, next) = parse_value(rest)?;
            items.push(item);
            rest = skip_blank(next);
            if !rest.starts_with(']') {
                rest = after(rest, ",")?;
            }
        }
    }
    if let Some(mut rest) = rest.strip_prefix('{') {
        let mut table = BTreeMap::new();
        loop {
            let (key, value, next) = parse_entry(rest)?;
            insert(&mut table, key, value)?;
            rest = skip_blank(next);
            if let Some(rest) = rest.strip_prefix('}') {
                return Ok((Value::Table(table), rest));
            }
            rest = after(rest, ",")?;
        }
    }
    match ident_at(rest, 0) {
        "true" => Ok((Value::Flag(true), &rest[4..])),
        "false" => Ok((Value::Flag(false), &rest[5..])),
        other => Err(format!("a value expected at {other:?}")),
    }
}

fn parse_document(text: &str) -> Result<BTreeMap<String, Value>, String> {
    let mut table = BTreeMap::new();
    let mut rest = skip_blank(text);
    while !rest.is_empty() {
        let (key, value, next) = parse_entry(rest)?;
        insert(&mut table, key, value)?;
        rest = skip_blank(next);
    }
    Ok(table)
}

fn take(table: &mut BTreeMap<String, Value>, key: &str) -> Result<Value, String> {
    table
        .remove(key)
        .ok_or_else(|| format!("`{key}` is missing"))
}

fn take_text(table: &mut BTreeMap<String, Value>, key: &str) -> Result<String, String> {
    match take(table, key)? {
        Value::Text(text) if !text.trim().is_empty() => Ok(text),
        other => Err(format!("`{key}` is not a non-empty string: {other:?}")),
    }
}

fn take_flag(table: &mut BTreeMap<String, Value>, key: &str) -> Result<bool, String> {
    match take(table, key)? {
        Value::Flag(flag) => Ok(flag),
        other => Err(format!("`{key}` is not true or false: {other:?}")),
    }
}

/// Every table of the list `key`, each read by `read`, which must take every
/// key the table holds.
fn take_tables<T>(
    table: &mut BTreeMap<String, Value>,
    key: &str,
    read: impl Fn(&mut BTreeMap<String, Value>) -> Result<T, String>,
) -> Result<Vec<T>, String> {
    let Value::List(items) = take(table, key)? else {
        return Err(format!("`{key}` is not a list"));
    };
    items
        .into_iter()
        .map(|item| {
            let Value::Table(mut entry) = item else {
                return Err(format!("`{key}` holds {item:?}, not a table"));
            };
            let value = read(&mut entry).map_err(|e| format!("`{key}`: {e}"))?;
            match entry.keys().next() {
                Some(extra) => Err(format!("`{key}`: unknown key `{extra}`")),
                None => Ok(value),
            }
        })
        .collect()
}

struct Target {
    triple: String,
    package: String,
    profile: String,
    build: String,
}

struct Crate {
    name: String,
    accelerated: bool,
    in_library: bool,
}

pub(super) struct Feature {
    pub(super) owner: String,
    pub(super) name: String,
    pub(super) on: BTreeSet<String>,
}

/// One entry of an `IMPLEMENTATIONS` list, or one line that stands for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Implementation {
    /// The crate that has the list.
    pub(super) owner: String,
    pub(super) operation: String,
    pub(super) name: String,
    /// `None` for a portable implementation.
    pub(super) module: Option<String>,
}

pub(super) struct Definition {
    targets: Vec<Target>,
    crates: Vec<Crate>,
    pub(super) features: Vec<Feature>,
    pub(super) implementations: Vec<Implementation>,
    pub(super) excluded: Vec<Implementation>,
}

fn take_implementation(entry: &mut BTreeMap<String, Value>) -> Result<Implementation, String> {
    Ok(Implementation {
        owner: take_text(entry, "crate")?,
        operation: take_text(entry, "operation")?,
        name: take_text(entry, "name")?,
        module: entry
            .contains_key("module")
            .then(|| take_text(entry, "module"))
            .transpose()?,
    })
}

impl Definition {
    pub(super) fn parse(text: &str) -> Result<Self, String> {
        let mut document = parse_document(text)?;
        if !take_flag(&mut document, "single_threaded")? {
            return Err("the module is single-threaded, and `single_threaded` is false".into());
        }
        let definition = Self {
            targets: take_tables(&mut document, "targets", |entry| {
                Ok(Target {
                    triple: take_text(entry, "triple")?,
                    package: take_text(entry, "package")?,
                    profile: take_text(entry, "profile")?,
                    build: take_text(entry, "build")?,
                })
            })?,
            crates: take_tables(&mut document, "crates", |entry| {
                Ok(Crate {
                    name: take_text(entry, "name")?,
                    accelerated: take_flag(entry, "accelerated")?,
                    in_library: take_flag(entry, "in_library")?,
                })
            })?,
            features: take_tables(&mut document, "features", |entry| {
                let Value::List(on) = take(entry, "on")? else {
                    return Err("`on` is not a list".into());
                };
                take_text(entry, "reason")?;
                Ok(Feature {
                    owner: take_text(entry, "crate")?,
                    name: take_text(entry, "feature")?,
                    on: on
                        .into_iter()
                        .map(|target| match target {
                            Value::Text(triple) => Ok(triple),
                            other => Err(format!("`on` holds {other:?}")),
                        })
                        .collect::<Result<_, _>>()?,
                })
            })?,
            implementations: take_tables(&mut document, "implementations", take_implementation)?,
            excluded: take_tables(&mut document, "excluded", |entry| {
                take_text(entry, "reason")?;
                let implementation = take_implementation(entry)?;
                if implementation.module.is_none() {
                    return Err("an excluded implementation has no `module`".into());
                }
                Ok(implementation)
            })?,
        };
        if let Some(extra) = document.keys().next() {
            return Err(format!("unknown key `{extra}`"));
        }
        definition.check()?;
        Ok(definition)
    }

    /// Refuses an empty list of targets or crates, a target, crate or feature
    /// given twice, and a feature line that names a target the file does not
    /// list, or a crate it does not list other than [`LIBRARY`].
    fn check(&self) -> Result<(), String> {
        if self.targets.is_empty() || self.crates.is_empty() {
            return Err("no release target or no crate is listed".into());
        }
        let triples: BTreeSet<&String> = self.targets.iter().map(|t| &t.triple).collect();
        let crates: BTreeSet<&str> = self.crates.iter().map(|c| c.name.as_str()).collect();
        let features: BTreeSet<_> = self.features.iter().map(|f| (&f.owner, &f.name)).collect();
        if triples.len() != self.targets.len()
            || crates.len() != self.crates.len()
            || features.len() != self.features.len()
        {
            return Err("a target, a crate or a feature is listed twice".into());
        }
        for feature in &self.features {
            if feature.owner != LIBRARY && !crates.contains(feature.owner.as_str()) {
                return Err(format!("a feature names the crate {}", feature.owner));
            }
            if let Some(unknown) = feature.on.iter().find(|t| !triples.contains(t)) {
                return Err(format!("a feature is on for the target {unknown}"));
            }
        }
        Ok(())
    }

    /// The definition of the tree the checks read.
    pub(super) fn read() -> Self {
        Self::parse(&read_source(DEFINITION)).unwrap_or_else(|e| panic!("{DEFINITION}: {e}"))
    }

    /// The release targets.
    pub(super) fn triples(&self) -> impl Iterator<Item = &str> {
        self.targets.iter().map(|target| target.triple.as_str())
    }

    /// The crates inside the cryptographic boundary.
    pub(super) fn crates(&self) -> impl Iterator<Item = &str> {
        self.crates.iter().map(|c| c.name.as_str())
    }

    pub(super) fn accelerated_crates(&self) -> impl Iterator<Item = &str> {
        self.crates
            .iter()
            .filter(|c| c.accelerated)
            .map(|c| c.name.as_str())
    }

    /// The accelerated crates whose code is in the library.
    pub(super) fn accelerated_library_crates(&self) -> impl Iterator<Item = &str> {
        self.crates
            .iter()
            .filter(|c| c.accelerated && c.in_library)
            .map(|c| c.name.as_str())
    }

    /// Whether `feature` of `owner` is on in the library: `None` when it is on
    /// for some release targets only, or is not listed.
    fn feature_state(&self, owner: &str, feature: &str) -> Option<bool> {
        let line = self
            .features
            .iter()
            .find(|f| f.owner == owner && f.name == feature)?;
        if line.on.is_empty() {
            Some(false)
        } else if line.on.len() == self.targets.len() {
            Some(true)
        } else {
            None
        }
    }
}

// ----- reading Rust source as the library compiles it -----

/// The value of the `cfg` predicate `text` in the library, for every release
/// target alike: `None` when it is not the same for all of them, or not known
/// here. `test` is false.
fn cfg_value(text: &str, feature: &dyn Fn(&str) -> Option<bool>) -> Option<bool> {
    let text = text.trim();
    let arguments = |name: &str| -> Option<Vec<Option<bool>>> {
        let inner = text
            .strip_prefix(name)?
            .trim_start()
            .strip_prefix('(')?
            .strip_suffix(')')?;
        Some(
            split_top_level(inner)
                .into_iter()
                .map(|argument| cfg_value(argument, feature))
                .collect(),
        )
    };
    if text == "test" {
        return Some(false);
    }
    if let Some(values) = arguments("not") {
        return values.first().copied().flatten().map(|value| !value);
    }
    if let Some(values) = arguments("all") {
        return if values.contains(&Some(false)) {
            Some(false)
        } else {
            values.iter().all(Option::is_some).then_some(true)
        };
    }
    if let Some(values) = arguments("any") {
        return if values.contains(&Some(true)) {
            Some(true)
        } else {
            values.iter().all(Option::is_some).then_some(false)
        };
    }
    let name = text
        .strip_prefix("feature")?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    feature(name.strip_prefix('"')?.strip_suffix('"')?)
}

fn skip_ws(text: &str, from: usize) -> usize {
    from + text[from..].len() - text[from..].trim_start().len()
}

/// The offset past whatever an attribute that ends just before `from` stands
/// on: an item, a statement, a field, a match arm or a block. Where the extent
/// is not certain, an early offset is returned, so the text after it is read
/// and not hidden.
fn end_of_gated(text: &str, from: usize) -> usize {
    let bytes = text.as_bytes();
    let close = |open: usize| matching_close(text, open).map_or(text.len(), |end| end + 1);
    let mut at = skip_ws(text, from);
    while bytes.get(at) == Some(&b'#') {
        at = skip_ws(text, close(skip_ws(text, at + 1)));
    }
    if keyword_at(text, at, "pub") {
        at = skip_ws(text, at + 3);
        if bytes.get(at) == Some(&b'(') {
            at = skip_ws(text, close(at));
        }
    }
    let word = ident_at(text, at);
    let after_word = skip_ws(text, at + word.len());
    let braced = match word {
        "mod" | "fn" | "impl" | "struct" | "enum" | "union" | "trait" | "unsafe" | "extern"
        | "async" | "for" | "while" | "loop" | "if" | "match" => true,
        "const" => matches!(
            ident_at(text, after_word),
            "fn" | "unsafe" | "extern" | "async"
        ),
        _ => bytes.get(at) == Some(&b'{') || bytes.get(after_word) == Some(&b'!'),
    };
    if braced {
        return match first_top_level(text, at, b"{;") {
            Some(end) if bytes.get(end) == Some(&b'{') => close(end),
            Some(end) => end + 1,
            None => text.len(),
        };
    }
    let statement = matches!(word, "let" | "use" | "static" | "type" | "const");
    let mut depth = 0usize;
    for (offset, &byte) in bytes.iter().enumerate().skip(at) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' if depth == 0 => return offset,
            b')' | b']' | b'}' => depth -= 1,
            b';' if depth == 0 => return offset + 1,
            b',' if depth == 0 && !statement => return offset + 1,
            b'>' if depth == 0 && offset > 0 && bytes.get(offset - 1) == Some(&b'=') => {
                let body = skip_ws(text, offset + 1);
                if bytes.get(body) == Some(&b'{') {
                    return close(body);
                }
            }
            _ => {}
        }
    }
    text.len()
}

/// `src` with comments, literals and every item the library does not compile
/// blanked: test code, and items under a `cfg` that is false in it. Offsets are
/// those of `src`.
fn compiled_code(src: &str, feature: &dyn Fn(&str) -> Option<bool>) -> String {
    let mut code = blank_comments_and_literals(src);
    let mut from = 0;
    while let Some(at) = code[from..].find('#').map(|p| from + p) {
        from = at + 1;
        let inner = code.as_bytes().get(from) == Some(&b'!');
        let open = skip_ws(&code, from + usize::from(inner));
        let Some(end) = (code.as_bytes().get(open) == Some(&b'['))
            .then(|| matching_close(&code, open))
            .flatten()
        else {
            continue;
        };
        let name_at = skip_ws(&code, open + 1);
        let excluded = match ident_at(&code, name_at) {
            "test" => true,
            "cfg" => src
                .get(name_at + 3..end)
                .and_then(|p| p.trim().strip_prefix('(')?.strip_suffix(')'))
                .is_some_and(|predicate| cfg_value(predicate, feature) == Some(false)),
            _ => false,
        };
        if !excluded {
            continue;
        }
        let gated = match (inner, code[..at].contains(['{', ';'])) {
            (false, _) => at..end_of_gated(&code, end + 1),
            (true, false) => 0..code.len(),
            (true, true) => continue,
        };
        let blank: String = code[gated.clone()]
            .chars()
            .map(|c| if c == '\n' { '\n' } else { ' ' })
            .collect();
        // One space per byte keeps the offsets when an identifier is not ASCII.
        let missing = gated.len() - blank.len();
        code.replace_range(gated, &(blank + &" ".repeat(missing)));
    }
    code
}

/// The modules `code` declares: the names from the file's own level down, and
/// whether the body is in another file.
fn declared_modules(code: &str) -> Vec<(Vec<String>, bool)> {
    let mut open: Vec<(usize, String)> = Vec::new();
    let mut out = Vec::new();
    for (at, _) in code.match_indices("mod") {
        if !keyword_at(code, at, "mod") {
            continue;
        }
        let name_at = skip_ws(code, at + 3);
        let name = ident_at(code, name_at);
        let next = skip_ws(code, name_at + name.len());
        let in_file = match code.as_bytes().get(next) {
            Some(b';') => true,
            Some(b'{') => false,
            _ => continue,
        };
        open.retain(|(end, _)| *end > at);
        let path = open.iter().map(|(_, n)| n.clone());
        out.push((path.chain([name.to_owned()]).collect(), in_file));
        if !in_file {
            let end = matching_close(code, next).unwrap_or(code.len());
            open.push((end, name.to_owned()));
        }
    }
    out
}

/// One source file of a crate, as the library compiles it.
pub(super) struct Source {
    pub(super) file: PathBuf,
    raw: String,
    pub(super) code: String,
}

/// The line of the first `include!` in `source` that is not of a file in
/// `GENERATED_FILES`.
fn unread_include(source: &str, code: &str) -> Option<usize> {
    code.match_indices("include")
        .filter(|&(at, word)| keyword_at(code, at, word))
        .find(|&(at, word)| {
            let bang = skip_ws(code, at + word.len());
            let open = skip_ws(code, bang + 1);
            let argument = || source.get(open + 1..matching_close(code, open)?);
            code[bang..].starts_with('!')
                && !argument().is_some_and(|a| GENERATED_FILES.contains(&a.trim()))
        })
        .map(|(at, _)| code[..at].matches('\n').count() + 1)
}

/// The source files of the crate at `dir` that hold code of the library, and
/// any file under `src/` that no module declaration reaches, which is read as
/// a crate root. The binaries under `src/bin/` are not code of the library.
pub(super) fn library_sources(
    dir: &Path,
    feature: &dyn Fn(&str) -> Option<bool>,
) -> Result<Vec<Source>, String> {
    fn walk(dir: &Path, out: &mut BTreeSet<PathBuf>) -> Result<(), String> {
        let entries = fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))?;
        for entry in entries {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                walk(&path, out)?;
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                out.insert(path);
            }
        }
        Ok(())
    }

    let src = dir.join("src");
    let mut files = BTreeSet::new();
    walk(&src, &mut files)?;
    files.retain(|file| !file.starts_with(src.join("bin")));
    let mut roots = vec![src.join("lib.rs")];
    let mut declared = BTreeSet::new();
    let mut sources: BTreeMap<PathBuf, Source> = BTreeMap::new();
    while let Some(root) = roots.pop() {
        // (file, is a crate root, holds code of the library)
        let mut queue = vec![(root, true, true)];
        while let Some((file, is_root, compiled)) = queue.pop() {
            let first_visit = declared.insert(file.clone());
            if !first_visit && (!compiled || sources.contains_key(&file)) {
                continue;
            }
            let raw =
                fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
            let all = blank_comments_and_literals(&raw);
            let code = compiled_code(&raw, feature);
            if compiled && code.contains("#[path") {
                return Err(format!("{}: `#[path]` is not read here", file.display()));
            }
            if compiled && let Some(line) = unread_include(&raw, &code) {
                return Err(format!(
                    "{}:{line}: `include!` of a file that is not read here",
                    file.display()
                ));
            }
            let parent = file.parent().unwrap_or(dir);
            let base = match file.file_stem().and_then(|s| s.to_str()) {
                Some(stem) if !is_root && stem != "mod" => parent.join(stem),
                _ => parent.to_owned(),
            };
            let kept = declared_modules(&code);
            for module in declared_modules(&all) {
                let (path, true) = &module else { continue };
                let stem = path.iter().fold(base.clone(), |dir, name| dir.join(name));
                let candidates = [stem.with_extension("rs"), stem.join("mod.rs")];
                let compiled = compiled && kept.contains(&module);
                match candidates.into_iter().find(|c| files.contains(c)) {
                    Some(next) => queue.push((next, false, compiled)),
                    None if compiled => {
                        let name = path.join("::");
                        return Err(format!("{}: no file for `mod {name}`", file.display()));
                    }
                    None => {}
                }
            }
            if compiled {
                sources.insert(file.clone(), Source { file, raw, code });
            }
        }
        if roots.is_empty() {
            roots.extend(files.iter().find(|f| !declared.contains(*f)).cloned());
        }
    }
    Ok(sources.into_values().collect())
}

/// The lines of `code` that name a module called `thread`, as a segment of a
/// path or in a `use`, or a function of the operating system that starts a
/// thread.
fn thread_lines(code: &str) -> Vec<usize> {
    let mut uses = Vec::new();
    for (at, _) in code.match_indices("use") {
        if keyword_at(code, at, "use") {
            uses.push(at..code[at..].find(';').map_or(code.len(), |end| at + end));
        }
    }
    let in_path = code.match_indices("thread").filter(|&(at, word)| {
        code[..at].trim_end().ends_with("::")
            || code[at + word.len()..].trim_start().starts_with("::")
            || uses.iter().any(|range| range.contains(&at))
    });
    in_path
        .chain(code.match_indices("pthread_create"))
        .chain(code.match_indices("CreateThread"))
        .filter(|&(at, word)| keyword_at(code, at, word))
        .map(|(at, _)| code[..at].matches('\n').count() + 1)
        .collect()
}

/// The entries of the `IMPLEMENTATIONS` list that `sources`, the files of the
/// crate `owner`, declare, or none when they do not use the name. A crate that
/// uses the name, other than at the end of a path, and has no single `const`
/// that `parse_list` reads is refused.
fn listed_implementations(owner: &str, sources: &[Source]) -> Result<Vec<Implementation>, String> {
    let mut is_named = false;
    let mut declared = Vec::new();
    for source in sources {
        for (at, name) in source.code.match_indices("IMPLEMENTATIONS") {
            let before = source.code[..at].trim_end();
            if !keyword_at(&source.code, at, name) || before.ends_with("::") {
                continue;
            }
            is_named = true;
            if ["const", "static", "mut"]
                .iter()
                .any(|k| before.ends_with(k))
            {
                declared.push((source, at));
            }
        }
    }
    match declared.as_slice() {
        [] if !is_named => Ok(Vec::new()),
        [(source, at)] => parse_list(owner, source, *at),
        _ => Err(format!(
            "{owner}: IMPLEMENTATIONS is not declared by one `const` that this test reads"
        )),
    }
}

/// The entries of the list whose name is at `at` in `source`, which must be
/// declared as `const IMPLEMENTATIONS: … = &[…];`.
fn parse_list(owner: &str, source: &Source, at: usize) -> Result<Vec<Implementation>, String> {
    let (code, raw) = (&source.code, &source.raw);
    let what = |problem: &str| format!("{}: IMPLEMENTATIONS {problem}", source.file.display());
    let open = first_top_level(code, at, b"=")
        .map(|equals| skip_ws(code, equals + 1))
        .filter(|&and| code[and..].starts_with('&') && code[..at].trim_end().ends_with("const"))
        .map(|and| skip_ws(code, and + 1))
        .filter(|&open| code[open..].starts_with('['))
        .ok_or_else(|| what("is not a `const` slice literal"))?;
    let end = matching_close(code, open).ok_or_else(|| what("is not closed"))?;
    if !code[end + 1..].trim_start().starts_with(';') {
        return Err(what("is not a slice literal alone"));
    }
    let mut out = Vec::new();
    let mut from = open;
    while let Some(entry) = code[from..end]
        .find("Implementation")
        .map(|p| from + p + "Implementation".len())
    {
        let brace = skip_ws(code, entry);
        if code.as_bytes().get(brace) != Some(&b'{') {
            return Err(what("holds an entry that is not a struct literal"));
        }
        from = matching_close(code, brace).ok_or_else(|| what("is not closed"))?;
        let field = |name: &str| -> Result<&str, String> {
            let at = code[brace..from]
                .match_indices(name)
                .map(|(p, _)| brace + p)
                .find(|&p| {
                    keyword_at(code, p, name)
                        && code[p + name.len()..].trim_start().starts_with(':')
                })
                .ok_or_else(|| what(&format!("holds an entry without `{name}`")))?;
            let value = at + code[at..].find(':').unwrap_or(0) + 1;
            let stop = first_top_level(code, value, b",}").unwrap_or(from);
            Ok(raw[value..stop].trim())
        };
        let text = |name: &str| -> Result<String, String> {
            field(name)?
                .strip_prefix("c\"")
                .and_then(|v| v.strip_suffix('"'))
                .map(ToOwned::to_owned)
                .ok_or_else(|| what(&format!("holds a `{name}` that is not a C string literal")))
        };
        let tested = field("tested")?;
        out.push(Implementation {
            owner: owner.to_owned(),
            operation: text("algorithm")?,
            name: text("name")?,
            module: match field("accelerated")? {
                "true" => Some(tested.trim_end_matches("::tested").to_owned()),
                "false" => None,
                _ => return Err(what("holds an `accelerated` that is not a literal")),
            },
        });
    }
    if split_top_level(&code[open + 1..end]).len() != out.len() {
        return Err(what("holds an entry that is not a struct literal"));
    }
    Ok(out)
}

// ----- reading the build -----

/// A command of the release workflow that builds with Cargo.
struct BuildCommand {
    /// The `case` arm it stands in, which is a value of `matrix.format`.
    arm: Option<String>,
    text: String,
}

/// The Cargo build commands of `workflow`, continuation lines joined.
fn build_commands(workflow: &str) -> Vec<BuildCommand> {
    let mut out = Vec::new();
    let mut arm = None;
    let mut joined = String::new();
    for line in workflow.lines().map(str::trim) {
        if joined.is_empty() && line.starts_with('#') {
            continue;
        }
        if let Some(start) = line.strip_suffix('\\') {
            joined.push_str(start);
            continue;
        }
        joined.push_str(line);
        let command = std::mem::take(&mut joined);
        if let Some(name) = command.strip_suffix(')')
            && !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric())
        {
            arm = Some(name.to_owned());
        } else if command == ";;" || command == "esac" {
            arm = None;
        }
        let start = ["build ", "zigbuild ", "rustc ", "install "]
            .iter()
            .filter_map(|verb| command.find(&format!("cargo {verb}")))
            .min();
        if let Some(start) = start {
            out.push(BuildCommand {
                arm: arm.clone(),
                text: command[start..].to_owned(),
            });
        }
    }
    out
}

/// The lines of `text`, a file named `file`, that hold a flag of Cargo's for
/// features or a `cfg` of one, comment lines and `OTHER_FLAGS` left out.
fn feature_flag_faults(file: &str, text: &str) -> Vec<String> {
    let is_flag = |word: &str| {
        word.starts_with("-F")
            || matches!(
                word,
                "--features" | "--all-features" | "--no-default-features"
            )
    };
    text.lines()
        .map(str::trim)
        .enumerate()
        .filter(|(_, line)| {
            !line.starts_with('#')
                && (line.contains("feature=")
                    || OTHER_FLAGS
                        .iter()
                        .fold((*line).to_owned(), |line, flag| line.replace(flag, ""))
                        .split(|c: char| c.is_whitespace() || "\"'`,=()[]".contains(c))
                        .any(is_flag))
        })
        .map(|(index, line)| format!("{file}:{} passes a feature flag: {line}", index + 1))
        .collect()
}

/// The packages the Cargo command `command` names with `-p`.
fn command_packages(command: &str) -> Vec<&str> {
    let words: Vec<&str> = command.split_whitespace().collect();
    words
        .windows(2)
        .filter(|pair| pair[0] == "-p")
        .map(|pair| pair[1])
        .collect()
}

/// The `matrix.format` of each target the release workflow builds.
fn workflow_targets(workflow: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut format = String::new();
    for line in workflow.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("format: ") {
            value.clone_into(&mut format);
        } else if let Some(triple) = line.strip_prefix("target: ")
            && !format.is_empty()
        {
            // Only a matrix entry has a `format` before its `target`.
            out.insert(triple.to_owned(), std::mem::take(&mut format));
        }
    }
    out
}

/// The words of the loop `for T in <targets>; do` of `COMPARISON_STEP` in
/// `ci`, comment lines left out. Empty when there is no such step or loop.
fn comparison_targets(ci: &str) -> BTreeSet<String> {
    let step: Vec<&str> = ci
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != COMPARISON_STEP)
        .skip(1)
        .take_while(|line| !line.starts_with("- "))
        .filter(|line| !line.starts_with('#'))
        .collect();
    step.join(" ")
        .split_once("for T in ")
        .and_then(|(_, rest)| rest.split_once("; do"))
        .map(|(targets, _)| {
            targets
                .split_whitespace()
                .filter(|word| *word != "\\")
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

type FeatureSets = BTreeMap<String, BTreeSet<String>>;

/// The library's dependency graph for one release target.
struct Resolution {
    target: String,
    /// The target, and the packages resolved with the library if there are any.
    label: String,
    /// The crates over normal dependency edges, each with its features that are
    /// on.
    graph: FeatureSets,
}

/// What the tree the checks read builds.
struct Build {
    resolved: Vec<Resolution>,
    /// The features each crate declares.
    declared: FeatureSets,
    workflow: String,
    ci: String,
    cargo_config: String,
    /// `<file>:<line>` of each line `thread_lines` finds.
    threads: Vec<String>,
    implementations: Vec<Implementation>,
    /// The modules of the accelerated crates in the library's graph.
    modules: Vec<String>,
}

/// The packages `cargo tree` reports for `arguments`, each with its features
/// that are on, `default` left out: those in the tree of the package `of`, or
/// all of them.
///
/// `$CARGO` is the Cargo that runs this test.
fn cargo_tree(root: &Path, arguments: &[&str], of: Option<&str>) -> FeatureSets {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = std::process::Command::new(cargo)
        .current_dir(root)
        .args(["tree", "--locked", "--no-dedupe", "--edges", "normal"])
        .args(["--prefix", "depth", "--format", "{p}|{f}"])
        .args(arguments)
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo tree {arguments:?} failed; one cause is a registry cache without the locked \
         packages on a machine that is offline:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut out = FeatureSets::new();
    let mut is_wanted = false;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        let package = package.split(' ').next().unwrap_or(package);
        let name = package.trim_start_matches(|c: char| c.is_ascii_digit());
        if package.strip_suffix(name) == Some("0") {
            is_wanted = of.is_none_or(|of| of == name);
        }
        if !is_wanted {
            continue;
        }
        out.entry(name.to_owned()).or_default().extend(
            features
                .split(',')
                .filter(|f| !f.is_empty() && *f != "default")
                .map(ToOwned::to_owned),
        );
    }
    assert!(!out.is_empty(), "cargo tree {arguments:?} reports nothing");
    out
}

/// The library's graph for `target`, resolved with the packages `beside` it.
fn resolve(root: &Path, target: &str, beside: &[&str]) -> Resolution {
    let mut arguments = vec!["--target", target, "-p", LIBRARY];
    for package in beside {
        arguments.extend(["-p", package]);
    }
    Resolution {
        target: target.to_owned(),
        label: if beside.is_empty() {
            target.to_owned()
        } else {
            format!("{target} with {}", beside.join(", "))
        },
        graph: cargo_tree(root, &arguments, Some(LIBRARY)),
    }
}

impl Build {
    fn read(definition: &Definition) -> Result<Self, String> {
        let root = source_root();
        let mut resolved = Vec::new();
        for target in &definition.targets {
            resolved.push(resolve(&root, &target.triple, &[]));
            let mut beside = command_packages(&target.build);
            beside.retain(|package| *package != LIBRARY);
            if !beside.is_empty() {
                resolved.push(resolve(&root, &target.triple, &beside));
            }
        }

        let mut crates: Vec<String> = fs::read_dir(root.join("crates"))
            .map_err(|e| format!("read crates/: {e}"))?
            .filter_map(Result::ok)
            .filter(|entry| entry.path().join("Cargo.toml").is_file())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        crates.retain(|name| name == LIBRARY || !OUT_OF_BOUNDARY.contains(&name.as_str()));
        let mut arguments = vec!["--all-features", "--depth", "0"];
        for name in &crates {
            arguments.extend(["-p", name]);
        }

        let mut threads = Vec::new();
        let mut implementations = Vec::new();
        let mut modules = Vec::new();
        for listed in &definition.crates {
            let feature = |name: &str| definition.feature_state(&listed.name, name);
            let dir = root.join("crates").join(&listed.name);
            let sources = library_sources(&dir, &feature)?;
            if listed.in_library {
                implementations.extend(listed_implementations(&listed.name, &sources)?);
            }
            for source in &sources {
                let file = source.file.strip_prefix(&root).unwrap_or(&source.file);
                threads.extend(
                    thread_lines(&source.code)
                        .iter()
                        .map(|line| format!("{}:{line}", file.display())),
                );
                if listed.in_library && listed.accelerated && source.file.ends_with("src/lib.rs") {
                    let rust_name = listed.name.replace('-', "_");
                    modules.extend(
                        declared_modules(&source.code)
                            .iter()
                            .filter(|(path, _)| path.len() == 1)
                            .map(|(path, _)| format!("{rust_name}::{}", path.join("::"))),
                    );
                }
            }
        }
        Ok(Self {
            resolved,
            declared: cargo_tree(&root, &arguments, None),
            workflow: read_source(WORKFLOW),
            ci: read_source(CI),
            cargo_config: read_source(CARGO_CONFIG),
            threads,
            implementations,
            modules,
        })
    }
}

// ----- the comparison -----

fn feature_faults(definition: &Definition, build: &Build) -> Vec<String> {
    let mut out = Vec::new();
    let is_listed = |owner: &str, name: &str| {
        definition
            .features
            .iter()
            .any(|f| f.owner == owner && f.name == name)
    };
    let holds = |sets: &FeatureSets, owner: &str, name: &str| {
        sets.get(owner)
            .is_some_and(|features| features.contains(name))
    };
    for (owner, features) in &build.declared {
        for name in features.iter().filter(|name| !is_listed(owner, name)) {
            out.push(format!(
                "{owner} declares the feature `{name}`, which the definition does not list"
            ));
        }
    }
    for Feature { owner, name, on } in &definition.features {
        if !holds(&build.declared, owner, name) {
            out.push(format!(
                "the definition lists the feature `{name}` of {owner}, which declares none"
            ));
        }
        for Resolution {
            target,
            label,
            graph,
        } in &build.resolved
        {
            let state = |on: bool| if on { "on" } else { "off" };
            let (resolved, stated) = (holds(graph, owner, name), on.contains(target));
            if resolved != stated {
                out.push(format!(
                    "{label}: `{name}` of {owner} is {}, and the definition says {}",
                    state(resolved),
                    state(stated)
                ));
            }
        }
    }
    out
}

fn graph_faults(definition: &Definition, build: &Build) -> Vec<String> {
    let mut out = Vec::new();
    let boundary: BTreeSet<&str> = definition.crates.iter().map(|c| c.name.as_str()).collect();
    let on_disk: BTreeSet<&str> = build
        .declared
        .keys()
        .map(String::as_str)
        .filter(|name| *name != LIBRARY)
        .collect();
    for name in boundary.symmetric_difference(&on_disk) {
        out.push(format!(
            "{name} is a crate inside the boundary or a line of the definition, not both"
        ));
    }
    let listed: BTreeSet<&str> = definition
        .crates
        .iter()
        .filter(|c| c.in_library)
        .map(|c| c.name.as_str())
        .collect();
    for Resolution { label, graph, .. } in &build.resolved {
        let linked: BTreeSet<&str> = graph
            .keys()
            .map(String::as_str)
            .filter(|name| *name != LIBRARY)
            .collect();
        for name in linked.difference(&listed) {
            out.push(format!(
                "{label}: {name} is in the library's graph, and the definition does not list it there"
            ));
        }
        for name in listed.difference(&linked) {
            out.push(format!(
                "{label}: the definition lists {name} in the library, and it is not in the graph"
            ));
        }
        for name in linked.iter().filter(|n| THREAD_POOL_CRATES.contains(n)) {
            out.push(format!(
                "{label}: the thread-pool crate {name} is in the graph"
            ));
        }
    }
    for place in &build.threads {
        out.push(format!(
            "{place} names the thread module or a function that starts a thread in code the \
             library compiles"
        ));
    }
    out
}

fn workflow_faults(definition: &Definition, build: &Build) -> Vec<String> {
    let mut out = feature_flag_faults(WORKFLOW, &build.workflow);
    out.extend(feature_flag_faults(CARGO_CONFIG, &build.cargo_config));
    let commands = build_commands(&build.workflow);
    let matrix = workflow_targets(&build.workflow);
    for Target {
        triple,
        package,
        profile,
        build: stated,
    } in &definition.targets
    {
        let Some(format) = matrix.get(triple) else {
            out.push(format!("the release workflow does not build {triple}"));
            continue;
        };
        // Any other option could name a package or a profile in another way.
        let profile_flag = format!("--{profile}");
        let options = ["-p", "--target", profile_flag.as_str()];
        let words: Vec<&str> = stated.split_whitespace().collect();
        if package != LIBRARY
            || !command_packages(stated).contains(&LIBRARY)
            || !words.contains(&profile_flag.as_str())
            || words
                .iter()
                .any(|w| w.starts_with('-') && !options.contains(w))
        {
            out.push(format!(
                "{triple}: `{stated}` does not build {package} with the profile {profile} by the \
                 options {options:?} alone"
            ));
        }
        let in_workflow: Vec<&str> = commands
            .iter()
            .filter(|c| c.arm.as_ref() == Some(format))
            .map(|c| c.text.as_str())
            .collect();
        if in_workflow != [stated.as_str()] {
            out.push(format!(
                "{triple}: the definition's build command is `{stated}`, and the release workflow \
                 has {in_workflow:?}"
            ));
        }
    }
    for triple in matrix.keys() {
        if !definition.targets.iter().any(|t| t.triple == *triple) {
            out.push(format!(
                "the release workflow builds {triple}, which the definition does not list"
            ));
        }
    }
    let defined: BTreeSet<String> = definition.triples().map(ToOwned::to_owned).collect();
    let compared = comparison_targets(&build.ci);
    for triple in defined.difference(&compared) {
        out.push(format!(
            "CI does not read the compiled comparison of {triple}"
        ));
    }
    for word in compared.difference(&defined) {
        out.push(format!(
            "CI reads the compiled comparison of {word}, which the definition does not list"
        ));
    }
    out
}

fn implementation_faults(definition: &Definition, build: &Build) -> Vec<String> {
    let mut out = Vec::new();
    let owners: BTreeSet<&str> = definition
        .implementations
        .iter()
        .chain(&build.implementations)
        .map(|i| i.owner.as_str())
        .collect();
    for owner in owners {
        let of_owner = |list: &[Implementation]| -> Vec<Implementation> {
            list.iter().filter(|i| i.owner == owner).cloned().collect()
        };
        let stated = of_owner(&definition.implementations);
        let listed = of_owner(&build.implementations);
        if stated != listed {
            out.push(format!(
                "the implementations of {owner} differ: the definition has {stated:?}, and \
                 `IMPLEMENTATIONS` has {listed:?}"
            ));
        }
    }
    let names = |list: &[Implementation], module: &str| {
        list.iter().any(|i| i.module.as_deref() == Some(module))
    };
    for module in &build.modules {
        let behind_entry = names(&build.implementations, module);
        let excluded = names(&definition.excluded, module);
        if behind_entry == excluded {
            out.push(format!(
                "{module} is {} an `IMPLEMENTATIONS` entry {} on the excluded list",
                if excluded {
                    "both behind"
                } else {
                    "neither behind"
                },
                if excluded { "and" } else { "nor" }
            ));
        }
    }
    for entry in build.implementations.iter().chain(&definition.excluded) {
        if let Some(module) = &entry.module
            && !build.modules.contains(module)
        {
            out.push(format!(
                "{} names {module}, which is no module of an accelerated crate in the library",
                entry.name
            ));
        }
    }
    out
}

fn faults(definition: &Definition, build: &Build) -> Vec<String> {
    [
        feature_faults(definition, build),
        graph_faults(definition, build),
        workflow_faults(definition, build),
        implementation_faults(definition, build),
    ]
    .concat()
}

#[test]
fn validated_build_matches_its_definition() {
    let definition = Definition::read();
    let build = Build::read(&definition).unwrap_or_else(|e| panic!("{e}"));

    // `acvp-harness` turns `testing-interfaces` on. That the library's crates
    // have it when resolved with the harness shows that a feature turned on by
    // a package of the same command is seen, and that the resolutions above
    // hold no other workspace member's features.
    let with_harness = resolve(
        &source_root(),
        &definition.targets[0].triple,
        &["acvp-harness"],
    );
    assert!(
        with_harness.graph["oxicrypt-aes"].contains("testing-interfaces"),
        "acvp-harness no longer turns `testing-interfaces` on, so this control shows nothing"
    );

    let faults = faults(&definition, &build);
    assert!(
        faults.is_empty(),
        "the build differs from {DEFINITION}:\n  {}",
        faults.join("\n  ")
    );
}

mod controls {
    use super::*;

    const DEFINITION: &str = r#"
        # one accelerated crate in the library, with a listed and an excluded module
        single_threaded = true
        targets = [
          { triple = "a-linux", package = "oxicrypt-ffi", profile = "release", build = 'cargo build --release --target "$T" -p oxicrypt-ffi' },
          { triple = "b-linux", package = "oxicrypt-ffi", profile = "release", build = 'cargo build --release --target "$T" -p oxicrypt-ffi' },
        ]
        crates = [
          { name = "sha", accelerated = false, in_library = true },
          { name = "sha-accel", accelerated = true, in_library = true },
          { name = "idle-accel", accelerated = true, in_library = false },
        ]
        features = [
          { crate = "sha", feature = "parallel", on = [], reason = "threads" },
          { crate = "sha", feature = "counter", on = ["a-linux"], reason = "timer" },
        ]
        implementations = [
          { crate = "sha", operation = "SHA-256 compression", name = "fast", module = "sha_accel::fast" },
          { crate = "sha", operation = "SHA-256 compression", name = "portable" },
        ]
        excluded = [
          { crate = "sha", operation = "SHA-256 compression", name = "held", module = "sha_accel::held", reason = "pending" },
        ]
    "#;

    const WORKFLOW: &str = r#"
          - name: a
            format: elf
            target: a-linux
          - name: b
            format: elf
            target: b-linux
          # cargo build --all-features
          case x in
            elf)
              FLAGS=x \
                cargo build --release --target "$T" -p oxicrypt-ffi
              ;;
    "#;

    const CI: &str = r#"
      - name: Another
        run: for T in c-linux; do x; done
      - name: Compiled comparison of secret values, with its control
        run: |
          # for T in c-linux; do
          for T in \
            a-linux \
            b-linux; do
            check "$T"
          done
      - name: The last
        run: for T in c-linux; do x; done
    "#;

    const LIST: &str = r#"
pub const IMPLEMENTATIONS: &[Implementation] = &[
    Implementation {
        algorithm: c"SHA-256 compression",
        name: c"fast",
        accelerated: true,
        tested: sha_accel::fast::tested,
        self_test: "a, b (fast)",
    },
    Implementation {
        algorithm: c"SHA-256 compression",
        name: c"portable",
        accelerated: false,
        tested: portable_tested,
        self_test: "a (portable)",
    },
];
"#;

    fn sets(entries: &[(&str, &[&str])]) -> FeatureSets {
        entries
            .iter()
            .map(|(name, features)| {
                let features = features.iter().map(|f| (*f).to_owned()).collect();
                ((*name).to_owned(), features)
            })
            .collect()
    }

    fn list(source: &str) -> Result<Vec<Implementation>, String> {
        listed_implementations(
            "sha",
            &[Source {
                file: PathBuf::from("lib.rs"),
                raw: source.to_owned(),
                code: compiled_code(source, &|_| None),
            }],
        )
    }

    fn build() -> Build {
        let resolution = |target: &str, features: &[&str]| Resolution {
            target: target.to_owned(),
            label: target.to_owned(),
            graph: sets(&[("oxicrypt-ffi", &[]), ("sha", features), ("sha-accel", &[])]),
        };
        Build {
            resolved: vec![
                resolution("a-linux", &["counter"]),
                resolution("b-linux", &[]),
            ],
            cargo_config: "# --all-features\n[alias]\nx = \"run --quiet\"\n".to_owned(),
            declared: sets(&[
                ("oxicrypt-ffi", &[]),
                ("sha", &["parallel", "counter"]),
                ("sha-accel", &[]),
                ("idle-accel", &[]),
            ]),
            workflow: WORKFLOW.to_owned(),
            ci: CI.to_owned(),
            threads: Vec::new(),
            implementations: list(LIST).unwrap(),
            modules: vec!["sha_accel::fast".to_owned(), "sha_accel::held".to_owned()],
        }
    }

    /// The faults after `change` to the build above.
    fn after_change(change: impl FnOnce(&mut Build)) -> Vec<String> {
        let mut build = build();
        change(&mut build);
        faults(&Definition::parse(DEFINITION).unwrap(), &build)
    }

    /// The faults with `from` in the definition above made `to`.
    fn redefined(from: &str, to: &str) -> Vec<String> {
        assert_eq!(DEFINITION.matches(from).count(), 1, "{from}");
        faults(
            &Definition::parse(&DEFINITION.replace(from, to)).unwrap(),
            &build(),
        )
    }

    fn assert_fault(found: &[String], expected: &str) {
        assert!(
            found.iter().any(|f| f.contains(expected)),
            "{expected:?} is not in {found:#?}"
        );
    }

    #[test]
    fn changed_build_is_reported() {
        assert_eq!(after_change(|_| ()), Vec::<String>::new());
        let graph = |build: &mut Build, name: &str, features: &[&str]| {
            build.resolved[1].graph.extend(sets(&[(name, features)]));
        };
        assert_eq!(
            after_change(|b| graph(b, "sha", &["parallel"])),
            ["b-linux: `parallel` of sha is on, and the definition says off"]
        );
        assert_eq!(
            after_change(|b| b.declared.extend(sets(&[("sha-accel", &["new"])]))),
            ["sha-accel declares the feature `new`, which the definition does not list"]
        );
        assert_eq!(
            after_change(|b| graph(b, "idle-accel", &[])),
            [
                "b-linux: idle-accel is in the library's graph, and the definition does not list \
                 it there"
            ]
        );
        assert_fault(
            &after_change(|b| graph(b, "rayon", &[])),
            "b-linux: the thread-pool crate rayon is in the graph",
        );
        assert_eq!(
            after_change(|b| b.threads.push("sha/src/lib.rs:3".into())),
            [
                "sha/src/lib.rs:3 names the thread module or a function that starts a thread in \
                 code the library compiles"
            ]
        );
        assert_eq!(
            after_change(|b| b.modules.push("sha_accel::other".into())),
            [
                "sha_accel::other is neither behind an `IMPLEMENTATIONS` entry nor on the excluded list"
            ]
        );
        for line in [
            "cargo +nightly build --features x",
            "cargo b --features=x",
            "cross build --all-features",
            "cargo rustc -Fx",
            "cargo build -F x",
            "ARGS=--no-default-features",
            "RUSTFLAGS: --cfg feature=\"x\"",
            "x = [\"build\", \"--features\", \"x\"]",
        ] {
            let expected = format!("passes a feature flag: {line}");
            assert_fault(&after_change(|b| b.workflow.push_str(line)), &expected);
            assert_fault(&after_change(|b| b.cargo_config.push_str(line)), &expected);
        }
        assert_eq!(
            after_change(|b| b
                .workflow
                .push_str("x | grep -F \"y\" | Out-File -FilePath y")),
            Vec::<String>::new()
        );
        assert_fault(
            &after_change(|b| b.workflow = WORKFLOW.replace("target: b-linux", "target: c-linux")),
            "the release workflow builds c-linux, which the definition does not list",
        );
        let unread = |triple: &str| format!("CI does not read the compiled comparison of {triple}");
        for (from, to) in [
            ("            b-linux; do", "            ; do"),
            ("            b-linux; do", "            # b-linux\n; do"),
        ] {
            assert_eq!(CI.matches(from).count(), 1, "{from}");
            assert_eq!(
                after_change(|b| b.ci = CI.replace(from, to)),
                [unread("b-linux")],
                "{to}"
            );
        }
        assert_eq!(
            after_change(|b| b.ci = CI.replace(COMPARISON_STEP, "- name: Renamed")),
            [unread("a-linux"), unread("b-linux")]
        );
        // The loop of a later step does not stand in for this one's.
        let no_loop = CI.replace("          for T in \\", "          for U in \\");
        assert_ne!(no_loop, CI);
        assert_eq!(
            after_change(|b| b.ci = no_loop),
            [unread("a-linux"), unread("b-linux")]
        );
        assert_eq!(
            after_change(|b| b.ci = CI.replace("b-linux; do", "b-linux d-linux; do")),
            ["CI reads the compiled comparison of d-linux, which the definition does not list"]
        );
    }

    #[test]
    fn changed_definition_is_reported() {
        assert_fault(
            &redefined(r#"on = ["a-linux"]"#, "on = []"),
            "a-linux: `counter` of sha is on, and the definition says off",
        );
        assert_fault(
            &redefined(
                r#"  { crate = "sha", feature = "parallel", on = [], reason = "threads" },"#,
                "",
            ),
            "sha declares the feature `parallel`, which the definition does not list",
        );
        assert_fault(
            &redefined(
                r#"  { name = "sha", accelerated = false, in_library = true },"#,
                r#"  { name = "sha", accelerated = false, in_library = false },"#,
            ),
            "a-linux: sha is in the library's graph",
        );
        assert_fault(
            &redefined(
                r#"  { crate = "sha", operation = "SHA-256 compression", name = "portable" },"#,
                "",
            ),
            "the implementations of sha differ",
        );
        assert_fault(
            &redefined(
                r#"name = "held", module = "sha_accel::held""#,
                r#"name = "held", module = "sha_accel::fast""#,
            ),
            "sha_accel::fast is both behind an `IMPLEMENTATIONS` entry and on the excluded list",
        );
        for (from, to) in [
            ("single_threaded = true", "single_threaded = false"),
            (r#", reason = "pending""#, ""),
            (r#"on = ["a-linux"]"#, r#"on = ["c-linux"]"#),
            (r#"reason = "timer""#, r#"reason = "timer", extra = true"#),
        ] {
            assert_eq!(DEFINITION.matches(from).count(), 1, "{from}");
            assert!(
                Definition::parse(&DEFINITION.replace(from, to)).is_err(),
                "{to}"
            );
        }
    }

    #[test]
    fn unreadable_implementation_list_is_refused() {
        assert_eq!(list(LIST).unwrap().len(), 2);
        let respaced = LIST.replace("const IMPLEMENTATIONS:", "const /* a */ IMPLEMENTATIONS :");
        assert_eq!(list(&respaced).unwrap().len(), 2);
        for absent in [
            "pub fn f() {}",
            "fn f() { g(sha::IMPLEMENTATIONS) }",
            "#[cfg(test)]\nstatic IMPLEMENTATIONS: L = l();",
        ] {
            assert_eq!(list(absent).unwrap(), [], "{absent}");
        }
        for unread in [
            "implementations!(IMPLEMENTATIONS, fast);",
            "const IMPLEMENTATIONS: L = OTHER;\n#[inline]\nfn f() {}",
            "const IMPLEMENTATIONS: L = list![];",
            "const IMPLEMENTATIONS: L = &[].f();",
        ] {
            assert!(list(unread).is_err(), "{unread}");
        }
        assert!(list(&LIST.repeat(2)).is_err());
        for (from, to) in [
            ("const IMPLEMENTATIONS", "static IMPLEMENTATIONS"),
            ("const IMPLEMENTATIONS", "static mut IMPLEMENTATIONS"),
            (
                "&[\n    Implementation {",
                "&[\n    entry(),\n    Implementation {",
            ),
            ("accelerated: true", "accelerated: ACCELERATED"),
            ("name: c\"fast\"", "name: FAST"),
        ] {
            assert_eq!(LIST.matches(from).count(), 1, "{from}");
            assert!(list(&LIST.replace(from, to)).is_err(), "{to}");
        }
    }

    #[test]
    fn include_of_an_unread_file_is_found() {
        let found = |source: &str| unread_include(source, &compiled_code(source, &|_| None));
        assert_eq!(found("\ninclude!(\"other.rs\");"), Some(2));
        assert_eq!(found("core::include! { \"other.rs\" }"), Some(1));
        for read in [
            "include!(concat!(env!(\"OUT_DIR\"), \"/verify_key.rs\"));",
            "const A: &[u8] = include_bytes!(\"a\");",
            "// include!(\"other.rs\");\n#[cfg(test)]\nmod t { include!(\"other.rs\"); }",
        ] {
            assert_eq!(found(read), None, "{read}");
        }
    }

    #[test]
    fn thread_creation_is_found_only_in_compiled_code() {
        let lines = |src: &str| {
            let feature = |name: &str| match name {
                "off" => Some(false),
                "on" => Some(true),
                _ => None,
            };
            thread_lines(&compiled_code(src, &feature))
        };
        for named in [
            "unsafe extern \"C\" { fn pthread_create(a: *mut u8) -> i32; }",
            "fn f() { unsafe { sys::CreateThread(a) }; }",
            "fn f() { std::thread::spawn(g); }",
            "use std::thread;",
            "use std::{sync, thread};",
            "use std::{thread::{self, spawn}};",
            "#[cfg(feature = \"on\")]\nfn f() { ::std::thread::yield_now(); }",
            "#[cfg(not(feature = \"off\"))]\nfn f() { std::thread::yield_now(); }",
            "#[cfg(any(test, feature = \"on\"))]\nuse std::thread;",
            "#[cfg(any(test, target_os = \"linux\"))]\nuse std::thread;",
            "#[cfg(feature = \"unlisted\")]\nuse std::thread;",
            // What follows a gated item, statement, field or arm is still read.
            "#[cfg(test)]\nmod t { fn a() {} }\nuse std::thread;",
            "fn f() { #[cfg(test)] let a = S { b: 1 }; std::thread::spawn(g); }",
            "struct S { #[cfg(test)] pub a: u8, b: std::thread::ThreadId }",
            "fn f() { match a { #[cfg(test)] A => { b() } B => std::thread::park(), } }",
        ] {
            assert_eq!(lines(named).len(), 1, "{named}");
        }
        for unnamed in [
            "// std::thread::spawn\nconst A: &str = \"std::thread::spawn\";",
            "fn f(thread: *mut u8) { g(thread) }",
            "#[cfg(test)]\nmod t { use std::thread; }",
            "#[test]\nfn f() { std::thread::spawn(g); }",
            "#[cfg(feature = \"off\")]\nfn f() { std::thread::spawn(g); }",
            "#[cfg(feature = \"off\")]\n#[inline]\npub(crate) const fn f() { std::thread::park(); }",
            "#[cfg(all(feature = \"off\", target_os = \"linux\"))]\nuse std::thread;",
            "#[cfg(any(test, feature = \"off\"))]\nuse std::thread;",
            "#![cfg(test)]\nuse std::thread;",
            "fn f() { #[cfg(feature = \"off\")] { std::thread::park(); } g(); }",
            "fn f() { #[cfg(feature = \"off\")] let a = { std::thread::park(); 1 }; }",
        ] {
            assert_eq!(lines(unnamed), [], "{unnamed}");
        }
    }

    #[test]
    fn modules_are_read_with_their_nesting() {
        let code = "mod a;\npub mod b { mod c; mod d { } }\nmod e;";
        let found: Vec<(String, bool)> = declared_modules(code)
            .into_iter()
            .map(|(path, in_file)| (path.join("::"), in_file))
            .collect();
        let expected = [
            ("a", true),
            ("b", false),
            ("b::c", true),
            ("b::d", false),
            ("e", true),
        ];
        assert_eq!(
            found,
            expected.map(|(path, in_file)| (path.to_owned(), in_file))
        );
    }
}
