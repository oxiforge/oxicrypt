//! The source and rustdoc of HMAC, and the HMAC calls the documentation
//! shows, against `prd/hash-and-hmac.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::pinned::PINNED;
use super::hash_sources::{bodies, calls, changed, collapsed, let_faults, owner, production_code};
use super::slh_dsa_buffers::{blank_comments_and_literals, ident_at, keyword_at, matching_close};
use super::{Path, fs, read_source, repo_root, rustdoc_above, workspace_rs_files};

const HMAC_LIB: &str = "crates/oxicrypt-hmac/src/lib.rs";
const SHA_SRC: &str = "crates/oxicrypt-sha/src";

// ----- the key minimum in the rustdoc -----

/// What the rustdoc of `Hmac::new` in `src` does not say of the key.
fn missing_key_facts(src: &str) -> Vec<&'static str> {
    let doc = rustdoc_above(src, "", "pub fn new(key: &[u8])").unwrap_or_default();
    [
        "The key is at least 14 bytes",
        "SP 800-131A Rev. 2 §10",
        "112 bits",
        "at most 65,536 bytes",
        "[`Error::InvalidInput`] for a key under 14 or over 65,536 bytes",
    ]
    .into_iter()
    .filter(|fact| !doc.contains(fact))
    .collect()
}

/// The rustdoc of `Hmac::new` gives the shortest and the longest key, the
/// clause the first comes from and the error for any other length.
#[test]
fn hmac_new_documents_key_minimum() {
    let src = read_source(HMAC_LIB);
    assert_eq!(missing_key_facts(&src), Vec::<&str>::new());

    for (from, to) in [
        ("The key is at least 14 bytes", "The key is long"),
        ("SP 800-131A Rev. 2 §10", "NIST"),
    ] {
        assert_eq!(missing_key_facts(&changed(&src, from, to)), [from]);
    }
}

// ----- keyed in place -----

/// Every `let` of `set_key`. [`PINNED`] has those of `finalize_in_place`, of
/// the two verify functions and of the functions these and `set_key` call.
const SET_KEY: [&str; 2] = [
    "let Phase::Unkeyed = self.phase else {",
    "let started = require_self_test_started_token()?;",
];

/// `Hmac::unkey`, and the `BlockHash` methods that work on a hash object
/// where it lies, with their whole bodies: `unkey` assigns an unkeyed object,
/// and each method passes the object itself to the hash.
const ADAPTERS: [(&str, &str); 5] = [
    ("unkey", "{ *self = Self::empty(); }"),
    ("block_update", "{ <$t>::update(self, data); }"),
    ("block_refusal", "{ <$t>::refusal(self) }"),
    ("block_refuse", "{ <$t>::refuse_in_place(self); }"),
    (
        "block_finalize_in_place",
        "{ <$t>::finalize_in_place(self, started, out) }",
    ),
];

/// The function both `new_internal` and `set_key` key an object with. The
/// hash object that shortens a long key is built in it, and is no keyed
/// state of the HMAC.
const KEYING: &str = "absorb_key";

/// The calls that build or move a hash object or an `Hmac`.
const BUILDERS: [&str; 9] = [
    "block_new",
    "block_empty",
    "empty",
    "new",
    "new_internal",
    "clone",
    "replace",
    "swap",
    "take",
];

/// Text that assigns a hash state, lends it to a function that could, or
/// writes an object out field by field.
const STATE_WRITES: [&str; 7] = [
    "self.inner = ",
    "self.outer = ",
    "*self = ",
    "&mut self.inner",
    "&mut self.outer",
    "Self {",
    "Hmac {",
];

/// Where `src` gives a hash state or an `Hmac` a place other than its own
/// object while it keys or finalizes one in place.
fn in_place_faults(src: &str) -> Vec<String> {
    let text = production_code(src);
    let mut faults = Vec::new();
    for (name, whole) in ADAPTERS {
        let found: Vec<String> = bodies(&text, name).into_iter().map(collapsed).collect();
        if found != [whole] {
            faults.push(format!("the bodies of {name} are {found:?}, not `{whole}`"));
        }
    }
    let pinned = PINNED.iter().map(|row| (row.function, row.lets));
    for (name, bindings) in std::iter::once(("set_key", &SET_KEY[..])).chain(pinned) {
        let found = bodies(&text, name);
        let [body] = found.as_slice() else {
            faults.push(format!("{} functions named {name}", found.len()));
            continue;
        };
        faults.extend(let_faults(name, body, bindings));
        // The wrapper of a byte array builds no hash object.
        let body = collapsed(body).replace("Zeroizing::new(", "Zeroizing(");
        for builder in BUILDERS {
            let allowed = usize::from(name == KEYING && builder == "block_empty");
            if calls(&body, builder).len() != allowed {
                faults.push(format!("{name} calls {builder}"));
            }
        }
        for write in STATE_WRITES {
            if body.contains(write) {
                faults.push(format!("{name} holds `{write}`"));
            }
        }
    }
    faults
}

/// `set_key`, `finalize_in_place` and the functions they call hold no
/// binding or temporary of a hash type or of `Hmac`, and assign neither
/// state, with two exemptions: the hash object that shortens a long key, and
/// `unkey`, which puts an unkeyed object in the place of a refused one. The
/// `BlockHash` methods they reach the hash through make no copy either.
#[test]
fn hmac_keys_in_place() {
    let src = read_source(HMAC_LIB);
    assert_eq!(in_place_faults(&src), Vec::<String>::new());

    let keyed = "        self.absorb_key(&started, key)\n    }";
    let computed = "        let result = self.compute(started, out);";
    for (from, to) in [
        (
            keyed,
            "        let keyed = Self::new_internal(key)?;\n        self.inner = keyed.inner;\n        \
             Ok(())\n    }",
        ),
        (
            keyed,
            "        *self = Self::new_internal(key)?;\n        Ok(())\n    }",
        ),
        (
            keyed,
            "        let mut hash = H::block_empty();\n        hash.block_update(key);\n        \
             self.absorb_key(&started, key)\n    }",
        ),
        (
            keyed,
            "        self.inner = H::block_new()?;\n        self.absorb_key(&started, key)\n    }",
        ),
        (
            computed,
            "        let mut inner = core::mem::replace(&mut self.inner, H::block_empty());\n        \
             let result = self.compute(started, out);",
        ),
        (
            "        self.outer.block_update(&*inner_digest);\n",
            "        let mut outer = self.outer.clone();\n        \
             outer.block_update(&*inner_digest);\n",
        ),
        (
            "        self.inner.block_update(&*inner_key);\n",
            "        let mut inner = H::block_empty();\n        inner.block_update(&*inner_key);\n        \
             self.inner = inner;\n",
        ),
        (
            "<$t>::finalize_in_place(self, started, out)",
            "<$t>::finalize_into_with(self.clone(), started, out)",
        ),
        (
            "<$t>::refuse_in_place(self);",
            "<$t>::refuse_in_place(&mut self.clone());",
        ),
        (
            "        *self = Self::empty();\n",
            "        let _keyed = core::mem::replace(self, Self::empty());\n",
        ),
    ] {
        let faults = in_place_faults(&changed(&src, from, to));
        assert!(!faults.is_empty(), "`{to}` passed");
    }
}

// ----- the constructor that reads no state -----

const INITIAL_STATE: &str = "initial_state";

/// The files that define `initial_state`, how often, and how many of the
/// eleven hash types it covers: the four of SHA-3 are one generic type.
const DEFINITIONS: [(&str, usize, usize); 7] = [
    ("sha1", 1, 1),
    ("sha224", 1, 1),
    ("sha256", 1, 1),
    ("sha384", 1, 1),
    ("sha512", 1, 1),
    ("sha512_t", 2, 2),
    ("sha3", 1, 4),
];

/// The functions outside test code that may use `initial_state` and
/// `block_empty`, all of the HMAC crate, once for each use.
const USERS: [(&str, &[&str]); 2] = [
    (INITIAL_STATE, &["block_empty"]),
    ("block_empty", &["absorb_key", "empty", "empty"]),
];

/// The functions of `files` that use `name`, each as its file and its name,
/// once for each use, the definitions of `name` left out.
fn users(files: &[(String, String)], name: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (file, src) in files.iter().filter(|(_, src)| src.contains(name)) {
        let text = production_code(src);
        for (at, _) in text.match_indices(name) {
            if keyword_at(&text, at, name) && !text[..at].trim_end().ends_with("fn") {
                out.push((file.clone(), owner(&text, at)));
            }
        }
    }
    out.sort();
    out
}

/// How `files` fall short of the rule on `initial_state`: hidden and `const`
/// on each hash type, with no call but of the crate's own constructor, and
/// used outside test code in `block_empty` of the HMAC crate alone, which in
/// turn only `Hmac::empty` and the keying function use. A `const` function
/// cannot read the module state, which is an atomic.
fn initial_state_faults(files: &[(String, String)]) -> Vec<String> {
    let mut faults = Vec::new();
    let header = "#[doc(hidden)] #[must_use] pub const fn initial_state() -> Self { \
                  Self::new_unguarded() }";
    for (file, count, _) in DEFINITIONS {
        let path = format!("{SHA_SRC}/{file}.rs");
        let found = files
            .iter()
            .find(|(name, _)| *name == path)
            .map_or(0, |(_, src)| {
                collapsed(&production_code(src)).matches(header).count()
            });
        if found != count {
            faults.push(format!("{path} has {found} definitions, not {count}"));
        }
    }
    for (name, allowed) in USERS {
        let allowed: Vec<(String, String)> = allowed
            .iter()
            .map(|function| (HMAC_LIB.to_string(), (*function).to_string()))
            .collect();
        let found = users(files, name);
        if found != allowed {
            faults.push(format!("{name} is used by {found:?}"));
        }
    }
    faults
}

/// The initial state of each hash type is built without a state check by one
/// hidden function, which only the HMAC crate's `block_empty` calls, for its
/// two callers.
#[test]
fn initial_state_has_one_caller() {
    let root = repo_root();
    let mut files: Vec<(String, String)> = workspace_rs_files()
        .iter()
        .map(|path| {
            let rel = path.strip_prefix(&root).expect("a file of the workspace");
            let src = fs::read_to_string(path).expect("a readable source");
            (rel.to_string_lossy().into_owned(), src)
        })
        .filter(|(file, _)| !file.contains("/tests/"))
        .collect();
    assert_eq!(initial_state_faults(&files), Vec::<String>::new());
    let types: usize = DEFINITIONS.iter().map(|(_, _, types)| types).sum();
    assert_eq!(types, 11);

    let kdf = "crates/oxicrypt-kdf/src/lib.rs";
    let sha256 = "crates/oxicrypt-sha/src/sha256.rs";
    for (file, from, to, expected) in [
        (
            kdf,
            "mod sealed {",
            "fn planted() { let _ = oxicrypt_sha::Sha256::initial_state(); }\nmod sealed {",
            1,
        ),
        (
            kdf,
            "mod sealed {",
            "fn planted() { let _ = oxicrypt_sha::Sha256::initial_state; }\nmod sealed {",
            1,
        ),
        (
            kdf,
            "mod sealed {",
            "#[cfg(test)]\nmod planted {\n    fn planted() { \
             let _ = oxicrypt_sha::Sha256::initial_state(); }\n}\nmod sealed {",
            0,
        ),
        (
            kdf,
            "mod sealed {",
            "fn planted() {\n    \
             let _ = <oxicrypt_sha::Sha256 as oxicrypt_hmac::BlockHash<64, 32>>::block_empty();\n}\n\
             mod sealed {",
            1,
        ),
        (
            HMAC_LIB,
            "        let mut mac = Self::empty();\n",
            "        let _ = H::block_empty();\n        let mut mac = Self::empty();\n",
            1,
        ),
        (
            sha256,
            "    pub fn new() -> Result<Self, Error> {\n",
            "    pub fn new() -> Result<Self, Error> {\n        \
             let _ = Self::initial_state();\n",
            1,
        ),
        (
            sha256,
            "    pub const fn initial_state() -> Self {\n",
            "    pub const fn initial_state() -> Self {\n        \
             let _ = oxicrypt_module::state();\n",
            1,
        ),
        (
            sha256,
            "    #[doc(hidden)]\n    #[must_use]\n    pub const fn initial_state()",
            "    #[must_use]\n    pub const fn initial_state()",
            1,
        ),
    ] {
        let at = files
            .iter()
            .position(|(name, _)| name == file)
            .expect("a source of the workspace");
        let source = files[at].1.clone();
        files[at].1 = changed(&source, from, to);
        let faults = initial_state_faults(&files);
        files[at].1 = source;
        assert_eq!(faults.len(), expected, "{file}: {faults:?}");
    }
}

// ----- HMAC in the documentation -----

/// The shortest key `Hmac::new` accepts, in bytes.
const MIN_KEY: usize = 14;

/// Where `text` calls the `new` of an HMAC type, as the offset of its
/// argument list. `HmacDrbg` types are no HMAC types, and a signature is no
/// call.
fn hmac_constructions(text: &str) -> Vec<usize> {
    text.match_indices("Hmac")
        .map(|(at, _)| at)
        .filter(|&at| at == 0 || !text.as_bytes()[at - 1].is_ascii_alphanumeric())
        .filter(|&at| !text[..at].ends_with("fn "))
        .filter_map(|at| {
            let name = ident_at(text, at);
            if name != "Hmac" && !name.starts_with("HmacSha") {
                return None;
            }
            let mut end = at + name.len();
            if text[end..].starts_with("::<") {
                end = matching_close(text, end + 2)? + 1;
            }
            text[end..]
                .starts_with("::new(")
                .then_some(end + "::new".len())
        })
        .collect()
}

/// The length of the byte-string literal at the start of `text`, or `None`
/// when it starts with something else.
fn byte_string_len(text: &str) -> Option<usize> {
    let rest = text.strip_prefix("b\"")?;
    let mut len = 0usize;
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            '"' => return Some(len),
            '\\' => {
                if chars.next()? == 'x' {
                    chars.next()?;
                    chars.next()?;
                }
                len += 1;
            }
            c => len += c.len_utf8(),
        }
    }
}

/// The length of the key `argument` names at the end of `before`: a
/// byte-string literal, or a variable set to one or to an array
/// `[value; length]` where it was last bound.
fn key_len(before: &str, argument: &str) -> Option<usize> {
    let argument = argument
        .trim()
        .trim_start_matches("black_box(")
        .trim_end_matches(')')
        .trim_start_matches('&');
    if let Some(len) = byte_string_len(argument) {
        return Some(len);
    }
    let name = ident_at(argument, 0);
    if name.is_empty() || name != argument {
        return None;
    }
    // The nearest `let` of the name, or a parameter of that name, whose
    // length the text does not give.
    let (at, by_let) = before
        .match_indices(name)
        .filter(|(at, _)| keyword_at(before, *at, name))
        .filter_map(|(at, _)| {
            let head = before[..at].trim_end();
            let tail = &before[at + name.len()..];
            let by_let = head.ends_with("let") || head.ends_with("let mut");
            let typed = tail.starts_with(':') && !tail.starts_with("::");
            (by_let || typed).then_some((at, by_let))
        })
        .last()?;
    if !by_let {
        return None;
    }
    let (_, value) = before[at..].split_once('=')?;
    let value = value.trim_start().trim_start_matches(['&', '*']);
    byte_string_len(value).or_else(|| {
        let array = value.strip_prefix('[')?.split_once(']')?.0;
        array.split_once(';')?.1.trim().parse().ok()
    })
}

/// The HMAC keys of `text`: the length of each, or `None` for one whose
/// length the text does not give.
fn hmac_key_lens(text: &str) -> Vec<Option<usize>> {
    hmac_constructions(text)
        .into_iter()
        .map(|open| {
            // A key literal holds no parenthesis.
            let close = matching_close(text, open).unwrap_or(open);
            key_len(&text[..open], &text[open + 1..close])
        })
        .collect()
}

/// Every file under `dir` whose name ends with one of `endings`, as its path
/// from the root and its text.
pub(super) fn files_under(dir: &str, endings: &[&str]) -> Vec<(String, String)> {
    let root = repo_root();
    let mut open = vec![root.join(dir)];
    let mut out = Vec::new();
    while let Some(dir) = open.pop() {
        for entry in fs::read_dir(&dir).expect("a readable directory") {
            let path = entry.expect("a directory entry").path();
            let name = path.to_string_lossy().into_owned();
            if path.is_dir() {
                open.push(path);
            } else if endings.iter().any(|ending| name.ends_with(ending)) {
                let rel = path.strip_prefix(&root).expect("a file of the workspace");
                let text = fs::read_to_string(&path).expect("a readable file");
                out.push((rel.to_string_lossy().into_owned(), text));
            }
        }
    }
    out.sort();
    out
}

/// The documents: `docs`, `lama.yaml`, `README.md` and the README of each
/// crate.
fn documents() -> Vec<(String, String)> {
    let mut out = files_under("docs", &[".md", ".yaml"]);
    for file in ["lama.yaml", "README.md"] {
        out.push((file.to_string(), read_source(file)));
    }
    for (file, text) in files_under("crates", &["/README.md"]) {
        if file.split('/').count() == 3 {
            out.push((file, text));
        }
    }
    out
}

/// The files that build an HMAC object with a key whose length they do not
/// give, once for each such call: the three output forms the manifest shows
/// take the key of their caller.
const UNREAD_KEYS: [&str; 3] = ["docs/llm-api-manifest/llm-api.yaml"; 3];

/// No HMAC key a document, an example or the benchmark gives is shorter than
/// `Hmac::new` accepts.
#[test]
fn documented_hmac_keys_meet_minimum() {
    let mut files = documents();
    for (file, src) in files_under("crates", &[".rs"]) {
        if file.split('/').nth(2) == Some("examples") {
            files.push((file, src));
        }
    }
    files.extend(files_under("tools/quickstarts/examples", &[".rs"]));
    let mut read = 0usize;
    let mut unread = Vec::new();
    for (file, text) in &files {
        for len in hmac_key_lens(text) {
            let Some(len) = len else {
                unread.push(file.as_str());
                continue;
            };
            assert!(len >= MIN_KEY, "{file} gives an HMAC key of {len} bytes");
            read += 1;
        }
    }
    assert_eq!(unread, UNREAD_KEYS, "an HMAC key of a length not given");
    // `docs/usage.md`, the manifest, `lama.yaml` with the example it is
    // copied from, and the example of the HMAC crate.
    assert!(read >= 5, "read {read} HMAC keys");

    let bench = hmac_key_lens(&read_source("benches/benches/hmac.rs"));
    assert_eq!(bench, [Some(32), Some(32)]);

    for (text, len) in [
        ("let mut mac = HmacSha256::new(b\"my-secret-key\")?;", 13),
        ("HmacSha3_256::new(b\"fourteen bytes\")", 14),
        ("let key = [0x42u8; 13]; Hmac::<H, 64, 32>::new(&key)", 13),
        ("let key = b\"\\x00\\n\"; HmacSha1::new(black_box(key))", 2),
        (
            "let key = [0u8; 32]; f(key); let key = b\"short\"; HmacSha256::new(key)",
            5,
        ),
        ("let key: [u8; 14] = *b\"short\"; HmacSha256::new(&key)", 5),
        (
            "let key = b\"short\"; HmacSha256::new(key); let key = [0u8; 32];",
            5,
        ),
    ] {
        assert_eq!(hmac_key_lens(text), [Some(len)], "{text}");
    }
    assert_eq!(hmac_key_lens("HmacDrbgSha256::new()"), []);
    for text in [
        "HmacSha256::new(key)",
        "HmacSha256::new(&key[..8])",
        "let key = [0u8; 32]; fn mac(key: &[u8]) { HmacSha256::new(key) }",
        "let key = [0u8; 32]; let key = short(); HmacSha256::new(key)",
    ] {
        assert_eq!(hmac_key_lens(text), [None], "{text}");
    }
}

/// The Rust code blocks of `text`: those fenced as `rust` in Markdown, and
/// the block scalars named `code` in YAML.
fn rust_blocks(file: &str, text: &str) -> Vec<String> {
    let yaml = Path::new(file).extension().is_some_and(|e| e == "yaml");
    let mut out = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if yaml {
            let indent = line.len() - line.trim_start().len();
            if line.trim() == "code: |" {
                let block: Vec<&str> = lines
                    .clone()
                    .take_while(|l| l.trim().is_empty() || l.len() - l.trim_start().len() > indent)
                    .collect();
                out.push(block.join("\n"));
            }
        } else if line.trim_start().starts_with("```rust") {
            let block: Vec<&str> = lines
                .by_ref()
                .take_while(|l| !l.trim_start().starts_with("```"))
                .collect();
            out.push(block.join("\n"));
        }
    }
    out
}

/// The HMAC blocks among `blocks`, and how many of them take the MAC by
/// value.
fn by_value_calls(blocks: &[String]) -> (usize, usize) {
    let hmac: Vec<String> = blocks
        .iter()
        .map(|block| blank_comments_and_literals(block))
        .filter(|block| !hmac_constructions(block).is_empty())
        .collect();
    let by_value = hmac
        .iter()
        .filter(|b| b.contains(".finalize()") || b.contains(".finalize_with("))
        .count();
    (hmac.len(), by_value)
}

/// An HMAC example that takes the MAC by value, which `Hmac` has no form for.
const BY_VALUE_EXAMPLE: &str = r#"
```rust
use oxicrypt_hmac::HmacSha256;

let mut mac = HmacSha256::new(b"my-secret-key")?;
mac.update(b"message to authenticate");
let tag = mac.finalize()?;  // [u8; 32]
```
"#;

/// No Rust example of the documents, the API manifest apart, takes an HMAC by
/// value.
#[test]
fn documented_hmac_calls_use_finalize_into() {
    let mut read = 0usize;
    for (file, text) in documents() {
        if file.starts_with("docs/llm-api-manifest/") {
            continue;
        }
        let (hmac, by_value) = by_value_calls(&rust_blocks(&file, &text));
        assert_eq!(by_value, 0, "{file} takes a MAC of `Hmac` by value");
        read += hmac;
    }
    // The examples of `docs/usage.md` and `lama.yaml`.
    assert!(read >= 2, "read {read} HMAC examples");

    let blocks = rust_blocks("docs/usage.md", BY_VALUE_EXAMPLE);
    assert_eq!(by_value_calls(&blocks), (1, 1));
    let blocks = rust_blocks(
        "lama.yaml",
        "    code: |\n      let m = HmacSha1::new(k)?;\n      m.finalize_with(&s);\n    next: 1\n",
    );
    assert_eq!(by_value_calls(&blocks), (1, 1));
}
