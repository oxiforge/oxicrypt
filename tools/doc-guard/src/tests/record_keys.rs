//! The source of the TLS record keys, against "TLS record keys" of
//! `prd/aes.md`: what a default build lets a caller reach, the duties its
//! documentation states in Rust and in C, what the header states about an
//! open and about the handle types that refuse a record key, and the scan
//! that finds the padding of a TLS 1.3 record.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::comparison_sources::{branches, keywords};
use super::hash_sources::{bodies, calls, changed, collapsed, production_code, workspace_sources};
use super::slh_dsa_buffers::{first_top_level, matching_close};
use super::{FFI_HEADER, header_contract, read_doc};

const AES_SOURCES: &str = "crates/oxicrypt-aes/src/";
const SHARED_STATE: &str = "crates/oxicrypt-aes/src/record_key.rs";
const TLS12: &str = "crates/oxicrypt-aes/src/tls12_record.rs";
const TLS13: &str = "crates/oxicrypt-aes/src/tls13_record.rs";

/// Sources as their path from the root and their text.
type Files = Vec<(String, String)>;

/// The sources of the AES crate but its test modules, whose files end in
/// `tests.rs`.
fn aes_sources() -> Files {
    let mut files = workspace_sources();
    files.retain(|(file, _)| file.starts_with(AES_SOURCES) && !file.ends_with("tests.rs"));
    files
}

/// `files` with `from` replaced by `to` in `file`.
fn with_change(files: &Files, file: &str, from: &str, to: &str) -> Files {
    let mut files = files.clone();
    let (_, src) = files
        .iter_mut()
        .find(|(name, _)| name == file)
        .expect("the file is read");
    *src = changed(src, from, to);
    files
}

// ----- what a caller reaches -----

/// A record key type and every public item of its file, the type included.
struct RecordKeyType {
    name: &'static str,
    file: &'static str,
    public: &'static [&'static str],
}

const RECORD_KEY_TYPES: [RecordKeyType; 2] = [
    RecordKeyType {
        name: "Tls13RecordKey",
        file: TLS13,
        public: &[
            "pub struct Tls13RecordKey",
            "pub const fn new() -> Self",
            "pub fn set_seal_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>",
            "pub fn set_open_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>",
            "pub fn set_open_key_skipping( &mut self, key: &[u8], iv: &[u8; 12], \
             skip_bytes: u64, ) -> Result<(), Error>",
            "pub fn seal( &mut self, content_type: u8, content: &[u8], padding: usize, \
             record_out: &mut [u8], ) -> Result<usize, ModeError>",
            "pub fn open( &mut self, record: &[u8], content_out: &mut [u8], ) \
             -> Result<(u8, usize), ModeError>",
            "pub const fn records_left(&self) -> u64",
        ],
    },
    RecordKeyType {
        name: "Tls12RecordKey",
        file: TLS12,
        public: &[
            "pub struct Tls12RecordKey",
            "pub const fn new() -> Self",
            "pub fn set_seal_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error>",
            "pub fn set_open_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error>",
            "pub fn seal( &mut self, content_type: u8, content: &[u8], record_out: &mut [u8], ) \
             -> Result<usize, ModeError>",
            "pub fn open( &mut self, record: &[u8], content_out: &mut [u8], ) \
             -> Result<(u8, usize), ModeError>",
            "pub const fn records_left(&self) -> u64",
        ],
    },
];

/// The code of `src` in a build without the `fault-injection` feature.
pub(super) fn default_build(src: &str) -> String {
    let src = src
        .replace(
            r#"cfg(any(test, feature = "fault-injection"))"#,
            "cfg(test)",
        )
        .replace(r#"cfg(feature = "fault-injection")"#, "cfg(test)");
    production_code(&src)
}

/// The head of each item of `code` that begins with the word `word`, up to
/// its body, its value or its end.
fn heads(code: &str, word: &str) -> Vec<String> {
    keywords(code, &[word])
        .into_iter()
        .map(|at| {
            let end = first_top_level(code, at, b"{;=").unwrap_or(code.len());
            collapsed(&code[at..end])
        })
        .collect()
}

/// The items and fields of `code` that are public without a restriction.
fn public_items(code: &str) -> Vec<String> {
    let mut items = heads(code, "pub");
    items.retain(|head| !head.starts_with("pub("));
    items
}

/// What a default build of `files` gives a caller of a record key beyond
/// the functions listed for its type, and what it lacks of them.
///
/// The scan reads source text. An item that a macro makes is not seen.
fn exposure_faults(files: &Files) -> Vec<String> {
    let files: Vec<(&str, String)> = files
        .iter()
        .map(|(file, src)| (file.as_str(), default_build(src)))
        .collect();
    let code_of = |file: &str| {
        let found = files.iter().find(|(name, _)| *name == file);
        found.map(|(_, code)| code.as_str()).expect("a listed file")
    };

    let mut faults: Vec<String> = public_items(code_of(SHARED_STATE))
        .into_iter()
        .map(|item| format!("public in the shared state: {item}"))
        .collect();
    for key in &RECORD_KEY_TYPES {
        let code = code_of(key.file);
        let found = public_items(code);
        for item in &found {
            if !key.public.contains(&item.as_str()) {
                faults.push(format!("{}: not listed: {item}", key.name));
            }
        }
        for item in key.public {
            if !found.iter().any(|found| found == item) {
                faults.push(format!("{}: missing: {item}", key.name));
            }
        }
        if code.contains("derive(") {
            faults.push(format!("{}: a derived trait", key.name));
        }

        let named = |head: &String| !keywords(head, &[key.name]).is_empty();
        let blocks = [
            format!("impl {}", key.name),
            format!("impl Default for {}", key.name),
        ];
        let mut found: Vec<String> = files
            .iter()
            .flat_map(|(_, code)| heads(code, "impl"))
            .filter(named)
            .collect();
        found.sort_unstable();
        if found != [blocks[1].clone(), blocks[0].clone()] {
            faults.push(format!("{}: the blocks are {found:?}", key.name));
        }
        for (file, code) in files.iter().filter(|(file, _)| *file != key.file) {
            for item in public_items(code).into_iter().filter(named) {
                if !item.starts_with("pub use ") {
                    faults.push(format!("{}: named in {file}: {item}", key.name));
                }
            }
        }
    }
    faults
}

/// No function of a record key sets or returns its sequence number, and none
/// returns its key or its IV value: the public items are exactly those
/// listed, whose parameters and results name none of these but as the input
/// of a setter.
#[test]
fn record_keys_expose_no_key_iv_or_sequence() {
    let files = aes_sources();
    assert_eq!(exposure_faults(&files), Vec::<String>::new());

    let mut changes: Vec<Change> = RECORD_KEY_TYPES.iter().flat_map(exposures).collect();
    changes.push((
        SHARED_STATE,
        "    pub(crate) sequence: u64,".to_owned(),
        "    pub sequence: u64,".to_owned(),
        "public in the shared state: pub sequence: u64".to_owned(),
    ));
    // A setter that skips is an item of the TLS 1.3 type alone.
    changes.push((
        TLS12,
        RECORDS_LEFT.to_owned(),
        format!("    pub fn set_open_key_skipping(&mut self) {{}}\n{RECORDS_LEFT}"),
        "Tls12RecordKey: not listed: pub fn set_open_key_skipping".to_owned(),
    ));
    assert_eq!(changes.len(), 16);
    for (file, from, to, expected) in changes {
        let faults = exposure_faults(&with_change(&files, file, &from, &to));
        assert!(
            matches!(&faults[..], [fault, ..] if fault.starts_with(&expected)),
            "{to}: {faults:?}"
        );
    }
}

/// The attribute that keeps an item out of a build without the feature.
const FAULT_GATE: &str = r#"#[cfg(feature = "fault-injection")]"#;

/// What keeps `preset_sequence` of a record key from being one function that
/// only `fault-injection` compiles.
fn preset_faults(files: &Files) -> Vec<String> {
    let mut faults = Vec::new();
    for RecordKeyType { name, file, .. } in &RECORD_KEY_TYPES {
        let (_, src) = files
            .iter()
            .find(|(found, _)| found == file)
            .expect("a listed file");
        let lines: Vec<&str> = src.lines().map(str::trim).collect();
        let found: Vec<usize> = (0..lines.len())
            .filter(|&at| lines[at].starts_with("pub const fn preset_sequence("))
            .collect();
        let [at] = found[..] else {
            faults.push(format!("{name}: {} functions preset_sequence", found.len()));
            continue;
        };
        let mut attributes = lines[..at]
            .iter()
            .rev()
            .take_while(|line| line.starts_with("#["));
        if !attributes.any(|&line| line == FAULT_GATE) {
            faults.push(format!("{name}: preset_sequence is in every build"));
        }
    }
    faults
}

/// `preset_sequence` of each record key compiles only with
/// `fault-injection`: with it a caller could set the number back and repeat
/// an IV.
#[test]
fn record_key_preset_needs_fault_injection() {
    let files = aes_sources();
    assert_eq!(preset_faults(&files), Vec::<String>::new());

    for RecordKeyType { name, file, .. } in &RECORD_KEY_TYPES {
        for (from, to, expected) in [
            (
                format!("    {FAULT_GATE}\n    #[doc(hidden)]"),
                "    #[doc(hidden)]",
                format!("{name}: preset_sequence is in every build"),
            ),
            (
                "fn preset_sequence(".to_owned(),
                "fn set_number(",
                format!("{name}: 0 functions preset_sequence"),
            ),
        ] {
            let faults = preset_faults(&with_change(&files, file, &from, to));
            assert_eq!(faults, [expected], "{to}");
        }
    }
}

/// A file, a text in it, what replaces the text, and the start of the fault
/// this causes.
type Change = (&'static str, String, String, String);

const RECORDS_LEFT: &str = "    pub const fn records_left(&self)";

/// Changes that each let a caller reach the sequence number, the key or the
/// IV value of `key`, or copy it.
fn exposures(key: &RecordKeyType) -> [Change; 7] {
    let RecordKeyType { name, file, .. } = *key;
    let (module, iv_len) = match file {
        TLS12 => ("tls12_record", 4),
        _ => ("tls13_record", 12),
    };
    let not_listed = |item: &str| format!("{name}: not listed: {item}");
    let exported = format!("pub use {module}::{name};");
    [
        (
            file,
            RECORDS_LEFT.to_owned(),
            format!(
                "    pub fn set_sequence(&mut self, n: u64) {{ self.key.sequence = n; }}\n\
                 {RECORDS_LEFT}"
            ),
            not_listed("pub fn set_sequence"),
        ),
        (
            file,
            RECORDS_LEFT.to_owned(),
            format!(
                "    pub const fn iv(&self) -> &[u8; {iv_len}] {{ &self.key.iv }}\n{RECORDS_LEFT}"
            ),
            not_listed("pub const fn iv"),
        ),
        (
            file,
            "    #[cfg(feature = \"fault-injection\")]\n    #[doc(hidden)]".to_owned(),
            "    #[doc(hidden)]".to_owned(),
            not_listed("pub const fn preset_sequence"),
        ),
        (
            file,
            format!("pub(crate) key: RecordKey<{iv_len}>"),
            format!("pub key: RecordKey<{iv_len}>"),
            not_listed("pub key: RecordKey"),
        ),
        (
            file,
            format!("pub struct {name} {{"),
            format!("#[derive(Clone)]\npub struct {name} {{"),
            format!("{name}: a derived trait"),
        ),
        (
            file,
            format!("impl Default for {name} {{"),
            format!("impl AsRef<[u8]> for {name} {{"),
            format!("{name}: the blocks are "),
        ),
        (
            "crates/oxicrypt-aes/src/lib.rs",
            exported.clone(),
            format!(
                "{exported}\n\
                 pub fn sequence_of(key: &{name}) -> u64 {{ key.key.sequence }}"
            ),
            format!("{name}: named in crates/oxicrypt-aes/src/lib.rs: pub fn sequence_of"),
        ),
    ]
}

// ----- the caller's duties -----

/// What the caller does for a record key, one entry for each item of the
/// list, as phrases that the documentation of the type states. The phrases
/// name no item of either language, so the same ones are in all four texts.
const DUTIES: [&[&str]; 6] = [
    &[
        "key material that was newly established and that no",
        "of a seal key has had before",
        "are never set to seal a second time",
        "would start again at 0 and repeat every IV",
        "They are never set in a seal key and in a",
        "The module cannot see this and does not check it",
    ],
    &["uses a key for one direction of one connection"],
    &[
        "never saves, restores or carries a record key to another process",
        "After the end of the process it runs a new handshake",
        "such as a forked child, is refused",
        "two living processes in different process-id namespaces can have one id",
    ],
    &[
        "ends the connection when a seal or an open fails, and sends the alert on that first \
         failure",
        "`bad_record_mac` for",
    ],
    &[
        "sets the new keys in new record keys",
        "or ends the connection",
    ],
    &[
        "decides which content types",
        "refuses empty handshake and alert records",
        "parses alerts",
        "and sends every alert",
    ],
];

/// The phrases of one TLS version alone.
const TLS13_DUTIES: &[&str] = &[
    "`unexpected_message` for a record with no content type",
    "The one exception is a",
    "from a key that is still skipping",
    "the caller drops that record and continues",
    "rekeys when a key returns",
    "(RFC 8446 §4.6.3)",
    "a protected `change_cipher_spec`",
    "drops the unprotected `change_cipher_spec` of the compatibility mode before it calls",
];
const TLS12_DUTIES: &[&str] = &[
    "runs a new handshake when a key returns",
    "TLS 1.2 has no key update",
    "and versions its connection state allows",
    "does not return the version bytes",
];

const DUTIES_HEADING: &str = "# What the calling TLS implementation does ";

/// The documentation of the record key type `name` in `src`, a Rust source
/// or the C header, as one line.
fn type_docs(src: &str, name: &str) -> String {
    let docs = if src.contains("/*") && src.contains("typedef struct") {
        let at = src
            .find(&format!("*/\ntypedef struct {name} {name};"))
            .unwrap_or_else(|| panic!("no {name} under a comment"));
        let start = src[..at].rfind("/*").expect("the comment begins") + 2;
        src[start..at].to_owned()
    } else {
        let at = src
            .find(&format!("\npub struct {name} {{"))
            .unwrap_or_else(|| panic!("no {name}"));
        let mut lines: Vec<&str> = src[..at]
            .lines()
            .rev()
            .map_while(|line| line.strip_prefix("///"))
            .collect();
        lines.reverse();
        lines.join("\n")
    };
    docs.split_whitespace().collect::<Vec<_>>().join(" ") + " "
}

/// The duties that `docs`, the documentation of a record key of one TLS
/// version, does not state, and a list of more or fewer items than the
/// others.
fn duty_faults(docs: &str, version: &[&str]) -> Vec<String> {
    let Some((_, duties)) = docs.split_once(DUTIES_HEADING) else {
        return vec!["no list of duties".to_owned()];
    };
    // An example follows the list in the rustdoc.
    let duties = duties.split(" # Example ").next().unwrap_or_default();
    let mut faults: Vec<String> = DUTIES
        .iter()
        .copied()
        .flatten()
        .chain(version)
        .filter(|phrase| !duties.contains(**phrase))
        .map(|phrase| format!("not stated: {phrase}"))
        .collect();
    let items = duties.matches(" - ").count();
    if items != DUTIES.len() {
        faults.push(format!("{items} duties, not {}", DUTIES.len()));
    }
    faults
}

/// The documentation of the two Rust record keys and of the two C handle
/// types tells a caller the same duties. The module checks few of them, so
/// a text that lacks one is all that keeps a caller from an IV repeated.
///
/// The test compares phrases. Whether a sentence around a phrase says the
/// opposite needs a reader.
#[test]
fn record_key_docs_state_the_callers_duties() {
    let files = aes_sources();
    let read = |file: &str| {
        let found = files.iter().find(|(name, _)| name == file);
        found.map(|(_, src)| src.clone()).expect("a listed file")
    };
    let header = read_doc(FFI_HEADER);
    let mut removed = 0;
    for (src, name, version) in [
        (read(TLS13), "Tls13RecordKey", TLS13_DUTIES),
        (read(TLS12), "Tls12RecordKey", TLS12_DUTIES),
        (header.clone(), "OxiAesTls13Key", TLS13_DUTIES),
        (header, "OxiAesTls12Key", TLS12_DUTIES),
    ] {
        let docs = type_docs(&src, name);
        assert_eq!(duty_faults(&docs, version), Vec::<String>::new(), "{name}");
        for phrase in DUTIES.iter().copied().flatten().chain(version) {
            let faults = duty_faults(&docs.replace(phrase, ""), version);
            assert_eq!(faults, [format!("not stated: {phrase}")], "{name}");
            removed += 1;
        }
        let shorter = docs.replacen(" - uses a key", " uses a key", 1);
        assert_eq!(
            duty_faults(&shorter, version),
            ["5 duties, not 6"],
            "{name}"
        );
    }
    assert_eq!(removed, 100);
}

/// What a caller of each open has to read in the header: the bytes that
/// `content_out` has room for, and that a wrong tag closes the key.
const OPEN_CONTRACTS: [(&str, [&str; 2]); 2] = [
    (
        "oxi_aes_tls13_open",
        [
            "`content_out` has room for the decrypted body, which is the content, one byte of \
             content type and the padding: `record_len - 21` bytes.",
            "A tag that does not verify returns `TagMismatch = 22` and closes the key, unless \
             the key is skipping early data",
        ],
    ),
    (
        "oxi_aes_tls12_open",
        [
            "`content_out`, `content_cap` writable bytes, at least the length of the content, \
             `record_len - 29`;",
            "A tag that does not verify returns `TagMismatch = 22` and closes the key.",
        ],
    ),
];

/// The statements of [`OPEN_CONTRACTS`] that `header` lacks.
fn open_contract_faults(header: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for (name, statements) in OPEN_CONTRACTS {
        let text = header_contract(header, name).map(|(comment, _)| collapsed(comment));
        for statement in statements {
            if !text.as_deref().is_some_and(|t| t.contains(statement)) {
                faults.push(format!("{name}: does not say `{statement}`"));
            }
        }
    }
    faults
}

/// The header gives a caller the size of `content_out` for each version and
/// says that a wrong tag closes the key. A contract with another size, or one
/// that says the key stays open, is a fault.
#[test]
fn header_states_the_open_size_and_the_close() {
    let header = read_doc(FFI_HEADER);
    assert_eq!(open_contract_faults(&header), Vec::<String>::new());
    let closes = "returns `TagMismatch = 22` and closes";
    for ((name, [size, close]), (old, new)) in OPEN_CONTRACTS.into_iter().zip([
        ("`record_len - 21`", "`record_len - 22`"),
        ("`record_len - 29`", "`record_len - 13`"),
    ]) {
        assert_eq!(
            open_contract_faults(&changed(&header, old, new)),
            [format!("{name}: does not say `{size}`")]
        );
        let (_, params) = header_contract(&header, name).expect("a contract");
        let (before, after) = header
            .split_once(&format!("\nint {name}({params}"))
            .expect("a declaration");
        let at = before
            .rfind(closes)
            .expect("the statement of this function");
        let open = before[at..].replacen("and closes", "and leaves open", 1);
        let changed = format!("{}{open}\nint {name}({params}{after}", &before[..at]);
        assert_eq!(
            open_contract_faults(&changed),
            [format!("{name}: does not say `{close}`")]
        );
    }
}

// ----- the handle types that check a handle -----

/// The handle types of the C interface whose allocations begin with the
/// header that names the type, in the order of their names: those that
/// `mode_keys!` in `aes`, the text of the AES handles, and `family!` in
/// `hash`, the text of the hash handles, define.
///
/// A type that is given the header in another way is not seen.
fn types_with_a_header(header: &str, aes: &str, hash: &str) -> Vec<String> {
    let (aes, hash) = (production_code(aes), production_code(hash));
    let mut types: Vec<String> = header
        .lines()
        .filter_map(|line| line.strip_prefix("typedef struct Oxi"))
        .filter_map(|rest| rest.split_once(' '))
        .map(|(name, _)| format!("Oxi{name}"))
        .filter(|name| {
            aes.contains(&format!(" => {name}, ")) || hash.contains(&format!(": {name}, 0x"))
        })
        .collect();
    types.sort_unstable();
    types
}

/// The handle types that `docs`, the documentation of a record key handle,
/// says refuse it, in the order of their names.
fn types_said_to_refuse(docs: &str) -> Vec<String> {
    let list = docs
        .split_once("refuse this handle with `InvalidInput = 5`: ")
        .and_then(|(_, rest)| rest.split_once(". "))
        .map_or("", |(list, _)| list);
    let mut types: Vec<String> = list
        .split('`')
        .filter(|word| word.starts_with("Oxi"))
        .map(str::to_owned)
        .collect();
    types.sort_unstable();
    types
}

/// The header names, for each record key handle, exactly the other handle
/// types whose functions read the type of a handle before they use it. A
/// caller who relied on a wrong name in the list would get undefined
/// behaviour and no refusal.
#[test]
fn header_names_the_types_that_refuse_a_record_key() {
    let header = read_doc(FFI_HEADER);
    let aes = read_doc("crates/oxicrypt-ffi/src/aes.rs");
    let hash = read_doc("crates/oxicrypt-ffi/src/hash.rs");
    let types = types_with_a_header(&header, &aes, &hash);
    assert_eq!(types.len(), 12, "{types:?}");

    let fewer = |aes: &str, hash: &str| types_with_a_header(&header, aes, hash).len();
    let without_xts = changed(&aes, "XtsKey => OxiAesXtsKey, 7;", "");
    assert_eq!(fewer(&without_xts, &hash), 11);
    let without_shake = changed(&hash, ": OxiShake, 0x", ": Other, 0x");
    assert_eq!(fewer(&aes, &without_shake), 11);

    for name in ["OxiAesTls13Key", "OxiAesTls12Key"] {
        let mut others = types.clone();
        others.retain(|other| other != name);
        let docs = type_docs(&header, name);
        assert_eq!(types_said_to_refuse(&docs), others, "{name}");
        // One left out, and one that does not check.
        for (from, to) in [("`OxiHmac`", "it"), ("`OxiHmac`", "`OxiDrbg`")] {
            assert_ne!(types_said_to_refuse(&changed(&docs, from, to)), others);
        }
    }
}

// ----- the padding scan -----

/// The functions the scan calls. None branches on its argument.
const SCAN_CALLS: [&str; 6] = [
    "iter",
    "enumerate",
    "black_box",
    "wrapping_neg",
    "wrapping_sub",
    "from",
];

/// What in the padding scan of `src` can make its path depend on a byte, or
/// keeps it from being one pass over the whole of its input.
fn scan_faults(src: &str) -> Vec<String> {
    let code = production_code(src);
    let found = bodies(&code, "scan_padding");
    let [body] = found[..] else {
        return vec![format!("{} functions named scan_padding", found.len())];
    };
    let body = collapsed(body);

    let mut faults: Vec<String> = branches(&body)
        .into_iter()
        .map(|what| format!("a branch: `{what}`"))
        .collect();
    let loops = keywords(&body, &["for", "while", "loop"]);
    let whole = "for (i, &byte) in inner.iter().enumerate() {";
    if loops.len() != 1 || !body[loops[0]..].starts_with(whole) {
        faults.push("not one loop over the whole input".to_owned());
    }
    let without_shifts = body.replace(">>", "").replace("<<", "");
    if ["==", "!=", "<", ">"]
        .iter()
        .any(|order| without_shifts.contains(order))
    {
        faults.push("a comparison".to_owned());
    }
    // The barrier keeps the compiler from turning the masks into a branch
    // that it can see is on whether the byte is zero.
    let barrier = "let found = core::hint::black_box((byte | byte.wrapping_neg()) >> 7);";
    if !body.contains(barrier) {
        faults.push("the masks are not made behind `black_box`".to_owned());
    }
    for (at, _) in body.match_indices('(') {
        let name = body[..at]
            .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or_default();
        if !name.is_empty() && !SCAN_CALLS.contains(&name) {
            faults.push(format!("a call of `{name}`"));
        }
    }

    // An open scans the whole decrypted body, once.
    let argument = bodies(&code, "open_core").first().and_then(|body| {
        let [at] = calls(body, "scan_padding")[..] else {
            return None;
        };
        let open = at + "scan_padding".len();
        let close = matching_close(body, open)?;
        (!body[..at].contains("let inner")).then(|| body[open + 1..close].to_owned())
    });
    if argument.as_deref() != Some("inner") {
        faults.push(format!("an open scans {argument:?}"));
    }
    faults
}

/// The scan of a TLS 1.3 plaintext reads every byte and has no branch on
/// one. What the compiler makes of it is measured by the timing target
/// `tls13_open_padding`.
#[test]
fn tls13_padding_scan_has_no_branch() {
    let files = aes_sources();
    let (_, src) = files
        .iter()
        .find(|(file, _)| file == TLS13)
        .expect("the file is read");
    assert_eq!(scan_faults(src), Vec::<String>::new());

    let keep = "let keep = found.wrapping_sub(1);";
    let last = "last = (last & keep) | (byte & !keep);";
    let one_loop = "not one loop over the whole input";
    // Each change, and the first fault it causes.
    for (from, to, expected) in [
        (last, "if byte != 0 { last = byte; }", "a branch: `if`"),
        (
            last,
            "last = match byte { 0 => last, _ => byte };",
            "a branch: `match`",
        ),
        (keep, "let keep = u8::from(byte == 0);", "a comparison"),
        (last, "last = last.max(byte);", "a call of `max`"),
        (
            "core::hint::black_box((byte | byte.wrapping_neg()) >> 7)",
            "(byte | byte.wrapping_neg()) >> 7",
            "the masks are not made behind `black_box`",
        ),
        (
            "inner.iter().enumerate()",
            "inner[1..].iter().enumerate()",
            one_loop,
        ),
        (
            "for (i, &byte) in inner.iter()",
            "for (i, &byte) in inner.iter().rev()",
            one_loop,
        ),
        (
            "    (last, position)\n",
            "    for _ in inner {}\n    (last, position)\n",
            one_loop,
        ),
        (
            "scan_padding(inner);",
            "scan_padding(&inner[..1]);",
            "an open scans Some(\"&inner[..1]\")",
        ),
        (
            "fn scan_padding(",
            "fn other(",
            "0 functions named scan_padding",
        ),
    ] {
        let faults = scan_faults(&changed(src, from, to));
        assert_eq!(
            faults.first().map(String::as_str),
            Some(expected),
            "{to}: {faults:?}"
        );
    }
}
