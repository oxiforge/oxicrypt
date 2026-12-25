//! The source of the TLS record keys, against "TLS record keys" of
//! `prd/aes.md`: what a default build lets a caller reach, and the scan that
//! finds the padding of a TLS 1.3 record.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::comparison_sources::{branches, keywords};
use super::hash_sources::{bodies, calls, changed, collapsed, production_code, workspace_sources};
use super::slh_dsa_buffers::{first_top_level, matching_close};

const AES_SOURCES: &str = "crates/oxicrypt-aes/src/";
const SHARED_STATE: &str = "crates/oxicrypt-aes/src/record_key.rs";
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

const RECORD_KEY_TYPES: [RecordKeyType; 1] = [RecordKeyType {
    name: "Tls13RecordKey",
    file: TLS13,
    public: &[
        "pub struct Tls13RecordKey",
        "pub const fn new() -> Self",
        "pub fn set_seal_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>",
        "pub fn set_open_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error>",
        "pub fn set_open_key_skipping( &mut self, key: &[u8], iv: &[u8; 12], skip_bytes: u64, ) \
         -> Result<(), Error>",
        "pub fn seal( &mut self, content_type: u8, content: &[u8], padding: usize, \
         record_out: &mut [u8], ) -> Result<usize, ModeError>",
        "pub fn open( &mut self, record: &[u8], content_out: &mut [u8], ) \
         -> Result<(u8, usize), ModeError>",
        "pub const fn records_left(&self) -> u64",
    ],
}];

/// The code of `src` in a build without the `fault-injection` feature.
fn default_build(src: &str) -> String {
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

    let left = "    pub const fn records_left(&self)";
    let with = |item: &str| format!("    {item}\n{left}");
    let not_listed = "Tls13RecordKey: not listed: ";
    // Each change of the source, and the start of the fault it causes.
    for (file, from, to, expected) in [
        (
            TLS13,
            left,
            with("pub fn set_sequence(&mut self, n: u64) { self.key.sequence = n; }"),
            format!("{not_listed}pub fn set_sequence"),
        ),
        (
            TLS13,
            left,
            with("pub const fn iv(&self) -> &[u8; 12] { &self.key.iv }"),
            format!("{not_listed}pub const fn iv"),
        ),
        (
            TLS13,
            "    #[cfg(feature = \"fault-injection\")]\n    #[doc(hidden)]",
            "    #[doc(hidden)]".to_owned(),
            format!("{not_listed}pub const fn preset_sequence"),
        ),
        (
            TLS13,
            "pub(crate) key: RecordKey<12>",
            "pub key: RecordKey<12>".to_owned(),
            format!("{not_listed}pub key: RecordKey"),
        ),
        (
            TLS13,
            "pub struct Tls13RecordKey {",
            "#[derive(Clone)]\npub struct Tls13RecordKey {".to_owned(),
            "Tls13RecordKey: a derived trait".to_owned(),
        ),
        (
            TLS13,
            "impl Default for Tls13RecordKey {",
            "impl AsRef<[u8]> for Tls13RecordKey {".to_owned(),
            "Tls13RecordKey: the blocks are ".to_owned(),
        ),
        (
            SHARED_STATE,
            "    pub(crate) sequence: u64,",
            "    pub sequence: u64,".to_owned(),
            "public in the shared state: pub sequence: u64".to_owned(),
        ),
        (
            "crates/oxicrypt-aes/src/lib.rs",
            "pub use tls13_record::Tls13RecordKey;",
            "pub use tls13_record::Tls13RecordKey;\n\
             pub fn sequence_of(key: &Tls13RecordKey) -> u64 { key.key.sequence }"
                .to_owned(),
            "Tls13RecordKey: named in crates/oxicrypt-aes/src/lib.rs: pub fn sequence_of"
                .to_owned(),
        ),
    ] {
        let faults = exposure_faults(&with_change(&files, file, from, &to));
        assert!(
            matches!(&faults[..], [fault, ..] if fault.starts_with(&expected)),
            "{to}: {faults:?}"
        );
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
