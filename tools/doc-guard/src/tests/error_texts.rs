//! The rustdoc of the error variants with more than one cause, against their
//! `Display` texts and the tables that hold those texts.

use super::{doc_above, normalized, read_source};

/// A variant whose rustdoc is a list of its causes.
struct Variant {
    file: &'static str,
    /// The variant's line in `file`.
    line: &'static str,
    /// What stands before the text's string literal in `file`.
    text: &'static str,
    /// The file and the name of the table of the causes.
    table: (&'static str, &'static str),
}

const VARIANTS: [Variant; 4] = [
    Variant {
        file: "crates/oxicrypt-aes/src/modes.rs",
        line: "InvalidPayloadLength,",
        text: "Self::InvalidPayloadLength => write!(",
        table: (
            "crates/oxicrypt-aes/src/error_text_tests.rs",
            "INVALID_PAYLOAD_LENGTH",
        ),
    },
    Variant {
        file: "crates/oxicrypt-aes/src/modes.rs",
        line: "LengthMismatch,",
        text: "Self::LengthMismatch => write!(",
        table: (
            "crates/oxicrypt-aes/src/error_text_tests.rs",
            "LENGTH_MISMATCH",
        ),
    },
    Variant {
        file: "oxicrypt/src/error.rs",
        line: "InvalidPayloadLength,",
        text: "const INVALID_PAYLOAD_LENGTH_TEXT: &str =",
        table: ("oxicrypt/tests/error_texts.rs", "INVALID_PAYLOAD_LENGTH"),
    },
    Variant {
        file: "oxicrypt/src/error.rs",
        line: "LengthMismatch,",
        text: "const LENGTH_MISMATCH_TEXT: &str =",
        table: ("oxicrypt/tests/error_texts.rs", "LENGTH_MISMATCH"),
    },
];

/// The `cause` phrases of the table `name` in `src`, as many as the length
/// its type states.
fn table_causes(src: &str, name: &str) -> Vec<String> {
    let head = format!("const {name}: [Row; ");
    let (_, table) = src.split_once(&head).expect("the table is declared");
    let (len, table) = table.split_once(']').expect("the table states its length");
    let (table, _) = table.split_once("\n];").expect("the table ends");
    let causes: Vec<String> = table
        .split("cause: \"")
        .skip(1)
        .map(|rest| {
            let (cause, _) = rest.split_once('"').expect("the phrase ends");
            cause.to_owned()
        })
        .collect();
    assert_eq!(Ok(causes.len()), len.parse(), "{name}: causes read");
    causes
}

/// The cause of each clause of the text whose string literal follows
/// `anchor` in `src`: what stands before the clause's `": "`.
fn text_causes(src: &str, anchor: &str) -> Vec<String> {
    assert_eq!(src.matches(anchor).count(), 1, "{anchor:?} is there once");
    let (_, rest) = src.split_once(anchor).expect("the text is there");
    let (_, rest) = rest.split_once('"').expect("the literal starts");
    let (literal, _) = rest.split_once('"').expect("the literal ends");
    // A `\` at the end of a line takes the white space after it away.
    let text: String = literal.split("\\\n").map(str::trim_start).collect();
    text.split("; ")
        .map(|clause| {
            let (cause, _) = clause.split_once(": ").expect("the clause has an action");
            cause.to_owned()
        })
        .collect()
}

/// The items of the one list in `doc`, each with its wrapped lines joined.
fn list_items(doc: &str) -> Vec<String> {
    let mut items: Vec<String> = Vec::new();
    let mut in_item = false;
    for line in doc.lines() {
        if let Some(item) = line.strip_prefix("- ") {
            items.push(item.to_owned());
            in_item = true;
        } else if line.is_empty() {
            in_item = false;
        } else if let (true, Some(item)) = (in_item, items.last_mut()) {
            item.push(' ');
            item.push_str(line);
        }
    }
    items.iter().map(|item| normalized(item)).collect()
}

/// A rustdoc item as the text writes it: `-` and `*` for `−` and `×`, no
/// `(SP ...)` or `(RFC ...)` reference, and no `;` or `.` at its end.
fn as_in_text(item: &str) -> String {
    let mut out = item.replace('−', "-").replace('×', "*");
    for open in [" (SP ", " (RFC "] {
        while let Some((before, rest)) = out.split_once(open) {
            let (_, after) = rest.split_once(')').expect("the reference ends");
            out = format!("{before}{after}");
        }
    }
    out.trim_end_matches([';', '.']).to_owned()
}

/// The rustdoc of each variant is a list with one item for each row of the
/// variant's table. Each item says what the clause at its place in the
/// variant's text says of the cause, in the same words but for
/// [`as_in_text`], and each row's `cause` phrase is in one item. The tests of
/// the tables hold the texts to the rows.
#[test]
fn mode_error_docs_list_the_causes() {
    let mut faults = Vec::new();
    for Variant {
        file,
        line,
        text,
        table: (table_file, table),
    } in VARIANTS
    {
        let src = read_source(file);
        let rows = table_causes(&read_source(table_file), table);
        let clauses = text_causes(&src, text);
        let items: Vec<String> = list_items(&doc_above(&src, line))
            .iter()
            .map(|item| as_in_text(item))
            .collect();
        if items.len() != rows.len() || clauses.len() != rows.len() {
            faults.push(format!(
                "{file}, {line} {} items and {} clauses for {} causes",
                items.len(),
                clauses.len(),
                rows.len()
            ));
        }
        for cause in &rows {
            let holding = items.iter().filter(|item| item.contains(cause)).count();
            if holding != 1 {
                faults.push(format!("{file}, {line} {holding} items hold {cause:?}"));
            }
        }
        for (item, clause) in items.iter().zip(&clauses) {
            if item != clause {
                faults.push(format!(
                    "{file}, {line} the rustdoc says {item:?}, the text {clause:?}"
                ));
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}

/// The rustdoc of `KeyExhausted`, in both crates, names both causes and the
/// one action, and gives each direction of a TLS record key the limit that
/// `record_key.rs` sets.
#[test]
fn key_exhausted_docs_list_the_causes() {
    let record_key = read_source("crates/oxicrypt-aes/src/record_key.rs");
    let limit = |name: &str| {
        let head = format!("const {name}: u64 = ");
        let (_, rest) = record_key.split_once(&head).expect("the limit is there");
        let (value, _) = rest.split_once(';').expect("the limit ends");
        value.replace('_', ",")
    };
    assert_eq!(limit("OPEN_LIMIT"), "u64::MAX", "2^64 − 1 in the rustdoc");
    let limits = format!(
        "sealed {} records or opened 2^64 − 1, or",
        limit("SEAL_LIMIT")
    );
    let mut faults = Vec::new();
    for file in ["crates/oxicrypt-module/src/lib.rs", "oxicrypt/src/error.rs"] {
        let doc = normalized(&doc_above(&read_source(file), "KeyExhausted,"));
        for phrase in [
            "cannot serve the call within the number of invocations its mode permits under \
             one key, or is a TLS record key that an earlier failure has closed",
            "; establish a new key.",
            &limits,
        ] {
            if !doc.contains(phrase) {
                faults.push(format!("{file}: {phrase:?} is not in {doc:?}"));
            }
        }
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));
}
