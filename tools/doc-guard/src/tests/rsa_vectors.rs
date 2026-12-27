//! Where the RSA vectors under `vendor/nist/` come from and what is in them,
//! as `vendor/nist/MANIFEST.toml` states it.

use std::fmt::Write as _;
use std::fs;

use acvp_harness::json::{self, JsonValue};

use super::{BTreeMap, read_source, source_root};

const VECTORS: &str = "vendor/nist/acvp-server/gen-val/json-files";
const GENERATORS: &str = "acvp-harness/tests";

/// The mark of a file whose answers the module computed.
const MODULE_OUTPUT: &str = "module output";

const NO_SOURCE: &str = "no source";
const NOT_ITS_PROGRAM: &str = "its `generator` is not the program that writes it";
const OWN_WITH_SECOND: &str = "module output with a second source";
const UNMARKED: &str = "a program writes it, and it is not marked as module output";
const FIRST: &str = "no digest or no cases of its source";
const SECOND: &str = "a second source without its address, digest or cases";
const VERDICTS: &str = "verdicts apart from the prompts without their address or digest";
const DIGEST: &str = "its `sha256` is not the file's";
const COUNTS: &str = "its `groups` or `tests` is not the file's";
const NO_FILE: &str = "the manifest names it, and there is no such file";
const TWO_ROWS: &str = "two rows";
const NO_ROW: &str = "no row in the manifest";

/// The string or number that `key` has in a row of the manifest.
fn value<'a>(row: &'a str, key: &str) -> Option<&'a str> {
    let (_, rest) = row.split_once(&format!(" {key} = "))?;
    match rest.strip_prefix('"') {
        Some(string) => Some(string.split_once('"')?.0),
        None => rest.split([',', ' ']).next(),
    }
}

fn is_sha256(digest: Option<&str>) -> bool {
    let is_hex = |byte: u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
    digest.is_some_and(|digest| digest.len() == 64 && digest.bytes().all(is_hex))
}

/// The digest of a vector file, and how many groups and tests it holds.
#[derive(Clone)]
struct Contents {
    sha256: String,
    groups: usize,
    tests: usize,
}

/// What is wrong with the rows of the RSA files: each of `files`, a path
/// below [`VECTORS`], has one row with a source and with the digest and the
/// counts of the file, and the files marked as module output are those that a
/// program writes, which `written` gives, from the path of the file to the
/// program.
fn source_faults(
    manifest: &str,
    files: &BTreeMap<String, Contents>,
    written: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut faults = Vec::new();
    let mut rows: BTreeMap<String, &str> = BTreeMap::new();
    // Per scheme, size and hash of a signature verification, the files of
    // which no answer is the module's.
    let mut verified: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for row in manifest.lines().filter(|line| line.starts_with("RSA_")) {
        let dir = value(row, "dir").unwrap_or_default();
        let file = format!("{dir}/{}", value(row, "file").unwrap_or("kat-slice.json"));
        let mut fault = |what: &str| faults.push(format!("{file}: {what}"));
        let has = |key: &str| value(row, key).is_some();
        let source = value(row, "source").unwrap_or_default();
        if source == MODULE_OUTPUT {
            let program = written.get(&file).map(String::as_str);
            if program.is_none() || value(row, "generator") != program {
                fault(NOT_ITS_PROGRAM);
            }
            if has("source2") {
                fault(OWN_WITH_SECOND);
            }
        } else if source.starts_with("https://") {
            if written.contains_key(&file) || has("generator") {
                fault(UNMARKED);
            }
            if !is_sha256(value(row, "sourceSha256")) || !has("sourceCases") {
                fault(FIRST);
            }
            if dir.starts_with("RSA-sigVer-") {
                let of = |key| value(row, key).unwrap_or("?");
                let name = format!("{} {} {}", of("sigType"), of("modulo"), of("hashAlg"));
                verified.entry(name).or_default().push(file.clone());
            }
        } else {
            fault(NO_SOURCE);
        }
        let second = ["source2", "source2Sha256", "source2Cases"].map(has);
        if second != [false; 3] {
            let url = value(row, "source2").is_some_and(|url| url.starts_with("https://"));
            if !url || !is_sha256(value(row, "source2Sha256")) || !has("source2Cases") {
                fault(SECOND);
            }
        }
        // The verdicts, where their file is apart from that of the prompts.
        for (prompts, answers, digest) in [
            ("source", "answers", "answersSha256"),
            ("source2", "answers2", "answers2Sha256"),
        ] {
            let apart = value(row, prompts).is_some_and(|url| url.contains("/acvp-testdata/"));
            let url = value(row, answers).is_some_and(|url| url.starts_with("https://"));
            if (apart || has(answers) || has(digest)) && !(url && is_sha256(value(row, digest))) {
                fault(VERDICTS);
            }
        }
        if let Some(contents) = files.get(&file) {
            if value(row, "sha256") != Some(contents.sha256.as_str()) {
                fault(DIGEST);
            }
            let count = |key| value(row, key).and_then(|count| count.parse().ok());
            if count("groups") != Some(contents.groups) || count("tests") != Some(contents.tests) {
                fault(COUNTS);
            }
        } else {
            fault(NO_FILE);
        }
        if rows.insert(file.clone(), row).is_some() {
            faults.push(format!("{file}: {TWO_ROWS}"));
        }
    }
    for file in files.keys().filter(|file| !rows.contains_key(*file)) {
        faults.push(format!("{file}: {NO_ROW}"));
    }
    for scheme in ["pkcs1v1.5", "pss"] {
        for modulo in ["2048", "3072", "4096"] {
            for hash in ["SHA2-256", "SHA2-384", "SHA2-512"] {
                let name = format!("{scheme} {modulo} {hash}");
                let count = verified.remove(&name).unwrap_or_default().len();
                if count != 1 {
                    faults.push(format!("{name}: {count} files from another source"));
                }
            }
        }
    }
    faults.extend(verified.keys().map(|name| format!("{name}: no such group")));
    faults
}

/// The contents of the vector file `path`.
fn contents(path: &str) -> Contents {
    let bytes = fs::read(source_root().join(VECTORS).join(path)).expect("a vector file");
    let mut sha256 = String::new();
    for byte in oxicrypt_sha::sha256::sha256(&bytes).expect("a digest") {
        write!(sha256, "{byte:02x}").unwrap();
    }
    let text = String::from_utf8(bytes).expect("text");
    let slice = json::parse(&text).unwrap_or_else(|e| panic!("{path}: {e:?}"));
    let groups = array(&slice, "testGroups");
    Contents {
        sha256,
        groups: groups.len(),
        tests: groups.iter().map(|group| array(group, "tests").len()).sum(),
    }
}

fn array<'a>(object: &'a JsonValue, key: &str) -> &'a [JsonValue] {
    let array = object.get(key).and_then(JsonValue::as_array);
    array.unwrap_or_else(|| panic!("no {key}"))
}

/// The files of the RSA folders below [`VECTORS`].
fn vector_files() -> BTreeMap<String, Contents> {
    acvp_harness::ensure_initialized().expect("the module");
    let mut files = BTreeMap::new();
    for dir in fs::read_dir(source_root().join(VECTORS)).expect("the vectors") {
        let dir = dir.expect("an entry");
        let folder = dir.file_name().to_string_lossy().into_owned();
        if folder.starts_with("RSA-") {
            for file in fs::read_dir(dir.path()).expect("a folder") {
                let name = file.expect("an entry").file_name();
                let path = format!("{folder}/{}", name.to_string_lossy());
                files.insert(path.clone(), contents(&path));
            }
        }
    }
    files
}

/// Each RSA file that a program of the harness writes, as the program's
/// documentation names it, and the program.
fn written_files() -> BTreeMap<String, String> {
    let mut written = BTreeMap::new();
    for entry in fs::read_dir(source_root().join(GENERATORS)).expect("the harness tests") {
        let name = entry.expect("an entry").file_name();
        let program = format!("{GENERATORS}/{}", name.to_string_lossy());
        if !name.to_string_lossy().starts_with("gen_rsa_") {
            continue;
        }
        for line in read_source(&program).lines() {
            let quoted = line.strip_prefix("//!").into_iter();
            for path in quoted.flat_map(|text| text.split('`').skip(1).step_by(2)) {
                if path.starts_with("RSA-") && path.contains(".json") {
                    written.insert(path.to_owned(), program.clone());
                }
            }
        }
    }
    written
}

fn manifest() -> String {
    read_source("vendor/nist/MANIFEST.toml")
}

#[test]
fn rsa_vectors_name_their_source() {
    let (manifest, files, written) = (manifest(), vector_files(), written_files());
    // 18 slices of verification, and 15 of answers the module computed or of
    // the two primitives.
    assert_eq!((files.len(), written.len()), (33, 13));
    assert_eq!(
        source_faults(&manifest, &files, &written),
        Vec::<String>::new()
    );

    // A file without a row, and a row without a file.
    let mut other = files;
    let (gone, contents) = other.pop_first().expect("a file");
    let new = "RSA-sigVer-FIPS186-5/new-slice.json";
    other.insert(new.to_owned(), contents);
    assert_eq!(
        source_faults(&manifest, &other, &written),
        [format!("{gone}: {NO_FILE}"), format!("{new}: {NO_ROW}")]
    );
}

/// The row `name` of the manifest.
fn row_of<'a>(manifest: &'a str, name: &str) -> &'a str {
    let is_named = |row: &&str| row.split([' ', '=']).next() == Some(name);
    let mut rows = manifest.lines().filter(is_named);
    let row = rows.next().expect("the row");
    assert!(rows.next().is_none(), "{name}");
    row
}

/// `row` without the string field `key`.
fn without(row: &str, key: &str) -> String {
    let field = format!(", {key} = \"{}\"", value(row, key).expect("the field"));
    assert_eq!(row.matches(&field).count(), 1, "{key}");
    row.replace(&field, "")
}

/// `row` with `new` as its string field `key`.
fn with(row: &str, key: &str, new: &str) -> String {
    match value(row, key) {
        Some(old) => {
            let old = format!(" {key} = \"{old}\"");
            assert_eq!(row.matches(&old).count(), 1, "{key}");
            row.replace(&old, &format!(" {key} = \"{new}\""))
        }
        None => row.replace(" }", &format!(", {key} = \"{new}\" }}")),
    }
}

/// `row` with one more in its count `key`.
fn one_more(row: &str, key: &str) -> String {
    let count = value(row, key).expect("the count");
    let more = count.parse::<usize>().expect("a number").wrapping_add(1);
    let old = format!(" {key} = {count},");
    assert_eq!(row.matches(&old).count(), 1, "{key}");
    row.replace(&old, &format!(" {key} = {more},"))
}

/// A row changed, the faults of its file, and the faults of a combination.
type Control<'a> = (String, &'a [&'a str], &'a [&'a str]);

/// Each control gives its faults and no other when it is in the place of
/// `row`, the row of `file`.
fn assert_faults(manifest: &str, file: &str, row: &str, controls: &[Control]) {
    let (files, written) = (vector_files(), written_files());
    for (changed, of_file, of_combinations) in controls {
        let of_file = of_file.iter().map(|fault| format!("{file}: {fault}"));
        let others = of_combinations.iter().map(|fault| (*fault).to_owned());
        assert_eq!(
            source_faults(&manifest.replace(row, changed), &files, &written),
            of_file.chain(others).collect::<Vec<_>>(),
            "{changed}"
        );
    }
}

#[test]
fn a_changed_row_of_published_rsa_vectors_is_found() {
    let manifest = manifest();
    let row = row_of(&manifest, "RSA_sigVer_pss_3072_sha512");
    let none = "pss 3072 SHA2-512: 0 files from another source";
    let no_text = |key, more| without(&without(row, key), more);
    let zeros = "0".repeat(64);
    let not_hex = "g".repeat(64);
    assert_faults(
        &manifest,
        "RSA-sigVer-FIPS186-5/pss-3072-sha512-slice.json",
        row,
        &[
            (String::new(), &[NO_ROW], &[none]),
            (without(row, "source"), &[NO_SOURCE], &[none]),
            (with(row, "source", ""), &[NO_SOURCE], &[none]),
            (
                with(row, "source", MODULE_OUTPUT),
                &[NOT_ITS_PROGRAM, OWN_WITH_SECOND],
                &[none],
            ),
            (with(row, "generator", "a program"), &[UNMARKED], &[]),
            (without(row, "sourceSha256"), &[FIRST], &[]),
            (with(row, "sourceSha256", "a digest"), &[FIRST], &[]),
            (with(row, "sourceSha256", &not_hex), &[FIRST], &[]),
            (without(row, "sourceCases"), &[FIRST], &[]),
            (without(row, "source2"), &[SECOND], &[]),
            (with(row, "source2", MODULE_OUTPUT), &[SECOND], &[]),
            (without(row, "source2Sha256"), &[SECOND], &[]),
            (without(row, "source2Cases"), &[SECOND], &[]),
            (without(row, "answers"), &[VERDICTS], &[]),
            (with(row, "answers", MODULE_OUTPUT), &[VERDICTS], &[]),
            (without(row, "answersSha256"), &[VERDICTS], &[]),
            (no_text("answers", "answersSha256"), &[VERDICTS], &[]),
            (without(row, "answers2"), &[VERDICTS], &[]),
            (with(row, "answers2", MODULE_OUTPUT), &[VERDICTS], &[]),
            (without(row, "answers2Sha256"), &[VERDICTS], &[]),
            (no_text("answers2", "answers2Sha256"), &[VERDICTS], &[]),
            (without(row, "sha256"), &[DIGEST], &[]),
            (with(row, "sha256", &zeros), &[DIGEST], &[]),
            (one_more(row, "groups"), &[COUNTS], &[]),
            (one_more(row, "tests"), &[COUNTS], &[]),
            (
                format!("{row}\n{row}"),
                &[TWO_ROWS],
                &["pss 3072 SHA2-512: 2 files from another source"],
            ),
            (
                with(row, "hashAlg", "SHA2-224"),
                &[],
                &[none, "pss 3072 SHA2-224: no such group"],
            ),
        ],
    );

    // Published too, with one source, and no signature verification.
    let row = row_of(&manifest, "RSA_sigPrim_2_0");
    assert_faults(
        &manifest,
        "RSA-SignaturePrimitive-2.0/kat-slice.json",
        row,
        &[
            (with(row, "source", MODULE_OUTPUT), &[NOT_ITS_PROGRAM], &[]),
            (with(row, "answersSha256", &zeros), &[VERDICTS], &[]),
        ],
    );
}

#[test]
fn a_changed_row_of_rsa_module_output_is_found() {
    let manifest = manifest();
    let row = row_of(&manifest, "RSA_PSS_sigVer_FIPS186_5");
    let url = "https://example.org/";
    let second = with(row, "source2", url);
    let second = with(&second, "source2Sha256", &"0".repeat(64));
    assert_faults(
        &manifest,
        "RSA-sigVer-FIPS186-5/pss-kat-slice.json",
        row,
        &[
            (String::new(), &[NO_ROW], &[]),
            (without(row, "source"), &[NO_SOURCE], &[]),
            (without(row, "generator"), &[NOT_ITS_PROGRAM], &[]),
            (with(row, "generator", "another"), &[NOT_ITS_PROGRAM], &[]),
            (
                with(&second, "source2Cases", "all"),
                &[OWN_WITH_SECOND],
                &[],
            ),
            (
                without(&with(row, "source", url), "generator"),
                &[UNMARKED, FIRST],
                &["pss 2048 SHA2-256: 2 files from another source"],
            ),
        ],
    );
}
