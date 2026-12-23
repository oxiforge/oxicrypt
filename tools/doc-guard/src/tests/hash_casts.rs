//! The power-up self-tests of the hash functions, SHAKE and HMAC, and their
//! place in the inventory, against "Self-tests" of `prd/hash-and-hmac.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::{bodies, calls, changed, collapsed, production_code};
use super::slh_dsa_buffers::{blank_comments_and_literals, ident_at, keyword_at, matching_close};
use super::{read_source, repo_root, workspace_rs_files};

const POWER_UP: &str = "crates/oxicrypt-ffi/src/power_up.rs";
const SHA_LIB: &str = "crates/oxicrypt-sha/src/lib.rs";
const XOF_LIB: &str = "crates/oxicrypt-xof/src/lib.rs";
const HMAC_LIB: &str = "crates/oxicrypt-hmac/src/lib.rs";
const INTEGRITY_LIB: &str = "crates/oxicrypt-integrity/src/lib.rs";

// ----- the bodies of the self-tests -----

/// The calls a self-test of one kind makes.
struct Forms {
    /// The entry check whose token the output call takes, or none.
    token: Option<&'static str>,
    constructor: &'static str,
    output: &'static str,
    /// Every other call the body may make.
    others: &'static [&'static str],
}

const TOKEN: &str =
    "let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;";

const HASH: Forms = Forms {
    token: Some(TOKEN),
    constructor: "new_internal",
    output: "finalize_into_with(&started,",
    others: &[
        "Err",
        "Ok",
        "map_err",
        "ok_or",
        "require_self_test_started_token",
        "split_at_checked",
        "update",
    ],
};

const HMAC: Forms = Forms {
    token: Some(TOKEN),
    constructor: "Hmac::<H, B, L>::new_internal",
    output: "finalize_into_with(&started,",
    others: &[
        "Err",
        "Ok",
        "map_err",
        "new_internal",
        "require_self_test_started_token",
        "update",
    ],
};

/// SHAKE's own `squeeze` reads the module state on every call and runs
/// during the self-tests, so its self-tests hold no token.
const SHAKE: Forms = Forms {
    token: None,
    constructor: "new_internal",
    output: "squeeze(&mut out)",
    others: &["Err", "Ok", "finalize", "map_err", "update"],
};

/// A self-test of the inventory.
pub(super) struct Cast {
    /// The name of its vector's row in `vendor/nist/MANIFEST.toml`, and of
    /// its constants.
    pub(super) row: &'static str,
    file: &'static str,
    /// The function the inventory runs.
    entry: &'static str,
    /// The function it passes its vector to, which does the work.
    body: &'static str,
    /// The hash type, block length and MAC length an HMAC self-test names.
    pairing: &'static str,
    forms: &'static Forms,
}

const fn shake(row: &'static str, entry: &'static str, body: &'static str) -> Cast {
    Cast {
        row,
        file: XOF_LIB,
        entry,
        body,
        pairing: "",
        forms: &SHAKE,
    }
}

const fn hmac(row: &'static str, entry: &'static str, pairing: &'static str) -> Cast {
    Cast {
        row,
        file: HMAC_LIB,
        entry,
        body: "vector_self_test",
        pairing,
        forms: &HMAC,
    }
}

const fn hash(
    row: &'static str,
    file: &'static str,
    entry: &'static str,
    body: &'static str,
) -> Cast {
    Cast {
        row,
        file,
        entry,
        body,
        pairing: "",
        forms: &HASH,
    }
}

const SHA1: &str = "crates/oxicrypt-sha/src/sha1.rs";
const SHA224: &str = "crates/oxicrypt-sha/src/sha224.rs";
const SHA256: &str = "crates/oxicrypt-sha/src/sha256.rs";
const SHA384: &str = "crates/oxicrypt-sha/src/sha384.rs";
const SHA512: &str = "crates/oxicrypt-sha/src/sha512.rs";
const SHA512_T: &str = "crates/oxicrypt-sha/src/sha512_t.rs";
const SHA3: &str = "crates/oxicrypt-sha/src/sha3.rs";

/// The hash self-tests in the order of [`HASH_ORDER`].
pub(super) const CASTS: [Cast; 11] = [
    hash("SHA_1", SHA1, "self_test", "vector_self_test"),
    hash("SHA_224", SHA224, "self_test", "vector_self_test"),
    hash("SHA_256", SHA256, "self_test", "vector_self_test"),
    hash("SHA_384", SHA384, "self_test", "vector_self_test"),
    hash("SHA_512", SHA512, "self_test", "vector_self_test"),
    hash(
        "SHA_512_224",
        SHA512_T,
        "self_test_224",
        "vector_self_test_224",
    ),
    hash(
        "SHA_512_256",
        SHA512_T,
        "self_test_256",
        "vector_self_test_256",
    ),
    hash("SHA3_224", SHA3, "self_test_224", "vector_self_test"),
    hash("SHA3_256", SHA3, "self_test_256", "vector_self_test"),
    hash("SHA3_384", SHA3, "self_test_384", "vector_self_test"),
    hash("SHA3_512", SHA3, "self_test_512", "vector_self_test"),
];

/// The SHAKE self-tests in the order of [`SHAKE_ORDER`].
pub(super) const SHAKE_CASTS: [Cast; 2] = [
    shake("SHAKE128", "self_test_128", "vector_self_test_128"),
    shake("SHAKE256", "self_test_256", "vector_self_test_256"),
];

/// The HMAC self-tests in the order of [`HMAC_ORDER`].
pub(super) const HMAC_CASTS: [Cast; 11] = [
    hmac(
        "HMAC_SHA_1",
        "self_test_sha1",
        "oxicrypt_sha::sha1::Sha1, 64, 20",
    ),
    hmac(
        "HMAC_SHA2_224",
        "self_test_sha224",
        "oxicrypt_sha::sha224::Sha224, 64, 28",
    ),
    hmac(
        "HMAC_SHA2_256",
        "self_test_sha256",
        "oxicrypt_sha::sha256::Sha256, 64, 32",
    ),
    hmac(
        "HMAC_SHA2_384",
        "self_test_sha384",
        "oxicrypt_sha::sha384::Sha384, 128, 48",
    ),
    hmac(
        "HMAC_SHA2_512",
        "self_test_sha512",
        "oxicrypt_sha::sha512::Sha512, 128, 64",
    ),
    hmac(
        "HMAC_SHA2_512_224",
        "self_test_sha512_224",
        "oxicrypt_sha::sha512_t::Sha512_224, 128, 28",
    ),
    hmac(
        "HMAC_SHA2_512_256",
        "self_test_sha512_256",
        "oxicrypt_sha::sha512_t::Sha512_256, 128, 32",
    ),
    hmac(
        "HMAC_SHA3_224",
        "self_test_sha3_224",
        "oxicrypt_sha::sha3::Sha3<144, 28>, 144, 28",
    ),
    hmac(
        "HMAC_SHA3_256",
        "self_test_sha3_256",
        "oxicrypt_sha::sha3::Sha3<136, 32>, 136, 32",
    ),
    hmac(
        "HMAC_SHA3_384",
        "self_test_sha3_384",
        "oxicrypt_sha::sha3::Sha3<104, 48>, 104, 48",
    ),
    hmac(
        "HMAC_SHA3_512",
        "self_test_sha3_512",
        "oxicrypt_sha::sha3::Sha3<72, 64>, 72, 64",
    ),
];

/// The whole body of the function the inventory runs for `cast`: one call,
/// with the constants of its row, and for SHA-3 with the rate and the digest
/// length of its function, for HMAC with its hash type and lengths.
fn entry_body(cast: &Cast) -> String {
    let Cast {
        row, body, pairing, ..
    } = cast;
    let (generics, vectors, constants) = if row.starts_with("HMAC_") {
        (
            format!("::<{pairing}>"),
            "&vectors::",
            &["KEY", "MSG", "MAC"][..],
        )
    } else {
        let generics = if row.starts_with("SHA3_") {
            format!("::<{row}_RATE, {row}_DIGEST_SIZE>")
        } else {
            String::new()
        };
        let expected = if row.starts_with("SHAKE") {
            &["MSG", "OUT"][..]
        } else {
            &["MSG", "MD"][..]
        };
        (generics, "&oxicrypt_test_vectors::", expected)
    };
    let arguments: Vec<String> = constants
        .iter()
        .map(|constant| format!("{vectors}{row}_{constant},"))
        .collect();
    format!("{{ {body}{generics}( {} ) }}", arguments.join(" "))
}

/// The one body of the function `name` in `src`, without comments and
/// literals and on one line.
fn body_of(src: &str, name: &str) -> Result<String, String> {
    let text = production_code(src);
    match bodies(&text, name).as_slice() {
        [body] => Ok(collapsed(body)),
        found => Err(format!("{} functions named {name}", found.len())),
    }
}

/// The names called in `body`, with or without generic arguments, macros
/// left out.
fn called(body: &str) -> Vec<&str> {
    let is_call = |at: usize, name: &str| {
        let end = at + name.len();
        let end = if body[end..].starts_with("::<") {
            matching_close(body, end + 2).map_or(end, |close| close + 1)
        } else {
            end
        };
        body[end..].starts_with('(')
    };
    body.char_indices()
        .filter(|&(_, c)| c.is_ascii_alphabetic() || c == '_')
        .map(|(at, _)| (at, ident_at(body, at)))
        .filter(|&(at, name)| keyword_at(body, at, name) && is_call(at, name))
        .map(|(_, name)| name)
        .collect()
}

/// What the rule on the calls finds wrong in the self-test `cast` of `src`.
fn form_faults(src: &str, cast: &Cast) -> Vec<String> {
    let mut faults = Vec::new();
    match body_of(src, cast.entry) {
        Ok(entry) if entry == entry_body(cast) => {}
        Ok(entry) => faults.push(format!(
            "{} is `{entry}`, not `{}`",
            cast.entry,
            entry_body(cast)
        )),
        Err(e) => faults.push(e),
    }
    let body = match body_of(src, cast.body) {
        Ok(body) => body,
        Err(e) => {
            faults.push(e);
            return faults;
        }
    };
    let forms = cast.forms;
    match forms.token {
        Some(token) if body.starts_with(&format!("{{ {token}")) => {}
        Some(_) => faults.push(format!("{} does not take its token first", cast.body)),
        None if body.contains("started") => {
            faults.push(format!("{} holds a token", cast.body));
        }
        None => {}
    }
    if calls(&body, forms.constructor).len() != 1 || calls(&body, "new_internal").len() != 1 {
        faults.push(format!(
            "{} does not build with {} once",
            cast.body, forms.constructor
        ));
    }
    if body.matches(forms.output).count() != 1 {
        faults.push(format!("{} does not call {} once", cast.body, forms.output));
    }
    let output = ident_at(forms.output, 0);
    for name in called(&body) {
        if name != forms.constructor && name != output && !forms.others.contains(&name) {
            faults.push(format!("{} calls {name}", cast.body));
        }
    }
    faults
}

/// Asserts that each change of the self-test `cast`, from `start` on in its
/// file, is a fault.
fn assert_changes_fail(cast: &Cast, start: &str, changes: &[(&str, &str)]) {
    let src = read_source(cast.file);
    assert!(form_faults(&src, cast).is_empty());
    let at = src.find(start).expect("the start of the self-test");
    for (from, to) in changes {
        let copy = format!("{}{}", &src[..at], changed(&src[at..], from, to));
        assert!(
            !form_faults(&copy, cast).is_empty(),
            "`{to}` for `{from}` passed"
        );
    }
}

/// Each self-test runs the vector of its own row, takes its token at its
/// entry and calls the forms that run during the self-tests, and no public
/// constructor or output form. The two of SHAKE take no token and use the
/// public `squeeze`.
#[test]
fn family_casts_call_the_token_forms() {
    let family = CASTS.iter().chain(&SHAKE_CASTS).chain(&HMAC_CASTS);
    let order = HASH_ORDER.iter().chain(&SHAKE_ORDER).chain(&HMAC_ORDER);
    assert_eq!((family.clone().count(), order.clone().count()), (24, 24));
    for (cast, run) in family.zip(order) {
        let path = cast.file.trim_start_matches("crates/").replace('-', "_");
        let (krate, module) = path.split_once("/src/").expect("a source of a crate");
        let module = module.trim_end_matches(".rs");
        let expected = if module == "lib" {
            format!("{krate}::{}", cast.entry)
        } else {
            format!("{krate}::{module}::{}", cast.entry)
        };
        assert_eq!(*run, expected);
        let src = read_source(cast.file);
        let faults = form_faults(&src, cast);
        assert!(
            faults.is_empty(),
            "{} {}: {faults:?}",
            cast.file,
            cast.entry
        );
    }

    let sha256: &[(&str, &str)] = &[
        (TOKEN, ""),
        (
            TOKEN,
            "require_self_test_started().map_err(|_| SelfTestFailure)?;",
        ),
        ("Sha256::new_internal()", "Sha256::new()"),
        ("Sha256::new_internal()", "Ok(Sha256::new_unguarded())"),
        (
            "h.finalize_into_with(&started, &mut digest)",
            "h.finalize_into(&mut digest)",
        ),
        (
            "    vector_self_test(",
            "    sha256(b\"\").map_err(|_| SelfTestFailure)?;\n    vector_self_test(",
        ),
        ("::SHA_256_MD", "::SHA_224_MD"),
    ];
    assert_changes_fail(&CASTS[2], "pub fn self_test()", sha256);

    let shake128: &[(&str, &str)] = &[
        (
            "x.squeeze(&mut out).map_err(|_| SelfTestFailure)?;",
            "x.squeeze_with(&started, &mut out);",
        ),
        (
            "    let mut x = Shake128::new_internal()",
            "    let started = require_self_test_started_token().map_err(|_| SelfTestFailure)?;\n    \
             let mut x = Shake128::new_internal()",
        ),
        ("Shake128::new_internal()", "Shake128::new()"),
        ("    x.finalize();", "    let mut x = x.into_reader()?;"),
        ("::SHAKE128_OUT", "::SHAKE256_OUT"),
    ];
    assert_changes_fail(&SHAKE_CASTS[0], "pub fn self_test_128()", shake128);

    let forms: &[(&str, &str)] = &[
        (TOKEN, ""),
        ("::new_internal(key)", "::new(key)"),
        (
            "hmac.finalize_into_with(&started, &mut out)",
            "hmac.finalize_into(&mut out)",
        ),
        (
            "    hmac.update(msg);",
            "    hmac.update(msg);\n    let _ = hmac.finalize_in_place(&started, &mut [0; L]);",
        ),
    ];
    assert_changes_fail(&HMAC_CASTS[2], "fn vector_self_test<", forms);
    let sha256: &[(&str, &str)] = &[
        ("HMAC_SHA2_256_MAC", "HMAC_SHA2_512_256_MAC"),
        ("HMAC_SHA2_256_KEY", "HMAC_SHA2_224_KEY"),
        ("sha256::Sha256, 64, 32", "sha512_t::Sha512_256, 128, 32"),
    ];
    assert_changes_fail(&HMAC_CASTS[2], "pub fn self_test_sha256()", sha256);

    // The SHA3-384 self-test over the SHA3-256 vector, by the SHA3-256
    // function and by its own.
    let sha3_384 = &CASTS[9];
    let src = read_source(sha3_384.file);
    let entry = entry_body(sha3_384);
    let of_256 = entry.replace("SHA3_384", "SHA3_256");
    let vector_of_256 = entry.replace("::SHA3_384", "::SHA3_256");
    let one_line = collapsed(&production_code(&src));
    assert!(form_faults(&one_line, sha3_384).is_empty());
    for to in [of_256, vector_of_256] {
        assert_ne!(entry, to);
        let copy = changed(&one_line, &entry, &to);
        assert!(!form_faults(&copy, sha3_384).is_empty(), "`{to}` passed");
    }
}

/// The updates of a hash self-test: two, over the two parts of the message
/// at the crate's recorded split.
const SPLIT: &str = "let (head, tail) = msg.split_at_checked(CAST_SPLIT).ok_or(SelfTestFailure)?; \
                     h.update(head); h.update(tail);";

/// Where `files` give the name `CAST_SPLIT` a value: a `const`, `static` or
/// `let` of that name, a parameter, or a `use` that renames to it.
fn split_definitions(files: &[(String, String)]) -> Vec<String> {
    const NAME: &str = "CAST_SPLIT";
    let mut found = Vec::new();
    for (file, src) in files {
        let code = blank_comments_and_literals(src);
        for (at, _) in code.match_indices(NAME) {
            let after = code[at + NAME.len()..].trim_start();
            let typed = after.starts_with(':') && !after.starts_with("::");
            let given = after.starts_with('=') && !after.starts_with("==");
            let renamed = code[..at].trim_end().ends_with(" as");
            if keyword_at(&code, at, NAME) && (typed || given || renamed) {
                found.push(file.clone());
            }
        }
    }
    found
}

/// The split of every hash self-test is one constant of the crate.
#[test]
fn hash_cast_split_has_one_definition() {
    let root = repo_root();
    let files: Vec<(String, String)> = workspace_rs_files()
        .iter()
        .map(|path| path.strip_prefix(&root).expect("a file of the workspace"))
        .filter(|path| path.starts_with("crates/oxicrypt-sha"))
        .map(|path| path.to_string_lossy().into_owned())
        .map(|file| (file.clone(), read_source(&file)))
        .collect();
    assert!(CASTS.iter().all(|c| files.iter().any(|(f, _)| f == c.file)));
    assert_eq!(split_definitions(&files), [SHA_LIB]);

    for to in [
        "const CAST_SPLIT: usize = 64;",
        "use crate::OTHER as CAST_SPLIT;",
    ] {
        let mut copy = files.clone();
        let (_, src) = copy
            .iter_mut()
            .find(|(file, _)| file == SHA384)
            .expect("the file of SHA-384");
        *src = changed(src, "use crate::CAST_SPLIT;", to);
        assert_eq!(split_definitions(&copy).len(), 2, "`{to}` passed");
    }
}

/// Whether the function `name` of `src` feeds its message as [`SPLIT`] does.
fn splits_message(src: &str, name: &str) -> bool {
    body_of(src, name).is_ok_and(|body| body.contains(SPLIT) && calls(&body, "update").len() == 2)
}

/// Each hash self-test feeds its message in two updates, so the bytes on
/// each side of the split pass through the buffer. `cast_shapes` in
/// `oxicrypt-sha` checks where the split lies.
#[test]
fn hash_casts_split_their_message() {
    for cast in &CASTS {
        assert!(
            splits_message(&read_source(cast.file), cast.body),
            "{} {} does not split its message",
            cast.file,
            cast.entry
        );
    }

    let sha256 = &CASTS[2];
    let src = read_source(sha256.file);
    for (from, to) in [
        (
            "    h.update(head);\n    h.update(tail);",
            "    h.update(msg);",
        ),
        (
            "    h.update(tail);",
            "    h.update(tail);\n    h.update(tail);",
        ),
        ("split_at_checked(CAST_SPLIT)", "split_at_checked(64)"),
    ] {
        assert!(
            !splits_message(&changed(&src, from, to), sha256.body),
            "`{to}` for `{from}` passed"
        );
    }
}

// ----- the order of the inventory -----

/// The hash self-tests in the order the module runs them.
const HASH_ORDER: [&str; 11] = [
    "oxicrypt_sha::sha1::self_test",
    "oxicrypt_sha::sha224::self_test",
    "oxicrypt_sha::sha256::self_test",
    "oxicrypt_sha::sha384::self_test",
    "oxicrypt_sha::sha512::self_test",
    "oxicrypt_sha::sha512_t::self_test_224",
    "oxicrypt_sha::sha512_t::self_test_256",
    "oxicrypt_sha::sha3::self_test_224",
    "oxicrypt_sha::sha3::self_test_256",
    "oxicrypt_sha::sha3::self_test_384",
    "oxicrypt_sha::sha3::self_test_512",
];

const SHAKE_ORDER: [&str; 2] = ["oxicrypt_xof::self_test_128", "oxicrypt_xof::self_test_256"];

/// The HMAC self-tests, in the order of the hash functions they use.
const HMAC_ORDER: [&str; 11] = [
    "oxicrypt_hmac::self_test_sha1",
    "oxicrypt_hmac::self_test_sha224",
    "oxicrypt_hmac::self_test_sha256",
    "oxicrypt_hmac::self_test_sha384",
    "oxicrypt_hmac::self_test_sha512",
    "oxicrypt_hmac::self_test_sha512_224",
    "oxicrypt_hmac::self_test_sha512_256",
    "oxicrypt_hmac::self_test_sha3_224",
    "oxicrypt_hmac::self_test_sha3_256",
    "oxicrypt_hmac::self_test_sha3_384",
    "oxicrypt_hmac::self_test_sha3_512",
];

/// The integrity group: the self-tests of the two algorithms the integrity
/// test uses, then that test.
const INTEGRITY_GROUP: [&str; 3] = ["ml_dsa_cast", "sha256_cast", "integrity_self_test"];

/// The text between the brackets of the value of the constant `name`.
pub(super) fn array_of(src: &str, name: &str) -> String {
    let text = production_code(src);
    let value = text
        .find(&format!("const {name}:"))
        .and_then(|at| text[at..].find("= &[").map(|eq| at + eq + 3))
        .unwrap_or_else(|| panic!("no list `{name}`"));
    let end = matching_close(&text, value).expect("a closed list");
    text[value + 1..end].to_string()
}

/// The functions the entries of `KATS` in `src` run.
fn runs(src: &str) -> Vec<String> {
    let list = array_of(src, "KATS");
    let found: Vec<String> = list
        .split("run:")
        .skip(1)
        .map(|rest| {
            rest.chars()
                .take_while(|c| *c != ',' && *c != '}')
                .collect::<String>()
                .trim()
                .to_string()
        })
        .collect();
    assert_eq!(found.len(), list.matches("KatEntry").count());
    found
}

/// The sources the inventory of the algorithm self-tests is read from.
struct Inventory {
    power_up: String,
    sha: String,
    xof: String,
    hmac: String,
}

impl Inventory {
    fn read() -> Self {
        Self {
            power_up: read_source(POWER_UP),
            sha: read_source(SHA_LIB),
            xof: read_source(XOF_LIB),
            hmac: read_source(HMAC_LIB),
        }
    }

    /// The entries in the order they run, each as the path of its function.
    /// The list of a crate outside the family is one entry.
    fn entries(&self) -> Vec<String> {
        array_of(&self.power_up, "ALGORITHM_SELF_TESTS")
            .split(',')
            .map(str::trim)
            .filter(|slice| !slice.is_empty())
            .flat_map(|slice| {
                let (krate, _) = slice.split_once("::").expect("a path");
                let src = match krate {
                    "oxicrypt_sha" => &self.sha,
                    "oxicrypt_xof" => &self.xof,
                    "oxicrypt_hmac" => &self.hmac,
                    _ => return vec![slice.to_string()],
                };
                runs(src)
                    .into_iter()
                    .map(|run| {
                        if run.starts_with("oxicrypt_") {
                            run
                        } else {
                            format!("{krate}::{run}")
                        }
                    })
                    .collect()
            })
            .collect()
    }
}

/// Where the entry `run` belongs: the hash self-tests in their order, then
/// the other entries of their crate, then SHAKE, the other entries of its
/// crate, HMAC, and last every algorithm built on them.
fn rank(run: &str) -> usize {
    let in_order = |order: &[&str]| order.iter().position(|name| *name == run);
    let family = [&HASH_ORDER[..], &SHAKE_ORDER, &HMAC_ORDER];
    let crates = ["oxicrypt_sha::", "oxicrypt_xof::", "oxicrypt_hmac::"];
    let mut first = 0usize;
    for (order, krate) in family.iter().zip(crates) {
        if let Some(at) = in_order(order) {
            return first + at;
        }
        if run.starts_with(krate) {
            return first + order.len();
        }
        first += order.len() + 1;
    }
    first
}

/// What the rule on the order finds wrong in `entries`.
fn order_faults(entries: &[String]) -> Vec<String> {
    let mut faults: Vec<String> = entries
        .windows(2)
        .filter(|pair| rank(&pair[0]) > rank(&pair[1]))
        .map(|pair| format!("{} runs before {}", pair[0], pair[1]))
        .collect();
    for name in HASH_ORDER.iter().chain(&SHAKE_ORDER).chain(&HMAC_ORDER) {
        let found = entries.iter().filter(|run| run == name).count();
        if found != 1 {
            faults.push(format!("{found} entries run {name}"));
        }
    }
    faults
}

/// In the algorithm list the hash self-tests come first, then SHAKE, then
/// HMAC, each in its order, then every algorithm built on them. The
/// integrity group, which runs before the list, holds only its named set.
#[test]
fn hash_casts_precede_their_users() {
    let entries = Inventory::read().entries();
    assert!(entries.len() > HASH_ORDER.len() + SHAKE_ORDER.len() + HMAC_ORDER.len());
    assert_eq!(order_faults(&entries), Vec::<String>::new());

    let integrity = read_source(INTEGRITY_LIB);
    assert_eq!(runs(&integrity), INTEGRITY_GROUP);

    // The HMAC-SHA-256 entry above the SHA-256 entry.
    let mut inventory = Inventory::read();
    inventory.sha = changed(
        &inventory.sha,
        "        run: sha256::self_test,",
        "        run: oxicrypt_hmac::self_test_sha256,\n    },\n    KatEntry {\n        \
         name: \"\",\n        run: sha256::self_test,",
    );
    inventory.hmac = changed(
        &inventory.hmac,
        "    KatEntry {\n        name: \"HMAC-SHA-256 KAT (independent vector, anchor \
         ACVP-Server HMAC-SHA2-256-1.0 tcId 751)\",\n        run: self_test_sha256,\n    },\n",
        "",
    );
    let faults = order_faults(&inventory.entries());
    assert_eq!(
        faults,
        ["oxicrypt_hmac::self_test_sha256 runs before oxicrypt_sha::sha256::self_test"]
    );

    // The DRBG entries above the hash entries.
    let mut inventory = Inventory::read();
    inventory.power_up = changed(&inventory.power_up, "    oxicrypt_drbg::KATS,\n", "");
    inventory.power_up = changed(
        &inventory.power_up,
        "    oxicrypt_sha::KATS,\n",
        "    oxicrypt_drbg::KATS,\n    oxicrypt_sha::KATS,\n",
    );
    assert_eq!(
        order_faults(&inventory.entries()),
        ["oxicrypt_drbg::KATS runs before oxicrypt_sha::sha1::self_test"]
    );

    // An HMAC entry dropped from the list.
    let mut inventory = Inventory::read();
    inventory.power_up = changed(&inventory.power_up, "    oxicrypt_hmac::KATS,\n", "");
    assert_eq!(order_faults(&inventory.entries()).len(), HMAC_ORDER.len());

    // An entry outside the named set in the integrity group.
    let copy = changed(
        &integrity,
        "        run: sha256_cast,\n    },\n",
        "        run: sha256_cast,\n    },\n    KatEntry {\n        name: \"\",\n        \
         run: hmac_cast,\n    },\n",
    );
    assert_ne!(runs(&copy), INTEGRITY_GROUP);
}
