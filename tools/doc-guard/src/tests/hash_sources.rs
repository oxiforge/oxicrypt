//! The sources and rustdoc of the hash functions, the sponge and SHAKE, and
//! the calls other crates make to their hidden forms, against
//! `prd/hash-and-hmac.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::slh_dsa_buffers::{
    Reviewed, blank_comments_and_literals, functions, ident_at, item_after, keyword_at,
    matching_close, plain_buffers, split_top_level, unwiped_fields, without_test_items,
};
use super::{BTreeSet, fs, read_source, repo_root, rustdoc_above, workspace_rs_files};
use pinned::PINNED;

/// The statements of the HMAC crate that hold a key-derived value.
#[path = "../../../../crates/oxicrypt-hmac/tests/pinned/mod.rs"]
pub(super) mod pinned;

const SHA_SRC: &str = "crates/oxicrypt-sha/src";
const XOF_LIB: &str = "crates/oxicrypt-xof/src/lib.rs";
const HMAC_LIB: &str = "crates/oxicrypt-hmac/src/lib.rs";
const MODULE_LIB: &str = "crates/oxicrypt-module/src/lib.rs";
const HASH_DRBG: &str = "crates/oxicrypt-drbg/src/hash.rs";
const INTEGRITY_LIB: &str = "crates/oxicrypt-integrity/src/lib.rs";
const INTEGRITY_VERIFY: &str = "crates/oxicrypt-integrity/src/verify.rs";

/// The state read at the head of a function that calls a token form.
const TOKEN_CALL: &str = "require_self_test_started_token()?;";

// ----- readers -----

/// `text` with each run of white space made one space.
pub(super) fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The code of `src`: comments, literals and test items blanked, every byte
/// offset kept. A statement or a field under a test attribute stays, read as
/// code.
pub(super) fn production_code(src: &str) -> String {
    without_test_items(&statement_attributes_blanked(&blank_comments_and_literals(
        src,
    )))
}

/// `text` with each test attribute that stands on no item blanked.
fn statement_attributes_blanked(text: &str) -> String {
    let mut out = text.to_string();
    for marker in ["#[cfg(test)]", "#[cfg(all(test"] {
        for (at, _) in text.match_indices(marker) {
            let end = matching_close(text, at + 1).map_or(text.len(), |close| close + 1);
            if item_after(text, end).is_none() {
                out.replace_range(at..end, &" ".repeat(end - at));
            }
        }
    }
    out
}

/// The name of the innermost function of `text` around `at`.
pub(super) fn owner(text: &str, at: usize) -> String {
    functions(text)
        .into_iter()
        .filter(|(_, _, start, end)| *start < at && at < *end)
        .min_by_key(|(_, _, start, end)| end - start)
        .map_or_else(|| "<item>".to_string(), |(name, ..)| name)
}

/// The bodies, braces included, of the functions of `text` named `name`.
pub(super) fn bodies<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    functions(text)
        .into_iter()
        .filter(|(n, ..)| n == name)
        .map(|(_, _, start, end)| &text[start..=end])
        .collect()
}

/// Where `name` is called in `text`, as a method, a path or a plain function,
/// with or without generic arguments, its definitions left out.
pub(super) fn calls(text: &str, name: &str) -> Vec<usize> {
    text.match_indices(name)
        .map(|(at, _)| at)
        .filter(|&at| {
            let end = at + name.len();
            let end = if text[end..].starts_with("::<") {
                matching_close(text, end + 2).map_or(end, |close| close + 1)
            } else {
                end
            };
            keyword_at(text, at, name)
                && text[end..].starts_with('(')
                && !text[..at].trim_end().ends_with("fn")
        })
        .collect()
}

/// The SHAKE part of the XOF crate's source: the shared core, the two types
/// and their one-shot functions.
fn shake_region(src: &str) -> String {
    let start = src
        .find("struct ShakeCore<")
        .expect("the XOF crate declares no `ShakeCore`");
    let end = src
        .find("// cSHAKE — SP 800-185 §3")
        .expect("the XOF crate has no cSHAKE section");
    // `plain_buffers` reads test items itself and refuses the attribute on
    // the checkpoint statement.
    statement_attributes_blanked(&src[start..end])
}

/// `src` with `from` replaced by `to`, failing when it is not there: a
/// control over an unchanged copy shows nothing.
pub(super) fn changed(src: &str, from: &str, to: &str) -> String {
    assert!(src.contains(from), "the source no longer holds `{from}`");
    src.replacen(from, to, 1)
}

// ----- the intermediate values of the hash cores -----

/// One file of the hash cores and what the scan expects in it.
struct Core {
    file: &'static str,
    /// Functions whose one local is the zeroized aggregate `Scratch`.
    aggregates: &'static [&'static str],
    /// Functions that work on that aggregate and have no local.
    helpers: &'static [&'static str],
    /// Functions that zeroize the buffer whose block they compressed.
    buffers: &'static [&'static str],
    /// Arrays that hold a digest the function returns by value, for public
    /// input, or compares with a public vector.
    reviewed: &'static [Reviewed],
}

const RETURNED: &str = "The function returns it by value, for public input only.";
const VECTOR: &str = "It is the digest of a public test vector.";

const HASH_CORES: [Core; 10] = [
    Core {
        file: "crates/oxicrypt-sha/src/sha1.rs",
        aggregates: &["compress"],
        helpers: &["five_rounds", "round"],
        buffers: &["compress_buffer"],
        reviewed: &[
            ("finalize_with", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha224.rs",
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha224", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha256.rs",
        aggregates: &["compress256_portable"],
        helpers: &["round"],
        buffers: &["compress_buffer"],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha256", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha384.rs",
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha384", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha512.rs",
        aggregates: &["compress512"],
        helpers: &["round"],
        buffers: &["compress_buffer"],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha512", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha512_t.rs",
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha512_224", "out", RETURNED),
            ("sha512_256", "out", RETURNED),
            ("vector_self_test_224", "digest", VECTOR),
            ("vector_self_test_256", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/sha3.rs",
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[
            ("finalize", "out", RETURNED),
            ("finalize_with", "out", RETURNED),
            ("sha3_224", "out", RETURNED),
            ("sha3_256", "out", RETURNED),
            ("sha3_384", "out", RETURNED),
            ("sha3_512", "out", RETURNED),
            ("vector_self_test", "digest", VECTOR),
        ],
    },
    Core {
        file: "crates/oxicrypt-sha/src/keccak.rs",
        aggregates: &["keccak_f1600"],
        helpers: &[],
        buffers: &[],
        reviewed: &[],
    },
    Core {
        file: XOF_LIB,
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[("shake128", "out", RETURNED), ("shake256", "out", RETURNED)],
    },
    Core {
        file: HMAC_LIB,
        aggregates: &[],
        helpers: &[],
        buffers: &[],
        reviewed: &[("vector_self_test", "out", VECTOR)],
    },
];

/// Calls in these files whose results are not arrays: lengths, borrowed
/// slices, hash objects, the answer of a comparison and the combinators of
/// `Result` and `Option`.
const NON_ARRAY_CALLS: [&str; 9] = [
    "as_chunks",
    "block_empty",
    "ct_eq",
    "len",
    "map_err",
    "ok_or",
    "or_else",
    "split_at",
    "split_at_checked",
];

/// The zeroizing bindings the hash cores hold: one aggregate for each
/// compression function and the permutation, one buffer for each function
/// that compresses a buffered block, and those of [`PINNED`].
const MIN_ZEROIZING: usize = 14;

fn core_sources() -> Vec<(&'static str, String)> {
    HASH_CORES
        .iter()
        .map(|core| {
            let src = read_source(core.file);
            let src = if core.file == XOF_LIB {
                shake_region(&src)
            } else {
                src
            };
            (core.file, src)
        })
        .collect()
}

/// The `let` bindings of `body`.
fn lets(body: &str) -> usize {
    body.match_indices("let ")
        .filter(|(at, _)| keyword_at(body, *at, "let"))
        .count()
}

/// Where the `let` bindings of `body`, the body of `name`, are not
/// `bindings`, each once.
pub(super) fn let_faults(name: &str, body: &str, bindings: &[&str]) -> Vec<String> {
    let body = collapsed(body);
    let mut faults: Vec<String> = bindings
        .iter()
        .filter(|binding| body.matches(**binding).count() != 1)
        .map(|binding| format!("{name} does not hold `{binding}` once"))
        .collect();
    let found = lets(&body);
    if found != bindings.len() {
        faults.push(format!(
            "{name} has {found} `let` bindings, not {}",
            bindings.len()
        ));
    }
    faults
}

/// What the rule on intermediate values finds wrong in `files`.
fn core_faults(files: &[(&str, String)]) -> Vec<String> {
    let mut faults = Vec::new();
    let mut zeroizing = 0usize;
    for core in &HASH_CORES {
        let Some((_, src)) = files.iter().find(|(file, _)| *file == core.file) else {
            faults.push(format!("{} was not read", core.file));
            continue;
        };
        let text = production_code(src);
        let scratch: &[&str] = if core.aggregates.is_empty() {
            &[]
        } else {
            &["Scratch"]
        };
        faults.extend(
            plain_buffers(src, &NON_ARRAY_CALLS, scratch, &[], core.reviewed)
                .into_iter()
                .map(|fault| format!("{}: {fault}", core.file)),
        );

        for name in core.aggregates {
            let found = bodies(&text, name);
            let [body] = found.as_slice() else {
                faults.push(format!(
                    "{}: {} functions named {name}",
                    core.file,
                    found.len()
                ));
                continue;
            };
            let locals = lets(body);
            // The aggregate is the only local, so no working value is a
            // binding of its own; a loop index is bound by its `for`. Its
            // destructor is read with every attribute in place.
            if locals == 1 && body.contains("let mut s = Scratch {") {
                let whole = blank_comments_and_literals(src);
                zeroizing += usize::from(unwiped_fields(&whole, "Scratch").is_empty());
            } else {
                faults.push(format!(
                    "{}: {name} has {locals} `let` bindings, and its aggregate must be the \
                     only one",
                    core.file
                ));
            }
        }
        for name in core.helpers {
            let found = bodies(&text, name);
            let locals: usize = found.iter().map(|body| lets(body)).sum();
            if found.len() != 1 || locals != 0 {
                faults.push(format!(
                    "{}: {} functions named {name} with {locals} `let` bindings, not one with \
                     none",
                    core.file,
                    found.len()
                ));
            }
        }
        for name in core.buffers {
            let wiped = bodies(&text, name)
                .iter()
                .all(|body| body.contains("oxicrypt_zeroize::zeroize(&mut self.buffer);"));
            if wiped && !bodies(&text, name).is_empty() {
                zeroizing += 1;
            } else {
                faults.push(format!(
                    "{}: {name} does not zeroize the block it compressed",
                    core.file
                ));
            }
        }
        if core.file == HMAC_LIB {
            for row in &PINNED {
                let found = bodies(&text, row.function);
                let [body] = found.as_slice() else {
                    faults.push(format!("{} functions named {}", found.len(), row.function));
                    continue;
                };
                zeroizing += row
                    .lets
                    .iter()
                    .filter(|held| held.contains(" = Zeroizing::new(") && body.contains(**held))
                    .count();
                faults.extend(let_faults(row.function, body, row.lets));
            }
        }
    }
    if zeroizing < MIN_ZEROIZING {
        faults.push(format!(
            "{zeroizing} zeroizing bindings in the hash cores, fewer than {MIN_ZEROIZING}"
        ));
    }
    faults
}

/// `files` with one replacement made in `file`.
fn with_change(
    files: &[(&'static str, String)],
    file: &str,
    from: &str,
    to: &str,
) -> Vec<(&'static str, String)> {
    files
        .iter()
        .map(|(name, src)| {
            let src = if *name == file {
                changed(src, from, to)
            } else {
                src.clone()
            };
            (*name, src)
        })
        .collect()
}

/// No named intermediate of a hash core is a plain local. This is a check of
/// the source text: it does not show that a register or a stack slot the
/// compiler made holds no copy.
#[test]
fn hash_cores_have_no_plain_intermediate_buffers() {
    let files = core_sources();
    let faults = core_faults(&files);
    assert!(
        faults.is_empty(),
        "plain intermediates in the hash cores:\n  {}",
        faults.join("\n  ")
    );

    let sha1 = "crates/oxicrypt-sha/src/sha1.rs";
    let sha256 = "crates/oxicrypt-sha/src/sha256.rs";
    let sha512 = "crates/oxicrypt-sha/src/sha512.rs";
    let keccak = "crates/oxicrypt-sha/src/keccak.rs";
    let aggregate = "let mut s = Scratch {";
    for (file, from, to) in [
        (
            sha1,
            aggregate,
            "let w = [0u32; 80];\n    let mut s = Scratch {",
        ),
        (
            sha256,
            aggregate,
            "let mut a = state[0];\n    let mut s = Scratch {",
        ),
        (
            sha512,
            aggregate,
            "let mut a: u64 = 0;\n    let mut s = Scratch {",
        ),
        (
            sha1,
            "    s.v[b] = s.v[b].rotate_left(30);",
            "    let t = s.v[b];\n    s.v[b] = t.rotate_left(30);",
        ),
        (
            sha1,
            "    round(s, i, [0, 1, 2, 3, 4], f, k);",
            "    let v = s.v;\n    round(s, i, [0, 1, 2, 3, 4], f, k);",
        ),
        (
            sha256,
            "    s.v[d] = s.v[d].wrapping_add(s.v[h]);",
            "    let t1 = s.v[h];\n    s.v[d] = s.v[d].wrapping_add(t1);",
        ),
        (
            sha512,
            "    s.v[d] = s.v[d].wrapping_add(s.v[h]);",
            "    let t1 = s.v[h];\n    s.v[d] = s.v[d].wrapping_add(t1);",
        ),
        (keccak, "oxicrypt_zeroize::zeroize_u64(&mut self.b);", ""),
        (
            keccak,
            "oxicrypt_zeroize::zeroize_u64(&mut self.b);",
            "#[cfg(any(test, feature = \"fault-injection\"))]\n        \
             oxicrypt_zeroize::zeroize_u64(&mut self.b);",
        ),
        (
            sha256,
            "oxicrypt_zeroize::zeroize_u32(&mut self.w);",
            "#[cfg(debug_assertions)]\n        {\n            \
             oxicrypt_zeroize::zeroize_u32(&mut self.w);\n        }",
        ),
        (
            sha512,
            "impl Drop for Scratch {",
            "#[cfg(debug_assertions)]\nimpl Drop for Scratch {",
        ),
        (sha1, "oxicrypt_zeroize::zeroize(&mut self.buffer);", ""),
        (
            XOF_LIB,
            "let mut out = [0u8; OUT_LEN];",
            "let mut out = [0u8; OUT_LEN];\n    let block = [0u8; 168];",
        ),
        (
            HMAC_LIB,
            "let mut k0 = Zeroizing::new([0u8; B]);",
            "let mut k0 = [0u8; B];",
        ),
        (
            HMAC_LIB,
            "let mut inner_digest = Zeroizing::new([0u8; L]);",
            "let mut inner_digest = [0u8; L];",
        ),
        (
            HMAC_LIB,
            "refuse(why))?;\n        let mut computed = Zeroizing::new(ComputedMac([0u8; L]));",
            "refuse(why))?;\n        let mut computed = ComputedMac([0u8; L]);",
        ),
        (
            HMAC_LIB,
            "let mut inner_key = Zeroizing::new([0u8; B]);",
            "let first = k0[0];\n        let mut inner_key = Zeroizing::new([0u8; B]);",
        ),
    ] {
        let faults = core_faults(&with_change(&files, file, from, to));
        assert!(!faults.is_empty(), "{file} passed with `{to}`");
    }
    for cut in 0..files.len() {
        assert!(!core_faults(&files[..cut]).is_empty(), "{cut} files passed");
    }
}

/// The bindings of the two TLS 1.2 functions that derive into a buffer of
/// their own.
const TLS12_BUFFERS: [(&str, &[&str]); 2] = [
    (
        "tls12_extended_master_secret_checked",
        &["let mut master_secret = Zeroizing::new([0u8; MASTER_SECRET_LEN]);"],
    ),
    (
        "tls12_key_expansion_checked",
        &[
            "let mut key_block = Zeroizing::new([0u8; KEY_BLOCK_MAX_LEN]);",
            "let Some(staged) = key_block.get_mut(..key_block_out.len()) else {",
        ],
    ),
];

fn tls12_buffer_faults(src: &str) -> Vec<String> {
    let text = production_code(src);
    let mut faults = Vec::new();
    for (name, bindings) in TLS12_BUFFERS {
        match bodies(&text, name).as_slice() {
            [body] => faults.extend(let_faults(name, body, bindings)),
            found => faults.push(format!("{} functions named {name}", found.len())),
        }
    }
    faults
}

/// The two TLS 1.2 functions declare the buffer they derive into as
/// `Zeroizing`, and have no `let` but those of [`TLS12_BUFFERS`]. What they
/// do with the buffer is not read.
#[test]
fn tls12_buffers_are_declared_zeroizing() {
    let src = read_source("crates/oxicrypt-tls-kdf/src/lib.rs");
    assert_eq!(tls12_buffer_faults(&src), Vec::<String>::new());
    for (from, to) in [
        (
            "Zeroizing::new([0u8; KEY_BLOCK_MAX_LEN]);",
            "[0u8; KEY_BLOCK_MAX_LEN];",
        ),
        (
            "master_secret_out.copy_from_slice(&*master_secret);",
            "let copy = *master_secret;\n            master_secret_out.copy_from_slice(&copy);",
        ),
    ] {
        assert!(!tls12_buffer_faults(&changed(&src, from, to)).is_empty());
    }
}

// ----- the callers of the token forms -----

/// The hidden forms whose output calls make no release check: those of the
/// hash, HMAC and XOF crates, and the two of `oxicrypt-kdf` that carry an
/// HMAC form to the key derivation functions.
const TOKEN_FORMS: [&str; 7] = [
    "finalize_with",
    "finalize_into_with",
    "finalize_in_place",
    "squeeze_with",
    "squeeze_4",
    "prf_finalize",
    "hkdf_expand_internal",
];

/// The crates that define the forms, and the tests of the one that carries
/// an HMAC form on, which call its hidden function to test it.
const FORM_CRATES: [&str; 4] = [
    "crates/oxicrypt-sha/",
    "crates/oxicrypt-hmac/",
    "crates/oxicrypt-xof/",
    "crates/oxicrypt-kdf/tests/",
];

/// A function outside [`FORM_CRATES`] which calls a token form.
struct Caller {
    file: &'static str,
    function: &'static str,
    form: &'static str,
    calls: usize,
    /// The functions that read the module state after the calls and before
    /// they return an output made from them, each with its file and its read.
    checked_in: &'static [(&'static str, &'static str)],
    /// Why the calls may stand without a later read, for the services
    /// `checked_in` does not name.
    exception: &'static str,
}

const ML_KEM: &str = "crates/oxicrypt-ml-kem/src/ml_kem_impl.rs";
const ML_DSA: &str = "crates/oxicrypt-ml-dsa/src/ml_dsa_impl.rs";
const SLH_DSA: &str = "crates/oxicrypt-slh-dsa/src/slh_dsa_impl.rs";

const HMAC_DRBG: &str = "crates/oxicrypt-drbg/src/hmac.rs";
const SEED: &str = "crates/oxicrypt-drbg/src/seed.rs";
const KDF: &str = "crates/oxicrypt-kdf/src/lib.rs";
const TLS_KDF: &str = "crates/oxicrypt-tls-kdf/src/lib.rs";
const RSA_VERIFY: &str = "crates/oxicrypt-rsa/src/verify.rs";
/// The C functions of the family, and the copy to the caller they end with.
const FFI_HASH: &str = "crates/oxicrypt-ffi/src/hash.rs";
const FFI_WRITE_OUT: &str = "crates/oxicrypt-ffi/src/rbg.rs";

/// The reads an entry of `checked_in` makes, with the text around the name
/// that returns the refusal: the release check of a service, that of
/// Hash_DRBG's digests, which also run during the self-tests, the checks
/// a service passes to a body it shares with the self-tests, and the C
/// interface's copy to the caller, as the value of the function.
const RELEASE_CHECKS: [(&str, &str, &str); 5] = [
    ("", RELEASE_CHECK, "()?;"),
    ("", "recheck_state", "()?;"),
    ("", "output", "()?;"),
    (".and_then(|()| ", "output_check", "()"),
    ("unsafe { ", "write_out", "(out, digest) }\n}"),
];
const RELEASE_CHECK: &str = "require_operational_for_output";

/// The function of `oxicrypt-kdf` that runs the derivation it is passed and
/// then the check it is passed, and the body that does.
const DERIVE_THEN_CHECK: (&str, &str) = (
    "derive_then_check",
    "{ zeroize_on_error(out, |out| { fill(out)?; output_check()?; Ok(()) }) }",
);

const ML_DSA_MATRIX: &str = "`sign` and `verify` also expand the matrix, and read no state after \
                             it.";
const SLH_DSA_TREE: &str = "`sign` also calls it, and reads no state after it; so does `verify` \
                            for all but `prf`.";

/// The TLS 1.2 bodies that reach `tls12_prf_internal`.
const TLS12_BODIES: &[(&str, &str)] = &[
    (TLS_KDF, "tls12_extended_master_secret_checked"),
    (TLS_KDF, "tls12_key_expansion_checked"),
];

/// A function of `oxicrypt-kdf` or `oxicrypt-tls-kdf` which calls `form`.
const fn derivation(
    file: &'static str,
    function: &'static str,
    form: &'static str,
    calls: usize,
    checked_in: &'static [(&'static str, &'static str)],
) -> Caller {
    Caller {
        file,
        function,
        form,
        calls,
        checked_in,
        exception: "",
    }
}

const CALLERS: [Caller; 29] = [
    Caller {
        file: RSA_VERIFY,
        function: "digest",
        form: "finalize_into_with",
        calls: 3,
        checked_in: &[(RSA_VERIFY, "verify")],
        exception: "",
    },
    Caller {
        file: FFI_HASH,
        function: "digest_in_place",
        form: "finalize_in_place",
        calls: 1,
        checked_in: &[(FFI_HASH, "finalize")],
        exception: "",
    },
    Caller {
        file: KDF,
        function: "prf_finalize",
        form: "finalize_into_with",
        calls: 1,
        checked_in: &[],
        exception: "The form of the PRF trait; its callers are listed under its own name.",
    },
    derivation(
        KDF,
        "extract_checked",
        "prf_finalize",
        1,
        &[(KDF, "extract_checked")],
    ),
    // HKDF, the three modes of SP 800-108 without a counter parameter, and
    // PBKDF2.
    derivation(
        KDF,
        "derive_checked",
        "prf_finalize",
        7,
        &[(KDF, "derive_checked")],
    ),
    derivation(
        KDF,
        "derive_with_counter_checked",
        "prf_finalize",
        3,
        &[(KDF, "derive_with_counter_checked")],
    ),
    Caller {
        file: KDF,
        function: "hkdf_expand_internal",
        form: "prf_finalize",
        calls: 1,
        checked_in: &[],
        exception: "A hidden form; its callers are listed under its own name.",
    },
    derivation(
        KDF,
        "derive_checked",
        "hkdf_expand_internal",
        1,
        &[(KDF, "derive_checked")],
    ),
    derivation(
        KDF,
        "expand_checked",
        "hkdf_expand_internal",
        1,
        &[(KDF, "expand_checked")],
    ),
    derivation(
        TLS_KDF,
        "tls12_prf_internal",
        "prf_finalize",
        3,
        TLS12_BODIES,
    ),
    derivation(
        TLS_KDF,
        "tls13_hkdf_expand_label_no_zeroize",
        "hkdf_expand_internal",
        1,
        &[(TLS_KDF, "tls13_hkdf_expand_label_checked")],
    ),
    // `update`, which `instantiate` and `reseed` call, returns nothing made
    // from the MACs: they stay in the DRBG's state.
    Caller {
        file: HMAC_DRBG,
        function: "mac",
        form: "finalize_into_with",
        calls: 3,
        checked_in: &[(HMAC_DRBG, "generate_unwiped")],
        exception: "",
    },
    Caller {
        file: "crates/oxicrypt-ml-kem/src/sample.rs",
        function: "sample_ntt",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(ML_KEM, "encapsulate"), (ML_KEM, "expand_checked")],
        exception: "`decapsulate` also samples the matrix, and reads no state after it.",
    },
    Caller {
        file: ML_DSA,
        function: "rej_ntt_poly",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(ML_DSA, "expand_checked")],
        exception: ML_DSA_MATRIX,
    },
    Caller {
        file: ML_DSA,
        function: "fill_cells_accel",
        form: "squeeze_4",
        calls: 1,
        checked_in: &[(ML_DSA, "expand_checked")],
        exception: ML_DSA_MATRIX,
    },
    Caller {
        file: ML_DSA,
        function: "rej_bounded_poly",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(ML_DSA, "expand_checked")],
        exception: "",
    },
    Caller {
        file: SLH_DSA,
        function: "f",
        form: "finalize_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "f",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "h",
        form: "finalize_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "h",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "t",
        form: "finalize_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "t",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "prf",
        form: "finalize_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: SLH_DSA,
        function: "prf",
        form: "squeeze_with",
        calls: 1,
        checked_in: &[(SLH_DSA, "keygen_checked")],
        exception: SLH_DSA_TREE,
    },
    Caller {
        file: HASH_DRBG,
        function: "digest_parts",
        form: "finalize_into_with",
        calls: 3,
        checked_in: &[(HASH_DRBG, "digest_parts")],
        exception: "",
    },
    Caller {
        file: INTEGRITY_LIB,
        function: "key_fingerprint",
        form: "finalize_into_with",
        calls: 1,
        checked_in: &[],
        exception: "The digest of a public key; the integrity test compares it with the slot's.",
    },
    Caller {
        file: "crates/oxicrypt-entropy/src/jitter.rs",
        function: "workload",
        form: "finalize_with",
        calls: 1,
        checked_in: &[],
        exception: "The digest steers the timed workload and is no output.",
    },
    Caller {
        file: "acvp-harness/src/handlers/large_data.rs",
        function: "finalize",
        form: "finalize_into_with",
        calls: 1,
        checked_in: &[],
        exception: "The test harness is no service of the module.",
    },
    Caller {
        file: "benches/benches/hash.rs",
        function: "bench_sha1",
        form: "finalize_with",
        calls: 1,
        checked_in: &[],
        exception: "A benchmark is no service of the module.",
    },
];

/// The integration test that drives the four-way sponge for its counters. It
/// is no service, and its output is compared with a published one.
fn is_dispatch_test(file: &str) -> bool {
    file == "crates/oxicrypt-ffi/tests/dispatch_follows_the_setting_and_the_tested_state.rs"
}

/// Each call of a token form in `files`, as file, function and form, and each
/// use of `Sponge`, whose `squeeze` reads no module state either.
fn token_form_calls(files: &[(String, String)]) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    for (file, src) in files {
        if FORM_CRATES.iter().any(|dir| file.starts_with(dir)) || is_dispatch_test(file) {
            continue;
        }
        let text = production_code(src);
        for form in TOKEN_FORMS {
            for at in calls(&text, form) {
                out.push((file.clone(), owner(&text, at), form));
            }
        }
        for (at, _) in text.match_indices("Sponge") {
            if keyword_at(&text, at, "Sponge") {
                out.push((file.clone(), owner(&text, at), "Sponge"));
            }
        }
    }
    out
}

/// Each token form that `files` name without calling it, such as
/// `let f = Sha256::finalize_into_with;`, whose later call no scan sees.
fn uncalled_token_forms(files: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (file, src) in files {
        if FORM_CRATES.iter().any(|dir| file.starts_with(dir)) {
            continue;
        }
        let text = production_code(src);
        for form in TOKEN_FORMS {
            let called = calls(&text, form);
            for (at, _) in text.match_indices(form) {
                let defined = text[..at].trim_end().ends_with("fn");
                if keyword_at(&text, at, form) && !defined && !called.contains(&at) {
                    out.push(format!(
                        "{file}: {} names {form} without calling it",
                        owner(&text, at)
                    ));
                }
            }
        }
    }
    out
}

/// The functions of the crate `file` is in through which a call reaches
/// `function`, itself included.
fn reaching(files: &[(String, String)], file: &str, function: &str) -> BTreeSet<String> {
    let dir = file.split_once("/src/").map_or(file, |(dir, _)| dir);
    let mut of_crate: Vec<(String, String)> = Vec::new();
    for (_, src) in files
        .iter()
        .filter(|(name, _)| name.starts_with(&format!("{dir}/src/")))
    {
        let text = production_code(src);
        // A function a macro names (`fn $name`) reads as one without a name.
        for (name, _, start, end) in functions(&text) {
            if !name.is_empty() {
                of_crate.push((name, text[start..=end].to_string()));
            }
        }
    }
    let mut reached = BTreeSet::from([function.to_string()]);
    loop {
        let more: Vec<String> = of_crate
            .iter()
            .filter(|(name, body)| {
                !reached.contains(name) && reached.iter().any(|to| !calls(body, to).is_empty())
            })
            .map(|(name, _)| name.clone())
            .collect();
        if more.is_empty() {
            return reached;
        }
        reached.extend(more);
    }
}

/// Whether `body` reads the module state after its last call of any of
/// `computations`, and returns the refusal. A call of [`DERIVE_THEN_CHECK`]
/// that is given the check reads it at its end.
fn checks_after(body: &str, computations: &BTreeSet<String>) -> bool {
    let computed = computations.iter().flat_map(|name| calls(body, name)).max();
    let checks = RELEASE_CHECKS.iter().flat_map(|(before, check, after)| {
        calls(body, check).into_iter().filter(move |at| {
            body[..*at].ends_with(before) && body[at + check.len()..].starts_with(after)
        })
    });
    let (runner, _) = DERIVE_THEN_CHECK;
    let runs = calls(body, runner).into_iter().filter_map(|at| {
        let open = at + runner.len();
        body[open..]
            .starts_with("(output_check, ")
            .then(|| matching_close(body, open))
            .flatten()
    });
    computed.is_some() && checks.chain(runs).max() > computed
}

/// What the list of callers finds wrong in `files`.
fn caller_faults(files: &[(String, String)]) -> Vec<String> {
    let found = token_form_calls(files);
    let mut faults = uncalled_token_forms(files);
    let (runner, runs) = DERIVE_THEN_CHECK;
    let checked_run = files.iter().any(|(file, src)| {
        let text = production_code(src);
        let found = bodies(&text, runner);
        file == KDF && found.len() == 1 && collapsed(found[0]) == runs
    });
    if !checked_run {
        faults.push(format!("{KDF}: {runner} is not `{runs}`"));
    }
    for (file, function, form) in &found {
        let listed = CALLERS
            .iter()
            .any(|c| c.file == file && c.function == function && c.form == *form);
        if !listed {
            faults.push(format!("{file}: {function} calls {form} and is not listed"));
        }
    }
    for caller in &CALLERS {
        let count = found
            .iter()
            .filter(|(file, function, form)| {
                caller.file == file && caller.function == function && caller.form == *form
            })
            .count();
        if count != caller.calls {
            faults.push(format!(
                "{}: {} calls {} {count} times, listed as {}",
                caller.file, caller.function, caller.form, caller.calls
            ));
        }
        if caller.checked_in.is_empty() && caller.exception.is_empty() {
            faults.push(format!(
                "{}: {} has neither a check nor an exception",
                caller.file, caller.function
            ));
        }
        for (file, function) in caller.checked_in {
            let computations = if (*file, *function) == (caller.file, caller.function) {
                BTreeSet::from([caller.form.to_string()])
            } else {
                reaching(files, caller.file, caller.function)
            };
            let src = files.iter().find(|(name, _)| name == file);
            let checked = src.is_some_and(|(_, src)| {
                let text = production_code(src);
                // Several types may have a function of this name; those that
                // reach no call of the form need no check.
                let computing: Vec<&str> = bodies(&text, function)
                    .into_iter()
                    .filter(|body| computations.iter().any(|c| !calls(body, c).is_empty()))
                    .collect();
                !computing.is_empty()
                    && computing
                        .iter()
                        .all(|body| checks_after(body, &computations))
            });
            if !checked {
                faults.push(format!(
                    "{file}: {function} does not read the module state after its last call that \
                     reaches {}",
                    caller.function
                ));
            }
        }
    }
    faults
}

/// Every Rust source of the workspace, as its path from the root and its
/// text.
pub(super) fn workspace_sources() -> Vec<(String, String)> {
    let root = repo_root();
    workspace_rs_files()
        .iter()
        .map(|path| {
            let rel = path.strip_prefix(&root).expect("a file of the workspace");
            (
                rel.to_string_lossy().into_owned(),
                fs::read_to_string(path).expect("a readable source"),
            )
        })
        .collect()
}

/// Every call of a form that reads no module state is listed with the state
/// read that follows it in its service or with the reason it has none. Not
/// read are test items, the paths of [`FORM_CRATES`] and the file of
/// [`is_dispatch_test`].
#[test]
fn token_form_callers_are_listed() {
    let mut files = workspace_sources();
    let faults = caller_faults(&files);
    assert!(
        faults.is_empty(),
        "the callers of the token forms are not as listed:\n  {}",
        faults.join("\n  ")
    );

    let squeezes = |form| -> usize {
        CALLERS
            .iter()
            .filter(|c| c.form == form)
            .map(|c| c.calls)
            .sum()
    };
    assert_eq!((squeezes("squeeze_with"), squeezes("squeeze_4")), (7, 1));

    for planted in [
        "fn planted() { x.squeeze_with(&started, &mut out); }",
        "fn planted() { let mut s = Sponge::<136>::new_with(&started); }",
        "fn planted() { let f = Sha256::finalize_into_with; }",
    ] {
        files.push(("crates/planted/src/lib.rs".to_string(), planted.to_string()));
        assert_eq!(caller_faults(&files).len(), 1, "{planted}");
        files.pop();
    }

    let mut with_file = |file: &str, change: &dyn Fn(&str) -> String| {
        let at = files
            .iter()
            .position(|(name, _)| name == file)
            .expect("a source of the workspace");
        let source = files[at].1.clone();
        files[at].1 = change(&source);
        let faults = caller_faults(&files);
        files[at].1 = source;
        faults
    };
    let faults = with_file(ML_KEM, &|src| {
        src.replace(RELEASE_CHECK, "require_operational")
    });
    assert_eq!(faults.len(), 2, "{faults:?}");

    // The check of `encapsulate` at the head of the function.
    let faults = with_file(ML_KEM, &|src| {
        let check = "oxicrypt_module::require_operational_for_output()?;\n            ";
        let release = "Ok((k.bytes, ct))";
        let head = "-> Result<([u8; SHARED_SECRET_LEN], [u8; CT_LEN]), Error> {\n            \
                    oxicrypt_module::require_operational()?;";
        let cut = changed(src, &format!("{check}{release}"), release);
        let (before, first) = head.split_once("oxicrypt").expect("the first statement");
        changed(&cut, head, &format!("{before}{check}oxicrypt{first}"))
    });
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(faults[0].contains("encapsulate"), "{faults:?}");

    // The check of Hash_DRBG's digest before its last computation.
    let faults = with_file(HASH_DRBG, &|src| {
        let (finalize, check) = (
            "ctx.finalize_into_with(&started, &mut digest.0)?;",
            "recheck_state()?;",
        );
        changed(
            src,
            &format!("{finalize}\n        {check}"),
            &format!("{check}\n        {finalize}"),
        )
    });
    assert_eq!(faults.len(), 1, "{faults:?}");

    // HMAC_DRBG's check, and each check of the key derivation functions.
    for (file, from, to) in [
        (HMAC_DRBG, "        output()?;\n", ""),
        (
            KDF,
            "        fill(out)?;\n        output_check()?;\n",
            "        output_check()?;\n        fill(out)?;\n",
        ),
        (
            KDF,
            "derive_then_check(output_check, prk_out, |prk_out| {",
            "zeroize_on_error(prk_out, |prk_out| {",
        ),
        (
            TLS_KDF,
            "    .and_then(|()| output_check())\n",
            "    .and_then(|()| Ok(()))\n",
        ),
        (
            TLS_KDF,
            "        .and_then(|()| output_check().map_err(KdfError::Module));",
            "        .and_then(|()| Ok(()));",
        ),
        (
            FFI_HASH,
            "unsafe { write_out(out, digest) }",
            "unsafe { copy_out(out, digest) }",
        ),
        (
            FFI_HASH,
            "unsafe { write_out(out, digest) }",
            "let _ = unsafe { write_out(out, digest) };\n    Ok(())",
        ),
    ] {
        let faults = with_file(file, &|src| changed(src, from, to));
        assert_eq!(faults.len(), 1, "`{to}` for `{from}`: {faults:?}");
    }
}

/// `write_out`, which copies an output to the caller's buffer, reads the
/// module state before it writes.
#[test]
fn c_output_copy_reads_the_state_first() {
    let text = production_code(&read_source(FFI_WRITE_OUT));
    let found = bodies(&text, "write_out");
    assert_eq!(found.len(), 1);
    let read = format!("oxicrypt_module::{RELEASE_CHECK}().map_err(R::from)?;");
    let (before, after) = found[0].split_once(&read).expect("the state read");
    let copy = "copy_nonoverlapping(";
    assert_eq!((before.contains(copy), after.contains(copy)), (false, true));
}

/// The inner digest of ParallelHash and the block it is made from are
/// zeroized once absorbed.
#[test]
fn parallelhash_block_is_zeroized() {
    let src = read_source(XOF_LIB);
    let zeroized = |src: &str| {
        let text = production_code(src);
        let found = bodies(&text, "flush_block");
        found.len() == 1
            && lets(found[0]) == 3
            && found[0].contains("let mut h = oxicrypt_zeroize::Zeroizing::new([0u8; 64]);")
            && found[0]
                .trim_end_matches([' ', '\n', '}'])
                .ends_with("self.wipe_buffer();")
    };
    assert!(zeroized(&src));
    for (from, to) in [
        (
            "let mut h = oxicrypt_zeroize::Zeroizing::new([0u8; 64]);",
            "let mut h = [0u8; 64];",
        ),
        (
            "self.block_count += 1;\n        self.wipe_buffer();",
            "self.block_count += 1;\n        self.buf_pos = 0;",
        ),
    ] {
        assert!(!zeroized(&changed(&src, from, to)), "passed with `{to}`");
    }
}

// ----- digests into zeroized storage -----

/// The wrappers that zeroize their contents on drop.
const ZEROIZING: [&str; 4] = [
    "Wiped(",
    "Wiped::<",
    "Zeroizing::new(",
    "oxicrypt_zeroize::Zeroizing::new(",
];

/// The by-value forms and the public into form, which the files of
/// `REVIEWED_CALLERS` and the integrity test may not call.
const BARRED_FORMS: [&str; 3] = ["finalize", "finalize_with", "finalize_into"];

/// The one-shot digest functions that return the digest by value. `sha1` has
/// the same return type and always refuses.
const ONE_SHOTS: [(&str, &str); 10] = [
    ("sha224", "sha224"),
    ("sha256", "sha256"),
    ("sha384", "sha384"),
    ("sha512", "sha512"),
    ("sha512_t", "sha512_224"),
    ("sha512_t", "sha512_256"),
    ("sha3", "sha3_224"),
    ("sha3", "sha3_256"),
    ("sha3", "sha3_384"),
    ("sha3", "sha3_512"),
];

/// The into forms a caller uses: the token form, whose first argument is the
/// token, and the form of the PRF trait of `oxicrypt-kdf`, which takes the
/// token itself.
const INTO_FORMS: [&str; 2] = ["finalize_into_with", "prf_finalize"];

/// What is wrong with the digest and MAC calls of `src`: a barred form or a
/// by-value one-shot function, a token form without its own token at the
/// head of its function, or an output that is not zeroizing. `sites` is the
/// number of calls it holds of each of [`INTO_FORMS`].
fn digest_site_faults(src: &str, sites: [usize; 2]) -> Vec<String> {
    let text = production_code(src);
    let mut faults = Vec::new();
    let one_shots = ONE_SHOTS.iter().map(|(_, name)| *name);
    for name in BARRED_FORMS.into_iter().chain(one_shots) {
        for at in calls(&text, name) {
            faults.push(format!("{} calls {name}", owner(&text, at)));
        }
    }

    for (form, count) in INTO_FORMS.into_iter().zip(sites) {
        let found = calls(&text, form);
        if found.len() != count {
            faults.push(format!("{} calls of {form}, not {count}", found.len()));
        }
        for at in found {
            faults.extend(into_site_faults(&text, form, at));
        }
    }
    faults
}

/// What is wrong with the call of `form`, one of [`INTO_FORMS`], at `at`.
fn into_site_faults(text: &str, form: &str, at: usize) -> Vec<String> {
    let mut faults = Vec::new();
    let function = owner(text, at);
    let (start, end) = functions(text)
        .into_iter()
        .filter(|(_, _, start, end)| *start < at && at < *end)
        .min_by_key(|(_, _, start, end)| end - start)
        .map_or((at, at), |(_, _, start, end)| (start + 1, end));
    let signature = &text[text[..start].rfind("fn ").unwrap_or(start)..start];
    let takes_token = form == "finalize_into_with";
    let first = text[start..end]
        .split_inclusive(';')
        .next()
        .unwrap_or("")
        .trim();
    if takes_token && !(first.starts_with("let started = ") && first.ends_with(TOKEN_CALL)) {
        faults.push(format!("{function} does not take its token first"));
    }

    let open = at + form.len();
    let close = matching_close(text, open).unwrap_or(open);
    let args = split_top_level(&text[open + 1..close]);
    let output = match args.as_slice() {
        [token, output] if takes_token && token.trim() == "&started" => output.trim(),
        [output] if !takes_token => output.trim(),
        _ => "",
    };
    // The PRF trait's form hands on the storage of its caller, whose own
    // binding is read at its call.
    if function == "prf_finalize" && output == "out" && signature.contains("out: &mut [u8; ") {
        return faults;
    }
    let output = output.strip_prefix("&mut ").unwrap_or("");
    let binding = format!("let mut {} = ", ident_at(output, 0));
    let zeroizing = text[start..at]
        .rfind(&binding)
        .map(|decl| &text[start + decl + binding.len()..])
        .is_some_and(|init| ZEROIZING.iter().any(|z| init.starts_with(z)));
    if !zeroizing {
        faults.push(format!(
            "{function} writes its digest to `{output}`, which is not zeroizing"
        ));
    }
    faults
}

/// The binding that holds the conditioned block of the seed source, which
/// the entropy crate returns by value.
const SEED_BLOCK: &str =
    "let block = oxicrypt_zeroize::Zeroizing::new(block.map_err(|_| entropy_failure())?);";

/// The reviewed callers and the calls of each of [`INTO_FORMS`] they hold.
const REVIEWED_CALLERS: [(&str, [usize; 2]); 6] = [
    (HASH_DRBG, [3, 0]),
    (HMAC_DRBG, [3, 0]),
    (SEED, [0, 0]),
    (KDF, [1, 12]),
    ("crates/oxicrypt-kdf/src/pbkdf2_cast_vector.rs", [0, 0]),
    (TLS_KDF, [0, 3]),
];

/// The DRBGs and the key derivation functions receive each digest and MAC in
/// zeroized storage, through the forms that run during the power-up
/// self-tests.
#[test]
fn reviewed_callers_use_into_forms() {
    for (file, sites) in REVIEWED_CALLERS {
        let faults = digest_site_faults(&read_source(file), sites);
        assert_eq!(faults, Vec::<String>::new(), "{file}");
    }
    let root = repo_root();
    for path in workspace_rs_files() {
        let file = path.strip_prefix(&root).expect("a file of the workspace");
        if ["crates/oxicrypt-kdf/src", "crates/oxicrypt-tls-kdf/src"]
            .iter()
            .any(|dir| file.starts_with(dir))
        {
            assert!(
                REVIEWED_CALLERS
                    .iter()
                    .any(|(read, _)| file == std::path::Path::new(read)),
                "{} is not read",
                file.display()
            );
        }
    }
    let seed = read_source(SEED);
    let drawn = calls(&production_code(&seed), "conditioned_block").len();
    assert_eq!((drawn, seed.matches(SEED_BLOCK).count()), (1, 1));

    let hash_call = "ctx.finalize_into_with(&started, &mut digest.0)?;";
    let mac_call = "h.finalize_into_with(&started, &mut tag.bytes)?;";
    let token = "let started = require_self_test_started_token()?;";
    let kdf_call = "mac.prf_finalize(&mut block)?;";
    let tls_call = "mac.prf_finalize(&mut a)?;";
    for (file, from, to) in [
        (
            HASH_DRBG,
            hash_call,
            "digest.0 = ctx.finalize_with(&started);",
        ),
        (HASH_DRBG, hash_call, "ctx.finalize_into(&mut digest.0)?;"),
        (
            HASH_DRBG,
            hash_call,
            "digest.0 = oxicrypt_sha::sha256(parts[0])?;",
        ),
        (
            HASH_DRBG,
            "let mut digest = Wiped([0; 32]);",
            "let mut digest = [0; 32];",
        ),
        (HASH_DRBG, token, ""),
        (
            HMAC_DRBG,
            mac_call,
            "tag.bytes = h.finalize_with(&started);",
        ),
        (HMAC_DRBG, mac_call, "h.finalize_into(&mut tag.bytes)?;"),
        (
            HMAC_DRBG,
            "let mut tag = Wiped::<32>::new(WipedBuffer::HmacTag);",
            "let mut tag = Plain { bytes: [0; 32] };",
        ),
        (HMAC_DRBG, token, ""),
        (KDF, kdf_call, "mac.finalize_into(&mut block)?;"),
        (
            KDF,
            kdf_call,
            "let mut block = [0u8; L];\n                mac.prf_finalize(&mut block)?;",
        ),
        (KDF, token, ""),
        (KDF, "self.finalize_into_with(&started, out)", "Ok(())"),
        (
            TLS_KDF,
            tls_call,
            "let mut a = [0u8; L];\n    mac.prf_finalize(&mut a)?;",
        ),
        (TLS_KDF, tls_call, ""),
    ] {
        let (_, sites) = REVIEWED_CALLERS
            .iter()
            .find(|(read, _)| *read == file)
            .expect("a reviewed caller");
        let faults = digest_site_faults(&changed(&read_source(file), from, to), *sites);
        assert!(!faults.is_empty(), "{file} passed with `{to}`");
    }
}

/// The integrity test's one digest, the fingerprint of the verifying key,
/// uses the form that runs before the module is operational.
#[test]
fn integrity_fingerprint_uses_into_form() {
    let src = read_source(INTEGRITY_LIB);
    assert_eq!(digest_site_faults(&src, [1, 0]), Vec::<String>::new());
    let text = production_code(&src);
    let at = calls(&text, "finalize_into_with");
    assert_eq!(owner(&text, at[0]), "key_fingerprint");
    assert_eq!(
        digest_site_faults(&read_source(INTEGRITY_VERIFY), [0, 0]),
        Vec::<String>::new()
    );

    let call = "hash.finalize_into_with(&started, &mut fingerprint)?;";
    for (from, to) in [
        (call, "let fingerprint = hash.finalize()?;"),
        (call, "hash.finalize_into(&mut fingerprint)?;"),
        ("oxicrypt_zeroize::Zeroizing::new([0u8; 32])", "[0u8; 32]"),
    ] {
        let faults = digest_site_faults(&changed(&src, from, to), [1, 0]);
        assert!(!faults.is_empty(), "key_fingerprint passed with `{to}`");
    }
}

// ----- the one-shot functions -----

/// What is wrong with the one-shot function `name` of `src`: its body is
/// `new`, `update` and `finalize_into` on one object and nothing else, so its
/// output, its length bound and its error are those of that path.
fn one_shot_fault(src: &str, name: &str) -> Option<String> {
    let text = production_code(src);
    let found = bodies(&text, name);
    let [body] = found.as_slice() else {
        return Some(format!("{} functions named {name}", found.len()));
    };
    let body = collapsed(body);
    let steps: Vec<&str> = body
        .trim_matches(['{', '}', ' '])
        .split(';')
        .map(str::trim)
        .collect();
    let built = |step: &str| {
        step.strip_prefix("let mut h = ")
            .and_then(|new| new.strip_suffix("()?"))
            .and_then(|new| new.split_once("::"))
            .is_some_and(|(ty, new)| {
                ty.starts_with("Sha")
                    && ident_at(ty, 0) == ty
                    && ["new", "new_224", "new_256", "new_384", "new_512"].contains(&new)
            })
    };
    let zeros = |step: &str| {
        step.strip_prefix("let mut out = [0u8")
            .is_some_and(|len| len.contains("DIGEST_SIZE") && len.ends_with(']'))
    };
    let ok = match steps.as_slice() {
        [new, "h.update(data)", "h.finalize_into(out)"] => name.ends_with("_into") && built(new),
        [
            new,
            "h.update(data)",
            array,
            len,
            "h.finalize_into(&mut out)?",
            "Ok(out)",
        ] => !name.ends_with("_into") && built(new) && zeros(&format!("{array}{len}")),
        _ => false,
    };
    (!ok).then(|| format!("{name} is not new, update and finalize_into alone: `{body}`"))
}

/// What is wrong with the long-key path of `Hmac::new_internal` and
/// `Hmac::set_key` in `src`, the function both key an object with: beside
/// its bindings, the branch holds the `long_key` statements of [`PINNED`]
/// alone, and the length of the key is read for nothing else.
fn long_key_fault(src: &str) -> Option<String> {
    let text = production_code(src);
    for name in ["new_internal", "set_key"] {
        let found = bodies(&text, name);
        if found.len() != 1 || calls(found[0], "absorb_key").len() != 1 {
            return Some(format!("{name} does not key its object with absorb_key"));
        }
    }
    let row = PINNED.iter().find(|row| row.function == "absorb_key")?;
    let found = bodies(&text, row.function);
    let [body] = found.as_slice() else {
        return Some(format!("{} functions named absorb_key", found.len()));
    };
    let body = collapsed(body);
    let branch = body
        .split_once("if key.len() > B { ")
        .and_then(|(_, rest)| rest.split_once(" } else { k0[..key.len()].copy_from_slice(key); }"))
        .map_or("", |(branch, _)| branch);
    let steps = row.lets.iter().fold(branch.to_string(), |text, held| {
        text.replace(&format!("{held} "), "")
    });
    let alone = steps == row.long_key.join(" ") && body.matches("key.len()").count() == 2;
    (!alone).then(|| {
        format!(
            "absorb_key does not hash a long key as {:?}: `{body}`",
            row.long_key
        )
    })
}

/// The HMAC one-shot functions of the C interface, by the Rust type of each.
const C_MACS: [(&str, &str); 7] = [
    ("oxi_hmac_sha256", "HmacSha256"),
    ("oxi_hmac_sha384", "HmacSha384"),
    ("oxi_hmac_sha512", "HmacSha512"),
    ("oxi_hmac_sha3_224", "HmacSha3_224"),
    ("oxi_hmac_sha3_256", "HmacSha3_256"),
    ("oxi_hmac_sha3_384", "HmacSha3_384"),
    ("oxi_hmac_sha3_512", "HmacSha3_512"),
];

/// What is wrong with the 17 one-shot digest and HMAC functions of the C
/// interface in `src`: each is a call of the body it shares with its kind,
/// given the Rust into form or the Rust type, and that body computes with
/// one call of the into form, or with `new`, `update` and `finalize_into`,
/// into a staging buffer, and returns the error of that path.
fn c_one_shot_faults(src: &str) -> Vec<String> {
    let text = production_code(src);
    let body_of = |name: &str| {
        let found = bodies(&text, name);
        let [body] = found.as_slice() else {
            return format!("{} functions", found.len());
        };
        collapsed(body).replace("( ", "(").replace(", )", ")")
    };
    let digests = ONE_SHOTS.iter().map(|(_, digest)| {
        let service = format!("Sha{}", digest.trim_start_matches("sha"));
        (
            format!("oxi_{digest}"),
            format!("digest_one_shot(data_ptr, data_len, out, Service::{service}, {digest}_into)"),
        )
    });
    let macs = C_MACS.iter().map(|(name, ty)| {
        (
            (*name).to_string(),
            format!("mac_one_shot(key, data, out, {ty}::new)"),
        )
    });
    let mut faults: Vec<String> = digests
        .chain(macs)
        .filter(|(name, call)| {
            let tail = format!("code(unsafe {{ {call} }}) }}");
            let body = body_of(name);
            let before = body.strip_suffix(&tail).unwrap_or(&body);
            before != "{ "
                && before != "{ let (key, data) = ((key_ptr, key_len), (data_ptr, data_len)); "
        })
        .map(|(name, call)| format!("{name} is not {call}"))
        .collect();
    for (shared, computation, object, uses) in [
        (
            "digest_one_shot",
            "let mut staged = Staging([0u8; N]); digest(data, &mut staged.0).map_err(R::from)?;",
            "digest(",
            1,
        ),
        (
            "mac_one_shot",
            "let mut mac = new(key).map_err(R::from)?; mac.update(data); let mut staged = \
             Staging([0u8; L]); mac.finalize_into(&mut staged.0).map_err(R::from)?;",
            "mac.",
            2,
        ),
    ] {
        let body = body_of(shared);
        if !body.contains(computation) || body.matches(object).count() != uses {
            faults.push(format!("{shared} does not compute as `{computation}`"));
        }
    }
    faults
}

/// Each one-shot digest function reaches its output through the same
/// `update` and `finalize_into` as the streaming type, whose tests cover the
/// length bound, and returns the error of that form. The long-key path of
/// HMAC does the same, and so do the one-shot functions of the C interface.
#[test]
fn one_shots_take_the_update_and_finalize_path() {
    let mut read = 0;
    for (file, name) in ONE_SHOTS {
        let src = read_source(&format!("{SHA_SRC}/{file}.rs"));
        for name in [name.to_string(), format!("{name}_into")] {
            assert_eq!(one_shot_fault(&src, &name), None);
            read += 1;
        }
    }
    assert_eq!(read, 20);

    let src = read_source(&format!("{SHA_SRC}/sha256.rs"));
    let body = "    h.update(data);\n    h.finalize_into(out)\n";
    for (from, to) in [
        (
            body,
            "    for block in data.as_chunks::<64>().0 { compress256(&mut h.inner.state, block); }\n    \
             h.finalize_into(out)\n",
        ),
        (
            body,
            "    h.update(data);\n    let _ = h.finalize_into(out);\n    Ok(())\n",
        ),
        (
            body,
            "    if data.len() > 64 { return Err(Error::InvalidInput); }\n    h.update(data);\n    \
             h.finalize_into(out)\n",
        ),
    ] {
        let fault = one_shot_fault(&changed(&src, from, to), "sha256_into");
        assert!(fault.is_some(), "sha256_into passed with `{to}`");
    }

    let src = read_source(HMAC_LIB);
    assert_eq!(long_key_fault(&src), None);
    for (from, to) in [
        (
            "hash.block_update(key);",
            "for block in key.chunks(B) { hash.block_update(block); }",
        ),
        (
            "hash.block_finalize_in_place(started, &mut digest)?;",
            "let _ = hash.block_finalize_in_place(started, &mut digest);",
        ),
        (
            "hash.block_finalize_in_place(started, &mut digest)?;",
            "hash.block_finalize_into(started, &mut digest)?;",
        ),
        (
            "        if key.len() > B {",
            "        if key.len() > 1 << 20 { return Err(Error::InvalidInput); }\n        \
             if key.len() > B {",
        ),
    ] {
        let fault = long_key_fault(&changed(&src, from, to));
        assert!(fault.is_some(), "absorb_key passed with `{to}`");
    }

    let src = read_source(FFI_HASH);
    assert_eq!(c_one_shot_faults(&src), Vec::<String>::new());
    for (from, to) in [
        (
            "Service::Sha384, sha384_into)",
            "Service::Sha384, sha384_fast)",
        ),
        (
            "Service::Sha384, sha384_into)",
            "Service::Sha512, sha384_into)",
        ),
        ("out, HmacSha384::new)", "out, HmacSha512::new)"),
        (
            "digest(data, &mut staged.0).map_err(R::from)?;",
            "let _ = digest(data, &mut staged.0);",
        ),
        (
            "mac.finalize_into(&mut staged.0).map_err(R::from)?;",
            "staged.0 = mac.finalize().map_err(R::from)?;",
        ),
    ] {
        let faults = c_one_shot_faults(&changed(&src, from, to));
        assert_eq!(faults.len(), 1, "`{to}`: {faults:?}");
    }
}

// ----- documentation -----

/// The rustdoc sentence of a form that returns its output by value, before
/// the link to the into form.
const PUBLIC_INPUT: &str = "It is for public input; for a secret use [`";

/// The by-value forms of `files` whose rustdoc does not say that they are for
/// public input or does not name the into form, and how many forms it read.
fn undocumented_by_value_forms(files: &[(String, String)]) -> (Vec<String>, usize) {
    let mut faults = Vec::new();
    let mut read = 0usize;
    for (file, src) in files {
        let lines: Vec<&str> = src.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            let Some(name) = line.trim().strip_prefix("pub fn ").map(|l| ident_at(l, 0)) else {
                continue;
            };
            let into = match name {
                // The absorb-ending call of an XOF, which returns nothing.
                "finalize" if line.contains("(&mut self)") => continue,
                "finalize" => "Self::finalize_into".to_string(),
                "finalize_with" => "Self::finalize_into_with".to_string(),
                "shake128" | "shake256" => format!("{name}_into"),
                _ if ONE_SHOTS.iter().any(|(_, one_shot)| *one_shot == name) => {
                    format!("{name}_into")
                }
                _ => continue,
            };
            read += 1;
            if !doc_of_line(&lines, at).contains(&format!("{PUBLIC_INPUT}{into}`]")) {
                faults.push(format!("{file}: {name}"));
            }
        }
    }
    (faults, read)
}

/// The rustdoc written directly above line `at`, attribute and `//` lines
/// skipped.
fn doc_of_line(lines: &[&str], at: usize) -> String {
    let mut doc: Vec<&str> = lines[..at]
        .iter()
        .rev()
        .skip_while(|l| l.trim().starts_with("#[") || l.trim().starts_with("// "))
        .map_while(|l| l.trim().strip_prefix("///"))
        .collect();
    doc.reverse();
    collapsed(&doc.join(" "))
}

const BINDINGS_HASH: &str = "oxicrypt/src/hash.rs";

/// The by-value digest methods of the `oxicrypt` crate in `src`, which one
/// macro documents and defines, and whether its rustdoc says that they are
/// for public input and names the into method.
fn by_value_digest_methods(src: &str) -> (Vec<String>, bool) {
    let (_, after) = src.split_once("macro_rules! digests {").unwrap_or_default();
    let (template, after) = after
        .split_once("pub fn $digest(self, data: &[u8]) -> Result<[u8; $len], Error> {")
        .unwrap_or_default();
    let documented = template.contains(
        "#[doc = concat!(\"It is for public input; for a secret use [`Module::\", \
         stringify!($digest_into), \"`]: ",
    );
    let (_, rows) = after.split_once("\ndigests! {\n").unwrap_or_default();
    let methods = rows
        .lines()
        .take_while(|line| *line != "}")
        .filter_map(|line| {
            let mut names = line.trim().split(", ");
            let (value, into) = (names.next()?, names.next()?);
            (into == format!("{value}_into")).then(|| value.to_string())
        })
        .collect();
    (methods, documented)
}

/// The rustdoc of every form of the hash crate and of SHAKE that returns its
/// output by value says it is for public input and names the form to use for
/// a secret, and so does that of the ten digest methods of the `oxicrypt`
/// crate.
#[test]
fn by_value_forms_documented_for_public_input() {
    let files: Vec<(String, String)> = [
        "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_t", "sha3",
    ]
    .iter()
    .map(|name| format!("{SHA_SRC}/{name}.rs"))
    .chain([XOF_LIB.to_string()])
    .map(|file| {
        let src = read_source(&file);
        (file, src)
    })
    .collect();
    let (faults, read) = undocumented_by_value_forms(&files);
    assert!(
        faults.is_empty(),
        "by-value forms that do not say they are for public input:\n  {}",
        faults.join("\n  ")
    );
    // `finalize` on the ten digests, the four SHA-3 ones in one `impl`,
    // `finalize_with` on those and SHA-1, the ten one-shot digest functions,
    // and the two of SHAKE.
    assert_eq!(read, 7 + 8 + 10 + 2);

    for (cut_in, sentence, name) in [
        (
            "/sha256.rs",
            "It is for public input; for a secret use\n/// [`sha256_into`].",
            "sha256",
        ),
        (
            XOF_LIB,
            "It is for public\n/// input; for a secret use [`shake256_into`].",
            "shake256",
        ),
    ] {
        let mut cut = files.clone();
        let (file, src) = cut
            .iter_mut()
            .find(|(file, _)| file.ends_with(cut_in))
            .expect("a source read above");
        *src = changed(src, sentence, "");
        let expected = format!("{file}: {name}");
        assert_eq!(undocumented_by_value_forms(&cut).0, [expected]);
    }

    let methods: Vec<String> = ONE_SHOTS.map(|(_, name)| name.to_string()).into();
    let src = read_source(BINDINGS_HASH);
    assert_eq!(by_value_digest_methods(&src), (methods.clone(), true));
    let cut = changed(&src, "It is for public input; for a secret use", "See");
    assert_eq!(by_value_digest_methods(&cut), (methods, false));
}

/// The reasons the hash and XOF crates give `enter_error_state`, the
/// fault-injection seam apart.
const HASH_CAUSES: [&str; 2] = ["hash message length bound", "sponge call order"];

/// The literal arguments of the `enter_error_state` calls of `src` outside
/// its test items.
fn error_state_reasons(src: &str) -> BTreeSet<String> {
    let text = production_code(src);
    calls(&text, "enter_error_state")
        .into_iter()
        .map(|at| {
            let open = at + "enter_error_state".len();
            let close = matching_close(&text, open).unwrap_or(open);
            src[open + 1..close].trim().trim_matches('"').to_string()
        })
        .collect()
}

/// The causes of [`HASH_CAUSES`] that the rustdoc of `enter_error_state` in
/// `module` does not give.
fn missing_causes(module: &str) -> Vec<&'static str> {
    let doc = rustdoc_above(module, "", "pub fn enter_error_state(").unwrap_or_default();
    HASH_CAUSES
        .into_iter()
        .filter(|cause| !doc.contains(&format!("`{cause}`")))
        .collect()
}

/// The rustdoc of `enter_error_state` gives both reasons for which a hash or
/// a sponge fails the module, and the files read here pass no other.
/// `seam.rs`, which `fault-injection` compiles, passes one of its own and is
/// not read.
#[test]
fn enter_error_state_documents_hash_causes() {
    let module = read_source(MODULE_LIB);
    assert_eq!(missing_causes(&module), Vec::<&str>::new());

    let reasons: BTreeSet<String> = [
        format!("{SHA_SRC}/refusal.rs"),
        format!("{SHA_SRC}/keccak.rs"),
        XOF_LIB.to_string(),
    ]
    .iter()
    .flat_map(|file| error_state_reasons(&read_source(file)))
    .collect();
    assert_eq!(reasons, HASH_CAUSES.map(str::to_string).into());
    let callers: Vec<&str> = [
        "lib", "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_t", "sha3",
    ]
    .into_iter()
    .filter(|file| !error_state_reasons(&read_source(&format!("{SHA_SRC}/{file}.rs"))).is_empty())
    .collect();
    assert_eq!(callers, Vec::<&str>::new());

    for cause in HASH_CAUSES {
        let cut = changed(&module, &format!("`{cause}`"), "a cause");
        assert_eq!(missing_causes(&cut), [cause]);
    }
}
