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

const SHA_SRC: &str = "crates/oxicrypt-sha/src";
const XOF_LIB: &str = "crates/oxicrypt-xof/src/lib.rs";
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
fn owner(text: &str, at: usize) -> String {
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
/// its definitions left out.
pub(super) fn calls(text: &str, name: &str) -> Vec<usize> {
    text.match_indices(name)
        .map(|(at, _)| at)
        .filter(|&at| {
            keyword_at(text, at, name)
                && text[at + name.len()..].starts_with('(')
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

const HASH_CORES: [Core; 9] = [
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
];

/// Calls in these files whose results are not arrays: lengths, borrowed
/// slices and the combinators of `Result` and `Option`.
const NON_ARRAY_CALLS: [&str; 7] = [
    "as_chunks",
    "len",
    "map_err",
    "ok_or",
    "or_else",
    "split_at",
    "split_at_checked",
];

/// The zeroizing bindings the hash cores hold: one aggregate for each
/// compression function and the permutation, and one buffer for each
/// function that compresses a buffered block.
const MIN_ZEROIZING: usize = 7;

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
    ] {
        let faults = core_faults(&with_change(&files, file, from, to));
        assert!(!faults.is_empty(), "{file} passed with `{to}`");
    }
    for cut in 0..files.len() {
        assert!(!core_faults(&files[..cut]).is_empty(), "{cut} files passed");
    }
}

// ----- the callers of the token forms -----

/// The hidden forms whose output calls read no module state.
const TOKEN_FORMS: [&str; 5] = [
    "finalize_with",
    "finalize_into_with",
    "finalize_in_place",
    "squeeze_with",
    "squeeze_4",
];

/// The crates that define the forms.
const FORM_CRATES: [&str; 3] = [
    "crates/oxicrypt-sha/",
    "crates/oxicrypt-hmac/",
    "crates/oxicrypt-xof/",
];

/// A function outside the crates that define them which calls a token form.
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

/// The reads an entry of `checked_in` makes: the release check of a service,
/// and that of Hash_DRBG's digests, which also run during the self-tests.
const RELEASE_CHECKS: [&str; 2] = [RELEASE_CHECK, "recheck_state"];
const RELEASE_CHECK: &str = "require_operational_for_output";

const ML_DSA_MATRIX: &str = "`sign` and `verify` also expand the matrix, and read no state after \
                             it.";
const SLH_DSA_TREE: &str = "`sign` also calls it, and reads no state after it; so does `verify` \
                            for all but `prf`.";

const CALLERS: [Caller; 17] = [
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

/// Each call of a token form in `files`, as file, function and form, and each
/// use of `Sponge`, whose `squeeze` reads no module state either.
fn token_form_calls(files: &[(String, String)]) -> Vec<(String, String, &'static str)> {
    let mut out = Vec::new();
    for (file, src) in files {
        if FORM_CRATES.iter().any(|dir| file.starts_with(dir)) {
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
            for (at, _) in text.match_indices(form) {
                if keyword_at(&text, at, form) && !text[at + form.len()..].starts_with('(') {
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
/// `computations`, and returns the refusal.
fn checks_after(body: &str, computations: &BTreeSet<String>) -> bool {
    let last = |names: &mut dyn Iterator<Item = &str>| -> Option<usize> {
        names.flat_map(|name| calls(body, name)).max()
    };
    let computed = last(&mut computations.iter().map(String::as_str));
    let checked = RELEASE_CHECKS
        .iter()
        .flat_map(|check| {
            calls(body, check)
                .into_iter()
                .filter(|at| body[at + check.len()..].starts_with("()?;"))
        })
        .max();
    computed.is_some() && checked > computed
}

/// What the list of callers finds wrong in `files`.
fn caller_faults(files: &[(String, String)]) -> Vec<String> {
    let found = token_form_calls(files);
    let mut faults = uncalled_token_forms(files);
    for (file, function, form) in &found {
        let listed = CALLERS
            .iter()
            .any(|c| c.file == file && c.function == function && c.form == *form);
        if !listed {
            faults.push(format!("{file}: {function} calls {form} and is not listed"));
        }
    }
    for caller in &CALLERS {
        let calls = found
            .iter()
            .filter(|(file, function, form)| {
                caller.file == file && caller.function == function && caller.form == *form
            })
            .count();
        if calls != caller.calls {
            faults.push(format!(
                "{}: {} calls {} {calls} times, listed as {}",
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
                let found = bodies(&text, function);
                !found.is_empty() && found.iter().all(|body| checks_after(body, &computations))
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

/// Every call of a form that reads no module state, outside the three crates
/// that define them, is listed with the state read that follows it in its
/// service or with the reason it has none.
#[test]
fn token_form_callers_are_listed() {
    let root = repo_root();
    let mut files: Vec<(String, String)> = workspace_rs_files()
        .iter()
        .map(|path| {
            let rel = path.strip_prefix(&root).expect("a file of the workspace");
            (
                rel.to_string_lossy().into_owned(),
                fs::read_to_string(path).expect("a readable source"),
            )
        })
        .collect();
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
const ZEROIZING: [&str; 3] = [
    "Wiped(",
    "Zeroizing::new(",
    "oxicrypt_zeroize::Zeroizing::new(",
];

/// The by-value forms and the public into form, none of which a caller that
/// holds secrets or runs during the self-tests uses.
const BARRED_FORMS: [&str; 3] = ["finalize", "finalize_with", "finalize_into"];

/// Every one-shot digest function that returns the digest by value.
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

/// What is wrong with the digest calls of `src`: a barred form or a by-value
/// one-shot function, a token form without its own token at the head of its
/// function, or an output that is not zeroizing. `sites` is the number of
/// `finalize_into_with` calls it holds.
fn digest_site_faults(src: &str, sites: usize) -> Vec<String> {
    let text = production_code(src);
    let mut faults = Vec::new();
    let one_shots = ONE_SHOTS.iter().map(|(_, name)| *name);
    for name in BARRED_FORMS.into_iter().chain(one_shots) {
        for at in calls(&text, name) {
            faults.push(format!("{} calls {name}", owner(&text, at)));
        }
    }

    let found = calls(&text, "finalize_into_with");
    if found.len() != sites {
        faults.push(format!(
            "{} calls of finalize_into_with, not {sites}",
            found.len()
        ));
    }
    for at in found {
        let function = owner(&text, at);
        let body = functions(&text)
            .into_iter()
            .filter(|(_, _, start, end)| *start < at && at < *end)
            .min_by_key(|(_, _, start, end)| end - start)
            .map_or("", |(_, _, start, end)| &text[start + 1..end]);
        let first = body.split_inclusive(';').next().unwrap_or("").trim();
        if !(first.starts_with("let started = ") && first.ends_with(TOKEN_CALL)) {
            faults.push(format!("{function} does not take its token first"));
        }

        let open = at + "finalize_into_with".len();
        let close = matching_close(&text, open).unwrap_or(open);
        let args = split_top_level(&text[open + 1..close]);
        let output = match args.as_slice() {
            [token, output] if token.trim() == "&started" => {
                output.trim().strip_prefix("&mut ").unwrap_or("")
            }
            _ => "",
        };
        let binding = format!("let mut {} = ", ident_at(output, 0));
        let zeroizing = body
            .split_once(&binding)
            .is_some_and(|(_, init)| ZEROIZING.iter().any(|z| init.starts_with(z)));
        if !zeroizing {
            faults.push(format!(
                "{function} writes its digest to `{output}`, which is not zeroizing"
            ));
        }
    }
    faults
}

/// Hash_DRBG receives each digest in zeroized storage, through the form that
/// runs during the power-up self-tests.
#[test]
fn reviewed_callers_use_into_forms() {
    let src = read_source(HASH_DRBG);
    assert_eq!(digest_site_faults(&src, 3), Vec::<String>::new());

    let call = "ctx.finalize_into_with(&started, &mut digest.0)?;";
    for (from, to) in [
        (call, "digest.0 = ctx.finalize_with(&started);"),
        (call, "ctx.finalize_into(&mut digest.0)?;"),
        (call, "digest.0 = oxicrypt_sha::sha256(parts[0])?;"),
        (
            "let mut digest = Wiped([0; 32]);",
            "let mut digest = [0; 32];",
        ),
        ("let started = require_self_test_started_token()?;", ""),
    ] {
        let faults = digest_site_faults(&changed(&src, from, to), 3);
        assert!(!faults.is_empty(), "Hash_DRBG passed with `{to}`");
    }
}

/// The integrity test's one digest, the fingerprint of the verifying key,
/// uses the form that runs before the module is operational.
#[test]
fn integrity_fingerprint_uses_into_form() {
    let src = read_source(INTEGRITY_LIB);
    assert_eq!(digest_site_faults(&src, 1), Vec::<String>::new());
    let text = production_code(&src);
    let at = calls(&text, "finalize_into_with");
    assert_eq!(owner(&text, at[0]), "key_fingerprint");
    assert_eq!(
        digest_site_faults(&read_source(INTEGRITY_VERIFY), 0),
        Vec::<String>::new()
    );

    let call = "hash.finalize_into_with(&started, &mut fingerprint)?;";
    for (from, to) in [
        (call, "let fingerprint = hash.finalize()?;"),
        (call, "hash.finalize_into(&mut fingerprint)?;"),
        ("oxicrypt_zeroize::Zeroizing::new([0u8; 32])", "[0u8; 32]"),
    ] {
        let faults = digest_site_faults(&changed(&src, from, to), 1);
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

/// Each one-shot digest function reaches its output through the same
/// `update` and `finalize_into` as the streaming type, whose tests cover the
/// length bound, and returns the error of that form.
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
                "finalize" => "Self::finalize_into".to_string(),
                "finalize_with" => "Self::finalize_into_with".to_string(),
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

/// The rustdoc of every form of the hash crate that returns a digest by value
/// says it is for public input and names the form to use for a secret.
#[test]
fn by_value_forms_documented_for_public_input() {
    let files: Vec<(String, String)> = [
        "sha1", "sha224", "sha256", "sha384", "sha512", "sha512_t", "sha3",
    ]
    .iter()
    .map(|name| {
        let file = format!("{SHA_SRC}/{name}.rs");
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
    // `finalize_with` on those and SHA-1, and the ten one-shot functions.
    assert_eq!(read, 7 + 8 + 10);

    let sentence = "It is for public input; for a secret use\n/// [`sha256_into`].";
    let mut cut = files;
    let sha256 = cut
        .iter_mut()
        .find(|(file, _)| file.ends_with("/sha256.rs"))
        .expect("the SHA-256 source");
    sha256.1 = changed(&sha256.1, sentence, "");
    assert_eq!(undocumented_by_value_forms(&cut).0.len(), 1);
}

/// The reasons the hash and XOF crates give `enter_error_state`.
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
/// a sponge fails the module, and the two crates pass no other.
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
