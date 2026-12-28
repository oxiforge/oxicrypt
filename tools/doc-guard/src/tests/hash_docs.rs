//! The documentation of the hash, HMAC and SHAKE functions, in Rust, in C and
//! in the documents for users, against `prd/hash-and-hmac.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::hash_sources::{changed, collapsed};
use super::hmac_sources::files_under;
use super::{
    BTreeSet, FFI_HEADER, MANIFEST, ManifestFn, Path, PubFn, doc_above_line, errors_section,
    header_contract, manifest_fns, mode_errors_named, named_codes, pub_fns, read_source,
    returns_bullets,
};

const FFI: &str = "oxicrypt-ffi";
const BINDINGS: &str = "oxicrypt";
const BINDINGS_HASH: &str = "oxicrypt/src/hash.rs";
const HMAC_LIB: &str = "crates/oxicrypt-hmac/src/lib.rs";
const XOF_LIB: &str = "crates/oxicrypt-xof/src/lib.rs";

/// The ten digests, as a C name after `oxi_` ends.
const DIGESTS: [&str; 10] = [
    "sha224",
    "sha256",
    "sha384",
    "sha512",
    "sha512_224",
    "sha512_256",
    "sha3_224",
    "sha3_256",
    "sha3_384",
    "sha3_512",
];
/// The hash functions the C interface offers HMAC over.
pub(super) const MACS: [&str; 7] = [
    "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
];
const XOFS: [&str; 2] = ["shake128", "shake256"];

// ----- the C contracts -----

/// One bullet of a `Returns` paragraph: its code, and words of each cause it
/// must name.
type Step = (&'static str, u32, &'static [&'static str]);

const NOT_OPERATIONAL: Step = ("NotOperational", 1, &["the module is not operational"]);
const RESTRICTED: Step = (
    "AlgorithmRestricted",
    6,
    &["the active profile does not admit the service"],
);
const FORKED: Step = (
    "InvalidInput",
    5,
    &["a thread of the parent process held the handle at `fork`"],
);
const BUSY: Step = ("Busy", 32, &["another call holds the handle"]);
const LEFT_BEFORE_KEY: Step = (
    "NotOperational",
    1,
    &["leaves the operational state before the key is set"],
);
const LEFT_BEFORE_COPY: Step = (
    "NotOperational",
    1,
    &["leaves the operational state before", "is copied"],
);
const LEFT_BEFORE_RETURN: Step = (
    "NotOperational",
    1,
    &["leaves the operational state before the handle is returned"],
);
const NO_HANDLE_MEMORY: Step = ("Internal", 255, &["no memory can be had for the handle"]);
const NO_STAGING_MEMORY: Step = (
    "Internal",
    255,
    &["no memory can be had for the staged output"],
);
const TOO_LONG: Step = ("OutputTooLong", 12, &["`out_len` exceeds 65,536"]);
const NULL_OUT: Step = ("NullPointer", 10, &["`out` is NULL"]);
const NULL_KEY_OR_OUT: Step = (
    "NullPointer",
    10,
    &["`key_ptr` or `out` is NULL, whatever `key_len` is"],
);
const NULL_KEY_OR_MAC: Step = (
    "NullPointer",
    10,
    &["`key_ptr` or `mac` is NULL, whatever `key_len` is"],
);
const BAD_INPUT: Step = (
    "InvalidInput",
    5,
    &[
        "`data_ptr` is NULL with a non-zero `data_len`",
        "`SIZE_MAX / 2`",
        "past the end of the address space",
    ],
);
const FAILED_AFTER_COMPARISON: Step = (
    "NotOperational",
    1,
    &[
        "The module state is read again after the comparison",
        "in place of 0 and of 22",
    ],
);
const NULL_HANDLE: Step = ("NullPointer", 10, &["`h` is NULL"]);
const BAD_DATA: Step = (
    "InvalidInput",
    5,
    &[
        "`data_ptr` is NULL with a non-zero `data_len`",
        "`SIZE_MAX / 2`",
        "past the end of the address space",
        "shares a byte with",
    ],
);
const BAD_DATA_OR_HANDLE: Step = (
    "InvalidInput",
    5,
    &[
        "`data_ptr` is NULL with a non-zero `data_len`",
        "`SIZE_MAX / 2`",
        "past the end of the address space",
        "`h` is a handle of another type",
        "shares a byte with the handle",
    ],
);
const BAD_OUTPUT_OR_HANDLE: Step = (
    "InvalidInput",
    5,
    &[
        "`SIZE_MAX / 2`",
        "past the end of the address space",
        "`h` is a handle of another type",
        "shares a byte with the handle",
    ],
);
const BAD_KEY_RANGE: Step = (
    "InvalidInput",
    5,
    &[
        "`key_len` exceeds `SIZE_MAX / 2`",
        "past the end of the address space",
        "shares a byte with the key",
    ],
);
const BAD_SLOT: Step = ("InvalidInput", 5, &["past the end of the address space"]);
const KEY_LEN: Step = ("InvalidInput", 5, &["`key_len` is under 14 or over 65,536"]);

/// The codes of the C function `name`, in the order it checks, or `None` for
/// a name the family does not have. The `_free` functions return none.
#[allow(clippy::too_many_lines, reason = "one table entry per function")]
fn c_steps(name: &str) -> Option<Vec<Step>> {
    let name = name.strip_prefix("oxi_")?;
    if let Some(kind) = name.strip_suffix("_free") {
        return ["hash", "hmac", "shake"].contains(&kind).then(Vec::new);
    }
    if DIGESTS.contains(&name) {
        let mut steps = vec![NULL_OUT, BAD_DATA, NOT_OPERATIONAL, RESTRICTED];
        if ["sha224", "sha256"].contains(&name) {
            steps.push((
                "NotOperational",
                1,
                &["leaves the operational state before the message is absorbed"],
            ));
            steps.push((
                "InvalidInput",
                5,
                &["the message is longer than 2^61 − 1 bytes"],
            ));
        }
        steps.push(LEFT_BEFORE_COPY);
        return Some(steps);
    }
    if XOFS.contains(&name) {
        return Some(vec![
            NULL_OUT,
            BAD_DATA,
            NOT_OPERATIONAL,
            RESTRICTED,
            TOO_LONG,
            NO_STAGING_MEMORY,
            LEFT_BEFORE_COPY,
        ]);
    }
    if let Some(mac) = name.strip_prefix("hmac_") {
        let one_shot = mac.strip_suffix("_verify").unwrap_or(mac);
        if MACS.contains(&one_shot) {
            let key: Step = if one_shot == "sha256" {
                (
                    "InvalidInput",
                    5,
                    &[
                        "`key_len` is under 14 or over 65,536",
                        "the message is longer than 2^61 − 65 bytes",
                    ],
                )
            } else {
                KEY_LEN
            };
            if one_shot != mac {
                return Some(vec![
                    NULL_KEY_OR_MAC,
                    BAD_INPUT,
                    NOT_OPERATIONAL,
                    RESTRICTED,
                    LEFT_BEFORE_KEY,
                    key,
                    FAILED_AFTER_COMPARISON,
                    (
                        "TagMismatch",
                        22,
                        &["`mac` is not the MAC of the data under the key"],
                    ),
                ]);
            }
            return Some(vec![
                NULL_KEY_OR_OUT,
                BAD_DATA,
                NOT_OPERATIONAL,
                RESTRICTED,
                LEFT_BEFORE_KEY,
                key,
                LEFT_BEFORE_COPY,
            ]);
        }
        if mac.strip_suffix("_new").is_some_and(|m| MACS.contains(&m)) {
            return Some(vec![
                NULL_KEY_OR_OUT,
                BAD_KEY_RANGE,
                NOT_OPERATIONAL,
                NO_HANDLE_MEMORY,
                LEFT_BEFORE_KEY,
                RESTRICTED,
                KEY_LEN,
                LEFT_BEFORE_RETURN,
            ]);
        }
    }
    if name
        .strip_suffix("_new")
        .is_some_and(|a| DIGESTS.contains(&a) || XOFS.contains(&a))
    {
        return Some(vec![
            NULL_OUT,
            BAD_SLOT,
            NOT_OPERATIONAL,
            NO_HANDLE_MEMORY,
            (
                "NotOperational",
                1,
                &["leaves the operational state before the object is built"],
            ),
            RESTRICTED,
            LEFT_BEFORE_RETURN,
        ]);
    }
    let on_a_handle = |first: [Step; 2], rest: &[Step]| {
        let mut steps = first.to_vec();
        steps.extend([NOT_OPERATIONAL, FORKED, BUSY]);
        steps.extend(rest);
        Some(steps)
    };
    match name {
        "hash_update" | "hmac_update" => on_a_handle(
            [NULL_HANDLE, BAD_DATA_OR_HANDLE],
            &[("InvalidInput", 5, &["the handle is finalized"])],
        ),
        "shake_update" => on_a_handle(
            [NULL_HANDLE, BAD_DATA_OR_HANDLE],
            &[(
                "InvalidInput",
                5,
                &["the handle has been squeezed or is finalized"],
            )],
        ),
        "hash_finalize" => on_a_handle(
            [
                (
                    "NullPointer",
                    10,
                    &["`h` or `out` is NULL, whatever `out_cap` is"],
                ),
                BAD_OUTPUT_OR_HANDLE,
            ],
            &[
                ("InvalidInput", 5, &["the handle is already finalized"]),
                (
                    "BufferTooSmall",
                    11,
                    &["`out_cap` is below the digest length"],
                ),
                ("InvalidInput", 5, &["message passed its length bound"]),
                LEFT_BEFORE_COPY,
            ],
        ),
        "hmac_finalize" => on_a_handle(
            [
                (
                    "NullPointer",
                    10,
                    &["`h` or `mac_out` is NULL, whatever `mac_cap` is"],
                ),
                BAD_OUTPUT_OR_HANDLE,
            ],
            &[
                ("InvalidInput", 5, &["the handle is already finalized"]),
                ("BufferTooSmall", 11, &["`mac_cap` is below the MAC length"]),
                ("InvalidInput", 5, &["message passed its length bound"]),
                LEFT_BEFORE_COPY,
            ],
        ),
        "hmac_verify" => on_a_handle(
            [
                (
                    "NullPointer",
                    10,
                    &["`h` or `mac` is NULL, whatever `mac_len` is"],
                ),
                (
                    "InvalidInput",
                    5,
                    &[
                        "`mac_len` exceeds `SIZE_MAX / 2`",
                        "past the end of the address space",
                        "`h` is a handle of another type",
                        "shares a byte with the handle",
                    ],
                ),
            ],
            &[
                ("InvalidInput", 5, &["the handle is already finalized"]),
                (
                    "InvalidInput",
                    5,
                    &["`mac_len` is not the handle's MAC length"],
                ),
                (
                    "NotOperational",
                    1,
                    &["leaves the operational state before the MAC is computed"],
                ),
                ("InvalidInput", 5, &["message passed its length bound"]),
                FAILED_AFTER_COMPARISON,
                (
                    "TagMismatch",
                    22,
                    &["`mac` is not the MAC of the message under the handle's key"],
                ),
            ],
        ),
        "shake_squeeze" => on_a_handle(
            [
                (
                    "NullPointer",
                    10,
                    &["`h` or `out` is NULL, whatever `out_len` is"],
                ),
                BAD_OUTPUT_OR_HANDLE,
            ],
            &[
                ("InvalidInput", 5, &["the handle is finalized"]),
                TOO_LONG,
                NO_STAGING_MEMORY,
                LEFT_BEFORE_COPY,
            ],
        ),
        _ => None,
    }
}

/// Whether the C function `name` belongs to the family, by its name alone:
/// the hash-based and HMAC-based DRBG functions do not.
fn is_family_name(name: &str) -> bool {
    let Some(name) = name.strip_prefix("oxi_") else {
        return false;
    };
    let after_sha = name
        .strip_prefix("hmac_")
        .unwrap_or(name)
        .strip_prefix("sha");
    after_sha.is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        || name.starts_with("shake")
        || ["hash_", "hmac_"].iter().any(|kind| {
            name.strip_prefix(kind)
                .is_some_and(|op| !op.contains("drbg") && !op.starts_with("sha"))
        })
}

/// The functions of the family `header` declares, each with whether it
/// returns a code.
fn header_fns(header: &str) -> Vec<(&str, bool)> {
    header
        .lines()
        .filter_map(|line| {
            let (returns, rest) = line.split_once(' ')?;
            let name = rest.split_once('(')?.0;
            (["int", "void"].contains(&returns) && is_family_name(name))
                .then_some((name, returns == "int"))
        })
        .collect()
}

/// What the contracts of the family's functions in `header` lack.
fn contract_faults(header: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for (name, returns_code) in header_fns(header) {
        let Some(steps) = c_steps(name) else {
            faults.push(format!("{name}: not in the table"));
            continue;
        };
        if !returns_code {
            if !steps.is_empty() {
                faults.push(format!("{name}: returns no code"));
            }
            continue;
        }
        let Some((comment, _)) = header_contract(header, name) else {
            faults.push(format!("{name}: no single declaration under a comment"));
            continue;
        };
        let bullets = returns_bullets(comment);
        let named: Vec<(String, u32)> = bullets.iter().flat_map(|b| named_codes(b)).collect();
        let due: Vec<(String, u32)> = steps
            .iter()
            .map(|(code, value, _)| ((*code).to_string(), *value))
            .collect();
        if named != due || bullets.len() != steps.len() {
            faults.push(format!("{name}: states {named:?}, returns {due:?}"));
            continue;
        }
        for ((code, _, causes), bullet) in steps.iter().zip(&bullets) {
            for cause in causes.iter().filter(|c| !bullet.contains(*c)) {
                faults.push(format!("{name}: {code} does not name {cause:?}"));
            }
        }
        let comment = collapsed(comment);
        if !comment.contains("in this order") {
            faults.push(format!("{name}: does not say its codes are in order"));
        }
        let failed_inside = "An update during which the module fails can return `Ok = 0`";
        let released = "no later call on the handle releases output";
        if name.ends_with("_update")
            && !(comment.contains(failed_inside) && comment.contains(released))
        {
            faults.push(format!("{name}: silent on a failure during an update"));
        }
    }
    faults
}

/// Every contract of the header lists each code of its function, with each
/// cause, in the order the function checks, over 55 functions, of which the
/// three `_free` functions return no code. Those of the update functions say
/// what a failure of the module during the call does.
#[test]
fn hash_header_contracts_list_every_code() {
    let header = read_source(FFI_HEADER);
    let functions = header_fns(&header);
    let names: BTreeSet<&str> = functions.iter().map(|(name, _)| *name).collect();
    let silent = functions.iter().filter(|(_, code)| !code).count();
    assert_eq!((names.len(), functions.len(), silent), (55, 55, 3));
    let faults = contract_faults(&header);
    assert!(faults.is_empty(), "{}", faults.join("\n"));

    // The release check taken out of one contract, and one cause.
    let release = " - `NotOperational = 1`: the module leaves the operational state before\n   the digest is copied.\n";
    let without = contract_faults(&changed(&header, release, ""));
    assert_eq!(without.len(), 1, "{without:?}");
    let without = contract_faults(&changed(
        &header,
        " or `out` shares a byte with the data.",
        " or not.",
    ));
    assert_eq!(without.len(), 1, "{without:?}");
    // The answer for a wrong MAC taken out of the contract of each
    // verification.
    let answer = " - `TagMismatch = 22`: `mac` is not the MAC";
    let verifications: Vec<&str> = functions
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| name.ends_with("_verify"))
        .collect();
    assert_eq!(verifications.len(), 8);
    for name in verifications {
        let (comment, _) = header_contract(&header, name).expect("read above");
        let cut = changed(comment, answer, " `mac` is not the MAC");
        let without = contract_faults(&changed(&header, comment, &cut));
        assert_eq!(without.len(), 1, "{without:?}");
        assert!(without[0].starts_with(&format!("{name}: ")), "{without:?}");
    }
}

/// The MAC length of each one-shot verification, by the name of its hash.
const MAC_LENGTHS: [(&str, u32); 7] = [
    ("sha256", 32),
    ("sha384", 48),
    ("sha512", 64),
    ("sha3_224", 28),
    ("sha3_256", 32),
    ("sha3_384", 48),
    ("sha3_512", 64),
];

/// The two passages of the contract of `oxi_hmac_verify` that say how long
/// the MAC is and what each code does to the handle.
const HANDLE_VERIFY_PASSAGES: [&str; 2] = [
    "`mac_len` is the MAC length: 28 bytes for HMAC-SHA3-224, 32 for HMAC-SHA-256 and \
     HMAC-SHA3-256, 48 for HMAC-SHA-384 and HMAC-SHA3-384, 64 for HMAC-SHA-512 and \
     HMAC-SHA3-512.",
    "The refusals up to the one for a `mac_len` that is not the MAC length leave the handle as \
     it was. The codes after it leave the handle finalized and its keyed state zeroized, as \
     success does.",
];

/// The verification functions whose contract in `header` does not state the
/// length of the MAC or, for a handle, what each code does to it.
fn verify_contract_faults(header: &str) -> Vec<String> {
    let stated = |name: &str, passages: &[String]| {
        let comment = header_contract(header, name)
            .map(|(comment, _)| collapsed(comment))
            .unwrap_or_default();
        passages.iter().all(|passage| comment.contains(passage))
    };
    let mut faults: Vec<String> = MAC_LENGTHS
        .iter()
        .map(|(hash, len)| (format!("oxi_hmac_{hash}_verify"), len))
        .filter(|(name, len)| {
            let passages = [
                format!("`mac`, {len} readable bytes, the received MAC"),
                format!("compares all {len} bytes with `mac`"),
            ];
            !stated(name, &passages)
        })
        .map(|(name, _)| name)
        .collect();
    let name = "oxi_hmac_verify";
    if !stated(name, &HANDLE_VERIFY_PASSAGES.map(str::to_owned)) {
        faults.push(name.to_owned());
    }
    faults
}

/// The contract of each one-shot verification states the length of its MAC,
/// and that of the handle's verification the length for each HMAC, which
/// refusals leave the handle as it was and which codes finalize it.
#[test]
fn hmac_verify_contracts_state_length_and_handle() {
    let header = read_source(FFI_HEADER);
    assert_eq!(MAC_LENGTHS.map(|(hash, _)| hash), MACS);
    assert_eq!(verify_contract_faults(&header), Vec::<String>::new());

    // A wrong length in each contract, and the two halves of the passage on
    // the handle exchanged.
    let fails = |name: &str, change: &dyn Fn(&str) -> String| {
        let (comment, _) = header_contract(&header, name).expect("read above");
        let wrong = changed(&header, comment, &change(comment));
        assert_eq!(verify_contract_faults(&wrong), [name]);
    };
    for (hash, len) in MAC_LENGTHS {
        let name = format!("oxi_hmac_{hash}_verify");
        fails(&name, &|c| {
            changed(c, &format!("`mac`, {len}"), "`mac`, 16")
        });
        fails(&name, &|c| changed(c, &format!("all {len}"), "all 16"));
    }
    let name = "oxi_hmac_verify";
    for len in ["28 bytes for", "32 for", "48 for", "64 for"] {
        fails(name, &|c| changed(c, len, "16 for"));
    }
    fails(name, &|c| {
        let c = changed(c, "leave the handle finalized", "leave the handle AS IT");
        let c = changed(&c, "leave the handle as it", "leave the handle finalized");
        changed(&c, "AS IT", "as it")
    });
}

// ----- the fuzz targets -----

const FUZZ: &str = "crates/oxicrypt-ffi/fuzz";

/// Whether the whole of `text` matches `pattern`, a regular expression of the
/// forms the fuzz runners use: `|` between alternatives, `(?:…)` groups, `?`
/// after a group, sets of ranges with an optional `*` or `+`, and characters
/// for themselves.
fn matches_whole(pattern: &str, text: &str) -> bool {
    rests(pattern, text).contains(&"")
}

/// What is left of `text` after each way `pattern` can match its start.
fn rests<'t>(pattern: &str, text: &'t str) -> BTreeSet<&'t str> {
    let mut depth = 0_usize;
    for (at, c) in pattern.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            '|' if depth == 0 => {
                let mut either = rests(&pattern[..at], text);
                either.extend(rests(&pattern[at + 1..], text));
                return either;
            }
            _ => {}
        }
    }
    let Some(first) = pattern.chars().next() else {
        return BTreeSet::from([text]);
    };
    if let Some(group) = pattern.strip_prefix("(?:") {
        let mut open = 1_usize;
        let end = group
            .find(|c| {
                open += usize::from(c == '(');
                open -= usize::from(c == ')');
                open == 0
            })
            .unwrap_or_else(|| panic!("a group of `{pattern}` does not end"));
        let after = &group[end + 1..];
        let optional = after.strip_prefix('?');
        let mut from = rests(&group[..end], text);
        if optional.is_some() {
            from.insert(text);
        }
        return from
            .into_iter()
            .flat_map(|text| rests(optional.unwrap_or(after), text))
            .collect();
    }
    if let Some(set) = pattern.strip_prefix('[') {
        let (set, after) = set
            .split_once(']')
            .unwrap_or_else(|| panic!("a set of `{pattern}` does not end"));
        let (least, most, after) = match after.chars().next() {
            Some('*') => (0, usize::MAX, &after[1..]),
            Some('+') => (1, usize::MAX, &after[1..]),
            _ => (1, 1, after),
        };
        let longest = text
            .bytes()
            .take(most)
            .take_while(|b| in_set(set, *b))
            .count();
        return (least..=longest)
            .flat_map(|taken| rests(after, &text[taken..]))
            .collect();
    }
    assert!(
        first.is_ascii_alphanumeric() || first == '_',
        "`{first}` of `{pattern}` is not read"
    );
    text.strip_prefix(first)
        .map(|text| rests(&pattern[1..], text))
        .unwrap_or_default()
}

/// Whether `set`, the inside of a `[…]`, holds `byte`.
fn in_set(set: &str, byte: u8) -> bool {
    match set.as_bytes() {
        [low, b'-', high, rest @ ..] => {
            (*low..=*high).contains(&byte) || in_set(&set[set.len() - rest.len()..], byte)
        }
        [one, ..] => *one == byte || in_set(&set[1..], byte),
        [] => false,
    }
}

/// Whether a C function belongs to a family.
type InFamily = fn(&str) -> bool;

/// The families of C functions that a fuzz target drives whole, by the name
/// of the target's runner, each with the test of a name for the family.
const FUZZED: [(&str, InFamily); 6] = [
    ("run-aes-handles.sh", |name| name.starts_with("oxi_aes_")),
    ("run-drbg-handles.sh", |name| {
        [
            "oxi_drbg_",
            "oxi_hmac_drbg_",
            "oxi_hash_drbg_",
            "oxi_ctr_drbg_",
        ]
        .iter()
        .any(|family| name.starts_with(family))
    }),
    ("run-ecc-handles.sh", |name| {
        name.starts_with("oxi_ecdh_") || name.starts_with("oxi_ecdsa_") && name.ends_with("_verify")
    }),
    ("run-hash-handles.sh", is_family_name),
    ("run-module-settings.sh", |name| {
        [
            "oxi_init",
            "oxi_init_accel",
            "oxi_active_profile",
            "oxi_active_acceleration",
            "oxi_implementation_count",
            "oxi_implementation_info",
            "oxi_secret_eq",
        ]
        .contains(&name)
    }),
    ("run-rsa-handles.sh", |name| {
        name.starts_with("oxi_rsa_") && name.contains("_verify_")
    }),
];

/// The pattern by which `runner` selects the functions its coverage run must
/// see called.
fn fuzz_selector(runner: &str) -> &str {
    let (_, after) = runner
        .split_once("OXI_FUZZ_FUNCTIONS='")
        .expect("a runner states its functions");
    after.split_once('\'').expect("the pattern ends").0
}

/// The functions of `header` on which `selector` and `family` disagree.
fn selector_faults(header: &str, selector: &str, family: InFamily) -> Vec<String> {
    header
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
        .filter(|line| !line.starts_with("typedef"))
        .filter_map(|line| line.split_once('(')?.0.rsplit([' ', '*']).next())
        .filter(|name| name.starts_with("oxi_"))
        .filter(|name| matches_whole(selector, name) != family(name))
        .map(str::to_owned)
        .collect()
}

/// The function pattern of every fuzz runner selects each function of the
/// header that belongs to its family, and no other, so a coverage run holds
/// the target to all of them. `run-handles.sh`, which the runners call, has
/// no pattern of its own.
#[test]
fn fuzz_selectors_cover_the_header() {
    let header = read_source(FFI_HEADER);
    let scripts = files_under(FUZZ, &[".sh"]);
    let mut runners: Vec<&str> = scripts
        .iter()
        .filter_map(|(path, _)| path.rsplit('/').next())
        .filter(|name| *name != "run-handles.sh")
        .collect();
    runners.sort_unstable();
    let known = FUZZED.map(|(runner, _)| runner);
    assert_eq!(runners, known, "the runners and their families");
    for (runner, family) in FUZZED {
        let script = read_source(&format!("{FUZZ}/{runner}"));
        let faults = selector_faults(&header, fuzz_selector(&script), family);
        assert!(faults.is_empty(), "{runner}: {faults:?}");
    }

    // A selector without the verification of a handle.
    let script = read_source(&format!("{FUZZ}/run-hash-handles.sh"));
    let cut = changed(&script, "|verify", "");
    let faults = selector_faults(&header, fuzz_selector(&cut), is_family_name);
    assert_eq!(faults, ["oxi_hmac_verify"]);

    // The matcher, over each form it reads.
    let pattern = "oxi_(?:a_)?b[0-9][a-c_]*|oxi_c(?:12|3)";
    for name in ["oxi_b1", "oxi_a_b1", "oxi_b1a_c", "oxi_c12", "oxi_c3"] {
        assert!(matches_whole(pattern, name), "{name}");
    }
    for name in [
        "oxi_b", "oxi_b1d", "oxi_a_c3", "oxi_c1", "oxi_c12a", "xoxi_c3",
    ] {
        assert!(!matches_whole(pattern, name), "{name}");
    }
}

// ----- the errors of the Rust functions -----

/// A fallible function: its package, its name with the type before it, its
/// rustdoc.
struct Documented {
    module: &'static str,
    name: String,
    doc: String,
}

/// The public functions of `src` that return a `Result` and are not hidden
/// from the documentation. The self-tests, which return `SelfTestFailure`,
/// are left out.
fn fallible_fns(module: &'static str, src: &str) -> Vec<Documented> {
    pub_fns(src)
        .into_iter()
        .filter(|f| f.fallible && !f.hidden && !f.name.contains('$'))
        .filter(|f| {
            let signature = f.body.split('{').next().unwrap_or_default();
            !signature.contains("SelfTestFailure")
        })
        .map(|PubFn { name, doc, .. }| Documented { module, name, doc })
        .collect()
}

/// `text` with each `$name` and `stringify!($name)` replaced by the value
/// `row` gives it, and the string literals joined.
fn expanded(text: &str, row: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (i, part) in text.split('"').enumerate() {
        if i % 2 == 1 {
            out.push_str(part);
            continue;
        }
        for at in part.match_indices('$').map(|(at, _)| at) {
            let rest = &part[at + 1..];
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            let value = row.iter().find(|(name, _)| *name == &rest[..end]);
            out.push_str(value.expect("a parameter of the macro").1);
        }
    }
    out
}

/// The methods the macro `name` of `src` writes for `Module`, one for each
/// `pub fn` of its body and each line of its call.
fn macro_fns(src: &str, name: &str) -> Vec<Documented> {
    let (_, rest) = src
        .split_once(&format!("macro_rules! {name} {{\n"))
        .unwrap_or_else(|| panic!("no macro `{name}`"));
    let (definition, rest) = rest.split_once("\n}\n").expect("the macro ends");
    let (_, call) = rest
        .split_once(&format!("\n{name}! {{\n"))
        .unwrap_or_else(|| panic!("`{name}` is not called"));
    let (rows, _) = call.split_once("\n}").expect("the call ends");
    let lines: Vec<&str> = definition.lines().collect();
    let parameters: Vec<&str> = lines[0]
        .split('$')
        .skip(1)
        .filter_map(|p| p.split_once(':').map(|(p, _)| p))
        .collect();
    let mut found = Vec::new();
    for row in rows.lines() {
        let values: Vec<&str> = row
            .trim()
            .trim_end_matches(';')
            .split(", ")
            .map(|v| v.trim_matches('"'))
            .collect();
        assert_eq!(values.len(), parameters.len(), "{name}: {row}");
        let row: Vec<(&str, &str)> = parameters.iter().copied().zip(values).collect();
        for (i, line) in lines.iter().enumerate() {
            let Some(method) = line.trim().strip_prefix("pub fn $") else {
                continue;
            };
            let method = method.split_once('(').expect("a parameter list").0;
            let mut doc: Vec<String> = lines[..i]
                .iter()
                .rev()
                .map_while(|l| l.trim().strip_prefix("#[doc = "))
                .map(|text| expanded(text, &row))
                .collect();
            doc.reverse();
            found.push(Documented {
                module: BINDINGS,
                name: format!("Module::{}", expanded(&format!("${method}"), &row)),
                doc: doc.join("\n"),
            });
        }
    }
    found
}

/// The fallible functions of the family: `oxicrypt-sha`, `oxicrypt-hmac`, the
/// SHAKE functions of `oxicrypt-xof`, and the methods of `oxicrypt`.
fn family_fns() -> Vec<Documented> {
    let mut found = Vec::new();
    for (_, src) in files_under("crates/oxicrypt-sha/src", &[".rs"]) {
        found.extend(fallible_fns("oxicrypt-sha", &src));
    }
    found.extend(fallible_fns("oxicrypt-hmac", &read_source(HMAC_LIB)));
    found.extend(
        fallible_fns("oxicrypt-xof", &read_source(XOF_LIB))
            .into_iter()
            .filter(|f| f.name.starts_with("Shake") || f.name.starts_with("shake")),
    );
    let bindings = read_source(BINDINGS_HASH);
    for name in ["digests", "macs", "xofs"] {
        found.extend(macro_fns(&bindings, name));
    }
    found.extend(fallible_fns(BINDINGS, &bindings));
    found
}

/// An error of a Rust function, and words of each cause its rustdoc must name
/// between this error and the next.
type Cause = (&'static str, &'static [&'static str]);

const UNLESS_OPERATIONAL: Cause = ("NotOperational", &["unless the module is operational"]);
const BEFORE_AND_AFTER: Cause = (
    "NotOperational",
    &["unless the module is operational before and after the computation"],
);
const BEFORE_AFTER_OR_UPDATE: Cause = (
    "NotOperational",
    &[
        "unless the module is operational before and after the computation",
        "when an update found it outside the operational and self-test states",
    ],
);
const UNLESS_ADMITTED_AT_BOTH_ENDS: Cause = (
    "NotOperational",
    &[
        "unless [`oxicrypt_module::require_self_test_started`] admits the call",
        "at entry and after the output is computed",
    ],
);
const NOT_PERMITTED: Cause = (
    "AlgorithmRestricted",
    &["under a profile that does not permit"],
);
const OUT_OF_ORDER: Cause = (
    "InvalidInput",
    &["before [`finalize`]", "after a call out of order"],
);

const REFUSED_BY_STATE: Cause = (
    "NotOperational",
    &["unless the module is operational, the error state included"],
);
const FOUND_FAILED_AFTER: Cause = ("NotOperational", &["is found not operational after the"]);
const FOUND_FAILED_AFTER_COMPARING: Cause = (
    "NotOperational",
    &["is found not operational after the comparison, whatever that gave"],
);
const NOT_ADMITTED: Cause = (
    "AlgorithmRestricted",
    &["when the active profile does not admit"],
);
const HELD_IN_PARENT: Cause = (
    "InvalidInput",
    &["in a child process", "held in the parent when it forked"],
);
const NO_HANDLE: Cause = ("Internal", &["cannot allocate the handle"]);
const NO_STAGING: Cause = ("Internal", &["cannot allocate its staging buffer"]);
const LONG_OUTPUT: Cause = ("OutputTooLong", &["longer than 65,536 bytes"]);

/// The errors of `name` in the package `module`, in the order it checks,
/// as its rustdoc names them, each with its causes, or `None` for a function
/// the table lacks. In the packages of the module an error returned at two
/// steps is named once where one sentence states both.
fn rust_order(module: &str, name: &str) -> Option<Vec<Cause>> {
    if module == BINDINGS {
        return bindings_order(name);
    }
    let digest = |name: &str| DIGESTS.contains(&name.trim_end_matches("_into"));
    let (ty, method) = name.split_once("::").unwrap_or(("", name));
    let order: Vec<Cause> = match (module, ty, method) {
        // Every profile admits SHA-384, and SHA-3 has no length bound.
        ("oxicrypt-sha", "Sha384", "new") => vec![UNLESS_OPERATIONAL],
        ("oxicrypt-sha", "", "sha384" | "sha384_into") => vec![BEFORE_AND_AFTER],
        ("oxicrypt-sha", "Sha3", "finalize" | "finalize_into") => vec![BEFORE_AFTER_OR_UPDATE],
        ("oxicrypt-sha", "Sponge", "squeeze") => vec![
            OUT_OF_ORDER,
            (
                "NotOperational",
                &["when an absorb found the module outside the operational and self-test states"],
            ),
        ],
        ("oxicrypt-sha", "Sha1", "new") | ("oxicrypt-sha", "", "sha1") => vec![
            UNLESS_OPERATIONAL,
            ("AlgorithmRestricted", &["naming [`Service::Sha1`]"]),
        ],
        ("oxicrypt-sha", "", "sha224" | "sha224_into" | "sha256" | "sha256_into") => vec![
            BEFORE_AND_AFTER,
            NOT_PERMITTED,
            ("InvalidInput", &["is longer than 2^61 − 1 bytes"]),
        ],
        ("oxicrypt-sha", "", _) if digest(method) => vec![BEFORE_AND_AFTER, NOT_PERMITTED],
        ("oxicrypt-sha", _, "finalize" | "finalize_into") => vec![
            BEFORE_AFTER_OR_UPDATE,
            if ["Sha224", "Sha256"].contains(&ty) {
                ("InvalidInput", &["when the message passed 2^61 − 1 bytes"])
            } else {
                ("InvalidInput", &["when the message passed 2^64 − 1 bytes"])
            },
        ],
        ("oxicrypt-sha", _, _) if method.starts_with("new") => {
            vec![UNLESS_OPERATIONAL, NOT_PERMITTED]
        }
        ("oxicrypt-hmac", "Hmac", "new") => vec![
            UNLESS_OPERATIONAL,
            NOT_PERMITTED,
            ("InvalidInput", &["for a key under 14 or over 65,536 bytes"]),
        ],
        ("oxicrypt-hmac", "Hmac", "finalize_into") => vec![
            BEFORE_AFTER_OR_UPDATE,
            (
                "InvalidInput",
                &["when the message passed the length bound of the hash"],
            ),
        ],
        ("oxicrypt-hmac", "Hmac", "verify") => vec![
            (
                "NotOperational",
                &[
                    "unless the module is operational before the computation and after the \
                     comparison",
                    "when an update found it outside the operational and self-test states",
                ],
            ),
            (
                "InvalidInput",
                &["when the message passed the length bound of the hash"],
            ),
            ("Mismatch", &["is not the MAC of the message under the key"]),
        ],
        ("oxicrypt-xof", "", _) => vec![BEFORE_AND_AFTER, NOT_PERMITTED],
        ("oxicrypt-xof", _, "new") => vec![UNLESS_OPERATIONAL, NOT_PERMITTED],
        ("oxicrypt-xof", _, "squeeze") if ty.ends_with("Reader") => vec![(
            "NotOperational",
            &["unless the module is operational before and after the output is computed"],
        )],
        ("oxicrypt-xof", _, "squeeze") => vec![
            UNLESS_ADMITTED_AT_BOTH_ENDS,
            OUT_OF_ORDER,
            (
                "NotOperational",
                &["found the module outside the operational and self-test states"],
            ),
        ],
        ("oxicrypt-xof", _, "into_reader") => vec![
            (
                "NotOperational",
                &[
                    "unless the module is operational, at entry and after the padding",
                    "found it outside the operational and self-test states",
                ],
            ),
            (
                "InvalidInput",
                &["after [`finalize`]", "a call out of order"],
            ),
        ],
        _ => return None,
    };
    Some(order)
}

/// [`rust_order`] of the methods of `oxicrypt`.
#[allow(clippy::too_many_lines, reason = "one table entry per method")]
fn bindings_order(name: &str) -> Option<Vec<Cause>> {
    let after = FOUND_FAILED_AFTER;
    let method = name.strip_prefix("Module::").unwrap_or_default();
    let order = match name {
        "Module::shake128" | "Module::shake256" => vec![
            REFUSED_BY_STATE,
            NOT_ADMITTED,
            LONG_OUTPUT,
            NO_STAGING,
            after,
        ],
        "Module::hash" | "Module::shake" => vec![
            REFUSED_BY_STATE,
            NO_HANDLE,
            (
                "NotOperational",
                &["is found not operational before the digest is started"],
            ),
            NOT_ADMITTED,
            after,
        ],
        "Module::hmac" => vec![
            REFUSED_BY_STATE,
            NO_HANDLE,
            (
                "NotOperational",
                &["is found not operational before the key is set"],
            ),
            NOT_ADMITTED,
            (
                "InvalidInput",
                &["for a key shorter than 14 bytes or longer than 65,536"],
            ),
            after,
        ],
        "Hash::update" | "Hmac::update" => vec![REFUSED_BY_STATE, HELD_IN_PARENT],
        "Shake::update" => vec![
            REFUSED_BY_STATE,
            HELD_IN_PARENT,
            ("InvalidInput", &["after the first [`squeeze`]"]),
        ],
        "Hash::finalize" | "Hmac::finalize" => vec![
            REFUSED_BY_STATE,
            HELD_IN_PARENT,
            (
                "BufferTooSmall",
                if name.starts_with("Hash") {
                    &["shorter than the digest"]
                } else {
                    &["shorter than the MAC"]
                },
            ),
            ("InvalidInput", &["for a message past the", "length bound"]),
            after,
        ],
        "Hmac::verify" => vec![
            REFUSED_BY_STATE,
            HELD_IN_PARENT,
            ("InvalidInput", &["for a `mac` that is not [`mac_len`]"]),
            (
                "NotOperational",
                &["is found not operational before the MAC is computed"],
            ),
            ("InvalidInput", &["for a message past the", "length bound"]),
            FOUND_FAILED_AFTER_COMPARING,
            (
                "TagMismatch",
                &["for a `mac` that is not the MAC of the message under the key"],
            ),
        ],
        "Shake::squeeze" => vec![
            REFUSED_BY_STATE,
            HELD_IN_PARENT,
            LONG_OUTPUT,
            NO_STAGING,
            after,
        ],
        _ if DIGESTS.contains(&method.trim_end_matches("_into")) => vec![
            REFUSED_BY_STATE,
            NOT_ADMITTED,
            (
                "NotOperational",
                &["is found not operational before the message is absorbed"],
            ),
            if ["sha224", "sha256"].contains(&method.trim_end_matches("_into")) {
                (
                    "InvalidInput",
                    &["length bound, 2^61 − 1 bytes for SHA-224 and SHA-256"],
                )
            } else {
                ("InvalidInput", &["length bound", "out of a slice's reach"])
            },
            after,
        ],
        _ if method.starts_with("hmac_") => {
            let one_shot = method.strip_suffix("_verify");
            let mut steps = vec![
                REFUSED_BY_STATE,
                NOT_ADMITTED,
                (
                    "NotOperational",
                    &["is found not operational before the key is set"],
                ),
                if one_shot.unwrap_or(method) == "hmac_sha256" {
                    (
                        "InvalidInput",
                        &[
                            "for a key shorter than 14 bytes or longer than 65,536",
                            "length bound, 2^61 − 65 bytes for HMAC-SHA-256",
                        ],
                    )
                } else {
                    (
                        "InvalidInput",
                        &[
                            "for a key shorter than 14 bytes or longer than 65,536",
                            "out of a slice's reach",
                        ],
                    )
                },
            ];
            if one_shot.is_some() {
                steps.push(FOUND_FAILED_AFTER_COMPARING);
                steps.push((
                    "TagMismatch",
                    &["for a `mac` that is not the MAC of `data` under `key`"],
                ));
            } else {
                steps.push(after);
            }
            steps
        }
        _ => return None,
    };
    Some(order)
}

/// The bounds `text` states: its numbers of two digits or more, each with the
/// number taken from it.
fn bounds(text: &str) -> BTreeSet<String> {
    collapsed(text)
        .replace('−', "-")
        .replace(" - ", "-")
        .split(' ')
        .map(|word| word.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
        .filter(|word| word.starts_with(|c: char| c.is_ascii_digit()))
        .filter(|word| word.chars().filter(char::is_ascii_digit).count() > 1)
        .map(str::to_owned)
        .collect()
}

/// The `# Errors` section of `f`, or that of the function of `all` it names
/// with "As" or "Those of". `None` when it has no such section.
fn errors_of(f: &Documented, all: &[Documented]) -> Option<String> {
    if !f.doc.contains("# Errors\n") {
        return None;
    }
    let what = format!("{} `{}`", f.module, f.name);
    let own = collapsed(errors_section(&f.doc, &what));
    let Some(named) = own
        .strip_prefix("As [`")
        .or_else(|| own.strip_prefix("Those of [`"))
    else {
        return Some(own);
    };
    let named = named.split_once('`').expect("the name ends").0;
    let named = match (named.strip_prefix("Self::"), f.name.split_once("::")) {
        (Some(method), Some((ty, _))) => format!("{ty}::{method}"),
        _ => named.to_owned(),
    };
    let target = all
        .iter()
        .find(|t| t.module == f.module && t.name == named)
        .unwrap_or_else(|| panic!("{what} refers to `{named}`, which is not of the family"));
    errors_of(target, all)
}

/// The manifest's names of the function `f`: the generic `Hmac` has an entry
/// for each instantiation's constructor, and a type of a public submodule
/// carries its path.
fn manifest_names(f: &Documented) -> Vec<String> {
    const HMACS: [&str; 11] = [
        "Sha1",
        "Sha224",
        "Sha256",
        "Sha384",
        "Sha512",
        "Sha512_224",
        "Sha512_256",
        "Sha3_224",
        "Sha3_256",
        "Sha3_384",
        "Sha3_512",
    ];
    match (f.module, f.name.as_str()) {
        ("oxicrypt-hmac", "Hmac::new") => HMACS.iter().map(|h| format!("Hmac{h}::new")).collect(),
        ("oxicrypt-hmac", "Hmac::finalize_into") => vec!["HmacSha256::finalize_into".to_owned()],
        ("oxicrypt-hmac", "Hmac::verify") => vec!["HmacSha256::verify".to_owned()],
        ("oxicrypt-sha", name) if name.starts_with("Sha3::") => vec![format!("sha3::{name}")],
        ("oxicrypt-sha", name) if name.starts_with("Sponge::") => vec![format!("keccak::{name}")],
        (_, name) => vec![name.to_owned()],
    }
}

/// What the one manifest entry `name` of `module` lacks of the errors `due`,
/// and of the bounds their causes state. `merged` reads each error once,
/// where it first stands, with the bounds of all its causes.
fn entry_fault(
    manifest: &[ManifestFn],
    module: &str,
    name: &str,
    due: &[Cause],
    merged: bool,
) -> Option<String> {
    let entries: Vec<&ManifestFn> = manifest
        .iter()
        .filter(|e| e.module == module && e.name == name)
        .collect();
    let [entry] = entries[..] else {
        return Some(format!(
            "{module} `{name}`: {} manifest entries",
            entries.len()
        ));
    };
    let mut merged_due: Vec<(&str, BTreeSet<String>)> = Vec::new();
    for (error, causes) in due {
        let stated = bounds(&causes.join(" "));
        match merged_due.iter_mut().find(|(e, _)| merged && e == error) {
            Some((_, all)) => all.extend(stated),
            None => merged_due.push((*error, stated)),
        }
    }
    let listed: Vec<&str> = entry.rows.iter().map(|(error, _)| *error).collect();
    let order: Vec<&str> = merged_due.iter().map(|(error, _)| *error).collect();
    if listed != order {
        return Some(format!(
            "{module} `{name}`: the manifest lists {listed:?}, due {order:?}"
        ));
    }
    entry
        .rows
        .iter()
        .zip(&merged_due)
        .find_map(|((error, condition), (_, due))| {
            let stated = bounds(condition);
            (!due.is_subset(&stated)).then(|| {
                format!("{module} `{name}`: the manifest gives {error} {stated:?}, due {due:?}")
            })
        })
}

/// `due` as the manifest lists it for `f`: `Hmac::verify` of `oxicrypt-hmac`
/// returns each error of the module inside `MacError::Module`.
fn as_listed(f: &Documented, due: &[Cause]) -> Vec<Cause> {
    let wrapped = f.module == "oxicrypt-hmac" && f.name == "Hmac::verify";
    due.iter()
        .map(|(error, causes)| match *error {
            "NotOperational" | "InvalidInput" if wrapped => ("Module", *causes),
            error => (error, *causes),
        })
        .collect()
}

/// What the `# Errors` section `errors` of `what` lacks of `due`. The variant
/// of `MacError` that carries an error of the module is no error of its own.
fn section_faults(what: &str, errors: &str, due: &[Cause]) -> Vec<String> {
    let errors = errors
        .replace("[`MacError::Module`]", "a refusal")
        .replace("MacError::", "Error::");
    let named = mode_errors_named(&errors);
    let order: Vec<&str> = due.iter().map(|(error, _)| *error).collect();
    if named != order {
        return vec![format!("{what}: `# Errors` names {named:?}, due {order:?}")];
    }
    let mut faults = Vec::new();
    for ((error, causes), text) in due.iter().zip(errors.split("Error::").skip(1)) {
        for cause in causes.iter().filter(|cause| !text.contains(*cause)) {
            faults.push(format!("{what}: {error} does not name {cause:?}"));
        }
    }
    faults
}

/// What the rustdoc of `all` and the manifest lack of [`rust_order`].
fn order_faults(all: &[Documented], manifest: &[ManifestFn]) -> Vec<String> {
    let mut faults = Vec::new();
    for f in all {
        let what = format!("{} `{}`", f.module, f.name);
        let Some(due) = rust_order(f.module, &f.name) else {
            faults.push(format!("{what}: not in the table"));
            continue;
        };
        match errors_of(f, all) {
            Some(errors) => faults.extend(section_faults(&what, &errors, &due)),
            None => faults.push(format!("{what}: no `# Errors` section")),
        }
        for name in manifest_names(f) {
            faults.extend(entry_fault(
                manifest,
                f.module,
                &name,
                &as_listed(f, &due),
                f.module != BINDINGS,
            ));
        }
    }
    faults
}

/// The `# Errors` section of every public function of the family names its
/// errors in the order it checks, each with its causes. Its manifest entry,
/// and that of each C function, lists them in that order with the same
/// bounds.
///
/// The order itself is read from the code by hand. The order of the C
/// functions is held to it by the `c-integration` case
/// `test_hash_order_of_checks.c`.
#[test]
fn hash_error_order_documented() {
    let mut all = family_fns();
    let count = |module: &str| all.iter().filter(|f| f.module == module).count();
    assert_eq!(
        [
            count("oxicrypt-sha"),
            count("oxicrypt-hmac"),
            count("oxicrypt-xof"),
            count(BINDINGS)
        ],
        [47, 3, 12, 46],
        "the fallible functions of the family"
    );
    let text = read_source(MANIFEST);
    let manifest = manifest_fns(&text);
    let mut faults = order_faults(&all, &manifest);
    let header = read_source(FFI_HEADER);
    for (name, _) in header_fns(&header) {
        let steps = c_steps(name).expect("a function of the table");
        let due: Vec<Cause> = steps
            .iter()
            .map(|(code, _, causes)| (*code, *causes))
            .collect();
        faults.extend(entry_fault(&manifest, FFI, name, &due, false));
    }
    assert!(faults.is_empty(), "{}", faults.join("\n"));

    // Another key bound, in one rustdoc and in one manifest entry.
    let mac = all
        .iter_mut()
        .find(|f| f.name == "Module::hmac_sha384")
        .expect("`Module::hmac_sha384` is read");
    let stated = mac.doc.clone();
    mac.doc = changed(&mac.doc, "shorter than 14 bytes", "shorter than 1 byte");
    let faults = order_faults(&all, &manifest);
    assert_eq!(faults.len(), 1, "{faults:?}");
    all.iter_mut()
        .find(|f| f.name == "Module::hmac_sha384")
        .expect("found above")
        .doc = stated;
    let other = changed(
        &text,
        "The key is under 14 or over 65,536 bytes",
        "The key is under 1 or over 65,536 bytes",
    );
    let faults = order_faults(&all, &manifest_fns(&other));
    assert_eq!(faults.len(), 1, "{faults:?}");
    // The entry of a verification without its answer for a wrong MAC.
    let mismatch = "        - name: Mismatch\n          condition: mac is not the MAC";
    let other = changed(&text, mismatch, &mismatch.replace("Mismatch", "Other"));
    let faults = order_faults(&all, &manifest_fns(&other));
    assert_eq!(faults.len(), 1, "{faults:?}");

    // Two variants of one `# Errors` section exchanged.
    let hmac = all
        .iter_mut()
        .find(|f| f.name == "Hmac::new")
        .expect("`Hmac::new` is read");
    hmac.doc = hmac
        .doc
        .replace("Error::AlgorithmRestricted", "Error::Exchanged")
        .replace("Error::InvalidInput", "Error::AlgorithmRestricted")
        .replace("Error::Exchanged", "Error::InvalidInput");
    let faults = order_faults(&all, &manifest);
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(faults[0].contains("`Hmac::new`"), "{faults:?}");
}

/// The functions among the family's services whose documentation does not say
/// when the module refuses them. The C contracts and the methods of
/// `oxicrypt` name the error state too. The functions of the module's crates
/// name the operational state, or the check that admits the self-test thread.
fn silent_on_the_state(header: &str, all: &[Documented]) -> Vec<String> {
    let mut silent = Vec::new();
    for (name, _) in header_fns(header).into_iter().filter(|(_, code)| *code) {
        let comment = header_contract(header, name).map_or("", |(comment, _)| comment);
        let flat = collapsed(comment).to_lowercase();
        if !flat
            .contains("refused whenever the module is not operational, the error state included")
        {
            silent.push(name.to_owned());
        }
    }
    for f in all {
        let errors = errors_of(f, all).unwrap_or_default();
        let stated = if f.module == BINDINGS {
            errors.contains("unless the module is operational, the error state included")
        } else {
            [
                "unless the module is operational",
                "unless [`oxicrypt_module::require_self_test_started`] admits the call",
                "outside the operational and self-test states",
            ]
            .iter()
            .any(|phrase| errors.contains(phrase))
        };
        if !stated {
            silent.push(format!("{} `{}`", f.module, f.name));
        }
    }
    silent
}

/// The documentation of every service says that a module that is not
/// operational refuses it.
#[test]
fn hash_services_document_not_operational() {
    let header = read_source(FFI_HEADER);
    let mut all = family_fns();
    let silent = silent_on_the_state(&header, &all);
    assert!(silent.is_empty(), "{silent:?}");

    let sentence = " Refused whenever the module is not operational, the error state included.\n";
    let cut = changed(&header, sentence, "\n");
    assert_eq!(silent_on_the_state(&cut, &all), ["oxi_hash_update"]);
    let update = all
        .iter_mut()
        .find(|f| f.name == "Shake::update")
        .expect("`Shake::update` is read");
    update.doc = collapsed(&update.doc)
        .replace(", the error state included", "")
        .replace("# Errors ", "# Errors\n");
    assert_eq!(
        silent_on_the_state(&header, &all),
        ["oxicrypt `Shake::update`"]
    );
}

/// The methods of `all` that return an HMAC through `oxicrypt` and whose
/// rustdoc does not name, before its errors, the verify method beside them
/// for a received MAC and `Module::secret_eq` for a caller that compares MACs
/// itself; and those whose verify method `all` lacks.
fn silent_on_verify(all: &[Documented]) -> Vec<String> {
    let mut items: Vec<(String, String, String)> = MACS
        .iter()
        .map(|hash| {
            let name = format!("Module::hmac_{hash}");
            let verify = format!("{name}_verify");
            let link = format!("[`{verify}`]");
            (name, verify, link)
        })
        .collect();
    items.push((
        "Hmac::finalize".to_owned(),
        "Hmac::verify".to_owned(),
        "[`verify`](Self::verify)".to_owned(),
    ));
    let doc_of = |name: &str| {
        all.iter()
            .find(|f| f.module == BINDINGS && f.name == name)
            .map(|f| collapsed(f.doc.split("# Errors").next().unwrap_or_default()))
    };
    items
        .into_iter()
        .filter(|(name, verify, link)| {
            let received = format!("To check a received MAC, use {link}.");
            let own = "A caller that compares MACs itself, as for a truncated one, uses \
                       [`Module::secret_eq`].";
            doc_of(verify).is_none()
                || !doc_of(name).is_some_and(|doc| doc.contains(&received) && doc.contains(own))
        })
        .map(|(name, _, _)| name)
        .collect()
}

/// The rustdoc of each `hmac_<hash>` method and of `Hmac::finalize` in
/// `oxicrypt`, eight items, names the verify method beside it as the way to
/// check a received MAC, and `Module::secret_eq` for a caller that compares
/// MACs itself.
#[test]
fn hmac_rustdoc_names_verify() {
    let mut all = family_fns();
    assert_eq!(silent_on_verify(&all), Vec::<String>::new());

    // Each item without either sentence, with the verify method of another
    // hash function, and with the sentences among its errors.
    let mut names: Vec<String> = MACS.iter().map(|h| format!("Module::hmac_{h}")).collect();
    names.push("Hmac::finalize".to_owned());
    assert_eq!(names.len(), 8);
    for name in names {
        let at = all
            .iter()
            .position(|f| f.module == BINDINGS && f.name == name)
            .unwrap_or_else(|| panic!("`{name}` is read"));
        let doc = std::mem::take(&mut all[at].doc);
        let (before, errors) = doc.split_once("# Errors").expect("it lists its errors");
        let other = if name == "Module::hmac_sha256" {
            "hmac_sha3_256_verify"
        } else {
            "hmac_sha256_verify"
        };
        for wrong in [
            collapsed(before).replace("To check a received MAC", "To check"),
            collapsed(before).replace("[`Module::secret_eq`]", "a comparison"),
            collapsed(before)
                .replace(&format!("{name}_verify"), &format!("Module::{other}"))
                .replace("`verify`", &format!("`Module::{other}`")),
            format!("# Errors {before}"),
        ] {
            assert_ne!(
                wrong,
                collapsed(before),
                "{name}: the control changed nothing"
            );
            all[at].doc = format!("{wrong}\n# Errors{errors}");
            assert_eq!(silent_on_verify(&all), [name.as_str()]);
        }
        all[at].doc = doc;
    }

    // An item whose verify method is gone.
    all.retain(|f| f.name != "Module::hmac_sha384_verify");
    assert_eq!(silent_on_verify(&all), ["Module::hmac_sha384"]);
}

// ----- the result codes -----

/// The comment above the enumerator `decl` of the C header.
fn enumerator_doc(header: &str, decl: &str) -> String {
    let (before, _) = header
        .split_once(&format!("  {decl},"))
        .unwrap_or_else(|| panic!("the header has no `{decl}`"));
    let comment = before.rfind("/*").map_or("", |at| &before[at..]);
    collapsed(comment)
}

/// The rustdoc above the line `decl` of a Rust enum.
fn variant_doc(src: &str, decl: &str) -> String {
    let lines: Vec<&str> = src.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.trim() == decl)
        .unwrap_or_else(|| panic!("no variant `{decl}`"));
    collapsed(&doc_above_line(&lines, at))
}

/// The causes this family gives four codes, by code.
const CAUSES: [(&str, u32, &[&str]); 4] = [
    (
        "InvalidInput",
        5,
        &[
            "a hash, HMAC or SHAKE handle of another type or kind",
            "a finalized hash or HMAC handle",
            "a hash, HMAC or SHAKE handle that another thread was using at a `fork`",
            "an HMAC key shorter than 14 bytes",
            "a received MAC whose length is not that of the handle's MAC",
            "a message past the length bound",
        ],
    ),
    ("OutputTooLong", 12, &["a SHAKE request above 65,536 bytes"]),
    ("TagMismatch", 22, &["a CMAC, an HMAC"]),
    ("Busy", 32, &["hash, HMAC or SHAKE handle, is in use"]),
];

/// How many causes were looked for in the three places, and which are
/// missing.
fn result_code_faults(header: &str, ffi: &str, bindings: &str) -> (usize, Vec<String>) {
    let screaming = |name: &str| {
        name.chars()
            .enumerate()
            .flat_map(|(i, c)| {
                let split = i > 0 && c.is_ascii_uppercase();
                split
                    .then_some('_')
                    .into_iter()
                    .chain([c.to_ascii_uppercase()])
            })
            .collect::<String>()
    };
    let mut asserted = 0;
    let mut missing = Vec::new();
    for (code, value, causes) in CAUSES {
        let places = [
            (
                FFI_HEADER,
                enumerator_doc(header, &format!("OXI_RESULT_{} = {value}", screaming(code))),
            ),
            ("OxiResult", variant_doc(ffi, &format!("{code} = {value},"))),
            (
                "oxicrypt::Error",
                variant_doc(bindings, &format!("{code},")),
            ),
        ];
        for (place, doc) in places {
            for cause in causes {
                asserted += 1;
                if !doc.contains(cause) {
                    missing.push(format!("{place}: {code} does not name {cause:?}"));
                }
            }
        }
    }
    (asserted, missing)
}

/// The documentation of the four result codes the family shares with others
/// names its nine causes, in the header, in `OxiResult` and in
/// `oxicrypt::Error`.
#[test]
fn hash_result_codes_documented() {
    let header = read_source(FFI_HEADER);
    let ffi = read_source("crates/oxicrypt-ffi/src/error.rs");
    let bindings = read_source("oxicrypt/src/error.rs");
    let (asserted, missing) = result_code_faults(&header, &ffi, &bindings);
    assert_eq!(asserted, 27);
    assert!(missing.is_empty(), "{}", missing.join("\n"));

    let cut = changed(&header, "an HMAC key shorter than 14 bytes", "a key");
    let (_, missing) = result_code_faults(&cut, &ffi, &bindings);
    assert_eq!(missing.len(), 1, "{missing:?}");
    let cut = changed(&bindings, "a CMAC, an HMAC", "a CMAC");
    let (_, missing) = result_code_faults(&header, &ffi, &cut);
    assert_eq!(missing.len(), 1, "{missing:?}");
}

// ----- the manifest -----

/// The entries of the manifest that are not of functions: the handle types of
/// C and Rust, their kinds, and the digest lengths.
const MANIFEST_ITEMS: [(&str, &str); 19] = [
    (FFI, "OxiHash"),
    (FFI, "OxiHmac"),
    (FFI, "OxiShake"),
    (BINDINGS, "Hash"),
    (BINDINGS, "Hmac"),
    (BINDINGS, "Shake"),
    (BINDINGS, "HashKind"),
    (BINDINGS, "HmacKind"),
    (BINDINGS, "ShakeKind"),
    (BINDINGS, "SHA224_LEN"),
    (BINDINGS, "SHA256_LEN"),
    (BINDINGS, "SHA384_LEN"),
    (BINDINGS, "SHA512_LEN"),
    (BINDINGS, "SHA512_224_LEN"),
    (BINDINGS, "SHA512_256_LEN"),
    (BINDINGS, "SHA3_224_LEN"),
    (BINDINGS, "SHA3_256_LEN"),
    (BINDINGS, "SHA3_384_LEN"),
    (BINDINGS, "SHA3_512_LEN"),
];

/// The public methods of `oxicrypt`'s handles that cannot fail.
fn infallible_methods() -> Vec<String> {
    pub_fns(&read_source(BINDINGS_HASH))
        .into_iter()
        .filter(|f| !f.fallible && !f.hidden)
        .map(|f| f.name)
        .collect()
}

/// What the manifest `text` lacks of the family.
fn manifest_gaps(text: &str) -> Vec<String> {
    let manifest = manifest_fns(text);
    let mut gaps = Vec::new();
    let header = read_source(FFI_HEADER);
    let c_fns = header_fns(&header)
        .into_iter()
        .map(|(name, code)| (FFI, name.to_owned(), code));
    let rust_fns = family_fns().into_iter().flat_map(|f| {
        manifest_names(&f)
            .into_iter()
            .map(move |n| (f.module, n, true))
    });
    let infallible = infallible_methods()
        .into_iter()
        .map(|name| (BINDINGS, name, false));
    for (module, name, fallible) in c_fns.chain(rust_fns).chain(infallible) {
        let rows: Vec<usize> = manifest
            .iter()
            .filter(|e| e.module == module && e.name == name)
            .map(|e| e.rows.len())
            .collect();
        if rows.len() != 1 || (rows[0] > 0) != fallible {
            gaps.push(format!("{module} `{name}`: entries with {rows:?} errors"));
        }
    }
    for (module, name) in MANIFEST_ITEMS {
        let module_line = format!("    module: {module}");
        let entries = text
            .split("\n  - name: ")
            .filter(|e| e.lines().next() == Some(name) && e.lines().any(|l| l == module_line))
            .count();
        if entries != 1 {
            gaps.push(format!("{module} `{name}`: not one entry"));
        }
    }
    gaps
}

/// The manifest has one entry for every function of the family that can
/// fail, with its errors, for every method of `oxicrypt` that cannot, and for
/// every type and length it adds. The coverage
/// baseline excuses no item of the family, and still lists the SP 800-185
/// items of `oxicrypt-xof`, which are not of it.
#[test]
fn hash_manifest_entries_complete() {
    let text = read_source(MANIFEST);
    let gaps = manifest_gaps(&text);
    assert!(gaps.is_empty(), "{}", gaps.join("\n"));
    assert_eq!(infallible_methods(), ["Hash::digest_len", "Hmac::mac_len"]);
    for name in ["HmacSha384::new", "Hash::digest_len"] {
        let cut = changed(
            &text,
            &format!("  - name: \"{name}\"\n"),
            "  - name: \"Other::new\"\n",
        );
        assert_eq!(manifest_gaps(&cut).len(), 1, "{name}");
    }

    let baseline = read_source("docs/llm-api-manifest/coverage-baseline.txt");
    let excused = |line: &&str| {
        let shake = |item: &str| {
            item.starts_with("Shake")
                || item.starts_with("shake")
                || ["self_test_128", "self_test_256"].contains(&item)
        };
        line.starts_with("oxicrypt-sha ")
            || line.starts_with("oxicrypt-hmac ")
            || (line.starts_with("oxicrypt-xof ") && line.split([' ', ':']).any(shake))
    };
    assert_eq!(baseline.lines().filter(excused).count(), 0);
    assert!(excused(&"oxicrypt-xof fn self_test_128"));
    assert!(!excused(&"oxicrypt-xof fn self_test_kmac128"));
    assert!(baseline.contains("\noxicrypt-xof fn self_test_kmac128\n"));
}

// ----- the documents for users -----

/// The names of the handle types and of the SHAKE functions.
const FOR_USERS: [&str; 5] = [
    "OxiHash",
    "OxiHmac",
    "OxiShake",
    "oxi_shake128",
    "oxi_shake_squeeze",
];
const USER_DOCUMENTS: [&str; 4] = [
    "docs/c-api-design.md",
    "docs/api.md",
    "docs/usage.md",
    "README.md",
];

/// The names of [`FOR_USERS`] that `text` lacks.
fn unnamed(text: &str) -> Vec<&'static str> {
    FOR_USERS
        .into_iter()
        .filter(|name| !text.contains(name))
        .collect()
}

/// Each document for users names the three handle types, `oxi_shake128` and
/// `oxi_shake_squeeze`. What it says of them is not read.
#[test]
fn hash_user_docs_describe_handles() {
    for file in USER_DOCUMENTS {
        assert_eq!(unnamed(&read_source(file)), [""; 0], "{file}");
    }
    let text = read_source(USER_DOCUMENTS[0]).replace("OxiHmac", "");
    assert_eq!(unnamed(&text), ["OxiHmac"]);
}

/// The calls of `oxi_sha256` in `text`, and the lines among them that drop
/// the result: the call stands alone on its statement, behind at most the
/// name of the library or a cast to `void`.
fn sha256_calls(text: &str) -> (usize, Vec<&str>) {
    let mut calls = 0;
    let mut dropped = Vec::new();
    for line in text.lines() {
        for (at, _) in line.match_indices("oxi_sha256(") {
            let before = &line[..at];
            let statement = before
                .rsplit([';', '{', '}'])
                .next()
                .unwrap_or(before)
                .trim_start();
            // `int oxi_sha256(...)`, in C or in a declaration string.
            if statement.ends_with("int ") {
                continue;
            }
            calls += 1;
            let discarded = statement
                .split_whitespace()
                .collect::<String>()
                .starts_with("(void)");
            // `return oxi_sha256(...)` has a space where a receiver has none.
            let alone = statement
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
            if discarded || alone {
                dropped.push(line);
            }
        }
    }
    (calls, dropped)
}

/// The lines of the fenced code blocks of the Markdown `text`.
fn fenced(text: &str) -> String {
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            inside = !inside;
        } else if inside {
            out.push(line);
        }
    }
    out.join("\n")
}

/// No example or document calls `oxi_sha256` and drops the result code.
#[test]
fn sha256_examples_check_return_code() {
    let endings = [".c", ".py", ".go", ".js", ".java", ".cs", ".rs", ".md"];
    let mut files = files_under("examples", &endings);
    files.extend(files_under("docs", &[".md"]));
    files.push(("README.md".to_owned(), read_source("README.md")));
    let markdown = |file: &str| Path::new(file).extension().is_some_and(|e| e == "md");
    for (_, text) in files.iter_mut().filter(|(file, _)| markdown(file)) {
        *text = fenced(text);
    }
    let mut calls = 0;
    for (file, text) in &files {
        let (found, dropped) = sha256_calls(text);
        assert!(dropped.is_empty(), "{file}: {dropped:?}");
        calls += found;
    }
    // Two in `README.md`, and those of the C, Python and Go examples and of
    // the document beside each.
    assert_eq!(calls, 8, "the calls of `oxi_sha256` read");
    let readme = &files.last().expect("the file pushed above").1;
    assert_eq!(sha256_calls(readme).0, 2);

    // The wrapped calls of the other examples check through one function.
    for (file, checked) in [
        (
            "examples/csharp/Program.cs",
            "Check(\"oxi_sha256\", Oxi.Sha256(",
        ),
        (
            "examples/java/Example.java",
            "check(\"oxi_sha256\", call(\"oxi_sha256\",",
        ),
        (
            "examples/node/example.js",
            "check('oxi_sha256', oxi.sha256(",
        ),
        (
            "examples/rust/library/src/main.rs",
            "module.sha256(b\"abc\").map_err(failed(\"oxi_sha256\"))?",
        ),
    ] {
        assert!(read_source(file).contains(checked), "{file}: {checked}");
    }

    for dropped in [
        "lib.oxi_sha256(b\"abc\", 3, out)",
        "    oxi_sha256((const unsigned char *)\"abc\", 3, out);",
        "int main(void) { (void)oxi_sha256(d, 3, out); }",
        "(void) oxi_sha256((const unsigned char *)\"abc\", 3, out);",
        "    ( void ) oxi_sha256(d, 3, out);",
    ] {
        assert_eq!(sha256_calls(dropped).1.len(), 1, "{dropped}");
    }
    for kept in [
        "if (oxi_sha256(d, 3, out) != 0) return 1;",
        "assert lib.oxi_sha256(b\"abc\", 3, out) == 0",
        "return oxi_sha256(d, 3, out);",
        "int rc = oxi_sha256(d, 3, out);",
    ] {
        assert_eq!(sha256_calls(kept), (1, Vec::new()), "{kept}");
    }
    assert_eq!(
        sha256_calls("int oxi_sha256(const uint8_t *d, uintptr_t n, uint8_t *out);"),
        (0, Vec::new())
    );
}

// ----- the setting and the implementation list in C -----

/// The C functions of the setting and of the list, each with the bullets of
/// its header comment in order: the value or code, and words of its condition.
const SETTING_CONTRACTS: [(&str, &[(&str, &str)]); 4] = [
    (
        "int oxi_init_accel(",
        &[
            ("OxiResult::InvalidInput", "`profile` is not 0 to 3"),
            ("OxiResult::InvalidInput", "`acceleration` is not 0 or 1"),
            ("OxiResult::Ok", "the module is operational"),
            ("OxiResult::SelfTestFailed", "a self-test this call ran"),
            ("OxiResult::NotOperational", "in its error state"),
        ],
    ),
    (
        "int oxi_active_acceleration(",
        &[("0", "before initialisation"), ("1", "on")],
    ),
    ("uintptr_t oxi_implementation_count(", &[]),
    (
        "int oxi_implementation_info(",
        &[
            ("OxiResult::NullPointer", "`algorithm`, `name` or `status`"),
            ("OxiResult::InvalidInput", "`index` is not below the count"),
            ("OxiResult::NotOperational", "is not operational"),
            ("OxiResult::Ok", "were written"),
        ],
    ),
];

fn setting_contract_faults(header: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (declaration, due) in SETTING_CONTRACTS {
        let Some((before, _)) = header.split_once(&format!("\n{declaration}")) else {
            out.push(format!("{declaration} is not declared"));
            continue;
        };
        let comment = before.rsplit("/*\n").next().unwrap_or_default();
        // Each bullet as its code and its text. The arguments and the written
        // values are bullets too, and stand before the sentence on what the
        // function returns.
        let returns = comment
            .rfind("The two arguments are checked first, in this order")
            .or_else(|| comment.rfind("Returns"))
            .map_or("", |at| &comment[at..]);
        let stated: Vec<(String, String)> = returns
            .split("\n - ")
            .skip(1)
            .filter_map(|bullet| {
                let bullet = bullet.split("\n\n").next()?;
                let (code, text) = bullet.split_once(" — ")?;
                let code = code.trim_matches(['[', ']', '`']);
                Some((code.to_owned(), collapsed(text)))
            })
            .collect();
        let agrees = stated.len() == due.len()
            && stated
                .iter()
                .zip(due)
                .all(|((code, text), (is, words))| code == is && text.contains(words));
        if !agrees {
            out.push(format!("{declaration} states {stated:?}"));
        }
        let any_state = [
            "int oxi_active_acceleration(",
            "uintptr_t oxi_implementation_count(",
        ];
        if any_state.contains(&declaration) && !comment.contains("Accepted in every module state") {
            out.push(format!("{declaration} does not say when it is accepted"));
        }
    }
    out
}

/// The header comment of each function of the setting and of the list states
/// its codes in the order the function checks.
#[test]
fn module_setting_header_contracts() {
    let header = read_source(FFI_HEADER);
    assert_eq!(setting_contract_faults(&header), Vec::<String>::new());
    let dropped = changed(
        &header,
        " - [`OxiResult::InvalidInput`] — `index` is not below the count.\n",
        "",
    );
    let faults = setting_contract_faults(&dropped);
    assert_eq!(faults.len(), 1, "{faults:?}");
    assert!(faults[0].starts_with("int oxi_implementation_info( states"));
}

// ----- what the PRD defers -----

/// What `prd/hash-and-hmac.md` defers and `roadmap` does not hold, or does
/// not hold on one line.
fn deferral_faults(roadmap: &str) -> Vec<String> {
    let mut out = Vec::new();
    let one = |out: &mut Vec<String>, what: &str, words: &[&str]| {
        let found = roadmap
            .lines()
            .filter(|line| words.iter().all(|word| line.contains(word)))
            .count();
        if found != 1 {
            out.push(format!("{what}: {found} lines"));
        }
    };
    for name in [
        "entropy", "eddsa", "ecdsa", "rsa", "ml-kem", "ml-dsa", "slh-dsa", "lms", "xmss",
    ] {
        one(&mut out, name, &[&format!("  - `oxicrypt-{name}`: ")]);
    }
    one(
        &mut out,
        "by-value forms",
        &["  - Remove the by-value `finalize` and `finalize_with`"],
    );
    one(
        &mut out,
        "squeeze forms",
        &["  - Remove the hidden squeeze forms that return nothing"],
    );
    one(
        &mut out,
        "the entry of the into forms",
        &["written into caller storage", "prd/hash-and-hmac.md"],
    );
    one(
        &mut out,
        "eight-way permutation",
        &[
            "docs/design/avx2-keccak.md",
            "eight-way permutation",
            "new operation",
        ],
    );
    one(
        &mut out,
        "batched matrix expansion",
        &[
            "ML-DSA",
            "self-test of the batched expansion",
            "`accel-keccak` of `oxicrypt-ml-dsa` may be on",
        ],
    );
    let aarch64 = "each aarch64 path arrives by the steps of \"Adding an implementation\"";
    if !collapsed(roadmap).contains(aarch64) {
        out.push("ARMv8 paths".to_owned());
    }
    out
}

#[test]
fn roadmap_lists_hash_deferrals() {
    let roadmap = read_source("ROADMAP.md");
    assert_eq!(deferral_faults(&roadmap), Vec::<String>::new());
    let without = |words: &str| -> Vec<String> {
        let kept: Vec<&str> = roadmap
            .lines()
            .filter(|line| !line.contains(words))
            .collect();
        assert!(kept.len() < roadmap.lines().count(), "{words}");
        deferral_faults(&kept.join("\n"))
    };
    assert_eq!(without("  - `oxicrypt-lms`: "), ["lms: 0 lines"]);
    assert_eq!(
        without("ML-DSA: the batched matrix expansion"),
        ["batched matrix expansion: 0 lines"]
    );
}

// ----- the number of exported functions -----

/// `docs/design/rust-bindings.md`, `ROADMAP.md` and
/// `oxicrypt/src/sys_inventory.rs` state the number of exported functions the
/// header declares.
#[test]
fn documented_export_counts_match_the_header() {
    let header = read_source(FFI_HEADER);
    let declared = header
        .lines()
        .filter(|line| line.starts_with(|c: char| c.is_ascii_alphabetic()))
        .filter(|line| !line.starts_with("typedef"))
        .filter(|line| line.contains(" oxi_") || line.contains("*lama_manifest("))
        .filter(|line| line.contains('('))
        .count();
    let interface = declared - 1;
    let stated = [
        (
            "docs/design/rust-bindings.md",
            format!("all {declared} exported symbols ({interface} `oxi_*` and `lama_manifest`)"),
        ),
        ("ROADMAP.md", format!("{declared} exported C functions")),
        (
            "oxicrypt/src/sys_inventory.rs",
            format!("{declared} functions"),
        ),
    ];
    for (file, statement) in stated {
        let text = collapsed(&read_source(file));
        assert!(text.contains(&statement), "{file}: {statement}");
    }
}
