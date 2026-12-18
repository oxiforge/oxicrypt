//! The ABI pin: the committed header must declare every function of
//! `abi/v<OXI_ABI_VERSION>.txt` with exactly the recorded parameter and
//! return types, and every recorded status code with its recorded value; the
//! file must list every function and status code the header declares; and
//! the file's frozen first lines must still have the count and digest
//! recorded here, so a recorded line cannot be edited to follow a break.
//!
//! A removed or changed function, or a renumbered status code, therefore
//! fails here until `OXI_ABI_VERSION` moves and a new inventory is started;
//! an addition fails until its line is appended. The header is generated
//! from this crate's source by cbindgen and checked for drift, so it is the
//! interface the library exports. Output sizes and the meaning of each
//! function are not in the inventory: the Rust binding's size and
//! known-answer tests pin the sizes it uses, and the rest is not checked.

#![allow(
    clippy::panic,
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::string_slice
)]

use std::collections::BTreeSet;
use std::path::Path;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn norm_type(t: &str) -> String {
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    let t = t.replace(" *", "*").replace('*', " *");
    t.replace("* *", "**").trim().to_owned()
}

/// The frozen first lines of each inventory: their count, and the FNV-1a
/// 64-bit digest of those lines, each followed by a newline. The digest
/// guards against an accidental edit, not a deliberate one.
fn frozen(abi: i32) -> Option<(usize, u64)> {
    match abi {
        1 => Some((316, 0xe5b4_7830_6154_6473)),
        2 => Some((327, 0x5735_146b_5c28_b336)),
        3 => Some((348, 0xdd18_7fce_24d5_bce7)),
        4 => Some((354, 0x4b00_318f_ab17_f8d7)),
        _ => None,
    }
}

fn fnv1a64(lines: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for line in lines {
        for byte in line.bytes().chain(core::iter::once(b'\n')) {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// `name(type, …) -> ret` for each function the header declares, and
/// `OXI_RESULT_NAME = value` for each status code.
pub(crate) fn header_signatures(header: &str) -> BTreeSet<String> {
    let mut out: BTreeSet<String> = header
        .lines()
        .filter_map(|l| {
            let l = l.trim().trim_end_matches(',');
            let (name, value) = l.split_once(" = ")?;
            (name.starts_with("OXI_RESULT_") && value.parse::<i64>().is_ok())
                .then(|| format!("{name} = {value}"))
        })
        .collect();
    out.append(&mut function_signatures(header));
    out
}

/// `name(type, …) -> ret` for each function the header declares.
fn function_signatures(header: &str) -> BTreeSet<String> {
    let mut text = String::new();
    let mut rest = header;
    while let Some(start) = rest.find("/*") {
        text.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("closed comment");
        rest = &rest[start + end + 2..];
    }
    text.push_str(rest);
    let text: String = text
        .lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ");
    let open = "extern \"C\" {";
    let body = &text[text.find(open).expect("extern block") + open.len()..];
    let mut out = BTreeSet::new();
    for decl in body.split(';') {
        let decl = decl.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some(paren) = decl.find('(') else {
            continue;
        };
        let head = &decl[..paren];
        let split = head
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let (returns, name) = head.split_at(split);
        let params = decl[paren + 1..decl.rfind(')').expect("closing paren")].trim();
        let params: Vec<String> = if params == "void" {
            Vec::new()
        } else {
            params
                .split(',')
                .map(|p| {
                    let p = p.trim();
                    let cut = p
                        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .expect("a typed parameter");
                    norm_type(&p[..=cut])
                })
                .collect()
        };
        out.insert(format!(
            "{name}({}) -> {}",
            params.join(", "),
            norm_type(returns)
        ));
    }
    out
}

/// The recorded lines of `abi/v<n>.txt`, in file order.
fn inventory_lines(n: i32) -> Vec<String> {
    read(&format!("abi/v{n}.txt"))
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn inventory(n: i32) -> BTreeSet<String> {
    inventory_lines(n).into_iter().collect()
}

/// Whether the first lines of `lines` are the frozen ones of ABI `abi`.
fn frozen_prefix_holds(abi: i32, lines: &[String]) -> bool {
    let (count, digest) = frozen(abi).expect("a frozen record for this ABI");
    lines.len() >= count && fnv1a64(&lines[..count]) == digest
}

#[test]
fn the_frozen_lines_of_the_inventory_are_unchanged() {
    let lines = inventory_lines(crate::OXI_ABI_VERSION);
    assert!(
        frozen_prefix_holds(crate::OXI_ABI_VERSION, &lines),
        "the first {:?} lines of abi/v{}.txt were edited or removed; they are frozen. \
         A change that needs that raises OXI_ABI_VERSION and starts a new inventory",
        frozen(crate::OXI_ABI_VERSION).map(|f| f.0),
        crate::OXI_ABI_VERSION
    );

    // Positive controls: an edited line, a removed line and a reordering are
    // each caught; an appended line is not.
    let mut edited = lines.clone();
    let target = (120..lines.len())
        .find(|&i| lines[i].ends_with("-> int"))
        .expect("a function returning int past line 120");
    edited[target] = edited[target].replace("-> int", "-> int64_t");
    assert_ne!(edited, lines, "the control edit changed nothing");
    assert!(!frozen_prefix_holds(crate::OXI_ABI_VERSION, &edited));
    let mut removed = lines.clone();
    removed.remove(5);
    assert!(!frozen_prefix_holds(crate::OXI_ABI_VERSION, &removed));
    let mut swapped = lines.clone();
    swapped.swap(0, 1);
    assert!(!frozen_prefix_holds(crate::OXI_ABI_VERSION, &swapped));
    let mut appended = lines.clone();
    appended.push("oxi_new_function() -> int".to_owned());
    assert!(frozen_prefix_holds(crate::OXI_ABI_VERSION, &appended));
}

/// The recorded signatures the header no longer declares as recorded.
fn broken(header: &BTreeSet<String>, recorded: &BTreeSet<String>) -> Vec<String> {
    recorded.difference(header).cloned().collect()
}

#[test]
fn the_header_keeps_every_recorded_signature_at_this_abi() {
    let header = header_signatures(&read("include/oxicrypt.h"));
    let recorded = inventory(crate::OXI_ABI_VERSION);
    assert!(
        recorded.len() > 200,
        "parsed only {} inventory lines",
        recorded.len()
    );

    // Positive control: one changed signature, one removed signature and one
    // renumbered status code are found.
    let mut altered = header.clone();
    assert!(altered.remove("oxi_sha384(const uint8_t *, uintptr_t, uint8_t *) -> int"));
    altered.insert("oxi_sha384(const uint8_t *, uint32_t, uint8_t *) -> int".to_owned());
    assert!(altered.remove("oxi_abi_version() -> int"));
    assert!(altered.remove("OXI_RESULT_TAG_MISMATCH = 22"));
    altered.insert("OXI_RESULT_TAG_MISMATCH = 29".to_owned());
    assert_eq!(broken(&altered, &recorded).len(), 3);

    let broken = broken(&header, &recorded);
    assert!(
        broken.is_empty(),
        "functions removed or changed while OXI_ABI_VERSION is {}: {broken:#?}\n\
         A change that breaks compatibility raises OXI_ABI_VERSION and starts a new abi/v<n>.txt",
        crate::OXI_ABI_VERSION
    );
}

#[test]
fn every_header_function_is_recorded() {
    let header = header_signatures(&read("include/oxicrypt.h"));
    let recorded = inventory(crate::OXI_ABI_VERSION);
    let unrecorded: Vec<_> = header.difference(&recorded).collect();
    assert!(
        unrecorded.is_empty(),
        "append these to abi/v{}.txt (adding a function does not change the ABI): {unrecorded:#?}",
        crate::OXI_ABI_VERSION
    );
}

/// The twelve SLH-DSA parameter sets, as the C function names spell them.
const SLH_DSA_SETS: [&str; 12] = [
    "sha2_128s",
    "sha2_128f",
    "sha2_192s",
    "sha2_192f",
    "sha2_256s",
    "sha2_256f",
    "shake_128s",
    "shake_128f",
    "shake_192s",
    "shake_192f",
    "shake_256s",
    "shake_256f",
];

/// The text of the comment that immediately precedes the declaration
/// `int <name>(` or `void <name>(` in `header`, with only whitespace
/// between them.
fn doc_comment<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    let decl = header
        .find(&format!("\nint {name}("))
        .or_else(|| header.find(&format!("\nvoid {name}(")))?;
    let body = header[..decl].trim_end().strip_suffix("*/")?;
    let start = body.rfind("/*")?;
    Some(&body[start + 2..])
}

/// Whether `doc` says the function is deprecated, names `replacement` and
/// names ABI `next` as the one that removes it.
fn names_its_replacement(doc: &str, replacement: &str, next: i32) -> bool {
    let words: Vec<&str> = doc
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !(c.is_alphanumeric() || c == '_')))
        .collect();
    let next = next.to_string();
    words.contains(&"Deprecated")
        && words.contains(&replacement)
        && words.windows(2).any(|w| w == ["ABI", next.as_str()])
}

/// Each seed-taking `oxi_slh_dsa_<set>_keygen` keeps its declaration, and
/// its header comment marks it deprecated, names the `_keygen_rbg` function
/// of the same set and names the next ABI number as the one that removes it
/// (FIPS 205 §9 requires the module to generate the seeds).
#[test]
fn slh_dsa_deprecations_name_their_replacements() {
    let header = read("include/oxicrypt.h");
    let next = crate::OXI_ABI_VERSION + 1;
    let mut checked = 0;
    for set in SLH_DSA_SETS {
        let name = format!("oxi_slh_dsa_{set}_keygen");
        let doc = doc_comment(&header, &name).unwrap_or_else(|| panic!("{name}: no comment"));
        let replacement = format!("{name}_rbg");
        assert!(
            header.contains(&format!("\nint {replacement}(")),
            "{replacement} is not declared"
        );
        assert!(
            names_its_replacement(doc, &replacement, next),
            "{name}: the comment must say Deprecated, name {replacement} and name ABI {next}:\n{doc}"
        );
        checked += 1;
    }
    assert_eq!(checked, 12);

    // Positive controls: the sibling set's replacement, a later ABI and a
    // comment without the word are each refused.
    let doc = doc_comment(&header, "oxi_slh_dsa_sha2_128f_keygen").expect("comment");
    assert!(names_its_replacement(
        doc,
        "oxi_slh_dsa_sha2_128f_keygen_rbg",
        next
    ));
    assert!(!names_its_replacement(
        doc,
        "oxi_slh_dsa_sha2_128s_keygen_rbg",
        next
    ));
    assert!(!names_its_replacement(
        doc,
        "oxi_slh_dsa_sha2_128f_keygen_rbg",
        next + 1
    ));
    let undeprecated = doc.replace("Deprecated", "Note");
    assert!(!names_its_replacement(
        &undeprecated,
        "oxi_slh_dsa_sha2_128f_keygen_rbg",
        next
    ));
    assert_eq!(
        doc_comment("/* a */\nint oxi_x(void);", "oxi_x"),
        Some(" a ")
    );
    assert_eq!(
        doc_comment("/* a */\nint y;\nint oxi_x(void);", "oxi_x"),
        None
    );
}

/// `oxi_hkdf_sha512_extract` and `oxi_hkdf_sha512_expand` keep their
/// declarations, and each header comment marks the function deprecated,
/// names `oxi_hkdf_sha512` and names the next ABI number as the one that
/// removes it (SP 800-56C Rev. 2 §5.3: the PRK is not an output).
#[test]
fn hkdf_sha512_deprecations_name_their_replacement() {
    let header = read("include/oxicrypt.h");
    let next = crate::OXI_ABI_VERSION + 1;
    let replacement = "oxi_hkdf_sha512";
    assert!(
        header.contains(&format!("\nint {replacement}(")),
        "{replacement} is not declared"
    );
    let mut checked = 0;
    for name in ["oxi_hkdf_sha512_extract", "oxi_hkdf_sha512_expand"] {
        let doc = doc_comment(&header, name).unwrap_or_else(|| panic!("{name}: no comment"));
        assert!(
            names_its_replacement(doc, replacement, next),
            "{name}: the comment must say Deprecated, name {replacement} and name ABI {next}:\n{doc}"
        );
        // Positive controls: a comment without the word, another
        // replacement and a later ABI are each refused.
        let undeprecated = doc.replace("Deprecated", "Note");
        assert!(!names_its_replacement(&undeprecated, replacement, next));
        assert!(!names_its_replacement(doc, "oxi_hkdf_sha384", next));
        assert!(!names_its_replacement(doc, replacement, next + 1));
        checked += 1;
    }
    assert_eq!(checked, 2);
}

/// The nine typed DRBG handles, as the C function names spell them, with
/// the name of the generate function of each.
const TYPED_DRBGS: [(&str, &str); 9] = [
    ("oxi_hmac_drbg_sha256", "generate"),
    ("oxi_hmac_drbg_sha384", "generate"),
    ("oxi_hmac_drbg_sha512", "generate"),
    ("oxi_hash_drbg_sha256", "generate"),
    ("oxi_hash_drbg_sha384", "generate"),
    ("oxi_hash_drbg_sha512", "generate"),
    ("oxi_ctr_drbg_aes128", "generate_df"),
    ("oxi_ctr_drbg_aes192", "generate_df"),
    ("oxi_ctr_drbg_aes256", "generate_df"),
];

/// Each of the 45 typed DRBG handle functions keeps its declaration, and
/// its header comment marks it deprecated, names the `OxiDrbg` function
/// that replaces it and names the next ABI number as the one that removes
/// it.
#[test]
fn typed_drbg_functions_deprecated() {
    let header = read("include/oxicrypt.h");
    let next = crate::OXI_ABI_VERSION + 1;
    let mut checked = 0;
    for (prefix, generate) in TYPED_DRBGS {
        let pairs = [
            (format!("{prefix}_new"), format!("{prefix}_new_rbg")),
            (
                format!("{prefix}_instantiate_from_module"),
                "oxi_drbg_instantiate".to_owned(),
            ),
            (
                format!("{prefix}_reseed_from_module"),
                "oxi_drbg_reseed".to_owned(),
            ),
            (
                format!("{prefix}_{generate}"),
                "oxi_drbg_generate".to_owned(),
            ),
            (format!("{prefix}_free"), "oxi_drbg_free".to_owned()),
        ];
        for (name, replacement) in pairs {
            let doc = doc_comment(&header, &name).unwrap_or_else(|| panic!("{name}: no comment"));
            assert!(
                doc_comment(&header, &replacement).is_some(),
                "{replacement} is not declared"
            );
            assert!(
                names_its_replacement(doc, &replacement, next),
                "{name}: the comment must say Deprecated, name {replacement} and name ABI {next}:\n{doc}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 45);

    // Positive controls: a comment without the replacement's name, without
    // the word, or with a later ABI is refused, and a `void` declaration is
    // found.
    let doc = doc_comment(&header, "oxi_hash_drbg_sha384_reseed_from_module").expect("comment");
    assert!(names_its_replacement(doc, "oxi_drbg_reseed", next));
    let unnamed = doc.replace("oxi_drbg_reseed", "the shared handle's reseed");
    assert!(!names_its_replacement(&unnamed, "oxi_drbg_reseed", next));
    let undeprecated = doc.replace("Deprecated", "Note");
    assert!(!names_its_replacement(
        &undeprecated,
        "oxi_drbg_reseed",
        next
    ));
    assert!(!names_its_replacement(doc, "oxi_drbg_reseed", next + 1));
    assert!(!names_its_replacement(doc, "oxi_drbg_generate", next));
    assert_eq!(
        doc_comment("/* a */\nvoid oxi_x(void);", "oxi_x"),
        Some(" a ")
    );
}

/// The text of the ABI 5 entry of a roadmap: from its `**ABI 5 cutover.**`
/// bullet to the next top-level bullet or heading.
fn abi5_entry(roadmap: &str) -> Option<&str> {
    let start = roadmap.find("- **ABI 5 cutover.**")?;
    let rest = &roadmap[start..];
    let next_bullet = rest[1..].find("\n- ").map(|i| i + 1);
    let next_heading = rest.find("\n#");
    let end = next_bullet
        .into_iter()
        .chain(next_heading)
        .min()
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Expands each `{a,b}` group of a backticked name into one name per
/// alternative.
fn expand_braces(name: &str) -> Vec<String> {
    match (name.find('{'), name.find('}')) {
        (Some(open), Some(close)) if open < close => name[open + 1..close]
            .split(',')
            .flat_map(|alt| expand_braces(&format!("{}{alt}{}", &name[..open], &name[close + 1..])))
            .collect(),
        _ => vec![name.to_owned()],
    }
}

/// Whether the ABI 5 entry of `roadmap` has a line removing the typed DRBG
/// handle functions that names each of their five functions and each of
/// the nine DRBG prefixes of [`TYPED_DRBGS`], and no other prefix.
fn roadmap_lists_typed_drbgs(roadmap: &str) -> bool {
    let Some(entry) = abi5_entry(roadmap) else {
        return false;
    };
    let Some(line) = entry
        .lines()
        .find(|l| l.contains("45 typed DRBG handle functions"))
    else {
        return false;
    };
    let names: BTreeSet<String> = line
        .split('`')
        .skip(1)
        .step_by(2)
        .flat_map(expand_braces)
        .collect();
    let functions = [
        "_new",
        "_instantiate_from_module",
        "_reseed_from_module",
        "_generate",
        "_generate_df",
        "_free",
    ];
    let prefixes: BTreeSet<String> = names
        .iter()
        .filter(|n| n.starts_with("oxi_") && n.contains("_drbg_"))
        .cloned()
        .collect();
    let want: BTreeSet<String> = TYPED_DRBGS.iter().map(|(p, _)| (*p).to_owned()).collect();
    functions.iter().all(|f| names.contains(*f)) && prefixes == want
}

/// The ABI 5 entry of `ROADMAP.md` lists the 45 typed DRBG handle
/// functions the header marks deprecated.
#[test]
fn roadmap_abi5_entry_lists_typed_drbg_functions() {
    let roadmap = read("../../ROADMAP.md");
    assert!(
        roadmap_lists_typed_drbgs(&roadmap),
        "the ABI 5 entry of ROADMAP.md must list the 45 typed DRBG handle functions"
    );

    // Positive controls: the entry without the line, the line outside the
    // ABI 5 entry, a prefix missing, and a function missing are refused.
    let line = abi5_entry(&roadmap)
        .and_then(|e| {
            e.lines()
                .find(|l| l.contains("45 typed DRBG handle functions"))
        })
        .expect("the line");
    let removed = roadmap.replacen(&format!("{line}\n"), "", 1);
    assert_ne!(removed, roadmap);
    assert!(!roadmap_lists_typed_drbgs(&removed));
    let moved = format!("{removed}\n## Elsewhere\n\n{line}\n");
    assert!(!roadmap_lists_typed_drbgs(&moved));
    let no_prefix = roadmap.replacen("{aes128,aes192,aes256}", "{aes128,aes192}", 1);
    assert_ne!(no_prefix, roadmap);
    assert!(!roadmap_lists_typed_drbgs(&no_prefix));
    let no_function = roadmap.replacen("`_reseed_from_module`", "reseed", 1);
    assert_ne!(no_function, roadmap);
    assert!(!roadmap_lists_typed_drbgs(&no_function));
    assert_eq!(
        expand_braces("oxi_hash_drbg_{sha256,sha384}"),
        ["oxi_hash_drbg_sha256", "oxi_hash_drbg_sha384"]
    );
}

#[test]
fn the_signature_parser_reads_the_header_shapes() {
    let header = "extern \"C\" {\n/* doc */\nint oxi_x(OxiAes256Key **out_handle, const uint8_t *key);\n\
                  const char *lama_manifest(void);\nvoid oxi_f(OxiAes256Key *handle);\n}\n";
    let got = function_signatures(header);
    let want: BTreeSet<String> = [
        "oxi_x(OxiAes256Key **, const uint8_t *) -> int",
        "lama_manifest() -> const char *",
        "oxi_f(OxiAes256Key *) -> void",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert_eq!(got, want);
}
