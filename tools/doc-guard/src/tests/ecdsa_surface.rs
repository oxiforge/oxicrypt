//! What `oxicrypt-ecdsa` and `oxicrypt-ecdh` declare `pub`, and the traits
//! of their public types, against the services and the testing interfaces of
//! `prd/ecdh-ecdsa.md`.

#![allow(
    clippy::arithmetic_side_effects,
    reason = "byte offsets into a file held in memory, which cannot overflow usize"
)]

use super::slh_dsa_buffers::{
    first_top_level, ident_at, keyword_at, matching_close, split_top_level,
};
use super::validated_configuration::library_sources;
use super::{BTreeMap, BTreeSet, impl_spans, source_root};

const CRATES: [&str; 2] = ["oxicrypt-ecdsa", "oxicrypt-ecdh"];

/// Every item the two crates declare `pub`, one to a line: the crate, the
/// path in it, and what the item is.
///
/// `service` is a type, function or method of the document that a shipped
/// build offers. `testing` is one of its testing interfaces, compiled only
/// with `testing-interfaces`, and `seam` one of a test seam, compiled only
/// with `fault-injection`. Any other text is the reason a shipped build has
/// an item that is none of these.
const SURFACE: &str = "
ecdsa | EcdsaP256PrivateKey | service
ecdsa | EcdsaP384PrivateKey | service
ecdsa | SignatureError | service
ecdsa | KATS | the power-up self-tests, which the module's list of them takes from here
ecdsa | verify | service
ecdsa | derive_public_key | the function of that name in the C library calls the P-256 one
ecdsa | PRIVATE_KEY_LEN | the length of an array a service takes or returns
ecdsa | PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdsa | SIGNATURE_LEN | the length of an array a service takes or returns
ecdsa | sign_with_k | testing
ecdsa | seam | seam
ecdsa | seam::corrupt_next_pk | seam
ecdsa | seam::fail_after_verification | seam
ecdsa | seam::fail_self_test | seam
ecdsa | seam::disarm | seam

ecdsa | p256_ecdsa | the module of the P-256 services
ecdsa | p256_ecdsa::PRIVATE_KEY_LEN | the length of an array a service takes or returns
ecdsa | p256_ecdsa::PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdsa | p256_ecdsa::SIGNATURE_LEN | the length of an array a service takes or returns
ecdsa | p256_ecdsa::EcdsaP256PrivateKey | service
ecdsa | p256_ecdsa::EcdsaP256PrivateKey::generate | service
ecdsa | p256_ecdsa::EcdsaP256PrivateKey::from_bytes | service
ecdsa | p256_ecdsa::EcdsaP256PrivateKey::sign_sha256 | service
ecdsa | p256_ecdsa::EcdsaP256PrivateKey::public_key | service
ecdsa | p256_ecdsa::EcdsaP256PrivateKey::private_scalar | testing
ecdsa | p256_ecdsa::verify | service
ecdsa | p256_ecdsa::self_test | service
ecdsa | p256_ecdsa::derive_public_key | the function of that name in the C library calls it
ecdsa | p256_ecdsa::sign_with_k | testing
ecdsa | p256_ecdsa::verify_internal | testing
ecdsa | p256_ecdsa::validate_public_key | testing
ecdsa | p256_ecdsa::scalar_mul | testing
ecdsa | p256_ecdsa::scalar_invert | testing
ecdsa | p256_keygen | the module of the constant below, and of nothing else
ecdsa | p256_keygen::RBG_STRENGTH_BITS | the strength a generator must report to a service

ecdsa | p384_ecdsa | the module of the P-384 services
ecdsa | p384_ecdsa::PRIVATE_KEY_LEN | the length of an array a service takes or returns
ecdsa | p384_ecdsa::PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdsa | p384_ecdsa::SIGNATURE_LEN | the length of an array a service takes or returns
ecdsa | p384_ecdsa::EcdsaP384PrivateKey | service
ecdsa | p384_ecdsa::EcdsaP384PrivateKey::generate | service
ecdsa | p384_ecdsa::EcdsaP384PrivateKey::from_bytes | service
ecdsa | p384_ecdsa::EcdsaP384PrivateKey::sign_sha384 | service
ecdsa | p384_ecdsa::EcdsaP384PrivateKey::public_key | service
ecdsa | p384_ecdsa::EcdsaP384PrivateKey::private_scalar | testing
ecdsa | p384_ecdsa::verify | service
ecdsa | p384_ecdsa::self_test | service
ecdsa | p384_ecdsa::derive_public_key | the function of that name in the C library calls it
ecdsa | p384_ecdsa::sign_with_k | testing
ecdsa | p384_ecdsa::verify_internal | testing
ecdsa | p384_ecdsa::validate_public_key | testing
ecdsa | p384_ecdsa::scalar_mul | testing
ecdsa | p384_ecdsa::scalar_invert | testing
ecdsa | p384_keygen | the module of the constant below, and of nothing else
ecdsa | p384_keygen::RBG_STRENGTH_BITS | the strength a generator must report to a service

ecdsa | ecdh | the module that `oxicrypt-ecdh` offers under its own name
ecdsa | ecdh::PRIVATE_KEY_LEN | the length of a P-256 private key, which a testing interface takes
ecdsa | ecdh::PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdsa | ecdh::SHARED_SECRET_LEN | the length of an array a service takes or returns
ecdsa | ecdh::RBG_STRENGTH_BITS | the strength a generator must report to a service
ecdsa | ecdh::P384_PRIVATE_KEY_LEN | the length of a P-384 private key, which a testing interface takes
ecdsa | ecdh::P384_PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdsa | ecdh::P384_SHARED_SECRET_LEN | the length of an array a service takes or returns
ecdsa | ecdh::P384_RBG_STRENGTH_BITS | the strength a generator must report to a service
ecdsa | ecdh::EcdhP256PrivateKey | service
ecdsa | ecdh::EcdhP384PrivateKey | service
ecdsa | ecdh::SharedSecretP256 | service
ecdsa | ecdh::SharedSecretP256::as_bytes | service
ecdsa | ecdh::SharedSecretP384 | service
ecdsa | ecdh::SharedSecretP384::as_bytes | service
ecdsa | ecdh::generate_keypair_p256 | service
ecdsa | ecdh::generate_keypair_p384 | service
ecdsa | ecdh::compute_shared_secret_p256 | service
ecdsa | ecdh::compute_shared_secret_p384 | service
ecdsa | ecdh::self_test | service
ecdsa | ecdh::self_test_p384 | service
ecdsa | ecdh::KATS | the power-up self-tests, which the module's list of them takes from here
ecdsa | ecdh::compute_shared_secret_p256_internal | testing
ecdsa | ecdh::compute_shared_secret_p384_internal | testing
ecdsa | ecdh::self_test_vectors | testing
ecdsa | ecdh::self_test_vectors::P256_INITIATOR_PRIVATE | testing
ecdsa | ecdh::self_test_vectors::P256_INITIATOR_PUBLIC | testing
ecdsa | ecdh::self_test_vectors::P256_RESPONDER_PRIVATE | testing
ecdsa | ecdh::self_test_vectors::P256_RESPONDER_PUBLIC | testing
ecdsa | ecdh::self_test_vectors::P256_SHARED_SECRET | testing
ecdsa | ecdh::self_test_vectors::P384_INITIATOR_PRIVATE | testing
ecdsa | ecdh::self_test_vectors::P384_INITIATOR_PUBLIC | testing
ecdsa | ecdh::self_test_vectors::P384_RESPONDER_PRIVATE | testing
ecdsa | ecdh::self_test_vectors::P384_RESPONDER_PUBLIC | testing
ecdsa | ecdh::self_test_vectors::P384_SHARED_SECRET | testing
ecdsa | ecdh::seam | seam
ecdsa | ecdh::seam::corrupt_next_pk | seam
ecdsa | ecdh::seam::fail_own_key_validation | seam
ecdsa | ecdh::seam::reject_draws | seam
ecdsa | ecdh::seam::fail_after_shared_secret | seam
ecdsa | ecdh::seam::fail_self_test | seam
ecdsa | ecdh::seam::disarm | seam
ecdsa | ecdh::seam::WipedBytes | seam
ecdsa | ecdh::seam::WipedBytes::p256_private_key | seam
ecdsa | ecdh::seam::WipedBytes::p384_private_key | seam
ecdsa | ecdh::seam::WipedBytes::p256_shared_secret | seam
ecdsa | ecdh::seam::WipedBytes::p384_shared_secret | seam
ecdsa | ecdh::seam::WipedBytes::draw | seam
ecdsa | ecdh::seam::WipedBytes::public_key | seam
ecdsa | ecdh::seam::wiped_by | seam

ecdh | PRIVATE_KEY_LEN | the length of a P-256 private key, which a testing interface takes
ecdh | PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdh | SHARED_SECRET_LEN | the length of an array a service takes or returns
ecdh | RBG_STRENGTH_BITS | the strength a generator must report to a service
ecdh | P384_PRIVATE_KEY_LEN | the length of a P-384 private key, which a testing interface takes
ecdh | P384_PUBLIC_KEY_LEN | the length of an array a service takes or returns
ecdh | P384_SHARED_SECRET_LEN | the length of an array a service takes or returns
ecdh | P384_RBG_STRENGTH_BITS | the strength a generator must report to a service
ecdh | EcdhP256PrivateKey | service
ecdh | EcdhP384PrivateKey | service
ecdh | SharedSecretP256 | service
ecdh | SharedSecretP384 | service
ecdh | generate_keypair_p256 | service
ecdh | generate_keypair_p384 | service
ecdh | compute_shared_secret_p256 | service
ecdh | compute_shared_secret_p384 | service
ecdh | self_test | service
ecdh | self_test_p384 | service
ecdh | KATS | the power-up self-tests, which the module's list of them takes from here
ecdh | compute_shared_secret_p256_internal | testing
ecdh | compute_shared_secret_p384_internal | testing
ecdh | seam | seam
";

/// Every trait that a public type of the two crates has from their source,
/// and every other implementation that names one, one to a line in the form
/// of [`SURFACE`]. Another crate calls the methods of a trait without a
/// `pub` in front of them.
const TRAITS: &str = "
ecdsa | core::fmt::Debug for EcdsaP256PrivateKey | prints the name of the type alone
ecdsa | Drop for EcdsaP256PrivateKey | wipes the key
ecdsa | core::fmt::Debug for EcdsaP384PrivateKey | prints the name of the type alone
ecdsa | Drop for EcdsaP384PrivateKey | wipes the key
ecdsa | core::fmt::Debug for EcdhP256PrivateKey | prints the name of the type alone
ecdsa | Drop for EcdhP256PrivateKey | wipes the key
ecdsa | core::fmt::Debug for EcdhP384PrivateKey | prints the name of the type alone
ecdsa | Drop for EcdhP384PrivateKey | wipes the key
ecdsa | core::fmt::Debug for SharedSecretP256 | prints the name of the type alone
ecdsa | Drop for SharedSecretP256 | wipes the secret
ecdsa | core::fmt::Debug for SharedSecretP384 | prints the name of the type alone
ecdsa | Drop for SharedSecretP384 | wipes the secret
ecdsa | From<Error> for SignatureError | an error of the module as one of a verification
ecdsa | core::fmt::Display for SignatureError | an error that holds no secret
ecdsa | Debug derived by SignatureError | an error that holds no secret
ecdsa | Clone derived by SignatureError | an error that holds no secret
ecdsa | Copy derived by SignatureError | an error that holds no secret
ecdsa | PartialEq derived by SignatureError | an error that holds no secret
ecdsa | Eq derived by SignatureError | an error that holds no secret
ecdsa | Clone derived by WipedBytes | seam
ecdsa | Copy derived by WipedBytes | seam
ecdsa | Debug derived by WipedBytes | seam
ecdsa | Default derived by WipedBytes | seam
ecdsa | PartialEq derived by WipedBytes | seam
ecdsa | Eq derived by WipedBytes | seam
";

/// The feature that compiles the items of a standing, or none.
fn feature_of(standing: &str) -> Option<&'static str> {
    match standing {
        "testing" => Some("testing-interfaces"),
        "seam" => Some("fault-injection"),
        _ => None,
    }
}

/// The items `table` lists for a build with `features`, each as its crate
/// and path, or what is wrong with a line.
fn listed(table: &str, features: &[&str]) -> Result<BTreeSet<String>, String> {
    let mut all = BTreeSet::new();
    let mut out = BTreeSet::new();
    for line in table.lines().filter(|line| !line.is_empty()) {
        let cells: Vec<&str> = line.split(" | ").collect();
        let [owner, path, standing] = cells[..] else {
            return Err(format!("`{line}` is not three cells"));
        };
        if standing.trim().is_empty() {
            return Err(format!("`{line}` says nothing of the item"));
        }
        let item = format!("oxicrypt-{owner} {path}");
        if !all.insert(item.clone()) {
            return Err(format!("{item} is listed twice"));
        }
        if feature_of(standing).is_none_or(|feature| features.contains(&feature)) {
            out.insert(item);
        }
    }
    Ok(out)
}

fn skip_ws(text: &str, from: usize) -> usize {
    from + text[from..].len() - text[from..].trim_start().len()
}

/// The names a `use` tree gives: the last segment of each path, or its
/// alias. A glob gives `*`, which no table lists.
fn use_names(tree: &str) -> Vec<String> {
    let tree = tree.trim();
    if let Some(open) = tree.find('{') {
        let inner = tree[open + 1..].trim_end().trim_end_matches('}');
        return split_top_level(inner)
            .into_iter()
            .flat_map(use_names)
            .collect();
    }
    let last = tree.rsplit("::").next().unwrap_or(tree);
    let name = last.rsplit(" as ").next().unwrap_or(last);
    vec![name.trim().to_owned()]
}

/// The bodies in `code` that give the items inside them a longer path: the
/// span and the name of each module, structure, enumeration, union, trait
/// and `impl` block.
fn named_bodies(code: &str) -> Vec<(usize, usize, String)> {
    let mut out = impl_spans(code);
    for keyword in ["mod", "struct", "enum", "union", "trait"] {
        for (at, _) in code.match_indices(keyword) {
            if !keyword_at(code, at, keyword) {
                continue;
            }
            let name = ident_at(code, skip_ws(code, at + keyword.len()));
            if let Some(open) = first_top_level(code, at, b"{;")
                && code.as_bytes().get(open) == Some(&b'{')
                && let Some(close) = matching_close(code, open)
            {
                out.push((open, close, name.to_owned()));
            }
        }
    }
    out.sort();
    out
}

/// The path from the file's module of every item, method and field that
/// `code` declares `pub`, whether or not the module that holds it is itself
/// public. A restricted visibility such as `pub(crate)` is not listed.
/// `code` has its comments and literals blanked.
fn public_items(code: &str) -> Vec<String> {
    let bodies = named_bodies(code);
    let mut out = Vec::new();
    for (at, _) in code.match_indices("pub") {
        if !keyword_at(code, at, "pub") {
            continue;
        }
        let mut cursor = skip_ws(code, at + 3);
        if code[cursor..].starts_with('(') {
            continue;
        }
        let mut word = ident_at(code, cursor);
        let mut after = skip_ws(code, cursor + word.len());
        while matches!(word, "unsafe" | "async" | "extern")
            || (word == "const" && matches!(ident_at(code, after), "fn" | "unsafe" | "async"))
        {
            cursor = after;
            word = ident_at(code, cursor);
            after = skip_ws(code, cursor + word.len());
        }
        let names = match word {
            "use" => {
                let end = first_top_level(code, after, b";").unwrap_or(code.len());
                use_names(&code[after..end])
            }
            "fn" | "struct" | "enum" | "union" | "trait" | "type" | "const" | "static" | "mod" => {
                vec![ident_at(code, after).to_owned()]
            }
            field => vec![field.to_owned()],
        };
        let mut path: Vec<&str> = bodies
            .iter()
            .filter(|(open, close, _)| *open < at && at < *close)
            .map(|(_, _, name)| name.as_str())
            .collect();
        for name in &names {
            path.push(name);
            out.push(path.join("::"));
            path.pop();
        }
    }
    out
}

/// The types and traits that `sources` declare `pub`, and those they declare
/// with a narrower visibility or none.
fn type_names(sources: &[(String, String, String)]) -> (BTreeSet<&str>, BTreeSet<&str>) {
    let (mut public, mut private) = (BTreeSet::new(), BTreeSet::new());
    for (_, _, code) in sources {
        for keyword in ["struct", "enum", "union", "trait"] {
            for (at, _) in code.match_indices(keyword) {
                if !keyword_at(code, at, keyword) {
                    continue;
                }
                let name = ident_at(code, skip_ws(code, at + keyword.len()));
                let before = code[..at].trim_end().trim_end_matches("unsafe").trim_end();
                if before.ends_with("pub") && keyword_at(code, before.len() - 3, "pub") {
                    public.insert(name);
                } else {
                    private.insert(name);
                }
            }
        }
    }
    private.retain(|name| !public.contains(name));
    (public, private)
}

/// Each trait that `code` implements in an `impl` block, as the text of the
/// block's header, and each that a type of `public` derives. A block is left
/// out only when its header names a type or trait of `private` and none of
/// `public`, so a public type under another name is still read. An
/// implementation that a macro of another crate writes, and those the
/// standard library gives to every type, are not read.
fn trait_items(code: &str, public: &BTreeSet<&str>, private: &BTreeSet<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices("impl") {
        if !keyword_at(code, at, "impl") {
            continue;
        }
        let end = first_top_level(code, at, b"{;").unwrap_or(code.len());
        let header = &code[at + 4..end];
        let implements = header.match_indices("for").any(|(at, _)| {
            keyword_at(header, at, "for") && !header[skip_ws(header, at + 3)..].starts_with('<')
        });
        let mut names = header.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        let hidden = names.clone().any(|name| private.contains(name));
        if implements && (!hidden || names.any(|name| public.contains(name))) {
            let words: Vec<&str> = header.split_whitespace().collect();
            out.push(words.join(" "));
        }
    }
    for (at, _) in code.match_indices("derive") {
        let open = skip_ws(code, at + "derive".len());
        if !keyword_at(code, at, "derive") || !code[open..].starts_with('(') {
            continue;
        }
        let close = matching_close(code, open).expect("a closed derive");
        let item = ["struct", "enum", "union"]
            .into_iter()
            .filter_map(|keyword| {
                let mut found = code[close..].match_indices(keyword);
                let (at, _) = found.find(|(at, _)| keyword_at(code, close + at, keyword))?;
                Some(close + at + keyword.len())
            })
            .min()
            .expect("a type after the derive");
        let name = ident_at(code, skip_ws(code, item));
        if public.contains(name) {
            for derived in split_top_level(&code[open + 1..close]) {
                out.push(format!("{} derived by {name}", derived.trim()));
            }
        }
    }
    out
}

/// Each source file of the two crates in a build with `features`, as its
/// crate, its module path and its code with comments and literals blanked.
fn sources(features: &[&str]) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for owner in CRATES {
        let dir = source_root().join("crates").join(owner);
        let files = library_sources(&dir, &|feature| Some(features.contains(&feature)))
            .unwrap_or_else(|e| panic!("{e}"));
        for source in files {
            let path = source.file.strip_prefix(dir.join("src")).expect("a source");
            let module = path.with_extension("").to_string_lossy().replace('/', "::");
            let module = module.trim_end_matches("::mod").to_owned();
            let module = if module == "lib" {
                String::new()
            } else {
                module
            };
            out.push((owner.to_owned(), module, source.code));
        }
    }
    out
}

/// What of the `pub` items of `sources` and of the items `table` lists for
/// `features` is in one and not the other.
fn surface_faults(
    sources: &[(String, String, String)],
    table: &str,
    features: &[&str],
) -> Vec<String> {
    let mut declared: BTreeMap<String, usize> = BTreeMap::new();
    for (owner, module, code) in sources {
        for item in public_items(code) {
            let path = if module.is_empty() {
                item
            } else {
                format!("{module}::{item}")
            };
            *declared.entry(format!("{owner} {path}")).or_default() += 1;
        }
    }
    differences(&declared, table, features)
}

/// What of the trait implementations of `sources` that [`trait_items`] reads
/// and of those `table` lists for `features` is in one and not the other.
fn trait_faults(
    sources: &[(String, String, String)],
    table: &str,
    features: &[&str],
) -> Vec<String> {
    let (public, private) = type_names(sources);
    let mut declared: BTreeMap<String, usize> = BTreeMap::new();
    for (owner, _, code) in sources {
        for item in trait_items(code, &public, &private) {
            *declared.entry(format!("{owner} {item}")).or_default() += 1;
        }
    }
    differences(&declared, table, features)
}

/// The items that `declared` counts and `table` does not list for
/// `features`, those counted more than once, and those only listed.
fn differences(declared: &BTreeMap<String, usize>, table: &str, features: &[&str]) -> Vec<String> {
    let listed = match listed(table, features) {
        Ok(listed) => listed,
        Err(fault) => return vec![fault],
    };
    let mut faults = Vec::new();
    for (item, count) in declared {
        if !listed.contains(item) {
            faults.push(format!("{item} is public and is not listed"));
        }
        if *count > 1 {
            faults.push(format!("{item} is declared {count} times"));
        }
    }
    for item in &listed {
        if !declared.contains_key(item) {
            faults.push(format!("{item} is listed and is not declared"));
        }
    }
    faults
}

/// The sources of a shipped build with the first `from` in `module` of
/// `oxicrypt-ecdsa` replaced by `to`.
fn changed(module: &str, from: &str, to: &str) -> Vec<(String, String, String)> {
    let mut sources = sources(&[]);
    let (_, _, code) = sources
        .iter_mut()
        .find(|(owner, name, _)| owner == "oxicrypt-ecdsa" && name == module)
        .expect("the module is read");
    assert!(code.contains(from), "{module} holds `{from}`");
    *code = code.replacen(from, to, 1);
    sources
}

/// The fault of one item of `oxicrypt-ecdsa` that no table lists.
fn unlisted(item: &str) -> Vec<String> {
    vec![format!("oxicrypt-ecdsa {item} is public and is not listed")]
}

/// The feature sets the surface is read in: a shipped build first.
const BUILDS: [&[&str]; 4] = [
    &[],
    &["testing-interfaces"],
    &["fault-injection"],
    &["testing-interfaces", "fault-injection"],
];

/// Every `pub` item of the two crates is listed with its standing, and
/// every item listed is there, without a feature, with each and with both. No
/// item of the arithmetic, the decoder or the sampler is `pub`. An item that
/// is `pub` in a private module is reported too, since a change to that module's own
/// visibility would put it in reach. The trait implementations that
/// [`trait_items`] reads are held to [`TRAITS`] in the same way.
#[test]
fn ecdsa_outside_surface_is_listed() {
    for features in BUILDS {
        let sources = sources(features);
        let mut faults = surface_faults(&sources, SURFACE, features);
        faults.extend(trait_faults(&sources, TRAITS, features));
        assert_eq!(faults, Vec::<String>::new(), "with {features:?}");
    }

    // Each change to a file's code, and the one fault it causes.
    let planted = |module: &str, from: &str, to: &str| {
        surface_faults(&changed(module, from, to), SURFACE, &[])
    };
    for (module, from, to, item) in [
        (
            "p256_point",
            "impl Point {",
            "pub fn leaked() {}\nimpl Point {",
            "p256_point::leaked",
        ),
        (
            "p384_point",
            "impl Point384 {",
            "impl Point384 { pub fn leaked(&self) {}",
            "p384_point::Point384::leaked",
        ),
        (
            "p256_scalar",
            "pub(crate) struct Scalar",
            "pub struct Scalar",
            "p256_scalar::Scalar",
        ),
        (
            "p256_keygen",
            "pub(crate) fn sample_scalar_internal",
            "pub fn sample_scalar_internal",
            "p256_keygen::sample_scalar_internal",
        ),
        ("", "mod p384_point;", "pub mod p384_point;", "p384_point"),
        (
            "",
            "mod signed_digits;",
            "mod signed_digits;\npub use p256_point::Point as Q;",
            "Q",
        ),
        (
            "",
            "mod signed_digits;",
            "mod signed_digits;\npub use p256_scalar::*;",
            "*",
        ),
    ] {
        assert_eq!(planted(module, from, to), unlisted(item));
    }
    assert_eq!(
        planted("p256_ecdsa", "pub fn verify(", "pub(crate) fn verify("),
        ["oxicrypt-ecdsa p256_ecdsa::verify is listed and is not declared"]
    );
}

/// A trait implementation that is added to a public type or names one, by
/// its own name or another, is reported, and so is one that is taken away.
#[test]
fn ecdsa_trait_changes_are_reported() {
    let key = "impl Drop for EcdsaP256PrivateKey {";
    let above = |added: &str| format!("{added}\n{key}");
    for (to, item) in [
        (
            above("impl From<&EcdsaP256PrivateKey> for [u8; 32] {}"),
            "From<&EcdsaP256PrivateKey> for [u8; 32]",
        ),
        (
            above("impl core::ops::Mul<&[u8; 65]>\n    for &EcdsaP256PrivateKey {}"),
            "core::ops::Mul<&[u8; 65]> for &EcdsaP256PrivateKey",
        ),
        (
            above("impl From<([u8; 32], [u8; 65])> for EcdsaP256PrivateKey {}"),
            "From<([u8; 32], [u8; 65])> for EcdsaP256PrivateKey",
        ),
        (
            above("use EcdsaP256PrivateKey as K;\nimpl From<&K> for [u8; 32] {}"),
            "From<&K> for [u8; 32]",
        ),
        (
            above("impl From<&EcdsaP256PrivateKey> for Scalar {}"),
            "From<&EcdsaP256PrivateKey> for Scalar",
        ),
    ] {
        let faults = trait_faults(&changed("p256_ecdsa", key, &to), TRAITS, &[]);
        assert_eq!(faults, unlisted(item));
    }
    let derived = changed(
        "p256_ecdsa",
        "pub struct EcdsaP256PrivateKey",
        "#[derive(Hash)]\npub struct EcdsaP256PrivateKey",
    );
    assert_eq!(
        trait_faults(&derived, TRAITS, &[]),
        unlisted("Hash derived by EcdsaP256PrivateKey")
    );
    assert_eq!(
        trait_faults(&changed("p256_ecdsa", key, "impl K {"), TRAITS, &[]),
        ["oxicrypt-ecdsa Drop for EcdsaP256PrivateKey is listed and is not declared"]
    );
}

/// Each form of an implementation is read, and only one that names a private
/// type or trait and no public one is left out.
#[test]
fn ecdsa_trait_reader_reads_each_kind_of_implementation() {
    let code = "
        #[derive(Clone, core::fmt::Debug)] #[repr(C)] pub struct Pair { left: u8 }
        #[derive(Copy)] struct Own;
        #[cfg_attr(all(), derive(Eq))] pub enum Kind { One }
        trait Hidden { fn candidate() {} }
        impl Pair { fn new(from: impl Fn(u8)) -> impl Fn(u8) { from } }
        impl<T: Copy> From<T> for Pair { fn from(_: T) -> Self { loop {} } }
        unsafe impl Send for Kind {}
        impl Drop for Own { fn drop(&mut self) { for _ in 0..1 {} } }
        impl<T: ?Sized> Hidden for T {}
        impl Hidden for Pair {}
        impl From<Own> for u8 { fn from(_: Own) -> Self { 0 } }
        impl<F> Named for F where F: for<'a> Fn(&'a u8) {}
        fn call<F>(_: impl Copy, _: F) where F: for<'a> Fn(&'a u8) {}
    ";
    let sources = [(String::new(), String::new(), code.to_owned())];
    let (public, private) = type_names(&sources);
    assert_eq!(public, BTreeSet::from(["Kind", "Pair"]));
    assert_eq!(private, BTreeSet::from(["Hidden", "Own"]));
    let expected = [
        "<T: Copy> From<T> for Pair",
        "Send for Kind",
        "Hidden for Pair",
        "<F> Named for F where F: for<'a> Fn(&'a u8)",
        "Clone derived by Pair",
        "core::fmt::Debug derived by Pair",
        "Eq derived by Kind",
    ];
    assert_eq!(trait_items(code, &public, &private), expected);
}

/// Each kind of item, and each name of a `use` tree, is read under the path
/// of the bodies around it.
#[test]
fn ecdsa_surface_reader_reads_each_kind_of_item() {
    let code = "
        pub mod outer { pub(crate) mod inner { pub static S: u8 = 0; } pub fn f() {} }
        pub struct Pair { pub left: u8, pub(super) right: u8, own: [u8; 2] }
        impl Pair { pub const fn new() -> Self { Self::own() } fn own() -> Self { loop {} }
            pub const ZERO: u8 = 0; }
        impl<T: Copy> From<T> for Pair { fn from(_: T) -> Self { loop {} } }
        pub trait Named { fn name(); }
        pub enum Kind { One }
        pub type Alias = u8;
        pub unsafe extern fn raw() {}
        pub use a::{b, c::{d, e as f2}, g};
        pub use h::i;
        pub(crate) use j::k;
        fn publish() { let public = 0; }
    ";
    let read = public_items(code);
    let expected = [
        "outer",
        "outer::inner::S",
        "outer::f",
        "Pair",
        "Pair::left",
        "Pair::new",
        "Pair::ZERO",
        "Named",
        "Kind",
        "Alias",
        "raw",
        "b",
        "d",
        "f2",
        "g",
        "i",
    ];
    assert_eq!(read, expected);
}

/// The reader of the table refuses a line it cannot read, a second line for
/// one item and a line that gives no standing, and takes an item for a build
/// only with the feature that compiles it.
#[test]
fn ecdsa_surface_table_is_read_as_written() {
    let table = "ecdh | a | service\necdh | b | testing\necdh | c | seam\necdh | d | why\n";
    for (features, names) in [
        (&[][..], &["a", "d"][..]),
        (&["testing-interfaces"], &["a", "b", "d"]),
        (&["fault-injection"], &["a", "c", "d"]),
    ] {
        let due = names.iter().map(|name| format!("oxicrypt-ecdh {name}"));
        assert_eq!(listed(table, features), Ok(due.collect()));
    }
    for (extra, fault) in [
        ("ecdh | a | why", "oxicrypt-ecdh a is listed twice"),
        ("ecdh | e", "`ecdh | e` is not three cells"),
        ("ecdh | e |  ", "`ecdh | e |  ` says nothing of the item"),
    ] {
        assert_eq!(
            listed(&format!("{table}{extra}"), &[]),
            Err(fault.to_owned())
        );
    }
}
