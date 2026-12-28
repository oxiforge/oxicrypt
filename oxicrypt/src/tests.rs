//! Unit tests. The `// ----- … -----` dividers below map the file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

use crate::error::{Error, Site};
use crate::module::{Fingerprint, IntegrityStatus, Profile, manifest_library_version};
use crate::secret::{
    EcdhP256SharedSecret, EcdhP384SharedSecret, HkdfSha256Prk, HkdfSha384Prk, MlDsa44SecretKey,
    MlDsa44Seed, MlDsa65SecretKey, MlDsa65Seed, MlDsa87SecretKey, MlDsa87Seed,
    MlKem512DecapsulationKey, MlKem512Seed, MlKem768DecapsulationKey, MlKem768Seed,
    MlKem1024DecapsulationKey, MlKem1024Seed, Okm, Plaintext, SharedSecret, Tls12MasterSecret,
    wipe,
};

#[path = "../build/select.rs"]
mod select;

#[path = "../tests/common/rfc6979.rs"]
#[allow(dead_code)]
mod rfc6979;

fn workspace_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e} (this test runs in the workspace)",
            path.display()
        )
    })
}

fn crate_file(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

// ----- provisioning -----

/// Fails when the crate was built without a library, so a run that tested
/// nothing against the library cannot pass, unless the run says so.
#[test]
fn library_is_provisioned() {
    let optional = std::env::var("OXICRYPT_LIB_OPTIONAL").is_ok_and(|v| v == "1");
    assert!(
        cfg!(oxicrypt_lib) || optional,
        "built without OXICRYPT_LIB_DIR, so no test ran against the library. Build and sign \
         one with `scripts/bindings-fixture.sh <empty dir>` and set the variables it prints, or \
         set OXICRYPT_LIB_OPTIONAL=1 to withdraw the claim that the library was tested"
    );
}

// ----- status codes -----

/// The `OxiResult` discriminants of the C ABI, as `(name, code)`, with the
/// name in the Rust spelling (`TagMismatch` for `OXI_RESULT_TAG_MISMATCH`).
///
/// Read from the committed header, which carries them as `OXI_RESULT_*`
/// constants; this function is the one place that knows where they live.
fn ffi_status_codes() -> Vec<(String, i32)> {
    let header = workspace_file("crates/oxicrypt-ffi/include/oxicrypt.h");
    let mut out = Vec::new();
    for line in header.lines() {
        let Some(rest) = line.trim().strip_prefix("OXI_RESULT_") else {
            continue;
        };
        let Some((name, code)) = rest.split_once(" = ") else {
            continue;
        };
        let Ok(code) = code.trim_end_matches(',').trim().parse::<i32>() else {
            continue;
        };
        let camel: String = name
            .split('_')
            .map(|w| {
                let mut c = w.chars();
                c.next().map_or_else(String::new, |f| {
                    f.to_string() + &c.as_str().to_ascii_lowercase()
                })
            })
            .collect();
        out.push((camel, code));
    }
    out
}

#[test]
fn the_crate_abi_number_is_the_c_interfaces() {
    let src = workspace_file("crates/oxicrypt-ffi/src/abi_version.rs");
    let line = src
        .lines()
        .find(|l| l.starts_with("const OXI_ABI_VERSION: i32 = "))
        .expect("the ABI number in oxicrypt-ffi");
    let value: i32 = line
        .trim_start_matches("const OXI_ABI_VERSION: i32 = ")
        .trim_end_matches(';')
        .parse()
        .unwrap();
    assert_eq!(crate::OXI_ABI_VERSION, value);
}

const SITES: [Site; 3] = [Site::AeadDecrypt, Site::SignatureVerify, Site::Other];

fn variant_name(e: &Error) -> String {
    let debug = format!("{e:?}");
    debug
        .split(|c: char| !c.is_alphanumeric())
        .next()
        .unwrap()
        .to_owned()
}

#[test]
fn every_ffi_status_code_maps_to_its_named_variant_at_every_site() {
    let codes = ffi_status_codes();
    assert!(
        codes.len() >= 20,
        "parsed only {} codes from the header; the parser is broken",
        codes.len()
    );
    assert!(codes.iter().any(|(n, c)| n == "TagMismatch" && *c == 22));
    for (name, code) in &codes {
        if *code == 0 {
            assert_eq!(name, "Ok");
            continue;
        }
        for site in SITES {
            let mapped = Error::from_code(*code, site);
            if *code == 22 && site == Site::SignatureVerify {
                assert_eq!(mapped, Error::SignatureInvalid);
                continue;
            }
            assert_eq!(
                variant_name(&mapped),
                *name,
                "code {code} at {site:?} maps to {mapped:?}, error.rs names it {name}"
            );
        }
    }
}

#[test]
fn codes_the_ffi_does_not_assign_are_unknown() {
    let assigned: BTreeSet<i32> = ffi_status_codes().into_iter().map(|(_, c)| c).collect();
    for code in -3..=300 {
        if assigned.contains(&code) {
            continue;
        }
        for site in SITES {
            assert_eq!(Error::from_code(code, site), Error::Unknown(code));
        }
    }
}

#[test]
fn code_22_depends_on_the_site() {
    assert_eq!(Error::from_code(22, Site::AeadDecrypt), Error::TagMismatch);
    assert_eq!(Error::from_code(22, Site::Other), Error::TagMismatch);
    assert_eq!(
        Error::from_code(22, Site::SignatureVerify),
        Error::SignatureInvalid
    );
}

#[test]
fn code_34_is_key_exhausted_at_every_site() {
    for site in SITES {
        assert_eq!(Error::from_code(34, site), Error::KeyExhausted);
    }
}

#[test]
fn code_35_is_rbg_output_rejected_at_every_site() {
    for site in SITES {
        assert_eq!(Error::from_code(35, site), Error::RbgOutputRejected);
    }
}

#[test]
fn profile_and_integrity_codes_round_trip() {
    for code in -2..=12 {
        assert_eq!(Profile::from_code(code).code(), code);
    }
    assert_eq!(Profile::from_code(1), Profile::Cnsa2);
    assert_eq!(Profile::from_code(4), Profile::Unknown(4));
    let named = (0..=10)
        .filter(|c| !matches!(IntegrityStatus::from_code(*c), IntegrityStatus::Unknown(_)))
        .count();
    assert_eq!(named, 11);
    assert_eq!(IntegrityStatus::from_code(3), IntegrityStatus::SlotInvalid);
    assert_eq!(IntegrityStatus::from_code(11), IntegrityStatus::Unknown(11));
}

// ----- the sys module against the header -----

type Signature = (Vec<String>, String);

fn header_type(c: &str) -> String {
    let c = c.trim();
    let (is_const, rest) = match c.strip_prefix("const ") {
        Some(rest) => (true, rest.trim()),
        None => (false, c),
    };
    let stars = rest.matches('*').count();
    let base = rest.replace('*', "");
    let base = match base.trim() {
        "int" => "c_int".to_owned(),
        "uintptr_t" => "usize".to_owned(),
        "uint32_t" => "u32".to_owned(),
        "uint64_t" => "u64".to_owned(),
        "uint8_t" => "u8".to_owned(),
        "char" => "c_char".to_owned(),
        "void" => "()".to_owned(),
        other => other.to_owned(),
    };
    if stars == 0 {
        return base;
    }
    let mut out = format!("{} {base}", if is_const { "*const" } else { "*mut" });
    for _ in 1..stars {
        out = format!("*mut {out}");
    }
    out
}

fn strip_c_comments(src: &str) -> String {
    let mut out = String::new();
    let mut rest = src;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let end = rest[start..].find("*/").expect("closed comment");
        rest = &rest[start + end + 2..];
    }
    out.push_str(rest);
    out.lines()
        .map(|l| l.split("//").next().unwrap())
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join(" ")
}

fn header_functions() -> BTreeMap<String, Signature> {
    let src = workspace_file("crates/oxicrypt-ffi/include/oxicrypt.h");
    let text = strip_c_comments(&src);
    let start = text.find("extern \"C\" {").expect("extern block") + "extern \"C\" {".len();
    let mut out = BTreeMap::new();
    for decl in text[start..].split(';') {
        let decl = decl.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some(open) = decl.find('(') else { continue };
        let head = &decl[..open];
        let name_start = head
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
            .map_or(0, |i| i + 1);
        let name = head[name_start..].to_owned();
        let ret = header_type(&head[..name_start]);
        let params = decl[open + 1..decl.rfind(')').unwrap()].trim();
        let params = if params == "void" {
            Vec::new()
        } else {
            params
                .split(',')
                .map(|p| {
                    let p = p.trim();
                    let cut = p
                        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                        .unwrap();
                    header_type(&p[..=cut])
                })
                .collect()
        };
        assert!(
            out.insert(name, (params, ret)).is_none(),
            "duplicate in header"
        );
    }
    out
}

fn sys_functions() -> BTreeMap<String, Signature> {
    let src = crate_file("src/sys.rs");
    let start = src
        .find("unsafe extern \"C\" {")
        .expect("extern block in sys.rs");
    let body = &src[start + "unsafe extern \"C\" {".len()..];
    let body = &body[..body.find("\n}").expect("end of extern block")];
    let mut out = BTreeMap::new();
    for decl in body.split(';') {
        let decl = decl.split_whitespace().collect::<Vec<_>>().join(" ");
        let Some(item) = decl.strip_prefix("pub(crate) fn ") else {
            assert!(decl.is_empty(), "unexpected item in sys: {decl}");
            continue;
        };
        let open = item.find('(').unwrap();
        let close = item.rfind(')').unwrap();
        let name = item[..open].to_owned();
        let params = item[open + 1..close].trim();
        let params = if params.is_empty() {
            Vec::new()
        } else {
            // rustfmt leaves a trailing comma after the last parameter of a
            // wrapped declaration.
            params
                .split(',')
                .filter(|p| !p.trim().is_empty())
                .map(|p| p.split_once(':').unwrap().1.trim().to_owned())
                .collect()
        };
        let ret = item[close + 1..]
            .trim()
            .strip_prefix("->")
            .map_or("()".to_owned(), |r| r.trim().to_owned());
        assert!(
            out.insert(name, (params, ret)).is_none(),
            "duplicate in sys"
        );
    }
    out
}

#[test]
fn sys_declares_exactly_the_header() {
    let header = header_functions();
    let sys = sys_functions();
    assert_eq!(header.len(), 435, "the header's export count changed");
    assert!(header.contains_key("lama_manifest"));
    assert_eq!(
        header["oxi_aes_gcm_key_new"],
        (
            vec![
                "*const u8".to_owned(),
                "usize".to_owned(),
                "*mut *mut OxiAesGcmKey".to_owned()
            ],
            "c_int".to_owned()
        ),
        "the header parser's positive control"
    );
    let missing: Vec<_> = header.keys().filter(|k| !sys.contains_key(*k)).collect();
    let extra: Vec<_> = sys.keys().filter(|k| !header.contains_key(*k)).collect();
    assert!(
        missing.is_empty(),
        "declared in the header, not in sys: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "declared in sys, not in the header: {extra:?}"
    );
    for (name, sig) in &header {
        assert_eq!(
            &sys[name], sig,
            "signature of {name} differs from the header"
        );
    }
}

// ----- the documented coverage list -----

#[test]
fn documented_wrapped_list_is_what_the_safe_layer_calls() {
    let lib = crate_file("src/lib.rs");
    let begin = lib.find("<!-- wrapped:begin -->").unwrap();
    let end = lib.find("<!-- wrapped:end -->").unwrap();
    let mut documented = BTreeSet::new();
    let repeated: Vec<String> = lib[begin..end]
        .lines()
        .filter_map(|l| l.trim_start_matches("//!").trim().strip_prefix("- `"))
        .map(|l| l.trim_end_matches('`').to_owned())
        .filter(|name| !documented.insert(name.clone()))
        .collect();
    assert!(
        repeated.is_empty(),
        "more than once in the list of wrapped functions: {repeated:?}"
    );
    let mut called = BTreeSet::new();
    for file in [
        "error.rs",
        "hash.rs",
        "module.rs",
        "ops.rs",
        "platform.rs",
        "secret.rs",
        "tls_record.rs",
        "lib.rs",
    ] {
        let src = crate_file(&format!("src/{file}"));
        for (i, _) in src.match_indices("sys::") {
            let name: String = src[i + 5..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if name.starts_with("oxi_") || name == "lama_manifest" {
                called.insert(name);
            }
        }
    }
    assert!(called.contains("oxi_sha384"), "the scan's positive control");
    assert_eq!(documented, called);
    let header = header_functions();
    assert!(documented.iter().all(|n| header.contains_key(n)));
}

// ----- the manifest version parser -----

#[test]
fn manifest_version_is_read_only_under_library() {
    let real = "lama: \"0.1\"\n# comment\nlibrary:\n  name: oxicrypt\n  version: \"9.8.7\"\n  \
                languages:\n    - rust\nmodules:\n  - name: x\n    version: \"9.9.9\"\n";
    assert_eq!(manifest_library_version(real), Some("9.8.7"));

    // Positive control: a decoy `version:` before the library mapping, and
    // one nested deeper inside it, are not read.
    let decoy = "version: \"1.0.0\"\nmeta:\n  version: \"2.0.0\"\nlibrary:\n  name: oxicrypt\n  \
                 nested:\n    version: \"3.0.0\"\n  version: \"9.8.7\"\n";
    assert_eq!(manifest_library_version(decoy), Some("9.8.7"));

    assert_eq!(
        manifest_library_version("library:\n  name: oxicrypt\nversion: 1\n"),
        None
    );
    assert_eq!(manifest_library_version("../llm-api.yaml"), None);
    assert_eq!(manifest_library_version(""), None);
    assert_eq!(
        manifest_library_version("library:\n  version: 9.8.7 # unquoted\n"),
        Some("9.8.7")
    );
}

#[test]
fn the_workspace_manifest_states_the_crate_version() {
    let manifest = workspace_file("docs/llm-api-manifest/llm-api.yaml");
    assert_eq!(
        manifest_library_version(&manifest),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

// ----- the build script's file selection -----

#[test]
fn linux_links_the_shared_library_by_exact_name() {
    let c = select::choice("linux", "gnu").unwrap();
    assert_eq!(select::link_lib(&c), "dylib:+verbatim=liboxicrypt_ffi.so");
    let archive_only = select::check_dir(&c, "/opt/lib", |n| n == "liboxicrypt_ffi.a");
    let refusal = archive_only.unwrap_err();
    assert!(refusal.contains("OXICRYPT_LIB_DIR (/opt/lib) does not hold liboxicrypt_ffi.so"));
    assert!(select::check_dir(&c, "/opt/lib", |n| n.starts_with("liboxicrypt_ffi.")).is_ok());
    assert!(select::check_no_dir(&c).is_ok());
}

#[test]
fn a_relative_directory_is_refused_with_the_path_tried() {
    let base = std::env::temp_dir();
    let refusal = select::check_absolute("../bundle", &base).unwrap_err();
    assert!(refusal.contains("OXICRYPT_LIB_DIR=../bundle is a relative path"));
    assert!(refusal.contains(&base.join("../bundle").display().to_string()));
    assert!(refusal.contains("absolute path"));
    assert!(select::check_absolute(&base.display().to_string(), &base).is_ok());
}

#[test]
fn the_no_fingerprint_message_says_where_the_release_key_is_published_first() {
    let message = select::no_fingerprint();
    let signer = message.find("oxicrypt-integrity-sign --show").unwrap();
    for place in [
        env!("CARGO_PKG_REPOSITORY"),
        "README.md",
        "keys/release-integrity-verify.pub",
    ] {
        assert!(message.find(place).unwrap() < signer, "{place}: {message}");
    }
    // The README states the fingerprint; the message does not carry one.
    let carries = |text: &str| {
        text.match_indices("sha256:")
            .any(|(i, _)| select::parse_fingerprint(text.get(i..i + 71).unwrap_or("")).is_ok())
    };
    assert!(carries(&workspace_file("README.md")));
    assert!(!carries(message), "{message}");
}

#[test]
fn an_unset_directory_is_named_in_a_warning() {
    let c = select::choice("linux", "gnu").unwrap();
    let warning = select::no_dir_warning(&c);
    assert!(warning.contains("OXICRYPT_LIB_DIR is not set"));
    assert!(warning.contains("liboxicrypt_ffi.so"));
    assert!(!warning.contains('\n'), "cargo reads one line");
}

#[test]
fn windows_links_the_import_library_never_the_archive() {
    let msvc = select::choice("windows", "msvc").unwrap();
    assert_eq!(
        select::link_lib(&msvc),
        "dylib:+verbatim=oxicrypt_ffi.dll.lib"
    );
    assert!(select::check_dir(&msvc, "C:\\lib", |n| n == "oxicrypt_ffi.lib").is_err());
    let gnu = select::choice("windows", "gnu").unwrap();
    assert_eq!(
        select::link_lib(&gnu),
        "dylib:+verbatim=liboxicrypt_ffi.dll.a"
    );
    assert!(select::check_dir(&gnu, "C:\\lib", |n| n == "liboxicrypt_ffi.a").is_err());
}

#[test]
fn macos_refuses_an_ambiguous_or_unset_directory() {
    let c = select::choice("macos", "").unwrap();
    assert!(select::check_dir(&c, "/opt/lib", |n| n == "liboxicrypt_ffi.dylib").is_ok());
    assert!(select::check_dir(&c, "/opt/lib", |n| n.starts_with("liboxicrypt_ffi.")).is_err());
    assert!(select::check_no_dir(&c).is_err());
    assert!(select::choice("freebsd", "").is_err());
}

#[test]
fn fingerprint_values_are_validated() {
    let hex = "2fdda00fd1fb3fb167d76e67c7136cf0ac266f7881c4e2b930e4fb7e42d4b6dd";
    assert_eq!(
        select::parse_fingerprint(&format!("sha256:{hex}")).unwrap(),
        hex
    );
    assert!(select::parse_fingerprint(hex).is_err());
    assert!(select::parse_fingerprint(&format!("sha256:{}", &hex[1..])).is_err());
    assert!(select::parse_fingerprint(&format!("sha256:{}g", &hex[1..])).is_err());
}

// ----- fingerprint parsing -----

#[test]
fn fingerprint_from_hex_takes_exactly_64_hex_digits() {
    let hex = "2fdda00fd1fb3fb167d76e67c7136cf0ac266f7881c4e2b930e4fb7e42d4b6dd";
    let fp = Fingerprint::from_hex(&format!("sha256:{hex}")).unwrap();
    assert_eq!(fp.to_string(), format!("sha256:{hex}"));
    assert_eq!(Fingerprint::from_hex(hex), Some(fp));
    assert_eq!(Fingerprint::from_hex(&"+f".repeat(32)), None);
    assert_eq!(
        Fingerprint::from_hex(&format!("sha256:{}", "+0".repeat(32))),
        None
    );
    assert_eq!(Fingerprint::from_hex(&hex[1..]), None);
    assert_eq!(Fingerprint::from_hex(&format!("{hex}0")), None);
    assert_eq!(Fingerprint::from_hex(&format!(" {}", &hex[1..])), None);
    assert_eq!(Fingerprint::from_hex(&format!("{}g", &hex[1..])), None);
}

// ----- zeroization -----

#[test]
fn wipe_zeroes_a_live_buffer() {
    let mut buf = [0xA5u8; 61];
    assert!(buf.iter().all(|b| *b == 0xA5), "positive control");
    wipe(&mut buf);
    assert!(buf.iter().all(|b| *b == 0));
}

/// Drops a value in place through a raw pointer taken before any reference
/// to it, and returns its byte array read through that pointer before and
/// after the drop. The storage stays live, so both reads are defined.
macro_rules! observe_drop {
    ($ty:ty, $value:expr, $len:expr) => {{
        let mut slot = core::mem::ManuallyDrop::new($value);
        // `ManuallyDrop<T>` is `repr(transparent)` over `T`.
        let p: *mut $ty = (&raw mut slot).cast();
        let read = |p: *mut $ty| -> [u8; $len] {
            // SAFETY: `p` points to the live, initialised value; `bytes` is a
            // fully initialised array field.
            unsafe { core::ptr::read_volatile(&raw const (*p).bytes) }
        };
        let before = read(p);
        // SAFETY: the value is dropped once, here, and never used again.
        unsafe { core::ptr::drop_in_place(p) };
        (before, read(p))
    }};
}

#[test]
fn stack_secrets_zero_themselves_on_drop() {
    let (before, after) = observe_drop!(SharedSecret, SharedSecret::from_bytes(&[0x3C; 32]), 32);
    assert!(before.iter().all(|b| *b == 0x3C), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let z = EcdhP256SharedSecret::from_bytes(&[0x5E; 32]);
    assert_eq!(z.as_bytes(), &[0x5E; 32]);
    let (before, after) = observe_drop!(EcdhP256SharedSecret, z, 32);
    assert!(before.iter().all(|b| *b == 0x5E), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let z = EcdhP384SharedSecret::from_bytes(&[0x5E; 48]);
    assert_eq!(z.as_bytes(), &[0x5E; 48]);
    let (before, after) = observe_drop!(EcdhP384SharedSecret, z, 48);
    assert!(before.iter().all(|b| *b == 0x5E), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlDsa44Seed, MlDsa44Seed::from_bytes(&[0x7E; 32]), 32);
    assert!(before.iter().all(|b| *b == 0x7E), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlDsa65Seed, MlDsa65Seed::from_bytes(&[0x7E; 32]), 32);
    assert!(before.iter().all(|b| *b == 0x7E), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlDsa87Seed, MlDsa87Seed::from_bytes(&[0x7E; 32]), 32);
    assert!(before.iter().all(|b| *b == 0x7E), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlKem512Seed, MlKem512Seed::from_bytes(&[0x4B; 64]), 64);
    assert!(before.iter().all(|b| *b == 0x4B), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlKem768Seed, MlKem768Seed::from_bytes(&[0x4B; 64]), 64);
    assert!(before.iter().all(|b| *b == 0x4B), "positive control");
    assert!(after.iter().all(|b| *b == 0));

    let (before, after) = observe_drop!(MlKem1024Seed, MlKem1024Seed::from_bytes(&[0x4B; 64]), 64);
    assert!(before.iter().all(|b| *b == 0x4B), "positive control");
    assert!(after.iter().all(|b| *b == 0));
}

#[test]
fn tls12_master_secret_zeroes_itself_on_drop() {
    let _serial = watch::ONE_AT_A_TIME.lock().unwrap();

    // Positive control: a plain vector of non-zero bytes is freed non-zero.
    let plain = vec![0x2Du8; 48];
    watch::watch(plain.as_ptr());
    drop(plain);
    assert_eq!(
        watch::result(),
        Some(false),
        "the allocator does not see frees"
    );

    let secret = Tls12MasterSecret::from_bytes(&[0x2D; 48]);
    watch::watch(secret.bytes.as_ptr());
    drop(secret);
    assert_eq!(watch::result(), Some(true));
}

#[test]
fn tls12_master_secret_moves_as_a_pointer() {
    assert_eq!(
        core::mem::size_of::<Tls12MasterSecret>(),
        core::mem::size_of::<usize>()
    );
    let secret = Tls12MasterSecret::from_bytes(&[0x2D; 48]);
    let at = secret.as_bytes().as_ptr();
    let moved = core::hint::black_box(secret);
    assert_eq!(moved.as_bytes().as_ptr(), at);
}

#[test]
fn hkdf_prks_move_as_a_pointer() {
    assert_eq!(
        core::mem::size_of::<HkdfSha256Prk>(),
        core::mem::size_of::<usize>()
    );
    assert_eq!(
        core::mem::size_of::<HkdfSha384Prk>(),
        core::mem::size_of::<usize>()
    );
    let prk = HkdfSha256Prk::from_bytes(&[0x2D; 32]);
    let at = prk.as_bytes().as_ptr();
    let moved = core::hint::black_box(prk);
    assert_eq!(moved.as_bytes().as_ptr(), at);
    let prk = HkdfSha384Prk::from_bytes(&[0x2D; 48]);
    let at = prk.as_bytes().as_ptr();
    let moved = core::hint::black_box(prk);
    assert_eq!(moved.as_bytes().as_ptr(), at);
}

#[test]
fn tls12_master_secret_holds_48_bytes_and_returns_them() {
    let bytes: [u8; 48] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    let secret = Tls12MasterSecret::from_bytes(&bytes);
    assert_eq!(secret.as_bytes().len(), crate::TLS12_MASTER_SECRET_LEN);
    assert_eq!(secret.as_bytes(), &bytes);
}

#[test]
fn tls12_master_secret_debug_prints_only_the_type_name() {
    let shown = format!("{:?}", Tls12MasterSecret::from_bytes(&[1; 48]));
    assert_eq!(shown, "Tls12MasterSecret");
}

/// A global allocator for the unit-test binary that, for one watched block,
/// records whether its bytes were all zero when it was freed.
mod watch {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) struct Watching;

    static WATCHED: AtomicUsize = AtomicUsize::new(0);
    /// `Some(all_zero)` once the watched block was freed.
    pub(super) static RESULT: Mutex<Option<bool>> = Mutex::new(None);
    pub(super) static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    // SAFETY: forwards every call to `System` unchanged; `dealloc` only reads
    // the block, which is still allocated, before forwarding.
    unsafe impl GlobalAlloc for Watching {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if ptr as usize == WATCHED.load(Ordering::SeqCst) {
                WATCHED.store(0, Ordering::SeqCst);
                let mut zero = true;
                for i in 0..layout.size() {
                    // SAFETY: the block is still allocated and `i` is within it.
                    zero &= unsafe { core::ptr::read_volatile(ptr.add(i)) } == 0;
                }
                if let Ok(mut r) = RESULT.try_lock() {
                    *r = Some(zero);
                }
            }
            // SAFETY: forwarded with the caller's guarantees.
            unsafe { System.dealloc(ptr, layout) }
        }
    }

    pub(super) fn watch(ptr: *const u8) {
        *RESULT.lock().unwrap() = None;
        WATCHED.store(ptr as usize, Ordering::SeqCst);
    }

    pub(super) fn result() -> Option<bool> {
        *RESULT.lock().unwrap()
    }
}

#[global_allocator]
static ALLOCATOR: watch::Watching = watch::Watching;

#[test]
fn heap_secrets_are_zero_when_their_block_is_freed() {
    let _serial = watch::ONE_AT_A_TIME.lock().unwrap();

    // Positive control: a plain vector of non-zero bytes is freed non-zero.
    let plain = vec![0xC3u8; 4896];
    watch::watch(plain.as_ptr());
    drop(plain);
    assert_eq!(
        watch::result(),
        Some(false),
        "the allocator does not see frees"
    );

    let sk = MlDsa44SecretKey::from_bytes(&[0xC3; 2560]);
    watch::watch(sk.bytes.as_ptr());
    drop(sk);
    assert_eq!(watch::result(), Some(true));

    let sk = MlDsa65SecretKey::from_bytes(&[0xC3; 4032]);
    watch::watch(sk.bytes.as_ptr());
    drop(sk);
    assert_eq!(watch::result(), Some(true));

    let sk = MlDsa87SecretKey::from_bytes(&[0xC3; 4896]);
    watch::watch(sk.bytes.as_ptr());
    drop(sk);
    assert_eq!(watch::result(), Some(true));

    let dk = MlKem512DecapsulationKey::from_bytes(&[0x96; 1632]);
    watch::watch(dk.bytes.as_ptr());
    drop(dk);
    assert_eq!(watch::result(), Some(true));

    let dk = MlKem768DecapsulationKey::from_bytes(&[0x96; 2400]);
    watch::watch(dk.bytes.as_ptr());
    drop(dk);
    assert_eq!(watch::result(), Some(true));

    let dk = MlKem1024DecapsulationKey::from_bytes(&[0x96; 3168]);
    watch::watch(dk.bytes.as_ptr());
    drop(dk);
    assert_eq!(watch::result(), Some(true));

    let prk = HkdfSha256Prk::from_bytes(&[0x5A; 32]);
    watch::watch(prk.bytes.as_ptr());
    drop(prk);
    assert_eq!(watch::result(), Some(true));

    let prk = HkdfSha384Prk::from_bytes(&[0x5A; 48]);
    watch::watch(prk.bytes.as_ptr());
    drop(prk);
    assert_eq!(watch::result(), Some(true));

    let mut okm = Okm::zeroed(100);
    okm.bytes.fill(0x69);
    watch::watch(okm.bytes.as_ptr());
    drop(okm);
    assert_eq!(watch::result(), Some(true));

    let mut plaintext = Plaintext::zeroed(100);
    plaintext.bytes.fill(0x69);
    assert_eq!(plaintext.as_bytes(), [0x69; 100]);
    watch::watch(plaintext.bytes.as_ptr());
    drop(plaintext);
    assert_eq!(watch::result(), Some(true));
}

/// Fills the `out_len` bytes at `out` with 0x69, watches their block and
/// returns status 1, the library's refusal outside the operational state.
///
/// # Safety
///
/// `out` is `out_len` writable bytes at the start of a heap block.
unsafe fn refuse_into(out: *mut u8, out_len: usize) -> core::ffi::c_int {
    // SAFETY: the caller's guarantee.
    unsafe { core::ptr::write_bytes(out, 0x69, out_len) };
    watch::watch(out);
    1
}

unsafe extern "C" fn refusing_three_input(
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    out: *mut u8,
    out_len: usize,
) -> core::ffi::c_int {
    // SAFETY: the KDF helper passes its `Okm`'s `out_len` bytes.
    unsafe { refuse_into(out, out_len) }
}

unsafe extern "C" fn refusing_pbkdf2(
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    _: u32,
    out: *mut u8,
    out_len: usize,
) -> core::ffi::c_int {
    // SAFETY: the KDF helper passes its `Okm`'s `out_len` bytes.
    unsafe { refuse_into(out, out_len) }
}

unsafe extern "C" fn refusing_feedback(
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    _: *const u8,
    _: usize,
    out: *mut u8,
    out_len: usize,
) -> core::ffi::c_int {
    // SAFETY: the KDF helper passes its `Okm`'s `out_len` bytes.
    unsafe { refuse_into(out, out_len) }
}

/// Each KDF helper given library status 1 returns `NotOperational`, and its
/// output owner is freed zeroized before the helper returns.
#[test]
fn kdf_helpers_drop_their_output_on_a_refusal() {
    let _serial = watch::ONE_AT_A_TIME.lock().unwrap();

    let three = crate::ops::three_input_kdf(refusing_three_input, 100, [b"a", b"b", b"c"], 100);
    let freed = watch::result();
    assert!(matches!(three, Err(Error::NotOperational)), "three-input");
    assert_eq!(freed, Some(true), "three-input");

    let pbkdf2 = crate::ops::pbkdf2(refusing_pbkdf2, b"password", b"salt", 1_000, 100);
    let freed = watch::result();
    assert!(matches!(pbkdf2, Err(Error::NotOperational)), "pbkdf2");
    assert_eq!(freed, Some(true), "pbkdf2");

    let feedback = crate::ops::feedback(refusing_feedback, [b"k", b"iv", b"l", b"c"], 100);
    let freed = watch::result();
    assert!(matches!(feedback, Err(Error::NotOperational)), "feedback");
    assert_eq!(freed, Some(true), "feedback");
}

#[test]
fn secret_debug_prints_only_the_type_name() {
    let shown = [
        format!("{:?}", HkdfSha256Prk::from_bytes(&[1; 32])),
        format!("{:?}", HkdfSha384Prk::from_bytes(&[1; 48])),
        format!("{:?}", SharedSecret::from_bytes(&[1; 32])),
        format!("{:?}", EcdhP256SharedSecret::from_bytes(&[1; 32])),
        format!("{:?}", EcdhP384SharedSecret::from_bytes(&[1; 48])),
        format!("{:?}", MlDsa44Seed::from_bytes(&[1; 32])),
        format!("{:?}", MlDsa65Seed::from_bytes(&[1; 32])),
        format!("{:?}", MlDsa87Seed::from_bytes(&[1; 32])),
        format!("{:?}", MlKem512Seed::from_bytes(&[1; 64])),
        format!("{:?}", MlKem768Seed::from_bytes(&[1; 64])),
        format!("{:?}", MlKem1024Seed::from_bytes(&[1; 64])),
        format!("{:?}", MlDsa44SecretKey::from_bytes(&[1; 2560])),
        format!("{:?}", MlDsa65SecretKey::from_bytes(&[1; 4032])),
        format!("{:?}", MlDsa87SecretKey::from_bytes(&[1; 4896])),
        format!("{:?}", MlKem512DecapsulationKey::from_bytes(&[1; 1632])),
        format!("{:?}", MlKem768DecapsulationKey::from_bytes(&[1; 2400])),
        format!("{:?}", MlKem1024DecapsulationKey::from_bytes(&[1; 3168])),
        format!("{:?}", {
            let mut okm = Okm::zeroed(4);
            okm.bytes.fill(1);
            okm
        }),
        format!("{:?}", {
            let mut plaintext = Plaintext::zeroed(4);
            plaintext.bytes.fill(1);
            plaintext
        }),
    ];
    assert_eq!(
        shown,
        [
            "HkdfSha256Prk",
            "HkdfSha384Prk",
            "SharedSecret",
            "EcdhP256SharedSecret",
            "EcdhP384SharedSecret",
            "MlDsa44Seed",
            "MlDsa65Seed",
            "MlDsa87Seed",
            "MlKem512Seed",
            "MlKem768Seed",
            "MlKem1024Seed",
            "MlDsa44SecretKey",
            "MlDsa65SecretKey",
            "MlDsa87SecretKey",
            "MlKem512DecapsulationKey",
            "MlKem768DecapsulationKey",
            "MlKem1024DecapsulationKey",
            "Okm",
            "Plaintext",
        ]
    );
}

/// Fails to compile if `$ty` implements any of the listed traits: with an
/// implementation, `AmbiguousIfImpl<_>` has two candidates and inference
/// cannot pick one.
macro_rules! assert_not_impl {
    ($ty:ty: $($tr:path),+ $(,)?) => {$(
        const _: () = {
            trait AmbiguousIfImpl<A> {
                fn some_item() {}
            }
            impl<T: ?Sized> AmbiguousIfImpl<()> for T {}
            #[allow(dead_code)]
            struct Invalid;
            impl<T: ?Sized + $tr> AmbiguousIfImpl<Invalid> for T {}
            let _ = <$ty as AmbiguousIfImpl<_>>::some_item;
        };
    )+};
}

mod forbidden_traits {
    use crate::secret::{
        EcdhP256SharedSecret, EcdhP384SharedSecret, HkdfSha256Prk, HkdfSha384Prk, MlDsa44SecretKey,
        MlDsa44Seed, MlDsa65SecretKey, MlDsa65Seed, MlDsa87SecretKey, MlDsa87Seed,
        MlKem512DecapsulationKey, MlKem512Seed, MlKem768DecapsulationKey, MlKem768Seed,
        MlKem1024DecapsulationKey, MlKem1024Seed, Okm, Plaintext, SharedSecret, Tls12MasterSecret,
    };
    use crate::{
        AesCbcKey, AesCcmKey, AesCmacKey, AesCtrKey, AesGcmKey, AesKwKey, AesTls12Key, AesTls13Key,
        AesXtsKey, Drbg, EcdhP256PrivateKey, EcdhP384PrivateKey,
    };
    use core::hash::Hash;

    assert_not_impl!(AesGcmKey: Clone, Copy);
    assert_not_impl!(AesCcmKey: Clone, Copy);
    assert_not_impl!(AesCbcKey: Clone, Copy);
    assert_not_impl!(AesCtrKey: Clone, Copy);
    assert_not_impl!(AesKwKey: Clone, Copy);
    assert_not_impl!(AesCmacKey: Clone, Copy);
    assert_not_impl!(AesXtsKey: Clone, Copy);
    assert_not_impl!(AesTls13Key: Clone, Copy, Sync);
    assert_not_impl!(AesTls12Key: Clone, Copy, Sync);
    assert_not_impl!(Drbg: Clone, Copy, Sync);
    assert_not_impl!(EcdhP256PrivateKey: Clone, Copy, Sync, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(EcdhP384PrivateKey: Clone, Copy, Sync, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(EcdhP256SharedSecret: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(EcdhP384SharedSecret: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(HkdfSha256Prk: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(HkdfSha384Prk: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(Okm: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(Plaintext: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>, Into<Vec<u8>>, Into<Box<[u8]>>);
    assert_not_impl!(SharedSecret: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(Tls12MasterSecret: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa44Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa65Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa87Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem512Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem768Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem1024Seed: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa44SecretKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa65SecretKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlDsa87SecretKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem512DecapsulationKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem768DecapsulationKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
    assert_not_impl!(MlKem1024DecapsulationKey: Clone, Copy, PartialEq, Hash, core::fmt::Display, core::ops::Deref, AsRef<[u8]>);
}

// ----- DER signatures -----

/// One curve's conversions, over slices.
struct DerCurve {
    name: &'static str,
    /// The bytes of `r`, and of `s`, in a raw signature.
    width: usize,
    from_der: fn(&[u8]) -> Result<Vec<u8>, Error>,
    to_der: fn(&[u8]) -> Vec<u8>,
    rfc: &'static rfc6979::Vectors,
}

const DER_CURVES: [DerCurve; 2] = [
    DerCurve {
        name: "P-256",
        width: 32,
        from_der: |der| crate::ecdsa_p256_signature_from_der(der).map(|raw| raw.to_vec()),
        to_der: |raw| crate::ecdsa_p256_signature_to_der(raw.try_into().unwrap()),
        rfc: &rfc6979::P256,
    },
    DerCurve {
        name: "P-384",
        width: 48,
        from_der: |der| crate::ecdsa_p384_signature_from_der(der).map(|raw| raw.to_vec()),
        to_der: |raw| crate::ecdsa_p384_signature_to_der(raw.try_into().unwrap()),
        rfc: &rfc6979::P384,
    },
];

fn unhex(text: &str) -> Vec<u8> {
    let digit = |at: usize| u8::from_str_radix(&text[at..at + 2], 16).unwrap();
    (0..text.len()).step_by(2).map(digit).collect()
}

/// An element of `tag`, with its length in one byte.
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u8::try_from(content.len()).unwrap();
    [&[tag, len], content].concat()
}

/// A SEQUENCE of `parts`.
fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    element(0x30, &parts.concat())
}

/// `value` as a half of a raw signature.
fn half(width: usize, value: &[u8]) -> Vec<u8> {
    [&vec![0; width - value.len()], value].concat()
}

/// The encodings to accept, with their raw signatures: those of RFC 6979,
/// and each value below in both places beside a 1.
fn accepted(curve: &DerCurve) -> Vec<(Vec<u8>, Vec<u8>)> {
    let w = curve.width;
    let n = u8::try_from(w).unwrap();
    let full = |first: u8| [vec![first], vec![0xFF; w - 1]].concat();
    let integers = [
        (vec![2, 1, 0], vec![0]),
        (vec![2, 1, 1], vec![1]),
        (vec![2, 1, 0x7F], vec![0x7F]),
        (vec![2, 2, 0, 0x80], vec![0x80]),
        (vec![2, 2, 1, 0], vec![1, 0]),
        // The value one byte short of the width, and the largest of the
        // width with a first bit of 0 and of 1.
        (
            [vec![2, n, 0], vec![0xFF; w - 1]].concat(),
            vec![0xFF; w - 1],
        ),
        ([vec![2, n], full(0x7F)].concat(), full(0x7F)),
        ([vec![2, n + 1, 0], full(0xFF)].concat(), full(0xFF)),
    ];
    let one: &[u8] = &[2, 1, 1];
    let mut cases = Vec::new();
    for (integer, value) in &integers {
        let (value, unit) = (half(w, value), half(w, &[1]));
        cases.push((sequence(&[integer, one]), [&value[..], &unit].concat()));
        cases.push((sequence(&[one, integer]), [&unit[..], &value].concat()));
    }
    for signed in &curve.rfc.signed {
        cases.push((unhex(&signed.der()), unhex(&signed.raw())));
    }
    cases
}

/// The encodings to refuse, each with the rule it breaks. The length of the
/// sequence is right unless it is what the case is about.
fn refused(curve: &DerCurve) -> Vec<(&'static str, Vec<u8>)> {
    let w = curve.width;
    let n = u8::try_from(w).unwrap();
    let one: &[u8] = &[2, 1, 1];
    let integers: [(&str, Vec<u8>); 20] = [
        ("tag 03", vec![3, 1, 1]),
        ("tag 82", vec![0x82, 1, 1]),
        ("tag 00", vec![0, 1, 1]),
        ("a zero byte before 01", vec![2, 2, 0, 1]),
        ("a zero byte before 00", vec![2, 2, 0, 0]),
        ("two zero bytes before 80", vec![2, 3, 0, 0, 0x80]),
        (
            "a zero byte before the width with a first bit of 0",
            element(2, &[vec![0, 0x7F], vec![0xFF; w - 1]].concat()),
        ),
        ("negative, one byte", vec![2, 1, 0x80]),
        ("-1", vec![2, 1, 0xFF]),
        ("negative, the width", element(2, &vec![0xFF; w])),
        ("no content", vec![2, 0]),
        (
            "one value byte over the width",
            element(2, &[vec![1], vec![0; w]].concat()),
        ),
        (
            "one value byte over the width, first bit of 1",
            element(2, &[vec![0, 0x80], vec![0; w]].concat()),
        ),
        ("length 81 01", vec![2, 0x81, 1, 1]),
        (
            "the width, length 81",
            [vec![2, 0x81, n, 0x7F], vec![0xFF; w - 1]].concat(),
        ),
        ("length 82 00 01", vec![2, 0x82, 0, 1, 1]),
        ("indefinite length", vec![2, 0x80, 1, 0, 0]),
        ("a length past the end", vec![2, 0x7F, 1]),
        ("a length one past the end", vec![2, 2]),
        ("a tag alone", vec![2]),
    ];
    let mut cases = Vec::new();
    for (name, integer) in &integers {
        cases.push((*name, sequence(&[integer, one])));
        cases.push((*name, sequence(&[one, integer])));
    }

    let sample = unhex(&curve.rfc.signed[0].der());
    let (len, integers) = (sample[1], &sample[2..]);
    let headed = |head: &[u8]| [head, integers].concat();
    cases.extend([
        ("empty", vec![]),
        ("a sequence tag alone", vec![0x30]),
        ("an empty sequence", vec![0x30, 0]),
        ("one integer", sequence(&[one])),
        ("sequence tag 31", headed(&[0x31, len])),
        ("sequence tag 10", headed(&[0x10, len])),
        ("sequence length one less", headed(&[0x30, len - 1])),
        ("sequence length one more", headed(&[0x30, len + 1])),
        ("sequence length 81", headed(&[0x30, 0x81, len])),
        ("sequence length 82 00", headed(&[0x30, 0x82, 0, len])),
        (
            "indefinite sequence",
            [headed(&[0x30, 0x80]), vec![0, 0]].concat(),
        ),
        (
            "81 before 129 bytes",
            [headed(&[0x30, 0x81]), vec![0; 129 - usize::from(len)]].concat(),
        ),
        ("a zero byte after", [&sample[..], &[0]].concat()),
        ("a byte after", [&sample[..], &[1]].concat()),
        ("a zero byte after s", sequence(&[integers, &[0]])),
        ("a NULL after s", sequence(&[integers, &[5, 0]])),
        ("a third integer", sequence(&[integers, one])),
        ("a sequence in a sequence", sequence(&[&sample])),
    ]);
    if w == 32 {
        let p384 = unhex(&rfc6979::P384.signed[0].der());
        cases.push(("a P-384 signature", p384));
    }
    cases
}

#[test]
fn der_cases() {
    for curve in &DER_CURVES {
        let name = curve.name;
        let cases = accepted(curve);
        assert_eq!(cases.len(), 18, "{name}");
        for (der, raw) in &cases {
            assert_eq!((curve.from_der)(der).as_ref(), Ok(raw), "{name} {der:02X?}");
            assert_eq!((curve.to_der)(raw), *der, "{name} {raw:02X?}");
        }
        let cases = refused(curve);
        let expected = if curve.width == 32 { 59 } else { 58 };
        assert_eq!(cases.len(), expected, "{name}");
        for (rule, der) in &cases {
            let got = (curve.from_der)(der);
            assert_eq!(got, Err(Error::InvalidInput), "{name}, {rule}: {der:02X?}");
        }
    }
}

/// The length of an element is one byte below 0x80. No signature reaches a
/// content of 128 bytes, so this calls the reader of one element.
#[test]
fn der_element_reads_no_long_form() {
    for len in 0..=u8::MAX {
        let der = element(2, &vec![1; usize::from(len)]);
        let expected = (len < 0x80).then(|| der.split_at(2).1);
        let got = crate::ops::der_element(&der, 2);
        assert_eq!(got.map(|(content, _)| content), expected, "{len:02X}");
        assert!(got.is_none_or(|(_, rest)| rest.is_empty()), "{len:02X}");
    }
}

/// A signature has one accepted encoding: whatever `from_der` accepts,
/// `to_der` gives back. The inputs are each encoding of [`accepted`] with one
/// byte set to each value, cut or extended to each length up to 130 bytes
/// more, and cut inside the sequence, whose length is then right.
#[test]
fn der_accepts_one_encoding_of_a_signature() {
    for curve in &DER_CURVES {
        let name = curve.name;
        for (der, _) in accepted(curve) {
            let mut same = 0;
            for at in 0..der.len() {
                for byte in 0..=u8::MAX {
                    let mut changed = der.clone();
                    changed[at] = byte;
                    if let Ok(raw) = (curve.from_der)(&changed) {
                        assert_eq!((curve.to_der)(&raw), changed, "{name}");
                        same += usize::from(changed == der);
                    }
                }
            }
            assert_eq!(same, der.len(), "control: {name} {der:02X?}");
            for fill in [0, 1, 0xFF] {
                for len in 0..=der.len() + 130 {
                    let mut resized = der.clone();
                    resized.resize(len, fill);
                    let accepted = (curve.from_der)(&resized).is_ok();
                    assert_eq!(accepted, len == der.len(), "{name} {len} {der:02X?}");
                }
            }
            for len in 0..=der.len() - 2 {
                let cut = sequence(&[&der[2..2 + len]]);
                let accepted = (curve.from_der)(&cut).is_ok();
                assert_eq!(accepted, cut == der, "{name} {cut:02X?}");
            }
        }
    }
}

/// Every input of up to 5 of these bytes, and every 6 of them as the content
/// of a sequence. The only signatures among them are `02 01 r 02 01 s` with
/// both values under 0x80.
#[test]
#[allow(clippy::integer_division)]
fn der_short_inputs() {
    const BYTES: [u8; 10] = [0, 1, 2, 3, 6, 0x30, 0x7F, 0x80, 0x81, 0xFF];
    for curve in &DER_CURVES {
        let mut accepted = 0;
        for len in 0..=6 {
            for index in 0..BYTES.len().pow(len) {
                let digits = (0..len).map(|place| BYTES[index / BYTES.len().pow(place) % 10]);
                let mut der: Vec<u8> = digits.collect();
                if len == 6 {
                    der.splice(0..0, [0x30, 6]);
                }
                if let Ok(raw) = (curve.from_der)(&der) {
                    assert_eq!((curve.to_der)(&raw), der, "{}", curve.name);
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, 7 * 7, "{}", curve.name);
    }
}

// ----- the integrity detail text -----

#[test]
fn integrity_detail_reports_each_way_it_can_fail() {
    use crate::error::DetailError;
    use crate::module::{DETAIL_MAX, detail_from};
    let text = |bytes: &'static [u8]| {
        move |buf: &mut [u8]| {
            buf[..bytes.len()].copy_from_slice(bytes);
            (0, bytes.len())
        }
    };
    let unused =
        |_: &mut [u8]| -> (core::ffi::c_int, usize) { panic!("read after sizing said none") };

    assert_eq!(detail_from((1, 0), unused), Ok(None), "no failure, no text");
    assert_eq!(
        detail_from((11, 6), text(b"abcde\0")),
        Ok(Some("abcde".to_owned()))
    );
    assert_eq!(
        detail_from((10, 0), unused),
        Err(DetailError::Sizing(Error::NullPointer))
    );
    assert_eq!(
        detail_from((11, DETAIL_MAX + 1), unused),
        Err(DetailError::TooLong {
            needed: DETAIL_MAX + 1
        })
    );
    assert_eq!(
        detail_from((11, 6), |_: &mut [u8]| (11, 6)),
        Err(DetailError::Read(Error::BufferTooSmall))
    );
    assert_eq!(
        detail_from((11, 6), |_: &mut [u8]| (0, 7)),
        Err(DetailError::Overrun {
            written: 7,
            capacity: 6
        })
    );
}

// ----- the unit-test binary against the library -----

/// The unit-test binary can call the library: it carries the run-time search
/// path the integration tests carry.
#[cfg(oxicrypt_lib)]
#[test]
fn the_unit_test_binary_reaches_the_library() {
    // SAFETY: U1; no pointers in. U5 for the result.
    let manifest = unsafe { crate::sys::lama_manifest() };
    assert!(!manifest.is_null());
}

// ----- AES-GCM text limit -----

/// SP 800-38D §5.2.1.1: a plaintext or ciphertext of at most 2^39 − 256
/// bits. The check before `aes_gcm_seal_vec` and `aes_gcm_open_vec` allocate
/// accepts that length and refuses a longer one. No test of this binary
/// initialises the library, so it is not operational and the refusal is
/// `NotOperational`; on an operational module
/// `aes_gcm_vec_forms_refuse_over_the_limit_before_allocating` in
/// `tests/operational.rs` reads `InvalidPayloadLength` from both methods.
#[cfg(all(oxicrypt_lib, target_pointer_width = "64"))]
#[test]
fn gcm_text_over_the_limit_on_a_module_not_operational_is_not_operational() {
    use crate::ops::gcm_text_len;
    assert!(!crate::module::is_operational());
    let max = usize::try_from(((1u64 << 39) - 256) >> 3).unwrap();
    assert_eq!(gcm_text_len(0), Ok(()));
    assert_eq!(gcm_text_len(max), Ok(()));
    assert_eq!(gcm_text_len(max + 1), Err(Error::NotOperational));
    assert_eq!(gcm_text_len(usize::MAX), Err(Error::NotOperational));
}
