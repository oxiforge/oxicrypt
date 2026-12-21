//! Control tests: the `probe` example, which has no run-time search path of
//! its own, run with the loader pointed at unsigned, modified and
//! foreign-key libraries, and in initialisation shapes a single test process
//! cannot hold. `cargo test -p oxicrypt` builds the example before running
//! this binary; with `--test controls` it does not, and an example older than
//! its sources is refused.

#![cfg(all(oxicrypt_lib, target_os = "linux"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The built `probe` example. Panics when it is missing, or older than a file
/// of this crate it is built from, as listed in the dependency file cargo
/// writes beside it.
fn probe() -> PathBuf {
    const BUILD: &str = "build it with `cargo build -p oxicrypt --example probe`";
    let exe = std::env::current_exe().unwrap();
    let path = exe
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("examples")
        .join("probe");
    assert!(path.is_file(), "{} is missing; {BUILD}", path.display());
    let modified = |file: &Path| fs::metadata(file).and_then(|m| m.modified());
    let built = modified(&path).unwrap();
    let listed = fs::read_to_string(path.with_extension("d")).unwrap();
    let (_, listed) = listed.split_once(": ").unwrap();
    // A space inside a path is written as `\ `.
    let sources: Vec<PathBuf> = listed
        .trim_end()
        .replace("\\ ", "\0")
        .split(' ')
        .map(|file| PathBuf::from(file.replace('\0', " ")))
        .filter(|file| file.starts_with(env!("CARGO_MANIFEST_DIR")))
        .collect();
    let this_crate = Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in ["examples/probe.rs", "src/ops.rs"] {
        assert!(sources.contains(&this_crate.join(file)), "{file}");
    }
    for source in sources {
        // A source that is gone has changed too.
        assert!(
            modified(&source).is_ok_and(|changed| changed <= built),
            "{} is older than {}; {BUILD}",
            path.display(),
            source.display()
        );
    }
    path
}

fn run(lib_dir: &Path, args: &[&str]) -> (Vec<String>, bool) {
    let out = Command::new(probe())
        .args(args)
        .env("LD_LIBRARY_PATH", lib_dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.is_empty(),
        "the probe printed nothing: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        stdout.lines().map(str::to_owned).collect(),
        out.status.success(),
    )
}

fn patched(name: &str, patch: impl FnOnce(&mut [u8])) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxicrypt-bindings-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let mut bytes = fs::read(common::lib_dir().join("liboxicrypt_ffi.so")).unwrap();
    patch(&mut bytes);
    fs::write(dir.join(common::delivered_name()), bytes).unwrap();
    dir
}

fn replace_once(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let hits: Vec<usize> = bytes
        .windows(from.len())
        .enumerate()
        .filter(|(_, w)| *w == from)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "expected one {:?} in the library",
        String::from_utf8_lossy(from)
    );
    bytes[hits[0]..hits[0] + to.len()].copy_from_slice(to);
}

/// Builds a shared object from `source`, whose functions take the place,
/// through `LD_PRELOAD`, of those of the same names. The library itself is
/// the signed fixture, unchanged.
fn shim(name: &str, source: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "oxicrypt-bindings-{}-shim-{name}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    let c = dir.join(format!("{name}.c"));
    let so = dir.join(format!("lib{name}.so"));
    fs::write(&c, source).unwrap();
    let out = Command::new("cc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&c)
        .output()
        .expect("run cc");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    so
}

fn run_with_shim(so: &Path, args: &[&str]) -> (Vec<String>, bool) {
    let out = Command::new(probe())
        .args(args)
        .env("LD_LIBRARY_PATH", common::lib_dir())
        .env("LD_PRELOAD", so)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    (
        stdout.lines().map(str::to_owned).collect(),
        out.status.success(),
    )
}

#[test]
fn services_without_a_shim() {
    let (lines, ok) = run(&common::lib_dir(), &["services", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: ok",
            "is_operational: true",
            "encrypt: ok output=written"
        ]
    );
    assert!(ok);
}

/// `oxi_init_accel` returns 0 but the library reports itself not operational:
/// the crate's own check after it must refuse.
#[test]
fn init_refuses_a_library_that_is_not_operational_after_init() {
    let so = shim("notop", "int oxi_is_operational(void) { return 0; }\n");
    let (lines, ok) = run_with_shim(&so, &["services", "1"]);
    assert_eq!(
        lines,
        ["init Cnsa2: err code=NotOperational integrity=Some(Passed) detail=none"]
    );
    assert!(!ok);
}

/// A shim that tells the crate the library is initialised under `Cnsa2`,
/// while the library itself never runs `oxi_init_accel` and is not
/// operational. The library reports no key fingerprint before it is
/// initialised, so the shim reports the fixture's.
fn shim_without_init(name: &str) -> PathBuf {
    let hex = common::fixture_fingerprint();
    let hex = hex.strip_prefix("sha256:").unwrap();
    assert_eq!(hex.len(), 64);
    let bytes: Vec<String> = (0..32)
        .map(|i| format!("0x{}", &hex[2 * i..2 * i + 2]))
        .collect();
    let source = format!(
        "#include <stdint.h>\n#include <string.h>\n\
         int oxi_init_accel(int profile, int acceleration)\n\
         {{ (void)profile; (void)acceleration; return 0; }}\n\
         int oxi_is_operational(void) {{ return 1; }}\n\
         int oxi_integrity_status(void) {{ return 1; }}\n\
         int oxi_active_profile(void) {{ return 1; }}\n\
         static const uint8_t fp[32] = {{ {} }};\n\
         int oxi_integrity_key_fingerprint(uint8_t *out, uintptr_t len)\n\
         {{ if (len < 32) return 255; memcpy(out, fp, 32); return 0; }}\n",
        bytes.join(", ")
    );
    shim(name, &source)
}

/// An over-long request to `Drbg::generate` on a library that is not
/// operational reaches the library, which checks the module state before
/// the request length and returns `NotOperational`, and the output is
/// zeroed. The handle's constructor is not a service and succeeds.
#[test]
fn an_over_long_drbg_request_on_a_module_not_operational_is_not_operational() {
    let so = shim_without_init("noinit");
    let (lines, ok) = run_with_shim(&so, &["drbg-over-long", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: ok",
            "generate: err NotOperational output=zeroed"
        ]
    );
    assert!(ok);
}

/// Each call `probe aes-sizes` makes: its name in the output, whose first
/// word is the method, and the error and output state an operational module
/// gives it. The slice is a byte too short, or a byte too long where the name
/// says so. The KWP methods pass their output's length to the library, which
/// refuses it.
const AES_SIZE_CALLS: [(&str, &str); 24] = [
    ("aes_gcm_seal", "LengthMismatch output=zeroed"),
    ("aes_gcm_open", "LengthMismatch output=zeroed"),
    ("aes_ccm_seal ciphertext", "LengthMismatch output=zeroed"),
    ("aes_ccm_seal tag", "LengthMismatch output=zeroed"),
    (
        "aes_ccm_seal long ciphertext",
        "LengthMismatch output=zeroed",
    ),
    ("aes_ccm_seal long tag", "LengthMismatch output=zeroed"),
    ("aes_ccm_open plaintext", "LengthMismatch output=zeroed"),
    ("aes_ccm_open tag", "InvalidTagLength output=zeroed"),
    ("aes_cbc_encrypt", "LengthMismatch output=zeroed"),
    ("aes_cbc_decrypt", "LengthMismatch output=zeroed"),
    ("aes_ctr", "LengthMismatch output=zeroed"),
    ("aes_xts_encrypt", "LengthMismatch output=zeroed"),
    ("aes_xts_decrypt", "LengthMismatch output=zeroed"),
    ("aes_kw_wrap", "LengthMismatch output=zeroed"),
    ("aes_kw_wrap long", "LengthMismatch output=zeroed"),
    ("aes_kw_unwrap", "LengthMismatch output=zeroed"),
    ("aes_kw_wrap_inverse", "LengthMismatch output=zeroed"),
    ("aes_kw_unwrap_inverse", "LengthMismatch output=zeroed"),
    ("aes_kwp_wrap", "BufferTooSmall output=zeroed"),
    ("aes_kwp_unwrap", "BufferTooSmall output=zeroed"),
    ("aes_kwp_wrap_inverse", "BufferTooSmall output=zeroed"),
    ("aes_kwp_unwrap_inverse", "BufferTooSmall output=zeroed"),
    ("aes_cmac", "LengthMismatch output=zeroed"),
    ("aes_cmac_verify", "InvalidTagLength output=none"),
];

/// The AES key constructors, in the order `probe aes-empty-keys` calls them.
const AES_KEY_METHODS: [&str; 10] = [
    "aes_gcm_key",
    "aes_gcm_key_with_count",
    "aes_gcm_key_with_limit",
    "aes_ccm_key",
    "aes_ccm_key_with_count",
    "aes_cbc_key",
    "aes_ctr_key",
    "aes_xts_key",
    "aes_kw_key",
    "aes_cmac_key",
];

/// The AES methods that take neither a key slice nor an output, tag or MAC
/// slice whose size is checked.
const AES_OTHER_METHODS: [&str; 4] = [
    "aes_gcm_invocations",
    "aes_ccm_invocations",
    "aes_gcm_seal_vec",
    "aes_gcm_open_vec",
];

/// Every source file under the crate's `src`, its line comments removed and
/// each run of white space made one space.
fn crate_sources() -> Vec<(PathBuf, String)> {
    let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
    let mut sources = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let code: Vec<String> = fs::read_to_string(&path)
                    .unwrap()
                    .lines()
                    .flat_map(|line| line.split("//").next().unwrap().split_whitespace())
                    .map(str::to_owned)
                    .collect();
                sources.push((path, code.join(" ")));
            }
        }
    }
    sources
}

/// What the crate's source holds of its AES methods:
///
/// - the lists above name each of them, whatever file it is in and whatever
///   qualifiers its `fn` has, so a method added without its calls here fails;
/// - a method outside `AES_SIZE_CALLS` takes no output slice;
/// - a size error is built only as the argument of `refusal`, which asks for
///   the module state. This holds for the whole crate, so for the functions
///   the AES methods call too, and no other family builds one. `Self::` is
///   `Error`'s own mapping of the library's codes;
/// - the drop of `Plaintext` is a `wipe` of its whole buffer. A plain write
///   there could be removed by an optimised build, which a test that reads
///   the freed memory of a debug build does not show.
#[test]
fn every_aes_method_is_listed() {
    let sources = crate_sources();
    let mut found: Vec<&str> = Vec::new();
    let mut refusals = 0;
    for (file, code) in &sources {
        for (at, _) in code.match_indices("fn aes_") {
            let signature = code[at + "fn aes_".len()..].split('{').next().unwrap();
            let name = signature.split(['(', '<']).next().unwrap();
            assert!(
                !signature.contains("mut [u8]")
                    || AES_SIZE_CALLS
                        .iter()
                        .any(|(call, _)| call.split(' ').next() == Some(&format!("aes_{name}"))),
                "aes_{name} takes an output slice and is not in AES_SIZE_CALLS"
            );
            found.push(name);
        }
        for error in [
            "::LengthMismatch",
            "::InvalidTagLength",
            "::InvalidPayloadLength",
        ] {
            for (at, _) in code.match_indices(error) {
                let before = &code[..at];
                if before.ends_with("Self") {
                    continue;
                }
                assert!(
                    before
                        .strip_suffix("Error")
                        .is_some_and(|b| b.trim_end().ends_with("refusal(")),
                    "{}: {error} outside `refusal`, after `fn {}`",
                    file.display(),
                    before
                        .rsplit("fn ")
                        .next()
                        .unwrap()
                        .split('(')
                        .next()
                        .unwrap()
                );
                refusals += 1;
            }
        }
    }
    assert!(refusals > 0);
    let wiped = "impl Drop for Plaintext { fn drop(&mut self) { wipe(&mut self.bytes); } }";
    assert!(
        sources.iter().any(|(_, code)| code.contains(wiped)),
        "the drop of `Plaintext` is not `wipe(&mut self.bytes);`"
    );
    found.sort_unstable();
    assert_eq!(found.len(), 33);

    let mut listed: Vec<&str> = AES_SIZE_CALLS
        .iter()
        .map(|(name, _)| name.split(' ').next().unwrap())
        .chain(AES_KEY_METHODS)
        .chain(AES_OTHER_METHODS)
        .map(|name| name.strip_prefix("aes_").unwrap())
        .collect();
    listed.sort_unstable();
    listed.dedup();
    assert_eq!(found, listed);
}

/// The lines a probe prints after a successful `Cnsa2` initialisation, one
/// `name: result` per call.
fn after_init(calls: impl Iterator<Item = (&'static str, String)>) -> Vec<String> {
    std::iter::once("init Cnsa2: ok".to_owned())
        .chain(calls.map(|(name, result)| format!("{name}: {result}")))
        .collect()
}

/// On an operational module a slice of the wrong size is refused for its
/// size, and the output is zeroized.
#[test]
fn an_aes_slice_of_the_wrong_size_is_refused_for_its_size() {
    let (lines, ok) = run(&common::lib_dir(), &["aes-sizes", "1"]);
    let expected = after_init(AES_SIZE_CALLS.iter().map(|(n, r)| (*n, (*r).to_owned())));
    assert_eq!(lines, expected);
    assert!(ok);
}

/// On a module that is not operational the same calls return
/// `NotOperational`, and the output is zeroized. The shim reports the module
/// operational to `Module::init` and not operational from then on; the keys
/// come from the library, which is operational. The four KWP functions are
/// the shim's: each writes its output and returns status 1, which the method
/// reports without a check of its own.
#[test]
fn an_aes_slice_of_the_wrong_size_on_a_module_not_operational_is_not_operational() {
    let so = shim(
        "aes-sizes",
        "#include <stdint.h>\n#include <string.h>\nstatic int calls;\n\
         int oxi_is_operational(void) { return calls++ == 0 ? 1 : 0; }\n\
         #define KWP(name) int oxi_aes_kwp_##name(const void *key, const uint8_t *in, \\\n\
             uintptr_t in_len, uint8_t *out, uintptr_t out_cap, uintptr_t *written) \\\n\
         { memset(out, 0x5A, out_cap); return 1; }\n\
         KWP(wrap)\nKWP(unwrap)\nKWP(wrap_inverse)\nKWP(unwrap_inverse)\n",
    );
    let (lines, ok) = run_with_shim(&so, &["aes-sizes", "1"]);
    let expected = after_init(AES_SIZE_CALLS.iter().map(|(name, result)| {
        let (_, output) = result.split_once(' ').unwrap();
        (*name, format!("NotOperational {output}"))
    }));
    assert_eq!(lines, expected);
    assert!(ok);
}

/// An empty key is `InvalidInput` from every AES key constructor on an
/// operational module, and `NotOperational` on one that is not: the library
/// sees a pointer that is not NULL and checks the state, then the length.
#[test]
fn an_empty_aes_key_is_invalid_input_or_not_operational() {
    let expected = |error: &str| {
        after_init(
            AES_KEY_METHODS
                .map(|n| (n, format!("{error} output=none")))
                .into_iter(),
        )
    };
    let (lines, ok) = run(&common::lib_dir(), &["aes-empty-keys", "1"]);
    assert_eq!(lines, expected("InvalidInput"));
    assert!(ok);

    let so = shim_without_init("noinit-keys");
    let (lines, ok) = run_with_shim(&so, &["aes-empty-keys", "1"]);
    assert_eq!(lines, expected("NotOperational"));
    assert!(ok);
}

/// What the memory of the two vector forms of AES-GCM holds when it is
/// freed. The shim's `oxi_aes_gcm_seal` and `oxi_aes_gcm_open` fill the
/// output and return `status`, and its `free`, which glibc lets a preloaded
/// object replace, reports on that output's block.
///
/// On success the ciphertext, a plain vector, is freed as written, which
/// shows that the shim sees the free, and the plaintext is freed zeroized.
/// On an error both are freed zeroized before the method returns.
#[cfg(target_env = "gnu")]
#[test]
fn aes_gcm_open_vec_frees_its_plaintext_zeroized() {
    let source = |status: i32| {
        format!(
            "#include <stdint.h>\n#include <string.h>\n#include <unistd.h>\n\
             extern void __libc_free(void *);\n\
             static uint8_t *watched;\nstatic uintptr_t watched_len;\n\
             static int fill(uint8_t *out, uintptr_t len)\n\
             {{ memset(out, 0x5A, len); watched_len = len; watched = out; return {status}; }}\n\
             void free(void *p)\n\
             {{\n\
                 if (p != 0 && p == (void *)watched) {{\n\
                     int held = 0;\n\
                     for (uintptr_t i = 0; i < watched_len; i++) held |= watched[i];\n\
                     const char *line = held ? \"freed: not zeroed\\n\" : \"freed: zeroed\\n\";\n\
                     watched = 0;\n\
                     if (write(1, line, strlen(line)) < 0) _exit(3);\n\
                 }}\n\
                 __libc_free(p);\n\
             }}\n\
             int oxi_aes_gcm_seal(const void *key, void *drbg, const uint8_t *aad,\n\
                 uintptr_t aad_len, const uint8_t *pt, uintptr_t pt_len, uint8_t *ct,\n\
                 uint8_t *iv, uint8_t *tag)\n\
             {{ return fill(ct, pt_len); }}\n\
             int oxi_aes_gcm_open(const void *key, const uint8_t *iv, const uint8_t *aad,\n\
                 uintptr_t aad_len, const uint8_t *ct, uintptr_t ct_len, const uint8_t *tag,\n\
                 uint8_t *pt)\n\
             {{ return fill(pt, ct_len); }}\n"
        )
    };
    let (lines, ok) = run_with_shim(&shim("vec-ok", &source(0)), &["aes-vec-forms", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: ok",
            "aes_gcm_seal_vec: ok",
            "freed: not zeroed",
            "aes_gcm_open_vec: ok",
            "freed: zeroed",
        ]
    );
    assert!(ok);

    let (lines, ok) = run_with_shim(&shim("vec-err", &source(22)), &["aes-vec-forms", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: ok",
            "freed: zeroed",
            "aes_gcm_seal_vec: TagMismatch",
            "freed: zeroed",
            "aes_gcm_open_vec: TagMismatch",
        ]
    );
    assert!(ok);
}

/// `oxi_init_accel` returns 0 but the integrity indicator is not `Passed`: the
/// crate requires both.
#[test]
fn init_requires_the_integrity_indicator_to_read_passed() {
    let so = shim(
        "intnotrun",
        "int oxi_integrity_status(void) { return 0; }\n",
    );
    let (lines, ok) = run_with_shim(&so, &["init", "1"]);
    assert_eq!(
        lines,
        ["init Cnsa2: err code=IntegrityUnverified integrity=Some(NotRun) detail=none"]
    );
    assert!(!ok);
}

/// `Module::implementations` against a library that lists three entries, the
/// last of which returns `code` and, for 0, writes `name` and `status`.
fn implementations_with(case: &str, code: i32, name: &str, status: i32) -> Vec<String> {
    let source = format!(
        "#include <stddef.h>\n#include <stdint.h>\n\
         uintptr_t oxi_implementation_count(void) {{ return 3; }}\n\
         int oxi_implementation_info(uintptr_t index, const char **algorithm,\n\
             const char **name, int *status)\n\
         {{ if (index > 2) return 5;\n\
            if (index == 2 && {code} != 0) return {code};\n\
            *algorithm = index == 0 ? \"first\" : \"second\";\n\
            *name = index == 0 ? \"fast\" : index == 1 ? \"faster\" : {name};\n\
            *status = index == 2 ? {status} : (int)index;\n\
            return 0; }}\n"
    );
    let so = shim(&format!("impl{case}"), &source);
    run_with_shim(&so, &["implementations", "1"]).0
}

/// `Module::implementations` returns every entry the library lists, in its
/// order, and maps each status value the header defines.
#[test]
fn implementations_returns_each_entry_of_the_library() {
    assert_eq!(
        implementations_with("ok", 0, "\"portable\"", 2),
        [
            "init Cnsa2: ok",
            "first: fast NotTested",
            "second: faster Tested",
            "second: portable Selected",
        ]
    );
}

/// An entry the library refuses, or reports with a null name or a status the
/// header does not define, is an error and no part of the list is returned.
#[test]
fn implementations_refuses_an_entry_that_cannot_be_right() {
    for (case, code, name, status, error) in [
        ("state", 1, "\"portable\"", 2, "NotOperational"),
        ("null", 0, "NULL", 2, "Internal"),
        ("status", 0, "\"portable\"", 3, "Internal"),
    ] {
        assert_eq!(
            implementations_with(case, code, name, status),
            [
                "init Cnsa2: ok".to_owned(),
                format!("implementations: {error}")
            ],
            "{case}"
        );
    }
}

/// The library leaves its operational state after initialisation:
/// `Module::is_operational` reads it live.
#[test]
fn is_operational_reads_the_state_live() {
    let so = shim(
        "flip",
        "static int calls;\nint oxi_is_operational(void) { return calls++ == 0 ? 1 : 0; }\n",
    );
    let (lines, _) = run_with_shim(&so, &["services", "1"]);
    assert_eq!(lines[..2], ["init Cnsa2: ok", "is_operational: false"]);
}

/// An encryption the library refuses after writing into all three outputs:
/// the method returns an error and the ciphertext is zeroed. The IV and tag
/// are locals the method never returns on an error, so the shim's bytes in
/// them are not observable through the crate.
#[test]
fn a_failed_encryption_leaves_the_output_zeroed() {
    let so = shim(
        "encfail",
        "#include <stdint.h>\n#include <string.h>\n\
         int oxi_aes_gcm_seal(const void *key, void *drbg, const uint8_t *aad,\n\
             uintptr_t aad_len, const uint8_t *pt, uintptr_t pt_len, uint8_t *ct,\n\
             uint8_t *iv, uint8_t *tag)\n\
         { memset(ct, 0x5A, pt_len); memset(iv, 0x5A, 12); memset(tag, 0x5A, 16); return 255; }\n",
    );
    let (lines, _) = run_with_shim(&so, &["services", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: ok",
            "is_operational: true",
            "encrypt: err output=zeroed",
            "encrypt error: Internal"
        ]
    );
}

#[test]
fn the_signed_library_passes_through_the_probe() {
    let (lines, ok) = run(&common::lib_dir(), &["init", "1"]);
    assert_eq!(lines, ["init Cnsa2: ok"]);
    assert!(ok);
}

#[test]
fn the_unsigned_library_is_refused() {
    let (lines, ok) = run(&common::fixture_dir().join("unsigned"), &["init", "1"]);
    assert_eq!(
        lines,
        ["init Cnsa2: err code=SelfTestFailed integrity=Some(SlotInvalid) detail=some"]
    );
    assert!(!ok);
}

#[test]
fn repeated_failure_reports_each_call_as_the_library_does() {
    let (lines, _) = run(&common::fixture_dir().join("unsigned"), &["init", "1", "1"]);
    assert_eq!(
        lines,
        [
            "init Cnsa2: err code=SelfTestFailed integrity=Some(SlotInvalid) detail=some",
            "init Cnsa2: err code=NotOperational integrity=Some(SlotInvalid) detail=some",
        ]
    );
}

#[test]
fn an_invalid_profile_does_not_initialise() {
    let (lines, ok) = run(&common::lib_dir(), &["init", "99", "1"]);
    assert_eq!(
        lines,
        [
            "init Unknown(99): err code=InvalidInput integrity=Some(NotRun) detail=none",
            "init Cnsa2: ok"
        ]
    );
    assert!(ok);
}

#[test]
fn an_unknown_spelling_of_a_known_profile_is_that_profile() {
    let (lines, ok) = run(&common::lib_dir(), &["init", "u1", "1"]);
    assert_eq!(lines, ["init Unknown(1): ok", "init Cnsa2: ok"]);
    assert!(ok);
}

#[test]
fn a_modified_library_fails_its_integrity_test() {
    // One byte of the embedded manifest text, inside the signed extent and
    // outside the version line.
    let dir = patched("tampered", |b| {
        replace_once(
            b,
            b"Pure-Rust cryptographic module targeting",
            b"Pure-Rust cryptographic module targetinG",
        );
    });
    let (lines, ok) = run(&dir, &["init", "1"]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        lines,
        ["init Cnsa2: err code=SelfTestFailed integrity=Some(SignatureInvalid) detail=some"]
    );
    assert!(!ok);
}

/// The release version the crate was built as, which the fixture library
/// states in its manifest.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Another version of the same length: the last digit changed.
fn other_version() -> String {
    let (head, last) = VERSION.split_at(VERSION.len() - 1);
    format!("{head}{}", if last == "9" { "8" } else { "9" })
}

/// The library's version line, edited to [`other_version`]; the signature
/// then no longer holds, but the version and ABI checks run before the
/// integrity test.
fn edit_version(b: &mut [u8]) {
    let line = |v: &str| format!("library:\n  name: oxicrypt\n  version: \"{v}\"");
    replace_once(
        b,
        line(VERSION).as_bytes(),
        line(&other_version()).as_bytes(),
    );
}

/// The refusal a library at [`other_version`] without `oxi_abi_version` gets.
fn version_refusal() -> String {
    format!(
        "init Cnsa2: err code=LibraryVersion {{ library: Some({:?}), crate_: {VERSION:?} }} integrity=None detail=none",
        other_version()
    )
}

/// The `oxi_abi_version` export, renamed in the dynamic string table, as a
/// library that predates the function has none.
fn drop_abi_version(b: &mut [u8]) {
    replace_once(b, b"\0oxi_abi_version\0", b"\0oxi_abi_versioX\0");
}

/// The file offset of `symbol`'s code in the library at `lib`, from its
/// dynamic symbol table and program headers.
fn code_offset(lib: &Path, symbol: &str) -> usize {
    let nm = Command::new("nm")
        .args(["-D", "--defined-only"])
        .arg(lib)
        .output()
        .unwrap();
    let nm = String::from_utf8_lossy(&nm.stdout).into_owned();
    let vaddr = nm
        .lines()
        .find_map(|l| {
            let mut f = l.split_whitespace();
            let addr = f.next()?;
            (f.nth(1)? == symbol).then(|| usize::from_str_radix(addr, 16).unwrap())
        })
        .expect("symbol in the dynamic table");
    let segs = Command::new("readelf")
        .arg("-lW")
        .arg(lib)
        .output()
        .unwrap();
    let segs = String::from_utf8_lossy(&segs.stdout).into_owned();
    segs.lines()
        .filter(|l| l.trim_start().starts_with("LOAD"))
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hex = |s: &str| usize::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
            let (offset, seg_vaddr, filesz) = (hex(f[1]), hex(f[2]), hex(f[4]));
            (seg_vaddr <= vaddr && vaddr < seg_vaddr + filesz).then(|| vaddr - seg_vaddr + offset)
        })
        .expect("a LOAD segment holding the symbol")
}

const OTHER_ABI: i32 = oxicrypt::OXI_ABI_VERSION + 1;

fn abi_source(abi: i32) -> String {
    format!("int oxi_abi_version(void) {{ return {abi}; }}\n")
}

/// The library's own `oxi_abi_version`, patched in a copy to return
/// [`OTHER_ABI`]. The version and ABI checks run before the integrity test,
/// so the patch is refused by the ABI check, not by the broken signature.
/// The patch is of x86_64 code, so it runs only on x86_64.
#[cfg(target_arch = "x86_64")]
#[test]
fn a_library_of_another_abi_is_refused_before_init() {
    let lib = common::lib_dir().join("liboxicrypt_ffi.so");
    let at = code_offset(&lib, "oxi_abi_version");
    let own = u8::try_from(oxicrypt::OXI_ABI_VERSION).unwrap();
    let other = u8::try_from(OTHER_ABI).unwrap();
    let dir = patched("abi-other", |b| {
        // `mov eax, imm32; ret`, the whole function.
        assert_eq!(b[at..at + 6], [0xb8, own, 0x00, 0x00, 0x00, 0xc3]);
        b[at + 1] = other;
    });
    let (lines, ok) = run(&dir, &["init", "1"]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        lines,
        [format!(
            "init Cnsa2: err code=LibraryAbi {{ library: {OTHER_ABI}, crate_: {} }} \
             integrity=None detail=none",
            oxicrypt::OXI_ABI_VERSION
        )]
    );
    assert!(!ok);
}

/// Another object defining `oxi_abi_version`, loaded ahead of the library,
/// does not stand in for the library's own.
#[test]
fn a_foreign_oxi_abi_version_does_not_override_the_librarys() {
    let so = shim("abi-other", &abi_source(OTHER_ABI));
    let (lines, ok) = run_with_shim(&so, &["init", "1"]);
    assert_eq!(lines, ["init Cnsa2: ok"]);
    assert!(ok);
}

/// The library's own number is read even when a foreign definition comes
/// first in the lookup scope: a library of another release version with
/// the crate's ABI number passes the ABI check, and is then refused by its
/// integrity test because the edit broke its signature, not by the version
/// rule.
#[test]
fn the_librarys_own_oxi_abi_version_is_read_past_a_foreign_one() {
    let dir = patched("own-past-foreign", edit_version);
    let so = shim("abi-other-past", &abi_source(OTHER_ABI));
    let out = Command::new(probe())
        .args(["init", "1"])
        .env("LD_LIBRARY_PATH", &dir)
        .env("LD_PRELOAD", &so)
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        ["init Cnsa2: err code=SelfTestFailed integrity=Some(SignatureInvalid) detail=some"]
    );
}

/// Nor does it stand in for a library that has none: the release-version
/// rule still applies.
#[test]
fn a_foreign_oxi_abi_version_does_not_stand_in_for_a_missing_one() {
    let dir = patched("foreign-noabi", |b| {
        edit_version(b);
        drop_abi_version(b);
    });
    let so = shim("abi-own", &abi_source(oxicrypt::OXI_ABI_VERSION));
    let out = Command::new(probe())
        .args(["init", "1"])
        .env("LD_LIBRARY_PATH", &dir)
        .env("LD_PRELOAD", &so)
        .output()
        .unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.lines().collect::<Vec<_>>(), [version_refusal()]);
}

/// A library of another release version with this crate's ABI number passes
/// the ABI check, which replaces the version rule, and then fails its
/// integrity test, because the edit invalidated its signature.
#[test]
fn the_abi_number_decides_and_not_the_release_version() {
    let dir = patched("version", edit_version);
    let (lines, ok) = run(&dir, &["init", "1"]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        lines,
        ["init Cnsa2: err code=SelfTestFailed integrity=Some(SignatureInvalid) detail=some"]
    );
    assert!(!ok);
}

#[test]
fn without_oxi_abi_version_the_release_version_decides() {
    let dir = patched("noabi-version", |b| {
        edit_version(b);
        drop_abi_version(b);
    });
    let (lines, ok) = run(&dir, &["init", "1"]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(lines, [version_refusal()]);
    assert!(!ok);

    // The same library at this crate's version passes the fallback, and is
    // then refused by its integrity test, since the rename changed it.
    let dir = patched("noabi", drop_abi_version);
    let (lines, _) = run(&dir, &["init", "1"]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(
        lines,
        ["init Cnsa2: err code=SelfTestFailed integrity=Some(SignatureInvalid) detail=some"]
    );
}

#[test]
fn a_library_signed_with_another_key_is_refused_by_the_pin() {
    let (lines, ok) = run(&common::fixture_dir().join("second-key"), &["init", "1"]);
    if cfg!(oxicrypt_pinned) {
        let line = &lines[0];
        assert!(
            line.starts_with("init Cnsa2: err code=KeyFingerprint { found: sha256:"),
            "{line}"
        );
        let expected = common::fixture_fingerprint();
        assert!(line.contains(&format!("expected: {expected} }}")), "{line}");
        assert!(
            line.ends_with("integrity=Some(Passed) detail=none"),
            "{line}"
        );
        assert!(!ok);
    } else {
        assert_eq!(lines, ["init Cnsa2: ok"]);
    }
}

#[test]
fn a_c_caller_first_with_another_profile() {
    let (lines, ok) = run(&common::lib_dir(), &["c-first", "0", "1", "0"]);
    assert_eq!(
        lines,
        [
            "c oxi_init(0): 0",
            "init Cnsa2: err code=ProfileMismatch { active: Unrestricted, requested: Cnsa2 } integrity=Some(Passed) detail=none",
            "init Unrestricted: ok",
        ]
    );
    assert!(ok);
}

#[test]
fn a_failed_first_initialisation_by_a_c_caller() {
    let (lines, ok) = run(
        &common::fixture_dir().join("unsigned"),
        &["c-first", "1", "1"],
    );
    assert_eq!(
        lines,
        [
            "c oxi_init(1): 2",
            "init Cnsa2: err code=NotOperational integrity=Some(SlotInvalid) detail=some",
        ]
    );
    assert!(!ok);
}

#[test]
fn two_threads_with_different_profiles_one_succeeds() {
    for _ in 0..5 {
        let (lines, ok) = run(&common::lib_dir(), &["threads", "1", "0"]);
        assert!(ok, "{lines:?}");
        assert_eq!(lines.iter().filter(|l| l.ends_with(": ok")).count(), 1);
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("ProfileMismatch"))
                .count(),
            1,
            "{lines:?}"
        );
    }
}
