//! What the harness records of a vector set: the acceleration setting and the
//! implementations that served it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../crates/oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../crates/oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;
#[path = "../../crates/oxicrypt-sha/tests/common/start.rs"]
mod start;

use acvp_harness::acceleration::{REACHES, Reach, Run, SERVED, recorded};
use acvp_harness::json::{self, JsonValue};
use acvp_harness::{dispatch, rsp, shs};
use oxicrypt_module::{Acceleration, Implementation};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// The lists of the crates that have one.
const LISTS: [&[Implementation]; 2] =
    [oxicrypt_sha::IMPLEMENTATIONS, oxicrypt_aes::IMPLEMENTATIONS];

/// Makes the module operational with the self-tests of every listed
/// implementation.
fn start_module(setting: Acceleration) {
    start::start(
        setting,
        &[
            (oxicrypt_sha::KATS, oxicrypt_sha::IMPLEMENTATIONS),
            (oxicrypt_aes::KATS, oxicrypt_aes::IMPLEMENTATIONS),
        ],
    );
}

/// The accelerated implementations that serve `operation` with the setting on:
/// the first in list order that this processor runs. It panics on one that
/// `OXI_REQUIRE_ACCEL` names and the processor does not run.
fn serving(operation: &str) -> Option<&'static str> {
    let of_operation: Vec<_> = LISTS
        .iter()
        .flat_map(|list| list.iter())
        .filter(|entry| entry.algorithm.to_str() == Ok(operation))
        .collect();
    assert!(!of_operation.is_empty(), "no list has {operation:?}");
    let runs: Vec<&str> = of_operation
        .iter()
        .filter(|entry| entry.accelerated)
        .map(|entry| (entry.name.to_str().unwrap(), entry.tested))
        .filter(|(name, tested)| accel::runs(name, tested))
        .map(|(name, _)| name)
        .collect();
    runs.first().copied()
}

fn vendored(relative: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vendor/nist")
        .join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The record of the CAVP file `file` run as `algorithm`.
fn run_cavp(algorithm: &str, file: &str) -> Run {
    let text = vendored(&format!("cavp-shs/shabytetestvectors/{file}"));
    let doc = rsp::parse(&text).unwrap();
    assert!(!doc.cases.is_empty());
    let registry = shs::with_default_shs_handlers();
    let (response, run) = recorded(|| shs::process_shs(algorithm, &doc, &registry));
    response.unwrap();
    run
}

/// With the setting on, a SHA-256 set names the implementation of the
/// compression that served it, and a SHA-512 set, which reaches no operation
/// with an accelerated implementation, names none. With the setting off,
/// neither names one.
#[test]
fn evidence_names_only_implementations_that_served() {
    let isolated = |case, body: fn()| {
        isolated::isolated_case(
            module_path!(),
            "evidence_names_only_implementations_that_served",
            case,
            body,
        );
    };
    isolated("on", || {
        start_module(Acceleration::On);
        let served: Vec<_> = serving("SHA-256 compression").into_iter().collect();
        let sha256 = run_cavp("SHA-256", "SHA256ShortMsg.rsp");
        assert_eq!(sha256.acceleration, Acceleration::On);
        assert_eq!(sha256.implementations, served);
        let sha512 = run_cavp("SHA-512", "SHA512ShortMsg.rsp");
        assert_eq!(sha512.acceleration, Acceleration::On);
        assert_eq!(sha512.implementations, Vec::<&str>::new());
    });
    isolated("off", || {
        start_module(Acceleration::Off);
        for (algorithm, file) in [
            ("SHA-256", "SHA256ShortMsg.rsp"),
            ("SHA-512", "SHA512ShortMsg.rsp"),
        ] {
            let run = run_cavp(algorithm, file);
            assert_eq!(run.acceleration, Acceleration::Off);
            assert_eq!(run.implementations, Vec::<&str>::new(), "{algorithm}");
        }
    });
}

/// Every accelerated implementation of the lists has a counter, in list order.
/// A counter of an implementation that no list holds is that of an excluded
/// one, or `tools/doc-guard` refuses it.
#[test]
fn every_accelerated_implementation_has_a_counter() {
    let listed: Vec<&str> = LISTS
        .iter()
        .flat_map(|list| list.iter())
        .filter(|entry| entry.accelerated)
        .map(|entry| entry.name.to_str().unwrap())
        .collect();
    let counted: Vec<&str> = SERVED
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| listed.contains(name))
        .collect();
    assert_eq!(counted, listed);
}

/// The binary refuses another value of the flag with the usage error, and
/// `--lama` answers before the flag is read. A signed binary starts the module
/// under the setting it is given and says so. An unsigned one does not start,
/// so of that one only the refusals and `--lama` are checked here:
/// `acceleration_flag_gives_the_setting_of_the_module` in `main.rs` shows that
/// the setting reaches the module.
#[test]
fn acceleration_flag_of_the_binary() {
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_acvp-harness"))
            .args(args)
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };
    for args in [
        &["--acceleration", "auto"][..],
        &["--acceleration"],
        &["--acceleration=on"],
    ] {
        let (code, _, message) = run(args);
        assert_eq!(code, Some(2), "{message}");
        assert!(message.contains(args[args.len() - 1]), "{message}");
    }
    let (code, _, message) = run(&["--lama", "--acceleration", "auto"]);
    assert_eq!((code, message.as_str()), (Some(0), ""));

    let is_signed = run(&[]).0 == Some(0);
    if is_signed {
        for (args, setting) in [
            (&[][..], "off"),
            (&["--acceleration", "off"], "off"),
            (&["--acceleration", "on"], "on"),
        ] {
            let (code, banner, message) = run(args);
            assert_eq!(code, Some(0), "{message}");
            let line = format!("Acceleration setting: {setting}");
            assert!(banner.lines().any(|l| l == line), "{args:?}: {banner}");
        }
    }
}

// ----- the operations each algorithm reaches -----

fn text<'a>(object: &'a JsonValue, field: &str) -> Option<&'a str> {
    object.get(field).and_then(JsonValue::as_str)
}

/// The field `name` of `object`, to change.
fn field<'a>(object: &'a mut JsonValue, name: &str) -> &'a mut JsonValue {
    let JsonValue::Object(fields) = object else {
        panic!("not an object");
    };
    let found = fields.iter_mut().find(|(key, _)| key == name);
    &mut found.unwrap_or_else(|| panic!("no field {name}")).1
}

/// The array `name` of `object`, to change.
fn items<'a>(object: &'a mut JsonValue, name: &str) -> &'a mut Vec<JsonValue> {
    let JsonValue::Array(items) = field(object, name) else {
        panic!("{name} is no array");
    };
    items
}

/// Gives `set`, a vendored vector set, the shape the server sends where the
/// two differ in what the module computes. A vendored set holds the private
/// key or the nonce that makes its answer reproducible; without them the
/// module generates its own.
fn as_sent_by_the_server(set: &mut JsonValue) {
    let (removed, renamed): (&[&str], &[(&str, &str)]) = match text(set, "algorithm") {
        Some("ECDSA" | "EDDSA") => (&["d", "k"], &[]),
        Some("KAS-ECC-SSC") => (
            &["d"],
            &[
                ("peerPublicKeyX", "ephemeralPublicServerX"),
                ("peerPublicKeyY", "ephemeralPublicServerY"),
            ],
        ),
        Some("KAS-FFC-SSC") => (&["x"], &[("y", "ephemeralPublicServer")]),
        Some("ACVP-AES-GCM") => (&["ivGen"], &[]),
        _ => return,
    };
    let is_gcm = text(set, "algorithm") == Some("ACVP-AES-GCM");
    let change = |object: &mut JsonValue| {
        let JsonValue::Object(fields) = object else {
            panic!("not an object");
        };
        fields.retain(|(name, _)| !removed.contains(&name.as_str()));
        for (name, _) in fields {
            if let Some((_, to)) = renamed.iter().find(|(from, _)| from == name) {
                *name = (*to).to_string();
            }
        }
    };
    for group in items(set, "testGroups") {
        change(group);
        items(group, "tests").iter_mut().for_each(change);
        // The handler encrypts only under an IV that the module generates.
        if let (true, JsonValue::Object(fields)) = (is_gcm, group) {
            let internal = JsonValue::String("internal".to_string());
            fields.push(("ivGen".to_string(), internal));
        }
    }
}

/// Makes `set`, a vendored set of a key agreement, one of the test type VAL,
/// in which the server gives the module's private key.
fn as_validation(set: &mut JsonValue) {
    for group in items(set, "testGroups") {
        *field(group, "testType") = JsonValue::String("VAL".to_string());
        for case in items(group, "tests") {
            let JsonValue::Object(fields) = case else {
                panic!("not an object");
            };
            for (name, _) in fields {
                *name = match name.as_str() {
                    "d" | "x" => "ephemeralPrivateIut",
                    "peerPublicKeyX" => "ephemeralPublicServerX",
                    "peerPublicKeyY" => "ephemeralPublicServerY",
                    "y" => "ephemeralPublicServer",
                    other => other,
                }
                .to_string();
            }
        }
    }
}

/// Every vendored ACVP vector set, those of LMS a second time under the
/// revision `SP800-208`, one of the test type VAL for each vendored set of a
/// key agreement, and sets for the registered algorithms that have none: one
/// each, and for SLH-DSA sigVer one for each parameter set. The answers in
/// these are not compared here, so a signature of zeros will do.
fn prompts() -> Vec<JsonValue> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vendor/nist/acvp-server/gen-val/json-files");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&root)
        .unwrap()
        .flat_map(|dir| std::fs::read_dir(dir.unwrap().path()).unwrap())
        .map(|file| file.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    let mut out: Vec<JsonValue> = files
        .iter()
        .map(|path| json::parse(&std::fs::read_to_string(path).unwrap()).unwrap())
        .filter(|set| set.get("testGroups").is_some())
        .collect();
    let mut validation: Vec<JsonValue> = out
        .iter()
        .filter(|set| matches!(text(set, "algorithm"), Some("KAS-ECC-SSC" | "KAS-FFC-SSC")))
        .cloned()
        .collect();
    validation.iter_mut().for_each(as_validation);
    out.iter_mut().for_each(as_sent_by_the_server);
    out.append(&mut validation);

    let mut lms: Vec<JsonValue> = out
        .iter()
        .filter(|set| text(set, "algorithm") == Some("LMS"))
        .cloned()
        .collect();
    for set in &mut lms {
        *field(set, "revision") = JsonValue::String("SP800-208".to_string());
    }
    out.append(&mut lms);

    for algorithm in [
        "SHA-1",
        "SHA2-224",
        "SHA2-256",
        "SHA2-384",
        "SHA2-512",
        "SHA2-512/224",
        "SHA2-512/256",
    ] {
        out.push(
            json::parse(&format!(
                r#"{{"algorithm": "{algorithm}", "revision": "1.0", "testGroups": [{{"tgId": 1,
                "testType": "AFT", "tests": [{{"tcId": 1, "len": 24, "msg": "616263"}}]}}]}}"#
            ))
            .unwrap(),
        );
    }
    // Any odd modulus of the size will do to encrypt to.
    out.push(
        json::parse(&format!(
            r#"{{"algorithm": "KTS-IFC", "revision": "Sp800-56Br2", "testGroups": [{{"tgId": 1,
            "testType": "AFT", "scheme": "KTS-OAEP-basic", "kasRole": "initiator",
            "modulo": 2048, "l": 256, "ktsConfiguration": {{"hashAlg": "SHA2-256"}},
            "tests": [{{"tcId": 1, "serverN": "{}", "serverE": "010001"}}]}}]}}"#,
            "FF".repeat(256)
        ))
        .unwrap(),
    );
    let verification = |algorithm: &str, revision: &str, group: &str, key: String, sig: usize| {
        let signature = "00".repeat(sig);
        json::parse(&format!(
            r#"{{"algorithm": "{algorithm}", "mode": "sigVer", "revision": "{revision}",
            "testGroups": [{{"tgId": 1, "testType": "AFT", {group}, "pk": "{key}",
            "signatureInterface": "internal",
            "tests": [{{"tcId": 1, "message": "616263", "pk": "{key}",
            "signature": "{signature}"}}]}}]}}"#
        ))
        .unwrap()
    };
    for (set, n, signature) in SLH_DSA_SETS {
        let group = format!(r#""parameterSet": "{set}""#);
        let key = "0000".repeat(n);
        out.push(verification("SLH-DSA", "FIPS205", &group, key, signature));
    }
    // The first four bytes of the key are the algorithm identifier.
    out.push(verification(
        "XMSS",
        "1.0",
        r#""parameterSet": "XMSS-SHA2_10_256""#,
        format!("00000001{}", "00".repeat(64)),
        oxicrypt_xmss::SIGNATURE_LEN,
    ));
    out
}

/// The P-384 vector sets of ECDSA and KAS-ECC-SSC: the vendored ones are of
/// P-256. The keys and the signature they need are made here.
fn p384_prompts(registry: &dispatch::Registry) -> Vec<JsonValue> {
    let answer = |set: &JsonValue| dispatch::process(set, registry).unwrap();
    let set = |fields: &str, case: &str| {
        json::parse(&format!(
            r#"{{{fields}, "testGroups": [{{"tgId": 1, "testType": "AFT", "curve": "P-384",
            "domainParameterGenerationMode": "P-384", "hashAlg": "SHA2-384",
            "tests": [{{"tcId": 1 {case}}}]}}]}}"#
        ))
        .unwrap()
    };
    let ecdsa =
        |mode: &str| format!(r#""algorithm": "ECDSA", "mode": "{mode}", "revision": "FIPS186-5""#);
    let group = |set: &JsonValue| set.get("testGroups").unwrap().as_array().unwrap()[0].clone();
    let case = |set: &JsonValue| group(set).get("tests").unwrap().as_array().unwrap()[0].clone();
    let get = |object: &JsonValue, name: &str| text(object, name).unwrap().to_owned();

    let key_gen = set(&ecdsa("keyGen"), "");
    let sig_gen = set(&ecdsa("sigGen"), r#", "message": "616263""#);
    let key = case(&answer(&key_gen));
    let signed = answer(&sig_gen);
    let signature = case(&signed);
    let sig_ver = set(
        &ecdsa("sigVer"),
        &format!(
            r#", "message": "616263", "qx": "{}", "qy": "{}", "r": "{}", "s": "{}""#,
            get(&group(&signed), "qx"),
            get(&group(&signed), "qy"),
            get(&signature, "r"),
            get(&signature, "s")
        ),
    );
    let verified = case(&answer(&sig_ver));
    assert_eq!(verified.get("testPassed"), Some(&JsonValue::Bool(true)));
    let agreement = set(
        r#""algorithm": "KAS-ECC-SSC", "revision": "Sp800-56Ar3""#,
        &format!(
            r#", "ephemeralPublicServerX": "{}", "ephemeralPublicServerY": "{}""#,
            get(&key, "qx"),
            get(&key, "qy")
        ),
    );
    let key_ver = set(
        &ecdsa("keyVer"),
        &format!(
            r#", "qx": "{}", "qy": "{}""#,
            get(&key, "qx"),
            get(&key, "qy")
        ),
    );
    vec![key_gen, key_ver, sig_gen, sig_ver, agreement]
}

/// The parameter sets of SLH-DSA, each with the bytes of its hash value and of
/// its signature (FIPS 205 §11 Table 2).
const SLH_DSA_SETS: [(&str, usize, usize); 12] = [
    ("SLH-DSA-SHA2-128s", 16, 7_856),
    ("SLH-DSA-SHA2-128f", 16, 17_088),
    ("SLH-DSA-SHA2-192s", 24, 16_224),
    ("SLH-DSA-SHA2-192f", 24, 35_664),
    ("SLH-DSA-SHA2-256s", 32, 29_792),
    ("SLH-DSA-SHA2-256f", 32, 49_856),
    ("SLH-DSA-SHAKE-128s", 16, 7_856),
    ("SLH-DSA-SHAKE-128f", 16, 17_088),
    ("SLH-DSA-SHAKE-192s", 24, 16_224),
    ("SLH-DSA-SHAKE-192f", 24, 35_664),
    ("SLH-DSA-SHAKE-256s", 32, 29_792),
    ("SLH-DSA-SHAKE-256f", 32, 49_856),
];

/// Vector sets of the parameter sets of ML-KEM, ML-DSA and SLH-DSA that the
/// vendored ones have at most a key check for. The keys and the signatures
/// they need are made here.
fn parameter_set_prompts(registry: &dispatch::Registry) -> Vec<JsonValue> {
    let set = |service: [&str; 3], group: &str, case: &str| {
        let [algorithm, mode, revision] = service;
        json::parse(&format!(
            r#"{{"algorithm": "{algorithm}", "mode": "{mode}", "revision": "{revision}",
            "testGroups": [{{"tgId": 1, "testType": "AFT", {group},
            "tests": [{{"tcId": 1, {case}}}]}}]}}"#
        ))
        .unwrap()
    };
    // The fields of the one case of the answer to `set`.
    let answer = |set: &JsonValue| {
        let mut answer = dispatch::process(set, registry).unwrap();
        items(&mut items(&mut answer, "testGroups")[0], "tests").remove(0)
    };
    let get = |case: &JsonValue, name: &str| text(case, name).unwrap().to_owned();
    let seed = "00".repeat(32);
    let mut out = Vec::new();

    for name in ["ML-KEM-512", "ML-KEM-768"] {
        let group = format!(r#""parameterSet": "{name}""#);
        let key_gen = set(
            ["ML-KEM", "keyGen", "FIPS203"],
            &group,
            &format!(r#""d": "{seed}", "z": "{seed}""#),
        );
        let key = answer(&key_gen);
        let encapsulation = set(
            ["ML-KEM", "encapDecap", "FIPS203"],
            &format!(r#"{group}, "function": "encapsulation""#),
            &format!(r#""ek": "{}", "m": "{seed}""#, get(&key, "ek")),
        );
        let decapsulation = set(
            ["ML-KEM", "encapDecap", "FIPS203"],
            &format!(r#"{group}, "function": "decapsulation""#),
            &format!(
                r#""dk": "{}", "c": "{}""#,
                get(&key, "dk"),
                get(&answer(&encapsulation), "c")
            ),
        );
        out.extend([key_gen, encapsulation, decapsulation]);
    }
    for name in ["ML-DSA-44", "ML-DSA-65"] {
        let group = format!(r#""parameterSet": "{name}""#);
        let key_gen = set(
            ["ML-DSA", "keyGen", "FIPS204"],
            &group,
            &format!(r#""seed": "{seed}""#),
        );
        let key = answer(&key_gen);
        let internal = format!(
            r#"{group}, "deterministic": true, "signatureInterface": "internal",
            "externalMu": false"#
        );
        let sig_gen = set(
            ["ML-DSA", "sigGen", "FIPS204"],
            &internal,
            &format!(r#""message": "616263", "sk": "{}""#, get(&key, "sk")),
        );
        let sig_ver = set(
            ["ML-DSA", "sigVer", "FIPS204"],
            &internal,
            &format!(
                r#""message": "616263", "pk": "{}", "signature": "{}""#,
                get(&key, "pk"),
                get(&answer(&sig_gen), "signature")
            ),
        );
        let verified = answer(&sig_ver);
        assert_eq!(verified.get("testPassed"), Some(&JsonValue::Bool(true)));
        out.extend([key_gen, sig_gen, sig_ver]);
    }
    for (name, n, _) in SLH_DSA_SETS {
        if ["SHA2-128f", "SHA2-256s", "SHAKE-128f"].contains(&&name["SLH-DSA-".len()..]) {
            continue;
        }
        let group = format!(r#""parameterSet": "{name}""#);
        let part = "00".repeat(n);
        out.push(set(
            ["SLH-DSA", "keyGen", "FIPS205"],
            &group,
            &format!(r#""skSeed": "{part}", "skPrf": "{part}", "pkSeed": "{part}""#),
        ));
        // Any key of the length will do to sign with.
        out.push(set(
            ["SLH-DSA", "sigGen", "FIPS205"],
            &format!(r#"{group}, "deterministic": true"#),
            &format!(r#""message": "616263", "sk": "{}""#, part.repeat(4)),
        ));
    }
    out
}

/// The hash functions, curves, groups and parameter sets that the registration
/// `capability` gives: the values that can choose what a test group reaches.
/// A length or a modulus is not among them.
fn parameters(capability: &JsonValue, out: &mut BTreeSet<String>) {
    match capability {
        JsonValue::String(value) => {
            let kinds = ["SHA", "HMAC-SHA", "P-", "ED-", "AES-"];
            if kinds.iter().any(|kind| value.starts_with(kind)) {
                out.insert(value.clone());
            }
        }
        JsonValue::Array(items) => items.iter().for_each(|item| parameters(item, out)),
        JsonValue::Object(fields) => fields
            .iter()
            .filter(|(name, _)| !["algorithm", "prereqVals"].contains(&name.as_str()))
            .for_each(|(name, value)| match (name.as_str(), value) {
                ("lmsMode" | "lmOtsMode", JsonValue::String(value)) => {
                    out.insert(value.clone());
                }
                (
                    "parameterSets" | "domainParameterGenerationMethods",
                    JsonValue::Array(values),
                ) => {
                    let values = values.iter().filter_map(JsonValue::as_str);
                    out.extend(values.map(str::to_owned));
                }
                (_, value) => parameters(value, out),
            }),
        _ => {}
    }
}

/// `set` as one vector set per test group.
fn single_groups(set: &JsonValue) -> Vec<JsonValue> {
    let groups = set.get("testGroups").and_then(JsonValue::as_array);
    groups
        .unwrap()
        .iter()
        .map(|group| {
            let group = group.clone();
            let mut set = set.clone();
            *field(&mut set, "testGroups") = JsonValue::Array(vec![group]);
            set
        })
        .collect()
}

type Key = (String, Option<String>);

/// The registered algorithms, each with its mode, and the [`parameters`] of
/// each.
fn registered() -> BTreeMap<Key, BTreeSet<String>> {
    let mut out: BTreeMap<Key, BTreeSet<String>> = BTreeMap::new();
    dispatch::with_default_handlers().for_each_handler(|handler| {
        if let Some(capability) = handler.acvp_capabilities() {
            let key = (
                handler.algorithm().to_string(),
                handler.mode().map(str::to_string),
            );
            parameters(&capability, out.entry(key).or_default());
        }
    });
    out
}

/// The implementations that serve `operations` with the setting on.
fn serving_all(operations: &[&str]) -> BTreeSet<&'static str> {
    operations.iter().filter_map(|o| serving(o)).collect()
}

/// A test group, for a message: its fields but the cases.
fn described(set: &JsonValue) -> String {
    let groups = set.get("testGroups").and_then(JsonValue::as_array);
    let JsonValue::Object(fields) = &groups.unwrap()[0] else {
        panic!("a group is no object");
    };
    fields
        .iter()
        .filter_map(|(name, value)| Some(format!("{name}={}", value.as_str()?)))
        .filter(|field| field.len() < 60)
        .collect::<Vec<_>>()
        .join(" ")
}

/// With the setting on, every test group of an algorithm is served by the
/// implementations of the operations that [`REACHES`] says every group
/// reaches, some and not all are served by those of the operations it says
/// some reach, and none is served by another. On a processor that runs no
/// accelerated implementation this shows only that none is named.
#[test]
fn reached_operations_are_those_measured() {
    isolated::isolated(
        module_path!(),
        "reached_operations_are_those_measured",
        || {
            start_module(Acceleration::On);
            let registry = dispatch::with_default_handlers();
            // For each algorithm, its groups and what served each.
            let mut measured: BTreeMap<Key, Vec<(String, BTreeSet<&str>)>> = BTreeMap::new();
            let mut run_text: BTreeMap<Key, String> = BTreeMap::new();
            let mut sets = prompts();
            sets.append(&mut p384_prompts(&registry));
            sets.append(&mut parameter_set_prompts(&registry));
            for set in sets {
                let key = (
                    text(&set, "algorithm").unwrap().to_string(),
                    text(&set, "mode").map(str::to_string),
                );
                for group in single_groups(&set) {
                    let (response, run) = recorded(|| dispatch::process(&group, &registry));
                    // Some vendored HMAC and PBKDF groups are outside what the
                    // module registers, and one LMS group has a test type its
                    // handler refuses. An algorithm with no other group fails
                    // below.
                    if response.is_err() {
                        continue;
                    }
                    let served = run.implementations.into_iter().collect();
                    let groups = measured.entry(key.clone()).or_default();
                    groups.push((described(&group), served));
                    let text = run_text.entry(key.clone()).or_default();
                    text.push_str(&json::to_pretty_string(&group));
                }
            }

            let registered = registered();
            for reach in REACHES {
                let key = (reach.algorithm.to_string(), reach.mode.map(str::to_string));
                assert!(registered.contains_key(&key), "{key:?} is not registered");
            }
            let mut faults = Vec::new();
            for (key, parameters) in &registered {
                // Without a group of each parameter, a group that differs could
                // go unseen.
                for parameter in parameters {
                    let ran = run_text.get(key);
                    if !ran.is_some_and(|text| text.contains(&format!("\"{parameter}\""))) {
                        faults.push(format!("{key:?}: no group of {parameter} was run"));
                    }
                }
                let reach: Vec<&Reach> = REACHES
                    .iter()
                    .filter(|r| (r.algorithm, r.mode) == (key.0.as_str(), key.1.as_deref()))
                    .collect();
                assert!(reach.len() <= 1, "{key:?} stands in the table twice");
                let (always, sometimes) = reach.first().map_or_else(Default::default, |r| {
                    (serving_all(r.always), serving_all(r.sometimes))
                });
                let groups = measured
                    .get(key)
                    .unwrap_or_else(|| panic!("no vector set of {key:?} was run"));
                let mut by_every = groups[0].1.clone();
                let mut by_some = BTreeSet::new();
                for (_, served) in groups {
                    by_every.retain(|name| served.contains(name));
                    by_some.extend(served.iter().copied());
                }
                by_some.retain(|name| !by_every.contains(name));
                if (&by_every, &by_some) != (&always, &sometimes) {
                    faults.push(format!(
                        "{key:?}: {by_every:?} served every group and {by_some:?} some, and the \
                         table says {always:?} and {sometimes:?}: {groups:#?}"
                    ));
                }
            }
            assert!(faults.is_empty(), "{}", faults.join("\n"));
        },
    );
}
