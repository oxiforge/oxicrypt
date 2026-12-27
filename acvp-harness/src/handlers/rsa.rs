//! RSA ACVP handler — `sigVer` mode, revision `FIPS186-5`.
//!
//! **SigVer** (`RSA` / `sigVer` / `FIPS186-5`): Given a modulus `n`,
//! public exponent `e`, a message, and signature, verify the RSA
//! signature and return `testPassed`.
//!
//! Supported configurations: `sigType` `pkcs1v1.5` and `pss`, each with
//! `modulo` 2048, 3072 and 4096 and `hashAlg` `SHA2-256`, `SHA2-384` and
//! `SHA2-512`. In a `pss` group the `saltLen` is the hash's length in bytes
//! and the `maskFunction` is `mgf1`; a group without either field is read as
//! if it had them. A group with `conformance`, whose messages are
//! randomized, is not supported.
//!
//! The ACVP test type is `GDT` (Generated Data Test) — each group
//! carries a fixed (n, e) key pair and tests vary only in
//! message/signature content.

use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_rsa::{
    RsaHash, SignatureError, pkcs1_v15_verify_2048_internal, pkcs1_v15_verify_3072_internal,
    pkcs1_v15_verify_4096_internal, pss_verify_2048_internal, pss_verify_3072_internal,
    pss_verify_4096_internal,
};

#[cfg(test)]
#[path = "../../../crates/oxicrypt-sha/tests/common/isolated.rs"]
pub(super) mod isolated;

/// RSA SigVer dispatcher.
pub struct RsaSigVerHandler;

impl AlgorithmHandler for RsaSigVerHandler {
    fn algorithm(&self) -> &'static str {
        "RSA"
    }
    fn mode(&self) -> Option<&'static str> {
        Some("sigVer")
    }
    fn revision(&self) -> &'static str {
        "FIPS186-5"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::rsa_sigver_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sigver_group(group)
    }
}

/// The module's verification for a modulus of `K` bytes.
type Verify<const K: usize> =
    fn(RsaHash, &[u8; K], u64, &[u8], &[u8; K]) -> Result<(), SignatureError>;

fn handle_sigver_group(group: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;
    let test_type = text(group, "testType")?;
    if test_type != "GDT" {
        return Err(DispatchError::UnsupportedTestType(test_type.to_string()));
    }

    let sig_type = text(group, "sigType")?;
    let modulo = group
        .get("modulo")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("modulo"))?;
    let (hash, hash_len) = match text(group, "hashAlg")? {
        "SHA2-256" => (RsaHash::Sha256, 32),
        "SHA2-384" => (RsaHash::Sha384, 48),
        "SHA2-512" => (RsaHash::Sha512, 64),
        _ => {
            return Err(DispatchError::Unsupported(
                "RSA SigVer: only SHA2-256, SHA2-384 and SHA2-512 are supported",
            ));
        }
    };
    let is_pss = match sig_type {
        "pkcs1v1.5" => false,
        "pss" => true,
        _ => {
            return Err(DispatchError::Unsupported(
                "RSA SigVer: only pkcs1v1.5 and pss sigTypes are supported",
            ));
        }
    };
    if group.get("conformance").is_some() {
        return Err(DispatchError::Unsupported(
            "RSA SigVer: conformance is not supported",
        ));
    }
    // A pkcs1v1.5 group has no use for either field; some hold 0 and "none".
    if is_pss {
        if (group.get("saltLen")).is_some_and(|len| len.as_u64() != Some(hash_len)) {
            return Err(DispatchError::Unsupported(
                "RSA SigVer: a pss saltLen must be the length of the hash",
            ));
        }
        if (group.get("maskFunction")).is_some_and(|mgf| mgf.as_str() != Some("mgf1")) {
            return Err(DispatchError::Unsupported(
                "RSA SigVer: only the mgf1 maskFunction is supported",
            ));
        }
    }

    let tests = match (modulo, is_pss) {
        (2048, false) => run_tests(group, hash, pkcs1_v15_verify_2048_internal),
        (2048, true) => run_tests(group, hash, pss_verify_2048_internal),
        (3072, false) => run_tests(group, hash, pkcs1_v15_verify_3072_internal),
        (3072, true) => run_tests(group, hash, pss_verify_3072_internal),
        (4096, false) => run_tests(group, hash, pkcs1_v15_verify_4096_internal),
        (4096, true) => run_tests(group, hash, pss_verify_4096_internal),
        _ => Err(DispatchError::Unsupported(
            "RSA SigVer: only modulo 2048, 3072, and 4096 are supported",
        )),
    }?;

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(tests)),
    ]))
}

/// The answers to the tests of `group`, whose key is for `verify`.
fn run_tests<const K: usize>(
    group: &JsonValue,
    hash: RsaHash,
    verify: Verify<K>,
) -> Result<Vec<JsonValue>, DispatchError> {
    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;
    let n: [u8; K] = hex::decode(text(group, "n")?)?
        .try_into()
        .map_err(|_| DispatchError::Crypto("RSA SigVer: the length of n is not modulo"))?;
    let e_bytes = hex::decode(text(group, "e")?)?;
    if e_bytes.len() > 8 {
        return Err(DispatchError::Crypto(
            "RSA SigVer: e exceeds 8 bytes (u64 range)",
        ));
    }
    let e = e_bytes
        .iter()
        .fold(0, |e: u64, &byte| (e << 8) | u64::from(byte));

    tests
        .iter()
        .map(|test| {
            let tc_id = test
                .get("tcId")
                .and_then(JsonValue::as_i64)
                .ok_or(DispatchError::MissingField("tcId"))?;
            let message = hex::decode(text(test, "message")?)?;
            let signature = hex::decode(text(test, "signature")?)?;
            // The module takes a signature of the modulus's length alone.
            let passed = match <&[u8; K]>::try_from(signature.as_slice()) {
                Ok(signature) => sigver_verdict(verify(hash, &n, e, &message, signature))?,
                Err(_) => false,
            };
            Ok(JsonValue::Object(vec![
                ("tcId".to_string(), JsonValue::Number(tc_id)),
                ("testPassed".to_string(), JsonValue::Bool(passed)),
            ]))
        })
        .collect()
}

/// The string field `name` of `object`.
fn text<'a>(object: &'a JsonValue, name: &'static str) -> Result<&'a str, DispatchError> {
    object
        .get(name)
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField(name))
}

/// The `testPassed` value for what a verification answered: `false` for a
/// signature that does not verify, and for an invalid public key or a
/// signature not below the modulus. Any other refusal of the module is an
/// error, not a verdict.
fn sigver_verdict(answer: Result<(), SignatureError>) -> Result<bool, DispatchError> {
    match answer {
        Ok(()) => Ok(true),
        Err(
            SignatureError::Mismatch | SignatureError::Module(oxicrypt_module::Error::InvalidInput),
        ) => Ok(false),
        Err(SignatureError::Module(e)) => Err(DispatchError::Module(e)),
        // The enum is non-exhaustive.
        Err(_) => Err(DispatchError::Crypto("RSA SigVer: unknown error")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::{
        DispatchError, JsonValue, SignatureError, handle_sigver_group, isolated, sigver_verdict,
        text,
    };
    use crate::{ensure_initialized, json};
    use oxicrypt_module::{AlgorithmProfile, Error, Service, State};

    const SCHEMES: [&str; 2] = ["pkcs1v1.5", "pss"];
    /// The lengths of a modulus in bytes.
    const LENGTHS: [usize; 3] = [256, 384, 512];
    /// Each hash with its length in bytes.
    const HASHES: [(&str, u64); 3] = [("SHA2-256", 32), ("SHA2-384", 48), ("SHA2-512", 64)];

    /// A group of one test whose signature does not verify. `more` is text for
    /// further fields of the group, each before a comma.
    fn group(scheme: &str, len: usize, hash: &str, more: &str) -> String {
        let (bits, n, signature) = (len * 8, "ff".repeat(len), "11".repeat(len));
        format!(
            r#"{{"tgId": 7, "testType": "GDT", "sigType": "{scheme}", "hashAlg": "{hash}",
                 "modulo": {bits}, "n": "{n}", "e": "010001", {more}
                 "tests": [{{"tcId": 3, "message": "00", "signature": "{signature}"}}]}}"#
        )
    }

    fn answer(group: &str) -> Result<JsonValue, DispatchError> {
        handle_sigver_group(&json::parse(group).unwrap())
    }

    /// The answer to a [`group`].
    fn send(scheme: &str, len: usize, hash: &str, more: &str) -> Result<JsonValue, DispatchError> {
        answer(&group(scheme, len, hash, more))
    }

    fn is_supported(answer: &Result<JsonValue, DispatchError>) -> bool {
        match answer {
            Ok(_) => true,
            Err(DispatchError::Unsupported(_)) => false,
            Err(e) => panic!("{e:?}"),
        }
    }

    #[test]
    fn only_an_answer_about_the_signature_is_a_verdict() {
        assert!(sigver_verdict(Ok(())).unwrap());
        for refused in [
            SignatureError::Mismatch,
            SignatureError::Module(Error::InvalidInput),
        ] {
            assert!(!sigver_verdict(Err(refused)).unwrap(), "{refused}");
        }
        let current = State::Error;
        let service = Service::RsaPssVerify2048Sha256;
        for error in [
            Error::NotOperational { current },
            Error::AlgorithmRestricted { service },
        ] {
            let answer = sigver_verdict(Err(SignatureError::Module(error)));
            assert!(
                matches!(answer, Err(DispatchError::Module(e)) if e == error),
                "{error}"
            );
        }
    }

    /// A module that refuses a verification ends the group with its error,
    /// for each scheme, size and hash.
    ///
    /// The handler is called without `dispatch::process`, which refuses a
    /// failed module before any handler runs.
    #[test]
    fn rsa_sigver_other_errors_fail_the_run() {
        let test = "rsa_sigver_other_errors_fail_the_run";
        isolated::isolated(module_path!(), test, || {
            let mut groups = Vec::new();
            for scheme in SCHEMES {
                for len in LENGTHS {
                    groups.extend(HASHES.map(|(hash, _)| (scheme, len, hash)));
                }
            }
            assert_eq!(groups.len(), 18);
            ensure_initialized().unwrap();
            // In an operational module the same group has a verdict.
            for (scheme, len, hash) in &groups {
                let answer = send(scheme, *len, hash, "");
                assert!(answer.is_ok(), "{scheme} {len} {hash}: {answer:?}");
            }
            oxicrypt_module::enter_error_state("test");
            for (scheme, len, hash) in &groups {
                match send(scheme, *len, hash, "") {
                    Err(DispatchError::Module(Error::NotOperational {
                        current: State::Error,
                    })) => {}
                    other => panic!("{scheme} {len} {hash}: {other:?}"),
                }
            }
        });
    }

    /// A field that asks for another scheme than the module's is refused, and
    /// one that asks for the module's, or for nothing, is not.
    #[test]
    fn a_group_of_another_scheme_is_unsupported() {
        ensure_initialized().unwrap();
        for len in LENGTHS {
            for (hash, hash_len) in HASHES {
                let salt = |salt: u64| format!(r#""saltLen": {salt},"#);
                for (scheme, more, supported) in [
                    ("pss", salt(hash_len), true),
                    ("pss", salt(0), false),
                    ("pss", salt(hash_len - 1), false),
                    ("pss", salt(hash_len + 1), false),
                    ("pss", format!(r#""saltLen": "{hash_len}","#), false),
                    ("pss", r#""maskFunction": "mgf1","#.to_string(), true),
                    ("pss", r#""maskFunction": "shake-128","#.to_string(), false),
                    ("pss", r#""maskFunction": "none","#.to_string(), false),
                    ("pss", r#""conformance": "SP800-106","#.to_string(), false),
                    (
                        "pkcs1v1.5",
                        r#""conformance": "SP800-106","#.to_string(),
                        false,
                    ),
                    (
                        "pkcs1v1.5",
                        r#""saltLen": 0, "maskFunction": "none","#.to_string(),
                        true,
                    ),
                ] {
                    let answer = send(scheme, len, hash, &more);
                    assert_eq!(
                        is_supported(&answer),
                        supported,
                        "{scheme} {len} {hash} {more}"
                    );
                }
                // Both fields, with the salt length of each hash.
                for (_, salt_len) in HASHES {
                    for mask in ["mgf1", "shake-128"] {
                        let more = salt(salt_len) + &format!(r#""maskFunction": "{mask}","#);
                        assert_eq!(
                            is_supported(&send("pss", len, hash, &more)),
                            salt_len == hash_len && mask == "mgf1",
                            "{len} {hash} {more}"
                        );
                    }
                }
            }
            for scheme in SCHEMES {
                for hash in ["SHA-1", "SHA2-224", "SHA2-512/256", "SHA3-256"] {
                    assert!(!is_supported(&send(scheme, len, hash, "")), "{hash}");
                }
            }
        }
        assert!(!is_supported(&send("ansx9.31", 256, "SHA2-256", "")));
        assert!(!is_supported(&send("pss", 128, "SHA2-256", "")));
    }

    /// The answer names its group and case. A group of another test type, with
    /// an `n` of another length than `modulo` or with a case that has no
    /// message has no answer.
    #[test]
    fn a_malformed_group_has_no_answer() {
        ensure_initialized().unwrap();
        for scheme in SCHEMES {
            for len in LENGTHS {
                let group = group(scheme, len, "SHA2-256", "");
                let expected =
                    json::parse(r#"{"tgId": 7, "tests": [{"tcId": 3, "testPassed": false}]}"#);
                assert_eq!(answer(&group).unwrap(), expected.unwrap());
                let changed = |old: &str, new: &str| {
                    assert_eq!(group.matches(old).count(), 1, "{old}");
                    answer(&group.replace(old, new))
                };

                let n = format!(r#""n": "{}""#, "ff".repeat(len));
                for n_len in [0, len - 1, len + 1] {
                    let other = format!(r#""n": "{}""#, "ff".repeat(n_len));
                    let answer = changed(&n, &other);
                    assert!(
                        matches!(answer, Err(DispatchError::Crypto(why)) if why.contains("length of n")),
                        "{scheme} {len}, n of {n_len}: {answer:?}"
                    );
                }
                let answer = changed(r#""GDT""#, r#""AFT""#);
                assert!(
                    matches!(&answer, Err(DispatchError::UnsupportedTestType(t)) if t == "AFT"),
                    "{scheme} {len}: {answer:?}"
                );
                let answer = changed(r#""message": "00", "#, "");
                assert!(
                    matches!(answer, Err(DispatchError::MissingField("message"))),
                    "{scheme} {len}: {answer:?}"
                );
            }
        }
    }

    /// A valid signature changed to another length does not verify, whichever
    /// end the byte is taken from or added to.
    #[test]
    fn a_signature_of_another_length_does_not_verify() {
        ensure_initialized().unwrap();
        for (scheme, file) in [("pkcs1v1.5", "pkcs1"), ("pss", "pss")] {
            for len in LENGTHS {
                let slice = format!(
                    "{}/../vendor/nist/acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/{file}-{}-sha384-slice.json",
                    env!("CARGO_MANIFEST_DIR"),
                    len * 8
                );
                let slice = json::parse(&std::fs::read_to_string(slice).unwrap()).unwrap();
                let groups = slice.get("testGroups").unwrap().as_array().unwrap();
                let valid = |test: &&JsonValue| {
                    test.get("testPassed").and_then(JsonValue::as_bool) == Some(true)
                };
                let (key, test) = groups
                    .iter()
                    .find_map(|group| {
                        let tests = group.get("tests")?.as_array()?;
                        Some((group, tests.iter().find(valid)?))
                    })
                    .unwrap();
                let (n, e) = (text(key, "n").unwrap(), text(key, "e").unwrap());
                let message = text(test, "message").unwrap();
                let verdict = |signature: &str| {
                    let bits = len * 8;
                    let answer = answer(&format!(
                        r#"{{"tgId": 1, "testType": "GDT", "sigType": "{scheme}",
                             "hashAlg": "SHA2-384", "modulo": {bits}, "n": "{n}", "e": "{e}",
                             "tests": [{{"tcId": 1, "message": "{message}",
                                         "signature": "{signature}"}}]}}"#
                    ));
                    let answer = answer.unwrap_or_else(|e| panic!("{scheme} {len}: {e}"));
                    let tests = answer.get("tests").unwrap().as_array().unwrap();
                    assert_eq!(tests.len(), 1);
                    tests.first().unwrap().get("testPassed").unwrap().as_bool()
                };
                let signature = text(test, "signature").unwrap();
                assert_eq!(signature.len(), len * 2);
                assert_eq!(verdict(signature), Some(true), "{scheme} {len}");
                for (what, other) in [
                    (
                        "without its last byte",
                        signature[..len * 2 - 2].to_string(),
                    ),
                    ("without its first byte", signature[2..].to_string()),
                    ("with a byte after it", format!("{signature}00")),
                    ("with a byte before it", format!("00{signature}")),
                    ("empty", String::new()),
                ] {
                    assert_eq!(verdict(&other), Some(false), "{scheme} {len}: {what}");
                }
            }
        }
    }

    /// The groups run through the functions without the profile check: under
    /// a profile that permits no SHA-256, each scheme and size has a verdict.
    #[test]
    fn the_profile_does_not_reach_the_groups() {
        let test = "the_profile_does_not_reach_the_groups";
        isolated::isolated(module_path!(), test, || {
            oxicrypt_module::initialize_with_profile(
                crate::UNSIGNED_TEST_BINARY,
                &[],
                AlgorithmProfile::Cnsa2,
            )
            .unwrap();
            for service in [
                Service::RsaPkcs1v15Verify2048Sha256,
                Service::RsaPkcs1v15Verify3072Sha256,
                Service::RsaPkcs1v15Verify4096Sha256,
                Service::RsaPssVerify2048Sha256,
                Service::RsaPssVerify3072Sha256,
                Service::RsaPssVerify4096Sha256,
            ] {
                assert_eq!(
                    oxicrypt_module::require_allowed(service),
                    Err(Error::AlgorithmRestricted { service })
                );
            }
            for scheme in SCHEMES {
                for len in LENGTHS {
                    let answer = send(scheme, len, "SHA2-256", "");
                    assert!(answer.is_ok(), "{scheme} {len}: {answer:?}");
                }
            }
        });
    }

    /// An exponent the module cannot be given fails the run at each size. It
    /// is no `testPassed: false`.
    #[test]
    fn an_exponent_above_64_bits_is_no_verdict() {
        for modulo in [2048, 3072, 4096] {
            for e_bytes in [9, 33] {
                let text = |value: &str| JsonValue::String(value.to_string());
                let group = JsonValue::Object(vec![
                    ("tgId".to_string(), JsonValue::Number(1)),
                    ("testType".to_string(), text("GDT")),
                    ("sigType".to_string(), text("pss")),
                    ("hashAlg".to_string(), text("SHA2-256")),
                    ("modulo".to_string(), JsonValue::Number(modulo)),
                    (
                        "n".to_string(),
                        text(&"ff".repeat(usize::try_from(modulo >> 3).unwrap())),
                    ),
                    ("e".to_string(), text(&"01".repeat(e_bytes))),
                    ("tests".to_string(), JsonValue::Array(Vec::new())),
                ]);
                let answer = handle_sigver_group(&group);
                assert!(
                    matches!(answer, Err(DispatchError::Crypto(why)) if why.contains("8 bytes")),
                    "{modulo}, {e_bytes} bytes: {answer:?}"
                );
            }
        }
    }
}
