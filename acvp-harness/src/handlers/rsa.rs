//! RSA ACVP handler — `sigVer` mode, revision `FIPS186-5`.
//!
//! **SigVer** (`RSA` / `sigVer` / `FIPS186-5`): Given a modulus `n`,
//! public exponent `e`, a message, and signature, verify the RSA
//! signature and return `testPassed`.
//!
//! Supported configurations:
//! - `sigType = "pkcs1v1.5"`, `modulo = 2048`, `hashAlg = "SHA2-256"`
//! - `sigType = "pkcs1v1.5"`, `modulo = 3072`, `hashAlg = "SHA2-256"`
//! - `sigType = "pkcs1v1.5"`, `modulo = 4096`, `hashAlg = "SHA2-256"`
//! - `sigType = "pss"`, `modulo = 2048`, `hashAlg = "SHA2-256"`
//! - `sigType = "pss"`, `modulo = 3072`, `hashAlg = "SHA2-256"`
//! - `sigType = "pss"`, `modulo = 4096`, `hashAlg = "SHA2-256"`
//!
//! The ACVP test type is `GDT` (Generated Data Test) — each group
//! carries a fixed (n, e) key pair and tests vary only in
//! message/signature content.

use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_rsa::{
    RsaHash, SignatureError, pkcs1_v15_verify_2048, pkcs1_v15_verify_3072, pkcs1_v15_verify_4096,
    pss_verify_2048, pss_verify_3072, pss_verify_4096,
};

/// The hash of every group the handler accepts.
const HASH: RsaHash = RsaHash::Sha256;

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

#[allow(clippy::too_many_lines)]
fn handle_sigver_group(group: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;
    let test_type = group
        .get("testType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("testType"))?;
    if test_type != "GDT" {
        return Err(DispatchError::UnsupportedTestType(test_type.to_string()));
    }

    let sig_type = group
        .get("sigType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("sigType"))?;
    let modulo = group
        .get("modulo")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("modulo"))?;
    let hash_alg = group
        .get("hashAlg")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("hashAlg"))?;

    // Validate supported configuration.
    if hash_alg != "SHA2-256" {
        return Err(DispatchError::Unsupported(
            "RSA SigVer: only SHA2-256 is supported",
        ));
    }

    if sig_type != "pkcs1v1.5" && sig_type != "pss" {
        return Err(DispatchError::Unsupported(
            "RSA SigVer: only pkcs1v1.5 and pss sigTypes are supported",
        ));
    }

    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;

    let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());

    match modulo {
        2048 => {
            let n_hex = group
                .get("n")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("n"))?;
            let n_bytes = hex::decode(n_hex)?;
            let n: [u8; 256] = n_bytes
                .as_slice()
                .try_into()
                .map_err(|_| DispatchError::Crypto("RSA SigVer: n is not 256 bytes"))?;

            let e_hex = group
                .get("e")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("e"))?;
            let e_bytes = hex::decode(e_hex)?;
            if e_bytes.len() > 8 {
                return Err(DispatchError::Crypto(
                    "RSA SigVer: e exceeds 8 bytes (u64 range)",
                ));
            }
            let mut e_val: u64 = 0;
            for &b in &e_bytes {
                e_val = (e_val << 8) | u64::from(b);
            }

            for t in tests {
                let test_case_id = t
                    .get("tcId")
                    .and_then(JsonValue::as_i64)
                    .ok_or(DispatchError::MissingField("tcId"))?;

                let message = hex::decode(
                    t.get("message")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("message"))?,
                )?;
                let signature = hex::decode(
                    t.get("signature")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("signature"))?,
                )?;

                let passed = if signature.len() == 256 {
                    let sig: &[u8; 256] = signature.as_slice().try_into().unwrap_or(&[0u8; 256]);
                    match sig_type {
                        "pkcs1v1.5" => {
                            sigver_verdict(pkcs1_v15_verify_2048(HASH, &n, e_val, &message, sig))?
                        }
                        "pss" => sigver_verdict(pss_verify_2048(HASH, &n, e_val, &message, sig))?,
                        _ => false,
                    }
                } else {
                    false
                };

                results.push(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(test_case_id)),
                    ("testPassed".to_string(), JsonValue::Bool(passed)),
                ]));
            }
        }
        3072 => {
            let n_hex = group
                .get("n")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("n"))?;
            let n_bytes = hex::decode(n_hex)?;
            let n: [u8; 384] = n_bytes
                .as_slice()
                .try_into()
                .map_err(|_| DispatchError::Crypto("RSA SigVer: n is not 384 bytes"))?;

            let e_hex = group
                .get("e")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("e"))?;
            let e_bytes = hex::decode(e_hex)?;
            if e_bytes.len() > 8 {
                return Err(DispatchError::Crypto(
                    "RSA SigVer: e exceeds 8 bytes (u64 range)",
                ));
            }
            let mut e_val: u64 = 0;
            for &b in &e_bytes {
                e_val = (e_val << 8) | u64::from(b);
            }

            for t in tests {
                let test_case_id = t
                    .get("tcId")
                    .and_then(JsonValue::as_i64)
                    .ok_or(DispatchError::MissingField("tcId"))?;

                let message = hex::decode(
                    t.get("message")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("message"))?,
                )?;
                let signature = hex::decode(
                    t.get("signature")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("signature"))?,
                )?;

                let passed = if signature.len() == 384 {
                    let sig: &[u8; 384] = signature.as_slice().try_into().unwrap_or(&[0u8; 384]);
                    match sig_type {
                        "pkcs1v1.5" => {
                            sigver_verdict(pkcs1_v15_verify_3072(HASH, &n, e_val, &message, sig))?
                        }
                        "pss" => sigver_verdict(pss_verify_3072(HASH, &n, e_val, &message, sig))?,
                        _ => false,
                    }
                } else {
                    false
                };

                results.push(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(test_case_id)),
                    ("testPassed".to_string(), JsonValue::Bool(passed)),
                ]));
            }
        }
        4096 => {
            let n_hex = group
                .get("n")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("n"))?;
            let n_bytes = hex::decode(n_hex)?;
            let n: [u8; 512] = n_bytes
                .as_slice()
                .try_into()
                .map_err(|_| DispatchError::Crypto("RSA SigVer: n is not 512 bytes"))?;

            let e_hex = group
                .get("e")
                .and_then(JsonValue::as_str)
                .ok_or(DispatchError::MissingField("e"))?;
            let e_bytes = hex::decode(e_hex)?;
            if e_bytes.len() > 8 {
                return Err(DispatchError::Crypto(
                    "RSA SigVer: e exceeds 8 bytes (u64 range)",
                ));
            }
            let mut e_val: u64 = 0;
            for &b in &e_bytes {
                e_val = (e_val << 8) | u64::from(b);
            }

            for t in tests {
                let test_case_id = t
                    .get("tcId")
                    .and_then(JsonValue::as_i64)
                    .ok_or(DispatchError::MissingField("tcId"))?;

                let message = hex::decode(
                    t.get("message")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("message"))?,
                )?;
                let signature = hex::decode(
                    t.get("signature")
                        .and_then(JsonValue::as_str)
                        .ok_or(DispatchError::MissingField("signature"))?,
                )?;

                let passed = if signature.len() == 512 {
                    let sig: &[u8; 512] = signature.as_slice().try_into().unwrap_or(&[0u8; 512]);
                    match sig_type {
                        "pkcs1v1.5" => {
                            sigver_verdict(pkcs1_v15_verify_4096(HASH, &n, e_val, &message, sig))?
                        }
                        "pss" => sigver_verdict(pss_verify_4096(HASH, &n, e_val, &message, sig))?,
                        _ => false,
                    }
                } else {
                    false
                };

                results.push(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(test_case_id)),
                    ("testPassed".to_string(), JsonValue::Bool(passed)),
                ]));
            }
        }
        _ => {
            return Err(DispatchError::Unsupported(
                "RSA SigVer: only modulo 2048, 3072, and 4096 are supported",
            ));
        }
    }

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(results)),
    ]))
}

// ── Crypto helpers ──────────────────────────────────────────────────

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
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{DispatchError, JsonValue, SignatureError, handle_sigver_group, sigver_verdict};
    use oxicrypt_module::{Error, State};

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
        let service = oxicrypt_module::Service::RsaPssVerify2048Sha256;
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
