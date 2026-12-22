//! SHA-1 and SHA-2 family ACVP handlers.
//!
//! Targets ACVP `algorithm ∈ {"SHA-1", "SHA2-224", "SHA2-256",
//! "SHA2-384", "SHA2-512", "SHA2-512/224", "SHA2-512/256"}`,
//! `revision = "1.0"`, `testType ∈ {"AFT", "MCT", "LDT"}`.
//!
//! CAVP `.rsp` byte vectors for the same hashes go through
//! [`crate::shs`] and [`super::shs`].
//!
//! The AFT and LDT case shapes are those of [`super::sha3`]. The Monte
//! Carlo loop is not: it is the standard test of
//! `draft-ietf-acvp-sub-sha` §6.2, which hashes a sliding window of
//! three values, so this module has its own group driver.

use super::large_data::{self, LargeDataHash};
use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::hex;
use crate::json::JsonValue;

// ── Per-variant handlers ────────────────────────────────────────────

/// SHA-1 ACVP handler.
pub struct Sha1Handler;

/// SHA2-224 ACVP handler.
pub struct Sha2_224Handler;

/// SHA2-256 ACVP handler.
pub struct Sha2_256Handler;

/// SHA2-384 ACVP handler.
pub struct Sha2_384Handler;

/// SHA2-512 ACVP handler.
pub struct Sha2_512Handler;

/// SHA2-512/224 ACVP handler.
pub struct Sha2_512_224Handler;

/// SHA2-512/256 ACVP handler.
pub struct Sha2_512_256Handler;

/// The SHA-1 digest of `msg`, through the hidden forms, because the module
/// refuses SHA-1 as a digest in every profile.
pub(super) fn sha1_digest(msg: &[u8]) -> Result<Vec<u8>, DispatchError> {
    let mut hasher = oxicrypt_sha::sha1::Sha1::new_internal()?;
    hasher.update(msg);
    LargeDataHash::finalize(hasher)
}

impl AlgorithmHandler for Sha1Handler {
    fn algorithm(&self) -> &'static str {
        "SHA-1"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA-1", 160))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(group, sha1_digest, oxicrypt_sha::sha1::Sha1::new_internal)
    }
}

impl AlgorithmHandler for Sha2_224Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-224"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-224", 224))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha224::sha224(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha224::sha224 returned Err"))
            },
            oxicrypt_sha::sha224::Sha224::new,
        )
    }
}

impl AlgorithmHandler for Sha2_256Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-256"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-256", 256))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha256::sha256(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha256::sha256 returned Err"))
            },
            oxicrypt_sha::sha256::Sha256::new,
        )
    }
}

impl AlgorithmHandler for Sha2_384Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-384"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-384", 384))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha384::sha384(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha384::sha384 returned Err"))
            },
            oxicrypt_sha::sha384::Sha384::new,
        )
    }
}

impl AlgorithmHandler for Sha2_512Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-512"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-512", 512))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha512::sha512(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha512::sha512 returned Err"))
            },
            oxicrypt_sha::sha512::Sha512::new,
        )
    }
}

impl AlgorithmHandler for Sha2_512_224Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-512/224"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-512/224", 224))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha512_t::sha512_224(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| {
                        DispatchError::Crypto("oxicrypt_sha::sha512_t::sha512_224 returned Err")
                    })
            },
            oxicrypt_sha::sha512_t::Sha512_224::new,
        )
    }
}

impl AlgorithmHandler for Sha2_512_256Handler {
    fn algorithm(&self) -> &'static str {
        "SHA2-512/256"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha2_capability("SHA2-512/256", 256))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_sha2_group(
            group,
            |msg| {
                oxicrypt_sha::sha512_t::sha512_256(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| {
                        DispatchError::Crypto("oxicrypt_sha::sha512_t::sha512_256 returned Err")
                    })
            },
            oxicrypt_sha::sha512_t::Sha512_256::new,
        )
    }
}

// ── Shared group driver ─────────────────────────────────────────────

/// Dispatches AFT, MCT, and LDT groups for a SHA-1/SHA-2 variant.
///
/// `compute` hashes a whole message, used by AFT and MCT; `new`
/// makes the hash object each LDT case uses.
fn handle_sha2_group<F, H>(
    group: &JsonValue,
    mut compute: F,
    new: fn() -> Result<H, oxicrypt_module::Error>,
) -> Result<JsonValue, DispatchError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, DispatchError>,
    H: LargeDataHash,
{
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;
    let test_type = group
        .get("testType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("testType"))?;

    match test_type {
        "AFT" => {
            let tests = group
                .get("tests")
                .and_then(JsonValue::as_array)
                .ok_or(DispatchError::MissingField("tests"))?;
            let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());
            for t in tests {
                results.push(run_aft_case(t, &mut compute)?);
            }
            Ok(JsonValue::Object(vec![
                ("tgId".to_string(), JsonValue::Number(tg_id)),
                ("tests".to_string(), JsonValue::Array(results)),
            ]))
        }
        "MCT" => handle_mct_group(tg_id, group, &mut compute),
        "LDT" => {
            let tests = group
                .get("tests")
                .and_then(JsonValue::as_array)
                .ok_or(DispatchError::MissingField("tests"))?;
            let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());
            for t in tests {
                results.push(large_data::run_case(t, new()?)?);
            }
            Ok(JsonValue::Object(vec![
                ("tgId".to_string(), JsonValue::Number(tg_id)),
                ("tests".to_string(), JsonValue::Array(results)),
            ]))
        }
        _ => Err(DispatchError::UnsupportedTestType(test_type.to_string())),
    }
}

fn run_aft_case<F>(t: &JsonValue, compute: &mut F) -> Result<JsonValue, DispatchError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, DispatchError>,
{
    let tc_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let len_bits = t
        .get("len")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("len"))?;
    if !len_bits.is_multiple_of(8) {
        return Err(DispatchError::Unsupported(
            "SHA-1/SHA-2 AFT with non-byte-aligned `len`",
        ));
    }
    let expected_bytes: usize = (len_bits / 8) as usize;
    let msg_hex = t
        .get("msg")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("msg"))?;
    let msg = hex::decode(msg_hex)?;
    if msg.len() < expected_bytes {
        return Err(DispatchError::Crypto(
            "SHA-1/SHA-2 AFT: hex `msg` shorter than declared `len`",
        ));
    }
    let used = msg
        .get(..expected_bytes)
        .ok_or(DispatchError::Crypto("SHA-1/SHA-2 AFT: slicing failed"))?;
    let md = compute(used)?;
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("md".to_string(), JsonValue::String(hex::encode_upper(&md))),
    ]))
}

// ── MCT engine (SHA-1 / SHA-2 — classic 3-message sliding-window) ────

/// Number of outer iterations in a SHA-1/SHA-2 MCT test.
const MCT_OUTER: usize = 100;
/// Number of inner iterations per outer iteration.
const MCT_INNER: usize = 1000;

/// Runs the standard Monte Carlo test of `draft-ietf-acvp-sub-sha` §6.2
/// for a group of exactly one test, whose `msg` is the seed, and returns
/// a `resultsArray` of `MCT_OUTER` digests.
#[allow(clippy::similar_names)] // tg_id vs tc_id
fn handle_mct_group<F>(
    tg_id: i64,
    group: &JsonValue,
    compute: &mut F,
) -> Result<JsonValue, DispatchError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, DispatchError>,
{
    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;
    if tests.len() != 1 {
        return Err(DispatchError::Crypto(
            "SHA-1/SHA-2 MCT: expected exactly one test",
        ));
    }
    let t = &tests[0];
    let tc_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let msg_hex = t
        .get("msg")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("msg"))?;
    let seed = hex::decode(msg_hex)?;

    let mut current = seed;
    let mut results_array: Vec<JsonValue> = Vec::with_capacity(MCT_OUTER);

    for _j in 0..MCT_OUTER {
        let mut a = current.clone();
        let mut b = current.clone();
        let mut c = current.clone();

        for _i in 0..MCT_INNER {
            let mut concat = Vec::with_capacity(a.len() + b.len() + c.len());
            concat.extend_from_slice(&a);
            concat.extend_from_slice(&b);
            concat.extend_from_slice(&c);
            let md = compute(&concat)?;
            a = b;
            b = c;
            c = md;
        }

        results_array.push(JsonValue::Object(vec![(
            "md".to_string(),
            JsonValue::String(hex::encode_upper(&c)),
        )]));
        current = c;
    }

    let test_result = JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("resultsArray".to_string(), JsonValue::Array(results_array)),
    ]);

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(vec![test_result])),
    ]))
}
