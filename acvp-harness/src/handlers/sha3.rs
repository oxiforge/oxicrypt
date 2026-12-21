//! SHA3-224 / SHA3-384 / SHA3-512 AFT + MCT + LDT handlers.
//!
//! Targets ACVP `algorithm = "SHA3-{224,384,512}"`, `revision = "2.0"`,
//! `testType ∈ {"AFT", "MCT", "LDT"}`. [`super::sha3_256`] serves
//! SHA3-256 through the group driver of this module.
//!
//! An AFT case carries a bit-length `len` and a hex-encoded `msg`, and
//! produces a hex-encoded `md`. The `oxicrypt_sha::sha3` API is
//! byte-oriented, so a `len` that is not a multiple of 8 is an error.

use super::large_data::{self, LargeDataHash};
use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::hex;
use crate::json::JsonValue;

/// SHA3-224 ACVP handler.
pub struct Sha3_224Handler;

/// SHA3-384 ACVP handler.
pub struct Sha3_384Handler;

/// SHA3-512 ACVP handler.
pub struct Sha3_512Handler;

impl AlgorithmHandler for Sha3_224Handler {
    fn algorithm(&self) -> &'static str {
        "SHA3-224"
    }
    fn revision(&self) -> &'static str {
        "2.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha3_capability("SHA3-224", 224))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_hash_group(
            group,
            |msg| {
                oxicrypt_sha::sha3::sha3_224(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha3::sha3_224 returned Err"))
            },
            oxicrypt_sha::sha3::Sha3_224::new_internal,
        )
    }
}

impl AlgorithmHandler for Sha3_384Handler {
    fn algorithm(&self) -> &'static str {
        "SHA3-384"
    }
    fn revision(&self) -> &'static str {
        "2.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha3_capability("SHA3-384", 384))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_hash_group(
            group,
            |msg| {
                oxicrypt_sha::sha3::sha3_384(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha3::sha3_384 returned Err"))
            },
            oxicrypt_sha::sha3::Sha3_384::new_internal,
        )
    }
}

impl AlgorithmHandler for Sha3_512Handler {
    fn algorithm(&self) -> &'static str {
        "SHA3-512"
    }
    fn revision(&self) -> &'static str {
        "2.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::sha3_capability("SHA3-512", 512))
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_hash_group(
            group,
            |msg| {
                oxicrypt_sha::sha3::sha3_512(msg)
                    .map(|d| d.to_vec())
                    .map_err(|_| DispatchError::Crypto("oxicrypt_sha::sha3::sha3_512 returned Err"))
            },
            oxicrypt_sha::sha3::Sha3_512::new_internal,
        )
    }
}

/// Shared group driver: dispatches AFT, MCT, and LDT groups for a
/// SHA-3 variant.
///
/// `compute` is the one-shot hash function, used by AFT and MCT; `new`
/// makes the hash object each LDT case uses.
pub(crate) fn handle_hash_group<F, H>(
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
            "SHA-3 AFT with non-byte-aligned `len`",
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
            "SHA-3 AFT: hex `msg` shorter than declared `len`",
        ));
    }
    let used = msg
        .get(..expected_bytes)
        .ok_or(DispatchError::Crypto("SHA-3 AFT: slicing failed"))?;
    let md = compute(used)?;
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("md".to_string(), JsonValue::String(hex::encode_upper(&md))),
    ]))
}

// ---- MCT engine (SHA-3) ------------------------------------------------

/// Number of outer iterations in a SHA-3 MCT test.
const MCT_OUTER: usize = 100;
/// Number of inner iterations per outer iteration.
const MCT_INNER: usize = 1000;

/// Runs the SHA-3 Monte Carlo test of `draft-ietf-acvp-sub-sha3` §6.2.1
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
            "SHA-3 MCT: expected exactly one test",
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
    let mut md = hex::decode(msg_hex)?;

    let mut results_array: Vec<JsonValue> = Vec::with_capacity(MCT_OUTER);
    for _i in 0..MCT_OUTER {
        for _j in 0..MCT_INNER {
            md = compute(&md)?;
        }
        results_array.push(JsonValue::Object(vec![(
            "md".to_string(),
            JsonValue::String(hex::encode_upper(&md)),
        )]));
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
