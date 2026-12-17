//! TLS v1.2 KDF handler — `KDF` mode, revision `RFC7627`.
//!
//! **TLS-v1.2 / KDF / RFC7627**: Given pre-master secret, session hash,
//! client random, and server random, derive `masterSecret` (48 bytes)
//! with the extended master secret (RFC 7627 §4), then `keyBlock`
//! (variable length) from that master secret (RFC 5246 §6.3), both with
//! the TLS 1.2 PRF (RFC 5246 §5).
//!
//! Each group carries `hashAlg` and `keyBlockLength` (in bits).
//!
//! Supported hash algorithms: SHA2-256, SHA2-384, SHA2-512. A test case
//! whose `sessionHash` is not the hash's output length, whose randoms
//! are not 32 bytes, or whose `preMasterSecret` the module refuses as
//! shorter than 14 bytes, is answered with [`DispatchError::Crypto`]. A group
//! with any other `hashAlg`, or a `keyBlockLength` outside 8 to 2048
//! bits, is answered with [`DispatchError::Unsupported`] before any
//! test case is read.

use crate::dispatch::{AlgorithmHandler, DispatchError, kdf_err};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_hmac::{HmacSha256, HmacSha384, HmacSha512};
use oxicrypt_tls_kdf::{
    MASTER_SECRET_LEN, Tls12Prf, tls12_extended_master_secret_internal,
    tls12_key_expansion_internal,
};
use oxicrypt_zeroize::Zeroizing;

/// TLS v1.2 KDF (RFC 7627) dispatcher.
pub struct Tls12KdfRfc7627Handler;

impl AlgorithmHandler for Tls12KdfRfc7627Handler {
    fn algorithm(&self) -> &'static str {
        "TLS-v1.2"
    }
    fn mode(&self) -> Option<&'static str> {
        Some("KDF")
    }
    fn revision(&self) -> &'static str {
        "RFC7627"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::tls12_kdf_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_tls12_kdf_group(group)
    }
}

// ── Helpers ────────────────────────────────────────────────────────

fn decode_hex_field(obj: &JsonValue, name: &'static str) -> Result<Vec<u8>, DispatchError> {
    let h = obj
        .get(name)
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField(name))?;
    Ok(hex::decode(h)?)
}

fn decode_random(obj: &JsonValue, name: &'static str) -> Result<[u8; 32], DispatchError> {
    decode_hex_field(obj, name)?
        .try_into()
        .map_err(|_| DispatchError::Crypto("TLS v1.2 KDF: random is not 32 bytes"))
}

/// The `Crypto` context an extended master secret refusal is answered with.
const EMS_REFUSED: &str = "TLS v1.2 KDF: extended master secret refused its input";

/// The `Crypto` context a key expansion refusal is answered with.
const KEY_EXPANSION_REFUSED: &str = "TLS v1.2 KDF: key expansion refused its input";

/// The longest key block `oxicrypt_tls_kdf::tls12_key_expansion_internal` accepts.
const KEY_BLOCK_MAX_BYTES: usize = 256;

type DeriveFn = fn(
    &[u8],
    &[u8],
    &[u8; 32],
    &[u8; 32],
    &mut [u8; MASTER_SECRET_LEN],
    &mut [u8],
) -> Result<(), DispatchError>;

/// Writes the master secret to `master_secret` and the key block derived
/// from it to `key_block`.
fn derive<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    session_hash: &[u8],
    server_random: &[u8; 32],
    client_random: &[u8; 32],
    master_secret: &mut [u8; MASTER_SECRET_LEN],
    key_block: &mut [u8],
) -> Result<(), DispatchError> {
    let session_hash: &[u8; L] = session_hash.try_into().map_err(|_| {
        DispatchError::Crypto("TLS v1.2 KDF: sessionHash is not the hash's output length")
    })?;
    tls12_extended_master_secret_internal::<P, L>(pre_master_secret, session_hash, master_secret)
        .map_err(kdf_err(EMS_REFUSED))?;
    tls12_key_expansion_internal::<P, L>(master_secret, server_random, client_random, key_block)
        .map_err(kdf_err(KEY_EXPANSION_REFUSED))?;
    Ok(())
}

// ── Group handler ──────────────────────────────────────────────────

fn handle_tls12_kdf_group(group: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;

    let test_type = group
        .get("testType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("testType"))?;
    if test_type != "AFT" {
        return Err(DispatchError::UnsupportedTestType(test_type.to_string()));
    }

    let hash_alg = group
        .get("hashAlg")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("hashAlg"))?;
    let derive_fn: DeriveFn = match hash_alg {
        "SHA2-256" => derive::<HmacSha256, 32>,
        "SHA2-384" => derive::<HmacSha384, 48>,
        "SHA2-512" => derive::<HmacSha512, 64>,
        _ => {
            return Err(DispatchError::Unsupported(
                "TLS v1.2 KDF: unsupported hashAlg",
            ));
        }
    };

    let key_block_length = group
        .get("keyBlockLength")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("keyBlockLength"))?;
    if key_block_length % 8 != 0 {
        return Err(DispatchError::Unsupported(
            "TLS v1.2 KDF: keyBlockLength not byte-aligned",
        ));
    }
    let key_block_bytes = usize::try_from(key_block_length / 8)
        .ok()
        .filter(|n| (1..=KEY_BLOCK_MAX_BYTES).contains(n))
        .ok_or(DispatchError::Unsupported(
            "TLS v1.2 KDF: keyBlockLength outside 8 to 2048 bits",
        ))?;

    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;

    let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());

    for tc in tests {
        let test_case_id = tc
            .get("tcId")
            .and_then(JsonValue::as_i64)
            .ok_or(DispatchError::MissingField("tcId"))?;

        let pms = decode_hex_field(tc, "preMasterSecret")?;
        let session_hash = decode_hex_field(tc, "sessionHash")?;
        let client_random = decode_random(tc, "clientRandom")?;
        let server_random = decode_random(tc, "serverRandom")?;

        let mut key_block = vec![0u8; key_block_bytes];
        let mut master_secret = Zeroizing::new([0u8; MASTER_SECRET_LEN]);

        derive_fn(
            &pms,
            &session_hash,
            &server_random,
            &client_random,
            &mut master_secret,
            &mut key_block,
        )?;

        results.push(JsonValue::Object(vec![
            ("tcId".to_string(), JsonValue::Number(test_case_id)),
            (
                "masterSecret".to_string(),
                JsonValue::String(hex::encode_upper(&*master_secret)),
            ),
            (
                "keyBlock".to_string(),
                JsonValue::String(hex::encode_upper(&key_block)),
            ),
        ]));
    }

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(results)),
    ]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::json;

    fn group(
        hash_alg: &str,
        key_block_length: u64,
        session_hash: &str,
        client_random: &str,
        server_random: &str,
    ) -> JsonValue {
        let pms = format!("0303{}", "ab".repeat(46));
        group_with_pms(
            hash_alg,
            key_block_length,
            &pms,
            session_hash,
            client_random,
            server_random,
        )
    }

    fn group_with_pms(
        hash_alg: &str,
        key_block_length: u64,
        pre_master_secret: &str,
        session_hash: &str,
        client_random: &str,
        server_random: &str,
    ) -> JsonValue {
        json::parse(&format!(
            r#"{{
                "tgId": 1,
                "testType": "AFT",
                "hashAlg": "{hash_alg}",
                "keyBlockLength": {key_block_length},
                "tests": [{{
                    "tcId": 1,
                    "preMasterSecret": "{pre_master_secret}",
                    "sessionHash": "{session_hash}",
                    "clientRandom": "{client_random}",
                    "serverRandom": "{server_random}"
                }}]
            }}"#,
        ))
        .unwrap()
    }

    fn empty_group(hash_alg: &str, key_block_length: u64) -> JsonValue {
        json::parse(&format!(
            r#"{{
                "tgId": 1,
                "testType": "AFT",
                "hashAlg": "{hash_alg}",
                "keyBlockLength": {key_block_length},
                "tests": []
            }}"#
        ))
        .unwrap()
    }

    fn assert_unsupported(result: &Result<JsonValue, DispatchError>, what: &str) {
        assert!(
            matches!(result, Err(DispatchError::Unsupported(_))),
            "{what}: expected Unsupported, got {result:?}"
        );
    }

    #[test]
    fn fixed_size_inputs_of_the_wrong_length_are_refused() {
        crate::ensure_initialized().unwrap();
        let r32 = "22".repeat(32);
        let h = Tls12KdfRfc7627Handler;
        for (hash_alg, hash_len) in [("SHA2-256", 32), ("SHA2-384", 48), ("SHA2-512", 64)] {
            let sh = "11".repeat(hash_len);
            let ok = h.handle_group(&group(hash_alg, 1024, &sh, &r32, &r32));
            assert!(ok.is_ok(), "{hash_alg}: {:?}", ok.err());
            for (session_hash, client_random, server_random) in [
                ("11".repeat(hash_len - 1), r32.clone(), r32.clone()),
                ("11".repeat(hash_len + 16), r32.clone(), r32.clone()),
                (sh.clone(), "22".repeat(31), r32.clone()),
                (sh.clone(), r32.clone(), "22".repeat(33)),
            ] {
                let result = h.handle_group(&group(
                    hash_alg,
                    1024,
                    &session_hash,
                    &client_random,
                    &server_random,
                ));
                assert!(
                    matches!(result, Err(DispatchError::Crypto(_))),
                    "{hash_alg}: expected Crypto, got {result:?}"
                );
            }
            let longest = h.handle_group(&group(hash_alg, 2048, &sh, &r32, &r32));
            assert!(longest.is_ok(), "{hash_alg}: {:?}", longest.err());
            // `i64::MAX - 7` is the largest byte-aligned length a prompt
            // can carry: the JSON parser holds integers as `i64`.
            for bits in [0, 2056, i64::MAX.unsigned_abs() - 7] {
                let result = h.handle_group(&group(hash_alg, bits, &sh, &r32, &r32));
                assert_unsupported(&result, &format!("{hash_alg} keyBlockLength {bits}"));
                let result = h.handle_group(&empty_group(hash_alg, bits));
                assert_unsupported(
                    &result,
                    &format!("{hash_alg} keyBlockLength {bits}, no tests"),
                );
            }
        }
    }

    /// A 13-byte `preMasterSecret`, which the module refuses, is answered
    /// with `Crypto` naming the TLS 1.2 KDF, not as a module fault; a
    /// 14-byte one is answered.
    #[test]
    fn short_pre_master_secret_is_a_refused_input() {
        crate::ensure_initialized().unwrap();
        let r32 = "22".repeat(32);
        let h = Tls12KdfRfc7627Handler;
        for (hash_alg, hash_len) in [("SHA2-256", 32), ("SHA2-384", 48), ("SHA2-512", 64)] {
            let sh = "11".repeat(hash_len);
            let short = "ab".repeat(13);
            let refused = h.handle_group(&group_with_pms(hash_alg, 1024, &short, &sh, &r32, &r32));
            assert!(
                matches!(refused, Err(DispatchError::Crypto(c)) if c == EMS_REFUSED),
                "{hash_alg}: expected Crypto, got {refused:?}"
            );
            let shortest = "ab".repeat(14);
            let answered =
                h.handle_group(&group_with_pms(hash_alg, 1024, &shortest, &sh, &r32, &r32));
            assert!(answered.is_ok(), "{hash_alg}: {:?}", answered.err());
        }
    }

    #[test]
    fn only_the_three_tested_hashes_are_answered() {
        crate::ensure_initialized().unwrap();
        let h = Tls12KdfRfc7627Handler;
        for hash_alg in ["SHA2-256", "SHA2-384", "SHA2-512"] {
            let result = h.handle_group(&empty_group(hash_alg, 1024));
            assert!(result.is_ok(), "{hash_alg}: {:?}", result.err());
        }
        for hash_alg in ["SHA2-224", "SHA3-256", "SHA-1"] {
            assert_unsupported(&h.handle_group(&empty_group(hash_alg, 1024)), hash_alg);
        }
    }

    /// The module's key expansion accepts [`KEY_BLOCK_MAX_BYTES`] and
    /// refuses one byte more as too long, so the handler's bound matches it.
    #[test]
    fn key_block_bound_matches_the_module() {
        crate::ensure_initialized().unwrap();
        let ms = [0x33u8; MASTER_SECRET_LEN];
        let r = [0x22u8; 32];
        let mut at = [0u8; KEY_BLOCK_MAX_BYTES];
        assert!(tls12_key_expansion_internal::<HmacSha256, 32>(&ms, &r, &r, &mut at).is_ok());
        let mut over = [0u8; KEY_BLOCK_MAX_BYTES + 1];
        assert_eq!(
            tls12_key_expansion_internal::<HmacSha256, 32>(&ms, &r, &r, &mut over),
            Err(oxicrypt_kdf::KdfError::OutputTooLong)
        );
    }
}
