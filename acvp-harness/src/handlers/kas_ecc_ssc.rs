//! KAS-ECC-SSC ACVP handler — revision `Sp800-56Ar3` (no mode).
//!
//! **KAS-ECC-SSC** (`KAS-ECC-SSC` / `Sp800-56Ar3`): Given a private
//! key `d` and the peer's public key `(X, Y)`, compute the ECDH
//! shared secret `Z = x(d * Q)` per SP 800-56Ar3 §5.7.1.2.
//!
//! The ACVTS demo catalog registers this algorithm with no mode
//! segment, under the lookup key `KAS-ECC-SSC-Sp800-56Ar3`. The
//! registration capability and the dispatcher's lookup tuple both
//! carry no mode; see `caps::kas_ecc_ssc_capability` for the
//! rationale.
//!
//! Supported configurations:
//! - `domainParameterGenerationMode = "P-256"` — 32-byte coordinates
//! - `domainParameterGenerationMode = "P-384"` — 48-byte coordinates

use crate::dispatch::{AlgorithmHandler, DispatchError, primitive_err};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdh::{SharedSecretP256, SharedSecretP384};

/// KAS-ECC-SSC dispatcher.
pub struct KasEccSscHandler;

impl AlgorithmHandler for KasEccSscHandler {
    fn algorithm(&self) -> &'static str {
        "KAS-ECC-SSC"
    }
    fn mode(&self) -> Option<&'static str> {
        None
    }
    fn revision(&self) -> &'static str {
        "Sp800-56Ar3"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::kas_ecc_ssc_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_kas_ecc_ssc_group(group)
    }
}

/// AFT vs VAL.
///
/// - **AFT** (algorithm functional test): for the live demo's
///   ephemeralUnified scheme the prompt only carries the server's
///   ephemeral public key; the IUT samples its own ephemeral keypair
///   with the ECDH key generation service from a DRBG (SP 800-56A Rev. 3
///   §5.6.1.2.2, with the IG 10.3.A pairwise test), computes `z` with
///   the shared-secret service, and reports the IUT public coordinates
///   and `z`. Vendored offline kat-slice fixtures use a deterministic
///   shape — `d` and `peerPublicKeyX`/`peerPublicKeyY` per test,
///   response just `z` — detected by `peerPublicKeyX` presence. No
///   service takes a private key, so these reach the computation
///   through the crate's testing interface.
/// - **VAL** (validation): IUT computes `z` from supplied
///   `ephemeralPrivateIut` + server's ephemeral public key, through the
///   same testing interface, compares against the candidate `z` shipped
///   with the test, and reports `testPassed`.
#[derive(Debug, Clone, Copy)]
enum TestKind {
    Aft,
    Val,
}

#[allow(clippy::too_many_lines)]
fn handle_kas_ecc_ssc_group(group: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;

    let test_type = group
        .get("testType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("testType"))?;
    let kind = match test_type {
        "AFT" => TestKind::Aft,
        "VAL" => TestKind::Val,
        other => return Err(DispatchError::UnsupportedTestType(other.to_string())),
    };

    let curve = group
        .get("domainParameterGenerationMode")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("domainParameterGenerationMode"))?;
    if curve != "P-256" && curve != "P-384" {
        return Err(DispatchError::Unsupported(
            "KAS-ECC-SSC: only P-256 and P-384 are supported",
        ));
    }

    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;

    let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());

    for tc in tests {
        let resp = match (kind, curve) {
            (TestKind::Aft, "P-256") => handle_aft_p256(tc)?,
            (TestKind::Aft, "P-384") => handle_aft_p384(tc)?,
            (TestKind::Val, "P-256") => handle_val_p256(tc)?,
            (TestKind::Val, "P-384") => handle_val_p384(tc)?,
            _ => unreachable!("curve guarded above"),
        };
        results.push(resp);
    }

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(results)),
    ]))
}

// ── AFT (P-256) ─────────────────────────────────────────────────────

fn handle_aft_p256(tc: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tc_id = tc
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;

    // Vendored offline kat-slice carries `peerPublicKeyX`/`peerPublicKeyY`
    // and `d` per test for deterministic round-trip; live ACVTS prompts
    // carry `ephemeralPublicServerX`/`Y` and expect the IUT to sample
    // its own ephemeral keypair via DRBG.
    if tc.get("peerPublicKeyX").is_some() {
        let d = decode_scalar_p256(tc, "d")?;
        let peer_pk = decode_uncompressed_p256(tc, "peerPublicKeyX", "peerPublicKeyY")?;
        let z = oxicrypt_ecdh::compute_shared_secret_p256_internal(&d, &peer_pk)
            .map_err(primitive_err("KAS-ECC-SSC P-256: ECDH computation failed"))?;
        Ok(JsonValue::Object(vec![
            ("tcId".to_string(), JsonValue::Number(tc_id)),
            ("z".to_string(), JsonValue::String(hex::encode_upper(&z))),
        ]))
    } else {
        let peer_pk =
            decode_uncompressed_p256(tc, "ephemeralPublicServerX", "ephemeralPublicServerY")?;
        let mut drbg = super::os_entropy::build_seeded_drbg()?;
        let (pk, z) = ephemeral_p256(&mut drbg, &peer_pk)?;
        Ok(JsonValue::Object(vec![
            ("tcId".to_string(), JsonValue::Number(tc_id)),
            (
                "ephemeralPublicIutX".to_string(),
                JsonValue::String(hex::encode_upper(&pk[1..33])),
            ),
            (
                "ephemeralPublicIutY".to_string(),
                JsonValue::String(hex::encode_upper(&pk[33..65])),
            ),
            (
                "z".to_string(),
                JsonValue::String(hex::encode_upper(z.as_bytes())),
            ),
        ]))
    }
}

/// Generates an ephemeral P-256 key pair with the ECDH service and computes
/// its shared secret with `peer_pk`. Returns the public key and the secret.
fn ephemeral_p256(
    drbg: &mut HmacDrbgSha256,
    peer_pk: &[u8; 65],
) -> Result<([u8; 65], SharedSecretP256), DispatchError> {
    let (key, pk) = oxicrypt_ecdh::generate_keypair_p256(drbg)
        .map_err(primitive_err("KAS-ECC-SSC P-256: ephemeral keygen failed"))?;
    let z = oxicrypt_ecdh::compute_shared_secret_p256(key, peer_pk)
        .map_err(primitive_err("KAS-ECC-SSC P-256: ECDH computation failed"))?;
    Ok((pk, z))
}

// ── AFT (P-384) ─────────────────────────────────────────────────────

fn handle_aft_p384(tc: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tc_id = tc
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;

    if tc.get("peerPublicKeyX").is_some() {
        let d = decode_scalar_p384(tc, "d")?;
        let peer_pk = decode_uncompressed_p384(tc, "peerPublicKeyX", "peerPublicKeyY")?;
        let z = oxicrypt_ecdh::compute_shared_secret_p384_internal(&d, &peer_pk)
            .map_err(primitive_err("KAS-ECC-SSC P-384: ECDH computation failed"))?;
        Ok(JsonValue::Object(vec![
            ("tcId".to_string(), JsonValue::Number(tc_id)),
            ("z".to_string(), JsonValue::String(hex::encode_upper(&z))),
        ]))
    } else {
        let peer_pk =
            decode_uncompressed_p384(tc, "ephemeralPublicServerX", "ephemeralPublicServerY")?;
        let mut drbg = super::os_entropy::build_seeded_drbg()?;
        let (pk, z) = ephemeral_p384(&mut drbg, &peer_pk)?;
        Ok(JsonValue::Object(vec![
            ("tcId".to_string(), JsonValue::Number(tc_id)),
            (
                "ephemeralPublicIutX".to_string(),
                JsonValue::String(hex::encode_upper(&pk[1..49])),
            ),
            (
                "ephemeralPublicIutY".to_string(),
                JsonValue::String(hex::encode_upper(&pk[49..97])),
            ),
            (
                "z".to_string(),
                JsonValue::String(hex::encode_upper(z.as_bytes())),
            ),
        ]))
    }
}

/// [`ephemeral_p256`] for P-384.
fn ephemeral_p384(
    drbg: &mut HmacDrbgSha256,
    peer_pk: &[u8; 97],
) -> Result<([u8; 97], SharedSecretP384), DispatchError> {
    let (key, pk) = oxicrypt_ecdh::generate_keypair_p384(drbg)
        .map_err(primitive_err("KAS-ECC-SSC P-384: ephemeral keygen failed"))?;
    let z = oxicrypt_ecdh::compute_shared_secret_p384(key, peer_pk)
        .map_err(primitive_err("KAS-ECC-SSC P-384: ECDH computation failed"))?;
    Ok((pk, z))
}

// ── VAL (P-256) ─────────────────────────────────────────────────────

fn handle_val_p256(tc: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tc_id = tc
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let d = decode_scalar_p256(tc, "ephemeralPrivateIut")?;
    let peer_pk = decode_uncompressed_p256(tc, "ephemeralPublicServerX", "ephemeralPublicServerY")?;
    let computed = oxicrypt_ecdh::compute_shared_secret_p256_internal(&d, &peer_pk).map_err(
        primitive_err("KAS-ECC-SSC P-256: VAL ECDH computation failed"),
    )?;
    let candidate = hex::decode(
        tc.get("z")
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField("z"))?,
    )?;
    let passed = ct_eq_bytes(&computed, &candidate);
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("testPassed".to_string(), JsonValue::Bool(passed)),
    ]))
}

// ── VAL (P-384) ─────────────────────────────────────────────────────

fn handle_val_p384(tc: &JsonValue) -> Result<JsonValue, DispatchError> {
    let tc_id = tc
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let d = decode_scalar_p384(tc, "ephemeralPrivateIut")?;
    let peer_pk = decode_uncompressed_p384(tc, "ephemeralPublicServerX", "ephemeralPublicServerY")?;
    let computed = oxicrypt_ecdh::compute_shared_secret_p384_internal(&d, &peer_pk).map_err(
        primitive_err("KAS-ECC-SSC P-384: VAL ECDH computation failed"),
    )?;
    let candidate = hex::decode(
        tc.get("z")
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField("z"))?,
    )?;
    let passed = ct_eq_bytes(&computed, &candidate);
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("testPassed".to_string(), JsonValue::Bool(passed)),
    ]))
}

// ── decode helpers ──────────────────────────────────────────────────

fn decode_scalar_p256(tc: &JsonValue, field: &'static str) -> Result<[u8; 32], DispatchError> {
    let raw = hex::decode(
        tc.get(field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(field))?,
    )?;
    raw.as_slice()
        .try_into()
        .map_err(|_| DispatchError::Crypto("KAS-ECC-SSC P-256: scalar is not 32 bytes"))
}

fn decode_scalar_p384(tc: &JsonValue, field: &'static str) -> Result<[u8; 48], DispatchError> {
    let raw = hex::decode(
        tc.get(field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(field))?,
    )?;
    raw.as_slice()
        .try_into()
        .map_err(|_| DispatchError::Crypto("KAS-ECC-SSC P-384: scalar is not 48 bytes"))
}

fn decode_uncompressed_p256(
    tc: &JsonValue,
    x_field: &'static str,
    y_field: &'static str,
) -> Result<[u8; 65], DispatchError> {
    let pub_x = hex::decode(
        tc.get(x_field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(x_field))?,
    )?;
    let pub_y = hex::decode(
        tc.get(y_field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(y_field))?,
    )?;
    if pub_x.len() != 32 || pub_y.len() != 32 {
        return Err(DispatchError::Crypto(
            "KAS-ECC-SSC P-256: public key X/Y not 32 bytes",
        ));
    }
    let mut pk = [0u8; 65];
    pk[0] = 0x04;
    pk[1..33].copy_from_slice(&pub_x);
    pk[33..65].copy_from_slice(&pub_y);
    Ok(pk)
}

fn decode_uncompressed_p384(
    tc: &JsonValue,
    x_field: &'static str,
    y_field: &'static str,
) -> Result<[u8; 97], DispatchError> {
    let pub_x = hex::decode(
        tc.get(x_field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(x_field))?,
    )?;
    let pub_y = hex::decode(
        tc.get(y_field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(y_field))?,
    )?;
    if pub_x.len() != 48 || pub_y.len() != 48 {
        return Err(DispatchError::Crypto(
            "KAS-ECC-SSC P-384: public key X/Y not 48 bytes",
        ));
    }
    let mut pk = [0u8; 97];
    pk[0] = 0x04;
    pk[1..49].copy_from_slice(&pub_x);
    pk[49..97].copy_from_slice(&pub_y);
    Ok(pk)
}

/// Equal-length constant-time byte-slice equality. A length mismatch
/// is reported as `false` without entering the byte loop.
fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::super::os_entropy::build_seeded_drbg;
    use super::super::rsa::isolated::isolated;
    use super::*;
    use crate::ensure_initialized;
    use oxicrypt_module::{Error, State};

    /// A refusal of key generation by the module ends the run as the module's
    /// error, not as a failed computation. The DRBG is built before the module
    /// fails, since none can be built after.
    #[test]
    fn a_refused_key_generation_is_a_module_error() {
        fn check<T>(what: &str, answer: Result<T, DispatchError>) {
            match answer {
                Err(DispatchError::Module(Error::NotOperational {
                    current: State::Error,
                })) => {}
                Err(other) => panic!("{what}: {other:?}"),
                Ok(_) => panic!("{what}: a key was generated"),
            }
        }
        let test = "a_refused_key_generation_is_a_module_error";
        isolated(module_path!(), test, || {
            ensure_initialized().unwrap();
            let mut drbg = build_seeded_drbg().unwrap();
            let (_, p256) = oxicrypt_ecdh::generate_keypair_p256(&mut drbg).unwrap();
            let (_, p384) = oxicrypt_ecdh::generate_keypair_p384(&mut drbg).unwrap();
            // In an operational module the same calls answer.
            assert!(ephemeral_p256(&mut drbg, &p256).is_ok());
            assert!(ephemeral_p384(&mut drbg, &p384).is_ok());
            oxicrypt_module::enter_error_state("test");
            check("P-256", ephemeral_p256(&mut drbg, &p256));
            check("P-384", ephemeral_p384(&mut drbg, &p384));
        });
    }
}
