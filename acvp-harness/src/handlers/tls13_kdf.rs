//! TLS 1.3 KDF handler — `TLS-v1.3 / KDF / RFC8446`.
//!
//! Implements the ACVP test type defined by `draft-hammett-acvp-kdf-tls-v1.3`
//! against the key schedule in RFC 8446 §7.1.
//!
//! The ACVP test type simplifies the TLS 1.3 transcript to four
//! milestone messages — ClientHello, ServerHello, Server Finished,
//! Client Finished — supplied as opaque blobs in the per-test fields
//! `helloClientRandom`, `helloServerRandom`, `finishedServerRandom`,
//! `finishedClientRandom`. The handler concatenates these to form
//! the four transcript hashes that RFC 8446 §7.1 requires:
//!
//! - `H(ClientHello)`                                          → early secrets
//! - `H(ClientHello ‖ ServerHello)`                            → handshake secrets
//! - `H(ClientHello ‖ ServerHello ‖ Server Finished)`          → master / exporter secrets
//! - `H(ClientHello ‖ ServerHello ‖ Server Finished ‖ Client Finished)` → resumption master
//!
//! Running modes per the spec:
//!
//! - `DHE`     — DHE shared secret only (PSK substituted with zeros)
//! - `PSK`     — PSK only (DHE substituted with zeros)
//! - `PSK-DHE` — both PSK and DHE
//!
//! The handler computes eight secrets of the RFC 8446 §7.1 key schedule
//! (`clientEarlyTrafficSecret`, `earlyExporterMasterSecret`,
//! `clientHandshakeTrafficSecret`, `serverHandshakeTrafficSecret`,
//! `clientApplicationTrafficSecret`, `serverApplicationTrafficSecret`,
//! `exporterMasterSecret`, `resumptionMasterSecret`). The round-trip test
//! `tls13_kdf_rfc8446_round_trip` compares all eight with NIST's answers
//! for 30 cases of the vendored ACVP sample, both hashes and all three
//! running modes.
//!
//! Supported `hmacAlg` values: SHA2-256 and SHA2-384, the two hashes
//! [`Tls13Prf`] is implemented for. Any other is answered with
//! [`DispatchError::Unsupported`].

use crate::dispatch::{AlgorithmHandler, DispatchError, kdf_err};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_hmac::{HmacSha256, HmacSha384};
use oxicrypt_kdf::{Hkdf, HkdfTls13Prf};
use oxicrypt_sha::{sha256, sha384};
use oxicrypt_tls_kdf::{Tls13Prf, tls13_derive_secret_internal};

/// `TLS-v1.3 / KDF / RFC8446` dispatcher.
pub struct Tls13KdfHandler;

impl AlgorithmHandler for Tls13KdfHandler {
    fn algorithm(&self) -> &'static str {
        "TLS-v1.3"
    }
    fn mode(&self) -> Option<&'static str> {
        Some("KDF")
    }
    fn revision(&self) -> &'static str {
        "RFC8446"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::tls13_kdf_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_group(group)
    }
}

type RunFn = fn(&JsonValue, &str) -> Result<JsonValue, DispatchError>;

fn handle_group(group: &JsonValue) -> Result<JsonValue, DispatchError> {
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
    let hmac_alg = group
        .get("hmacAlg")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("hmacAlg"))?;
    let run: RunFn = match hmac_alg {
        "SHA2-256" => |t, mode| run_test::<HmacSha256, 32, _>(t, mode, sha256_hash),
        "SHA2-384" => |t, mode| run_test::<HmacSha384, 48, _>(t, mode, sha384_hash),
        _ => {
            return Err(DispatchError::Unsupported(
                "TLS-v1.3 KDF: unsupported hmacAlg (expected SHA2-256 or SHA2-384)",
            ));
        }
    };
    let running_mode = group
        .get("runningMode")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("runningMode"))?;
    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;

    let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());
    for t in tests {
        results.push(run(t, running_mode)?);
    }
    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(results)),
    ]))
}

fn sha256_hash(data: &[u8]) -> Result<[u8; 32], DispatchError> {
    sha256(data).map_err(|_| DispatchError::Crypto("TLS-v1.3 KDF: sha256 failed"))
}

fn sha384_hash(data: &[u8]) -> Result<[u8; 48], DispatchError> {
    sha384(data).map_err(|_| DispatchError::Crypto("TLS-v1.3 KDF: sha384 failed"))
}

/// The `Crypto` context a Derive-Secret refusal is answered with.
const DERIVE_SECRET_REFUSED: &str = "TLS-v1.3 KDF: Derive-Secret refused its input";

/// HKDF-Extract (RFC 5869 §2.2) through the module's TLS 1.3 extract.
fn module_extract<P: HkdfTls13Prf<L>, const L: usize>(
    salt: Option<&[u8]>,
    ikm: &[u8],
) -> Result<[u8; L], DispatchError> {
    let mut prk = [0u8; L];
    Hkdf::<P, L>::extract(salt, ikm, &mut prk)
        .map_err(|_| DispatchError::Crypto("TLS-v1.3 KDF: Hkdf::extract failed"))?;
    Ok(prk)
}

#[allow(clippy::too_many_lines)]
fn run_test<P, const L: usize, F>(
    t: &JsonValue,
    running_mode: &str,
    hash_fn: F,
) -> Result<JsonValue, DispatchError>
where
    P: Tls13Prf<L> + HkdfTls13Prf<L>,
    F: Fn(&[u8]) -> Result<[u8; L], DispatchError>,
{
    let tc_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;

    let hello_client = decode_hex(t, "helloClientRandom")?;
    let hello_server = decode_hex(t, "helloServerRandom")?;
    let finished_server = decode_hex(t, "finishedServerRandom")?;
    let finished_client = decode_hex(t, "finishedClientRandom")?;

    // PSK / DHE inputs depend on running mode. Absent inputs become
    // the all-zero string of length L per RFC 8446 §7.1.
    let zero = [0u8; L];
    let psk_bytes;
    let dhe_bytes;
    let psk: &[u8] = match running_mode {
        "PSK" | "PSK-DHE" => {
            psk_bytes = decode_hex(t, "psk")?;
            &psk_bytes
        }
        "DHE" => &zero,
        _ => {
            return Err(DispatchError::Crypto(
                "TLS-v1.3 KDF: unsupported runningMode (expected DHE / PSK / PSK-DHE)",
            ));
        }
    };
    let dhe: &[u8] = match running_mode {
        "DHE" | "PSK-DHE" => {
            dhe_bytes = decode_hex(t, "dhe")?;
            &dhe_bytes
        }
        "PSK" => &zero,
        _ => unreachable!(),
    };

    // Transcript hashes per RFC 8446 §7.1.
    let mut transcript_pre_hello = Vec::new();
    transcript_pre_hello.extend_from_slice(&hello_client);
    let th_client_hello = hash_fn(&transcript_pre_hello)?;

    transcript_pre_hello.extend_from_slice(&hello_server);
    let th_server_hello = hash_fn(&transcript_pre_hello)?;

    transcript_pre_hello.extend_from_slice(&finished_server);
    let th_server_finished = hash_fn(&transcript_pre_hello)?;

    transcript_pre_hello.extend_from_slice(&finished_client);
    let th_client_finished = hash_fn(&transcript_pre_hello)?;

    // Key schedule per RFC 8446 §7.1.
    //
    //             0
    //             |
    //             v
    //   PSK ->  HKDF-Extract = Early Secret
    //             |
    //             +-----> Derive-Secret(., "ext binder" | "res binder", "")
    //             +-----> Derive-Secret(., "c e traffic", ClientHello)
    //             +-----> Derive-Secret(., "e exp master", ClientHello)
    //             |
    //             v
    //   Derive-Secret(., "derived", "")
    //             |
    //             v
    //   (EC)DHE -> HKDF-Extract = Handshake Secret
    //             |
    //             +-----> Derive-Secret(., "c hs traffic", ClientHello..ServerHello)
    //             +-----> Derive-Secret(., "s hs traffic", ClientHello..ServerHello)
    //             |
    //             v
    //   Derive-Secret(., "derived", "")
    //             |
    //             v
    //   0       -> HKDF-Extract = Master Secret
    //             |
    //             +-----> Derive-Secret(., "c ap traffic", ClientHello..server Finished)
    //             +-----> Derive-Secret(., "s ap traffic", ClientHello..server Finished)
    //             +-----> Derive-Secret(., "exp master",   ClientHello..server Finished)
    //             +-----> Derive-Secret(., "res master",   ClientHello..client Finished)
    let early_secret: [u8; L] = module_extract::<P, L>(Some(&zero), psk)?;

    let mut client_early_traffic_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &early_secret,
        b"c e traffic",
        &th_client_hello,
        &mut client_early_traffic_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut early_exporter_master_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &early_secret,
        b"e exp master",
        &th_client_hello,
        &mut early_exporter_master_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    // Hash of the empty string for the "derived" Derive-Secret calls.
    let th_empty = hash_fn(&[])?;

    let mut handshake_extract_salt = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &early_secret,
        b"derived",
        &th_empty,
        &mut handshake_extract_salt,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;
    let handshake_secret: [u8; L] = module_extract::<P, L>(Some(&handshake_extract_salt), dhe)?;

    let mut client_handshake_traffic_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &handshake_secret,
        b"c hs traffic",
        &th_server_hello,
        &mut client_handshake_traffic_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut server_handshake_traffic_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &handshake_secret,
        b"s hs traffic",
        &th_server_hello,
        &mut server_handshake_traffic_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut master_extract_salt = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &handshake_secret,
        b"derived",
        &th_empty,
        &mut master_extract_salt,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;
    let master_secret: [u8; L] = module_extract::<P, L>(Some(&master_extract_salt), &zero)?;

    let mut client_application_traffic_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &master_secret,
        b"c ap traffic",
        &th_server_finished,
        &mut client_application_traffic_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut server_application_traffic_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &master_secret,
        b"s ap traffic",
        &th_server_finished,
        &mut server_application_traffic_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut exporter_master_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &master_secret,
        b"exp master",
        &th_server_finished,
        &mut exporter_master_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    let mut resumption_master_secret = [0u8; L];
    tls13_derive_secret_internal::<P, L>(
        &master_secret,
        b"res master",
        &th_client_finished,
        &mut resumption_master_secret,
    )
    .map_err(kdf_err(DERIVE_SECRET_REFUSED))?;

    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        (
            "clientEarlyTrafficSecret".to_string(),
            JsonValue::String(hex::encode_upper(&client_early_traffic_secret)),
        ),
        (
            "earlyExporterMasterSecret".to_string(),
            JsonValue::String(hex::encode_upper(&early_exporter_master_secret)),
        ),
        (
            "clientHandshakeTrafficSecret".to_string(),
            JsonValue::String(hex::encode_upper(&client_handshake_traffic_secret)),
        ),
        (
            "serverHandshakeTrafficSecret".to_string(),
            JsonValue::String(hex::encode_upper(&server_handshake_traffic_secret)),
        ),
        (
            "clientApplicationTrafficSecret".to_string(),
            JsonValue::String(hex::encode_upper(&client_application_traffic_secret)),
        ),
        (
            "serverApplicationTrafficSecret".to_string(),
            JsonValue::String(hex::encode_upper(&server_application_traffic_secret)),
        ),
        (
            "exporterMasterSecret".to_string(),
            JsonValue::String(hex::encode_upper(&exporter_master_secret)),
        ),
        (
            "resumptionMasterSecret".to_string(),
            JsonValue::String(hex::encode_upper(&resumption_master_secret)),
        ),
    ]))
}

fn decode_hex(t: &JsonValue, field: &'static str) -> Result<Vec<u8>, DispatchError> {
    let s = t
        .get(field)
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField(field))?;
    Ok(hex::decode(s)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::json;

    fn group(hmac_alg: &str) -> JsonValue {
        json::parse(&format!(
            r#"{{
                "tgId": 1,
                "testType": "AFT",
                "hmacAlg": "{hmac_alg}",
                "runningMode": "DHE",
                "tests": [{{
                    "tcId": 1,
                    "helloClientRandom": "01",
                    "helloServerRandom": "02",
                    "finishedServerRandom": "03",
                    "finishedClientRandom": "04",
                    "dhe": "05"
                }}]
            }}"#
        ))
        .unwrap()
    }

    #[test]
    fn only_the_two_tested_hashes_are_answered() {
        crate::ensure_initialized().unwrap();
        let h = Tls13KdfHandler;
        for hmac_alg in ["SHA2-256", "SHA2-384"] {
            let result = h.handle_group(&group(hmac_alg));
            assert!(result.is_ok(), "{hmac_alg}: {:?}", result.err());
        }
        for hmac_alg in ["SHA2-512", "SHA2-224", "SHA3-256", "SHA-1"] {
            for g in [group(hmac_alg), empty_group(hmac_alg)] {
                let result = h.handle_group(&g);
                assert!(
                    matches!(result, Err(DispatchError::Unsupported(_))),
                    "{hmac_alg}: expected Unsupported, got {result:?}"
                );
            }
        }
    }

    fn empty_group(hmac_alg: &str) -> JsonValue {
        json::parse(&format!(
            r#"{{
                "tgId": 1,
                "testType": "AFT",
                "hmacAlg": "{hmac_alg}",
                "runningMode": "DHE",
                "tests": []
            }}"#
        ))
        .unwrap()
    }
}
