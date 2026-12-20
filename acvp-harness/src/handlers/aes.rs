//! AES AFT handlers for eight ACVP modes (ACVP `ACVP-AES-*`).
//!
//! Handlers for ECB, CBC, CTR, GCM, CCM, KW, KWP and XTS.
//!
//! Each ACVP AFT group declares a `direction` (`encrypt` / `decrypt`)
//! and a `keyLen` (128, 192, or 256 bits); every test carries `key`
//! plus mode-specific fields (plaintext, ciphertext, IV/nonce, AAD,
//! tag, etc.). For XTS `keyLen` is 128 or 256, the size of each of the
//! two AES keys, and `key` holds both.
//!
//! The handlers live on the dispatch key `(algorithm, None, "1.0")`, XTS
//! on `(algorithm, None, "2.0")` — ACVP-AES-* is a single-field family
//! in the three-tuple `(algorithm, Option<mode>, revision)` axis.
//!
//! Scope:
//!
//! - XTS takes whole-byte payloads that are one data unit: the handler
//!   refuses a `payloadLen` that is not a multiple of 8 and a
//!   `dataUnitLen` that differs from it, and the registration asks for
//!   neither.
//! - CTR only receives byte-aligned payloads. The vendored slice
//!   filters tests whose `payloadLen` is a multiple of 8.
//! - The vendored GCM slice holds only 96-bit IV, 128-bit tag groups;
//!   the generator filters for these.
//! - AEAD decrypt / KW unwrap tests include `testPassed` cases
//!   where tag/ICV verification is expected to fail — the handler
//!   returns `{tcId, testPassed: false}` for those.
//! - MCT (`testType = "MCT"`) is implemented for ECB and CBC modes
//!   with the full 100×1000 iteration loop and key-schedule update.
//! - CTR (`testType = "CTR"`) is accepted for AES-CTR and processed
//!   identically to AFT — the ACVP server verifies counter properties
//!   (uniqueness, monotonic progression) server-side.

use crate::dispatch::{AlgorithmHandler, DispatchError};
use crate::hex;
use crate::json::JsonValue;
use oxicrypt_aes::{
    BLOCK_SIZE, CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, XtsKey, cbc_decrypt,
    cbc_encrypt, ccm_decrypt, ccm_encrypt, ctr, ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt,
    kw_unwrap, kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse,
    kwp_wrap, kwp_wrap_inverse, xts_decrypt, xts_encrypt,
};

/// AES block-cipher mode tag for dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AesMode {
    Ecb,
    Cbc,
    Ctr,
    Gcm,
    Ccm,
    Kw,
    Kwp,
    Xts,
}

/// AES-ECB AFT dispatcher.
pub struct AesEcbHandler;

/// AES-CBC AFT dispatcher.
pub struct AesCbcHandler;

/// AES-CTR AFT dispatcher.
pub struct AesCtrHandler;

/// AES-GCM AFT dispatcher.
pub struct AesGcmHandler;

/// AES-CCM AFT dispatcher.
pub struct AesCcmHandler;

/// AES-KW AFT dispatcher (SP 800-38F key wrap).
pub struct AesKwHandler;

/// AES-KWP AFT dispatcher (SP 800-38F key wrap with padding).
pub struct AesKwpHandler;

/// AES-XTS AFT dispatcher (SP 800-38E).
pub struct AesXtsHandler;

impl AlgorithmHandler for AesEcbHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-ECB"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_ecb_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Ecb)
    }
}

impl AlgorithmHandler for AesCbcHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-CBC"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_cbc_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Cbc)
    }
}

impl AlgorithmHandler for AesCtrHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-CTR"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_ctr_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Ctr)
    }
}

impl AlgorithmHandler for AesGcmHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-GCM"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_gcm_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Gcm)
    }
}

impl AlgorithmHandler for AesCcmHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-CCM"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_ccm_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Ccm)
    }
}

impl AlgorithmHandler for AesKwHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-KW"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_kw_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Kw)
    }
}

impl AlgorithmHandler for AesKwpHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-KWP"
    }
    fn revision(&self) -> &'static str {
        "1.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_kwp_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Kwp)
    }
}

impl AlgorithmHandler for AesXtsHandler {
    fn algorithm(&self) -> &'static str {
        "ACVP-AES-XTS"
    }
    fn revision(&self) -> &'static str {
        "2.0"
    }
    fn acvp_capabilities(&self) -> Option<JsonValue> {
        Some(super::caps::aes_xts_capability())
    }
    fn handle_group(&self, group: &JsonValue) -> Result<JsonValue, DispatchError> {
        handle_aes_group(group, AesMode::Xts)
    }
}

/// Direction parsed from the group header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Direction {
    Encrypt,
    Decrypt,
}

/// AES-KW / AES-KWP cipher direction, parsed from the group's
/// `kwCipher` field (SP 800-38F §6.1 "W and W-1" / ACVP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KwCipher {
    /// `kwCipher = "cipher"` — W function uses AES forward cipher.
    Forward,
    /// `kwCipher = "inverse"` — W function uses AES inverse cipher.
    Inverse,
}

/// How the tests of an AES-XTS group give the data unit number, parsed
/// from the group's `tweakMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TweakMode {
    /// `tweakMode = "hex"`: `tweakValue` is 16 bytes, the least
    /// significant first.
    Hex,
    /// `tweakMode = "number"`: `sequenceNumber` is an integer.
    Number,
}

/// Walk an AES group: an ECB or CBC MCT group goes to the MCT engine,
/// and each test of any other group to the mode-specific one-shot routine.
fn handle_aes_group(group: &JsonValue, mode: AesMode) -> Result<JsonValue, DispatchError> {
    let tg_id = group
        .get("tgId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tgId"))?;
    let test_type = group
        .get("testType")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("testType"))?;
    let direction = parse_direction(group)?;
    let key_len_bits = group
        .get("keyLen")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("keyLen"))?;
    if test_type == "MCT" {
        match mode {
            AesMode::Ecb | AesMode::Cbc => {
                return handle_aes_mct_group(group, mode, direction, tg_id, key_len_bits);
            }
            _ => {
                return Err(DispatchError::UnsupportedTestType(
                    "MCT (not supported for this AES mode)".to_string(),
                ));
            }
        }
    }
    // CTR test type (counter-overflow / counter-uniqueness) is processed
    // identically to AFT from the IUT's perspective — the ACVP server
    // performs counter verification server-side. Accept it for AES-CTR.
    if test_type != "AFT" && !(test_type == "CTR" && mode == AesMode::Ctr) {
        return Err(DispatchError::UnsupportedTestType(test_type.to_string()));
    }
    // AEAD modes carry group-level tag/nonce length metadata.
    let group_meta = GroupMeta::from_group(group, mode)?;
    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;
    let mut results: Vec<JsonValue> = Vec::with_capacity(tests.len());
    for t in tests {
        results.push(run_aes_test(t, mode, direction, key_len_bits, &group_meta)?);
    }
    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(results)),
    ]))
}

/// Group-level metadata extracted from the ACVP test-group header.
/// For ECB/CBC/CTR every `Option` field is `None` and `gcm_iv_internal`
/// is `false`; for the other modes the relevant fields are populated.
struct GroupMeta {
    /// GCM: tag size in bytes.
    gcm_tag: Option<usize>,
    /// GCM: the group's `ivGen` is `internal`, so the implementation
    /// generates each encryption's IV and returns it.
    gcm_iv_internal: bool,
    /// CCM: nonce size in bytes (7..=13).
    ccm_nonce: Option<usize>,
    /// CCM: tag size in bytes (8,10,12,14,16).
    ccm_tag: Option<usize>,
    /// KW/KWP: which AES cipher direction drives the W function.
    kw_cipher: Option<KwCipher>,
    /// XTS: which field of a test holds the data unit number.
    xts_tweak: Option<TweakMode>,
}

impl GroupMeta {
    fn from_group(group: &JsonValue, mode: AesMode) -> Result<Self, DispatchError> {
        match mode {
            AesMode::Gcm => {
                let tag_bits = group
                    .get("tagLen")
                    .and_then(JsonValue::as_u64)
                    .ok_or(DispatchError::MissingField("tagLen"))?;
                if tag_bits % 8 != 0 {
                    return Err(DispatchError::Unsupported(
                        "AES-GCM: non-byte-aligned tagLen",
                    ));
                }
                Ok(Self {
                    gcm_tag: Some((tag_bits / 8) as usize),
                    gcm_iv_internal: group.get("ivGen").and_then(JsonValue::as_str)
                        == Some("internal"),
                    ccm_nonce: None,
                    ccm_tag: None,
                    kw_cipher: None,
                    xts_tweak: None,
                })
            }
            AesMode::Ccm => {
                let iv_bits = group
                    .get("ivLen")
                    .and_then(JsonValue::as_u64)
                    .ok_or(DispatchError::MissingField("ivLen"))?;
                let tag_bits = group
                    .get("tagLen")
                    .and_then(JsonValue::as_u64)
                    .ok_or(DispatchError::MissingField("tagLen"))?;
                if iv_bits % 8 != 0 || tag_bits % 8 != 0 {
                    return Err(DispatchError::Unsupported(
                        "AES-CCM: non-byte-aligned ivLen or tagLen",
                    ));
                }
                Ok(Self {
                    gcm_tag: None,
                    gcm_iv_internal: false,
                    ccm_nonce: Some((iv_bits / 8) as usize),
                    ccm_tag: Some((tag_bits / 8) as usize),
                    kw_cipher: None,
                    xts_tweak: None,
                })
            }
            AesMode::Kw | AesMode::Kwp => {
                let kw_cipher_str = group
                    .get("kwCipher")
                    .and_then(JsonValue::as_str)
                    .ok_or(DispatchError::MissingField("kwCipher"))?;
                let kw_cipher = match kw_cipher_str {
                    "cipher" => KwCipher::Forward,
                    "inverse" => KwCipher::Inverse,
                    _ => {
                        return Err(DispatchError::Crypto(
                            "AES-KW/KWP: unrecognised `kwCipher` (expected \"cipher\" or \"inverse\")",
                        ));
                    }
                };
                Ok(Self {
                    gcm_tag: None,
                    gcm_iv_internal: false,
                    ccm_nonce: None,
                    ccm_tag: None,
                    kw_cipher: Some(kw_cipher),
                    xts_tweak: None,
                })
            }
            AesMode::Xts => {
                let tweak = match group
                    .get("tweakMode")
                    .and_then(JsonValue::as_str)
                    .ok_or(DispatchError::MissingField("tweakMode"))?
                {
                    "hex" => TweakMode::Hex,
                    "number" => TweakMode::Number,
                    _ => {
                        return Err(DispatchError::Crypto(
                            "AES-XTS: unrecognised `tweakMode` (expected \"hex\" or \"number\")",
                        ));
                    }
                };
                Ok(Self {
                    gcm_tag: None,
                    gcm_iv_internal: false,
                    ccm_nonce: None,
                    ccm_tag: None,
                    kw_cipher: None,
                    xts_tweak: Some(tweak),
                })
            }
            _ => Ok(Self {
                gcm_tag: None,
                gcm_iv_internal: false,
                ccm_nonce: None,
                ccm_tag: None,
                kw_cipher: None,
                xts_tweak: None,
            }),
        }
    }
}

fn parse_direction(group: &JsonValue) -> Result<Direction, DispatchError> {
    let d = group
        .get("direction")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("direction"))?;
    match d {
        "encrypt" => Ok(Direction::Encrypt),
        "decrypt" => Ok(Direction::Decrypt),
        _ => Err(DispatchError::Crypto(
            "AES AFT: unrecognised `direction` (expected \"encrypt\" or \"decrypt\")",
        )),
    }
}

/// Execute a single AFT test case and return its response object.
///
/// For simple modes (ECB/CBC/CTR/XTS): `{tcId, ct}` or `{tcId, pt}`.
/// For GCM encrypt: `{tcId, iv, ct, tag}`, with the IV the module drew.
/// For GCM/CCM/KW/KWP decrypt: `{tcId, testPassed}` (+ `pt` if passed).
/// For CCM encrypt: `{tcId, ct}` (ct includes appended tag).
/// For KW/KWP encrypt: `{tcId, ct}`.
fn run_aes_test(
    t: &JsonValue,
    mode: AesMode,
    direction: Direction,
    key_len_bits: u64,
    meta: &GroupMeta,
) -> Result<JsonValue, DispatchError> {
    let tc_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let key_hex = t
        .get("key")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("key"))?;
    let key_bytes = hex::decode(key_hex)?;
    let aes_keys: u64 = if mode == AesMode::Xts { 2 } else { 1 };
    if Some(key_bytes.len() as u64 * 8) != key_len_bits.checked_mul(aes_keys) {
        return Err(DispatchError::Crypto(
            "AES AFT: `key` byte length does not match group `keyLen`",
        ));
    }

    match mode {
        AesMode::Xts => {
            let tweak = meta.xts_tweak.ok_or(DispatchError::Crypto(
                "AES-XTS: missing tweakMode group metadata",
            ))?;
            return run_xts_test(tc_id, &key_bytes, direction, t, tweak);
        }
        AesMode::Gcm => {
            return run_gcm_test(tc_id, &key_bytes, key_len_bits, direction, t, meta);
        }
        AesMode::Ccm => {
            return run_ccm_test(tc_id, &key_bytes, key_len_bits, direction, t, meta);
        }
        AesMode::Kw => {
            let kw_cipher = meta.kw_cipher.ok_or(DispatchError::Crypto(
                "AES-KW: missing kwCipher group metadata",
            ))?;
            return run_kw_test(
                tc_id,
                &key_bytes,
                key_len_bits,
                direction,
                t,
                false,
                kw_cipher,
            );
        }
        AesMode::Kwp => {
            let kw_cipher = meta.kw_cipher.ok_or(DispatchError::Crypto(
                "AES-KWP: missing kwCipher group metadata",
            ))?;
            return run_kw_test(
                tc_id,
                &key_bytes,
                key_len_bits,
                direction,
                t,
                true,
                kw_cipher,
            );
        }
        _ => {}
    }

    let (input_field, output_field) = match direction {
        Direction::Encrypt => ("pt", "ct"),
        Direction::Decrypt => ("ct", "pt"),
    };
    let input_hex =
        t.get(input_field)
            .and_then(JsonValue::as_str)
            .ok_or(DispatchError::MissingField(match direction {
                Direction::Encrypt => "pt",
                Direction::Decrypt => "ct",
            }))?;
    let input = hex::decode(input_hex)?;
    let output = dispatch_one_shot(mode, direction, key_len_bits, &key_bytes, t, &input)?;
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        (
            output_field.to_string(),
            JsonValue::String(hex::encode_upper(&output)),
        ),
    ]))
}

/// Type-dispatching one-shot call into `oxicrypt_aes`. Returns the
/// resulting ciphertext or plaintext bytes.
fn dispatch_one_shot(
    mode: AesMode,
    direction: Direction,
    key_len_bits: u64,
    key_bytes: &[u8],
    t: &JsonValue,
    input: &[u8],
) -> Result<Vec<u8>, DispatchError> {
    match key_len_bits {
        128 => {
            let key_arr: [u8; 16] = key_bytes.try_into().map_err(|_| {
                DispatchError::Crypto("AES AFT: 128-bit key decoded to wrong length")
            })?;
            run_mode(&key_arr, mode, direction, t, input)
        }
        192 => {
            let key_arr: [u8; 24] = key_bytes.try_into().map_err(|_| {
                DispatchError::Crypto("AES AFT: 192-bit key decoded to wrong length")
            })?;
            run_mode(&key_arr, mode, direction, t, input)
        }
        256 => {
            let key_arr: [u8; 32] = key_bytes.try_into().map_err(|_| {
                DispatchError::Crypto("AES AFT: 256-bit key decoded to wrong length")
            })?;
            run_mode(&key_arr, mode, direction, t, input)
        }
        _ => Err(DispatchError::Crypto(
            "AES AFT: unsupported keyLen (expected 128, 192, or 256)",
        )),
    }
}

/// Mode-level one-shot: builds the mode's key from `key` and runs
/// ECB/CBC/CTR in the requested direction. Shared by all three keyLens.
fn run_mode(
    key: &[u8],
    mode: AesMode,
    direction: Direction,
    t: &JsonValue,
    input: &[u8],
) -> Result<Vec<u8>, DispatchError> {
    let mut out = vec![0u8; input.len()];
    match mode {
        AesMode::Ecb => {
            let mut k = EcbKey::new();
            k.set_key(key)?;
            run_ecb(&k, direction, input, &mut out)?;
        }
        AesMode::Cbc => {
            let mut k = CbcKey::new();
            k.set_key(key)?;
            run_cbc(&k, direction, t, input, &mut out)?;
        }
        AesMode::Ctr => {
            let mut k = CtrKey::new();
            k.set_key(key)?;
            run_ctr(&k, t, input, &mut out)?;
        }
        // The other modes are dispatched directly from run_aes_test
        // and never reach run_mode.
        AesMode::Gcm | AesMode::Ccm | AesMode::Kw | AesMode::Kwp | AesMode::Xts => {
            unreachable!("AEAD/wrap/XTS modes handled before run_mode")
        }
    }
    Ok(out)
}

fn run_ecb(
    cipher: &EcbKey,
    direction: Direction,
    input: &[u8],
    out: &mut [u8],
) -> Result<(), DispatchError> {
    if !input.len().is_multiple_of(BLOCK_SIZE) {
        return Err(DispatchError::Crypto(
            "AES-ECB AFT: input length is not a multiple of the 16-byte block size",
        ));
    }
    let r = match direction {
        Direction::Encrypt => ecb_encrypt(cipher, input, out),
        Direction::Decrypt => ecb_decrypt(cipher, input, out),
    };
    r.map_err(|_| DispatchError::Crypto("oxicrypt_aes::ecb_* returned Err"))
}

fn run_cbc(
    cipher: &CbcKey,
    direction: Direction,
    t: &JsonValue,
    input: &[u8],
    out: &mut [u8],
) -> Result<(), DispatchError> {
    let iv = decode_iv16(t)?;
    let r = match direction {
        Direction::Encrypt => cbc_encrypt(cipher, &iv, input, out),
        Direction::Decrypt => cbc_decrypt(cipher, &iv, input, out),
    };
    r.map_err(|_| DispatchError::Crypto("oxicrypt_aes::cbc_* returned Err"))
}

fn run_ctr(
    cipher: &CtrKey,
    t: &JsonValue,
    input: &[u8],
    out: &mut [u8],
) -> Result<(), DispatchError> {
    if let Some(payload_len) = t.get("payloadLen").and_then(JsonValue::as_u64) {
        if !payload_len.is_multiple_of(8) {
            return Err(DispatchError::Unsupported(
                "AES-CTR AFT with non-byte-aligned `payloadLen`",
            ));
        }
        if payload_len / 8 != input.len() as u64 {
            return Err(DispatchError::Crypto(
                "AES-CTR AFT: `payloadLen` disagrees with the decoded input byte length",
            ));
        }
    }
    let icb = decode_iv16(t)?;
    ctr(cipher, &icb, input, out)
        .map_err(|_| DispatchError::Crypto("oxicrypt_aes::ctr returned Err"))
}

fn run_gcm_test(
    tc_id: i64,
    key_bytes: &[u8],
    key_len_bits: u64,
    direction: Direction,
    t: &JsonValue,
    meta: &GroupMeta,
) -> Result<JsonValue, DispatchError> {
    let tag_len = meta
        .gcm_tag
        .ok_or(DispatchError::Crypto("AES-GCM: missing gcm_tag in meta"))?;
    let aad = decode_aad(t)?;

    match direction {
        Direction::Encrypt => {
            // The module generates every GCM encryption IV (SP 800-38D
            // §8.2.2); it has no encryption under a supplied IV.
            if !meta.gcm_iv_internal {
                return Err(DispatchError::Unsupported(
                    "AES-GCM encrypt: only `ivGen: internal` is supported",
                ));
            }
            let pt = decode_hex_field(t, "pt")?;
            let (iv, ct_tag) = dispatch_gcm_encrypt(key_len_bits, key_bytes, &aad, &pt, tag_len)?;
            let (ct_part, tag_part) = ct_tag.split_at(ct_tag.len() - tag_len);
            Ok(JsonValue::Object(vec![
                ("tcId".to_string(), JsonValue::Number(tc_id)),
                ("iv".to_string(), JsonValue::String(hex::encode_upper(&iv))),
                (
                    "ct".to_string(),
                    JsonValue::String(hex::encode_upper(ct_part)),
                ),
                (
                    "tag".to_string(),
                    JsonValue::String(hex::encode_upper(tag_part)),
                ),
            ]))
        }
        Direction::Decrypt => {
            let iv = decode_iv_var(t)?;
            let ct = decode_hex_field(t, "ct")?;
            let tag = decode_hex_field(t, "tag")?;
            if tag.len() != tag_len {
                return Err(DispatchError::Crypto(
                    "AES-GCM: tag length doesn't match group tagLen",
                ));
            }
            match dispatch_gcm_decrypt(key_len_bits, key_bytes, &iv, &aad, &ct, &tag) {
                Ok(pt) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(true)),
                    ("pt".to_string(), JsonValue::String(hex::encode_upper(&pt))),
                ])),
                Err(DispatchError::Crypto("tag mismatch")) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(false)),
                ])),
                Err(e) => Err(e),
            }
        }
    }
}

/// Encrypts under an IV the module draws from a module-seeded DRBG and
/// returns the IV with `ct || tag`.
fn dispatch_gcm_encrypt(
    key_len_bits: u64,
    key_bytes: &[u8],
    aad: &[u8],
    pt: &[u8],
    tag_len: usize,
) -> Result<([u8; 12], Vec<u8>), DispatchError> {
    // gcm_encrypt always produces a 16-byte tag; we truncate if tagLen < 16.
    let mut ct = vec![0u8; pt.len()];
    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"")?;
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 128-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_encrypt(&c, &mut drbg, aad, pt, &mut ct)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 192-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_encrypt(&c, &mut drbg, aad, pt, &mut ct)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 256-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_encrypt(&c, &mut drbg, aad, pt, &mut ct)
        }
        _ => return Err(DispatchError::Crypto("AES-GCM: unsupported keyLen")),
    };
    let sealed =
        result.map_err(|_| DispatchError::Crypto("oxicrypt_aes::gcm_encrypt returned Err"))?;
    ct.extend_from_slice(&sealed.tag[..tag_len]);
    Ok((sealed.iv, ct))
}

fn dispatch_gcm_decrypt(
    key_len_bits: u64,
    key_bytes: &[u8],
    iv: &[u8],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, DispatchError> {
    // `gcm_decrypt` verifies a full 16-byte tag. The vendored slice holds
    // only 128-bit tags (module header), and a shorter tag zero-padded here
    // would fail verification.
    let mut tag16 = [0u8; 16];
    tag16[..tag.len()].copy_from_slice(tag);
    let mut pt = vec![0u8; ct.len()];
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 128-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_decrypt(&c, iv, aad, ct, &tag16, &mut pt)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 192-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_decrypt(&c, iv, aad, ct, &tag16, &mut pt)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-GCM: 256-bit key wrong length"))?;
            let mut c = GcmKey::new();
            c.set_key(&k)?;
            gcm_decrypt(&c, iv, aad, ct, &tag16, &mut pt)
        }
        _ => return Err(DispatchError::Crypto("AES-GCM: unsupported keyLen")),
    };
    match result {
        Ok(()) => Ok(pt),
        Err(ModeError::TagMismatch) => Err(DispatchError::Crypto("tag mismatch")),
        Err(_) => Err(DispatchError::Crypto(
            "oxicrypt_aes::gcm_decrypt returned Err",
        )),
    }
}

fn run_ccm_test(
    tc_id: i64,
    key_bytes: &[u8],
    key_len_bits: u64,
    direction: Direction,
    t: &JsonValue,
    meta: &GroupMeta,
) -> Result<JsonValue, DispatchError> {
    let nonce_len = meta
        .ccm_nonce
        .ok_or(DispatchError::Crypto("AES-CCM: missing ccm_nonce in meta"))?;
    let tag_len = meta
        .ccm_tag
        .ok_or(DispatchError::Crypto("AES-CCM: missing ccm_tag in meta"))?;
    let nonce = decode_iv_var(t)?;
    if nonce.len() != nonce_len {
        return Err(DispatchError::Crypto(
            "AES-CCM: decoded nonce length doesn't match group ivLen",
        ));
    }
    let aad = decode_aad(t)?;

    match direction {
        Direction::Encrypt => {
            let pt = decode_hex_field(t, "pt")?;
            let ct_with_tag =
                dispatch_ccm_encrypt(key_len_bits, key_bytes, &nonce, &aad, &pt, tag_len)?;
            Ok(JsonValue::Object(vec![
                ("tcId".to_string(), JsonValue::Number(tc_id)),
                (
                    "ct".to_string(),
                    JsonValue::String(hex::encode_upper(&ct_with_tag)),
                ),
            ]))
        }
        Direction::Decrypt => {
            // CCM ct field contains ciphertext || tag.
            let ct_with_tag = decode_hex_field(t, "ct")?;
            match dispatch_ccm_decrypt(key_len_bits, key_bytes, &nonce, &aad, &ct_with_tag, tag_len)
            {
                Ok(pt) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(true)),
                    ("pt".to_string(), JsonValue::String(hex::encode_upper(&pt))),
                ])),
                Err(DispatchError::Crypto("tag mismatch")) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(false)),
                ])),
                Err(e) => Err(e),
            }
        }
    }
}

fn dispatch_ccm_encrypt(
    key_len_bits: u64,
    key_bytes: &[u8],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    tlen: usize,
) -> Result<Vec<u8>, DispatchError> {
    let mut out = vec![0u8; pt.len() + tlen];
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = out.split_at_mut(pt.len());
            ccm_encrypt(&c, nonce, aad, pt, ct, tag)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = out.split_at_mut(pt.len());
            ccm_encrypt(&c, nonce, aad, pt, ct, tag)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = out.split_at_mut(pt.len());
            ccm_encrypt(&c, nonce, aad, pt, ct, tag)
        }
        _ => return Err(DispatchError::Crypto("AES-CCM: unsupported keyLen")),
    };
    result.map_err(|_| DispatchError::Crypto("oxicrypt_aes::ccm_encrypt returned Err"))?;
    Ok(out)
}

fn dispatch_ccm_decrypt(
    key_len_bits: u64,
    key_bytes: &[u8],
    nonce: &[u8],
    aad: &[u8],
    ct_with_tag: &[u8],
    tlen: usize,
) -> Result<Vec<u8>, DispatchError> {
    // SP 800-38C §6.2: a ciphertext shorter than its tag is INVALID.
    if ct_with_tag.len() < tlen {
        return Err(DispatchError::Crypto("tag mismatch"));
    }
    let pt_len = ct_with_tag.len() - tlen;
    let mut out = vec![0u8; pt_len];
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = ct_with_tag.split_at(pt_len);
            ccm_decrypt(&c, nonce, aad, ct, tag, &mut out)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = ct_with_tag.split_at(pt_len);
            ccm_decrypt(&c, nonce, aad, ct, tag, &mut out)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-CCM: key length"))?;
            let mut c = CcmKey::new();
            c.set_key(&k, tlen)?;
            let (ct, tag) = ct_with_tag.split_at(pt_len);
            ccm_decrypt(&c, nonce, aad, ct, tag, &mut out)
        }
        _ => return Err(DispatchError::Crypto("AES-CCM: unsupported keyLen")),
    };
    match result {
        Ok(()) => Ok(out),
        Err(ModeError::TagMismatch) => Err(DispatchError::Crypto("tag mismatch")),
        Err(_) => Err(DispatchError::Crypto(
            "oxicrypt_aes::ccm_decrypt returned Err",
        )),
    }
}

/// One AES-XTS test: a single data unit of `payloadLen` bits.
fn run_xts_test(
    tc_id: i64,
    key_bytes: &[u8],
    direction: Direction,
    t: &JsonValue,
    tweak: TweakMode,
) -> Result<JsonValue, DispatchError> {
    let payload_bits = t
        .get("payloadLen")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("payloadLen"))?;
    if payload_bits % 8 != 0 {
        return Err(DispatchError::Unsupported(
            "AES-XTS: non-byte-aligned payloadLen",
        ));
    }
    if let Some(unit) = t.get("dataUnitLen")
        && unit.as_u64() != Some(payload_bits)
    {
        return Err(DispatchError::Unsupported(
            "AES-XTS: dataUnitLen differs from payloadLen",
        ));
    }
    let (input_field, output_field) = match direction {
        Direction::Encrypt => ("pt", "ct"),
        Direction::Decrypt => ("ct", "pt"),
    };
    let input = decode_hex_field(t, input_field)?;
    if payload_bits / 8 != input.len() as u64 {
        return Err(DispatchError::Crypto(
            "AES-XTS: `payloadLen` disagrees with the decoded input byte length",
        ));
    }
    let data_unit = match tweak {
        TweakMode::Hex => u128::from_le_bytes(
            decode_hex_field(t, "tweakValue")?
                .as_slice()
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-XTS: `tweakValue` is not 16 bytes"))?,
        ),
        TweakMode::Number => u128::from(
            t.get("sequenceNumber")
                .and_then(JsonValue::as_u64)
                .ok_or(DispatchError::MissingField("sequenceNumber"))?,
        ),
    };
    let mut key = XtsKey::new();
    key.set_key(key_bytes, input.len())?;
    let mut out = vec![0u8; input.len()];
    match direction {
        Direction::Encrypt => xts_encrypt(&key, data_unit, &input, &mut out),
        Direction::Decrypt => xts_decrypt(&key, data_unit, &input, &mut out),
    }
    .map_err(|_| DispatchError::Crypto("oxicrypt_aes::xts_* returned Err"))?;
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        (
            output_field.to_string(),
            JsonValue::String(hex::encode_upper(&out)),
        ),
    ]))
}

fn run_kw_test(
    tc_id: i64,
    key_bytes: &[u8],
    key_len_bits: u64,
    direction: Direction,
    t: &JsonValue,
    with_padding: bool,
    kw_cipher: KwCipher,
) -> Result<JsonValue, DispatchError> {
    match direction {
        Direction::Encrypt => {
            let pt = decode_hex_field(t, "pt")?;
            let ct = dispatch_kw_wrap(key_len_bits, key_bytes, &pt, with_padding, kw_cipher)?;
            Ok(JsonValue::Object(vec![
                ("tcId".to_string(), JsonValue::Number(tc_id)),
                ("ct".to_string(), JsonValue::String(hex::encode_upper(&ct))),
            ]))
        }
        Direction::Decrypt => {
            let ct = decode_hex_field(t, "ct")?;
            match dispatch_kw_unwrap(key_len_bits, key_bytes, &ct, with_padding, kw_cipher) {
                Ok(pt) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(true)),
                    ("pt".to_string(), JsonValue::String(hex::encode_upper(&pt))),
                ])),
                Err(DispatchError::Crypto("tag mismatch")) => Ok(JsonValue::Object(vec![
                    ("tcId".to_string(), JsonValue::Number(tc_id)),
                    ("testPassed".to_string(), JsonValue::Bool(false)),
                ])),
                Err(e) => Err(e),
            }
        }
    }
}

/// Pick the right oxicrypt-aes wrap function for (mode, kw_cipher).
fn wrap_for(
    cipher: &KwKey,
    pt: &[u8],
    ct: &mut [u8],
    with_padding: bool,
    kw_cipher: KwCipher,
) -> Result<(), ModeError> {
    match (with_padding, kw_cipher) {
        (false, KwCipher::Forward) => kw_wrap(cipher, pt, ct),
        (false, KwCipher::Inverse) => kw_wrap_inverse(cipher, pt, ct),
        (true, KwCipher::Forward) => kwp_wrap(cipher, pt, ct).map(|_| ()),
        (true, KwCipher::Inverse) => kwp_wrap_inverse(cipher, pt, ct).map(|_| ()),
    }
}

/// Pick the right oxicrypt-aes unwrap function for (mode, kw_cipher).
/// Returns the recovered plaintext byte length for KWP (so callers
/// can truncate the buffer); for KW, the length always matches the
/// scratch length and the return is `pt.len()`.
fn unwrap_for(
    cipher: &KwKey,
    ct: &[u8],
    pt: &mut [u8],
    with_padding: bool,
    kw_cipher: KwCipher,
) -> Result<usize, ModeError> {
    match (with_padding, kw_cipher) {
        (false, KwCipher::Forward) => kw_unwrap(cipher, ct, pt).map(|()| pt.len()),
        (false, KwCipher::Inverse) => kw_unwrap_inverse(cipher, ct, pt).map(|()| pt.len()),
        (true, KwCipher::Forward) => kwp_unwrap(cipher, ct, pt),
        (true, KwCipher::Inverse) => kwp_unwrap_inverse(cipher, ct, pt),
    }
}

fn dispatch_kw_wrap(
    key_len_bits: u64,
    key_bytes: &[u8],
    pt: &[u8],
    with_padding: bool,
    kw_cipher: KwCipher,
) -> Result<Vec<u8>, DispatchError> {
    let ct_len = if with_padding {
        pt.len().div_ceil(8) * 8 + 8
    } else {
        pt.len() + 8
    };
    let mut ct = vec![0u8; ct_len];
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            wrap_for(&c, pt, &mut ct, with_padding, kw_cipher)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            wrap_for(&c, pt, &mut ct, with_padding, kw_cipher)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            wrap_for(&c, pt, &mut ct, with_padding, kw_cipher)
        }
        _ => return Err(DispatchError::Crypto("AES-KW: unsupported keyLen")),
    };
    result.map_err(|_| DispatchError::Crypto("oxicrypt_aes::kw_wrap returned Err"))?;
    Ok(ct)
}

fn dispatch_kw_unwrap(
    key_len_bits: u64,
    key_bytes: &[u8],
    ct: &[u8],
    with_padding: bool,
    kw_cipher: KwCipher,
) -> Result<Vec<u8>, DispatchError> {
    let pt_len = ct.len().saturating_sub(8);
    let mut pt = vec![0u8; pt_len];
    let result = match key_len_bits {
        128 => {
            let k: [u8; 16] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            unwrap_for(&c, ct, &mut pt, with_padding, kw_cipher)
        }
        192 => {
            let k: [u8; 24] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            unwrap_for(&c, ct, &mut pt, with_padding, kw_cipher)
        }
        256 => {
            let k: [u8; 32] = key_bytes
                .try_into()
                .map_err(|_| DispatchError::Crypto("AES-KW: key length"))?;
            let mut c = KwKey::new();
            c.set_key(&k)?;
            unwrap_for(&c, ct, &mut pt, with_padding, kw_cipher)
        }
        _ => return Err(DispatchError::Crypto("AES-KW: unsupported keyLen")),
    };
    match result {
        Ok(actual_len) => {
            pt.truncate(actual_len);
            Ok(pt)
        }
        Err(ModeError::TagMismatch) => Err(DispatchError::Crypto("tag mismatch")),
        Err(_) => Err(DispatchError::Crypto(
            "oxicrypt_aes::kw_unwrap returned Err",
        )),
    }
}

/// Number of outer iterations in an AES MCT test.
const MCT_OUTER: usize = 100;

/// Number of inner iterations per outer iteration.
const MCT_INNER: usize = 1000;

/// Handle a complete MCT group. Each group has exactly one test with
/// initial `key` and `pt` (encrypt) or `ct` (decrypt), plus `iv` for
/// CBC. The handler runs the MCT algorithm and emits a `resultsArray`
/// with `MCT_OUTER` entries.
fn handle_aes_mct_group(
    group: &JsonValue,
    mode: AesMode,
    direction: Direction,
    tg_id: i64,
    key_len_bits: u64,
) -> Result<JsonValue, DispatchError> {
    let tests = group
        .get("tests")
        .and_then(JsonValue::as_array)
        .ok_or(DispatchError::MissingField("tests"))?;
    if tests.is_empty() {
        return Err(DispatchError::MissingField("tests (empty)"));
    }
    let t = &tests[0];
    let test_case_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;

    let key_bytes = decode_hex_field(t, "key")?;
    let input_field = match direction {
        Direction::Encrypt => "pt",
        Direction::Decrypt => "ct",
    };
    let input_bytes = decode_hex_field(t, input_field)?;

    let results_array = match mode {
        AesMode::Ecb => mct_ecb(direction, key_len_bits, &key_bytes, &input_bytes)?,
        AesMode::Cbc => {
            let iv_bytes = decode_hex_field(t, "iv")?;
            mct_cbc(direction, key_len_bits, &key_bytes, &iv_bytes, &input_bytes)?
        }
        _ => unreachable!(),
    };

    let test_resp = JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(test_case_id)),
        ("resultsArray".to_string(), JsonValue::Array(results_array)),
    ]);

    Ok(JsonValue::Object(vec![
        ("tgId".to_string(), JsonValue::Number(tg_id)),
        ("tests".to_string(), JsonValue::Array(vec![test_resp])),
    ]))
}

/// AES-ECB MCT algorithm (ACVP-AES-ECB §6.2).
///
/// For encrypt:
///   Key[0] = initial key; Input[0] = initial pt
///   For i = 0..MCT_OUTER:
///     For j = 0..MCT_INNER:
///       Output[j] = AES_ECB(Key[i], Input[j])
///       Input[j+1] = Output[j]
///     resultsArray[i] = {key: Key[i], pt: Input[0], ct: Output[999]}
///     Key[i+1] = key_update(Key[i], Output[998], Output[999])
///     Input[0] = Output[999]
fn mct_ecb(
    direction: Direction,
    key_len_bits: u64,
    initial_key: &[u8],
    initial_input: &[u8],
) -> Result<Vec<JsonValue>, DispatchError> {
    let key_len = initial_key.len();
    let mut key = initial_key.to_vec();
    let mut input = initial_input.to_vec();
    let mut results = Vec::with_capacity(MCT_OUTER);

    for _i in 0..MCT_OUTER {
        let (input_label, output_label) = match direction {
            Direction::Encrypt => ("pt", "ct"),
            Direction::Decrypt => ("ct", "pt"),
        };
        let saved_input = input.clone();
        let mut prev_output = vec![0u8; BLOCK_SIZE];
        let mut output = vec![0u8; BLOCK_SIZE];

        for j in 0..MCT_INNER {
            if j > 0 {
                prev_output.copy_from_slice(&output);
            }
            ecb_one_block(direction, key_len_bits, &key, &input, &mut output)?;
            input.copy_from_slice(&output);
            if j == 0 {
                prev_output.copy_from_slice(&output);
            }
        }
        // After the loop, prev_output = Output[998] and output = Output[999].

        let mut entry = vec![
            (
                "key".to_string(),
                JsonValue::String(hex::encode_upper(&key)),
            ),
            (
                input_label.to_string(),
                JsonValue::String(hex::encode_upper(&saved_input)),
            ),
            (
                output_label.to_string(),
                JsonValue::String(hex::encode_upper(&output)),
            ),
        ];
        let _ = &mut entry;
        results.push(JsonValue::Object(entry));

        mct_key_update(&mut key, key_len, &prev_output, &output);
        input.copy_from_slice(&output);
    }

    Ok(results)
}

/// AES-CBC MCT algorithm (ACVP-AES-CBC §6.2).
///
/// For encrypt:
///   Key[0] = initial key; IV[0] = initial iv; PT[0] = initial pt
///   For i = 0..MCT_OUTER:
///     For j = 0..MCT_INNER:
///       if j == 0: CT[0] = AES_CBC_Encrypt(Key[i], IV[i], PT[0])
///       else:      CT[j] = AES_CBC_Encrypt(Key[i], CT[j-1], PT[j])
///       if j == 0: PT[1] = IV[i]
///       else:      PT[j+1] = CT[j-1]
///     resultsArray[i] = {key, iv, pt, ct}
///     Key[i+1] = key_update(Key[i], CT[998], CT[999])
///     IV[i+1] = CT[999]
///     PT[0] = CT[998]
fn mct_cbc(
    direction: Direction,
    key_len_bits: u64,
    initial_key: &[u8],
    initial_iv: &[u8],
    initial_input: &[u8],
) -> Result<Vec<JsonValue>, DispatchError> {
    let key_len = initial_key.len();
    let mut key = initial_key.to_vec();
    let mut iv = initial_iv.to_vec();
    let mut input = initial_input.to_vec();
    let mut results = Vec::with_capacity(MCT_OUTER);

    for _i in 0..MCT_OUTER {
        let (input_label, output_label) = match direction {
            Direction::Encrypt => ("pt", "ct"),
            Direction::Decrypt => ("ct", "pt"),
        };
        let saved_key = key.clone();
        let saved_iv = iv.clone();
        let saved_input = input.clone();

        let mut prev_output = vec![0u8; BLOCK_SIZE];
        let mut output = vec![0u8; BLOCK_SIZE];
        let mut cur_iv = iv.clone();

        for j in 0..MCT_INNER {
            if j > 0 {
                prev_output.copy_from_slice(&output);
            }
            // Save the current input before it's overwritten —
            // decrypt needs it for the next IV (IV[j+1] = CT[j]).
            let saved_input = input.clone();
            cbc_one_block(direction, key_len_bits, &key, &cur_iv, &input, &mut output)?;

            match direction {
                Direction::Encrypt => {
                    // IV for next = CT[j] (current output).
                    cur_iv.copy_from_slice(&output);
                    // Next PT = previous CT (or IV for j=0).
                    if j == 0 {
                        input.copy_from_slice(&iv);
                        prev_output.copy_from_slice(&output);
                    } else {
                        input.copy_from_slice(&prev_output);
                    }
                }
                Direction::Decrypt => {
                    // IV for next = CT[j] (current input, saved above).
                    cur_iv.copy_from_slice(&saved_input);
                    // Next CT = previous PT (or IV for j=0).
                    if j == 0 {
                        prev_output.copy_from_slice(&output);
                        input.copy_from_slice(&iv);
                    } else {
                        input.copy_from_slice(&prev_output);
                    }
                }
            }
        }
        // After loop: prev_output = Output[998], output = Output[999]

        results.push(JsonValue::Object(vec![
            (
                "key".to_string(),
                JsonValue::String(hex::encode_upper(&saved_key)),
            ),
            (
                "iv".to_string(),
                JsonValue::String(hex::encode_upper(&saved_iv)),
            ),
            (
                input_label.to_string(),
                JsonValue::String(hex::encode_upper(&saved_input)),
            ),
            (
                output_label.to_string(),
                JsonValue::String(hex::encode_upper(&output)),
            ),
        ]));

        mct_key_update(&mut key, key_len, &prev_output, &output);
        iv.copy_from_slice(&output);
        input.copy_from_slice(&prev_output);
    }

    Ok(results)
}

/// Single-block ECB operation used by the MCT inner loop.
fn ecb_one_block(
    direction: Direction,
    key_len_bits: u64,
    key: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), DispatchError> {
    let r = match key_len_bits {
        128 => {
            let k: [u8; 16] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT ECB: key length"))?;
            let mut c = EcbKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => ecb_encrypt(&c, input, output),
                Direction::Decrypt => ecb_decrypt(&c, input, output),
            }
        }
        192 => {
            let k: [u8; 24] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT ECB: key length"))?;
            let mut c = EcbKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => ecb_encrypt(&c, input, output),
                Direction::Decrypt => ecb_decrypt(&c, input, output),
            }
        }
        256 => {
            let k: [u8; 32] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT ECB: key length"))?;
            let mut c = EcbKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => ecb_encrypt(&c, input, output),
                Direction::Decrypt => ecb_decrypt(&c, input, output),
            }
        }
        _ => return Err(DispatchError::Crypto("MCT: unsupported keyLen")),
    };
    r.map_err(|_| DispatchError::Crypto("MCT ECB: encrypt/decrypt failed"))
}

/// Single-block CBC operation used by the MCT inner loop.
fn cbc_one_block(
    direction: Direction,
    key_len_bits: u64,
    key: &[u8],
    iv: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), DispatchError> {
    let iv16: [u8; 16] = iv
        .try_into()
        .map_err(|_| DispatchError::Crypto("MCT CBC: IV not 16 bytes"))?;
    let r = match key_len_bits {
        128 => {
            let k: [u8; 16] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT CBC: key length"))?;
            let mut c = CbcKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => cbc_encrypt(&c, &iv16, input, output),
                Direction::Decrypt => cbc_decrypt(&c, &iv16, input, output),
            }
        }
        192 => {
            let k: [u8; 24] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT CBC: key length"))?;
            let mut c = CbcKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => cbc_encrypt(&c, &iv16, input, output),
                Direction::Decrypt => cbc_decrypt(&c, &iv16, input, output),
            }
        }
        256 => {
            let k: [u8; 32] = key
                .try_into()
                .map_err(|_| DispatchError::Crypto("MCT CBC: key length"))?;
            let mut c = CbcKey::new();
            c.set_key(&k)?;
            match direction {
                Direction::Encrypt => cbc_encrypt(&c, &iv16, input, output),
                Direction::Decrypt => cbc_decrypt(&c, &iv16, input, output),
            }
        }
        _ => return Err(DispatchError::Crypto("MCT: unsupported keyLen")),
    };
    r.map_err(|_| DispatchError::Crypto("MCT CBC: encrypt/decrypt failed"))
}

/// MCT key schedule update.
///
/// - 128-bit: Key[i+1] = Key[i] XOR Output[999]
/// - 192-bit: Key[i+1] = Key[i] XOR (last 8 bytes of Output[998] || Output[999])
/// - 256-bit: Key[i+1] = Key[i] XOR (Output[998] || Output[999])
fn mct_key_update(key: &mut [u8], key_len: usize, prev_output: &[u8], last_output: &[u8]) {
    match key_len {
        16 => {
            for (k, o) in key.iter_mut().zip(last_output.iter()) {
                *k ^= o;
            }
        }
        24 => {
            let tail8 = &prev_output[BLOCK_SIZE - 8..];
            for (k, o) in key[..8].iter_mut().zip(tail8.iter()) {
                *k ^= o;
            }
            for (k, o) in key[8..].iter_mut().zip(last_output.iter()) {
                *k ^= o;
            }
        }
        32 => {
            for (k, o) in key[..16].iter_mut().zip(prev_output.iter()) {
                *k ^= o;
            }
            for (k, o) in key[16..].iter_mut().zip(last_output.iter()) {
                *k ^= o;
            }
        }
        _ => {}
    }
}

/// Decode a variable-length IV/nonce from the `iv` field.
fn decode_iv_var(t: &JsonValue) -> Result<Vec<u8>, DispatchError> {
    let iv_hex = t
        .get("iv")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("iv"))?;
    Ok(hex::decode(iv_hex)?)
}

/// Decode the AAD field, treating missing as empty.
fn decode_aad(t: &JsonValue) -> Result<Vec<u8>, DispatchError> {
    match t.get("aad").and_then(JsonValue::as_str) {
        Some(s) if !s.is_empty() => Ok(hex::decode(s)?),
        _ => Ok(Vec::new()),
    }
}

/// Decode any hex field by name.
fn decode_hex_field(t: &JsonValue, name: &'static str) -> Result<Vec<u8>, DispatchError> {
    let h = t
        .get(name)
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField(name))?;
    Ok(hex::decode(h)?)
}

fn decode_iv16(t: &JsonValue) -> Result<[u8; 16], DispatchError> {
    let iv_hex = t
        .get("iv")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("iv"))?;
    let iv_bytes = hex::decode(iv_hex)?;
    iv_bytes
        .as_slice()
        .try_into()
        .map_err(|_| DispatchError::Crypto("AES AFT: `iv` is not exactly 16 bytes"))
}
