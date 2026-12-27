//! Tests of ACVP handlers against the prompt shapes ACVTS sends. The
//! `// ── … ──` banners map the file: ctrDRBG no-df additional input,
//! KDA-HKDF VAL groups, ECDSA without field `d` and its sigVer and keyVer
//! verdicts, KAS-ECC-SSC AFT and VAL groups, KMAC XOF dispatch, SP 800-108
//! generative AFT, SLH-DSA keyGen seed fields, and LMS verification only.
//!
//! The ctrDRBG tests check dispatch only: neither compares
//! `returnedBits` to an expected value, so the padding of the additional
//! input is not observed here.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use acvp_harness::{dispatch, ensure_initialized, hex, json, json::JsonValue};

fn parse(text: &str) -> JsonValue {
    json::parse(text).unwrap_or_else(|e| panic!("parse: {e}"))
}

fn dispatch_ok(prompt: &JsonValue) -> JsonValue {
    let registry = dispatch::with_default_handlers();
    dispatch::process(prompt, &registry).unwrap_or_else(|e| panic!("dispatch: {e}"))
}

fn first_test(group: &JsonValue) -> &JsonValue {
    &group.get("tests").and_then(JsonValue::as_array).unwrap()[0]
}

// ── ctrDRBG: non-seedlen additional_input on no-df non-PR generate ──

/// SP 800-90A §10.2.1.5.1 step 2.2 pads an `additional_input` shorter than
/// seedlen with zero bits, and Table 3 caps it at seedlen when no derivation
/// function is used. ACVP supplies arbitrary `additionalInputLen`; the
/// handler pads short inputs with zeros and truncates long inputs before
/// calling `oxicrypt_drbg`'s `generate_no_df`.
#[test]
fn ctrdrbg_no_df_non_pr_short_additional_input_dispatches() {
    ensure_initialized().unwrap();

    // AES-128 → seed_len 32; entropy & perso each at seed_len; addl 1 byte.
    let prompt = parse(
        r#"{
            "algorithm": "ctrDRBG",
            "revision":  "1.0",
            "testGroups": [{
                "tgId": 1,
                "testType": "AFT",
                "mode": "AES-128",
                "derFunc": false,
                "predResistance": false,
                "reSeed": false,
                "entropyInputLen": 256,
                "nonceLen": 0,
                "persoStringLen": 256,
                "additionalInputLen": 8,
                "returnedBitsLen": 256,
                "tests": [{
                    "tcId": 1,
                    "entropyInput": "C8BF102440B9FCE44C7B6314AED835D13D6BB5ABAF17358727F4FC6EBC1F6C24",
                    "nonce": "",
                    "persoString": "7602B34371D7D3F1C03ED9FE8235D5730EDFC8755EE92E88887EEF05749329FA",
                    "otherInput": [
                        {"intendedUse": "generate", "additionalInput": "21", "entropyInput": ""}
                    ]
                }]
            }]
        }"#,
    );

    let response = dispatch_ok(&prompt);
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(groups.len(), 1);
    let returned = first_test(&groups[0])
        .get("returnedBits")
        .and_then(JsonValue::as_str)
        .unwrap();
    // 256 bits = 64 hex chars
    assert_eq!(returned.len(), 64);
}

/// Same arm, additional_input *longer* than seed_len, which SP 800-90A
/// Table 3 does not admit without a derivation function; the handler
/// truncates it to seedlen. This test asserts only
/// that the group dispatches; it does not read `returnedBits`, so the
/// truncation itself is not observed.
#[test]
fn ctrdrbg_no_df_non_pr_long_additional_input_dispatches() {
    ensure_initialized().unwrap();

    // AES-128 again, addl = 64 bytes (twice seed_len).
    let addl = "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\
                AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899";
    let prompt_text = format!(
        r#"{{
            "algorithm": "ctrDRBG",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "mode": "AES-128",
                "derFunc": false,
                "predResistance": false,
                "reSeed": false,
                "entropyInputLen": 256,
                "nonceLen": 0,
                "persoStringLen": 256,
                "additionalInputLen": 512,
                "returnedBitsLen": 256,
                "tests": [{{
                    "tcId": 1,
                    "entropyInput": "C8BF102440B9FCE44C7B6314AED835D13D6BB5ABAF17358727F4FC6EBC1F6C24",
                    "nonce": "",
                    "persoString": "7602B34371D7D3F1C03ED9FE8235D5730EDFC8755EE92E88887EEF05749329FA",
                    "otherInput": [
                        {{"intendedUse": "generate", "additionalInput": "{addl}", "entropyInput": ""}}
                    ]
                }}]
            }}]
        }}"#
    );
    let prompt = parse(&prompt_text);
    let response = dispatch_ok(&prompt);
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(groups.len(), 1);
}

// ── KDA-HKDF VAL ────────────────────────────────────────────────────

use oxicrypt_kdf::HkdfSha256;

/// Compute the expected OKM that the handler should produce for the
/// fixed test fixture below — the same encoding the AFT path emits as
/// `dkm`. Used to plant a correct candidate `dkm` for VAL=true cases
/// and to derive a corrupted candidate for VAL=false cases.
fn expected_okm() -> Vec<u8> {
    // Matches the test fixture: salt = AB CD EF 01, z = 11 22 33 ... 88.
    let salt = [0xAB, 0xCD, 0xEF, 0x01];
    let z = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    // fixedInfo = partyU.partyId || partyV.partyId || u32_be(l_bits)
    // partyU.partyId = "AAAA" (hex) = 0xAA 0xAA, partyV = "BBBB" = 0xBB 0xBB
    let mut fixed_info = vec![0xAA, 0xAA, 0xBB, 0xBB];
    fixed_info.extend_from_slice(&256u32.to_be_bytes());
    let mut okm = vec![0u8; 32];
    HkdfSha256::derive(Some(&salt), &z, &fixed_info, &mut okm).unwrap();
    okm
}

fn kda_hkdf_val_prompt(candidate_dkm_hex: &str) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "KDA",
            "mode":      "HKDF",
            "revision":  "Sp800-56Cr2",
            "testGroups": [{{
                "tgId": 1,
                "testType": "VAL",
                "kdfConfiguration": {{
                    "kdfType":           "hkdf",
                    "fixedInfoEncoding": "concatenation",
                    "fixedInfoPattern":  "uPartyInfo||vPartyInfo||l",
                    "hmacAlg":           "SHA2-256",
                    "l":                 256
                }},
                "usesHybridSharedSecret": false,
                "tests": [{{
                    "tcId": 1,
                    "kdfParameter": {{
                        "kdfType": "hkdf",
                        "salt":    "ABCDEF01",
                        "z":       "1122334455667788",
                        "l":       256
                    }},
                    "fixedInfoPartyU": {{ "partyId": "AAAA" }},
                    "fixedInfoPartyV": {{ "partyId": "BBBB" }},
                    "dkm":             "{candidate_dkm_hex}"
                }}]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

fn hex_upper(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

#[test]
fn kda_hkdf_val_correct_candidate_passes() {
    ensure_initialized().unwrap();
    let okm_hex = hex_upper(&expected_okm());
    let response = dispatch_ok(&kda_hkdf_val_prompt(&okm_hex));
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let test = first_test(&groups[0]);
    assert!(test.get("dkm").is_none(), "VAL response must not echo dkm");
    assert_eq!(
        test.get("testPassed").and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[test]
fn kda_hkdf_val_corrupted_candidate_fails() {
    ensure_initialized().unwrap();
    let mut okm = expected_okm();
    okm[0] ^= 0xFF;
    let response = dispatch_ok(&kda_hkdf_val_prompt(&hex_upper(&okm)));
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let test = first_test(&groups[0]);
    assert_eq!(
        test.get("testPassed").and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn kda_hkdf_val_length_mismatched_candidate_does_not_panic() {
    // Truncate the candidate: 31 bytes instead of 32. Handler must
    // return testPassed=false cleanly, not panic.
    ensure_initialized().unwrap();
    let mut okm = expected_okm();
    okm.pop();
    let response = dispatch_ok(&kda_hkdf_val_prompt(&hex_upper(&okm)));
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let test = first_test(&groups[0]);
    assert_eq!(
        test.get("testPassed").and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn kda_hkdf_aft_response_shape_unchanged() {
    // Same fixture but testType=AFT — must emit dkm hex, not testPassed.
    ensure_initialized().unwrap();
    let prompt = parse(
        r#"{
            "algorithm": "KDA",
            "mode":      "HKDF",
            "revision":  "Sp800-56Cr2",
            "testGroups": [{
                "tgId": 1,
                "testType": "AFT",
                "kdfConfiguration": {
                    "kdfType":           "hkdf",
                    "fixedInfoEncoding": "concatenation",
                    "fixedInfoPattern":  "uPartyInfo||vPartyInfo||l",
                    "hmacAlg":           "SHA2-256",
                    "l":                 256
                },
                "usesHybridSharedSecret": false,
                "tests": [{
                    "tcId": 1,
                    "kdfParameter": {
                        "kdfType": "hkdf",
                        "salt":    "ABCDEF01",
                        "z":       "1122334455667788",
                        "l":       256
                    },
                    "fixedInfoPartyU": { "partyId": "AAAA" },
                    "fixedInfoPartyV": { "partyId": "BBBB" }
                }]
            }]
        }"#,
    );
    let response = dispatch_ok(&prompt);
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let test = first_test(&groups[0]);
    assert!(
        test.get("testPassed").is_none(),
        "AFT response must not include testPassed"
    );
    let dkm = test.get("dkm").and_then(JsonValue::as_str).unwrap();
    assert_eq!(dkm, hex_upper(&expected_okm()));
}

// ── ECDSA sigGen + keyGen "missing field d" ─────────────────────────

fn ecdsa_siggen_prompt(curve: &str, hash: &str) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "ECDSA",
            "mode":      "sigGen",
            "revision":  "FIPS186-5",
            "testGroups": [{{
                "tgId": 1,
                "testType":      "AFT",
                "componentTest": false,
                "curve":         "{curve}",
                "hashAlg":       "{hash}",
                "tests": [
                    {{ "tcId": 1, "message": "DEADBEEFCAFE0001" }},
                    {{ "tcId": 2, "message": "DEADBEEFCAFE0002" }}
                ]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

fn ecdsa_keygen_prompt(curve: &str) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "ECDSA",
            "mode":      "keyGen",
            "revision":  "FIPS186-5",
            "testGroups": [{{
                "tgId": 1,
                "testType":             "AFT",
                "curve":                "{curve}",
                "secretGenerationMode": "testing candidates",
                "tests": [
                    {{ "tcId": 1 }},
                    {{ "tcId": 2 }},
                    {{ "tcId": 3 }}
                ]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

#[test]
fn ecdsa_siggen_p256_dispatches_without_d_or_k() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&ecdsa_siggen_prompt("P-256", "SHA2-256"));
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(groups.len(), 1);
    let g = &groups[0];

    // Public key reported at group level (not per-test).
    let qx = g.get("qx").and_then(JsonValue::as_str).unwrap();
    let qy = g.get("qy").and_then(JsonValue::as_str).unwrap();
    assert_eq!(qx.len(), 64); // P-256 X coord = 32 bytes = 64 hex chars
    assert_eq!(qy.len(), 64);

    let tests = g.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(tests.len(), 2);
    for t in tests {
        let r = t.get("r").and_then(JsonValue::as_str).unwrap();
        let s = t.get("s").and_then(JsonValue::as_str).unwrap();
        assert_eq!(r.len(), 64);
        assert_eq!(s.len(), 64);
        assert!(t.get("qx").is_none(), "sigGen must not echo qx per-test");
    }
}

#[test]
fn ecdsa_siggen_p384_dispatches_without_d_or_k() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&ecdsa_siggen_prompt("P-384", "SHA2-384"));
    let g = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let qx = g.get("qx").and_then(JsonValue::as_str).unwrap();
    let qy = g.get("qy").and_then(JsonValue::as_str).unwrap();
    assert_eq!(qx.len(), 96); // P-384 X coord = 48 bytes = 96 hex chars
    assert_eq!(qy.len(), 96);
}

#[test]
fn ecdsa_siggen_p256_signature_self_verifies() {
    ensure_initialized().unwrap();
    let prompt = ecdsa_siggen_prompt("P-256", "SHA2-256");
    let response = dispatch_ok(&prompt);
    let g = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];

    let qx = hex::decode(g.get("qx").and_then(JsonValue::as_str).unwrap()).unwrap();
    let qy = hex::decode(g.get("qy").and_then(JsonValue::as_str).unwrap()).unwrap();
    let mut pk = [0u8; 65];
    pk[0] = 0x04;
    pk[1..33].copy_from_slice(&qx);
    pk[33..65].copy_from_slice(&qy);

    let prompt_groups = prompt
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let prompt_tests = prompt_groups[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    let response_tests = g.get("tests").and_then(JsonValue::as_array).unwrap();

    for (pt, rt) in prompt_tests.iter().zip(response_tests.iter()) {
        let msg = hex::decode(pt.get("message").and_then(JsonValue::as_str).unwrap()).unwrap();
        let r = hex::decode(rt.get("r").and_then(JsonValue::as_str).unwrap()).unwrap();
        let s = hex::decode(rt.get("s").and_then(JsonValue::as_str).unwrap()).unwrap();
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r);
        sig[32..].copy_from_slice(&s);
        assert_eq!(
            oxicrypt_ecdsa::p256_ecdsa::verify(&pk, &msg, &sig),
            Ok(()),
            "sigGen-produced signature must verify against the reported public key"
        );
    }
}

/// A sigVer prompt gets `testPassed: true` for a valid signature, and
/// `false` for one that does not verify, one whose `r` or `s` is out of
/// range, one under an invalid public key and one with a field of the wrong
/// length. The key and signature are those of a sigGen response.
#[test]
fn ecdsa_sigver_answers_each_case_on_both_curves() {
    ensure_initialized().unwrap();
    let field = |object: &JsonValue, name: &str| {
        let value = object.get(name).and_then(JsonValue::as_str).unwrap();
        value.to_owned()
    };
    for (curve, hash, order) in [
        (
            "P-256",
            "SHA2-256",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
        ),
        (
            "P-384",
            "SHA2-384",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
             C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
        ),
    ] {
        let signed = dispatch_ok(&ecdsa_siggen_prompt(curve, hash));
        let group = &signed
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap()[0];
        let (qx, qy) = (field(group, "qx"), field(group, "qy"));
        let (r, s) = (field(first_test(group), "r"), field(first_test(group), "s"));
        let mut other_y = hex::decode(&qy).unwrap();
        *other_y.last_mut().unwrap() ^= 1;
        let other_y = hex::encode_upper(&other_y);
        let zero = "0".repeat(order.len());

        // The first byte of a field left out makes its length wrong.
        let short = |field: &str| field[2..].to_owned();
        let (short_x, short_y) = (short(&qx), short(&qy));
        let (short_r, short_s) = (short(&r), short(&s));
        let (message, other) = ("DEADBEEFCAFE0001", "DEADBEEFCAFE0002");
        assert_sigver_verdicts(
            curve,
            hash,
            &[
                ("valid", [message, &qx, &qy, &r, &s], true),
                ("another message", [other, &qx, &qy, &r, &s], false),
                ("r = n", [message, &qx, &qy, order, &s], false),
                ("s = 0", [message, &qx, &qy, &r, &zero], false),
                ("off-curve key", [message, &qx, &other_y, &r, &s], false),
                ("short qx", [message, &short_x, &qy, &r, &s], false),
                ("short qy", [message, &qx, &short_y, &r, &s], false),
                ("short r", [message, &qx, &qy, &short_r, &s], false),
                ("short s", [message, &qx, &qy, &r, &short_s], false),
            ],
        );
    }
}

/// A sigVer case: its name, its `message`, `qx`, `qy`, `r` and `s`, and the
/// `testPassed` it is due.
type SigVerCase<'a> = (&'a str, [&'a str; 5], bool);

/// Sends `cases` as one sigVer group and checks the verdict of each.
fn assert_sigver_verdicts(curve: &str, hash: &str, cases: &[SigVerCase<'_>]) {
    let tests: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(id, (_, [message, qx, qy, r, s], _))| {
            format!(
                r#"{{"tcId": {id}, "message": "{message}", "qx": "{qx}", "qy": "{qy}",
                     "r": "{r}", "s": "{s}"}}"#
            )
        })
        .collect();
    let response = dispatch_ok(&parse(&format!(
        r#"{{"algorithm": "ECDSA", "mode": "sigVer", "revision": "FIPS186-5",
             "testGroups": [{{"tgId": 1, "testType": "AFT", "curve": "{curve}",
                              "hashAlg": "{hash}", "tests": [{}]}}]}}"#,
        tests.join(",")
    )));
    let group = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let answered = group.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(answered.len(), cases.len());
    for (test, (name, _, due)) in answered.iter().zip(cases) {
        let verdict = test.get("testPassed").and_then(JsonValue::as_bool);
        assert_eq!(verdict, Some(*due), "{curve}: {name}");
    }
}

/// `r + n` in place of `r`, or `s + n` in place of `s`, is a second encoding
/// of the same signature modulo `n`, and is out of range. Both fit the field
/// only for a small `r` and `s`, so each key is made for its signature: with
/// `s = 1` and `R` the point whose x-coordinate is `r`, `Q = r⁻¹·(R − e·G)`.
#[test]
fn ecdsa_sigver_refuses_a_second_encoding() {
    ensure_initialized().unwrap();
    // The hash, r, qx, qy, r + n and s + n of each curve.
    for (curve, hash, r, qx, qy, r_plus_n, s_plus_n) in [
        (
            "P-256",
            "SHA2-256",
            5,
            "D175C55ECD67BB921EA918BAC73B59A4183E19861850BCF562A0F0A49A10D89A",
            "FE16F0DF541E00169F18A39B68BFA5771AE115DAEC51C3C270A086E6E30175D4",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632556",
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632552",
        ),
        (
            "P-384",
            "SHA2-384",
            2,
            "54D6C673363E3A2133C1AF6CB3BD04366C0C745BD8A4713C\
             17752E8C922CCE534E12EBFF757A01FEDE8E975D0E2E48EF",
            "A959E34ECF273D820B6F41178C0F56A7EF8703CB05F26368\
             1B1335936B57203B0C700650905545D8F55FC2574FEE60A9",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
             C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52975",
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
             C7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52974",
        ),
    ] {
        let message = "DEADBEEFCAFE0001";
        let width = qx.len();
        let (r, s) = (format!("{r:0width$X}"), format!("{:0width$X}", 1));
        assert_sigver_verdicts(
            curve,
            hash,
            &[
                ("valid", [message, qx, qy, &r, &s], true),
                ("r + n", [message, qx, qy, r_plus_n, &s], false),
                ("s + n", [message, qx, qy, &r, s_plus_n], false),
            ],
        );
    }
}

/// Sends `cases`, each a name, `qx`, `qy` and the `testPassed` it is due, as
/// one keyVer group and checks the verdict of each.
fn assert_keyver_verdicts(curve: &str, cases: &[(&str, &str, &str, bool)]) {
    let tests: Vec<String> = cases
        .iter()
        .enumerate()
        .map(|(id, (_, qx, qy, _))| format!(r#"{{"tcId": {id}, "qx": "{qx}", "qy": "{qy}"}}"#))
        .collect();
    let response = dispatch_ok(&parse(&format!(
        r#"{{"algorithm": "ECDSA", "mode": "keyVer", "revision": "FIPS186-5",
             "testGroups": [{{"tgId": 1, "testType": "AFT", "curve": "{curve}",
                              "tests": [{}]}}]}}"#,
        tests.join(",")
    )));
    let group = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let answered = group.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(answered.len(), cases.len());
    for (id, (test, (name, _, _, due))) in answered.iter().zip(cases).enumerate() {
        let tc_id = test.get("tcId").and_then(JsonValue::as_i64);
        assert_eq!(tc_id, i64::try_from(id).ok(), "{curve}: {name}");
        let verdict = test.get("testPassed").and_then(JsonValue::as_bool);
        assert_eq!(verdict, Some(*due), "{curve}: {name}");
    }
}

/// Points of one curve in hexadecimal, each computed outside the module.
struct KeyVerPoints {
    curve: &'static str,
    /// The coordinates of `d·G` whose x starts with a zero byte: `d` is 379
    /// on P-256 and 197 on P-384.
    short_x: [&'static str; 2],
    /// The coordinates of `d·G` whose y starts with a zero byte: `d` is 43
    /// on P-256 and 176 on P-384.
    short_y: [&'static str; 2],
    /// The point with the smallest positive x on the curve, and that x plus
    /// `p`, which fits the field's length.
    small_x: [&'static str; 2],
    x_plus_p: &'static str,
}

/// A keyVer prompt gets `testPassed: true` for a point of the curve, its
/// coordinates of full length or without their leading zero byte, and
/// `false` for one off the curve, one with a coordinate not below `p` and
/// one with a coordinate too long. The byte that makes a coordinate too long
/// is the one a decoder that let it run into the byte before would find
/// there.
#[test]
fn ecdsa_keyver_answers_each_case_on_both_curves() {
    ensure_initialized().unwrap();
    let curves = [
        KeyVerPoints {
            curve: "P-256",
            short_x: [
                "005543894AF3D00ED7D740ABDBD75C96B06877B787DB5F70EEA78B90A8D7C00A",
                "BB4C85A3D8EA29EFAAFA24406912DD84D5B14DC32BF656EF6C6BD58A5D943F92",
            ],
            short_y: [
                "986AE2506F1FF104D04230861D8F4B498F4BC4C6D009B30F7544DC129B82D28D",
                "003CCCC0A6460E0AE328A4D97D3C7B61D86FC6289C189F2525110C441BB07E97",
            ],
            small_x: [
                "0000000000000000000000000000000000000000000000000000000000000005",
                "459243B9AA581806FE913BCE99817ADE11CA503C64D9A3C533415C083248FBCC",
            ],
            x_plus_p: "FFFFFFFF00000001000000000000000000000001000000000000000000000004",
        },
        KeyVerPoints {
            curve: "P-384",
            short_x: [
                "004D104B26EE5671F72C10C986841D3E65D285E2516161B7\
                 BAA341B12631B9E32B6F0D5896D8431C51D5D93A37CBC90E",
                "F11A1E3F8B7B90538EE42CC00EE934A6E2EE25541607D8FB\
                 65C7A8B11E2F886853886EEF3865EC933200B9F25599F29F",
            ],
            short_y: [
                "D03AA748F5F48EB3E0C54B683F25D2E2D7D7E3201282A95B\
                 57A59FFB8F94CF4C43B1107CA944B9211C351112DE16ED18",
                "000A08C602DC5E0031DAD088C19305F6B252A2BC3F245F7A\
                 5B80B484C7B99F6981C32374C714A7683255F5331F66BB06",
            ],
            small_x: [
                "000000000000000000000000000000000000000000000000\
                 000000000000000000000000000000000000000000000002",
                "8CDEADBBD04911A3C1931E26DF3FA6439DCA9C7EB286FBD4\
                 6FC319F0E2BB780232BAF57825FC0C1912ADA2FEFE84024C",
            ],
            x_plus_p: "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\
                       FFFFFFFFFFFFFFFEFFFFFFFF000000000000000100000001",
        },
    ];
    for points in &curves {
        let [x, y] = points.short_x;
        let [other_x, other_y] = points.short_y;
        let [small_x, its_y] = points.small_x;
        let mut off_curve = hex::decode(y).unwrap();
        *off_curve.last_mut().unwrap() ^= 1;
        let off_curve = hex::encode_upper(&off_curve);
        let long_x = format!("04{x}");
        let long_y = format!("{}{y}", &x[x.len() - 2..]);
        assert_keyver_verdicts(
            points.curve,
            &[
                ("valid", x, y, true),
                ("x without its zero byte", &x[2..], y, true),
                ("y without its zero byte", other_x, &other_y[2..], true),
                ("off the curve", x, &off_curve, false),
                ("off the curve and short", &x[2..], &off_curve, false),
                ("smallest x", small_x, its_y, true),
                ("x + p", points.x_plus_p, its_y, false),
                ("long x", &long_x, y, false),
                ("long y", x, &long_y, false),
                ("coordinates exchanged", y, x, false),
                ("both zero", "00", "00", false),
            ],
        );
    }
}

// ── KAS-ECC-SSC AFT and VAL groups ──────────────────────────────────

/// Every byte of the IUT's private key in a VAL group.
const IUT_PRIVATE: u8 = 1;
/// Every byte of the server's private key.
const SERVER_PRIVATE: u8 = 2;

/// The key agreement of those two private keys on one curve, computed
/// outside the module: the server's public coordinates and the shared
/// secret, in hexadecimal.
struct KasEcc {
    curve: &'static str,
    server_public: [&'static str; 2],
    z: &'static str,
}

fn kas_ecc_curves() -> [KasEcc; 2] {
    [
        KasEcc {
            curve: "P-256",
            server_public: [
                "550F471003F3DF97C3DF506AC797F6721FB1A1FB7B8F6F83D224498A65C88E24",
                "136093D7012E509A73715CBD0B00A3CC0FF4B5C01B3FFA196AB1FB327036B8E6",
            ],
            z: "EB459A6B30D70EB4C0DDCD34EA96ED59E8F8D1843C22DD895AB603AA13D9A81D",
        },
        KasEcc {
            curve: "P-384",
            server_public: [
                "316140C268C8841CDDD1DCBB51A11D516D285CDDA6979F1D\
                 B9230B9A9436F07EA3BACB8F4200E382634338484D19CDF4",
                "94A1A457DF42B3E7E22A255300495305B5D6F0208F2AADA1\
                 741AF1A9BAAA73C39DB971EF06D180D9524E1A2A4D33DFA0",
            ],
            z: "49CA5424673F106FC1968DA5DEB509BB51AF15F9A4FFDA8F\
                0A41DD2528A086E7A9F0F24B9B2AC7F90577C5363CE9A445",
        },
    ]
}

/// A KAS-ECC-SSC prompt of one group with `tests`, a JSON array.
fn kas_ecc_prompt(curve: &str, test_type: &str, tests: &str) -> JsonValue {
    parse(&format!(
        r#"{{"algorithm": "KAS-ECC-SSC", "revision": "Sp800-56Ar3",
             "testGroups": [{{"tgId": 1, "testType": "{test_type}",
                              "domainParameterGenerationMode": "{curve}",
                              "scheme": "ephemeralUnified", "tests": {tests}}}]}}"#
    ))
}

/// The answers of a response of one group.
fn answers(response: &JsonValue) -> &[JsonValue] {
    response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap()
}

#[test]
fn kas_ecc_ssc_val_answers_each_case_on_both_curves() {
    ensure_initialized().unwrap();
    for case in kas_ecc_curves() {
        let [x, y] = case.server_public;
        let test = |id: usize, y: &str, z: &str| {
            format!(
                r#"{{"tcId": {id}, "ephemeralPrivateIut": "{}", "ephemeralPublicServerX": "{x}",
                     "ephemeralPublicServerY": "{y}", "z": "{z}"}}"#,
                hex::encode_upper(&[IUT_PRIVATE]).repeat(x.len().div_ceil(2))
            )
        };
        let cut = &case.z[..case.z.len() - 2];
        let mut verdicts = vec![
            ("right".to_owned(), case.z.to_owned(), true),
            ("last byte left out".to_owned(), cut.to_owned(), false),
            ("one byte more".to_owned(), format!("{}00", case.z), false),
            ("the server's x".to_owned(), x.to_owned(), false),
        ];
        let right = hex::decode(case.z).unwrap();
        for at in 0..right.len() {
            let mut z = right.clone();
            z[at] ^= 1;
            verdicts.push((format!("byte {at} changed"), hex::encode_upper(&z), false));
        }
        let tests: Vec<String> = verdicts
            .iter()
            .enumerate()
            .map(|(id, (_, z, _))| test(id, y, z))
            .collect();
        let prompt = kas_ecc_prompt(case.curve, "VAL", &format!("[{}]", tests.join(",")));
        let response = dispatch_ok(&prompt);
        let answered = answers(&response);
        assert_eq!(answered.len(), verdicts.len());
        for (answer, (name, _, due)) in answered.iter().zip(&verdicts) {
            let verdict = answer.get("testPassed").and_then(JsonValue::as_bool);
            assert_eq!(verdict, Some(*due), "{}: {name}", case.curve);
        }

        // A server key off the curve ends the run: the module refuses it, so
        // there is no `z` to compare.
        let mut off_curve = hex::decode(y).unwrap();
        *off_curve.last_mut().unwrap() ^= 1;
        let tests = format!("[{}]", test(1, &hex::encode_upper(&off_curve), case.z));
        let refused = dispatch::process(
            &kas_ecc_prompt(case.curve, "VAL", &tests),
            &dispatch::with_default_handlers(),
        );
        assert!(
            matches!(refused, Err(dispatch::DispatchError::Crypto(_))),
            "{}: {refused:?}",
            case.curve
        );
    }
}

/// `Z` from the private key whose bytes are all `private` and the public key
/// of coordinates `x` and `y`.
fn z_from(curve: &str, private: u8, x: &[u8], y: &[u8]) -> Vec<u8> {
    let key = [&[4], x, y].concat();
    if curve == "P-256" {
        let key = key.as_slice().try_into().unwrap();
        oxicrypt_ecdh::compute_shared_secret_p256_internal(&[private; 32], key)
            .unwrap()
            .to_vec()
    } else {
        let key = key.as_slice().try_into().unwrap();
        oxicrypt_ecdh::compute_shared_secret_p384_internal(&[private; 48], key)
            .unwrap()
            .to_vec()
    }
}

/// The live AFT prompt gives the server's public key alone. The answer holds
/// a public key of the IUT and the `z` that the server computes from it and
/// its own private key, and each test case has a key of its own.
#[test]
fn kas_ecc_ssc_live_aft_agrees_with_the_server_on_both_curves() {
    ensure_initialized().unwrap();
    for case in kas_ecc_curves() {
        // The function that checks the answers gives the known `z`.
        let [x, y] = case.server_public.map(|field| hex::decode(field).unwrap());
        let known = z_from(case.curve, IUT_PRIVATE, &x, &y);
        assert_eq!(hex::encode_upper(&known), case.z, "{}", case.curve);

        let [x, y] = case.server_public;
        let test = |id: u8| {
            format!(
                r#"{{"tcId": {id}, "ephemeralPublicServerX": "{x}",
                     "ephemeralPublicServerY": "{y}"}}"#
            )
        };
        let tests = format!("[{}, {}]", test(1), test(2));
        let response = dispatch_ok(&kas_ecc_prompt(case.curve, "AFT", &tests));
        let answered = answers(&response);
        assert_eq!(answered.len(), 2);
        let mut keys = std::collections::HashSet::new();
        for answer in answered {
            let [iut_x, iut_y, z] = ["ephemeralPublicIutX", "ephemeralPublicIutY", "z"]
                .map(|name| hex::decode(answer.get(name).unwrap().as_str().unwrap()).unwrap());
            let due = z_from(case.curve, SERVER_PRIVATE, &iut_x, &iut_y);
            assert_eq!(z, due, "{}", case.curve);
            assert!(keys.insert(iut_x), "{}: one key twice", case.curve);
        }
    }
}

// ── ECDSA keyGen without `d`, and an unsupported sigGen pair ────────

#[test]
fn ecdsa_keygen_p256_dispatches_without_d() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&ecdsa_keygen_prompt("P-256"));
    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let tests = groups[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(tests.len(), 3);
    let mut seen_d = std::collections::HashSet::new();
    for t in tests {
        let d = t.get("d").and_then(JsonValue::as_str).unwrap();
        let qx = t.get("qx").and_then(JsonValue::as_str).unwrap();
        let qy = t.get("qy").and_then(JsonValue::as_str).unwrap();
        assert_eq!(d.len(), 64);
        assert_eq!(qx.len(), 64);
        assert_eq!(qy.len(), 64);
        let private = hex::decode(d).unwrap().try_into().unwrap();
        let public = oxicrypt_ecdsa::p256_ecdsa::derive_public_key(&private).unwrap();
        assert_eq!(hex::encode_upper(&public), format!("04{qx}{qy}"));
        // Each test gets a distinct keypair (vanishing collision probability).
        assert!(
            seen_d.insert(d.to_string()),
            "keyGen must produce distinct d per test"
        );
    }
}

#[test]
fn ecdsa_keygen_p384_dispatches_without_d() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&ecdsa_keygen_prompt("P-384"));
    let g = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let tests = g.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(tests.len(), 3);
    for t in tests {
        let d = t.get("d").and_then(JsonValue::as_str).unwrap();
        let qx = t.get("qx").and_then(JsonValue::as_str).unwrap();
        let qy = t.get("qy").and_then(JsonValue::as_str).unwrap();
        assert_eq!(d.len(), 96);
        assert_eq!(qx.len(), 96);
        assert_eq!(qy.len(), 96);
        let private = hex::decode(d).unwrap().try_into().unwrap();
        let public = oxicrypt_ecdsa::p384_ecdsa::derive_public_key(&private).unwrap();
        assert_eq!(hex::encode_upper(&public), format!("04{qx}{qy}"));
    }
}

#[test]
fn ecdsa_siggen_unsupported_curve_hash_pair_errors() {
    ensure_initialized().unwrap();
    let prompt = ecdsa_siggen_prompt("P-256", "SHA2-384");
    let registry = dispatch::with_default_handlers();
    let r = dispatch::process(&prompt, &registry);
    assert!(r.is_err(), "(P-256, SHA2-384) must be rejected");
}

// ── KMAC unified XOF-flag dispatch ──────────────────────────────────

use oxicrypt_xof::{Kmac128, KmacXof128};

fn kmac128_prompt(xof: bool, key_hex: &str, msg_hex: &str, mac_len_bits: u64) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "KMAC-128",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "xof": {xof},
                "hexCustomization": false,
                "tests": [{{
                    "tcId": 1,
                    "key":            "{key_hex}",
                    "keyLen":         {key_len},
                    "msg":            "{msg_hex}",
                    "msgLen":         {msg_len},
                    "macLen":         {mac_len_bits},
                    "customization":  ""
                }}]
            }}]
        }}"#,
        key_len = key_hex.len().saturating_mul(4),
        msg_len = msg_hex.len().saturating_mul(4),
    );
    parse(&prompt_text)
}

#[test]
fn kmac128_unified_handler_dispatches_xof_false() {
    ensure_initialized().unwrap();
    let key = "0102030405060708090A0B0C0D0E0F10";
    let msg = "DEADBEEF";
    let prompt = kmac128_prompt(false, key, msg, 256);
    let response = dispatch_ok(&prompt);
    let mac = first_test(
        &response
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap()[0],
    )
    .get("mac")
    .and_then(JsonValue::as_str)
    .unwrap()
    .to_string();

    // Reference: compute via Kmac128 directly with no customization.
    let key_bytes = hex::decode(key).unwrap();
    let msg_bytes = hex::decode(msg).unwrap();
    let mut expected = vec![0u8; 32];
    let mut m = Kmac128::new(&key_bytes, &[]).unwrap();
    m.update(&msg_bytes);
    m.finalize_into(&mut expected).unwrap();
    assert_eq!(mac, hex::encode_upper(&expected));
}

#[test]
fn kmac128_unified_handler_dispatches_xof_true() {
    ensure_initialized().unwrap();
    let key = "0102030405060708090A0B0C0D0E0F10";
    let msg = "DEADBEEF";
    // KMAC absorbs right_encode(L) where KMACXOF absorbs right_encode(0),
    // so a dispatch to KMAC gives a different tag from the KMACXOF output
    // expected below.
    let prompt = kmac128_prompt(true, key, msg, 320);
    let response = dispatch_ok(&prompt);
    let mac = first_test(
        &response
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap()[0],
    )
    .get("mac")
    .and_then(JsonValue::as_str)
    .unwrap()
    .to_string();

    let key_bytes = hex::decode(key).unwrap();
    let msg_bytes = hex::decode(msg).unwrap();
    let mut expected = vec![0u8; 40];
    let mut m = KmacXof128::new(&key_bytes, &[]).unwrap();
    m.update(&msg_bytes);
    m.finalize();
    m.squeeze(&mut expected).unwrap();
    assert_eq!(mac, hex::encode_upper(&expected));
}

#[test]
fn kmac128_unified_handler_defaults_to_non_xof_when_flag_absent() {
    // Vendored offline kat-slice format: no group-level `xof` field.
    // Handler must default to xof=false to preserve round-trip.
    ensure_initialized().unwrap();
    let key = "0102030405060708090A0B0C0D0E0F10";
    let msg = "DEADBEEF";
    let prompt_text = format!(
        r#"{{
            "algorithm": "KMAC-128",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "hexCustomization": false,
                "tests": [{{
                    "tcId": 1,
                    "key":            "{key}",
                    "keyLen":         {kl},
                    "msg":            "{msg}",
                    "msgLen":         {ml},
                    "macLen":         256,
                    "customization":  ""
                }}]
            }}]
        }}"#,
        kl = key.len().saturating_mul(4),
        ml = msg.len().saturating_mul(4),
    );
    let prompt = parse(&prompt_text);
    let response = dispatch_ok(&prompt);
    let mac = first_test(
        &response
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap()[0],
    )
    .get("mac")
    .and_then(JsonValue::as_str)
    .unwrap()
    .to_string();

    // Same as xof_false reference.
    let key_bytes = hex::decode(key).unwrap();
    let msg_bytes = hex::decode(msg).unwrap();
    let mut expected = vec![0u8; 32];
    let mut m = Kmac128::new(&key_bytes, &[]).unwrap();
    m.update(&msg_bytes);
    m.finalize_into(&mut expected).unwrap();
    assert_eq!(mac, hex::encode_upper(&expected));
}

// ── KDF (SP 800-108r1) generative AFT: the prompt carries no fixedData ──
//
// A generative AFT prompt supplies only `keyIn` per test. The IUT samples its
// own Label and Context, assembles the fixed input data per SP 800-108 Rev. 1
// §4, derives `keyOut`, and returns `fixedData` with it.

fn kbkdf_counter_generative_prompt(mac_mode: &str, key_out_bits: u64) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "KDF",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType":        "AFT",
                "kdfMode":         "counter",
                "macMode":         "{mac_mode}",
                "counterLocation": "before fixed data",
                "counterLength":   32,
                "keyOutLength":    {key_out_bits},
                "tests": [
                    {{ "tcId": 1, "keyIn": "00112233445566778899AABBCCDDEEFF" }},
                    {{ "tcId": 2, "keyIn": "FFEEDDCCBBAA99887766554433221100" }}
                ]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

fn kbkdf_feedback_generative_prompt(
    mac_mode: &str,
    key_out_bits: u64,
    zero_length_iv: bool,
) -> JsonValue {
    // Feedback groups carry `counterLength` and `counterLocation`
    // exactly as ACVTS prompts them; the handler dispatches via
    // `Sp800_108Feedback::derive_with_counter_internal`, which places the
    // counter `[i]_2`, `counterLength` bits wide (SP 800-108 Rev. 1 §4.2),
    // where the group states. When zeroLengthIv=false the per-test prompt MUST carry
    // `iv` — the IUT never samples IVs because the server validates
    // its expected keyOut against the IV it sent.
    let tests = if zero_length_iv {
        r#"[
                    { "tcId": 1, "keyIn": "00112233445566778899AABBCCDDEEFF" },
                    { "tcId": 2, "keyIn": "FFEEDDCCBBAA99887766554433221100" }
                ]"#
    } else {
        // One 64-byte IV for every macMode: this test checks only that
        // `iv` is read, not its length.
        r#"[
                    { "tcId": 1, "keyIn": "00112233445566778899AABBCCDDEEFF",
                      "iv": "AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899" },
                    { "tcId": 2, "keyIn": "FFEEDDCCBBAA99887766554433221100",
                      "iv": "9988776655443322110000FFEEDDCCBBAA99887766554433221100FFEEDDCCBB9988776655443322110000FFEEDDCCBBAA99887766554433221100FFEEDDCCBB" }
                ]"#
    };
    let prompt_text = format!(
        r#"{{
            "algorithm": "KDF",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType":        "AFT",
                "kdfMode":         "feedback",
                "macMode":         "{mac_mode}",
                "keyOutLength":    {key_out_bits},
                "counterLocation": "before fixed data",
                "counterLength":   32,
                "zeroLengthIv":    {zero_length_iv},
                "tests": {tests}
            }}]
        }}"#
    );
    parse(&prompt_text)
}

fn kbkdf_double_pipeline_generative_prompt(mac_mode: &str, key_out_bits: u64) -> JsonValue {
    // DP groups carry `counterLength` and `counterLocation` exactly
    // as ACVTS prompts them; the handler dispatches via
    // `Sp800_108DoublePipeline::derive_with_counter_internal` whose
    // inner A chain stays counter-free (counter enters only the
    // output K PRF).
    let prompt_text = format!(
        r#"{{
            "algorithm": "KDF",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType":        "AFT",
                "kdfMode":         "double pipeline iteration",
                "macMode":         "{mac_mode}",
                "keyOutLength":    {key_out_bits},
                "counterLocation": "before fixed data",
                "counterLength":   32,
                "tests": [
                    {{ "tcId": 1, "keyIn": "00112233445566778899AABBCCDDEEFF" }},
                    {{ "tcId": 2, "keyIn": "FFEEDDCCBBAA99887766554433221100" }}
                ]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

#[test]
fn kbkdf_counter_generative_aft_dispatches_without_fixed_data() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&kbkdf_counter_generative_prompt("HMAC-SHA2-256", 256));
    let g = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let tests = g.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(tests.len(), 2);
    let mut seen_fd = std::collections::HashSet::new();
    for t in tests {
        let key_out = t.get("keyOut").and_then(JsonValue::as_str).unwrap();
        let fixed_data = t.get("fixedData").and_then(JsonValue::as_str).unwrap();
        assert_eq!(key_out.len(), 64); // 256 bits / 4 = 64 hex chars
        // Each test gets distinct fixedData (Label + Context resampled).
        assert!(
            seen_fd.insert(fixed_data.to_string()),
            "counter generative-AFT must produce distinct fixedData per test"
        );
    }
}

#[test]
fn kbkdf_counter_generative_self_derives_to_same_key_out() {
    ensure_initialized().unwrap();
    let prompt = kbkdf_counter_generative_prompt("HMAC-SHA2-256", 256);
    let response = dispatch_ok(&prompt);
    let g = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let prompt_groups = prompt
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let prompt_tests = prompt_groups[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    let response_tests = g.get("tests").and_then(JsonValue::as_array).unwrap();

    for (pt, rt) in prompt_tests.iter().zip(response_tests.iter()) {
        let key_in = hex::decode(pt.get("keyIn").and_then(JsonValue::as_str).unwrap()).unwrap();
        let fixed_data =
            hex::decode(rt.get("fixedData").and_then(JsonValue::as_str).unwrap()).unwrap();
        let reported_key_out =
            hex::decode(rt.get("keyOut").and_then(JsonValue::as_str).unwrap()).unwrap();

        let mut recomputed = vec![0u8; reported_key_out.len()];
        oxicrypt_kdf::Sp800_108CounterHmacSha256::derive_with_fixed_data_internal(
            &key_in,
            &fixed_data,
            &mut recomputed,
        )
        .unwrap();
        assert_eq!(
            reported_key_out, recomputed,
            "reported keyOut must equal derive(keyIn, fixedData)"
        );
    }
}

#[test]
fn kbkdf_feedback_generative_aft_zero_length_iv_dispatches() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&kbkdf_feedback_generative_prompt(
        "HMAC-SHA2-256",
        256,
        true,
    ));
    let tests = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    for t in tests {
        let key_out = t.get("keyOut").and_then(JsonValue::as_str).unwrap();
        let fixed_data = t.get("fixedData").and_then(JsonValue::as_str).unwrap();
        assert_eq!(key_out.len(), 64);
        assert!(!fixed_data.is_empty());
        // Zero-length IV — the response must NOT echo a populated `iv`.
        let iv_field = t.get("iv").and_then(JsonValue::as_str);
        assert!(
            iv_field.is_none() || iv_field == Some(""),
            "zeroLengthIv=true must omit (or empty-string) iv in response"
        );
    }
}

#[test]
fn kbkdf_feedback_generative_aft_explicit_iv_dispatches() {
    // Feedback w/ zeroLengthIv=false: the IUT must consume the
    // prompt's `iv` field unconditionally (server validates its
    // expected keyOut against the IV it sent) and must NOT echo
    // `iv` in the response.
    ensure_initialized().unwrap();
    let response = dispatch_ok(&kbkdf_feedback_generative_prompt(
        "HMAC-SHA2-256",
        256,
        false,
    ));
    let tests = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    for t in tests {
        let key_out = t.get("keyOut").and_then(JsonValue::as_str).unwrap();
        let fixed_data = t.get("fixedData").and_then(JsonValue::as_str).unwrap();
        assert_eq!(key_out.len(), 64);
        assert!(!fixed_data.is_empty());
        // Response must NOT echo iv — the server already has it.
        let iv_field = t.get("iv").and_then(JsonValue::as_str);
        assert!(
            iv_field.is_none() || iv_field == Some(""),
            "feedback response must not echo iv when server provided it"
        );
    }
}

#[test]
fn kbkdf_double_pipeline_generative_aft_dispatches() {
    ensure_initialized().unwrap();
    let response = dispatch_ok(&kbkdf_double_pipeline_generative_prompt(
        "HMAC-SHA2-256",
        256,
    ));
    let tests = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    for t in tests {
        let key_out = t.get("keyOut").and_then(JsonValue::as_str).unwrap();
        let fixed_data = t.get("fixedData").and_then(JsonValue::as_str).unwrap();
        assert_eq!(key_out.len(), 64);
        assert!(!fixed_data.is_empty());
        // Double-pipeline has no IV.
        assert!(
            t.get("iv").is_none(),
            "double pipeline mode must not emit iv"
        );
    }
}

#[test]
fn kbkdf_counter_deterministic_path_still_works() {
    ensure_initialized().unwrap();
    // Pre-built fixedData supplied at test level — handler must take the
    // deterministic branch and NOT resample, returning keyOut from the
    // exact `derive_with_fixed_data_internal(keyIn, fixedData, ...)` call.
    let prompt_text = r#"{
        "algorithm": "KDF",
        "revision":  "1.0",
        "testGroups": [{
            "tgId": 1,
            "testType":        "AFT",
            "kdfMode":         "counter",
            "macMode":         "HMAC-SHA2-256",
            "counterLocation": "before fixed data",
            "counterLength":   32,
            "keyOutLength":    256,
            "tests": [
                {
                    "tcId": 1,
                    "keyIn":     "00112233445566778899AABBCCDDEEFF",
                    "fixedData": "AABBCCDDEEFF00112233445566778899"
                }
            ]
        }]
    }"#;
    let response = dispatch_ok(&parse(prompt_text));
    let t = first_test(
        &response
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap()[0],
    );
    let reported_key_out =
        hex::decode(t.get("keyOut").and_then(JsonValue::as_str).unwrap()).unwrap();
    // Deterministic path: the response carries only `tcId` and `keyOut`.
    assert!(
        t.get("fixedData").is_none(),
        "deterministic path must not echo fixedData"
    );
    assert!(t.get("iv").is_none(), "deterministic path must not echo iv");
    // Re-derive offline against the prompt's exact fixedData.
    let mut expected = vec![0u8; 32];
    oxicrypt_kdf::Sp800_108CounterHmacSha256::derive_with_fixed_data_internal(
        &hex::decode("00112233445566778899AABBCCDDEEFF").unwrap(),
        &hex::decode("AABBCCDDEEFF00112233445566778899").unwrap(),
        &mut expected,
    )
    .unwrap();
    assert_eq!(reported_key_out, expected);
}

// ── SLH-DSA keyGen: read skSeed/skPrf/pkSeed as 3 separate fields ──

/// Per `draft-livelsberger-acvp-slh-dsa §8.1.2 Table 10`, the SLH-DSA
/// keyGen test case carries THREE separate hex fields: `skSeed`, `skPrf`,
/// `pkSeed` — not a single pre-concatenated `seed`.
fn slh_dsa_keygen_3field_prompt(
    sk_seed_hex: &str,
    sk_prf_hex: &str,
    pk_seed_hex: &str,
) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "SLH-DSA",
            "mode":      "keyGen",
            "revision":  "FIPS205",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "parameterSet": "SLH-DSA-SHA2-256s",
                "tests": [
                    {{
                        "tcId":   1,
                        "skSeed": "{sk_seed_hex}",
                        "skPrf":  "{sk_prf_hex}",
                        "pkSeed": "{pk_seed_hex}"
                    }}
                ]
            }}]
        }}"#
    );
    parse(&prompt_text)
}

#[test]
fn slh_dsa_keygen_reads_separate_skseed_skprf_pkseed_fields() {
    ensure_initialized().unwrap();

    // SLH-DSA-SHA2-256s: N = 32, so each of skSeed/skPrf/pkSeed is 32 B.
    let sk_seed = [0x01u8; 32];
    let sk_prf = [0x02u8; 32];
    let pk_seed = [0x03u8; 32];

    // Reference pk: the primitive takes the 96-byte concat
    // (skSeed ‖ skPrf ‖ pkSeed). The handler must assemble it.
    let mut concat = [0u8; 96];
    concat[..32].copy_from_slice(&sk_seed);
    concat[32..64].copy_from_slice(&sk_prf);
    concat[64..].copy_from_slice(&pk_seed);
    let (expected_pk, _expected_sk) = oxicrypt_slh_dsa::keygen_internal(&concat).unwrap();

    let response = dispatch_ok(&slh_dsa_keygen_3field_prompt(
        &hex::encode_upper(&sk_seed),
        &hex::encode_upper(&sk_prf),
        &hex::encode_upper(&pk_seed),
    ));

    let groups = response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap();
    let tests = groups[0]
        .get("tests")
        .and_then(JsonValue::as_array)
        .unwrap();
    let pk_hex = tests[0].get("pk").and_then(JsonValue::as_str).unwrap();
    let pk_bytes = hex::decode(pk_hex).unwrap();

    assert_eq!(
        pk_bytes,
        expected_pk.to_vec(),
        "handler must read skSeed/skPrf/pkSeed as 3 separate fields per \
         slh-dsa §8.1.2 Table 10 and concat to 96 B before calling \
         oxicrypt_slh_dsa::keygen_internal",
    );
}

// ── LMS: verification only ──────────────────────────────────────────

/// An LMS prompt for `mode`, carrying the fields the keyGen (`seed`, `i`)
/// and sigGen (`message`) modes would read.
fn lms_prompt(mode: &str) -> JsonValue {
    let prompt_text = format!(
        r#"{{
            "algorithm": "LMS",
            "mode":      "{mode}",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "lmsMode":   "LMS_SHA256_M32_H10",
                "lmOtsMode": "LMOTS_SHA256_N32_W4",
                "tests": [
                    {{
                        "tcId": 1,
                        "seed": "{seed}",
                        "i":    "{i}",
                        "message": "00"
                    }}
                ]
            }}]
        }}"#,
        seed = "04".repeat(32),
        i = "05".repeat(16),
    );
    parse(&prompt_text)
}

/// SP 800-208 §8.1 confines LMS key generation and signing to hardware
/// modules, so a keyGen or sigGen prompt must find no handler rather than
/// produce a key or a signature.
#[test]
fn lms_generation_modes_find_no_handler() {
    ensure_initialized().unwrap();
    let registry = dispatch::with_default_handlers();
    for mode in ["keyGen", "sigGen"] {
        let Err(err) = dispatch::process(&lms_prompt(mode), &registry) else {
            panic!("LMS {mode} must have no handler");
        };
        assert!(
            matches!(err, dispatch::DispatchError::UnsupportedAlgorithm { .. }),
            "LMS {mode}: expected UnsupportedAlgorithm, got {err}"
        );
    }
}

/// The vendored NIST LMS sigVer accept vector (`LMS_SHA256_M32_H10` /
/// `LMOTS_SHA256_N32_W4`): its public key, message and signature.
fn lms_accept_vector() -> (String, String, Vec<u8>) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../vendor/nist/acvp-server/gen-val/json-files/LMS-sigVer-1.0/kat-slice.json");
    let vector_text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let doc = parse(&vector_text);
    let group = &doc.get("testGroups").and_then(JsonValue::as_array).unwrap()[0];
    assert_eq!(
        group.get("lmsMode").and_then(JsonValue::as_str),
        Some("LMS_SHA256_M32_H10")
    );
    assert_eq!(
        group.get("lmOtsMode").and_then(JsonValue::as_str),
        Some("LMOTS_SHA256_N32_W4")
    );
    let test = first_test(group);
    assert_eq!(
        test.get("testPassed").and_then(JsonValue::as_bool),
        Some(true)
    );
    let field = |name: &str| {
        test.get(name)
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string()
    };
    let signature = hex::decode(&field("signature")).unwrap();
    (field("publicKey"), field("message"), signature)
}

/// Runs one LMS sigVer group with `public_key` and one test case per
/// signature, and returns the response's `testPassed` verdicts in order.
fn lms_sigver_verdicts(
    public_key: &str,
    message: &str,
    signatures: &[Vec<u8>],
) -> Result<Vec<bool>, dispatch::DispatchError> {
    ensure_initialized().unwrap();
    let tests: Vec<String> = (1..)
        .zip(signatures)
        .map(|(tc_id, sig): (u32, _)| {
            format!(
                r#"{{ "tcId": {tc_id}, "message": "{message}", "signature": "{}" }}"#,
                hex::encode_upper(sig)
            )
        })
        .collect();
    let prompt = parse(&format!(
        r#"{{
            "algorithm": "LMS",
            "mode":      "sigVer",
            "revision":  "1.0",
            "testGroups": [{{
                "tgId": 1,
                "testType": "AFT",
                "lmsMode":   "LMS_SHA256_M32_H10",
                "lmOtsMode": "LMOTS_SHA256_N32_W4",
                "publicKey": "{public_key}",
                "tests": [{}]
            }}]
        }}"#,
        tests.join(",")
    ));
    let registry = dispatch::with_default_handlers();
    let response = dispatch::process(&prompt, &registry)?;
    let group = &response
        .get("testGroups")
        .and_then(JsonValue::as_array)
        .unwrap()[0];
    let results = group.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(results.len(), signatures.len());
    Ok(results
        .iter()
        .map(|t| t.get("testPassed").and_then(JsonValue::as_bool).unwrap())
        .collect())
}

/// Grades `signature` as the second test case of a group whose first case
/// is the unedited accept vector, and returns the second verdict. The
/// first must pass, so a rejection of the second is attributable to the
/// edit and not to a broken group.
fn lms_sigver_edited_verdict(edit: impl FnOnce(&mut Vec<u8>)) -> bool {
    let (pk, msg, sig) = lms_accept_vector();
    let mut edited = sig.clone();
    edit(&mut edited);
    let verdicts = lms_sigver_verdicts(&pk, &msg, &[sig, edited])
        .unwrap_or_else(|e| panic!("a malformed signature must not fail the group: {e}"));
    assert!(verdicts[0], "the unedited accept vector must verify");
    verdicts[1]
}

/// Byte offset of the LMS typecode inside an `LMS_SHA256_M32_H10` /
/// `LMOTS_SHA256_N32_W4` signature: after `q` and the LM-OTS signature.
const LMS_SIG_LMS_TYPE_AT: usize = 4 + oxicrypt_lms::lms_sha256_m32_h10_w4::OTS_SIG_LEN;

#[test]
fn lms_sigver_accept_vector_passes() {
    assert!(lms_sigver_edited_verdict(|_| {}));
}

/// A signature one byte short of the pair's length fails its test case,
/// as XMSS and ML-DSA grade a wrong-length signature.
#[test]
fn lms_sigver_short_signature_fails_the_test_case() {
    assert!(!lms_sigver_edited_verdict(|sig| {
        sig.pop();
    }));
}

#[test]
fn lms_sigver_long_signature_fails_the_test_case() {
    assert!(!lms_sigver_edited_verdict(|sig| sig.push(0)));
}

#[test]
fn lms_sigver_one_byte_signature_fails_the_test_case() {
    assert!(!lms_sigver_edited_verdict(|sig| sig.truncate(1)));
}

/// A signature of the right length whose LM-OTS typecode is another
/// pair's (`LMOTS_SHA256_N32_W1`, not W4) fails its test case.
#[test]
fn lms_sigver_signature_with_another_lmots_typecode_fails_the_test_case() {
    assert!(!lms_sigver_edited_verdict(|sig| {
        sig[4..8].copy_from_slice(&0x0000_0001u32.to_be_bytes());
    }));
}

/// A signature of the right length whose LMS typecode is another pair's
/// (`LMS_SHA256_M32_H5`, not H10) fails its test case.
#[test]
fn lms_sigver_signature_with_another_lms_typecode_fails_the_test_case() {
    assert!(!lms_sigver_edited_verdict(|sig| {
        sig[LMS_SIG_LMS_TYPE_AT..LMS_SIG_LMS_TYPE_AT + 4]
            .copy_from_slice(&0x0000_0005u32.to_be_bytes());
    }));
}

/// A public key of the wrong length for the group's pair is a malformed
/// group: no test case can be graded, so the group is an error.
#[test]
fn lms_sigver_wrong_length_public_key_is_an_error() {
    let (pk, msg, sig) = lms_accept_vector();
    let short_pk = &pk[..pk.len() - 2];
    let Err(err) = lms_sigver_verdicts(short_pk, &msg, &[sig]) else {
        panic!("a short LMS public key must not produce verdicts");
    };
    assert!(
        matches!(
            err,
            dispatch::DispatchError::Crypto("LMS SigVer: publicKey has wrong length")
        ),
        "expected the wrong-length public key error, got {err}"
    );
}
