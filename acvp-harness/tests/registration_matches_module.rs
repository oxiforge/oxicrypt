//! The AES registrations against the module: each registered length is
//! one the module's key setters accept, the length below the floor
//! is one they refuse, and every group in the vendored CCM slices uses
//! registered lengths.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use acvp_harness::handlers::caps::{
    aes_ccm_capability, aes_gcm_capability, aes_xts_capability, cmac_aes_capability,
};
use acvp_harness::{dispatch, ensure_initialized, json, json::JsonValue};

fn numbers(v: &JsonValue) -> Vec<u64> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .collect()
}

#[test]
fn gcm_registers_internal_iv_generation() {
    let cap = aes_gcm_capability();
    assert_eq!(
        cap.get("ivGen").and_then(JsonValue::as_str),
        Some("internal")
    );
    assert_eq!(
        cap.get("ivGenMode").and_then(JsonValue::as_str),
        Some("8.2.2")
    );
    assert_eq!(numbers(cap.get("ivLen").unwrap()), [96]);
    assert_eq!(numbers(cap.get("tagLen").unwrap()), [128]);
}

#[test]
fn gcm_key_lengths_are_ones_gcm_key_accepts() {
    ensure_initialized().unwrap();
    let cap = aes_gcm_capability();
    let keys = numbers(cap.get("keyLen").unwrap());
    assert_eq!(keys, [128, 192, 256]);
    for bits in &keys {
        let bytes = usize::try_from(bits / 8).unwrap();
        assert!(
            oxicrypt_aes::GcmKey::new()
                .set_key(&[0u8; 32][..bytes])
                .is_ok(),
            "GcmKey::set_key refuses registered keyLen {bits}"
        );
    }
    for bytes in [15, 17, 31, 33] {
        assert!(
            oxicrypt_aes::GcmKey::new()
                .set_key(&[0u8; 33][..bytes])
                .is_err(),
            "GcmKey::set_key accepts an unregistered key of {bytes} bytes"
        );
    }
    assert_eq!(numbers(cap.get("ivLen").unwrap()), [96]);
    assert_eq!(numbers(cap.get("tagLen").unwrap()), [128]);
}

#[test]
fn ccm_tag_lengths_are_ones_ccm_key_accepts() {
    ensure_initialized().unwrap();
    let tags = numbers(aes_ccm_capability().get("tagLen").unwrap());
    assert_eq!(tags, [64, 80, 96, 112, 128]);
    for bits in &tags {
        let bytes = usize::try_from(bits / 8).unwrap();
        assert!(
            oxicrypt_aes::CcmKey::new()
                .set_key(&[0u8; 16], bytes)
                .is_ok(),
            "CcmKey::set_key refuses registered tagLen {bits}"
        );
    }
    for bytes in [6, 7] {
        assert!(
            oxicrypt_aes::CcmKey::new()
                .set_key(&[0u8; 16], bytes)
                .is_err()
        );
    }
}

#[test]
fn cmac_mac_length_floor_is_the_cmac_key_floor() {
    ensure_initialized().unwrap();
    let cap = cmac_aes_capability();
    let caps = cap
        .get("capabilities")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(caps.len(), 1);
    let domain = caps[0].get("macLen").and_then(JsonValue::as_array).unwrap();
    assert_eq!(domain.len(), 1);
    let field = |name: &str| domain[0].get(name).and_then(JsonValue::as_u64).unwrap();
    let (min, max, inc) = (field("min"), field("max"), field("increment"));
    assert_eq!((min, max, inc), (64, 128, 8));
    let step = usize::try_from(inc).unwrap();
    let registered: Vec<u64> = (min..=max).step_by(step).collect();
    assert_eq!(registered.len(), 9);
    for bits in &registered {
        let bytes = usize::try_from(bits / 8).unwrap();
        assert!(
            oxicrypt_cmac::CmacKey::new()
                .set_key(&[0u8; 16], bytes)
                .is_ok(),
            "CmacKey::set_key refuses registered macLen {bits}"
        );
    }
    for bytes in [7, 17] {
        assert!(
            oxicrypt_cmac::CmacKey::new()
                .set_key(&[0u8; 16], bytes)
                .is_err()
        );
    }
}

/// Every field of the AES-XTS registration, the handler the registered name
/// and revision reach, and the module's answer at the ends of the
/// registered payload range and one byte below it. The published case that
/// handler answers is NIST's tcId 125.
#[test]
fn xts_registration() {
    ensure_initialized().unwrap();
    let cap = aes_xts_capability();
    let text = |name: &str| cap.get(name).and_then(JsonValue::as_str).unwrap();
    let texts = |name: &str| -> Vec<&str> {
        let values = cap.get(name).and_then(JsonValue::as_array).unwrap();
        values.iter().map(|v| v.as_str().unwrap()).collect()
    };
    assert_eq!(text("algorithm"), "ACVP-AES-XTS");
    assert_eq!(text("revision"), "2.0");
    assert_eq!(texts("direction"), ["encrypt", "decrypt"]);
    assert_eq!(numbers(cap.get("keyLen").unwrap()), [128, 256]);
    assert_eq!(texts("tweakMode"), ["hex", "number"]);
    assert_eq!(
        cap.get("dataUnitLenMatchesPayload")
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(cap.get("dataUnitLen").is_none());
    let domain = cap.get("payloadLen").and_then(JsonValue::as_array).unwrap();
    assert_eq!(domain.len(), 1);
    let field = |name: &str| domain[0].get(name).and_then(JsonValue::as_u64).unwrap();
    assert_eq!(
        (field("min"), field("max"), field("increment")),
        (128, 65536, 8)
    );

    let key: Vec<u8> = (0..64).collect();
    for key_len in [32, 64] {
        let set = |unit: usize| oxicrypt_aes::XtsKey::new().set_key(&key[..key_len], unit);
        assert!(set(16).is_ok() && set(8192).is_ok());
        assert!(set(15).is_err());
    }

    let registry = dispatch::with_default_handlers();
    let handler = registry
        .find(text("algorithm"), None, text("revision"))
        .unwrap();
    assert_eq!(handler.acvp_capabilities(), Some(aes_xts_capability()));
    let group = json::parse(
        r#"{"tgId": 1, "testType": "AFT", "direction": "encrypt", "keyLen": 128,
            "tweakMode": "number", "tests": [{"tcId": 125, "payloadLen": 184,
            "key": "C3D3DC0B7A345CCFE48B232075E47299EBF11E5C40E1BFE42ACF96E1840B7353",
            "sequenceNumber": 202,
            "pt": "EAFDBD330511BAA1C912EA24B7B1303507AB3AABE6621C"}]}"#,
    )
    .unwrap();
    let answer = handler.handle_group(&group).unwrap();
    let results = answer.get("tests").and_then(JsonValue::as_array).unwrap();
    assert_eq!(
        results[0].get("ct").and_then(JsonValue::as_str),
        Some("B0C68B8A8C230A35676338546D361E15178B8CC3426E31")
    );
}

#[test]
fn vendored_ccm_slices_use_registered_lengths() {
    let cap = aes_ccm_capability();
    let tags = numbers(cap.get("tagLen").unwrap());
    let ivs = numbers(cap.get("ivLen").unwrap());
    for file in ["kat-slice.json", "lifecycle-slice.json"] {
        let path = format!(
            "{}/../vendor/nist/acvp-server/gen-val/json-files/ACVP-AES-CCM-1.0/{file}",
            env!("CARGO_MANIFEST_DIR")
        );
        let slice = json::parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        let groups = slice
            .get("testGroups")
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(!groups.is_empty(), "{file}: no groups");
        for g in groups {
            let tag = g.get("tagLen").and_then(JsonValue::as_u64).unwrap();
            assert!(
                tags.contains(&tag),
                "{file}: tagLen {tag} is not registered"
            );
            let iv = g.get("ivLen").and_then(JsonValue::as_u64).unwrap();
            assert!(ivs.contains(&iv), "{file}: ivLen {iv} is not registered");
        }
    }
}
