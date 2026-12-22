//! The functional (AFT) and Monte Carlo (MCT) groups of the SHA-1 handler,
//! which the module's refusal of SHA-1 as a digest must not reach.
//!
//! The AFT digests are those of NIST CAVP `SHA1ShortMsg.rsp`, Len = 8 and
//! Len = 16. The MCT digests come from Python's `hashlib`, by the loop of
//! `draft-ietf-acvp-sub-sha` §6.2 from the seed `00 01 … 13`: the first and
//! the last of the 100, and the SHA-256 of all of them joined as uppercase
//! hex.

#![allow(clippy::unwrap_used, clippy::panic)]

use acvp_harness::json::JsonValue;
use acvp_harness::{dispatch, ensure_initialized, json};

fn answer(group: &str) -> JsonValue {
    ensure_initialized().unwrap();
    let prompt = json::parse(&format!(
        r#"{{"algorithm":"SHA-1","revision":"1.0","testGroups":[{group}]}}"#
    ))
    .unwrap();
    dispatch::process(&prompt, &dispatch::with_default_handlers()).unwrap()
}

#[test]
fn sha1_answers_an_aft_group() {
    let response = answer(
        r#"{"tgId":1,"testType":"AFT","tests":[{"tcId":1,"len":8,"msg":"36"},{"tcId":2,"len":16,"msg":"195A"}]}"#,
    );
    assert_eq!(
        json::to_compact_string(&response),
        concat!(
            r#"{"algorithm":"SHA-1","revision":"1.0","testGroups":[{"tgId":1,"tests":["#,
            r#"{"tcId":1,"md":"C1DFD96EEA8CC2B62785275BCA38AC261256E278"},"#,
            r#"{"tcId":2,"md":"0A1C2D555BBE431AD6288AF5A54F93E0449C9232"}]}]}"#
        )
    );
}

#[test]
fn sha1_answers_an_mct_group() {
    let response = answer(
        r#"{"tgId":2,"testType":"MCT","tests":[{"tcId":3,"len":160,"msg":"000102030405060708090A0B0C0D0E0F10111213"}]}"#,
    );
    let text = json::to_compact_string(&response);
    let digests: Vec<&str> = text
        .split(r#"{"md":""#)
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect();
    assert_eq!(digests.len(), 100);
    assert_eq!(
        (*digests.first().unwrap(), *digests.last().unwrap()),
        (
            "2C8B179EC8D9AF6F3B2D4B806EA3D01B89C9716C",
            "08F238CB29760618DF2983F0421557D73A7697E3"
        )
    );
    let joined = oxicrypt_sha::sha256(digests.concat().as_bytes()).unwrap();
    assert_eq!(
        joined.map(|b| format!("{b:02x}")).concat(),
        "3441b614780092f45f03df72f607d8df198d08d7c9155fc3cfa38308a574dc05"
    );
}
