//! `Hmac::new` checks the module state, the profile and the key length in that
//! order, and accepts keys from the shortest to the longest length.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{
    FAILED, Mac, UNSIGNED_TEST_BINARY, counting, each_mac, ensure_initialized, field, hex,
    isolated_case, pattern_out, recorded, vendored,
};
use oxicrypt_module::{
    AlgorithmProfile, Error, Service, enter_error_state, initialize_with_profile,
};

/// One byte under the shortest key.
const SHORT: [u8; 13] = [0x0b; 13];

fn new_returns<T: Mac>(expected: Error) {
    assert_eq!(T::gated(&SHORT).err(), Some(expected), "{}", T::NAME);
}

fn profile_refuses<T: Mac>(refused: &mut usize) {
    if T::SERVICE != Service::HmacSha384 {
        let service = T::SERVICE;
        new_returns::<T>(Error::AlgorithmRestricted { service });
        *refused += 1;
    }
}

#[test]
fn key_length_is_checked_last() {
    let name = "key_length_is_checked_last";
    isolated_case(module_path!(), name, "failed module", || {
        ensure_initialized();
        assert_eq!(each_mac!(new_returns(Error::InvalidInput)), 11);
        enter_error_state("test");
        assert_eq!(each_mac!(new_returns(FAILED)), 11);
    });
    isolated_case(module_path!(), name, "profile", || {
        initialize_with_profile(
            UNSIGNED_TEST_BINARY,
            oxicrypt_hmac::KATS,
            AlgorithmProfile::Cnsa1,
        )
        .unwrap();
        let mut refused = 0;
        each_mac!(profile_refuses(&mut refused));
        assert_eq!(refused, 10);
        new_returns::<oxicrypt_hmac::HmacSha384>(Error::InvalidInput);
    });
}

/// The MAC of `msg` under `key`, by `Hmac::new` and `finalize_into`.
fn mac<T: Mac>(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = T::gated(key).unwrap();
    mac.feed(msg);
    let mut out = pattern_out::<T>();
    mac.into(&mut out).unwrap();
    out
}

fn refused_lengths<T: Mac>() {
    for len in [0, 13, 65_537] {
        let error = T::gated(&counting(len)).err();
        assert_eq!(error, Some(Error::InvalidInput), "{} {len}", T::NAME);
    }
}

/// The MAC under a key of each recorded length is the one the independent
/// generator computed.
fn accepted_lengths<T: Mac>() {
    let entry = recorded(T::ROW);
    let lengths = [14, T::BLOCK, T::BLOCK + 1, 4 * T::BLOCK, 65_536];
    let cases: Vec<&str> = entry.split("\"key_len\": ").skip(1).collect();
    assert_eq!(cases.len(), lengths.len(), "{}", T::NAME);
    for (len, case) in lengths.into_iter().zip(cases) {
        assert!(case.starts_with(&format!("{len},")), "{} {len}", T::NAME);
        let expected = hex(field(case, "\"mac\": \"", '"'));
        assert_eq!(expected.len(), T::LEN);
        assert_eq!(
            mac::<T>(&counting(len), &counting(100)),
            expected,
            "{} {len}",
            T::NAME
        );
    }
}

/// The MAC of each NIST case whose key has one of those lengths begins with
/// the bytes NIST gives.
fn nist_lengths<T: Mac>(cases: &str, compared: &mut usize) {
    let algorithm = format!(
        "\"algorithm\": \"{}\"",
        T::ROW
            .replacen("HMAC_SHA_", "HMAC-SHA-", 1)
            .replacen("HMAC_SHA2_", "HMAC-SHA2-", 1)
            .replacen("HMAC_SHA3_", "HMAC-SHA3-", 1)
            .replace('_', "/")
    );
    for case in cases.split("\"algorithm\"").skip(1) {
        let case = format!("\"algorithm\"{case}");
        if !case.starts_with(&algorithm) {
            continue;
        }
        let [key, msg, expected] =
            ["key", "msg", "mac"].map(|name| hex(field(&case, &format!("\"{name}\": \""), '"')));
        assert!(!expected.is_empty());
        assert!(
            mac::<T>(&key, &msg).starts_with(&expected),
            "{} {}",
            T::NAME,
            key.len()
        );
        *compared += 1;
    }
}

#[test]
fn keys_of_14_to_65536_bytes_are_accepted() {
    ensure_initialized();
    assert_eq!(each_mac!(refused_lengths()), 11);
    assert_eq!(each_mac!(accepted_lengths()), 11);

    let cases = vendored("acvp-server/gen-val/json-files/HMAC-key-lengths/kat-slice.json");
    let mut compared = 0;
    each_mac!(nist_lengths(&cases, &mut compared));
    assert_eq!(compared, cases.matches("\"tcId\"").count());
    assert_eq!(compared, 18);
}
