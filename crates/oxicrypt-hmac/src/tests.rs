//! Tests of the contract the eleven variants share, and of the self-tests.

use crate::common::{
    Check, Counted, FAILED, Mac, PATTERN, UNSIGNED_TEST_BINARY, changed_at, counting, each_counted,
    each_mac, ensure_initialized, fed, field, hex, isolated_case, pattern_out, recorded, vendored,
};
use crate::{HmacSha3_256, HmacSha256, MacError, vector_self_test};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, initialize_with_tests, require_self_test_started_token,
};
use oxicrypt_sha::seam::{Checkpoint, Wipe, admissions, all_calls, fail_module_at, wipes};
use std::format;
use std::vec;
use std::vec::Vec;

fn name_of<T: Mac>(names: &mut Vec<&'static str>) {
    names.push(T::NAME);
}

#[test]
fn every_alias_is_a_variant() {
    let mut names = Vec::new();
    assert_eq!(each_mac!(name_of(&mut names)), 11);
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), 11);
}

// ----------------------------------------------------------------------
// Output
// ----------------------------------------------------------------------

/// Fails the module at the release checkpoint of `finalize_into`.
fn release_check_case<T: Mac>(count: &mut usize) {
    isolated_case(module_path!(), "final_state_check", T::NAME, || {
        ensure_initialized();
        let mut out = pattern_out::<T>();
        let mac = fed::<T>();
        let start = all_calls();
        mac.into(&mut out).unwrap();
        let made = all_calls() - start;
        assert!(made > 0);
        assert_eq!(out, T::VECTOR[2]);

        let mut out = pattern_out::<T>();
        let mac = fed::<T>();
        fail_module_at(Checkpoint::Release);
        let start = all_calls();
        assert_eq!(mac.into(&mut out), Err(FAILED));
        // The check comes after the last compression.
        assert_eq!(all_calls() - start, made);
        assert_eq!(out, vec![0; T::LEN]);
    });
    *count += 1;
}

/// During the self-tests, on the thread running them, the entry check admits
/// `finalize_into` and its release check refuses.
fn release_check_in_self_test<T: Mac>() {
    let mut out = pattern_out::<T>();
    assert_eq!(
        fed::<T>().into(&mut out),
        Err(Error::NotOperational {
            current: State::SelfTest
        })
    );
    assert_eq!(out, vec![0; T::LEN], "{}", T::NAME);
}

fn release_check_entry() -> Result<(), SelfTestFailure> {
    assert_eq!(each_mac!(release_check_in_self_test()), 11);
    Ok(())
}

#[test]
fn final_state_check() {
    let mut count = 0;
    each_mac!(release_check_case(&mut count));
    assert_eq!(count, 11);

    isolated_case(module_path!(), "final_state_check", "self-test", || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "release check in SelfTest",
                run: release_check_entry,
            }],
        )
        .unwrap();
    });
}

/// Fails the module at `at` while each keying form absorbs the key.
fn key_refusal_case<T: Mac>(at: Checkpoint, count: &mut usize) {
    for form in ["new", "new_internal", "set_key"] {
        let case = format!("{} {form} {at:?}", T::NAME);
        let name = "module_failure_while_keying_is_reported";
        isolated_case(module_path!(), name, &case, || {
            ensure_initialized();
            let started = require_self_test_started_token().unwrap();
            let key = T::VECTOR[0];
            // The control: the same key is accepted without the fault.
            let mut mac = T::unkeyed();
            let before = wipes(Wipe::Object);
            assert_eq!(mac.key(key), Ok(()));
            let accepted = wipes(Wipe::Object) - before;

            fail_module_at(at);
            match form {
                "new" => assert_eq!(T::gated(key).err(), Some(FAILED)),
                "new_internal" => assert_eq!(T::internal(key).err(), Some(FAILED)),
                _ => {
                    let mut mac = T::unkeyed();
                    let before = wipes(Wipe::Object);
                    assert_eq!(mac.key(key), Err(FAILED));
                    // One wipe by each hash that refuses, then one of each
                    // of the two states.
                    let refusals = if at == Checkpoint::InnerKey { 2 } else { 1 };
                    assert_eq!(wipes(Wipe::Object) - before, accepted + refusals + 2);
                    assert_eq!(mac.phase_name(), "unkeyed");
                    assert_eq!(mac.states(), T::unkeyed().states());
                    let mut out = pattern_out::<T>();
                    let refused = Err(Error::InvalidInput);
                    assert_eq!(mac.in_place(&started, &mut out), refused);
                    assert_eq!(out, pattern_out::<T>());
                }
            }
        });
        *count += 1;
    }
}

/// A module that fails before the inner or before the outer hash absorbs the
/// padded key: the keying call returns the refusal, both hash states are
/// zeroized, and the object is unkeyed and gives no output.
#[test]
fn module_failure_while_keying_is_reported() {
    let mut count = 0;
    for at in [Checkpoint::InnerKey, Checkpoint::OuterKey] {
        each_mac!(key_refusal_case(at, &mut count));
    }
    assert_eq!(count, 2 * 11 * 3);
}

/// The three output forms give the MAC of the vector, whether the message
/// goes in as one update or as three.
fn output_forms_agree<T: Mac>() {
    let started = require_self_test_started_token().unwrap();
    let [key, msg, expected] = T::VECTOR;
    for parts in [&[msg][..], &[&msg[..1], &msg[1..20], &msg[20..]]] {
        let absorbed = || {
            let mut mac = T::gated(key).unwrap();
            for part in parts {
                mac.feed(part);
            }
            mac
        };
        let mut out = pattern_out::<T>();
        absorbed().into(&mut out).unwrap();
        assert_eq!(out, expected, "{}", T::NAME);
        let mut out = pattern_out::<T>();
        absorbed().into_with(&started, &mut out).unwrap();
        assert_eq!(out, expected, "{}", T::NAME);
        let mut out = pattern_out::<T>();
        absorbed().in_place(&started, &mut out).unwrap();
        assert_eq!(out, expected, "{}", T::NAME);
    }
}

#[test]
fn finalize_into_matches_vectors() {
    ensure_initialized();
    assert_eq!(each_mac!(output_forms_agree()), 11);
}

/// An update over several blocks reads the module state once.
fn update_reads_once<T: Mac>() {
    let mut mac = T::gated(T::VECTOR[0]).unwrap();
    let before = admissions();
    mac.feed(&vec![PATTERN; 3 * T::BLOCK]);
    assert_eq!(admissions() - before, 1, "{}", T::NAME);
}

#[test]
fn update_reads_the_module_state_once() {
    ensure_initialized();
    assert_eq!(each_mac!(update_reads_once()), 11);
}

/// One object keyed, used and zeroized where it lies.
fn in_place_life_cycle<T: Mac>() {
    let started = require_self_test_started_token().unwrap();
    let [key, msg, expected] = T::VECTOR;
    let mut mac = T::unkeyed();
    mac.key(key).unwrap();
    mac.feed(msg);
    let mut out = pattern_out::<T>();
    mac.in_place(&started, &mut out).unwrap();
    assert_eq!(out, expected, "{}", T::NAME);
    assert!(mac.reads_zero(), "{}", T::NAME);
    assert_eq!(mac.key(key), Err(Error::InvalidInput), "{}", T::NAME);
}

#[test]
fn set_key_life_cycle() {
    ensure_initialized();
    assert_eq!(each_mac!(in_place_life_cycle()), 11);
}

fn drop_wipes<T: Mac>() {
    let mac = fed::<T>();
    assert!(!mac.reads_zero());
    let before = wipes(Wipe::Object);
    drop(mac);
    assert_eq!(wipes(Wipe::Object), before + 2, "{}", T::NAME);
}

/// The crate forbids the unsafe code that reading a dropped object needs.
/// The wipe counter stands in: a hash state's destructor counts its wipe only
/// when the state reads zero after it.
#[test]
fn drop_zeroizes_state() {
    ensure_initialized();
    assert_eq!(each_mac!(drop_wipes()), 11);
}

/// The inner hash reads `bytes` as its count, that modulo the block length
/// as its buffer fill and a buffer of zeros. Its chaining value and the
/// outer hash are those of the message absorbed before.
fn preset_reads_back<T: Counted>() {
    let b = T::BLOCK as u64;
    for bytes in [0, 1, b - 1, b, 3 * b + 5, T::HASH_BOUND - b] {
        let mut mac = fed::<T>();
        let [(chaining, buffer, ..), outer] = mac.states();
        assert_ne!(buffer, vec![0; T::BLOCK], "{}", T::NAME);
        mac.preset(bytes);
        let fill = usize::try_from(bytes % b).unwrap();
        let inner = (chaining, vec![0; T::BLOCK], fill, bytes);
        assert_eq!(mac.states(), [inner, outer], "{} {bytes}", T::NAME);
    }
}

#[test]
fn hmac_preset_reaches_inner_hash() {
    ensure_initialized();
    assert_eq!(each_counted!(preset_reads_back()), 7);
}

// ----------------------------------------------------------------------
// Verification
// ----------------------------------------------------------------------

/// The refusal a verify function gives for an input or an object it does not
/// accept.
const REFUSED: Result<(), MacError> = Err(MacError::Module(Error::InvalidInput));

/// `verify`, and `verify_in_place` with a check of what it leaves.
fn verify_forms<T: Mac>() -> [Check<T>; 2] {
    [T::check, |mut object, mac| {
        let answer = object.check_in_place(mac);
        assert!(object.reads_zero(), "{}", T::NAME);
        assert_eq!(object.phase_name(), "refused", "{}", T::NAME);
        answer
    }]
}

fn answers<T: Mac>(changed: &mut usize) {
    for form in verify_forms::<T>() {
        assert_eq!(form(fed::<T>(), T::VECTOR[2]), Ok(()), "{}", T::NAME);
        // Under Miri the first and the last byte, in every variant.
        let step = if cfg!(miri) { T::LEN - 1 } else { 1 };
        for at in (0..T::LEN).step_by(step) {
            assert_eq!(
                form(fed::<T>(), &changed_at::<T>(at)),
                Err(MacError::Mismatch),
                "{} byte {at}",
                T::NAME
            );
            *changed += 1;
        }
    }
}

#[test]
fn hmac_verify_accepts_the_mac_and_no_changed_byte() {
    ensure_initialized();
    let mut changed = 0;
    assert_eq!(each_mac!(answers(&mut changed)), 11);
    // Two functions, over the 424 bytes of the eleven MACs.
    let bytes = if cfg!(miri) { 11 * 2 } else { 424 };
    assert_eq!(changed, 2 * bytes);
}

/// A key of 13 bytes, which `new` refuses before a verify function runs, and
/// the shortest one accepted.
fn key_minimum<T: Mac>() {
    let [key, msg, mac] = T::VECTOR;
    assert_eq!(key.len(), crate::MIN_KEY, "{}", T::NAME);
    for form in verify_forms::<T>() {
        let verified = |key: &[u8]| {
            let mut object = T::gated(key)?;
            object.feed(msg);
            form(object, mac)
        };
        assert_eq!(verified(&key[..13]), REFUSED, "{}", T::NAME);
        assert_eq!(verified(key), Ok(()), "{}", T::NAME);
    }
}

#[test]
fn hmac_verify_refuses_a_short_key() {
    ensure_initialized();
    assert_eq!(each_mac!(key_minimum()), 11);
}

/// The longest message is verified, and one of a byte more is refused.
fn message_bound<T: Counted>() {
    let started = require_self_test_started_token().unwrap();
    let absorbed = |over: usize| {
        let mut object = fed::<T>();
        object.preset(T::HASH_BOUND - T::BLOCK as u64);
        object.feed(&counting(T::BLOCK + over));
        object
    };
    let mut mac = pattern_out::<T>();
    absorbed(0).into_with(&started, &mut mac).unwrap();
    for form in verify_forms::<T>() {
        assert_eq!(form(absorbed(0), &mac), Ok(()), "{}", T::NAME);
        assert_eq!(form(absorbed(1), &mac), REFUSED, "{}", T::NAME);
    }
}

#[test]
fn hmac_verify_refuses_a_message_past_the_bound() {
    ensure_initialized();
    assert_eq!(each_counted!(message_bound()), 7);
}

/// An object without a key, one updated without a key, and one each call
/// that ends an object has ended.
fn unusable_objects<T: Mac>() {
    let started = require_self_test_started_token().unwrap();
    let mac = T::VECTOR[2];
    for form in verify_forms::<T>() {
        assert_eq!(form(T::unkeyed(), mac), REFUSED, "{}", T::NAME);
        let mut updated = T::unkeyed();
        updated.feed(T::VECTOR[1]);
        assert_eq!(form(updated, mac), REFUSED, "{}", T::NAME);

        let mut finalized = fed::<T>();
        finalized
            .in_place(&started, &mut pattern_out::<T>())
            .unwrap();
        assert_eq!(form(finalized, mac), REFUSED, "{}", T::NAME);

        for first in [mac.to_vec(), changed_at::<T>(0)] {
            let mut verified = fed::<T>();
            let answer = verified.check_in_place(&first);
            assert_eq!(answer.is_ok(), first == mac, "{}", T::NAME);
            assert_eq!(verified.key(T::VECTOR[0]), Err(Error::InvalidInput));
            verified.feed(T::VECTOR[1]);
            assert_eq!(form(verified, mac), REFUSED, "{}", T::NAME);
        }
    }
}

#[test]
fn hmac_verify_refuses_an_unkeyed_or_finalized_object() {
    ensure_initialized();
    assert_eq!(each_mac!(unusable_objects()), 11);
}

/// The wipes that `call` counts, of computed MACs and of hash states.
fn wiped_by(call: impl FnOnce()) -> [u64; 2] {
    let counted = || [wipes(Wipe::ComputedMac), wipes(Wipe::Object)];
    let before = counted();
    call();
    let after = counted();
    [after[0] - before[0], after[1] - before[1]]
}

fn verify_wipes<T: Mac>() {
    let mac = T::VECTOR[2];
    let other = changed_at::<T>(T::LEN - 1);
    for form in verify_forms::<T>() {
        // Making the MAC wipes the same hash states and computes no MAC of
        // its own.
        let object = fed::<T>();
        let [none, states] = wiped_by(|| object.into(&mut pattern_out::<T>()).unwrap());
        assert_eq!(none, 0, "{}", T::NAME);
        for (received, answer) in [(mac, Ok(())), (&other, Err(MacError::Mismatch))] {
            let object = fed::<T>();
            let wiped = wiped_by(|| assert_eq!(form(object, received), answer));
            assert_eq!(wiped, [1, states], "{} {answer:?}", T::NAME);
        }
        // No MAC was written to the local: the count shows only that the
        // destructor ran.
        let object = T::unkeyed();
        let [refused, _] = wiped_by(|| assert_eq!(form(object, mac), REFUSED));
        assert_eq!(refused, 1, "{}", T::NAME);
    }
}

/// The count moves only when the local reads zero after its destructor, so a
/// local that keeps the MAC it computed is not counted.
#[test]
fn hmac_verify_wipes_the_computed_mac() {
    ensure_initialized();
    assert_eq!(each_mac!(verify_wipes()), 11);
}

#[test]
fn hmac_verify_errors_are_told_apart() {
    let refusal = MacError::from(FAILED);
    assert_eq!(refusal, MacError::Module(FAILED));
    assert_ne!(refusal, MacError::Mismatch);
    assert_eq!(
        format!("{}", MacError::Mismatch),
        "the MAC did not verify; the message or the MAC was modified, or the key is wrong"
    );
    assert_eq!(
        format!("{refusal}"),
        format!("the module refused the operation: {FAILED}")
    );
}

// ----------------------------------------------------------------------
// Keys
// ----------------------------------------------------------------------

/// The line of `row` in `section` of `vendor/nist/MANIFEST.toml`.
fn manifest_row<'a>(manifest: &'a str, section: &str, row: &str) -> &'a str {
    let (_, rest) = manifest.split_once(&format!("\n[{section}]\n")).unwrap();
    rest.split("\n[")
        .next()
        .unwrap()
        .lines()
        .find(|line| line.starts_with(&format!("{row} = ")))
        .unwrap()
}

/// The MAC of the ACVP-Server case that anchors the vector of `T`, whose key
/// is one byte.
fn one_byte_key<T: Mac>() {
    let started = require_self_test_started_token().unwrap();
    let manifest = vendored("MANIFEST.toml");
    let row = manifest_row(&manifest, "acvp_server.hmac", T::ROW);
    let file = vendored(&format!(
        "acvp-server/gen-val/json-files/{}/kat-slice.json",
        field(row, "dir = \"", '"')
    ));
    let [key, msg, expected] =
        ["key", "msg", "mac"].map(|name| hex(field(&file, &format!("\"{name}\": \""), '"')));
    assert_eq!(key.len(), 1, "{}", T::NAME);
    assert_eq!(
        field(row, "mac_bits = ", ',').parse(),
        Ok(expected.len() * 8)
    );

    let mut mac = T::internal(&key).unwrap();
    mac.feed(&msg);
    let mut out = pattern_out::<T>();
    mac.into_with(&started, &mut out).unwrap();
    assert_eq!(out[..expected.len()], expected, "{}", T::NAME);
    assert_eq!(T::gated(&key).err(), Some(Error::InvalidInput));
}

#[test]
fn new_internal_takes_any_key_length() {
    ensure_initialized();
    assert_eq!(each_mac!(one_byte_key()), 11);
}

#[test]
fn new_internal_takes_an_empty_key() {
    ensure_initialized();
    let mut macs = [[PATTERN; 20], [0; 20]];
    for out in &mut macs {
        let mac = crate::HmacSha1::new_internal(&[]).unwrap();
        mac.finalize_into(out).unwrap();
    }
    assert_eq!(macs[0], macs[1]);
}

#[test]
fn hmac_sha256_long_key_rfc4231_test_case_6() {
    // RFC 4231 §4.7: Key = 0xaa * 131 (> B=64 so the H(K) path
    // engages). Data = "Test Using Larger Than Block-Size Key -
    // Hash Key First". Expected MAC verified via OpenSSL.
    ensure_initialized();
    let key = [0xaa_u8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";

    let expected: [u8; 32] = [
        0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5, 0xb7,
        0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f, 0x0e, 0xe3,
        0x7f, 0x54,
    ];

    let mut m = HmacSha256::new(&key).unwrap();
    m.update(data);
    let mut out = [0; 32];
    m.finalize_into(&mut out).unwrap();
    assert_eq!(out, expected);
}

#[test]
fn hmac_sha3_256_long_key() {
    // The 131-byte key is shorter than B = 136, so it is zero-padded,
    // not hashed. Expected MAC verified via OpenSSL.
    ensure_initialized();
    let key = [0xaa_u8; 131];
    let data = b"Test Using Larger Than Block-Size Key - Hash Key First";

    let expected: [u8; 32] = [
        0xed, 0x73, 0xa3, 0x74, 0xb9, 0x6c, 0x00, 0x52, 0x35, 0xf9, 0x48, 0x03, 0x2f, 0x09, 0x67,
        0x4a, 0x58, 0xc0, 0xce, 0x55, 0x5c, 0xfc, 0x1f, 0x22, 0x3b, 0x02, 0x35, 0x65, 0x60, 0x31,
        0x2c, 0x3b,
    ];

    let mut m = HmacSha3_256::new(&key).unwrap();
    m.update(data);
    let mut out = [0; 32];
    m.finalize_into(&mut out).unwrap();
    assert_eq!(out, expected);
}

// ----------------------------------------------------------------------
// Self-tests
// ----------------------------------------------------------------------

/// Runs a self-test over a key, a message and an expected MAC.
type Run = fn(&[u8], &[u8], &[u8]) -> Result<(), SelfTestFailure>;

/// A self-test of [`crate::KATS`].
struct Cast {
    /// The name of its vector's row in `vendor/nist/MANIFEST.toml`.
    row: &'static str,
    /// The length of the whole MAC.
    len: usize,
    key: &'static [u8],
    msg: &'static [u8],
    mac: &'static [u8],
    run: Run,
}

macro_rules! cast {
    ($type:ident, $hash:ty, $b:literal, $l:literal) => {
        Cast {
            row: <crate::$type>::ROW,
            len: <crate::$type>::LEN,
            key: <crate::$type>::VECTOR[0],
            msg: <crate::$type>::VECTOR[1],
            mac: <crate::$type>::VECTOR[2],
            run: |key, msg, mac| {
                vector_self_test::<$hash, $b, $l>(key, msg, mac.try_into().unwrap())
            },
        }
    };
}

const CASTS: [Cast; 11] = [
    cast!(HmacSha1, oxicrypt_sha::Sha1, 64, 20),
    cast!(HmacSha224, oxicrypt_sha::Sha224, 64, 28),
    cast!(HmacSha256, oxicrypt_sha::Sha256, 64, 32),
    cast!(HmacSha384, oxicrypt_sha::Sha384, 128, 48),
    cast!(HmacSha512, oxicrypt_sha::Sha512, 128, 64),
    cast!(HmacSha512_224, oxicrypt_sha::Sha512_224, 128, 28),
    cast!(HmacSha512_256, oxicrypt_sha::Sha512_256, 128, 32),
    cast!(HmacSha3_224, oxicrypt_sha::sha3::Sha3_224, 144, 28),
    cast!(HmacSha3_256, oxicrypt_sha::sha3::Sha3_256, 136, 32),
    cast!(HmacSha3_384, oxicrypt_sha::sha3::Sha3_384, 104, 48),
    cast!(HmacSha3_512, oxicrypt_sha::sha3::Sha3_512, 72, 64),
];

/// Each key is the shortest one `new` accepts, and each expected value is a
/// whole MAC.
#[test]
fn cast_shapes() {
    assert_eq!(crate::KATS.len(), 11);
    for cast in &CASTS {
        assert_eq!(cast.key.len(), 14, "{}", cast.row);
        assert_eq!(cast.key.len(), crate::MIN_KEY, "{}", cast.row);
        assert!(cast.msg.len() >= 28, "{}", cast.row);
        assert_eq!(cast.mac.len(), cast.len, "{}", cast.row);
    }
}

#[test]
fn every_cast_passes() {
    ensure_initialized();
    for kat in crate::KATS {
        assert_eq!((kat.run)(), Ok(()), "{}", kat.name);
    }
}

#[test]
fn cast_fails_on_any_flipped_byte() {
    ensure_initialized();
    for cast in &CASTS {
        let run = |mac: &[u8]| (cast.run)(cast.key, cast.msg, mac);
        assert_eq!(run(cast.mac), Ok(()), "{}", cast.row);
        // Under Miri the first and the last byte, in every variant.
        let step = if cfg!(miri) { cast.mac.len() - 1 } else { 1 };
        for at in (0..cast.mac.len()).step_by(step) {
            let mut mac = cast.mac.to_vec();
            mac[at] ^= 0x01;
            assert_eq!(run(&mac), Err(SelfTestFailure), "{} byte {at}", cast.row);
        }
    }
}

/// Each compiled vector is the one in the file of the independent generator,
/// and the entry of [`crate::KATS`] at its place is named after the
/// ACVP-Server case that anchors the generator for that variant.
#[test]
fn cast_constants_are_the_generated_vectors() {
    let manifest = vendored("MANIFEST.toml");
    assert_eq!(crate::KATS.len(), CASTS.len());
    for (cast, kat) in CASTS.iter().zip(crate::KATS) {
        let entry = recorded(cast.row);
        for (name, compiled) in [("key", cast.key), ("msg", cast.msg), ("mac", cast.mac)] {
            let value = hex(field(&entry, &format!("\"{name}\": \""), '"'));
            assert_eq!(value, compiled, "{} {name}", cast.row);
        }

        let anchor = manifest_row(&manifest, "independent.hmac", cast.row);
        assert_eq!(
            field(anchor, "anchor = \"", '"'),
            format!("acvp_server.hmac.{}", cast.row)
        );
        let id = field(anchor, "tcId = ", '}');
        let source = manifest_row(&manifest, "acvp_server.hmac", cast.row);
        assert_eq!(field(source, "tcId = ", ','), id, "{}", cast.row);
        let dir = field(source, "dir = \"", '"');
        // `HMAC_SHA2_512_224` is the row of HMAC-SHA-512/224, and
        // `HMAC_SHA3_224` that of HMAC-SHA3-224.
        let algorithm = cast
            .row
            .replacen("HMAC_SHA_", "HMAC-SHA-", 1)
            .replacen("HMAC_SHA2_", "HMAC-SHA-", 1)
            .replacen("HMAC_SHA3_", "HMAC-SHA3-", 1)
            .replace('_', "/");
        assert_eq!(
            kat.name,
            format!("{algorithm} KAT (independent vector, anchor ACVP-Server {dir} tcId {id})")
        );
    }
}
