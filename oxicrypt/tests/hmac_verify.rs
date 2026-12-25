//! The seven `Module::hmac_<hash>_verify` and `Hmac::verify` against the
//! signed library: the answers for the right MAC and for others, the refusals,
//! and, with functions of the test's own in place of the library's, what each
//! method passes to its C function and the result of each code it can return.
//!
//! A verified [`oxicrypt::Hmac`] cannot be used again: its rustdoc has the
//! `compile_fail` test.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use common::hash_family::{MACS, Mac, MacVector, mac_vectors};
use common::init;
use oxicrypt::{Error, Hmac, Module, Profile};

/// A handle for `row` that has absorbed `message` in two parts.
fn fed(m: Module, row: &Mac, key: &[u8], message: &[u8]) -> Hmac {
    let mut hmac = m.hmac(row.kind, key).unwrap();
    let (first, second) = message.split_at(message.len().min(3));
    hmac.update(first).unwrap();
    hmac.update(second).unwrap();
    hmac
}

/// The MAC of `message` under `key`, whole.
fn mac_of(m: Module, row: &Mac, key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = vec![0; row.len];
    (row.into)(m, key, message, &mut mac).unwrap();
    mac
}

/// The answer of the one-call method and that of a handle.
fn answers(m: Module, row: &Mac, key: &[u8], message: &[u8], mac: &[u8]) -> [Result<(), Error>; 2] {
    [
        (row.verify)(m, key, message, mac),
        fed(m, row, key, message).verify(mac),
    ]
}

/// Over the published vectors of each HMAC. A method that calls the function
/// of another hash, or passes the key for the message, refuses the right MAC;
/// one that reads only part of the MAC, or drops the answer, accepts a changed
/// one.
#[test]
fn verifies_the_mac_and_no_changed_byte() {
    let m = init(Profile::Unrestricted).unwrap();
    for row in &MACS {
        let name = row.name;
        let mut vectors = mac_vectors(row);
        for MacVector { key, message, mac } in &mut vectors {
            assert_ne!(key, message, "{name}: exchanged arguments would not show");
            let whole = mac_of(m, row, key, message);
            assert_eq!(whole[..mac.len()], mac[..], "{name}: the published MAC");
            assert_eq!(answers(m, row, key, message, &whole), [Ok(()), Ok(())]);
            *mac = whole;
        }

        let MacVector { key, message, mac } = &vectors[0];
        let mismatch = [Err(Error::TagMismatch), Err(Error::TagMismatch)];
        for at in 0..row.len {
            for bit in [0x01, 0x80] {
                let mut wrong = mac.clone();
                wrong[at] ^= bit;
                let got = answers(m, row, key, message, &wrong);
                assert_eq!(got, mismatch, "{name}, byte {at}");
            }
        }
        let mut other_key = key.clone();
        other_key[0] ^= 1;
        assert_eq!(answers(m, row, &other_key, message, mac), mismatch);
        let mut longer = message.clone();
        longer.push(0);
        assert_eq!(answers(m, row, key, &longer, mac), mismatch);

        // An empty message, which reaches the library as a NULL pointer.
        let empty = mac_of(m, row, key, b"");
        assert_eq!(answers(m, row, key, b"", &empty), [Ok(()), Ok(())]);
        assert_eq!(answers(m, row, key, b"", mac), mismatch);
    }
}

/// The slices are cut from one buffer that starts with the right MAC. A
/// method that passes the MAC's length in place of the slice's own finds the
/// right MAC there and accepts every one of them.
#[test]
fn refuses_a_mac_of_another_length() {
    let m = init(Profile::Unrestricted).unwrap();
    let (key, message) = ([7; 14], b"message");
    for row in &MACS {
        let mut buffer = mac_of(m, row, &key, message);
        buffer.resize(row.len + 256, 0);
        for len in 0..=buffer.len() {
            let hmac = fed(m, row, &key, message);
            assert_eq!(hmac.mac_len(), row.len);
            let expected = if len == row.len {
                Ok(())
            } else {
                Err(Error::InvalidInput)
            };
            assert_eq!(hmac.verify(&buffer[..len]), expected, "{}, {len}", row.name);
        }
    }
}

/// The refusals of the one-call methods. A method that maps a refusal to the
/// answer for a wrong MAC, or calls a function of another service, fails it.
#[test]
fn refuses_a_key_length_and_a_restricted_hash() {
    let m = init(Profile::Unrestricted).unwrap();
    for row in &MACS {
        let mac = mac_of(m, row, &[7; 14], b"message");
        assert_eq!((row.verify)(m, &[7; 14], b"message", &mac), Ok(()));
        for len in [0, 13, 65_537] {
            let got = (row.verify)(m, &vec![7; len], b"message", &mac);
            assert_eq!(got, Err(Error::InvalidInput), "{}, {len}", row.name);
        }
    }
    common::run_in_child("refuses_a_restricted_hash_child");
}

#[test]
#[ignore = "run by refuses_a_key_length_and_a_restricted_hash in a process initialised under Cnsa2"]
fn refuses_a_restricted_hash_child() {
    let m = init(Profile::Cnsa2).unwrap();
    let mut admitted = Vec::new();
    for row in &MACS {
        if ["hmac_sha384", "hmac_sha512"].contains(&row.name) {
            let mac = mac_of(m, row, &[7; 14], b"message");
            assert_eq!(
                answers(m, row, &[7; 14], b"message", &mac),
                [Ok(()), Ok(())]
            );
            admitted.push(row.name);
        } else {
            // The profile comes before the length of the key.
            for key in [&[7; 14][..], &[7; 13]] {
                let got = (row.verify)(m, key, b"message", &vec![0; row.len]);
                assert_eq!(got, Err(Error::AlgorithmRestricted), "{}", row.name);
            }
        }
    }
    assert_eq!(admitted, ["hmac_sha384", "hmac_sha512"]);
}

/// The one-call methods on a library that was never initialised, where no
/// handle can be made.
#[cfg(target_os = "linux")]
#[test]
fn refuses_to_verify_on_a_module_not_operational() {
    common::run_in_child_with_shim(
        "refuses_to_verify_on_a_module_not_operational_child",
        &common::shim_without_init("noinit-hmac-verify"),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by refuses_to_verify_on_a_module_not_operational in a process whose library is not operational"]
fn refuses_to_verify_on_a_module_not_operational_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for row in &MACS {
        // The state comes before the profile and the length of the key.
        for key in [&[7; 14][..], &[7; 13]] {
            let got = (row.verify)(m, key, b"message", &vec![0; row.len]);
            assert_eq!(got, Err(Error::NotOperational), "{}", row.name);
        }
    }
}

/// Stands for the library's functions: each verification returns the code in
/// the environment for the arguments the test below passes, and 98 for any
/// other. The MAC of each one-call function has the byte `id` throughout. The
/// one-call functions are told the length of the message to expect, and take
/// an empty one as NULL alone; the handle's function is told that of the MAC.
/// `oxi_hmac_free` counts its calls in the environment.
#[cfg(target_os = "linux")]
const CODE_SHIM: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int number(const char *name) { return atoi(getenv(name)); }
static int all(const uint8_t *p, uintptr_t len, int byte)
{
    for (uintptr_t i = 0; i < len; i++) if (p[i] != byte) return 0;
    return 1;
}
#define VERIFY(name, len, id) \
    int oxi_hmac_##name##_verify(const uint8_t *k, uintptr_t kn, const uint8_t *d, uintptr_t n, \
                                 const uint8_t *mac) \
    { \
        if (k == NULL || kn != 16 || memcmp(k, "a sixteen b. key", 16) != 0) return 98; \
        if (n != (uintptr_t)number("OXICRYPT_TEST_MESSAGE_LEN")) return 98; \
        if (n == 0 ? d != NULL : n != 7 || d == NULL || memcmp(d, "message", 7) != 0) return 98; \
        if (mac == NULL || !all(mac, len, id)) return 98; \
        return number("OXICRYPT_TEST_CODE"); \
    }
VERIFY(sha256, 32, 0) VERIFY(sha384, 48, 1) VERIFY(sha512, 64, 2)
VERIFY(sha3_224, 28, 3) VERIFY(sha3_256, 32, 4) VERIFY(sha3_384, 48, 5) VERIFY(sha3_512, 64, 6)
static char handle[8];
static int freed;
int oxi_hmac_sha384_new(const uint8_t *k, uintptr_t kn, void **out) { *out = handle; return 0; }
int oxi_hmac_verify(void *h, const uint8_t *mac, uintptr_t mac_len)
{
    if (h != handle || mac == NULL) return 98;
    if (mac_len != (uintptr_t)number("OXICRYPT_TEST_LEN") || !all(mac, mac_len, 9)) return 98;
    return number("OXICRYPT_TEST_CODE");
}
void oxi_hmac_free(void *h)
{
    char text[16];
    snprintf(text, sizeof text, "%d", h == handle ? ++freed : -1);
    setenv("OXICRYPT_TEST_FREED", text, 1);
}
"#;

#[cfg(target_os = "linux")]
#[test]
fn each_verify_code_has_its_result() {
    common::run_in_child_with_shim(
        "each_verify_code_has_its_result_child",
        &common::shim("hmac-verify-codes", CODE_SHIM),
    );
}

/// Each code against its variant, so that one mapped to another shows. For a
/// handle the code decides at every length of the slice, code 1 included: a
/// length the crate checked itself would come ahead of the module state. The
/// handle is freed once, whatever the answer.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_verify_code_has_its_result in a process where a shim stands for the library's functions"]
fn each_verify_code_has_its_result_child() {
    let set = |name: &str, value: i32| {
        // SAFETY: the one test of this process runs alone, so no other thread
        // reads or writes the environment.
        unsafe { std::env::set_var(name, value.to_string()) };
    };
    let m = init(Profile::Cnsa2).unwrap();
    let key = b"a sixteen b. key";
    let mut verified = 0;
    for (code, expected) in [
        (0, Ok(())),
        (22, Err(Error::TagMismatch)),
        (1, Err(Error::NotOperational)),
        (5, Err(Error::InvalidInput)),
        (6, Err(Error::AlgorithmRestricted)),
        (10, Err(Error::NullPointer)),
        (32, Err(Error::Busy)),
        (255, Err(Error::Internal)),
        (99, Err(Error::Unknown(99))),
        (-1, Err(Error::Unknown(-1))),
    ] {
        set("OXICRYPT_TEST_CODE", code);
        for (id, row) in (0..).zip(&MACS) {
            for (message, len) in [(&b"message"[..], 7), (b"", 0)] {
                set("OXICRYPT_TEST_MESSAGE_LEN", len);
                let got = (row.verify)(m, key, message, &vec![id; row.len]);
                assert_eq!(got, expected, "{}, code {code}", row.name);
            }
        }
        for len in [48, 0, 1, 47, 49, 300] {
            set("OXICRYPT_TEST_LEN", len);
            let hmac = m.hmac(oxicrypt::HmacKind::Sha384, key).unwrap();
            let got = hmac.verify(&vec![9; usize::try_from(len).unwrap()]);
            assert_eq!(got, expected, "{len} bytes, code {code}");
            verified += 1;
            let freed = std::env::var("OXICRYPT_TEST_FREED").unwrap();
            assert_eq!(freed, verified.to_string(), "{len} bytes, code {code}");
        }
    }
    // Control: the shim refuses arguments it does not expect, a key and then
    // a message, of another length and of other bytes.
    set("OXICRYPT_TEST_CODE", 0);
    set("OXICRYPT_TEST_MESSAGE_LEN", 7);
    let verify = |key: &[u8], message: &[u8]| (MACS[0].verify)(m, key, message, &[0; 32]);
    assert_eq!(verify(key, b"message"), Ok(()));
    for (key, message) in [
        (&b"a sixteen b. kex"[..], &b"message"[..]),
        (key, b""),
        (key, b"messagf"),
    ] {
        assert_eq!(verify(key, message), Err(Error::Unknown(98)));
    }
}
