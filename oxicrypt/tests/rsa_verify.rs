//! RSA signature verification: against the library with the signatures of the
//! vendored ACVP slices, and against a shim in its place that shows which
//! function the crate calls, what it passes on and what it makes of each
//! status code. A test that needs another profile, a module that is not
//! operational or the shim runs in a process of its own.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use common::{array, init};
use oxicrypt::{Error, Module, Profile, RsaHash};

/// One scheme at one size, over slices.
#[allow(clippy::type_complexity)]
struct Method {
    /// Its C functions are `oxi_rsa_<name>_<hash>`.
    name: &'static str,
    /// The bytes of the modulus and of the signature.
    len: usize,
    verify: fn(Module, RsaHash, &[u8], u64, &[u8], &[u8]) -> Result<(), Error>,
    /// Per hash of [`HASHES`], a file of `RSA-sigVer-FIPS186-5` and the number
    /// of a case in it whose signature is valid.
    valid: [(&'static str, u32); 3],
}

const HASHES: [(RsaHash, &str); 3] = [
    (RsaHash::Sha256, "sha256"),
    (RsaHash::Sha384, "sha384"),
    (RsaHash::Sha512, "sha512"),
];

const METHODS: [Method; 6] = [
    Method {
        name: "pkcs1_v15_verify_2048",
        len: 256,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pkcs1_v15_verify_2048(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("kat-slice.json", 24),
            ("pkcs1-2048-sha384-slice.json", 42),
            ("pkcs1-2048-sha512-slice.json", 4),
        ],
    },
    Method {
        name: "pkcs1_v15_verify_3072",
        len: 384,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pkcs1_v15_verify_3072(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("pkcs1-3072-sha256-slice.json", 42),
            ("pkcs1-3072-sha384-slice.json", 120),
            ("pkcs1-3072-sha512-slice.json", 132),
        ],
    },
    Method {
        name: "pkcs1_v15_verify_4096",
        len: 512,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pkcs1_v15_verify_4096(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("pkcs1-4096-sha256-slice.json", 76),
            ("pkcs1-4096-sha384-slice.json", 186),
            ("pkcs1-4096-sha512-slice.json", 3),
        ],
    },
    Method {
        name: "pss_verify_2048",
        len: 256,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pss_verify_2048(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("pss-2048-sha256-slice.json", 240),
            ("pss-2048-sha384-slice.json", 258),
            ("pss-2048-sha512-slice.json", 5),
        ],
    },
    Method {
        name: "pss_verify_3072",
        len: 384,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pss_verify_3072(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("pss-3072-sha256-slice.json", 4),
            ("pss-3072-sha384-slice.json", 342),
            ("pss-3072-sha512-slice.json", 492),
        ],
    },
    Method {
        name: "pss_verify_4096",
        len: 512,
        verify: |m, hash, n, e, message, s| {
            m.rsa_pss_verify_4096(hash, &array(n), e, message, &array(s))
        },
        valid: [
            ("pss-4096-sha256-slice.json", 384),
            ("pss-4096-sha384-slice.json", 3),
            ("pss-4096-sha512-slice.json", 3),
        ],
    },
];

/// A method and a hash, with a signature they accept.
struct Case {
    method: &'static Method,
    hash: RsaHash,
    name: String,
    n: Vec<u8>,
    e: u64,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl Case {
    fn verify(&self, m: Module, n: &[u8], e: u64, message: &[u8], s: &[u8]) -> Result<(), Error> {
        (self.method.verify)(m, self.hash, n, e, message, s)
    }

    /// The signatures that are not below `n`.
    fn out_of_range(&self) -> [(&'static str, Vec<u8>); 2] {
        [
            ("signature n", self.n.clone()),
            ("the greatest signature", vec![0xFF; self.n.len()]),
        ]
    }

    /// The public keys that are refused.
    fn invalid_keys(&self) -> [(&'static str, Vec<u8>, u64); 7] {
        let last = self.n.len() - 1;
        [
            ("an even n", changed(&self.n, last, 1), self.e),
            ("a short n", changed(&self.n, 0, 0x80), self.e),
            ("e = 0", self.n.clone(), 0),
            ("e = 3", self.n.clone(), 3),
            ("e = 65535", self.n.clone(), 65_535),
            ("e = 65536", self.n.clone(), 65_536),
            ("the greatest even e", self.n.clone(), u64::MAX - 1),
        ]
    }
}

fn cases() -> Vec<Case> {
    const DIR: &str = "RSA-sigVer-FIPS186-5";
    let mut cases = Vec::new();
    for method in &METHODS {
        for ((hash, hash_name), (file, tc_id)) in HASHES.into_iter().zip(method.valid) {
            let e = common::acvp_group(DIR, file, tc_id, "e");
            assert!(e.len() <= 8);
            cases.push(Case {
                method,
                hash,
                name: format!("{} {hash_name}", method.name),
                n: common::acvp_group(DIR, file, tc_id, "n"),
                e: e.iter().fold(0, |e, byte| (e << 8) | u64::from(*byte)),
                message: common::acvp(DIR, file, tc_id, "message"),
                signature: common::acvp(DIR, file, tc_id, "signature"),
            });
        }
    }
    assert_eq!(cases.len(), 18);
    cases
}

fn changed(bytes: &[u8], at: usize, bits: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= bits;
    bytes
}

fn module() -> Module {
    init(Profile::Unrestricted).unwrap()
}

/// Each signature verifies by its own scheme and hash, and by no other of its
/// size.
#[test]
fn rsa_signatures_verify_by_their_scheme_and_hash() {
    let m = module();
    let cases = cases();
    for case in &cases {
        for other in cases.iter().filter(|other| other.n.len() == case.n.len()) {
            let got = other.verify(m, &case.n, case.e, &case.message, &case.signature);
            let expected = if other.name == case.name {
                Ok(())
            } else {
                Err(Error::SignatureInvalid)
            };
            assert_eq!(got, expected, "{} by {}", case.name, other.name);
        }
    }
}

#[test]
fn a_changed_rsa_signature_is_signature_invalid() {
    let m = module();
    for case in &cases() {
        let last = case.signature.len() - 1;
        let signature = changed(&case.signature, last, 1);
        let message = changed(&case.message, case.message.len() - 1, 1);
        for (what, message, signature) in [
            ("signature", &case.message[..], &signature),
            ("signature 0", &case.message, &vec![0; last + 1]),
            // `n` is odd, so this is n - 1.
            ("signature n - 1", &case.message, &changed(&case.n, last, 1)),
            ("message", &message, &case.signature),
            ("empty message", b"", &case.signature),
        ] {
            let got = case.verify(m, &case.n, case.e, message, signature);
            assert_eq!(got, Err(Error::SignatureInvalid), "{}: {what}", case.name);
        }
    }
}

/// An invalid key and a signature out of range, each alone and each with a
/// message the signature is not for.
#[test]
fn an_invalid_rsa_key_or_range_is_invalid_input() {
    let m = module();
    for case in &cases() {
        for message in [&case.message[..], b"another"] {
            for (what, n, e) in case.invalid_keys() {
                let got = case.verify(m, &n, e, message, &case.signature);
                assert_eq!(got, Err(Error::InvalidInput), "{}: {what}", case.name);
            }
            for (what, signature) in case.out_of_range() {
                let got = case.verify(m, &case.n, case.e, message, &signature);
                assert_eq!(got, Err(Error::InvalidInput), "{}: {what}", case.name);
            }
        }
    }
}

// ----- profiles and the module state -----

/// Every call of `case` is refused with `error`, whatever else is wrong: a
/// key that is invalid, a signature out of range, one that does not verify.
fn assert_refused_first(m: Module, case: &Case, error: &Error) {
    let zero = vec![0; case.n.len()];
    for (e, signature) in [
        (case.e, &case.signature),
        (case.e, &zero),
        (case.e, &case.n),
        (3, &case.signature),
        (3, &case.n),
    ] {
        let got = case.verify(m, &case.n, e, &case.message, signature);
        assert_eq!(got.as_ref(), Err(error), "{}, e = {e}", case.name);
    }
}

#[test]
fn profiles_admit_their_rsa_verifications() {
    common::run_in_child("cnsa1_admits_rsa_with_sha384_child");
    common::run_in_child("migration_admits_rsa_with_sha384_child");
    common::run_in_child("cnsa2_admits_no_rsa_child");
}

/// `profile` admits SHA-384 at 3072 and 4096 bits, and refuses the rest.
fn admits_sha384_from_3072_bits(profile: Profile) {
    let m = init(profile).unwrap();
    let mut admitted = 0;
    for case in &cases() {
        if case.hash == RsaHash::Sha384 && case.n.len() > 256 {
            admitted += 1;
            let verify = |e, s: &[u8]| case.verify(m, &case.n, e, &case.message, s);
            let zero = vec![0; case.n.len()];
            assert_eq!(verify(case.e, &case.signature), Ok(()), "{}", case.name);
            let mismatch = Err(Error::SignatureInvalid);
            assert_eq!(verify(case.e, &zero), mismatch, "{}", case.name);
            let invalid = Err(Error::InvalidInput);
            assert_eq!(verify(3, &case.signature), invalid, "{}", case.name);
            assert_eq!(verify(case.e, &case.n), invalid, "{}", case.name);
        } else {
            assert_refused_first(m, case, &Error::AlgorithmRestricted);
        }
    }
    assert_eq!(admitted, 4);
}

#[test]
#[ignore = "run by profiles_admit_their_rsa_verifications in a process of its own"]
fn cnsa1_admits_rsa_with_sha384_child() {
    admits_sha384_from_3072_bits(Profile::Cnsa1);
}

#[test]
#[ignore = "run by profiles_admit_their_rsa_verifications in a process of its own"]
fn migration_admits_rsa_with_sha384_child() {
    admits_sha384_from_3072_bits(Profile::Migration);
}

#[test]
#[ignore = "run by profiles_admit_their_rsa_verifications in a process of its own"]
fn cnsa2_admits_no_rsa_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for case in &cases() {
        assert_refused_first(m, case, &Error::AlgorithmRestricted);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn rsa_on_a_module_not_operational_is_refused() {
    common::run_in_child_with_shim(
        "rsa_on_a_module_not_operational_is_refused_child",
        &common::shim_without_init("rsa-without-init"),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by rsa_on_a_module_not_operational_is_refused in a process where the library is not initialised"]
fn rsa_on_a_module_not_operational_is_refused_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for case in &cases() {
        assert_refused_first(m, case, &Error::NotOperational);
    }
}

// ----- what the crate passes on -----

/// The exponent [`SHIM`] expects, each of its bytes another.
#[cfg(target_os = "linux")]
const E: u64 = 0xFEDC_BA98_7654_3211;

/// The eighteen functions, in place of the library's. Each checks its
/// arguments and answers 98 to any it does not expect, else
/// `OXICRYPT_TEST_CODE`. `OXICRYPT_TEST_CALL` holds the number of calls, the
/// name of the last function called and the message it was given. A message
/// is empty, `message`, or long, with a first byte of 1 and a last byte of 7.
#[cfg(target_os = "linux")]
const SHIM: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int counting_up(const uint8_t *bytes, int n, uint8_t first)
{
    for (int i = 0; i < n; i++)
        if (bytes[i] != (uint8_t)(first + i)) return 0;
    return 1;
}
static int verify(const char *name, int k, const uint8_t *n, uint64_t e, const uint8_t *message,
                  uintptr_t len, const uint8_t *signature)
{
    static int calls;
    char text[128];
    int code = atoi(getenv("OXICRYPT_TEST_CODE"));
    snprintf(text, sizeof text, "%d %s %s %llu", ++calls, name, message ? "bytes" : "NULL",
             (unsigned long long)len);
    setenv("OXICRYPT_TEST_CALL", text, 1);
    if (!counting_up(n, k, 0x10) || !counting_up(signature, k, 0x90)) return 98;
    if (e != 0xFEDCBA9876543211) return 98;
    if (len == 0 || (len == 7 && memcmp(message, "message", 7) == 0)) return code;
    return len > 7 && message[0] == 1 && message[len - 1] == 7 ? code : 98;
}
#define FUNCTION(name, k) \
    int oxi_rsa_##name(const uint8_t *n, uint64_t e, const uint8_t *message, uintptr_t len, \
                       const uint8_t *signature) \
    { return verify(#name, k, n, e, message, len, signature); }
#define HASHES(name, k) FUNCTION(name##_sha256, k) FUNCTION(name##_sha384, k) FUNCTION(name##_sha512, k)
HASHES(pkcs1_v15_verify_2048, 256)
HASHES(pkcs1_v15_verify_3072, 384)
HASHES(pkcs1_v15_verify_4096, 512)
HASHES(pss_verify_2048, 256)
HASHES(pss_verify_3072, 384)
HASHES(pss_verify_4096, 512)
"#;

/// Sets the code [`SHIM`] answers.
#[cfg(target_os = "linux")]
fn set_code(code: i32) {
    // SAFETY: the one test of the process runs alone, so no other thread
    // reads or writes the environment.
    unsafe { std::env::set_var("OXICRYPT_TEST_CODE", code.to_string()) };
}

/// `len` bytes that count up from `first`.
#[cfg(target_os = "linux")]
fn counting_up(first: u8, len: usize) -> Vec<u8> {
    (0..=u8::MAX)
        .cycle()
        .map(|i| first.wrapping_add(i))
        .take(len)
        .collect()
}

/// Each code, from one call of the function of the method and the hash, with
/// what the crate makes of it, and each argument unchanged.
#[cfg(target_os = "linux")]
#[test]
fn each_rsa_code_has_its_result() {
    common::run_in_child_with_shim(
        "each_rsa_code_has_its_result_child",
        &common::shim("rsa-codes", SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_rsa_code_has_its_result in a process where a shim stands for the library's functions"]
fn each_rsa_code_has_its_result_child() {
    let m = init(Profile::Cnsa2).unwrap();
    let mut calls = 0;
    // One byte over 2^8, 2^16 and 2^24, so that a length cut or masked at one
    // of these sizes does not arrive whole.
    let long = [257, 65_537, 16_777_217].map(|len| {
        let mut message = vec![0; len];
        message[0] = 1;
        message[len - 1] = 7;
        message
    });
    for method in &METHODS {
        let (n, signature) = (counting_up(0x10, method.len), counting_up(0x90, method.len));
        for (hash, hash_name) in HASHES {
            let mut verify = |code: i32, message: &[u8]| {
                set_code(code);
                let got = (method.verify)(m, hash, &n, E, message, &signature);
                calls += 1;
                let bytes = if message.is_empty() { "NULL" } else { "bytes" };
                let expected = format!(
                    "{calls} {}_{hash_name} {bytes} {}",
                    method.name,
                    message.len()
                );
                assert_eq!(std::env::var("OXICRYPT_TEST_CALL").unwrap(), expected);
                got
            };
            let name = format!("{} {hash_name}", method.name);
            assert_eq!(verify(0, b"message"), Ok(()), "{name}");
            assert_eq!(verify(0, b""), Ok(()), "{name}");
            for message in &long {
                for (code, result) in [(0, Ok(())), (22, Err(Error::SignatureInvalid))] {
                    assert_eq!(verify(code, message), result, "{name} {}", message.len());
                }
            }
            for (code, error) in [
                (1, Error::NotOperational),
                (3, Error::ConditionalTestFailed),
                (5, Error::InvalidInput),
                (6, Error::AlgorithmRestricted),
                (8, Error::Uninstantiated),
                (10, Error::NullPointer),
                (22, Error::SignatureInvalid),
                (31, Error::RbgTooWeak),
                (32, Error::Busy),
                (33, Error::EntropyUnavailable),
                (35, Error::RbgOutputRejected),
                (255, Error::Internal),
                (99, Error::Unknown(99)),
                (-1, Error::Unknown(-1)),
            ] {
                assert_eq!(verify(code, b"message"), Err(error), "{name} {code}");
            }
        }
    }
}

/// The crate refuses nothing itself: arguments [`SHIM`] does not expect reach
/// it, and its 98, which the crate makes nowhere, comes back.
#[cfg(target_os = "linux")]
#[test]
fn the_library_decides_every_rsa_refusal() {
    common::run_in_child_with_shim(
        "the_library_decides_every_rsa_refusal_child",
        &common::shim("rsa-library-decides", SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by the_library_decides_every_rsa_refusal in a process where a shim stands for the library's functions"]
fn the_library_decides_every_rsa_refusal_child() {
    let m = init(Profile::Cnsa2).unwrap();
    set_code(0);
    let refused = Err(Error::Unknown(98));
    for case in &cases() {
        for message in [&b""[..], b"another", &case.message] {
            for (what, n, e) in case.invalid_keys() {
                let got = case.verify(m, &n, e, message, &case.signature);
                assert_eq!(got, refused, "{}: {what}", case.name);
            }
            for (what, signature) in case.out_of_range() {
                let got = case.verify(m, &case.n, case.e, message, &signature);
                assert_eq!(got, refused, "{}: {what}", case.name);
            }
        }
    }
}
