//! The RSA verification functions of the C interface, `oxi_rsa_*_verify_*`:
//! the code of each refusal and answer, and the order in which they come.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::ffi::c_int;
use core::ptr::{null, without_provenance};

use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_module::{AlgorithmProfile, KatEntry, State, initialize_with_profile, state};
use oxicrypt_rsa::RsaPrivateKey2048;
use oxicrypt_rsa::rsa3072::RsaPrivateKey3072;
use oxicrypt_rsa::rsa4096::RsaPrivateKey4096;

use crate::error::OxiResult as R;
use crate::test_process::{case_in_own_process, in_own_process};
use crate::{
    oxi_rsa_pkcs1_v15_verify_2048_sha256, oxi_rsa_pkcs1_v15_verify_3072_sha256,
    oxi_rsa_pkcs1_v15_verify_4096_sha256, oxi_rsa_pss_verify_2048_sha256,
    oxi_rsa_pss_verify_3072_sha256, oxi_rsa_pss_verify_4096_sha256,
};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const NULL: c_int = R::NullPointer as c_int;
const MISMATCH: c_int = R::TagMismatch as c_int;

const TOO_LONG: usize = isize::MAX.unsigned_abs() + 1;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Verify = unsafe extern "C" fn(*const u8, u64, *const u8, usize, *const u8) -> c_int;

/// A function, a vendored file and the number of a case in it whose signature
/// the function accepts.
const FUNCTIONS: [(&str, Verify, &str, u32); 6] = [
    (
        "PKCS 2048",
        oxi_rsa_pkcs1_v15_verify_2048_sha256,
        "kat-slice.json",
        24,
    ),
    (
        "PKCS 3072",
        oxi_rsa_pkcs1_v15_verify_3072_sha256,
        "pkcs1-3072-sha256-slice.json",
        42,
    ),
    (
        "PKCS 4096",
        oxi_rsa_pkcs1_v15_verify_4096_sha256,
        "pkcs1-4096-sha256-slice.json",
        76,
    ),
    (
        "PSS 2048",
        oxi_rsa_pss_verify_2048_sha256,
        "pss-2048-sha256-slice.json",
        240,
    ),
    (
        "PSS 3072",
        oxi_rsa_pss_verify_3072_sha256,
        "pss-3072-sha256-slice.json",
        4,
    ),
    (
        "PSS 4096",
        oxi_rsa_pss_verify_4096_sha256,
        "pss-4096-sha256-slice.json",
        384,
    ),
];

/// One of the functions with a signature it accepts.
struct Function {
    name: &'static str,
    verify: Verify,
    n: Vec<u8>,
    e: u64,
    message: Vec<u8>,
    signature: Vec<u8>,
}

impl Function {
    /// Calls the function with whole ranges.
    fn call(&self, n: &[u8], e: u64, message: &[u8], signature: &[u8]) -> c_int {
        assert_eq!((n.len(), signature.len()), (self.n.len(), self.n.len()));
        let (n, signature) = (n.as_ptr(), signature.as_ptr());
        self.call_raw(n, e, message.as_ptr(), message.len(), signature)
    }

    fn call_raw(
        &self,
        n: *const u8,
        e: u64,
        message: *const u8,
        len: usize,
        signature: *const u8,
    ) -> c_int {
        // SAFETY: every caller passes NULL, a range the function refuses
        // before it is read, or a range of a live buffer of the length the
        // function reads, which no thread writes.
        unsafe { (self.verify)(n, e, message, len, signature) }
    }
}

fn functions() -> Vec<Function> {
    FUNCTIONS
        .iter()
        .map(|&(name, verify, file, case)| {
            let path = format!(
                "{}/../../vendor/nist/acvp-server/gen-val/json-files/RSA-sigVer-FIPS186-5/{file}",
                env!("CARGO_MANIFEST_DIR")
            );
            let text = std::fs::read_to_string(path).unwrap();
            // The key of a group stands before its cases, and the message and
            // the signature of a case after its number.
            let (before, after) = text.split_once(&format!("\"tcId\": {case},")).unwrap();
            let value = |text: &str| hex(text.split('"').next().unwrap());
            let key = |name| value(before.rsplit_once(&format!("\"{name}\": \"")).unwrap().1);
            let of_case = |name| value(after.split_once(&format!("\"{name}\": \"")).unwrap().1);
            let e = key("e")
                .into_iter()
                .fold(0, |e, byte| (e << 8) | u64::from(byte));
            Function {
                name,
                verify,
                n: key("n"),
                e,
                message: of_case("message"),
                signature: of_case("signature"),
            }
        })
        .collect()
}

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn altered(bytes: &[u8], at: usize, bits: u8) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    bytes[at] ^= bits;
    bytes
}

fn initialise(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(state(), State::Operational);
}

/// The refusals of a pointer or a length, each given with the other
/// arguments valid or refused later, and the code of each.
fn check_ranges(f: &Function) -> usize {
    let (n, msg, sig) = (f.n.as_ptr(), f.message.as_ptr(), f.signature.as_ptr());
    // Four bytes from here pass the end of the address space.
    let top = without_provenance(usize::MAX - 2);
    let cases = [
        ("NULL n", null(), msg, 4, sig, NULL),
        ("NULL signature", n, msg, 4, null(), NULL),
        ("NULL n, NULL signature", null(), msg, 4, null(), NULL),
        ("NULL n, long message", null(), msg, TOO_LONG, sig, NULL),
        ("NULL sig, long message", n, msg, TOO_LONG, null(), NULL),
        ("NULL sig, NULL message", n, null(), 4, null(), NULL),
        ("NULL n, wrapping sig", null(), msg, 4, top, NULL),
        ("NULL sig, wrapping n", top, msg, 4, null(), NULL),
        ("NULL message", n, null(), 4, sig, INVALID),
        ("long message", n, msg, TOO_LONG, sig, INVALID),
        ("longest message", n, msg, usize::MAX, sig, INVALID),
        ("wrapping message", n, top, 4, sig, INVALID),
        ("wrapping n", top, msg, 4, sig, INVALID),
        ("wrapping signature", n, msg, 4, top, INVALID),
    ];
    for (what, n, msg, len, sig, code) in cases {
        // 3 is an exponent the module refuses.
        for e in [f.e, 3] {
            let got = f.call_raw(n, e, msg, len, sig);
            assert_eq!(got, code, "{}: {what}, e = {e}", f.name);
        }
    }
    cases.len()
}

#[test]
fn verify_codes() {
    if !in_own_process("rsa::verify_tests::verify_codes") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let functions = functions();
    assert_eq!(functions.len(), 6);
    for f in &functions {
        let last = f.n.len() - 1;
        let (n, e, sig) = (&f.n, f.e, &f.signature);
        let message = altered(&f.message, 0, 1);
        assert_eq!(f.call(n, e, &message, sig), MISMATCH, "{}", f.name);

        let zero = vec![0; f.n.len()];
        let ones = vec![0xff; f.n.len()];
        let below_n = altered(n, last, 1);
        let changed = altered(sig, last, 1);
        let even = altered(n, last, 1);
        let short = altered(n, 0, n[0] & 0x80);
        let cases = [
            ("valid", n, e, sig, OK),
            ("a changed signature", n, e, &changed, MISMATCH),
            ("signature 0", n, e, &zero, MISMATCH),
            ("signature n - 1", n, e, &below_n, MISMATCH),
            ("signature n", n, e, n, INVALID),
            ("the greatest signature", n, e, &ones, INVALID),
            ("an even n", &even, e, &zero, INVALID),
            ("n without its top bit", &short, e, &zero, INVALID),
            ("n = 0", &zero, e, &zero, INVALID),
            ("e = 0", n, 0, sig, INVALID),
            ("e = 1", n, 1, sig, INVALID),
            ("e = 65535", n, 65535, sig, INVALID),
            ("e = 65536", n, 65536, sig, INVALID),
            ("e = 65538", n, 65538, sig, INVALID),
            ("e = 65539", n, 65539, sig, MISMATCH),
            // Cut to 32 bits it is 1, which is refused.
            ("e = 2^32 + 1", n, (1 << 32) + 1, sig, MISMATCH),
            ("the greatest e", n, u64::MAX, sig, MISMATCH),
            ("the greatest even e", n, u64::MAX - 1, sig, INVALID),
        ];
        for (what, n, e, signature, code) in cases {
            let got = f.call(n, e, &f.message, signature);
            assert_eq!(got, code, "{}: {what}", f.name);
        }
        for empty in [null(), f.message.as_ptr()] {
            let got = f.call_raw(n.as_ptr(), e, empty, 0, sig.as_ptr());
            assert_eq!(got, MISMATCH, "{}: no message", f.name);
        }
        assert_eq!(check_ranges(f), 14);
    }

    // NULL with length 0 is the empty message, of which this is a signature.
    let mut drbg = HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"rsa").unwrap();
    let key = RsaPrivateKey2048::generate(&mut drbg, 65537).unwrap();
    let n = key.modulus_bytes().unwrap();
    let pkcs1 = key.sign_pkcs1_v15_sha256(b"").unwrap();
    let pss = key.sign_pss_sha256_with_salt(b"", &[3; 32]).unwrap();
    for (f, signature) in [(&functions[0], pkcs1), (&functions[3], pss)] {
        let got = f.call_raw(n.as_ptr(), 65537, null(), 0, signature.as_ptr());
        assert_eq!(got, OK, "{}: a NULL message of length 0", f.name);
    }
}

/// Each function verifies under the greatest prime below 2^64, so it passes
/// on every byte of `e`. With a byte cut off, the answer is a mismatch.
#[test]
fn verify_reads_all_of_e() {
    if !in_own_process("rsa::verify_tests::verify_reads_all_of_e") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let functions = functions();
    let mut drbg = HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"rsa").unwrap();
    let e = u64::MAX - 58;
    macro_rules! check {
        ($key:ty, $pkcs1:literal, $pss:literal) => {
            let key = <$key>::generate(&mut drbg, e).unwrap();
            let n = key.modulus_bytes().unwrap();
            let pkcs1 = key.sign_pkcs1_v15_sha256(b"message").unwrap();
            let pss = key.sign_pss_sha256_with_salt(b"message", &[3; 32]).unwrap();
            for (f, signature) in [(&functions[$pkcs1], pkcs1), (&functions[$pss], pss)] {
                assert_eq!(f.call(n, e, b"message", &signature), OK, "{}", f.name);
            }
        };
    }
    check!(RsaPrivateKey2048, 0, 3);
    check!(RsaPrivateKey3072, 1, 4);
    check!(RsaPrivateKey4096, 2, 5);
}

/// Calls each function with inputs it accepts, with an exponent and a
/// signature the module refuses, and with a signature that does not verify.
fn check_refused(code: c_int) {
    for f in &functions() {
        assert_eq!(check_ranges(f), 14);
        let zero = vec![0; f.n.len()];
        for (e, signature) in [(f.e, &f.signature), (3, &f.n), (f.e, &f.n), (f.e, &zero)] {
            let got = f.call(&f.n, e, &f.message, signature);
            assert_eq!(got, code, "{}, e = {e}", f.name);
        }
    }
}

/// A pointer or a length is refused before the module state, and the module
/// state before the inputs are looked at.
#[test]
fn verify_codes_in_the_error_state() {
    if !in_own_process("rsa::verify_tests::verify_codes_in_the_error_state") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    oxicrypt_module::enter_error_state("test");
    check_refused(NOT_OPERATIONAL);
}

/// A profile that does not admit the service refuses it before the inputs
/// are looked at, after the pointers and lengths and after the module state.
/// The CNSA suites have no RSA with SHA-256.
#[test]
fn verify_codes_under_a_refusing_profile() {
    let profiles = [
        ("Cnsa1", AlgorithmProfile::Cnsa1),
        ("Cnsa2", AlgorithmProfile::Cnsa2),
        ("Migration", AlgorithmProfile::Migration),
    ];
    let test = "rsa::verify_tests::verify_codes_under_a_refusing_profile";
    let Some(case) = case_in_own_process(test, &profiles.map(|(name, _)| name)) else {
        return;
    };
    let (_, profile) = profiles
        .into_iter()
        .find(|(name, _)| *name == case)
        .unwrap();
    initialise(profile);
    check_refused(RESTRICTED);
    oxicrypt_module::enter_error_state("test");
    check_refused(NOT_OPERATIONAL);
}

/// Once the module has failed during the work, the code is that of the
/// failure, whatever the answer would have been.
#[cfg(feature = "fault-injection")]
#[test]
fn c_verify_gives_no_verdict_after_error_state() {
    let inputs = [("valid", OK), ("failing", MISMATCH), ("invalid", INVALID)];
    let cases: Vec<String> = FUNCTIONS
        .iter()
        .flat_map(|(name, ..)| inputs.map(|(input, _)| format!("{name}: {input}")))
        .collect();
    assert_eq!(cases.len(), 18);
    let cases: Vec<&str> = cases.iter().map(String::as_str).collect();
    let test = "rsa::verify_tests::c_verify_gives_no_verdict_after_error_state";
    let Some(case) = case_in_own_process(test, &cases) else {
        return;
    };
    let (name, input) = case.split_once(": ").unwrap();
    initialise(AlgorithmProfile::Unrestricted);
    let functions = functions();
    let f = functions.iter().find(|f| f.name == name).unwrap();
    let (_, code) = inputs.into_iter().find(|(name, _)| *name == input).unwrap();
    let e = if input == "invalid" { 3 } else { f.e };
    let message = if input == "failing" {
        b"other"
    } else {
        &f.message[..]
    };
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(f.call(&f.n, e, message, &f.signature), code, "{case}");
    oxicrypt_rsa::seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    let got = f.call(&f.n, e, message, &f.signature);
    assert_eq!(got, NOT_OPERATIONAL, "{case}");
    assert_eq!(state(), State::Error);
}

/// No memory holds a message of that length, so the hash starts from a
/// counter that the seam sets.
#[cfg(feature = "fault-injection")]
#[test]
fn c_verify_refuses_message_longer_than_sha256_accepts() {
    if !in_own_process("rsa::verify_tests::c_verify_refuses_message_longer_than_sha256_accepts") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    for f in &functions() {
        for (before, code) in [((1 << 61) - 8, MISMATCH), ((1 << 61) - 7, INVALID)] {
            oxicrypt_rsa::seam::preset_message_len(before);
            let got = f.call(&f.n, f.e, b"message", &f.signature);
            assert_eq!(got, code, "{} after {before} bytes", f.name);
        }
    }
}
