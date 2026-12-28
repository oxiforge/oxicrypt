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

use oxicrypt_module::{AlgorithmProfile, KatEntry, State, initialize_with_profile, state};

use super::signatures::{LONG_LEN, MODULI, SIGNATURES};
use crate::error::OxiResult as R;
use crate::test_process::{case_in_own_process, in_own_process};
use crate::{
    oxi_rsa_pkcs1_v15_verify_2048_sha256, oxi_rsa_pkcs1_v15_verify_2048_sha384,
    oxi_rsa_pkcs1_v15_verify_2048_sha512, oxi_rsa_pkcs1_v15_verify_3072_sha256,
    oxi_rsa_pkcs1_v15_verify_3072_sha384, oxi_rsa_pkcs1_v15_verify_3072_sha512,
    oxi_rsa_pkcs1_v15_verify_4096_sha256, oxi_rsa_pkcs1_v15_verify_4096_sha384,
    oxi_rsa_pkcs1_v15_verify_4096_sha512, oxi_rsa_pss_verify_2048_sha256,
    oxi_rsa_pss_verify_2048_sha384, oxi_rsa_pss_verify_2048_sha512, oxi_rsa_pss_verify_3072_sha256,
    oxi_rsa_pss_verify_3072_sha384, oxi_rsa_pss_verify_3072_sha512, oxi_rsa_pss_verify_4096_sha256,
    oxi_rsa_pss_verify_4096_sha384, oxi_rsa_pss_verify_4096_sha512,
};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const NULL: c_int = R::NullPointer as c_int;
const MISMATCH: c_int = R::TagMismatch as c_int;

const LONGEST: usize = isize::MAX.unsigned_abs();
const TOO_LONG: usize = LONGEST + 1;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Verify = unsafe extern "C" fn(*const u8, u64, *const u8, usize, *const u8) -> c_int;

/// A function, a vendored file and the number of a case in it whose signature
/// the function accepts.
const FUNCTIONS: [(&str, Verify, &str, u32); 18] = [
    (
        "PKCS 2048 SHA-256",
        oxi_rsa_pkcs1_v15_verify_2048_sha256,
        "kat-slice.json",
        24,
    ),
    (
        "PKCS 2048 SHA-384",
        oxi_rsa_pkcs1_v15_verify_2048_sha384,
        "pkcs1-2048-sha384-slice.json",
        42,
    ),
    (
        "PKCS 2048 SHA-512",
        oxi_rsa_pkcs1_v15_verify_2048_sha512,
        "pkcs1-2048-sha512-slice.json",
        4,
    ),
    (
        "PKCS 3072 SHA-256",
        oxi_rsa_pkcs1_v15_verify_3072_sha256,
        "pkcs1-3072-sha256-slice.json",
        42,
    ),
    (
        "PKCS 3072 SHA-384",
        oxi_rsa_pkcs1_v15_verify_3072_sha384,
        "pkcs1-3072-sha384-slice.json",
        120,
    ),
    (
        "PKCS 3072 SHA-512",
        oxi_rsa_pkcs1_v15_verify_3072_sha512,
        "pkcs1-3072-sha512-slice.json",
        132,
    ),
    (
        "PKCS 4096 SHA-256",
        oxi_rsa_pkcs1_v15_verify_4096_sha256,
        "pkcs1-4096-sha256-slice.json",
        76,
    ),
    (
        "PKCS 4096 SHA-384",
        oxi_rsa_pkcs1_v15_verify_4096_sha384,
        "pkcs1-4096-sha384-slice.json",
        186,
    ),
    (
        "PKCS 4096 SHA-512",
        oxi_rsa_pkcs1_v15_verify_4096_sha512,
        "pkcs1-4096-sha512-slice.json",
        3,
    ),
    (
        "PSS 2048 SHA-256",
        oxi_rsa_pss_verify_2048_sha256,
        "pss-2048-sha256-slice.json",
        240,
    ),
    (
        "PSS 2048 SHA-384",
        oxi_rsa_pss_verify_2048_sha384,
        "pss-2048-sha384-slice.json",
        258,
    ),
    (
        "PSS 2048 SHA-512",
        oxi_rsa_pss_verify_2048_sha512,
        "pss-2048-sha512-slice.json",
        5,
    ),
    (
        "PSS 3072 SHA-256",
        oxi_rsa_pss_verify_3072_sha256,
        "pss-3072-sha256-slice.json",
        4,
    ),
    (
        "PSS 3072 SHA-384",
        oxi_rsa_pss_verify_3072_sha384,
        "pss-3072-sha384-slice.json",
        342,
    ),
    (
        "PSS 3072 SHA-512",
        oxi_rsa_pss_verify_3072_sha512,
        "pss-3072-sha512-slice.json",
        492,
    ),
    (
        "PSS 4096 SHA-256",
        oxi_rsa_pss_verify_4096_sha256,
        "pss-4096-sha256-slice.json",
        384,
    ),
    (
        "PSS 4096 SHA-384",
        oxi_rsa_pss_verify_4096_sha384,
        "pss-4096-sha384-slice.json",
        3,
    ),
    (
        "PSS 4096 SHA-512",
        oxi_rsa_pss_verify_4096_sha512,
        "pss-4096-sha512-slice.json",
        3,
    ),
];

/// One of the functions with signatures it accepts.
struct Function {
    name: &'static str,
    verify: Verify,
    n: Vec<u8>,
    e: u64,
    message: Vec<u8>,
    signature: Vec<u8>,
    /// A modulus whose public exponent is `u64::MAX`, with its signatures of
    /// [`LONG_LEN`] bytes `5a` and of the empty message.
    wide_e_n: Vec<u8>,
    long: Vec<u8>,
    empty: Vec<u8>,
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
        .zip(&SIGNATURES)
        .map(|(&(name, verify, file, case), wide_e)| {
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
            let n = key("n");
            let e = key("e")
                .into_iter()
                .fold(0, |e, byte| (e << 8) | u64::from(byte));
            assert_eq!(wide_e.name, name);
            let wide_e_n = MODULI.iter().find(|m| m.len() == 2 * n.len()).unwrap();
            Function {
                name,
                verify,
                n,
                e,
                message: of_case("message"),
                signature: of_case("signature"),
                wide_e_n: hex(wide_e_n),
                long: hex(wide_e.long),
                empty: hex(wide_e.empty),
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

/// The sum of two big-endian numbers of one length, which must fit it.
fn sum(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut carry = 0;
    let mut sum = a.to_vec();
    for (byte, b) in sum.iter_mut().zip(b).rev() {
        let digit = u16::from(*byte) + u16::from(*b) + carry;
        *byte = digit.to_be_bytes()[1];
        carry = digit >> 8;
    }
    assert_eq!(carry, 0);
    sum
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
        ("wrapping longer message", n, top, LONGEST, sig, INVALID),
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
    assert_eq!(functions.len(), 18);
    for f in &functions {
        let last = f.n.len() - 1;
        let (n, e, sig) = (&f.n, f.e, &f.signature);
        // Under Miri, where a verification is slow, the refusals, and at 2048
        // bits the valid signature and the empty message at NULL.
        let left_out = |what: &str, code: c_int| {
            let computed = n.len() == 256 && matches!(what, "valid" | "not signed");
            cfg!(miri) && code != INVALID && !computed
        };
        if !cfg!(miri) {
            let message = altered(&f.message, 0, 1);
            assert_eq!(f.call(n, e, &message, sig), MISMATCH, "{}", f.name);
        }

        let zero = vec![0; f.n.len()];
        let ones = vec![0xff; f.n.len()];
        let one = altered(&zero, last, 1);
        let below_n = altered(n, last, 1);
        let above_n = sum(n, &one);
        let changed = altered(sig, last, 1);
        let even = altered(n, last, 1);
        let short = altered(n, 0, n[0] & 0x80);
        let cases = [
            ("valid", n, e, sig, OK),
            ("a changed signature", n, e, &changed, MISMATCH),
            ("signature 0", n, e, &zero, MISMATCH),
            ("signature n - 1", n, e, &below_n, MISMATCH),
            ("signature n", n, e, n, INVALID),
            ("signature n + 1", n, e, &above_n, INVALID),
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
            if left_out(what, code) {
                continue;
            }
            let got = f.call(n, e, &f.message, signature);
            assert_eq!(got, code, "{}: {what}", f.name);
        }

        // NULL with length 0 is the empty message.
        let (n, s) = (&f.wide_e_n, &f.empty);
        let s_and_n = sum(s, n);
        for empty in [null(), f.message.as_ptr()] {
            for (what, n, e, s, code) in [
                ("signed", n, u64::MAX, s, OK),
                ("not signed", &f.n, f.e, sig, MISMATCH),
                // `s + n` is the valid `s` modulo `n`.
                ("signed, s + n", n, u64::MAX, &s_and_n, INVALID),
            ] {
                if left_out(what, code) || cfg!(miri) && !empty.is_null() {
                    continue;
                }
                let got = f.call_raw(n.as_ptr(), e, empty, 0, s.as_ptr());
                assert_eq!(got, code, "{}: the empty message, {what}", f.name);
            }
        }
        assert_eq!(check_ranges(f), 15);
    }
}

/// A signature verifies through the function of its own scheme and hash, and
/// through no other function of its size.
#[test]
fn verify_needs_the_scheme_and_the_hash() {
    if !in_own_process("rsa::verify_tests::verify_needs_the_scheme_and_the_hash") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let functions = functions();
    let mut others = 0;
    for f in &functions {
        for g in functions.iter().filter(|g| g.n.len() == f.n.len()) {
            let own = f.name == g.name;
            others += usize::from(!own);
            // Under Miri, where a verification is slow, the own function of
            // each scheme with SHA-384 from 3072 bits.
            let computed = own && f.name.ends_with("SHA-384") && f.n.len() != 256;
            if cfg!(miri) && !computed {
                continue;
            }
            let code = if own { OK } else { MISMATCH };
            let got = g.call(&f.n, f.e, &f.message, &f.signature);
            assert_eq!(got, code, "a signature of {} to {}", f.name, g.name);
        }
    }
    assert_eq!(others, 18 * 5);
}

/// The answer depends on the high bytes of `e`: with the highest, or the
/// upper four, cleared, the signature does not verify.
#[test]
fn verify_reads_all_of_e() {
    if !in_own_process("rsa::verify_tests::verify_reads_all_of_e") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    for f in &functions() {
        for (e, code) in [
            (u64::MAX, OK),
            (u64::MAX >> 8, MISMATCH),
            (u64::from(u32::MAX), MISMATCH),
        ] {
            let got = f.call(&f.wide_e_n, e, b"", &f.empty);
            assert_eq!(got, code, "{}, e = {e}", f.name);
            // One verification under Miri, where each is slow.
            if cfg!(miri) {
                return;
            }
        }
    }
}

/// A message over 2^24 bytes verifies whole, and neither with its last byte
/// changed nor without it.
#[test]
fn verify_reads_the_whole_message() {
    if !in_own_process("rsa::verify_tests::verify_reads_the_whole_message") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let message = vec![0x5a; LONG_LEN];
    let changed = altered(&message, LONG_LEN - 1, 1);
    for f in &functions() {
        for (what, message, code) in [
            ("whole", &message[..], OK),
            ("the last byte changed", &changed, MISMATCH),
            ("without the last byte", &message[1..], MISMATCH),
        ] {
            let got = f.call(&f.wide_e_n, u64::MAX, message, &f.long);
            assert_eq!(got, code, "{}: {what}", f.name);
        }
    }
}

/// Calls each function that `refuses` selects with inputs it accepts, with an
/// exponent and a signature the module refuses, and with a signature that does
/// not verify. The number of functions called.
fn check_refused(refuses: impl Fn(&Function) -> bool, code: c_int) -> usize {
    let mut functions = functions();
    functions.retain(refuses);
    for f in &functions {
        assert_eq!(check_ranges(f), 15);
        let zero = vec![0; f.n.len()];
        for (e, signature) in [(f.e, &f.signature), (3, &f.n), (f.e, &f.n), (f.e, &zero)] {
            let got = f.call(&f.n, e, &f.message, signature);
            assert_eq!(got, code, "{}, e = {e}", f.name);
        }
    }
    functions.len()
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
    assert_eq!(check_refused(|_| true, NOT_OPERATIONAL), 18);
}

/// A profile that does not admit the service refuses it before the inputs
/// are looked at, after the pointers and lengths and after the module state.
/// CNSA 1.0 has RSA with SHA-384 from 3072 bits, and CNSA 2.0 has no RSA.
#[test]
fn verify_codes_under_a_refusing_profile() {
    let profiles = [
        ("Cnsa1", AlgorithmProfile::Cnsa1, 4),
        ("Cnsa2", AlgorithmProfile::Cnsa2, 0),
        ("Migration", AlgorithmProfile::Migration, 4),
    ];
    let test = "rsa::verify_tests::verify_codes_under_a_refusing_profile";
    let Some(case) = case_in_own_process(test, &profiles.map(|(name, ..)| name)) else {
        return;
    };
    let (_, profile, admitted) = profiles
        .into_iter()
        .find(|(name, ..)| *name == case)
        .unwrap();
    initialise(profile);
    let admits =
        |f: &Function| admitted > 0 && f.name.ends_with("SHA-384") && !f.name.contains("2048");
    assert_eq!(check_refused(|f| !admits(f), RESTRICTED), 18 - admitted);
    let mut functions = functions();
    functions.retain(admits);
    assert_eq!(functions.len(), admitted);
    for f in &functions {
        let zero = vec![0; f.n.len()];
        for (e, signature, code) in [
            (f.e, &f.signature, OK),
            (f.e, &zero, MISMATCH),
            (f.e, &f.n, INVALID),
            (3, &f.signature, INVALID),
        ] {
            // Under Miri, where a verification is slow, only the inputs the
            // module refuses, which show that the service is admitted.
            if cfg!(miri) && code != INVALID {
                continue;
            }
            let got = f.call(&f.n, e, &f.message, signature);
            assert_eq!(got, code, "{}, e = {e}", f.name);
        }
    }
    oxicrypt_module::enter_error_state("test");
    assert_eq!(check_refused(|_| true, NOT_OPERATIONAL), 18);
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
    assert_eq!(cases.len(), 54);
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
fn c_verify_refuses_message_longer_than_the_hash_accepts() {
    let test = "rsa::verify_tests::c_verify_refuses_message_longer_than_the_hash_accepts";
    if !in_own_process(test) {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    for f in &functions() {
        let longest = if f.name.ends_with("SHA-256") {
            (1 << 61) - 1
        } else {
            u64::MAX
        };
        for (before, code) in [(longest - 7, MISMATCH), (longest - 6, INVALID)] {
            // The refusal alone under Miri, where a verification is slow.
            if cfg!(miri) && code == MISMATCH {
                continue;
            }
            oxicrypt_rsa::seam::preset_message_len(before);
            let got = f.call(&f.n, f.e, b"message", &f.signature);
            assert_eq!(got, code, "{} after {before} bytes", f.name);
        }
    }
}
