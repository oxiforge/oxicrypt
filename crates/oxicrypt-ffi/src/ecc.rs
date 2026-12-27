//! The tests of the ECDSA verification functions of the C interface,
//! `oxi_ecdsa_p256_verify` and `oxi_ecdsa_p384_verify`: the code of each
//! refusal and answer, and the order in which they come.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use core::ffi::c_int;
use core::ptr::{null, without_provenance};

use oxicrypt_drbg::HmacDrbgSha384;
use oxicrypt_ecdsa::p256_ecdsa::EcdsaP256PrivateKey;
use oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey;
use oxicrypt_module::{AlgorithmProfile, KatEntry, State, initialize_with_profile, state};

use crate::error::OxiResult as R;
use crate::test_process::in_own_process;
use crate::{oxi_ecdsa_p256_verify, oxi_ecdsa_p384_verify};

const OK: c_int = R::Ok as c_int;
const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;
const INVALID: c_int = R::InvalidInput as c_int;
const RESTRICTED: c_int = R::AlgorithmRestricted as c_int;
const NULL: c_int = R::NullPointer as c_int;
const MISMATCH: c_int = R::TagMismatch as c_int;

const MESSAGE: &[u8] = b"message";
const TOO_LONG: usize = isize::MAX.unsigned_abs() + 1;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Verify = unsafe extern "C" fn(*const u8, *const u8, usize, *const u8) -> c_int;

/// One of the two functions, and a key with its signatures of [`MESSAGE`]
/// and of the empty message.
struct Curve {
    name: &'static str,
    verify: Verify,
    order: Vec<u8>,
    key: Vec<u8>,
    sig: Vec<u8>,
    sig_of_empty: Vec<u8>,
}

impl Curve {
    /// Calls the function with whole ranges.
    fn call(&self, key: &[u8], msg: &[u8], sig: &[u8]) -> c_int {
        assert_eq!((key.len(), sig.len()), (self.key.len(), self.sig.len()));
        self.call_raw(key.as_ptr(), msg.as_ptr(), msg.len(), sig.as_ptr())
    }

    fn call_raw(&self, key: *const u8, msg: *const u8, len: usize, sig: *const u8) -> c_int {
        // SAFETY: every caller passes NULL, a range the function refuses
        // before it is read, or a range of a live buffer of the length the
        // function reads, which no thread writes.
        unsafe { (self.verify)(key, msg, len, sig) }
    }

    /// The signature with `r` or `s`, its half number `half`, set to `value`.
    fn sig_with(&self, half: usize, value: &[u8]) -> Vec<u8> {
        let mut sig = self.sig.clone();
        sig.chunks_exact_mut(value.len())
            .nth(half)
            .unwrap()
            .copy_from_slice(value);
        sig
    }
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

/// Both curves, with keys and signatures the module makes.
fn curves() -> [Curve; 2] {
    let mut drbg = drbg();
    let p256 = EcdsaP256PrivateKey::generate(&mut drbg).unwrap();
    [
        Curve {
            name: "P-256",
            verify: oxi_ecdsa_p256_verify,
            order: hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
            key: p256.public_key().unwrap().to_vec(),
            sig: p256.sign_sha256(&mut drbg, MESSAGE).unwrap().to_vec(),
            sig_of_empty: p256.sign_sha256(&mut drbg, b"").unwrap().to_vec(),
        },
        p384(&mut drbg),
    ]
}

fn drbg() -> HmacDrbgSha384 {
    let mut drbg = HmacDrbgSha384::new();
    drbg.instantiate_from_module(b"ecc").unwrap();
    drbg
}

/// P-384 alone, with a key and signatures the module makes.
fn p384(drbg: &mut HmacDrbgSha384) -> Curve {
    let p384 = EcdsaP384PrivateKey::generate(drbg).unwrap();
    Curve {
        name: "P-384",
        verify: oxi_ecdsa_p384_verify,
        order: hex("ffffffffffffffffffffffffffffffffffffffffffffffff\
             c7634d81f4372ddf581a0db248b0a77aecec196accc52973"),
        key: p384.public_key().unwrap().to_vec(),
        sig: p384.sign_sha384(drbg, MESSAGE).unwrap().to_vec(),
        sig_of_empty: p384.sign_sha384(drbg, b"").unwrap().to_vec(),
    }
}

/// Both curves with zeros in place of a key and a signature, for a profile
/// under which the module makes none.
fn zeroed_curves() -> [Curve; 2] {
    let zeroed = |name, verify: Verify, key, sig| Curve {
        name,
        verify,
        order: Vec::new(),
        key: vec![0; key],
        sig: vec![0; sig],
        sig_of_empty: Vec::new(),
    };
    [
        zeroed("P-256", oxi_ecdsa_p256_verify, 65, 64),
        zeroed("P-384", oxi_ecdsa_p384_verify, 97, 96),
    ]
}

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// The refusals of a pointer or a length, each given with the other
/// arguments valid or refused later, and the code of each.
fn check_ranges(c: &Curve) -> usize {
    let (key, msg, sig) = (c.key.as_ptr(), MESSAGE.as_ptr(), c.sig.as_ptr());
    // Four bytes from here pass the end of the address space.
    let top = without_provenance(usize::MAX - 2);
    let cases = [
        ("NULL key", null(), msg, 7, sig, NULL),
        ("NULL signature", key, msg, 7, null(), NULL),
        ("NULL key, long message", null(), msg, TOO_LONG, sig, NULL),
        ("NULL sig, long message", key, msg, TOO_LONG, null(), NULL),
        ("NULL sig, NULL message", key, null(), 7, null(), NULL),
        ("NULL key, wrapping sig", null(), msg, 7, top, NULL),
        ("NULL message", key, null(), 7, sig, INVALID),
        ("long message", key, msg, TOO_LONG, sig, INVALID),
        ("longest message", key, msg, usize::MAX, sig, INVALID),
        ("wrapping message", key, top, 4, sig, INVALID),
        ("wrapping key", top, msg, 7, sig, INVALID),
        ("wrapping signature", key, msg, 7, top, INVALID),
    ];
    for (what, key, msg, len, sig, code) in cases {
        assert_eq!(c.call_raw(key, msg, len, sig), code, "{}: {what}", c.name);
    }
    cases.len()
}

/// The answers of the function in an operational module.
#[test]
fn verify_codes() {
    if !in_own_process("ecc::verify_codes") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    for c in &curves() {
        let zero = vec![0; c.order.len()];
        let largest = vec![0xff; c.order.len()];
        let last_of_r = c.order.len().checked_sub(1).unwrap();
        let last_of_y = c.key.len().checked_sub(1).unwrap();
        let (key, sig) = (&c.key, &c.sig);
        let cases = [
            ("valid", key.clone(), MESSAGE, sig.clone(), OK),
            (
                "changed message",
                key.clone(),
                b"massage",
                sig.clone(),
                MISMATCH,
            ),
            (
                "changed r",
                key.clone(),
                MESSAGE,
                altered(sig, last_of_r, 1),
                MISMATCH,
            ),
            ("r = 0", key.clone(), MESSAGE, c.sig_with(0, &zero), INVALID),
            ("s = 0", key.clone(), MESSAGE, c.sig_with(1, &zero), INVALID),
            (
                "r = n",
                key.clone(),
                MESSAGE,
                c.sig_with(0, &c.order),
                INVALID,
            ),
            (
                "s = n",
                key.clone(),
                MESSAGE,
                c.sig_with(1, &c.order),
                INVALID,
            ),
            (
                "r above n",
                key.clone(),
                MESSAGE,
                c.sig_with(0, &largest),
                INVALID,
            ),
            (
                "s above n",
                key.clone(),
                MESSAGE,
                c.sig_with(1, &largest),
                INVALID,
            ),
            (
                "off-curve key",
                altered(key, last_of_y, 1),
                MESSAGE,
                sig.clone(),
                INVALID,
            ),
            (
                "wrong first byte",
                altered(key, 0, 6),
                MESSAGE,
                sig.clone(),
                INVALID,
            ),
            (
                "empty message",
                key.clone(),
                b"",
                c.sig_of_empty.clone(),
                OK,
            ),
        ];
        assert_eq!(cases.len(), 12);
        for (what, key, msg, sig, code) in &cases {
            assert_eq!(c.call(key, msg, sig), *code, "{}: {what}", c.name);
        }
        let empty = c.call_raw(key.as_ptr(), null(), 0, c.sig_of_empty.as_ptr());
        assert_eq!(empty, OK, "{}: NULL message of length 0", c.name);
        assert_eq!(check_ranges(c), 12);
    }
}

/// A pointer or a length is refused before the module state, and the module
/// state before the inputs are looked at.
#[test]
fn verify_codes_in_the_error_state() {
    if !in_own_process("ecc::verify_codes_in_the_error_state") {
        return;
    }
    initialise(AlgorithmProfile::Unrestricted);
    let curves = curves();
    oxicrypt_module::enter_error_state("test");
    for c in &curves {
        assert_eq!(check_ranges(c), 12);
        let wrong_key = altered(&c.key, 0, 6);
        assert_eq!(c.call(&c.key, MESSAGE, &c.sig), NOT_OPERATIONAL);
        assert_eq!(c.call(&wrong_key, MESSAGE, &c.sig), NOT_OPERATIONAL);
    }
}

/// A profile that does not admit the service refuses it before the inputs
/// are looked at, after the pointers and lengths and after the module state.
#[test]
fn verify_codes_under_a_refusing_profile() {
    if !in_own_process("ecc::verify_codes_under_a_refusing_profile") {
        return;
    }
    initialise(AlgorithmProfile::Cnsa2);
    let curves = zeroed_curves();
    for c in &curves {
        assert_eq!(check_ranges(c), 12);
        assert_eq!(c.call(&c.key, MESSAGE, &c.sig), RESTRICTED, "{}", c.name);
    }
    oxicrypt_module::enter_error_state("test");
    for c in &curves {
        let code = c.call(&c.key, MESSAGE, &c.sig);
        assert_eq!(code, NOT_OPERATIONAL, "{} in the error state", c.name);
    }
}

/// Each function is gated on the service of its own curve: CNSA 1.0 admits
/// P-384 and not P-256.
#[test]
fn verify_codes_under_cnsa1() {
    if !in_own_process("ecc::verify_codes_under_cnsa1") {
        return;
    }
    initialise(AlgorithmProfile::Cnsa1);
    let [p256, _] = zeroed_curves();
    assert_eq!(p256.call(&p256.key, MESSAGE, &p256.sig), RESTRICTED);
    let p384 = p384(&mut drbg());
    assert_eq!(p384.call(&p384.key, MESSAGE, &p384.sig), OK);
    assert_eq!(p384.call(&p384.key, b"massage", &p384.sig), MISMATCH);
}

/// The final state check comes before every answer. Each case has a process
/// of its own, since a call in the error state is refused at its gate.
#[cfg(feature = "fault-injection")]
#[test]
fn c_verify_gives_no_verdict_after_error_state() {
    let test = "ecc::c_verify_gives_no_verdict_after_error_state";
    let cases = [
        "P-256: valid",
        "P-256: failed signature",
        "P-256: invalid key",
        "P-384: valid",
        "P-384: failed signature",
        "P-384: invalid key",
    ];
    let Some(case) = crate::test_process::case_in_own_process(test, &cases) else {
        return;
    };
    let (curve, input) = case.split_once(": ").unwrap();
    initialise(AlgorithmProfile::Unrestricted);
    let curves = curves();
    let c = curves.iter().find(|c| c.name == curve).unwrap();
    let (key, msg, code) = match input {
        "valid" => (c.key.clone(), MESSAGE, OK),
        "failed signature" => (c.key.clone(), &b"massage"[..], MISMATCH),
        "invalid key" => (altered(&c.key, 0, 6), MESSAGE, INVALID),
        _ => panic!("{case}"),
    };
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(c.call(&key, msg, &c.sig), code, "{case}");
    oxicrypt_ecdsa::seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    assert_eq!(c.call(&key, msg, &c.sig), NOT_OPERATIONAL, "{case}");
    assert_eq!(state(), State::Error);
}
