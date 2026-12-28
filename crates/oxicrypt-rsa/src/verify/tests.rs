//! The answers of the six verification functions and their order, and those
//! of their testing interfaces.

#![allow(clippy::unwrap_used, clippy::panic)]

use core::mem::discriminant;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, Service, State, enter_error_state, initialize_with_profile,
    state,
};

use super::encoding::{pss_encoding, sign_encoded};
use super::vectors::{VECTORS, Vector};
use super::{
    RsaHash, Scheme, SignatureError, Size, pkcs1_v15_verify_2048, pkcs1_v15_verify_2048_internal,
    pkcs1_v15_verify_3072, pkcs1_v15_verify_3072_internal, pkcs1_v15_verify_4096,
    pkcs1_v15_verify_4096_internal, pss_verify_2048, pss_verify_2048_internal, pss_verify_3072,
    pss_verify_3072_internal, pss_verify_4096, pss_verify_4096_internal, public_key_is_valid,
    service,
};
use crate::seam;
use crate::test_support::start_module;

#[path = "../../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

pub(super) type Answer = Result<(), SignatureError>;

pub(super) const MISMATCH: Answer = Err(SignatureError::Mismatch);
pub(super) const INVALID: Answer = Err(SignatureError::Module(Error::InvalidInput));

pub(super) const SCHEMES: [Scheme; 2] = [Scheme::Pkcs1V15, Scheme::Pss];
pub(super) const HASHES: [RsaHash; 3] = [RsaHash::Sha256, RsaHash::Sha384, RsaHash::Sha512];
/// The lengths of a modulus in bytes.
pub(super) const LENGTHS: [usize; 3] = [256, 384, 512];

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Set in a child process to its parent and the case it runs.
const CHILD: &str = "OXICRYPT_RSA_VERIFY_CASE";

/// Initialises the module of this process under `profile`.
pub(super) fn initialise(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(state(), State::Operational);
}

/// Runs the calling test, by its path, once for each of `cases` in a process
/// of its own, since the profile and the error state belong to the process.
/// Returns the case in a child and `None` in the parent.
///
/// Panics when [`CHILD`] was left in the environment, as
/// [`isolated::case_from_parent`] says. Miri starts no process: there
/// `scripts/run-miri.sh` sets the variable to the case to run in place.
pub(super) fn case_in_own_process(test: &str, cases: &[String]) -> Option<String> {
    if let Ok(value) = std::env::var(CHILD) {
        let case = if cfg!(miri) {
            value
        } else {
            String::from(isolated::case_from_parent(CHILD, &value))
        };
        assert!(cases.contains(&case), "{test}: {case}");
        return Some(case);
    }
    assert!(!cases.is_empty(), "{test}");
    for case in cases {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test)
            .args(isolated::CHILD_ARGS)
            .env(CHILD, isolated::value_for_child(case))
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{test}, {case}, did not pass in its own process:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    None
}

/// Defines a function that calls the one of `scheme` for the length of `n`.
macro_rules! by_scheme_and_length {
    ($(#[$doc:meta])* $name:ident, $($len:literal: $pkcs1:ident, $pss:ident;)*) => {
        $(#[$doc])*
        pub(super) fn $name(
            scheme: Scheme,
            hash: RsaHash,
            n: &[u8],
            e: u64,
            message: &[u8],
            signature: &[u8],
        ) -> Answer {
            match n.len() {
                $($len => {
                    let (n, signature) = (n.try_into().unwrap(), signature.try_into().unwrap());
                    match scheme {
                        Scheme::Pkcs1V15 => $pkcs1(hash, n, e, message, signature),
                        Scheme::Pss => $pss(hash, n, e, message, signature),
                    }
                })*
                other => panic!("{other}"),
            }
        }
    };
}

by_scheme_and_length! {
    /// Calls a service.
    call,
    256: pkcs1_v15_verify_2048, pss_verify_2048;
    384: pkcs1_v15_verify_3072, pss_verify_3072;
    512: pkcs1_v15_verify_4096, pss_verify_4096;
}

by_scheme_and_length! {
    /// Calls the testing interface of a service.
    call_internal,
    256: pkcs1_v15_verify_2048_internal, pss_verify_2048_internal;
    384: pkcs1_v15_verify_3072_internal, pss_verify_3072_internal;
    512: pkcs1_v15_verify_4096_internal, pss_verify_4096_internal;
}

/// [`call`] or [`call_internal`].
type Call = fn(Scheme, RsaHash, &[u8], u64, &[u8], &[u8]) -> Answer;

/// A signature that verifies, with what it verifies against.
pub(super) struct Valid {
    pub(super) scheme: Scheme,
    pub(super) hash: RsaHash,
    pub(super) n: Vec<u8>,
    pub(super) e: u64,
    pub(super) message: Vec<u8>,
    pub(super) signature: Vec<u8>,
}

impl Valid {
    pub(super) fn of(v: &Vector) -> Self {
        Self {
            scheme: v.scheme,
            hash: v.hash,
            n: hex(v.n),
            e: v.e,
            message: hex(v.message),
            signature: hex(v.signature),
        }
    }

    pub(super) fn name(&self) -> String {
        format!("{:?} {:?} {}", self.scheme, self.hash, self.n.len())
    }

    /// The call with `n`, `e` and `signature` in place of its own.
    fn with(&self, n: &[u8], e: u64, signature: &[u8]) -> Answer {
        call(self.scheme, self.hash, n, e, &self.message, signature)
    }
}

/// At least one signature for each scheme and size, each with `s + n` in the
/// length of the signature. Under Miri one of each scheme, the ones with the
/// least `e`, for the cost of a verification and of the signature made here.
pub(super) fn valid() -> Vec<Valid> {
    let mut all: Vec<Valid> = VECTORS.iter().map(Valid::of).collect();
    if cfg!(miri) {
        all.retain(|v| v.e == crate::KAT_E);
        let schemes: Vec<_> = all.iter().map(|v| v.scheme).collect();
        assert!(matches!(schemes[..], [Scheme::Pkcs1V15, Scheme::Pss]));
        return all;
    }
    let n = crate::KAT_N_BYTES.to_vec();
    let (message, signature) = (0u8..=255)
        .map(|i| {
            let message = [i].to_vec();
            let salt = [i; 32];
            let hash = RsaHash::Sha256;
            let encoded = pss_encoding(n.len(), hash, hash, &salt, &message);
            (message, sign_encoded(&encoded).to_vec())
        })
        .find(|(_, signature)| sum(signature, &n).is_some())
        .unwrap();
    all.push(Valid {
        scheme: Scheme::Pss,
        hash: RsaHash::Sha256,
        n,
        e: crate::KAT_E,
        message,
        signature,
    });
    for scheme in SCHEMES {
        for len in LENGTHS {
            let of = |v: &Valid| service_of(v.scheme, len) == service_of(scheme, len);
            assert!(all.iter().any(|v| of(v) && v.n.len() == len));
        }
    }
    all
}

/// The service of a scheme and a length with SHA-256.
fn service_of(scheme: Scheme, len: usize) -> Service {
    service(scheme, size(len), RsaHash::Sha256)
}

fn size(len: usize) -> Size {
    match len {
        256 => Size::Bits2048,
        384 => Size::Bits3072,
        512 => Size::Bits4096,
        other => panic!("{other}"),
    }
}

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// `a + b` in the length of `a`; `None` when it does not fit.
fn sum(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let mut out = a.to_vec();
    let mut carry = 0;
    for (byte, add) in out.iter_mut().zip(b).rev() {
        let total = u16::from(*byte) + u16::from(*add) + carry;
        *byte = total.to_be_bytes()[1];
        carry = total >> 8;
    }
    (carry == 0).then_some(out)
}

/// 1 in `len` bytes.
fn one(len: usize) -> Vec<u8> {
    let mut one = [0].repeat(len);
    *one.last_mut().unwrap() = 1;
    one
}

/// `a` with its first and last byte replaced.
fn ends(a: &[u8], first: u8, last: u8) -> Vec<u8> {
    let mut a = a.to_vec();
    *a.first_mut().unwrap() = first;
    *a.last_mut().unwrap() = last;
    a
}

fn altered(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    *bytes.get_mut(at).unwrap() ^= 1;
    bytes
}

#[test]
fn verify_accepts_a_signature_of_the_message_only() {
    start_module();
    for v in valid() {
        let name = v.name();
        assert_eq!(v.with(&v.n, v.e, &v.signature), Ok(()), "{name}");
        let message = altered(&v.message, v.message.len() - 1);
        // One mismatch under Miri, for the cost of each.
        if cfg!(miri) {
            let answer = call(v.scheme, v.hash, &v.n, v.e, &message, &v.signature);
            assert_eq!(answer, MISMATCH, "{name}: another message");
            continue;
        }
        for message in [&message, &v.message[1..], b""] {
            let answer = call(v.scheme, v.hash, &v.n, v.e, message, &v.signature);
            assert_eq!(answer, MISMATCH, "{name}: another message");
        }
        for at in [0, 100, v.signature.len() - 1] {
            let answer = v.with(&v.n, v.e, &altered(&v.signature, at));
            assert_eq!(answer, MISMATCH, "{name}: signature byte {at}");
        }
        for hash in HASHES.into_iter().filter(|hash| *hash != v.hash) {
            let answer = call(v.scheme, hash, &v.n, v.e, &v.message, &v.signature);
            assert_eq!(answer, MISMATCH, "{name}: as {hash:?}");
        }
        let other = match v.scheme {
            Scheme::Pkcs1V15 => Scheme::Pss,
            Scheme::Pss => Scheme::Pkcs1V15,
        };
        let answer = call(other, v.hash, &v.n, v.e, &v.message, &v.signature);
        assert_eq!(answer, MISMATCH, "{name}: as {other:?}");
    }
}

/// The least and the greatest `e` that pass, and one that needs 33 bits.
#[test]
fn verify_accepts_e_from_65537() {
    start_module();
    for v in valid() {
        for e in [65537, 65539, (1 << 32) + 1, u64::MAX] {
            // The third alone under Miri, for the cost of each.
            if cfg!(miri) && e != (1 << 32) + 1 {
                continue;
            }
            let expected = if e == v.e { Ok(()) } else { MISMATCH };
            assert_eq!(v.with(&v.n, e, &v.signature), expected, "{}: {e}", v.name());
        }
    }
}

#[test]
fn verify_refuses_even_e() {
    start_module();
    for v in valid() {
        for e in [65538, 1 << 32, u64::MAX - 1] {
            assert_eq!(v.with(&v.n, e, &v.signature), INVALID, "{}: {e}", v.name());
        }
    }
}

#[test]
fn verify_refuses_small_e() {
    start_module();
    for v in valid() {
        for e in [0, 1, 3, 65535, 65536] {
            assert_eq!(v.with(&v.n, e, &v.signature), INVALID, "{}: {e}", v.name());
        }
    }
}

/// The signature is 0, which is below every modulus. The first byte is odd
/// where the last is even, and the other way round.
#[test]
fn verify_refuses_even_modulus() {
    start_module();
    for v in valid() {
        let (name, zero) = (v.name(), [0].repeat(v.n.len()));
        for (first, last, answer) in [
            (0x81, 0x00, INVALID),
            (0x81, 0xfe, INVALID),
            (0x80, 0xfe, INVALID),
            (0x80, 0x01, MISMATCH),
        ] {
            let n = ends(&v.n, first, last);
            let got = v.with(&n, v.e, &zero);
            assert_eq!(got, answer, "{name}: {first:#x} to {last:#x}");
        }
    }
}

/// The signature is 0, which is below every modulus but 0.
#[test]
fn verify_refuses_short_modulus() {
    start_module();
    for v in valid() {
        let (name, len) = (v.name(), v.n.len());
        let (zero, ones) = ([0].repeat(len), [0xff].repeat(len));
        for (what, n, answer) in [
            ("0", zero.clone(), INVALID),
            ("1", one(len), INVALID),
            ("its top byte clear", ends(&v.n, 0, 1), INVALID),
            ("its top bit clear", ends(&v.n, 0x7f, 1), INVALID),
            (
                "the longest of one bit less",
                ends(&ones, 0x7f, 0xff),
                INVALID,
            ),
            ("the least of its length", ends(&zero, 0x80, 1), MISMATCH),
            ("the greatest", ones, MISMATCH),
        ] {
            // One accepted modulus under Miri, for the cost of each.
            if cfg!(miri) && what == "the greatest" {
                continue;
            }
            assert_eq!(v.with(&n, v.e, &zero), answer, "{name}: {what}");
        }
    }
}

/// The public-key check on its own. The arithmetic also refuses an even `n`
/// and a clear top bit, so the answers above do not show who refused them.
#[test]
fn public_key_check() {
    let n = |first, last| [first, 0x55, last];
    for (first, last, e, valid) in [
        (0x80, 0x01, 65537, true),
        (0xff, 0xff, u64::MAX, true),
        (0x80, 0x00, 65537, false),
        (0x81, 0x02, 65537, false),
        (0x7f, 0x01, 65537, false),
        (0x01, 0x01, 65537, false),
        (0x00, 0x01, 65537, false),
        (0x80, 0x01, 0, false),
        (0x80, 0x01, 1, false),
        (0x80, 0x01, 65535, false),
        (0x80, 0x01, 65536, false),
        (0x80, 0x01, 65538, false),
        (0x80, 0x01, (1 << 32) + 1, true),
        (0x80, 0x01, u64::MAX - 1, false),
    ] {
        let answer = public_key_is_valid(&n(first, last), e);
        assert_eq!(answer, valid, "{first:#x} to {last:#x}, {e}");
    }
}

#[test]
fn verify_refuses_signature_not_below_n() {
    start_module();
    for v in valid() {
        let (name, len) = (v.name(), v.n.len());
        let last = *v.n.last().unwrap();
        let below = ends(&v.n, v.n[0], last - 1);
        for (what, signature, answer) in [
            ("0", [0].repeat(len), MISMATCH),
            ("1", one(len), MISMATCH),
            ("n - 1", below, MISMATCH),
            ("n", v.n.clone(), INVALID),
            ("n + 1", sum(&v.n, &one(len)).unwrap(), INVALID),
            ("s + n", sum(&v.signature, &v.n).unwrap(), INVALID),
            ("the greatest", [0xff].repeat(len), INVALID),
        ] {
            // One value in range under Miri, for the cost of each.
            if cfg!(miri) && matches!(what, "0" | "1") {
                continue;
            }
            assert_eq!(v.with(&v.n, v.e, &signature), answer, "{name}: {what}");
        }
    }
}

/// The most bytes `hash` accepts.
const fn longest(hash: RsaHash) -> u64 {
    match hash {
        RsaHash::Sha256 => (1 << 61) - 1,
        RsaHash::Sha384 | RsaHash::Sha512 => u64::MAX,
    }
}

/// No memory holds a message of that length, so the hash starts from a
/// counter that the seam sets.
#[test]
fn verify_refuses_message_longer_than_the_hash_accepts() {
    start_module();
    for v in valid() {
        for hash in HASHES {
            let up_to_limit = longest(hash) - 7;
            for (before, answer) in [(up_to_limit, MISMATCH), (up_to_limit + 1, INVALID)] {
                // Under Miri the hash of the signature alone gets as far as a
                // mismatch, for the cost of each.
                if cfg!(miri) && answer == MISMATCH && hash != v.hash {
                    continue;
                }
                seam::preset_message_len(before);
                let got = call(v.scheme, hash, &v.n, v.e, b"message", &v.signature);
                assert_eq!(got, answer, "{}: {hash:?} after {before}", v.name());
            }
            // Only the message hash starts there.
            assert_eq!(seam::take_message_len(), None);
        }
    }
}

/// Whatever the module would have answered, it answers `NotOperational` once
/// it has failed after the work.
#[test]
fn verify_state_check_precedes_the_verdict() {
    state_check_precedes_the_verdict(
        "verify::tests::verify_state_check_precedes_the_verdict",
        call,
    );
}

/// As [`verify_state_check_precedes_the_verdict`], for the testing
/// interfaces.
#[test]
fn internal_state_check_precedes_the_verdict() {
    state_check_precedes_the_verdict(
        "verify::tests::internal_state_check_precedes_the_verdict",
        call_internal,
    );
}

fn state_check_precedes_the_verdict(test: &str, call: Call) {
    let inputs = [
        ("valid", Ok(())),
        ("failing", MISMATCH),
        ("invalid", INVALID),
    ];
    let mut cases = Vec::new();
    for scheme in SCHEMES {
        for len in LENGTHS {
            for (input, _) in inputs {
                cases.push(format!("{scheme:?} {len} {input}"));
            }
        }
    }
    assert_eq!(cases.len(), 18);
    let Some(case) = case_in_own_process(test, &cases) else {
        return;
    };
    initialise(AlgorithmProfile::Unrestricted);
    let (function, input) = case.rsplit_once(' ').unwrap();
    let v = valid()
        .into_iter()
        .find(|v| format!("{:?} {}", v.scheme, v.n.len()) == function)
        .unwrap();
    let (_, answer) = inputs.into_iter().find(|(name, _)| *name == input).unwrap();
    let (message, signature): (&[u8], &[u8]) = match input {
        "valid" => (&v.message, &v.signature),
        "failing" => (b"another", &v.signature),
        _ => (&v.message, &v.n),
    };
    let verify = || call(v.scheme, v.hash, &v.n, v.e, message, signature);
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(verify(), answer, "{case}");
    seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    assert_eq!(verify(), not_operational(State::Error), "{case}");
    assert_eq!(state(), State::Error);
}

/// The module state is read again after the work of every scheme, size and
/// hash, here for a signature that does not verify.
#[test]
fn verify_state_check_holds_for_every_hash() {
    state_check_holds_for_every_hash(
        "verify::tests::verify_state_check_holds_for_every_hash",
        call,
    );
}

/// As [`verify_state_check_holds_for_every_hash`], for the testing
/// interfaces.
#[test]
fn internal_state_check_holds_for_every_hash() {
    state_check_holds_for_every_hash(
        "verify::tests::internal_state_check_holds_for_every_hash",
        call_internal,
    );
}

fn state_check_holds_for_every_hash(test: &str, call: Call) {
    let mut functions = Vec::new();
    for scheme in SCHEMES {
        for len in LENGTHS {
            for hash in HASHES {
                functions.push((format!("{scheme:?} {len} {hash:?}"), scheme, len, hash));
            }
        }
    }
    assert_eq!(functions.len(), 18);
    let cases: Vec<String> = functions.iter().map(|(name, ..)| name.clone()).collect();
    let Some(case) = case_in_own_process(test, &cases) else {
        return;
    };
    initialise(AlgorithmProfile::Unrestricted);
    let (_, scheme, len, hash) = functions
        .into_iter()
        .find(|(name, ..)| *name == case)
        .unwrap();
    let (n, signature) = ([0xff].repeat(len), [0].repeat(len));
    let verify = || call(scheme, hash, &n, 65537, b"message", &signature);
    // Unarmed, the same call answers: the refusal below is the fault's.
    assert_eq!(verify(), MISMATCH, "{case}");
    seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    assert_eq!(verify(), not_operational(State::Error), "{case}");
    assert_eq!(state(), State::Error);
}

fn not_operational(current: State) -> Answer {
    Err(SignatureError::Module(Error::NotOperational { current }))
}

/// The gate comes before the inputs, and in it the state before the profile.
/// CNSA 2.0 admits no RSA, so its refusal also names the service each
/// function asked for.
#[test]
fn verify_gate_precedes_the_inputs() {
    let test = "verify::tests::verify_gate_precedes_the_inputs";
    let once = [String::from("once")];
    if case_in_own_process(test, &once).is_none() {
        return;
    }
    // Every input that the public-key, range or length check refuses, one
    // that fails to verify, and one that is all of them.
    let every_input = |scheme, len: usize, hash, expected: Answer| {
        let (good, ones) = (ends(&[0x55].repeat(len), 0xc0, 1), [0xff].repeat(len));
        let even = ends(&good, 0xc0, 2);
        let zero = [0].repeat(len);
        for (what, n, e, signature, long) in [
            ("a mismatch", &good, 65537, &zero, false),
            ("a small e", &good, 3, &zero, false),
            ("an even n", &even, 65537, &zero, false),
            ("a signature above n", &good, 65537, &ones, false),
            ("a long message", &good, 65537, &zero, true),
            ("all of them", &even, 3, &ones, true),
        ] {
            if long {
                seam::preset_message_len(longest(hash));
            }
            let got = call(scheme, hash, n, e, b"message", signature);
            assert_eq!(got, expected, "{scheme:?} {len} {hash:?}: {what}");
            // The refused call did not reach the hash.
            assert_eq!(seam::take_message_len().is_some(), long);
        }
    };
    let all = |expected: &dyn Fn(Scheme, usize, RsaHash) -> Answer| {
        for scheme in SCHEMES {
            for len in LENGTHS {
                for hash in HASHES {
                    every_input(scheme, len, hash, expected(scheme, len, hash));
                }
            }
        }
    };
    all(&|_, _, _| not_operational(State::PowerOff));
    initialise(AlgorithmProfile::Cnsa2);
    all(&|scheme, len, hash| {
        let service = named_service(scheme, len, hash);
        Err(SignatureError::Module(Error::AlgorithmRestricted {
            service,
        }))
    });
    enter_error_state("test");
    all(&|_, _, _| not_operational(State::Error));
}

/// For each scheme, size and hash, a testing interface answers as its service
/// does, for every kind of answer about the signature.
#[test]
fn internal_functions_answer_as_the_services() {
    start_module();
    for v in valid() {
        let another = altered(&v.message, 0);
        let even = altered(&v.n, v.n.len() - 1);
        for scheme in SCHEMES {
            for hash in HASHES {
                // The signature's own alone under Miri, for the cost of each.
                let own = discriminant(&scheme) == discriminant(&v.scheme) && hash == v.hash;
                if cfg!(miri) && !own {
                    continue;
                }
                for (what, n, e, message, signature) in [
                    ("valid", &v.n, v.e, &v.message, &v.signature),
                    ("another message", &v.n, v.e, &another, &v.signature),
                    ("a small e", &v.n, 3, &v.message, &v.signature),
                    ("an even n", &even, v.e, &v.message, &v.signature),
                    ("the signature n", &v.n, v.e, &v.message, &v.n),
                ] {
                    let service = call(scheme, hash, n, e, message, signature);
                    let got = call_internal(scheme, hash, n, e, message, signature);
                    let name = v.name();
                    assert_eq!(got, service, "{name} as {scheme:?} {hash:?}: {what}");
                }
            }
        }
        let got = call_internal(v.scheme, v.hash, &v.n, v.e, &v.message, &v.signature);
        assert_eq!(got, Ok(()), "{}", v.name());
    }
}

/// Before the module has started and after it has failed, a testing interface
/// refuses. Under CNSA 2.0, which admits no RSA, it answers where the service
/// refuses.
#[test]
fn internal_functions_have_the_state_gate_alone() {
    let test = "verify::tests::internal_functions_have_the_state_gate_alone";
    let once = [String::from("once")];
    if case_in_own_process(test, &once).is_none() {
        return;
    }
    let all = |expected: Answer| {
        for scheme in SCHEMES {
            for len in LENGTHS {
                for hash in HASHES {
                    let (n, signature) = ([0xff].repeat(len), [0].repeat(len));
                    // Under Miri one hash at 2048 bits gets as far as a
                    // mismatch, for the cost of each.
                    let computed = (len, hash) == (256, RsaHash::Sha256);
                    if cfg!(miri) && expected == MISMATCH && !computed {
                        continue;
                    }
                    let got = call_internal(scheme, hash, &n, 65537, b"message", &signature);
                    assert_eq!(got, expected, "{scheme:?} {len} {hash:?}");
                    let restricted = matches!(
                        call(scheme, hash, &n, 65537, b"message", &signature),
                        Err(SignatureError::Module(Error::AlgorithmRestricted { .. }))
                    );
                    assert_eq!(restricted, expected == MISMATCH);
                }
            }
        }
    };
    all(not_operational(State::PowerOff));
    initialise(AlgorithmProfile::Cnsa2);
    all(MISMATCH);
    enter_error_state("test");
    all(not_operational(State::Error));
}

/// The service whose name states `scheme`, the bits of `len` and `hash`.
pub(super) fn named_service(scheme: Scheme, len: usize, hash: RsaHash) -> Service {
    const ALL: [Service; 18] = [
        Service::RsaPkcs1v15Verify2048Sha256,
        Service::RsaPkcs1v15Verify2048Sha384,
        Service::RsaPkcs1v15Verify2048Sha512,
        Service::RsaPkcs1v15Verify3072Sha256,
        Service::RsaPkcs1v15Verify3072Sha384,
        Service::RsaPkcs1v15Verify3072Sha512,
        Service::RsaPkcs1v15Verify4096Sha256,
        Service::RsaPkcs1v15Verify4096Sha384,
        Service::RsaPkcs1v15Verify4096Sha512,
        Service::RsaPssVerify2048Sha256,
        Service::RsaPssVerify2048Sha384,
        Service::RsaPssVerify2048Sha512,
        Service::RsaPssVerify3072Sha256,
        Service::RsaPssVerify3072Sha384,
        Service::RsaPssVerify3072Sha512,
        Service::RsaPssVerify4096Sha256,
        Service::RsaPssVerify4096Sha384,
        Service::RsaPssVerify4096Sha512,
    ];
    let scheme = match scheme {
        Scheme::Pkcs1V15 => "Pkcs1v15",
        Scheme::Pss => "Pss",
    };
    let name = format!("Rsa{scheme}Verify{}{hash:?}", len * 8);
    ALL.into_iter()
        .find(|service| format!("{service:?}") == name)
        .unwrap()
}

#[test]
fn each_scheme_size_and_hash_has_its_service() {
    let mut services = Vec::new();
    for scheme in SCHEMES {
        for len in LENGTHS {
            for hash in HASHES {
                let service = service(scheme, size(len), hash);
                assert_eq!(service, named_service(scheme, len, hash));
                assert!(!services.contains(&service));
                services.push(service);
            }
        }
    }
    assert_eq!(services.len(), 18);
}

#[test]
fn signature_error_texts() {
    let mismatch = SignatureError::Mismatch.to_string();
    assert!(mismatch.contains("did not verify"), "{mismatch}");
    let module = SignatureError::from(Error::InvalidInput);
    assert_eq!(module, SignatureError::Module(Error::InvalidInput));
    let text = module.to_string();
    assert!(text.ends_with(&Error::InvalidInput.to_string()), "{text}");
}
