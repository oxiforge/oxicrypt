//! ECDSA verification gives no verdict once the module has entered its error
//! state, whatever the verdict was: the final state check comes before every
//! answer of `verify` and, with the `testing-interfaces` feature, of
//! `verify_internal` and `validate_public_key`, on both curves (ISO/IEC
//! 19790 §7.3.3 and §7.10.1). Key
//! generation reports that refusal, met in its pairwise consistency test, as
//! it is and not as a failed test.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdsa::{SignatureError, p256_ecdsa, p384_ecdsa, seam};
use oxicrypt_module::{Error, KatEntry, State, initialize_with_tests, state};

#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod isolated;

/// Set in a child process to its parent and the case it runs.
const CHILD: &str = "OXICRYPT_VERIFY_STATE_CASE";

/// The case this process runs, in a child, and `None` in the parent.
///
/// Panics when [`CHILD`] was left in the environment, as
/// [`isolated::case_from_parent`] says.
fn case_of_child() -> Option<String> {
    let value = std::env::var(CHILD).ok()?;
    Some(isolated::case_from_parent(CHILD, &value).to_owned())
}

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Answer = Result<(), SignatureError>;

/// A function under test by name, called with the input that is named.
type Function = (&'static str, fn(&str) -> Answer);

/// The functions under test.
const FUNCTIONS: &[Function] = &[
    ("p256 verify", |what| p256(p256_ecdsa::verify, what)),
    ("p384 verify", |what| p384(p384_ecdsa::verify, what)),
    #[cfg(feature = "testing-interfaces")]
    ("p256 internal", |what| {
        p256(p256_ecdsa::verify_internal, what)
    }),
    #[cfg(feature = "testing-interfaces")]
    ("p384 internal", |what| {
        p384(p384_ecdsa::verify_internal, what)
    }),
    #[cfg(feature = "testing-interfaces")]
    ("p256 validate", |what| {
        let validate = |key: &_, _: &_, _: &_| Ok(p256_ecdsa::validate_public_key(key)?);
        p256(validate, what)
    }),
    #[cfg(feature = "testing-interfaces")]
    ("p384 validate", |what| {
        let validate = |key: &_, _: &_, _: &_| Ok(p384_ecdsa::validate_public_key(key)?);
        p384(validate, what)
    }),
];

/// What the function is given, and what it answers in a module that stays
/// operational.
const INPUTS: [(&str, Answer); 3] = [
    ("valid", Ok(())),
    ("invalid signature", Err(SignatureError::Mismatch)),
    (
        "invalid key",
        Err(SignatureError::Module(Error::InvalidInput)),
    ),
];

/// The P-256 public key of the private key whose 32 bytes are all 1.
const P256_KEY: [u8; 65] = [
    0x04, 0x6f, 0xf0, 0x3b, 0x94, 0x92, 0x41, 0xce, 0x1d, 0xad, 0xd4, 0x35, 0x19, 0xe6, 0x96, 0x0e,
    0x0a, 0x85, 0xb4, 0x1a, 0x69, 0xa0, 0x5c, 0x32, 0x81, 0x03, 0xaa, 0x2b, 0xce, 0x15, 0x94, 0xca,
    0x16, 0x3c, 0x4f, 0x75, 0x3a, 0x55, 0xbf, 0x01, 0xdc, 0x53, 0xf6, 0xc0, 0xb0, 0xc7, 0xee, 0xe7,
    0x8b, 0x40, 0xc6, 0xff, 0x7d, 0x25, 0xa9, 0x6e, 0x22, 0x82, 0xb9, 0x89, 0xce, 0xf7, 0x1c, 0x14,
    0x4a,
];

/// Its signature of `b"message"` with SHA-256, under the `k` whose 32 bytes
/// are all 2.
const P256_SIGNATURE: [u8; 64] = [
    0x55, 0x0f, 0x47, 0x10, 0x03, 0xf3, 0xdf, 0x97, 0xc3, 0xdf, 0x50, 0x6a, 0xc7, 0x97, 0xf6, 0x72,
    0x1f, 0xb1, 0xa1, 0xfb, 0x7b, 0x8f, 0x6f, 0x83, 0xd2, 0x24, 0x49, 0x8a, 0x65, 0xc8, 0x8e, 0x24,
    0x0f, 0xd7, 0x87, 0x08, 0x31, 0xba, 0x60, 0xfa, 0x9a, 0x60, 0xf4, 0x17, 0x4d, 0x00, 0xc9, 0x0e,
    0xc6, 0xac, 0x74, 0x4b, 0xde, 0xef, 0xcc, 0xbf, 0xac, 0x1f, 0x29, 0x0c, 0xc7, 0x35, 0xce, 0xca,
];

/// The P-384 public key of the private key whose 48 bytes are all 1.
const P384_KEY: [u8; 97] = [
    0x04, 0x43, 0xe3, 0xaf, 0x2a, 0x0d, 0xb9, 0x08, 0x67, 0x50, 0x97, 0x68, 0x77, 0x65, 0x0f, 0x42,
    0x6d, 0x21, 0x57, 0xa4, 0x5e, 0x10, 0xde, 0x64, 0x6f, 0xf8, 0x57, 0x19, 0x8b, 0x22, 0x6d, 0xf0,
    0xd4, 0xb2, 0x24, 0x34, 0x08, 0xe0, 0x3b, 0xa7, 0x11, 0xd9, 0xc3, 0x4c, 0x51, 0xcb, 0x34, 0x44,
    0x13, 0xdd, 0x12, 0xe3, 0xce, 0xa2, 0x0d, 0x51, 0x12, 0xf0, 0x6b, 0x08, 0x31, 0xd2, 0xea, 0x13,
    0x9b, 0xa3, 0x40, 0x61, 0xf8, 0x31, 0x0e, 0x97, 0x44, 0xfd, 0x18, 0xd9, 0x15, 0xef, 0x34, 0xf6,
    0xf2, 0xc6, 0x70, 0xe3, 0x4c, 0x63, 0xee, 0xb8, 0x0b, 0xcc, 0x61, 0x3e, 0xcb, 0x91, 0xf2, 0xc1,
    0x96,
];

/// Its signature of `b"message"` with SHA-384, under the `k` whose 48 bytes
/// are all 2.
const P384_SIGNATURE: [u8; 96] = [
    0x31, 0x61, 0x40, 0xc2, 0x68, 0xc8, 0x84, 0x1c, 0xdd, 0xd1, 0xdc, 0xbb, 0x51, 0xa1, 0x1d, 0x51,
    0x6d, 0x28, 0x5c, 0xdd, 0xa6, 0x97, 0x9f, 0x1d, 0xb9, 0x23, 0x0b, 0x9a, 0x94, 0x36, 0xf0, 0x7e,
    0xa3, 0xba, 0xcb, 0x8f, 0x42, 0x00, 0xe3, 0x82, 0x63, 0x43, 0x38, 0x48, 0x4d, 0x19, 0xcd, 0xf4,
    0x59, 0x2d, 0x66, 0x88, 0x41, 0xf8, 0xb6, 0x62, 0xc5, 0x28, 0x18, 0x83, 0x87, 0xd8, 0x07, 0x50,
    0x18, 0x34, 0x84, 0x5b, 0x86, 0x50, 0x73, 0x00, 0x10, 0x97, 0xdf, 0xe5, 0x98, 0x6b, 0x51, 0x4c,
    0x45, 0x96, 0x2a, 0xeb, 0xa1, 0xd8, 0xd0, 0x5e, 0xa2, 0x03, 0x6a, 0xb9, 0xf8, 0x44, 0x3a, 0x68,
];

fn p256(verify: fn(&[u8; 65], &[u8], &[u8; 64]) -> Answer, what: &str) -> Answer {
    let (mut key, mut sig) = (P256_KEY, P256_SIGNATURE);
    alter(what, &mut key, &mut sig);
    verify(&key, b"message", &sig)
}

fn p384(verify: fn(&[u8; 97], &[u8], &[u8; 96]) -> Answer, what: &str) -> Answer {
    let (mut key, mut sig) = (P384_KEY, P384_SIGNATURE);
    alter(what, &mut key, &mut sig);
    verify(&key, b"message", &sig)
}

fn alter(what: &str, key: &mut [u8], sig: &mut [u8]) {
    match what {
        "valid" => {}
        "invalid signature" => *sig.last_mut().unwrap() ^= 1,
        "invalid key" => key[0] = 2,
        _ => panic!("{what}"),
    }
}

/// The error state is one-way and belongs to the process, and a call in it
/// is refused at its gate, so each case has a process of its own.
#[test]
fn verify_gives_no_verdict_after_error_state() {
    let child = case_of_child();
    let mut cases = 0;
    for (function, call) in FUNCTIONS {
        for (input, answer) in INPUTS {
            if function.ends_with("validate") && input == "invalid signature" {
                continue; // The function takes no signature.
            }
            let case = format!("{function}, {input}");
            match child.as_deref() {
                None => run_alone("verify_gives_no_verdict_after_error_state", &case),
                Some(only) if only == case => refuses(&case, || call(input), answer),
                Some(_) => continue,
            }
            cases += 1;
        }
    }
    let all = if cfg!(feature = "testing-interfaces") {
        16
    } else {
        6
    };
    assert_eq!(cases, if child.is_some() { 1 } else { all });
}

/// Checks that `call` gives `answer`, and that it gives `NotOperational` in
/// place of it when the module fails after the work.
fn refuses(case: &str, call: impl Fn() -> Answer, answer: Answer) {
    initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
    assert_eq!(call(), answer, "{case}");
    seam::fail_after_verification();
    assert_eq!(state(), State::Operational);
    let refused = Error::NotOperational {
        current: State::Error,
    };
    assert_eq!(call(), Err(SignatureError::Module(refused)), "{case}");
    assert_eq!(state(), State::Error);
}

/// Key generation of a curve by name, from `drbg`.
type Generate = (&'static str, fn(&mut HmacDrbgSha256) -> Result<(), Error>);

/// A module that fails after the verification of a pairwise consistency test
/// makes `generate` return `NotOperational`, on both curves.
#[test]
fn generate_reports_a_module_that_fails_in_its_pairwise_test() {
    const CURVES: [Generate; 2] = [
        ("p256 generate", |drbg| {
            p256_ecdsa::EcdsaP256PrivateKey::generate(drbg).map(drop)
        }),
        ("p384 generate", |drbg| {
            p384_ecdsa::EcdsaP384PrivateKey::generate(drbg).map(drop)
        }),
    ];
    let child = case_of_child();
    let mut cases = 0;
    for (case, generate) in CURVES {
        match child.as_deref() {
            None => run_alone(
                "generate_reports_a_module_that_fails_in_its_pairwise_test",
                case,
            ),
            Some(only) if only == case => {
                initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
                let mut drbg = HmacDrbgSha256::new();
                drbg.instantiate_from_module(b"generate").unwrap();
                assert_eq!(generate(&mut drbg), Ok(()), "{case}");
                seam::fail_after_verification();
                let refused = Error::NotOperational {
                    current: State::Error,
                };
                assert_eq!(generate(&mut drbg), Err(refused), "{case}");
            }
            Some(_) => continue,
        }
        cases += 1;
    }
    assert_eq!(cases, if child.is_some() { 1 } else { 2 });
}

/// Runs `test` for `case` alone in a child process of this binary.
fn run_alone(test: &str, case: &str) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .arg(test)
        .args(isolated::CHILD_ARGS)
        .env(CHILD, isolated::value_for_child(case))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{case} did not pass in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
