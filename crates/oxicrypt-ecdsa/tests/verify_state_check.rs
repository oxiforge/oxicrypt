//! ECDSA verification gives no verdict once the module has entered its error
//! state, whatever the verdict was: the final state check comes before every
//! answer of `verify` and of `verify_internal` on both curves (ISO/IEC 19790
//! §7.3.3 and §7.10.1). Key generation reports that refusal, met in its
//! pairwise consistency test, as it is and not as a failed test.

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

/// The four functions under test, each with a signature made here.
const FUNCTIONS: [Function; 4] = [
    ("p256 verify", |what| p256(p256_ecdsa::verify, what)),
    ("p256 internal", |what| {
        p256(p256_ecdsa::verify_internal, what)
    }),
    ("p384 verify", |what| p384(p384_ecdsa::verify, what)),
    ("p384 internal", |what| {
        p384(p384_ecdsa::verify_internal, what)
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

fn p256(verify: fn(&[u8; 65], &[u8], &[u8; 64]) -> Answer, what: &str) -> Answer {
    let mut key = p256_ecdsa::derive_public_key(&[1; 32]).unwrap();
    let mut sig = p256_ecdsa::sign_with_k(&[1; 32], b"message", &[2; 32]).unwrap();
    alter(what, &mut key, &mut sig);
    verify(&key, b"message", &sig)
}

fn p384(verify: fn(&[u8; 97], &[u8], &[u8; 96]) -> Answer, what: &str) -> Answer {
    let mut key = p384_ecdsa::derive_public_key(&[1; 48]).unwrap();
    let mut sig = p384_ecdsa::sign_with_k(&[1; 48], b"message", &[2; 48]).unwrap();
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
            let case = format!("{function}, {input}");
            match child.as_deref() {
                None => run_alone("verify_gives_no_verdict_after_error_state", &case),
                Some(only) if only == case => refuses(&case, || call(input), answer),
                Some(_) => continue,
            }
            cases += 1;
        }
    }
    assert_eq!(cases, if child.is_some() { 1 } else { 12 });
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
