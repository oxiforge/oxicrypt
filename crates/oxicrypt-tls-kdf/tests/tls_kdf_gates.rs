//! Every public TLS function and every `_internal` form of `oxicrypt-tls-kdf`
//! against each module state and algorithm profile.
//!
//! The module state is process-global and each transition is one-way, so
//! each of the eight cells runs in a process of its own.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicUsize, Ordering};

use oxicrypt_hmac::{HmacSha256, HmacSha384, HmacSha512};
use oxicrypt_kdf::KdfError;
use oxicrypt_module::{
    AlgorithmProfile, Error, KatEntry, SelfTestFailure, Service, State, active_profile,
    initialize_with_profile, initialize_with_tests, state,
};
use oxicrypt_tls_kdf::{
    MASTER_SECRET_LEN, Tls12Prf, Tls13Prf, tls12_extended_master_secret,
    tls12_extended_master_secret_internal, tls12_key_expansion, tls12_key_expansion_internal,
    tls13_derive_secret, tls13_derive_secret_internal, tls13_hkdf_expand_label,
    tls13_hkdf_expand_label_internal,
};

/// Set in a child process to the name of the cell it runs.
const CELL: &str = "OXICRYPT_TLS_KDF_GATES_CELL";

/// Byte the output buffers are filled with before each call.
const PATTERN: u8 = 0xa5;

/// Length of the key-block and TLS 1.3 output buffers for valid input.
const OUT_LEN: usize = 64;

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

type Derive = fn(&[u8], &mut [u8; MASTER_SECRET_LEN]) -> Result<(), KdfError>;
type Fill = fn(&mut [u8]) -> Result<(), KdfError>;

/// How a function is called, and with which invalid input besides valid
/// input.
#[derive(Clone, Copy)]
enum Shape {
    /// Called with a 48-byte and with an empty pre-master secret, into a
    /// 48-byte output.
    MasterSecret(Derive),
    /// Called with a 64-, a 0- and a 257-byte key block.
    KeyBlock(Fill),
    /// Called with a valid label and with an empty one, into a 64-byte
    /// buffer; the Derive-Secret forms write only its first `L` bytes.
    Tls13 { valid: Fill, empty_label: Fill },
}

/// One instantiation of one function, in its public and `_internal` forms.
struct Instantiation {
    name: &'static str,
    service: Service,
    public: Shape,
    internal: Shape,
}

fn ems<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), KdfError> {
    tls12_extended_master_secret::<P, L>(pre_master_secret, &[0x11; L], out)
}

fn ems_internal<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: &[u8],
    out: &mut [u8; MASTER_SECRET_LEN],
) -> Result<(), KdfError> {
    tls12_extended_master_secret_internal::<P, L>(pre_master_secret, &[0x11; L], out)
}

fn key_expansion<P: Tls12Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    tls12_key_expansion::<P, L>(&[0x22; 48], &[0x33; 32], &[0x44; 32], out)
}

fn key_expansion_internal<P: Tls12Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    tls12_key_expansion_internal::<P, L>(&[0x22; 48], &[0x33; 32], &[0x44; 32], out)
}

fn expand_label<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    tls13_hkdf_expand_label::<P, L>(&[0x55; L], b"key", b"", out)
}

fn expand_label_empty<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    tls13_hkdf_expand_label::<P, L>(&[0x55; L], b"", b"", out)
}

fn expand_label_internal<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    tls13_hkdf_expand_label_internal::<P, L>(&[0x55; L], b"key", b"", out)
}

fn expand_label_internal_empty<P: Tls13Prf<L>, const L: usize>(
    out: &mut [u8],
) -> Result<(), KdfError> {
    tls13_hkdf_expand_label_internal::<P, L>(&[0x55; L], b"", b"", out)
}

fn derive_secret<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    let out = &mut out[..L];
    tls13_derive_secret::<P, L>(&[0x55; L], b"derived", &[0x66; L], out)
}

fn derive_secret_empty<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    let out = &mut out[..L];
    tls13_derive_secret::<P, L>(&[0x55; L], b"", &[0x66; L], out)
}

fn derive_secret_internal<P: Tls13Prf<L>, const L: usize>(out: &mut [u8]) -> Result<(), KdfError> {
    let out = &mut out[..L];
    tls13_derive_secret_internal::<P, L>(&[0x55; L], b"derived", &[0x66; L], out)
}

fn derive_secret_internal_empty<P: Tls13Prf<L>, const L: usize>(
    out: &mut [u8],
) -> Result<(), KdfError> {
    let out = &mut out[..L];
    tls13_derive_secret_internal::<P, L>(&[0x55; L], b"", &[0x66; L], out)
}

/// The ten public instantiations, each with its `_internal` form.
const INSTANTIATIONS: [Instantiation; 10] = [
    Instantiation {
        name: "tls12_extended_master_secret<HmacSha256>",
        service: Service::Tls12KdfSha256,
        public: Shape::MasterSecret(ems::<HmacSha256, 32>),
        internal: Shape::MasterSecret(ems_internal::<HmacSha256, 32>),
    },
    Instantiation {
        name: "tls12_extended_master_secret<HmacSha384>",
        service: Service::Tls12KdfSha384,
        public: Shape::MasterSecret(ems::<HmacSha384, 48>),
        internal: Shape::MasterSecret(ems_internal::<HmacSha384, 48>),
    },
    Instantiation {
        name: "tls12_extended_master_secret<HmacSha512>",
        service: Service::Tls12KdfSha512,
        public: Shape::MasterSecret(ems::<HmacSha512, 64>),
        internal: Shape::MasterSecret(ems_internal::<HmacSha512, 64>),
    },
    Instantiation {
        name: "tls12_key_expansion<HmacSha256>",
        service: Service::Tls12KdfSha256,
        public: Shape::KeyBlock(key_expansion::<HmacSha256, 32>),
        internal: Shape::KeyBlock(key_expansion_internal::<HmacSha256, 32>),
    },
    Instantiation {
        name: "tls12_key_expansion<HmacSha384>",
        service: Service::Tls12KdfSha384,
        public: Shape::KeyBlock(key_expansion::<HmacSha384, 48>),
        internal: Shape::KeyBlock(key_expansion_internal::<HmacSha384, 48>),
    },
    Instantiation {
        name: "tls12_key_expansion<HmacSha512>",
        service: Service::Tls12KdfSha512,
        public: Shape::KeyBlock(key_expansion::<HmacSha512, 64>),
        internal: Shape::KeyBlock(key_expansion_internal::<HmacSha512, 64>),
    },
    Instantiation {
        name: "tls13_hkdf_expand_label<HmacSha256>",
        service: Service::Tls13KdfSha256,
        public: Shape::Tls13 {
            valid: expand_label::<HmacSha256, 32>,
            empty_label: expand_label_empty::<HmacSha256, 32>,
        },
        internal: Shape::Tls13 {
            valid: expand_label_internal::<HmacSha256, 32>,
            empty_label: expand_label_internal_empty::<HmacSha256, 32>,
        },
    },
    Instantiation {
        name: "tls13_hkdf_expand_label<HmacSha384>",
        service: Service::Tls13KdfSha384,
        public: Shape::Tls13 {
            valid: expand_label::<HmacSha384, 48>,
            empty_label: expand_label_empty::<HmacSha384, 48>,
        },
        internal: Shape::Tls13 {
            valid: expand_label_internal::<HmacSha384, 48>,
            empty_label: expand_label_internal_empty::<HmacSha384, 48>,
        },
    },
    Instantiation {
        name: "tls13_derive_secret<HmacSha256>",
        service: Service::Tls13KdfSha256,
        public: Shape::Tls13 {
            valid: derive_secret::<HmacSha256, 32>,
            empty_label: derive_secret_empty::<HmacSha256, 32>,
        },
        internal: Shape::Tls13 {
            valid: derive_secret_internal::<HmacSha256, 32>,
            empty_label: derive_secret_internal_empty::<HmacSha256, 32>,
        },
    },
    Instantiation {
        name: "tls13_derive_secret<HmacSha384>",
        service: Service::Tls13KdfSha384,
        public: Shape::Tls13 {
            valid: derive_secret::<HmacSha384, 48>,
            empty_label: derive_secret_empty::<HmacSha384, 48>,
        },
        internal: Shape::Tls13 {
            valid: derive_secret_internal::<HmacSha384, 48>,
            empty_label: derive_secret_internal_empty::<HmacSha384, 48>,
        },
    },
];

/// What a call is expected to do.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Return this module error for valid and invalid input alike, and
    /// leave the output buffer as it was passed.
    Refused(Error),
    /// Run: succeed on valid input and refuse invalid input, leaving the
    /// output buffer as it was passed: a 257-byte key block with
    /// `OutputTooLong`, any other with `InvalidInput`.
    Runs,
}

fn call(f: Fill, len: usize) -> (Result<(), KdfError>, Vec<u8>) {
    let mut out = vec![PATTERN; len];
    let result = f(&mut out);
    assert_eq!(out.len(), len);
    (result, out)
}

fn call_master_secret(f: Derive, pre_master_secret: &[u8]) -> (Result<(), KdfError>, Vec<u8>) {
    let mut out = [PATTERN; MASTER_SECRET_LEN];
    let result = f(pre_master_secret, &mut out);
    (result, out.to_vec())
}

fn refused_untouched(what: &str, (result, out): (Result<(), KdfError>, Vec<u8>), e: KdfError) {
    assert_eq!(result, Err(e), "{what}");
    assert!(out.iter().all(|&b| b == PATTERN), "{what}: output written");
}

/// Calls `shape` with valid and invalid input and checks each result against
/// `expect`; returns the number of calls checked.
fn check(what: &str, shape: Shape, expect: Expect) -> usize {
    match shape {
        Shape::MasterSecret(f) => {
            let valid = call_master_secret(f, &[0x77; 48]);
            let empty = call_master_secret(f, &[]);
            let refusal = match expect {
                Expect::Refused(e) => {
                    refused_untouched(what, valid, KdfError::Module(e));
                    KdfError::Module(e)
                }
                Expect::Runs => {
                    assert_eq!(valid.0, Ok(()), "{what}");
                    assert!(valid.1.iter().any(|&b| b != PATTERN), "{what}: not written");
                    KdfError::Module(Error::InvalidInput)
                }
            };
            refused_untouched(&format!("{what}, empty pre-master secret"), empty, refusal);
            2
        }
        Shape::KeyBlock(f) => {
            let valid = call(f, OUT_LEN);
            let invalid = [(0, call(f, 0)), (257, call(f, 257))];
            for (len, outcome) in invalid {
                let refusal = match expect {
                    Expect::Refused(e) => KdfError::Module(e),
                    Expect::Runs if len == 0 => KdfError::Module(Error::InvalidInput),
                    Expect::Runs => KdfError::OutputTooLong,
                };
                refused_untouched(&format!("{what}, {len}-byte key block"), outcome, refusal);
            }
            match expect {
                Expect::Refused(e) => refused_untouched(what, valid, KdfError::Module(e)),
                Expect::Runs => {
                    assert_eq!(valid.0, Ok(()), "{what}");
                    assert!(valid.1.iter().any(|&b| b != PATTERN), "{what}: not written");
                }
            }
            3
        }
        Shape::Tls13 { valid, empty_label } => {
            let valid = call(valid, OUT_LEN);
            let empty = call(empty_label, OUT_LEN);
            match expect {
                Expect::Refused(e) => {
                    refused_untouched(what, valid, KdfError::Module(e));
                    refused_untouched(&format!("{what}, empty label"), empty, KdfError::Module(e));
                }
                Expect::Runs => {
                    assert_eq!(valid.0, Ok(()), "{what}");
                    assert!(valid.1.iter().any(|&b| b != PATTERN), "{what}: not written");
                    refused_untouched(
                        &format!("{what}, empty label"),
                        empty,
                        KdfError::Module(Error::InvalidInput),
                    );
                }
            }
            2
        }
    }
}

/// Checks every public instantiation against `public` and every `_internal`
/// form against `internal`; returns the number of calls checked.
fn every(public: impl Fn(&Instantiation) -> Expect, internal: Expect) -> usize {
    assert_eq!(INSTANTIATIONS.len(), 10);
    let mut calls = 0;
    for i in &INSTANTIATIONS {
        calls += check(i.name, i.public, public(i));
        calls += check(&format!("{}_internal", i.name), i.internal, internal);
    }
    calls
}

/// Calls checked by one pass of [`every`]: two for each of the six
/// master-secret forms, three for each of the six key-expansion forms and
/// two for each of the eight TLS 1.3 forms.
const PASS: usize = 6 * 2 + 6 * 3 + 8 * 2;

/// Every function refuses with `NotOperational` naming `current`.
fn all_refuse(current: State) -> usize {
    assert_eq!(state(), current);
    let refusal = Expect::Refused(Error::NotOperational { current });
    every(|_| refusal, refusal)
}

/// Under a restricting profile, each public instantiation refuses with its
/// own identifier and each `_internal` form runs.
fn restricted(profile: AlgorithmProfile) -> usize {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(state(), State::Operational);
    every(
        |i| Expect::Refused(Error::AlgorithmRestricted { service: i.service }),
        Expect::Runs,
    )
}

/// Calls checked inside the self-test, on its own thread and on another.
static SELF_TEST_CALLS: AtomicUsize = AtomicUsize::new(0);

/// A power-up self-test that checks every function on the thread running the
/// self-tests, where the public functions refuse and the `_internal` forms
/// run, and on a second thread, where both refuse.
#[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
fn self_test_cell() -> Result<(), SelfTestFailure> {
    let refusal = Expect::Refused(Error::NotOperational {
        current: State::SelfTest,
    });
    assert_eq!(state(), State::SelfTest);
    let own = every(|_| refusal, Expect::Runs);
    let other = std::thread::scope(|s| s.spawn(|| every(|_| refusal, refusal)).join().unwrap());
    SELF_TEST_CALLS.store(own + other, Ordering::Release);
    Ok(())
}

/// The cells, each with the number of calls it must check and the profile
/// that must be active once it has run (`Unrestricted`, the default, where
/// initialisation does not choose one).
const CELLS: [(&str, usize, AlgorithmProfile); 8] = [
    ("power_off", PASS, AlgorithmProfile::Unrestricted),
    ("error", PASS, AlgorithmProfile::Unrestricted),
    ("integrity_unverified", PASS, AlgorithmProfile::Unrestricted),
    ("cnsa1", PASS, AlgorithmProfile::Cnsa1),
    ("cnsa2", PASS, AlgorithmProfile::Cnsa2),
    ("migration", PASS, AlgorithmProfile::Migration),
    ("unrestricted", PASS, AlgorithmProfile::Unrestricted),
    ("self_test", 2 * PASS, AlgorithmProfile::Unrestricted),
];

/// Runs one cell in this process and returns the number of calls it checked.
fn run_cell(name: &str) -> usize {
    match name {
        "power_off" => all_refuse(State::PowerOff),
        "error" => {
            let failing = [KatEntry {
                name: "failing self-test",
                run: || Err(SelfTestFailure),
            }];
            assert!(initialize_with_tests(UNSIGNED_TEST_BINARY, &failing).is_err());
            all_refuse(State::Error)
        }
        "integrity_unverified" => {
            assert_eq!(
                initialize_with_tests(&[], &[]),
                Err(Error::IntegrityNotAttested)
            );
            all_refuse(State::IntegrityUnverified)
        }
        "cnsa1" => restricted(AlgorithmProfile::Cnsa1),
        "cnsa2" => restricted(AlgorithmProfile::Cnsa2),
        "migration" => restricted(AlgorithmProfile::Migration),
        "unrestricted" => {
            initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
            assert_eq!(state(), State::Operational);
            every(|_| Expect::Runs, Expect::Runs)
        }
        "self_test" => {
            let tests = [KatEntry {
                name: "checks every TLS function in SelfTest",
                run: self_test_cell,
            }];
            initialize_with_tests(UNSIGNED_TEST_BINARY, &tests).unwrap();
            assert_eq!(state(), State::Operational);
            SELF_TEST_CALLS.load(Ordering::Acquire)
        }
        other => panic!("unknown cell {other}"),
    }
}

/// The text a child prints once its cell has run.
fn marker(name: &str, calls: usize) -> String {
    format!("tls_kdf_gates cell {name} checked {calls} calls")
}

#[test]
fn tls_kdf_gates() {
    if let Some(name) = std::env::var_os(CELL) {
        let name = name.into_string().unwrap();
        let calls = run_cell(&name);
        let cell = CELLS.iter().find(|c| c.0 == name).unwrap();
        assert_eq!(active_profile(), cell.2, "profile of cell {name}");
        println!("{}", marker(&name, calls));
        return;
    }
    let mut ran: Vec<&str> = Vec::new();
    for (name, calls, _) in CELLS {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "tls_kdf_gates",
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(CELL, name)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success()
                && stdout.contains(&marker(name, calls))
                && stdout.contains("test result: ok. 1 passed"),
            "cell {name} did not check {calls} calls in its own process:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        ran.push(name);
    }
    ran.sort_unstable();
    assert_eq!(
        ran,
        [
            "cnsa1",
            "cnsa2",
            "error",
            "integrity_unverified",
            "migration",
            "power_off",
            "self_test",
            "unrestricted",
        ]
    );
}
