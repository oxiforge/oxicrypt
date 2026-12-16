//! The public and hidden functions of `oxicrypt-kdf` in each module state.
//!
//! The module state is process-global and each transition is one-way, so
//! every test here runs in a process of its own.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod common;

use common::{Outcome, UNSIGNED_TEST_BINARY, isolated, on};
use oxicrypt_kdf::{
    HkdfSha256, KdfError, Pbkdf2HmacSha256, Sp800_108CounterHmacSha256,
    Sp800_108DoublePipelineHmacSha256, Sp800_108FeedbackHmacSha256,
};
use oxicrypt_module::{Error, KatEntry, SelfTestFailure, State, initialize_with_tests, state};

/// One function on a sentinel-filled output, called with valid inputs
/// (`false`) or with an input it refuses in `Operational` (`true`): an
/// empty `ikm` for `Hkdf::derive` and `Hkdf::extract`, an output over
/// 255 × `L` for `Hkdf::expand`. The deprecated SHA-512 extract takes valid
/// inputs either way.
type Call = fn(bool) -> Outcome;

/// The nine public and deprecated functions.
const PUBLIC: [(&str, Call); 9] = [
    ("Hkdf::derive", |bad| {
        let ikm: &[u8] = if bad { b"" } else { b"ikm" };
        on(32, |o| HkdfSha256::derive(None, ikm, b"info", o))
    }),
    ("Hkdf::extract", |bad| {
        let ikm: &[u8] = if bad { b"" } else { b"ikm" };
        on(32, |o| {
            HkdfSha256::extract(Some(b"salt"), ikm, o.try_into().unwrap())
        })
    }),
    ("Hkdf::expand", |bad| {
        let len = if bad { 255 * 32 + 1 } else { 32 };
        on(len, |o| HkdfSha256::expand(&[1; 32], b"info", o))
    }),
    ("hkdf_sha512_extract_deprecated", |_| {
        on(64, |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_extract_deprecated(None, b"ikm", o.try_into().unwrap())
        })
    }),
    ("hkdf_sha512_expand_deprecated", |bad| {
        let len = if bad { 255 * 64 + 1 } else { 64 };
        on(len, |o| {
            #[allow(deprecated)]
            oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], b"info", o)
        })
    }),
    ("Sp800_108Counter::derive", |bad| {
        let label: &[u8] = if bad { b"a\0b" } else { b"label" };
        on(32, |o| {
            Sp800_108CounterHmacSha256::derive(&[7; 32], label, b"ctx", o)
        })
    }),
    ("Sp800_108Feedback::derive", |bad| {
        let label: &[u8] = if bad { b"a\0b" } else { b"label" };
        on(32, |o| {
            Sp800_108FeedbackHmacSha256::derive(&[7; 32], &[9; 32], label, b"ctx", o)
        })
    }),
    ("Sp800_108DoublePipeline::derive", |bad| {
        let label: &[u8] = if bad { b"a\0b" } else { b"label" };
        on(32, |o| {
            Sp800_108DoublePipelineHmacSha256::derive(&[7; 32], label, b"ctx", o)
        })
    }),
    ("Pbkdf2::derive", |bad| {
        let salt: &[u8] = if bad { &[1] } else { &[1; 16] };
        on(14, |o| {
            Pbkdf2HmacSha256::derive(b"0123456789", salt, 1_000, o)
        })
    }),
];

/// One hidden function on an output of `len` bytes, with valid inputs
/// (`false`) or with an input it refuses in `Operational` (`true`). The
/// three fixed-data functions refuse only an output too large to allocate
/// in a test, so they take valid inputs either way.
type HiddenCall = fn(usize, bool) -> Outcome;

/// The six hidden functions.
const HIDDEN: [(&str, HiddenCall); 6] = [
    ("hkdf_expand_internal", |len, bad| {
        let len = if bad { 255 * 32 + 1 } else { len };
        on(len, |o| {
            oxicrypt_kdf::hkdf_expand_internal::<oxicrypt_hmac::HmacSha256, 32>(
                &[1; 32], b"info", o,
            )
        })
    }),
    (
        "Sp800_108Counter::derive_with_fixed_data_internal",
        |len, _| {
            on(len, |o| {
                Sp800_108CounterHmacSha256::derive_with_fixed_data_internal(&[7; 32], b"fixed", o)
            })
        },
    ),
    (
        "Sp800_108Feedback::derive_with_fixed_data_internal",
        |len, _| {
            on(len, |o| {
                Sp800_108FeedbackHmacSha256::derive_with_fixed_data_internal(
                    &[7; 32], &[9; 32], b"fixed", o,
                )
            })
        },
    ),
    (
        "Sp800_108Feedback::derive_with_counter_internal",
        |len, bad| {
            let bits = if bad { 7 } else { 32 };
            on(len, |o| {
                Sp800_108FeedbackHmacSha256::derive_with_counter_internal(
                    &[7; 32], &[9; 32], b"fixed", bits, o,
                )
            })
        },
    ),
    (
        "Sp800_108DoublePipeline::derive_with_fixed_data_internal",
        |len, _| {
            on(len, |o| {
                Sp800_108DoublePipelineHmacSha256::derive_with_fixed_data_internal(
                    &[7; 32], b"fixed", o,
                )
            })
        },
    ),
    (
        "Sp800_108DoublePipeline::derive_with_counter_internal",
        |len, bad| {
            let bits = if bad { 7 } else { 32 };
            on(len, |o| {
                Sp800_108DoublePipelineHmacSha256::derive_with_counter_internal(
                    &[7; 32], b"fixed", bits, o,
                )
            })
        },
    ),
];

/// Asserts every function, public and hidden, refuses as not operational in
/// `expected` and leaves its output as passed, called with the refused
/// input where its entry has one, that `Hkdf::expand` refuses an empty
/// `okm` as not operational too, and that each hidden function refuses an
/// empty output too.
fn all_refuse(expected: State) {
    assert_eq!(state(), expected);
    let refused = Err(KdfError::Module(Error::NotOperational {
        current: expected,
    }));
    for (name, call) in PUBLIC {
        assert_eq!(call(true), (refused, true), "{name} in {expected:?}");
    }
    assert_eq!(
        on(0, |o| HkdfSha256::expand(&[1; 32], b"info", o)),
        (refused, true),
        "Hkdf::expand on an empty okm in {expected:?}"
    );
    for (name, call) in HIDDEN {
        assert_eq!(call(32, true), (refused, true), "{name} in {expected:?}");
        assert_eq!(
            call(0, false).0,
            refused,
            "{name} on an empty output in {expected:?}"
        );
    }
}

#[test]
fn kdf_gates_power_off() {
    isolated("kdf_gates_power_off", || all_refuse(State::PowerOff));
}

#[test]
fn kdf_gates_error() {
    isolated("kdf_gates_error", || {
        let failing = [KatEntry {
            name: "failing self-test",
            run: || Err(SelfTestFailure),
        }];
        assert!(initialize_with_tests(UNSIGNED_TEST_BINARY, &failing).is_err());
        all_refuse(State::Error);
    });
}

#[test]
fn kdf_gates_integrity_unverified() {
    isolated("kdf_gates_integrity_unverified", || {
        assert_eq!(
            initialize_with_tests(&[], &[]),
            Err(Error::IntegrityNotAttested)
        );
        all_refuse(State::IntegrityUnverified);
    });
}

/// On the self-test thread the public functions refuse and the hidden ones
/// run; on another thread both refuse.
#[test]
fn kdf_gates_self_test() {
    isolated("kdf_gates_self_test", || {
        let probe = [KatEntry {
            name: "KDF gates in SelfTest",
            run: || {
                if state() != State::SelfTest {
                    return Err(SelfTestFailure);
                }
                let refused = Err(KdfError::Module(Error::NotOperational {
                    current: State::SelfTest,
                }));
                let here = PUBLIC.iter().all(|(_, c)| c(false) == (refused, true))
                    && HIDDEN.iter().all(|(_, c)| c(32, false).0 == Ok(()));
                let elsewhere = std::thread::spawn(move || {
                    PUBLIC.iter().all(|(_, c)| c(false) == (refused, true))
                        && HIDDEN.iter().all(|(_, c)| c(32, false) == (refused, true))
                })
                .join()
                .unwrap_or(false);
                if here && elsewhere {
                    Ok(())
                } else {
                    Err(SelfTestFailure)
                }
            },
        }];
        initialize_with_tests(UNSIGNED_TEST_BINARY, &probe).unwrap_or_else(|e| panic!("{e}"));
    });
}

/// Control: in `Operational` under `Unrestricted` every function but the
/// two deprecated SHA-512 functions succeeds with valid inputs and writes
/// its output; those two return `AlgorithmRestricted` carrying
/// `HkdfSha512` and leave it as passed. On an empty output
/// `hkdf_expand_internal` returns `InvalidInput` and each other hidden
/// function `Ok(())`.
#[test]
fn kdf_gates_operational_control() {
    isolated("kdf_gates_operational_control", || {
        initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
        for (name, call) in PUBLIC {
            let expected = if name.starts_with("hkdf_sha512_") {
                let service = oxicrypt_module::Service::HkdfSha512;
                (
                    Err(KdfError::Module(Error::AlgorithmRestricted { service })),
                    true,
                )
            } else {
                (Ok(()), false)
            };
            assert_eq!(call(false), expected, "{name}");
        }
        for (name, call) in HIDDEN {
            assert_eq!(call(32, false), (Ok(()), false), "{name}");
            let empty = if name == "hkdf_expand_internal" {
                Err(KdfError::Module(Error::InvalidInput))
            } else {
                Ok(())
            };
            assert_eq!(call(0, false).0, empty, "{name} on an empty output");
        }
    });
}
