//! Each KDF instantiation, called through its public function, is admitted or
//! refused under each algorithm profile as the module's profile tables say,
//! and a refusal carries the identifier the function is gated on: the HKDF,
//! KBKDF or PBKDF2 identifier for its hash, and the TLS 1.3 KDF identifier
//! for HKDF extract and expand. The two deprecated SHA-512 functions are
//! refused under every profile, `Unrestricted` included, carrying
//! `HkdfSha512`.
//!
//! The profile is process-global and fixed once the module is operational,
//! so each profile runs in a process of its own.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::too_many_lines
)]

mod common;

use std::cell::Cell;

use common::{Outcome, UNSIGNED_TEST_BINARY, isolated, on};
use oxicrypt_kdf::{
    HkdfSha3_224, HkdfSha3_256, HkdfSha3_384, HkdfSha3_512, HkdfSha224, HkdfSha256, HkdfSha384,
    HkdfSha512, HkdfSha512_224, HkdfSha512_256, KdfError, Pbkdf2, Sp800_108Counter,
    Sp800_108DoublePipeline, Sp800_108Feedback,
};
use oxicrypt_module::{AlgorithmProfile, Error, Service, State, initialize_with_profile};

/// The identifiers each CNSA profile admits among the KDF identifiers;
/// `Unrestricted` admits every one.
fn admitted(profile: AlgorithmProfile, service: Service) -> bool {
    use Service::{HkdfSha384, HkdfSha512, KbkdfHmacSha384, KbkdfHmacSha512};
    let cnsa1 = [HkdfSha384, KbkdfHmacSha384];
    let cnsa2 = [HkdfSha384, HkdfSha512, KbkdfHmacSha384, KbkdfHmacSha512];
    match profile {
        AlgorithmProfile::Unrestricted => true,
        AlgorithmProfile::Cnsa1 => cnsa1.contains(&service),
        AlgorithmProfile::Cnsa2 => cnsa2.contains(&service),
        AlgorithmProfile::Migration => cnsa1.contains(&service) || cnsa2.contains(&service),
    }
}

thread_local! {
    static CALLS: Cell<u32> = const { Cell::new(0) };
}

/// Asserts that `outcome`, from a call gated on `service`, is `Ok(())` with
/// the output written when `profile` admits `service`, and
/// `AlgorithmRestricted` carrying `service` with the output as passed when
/// it does not.
fn check(profile: AlgorithmProfile, what: &str, service: Service, outcome: Outcome) {
    CALLS.with(|c| c.set(c.get() + 1));
    let expected = if admitted(profile, service) {
        (Ok(()), false)
    } else {
        (
            Err(KdfError::Module(Error::AlgorithmRestricted { service })),
            true,
        )
    };
    assert_eq!(outcome, expected, "{what} under {profile}");
}

/// `AlgorithmRestricted` carrying `HkdfSha512`, the result of every call to
/// the two deprecated SHA-512 functions in `Operational`, under every
/// profile.
fn restricted_sha512() -> Result<(), KdfError> {
    Err(KdfError::Module(Error::AlgorithmRestricted {
        service: Service::HkdfSha512,
    }))
}

/// The two deprecated SHA-512 functions, each called once with valid inputs
/// on a sentinel-filled output.
#[allow(deprecated)]
fn deprecated_sha512_calls() -> [(&'static str, Outcome); 2] {
    [
        (
            "hkdf_sha512_extract_deprecated",
            on(64, |o| {
                oxicrypt_kdf::hkdf_sha512_extract_deprecated(
                    Some(b"salt"),
                    b"ikm",
                    o.try_into().unwrap(),
                )
            }),
        ),
        (
            "hkdf_sha512_expand_deprecated",
            on(64, |o| {
                oxicrypt_kdf::hkdf_sha512_expand_deprecated(&[1; 64], b"info", o)
            }),
        ),
    ]
}

/// The two deprecated SHA-512 functions return `restricted_sha512()` under
/// `profile` and leave their outputs as passed, while `HkdfSha512::derive`
/// with the same input keying material succeeds where `profile` admits
/// `HkdfSha512`.
fn deprecated_sha512_refused(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    let calls = deprecated_sha512_calls();
    for (what, outcome) in &calls {
        assert_eq!(
            *outcome,
            (restricted_sha512(), true),
            "{what} under {profile}"
        );
    }
    assert_eq!(calls.len(), 2);
    if admitted(profile, Service::HkdfSha512) {
        assert_eq!(
            on(64, |o| HkdfSha512::derive(
                Some(b"salt"),
                b"ikm",
                b"info",
                o
            )),
            (Ok(()), false),
            "control: HkdfSha512::derive under {profile}"
        );
    }
}

#[test]
fn deprecated_sha512_refused_unrestricted() {
    isolated("deprecated_sha512_refused_unrestricted", || {
        deprecated_sha512_refused(AlgorithmProfile::Unrestricted);
    });
}

#[test]
fn deprecated_sha512_refused_cnsa1() {
    isolated("deprecated_sha512_refused_cnsa1", || {
        deprecated_sha512_refused(AlgorithmProfile::Cnsa1);
    });
}

#[test]
fn deprecated_sha512_refused_cnsa2() {
    isolated("deprecated_sha512_refused_cnsa2", || {
        deprecated_sha512_refused(AlgorithmProfile::Cnsa2);
    });
}

#[test]
fn deprecated_sha512_refused_migration() {
    isolated("deprecated_sha512_refused_migration", || {
        deprecated_sha512_refused(AlgorithmProfile::Migration);
    });
}

/// Before initialisation the two deprecated SHA-512 functions return
/// `NotOperational` and leave their outputs as passed.
#[test]
fn deprecated_sha512_refused_before_initialisation() {
    isolated("deprecated_sha512_refused_before_initialisation", || {
        let not_operational = Err(KdfError::Module(Error::NotOperational {
            current: State::PowerOff,
        }));
        let calls = deprecated_sha512_calls();
        for (what, outcome) in &calls {
            assert_eq!(*outcome, (not_operational, true), "{what}");
        }
        assert_eq!(calls.len(), 2);
    });
}

const KEY: [u8; 32] = [7; 32];
const PASSWORD: &[u8] = b"0123456789";
const SALT: [u8; 16] = [3; 16];

fn run(profile: AlgorithmProfile) {
    initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
    assert_eq!(oxicrypt_module::active_profile(), profile);

    macro_rules! hkdf_derive {
        ($($alias:ty, $svc:ident;)*) => {$(
            check(
                profile,
                stringify!($alias),
                Service::$svc,
                on(32, |o| <$alias>::derive(Some(b"salt"), b"ikm", b"info", o)),
            );
        )*};
    }
    hkdf_derive! {
        HkdfSha224, HkdfSha224;
        HkdfSha256, HkdfSha256;
        HkdfSha384, HkdfSha384;
        HkdfSha512, HkdfSha512;
        HkdfSha512_224, HkdfSha512_224;
        HkdfSha512_256, HkdfSha512_256;
        HkdfSha3_224, HkdfSha3_224;
        HkdfSha3_256, HkdfSha3_256;
        HkdfSha3_384, HkdfSha3_384;
        HkdfSha3_512, HkdfSha3_512;
    }

    check(
        profile,
        "HkdfSha256::extract",
        Service::Tls13KdfSha256,
        on(32, |o| {
            HkdfSha256::extract(Some(b"salt"), b"ikm", o.try_into().unwrap())
        }),
    );
    check(
        profile,
        "HkdfSha384::extract",
        Service::Tls13KdfSha384,
        on(48, |o| {
            HkdfSha384::extract(Some(b"salt"), b"ikm", o.try_into().unwrap())
        }),
    );
    check(
        profile,
        "HkdfSha256::expand",
        Service::Tls13KdfSha256,
        on(32, |o| HkdfSha256::expand(&[1; 32], b"info", o)),
    );
    check(
        profile,
        "HkdfSha384::expand",
        Service::Tls13KdfSha384,
        on(48, |o| HkdfSha384::expand(&[1; 48], b"info", o)),
    );
    for (what, outcome) in deprecated_sha512_calls() {
        CALLS.with(|c| c.set(c.get() + 1));
        assert_eq!(
            outcome,
            (restricted_sha512(), true),
            "{what} under {profile}"
        );
    }

    macro_rules! kbkdf_and_pbkdf2 {
        ($($hmac:ident, $l:literal, $kbkdf:ident, $pbkdf2:ident;)*) => {$(
            check(
                profile,
                concat!("Sp800_108Counter ", stringify!($hmac)),
                Service::$kbkdf,
                on(32, |o| {
                    Sp800_108Counter::<oxicrypt_hmac::$hmac, $l>::derive(&KEY, b"label", b"ctx", o)
                }),
            );
            check(
                profile,
                concat!("Sp800_108Feedback ", stringify!($hmac)),
                Service::$kbkdf,
                on(32, |o| {
                    Sp800_108Feedback::<oxicrypt_hmac::$hmac, $l>::derive(
                        &KEY, &[0; $l], b"label", b"ctx", o,
                    )
                }),
            );
            check(
                profile,
                concat!("Sp800_108DoublePipeline ", stringify!($hmac)),
                Service::$kbkdf,
                on(32, |o| {
                    Sp800_108DoublePipeline::<oxicrypt_hmac::$hmac, $l>::derive(
                        &KEY, b"label", b"ctx", o,
                    )
                }),
            );
            check(
                profile,
                concat!("Pbkdf2 ", stringify!($hmac)),
                Service::$pbkdf2,
                on(14, |o| {
                    Pbkdf2::<oxicrypt_hmac::$hmac, $l>::derive(PASSWORD, &SALT, 1_000, o)
                }),
            );
        )*};
    }
    kbkdf_and_pbkdf2! {
        HmacSha1, 20, KbkdfHmacSha1, Pbkdf2HmacSha1;
        HmacSha224, 28, KbkdfHmacSha224, Pbkdf2HmacSha224;
        HmacSha256, 32, KbkdfHmacSha256, Pbkdf2HmacSha256;
        HmacSha384, 48, KbkdfHmacSha384, Pbkdf2HmacSha384;
        HmacSha512, 64, KbkdfHmacSha512, Pbkdf2HmacSha512;
        HmacSha512_224, 28, KbkdfHmacSha512_224, Pbkdf2HmacSha512_224;
        HmacSha512_256, 32, KbkdfHmacSha512_256, Pbkdf2HmacSha512_256;
        HmacSha3_224, 28, KbkdfHmacSha3_224, Pbkdf2HmacSha3_224;
        HmacSha3_256, 32, KbkdfHmacSha3_256, Pbkdf2HmacSha3_256;
        HmacSha3_384, 48, KbkdfHmacSha3_384, Pbkdf2HmacSha3_384;
        HmacSha3_512, 64, KbkdfHmacSha3_512, Pbkdf2HmacSha3_512;
    }

    assert_eq!(CALLS.with(Cell::get), 60, "calls made under {profile}");

    if profile != AlgorithmProfile::Unrestricted {
        let refused = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::Tls13KdfSha384,
        }));
        assert_eq!(
            on(48, |o| HkdfSha384::extract(
                None,
                b"ikm",
                o.try_into().unwrap()
            )),
            (refused, true),
            "{profile}"
        );
        assert_eq!(
            on(48, |o| HkdfSha384::expand(&[1; 48], b"info", o)),
            (refused, true),
            "{profile}"
        );
        assert_eq!(
            on(48, |o| HkdfSha384::derive(None, b"ikm", b"info", o)),
            (Ok(()), false),
            "{profile}"
        );
        profile_before_inputs(profile);
    }
}

/// Under a profile that admits none of the SHA-256 KDFs, a call that its
/// inputs would also have the module refuse returns the profile's refusal:
/// the profile is checked before the inputs.
fn profile_before_inputs(profile: AlgorithmProfile) {
    let restricted = |service| Err(KdfError::Module(Error::AlgorithmRestricted { service }));
    assert_eq!(
        on(14, |o| HkdfSha256::derive(None, b"", b"info", o)),
        (restricted(Service::HkdfSha256), true),
        "HKDF with an empty ikm under {profile}"
    );
    assert_eq!(
        on(32, |o| {
            Sp800_108Counter::<oxicrypt_hmac::HmacSha256, 32>::derive(&KEY, b"a\0b", b"ctx", o)
        }),
        (restricted(Service::KbkdfHmacSha256), true),
        "KBKDF with a 0x00 in its label under {profile}"
    );
    assert_eq!(
        on(14, |o| {
            Pbkdf2::<oxicrypt_hmac::HmacSha256, 32>::derive(PASSWORD, &[3], 1_000, o)
        }),
        (restricted(Service::Pbkdf2HmacSha256), true),
        "PBKDF2 with a 1-byte salt under {profile}"
    );
}

/// Once a CNSA-profile module enters its error state, a call the profile
/// would also refuse returns the state's refusal: the state is checked
/// before the profile.
#[test]
fn kdf_profile_state_before_profile() {
    isolated("kdf_profile_state_before_profile", || {
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        let restricted = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::Pbkdf2HmacSha256,
        }));
        let pbkdf2 = || {
            on(14, |o| {
                Pbkdf2::<oxicrypt_hmac::HmacSha256, 32>::derive(PASSWORD, &SALT, 1_000, o)
            })
        };
        assert_eq!(pbkdf2(), (restricted, true), "control: operational");
        oxicrypt_module::enter_error_state("state before profile");
        let not_operational = Err(KdfError::Module(Error::NotOperational {
            current: State::Error,
        }));
        assert_eq!(pbkdf2(), (not_operational, true));
    });
}

/// Under CNSA 2.0, HKDF-Extract over SHA-384 given an empty `ikm` returns
/// the profile's refusal and leaves `prk_out` as passed: the profile is
/// checked before the input.
#[test]
fn hkdf_extract_empty_ikm_cnsa2() {
    isolated("hkdf_extract_empty_ikm_cnsa2", || {
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        let restricted = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::Tls13KdfSha384,
        }));
        assert_eq!(
            on(48, |o| HkdfSha384::extract(
                None,
                b"",
                o.try_into().unwrap()
            )),
            (restricted, true)
        );
    });
}

/// Under `Cnsa2`, which does not admit `Tls13KdfSha384`,
/// `HkdfSha384::expand` with an empty `okm` returns the profile's refusal,
/// not `InvalidInput`: the profile is checked before the output length.
#[test]
fn hkdf_expand_empty_okm_cnsa2() {
    isolated("hkdf_expand_empty_okm_cnsa2", || {
        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Cnsa2).unwrap();
        let restricted = Err(KdfError::Module(Error::AlgorithmRestricted {
            service: Service::Tls13KdfSha384,
        }));
        assert_eq!(
            on(0, |o| HkdfSha384::expand(&[1; 48], b"info", o)),
            (restricted, true)
        );
    });
}

#[test]
fn kdf_profile_unrestricted() {
    isolated("kdf_profile_unrestricted", || {
        run(AlgorithmProfile::Unrestricted);
    });
}

#[test]
fn kdf_profile_cnsa1() {
    isolated("kdf_profile_cnsa1", || run(AlgorithmProfile::Cnsa1));
}

#[test]
fn kdf_profile_cnsa2() {
    isolated("kdf_profile_cnsa2", || run(AlgorithmProfile::Cnsa2));
}

#[test]
fn kdf_profile_migration() {
    isolated("kdf_profile_migration", || run(AlgorithmProfile::Migration));
}
