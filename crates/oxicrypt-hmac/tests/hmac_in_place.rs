//! `Hmac::empty`, `set_key` and `finalize_in_place`: an object keyed,
//! used and zeroized where it lies.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{
    FAILED, Mac, UNSIGNED_TEST_BINARY, each_mac, ensure_initialized, isolated_case, pattern_out,
};
use oxicrypt_module::{
    AlgorithmProfile, Error, Service, enter_error_state, initialize_with_profile,
    require_self_test_started_token,
};
use oxicrypt_sha::seam::all_calls;

const SHORT: [u8; 13] = [0x0b; 13];

/// Requires `mac` to have no key and to hold two initial states.
fn assert_unkeyed<T: Mac>(mac: &T) {
    assert_eq!(mac.phase_name(), "unkeyed", "{}", T::NAME);
    assert_eq!(mac.states(), T::unkeyed().states(), "{}", T::NAME);
}

/// The MAC of the vector's message, by `finalize_in_place`.
fn finish<T: Mac>(mac: &mut T) -> Vec<u8> {
    let started = require_self_test_started_token().unwrap();
    assert_eq!(mac.phase_name(), "keyed", "{}", T::NAME);
    mac.feed(T::VECTOR[1]);
    let mut out = pattern_out::<T>();
    mac.in_place(&started, &mut out).unwrap();
    out
}

/// Requires every finalize form to return `InvalidInput` for the object that
/// `make` builds, and `finalize_in_place` to zeroize it.
fn assert_refuses<T: Mac>(make: &dyn Fn() -> T) {
    let started = require_self_test_started_token().unwrap();
    let mut out = pattern_out::<T>();
    let refused = Err(Error::InvalidInput);
    assert_eq!(make().into(&mut out), refused, "{}", T::NAME);
    assert_eq!(make().into_with(&started, &mut out), refused);
    let mut mac = make();
    let before = all_calls();
    for _ in 0..2 {
        assert_eq!(mac.in_place(&started, &mut out), refused, "{}", T::NAME);
        // The states are zeroized without a compression.
        assert_eq!(all_calls(), before, "{}", T::NAME);
        assert_eq!(mac.phase_name(), "refused", "{}", T::NAME);
        assert!(mac.reads_zero(), "{}", T::NAME);
    }
    assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
}

fn in_place<T: Mac>() {
    let started = require_self_test_started_token().unwrap();
    let [key, msg, expected] = T::VECTOR;

    let mut mac = T::unkeyed();
    assert_unkeyed(&mac);
    assert_eq!(mac.key(&SHORT), Err(Error::InvalidInput), "{}", T::NAME);
    assert_unkeyed(&mac);
    mac.key(key).unwrap();
    assert_ne!(mac.states(), T::unkeyed().states(), "{}", T::NAME);
    // A second key is refused and the first still gives its MAC.
    assert_eq!(mac.key(&[0x55; 20]), Err(Error::InvalidInput));
    assert_eq!(finish(&mut mac), expected, "{}", T::NAME);
    assert!(mac.reads_zero(), "{} after a success", T::NAME);
    assert_eq!(mac.phase_name(), "refused", "{}", T::NAME);

    let mut by_new = T::gated(key).unwrap();
    by_new.feed(msg);
    let mut out = pattern_out::<T>();
    by_new.into(&mut out).unwrap();
    assert_eq!(out, expected, "{}", T::NAME);

    // Neither an update nor a key revives it.
    let mut out = pattern_out::<T>();
    mac.feed(msg);
    assert_eq!(mac.key(key), Err(Error::InvalidInput), "{}", T::NAME);
    assert_eq!(mac.in_place(&started, &mut out), Err(Error::InvalidInput));
    assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
    assert!(mac.reads_zero(), "{} after a refusal", T::NAME);

    assert_refuses(&T::unkeyed);
    let updated = || {
        let mut mac = T::unkeyed();
        mac.feed(b"");
        assert_eq!(mac.phase_name(), "refused", "{}", T::NAME);
        mac
    };
    assert_refuses(&updated);
    assert_eq!(updated().key(key), Err(Error::InvalidInput), "{}", T::NAME);
}

/// A `set_key` that returns `expected` leaves the object without a key.
fn set_key_returns<T: Mac>(expected: Error) {
    // For the two faults the caller makes, on an object built before them.
    let mut mac = T::unkeyed();
    assert_eq!(mac.key(&SHORT), Err(expected), "{}", T::NAME);
    assert_unkeyed(&mac);
}

fn profile_refuses<T: Mac>(refused: &mut usize) {
    if T::SERVICE == Service::HmacSha384 {
        return;
    }
    let service = T::SERVICE;
    set_key_returns::<T>(Error::AlgorithmRestricted { service });
    let mut mac = T::unkeyed();
    assert!(mac.key(T::VECTOR[0]).is_err(), "{}", T::NAME);
    let started = require_self_test_started_token().unwrap();
    let mut out = pattern_out::<T>();
    assert_eq!(mac.in_place(&started, &mut out), Err(Error::InvalidInput));
    assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
    *refused += 1;
}

type Later = Vec<Box<dyn FnOnce()>>;

fn queue_failed<T: Mac + 'static>(later: &mut Later) {
    let started = require_self_test_started_token().unwrap();
    later.push(Box::new(move || {
        set_key_returns::<T>(FAILED);
        let mut mac = T::unkeyed();
        assert_eq!(mac.key(T::VECTOR[0]), Err(FAILED), "{}", T::NAME);
        assert_unkeyed(&mac);
        let mut out = pattern_out::<T>();
        assert_eq!(mac.in_place(&started, &mut out), Err(Error::InvalidInput));
        assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
    }));
}

#[test]
fn keyed_used_and_zeroized_in_place() {
    let name = "keyed_used_and_zeroized_in_place";
    isolated_case(module_path!(), name, "operational", || {
        ensure_initialized();
        assert_eq!(each_mac!(in_place()), 11);
    });
    isolated_case(module_path!(), name, "failed module", || {
        ensure_initialized();
        let mut later = Later::new();
        assert_eq!(each_mac!(queue_failed(&mut later)), 11);
        enter_error_state("test");
        for check in later {
            check();
        }
    });
    isolated_case(module_path!(), name, "profile", || {
        initialize_with_profile(
            UNSIGNED_TEST_BINARY,
            oxicrypt_hmac::KATS,
            AlgorithmProfile::Cnsa1,
        )
        .unwrap();
        let mut refused = 0;
        each_mac!(profile_refuses(&mut refused));
        assert_eq!(refused, 10);
    });
}
