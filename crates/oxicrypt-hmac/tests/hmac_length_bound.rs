//! A message that fills the inner hash to its length bound yields a MAC, and
//! one byte more yields `InvalidInput` with the output unchanged and the
//! module operational.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "macs/mod.rs"]
mod common;

use common::{Counted, counting, each_counted, ensure_initialized, pattern_out};
use oxicrypt_module::{Error, SelfTestStarted, State, require_self_test_started_token, state};
use oxicrypt_sha::seam::all_calls;

type Form<T> = fn(T, &SelfTestStarted, &mut [u8]) -> Result<(), Error>;

fn at_and_past<T: Counted>(form: Form<T>) {
    let started = require_self_test_started_token().unwrap();
    // The inner hash has absorbed the padded key and all but `BLOCK` bytes of
    // the longest message.
    let near = || {
        let mut mac = T::gated(&[0x0b; 20]).unwrap();
        mac.preset(T::HASH_BOUND - T::BLOCK as u64);
        mac
    };

    let mut at = near();
    at.feed(&counting(T::BLOCK));
    let mut out = pattern_out::<T>();
    assert_eq!(form(at, &started, &mut out), Ok(()), "{}", T::NAME);
    assert_ne!(out, pattern_out::<T>(), "{}", T::NAME);

    let mut past = near();
    let before = all_calls();
    past.feed(&counting(T::BLOCK + 1));
    assert_eq!(all_calls(), before, "{} compressed", T::NAME);
    // The refused update itself zeroizes both states.
    assert!(past.reads_zero(), "{} after the update", T::NAME);
    assert_eq!(past.phase_name(), "refused", "{}", T::NAME);
    let mut out = pattern_out::<T>();
    assert_eq!(
        form(past, &started, &mut out),
        Err(Error::InvalidInput),
        "{}",
        T::NAME
    );
    assert_eq!(out, pattern_out::<T>(), "{}", T::NAME);
    assert_eq!(state(), State::Operational, "{}", T::NAME);
}

fn every_form<T: Counted>() {
    at_and_past::<T>(|mac, _, out| mac.into(out));
    at_and_past::<T>(T::into_with);
    at_and_past::<T>(|mut mac, started, out| {
        let result = mac.in_place(started, out);
        assert!(mac.reads_zero(), "{}", T::NAME);
        result
    });
}

#[test]
fn every_form_refuses_past_the_bound() {
    ensure_initialized();
    assert_eq!(each_counted!(every_form()), 7);
}
