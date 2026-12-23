//! A message at the length bound yields a digest through every form, and one
//! byte more yields `InvalidInput` with the output unchanged through every
//! form that returns a `Result`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

#[path = "digests/mod.rs"]
mod common;

use common::{
    Counted, PATTERN, PublicDigest, each_counted, ensure_initialized, length_bound_arms, pattern,
};
use oxicrypt_module::{Error, SelfTestStarted, require_self_test_started_token};
use oxicrypt_sha::seam::all_calls;

type Form<T> = fn(T, &SelfTestStarted, &mut [u8]) -> Result<(), Error>;

/// Runs `form` at the bound and one byte past it.
fn at_and_past<T: Counted>(form: Form<T>) {
    let started = require_self_test_started_token().unwrap();
    let mut below = T::internal().unwrap();
    below.preset(T::BOUND - T::BLOCK as u64);

    let mut at = below.clone();
    at.feed(&pattern(T::BLOCK));
    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(form(at, &started, &mut out), Ok(()), "{}", T::NAME);
    assert_ne!(out, vec![PATTERN; T::LEN], "{}", T::NAME);

    let mut past = below;
    let before = all_calls();
    past.feed(&pattern(T::BLOCK + 1));
    assert_eq!(all_calls(), before, "{} compressed", T::NAME);
    let mut out = vec![PATTERN; T::LEN];
    assert_eq!(
        form(past, &started, &mut out),
        Err(Error::InvalidInput),
        "{}",
        T::NAME
    );
    assert_eq!(out, vec![PATTERN; T::LEN], "{}", T::NAME);
}

fn token_forms<T: Counted>() {
    at_and_past::<T>(T::into_with);
    at_and_past::<T>(|mut h, started, out| h.in_place(started, out));
}

fn public_forms<T: Counted + PublicDigest>() {
    at_and_past::<T>(|h, _, out| h.into(out));
    at_and_past::<T>(|h, _, out| h.by_value().map(|digest| out.copy_from_slice(&digest)));
}

#[test]
fn every_result_form_refuses_past_the_bound() {
    ensure_initialized();
    assert_eq!(each_counted!(token_forms()), 7);
    public_forms::<oxicrypt_sha::Sha224>();
    public_forms::<oxicrypt_sha::Sha256>();
    public_forms::<oxicrypt_sha::Sha384>();
    public_forms::<oxicrypt_sha::Sha512>();
    public_forms::<oxicrypt_sha::Sha512_224>();
    public_forms::<oxicrypt_sha::Sha512_256>();
}

// `Sha1`, `Sha256` and `Sha512` have the same test beside their code.

/// Runs the arms of `T`; the one that fails the module reruns the test
/// `name` in a child process, so each type has a test of its own.
fn arms<T: Counted>(name: &str) {
    length_bound_arms::<T>(module_path!(), name, T::BOUND);
}

#[test]
fn sha224_length_bound() {
    arms::<oxicrypt_sha::Sha224>("sha224_length_bound");
}

#[test]
fn sha384_length_bound() {
    arms::<oxicrypt_sha::Sha384>("sha384_length_bound");
}

#[test]
fn sha512_224_length_bound() {
    arms::<oxicrypt_sha::Sha512_224>("sha512_224_length_bound");
}

#[test]
fn sha512_256_length_bound() {
    arms::<oxicrypt_sha::Sha512_256>("sha512_256_length_bound");
}
