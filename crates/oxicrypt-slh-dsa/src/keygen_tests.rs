//! Tests of `keygen` that loop over all twelve parameter sets.

#![allow(clippy::unwrap_used, clippy::panic)]

extern crate std;

use oxicrypt_module::{Error, Rbg, RbgError};

use crate::test_support::{ScriptedRbg, start_module};

/// Expands `$check!(<set module>)` once for each of the twelve parameter
/// sets.
macro_rules! for_each_set {
    ($check:ident) => {
        $check!(slh_dsa_sha2_128s);
        $check!(slh_dsa_sha2_128f);
        $check!(slh_dsa_sha2_192s);
        $check!(slh_dsa_sha2_192f);
        $check!(slh_dsa_sha2_256s);
        $check!(slh_dsa_sha2_256f);
        $check!(slh_dsa_shake_128s);
        $check!(slh_dsa_shake_128f);
        $check!(slh_dsa_shake_192s);
        $check!(slh_dsa_shake_192f);
        $check!(slh_dsa_shake_256s);
        $check!(slh_dsa_shake_256f);
    };
}

/// The RBG strength in bits FIPS 205 §10.1 requires of a set with
/// security parameter `n`.
fn floor(n: usize) -> u32 {
    u32::try_from(8 * n).unwrap()
}

/// An RBG one bit below `8n` is refused before any request; one at exactly
/// `8n` is served with three requests of `n` bytes.
#[test]
fn keygen_refuses_a_weak_rbg() {
    start_module();
    macro_rules! check {
        ($set:ident) => {{
            use crate::$set as set;
            let name = stringify!($set);
            let mut weak = ScriptedRbg::new(floor(set::N) - 1);
            assert_eq!(
                set::keygen(&mut weak).map(drop),
                Err(Error::RbgTooWeak),
                "{name}"
            );
            assert_eq!(weak.calls, 0, "{name}: a weak RBG was drawn from");

            let mut exact = ScriptedRbg::new(floor(set::N));
            assert!(set::keygen(&mut exact).is_ok(), "{name}");
            assert_eq!(exact.calls, 3, "{name}");
            assert_eq!(exact.lens[..3], [set::N; 3], "{name}");
        }};
    }
    for_each_set!(check);
}

/// For every set, an RBG whose request `request` fails with `error` makes
/// `keygen` return that error, with no pair and no later request.
fn draw_failure(request: usize, error: RbgError) {
    start_module();
    macro_rules! check {
        ($set:ident) => {{
            use crate::$set as set;
            let name = stringify!($set);
            let mut rbg = ScriptedRbg::failing(floor(set::N), request, error);
            assert_eq!(
                set::keygen(&mut rbg).map(drop),
                Err(Error::Rbg(error)),
                "{name}"
            );
            assert_eq!(
                rbg.calls,
                request + 1,
                "{name}: a request followed the failure"
            );
        }};
    }
    for_each_set!(check);
}

#[test]
fn keygen_draw_failure_first() {
    draw_failure(0, RbgError::Uninstantiated);
}

#[test]
fn keygen_draw_failure_second() {
    draw_failure(1, RbgError::Busy);
}

#[test]
fn keygen_draw_failure_third() {
    draw_failure(2, RbgError::EntropyUnavailable);
}

/// `keygen` from each module DRBG type returns, for every set whose
/// strength requirement the DRBG meets, a pair that signs and verifies,
/// and is refused with `RbgTooWeak` by every other set. Prints each
/// combination.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "signs with every `s` set; run in the release profile"
)]
#[allow(clippy::print_stdout)]
fn keygen_round_trip_per_drbg() {
    const MESSAGE: &[u8] = b"SLH-DSA keygen round trip";
    start_module();
    let mut signed = 0usize;
    let mut refused = 0usize;
    macro_rules! with_drbg {
        ($set:ident, $drbg:ident) => {{
            use crate::$set as set;
            let mut drbg = oxicrypt_drbg::$drbg::new();
            drbg.instantiate_from_module(b"slh-dsa keygen round trip")
                .unwrap();
            let (name, drbg_name) = (stringify!($set), stringify!($drbg));
            if drbg.strength_bits() >= floor(set::N) {
                let (pk, sk) = set::keygen(&mut drbg).unwrap();
                let sig = set::sign(&sk, MESSAGE, b"").unwrap();
                assert_eq!(
                    set::verify(&pk, MESSAGE, b"", &sig),
                    Ok(()),
                    "{name} {drbg_name}"
                );
                std::println!("{name} with {drbg_name}: signed and verified");
                signed += 1;
            } else {
                assert_eq!(set::keygen(&mut drbg).map(drop), Err(Error::RbgTooWeak));
                std::println!("{name} with {drbg_name}: refused, RbgTooWeak");
                refused += 1;
            }
        }};
    }
    macro_rules! check {
        ($set:ident) => {
            with_drbg!($set, CtrDrbgAes128);
            with_drbg!($set, CtrDrbgAes192);
            with_drbg!($set, CtrDrbgAes256);
            with_drbg!($set, HashDrbgSha256);
            with_drbg!($set, HashDrbgSha384);
            with_drbg!($set, HashDrbgSha512);
            with_drbg!($set, HmacDrbgSha256);
            with_drbg!($set, HmacDrbgSha384);
            with_drbg!($set, HmacDrbgSha512);
        };
    }
    for_each_set!(check);
    // 128-bit sets accept all nine DRBG types, 192-bit sets eight and
    // 256-bit sets seven; four sets of each size.
    assert_eq!((signed, refused), (4 * 9 + 4 * 8 + 4 * 7, 4 + 4 * 2));
}
