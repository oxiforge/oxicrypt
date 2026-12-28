#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing
)]

extern crate std;

use oxicrypt_ecdsa::ecdh::{
    compute_shared_secret_p256_internal, compute_shared_secret_p384_internal,
    self_test_vectors as vectors,
};
use oxicrypt_module::{
    Error, KatEntry, NotApprovedOutsideWorkspaceSealed, Rbg, RbgError, initialize_with_tests,
    is_operational,
};

use super::*;
use crate::seam::{WipedBytes, wiped_by};

/// Brings the module to `Operational`. The unsigned test binary has no
/// integrity signature to verify, so its integrity group is a stub.
fn start_module() {
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];
    let _ = initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert!(is_operational());
}

/// A generator whose output makes the sampler return `d`, which must not end
/// in a zero byte. With `fails` it writes that output and returns an error.
struct Gives<'a> {
    d: &'a [u8],
    fails: bool,
}

impl NotApprovedOutsideWorkspaceSealed for Gives<'_> {}

impl Rbg for Gives<'_> {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RbgError> {
        out.copy_from_slice(self.d);
        *out.last_mut().unwrap() -= 1;
        if self.fails {
            Err(RbgError::ReseedRequired)
        } else {
            Ok(())
        }
    }

    fn strength_bits(&self) -> u32 {
        256
    }
}

/// `n − 1` of each curve, in hexadecimal.
const P256_N_LESS_1: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
const P384_N_LESS_1: &str = "ffffffffffffffffffffffffffffffffffffffffffffffff\
     c7634d81f4372ddf581a0db248b0a77aecec196accc52972";

fn bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), 2 * N);
    core::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

/// RFC 5903 §8.1 and §8.2 in both directions: the services, which reach the
/// fixed private keys through the generator, and the testing interface.
#[test]
fn rfc5903() {
    macro_rules! check {
        ($generate:ident, $shared:ident, $internal:ident, $d_i:ident, $q_i:ident, $d_r:ident,
         $q_r:ident, $z:ident) => {
            for (d, q, peer) in [
                (&vectors::$d_i, &vectors::$q_i, &vectors::$q_r),
                (&vectors::$d_r, &vectors::$q_r, &vectors::$q_i),
            ] {
                // Whether the service and the testing interface give `z`.
                let gives = |z: &[u8]| {
                    let (key, public) = $generate(&mut Gives { d, fails: false }).unwrap();
                    assert_eq!(&public, q);
                    [
                        $shared(key, peer).unwrap().as_bytes()[..] == *z,
                        $internal(d, peer).unwrap()[..] == *z,
                    ]
                };
                assert_eq!(gives(&vectors::$z), [true; 2]);
                let mut changed = vectors::$z;
                changed[0] ^= 1;
                assert_eq!(gives(&changed), [false; 2]);

                let (key, _) = $generate(&mut Gives { d, fails: false }).unwrap();
                let mut invalid = *peer;
                *invalid.last_mut().unwrap() ^= 1;
                assert_eq!($shared(key, &invalid).err(), Some(Error::InvalidInput));
            }
        };
    }
    start_module();
    check!(
        generate_keypair_p256,
        compute_shared_secret_p256,
        compute_shared_secret_p256_internal,
        P256_INITIATOR_PRIVATE,
        P256_INITIATOR_PUBLIC,
        P256_RESPONDER_PRIVATE,
        P256_RESPONDER_PUBLIC,
        P256_SHARED_SECRET
    );
    check!(
        generate_keypair_p384,
        compute_shared_secret_p384,
        compute_shared_secret_p384_internal,
        P384_INITIATOR_PRIVATE,
        P384_INITIATOR_PUBLIC,
        P384_RESPONDER_PRIVATE,
        P384_RESPONDER_PUBLIC,
        P384_SHARED_SECRET
    );
    assert!(is_operational());
}

/// The private keys of the self-tests are in `[2, n − 2]`, and each public
/// key passes full validation, which the primitive runs on it with the
/// private key 1. Arrays of one length compare as the big-endian integers
/// they hold.
#[test]
fn self_test_vectors_are_in_range() {
    fn in_range<const N: usize>(d: &[u8; N], n_less_1: &[u8; N]) -> bool {
        *d > one() && d < n_less_1
    }
    fn one<const N: usize>() -> [u8; N] {
        core::array::from_fn(|i| u8::from(i == N - 1))
    }
    start_module();

    let n_less_1 = bytes(P256_N_LESS_1);
    for d in [
        &vectors::P256_INITIATOR_PRIVATE,
        &vectors::P256_RESPONDER_PRIVATE,
    ] {
        assert!(in_range(d, &n_less_1));
    }
    assert!(!in_range(&one(), &n_less_1));
    assert!(!in_range(&n_less_1, &n_less_1));
    // No public key under Miri, for the cost of each.
    let keys = if cfg!(miri) { 0 } else { 2 };
    for q in [
        vectors::P256_INITIATOR_PUBLIC,
        vectors::P256_RESPONDER_PUBLIC,
    ]
    .into_iter()
    .take(keys)
    {
        assert!(compute_shared_secret_p256_internal(&one(), &q).is_ok());
        let mut off_curve = q;
        off_curve[1] ^= 1;
        assert!(compute_shared_secret_p256_internal(&one(), &off_curve).is_err());
    }

    let n_less_1 = bytes(P384_N_LESS_1);
    for d in [
        &vectors::P384_INITIATOR_PRIVATE,
        &vectors::P384_RESPONDER_PRIVATE,
    ] {
        assert!(in_range(d, &n_less_1));
    }
    assert!(!in_range(&one(), &n_less_1));
    assert!(!in_range(&n_less_1, &n_less_1));
    for q in [
        vectors::P384_INITIATOR_PUBLIC,
        vectors::P384_RESPONDER_PUBLIC,
    ]
    .into_iter()
    .take(keys)
    {
        assert!(compute_shared_secret_p384_internal(&one(), &q).is_ok());
        let mut off_curve = q;
        off_curve[1] ^= 1;
        assert!(compute_shared_secret_p384_internal(&one(), &off_curve).is_err());
    }
}

/// A generator that fails after it wrote its output: the output, the key and
/// the public key are wiped, the error is returned as it is, and the module
/// stays operational. The same generator without the error gives a pair.
#[test]
fn generator_error_wipes_and_stays_operational() {
    start_module();
    let error = Some(Error::Rbg(RbgError::ReseedRequired));

    // Under Miri the failing generator alone, for the cost of a generation.
    let d = &vectors::P256_INITIATOR_PRIVATE;
    assert!(cfg!(miri) || generate_keypair_p256(&mut Gives { d, fails: false }).is_ok());
    let (answer, wiped) = wiped_by(|| generate_keypair_p256(&mut Gives { d, fails: true }));
    assert_eq!(answer.err(), error);
    let expected = WipedBytes {
        p256_private_key: 32,
        draw: 32,
        public_key: 65,
        ..WipedBytes::default()
    };
    assert_eq!(wiped, expected);
    assert!(is_operational());

    let d = &vectors::P384_INITIATOR_PRIVATE;
    assert!(cfg!(miri) || generate_keypair_p384(&mut Gives { d, fails: false }).is_ok());
    let (answer, wiped) = wiped_by(|| generate_keypair_p384(&mut Gives { d, fails: true }));
    assert_eq!(answer.err(), error);
    let expected = WipedBytes {
        p384_private_key: 48,
        draw: 48,
        public_key: 97,
        ..WipedBytes::default()
    };
    assert_eq!(wiped, expected);
    assert!(is_operational());
}

/// `Z` is wiped when its holder drops it, and not before.
#[test]
fn shared_secret_wipes_on_drop() {
    start_module();

    let d = &vectors::P256_INITIATOR_PRIVATE;
    let (key, _) = generate_keypair_p256(&mut Gives { d, fails: false }).unwrap();
    let z = compute_shared_secret_p256(key, &vectors::P256_RESPONDER_PUBLIC).unwrap();
    assert_eq!(z.as_bytes(), &vectors::P256_SHARED_SECRET);
    let expected = WipedBytes {
        p256_shared_secret: 32,
        ..WipedBytes::default()
    };
    assert_eq!(wiped_by(|| drop(z)).1, expected);

    let d = &vectors::P384_INITIATOR_PRIVATE;
    let (key, _) = generate_keypair_p384(&mut Gives { d, fails: false }).unwrap();
    let z = compute_shared_secret_p384(key, &vectors::P384_RESPONDER_PUBLIC).unwrap();
    assert_eq!(z.as_bytes(), &vectors::P384_SHARED_SECRET);
    let expected = WipedBytes {
        p384_shared_secret: 48,
        ..WipedBytes::default()
    };
    assert_eq!(wiped_by(|| drop(z)).1, expected);
}
