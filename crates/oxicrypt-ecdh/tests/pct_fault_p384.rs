//! A failed pairwise consistency test of ECDH P-384 key generation, and a
//! failed validation of the public key it made, return
//! `ConditionalTestFailed`, wipe the pair and leave the module in its error
//! state (ISO/IEC 19790 §7.10.3.3, FIPS 140-3 IG 10.3.A).

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "support/pct_fault.rs"]
mod pct_fault;

use oxicrypt_ecdh::seam::{WipedBytes, fail_own_key_validation, wiped_by};
use oxicrypt_ecdh::{
    P384_PRIVATE_KEY_LEN, P384_PUBLIC_KEY_LEN, P384_SHARED_SECRET_LEN, compute_shared_secret_p384,
    generate_keypair_p384,
};
use oxicrypt_module::Error;
use pct_fault::module_drbg;

/// Two unfaulted pairs agree on their shared secret.
fn control() {
    let (key_a, q_a) = generate_keypair_p384(&mut module_drbg()).unwrap();
    let (key_b, q_b) = generate_keypair_p384(&mut module_drbg()).unwrap();
    let z_ab = compute_shared_secret_p384(key_a, &q_b).unwrap();
    let z_ba = compute_shared_secret_p384(key_b, &q_a).unwrap();
    assert_eq!(z_ab.as_bytes(), z_ba.as_bytes());
    assert_ne!(z_ab.as_bytes(), &[0; P384_SHARED_SECRET_LEN]);
}

/// The outcome of a key generation that fails after `secrets` shared secrets
/// of its pairwise test, once the pair and those secrets were seen wiped.
fn wiped_generation(secrets: usize) -> Result<(), Error> {
    let mut drbg = module_drbg();
    let (answer, wiped) = wiped_by(|| generate_keypair_p384(&mut drbg));
    let expected = WipedBytes {
        p384_private_key: P384_PRIVATE_KEY_LEN,
        p384_shared_secret: secrets.checked_mul(P384_SHARED_SECRET_LEN).unwrap(),
        public_key: P384_PUBLIC_KEY_LEN,
        ..WipedBytes::default()
    };
    assert_eq!(wiped, expected);
    answer.map(drop)
}

#[test]
fn pct_fault_p384() {
    pct_fault::run(
        "pct_fault_p384",
        "ECDH P-384 pairwise consistency",
        control,
        &[("generate_keypair_p384", || wiped_generation(2))],
        1,
    );
}

/// The switch of the validation replaces that of the pairwise test, which
/// the support code arms.
#[test]
fn own_key_validation_fault_p384() {
    pct_fault::run(
        "own_key_validation_fault_p384",
        "ECDH P-384 public-key validation",
        control,
        &[("generate_keypair_p384", || {
            fail_own_key_validation();
            wiped_generation(0)
        })],
        1,
    );
}
