//! Quickstart: Key derivation. Carried in lama.yaml; this file is the canonical copy.
use oxicrypt_kdf::HkdfSha256;
use oxicrypt_module::initialize_with_tests;

fn main() {
    initialize_with_tests(oxicrypt_integrity::KATS, oxicrypt_kdf::KATS).unwrap();
    // One call runs extract and expand; the pseudorandom key never leaves it.
    let mut okm = [0u8; 42];
    HkdfSha256::derive(
        Some(b"optional-salt"),
        b"input-keying-material",
        b"application context",
        &mut okm,
    )
    .unwrap();
    assert_ne!(okm, [0u8; 42]);
}
