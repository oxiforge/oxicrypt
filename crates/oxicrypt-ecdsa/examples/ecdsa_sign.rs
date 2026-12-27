//! ECDSA P-256: generate a keypair, sign a message, and verify.
//!
//! Run: `cargo run -p oxicrypt-ecdsa --example ecdsa_sign`
#![allow(clippy::expect_used, clippy::print_stdout)]

/// Stands in for the pre-operational integrity test.
///
/// A `cargo run --example` binary is never signed, so the real integrity
/// test cannot pass inside one. The module requires an integrity group to
/// initialise at all, so this example declares this stub — visibly, at
/// the call site — rather than the module offering any way to skip the
/// requirement.
const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
    name: "integrity not verifiable in an unsigned example binary",
    run: || Ok(()),
}];

fn main() {
    oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).expect("module init");

    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"ecdsa-example")
        .expect("drbg instantiate");

    let private_key =
        oxicrypt_ecdsa::EcdsaP256PrivateKey::generate(&mut drbg).expect("ecdsa keygen");
    let public_key = private_key.public_key().expect("public key");
    println!("Public key: {}...", hex(&public_key[..32]));

    let message = b"Sign this message with ECDSA P-256";
    let signature = private_key
        .sign_sha256(&mut drbg, message)
        .expect("ecdsa sign");
    println!("Signature:  {}...", hex(&signature[..32]));

    match oxicrypt_ecdsa::verify(&public_key, message, &signature) {
        Ok(()) => println!("Verify:     valid"),
        Err(e) => println!("Verify:     INVALID: {e}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
