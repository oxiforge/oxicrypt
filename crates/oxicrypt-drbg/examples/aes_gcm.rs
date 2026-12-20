//! AES-256-GCM authenticated encryption and decryption, with the IV drawn
//! from a module-seeded HMAC_DRBG-SHA-256.
//!
//! Run: `cargo run -p oxicrypt-drbg --example aes_gcm`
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

    let key = [0x42u8; 32]; // 256-bit key (demo only!)
    // The module draws the entropy input and nonce from its own entropy
    // source, so the IV differs on every run.
    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"").expect("drbg instantiate");
    let aad = b"additional authenticated data";
    let plaintext = b"Secrets worth protecting";

    let mut cipher = oxicrypt_aes::GcmKey::new();
    cipher.set_key(&key).expect("valid key");
    let mut ciphertext = vec![0u8; plaintext.len()];
    // The IV is drawn from the generator passed in and returned with the tag.
    let sealed = oxicrypt_aes::gcm_encrypt(&cipher, &mut drbg, aad, plaintext, &mut ciphertext)
        .expect("gcm encrypt");

    println!(
        "Plaintext:  {:?}",
        std::str::from_utf8(plaintext).expect("utf8")
    );
    println!("Ciphertext: {}", hex(&ciphertext));
    println!("IV:         {}", hex(&sealed.iv));
    println!("Tag:        {}", hex(&sealed.tag));

    let mut recovered = vec![0u8; ciphertext.len()];
    oxicrypt_aes::gcm_decrypt(
        &cipher,
        &sealed.iv,
        aad,
        &ciphertext,
        &sealed.tag,
        &mut recovered,
    )
    .expect("gcm decrypt");

    assert_eq!(plaintext.as_slice(), recovered.as_slice());
    println!(
        "Decrypted:  {:?} (verified)",
        std::str::from_utf8(&recovered).expect("utf8")
    );
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}
