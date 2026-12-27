#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdsa::p384_ecdsa::{self, EcdsaP384PrivateKey};
use oxicrypt_ecdsa::{EcdsaP256PrivateKey, verify};

fn make_drbg() -> HmacDrbgSha256 {
    let mut drbg = HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"ecdsa-bench")
        .expect("instantiate");
    drbg
}

fn bench_ecdsa_p256_sign(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let sk = EcdsaP256PrivateKey::generate(&mut drbg).expect("keygen");
    let msg = b"benchmark message for ECDSA P-256";

    c.bench_function("ECDSA-P256 sign", |b| {
        b.iter(|| {
            sk.sign_sha256(&mut drbg, black_box(msg)).expect("sign");
        });
    });
}

fn bench_ecdsa_p256_verify(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let sk = EcdsaP256PrivateKey::generate(&mut drbg).expect("keygen");
    let pk = sk.public_key().expect("public key");
    let msg = b"benchmark message for ECDSA P-256";
    let sig = sk.sign_sha256(&mut drbg, msg).expect("sign");

    c.bench_function("ECDSA-P256 verify", |b| {
        b.iter(|| {
            assert_eq!(
                verify(black_box(&pk), black_box(msg), black_box(&sig)),
                Ok(())
            );
        });
    });
}

fn bench_ecdsa_p256_keygen(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();

    c.bench_function("ECDSA-P256 keygen", |b| {
        b.iter(|| {
            EcdsaP256PrivateKey::generate(black_box(&mut drbg)).expect("keygen");
        });
    });
}

fn bench_ecdsa_p384_sign(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let sk = EcdsaP384PrivateKey::generate(&mut drbg).expect("keygen");
    let msg = b"benchmark message for ECDSA P-384";

    c.bench_function("ECDSA-P384 sign", |b| {
        b.iter(|| {
            sk.sign_sha384(&mut drbg, black_box(msg)).expect("sign");
        });
    });
}

fn bench_ecdsa_p384_verify(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let sk = EcdsaP384PrivateKey::generate(&mut drbg).expect("keygen");
    let pk = sk.public_key().expect("public key");
    let msg = b"benchmark message for ECDSA P-384";
    let sig = sk.sign_sha384(&mut drbg, msg).expect("sign");

    c.bench_function("ECDSA-P384 verify", |b| {
        b.iter(|| {
            assert_eq!(
                p384_ecdsa::verify(black_box(&pk), black_box(msg), black_box(&sig)),
                Ok(())
            );
        });
    });
}

fn bench_ecdsa_p384_keygen(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();

    c.bench_function("ECDSA-P384 keygen", |b| {
        b.iter(|| {
            EcdsaP384PrivateKey::generate(black_box(&mut drbg)).expect("keygen");
        });
    });
}

criterion_group!(
    benches,
    bench_ecdsa_p256_sign,
    bench_ecdsa_p256_verify,
    bench_ecdsa_p256_keygen,
    bench_ecdsa_p384_sign,
    bench_ecdsa_p384_verify,
    bench_ecdsa_p384_keygen,
);
criterion_main!(benches);
