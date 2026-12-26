#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use criterion::{Criterion, black_box, criterion_group, criterion_main};
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdh::{compute_shared_secret_p256, compute_shared_secret_p384};
use oxicrypt_ecdsa::EcdsaP256PrivateKey;
use oxicrypt_ecdsa::p384_ecdsa::EcdsaP384PrivateKey;

fn make_drbg() -> HmacDrbgSha256 {
    let mut drbg = HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"ecdh-bench")
        .expect("instantiate");
    drbg
}

fn bench_ecdh_p256(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let alice = EcdsaP256PrivateKey::generate(&mut drbg).expect("keygen");
    let bob = EcdsaP256PrivateKey::generate(&mut drbg).expect("keygen");
    let bob_pk = bob.public_key().expect("public key");

    c.bench_function("ECDH P-256 shared secret", |b| {
        b.iter(|| {
            compute_shared_secret_p256(
                black_box(alice.private_scalar().expect("private scalar")),
                black_box(&bob_pk),
            )
            .expect("ecdh");
        });
    });
}

fn bench_ecdh_p384(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let alice = EcdsaP384PrivateKey::generate(&mut drbg).expect("keygen");
    let bob = EcdsaP384PrivateKey::generate(&mut drbg).expect("keygen");
    let bob_pk = bob.public_key().expect("public key");

    c.bench_function("ECDH P-384 shared secret", |b| {
        b.iter(|| {
            compute_shared_secret_p384(
                black_box(alice.private_scalar().expect("private scalar")),
                black_box(&bob_pk),
            )
            .expect("ecdh");
        });
    });
}

criterion_group!(benches, bench_ecdh_p256, bench_ecdh_p384);
criterion_main!(benches);
