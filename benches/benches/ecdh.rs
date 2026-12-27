//! The time of one shared-secret computation. The computation consumes its
//! key, so each one gets a new key, made outside the measured time.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use criterion::{BatchSize, Criterion, black_box, criterion_group, criterion_main};
use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_ecdh::{
    compute_shared_secret_p256, compute_shared_secret_p384, generate_keypair_p256,
    generate_keypair_p384,
};

fn make_drbg() -> HmacDrbgSha256 {
    let mut drbg = HmacDrbgSha256::new();
    drbg.instantiate_from_module(b"ecdh-bench")
        .expect("instantiate");
    drbg
}

fn bench_ecdh_p256(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let (_, bob_pk) = generate_keypair_p256(&mut drbg).expect("keygen");

    c.bench_function("ECDH P-256 shared secret", |b| {
        b.iter_batched(
            || generate_keypair_p256(&mut drbg).expect("keygen").0,
            |alice| compute_shared_secret_p256(black_box(alice), black_box(&bob_pk)).expect("ecdh"),
            BatchSize::SmallInput,
        );
    });
}

fn bench_ecdh_p384(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut drbg = make_drbg();
    let (_, bob_pk) = generate_keypair_p384(&mut drbg).expect("keygen");

    c.bench_function("ECDH P-384 shared secret", |b| {
        b.iter_batched(
            || generate_keypair_p384(&mut drbg).expect("keygen").0,
            |alice| compute_shared_secret_p384(black_box(alice), black_box(&bob_pk)).expect("ecdh"),
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, bench_ecdh_p256, bench_ecdh_p384);
criterion_main!(benches);
