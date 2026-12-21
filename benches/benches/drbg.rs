#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    missing_docs
)]

use std::time::{Duration, Instant};

use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use oxicrypt_drbg::{HashDrbgSha256, HmacDrbgSha256};

fn bench_hmac_drbg_generate(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("HMAC_DRBG-SHA-256 generate");
    for size in [32, 64, 256, 1024] {
        let mut out = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("{size}B"), |b| {
            let mut drbg = HmacDrbgSha256::new();
            drbg.instantiate_from_module(b"bench").expect("instantiate");
            b.iter(|| {
                drbg.generate(black_box(None), black_box(&mut out))
                    .expect("generate");
            });
        });
    }
    group.finish();
}

/// Bits of output after which a module-seeded instance reseeds itself before
/// its next generate (SP 800-90C §5.3).
const RESEED_OUTPUT_BITS: u64 = 1 << 17;

fn bench_hash_drbg_generate(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("Hash_DRBG-SHA-256 generate");
    for size in [32, 64, 256, 1024] {
        let mut out = vec![0u8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("{size}B"), |b| {
            let mut drbg = HashDrbgSha256::new();
            drbg.instantiate_from_module(b"bench").expect("instantiate");
            // After a reseed, this many calls run before the instance draws again.
            let calls_per_seed = (RESEED_OUTPUT_BITS / (8 * size as u64)).max(1);
            b.iter_custom(|iters| {
                let mut elapsed = Duration::ZERO;
                let mut left = iters;
                while left > 0 {
                    drbg.reseed_from_module(b"").expect("reseed");
                    let calls = left.min(calls_per_seed);
                    let start = Instant::now();
                    for _ in 0..calls {
                        drbg.generate(black_box(None), black_box(&mut out))
                            .expect("generate");
                    }
                    elapsed += start.elapsed();
                    left -= calls;
                }
                elapsed
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_hmac_drbg_generate, bench_hash_drbg_generate);
criterion_main!(benches);
