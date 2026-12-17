//! A 65,536-byte generate on each of the nine DRBGs, seeded from the
//! operating-system generator.
//!
//! A module-seeded instance reseeds before a generate once it has produced
//! 16,384 bytes since it was last seeded, so after the first iteration every
//! generate here pays for one reseed.
//!
//! The environment-row path is the default wherever a row matches, so the
//! bench forces the operating-system path through the `fault-injection`
//! seam and checks the decided path before measuring.
//!
//! ```text
//! cargo bench -p oxicrypt-bench --features drbg-os-path --bench drbg_os_generate
//! ```

#![allow(clippy::expect_used, missing_docs)]

use criterion::{Criterion, Throughput, black_box, criterion_group, criterion_main};
use oxicrypt_drbg::{
    CtrDrbgAes128, CtrDrbgAes192, CtrDrbgAes256, HashDrbgSha256, HashDrbgSha384, HashDrbgSha512,
    HmacDrbgSha256, HmacDrbgSha384, HmacDrbgSha512,
};

const LEN: usize = 65_536;

macro_rules! bench_one {
    ($group:expr, $name:literal, $ty:ty, $generate:ident) => {{
        let mut drbg = <$ty>::new();
        drbg.instantiate_from_module(b"bench").expect("instantiate");
        let mut out = vec![0u8; LEN];
        $group.bench_function($name, |b| {
            b.iter(|| {
                drbg.$generate(black_box(None), black_box(&mut out))
                    .expect("generate");
            });
        });
    }};
}

fn bench_drbg_os_generate(c: &mut Criterion) {
    // The forced choice is taken by the first seed-path decision, so it
    // must precede any draw.
    oxicrypt_drbg::seam::force_operating_system_path();
    oxicrypt_bench::init_module();
    let report = oxicrypt_drbg::entropy_on_demand_test().expect("on-demand test");
    assert_eq!(
        report.path, "operating-system",
        "seed path is {}",
        report.label
    );

    let mut group = c.benchmark_group("DRBG 64 KiB generate, operating-system path");
    group.throughput(Throughput::Bytes(LEN as u64));
    bench_one!(group, "HMAC_DRBG-SHA-256", HmacDrbgSha256, generate);
    bench_one!(group, "HMAC_DRBG-SHA-384", HmacDrbgSha384, generate);
    bench_one!(group, "HMAC_DRBG-SHA-512", HmacDrbgSha512, generate);
    bench_one!(group, "Hash_DRBG-SHA-256", HashDrbgSha256, generate);
    bench_one!(group, "Hash_DRBG-SHA-384", HashDrbgSha384, generate);
    bench_one!(group, "Hash_DRBG-SHA-512", HashDrbgSha512, generate);
    bench_one!(group, "CTR_DRBG-AES-128", CtrDrbgAes128, generate_df);
    bench_one!(group, "CTR_DRBG-AES-192", CtrDrbgAes192, generate_df);
    bench_one!(group, "CTR_DRBG-AES-256", CtrDrbgAes256, generate_df);
    group.finish();
}

criterion_group!(benches, bench_drbg_os_generate);
criterion_main!(benches);
