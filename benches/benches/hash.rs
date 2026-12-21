#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    missing_docs
)]

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};

/// SHA-1 through the hidden forms other algorithm crates build on: a
/// constructor without the profile gate, and an output that takes the proof
/// of a module state check.
fn bench_sha1(c: &mut Criterion) {
    oxicrypt_bench::init_module();
    let started = oxicrypt_module::require_self_test_started_token().expect("operational");

    let mut group = c.benchmark_group("SHA-1");
    for size in [64, 1024, 16384] {
        let data = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, d| {
            b.iter(|| {
                let mut h = oxicrypt_sha::Sha1::new_internal().expect("operational");
                h.update(black_box(d));
                h.finalize_with(&started)
            });
        });
    }
    group.finish();
}

fn bench_oneshot<const N: usize>(
    c: &mut Criterion,
    name: &str,
    hash: impl Fn(&[u8]) -> Result<[u8; N], oxicrypt_module::Error>,
) {
    let mut group = c.benchmark_group(name);
    for size in [64, 1024, 16384] {
        let data = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, d| {
            b.iter(|| hash(black_box(d)).expect("operational"));
        });
    }
    group.finish();
}

fn bench_sha2_variants(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    bench_oneshot(c, "SHA-224 one-shot", oxicrypt_sha::sha224);
    bench_oneshot(c, "SHA-384 one-shot", oxicrypt_sha::sha384);
    bench_oneshot(c, "SHA-512/224 one-shot", oxicrypt_sha::sha512_224);
    bench_oneshot(c, "SHA-512/256 one-shot", oxicrypt_sha::sha512_256);
}

// 55 bytes is the longest message that pads to one block.
fn bench_sha256_oneshot(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA-256 one-shot");
    for size in [55, 56, 64, 256, 1024, 4096, 16384] {
        let data = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, d| {
            b.iter(|| oxicrypt_sha::sha256(black_box(d)).expect("operational"));
        });
    }
    group.finish();
}

// 111 bytes is the longest message that pads to one block.
fn bench_sha512_oneshot(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA-512 one-shot");
    for size in [64, 111, 112, 128, 256, 1024, 4096, 16384] {
        let data = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, d| {
            b.iter(|| oxicrypt_sha::sha512(black_box(d)).expect("operational"));
        });
    }
    group.finish();
}

fn bench_sha256_streaming(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA-256 streaming");
    let chunk = vec![0xCDu8; 4096];
    let chunks: usize = 256; // 256 × 4096 = 1 MiB
    group.throughput(Throughput::Bytes((chunks * 4096) as u64));
    group.bench_function("1MiB/4KiB-chunks", |b| {
        b.iter(|| {
            let mut h = oxicrypt_sha::Sha256::new().expect("operational");
            for _ in 0..chunks {
                h.update(black_box(&chunk));
            }
            h.finalize()
        });
    });
    group.finish();
}

/// Updates shorter than a block, so every block is completed in the hasher's
/// own buffer.
fn bench_sha256_sub_block(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA-256 sub-block updates");
    let chunk = [0xCDu8; 16];
    let chunks: usize = 64;
    group.throughput(Throughput::Bytes((chunks * chunk.len()) as u64));
    group.bench_function("1KiB/16B-chunks", |b| {
        b.iter(|| {
            let mut h = oxicrypt_sha::Sha256::new().expect("operational");
            for _ in 0..chunks {
                h.update(black_box(&chunk));
            }
            h.finalize()
        });
    });
    group.finish();
}

fn bench_sha512_streaming(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA-512 streaming");
    let chunk = vec![0xCDu8; 4096];
    let chunks: usize = 256; // 256 × 4096 = 1 MiB
    group.throughput(Throughput::Bytes((chunks * 4096) as u64));
    group.bench_function("1MiB/4KiB-chunks", |b| {
        b.iter(|| {
            let mut h = oxicrypt_sha::Sha512::new().expect("operational");
            for _ in 0..chunks {
                h.update(black_box(&chunk));
            }
            h.finalize()
        });
    });
    group.finish();
}

fn bench_sha3_256_oneshot(c: &mut Criterion) {
    oxicrypt_bench::init_module();

    let mut group = c.benchmark_group("SHA3-256 one-shot");
    for size in [64, 256, 1024, 4096] {
        let data = vec![0xABu8; size];
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &data, |b, d| {
            b.iter(|| oxicrypt_sha::sha3_256(black_box(d)).expect("operational"));
        });
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_sha1,
    bench_sha2_variants,
    bench_sha256_oneshot,
    bench_sha512_oneshot,
    bench_sha256_streaming,
    bench_sha256_sub_block,
    bench_sha512_streaming,
    bench_sha3_256_oneshot,
);
criterion_main!(benches);
