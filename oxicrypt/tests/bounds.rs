//! A request over an output bound is refused before the crate allocates for
//! it. This binary's allocator records the largest block requested and the
//! number of blocks each thread requests. The TLS services, the
//! key-derivation methods CNSA 2.0 does not admit and the argument checks of
//! the digest, HMAC and SHAKE methods run in a child process of this binary
//! initialised with `Profile::Unrestricted`.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::hash_family::{DIGESTS, MACS, XOFS};
use oxicrypt::{
    Error, HKDF_SHA256_MAX_OKM_LEN, HKDF_SHA384_MAX_OKM_LEN, HKDF_SHA512_MAX_OKM_LEN, HashKind,
    HkdfSha256Prk, HkdfSha384Prk, HmacKind, KDF_MAX_OUT_LEN, Module, Okm, Profile, ShakeKind,
    TLS12_KEY_BLOCK_MAX_LEN, TLS13_SHA256_MAX_OKM_LEN, TLS13_SHA384_MAX_OKM_LEN, Tls12MasterSecret,
};

struct Largest;

static LARGEST: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// The number of blocks this thread has requested.
    static REQUESTS: Cell<usize> = const { Cell::new(0) };
}

fn requests() -> usize {
    REQUESTS.with(Cell::get)
}

fn record(layout: Layout) {
    LARGEST.fetch_max(layout.size(), Ordering::SeqCst);
    REQUESTS.with(|n| n.set(n.get().wrapping_add(1)));
}

// SAFETY: forwards every call to `System` unchanged and only records sizes
// and counts; the thread-local counter is a `Cell` with a const initialiser
// and no destructor, so reading it never allocates.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout);
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout);
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded with the caller's guarantees.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

#[test]
fn hkdf_expand_over_the_bound_allocates_nothing_for_it() {
    let m = common::init(Profile::Cnsa2).unwrap();

    // Positive control: a request at the bound allocates its output.
    LARGEST.store(0, Ordering::SeqCst);
    let okm = m
        .hkdf_sha384(None, b"ikm", b"", HKDF_SHA384_MAX_OKM_LEN)
        .unwrap();
    assert_eq!(okm.as_bytes().len(), HKDF_SHA384_MAX_OKM_LEN);
    assert!(LARGEST.load(Ordering::SeqCst) >= HKDF_SHA384_MAX_OKM_LEN);
    drop(okm);

    for len in [HKDF_SHA384_MAX_OKM_LEN + 1, 2 * HKDF_SHA384_MAX_OKM_LEN] {
        LARGEST.store(0, Ordering::SeqCst);
        assert_eq!(
            m.hkdf_sha384(None, b"ikm", b"", len).unwrap_err(),
            Error::OutputTooLong
        );
        let largest = LARGEST.load(Ordering::SeqCst);
        assert!(
            largest < len,
            "allocated {largest} bytes for a refused {len}"
        );
    }
}

type Derive<'a> = &'a dyn Fn(usize) -> Result<Okm, Error>;

#[test]
fn tls_bounds() {
    common::run_in_child("tls_bounds_child");
}

/// The five TLS methods with an output bound, the three key expansions and
/// the two HKDF-Expand-Label methods: above the bound each is refused and the
/// calling thread requests no block at all; at the bound it allocates and
/// returns the output. Each of the seven TLS methods that takes an output
/// length is refused with `InvalidInput` at 0.
#[test]
#[ignore = "run by tls_bounds in a process initialised unrestricted"]
fn tls_bounds_child() {
    let m = common::init(Profile::Unrestricted).unwrap();
    let ms = Tls12MasterSecret::from_bytes(&[0x0B; 48]);
    let (server, client) = ([0x01; 32], [0x02; 32]);
    let secret = [0x0C; 48];

    let tls12: [(&str, Derive<'_>); 3] = [
        ("tls12_key_expansion_sha256", &|len| {
            m.tls12_key_expansion_sha256(&ms, &server, &client, len)
        }),
        ("tls12_key_expansion_sha384", &|len| {
            m.tls12_key_expansion_sha384(&ms, &server, &client, len)
        }),
        ("tls12_key_expansion_sha512", &|len| {
            m.tls12_key_expansion_sha512(&ms, &server, &client, len)
        }),
    ];
    let tls13: [(&str, usize, Derive<'_>); 2] = [
        (
            "tls13_hkdf_expand_label_sha256",
            TLS13_SHA256_MAX_OKM_LEN,
            &|len| m.tls13_hkdf_expand_label_sha256(&secret[..32], b"key", b"", len),
        ),
        (
            "tls13_hkdf_expand_label_sha384",
            TLS13_SHA384_MAX_OKM_LEN,
            &|len| m.tls13_hkdf_expand_label_sha384(&secret, b"key", b"", len),
        ),
    ];
    let derive_secret: [(&str, Derive<'_>); 2] = [
        ("tls13_derive_secret_sha256", &|len| {
            m.tls13_derive_secret_sha256(&secret[..32], b"derived", &[0; 32], len)
        }),
        ("tls13_derive_secret_sha384", &|len| {
            m.tls13_derive_secret_sha384(&secret, b"derived", &[0; 48], len)
        }),
    ];
    let bounded: Vec<(&str, usize, Derive<'_>)> = tls12
        .iter()
        .map(|&(name, derive)| (name, TLS12_KEY_BLOCK_MAX_LEN, derive))
        .chain(tls13.iter().copied())
        .collect();
    assert_eq!(bounded.len(), 5);

    for &(name, bound, derive) in &bounded {
        // Positive control: a request at the bound allocates its output, and
        // the counter sees it.
        LARGEST.store(0, Ordering::SeqCst);
        let before = requests();
        let out = derive(bound).unwrap();
        assert!(requests() > before, "{name}");
        assert_eq!(out.as_bytes().len(), bound, "{name}");
        assert!(LARGEST.load(Ordering::SeqCst) >= bound, "{name}");
        drop(out);

        for len in [bound + 1, 2 * bound] {
            let before = requests();
            let refused = derive(len);
            let allocated = requests() - before;
            assert_eq!(refused.unwrap_err(), Error::OutputTooLong, "{name}, {len}");
            assert_eq!(
                allocated, 0,
                "{name} allocated {allocated} blocks for a refused {len}"
            );
        }
    }

    let mut refused_at_zero = 0;
    for (name, derive) in tls12 {
        assert_eq!(derive(0).unwrap_err(), Error::InvalidInput, "{name}");
        refused_at_zero += 1;
    }
    assert_eq!(ms.as_bytes(), &[0x0B; 48], "a failed key expansion");
    for (name, _, derive) in tls13 {
        assert_eq!(derive(0).unwrap_err(), Error::InvalidInput, "{name}");
        refused_at_zero += 1;
    }
    for (name, derive) in derive_secret {
        assert_eq!(derive(0).unwrap_err(), Error::InvalidInput, "{name}");
        refused_at_zero += 1;
    }
    assert_eq!(refused_at_zero, 7);
}

/// A Derive-Secret method called with a transcript hash and `len`.
type DeriveSecret<'a> = &'a dyn Fn(&[u8], usize) -> Result<Okm, Error>;

#[test]
fn tls13_derive_secret_lengths_allocate_nothing() {
    common::run_in_child("tls13_derive_secret_lengths_allocate_nothing_child");
}

/// Derive-Secret with an output or a transcript hash other than the hash
/// length, each varied with the other held at the hash length, and with an
/// output one byte over 255 times the hash length and twice that: each is
/// refused with `InvalidInput`, not `OutputTooLong`, and the calling thread
/// requests no block at all. At the hash length the call allocates its
/// output.
#[test]
#[ignore = "run by tls13_derive_secret_lengths_allocate_nothing in a process initialised unrestricted"]
fn tls13_derive_secret_lengths_allocate_nothing_child() {
    let m = common::init(Profile::Unrestricted).unwrap();
    let secret = [0x0C; 48];
    let transcript = [0x0D; 2 * 48];
    let methods: [(&str, usize, DeriveSecret<'_>); 2] = [
        ("tls13_derive_secret_sha256", 32, &|hash, len| {
            m.tls13_derive_secret_sha256(&secret[..32], b"derived", hash, len)
        }),
        ("tls13_derive_secret_sha384", 48, &|hash, len| {
            m.tls13_derive_secret_sha384(&secret, b"derived", hash, len)
        }),
    ];

    let mut refused = 0;
    for (name, h, derive) in methods {
        // Positive control: the hash length allocates its output, and the
        // counter sees it.
        LARGEST.store(0, Ordering::SeqCst);
        let before = requests();
        let out = derive(transcript.get(..h).unwrap(), h).unwrap();
        assert!(requests() > before, "{name}");
        assert_eq!(out.as_bytes().len(), h, "{name}");
        assert!(LARGEST.load(Ordering::SeqCst) >= h, "{name}");
        drop(out);

        let cases = [
            (h, h - 1),
            (h, h + 1),
            (h - 1, h),
            (h + 1, h),
            (h, 255 * h + 1),
            (h, 2 * 255 * h),
        ];
        for (hash_len, len) in cases {
            let before = requests();
            let result = derive(transcript.get(..hash_len).unwrap(), len);
            let allocated = requests() - before;
            assert_eq!(
                result.unwrap_err(),
                Error::InvalidInput,
                "{name}, transcript hash {hash_len}, len {len}"
            );
            assert_eq!(
                allocated, 0,
                "{name} allocated {allocated} blocks for transcript hash {hash_len}, len {len}"
            );
            refused += 1;
        }
    }
    assert_eq!(refused, 12);
}

#[test]
fn kdf_bounds() {
    common::run_in_child("kdf_bounds_child");
}

/// Each of the seventeen key-derivation methods that takes an output
/// length: one byte above its bound it is refused and the calling thread
/// requests no block at all; at its bound it allocates and returns the
/// output.
#[test]
#[ignore = "run by kdf_bounds in a process initialised unrestricted"]
fn kdf_bounds_child() {
    let m = common::init(Profile::Unrestricted).unwrap();
    let prk256 = HkdfSha256Prk::from_bytes(&[0x0A; 32]);
    let prk384 = HkdfSha384Prk::from_bytes(&[0x0A; 48]);
    let (password, salt, key) = ([0x0B; 10], [0x0C; 16], [0x0D; 14]);
    let (iv32, iv48, iv64) = ([0x0E; 32], [0x0E; 48], [0x0E; 64]);

    let bounded: [(&str, usize, Derive<'_>); 17] = [
        ("hkdf_sha256_expand", HKDF_SHA256_MAX_OKM_LEN, &|len| {
            m.hkdf_sha256_expand(&prk256, b"", len)
        }),
        ("hkdf_sha384_expand", HKDF_SHA384_MAX_OKM_LEN, &|len| {
            m.hkdf_sha384_expand(&prk384, b"", len)
        }),
        ("hkdf_sha256", HKDF_SHA256_MAX_OKM_LEN, &|len| {
            m.hkdf_sha256(None, b"ikm", b"", len)
        }),
        ("hkdf_sha384", HKDF_SHA384_MAX_OKM_LEN, &|len| {
            m.hkdf_sha384(None, b"ikm", b"", len)
        }),
        ("hkdf_sha512", HKDF_SHA512_MAX_OKM_LEN, &|len| {
            m.hkdf_sha512(None, b"ikm", b"", len)
        }),
        ("pbkdf2_hmac_sha256", KDF_MAX_OUT_LEN, &|len| {
            m.pbkdf2_hmac_sha256(&password, &salt, 1_000, len)
        }),
        ("pbkdf2_hmac_sha384", KDF_MAX_OUT_LEN, &|len| {
            m.pbkdf2_hmac_sha384(&password, &salt, 1_000, len)
        }),
        ("pbkdf2_hmac_sha512", KDF_MAX_OUT_LEN, &|len| {
            m.pbkdf2_hmac_sha512(&password, &salt, 1_000, len)
        }),
        ("kbkdf_counter_hmac_sha256", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_counter_hmac_sha256(&key, b"label", b"", len)
        }),
        ("kbkdf_counter_hmac_sha384", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_counter_hmac_sha384(&key, b"label", b"", len)
        }),
        ("kbkdf_counter_hmac_sha512", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_counter_hmac_sha512(&key, b"label", b"", len)
        }),
        ("kbkdf_feedback_hmac_sha256", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_feedback_hmac_sha256(&key, &iv32, b"label", b"", len)
        }),
        ("kbkdf_feedback_hmac_sha384", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_feedback_hmac_sha384(&key, &iv48, b"label", b"", len)
        }),
        ("kbkdf_feedback_hmac_sha512", KDF_MAX_OUT_LEN, &|len| {
            m.kbkdf_feedback_hmac_sha512(&key, &iv64, b"label", b"", len)
        }),
        (
            "kbkdf_double_pipeline_hmac_sha256",
            KDF_MAX_OUT_LEN,
            &|len| m.kbkdf_double_pipeline_hmac_sha256(&key, b"label", b"", len),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha384",
            KDF_MAX_OUT_LEN,
            &|len| m.kbkdf_double_pipeline_hmac_sha384(&key, b"label", b"", len),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha512",
            KDF_MAX_OUT_LEN,
            &|len| m.kbkdf_double_pipeline_hmac_sha512(&key, b"label", b"", len),
        ),
    ];

    for &(name, bound, derive) in &bounded {
        // Positive control: a request at the bound allocates its output, and
        // the counter sees it.
        LARGEST.store(0, Ordering::SeqCst);
        let before = requests();
        let out = derive(bound).unwrap();
        assert!(requests() > before, "{name}");
        assert_eq!(out.as_bytes().len(), bound, "{name}");
        assert!(LARGEST.load(Ordering::SeqCst) >= bound, "{name}");
        drop(out);

        let before = requests();
        let refused = derive(bound + 1);
        let allocated = requests() - before;
        assert_eq!(refused.unwrap_err(), Error::OutputTooLong, "{name}");
        assert_eq!(
            allocated,
            0,
            "{name} allocated {allocated} blocks for a refused {}",
            bound + 1
        );
    }
    kdf_short_inputs_are_refused(m);
}

/// A PBKDF2 output of 13 bytes and an SP 800-108 key of 13 bytes, each
/// refused by the library with `InvalidInput`.
fn kdf_short_inputs_are_refused(m: oxicrypt::Module) {
    let (password, salt, key) = ([0x0B; 10], [0x0C; 16], [0x0D; 14]);
    let (iv32, iv48, iv64) = ([0x0E; 32], [0x0E; 48], [0x0E; 64]);
    let short_out: [(&str, Result<Okm, Error>); 3] = [
        (
            "pbkdf2_hmac_sha256",
            m.pbkdf2_hmac_sha256(&password, &salt, 1_000, 13),
        ),
        (
            "pbkdf2_hmac_sha384",
            m.pbkdf2_hmac_sha384(&password, &salt, 1_000, 13),
        ),
        (
            "pbkdf2_hmac_sha512",
            m.pbkdf2_hmac_sha512(&password, &salt, 1_000, 13),
        ),
    ];
    let short_key = &key[..13];
    let short_kbkdf_key: [(&str, Result<Okm, Error>); 9] = [
        (
            "kbkdf_counter_hmac_sha256",
            m.kbkdf_counter_hmac_sha256(short_key, b"label", b"", 32),
        ),
        (
            "kbkdf_counter_hmac_sha384",
            m.kbkdf_counter_hmac_sha384(short_key, b"label", b"", 32),
        ),
        (
            "kbkdf_counter_hmac_sha512",
            m.kbkdf_counter_hmac_sha512(short_key, b"label", b"", 32),
        ),
        (
            "kbkdf_feedback_hmac_sha256",
            m.kbkdf_feedback_hmac_sha256(short_key, &iv32, b"label", b"", 32),
        ),
        (
            "kbkdf_feedback_hmac_sha384",
            m.kbkdf_feedback_hmac_sha384(short_key, &iv48, b"label", b"", 32),
        ),
        (
            "kbkdf_feedback_hmac_sha512",
            m.kbkdf_feedback_hmac_sha512(short_key, &iv64, b"label", b"", 32),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha256",
            m.kbkdf_double_pipeline_hmac_sha256(short_key, b"label", b"", 32),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha384",
            m.kbkdf_double_pipeline_hmac_sha384(short_key, b"label", b"", 32),
        ),
        (
            "kbkdf_double_pipeline_hmac_sha512",
            m.kbkdf_double_pipeline_hmac_sha512(short_key, b"label", b"", 32),
        ),
    ];
    for (name, result) in short_out.into_iter().chain(short_kbkdf_key) {
        assert_eq!(result.unwrap_err(), Error::InvalidInput, "{name}");
    }
}

/// What a method left behind: its name, its result, and the output storage,
/// which held `0xAA` before the call.
type Outcome = (String, Result<(), Error>, Vec<u8>);

/// Every method of the digest, HMAC and SHAKE family that computes an output
/// in one call, the by-value digests with the bytes they return. The SHAKE
/// methods are asked for `shake_len` bytes.
fn hash_one_shots(m: Module, key: &[u8], shake_len: usize) -> Vec<Outcome> {
    let mut outcomes = Vec::new();
    for row in &DIGESTS {
        let mut out = vec![0xAA; row.len];
        let result = (row.into)(m, b"abc", &mut out);
        outcomes.push((format!("{}_into", row.name), result, out));
        let value = (row.value)(m, b"abc");
        let out = value.as_ref().map_or(vec![0; row.len], Clone::clone);
        outcomes.push((row.name.to_owned(), value.map(drop), out));
    }
    for row in &MACS {
        let mut out = vec![0xAA; row.len];
        let result = (row.into)(m, key, b"abc", &mut out);
        outcomes.push((row.name.to_owned(), result, out));
    }
    for row in &XOFS {
        let mut out = vec![0xAA; shake_len];
        let result = (row.into)(m, b"abc", &mut out);
        outcomes.push((row.name.to_owned(), result, out));
    }
    assert_eq!(outcomes.len(), 29);
    outcomes
}

/// The result of each of the 19 kinds of handle's constructor.
fn hash_constructors(m: Module, key: &[u8]) -> Vec<(String, Result<(), Error>)> {
    let mut results = Vec::new();
    for row in &DIGESTS {
        results.push((format!("hash {}", row.name), m.hash(row.kind).map(drop)));
    }
    for row in &MACS {
        results.push((row.name.to_owned(), m.hmac(row.kind, key).map(drop)));
    }
    for row in &XOFS {
        results.push((row.name.to_owned(), m.shake(row.kind).map(drop)));
    }
    assert_eq!(results.len(), 19);
    results
}

#[test]
fn hash_family_refusals() {
    let m = common::init(Profile::Cnsa2).unwrap();
    // CNSA 2.0 admits SHA-384 and SHA-512, alone and in HMAC.
    let admitted = |name: &str| {
        ["sha384", "sha512"]
            .iter()
            .any(|digest| name.trim_end_matches("_into").ends_with(digest))
            && !name.contains("sha3_")
    };
    let mut refused = 0;
    for (name, result, out) in hash_one_shots(m, &[7; 14], 32) {
        if admitted(&name) {
            assert_eq!(result, Ok(()), "{name}");
            assert!(out.iter().any(|b| *b != 0), "{name} wrote nothing");
        } else {
            assert_eq!(result, Err(Error::AlgorithmRestricted), "{name}");
            assert!(out.iter().all(|b| *b == 0), "{name} left {out:?}");
            refused += 1;
        }
    }
    assert_eq!(refused, 29 - 6);
    for (name, result) in hash_constructors(m, &[7; 14]) {
        let expected = if admitted(&name) {
            Ok(())
        } else {
            Err(Error::AlgorithmRestricted)
        };
        assert_eq!(result, expected, "{name}");
    }

    common::run_in_child("hash_family_refusals_child");
    #[cfg(target_os = "linux")]
    common::run_in_child_with_shim(
        "hash_family_not_operational_child",
        &common::shim_without_init("noinit-hash"),
    );
}

/// The argument checks, on a profile that admits every algorithm. On every
/// refusal the output storage is zeroed whole.
#[test]
#[ignore = "run by hash_family_refusals in a process initialised unrestricted"]
fn hash_family_refusals_child() {
    let m = common::init(Profile::Unrestricted).unwrap();

    // Controls: a 14-byte key and a 65,536-byte request succeed.
    for (name, result, out) in hash_one_shots(m, &[7; 14], 65_536) {
        assert_eq!(result, Ok(()), "{name}");
        assert!(out.iter().any(|b| *b != 0), "{name} wrote nothing");
    }
    for (name, result) in hash_constructors(m, &[7; 14]) {
        assert_eq!(result, Ok(()), "{name}");
    }

    let mut refused = [0, 0];
    for (name, result, out) in hash_one_shots(m, &[7; 13], 65_537) {
        let expected = if name.starts_with("hmac_") {
            refused[0] += 1;
            Err(Error::InvalidInput)
        } else if name.starts_with("shake") {
            refused[1] += 1;
            Err(Error::OutputTooLong)
        } else {
            assert_eq!(result, Ok(()), "{name}");
            continue;
        };
        assert_eq!(result, expected, "{name}");
        assert!(out.iter().all(|b| *b == 0), "{name} left its storage");
    }
    assert_eq!(refused, [7, 2]);

    for row in &MACS {
        for len in [0, 13, 65_537] {
            assert_eq!(
                m.hmac(row.kind, &vec![7; len]).map(drop),
                Err(Error::InvalidInput),
                "{} under a key of {len} bytes",
                row.name
            );
        }
        let mut out = vec![0xAA; row.len - 1];
        let hmac = m.hmac(row.kind, &[7; 14]).unwrap();
        assert_eq!(hmac.finalize(&mut out), Err(Error::BufferTooSmall));
        assert!(out.iter().all(|b| *b == 0), "{} left {out:?}", row.name);
    }
    for row in &DIGESTS {
        let mut out = vec![0xAA; row.len - 1];
        let hash = m.hash(row.kind).unwrap();
        assert_eq!(hash.finalize(&mut out), Err(Error::BufferTooSmall));
        assert!(out.iter().all(|b| *b == 0), "{} left {out:?}", row.name);
    }
    for row in &XOFS {
        let mut shake = m.shake(row.kind).unwrap();
        let mut out = vec![0xAA; 65_537];
        assert_eq!(shake.squeeze(&mut out), Err(Error::OutputTooLong));
        assert!(out.iter().all(|b| *b == 0), "{} left its storage", row.name);
        // The refusal left the message open; a squeeze ends it.
        assert_eq!(shake.update(b"abc"), Ok(()), "{}", row.name);
        out.truncate(65_536);
        assert_eq!(shake.squeeze(&mut out), Ok(()), "{}", row.name);
        let mut whole = vec![0; 65_536];
        (row.into)(m, b"abc", &mut whole).unwrap();
        assert_eq!(out, whole, "{}", row.name);
        assert_eq!(shake.update(b"abc"), Err(Error::InvalidInput));
    }
}

/// Every method that writes an output or makes a handle, on a library that
/// was never initialised. A handle cannot be made there; `hash_family_codes`
/// covers the handles' methods. `hmac_verify.rs` covers the verifications.
#[test]
#[ignore = "run by hash_family_refusals in a process whose library is not operational"]
fn hash_family_not_operational_child() {
    let m = common::init(Profile::Cnsa2).unwrap();
    // The state comes before the profile, the key and the length.
    for (key, shake_len) in [(&[7; 14][..], 32), (&[7; 13], 65_537)] {
        for (name, result, out) in hash_one_shots(m, key, shake_len) {
            assert_eq!(result, Err(Error::NotOperational), "{name}");
            assert!(out.iter().all(|b| *b == 0), "{name} left its storage");
        }
        for (name, result) in hash_constructors(m, key) {
            assert_eq!(result, Err(Error::NotOperational), "{name}");
        }
    }
}

/// Stands for every function of the family but the verifications, which
/// `hmac_verify.rs` covers: each fills its output with `0x5A` and returns the
/// code in the environment.
#[cfg(target_os = "linux")]
const HASH_FAMILY_SHIM: &str = r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
static char handle[8];
static int code(void) { return atoi(getenv("OXICRYPT_TEST_CODE")); }
static int fill(uint8_t *out, uintptr_t len) { memset(out, 0x5A, len); return code(); }
static int make(void **out) { if (code() == 0) *out = handle; return code(); }
#define DIGEST(name, len) \
    int oxi_##name(const uint8_t *d, uintptr_t n, uint8_t *out) { return fill(out, len); } \
    int oxi_##name##_new(void **out) { return make(out); }
#define HMAC(name, len) \
    int oxi_hmac_##name(const uint8_t *k, uintptr_t kn, const uint8_t *d, uintptr_t n, \
                        uint8_t *out) { return fill(out, len); } \
    int oxi_hmac_##name##_new(const uint8_t *k, uintptr_t kn, void **out) { return make(out); }
#define SHAKE(name) \
    int oxi_##name(const uint8_t *d, uintptr_t n, uint8_t *out, uintptr_t len) \
    { return fill(out, len); } \
    int oxi_##name##_new(void **out) { return make(out); }
#define HANDLE(name, end) \
    int oxi_##name##_update(void *h, const uint8_t *d, uintptr_t n) { return code(); } \
    int oxi_##name##_##end(void *h, uint8_t *out, uintptr_t cap) { return fill(out, cap); } \
    void oxi_##name##_free(void *h) { }
DIGEST(sha224, 28) DIGEST(sha256, 32) DIGEST(sha384, 48) DIGEST(sha512, 64)
DIGEST(sha512_224, 28) DIGEST(sha512_256, 32)
DIGEST(sha3_224, 28) DIGEST(sha3_256, 32) DIGEST(sha3_384, 48) DIGEST(sha3_512, 64)
HMAC(sha256, 32) HMAC(sha384, 48) HMAC(sha512, 64)
HMAC(sha3_224, 28) HMAC(sha3_256, 32) HMAC(sha3_384, 48) HMAC(sha3_512, 64)
SHAKE(shake128) SHAKE(shake256)
HANDLE(hash, finalize) HANDLE(hmac, finalize) HANDLE(shake, squeeze)
"#;

/// Every method the shim stands behind returns the variant of the code its C
/// function returns, and zeroes its output storage, whatever the function
/// wrote there.
#[cfg(target_os = "linux")]
#[test]
fn hash_family_codes() {
    common::run_in_child_with_shim(
        "hash_family_codes_child",
        &common::shim("hash-codes", HASH_FAMILY_SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by hash_family_codes in a process where a shim stands for the library's functions"]
fn hash_family_codes_child() {
    let set = |code: i32| {
        // SAFETY: the one test of this process runs alone, so no other thread
        // reads or writes the environment.
        unsafe { std::env::set_var("OXICRYPT_TEST_CODE", code.to_string()) };
    };
    let m = common::init(Profile::Cnsa2).unwrap();
    for (code, expected, byte) in [
        // Control: on success the bytes the function wrote are kept.
        (0, Ok(()), 0x5A),
        (1, Err(Error::NotOperational), 0),
        (5, Err(Error::InvalidInput), 0),
        (6, Err(Error::AlgorithmRestricted), 0),
        (10, Err(Error::NullPointer), 0),
        (11, Err(Error::BufferTooSmall), 0),
        (12, Err(Error::OutputTooLong), 0),
        (32, Err(Error::Busy), 0),
        (255, Err(Error::Internal), 0),
    ] {
        set(code);
        for (name, result, out) in hash_one_shots(m, &[7; 14], 40) {
            assert_eq!(result, expected, "{name}, code {code}");
            assert!(
                out.iter().all(|b| *b == byte),
                "{name}, code {code}: {out:?}"
            );
        }
        for (name, result) in hash_constructors(m, &[7; 14]) {
            assert_eq!(result, expected, "{name}, code {code}");
        }

        set(0);
        let mut hash = m.hash(HashKind::Sha384).unwrap();
        let mut hmac = m.hmac(HmacKind::Sha384, &[7; 14]).unwrap();
        let mut shake = m.shake(ShakeKind::Shake256).unwrap();
        set(code);
        assert_eq!(hash.update(b"abc"), expected, "code {code}");
        assert_eq!(hmac.update(b"abc"), expected, "code {code}");
        assert_eq!(shake.update(b"abc"), expected, "code {code}");
        let mut outs = [[0xAA; 80]; 3];
        let [of_hash, of_hmac, of_shake] = &mut outs;
        assert_eq!(hash.finalize(of_hash), expected, "code {code}");
        assert_eq!(hmac.finalize(of_hmac), expected, "code {code}");
        assert_eq!(shake.squeeze(of_shake), expected, "code {code}");
        assert_eq!(outs, [[byte; 80]; 3], "code {code}");
    }
}
