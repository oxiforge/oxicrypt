//! A request over an output bound is refused before the crate allocates for
//! it. This binary's allocator records the largest block requested and the
//! number of blocks each thread requests. The TLS services and the
//! key-derivation methods CNSA 2.0 does not admit run in a child process of
//! this binary initialised with `Profile::Unrestricted`.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};

use oxicrypt::{
    Error, HKDF_SHA256_MAX_OKM_LEN, HKDF_SHA384_MAX_OKM_LEN, HKDF_SHA512_MAX_OKM_LEN,
    HkdfSha256Prk, HkdfSha384Prk, KDF_MAX_OUT_LEN, Okm, Profile, TLS12_KEY_BLOCK_MAX_LEN,
    TLS13_SHA256_MAX_OKM_LEN, TLS13_SHA384_MAX_OKM_LEN, Tls12MasterSecret,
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
