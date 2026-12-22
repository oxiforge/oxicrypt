//! The NIST long-message examples of SHA-1 and SHA-256: one million bytes of
//! `a`.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::ensure_initialized;
use oxicrypt_module::require_self_test_started_token;
use oxicrypt_sha::Sha256;
use oxicrypt_sha::sha1::Sha1;

const PART: [u8; 1000] = [b'a'; 1000];

#[test]
fn sha1_one_million_a() {
    ensure_initialized();
    let started = require_self_test_started_token().unwrap();
    let mut h = Sha1::new_internal().unwrap();
    for _ in 0..1000 {
        h.update(&PART);
    }
    let mut digest = [0; 20];
    h.finalize_into_with(&started, &mut digest).unwrap();
    assert_eq!(
        digest,
        [
            0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda, 0xa4, 0xf6, 0x1e, 0xeb, 0x2b, 0xdb, 0xad,
            0x27, 0x31, 0x65, 0x34, 0x01, 0x6f,
        ]
    );
}

#[test]
fn sha256_one_million_a() {
    ensure_initialized();
    let mut h = Sha256::new().unwrap();
    for _ in 0..1000 {
        h.update(&PART);
    }
    let mut digest = [0; 32];
    h.finalize_into(&mut digest).unwrap();
    assert_eq!(
        digest,
        [
            0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7,
            0x3e, 0x67, 0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc,
            0xc7, 0x11, 0x2c, 0xd0,
        ]
    );
}
