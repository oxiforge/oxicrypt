//! Encoded messages a verification accepts or refuses, most of them signed
//! with the 2048-bit key of the power-up self-test. Of the verification's
//! code, the encoders here share only the hash functions.

#![allow(clippy::unwrap_used)]

use std::format;
use std::vec::Vec;

use oxicrypt_module::require_self_test_started_token;
use oxicrypt_sha::{sha256::sha256, sha384::sha384, sha512::sha512};

use super::tests::{Answer, HASHES, MISMATCH, SCHEMES, call};
use super::{Digest, RsaHash, Scheme, encoding_matches};
use crate::bigint2048::U2048;
use crate::mont2048::MontCtx2048;
use crate::test_support::start_module;

/// The length of that key's modulus.
const K: usize = 256;

/// The signature whose public operation gives `encoded`, which is below `n`.
pub(super) fn sign_encoded(encoded: &[u8]) -> [u8; K] {
    let encoded: &[u8; K] = encoded.try_into().unwrap();
    assert!(encoded < &crate::KAT_N_BYTES);
    let n = MontCtx2048::new(U2048::from_be_bytes(&crate::KAT_N_BYTES)).unwrap();
    let d = U2048::from_be_bytes(&crate::KAT_D_BYTES);
    n.pow_secret(&U2048::from_be_bytes(encoded), &d)
        .to_be_bytes()
}

/// The answer for `message` and a signature of `encoded`.
///
/// Under Miri the encoded message is read directly, for the cost of a
/// private-key operation under interpretation.
fn answer(scheme: Scheme, hash: RsaHash, message: &[u8], encoded: &[u8]) -> Answer {
    if cfg!(miri) {
        let started = require_self_test_started_token().unwrap();
        let message_hash = Digest::new(&hashed(hash, message));
        let encoded: &[u8; K] = encoded.try_into().unwrap();
        let matches = encoding_matches(scheme, hash, &started, &message_hash, encoded);
        return if matches.unwrap() { Ok(()) } else { MISMATCH };
    }
    let signature = sign_encoded(encoded);
    call(
        scheme,
        hash,
        &crate::KAT_N_BYTES,
        crate::KAT_E,
        message,
        &signature,
    )
}

fn hashed(hash: RsaHash, data: &[u8]) -> Vec<u8> {
    match hash {
        RsaHash::Sha256 => sha256(data).unwrap().to_vec(),
        RsaHash::Sha384 => sha384(data).unwrap().to_vec(),
        RsaHash::Sha512 => sha512(data).unwrap().to_vec(),
    }
}

/// A DER element of fewer than 128 bytes.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = u8::try_from(content.len()).unwrap();
    assert!(len < 128);
    [&[tag, len], content].concat()
}

/// The `DigestInfo` of `message`, with `parameters` after the object
/// identifier of the hash.
fn digest_info(hash: RsaHash, parameters: &[u8], message: &[u8]) -> Vec<u8> {
    // 2.16.840.1.101.3.4.2, then the hash.
    let last = match hash {
        RsaHash::Sha256 => 1,
        RsaHash::Sha384 => 2,
        RsaHash::Sha512 => 3,
    };
    let id = der(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last]);
    let algorithm = der(0x30, &[&id, parameters].concat());
    let value = der(4, &hashed(hash, message));
    der(0x30, &[algorithm, value].concat())
}

const NULL: &[u8] = &[5, 0];

/// 0, 1, as many bytes `ff` as fill `k`, then `tail`.
fn padded(k: usize, tail: &[u8]) -> Vec<u8> {
    let padding = [0xff].repeat(k - 2 - tail.len());
    [&[0, 1], &padding[..], tail].concat()
}

fn pkcs1_encoding(k: usize, hash: RsaHash, message: &[u8]) -> Vec<u8> {
    let tail = [&[0], &digest_info(hash, NULL, message)[..]].concat();
    padded(k, &tail)
}

fn mgf1(hash: RsaHash, seed: &[u8], len: usize) -> Vec<u8> {
    let blocks = (0u32..).map(|counter| hashed(hash, &[seed, &counter.to_be_bytes()].concat()));
    blocks.flatten().take(len).collect()
}

/// EMSA-PSS of `message` in one bit less than `k` bytes, with a salt of any
/// length and MGF1 over any hash.
pub(super) fn pss_encoding(
    k: usize,
    hash: RsaHash,
    mgf: RsaHash,
    salt: &[u8],
    message: &[u8],
) -> Vec<u8> {
    let h = hashed(hash, &[&[0; 8], &hashed(hash, message)[..], salt].concat());
    pss_encoding_of(k, mgf, salt, h)
}

/// EMSA-PSS as [`pss_encoding`], with `h` in the place of the hash value.
fn pss_encoding_of(k: usize, mgf: RsaHash, salt: &[u8], h: Vec<u8>) -> Vec<u8> {
    let zeros = [0].repeat(k - h.len() - salt.len() - 2);
    let mut db = [&zeros, &[1][..], salt].concat();
    let mask = mgf1(mgf, &h, db.len());
    db.iter_mut().zip(mask).for_each(|(byte, m)| *byte ^= m);
    *db.first_mut().unwrap() &= 0x7f;
    [db, h, [0xbc].to_vec()].concat()
}

fn len(hash: RsaHash) -> usize {
    hashed(hash, b"").len()
}

fn salt(len: usize) -> Vec<u8> {
    (1..=u8::try_from(len).unwrap()).collect()
}

/// The encoding of `k` bytes that verification accepts.
fn encoding(k: usize, scheme: Scheme, hash: RsaHash, message: &[u8]) -> Vec<u8> {
    match scheme {
        Scheme::Pkcs1V15 => pkcs1_encoding(k, hash, message),
        Scheme::Pss => pss_encoding(k, hash, hash, &salt(len(hash)), message),
    }
}

/// Messages up to more than 2^24 bytes, each but the empty one beside one
/// that differs in its last byte and one that is a byte shorter. Under Miri,
/// where the hash is slow, up to 257 bytes, each beside one that is a byte
/// longer.
#[test]
fn whole_messages_are_hashed() {
    start_module();
    if cfg!(miri) {
        for scheme in SCHEMES {
            for hash in HASHES {
                for length in [0, 1, 257] {
                    let message = [0x5a].repeat(length);
                    let encoded = encoding(K, scheme, hash, &message);
                    assert_eq!(answer(scheme, hash, &message, &encoded), Ok(()));
                    let longer = [0x5a].repeat(length + 1);
                    assert_eq!(answer(scheme, hash, &longer, &encoded), MISMATCH);
                }
            }
        }
        return;
    }
    for scheme in SCHEMES {
        for hash in HASHES {
            for length in [0, 1, 257, 65_537, 16_777_217] {
                let mut message = [0x5a].repeat(length);
                let signature = sign_encoded(&encoding(K, scheme, hash, &message));
                let verify = |message: &[u8]| {
                    let (n, e) = (&crate::KAT_N_BYTES, crate::KAT_E);
                    call(scheme, hash, n, e, message, &signature)
                };
                let name = format!("{scheme:?} {hash:?}, {length} bytes");
                assert_eq!(verify(&message), Ok(()), "{name}");
                if let Some(last) = message.last_mut() {
                    *last ^= 1;
                    assert_eq!(verify(&message), MISMATCH, "{name}, the last changed");
                    message.pop();
                    assert_eq!(verify(&message), MISMATCH, "{name}, one less");
                }
            }
        }
    }
}

/// Each byte of the encoded message is compared or decoded, at every size:
/// with its lowest or highest bit changed it is no encoding of the message.
/// The PSS hash value is also changed before the mask is made from it, so that
/// its comparison alone can refuse it. The test reads the encoded message
/// directly, since there is a key to sign one with at 2048 bits only. Under
/// Miri every 64th byte, and every 16th of the hash value, for the cost of
/// each.
#[test]
fn every_byte_of_the_encoding_counts() {
    start_module();
    walk::<256>();
    walk::<384>();
    walk::<512>();
}

fn walk<const SIZE: usize>() {
    let started = require_self_test_started_token().unwrap();
    for scheme in SCHEMES {
        for hash in HASHES {
            let message_hash = Digest::new(&hashed(hash, b"message"));
            let encoded: [u8; SIZE] = encoding(SIZE, scheme, hash, b"message").try_into().unwrap();
            let matches = |encoded: [u8; SIZE]| {
                encoding_matches(scheme, hash, &started, &message_hash, &encoded).unwrap()
            };
            assert!(matches(encoded), "{scheme:?} {hash:?} {SIZE}");
            for at in (0..SIZE).step_by(if cfg!(miri) { 64 } else { 1 }) {
                for bit in [1, 0x80] {
                    let mut changed = encoded;
                    *changed.get_mut(at).unwrap() ^= bit;
                    assert!(
                        !matches(changed),
                        "{scheme:?} {hash:?} {SIZE}: byte {at}, {bit:#x}"
                    );
                }
            }
            if matches!(scheme, Scheme::Pss) {
                let h_len = len(hash);
                let h_at = SIZE - 1 - h_len;
                for at in (0..h_len).step_by(if cfg!(miri) { 16 } else { 1 }) {
                    let mut h = encoded.get(h_at..SIZE - 1).unwrap().to_vec();
                    *h.get_mut(at).unwrap() ^= 1;
                    let changed = pss_encoding_of(SIZE, hash, &salt(h_len), h);
                    assert!(
                        !matches(changed.try_into().unwrap()),
                        "{hash:?} {SIZE}: byte {at} of the hash value"
                    );
                }
            }
        }
    }
}

#[test]
fn pkcs1_absent_parameters_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        // With NULL the same encoder makes a signature that verifies.
        for (parameters, expected) in [
            (NULL, Ok(())),
            (&[][..], MISMATCH),
            (&[5, 1, 0][..], MISMATCH),
        ] {
            let info = digest_info(hash, parameters, b"message");
            let encoded = padded(K, &[&[0], &info[..]].concat());
            let got = answer(Scheme::Pkcs1V15, hash, b"message", &encoded);
            assert_eq!(got, expected, "{hash:?}: {parameters:?}");
        }
    }
}

/// The padding is shortened to make room for the bytes after the hash, down
/// to the eight bytes RFC 8017 asks for.
#[test]
fn pkcs1_trailing_bytes_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        let info = digest_info(hash, NULL, b"message");
        let most = K - 3 - 8 - info.len();
        for (trailing, expected) in [(0, Ok(())), (1, MISMATCH), (most, MISMATCH)] {
            let tail = [&[0], &info[..], &[0x5a].repeat(trailing)].concat();
            let encoded = padded(K, &tail);
            let got = answer(Scheme::Pkcs1V15, hash, b"message", &encoded);
            assert_eq!(got, expected, "{hash:?}: {trailing} bytes");
        }
    }
}

/// Fewer bytes `ff` than fill the encoded message, with zeros before the
/// block or between the padding and the `DigestInfo`.
#[test]
fn pkcs1_short_padding_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        let info = digest_info(hash, NULL, b"message");
        let all = K - 3 - info.len();
        for kept in [all, all - 1, 8, 0] {
            let (padding, zeros) = ([0xff].repeat(kept), [0].repeat(all - kept));
            let before = [&zeros, &[0, 1][..], &padding, &[0], &info].concat();
            let after = [&[0, 1], &padding[..], &[0], &zeros, &info].concat();
            let expected = if kept == all { Ok(()) } else { MISMATCH };
            for encoded in [before, after] {
                let got = answer(Scheme::Pkcs1V15, hash, b"message", &encoded);
                assert_eq!(got, expected, "{hash:?}: {kept} bytes of padding");
            }
        }
    }
}

#[test]
fn pss_salt_of_another_length_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        let h_len = len(hash);
        for (length, expected) in [
            (h_len, Ok(())),
            (0, MISMATCH),
            (h_len - 1, MISMATCH),
            (h_len + 1, MISMATCH),
        ] {
            let encoded = pss_encoding(K, hash, hash, &salt(length), b"message");
            let got = answer(Scheme::Pss, hash, b"message", &encoded);
            assert_eq!(got, expected, "{hash:?}: a salt of {length} bytes");
        }
    }
}

/// The same at every size, up to the longest salt that fits. The test reads
/// the encoded message directly, as [`every_byte_of_the_encoding_counts`].
#[test]
fn pss_salt_length_is_fixed_at_every_size() {
    start_module();
    salt_lengths::<256>();
    salt_lengths::<384>();
    salt_lengths::<512>();
}

fn salt_lengths<const SIZE: usize>() {
    let started = require_self_test_started_token().unwrap();
    for hash in HASHES {
        let message_hash = Digest::new(&hashed(hash, b"message"));
        let h_len = len(hash);
        for length in [h_len, 0, h_len - 1, h_len + 1, SIZE - h_len - 2] {
            let encoded = pss_encoding(SIZE, hash, hash, &[7].repeat(length), b"message");
            let encoded: [u8; SIZE] = encoded.try_into().unwrap();
            let got = encoding_matches(Scheme::Pss, hash, &started, &message_hash, &encoded);
            assert_eq!(got, Ok(length == h_len), "{hash:?} {SIZE}: {length} bytes");
        }
    }
}

/// Every bit of the zeros before the salt and of the byte 1 after them is
/// checked, at 2048 bits. Under Miri those of every 32nd byte, for the cost of
/// each.
#[test]
fn every_bit_of_the_pss_padding_counts() {
    start_module();
    let started = require_self_test_started_token().unwrap();
    for hash in HASHES {
        let message_hash = Digest::new(&hashed(hash, b"message"));
        let encoded: [u8; K] = encoding(K, Scheme::Pss, hash, b"message")
            .try_into()
            .unwrap();
        let matches = |encoded: &[u8; K]| {
            encoding_matches(Scheme::Pss, hash, &started, &message_hash, encoded).unwrap()
        };
        assert!(matches(&encoded), "{hash:?}");
        // The salt, the hash value and the last byte follow the byte 1.
        let one_at = K - 2 - 2 * len(hash);
        for at in (0..=one_at).step_by(if cfg!(miri) { 32 } else { 1 }) {
            for bit in 0..8 {
                let mut changed = encoded;
                *changed.get_mut(at).unwrap() ^= 1 << bit;
                assert!(!matches(&changed), "{hash:?}: byte {at}, bit {bit}");
            }
        }
    }
}

#[test]
fn pss_mgf_of_another_hash_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        for mgf in HASHES {
            let encoded = pss_encoding(K, hash, mgf, &salt(len(hash)), b"message");
            let got = answer(Scheme::Pss, hash, b"message", &encoded);
            let expected = if mgf == hash { Ok(()) } else { MISMATCH };
            assert_eq!(got, expected, "{hash:?} with MGF1 over {mgf:?}");
        }
    }
}

/// The encoded message has 2047 bits; the one above them must be clear,
/// although the data block is read without it.
#[test]
fn pss_bit_above_the_encoding_is_a_mismatch() {
    start_module();
    for hash in HASHES {
        // A small first byte keeps the changed encoding below `n`.
        let mut encoded = (0u8..=255)
            .map(|i| pss_encoding(K, hash, hash, &[i].repeat(len(hash)), b"message"))
            .find(|encoded| encoded.first() < Some(&0x10))
            .unwrap();
        assert_eq!(answer(Scheme::Pss, hash, b"message", &encoded), Ok(()));
        *encoded.first_mut().unwrap() |= 0x80;
        assert_eq!(
            answer(Scheme::Pss, hash, b"message", &encoded),
            MISMATCH,
            "{hash:?}"
        );
    }
}
