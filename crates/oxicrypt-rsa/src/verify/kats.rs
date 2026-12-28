//! The power-up self-tests of verification.

use std::vec::Vec;

use oxicrypt_module::{Error, KatEntry, SelfTestFailure};

use super::known_answers::{KNOWN_2048, KNOWN_3072, KNOWN_4096, KnownAnswer, accepts_only};
use super::tests::{Answer, INVALID, MISMATCH};
use super::{SignatureError, Size};
use crate::test_support::start_module;
use crate::{KATS, seam};

/// `KATS` has one entry for each size. Each passes after two verifications,
/// fails once when its own stored signature is changed, and is left alone by a
/// fault of another size.
#[test]
fn verification_entries_cover_each_size() {
    start_module();
    let sizes = [("RSA-2048 ", 256), ("RSA-3072 ", 384), ("RSA-4096 ", 512)];
    let entries = sizes.map(|(size, bytes)| {
        let named: Vec<_> = KATS
            .iter()
            .filter(|entry| entry.name.starts_with(size) && entry.name.contains("verify KAT"))
            .collect();
        assert_eq!(named.len(), 1, "{size}");
        (named[0], bytes)
    });
    let passes = |entry: &KatEntry| {
        seam::take_verifications();
        assert_eq!((entry.run)(), Ok(()), "{}", entry.name);
        // The stored signature and the changed one.
        assert_eq!(seam::take_verifications(), 2, "{}", entry.name);
    };
    for (entry, _) in entries {
        passes(entry);
    }
    // Not under Miri, for the cost of each verification.
    if cfg!(miri) {
        return;
    }
    for (_, faulted) in entries {
        for (entry, bytes) in entries {
            seam::fail_self_test(faulted);
            if bytes == faulted {
                assert_eq!((entry.run)(), Err(SelfTestFailure), "{}", entry.name);
            }
            passes(entry);
        }
        seam::fail_self_test(0);
    }
}

/// The stored signature of each size verifies, and with any one bit of its
/// last byte changed it is a mismatch.
#[test]
fn each_stored_signature_verifies() {
    fn check<const K: usize>(known: &KnownAnswer<K>, size: Size) {
        assert_eq!(
            core::mem::discriminant(&known.modulus.size),
            core::mem::discriminant(&size)
        );
        assert_eq!(known.verify(&known.signature), Ok(()), "{K}");
        // One bit under Miri, for the cost of each verification.
        for bit in 0..if cfg!(miri) { 1 } else { 8 } {
            let mut altered = known.signature;
            altered[K - 1] ^= 1 << bit;
            assert_eq!(known.verify(&altered), MISMATCH, "{K}: bit {bit}");
        }
    }
    start_module();
    check(&KNOWN_2048, Size::Bits2048);
    check(&KNOWN_3072, Size::Bits3072);
    check(&KNOWN_4096, Size::Bits4096);
}

/// A self-test passes only if the signature verifies and the changed one, a
/// single bit away, is a mismatch. An error is no mismatch.
#[test]
fn a_self_test_needs_both_answers() {
    let signature = [0x5a; 256];
    let not_operational: Answer = Err(SignatureError::Module(Error::NotOperational {
        current: oxicrypt_module::State::Error,
    }));
    for of_stored in [Ok(()), MISMATCH, INVALID, not_operational] {
        for of_altered in [Ok(()), MISMATCH, INVALID, not_operational] {
            let got = accepts_only(&signature, |given| {
                let bits: u32 = given
                    .iter()
                    .zip(&signature)
                    .map(|(a, b)| (a ^ b).count_ones())
                    .sum();
                assert!(bits <= 1);
                if bits == 0 { of_stored } else { of_altered }
            });
            let passes = of_stored == Ok(()) && of_altered == MISMATCH;
            assert_eq!(got.is_ok(), passes, "{of_stored:?}, {of_altered:?}");
        }
    }
}
