//! Tests of the implementation list, of the self-test of each entry and of
//! the dispatch sites on a failed module.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{
    BLOCK_VECTOR, BlockVector, GCM_VECTOR, GcmVector, block_aes_ni, block_portable,
    multiplication_pclmul, multiplication_portable,
};
use crate::block::{KeySchedule, KeySize};
use crate::kat::ALGORITHM_SELF_TESTS;
use crate::observe::setting::expansions;
use crate::seam::{Run, runs};
use crate::test_support::{isolated, start_module, start_under};
use crate::{IMPLEMENTATIONS, KATS, accel};
use oxicrypt_aes_accel::{aes_ni, pclmul};
use oxicrypt_module::{
    Acceleration, Error, Implementation, ImplementationStatus, KatEntry, SelfTestFailure, State,
    enter_error_state, implementation_status,
};
use std::vec::Vec;

type SelfTest = Result<(), SelfTestFailure>;

/// What the tests need of an entry of [`IMPLEMENTATIONS`] beside the entry.
struct Row {
    probe: fn() -> bool,
    /// The self-test over vectors with byte `at` of their expected values
    /// changed.
    changed: fn(usize) -> SelfTest,
    /// The bytes of the expected values.
    bytes: usize,
    /// The counts its self-test moves, each with by how much.
    runs: &'static [(Run, u64)],
}

/// The expected values of [`BLOCK_VECTOR`], and those of [`GCM_VECTOR`].
const BLOCK_BYTES: usize = 16 + 16;
const GCM_BYTES: usize = 64 + 16 + 64;

/// [`GCM_VECTOR`] with byte `at` of the ciphertext, the tag and the
/// plaintext to recover changed, in this order.
fn changed_gcm(at: usize) -> GcmVector {
    let mut vector = GCM_VECTOR;
    match at {
        0..64 => vector.ciphertext[at] ^= 0x01,
        64..80 => vector.tag[at - 64] ^= 0x01,
        _ => vector.recovered[at - 80] ^= 0x01,
    }
    vector
}

/// The self-test of a block implementation with byte `at` changed of the
/// one-block ciphertext, the block to recover and then the GCM vector.
fn changed_block(at: usize, run: fn(&BlockVector, &GcmVector) -> SelfTest) -> SelfTest {
    let mut vector = BLOCK_VECTOR;
    match at {
        0..16 => vector.ciphertext[at] ^= 0x01,
        16..32 => vector.recovered[at - 16] ^= 0x01,
        _ => return run(&vector, &changed_gcm(at - BLOCK_BYTES)),
    }
    run(&vector, &GCM_VECTOR)
}

/// The block encryptions of one GCM encryption and one decryption of the
/// vector: the hash subkey, a block of keystream for each block of text and
/// the mask of the tag.
const GCM_BLOCKS: u64 = 2 * (1 + 4 + 1);

/// The multiplications of the two: one for each block of ciphertext and one
/// for the lengths.
const GCM_PRODUCTS: u64 = 2 * (4 + 1);

/// The rows of [`IMPLEMENTATIONS`], in its order.
const ROWS: &[Row] = &[
    Row {
        probe: aes_ni::available,
        changed: |at| changed_block(at, block_aes_ni),
        bytes: BLOCK_BYTES + GCM_BYTES,
        runs: &[
            (Run::AcceleratedEncryption, 1 + GCM_BLOCKS),
            (Run::AcceleratedDecryption, 1),
            (Run::PortableMultiplication, GCM_PRODUCTS),
        ],
    },
    Row {
        probe: || true,
        changed: |at| changed_block(at, block_portable),
        bytes: BLOCK_BYTES + GCM_BYTES,
        runs: &[
            (Run::PortableEncryption, 1 + GCM_BLOCKS),
            (Run::PortableDecryption, 1),
            (Run::PortableMultiplication, GCM_PRODUCTS),
        ],
    },
    Row {
        probe: pclmul::available,
        changed: |at| multiplication_pclmul(&changed_gcm(at)),
        bytes: GCM_BYTES,
        runs: &[
            (Run::AcceleratedMultiplication, GCM_PRODUCTS),
            (Run::PortableEncryption, GCM_BLOCKS),
        ],
    },
    Row {
        probe: || true,
        changed: |at| multiplication_portable(&changed_gcm(at)),
        bytes: GCM_BYTES,
        runs: &[
            (Run::PortableMultiplication, GCM_PRODUCTS),
            (Run::PortableEncryption, GCM_BLOCKS),
        ],
    },
];

/// The entries of the list whose implementation this processor can run,
/// each with its row and its self-test. Miri can run neither a probe nor an
/// accelerated implementation.
fn runnable() -> Vec<(&'static Implementation, &'static Row, &'static KatEntry)> {
    assert_eq!(ROWS.len(), IMPLEMENTATIONS.len());
    let found: Vec<_> = IMPLEMENTATIONS
        .iter()
        .zip(ROWS)
        .filter(|(entry, row)| {
            !entry.accelerated
                || (!cfg!(miri) && accel::runs(entry.name.to_str().unwrap(), row.probe))
        })
        .map(|(entry, row)| {
            let named = |kat: &&KatEntry| kat.name == entry.self_test;
            (entry, row, KATS.iter().find(named).unwrap())
        })
        .collect();
    assert!(!found.is_empty());
    found
}

/// The operations and implementations of this family, in their order.
#[test]
fn family_implementation_table() {
    let listed: Vec<(&str, &str, bool)> = IMPLEMENTATIONS
        .iter()
        .map(|entry| {
            (
                entry.algorithm.to_str().unwrap(),
                entry.name.to_str().unwrap(),
                entry.accelerated,
            )
        })
        .collect();
    assert_eq!(
        listed,
        [
            ("AES block encryption and decryption", "aes-ni", true),
            ("AES block encryption and decryption", "portable", false),
            ("GHASH multiplication", "pclmul", true),
            ("GHASH multiplication", "portable", false),
        ]
    );
}

#[test]
fn implementation_list_is_ordered() {
    let mut operations = 0;
    for entries in IMPLEMENTATIONS.chunk_by(|a, b| a.algorithm == b.algorithm) {
        let (last, others) = entries.split_last().unwrap();
        assert!(last.name == c"portable" && !last.accelerated);
        for entry in others {
            assert!(entry.name != c"portable" && entry.accelerated);
        }
        // No entry of the operation stands apart from the others.
        let all = IMPLEMENTATIONS
            .iter()
            .filter(|entry| entry.algorithm == last.algorithm);
        assert_eq!(all.count(), entries.len());
        operations += 1;
    }
    assert!(operations > 0);
}

#[test]
fn kats_hold_one_entry_per_implementation() {
    assert_eq!(KATS.len(), ALGORITHM_SELF_TESTS + IMPLEMENTATIONS.len());
}

/// The self-tests of the implementations are the last of the list, in the
/// order of the implementations.
#[test]
fn implementation_entries_are_registered_plainly() {
    let entries = &KATS[ALGORITHM_SELF_TESTS..];
    assert_eq!(entries.len(), IMPLEMENTATIONS.len());
    for (kat, entry) in entries.iter().zip(IMPLEMENTATIONS) {
        assert_eq!(kat.name, entry.self_test);
        let ending = std::format!("({})", entry.name.to_str().unwrap());
        assert!(kat.name.ends_with(&ending), "{}", kat.name);
    }
}

#[test]
fn implementation_self_tests_fail_on_a_changed_vector() {
    start_module();
    for (entry, row, kat) in runnable() {
        assert_eq!((kat.run)(), Ok(()), "{}", kat.name);
        assert!((entry.tested)(), "{}", kat.name);
        // Under Miri the first and the last byte.
        let step = if cfg!(miri) { row.bytes - 1 } else { 1 };
        for at in (0..row.bytes).step_by(step) {
            assert_eq!(
                (row.changed)(at),
                Err(SelfTestFailure),
                "{} byte {at}",
                kat.name
            );
        }
    }
}

/// A failed self-test leaves its implementation untested.
#[test]
fn a_failed_self_test_leaves_its_implementation_untested() {
    isolated(
        "implementations::tests::a_failed_self_test_leaves_its_implementation_untested",
        &["off"],
        |_| {
            start_under(Acceleration::Off);
            for (entry, row, kat) in runnable() {
                assert_eq!((row.changed)(0), Err(SelfTestFailure), "{}", kat.name);
                assert!(!(entry.tested)(), "{}", kat.name);
            }
        },
    );
}

const ALL_RUNS: [Run; 6] = [
    Run::PortableEncryption,
    Run::PortableDecryption,
    Run::AcceleratedEncryption,
    Run::AcceleratedDecryption,
    Run::PortableMultiplication,
    Run::AcceleratedMultiplication,
];

/// Each self-test moves the counts of the implementation it tests, those of
/// the portable part of its GCM vector and no other. An accelerated entry that
/// ran a dispatch site shows with the setting off, a portable one with it on.
#[test]
fn implementation_self_tests_run_their_implementation() {
    isolated(
        "implementations::tests::implementation_self_tests_run_their_implementation",
        &["off", "on"],
        |setting| {
            start_under(match setting {
                "on" => Acceleration::On,
                _ => Acceleration::Off,
            });
            for (_, row, kat) in runnable() {
                let before = ALL_RUNS.map(runs);
                assert_eq!((kat.run)(), Ok(()));
                for (run, before) in ALL_RUNS.into_iter().zip(before) {
                    let due = row.runs.iter().find(|(moved, _)| *moved == run);
                    let due = due.map_or(0, |(_, times)| *times);
                    assert_eq!(runs(run) - before, due, "{} {run:?}", kat.name);
                }
            }
        },
    );
}

/// Outside the self-tests and normal operation each entry of the list fails,
/// expands no key, runs no implementation and leaves its own untested. The
/// module starts here without these entries, so any status but `NotTested` is
/// a refused entry's doing.
#[test]
fn implementation_self_tests_refuse_outside_the_started_states() {
    let refuse = |state: State| {
        let refused = Err(Error::NotOperational { current: state });
        assert_eq!(KATS.len(), ALGORITHM_SELF_TESTS + IMPLEMENTATIONS.len());
        for (kat, entry) in KATS[ALGORITHM_SELF_TESTS..].iter().zip(IMPLEMENTATIONS) {
            let expanded = expansions();
            let ran = ALL_RUNS.map(runs);
            assert_eq!((kat.run)(), Err(SelfTestFailure), "{}", kat.name);
            assert_eq!(expansions(), expanded, "{} expanded a key", kat.name);
            assert_eq!(ALL_RUNS.map(runs), ran, "{}", kat.name);
            assert!(!(entry.tested)(), "{}", kat.name);
            assert_eq!(implementation_status(IMPLEMENTATIONS, entry), refused);
        }
    };
    let start_untested = || {
        start_under(Acceleration::Off);
        for entry in IMPLEMENTATIONS {
            assert_eq!(
                implementation_status(IMPLEMENTATIONS, entry),
                Ok(ImplementationStatus::NotTested),
                "{}",
                entry.self_test
            );
        }
    };
    isolated(
        "implementations::tests::implementation_self_tests_refuse_outside_the_started_states",
        &["power-off", "error"],
        |case| {
            // An expansion on this thread moves the count.
            let expanded = expansions();
            let mut schedule = KeySchedule::new();
            assert_eq!(
                schedule.set(&[0x42; 32], KeySize::Aes256, || Ok(())),
                Ok(())
            );
            assert_eq!(expansions(), expanded + 1);
            if case == "power-off" {
                refuse(State::PowerOff);
                start_untested();
            } else {
                start_untested();
                enter_error_state("test");
                refuse(State::Error);
            }
        },
    );
}

/// The plaintexts to recover are those encrypted.
#[test]
fn vectors_recover_their_plaintext() {
    assert_eq!(BLOCK_VECTOR.recovered, BLOCK_VECTOR.plaintext);
    assert_eq!(GCM_VECTOR.recovered, GCM_VECTOR.plaintext);
}

/// The two GCM cores of a self-test wipe the working values that they wipe
/// for a service: each buffer named here once per call.
#[cfg(feature = "fault-injection")]
#[test]
fn gcm_working_values_of_a_self_test_are_wiped() {
    use crate::wipe::{WipedBuffer, seam::wipes};

    isolated(
        "implementations::tests::gcm_working_values_of_a_self_test_are_wiped",
        &["entries"],
        |_| {
            start_module();
            let once_per_call = [
                WipedBuffer::GcmHashKey,
                WipedBuffer::GcmPreCounterBlock,
                WipedBuffer::GcmCounter,
                WipedBuffer::GcmKeystream,
                WipedBuffer::GcmGhashState,
                WipedBuffer::GcmTagMask,
                WipedBuffer::GcmTag,
            ];
            for (_, row, kat) in runnable() {
                let before = once_per_call.map(wipes);
                let operands = wipes(WipedBuffer::GcmGhashOperand);
                let schedules = wipes(WipedBuffer::RoundKeys);
                assert_eq!((kat.run)(), Ok(()));
                for (buffer, before) in once_per_call.into_iter().zip(before) {
                    assert_eq!(wipes(buffer) - before, 2, "{} {buffer:?}", kat.name);
                }
                // A portable product wipes its two operands, an accelerated
                // one the block it is written to.
                let due = |(run, times): &(Run, u64)| match run {
                    Run::PortableMultiplication => 2 * times,
                    Run::AcceleratedMultiplication => *times,
                    _ => 0,
                };
                assert_eq!(
                    wipes(WipedBuffer::GcmGhashOperand) - operands,
                    row.runs.iter().map(due).sum::<u64>(),
                    "{}",
                    kat.name
                );
                assert!(wipes(WipedBuffer::RoundKeys) > schedules);
            }
        },
    );
}

/// The dispatch site makes a block for an accelerated product, and wipes it,
/// with the setting on alone. The portable multiplication and its wipes come
/// with the setting off, and after the block when the accelerated
/// implementation is not tested, as in the last case, which runs no self-test.
#[cfg(feature = "fault-injection")]
#[test]
fn gf_mul_wipes_a_block_of_its_own_with_the_setting_on_alone() {
    use crate::modes::{gf_mul, gf_mul_portable};
    use crate::wipe::{WipedBuffer, seam::wipes};

    isolated(
        "implementations::tests::gf_mul_wipes_a_block_of_its_own_with_the_setting_on_alone",
        &["off", "on", "on-untested"],
        |setting| {
            match setting {
                "off" => start_under(Acceleration::Off),
                "on" => start_under(Acceleration::On),
                _ => {
                    crate::start::start(Acceleration::On, &[]);
                    assert!(!pclmul::tested());
                }
            }
            let wiped = |multiply: fn(&mut [u8; 16], &[u8; 16])| {
                let before = wipes(WipedBuffer::GcmGhashOperand);
                multiply(&mut [0x5a; 16], &[0x33; 16]);
                wipes(WipedBuffer::GcmGhashOperand) - before
            };
            let portable = wiped(gf_mul_portable);
            assert!(portable > 0);
            let due = match setting {
                "off" => portable,
                _ if pclmul::tested() => 1,
                _ => portable + 1,
            };
            assert_eq!(wiped(gf_mul), due, "{setting}");
            if setting == "on" && accel::runs("pclmul", pclmul::available) {
                assert!(pclmul::tested());
            }
        },
    );
}

/// The two block sites refuse a call on a failed module, with the block as
/// it was. The multiplication makes no state check: it takes no key, and the
/// cores that call it check the state at every block.
#[cfg(feature = "fault-injection")]
#[test]
fn dispatch_sites_keep_their_state_checks() {
    use crate::modes::{gf_mul, gf_mul_portable};
    use crate::test_support::FAILED;
    use oxicrypt_module::{enter_error_state, require_self_test_started_token};

    isolated(
        "implementations::tests::dispatch_sites_keep_their_state_checks",
        &["off", "on"],
        |setting| {
            start_under(match setting {
                "on" => Acceleration::On,
                _ => Acceleration::Off,
            });
            let mut key = crate::EcbKey::new();
            key.set_key(&[0x42; 32]).unwrap();
            let started = require_self_test_started_token().unwrap();
            enter_error_state("test of the dispatch sites");

            let mut block = [0x5a; 16];
            let schedule = &key.schedule;
            assert_eq!(
                schedule.encrypt_block_with(&started, &mut block),
                Err(FAILED)
            );
            assert_eq!(
                schedule.decrypt_block_with(&started, &mut block),
                Err(FAILED)
            );
            assert_eq!(block, [0x5a; 16]);

            let mut portable = block;
            gf_mul_portable(&mut portable, &[0x33; 16]);
            gf_mul(&mut block, &[0x33; 16]);
            assert_eq!(block, portable);
            assert_ne!(block, [0x5a; 16]);
        },
    );
}
