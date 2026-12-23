//! Tests of the implementation list and of the self-test of each entry.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::{
    COMPRESSION_VECTOR, CompressionVector, MSG_LEN, OUT_LEN, PERMUTATION_VECTOR, PermutationVector,
    SHAKE128_RATE, compression_portable, compression_sha_ni, outcome, permutation_avx2,
    permutation_portable,
};
use crate::common::{accel, ensure_initialized, initialize_under, isolated, isolated_case, start};
use crate::seam::{Run, runs};
use crate::{ALGORITHM_SELF_TESTS, IMPLEMENTATIONS, KATS};
use oxicrypt_module::{
    Acceleration, Error, Implementation, ImplementationStatus, KatEntry, SelfTestFailure, State,
    enter_error_state, implementation_status,
};
use std::vec::Vec;

/// What the tests need of an entry of [`IMPLEMENTATIONS`] beside the entry.
struct Row {
    probe: fn() -> bool,
    /// The self-test over a vector with byte `at` of its expected values
    /// changed.
    changed: fn(usize) -> Result<(), SelfTestFailure>,
    /// The bytes of the expected values.
    bytes: usize,
    /// The count its self-test moves, and by how much.
    run: Run,
    times: u64,
}

fn changed_digest(
    at: usize,
    run: fn(&CompressionVector) -> Result<(), SelfTestFailure>,
) -> Result<(), SelfTestFailure> {
    let mut vector = COMPRESSION_VECTOR;
    vector.digest[at] ^= 0x01;
    run(&vector)
}

fn changed_output(
    at: usize,
    run: fn(&PermutationVector<'_>) -> Result<(), SelfTestFailure>,
) -> Result<(), SelfTestFailure> {
    let mut outs = PERMUTATION_VECTOR.outs.map(|out| *out);
    outs.as_flattened_mut()[at] ^= 0x01;
    run(&PermutationVector {
        outs: outs.each_ref(),
        ..PERMUTATION_VECTOR
    })
}

/// One permutation for the first rate of message, one for the padded rest,
/// and one before each further rate of output.
const PERMUTATIONS: u64 = 2 + 3;

/// The rows of [`IMPLEMENTATIONS`], in its order.
const ROWS: &[Row] = &[
    Row {
        probe: oxicrypt_sha_accel::sha_ni::available,
        changed: |at| changed_digest(at, compression_sha_ni),
        bytes: 32,
        run: Run::AcceleratedCompression,
        times: COMPRESSION_VECTOR.blocks.len() as u64,
    },
    Row {
        probe: || true,
        changed: |at| changed_digest(at, compression_portable),
        bytes: 32,
        run: Run::PortableCompression,
        times: COMPRESSION_VECTOR.blocks.len() as u64,
    },
    Row {
        probe: oxicrypt_keccak_accel::avx2::available,
        changed: |at| changed_output(at, permutation_avx2),
        bytes: 4 * OUT_LEN,
        run: Run::AcceleratedPermutation,
        times: PERMUTATIONS,
    },
    Row {
        probe: || true,
        changed: |at| changed_output(at, permutation_portable),
        bytes: 4 * OUT_LEN,
        run: Run::PortablePermutation,
        times: PERMUTATIONS,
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

/// This family's own table.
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
            ("SHA-256 compression", "sha-ni", true),
            ("SHA-256 compression", "portable", false),
            ("Four-way Keccak-p[1600,24]", "keccak-avx2", true),
            ("Four-way Keccak-p[1600,24]", "portable", false),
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
    ensure_initialized();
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
        module_path!(),
        "a_failed_self_test_leaves_its_implementation_untested",
        || {
            for (entry, row, kat) in runnable() {
                assert_eq!((row.changed)(0), Err(SelfTestFailure), "{}", kat.name);
                assert!(!(entry.tested)(), "{}", kat.name);
            }
        },
    );
}

const ALL_RUNS: [Run; 4] = [
    Run::PortableCompression,
    Run::AcceleratedCompression,
    Run::PortablePermutation,
    Run::AcceleratedPermutation,
];

/// Without the instructions the self-test of an accelerated implementation
/// passes and computes nothing: with the answer no from its module, and on a
/// processor that gives it, through the entry of the list.
#[test]
fn self_test_without_the_instructions_computes_nothing() {
    ensure_initialized();
    let before = ALL_RUNS.map(runs);
    assert_eq!(outcome(None), Ok(()));
    // Miri cannot run a probe.
    if !cfg!(miri) {
        for (entry, row) in IMPLEMENTATIONS.iter().zip(ROWS) {
            if !(row.probe)() {
                let kat = KATS.iter().find(|kat| kat.name == entry.self_test);
                assert_eq!((kat.unwrap().run)(), Ok(()), "{}", entry.self_test);
            }
        }
    }
    assert_eq!(ALL_RUNS.map(runs), before);
}

/// Each self-test moves the count of its own implementation and no other. An
/// accelerated entry that ran a dispatch site shows with the setting off. A
/// portable one shows with it on, on a processor that has the instructions.
#[test]
fn implementation_self_tests_run_their_implementation() {
    for (case, setting) in [("off", Acceleration::Off), ("on", Acceleration::On)] {
        isolated_case(
            module_path!(),
            "implementation_self_tests_run_their_implementation",
            case,
            || {
                initialize_under(setting);
                for (_, row, kat) in runnable() {
                    let before = ALL_RUNS.map(runs);
                    assert_eq!((kat.run)(), Ok(()));
                    for (run, before) in ALL_RUNS.into_iter().zip(before) {
                        let expected = if run == row.run { row.times } else { 0 };
                        assert_eq!(runs(run) - before, expected, "{} {run:?}", kat.name);
                    }
                }
            },
        );
    }
}

/// Outside the self-tests and normal operation each entry of the list fails,
/// runs no implementation and leaves its own untested. The module starts
/// here without these entries, so any status but `NotTested` is a refused
/// entry's doing.
#[test]
fn implementation_self_tests_refuse_outside_the_started_states() {
    let refuse = |state: State| {
        let refused = Err(Error::NotOperational { current: state });
        assert_eq!(KATS.len(), ALGORITHM_SELF_TESTS + IMPLEMENTATIONS.len());
        for (kat, entry) in KATS[ALGORITHM_SELF_TESTS..].iter().zip(IMPLEMENTATIONS) {
            let before = ALL_RUNS.map(runs);
            assert_eq!((kat.run)(), Err(SelfTestFailure), "{}", kat.name);
            assert_eq!(ALL_RUNS.map(runs), before, "{}", kat.name);
            assert!(!(entry.tested)(), "{}", kat.name);
            assert_eq!(implementation_status(IMPLEMENTATIONS, entry), refused);
        }
    };
    let start_untested = || {
        start::start(
            Acceleration::Off,
            &[(&KATS[..ALGORITHM_SELF_TESTS], IMPLEMENTATIONS)],
        );
        for entry in IMPLEMENTATIONS {
            assert_eq!(
                implementation_status(IMPLEMENTATIONS, entry),
                Ok(ImplementationStatus::NotTested),
                "{}",
                entry.self_test
            );
        }
    };
    for case in ["power-off", "error"] {
        isolated_case(
            module_path!(),
            "implementation_self_tests_refuse_outside_the_started_states",
            case,
            || {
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
}

/// The recorded blocks are the message of the SHA-256 self-test with the
/// padding of FIPS 180-4 §5.1.1, computed here a second time, and the four
/// SHAKE128 cases have one shape.
#[test]
fn implementation_self_test_shapes() {
    let msg = &oxicrypt_test_vectors::SHA_256_MSG;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&(msg.len() as u64 * 8).to_be_bytes());
    assert_eq!(COMPRESSION_VECTOR.blocks.as_flattened(), padded);
    assert!(COMPRESSION_VECTOR.blocks.len() >= 2);
    assert_eq!(COMPRESSION_VECTOR.digest, oxicrypt_test_vectors::SHA_256_MD);

    let PermutationVector { msgs, outs } = PERMUTATION_VECTOR;
    const { assert!(MSG_LEN > SHAKE128_RATE && OUT_LEN > SHAKE128_RATE) };
    assert_eq!(msgs[0], &oxicrypt_test_vectors::SHAKE128_MSG);
    assert_eq!(outs[0], &oxicrypt_test_vectors::SHAKE128_OUT);
    for i in 0..4 {
        for j in 0..i {
            assert_ne!(msgs[i], msgs[j]);
            assert_ne!(outs[i], outs[j]);
        }
    }
}
