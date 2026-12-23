#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects
)]

use super::{
    AVAILABLE, BlockFunction, NOT_PROBED, Ordering, STATE, TESTED, UNAVAILABLE, available,
    decrypt_block, encrypt_block, record_probe, schedule_shape_ok, self_test, served, tested,
};
use crate::vectors::{CIPHERTEXT, PLAINTEXT, schedule};
use crate::{accel, process};
use std::sync::Barrier;

const NAME: &str = "aes-ni";

/// Whether a test that computes runs its body. Miri cannot run the probe, so
/// there the answer is recorded from the target features of the build, which
/// must have the instructions.
fn runs_here() -> bool {
    if cfg!(miri) {
        record_probe(cfg!(all(target_feature = "aes", target_feature = "sse2")));
        assert!(available(), "build with +aes");
        return true;
    }
    accel::runs(NAME, available)
}

/// Compares the functions a self-test hands out with the vector.
fn appendix_b(encrypt: BlockFunction, decrypt: BlockFunction) -> bool {
    let mut block = PLAINTEXT;
    encrypt(&schedule(), 10, &mut block);
    let encrypted = block == CIPHERTEXT;
    decrypt(&schedule(), 10, &mut block);
    encrypted && block == PLAINTEXT
}

#[test]
fn kat_appendix_b_matches_fips_197() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(appendix_b), Some(true));
    let mut block = PLAINTEXT;
    assert!(encrypt_block(&schedule(), 10, &mut block));
    assert_eq!(block, CIPHERTEXT);
    assert!(decrypt_block(&schedule(), 10, &mut block));
    assert_eq!(block, PLAINTEXT);
}

#[test]
fn schedule_shape_gate() {
    for (rounds, keys) in [(10, 11), (12, 13), (14, 15)] {
        assert!(schedule_shape_ok(&std::vec![0; 16 * keys], rounds));
        assert!(!schedule_shape_ok(&std::vec![0; 16 * keys - 1], rounds));
        assert!(!schedule_shape_ok(&std::vec![0; 16 * keys + 1], rounds));
    }
    // A schedule of another number of rounds.
    assert!(!schedule_shape_ok(&[0; 16 * 11], 14));
    assert!(!schedule_shape_ok(&[0; 16 * 15], 10));
    // A number of rounds no key has.
    assert!(!schedule_shape_ok(&[0; 16 * 12], 11));
    assert!(!schedule_shape_ok(&[0; 16], 0));
    assert!(!schedule_shape_ok(&[], usize::MAX));
}

/// A tested implementation declines a schedule of another shape, and the
/// functions a self-test gets leave the block as it is. Each call has a block
/// of its own: a decryption would undo what an encryption did to it.
#[test]
fn invalid_shape_leaves_block_untouched() {
    // The bytes of the schedule, and the rounds it is passed off for.
    const SHAPES: [(usize, usize); 14] = [
        (0, 10),
        (0, 0),
        (16, 0),
        (16, 10),
        (175, 10),
        (177, 10),
        (240, 10),
        (176, 12),
        (240, 12),
        (176, 14),
        (208, 14),
        (256, 14),
        (192, 11),
        (0, usize::MAX),
    ];

    if !runs_here() {
        return;
    }
    let passed = self_test(|encrypt, decrypt| {
        for (bytes, rounds) in SHAPES {
            for raw in [encrypt, decrypt] {
                let mut block = [0xaa; 16];
                raw(&std::vec![0x5c; bytes], rounds, &mut block);
                assert_eq!(block, [0xaa; 16], "{bytes} bytes, {rounds} rounds");
            }
        }
        true
    });
    assert_eq!(passed, Some(true));
    for (bytes, rounds) in SHAPES {
        for serve in [encrypt_block, decrypt_block] {
            let mut block = [0xaa; 16];
            assert!(!serve(&std::vec![0x5c; bytes], rounds, &mut block));
            assert_eq!(block, [0xaa; 16], "{bytes} bytes, {rounds} rounds");
        }
    }
}

/// The decision of the probe on a processor that answers with `words`. Every
/// register the probe has no use for holds all ones. The replay covers
/// `read_words`; `probes_agree_with_the_standard_library` covers the real
/// reader, on the machine that runs it.
#[cfg(target_arch = "x86_64")]
fn decision(words: super::FeatureWords) -> bool {
    use super::{CpuidResult, has_instructions, read_words};

    has_instructions(read_words(|leaf| match leaf {
        1 => CpuidResult {
            eax: u32::MAX,
            ebx: u32::MAX,
            ecx: words.leaf1_ecx,
            edx: words.leaf1_edx,
        },
        _ => panic!("leaf {leaf} was read"),
    }))
}

/// The probe over the words recorded on a processor that has the
/// instructions, and over the same words without each of them in turn.
#[cfg(target_arch = "x86_64")]
#[test]
fn probe_decisions_match_recorded_words() {
    use super::{AES, FeatureWords, SSE2};

    let recorded = FeatureWords {
        leaf1_ecx: 0xfff8_3203,
        leaf1_edx: 0x178b_fbff,
    };
    assert!(decision(recorded));
    assert!(!decision(FeatureWords {
        leaf1_edx: recorded.leaf1_edx & !SSE2,
        ..recorded
    }));
    assert!(!decision(FeatureWords {
        leaf1_ecx: recorded.leaf1_ecx & !AES,
        ..recorded
    }));
    // The bits of the manuals: SSE2 is EDX[26] and AES ECX[25].
    assert_eq!((SSE2, AES), (0x0400_0000, 0x0200_0000));
}

#[test]
fn probes_agree_with_the_standard_library() {
    #[cfg(target_arch = "x86_64")]
    let expected =
        std::arch::is_x86_feature_detected!("aes") && std::arch::is_x86_feature_detected!("sse2");
    #[cfg(not(target_arch = "x86_64"))]
    let expected = false;
    assert_eq!(super::probe(), expected);
    assert_eq!(available(), expected);
    std::println!("probes compared: 1");
}

#[test]
fn require_accel_fails_when_probe_is_false() {
    accel::check_decide();
}

/// In a process in which no self-test has run.
#[test]
fn serving_functions_decline_until_tested() {
    process::isolated(
        module_path!(),
        "serving_functions_decline_until_tested",
        || {
            let declines = || {
                for serve in [encrypt_block, decrypt_block] {
                    let mut block = [0xa5; 16];
                    assert!(!serve(&schedule(), 10, &mut block));
                    assert_eq!(block, [0xa5; 16]);
                }
                assert!(!tested());
            };
            declines();
            accel::runs(NAME, available);
            declines();
            assert_eq!(served(), 0);
        },
    );
}

/// With the answer of the probe set to `false`, the self-test computes
/// nothing.
#[test]
fn a_false_probe_runs_no_check() {
    process::isolated(module_path!(), "a_false_probe_runs_no_check", || {
        STATE.store(UNAVAILABLE, Ordering::Relaxed);
        assert_eq!(self_test(|_, _| panic!("the check ran")), None);
        assert!(!available() && !tested());
    });
}

#[test]
fn a_probe_never_overwrites_the_tested_state() {
    process::isolated(
        module_path!(),
        "a_probe_never_overwrites_the_tested_state",
        || {
            for answer in [false, true] {
                for before in [NOT_PROBED, UNAVAILABLE, AVAILABLE, TESTED] {
                    STATE.store(before, Ordering::Relaxed);
                    record_probe(answer);
                    let after = match (before, answer) {
                        (NOT_PROBED, true) => AVAILABLE,
                        (NOT_PROBED, false) => UNAVAILABLE,
                        _ => before,
                    };
                    assert_eq!(STATE.load(Ordering::Relaxed), after);
                    assert_eq!(tested(), before == TESTED);
                }
            }

            STATE.store(NOT_PROBED, Ordering::Relaxed);
            if !accel::runs(NAME, available) {
                return;
            }
            let start = Barrier::new(2);
            let end = Barrier::new(2);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    for _ in 0..2000 {
                        start.wait();
                        assert!(available());
                        end.wait();
                    }
                });
                for _ in 0..2000 {
                    STATE.store(NOT_PROBED, Ordering::Relaxed);
                    start.wait();
                    assert_eq!(self_test(|_, _| true), Some(true));
                    end.wait();
                    assert!(tested());
                }
            });
        },
    );
}

#[cfg(target_arch = "x86_64")]
std::thread_local! {
    static WIPES: core::cell::Cell<u64> = const { core::cell::Cell::new(0) };
}

/// Called when the aggregate drops, after its wipe. Counts it if every
/// vector is zero.
#[cfg(target_arch = "x86_64")]
pub(super) fn count_wipe(s: &super::BlockWorking) {
    let lanes = std::format!("{:?}{:?}", s.state, s.key);
    if lanes.matches("__m128i(0, 0)").count() == 2 {
        WIPES.set(WIPES.get() + 1);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn working_values_are_wiped() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(appendix_b), Some(true));
    for rounds in [10, 12, 14] {
        let round_keys = std::vec![0x5c; 16 * (rounds + 1)];
        for serve in [encrypt_block, decrypt_block] {
            let before = WIPES.get();
            assert!(serve(&round_keys, rounds, &mut { PLAINTEXT }));
            assert_eq!(WIPES.get(), before + 1, "{rounds} rounds");
        }
    }
}
