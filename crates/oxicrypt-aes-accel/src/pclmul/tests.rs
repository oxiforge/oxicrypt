#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects
)]

use super::{
    AVAILABLE, Multiplication, NOT_PROBED, Ordering, STATE, TESTED, UNAVAILABLE, available,
    ghash_mul, record_probe, self_test, served, tested,
};
use crate::vectors::{BLOCK, PRODUCT, SUBKEY};
use crate::{accel, process};
use std::sync::Barrier;

const NAME: &str = "pclmul";

/// Whether a test that computes runs its body. Miri cannot run the probe, so
/// there the answer is recorded from the target features of the build, which
/// must have the instructions.
fn runs_here() -> bool {
    if cfg!(miri) {
        record_probe(cfg!(all(
            target_feature = "pclmulqdq",
            target_feature = "ssse3",
            target_feature = "sse2"
        )));
        assert!(available(), "build with +pclmulqdq,+ssse3");
        return true;
    }
    accel::runs(NAME, available)
}

/// Compares the function a self-test hands out with the vector.
fn case_2(multiply: Multiplication) -> bool {
    let mut out = [0; 16];
    multiply(&BLOCK, &SUBKEY, &mut out);
    out == PRODUCT
}

#[test]
fn kat_case_2_matches_the_gcm_paper() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(case_2), Some(true));
    let mut out = [0; 16];
    assert!(ghash_mul(&BLOCK, &SUBKEY, &mut out));
    assert_eq!(out, PRODUCT);
    assert!(ghash_mul(&SUBKEY, &BLOCK, &mut out));
    assert_eq!(out, PRODUCT);
}

/// Zero, and the element 1, which is bit 7 of byte 0 (SP 800-38D §6.3).
#[test]
fn zero_and_one_multiply_as_in_a_field() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(case_2), Some(true));
    let mut one = [0; 16];
    one[0] = 0x80;
    for (factor, product) in [([0; 16], [0; 16]), (one, SUBKEY)] {
        let mut out = [0xff; 16];
        assert!(ghash_mul(&SUBKEY, &factor, &mut out));
        assert_eq!(out, product);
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
    use super::{FeatureWords, PCLMULQDQ, SSE2, SSSE3};

    let recorded = FeatureWords {
        leaf1_ecx: 0xfff8_3203,
        leaf1_edx: 0x178b_fbff,
    };
    assert!(decision(recorded));
    assert!(!decision(FeatureWords {
        leaf1_edx: recorded.leaf1_edx & !SSE2,
        ..recorded
    }));
    for bit in [PCLMULQDQ, SSSE3] {
        assert!(!decision(FeatureWords {
            leaf1_ecx: recorded.leaf1_ecx & !bit,
            ..recorded
        }));
    }
    // The bits of the manuals: SSE2 is EDX[26], PCLMULQDQ ECX[1] and SSSE3
    // ECX[9].
    assert_eq!(
        (SSE2, PCLMULQDQ, SSSE3),
        (0x0400_0000, 0x0000_0002, 0x0000_0200)
    );
}

#[test]
fn probes_agree_with_the_standard_library() {
    #[cfg(target_arch = "x86_64")]
    let expected = std::arch::is_x86_feature_detected!("pclmulqdq")
        && std::arch::is_x86_feature_detected!("ssse3")
        && std::arch::is_x86_feature_detected!("sse2");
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
                let mut out = [0xcd; 16];
                assert!(!ghash_mul(&BLOCK, &SUBKEY, &mut out));
                assert_eq!(out, [0xcd; 16]);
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
        assert_eq!(self_test(|_| panic!("the check ran")), None);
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
                    assert_eq!(self_test(|_| true), Some(true));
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
pub(super) fn count_wipe(s: &super::ProductWorking) {
    let lanes = std::format!("{:?}{:?}{:?}", s.factors, s.product, s.carry);
    if lanes.matches("__m128i(0, 0)").count() == 6 {
        WIPES.set(WIPES.get() + 1);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn working_values_are_wiped() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(case_2), Some(true));
    for _ in 0..3 {
        let before = WIPES.get();
        assert!(ghash_mul(&BLOCK, &SUBKEY, &mut [0; 16]));
        assert_eq!(WIPES.get(), before + 1);
    }
}
