#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects
)]

use super::{
    AVAILABLE, NOT_PROBED, Ordering, STATE, TESTED, UNAVAILABLE, available, permute_x4,
    record_probe, self_test, served, tested,
};
use oxicrypt_sha::keccak::keccak_f1600;
use std::sync::Barrier;

#[path = "../../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;

const NAME: &str = "keccak-avx2";

type States = [[u64; 25]; 4];

/// Whether a test that computes runs its body. Miri cannot run the probe, so
/// there the answer is recorded from the target features of the build, which
/// must have the instructions.
fn runs_here() -> bool {
    if cfg!(miri) {
        record_probe(cfg!(target_feature = "avx2"));
        assert!(available(), "build with +avx2");
        return true;
    }
    accel::runs(NAME, available)
}

/// Compares the function a self-test hands out with the portable
/// permutation, on four different states.
fn portable_check(permute: fn(&mut States)) -> bool {
    let mut states: States = core::array::from_fn(|i| [i as u64; 25]);
    let mut expected = states;
    expected.iter_mut().for_each(keccak_f1600);
    permute(&mut states);
    states == expected
}

/// SplitMix64, for reproducible inputs.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The serving function against the portable permutation of `oxicrypt-sha`,
/// on 1000 sets of random states and on the zero states, in which every
/// difference between the rounds comes from the round constants.
#[test]
fn x4_matches_the_portable_permutation() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(portable_check), Some(true));
    let mut random = SplitMix64(0x5eed_1600_a2c2_0042);
    let trials = if cfg!(miri) { 1 } else { 1000 };
    for trial in 0..=trials {
        let mut states: States = [[0; 25]; 4];
        if trial > 0 {
            for lane in states.iter_mut().flatten() {
                *lane = random.next();
            }
        }
        let mut expected = states;
        expected.iter_mut().for_each(keccak_f1600);
        assert!(permute_x4(&mut states));
        assert_eq!(states, expected, "{trial}");
    }
}

/// The decision of the probe on a processor that answers with `words`. Its
/// leaf 7 is read only if the leaf exists, and its `XGETBV` only if `OSXSAVE`
/// is set. Every register the probe has no use for holds all ones. The replay
/// covers `read_words`; `probes_agree_with_the_standard_library` covers the
/// real readers, on the machine that runs it.
#[cfg(target_arch = "x86_64")]
fn decision(words: super::FeatureWords) -> bool {
    use super::{CpuidResult, OSXSAVE, has_instructions, read_words};

    let unused = CpuidResult {
        eax: u32::MAX,
        ebx: u32::MAX,
        ecx: u32::MAX,
        edx: u32::MAX,
    };
    let cpuid = |leaf| match leaf {
        0 => CpuidResult {
            eax: words.max_leaf,
            ..unused
        },
        1 => CpuidResult {
            ecx: words.leaf1_ecx,
            edx: words.leaf1_edx,
            ..unused
        },
        7 if words.max_leaf >= 7 => CpuidResult {
            ebx: words.leaf7_ebx,
            ..unused
        },
        _ => panic!("leaf {leaf} was read"),
    };
    let asked = core::cell::Cell::new(false);
    let read = read_words(cpuid, || {
        asked.set(true);
        words.enabled
    });
    assert_eq!(asked.get(), words.leaf1_ecx & OSXSAVE != 0);
    has_instructions(read)
}

/// The probe over the words recorded on a processor that has the
/// instructions, and over the same words without each requirement in turn.
#[cfg(target_arch = "x86_64")]
#[test]
fn probe_decisions_match_recorded_words() {
    use super::{AVX, AVX2, FeatureWords, OSXSAVE, SSE2};

    let recorded = FeatureWords {
        max_leaf: 0x10,
        leaf1_ecx: 0xfff8_3203,
        leaf1_edx: 0x178b_fbff,
        leaf7_ebx: 0x219c_01ab,
        enabled: 0x7,
    };
    assert!(decision(recorded));
    assert!(decision(FeatureWords {
        max_leaf: 7,
        ..recorded
    }));
    let lacking = [
        FeatureWords {
            max_leaf: 6,
            ..recorded
        },
        FeatureWords {
            leaf1_edx: recorded.leaf1_edx & !SSE2,
            ..recorded
        },
        FeatureWords {
            leaf1_ecx: recorded.leaf1_ecx & !AVX,
            ..recorded
        },
        FeatureWords {
            leaf7_ebx: recorded.leaf7_ebx & !AVX2,
            ..recorded
        },
        // An operating system that has not enabled `XGETBV`.
        FeatureWords {
            leaf1_ecx: recorded.leaf1_ecx & !OSXSAVE,
            ..recorded
        },
        // One that has not enabled the AVX registers, and one that has not
        // enabled the SSE registers.
        FeatureWords {
            enabled: 0x3,
            ..recorded
        },
        FeatureWords {
            enabled: 0x5,
            ..recorded
        },
    ];
    for (i, words) in lacking.into_iter().enumerate() {
        assert!(!decision(words), "{i}");
    }
    // The bits of the manuals: SSE2 is EDX[26], OSXSAVE ECX[27], AVX ECX[28]
    // and AVX2 EBX[5].
    assert_eq!(
        (SSE2, OSXSAVE, AVX, AVX2),
        (0x0400_0000, 0x0800_0000, 0x1000_0000, 0x0000_0020)
    );
}

#[test]
fn probes_agree_with_the_standard_library() {
    // The standard library also asks whether the operating system has
    // enabled the registers.
    #[cfg(target_arch = "x86_64")]
    let expected = std::arch::is_x86_feature_detected!("avx2")
        && std::arch::is_x86_feature_detected!("avx")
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
                let mut states = [[0x5a5a_5a5a_5a5a_5a5a; 25]; 4];
                assert!(!permute_x4(&mut states));
                assert_eq!(states, [[0x5a5a_5a5a_5a5a_5a5a; 25]; 4]);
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
pub(super) fn count_wipe(s: &super::Working) {
    let lanes = std::format!("{:?}{:?}{:?}{:?}", s.lanes, s.c, s.d, s.row);
    if lanes.matches("__m256i(0, 0, 0, 0)").count() == 65 {
        WIPES.set(WIPES.get() + 1);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn working_values_are_wiped() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(portable_check), Some(true));
    for _ in 0..3 {
        let before = WIPES.get();
        assert!(permute_x4(&mut [[1; 25]; 4]));
        assert_eq!(WIPES.get(), before + 1);
    }
}
