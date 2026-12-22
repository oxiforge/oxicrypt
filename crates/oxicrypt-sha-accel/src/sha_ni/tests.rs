#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::print_stdout,
    clippy::arithmetic_side_effects
)]

use super::{
    AVAILABLE, NOT_PROBED, Ordering, STATE, TESTED, UNAVAILABLE, available, compress256,
    record_probe, self_test, served, tested,
};
use std::sync::Barrier;

#[path = "../../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;

const NAME: &str = "sha-ni";

/// Whether a test that computes runs its body. Miri cannot run the probe, so
/// there the answer is recorded from the target features of the build, which
/// must have the instructions.
fn runs_here() -> bool {
    if cfg!(miri) {
        record_probe(cfg!(all(
            target_feature = "sha",
            target_feature = "sse2",
            target_feature = "ssse3",
            target_feature = "sse4.1"
        )));
        assert!(available(), "build with +sha,+ssse3,+sse4.1");
        return true;
    }
    accel::runs(NAME, available)
}

/// Initial hash value H(0) from FIPS 180-4 §5.3.3.
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256("abc"), from the NIST SHA-256 example.
const ABC_DIGEST_WORDS: [u32; 8] = [
    0xba78_16bf,
    0x8f01_cfea,
    0x4141_40de,
    0x5dae_2223,
    0xb003_61a3,
    0x9617_7a9c,
    0xb410_ff61,
    0xf200_15ad,
];

/// The one block of the padded message "abc" (FIPS 180-4 §5.1.1).
fn abc_block() -> [u8; 64] {
    let mut block = [0u8; 64];
    block[..3].copy_from_slice(b"abc");
    block[3] = 0x80;
    block[63] = 0x18;
    block
}

/// Compares the function a self-test hands out with the "abc" vector.
fn abc_check(compress: fn(&mut [u32; 8], &[u8; 64])) -> bool {
    let mut state = H0;
    compress(&mut state, &abc_block());
    state == ABC_DIGEST_WORDS
}

#[test]
fn kat_abc_matches_nist_example() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(abc_check), Some(true));
    let mut state = H0;
    assert!(compress256(&mut state, &abc_block()));
    assert_eq!(state, ABC_DIGEST_WORDS);
}

/// The decision of the probe on a processor that answers with `words`. Its
/// leaf 7 is read only if the leaf exists. Every register the probe has no
/// use for holds all ones. The replay covers `read_words`;
/// `probes_agree_with_the_standard_library` covers the real reader, on the
/// machine that runs it.
#[cfg(target_arch = "x86_64")]
fn decision(words: super::FeatureWords) -> bool {
    use super::{CpuidResult, has_instructions, read_words};

    let unused = CpuidResult {
        eax: u32::MAX,
        ebx: u32::MAX,
        ecx: u32::MAX,
        edx: u32::MAX,
    };
    has_instructions(read_words(|leaf| match leaf {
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
    }))
}

/// The probe over the words recorded on a processor that has the
/// instructions, and over the same words without each of them in turn.
#[cfg(target_arch = "x86_64")]
#[test]
fn probe_decisions_match_recorded_words() {
    use super::{FeatureWords, SHA, SSE2, SSE41, SSSE3};

    let recorded = FeatureWords {
        max_leaf: 0x10,
        leaf1_ecx: 0xfff8_3203,
        leaf1_edx: 0x178b_fbff,
        leaf7_ebx: 0x219c_01ab,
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
            leaf1_ecx: recorded.leaf1_ecx & !SSSE3,
            ..recorded
        },
        FeatureWords {
            leaf1_ecx: recorded.leaf1_ecx & !SSE41,
            ..recorded
        },
        FeatureWords {
            leaf7_ebx: recorded.leaf7_ebx & !SHA,
            ..recorded
        },
    ];
    for (i, words) in lacking.into_iter().enumerate() {
        assert!(!decision(words), "{i}");
    }
    // The bits of the manuals: SSE2 is EDX[26], SSSE3 ECX[9], SSE4.1 ECX[19]
    // and SHA EBX[29].
    assert_eq!(
        (SSE2, SSSE3, SSE41, SHA),
        (0x0400_0000, 0x0000_0200, 0x0008_0000, 0x2000_0000)
    );
}

#[test]
fn probes_agree_with_the_standard_library() {
    #[cfg(target_arch = "x86_64")]
    let expected = std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse2")
        && std::arch::is_x86_feature_detected!("ssse3")
        && std::arch::is_x86_feature_detected!("sse4.1");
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
                let (mut state, block) = ([0x5a5a_5a5a; 8], [0xa5; 64]);
                assert!(!compress256(&mut state, &block));
                assert_eq!((state, block), ([0x5a5a_5a5a; 8], [0xa5; 64]));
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
    let lanes = std::format!("{:?}{:?}{:?}{:?}", s.w, s.v, s.saved, s.wk);
    if lanes.matches("__m128i(0, 0)").count() == 9 {
        WIPES.set(WIPES.get() + 1);
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn working_values_are_wiped() {
    if !runs_here() {
        return;
    }
    assert_eq!(self_test(abc_check), Some(true));
    for _ in 0..3 {
        let before = WIPES.get();
        assert!(compress256(&mut { H0 }, &abc_block()));
        assert_eq!(WIPES.get(), before + 1);
    }
}
