//! Accelerated implementations of the SHA-256 compression function, for
//! `oxicrypt-sha`. There is one, [`sha_ni`], over the SHA extensions of
//! x86-64.
//!
//! This is one of the in-boundary crates in the oxicrypt workspace that
//! use `unsafe`: the processor instructions of an accelerated
//! implementation cannot be called from safe Rust, and `oxicrypt-sha` is
//! `#![forbid(unsafe_code)]`.
//! The workspace's `AGENTS.md` names the in-boundary crates that use
//! `unsafe`, and `tools/doc-guard` checks that list against the crates.
//! Every in-boundary crate outside that list is
//! `#![forbid(unsafe_code)]`. The module's Security Policy, withheld
//! from this repository (see `docs/security-policy/README.md`), holds
//! the authoritative accounting.
//!
//! # When an implementation runs
//!
//! - **Compiled in.** The code is compiled into every build of
//!   `oxicrypt-sha` and is part of the validated configuration. No cargo
//!   feature adds or removes it.
//! - **Selected by the acceleration setting**, off by default. Then
//!   `oxicrypt-sha` calls no serving function. `Acceleration::On` at
//!   initialization, or `oxi_init_accel(profile, 1)` in C, turns it on. This
//!   crate does not read the setting.
//! - **Self-tested.** An implementation serves only after its own self-test
//!   has passed at power-up. Until then its serving function returns `false`
//!   with its arguments untouched, and `oxicrypt-sha` runs the portable
//!   compression function. On a processor without the instructions that
//!   self-test computes nothing and the implementation never serves.
//!
//! # Sensitive security parameters
//!
//! The message words, the working variables and the chaining value can be
//! secret. They are kept in one aggregate, zeroized before the function
//! returns. Copies the compiler makes in registers or on the stack are
//! outside what the code can zeroize.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! It compiles the counter of served calls that tests read, and nothing
//! else.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

pub mod sha_ni {
    //! The SHA-256 compression function on the SHA extensions of x86-64
    //! (SHA, SSE4.1, SSSE3 and SSE2). On another architecture the probe is
    //! the constant `false`.
    //!
    //! The lint allows cover the reinterpretation of `u32` words as the `i32`
    //! lanes the intrinsics take, and index arithmetic whose bounds are
    //! constants.
    #![cfg_attr(
        target_arch = "x86_64",
        allow(
            clippy::cast_possible_wrap,
            clippy::cast_sign_loss,
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects
        )
    )]

    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __cpuid_count, __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_extract_epi32,
        _mm_set_epi32, _mm_setzero_si128, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32,
        _mm_sha256rnds2_epu32, _mm_shuffle_epi32, CpuidResult,
    };
    #[cfg(target_arch = "x86_64")]
    use core::hint::black_box;
    #[cfg(any(test, feature = "fault-injection"))]
    use core::sync::atomic::AtomicU64;
    use core::sync::atomic::{AtomicU8, Ordering};

    const NOT_PROBED: u8 = 0;
    const UNAVAILABLE: u8 = 1;
    const AVAILABLE: u8 = 2;
    const TESTED: u8 = 3;

    /// One of the four values above. Only a probe moves it from `NOT_PROBED`,
    /// only `self_test` moves it to `TESTED`, and nothing moves it back.
    static STATE: AtomicU8 = AtomicU8::new(NOT_PROBED);

    /// The calls that [`served`] returns.
    #[cfg(any(test, feature = "fault-injection"))]
    static SERVED: AtomicU64 = AtomicU64::new(0);

    /// Returns `true` if the processor has the instructions of this
    /// implementation. The first call in a process reads its feature words;
    /// later calls read the recorded answer.
    #[must_use]
    pub fn available() -> bool {
        if STATE.load(Ordering::Relaxed) == NOT_PROBED {
            record_probe(probe());
        }
        matches!(STATE.load(Ordering::Relaxed), AVAILABLE | TESTED)
    }

    /// Returns `true` once the self-test of this implementation has passed in
    /// this process.
    #[must_use]
    pub fn tested() -> bool {
        STATE.load(Ordering::Relaxed) == TESTED
    }

    /// Runs the SHA-256 compression function (FIPS 180-4 §6.2.2) over
    /// `block` and returns `true`, once [`tested`] is true.
    ///
    /// `state` is the hash value H, `H[0]` first, and `block` one 64-byte
    /// message block. Until then it returns `false` with `state` untouched,
    /// and the caller runs another implementation.
    #[must_use]
    pub fn compress256(state: &mut [u32; 8], block: &[u8; 64]) -> bool {
        if !tested() {
            return false;
        }
        compress(state, block);
        #[cfg(any(test, feature = "fault-injection"))]
        SERVED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Runs the self-test of this implementation. If the probe is false it
    /// returns `None` and does not call `check`. Otherwise it hands `check`
    /// the compression function, which computes whatever [`tested`] says,
    /// records the implementation as tested when `check` returns `true`, and
    /// returns the result of `check`.
    ///
    /// For the power-up self-test of `oxicrypt-sha` alone. A `check` that
    /// compares nothing would let an untested implementation serve.
    #[doc(hidden)]
    pub fn self_test(check: impl FnOnce(fn(&mut [u32; 8], &[u8; 64])) -> bool) -> Option<bool> {
        if !available() {
            return None;
        }
        let passed = check(compress);
        if passed {
            // It fails when an earlier self-test already recorded the state.
            let _ = STATE.compare_exchange(AVAILABLE, TESTED, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(passed)
    }

    /// The calls of [`compress256`] in this process that did the work. The
    /// calls a self-test makes are not among them.
    #[cfg(any(test, feature = "fault-injection"))]
    #[doc(hidden)]
    #[must_use]
    pub fn served() -> u64 {
        SERVED.load(Ordering::Relaxed)
    }

    /// Records the answer of the probe unless the state has left
    /// `NOT_PROBED`: another probe computed the same answer, and `self_test`
    /// a later state.
    fn record_probe(answer: bool) {
        let _ = STATE.compare_exchange(
            NOT_PROBED,
            if answer { AVAILABLE } else { UNAVAILABLE },
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }

    /// The CPUID words the decision reads.
    #[cfg(target_arch = "x86_64")]
    #[derive(Clone, Copy)]
    struct FeatureWords {
        /// Leaf 0, EAX: the highest leaf.
        max_leaf: u32,
        leaf1_ecx: u32,
        leaf1_edx: u32,
        /// Leaf 7, sub-leaf 0; 0 when the leaf does not exist.
        leaf7_ebx: u32,
    }

    /// Leaf 1, EDX.
    #[cfg(target_arch = "x86_64")]
    const SSE2: u32 = 1 << 26;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const SSSE3: u32 = 1 << 9;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const SSE41: u32 = 1 << 19;
    /// Leaf 7, EBX.
    #[cfg(target_arch = "x86_64")]
    const SHA: u32 = 1 << 29;

    /// Whether `words` are those of a processor with the instructions. They
    /// use the SSE registers alone, which every x86-64 operating system saves
    /// and restores, so it needs no word of the operating system.
    #[cfg(target_arch = "x86_64")]
    const fn has_instructions(words: FeatureWords) -> bool {
        words.max_leaf >= 7
            && words.leaf1_edx & SSE2 != 0
            && words.leaf1_ecx & SSSE3 != 0
            && words.leaf1_ecx & SSE41 != 0
            && words.leaf7_ebx & SHA != 0
    }

    /// Reads the words through `cpuid`, which reads sub-leaf 0 of the leaf it
    /// is given. It asks for leaf 7 only when the leaf exists.
    #[cfg(target_arch = "x86_64")]
    fn read_words(cpuid: impl Fn(u32) -> CpuidResult) -> FeatureWords {
        let max_leaf = cpuid(0).eax;
        let leaf1 = cpuid(1);
        FeatureWords {
            max_leaf,
            leaf1_ecx: leaf1.ecx,
            leaf1_edx: leaf1.edx,
            leaf7_ebx: if max_leaf >= 7 { cpuid(7).ebx } else { 0 },
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn probe() -> bool {
        has_instructions(read_words(|leaf| __cpuid_count(leaf, 0)))
    }

    #[cfg(not(target_arch = "x86_64"))]
    const fn probe() -> bool {
        false
    }

    /// The compression function, whatever the state. Its two callers reach it
    /// only after the probe has answered `true`.
    #[cfg(target_arch = "x86_64")]
    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        // SAFETY: `compress_on_sha_extensions` needs a processor with SHA,
        // SSE2, SSSE3 and SSE4.1. `compress256` calls this function in the
        // state `TESTED`, and `self_test` hands it out after `available`
        // returned `true`. Both states follow only a probe that found the
        // four, and a processor does not lose them.
        unsafe { compress_on_sha_extensions(state, block) }
    }

    /// Never called: the probe is `false` on this architecture.
    #[cfg(not(target_arch = "x86_64"))]
    fn compress(_state: &mut [u32; 8], _block: &[u8; 64]) {}

    /// Round constants K from FIPS 180-4 §4.2.2.
    #[cfg(target_arch = "x86_64")]
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5,
        0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3,
        0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc,
        0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7,
        0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13,
        0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3,
        0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5,
        0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208,
        0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];

    /// Every named intermediate of one compression, zeroized when it drops.
    ///
    /// The instructions take the working variables a to h as two vectors,
    /// with a, b, e, f in the first and c, d, g, h in the second.
    #[cfg(target_arch = "x86_64")]
    struct Working {
        /// The last sixteen words of the message schedule W.
        w: [__m128i; 4],
        /// The working variables.
        v: [__m128i; 2],
        /// The chaining value, in the order of `v`.
        saved: [__m128i; 2],
        /// W + K of the next rounds.
        wk: [__m128i; 1],
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for Working {
        #[inline]
        fn drop(&mut self) {
            oxicrypt_zeroize::zeroize_m128(&mut self.w);
            oxicrypt_zeroize::zeroize_m128(&mut self.v);
            oxicrypt_zeroize::zeroize_m128(&mut self.saved);
            oxicrypt_zeroize::zeroize_m128(&mut self.wk);
            #[cfg(test)]
            tests::count_wipe(self);
        }
    }

    /// Word `i` of the message block, as a lane.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    fn word(block: &[u8; 64], i: usize) -> i32 {
        i32::from_be_bytes(block.as_chunks::<4>().0[i])
    }

    /// Reads words 4 * `GROUP` to 4 * `GROUP` + 3 of the message block
    /// (FIPS 180-4 §6.2.2 step 1).
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn load<const GROUP: usize>(s: &mut Working, block: &[u8; 64]) {
        s.w[GROUP] = _mm_set_epi32(
            word(block, 4 * GROUP + 3),
            word(block, 4 * GROUP + 2),
            word(block, 4 * GROUP + 1),
            word(block, 4 * GROUP),
        );
    }

    /// Replaces the four oldest words of the schedule, at `AT`, with the next
    /// four (§6.2.2 step 1).
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn schedule<const AT: usize>(s: &mut Working) {
        s.w[AT] = _mm_sha256msg1_epu32(s.w[AT], s.w[(AT + 1) % 4]);
        s.w[AT] = _mm_add_epi32(
            s.w[AT],
            _mm_alignr_epi8::<4>(s.w[(AT + 3) % 4], s.w[(AT + 2) % 4]),
        );
        s.w[AT] = _mm_sha256msg2_epu32(s.w[AT], s.w[(AT + 3) % 4]);
    }

    /// Rounds `first` to `first` + 3 (§6.2.2 step 3), over the schedule words
    /// at `AT`.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn rounds4<const AT: usize>(s: &mut Working, first: usize) {
        s.wk[0] = _mm_add_epi32(
            s.w[AT],
            _mm_set_epi32(
                K[(first + 3) % 64] as i32,
                K[(first + 2) % 64] as i32,
                K[(first + 1) % 64] as i32,
                K[first % 64] as i32,
            ),
        );
        s.v[1] = _mm_sha256rnds2_epu32(s.v[1], s.v[0], s.wk[0]);
        s.wk[0] = _mm_shuffle_epi32::<0x0E>(s.wk[0]);
        s.v[0] = _mm_sha256rnds2_epu32(s.v[0], s.v[1], s.wk[0]);
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    fn compress_on_sha_extensions(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut s = Working {
            w: [_mm_setzero_si128(); 4],
            v: [_mm_setzero_si128(); 2],
            saved: [_mm_setzero_si128(); 2],
            wk: [_mm_setzero_si128(); 1],
        };

        // Two vectors of four words each to the order of `v`.
        s.saved[0] = _mm_shuffle_epi32::<0xB1>(_mm_set_epi32(
            state[3] as i32,
            state[2] as i32,
            state[1] as i32,
            state[0] as i32,
        ));
        s.saved[1] = _mm_shuffle_epi32::<0x1B>(_mm_set_epi32(
            state[7] as i32,
            state[6] as i32,
            state[5] as i32,
            state[4] as i32,
        ));
        s.v[0] = _mm_alignr_epi8::<8>(s.saved[0], s.saved[1]);
        s.v[1] = _mm_blend_epi16::<0xF0>(s.saved[1], s.saved[0]);
        s.saved = s.v;

        load::<0>(&mut s, block);
        rounds4::<0>(&mut s, 0);
        load::<1>(&mut s, block);
        rounds4::<1>(&mut s, 4);
        load::<2>(&mut s, block);
        rounds4::<2>(&mut s, 8);
        load::<3>(&mut s, block);
        rounds4::<3>(&mut s, 12);
        // `black_box` hides the count, so that this stays a loop. Unrolled, it
        // compiles to code that computes the schedule ahead of the rounds,
        // keeps part of it on the stack outside `s`, and is slower. The
        // compiler may ignore `black_box`. That the loop keeps no working
        // value outside `s` was read in the code of the toolchain that
        // `rust-toolchain.toml` pins; another toolchain needs a new reading.
        for first in (16..black_box(64)).step_by(16) {
            schedule::<0>(&mut s);
            rounds4::<0>(&mut s, first);
            schedule::<1>(&mut s);
            rounds4::<1>(&mut s, first + 4);
            schedule::<2>(&mut s);
            rounds4::<2>(&mut s, first + 8);
            schedule::<3>(&mut s);
            rounds4::<3>(&mut s, first + 12);
        }

        // §6.2.2 step 4, then back to the order of `state`.
        s.v[0] = _mm_add_epi32(s.v[0], s.saved[0]);
        s.v[1] = _mm_add_epi32(s.v[1], s.saved[1]);
        s.v[0] = _mm_shuffle_epi32::<0x1B>(s.v[0]);
        s.v[1] = _mm_shuffle_epi32::<0xB1>(s.v[1]);
        s.saved[0] = _mm_blend_epi16::<0xF0>(s.v[0], s.v[1]);
        s.saved[1] = _mm_alignr_epi8::<8>(s.v[1], s.v[0]);
        state[0] = _mm_extract_epi32::<0>(s.saved[0]) as u32;
        state[1] = _mm_extract_epi32::<1>(s.saved[0]) as u32;
        state[2] = _mm_extract_epi32::<2>(s.saved[0]) as u32;
        state[3] = _mm_extract_epi32::<3>(s.saved[0]) as u32;
        state[4] = _mm_extract_epi32::<0>(s.saved[1]) as u32;
        state[5] = _mm_extract_epi32::<1>(s.saved[1]) as u32;
        state[6] = _mm_extract_epi32::<2>(s.saved[1]) as u32;
        state[7] = _mm_extract_epi32::<3>(s.saved[1]) as u32;
    }

    #[cfg(test)]
    mod tests;
}
