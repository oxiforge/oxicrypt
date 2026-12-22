//! Accelerated implementations of the four-way Keccak permutation, for
//! `oxicrypt-sha`. There is one, [`avx2`], over the 256-bit vectors of
//! x86-64. It permutes four independent states at once and is of no use to
//! a caller with one state. `docs/design/avx2-keccak.md` says why.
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
//!   permutation on each state. On a processor without the instructions, or
//!   under an operating system that has not enabled the vector registers,
//!   that self-test computes nothing and the implementation never serves.
//!
//! # Sensitive security parameters
//!
//! The four states and the values computed from them can be secret. They
//! are kept in one aggregate, zeroized before the function returns. Copies
//! the compiler makes in registers or on the stack are outside what the
//! code can zeroize.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! It compiles the counter of served calls that tests read, and nothing
//! else.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

pub mod avx2 {
    //! Keccak-p\[1600,24\] on four states at once, on the AVX2 instructions of
    //! x86-64. On another architecture the probe is the constant `false`.
    //!
    //! The lint allows cover the reinterpretation of `u64` lanes as the `i64`
    //! elements the intrinsics take, and index arithmetic whose bounds are
    //! constants.
    #![cfg_attr(
        target_arch = "x86_64",
        allow(
            clippy::cast_possible_wrap,
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            clippy::many_single_char_names,
            clippy::needless_range_loop
        )
    )]

    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __cpuid_count, __m256i, _mm256_andnot_si256, _mm256_extract_epi64, _mm256_or_si256,
        _mm256_set_epi64x, _mm256_set1_epi64x, _mm256_setzero_si256, _mm256_slli_epi64,
        _mm256_srli_epi64, _mm256_xor_si256, _xgetbv, CpuidResult,
    };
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
    /// implementation and the operating system has enabled their registers.
    /// The first call in a process reads the feature words; later calls read
    /// the recorded answer.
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

    /// Runs Keccak-p\[1600,24\] (FIPS 202 §3.3) on each of the four states and
    /// returns `true`, once [`tested`] is true.
    ///
    /// Lane (x, y) of FIPS 202 §3.1.2 is element `x + 5*y` of a state. Until
    /// then it returns `false` with `states` untouched, and the caller runs
    /// another implementation.
    #[must_use]
    pub fn permute_x4(states: &mut [[u64; 25]; 4]) -> bool {
        if !tested() {
            return false;
        }
        permute(states);
        #[cfg(any(test, feature = "fault-injection"))]
        SERVED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Runs the self-test of this implementation. If the probe is false it
    /// returns `None` and does not call `check`. Otherwise it hands `check`
    /// the permutation, which computes whatever [`tested`] says, records the
    /// implementation as tested when `check` returns `true`, and returns the
    /// result of `check`.
    ///
    /// For the power-up self-test of `oxicrypt-sha` alone. A `check` that
    /// compares nothing would let an untested implementation serve.
    #[doc(hidden)]
    pub fn self_test(check: impl FnOnce(fn(&mut [[u64; 25]; 4])) -> bool) -> Option<bool> {
        if !available() {
            return None;
        }
        let passed = check(permute);
        if passed {
            // It fails when an earlier self-test already recorded the state.
            let _ = STATE.compare_exchange(AVAILABLE, TESTED, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(passed)
    }

    /// The calls of [`permute_x4`] in this process that did the work. The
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

    /// The words the decision reads: three of CPUID, and the register states
    /// the operating system has enabled.
    #[cfg(target_arch = "x86_64")]
    #[derive(Clone, Copy)]
    struct FeatureWords {
        /// Leaf 0, EAX: the highest leaf.
        max_leaf: u32,
        leaf1_ecx: u32,
        leaf1_edx: u32,
        /// Leaf 7, sub-leaf 0; 0 when the leaf does not exist.
        leaf7_ebx: u32,
        /// `XGETBV` with index 0; 0 when `OSXSAVE` is clear.
        enabled: u64,
    }

    /// Leaf 1, EDX.
    #[cfg(target_arch = "x86_64")]
    const SSE2: u32 = 1 << 26;
    /// Leaf 1, ECX: the operating system has enabled `XGETBV`.
    #[cfg(target_arch = "x86_64")]
    const OSXSAVE: u32 = 1 << 27;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const AVX: u32 = 1 << 28;
    /// Leaf 7, EBX.
    #[cfg(target_arch = "x86_64")]
    const AVX2: u32 = 1 << 5;
    /// The SSE and AVX register states, bits 1 and 2 of the `XGETBV` word.
    #[cfg(target_arch = "x86_64")]
    const VECTOR_STATE: u64 = 0b110;

    /// Whether `words` are those of a processor with the instructions, under
    /// an operating system that saves and restores the 256-bit registers.
    #[cfg(target_arch = "x86_64")]
    const fn has_instructions(words: FeatureWords) -> bool {
        words.max_leaf >= 7
            && words.leaf1_edx & SSE2 != 0
            && words.leaf1_ecx & OSXSAVE != 0
            && words.leaf1_ecx & AVX != 0
            && words.leaf7_ebx & AVX2 != 0
            && words.enabled & VECTOR_STATE == VECTOR_STATE
    }

    /// Reads the words through `cpuid`, which reads sub-leaf 0 of the leaf it
    /// is given, and `xgetbv`, which reads index 0. It asks for leaf 7 only
    /// when the leaf exists, and calls `xgetbv` only after CPUID has reported
    /// `OSXSAVE`.
    #[cfg(target_arch = "x86_64")]
    fn read_words(
        cpuid: impl Fn(u32) -> CpuidResult,
        xgetbv: impl FnOnce() -> u64,
    ) -> FeatureWords {
        let max_leaf = cpuid(0).eax;
        let leaf1 = cpuid(1);
        FeatureWords {
            max_leaf,
            leaf1_ecx: leaf1.ecx,
            leaf1_edx: leaf1.edx,
            leaf7_ebx: if max_leaf >= 7 { cpuid(7).ebx } else { 0 },
            enabled: if leaf1.ecx & OSXSAVE == 0 {
                0
            } else {
                xgetbv()
            },
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn probe() -> bool {
        has_instructions(read_words(
            |leaf| __cpuid_count(leaf, 0),
            || {
                // SAFETY: `XGETBV` faults unless the operating system has set
                // CR4.OSXSAVE, and `_xgetbv` needs the XSAVE feature.
                // `read_words` calls this closure only after it has read the
                // OSXSAVE bit of CPUID as set, which reports CR4.OSXSAVE and
                // implies the feature. Index 0 exists wherever the
                // instruction does.
                unsafe { _xgetbv(0) }
            },
        ))
    }

    #[cfg(not(target_arch = "x86_64"))]
    const fn probe() -> bool {
        false
    }

    /// The permutation, whatever the state. Its two callers reach it only
    /// after the probe has answered `true`.
    #[cfg(target_arch = "x86_64")]
    fn permute(states: &mut [[u64; 25]; 4]) {
        // SAFETY: `permute_on_avx2` needs a processor with AVX2 and an
        // operating system that has enabled the 256-bit registers.
        // `permute_x4` calls this function in the state `TESTED`, and
        // `self_test` hands it out after `available` returned `true`. Both
        // states follow only a probe that found both, and neither is
        // withdrawn while the process runs.
        unsafe { permute_on_avx2(states) }
    }

    /// Never called: the probe is `false` on this architecture.
    #[cfg(not(target_arch = "x86_64"))]
    fn permute(_states: &mut [[u64; 25]; 4]) {}

    #[cfg(target_arch = "x86_64")]
    const LANES: usize = 25;
    #[cfg(target_arch = "x86_64")]
    const ROUNDS: usize = 24;

    /// Round constants RC (FIPS 202 §3.2.5).
    #[cfg(target_arch = "x86_64")]
    #[rustfmt::skip]
    const RC: [u64; ROUNDS] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808a, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808b, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008a, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000a,
        0x0000_0000_8000_808b, 0x8000_0000_0000_008b, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800a, 0x8000_0000_8000_000a,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ];

    /// Rotation offsets of ρ (FIPS 202 §3.2.2), at `x + 5*y`.
    #[cfg(target_arch = "x86_64")]
    #[rustfmt::skip]
    const RHO: [i32; LANES] = [
        0,  1, 62, 28, 27,
        36, 44,  6, 55, 20,
         3, 10, 43, 25, 39,
        41, 45, 15, 21,  8,
        18,  2, 61, 56, 14,
    ];

    /// Every named intermediate of one permutation, zeroized when it drops.
    /// Element i of a vector belongs to state i.
    #[cfg(target_arch = "x86_64")]
    struct Working {
        /// The lanes of the four states, lane (x, y) at `x + 5*y`: in the
        /// first array before an even round, in the second before an odd one.
        lanes: [[__m256i; LANES]; 2],
        /// The column parities of θ.
        c: [__m256i; 5],
        /// The words θ adds to each column.
        d: [__m256i; 5],
        /// One row of lanes after θ, ρ and π.
        row: [__m256i; 5],
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for Working {
        #[inline]
        fn drop(&mut self) {
            oxicrypt_zeroize::zeroize_m256(self.lanes.as_flattened_mut());
            oxicrypt_zeroize::zeroize_m256(&mut self.c);
            oxicrypt_zeroize::zeroize_m256(&mut self.d);
            oxicrypt_zeroize::zeroize_m256(&mut self.row);
            #[cfg(test)]
            tests::count_wipe(self);
        }
    }

    /// The step mapping θ (§3.2.1) up to the words it adds to the columns,
    /// which [`rho_pi`] adds.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn theta<const FROM: usize>(s: &mut Working) {
        for x in 0..5 {
            s.c[x] = _mm256_xor_si256(
                _mm256_xor_si256(
                    _mm256_xor_si256(s.lanes[FROM][x], s.lanes[FROM][x + 5]),
                    _mm256_xor_si256(s.lanes[FROM][x + 10], s.lanes[FROM][x + 15]),
                ),
                s.lanes[FROM][x + 20],
            );
        }
        for x in 0..5 {
            s.d[x] = _mm256_xor_si256(
                s.c[(x + 4) % 5],
                _mm256_or_si256(
                    _mm256_slli_epi64::<1>(s.c[(x + 1) % 5]),
                    _mm256_srli_epi64::<63>(s.c[(x + 1) % 5]),
                ),
            );
        }
    }

    /// The end of θ, then ρ and π (§3.2.2, §3.2.3), of lane (`X`, `Y`): a
    /// rotation to the left by `L`, whose complement `R` the shift
    /// instruction takes as a constant of its own, and the move to lane
    /// (`Y`, 2 * `X` + 3 * `Y`), which is place `Y` of its row.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn rho_pi<const FROM: usize, const X: usize, const Y: usize, const L: i32, const R: i32>(
        s: &mut Working,
    ) {
        const { assert!(L == RHO[X + 5 * Y] && L + R == 64) };
        s.row[Y] = _mm256_xor_si256(s.lanes[FROM][X + 5 * Y], s.d[X]);
        s.row[Y] = _mm256_or_si256(
            _mm256_slli_epi64::<L>(s.row[Y]),
            _mm256_srli_epi64::<R>(s.row[Y]),
        );
    }

    /// The step mapping χ (§3.2.4) of row `y`.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn chi<const TO: usize>(s: &mut Working, y: usize) {
        for x in 0..5 {
            s.lanes[TO][x + 5 * y] = _mm256_xor_si256(
                s.row[x],
                _mm256_andnot_si256(s.row[(x + 1) % 5], s.row[(x + 2) % 5]),
            );
        }
    }

    /// One round (§3.3), from the array `FROM` of the lanes to the array `TO`,
    /// a row at a time.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn round<const FROM: usize, const TO: usize>(s: &mut Working, round: usize) {
        const { assert!(FROM + TO == 1) };
        theta::<FROM>(s);
        rho_pi::<FROM, 0, 0, 0, 64>(s);
        rho_pi::<FROM, 1, 1, 44, 20>(s);
        rho_pi::<FROM, 2, 2, 43, 21>(s);
        rho_pi::<FROM, 3, 3, 21, 43>(s);
        rho_pi::<FROM, 4, 4, 14, 50>(s);
        chi::<TO>(s, 0);
        rho_pi::<FROM, 3, 0, 28, 36>(s);
        rho_pi::<FROM, 4, 1, 20, 44>(s);
        rho_pi::<FROM, 0, 2, 3, 61>(s);
        rho_pi::<FROM, 1, 3, 45, 19>(s);
        rho_pi::<FROM, 2, 4, 61, 3>(s);
        chi::<TO>(s, 1);
        rho_pi::<FROM, 1, 0, 1, 63>(s);
        rho_pi::<FROM, 2, 1, 6, 58>(s);
        rho_pi::<FROM, 3, 2, 25, 39>(s);
        rho_pi::<FROM, 4, 3, 8, 56>(s);
        rho_pi::<FROM, 0, 4, 18, 46>(s);
        chi::<TO>(s, 2);
        rho_pi::<FROM, 4, 0, 27, 37>(s);
        rho_pi::<FROM, 0, 1, 36, 28>(s);
        rho_pi::<FROM, 1, 2, 10, 54>(s);
        rho_pi::<FROM, 2, 3, 15, 49>(s);
        rho_pi::<FROM, 3, 4, 56, 8>(s);
        chi::<TO>(s, 3);
        rho_pi::<FROM, 2, 0, 62, 2>(s);
        rho_pi::<FROM, 3, 1, 55, 9>(s);
        rho_pi::<FROM, 4, 2, 39, 25>(s);
        rho_pi::<FROM, 0, 3, 41, 23>(s);
        rho_pi::<FROM, 1, 4, 2, 62>(s);
        chi::<TO>(s, 4);
        // The step mapping ι (§3.2.5).
        s.lanes[TO][0] = _mm256_xor_si256(s.lanes[TO][0], _mm256_set1_epi64x(RC[round] as i64));
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    fn permute_on_avx2(states: &mut [[u64; 25]; 4]) {
        let mut s = Working {
            lanes: [[_mm256_setzero_si256(); LANES]; 2],
            c: [_mm256_setzero_si256(); 5],
            d: [_mm256_setzero_si256(); 5],
            row: [_mm256_setzero_si256(); 5],
        };
        for i in 0..LANES {
            s.lanes[0][i] = _mm256_set_epi64x(
                states[3][i] as i64,
                states[2][i] as i64,
                states[1][i] as i64,
                states[0][i] as i64,
            );
        }
        for r in (0..ROUNDS).step_by(2) {
            round::<0, 1>(&mut s, r);
            round::<1, 0>(&mut s, r + 1);
        }
        for i in 0..LANES {
            states[0][i] = _mm256_extract_epi64::<0>(s.lanes[0][i]) as u64;
            states[1][i] = _mm256_extract_epi64::<1>(s.lanes[0][i]) as u64;
            states[2][i] = _mm256_extract_epi64::<2>(s.lanes[0][i]) as u64;
            states[3][i] = _mm256_extract_epi64::<3>(s.lanes[0][i]) as u64;
        }
    }

    #[cfg(test)]
    mod tests;
}
