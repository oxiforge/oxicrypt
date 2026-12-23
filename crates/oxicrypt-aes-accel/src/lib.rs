//! Accelerated implementations of the AES block function and of the GHASH
//! multiplication, for `oxicrypt-aes`: [`aes_ni`], over the AES instructions
//! of x86-64, and [`pclmul`], over its carry-less multiplication.
//!
//! This is one of the in-boundary crates in the oxicrypt workspace that
//! use `unsafe`: the processor instructions of an accelerated
//! implementation cannot be called from safe Rust, and `oxicrypt-aes` is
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
//!   `oxicrypt-aes` and is part of the validated configuration. No cargo
//!   feature adds or removes it.
//! - **Selected by the acceleration setting**, off by default. Then
//!   `oxicrypt-aes` calls no serving function. `Acceleration::On` at
//!   initialization, or `oxi_init_accel(profile, 1)` in C, turns it on. This
//!   crate does not read the setting.
//! - **Self-tested.** An implementation serves only after its own self-test
//!   has passed at power-up. Until then its serving functions return `false`
//!   with their arguments untouched, and `oxicrypt-aes` runs the portable
//!   code. On a processor without the instructions that self-test computes
//!   nothing and the implementation never serves. The two implementations
//!   have a probe, a state and a self-test each.
//!
//! # Sensitive security parameters
//!
//! Round keys, the hash subkey and the blocks can be secret. Each function
//! keeps its working values in one aggregate, zeroized before it returns.
//! Copies the compiler makes in registers or on the stack are outside what
//! the code can zeroize. That the code runs in constant time is unproven:
//! `tools/ct-validation` measures the portable code alone.
//!
//! # The `fault-injection` feature (default OFF)
//!
//! It compiles the counters of served calls that tests read, and nothing
//! else.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(test)]
extern crate std;

#[cfg(test)]
#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[cfg(test)]
#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;
#[cfg(test)]
#[path = "../tests/common/vectors.rs"]
mod vectors;

pub mod aes_ni {
    //! The AES block function on the AES instructions of x86-64 (AES and
    //! SSE2). On another architecture the probe is the constant `false`.
    //!
    //! The lint allows cover the reinterpretation of `u64` values as the
    //! `i64` lanes the intrinsics take, and indices that the length of the
    //! key schedule bounds.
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
        __cpuid_count, __m128i, _mm_aesdec_si128, _mm_aesdeclast_si128, _mm_aesenc_si128,
        _mm_aesenclast_si128, _mm_aesimc_si128, _mm_cvtsi128_si64, _mm_set_epi64x,
        _mm_setzero_si128, _mm_unpackhi_epi64, _mm_xor_si128, CpuidResult,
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

    /// A block function: the key schedule, the number of rounds and the block
    /// it replaces, as [`encrypt_block`] takes them.
    type BlockFunction = fn(&[u8], usize, &mut [u8; 16]);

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

    /// Encrypts `block` in place (FIPS 197 §5.1) and returns `true`, once
    /// [`tested`] is true.
    ///
    /// `rk` is the expanded key schedule, 16 * (`nr` + 1) bytes with round 0
    /// first, and `nr` the number of rounds: 10, 12 or 14. Until then, or
    /// with a schedule of another shape, it returns `false` with `block`
    /// untouched, and the caller runs another implementation.
    #[must_use]
    pub fn encrypt_block(rk: &[u8], nr: usize, block: &mut [u8; 16]) -> bool {
        if !tested() || !schedule_shape_ok(rk, nr) {
            return false;
        }
        encrypt(rk, nr, block);
        #[cfg(any(test, feature = "fault-injection"))]
        SERVED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Decrypts `block` in place (FIPS 197 §5.3) and returns `true`, once
    /// [`tested`] is true. `rk` and `nr` are those of [`encrypt_block`], and
    /// so is the answer `false`.
    ///
    /// The round keys of the equivalent inverse cipher (§5.3.5) are derived
    /// in each call.
    #[must_use]
    pub fn decrypt_block(rk: &[u8], nr: usize, block: &mut [u8; 16]) -> bool {
        if !tested() || !schedule_shape_ok(rk, nr) {
            return false;
        }
        decrypt(rk, nr, block);
        #[cfg(any(test, feature = "fault-injection"))]
        SERVED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Runs the self-test of this implementation. If the probe is false it
    /// returns `None` and does not call `check`. Otherwise it hands `check`
    /// the block encryption and the block decryption, which compute whatever
    /// [`tested`] says, records the implementation as tested when `check`
    /// returns `true`, and returns the result of `check`.
    ///
    /// For the power-up self-test of `oxicrypt-aes` alone. A `check` that
    /// compares nothing would let an untested implementation serve.
    #[doc(hidden)]
    pub fn self_test(check: impl FnOnce(BlockFunction, BlockFunction) -> bool) -> Option<bool> {
        if !available() {
            return None;
        }
        let passed = check(encrypt, decrypt);
        if passed {
            // It fails when an earlier self-test already recorded the state.
            let _ = STATE.compare_exchange(AVAILABLE, TESTED, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(passed)
    }

    /// The calls of [`encrypt_block`] and [`decrypt_block`] in this process
    /// that did the work. The calls a self-test makes are not among them.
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
        leaf1_ecx: u32,
        leaf1_edx: u32,
    }

    /// Leaf 1, EDX.
    #[cfg(target_arch = "x86_64")]
    const SSE2: u32 = 1 << 26;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const AES: u32 = 1 << 25;

    /// Whether `words` are those of a processor with the instructions. They
    /// use the SSE registers alone, which every x86-64 operating system saves
    /// and restores, so it needs no word of the operating system.
    #[cfg(target_arch = "x86_64")]
    const fn has_instructions(words: FeatureWords) -> bool {
        words.leaf1_edx & SSE2 != 0 && words.leaf1_ecx & AES != 0
    }

    /// Reads the words through `cpuid`, which reads sub-leaf 0 of the leaf it
    /// is given. Every x86-64 processor has leaf 1.
    #[cfg(target_arch = "x86_64")]
    fn read_words(cpuid: impl Fn(u32) -> CpuidResult) -> FeatureWords {
        let leaf1 = cpuid(1);
        FeatureWords {
            leaf1_ecx: leaf1.ecx,
            leaf1_edx: leaf1.edx,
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

    /// Whether `rk` is a key schedule of `nr` rounds (FIPS 197 §5, Table 3):
    /// 10, 12 or 14 rounds, and one round key more than rounds.
    // `nr` is at most 14 where the arithmetic runs.
    #[allow(clippy::arithmetic_side_effects)]
    fn schedule_shape_ok(rk: &[u8], nr: usize) -> bool {
        matches!(nr, 10 | 12 | 14) && rk.len() == 16 * (nr + 1)
    }

    /// The block encryption, whatever the state. Its two callers reach it only
    /// after the probe has answered `true`. It leaves `block` as it is when
    /// the schedule is of another shape.
    #[cfg(target_arch = "x86_64")]
    fn encrypt(rk: &[u8], nr: usize, block: &mut [u8; 16]) {
        if schedule_shape_ok(rk, nr) {
            // SAFETY: `encrypt_on_aes_instructions` needs a processor with AES
            // and SSE2. `encrypt_block` calls this function in the state
            // `TESTED`, and `self_test` hands it out after `available`
            // returned `true`. Both states follow only a probe that found the
            // two, and a processor does not lose them.
            unsafe { encrypt_on_aes_instructions(rk.as_chunks::<16>().0, block) }
        }
    }

    /// The block decryption, as [`encrypt`] is the encryption.
    #[cfg(target_arch = "x86_64")]
    fn decrypt(rk: &[u8], nr: usize, block: &mut [u8; 16]) {
        if schedule_shape_ok(rk, nr) {
            // SAFETY: `decrypt_on_aes_instructions` needs a processor with AES
            // and SSE2. `decrypt_block` calls this function in the state
            // `TESTED`, and `self_test` hands it out after `available`
            // returned `true`. Both states follow only a probe that found the
            // two, and a processor does not lose them.
            unsafe { decrypt_on_aes_instructions(rk.as_chunks::<16>().0, block) }
        }
    }

    /// Never called: the probe is `false` on this architecture.
    #[cfg(not(target_arch = "x86_64"))]
    fn encrypt(_rk: &[u8], _nr: usize, _block: &mut [u8; 16]) {}

    /// Never called: the probe is `false` on this architecture.
    #[cfg(not(target_arch = "x86_64"))]
    fn decrypt(_rk: &[u8], _nr: usize, _block: &mut [u8; 16]) {}

    /// Every named intermediate of one block encryption or decryption,
    /// zeroized when it drops.
    #[cfg(target_arch = "x86_64")]
    struct BlockWorking {
        /// The state (FIPS 197 §3.4).
        state: [__m128i; 1],
        /// The key of the current round.
        key: [__m128i; 1],
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for BlockWorking {
        #[inline]
        fn drop(&mut self) {
            oxicrypt_zeroize::zeroize_m128(&mut self.state);
            oxicrypt_zeroize::zeroize_m128(&mut self.key);
            #[cfg(test)]
            tests::count_wipe(self);
        }
    }

    /// Half `i` of `bytes`, as a lane.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    fn half(bytes: &[u8; 16], i: usize) -> u64 {
        u64::from_le_bytes(bytes.as_chunks::<8>().0[i])
    }

    /// Loads `bytes`, the first in the lowest byte of the vector.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[target_feature(enable = "aes,sse2")]
    fn load(to: &mut __m128i, bytes: &[u8; 16]) {
        *to = _mm_set_epi64x(half(bytes, 1) as i64, half(bytes, 0) as i64);
    }

    /// Stores `from` in `bytes`, the lowest byte of the vector first.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[target_feature(enable = "aes,sse2")]
    fn store(from: &__m128i, bytes: &mut [u8; 16]) {
        bytes.as_chunks_mut::<8>().0[0] = _mm_cvtsi128_si64(*from).to_le_bytes();
        bytes.as_chunks_mut::<8>().0[1] =
            _mm_cvtsi128_si64(_mm_unpackhi_epi64(*from, *from)).to_le_bytes();
    }

    /// The cipher of FIPS 197 §5.1 over the round keys `rk`, of which there
    /// is one more than rounds.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes,sse2")]
    fn encrypt_on_aes_instructions(rk: &[[u8; 16]], block: &mut [u8; 16]) {
        let mut s = BlockWorking {
            state: [_mm_setzero_si128(); 1],
            key: [_mm_setzero_si128(); 1],
        };
        load(&mut s.state[0], block);
        load(&mut s.key[0], &rk[0]);
        s.state[0] = _mm_xor_si128(s.state[0], s.key[0]);
        let mut round: usize = 1;
        while round < rk.len() - 1 {
            load(&mut s.key[0], &rk[round]);
            s.state[0] = _mm_aesenc_si128(s.state[0], s.key[0]);
            round += 1;
        }
        load(&mut s.key[0], &rk[rk.len() - 1]);
        s.state[0] = _mm_aesenclast_si128(s.state[0], s.key[0]);
        store(&s.state[0], block);
    }

    /// The equivalent inverse cipher of FIPS 197 §5.3.5 over the round keys
    /// `rk` of the cipher.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "aes,sse2")]
    fn decrypt_on_aes_instructions(rk: &[[u8; 16]], block: &mut [u8; 16]) {
        let mut s = BlockWorking {
            state: [_mm_setzero_si128(); 1],
            key: [_mm_setzero_si128(); 1],
        };
        load(&mut s.state[0], block);
        load(&mut s.key[0], &rk[rk.len() - 1]);
        s.state[0] = _mm_xor_si128(s.state[0], s.key[0]);
        let mut round: usize = rk.len() - 2;
        while round > 0 {
            load(&mut s.key[0], &rk[round]);
            s.key[0] = _mm_aesimc_si128(s.key[0]);
            s.state[0] = _mm_aesdec_si128(s.state[0], s.key[0]);
            round -= 1;
        }
        load(&mut s.key[0], &rk[0]);
        s.state[0] = _mm_aesdeclast_si128(s.state[0], s.key[0]);
        store(&s.state[0], block);
    }

    #[cfg(test)]
    mod tests;
}

pub mod pclmul {
    //! The GHASH multiplication on the carry-less multiplication of x86-64
    //! (PCLMULQDQ, SSSE3 and SSE2). On another architecture the probe is the
    //! constant `false`.
    //!
    //! The lint allows cover the reinterpretation of `u64` values as the
    //! `i64` lanes the intrinsics take, and constant indices.
    #![cfg_attr(
        target_arch = "x86_64",
        allow(
            clippy::cast_possible_wrap,
            clippy::cast_sign_loss,
            clippy::indexing_slicing
        )
    )]

    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{
        __cpuid_count, __m128i, _mm_clmulepi64_si128, _mm_cvtsi128_si64, _mm_set_epi8,
        _mm_set_epi64x, _mm_setzero_si128, _mm_shuffle_epi8, _mm_slli_epi32, _mm_slli_si128,
        _mm_srli_epi32, _mm_srli_si128, _mm_unpackhi_epi64, _mm_xor_si128, CpuidResult,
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

    /// The multiplication: two factors and their product, as [`ghash_mul`]
    /// takes them.
    type Multiplication = fn(&[u8; 16], &[u8; 16], &mut [u8; 16]);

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

    /// Writes the product of `x` and `y` in the field of GCM (SP 800-38D
    /// §6.3) to `out` and returns `true`, once [`tested`] is true.
    ///
    /// Until then it returns `false` with `out` untouched, and the caller runs
    /// another implementation.
    #[must_use]
    pub fn ghash_mul(x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) -> bool {
        if !tested() {
            return false;
        }
        multiply(x, y, out);
        #[cfg(any(test, feature = "fault-injection"))]
        SERVED.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Runs the self-test of this implementation. If the probe is false it
    /// returns `None` and does not call `check`. Otherwise it hands `check`
    /// the multiplication, which computes whatever [`tested`] says, records
    /// the implementation as tested when `check` returns `true`, and returns
    /// the result of `check`.
    ///
    /// For the power-up self-test of `oxicrypt-aes` alone. A `check` that
    /// compares nothing would let an untested implementation serve.
    #[doc(hidden)]
    pub fn self_test(check: impl FnOnce(Multiplication) -> bool) -> Option<bool> {
        if !available() {
            return None;
        }
        let passed = check(multiply);
        if passed {
            // It fails when an earlier self-test already recorded the state.
            let _ = STATE.compare_exchange(AVAILABLE, TESTED, Ordering::Relaxed, Ordering::Relaxed);
        }
        Some(passed)
    }

    /// The calls of [`ghash_mul`] in this process that did the work. The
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
        leaf1_ecx: u32,
        leaf1_edx: u32,
    }

    /// Leaf 1, EDX.
    #[cfg(target_arch = "x86_64")]
    const SSE2: u32 = 1 << 26;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const PCLMULQDQ: u32 = 1 << 1;
    /// Leaf 1, ECX.
    #[cfg(target_arch = "x86_64")]
    const SSSE3: u32 = 1 << 9;

    /// Whether `words` are those of a processor with the instructions. They
    /// use the SSE registers alone, which every x86-64 operating system saves
    /// and restores, so it needs no word of the operating system.
    #[cfg(target_arch = "x86_64")]
    const fn has_instructions(words: FeatureWords) -> bool {
        words.leaf1_edx & SSE2 != 0
            && words.leaf1_ecx & PCLMULQDQ != 0
            && words.leaf1_ecx & SSSE3 != 0
    }

    /// Reads the words through `cpuid`, which reads sub-leaf 0 of the leaf it
    /// is given. Every x86-64 processor has leaf 1.
    #[cfg(target_arch = "x86_64")]
    fn read_words(cpuid: impl Fn(u32) -> CpuidResult) -> FeatureWords {
        let leaf1 = cpuid(1);
        FeatureWords {
            leaf1_ecx: leaf1.ecx,
            leaf1_edx: leaf1.edx,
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

    /// The multiplication, whatever the state. Its two callers reach it only
    /// after the probe has answered `true`.
    #[cfg(target_arch = "x86_64")]
    fn multiply(x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) {
        // SAFETY: `multiply_on_pclmulqdq` needs a processor with PCLMULQDQ,
        // SSSE3 and SSE2. `ghash_mul` calls this function in the state
        // `TESTED`, and `self_test` hands it out after `available` returned
        // `true`. Both states follow only a probe that found the three, and a
        // processor does not lose them.
        unsafe { multiply_on_pclmulqdq(x, y, out) }
    }

    /// Never called: the probe is `false` on this architecture.
    #[cfg(not(target_arch = "x86_64"))]
    fn multiply(_x: &[u8; 16], _y: &[u8; 16], _out: &mut [u8; 16]) {}

    /// Every named intermediate of one multiplication, zeroized when it
    /// drops.
    #[cfg(target_arch = "x86_64")]
    struct ProductWorking {
        /// The factors, the bytes of each reversed.
        factors: [__m128i; 2],
        /// The low and the high half of the product.
        product: [__m128i; 2],
        /// The middle term, then the bits a shift carries between lanes, then
        /// those of the reduction.
        carry: [__m128i; 2],
    }

    #[cfg(target_arch = "x86_64")]
    impl Drop for ProductWorking {
        #[inline]
        fn drop(&mut self) {
            oxicrypt_zeroize::zeroize_m128(&mut self.factors);
            oxicrypt_zeroize::zeroize_m128(&mut self.product);
            oxicrypt_zeroize::zeroize_m128(&mut self.carry);
            #[cfg(test)]
            tests::count_wipe(self);
        }
    }

    /// Half `i` of `bytes`, as a lane.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    fn half(bytes: &[u8; 16], i: usize) -> u64 {
        u64::from_le_bytes(bytes.as_chunks::<8>().0[i])
    }

    /// Reverses the bytes of `v`.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    fn reverse(v: &mut __m128i) {
        *v = _mm_shuffle_epi8(
            *v,
            _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
        );
    }

    /// Loads `bytes`, the first in the highest byte of the vector.
    #[cfg(target_arch = "x86_64")]
    #[inline]
    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    fn load_reversed(to: &mut __m128i, bytes: &[u8; 16]) {
        *to = _mm_set_epi64x(half(bytes, 1) as i64, half(bytes, 0) as i64);
        reverse(to);
    }

    /// The product of two elements of the field of GCM, by the algorithm of
    /// Gueron and Kounavis, "Intel Carry-Less Multiplication Instruction and
    /// its Usage for Computing the GCM Mode", revision 2.02, Figure 5.
    ///
    /// GCM takes bit 7 of byte 0 as the coefficient of `x^0` (SP 800-38D
    /// §6.3), and the instruction takes bit i of a register as that of `x^i`.
    /// With the bytes reversed, bit 127 is the coefficient of `x^0`: the
    /// product of two such registers is one bit short of the wanted one, and
    /// is shifted left before it is reduced modulo `x^128 + x^7 + x^2 + x + 1`.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "pclmulqdq,ssse3,sse2")]
    fn multiply_on_pclmulqdq(x: &[u8; 16], y: &[u8; 16], out: &mut [u8; 16]) {
        let mut s = ProductWorking {
            factors: [_mm_setzero_si128(); 2],
            product: [_mm_setzero_si128(); 2],
            carry: [_mm_setzero_si128(); 2],
        };
        load_reversed(&mut s.factors[0], x);
        load_reversed(&mut s.factors[1], y);

        // The four half products, the middle two over both halves.
        s.carry[0] = _mm_xor_si128(
            _mm_clmulepi64_si128::<0x10>(s.factors[0], s.factors[1]),
            _mm_clmulepi64_si128::<0x01>(s.factors[0], s.factors[1]),
        );
        s.product[0] = _mm_xor_si128(
            _mm_clmulepi64_si128::<0x00>(s.factors[0], s.factors[1]),
            _mm_slli_si128::<8>(s.carry[0]),
        );
        s.product[1] = _mm_xor_si128(
            _mm_clmulepi64_si128::<0x11>(s.factors[0], s.factors[1]),
            _mm_srli_si128::<8>(s.carry[0]),
        );

        // The shift left by one bit, over the lanes of both halves.
        s.carry[0] = _mm_srli_epi32::<31>(s.product[0]);
        s.carry[1] = _mm_srli_epi32::<31>(s.product[1]);
        s.product[0] = _mm_xor_si128(
            _mm_slli_epi32::<1>(s.product[0]),
            _mm_slli_si128::<4>(s.carry[0]),
        );
        s.product[1] = _mm_xor_si128(
            _mm_xor_si128(
                _mm_slli_epi32::<1>(s.product[1]),
                _mm_slli_si128::<4>(s.carry[1]),
            ),
            _mm_srli_si128::<12>(s.carry[0]),
        );

        // The first phase of the reduction.
        s.carry[0] = _mm_xor_si128(
            _mm_xor_si128(
                _mm_slli_epi32::<31>(s.product[0]),
                _mm_slli_epi32::<30>(s.product[0]),
            ),
            _mm_slli_epi32::<25>(s.product[0]),
        );
        s.carry[1] = _mm_srli_si128::<4>(s.carry[0]);
        s.product[0] = _mm_xor_si128(s.product[0], _mm_slli_si128::<12>(s.carry[0]));

        // The second phase, and the reduced value into the high half.
        s.carry[1] = _mm_xor_si128(
            _mm_xor_si128(
                _mm_xor_si128(
                    _mm_srli_epi32::<1>(s.product[0]),
                    _mm_srli_epi32::<2>(s.product[0]),
                ),
                _mm_srli_epi32::<7>(s.product[0]),
            ),
            s.carry[1],
        );
        s.product[1] = _mm_xor_si128(s.product[1], _mm_xor_si128(s.product[0], s.carry[1]));

        reverse(&mut s.product[1]);
        out.as_chunks_mut::<8>().0[0] = _mm_cvtsi128_si64(s.product[1]).to_le_bytes();
        out.as_chunks_mut::<8>().0[1] =
            _mm_cvtsi128_si64(_mm_unpackhi_epi64(s.product[1], s.product[1])).to_le_bytes();
    }

    #[cfg(test)]
    mod tests;
}
