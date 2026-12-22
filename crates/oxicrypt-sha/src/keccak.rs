//! Keccak-f\[1600\] and the sponge construction of FIPS 202 §4, used by
//! SHA-3 and, in `oxicrypt-xof`, by SHAKE and the SP 800-185 functions.
//!
//! The module is `pub` so that `oxicrypt-xof` and `oxicrypt-ml-dsa` can use
//! [`Sponge`] and [`Sponge4`], and `#[doc(hidden)]` because it is outside
//! the module's service interface: it has no stability guarantee across
//! crate versions. Another crate builds a sponge only through the guarded
//! constructors.
//!
//! The lint allows cover the lane arithmetic of FIPS 202, whose bounds are
//! constants or the rate offset, never above the rate.
#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::needless_range_loop,
    clippy::integer_division
)]

use crate::refusal::{Refusal, admit_absorb};
use oxicrypt_module::{Error, SelfTestStarted, require_self_test_started};

/// Width of the Keccak state, in lanes. Each lane is a `u64`.
pub const LANES: usize = 25;

/// Number of rounds in Keccak-f\[1600\].
pub const ROUNDS: usize = 24;

/// Round constants RC from FIPS 202 §3.2.5.
const RC: [u64; ROUNDS] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

/// ρ-step rotation offsets, indexed by `x + 5*y`, from FIPS 202 §3.2.2.
const RHO: [u32; LANES] = [
    0, 1, 62, 28, 27, //
    36, 44, 6, 55, 20, //
    3, 10, 43, 25, 39, //
    41, 45, 15, 21, 8, //
    18, 2, 61, 56, 14, //
];

/// Every named intermediate of one permutation, zeroized when it drops.
struct Scratch {
    /// The column parities C of θ.
    c: [u64; 5],
    /// The column corrections D of θ.
    d: [u64; 5],
    /// The state after ρ and π.
    b: [u64; LANES],
}

impl Drop for Scratch {
    fn drop(&mut self) {
        oxicrypt_zeroize::zeroize_u64(&mut self.c);
        oxicrypt_zeroize::zeroize_u64(&mut self.d);
        oxicrypt_zeroize::zeroize_u64(&mut self.b);
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::KeccakScratch,
            self.c.iter().chain(&self.d).chain(&self.b).all(|w| *w == 0),
        );
    }
}

/// Keccak-f\[1600\] permutation, in place (FIPS 202 §3.2 and §3.4).
pub fn keccak_f1600(state: &mut [u64; LANES]) {
    #[cfg(any(test, feature = "fault-injection"))]
    crate::seam::count_calls(crate::seam::Function::Keccak, 1);

    let mut s = Scratch {
        c: [0; 5],
        d: [0; 5],
        b: [0; LANES],
    };
    for rc in RC {
        // θ
        for x in 0..5 {
            s.c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            s.d[x] = s.c[(x + 4) % 5] ^ s.c[(x + 1) % 5].rotate_left(1);
        }
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] ^= s.d[x];
            }
        }

        // ρ and π: B[y, 2x + 3y] = rot(A[x, y], r[x, y])
        for y in 0..5 {
            for x in 0..5 {
                s.b[y + 5 * ((2 * x + 3 * y) % 5)] = state[x + 5 * y].rotate_left(RHO[x + 5 * y]);
            }
        }

        // χ
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    s.b[x + 5 * y] ^ ((!s.b[((x + 1) % 5) + 5 * y]) & s.b[((x + 2) % 5) + 5 * y]);
            }
        }

        // ι
        state[0] ^= rc;
    }
}

/// Where a sponge is in its one order of calls.
#[derive(Clone, Copy)]
enum Phase {
    Absorbing,
    Squeezing,
    Refused(Refusal),
}

impl Phase {
    /// Why a squeeze is refused in this phase, if it is.
    const fn squeeze_refusal(self) -> Option<Refusal> {
        match self {
            Self::Absorbing => Some(Refusal::Input),
            Self::Squeezing => None,
            Self::Refused(why) => Some(why),
        }
    }

    /// The refused phase, keeping the first reason.
    const fn refused(self, why: Refusal) -> Self {
        match self {
            Self::Refused(first) => Self::Refused(first),
            _ => Self::Refused(why),
        }
    }
}

/// Whether `rate` is a whole number of lanes that leaves a capacity.
const fn rate_is_valid(rate: usize) -> bool {
    rate.is_multiple_of(8) && rate > 0 && rate < 8 * LANES
}

// ------------------------------------------------------------------------
// Sponge
// ------------------------------------------------------------------------

/// SPONGE\[KECCAK-p\[1600,24\], pad10*1, r\] (FIPS 202 §4) with a rate of
/// `RATE_BYTES` bytes.
///
/// The calls come in one order: [`absorb`](Self::absorb) any number of
/// times, [`finalize`](Self::finalize) once, [`squeeze`](Self::squeeze) any
/// number of times. A call out of order zeroizes the state and refuses the
/// sponge.
///
/// `RATE_BYTES` is a multiple of 8, above 0 and below 200; another rate does
/// not compile.
#[derive(Clone)]
pub struct Sponge<const RATE_BYTES: usize> {
    state: [u64; LANES],
    /// Bytes absorbed or squeezed since the last permutation.
    offset: usize,
    phase: Phase,
}

impl<const RATE_BYTES: usize> Sponge<RATE_BYTES> {
    /// Creates a fresh sponge for another algorithm crate that composes it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
    /// admits the call.
    #[doc(hidden)]
    pub fn new_internal() -> Result<Self, Error> {
        require_self_test_started()?;
        Ok(Self::new())
    }

    /// [`Self::new_internal`] for a caller holding proof that the module's
    /// self-tests have started, such as a worker thread of a call that
    /// checked the module state once at its own entry point.
    #[doc(hidden)]
    #[must_use]
    pub const fn new_with(_started: &SelfTestStarted) -> Self {
        Self::new()
    }

    /// A fresh sponge, once a gate or guard has passed.
    #[must_use]
    pub(crate) const fn new() -> Self {
        const {
            assert!(
                rate_is_valid(RATE_BYTES),
                "the rate is not a multiple of 8 between 8 and 192"
            );
        }
        Self {
            state: [0u64; LANES],
            offset: 0,
            phase: Phase::Absorbing,
        }
    }

    /// Absorbs `data`.
    ///
    /// Outside the operational and self-test states, or after
    /// [`finalize`](Self::finalize), it permutes nothing, zeroizes the state
    /// and refuses the sponge.
    pub fn absorb(&mut self, data: &[u8]) {
        if let Err(why) = admit_absorb() {
            self.refuse(why);
            return;
        }
        if !matches!(self.phase, Phase::Absorbing) {
            self.refuse(Refusal::Input);
            return;
        }
        for &byte in data {
            xor_byte(&mut self.state, self.offset, byte);
            self.offset += 1;
            if self.offset == RATE_BYTES {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
        }
    }

    /// Pads with pad10*1 behind the domain byte (0x06 for SHA-3, 0x1f for
    /// SHAKE; FIPS 202 §B.2) and permutes. A second call zeroizes the state
    /// and refuses the sponge.
    pub fn finalize(&mut self, domain: u8) {
        if !matches!(self.phase, Phase::Absorbing) {
            self.refuse(Refusal::Input);
            return;
        }
        xor_byte(&mut self.state, self.offset, domain);
        xor_byte(&mut self.state, RATE_BYTES - 1, 0x80);
        keccak_f1600(&mut self.state);
        self.offset = 0;
        self.phase = Phase::Squeezing;
    }

    /// Writes the next `out.len()` bytes of output into `out`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] before [`finalize`](Self::finalize)
    /// or after a call out of order, and [`Error::NotOperational`] when an
    /// absorb found the module outside the operational and self-test
    /// states. `out` is then unchanged and the state zeroized.
    pub fn squeeze(&mut self, mut out: &mut [u8]) -> Result<(), Error> {
        self.check_squeezing()?;
        while !out.is_empty() {
            if self.offset == RATE_BYTES {
                keccak_f1600(&mut self.state);
                self.offset = 0;
            }
            let (now, rest) = out.split_at_mut(out.len().min(RATE_BYTES - self.offset));
            for byte in now {
                *byte = read_byte(&self.state, self.offset);
                self.offset += 1;
            }
            out = rest;
        }
        Ok(())
    }

    /// Refuses the sponge unless it is squeezing.
    pub(crate) fn check_squeezing(&mut self) -> Result<(), Error> {
        match self.phase.squeeze_refusal() {
            None => Ok(()),
            Some(why) => {
                self.refuse(why);
                Err(why.error())
            }
        }
    }

    /// Whether an earlier call refused the sponge, for a type that keeps
    /// message bytes of its own beside it.
    #[doc(hidden)]
    #[must_use]
    pub const fn is_refused(&self) -> bool {
        matches!(self.phase, Phase::Refused(_))
    }

    /// Zeroizes the state where it lies and refuses the sponge.
    pub(crate) fn refuse(&mut self, why: Refusal) {
        self.wipe();
        self.offset = 0;
        self.phase = self.phase.refused(why);
    }

    fn wipe(&mut self) {
        oxicrypt_zeroize::zeroize_u64(&mut self.state);
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Object,
            crate::seam::Inspect::reads_zero(self),
        );
    }
}

impl<const RATE_BYTES: usize> Drop for Sponge<RATE_BYTES> {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl<const RATE_BYTES: usize> crate::seam::Inspect for Sponge<RATE_BYTES> {
    fn chaining(&self) -> std::vec::Vec<u8> {
        self.state.iter().flat_map(|w| w.to_le_bytes()).collect()
    }
    fn buffer(&self) -> std::vec::Vec<u8> {
        std::vec::Vec::new()
    }
    fn fill(&self) -> usize {
        self.offset
    }
    fn counted(&self) -> u64 {
        0
    }
}

/// XORs `byte` into byte `pos` of the rate.
#[inline]
fn xor_byte(state: &mut [u64; LANES], pos: usize, byte: u8) {
    state[pos / 8] ^= u64::from(byte) << ((pos % 8) * 8);
}

/// Byte `pos` of the rate.
#[inline]
fn read_byte(state: &[u64; LANES], pos: usize) -> u8 {
    ((state[pos / 8] >> ((pos % 8) * 8)) & 0xff) as u8
}

// ------------------------------------------------------------------------
// Batched 4-way sponge
// ------------------------------------------------------------------------

/// Four [`Sponge`]s over inputs of one length and outputs of one length,
/// permuted together. The output equals that of four separate sponges.
///
/// With the `accel-keccak` feature the four-way permutation runs
/// `oxicrypt-keccak-accel` (AVX2) when CPUID reports support.
///
/// The calls come in the order of [`Sponge`]. A call out of order, or slices
/// of unequal length, zeroizes the four states and refuses the object.
#[derive(Clone)]
pub struct Sponge4<const RATE_BYTES: usize> {
    states: [[u64; LANES]; 4],
    /// Bytes absorbed or squeezed since the last permutation, the same for
    /// the four states.
    offset: usize,
    phase: Phase,
}

impl<const RATE_BYTES: usize> Sponge4<RATE_BYTES> {
    /// Creates four fresh sponges for another algorithm crate that batches
    /// SHAKE through them.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotOperational`] unless [`require_self_test_started`]
    /// admits the call.
    #[doc(hidden)]
    pub fn new_internal() -> Result<Self, Error> {
        require_self_test_started()?;
        Ok(Self::new())
    }

    /// [`Self::new_internal`] for a caller holding proof that the module's
    /// self-tests have started, such as a worker thread of a call that
    /// checked the module state once at its own entry point.
    #[doc(hidden)]
    #[must_use]
    pub const fn new_with(_started: &SelfTestStarted) -> Self {
        Self::new()
    }

    /// Four fresh sponges, once a gate or guard has passed.
    #[must_use]
    pub(crate) const fn new() -> Self {
        const {
            assert!(
                rate_is_valid(RATE_BYTES),
                "the rate is not a multiple of 8 between 8 and 192"
            );
        }
        Self {
            states: [[0u64; LANES]; 4],
            offset: 0,
            phase: Phase::Absorbing,
        }
    }

    /// Absorbs `inputs[i]` into sponge `i`. The four slices have one length.
    ///
    /// Outside the operational and self-test states, after
    /// [`finalize_4`](Self::finalize_4) or with slices of unequal length, it
    /// permutes nothing, zeroizes the four states and refuses the object.
    pub fn absorb_4(&mut self, inputs: [&[u8]; 4]) {
        if let Err(why) = admit_absorb() {
            self.refuse(why);
            return;
        }
        let len = inputs[0].len();
        if !matches!(self.phase, Phase::Absorbing) || inputs.iter().any(|s| s.len() != len) {
            self.refuse(Refusal::Input);
            return;
        }
        for pos in 0..len {
            for stream in 0..4 {
                xor_byte(&mut self.states[stream], self.offset, inputs[stream][pos]);
            }
            self.offset += 1;
            if self.offset == RATE_BYTES {
                self.permute4();
                self.offset = 0;
            }
        }
    }

    /// Pads each sponge as [`Sponge::finalize`] does and permutes. A second
    /// call zeroizes the four states and refuses the object.
    pub fn finalize_4(&mut self, domain: u8) {
        if !matches!(self.phase, Phase::Absorbing) {
            self.refuse(Refusal::Input);
            return;
        }
        for state in &mut self.states {
            xor_byte(state, self.offset, domain);
            xor_byte(state, RATE_BYTES - 1, 0x80);
        }
        self.permute4();
        self.offset = 0;
        self.phase = Phase::Squeezing;
    }

    /// Writes the next output bytes of sponge `i` into `outs[i]`. The four
    /// slices have one length.
    ///
    /// Out of order, or with slices of unequal length, it zeroizes the four
    /// states, fills every slice with zeros, refuses the object and puts the
    /// module in its error state.
    // By value: writing through each `&mut [u8]` needs ownership of the array.
    #[allow(clippy::needless_pass_by_value)]
    pub fn squeeze_4(&mut self, mut outs: [&mut [u8]; 4]) {
        let len = outs[0].len();
        let refusal = self.phase.squeeze_refusal().or_else(|| {
            outs.iter()
                .any(|o| o.len() != len)
                .then_some(Refusal::Input)
        });
        if let Some(why) = refusal {
            self.refuse(why);
            for out in &mut outs {
                oxicrypt_zeroize::zeroize(out);
            }
            oxicrypt_module::enter_error_state("sponge call order");
            return;
        }
        for pos in 0..len {
            if self.offset == RATE_BYTES {
                self.permute4();
                self.offset = 0;
            }
            for stream in 0..4 {
                outs[stream][pos] = read_byte(&self.states[stream], self.offset);
            }
            self.offset += 1;
        }
    }

    /// Permutes the four states.
    #[inline]
    fn permute4(&mut self) {
        // Returns `false` with the states untouched on a processor without
        // AVX2.
        #[cfg(feature = "accel-keccak")]
        if oxicrypt_keccak_accel::keccak_f1600_x4(&mut self.states) {
            #[cfg(any(test, feature = "fault-injection"))]
            crate::seam::count_calls(crate::seam::Function::Keccak, 4);
            return;
        }
        for state in &mut self.states {
            keccak_f1600(state);
        }
    }

    fn refuse(&mut self, why: Refusal) {
        self.wipe();
        self.offset = 0;
        self.phase = self.phase.refused(why);
    }

    fn wipe(&mut self) {
        for state in &mut self.states {
            oxicrypt_zeroize::zeroize_u64(state);
        }
        #[cfg(any(test, feature = "fault-injection"))]
        crate::seam::count_wipe(
            crate::seam::Wipe::Object,
            crate::seam::Inspect::reads_zero(self),
        );
    }
}

impl<const RATE_BYTES: usize> Drop for Sponge4<RATE_BYTES> {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(any(test, feature = "fault-injection"))]
impl<const RATE_BYTES: usize> crate::seam::Inspect for Sponge4<RATE_BYTES> {
    fn chaining(&self) -> std::vec::Vec<u8> {
        self.states
            .iter()
            .flatten()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }
    fn buffer(&self) -> std::vec::Vec<u8> {
        std::vec::Vec::new()
    }
    fn fill(&self) -> usize {
        self.offset
    }
    fn counted(&self) -> u64 {
        0
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{Sponge, Sponge4};
    use crate::common::{ensure_initialized, isolated};
    use crate::seam::Inspect;
    use oxicrypt_module::{Error, State, enter_error_state};
    use std::vec::Vec;

    const RATE: usize = 136;

    /// The phases a sponge can be put in.
    #[derive(Clone, Copy, Debug)]
    enum At {
        Absorbing,
        Squeezing,
        Refused,
    }

    fn sponge_at(phase: At) -> Sponge<RATE> {
        let mut sp = Sponge::<RATE>::new();
        sp.absorb(b"sponge phases");
        match phase {
            At::Absorbing => {}
            At::Squeezing => sp.finalize(0x1f),
            At::Refused => {
                sp.finalize(0x1f);
                sp.finalize(0x1f);
            }
        }
        sp
    }

    /// Requires `sp` to be zeroized and to refuse a squeeze with `error`.
    fn assert_refused(mut sp: Sponge<RATE>, error: Error) {
        assert!(sp.reads_zero());
        let mut out = [0x5a; 40];
        assert_eq!(sp.squeeze(&mut out), Err(error));
        assert_eq!(out, [0x5a; 40]);
        assert!(sp.reads_zero());
    }

    #[test]
    fn sponge_phases() {
        ensure_initialized();
        let mut pairs = 0;
        for phase in [At::Absorbing, At::Squeezing, At::Refused] {
            // absorb
            let mut sp = sponge_at(phase);
            sp.absorb(b"more");
            if matches!(phase, At::Absorbing) {
                assert!(!sp.reads_zero());
                sp.finalize(0x1f);
                assert_eq!(sp.squeeze(&mut [0; 40]), Ok(()));
            } else {
                assert_refused(sp, Error::InvalidInput);
            }
            pairs += 1;

            // finalize
            let mut sp = sponge_at(phase);
            sp.finalize(0x1f);
            if matches!(phase, At::Absorbing) {
                assert_eq!(sp.squeeze(&mut [0; 40]), Ok(()));
            } else {
                assert_refused(sp, Error::InvalidInput);
            }
            pairs += 1;

            // squeeze
            let mut sp = sponge_at(phase);
            if matches!(phase, At::Squeezing) {
                assert_eq!(sp.squeeze(&mut []), Ok(()));
                assert_eq!(sp.squeeze(&mut [0; 40]), Ok(()));
            } else {
                assert_eq!(sp.squeeze(&mut []), Err(Error::InvalidInput), "{phase:?}");
                assert_refused(sp, Error::InvalidInput);
            }
            pairs += 1;
        }
        assert_eq!(pairs, 9);

        // SHAKE256 of the empty string (NIST SHA-3 examples).
        let mut sp = Sponge::<RATE>::new();
        sp.absorb(&[]);
        sp.finalize(0x1f);
        let mut out = [0u8; 32];
        sp.squeeze(&mut out).unwrap();
        assert_eq!(
            out.to_vec(),
            crate::common::hex("46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")
        );

        isolated(module_path!(), "sponge_phases", || {
            ensure_initialized();
            let mut sp = sponge_at(At::Absorbing);
            enter_error_state("test");
            sp.absorb(b"more");
            assert_refused(
                sp,
                Error::NotOperational {
                    current: State::Error,
                },
            );
        });
    }

    /// splitmix64, for reproducible inputs.
    fn fill(seed: &mut u64, buf: &mut [u8]) {
        for b in buf {
            *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = *seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *b = ((z ^ (z >> 31)) & 0xff) as u8;
        }
    }

    /// Compares [`Sponge4`] with four [`Sponge`]s over input lengths either
    /// side of the rate and outputs of up to three rates.
    fn sponge4_equals_4x_single<const R: usize>(mut seed: u64) {
        ensure_initialized();
        for domain in [0x1f, 0x06] {
            for in_len in [0, 1, R - 1, R, R + 5, 2 * R + 3] {
                for out_len in [1, R, 3 * R + 7] {
                    let inputs: [Vec<u8>; 4] = core::array::from_fn(|_| {
                        let mut input = std::vec![0u8; in_len];
                        fill(&mut seed, &mut input);
                        input
                    });
                    let single = inputs.each_ref().map(|input| {
                        let mut out = std::vec![0u8; out_len];
                        let mut sp = Sponge::<R>::new();
                        sp.absorb(input);
                        sp.finalize(domain);
                        sp.squeeze(&mut out).unwrap();
                        out
                    });

                    let mut batch: [Vec<u8>; 4] = core::array::from_fn(|_| std::vec![0u8; out_len]);
                    let mut sp4 = Sponge4::<R>::new();
                    sp4.absorb_4(inputs.each_ref().map(Vec::as_slice));
                    sp4.finalize_4(domain);
                    sp4.squeeze_4(batch.each_mut().map(Vec::as_mut_slice));
                    assert_eq!(batch, single, "R={R} in_len={in_len} out_len={out_len}");
                }
            }
        }
    }

    #[test]
    fn sponge4_matches_4x_single() {
        sponge4_equals_4x_single::<168>(0x5301_4b45_0000_0001);
        sponge4_equals_4x_single::<136>(0x5301_4b45_0000_0002);
    }
}
