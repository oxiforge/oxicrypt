//! The four-way sponge against four single ones.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod common;

use common::{initialize_under, isolated_case};
use oxicrypt_module::Acceleration;
use oxicrypt_sha::keccak::{Sponge, Sponge4};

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

/// Compares [`Sponge4`] with four [`Sponge`]s over input lengths either side
/// of the rate and outputs of one byte, one rate and just over three rates.
fn sponge4_equals_4x_single<const R: usize>(mut seed: u64) {
    for domain in [0x1f, 0x06] {
        for in_len in [0, 1, R - 1, R, R + 5, 2 * R + 3] {
            for out_len in [1, R, 3 * R + 7] {
                let inputs: [Vec<u8>; 4] = core::array::from_fn(|_| {
                    let mut input = vec![0u8; in_len];
                    fill(&mut seed, &mut input);
                    input
                });
                let single = inputs.each_ref().map(|input| {
                    let mut out = vec![0u8; out_len];
                    let mut sp = Sponge::<R>::new_internal().unwrap();
                    sp.absorb(input);
                    sp.finalize(domain);
                    sp.squeeze(&mut out).unwrap();
                    out
                });

                let mut batch: [Vec<u8>; 4] = core::array::from_fn(|_| vec![0u8; out_len]);
                let mut sp4 = Sponge4::<R>::new_internal().unwrap();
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
    for (case, setting) in [("off", Acceleration::Off), ("on", Acceleration::On)] {
        isolated_case(module_path!(), "sponge4_matches_4x_single", case, || {
            initialize_under(setting);
            sponge4_equals_4x_single::<168>(0x5301_4b45_0000_0001);
            sponge4_equals_4x_single::<136>(0x5301_4b45_0000_0002);
        });
    }
}
