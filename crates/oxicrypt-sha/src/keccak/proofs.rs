//! The Kani proof of the sponge's position, run by
//! `cargo kani -p oxicrypt-sha`.

use super::{LANES, Phase, Refusal, Sponge, Sponge4, next_run, permute4, read_byte};

/// A lane that no rate reaches.
const COUNT: usize = LANES - 1;

/// Stands in for the permutation: counts its calls in [`COUNT`].
fn count_permutation(state: &mut [u64; LANES]) {
    state[COUNT] = state[COUNT].wrapping_add(1);
}

fn admitted() -> Result<(), Refusal> {
    Ok(())
}

/// Stands in for the wipe of a refused sponge, which no call here reaches.
fn no_wipe(_: &mut [u64]) {
    unreachable!();
}

/// Any four states, each with its count at 0.
fn any_states() -> [[u64; LANES]; 4] {
    let mut states: [[u64; LANES]; 4] = kani::any();
    for state in &mut states {
        state[COUNT] = 0;
    }
    states
}

/// Whether each of `states` was permuted once if `once`, or never.
fn permuted(states: &[[u64; LANES]], once: bool) -> bool {
    states.iter().all(|state| state[COUNT] == u64::from(once))
}

/// An absorb of no input or of one byte, by each sponge.
fn absorb_step<const R: usize>(states: &[[u64; LANES]; 4], input: &[[u8; 1]; 4]) {
    let (offset, bytes): (usize, usize) = kani::any();
    kani::assume(offset < R && bytes <= 1);
    let full = offset + bytes == R;
    let next = if full { 0 } else { offset + bytes };

    let mut one = Sponge::<R>::new();
    (one.state, one.offset) = (states[0], offset);
    one.absorb(&input[0][..bytes]);
    assert!(one.offset < R && one.offset == next);
    assert!(matches!(one.phase, Phase::Absorbing));
    assert!(permuted(&[one.state], full));
    core::mem::forget(one);

    let mut four = Sponge4::<R>::new();
    (four.states, four.offset) = (*states, offset);
    four.absorb_4(input.each_ref().map(|byte| &byte[..bytes]));
    assert!(four.offset < R && four.offset == next);
    assert!(matches!(four.phase, Phase::Absorbing));
    assert!(permuted(&four.states, full));
    core::mem::forget(four);
}

/// One run of a squeeze with any number of bytes left to write.
fn squeeze_step<const R: usize>(mut states: [[u64; LANES]; 4]) {
    let (spent, start, left): (bool, usize, usize) = kani::any();
    kani::assume(start < R && left > 0 && (!spent || start == 0));
    let mut phase = if spent {
        Phase::Spent
    } else {
        Phase::Squeezing
    };
    let mut offset = start;
    let run = next_run::<R>(&mut offset, &mut phase, left, || permute4(&mut states));

    let full = run.end == R;
    assert!(run.start == start && run.len() == left.min(R - start));
    assert!(offset < R && offset == if full { 0 } else { run.end });
    assert!(matches!(phase, Phase::Spent) == full);
    assert!(matches!(phase, Phase::Squeezing) != full);
    assert!(permuted(&states, spent));
    let pos: usize = kani::any();
    if run.contains(&pos) {
        read_byte(&states[0], pos);
    }
}

/// The absorb of [`Sponge`] and [`Sponge4`], and the run their squeezes
/// repeat, at each rate in use: no index leaves the state, or it would panic;
/// the position stays below the rate and moves on by the bytes handled; the
/// phase is `Spent` exactly when the rate is written out; the permutation
/// runs exactly when an absorb fills the rate or a squeeze needs a byte past
/// it.
///
/// Bound: any position below the rate, any phase the call admits, any state,
/// no input or one byte, and any number of bytes left to write. It holds for
/// calls of any length. An absorb repeats its step byte by byte and carries
/// only the state, the position and the phase from one to the next. A squeeze
/// repeats its step run by run, and a run that does not end the call leaves
/// the rate spent, a start this proof includes.
///
/// The permutation is a stub that counts its calls, from 0, in a lane outside
/// every rate, the check of the module state one that admits the call, and
/// the wipe of a refused sponge one that fails the proof. Not covered:
/// `finalize`, the calls a sponge refuses, the loops that copy a run into the
/// output, and the bytes that come out.
#[kani::proof]
#[kani::stub(super::keccak_f1600, count_permutation)]
#[kani::stub(super::admit_absorb, admitted)]
#[kani::stub(oxicrypt_zeroize::zeroize_u64, no_wipe)]
#[kani::unwind(5)]
fn sponge_offsets_stay_in_rate() {
    let (states, input) = (any_states(), kani::any());
    absorb_step::<72>(&states, &input);
    absorb_step::<104>(&states, &input);
    absorb_step::<136>(&states, &input);
    absorb_step::<144>(&states, &input);
    absorb_step::<168>(&states, &input);
    squeeze_step::<72>(states);
    squeeze_step::<104>(states);
    squeeze_step::<136>(states);
    squeeze_step::<144>(states);
    squeeze_step::<168>(states);
}
