//! `Sponge4::squeeze_4` out of order or with unequal lengths fills its
//! outputs with zeros, zeroizes the four states and fails the module.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/mod.rs"]
mod common;

use common::{ensure_initialized, isolated_case};
use oxicrypt_module::{Error, State, state};
use oxicrypt_sha::keccak::{Sponge, Sponge4};
use oxicrypt_sha::seam::Inspect;

type Four = Sponge4<136>;

/// The calls before the squeeze, whether they already refuse the object,
/// and the length of the last output; the others are 40 bytes.
type Case = (&'static str, fn(&mut Four), bool, usize);

/// Writes out one whole rate of each state.
fn squeeze_a_rate(sponge: &mut Four) {
    sponge.squeeze_4([[0; 136]; 4].each_mut().map(<[u8; 136]>::as_mut_slice));
}

const CASES: [Case; 7] = [
    ("before finalize_4", |s| s.absorb_4([b"abc"; 4]), false, 40),
    (
        "outputs of unequal length",
        |s| {
            s.absorb_4([b"abc"; 4]);
            s.finalize_4(0x1f);
        },
        false,
        39,
    ),
    (
        "inputs of unequal length",
        |s| s.absorb_4([b"abc", b"abc", b"abc", b"ab"]),
        true,
        40,
    ),
    (
        "absorb_4 after finalize_4",
        |s| {
            s.absorb_4([b"abc"; 4]);
            s.finalize_4(0x1f);
            s.absorb_4([b"abc"; 4]);
        },
        true,
        40,
    ),
    (
        "second finalize_4",
        |s| {
            s.absorb_4([b"abc"; 4]);
            s.finalize_4(0x1f);
            s.finalize_4(0x1f);
        },
        true,
        40,
    ),
    (
        "absorb_4 after a whole rate of output",
        |s| {
            s.absorb_4([b"abc"; 4]);
            s.finalize_4(0x1f);
            squeeze_a_rate(s);
            s.absorb_4([b"abc"; 4]);
        },
        true,
        40,
    ),
    (
        "finalize_4 after a whole rate of output",
        |s| {
            s.absorb_4([b"abc"; 4]);
            s.finalize_4(0x1f);
            squeeze_a_rate(s);
            s.finalize_4(0x1f);
        },
        true,
        40,
    ),
];

#[test]
fn squeeze_4_refusals() {
    for (case, calls, refused_before, last) in CASES {
        isolated_case(module_path!(), "squeeze_4_refusals", case, || {
            ensure_initialized();
            let mut sponge = Four::new_internal().unwrap();
            calls(&mut sponge);
            assert_eq!(sponge.reads_zero(), refused_before);
            assert_eq!(state(), State::Operational);

            let mut outs = [[0x5a_u8; 40]; 4];
            let [a, b, c, d] = &mut outs;
            sponge.squeeze_4([a, b, c, d.get_mut(..last).unwrap()]);
            let written = outs.as_flattened().get(..120 + last).unwrap();
            assert!(written.iter().all(|b| *b == 0));
            assert!(sponge.reads_zero());
            assert_eq!(state(), State::Error);
            assert_eq!(
                oxicrypt_sha::sha256(b""),
                Err(Error::NotOperational {
                    current: State::Error
                })
            );
        });
    }
}

#[test]
fn squeeze_4_in_order_leaves_the_module_operational() {
    ensure_initialized();
    let mut sponge = Four::new_internal().unwrap();
    sponge.absorb_4([b""; 4]);
    sponge.finalize_4(0x1f);
    let mut outs = [[0u8; 4]; 4];
    sponge.squeeze_4(outs.each_mut().map(<[u8; 4]>::as_mut_slice));
    // SHAKE256 of the empty string (NIST SHA-3 examples).
    assert_eq!(outs, [[0x46, 0xb9, 0xdd, 0x2b]; 4]);
    assert!(!sponge.reads_zero());

    // Another whole rate of output, at its end, and past it.
    let mut sponge = Four::new_internal().unwrap();
    sponge.absorb_4([b""; 4]);
    sponge.finalize_4(0x1f);
    squeeze_a_rate(&mut sponge);
    sponge.squeeze_4([&mut [], &mut [], &mut [], &mut []]);
    let mut outs = [[0u8; 4]; 4];
    sponge.squeeze_4(outs.each_mut().map(<[u8; 4]>::as_mut_slice));
    let mut stream = [0u8; 140];
    let mut single = Sponge::<136>::new_internal().unwrap();
    single.absorb(b"");
    single.finalize(0x1f);
    single.squeeze(&mut stream).unwrap();
    assert!(outs.iter().all(|out| stream.ends_with(out)));
    assert!(!sponge.reads_zero());
    assert_eq!(state(), State::Operational);
}
