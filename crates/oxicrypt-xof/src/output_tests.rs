//! Tests of what the output calls do when they refuse, which read the
//! sponge inside an object where it lies.

use crate::common::{ensure_initialized, isolated, isolated_case};
use crate::{
    CShake128, CShake256, Kmac128, Kmac256, KmacXof128, KmacXof256, ParallelHash128,
    ParallelHash256, ParallelHashXof128, ParallelHashXof256, Shake128, Shake256, TupleHash128,
    TupleHash256, TupleHashXof128, TupleHashXof256, shake128, shake256,
};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
    require_self_test_started_token, state,
};
use oxicrypt_sha::seam::{Checkpoint, Inspect, Wipe, all_calls, fail_module_at, wipes};

const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// What an output holds before a call.
const PATTERN: u8 = 0x5a;

/// Requires a hidden form that refused to have filled `out` with zeros,
/// zeroized the state and failed the module.
fn assert_failed(sponge: &impl Inspect, out: &[u8]) {
    assert!(!out.is_empty() && out.iter().all(|b| *b == 0));
    assert!(sponge.reads_zero());
    assert_eq!(state(), State::Error);
    assert_eq!(oxicrypt_sha::sha256(b""), Err(FAILED));
}

const HIDDEN: &str = "hidden_forms_enter_error_state";

/// `squeeze_with` in order returns the output of `squeeze`; before
/// `finalize` it fails the module.
macro_rules! squeeze_with_case {
    ($count:ident, $new:expr, $($sponge:ident).+) => {
        isolated_case(module_path!(), HIDDEN, stringify!($new), || {
            ensure_initialized();
            let started = require_self_test_started_token().unwrap();
            let mut expected = [0; 200];
            let mut x = $new.unwrap();
            x.update(b"abc");
            x.finalize();
            x.squeeze(&mut expected).unwrap();

            let mut out = [PATTERN; 200];
            let mut x = $new.unwrap();
            x.update(b"abc");
            x.finalize();
            x.squeeze_with(&started, &mut out);
            assert_eq!(out, expected);
            assert_eq!(state(), State::Operational);

            let mut out = [PATTERN; 200];
            let mut x = $new.unwrap();
            x.update(b"abc");
            x.squeeze_with(&started, &mut out);
            assert_failed(&x.$($sponge).+, &out);
        });
        $count += 1;
    };
}

/// The first `finalize_into_with` returns the output of `finalize_into`;
/// the second fails the module.
macro_rules! finalize_into_with_case {
    ($count:ident, $new:expr, $($sponge:ident).+) => {
        isolated_case(module_path!(), HIDDEN, stringify!($new), || {
            ensure_initialized();
            let started = require_self_test_started_token().unwrap();
            let mut expected = [0; 48];
            let mut x = $new.unwrap();
            x.update(b"abc");
            x.finalize_into(&mut expected).unwrap();
            let mut unwritten = [PATTERN; 48];
            assert_eq!(x.finalize_into(&mut unwritten), Err(Error::InvalidInput));
            assert_eq!(unwritten, [PATTERN; 48]);

            let mut out = [PATTERN; 48];
            let mut x = $new.unwrap();
            x.update(b"abc");
            x.finalize_into_with(&started, &mut out);
            assert_eq!(out, expected);
            assert_eq!(state(), State::Operational);

            let mut out = [PATTERN; 48];
            x.finalize_into_with(&started, &mut out);
            assert_failed(&x.$($sponge).+, &out);
        });
        $count += 1;
    };
}

#[test]
fn hidden_forms_enter_error_state() {
    let mut shake = 0;
    squeeze_with_case!(shake, Shake128::new(), core.sponge);
    squeeze_with_case!(shake, Shake256::new(), core.sponge);
    assert_eq!(shake, 2);

    let mut derived = 0;
    squeeze_with_case!(derived, CShake128::new(b"N", b"S"), core.sponge);
    squeeze_with_case!(derived, CShake256::new(b"N", b"S"), core.sponge);
    squeeze_with_case!(derived, KmacXof128::new(b"key", b"S"), core.cshake.sponge);
    squeeze_with_case!(derived, KmacXof256::new(b"key", b"S"), core.cshake.sponge);
    squeeze_with_case!(derived, TupleHashXof128::new(b"S"), core.cshake.sponge);
    squeeze_with_case!(derived, TupleHashXof256::new(b"S"), core.cshake.sponge);
    squeeze_with_case!(derived, ParallelHashXof128::new(8, b"S"), core.outer.sponge);
    squeeze_with_case!(derived, ParallelHashXof256::new(8, b"S"), core.outer.sponge);
    finalize_into_with_case!(derived, Kmac128::new(b"key", b"S"), core.cshake.sponge);
    finalize_into_with_case!(derived, Kmac256::new(b"key", b"S"), core.cshake.sponge);
    finalize_into_with_case!(derived, TupleHash128::new(b"S"), core.cshake.sponge);
    finalize_into_with_case!(derived, TupleHash256::new(b"S"), core.cshake.sponge);
    finalize_into_with_case!(derived, ParallelHash128::new(8, b"S"), core.outer.sponge);
    finalize_into_with_case!(derived, ParallelHash256::new(8, b"S"), core.outer.sponge);
    assert_eq!(derived, 14);
}

/// A squeeze before `finalize`, a second `finalize`, and an update after
/// `finalize` or after a squeeze.
macro_rules! out_of_order {
    ($type:ident) => {
        let mut out = [PATTERN; 40];
        for wrong in [
            |_: &mut $type| {},
            |x: &mut $type| {
                x.finalize();
                x.finalize();
            },
            |x: &mut $type| {
                x.finalize();
                x.update(b"");
            },
            |x: &mut $type| {
                x.finalize();
                x.squeeze(&mut [0; 40]).unwrap();
                x.update(b"more");
            },
        ] {
            let mut x = $type::new().unwrap();
            x.update(b"abc");
            wrong(&mut x);
            for _ in 0..2 {
                assert_eq!(x.squeeze(&mut out), Err(Error::InvalidInput));
                assert_eq!(out, [PATTERN; 40]);
                assert!(x.core.sponge.reads_zero());
                x.finalize();
            }
        }
    };
}

#[test]
fn squeeze_out_of_order_writes_nothing() {
    ensure_initialized();
    out_of_order!(Shake128);
    out_of_order!(Shake256);
}

/// A partial block of ParallelHash reaches no sponge until it is whole, and
/// the update that brings it is still refused after `finalize`.
#[test]
fn parallelhash_refuses_a_partial_block_after_finalize() {
    ensure_initialized();
    let mut x = ParallelHashXof128::new(8, b"").unwrap();
    x.finalize();
    x.update(b"a");
    let mut out = [PATTERN; 16];
    assert_eq!(x.squeeze(&mut out), Err(Error::InvalidInput));
    assert_eq!(out, [PATTERN; 16]);
}

/// Whether the block buffer of a ParallelHash object is empty and zero.
macro_rules! buffer_is_wiped {
    ($x:expr) => {
        $x.core.buf_pos == 0 && $x.core.buf.iter().all(|b| *b == 0)
    };
}

/// ParallelHash holds only the bytes of the block not yet hashed, and none
/// once it is refused or dropped.
#[test]
fn parallelhash_zeroizes_its_block_buffer() {
    ensure_initialized();
    let partial = || {
        let mut x = ParallelHashXof128::new(8, b"").unwrap();
        x.update(b"0123456789");
        assert_eq!(x.core.buf_pos, 2);
        assert_eq!(x.core.buf[..8], *b"89\0\0\0\0\0\0");
        assert!(!buffer_is_wiped!(x));
        x
    };

    let blocks = wipes(Wipe::Block);
    let mut x = partial();
    assert_eq!(wipes(Wipe::Block), blocks + 1);
    x.finalize();
    assert!(buffer_is_wiped!(x));
    x.update(b"after");
    assert!(buffer_is_wiped!(x));

    let mut x = partial();
    assert_eq!(x.squeeze(&mut [0; 16]), Err(Error::InvalidInput));
    assert!(buffer_is_wiped!(x));
    let (permutations, blocks) = (all_calls(), wipes(Wipe::Block));
    x.update(b"two blocks of data");
    assert_eq!(all_calls(), permutations);
    // The one wipe of the refusal: no block was filled and flushed.
    assert_eq!(wipes(Wipe::Block), blocks + 1);
    assert!(buffer_is_wiped!(x));

    let x = partial();
    let blocks = wipes(Wipe::Block);
    drop(x);
    assert_eq!(wipes(Wipe::Block), blocks + 1);

    isolated(
        module_path!(),
        "parallelhash_zeroizes_its_block_buffer",
        || {
            let mut x = partial();
            enter_error_state("test");
            x.update(b"a");
            assert!(buffer_is_wiped!(x));
            assert!(x.core.outer.sponge.reads_zero());
        },
    );
}

macro_rules! drop_case {
    ($type:ident) => {
        let mut x = $type::new().unwrap();
        x.update(b"abc");
        assert!(!x.core.sponge.reads_zero());
        let mut clone = x.clone();
        x.finalize();
        clone.finalize();
        let (mut a, mut b) = ([0; 200], [1; 200]);
        x.squeeze(&mut a).unwrap();
        clone.squeeze(&mut b).unwrap();
        assert_eq!(a, b);

        let before = wipes(Wipe::Object);
        drop(x);
        assert_eq!(wipes(Wipe::Object), before + 1);
        assert!(!clone.core.sponge.reads_zero());
        drop(clone);
        assert_eq!(wipes(Wipe::Object), before + 2);
    };
}

/// The wipe counter counts a drop only when the state reads zero after it.
#[test]
fn drop_zeroizes_state() {
    ensure_initialized();
    drop_case!(Shake128);
    drop_case!(Shake256);
}

/// Fails the module between the last permutation and the release check. The
/// refused squeeze makes as many permutations as one that succeeds.
macro_rules! release_cases {
    ($count:ident, $type:ident, $one_shot:ident) => {
        for before in 0..2 {
            let case = std::format!("{} after {before} squeezes", stringify!($type));
            isolated_case(module_path!(), "final_state_check", &case, || {
                ensure_initialized();
                let mut x = $type::new().unwrap();
                x.finalize();
                for _ in 0..before {
                    x.squeeze(&mut [0; 200]).unwrap();
                }
                let start = all_calls();
                x.clone().squeeze(&mut [0; 200]).unwrap();
                let made = all_calls() - start;
                assert!(made > 0);

                let mut out = [PATTERN; 200];
                fail_module_at(Checkpoint::Release);
                let start = all_calls();
                assert_eq!(x.squeeze(&mut out), Err(FAILED));
                assert_eq!(all_calls() - start, made);
                assert_eq!(out, [0; 200]);
            });
        }
        isolated_case(
            module_path!(),
            "final_state_check",
            stringify!($one_shot),
            || {
                ensure_initialized();
                let start = all_calls();
                assert!($one_shot::<200>(b"").is_ok());
                let made = all_calls() - start;
                // One for the padded block and one for output past the rate.
                assert_eq!(made, 2);

                fail_module_at(Checkpoint::Release);
                let start = all_calls();
                assert_eq!($one_shot::<200>(b""), Err(FAILED));
                assert_eq!(all_calls() - start, made);
            },
        );
        $count += 2;
    };
}

#[test]
fn final_state_check() {
    let mut functions = 0;
    release_cases!(functions, Shake128, shake128);
    release_cases!(functions, Shake256, shake256);
    assert_eq!(functions, 4);
}

fn squeeze_in_self_test() -> Result<(), SelfTestFailure> {
    let mut x = Shake128::new_internal().map_err(|_| SelfTestFailure)?;
    x.finalize();
    x.squeeze(&mut [0; 200]).map_err(|_| SelfTestFailure)
}

/// The self-tests of other crates squeeze during `SelfTest`.
#[test]
fn squeeze_returns_during_the_self_tests() {
    isolated(
        module_path!(),
        "squeeze_returns_during_the_self_tests",
        || {
            initialize_with_tests(
                crate::common::UNSIGNED_TEST_BINARY,
                &[KatEntry {
                    name: "squeeze in SelfTest",
                    run: squeeze_in_self_test,
                }],
            )
            .unwrap();
        },
    );
}
