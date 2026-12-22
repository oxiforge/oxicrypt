//! Tests of SHAKE128 and SHAKE256: the order of the calls, the output through
//! every form, the refusals of the SP 800-185 types that share the sponge,
//! and the self-tests.

use crate::common::{UNSIGNED_TEST_BINARY, ensure_initialized, isolated_case};
use crate::{
    CShake128, CShake256, Kmac128, Kmac256, KmacXof128, KmacXof256, ParallelHash128,
    ParallelHash256, ParallelHashXof128, ParallelHashXof256, SHAKE128_RATE, SHAKE256_RATE,
    Shake128, Shake256, TupleHash128, TupleHash256, TupleHashXof128, TupleHashXof256, shake128,
    shake128_into, shake256, shake256_into, vector_self_test_128, vector_self_test_256,
};
use oxicrypt_module::{
    Error, KatEntry, SelfTestFailure, State, enter_error_state, initialize_with_tests,
};
use oxicrypt_sha::seam::{Checkpoint, Inspect, Wipe, all_calls, fail_module_at, wipes};
use oxicrypt_test_vectors::{SHAKE128_MSG, SHAKE128_OUT, SHAKE256_MSG, SHAKE256_OUT};
use std::format;
use std::string::String;
use std::vec;
use std::vec::Vec;

const FAILED: Error = Error::NotOperational {
    current: State::Error,
};

/// What an output holds before a call.
const PATTERN: u8 = 0x5a;

// ----------------------------------------------------------------------
// Order
// ----------------------------------------------------------------------

/// Requires `into_reader` on `$x` to return `$error`.
macro_rules! assert_no_reader {
    ($x:expr, $error:expr) => {
        assert_eq!($x.into_reader().map(drop), Err($error));
    };
}

macro_rules! phases {
    ($type:ident, $msg:expr, $expected:expr) => {
        let absorbed = || {
            let mut x = $type::new().unwrap();
            x.update(&$msg);
            x
        };

        // In order.
        let mut x = absorbed();
        x.finalize();
        let mut out = [PATTERN; 512];
        x.squeeze(&mut out).unwrap();
        assert_eq!(out, $expected);
        let mut out = [PATTERN; 512];
        absorbed().into_reader().unwrap().squeeze(&mut out).unwrap();
        assert_eq!(out, $expected);

        // A squeeze before `finalize`, and every one after it.
        let mut out = [PATTERN; 40];
        let mut x = absorbed();
        for _ in 0..3 {
            assert_eq!(x.squeeze(&mut out), Err(Error::InvalidInput));
            assert!(x.core.sponge.reads_zero());
        }
        assert_no_reader!(x, Error::InvalidInput);

        // `update` or `finalize` after `finalize`.
        let wrong: [fn(&mut $type); 2] = [|x| x.update(b"more"), $type::finalize];
        for call in wrong {
            let mut x = absorbed();
            x.finalize();
            call(&mut x);
            assert!(x.core.sponge.reads_zero());
            assert_no_reader!(x.clone(), Error::InvalidInput);
            assert_eq!(x.squeeze(&mut out), Err(Error::InvalidInput));
        }

        // A finalized object, before and after its first squeeze.
        let mut x = absorbed();
        x.finalize();
        assert_no_reader!(x.clone(), Error::InvalidInput);
        x.squeeze(&mut [0; 8]).unwrap();
        assert_no_reader!(x, Error::InvalidInput);
        assert_eq!(out, [PATTERN; 40]);
    };
}

/// An object with a fault of its own, and one that an absorbing call refused,
/// on a failed module.
macro_rules! failed_phases {
    ($type:ident) => {
        isolated_case(module_path!(), "shake_phases", stringify!($type), || {
            ensure_initialized();
            let mut unfinished = $type::new().unwrap();
            let mut misused = $type::new().unwrap();
            misused.finalize();
            misused.finalize();
            let mut updated = $type::new().unwrap();
            let mut finalized = $type::new().unwrap();
            enter_error_state("test");
            updated.update(b"abc");
            finalized.finalize();
            for x in [&mut unfinished, &mut misused, &mut updated, &mut finalized] {
                let mut out = [PATTERN; 40];
                assert_eq!(x.squeeze(&mut out), Err(FAILED));
                assert_eq!(out, [PATTERN; 40]);
                assert_no_reader!(x.clone(), FAILED);
            }
            assert!(updated.core.sponge.reads_zero());
            assert!(finalized.core.sponge.reads_zero());
        });
    };
}

#[test]
fn shake_phases() {
    failed_phases!(Shake128);
    failed_phases!(Shake256);
    isolated_case(module_path!(), "shake_phases", "operational", || {
        ensure_initialized();
        phases!(Shake128, SHAKE128_MSG, SHAKE128_OUT);
        phases!(Shake256, SHAKE256_MSG, SHAKE256_OUT);
    });
}

// ----------------------------------------------------------------------
// Output
// ----------------------------------------------------------------------

/// `total` bytes of output by one squeeze of `head` bytes and one of the
/// rest.
macro_rules! two_squeezes {
    ($xof:expr, $head:expr, $total:expr) => {{
        let mut xof = $xof;
        let mut out = vec![PATTERN; $total];
        let (head, tail) = out.split_at_mut($head);
        xof.squeeze(head).unwrap();
        xof.squeeze(tail).unwrap();
        out
    }};
}

macro_rules! splits {
    ($type:ident, $by_value:ident, $into:ident, $msg:expr, $vector:expr) => {
        let object = || {
            let mut x = $type::new().unwrap();
            x.update(&$msg);
            x.finalize();
            x
        };
        let reader = || {
            let mut x = $type::new().unwrap();
            x.update(&$msg);
            x.into_reader().unwrap()
        };
        let mut expected = [PATTERN; 400];
        $into(&$msg, &mut expected).unwrap();
        assert_eq!(expected, $vector[..400]);
        assert_eq!($by_value::<400>(&$msg), Ok(expected));
        // Miri, which takes about 0.1 s for each permutation, runs nine of
        // the 401 splits and a shorter long output.
        let step = if cfg!(miri) { 50 } else { 1 };
        for head in (0..=400).step_by(step) {
            assert_eq!(two_squeezes!(object(), head, 400), expected, "{head}");
            assert_eq!(two_squeezes!(reader(), head, 400), expected, "{head}");
        }

        // One byte past the longest output the C interface gives.
        let total = if cfg!(miri) { 1_100 } else { 65_537 };
        let long = two_squeezes!(object(), 1000, total);
        assert_eq!(long[..400], expected);
        let mut out = vec![PATTERN; total];
        object().squeeze(&mut out).unwrap();
        assert!(out == long);
        let mut out = vec![PATTERN; total];
        reader().squeeze(&mut out).unwrap();
        assert!(out == long);
        let mut out = vec![PATTERN; total];
        $into(&$msg, &mut out).unwrap();
        assert!(out == long);
    };
}

#[test]
fn squeeze_split_matches_one_shot() {
    ensure_initialized();
    splits!(
        Shake128,
        shake128,
        shake128_into,
        SHAKE128_MSG,
        SHAKE128_OUT
    );
    splits!(
        Shake256,
        shake256,
        shake256_into,
        SHAKE256_MSG,
        SHAKE256_OUT
    );
}

/// An empty squeeze makes the entry check, the phase check and the release
/// check.
macro_rules! empty_squeezes {
    ($type:ident, $into:ident) => {
        let case = format!("{} order", stringify!($type));
        isolated_case(module_path!(), "zero_length_squeeze", &case, || {
            ensure_initialized();
            assert_eq!(
                $type::new().unwrap().squeeze(&mut []),
                Err(Error::InvalidInput)
            );
            assert_eq!($into(b"abc", &mut []), Ok(()));
        });

        for name in ["object", "reader"] {
            let case = format!("{} {name}", stringify!($type));
            isolated_case(module_path!(), "zero_length_squeeze", &case, || {
                ensure_initialized();
                let mut x = $type::new().unwrap();
                let mut reader = $type::new().unwrap().into_reader().unwrap();
                x.finalize();
                let mut squeeze = || match name {
                    "object" => x.squeeze(&mut []),
                    _ => reader.squeeze(&mut []),
                };
                assert_eq!(squeeze(), Ok(()));
                fail_module_at(Checkpoint::Release);
                // The release check, then the entry check.
                assert_eq!(squeeze(), Err(FAILED));
                assert_eq!(squeeze(), Err(FAILED));
            });
        }
    };
}

#[test]
fn zero_length_squeeze() {
    empty_squeezes!(Shake128, shake128_into);
    empty_squeezes!(Shake256, shake256_into);
}

/// What `call` returns and the permutations it makes.
fn counted<R>(call: impl FnOnce() -> R) -> (R, u64) {
    let start = all_calls();
    let result = call();
    (result, all_calls() - start)
}

/// Fails the module between the last permutation and the release check of
/// the forms that make it through `require_operational_for_output`. The
/// refused call makes as many permutations as one that succeeds, so the
/// check comes after the last of them.
macro_rules! release_cases {
    ($count:ident, $type:ident, $into:ident) => {
        let case = |form: &str| format!("{} {form}", stringify!($type));
        for before in 0..2 {
            let name = case(&format!("reader after {before} squeezes"));
            isolated_case(module_path!(), RELEASE, &name, || {
                ensure_initialized();
                let ready = || {
                    let mut reader = $type::new().unwrap().into_reader().unwrap();
                    for _ in 0..before {
                        reader.squeeze(&mut [0; 200]).unwrap();
                    }
                    reader
                };
                let mut reader = ready();
                let (result, made) = counted(|| reader.squeeze(&mut [0; 200]));
                assert_eq!(result, Ok(()));
                assert!(made > 0);

                let mut reader = ready();
                let mut out = [PATTERN; 200];
                fail_module_at(Checkpoint::Release);
                let refused = counted(|| reader.squeeze(&mut out));
                assert_eq!(refused, (Err(FAILED), made));
                assert_eq!(out, [0; 200]);
            });
        }
        isolated_case(module_path!(), RELEASE, &case("into_reader"), || {
            ensure_initialized();
            let x = $type::new().unwrap();
            let (reader, made) = counted(|| x.into_reader());
            assert!(reader.is_ok());
            assert!(made > 0);

            let x = $type::new().unwrap();
            fail_module_at(Checkpoint::Release);
            let zeroized = wipes(Wipe::Object);
            let ((), refused) = counted(|| {
                assert_no_reader!(x, FAILED);
            });
            assert_eq!(refused, made);
            assert_eq!(wipes(Wipe::Object), zeroized + 1);
        });
        isolated_case(module_path!(), RELEASE, &case("into"), || {
            ensure_initialized();
            let mut out = [PATTERN; 200];
            let (result, made) = counted(|| $into(b"abc", &mut out));
            assert_eq!(result, Ok(()));
            assert!(made > 0);
            assert!(out != [PATTERN; 200]);

            let mut out = [PATTERN; 200];
            fail_module_at(Checkpoint::Release);
            let refused = counted(|| $into(b"abc", &mut out));
            assert_eq!(refused, (Err(FAILED), made));
            assert_eq!(out, [0; 200]);
        });
        $count += 3;
    };
}

const RELEASE: &str = "final_state_check_of_the_reader_and_into_forms";

/// On the thread running the self-tests `squeeze` returns its output and
/// `into_reader` refuses at its release check.
fn release_check_in_self_test() -> Result<(), SelfTestFailure> {
    macro_rules! forms {
        ($type:ident) => {
            let mut x = $type::new_internal().map_err(|_| SelfTestFailure)?;
            let current = State::SelfTest;
            assert_no_reader!(x.clone(), Error::NotOperational { current });
            x.finalize();
            assert_eq!(x.squeeze(&mut [0; 200]), Ok(()));
        };
    }
    forms!(Shake128);
    forms!(Shake256);
    Ok(())
}

#[test]
fn final_state_check_of_the_reader_and_into_forms() {
    let mut functions = 0;
    release_cases!(functions, Shake128, shake128_into);
    release_cases!(functions, Shake256, shake256_into);
    assert_eq!(functions, 6);

    isolated_case(module_path!(), RELEASE, "self-test", || {
        initialize_with_tests(
            UNSIGNED_TEST_BINARY,
            &[KatEntry {
                name: "release check in SelfTest",
                run: release_check_in_self_test,
            }],
        )
        .unwrap();
    });
}

macro_rules! reader_drop {
    ($type:ident) => {
        let mut x = $type::new().unwrap();
        x.update(b"abc");
        let mut reader = x.into_reader().unwrap();
        reader.squeeze(&mut [0; 200]).unwrap();
        assert!(!reader.core.sponge.reads_zero());
        let before = wipes(Wipe::Object);
        drop(reader);
        assert_eq!(wipes(Wipe::Object), before + 1);
    };
}

/// The wipe counter counts a drop only when the state reads zero after it.
#[test]
fn reader_drop_zeroizes_state() {
    ensure_initialized();
    reader_drop!(Shake128);
    reader_drop!(Shake256);
}

// ----------------------------------------------------------------------
// SP 800-185
// ----------------------------------------------------------------------

/// A second `finalize_into`.
macro_rules! second_finalize {
    ($count:ident, $($new:expr),+) => {$(
        let mut x = $new.unwrap();
        x.update(b"abc");
        assert_eq!(x.finalize_into(&mut [0; 32]), Ok(()));
        let mut out = [PATTERN; 32];
        assert_eq!(x.finalize_into(&mut out), Err(Error::InvalidInput));
        assert_eq!(out, [PATTERN; 32], stringify!($new));
        $count += 1;
    )+};
}

/// A `squeeze` before `finalize`.
macro_rules! early_squeeze {
    ($count:ident, $($new:expr),+) => {$(
        let mut x = $new.unwrap();
        x.update(b"abc");
        x.finalize();
        assert_eq!(x.squeeze(&mut [0; 32]), Ok(()));
        let mut x = $new.unwrap();
        x.update(b"abc");
        let mut out = [PATTERN; 32];
        assert_eq!(x.squeeze(&mut out), Err(Error::InvalidInput));
        assert_eq!(out, [PATTERN; 32], stringify!($new));
        $count += 1;
    )+};
}

#[test]
fn sp800_185_out_of_order() {
    ensure_initialized();
    let mut cases = 0;
    second_finalize!(
        cases,
        Kmac128::new(b"key", b"S"),
        Kmac256::new(b"key", b"S"),
        TupleHash128::new(b"S"),
        TupleHash256::new(b"S"),
        ParallelHash128::new(8, b"S"),
        ParallelHash256::new(8, b"S")
    );
    assert_eq!(cases, 6);
    early_squeeze!(
        cases,
        CShake128::new(b"N", b"S"),
        CShake256::new(b"N", b"S"),
        KmacXof128::new(b"key", b"S"),
        KmacXof256::new(b"key", b"S"),
        TupleHashXof128::new(b"S"),
        TupleHashXof256::new(b"S"),
        ParallelHashXof128::new(8, b"S"),
        ParallelHashXof256::new(8, b"S")
    );
    assert_eq!(cases, 14);
}

// ----------------------------------------------------------------------
// Self-tests
// ----------------------------------------------------------------------

/// A SHAKE self-test of [`crate::KATS`].
struct Cast {
    /// The name of its vector's row in `vendor/nist/MANIFEST.toml`.
    row: &'static str,
    rate: usize,
    msg: &'static [u8],
    out: &'static [u8],
    run: fn(&[u8], &[u8]) -> Result<(), SelfTestFailure>,
}

const CASTS: [Cast; 2] = [
    Cast {
        row: "SHAKE128_Msg1600",
        rate: SHAKE128_RATE,
        msg: &SHAKE128_MSG,
        out: &SHAKE128_OUT,
        run: |msg, out| vector_self_test_128(msg, out.try_into().unwrap()),
    },
    Cast {
        row: "SHAKE256_Msg1600",
        rate: SHAKE256_RATE,
        msg: &SHAKE256_MSG,
        out: &SHAKE256_OUT,
        run: |msg, out| vector_self_test_256(msg, out.try_into().unwrap()),
    },
];

/// Message and output are longer than the rate, so each self-test permutes
/// while it absorbs and while it squeezes.
#[test]
fn cast_shapes() {
    let entries = crate::KATS
        .iter()
        .filter(|kat| kat.name.starts_with("SHAKE"))
        .count();
    assert_eq!(entries, CASTS.len());
    for cast in &CASTS {
        assert!(cast.msg.len() > cast.rate, "{}", cast.row);
        assert!(cast.out.len() > cast.rate, "{}", cast.row);
        assert_eq!(cast.out.len(), crate::CAST_OUT_LEN, "{}", cast.row);
    }
}

#[test]
fn cast_fails_on_any_flipped_byte() {
    ensure_initialized();
    for cast in &CASTS {
        assert_eq!((cast.run)(cast.msg, cast.out), Ok(()), "{}", cast.row);
        // Under Miri the first and the last byte.
        let step = if cfg!(miri) { cast.out.len() - 1 } else { 1 };
        for at in (0..cast.out.len()).step_by(step) {
            let mut out = cast.out.to_vec();
            out[at] ^= 0x01;
            assert_eq!(
                (cast.run)(cast.msg, &out),
                Err(SelfTestFailure),
                "{} byte {at}",
                cast.row
            );
        }
    }
}

/// The value after `key` and up to `end` in `text`.
fn field<'a>(text: &'a str, key: &str, end: char) -> &'a str {
    let (_, rest) = text.split_once(key).unwrap();
    rest.split(end).next().unwrap()
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u32> = text.chars().map(|c| c.to_digit(16).unwrap()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::try_from(pair[0] * 16 + pair[1]).unwrap())
        .collect()
}

/// Each compiled vector is the NIST example its manifest row names, and the
/// entry of [`crate::KATS`] at its place is named after that row.
#[test]
fn cast_constants_are_the_generated_vectors() {
    let nist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vendor/nist");
    let read = |file: &str| -> String { std::fs::read_to_string(nist.join(file)).unwrap() };
    let manifest = read("MANIFEST.toml");
    for (cast, kat) in CASTS.iter().zip(crate::KATS) {
        let row = manifest
            .lines()
            .find(|line| line.starts_with(&format!("{} = ", cast.row)))
            .unwrap();
        let bytes = |name: &str| field(row, &format!("{name} = "), ',').parse::<usize>();
        assert_eq!(bytes("msg_bytes"), Ok(cast.msg.len()));
        assert_eq!(bytes("out_bytes"), Ok(cast.out.len()));
        let file = read(field(row, "file = \"", '"'));
        assert_eq!(hex(field(&file, "\"msg\": \"", '"')), cast.msg);
        assert_eq!(hex(field(&file, "\"out\": \"", '"')), cast.out);
        let function = field(&file, "\"function\": \"", '"');
        assert_eq!(
            kat.name,
            format!("{function} KAT (NIST FIPS 202 example {})", cast.row)
        );
    }
}
