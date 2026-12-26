//! What a mode function returns and leaves in the caller's buffers when the
//! module fails during the call.
//!
//! [`FUNCTIONS`] lists every public mode function but the operations of a
//! TLS record key, and [`covers_source`] compares it with the source. A
//! failure of the module is permanent for the process, so each combination
//! of a function and a point of failure runs through [`isolated`] in a
//! process of its own, which Miri cannot start.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::boxed::Box;
use std::collections::BTreeSet;
use std::format;
use std::rc::Rc;
use std::string::String;
use std::vec::Vec;

use oxicrypt_module::{State, state};

use crate::seam::{FailurePoint, fail_at};
use crate::set_key_tests::FixedRbg;
use crate::test_support::{FAILED, isolated, start_module};
use crate::{
    CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, XtsKey, cbc_decrypt, cbc_encrypt,
    ccm_decrypt, ccm_encrypt, ctr, ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt, kw_unwrap,
    kw_unwrap_inverse, kw_wrap, kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse, kwp_wrap,
    kwp_wrap_inverse, xts_decrypt, xts_encrypt,
};

const KEY: [u8; 32] = [0x71; 32];
/// Three whole blocks, for ECB and CBC, and six semiblocks, for KW.
const ALIGNED: [u8; 48] = [0x99; 48];
/// Two blocks and a part of a third, for the other modes.
const PARTIAL: [u8; 45] = [0x99; 45];
/// One block of CCM's formatted associated data.
const AAD: [u8; 14] = [0x3c; 14];
const NONCE: [u8; 13] = [0x1d; 13];
const CCM_TAG_LEN: usize = 12;

/// Fills a buffer that nothing has written to, and the guard bytes on each
/// side of it.
const PATTERN: u8 = 0xa5;
const GUARD: usize = 16;

/// The input a verifying function is given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Input {
    Right,
    /// A valid input with one bit of its tag or ciphertext changed.
    Wrong,
    /// A valid input but for the length of its nonce.
    Malformed,
}

/// A call on an output buffer and a tag buffer.
type Call = dyn Fn(&mut [u8], &mut [u8]) -> Result<(), ModeError>;

/// A call with its key set and its input computed, so that the only blocks
/// it requests are its own.
struct Prepared {
    call: Box<Call>,
    /// The invocations charged to the key so far, for a key that counts
    /// them.
    invocations: Box<dyn Fn() -> u64>,
}

fn uncounted(call: impl Fn(&mut [u8], &mut [u8]) -> Result<(), ModeError> + 'static) -> Prepared {
    Prepared {
        call: Box::new(call),
        invocations: Box::new(|| 0),
    }
}

struct Function {
    name: &'static str,
    prepare: fn(Input) -> Prepared,
    /// The inputs other than [`Input::Right`] that the function refuses
    /// with [`ModeError::TagMismatch`].
    refused: &'static [(&'static str, Input)],
    /// The length of the output buffer, and of the part of it at the front
    /// that the function writes.
    buffer: usize,
    written: usize,
    /// The length of the tag buffer, or 0.
    tag: usize,
    /// Whether the call charges its key.
    charged: bool,
    /// A point before the first write.
    before: (FailurePoint, u32),
    /// Whether a failure there leaves the output as it was. Key wrap
    /// zeroizes it.
    untouched_before: bool,
    /// Points after the first 16 bytes are written.
    partway: &'static [(FailurePoint, u32)],
}

const BIT_FLIP: &[(&str, Input)] = &[("wrong", Input::Wrong)];

/// A mode that requests one block for each block of output, and no other.
const fn block_mode(name: &'static str, prepare: fn(Input) -> Prepared, len: usize) -> Function {
    Function {
        name,
        prepare,
        refused: &[],
        buffer: len,
        written: len,
        tag: 0,
        charged: false,
        before: (FailurePoint::BlockCall, 0),
        untouched_before: true,
        partway: &[(FailurePoint::BlockCall, 1), (FailurePoint::BlockCall, 2)],
    }
}

/// A key-wrap function, which holds the whole payload in its output buffer
/// from before its first block.
const fn key_wrap(
    name: &'static str,
    prepare: fn(Input) -> Prepared,
    refused: &'static [(&'static str, Input)],
    buffer: usize,
    written: usize,
) -> Function {
    Function {
        name,
        prepare,
        refused,
        buffer,
        written,
        tag: 0,
        charged: false,
        before: (FailurePoint::WrapStarted, 0),
        untouched_before: false,
        partway: &[(FailurePoint::BlockCall, 0), (FailurePoint::BlockCall, 20)],
    }
}

/// Every public mode function but those of [`RECORD_KEY_OPERATIONS`].
const FUNCTIONS: [Function; 19] = [
    block_mode(
        "ecb_encrypt",
        |_| {
            let mut key = EcbKey::new();
            key.set_key(&KEY).unwrap();
            uncounted(move |out, _| ecb_encrypt(&key, &ALIGNED, out))
        },
        48,
    ),
    block_mode(
        "ecb_decrypt",
        |_| {
            let mut key = EcbKey::new();
            key.set_key(&KEY).unwrap();
            uncounted(move |out, _| ecb_decrypt(&key, &ALIGNED, out))
        },
        48,
    ),
    block_mode(
        "cbc_encrypt",
        |_| {
            let mut key = CbcKey::new();
            key.set_key(&KEY).unwrap();
            uncounted(move |out, _| cbc_encrypt(&key, &[0x0f; 16], &ALIGNED, out))
        },
        48,
    ),
    block_mode(
        "cbc_decrypt",
        |_| {
            let mut key = CbcKey::new();
            key.set_key(&KEY).unwrap();
            uncounted(move |out, _| cbc_decrypt(&key, &[0x0f; 16], &ALIGNED, out))
        },
        48,
    ),
    block_mode(
        "ctr",
        |_| {
            let mut key = CtrKey::new();
            key.set_key(&KEY).unwrap();
            uncounted(move |out, _| ctr(&key, &[0xf0; 16], &PARTIAL, out))
        },
        45,
    ),
    // The hash subkey, three blocks of keystream and the tag mask.
    Function {
        charged: true,
        before: (FailurePoint::BlockCall, 1),
        partway: &[(FailurePoint::BlockCall, 2), (FailurePoint::BlockCall, 4)],
        ..block_mode("gcm_encrypt", prepare_gcm_encrypt, 45)
    },
    // The hash subkey, the tag mask and three blocks of keystream.
    Function {
        refused: BIT_FLIP,
        before: (FailurePoint::BlockCall, 2),
        partway: &[(FailurePoint::BlockCall, 3), (FailurePoint::BlockCall, 4)],
        ..block_mode("gcm_decrypt", prepare_gcm_decrypt, 45)
    },
    // Five blocks of CBC-MAC, the tag mask and three blocks of keystream.
    Function {
        tag: CCM_TAG_LEN,
        charged: true,
        before: (FailurePoint::BlockCall, 6),
        partway: &[(FailurePoint::BlockCall, 7), (FailurePoint::BlockCall, 8)],
        ..block_mode("ccm_encrypt", prepare_ccm_encrypt, 45)
    },
    // Five blocks of CBC-MAC and three of keystream, the tag mask, and the
    // three blocks of keystream of the output pass.
    Function {
        refused: &[("wrong", Input::Wrong), ("malformed", Input::Malformed)],
        charged: true,
        before: (FailurePoint::BlockCall, 9),
        partway: &[(FailurePoint::BlockCall, 10), (FailurePoint::BlockCall, 11)],
        ..block_mode("ccm_decrypt", prepare_ccm_decrypt, 45)
    },
    key_wrap("kw_wrap", |_| prepare_wrap(&ALIGNED, kw_wrap), &[], 56, 56),
    key_wrap(
        "kw_unwrap",
        |input| prepare_unwrap(input, &ALIGNED, kw_wrap, kw_unwrap),
        BIT_FLIP,
        48,
        48,
    ),
    key_wrap(
        "kw_wrap_inverse",
        |_| prepare_wrap(&ALIGNED, kw_wrap_inverse),
        &[],
        56,
        56,
    ),
    key_wrap(
        "kw_unwrap_inverse",
        |input| prepare_unwrap(input, &ALIGNED, kw_wrap_inverse, kw_unwrap_inverse),
        BIT_FLIP,
        48,
        48,
    ),
    key_wrap(
        "kwp_wrap",
        |_| prepare_wrap(&PARTIAL, |k, i, o| kwp_wrap(k, i, o).map(drop)),
        &[],
        70,
        56,
    ),
    key_wrap(
        "kwp_unwrap",
        |input| {
            prepare_unwrap(
                input,
                &PARTIAL,
                |k, i, o| kwp_wrap(k, i, o).map(drop),
                |k, i, o| kwp_unwrap(k, i, o).map(drop),
            )
        },
        BIT_FLIP,
        48,
        48,
    ),
    key_wrap(
        "kwp_wrap_inverse",
        |_| prepare_wrap(&PARTIAL, |k, i, o| kwp_wrap_inverse(k, i, o).map(drop)),
        &[],
        70,
        56,
    ),
    key_wrap(
        "kwp_unwrap_inverse",
        |input| {
            prepare_unwrap(
                input,
                &PARTIAL,
                |k, i, o| kwp_wrap_inverse(k, i, o).map(drop),
                |k, i, o| kwp_unwrap_inverse(k, i, o).map(drop),
            )
        },
        BIT_FLIP,
        48,
        48,
    ),
    // The tweak and three blocks of data, the last two of which are written
    // together.
    Function {
        before: (FailurePoint::BlockCall, 1),
        partway: &[(FailurePoint::BlockCall, 2), (FailurePoint::BlockCall, 3)],
        ..block_mode(
            "xts_encrypt",
            |_| {
                let mut key = XtsKey::new();
                set_xts_key(&mut key);
                uncounted(move |out, _| xts_encrypt(&key, 7, &PARTIAL, out))
            },
            45,
        )
    },
    Function {
        before: (FailurePoint::BlockCall, 1),
        partway: &[(FailurePoint::BlockCall, 2), (FailurePoint::BlockCall, 3)],
        ..block_mode(
            "xts_decrypt",
            |_| {
                let mut key = XtsKey::new();
                set_xts_key(&mut key);
                uncounted(move |out, _| xts_decrypt(&key, 7, &PARTIAL, out))
            },
            45,
        )
    },
];

/// Sets `key` for data units of the length of [`PARTIAL`].
fn set_xts_key(key: &mut XtsKey) {
    key.set_key(&[[0x71; 32], [0x2c; 32]].concat(), PARTIAL.len())
        .unwrap();
}

fn set_ccm_key(key: &mut Rc<CcmKey>) {
    let key = Rc::get_mut(key).unwrap();
    key.set_key(&KEY, CCM_TAG_LEN).unwrap();
}

fn prepare_gcm_encrypt(_: Input) -> Prepared {
    let mut key = Rc::new(GcmKey::new());
    Rc::get_mut(&mut key).unwrap().set_key(&KEY).unwrap();
    let counter = Rc::clone(&key);
    Prepared {
        call: Box::new(move |out, _| {
            gcm_encrypt(&key, &mut FixedRbg, &AAD, &PARTIAL, out).map(drop)
        }),
        invocations: Box::new(move || counter.invocations()),
    }
}

fn prepare_gcm_decrypt(input: Input) -> Prepared {
    let mut key = GcmKey::new();
    key.set_key(&KEY).unwrap();
    let mut ct = [0u8; 45];
    let mut sealed = gcm_encrypt(&key, &mut FixedRbg, &AAD, &PARTIAL, &mut ct).unwrap();
    if input == Input::Wrong {
        sealed.tag[15] ^= 1;
    }
    uncounted(move |out, _| gcm_decrypt(&key, &sealed.iv, &AAD, &ct, &sealed.tag, out))
}

fn prepare_ccm_encrypt(_: Input) -> Prepared {
    let mut key = Rc::new(CcmKey::new());
    set_ccm_key(&mut key);
    let counter = Rc::clone(&key);
    Prepared {
        call: Box::new(move |out, tag| ccm_encrypt(&key, &NONCE, &AAD, &PARTIAL, out, tag)),
        invocations: Box::new(move || counter.invocations()),
    }
}

fn prepare_ccm_decrypt(input: Input) -> Prepared {
    let mut key = Rc::new(CcmKey::new());
    set_ccm_key(&mut key);
    let counter = Rc::clone(&key);
    let (mut ct, mut tag) = ([0u8; 45], [0u8; CCM_TAG_LEN]);
    ccm_encrypt(&key, &NONCE, &AAD, &PARTIAL, &mut ct, &mut tag).unwrap();
    if input == Input::Wrong {
        tag[CCM_TAG_LEN - 1] ^= 1;
    }
    let nonce_len = if input == Input::Malformed { 6 } else { 13 };
    Prepared {
        call: Box::new(move |out, _| ccm_decrypt(&key, &NONCE[..nonce_len], &AAD, &ct, &tag, out)),
        invocations: Box::new(move || counter.invocations()),
    }
}

type KeyWrap = fn(&KwKey, &[u8], &mut [u8]) -> Result<(), ModeError>;

fn prepare_wrap(payload: &'static [u8], wrap: KeyWrap) -> Prepared {
    let mut key = KwKey::new();
    key.set_key(&KEY).unwrap();
    uncounted(move |out, _| wrap(&key, payload, out))
}

fn prepare_unwrap(input: Input, payload: &[u8], wrap: KeyWrap, unwrap: KeyWrap) -> Prepared {
    let mut key = KwKey::new();
    key.set_key(&KEY).unwrap();
    let mut wrapped = [0u8; 56];
    wrap(&key, payload, &mut wrapped).unwrap();
    if input == Input::Wrong {
        wrapped[55] ^= 1;
    }
    uncounted(move |out, _| unwrap(&key, &wrapped, out))
}

/// A buffer of `len` bytes between two guards, filled with [`PATTERN`].
struct Guarded {
    bytes: Vec<u8>,
}

impl Guarded {
    fn new(len: usize) -> Self {
        Self {
            bytes: std::vec![PATTERN; GUARD + len + GUARD],
        }
    }

    fn slice(&mut self) -> &mut [u8] {
        let end = self.bytes.len() - GUARD;
        &mut self.bytes[GUARD..end]
    }

    /// Asserts that the first `written` bytes of the buffer hold `value`
    /// and that every other byte, the guards included, is as it was.
    fn assert_holds(&self, written: usize, value: u8, what: &str) {
        for (i, byte) in self.bytes.iter().enumerate() {
            let inside = (GUARD..GUARD + written).contains(&i);
            let expected = if inside { value } else { PATTERN };
            assert_eq!(
                *byte,
                expected,
                "{what}: byte {} of the buffer",
                i.cast_signed() - GUARD.cast_signed()
            );
        }
    }
}

fn function(name: &str) -> &'static Function {
    static TABLE: [Function; 19] = FUNCTIONS;
    TABLE.iter().find(|f| f.name == name).unwrap()
}

/// The inputs `function` is run with, each with its name.
fn inputs(function: &Function) -> impl Iterator<Item = (&'static str, Input)> {
    core::iter::once(("right", Input::Right)).chain(function.refused.iter().copied())
}

/// The result of a call on `input` while the module is operational.
fn verdict(input: Input) -> Result<(), ModeError> {
    match input {
        Input::Right => Ok(()),
        Input::Wrong | Input::Malformed => Err(ModeError::TagMismatch),
    }
}

/// Runs `body` on each of `settings` in a process of its own.
fn each_in_a_process(test: &str, settings: &[String], body: impl Fn(&str)) {
    let settings: Vec<&str> = settings.iter().map(String::as_str).collect();
    isolated(&format!("output_tests::{test}"), &settings, body);
}

/// The crate's source files by module name, those of its tests left out.
/// The crate root is `lib`.
const SOURCES: [(&str, &str); 14] = [
    ("block", include_str!("block.rs")),
    ("ccm", include_str!("ccm.rs")),
    ("implementations", include_str!("implementations.rs")),
    ("kat", include_str!("kat.rs")),
    ("kw", include_str!("kw.rs")),
    ("lib", include_str!("lib.rs")),
    ("modes", include_str!("modes.rs")),
    ("observe", include_str!("observe.rs")),
    ("record_key", include_str!("record_key.rs")),
    ("tls12_record", include_str!("tls12_record.rs")),
    ("tls13_record", include_str!("tls13_record.rs")),
    ("wipe", include_str!("wipe.rs")),
    ("xts", include_str!("xts.rs")),
    ("xts_alpha", include_str!("xts_alpha.rs")),
];
const TEST_MODULES: [&str; 10] = [
    "accel",
    "error_text_tests",
    "output_tests",
    "profile_tests",
    "record_key_tests",
    "set_key_tests",
    "start",
    "tests",
    "tls12_record_tests",
    "tls13_record_tests",
];

/// The module `line` declares, when it declares one in a file of its own.
fn declared_module(line: &str) -> Option<&str> {
    let (visibility, name) = line.trim().strip_suffix(';')?.split_once("mod ")?;
    (visibility.is_empty() || visibility.starts_with("pub")).then_some(name)
}

/// The names of the `pub` functions and methods of `source` whose signature
/// names both `Result` and [`ModeError`], on however many lines.
fn mode_error_functions(source: &str) -> impl Iterator<Item = &str> {
    source.match_indices("fn ").filter_map(|(at, keyword)| {
        let before = source[..at].rsplit('\n').next()?.trim_start();
        let (signature, _) = source[at + keyword.len()..].split_once('{')?;
        let found = before.starts_with("pub ")
            && signature.contains("Result<")
            && signature.contains("ModeError");
        found.then(|| signature.split(['(', '<']).next())?
    })
}

/// The names of the public functions of the source that return a
/// [`ModeError`], without those whose names end in `_internal`. The
/// operations of the record keys, which share their names, have the name of
/// their module before them.
/// Fails when a module of the crate is not among the files read, and when
/// two of the functions share a name.
fn source_functions() -> BTreeSet<String> {
    let declared: BTreeSet<&str> = SOURCES
        .iter()
        .flat_map(|(_, source)| source.lines().filter_map(declared_module))
        .collect();
    let mut read: BTreeSet<&str> = SOURCES.iter().map(|(name, _)| *name).collect();
    read.remove("lib");
    read.extend(TEST_MODULES);
    assert_eq!(declared, read, "the crate's modules and the files read");

    let mut names: Vec<String> = SOURCES
        .iter()
        .flat_map(|(module, source)| {
            mode_error_functions(source).map(move |name| match *module {
                "tls12_record" | "tls13_record" => format!("{module}::{name}"),
                _ => String::from(name),
            })
        })
        .collect();
    names.sort_unstable();
    assert!(names.windows(2).all(|w| w[0] != w[1]), "{names:?}");
    names
        .into_iter()
        .filter(|name| !name.ends_with("_internal"))
        .collect()
}

/// The hidden functions that return a [`ModeError`] for a length alone, and
/// take no key and no buffer.
const LENGTH_CHECKS: [&str; 8] = [
    "check_cbc_len",
    "check_ccm_lengths",
    "check_gcm_lengths",
    "check_kw_ciphertext_len",
    "check_kw_plaintext_len",
    "check_kwp_ciphertext_len",
    "check_xts_len",
    "kwp_wrapped_len",
];

/// The operations of the TLS record keys. Each call changes its key, and a
/// refused record closes it, so `tests/record_key_states.rs` makes these
/// checks for them, with a key of its own for each call.
const RECORD_KEY_OPERATIONS: [&str; 4] = [
    "tls12_record::open",
    "tls12_record::seal",
    "tls13_record::open",
    "tls13_record::seal",
];

/// [`FUNCTIONS`], [`LENGTH_CHECKS`] and [`RECORD_KEY_OPERATIONS`] list
/// exactly the public functions of the source that return a [`ModeError`].
fn covers_source() {
    let mut listed: BTreeSet<&str> = FUNCTIONS.iter().map(|f| f.name).collect();
    assert_eq!(listed.len(), 19);
    listed.extend(LENGTH_CHECKS);
    listed.extend(RECORD_KEY_OPERATIONS);
    let found = source_functions();
    assert_eq!(listed, found.iter().map(String::as_str).collect());
}

/// A module that fails after the last computation of a call, a comparison
/// included, makes every mode function return `NotOperational`, in place of
/// a success and of a `TagMismatch`.
#[test]
fn final_state_check() {
    covers_source();
    let settings: Vec<String> = FUNCTIONS
        .iter()
        .flat_map(|f| inputs(f).map(|(input, _)| format!("{} {input}", f.name)))
        .collect();
    each_in_a_process("final_state_check", &settings, |setting| {
        let (name, input) = setting.split_once(' ').unwrap();
        let function = function(name);
        let (_, input) = inputs(function).find(|(n, _)| *n == input).unwrap();
        start_module();
        let prepared = (function.prepare)(input);
        let (mut out, mut tag) = (Guarded::new(function.buffer), Guarded::new(function.tag));
        assert_eq!(
            (prepared.call)(out.slice(), tag.slice()),
            verdict(input),
            "{setting}, on an operational module"
        );
        fail_at(FailurePoint::Computed, 0);
        assert_eq!(
            (prepared.call)(out.slice(), tag.slice()),
            Err(ModeError::Module(FAILED)),
            "{setting}"
        );
        assert_eq!(state(), State::Error);
    });
}

/// A module that fails once output has been written, or at the final state
/// check, leaves every byte the call may have written zero and every other
/// byte as it was. One that fails before the first write leaves the output
/// as it was, or zero for a key wrap or unwrap. The call keeps its charge
/// against the key's count at each point.
#[test]
fn failure_zeroizes_output() {
    covers_source();
    let settings: Vec<String> = FUNCTIONS
        .iter()
        .flat_map(|f| {
            let partway = (0..f.partway.len()).map(|i| format!("{} partway {i}", f.name));
            let end = inputs(f).map(|(input, _)| format!("{} end {input}", f.name));
            core::iter::once(format!("{} before -", f.name))
                .chain(partway)
                .chain(end)
        })
        .collect();
    each_in_a_process("failure_zeroizes_output", &settings, |setting| {
        let mut words = setting.split(' ');
        let function = function(words.next().unwrap());
        let (phase, which) = (words.next().unwrap(), words.next().unwrap());
        let (point, input) = match phase {
            "before" => (function.before, Input::Right),
            "partway" => (
                function.partway[which.parse::<usize>().unwrap()],
                Input::Right,
            ),
            _ => (
                (FailurePoint::Computed, 0),
                inputs(function).find(|(n, _)| *n == which).unwrap().1,
            ),
        };
        start_module();
        let prepared = (function.prepare)(input);

        let (mut out, mut tag) = (Guarded::new(function.buffer), Guarded::new(function.tag));
        let start = (prepared.invocations)();
        assert_eq!(
            (prepared.call)(out.slice(), tag.slice()),
            verdict(input),
            "{setting}, on an operational module"
        );
        let charge = (prepared.invocations)() - start;
        assert_eq!(charge != 0, function.charged, "{setting}");

        let (mut out, mut tag) = (Guarded::new(function.buffer), Guarded::new(function.tag));
        fail_at(point.0, point.1);
        assert_eq!(
            (prepared.call)(out.slice(), tag.slice()),
            Err(ModeError::Module(FAILED)),
            "{setting}"
        );
        assert_eq!(state(), State::Error);
        let expected = if phase == "before" && function.untouched_before {
            PATTERN
        } else {
            0
        };
        out.assert_holds(function.written, expected, setting);
        tag.assert_holds(function.tag, expected, setting);
        assert_eq!(
            (prepared.invocations)() - start,
            2 * charge,
            "{setting}: the charge of the failed call"
        );
    });
}
