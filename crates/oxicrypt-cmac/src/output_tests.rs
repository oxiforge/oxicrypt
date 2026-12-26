//! What [`cmac()`] and [`cmac_verify()`] return, and what [`cmac()`] leaves
//! in the caller's buffer, when the module fails during the call.
//!
//! A failure of the module is permanent for the process, so each case runs
//! through [`isolated`] in a process of its own, which Miri cannot start.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeSet;
use std::format;
use std::string::String;
use std::vec::Vec;

use oxicrypt_aes::ModeError;
use oxicrypt_aes::seam::{FailurePoint, fail_at};
use oxicrypt_module::{Error, State, state};

use crate::test_support::{isolated, start_module};
use crate::{CmacKey, cmac, cmac_verify};

const FAILED: Result<(), ModeError> = Err(ModeError::Module(Error::NotOperational {
    current: State::Error,
}));
/// Two blocks and a part of a third.
const MESSAGE: [u8; 45] = [0x99; 45];
/// Fills a buffer that nothing has written to, and the bytes around it.
const PATTERN: u8 = 0xa5;
const GUARD: usize = 16;

const KEY: [u8; 32] = [0x71; 32];

/// The crate's source files by module name, those of its tests left out.
/// The crate root is `lib`.
const SOURCES: [(&str, &str); 4] = [
    ("cmac", include_str!("cmac.rs")),
    ("kat", include_str!("kat.rs")),
    ("lib", include_str!("lib.rs")),
    ("wipe", include_str!("wipe.rs")),
];
const TEST_MODULES: [&str; 4] = ["accel", "output_tests", "set_key_tests", "start"];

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

/// The public functions of the source that return a [`ModeError`] are the
/// two these tests cover, and every module of the crate is among the files
/// read.
fn covers_source() {
    let declared: BTreeSet<&str> = SOURCES
        .iter()
        .flat_map(|(_, source)| source.lines().filter_map(declared_module))
        .collect();
    let mut read: BTreeSet<&str> = SOURCES.iter().map(|(name, _)| *name).collect();
    read.remove("lib");
    read.extend(TEST_MODULES);
    assert_eq!(declared, read, "the crate's modules and the files read");

    let functions: Vec<&str> = SOURCES
        .iter()
        .flat_map(|(_, source)| mode_error_functions(source))
        .collect();
    assert_eq!(functions, ["cmac", "cmac_verify"]);
}

/// A module that fails after the tag is computed, or after it is compared,
/// makes both functions return `NotOperational`, in place of a match and of
/// a mismatch.
#[test]
fn final_state_check() {
    covers_source();
    isolated(
        "output_tests::final_state_check",
        &["cmac", "cmac_verify right", "cmac_verify wrong"],
        |setting| {
            start_module();
            let mut key = CmacKey::new();
            key.set_key(&KEY, 16).unwrap();
            let mut mac = [0u8; 16];
            cmac(&key, &MESSAGE, &mut mac).unwrap();
            let expected = if setting == "cmac_verify wrong" {
                mac[15] ^= 1;
                Err(ModeError::TagMismatch)
            } else {
                Ok(())
            };
            let call = || {
                if setting == "cmac" {
                    cmac(&key, &MESSAGE, &mut [0u8; 16])
                } else {
                    cmac_verify(&key, &MESSAGE, &mac)
                }
            };
            assert_eq!(call(), expected, "{setting}, on an operational module");
            fail_at(FailurePoint::Computed, 0);
            assert_eq!(call(), FAILED, "{setting}");
            assert_eq!(state(), State::Error);
        },
    );
}

/// A module that fails at any block of [`cmac_verify()`]'s computation makes
/// it return `NotOperational`, in place of the verdict on a right MAC and on
/// a wrong one. The computation over [`MESSAGE`] has three blocks: a call
/// that may pass three gives its verdict.
#[test]
fn cmac_verify_fails_at_every_block() {
    isolated(
        "output_tests::cmac_verify_fails_at_every_block",
        &[
            "0 right", "0 wrong", "1 right", "1 wrong", "2 right", "2 wrong",
        ],
        |setting| {
            let (block, mac_given) = setting.split_once(' ').unwrap();
            start_module();
            let mut key = CmacKey::new();
            key.set_key(&KEY, 16).unwrap();
            let mut mac = [0u8; 16];
            cmac(&key, &MESSAGE, &mut mac).unwrap();
            let verdict = if mac_given == "wrong" {
                mac[15] ^= 1;
                Err(ModeError::TagMismatch)
            } else {
                Ok(())
            };
            fail_at(FailurePoint::BlockCall, 3);
            assert_eq!(cmac_verify(&key, &MESSAGE, &mac), verdict, "{setting}");
            assert_eq!(state(), State::Operational, "{setting}");

            fail_at(FailurePoint::BlockCall, block.parse().unwrap());
            assert_eq!(cmac_verify(&key, &MESSAGE, &mac), FAILED, "{setting}");
            assert_eq!(state(), State::Error, "{setting}");
        },
    );
}

/// [`cmac()`] writes the MAC once, at its end. A module that fails at the
/// last block before that leaves the buffer as it was, and one that fails at
/// the final state check leaves it zero, at every MAC length, with the
/// bytes around it as they were.
#[test]
fn failure_zeroizes_output() {
    covers_source();
    let settings: Vec<String> = (8..=16)
        .flat_map(|len| [format!("{len} before"), format!("{len} end")])
        .collect();
    let settings: Vec<&str> = settings.iter().map(String::as_str).collect();
    isolated(
        "output_tests::failure_zeroizes_output",
        &settings,
        |setting| {
            let (len, phase) = setting.split_once(' ').unwrap();
            let len: usize = len.parse().unwrap();
            let buffer = GUARD..GUARD + len;
            start_module();
            let mut key = CmacKey::new();
            key.set_key(&KEY, len).unwrap();

            let mut out = [PATTERN; GUARD + 16 + GUARD];
            assert_eq!(cmac(&key, &MESSAGE, &mut out[buffer.clone()]), Ok(()));
            assert_ne!(out[buffer.clone()], [PATTERN; 16][..len]);

            let mut out = [PATTERN; GUARD + 16 + GUARD];
            let mut expected = out;
            if phase == "before" {
                fail_at(FailurePoint::BlockCall, 2);
            } else {
                fail_at(FailurePoint::Computed, 0);
                expected[buffer.clone()].copy_from_slice(&[0; 16][..len]);
            }
            assert_eq!(cmac(&key, &MESSAGE, &mut out[buffer]), FAILED);
            assert_eq!(state(), State::Error);
            assert_eq!(out, expected, "{setting}");
        },
    );
}
