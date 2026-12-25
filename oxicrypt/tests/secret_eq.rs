//! `Module::secret_eq` against the signed library: its answers, its refusal
//! on a module that is not operational, slices of different lengths included,
//! and the result of each code `oxi_secret_eq` can return.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use common::init;
use oxicrypt::{Error, Profile};

/// Slices of different lengths, the shorter one a prefix of the longer, so
/// that a comparison over the shorter length would find them equal. The last
/// two pairs have lengths that agree in their low byte.
const UNEQUAL_LENGTHS: [(&[u8], &[u8]); 6] = [
    (b"0123456789abcdef", b"0123456789abcde"),
    (b"0", b""),
    (b"0123456789abcdef", b"0123456789abcdef\0"),
    (&[7; 64], &[7; 32]),
    (&[7; 256], b""),
    (&[7; 257], &[7]),
];

#[test]
fn answers_on_an_operational_module() {
    let m = init(Profile::Cnsa2).expect("the signed fixture library initialises");
    assert_eq!(m.secret_eq(b"", b""), Ok(true));
    // The last three stand on both sides of what one byte counts.
    for len in [1, 32, 64, 255, 256, 257] {
        let a = vec![0x5a_u8; len];
        assert_eq!(m.secret_eq(&a, &a.clone()), Ok(true), "{len} bytes");
        assert_eq!(m.secret_eq(&a, &a), Ok(true), "one slice of {len} bytes");
        for at in 0..len {
            let mut b = a.clone();
            b[at] ^= 1;
            assert_eq!(m.secret_eq(&a, &b), Ok(false), "byte {at} of {len}");
            assert_eq!(m.secret_eq(&b, &a), Ok(false), "byte {at} of {len}");
        }
    }
    for (a, b) in UNEQUAL_LENGTHS {
        assert_eq!(m.secret_eq(a, b), Ok(false), "{a:?}, {b:?}");
        assert_eq!(m.secret_eq(b, a), Ok(false), "{b:?}, {a:?}");
    }
}

/// The library is never initialised, and the shims tell `Module::init` alone
/// that it is operational.
#[cfg(target_os = "linux")]
#[test]
fn refuses_on_a_module_not_operational() {
    let after_init = common::shim(
        "operational-once",
        "static int calls;\n\
         int oxi_is_operational(void) { return calls++ == 0 ? 1 : 0; }\n",
    );
    let without_init = common::shim_without_init("noinit-secret-eq");
    // The first object that defines a function is the one the loader binds.
    let both = format!("{}:{}", after_init.display(), without_init.display());
    common::run_in_child_with_shim(
        "refuses_on_a_module_not_operational_child",
        std::path::Path::new(&both),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by refuses_on_a_module_not_operational in a process whose library is not operational"]
fn refuses_on_a_module_not_operational_child() {
    let m = init(Profile::Cnsa2).unwrap();
    assert!(!m.is_operational());
    // These calls reach the library itself.
    assert_eq!(m.secret_eq(b"same", b"same"), Err(Error::NotOperational));
    assert_eq!(m.secret_eq(b"same", b"some"), Err(Error::NotOperational));
    assert_eq!(m.secret_eq(b"", b""), Err(Error::NotOperational));
    for (a, b) in UNEQUAL_LENGTHS {
        assert_eq!(m.secret_eq(a, b), Err(Error::NotOperational), "{a:?}");
        assert_eq!(m.secret_eq(b, a), Err(Error::NotOperational), "{b:?}");
    }
}

/// Stands for the library's function: returns the code in the environment
/// for the arguments the test below passes, and 98 for any other.
#[cfg(target_os = "linux")]
const CODE_SHIM: &str = r#"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int oxi_secret_eq(const uint8_t *a, const uint8_t *b, uintptr_t len)
{
    if (a == NULL || b == NULL || (len != 0 && len != 4)) return 98;
    if (len == 4 && memcmp(a, "left", 4) != 0) return 98;
    if (len == 4 && memcmp(b, "left", 4) != 0 && memcmp(b, "rite", 4) != 0) return 98;
    return atoi(getenv("OXICRYPT_TEST_CODE"));
}
"#;

#[cfg(target_os = "linux")]
#[test]
fn each_code_has_its_result() {
    common::run_in_child_with_shim(
        "each_code_has_its_result_child",
        &common::shim("secret-eq-codes", CODE_SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_code_has_its_result in a process where a shim stands for oxi_secret_eq"]
fn each_code_has_its_result_child() {
    let m = init(Profile::Cnsa2).unwrap();
    let left = b"left".to_vec();
    let same = left.clone();
    for (code, expected) in [
        (0, Ok(true)),
        (22, Ok(false)),
        (1, Err(Error::NotOperational)),
        (5, Err(Error::InvalidInput)),
        (10, Err(Error::NullPointer)),
        (255, Err(Error::Internal)),
        (99, Err(Error::Unknown(99))),
        (-1, Err(Error::Unknown(-1))),
    ] {
        // SAFETY: the one test of this process runs alone, so no other thread
        // reads or writes the environment.
        unsafe { std::env::set_var("OXICRYPT_TEST_CODE", code.to_string()) };
        // The code decides, whatever the strings hold.
        for (a, b) in [
            (&left[..], &b"rite"[..]),
            (&left, &same),
            (&left, &left),
            (b"", b""),
        ] {
            assert_eq!(m.secret_eq(a, b), expected, "code {code}, {a:?}, {b:?}");
        }
    }
}
