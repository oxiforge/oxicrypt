//! Drives every `oxi_rsa_*_verify_*` function of `oxicrypt.h` over sequences
//! of calls decoded from the input: with the modulus, the public exponent, the
//! message and the signature of a valid signature, changed or replaced, with
//! NULL pointers, ranges that pass the end of the address space, and buffers
//! that overlap each other.
//!
//! The target predicts the exact code of every call from the order of checks
//! the header states, and fails when the call returns another, so a
//! verification that accepts anything but the known signature fails it. It
//! also fails when a call writes to an input. AddressSanitizer, built into the
//! library as well, reports an access outside the buffers passed.
//!
//! A signature that differs from the known one is taken for a mismatch. The
//! assumption is that an input never holds another valid one, such as a PSS
//! signature with another salt, which takes the private key to make.
//!
//! The module runs under profile 0, Unrestricted, and stays operational.
//! `README.md` lists the codes this leaves out.

#![no_main]

use core::ffi::c_int;
use core::ptr;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the other targets use the rest of it
mod shared;
#[allow(dead_code)] // the tests of the library use the rest of it
#[path = "../../src/rsa/signatures.rs"]
mod signatures;

use shared::{
    ARENA, Before, INVALID_INPUT, Input, OK, SENTINEL, TAG_MISMATCH, Use, expect_eq, hex,
    initialise, operational, place, refusal, too_long, varied,
};
use signatures::{MODULI, SIGNATURES};

const MAX_OPS: usize = 32;
/// The most calls of one input that reach the arithmetic.
const MAX_COSTLY: usize = 8;

type VerifyFn = unsafe extern "C" fn(*const u8, u64, *const u8, usize, *const u8) -> c_int;

macro_rules! functions {
    ($($name:ident,)*) => {
        unsafe extern "C" {
            $(fn $name(n: *const u8, e: u64, msg: *const u8, len: usize, sig: *const u8) -> c_int;)*
        }
        /// Each function with its name, in the order of [`SIGNATURES`].
        const FUNCTIONS: [(&str, VerifyFn); 18] = [$((stringify!($name), $name),)*];
    };
}

functions! {
    oxi_rsa_pkcs1_v15_verify_2048_sha256,
    oxi_rsa_pkcs1_v15_verify_2048_sha384,
    oxi_rsa_pkcs1_v15_verify_2048_sha512,
    oxi_rsa_pkcs1_v15_verify_3072_sha256,
    oxi_rsa_pkcs1_v15_verify_3072_sha384,
    oxi_rsa_pkcs1_v15_verify_3072_sha512,
    oxi_rsa_pkcs1_v15_verify_4096_sha256,
    oxi_rsa_pkcs1_v15_verify_4096_sha384,
    oxi_rsa_pkcs1_v15_verify_4096_sha512,
    oxi_rsa_pss_verify_2048_sha256,
    oxi_rsa_pss_verify_2048_sha384,
    oxi_rsa_pss_verify_2048_sha512,
    oxi_rsa_pss_verify_3072_sha256,
    oxi_rsa_pss_verify_3072_sha384,
    oxi_rsa_pss_verify_3072_sha512,
    oxi_rsa_pss_verify_4096_sha256,
    oxi_rsa_pss_verify_4096_sha384,
    oxi_rsa_pss_verify_4096_sha512,
}

/// The sum of two big-endian numbers of one length, which must fit it.
fn sum(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut carry = 0;
    let mut sum = a.to_vec();
    for (byte, b) in sum.iter_mut().zip(b).rev() {
        let digit = u16::from(*byte) + u16::from(*b) + carry;
        *byte = digit.to_be_bytes()[1];
        carry = digit >> 8;
    }
    assert_eq!(carry, 0);
    sum
}

/// Calls one function. Returns whether the call reached the arithmetic.
fn verify(input: &mut Input<'_>, arena: &mut [u8]) -> bool {
    let index = usize::from(input.byte()) % FUNCTIONS.len();
    let (name, function) = FUNCTIONS[index];
    let signature = hex(SIGNATURES[index].empty);
    let modulus = MODULI.iter().find(|m| m.len() == 2 * signature.len());
    let modulus = hex(modulus.expect("a modulus of the signature's length"));

    let none = ptr::null_mut();
    let n = varied(input, modulus.clone());
    let n = place(input, arena, none, &n);
    // The signature, the same number plus the modulus, or a change of it.
    let sig = if input.one_in(8) {
        sum(&signature, &modulus)
    } else {
        varied(input, signature.clone())
    };
    let sig = place(input, arena, none, &sig);
    let mut msg = {
        let len = if input.one_in(2) { input.byte() } else { 0 };
        place(input, arena, none, &vec![0x5a; usize::from(len)])
    };
    if input.one_in(16) {
        msg = too_long(input, arena);
    }
    let e = match input.byte() % 8 {
        0 => u64::from(input.u16()),
        1 => 65_537,
        2 => u64::MAX - u64::from(input.byte()),
        _ => u64::MAX,
    };

    // The arguments may share bytes, so what they hold is read here.
    let held = [&n, &sig, &msg].map(|a| a.contents(arena));
    let mut computed = false;
    let want = refusal(&[
        (&n, Use::Reads),
        (&sig, Use::Reads),
        (&msg, Use::ReadsOptional),
    ])
    .unwrap_or_else(|| {
        let odd = held[0].last().is_some_and(|b| b % 2 == 1);
        if !odd || held[0][0] < 0x80 || e % 2 == 0 || e < 65_537 || held[1] >= held[0] {
            return INVALID_INPUT;
        }
        computed = true;
        let valid = held[0] == modulus && e == u64::MAX && held[1] == signature;
        if valid && held[2].is_empty() {
            OK
        } else {
            TAG_MISMATCH
        }
    });
    let args = [&n, &sig, &msg];
    let before = Before::of(arena, &args);
    // SAFETY: each pointer is valid for the read, or a range the function
    // refuses before it reads it.
    let rc = unsafe { function(n.ptr, e, msg.ptr, msg.len, sig.ptr) };
    expect_eq("a verification", name, rc, want);
    before.check(name, arena, &args, &[false; 3]);
    computed
}

fuzz_target!(
    init: initialise(),
    |data: &[u8]| {
        let mut input = Input { data };
        let mut arena = vec![SENTINEL; ARENA];
        let mut costly = 0;
        for _ in 0..MAX_OPS {
            if input.is_empty() || costly >= MAX_COSTLY {
                break;
            }
            costly += usize::from(verify(&mut input, &mut arena));
        }
        assert!(operational(), "the module left its operational state");
    }
);
