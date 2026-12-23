//! The state of each implementation, read through `available` and `tested`,
//! each case in a process of its own.

#![allow(clippy::panic, clippy::unwrap_used)]

#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;
#[path = "common/vectors.rs"]
mod vectors;

use oxicrypt_aes_accel::{aes_ni, pclmul};
use process::isolated;
use vectors::{BLOCK, CIPHERTEXT, PLAINTEXT, PRODUCT, SUBKEY, schedule};

const AES_NI: &str = "aes-ni";
const PCLMUL: &str = "pclmul";

fn blocks_decline() {
    for serve in [aes_ni::encrypt_block, aes_ni::decrypt_block] {
        let mut block = PLAINTEXT;
        assert!(!serve(&schedule(), 10, &mut block));
        assert_eq!(block, PLAINTEXT);
    }
}

/// Each function against the published answer: the two of a wrong cipher can
/// undo each other.
fn blocks_serve() {
    let mut block = PLAINTEXT;
    assert!(aes_ni::encrypt_block(&schedule(), 10, &mut block));
    assert_eq!(block, CIPHERTEXT);
    let mut block = CIPHERTEXT;
    assert!(aes_ni::decrypt_block(&schedule(), 10, &mut block));
    assert_eq!(block, PLAINTEXT);
}

fn product_declines() {
    let mut out = [0xcd; 16];
    assert!(!pclmul::ghash_mul(&BLOCK, &SUBKEY, &mut out));
    assert_eq!(out, [0xcd; 16]);
}

fn product_serves() {
    let mut out = [0; 16];
    assert!(pclmul::ghash_mul(&BLOCK, &SUBKEY, &mut out));
    assert_eq!(out, PRODUCT);
}

#[test]
fn a_failed_check_leaves_the_block_functions_untested() {
    isolated(
        module_path!(),
        "a_failed_check_leaves_the_block_functions_untested",
        || {
            if accel::runs(AES_NI, aes_ni::available) {
                assert_eq!(aes_ni::self_test(|_, _| false), Some(false));
                assert!(aes_ni::available() && !aes_ni::tested());
                blocks_decline();
            }
        },
    );
}

#[test]
fn a_failed_check_leaves_the_multiplication_untested() {
    isolated(
        module_path!(),
        "a_failed_check_leaves_the_multiplication_untested",
        || {
            if accel::runs(PCLMUL, pclmul::available) {
                assert_eq!(pclmul::self_test(|_| false), Some(false));
                assert!(pclmul::available() && !pclmul::tested());
                product_declines();
            }
        },
    );
}

/// The multiplication has a state of its own and still declines.
#[test]
fn a_passed_check_makes_the_block_functions_serve_for_good() {
    isolated(
        module_path!(),
        "a_passed_check_makes_the_block_functions_serve_for_good",
        || {
            if accel::runs(AES_NI, aes_ni::available) {
                let passed = aes_ni::self_test(|encrypt, decrypt| {
                    assert!(!aes_ni::tested());
                    let mut block = PLAINTEXT;
                    encrypt(&schedule(), 10, &mut block);
                    let encrypted = block == CIPHERTEXT;
                    decrypt(&schedule(), 10, &mut block);
                    encrypted && block == PLAINTEXT
                });
                assert_eq!(passed, Some(true));
                assert!(aes_ni::available() && aes_ni::tested());
                blocks_serve();
                assert_eq!(aes_ni::self_test(|_, _| false), Some(false));
                assert!(aes_ni::tested());
                blocks_serve();
            }
            product_declines();
        },
    );
}

/// The block functions have a state of their own and still decline.
#[test]
fn a_passed_check_makes_the_multiplication_serve_for_good() {
    isolated(
        module_path!(),
        "a_passed_check_makes_the_multiplication_serve_for_good",
        || {
            if accel::runs(PCLMUL, pclmul::available) {
                let passed = pclmul::self_test(|multiply| {
                    assert!(!pclmul::tested());
                    let mut out = [0; 16];
                    multiply(&BLOCK, &SUBKEY, &mut out);
                    out == PRODUCT
                });
                assert_eq!(passed, Some(true));
                assert!(pclmul::available() && pclmul::tested());
                product_serves();
                assert_eq!(pclmul::self_test(|_| false), Some(false));
                assert!(pclmul::tested());
                product_serves();
            }
            blocks_decline();
        },
    );
}

/// Eight threads probe `available` at once, and none makes it tested.
fn probe_from_eight_threads(name: &str, available: fn() -> bool, tested: fn() -> bool) {
    let start = std::sync::Barrier::new(8);
    let answers: Vec<bool> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    available()
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(answers, [available(); 8]);
    assert!(!tested());
    accel::runs(name, available);
}

#[test]
fn eight_threads_get_one_answer_for_the_block_functions() {
    isolated(
        module_path!(),
        "eight_threads_get_one_answer_for_the_block_functions",
        || probe_from_eight_threads(AES_NI, aes_ni::available, aes_ni::tested),
    );
}

#[test]
fn eight_threads_get_one_answer_for_the_multiplication() {
    isolated(
        module_path!(),
        "eight_threads_get_one_answer_for_the_multiplication",
        || probe_from_eight_threads(PCLMUL, pclmul::available, pclmul::tested),
    );
}
