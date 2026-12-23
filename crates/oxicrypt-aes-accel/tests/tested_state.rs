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
fn a_failed_check_leaves_it_untested() {
    isolated(module_path!(), "a_failed_check_leaves_it_untested", || {
        if accel::runs(AES_NI, aes_ni::available) {
            assert_eq!(aes_ni::self_test(|_, _| false), Some(false));
            assert!(aes_ni::available() && !aes_ni::tested());
            blocks_decline();
        }
        if accel::runs(PCLMUL, pclmul::available) {
            assert_eq!(pclmul::self_test(|_| false), Some(false));
            assert!(pclmul::available() && !pclmul::tested());
            product_declines();
        }
    });
}

/// Each has a state of its own: the block function serves while the
/// multiplication still declines.
#[test]
fn a_passed_check_makes_it_serve_for_good() {
    isolated(
        module_path!(),
        "a_passed_check_makes_it_serve_for_good",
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
        },
    );
}

#[test]
fn eight_threads_get_one_answer() {
    isolated(module_path!(), "eight_threads_get_one_answer", || {
        for (name, available, tested) in [
            (
                AES_NI,
                aes_ni::available as fn() -> bool,
                aes_ni::tested as fn() -> bool,
            ),
            (PCLMUL, pclmul::available, pclmul::tested),
        ] {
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
    });
}
