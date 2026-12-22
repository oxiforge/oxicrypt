//! The state of an implementation, read through `available` and `tested`,
//! each case in a process of its own.

#![allow(clippy::panic, clippy::unwrap_used)]

#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;

use oxicrypt_sha_accel::sha_ni::{available, compress256, self_test, tested};
use process::isolated;

const NAME: &str = "sha-ni";

/// H(0) from FIPS 180-4 §5.3.3.
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// SHA-256 of the empty message.
const EMPTY: [u32; 8] = [
    0xe3b0_c442,
    0x98fc_1c14,
    0x9afb_f4c8,
    0x996f_b924,
    0x27ae_41e4,
    0x649b_934c,
    0xa495_991b,
    0x7852_b855,
];

/// The one block of the padded empty message (FIPS 180-4 §5.1.1).
const BLOCK: [u8; 64] = {
    let mut block = [0; 64];
    block[0] = 0x80;
    block
};

fn declines() {
    let mut state = H0;
    assert!(!compress256(&mut state, &BLOCK));
    assert_eq!(state, H0);
}

fn serves() {
    let mut state = H0;
    assert!(compress256(&mut state, &BLOCK));
    assert_eq!(state, EMPTY);
}

#[test]
fn a_failed_check_leaves_it_untested() {
    isolated(module_path!(), "a_failed_check_leaves_it_untested", || {
        if !accel::runs(NAME, available) {
            return;
        }
        assert_eq!(self_test(|_| false), Some(false));
        assert!(available() && !tested());
        declines();
    });
}

#[test]
fn a_passed_check_makes_it_serve_for_good() {
    isolated(
        module_path!(),
        "a_passed_check_makes_it_serve_for_good",
        || {
            if !accel::runs(NAME, available) {
                return;
            }
            let passed = self_test(|compress| {
                assert!(!tested());
                let mut state = H0;
                compress(&mut state, &BLOCK);
                state == EMPTY
            });
            assert_eq!(passed, Some(true));
            assert!(available() && tested());
            serves();
            assert_eq!(self_test(|_| false), Some(false));
            assert!(tested());
            serves();
        },
    );
}

#[test]
fn eight_threads_get_one_answer() {
    isolated(module_path!(), "eight_threads_get_one_answer", || {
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
        accel::runs(NAME, available);
    });
}
