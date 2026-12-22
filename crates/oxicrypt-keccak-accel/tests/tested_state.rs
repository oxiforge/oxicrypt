//! The state of an implementation, read through `available` and `tested`,
//! each case in a process of its own.

#![allow(clippy::panic, clippy::unwrap_used)]

#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[path = "../../oxicrypt-sha/tests/common/isolated.rs"]
mod process;

use oxicrypt_keccak_accel::avx2::{available, permute_x4, self_test, tested};
use oxicrypt_sha::keccak::keccak_f1600;
use process::isolated;

const NAME: &str = "keccak-avx2";

type States = [[u64; 25]; 4];

fn input() -> States {
    core::array::from_fn(|i| [i as u64; 25])
}

fn expected() -> States {
    let mut states = input();
    states.iter_mut().for_each(keccak_f1600);
    states
}

fn declines() {
    let mut states = input();
    assert!(!permute_x4(&mut states));
    assert_eq!(states, input());
}

fn serves() {
    let mut states = input();
    assert!(permute_x4(&mut states));
    assert_eq!(states, expected());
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
            let passed = self_test(|permute| {
                assert!(!tested());
                let mut states = input();
                permute(&mut states);
                states == expected()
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
