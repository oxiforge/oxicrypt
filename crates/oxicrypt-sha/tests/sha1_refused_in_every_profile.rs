//! `sha1` and `Sha1::new` are refused: by the profile while the module is
//! operational, whichever profile it runs, and by the state otherwise.

#![allow(clippy::unwrap_used, clippy::panic)]

mod common;

use common::{PROFILES, UNSIGNED_TEST_BINARY, enter, isolated_case};
use oxicrypt_module::{Error, Service, State, initialize_with_profile};

const NAME: &str = "sha1_refused_in_every_profile";

fn assert_refused(error: Error) {
    assert_eq!(oxicrypt_sha::sha1(b"abc"), Err(error));
    assert_eq!(oxicrypt_sha::Sha1::new().err(), Some(error));
}

#[test]
fn sha1_refused_in_every_profile() {
    for (case, profile) in PROFILES {
        isolated_case(module_path!(), NAME, case, || {
            initialize_with_profile(UNSIGNED_TEST_BINARY, oxicrypt_sha::KATS, profile).unwrap();
            assert_refused(Error::AlgorithmRestricted {
                service: Service::Sha1,
            });
        });
    }
    for current in [State::PowerOff, State::Error] {
        isolated_case(module_path!(), NAME, &format!("{current:?}"), || {
            enter(current);
            assert_refused(Error::NotOperational { current });
        });
    }
}
