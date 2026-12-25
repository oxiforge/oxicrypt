//! Every setter of every TLS record key under each algorithm profile: it
//! admits a key size exactly when the profile admits AES-GCM at that size, a
//! refusal by the profile names the record-key service, and a key already
//! set keeps working after that refusal and after one of the key's length.
//!
//! The profile is process-global and fixed once the module is operational,
//! so each profile runs in a process of its own.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "record_keys/mod.rs"]
mod record_keys;
#[path = "record_keys/start.rs"]
mod start;

use oxicrypt_aes::{GcmKey, Tls12RecordKey, Tls13RecordKey};
use oxicrypt_module::{AlgorithmProfile, Error};
use record_keys::{KEY128, KEY256, RecordKey};
use start::{isolated_case, start};

/// The key sizes that `profile` admits, of AES-128 and AES-256.
fn admitted(profile: AlgorithmProfile) -> [bool; 2] {
    match profile {
        AlgorithmProfile::Unrestricted => [true, true],
        AlgorithmProfile::Cnsa1 | AlgorithmProfile::Cnsa2 | AlgorithmProfile::Migration => {
            [false, true]
        }
    }
}

fn setters<K: RecordKey>(profile: AlgorithmProfile) {
    let keys: [&[u8]; 2] = [&KEY128, &KEY256];
    for (name, set) in K::SETTERS {
        for ((key, service), admits) in keys.into_iter().zip(K::SERVICES).zip(admitted(profile)) {
            let what = format!("{} {name}, {} bytes, {profile}", K::NAME, key.len());
            assert_eq!(GcmKey::new().set_key(key).is_ok(), admits, "{what}");

            let mut sealing = K::sealing(&KEY256);
            let mut opening = K::opening(&KEY256);
            let first = sealing.next_record(b"first");
            assert_eq!(opening.content_of(&first).unwrap(), b"first", "{what}");

            let expected = if admits {
                Ok(())
            } else {
                Err(Error::AlgorithmRestricted { service })
            };
            assert_eq!(set(&mut K::default(), key), expected, "{what}");
            let refuse = |used: &mut K| {
                if !admits {
                    assert_eq!(set(used, key), expected, "{what}");
                }
                // The length comes before the profile, which has a service
                // for neither of these.
                for len in [15, 24] {
                    let refused = set(used, &KEY256[..len]);
                    assert_eq!(refused, Err(Error::InvalidInput), "{what}");
                }
            };

            // One key at a time: two that both started again would still
            // agree.
            refuse(&mut sealing);
            let second = sealing.next_record(b"second");
            assert_eq!(opening.content_of(&second).unwrap(), b"second", "{what}");
            refuse(&mut opening);
            let third = sealing.next_record(b"third");
            assert_eq!(opening.content_of(&third).unwrap(), b"third", "{what}");
        }
    }
}

#[test]
fn record_key_profiles() {
    for (case, profile) in [
        ("unrestricted", AlgorithmProfile::Unrestricted),
        ("cnsa1", AlgorithmProfile::Cnsa1),
        ("cnsa2", AlgorithmProfile::Cnsa2),
        ("migration", AlgorithmProfile::Migration),
    ] {
        isolated_case(module_path!(), "record_key_profiles", case, || {
            start(profile);
            setters::<Tls13RecordKey>(profile);
            setters::<Tls12RecordKey>(profile);
        });
    }
}
