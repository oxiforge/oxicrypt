//! Verification under each algorithm profile, each in a process of its own,
//! since the profile belongs to the process.

#![allow(clippy::unwrap_used)]

use std::string::String;

use oxicrypt_module::{AlgorithmProfile, Error, active_profile};

use super::tests::{
    HASHES, INVALID, LENGTHS, MISMATCH, SCHEMES, Valid, call, case_in_own_process, initialise,
    named_service,
};
use super::vectors::VECTORS;
use super::{RsaHash, SignatureError};

/// Every function with every hash: the profile's services answer and the
/// others are refused by name. CNSA 1.0 and Migration admit SHA-384 at 3072
/// and 4096 bits, and CNSA 2.0 admits no RSA.
#[test]
fn each_profile_admits_its_services() {
    let profiles = [
        ("Unrestricted", AlgorithmProfile::Unrestricted),
        ("CNSA 1.0", AlgorithmProfile::Cnsa1),
        ("CNSA 2.0", AlgorithmProfile::Cnsa2),
        ("Migration", AlgorithmProfile::Migration),
    ];
    let test = "verify::profile::each_profile_admits_its_services";
    let Some(case) = case_in_own_process(test, &profiles.map(|(name, _)| String::from(name)))
    else {
        return;
    };
    let (_, profile) = profiles
        .into_iter()
        .find(|(name, _)| *name == case)
        .unwrap();
    initialise(profile);
    assert_eq!(active_profile(), profile);

    // Under Miri an exponent the module refuses shows that a service is
    // admitted, for the cost of a verification.
    let (e, refused) = if cfg!(miri) {
        (3, INVALID)
    } else {
        (65537, MISMATCH)
    };
    let mut admitted = 0;
    for scheme in SCHEMES {
        for len in LENGTHS {
            for hash in HASHES {
                let suite = hash == RsaHash::Sha384 && len != 256;
                let expected = match profile {
                    AlgorithmProfile::Unrestricted => refused,
                    AlgorithmProfile::Cnsa1 | AlgorithmProfile::Migration if suite => refused,
                    _ => Err(SignatureError::Module(Error::AlgorithmRestricted {
                        service: named_service(scheme, len, hash),
                    })),
                };
                // 0 is no signature under the modulus of all ones.
                let (n, signature) = ([0xff].repeat(len), [0].repeat(len));
                let got = call(scheme, hash, &n, e, b"message", &signature);
                assert_eq!(got, expected, "{scheme:?} {len} {hash:?} under {case}");
                admitted += usize::from(got == refused);
            }
        }
    }
    let services = match profile {
        AlgorithmProfile::Unrestricted => 18,
        AlgorithmProfile::Cnsa2 => 0,
        _ => 4,
    };
    assert_eq!(admitted, services, "{case}");
}

/// Under CNSA 1.0 a valid signature with SHA-384 verifies by both schemes at
/// 3072 and 4096 bits, and one with another hash or at 2048 bits is refused.
#[test]
fn sha384_verifies_under_cnsa1() {
    let test = "verify::profile::sha384_verifies_under_cnsa1";
    if case_in_own_process(test, &[String::from("CNSA 1.0")]).is_none() {
        return;
    }
    initialise(AlgorithmProfile::Cnsa1);
    let mut verified = 0;
    for v in VECTORS.iter().map(Valid::of) {
        let suite = v.hash == RsaHash::Sha384 && v.n.len() != 256;
        // Under Miri 3072 bits alone verify, for the cost of the others.
        if cfg!(miri) && suite && v.n.len() == 512 {
            continue;
        }
        let expected = if suite {
            Ok(())
        } else {
            Err(SignatureError::Module(Error::AlgorithmRestricted {
                service: named_service(v.scheme, v.n.len(), v.hash),
            }))
        };
        let got = call(v.scheme, v.hash, &v.n, v.e, &v.message, &v.signature);
        assert_eq!(got, expected, "{}", v.name());
        verified += usize::from(suite);
    }
    assert_eq!(verified, if cfg!(miri) { 2 } else { 4 });
}
