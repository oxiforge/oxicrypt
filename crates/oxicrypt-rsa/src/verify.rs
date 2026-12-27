//! RSA signature verification: RSASSA-PKCS1-v1_5 and RSASSA-PSS of FIPS
//! 186-5 §5.4 and RFC 8017 §8, at 2048, 3072 and 4096 bits, with SHA-256,
//! SHA-384 or SHA-512.
//!
//! The scheme, the size and the hash select the service a call is gated on.
//! The six public functions share one body, which works on public values only
//! and returns at the first check that fails. Their testing interfaces and the
//! power-up self-tests run the same body behind
//! [`require_self_test_started`], which admits the module state `SelfTest`
//! on the thread of the self-tests, and without the profile gate.

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use oxicrypt_module::{
    Error, SelfTestStarted, Service, ct_eq, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started, require_self_test_started_token,
};
use oxicrypt_sha::sha256::Sha256;
use oxicrypt_sha::sha384::Sha384;
use oxicrypt_sha::sha512::Sha512;

use crate::bigint2048::U2048;
use crate::bigint3072::U3072;
use crate::bigint4096::U4096;
use crate::mont2048::MontCtx2048;
use crate::mont3072::MontCtx3072;
use crate::mont4096::MontCtx4096;

#[cfg(test)]
mod encoding;
#[cfg(test)]
mod kats;
pub(crate) mod known_answers;
#[cfg(test)]
mod profile;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

/// The hash of an RSA signature. In PSS it is also the hash of MGF1, and the
/// salt has its length.
///
/// The enum is non-exhaustive: a caller outside this crate matches it with
/// a wildcard arm, which a variant added in a later release reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RsaHash {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// The error of the six verification functions, such as
/// [`pkcs1_v15_verify_2048`].
///
/// The enum is non-exhaustive: a caller outside this crate matches it with
/// a wildcard arm, which a variant added in a later release reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// The signature is not one of the message under the public key, by the
    /// scheme and the hash of the call.
    Mismatch,
    /// The module refused the operation. It gives no answer about the
    /// signature, except with [`Error::InvalidInput`]: the public key fails
    /// its checks, the signature as an integer is not below `n`, or the hash
    /// does not accept a message of that length.
    Module(Error),
}

impl From<Error> for SignatureError {
    fn from(e: Error) -> Self {
        Self::Module(e)
    }
}

impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Mismatch => write!(
                f,
                "the signature did not verify; the message or the signature \
                 was modified, the public key is another signer's, or the \
                 signer used another scheme or hash"
            ),
            Self::Module(e) => write!(f, "the module refused the operation: {e}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Scheme {
    Pkcs1V15,
    Pss,
}

#[derive(Debug, Clone, Copy)]
enum Size {
    Bits2048,
    Bits3072,
    Bits4096,
}

/// RSAVP1 of RFC 8017 §5.2.2 on the modulus `n`, the exponent `e` and a
/// signature below `n`; `None` for a modulus the arithmetic refuses, which
/// the public-key checks refuse before it.
type PublicOperation<const K: usize> = fn(&[u8; K], u64, &[u8; K]) -> Option<[u8; K]>;

/// A modulus size of `K` bytes and its arithmetic.
struct Modulus<const K: usize> {
    size: Size,
    public_operation: PublicOperation<K>,
}

const RSA_2048: Modulus<256> = Modulus {
    size: Size::Bits2048,
    public_operation: |n, e, signature| {
        let n = MontCtx2048::new(U2048::from_be_bytes(n))?;
        let s = U2048::from_be_bytes(signature);
        Some(n.pow_public_u64(&s, e).to_be_bytes())
    },
};

const RSA_3072: Modulus<384> = Modulus {
    size: Size::Bits3072,
    public_operation: |n, e, signature| {
        let n = MontCtx3072::new(U3072::from_be_bytes(n))?;
        let s = U3072::from_be_bytes(signature);
        Some(n.pow_public_u64(&s, e).to_be_bytes())
    },
};

const RSA_4096: Modulus<512> = Modulus {
    size: Size::Bits4096,
    public_operation: |n, e, signature| {
        let n = MontCtx4096::new(U4096::from_be_bytes(n))?;
        let s = U4096::from_be_bytes(signature);
        Some(n.pow_public_u64(&s, e).to_be_bytes())
    },
};

/// The service of a verification.
const fn service(scheme: Scheme, size: Size, hash: RsaHash) -> Service {
    use RsaHash::{Sha256, Sha384, Sha512};
    use Scheme::{Pkcs1V15, Pss};
    use Size::{Bits2048, Bits3072, Bits4096};
    match (scheme, size, hash) {
        (Pkcs1V15, Bits2048, Sha256) => Service::RsaPkcs1v15Verify2048Sha256,
        (Pkcs1V15, Bits2048, Sha384) => Service::RsaPkcs1v15Verify2048Sha384,
        (Pkcs1V15, Bits2048, Sha512) => Service::RsaPkcs1v15Verify2048Sha512,
        (Pkcs1V15, Bits3072, Sha256) => Service::RsaPkcs1v15Verify3072Sha256,
        (Pkcs1V15, Bits3072, Sha384) => Service::RsaPkcs1v15Verify3072Sha384,
        (Pkcs1V15, Bits3072, Sha512) => Service::RsaPkcs1v15Verify3072Sha512,
        (Pkcs1V15, Bits4096, Sha256) => Service::RsaPkcs1v15Verify4096Sha256,
        (Pkcs1V15, Bits4096, Sha384) => Service::RsaPkcs1v15Verify4096Sha384,
        (Pkcs1V15, Bits4096, Sha512) => Service::RsaPkcs1v15Verify4096Sha512,
        (Pss, Bits2048, Sha256) => Service::RsaPssVerify2048Sha256,
        (Pss, Bits2048, Sha384) => Service::RsaPssVerify2048Sha384,
        (Pss, Bits2048, Sha512) => Service::RsaPssVerify2048Sha512,
        (Pss, Bits3072, Sha256) => Service::RsaPssVerify3072Sha256,
        (Pss, Bits3072, Sha384) => Service::RsaPssVerify3072Sha384,
        (Pss, Bits3072, Sha512) => Service::RsaPssVerify3072Sha512,
        (Pss, Bits4096, Sha256) => Service::RsaPssVerify4096Sha256,
        (Pss, Bits4096, Sha384) => Service::RsaPssVerify4096Sha384,
        (Pss, Bits4096, Sha512) => Service::RsaPssVerify4096Sha512,
    }
}

/// The body of the six public functions: the gate of the service the
/// arguments select, the work with its result held, the final state check,
/// the answer.
fn verify<const K: usize>(
    scheme: Scheme,
    modulus: &Modulus<K>,
    hash: RsaHash,
    (n, e): (&[u8; K], u64),
    message: &[u8],
    signature: &[u8; K],
) -> Result<(), SignatureError> {
    require_operational()?;
    require_allowed(service(scheme, modulus.size, hash))?;
    let held = verify_unchecked(scheme, modulus, hash, (n, e), message, signature);
    crate::verification_held();
    require_operational_for_output()?;
    held
}

/// The body of the testing interfaces and of the power-up self-tests: that of
/// [`verify`], without its profile gate, and admitted in `SelfTest` on the
/// thread running the self-tests.
fn verify_guarded<const K: usize>(
    scheme: Scheme,
    modulus: &Modulus<K>,
    hash: RsaHash,
    (n, e): (&[u8; K], u64),
    message: &[u8],
    signature: &[u8; K],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    let held = verify_unchecked(scheme, modulus, hash, (n, e), message, signature);
    crate::verification_held();
    require_self_test_started()?;
    held
}

/// The work of a verification, up to the first check that fails. The caller
/// makes the gate before it and the final state check after it.
fn verify_unchecked<const K: usize>(
    scheme: Scheme,
    modulus: &Modulus<K>,
    hash: RsaHash,
    (n, e): (&[u8; K], u64),
    message: &[u8],
    signature: &[u8; K],
) -> Result<(), SignatureError> {
    let started = require_self_test_started_token()?;
    // Two byte arrays of one length order as the big-endian integers do.
    if !public_key_is_valid(n, e) || signature >= n {
        return Err(Error::InvalidInput.into());
    }
    let message_hash = digest(hash, &started, &[message])?;
    let encoded = (modulus.public_operation)(n, e, signature).ok_or(Error::InvalidInput)?;
    if encoding_matches(scheme, hash, &started, &message_hash, &encoded)? {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

/// Whether `encoded` is an encoding of the message by `scheme`.
fn encoding_matches<const K: usize>(
    scheme: Scheme,
    hash: RsaHash,
    started: &SelfTestStarted,
    message_hash: &Digest,
    encoded: &[u8; K],
) -> Result<bool, Error> {
    match scheme {
        Scheme::Pkcs1V15 => Ok(ct_eq(encoded, &pkcs1_v15_encoding::<K>(hash, message_hash))),
        Scheme::Pss => pss_matches(hash, started, message_hash, encoded),
    }
}

/// Whether `e` is odd and above 2^16, `n` is odd and the top bit of `n` is
/// set (FIPS 186-5 §5.1 and Appendix A.1.1).
fn public_key_is_valid<const K: usize>(n: &[u8; K], e: u64) -> bool {
    e % 2 == 1 && e > 1 << 16 && n[K - 1] % 2 == 1 && n[0] >= 0x80
}

/// A hash value of up to 64 bytes.
struct Digest {
    bytes: [u8; 64],
    len: usize,
}

impl Digest {
    fn new(value: &[u8]) -> Self {
        let mut bytes = [0; 64];
        bytes[..value.len()].copy_from_slice(value);
        Self {
            bytes,
            len: value.len(),
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The hash of `parts` one after the other. It is made by the hidden forms of
/// the hash types, which check the module state and not the profile, so a
/// profile that refuses the hash as a service does not refuse the signature.
fn digest(hash: RsaHash, started: &SelfTestStarted, parts: &[&[u8]]) -> Result<Digest, Error> {
    match hash {
        RsaHash::Sha256 => {
            let mut h = Sha256::new_internal()?;
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(bytes) = crate::seam::take_message_len() {
                h.preset_message_len(bytes);
            }
            for part in parts {
                h.update(part);
            }
            let mut out = [0; 32];
            h.finalize_into_with(started, &mut out)?;
            Ok(Digest::new(&out))
        }
        RsaHash::Sha384 => {
            let mut h = Sha384::new_internal()?;
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(bytes) = crate::seam::take_message_len() {
                h.preset_message_len(bytes);
            }
            for part in parts {
                h.update(part);
            }
            let mut out = [0; 48];
            h.finalize_into_with(started, &mut out)?;
            Ok(Digest::new(&out))
        }
        RsaHash::Sha512 => {
            let mut h = Sha512::new_internal()?;
            #[cfg(any(test, feature = "fault-injection"))]
            if let Some(bytes) = crate::seam::take_message_len() {
                h.preset_message_len(bytes);
            }
            for part in parts {
                h.update(part);
            }
            let mut out = [0; 64];
            h.finalize_into_with(started, &mut out)?;
            Ok(Digest::new(&out))
        }
    }
}

/// The DER of a `DigestInfo` up to the hash value: the algorithm identifier
/// with NULL parameters, then the header of the octet string (RFC 8017 §9.2,
/// Note 1).
const fn digest_info_prefix(hash: RsaHash) -> [u8; 19] {
    // The total length, the last byte of the identifier, the hash length.
    let (total, id, len) = match hash {
        RsaHash::Sha256 => (0x31, 0x01, 0x20),
        RsaHash::Sha384 => (0x41, 0x02, 0x30),
        RsaHash::Sha512 => (0x51, 0x03, 0x40),
    };
    [
        0x30, total, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, id,
        0x05, 0x00, 0x04, len,
    ]
}

/// EMSA-PKCS1-v1_5 of RFC 8017 §9.2 in `K` bytes, which hold it for each
/// hash at each size: `00 01`, the padding `ff`, `00`, the `DigestInfo`.
fn pkcs1_v15_encoding<const K: usize>(hash: RsaHash, message_hash: &Digest) -> [u8; K] {
    let mut encoded = [0xff; K];
    encoded[0] = 0;
    encoded[1] = 1;
    let prefix = digest_info_prefix(hash);
    let hash_at = K - message_hash.len;
    let prefix_at = hash_at - prefix.len();
    encoded[prefix_at - 1] = 0;
    encoded[prefix_at..hash_at].copy_from_slice(&prefix);
    encoded[hash_at..].copy_from_slice(message_hash.as_slice());
    encoded
}

/// EMSA-PSS-VERIFY of RFC 8017 §9.1.2 on an encoded message of `8K − 1`
/// bits, with MGF1 over `hash` and a salt as long as its output. `false`
/// for an encoded message of another form.
fn pss_matches<const K: usize>(
    hash: RsaHash,
    started: &SelfTestStarted,
    message_hash: &Digest,
    encoded: &[u8; K],
) -> Result<bool, Error> {
    let hash_len = message_hash.len;
    let db_len = K - hash_len - 1;
    // Steps 4 and 6: the trailer, and the one bit above the encoded message.
    if encoded[K - 1] != 0xbc || encoded[0] >= 0x80 {
        return Ok(false);
    }
    // Step 5: the masked data block, then H.
    let mut db = [0; K];
    let db = &mut db[..db_len];
    db.copy_from_slice(&encoded[..db_len]);
    let h = &encoded[db_len..K - 1];
    // Steps 7 and 8: MGF1 of RFC 8017 Appendix B.2.1, one block at a time.
    for (counter, block) in (0u32..).zip(db.chunks_mut(hash_len)) {
        let mask = digest(hash, started, &[h, &counter.to_be_bytes()])?;
        for (byte, mask) in block.iter_mut().zip(mask.as_slice()) {
            *byte ^= mask;
        }
    }
    // Step 9: the bit above the encoded message.
    db[0] &= 0x7f;
    // Step 10: zeros and a one, up to a salt of the hash's length.
    let (padding, salt) = db.split_at(db_len - hash_len);
    let (zeros, one) = padding.split_at(padding.len() - 1);
    if zeros.iter().any(|&byte| byte != 0) || one[0] != 1 {
        return Ok(false);
    }
    // Steps 12 to 14.
    let expected = digest(hash, started, &[&[0; 8], message_hash.as_slice(), salt])?;
    Ok(ct_eq(expected.as_slice(), h))
}

/// Verifies an RSASSA-PKCS1-v1_5 signature (FIPS 186-5 §5.4, RFC 8017
/// §8.2.2) of `message` under the public key `(n, e)` of 2048 bits.
///
/// The whole encoded message is built, with NULL parameters in its
/// `DigestInfo`, and compared; no other encoding verifies.
///
/// # Errors
///
/// The first of, in this order:
/// - [`SignatureError::Module`] with [`Error::NotOperational`]: the module is
///   not operational, or left that state during the call.
/// - `Module` with [`Error::AlgorithmRestricted`]: the active profile does
///   not admit the size with `hash`.
/// - `Module` with [`Error::InvalidInput`]: `e` is even or at most 2^16, `n`
///   is even or its top bit is clear, the signature as an integer is not
///   below `n`, or the message is longer than `hash` accepts.
/// - [`SignatureError::Mismatch`]: the signature does not verify.
pub fn pkcs1_v15_verify_2048(
    hash: RsaHash,
    n: &[u8; 256],
    e: u64,
    message: &[u8],
    signature: &[u8; 256],
) -> Result<(), SignatureError> {
    verify(
        Scheme::Pkcs1V15,
        &RSA_2048,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// Verifies an RSASSA-PKCS1-v1_5 signature under a public key of 3072 bits,
/// as [`pkcs1_v15_verify_2048`] does under one of 2048.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`], in its order.
pub fn pkcs1_v15_verify_3072(
    hash: RsaHash,
    n: &[u8; 384],
    e: u64,
    message: &[u8],
    signature: &[u8; 384],
) -> Result<(), SignatureError> {
    verify(
        Scheme::Pkcs1V15,
        &RSA_3072,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// Verifies an RSASSA-PKCS1-v1_5 signature under a public key of 4096 bits,
/// as [`pkcs1_v15_verify_2048`] does under one of 2048.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`], in its order.
pub fn pkcs1_v15_verify_4096(
    hash: RsaHash,
    n: &[u8; 512],
    e: u64,
    message: &[u8],
    signature: &[u8; 512],
) -> Result<(), SignatureError> {
    verify(
        Scheme::Pkcs1V15,
        &RSA_4096,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// Verifies an RSASSA-PSS signature (FIPS 186-5 §5.4, RFC 8017 §8.1.2) of
/// `message` under the public key `(n, e)` of 2048 bits.
///
/// MGF1 uses `hash` too, and the salt is as long as its output. A signature
/// made with another salt length or another hash in MGF1 is a mismatch.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`], in its order.
pub fn pss_verify_2048(
    hash: RsaHash,
    n: &[u8; 256],
    e: u64,
    message: &[u8],
    signature: &[u8; 256],
) -> Result<(), SignatureError> {
    verify(Scheme::Pss, &RSA_2048, hash, (n, e), message, signature)
}

/// Verifies an RSASSA-PSS signature under a public key of 3072 bits, as
/// [`pss_verify_2048`] does under one of 2048.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`], in its order.
pub fn pss_verify_3072(
    hash: RsaHash,
    n: &[u8; 384],
    e: u64,
    message: &[u8],
    signature: &[u8; 384],
) -> Result<(), SignatureError> {
    verify(Scheme::Pss, &RSA_3072, hash, (n, e), message, signature)
}

/// Verifies an RSASSA-PSS signature under a public key of 4096 bits, as
/// [`pss_verify_2048`] does under one of 2048.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`], in its order.
pub fn pss_verify_4096(
    hash: RsaHash,
    n: &[u8; 512],
    e: u64,
    message: &[u8],
    signature: &[u8; 512],
) -> Result<(), SignatureError> {
    verify(Scheme::Pss, &RSA_4096, hash, (n, e), message, signature)
}

// ------------------------------------------------------------------
// Testing interfaces
// ------------------------------------------------------------------

/// [`pkcs1_v15_verify_2048`] without its profile gate, for ACVP. Compiled
/// with the `testing-interfaces` feature. It is not an approved service.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048`] but [`Error::AlgorithmRestricted`]. It
/// answers in `Operational`, and in `SelfTest` on the thread running the
/// power-up self-tests.
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pkcs1_v15_verify_2048_internal(
    hash: RsaHash,
    n: &[u8; 256],
    e: u64,
    message: &[u8],
    signature: &[u8; 256],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(
        Scheme::Pkcs1V15,
        &RSA_2048,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// [`pkcs1_v15_verify_3072`] without its profile gate, as
/// [`pkcs1_v15_verify_2048_internal`] is under a key of 2048 bits.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pkcs1_v15_verify_3072_internal(
    hash: RsaHash,
    n: &[u8; 384],
    e: u64,
    message: &[u8],
    signature: &[u8; 384],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(
        Scheme::Pkcs1V15,
        &RSA_3072,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// [`pkcs1_v15_verify_4096`] without its profile gate, as
/// [`pkcs1_v15_verify_2048_internal`] is under a key of 2048 bits.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pkcs1_v15_verify_4096_internal(
    hash: RsaHash,
    n: &[u8; 512],
    e: u64,
    message: &[u8],
    signature: &[u8; 512],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(
        Scheme::Pkcs1V15,
        &RSA_4096,
        hash,
        (n, e),
        message,
        signature,
    )
}

/// [`pss_verify_2048`] without its profile gate, as
/// [`pkcs1_v15_verify_2048_internal`] is for the other scheme.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pss_verify_2048_internal(
    hash: RsaHash,
    n: &[u8; 256],
    e: u64,
    message: &[u8],
    signature: &[u8; 256],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(Scheme::Pss, &RSA_2048, hash, (n, e), message, signature)
}

/// [`pss_verify_3072`] without its profile gate, as
/// [`pkcs1_v15_verify_3072_internal`] is for the other scheme.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pss_verify_3072_internal(
    hash: RsaHash,
    n: &[u8; 384],
    e: u64,
    message: &[u8],
    signature: &[u8; 384],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(Scheme::Pss, &RSA_3072, hash, (n, e), message, signature)
}

/// [`pss_verify_4096`] without its profile gate, as
/// [`pkcs1_v15_verify_4096_internal`] is for the other scheme.
///
/// # Errors
///
/// Those of [`pkcs1_v15_verify_2048_internal`].
#[cfg(any(test, feature = "testing-interfaces"))]
#[doc(hidden)]
pub fn pss_verify_4096_internal(
    hash: RsaHash,
    n: &[u8; 512],
    e: u64,
    message: &[u8],
    signature: &[u8; 512],
) -> Result<(), SignatureError> {
    require_self_test_started()?;
    verify_guarded(Scheme::Pss, &RSA_4096, hash, (n, e), message, signature)
}
