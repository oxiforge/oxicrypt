//! RSASSA-PSS message-encoding primitives (RFC 8017 §9.1) fixed to
//! SHA-256 as both the message hash and the MGF1 hash.
//!
//! # Parameter fixing
//!
//! FIPS 186-5 §5.4 permits a salt length in `[0, hLen]`. We fix
//! `sLen = hLen = 32` to track the FIPS 186-5 §5.4 recommendation
//! and keep the power-up KAT deterministic; callers that need a
//! shorter salt will drive the underlying `emsa_pss_encode` /
//! `emsa_pss_verify` routines directly when the PKCS#1 spec surface
//! eventually grows.
//!
//! # emBits / emLen
//!
//! For RSA-2048 `modBits = 2048` and therefore `emBits = 2047`,
//! `emLen = 256`. This leaves exactly one bit at the top of the
//! encoded message that RFC 8017 §9.1.1 step 11 requires be zeroed:
//! on the encode path we mask it out, and on the verify path we
//! reject any encoded message whose top bit is set.
//!
//! # Constant-time contract
//!
//! The encode and verify routines here are not strictly constant
//! time in the message bytes, because MGF1 and SHA-256 are
//! domain-public and the salt is (by construction) either fresh
//! randomness or a power-up-KAT fixed string. What matters for
//! FIPS 140-3 IG D.G is that the **private-key exponentiation**
//! (handled in [`crate::mont2048::MontCtx2048::pow_secret`]) is
//! constant time in `d`, and that the verify path does not leak
//! distinguishable information about whether a signature is valid
//! before the final `H' == H` comparison — both of which are
//! satisfied here.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    clippy::manual_div_ceil,
    clippy::cast_possible_truncation
)]

use oxicrypt_module::Error;
use oxicrypt_sha::sha256::{DIGEST_SIZE as SHA256_DIGEST_SIZE, Sha256};

use crate::pkcs1_v15::sha256_digest;

/// Hash output length (SHA-256).
pub const HLEN: usize = SHA256_DIGEST_SIZE;
/// Salt length, fixed to `hLen` per FIPS 186-5 §5.4 recommendation.
pub const SLEN: usize = HLEN;
/// Modulus bit length for RSA-2048.
pub const MOD_BITS: usize = 2048;
/// `emBits` per RFC 8017 §9.1.1: `modBits − 1`.
pub const EM_BITS: usize = MOD_BITS - 1;
/// `emLen` per RFC 8017 §9.1.1: `ceil(emBits / 8)`.
pub const EM_LEN: usize = (EM_BITS + 7) / 8;
/// Number of high bits to zero in the top octet of maskedDB
/// (`8·emLen − emBits`). For RSA-2048 this is `1`.
pub const TOP_BITS_TO_CLEAR: u32 = (8 * EM_LEN - EM_BITS) as u32;

/// MGF1 with SHA-256. Fills `out` with the first `out.len()` bytes
/// of the mask generated from `seed`.
///
/// Implementation of RFC 8017 §B.2.1: for `counter = 0, 1, …`,
/// concatenate `SHA-256(seed || I2OSP(counter, 4))`.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] unless
/// [`oxicrypt_module::require_self_test_started`] admits the call (in
/// `Operational`, or in `SelfTest` on the thread running the power-up
/// self-tests); the hash is built by `Sha256::new_internal`.
pub fn mgf1_sha256(seed: &[u8], out: &mut [u8]) -> Result<(), Error> {
    let mut counter: u32 = 0;
    let mut written = 0;
    while written < out.len() {
        let mut h = Sha256::new_internal()?;
        h.update(seed);
        h.update(&counter.to_be_bytes());
        let block = h.finalize()?;
        let remaining = out.len() - written;
        let take = core::cmp::min(remaining, SHA256_DIGEST_SIZE);
        out[written..written + take].copy_from_slice(&block[..take]);
        written += take;
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// EMSA-PSS-ENCODE for SHA-256 with `sLen = hLen = 32`, writing an
/// `EM_LEN`-byte encoded message into `em`.
///
/// Follows RFC 8017 §9.1.1 step-for-step. Returns `Ok(None)` only for the
/// one failure mode RFC 8017 flags: `emLen < hLen + sLen + 2`, which
/// cannot happen for the pinned `(EM_LEN, HLEN, SLEN)` constants but
/// is checked anyway so the routine can be reused with different
/// parameter triples later.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] if the module refuses the SHA-256
/// or MGF1 computation, which it does unless it is `Operational`, or is
/// in `SelfTest` on the thread running the power-up self-tests.
pub fn emsa_pss_encode(
    m_hash: &[u8; HLEN],
    salt: &[u8; SLEN],
    em: &mut [u8; EM_LEN],
) -> Result<Option<()>, Error> {
    // Step 3: check emLen is large enough.
    if EM_LEN < HLEN + SLEN + 2 {
        return Ok(None);
    }

    // Step 5: M' = (0x00)*8 || mHash || salt.
    let mut m_prime = [0u8; 8 + HLEN + SLEN];
    // Leading eight zero octets are already in place.
    m_prime[8..8 + HLEN].copy_from_slice(m_hash);
    m_prime[8 + HLEN..].copy_from_slice(salt);

    // Step 6: H = Hash(M').
    let h = sha256_digest(&m_prime)?;

    // Step 7–8: DB = PS || 0x01 || salt. PS is (emLen − sLen − hLen − 2)
    // zero octets, which for (256, 32, 32) is 190.
    let db_len = EM_LEN - HLEN - 1;
    let mut db = [0u8; EM_LEN];
    let ps_len = db_len - SLEN - 1;
    // PS already zero.
    db[ps_len] = 0x01;
    db[ps_len + 1..ps_len + 1 + SLEN].copy_from_slice(salt);

    // Step 9: dbMask = MGF1(H, emLen − hLen − 1).
    let mut db_mask = [0u8; EM_LEN];
    mgf1_sha256(&h, &mut db_mask[..db_len])?;

    // Step 10: maskedDB = DB ⊕ dbMask.
    for i in 0..db_len {
        db[i] ^= db_mask[i];
    }

    // Step 11: zero the leftmost (8·emLen − emBits) bits of maskedDB.
    if TOP_BITS_TO_CLEAR > 0 {
        let mask = 0xffu8 >> TOP_BITS_TO_CLEAR;
        db[0] &= mask;
    }

    // Step 12: EM = maskedDB || H || 0xbc.
    em[..db_len].copy_from_slice(&db[..db_len]);
    em[db_len..db_len + HLEN].copy_from_slice(&h);
    em[EM_LEN - 1] = 0xbc;

    Ok(Some(()))
}

/// EMSA-PSS-VERIFY for SHA-256 with `sLen = hLen = 32`. Returns
/// `Ok(true)` iff `em` is a well-formed PSS encoding of `m_hash`.
///
/// Follows RFC 8017 §9.1.2 step-for-step. The final `H == H'`
/// comparison uses a constant-time byte compare to avoid a
/// trivially-observable "bail on first mismatch" timing side channel;
/// the earlier structural checks are allowed to short-circuit since
/// the data they operate on is public.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] if the module refuses the SHA-256
/// or MGF1 computation, which it does unless it is `Operational`, or is
/// in `SelfTest` on the thread running the power-up self-tests.
pub fn emsa_pss_verify(m_hash: &[u8; HLEN], em: &[u8; EM_LEN]) -> Result<bool, Error> {
    // Step 3: check emLen is large enough.
    if EM_LEN < HLEN + SLEN + 2 {
        return Ok(false);
    }

    // Step 4: rightmost byte must be 0xbc.
    if em[EM_LEN - 1] != 0xbc {
        return Ok(false);
    }

    // Step 5: split EM into maskedDB and H.
    let db_len = EM_LEN - HLEN - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + HLEN];

    // Step 6: the leftmost (8·emLen − emBits) bits of maskedDB must be zero.
    if TOP_BITS_TO_CLEAR > 0 {
        let mask = 0xffu8 << (8 - TOP_BITS_TO_CLEAR);
        if masked_db[0] & mask != 0 {
            return Ok(false);
        }
    }

    // Step 7: dbMask = MGF1(H, emLen − hLen − 1).
    let mut db_mask = [0u8; EM_LEN];
    mgf1_sha256(h, &mut db_mask[..db_len])?;

    // Step 8: DB = maskedDB ⊕ dbMask.
    let mut db = [0u8; EM_LEN];
    for i in 0..db_len {
        db[i] = masked_db[i] ^ db_mask[i];
    }

    // Step 9: clear the top bits of DB[0] matching step 11 of encode.
    if TOP_BITS_TO_CLEAR > 0 {
        let mask = 0xffu8 >> TOP_BITS_TO_CLEAR;
        db[0] &= mask;
    }

    // Step 10: the leftmost (emLen − sLen − hLen − 2) bytes of DB
    // must be zero, followed by a single 0x01.
    let ps_len = db_len - SLEN - 1;
    for &b in &db[..ps_len] {
        if b != 0 {
            return Ok(false);
        }
    }
    if db[ps_len] != 0x01 {
        return Ok(false);
    }

    // Step 11: salt = last sLen bytes of DB.
    let salt = &db[ps_len + 1..ps_len + 1 + SLEN];

    // Step 12–13: M' = (0x00)*8 || mHash || salt; H' = Hash(M').
    let mut m_prime = [0u8; 8 + HLEN + SLEN];
    m_prime[8..8 + HLEN].copy_from_slice(m_hash);
    m_prime[8 + HLEN..].copy_from_slice(salt);
    let h_prime = sha256_digest(&m_prime)?;

    // Step 14: H == H' under a constant-time compare.
    Ok(crate::pkcs1_v15::ct_eq(&h_prime, h) == 1)
}

// ------------------------------------------------------------------
// Slice-based PSS encode / verify for RSA-3072 and RSA-4096
// ------------------------------------------------------------------

/// Maximum `emLen` supported by the slice-based variants. RSA-4096 has
/// `emLen = 512`, which is the largest size we'll ever need.
const MAX_EM_LEN: usize = 512;

/// Slice-based EMSA-PSS-ENCODE for SHA-256 with `sLen = hLen = 32`,
/// writing into an `em` buffer of arbitrary length.
///
/// `em_bits` is `modBits − 1` (e.g. 3071 for RSA-3072, 4095 for
/// RSA-4096). `em.len()` must equal `ceil(em_bits / 8)`.
///
/// This is the width-generic twin of [`emsa_pss_encode`]; it exists so
/// that RSA-3072 and RSA-4096 can share the same PSS logic without
/// duplicating the encode step. The fixed-array version is kept for
/// RSA-2048 backwards compatibility and KAT pinning.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] if the module refuses the SHA-256
/// or MGF1 computation, which it does unless it is `Operational`, or is
/// in `SelfTest` on the thread running the power-up self-tests.
pub fn emsa_pss_encode_n(
    m_hash: &[u8; HLEN],
    salt: &[u8; SLEN],
    em_bits: usize,
    em: &mut [u8],
) -> Result<Option<()>, Error> {
    let em_len = em.len();
    if em_len != (em_bits + 7) / 8 {
        return Ok(None);
    }
    if !(HLEN + SLEN + 2..=MAX_EM_LEN).contains(&em_len) {
        return Ok(None);
    }
    let top_bits_to_clear = (8 * em_len - em_bits) as u32;

    // M' = (0x00)*8 || mHash || salt.
    let mut m_prime = [0u8; 8 + HLEN + SLEN];
    m_prime[8..8 + HLEN].copy_from_slice(m_hash);
    m_prime[8 + HLEN..].copy_from_slice(salt);

    // H = Hash(M').
    let h = sha256_digest(&m_prime)?;

    // DB = PS || 0x01 || salt.
    let db_len = em_len - HLEN - 1;
    let mut db = [0u8; MAX_EM_LEN];
    let ps_len = db_len - SLEN - 1;
    db[ps_len] = 0x01;
    db[ps_len + 1..ps_len + 1 + SLEN].copy_from_slice(salt);

    // dbMask = MGF1(H, db_len).
    let mut db_mask = [0u8; MAX_EM_LEN];
    mgf1_sha256(&h, &mut db_mask[..db_len])?;

    // maskedDB = DB ⊕ dbMask.
    for i in 0..db_len {
        db[i] ^= db_mask[i];
    }

    // Zero the leftmost (8·emLen − emBits) bits.
    if top_bits_to_clear > 0 {
        let mask = 0xffu8 >> top_bits_to_clear;
        db[0] &= mask;
    }

    // EM = maskedDB || H || 0xbc.
    em[..db_len].copy_from_slice(&db[..db_len]);
    em[db_len..db_len + HLEN].copy_from_slice(&h);
    em[em_len - 1] = 0xbc;

    Ok(Some(()))
}

/// Slice-based EMSA-PSS-VERIFY for SHA-256 with `sLen = hLen = 32`.
///
/// `em_bits` is `modBits − 1`. `em.len()` must equal `ceil(em_bits / 8)`.
///
/// # Errors
///
/// Returns [`Error::NotOperational`] if the module refuses the SHA-256
/// or MGF1 computation, which it does unless it is `Operational`, or is
/// in `SelfTest` on the thread running the power-up self-tests.
pub fn emsa_pss_verify_n(m_hash: &[u8; HLEN], em_bits: usize, em: &[u8]) -> Result<bool, Error> {
    let em_len = em.len();
    if em_len != (em_bits + 7) / 8 {
        return Ok(false);
    }
    if !(HLEN + SLEN + 2..=MAX_EM_LEN).contains(&em_len) {
        return Ok(false);
    }
    let top_bits_to_clear = (8 * em_len - em_bits) as u32;

    if em[em_len - 1] != 0xbc {
        return Ok(false);
    }

    let db_len = em_len - HLEN - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + HLEN];

    if top_bits_to_clear > 0 {
        let mask = 0xffu8 << (8 - top_bits_to_clear);
        if masked_db[0] & mask != 0 {
            return Ok(false);
        }
    }

    let mut db_mask = [0u8; MAX_EM_LEN];
    mgf1_sha256(h, &mut db_mask[..db_len])?;

    let mut db = [0u8; MAX_EM_LEN];
    for i in 0..db_len {
        db[i] = masked_db[i] ^ db_mask[i];
    }

    if top_bits_to_clear > 0 {
        let mask = 0xffu8 >> top_bits_to_clear;
        db[0] &= mask;
    }

    let ps_len = db_len - SLEN - 1;
    for &b in &db[..ps_len] {
        if b != 0 {
            return Ok(false);
        }
    }
    if db[ps_len] != 0x01 {
        return Ok(false);
    }

    let salt = &db[ps_len + 1..ps_len + 1 + SLEN];

    let mut m_prime = [0u8; 8 + HLEN + SLEN];
    m_prime[8..8 + HLEN].copy_from_slice(m_hash);
    m_prime[8 + HLEN..].copy_from_slice(salt);
    let h_prime = sha256_digest(&m_prime)?;

    Ok(crate::pkcs1_v15::ct_eq(&h_prime, h) == 1)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn mgf1_matches_rfc8017_b2_first_block() {
        crate::test_support::start_module();
        // MGF1(0x00, 32) reproduces SHA-256(0x00 || 0x00000000).
        let seed = [0u8; 1];
        let mut out = [0u8; 32];
        mgf1_sha256(&seed, &mut out).unwrap();

        let mut h = Sha256::new_internal().unwrap();
        h.update(&seed);
        h.update(&0u32.to_be_bytes());
        assert_eq!(out, h.finalize().unwrap());
    }

    #[test]
    fn mgf1_multi_block_continues_with_counter() {
        crate::test_support::start_module();
        // Produce 2*HLEN bytes; the second half must equal the hash
        // of seed || 0x00000001.
        let seed = b"abc";
        let mut out = [0u8; 2 * SHA256_DIGEST_SIZE];
        mgf1_sha256(seed, &mut out).unwrap();

        let mut h0 = Sha256::new_internal().unwrap();
        h0.update(seed);
        h0.update(&0u32.to_be_bytes());
        assert_eq!(&out[..SHA256_DIGEST_SIZE], &h0.finalize().unwrap());

        let mut h1 = Sha256::new_internal().unwrap();
        h1.update(seed);
        h1.update(&1u32.to_be_bytes());
        assert_eq!(&out[SHA256_DIGEST_SIZE..], &h1.finalize().unwrap());
    }

    #[test]
    fn encode_then_verify_roundtrips() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"roundtrip-msg").unwrap();
        let salt = [0x33u8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        assert!(emsa_pss_verify(&m_hash, &em).unwrap());
    }

    #[test]
    fn encode_clears_top_bit() {
        crate::test_support::start_module();
        // The top bit of maskedDB must always be zero for emBits=2047.
        let m_hash = sha256_digest(b"top-bit-check").unwrap();
        let salt = [0xffu8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        assert_eq!(em[0] & 0x80, 0);
    }

    #[test]
    fn verify_rejects_missing_trailer() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"trailer-check").unwrap();
        let salt = [0x00u8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        em[EM_LEN - 1] ^= 0xff;
        assert!(!emsa_pss_verify(&m_hash, &em).unwrap());
    }

    #[test]
    fn verify_rejects_nonzero_top_bit() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"top-bit-nonzero").unwrap();
        let salt = [0x00u8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        em[0] |= 0x80;
        assert!(!emsa_pss_verify(&m_hash, &em).unwrap());
    }

    #[test]
    fn verify_rejects_wrong_hash() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"original-msg").unwrap();
        let other_hash = sha256_digest(b"different-msg").unwrap();
        let salt = [0x7bu8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        assert!(!emsa_pss_verify(&other_hash, &em).unwrap());
    }

    // --- Slice-based PSS (for RSA-3072 / RSA-4096) ---

    #[test]
    fn encode_n_matches_fixed_for_2048() {
        crate::test_support::start_module();
        // The slice-based variant at EM_BITS=2047, em_len=256 must produce
        // identical output to the fixed-array version.
        let m_hash = sha256_digest(b"cross-check-2048").unwrap();
        let salt = [0x44u8; SLEN];
        let mut em_fixed = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em_fixed)
            .unwrap()
            .unwrap();
        let mut em_slice = [0u8; EM_LEN];
        emsa_pss_encode_n(&m_hash, &salt, EM_BITS, &mut em_slice)
            .unwrap()
            .unwrap();
        assert_eq!(em_fixed, em_slice);
    }

    #[test]
    fn verify_n_matches_fixed_for_2048() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"verify-cross-check-2048").unwrap();
        let salt = [0x55u8; SLEN];
        let mut em = [0u8; EM_LEN];
        emsa_pss_encode(&m_hash, &salt, &mut em).unwrap().unwrap();
        assert!(emsa_pss_verify(&m_hash, &em).unwrap());
        assert!(emsa_pss_verify_n(&m_hash, EM_BITS, &em).unwrap());
    }

    #[test]
    fn encode_n_roundtrip_3072() {
        crate::test_support::start_module();
        // RSA-3072: emBits = 3071, emLen = 384.
        let em_bits = 3071;
        let em_len = 384;
        let m_hash = sha256_digest(b"pss-3072-roundtrip").unwrap();
        let salt = [0xaau8; SLEN];
        let mut em = [0u8; 384];
        emsa_pss_encode_n(&m_hash, &salt, em_bits, &mut em)
            .unwrap()
            .unwrap();
        assert!(emsa_pss_verify_n(&m_hash, em_bits, &em).unwrap());
        // Top bit must be clear (8*384 - 3071 = 1 bit to clear).
        assert_eq!(em[0] & 0x80, 0);
        // Trailer byte.
        assert_eq!(em[em_len - 1], 0xbc);
    }

    #[test]
    fn encode_n_roundtrip_4096() {
        crate::test_support::start_module();
        // RSA-4096: emBits = 4095, emLen = 512.
        let em_bits = 4095;
        let em_len = 512;
        let m_hash = sha256_digest(b"pss-4096-roundtrip").unwrap();
        let salt = [0xbbu8; SLEN];
        let mut em = [0u8; 512];
        emsa_pss_encode_n(&m_hash, &salt, em_bits, &mut em)
            .unwrap()
            .unwrap();
        assert!(emsa_pss_verify_n(&m_hash, em_bits, &em).unwrap());
        assert_eq!(em[0] & 0x80, 0);
        assert_eq!(em[em_len - 1], 0xbc);
    }

    #[test]
    fn verify_n_rejects_wrong_hash_3072() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"orig-3072").unwrap();
        let other = sha256_digest(b"other-3072").unwrap();
        let salt = [0x01u8; SLEN];
        let mut em = [0u8; 384];
        emsa_pss_encode_n(&m_hash, &salt, 3071, &mut em)
            .unwrap()
            .unwrap();
        assert!(!emsa_pss_verify_n(&other, 3071, &em).unwrap());
    }

    #[test]
    fn encode_n_rejects_mismatched_em_len() {
        crate::test_support::start_module();
        let m_hash = sha256_digest(b"bad-len").unwrap();
        let salt = [0u8; SLEN];
        // emBits=3071 requires emLen=384, pass a 256-byte buffer instead.
        let mut em = [0u8; 256];
        assert!(
            emsa_pss_encode_n(&m_hash, &salt, 3071, &mut em)
                .unwrap()
                .is_none()
        );
    }
}
