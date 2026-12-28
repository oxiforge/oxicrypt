//! OS-entropy and DRBG bootstrap for the handlers that sample fresh
//! randomness from the operating system. Callers are the RSA, ECDSA and
//! EdDSA keyGen and sigGen handlers, KAS-ECC-SSC, KAS-FFC-SSC, KTS-IFC and
//! KBKDF. AES-GCM encryption is not one: the module seeds the generator of
//! its IV.
//!
//! The entropy source is `/dev/urandom`, so the generative paths run only
//! on a system that has it. At a security strength of 256 bits, HMAC_DRBG
//! needs at least 256 bits of entropy (SP 800-90A §10.1 Table 2) and a
//! nonce of at least 128 (§8.6.7), so [`build_seeded_drbg`] reads
//! 32 + 16 = 48 bytes.

use crate::dispatch::DispatchError;

/// Build a freshly instantiated [`oxicrypt_drbg::HmacDrbgSha256`]
/// seeded from `/dev/urandom`. The 48-byte read is split into
/// 32 bytes of entropy and 16 bytes of nonce, the minimums of SP 800-90A
/// §10.1 Table 2 and §8.6.7 at 256-bit strength.
///
/// Returns [`DispatchError::Crypto`] when the read fails, and the mapped
/// module error when the DRBG refuses to instantiate, as it does unless
/// the module is `Operational`.
pub fn build_seeded_drbg() -> Result<oxicrypt_drbg::HmacDrbgSha256, DispatchError> {
    let mut buf = [0u8; 48];
    read_os_entropy(&mut buf)?;
    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    drbg.instantiate(&buf[..32], &buf[32..], &[])
        .map_err(crate::dispatch::primitive_err(
            "HmacDrbgSha256::instantiate failed",
        ))?;
    Ok(drbg)
}

/// Read OS entropy from `/dev/urandom`. Failure surfaces as
/// [`DispatchError::Crypto`] rather than a panic.
pub fn read_os_entropy(buf: &mut [u8]) -> Result<(), DispatchError> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|_| DispatchError::Crypto("open /dev/urandom failed"))?;
    f.read_exact(buf)
        .map_err(|_| DispatchError::Crypto("read /dev/urandom failed"))?;
    Ok(())
}
