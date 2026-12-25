//! Power-up known-answer tests for oxicrypt-aes.
//!
//! # Source traceability
//!
//! Each KAT's source is cited below or where the KAT is defined, so a CST
//! lab can audit it without leaving the file. A derived entry (a
//! truncated keystream prefix, a flipped byte) says so at its
//! definition. The sources:
//!
//!   * **ECB** — single-block known answers for AES-128/192/256. FIPS 197
//!     Appendix C prints none and refers to NIST's published example
//!     values.
//!   * **CBC** — SP 800-38A Appendix F.2 (AES-128 in F.2.1, AES-192
//!     in F.2.3, AES-256 in F.2.5).
//!   * **CTR** — SP 800-38A Appendix F.5 (AES-128 in F.5.1, AES-192
//!     in F.5.3, AES-256 in F.5.5), and the first 56 bytes of F.5.5,
//!     which end inside a block.
//!   * **GCM** — the AES test vectors of McGrew and Viega's GCM
//!     specification, the submission to NIST, Appendix B (SP 800-38D
//!     prints none):
//!     - AES-128 Test Case 3
//!     - AES-192 Test Case 9
//!     - AES-256 Test Case 15
//!     - AES-256 Test Case 16 (60-byte plaintext, 20-byte AAD)
//!   * **CCM** — NIST CAVP CCMVS test vectors, "Variable Payload
//!     Test" (`ccmtestvectors.zip` / `VPT{128,192,256}.rsp`), using
//!     the `[Alen=32, Nlen=13, Tlen=16, Plen=16]` parameter group,
//!     Count=160 from each file. These are the canonical NIST
//!     validation vectors for SP 800-38C. A further AES-256 entry comes
//!     from the "Variable Nonce Test" `VNT256.rsp`, `[Nlen = 7]`,
//!     Count=0.
//!   * **KW / KWP** — RFC 3394 §4.1–§4.6 and RFC 5649 §6.
//!   * **KW / KWP with the inverse cipher** — the NIST ACVP-Server
//!     sample vectors `ACVP-AES-KW-1.0` (tgId 31, tcId 3001) and
//!     `ACVP-AES-KWP-1.0` (tgId 21, tcId 2001), `kwCipher: inverse`,
//!     `keyLen: 256`.
//!   * **XTS** — the NIST ACVP-Server sample vectors `ACVP-AES-XTS-2.0`,
//!     `keyLen: 256`: tgId 5, tcId 237 (encrypt, 27 bytes) and tgId 15,
//!     tcId 702 (decrypt, 21 bytes).
//!   * **TLS 1.3 record** — a record of the trace in RFC 8448 §3, under
//!     AES-128-GCM.
//!   * **TLS 1.2 record** — a record under AES-256-GCM from
//!     `scripts/gen-tls12-record-vectors.py`, which shares no code with
//!     the module.
//!
//! The entries of [`IMPLEMENTATIONS`] have a self-test each, over the
//! AES-256 one-block and GCM Test Case 15 vectors above. They stand last in
//! [`KATS`].

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use oxicrypt_module::{Implementation, KatEntry, SelfTestFailure};

use crate::block::EcbKey;
use crate::ccm::{ccm_decrypt_core, ccm_encrypt_core};
use crate::implementations;
use crate::kw::{
    kw_unwrap_core, kw_unwrap_inverse_core, kw_wrap_core, kw_wrap_inverse_core, kwp_unwrap_core,
    kwp_unwrap_inverse_core, kwp_wrap_core, kwp_wrap_inverse_core,
};
use crate::modes::{
    ModeError, cbc_decrypt_core, cbc_encrypt_core, ctr_core, gcm_decrypt_core, gcm_encrypt_core,
    gf_mul,
};
use crate::xts::{Direction, xts_core};
use crate::{tls12_record, tls13_record};

// Shared SP 800-38A Appendix F plaintext (4 blocks, used by both CBC
// and CTR vectors for all three key sizes).

const SP38A_PT: [u8; 64] = [
    // Block 1: 6bc1bee22e409f96e93d7e117393172a
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    // Block 2: ae2d8a571e03ac9c9eb76fac45af8e51
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    // Block 3: 30c81c46a35ce411e5fbc1191a0a52ef
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    // Block 4: f69f2445df4f9b17ad2b417be66c3710
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
];

// ECB: one 16-byte plaintext, under the key bytes 0x00, 0x01, 0x02 and so on.
pub(crate) const ONE_BLOCK_PT: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

const ONE_BLOCK_KEY128: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];
const ONE_BLOCK_CT128: [u8; 16] = [
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
];

const ONE_BLOCK_KEY192: [u8; 24] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
];
const ONE_BLOCK_CT192: [u8; 16] = [
    0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf, 0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91,
];

pub(crate) const ONE_BLOCK_KEY256: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
pub(crate) const ONE_BLOCK_CT256: [u8; 16] = [
    0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
];

fn self_test_ecb_aes128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ONE_BLOCK_KEY128).map_err(|_| SelfTestFailure)?;
    let mut blk = ONE_BLOCK_PT;
    k.encrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_CT128 {
        return Err(SelfTestFailure);
    }
    k.decrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ecb_aes192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ONE_BLOCK_KEY192).map_err(|_| SelfTestFailure)?;
    let mut blk = ONE_BLOCK_PT;
    k.encrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_CT192 {
        return Err(SelfTestFailure);
    }
    k.decrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ecb_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ONE_BLOCK_KEY256).map_err(|_| SelfTestFailure)?;
    let mut blk = ONE_BLOCK_PT;
    k.encrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_CT256 {
        return Err(SelfTestFailure);
    }
    k.decrypt_block(&mut blk).map_err(|_| SelfTestFailure)?;
    if blk != ONE_BLOCK_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// CBC: SP 800-38A Appendix F.2 (all three key sizes share F.2 IV
// and plaintext; only the key and ciphertext differ).

const SP38A_CBC_IV: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
];

// F.2.1 AES-128
const CBC128_KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];
const CBC128_CT: [u8; 64] = [
    0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
    0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee, 0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
    0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b, 0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
    0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09, 0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7,
];

// F.2.3 AES-192
const CBC192_KEY: [u8; 24] = [
    0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90, 0x79, 0xe5,
    0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
];
const CBC192_CT: [u8; 64] = [
    0x4f, 0x02, 0x1d, 0xb2, 0x43, 0xbc, 0x63, 0x3d, 0x71, 0x78, 0x18, 0x3a, 0x9f, 0xa0, 0x71, 0xe8,
    0xb4, 0xd9, 0xad, 0xa9, 0xad, 0x7d, 0xed, 0xf4, 0xe5, 0xe7, 0x38, 0x76, 0x3f, 0x69, 0x14, 0x5a,
    0x57, 0x1b, 0x24, 0x20, 0x12, 0xfb, 0x7a, 0xe0, 0x7f, 0xa9, 0xba, 0xac, 0x3d, 0xf1, 0x02, 0xe0,
    0x08, 0xb0, 0xe2, 0x79, 0x88, 0x59, 0x88, 0x81, 0xd9, 0x20, 0xa9, 0xe6, 0x4f, 0x56, 0x15, 0xcd,
];

// F.2.5 AES-256
const CBC256_KEY: [u8; 32] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
];
const CBC256_CT: [u8; 64] = [
    0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b, 0xfb, 0xd6,
    0x9c, 0xfc, 0x4e, 0x96, 0x7e, 0xdb, 0x80, 0x8d, 0x67, 0x9f, 0x77, 0x7b, 0xc6, 0x70, 0x2c, 0x7d,
    0x39, 0xf2, 0x33, 0x69, 0xa9, 0xd9, 0xba, 0xcf, 0xa5, 0x30, 0xe2, 0x63, 0x04, 0x23, 0x14, 0x61,
    0xb2, 0xeb, 0x05, 0xe2, 0xc3, 0x9b, 0xe9, 0xfc, 0xda, 0x6c, 0x19, 0x07, 0x8c, 0x6a, 0x9d, 0x1b,
];

fn self_test_cbc_aes128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC128_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    cbc_encrypt_core(&k, &SP38A_CBC_IV, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CBC128_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    cbc_decrypt_core(&k, &SP38A_CBC_IV, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_cbc_aes192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC192_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    cbc_encrypt_core(&k, &SP38A_CBC_IV, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CBC192_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    cbc_decrypt_core(&k, &SP38A_CBC_IV, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_cbc_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    cbc_encrypt_core(&k, &SP38A_CBC_IV, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CBC256_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    cbc_decrypt_core(&k, &SP38A_CBC_IV, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// CTR: SP 800-38A Appendix F.5.

const SP38A_CTR_ICB: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];

// F.5.1 CTR-AES128 — uses CBC128_KEY (F.2.1 / F.5.1 share key).
const CTR128_CT: [u8; 64] = [
    0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
    0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
    0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e, 0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
    0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1, 0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee,
];

// F.5.3 CTR-AES192 — uses CBC192_KEY.
const CTR192_CT: [u8; 64] = [
    0x1a, 0xbc, 0x93, 0x24, 0x17, 0x52, 0x1c, 0xa2, 0x4f, 0x2b, 0x04, 0x59, 0xfe, 0x7e, 0x6e, 0x0b,
    0x09, 0x03, 0x39, 0xec, 0x0a, 0xa6, 0xfa, 0xef, 0xd5, 0xcc, 0xc2, 0xc6, 0xf4, 0xce, 0x8e, 0x94,
    0x1e, 0x36, 0xb2, 0x6b, 0xd1, 0xeb, 0xc6, 0x70, 0xd1, 0xbd, 0x1d, 0x66, 0x56, 0x20, 0xab, 0xf7,
    0x4f, 0x78, 0xa7, 0xf6, 0xd2, 0x98, 0x09, 0x58, 0x5a, 0x97, 0xda, 0xec, 0x58, 0xc6, 0xb0, 0x50,
];

// F.5.5 CTR-AES256 — uses CBC256_KEY.
const CTR256_CT: [u8; 64] = [
    0x60, 0x1e, 0xc3, 0x13, 0x77, 0x57, 0x89, 0xa5, 0xb7, 0xa7, 0xf5, 0x04, 0xbb, 0xf3, 0xd2, 0x28,
    0xf4, 0x43, 0xe3, 0xca, 0x4d, 0x62, 0xb5, 0x9a, 0xca, 0x84, 0xe9, 0x90, 0xca, 0xca, 0xf5, 0xc5,
    0x2b, 0x09, 0x30, 0xda, 0xa2, 0x3d, 0xe9, 0x4c, 0xe8, 0x70, 0x17, 0xba, 0x2d, 0x84, 0x98, 0x8d,
    0xdf, 0xc9, 0xc5, 0x8d, 0xb6, 0x7a, 0xad, 0xa6, 0x13, 0xc2, 0xdd, 0x08, 0x45, 0x79, 0x41, 0xa6,
];

fn self_test_ctr_aes128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC128_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CTR128_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ctr_aes192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC192_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CTR192_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ctr_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &SP38A_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != CTR256_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    ctr_core(&k, &SP38A_CTR_ICB, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != SP38A_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Length of the F.5.5 prefix the partial-block CTR KAT uses.
const CTR_PREFIX_LEN: usize = 56;

// F.5.5 CTR-AES256.Encrypt, first 56 bytes of plaintext and ciphertext. CTR
// output is the plaintext XOR a keystream that does not depend on the
// plaintext (SP 800-38A §6.5), so a prefix of the vector is the vector for
// that prefix.
fn self_test_ctr_aes256_prefix() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CBC256_KEY).map_err(|_| SelfTestFailure)?;
    let pt = &SP38A_PT[..CTR_PREFIX_LEN];
    let mut ct = [0u8; CTR_PREFIX_LEN];
    ctr_core(&k, &SP38A_CTR_ICB, pt, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct[..] != CTR256_CT[..CTR_PREFIX_LEN] {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; CTR_PREFIX_LEN];
    ctr_core(&k, &SP38A_CTR_ICB, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back[..] != *pt {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// GCM: McGrew & Viega AES-GCM reference, Test Cases 3 / 9 / 15.

// Plaintext shared by Cases 3, 9, 15 (64 bytes, no AAD).
pub(crate) const GCM_PT: [u8; 64] = [
    0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
    0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
    0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
    0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39, 0x1a, 0xaf, 0xd2, 0x55,
];
pub(crate) const GCM_IV: [u8; 12] = [
    0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
];

// Case 3 — AES-128
const GCM128_KEY: [u8; 16] = [
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
];
const GCM128_CT: [u8; 64] = [
    0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4, 0x9c,
    0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac, 0xa1, 0x2e,
    0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f, 0x6a, 0x5a, 0xac, 0x84, 0xaa, 0x05,
    0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97, 0x3d, 0x58, 0xe0, 0x91, 0x47, 0x3f, 0x59, 0x85,
];
const GCM128_TAG: [u8; 16] = [
    0x4d, 0x5c, 0x2a, 0xf3, 0x27, 0xcd, 0x64, 0xa6, 0x2c, 0xf3, 0x5a, 0xbd, 0x2b, 0xa6, 0xfa, 0xb4,
];

// Case 9 — AES-192
const GCM192_KEY: [u8; 24] = [
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
];
const GCM192_CT: [u8; 64] = [
    0x39, 0x80, 0xca, 0x0b, 0x3c, 0x00, 0xe8, 0x41, 0xeb, 0x06, 0xfa, 0xc4, 0x87, 0x2a, 0x27, 0x57,
    0x85, 0x9e, 0x1c, 0xea, 0xa6, 0xef, 0xd9, 0x84, 0x62, 0x85, 0x93, 0xb4, 0x0c, 0xa1, 0xe1, 0x9c,
    0x7d, 0x77, 0x3d, 0x00, 0xc1, 0x44, 0xc5, 0x25, 0xac, 0x61, 0x9d, 0x18, 0xc8, 0x4a, 0x3f, 0x47,
    0x18, 0xe2, 0x44, 0x8b, 0x2f, 0xe3, 0x24, 0xd9, 0xcc, 0xda, 0x27, 0x10, 0xac, 0xad, 0xe2, 0x56,
];
const GCM192_TAG: [u8; 16] = [
    0x99, 0x24, 0xa7, 0xc8, 0x58, 0x73, 0x36, 0xbf, 0xb1, 0x18, 0x02, 0x4d, 0xb8, 0x67, 0x4a, 0x14,
];

// Case 15 — AES-256
pub(crate) const GCM256_KEY: [u8; 32] = [
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
];
pub(crate) const GCM256_CT: [u8; 64] = [
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
    0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
    0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
    0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62, 0x89, 0x80, 0x15, 0xad,
];
pub(crate) const GCM256_TAG: [u8; 16] = [
    0xb0, 0x94, 0xda, 0xc5, 0xd9, 0x34, 0x71, 0xbd, 0xec, 0x1a, 0x50, 0x22, 0x70, 0xe3, 0xcc, 0x6c,
];

fn self_test_gcm_aes128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&GCM128_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    let mut tag = [0u8; 16];
    gcm_encrypt_core(&k, &gf_mul, &GCM_IV, &[], &GCM_PT, &mut ct, &mut tag)
        .map_err(|_| SelfTestFailure)?;
    if ct != GCM128_CT || tag != GCM128_TAG {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    gcm_decrypt_core(&k, &gf_mul, &GCM_IV, &[], &ct, &tag, &mut back)
        .map_err(|_| SelfTestFailure)?;
    if back != GCM_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_gcm_aes192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&GCM192_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    let mut tag = [0u8; 16];
    gcm_encrypt_core(&k, &gf_mul, &GCM_IV, &[], &GCM_PT, &mut ct, &mut tag)
        .map_err(|_| SelfTestFailure)?;
    if ct != GCM192_CT || tag != GCM192_TAG {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    gcm_decrypt_core(&k, &gf_mul, &GCM_IV, &[], &ct, &tag, &mut back)
        .map_err(|_| SelfTestFailure)?;
    if back != GCM_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_gcm_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&GCM256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 64];
    let mut tag = [0u8; 16];
    gcm_encrypt_core(&k, &gf_mul, &GCM_IV, &[], &GCM_PT, &mut ct, &mut tag)
        .map_err(|_| SelfTestFailure)?;
    if ct != GCM256_CT || tag != GCM256_TAG {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 64];
    gcm_decrypt_core(&k, &gf_mul, &GCM_IV, &[], &ct, &tag, &mut back)
        .map_err(|_| SelfTestFailure)?;
    if back != GCM_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// McGrew and Viega, "The Galois/Counter Mode of Operation (GCM)", Appendix B,
// Test Case 16: AES-256, 96-bit IV, 60-byte plaintext, 20-byte AAD. Source:
// the specification as submitted to NIST's proposed modes of operation, the
// file gcm-spec.pdf (sha256
// 8cec9d63d2e28400773fff488c7aa9fcecb9636d50d994baca3cc025aa23df95).
// The key and IV are those of Test Case 15 (GCM256_KEY, GCM_IV).

const GCM256_C16_PT: [u8; 60] = [
    0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26, 0x9a,
    0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31, 0x8a, 0x72,
    0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49, 0xa6, 0xb5, 0x25,
    0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39,
];
const GCM256_C16_AAD: [u8; 20] = [
    0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef,
    0xab, 0xad, 0xda, 0xd2,
];
const GCM256_C16_CT: [u8; 60] = [
    0x52, 0x2d, 0xc1, 0xf0, 0x99, 0x56, 0x7d, 0x07, 0xf4, 0x7f, 0x37, 0xa3, 0x2a, 0x84, 0x42, 0x7d,
    0x64, 0x3a, 0x8c, 0xdc, 0xbf, 0xe5, 0xc0, 0xc9, 0x75, 0x98, 0xa2, 0xbd, 0x25, 0x55, 0xd1, 0xaa,
    0x8c, 0xb0, 0x8e, 0x48, 0x59, 0x0d, 0xbb, 0x3d, 0xa7, 0xb0, 0x8b, 0x10, 0x56, 0x82, 0x88, 0x38,
    0xc5, 0xf6, 0x1e, 0x63, 0x93, 0xba, 0x7a, 0x0a, 0xbc, 0xc9, 0xf6, 0x62,
];
const GCM256_C16_TAG: [u8; 16] = [
    0x76, 0xfc, 0x6e, 0xce, 0x0f, 0x4e, 0x17, 0x68, 0xcd, 0xdf, 0x88, 0x53, 0xbb, 0x2d, 0x55, 0x1b,
];

fn self_test_gcm_aes256_case16() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&GCM256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 60];
    let mut tag = [0u8; 16];
    gcm_encrypt_core(
        &k,
        &gf_mul,
        &GCM_IV,
        &GCM256_C16_AAD,
        &GCM256_C16_PT,
        &mut ct,
        &mut tag,
    )
    .map_err(|_| SelfTestFailure)?;
    if ct != GCM256_C16_CT || tag != GCM256_C16_TAG {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 60];
    gcm_decrypt_core(&k, &gf_mul, &GCM_IV, &GCM256_C16_AAD, &ct, &tag, &mut back)
        .map_err(|_| SelfTestFailure)?;
    if back != GCM256_C16_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// The Test Case 16 vector with byte 0 of its tag flipped. Decryption must
// return FAIL (SP 800-38D §7.2) and write no plaintext, so the output, filled
// with a non-zero pattern beforehand, must be left exactly as passed.
fn self_test_gcm_aes256_rejected_tag() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&GCM256_KEY).map_err(|_| SelfTestFailure)?;
    let mut tag = GCM256_C16_TAG;
    tag[0] ^= 0x01;
    let mut out = [0xa5u8; 60];
    let (aad, ct) = (&GCM256_C16_AAD, &GCM256_C16_CT);
    let result = gcm_decrypt_core(&k, &gf_mul, &GCM_IV, aad, ct, &tag, &mut out);
    if result != Err(ModeError::TagMismatch) {
        return Err(SelfTestFailure);
    }
    if out != [0xa5u8; 60] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// KW: RFC 3394 §4 and SP 800-38F §6.2.
//
// RFC 3394 §4.1 through §4.6 publish six canonical KW test vectors
// across the KEK × wrapped-key cross product. We run all six at
// power-up so every combination of (AES-128 / AES-192 / AES-256 KEK)
// × (128-bit / 192-bit / 256-bit wrapped key) that has a published
// vector is exercised in both the wrap and unwrap directions.

const RFC3394_PT_128: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
];
const RFC3394_PT_192: [u8; 24] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
];
const RFC3394_PT_256: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];

// §4.1 — AES-128 KEK wrapping a 128-bit key
const RFC3394_41_KEK: [u8; 16] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
];
const RFC3394_41_CT: [u8; 24] = [
    0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47, 0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
    0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5,
];

// §4.2 — AES-192 KEK wrapping a 128-bit key
const RFC3394_42_KEK: [u8; 24] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
];
const RFC3394_42_CT: [u8; 24] = [
    0x96, 0x77, 0x8B, 0x25, 0xAE, 0x6C, 0xA4, 0x35, 0xF9, 0x2B, 0x5B, 0x97, 0xC0, 0x50, 0xAE, 0xD2,
    0x46, 0x8A, 0xB8, 0xA1, 0x7A, 0xD8, 0x4E, 0x5D,
];

// §4.3 — AES-256 KEK wrapping a 128-bit key
const RFC3394_43_KEK: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];
const RFC3394_43_CT: [u8; 24] = [
    0x64, 0xE8, 0xC3, 0xF9, 0xCE, 0x0F, 0x5B, 0xA2, 0x63, 0xE9, 0x77, 0x79, 0x05, 0x81, 0x8A, 0x2A,
    0x93, 0xC8, 0x19, 0x1E, 0x7D, 0x6E, 0x8A, 0xE7,
];

// §4.4 — AES-192 KEK wrapping a 192-bit key
const RFC3394_44_CT: [u8; 32] = [
    0x03, 0x1D, 0x33, 0x26, 0x4E, 0x15, 0xD3, 0x32, 0x68, 0xF2, 0x4E, 0xC2, 0x60, 0x74, 0x3E, 0xDC,
    0xE1, 0xC6, 0xC7, 0xDD, 0xEE, 0x72, 0x5A, 0x93, 0x6B, 0xA8, 0x14, 0x91, 0x5C, 0x67, 0x62, 0xD2,
];

// §4.5 — AES-256 KEK wrapping a 192-bit key
const RFC3394_45_CT: [u8; 32] = [
    0xA8, 0xF9, 0xBC, 0x16, 0x12, 0xC6, 0x8B, 0x3F, 0xF6, 0xE6, 0xF4, 0xFB, 0xE3, 0x0E, 0x71, 0xE4,
    0x76, 0x9C, 0x8B, 0x80, 0xA3, 0x2C, 0xB8, 0x95, 0x8C, 0xD5, 0xD1, 0x7D, 0x6B, 0x25, 0x4D, 0xA1,
];

// §4.6 — AES-256 KEK wrapping a 256-bit key
const RFC3394_46_CT: [u8; 40] = [
    0x28, 0xC9, 0xF4, 0x04, 0xC4, 0xB8, 0x10, 0xF4, 0xCB, 0xCC, 0xB3, 0x5C, 0xFB, 0x87, 0xF8, 0x26,
    0x3F, 0x57, 0x86, 0xE2, 0xD8, 0x0E, 0xD3, 0x26, 0xCB, 0xC7, 0xF0, 0xE7, 0x1A, 0x99, 0xF4, 0x3B,
    0xFB, 0x98, 0x8B, 0x9B, 0x7A, 0x02, 0xDD, 0x21,
];

fn self_test_kw_aes128_pt128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_41_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 24];
    kw_wrap_core(&k, &RFC3394_PT_128, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_41_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 16];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_128 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kw_aes192_pt128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_42_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 24];
    kw_wrap_core(&k, &RFC3394_PT_128, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_42_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 16];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_128 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kw_aes256_pt128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_43_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 24];
    kw_wrap_core(&k, &RFC3394_PT_128, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_43_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 16];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_128 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kw_aes192_pt192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_42_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    kw_wrap_core(&k, &RFC3394_PT_192, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_44_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 24];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_192 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kw_aes256_pt192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_43_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    kw_wrap_core(&k, &RFC3394_PT_192, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_45_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 24];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_192 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kw_aes256_pt256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC3394_43_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 40];
    kw_wrap_core(&k, &RFC3394_PT_256, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC3394_46_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 32];
    kw_unwrap_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != RFC3394_PT_256 {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// KW with the inverse cipher (SP 800-38F §6.2 with CIPH⁻¹ as the wrapping
// function): NIST ACVP-Server `gen-val/json-files/`, ACVP-AES-KW-1.0
// internalProjection.json, tgId 31, tcId 3001 (`kwCipher: inverse`,
// `keyLen: 256`, `direction: encrypt`, `payloadLen: 832`).

const ACVP_KW_INV_KEY: [u8; 32] = [
    0xe6, 0x6f, 0xd4, 0xb0, 0x7c, 0x5a, 0x06, 0xe1, 0x20, 0x08, 0x62, 0xcc, 0x8f, 0xdd, 0xd8, 0xb0,
    0xca, 0x28, 0xeb, 0xa5, 0xca, 0xb6, 0x39, 0x89, 0x1c, 0x8a, 0xc4, 0x75, 0x97, 0xa1, 0xaa, 0x36,
];
const ACVP_KW_INV_PT: [u8; 104] = [
    0x96, 0x42, 0x7f, 0x1b, 0xab, 0xaf, 0xdd, 0xdc, 0x46, 0x12, 0x5c, 0x94, 0x74, 0x75, 0x7d, 0xae,
    0x68, 0x96, 0x33, 0x9c, 0x36, 0x18, 0x56, 0x19, 0xf4, 0x27, 0x30, 0xcd, 0x9c, 0x36, 0x30, 0xa4,
    0xfd, 0x61, 0xbf, 0x1c, 0xe8, 0x92, 0x01, 0x58, 0xd2, 0x4b, 0x91, 0x74, 0x76, 0x79, 0x51, 0x7b,
    0xe7, 0x21, 0x60, 0x1d, 0x39, 0x71, 0x33, 0x55, 0x5f, 0x68, 0xad, 0xac, 0x08, 0xaf, 0x28, 0xd8,
    0x86, 0xd2, 0x0d, 0xc5, 0xf1, 0x65, 0xcf, 0xc9, 0xb4, 0x6c, 0x0e, 0x69, 0x6e, 0xb5, 0x81, 0xa1,
    0xd4, 0x38, 0x7c, 0xc4, 0x0e, 0xb6, 0x77, 0x0b, 0x27, 0xb0, 0x82, 0xb8, 0x5b, 0xb5, 0xc4, 0xe0,
    0xb5, 0x00, 0x29, 0xf7, 0x1b, 0x25, 0xb4, 0x64,
];
const ACVP_KW_INV_CT: [u8; 112] = [
    0xef, 0x71, 0xf3, 0x0e, 0xbf, 0x56, 0x94, 0xec, 0x2b, 0xd4, 0xbb, 0xe2, 0x15, 0xff, 0x77, 0xa0,
    0x00, 0x2b, 0xbb, 0x0e, 0x63, 0xb6, 0x75, 0xf4, 0xff, 0x83, 0xf3, 0xf9, 0x3b, 0xb8, 0xf7, 0x66,
    0x3e, 0x89, 0x28, 0x85, 0x60, 0x49, 0x61, 0x30, 0x12, 0x9b, 0x16, 0xc4, 0x34, 0xec, 0xee, 0x69,
    0xb0, 0x71, 0x0d, 0xbb, 0xff, 0x37, 0xba, 0x86, 0x42, 0x1c, 0x59, 0xc9, 0xbb, 0x78, 0x0d, 0x3e,
    0x2d, 0x41, 0x83, 0xb6, 0xfc, 0x5a, 0x82, 0x0c, 0x96, 0xc3, 0x19, 0xfb, 0xc7, 0x75, 0x14, 0x7f,
    0x00, 0x55, 0xfd, 0x88, 0x7a, 0x61, 0xf1, 0xa7, 0x8d, 0x02, 0x6c, 0xe3, 0x11, 0x43, 0x71, 0x4b,
    0xd7, 0x84, 0x32, 0x23, 0x21, 0x58, 0xdc, 0x58, 0xb7, 0x3d, 0xf3, 0x63, 0x41, 0xd8, 0xd7, 0x26,
];

fn self_test_kw_inverse_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ACVP_KW_INV_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 112];
    kw_wrap_inverse_core(&k, &ACVP_KW_INV_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != ACVP_KW_INV_CT {
        return Err(SelfTestFailure);
    }
    let mut back = [0u8; 104];
    kw_unwrap_inverse_core(&k, &ct, &mut back).map_err(|_| SelfTestFailure)?;
    if back != ACVP_KW_INV_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// The `AES-256-KW rejected-ICV CAST`: flips byte 0 of the ciphertext of
/// the AES-256 inverse-cipher KW KAT (ACVP tcId 3001), which changes the A
/// register that unwrapping checks against the ICV (SP 800-38F §6.2), and
/// drives `kw_unwrap_inverse_core` on it. The unwrap must return
/// [`ModeError::TagMismatch`] with the output, pre-filled with a non-zero
/// byte, wiped to zero.
fn self_test_kw_inverse_rejected_icv() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ACVP_KW_INV_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = ACVP_KW_INV_CT;
    ct[0] ^= 0x01;
    let mut out = [0xa5u8; 104];
    if kw_unwrap_inverse_core(&k, &ct, &mut out) != Err(ModeError::TagMismatch) {
        return Err(SelfTestFailure);
    }
    if out != [0u8; 104] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// KWP: RFC 5649 §6 and SP 800-38F §6.3.
//
// RFC 5649 publishes two AES-192 KWP test vectors that between them
// exercise both KWP code paths: a 7-byte plaintext (single-AES-block
// direct encrypt path) and a 20-byte plaintext (multi-semiblock W
// loop path). Running both ensures both KWP-AE branches are tested
// at power-up.

const RFC5649_KEK: [u8; 24] = [
    0x58, 0x40, 0xdf, 0x6e, 0x29, 0xb0, 0x2a, 0xf1, 0xab, 0x49, 0x3b, 0x70, 0x5b, 0xf1, 0x6e, 0xa1,
    0xae, 0x83, 0x38, 0xf4, 0xdc, 0xc1, 0x76, 0xa8,
];
const RFC5649_PT_7: [u8; 7] = [0x46, 0x6f, 0x72, 0x50, 0x61, 0x73, 0x69];
const RFC5649_CT_7: [u8; 16] = [
    0xaf, 0xbe, 0xb0, 0xf0, 0x7d, 0xfb, 0xf5, 0x41, 0x92, 0x00, 0xf2, 0xcc, 0xb5, 0x0b, 0xb2, 0x4f,
];
const RFC5649_PT_20: [u8; 20] = [
    0xc3, 0x7b, 0x7e, 0x64, 0x92, 0x58, 0x43, 0x40, 0xbe, 0xd1, 0x22, 0x07, 0x80, 0x89, 0x41, 0x15,
    0x50, 0x68, 0xf7, 0x38,
];
const RFC5649_CT_20: [u8; 32] = [
    0x13, 0x8b, 0xde, 0xaa, 0x9b, 0x8f, 0xa7, 0xfc, 0x61, 0xf9, 0x77, 0x42, 0xe7, 0x22, 0x48, 0xee,
    0x5a, 0xe6, 0xae, 0x53, 0x60, 0xd1, 0xae, 0x6a, 0x5f, 0x54, 0xf3, 0x73, 0xfa, 0x54, 0x3b, 0x6a,
];

fn self_test_kwp_aes192_7() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC5649_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 16];
    kwp_wrap_core(&k, &RFC5649_PT_7, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC5649_CT_7 {
        return Err(SelfTestFailure);
    }
    let mut scratch = [0u8; 8];
    let mli = kwp_unwrap_core(&k, &ct, &mut scratch).map_err(|_| SelfTestFailure)?;
    if mli != RFC5649_PT_7.len() || scratch[..mli] != RFC5649_PT_7[..] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_kwp_aes192_20() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&RFC5649_KEK).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    kwp_wrap_core(&k, &RFC5649_PT_20, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != RFC5649_CT_20 {
        return Err(SelfTestFailure);
    }
    let mut scratch = [0u8; 24];
    let mli = kwp_unwrap_core(&k, &ct, &mut scratch).map_err(|_| SelfTestFailure)?;
    if mli != RFC5649_PT_20.len() || scratch[..mli] != RFC5649_PT_20[..] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// KWP with the inverse cipher (SP 800-38F §6.3 with CIPH⁻¹ as the wrapping
// function): NIST ACVP-Server `gen-val/json-files/`, ACVP-AES-KWP-1.0
// internalProjection.json, tgId 21, tcId 2001 (`kwCipher: inverse`,
// `keyLen: 256`, `direction: encrypt`, `payloadLen: 656`).

const ACVP_KWP_INV_KEY: [u8; 32] = [
    0x63, 0xa9, 0xa4, 0x66, 0x18, 0xa7, 0xd6, 0xf1, 0x98, 0xc7, 0x72, 0x76, 0x40, 0x10, 0xa6, 0xfe,
    0x9e, 0x12, 0x70, 0xe2, 0x46, 0x9c, 0x98, 0xa1, 0x15, 0xca, 0x84, 0x67, 0xec, 0x8e, 0x80, 0xf0,
];
const ACVP_KWP_INV_PT: [u8; 82] = [
    0xb5, 0xef, 0x66, 0x68, 0x8f, 0xa0, 0x2b, 0xcc, 0xdf, 0xa2, 0x5c, 0xf2, 0x73, 0x35, 0x59, 0x85,
    0x61, 0x7b, 0xce, 0x11, 0x07, 0x71, 0x05, 0x6d, 0xa0, 0xb5, 0x70, 0x16, 0xcf, 0x33, 0x20, 0xcf,
    0x61, 0x11, 0x45, 0x06, 0x52, 0x15, 0x4b, 0xbe, 0x21, 0x0d, 0x91, 0xa2, 0xec, 0x53, 0x51, 0x75,
    0x38, 0xee, 0xfc, 0xaf, 0xb2, 0xdd, 0x90, 0xfb, 0xf5, 0xb9, 0x7d, 0xda, 0x5f, 0x4c, 0xda, 0x71,
    0x45, 0x49, 0x46, 0xc5, 0xab, 0x92, 0x74, 0x5d, 0x2b, 0x81, 0xee, 0x98, 0x6c, 0xfb, 0x26, 0x1d,
    0x90, 0xd0,
];
const ACVP_KWP_INV_CT: [u8; 96] = [
    0xf1, 0xa5, 0xd9, 0x90, 0x82, 0xf9, 0x74, 0xde, 0x12, 0xc0, 0x9d, 0xe3, 0xc8, 0x3a, 0xa3, 0x53,
    0x4e, 0x35, 0x7f, 0xb8, 0x91, 0xf7, 0x4c, 0xed, 0x88, 0xe5, 0xb9, 0x1e, 0x49, 0xf8, 0xb0, 0xf1,
    0x34, 0x6d, 0x64, 0x04, 0x4b, 0x95, 0xbb, 0x55, 0xfe, 0x2d, 0x70, 0xc0, 0xc9, 0x3b, 0x33, 0xb9,
    0x54, 0xd7, 0xff, 0xd0, 0x49, 0x58, 0x5d, 0x69, 0xab, 0xe4, 0xcb, 0xc7, 0x91, 0x38, 0xd1, 0x06,
    0xc8, 0xfc, 0xc9, 0x85, 0x91, 0xfb, 0x4e, 0xfe, 0x87, 0xed, 0xc9, 0xe8, 0x2b, 0xfd, 0x64, 0x24,
    0xce, 0xf1, 0xff, 0xab, 0x8f, 0xc1, 0x15, 0xde, 0xaa, 0xeb, 0x08, 0xd8, 0x62, 0x11, 0x66, 0xe8,
];

fn self_test_kwp_inverse_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&ACVP_KWP_INV_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 96];
    kwp_wrap_inverse_core(&k, &ACVP_KWP_INV_PT, &mut ct).map_err(|_| SelfTestFailure)?;
    if ct != ACVP_KWP_INV_CT {
        return Err(SelfTestFailure);
    }
    let mut scratch = [0u8; 88];
    let mli = kwp_unwrap_inverse_core(&k, &ct, &mut scratch).map_err(|_| SelfTestFailure)?;
    if mli != ACVP_KWP_INV_PT.len() || scratch[..mli] != ACVP_KWP_INV_PT[..] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// CCM: SP 800-38C, sourced from NIST CAVP CCMVS VPT{128,192,256}.rsp.
// Shared parameter group: [Alen=32, Nlen=13, Tlen=16, Plen=16],
// Count=160. Each .rsp file publishes Key, Nonce, Adata, Payload and
// CT, all reproduced here byte-for-byte from ccmtestvectors.zip.

const CCM_VPT128_KEY: [u8; 16] = [
    0x70, 0x01, 0x0e, 0xd9, 0x0e, 0x61, 0x86, 0xec, 0xad, 0x41, 0xf0, 0xd3, 0xc7, 0xc4, 0x2f, 0xf8,
];
const CCM_VPT128_NONCE: [u8; 13] = [
    0xa5, 0xf4, 0xf4, 0x98, 0x6e, 0x98, 0x47, 0x29, 0x65, 0xf5, 0xab, 0xcc, 0x4b,
];
const CCM_VPT128_AAD: [u8; 32] = [
    0x3f, 0xec, 0x0e, 0x5c, 0xc2, 0x4d, 0x67, 0x13, 0x94, 0x37, 0xcb, 0xc8, 0x11, 0x24, 0x14, 0xfc,
    0x8d, 0xac, 0xcd, 0x1a, 0x94, 0xb4, 0x9a, 0x4c, 0x76, 0xe2, 0xd3, 0x93, 0x03, 0x54, 0x73, 0x17,
];
const CCM_VPT128_PT: [u8; 16] = [
    0xbe, 0x32, 0x2f, 0x58, 0xef, 0xa7, 0xf8, 0xc6, 0x8a, 0x63, 0x5e, 0x0b, 0x9c, 0xce, 0x77, 0xf2,
];
const CCM_VPT128_CT: [u8; 32] = [
    0x8e, 0x44, 0x25, 0xae, 0x57, 0x39, 0x74, 0xf0, 0xf0, 0x69, 0x3a, 0x18, 0x8b, 0x52, 0x58, 0x12,
    0xee, 0xf0, 0x8e, 0x3f, 0xb1, 0x5f, 0x42, 0x27, 0xe0, 0xd9, 0x89, 0xa4, 0xd5, 0x87, 0xa8, 0xcf,
];

const CCM_VPT192_KEY: [u8; 24] = [
    0x68, 0x73, 0xf1, 0xc6, 0xc3, 0x09, 0x75, 0xaf, 0xf6, 0xf0, 0x84, 0x70, 0x26, 0x43, 0x21, 0x13,
    0x0a, 0x6e, 0x59, 0x84, 0xad, 0xe3, 0x24, 0xe9,
];
const CCM_VPT192_NONCE: [u8; 13] = [
    0x7c, 0x4d, 0x2f, 0x7c, 0xec, 0x04, 0x36, 0x1f, 0x18, 0x7f, 0x07, 0x26, 0xd5,
];
const CCM_VPT192_AAD: [u8; 32] = [
    0x77, 0x74, 0x3b, 0x5d, 0x83, 0xa0, 0x0d, 0x2c, 0x8d, 0x5f, 0x7e, 0x10, 0x78, 0x15, 0x31, 0xb4,
    0x96, 0xe0, 0x9f, 0x3b, 0xc9, 0x29, 0x5d, 0x7a, 0xe9, 0x79, 0x9e, 0x64, 0x66, 0x8e, 0xf8, 0xc5,
];
const CCM_VPT192_PT: [u8; 16] = [
    0x50, 0x51, 0xa0, 0xb0, 0xb6, 0x76, 0x6c, 0xd6, 0xea, 0x29, 0xa6, 0x72, 0x76, 0x9d, 0x40, 0xfe,
];
const CCM_VPT192_CT: [u8; 32] = [
    0x0c, 0xe5, 0xac, 0x8d, 0x6b, 0x25, 0x6f, 0xb7, 0x58, 0x0b, 0xf6, 0xac, 0xc7, 0x64, 0x26, 0xaf,
    0x40, 0xbc, 0xe5, 0x8f, 0xd4, 0xcd, 0x65, 0x48, 0xdf, 0x90, 0xa0, 0x33, 0x7c, 0x84, 0x20, 0x04,
];

const CCM_VPT256_KEY: [u8; 32] = [
    0xee, 0x8c, 0xe1, 0x87, 0x16, 0x97, 0x79, 0xd1, 0x3e, 0x44, 0x3d, 0x64, 0x28, 0xe3, 0x8b, 0x38,
    0xb5, 0x5d, 0xfb, 0x90, 0xf0, 0x22, 0x8a, 0x8a, 0x4e, 0x62, 0xf8, 0xf5, 0x35, 0x80, 0x6e, 0x62,
];
const CCM_VPT256_NONCE: [u8; 13] = [
    0x12, 0x16, 0x42, 0xc4, 0x21, 0x8b, 0x39, 0x1c, 0x98, 0xe6, 0x26, 0x9c, 0x8a,
];
const CCM_VPT256_AAD: [u8; 32] = [
    0x71, 0x8d, 0x13, 0xe4, 0x75, 0x22, 0xac, 0x4c, 0xdf, 0x3f, 0x82, 0x80, 0x63, 0x98, 0x0b, 0x6d,
    0x45, 0x2f, 0xcd, 0xcd, 0x6e, 0x1a, 0x19, 0x04, 0xbf, 0x87, 0xf5, 0x48, 0xa5, 0xfd, 0x5a, 0x05,
];
const CCM_VPT256_PT: [u8; 16] = [
    0xd1, 0x5f, 0x98, 0xf2, 0xc6, 0xd6, 0x70, 0xf5, 0x5c, 0x78, 0xa0, 0x66, 0x48, 0x33, 0x2b, 0xc9,
];
const CCM_VPT256_CT: [u8; 32] = [
    0xcc, 0x17, 0xbf, 0x87, 0x94, 0xc8, 0x43, 0x45, 0x7d, 0x89, 0x93, 0x91, 0x89, 0x8e, 0xd2, 0x2a,
    0x6f, 0x9d, 0x28, 0xfc, 0xb6, 0x42, 0x34, 0xe1, 0xcd, 0x79, 0x3c, 0x41, 0x44, 0xf1, 0xda, 0x50,
];

fn self_test_ccm_aes128() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CCM_VPT128_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    let (c, t) = ct.split_at_mut(16);
    ccm_encrypt_core(&k, &CCM_VPT128_NONCE, &CCM_VPT128_AAD, &CCM_VPT128_PT, c, t)
        .map_err(|_| SelfTestFailure)?;
    if ct != CCM_VPT128_CT {
        return Err(SelfTestFailure);
    }
    let mut pt = [0u8; 16];
    let (c, t) = CCM_VPT128_CT.split_at(16);
    ccm_decrypt_core(&k, &CCM_VPT128_NONCE, &CCM_VPT128_AAD, c, t, &mut pt)
        .map_err(|_| SelfTestFailure)?;
    if pt != CCM_VPT128_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ccm_aes192() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CCM_VPT192_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    let (c, t) = ct.split_at_mut(16);
    ccm_encrypt_core(&k, &CCM_VPT192_NONCE, &CCM_VPT192_AAD, &CCM_VPT192_PT, c, t)
        .map_err(|_| SelfTestFailure)?;
    if ct != CCM_VPT192_CT {
        return Err(SelfTestFailure);
    }
    let mut pt = [0u8; 16];
    let (c, t) = CCM_VPT192_CT.split_at(16);
    ccm_decrypt_core(&k, &CCM_VPT192_NONCE, &CCM_VPT192_AAD, c, t, &mut pt)
        .map_err(|_| SelfTestFailure)?;
    if pt != CCM_VPT192_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

fn self_test_ccm_aes256() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CCM_VPT256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 32];
    let (c, t) = ct.split_at_mut(16);
    ccm_encrypt_core(&k, &CCM_VPT256_NONCE, &CCM_VPT256_AAD, &CCM_VPT256_PT, c, t)
        .map_err(|_| SelfTestFailure)?;
    if ct != CCM_VPT256_CT {
        return Err(SelfTestFailure);
    }
    let mut pt = [0u8; 16];
    let (c, t) = CCM_VPT256_CT.split_at(16);
    ccm_decrypt_core(&k, &CCM_VPT256_NONCE, &CCM_VPT256_AAD, c, t, &mut pt)
        .map_err(|_| SelfTestFailure)?;
    if pt != CCM_VPT256_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// NIST CAVP CCMVS VNT256.rsp (ccmtestvectors.zip), [Nlen = 7] group,
// Count = 0: Alen = 32, Plen = 24, Tlen = 16. CT is the ciphertext followed
// by the tag.

const CCM_VNT256_KEY: [u8; 32] = [
    0x55, 0x35, 0x21, 0xa7, 0x65, 0xab, 0x0c, 0x3f, 0xd2, 0x03, 0x65, 0x4e, 0x99, 0x16, 0x33, 0x0e,
    0x18, 0x9b, 0xdf, 0x95, 0x1f, 0xee, 0xe9, 0xb4, 0x4b, 0x10, 0xda, 0x20, 0x8f, 0xee, 0x7a, 0xcf,
];
const CCM_VNT256_NONCE: [u8; 7] = [0xaa, 0xa2, 0x3f, 0x10, 0x16, 0x47, 0xd8];
const CCM_VNT256_AAD: [u8; 32] = [
    0xa3, 0x55, 0xd4, 0xc6, 0x11, 0x81, 0x2e, 0x5f, 0x92, 0x58, 0xd7, 0x18, 0x8b, 0x3d, 0xf8, 0x85,
    0x14, 0x77, 0x09, 0x4f, 0xfc, 0x2a, 0xf2, 0xcf, 0x0c, 0x86, 0x70, 0xdb, 0x90, 0x3f, 0xbb, 0xe0,
];
const CCM_VNT256_PT: [u8; 24] = [
    0x64, 0x4e, 0xb3, 0x4b, 0x9a, 0x12, 0x6e, 0x43, 0x7b, 0x5e, 0x01, 0x5e, 0xea, 0x14, 0x1c, 0xa1,
    0xa8, 0x80, 0x20, 0xf2, 0xd5, 0xd6, 0xcc, 0x2c,
];
const CCM_VNT256_CT: [u8; 40] = [
    0x27, 0xed, 0x90, 0x66, 0x81, 0x74, 0xeb, 0xf8, 0x24, 0x1a, 0x3c, 0x74, 0xb3, 0x5e, 0x12, 0x46,
    0xb6, 0x61, 0x7e, 0x41, 0x23, 0x57, 0x8f, 0x15, 0x3b, 0xdb, 0x67, 0x06, 0x2a, 0x13, 0xef, 0x4e,
    0x98, 0x6f, 0x5b, 0xb3, 0xd0, 0xbb, 0x43, 0x07,
];

fn self_test_ccm_aes256_nonce7() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CCM_VNT256_KEY).map_err(|_| SelfTestFailure)?;
    let mut ct = [0u8; 40];
    let (c, t) = ct.split_at_mut(24);
    ccm_encrypt_core(&k, &CCM_VNT256_NONCE, &CCM_VNT256_AAD, &CCM_VNT256_PT, c, t)
        .map_err(|_| SelfTestFailure)?;
    if ct != CCM_VNT256_CT {
        return Err(SelfTestFailure);
    }
    let mut pt = [0u8; 24];
    let (c, t) = CCM_VNT256_CT.split_at(24);
    ccm_decrypt_core(&k, &CCM_VNT256_NONCE, &CCM_VNT256_AAD, c, t, &mut pt)
        .map_err(|_| SelfTestFailure)?;
    if pt != CCM_VNT256_PT {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// The VNT256 Count = 0 vector with byte 0 of its tag flipped. Decryption
// must return INVALID and reveal no payload (SP 800-38C §6.2), so the
// output, filled with a non-zero pattern beforehand, must be left exactly
// as passed.
fn self_test_ccm_aes256_rejected_tag() -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(&CCM_VNT256_KEY).map_err(|_| SelfTestFailure)?;
    let (c, t) = CCM_VNT256_CT.split_at(24);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(t);
    tag[0] ^= 0x01;
    let mut out = [0xa5u8; 24];
    let result = ccm_decrypt_core(&k, &CCM_VNT256_NONCE, &CCM_VNT256_AAD, c, &tag, &mut out);
    if result != Err(ModeError::TagMismatch) {
        return Err(SelfTestFailure);
    }
    if out != [0xa5u8; 24] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

// NIST ACVP-Server sample, ACVP-AES-XTS revision 2.0, tgId 5, tcId 237:
// XTS-AES-256 encryption of one block and 11 bytes, the tweak as 16 bytes.
// KEY is Key_1 followed by Key_2.

const ACVP_XTS_ENC_KEY: [u8; 64] = [
    0xdc, 0xf8, 0xc5, 0xf5, 0xac, 0x2f, 0xf9, 0x07, 0x19, 0xdf, 0x2d, 0xcb, 0xbe, 0xe1, 0x59, 0xc5,
    0x3c, 0x44, 0xe8, 0x0b, 0xcf, 0xa9, 0x5c, 0x71, 0x8c, 0x65, 0x9c, 0x4e, 0x8f, 0x6f, 0xc0, 0xa4,
    0xc8, 0x5a, 0x9e, 0x3c, 0x16, 0x52, 0x7e, 0x66, 0xbd, 0xd9, 0x24, 0xc1, 0x3e, 0xc8, 0x31, 0x49,
    0x87, 0xf0, 0xf3, 0xe8, 0x90, 0x89, 0x00, 0x7b, 0x34, 0xdc, 0x47, 0x2b, 0x95, 0xb7, 0xe0, 0x3e,
];
const ACVP_XTS_ENC_TWEAK: [u8; 16] = [
    0x7e, 0xb2, 0x09, 0x7b, 0x64, 0xcc, 0x3b, 0xcc, 0xad, 0x39, 0x60, 0x84, 0x27, 0xec, 0xc1, 0xa5,
];
const ACVP_XTS_ENC_PT: [u8; 27] = [
    0xa0, 0x6b, 0x93, 0xf0, 0x2a, 0xe1, 0xb5, 0x2f, 0x2d, 0x79, 0x95, 0xd0, 0x24, 0x91, 0x4d, 0xd4,
    0x90, 0x32, 0x06, 0x70, 0xad, 0x61, 0x0f, 0x5b, 0x4b, 0xc9, 0x1e,
];
const ACVP_XTS_ENC_CT: [u8; 27] = [
    0x87, 0xe9, 0x6f, 0xcd, 0x94, 0xd7, 0x3b, 0xa5, 0xe2, 0xcf, 0xe4, 0x5a, 0x96, 0xbe, 0x46, 0x9c,
    0x2a, 0x13, 0xce, 0x2f, 0x62, 0x1c, 0xd7, 0x6f, 0xc1, 0xc8, 0x75,
];

// The same sample, tgId 15, tcId 702: XTS-AES-256 decryption of one block
// and 5 bytes in the data unit number 47, least significant byte first.

const ACVP_XTS_DEC_KEY: [u8; 64] = [
    0x68, 0x38, 0xb4, 0x6d, 0x0a, 0x41, 0xd3, 0x46, 0x85, 0x20, 0xba, 0xef, 0x2f, 0x28, 0xda, 0xcd,
    0x77, 0x0a, 0x7f, 0x2e, 0x2a, 0x53, 0x32, 0x83, 0x45, 0xbc, 0xd0, 0x10, 0xd4, 0x07, 0x99, 0xbb,
    0x1e, 0x2e, 0xd2, 0xe1, 0x27, 0xc0, 0xcb, 0x99, 0x9f, 0x4d, 0x49, 0x46, 0xd1, 0x02, 0x6f, 0xa9,
    0x0b, 0x93, 0x44, 0xd1, 0x1d, 0x59, 0x22, 0x3b, 0x1a, 0xdc, 0x2d, 0xd6, 0xdb, 0x73, 0x94, 0xce,
];
const ACVP_XTS_DEC_TWEAK: [u8; 16] = [
    0x2f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const ACVP_XTS_DEC_PT: [u8; 21] = [
    0xdd, 0x38, 0x70, 0xcb, 0x70, 0xe3, 0x9e, 0x96, 0xf1, 0xb7, 0x04, 0x04, 0x03, 0x0d, 0xab, 0xfe,
    0x2d, 0x1a, 0x54, 0xcc, 0x89,
];
const ACVP_XTS_DEC_CT: [u8; 21] = [
    0x67, 0x8c, 0xf2, 0x9f, 0xd1, 0xe6, 0x60, 0xbc, 0xdc, 0x9d, 0x87, 0x4c, 0x8e, 0x4c, 0x5f, 0x72,
    0x92, 0xab, 0x83, 0x68, 0xd5,
];

fn self_test_xts_aes256_encrypt() -> Result<(), SelfTestFailure> {
    xts_known_answer(
        Direction::Encrypt,
        &ACVP_XTS_ENC_KEY,
        &ACVP_XTS_ENC_TWEAK,
        &ACVP_XTS_ENC_PT,
        &ACVP_XTS_ENC_CT,
    )
}

fn self_test_xts_aes256_decrypt() -> Result<(), SelfTestFailure> {
    xts_known_answer(
        Direction::Decrypt,
        &ACVP_XTS_DEC_KEY,
        &ACVP_XTS_DEC_TWEAK,
        &ACVP_XTS_DEC_CT,
        &ACVP_XTS_DEC_PT,
    )
}

/// Passes when the data unit `input` gives `expected` under `key`, which is
/// Key_1 followed by Key_2.
fn xts_known_answer<const N: usize>(
    direction: Direction,
    key: &[u8; 64],
    tweak: &[u8; 16],
    input: &[u8; N],
    expected: &[u8; N],
) -> Result<(), SelfTestFailure> {
    let (key_1, key_2) = key.split_at(32);
    let (mut data, mut tweaks) = (EcbKey::new(), EcbKey::new());
    data.set_key(key_1).map_err(|_| SelfTestFailure)?;
    tweaks.set_key(key_2).map_err(|_| SelfTestFailure)?;
    let mut output = [0u8; N];
    xts_core(direction, &data, &tweaks, tweak, input, &mut output).map_err(|_| SelfTestFailure)?;
    if output != *expected {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// A TLS record under an AES-GCM key and what it protects. `IV` is the
/// length of the version's IV value.
pub(crate) struct RecordVector<'a, const IV: usize> {
    pub key: &'a [u8],
    pub iv: [u8; IV],
    pub sequence: u64,
    pub content_type: u8,
    pub content: &'a [u8],
    pub record: &'a [u8],
}

// RFC 8448 §3, "{server} send application_data record", under the key and
// the IV of "{server} derive write traffic keys for application data". It is
// the second record under that key, so its sequence number is 1.

const RFC8448_KEY: [u8; 16] = [
    0x9f, 0x02, 0x28, 0x3b, 0x6c, 0x9c, 0x07, 0xef, 0xc2, 0x6b, 0xb9, 0xf2, 0xac, 0x92, 0xe3, 0x56,
];
const RFC8448_CONTENT: [u8; 50] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31,
];
const RFC8448_RECORD: [u8; 72] = [
    0x17, 0x03, 0x03, 0x00, 0x43, 0x2e, 0x93, 0x7e, 0x11, 0xef, 0x4a, 0xc7, 0x40, 0xe5, 0x38, 0xad,
    0x36, 0x00, 0x5f, 0xc4, 0xa4, 0x69, 0x32, 0xfc, 0x32, 0x25, 0xd0, 0x5f, 0x82, 0xaa, 0x1b, 0x36,
    0xe3, 0x0e, 0xfa, 0xf9, 0x7d, 0x90, 0xe6, 0xdf, 0xfc, 0x60, 0x2d, 0xcb, 0x50, 0x1a, 0x59, 0xa8,
    0xfc, 0xc4, 0x9c, 0x4b, 0xf2, 0xe5, 0xf0, 0xa2, 0x1c, 0x00, 0x47, 0xc2, 0xab, 0xf3, 0x32, 0x54,
    0x0d, 0xd0, 0x32, 0xe1, 0x67, 0xc2, 0x95, 0x5d,
];
pub(crate) const TLS13_RECORD: RecordVector<'static, 12> = RecordVector {
    key: &RFC8448_KEY,
    iv: [
        0xcf, 0x78, 0x2b, 0x88, 0xdd, 0x83, 0x54, 0x9a, 0xad, 0xf1, 0xe9, 0x84,
    ],
    sequence: 1,
    content_type: 23,
    content: &RFC8448_CONTENT,
    record: &RFC8448_RECORD,
};

// The record `self_test` of `vendor/nist/independent/tls12-records.json`,
// which `scripts/gen-tls12-record-vectors.py` computes with its own AES and
// GHASH once it has reproduced three cases of the NIST CAVP GCM set.

const TLS12_KEY: [u8; 32] = [
    0x42, 0xdb, 0x80, 0x09, 0x13, 0xd5, 0xbc, 0xde, 0x8f, 0xee, 0xdd, 0x26, 0x3c, 0x09, 0x69, 0x6b,
    0x6d, 0x15, 0xe0, 0xf4, 0x53, 0xc7, 0x59, 0x03, 0xff, 0x99, 0x50, 0xa1, 0x1a, 0xc5, 0x26, 0x6e,
];
const TLS12_CONTENT: [u8; 37] = [
    0xc5, 0x18, 0xf5, 0x73, 0xbc, 0x27, 0x2b, 0x23, 0x6d, 0xea, 0x30, 0x3a, 0xb5, 0x8c, 0xd2, 0xf6,
    0x21, 0x46, 0x82, 0xba, 0x64, 0xb0, 0xd5, 0x6b, 0x72, 0x91, 0xbb, 0xdc, 0xc8, 0xe8, 0x18, 0x90,
    0xa8, 0x10, 0xfb, 0xd5, 0x2a,
];
const TLS12_RECORD_BYTES: [u8; 66] = [
    0x17, 0x03, 0x03, 0x00, 0x3d, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xfd, 0xda, 0x4c,
    0xe9, 0x81, 0x43, 0xc8, 0xc4, 0xdb, 0x73, 0xb0, 0xdb, 0xb2, 0x37, 0x73, 0x0a, 0x82, 0xd6, 0xe5,
    0x31, 0x28, 0x64, 0xf2, 0x8a, 0x9d, 0xc6, 0x33, 0xcd, 0xe2, 0xeb, 0xc8, 0x9c, 0x0b, 0x89, 0xe1,
    0x34, 0xbd, 0xf8, 0x62, 0xe9, 0x2f, 0x19, 0x74, 0x4b, 0xae, 0xcd, 0x10, 0x09, 0xa3, 0xf7, 0x98,
    0x90, 0xb5,
];
pub(crate) const TLS12_RECORD: RecordVector<'static, 4> = RecordVector {
    key: &TLS12_KEY,
    iv: [0xf1, 0x1b, 0x71, 0xc9],
    sequence: 0x1122_3344_5566_7788,
    content_type: 23,
    content: &TLS12_CONTENT,
    record: &TLS12_RECORD_BYTES,
};

fn self_test_tls13_seal() -> Result<(), SelfTestFailure> {
    tls13_seal_known_answer(&TLS13_RECORD)
}

fn self_test_tls13_open() -> Result<(), SelfTestFailure> {
    tls13_open_known_answer(&TLS13_RECORD)
}

fn self_test_tls12_seal() -> Result<(), SelfTestFailure> {
    tls12_seal_known_answer(&TLS12_RECORD)
}

fn self_test_tls12_open() -> Result<(), SelfTestFailure> {
    tls12_open_known_answer(&TLS12_RECORD)
}

/// Passes when sealing the content of `vector` gives its record.
fn tls13_seal_known_answer(vector: &RecordVector<'_, 12>) -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(vector.key).map_err(|_| SelfTestFailure)?;
    let mut record = [0u8; RFC8448_RECORD.len()];
    tls13_record::seal_core(
        &k,
        &gf_mul,
        &vector.iv,
        vector.sequence,
        vector.content_type,
        vector.content,
        &mut record,
    )
    .map_err(|_| SelfTestFailure)?;
    if record[..] != *vector.record {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Passes when opening the record of `vector` gives its content, with its
/// type and length, and leaves the output after the content zero.
fn tls13_open_known_answer(vector: &RecordVector<'_, 12>) -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(vector.key).map_err(|_| SelfTestFailure)?;
    // The content type follows the content.
    let mut inner = [0u8; RFC8448_CONTENT.len() + 1];
    let opened = tls13_record::open_core(
        &k,
        &gf_mul,
        &vector.iv,
        vector.sequence,
        vector.record,
        &mut inner,
    )
    .map_err(|_| SelfTestFailure)?;
    let Some((content_type, len)) = opened else {
        return Err(SelfTestFailure);
    };
    let (Some(content), Some(rest)) = (inner.get(..len), inner.get(len..)) else {
        return Err(SelfTestFailure);
    };
    if content_type != vector.content_type || *content != *vector.content {
        return Err(SelfTestFailure);
    }
    if *rest != [0u8; 1] {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Passes when sealing the content of `vector` gives its record.
fn tls12_seal_known_answer(vector: &RecordVector<'_, 4>) -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(vector.key).map_err(|_| SelfTestFailure)?;
    let mut record = [0u8; TLS12_RECORD_BYTES.len()];
    tls12_record::seal_core(
        &k,
        &gf_mul,
        &vector.iv,
        vector.sequence,
        vector.content_type,
        vector.content,
        &mut record,
    )
    .map_err(|_| SelfTestFailure)?;
    if record[..] != *vector.record {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// Passes when opening the record of `vector` gives its content, with its
/// type and length.
fn tls12_open_known_answer(vector: &RecordVector<'_, 4>) -> Result<(), SelfTestFailure> {
    let mut k = EcbKey::new();
    k.set_key(vector.key).map_err(|_| SelfTestFailure)?;
    let mut content = [0u8; TLS12_CONTENT.len()];
    let (content_type, len) = tls12_record::open_core(
        &k,
        &gf_mul,
        &vector.iv,
        vector.sequence,
        vector.record,
        &mut content,
    )
    .map_err(|_| SelfTestFailure)?;
    let Some(content) = content.get(..len) else {
        return Err(SelfTestFailure);
    };
    if content_type != vector.content_type || *content != *vector.content {
        return Err(SelfTestFailure);
    }
    Ok(())
}

/// The implementations of each operation of this crate that has more than
/// one, in the order the acceleration setting tries them, the portable one
/// last.
pub const IMPLEMENTATIONS: &[Implementation] = &[
    Implementation {
        algorithm: c"AES block encryption and decryption",
        name: c"aes-ni",
        accelerated: true,
        tested: oxicrypt_aes_accel::aes_ni::tested,
        self_test: "AES-256 block KAT (one block, and McGrew-Viega GCM test case 15) (aes-ni)",
    },
    Implementation {
        algorithm: c"AES block encryption and decryption",
        name: c"portable",
        accelerated: false,
        tested: implementations::block_portable_tested,
        self_test: "AES-256 block KAT (one block, and McGrew-Viega GCM test case 15) (portable)",
    },
    Implementation {
        algorithm: c"GHASH multiplication",
        name: c"pclmul",
        accelerated: true,
        tested: oxicrypt_aes_accel::pclmul::tested,
        self_test: "GHASH multiplication KAT (McGrew-Viega GCM test case 15) (pclmul)",
    },
    Implementation {
        algorithm: c"GHASH multiplication",
        name: c"portable",
        accelerated: false,
        tested: implementations::multiplication_portable_tested,
        self_test: "GHASH multiplication KAT (McGrew-Viega GCM test case 15) (portable)",
    },
];

/// The entries of [`KATS`] that test an algorithm. The others test one
/// implementation of [`IMPLEMENTATIONS`] each.
#[cfg(test)]
pub(crate) const ALGORITHM_SELF_TESTS: usize = 37;

/// The power-up self-tests of this crate, in the order they run: those of
/// its algorithms, then one of every entry of [`IMPLEMENTATIONS`].
pub const KATS: &[KatEntry] = &[
    KatEntry {
        name: "AES-128-ECB KAT (one block, encrypt+decrypt)",
        run: self_test_ecb_aes128,
    },
    KatEntry {
        name: "AES-192-ECB KAT (one block, encrypt+decrypt)",
        run: self_test_ecb_aes192,
    },
    KatEntry {
        name: "AES-256-ECB KAT (one block, encrypt+decrypt)",
        run: self_test_ecb_aes256,
    },
    KatEntry {
        name: "AES-128-CBC KAT (SP 800-38A Appendix F.2.1, encrypt+decrypt)",
        run: self_test_cbc_aes128,
    },
    KatEntry {
        name: "AES-192-CBC KAT (SP 800-38A Appendix F.2.3, encrypt+decrypt)",
        run: self_test_cbc_aes192,
    },
    KatEntry {
        name: "AES-256-CBC KAT (SP 800-38A Appendix F.2.5, encrypt+decrypt)",
        run: self_test_cbc_aes256,
    },
    KatEntry {
        name: "AES-128-CTR KAT (SP 800-38A Appendix F.5.1, encrypt+decrypt)",
        run: self_test_ctr_aes128,
    },
    KatEntry {
        name: "AES-192-CTR KAT (SP 800-38A Appendix F.5.3, encrypt+decrypt)",
        run: self_test_ctr_aes192,
    },
    KatEntry {
        name: "AES-256-CTR KAT (SP 800-38A Appendix F.5.5, encrypt+decrypt)",
        run: self_test_ctr_aes256,
    },
    KatEntry {
        name: "AES-256-CTR KAT (SP 800-38A F.5.5 CTR-AES256.Encrypt, first 56 bytes)",
        run: self_test_ctr_aes256_prefix,
    },
    KatEntry {
        name: "AES-128-GCM KAT (McGrew-Viega test case 3, encrypt+decrypt)",
        run: self_test_gcm_aes128,
    },
    KatEntry {
        name: "AES-192-GCM KAT (McGrew-Viega test case 9, encrypt+decrypt)",
        run: self_test_gcm_aes192,
    },
    KatEntry {
        name: "AES-256-GCM KAT (McGrew-Viega test case 15, encrypt+decrypt)",
        run: self_test_gcm_aes256,
    },
    KatEntry {
        name: "AES-256-GCM KAT (McGrew-Viega test case 16: 60-byte plaintext, 20-byte AAD)",
        run: self_test_gcm_aes256_case16,
    },
    KatEntry {
        name: "AES-256-GCM rejected-tag CAST",
        run: self_test_gcm_aes256_rejected_tag,
    },
    KatEntry {
        name: "AES-128-KW KAT (RFC 3394 §4.1, wrap+unwrap 128-bit key)",
        run: self_test_kw_aes128_pt128,
    },
    KatEntry {
        name: "AES-192-KW KAT (RFC 3394 §4.2, wrap+unwrap 128-bit key)",
        run: self_test_kw_aes192_pt128,
    },
    KatEntry {
        name: "AES-256-KW KAT (RFC 3394 §4.3, wrap+unwrap 128-bit key)",
        run: self_test_kw_aes256_pt128,
    },
    KatEntry {
        name: "AES-192-KW KAT (RFC 3394 §4.4, wrap+unwrap 192-bit key)",
        run: self_test_kw_aes192_pt192,
    },
    KatEntry {
        name: "AES-256-KW KAT (RFC 3394 §4.5, wrap+unwrap 192-bit key)",
        run: self_test_kw_aes256_pt192,
    },
    KatEntry {
        name: "AES-256-KW KAT (RFC 3394 §4.6, wrap+unwrap 256-bit key)",
        run: self_test_kw_aes256_pt256,
    },
    KatEntry {
        name: "AES-256-KW inverse-cipher KAT",
        run: self_test_kw_inverse_aes256,
    },
    KatEntry {
        name: "AES-256-KW rejected-ICV CAST",
        run: self_test_kw_inverse_rejected_icv,
    },
    KatEntry {
        name: "AES-192-KWP KAT (RFC 5649 §6, 7-byte plaintext / single-block path)",
        run: self_test_kwp_aes192_7,
    },
    KatEntry {
        name: "AES-192-KWP KAT (RFC 5649 §6, 20-byte plaintext / multi-semiblock path)",
        run: self_test_kwp_aes192_20,
    },
    KatEntry {
        name: "AES-256-KWP inverse-cipher KAT",
        run: self_test_kwp_inverse_aes256,
    },
    KatEntry {
        name: "AES-128-CCM KAT (NIST CAVP CCMVS VPT128.rsp Count=160, encrypt+decrypt)",
        run: self_test_ccm_aes128,
    },
    KatEntry {
        name: "AES-192-CCM KAT (NIST CAVP CCMVS VPT192.rsp Count=160, encrypt+decrypt)",
        run: self_test_ccm_aes192,
    },
    KatEntry {
        name: "AES-256-CCM KAT (NIST CAVP CCMVS VPT256.rsp Count=160, encrypt+decrypt)",
        run: self_test_ccm_aes256,
    },
    KatEntry {
        name: "AES-256-CCM KAT (NIST CAVP CCM VNT256, count 0 of the Nlen = 7 group: a 7-byte nonce and a non-block-multiple payload)",
        run: self_test_ccm_aes256_nonce7,
    },
    KatEntry {
        name: "AES-256-CCM rejected-tag CAST",
        run: self_test_ccm_aes256_rejected_tag,
    },
    KatEntry {
        name: "XTS-AES-256 KAT (NIST ACVP-Server sample tcId 237, encrypt, partial last block)",
        run: self_test_xts_aes256_encrypt,
    },
    KatEntry {
        name: "XTS-AES-256 KAT (NIST ACVP-Server sample tcId 702, decrypt, partial last block)",
        run: self_test_xts_aes256_decrypt,
    },
    KatEntry {
        name: "AES-128-GCM TLS 1.3 record KAT (RFC 8448 §3, seal)",
        run: self_test_tls13_seal,
    },
    KatEntry {
        name: "AES-128-GCM TLS 1.3 record KAT (RFC 8448 §3, open)",
        run: self_test_tls13_open,
    },
    KatEntry {
        name: "AES-256-GCM TLS 1.2 record KAT (independent generator, seal)",
        run: self_test_tls12_seal,
    },
    KatEntry {
        name: "AES-256-GCM TLS 1.2 record KAT (independent generator, open)",
        run: self_test_tls12_open,
    },
    KatEntry {
        name: "AES-256 block KAT (one block, and McGrew-Viega GCM test case 15) (aes-ni)",
        run: implementations::self_test_block_aes_ni,
    },
    KatEntry {
        name: "AES-256 block KAT (one block, and McGrew-Viega GCM test case 15) (portable)",
        run: implementations::self_test_block_portable,
    },
    KatEntry {
        name: "GHASH multiplication KAT (McGrew-Viega GCM test case 15) (pclmul)",
        run: implementations::self_test_multiplication_pclmul,
    },
    KatEntry {
        name: "GHASH multiplication KAT (McGrew-Viega GCM test case 15) (portable)",
        run: implementations::self_test_multiplication_portable,
    },
];

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    #[cfg(feature = "fault-injection")]
    use super::ALGORITHM_SELF_TESTS;
    use super::{
        ACVP_XTS_DEC_CT, ACVP_XTS_DEC_KEY, ACVP_XTS_DEC_PT, ACVP_XTS_DEC_TWEAK, ACVP_XTS_ENC_CT,
        ACVP_XTS_ENC_KEY, ACVP_XTS_ENC_PT, ACVP_XTS_ENC_TWEAK, EcbKey, KATS, RFC8448_CONTENT,
        RecordVector, TLS12_RECORD, TLS13_RECORD, gf_mul, tls12_open_known_answer,
        tls12_seal_known_answer, tls13_open_known_answer, tls13_seal_known_answer,
    };
    use crate::block::KeySize;
    #[cfg(feature = "fault-injection")]
    use crate::observe::seam::take_record_core_calls;
    use crate::record_key::{self, RecordKey};
    #[cfg(feature = "fault-injection")]
    use crate::seam::{FailurePoint, fail_at};
    use crate::test_support::{UNSIGNED_TEST_BINARY, isolated, start_module};
    use crate::tls13_record::open_core;
    use crate::tls13_record_tests::record_of_zeros;
    use crate::xts::{Direction, vectors::acvp_cases};
    use crate::{ModeError, Tls12RecordKey, Tls13RecordKey};
    use oxicrypt_module::{
        Error, KatEntry, SelfTestFailure, State, initialize_with_tests, require_self_test_started,
        state,
    };
    use oxicrypt_platform::process_id;

    /// Makes the module operational and runs the function of the [`KATS`]
    /// entry called `name`. It pins the entry's name and requires its
    /// function to pass; the run of the full inventory in the `SelfTest`
    /// state is `all_kats_pass`.
    fn run_named(name: &str) {
        let entry = KATS
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("no KAT named {name:?}"));
        start_module();
        assert_eq!((entry.run)(), Ok(()), "{name}");
    }

    /// The constants of the two XTS entries are the cases of the vendored
    /// NIST sample that their names state, and each entry passes.
    #[test]
    fn kats_xts_are_the_vendored_cases() {
        let cases = acvp_cases();
        let case = |id| cases.iter().find(|c| c.id == id).unwrap();
        let (enc, dec) = (case(237), case(702));
        assert!(matches!(enc.direction, Direction::Encrypt));
        assert!(matches!(dec.direction, Direction::Decrypt));
        assert_eq!(enc.key, ACVP_XTS_ENC_KEY);
        assert_eq!(enc.tweak, ACVP_XTS_ENC_TWEAK);
        assert_eq!(enc.pt, ACVP_XTS_ENC_PT);
        assert_eq!(enc.ct, ACVP_XTS_ENC_CT);
        assert_eq!(dec.key, ACVP_XTS_DEC_KEY);
        assert_eq!(dec.tweak, ACVP_XTS_DEC_TWEAK);
        assert_eq!(dec.pt, ACVP_XTS_DEC_PT);
        assert_eq!(dec.ct, ACVP_XTS_DEC_CT);
        run_named(
            "XTS-AES-256 KAT (NIST ACVP-Server sample tcId 237, encrypt, partial last block)",
        );
        run_named(
            "XTS-AES-256 KAT (NIST ACVP-Server sample tcId 702, decrypt, partial last block)",
        );
    }

    type RecordTest<const IV: usize> = fn(&RecordVector<'_, IV>) -> Result<(), SelfTestFailure>;

    fn assert_compares_whole<const IV: usize>(
        vector: &RecordVector<'_, IV>,
        seal: RecordTest<IV>,
        open: RecordTest<IV>,
    ) {
        assert_eq!(seal(vector), Ok(()));
        assert_eq!(open(vector), Ok(()));
        // Under Miri the first and the last byte.
        let bytes = |len: usize| (0..len).step_by(if cfg!(miri) { len - 1 } else { 1 });
        for at in bytes(vector.record.len()) {
            let mut record = vector.record.to_vec();
            record[at] ^= 0x01;
            let changed = RecordVector {
                record: &record,
                ..*vector
            };
            assert_eq!(seal(&changed), Err(SelfTestFailure), "record byte {at}");
        }
        for at in bytes(vector.content.len()) {
            let mut content = vector.content.to_vec();
            content[at] ^= 0x01;
            let changed = RecordVector {
                content: &content,
                ..*vector
            };
            assert_eq!(open(&changed), Err(SelfTestFailure), "content byte {at}");
        }
        let changed = RecordVector {
            content_type: vector.content_type ^ 0x01,
            ..*vector
        };
        assert_eq!(open(&changed), Err(SelfTestFailure), "content type");
        let longer = [vector.content, &[0]].concat();
        for content in [&longer, &vector.content[..vector.content.len() - 1]] {
            let changed = RecordVector { content, ..*vector };
            assert_eq!(open(&changed), Err(SelfTestFailure), "{}", content.len());
        }
    }

    /// A seal fails on any byte of the record that differs, and an open on
    /// any byte of the content, on its type and on its length.
    #[test]
    fn record_known_answers_are_compared_whole() {
        start_module();
        assert_compares_whole(
            &TLS13_RECORD,
            tls13_seal_known_answer,
            tls13_open_known_answer,
        );
        assert_compares_whole(
            &TLS12_RECORD,
            tls12_seal_known_answer,
            tls12_open_known_answer,
        );
    }

    /// An open fails on a record whose tag does not verify, and that of
    /// TLS 1.3 on a record that verifies and holds no content type.
    #[test]
    fn record_opens_fail_on_a_refused_record() {
        fn assert_fails<const IV: usize>(
            vector: &RecordVector<'_, IV>,
            record: &[u8],
            open: RecordTest<IV>,
        ) {
            let changed = RecordVector { record, ..*vector };
            assert_eq!(open(&changed), Err(SelfTestFailure));
        }
        fn with_changed_tag(record: &[u8]) -> std::vec::Vec<u8> {
            let mut record = record.to_vec();
            *record.last_mut().unwrap() ^= 0x01;
            record
        }

        start_module();
        let (v13, v12) = (&TLS13_RECORD, &TLS12_RECORD);
        assert_fails(v13, &with_changed_tag(v13.record), tls13_open_known_answer);
        assert_fails(v12, &with_changed_tag(v12.record), tls12_open_known_answer);

        let mut inner = [0xa5u8; RFC8448_CONTENT.len() + 1];
        let zeros = record_of_zeros(v13.key, &v13.iv, v13.sequence, inner.len());
        let mut key = EcbKey::new();
        key.set_key(v13.key).unwrap();
        let opened = open_core(&key, &gf_mul, &v13.iv, v13.sequence, &zeros, &mut inner);
        assert_eq!(opened, Ok(None), "the record must verify");
        assert_fails(v13, &zeros, tls13_open_known_answer);
    }

    /// The function of each algorithm entry fails when the module fails as
    /// its key is set, and when the module fails at its first block.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn algorithm_self_tests_fail_when_refused() {
        let settings: std::vec::Vec<_> = KATS[..ALGORITHM_SELF_TESTS]
            .iter()
            .flat_map(|entry| ["key", "block"].map(|at| std::format!("{at}: {}", entry.name)))
            .collect();
        let settings: std::vec::Vec<_> = settings.iter().map(std::string::String::as_str).collect();
        isolated(
            "kat::tests::algorithm_self_tests_fail_when_refused",
            &settings,
            |setting| {
                let (at, name) = setting.split_once(": ").unwrap();
                let point = match at {
                    "key" => FailurePoint::KeyExpanded,
                    "block" => FailurePoint::BlockCall,
                    _ => panic!("{at:?} is no failure point of this test"),
                };
                let entry = KATS.iter().find(|e| e.name == name).unwrap();
                start_module();
                fail_at(point, 0);
                assert_eq!((entry.run)(), Err(SelfTestFailure));
                assert_eq!(state(), State::Error);
            },
        );
    }

    #[test]
    fn kats_aes256_gcm_case16() {
        run_named("AES-256-GCM KAT (McGrew-Viega test case 16: 60-byte plaintext, 20-byte AAD)");
    }

    #[test]
    fn kats_aes256_gcm_rejected_tag() {
        run_named("AES-256-GCM rejected-tag CAST");
    }

    #[test]
    fn kats_aes256_ccm_7_byte_nonce() {
        run_named(
            "AES-256-CCM KAT (NIST CAVP CCM VNT256, count 0 of the Nlen = 7 group: a 7-byte nonce and a non-block-multiple payload)",
        );
    }

    #[test]
    fn kats_aes256_ccm_rejected_tag() {
        run_named("AES-256-CCM rejected-tag CAST");
    }

    #[test]
    fn kats_aes256_ctr_56_byte_prefix() {
        run_named("AES-256-CTR KAT (SP 800-38A F.5.5 CTR-AES256.Encrypt, first 56 bytes)");
    }

    #[test]
    fn kats_aes256_kw_inverse_cipher() {
        run_named("AES-256-KW inverse-cipher KAT");
    }

    #[test]
    fn kats_aes256_kwp_inverse_cipher() {
        run_named("AES-256-KWP inverse-cipher KAT");
    }

    #[test]
    fn kats_aes256_kw_rejected_icv() {
        run_named("AES-256-KW rejected-ICV CAST");
    }

    /// The KATs run as the power-up self-tests do: in `SelfTest`, where the
    /// non-service key setter and the ungated cores they use admit the
    /// call. Initialisation happens once per process, so the test runs in
    /// a process of its own.
    #[test]
    fn all_kats_pass() {
        isolated("kat::tests::all_kats_pass", &["self-test"], |_| {
            initialize_with_tests(UNSIGNED_TEST_BINARY, KATS).unwrap();
            assert_eq!(state(), State::Operational);
        });
    }

    /// Sets `key` for `direction` with the values of `vector`, in the state
    /// `SelfTest` too, where the public setters refuse. A seal starts at
    /// number 0, because that of a vector may be over the limit of a seal
    /// key.
    fn set_ungated<const IV: usize>(
        key: &mut RecordKey<IV>,
        vector: &RecordVector<'_, IV>,
        direction: record_key::Direction,
    ) {
        let size = KeySize::of(vector.key.len()).unwrap();
        key.schedule
            .set(vector.key, size, require_self_test_started)
            .unwrap();
        key.iv = vector.iv;
        key.direction = Some(direction);
        key.process = process_id();
        key.sequence = match direction {
            record_key::Direction::Seal => 0,
            record_key::Direction::Open => vector.sequence,
        };
    }

    /// Calls the public seal and open of each version on a usable key. A
    /// refusal must leave the output and the key as they were.
    fn call_record_services() -> [Result<(), ModeError>; 4] {
        use record_key::Direction::{Open, Seal};

        let (v13, v12) = (&TLS13_RECORD, &TLS12_RECORD);
        let mut seal13 = Tls13RecordKey::new();
        set_ungated(&mut seal13.key, v13, Seal);
        let mut open13 = Tls13RecordKey::new();
        set_ungated(&mut open13.key, v13, Open);
        let mut seal12 = Tls12RecordKey::new();
        set_ungated(&mut seal12.key, v12, Seal);
        let mut open12 = Tls12RecordKey::new();
        set_ungated(&mut open12.key, v12, Open);

        let numbers = |keys: [&Tls13RecordKey; 2], others: [&Tls12RecordKey; 2]| {
            let [a, b] = keys.map(|k| (k.key.sequence, k.records_left()));
            let [c, d] = others.map(|k| (k.key.sequence, k.records_left()));
            [a, b, c, d]
        };
        let before = numbers([&seal13, &open13], [&seal12, &open12]);
        let mut outputs = [[0xa5u8; 80]; 4];
        let [a, b, c, d] = &mut outputs;
        let results = [
            seal13.seal(v13.content_type, v13.content, 0, a).map(drop),
            open13.open(v13.record, b).map(drop),
            seal12.seal(v12.content_type, v12.content, c).map(drop),
            open12.open(v12.record, d).map(drop),
        ];
        let after = numbers([&seal13, &open13], [&seal12, &open12]);
        for (i, result) in results.iter().enumerate() {
            let refused = result.is_err();
            assert_eq!(outputs[i] == [0xa5; 80], refused, "output {i}");
            assert_eq!(before[i] == after[i], refused, "key {i}");
        }
        results
    }

    /// Called from inside a self-test, a public seal or open is refused at
    /// its entry. The same calls succeed once the module is operational.
    #[test]
    #[cfg_attr(miri, ignore = "starts a child process")]
    fn record_services_are_refused_in_a_self_test() {
        isolated(
            "kat::tests::record_services_are_refused_in_a_self_test",
            &["self-test"],
            |_| {
                let test = KatEntry {
                    name: "record services",
                    run: || {
                        let refused = ModeError::Module(Error::NotOperational {
                            current: State::SelfTest,
                        });
                        assert_eq!(call_record_services(), [Err(refused); 4]);
                        Ok(())
                    },
                };
                initialize_with_tests(UNSIGNED_TEST_BINARY, &[test]).unwrap();
                assert_eq!(call_record_services(), [Ok(()); 4]);
            },
        );
    }

    /// A self-test of the record keys, beside its entry of [`KATS`].
    #[cfg(feature = "fault-injection")]
    struct RecordEntry {
        name: &'static str,
        /// One call of the public function.
        public: fn(),
        /// The self-test with one byte changed of the record it expects, in
        /// the ciphertext, or of the content.
        changed: fn() -> Result<(), SelfTestFailure>,
    }

    #[cfg(feature = "fault-injection")]
    const CHANGED_BYTE: usize = 20;

    #[cfg(feature = "fault-injection")]
    fn changed_record<const IV: usize>(
        vector: &RecordVector<'_, IV>,
        run: RecordTest<IV>,
    ) -> Result<(), SelfTestFailure> {
        let mut record = vector.record.to_vec();
        record[CHANGED_BYTE] ^= 0x01;
        run(&RecordVector {
            record: &record,
            ..*vector
        })
    }

    #[cfg(feature = "fault-injection")]
    fn changed_content<const IV: usize>(
        vector: &RecordVector<'_, IV>,
        run: RecordTest<IV>,
    ) -> Result<(), SelfTestFailure> {
        let mut content = vector.content.to_vec();
        content[CHANGED_BYTE] ^= 0x01;
        run(&RecordVector {
            content: &content,
            ..*vector
        })
    }

    #[cfg(feature = "fault-injection")]
    const RECORD_ENTRIES: [RecordEntry; 4] = [
        RecordEntry {
            name: "AES-128-GCM TLS 1.3 record KAT (RFC 8448 §3, seal)",
            public: || {
                let mut key = Tls13RecordKey::new();
                key.set_seal_key(TLS13_RECORD.key, &TLS13_RECORD.iv)
                    .unwrap();
                key.seal(23, TLS13_RECORD.content, 0, &mut [0; 80]).unwrap();
            },
            changed: || changed_record(&TLS13_RECORD, tls13_seal_known_answer),
        },
        RecordEntry {
            name: "AES-128-GCM TLS 1.3 record KAT (RFC 8448 §3, open)",
            public: || {
                let mut key = Tls13RecordKey::new();
                key.set_open_key(TLS13_RECORD.key, &TLS13_RECORD.iv)
                    .unwrap();
                key.preset_sequence(TLS13_RECORD.sequence);
                key.open(TLS13_RECORD.record, &mut [0; 80]).unwrap();
            },
            changed: || changed_content(&TLS13_RECORD, tls13_open_known_answer),
        },
        RecordEntry {
            name: "AES-256-GCM TLS 1.2 record KAT (independent generator, seal)",
            public: || {
                let mut key = Tls12RecordKey::new();
                key.set_seal_key(TLS12_RECORD.key, &TLS12_RECORD.iv)
                    .unwrap();
                key.seal(23, TLS12_RECORD.content, &mut [0; 80]).unwrap();
            },
            changed: || changed_record(&TLS12_RECORD, tls12_seal_known_answer),
        },
        RecordEntry {
            name: "AES-256-GCM TLS 1.2 record KAT (independent generator, open)",
            public: || {
                let mut key = Tls12RecordKey::new();
                key.set_open_key(TLS12_RECORD.key, &TLS12_RECORD.iv)
                    .unwrap();
                key.preset_sequence(TLS12_RECORD.sequence);
                key.open(TLS12_RECORD.record, &mut [0; 80]).unwrap();
            },
            changed: || changed_content(&TLS12_RECORD, tls12_open_known_answer),
        },
    ];

    /// Each entry enters the core that its public function enters, once.
    #[cfg(feature = "fault-injection")]
    fn assert_cores_are_shared() {
        start_module();
        let mut cores = std::vec::Vec::new();
        for RecordEntry { name, public, .. } in RECORD_ENTRIES {
            let entry = KATS.iter().find(|e| e.name == name).unwrap();
            let _ = take_record_core_calls();
            public();
            let (calls, core) = take_record_core_calls();
            assert_eq!(calls, 1, "{name}: the public function");
            assert_eq!((entry.run)(), Ok(()), "{name}");
            assert_eq!(take_record_core_calls(), (calls, core), "{name}");
            assert!(!cores.contains(&core), "{name}: the core of another entry");
            cores.push(core);
        }
    }

    /// The self-tests of the record keys run the cores of the public
    /// functions, and one that fails takes the module to its error state.
    #[cfg(feature = "fault-injection")]
    #[test]
    fn record_key_self_tests() {
        let [a, b, c, d] = RECORD_ENTRIES.map(|entry| entry.name);
        isolated(
            "kat::tests::record_key_self_tests",
            &["cores", "unchanged", a, b, c, d],
            |setting| {
                if setting == "cores" {
                    assert_cores_are_shared();
                    return;
                }
                let mut entries = KATS.to_vec();
                let changed = RECORD_ENTRIES.iter().find(|e| e.name == setting);
                let Some(RecordEntry { name, changed, .. }) = changed else {
                    assert_eq!(setting, "unchanged");
                    initialize_with_tests(UNSIGNED_TEST_BINARY, &entries).unwrap();
                    assert_eq!(state(), State::Operational);
                    return;
                };
                let entry = entries.iter_mut().find(|e| e.name == *name).unwrap();
                entry.run = *changed;
                assert_eq!(
                    initialize_with_tests(UNSIGNED_TEST_BINARY, &entries),
                    Err(Error::SelfTestFailed { test: name })
                );
                assert_eq!(state(), State::Error);
            },
        );
    }
}
