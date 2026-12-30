//! One self-test for each implementation of the AES block function and of the
//! GHASH multiplication, an entry of [`crate::KATS`] each.
//!
//! An entry runs its implementation whatever the acceleration setting, and
//! an accelerated implementation serves only after its entry has passed.
//! Before the self-tests start and after the module has failed, an entry
//! fails, expands no key and runs nothing.
//! The other self-tests of the crate run through the dispatch sites
//! `KeySchedule::encrypt_block_with`, `KeySchedule::decrypt_block_with` and
//! `modes::gf_mul`.
//!
//! An entry of the block function runs AES-256-GCM as well, on its
//! implementation and the portable multiplication: IG 10.3.A asks for an
//! authenticated mode on each implementation of AES. An entry of the
//! multiplication runs the same vector on its implementation and the portable
//! block encryption. Both call the cores of the GCM services.

use crate::block::{KeySchedule, KeySize, decrypt_block_generic, encrypt_block_generic};
use crate::kat::{
    GCM_IV, GCM_PT, GCM256_CT, GCM256_KEY, GCM256_TAG, ONE_BLOCK_CT256, ONE_BLOCK_KEY256,
    ONE_BLOCK_PT,
};
use crate::modes::{BlockCipher, gcm_decrypt_core, gcm_encrypt_core, gf_mul_portable};
use crate::wipe::{WipedBlock, WipedBuffer};
use core::sync::atomic::{AtomicBool, Ordering};
use oxicrypt_module::{Error, SelfTestFailure, SelfTestStarted, require_self_test_started};

/// Whether the self-test of the portable block function has passed.
static BLOCK_PORTABLE: AtomicBool = AtomicBool::new(false);

/// Whether the self-test of the portable multiplication has passed.
static MULTIPLICATION_PORTABLE: AtomicBool = AtomicBool::new(false);

pub(crate) fn block_portable_tested() -> bool {
    BLOCK_PORTABLE.load(Ordering::Relaxed)
}

pub(crate) fn multiplication_portable_tested() -> bool {
    MULTIPLICATION_PORTABLE.load(Ordering::Relaxed)
}

/// The state check each entry makes first. The key schedule reads the module
/// state only once a key is expanded, and the self-test of an accelerated
/// implementation that the processor cannot run does not read it.
fn require_started() -> Result<(), SelfTestFailure> {
    require_self_test_started().map_err(|_| SelfTestFailure)
}

/// The result of the self-test of an accelerated implementation. `None` says
/// that the processor cannot run it, so nothing was computed.
fn outcome(passed: Option<bool>) -> Result<(), SelfTestFailure> {
    match passed {
        Some(false) => Err(SelfTestFailure),
        Some(true) | None => Ok(()),
    }
}

/// [`outcome`] for a portable implementation, which `tested` then reports.
fn record(passed: bool, tested: &AtomicBool) -> Result<(), SelfTestFailure> {
    if !passed {
        return Err(SelfTestFailure);
    }
    tested.store(true, Ordering::Relaxed);
    Ok(())
}

// ------------------------------------------------------------------------
// The vectors
// ------------------------------------------------------------------------

/// One block under an AES-256 key.
pub(crate) struct BlockVector {
    pub key: [u8; 32],
    pub plaintext: [u8; 16],
    pub ciphertext: [u8; 16],
    /// What the decryption of `ciphertext` must give: `plaintext`.
    pub recovered: [u8; 16],
}

/// The vector of the AES-256 one-block self-test.
pub(crate) const BLOCK_VECTOR: BlockVector = BlockVector {
    key: ONE_BLOCK_KEY256,
    plaintext: ONE_BLOCK_PT,
    ciphertext: ONE_BLOCK_CT256,
    recovered: ONE_BLOCK_PT,
};

/// An AES-256-GCM encryption without associated data.
pub(crate) struct GcmVector {
    pub key: [u8; 32],
    pub iv: [u8; 12],
    pub plaintext: [u8; 64],
    pub ciphertext: [u8; 64],
    pub tag: [u8; 16],
    /// What the decryption of `ciphertext` must give: `plaintext`.
    pub recovered: [u8; 64],
}

/// The vector of the AES-256-GCM self-test, McGrew and Viega's test case 15.
pub(crate) const GCM_VECTOR: GcmVector = GcmVector {
    key: GCM256_KEY,
    iv: GCM_IV,
    plaintext: GCM_PT,
    ciphertext: GCM256_CT,
    tag: GCM256_TAG,
    recovered: GCM_PT,
};

/// AES under the key of `schedule` on one implementation of the block
/// function, whatever the acceleration setting.
struct OnImplementation<E, D> {
    schedule: KeySchedule,
    encrypt: E,
    decrypt: D,
}

/// `E` and `D` take the round keys, the number of rounds and the block.
impl<E, D> OnImplementation<E, D>
where
    E: Fn(&[u8], usize, &mut [u8; 16]),
    D: Fn(&[u8], usize, &mut [u8; 16]),
{
    const fn new(encrypt: E, decrypt: D) -> Self {
        Self {
            schedule: KeySchedule::new(),
            encrypt,
            decrypt,
        }
    }

    /// Expands `key` with the key schedule of the crate.
    fn set(&mut self, key: &[u8; 32]) -> Result<(), Error> {
        self.schedule
            .set(key, KeySize::Aes256, require_self_test_started)
    }

    fn encrypt(&self, block: &mut [u8; 16]) -> Result<(), Error> {
        let (rk, nr) = self.schedule.round_keys()?;
        (self.encrypt)(rk, nr, block);
        Ok(())
    }

    fn decrypt(&self, block: &mut [u8; 16]) -> Result<(), Error> {
        let (rk, nr) = self.schedule.round_keys()?;
        (self.decrypt)(rk, nr, block);
        Ok(())
    }
}

impl<E, D> BlockCipher for OnImplementation<E, D>
where
    E: Fn(&[u8], usize, &mut [u8; 16]),
    D: Fn(&[u8], usize, &mut [u8; 16]),
{
    fn encrypt_block_with(
        &self,
        _started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        require_self_test_started()?;
        self.encrypt(block)
    }

    fn decrypt_block_with(
        &self,
        _started: &SelfTestStarted,
        block: &mut [u8; 16],
    ) -> Result<(), Error> {
        require_self_test_started()?;
        self.decrypt(block)
    }
}

/// Whether AES-256-GCM on `cipher` and `multiply` gives the ciphertext and
/// the tag of `vector`, and recovers its plaintext from them.
fn gcm_matches<E, D>(
    vector: &GcmVector,
    cipher: &mut OnImplementation<E, D>,
    multiply: impl Fn(&mut [u8; 16], &[u8; 16]),
) -> Result<bool, Error>
where
    E: Fn(&[u8], usize, &mut [u8; 16]),
    D: Fn(&[u8], usize, &mut [u8; 16]),
{
    let (iv, pt) = (&vector.iv, &vector.plaintext);
    cipher.set(&vector.key)?;
    let (mut ct, mut tag) = ([0; 64], [0; 16]);
    let sealed = gcm_encrypt_core(cipher, &multiply, iv, &[], pt, &mut ct, &mut tag);
    if sealed.is_err() || ct != vector.ciphertext || tag != vector.tag {
        return Ok(false);
    }
    let mut back = [0; 64];
    let opened = gcm_decrypt_core(cipher, &multiply, iv, &[], &ct, &tag, &mut back);
    Ok(opened.is_ok() && back == vector.recovered)
}

// ------------------------------------------------------------------------
// The AES block function
// ------------------------------------------------------------------------

/// Whether `encrypt` and `decrypt` give the two results of `block`, and
/// AES-256-GCM on `encrypt` and the portable multiplication those of `gcm`.
fn block_matches(
    block: &BlockVector,
    gcm: &GcmVector,
    encrypt: impl Fn(&[u8], usize, &mut [u8; 16]),
    decrypt: impl Fn(&[u8], usize, &mut [u8; 16]),
) -> bool {
    let mut cipher = OnImplementation::new(encrypt, decrypt);
    let mut run = || -> Result<bool, Error> {
        cipher.set(&block.key)?;
        let mut bytes = block.plaintext;
        cipher.encrypt(&mut bytes)?;
        if bytes != block.ciphertext {
            return Ok(false);
        }
        cipher.decrypt(&mut bytes)?;
        Ok(bytes == block.recovered && gcm_matches(gcm, &mut cipher, gf_mul_portable)?)
    };
    run() == Ok(true)
}

/// The block function on the AES instructions of x86-64, over the vectors.
pub(crate) fn block_aes_ni(block: &BlockVector, gcm: &GcmVector) -> Result<(), SelfTestFailure> {
    outcome(oxicrypt_aes_accel::aes_ni::self_test(|encrypt, decrypt| {
        block_matches(
            block,
            gcm,
            |rk, nr, bytes| {
                #[cfg(any(test, feature = "fault-injection"))]
                crate::seam::count_run(crate::seam::Run::AcceleratedEncryption);
                encrypt(rk, nr, bytes);
            },
            |rk, nr, bytes| {
                #[cfg(any(test, feature = "fault-injection"))]
                crate::seam::count_run(crate::seam::Run::AcceleratedDecryption);
                decrypt(rk, nr, bytes);
            },
        )
    }))
}

fn encrypt_portable(rk: &[u8], nr: usize, bytes: &mut [u8; 16]) {
    encrypt_block_generic(bytes, rk, nr);
}

fn decrypt_portable(rk: &[u8], nr: usize, bytes: &mut [u8; 16]) {
    decrypt_block_generic(bytes, rk, nr);
}

/// The portable block function, over the vectors.
pub(crate) fn block_portable(block: &BlockVector, gcm: &GcmVector) -> Result<(), SelfTestFailure> {
    record(
        block_matches(block, gcm, encrypt_portable, decrypt_portable),
        &BLOCK_PORTABLE,
    )
}

pub(crate) fn self_test_block_aes_ni() -> Result<(), SelfTestFailure> {
    require_started()?;
    block_aes_ni(&BLOCK_VECTOR, &GCM_VECTOR)
}

pub(crate) fn self_test_block_portable() -> Result<(), SelfTestFailure> {
    require_started()?;
    block_portable(&BLOCK_VECTOR, &GCM_VECTOR)
}

// ------------------------------------------------------------------------
// The GHASH multiplication
// ------------------------------------------------------------------------

/// Whether AES-256-GCM on the portable block encryption and `multiply` gives
/// the results of `gcm`.
fn multiplication_matches(gcm: &GcmVector, multiply: impl Fn(&mut [u8; 16], &[u8; 16])) -> bool {
    let mut cipher = OnImplementation::new(encrypt_portable, decrypt_portable);
    gcm_matches(gcm, &mut cipher, multiply) == Ok(true)
}

/// The multiplication on the carry-less multiplication of x86-64, over the
/// vector.
pub(crate) fn multiplication_pclmul(gcm: &GcmVector) -> Result<(), SelfTestFailure> {
    outcome(oxicrypt_aes_accel::pclmul::self_test(|multiply| {
        multiplication_matches(gcm, |x, h| {
            #[cfg(any(test, feature = "fault-injection"))]
            crate::seam::count_run(crate::seam::Run::AcceleratedMultiplication);
            let mut out = WipedBlock::new(WipedBuffer::GcmGhashOperand);
            multiply(x, h, &mut out.bytes);
            x.copy_from_slice(&out.bytes);
        })
    }))
}

/// The portable multiplication, over the vector.
pub(crate) fn multiplication_portable(gcm: &GcmVector) -> Result<(), SelfTestFailure> {
    record(
        multiplication_matches(gcm, gf_mul_portable),
        &MULTIPLICATION_PORTABLE,
    )
}

pub(crate) fn self_test_multiplication_pclmul() -> Result<(), SelfTestFailure> {
    require_started()?;
    multiplication_pclmul(&GCM_VECTOR)
}

pub(crate) fn self_test_multiplication_portable() -> Result<(), SelfTestFailure> {
    require_started()?;
    multiplication_portable(&GCM_VECTOR)
}

#[cfg(test)]
mod tests;
