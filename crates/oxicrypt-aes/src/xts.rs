//! XTS-AES (SP 800-38E, which approves the mode of IEEE Std 1619-2007).
//!
//! XTS encrypts storage, where the ciphertext must be as long as the
//! plaintext. A *data unit* is the piece of storage one call encrypts,
//! usually a sector. Its number is the tweak, and its length is fixed when
//! the key is set (SP 800-38E §4). A data unit is a whole number of bytes,
//! and one that does not end on a block boundary uses ciphertext stealing,
//! with the last two pieces in the order of IEEE Std 1619-2007 §5.3.2.
//!
//! The mode gives confidentiality only. Decryption cannot tell that data
//! was changed, and returns whatever the key makes of it.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::integer_division
)]

use oxicrypt_module::{
    Error, SelfTestStarted, Service, ct_eq, require_allowed, require_operational,
    require_operational_for_output, require_self_test_started_token,
};
use oxicrypt_zeroize::zeroize;

use crate::block::{BLOCK_SIZE, KeySchedule, KeySize};
use crate::modes::{BlockCipher, ModeError, refused_block, release};
use crate::wipe::{WipedBlock, WipedBuffer};
use crate::xts_alpha::mul_alpha;

/// Longest data unit, in bytes: 2^20 blocks (SP 800-38E §4).
const XTS_MAX_DATA_UNIT_LEN: usize = BLOCK_SIZE << 20;

/// An XTS-AES key (IEEE Std 1619-2007 §5.3.1) with the length of the data
/// units it protects.
///
/// The key is Key_1, which encrypts the data, followed by Key_2, which
/// encrypts the data unit number. The caller generates or establishes the
/// two independently of each other (FIPS 140-3 IG C.I); with a module DRBG,
/// that is two separate requests. The module checks only that they differ.
///
/// The same key bytes are used for storage only, in one key scope: one run
/// of consecutive data unit numbers with one data unit length (IEEE Std
/// 1619-2007 §6), counted over every key object, process and restart. The
/// module sees one key object, so this is the caller's duty.
///
/// Moving a key after [`XtsKey::set_key`] may leave a copy of its schedules
/// at the old address, which nothing zeroizes. Set the key where it will
/// stay.
///
/// A key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::XtsKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::XtsKey::new();
/// let k2 = &k;
/// ```
pub struct XtsKey {
    /// The schedule of Key_1.
    pub(crate) data: KeySchedule,
    /// The schedule of Key_2.
    pub(crate) tweak: KeySchedule,
    pub(crate) data_unit_len: usize,
}

impl XtsKey {
    /// An empty key: it holds no key bytes, and [`xts_encrypt`] and
    /// [`xts_decrypt`] refuse it with [`Error::InvalidInput`] until
    /// [`XtsKey::set_key`] succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            data: KeySchedule::new(),
            tweak: KeySchedule::new(),
            data_unit_len: 0,
        }
    }

    /// Sets a key of 32 bytes (XTS-AES-128) or 64 bytes (XTS-AES-256),
    /// Key_1 followed by Key_2, for data units of `data_unit_len` bytes,
    /// from 16 to 2^24, expanding the two schedules where this value lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set, with its data unit length as it was. After them the old
    /// schedules are zeroized before the new ones are expanded.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 32 or 64
    /// bytes, [`Error::AlgorithmRestricted`] when the active profile does
    /// not permit XTS-AES at that key size, and [`Error::InvalidInput`]
    /// when `data_unit_len` is outside 16 to 2^24 or Key_1 equals Key_2
    /// (FIPS 140-3 IG C.I). The module state is read again after each
    /// expansion: if the module has failed, the key is left empty and
    /// [`Error::NotOperational`] is returned.
    pub fn set_key(&mut self, key: &[u8], data_unit_len: usize) -> Result<(), Error> {
        require_operational()?;
        let size = match key.len() {
            32 => KeySize::Aes128,
            64 => KeySize::Aes256,
            _ => return Err(Error::InvalidInput),
        };
        require_allowed(service(size)?)?;
        check_data_unit_len(data_unit_len)?;
        let (key_1, key_2) = key.split_at(key.len() / 2);
        check_halves_differ(key_1, key_2)?;

        self.clear();
        let set = self
            .data
            .expand(key_1, size, require_operational_for_output)
            .and_then(|()| {
                self.tweak
                    .expand(key_2, size, require_operational_for_output)
            });
        if let Err(e) = set {
            self.clear();
            return Err(e);
        }
        self.data_unit_len = data_unit_len;
        Ok(())
    }

    /// The data unit length in bytes, fixed when the key is set: the length
    /// of every input [`xts_encrypt`] and [`xts_decrypt`] accept. 0 when no
    /// key is set.
    pub const fn data_unit_len(&self) -> usize {
        self.data_unit_len
    }

    /// Zeroizes both schedules and leaves the key empty.
    fn clear(&mut self) {
        self.data_unit_len = 0;
        self.data.clear();
        self.tweak.clear();
    }

    /// The service of this key, or [`Error::InvalidInput`] when no key is
    /// set.
    fn service(&self) -> Result<Service, Error> {
        service(self.data.size()?)
    }
}

impl Default for XtsKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The service of XTS-AES whose two keys are of `size`. IEEE Std 1619-2007
/// §6 defines XTS-AES-128 and XTS-AES-256 only.
const fn service(size: KeySize) -> Result<Service, Error> {
    match size {
        KeySize::Aes128 => Ok(Service::Aes128Xts),
        KeySize::Aes256 => Ok(Service::Aes256Xts),
        KeySize::Aes192 => Err(Error::InvalidInput),
    }
}

/// The data unit length a key may have: at least 128 bits (IEEE Std
/// 1619-2007 §5.1) and at most 2^20 blocks (SP 800-38E §4).
///
/// # Errors
///
/// [`Error::InvalidInput`] for any other length.
fn check_data_unit_len(data_unit_len: usize) -> Result<(), Error> {
    if !(BLOCK_SIZE..=XTS_MAX_DATA_UNIT_LEN).contains(&data_unit_len) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// The check that Key_1 ≠ Key_2 (FIPS 140-3 IG C.I, Resolution), on two
/// halves of one length.
///
/// # Errors
///
/// [`Error::InvalidInput`] when the halves are equal.
fn check_halves_differ(key_1: &[u8], key_2: &[u8]) -> Result<(), Error> {
    if ct_eq(key_1, key_2) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// The XTS data unit length check, for a data unit of `text_len` bytes under
/// a key set for `data_unit_len`, as [`XtsKey::data_unit_len`] gives it. Not
/// a service of the module: it reads two lengths and no key, for the XTS
/// functions and the C interface.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`] when the two differ.
#[doc(hidden)]
pub fn check_xts_len(data_unit_len: usize, text_len: usize) -> Result<(), ModeError> {
    if text_len != data_unit_len {
        return Err(ModeError::LengthMismatch);
    }
    Ok(())
}

/// The cipher direction of an XTS operation.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Direction {
    Encrypt,
    Decrypt,
}

/// XTS-AES encryption of one data unit (IEEE Std 1619-2007 §5.3.2), which
/// gives confidentiality only.
///
/// `data_unit` is the number of the data unit. `plaintext` and
/// `ciphertext_out` are both exactly as long as the key's data unit. The
/// numbers of a key's data units are consecutive, from any first number,
/// and are not to wrap, which is the caller's duty.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; and [`ModeError::LengthMismatch`] when `plaintext` is not as
/// long as the key's data unit or `ciphertext_out` not as long as
/// `plaintext`. These errors leave `ciphertext_out` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `ciphertext_out` is then zeroized, or left as it was when
/// no block had been written.
pub fn xts_encrypt(
    key: &XtsKey,
    data_unit: u128,
    plaintext: &[u8],
    ciphertext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.service()?)?;
    xts(
        Direction::Encrypt,
        key,
        data_unit,
        plaintext,
        ciphertext_out,
    )
}

/// XTS-AES decryption of one data unit (IEEE Std 1619-2007 §5.4.2), under
/// the rules of [`xts_encrypt`].
///
/// XTS does not detect changed data: the decryption of a ciphertext that
/// was altered, or given with another number or key, succeeds and returns
/// other plaintext.
///
/// # Errors
///
/// In this order: [`ModeError::Module`] carrying [`Error::NotOperational`]
/// unless the module is `Operational`, or [`Error::InvalidInput`] when no
/// key is set; and [`ModeError::LengthMismatch`] when `ciphertext` is not as
/// long as the key's data unit or `plaintext_out` not as long as
/// `ciphertext`. These errors leave `plaintext_out` as it was.
/// A module that enters its error state during the call ends it with
/// [`Error::NotOperational`], at the next block or at the state check after
/// the last one. `plaintext_out` is then zeroized, or left as it was when no
/// block had been written.
pub fn xts_decrypt(
    key: &XtsKey,
    data_unit: u128,
    ciphertext: &[u8],
    plaintext_out: &mut [u8],
) -> Result<(), ModeError> {
    require_operational()?;
    require_allowed(key.service()?)?;
    xts(
        Direction::Decrypt,
        key,
        data_unit,
        ciphertext,
        plaintext_out,
    )
}

/// The body of [`xts_encrypt`] and [`xts_decrypt`] after their service
/// gates.
fn xts(
    direction: Direction,
    key: &XtsKey,
    data_unit: u128,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    check_xts_len(key.data_unit_len, input.len())?;
    // IEEE Std 1619-2007 §5.1: the number becomes a little-endian byte
    // array.
    let tweak = data_unit.to_le_bytes();
    let result = xts_core(direction, &key.data, &key.tweak, &tweak, input, output);
    release(result, || zeroize(output))
}

/// One data unit without the service gates, for the power-up self-tests:
/// `input`, of 16 bytes or more, under the tweak value `tweak` as the block
/// Key_2 encrypts.
///
/// The two procedures of IEEE Std 1619-2007 §5.3.2 and §5.4.2 differ in the
/// cipher direction and in which of the last two tweaks comes first.
pub(crate) fn xts_core<B: BlockCipher>(
    direction: Direction,
    data_cipher: &B,
    tweak_cipher: &B,
    tweak: &[u8; 16],
    input: &[u8],
    output: &mut [u8],
) -> Result<(), ModeError> {
    let started = &require_self_test_started_token()?;
    if input.len() != output.len() {
        return Err(ModeError::LengthMismatch);
    }
    let tail = input.len() % BLOCK_SIZE;
    // The end of the blocks that ciphertext stealing leaves alone: all of
    // them, or all but the last whole one when a partial block follows it.
    let plain_end = input.len() - tail - if tail == 0 { 0 } else { BLOCK_SIZE };

    let mut t = WipedBlock::new(WipedBuffer::XtsTweak);
    let mut blk = WipedBlock::new(WipedBuffer::XtsBlock);
    t.bytes = *tweak;
    tweak_cipher.encrypt_block_with(started, &mut t.bytes)?;

    let mut i = 0;
    while i < plain_end {
        blk.bytes.copy_from_slice(&input[i..i + BLOCK_SIZE]);
        xts_block(direction, data_cipher, started, &t.bytes, &mut blk.bytes)
            .map_err(|e| refused_block(e, i, output))?;
        output[i..i + BLOCK_SIZE].copy_from_slice(&blk.bytes);
        mul_alpha(&mut t.bytes);
        i += BLOCK_SIZE;
    }
    if tail == 0 {
        return Ok(());
    }

    // Step 4 of §5.3.2 and of §5.4.2. `t` is the tweak of block m − 1 and
    // `next` that of block m.
    let mut next = WipedBlock::new(WipedBuffer::XtsTweak);
    next.bytes = t.bytes;
    mul_alpha(&mut next.bytes);
    let (first, second) = match direction {
        Direction::Encrypt => (&t.bytes, &next.bytes),
        Direction::Decrypt => (&next.bytes, &t.bytes),
    };
    let last = i + BLOCK_SIZE;
    // The last whole block, whose first bytes become the partial block of
    // the output and whose others are stolen to fill the partial block of
    // the input.
    let mut stolen = WipedBlock::new(WipedBuffer::XtsStolen);
    stolen.bytes.copy_from_slice(&input[i..last]);
    xts_block(direction, data_cipher, started, first, &mut stolen.bytes)
        .map_err(|e| refused_block(e, i, output))?;
    blk.bytes[..tail].copy_from_slice(&input[last..]);
    blk.bytes[tail..].copy_from_slice(&stolen.bytes[tail..]);
    xts_block(direction, data_cipher, started, second, &mut blk.bytes)
        .map_err(|e| refused_block(e, i, output))?;
    output[i..last].copy_from_slice(&blk.bytes);
    output[last..].copy_from_slice(&stolen.bytes[..tail]);
    Ok(())
}

/// Steps 2 to 4 of XTS-AES-blockEnc or XTS-AES-blockDec (IEEE Std 1619-2007
/// §5.3.1 and §5.4.1) on `block` in place, under the tweak block `t` that
/// step 1 gives.
fn xts_block<B: BlockCipher>(
    direction: Direction,
    cipher: &B,
    started: &SelfTestStarted,
    t: &[u8; 16],
    block: &mut [u8; 16],
) -> Result<(), Error> {
    xor(block, t);
    match direction {
        Direction::Encrypt => cipher.encrypt_block_with(started, block),
        Direction::Decrypt => cipher.decrypt_block_with(started, block),
    }?;
    xor(block, t);
    Ok(())
}

fn xor(block: &mut [u8; 16], t: &[u8; 16]) {
    for (b, t) in block.iter_mut().zip(t) {
        *b ^= t;
    }
}

/// Kani proofs of the XTS length limits and of the multiplication by α, run
/// by `cargo kani -p oxicrypt-aes`.
#[cfg(kani)]
mod proofs {
    use super::{check_data_unit_len, check_xts_len, mul_alpha};
    use crate::modes::ModeError;
    use crate::modes::proofs::same;
    use oxicrypt_module::Error;

    /// A key's data unit has at least 128 bits (IEEE Std 1619-2007 §5.1) and
    /// at most 2^20 blocks of 128 bits (SP 800-38E §4), and a data unit has
    /// the length of its key's, so every length a key accepts is one the
    /// standard allows.
    ///
    /// Bound: none. The two lengths are any `usize` of the 64-bit target the
    /// proof runs on.
    #[kani::proof]
    fn xts_length_limits() {
        let (data_unit_len, text_len): (usize, usize) = kani::any();
        let bits = data_unit_len as u128 * 8;
        let allowed = 128 <= bits && bits <= 128 << 20;
        match check_data_unit_len(data_unit_len) {
            Ok(()) => assert!(allowed),
            Err(e) => assert!(!allowed && matches!(e, Error::InvalidInput)),
        }
        let expected = if text_len == data_unit_len {
            Ok(())
        } else {
            Err(ModeError::LengthMismatch)
        };
        assert!(same(&check_xts_len(data_unit_len, text_len), &expected));
    }

    /// The multiplication is the pair of formulas of IEEE Std 1619-2007
    /// §5.2, for one step from `a`:
    /// b[0] = 2 (a[0] mod 128) xor 135 floor(a[15] / 128) and
    /// b[k] = 2 (a[k] mod 128) xor floor(a[k − 1] / 128), k = 1 to 15.
    ///
    /// Bound: none. The block is any of the 2^128. The loops run once for
    /// each of its 16 bytes.
    #[kani::proof]
    #[kani::unwind(17)]
    fn mul_alpha_is_its_definition() {
        let a: [u8; 16] = kani::any();
        let mut b = a;
        mul_alpha(&mut b);
        assert!(b[0] == (2 * (a[0] % 128)) ^ (135 * (a[15] / 128)));
        for k in 1..16 {
            assert!(b[k] == (2 * (a[k] % 128)) ^ (a[k - 1] / 128));
        }
    }
}

/// The cases of the NIST ACVP sample under `vendor/nist`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(crate) mod vectors {
    use super::Direction;
    use std::string::String;
    use std::vec::Vec;
    use std::{env, format, fs};

    /// The vendored file at `path` under `vendor/nist`.
    pub(crate) fn vendored(path: &str) -> String {
        let path = format!("{}/../../vendor/nist/{path}", env!("CARGO_MANIFEST_DIR"));
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    pub(crate) fn unhex(digits: &str) -> Vec<u8> {
        assert!(digits.len().is_multiple_of(2), "{digits}");
        (0..digits.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap())
            .collect()
    }

    pub(crate) struct Case {
        pub(crate) id: u32,
        pub(crate) direction: Direction,
        pub(crate) key: Vec<u8>,
        pub(crate) tweak: [u8; 16],
        pub(crate) pt: Vec<u8>,
        pub(crate) ct: Vec<u8>,
    }

    /// The cases of the slice of `ACVP-AES-XTS` revision 2.0, which holds
    /// one `"field": value` on a line, the fields of a group before its
    /// cases and `sequenceNumber` at the end of a case.
    pub(crate) fn acvp_cases() -> Vec<Case> {
        let text = vendored("acvp-server/gen-val/json-files/ACVP-AES-XTS-2.0/kat-slice.json");
        let mut cases = Vec::new();
        let mut direction = Direction::Encrypt;
        let mut number_mode = false;
        let (mut id, mut key) = (0, Vec::new());
        let (mut tweak, mut pt, mut ct) = ([0u8; 16], Vec::new(), Vec::new());
        for line in text.lines() {
            let Some((name, value)) = line.trim().split_once(": ") else {
                continue;
            };
            let value = value.trim_end_matches(',').trim_matches('"');
            match name.trim_matches('"') {
                "direction" if value == "encrypt" => direction = Direction::Encrypt,
                "direction" if value == "decrypt" => direction = Direction::Decrypt,
                "tweakMode" => number_mode = value == "number",
                "tcId" => id = value.parse().unwrap(),
                "key" => key = unhex(value),
                "pt" => pt = unhex(value),
                "ct" => ct = unhex(value),
                "tweakValue" => tweak = unhex(value).try_into().unwrap(),
                "sequenceNumber" => {
                    let number: u128 = value.parse().unwrap();
                    if number_mode {
                        assert_eq!(tweak, number.to_le_bytes(), "tcId {id}");
                    }
                    cases.push(Case {
                        id,
                        direction,
                        key: core::mem::take(&mut key),
                        tweak,
                        pt: core::mem::take(&mut pt),
                        ct: core::mem::take(&mut ct),
                    });
                }
                _ => {}
            }
        }
        cases
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::vectors::{Case, acvp_cases, unhex, vendored};
    use super::{Direction, XTS_MAX_DATA_UNIT_LEN, XtsKey, xts_core, xts_decrypt, xts_encrypt};
    use crate::block::EcbKey;
    use crate::modes::ModeError;
    use crate::seam::{FailurePoint, fail_at};
    use crate::test_support::{FAILED, UNSIGNED_TEST_BINARY, isolated, start_module};
    use oxicrypt_module::{
        AlgorithmProfile, Error, Service, State, initialize_with_profile, state,
    };
    use std::string::String;
    use std::vec::Vec;

    /// Marks an output buffer that nothing wrote to.
    const SENTINEL: u8 = 0xa5;

    /// Key_1 of bytes `0x71` and Key_2 of bytes `0x2c`, `len` bytes
    /// together. An odd `len` gives Key_2 the byte more.
    fn key_bytes(len: usize) -> Vec<u8> {
        let half = len / 2;
        [std::vec![0x71; half], std::vec![0x2c; len - half]].concat()
    }

    fn set(k: &mut XtsKey, key: &[u8], data_unit_len: usize) {
        k.set_key(key, data_unit_len).unwrap();
    }

    fn encrypt(k: &XtsKey, data_unit: u128, pt: &[u8]) -> Vec<u8> {
        let mut ct = std::vec![SENTINEL; pt.len()];
        xts_encrypt(k, data_unit, pt, &mut ct).unwrap();
        ct
    }

    fn decrypt(k: &XtsKey, data_unit: u128, ct: &[u8]) -> Vec<u8> {
        let mut pt = std::vec![SENTINEL; ct.len()];
        xts_decrypt(k, data_unit, ct, &mut pt).unwrap();
        pt
    }

    /// Every case of NIST's `XTSTestVectors.zip` whose data unit is a whole
    /// number of bytes, each encrypted and decrypted, whichever of the two
    /// the file lists it under. The others are 130, 140 and 250 bits long.
    #[test]
    fn xts_cavp() {
        start_module();
        let (mut run, mut skipped) = (0, 0);
        for folder in ["data unit seq no", "128 hex str"] {
            for size in [128, 256] {
                let path = std::format!(
                    "cavp-xts/format tweak value input - {folder}/XTSGenAES{size}.rsp"
                );
                let text = vendored(&path);
                let mut cases = 0;
                for case in text.split("COUNT = ").skip(1) {
                    let field = |name: &str| -> Option<&str> {
                        case.lines()
                            .find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(" = "))
                    };
                    cases += 1;
                    let bits: usize = field("DataUnitLen").unwrap().parse().unwrap();
                    if !bits.is_multiple_of(8) {
                        assert!(matches!(bits, 130 | 140 | 250), "{path}: {bits} bits");
                        skipped += 1;
                        continue;
                    }
                    let number = match (field("DataUnitSeqNumber"), field("i")) {
                        (Some(number), None) => number.parse().unwrap(),
                        (None, Some(bytes)) => {
                            u128::from_le_bytes(unhex(bytes).try_into().unwrap())
                        }
                        both => panic!("{path}: {both:?}"),
                    };
                    let key = unhex(field("Key").unwrap());
                    let (pt, ct) = (unhex(field("PT").unwrap()), unhex(field("CT").unwrap()));
                    assert_eq!((key.len(), pt.len() * 8), (size / 4, bits), "{path}");
                    let mut k = XtsKey::new();
                    set(&mut k, &key, pt.len());
                    let count: String = case.lines().take(1).collect();
                    assert_eq!(encrypt(&k, number, &pt), ct, "{path}, encrypt {count}");
                    assert_eq!(decrypt(&k, number, &ct), pt, "{path}, decrypt {count}");
                    run += 1;
                }
                assert_eq!(cases, 1000, "{path}");
            }
        }
        assert_eq!((run, skipped), (2800, 1200));
    }

    /// Every case of the vendored ACVP sample in its own direction, through
    /// the public functions. Among them are the XTS-AES-256 cases with a
    /// partial last block that the CAVP files lack, and cases of 512 bytes
    /// and more for each key size and direction.
    #[test]
    fn xts_acvp_stealing() {
        start_module();
        let cases = acvp_cases();
        assert_eq!(cases.len(), 72);
        for c in &cases {
            let mut k = XtsKey::new();
            set(&mut k, &c.key, c.pt.len());
            let number = u128::from_le_bytes(c.tweak);
            match c.direction {
                Direction::Encrypt => {
                    assert_eq!(encrypt(&k, number, &c.pt), c.ct, "tcId {}", c.id);
                }
                Direction::Decrypt => {
                    assert_eq!(decrypt(&k, number, &c.ct), c.pt, "tcId {}", c.id);
                }
            }
        }
        let count = |key_len: usize, encrypts: bool, of: fn(&Case) -> bool| {
            let matching = |c: &&Case| {
                c.key.len() == key_len
                    && matches!(c.direction, Direction::Encrypt) == encrypts
                    && of(c)
            };
            cases.iter().filter(matching).count()
        };
        let partial = |c: &Case| !c.pt.len().is_multiple_of(16);
        assert_eq!(
            (count(64, true, partial), count(64, false, partial)),
            (9, 12)
        );
        let long = |c: &Case| c.pt.len() >= 512;
        assert_eq!((count(32, true, long), count(32, false, long)), (8, 12));
        assert_eq!((count(64, true, long), count(64, false, long)), (9, 4));
    }

    /// A data unit of 2^24 bytes against C_j = E(K1, P_j xor T_j) xor T_j
    /// block by block over the bare cipher, with T_0 = E(K2, i) and T_j
    /// from T_(j-1) by multiplying a 128-bit integer by x modulo
    /// x^128 + x^7 + x^2 + x + 1.
    #[test]
    fn xts_longest_data_unit() {
        start_module();
        let key = key_bytes(64);
        let number = 0x0123_4567_89ab_cdef_u128;
        let pt: Vec<u8> = (0..XTS_MAX_DATA_UNIT_LEN)
            .map(|i| (i ^ (i >> 8) ^ (i >> 16)).to_le_bytes()[0])
            .collect();
        assert_eq!(pt.len(), 1 << 24);

        let (mut data, mut tweak) = (EcbKey::new(), EcbKey::new());
        data.set_key(&key[..32]).unwrap();
        tweak.set_key(&key[32..]).unwrap();
        let mut t = number.to_le_bytes();
        tweak.encrypt_block(&mut t).unwrap();
        let mut t = u128::from_le_bytes(t);
        let mut expected = Vec::with_capacity(pt.len());
        for p in pt.as_chunks::<16>().0 {
            let mut block = (u128::from_le_bytes(*p) ^ t).to_le_bytes();
            data.encrypt_block(&mut block).unwrap();
            expected.extend_from_slice(&(u128::from_le_bytes(block) ^ t).to_le_bytes());
            t = (t << 1) ^ if t >> 127 == 1 { 0x87 } else { 0 };
        }

        let mut k = XtsKey::new();
        set(&mut k, &key, 1 << 24);
        let ct = encrypt(&k, number, &pt);
        assert!(ct == expected, "the encryption differs from the definition");
        assert!(decrypt(&k, number, &ct) == pt, "the decryption differs");
    }

    /// Key lengths other than 32 and 64, data unit lengths outside 16 to
    /// 2^24 and equal halves are refused, and the key already set still
    /// works. Halves that differ in one bit, the first or the last, are
    /// accepted.
    #[test]
    fn xts_set_key_refusals() {
        start_module();
        let pt = [0x99u8; 45];
        let mut k = XtsKey::new();
        set(&mut k, &key_bytes(64), 45);
        let ct = encrypt(&k, 3, &pt);
        let mut refused = |key: &[u8], data_unit_len: usize| {
            let what = std::format!("{} bytes, data unit {data_unit_len}", key.len());
            assert_eq!(
                k.set_key(key, data_unit_len),
                Err(Error::InvalidInput),
                "{what}"
            );
            assert_eq!(k.data_unit_len(), 45, "{what}");
            assert_eq!(encrypt(&k, 3, &pt), ct, "{what}");
            let mut empty = XtsKey::new();
            assert!(empty.set_key(key, data_unit_len).is_err(), "{what}");
            assert_eq!(empty.data_unit_len(), 0, "{what}");
        };
        for len in [0, 16, 24, 30, 31, 33, 34, 48, 62, 63, 65, 66, 128] {
            refused(&key_bytes(len), 45);
        }
        for len in [32, 64] {
            for data_unit_len in [0, 1, 15, (1 << 24) + 1, usize::MAX] {
                refused(&key_bytes(len), data_unit_len);
            }
            refused(&std::vec![0x5a; len], 45);
        }
        for len in [32, 64] {
            for (byte, bit) in [(0, 0x80), (len / 2 - 1, 0x01)] {
                for half in [0, len / 2] {
                    let mut key = std::vec![0x5a; len];
                    key[half + byte] ^= bit;
                    assert_eq!(XtsKey::new().set_key(&key, 45), Ok(()), "{len}, {byte}");
                }
            }
        }
    }

    /// A key of two equal halves is refused, and the same key with any one
    /// bit of either half flipped is accepted, at both key sizes. A failure
    /// lists each case as the key length, the byte and the bit.
    #[test]
    fn xts_set_key_compares_every_bit_of_the_halves() {
        start_module();
        let mut cases = 0;
        let mut refused = Vec::new();
        for len in [32, 64] {
            let half: Vec<u8> = (0u8..).take(len / 2).collect();
            let equal = [half.clone(), half].concat();
            assert_eq!(
                XtsKey::new().set_key(&equal, 45),
                Err(Error::InvalidInput),
                "{len} bytes with equal halves"
            );
            for byte in 0..len {
                for bit in 0..8 {
                    let mut key = equal.clone();
                    key[byte] ^= 1 << bit;
                    if XtsKey::new().set_key(&key, 45) != Ok(()) {
                        refused.push((len, byte, bit));
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!(refused, [], "(key length, byte, bit) refused");
        assert_eq!(cases, 768);
    }

    /// A key takes data units of its own length alone, 16 and 17 bytes
    /// among them, with an output of that length.
    #[test]
    fn xts_data_unit_length() {
        start_module();
        let refused = Err(ModeError::LengthMismatch);
        for (own, others) in [
            (512usize, &[0usize, 1, 16, 511, 513, 528, 1024][..]),
            (16, &[0, 15, 17, 32][..]),
            (17, &[0, 16, 18, 33][..]),
        ] {
            let mut k = XtsKey::new();
            set(&mut k, &key_bytes(32), own);
            let pt = std::vec![0x99; own];
            let ct = encrypt(&k, 1, &pt);
            assert_eq!(decrypt(&k, 1, &ct), pt, "{own}");
            for &len in others {
                let (input, mut out) = (std::vec![0x99; len], std::vec![SENTINEL; len]);
                assert_eq!(
                    xts_encrypt(&k, 1, &input, &mut out),
                    refused,
                    "{own}, {len}"
                );
                assert_eq!(
                    xts_decrypt(&k, 1, &input, &mut out),
                    refused,
                    "{own}, {len}"
                );
                assert!(out.iter().all(|&b| b == SENTINEL), "{own}, {len}");
                // The right input with an output of the wrong length.
                assert_eq!(xts_encrypt(&k, 1, &pt, &mut out), refused, "{own}, {len}");
                assert_eq!(xts_decrypt(&k, 1, &ct, &mut out), refused, "{own}, {len}");
                assert!(out.iter().all(|&b| b == SENTINEL), "{own}, {len}");
            }
        }
    }

    /// A wrong length is refused before any cipher call: with the module
    /// set to fail at the next block call, the refusals leave it
    /// operational and a data unit of the right length, here the longest,
    /// does not.
    #[test]
    fn xts_data_unit_length_before_cipher() {
        isolated(
            "xts::tests::xts_data_unit_length_before_cipher",
            &["no block call"],
            |_| {
                start_module();
                let (mut half_k, mut longest) = (XtsKey::new(), XtsKey::new());
                set(&mut half_k, &key_bytes(64), 512);
                set(&mut longest, &key_bytes(64), 1 << 24);
                let pt = std::vec![0x99; 1 << 24];
                let mut out = std::vec![SENTINEL; 1 << 24];
                assert_eq!(xts_encrypt(&longest, 1, &pt, &mut out), Ok(()));
                fail_at(FailurePoint::BlockCall, 0);
                for (k, len) in [
                    (&half_k, 511),
                    (&half_k, 513),
                    (&half_k, 528),
                    (&longest, (1 << 24) - 1),
                ] {
                    for f in [xts_encrypt, xts_decrypt] {
                        let refusal = f(k, 1, &pt[..len], &mut out[..len]);
                        assert_eq!(refusal, Err(ModeError::LengthMismatch), "{len}");
                    }
                }
                assert_eq!(state(), State::Operational);
                assert_eq!(
                    xts_encrypt(&longest, 1, &pt, &mut out),
                    Err(ModeError::Module(FAILED))
                );
                assert_eq!(state(), State::Error);
            },
        );
    }

    /// The number of a data unit is the tweak least significant byte first,
    /// over all 128 bits.
    #[test]
    fn xts_data_unit_number() {
        start_module();
        // The outputs the C interface test `aes_xts_data_unit_number` expects
        // of the same numbers, by key size, number and direction.
        let outputs = [
            (
                32,
                1,
                "570ccfd021c72391ea364c08cf89512329492a713f185e4eaac4ae8064251d239e",
                "233d6915aa718fa470bb66d5304a5889bfc58e6cbca89fb35a3ee857223276afdc",
            ),
            (
                32,
                1 << 64,
                "a7408c09b42a91b176d799e88e1728da51678bd9668d1e65317ae5f518d83bcbff",
                "25c788e0d4550b479cf65f7e4555a67354a5ba196aae962630686095f724a92051",
            ),
            (
                32,
                0x2d3a_4754_616e_7b88_95a2_afbc_c9d6_e3f0,
                "2ad177c2c4d11209041365b115b12c2433ec99ac11f1c2f040a881df05307464db",
                "751a5f69ce3f8e8f3797a2a6678584d858f8a2fd075a1370784682227b8294f92c",
            ),
            (
                64,
                1,
                "b95340cb93c42db4ed039c440c99cdd0de0b185c19b88a3244fc5a856314d5d0a4",
                "4d3db05d31a2f259c288ab70a9d824144a7e376a4d5b34982bc0f64ddd1f952c9a",
            ),
            (
                64,
                1 << 64,
                "58231e2209879d8118f2ecaaf8097cf0148ff0c8c351098b945ec3ff416714ec21",
                "898670c9dcf9a3c237f5aa4b0a83e403a1d3ec4e27280bc212ee060a300a71db9d",
            ),
            (
                64,
                0x2d3a_4754_616e_7b88_95a2_afbc_c9d6_e3f0,
                "6f2bddea19568455be5d3cc7239c66c1379c7c3d7e76d720853857bf59f97364e7",
                "19aacd1298ee4abb0a2cab11d4cadfc581ee77729c44351a3008785e4dbf52c281",
            ),
        ];
        let (key, unit): (Vec<u8>, Vec<u8>) = ((0..64).collect(), (0x80..0xa1).collect());
        for (len, number, encrypted, decrypted) in outputs {
            let mut k = XtsKey::new();
            set(&mut k, &key[..len], unit.len());
            assert_eq!(encrypt(&k, number, &unit), unhex(encrypted), "{number:#x}");
            assert_eq!(decrypt(&k, number, &unit), unhex(decrypted), "{number:#x}");
        }

        let mut high = [0u8; 16];
        high[8] = 1;
        let mut one = [0u8; 16];
        one[0] = 1;
        let mixed: [u8; 16] = core::array::from_fn(|i| 0xf0 - i.to_le_bytes()[0]);
        let numbers: [(u128, [u8; 16]); 4] = [
            (1, one),
            (1 << 64, high),
            (u128::MAX, [0xff; 16]),
            (0xe1e2_e3e4_e5e6_e7e8_e9ea_ebec_edee_eff0, mixed),
        ];
        let input: Vec<u8> = (0..45).collect();
        for len in [32, 64] {
            let key = key_bytes(len);
            let mut k = XtsKey::new();
            set(&mut k, &key, 45);
            let (mut data, mut tweak) = (EcbKey::new(), EcbKey::new());
            data.set_key(&key[..len / 2]).unwrap();
            tweak.set_key(&key[len / 2..]).unwrap();
            for (number, bytes) in &numbers {
                let mut out = [0u8; 45];
                let mut core = |direction| {
                    xts_core(direction, &data, &tweak, bytes, &input, &mut out).unwrap();
                    out.to_vec()
                };
                assert_eq!(
                    encrypt(&k, *number, &input),
                    core(Direction::Encrypt),
                    "{number:#x}"
                );
                assert_eq!(
                    decrypt(&k, *number, &input),
                    core(Direction::Decrypt),
                    "{number:#x}"
                );
            }
        }
    }

    /// The CNSA profiles admit a 64-byte key and refuse a 32-byte one, and
    /// the unrestricted profile admits both.
    #[test]
    fn xts_profiles() {
        assert_eq!(
            (Service::Aes128Xts as u16, Service::Aes256Xts as u16),
            (77, 87)
        );
        isolated(
            "xts::tests::xts_profiles",
            &["cnsa1", "cnsa2", "unrestricted"],
            |setting| {
                let profile = match setting {
                    "cnsa1" => AlgorithmProfile::Cnsa1,
                    "cnsa2" => AlgorithmProfile::Cnsa2,
                    _ => AlgorithmProfile::Unrestricted,
                };
                initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
                let pt = [0x99u8; 45];
                let mut k = XtsKey::new();
                set(&mut k, &key_bytes(64), 45);
                assert_eq!(decrypt(&k, 1, &encrypt(&k, 1, &pt)), pt, "{setting}");
                let mut k = XtsKey::new();
                let result = k.set_key(&key_bytes(32), 45);
                if setting == "unrestricted" {
                    assert_eq!(result, Ok(()));
                    assert_eq!(decrypt(&k, 1, &encrypt(&k, 1, &pt)), pt);
                } else {
                    let service = Service::Aes128Xts;
                    assert_eq!(
                        result,
                        Err(Error::AlgorithmRestricted { service }),
                        "{setting}"
                    );
                }
            },
        );
    }
}
