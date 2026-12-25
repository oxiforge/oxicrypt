//! TLS 1.2 record protection with AES-GCM (RFC 5246 §6.2.3.3, RFC 5288 §3).
//!
//! [`Tls12RecordKey`] seals or opens whole records. The module builds the IV
//! of each record it seals from the key's salt and a sequence number that it
//! holds and advances itself (FIPS 140-3 IG C.H Scenario 1), so no caller
//! supplies an IV. Each operation has an ungated crate-private core, which
//! builds the IV and the additional data around the GCM core of
//! [`crate::modes`].

#![allow(
    clippy::trivially_copy_pass_by_ref,
    reason = "a copy of the salt, a CSP, would have to be zeroized"
)]

use oxicrypt_module::{Error, Service, require_operational};
use oxicrypt_zeroize::zeroize;

use crate::modes::{BlockCipher, ModeError, gcm_decrypt_core, gcm_encrypt_core, gf_mul, release};
use crate::observe;
use crate::record_key::{Direction, HEADER_LEN, MAX_CONTENT_LEN, RecordKey, TAG_LEN, body_len};
use crate::wipe::{Wiped, WipedBuffer};

/// The TLS 1.2 services of AES-128 and AES-256.
const SERVICES: [Service; 2] = [Service::Aes128GcmTls12, Service::Aes256GcmTls12];

/// The bytes of the IV that a record carries (`nonce_explicit`, RFC 5288
/// §3).
const EXPLICIT_LEN: usize = 8;

/// The bytes that follow a header beside the ciphertext.
const BODY_OVERHEAD: usize = EXPLICIT_LEN + TAG_LEN;

/// The least and the greatest length of what follows a header: 24 and
/// 2^14 + 24 bytes.
const BODY_LENS: [usize; 2] = [BODY_OVERHEAD, MAX_CONTENT_LEN + BODY_OVERHEAD];

/// An AES-GCM key for the records of one direction of a TLS 1.2 connection
/// (RFC 5288 §3).
///
/// The key holds the write key, its 4-byte salt and a sequence number, which
/// starts at 0 and which no function sets. A seal uses the salt and the
/// sequence number as the IV, and writes the number into the record as its 8
/// explicit bytes (RFC 9325 §7.2.1).
///
/// # When a key ends
///
/// A seal key seals 23,726,566 records, the whole number below 2^24.5
/// (RFC 9325 §4.4), and an open key opens 2^64 − 1. A key at its limit
/// returns [`Error::KeyExhausted`] for every later call, and so does a
/// closed key. These close a key:
///
/// - a seal that fails after it has taken its sequence number;
/// - an open whose tag does not verify. No setter makes a key that tolerates
///   one: TLS 1.2 has no case in which a receiver continues after a record
///   fails.
///
/// [`Self::records_left`] is 0 for a key that has ended.
///
/// # What the calling TLS implementation does
///
/// The module does what this page states and no more. The caller:
///
/// - gives every setter key material that was newly established and that no
///   setter of a seal key has had before. The same key bytes are never set
///   to seal a second time, in this record key or in another, because the
///   sequence number would start again at 0 and repeat every IV. They are
///   never set in a seal key and in a [`GcmKey`](crate::GcmKey) either. The
///   module cannot see this and does not check it;
/// - uses a key for one direction of one connection;
/// - never saves, restores or carries a record key to another process. After
///   the end of the process it runs a new handshake. A key used in a process
///   other than the one that set it, such as a forked child, is refused. The
///   check compares process ids: the system may give the id of a process
///   that has ended to a descendant of it, and two living processes in
///   different process-id namespaces can have one id;
/// - ends the connection when a seal or an open fails, and sends the alert
///   on that first failure, `bad_record_mac` for [`ModeError::TagMismatch`];
/// - runs a new handshake when a key returns [`Error::KeyExhausted`] at its
///   limit, and sets the new keys in new record keys, or ends the
///   connection. TLS 1.2 has no key update;
/// - decides which content types and versions its connection state allows,
///   refuses empty handshake and alert records, parses alerts, and sends
///   every alert. A seal writes any content type it is given. An open
///   returns the type byte as it was received and does not return the
///   version bytes.
///
/// Moving a key after it is set may leave a copy of its schedule and salt at
/// the old address, which nothing zeroizes. Set the key where it will stay.
///
/// # Example
///
/// ```no_run
/// # use oxicrypt_aes::{ModeError, Tls12RecordKey};
/// # fn records(key: &[u8; 16], salt: &[u8; 4]) -> Result<(), ModeError> {
/// let mut ours = Tls12RecordKey::new();
/// ours.set_seal_key(key, salt)?;
/// let mut record = [0u8; 5 + 8 + 5 + 16];
/// let len = ours.seal(23, b"hello", &mut record)?;
///
/// // The peer's key for the same direction.
/// let mut theirs = Tls12RecordKey::new();
/// theirs.set_open_key(key, salt)?;
/// let mut content = [0u8; 5];
/// let (content_type, content_len) = theirs.open(&record[..len], &mut content)?;
/// assert_eq!((content_type, &content[..content_len]), (23, &b"hello"[..]));
/// # Ok(())
/// # }
/// ```
pub struct Tls12RecordKey {
    /// The IV value is the salt.
    pub(crate) key: RecordKey<4>,
}

/// A record key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::Tls12RecordKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::Tls12RecordKey::new();
/// let k2 = &k;
/// ```
#[cfg(doctest)]
fn tls12_record_key_is_not_clone() {}

impl Tls12RecordKey {
    /// An empty key: it holds no key bytes, and [`Self::seal`] and
    /// [`Self::open`] refuse it with [`Error::InvalidInput`] until a setter
    /// succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: RecordKey::new(),
        }
    }

    /// Sets a write key of 16 or 32 bytes and its salt for sealing, with a
    /// sequence number of 0, expanding the schedule where this value lies.
    ///
    /// `key` is `client_write_key` or `server_write_key`, and `salt` is
    /// `client_write_IV` or `server_write_IV` (RFC 5288 §3).
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set, with its sequence number as it was. After them the old schedule
    /// and salt are zeroized before the new ones are set.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16 or 32
    /// bytes, and [`Error::AlgorithmRestricted`] when the active profile
    /// does not permit AES-GCM under TLS 1.2 at that key size. The module
    /// state is read again once the key is in place: if the module has
    /// failed, the key is left empty and [`Error::NotOperational`] is
    /// returned.
    pub fn set_seal_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error> {
        require_operational()?;
        self.key.set(key, salt, SERVICES, Direction::Seal, 0)
    }

    /// Sets a write key of the peer and its salt for opening, as
    /// [`Self::set_seal_key`] does for sealing. The first record whose tag
    /// does not verify closes the key. An open refused before the cipher
    /// runs closes nothing.
    ///
    /// # Errors
    ///
    /// Those of [`Self::set_seal_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`],
    /// [`Error::AlgorithmRestricted`], and [`Error::NotOperational`] when
    /// the module has failed since, which leaves the key empty.
    pub fn set_open_key(&mut self, key: &[u8], salt: &[u8; 4]) -> Result<(), Error> {
        require_operational()?;
        self.key.set(key, salt, SERVICES, Direction::Open, 0)
    }

    /// Seals one record of `content` into the front of `record_out`, and
    /// returns the record's length: `5 + 8 + content.len() + 16`.
    ///
    /// `content` is at most 2^14 bytes, and `content_type` is any byte. The
    /// record is the header `content_type, 3, 3` and the length of what
    /// follows it, the sequence number as the 8 explicit bytes, the
    /// ciphertext and the tag. The additional data is the sequence number,
    /// the type, the version and the length of the content. Bytes of
    /// `record_out` past the record are not written.
    ///
    /// # Errors
    ///
    /// In this order: [`ModeError::Module`] carrying
    /// [`Error::NotOperational`] unless the module is `Operational`,
    /// [`Error::InvalidInput`] unless this process set the key to seal, or
    /// [`Error::KeyExhausted`] when the key is closed or at its limit;
    /// [`ModeError::InvalidPayloadLength`] when `content` is over 2^14
    /// bytes; and [`ModeError::LengthMismatch`] when `record_out` is shorter
    /// than the record. These errors leave `record_out` and the key as they
    /// were.
    ///
    /// The call then takes its sequence number. A module that enters its
    /// error state after that ends the call with [`Error::NotOperational`],
    /// zeroizes `record_out` over the record's length and closes the key.
    pub fn seal(
        &mut self,
        content_type: u8,
        content: &[u8],
        record_out: &mut [u8],
    ) -> Result<usize, ModeError> {
        require_operational()?;
        self.key.require_usable(Direction::Seal, SERVICES)?;
        let len = sealed_len(content.len())?;
        let record = record_out.get_mut(..len).ok_or(ModeError::LengthMismatch)?;

        let sequence = self.key.take_sequence();
        let sealed = seal_core(
            &self.key.schedule,
            &gf_mul,
            &self.key.iv,
            sequence,
            content_type,
            content,
            record,
        );
        self.key.finish_seal(sealed, record)?;
        Ok(len)
    }

    /// Opens `record`, one whole record, into the front of `content_out`,
    /// and returns the content type of its header and the length of its
    /// content.
    ///
    /// The length field of the record equals the length of what follows its
    /// header, 24 to 2^14 + 24 bytes, and `content_out` is at least that
    /// length less 24. The IV is the salt and the record's 8 explicit bytes,
    /// which may be other than the sequence number. The additional data
    /// holds the type and version bytes as received and the key's own
    /// sequence number, so a record that is replayed or out of order does
    /// not verify, nor does the one after a record that was lost. The tag is
    /// verified before anything is decrypted. Bytes of `content_out` past
    /// the content are not written.
    ///
    /// # Errors
    ///
    /// In this order: [`ModeError::Module`] carrying
    /// [`Error::NotOperational`] unless the module is `Operational`,
    /// [`Error::InvalidInput`] unless this process set the key to open, or
    /// [`Error::KeyExhausted`] when the key is closed or at its limit;
    /// [`ModeError::InvalidPayloadLength`] when the length field is over
    /// 2^14 + 24; and [`ModeError::LengthMismatch`] when `record` is shorter
    /// than its 5-byte header, when the length field is under 24 or is not
    /// the length of what follows the header, and when `content_out` is too
    /// short. These errors leave `content_out` and the key as they were.
    ///
    /// Then [`ModeError::TagMismatch`] when the tag does not verify, which
    /// leaves `content_out` as it was and closes the key.
    ///
    /// A module that enters its error state during the call makes it return
    /// [`Error::NotOperational`] in place of content and of the refusal of
    /// the tag. `content_out` is then zero over the
    /// length of the content, or as it was when a block was refused before
    /// any of it was written. A refused block leaves the key as it was. Once
    /// the operation has run, what the record brought about stays: the
    /// sequence number has advanced, or the key is closed. The failure is
    /// permanent, so of all later calls only [`Self::records_left`] shows
    /// it.
    pub fn open(
        &mut self,
        record: &[u8],
        content_out: &mut [u8],
    ) -> Result<(u8, usize), ModeError> {
        require_operational()?;
        self.key.require_usable(Direction::Open, SERVICES)?;
        let content = body_len(record, BODY_LENS)?
            .checked_sub(BODY_OVERHEAD)
            .and_then(|len| content_out.get_mut(..len))
            .ok_or(ModeError::LengthMismatch)?;

        let opened = open_core(
            &self.key.schedule,
            &gf_mul,
            &self.key.iv,
            self.key.sequence,
            record,
            content,
        );
        match opened {
            Ok(_) => self.key.record_opened(),
            Err(ModeError::TagMismatch) => self.key.close(),
            Err(_) => {}
        }
        release(opened, || zeroize(content))
    }

    /// The records this key can still seal or open: 0 when it is empty,
    /// closed or at its limit. It answers in every module state.
    pub const fn records_left(&self) -> u64 {
        self.key.records_left()
    }

    /// Sets the sequence number, so that a test reaches a limit without the
    /// records before it: available only with the `fault-injection` feature.
    ///
    /// Not a service of the module. On a seal key it repeats IVs.
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub const fn preset_sequence(&mut self, sequence: u64) {
        self.key.sequence = sequence;
    }
}

impl Default for Tls12RecordKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The length of the record a seal makes.
///
/// # Errors
///
/// [`ModeError::InvalidPayloadLength`] when the content is over 2^14 bytes.
const fn sealed_len(content_len: usize) -> Result<usize, ModeError> {
    if content_len > MAX_CONTENT_LEN {
        return Err(ModeError::InvalidPayloadLength);
    }
    Ok(HEADER_LEN
        .saturating_add(BODY_OVERHEAD)
        .saturating_add(content_len))
}

/// Writes the IV of a record to `nonce`: the salt, then the record's
/// explicit bytes (RFC 5288 §3).
fn write_nonce(salt: &[u8; 4], explicit: [u8; EXPLICIT_LEN], nonce: &mut [u8; 12]) {
    let (head, tail) = nonce.split_at_mut(salt.len());
    head.copy_from_slice(salt);
    tail.copy_from_slice(&explicit);
}

/// The additional data of record `sequence` (RFC 5246 §6.2.3.3), whose
/// header begins with the type and version bytes `start`: the number, those
/// three bytes and the length of the content.
const fn additional_data(sequence: u64, start: [u8; 3], content_len: u16) -> [u8; 13] {
    let [s0, s1, s2, s3, s4, s5, s6, s7] = sequence.to_be_bytes();
    let [kind, major, minor] = start;
    let [high, low] = content_len.to_be_bytes();
    [
        s0, s1, s2, s3, s4, s5, s6, s7, kind, major, minor, high, low,
    ]
}

/// The length of a content as the additional data holds it.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`] when it is over 2^14 bytes.
fn content_len_field(len: usize) -> Result<u16, ModeError> {
    match u16::try_from(len) {
        Ok(field) if len <= MAX_CONTENT_LEN => Ok(field),
        _ => Err(ModeError::LengthMismatch),
    }
}

/// Seals `content` as record `sequence` into the whole of `record`, without
/// the service gates and without the checks on a record key. The blocks go
/// through `cipher` and the GHASH multiplications through `multiply`.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`], before anything is written, when `record`
/// is not 29 bytes longer than `content` or `content` is over 2^14 bytes;
/// and [`Error::NotOperational`] when a block is refused, which leaves
/// `record` partly written.
pub(crate) fn seal_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    salt: &[u8; 4],
    sequence: u64,
    content_type: u8,
    content: &[u8],
    record: &mut [u8],
) -> Result<(), ModeError> {
    observe::record_core_entered();
    let Some((header, body)) = record.split_first_chunk_mut::<HEADER_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let [.., high, low] = body.len().to_be_bytes();
    let Some((explicit, rest)) = body.split_first_chunk_mut::<EXPLICIT_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let Some((ciphertext, tag)) = rest.split_last_chunk_mut::<TAG_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    if ciphertext.len() != content.len() {
        return Err(ModeError::LengthMismatch);
    }
    let content_len = content_len_field(content.len())?;

    *header = [content_type, 3, 3, high, low];
    *explicit = sequence.to_be_bytes();
    let mut nonce = Wiped::<12>::new(WipedBuffer::RecordNonce);
    write_nonce(salt, *explicit, &mut nonce.bytes);
    gcm_encrypt_core(
        cipher,
        multiply,
        &nonce.bytes,
        &additional_data(sequence, [content_type, 3, 3], content_len),
        content,
        ciphertext,
        tag,
    )
}

/// Opens `record` as record `sequence` into `content`, which is as long as
/// the ciphertext, without the service gates and without the checks on a
/// record key, with the `cipher` and `multiply` of [`seal_core`]. Returns
/// the content type of the header and the content length.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`] when `record` is shorter than a header, the
/// explicit bytes and a tag, when its ciphertext is over 2^14 bytes, or when
/// `content` is not as long as the ciphertext; [`ModeError::TagMismatch`]
/// when the tag does not verify; and [`Error::NotOperational`] when a block
/// is refused, which leaves `content` zero, or as it was when nothing had
/// been written to it.
pub(crate) fn open_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    salt: &[u8; 4],
    sequence: u64,
    record: &[u8],
    content: &mut [u8],
) -> Result<(u8, usize), ModeError> {
    observe::record_core_entered();
    let Some((&[content_type, major, minor, _, _], body)) =
        record.split_first_chunk::<HEADER_LEN>()
    else {
        return Err(ModeError::LengthMismatch);
    };
    let Some((explicit, rest)) = body.split_first_chunk::<EXPLICIT_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let Some((ciphertext, tag)) = rest.split_last_chunk::<TAG_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let content_len = content_len_field(ciphertext.len())?;
    let mut nonce = Wiped::<12>::new(WipedBuffer::RecordNonce);
    write_nonce(salt, *explicit, &mut nonce.bytes);
    gcm_decrypt_core(
        cipher,
        multiply,
        &nonce.bytes,
        &additional_data(sequence, [content_type, major, minor], content_len),
        ciphertext,
        tag,
        content,
    )?;
    Ok((content_type, ciphertext.len()))
}

/// Kani proofs of the record lengths, of the IV and of the additional data,
/// run by `cargo kani -p oxicrypt-aes`.
#[cfg(kani)]
mod proofs {
    use super::{BODY_LENS, ModeError, additional_data, sealed_len, write_nonce};
    use crate::modes::proofs::same;
    use crate::record_key::check_body_len;

    /// A seal accepts a content of at most 2^14 bytes, and its record has 29
    /// bytes more. An open accepts a length field of 24 to 2^14 + 24 that is
    /// the length of what follows the header. Each other input is refused
    /// with the error of its cause.
    ///
    /// Bound: none. The length field is any value of its type, and the
    /// lengths any `usize` of the 64-bit target the proof runs on.
    #[kani::proof]
    fn record_lengths_accept_exactly_the_stated() {
        let content: usize = kani::any();
        let expected = if content > 1 << 14 {
            Err(ModeError::InvalidPayloadLength)
        } else {
            Ok(content + 29)
        };
        assert!(same(&sealed_len(content), &expected));

        let (field, following): (u16, usize) = kani::any();
        let expected = if u32::from(field) > (1 << 14) + 24 {
            Err(ModeError::InvalidPayloadLength)
        } else if field < 24 || usize::from(field) != following {
            Err(ModeError::LengthMismatch)
        } else {
            Ok(following)
        };
        assert!(same(
            &check_body_len(field, following, BODY_LENS),
            &expected
        ));
    }

    /// The IV of RFC 5288 §3 and the additional data of RFC 5246 §6.2.3.3,
    /// as numbers: the salt times 2^64 plus the explicit bytes; and the
    /// sequence number, the type, the two version bytes and the content
    /// length, each in its place from the left.
    ///
    /// Bound: none. The salt, the explicit bytes, the sequence number, the
    /// type, the version and the content length are any value.
    #[kani::proof]
    #[kani::unwind(14)]
    fn tls12_nonce_and_aad_match_definition() {
        let (salt, explicit): (u32, u64) = (kani::any(), kani::any());
        let mut nonce: [u8; 12] = kani::any();
        write_nonce(&salt.to_be_bytes(), explicit.to_be_bytes(), &mut nonce);
        let mut wide = [0u8; 16];
        wide[4..].copy_from_slice(&nonce);
        assert_eq!(
            u128::from_be_bytes(wide),
            u128::from(salt) << 64 | u128::from(explicit)
        );

        let (sequence, start, content_len): (u64, [u8; 3], u16) =
            (kani::any(), kani::any(), kani::any());
        let mut wide = [0u8; 16];
        wide[3..].copy_from_slice(&additional_data(sequence, start, content_len));
        let expected = u128::from(sequence) << 40
            | u128::from(start[0]) << 32
            | u128::from(start[1]) << 24
            | u128::from(start[2]) << 16
            | u128::from(content_len);
        assert_eq!(u128::from_be_bytes(wide), expected);
    }
}
