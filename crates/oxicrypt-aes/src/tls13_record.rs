//! TLS 1.3 record protection with AES-GCM (RFC 8446 §5.2 to §5.5).
//!
//! [`Tls13RecordKey`] seals or opens whole records. The module builds each
//! IV from the key's IV value and a sequence number that it holds and
//! advances itself (FIPS 140-3 IG C.H Scenario 1), so no caller supplies an
//! IV. Each operation has an ungated crate-private core, which builds the IV
//! and the additional data around the GCM core of [`crate::modes`].

#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use oxicrypt_module::{Error, Service, require_operational};
use oxicrypt_zeroize::zeroize;

use crate::modes::{BlockCipher, ModeError, gcm_decrypt_core, gcm_encrypt_core, gf_mul, release};
use crate::record_key::{Direction, HEADER_LEN, MAX_CONTENT_LEN, RecordKey, TAG_LEN};
use crate::wipe::{Wiped, WipedBuffer};

/// The TLS 1.3 services of AES-128 and AES-256.
const SERVICES: [Service; 2] = [Service::Aes128GcmTls13, Service::Aes256GcmTls13];

/// Longest plaintext of a record, the content type counted in
/// (`TLSInnerPlaintext`, RFC 8446 §5.4).
const MAX_INNER_LEN: usize = MAX_CONTENT_LEN + 1;

/// The type `application_data` and the version 0x0303, which begin every
/// protected record (RFC 8446 §5.2).
const HEADER_START: [u8; 3] = [23, 3, 3];

/// An AES-GCM key for the records of one direction of a TLS 1.3 connection
/// (RFC 8446 §5.2).
///
/// The key holds the traffic key, its 12-byte IV value and a sequence
/// number, which starts at 0 and which no function sets or returns. Each
/// record is sealed or opened under the IV of RFC 8446 §5.3, made from the
/// IV value and the sequence number.
///
/// # When a key ends
///
/// A seal key seals 23,726,566 records, the whole number below 2^24.5
/// (RFC 8446 §5.5), and an open key opens 2^64 − 1. A key at its limit
/// returns [`Error::KeyExhausted`] for every later call, and so does a
/// closed key. These close a key:
///
/// - a seal that fails after it has taken its sequence number;
/// - an open whose tag does not verify, unless the key was set by
///   [`Self::set_open_key_skipping`] and is still skipping;
/// - an open of a record that verifies and holds no content type.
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
///   check compares process ids, and the system may give the id of a process
///   that has ended to a descendant of it;
/// - ends the connection when a seal or an open fails, and sends the alert
///   on that first failure: `bad_record_mac` for
///   [`ModeError::TagMismatch`], and `unexpected_message` for a record with
///   no content type. The one exception is a [`ModeError::TagMismatch`] from
///   a key that is still skipping, which [`Self::records_left`] shows by
///   being above 0: the caller drops that record and continues;
/// - rekeys when a key returns [`Error::KeyExhausted`] at its limit, and
///   sets the new keys in new record keys (RFC 8446 §4.6.3), or ends the
///   connection;
/// - decides which content types its connection state allows, refuses empty
///   handshake and alert records and a protected `change_cipher_spec`, drops
///   the unprotected `change_cipher_spec` of the compatibility mode before
///   it calls [`Self::open`], parses alerts, and sends every alert.
///
/// Moving a key after it is set may leave a copy of its schedule and IV
/// value at the old address, which nothing zeroizes. Set the key where it
/// will stay.
///
/// # Example
///
/// ```no_run
/// # use oxicrypt_aes::{ModeError, Tls13RecordKey};
/// # fn records(key: &[u8; 16], iv: &[u8; 12]) -> Result<(), ModeError> {
/// let mut ours = Tls13RecordKey::new();
/// ours.set_seal_key(key, iv)?;
/// let mut record = [0u8; 5 + 5 + 1 + 16];
/// let len = ours.seal(23, b"hello", 0, &mut record)?;
///
/// // The peer's key for the same direction.
/// let mut theirs = Tls13RecordKey::new();
/// theirs.set_open_key(key, iv)?;
/// let mut content = [0u8; 6];
/// let (content_type, content_len) = theirs.open(&record[..len], &mut content)?;
/// assert_eq!((content_type, &content[..content_len]), (23, &b"hello"[..]));
/// # Ok(())
/// # }
/// ```
pub struct Tls13RecordKey {
    pub(crate) key: RecordKey<12>,
}

/// A record key cannot be cloned:
///
/// ```compile_fail,E0599
/// let k = oxicrypt_aes::Tls13RecordKey::new();
/// let k2 = k.clone();
/// ```
///
/// It can be borrowed:
///
/// ```
/// let k = oxicrypt_aes::Tls13RecordKey::new();
/// let k2 = &k;
/// ```
#[cfg(doctest)]
fn tls13_record_key_is_not_clone() {}

impl Tls13RecordKey {
    /// An empty key: it holds no key bytes, and [`Self::seal`] and
    /// [`Self::open`] refuse it with [`Error::InvalidInput`] until a setter
    /// succeeds.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            key: RecordKey::new(),
        }
    }

    /// Sets a traffic key of 16 or 32 bytes and its IV value for sealing,
    /// with a sequence number of 0, expanding the schedule where this value
    /// lies.
    ///
    /// A refusal of the checks changes nothing: a key already set stays
    /// set, with its sequence number as it was. After them the old schedule
    /// and IV value are zeroized before the new ones are set.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::NotOperational`] unless the module is
    /// `Operational`, [`Error::InvalidInput`] unless `key` is 16 or 32
    /// bytes, and [`Error::AlgorithmRestricted`] when the active profile
    /// does not permit AES-GCM under TLS 1.3 at that key size. The module
    /// state is read again once the key is in place: if the module has
    /// failed, the key is left empty and [`Error::NotOperational`] is
    /// returned.
    pub fn set_seal_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error> {
        require_operational()?;
        self.key.set(key, iv, SERVICES, Direction::Seal, 0)
    }

    /// Sets a traffic key and its IV value for opening, as
    /// [`Self::set_seal_key`] does for sealing. The first record whose tag
    /// does not verify closes the key, and so does one that verifies and
    /// holds no content type. An open refused before the cipher runs closes
    /// nothing.
    ///
    /// # Errors
    ///
    /// Those of [`Self::set_seal_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`],
    /// [`Error::AlgorithmRestricted`], and [`Error::NotOperational`] when
    /// the module has failed since, which leaves the key empty.
    pub fn set_open_key(&mut self, key: &[u8], iv: &[u8; 12]) -> Result<(), Error> {
        require_operational()?;
        self.key.set(key, iv, SERVICES, Direction::Open, 0)
    }

    /// Sets a key as [`Self::set_open_key`] does, for a server that rejects
    /// early data and has to skip the client's early records (RFC 8446
    /// §4.2.10).
    ///
    /// Until its first record opens, the key tolerates records whose tag
    /// does not verify. [`Self::open`] refuses each as it refuses any wrong
    /// tag, leaves the sequence number at 0 and adds the length of the
    /// record's body, the bytes after the header, to a count. The record that
    /// takes the count past `skip_bytes` closes the key. The caller derives
    /// `skip_bytes` from its `max_early_data_size`. The first record that
    /// opens ends the tolerance for good, and with a `skip_bytes` of 0 there
    /// is none.
    ///
    /// # Errors
    ///
    /// Those of [`Self::set_seal_key`], in its order:
    /// [`Error::NotOperational`], [`Error::InvalidInput`],
    /// [`Error::AlgorithmRestricted`], and [`Error::NotOperational`] when
    /// the module has failed since, which leaves the key empty.
    pub fn set_open_key_skipping(
        &mut self,
        key: &[u8],
        iv: &[u8; 12],
        skip_bytes: u64,
    ) -> Result<(), Error> {
        require_operational()?;
        self.key.set(key, iv, SERVICES, Direction::Open, skip_bytes)
    }

    /// Seals one record of `content` and `padding` zero bytes into the front
    /// of `record_out`, and returns the record's length:
    /// `5 + content.len() + 1 + padding + 16`.
    ///
    /// `content_type` is 1 to 255, and `content` and `padding` together are
    /// at most 2^14 bytes. The record is the header, whose five bytes are
    /// the additional data, then the ciphertext and the tag. Bytes of
    /// `record_out` past the record are not written. The call uses about
    /// 16 KiB of stack for the plaintext.
    ///
    /// # Errors
    ///
    /// In this order: [`ModeError::Module`] carrying
    /// [`Error::NotOperational`] unless the module is `Operational`,
    /// [`Error::InvalidInput`] unless this process set the key to seal, or
    /// [`Error::KeyExhausted`] when the key is closed or at its limit;
    /// [`ModeError::Module`] carrying [`Error::InvalidInput`] for a
    /// `content_type` of 0; [`ModeError::InvalidPayloadLength`] when content
    /// and padding are over 2^14 bytes; and [`ModeError::LengthMismatch`]
    /// when `record_out` is shorter than the record. These errors leave
    /// `record_out` and the key as they were.
    ///
    /// The call then takes its sequence number. A module that enters its
    /// error state after that ends the call with [`Error::NotOperational`],
    /// zeroizes `record_out` over the record's length and closes the key.
    pub fn seal(
        &mut self,
        content_type: u8,
        content: &[u8],
        padding: usize,
        record_out: &mut [u8],
    ) -> Result<usize, ModeError> {
        require_operational()?;
        self.key.require_usable(Direction::Seal, SERVICES)?;
        let len = sealed_len(content_type, content.len(), padding)?;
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
        if let Err(e) = release(sealed, || ()) {
            zeroize(record);
            self.key.close();
            return Err(e);
        }
        Ok(len)
    }

    /// Opens `record`, one whole record, into the front of `content_out`,
    /// and returns its content type and the length of its content.
    ///
    /// The length field of the record equals the length of what follows its
    /// header, 17 to 2^14 + 17 bytes, and `content_out` is at least that
    /// length less 16. The tag is verified over the header as received,
    /// whose type and version bytes are not otherwise read, before anything
    /// is decrypted. The padding is found in one pass over the whole
    /// decrypted body, the record without its header and tag. The bytes of
    /// `content_out` from the end of the content to the end of the decrypted
    /// body are zero, and those past it are not written.
    ///
    /// # Errors
    ///
    /// In this order: [`ModeError::Module`] carrying
    /// [`Error::NotOperational`] unless the module is `Operational`,
    /// [`Error::InvalidInput`] unless this process set the key to open, or
    /// [`Error::KeyExhausted`] when the key is closed or at its limit;
    /// [`ModeError::InvalidPayloadLength`] when the length field is over
    /// 2^14 + 17; and [`ModeError::LengthMismatch`] when it is under 17 or
    /// is not the length of what follows the header, and when `content_out`
    /// is too short. These errors leave `content_out` and the key as they
    /// were.
    ///
    /// Then [`ModeError::TagMismatch`] when the tag does not verify, which
    /// leaves `content_out` as it was; and [`ModeError::Module`] carrying
    /// [`Error::InvalidInput`] for a record that verifies and holds no
    /// content type, which leaves `content_out` zero over the length of the
    /// decrypted body. Each closes the key, but for the tolerance of wrong
    /// tags that [`Self::set_open_key_skipping`] describes.
    ///
    /// A module that enters its error state during the call makes it return
    /// [`Error::NotOperational`] in place of content and of either refusal.
    /// `content_out` is then zero over the length of the decrypted body, or
    /// as it was when a block was refused before any of it was written. A
    /// refused block leaves the key as it was. Once the operation has run,
    /// what the record brought about stays: the sequence number has
    /// advanced, the key is closed, or it may skip fewer bytes. The failure
    /// is permanent, so of all later calls only [`Self::records_left`] shows
    /// it.
    pub fn open(
        &mut self,
        record: &[u8],
        content_out: &mut [u8],
    ) -> Result<(u8, usize), ModeError> {
        require_operational()?;
        self.key.require_usable(Direction::Open, SERVICES)?;
        let body_len = body_len(record)?;
        let inner = content_out
            .get_mut(..body_len - TAG_LEN)
            .ok_or(ModeError::LengthMismatch)?;

        let opened = open_core(
            &self.key.schedule,
            &gf_mul,
            &self.key.iv,
            self.key.sequence,
            record,
            inner,
        );
        match opened {
            Ok(Some(_)) => self.key.record_opened(),
            Ok(None) => self.key.close(),
            Err(ModeError::TagMismatch) => self.key.tag_refused(body_len),
            Err(_) => {}
        }
        release(opened, || zeroize(inner))?.ok_or(ModeError::Module(Error::InvalidInput))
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

impl Default for Tls13RecordKey {
    fn default() -> Self {
        Self::new()
    }
}

/// The length of the record a seal makes.
///
/// # Errors
///
/// In this order: [`Error::InvalidInput`] for a content type of 0, which no
/// receiver can tell from padding (RFC 8446 §5.4), and
/// [`ModeError::InvalidPayloadLength`] when content and padding are over
/// 2^14 bytes.
const fn sealed_len(
    content_type: u8,
    content_len: usize,
    padding: usize,
) -> Result<usize, ModeError> {
    if content_type == 0 {
        return Err(ModeError::Module(Error::InvalidInput));
    }
    match content_len.checked_add(padding) {
        Some(len) if len <= MAX_CONTENT_LEN => Ok(HEADER_LEN + len + 1 + TAG_LEN),
        _ => Err(ModeError::InvalidPayloadLength),
    }
}

/// The length of what follows the header of `record`, read from its length
/// field.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`] for a record shorter than its header, then
/// those of [`check_body_len`].
fn body_len(record: &[u8]) -> Result<usize, ModeError> {
    let Some((&[_, _, _, high, low], body)) = record.split_first_chunk::<HEADER_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    check_body_len(u16::from_be_bytes([high, low]), body.len())
}

/// The length check of an open: the length `field` of a record against the
/// `following` bytes after its header (RFC 8446 §5.2, §5.4).
///
/// # Errors
///
/// In this order: [`ModeError::InvalidPayloadLength`] for a field over
/// 2^14 + 17, and [`ModeError::LengthMismatch`] for one under 17 or other
/// than `following`.
fn check_body_len(field: u16, following: usize) -> Result<usize, ModeError> {
    let field = usize::from(field);
    if field > MAX_INNER_LEN + TAG_LEN {
        return Err(ModeError::InvalidPayloadLength);
    }
    if field < 1 + TAG_LEN || field != following {
        return Err(ModeError::LengthMismatch);
    }
    Ok(field)
}

/// Writes the IV of record `sequence` to `nonce`: the IV value with the
/// number, as 8 big-endian bytes, XORed into its last 8 (RFC 8446 §5.3).
fn write_nonce(iv: &[u8; 12], sequence: u64, nonce: &mut [u8; 12]) {
    *nonce = *iv;
    for (byte, number) in nonce[4..].iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= number;
    }
}

/// Seals `content` as record `sequence` into the whole of `record`, without
/// the service gates and without the checks on a record key. The length of
/// `record` gives the padding. The blocks go through `cipher` and the GHASH
/// multiplications through `multiply`.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`], before anything is written, when `record`
/// has no room for `content` or is longer than a record; and
/// [`Error::NotOperational`] when a block is refused, which leaves `record`
/// partly written.
pub(crate) fn seal_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    iv: &[u8; 12],
    sequence: u64,
    content_type: u8,
    content: &[u8],
    record: &mut [u8],
) -> Result<(), ModeError> {
    let Some((header, body)) = record.split_first_chunk_mut::<HEADER_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let [.., high, low] = body.len().to_be_bytes();
    let Some((ciphertext, tag)) = body.split_last_chunk_mut::<TAG_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    if ciphertext.len() <= content.len() || ciphertext.len() > MAX_INNER_LEN {
        return Err(ModeError::LengthMismatch);
    }

    let mut inner = Wiped::<MAX_INNER_LEN>::new(WipedBuffer::RecordPlaintext);
    inner.bytes[..content.len()].copy_from_slice(content);
    inner.bytes[content.len()] = content_type;
    let mut nonce = Wiped::<12>::new(WipedBuffer::RecordNonce);
    write_nonce(iv, sequence, &mut nonce.bytes);

    header[..3].copy_from_slice(&HEADER_START);
    header[3..].copy_from_slice(&[high, low]);
    gcm_encrypt_core(
        cipher,
        multiply,
        &nonce.bytes,
        header,
        &inner.bytes[..ciphertext.len()],
        ciphertext,
        tag,
    )
}

/// Opens `record` as record `sequence` into `inner`, which is as long as the
/// ciphertext, without the service gates and without the checks on a record
/// key, with the `cipher` and `multiply` of [`seal_core`]. Returns the
/// content type and the content length, or `None` for a record that verifies
/// and holds no content type.
///
/// # Errors
///
/// [`ModeError::LengthMismatch`] when `record` is shorter than a header and a
/// tag or `inner` is not as long as the ciphertext;
/// [`ModeError::TagMismatch`] when the tag does not verify; and
/// [`Error::NotOperational`] when a block is refused, which leaves `inner`
/// zero, or as it was when nothing had been written to it.
pub(crate) fn open_core<B: BlockCipher, M: Fn(&mut [u8; 16], &[u8; 16])>(
    cipher: &B,
    multiply: &M,
    iv: &[u8; 12],
    sequence: u64,
    record: &[u8],
    inner: &mut [u8],
) -> Result<Option<(u8, usize)>, ModeError> {
    let Some((header, body)) = record.split_first_chunk::<HEADER_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let Some((ciphertext, tag)) = body.split_last_chunk::<TAG_LEN>() else {
        return Err(ModeError::LengthMismatch);
    };
    let mut nonce = Wiped::<12>::new(WipedBuffer::RecordNonce);
    write_nonce(iv, sequence, &mut nonce.bytes);
    gcm_decrypt_core(
        cipher,
        multiply,
        &nonce.bytes,
        header,
        ciphertext,
        tag,
        inner,
    )?;

    let (content_type, content_len) = scan_padding(inner);
    if content_type == 0 {
        return Ok(None);
    }
    // The bytes after the content type are zero already.
    zeroize(&mut inner[content_len..=content_len]);
    Ok(Some((content_type, content_len)))
}

/// The last byte of `inner` that is not zero and its position, or `(0, 0)`
/// when every byte is zero.
///
/// One pass reads every byte and branches on none: each step applies the
/// byte and its position under a mask of all ones or all zeros. That the
/// compiled code keeps this is not guaranteed.
fn scan_padding(inner: &[u8]) -> (u8, usize) {
    let mut last = 0u8;
    let mut position = 0usize;
    for (i, &byte) in inner.iter().enumerate() {
        // The top bit of `byte | -byte` is set for every byte but 0.
        let found = core::hint::black_box((byte | byte.wrapping_neg()) >> 7);
        let keep = found.wrapping_sub(1);
        let keep_position = usize::from(found).wrapping_sub(1);
        last = (last & keep) | (byte & !keep);
        position = (position & keep_position) | (i & !keep_position);
    }
    (last, position)
}

/// Kani proofs of the record lengths, of the IV and of the padding scan, run
/// by `cargo kani -p oxicrypt-aes`.
#[cfg(kani)]
mod proofs {
    use super::{Error, ModeError, check_body_len, scan_padding, sealed_len, write_nonce};
    use crate::modes::proofs::same;

    /// A seal accepts a content type of 1 to 255 with content and padding of
    /// at most 2^14 bytes together, and its record has 22 bytes more. An
    /// open accepts a length field of 17 to 2^14 + 17 that is the length of
    /// what follows the header. Each other input is refused with the error
    /// of its cause.
    ///
    /// Bound: none. The content type and the length field are any value of
    /// their types, and the lengths any `usize` of the 64-bit target the
    /// proof runs on.
    #[kani::proof]
    fn record_lengths_accept_exactly_the_stated() {
        let (content_type, content, padding): (u8, usize, usize) = kani::any();
        let together = content as u128 + padding as u128;
        let sealed = sealed_len(content_type, content, padding);
        if content_type == 0 {
            assert!(matches!(
                sealed,
                Err(ModeError::Module(Error::InvalidInput))
            ));
        } else if together > 1 << 14 {
            assert!(same(&sealed, &Err(ModeError::InvalidPayloadLength)));
        } else {
            assert!(matches!(sealed, Ok(len) if len as u128 == together + 22));
        }

        let (field, following): (u16, usize) = kani::any();
        let expected = if u32::from(field) > (1 << 14) + 17 {
            Err(ModeError::InvalidPayloadLength)
        } else if field < 17 || usize::from(field) != following {
            Err(ModeError::LengthMismatch)
        } else {
            Ok(following)
        };
        assert!(same(&check_body_len(field, following), &expected));
    }

    /// The IV of RFC 8446 §5.3: as numbers, the IV value XOR the sequence
    /// number, which its padding on the left leaves as it is.
    ///
    /// Bound: none. The IV value and the sequence number are any value.
    #[kani::proof]
    #[kani::unwind(13)]
    fn tls13_nonce_is_iv_xor_sequence() {
        let (iv, sequence): ([u8; 12], u64) = (kani::any(), kani::any());
        let number = |bytes: &[u8; 12]| {
            let mut wide = [0u8; 16];
            wide[4..].copy_from_slice(bytes);
            u128::from_be_bytes(wide)
        };
        let mut nonce: [u8; 12] = kani::any();
        write_nonce(&iv, sequence, &mut nonce);
        assert_eq!(number(&nonce), number(&iv) ^ u128::from(sequence));
    }

    /// The scan returns the last byte that is not zero and its position, or
    /// two zeros for a plaintext of zeros and for an empty one.
    ///
    /// Bound: every plaintext of up to 24 bytes.
    #[kani::proof]
    #[kani::unwind(25)]
    fn tls13_padding_scan_finds_last_nonzero() {
        let bytes: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let inner = &bytes[..len];
        let (content_type, position) = scan_padding(inner);

        // Any one position stands for all of them.
        let at: usize = kani::any();
        if content_type == 0 {
            assert_eq!(position, 0);
            assert!(at >= len || inner[at] == 0);
        } else {
            assert!(position < len && inner[position] == content_type);
            assert!(at >= len || at <= position || inner[at] == 0);
        }
    }
}
