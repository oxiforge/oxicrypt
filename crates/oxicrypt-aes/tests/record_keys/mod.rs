//! The TLS record keys behind one trait, so that a test of a rule they share
//! runs over each of them.

// Each test target uses a part of this file.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use core::ops::RangeInclusive;
use oxicrypt_aes::{ModeError, Tls12RecordKey, Tls13RecordKey};
use oxicrypt_module::{Error, Service};
use std::vec::Vec;

pub const KEY128: [u8; 16] = [0x2b; 16];
pub const KEY256: [u8; 32] = [0x71; 32];

/// The content type of a record made through [`RecordKey`] by a function
/// that takes none.
pub const CONTENT_TYPE: u8 = 23;

/// What an output holds before a call.
pub const SENTINEL: u8 = 0xa5;

/// The refusal of a key of the other direction, of another process or not
/// set, and of a TLS 1.3 record with no content type.
pub const UNUSABLE: ModeError = ModeError::Module(Error::InvalidInput);

/// The refusal of a closed key and of one at its limit.
pub const EXHAUSTED: ModeError = ModeError::Module(Error::KeyExhausted);

/// One setter of a record key, under the type's fixed IV value.
pub type Setter<K> = (&'static str, fn(&mut K, &[u8]) -> Result<(), Error>);

pub trait RecordKey: Default + 'static {
    const NAME: &'static str;
    /// The services of AES-128 and AES-256.
    const SERVICES: [Service; 2];
    /// The bytes of a record without padding beside its content.
    const OVERHEAD: usize;
    /// The bytes of a decrypted body beside the content.
    const INNER_OVERHEAD: usize;
    /// The content types a seal accepts.
    const TYPES: RangeInclusive<u8>;
    const SETTERS: &'static [Setter<Self>];

    fn set_seal(&mut self, key: &[u8]) -> Result<(), Error>;
    fn set_open(&mut self, key: &[u8]) -> Result<(), Error>;
    /// A seal of `content` as `content_type`, without padding.
    fn seal_typed(
        &mut self,
        content_type: u8,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ModeError>;
    /// [`Self::seal_typed`] as [`CONTENT_TYPE`].
    fn seal_record(&mut self, content: &[u8], out: &mut [u8]) -> Result<usize, ModeError> {
        self.seal_typed(CONTENT_TYPE, content, out)
    }
    /// Seals with each argument in turn that a usable key refuses, before it
    /// takes a sequence number.
    fn bad_seals(&mut self, out: &mut [u8]) -> Vec<Result<usize, ModeError>>;
    fn open_record(&mut self, record: &[u8], out: &mut [u8]) -> Result<(u8, usize), ModeError>;
    fn left(&self) -> u64;

    /// A key set to seal.
    fn sealing(key: &[u8]) -> Self {
        let mut sealing = Self::default();
        sealing.set_seal(key).unwrap();
        sealing
    }

    /// A key set to open, which closes at the first tag that does not verify.
    fn opening(key: &[u8]) -> Self {
        let mut opening = Self::default();
        opening.set_open(key).unwrap();
        opening
    }

    /// The next record of a key set to seal.
    fn next_record(&mut self, content: &[u8]) -> Vec<u8> {
        let mut record = std::vec![0; Self::OVERHEAD + content.len()];
        let sealed = self.seal_record(content, &mut record);
        assert_eq!(sealed, Ok(record.len()), "{}", Self::NAME);
        record
    }

    /// Opens `record`, and returns the content or the refusal. The refusal
    /// must leave the output as it was, so `record` is not one that verifies
    /// and holds no content type, whose refusal zeroizes it.
    fn content_of(&mut self, record: &[u8]) -> Result<Vec<u8>, ModeError> {
        let mut out = std::vec![SENTINEL; record.len()];
        match self.open_record(record, &mut out) {
            Ok((content_type, len)) => {
                assert_eq!(content_type, CONTENT_TYPE, "{}", Self::NAME);
                out.truncate(len);
                Ok(out)
            }
            Err(e) => {
                assert!(out.iter().all(|&b| b == SENTINEL), "{}", Self::NAME);
                Err(e)
            }
        }
    }
}

/// The IV value of every TLS 1.3 key set through [`RecordKey`].
pub const IV: [u8; 12] = [0x1c; 12];

impl RecordKey for Tls13RecordKey {
    const NAME: &'static str = "Tls13RecordKey";
    const SERVICES: [Service; 2] = [Service::Aes128GcmTls13, Service::Aes256GcmTls13];
    const OVERHEAD: usize = 5 + 1 + 16;
    const INNER_OVERHEAD: usize = 1;
    const TYPES: RangeInclusive<u8> = 1..=255;
    const SETTERS: &'static [Setter<Self>] = &[
        ("set_seal_key", |k, key| k.set_seal_key(key, &IV)),
        ("set_open_key", |k, key| k.set_open_key(key, &IV)),
        ("set_open_key_skipping", |k, key| {
            k.set_open_key_skipping(key, &IV, 1000)
        }),
    ];

    fn set_seal(&mut self, key: &[u8]) -> Result<(), Error> {
        self.set_seal_key(key, &IV)
    }

    fn set_open(&mut self, key: &[u8]) -> Result<(), Error> {
        self.set_open_key(key, &IV)
    }

    fn seal_typed(
        &mut self,
        content_type: u8,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ModeError> {
        self.seal(content_type, content, 0, out)
    }

    fn bad_seals(&mut self, out: &mut [u8]) -> Vec<Result<usize, ModeError>> {
        std::vec![
            self.seal(0, b"", 0, out),
            self.seal(CONTENT_TYPE, &[0x5a; (1 << 14) + 1], 0, out),
            self.seal(CONTENT_TYPE, b"", (1 << 14) + 1, out),
            self.seal(CONTENT_TYPE, b"", 0, &mut []),
        ]
    }

    fn open_record(&mut self, record: &[u8], out: &mut [u8]) -> Result<(u8, usize), ModeError> {
        self.open(record, out)
    }

    fn left(&self) -> u64 {
        self.records_left()
    }
}

/// The salt of every TLS 1.2 key set through [`RecordKey`].
pub const SALT: [u8; 4] = [0x1c; 4];

impl RecordKey for Tls12RecordKey {
    const NAME: &'static str = "Tls12RecordKey";
    const SERVICES: [Service; 2] = [Service::Aes128GcmTls12, Service::Aes256GcmTls12];
    const OVERHEAD: usize = 5 + 8 + 16;
    const INNER_OVERHEAD: usize = 0;
    const TYPES: RangeInclusive<u8> = 0..=255;
    const SETTERS: &'static [Setter<Self>] = &[
        ("set_seal_key", |k, key| k.set_seal_key(key, &SALT)),
        ("set_open_key", |k, key| k.set_open_key(key, &SALT)),
    ];

    fn set_seal(&mut self, key: &[u8]) -> Result<(), Error> {
        self.set_seal_key(key, &SALT)
    }

    fn set_open(&mut self, key: &[u8]) -> Result<(), Error> {
        self.set_open_key(key, &SALT)
    }

    fn seal_typed(
        &mut self,
        content_type: u8,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ModeError> {
        self.seal(content_type, content, out)
    }

    fn bad_seals(&mut self, out: &mut [u8]) -> Vec<Result<usize, ModeError>> {
        std::vec![
            self.seal(CONTENT_TYPE, &[0x5a; (1 << 14) + 1], out),
            self.seal(CONTENT_TYPE, b"", &mut []),
        ]
    }

    fn open_record(&mut self, record: &[u8], out: &mut [u8]) -> Result<(u8, usize), ModeError> {
        self.open(record, out)
    }

    fn left(&self) -> u64 {
        self.records_left()
    }
}

/// `record` with one bit of its tag changed.
pub fn wrong_tag(record: &[u8]) -> Vec<u8> {
    let mut wrong = record.to_vec();
    *wrong.last_mut().unwrap() ^= 1;
    wrong
}
