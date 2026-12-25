//! The state a TLS record key holds beside its version's record format.
//!
//! A record key is one AES-GCM key, the IV value of its TLS version, a
//! sequence number, a direction, and the process that set it. The rules
//! here are those of both versions: which calls a key accepts, when it is
//! closed, and how many records it serves.

use oxicrypt_module::{Error, Service, require_allowed, require_operational_for_output};
use oxicrypt_platform::process_id;

use crate::block::{KeySchedule, KeySize};
use crate::observe;
use crate::wipe::{WipedBuffer, wipe};

/// The type, version and length bytes that begin a record (RFC 8446 §5.1).
pub(crate) const HEADER_LEN: usize = 5;

pub(crate) const TAG_LEN: usize = 16;

/// Longest content of a record, TLS 1.3 padding counted in (RFC 8446 §5.4).
pub(crate) const MAX_CONTENT_LEN: usize = 1 << 14;

/// Records one key seals: the whole number below 2^24.5 (RFC 8446 §5.5,
/// RFC 9325 §4.4).
const SEAL_LIMIT: u64 = 23_726_566;

/// Records one key opens, so that the sequence number does not wrap
/// (RFC 8446 §5.3; FIPS 140-3 IG C.H Scenario 1).
const OPEN_LIMIT: u64 = u64::MAX;

/// What a record key was set to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Direction {
    Seal,
    Open,
}

/// A record key whose IV value has `IV` bytes.
pub(crate) struct RecordKey<const IV: usize> {
    pub(crate) schedule: KeySchedule,
    /// The IV value of the TLS version, a CSP.
    pub(crate) iv: [u8; IV],
    /// The number of the next record.
    pub(crate) sequence: u64,
    /// `None` when no key is set.
    pub(crate) direction: Option<Direction>,
    /// The process that set the key.
    pub(crate) process: u64,
    closed: bool,
    /// Bytes of record body that may still fail to verify before the key
    /// closes (RFC 8446 §4.2.10). 0 on every key that does not skip.
    pub(crate) skip_left: u64,
}

impl<const IV: usize> RecordKey<IV> {
    /// A record key that holds no key bytes.
    pub(crate) const fn new() -> Self {
        Self {
            schedule: KeySchedule::new(),
            iv: [0u8; IV],
            sequence: 0,
            direction: None,
            process: 0,
            closed: false,
            skip_left: 0,
        }
    }

    /// The body of every setter after its state gate. `services` are those
    /// of AES-128 and AES-256, and `skip_bytes` is 0 for a key that closes at
    /// the first tag that does not verify.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::InvalidInput`] unless `key` is 16 or 32 bytes
    /// and [`Error::AlgorithmRestricted`] when the profile does not permit
    /// its service, both of which change nothing; and
    /// [`Error::NotOperational`] when the module has failed since, which
    /// leaves the key empty.
    pub(crate) fn set(
        &mut self,
        key: &[u8],
        iv: &[u8; IV],
        services: [Service; 2],
        direction: Direction,
        skip_bytes: u64,
    ) -> Result<(), Error> {
        let size = KeySize::of(key.len())?;
        require_allowed(service(size, services)?)?;

        self.clear();
        observe::record_key_cleared(&self.schedule, &self.iv);
        // The state is read once everything is in place, and a refusal then
        // empties the whole key.
        self.schedule.expand(key, size, || Ok(()))?;
        self.iv = *iv;
        self.direction = Some(direction);
        self.process = process_id();
        self.skip_left = skip_bytes;
        if let Err(e) = require_operational_for_output() {
            self.clear();
            return Err(e);
        }
        Ok(())
    }

    /// Zeroizes the schedule and the IV value and leaves the key empty.
    fn clear(&mut self) {
        self.schedule.clear();
        wipe(WipedBuffer::RecordIvValue, &mut self.iv);
        self.sequence = 0;
        self.direction = None;
        self.process = 0;
        self.closed = false;
        self.skip_left = 0;
    }

    /// The checks on the key that a seal or an open makes after its state
    /// gate and before it reads any argument.
    ///
    /// # Errors
    ///
    /// In this order: [`Error::InvalidInput`] unless the key is set, for
    /// `direction`, by this process; [`Error::AlgorithmRestricted`] when the
    /// profile does not permit its service; and [`Error::KeyExhausted`] when
    /// it is closed or at its limit.
    pub(crate) fn require_usable(
        &self,
        direction: Direction,
        services: [Service; 2],
    ) -> Result<(), Error> {
        if self.direction != Some(direction) || self.process != process_id() {
            return Err(Error::InvalidInput);
        }
        require_allowed(service(self.schedule.size()?, services)?)?;
        if self.records_left() == 0 {
            return Err(Error::KeyExhausted);
        }
        Ok(())
    }

    /// The records the key can still seal or open: 0 for an empty or closed
    /// key.
    pub(crate) const fn records_left(&self) -> u64 {
        let limit = match self.direction {
            Some(Direction::Seal) if !self.closed => SEAL_LIMIT,
            Some(Direction::Open) if !self.closed => OPEN_LIMIT,
            _ => 0,
        };
        limit.saturating_sub(self.sequence)
    }

    /// Takes the number of the next record and advances it. The caller has
    /// passed [`Self::require_usable`], so the number is below the limit.
    pub(crate) const fn take_sequence(&mut self) -> u64 {
        let taken = self.sequence;
        self.sequence = taken.saturating_add(1);
        taken
    }

    /// Makes every later seal and open return [`Error::KeyExhausted`].
    pub(crate) const fn close(&mut self) {
        self.closed = true;
    }

    /// Records that a record verified and was well formed, which ends any
    /// skipping.
    pub(crate) const fn record_opened(&mut self) {
        self.sequence = self.sequence.saturating_add(1);
        self.skip_left = 0;
    }

    /// Records that the tag of a record with a body of `body_len` bytes did
    /// not verify, and closes the key unless it may still skip that many.
    pub(crate) const fn tag_refused(&mut self, body_len: usize) {
        match self.skip_left.checked_sub(body_len as u64) {
            Some(left) => self.skip_left = left,
            None => self.close(),
        }
    }
}

impl<const IV: usize> Drop for RecordKey<IV> {
    fn drop(&mut self) {
        self.clear();
        observe::record_key_cleared(&self.schedule, &self.iv);
    }
}

/// The service of a record key of `size`: TLS has AES-GCM cipher suites for
/// AES-128 and AES-256 only (SP 800-52 Rev. 2 §3.3.1).
const fn service(size: KeySize, [aes128, aes256]: [Service; 2]) -> Result<Service, Error> {
    match size {
        KeySize::Aes128 => Ok(aes128),
        KeySize::Aes256 => Ok(aes256),
        KeySize::Aes192 => Err(Error::InvalidInput),
    }
}
