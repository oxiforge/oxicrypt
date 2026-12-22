//! Large-data (`LDT`) cases, shared by the SHA-1, SHA-2, SHA-3 and SHAKE
//! handlers.
//!
//! `draft-ietf-acvp-sub-sha` §6.3 and `draft-ietf-acvp-sub-sha3` §6.3
//! require the whole message to reach the hash in a single `update`
//! call. ACVP has no large-data test for SHAKE; its handler answers one
//! of the same shape.

use crate::dispatch::DispatchError;
use crate::hex;
use crate::json::JsonValue;

/// An init/update/final hash object, as a large-data case drives it.
pub(crate) trait LargeDataHash {
    /// Feeds `data` into the hash.
    fn update(&mut self, data: &[u8]);
    /// Ends the message and returns the digest.
    fn finalize(self) -> Result<Vec<u8>, DispatchError>;
}

macro_rules! impl_large_data_hash {
    ($($hash:ty),+ $(,)?) => {$(
        impl LargeDataHash for $hash {
            fn update(&mut self, data: &[u8]) {
                self.update(data);
            }
            fn finalize(self) -> Result<Vec<u8>, DispatchError> {
                Ok(self.finalize()?.to_vec())
            }
        }
    )+};
}

/// `Sha1` has no public form that returns a digest.
impl LargeDataHash for oxicrypt_sha::sha1::Sha1 {
    fn update(&mut self, data: &[u8]) {
        self.update(data);
    }
    fn finalize(self) -> Result<Vec<u8>, DispatchError> {
        let started = oxicrypt_module::require_self_test_started_token()?;
        let mut digest = [0u8; 20];
        self.finalize_into_with(&started, &mut digest)?;
        Ok(digest.to_vec())
    }
}

impl_large_data_hash!(
    oxicrypt_sha::sha224::Sha224,
    oxicrypt_sha::sha256::Sha256,
    oxicrypt_sha::sha384::Sha384,
    oxicrypt_sha::sha512::Sha512,
    oxicrypt_sha::sha512_t::Sha512_224,
    oxicrypt_sha::sha512_t::Sha512_256,
    oxicrypt_sha::sha3::Sha3_224,
    oxicrypt_sha::sha3::Sha3_256,
    oxicrypt_sha::sha3::Sha3_384,
    oxicrypt_sha::sha3::Sha3_512,
);

/// A SHAKE object and the number of output bytes to squeeze from it.
pub(crate) struct ShakeOutput<X>(pub(crate) X, pub(crate) usize);

macro_rules! impl_large_data_shake {
    ($($xof:ty),+ $(,)?) => {$(
        impl LargeDataHash for ShakeOutput<$xof> {
            fn update(&mut self, data: &[u8]) {
                self.0.update(data);
            }
            fn finalize(mut self) -> Result<Vec<u8>, DispatchError> {
                self.0.finalize();
                let mut out = vec![0u8; self.1];
                self.0.squeeze(&mut out)?;
                Ok(out)
            }
        }
    )+};
}

impl_large_data_shake!(oxicrypt_xof::Shake128, oxicrypt_xof::Shake256);

/// Answers one large-data case with `hasher`, a fresh hash object.
///
/// The case holds its whole message in memory, `fullLength / 8` bytes and
/// so up to 8 GiB, and frees it before returning. The reservation can
/// succeed without the memory behind it, so on a machine with too little
/// memory the process can be killed instead of returning the error.
pub(crate) fn run_case<H: LargeDataHash>(
    t: &JsonValue,
    mut hasher: H,
) -> Result<JsonValue, DispatchError> {
    let tc_id = t
        .get("tcId")
        .and_then(JsonValue::as_i64)
        .ok_or(DispatchError::MissingField("tcId"))?;
    let large_msg = t
        .get("largeMsg")
        .ok_or(DispatchError::MissingField("largeMsg"))?;
    let message = expand(large_msg)?;
    hasher.update(&message);
    let md = hasher.finalize()?;
    Ok(JsonValue::Object(vec![
        ("tcId".to_string(), JsonValue::Number(tc_id)),
        ("md".to_string(), JsonValue::String(hex::encode_upper(&md))),
    ]))
}

/// Builds the message a `largeMsg` object describes: `content` repeated
/// to exactly `fullLength` bits, the last repeat cut short when needed.
fn expand(large_msg: &JsonValue) -> Result<Vec<u8>, DispatchError> {
    let content_hex = large_msg
        .get("content")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("largeMsg.content"))?;
    let content_bits = large_msg
        .get("contentLength")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("largeMsg.contentLength"))?;
    let full_bits = large_msg
        .get("fullLength")
        .and_then(JsonValue::as_u64)
        .ok_or(DispatchError::MissingField("largeMsg.fullLength"))?;
    let technique = large_msg
        .get("expansionTechnique")
        .and_then(JsonValue::as_str)
        .ok_or(DispatchError::MissingField("largeMsg.expansionTechnique"))?;

    if technique != "repeating" {
        return Err(DispatchError::Unsupported(
            "LDT: only the `repeating` expansion technique is supported",
        ));
    }
    if !content_bits.is_multiple_of(8) || !full_bits.is_multiple_of(8) {
        return Err(DispatchError::Unsupported(
            "LDT: non-byte-aligned lengths are not supported",
        ));
    }
    let too_long = |_| DispatchError::Unsupported("LDT: length does not fit this platform");
    let content_len = usize::try_from(content_bits / 8).map_err(too_long)?;
    let full_len = usize::try_from(full_bits / 8).map_err(too_long)?;

    let content = hex::decode(content_hex)?;
    let pattern = content.get(..content_len).ok_or(DispatchError::Crypto(
        "LDT: `content` shorter than declared `contentLength`",
    ))?;
    if pattern.is_empty() {
        return Err(DispatchError::Crypto("LDT: empty `content`"));
    }

    let mut message = Vec::new();
    message
        .try_reserve_exact(full_len)
        .map_err(|_| DispatchError::Unsupported("LDT: not enough memory for the message"))?;
    message.extend_from_slice(&pattern[..pattern.len().min(full_len)]);
    // Until the last copy the message is a whole number of repeats, so
    // copying from its start continues the repetition.
    while message.len() < full_len {
        let n = message.len().min(full_len - message.len());
        message.extend_from_within(..n);
    }
    Ok(message)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// Stands in for a hash object and records the length of each update.
    impl LargeDataHash for &mut Vec<usize> {
        fn update(&mut self, data: &[u8]) {
            self.push(data.len());
        }
        fn finalize(self) -> Result<Vec<u8>, DispatchError> {
            Ok(Vec::new())
        }
    }

    fn case(content_bits: u64, full_bits: u64) -> JsonValue {
        crate::json::parse(&format!(
            r#"{{"tcId":1,"largeMsg":{{"content":"A1B2C3","contentLength":{content_bits},"fullLength":{full_bits},"expansionTechnique":"repeating"}}}}"#
        ))
        .unwrap()
    }

    /// 64 MiB and one byte, so pieces of any size up to 64 MiB are seen.
    #[test]
    fn the_message_reaches_the_hash_in_one_update() {
        const LEN: usize = (64 << 20) + 1;
        let mut updates = Vec::new();
        run_case(&case(24, LEN as u64 * 8), &mut updates).unwrap();
        assert_eq!(updates, [LEN]);
    }

    #[test]
    fn a_length_that_is_not_whole_bytes_is_unsupported() {
        for (content_bits, full_bits) in [(24, 17), (17, 24)] {
            let mut updates = Vec::new();
            let result = run_case(&case(content_bits, full_bits), &mut updates);
            assert!(
                matches!(result, Err(DispatchError::Unsupported(_))),
                "contentLength {content_bits}, fullLength {full_bits}: {result:?}"
            );
            assert!(updates.is_empty());
        }
    }

    /// 2^59 bytes is more than a 64-bit process can map, and does not fit
    /// a 32-bit `usize`.
    #[test]
    fn a_message_too_large_for_memory_is_an_error() {
        let mut updates = Vec::new();
        match run_case(&case(24, 1 << 62), &mut updates) {
            Err(DispatchError::Unsupported(why)) => assert!(why.starts_with("LDT: "), "{why}"),
            other => panic!("expected Unsupported, got {other:?}"),
        }
        assert!(updates.is_empty());
    }
}
