//! Control target for [`super::tls13_open_padding`]: the same classes and
//! the same work around the call, to an open that looks for the content type
//! back from the end of the plaintext and stops at the first byte that is not
//! zero. The harness must report it as not constant-time; built only with the
//! `fixture` feature.
//!
//! It decrypts with [`oxicrypt_aes::gcm_decrypt`], which runs the code a
//! record's open runs. The IV of a key's first record is the key's IV value.
//! It has no sequence number, no closed state and no check of the length
//! field, which are the same work for both classes.
//!
//! The scan ends at once in a record without padding, and reads the whole
//! plaintext of one that is padding but for its content type.

use super::tls13_open_padding::{IV, KEY, Open, run_open};
use crate::measure::RunConfig;
use crate::stats::VerdictReport;
use oxicrypt_aes::{GcmKey, ModeError, gcm_decrypt};

/// An open whose scan for the content type stops where it finds it.
fn open_scanning_back(
    key: &mut GcmKey,
    record: &[u8],
    out: &mut [u8],
) -> Result<(u8, usize), ModeError> {
    let (header, body) = record.split_at(5);
    let (ciphertext, tag) = body.split_last_chunk().expect("a record holds a tag");
    gcm_decrypt(key, &IV, header, ciphertext, tag, out)?;
    let at = out
        .iter()
        .rposition(|&byte| byte != 0)
        .expect("a record of this target has a content type");
    Ok((std::mem::take(&mut out[at]), at))
}

/// Measure the open that scans back under the paired-class protocol and
/// return the cropped t-test report.
pub fn run(cfg: &RunConfig) -> VerdictReport {
    let leaky = Open {
        key: GcmKey::new(),
        set: |key| key.set_key(&KEY).expect("GCM key"),
        call: open_scanning_back,
    };
    run_open("tls13_open_padding_leaky", leaky, cfg)
}

#[cfg(test)]
#[test]
fn leaky_open_answers_every_sample() {
    super::start_module();
    let cfg = RunConfig {
        samples: 400,
        warmup: 10,
        seed: 7,
    };
    assert_eq!(run(&cfg).target, "tls13_open_padding_leaky");
}
