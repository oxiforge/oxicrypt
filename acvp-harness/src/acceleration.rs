//! The acceleration setting of a run, and the accelerated implementations
//! that served it.
//!
//! [`take_flag`] reads `--acceleration off|on` for the binary. [`recorded`]
//! runs one vector set and names the implementations that served it, from the
//! served-call counters of the accelerated crates. The status
//! `oxicrypt_module::implementation_status` reports states what is selected,
//! not what ran, so it names no implementation here.
//!
//! # The form of a record
//!
//! A [`Run`] prints as one line of `key=value` pairs:
//!
//! ```text
//! acceleration=on implementations=aes-ni,pclmul
//! acceleration=off implementations=none
//! ```
//!
//! [`Run::to_json`] gives the same as JSON, with the ids of the vector set. A
//! session writes it, for each set that produced a response, to its transcript
//! as the `data` of the event [`RUN_EVENT`], and to the vector set's
//! directory:
//!
//! ```text
//! { "tsId": 42, "vsId": 123, "acceleration": "on", "implementations_served": ["sha-ni"] }
//! ```

use crate::json::{self, JsonValue};
use core::fmt;
use oxicrypt_module::{Acceleration, acceleration};

/// The flag that gives the setting.
pub const FLAG: &str = "--acceleration";

/// The transcript event that carries [`Run::to_json`].
pub const RUN_EVENT: &str = "vector_set_run";

/// The name of an accelerated implementation and its served-call counter.
pub type Counter = (&'static str, fn() -> u64);

/// The counter of each accelerated implementation.
/// `tests/acceleration_evidence.rs` holds the names to the `IMPLEMENTATIONS`
/// lists, and `tools/doc-guard` holds each counter to the module the
/// validated-configuration definition gives for its name.
pub const SERVED: &[Counter] = &[
    ("sha-ni", oxicrypt_sha_accel::sha_ni::served),
    ("keccak-avx2", oxicrypt_keccak_accel::avx2::served),
    ("aes-ni", oxicrypt_aes_accel::aes_ni::served),
    ("pclmul", oxicrypt_aes_accel::pclmul::served),
];

/// Removes [`FLAG`] and its value from `args` and returns the setting, `Off`
/// when the flag is absent.
///
/// # Errors
///
/// What is wrong, when the value is missing or is neither `off` nor `on`, when
/// the flag is given twice, or when an argument only starts with [`FLAG`], as
/// `--acceleration=on` does.
pub fn take_flag(args: &mut Vec<String>) -> Result<Acceleration, String> {
    let mut setting = None;
    while let Some(at) = args.iter().position(|arg| arg.starts_with(FLAG)) {
        let flag = args.remove(at);
        if flag != FLAG {
            return Err(format!(
                "unknown flag {flag:?} (use {FLAG} off or {FLAG} on)"
            ));
        }
        if setting.is_some() {
            return Err(format!("{FLAG} is given twice"));
        }
        if at == args.len() {
            return Err(format!("{FLAG} has no value (valid: off, on)"));
        }
        let value = args.remove(at);
        setting = Some(match value.as_str() {
            "off" => Acceleration::Off,
            "on" => Acceleration::On,
            _ => return Err(format!("unknown {FLAG} value {value:?} (valid: off, on)")),
        });
    }
    Ok(setting.unwrap_or(Acceleration::Off))
}

/// `off` or `on`, as [`FLAG`] takes it.
#[must_use]
pub fn setting_name(setting: Acceleration) -> &'static str {
    match setting {
        Acceleration::Off => "off",
        Acceleration::On => "on",
    }
}

/// How one vector set was computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The module's setting while the set ran.
    pub acceleration: Acceleration,
    /// The accelerated implementations that served a call of the set, in the
    /// order of [`SERVED`].
    pub implementations: Vec<&'static str>,
}

impl Run {
    /// The record of the vector set `vs_id` of the test session `ts_id`. An
    /// id above `i64::MAX` is written as `i64::MAX`.
    #[must_use]
    pub fn to_json(&self, ts_id: u64, vs_id: u64) -> JsonValue {
        let id = |id: u64| JsonValue::Number(i64::try_from(id).unwrap_or(i64::MAX));
        let text = |text: &str| JsonValue::String(text.to_string());
        JsonValue::Object(vec![
            ("tsId".to_string(), id(ts_id)),
            ("vsId".to_string(), id(vs_id)),
            (
                "acceleration".to_string(),
                text(setting_name(self.acceleration)),
            ),
            (
                "implementations_served".to_string(),
                JsonValue::Array(self.implementations.iter().map(|name| text(name)).collect()),
            ),
        ])
    }
}

/// Checks that `record` has the ids of the vector set `vs_id` of the test
/// session `ts_id`, a setting, and names that [`SERVED`] has. It does not
/// check the names against the setting, nor their order or number.
///
/// # Errors
///
/// What is wrong in it.
pub fn check_record(record: &JsonValue, ts_id: u64, vs_id: u64) -> Result<(), String> {
    for (field, due) in [("tsId", ts_id), ("vsId", vs_id)] {
        let found = record.get(field).and_then(JsonValue::as_i64);
        if found.and_then(|id| u64::try_from(id).ok()) != Some(due) {
            return Err(format!("the run record is not of {field} {due}"));
        }
    }
    let setting = record.get("acceleration").and_then(JsonValue::as_str);
    if !matches!(setting, Some("off" | "on")) {
        return Err("the run record states no setting".to_string());
    }
    let names = record
        .get("implementations_served")
        .and_then(JsonValue::as_array)
        .ok_or("the run record has no list of implementations")?;
    for name in names {
        let known = |name: &str| SERVED.iter().any(|(served, _)| *served == name);
        if !name.as_str().is_some_and(known) {
            return Err(format!(
                "the run record names an unknown implementation: {}",
                json::to_pretty_string(name)
            ));
        }
    }
    Ok(())
}

impl fmt::Display for Run {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let served = if self.implementations.is_empty() {
            "none".to_string()
        } else {
            self.implementations.join(",")
        };
        let setting = setting_name(self.acceleration);
        write!(f, "acceleration={setting} implementations={served}")
    }
}

/// Runs `compute`, one vector set, and names the implementations whose counter
/// it moved.
///
/// The counters are the process's: work on another thread at the same time is
/// counted too, and the harness starts none.
pub fn recorded<T>(compute: impl FnOnce() -> T) -> (T, Run) {
    let counts = || -> Vec<u64> { SERVED.iter().map(|(_, served)| served()).collect() };
    let before = counts();
    let out = compute();
    let after = counts();
    let implementations = SERVED
        .iter()
        .zip(before.iter().zip(&after))
        .filter(|(_, (before, after))| before != after)
        .map(|((name, _), _)| *name)
        .collect();
    let run = Run {
        acceleration: acceleration(),
        implementations,
    };
    (out, run)
}

/// The SHA-256 compression, as `oxicrypt_sha::IMPLEMENTATIONS` names it.
const COMPRESSION: &str = "SHA-256 compression";
/// The AES block function, as `oxicrypt_aes::IMPLEMENTATIONS` names it.
const BLOCK: &str = "AES block encryption and decryption";
/// The GHASH multiplication, as `oxicrypt_aes::IMPLEMENTATIONS` names it.
const GHASH: &str = "GHASH multiplication";

/// An ACVP algorithm and mode whose vector sets reach an operation that has
/// accelerated implementations. The operations are named as the
/// `IMPLEMENTATIONS` lists name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reach {
    /// The ACVP algorithm.
    pub algorithm: &'static str,
    /// The ACVP mode, if the algorithm has one.
    pub mode: Option<&'static str>,
    /// The operations that every test group reaches.
    pub always: &'static [&'static str],
    /// The operations that some test groups reach and others do not, by their
    /// test type, hash function, parameter set or direction. A vector set may
    /// hold none of the groups that do.
    pub sometimes: &'static [&'static str],
}

/// An entry whose test groups all reach `operations`.
const fn all_reach(
    algorithm: &'static str,
    mode: Option<&'static str>,
    operations: &'static [&'static str],
) -> Reach {
    Reach {
        algorithm,
        mode,
        always: operations,
        sometimes: &[],
    }
}

/// An entry of which some test groups reach the SHA-256 compression, and the
/// others reach nothing.
const fn some_reach(algorithm: &'static str, mode: Option<&'static str>) -> Reach {
    Reach {
        algorithm,
        mode,
        always: &[],
        sometimes: &[COMPRESSION],
    }
}

/// The algorithms whose vector sets reach an operation with accelerated
/// implementations. A registered algorithm that is not here reaches none.
///
/// Where the server's prompt leaves a key, a nonce, a blinding factor or an
/// OAEP input to the handler, the handler draws it from an `HmacDrbgSha256` of
/// its own, and the set reaches the SHA-256 compression whatever the algorithm
/// under test is: EdDSA key generation is one. That generator is the harness's
/// and not the module's key generation. `handlers::os_entropy` seeds it from
/// the operating system, or for RSA key generation the prompt may give the
/// seed. AES-GCM encryption is the exception: the module seeds the generator
/// that its IV comes from.
///
/// No algorithm reaches the four-way Keccak permutation: `accel-keccak` of
/// `oxicrypt-ml-dsa`, whose matrix expansion calls it, is off in the harness.
///
/// The test `reached_operations_are_those_measured` runs test groups of each
/// algorithm, with each of its hash functions, curves and parameter sets, and
/// compares what served each group.
pub const REACHES: &[Reach] = &[
    all_reach("SHA2-224", None, &[COMPRESSION]),
    all_reach("SHA2-256", None, &[COMPRESSION]),
    all_reach("HMAC-SHA2-224", None, &[COMPRESSION]),
    all_reach("HMAC-SHA2-256", None, &[COMPRESSION]),
    all_reach("ACVP-AES-CBC", None, &[BLOCK]),
    all_reach("ACVP-AES-CCM", None, &[BLOCK]),
    all_reach("ACVP-AES-CTR", None, &[BLOCK]),
    all_reach("ACVP-AES-ECB", None, &[BLOCK]),
    // Encryption draws an IV, and decryption does not.
    Reach {
        algorithm: "ACVP-AES-GCM",
        mode: None,
        always: &[BLOCK, GHASH],
        sometimes: &[COMPRESSION],
    },
    all_reach("ACVP-AES-KW", None, &[BLOCK]),
    all_reach("ACVP-AES-KWP", None, &[BLOCK]),
    all_reach("ACVP-AES-XTS", None, &[BLOCK]),
    all_reach("CMAC-AES", None, &[BLOCK]),
    all_reach("ctrDRBG", None, &[BLOCK]),
    some_reach("hashDRBG", None),
    some_reach("hmacDRBG", None),
    some_reach("KDF", None),
    some_reach("KDA", Some("HKDF")),
    some_reach("PBKDF", None),
    some_reach("TLS-v1.2", Some("KDF")),
    some_reach("TLS-v1.3", Some("KDF")),
    all_reach("ECDSA", Some("keyGen"), &[COMPRESSION]),
    all_reach("ECDSA", Some("sigGen"), &[COMPRESSION]),
    some_reach("ECDSA", Some("sigVer")),
    all_reach("EDDSA", Some("keyGen"), &[COMPRESSION]),
    all_reach("EDDSA", Some("sigGen"), &[COMPRESSION]),
    // An AFT group draws a key pair, and a VAL group supplies the private key.
    some_reach("KAS-ECC-SSC", None),
    some_reach("KAS-FFC-SSC", None),
    all_reach("KTS-IFC", None, &[COMPRESSION]),
    all_reach("RSA", Some("keyGen"), &[COMPRESSION]),
    all_reach("RSA", Some("sigGen"), &[COMPRESSION]),
    some_reach("RSA", Some("sigVer")),
    all_reach("XMSS", Some("sigVer"), &[COMPRESSION]),
    some_reach("SLH-DSA", Some("keyGen")),
    some_reach("SLH-DSA", Some("sigGen")),
    some_reach("SLH-DSA", Some("sigVer")),
    some_reach("LMS", Some("sigVer")),
];
