//! ACVP registration capability builders.
//!
//! These helpers produce the `JsonValue` objects that each handler's
//! `acvp_capabilities()` returns.  The ACVP demo server uses these to
//! generate matching vector sets.
//!
//! Registered handlers declare capabilities via their
//! [`crate::dispatch::AlgorithmHandler::acvp_capabilities`]
//! implementation, which delegates to one of the builder functions in
//! this module.  The transport client collects them into a single
//! registration array for the demo server session.

use crate::json::JsonValue;

fn num(n: i64) -> JsonValue {
    JsonValue::Number(n)
}

fn str_val(s: &str) -> JsonValue {
    JsonValue::String(s.to_string())
}

fn str_array(vals: &[&str]) -> JsonValue {
    JsonValue::Array(vals.iter().map(|v| str_val(v)).collect())
}

fn num_array(vals: &[i64]) -> JsonValue {
    JsonValue::Array(vals.iter().map(|v| num(*v)).collect())
}

fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// A one-entry ACVP range domain.
fn range_domain(min: i64, max: i64, increment: i64) -> JsonValue {
    JsonValue::Array(vec![obj(vec![
        ("min", num(min)),
        ("max", num(max)),
        ("increment", num(increment)),
    ])])
}

fn bool_pair() -> JsonValue {
    JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Bool(false)])
}

/// The `performLargeDataTest` lengths in GiB: every value ACVP allows
/// (`draft-ietf-acvp-sub-sha` §7.2 Table 2, `draft-ietf-acvp-sub-sha3`
/// §7.2 Table 2).
const LARGE_DATA_GIB: [i64; 4] = [1, 2, 4, 8];

/// Build an ACVP registration block for a SHA-3 hash algorithm.
pub fn sha3_capability(algorithm: &str, _digest_bits: i64) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("2.0")),
        ("messageLength", range_domain(0, 65536, 8)),
        ("performLargeDataTest", num_array(&LARGE_DATA_GIB)),
    ])
}

/// Build an ACVP registration block for a SHA-1 or SHA-2 hash
/// algorithm (revision `1.0`, FIPS 180-4).
pub fn sha2_capability(algorithm: &str, _digest_bits: i64) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("messageLength", range_domain(0, 65536, 8)),
        ("performLargeDataTest", num_array(&LARGE_DATA_GIB)),
    ])
}

/// Build an ACVP registration block for a SHAKE XOF algorithm.
/// `outputLen` declares the output-length range the IUT supports.
pub fn shake_capability(algorithm: &str) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("FIPS202")),
        ("messageLength", range_domain(0, 65536, 8)),
        ("outputLen", range_domain(16, 65536, 8)),
    ])
}

/// Build an ACVP registration block for an HMAC algorithm whose full
/// output is `mac_bits` long.
///
/// `keyLen` starts at 112 bits, the shortest HMAC key SP 800-131A Rev. 2
/// §10 approves for MAC generation. The full output is the only `macLen`,
/// written as a literal, as the DRBG lengths are: the demo server refused
/// a DRBG registration whose range had equal minimum and maximum.
pub fn hmac_capability(algorithm: &str, mac_bits: i64) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("keyLen", range_domain(112, 524_288, 8)),
        ("macLen", num_array(&[mac_bits])),
    ])
}

/// Build an ACVP registration block for CMAC-AES.
///
/// `macLen` runs from 64 to 128 bits: `oxicrypt_cmac::CmacKey::set_key`
/// accepts a MAC length of 8 to 16 bytes, the 64-bit floor being the
/// minimum SP 800-38B Appendix A recommends.
pub fn cmac_aes_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("CMAC-AES")),
        ("revision", str_val("1.0")),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                ("direction", str_array(&["gen", "ver"])),
                ("keyLen", num_array(&[128, 192, 256])),
                ("msgLen", range_domain(0, 65536, 8)),
                ("macLen", range_domain(64, 128, 8)),
            ])]),
        ),
    ])
}

/// Build an ACVP registration block for a KMAC algorithm.
///
/// ACVP models KMAC's XOF mode as a per-group `xof: bool` flag on the
/// `KMAC-128` / `KMAC-256` algorithm IDs rather than as separate
/// `KMACXOF-*` algorithm names; the demo server rejects the latter
/// with HTTP 400 `Unable to map KMACXOF-*-1.0 to an internal algorithm
/// id`. The capability advertises both modes (`xof: [false, true]`).
pub fn kmac_capability(algorithm: &str) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("msgLen", range_domain(0, 65536, 8)),
        ("keyLen", range_domain(128, 524_288, 8)),
        ("macLen", range_domain(32, 65536, 8)),
        (
            "xof",
            JsonValue::Array(vec![JsonValue::Bool(false), JsonValue::Bool(true)]),
        ),
    ])
}

/// Build an ACVP registration block for a cSHAKE algorithm.
pub fn cshake_capability(algorithm: &str) -> JsonValue {
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("msgLen", range_domain(0, 65536, 8)),
        ("outputLen", range_domain(16, 65536, 8)),
        ("hexCustomization", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for TupleHash.
///
/// Per `draft-celi-acvp-xof` §5 + §7.2 Table 3, ACVP recognises only
/// `TupleHash-128` and `TupleHash-256` as algorithm names — the XOF
/// mode is selected via the `xof: [true, false]` capability flag and
/// per-group `xof` boolean. There is no `TupleHashXOF-*` algorithm
/// name in the spec.
pub fn tuplehash_capability(algorithm: &str) -> JsonValue {
    // Required fields per `draft-celi-acvp-xof` §7.2 Table 3 and the
    // Appendix A registration example (page 22): `msgLen` and
    // `hexCustomization` are both required for TupleHash. Without both
    // fields the server rejects the registration with HTTP 400 `General
    // exception`.
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("msgLen", range_domain(0, 65536, 8)),
        ("outputLen", range_domain(16, 65536, 8)),
        (
            "xof",
            JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Bool(false)]),
        ),
        ("hexCustomization", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for ParallelHash.
///
/// Per `draft-celi-acvp-xof` §5 + §7.2 Table 3, ACVP recognises only
/// `ParallelHash-128` and `ParallelHash-256` as algorithm names — the
/// XOF mode is selected via the `xof: [true, false]` capability flag
/// and per-group `xof` boolean. There is no `ParallelHashXOF-*`
/// algorithm name in the spec.
pub fn parallelhash_capability(algorithm: &str) -> JsonValue {
    // Required fields per `draft-celi-acvp-xof` §7.2 Table 3 and the
    // Appendix A registration example (page 21): `msgLen` and
    // `hexCustomization` are both required (in addition to
    // ParallelHash's `blockSize`); the server rejects a registration
    // without msgLen and hexCustomization with HTTP 400.
    obj(vec![
        ("algorithm", str_val(algorithm)),
        ("revision", str_val("1.0")),
        ("msgLen", range_domain(0, 65536, 8)),
        ("outputLen", range_domain(16, 65536, 8)),
        (
            "blockSize",
            JsonValue::Array(vec![obj(vec![
                ("min", num(1)),
                ("max", num(128)),
                ("increment", num(1)),
            ])]),
        ),
        (
            "xof",
            JsonValue::Array(vec![JsonValue::Bool(true), JsonValue::Bool(false)]),
        ),
        ("hexCustomization", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for AES-ECB.
pub fn aes_ecb_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-ECB")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
    ])
}

/// Build an ACVP registration block for AES-CBC.
pub fn aes_cbc_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-CBC")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
    ])
}

/// Build an ACVP registration block for AES-CTR.
pub fn aes_ctr_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-CTR")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
        ("payloadLen", range_domain(8, 128, 8)),
        ("incrementalCounter", JsonValue::Bool(true)),
        ("overflowCounter", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for AES-GCM.
pub fn aes_gcm_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-GCM")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
        ("ivLen", num_array(&[96])),
        ("ivGen", str_val("internal")),
        ("ivGenMode", str_val("8.2.2")),
        ("tagLen", num_array(&[128])),
        ("payloadLen", range_domain(0, 65536, 8)),
        ("aadLen", range_domain(0, 65536, 8)),
    ])
}

/// Build an ACVP registration block for AES-CCM.
pub fn aes_ccm_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-CCM")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
        ("payloadLen", range_domain(0, 256, 8)),
        ("ivLen", num_array(&[56, 64, 72, 80, 88, 96, 104])),
        ("tagLen", num_array(&[64, 80, 96, 112, 128])),
        ("aadLen", range_domain(0, 524_288, 8)),
    ])
}

/// Build an ACVP registration block for AES-KW (Key Wrap).
pub fn aes_kw_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-KW")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
        ("kwCipher", str_array(&["cipher", "inverse"])),
        ("payloadLen", range_domain(128, 4096, 64)),
    ])
}

/// Build an ACVP registration block for AES-KWP (Key Wrap with Padding).
pub fn aes_kwp_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-KWP")),
        ("revision", str_val("1.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 192, 256])),
        ("kwCipher", str_array(&["cipher", "inverse"])),
        ("payloadLen", range_domain(8, 4096, 8)),
    ])
}

/// Build an ACVP registration block for AES-XTS.
///
/// `keyLen` is the size of each of the two AES keys. Each payload is one
/// data unit, so `dataUnitLenMatchesPayload` is true and no `dataUnitLen`
/// is registered.
pub fn aes_xts_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ACVP-AES-XTS")),
        ("revision", str_val("2.0")),
        ("direction", str_array(&["encrypt", "decrypt"])),
        ("keyLen", num_array(&[128, 256])),
        ("payloadLen", range_domain(128, 65536, 8)),
        ("tweakMode", str_array(&["hex", "number"])),
        ("dataUnitLenMatchesPayload", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for CTR_DRBG.
pub fn ctr_drbg_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ctrDRBG")),
        ("revision", str_val("1.0")),
        ("predResistanceEnabled", bool_pair()),
        ("reseedImplemented", JsonValue::Bool(true)),
        (
            "capabilities",
            JsonValue::Array(vec![
                // Only the derivation-function form is registered: the
                // form without it is a testing interface. Entropy = seedlen (security
                // strength + AES blocklen) for every entry. The module
                // refuses a nonce shorter than half the security
                // strength, so nonceLen is that minimum: 64, 96 and 128
                // bits. NIST's sample vector set carries non-empty
                // nonces for derFunc groups, so the server generates
                // them.
                ctr_drbg_mode_entry("AES-128", true, 256, 64),
                ctr_drbg_mode_entry("AES-192", true, 320, 96),
                ctr_drbg_mode_entry("AES-256", true, 384, 128),
            ]),
        ),
    ])
}

/// Build a single ctrDRBG mode entry with its per-(mode, derFunc) domain
/// fields. Entropy is seedlen (SP 800-90A Rev. 1 Table 3 sets
/// security_strength as the minimum with a derivation function); the
/// nonce is half the security strength, the §8.6.7 minimum. Both are
/// constrained by the demo server's per-mode validation.
///
/// Only the derivation-function form is registered, so `der_func` is
/// `true` at every call site. The parameter stays because the
/// registration must still carry an explicit `derFuncEnabled` field.
fn ctr_drbg_mode_entry(mode: &str, der_func: bool, entropy_len: i64, nonce_len: i64) -> JsonValue {
    obj(vec![
        ("mode", str_val(mode)),
        // The registration field is `derFuncEnabled`; `derFunc` is the name
        // the server uses in the test groups it sends back. A registration
        // carrying `derFunc` is read as derivation function disabled.
        ("derFuncEnabled", JsonValue::Bool(der_func)),
        // Fixed values use num_array to produce `[N]`;
        // ranges use range_domain. The server enforces strict min < max
        // on range objects, so single-value entries must use the array
        // form.
        ("entropyInputLen", num_array(&[entropy_len])),
        ("nonceLen", num_array(&[nonce_len])),
        ("persoStringLen", range_domain(0, 256, 8)),
        ("additionalInputLen", range_domain(0, 256, 8)),
        ("returnedBitsLen", num(256)),
    ])
}

/// Build an ACVP registration block for Hash_DRBG.
///
/// The hashDRBG entropy is the SP 800-90A Rev. 1 Table 2 minimum,
/// security_strength (256 for each hash), and the nonce is the §8.6.7
/// minimum, half of it (128).
pub fn hash_drbg_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("hashDRBG")),
        ("revision", str_val("1.0")),
        ("predResistanceEnabled", bool_pair()),
        ("reseedImplemented", JsonValue::Bool(true)),
        (
            "capabilities",
            JsonValue::Array(vec![
                // Per-mode `returnedBitsLen` equals the hash outlen
                // (= per-mode minimum) per draft-vassilev-acvp-drbg
                // Table 4: SHA2-256 → 256, SHA2-384 → 384, SHA2-512 → 512.
                hash_drbg_mode_entry("SHA2-256", 256, 128, 256),
                hash_drbg_mode_entry("SHA2-384", 256, 128, 384),
                hash_drbg_mode_entry("SHA2-512", 256, 128, 512),
            ]),
        ),
    ])
}

/// Build a single hashDRBG / hmacDRBG mode entry with per-mode domain
/// fields. Hash/HMAC DRBGs do not have a derFunc concept — entropy
/// compression is intrinsic to the algorithm.
fn hash_drbg_mode_entry(
    mode: &str,
    entropy_len: i64,
    nonce_len: i64,
    returned_bits_len: i64,
) -> JsonValue {
    obj(vec![
        ("mode", str_val(mode)),
        ("entropyInputLen", num_array(&[entropy_len])),
        ("nonceLen", num_array(&[nonce_len])),
        ("persoStringLen", range_domain(0, 256, 8)),
        ("additionalInputLen", range_domain(0, 256, 8)),
        ("returnedBitsLen", num(returned_bits_len)),
    ])
}

/// Build an ACVP registration block for HMAC_DRBG, with the entropy and
/// nonce values of [`hash_drbg_capability`].
pub fn hmac_drbg_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("hmacDRBG")),
        ("revision", str_val("1.0")),
        ("predResistanceEnabled", bool_pair()),
        ("reseedImplemented", JsonValue::Bool(true)),
        (
            "capabilities",
            JsonValue::Array(vec![
                // Per-mode `returnedBitsLen` equals the hash outlen
                // (= per-mode minimum) per draft-vassilev-acvp-drbg
                // Table 4: SHA2-256 → 256, SHA2-384 → 384, SHA2-512 → 512.
                hash_drbg_mode_entry("SHA2-256", 256, 128, 256),
                hash_drbg_mode_entry("SHA2-384", 256, 128, 384),
                hash_drbg_mode_entry("SHA2-512", 256, 128, 512),
            ]),
        ),
    ])
}

/// Build an ACVP registration block for KDA-HKDF (SP 800-56C Rev 2).
///
/// `macSaltMethods`, `encoding`, and (when `usesHybridSharedSecret:
/// true`) `auxSharedSecretLen` are required by the demo server per
/// draft-celi-acvp-kda-1.0. SP 800-56C Rev. 2 §5.1 specifies the salt
/// and FixedInfo, and §2 the hybrid shared secret `Z′ = Z || T`, where
/// `T` is the auxiliary shared secret.
pub fn kda_hkdf_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("KDA")),
        ("mode", str_val("HKDF")),
        ("revision", str_val("Sp800-56Cr2")),
        (
            "hmacAlg",
            str_array(&[
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512/224",
                "SHA2-512/256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
            ]),
        ),
        ("macSaltMethods", str_array(&["default", "random"])),
        ("encoding", str_array(&["concatenation"])),
        ("z", range_domain(224, 65536, 8)),
        ("auxSharedSecretLen", range_domain(112, 65536, 8)),
        ("l", num(2048)),
        ("fixedInfoPattern", str_val("uPartyInfo||vPartyInfo||l")),
        ("usesHybridSharedSecret", JsonValue::Bool(true)),
    ])
}

/// Build an ACVP registration block for SP 800-108r1 KBKDF.
///
/// Counter mode registers a 32-bit counter before the fixed data, the
/// only width its dispatch arm accepts. Feedback and double-pipeline
/// mode register that form and the counterless form (`fixedDataOrder`
/// `"none"`, `counterLength` 0), which is the form the public `derive`
/// functions compute. Feedback registers no empty IV, because the public
/// feedback function refuses an IV whose length is not the PRF output
/// length.
pub fn kbkdf_capability() -> JsonValue {
    let mut feedback = kbkdf_mode_fields("feedback", &["none", "before fixed data"], &[0, 32]);
    feedback.push(("supportsEmptyIv", JsonValue::Bool(false)));
    feedback.push(("requiresEmptyIv", JsonValue::Bool(false)));
    obj(vec![
        ("algorithm", str_val("KDF")),
        ("revision", str_val("1.0")),
        (
            "capabilities",
            JsonValue::Array(vec![
                obj(kbkdf_mode_fields("counter", &["before fixed data"], &[32])),
                obj(feedback),
                obj(kbkdf_mode_fields(
                    "double pipeline iteration",
                    &["none", "before fixed data"],
                    &[0, 32],
                )),
            ]),
        ),
    ])
}

/// The fields of one KBKDF iteration-mode capability entry.
///
/// `fixedDataOrder` maps to the per-prompt `counterLocation`. The demo
/// server refuses a mode without it with HTTP 400
/// `KDF-1.0: No Data Orders supplied.`
fn kbkdf_mode_fields(
    kdf_mode: &str,
    fixed_data_orders: &[&str],
    counter_lengths: &[i64],
) -> Vec<(&'static str, JsonValue)> {
    vec![
        ("kdfMode", str_val(kdf_mode)),
        (
            "macMode",
            str_array(&[
                "HMAC-SHA-1",
                "HMAC-SHA2-224",
                "HMAC-SHA2-256",
                "HMAC-SHA2-384",
                "HMAC-SHA2-512",
                "HMAC-SHA2-512/224",
                "HMAC-SHA2-512/256",
                "HMAC-SHA3-224",
                "HMAC-SHA3-256",
                "HMAC-SHA3-384",
                "HMAC-SHA3-512",
            ]),
        ),
        ("counterLength", num_array(counter_lengths)),
        ("supportedLengths", range_domain(8, 4096, 8)),
        ("fixedDataOrder", str_array(fixed_data_orders)),
    ]
}

/// Build an ACVP registration block for TLS v1.2 KDF (RFC 7627 EMS).
pub fn tls12_kdf_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("TLS-v1.2")),
        ("mode", str_val("KDF")),
        ("revision", str_val("RFC7627")),
        ("hashAlg", str_array(&["SHA2-256", "SHA2-384", "SHA2-512"])),
    ])
}

/// Build an ACVP registration block for TLS v1.3 KDF (RFC 8446).
///
/// Capability shape per `draft-hammett-acvp-kdf-tls-v1.3` §7.3.2.
pub fn tls13_kdf_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("TLS-v1.3")),
        ("mode", str_val("KDF")),
        ("revision", str_val("RFC8446")),
        ("hmacAlg", str_array(&["SHA2-256", "SHA2-384"])),
        ("runningMode", str_array(&["DHE", "PSK", "PSK-DHE"])),
    ])
}

/// Build an ACVP registration block for PBKDF (SP 800-132).
///
/// ACVP nests the per-instantiation parameter set under a
/// `capabilities: [{...}]` array — same shape as KBKDF (see
/// `kbkdf_capability` above). The top level only carries `algorithm`
/// and `revision`; the demo server rejects a flat top-level shape
/// with HTTP 400 `PBKDF-1.0: No Capabilities supplied.`
///
/// The `iterationCount` and `passwordLen` minimums are the public
/// `derive` function's: it refuses fewer than 1,000 iterations and a
/// password shorter than 10 bytes.
pub fn pbkdf_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("PBKDF")),
        ("revision", str_val("1.0")),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                (
                    "hmacAlg",
                    str_array(&[
                        "SHA-1",
                        "SHA2-224",
                        "SHA2-256",
                        "SHA2-384",
                        "SHA2-512",
                        "SHA2-512/224",
                        "SHA2-512/256",
                        "SHA3-224",
                        "SHA3-256",
                        "SHA3-384",
                        "SHA3-512",
                    ]),
                ),
                ("iterationCount", range_domain(1000, 10000, 1)),
                ("keyLen", range_domain(112, 4096, 8)),
                ("passwordLen", range_domain(10, 128, 1)),
                ("saltLen", range_domain(128, 4096, 8)),
            ])]),
        ),
    ])
}

/// Build an ACVP registration block for RSA / sigVer.
pub fn rsa_sigver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("FIPS186-5")),
        ("pubExpMode", str_val("fixed")),
        ("fixedPubExp", str_val("010001")),
        (
            "capabilities",
            JsonValue::Array(vec![
                rsa_sigver_sigtype("pkcs1v1.5"),
                rsa_sigver_sigtype("pss"),
            ]),
        ),
    ])
}

/// Build one RSA sigVer sigType capability entry.
///
/// Two shape rules differ by sigType per `draft-celi-acvp-rsa §7.7.3`
/// Table 11 + the §7.7.3 NOTE block:
///
/// - `saltLen` SHALL only appear inside a `hashPair` entry when
///   `sigType == "pss"`. PKCS#1 v1.5 (RFC 8017 §8.2 / §9.2) is
///   deterministic padding with no salt; the ACVP server rejects
///   registrations carrying `saltLen` on a pkcs1v1.5 sigType with
///   HTTP 400 `SaltLen may not be included within a HashPair for
///   the Pkcs1v15 signature type`.
/// - `maskFunction` is REQUIRED for PSS (RFC 8017 §8.1 / §9.1
///   mandates MGF; FIPS 186-5 §5.4.1 permits MGF1, SHAKE128 or SHAKE256)
///   and is "only valid for PSS". ACVP advertises it as a per-modulo
///   property field alongside `modulo` + `hashPair` (per the §7.7.3
///   example registration on page 33). Valid values are "any subset of"
///   `{"mgf1", "shake-128", "shake-256"}` per Table 11; only
///   `"mgf1"` is advertised.
///
/// The salt of each hash has the hash's length, the only one the module
/// verifies.
fn rsa_sigver_sigtype(sig_type: &str) -> JsonValue {
    let is_pss = sig_type == "pss";
    let hash_pairs = [("SHA2-256", 32), ("SHA2-384", 48), ("SHA2-512", 64)].map(|(hash, salt)| {
        let mut fields = vec![("hashAlg", str_val(hash))];
        if is_pss {
            fields.push(("saltLen", num(salt)));
        }
        obj(fields)
    });
    let hash_pairs = JsonValue::Array(hash_pairs.to_vec());
    let property_for = |modulo_bits: i64| -> JsonValue {
        let mut fields: Vec<(&str, JsonValue)> = vec![("modulo", num(modulo_bits))];
        if is_pss {
            fields.push(("maskFunction", str_array(&["mgf1"])));
        }
        fields.push(("hashPair", hash_pairs.clone()));
        obj(fields)
    };
    obj(vec![
        ("sigType", str_val(sig_type)),
        (
            "properties",
            JsonValue::Array(vec![
                property_for(2048),
                property_for(3072),
                property_for(4096),
            ]),
        ),
    ])
}

/// Build an ACVP registration block for RSA / sigGen.
pub fn rsa_siggen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("sigGen")),
        ("revision", str_val("FIPS186-5")),
        (
            "capabilities",
            JsonValue::Array(vec![
                rsa_siggen_sigtype("pkcs1v1.5"),
                rsa_siggen_sigtype("pss"),
            ]),
        ),
    ])
}

/// Build one RSA sigGen sigType capability entry.
///
/// Same sigType-conditional shape as `rsa_sigver_sigtype` — sigGen
/// Table 8 (page 22) mirrors sigVer Table 11 (page 31) per
/// `draft-celi-acvp-rsa §7.6.2` / `§7.7.3`:
/// - `saltLen` PSS-only (Table 8 NOTE: "SHALL only be present if the
///   'sigType' is 'pss'")
/// - `maskFunction` PSS-only, valid values `{"mgf1", "shake-128",
///   "shake-256"}`; only `"mgf1"` is advertised
/// - Per-modulo properties carry the maskFunction sibling field, not
///   the sigType-level entry (per the §7.6.2 example on page 24).
fn rsa_siggen_sigtype(sig_type: &str) -> JsonValue {
    let is_pss = sig_type == "pss";
    let hash_pair = if is_pss {
        obj(vec![("hashAlg", str_val("SHA2-256")), ("saltLen", num(32))])
    } else {
        obj(vec![("hashAlg", str_val("SHA2-256"))])
    };
    let hash_pairs = JsonValue::Array(vec![hash_pair]);
    let property_for = |modulo_bits: i64| -> JsonValue {
        let mut fields: Vec<(&str, JsonValue)> = vec![("modulo", num(modulo_bits))];
        if is_pss {
            fields.push(("maskFunction", str_array(&["mgf1"])));
        }
        fields.push(("hashPair", hash_pairs.clone()));
        obj(fields)
    };
    obj(vec![
        ("sigType", str_val(sig_type)),
        (
            "properties",
            JsonValue::Array(vec![
                property_for(2048),
                property_for(3072),
                property_for(4096),
            ]),
        ),
    ])
}

/// Build an ACVP registration block for RSA / keyGen / FIPS186-5.
///
/// Shape per `draft-celi-acvp-rsa §7.5.1` Table 6 and the §7.5
/// example registration (page 17):
///
/// - **`randPQ`** is a per-capability required field. Only
///   `"probable"` (FIPS 186-5 §A.1.3 / §B.3.1) is advertised, because a
///   capability advertises only what its handler serves.
/// - **`primeTest`** valid values per Table 6 are
///   `{"2pow100", "2powSecStr"}` (the FIPS186-4
///   `"tblC2"`/`"tblC3"` naming is NOT valid for FIPS186-5 and the
///   server rejects it). `"2pow100"` is advertised: the FIPS 186-5
///   Table B.1 round counts for error ≤ 2^-100.
/// - **`capabilities`** array wraps each `(randPQ, properties)` group;
///   with `properties` inlined at the top level (no `capabilities`
///   wrapper, no `randPQ`) the server emits no prompts and
///   registration produces an empty vector set.
/// - **`keyFormat = "crt"`** — the handler answers with the CRT tuple
///   `(n, d, p, q, dP, dQ, qInv)`, so only CRT is advertised.
pub fn rsa_keygen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("FIPS186-5")),
        ("infoGeneratedByServer", JsonValue::Bool(false)),
        ("pubExpMode", str_val("fixed")),
        ("fixedPubExp", str_val("010001")),
        ("keyFormat", str_val("crt")),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                ("randPQ", str_val("probable")),
                (
                    "properties",
                    JsonValue::Array(vec![
                        obj(vec![
                            ("modulo", num(2048)),
                            ("primeTest", str_array(&["2pow100"])),
                        ]),
                        obj(vec![
                            ("modulo", num(3072)),
                            ("primeTest", str_array(&["2pow100"])),
                        ]),
                        obj(vec![
                            ("modulo", num(4096)),
                            ("primeTest", str_array(&["2pow100"])),
                        ]),
                    ]),
                ),
            ])]),
        ),
    ])
}

/// Build an ACVP registration block for RSA / OAEP / RFC8017.
///
/// The ACVTS catalog does not register `RSA / OAEP / RFC8017` as a
/// standalone service; OAEP testing is filed under
/// `KTS-IFC / — / Sp800-56Br2` ([`kts_ifc_capability`]).
pub fn rsa_oaep_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("OAEP")),
        ("revision", str_val("RFC8017")),
        ("pubExpMode", str_val("fixed")),
        ("fixedPubExp", str_val("010001")),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                ("modulo", num(2048)),
                ("hashAlg", str_array(&["SHA2-256"])),
            ])]),
        ),
    ])
}

/// Build an ACVP registration block for RSA / decryptionPrimitive / Sp800-56Br2.
///
/// Per `draft-celi-acvp-rsa §7.10` (page 38): `modulo` is a REQUIRED
/// top-level array advertising supported moduli (subset of
/// `{2048, 3072, 4096}`); the server rejects a registration without
/// it with HTTP 400 `No modulo supplied`.
/// `[2048]` alone is advertised, the modulus the handler serves.
pub fn rsa_decprim_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("decryptionPrimitive")),
        ("revision", str_val("Sp800-56Br2")),
        ("pubExpMode", str_val("fixed")),
        ("fixedPubExp", str_val("010001")),
        ("keyFormat", str_array(&["standard", "crt"])),
        ("modulo", num_array(&[2048])),
    ])
}

/// Build an ACVP registration block for RSA / signaturePrimitive / 2.0.
///
/// Per `draft-celi-acvp-rsa §7.8` Table 13 (page 36): `modulo` is a
/// REQUIRED top-level array advertising supported moduli (subset of
/// `{2048, 3072, 4096}`); the server rejects a registration without
/// it with HTTP 400 `No modulo supplied`.
/// `[2048]` alone is advertised, the modulus the handler serves.
pub fn rsa_sigprim_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("RSA")),
        ("mode", str_val("signaturePrimitive")),
        ("revision", str_val("2.0")),
        ("pubExpMode", str_val("fixed")),
        ("fixedPubExp", str_val("010001")),
        ("keyFormat", str_array(&["standard", "crt"])),
        ("modulo", num_array(&[2048])),
    ])
}

/// Build an ACVP registration block for ECDSA / sigVer.
///
/// Each capability block declares one (curve, hashAlg) pair
/// that the module implements (P-256
/// with SHA2-256, P-384 with SHA2-384). A single-block form
/// `curve: [P-256, P-384] × hashAlg: [SHA2-256, SHA2-384]` would
/// declare the cross product and prompt the demo server to
/// generate test cases for all four combinations, including the
/// cross-pairs (P-256, SHA2-384) and (P-384, SHA2-256) that the
/// handler does not serve.
pub fn ecdsa_sigver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ECDSA")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("FIPS186-5")),
        (
            "capabilities",
            JsonValue::Array(vec![
                obj(vec![
                    ("curve", str_array(&["P-256"])),
                    ("hashAlg", str_array(&["SHA2-256"])),
                ]),
                obj(vec![
                    ("curve", str_array(&["P-384"])),
                    ("hashAlg", str_array(&["SHA2-384"])),
                ]),
            ]),
        ),
    ])
}

/// Build an ACVP registration block for ECDSA / keyVer.
pub fn ecdsa_keyver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ECDSA")),
        ("mode", str_val("keyVer")),
        ("revision", str_val("FIPS186-5")),
        ("curve", str_array(&["P-256", "P-384"])),
    ])
}

/// Build an ACVP registration block for ECDSA / sigGen.
///
/// As [`ecdsa_sigver_capability`]: one capability block per (curve, hashAlg)
/// pair that the module implements, (P-256, SHA2-256) and (P-384, SHA2-384).
pub fn ecdsa_siggen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ECDSA")),
        ("mode", str_val("sigGen")),
        ("revision", str_val("FIPS186-5")),
        (
            "capabilities",
            JsonValue::Array(vec![
                obj(vec![
                    ("curve", str_array(&["P-256"])),
                    ("hashAlg", str_array(&["SHA2-256"])),
                ]),
                obj(vec![
                    ("curve", str_array(&["P-384"])),
                    ("hashAlg", str_array(&["SHA2-384"])),
                ]),
            ]),
        ),
        ("componentTest", JsonValue::Bool(false)),
    ])
}

/// Build an ACVP registration block for ECDSA / keyGen.
pub fn ecdsa_keygen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ECDSA")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("FIPS186-5")),
        ("curve", str_array(&["P-256", "P-384"])),
        ("secretGenerationMode", str_array(&["testing candidates"])),
    ])
}

/// Build an ACVP registration block for EDDSA / sigVer.
pub fn eddsa_sigver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("EDDSA")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("1.0")),
        ("curve", str_array(&["ED-25519"])),
        ("pure", JsonValue::Bool(true)),
        ("preHash", JsonValue::Bool(false)),
    ])
}

/// Build an ACVP registration block for EDDSA / keyVer.
pub fn eddsa_keyver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("EDDSA")),
        ("mode", str_val("keyVer")),
        ("revision", str_val("1.0")),
        ("curve", str_array(&["ED-25519"])),
    ])
}

/// Build an ACVP registration block for EDDSA / sigGen.
pub fn eddsa_siggen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("EDDSA")),
        ("mode", str_val("sigGen")),
        ("revision", str_val("1.0")),
        ("curve", str_array(&["ED-25519"])),
        ("pure", JsonValue::Bool(true)),
        ("preHash", JsonValue::Bool(false)),
    ])
}

/// Build an ACVP registration block for EDDSA / keyGen.
pub fn eddsa_keygen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("EDDSA")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("1.0")),
        ("curve", str_array(&["ED-25519"])),
    ])
}

/// Build an ACVP registration block for KAS-ECC-SSC.
///
/// The ACVTS demo algorithm catalog registers `KAS-ECC-SSC` with
/// **no mode field** under revision `Sp800-56Ar3` — unlike `KAS-ECC`,
/// which carries `mode: "CDH-Component"`. The server
/// constructs its lookup key by concatenating
/// `algorithm-mode-revision`; sending `mode: "Component"` produces
/// `KAS-ECC-SSC-Component-Sp800-56Ar3`, which doesn't exist in the
/// catalog and is rejected with HTTP 400 `Unable to map ... to an
/// internal algorithm id`. The actual entry is
/// `KAS-ECC-SSC-Sp800-56Ar3` (no mode segment).
pub fn kas_ecc_ssc_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("KAS-ECC-SSC")),
        ("revision", str_val("Sp800-56Ar3")),
        (
            "scheme",
            obj(vec![(
                "ephemeralUnified",
                obj(vec![("kasRole", str_array(&["initiator", "responder"]))]),
            )]),
        ),
        (
            "domainParameterGenerationMethods",
            str_array(&["P-256", "P-384"]),
        ),
    ])
}

/// Build an ACVP registration block for KAS-FFC-SSC.
///
/// The ACVTS demo algorithm catalog registers `KAS-FFC-SSC` with
/// **no mode field** under revision `Sp800-56Ar3` — paralleling the
/// `KAS-ECC-SSC` entry, and unlike `KAS-FFC`, which carries
/// `mode: "Component"`. The server
/// constructs its lookup key by concatenating
/// `algorithm-mode-revision`; sending `mode: "Component"` would
/// produce `KAS-FFC-SSC-Component-Sp800-56Ar3` which doesn't exist
/// in the catalog. The actual entry is `KAS-FFC-SSC-Sp800-56Ar3`
/// (no mode segment).
///
/// Spec ground truth: `draft-hammett-acvp-kas-ssc-ffc` §7.3 Table 3
/// (Registration Properties) lists `algorithm`, `revision`,
/// `prereqVals`, `scheme`, `domainParameterGenerationMethods`,
/// `hashFunctionZ` — no `mode` property. The §7.4 Registration
/// Example likewise omits any `mode` field.
///
/// `domainParameterGenerationMethods` advertises **`MODP-3072`**
/// only. Per spec §7.3.2 the recognized identifiers are the fixed-
/// prime groups (`MODP-2048..8192`, `ffdhe2048..8192`) and the
/// per-group-supplied-primes methods (`FB`, `FC`). The handler serves
/// RFC 3526 Group 15, the 3072-bit MODP group, and takes no per-group
/// `p`/`q`/`g`, so `FB`/`FC` are not advertised.
pub fn kas_ffc_ssc_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("KAS-FFC-SSC")),
        ("revision", str_val("Sp800-56Ar3")),
        (
            "scheme",
            obj(vec![(
                "dhEphem",
                obj(vec![("kasRole", str_array(&["initiator", "responder"]))]),
            )]),
        ),
        (
            "domainParameterGenerationMethods",
            str_array(&["MODP-3072"]),
        ),
    ])
}

/// Build an ACVP registration block for KTS-IFC (RSAES-OAEP key
/// transport under SP 800-56Br2 §7.2.2, the KTS-OAEP-basic scheme of
/// §9.2.3).
///
/// The ACVTS demo algorithm catalog registers `KTS-IFC` with **no
/// mode field** under revision `Sp800-56Br2`, paralleling the
/// `KAS-{ECC,FFC}-SSC` entries. The server's lookup key is
/// `KTS-IFC-Sp800-56Br2`; sending a mode segment would mis-key.
///
/// Spec ground truth: `draft-hammett-acvp-kas-ifc` §7.3 Table 3
/// (Capabilities JSON Values) — required values are `algorithm`,
/// `revision`, `keyGenerationMethods`, `modulo`, `scheme`;
/// `fixedPubExp` REQUIRED when any `rsakpg1-*` method is advertised.
/// §7.7.1.2 ktsMethod properties (Table 19 at §9.1.2) — `hashAlgs`
/// REQUIRED, `associatedDataPattern` and `encoding` optional;
/// `supportsNullAssociatedData` signals empty-AD support. §7.9
/// carries the canonical KTS-IFC registration example.
///
/// Scope: **`KTS-OAEP-basic` only** (the form without
/// Party_V-confirmation MAC), moduli 2048/3072/4096, SHA-256 and empty
/// associated data. Empty label maps to
/// `supportsNullAssociatedData: true` with empty
/// `associatedDataPattern`.
///
/// `l = 256` bits = 32 bytes — within OAEP-SHA256 capacity
/// (k - 2*hLen - 2 = 190 bytes at 2048-bit RSA) and at least the
/// §7.7.1 Table 4 minimum of 128 bits without key confirmation. The
/// MAC-confirmation variant (`KTS-OAEP-Party_V-confirmation`) and
/// other `l` widths and hash algorithms are not registered.
///
/// `prereqVals` is omitted; the ACVTS demo server accepts that.
pub fn kts_ifc_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("KTS-IFC")),
        ("revision", str_val("Sp800-56Br2")),
        ("iutId", str_val("CAFECAFE")),
        ("keyGenerationMethods", str_array(&["rsakpg1-basic"])),
        ("modulo", num_array(&[2048, 3072, 4096])),
        ("fixedPubExp", str_val("010001")),
        (
            "scheme",
            obj(vec![(
                "KTS-OAEP-basic",
                obj(vec![
                    ("kasRole", str_array(&["initiator", "responder"])),
                    (
                        "ktsMethod",
                        obj(vec![
                            ("hashAlgs", str_array(&["SHA2-256"])),
                            ("supportsNullAssociatedData", JsonValue::Bool(true)),
                            ("associatedDataPattern", str_val("")),
                            ("encoding", str_array(&["concatenation"])),
                        ]),
                    ),
                    ("l", num(256)),
                ]),
            )]),
        ),
    ])
}

/// Build an ACVP registration block for ML-KEM / keyGen / FIPS203.
///
/// Cap shape mirrors `draft-celi-acvp-ml-kem §7.3.1`. Advertises all
/// three FIPS 203 parameter sets — ML-KEM-512 (k=2), ML-KEM-768 (k=3),
/// and ML-KEM-1024 (k=4). The per-group `parameterSet` field selects
/// the variant a test group exercises.
pub fn ml_kem_keygen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ML-KEM")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("FIPS203")),
        (
            "parameterSets",
            str_array(&["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]),
        ),
    ])
}

/// Build an ACVP registration block for ML-KEM / encapDecap / FIPS203.
///
/// Cap shape mirrors `draft-celi-acvp-ml-kem §7.3.2`. Advertises all
/// three FIPS 203 parameter sets. One `encapDecap` mode covers four
/// `functions`: `encapsulation` and `decapsulation`, and the two input
/// checks, `encapsulationKeyCheck` (the FIPS 203 §7.2 modulus check on
/// `ek`) and `decapsulationKeyCheck` (the FIPS 203 §7.3 hash check on
/// `dk`).
pub fn ml_kem_encapdecap_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ML-KEM")),
        ("mode", str_val("encapDecap")),
        ("revision", str_val("FIPS203")),
        (
            "parameterSets",
            str_array(&["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]),
        ),
        (
            "functions",
            str_array(&[
                "encapsulation",
                "decapsulation",
                "encapsulationKeyCheck",
                "decapsulationKeyCheck",
            ]),
        ),
    ])
}

/// Build an ACVP registration block for ML-DSA / keyGen / FIPS204.
///
/// Cap shape mirrors `draft-celi-acvp-ml-dsa §7.3.1`. All three
/// FIPS 204 §4 Table 1 parameter sets (`ML-DSA-44`, `ML-DSA-65`,
/// `ML-DSA-87`) are advertised.
pub fn ml_dsa_keygen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ML-DSA")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("FIPS204")),
        (
            "parameterSets",
            str_array(&["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]),
        ),
    ])
}

/// Build an ACVP registration block for ML-DSA / sigGen / FIPS204.
///
/// Fields follow `draft-celi-acvp-ml-dsa` §7.4, Tables 6 and 7, which
/// describe revision `FIPS204-tr1`. This block is revision `FIPS204`
/// and applies those tables without `keyFormats`: `FIPS204-tr1` adds
/// the `seed` key format, in which a test case supplies the seed in
/// place of the expanded `sk` (Table 14), and the handler signs with
/// an expanded `sk` only. A group with `keyFormat: "seed"` is refused.
///
/// The registered fields:
/// - `deterministic: [true]`: both interfaces sign with the
///   deterministic variant, `rnd` set to 32 zero bytes (FIPS 204
///   §3.4).
/// - `signatureInterfaces: ["internal", "external"]`: an `internal`
///   group drives `sign_internal`, FIPS 204 §6.2 Algorithm 7, with
///   `M'` equal to the vector's message; an `external` group drives
///   the public `sign`, FIPS 204 §5.2 Algorithm 2, with the vector's
///   message and context.
/// - `preHash: ["pure"]`: the external interface is ML-DSA only.
///   HashML-DSA (FIPS 204 §5.4) is not implemented, so `hashAlgs` is
///   not registered.
/// - `externalMu: [false]`: an internal group supplies the message,
///   and the module computes mu (FIPS 204 Algorithm 7 line 6).
/// - `messageLength`: 8 to 65536 bits in steps of 8.
/// - `contextLength`: 0 to 2040 bits in steps of 8, which is 0 to 255
///   bytes, the FIPS 204 §5.2 bound on `ctx`. Table 7 states the
///   domain in bits, as it does `messageLength`.
pub fn ml_dsa_siggen_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ML-DSA")),
        ("mode", str_val("sigGen")),
        ("revision", str_val("FIPS204")),
        (
            "deterministic",
            JsonValue::Array(vec![JsonValue::Bool(true)]),
        ),
        ("signatureInterfaces", str_array(&["internal", "external"])),
        ("preHash", str_array(&["pure"])),
        ("externalMu", JsonValue::Array(vec![JsonValue::Bool(false)])),
        ("capabilities", ml_dsa_signature_capabilities()),
    ])
}

/// Build an ACVP registration block for ML-DSA / sigVer / FIPS204.
///
/// Fields follow `draft-celi-acvp-ml-dsa` §7.5, Tables 8 and 9, with
/// the values and reasons of [`ml_dsa_siggen_capability`]: an
/// `external` group drives the public `verify`, FIPS 204 §5.3
/// Algorithm 3, and an `internal` group drives `verify_internal`,
/// FIPS 204 §6.3 Algorithm 8. Table 8 has no `deterministic` property.
pub fn ml_dsa_sigver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("ML-DSA")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("FIPS204")),
        ("signatureInterfaces", str_array(&["internal", "external"])),
        ("preHash", str_array(&["pure"])),
        ("externalMu", JsonValue::Array(vec![JsonValue::Bool(false)])),
        ("capabilities", ml_dsa_signature_capabilities()),
    ])
}

/// The `capabilities` array of the ML-DSA sigGen and sigVer blocks
/// (`draft-celi-acvp-ml-dsa` Tables 7 and 9). Both length domains are
/// in bits.
fn ml_dsa_signature_capabilities() -> JsonValue {
    JsonValue::Array(vec![obj(vec![
        (
            "parameterSets",
            str_array(&["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]),
        ),
        ("messageLength", range_domain(8, 65536, 8)),
        ("contextLength", range_domain(0, 2040, 8)),
    ])])
}

/// FIPS 205 §11 Table 2 — canonical names for the 12 SLH-DSA parameter
/// sets oxicrypt-slh-dsa builds. SHA-2 family (128/192/256, s/f
/// variants) then SHAKE family.
pub(crate) const SLH_DSA_PARAMSETS: &[&str] = &[
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHAKE-128s",
    "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s",
    "SLH-DSA-SHAKE-192f",
    "SLH-DSA-SHAKE-256s",
    "SLH-DSA-SHAKE-256f",
];

/// Returns `true` iff `name` is one of the 12 FIPS 205 §11 Table 2
/// SLH-DSA parameter sets the harness builds. Case-sensitive (per
/// ACVP spec — paramSet names are exact strings).
#[must_use]
pub fn is_slh_dsa_paramset(name: &str) -> bool {
    SLH_DSA_PARAMSETS.contains(&name)
}

/// Build the `parameterSets` JSON array for an SLH-DSA cap.
///
/// `filter` semantics:
/// - `None` → all 12 names.
/// - `Some(name)` where `name` is in [`SLH_DSA_PARAMSETS`] → a
///   single-element array containing just that name: the
///   one-vector-set-per-session shape.
/// - `Some(name)` where `name` is unknown → panics. Callers must
///   validate via [`is_slh_dsa_paramset`] before reaching here;
///   panicking is the correct response to a programmer error.
fn slh_dsa_paramsets_array(filter: Option<&str>) -> JsonValue {
    match filter {
        None => str_array(SLH_DSA_PARAMSETS),
        Some(name) => {
            assert!(
                is_slh_dsa_paramset(name),
                "unknown SLH-DSA paramset {name:?} (must be one of {SLH_DSA_PARAMSETS:?})"
            );
            str_array(&[name])
        }
    }
}

/// Build an ACVP registration block for SLH-DSA / keyGen / FIPS205.
///
/// Cap shape mirrors `draft-livelsberger-acvp-slh-dsa §7.3.1`.
/// `paramset_filter`:
/// - `None` → bundled 12-paramSet advertisement.
/// - `Some(name)` → single-paramSet advertisement, the one-vector-
///   set-per-session shape.
///
/// # Panics
///
/// If `paramset_filter` is not a name [`is_slh_dsa_paramset`] accepts.
pub fn slh_dsa_keygen_capability(paramset_filter: Option<&str>) -> JsonValue {
    obj(vec![
        ("algorithm", str_val("SLH-DSA")),
        ("mode", str_val("keyGen")),
        ("revision", str_val("FIPS205")),
        ("parameterSets", slh_dsa_paramsets_array(paramset_filter)),
    ])
}

/// Build an ACVP registration block for SLH-DSA / sigGen / FIPS205.
///
/// Cap shape mirrors `draft-livelsberger-acvp-slh-dsa §7.4.1`,
/// constrained to what the handler serves:
/// - `deterministic: [true]` — deterministic-mode signing only
///   (FIPS 205 §9.2 Algorithm 19 `slh_sign_internal`, deterministic
///   variant: line 2 substitutes `opt_rand ← PK.seed` for the caller's
///   `addrnd`).
/// - `signatureInterfaces: ["internal"]` — the harness invokes
///   `sign_internal`, which does not consume context bytes; the
///   external interface (`Sign(SK, M, ctx)`) is not advertised.
/// - `capabilities[].messageLength: 8..=65536 step 8` — the byte-
///   aligned message range of the spec example.
/// - `preHash`, `hashAlgs`, `contextLength` omitted —
///   they apply only to the external interface (which accepts a
///   pre-hashed payload, a hash algorithm tag, and context bytes
///   respectively). Per ACVP server validation, advertising
///   `signatureInterfaces: ["internal"]` AND `preHash: [...]` is
///   a registration error: *"Expected no pre-hash options with only
///   internal interface"* (HTTP 400).
///
/// # Panics
///
/// If `paramset_filter` is not a name [`is_slh_dsa_paramset`] accepts.
pub fn slh_dsa_siggen_capability(paramset_filter: Option<&str>) -> JsonValue {
    obj(vec![
        ("algorithm", str_val("SLH-DSA")),
        ("mode", str_val("sigGen")),
        ("revision", str_val("FIPS205")),
        (
            "deterministic",
            JsonValue::Array(vec![JsonValue::Bool(true)]),
        ),
        ("signatureInterfaces", str_array(&["internal"])),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                ("parameterSets", slh_dsa_paramsets_array(paramset_filter)),
                ("messageLength", range_domain(8, 65536, 8)),
            ])]),
        ),
    ])
}

/// Build an ACVP registration block for SLH-DSA / sigVer / FIPS205.
///
/// Cap shape mirrors `draft-livelsberger-acvp-slh-dsa §7.5.2`,
/// constrained to the same subset rationale as
/// [`slh_dsa_siggen_capability`] above (internal-interface only,
/// no pre-hash options per the
/// internal-interface server-side constraint documented there).
/// `deterministic` is not advertised on sigVer because verification
/// is independent of the signer's randomness mode.
///
/// # Panics
///
/// If `paramset_filter` is not a name [`is_slh_dsa_paramset`] accepts.
pub fn slh_dsa_sigver_capability(paramset_filter: Option<&str>) -> JsonValue {
    obj(vec![
        ("algorithm", str_val("SLH-DSA")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("FIPS205")),
        ("signatureInterfaces", str_array(&["internal"])),
        (
            "capabilities",
            JsonValue::Array(vec![obj(vec![
                ("parameterSets", slh_dsa_paramsets_array(paramset_filter)),
                ("messageLength", range_domain(8, 65536, 8)),
            ])]),
        ),
    ])
}

/// Build the `specificCapabilities` array for the (lmsMode, lmOtsMode)
/// pairs the harness implements.
///
/// Per `draft-celi-acvp-lms §7.3` Table 5, `specificCapabilities`
/// is the explicit-pair form: an array of objects, each with
/// scalar `lmsMode` + `lmOtsMode` strings. The alternative
/// `capabilities` object form (Table 4 — `lmsModes` plural,
/// `lmOtsModes` plural, both arrays) is preferred when the IUT
/// supports a full cartesian product; `specificCapabilities`
/// advertises exactly the pairs the handler serves. The two
/// forms cannot be advertised together (spec note above Table 4).
#[allow(clippy::too_many_lines)]
fn lms_specific_capabilities() -> JsonValue {
    JsonValue::Array(vec![
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHA256_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHA256_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M32_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N32_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H5")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H10")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H15")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H20")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W8")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W1")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W2")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W4")),
        ]),
        obj(vec![
            ("lmsMode", str_val("LMS_SHAKE_M24_H25")),
            ("lmOtsMode", str_val("LMOTS_SHAKE_N24_W8")),
        ]),
    ])
}

/// Read a string-valued field off a `JsonValue::Object`, or `None` if absent /
/// non-object / non-string.
fn obj_str_field<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    v.as_object()?
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, val)| val.as_str())
}

/// Decide whether an LMS `(lmsMode, lmOtsMode)` pair survives a `--caps-filter`
/// value. `None` keeps everything (the default — the full 80-pair grid). A
/// `Some(spec)` is a DNF over case-sensitive substrings of the composite
/// `"{lmsMode} {lmOtsMode}"`: comma-separated CLAUSES are OR-ed, and within a clause
/// `+`-separated TERMS are AND-ed. So `"H25"` keeps every H25 pair, `"H20,H25"` keeps
/// the H20 and H25 pairs, and `"H20+W4,H20+W8,H25+W4,H25+W8"` is exactly the
/// tall-tree H{20,25}×W{4,8} subset. Empty terms/clauses are ignored (a trailing
/// comma is harmless); a spec with no non-empty clause selects nothing.
fn caps_filter_keep(filter: Option<&str>, lms_mode: &str, lmots_mode: &str) -> bool {
    let Some(spec) = filter else {
        return true;
    };
    let hay = format!("{lms_mode} {lmots_mode}");
    spec.split(',').any(|clause| {
        let mut terms = clause
            .split('+')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .peekable();
        terms.peek().is_some() && terms.all(|t| hay.contains(t))
    })
}

/// The LMS `specificCapabilities` array narrowed by a `--caps-filter` value (see
/// [`caps_filter_keep`]). `None` returns the full 80-pair grid unchanged.
fn lms_specific_capabilities_filtered(filter: Option<&str>) -> JsonValue {
    let JsonValue::Array(all) = lms_specific_capabilities() else {
        unreachable!("lms_specific_capabilities always builds a JSON array");
    };
    let kept: Vec<JsonValue> = all
        .into_iter()
        .filter(|pair| {
            let lms = obj_str_field(pair, "lmsMode").unwrap_or_default();
            let lmots = obj_str_field(pair, "lmOtsMode").unwrap_or_default();
            caps_filter_keep(filter, lms, lmots)
        })
        .collect();
    JsonValue::Array(kept)
}

/// Build an ACVP registration block for LMS / sigVer / 1.0.
///
/// Cap shape per `draft-celi-acvp-lms §7.3.5`. The advertised grid is
/// every (lmsMode, lmOtsMode) pair the harness implements, narrowed by
/// `caps_filter` when one is given.
pub fn lms_sigver_capability(caps_filter: Option<&str>) -> JsonValue {
    obj(vec![
        ("algorithm", str_val("LMS")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("1.0")),
        (
            "specificCapabilities",
            lms_specific_capabilities_filtered(caps_filter),
        ),
    ])
}

/// Message lengths (bits) declared for the `SP800-208` LMS revision.
///
/// 16, 128 and 1024 bytes: byte-aligned, spanning two orders of
/// magnitude. Against the block or rate sizes of the grid's families
/// (SHA-256 64 B, SHAKE256 136 B), 16 B is sub-block
/// for both, 1024 B multi-block for both, and 128 B multi-block for
/// SHA-256 and sub-rate for SHAKE256.
const LMS_SP800_208_MESSAGE_LENGTHS: &[i64] = &[128, 1024, 8192];

/// Build an ACVP registration block for LMS / sigVer / `SP800-208`.
///
/// Distinct from [`lms_sigver_capability`] (revision `1.0`), not a
/// relabel: per `draft-celi-acvp-lms §5` the `SP800-208` revision adds
/// a top-level `messageLength` field — "The `messageLength` field is
/// only applicable to LMS / sigGen / SP800-208, and LMS / sigVer /
/// SP800-208" — which revision `1.0` does not carry.
///
/// `messageLength` sits at the TOP level of the capability object, not
/// inside `specificCapabilities`. The registration declares
/// `specificCapabilities` only — per the draft a registration must not
/// carry both `capabilities` and `specificCapabilities`.
pub fn lms_sigver_sp800_208_capability(caps_filter: Option<&str>) -> JsonValue {
    obj(vec![
        ("algorithm", str_val("LMS")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("SP800-208")),
        (
            "specificCapabilities",
            lms_specific_capabilities_filtered(caps_filter),
        ),
        ("messageLength", num_array(LMS_SP800_208_MESSAGE_LENGTHS)),
    ])
}

/// Build an ACVP registration block for XMSS / sigVer.
pub fn xmss_sigver_capability() -> JsonValue {
    obj(vec![
        ("algorithm", str_val("XMSS")),
        ("mode", str_val("sigVer")),
        ("revision", str_val("1.0")),
        ("parameterSets", str_array(&["XMSS-SHA2_10_256"])),
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::uninlined_format_args)]
mod tests {
    use super::*;

    /// The `(min, max, increment)` of a one-entry range domain field.
    fn range_of(entry: &JsonValue, key: &str) -> (i64, i64, i64) {
        let domain = entry.get(key).unwrap().as_array().unwrap();
        assert_eq!(domain.len(), 1, "{key} is a one-entry range domain");
        let r = domain.first().unwrap();
        let n = |k: &str| r.get(k).unwrap().as_i64().unwrap();
        (n("min"), n("max"), n("increment"))
    }

    /// The `capabilities` entries of a nested-capability registration.
    fn capability_entries(cap: &JsonValue) -> &[JsonValue] {
        cap.get("capabilities").unwrap().as_array().unwrap()
    }

    /// Both schemes at the three sizes with the three hashes; a salt of the
    /// hash's length and MGF1 for `pss`, and neither field for `pkcs1v1.5`,
    /// for which the draft allows neither.
    #[test]
    fn rsa_sigver_registers_each_scheme_size_and_hash() {
        let property = |modulo: u32, pss: bool| {
            let pair = |hash: &str, salt: u32| {
                if pss {
                    format!(r#"{{"hashAlg":"{hash}","saltLen":{salt}}}"#)
                } else {
                    format!(r#"{{"hashAlg":"{hash}"}}"#)
                }
            };
            let pairs = [
                pair("SHA2-256", 32),
                pair("SHA2-384", 48),
                pair("SHA2-512", 64),
            ];
            let mgf = if pss {
                r#""maskFunction":["mgf1"],"#
            } else {
                ""
            };
            let pairs = pairs.join(",");
            format!(r#"{{"modulo":{modulo},{mgf}"hashPair":[{pairs}]}}"#)
        };
        let of_scheme = |scheme: &str, pss: bool| {
            let properties = [2048, 3072, 4096].map(|modulo| property(modulo, pss));
            let properties = properties.join(",");
            format!(r#"{{"sigType":"{scheme}","properties":[{properties}]}}"#)
        };
        let expected = format!(
            r#"{{"algorithm":"RSA","mode":"sigVer","revision":"FIPS186-5",
                "pubExpMode":"fixed","fixedPubExp":"010001","capabilities":[{},{}]}}"#,
            of_scheme("pkcs1v1.5", false),
            of_scheme("pss", true)
        );
        let registry = crate::dispatch::with_default_handlers();
        let handler = registry.find("RSA", Some("sigVer"), "FIPS186-5").unwrap();
        assert_eq!(
            handler.acvp_capabilities(),
            Some(crate::json::parse(&expected).unwrap())
        );
    }

    #[test]
    fn pbkdf_caps_register_the_public_derive_domain() {
        let cap = pbkdf_capability();
        let entries = capability_entries(&cap);
        assert_eq!(entries.len(), 1);
        let entry = entries.first().unwrap();
        assert_eq!(range_of(entry, "iterationCount"), (1000, 10000, 1));
        assert_eq!(range_of(entry, "passwordLen"), (10, 128, 1));
        assert_eq!(range_of(entry, "keyLen"), (112, 4096, 8));
        assert_eq!(range_of(entry, "saltLen"), (128, 4096, 8));
        let hashes: Vec<&str> = entry
            .get("hmacAlg")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            hashes,
            [
                "SHA-1",
                "SHA2-224",
                "SHA2-256",
                "SHA2-384",
                "SHA2-512",
                "SHA2-512/224",
                "SHA2-512/256",
                "SHA3-224",
                "SHA3-256",
                "SHA3-384",
                "SHA3-512",
            ]
        );
    }

    #[test]
    fn kbkdf_caps_register_the_counterless_forms() {
        let cap = kbkdf_capability();
        let entries = capability_entries(&cap);
        assert_eq!(entries.len(), 3);
        let strs = |e: &JsonValue, k: &str| -> Vec<String> {
            e.get(k)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect()
        };
        let nums = |e: &JsonValue, k: &str| -> Vec<i64> {
            e.get(k)
                .unwrap()
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_i64().unwrap())
                .collect()
        };
        let entry = |mode: &str| -> &JsonValue {
            entries
                .iter()
                .find(|e| e.get("kdfMode").and_then(JsonValue::as_str) == Some(mode))
                .unwrap()
        };

        let counter = entry("counter");
        assert_eq!(strs(counter, "fixedDataOrder"), ["before fixed data"]);
        assert_eq!(nums(counter, "counterLength"), [32]);
        assert!(counter.get("supportsEmptyIv").is_none());

        for mode in ["feedback", "double pipeline iteration"] {
            let e = entry(mode);
            assert_eq!(
                strs(e, "fixedDataOrder"),
                ["none", "before fixed data"],
                "{mode} fixedDataOrder"
            );
            assert_eq!(nums(e, "counterLength"), [0, 32], "{mode} counterLength");
        }

        for mode in ["counter", "feedback", "double pipeline iteration"] {
            let e = entry(mode);
            assert_eq!(
                strs(e, "macMode"),
                [
                    "HMAC-SHA-1",
                    "HMAC-SHA2-224",
                    "HMAC-SHA2-256",
                    "HMAC-SHA2-384",
                    "HMAC-SHA2-512",
                    "HMAC-SHA2-512/224",
                    "HMAC-SHA2-512/256",
                    "HMAC-SHA3-224",
                    "HMAC-SHA3-256",
                    "HMAC-SHA3-384",
                    "HMAC-SHA3-512",
                ],
                "{mode} macMode"
            );
            assert_eq!(
                range_of(e, "supportedLengths"),
                (8, 4096, 8),
                "{mode} supportedLengths"
            );
        }

        let feedback = entry("feedback");
        assert_eq!(
            feedback.get("supportsEmptyIv").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(
            feedback.get("requiresEmptyIv").and_then(JsonValue::as_bool),
            Some(false)
        );
        let pipeline = entry("double pipeline iteration");
        assert!(pipeline.get("supportsEmptyIv").is_none());
        assert!(pipeline.get("requiresEmptyIv").is_none());
    }

    /// The `parameterSets` array of a keyGen-shaped cap
    /// (top-level field).
    fn keygen_paramsets(cap: &JsonValue) -> Vec<&str> {
        let pairs = cap.as_object().unwrap();
        let v = pairs
            .iter()
            .find(|(k, _)| k == "parameterSets")
            .map(|(_, v)| v)
            .unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect()
    }

    /// The `parameterSets` array of a sigGen/sigVer-shaped
    /// cap (nested under `capabilities[0].parameterSets`).
    fn nested_paramsets(cap: &JsonValue) -> Vec<&str> {
        let pairs = cap.as_object().unwrap();
        let caps_arr = pairs
            .iter()
            .find(|(k, _)| k == "capabilities")
            .map(|(_, v)| v)
            .unwrap()
            .as_array()
            .unwrap();
        let first = caps_arr.first().unwrap();
        let inner = first.as_object().unwrap();
        let ps = inner
            .iter()
            .find(|(k, _)| k == "parameterSets")
            .map(|(_, v)| v)
            .unwrap();
        ps.as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect()
    }

    #[test]
    fn slh_dsa_keygen_unfiltered_advertises_all_12_paramsets() {
        let cap = slh_dsa_keygen_capability(None);
        let sets = keygen_paramsets(&cap);
        assert_eq!(sets.len(), 12, "expected 12 paramSets, got {sets:?}");
        assert!(sets.contains(&"SLH-DSA-SHA2-128s"));
        assert!(sets.contains(&"SLH-DSA-SHAKE-256f"));
    }

    #[test]
    fn slh_dsa_keygen_filtered_emits_exactly_one_paramset() {
        let cap = slh_dsa_keygen_capability(Some("SLH-DSA-SHA2-128s"));
        let sets = keygen_paramsets(&cap);
        assert_eq!(sets, vec!["SLH-DSA-SHA2-128s"]);
    }

    #[test]
    fn slh_dsa_siggen_filtered_emits_exactly_one_paramset_nested() {
        let cap = slh_dsa_siggen_capability(Some("SLH-DSA-SHAKE-192f"));
        let sets = nested_paramsets(&cap);
        assert_eq!(sets, vec!["SLH-DSA-SHAKE-192f"]);
    }

    #[test]
    fn slh_dsa_sigver_filtered_emits_exactly_one_paramset_nested() {
        let cap = slh_dsa_sigver_capability(Some("SLH-DSA-SHA2-256f"));
        let sets = nested_paramsets(&cap);
        assert_eq!(sets, vec!["SLH-DSA-SHA2-256f"]);
    }

    #[test]
    fn slh_dsa_siggen_unfiltered_still_bundles_all_12() {
        let cap = slh_dsa_siggen_capability(None);
        let sets = nested_paramsets(&cap);
        assert_eq!(sets.len(), 12);
    }

    #[test]
    fn slh_dsa_sigver_unfiltered_still_bundles_all_12() {
        let cap = slh_dsa_sigver_capability(None);
        let sets = nested_paramsets(&cap);
        assert_eq!(sets.len(), 12);
    }

    #[test]
    fn is_slh_dsa_paramset_accepts_each_of_12() {
        for name in [
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128f",
            "SLH-DSA-SHA2-192s",
            "SLH-DSA-SHA2-192f",
            "SLH-DSA-SHA2-256s",
            "SLH-DSA-SHA2-256f",
            "SLH-DSA-SHAKE-128s",
            "SLH-DSA-SHAKE-128f",
            "SLH-DSA-SHAKE-192s",
            "SLH-DSA-SHAKE-192f",
            "SLH-DSA-SHAKE-256s",
            "SLH-DSA-SHAKE-256f",
        ] {
            assert!(is_slh_dsa_paramset(name), "expected {name} to be valid");
        }
    }

    #[test]
    fn is_slh_dsa_paramset_rejects_unknown_names() {
        assert!(!is_slh_dsa_paramset("SLH-DSA-NOT-A-THING"));
        assert!(!is_slh_dsa_paramset("slh-dsa-sha2-128s")); // case-sensitive
        assert!(!is_slh_dsa_paramset(""));
        assert!(!is_slh_dsa_paramset("SLH-DSA-SHA2-128")); // missing s/f suffix
    }

    #[test]
    #[should_panic(expected = "unknown SLH-DSA paramset")]
    fn slh_dsa_keygen_panics_on_unknown_paramset() {
        let _ = slh_dsa_keygen_capability(Some("not-a-real-name"));
    }

    /// The `(lmsMode, lmOtsMode)` pairs of an LMS cap's
    /// `specificCapabilities` array.
    fn lms_pairs(cap: &JsonValue) -> Vec<(&str, &str)> {
        let sc = cap
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "specificCapabilities")
            .map(|(_, v)| v)
            .unwrap();
        sc.as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let o = p.as_object().unwrap();
                let get = |key: &str| {
                    o.iter()
                        .find(|(k, _)| k == key)
                        .and_then(|(_, v)| v.as_str())
                        .unwrap()
                };
                (get("lmsMode"), get("lmOtsMode"))
            })
            .collect()
    }

    #[test]
    fn lms_caps_unfiltered_advertises_the_full_80_grid() {
        assert_eq!(
            lms_pairs(&lms_sigver_capability(None)).len(),
            80,
            "the full LMS grid is 80 (lmsMode, lmOtsMode) pairs"
        );
    }

    #[test]
    fn lms_sp800_208_cap_shape() {
        let cap = &lms_sigver_sp800_208_capability(None);
        assert_eq!(obj_str_field(cap, "algorithm"), Some("LMS"));
        assert_eq!(obj_str_field(cap, "mode"), Some("sigVer"));
        assert_eq!(
            obj_str_field(cap, "revision"),
            Some("SP800-208"),
            "sigVer must register under the SP800-208 revision, not 1.0"
        );

        // Same 80-pair grid as revision 1.0 — the revision changes the
        // message-length dimension, not which (lmsMode, lmOtsMode) pairs exist.
        assert_eq!(lms_pairs(cap).len(), 80);

        // messageLength is TOP-level per draft-celi-acvp-lms, not nested
        // inside specificCapabilities.
        let JsonValue::Object(fields) = cap else {
            panic!("capability is a JSON object");
        };
        let Some((_, msg_len)) = fields.iter().find(|(k, _)| k == "messageLength") else {
            panic!("SP800-208 declares a top-level messageLength");
        };
        let JsonValue::Array(lengths) = msg_len else {
            panic!("messageLength is a JSON array of integers");
        };
        assert!(!lengths.is_empty(), "at least one message length");
        assert!(
            lengths.len() > 1,
            "declare a spread of lengths so the variable-length path is exercised"
        );

        // A registration must not carry both `capabilities` and
        // `specificCapabilities`; the server rejects that outright.
        assert!(
            !fields.iter().any(|(k, _)| k == "capabilities"),
            "specificCapabilities and capabilities are mutually exclusive"
        );

        let JsonValue::Object(v1_fields) = lms_sigver_capability(None) else {
            panic!("capability is a JSON object");
        };
        assert!(
            !v1_fields.iter().any(|(k, _)| k == "messageLength"),
            "messageLength applies only to the SP800-208 revision"
        );
    }

    #[test]
    fn lms_caps_filter_scopes_to_the_tall_tree_subset() {
        let cap = lms_sigver_capability(Some("H20+W4,H20+W8,H25+W4,H25+W8"));
        let pairs = lms_pairs(&cap);
        assert_eq!(pairs.len(), 16, "2 heights × 2 widths × 4 families");
        for (lms, lmots) in &pairs {
            let hay = format!("{lms} {lmots}");
            assert!(
                hay.contains("H20") || hay.contains("H25"),
                "only tall trees survive: {hay}"
            );
            assert!(
                hay.contains("W4") || hay.contains("W8"),
                "only W4/W8 survive: {hay}"
            );
        }
    }

    #[test]
    fn lms_caps_filter_or_clause_keeps_every_h25() {
        let cap = lms_sigver_sp800_208_capability(Some("H25"));
        let pairs = lms_pairs(&cap);
        assert_eq!(pairs.len(), 16, "H25 across 4 widths × 4 families");
        assert!(pairs.iter().all(|(lms, _)| lms.contains("H25")));
    }

    #[test]
    fn lms_caps_filter_and_terms_pin_one_pair() {
        let cap = lms_sigver_capability(Some("H25+W8+SHA256_M32"));
        let pairs = lms_pairs(&cap);
        assert_eq!(pairs.len(), 1, "a fully-qualified clause pins one pair");
        assert_eq!(pairs[0], ("LMS_SHA256_M32_H25", "LMOTS_SHA256_N32_W8"));
    }

    #[test]
    fn lms_caps_filter_separators_only_selects_nothing() {
        // A spec with no non-empty clause keeps no pair (rather than everything).
        let cap = lms_sigver_capability(Some(",,"));
        assert_eq!(lms_pairs(&cap).len(), 0);
    }

    /// Every value stored under `key`, at any depth.
    fn values_named<'a>(v: &'a JsonValue, key: &str, out: &mut Vec<&'a JsonValue>) {
        if let Some(pairs) = v.as_object() {
            for (k, child) in pairs {
                if k == key {
                    out.push(child);
                }
                values_named(child, key, out);
            }
        } else if let Some(items) = v.as_array() {
            for child in items {
                values_named(child, key, out);
            }
        }
    }

    #[test]
    fn caps_drbg_reseed_and_df() {
        let caps = [
            ctr_drbg_capability(),
            hash_drbg_capability(),
            hmac_drbg_capability(),
        ];

        let mut modes = Vec::new();
        let mut reseed_true = 0;
        let mut der_func = Vec::new();
        for cap in &caps {
            let entries = cap
                .as_object()
                .unwrap()
                .iter()
                .find(|(k, _)| k == "capabilities")
                .and_then(|(_, v)| v.as_array())
                .unwrap();
            modes.push(entries.len());

            let mut reseed = Vec::new();
            values_named(cap, "reseedImplemented", &mut reseed);
            assert_eq!(reseed.len(), 1, "one reseedImplemented per algorithm block");
            reseed_true += reseed.iter().filter(|v| v.as_bool() == Some(true)).count();

            values_named(cap, "derFuncEnabled", &mut der_func);
        }

        assert_eq!(modes, [3, 3, 3], "nine DRBGs: three modes per algorithm");
        assert_eq!(reseed_true, 3, "reseedImplemented is true on every block");
        assert_eq!(
            der_func.len(),
            3,
            "each CTR_DRBG mode registers derFuncEnabled"
        );
        assert!(
            der_func.iter().all(|v| v.as_bool() == Some(true)),
            "no CTR_DRBG capability registers derFuncEnabled false"
        );
    }

    /// The capability as the server receives it: serialized, then
    /// parsed back.
    fn reparsed(cap: &JsonValue) -> JsonValue {
        crate::json::parse(&crate::json::to_compact_string(cap)).unwrap()
    }

    fn strings<'a>(v: &'a JsonValue, key: &str) -> Vec<&'a str> {
        v.get(key)
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{key} is an array"))
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect()
    }

    fn bools(v: &JsonValue, key: &str) -> Vec<bool> {
        v.get(key)
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{key} is an array"))
            .iter()
            .map(|e| e.as_bool().unwrap())
            .collect()
    }

    fn domain(v: &JsonValue, key: &str) -> Vec<(i64, i64, i64)> {
        v.get(key)
            .and_then(JsonValue::as_array)
            .unwrap_or_else(|| panic!("{key} is an array"))
            .iter()
            .map(|d| {
                let n = |k: &str| d.get(k).and_then(JsonValue::as_i64).unwrap();
                (n("min"), n("max"), n("increment"))
            })
            .collect()
    }

    /// Each capability is read from the handler registry, as a session
    /// reads it, and compared whole, so an extra or missing field fails.
    #[test]
    fn hash_family_capabilities_match_the_prd() {
        const HASHES: [(&str, &str); 11] = [
            ("SHA-1", "1.0"),
            ("SHA2-224", "1.0"),
            ("SHA2-256", "1.0"),
            ("SHA2-384", "1.0"),
            ("SHA2-512", "1.0"),
            ("SHA2-512/224", "1.0"),
            ("SHA2-512/256", "1.0"),
            ("SHA3-224", "2.0"),
            ("SHA3-256", "2.0"),
            ("SHA3-384", "2.0"),
            ("SHA3-512", "2.0"),
        ];
        const SHAKES: [&str; 2] = ["SHAKE-128", "SHAKE-256"];
        const HMACS: [(&str, i64); 11] = [
            ("HMAC-SHA-1", 160),
            ("HMAC-SHA2-224", 224),
            ("HMAC-SHA2-256", 256),
            ("HMAC-SHA2-384", 384),
            ("HMAC-SHA2-512", 512),
            ("HMAC-SHA2-512/224", 224),
            ("HMAC-SHA2-512/256", 256),
            ("HMAC-SHA3-224", 224),
            ("HMAC-SHA3-256", 256),
            ("HMAC-SHA3-384", 384),
            ("HMAC-SHA3-512", 512),
        ];
        const MESSAGE: &str = r#""messageLength":[{"min":0,"max":65536,"increment":8}]"#;

        let mut expected = Vec::new();
        for (name, revision) in HASHES {
            expected.push(format!(
                r#"{{"algorithm":"{name}","revision":"{revision}",{MESSAGE},"performLargeDataTest":[1,2,4,8]}}"#
            ));
        }
        for name in SHAKES {
            expected.push(format!(
                r#"{{"algorithm":"{name}","revision":"FIPS202",{MESSAGE},"outputLen":[{{"min":16,"max":65536,"increment":8}}]}}"#
            ));
        }
        for (name, mac_bits) in HMACS {
            expected.push(format!(
                r#"{{"algorithm":"{name}","revision":"1.0","keyLen":[{{"min":112,"max":524288,"increment":8}}],"macLen":[{mac_bits}]}}"#
            ));
        }

        let mut registered = Vec::new();
        crate::dispatch::with_default_handlers().for_each_handler(|h| {
            if ["SHA", "HMAC-"]
                .iter()
                .any(|p| h.algorithm().starts_with(p))
            {
                let cap = h.acvp_capabilities_filtered(None).unwrap();
                registered.push(crate::json::to_compact_string(&cap));
            }
        });

        expected.sort();
        registered.sort();
        assert_eq!(registered, expected);
        assert_eq!(registered.len(), 24);
    }

    #[test]
    fn caps_ml_dsa_registers_external_interface() {
        for (cap, mode) in [
            (ml_dsa_siggen_capability(), "sigGen"),
            (ml_dsa_sigver_capability(), "sigVer"),
        ] {
            let cap = reparsed(&cap);
            assert_eq!(cap.get("mode").and_then(JsonValue::as_str), Some(mode));
            assert_eq!(
                cap.get("revision").and_then(JsonValue::as_str),
                Some("FIPS204"),
                "{mode}"
            );
            assert!(cap.get("keyFormats").is_none(), "{mode}");
            assert_eq!(
                strings(&cap, "signatureInterfaces"),
                ["internal", "external"],
                "{mode}"
            );
            assert_eq!(strings(&cap, "preHash"), ["pure"], "{mode}");
            assert_eq!(bools(&cap, "externalMu"), [false], "{mode}");
            assert!(cap.get("hashAlgs").is_none(), "{mode}");
            assert!(cap.get("contextLength").is_none(), "{mode}");

            let entries = cap
                .get("capabilities")
                .and_then(JsonValue::as_array)
                .unwrap();
            assert_eq!(entries.len(), 1, "{mode}");
            let entry = &entries[0];
            assert_eq!(
                strings(entry, "parameterSets"),
                ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
                "{mode}"
            );
            assert_eq!(domain(entry, "messageLength"), [(8, 65536, 8)], "{mode}");
            assert_eq!(domain(entry, "contextLength"), [(0, 2040, 8)], "{mode}");
            assert!(entry.get("hashAlgs").is_none(), "{mode}");

            if mode == "sigGen" {
                assert_eq!(bools(&cap, "deterministic"), [true]);
            } else {
                assert!(cap.get("deterministic").is_none());
            }
        }
    }

    #[test]
    fn caps_ml_kem_registers_key_checks() {
        let cap = reparsed(&ml_kem_encapdecap_capability());
        assert_eq!(
            cap.get("mode").and_then(JsonValue::as_str),
            Some("encapDecap")
        );
        assert_eq!(
            strings(&cap, "parameterSets"),
            ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
        );
        assert_eq!(
            strings(&cap, "functions"),
            [
                "encapsulation",
                "decapsulation",
                "encapsulationKeyCheck",
                "decapsulationKeyCheck"
            ]
        );
    }
}
