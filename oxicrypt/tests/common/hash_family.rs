//! The digest, HMAC and SHAKE methods as tables, each row with the C function
//! it wraps, and the vectors the tests run them over. Every vector is read
//! from the repository's `vendor/nist`.

use core::ffi::c_int;
use std::path::PathBuf;

use oxicrypt::{Error, HashKind, HmacKind, Module, ShakeKind};

use super::{acvp, unhex};

type CDigest = unsafe extern "C" fn(*const u8, usize, *mut u8) -> c_int;
type CMac = unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut u8) -> c_int;
type CShake = unsafe extern "C" fn(*const u8, usize, *mut u8, usize) -> c_int;

/// A method that writes its output into the caller's storage.
type Into = fn(Module, &[u8], &mut [u8]) -> Result<(), Error>;
/// The same under a key, which comes first.
type KeyedInto = fn(Module, &[u8], &[u8], &mut [u8]) -> Result<(), Error>;
/// A one-call verification, of a key, a message and a received MAC.
type Verify = fn(Module, &[u8], &[u8], &[u8]) -> Result<(), Error>;

pub(crate) struct Digest {
    pub(crate) name: &'static str,
    pub(crate) kind: HashKind,
    pub(crate) len: usize,
    pub(crate) value: fn(Module, &[u8]) -> Result<Vec<u8>, Error>,
    pub(crate) into: Into,
    pub(crate) c: CDigest,
}

pub(crate) struct Mac {
    pub(crate) name: &'static str,
    pub(crate) kind: HmacKind,
    pub(crate) len: usize,
    pub(crate) into: KeyedInto,
    pub(crate) verify: Verify,
    pub(crate) c: CMac,
}

pub(crate) struct Xof {
    pub(crate) name: &'static str,
    pub(crate) kind: ShakeKind,
    pub(crate) into: Into,
    pub(crate) c: CShake,
}

macro_rules! digests {
    ($($value:ident, $into:ident, $c:ident, $kind:ident, $len:ident;)*) => {
        unsafe extern "C" {
            $(fn $c(data: *const u8, data_len: usize, out: *mut u8) -> c_int;)*
        }

        /// The ten digests.
        pub(crate) const DIGESTS: [Digest; 10] = [$(Digest {
            name: stringify!($value),
            kind: HashKind::$kind,
            len: oxicrypt::$len,
            value: |m, data| m.$value(data).map(Vec::from),
            into: |m, data, out| m.$into(data, out.try_into().unwrap()),
            c: $c,
        }),*];
    };
}

digests! {
    sha224, sha224_into, oxi_sha224, Sha224, SHA224_LEN;
    sha256, sha256_into, oxi_sha256, Sha256, SHA256_LEN;
    sha384, sha384_into, oxi_sha384, Sha384, SHA384_LEN;
    sha512, sha512_into, oxi_sha512, Sha512, SHA512_LEN;
    sha512_224, sha512_224_into, oxi_sha512_224, Sha512_224, SHA512_224_LEN;
    sha512_256, sha512_256_into, oxi_sha512_256, Sha512_256, SHA512_256_LEN;
    sha3_224, sha3_224_into, oxi_sha3_224, Sha3_224, SHA3_224_LEN;
    sha3_256, sha3_256_into, oxi_sha3_256, Sha3_256, SHA3_256_LEN;
    sha3_384, sha3_384_into, oxi_sha3_384, Sha3_384, SHA3_384_LEN;
    sha3_512, sha3_512_into, oxi_sha3_512, Sha3_512, SHA3_512_LEN;
}

macro_rules! macs {
    ($($mac:ident, $verify:ident, $c:ident, $kind:ident, $len:ident;)*) => {
        unsafe extern "C" {
            $(fn $c(
                key: *const u8,
                key_len: usize,
                data: *const u8,
                data_len: usize,
                out: *mut u8,
            ) -> c_int;)*
        }

        /// The seven MACs.
        pub(crate) const MACS: [Mac; 7] = [$(Mac {
            name: stringify!($mac),
            kind: HmacKind::$kind,
            len: oxicrypt::$len,
            into: |m, key, data, out| m.$mac(key, data, out.try_into().unwrap()),
            verify: |m, key, data, mac| m.$verify(key, data, mac.try_into().unwrap()),
            c: $c,
        }),*];
    };
}

macs! {
    hmac_sha256, hmac_sha256_verify, oxi_hmac_sha256, Sha256, SHA256_LEN;
    hmac_sha384, hmac_sha384_verify, oxi_hmac_sha384, Sha384, SHA384_LEN;
    hmac_sha512, hmac_sha512_verify, oxi_hmac_sha512, Sha512, SHA512_LEN;
    hmac_sha3_224, hmac_sha3_224_verify, oxi_hmac_sha3_224, Sha3_224, SHA3_224_LEN;
    hmac_sha3_256, hmac_sha3_256_verify, oxi_hmac_sha3_256, Sha3_256, SHA3_256_LEN;
    hmac_sha3_384, hmac_sha3_384_verify, oxi_hmac_sha3_384, Sha3_384, SHA3_384_LEN;
    hmac_sha3_512, hmac_sha3_512_verify, oxi_hmac_sha3_512, Sha3_512, SHA3_512_LEN;
}

macro_rules! xofs {
    ($($xof:ident, $c:ident, $kind:ident;)*) => {
        unsafe extern "C" {
            $(fn $c(data: *const u8, data_len: usize, out: *mut u8, out_len: usize) -> c_int;)*
        }

        /// The two SHAKE functions.
        pub(crate) const XOFS: [Xof; 2] = [$(Xof {
            name: stringify!($xof),
            kind: ShakeKind::$kind,
            into: |m, data, out| m.$xof(data, out),
            c: $c,
        }),*];
    };
}

xofs! {
    shake128, oxi_shake128, Shake128;
    shake256, oxi_shake256, Shake256;
}

fn nist_text(file: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../vendor/nist")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "read {}: {e} (this test runs in the workspace)",
            path.display()
        )
    })
}

/// The text after the first `start` in `text`, up to the next `end`.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let (_, rest) = text
        .split_once(start)
        .unwrap_or_else(|| panic!("{start:?} not found"));
    rest.split_once(end)
        .unwrap_or_else(|| panic!("no {end:?} after {start:?}"))
        .0
}

fn json_hex(text: &str, field: &str) -> Vec<u8> {
    unhex(between(text, &format!("\"{field}\": \""), "\""))
}

/// The message and digest of one CAVP long-message case, the one
/// `vendor/nist/MANIFEST.toml` names in its row `row`.
fn cavp(row: &str) -> (Vec<u8>, Vec<u8>) {
    let manifest = nist_text("MANIFEST.toml");
    let entry = between(&manifest, &format!("\n{row} = {{"), "}");
    let bits = between(entry, "len_bits = ", ",");
    let vectors = nist_text(between(entry, "file = \"", "\"")).replace('\r', "");
    let case = between(&vectors, &format!("\nLen = {bits}\n"), "\n\n");
    let (message, digest) = case.split_once("\nMD = ").unwrap();
    let message = unhex(message.strip_prefix("Msg = ").unwrap());
    assert_eq!(message.len() * 8, bits.parse::<usize>().unwrap(), "{row}");
    (message, unhex(digest.trim()))
}

/// The message and digest NIST issued for `digest`.
pub(crate) fn digest_vector(digest: &Digest) -> (Vec<u8>, Vec<u8>) {
    let slice = |dir, tc_id| {
        let field = |name| acvp(dir, "kat-slice.json", tc_id, name);
        (field("msg"), field("md"))
    };
    match digest.kind {
        HashKind::Sha224 => cavp("SHA_224"),
        HashKind::Sha256 => cavp("SHA_256"),
        HashKind::Sha384 => cavp("SHA_384"),
        HashKind::Sha512 => cavp("SHA_512"),
        HashKind::Sha512_224 => cavp("SHA_512_224"),
        HashKind::Sha512_256 => cavp("SHA_512_256"),
        HashKind::Sha3_224 => slice("SHA3-224-2.0", 107),
        HashKind::Sha3_256 => slice("SHA3-256-2.0", 434),
        HashKind::Sha3_384 => slice("SHA3-384-2.0", 160),
        HashKind::Sha3_512 => slice("SHA3-512-2.0", 210),
    }
}

/// The messages and outputs NIST issued for `xof`: the ACVP case, and the
/// FIPS 202 example of a 1,600-bit message with 512 bytes of output.
pub(crate) fn xof_vectors(xof: &Xof) -> [(Vec<u8>, Vec<u8>); 2] {
    let (dir, tc_id, example) = match xof.kind {
        ShakeKind::Shake128 => ("SHAKE-128-FIPS202", 128, "SHAKE128_Msg1600.json"),
        ShakeKind::Shake256 => ("SHAKE-256-FIPS202", 208, "SHAKE256_Msg1600.json"),
    };
    let field = |name| acvp(dir, "kat-slice.json", tc_id, name);
    let example = nist_text(&format!("fips202-examples/{example}"));
    let example = (json_hex(&example, "msg"), json_hex(&example, "out"));
    assert_eq!((example.0.len(), example.1.len()), (200, 512));
    [(field("msg"), field("md")), example]
}

pub(crate) struct MacVector {
    pub(crate) key: Vec<u8>,
    pub(crate) message: Vec<u8>,
    /// The first bytes of the MAC, all of them unless NIST truncated it.
    pub(crate) mac: Vec<u8>,
}

/// Byte `i` is `i` mod 251, as `vendor/nist/independent/hmac-vectors.json`
/// describes its keys and messages.
fn pattern(len: usize) -> Vec<u8> {
    (0..=250u8).cycle().take(len).collect()
}

/// The cases NIST issued for `mac` under a key of at least 14 bytes, and the
/// independently computed ones, whose keys have 14 bytes to 65,536.
pub(crate) fn mac_vectors(mac: &Mac) -> Vec<MacVector> {
    let algorithm = match mac.kind {
        HmacKind::Sha256 => "HMAC-SHA2-256",
        HmacKind::Sha384 => "HMAC-SHA2-384",
        HmacKind::Sha512 => "HMAC-SHA2-512",
        HmacKind::Sha3_224 => "HMAC-SHA3-224",
        HmacKind::Sha3_256 => "HMAC-SHA3-256",
        HmacKind::Sha3_384 => "HMAC-SHA3-384",
        HmacKind::Sha3_512 => "HMAC-SHA3-512",
    };
    let name = format!("\"algorithm\": \"{algorithm}\",");
    let whole = |text: &str| MacVector {
        key: json_hex(text, "key"),
        message: json_hex(text, "msg"),
        mac: json_hex(text, "mac"),
    };

    let issued = nist_text("acvp-server/gen-val/json-files/HMAC-key-lengths/kat-slice.json");
    let mut vectors: Vec<MacVector> = issued.split(&name).skip(1).map(whole).collect();
    assert!(!vectors.is_empty(), "no NIST case for {algorithm}");

    let computed = nist_text("independent/hmac-vectors.json");
    let (_, computed) = computed.split_once(&name).unwrap();
    let computed = computed.split("\"algorithm\"").next().unwrap();
    let (cast, lengths) = computed.split_once("\"key_lengths\"").unwrap();
    vectors.push(whole(cast));
    let before = vectors.len();
    for entry in lengths.split("\"key_len\": ").skip(1) {
        let (key_len, rest) = entry.split_once(',').unwrap();
        vectors.push(MacVector {
            key: pattern(key_len.parse().unwrap()),
            message: pattern(100),
            mac: json_hex(rest, "mac"),
        });
    }
    assert_eq!(vectors.len() - before, 5, "{algorithm}: key lengths");
    assert_eq!(vectors.last().unwrap().key.len(), 65_536);
    vectors
}
