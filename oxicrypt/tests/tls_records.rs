//! `AesTls13Key`, `AesTls12Key` and the ten methods that take them, against
//! the signed library: records that cross between the crate and a C program
//! built on the header, the independently computed TLS 1.2 records, what each
//! refusal leaves of the key and of the output, and, with functions of the
//! test's own in place of the library's, what each method passes to its C
//! function, the result of each code and the frees of a drop.
//!
//! Of the independent records, `later` and `high` are not opened here: no
//! method sets a key's sequence number. A TLS 1.3 record that verifies and
//! holds no content type cannot be sealed through the crate, so its refusal
//! is left to the tests of the library.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use std::path::PathBuf;

use common::{array, init, unhex};
use oxicrypt::{AesTls12Key, AesTls13Key, Error, Module, Profile};

const IV: [u8; 12] = [0xC1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
const SALT: [u8; 4] = [0xD1, 2, 3, 4];

/// The records a new seal key can seal.
const SEALS: u64 = 23_726_566;

const FILL: u8 = 0xAA;

/// The two versions of TLS, each with its own key type and methods.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tls {
    V13,
    V12,
}

const VERSIONS: [Tls; 2] = [Tls::V13, Tls::V12];

/// A key of either version.
enum Key {
    V13(AesTls13Key),
    V12(AesTls12Key),
}

impl Tls {
    fn seal_key(self, m: Module, key: &[u8]) -> Result<Key, Error> {
        match self {
            Self::V13 => m.aes_tls13_seal_key(key, &IV).map(Key::V13),
            Self::V12 => m.aes_tls12_seal_key(key, &SALT).map(Key::V12),
        }
    }

    fn open_key(self, m: Module, key: &[u8]) -> Result<Key, Error> {
        match self {
            Self::V13 => m.aes_tls13_open_key(key, &IV, 0).map(Key::V13),
            Self::V12 => m.aes_tls12_open_key(key, &SALT).map(Key::V12),
        }
    }

    /// The bytes a record has besides its content and padding.
    fn overhead(self) -> usize {
        match self {
            Self::V13 => 5 + 1 + 16,
            Self::V12 => 5 + 8 + 16,
        }
    }

    /// The least output an open of a record of `record_len` bytes takes.
    fn body(self, record_len: usize) -> usize {
        match self {
            Self::V13 => record_len - 5 - 16,
            Self::V12 => record_len - 5 - 8 - 16,
        }
    }
}

impl Key {
    /// Seals `content`, in TLS 1.3 without padding.
    fn seal(&mut self, m: Module, ty: u8, content: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::V13(key) => m.aes_tls13_seal(key, ty, content, 0, out),
            Self::V12(key) => m.aes_tls12_seal(key, ty, content, out),
        }
    }

    fn open(&mut self, m: Module, record: &[u8], out: &mut [u8]) -> Result<(u8, usize), Error> {
        match self {
            Self::V13(key) => m.aes_tls13_open(key, record, out),
            Self::V12(key) => m.aes_tls12_open(key, record, out),
        }
    }

    fn left(&self, m: Module) -> u64 {
        match self {
            Self::V13(key) => m.aes_tls13_records_left(key),
            Self::V12(key) => m.aes_tls12_records_left(key),
        }
        .unwrap()
    }
}

/// `len` bytes that differ from their neighbours.
fn content(len: usize) -> Vec<u8> {
    (0..=250).cycle().take(len).collect()
}

/// The next record of `key`, sealed into an output of exactly its length.
fn sealed(m: Module, tls: Tls, key: &mut Key, ty: u8, content: &[u8]) -> Vec<u8> {
    let mut record = vec![FILL; content.len() + tls.overhead()];
    let len = key.seal(m, ty, content, &mut record).unwrap();
    assert_eq!(len, record.len());
    record
}

/// Asserts that `key` opens `record` to `ty` and `content` in an output of
/// exactly the length an open takes.
fn assert_opens(m: Module, tls: Tls, key: &mut Key, record: &[u8], ty: u8, content: &[u8]) {
    let mut out = vec![FILL; tls.body(record.len())];
    let (got, len) = key.open(m, record, &mut out).unwrap();
    assert_eq!((got, &out[..len]), (ty, content));
    assert!(out[len..].iter().all(|b| *b == 0));
}

/// Asserts that `call` returns `error` for an output of `len` bytes cut from
/// a longer buffer, zeroes that output and writes nothing past it.
fn assert_refused<T>(
    error: &Error,
    len: usize,
    what: &str,
    call: impl FnOnce(&mut [u8]) -> Result<T, Error>,
) {
    let mut buffer = vec![FILL; len + 64];
    let (out, past) = buffer.split_at_mut(len);
    assert_eq!(call(out).err().as_ref(), Some(error), "{what}");
    assert!(out.iter().all(|b| *b == 0), "{what}: not zeroed");
    assert!(past.iter().all(|b| *b == FILL), "{what}: past the output");
}

// ----- the crate against the C interface -----

/// `seal <13|12> <key> <iv>` then a type, a padding and a content for each
/// record prints the records; `open <13|12> <key> <iv>` then the records
/// prints each one's type and content. Every string of bytes is in
/// hexadecimal, the types too, and `-` stands for an empty one.
#[cfg(target_os = "linux")]
const HELPER: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "oxicrypt.h"

static uint8_t in[20000], out[20000];

static uintptr_t unhex(const char *text, uint8_t *bytes)
{
    uintptr_t n = 0;
    if (strcmp(text, "-") == 0) return 0;
    for (; text[2 * n] != 0; n++) {
        unsigned byte;
        if (sscanf(text + 2 * n, "%2x", &byte) != 1) exit(90);
        bytes[n] = (uint8_t)byte;
    }
    return n;
}

static void hex(const uint8_t *bytes, uintptr_t n)
{
    if (n == 0) printf("-");
    for (uintptr_t i = 0; i < n; i++) printf("%02x", bytes[i]);
    printf("\n");
}

static void ok(int code, const char *what)
{
    if (code != 0) { fprintf(stderr, "%s: %d\n", what, code); exit(91); }
}

int main(int argc, char **argv)
{
    uint8_t key[32], iv[12], type;
    uintptr_t n;
    if (argc < 5) return 92;
    int seal = strcmp(argv[1], "seal") == 0, tls13 = strcmp(argv[2], "13") == 0;
    uintptr_t key_len = unhex(argv[3], key);
    unhex(argv[4], iv);
    OxiAesTls13Key *k13 = NULL;
    OxiAesTls12Key *k12 = NULL;
    ok(oxi_init(0), "init");
    if (tls13) ok(seal ? oxi_aes_tls13_seal_key_new(key, key_len, iv, &k13)
                       : oxi_aes_tls13_open_key_new(key, key_len, iv, 0, &k13), "key");
    else ok(seal ? oxi_aes_tls12_seal_key_new(key, key_len, iv, &k12)
                 : oxi_aes_tls12_open_key_new(key, key_len, iv, &k12), "key");
    for (int i = 5; i < argc; i += seal ? 3 : 1) {
        if (seal) {
            if (i + 2 >= argc || unhex(argv[i], &type) != 1) return 93;
            uintptr_t padding = strtoul(argv[i + 1], NULL, 10), len = unhex(argv[i + 2], in);
            ok(tls13 ? oxi_aes_tls13_seal(k13, type, in, len, padding, out, sizeof out, &n)
                     : oxi_aes_tls12_seal(k12, type, in, len, out, sizeof out, &n), "seal");
        } else {
            uintptr_t len = unhex(argv[i], in);
            ok(tls13 ? oxi_aes_tls13_open(k13, in, len, out, sizeof out, &type, &n)
                     : oxi_aes_tls12_open(k12, in, len, out, sizeof out, &type, &n), "open");
            printf("%02x ", type);
        }
        hex(out, n);
    }
    oxi_aes_tls13_key_free(k13);
    oxi_aes_tls12_key_free(k12);
    return 0;
}
"#;

/// Builds [`HELPER`] on the C header and against the fixture's library.
#[cfg(target_os = "linux")]
fn helper() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("oxicrypt-tls-records-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (source, program) = (dir.join("helper.c"), dir.join("helper"));
    std::fs::write(&source, HELPER).unwrap();
    let include = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../crates/oxicrypt-ffi/include"
    );
    let built = std::process::Command::new("cc")
        .args([
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", include, "-o",
        ])
        .arg(&program)
        .arg(&source)
        .arg(common::lib_dir().join("liboxicrypt_ffi.so"))
        .arg(format!("-Wl,-rpath,{}", common::lib_dir().display()))
        .output()
        .expect("run cc");
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    program
}

#[cfg(target_os = "linux")]
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    if bytes.is_empty() {
        return "-".to_owned();
    }
    let mut out = String::new();
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

#[cfg(target_os = "linux")]
fn from_hex(text: &str) -> Vec<u8> {
    if text == "-" { Vec::new() } else { unhex(text) }
}

/// The lines the helper prints, one for each record.
#[cfg(target_os = "linux")]
fn run_helper(program: &PathBuf, args: &[String]) -> Vec<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "the helper exited with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    stdout.lines().map(str::to_owned).collect()
}

/// A connection's records, sealed through the crate and opened by the C
/// program, then sealed by the C program and opened through the crate: the
/// same bytes from both, the content type and the length from each open. A
/// method that drops the content type or passes a wrong length fails it, and
/// so does one that calls the other version's function.
#[cfg(target_os = "linux")]
#[test]
fn records_cross_the_c_interface() {
    let m = init(Profile::Unrestricted).unwrap();
    let program = helper();
    // The type, the padding, which TLS 1.2 has not, and the content.
    let records = [
        (22, 0, content(40)),
        (23, 11, content(300)),
        (21, 0, content(2)),
        (23, 0, Vec::new()),
        (23, 100, Vec::new()),
        (0x7F, 1, content(1)),
    ];
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let (version, iv) = match tls {
                Tls::V13 => ("13", &IV[..]),
                Tls::V12 => ("12", &SALT[..]),
            };
            let connection =
                |mode: &str| vec![mode.to_owned(), version.to_owned(), hex(&key), hex(iv)];

            let mut sealing = tls.seal_key(m, &key).unwrap();
            let (mut open_args, mut seal_args) = (connection("open"), connection("seal"));
            let (mut ours, mut opened) = (Vec::new(), Vec::new());
            for (ty, padding, content) in &records {
                let padding = if tls == Tls::V13 { *padding } else { 0 };
                let mut record = vec![FILL; content.len() + padding + tls.overhead() + 9];
                let len = match &mut sealing {
                    Key::V13(key) => m.aes_tls13_seal(key, *ty, content, padding, &mut record),
                    Key::V12(key) => m.aes_tls12_seal(key, *ty, content, &mut record),
                }
                .unwrap();
                assert_eq!(len, content.len() + padding + tls.overhead());
                assert_eq!(record.split_off(len), [FILL; 9]);
                open_args.push(hex(&record));
                seal_args.extend([hex(&[*ty]), padding.to_string(), hex(content)]);
                opened.push(format!("{ty:02x} {}", hex(content)));
                ours.push(record);
            }
            assert_eq!(
                run_helper(&program, &open_args),
                opened,
                "{tls:?}, {key_len}"
            );

            let theirs = run_helper(&program, &seal_args);
            assert_eq!(theirs.len(), records.len());
            let mut opening = tls.open_key(m, &key).unwrap();
            for ((record, ours), (ty, _, content)) in theirs.iter().zip(&ours).zip(&records) {
                let record = from_hex(record);
                assert_eq!(&record, ours, "{tls:?}, {key_len}");
                assert_opens(m, tls, &mut opening, &record, *ty, content);
            }
        }
    }
}

// ----- the crate alone -----

/// The largest content and the count of the records on both sides.
#[test]
fn a_key_counts_the_records_it_seals_and_opens() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let mut sealing = tls.seal_key(m, &key).unwrap();
            let mut opening = tls.open_key(m, &key).unwrap();
            assert_eq!(sealing.left(m), SEALS);
            assert_eq!(opening.left(m), u64::MAX);
            for (done, len) in (1..).zip([1, 1 << 14, 0]) {
                let record = sealed(m, tls, &mut sealing, 23, &content(len));
                assert_opens(m, tls, &mut opening, &record, 23, &content(len));
                assert_eq!(sealing.left(m), SEALS - done);
                assert_eq!(opening.left(m), u64::MAX - done);
            }
        }
    }
}

#[test]
fn a_record_key_debug_prints_only_the_type_name() {
    let m = init(Profile::Unrestricted).unwrap();
    let key13 = m.aes_tls13_seal_key(&[7; 32], &IV).unwrap();
    let key12 = m.aes_tls12_seal_key(&[7; 32], &SALT).unwrap();
    assert_eq!(format!("{key13:?} {key12:?}"), "AesTls13Key AesTls12Key");
}

/// The value of `field` in the JSON object `object`, without its quotes.
fn field<'a>(object: &'a str, field: &str) -> &'a str {
    let (_, value) = object.split_once(&format!("\"{field}\": ")).unwrap();
    value.split([',', '\n']).next().unwrap().trim_matches('"')
}

/// The records of `scripts/gen-tls12-record-vectors.py` with sequence numbers
/// 0 to 2, those of 2^14 bytes of content included: each opens through the
/// crate, and the ones a seal key makes are sealed to the same bytes.
#[test]
fn opens_the_independent_tls12_records() {
    let m = init(Profile::Unrestricted).unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vendor/nist/independent/tls12-records.json"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let (records, full_size) = text.split_once("\"full_size_records\"").unwrap();
    let (full_size, _) = full_size.split_once("\"self_test\"").unwrap();

    let key_of = |object: &str| {
        let key = unhex(field(object, "key"));
        assert_eq!((key.len() * 8).to_string(), field(object, "key_bits"));
        (key, array::<4>(&unhex(field(object, "salt"))))
    };
    let mut opened = Vec::new();
    let mut connection = None;
    for object in records.split("    {").skip(1) {
        let name = field(object, "name");
        let sequence: u64 = field(object, "sequence_number").parse().unwrap();
        let (key, salt) = key_of(object);
        let ty: u8 = field(object, "content_type").parse().unwrap();
        let content = unhex(field(object, "content"));
        let record = unhex(field(object, "record"));
        if sequence == 0 {
            let sealing = m.aes_tls12_seal_key(&key, &salt).unwrap();
            let opening = m.aes_tls12_open_key(&key, &salt).unwrap();
            connection = Some((Key::V12(sealing), Key::V12(opening)));
        } else if sequence > 2 {
            continue;
        }
        let (sealing, opening) = connection.as_mut().unwrap();
        assert_opens(m, Tls::V12, opening, &record, ty, &content);
        if ["first", "second", "empty"].contains(&name) {
            assert_eq!(sealed(m, Tls::V12, sealing, ty, &content), record, "{name}");
        }
        opened.push(name);
    }
    let names = [
        "first",
        "second",
        "empty",
        "other explicit nonce",
        "other version",
    ];
    assert_eq!(opened, [names, names].concat());

    let mut sizes = Vec::new();
    for object in full_size.split("    {").skip(1) {
        let (key, salt) = key_of(object);
        let content = content(field(object, "content_len").parse().unwrap());
        let mut sealing = Key::V12(m.aes_tls12_seal_key(&key, &salt).unwrap());
        let mut opening = Key::V12(m.aes_tls12_open_key(&key, &salt).unwrap());
        let record = unhex(field(object, "record"));
        assert_eq!(sealed(m, Tls::V12, &mut sealing, 23, &content), record);
        assert_opens(m, Tls::V12, &mut opening, &record, 23, &content);
        sizes.push(key.len());
    }
    assert_eq!(sizes, [16, 32]);
}

/// A record whose tag does not verify, then the right one on the same key. A
/// TLS 1.2 key and a TLS 1.3 key that does not skip are closed by the first
/// and refuse the second; a TLS 1.3 key that skips opens it, and from then on
/// is closed as the others are, or before that by more bytes than it was
/// given to skip.
#[test]
fn a_record_that_does_not_verify_closes_the_key_unless_it_skips() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let mut sealing = tls.seal_key(m, &key).unwrap();
            let right = sealed(m, tls, &mut sealing, 23, b"content");
            let mut wrong = right.clone();
            *wrong.last_mut().unwrap() ^= 1;
            let body = tls.body(right.len());

            let mismatch = |opening: &mut Key, left: u64| {
                assert_refused(&Error::TagMismatch, body, "tag", |out| {
                    opening.open(m, &wrong, out)
                });
                assert_eq!(opening.left(m), left);
            };
            let closed = |opening: &mut Key| {
                assert_refused(&Error::KeyExhausted, body, "closed", |out| {
                    opening.open(m, &right, out)
                });
                assert_eq!(opening.left(m), 0);
            };

            let mut opening = tls.open_key(m, &key).unwrap();
            mismatch(&mut opening, 0);
            closed(&mut opening);

            if tls == Tls::V12 {
                continue;
            }
            let skipped = wrong.len() - 5;
            let skipping = |bytes: usize| {
                let bytes = u64::try_from(bytes).unwrap();
                Key::V13(m.aes_tls13_open_key(&key, &IV, bytes).unwrap())
            };
            // Room is left for two more, so only the good open ends it.
            let mut opening = skipping(4 * skipped);
            mismatch(&mut opening, u64::MAX);
            mismatch(&mut opening, u64::MAX);
            assert_opens(m, tls, &mut opening, &right, 23, b"content");
            mismatch(&mut opening, 0);
            closed(&mut opening);

            let mut opening = skipping(2 * skipped);
            mismatch(&mut opening, u64::MAX);
            mismatch(&mut opening, u64::MAX);
            mismatch(&mut opening, 0);
            closed(&mut opening);

            let mut opening = skipping(2 * skipped - 1);
            mismatch(&mut opening, u64::MAX);
            mismatch(&mut opening, 0);
            closed(&mut opening);
        }
    }
}

#[test]
fn a_key_serves_one_direction() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let mut sealing = tls.seal_key(m, &key).unwrap();
            let mut opening = tls.open_key(m, &key).unwrap();
            let record = sealed(m, tls, &mut sealing, 23, b"content");
            assert_refused(&Error::InvalidInput, record.len(), "seal", |out| {
                opening.seal(m, 23, b"content", out)
            });
            assert_refused(&Error::InvalidInput, record.len(), "open", |out| {
                sealing.open(m, &record, out)
            });
            assert_eq!(sealing.left(m), SEALS - 1);
            assert_opens(m, tls, &mut opening, &record, 23, b"content");
        }
    }
}

/// An open key closed by a wrong tag: a seal is refused for the direction,
/// and an open as closed, ahead of what the record or the room would be
/// refused for. No seal key is closed here: through the crate one ends only
/// at its limit or with the module.
#[test]
fn a_closed_key_is_refused_whatever_the_room() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let mut sealing = tls.seal_key(m, &key).unwrap();
            let mut opening = tls.open_key(m, &key).unwrap();
            let right = sealed(m, tls, &mut sealing, 23, b"content");
            let mut wrong = right.clone();
            *wrong.last_mut().unwrap() ^= 1;
            let body = tls.body(right.len());
            assert_refused(&Error::TagMismatch, body, "tag", |out| {
                opening.open(m, &wrong, out)
            });
            for room in [0, body - 1, body, right.len()] {
                for record in [&right[..], &right[..4], &[]] {
                    assert_refused(&Error::KeyExhausted, room, "open", |out| {
                        opening.open(m, record, out)
                    });
                }
                assert_refused(&Error::InvalidInput, room, "seal", |out| {
                    opening.seal(m, 23, b"content", out)
                });
            }
            assert_eq!(opening.left(m), 0);
        }
    }
}

/// Each output is cut from a longer buffer, so a method that passes another
/// length than the slice's own finds the room it was not given.
#[test]
fn an_output_one_byte_too_short_leaves_the_key_as_it_was() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for key_len in [16, 32] {
            let key = content(key_len);
            let mut sealing = tls.seal_key(m, &key).unwrap();
            let mut opening = tls.open_key(m, &key).unwrap();
            let len = 7 + tls.overhead();
            for short in [len - 1, 0] {
                assert_refused(&Error::BufferTooSmall, short, "seal", |out| {
                    sealing.seal(m, 23, b"content", out)
                });
            }
            assert_eq!(sealing.left(m), SEALS);
            let record = sealed(m, tls, &mut sealing, 23, b"content");
            for short in [tls.body(len) - 1, 0] {
                assert_refused(&Error::BufferTooSmall, short, "open", |out| {
                    opening.open(m, &record, out)
                });
            }
            assert_eq!(opening.left(m), u64::MAX);
            assert_opens(m, tls, &mut opening, &record, 23, b"content");
        }
    }
}

/// The refusals of a constructor, and of a seal or an open that leave the key
/// as it was: after all of them the next record is still the key's first.
#[test]
fn a_refused_argument_leaves_the_key_as_it_was() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        for len in [0, 15, 17, 24, 31, 33] {
            let key = content(len);
            assert_eq!(tls.seal_key(m, &key).err(), Some(Error::InvalidInput));
            assert_eq!(tls.open_key(m, &key).err(), Some(Error::InvalidInput));
        }

        let key = content(32);
        let mut sealing = tls.seal_key(m, &key).unwrap();
        let mut opening = tls.open_key(m, &key).unwrap();
        assert_refused(&Error::InvalidPayloadLength, 17_000, "content", |out| {
            sealing.seal(m, 23, &content((1 << 14) + 1), out)
        });
        if let Key::V13(sealing) = &mut sealing {
            let too_long = usize::try_from(isize::MAX).unwrap() + 1;
            for (ty, padding, error) in [
                (0, 0, Error::InvalidInput),
                (23, (1 << 14) - 6, Error::InvalidPayloadLength),
                (23, too_long - 1, Error::InvalidPayloadLength),
                (23, too_long, Error::InvalidInput),
                (23, usize::MAX, Error::InvalidInput),
            ] {
                assert_refused(&error, 17_000, "type or padding", |out| {
                    m.aes_tls13_seal(sealing, ty, b"content", padding, out)
                });
            }
        }
        assert_eq!(sealing.left(m), SEALS);

        let record = sealed(m, tls, &mut sealing, 23, b"content");
        let with_length = |len: u16| {
            let mut changed = record.clone();
            changed[3..5].copy_from_slice(&len.to_be_bytes());
            changed
        };
        let right = u16::try_from(record.len() - 5).unwrap();
        let (least, most) = match tls {
            Tls::V13 => (17, (1 << 14) + 17),
            Tls::V12 => (24, (1 << 14) + 24),
        };
        // Its body has the length its field states, so only the minimum
        // refuses it.
        let mut below = with_length(least - 1);
        below.truncate(5 + usize::from(least - 1));
        assert_eq!(below.len(), 5 + usize::from(least - 1));
        for (what, refused, error) in [
            ("empty", Vec::new(), Error::LengthMismatch),
            ("no header", record[..4].to_vec(), Error::LengthMismatch),
            ("below the least", below, Error::LengthMismatch),
            ("a byte less", with_length(right - 1), Error::LengthMismatch),
            ("at the most", with_length(most), Error::LengthMismatch),
            (
                "past it",
                with_length(most + 1),
                Error::InvalidPayloadLength,
            ),
            (
                "cut",
                record[..record.len() - 1].to_vec(),
                Error::LengthMismatch,
            ),
        ] {
            assert_refused(&error, 64, what, |out| opening.open(m, &refused, out));
        }
        assert_refused(&Error::LengthMismatch, 0, "both empty", |out| {
            opening.open(m, &[], out)
        });
        assert_eq!(opening.left(m), u64::MAX);
        assert_opens(m, tls, &mut opening, &record, 23, b"content");
    }
}

/// TLS 1.2 gives no meaning to a type of 0, and the key writes and returns it.
#[test]
fn a_tls12_key_takes_any_content_type() {
    let m = init(Profile::Unrestricted).unwrap();
    let mut sealing = Tls::V12.seal_key(m, &[7; 32]).unwrap();
    let mut opening = Tls::V12.open_key(m, &[7; 32]).unwrap();
    for ty in [0, 255] {
        let record = sealed(m, Tls::V12, &mut sealing, ty, b"content");
        assert_eq!(record[0], ty);
        assert_opens(m, Tls::V12, &mut opening, &record, ty, b"content");
    }
}

// ----- the profile and the module state -----

#[test]
fn a_record_key_of_a_restricted_size_is_refused() {
    common::run_in_child("a_record_key_of_a_restricted_size_is_refused_child");
}

#[test]
#[ignore = "run by a_record_key_of_a_restricted_size_is_refused in a process initialised under Cnsa2"]
fn a_record_key_of_a_restricted_size_is_refused_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for tls in VERSIONS {
        let restricted = Some(Error::AlgorithmRestricted);
        assert_eq!(tls.seal_key(m, &[7; 16]).err(), restricted);
        assert_eq!(tls.open_key(m, &[7; 16]).err(), restricted);
        let mut sealing = tls.seal_key(m, &[7; 32]).unwrap();
        let mut opening = tls.open_key(m, &[7; 32]).unwrap();
        let record = sealed(m, tls, &mut sealing, 23, b"content");
        assert_opens(m, tls, &mut opening, &record, 23, b"content");
    }
}

/// The constructors on a library that was never initialised, where no handle
/// can be made.
#[cfg(target_os = "linux")]
#[test]
fn a_record_key_on_a_module_not_operational_is_refused() {
    common::run_in_child_with_shim(
        "a_record_key_on_a_module_not_operational_is_refused_child",
        &common::shim_without_init("noinit-tls-records"),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by a_record_key_on_a_module_not_operational_is_refused in a process whose library is not operational"]
fn a_record_key_on_a_module_not_operational_is_refused_child() {
    let m = init(Profile::Cnsa2).unwrap();
    for tls in VERSIONS {
        // The state comes before the profile and the length of the key.
        for len in [32, 16, 15] {
            let refused = Some(Error::NotOperational);
            assert_eq!(tls.seal_key(m, &content(len)).err(), refused);
            assert_eq!(tls.open_key(m, &content(len)).err(), refused);
        }
    }
}

// ----- the crate against functions of the test's own -----

/// Stands for the library's functions. Each returns the code in the
/// environment for the arguments the first test below passes, and 98 for any
/// other. A constructor, a seal and an open write their name and the numbers
/// they were given to the environment. A seal and an open fill their whole
/// output and report the length in the environment, and a count reports the
/// one there. A constructor writes a handle of its own when the code is 0,
/// unless the environment asks for none. A free counts the frees of each
/// handle in the environment, and one of no handle of its version as -1.
#[cfg(target_os = "linux")]
const CODE_SHIM: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static long number(const char *name) { return atol(getenv(name)); }
#define CODE ((int)number("OXICRYPT_TEST_CODE"))
static char handles[4];
static int freed[4];
typedef unsigned long long number_t;
static void saw(const char *name, number_t a, number_t b, number_t c, number_t d)
{
    char text[128];
    snprintf(text, sizeof text, "%s %llu %llu %llu %llu", name, a, b, c, d);
    setenv("OXICRYPT_TEST_SAW", text, 1);
}
static int make(int id, const uint8_t *k, uintptr_t n, const uint8_t *iv, uintptr_t iv_len,
                void **out)
{
    if (n != 16 || memcmp(k, "a sixteen b. key", 16) != 0) return 98;
    if (memcmp(iv, "twelve bytes", iv_len) != 0) return 98;
    *out = CODE == 0 && number("OXICRYPT_TEST_HANDLE") ? &handles[id] : NULL;
    return CODE;
}
static void drop(int first, void *h)
{
    char text[64];
    for (int id = first; id < first + 2; id++)
        if (h == &handles[id]) {
            freed[id]++;
            snprintf(text, sizeof text, "%d %d %d %d", freed[0], freed[1], freed[2], freed[3]);
            setenv("OXICRYPT_TEST_FREED", text, 1);
            return;
        }
    setenv("OXICRYPT_TEST_FREED", "-1", 1);
}
static int fill(uint8_t *out, uintptr_t cap, uintptr_t *written)
{
    if (cap != 50) return 98;
    memset(out, 0x5A, cap);
    *written = (uintptr_t)number("OXICRYPT_TEST_WRITTEN");
    return CODE;
}
int oxi_aes_tls13_seal_key_new(const uint8_t *k, uintptr_t n, const uint8_t *iv, void **out)
{ saw("seal13_new", n, 0, 0, 0); return make(0, k, n, iv, 12, out); }
int oxi_aes_tls13_open_key_new(const uint8_t *k, uintptr_t n, const uint8_t *iv, uint64_t skip,
                               void **out)
{
    saw("open13_new", n, skip, 0, 0);
    return skip == 0x123456789A ? make(1, k, n, iv, 12, out) : 98;
}
int oxi_aes_tls12_seal_key_new(const uint8_t *k, uintptr_t n, const uint8_t *salt, void **out)
{ saw("seal12_new", n, 0, 0, 0); return make(2, k, n, salt, 4, out); }
int oxi_aes_tls12_open_key_new(const uint8_t *k, uintptr_t n, const uint8_t *salt, void **out)
{ saw("open12_new", n, 0, 0, 0); return make(3, k, n, salt, 4, out); }
int oxi_aes_tls13_seal(void *h, uint8_t type, const uint8_t *in, uintptr_t n, uintptr_t padding,
                       uint8_t *out, uintptr_t cap, uintptr_t *written)
{
    saw("seal13", type, n, padding, cap);
    if (h != &handles[0] || type != 22 || n != 7 || memcmp(in, "content", 7) != 0) return 98;
    return padding == 3 ? fill(out, cap, written) : 98;
}
int oxi_aes_tls12_seal(void *h, uint8_t type, const uint8_t *in, uintptr_t n, uint8_t *out,
                       uintptr_t cap, uintptr_t *written)
{
    saw("seal12", type, n, cap, 0);
    if (h != &handles[2] || type != 22 || n != 7 || memcmp(in, "content", 7) != 0) return 98;
    return fill(out, cap, written);
}
#define OPEN(name, id) \
    int oxi_aes_##name##_open(void *h, const uint8_t *in, uintptr_t n, uint8_t *out, \
                              uintptr_t cap, uint8_t *type, uintptr_t *written) \
    { \
        saw(id == 1 ? "open13" : "open12", n, cap, 0, 0); \
        if (h != &handles[id] || n != 8 || memcmp(in, "a record", 8) != 0) return 98; \
        *type = 21; \
        return fill(out, cap, written); \
    }
OPEN(tls13, 1) OPEN(tls12, 3)
#define LEFT(name, first) \
    int oxi_aes_##name##_key_records_left(void *h, uint64_t *out) \
    { \
        if (h != &handles[first] && h != &handles[first + 1]) return 98; \
        *out = (uint64_t)number("OXICRYPT_TEST_LEFT"); \
        return CODE; \
    }
LEFT(tls13, 0) LEFT(tls12, 2)
void oxi_aes_tls13_key_free(void *h) { drop(0, h); }
void oxi_aes_tls12_key_free(void *h) { drop(2, h); }
"#;

#[cfg(target_os = "linux")]
#[test]
fn each_record_code_has_its_result_and_a_drop_frees_once() {
    common::run_in_child_with_shim(
        "each_record_code_has_its_result_and_a_drop_frees_once_child",
        &common::shim("tls-record-codes", CODE_SHIM),
    );
}

/// Sets what [`CODE_SHIM`] reads, in a child process whose one test runs
/// alone.
#[cfg(target_os = "linux")]
fn set(name: &str, value: i64) {
    // SAFETY: the one test of the process runs alone, so no other thread
    // reads or writes the environment.
    unsafe { std::env::set_var(name, value.to_string()) };
}

/// The frees [`CODE_SHIM`] has counted.
#[cfg(target_os = "linux")]
fn freed() -> Option<String> {
    std::env::var("OXICRYPT_TEST_FREED").ok()
}

/// The four keys of the shim, a seal key and an open key of each version.
#[cfg(target_os = "linux")]
#[allow(clippy::type_complexity)]
fn shim_keys(
    m: Module,
) -> (
    [Result<AesTls13Key, Error>; 2],
    [Result<AesTls12Key, Error>; 2],
) {
    let (key, salt) = (b"a sixteen b. key", b"twel");
    (
        [
            m.aes_tls13_seal_key(key, b"twelve bytes"),
            m.aes_tls13_open_key(key, b"twelve bytes", 0x12_3456_789A),
        ],
        [
            m.aes_tls12_seal_key(key, salt),
            m.aes_tls12_open_key(key, salt),
        ],
    )
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by each_record_code_has_its_result_and_a_drop_frees_once in a process where a shim stands for the library's functions"]
fn each_record_code_has_its_result_and_a_drop_frees_once_child() {
    let m = init(Profile::Cnsa2).unwrap();
    set("OXICRYPT_TEST_LEFT", 77);
    set("OXICRYPT_TEST_CODE", 0);
    set("OXICRYPT_TEST_HANDLE", 0);
    let (tls13, tls12) = shim_keys(m);
    let null = [const { Some(Error::NullPointer) }; 2];
    assert_eq!(tls13.map(Result::err), null);
    assert_eq!(tls12.map(Result::err), null);

    set("OXICRYPT_TEST_HANDLE", 1);
    let ([seal13, open13], [seal12, open12]) = shim_keys(m);
    let (mut seal13, mut open13) = (seal13.unwrap(), open13.unwrap());
    let (mut seal12, mut open12) = (seal12.unwrap(), open12.unwrap());
    let mut results = |code: i32, written: i64| {
        set("OXICRYPT_TEST_CODE", i64::from(code));
        set("OXICRYPT_TEST_WRITTEN", written);
        let mut out = [[FILL; 50]; 4];
        let results = [
            m.aes_tls13_seal(&mut seal13, 22, b"content", 3, &mut out[0])
                .map(|len| (21, len)),
            m.aes_tls13_open(&mut open13, b"a record", &mut out[1]),
            m.aes_tls12_seal(&mut seal12, 22, b"content", &mut out[2])
                .map(|len| (21, len)),
            m.aes_tls12_open(&mut open12, b"a record", &mut out[3]),
        ];
        for (result, out) in results.iter().zip(&out) {
            let expected = if result.is_ok() { 0x5A } else { 0 };
            assert_eq!(*out, [expected; 50], "code {code}, {result:?}");
        }
        let left = [
            m.aes_tls13_records_left(&seal13),
            m.aes_tls13_records_left(&open13),
            m.aes_tls12_records_left(&seal12),
            m.aes_tls12_records_left(&open12),
        ];
        (results, left)
    };

    for (written, len) in [(0, 0), (1, 1), (49, 49), (50, 50)] {
        let (got, left) = results(0, written);
        assert_eq!(got, [(); 4].map(|()| Ok((21, len))));
        assert_eq!(left, [(); 4].map(|()| Ok(77)));
    }
    // A length the output does not have.
    let (got, _) = results(0, 51);
    assert_eq!(got, [const { Err(Error::Internal) }; 4]);
    for (code, error) in [
        (1, Error::NotOperational),
        (5, Error::InvalidInput),
        (6, Error::AlgorithmRestricted),
        (10, Error::NullPointer),
        (11, Error::BufferTooSmall),
        (22, Error::TagMismatch),
        (23, Error::LengthMismatch),
        (26, Error::InvalidPayloadLength),
        (32, Error::Busy),
        (34, Error::KeyExhausted),
        (255, Error::Internal),
        (99, Error::Unknown(99)),
        (-1, Error::Unknown(-1)),
    ] {
        let (got, left) = results(code, 27);
        assert_eq!(got, [(); 4].map(|()| Err(error.clone())), "code {code}");
        assert_eq!(left, [(); 4].map(|()| Err(error.clone())), "code {code}");
        let (tls13, tls12) = shim_keys(m);
        let refused = [(); 2].map(|()| Some(error.clone()));
        assert_eq!(tls13.map(Result::err), refused, "code {code}");
        assert_eq!(tls12.map(Result::err), refused, "code {code}");
    }

    // Nothing was freed so far, a refused constructor included; each drop
    // then frees its own handle through its own version's function, once.
    assert_eq!(freed(), None);
    drop(seal13);
    assert_eq!(freed().unwrap(), "1 0 0 0");
    drop(open12);
    assert_eq!(freed().unwrap(), "1 0 0 1");
    drop(open13);
    assert_eq!(freed().unwrap(), "1 1 0 1");
    drop(seal12);
    assert_eq!(freed().unwrap(), "1 1 1 1");

    // Control: the shim refuses arguments it does not expect.
    set("OXICRYPT_TEST_CODE", 0);
    let refused = m.aes_tls12_seal_key(b"a sixteen b. kex", b"twel");
    assert_eq!(refused.err(), Some(Error::Unknown(98)));
    let refused = m.aes_tls13_open_key(b"a sixteen b. key", b"twelve bytes", 0);
    assert_eq!(refused.err(), Some(Error::Unknown(98)));
}

/// No method refuses an argument itself: each call reaches the library with
/// the arguments it was given and returns the library's code.
#[cfg(target_os = "linux")]
#[test]
fn the_library_decides_every_refusal() {
    common::run_in_child_with_shim(
        "the_library_decides_every_refusal_child",
        &common::shim("tls-library-decides", CODE_SHIM),
    );
}

/// Each call has an argument [`CODE_SHIM`] does not expect, so the answer is
/// its 98, which the crate makes nowhere itself. Each count is 0, as for a
/// key that is closed or spent.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by the_library_decides_every_refusal in a process where a shim stands for the library's functions"]
fn the_library_decides_every_refusal_child() {
    let saw = |call: String| {
        assert_eq!(std::env::var("OXICRYPT_TEST_SAW").unwrap(), call);
    };
    let m = init(Profile::Cnsa2).unwrap();
    let refused = Error::Unknown(98);
    for key in [0, 15, 16, 33].map(content) {
        let n = key.len();
        let made = m.aes_tls13_seal_key(&key, &IV);
        assert_eq!(made.err().as_ref(), Some(&refused));
        saw(format!("seal13_new {n} 0 0 0"));
        for skip in [0, 1, 1 << 63, u64::MAX] {
            let made = m.aes_tls13_open_key(&key, &IV, skip);
            assert_eq!(made.err().as_ref(), Some(&refused), "{skip}");
            saw(format!("open13_new {n} {skip} 0 0"));
        }
        let made = m.aes_tls12_seal_key(&key, &SALT);
        assert_eq!(made.err().as_ref(), Some(&refused));
        saw(format!("seal12_new {n} 0 0 0"));
        let made = m.aes_tls12_open_key(&key, &SALT);
        assert_eq!(made.err().as_ref(), Some(&refused));
        saw(format!("open12_new {n} 0 0 0"));
    }

    set("OXICRYPT_TEST_CODE", 0);
    set("OXICRYPT_TEST_HANDLE", 1);
    set("OXICRYPT_TEST_LEFT", 0);
    let (tls13, tls12) = shim_keys(m);
    // Both keys of a version, so each method has one of the other direction.
    let (mut tls13, mut tls12) = (tls13.map(Result::unwrap), tls12.map(Result::unwrap));
    let too_long = usize::try_from(isize::MAX).unwrap() + 1;
    for text in [0, 4, 100, 17_000].map(content) {
        let n = text.len();
        for room in [0, 1, 50] {
            for key in &mut tls13 {
                for ty in [0, 22] {
                    for padding in [0, 1 << 14, too_long, usize::MAX] {
                        assert_refused(&refused, room, "seal 1.3", |out| {
                            m.aes_tls13_seal(key, ty, &text, padding, out)
                        });
                        saw(format!("seal13 {ty} {n} {padding} {room}"));
                    }
                }
                assert_refused(&refused, room, "open 1.3", |out| {
                    m.aes_tls13_open(key, &text, out)
                });
                saw(format!("open13 {n} {room} 0 0"));
            }
            for key in &mut tls12 {
                for ty in [0, 22] {
                    assert_refused(&refused, room, "seal 1.2", |out| {
                        m.aes_tls12_seal(key, ty, &text, out)
                    });
                    saw(format!("seal12 {ty} {n} {room} 0"));
                }
                assert_refused(&refused, room, "open 1.2", |out| {
                    m.aes_tls12_open(key, &text, out)
                });
                saw(format!("open12 {n} {room} 0 0"));
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn an_unwinding_panic_frees_the_keys() {
    common::run_in_child_with_shim(
        "an_unwinding_panic_frees_the_keys_child",
        &common::shim("tls-unwind", CODE_SHIM),
    );
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "run by an_unwinding_panic_frees_the_keys in a process where a shim stands for the library's functions"]
fn an_unwinding_panic_frees_the_keys_child() {
    let m = init(Profile::Cnsa2).unwrap();
    set("OXICRYPT_TEST_CODE", 0);
    set("OXICRYPT_TEST_HANDLE", 1);
    let unwound = std::panic::catch_unwind(|| {
        let (tls13, tls12) = shim_keys(m);
        let _keys = (tls13.map(Result::unwrap), tls12.map(Result::unwrap));
        assert_eq!(freed(), None);
        panic!("with the four keys alive");
    });
    let message = unwound.unwrap_err();
    assert_eq!(
        message.downcast_ref::<&str>(),
        Some(&"with the four keys alive")
    );
    assert_eq!(freed().unwrap(), "1 1 1 1");
}

// ----- the memory the crate and the library give back -----

/// Ends the process with status 42 when a block is freed that holds the key
/// or the content of the tests below. The library's own functions run.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const FREE_SHIM: &str = r#"
#define _GNU_SOURCE
#include <malloc.h>
#include <string.h>
#include <unistd.h>
extern void __libc_free(void *);
void free(void *p)
{
    if (p != 0) {
        size_t n = malloc_usable_size(p);
        if (memmem(p, n, "the traffic key!", 16) || memmem(p, n, "content of a record", 19))
            _exit(42);
    }
    __libc_free(p);
}
"#;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const FREED_KEY: &[u8; 16] = b"the traffic key!";
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const FREED_CONTENT: &[u8; 19] = b"content of a record";

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[allow(clippy::print_stderr)]
#[test]
fn no_freed_block_holds_the_key_or_the_content() {
    eprintln!("skipped: only glibc lets a preloaded object replace `free`");
}

/// A copy the crate or the library makes on the heap is zeroed before it is
/// freed. A copy on the stack is not seen, nor is a block that `realloc`
/// gives back.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn no_freed_block_holds_the_key_or_the_content() {
    let shim = common::shim("tls-freed", FREE_SHIM);
    common::run_in_child_with_shim("no_freed_block_holds_the_key_or_the_content_child", &shim);
    // Controls: the shim ends a process that frees either.
    for control in ["a_freed_key_child", "a_freed_content_child"] {
        let ended = common::output_of_child_with_shim(control, &shim);
        assert_eq!(ended.status.code(), Some(42), "{control}");
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[ignore = "a control of no_freed_block_holds_the_key_or_the_content, which its shim ends"]
fn a_freed_key_child() {
    drop(std::hint::black_box(FREED_KEY.to_vec()));
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[ignore = "a control of no_freed_block_holds_the_key_or_the_content, which its shim ends"]
fn a_freed_content_child() {
    drop(std::hint::black_box(FREED_CONTENT.to_vec()));
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[ignore = "run by no_freed_block_holds_the_key_or_the_content in a process where a shim stands for free"]
fn no_freed_block_holds_the_key_or_the_content_child() {
    let m = init(Profile::Unrestricted).unwrap();
    for tls in VERSIONS {
        let mut sealing = tls.seal_key(m, FREED_KEY).unwrap();
        let mut opening = tls.open_key(m, FREED_KEY).unwrap();
        let (mut record, mut out) = ([0; 64], [0; 64]);
        let len = sealing.seal(m, 23, FREED_CONTENT, &mut record).unwrap();
        let got = opening.open(m, &record[..len], &mut out);
        assert_eq!(got, Ok((23, FREED_CONTENT.len())));
        assert_eq!(out[..FREED_CONTENT.len()], FREED_CONTENT[..]);
    }
}
