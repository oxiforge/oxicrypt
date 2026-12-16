//! Helpers shared by the integration tests: starting the module, running a
//! test in a process of its own, and reading the vendored JSON vectors.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;

use oxicrypt_kdf::KdfError;
use oxicrypt_module::{Error, KatEntry};

/// Stands in for the pre-operational integrity test, which cannot pass in an
/// unsigned test binary.
pub const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
    name: "integrity not verifiable in an unsigned test binary",
    run: || Ok(()),
}];

/// Brings the module to `Operational` under `Unrestricted`, with no
/// algorithm self-tests.
pub fn start() {
    let _ = oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]);
    assert_eq!(oxicrypt_module::require_operational(), Ok(()));
}

/// Set in the child process that runs one test on its own.
const CHILD: &str = "OXICRYPT_KDF_TEST_CHILD";

/// Runs `body` in a process of its own.
///
/// The module state and profile are process-global and each transition is
/// one-way, so a test that needs another state or profile re-executes this
/// binary for itself alone and checks that exactly that test ran and passed
/// there.
pub fn isolated(name: &str, body: impl FnOnce()) {
    if std::env::var_os(CHILD).is_some() {
        body();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed"),
        "{name} did not pass in its own process:\n{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `KdfError::Module(Error::InvalidInput)`.
pub const INVALID: Result<(), KdfError> = Err(KdfError::Module(Error::InvalidInput));

/// Fills a buffer of `len` bytes with a non-zero pattern that differs from
/// any derived output the tests compare it with.
pub fn sentinel(len: usize) -> Vec<u8> {
    (0..len).map(|i| 0xA5 ^ (i as u8)).collect()
}

/// What a call returned, and whether it left its output buffer as passed.
pub type Outcome = (Result<(), KdfError>, bool);

/// Runs `f` on a [`sentinel`]-filled buffer of `len` bytes and reports its
/// result and whether the buffer still holds the sentinel.
pub fn on(len: usize, f: impl FnOnce(&mut [u8]) -> Result<(), KdfError>) -> Outcome {
    let mut out = sentinel(len);
    let result = f(&mut out);
    (result, out == sentinel(len))
}

/// Decodes a hex string.
pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Reads a workspace-relative file.
pub fn read_workspace_file(path: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

// ── Minimal JSON reader ─────────────────────────────────────────────────────
//
// No workspace crate depends on a JSON parser directly. The vectors use only objects,
// arrays, strings without escapes, non-negative integers and booleans, which
// is all this reader accepts; anything else panics rather than being skipped.

#[derive(Debug)]
pub enum Json {
    Obj(BTreeMap<String, Json>),
    Arr(Vec<Json>),
    Str(String),
    Num(u64),
    Bool(bool),
}

impl Json {
    pub fn parse(text: &str) -> Json {
        let mut r = Reader {
            b: text.as_bytes(),
            i: 0,
        };
        let v = r.value();
        r.ws_end();
        v
    }
    pub fn get(&self, key: &str) -> &Json {
        self.opt(key).unwrap_or_else(|| panic!("missing key {key}"))
    }
    pub fn opt(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            other => panic!("not an object: {other:?}"),
        }
    }
    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("not a string: {other:?}"),
        }
    }
    pub fn num(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            other => panic!("not a number: {other:?}"),
        }
    }
    pub fn boolean(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            other => panic!("not a boolean: {other:?}"),
        }
    }
    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("not an array: {other:?}"),
        }
    }
}

struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn ws(&mut self) {
        while self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn ws_end(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        assert_eq!(self.i, self.b.len(), "trailing bytes after the JSON value");
    }
    fn expect(&mut self, c: u8) {
        self.ws();
        assert_eq!(self.b[self.i], c, "unexpected byte at {}", self.i);
        self.i += 1;
    }
    fn literal(&mut self, word: &[u8]) {
        assert_eq!(
            &self.b[self.i..self.i + word.len()],
            word,
            "bad literal at {}",
            self.i
        );
        self.i += word.len();
    }
    fn value(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                loop {
                    let Json::Str(k) = self.value() else {
                        panic!("object key is not a string at {}", self.i)
                    };
                    self.expect(b':');
                    let v = self.value();
                    assert!(m.insert(k, v).is_none(), "duplicate key");
                    self.ws();
                    let c = self.b[self.i];
                    self.i += 1;
                    match c {
                        b',' => {}
                        b'}' => return Json::Obj(m),
                        _ => panic!("bad object separator at {}", self.i),
                    }
                }
            }
            b'[' => {
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(a);
                }
                loop {
                    a.push(self.value());
                    self.ws();
                    let c = self.b[self.i];
                    self.i += 1;
                    match c {
                        b',' => {}
                        b']' => return Json::Arr(a),
                        _ => panic!("bad array separator at {}", self.i),
                    }
                }
            }
            b'"' => {
                self.i += 1;
                let start = self.i;
                while self.b[self.i] != b'"' {
                    assert_ne!(self.b[self.i], b'\\', "escape in string at {}", self.i);
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i])
                    .unwrap()
                    .to_owned();
                self.i += 1;
                Json::Str(s)
            }
            b't' => {
                self.literal(b"true");
                Json::Bool(true)
            }
            b'f' => {
                self.literal(b"false");
                Json::Bool(false)
            }
            c if c.is_ascii_digit() => {
                let start = self.i;
                while self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[start..self.i]).unwrap();
                Json::Num(s.parse().unwrap())
            }
            c => panic!("unsupported JSON byte {c:#04x} at {}", self.i),
        }
    }
}
