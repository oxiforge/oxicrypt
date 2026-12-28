//! What the C header documents of the RSA verification functions, against the
//! codes and the order that the unit tests of `oxicrypt-ffi` hold them to, and
//! the verification example of the usage guide, against the copy of it that a
//! documentation test compiles.

use super::hash_sources::{changed, collapsed};
use super::{FFI_HEADER, header_contract, read_source, returns_bullets};

const PARAMS: &str = "const uint8_t *n_ptr, uint64_t e, const uint8_t *msg_ptr, \
                      uintptr_t msg_len, const uint8_t *sig_ptr";

const ORDER: &str = "Returns the first of, in this order:";

const SAFETY: &str = "# Safety `n_ptr` and `sig_ptr` must each be NULL or valid for reads of the \
                      length above, and `msg_ptr` NULL or valid for reads of `msg_len` bytes. No \
                      other thread may write any of the three during the call.";

/// One of the functions.
#[derive(Clone, Copy)]
struct Function {
    pss: bool,
    /// The bytes of the modulus and of the signature.
    len: u32,
    bits: u32,
    hash: u32,
    /// The bytes of the hash, and so of the salt.
    hash_len: u32,
}

impl Function {
    fn all() -> Vec<Self> {
        let mut all = Vec::new();
        for pss in [false, true] {
            for (len, bits) in [(256, 2048), (384, 3072), (512, 4096)] {
                all.extend(
                    [(32, 256), (48, 384), (64, 512)].map(|(hash_len, hash)| Self {
                        pss,
                        len,
                        bits,
                        hash,
                        hash_len,
                    }),
                );
            }
        }
        all
    }

    fn name(self) -> String {
        let scheme = if self.pss { "pss" } else { "pkcs1_v15" };
        format!("oxi_rsa_{scheme}_verify_{}_sha{}", self.bits, self.hash)
    }

    /// The sentence that names the scheme, the size and the hash.
    fn summary(self) -> String {
        let Self {
            bits,
            hash,
            hash_len,
            ..
        } = self;
        if self.pss {
            format!(
                "Verify an RSASSA-PSS signature with a {bits}-bit RSA public key, SHA-{hash} as \
                 both message hash and MGF1 hash, salt length {hash_len} bytes (FIPS 186-5 §5.4 / \
                 RFC 8017 §8.1)."
            )
        } else {
            format!(
                "Verify an RSASSA-PKCS#1-v1.5 signature with a {bits}-bit RSA public key, \
                 SHA-{hash} hash (FIPS 186-5 §5.4 / RFC 8017 §8.2)."
            )
        }
    }

    /// Each bullet of the return codes, in the order of the checks. No
    /// `msg_len` holds a message too long for SHA-384 or SHA-512, so their
    /// functions name no such length.
    fn codes(self) -> Vec<String> {
        let scheme = if self.pss { "PSS" } else { "PKCS#1 v1.5" };
        let inputs = if self.hash == 256 {
            "the signature is not below the modulus, or the message is longer than 2^61 − 1 bytes."
        } else {
            "or the signature is not below the modulus."
        };
        [
            "`NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.",
            "`InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`, `msg_len` exceeds \
             `SIZE_MAX / 2`, or a range runs past the end of the address space.",
            "`NotOperational = 1`: the module is not operational.",
            &format!(
                "`AlgorithmRestricted = 6`: the active profile does not admit RSA-{} {scheme} \
                 verification with SHA-{}.",
                self.bits, self.hash
            ),
            "`NotOperational = 1`: the module leaves the operational state during the \
             verification, whichever answer it was.",
            &format!(
                "`InvalidInput = 5`: the modulus is even or its top bit is clear, `e` is even or \
                 below 65537, {inputs}"
            ),
            "`TagMismatch = 22`: the signature does not verify.",
            "`Ok = 0`: the signature is valid.",
        ]
        .map(str::to_owned)
        .to_vec()
    }
}

/// What keeps the comment of each function in `header` from being its
/// summary, what it reads, its codes under [`ORDER`] and then [`SAFETY`],
/// without a deprecation.
fn header_faults(header: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for function in Function::all() {
        let name = function.name();
        let Some((comment, params)) = header_contract(header, &name) else {
            faults.push(format!("{name}: no one declaration with a comment"));
            continue;
        };
        if collapsed(params) != PARAMS {
            faults.push(format!("{name}: takes ({params})"));
        }
        let text = collapsed(comment);
        let len = function.len;
        for phrase in [
            function.summary(),
            format!("Reads exactly {len} bytes from `n_ptr`"),
            "takes the public exponent `e` as a `uint64_t`".to_owned(),
            "reads `msg_len` bytes from `msg_ptr`".to_owned(),
            format!("reads exactly {len} bytes from `sig_ptr`."),
            ORDER.to_owned(),
        ] {
            if !text.contains(&phrase) {
                faults.push(format!("{name}: does not say `{phrase}`"));
            }
        }
        if !text.ends_with(SAFETY) {
            faults.push(format!("{name}: does not end with `{SAFETY}`"));
        }
        if text.contains("Deprecated") {
            faults.push(format!("{name}: is deprecated"));
        }
        let stated = returns_bullets(comment);
        if stated != function.codes() {
            faults.push(format!("{name}: states {stated:?}"));
        }
    }
    faults
}

#[test]
fn rsa_verify_header_contracts() {
    let header = read_source(FFI_HEADER);
    assert_eq!(header_faults(&header), Vec::<String>::new());
    let declared = header
        .lines()
        .filter(|line| line.starts_with("int oxi_rsa_") && line.contains("_verify_"))
        .count();
    assert_eq!(declared, Function::all().len());

    let null = " - `NullPointer = 10`: `n_ptr` or `sig_ptr` is NULL.\n";
    let range = " - `InvalidInput = 5`: `msg_ptr` is NULL with a non-zero `msg_len`,\n   \
                 `msg_len` exceeds `SIZE_MAX / 2`, or a range runs past the end of the\n   \
                 address space.\n";
    let left = " - `NotOperational = 1`: the module leaves the operational state during\n   \
                the verification, whichever answer it was.\n";
    let key = " - `InvalidInput = 5`: the modulus is even";
    let ok = " - `Ok = 0`: the signature is valid.\n";
    for function in Function::all() {
        let name = function.name();
        let Function { len, hash, .. } = function;
        // Each change, and what the one fault it causes says.
        let changes = [
            (
                key.to_owned(),
                " - `TagMismatch = 22`: the modulus is even".to_owned(),
                "states",
            ),
            (left.to_owned(), String::new(), "states"),
            (format!("{null}{range}"), format!("{range}{null}"), "states"),
            (
                ok.to_owned(),
                format!("{ok} - `Busy = 32`: another call runs.\n"),
                "states",
            ),
            (
                format!("verification with SHA-{hash}."),
                "verification with SHA-224.".to_owned(),
                "states",
            ),
            (
                format!("does not admit RSA-{}", function.bits),
                "does not admit RSA-1024".to_owned(),
                "states",
            ),
            (
                ORDER.to_owned(),
                "Returns one of:".to_owned(),
                "does not say",
            ),
            (
                format!("{}-bit RSA", function.bits),
                "1024-bit RSA".to_owned(),
                "does not say",
            ),
            (
                format!("Reads exactly {len} bytes"),
                "Reads exactly 128 bytes".to_owned(),
                "does not say",
            ),
            (
                "`uint64_t`".to_owned(),
                "`uint32_t`".to_owned(),
                "does not say `takes the public exponent",
            ),
            (
                "`msg_len`".to_owned(),
                "some".to_owned(),
                "does not say `reads `msg_len` bytes",
            ),
            (
                "NULL or valid for reads of `msg_len` bytes.".to_owned(),
                "NULL or valid.".to_owned(),
                "does not end with",
            ),
            (
                " No other\n thread may write any of the three during the call.".to_owned(),
                String::new(),
                "does not end with",
            ),
            (
                "\n # Safety\n".to_owned(),
                "\n Deprecated. Use another function.\n\n # Safety\n".to_owned(),
                "is deprecated",
            ),
        ];
        let (comment, _) = header_contract(&header, &name).unwrap();
        for (from, to, expected) in &changes {
            let faults = header_faults(&changed(&header, comment, &changed(comment, from, to)));
            assert!(
                matches!(&faults[..], [fault] if fault.starts_with(&format!("{name}: {expected}"))),
                "{name}, {from}: {faults:?}"
            );
        }
        let renamed = changed(&header, &format!("int {name}("), "int oxi_other(");
        assert_eq!(
            header_faults(&renamed),
            [format!("{name}: no one declaration with a comment")]
        );
    }
}

// ----- the example of the usage guide -----

/// The crate documentation in `src` as Markdown, less the lines that rustdoc
/// compiles in an example and does not show.
fn shown_crate_doc(src: &str) -> String {
    src.lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .map(|line| line.strip_prefix(' ').unwrap_or(line))
        .filter(|line| *line != "#" && !line.starts_with("# "))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The Rust blocks of `text` that verify a signature with `oxicrypt-rsa`. A
/// fence with an attribute, such as `ignore`, starts no block.
fn verification_examples(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if line == "```rust" {
            let block: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();
            found.push(block.join("\n"));
        }
    }
    found.retain(|block| block.contains("match pkcs1_v15_verify_2048("));
    found
}

/// Whether `guide` has one verification example, and the crate documentation
/// in `src` shows the same lines in one example that rustdoc compiles.
fn guide_example_is_compiled(guide: &str, src: &str) -> bool {
    let shown = verification_examples(guide);
    shown.len() == 1 && shown == verification_examples(&shown_crate_doc(src))
}

/// The verification example of `docs/usage.md` is, line for line, the one
/// that `cargo test --doc -p oxicrypt-rsa` compiles.
#[test]
fn usage_guide_verification_example_is_the_compiled_one() {
    let guide = read_source("docs/usage.md");
    let src = read_source("crates/oxicrypt-rsa/src/lib.rs");
    assert!(guide_example_is_compiled(&guide, &src));

    let call = "match pkcs1_v15_verify_2048(RsaHash::Sha256";
    let other = "match pkcs1_v15_verify_2048(RsaHash::Sha384";
    for edited in [
        changed(&guide, call, other),
        changed(&guide, call, "match other(RsaHash::Sha256"),
    ] {
        assert!(!guide_example_is_compiled(&edited, &src));
    }
    for (from, to) in [
        (call, other),
        ("//! # Ok(())\n", "//! Ok(())\n"),
        ("//! ```rust\n", "//! ```rust,ignore\n"),
    ] {
        let edited = changed(&src, from, to);
        assert!(!guide_example_is_compiled(&guide, &edited), "{from}");
    }
}
