//! `oxi` — command-line interface for oxicrypt.
//!
//! A thin wrapper that exposes the module's approved services to
//! the terminal. Useful for quick checks, scripting, and learning
//! the API surface without writing Rust.
//!
//! # Subcommands
//!
//! | Command | Description |
//! |---------|-------------|
//! | `oxi hash <alg> [FILE]` | Hash a file (or stdin) with an approved algorithm |
//! | `oxi hmac <alg> <key-hex> [FILE]` | HMAC a file (or stdin) |
//! | `oxi rand <nbytes>` | Generate random bytes from HMAC_DRBG-SHA-256 |
//! | `oxi ml-dsa {keygen,sign,verify} <44\|65\|87> ...` | ML-DSA key generation, signing and verification (`pq`) |
//! | `oxi ml-kem {keygen,encaps,decaps} <512\|768\|1024> ...` | ML-KEM key generation, encapsulation and decapsulation (`pq`) |
//! | `oxi selftest` | Report the power-up self-tests by name: the integrity test's verdict from this start, and the algorithm self-tests run again |
//! | `oxi --lama` | Dump the LAMA manifest |
//! | `oxi --integrity` | Report the pre-operational integrity test's outcome |
//!
//! Reads from stdin when no file argument is given.
#![allow(
    // CLI binary must print to stdout/stderr.
    clippy::print_stdout,
    clippy::print_stderr,
    // Top-level error handling uses `expect` for fatal paths that
    // cannot be recovered from in a CLI context.
    clippy::expect_used,
)]

mod power_up;
mod pq;

#[cfg(not(test))]
use oxicrypt_module::initialize_with_tests;
use power_up::inventory;
use std::fmt::Write as _;
use std::io::{self, Read};
use std::process::ExitCode;
#[cfg(test)]
use tests::initialize_with_tests;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    // Test builds only: arm the DRBG crate's fault seams from `OXI_FAULT`
    // before anything initialises the module. A value that does not parse
    // arms nothing past its first bad entry, and the run goes on.
    // `corrupt-next-key` also arms the post-quantum key-generation seams, so
    // the next ML-DSA or ML-KEM key pair fails its pairwise consistency test,
    // and `install-pause=<path>`, which `oxi` takes out before the rest is
    // parsed, pauses that output's install.
    #[cfg(feature = "fault-injection")]
    {
        let fault = std::env::var("OXI_FAULT").ok();
        let rest = pq::take_install_pause(fault.as_deref());
        let _ = oxicrypt_drbg::seam::arm_from_env(rest.as_deref());
        if oxicrypt_drbg::seam::corrupt_next_key_armed() {
            oxicrypt_ml_dsa::seam::corrupt_next_pk();
            oxicrypt_ml_kem::seam::corrupt_next_dk();
        }
    }

    // The pre-initialization flags are matched at argv[1] ONLY, never scanned
    // across the whole command line.
    //
    // A scan such as `args.iter().any(|a| a == "--integrity")` cannot tell a
    // flag from a file whose NAME is that flag: `oxi hash sha256 --
    // --integrity` would report on the binary instead of hashing the file, and
    // exit 0 having printed something a script would read as the digest.
    let flag = args.get(1).map(String::as_str);

    if flag == Some("--lama") {
        print!("{}", include_str!("../llm-api.yaml"));
        // The embedded manifest carries the exact build.
        // A top-level key keeps the output a single YAML document.
        // Quoted: a short SHA is often all digits (~5% of commits), and YAML
        // would then parse it as an integer — with a leading zero, as octal.
        println!("build_commit: \"{}\"", env!("OXICRYPT_COMMIT"));
        return ExitCode::SUCCESS;
    }

    // --integrity: report why the module will or will not start, and exit.
    //
    // Handled here, ahead of initialization, because its whole purpose is to be
    // reachable when initialization fails. A binary that cannot verify its own
    // image otherwise reports a self-test failure named after a test, which
    // tells the person holding it nothing about what to do next.
    if flag == Some("--integrity") {
        return report_integrity();
    }

    if args.len() < 2 {
        return usage();
    }

    if let Err(e) = init_module() {
        eprintln!("fatal: module initialization failed: {e}");
        if let Some(detail) = oxicrypt_integrity::status_detail() {
            eprintln!("  integrity: {detail}");
        }
        // The integrity test is the failure a person holding a fresh
        // `cargo install` actually hits, and it has a one-command remedy.
        // Naming the test that failed and stopping there leaves them reading
        // a test's name, which says nothing about what to do next. The
        // diagnosis is shared with `--integrity` so the two cannot drift, and
        // it stays silent when the failure was something else.
        for line in integrity_diagnosis().remedy {
            eprintln!("  {line}");
        }
        return failure_exit();
    }

    let rest = args.get(2..).unwrap_or(&[]);
    match args.get(1).map(String::as_str) {
        Some("hash") => cmd_hash(rest),
        Some("hmac") => cmd_hmac(rest),
        Some("rand") => cmd_rand(rest),
        Some("selftest") => cmd_selftest(rest),
        Some("ml-dsa") => pq::cmd_ml_dsa(rest),
        Some("ml-kem") => pq::cmd_ml_kem(rest),
        Some("--help" | "-h") | None => usage(),
        Some(other) => {
            eprintln!("oxi: unknown command '{other}'");
            usage()
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: oxi <command> [args...]");
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  hash <alg> [FILE]            Hash a file or stdin");
    eprintln!("  hmac <alg> <key-hex> [FILE]  HMAC a file or stdin");
    eprintln!("  rand <nbytes>                Generate random bytes (hex)");
    eprintln!("  selftest [--quiet]           Report the power-up self-tests by name");
    eprintln!("  --lama                       Dump LAMA manifest (YAML)");
    eprintln!("  --integrity                  Report the integrity test's outcome");
    eprintln!();
    eprintln!("Post-quantum commands:");
    for line in pq::ML_DSA_GRAMMAR.iter().chain(&pq::ML_KEM_GRAMMAR) {
        eprintln!("  {line}");
    }
    eprintln!("  MESSAGE is a file, or stdin when absent or given as -; a file named -");
    eprintln!("  is given as ./-. -- ends the flags. A flag's value cannot begin with --;");
    eprintln!("  name such a file as ./--name.");
    eprintln!("  --ctx is 0 to 255 bytes as hex; absent means the empty context.");
    eprintln!("  Keys, signatures and ciphertexts are raw bytes. --sk, --dk, --ss and");
    eprintln!("  --seed-out files are created owner-only where the system has file modes.");
    eprintln!(
        "  No output file is overwritten where hard links exist: each is written to its name with"
    );
    eprintln!("  .oxi-partial appended and then linked into place, so a run that was");
    eprintln!("  interrupted can leave a .oxi-partial file to delete. On a filesystem that");
    eprintln!("  refuses hard links the file is renamed into place instead, and the");
    eprintln!("  no-overwrite guarantee is best effort there; a refusal oxi does not");
    eprintln!("  recognise as that case is reported as an error.");
    eprintln!("  Without --ss the shared secret is printed as 64 hex characters.");
    eprintln!("  A seed flag prints \"{}\":", pq::SEED_WARNING);
    eprintln!("  a seed on the command line is visible to anyone who can read the process list.");
    eprintln!();
    eprintln!("Algorithms:");
    eprintln!("  sha224, sha256, sha384, sha512");
    eprintln!("  sha512-224, sha512-256");
    eprintln!("  sha3-224, sha3-256, sha3-384, sha3-512");
    eprintln!("  sha1, accepted by hmac only");
    eprintln!("  An hmac key is 14 to 65536 bytes.");
    eprintln!();
    eprintln!("Exit codes:");
    eprintln!("  0  success");
    eprintln!("  1  a test ran and failed: the image does not match, its slot is unsigned or");
    eprintln!("     damaged, or it names another key; for a command other than --integrity,");
    eprintln!("     also a self-test that failed or was not run after the image check passed;");
    eprintln!("     for ml-dsa and ml-kem, also a module error during the operation, an");
    eprintln!("     unavailable entropy source, or an output that could not be written");
    eprintln!("  2  usage error; for ml-dsa and ml-kem, also a missing or wrong-length input,");
    eprintln!("     an output that already exists, or a key failing the FIPS 203 check");
    eprintln!("  3  the integrity test was not performed or could not decide: a CAST it");
    eprintln!("     depends on failed, the image could not be read, or the binary carries no");
    eprintln!("     verifying key; the image's state is unknown");
    eprintln!("  4  --integrity only: the image matches, but a later algorithm self-test");
    eprintln!("     failed, so the module is in its error state");
    eprintln!("  5  ml-dsa verify only: the signature is not valid for this public key,");
    eprintln!("     message and context");
    ExitCode::from(2)
}

/// The exit code for a module that did not become operational, as
/// [`usage`] lists the codes: `1` when a test ran and failed, `3` when the
/// integrity test was not performed, which a script must not read as "the
/// image is wrong".
fn failure_exit() -> ExitCode {
    use oxicrypt_integrity::IntegrityStatus as S;
    match oxicrypt_integrity::status() {
        S::Passed | S::SignatureInvalid | S::SlotInvalid | S::SlotDamaged | S::KeyMismatch => {
            ExitCode::FAILURE
        }
        _ => ExitCode::from(3),
    }
}

/// One sentence naming the state of the pre-operational integrity test, and
/// the lines that say what to do about it.
///
/// Read by two callers that must not disagree: `--integrity`, which a person
/// runs to ask, and the startup path, which has just failed and has to say
/// something more useful than the name of a test.
struct Diagnosis {
    line: &'static str,
    remedy: &'static [&'static str],
}

/// Interprets the latched integrity indicator.
///
/// Reads `status()` and nothing else, so it can be called after the module has
/// already run the test — the startup path — without running it a second time.
/// `report_integrity` performs the test first, because in that path nothing
/// has.
#[allow(
    clippy::too_many_lines,
    reason = "one table: each status beside its advice"
)]
fn integrity_diagnosis() -> Diagnosis {
    // No status here prescribes signing. Whether a binary was never signed
    // or was signed and then altered cannot be told from bytes an attacker
    // can rewrite: a signed slot overwritten with the unsigned template, or
    // a zeroed key record, reads exactly like an unsigned build. So signing
    // is offered only on the condition the module cannot check and the
    // reader can: that they built the binary themselves.
    let (line, remedy): (&str, &[&str]) = match oxicrypt_integrity::status() {
        oxicrypt_integrity::IntegrityStatus::Passed => (
            "passed — this binary matches the signature recorded inside it",
            &[],
        ),
        oxicrypt_integrity::IntegrityStatus::NoVerifyKey => (
            "not passed — this binary carries no verifying key",
            &[
                "The integrity test cannot tell a binary built without a verifying key",
                "from one whose key was erased after it was signed.",
                "If you built this binary from source yourself: generate a key pair",
                "outside the source tree, rebuild with OXICRYPT_INTEGRITY_VERIFY_KEY",
                "set to its public half, and sign with its private half:",
                "          oxicrypt-integrity-sign --keygen <dir>",
                "          OXICRYPT_INTEGRITY_VERIFY_KEY=<dir>/integrity-verify.pub cargo build ...",
                "          oxicrypt-integrity-sign --sign --key <dir>/integrity-signing.key <this binary>",
                "If you received this binary from anyone else, do NOT sign it: obtain",
                "a fresh copy from its publisher. See docs/integrity-signing.md.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::KeyMismatch => (
            "FAILED — the slot names a different key than the one this binary embeds",
            &[
                "Do NOT re-sign it. A slot whose key id changed after signing reads",
                "exactly like this, and signing again would bless whatever else",
                "changed with it. Compare the two fingerprints: `verify key` below is",
                "the key this build embeds, and `oxicrypt-integrity-sign --show`",
                "prints the slot's key id. If neither is the key you build and",
                "release with, replace the binary from a published release or",
                "rebuild from source.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::SlotInvalid => (
            "not passed — this binary's integrity slot is the unsigned template",
            // The signer is a separate tool on purpose. A module binary able to
            // rewrite its own image is a capability nobody needs and a reviewer
            // would rightly ask about, and it buys nothing: anyone who can
            // install this crate can install that one.
            &[
                "The integrity test cannot tell a binary that was never signed from a",
                "signed one whose slot was overwritten with the template.",
                "If you built this binary from source yourself and have not signed it",
                "yet, sign it with your own key:",
                "          cargo install oxicrypt-integrity-sign",
                "          oxicrypt-integrity-sign --sign --key <signing key> <this binary>",
                "On Apple platforms, code sign before and after it instead, with",
                "--reserved-against, in the order the Apple section of",
                "docs/integrity-signing.md gives.",
                "If you received this binary from anyone else, do NOT sign it: obtain",
                "a fresh copy from its publisher. See docs/integrity-signing.md.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::SignatureInvalid => (
            "FAILED — this binary does not match the signature recorded inside it",
            // Deliberately NOT "sign it again". Signing writes a new reference
            // over whatever the file now contains, so re-signing a modified
            // binary makes the check pass on the modification — the module
            // would be instructing someone to bless exactly what it just
            // caught.
            &[
                "Do NOT re-sign it. Signing records a new signature over whatever",
                "this file now contains, so it would make the check pass on the",
                "change rather than undo it.",
                "Replace the binary: re-download the release artifact and check it",
                "against the SHA-256 published with it, or rebuild from source.",
                "Something rewrote it after it was signed, such as a stripping or",
                "compression step, if not an attacker. Apple's codesign is not a",
                "cause: the integrity check excludes everything it writes.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::Unreadable => (
            "not performed — the module could not read its own image",
            &[
                "The environment refused a read the test needs: no memory route",
                "worked (on Linux, /proc/self/mem and process_vm_readv, which a",
                "seccomp filter can deny), the operating system refused a read of",
                "mapped memory or of the image file, or the image could not be",
                "measured. The detail above names which.",
                "Do NOT sign it. If this persists in an ordinary environment, obtain",
                "a fresh copy of the binary from its publisher.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::SlotDamaged => (
            "FAILED — the integrity slot or what it describes is damaged",
            &[
                "Do NOT re-sign it. The slot has changed since it was signed, or",
                "names memory, file bytes or imports this image does not have;",
                "signing again would record the damage as the reference.",
                "Replace the binary: re-download the release artifact and check it",
                "against the SHA-256 published with it, or rebuild from source.",
            ],
        ),
        oxicrypt_integrity::IntegrityStatus::CastNotRun => (
            "not performed — reached before the self-test it depends on",
            NOT_PERFORMED,
        ),
        oxicrypt_integrity::IntegrityStatus::Refused => (
            "not performed — the module refused a primitive the test uses",
            NOT_PERFORMED,
        ),
        oxicrypt_integrity::IntegrityStatus::NotRun => {
            ("not performed — the test did not run", NOT_PERFORMED)
        }
        oxicrypt_integrity::IntegrityStatus::Unknown => (
            "unknown — the recorded indicator is not a value this module writes",
            NOT_PERFORMED,
        ),
        // The enum is non-exhaustive. A variant this build has never heard of is
        // reported as such rather than folded into one of the above, which would
        // put a confident wrong label on an unrecognised state.
        _ => (
            "unrecognised — this build of `oxi` does not know that indicator",
            NOT_PERFORMED,
        ),
    };
    Diagnosis { line, remedy }
}

/// The advice for a test that was not performed for a reason that is not
/// the image's.
const NOT_PERFORMED: &[&str] = &[
    "Do NOT sign it on the strength of this result. If you received this",
    "binary from anyone else and the problem persists, obtain a fresh copy",
    "from its publisher.",
];

/// Reports the pre-operational integrity test's outcome, and what to do about
/// it.
///
/// Exit codes as [`usage`] lists them: `0`, `1` for an image that did not
/// match, `3` for a test not performed, and `4` for a matching image whose
/// module then failed a later algorithm self-test.
///
/// Runs the test rather than reading a stale indicator: `status()` latches on
/// the first run and reads `NotRun` before one, so calling it alone here would
/// report nothing at all. It starts the module exactly as every other command
/// does, with the power-up set [`init_module`] passes: the integrity group (the
/// CASTs it depends on, then the image check, in `SelfTest` state where the
/// primitives it uses are admitted) and then every algorithm self-test, so the
/// module becomes operational only on the same terms.
///
/// Prints the fingerprint of the verifying key the binary embeds whenever the
/// test read one, so an operator can see which signer this build trusts.
fn report_integrity() -> ExitCode {
    let (integrity, tests) = power_up_set();
    let started = initialize_with_tests(integrity, &tests);
    if oxicrypt_integrity::status() == oxicrypt_integrity::IntegrityStatus::NotRun {
        match started {
            Err(oxicrypt_module::Error::SelfTestFailed { test }) => {
                println!("integrity: unavailable — a self-test it depends on failed: {test}");
                println!(
                    "  The image was not examined. The failure is in the module's \
                     implementation of that algorithm, not in your binary."
                );
            }
            Err(e) => {
                println!("integrity: unavailable — the module did not start: {e}");
            }
            Ok(()) => {
                println!("integrity: unavailable — the integrity test did not record an outcome");
            }
        }
        // The image was not examined, so this is "not performed", never
        // "the image is wrong".
        return ExitCode::from(3);
    }

    let diagnosis = integrity_diagnosis();
    println!("integrity: {}", diagnosis.line);
    if let Some(detail) = oxicrypt_integrity::status_detail() {
        println!("  detail: {detail}");
    }
    match oxicrypt_integrity::verify_key_fingerprint() {
        Some(fp) => println!(
            "  verify key: {}",
            oxicrypt_integrity::format_fingerprint(&fp)
        ),
        None if oxicrypt_integrity::status()
            == oxicrypt_integrity::IntegrityStatus::NoVerifyKey =>
        {
            println!("  verify key: none");
        }
        None => println!("  verify key: not read"),
    }
    // Only where a comparison actually happened. On an unsigned binary nothing
    // was compared, and printing what the extent WOULD cover reads as though
    // something had been — the opposite of what this line is for.
    if matches!(
        oxicrypt_integrity::status(),
        oxicrypt_integrity::IntegrityStatus::Passed
            | oxicrypt_integrity::IntegrityStatus::SignatureInvalid
    ) {
        print_extent();
    }
    for note in diagnosis.remedy {
        println!("  {note}");
    }
    // Each outcome its own code, as `usage` lists them, because "the image is
    // wrong", "the image was not examined" and "the image is right but the module
    // failed a later self-test" call for different responses and a script
    // should not have to parse prose to tell them apart. Every one but a pass
    // into an operational module is non-zero: reporting success would be
    // reporting a binary as usable when every command it offers will fail.
    match oxicrypt_integrity::status() {
        oxicrypt_integrity::IntegrityStatus::Passed => match started {
            Ok(()) => ExitCode::SUCCESS,
            Err(oxicrypt_module::Error::SelfTestFailed { test }) => {
                println!("  but a later self-test failed: {test}");
                println!("  The module is in its error state and offers no service.");
                ExitCode::from(4)
            }
            Err(e) => {
                println!("  but the module did not become operational: {e}");
                ExitCode::from(4)
            }
        },
        oxicrypt_integrity::IntegrityStatus::SignatureInvalid
        | oxicrypt_integrity::IntegrityStatus::SlotInvalid
        | oxicrypt_integrity::IntegrityStatus::SlotDamaged
        | oxicrypt_integrity::IntegrityStatus::KeyMismatch => ExitCode::FAILURE,
        _ => ExitCode::from(3),
    }
}

/// Reports which bytes of this binary the integrity test covers.
///
/// The verdict alone says whether the image matched; it does not say what was
/// compared, and "the module verified itself" means little without that. The
/// extent is a strict subset of the file by construction: the slot is signed
/// through its own header rather than as an entry, and everything the loader
/// rewrites is excluded.
///
/// Read from the slot itself rather than by re-deriving the layout from the
/// file. Two reasons, and the second is why this is not merely equivalent:
/// the slot's range table is *what the verifier actually hashed*, so it cannot
/// disagree with the verdict printed beside it; and it needs only the slot
/// codec, where re-deriving would link an executable-format parser into the
/// binary — code with no cryptographic role, inside the very extent the
/// integrity test protects.
///
/// Silent when the slot does not parse, which is the unsigned case, where
/// nothing was compared and there is nothing to report.
fn print_extent() {
    let slot = &oxicrypt_integrity::FIPS_INTEGRITY_SLOT;
    let mut bytes = Vec::with_capacity(oxicrypt_integrity::SLOT_SIZE);
    bytes.extend_from_slice(&slot.hdr);
    bytes.extend_from_slice(&slot.body);
    bytes.extend_from_slice(&slot.ftr);

    let Ok(parsed) = oxicrypt_integrity::slot::parse(&bytes) else {
        return;
    };
    let Some(extent) = oxicrypt_integrity::slot::extent_len(&parsed.fields.entries) else {
        return;
    };
    println!(
        "  extent: {extent} bytes in {} entries, less the slot",
        parsed.fields.entries.len()
    );
    println!("  (oxicrypt-integrity-sign --show reports the full breakdown)");
}

/// The integrity self-test and the algorithm self-tests [`init_module`]
/// passes to [`oxicrypt_module::initialize_with_tests`], in that order.
///
/// The algorithm self-tests are [`power_up::power_up_tests`]. The module
/// refuses to become operational without an integrity group, which is a
/// separate parameter. That guarantee does not extend to the algorithm
/// self-tests — a subcommand added without its KATs would start, and run an
/// algorithm that was never self-tested. So
/// `the_inventory_covers_every_linked_algorithm_crate` reads this binary's
/// resolved dependency graph and requires every linked algorithm crate's
/// `KATS` here, with the exemptions named and their reasons recorded beside
/// them, and `init_module_passes_its_power_up_set_to_the_module` checks that
/// [`init_module`] passes exactly this pair.
fn power_up_set() -> (
    &'static [oxicrypt_module::KatEntry],
    Vec<oxicrypt_module::KatEntry>,
) {
    (oxicrypt_integrity::KATS, power_up::power_up_tests())
}

fn init_module() -> Result<(), oxicrypt_module::Error> {
    let (integrity, tests) = power_up_set();
    match initialize_with_tests(integrity, &tests) {
        Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => Ok(()),
        Err(e) => Err(e),
    }
}

fn cmd_hash(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("oxi hash: missing algorithm argument");
        return ExitCode::from(2);
    }
    let alg = args.first().map_or("", String::as_str);
    let input = match read_input(args.get(1).map(String::as_str)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("oxi hash: {e}");
            return ExitCode::FAILURE;
        }
    };

    let result = match alg {
        "sha1" => oxicrypt_sha::sha1(&input).map(|d| d.to_vec()),
        "sha224" => oxicrypt_sha::sha224(&input).map(|d| d.to_vec()),
        "sha256" => oxicrypt_sha::sha256(&input).map(|d| d.to_vec()),
        "sha384" => oxicrypt_sha::sha384(&input).map(|d| d.to_vec()),
        "sha512" => oxicrypt_sha::sha512(&input).map(|d| d.to_vec()),
        "sha512-224" => oxicrypt_sha::sha512_224(&input).map(|d| d.to_vec()),
        "sha512-256" => oxicrypt_sha::sha512_256(&input).map(|d| d.to_vec()),
        "sha3-224" => oxicrypt_sha::sha3_224(&input).map(|d| d.to_vec()),
        "sha3-256" => oxicrypt_sha::sha3_256(&input).map(|d| d.to_vec()),
        "sha3-384" => oxicrypt_sha::sha3_384(&input).map(|d| d.to_vec()),
        "sha3-512" => oxicrypt_sha::sha3_512(&input).map(|d| d.to_vec()),
        _ => {
            eprintln!("oxi hash: unknown algorithm '{alg}'");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(digest) => {
            println!("{}  {}", hex(&digest), operand_label(args.get(1)));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxi hash: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_hmac(args: &[String]) -> ExitCode {
    if args.len() < 2 {
        eprintln!("oxi hmac: usage: oxi hmac <alg> <key-hex> [FILE]");
        return ExitCode::from(2);
    }
    let alg = args.first().map_or("", String::as_str);
    let key_hex = args.get(1).map_or("", String::as_str);
    let key = match decode_hex(key_hex) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("oxi hmac: bad key hex: {e}");
            return ExitCode::from(2);
        }
    };
    let input = match read_input(args.get(2).map(String::as_str)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("oxi hmac: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Every variant `oxicrypt-hmac` implements `BlockHash` for, which is every
    // variant the power-up inventory self-tests. `oxi selftest` shows every
    // one passing, so refusing any of them at the prompt would tell the
    // operator the module can do something this CLI then declines to do.
    let result = match alg {
        "sha1" => hmac_oneshot::<oxicrypt_sha::Sha1, 64, 20>(&key, &input),
        "sha224" => hmac_oneshot::<oxicrypt_sha::Sha224, 64, 28>(&key, &input),
        "sha256" => hmac_oneshot::<oxicrypt_sha::Sha256, 64, 32>(&key, &input),
        "sha384" => hmac_oneshot::<oxicrypt_sha::Sha384, 128, 48>(&key, &input),
        "sha512" => hmac_oneshot::<oxicrypt_sha::Sha512, 128, 64>(&key, &input),
        "sha512-224" => hmac_oneshot::<oxicrypt_sha::sha512_t::Sha512_224, 128, 28>(&key, &input),
        "sha512-256" => hmac_oneshot::<oxicrypt_sha::sha512_t::Sha512_256, 128, 32>(&key, &input),
        "sha3-224" => hmac_oneshot::<oxicrypt_sha::sha3::Sha3<144, 28>, 144, 28>(&key, &input),
        "sha3-256" => hmac_oneshot::<oxicrypt_sha::sha3::Sha3<136, 32>, 136, 32>(&key, &input),
        "sha3-384" => hmac_oneshot::<oxicrypt_sha::sha3::Sha3<104, 48>, 104, 48>(&key, &input),
        "sha3-512" => hmac_oneshot::<oxicrypt_sha::sha3::Sha3<72, 64>, 72, 64>(&key, &input),
        _ => {
            eprintln!("oxi hmac: unknown algorithm '{alg}'");
            eprintln!("  supported: sha1, sha224, sha256, sha384, sha512, sha512-224, sha512-256,");
            eprintln!("             sha3-224, sha3-256, sha3-384, sha3-512");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(tag) => {
            println!("{}  {}", hex(&tag), operand_label(args.get(2)));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("oxi hmac: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hmac_oneshot<H: oxicrypt_hmac::BlockHash<B, L>, const B: usize, const L: usize>(
    key: &[u8],
    data: &[u8],
) -> Result<Vec<u8>, oxicrypt_module::Error> {
    let mut mac = oxicrypt_hmac::Hmac::<H, B, L>::new(key)?;
    mac.update(data);
    let mut tag = oxicrypt_zeroize::Zeroizing::new([0u8; L]);
    mac.finalize_into(&mut tag)?;
    Ok(tag.to_vec())
}

/// The personalization string [`module_drbg`] passes to the module's seed
/// path.
const DRBG_PERSONALIZATION: &[u8] = b"oxi";

/// Instantiates `drbg` in place from the module's seed path, which supplies
/// the entropy input and the nonce. Outside the tests this is the only place
/// `oxi` instantiates a DRBG.
fn module_drbg(drbg: &mut oxicrypt_drbg::HmacDrbgSha256) -> Result<(), oxicrypt_module::Error> {
    drbg.instantiate_from_module(DRBG_PERSONALIZATION)
}

fn cmd_rand(args: &[String]) -> ExitCode {
    if args.is_empty() {
        eprintln!("oxi rand: usage: oxi rand <nbytes>");
        return ExitCode::from(2);
    }
    let nbytes: usize = match args.first().map_or("0", String::as_str).parse() {
        Ok(n) if n > 0 => n,
        _ => {
            eprintln!("oxi rand: nbytes must be a positive integer");
            return ExitCode::from(2);
        }
    };

    let mut drbg = oxicrypt_drbg::HmacDrbgSha256::new();
    if let Err(e) = module_drbg(&mut drbg) {
        eprintln!("oxi rand: DRBG instantiate failed: {e}");
        return ExitCode::FAILURE;
    }

    let mut buf = vec![0u8; nbytes];
    if let Err(e) = drbg.generate(None, &mut buf) {
        eprintln!("oxi rand: DRBG generate failed: {e}");
        return ExitCode::FAILURE;
    }

    println!("{}", hex(&buf));
    ExitCode::SUCCESS
}

/// Shows the module's power-up self-tests by name and runs the algorithm
/// self-tests again.
///
/// # What it is
///
/// The module runs its full power-up battery before it becomes operational —
/// the integrity test first, then every known-answer test in the inventory —
/// and then says nothing about it. An operator holding the binary has no way to
/// see what was tested. This is that view: the same inventory, reported by
/// name.
///
/// `oxi` is a test driver, not the module's on-demand self-test. The module
/// tests itself on demand by restarting: a new process initialises the module,
/// which runs the whole battery before any service is offered (ISO/IEC
/// 19790:2012 `[10.53]` accepts resetting or rebooting at Security Levels 1 and
/// 2; IG 10.3.E applies from Level 3). Running this command starts `oxi`, and
/// with it the module, so every invocation is such a restart; what follows the
/// start is a report.
///
/// The integrity test runs only inside the power-up self-tests, so its line
/// reports the verdict recorded when this process started rather than running
/// it again. The algorithm self-tests are run again on the operational module
/// and each is reported. The entropy source's on-demand test runs on the seed
/// path, and its line names the path. Once a test has placed the module in
/// its error state, the report lists every later self-test as not run (the
/// rest of its group by name, later groups by count), leaves those tests out
/// of the passed count, and fails the verdict. The verdict line and the exit
/// code agree, so a script need not parse prose.
///
/// # What it does NOT claim
///
/// It does not re-establish the module's pre-operational state.
/// `initialize_with_tests` claims the `SelfTest` phase with a compare-exchange
/// from `PowerOff` and is one-shot per process, by design — a second caller
/// gets `AlreadyInitialized`. So this is reachable only on a module that
/// ALREADY passed its power-up tests: it can demonstrate the tests, never
/// substitute for them.
///
/// A failure here is treated as a self-test failure, not as a report: the
/// module is placed in the error state, which is what
/// ISO/IEC 19790:2012 §7.10.3 requires of a failed self-test, and every service
/// call afterwards is refused.
fn cmd_selftest(args: &[String]) -> ExitCode {
    /// Whether `entry` passes: the image check's verdict from this process's
    /// start, since it runs only there, and every other entry run again.
    fn passes(entry: &oxicrypt_module::KatEntry) -> bool {
        if entry.name == oxicrypt_integrity::INTEGRITY_TEST_NAME {
            return oxicrypt_integrity::status() == oxicrypt_integrity::IntegrityStatus::Passed;
        }
        (entry.run)().is_ok()
    }

    let mut quiet = false;
    for a in args {
        if a == "--quiet" {
            quiet = true;
        } else {
            eprintln!("oxi selftest: unexpected argument '{a}'");
            eprintln!("usage: oxi selftest [--quiet]");
            return ExitCode::from(2);
        }
    }

    if !quiet {
        println!("oxi selftest — the module's power-up self-tests, by name");
        println!("  module state: {:?}", oxicrypt_module::state());
        println!(
            "  the image check shows this start's verdict; the algorithm self-tests run again"
        );
        println!("  to test the module itself again, start a new process");
        println!();
    }

    // Exactly the entries `init_module` passes, in its order: the integrity
    // group first, since everything after it depends on its verdict, then
    // the algorithm self-tests, labelled by the inventory group each came
    // from.
    let (integrity, tests) = power_up_set();
    let mut groups: Vec<(&str, &[oxicrypt_module::KatEntry])> = vec![("integrity", integrity)];
    let mut rest = tests.as_slice();
    for (name, group) in inventory() {
        let Some((head, tail)) = rest.split_at_checked(group.len()) else {
            break;
        };
        groups.push((name, head));
        rest = tail;
    }
    if !rest.is_empty() {
        groups.push(("other", rest));
    }

    // Each line is printed as its test finishes, so a test that aborts the
    // process leaves the report up to the test that aborted.
    let tally = run_selftest_groups(
        &groups,
        passes,
        || {
            oxicrypt_drbg::entropy_on_demand_test()
                .map(|report| report.label)
                .map_err(|e| (oxicrypt_drbg::seed_path_label(), e.to_string()))
        },
        || oxicrypt_module::state() == oxicrypt_module::State::Operational,
        &mut |line| {
            if !quiet {
                println!("{line}");
            }
        },
    );

    let verdict = selftest_verdict(&tally, quiet);
    if verdict.status != 0 {
        // A self-test that fails is not a report. The module goes to the error
        // state and refuses every service from here on, which is what a failed
        // self-test means.
        oxicrypt_module::enter_error_state("on-demand self-test failed");
    }
    print!("{}", verdict.text);
    ExitCode::from(verdict.status)
}

/// The counts [`run_selftest_groups`] arrived at.
struct SelftestTally {
    passed: usize,
    /// The self-tests that ran, passed or failed.
    ran: usize,
    /// The self-tests listed as not run, because the module had left the
    /// operational state before them.
    not_run: usize,
    failed: Vec<&'static str>,
}

/// The end of the `oxi selftest` report and the exit status that agrees
/// with it.
struct SelftestVerdict {
    /// A blank line unless `--quiet`, the passed count and, when any test did
    /// not run, the not-run count; then the indicator line, which a failing
    /// verdict precedes with a `failed:` line per failed test and follows
    /// with the two lines saying the module is in its error state.
    text: String,
    /// 0 when every self-test ran and passed, 1 otherwise.
    status: u8,
}

/// The verdict on `tally`. PASS means every self-test ran and passed: a
/// self-test that did not run fails the verdict as one that failed does.
fn selftest_verdict(tally: &SelftestTally, quiet: bool) -> SelftestVerdict {
    let mut text = String::new();
    if !quiet {
        let _ = writeln!(text);
    }
    let _ = writeln!(text, "{} of {} self-tests passed", tally.passed, tally.ran);
    if tally.not_run > 0 {
        let _ = writeln!(
            text,
            "{} self-tests not run: the module left the operational state before them",
            tally.not_run
        );
    }
    if tally.failed.is_empty() && tally.not_run == 0 {
        // One line, fixed wording, so a script need not parse prose.
        let _ = writeln!(text, "self-test indicator: PASS");
        return SelftestVerdict { text, status: 0 };
    }
    for name in &tally.failed {
        let _ = writeln!(text, "  failed: {name}");
    }
    let _ = writeln!(text, "self-test indicator: FAIL");
    let _ = writeln!(
        text,
        "  The module has been placed in the error state and will refuse"
    );
    let _ = writeln!(
        text,
        "  every service until it is restarted. Do not use this binary."
    );
    SelftestVerdict { text, status: 1 }
}

/// Runs the self-test groups in order, passing each heading and result line
/// to `emit` as it is decided. The entropy source's on-demand test follows
/// the integrity group: it runs only in an operational module, which the
/// integrity verdict admits.
///
/// A failure that places the module in its error state, as an entropy-source
/// failure does, would fail every later test for that reason alone. So
/// `operational` is asked before each test, and once it is false every later
/// test is listed as not run and is left out of the passed and ran counts. A
/// group reached in that state is listed on one line.
fn run_selftest_groups(
    groups: &[(&str, &[oxicrypt_module::KatEntry])],
    passes: impl Fn(&oxicrypt_module::KatEntry) -> bool,
    entropy: impl FnOnce() -> Result<&'static str, (&'static str, String)>,
    operational: impl Fn() -> bool,
    emit: &mut dyn FnMut(&str),
) -> SelftestTally {
    const NOT_RUN: &str = "not run, the module left the operational state";
    let mut tally = SelftestTally {
        passed: 0,
        ran: 0,
        not_run: 0,
        failed: Vec::new(),
    };
    let mut entropy = Some(entropy);
    for (group, entries) in groups {
        if !operational() {
            emit(&format!("{group} ({}): {NOT_RUN}", entries.len()));
            tally.not_run = tally.not_run.saturating_add(entries.len());
            if *group == "integrity" && entropy.take().is_some() {
                emit(&format!("entropy source (1): {NOT_RUN}"));
                tally.not_run = tally.not_run.saturating_add(1);
            }
            continue;
        }
        emit(&format!("{group} ({})", entries.len()));
        for entry in *entries {
            if !operational() {
                emit(&format!("  not run  {}", entry.name));
                tally.not_run = tally.not_run.saturating_add(1);
                continue;
            }
            tally.ran = tally.ran.saturating_add(1);
            if passes(entry) {
                tally.passed = tally.passed.saturating_add(1);
                emit(&format!("  ok    {}", entry.name));
            } else {
                tally.failed.push(entry.name);
                emit(&format!("  FAIL  {}", entry.name));
            }
        }
        if *group == "integrity"
            && let Some(entropy) = entropy.take()
        {
            if !operational() {
                emit(&format!("entropy source (1): {NOT_RUN}"));
                tally.not_run = tally.not_run.saturating_add(1);
                continue;
            }
            emit("entropy source (1)");
            tally.ran = tally.ran.saturating_add(1);
            match entropy() {
                Ok(label) => {
                    tally.passed = tally.passed.saturating_add(1);
                    emit(&format!("  ok    {label}"));
                }
                Err((label, e)) => {
                    tally.failed.push(label);
                    emit(&format!("  FAIL  {label}: {e}"));
                }
            }
        }
    }
    tally
}

/// The name printed after a digest or tag, as `sha256sum` prints it: the
/// file operand as given, or `-` for stdin.
fn operand_label(path: Option<&String>) -> &str {
    path.map_or("-", String::as_str)
}

/// Read from a file path or stdin.
fn read_input(path: Option<&str>) -> io::Result<Vec<u8>> {
    if let Some(p) = path {
        std::fs::read(p)
    } else {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf)?;
        Ok(buf)
    }
}

/// Quick hex encoder.
#[allow(clippy::arithmetic_side_effects)]
fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        },
    )
}

/// Decode a hex string into bytes.
#[allow(clippy::arithmetic_side_effects, clippy::integer_division)]
fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd-length hex string".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(s.get(i..i + 2).ok_or_else(|| "short hex".to_string())?, 16)
                .map_err(|e| format!("invalid hex at byte {}: {e}", i / 2))
        })
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::{init_module, power_up_set};
    use oxicrypt_module::{Error, KatEntry};
    use std::collections::BTreeSet;
    use std::sync::{Mutex, PoisonError};

    /// Linked `oxicrypt-*` crates that publish no algorithm KATs, or whose
    /// KATs belong somewhere other than the inventory, each with the reason.
    ///
    /// `oxicrypt-integrity` publishes `KATS`, but they are passed as
    /// `initialize_with_tests`' *first* argument — the module refuses to
    /// become operational without them, which is a guarantee the inventory
    /// does not have and does not need to duplicate.
    const NOT_IN_THE_INVENTORY: &[(&str, &str)] = &[
        ("oxicrypt_module", "publishes no algorithm and no KATS"),
        (
            "oxicrypt_integrity",
            "its KATS are the separate integrity argument, which the module requires",
        ),
        (
            "oxicrypt_imageread",
            "reads the module's own image for the integrity test; it implements no algorithm",
        ),
        (
            "oxicrypt_zeroize",
            "zeroizes secret buffers; it implements no algorithm",
        ),
        (
            "oxicrypt_sha_accel",
            "an accelerated SHA-256 compression; its self-test is an entry of oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_keccak_accel",
            "an accelerated four-way Keccak permutation; its self-test is an entry of \
             oxicrypt_sha's KATS",
        ),
        (
            "oxicrypt_aes_accel",
            "an accelerated AES block function and GHASH multiplication; their self-tests are \
             entries of oxicrypt_aes's KATS",
        ),
        (
            "oxicrypt_test_vectors",
            "vector data that algorithm crates' KATs read; it implements no algorithm",
        ),
        (
            "oxicrypt_entropy",
            "the SP 800-90B entropy source behind the DRBG seed path; its start-up health \
             tests and conditioner known-answer test run when the seed path first starts the \
             source (SP 800-90B section 4.3), a failure is a module failure, and its \
             conditioning function's algorithm test is oxicrypt_sha's",
        ),
        (
            "oxicrypt_timer",
            "reads the CPU counter for the entropy source; it implements no algorithm",
        ),
        (
            "oxicrypt_platform",
            "the module's own platform calls for the seed path; it implements no algorithm",
        ),
    ];

    /// Each algorithm crate's own `KATS` slice, keyed by the crate's path
    /// as written. `stringify!` takes the key from the same path the slice
    /// is read through, so a key cannot name a different crate's slice.
    macro_rules! kats_by_crate {
        ($($krate:ident),* $(,)?) => {
            &[$((stringify!($krate), $krate::KATS)),*]
        };
    }

    /// Every approved algorithm crate this binary links.
    const KATS_BY_CRATE: &[(&str, &[KatEntry])] = kats_by_crate![
        oxicrypt_sha,
        oxicrypt_hmac,
        oxicrypt_aes,
        oxicrypt_drbg,
        oxicrypt_xof,
        oxicrypt_ml_dsa,
        oxicrypt_ml_kem
    ];

    /// The names of the integrity and algorithm self-tests the most recent
    /// [`init_module`] passed to the module.
    static PASSED: Mutex<Option<(Vec<&'static str>, Vec<&'static str>)>> = Mutex::new(None);

    fn names(kats: &[KatEntry]) -> Vec<&'static str> {
        kats.iter().map(|k| k.name).collect()
    }

    /// [`init_module`] calls this in place of
    /// `oxicrypt_module::initialize_with_tests` in this binary's tests. It
    /// records what it was given, then forwards the call unchanged.
    pub(super) fn initialize_with_tests(
        integrity: &[KatEntry],
        tests: &[KatEntry],
    ) -> Result<(), Error> {
        *PASSED.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((names(integrity), names(tests)));
        oxicrypt_module::initialize_with_tests(integrity, tests)
    }

    /// Every workspace package in this binary's normal-dependency closure with
    /// default features, on every target platform, except this package
    /// itself, with hyphens mapped to underscores so they compare against
    /// crate paths. A dependency enabled only by a non-default feature is not
    /// read; the entry points have no features. A package from outside the
    /// workspace is not an `oxicrypt` crate and is not returned.
    ///
    /// Read from Cargo's resolved dependency graph, so a dependency declared
    /// in a sub-table, under `[target.*]` or under another name, and a crate
    /// linked only through another dependency, are all included. The `cargo`
    /// that built this test runs it, offline and against the committed
    /// `Cargo.lock`.
    fn linked_packages() -> BTreeSet<String> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        let out = std::process::Command::new(cargo)
            .args([
                "tree",
                "--offline",
                "--locked",
                "--manifest-path",
                concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"),
                "-p",
                env!("CARGO_PKG_NAME"),
                "-e",
                "normal",
                "--target",
                "all",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .output()
            .expect("cargo tree could not be run");
        assert!(
            out.status.success(),
            "cargo tree failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
            .canonicalize()
            .expect("the workspace root is readable");
        String::from_utf8(out.stdout)
            .expect("cargo tree printed non-UTF-8")
            .lines()
            .filter(|l| {
                // `name vX.Y.Z (/path/to/package)`; a registry or git
                // package prints no path and is not a workspace crate.
                l.split_once(" (")
                    .and_then(|(_, rest)| rest.split_once(')'))
                    .and_then(|(dir, _)| std::path::Path::new(dir).canonicalize().ok())
                    .is_some_and(|dir| dir.starts_with(&root))
            })
            .filter_map(|l| l.split_whitespace().next())
            .filter(|p| *p != env!("CARGO_PKG_NAME"))
            .map(|p| p.replace('-', "_"))
            .collect()
    }

    /// The body of a named free function, from its `fn` line to the closing
    /// brace in column zero.
    ///
    /// Crude on purpose: the alternative is a parser, and the shapes it must
    /// handle are all in one file that a test asserts it can read.
    fn fn_body<'a>(src: &'a str, decl: &str) -> &'a str {
        let start = src
            .find(decl)
            .unwrap_or_else(|| panic!("{decl} is not declared"));
        let rest = src.get(start..).unwrap_or_default();
        let end = rest
            .find("\n}\n")
            .unwrap_or_else(|| panic!("{decl} is unterminated"));
        rest.get(..end).unwrap_or_default()
    }

    /// A failed on-demand self-test puts the module in the error state.
    ///
    /// ISO/IEC 19790:2012 §7.10.3 requires it, and the alternative — printing
    /// FAIL and leaving the module operational — is the worst outcome available:
    /// a binary that has just demonstrated a broken algorithm and will still
    /// serve it.
    ///
    /// A scan, because the branch cannot be driven by a fixture. A KAT fails
    /// only if an algorithm is genuinely broken, and the one test that CAN be
    /// made to fail — the image integrity check — takes the module down at
    /// initialization, before `selftest` is reachable at all. Deleting the
    /// `enter_error_state` call leaves every behavioural test green, which is
    /// exactly what makes this worth asserting rather than assuming.
    #[test]
    fn a_failed_on_demand_self_test_puts_the_module_in_the_error_state() {
        let src = include_str!("main.rs");
        let body = fn_body(src, "fn cmd_selftest");
        assert!(
            body.len() > 400,
            "premise failed: read {} bytes of cmd_selftest",
            body.len()
        );

        let call = body
            .find("enter_error_state(")
            .expect("a failed self-test must place the module in the error state");
        let branch = body
            .find("if verdict.status != 0 {")
            .expect("premise failed: the failure branch on the verdict is gone");
        assert!(
            branch < call && body.get(branch..call).is_some_and(|s| !s.contains('}')),
            "the error state belongs inside the branch taken on a failing verdict"
        );

        // The mirror control: the extractor is not simply returning the file.
        assert!(
            !fn_body(src, "fn usage(").contains("enter_error_state("),
            "the extractor is returning more than the named function's body"
        );
    }

    /// [`super::module_drbg`] is the only place outside the tests where `oxi`
    /// instantiates a DRBG, it passes the personalization string `oxi` to the
    /// module's seed path, and `oxi rand` draws from it. The string reaches
    /// only the DRBG's seed material, so no output can show it, and the calls
    /// are read from source.
    #[test]
    fn rand_draws_from_the_module_seeded_drbg_personalized_oxi() {
        assert_eq!(super::DRBG_PERSONALIZATION, b"oxi");

        let src = include_str!("main.rs");
        for (file, whole) in [("main.rs", src), ("pq.rs", include_str!("pq.rs"))] {
            let code = whole
                .split_once("\nmod tests {")
                .map_or(whole, |(code, _)| code);
            assert!(
                code.len() < whole.len() && code.contains("fn "),
                "premise failed: {file} was not cut at its test module"
            );
            let calls = code.matches("instantiate_from_module(").count();
            let expected = usize::from(file == "main.rs");
            assert_eq!(
                calls, expected,
                "{file} calls instantiate_from_module {calls} times; only module_drbg may"
            );
        }
        assert!(
            fn_body(src, "fn module_drbg(")
                .contains("instantiate_from_module(DRBG_PERSONALIZATION)"),
            "module_drbg must instantiate from the module with DRBG_PERSONALIZATION"
        );
        let rand = fn_body(src, "fn cmd_rand(");
        assert!(
            rand.contains("module_drbg(&mut drbg)"),
            "oxi rand must draw from module_drbg"
        );
        assert!(
            !rand.contains("instantiate_from_module("),
            "oxi rand must not instantiate a DRBG of its own"
        );
    }

    /// Every approved algorithm crate this binary links, directly or through
    /// another dependency, has all of its known-answer tests in the power-up
    /// set, each exactly once, and nothing else is in it.
    ///
    /// The module requires an integrity group before it will become
    /// operational. That guarantee does not extend to the algorithm
    /// self-tests, so a subcommand added without its KATs would start and run
    /// an algorithm that was never self-tested.
    #[test]
    fn the_inventory_covers_every_linked_algorithm_crate() {
        let linked = linked_packages();
        assert!(
            linked.contains("oxicrypt_module") && linked.len() >= 4,
            "read {linked:?} from cargo tree; the dependency reader is broken"
        );

        // Entries are attributed to a crate by name, so names must be unique
        // across all slices for one crate's entry not to stand in for
        // another's.
        let mut all_names = BTreeSet::new();
        for (krate, slice) in KATS_BY_CRATE {
            for kat in *slice {
                assert!(
                    all_names.insert(kat.name),
                    "KAT name {} in {krate} is not unique across crates",
                    kat.name
                );
            }
        }

        let (integrity, kats) = power_up_set();
        assert_eq!(names(integrity), names(oxicrypt_integrity::KATS));
        let mut run = BTreeSet::new();
        for kat in &kats {
            assert!(run.insert(kat.name), "{} runs twice at power-up", kat.name);
        }

        for (krate, reason) in NOT_IN_THE_INVENTORY {
            assert!(!reason.is_empty());
            assert!(
                linked.contains(*krate),
                "the exemption names {krate}, which this binary does not link; remove it"
            );
        }

        let exempt: BTreeSet<&str> = NOT_IN_THE_INVENTORY.iter().map(|(c, _)| *c).collect();
        let mut expected = 0usize;
        let mut uncovered = Vec::new();
        for krate in linked.iter().filter(|c| !exempt.contains(c.as_str())) {
            let Some((_, slice)) = KATS_BY_CRATE.iter().find(|(k, _)| k == krate) else {
                panic!(
                    "{krate} is linked but KATS_BY_CRATE has no entry for it; \
                     add its KATS here and to power_up.rs"
                );
            };
            assert!(!slice.is_empty(), "{krate} publishes an empty KATS slice");
            expected += slice.len();
            if slice.iter().any(|k| !run.contains(k.name)) {
                uncovered.push(krate.as_str());
            }
        }
        assert!(
            uncovered.is_empty(),
            "these crates are linked but their KATS are not in power_up_tests: {uncovered:?}"
        );
        assert_eq!(
            kats.len(),
            expected,
            "power_up_tests runs KATs from a crate that is not a linked algorithm crate"
        );
    }

    /// [`init_module`] hands the module exactly the pair `power_up_set`
    /// returns. The integrity test fails in an unsigned test binary, so the
    /// call itself fails; what it passed is recorded first.
    #[test]
    fn init_module_passes_its_power_up_set_to_the_module() {
        let (want_integrity, want_tests) = power_up_set();
        // `oxi --integrity` starts the module with the same set.
        for (what, start) in [
            (
                "init_module",
                (|| {
                    let _ = init_module();
                }) as fn(),
            ),
            ("report_integrity", || {
                let _ = super::report_integrity();
            }),
        ] {
            start();
            let (integrity, tests) = PASSED
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .unwrap_or_else(|| panic!("{what} did not call initialize_with_tests"));
            assert_eq!(integrity, names(want_integrity), "{what}");
            assert_eq!(tests, names(&want_tests), "{what}");
            assert!(!tests.is_empty());
        }
    }

    #[allow(clippy::unnecessary_wraps, reason = "a KatEntry's run signature")]
    fn kat_ok() -> Result<(), oxicrypt_module::SelfTestFailure> {
        Ok(())
    }

    const INTEGRITY: &[KatEntry] = &[KatEntry {
        name: "integrity",
        run: kat_ok,
    }];
    const SHA: &[KatEntry] = &[
        KatEntry {
            name: "sha-a",
            run: kat_ok,
        },
        KatEntry {
            name: "sha-b",
            run: kat_ok,
        },
    ];
    const HMAC: &[KatEntry] = &[KatEntry {
        name: "hmac-a",
        run: kat_ok,
    }];

    /// What one run of the three groups above produced.
    struct Run {
        tally: super::SelftestTally,
        /// The names `passes` was asked about, in order.
        asked: Vec<&'static str>,
        /// The lines `emit` received, in order.
        lines: Vec<String>,
        /// Every test run (`run <name>`) and every emitted line
        /// (`emit <line>`), in the order they happened.
        events: Vec<String>,
    }

    /// [`run_groups_from`] on a module that starts operational.
    fn run_groups(entropy_ok: bool, failing: Option<&str>) -> Run {
        run_groups_from(true, entropy_ok, failing)
    }

    /// Runs the three groups above on a module that is operational at the
    /// start if `start_operational`. The entropy source passes unless
    /// `entropy_ok` is false, and the entry named `failing`, if any, fails.
    /// Either failure places the module in its error state, as the seed path
    /// and a latching self-test do, and a test passes only in an operational
    /// module, as the module's own tests do.
    fn run_groups_from(start_operational: bool, entropy_ok: bool, failing: Option<&str>) -> Run {
        let operational = std::cell::Cell::new(start_operational);
        let asked = std::cell::RefCell::new(Vec::new());
        let events = std::cell::RefCell::new(Vec::new());
        let groups: [(&str, &[KatEntry]); 3] =
            [("integrity", INTEGRITY), ("sha", SHA), ("hmac", HMAC)];
        let tally = super::run_selftest_groups(
            &groups,
            |entry| {
                asked.borrow_mut().push(entry.name);
                events.borrow_mut().push(format!("run {}", entry.name));
                if failing == Some(entry.name) {
                    operational.set(false);
                }
                operational.get()
            },
            || {
                events.borrow_mut().push("run entropy".to_owned());
                if entropy_ok {
                    Ok("test seed path")
                } else {
                    operational.set(false);
                    Err(("test seed path", "entropy source failed".to_owned()))
                }
            },
            || operational.get(),
            &mut |line| events.borrow_mut().push(format!("emit {line}")),
        );
        let events = events.into_inner();
        let lines = events
            .iter()
            .filter_map(|e| e.strip_prefix("emit "))
            .map(str::to_owned)
            .collect();
        Run {
            tally,
            asked: asked.into_inner(),
            lines,
            events,
        }
    }

    /// Each line reaches `emit` as its test finishes, before the next test
    /// runs, so a test that aborts the process leaves every earlier line
    /// printed.
    #[test]
    fn selftest_emits_each_line_before_the_next_test_runs() {
        let run = run_groups(true, None);
        let at = |event: &str| {
            run.events
                .iter()
                .position(|e| e == event)
                .unwrap_or_else(|| panic!("no {event:?} in {:?}", run.events))
        };
        assert!(at("emit   ok    integrity") < at("run entropy"));
        assert!(at("emit   ok    test seed path") < at("run sha-a"));
        assert!(at("emit   ok    sha-a") < at("run sha-b"));
        assert!(at("emit   ok    sha-b") < at("run hmac-a"));
    }

    /// A module already out of the operational state runs nothing: every
    /// group, the entropy source's test included, is listed as not run and
    /// counted as such.
    #[test]
    fn selftest_runs_nothing_on_a_module_that_is_not_operational() {
        let run = run_groups_from(false, true, None);
        assert!(run.asked.is_empty(), "ran {:?}", run.asked);
        assert_eq!(
            run.lines,
            [
                "integrity (1): not run, the module left the operational state",
                "entropy source (1): not run, the module left the operational state",
                "sha (2): not run, the module left the operational state",
                "hmac (1): not run, the module left the operational state",
            ]
        );
        assert_eq!(
            (run.tally.passed, run.tally.ran, run.tally.not_run),
            (0, 0, 5)
        );
        assert_eq!(super::selftest_verdict(&run.tally, true).status, 1);
    }

    /// A failed integrity entry leaves the module in its error state, so the
    /// entropy source's test after it is listed as not run.
    #[test]
    fn selftest_lists_the_entropy_test_after_an_integrity_failure_as_not_run() {
        let run = run_groups(true, Some("integrity"));
        assert_eq!(run.asked, ["integrity"]);
        assert_eq!(
            run.lines,
            [
                "integrity (1)",
                "  FAIL  integrity",
                "entropy source (1): not run, the module left the operational state",
                "sha (2): not run, the module left the operational state",
                "hmac (1): not run, the module left the operational state",
            ]
        );
        assert_eq!(
            (run.tally.passed, run.tally.ran, run.tally.not_run),
            (0, 1, 4)
        );
        assert_eq!(run.tally.failed, ["integrity"]);
    }

    /// An entropy-source failure leaves the module in its error state, so the
    /// algorithm groups after it are reported as not run, never as failed,
    /// and are left out of the count; the verdict is still a failure.
    #[test]
    fn selftest_lists_groups_after_an_entropy_failure_as_not_run() {
        let run = run_groups(false, None);
        assert_eq!(
            run.asked,
            ["integrity"],
            "a group after the failure was run"
        );
        assert_eq!(
            run.lines,
            [
                "integrity (1)",
                "  ok    integrity",
                "entropy source (1)",
                "  FAIL  test seed path: entropy source failed",
                "sha (2): not run, the module left the operational state",
                "hmac (1): not run, the module left the operational state",
            ]
        );
        assert_eq!(
            (run.tally.passed, run.tally.ran, run.tally.not_run),
            (1, 2, 3)
        );
        assert_eq!(run.tally.failed, ["test seed path"]);

        let verdict = super::selftest_verdict(&run.tally, false);
        assert_eq!(verdict.status, 1, "an entropy failure must not exit 0");
        assert_eq!(
            verdict.text,
            "\n1 of 2 self-tests passed\n\
             3 self-tests not run: the module left the operational state before them\n  \
             failed: test seed path\nself-test indicator: FAIL\n  \
             The module has been placed in the error state and will refuse\n  \
             every service until it is restarted. Do not use this binary.\n"
        );
        let quiet = super::selftest_verdict(&run.tally, true);
        assert!(
            quiet
                .text
                .starts_with("1 of 2 self-tests passed\n3 self-tests not run"),
            "--quiet must keep the counts, which a script reads: {}",
            quiet.text
        );
    }

    /// A test that places the module in its error state partway through a
    /// group: the rest of that group, and every later group, is not run.
    #[test]
    fn selftest_lists_tests_after_a_mid_group_error_state_as_not_run() {
        let run = run_groups(true, Some("sha-a"));
        assert_eq!(run.asked, ["integrity", "sha-a"]);
        assert_eq!(
            run.lines,
            [
                "integrity (1)",
                "  ok    integrity",
                "entropy source (1)",
                "  ok    test seed path",
                "sha (2)",
                "  FAIL  sha-a",
                "  not run  sha-b",
                "hmac (1): not run, the module left the operational state",
            ]
        );
        assert_eq!(
            (run.tally.passed, run.tally.ran, run.tally.not_run),
            (2, 3, 2)
        );
        assert_eq!(super::selftest_verdict(&run.tally, true).status, 1);
    }

    /// The control: with every test passing, every group runs and is
    /// counted, nothing is reported as not run, and the verdict is PASS.
    #[test]
    fn selftest_runs_every_group_when_every_test_passes() {
        let run = run_groups(true, None);
        assert_eq!(run.asked, ["integrity", "sha-a", "sha-b", "hmac-a"]);
        assert!(
            run.lines
                .iter()
                .all(|l| !l.contains("not run") && !l.contains("FAIL")),
            "{:?}",
            run.lines
        );
        let verdict = super::selftest_verdict(&run.tally, false);
        assert_eq!(verdict.status, 0);
        assert_eq!(
            verdict.text,
            "\n5 of 5 self-tests passed\nself-test indicator: PASS\n"
        );
        assert_eq!(
            super::selftest_verdict(&run.tally, true).text,
            "5 of 5 self-tests passed\nself-test indicator: PASS\n"
        );
    }

    /// A tally in which nothing failed but some tests did not run is a
    /// failure: PASS claims that every self-test ran.
    #[test]
    fn selftest_verdict_fails_when_a_test_did_not_run() {
        let tally = super::SelftestTally {
            passed: 0,
            ran: 0,
            not_run: 3,
            failed: Vec::new(),
        };
        let verdict = super::selftest_verdict(&tally, true);
        assert_eq!(verdict.status, 1);
        assert!(
            verdict.text.contains("self-test indicator: FAIL\n") && !verdict.text.contains("PASS"),
            "{}",
            verdict.text
        );
    }
}
