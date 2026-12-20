//! Hashes, signs and establishes a shared secret with the oxicrypt module
//! compiled into the program, checking each result against the line
//! examples/README.md expects.
//!
//!     oxicrypt-embedded-example <out-dir>
//!
//! The program is the image the module checks when it starts, so it must be
//! built with OXICRYPT_INTEGRITY_VERIFY_KEY set and then signed with the
//! matching private key.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use oxicrypt_drbg::HmacDrbgSha256;
use oxicrypt_module::{Error, KatEntry, initialize_with_tests};
use oxicrypt_zeroize::Zeroizing;

const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog";
const SIG_FLIP_BYTE: usize = 0;
const CT_FLIP_BYTE: usize = 0;
const PERSONALIZATION: &[u8] = b"oxicrypt example";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// What to print on standard error before exiting 1.
type Failure = String;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [out] = args.as_slice() else {
        eprintln!("usage: oxicrypt-embedded-example <out-dir>");
        return ExitCode::from(2);
    };
    match run(Path::new(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Starts the module: the integrity test over this program's own image, then
/// the self-tests of every algorithm the program can reach. Nothing checks
/// that the list is complete. Prints the fingerprint of the key the program
/// trusts to standard error.
fn init() -> Result<(), Failure> {
    let groups: &[&[KatEntry]] = &[
        oxicrypt_sha::KATS,
        oxicrypt_hmac::KATS,
        oxicrypt_xof::KATS,
        oxicrypt_ml_dsa::KATS,
        oxicrypt_ml_kem::KATS,
        oxicrypt_drbg::KATS,
    ];
    let algorithms: Vec<KatEntry> = groups.concat();
    let started = initialize_with_tests(oxicrypt_integrity::KATS, &algorithms);
    let key = oxicrypt_integrity::verify_key_fingerprint()
        .map(|fp| format!("verify key {}", oxicrypt_integrity::format_fingerprint(&fp)));
    if let Err(e) = started {
        let status = oxicrypt_integrity::status();
        let mut why = format!(
            "the module refused to start: {e}\nintegrity status {} ({status:?})",
            status as u8
        );
        for line in oxicrypt_integrity::status_detail()
            .into_iter()
            .chain(key.as_deref())
        {
            why += &format!("\n{line}");
        }
        if status == oxicrypt_integrity::IntegrityStatus::SlotInvalid {
            why += "\nsign this program with `oxicrypt-integrity-sign --sign`; \
                    every `cargo build` or `cargo run` undoes the signature";
        }
        return Err(why);
    }
    if let Some(key) = key {
        eprintln!("{key}");
    }
    Ok(())
}

/// Turns an error of `call` into the line that names both.
fn failed(call: &str) -> impl Fn(Error) -> Failure {
    move |e| format!("{call} failed: {e}")
}

fn say(line: &str) -> Result<(), Failure> {
    writeln!(std::io::stdout(), "{line}").map_err(|e| format!("stdout: {e}"))
}

/// Prints `got` when it equals `want`; otherwise fails with both.
fn expect(want: &str, got: &str) -> Result<(), Failure> {
    if want == got {
        say(got)
    } else {
        Err(format!("expected: {want}\n     got: {got}"))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares two shared secrets in time independent of where they differ.
fn same_secret(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Writes the file, readable and writable by its owner only when
/// `owner_only` is set, as the decapsulation key is.
fn write(dir: &Path, name: &str, bytes: &[u8], owner_only: bool) -> Result<(), Failure> {
    let path = dir.join(name);
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, if owner_only { 0o600 } else { 0o644 });
    let write = || {
        let mut file = options.open(&path)?;
        // An existing file keeps its mode when it is truncated.
        #[cfg(unix)]
        if owner_only {
            file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        let _ = owner_only;
        file.write_all(bytes)
    };
    write().map_err(|e| format!("{}: {e}", path.display()))
}

fn run(out: &Path) -> Result<(), Failure> {
    if !out.is_dir() {
        return Err(format!("{}: no such directory", out.display()));
    }
    init()?;

    let digest = oxicrypt_sha::sha256(b"abc").map_err(failed("sha256"))?;
    expect(
        &format!("sha256 abc {SHA256_ABC}"),
        &format!("sha256 abc {}", hex(&digest)),
    )?;

    // The module draws the DRBG's seed from its own source.
    let mut rbg = HmacDrbgSha256::new();
    rbg.instantiate_from_module(PERSONALIZATION)
        .map_err(failed("DRBG instantiation"))?;
    say("drbg instantiated")?;

    // `Zeroizing` zeroes the value's final resting place when it is dropped.
    // Returning a key and moving it in can leave an unzeroed copy in a dead
    // stack frame or a register.
    let (pk, sk) = oxicrypt_ml_dsa::keygen(&mut rbg).map_err(failed("ML-DSA-87 keygen"))?;
    let sk = Zeroizing::new(sk);
    say("ml-dsa-87 keygen ok")?;
    let sig = oxicrypt_ml_dsa::sign(&sk, MESSAGE, b"").map_err(failed("ML-DSA-87 sign"))?;
    write(out, "pk.bin", &pk, false)?;
    write(out, "message.txt", MESSAGE, false)?;
    write(out, "sig.bin", &sig, false)?;
    oxicrypt_ml_dsa::verify(&pk, MESSAGE, b"", &sig).map_err(failed("ML-DSA-87 verify"))?;
    say("ml-dsa-87 verify ok")?;
    let mut tampered_sig = sig;
    tampered_sig[SIG_FLIP_BYTE] ^= 0x01;
    // A signature that does not verify is `InvalidInput` here and code 22 in
    // the C interface, whose number every example prints.
    let got = match oxicrypt_ml_dsa::verify(&pk, MESSAGE, b"", &tampered_sig) {
        Ok(()) => "ml-dsa-87 verify-tampered accepted".to_string(),
        Err(Error::InvalidInput) => "ml-dsa-87 verify-tampered rejected 22".to_string(),
        Err(e) => format!("ml-dsa-87 verify-tampered failed: {e}"),
    };
    expect("ml-dsa-87 verify-tampered rejected 22", &got)?;

    let (ek, dk) = oxicrypt_ml_kem::keygen(&mut rbg).map_err(failed("ML-KEM-1024 keygen"))?;
    let dk = Zeroizing::new(dk);
    say("ml-kem-1024 keygen ok")?;
    let (ss, ct) =
        oxicrypt_ml_kem::encapsulate(&ek, &mut rbg).map_err(failed("ML-KEM-1024 encapsulate"))?;
    let ss = Zeroizing::new(ss);
    write(out, "ek.bin", &ek, false)?;
    write(out, "dk.bin", &*dk, true)?;
    write(out, "ct.bin", &ct, false)?;
    let decaps = |ct| {
        oxicrypt_ml_kem::decapsulate(&dk, ct)
            .map(Zeroizing::new)
            .map_err(failed("ML-KEM-1024 decapsulate"))
    };
    let verdict = |same| if same { "match" } else { "differs" };
    let same = same_secret(&ss, &*decaps(&ct)?);
    expect(
        "ml-kem-1024 decaps match",
        &format!("ml-kem-1024 decaps {}", verdict(same)),
    )?;
    let mut tampered_ct = ct;
    tampered_ct[CT_FLIP_BYTE] ^= 0x01;
    let same = same_secret(&ss, &*decaps(&tampered_ct)?);
    expect(
        "ml-kem-1024 decaps-tampered differs",
        &format!("ml-kem-1024 decaps-tampered {}", verdict(same)),
    )?;

    say(&format!("ml-kem-1024 ss {}", hex(&*ss)))
}
