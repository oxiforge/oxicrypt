//! Hashes, signs and establishes a shared secret through the signed oxicrypt
//! library, checking each result against the line examples/README.md expects.
//!
//!     oxicrypt-library-example <bundle-dir> <out-dir>
//!     oxicrypt-library-example <bundle-dir> decaps <dk-file> <ct-file>
//!
//! The library is linked when the program is built, so <bundle-dir> is not
//! read; it is taken so that every example has the same arguments.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;

use oxicrypt::{
    DrbgKind, Error, InitError, IntegrityStatus, ML_KEM_1024_CIPHERTEXT_LEN,
    ML_KEM_1024_DECAPSULATION_KEY_LEN, MlKem1024DecapsulationKey, Module, Profile, SharedSecret,
    Site,
};

const MESSAGE: &[u8] = b"The quick brown fox jumps over the lazy dog";
const SIG_FLIP_BYTE: usize = 0;
const CT_FLIP_BYTE: usize = 0;
const PERSONALIZATION: &[u8] = b"oxicrypt example";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

/// What to print on standard error before exiting 1.
type Failure = String;

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [_, out] => run(Path::new(out)),
        [_, mode, dk, ct] if mode == "decaps" => decaps(Path::new(dk), Path::new(ct)),
        _ => {
            eprintln!(
                "usage: oxicrypt-library-example <bundle-dir> <out-dir>\n       \
                 oxicrypt-library-example <bundle-dir> decaps <dk-file> <ct-file>"
            );
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Starts the module and prints the fingerprint of the key the library
/// trusts to standard error. `Module::init` returns only when the module is
/// operational, its integrity test passed and that key is the one
/// OXICRYPT_LIB_FINGERPRINT named at build time.
fn init() -> Result<Module, Failure> {
    let module = Module::init(Profile::Unrestricted).map_err(|e| refusal(&e))?;
    let key = module
        .key_fingerprint()
        .map_err(failed("oxi_integrity_key_fingerprint"))?;
    eprintln!("verify key {key}");
    Ok(module)
}

/// Why the module did not start, leading with the condition that failed.
fn refusal(e: &InitError) -> Failure {
    let mut why = match e.code {
        Error::SelfTestFailed => "oxi_init returned 2: the module refused to start".to_string(),
        ref other => format!("Module::init failed: {other}"),
    };
    if let Some(status) = e.integrity {
        match (0..=10).find(|&n| IntegrityStatus::from_code(n) == status) {
            Some(n) => why += &format!("\nintegrity status {n}"),
            None => why += &format!("\nintegrity status {status:?}"),
        }
    }
    if let Ok(Some(detail)) = &e.detail {
        why += &format!("\n{detail}");
    }
    why
}

/// The number the C interface gives an error, which every example prints. A
/// check the crate makes itself has no number and is given in words.
fn code(e: &Error) -> String {
    (1..=255)
        .find(|&n| {
            Error::from_code(n, Site::Other) == *e
                || Error::from_code(n, Site::SignatureVerify) == *e
        })
        .map_or_else(|| e.to_string(), |n| n.to_string())
}

/// Turns an error of `call` into the line that names both.
fn failed(call: &str) -> impl Fn(Error) -> Failure {
    move |e| format!("{call} returned {}", code(&e))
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

/// Prints `<what> ok` for a result that is one.
fn expect_ok<T>(what: &str, result: Result<T, Error>) -> Result<T, Failure> {
    let want = format!("{what} ok");
    match result {
        Ok(value) => say(&want).map(|()| value),
        Err(e) => Err(format!(
            "expected: {want}\n     got: {what} returned {}",
            code(&e)
        )),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compares two shared secrets in time independent of where they differ.
fn same_secret(a: &SharedSecret, b: &SharedSecret) -> bool {
    let pairs = a.as_bytes().iter().zip(b.as_bytes());
    pairs.fold(0, |diff, (x, y)| diff | (x ^ y)) == 0
}

/// Writes the file, readable and writable by its owner only when
/// `owner_only` is set, as the decapsulation key is. On Windows the file
/// takes the access control list of its directory.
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

/// Reads a file of exactly `into.len()` bytes.
fn read(path: &Path, into: &mut [u8]) -> Result<(), Failure> {
    let exact = File::open(path).and_then(|mut file| {
        file.read_exact(into)?;
        Ok(file.read(&mut [0])? == 0)
    });
    match exact {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!("{}: expected {} bytes", path.display(), into.len())),
        Err(e) => Err(format!(
            "{}: expected {} bytes: {e}",
            path.display(),
            into.len()
        )),
    }
}

fn decaps(dk_path: &Path, ct_path: &Path) -> Result<(), Failure> {
    let module = init()?;
    let mut dk_bytes = [0; ML_KEM_1024_DECAPSULATION_KEY_LEN];
    let read_dk = read(dk_path, &mut dk_bytes);
    let dk = MlKem1024DecapsulationKey::from_bytes(&dk_bytes);
    // `dk` wipes itself when it is dropped; this copy does not. black_box
    // asks the compiler to keep the store, and cannot guarantee it.
    dk_bytes.fill(0);
    std::hint::black_box(&dk_bytes);
    read_dk?;
    let mut ct = [0; ML_KEM_1024_CIPHERTEXT_LEN];
    read(ct_path, &mut ct)?;
    let ss = module
        .ml_kem_1024_decapsulate(&dk, &ct)
        .map_err(failed("oxi_ml_kem_1024_decapsulate"))?;
    say(&format!("ml-kem-1024 ss {}", hex(ss.as_bytes())))
}

fn run(out: &Path) -> Result<(), Failure> {
    if !out.is_dir() {
        return Err(format!("{}: no such directory", out.display()));
    }
    let module = init()?;

    let digest = module.sha256(b"abc").map_err(failed("oxi_sha256"))?;
    expect(
        &format!("sha256 abc {SHA256_ABC}"),
        &format!("sha256 abc {}", hex(&digest)),
    )?;

    let mut rbg = module
        .drbg(DrbgKind::HmacSha256)
        .map_err(failed("oxi_hmac_drbg_sha256_new_rbg"))?;
    rbg.instantiate(PERSONALIZATION)
        .map_err(failed("oxi_drbg_instantiate"))?;
    say("drbg instantiated")?;

    let (pk, sk) = expect_ok("ml-dsa-87 keygen", module.ml_dsa_87_keygen(&mut rbg))?;
    let sig = module
        .ml_dsa_87_sign(&sk, MESSAGE, b"")
        .map_err(failed("oxi_ml_dsa_87_sign"))?;
    write(out, "pk.bin", &pk, false)?;
    write(out, "message.txt", MESSAGE, false)?;
    write(out, "sig.bin", &sig, false)?;
    expect_ok(
        "ml-dsa-87 verify",
        module.ml_dsa_87_verify(&pk, MESSAGE, b"", &sig),
    )?;
    let mut tampered_sig = sig;
    tampered_sig[SIG_FLIP_BYTE] ^= 0x01;
    let got = match module.ml_dsa_87_verify(&pk, MESSAGE, b"", &tampered_sig) {
        Ok(()) => "ml-dsa-87 verify-tampered accepted".to_string(),
        Err(e) => format!("ml-dsa-87 verify-tampered rejected {}", code(&e)),
    };
    expect("ml-dsa-87 verify-tampered rejected 22", &got)?;

    let (ek, dk) = expect_ok("ml-kem-1024 keygen", module.ml_kem_1024_keygen(&mut rbg))?;
    let (ss, ct) = module
        .ml_kem_1024_encapsulate(&ek, &mut rbg)
        .map_err(failed("oxi_ml_kem_1024_encapsulate_rbg"))?;
    write(out, "ek.bin", &ek, false)?;
    write(out, "dk.bin", dk.as_bytes(), true)?;
    write(out, "ct.bin", &ct, false)?;
    let got = match module.ml_kem_1024_decapsulate(&dk, &ct) {
        Ok(ss2) if same_secret(&ss, &ss2) => "ml-kem-1024 decaps match".to_string(),
        Ok(_) => "ml-kem-1024 decaps differs".to_string(),
        Err(e) => format!("ml-kem-1024 decaps returned {}", code(&e)),
    };
    expect("ml-kem-1024 decaps match", &got)?;
    let mut tampered_ct = ct;
    tampered_ct[CT_FLIP_BYTE] ^= 0x01;
    let got = match module.ml_kem_1024_decapsulate(&dk, &tampered_ct) {
        Ok(ss2) if same_secret(&ss, &ss2) => "ml-kem-1024 decaps-tampered match".to_string(),
        Ok(_) => "ml-kem-1024 decaps-tampered differs".to_string(),
        Err(e) => format!("ml-kem-1024 decaps-tampered returned {}", code(&e)),
    };
    expect("ml-kem-1024 decaps-tampered differs", &got)?;

    say(&format!("ml-kem-1024 ss {}", hex(ss.as_bytes())))
}
