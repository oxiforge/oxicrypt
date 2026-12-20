//! Which library file the build script links, by name, per target.
//!
//! Shared by `build.rs` and the crate's unit tests, so the rule the tests
//! check is the rule the build runs.

use std::path::Path;

/// The shared library to link for one target, and the static archive that a
/// linker search could pick in its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Choice {
    /// The file the linker must be given: the shared library, or on Windows
    /// its import library.
    pub(crate) file: &'static str,
    /// The static archive of the same library, which must never be linked.
    pub(crate) archive: &'static str,
    /// Whether the toolchain honours `+verbatim`, so that the file is named
    /// exactly and a static archive beside it cannot be chosen.
    pub(crate) verbatim: bool,
}

/// The choice for `target_os` / `target_env` (cargo's `CARGO_CFG_TARGET_OS`
/// and `CARGO_CFG_TARGET_ENV`), or the reason the target is refused.
pub(crate) fn choice(target_os: &str, target_env: &str) -> Result<Choice, String> {
    match (target_os, target_env) {
        ("linux" | "android", _) => Ok(Choice {
            file: "liboxicrypt_ffi.so",
            archive: "liboxicrypt_ffi.a",
            verbatim: true,
        }),
        ("macos" | "ios", _) => Ok(Choice {
            file: "liboxicrypt_ffi.dylib",
            archive: "liboxicrypt_ffi.a",
            verbatim: false,
        }),
        ("windows", "msvc") => Ok(Choice {
            file: "oxicrypt_ffi.dll.lib",
            archive: "oxicrypt_ffi.lib",
            verbatim: true,
        }),
        ("windows", "gnu") => Ok(Choice {
            file: "liboxicrypt_ffi.dll.a",
            archive: "liboxicrypt_ffi.a",
            verbatim: true,
        }),
        _ => Err(format!(
            "oxicrypt: no shared-library rule for target_os={target_os} \
             target_env={target_env}"
        )),
    }
}

/// The `cargo:rustc-link-lib` value for a choice.
pub(crate) fn link_lib(choice: &Choice) -> String {
    if choice.verbatim {
        format!("dylib:+verbatim={}", choice.file)
    } else {
        "dylib=oxicrypt_ffi".to_owned()
    }
}

/// Refuses a relative library directory. Cargo runs a build script in its own
/// package's directory, `base`, which need not be the directory cargo was run
/// in, so the path could name another place than the reader meant.
pub(crate) fn check_absolute(dir: &str, base: &Path) -> Result<(), String> {
    if Path::new(dir).is_absolute() {
        return Ok(());
    }
    Err(format!(
        "oxicrypt: OXICRYPT_LIB_DIR={dir} is a relative path, which this build script would read \
         as {}; set it to the absolute path of the directory",
        base.join(dir).display()
    ))
}

/// The refusal of a build with neither a fingerprint nor the opt-out. It says
/// where the release key's fingerprint is published and does not carry it, so
/// that a key rotation does not make a published crate wrong.
pub(crate) fn no_fingerprint() -> &'static str {
    "oxicrypt: set OXICRYPT_LIB_FINGERPRINT=sha256:<64 hex digits> to the fingerprint of the \
     key that signed the library. For a library from a project release, \
     https://github.com/oxiforge/oxicrypt publishes it: README.md states it, and it is the \
     SHA-256 of keys/release-integrity-verify.pub. For a library you signed yourself, \
     `oxicrypt-integrity-sign --show <library>` prints it. Otherwise set \
     OXICRYPT_LIB_UNPINNED=1 to accept any honestly signed library, or, with no \
     OXICRYPT_LIB_DIR, OXICRYPT_LIB_OPTIONAL=1 to build this crate without linking the library \
     (its unit tests only)"
}

/// The warning for a build that links the library with no directory set, on
/// one line as cargo reads it. Not a refusal: the library may be installed, or
/// on a search path the build sets another way.
pub(crate) fn no_dir_warning(choice: &Choice) -> String {
    format!(
        "OXICRYPT_LIB_DIR is not set, so this crate gives the linker no directory to find {} \
         in; unless the library is installed or on a search path you set, set the variable to \
         the absolute path of the directory that holds it",
        choice.file
    )
}

/// Checks a configured library directory, given its name for the message and
/// whether each file name is present in it.
pub(crate) fn check_dir(
    choice: &Choice,
    dir: &str,
    present: impl Fn(&str) -> bool,
) -> Result<(), String> {
    if !present(choice.file) {
        return Err(format!(
            "oxicrypt: OXICRYPT_LIB_DIR ({dir}) does not hold {}, the shared library this \
             crate links (for a library delivered under its versioned name, \
             liboxicrypt_ffi.so.<ABI> or liboxicrypt_ffi.<ABI>.dylib, a link to it); it \
             never links the static archive {}",
            choice.file, choice.archive
        ));
    }
    if !choice.verbatim && present(choice.archive) {
        return Err(format!(
            "oxicrypt: OXICRYPT_LIB_DIR ({dir}) holds both {} and the static archive {}; on \
             this target the linker could choose the archive, so point OXICRYPT_LIB_DIR at a \
             directory holding the shared library alone",
            choice.file, choice.archive
        ));
    }
    Ok(())
}

/// Checks the absence of a configured directory: allowed only where verbatim
/// naming means the linker's search cannot resolve to a static archive.
pub(crate) fn check_no_dir(choice: &Choice) -> Result<(), String> {
    if choice.verbatim {
        Ok(())
    } else {
        Err(format!(
            "oxicrypt: set OXICRYPT_LIB_DIR to the directory holding {}; on this target \
             a search of the linker's default paths could choose a static archive",
            choice.file
        ))
    }
}

/// Validates an `OXICRYPT_LIB_FINGERPRINT` value and returns its 64 hex
/// digits, lower case.
pub(crate) fn parse_fingerprint(value: &str) -> Result<String, String> {
    let hex = value.strip_prefix("sha256:").unwrap_or("");
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(hex.to_ascii_lowercase())
    } else {
        Err(format!(
            "oxicrypt: OXICRYPT_LIB_FINGERPRINT must be sha256:<64 hex digits>, as \
             `oxicrypt-integrity-sign --show <library>` prints it; got {value:?}"
        ))
    }
}
