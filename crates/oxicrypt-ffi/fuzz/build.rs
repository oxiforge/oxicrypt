//! Links the fuzz targets against `liboxicrypt_ffi.a`.
//!
//! The archive is built outside this crate by `run-handles.sh`, which each
//! target's own script runs, with the target's sanitizer, and the script
//! passes its directory in `OXICRYPT_FFI_STATICLIB_DIR`. `oxicrypt-ffi`
//! builds only a `cdylib` and a `staticlib`, so it cannot be a Cargo
//! dependency.

#![allow(clippy::panic)] // a missing archive must stop the build

fn main() {
    println!("cargo:rerun-if-env-changed=OXICRYPT_FFI_STATICLIB_DIR");
    let Some(dir) = std::env::var_os("OXICRYPT_FFI_STATICLIB_DIR") else {
        panic!(
            "OXICRYPT_FFI_STATICLIB_DIR is not set: build and run the fuzz targets with \
             run-drbg-handles.sh, run-aes-handles.sh, run-hash-handles.sh, run-ecc-handles.sh, \
             run-rsa-handles.sh or run-module-settings.sh, which build the instrumented archive \
             and sign the target"
        );
    };
    let dir = std::path::PathBuf::from(dir);
    let archive = dir.join("liboxicrypt_ffi.a");
    if !archive.is_file() {
        panic!("{} does not exist", archive.display());
    }
    println!("cargo:rerun-if-changed={}", archive.display());
    println!("cargo:rustc-link-search=native={}", dir.display());
    println!("cargo:rustc-link-lib=static=oxicrypt_ffi");
}
