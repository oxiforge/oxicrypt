//! Records OXICRYPT_LIB_DIR in the program as its run-time search path, which
//! the `oxicrypt` crate cannot do for a program that depends on it. Windows
//! has no such path: there the DLL goes beside the program or on PATH.

fn main() {
    println!("cargo:rerun-if-env-changed=OXICRYPT_LIB_DIR");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if let Ok(dir) = std::env::var("OXICRYPT_LIB_DIR")
        && os != "windows"
    {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{dir}");
    }
}
