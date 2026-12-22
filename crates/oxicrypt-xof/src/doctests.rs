//! Doctests of what must not compile, each beside a twin that does.

/// `into_reader` consumes the hasher.
///
/// ```compile_fail,E0382
/// fn read(mut x: oxicrypt_xof::Shake128, out: &mut [u8]) {
///     let mut r = x.into_reader().unwrap();
///     x.update(b"more");
///     let _ = r.squeeze(out);
/// }
/// ```
///
/// ```
/// fn read(mut x: oxicrypt_xof::Shake128, out: &mut [u8]) {
///     x.update(b"more");
///     let mut r = x.into_reader().unwrap();
///     let _ = r.squeeze(out);
/// }
/// ```
mod into_reader_consumes {}

/// A reader can only squeeze, and cannot be duplicated.
///
/// ```compile_fail,E0599
/// fn read(mut r: oxicrypt_xof::Shake128Reader) { r.update(b"more"); }
/// ```
/// ```compile_fail,E0599
/// fn read(mut r: oxicrypt_xof::Shake128Reader) { r.finalize(); }
/// ```
/// ```compile_fail,E0599
/// fn read(r: oxicrypt_xof::Shake128Reader) { let _ = r.clone(); }
/// ```
/// ```compile_fail,E0599
/// fn read(mut r: oxicrypt_xof::Shake256Reader) { r.update(b"more"); }
/// ```
/// ```compile_fail,E0599
/// fn read(mut r: oxicrypt_xof::Shake256Reader) { r.finalize(); }
/// ```
/// ```compile_fail,E0599
/// fn read(r: oxicrypt_xof::Shake256Reader) { let _ = r.clone(); }
/// ```
///
/// ```
/// fn read(mut r: oxicrypt_xof::Shake128Reader) { let _ = r.squeeze(&mut [0; 8]); }
/// ```
/// ```
/// fn read(mut r: oxicrypt_xof::Shake256Reader) { let _ = r.squeeze(&mut [0; 8]); }
/// ```
/// ```
/// fn read(h: oxicrypt_sha::Sha256) { let _ = h.clone(); }
/// ```
mod reader_only_squeezes {}
