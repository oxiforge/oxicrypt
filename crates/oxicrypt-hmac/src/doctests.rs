//! Doctests of what must not compile, each beside a twin that does.

/// A keyed `Hmac` cannot be duplicated or printed.
///
/// ```compile_fail,E0599
/// fn duplicate(h: oxicrypt_hmac::HmacSha256) {
///     let _ = h.clone();
/// }
/// ```
///
/// ```
/// fn duplicate(h: oxicrypt_sha::Sha256) {
///     let _ = h.clone();
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn print(h: oxicrypt_hmac::HmacSha256) -> String {
///     format!("{:?}", h)
/// }
/// ```
///
/// ```
/// fn print(h: oxicrypt_sha::Sha256) -> String {
///     format!("{:?}", h)
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_hmac::HmacSha256) { drop(h); drop(h); }
/// ```
///
/// ```
/// fn moved(h: oxicrypt_hmac::HmacSha256) { drop(h); }
/// ```
mod keyed_state_is_not_duplicated {}

/// `finalize_into` is the public output call, and it consumes the object.
///
/// ```compile_fail,E0599
/// fn tag(mut h: oxicrypt_hmac::HmacSha256) {
///     let _ = h.finalize();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn tag(mut h: oxicrypt_hmac::HmacSha256, t: &oxicrypt_module::SelfTestStarted) {
///     let _ = h.finalize_with(t);
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn tag(mut h: oxicrypt_hmac::HmacSha256, out: &mut [u8; 32]) {
///     let _ = h.finalize_into(out);
///     h.update(b"more");
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn tag(h: oxicrypt_hmac::HmacSha256, out: &mut [u8; 32]) {
///     let _ = h.finalize_into(out);
///     let _ = h.finalize_into(out);
/// }
/// ```
///
/// ```
/// fn tag(mut h: oxicrypt_hmac::HmacSha256, out: &mut [u8; 32]) {
///     h.update(b"more");
///     let _ = h.finalize_into(out);
/// }
/// ```
mod finalize_into_consumes {}

/// `verify` takes an array of the whole length of the MAC, and it consumes
/// the object.
///
/// ```compile_fail,E0308
/// fn check(h: oxicrypt_hmac::HmacSha256, truncated: &[u8; 16]) -> bool {
///     h.verify(truncated).is_ok()
/// }
/// ```
///
/// ```
/// fn check(h: oxicrypt_hmac::HmacSha256, whole: &[u8; 32]) -> bool {
///     h.verify(whole).is_ok()
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn check(h: oxicrypt_hmac::HmacSha256, whole: &[u8; 32]) -> bool {
///     h.verify(whole).is_ok() || h.verify(whole).is_ok()
/// }
/// ```
mod verify_takes_the_full_mac_only {}

/// No type of another crate can be the hash of an `Hmac`.
///
/// ```compile_fail,E0277
/// struct Foreign;
/// impl oxicrypt_hmac::BlockHash<64, 32> for Foreign {
///     const HMAC_SERVICE: oxicrypt_module::Service = oxicrypt_module::Service::HmacSha256;
///     fn block_new() -> Result<Self, oxicrypt_module::Error> { Ok(Self) }
///     fn block_empty() -> Self { Self }
///     fn block_update(&mut self, _: &[u8]) {}
///     fn block_refusal(&self) -> Option<oxicrypt_module::Error> { None }
///     fn block_refuse(&mut self) {}
///     fn block_finalize_in_place(
///         &mut self,
///         _: &oxicrypt_module::SelfTestStarted,
///         _: &mut [u8; 32],
///     ) -> Result<(), oxicrypt_module::Error> { Ok(()) }
///     fn block_finalize_into(
///         self,
///         _: &oxicrypt_module::SelfTestStarted,
///         _: &mut [u8; 32],
///     ) -> Result<(), oxicrypt_module::Error> { Ok(()) }
/// }
/// ```
///
/// ```compile_fail,E0277
/// fn hash<H: oxicrypt_hmac::BlockHash<64, 32>>() {}
/// hash::<u8>();
/// ```
///
/// ```
/// fn hash<H: oxicrypt_hmac::BlockHash<64, 32>>() {}
/// hash::<oxicrypt_sha::Sha256>();
/// ```
mod block_hash_is_sealed {}

/// `Hmac::preset_message_len` exists only with the `fault-injection`
/// feature, for each alias over SHA-1 or SHA-2.
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha1::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha224::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha256::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha384::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha512::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha512_224::empty().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_hmac::HmacSha512_256::empty().preset_message_len(0);
/// ```
mod preset_message_len_is_a_test_entry_point {}
