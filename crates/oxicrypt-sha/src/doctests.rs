//! Doctests of what must not compile, each beside a twin that does.

/// SHA-1 has no public form that returns a digest.
///
/// ```compile_fail,E0599
/// fn digest(h: oxicrypt_sha::Sha1) {
///     let _ = h.finalize();
/// }
/// ```
///
/// ```compile_fail,E0599
/// fn digest(h: oxicrypt_sha::Sha1, out: &mut [u8; 20]) {
///     let _ = h.finalize_into(out);
/// }
/// ```
///
/// ```
/// fn digest(h: oxicrypt_sha::Sha1, t: &oxicrypt_module::SelfTestStarted, out: &mut [u8; 20]) {
///     let _ = h.finalize_into_with(t, out);
/// }
/// ```
///
/// ```compile_fail,E0425
/// let _ = oxicrypt_sha::sha1::sha1_into(b"", &mut [0; 20]);
/// ```
///
/// ```
/// let _ = oxicrypt_sha::sha256::sha256_into(b"", &mut [0; 32]);
/// ```
mod sha1_has_no_digest_form {}

/// A finalized or moved hasher cannot be used again.
///
/// ```compile_fail,E0382
/// fn twice(mut h: oxicrypt_sha::Sha256, out: &mut [u8; 32]) {
///     let _ = h.finalize_into(out);
///     h.update(b"more");
/// }
/// ```
///
/// ```compile_fail,E0382
/// fn twice(h: oxicrypt_sha::Sha256, out: &mut [u8; 32]) {
///     let _ = h.finalize_into(out);
///     let _ = h.finalize_into(out);
/// }
/// ```
///
/// ```
/// fn once(mut h: oxicrypt_sha::Sha256, out: &mut [u8; 32]) {
///     h.update(b"more");
///     let _ = h.finalize_into(out);
/// }
/// ```
///
/// No hash type is `Copy`:
///
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha1) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha224) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha256) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha384) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha512) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha512_224) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::Sha512_256) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::sha3::Sha3_224) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::sha3::Sha3_256) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::sha3::Sha3_384) { drop(h); drop(h); }
/// ```
/// ```compile_fail,E0382
/// fn moved(h: oxicrypt_sha::sha3::Sha3_512) { drop(h); drop(h); }
/// ```
///
/// ```
/// fn cloned(h: oxicrypt_sha::Sha256) { drop(h.clone()); drop(h); }
/// ```
mod finalized_hasher_is_consumed {}

/// `Sha3` compiles for the four functions of FIPS 202 §6.1 only, and the
/// sponges for a rate that is a multiple of 8 between 8 and 192.
///
/// ```compile_fail,E0080
/// let _ = oxicrypt_sha::sha3::Sha3::<136, 28>::initial_state();
/// ```
/// ```compile_fail,E0080
/// let _ = oxicrypt_sha::keccak::Sponge::<0>::new_internal();
/// ```
/// ```compile_fail,E0080
/// let _ = oxicrypt_sha::keccak::Sponge::<12>::new_internal();
/// ```
/// ```compile_fail,E0080
/// let _ = oxicrypt_sha::keccak::Sponge::<200>::new_internal();
/// ```
/// ```compile_fail,E0080
/// let _ = oxicrypt_sha::keccak::Sponge4::<12>::new_internal();
/// ```
///
/// ```
/// let _ = oxicrypt_sha::sha3::Sha3::<136, 32>::initial_state();
/// let _ = oxicrypt_sha::keccak::Sponge::<168>::new_internal();
/// let _ = oxicrypt_sha::keccak::Sponge4::<136>::new_internal();
/// ```
mod sha3_rejects_other_parameters {}

/// `preset_message_len` exists only with the `fault-injection` feature.
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha1::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha224::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha256::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha384::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha512::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha512_224::initial_state().preset_message_len(0);
/// ```
///
#[cfg_attr(not(feature = "fault-injection"), doc = "```compile_fail,E0599")]
#[cfg_attr(feature = "fault-injection", doc = "```")]
/// oxicrypt_sha::Sha512_256::initial_state().preset_message_len(0);
/// ```
mod preset_message_len_is_a_test_entry_point {}
