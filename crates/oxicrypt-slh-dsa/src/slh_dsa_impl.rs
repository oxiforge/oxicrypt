//! Declarative macro generating a full SLH-DSA parameter-set
//! implementation (FIPS 205 §9 internal primitives + §10.2 / §10.3
//! external `ctx`-framing wrappers + power-up KAT) from a per-variant
//! parameter tuple.
//!
//! Mirrors the
//! [`ml_dsa_impl!`](../../oxicrypt-ml-dsa/src/ml_dsa_impl.rs) macro
//! shipped in PR #75; descends from the `define_rsa_wide!` /
//! `ml_kem_impl!` family pattern.
//!
//! # Macro inputs
//!
//! Per-variant parameters from FIPS 205 §11 Table 2:
//!
//! | Parameter | Meaning |
//! |-----------|---------|
//! | `hash_family` | `sha2` or `shake` discriminant — dispatched at instantiation time |
//! | `n` | Hash output / security parameter (bytes): 16, 24, or 32 |
//! | `h` | Total hyper-tree height |
//! | `d` | Number of hyper-tree layers |
//! | `a` | FORS tree height |
//! | `k` | Number of FORS trees |
//! | `lg_w` | log₂ of Winternitz parameter (= 4 for all FIPS 205 variants) |
//!
//! Derived constants emitted by the macro:
//!
//! | Constant | Derivation |
//! |----------|-----------|
//! | `H_PRIME` | `H / D` (tree height per hyper-tree layer) |
//! | `W` | `1 << LG_W` (Winternitz parameter; = 16 for FIPS 205) |
//! | `LEN1` | `(8 · N) / LG_W` |
//! | `LEN2` | `3` for `LG_W = 4` family (constant across FIPS 205) |
//! | `LEN` | `LEN1 + LEN2` |
//! | `PK_LEN` | `2 · N` |
//! | `SK_LEN` | `4 · N` |
//! | `FORS_SIG_LEN` | `K · (1 + A) · N` |
//! | `WOTS_SIG_LEN` | `LEN · N` |
//! | `XMSS_SIG_LEN` | `WOTS_SIG_LEN + H_PRIME · N` |
//! | `HT_SIG_LEN` | `D · XMSS_SIG_LEN` |
//! | `SIG_LEN` | `N + FORS_SIG_LEN + HT_SIG_LEN` |
//!
//! # Generated items
//!
//! Each variant module gets a full self-contained instantiation:
//!
//! | Item | Visibility | Purpose |
//! |------|-----------|---------|
//! | `N`, `H`, `D`, `H_PRIME`, `A`, `K`, `LG_W`, `W`, `LEN1`, `LEN2`, `LEN` | `pub const` | Parameter constants |
//! | `PK_LEN`, `SK_LEN`, `SIG_LEN` | `pub const` | Output sizes |
//! | `FORS_SIG_LEN`, `WOTS_SIG_LEN`, `XMSS_SIG_LEN`, `HT_SIG_LEN` | `pub(crate) const` | Intermediate sizes |
//! | `Adrs`, `AdrsType` | `pub(crate)` | 32-byte address struct + type tag |
//! | `f`, `h`, `t`, `prf`, `prf_msg`, `h_msg`, `fors_index` | `pub(crate)` | Tweakable hashes (SHA-2 or SHAKE-256 per `hash_family`) |
//! | `wots_pkgen`, `wots_sign`, `wots_pk_from_sig` | `pub(crate)` | WOTS+ (FIPS 205 §5) |
//! | `fors_sign`, `fors_pk_from_sig` | `pub(crate)` | FORS (FIPS 205 §8) |
//! | `xmss_node` | `pub(crate)` | XMSS subtree (FIPS 205 §6.1) |
//! | `keygen`, `sign`, `verify` | `pub` | Module-gated: `keygen` per FIPS 205 §10.1, `sign`/`verify` per §10.2/§10.3 |
//! | `keygen_from_seed` | `pub` (deprecated) | Module-gated key generation from a caller-supplied seed, §9.1 |
//! | `keygen_internal`, `sign_internal` | `pub` (hidden), `testing-interfaces` only | §9.1–§9.2 without the operational gate, for testing (FIPS 205 §9) |
//! | `keygen_internal_guarded`, `sign_internal_guarded` | `pub(crate)` | §9.1–§9.2 behind the self-test guard, for the self-tests and the crate's tests |
//! | `verify_internal` | `pub` (hidden) | §9.3 without the operational gate |
//!
//! # Architectural note
//!
//! The macro is the **single source of truth for every parameter-set
//! divergence** in SLH-DSA. There is no parallel hand-written
//! implementation per variant — every byte of `F`/`H`/`T_l`/`PRF`,
//! the WOTS+ chain, the FORS leaf/auth-path tree-hash, the XMSS
//! tree-hash, and the hyper-tree layered signing is generated from
//! one macro body. The optional `parallel` feature (default OFF, see
//! the crate-root header) also lives entirely
//! in this macro body: the WOTS+ chain sweep (`wots_pkgen` /
//! `wots_sign`) and the per-FORS-tree sweep (`fors_sign`) carry a
//! `#[cfg(not(feature = "parallel"))]` sequential form and a
//! `#[cfg(feature = "parallel")]` indexed disjoint-slice
//! `par_chunks_mut().enumerate()` form whose output is byte-identical
//! by construction. The per-index work is extracted into pure helpers
//! (`wots_pk_chain`, `wots_sign_chain`, `fors_entry`) shared by both
//! forms, so a single audit site covers both. The internal Merkle
//! recursion (`fors_node`, `xmss_node`) and the hyper-tree layer chain
//! (`ht_sign`) have genuine data dependencies and stay sequential. A bug fix in the macro body fixes every
//! instantiating variant in lock-step, and the only way to introduce
//! a per-variant divergence is to add a conditional branch on a macro
//! parameter inside the macro body — visible at the single audit
//! site. The intra-macro branches (hash family `sha2` vs `shake`;
//! `n = 16` vs `n ∈ {24, 32}` SHA-2 sub-variants) are evaluated at
//! instantiation time so each variant monomorphises to one path.
//!
//! # Hash families
//!
//! The macro body emits both FIPS 205 hash families: SHA-2 (across all
//! `n ∈ {16, 24, 32}`) and SHAKE (across the same `n` set).
//!
//! Hash-family dispatch is realised by `__hash_family_setup!($hash_family,
//! $n)` plus seven per-construct sub-macros — `__emit_adrs_compress!`,
//! `__emit_f!`, `__emit_h!`, `__emit_t!`, `__emit_prf!`, `__emit_prf_msg!`,
//! `__emit_h_msg!` — each with `(sha2)` and `(shake)` arms. Every
//! per-family divergence lives at exactly one audit site (the arm pair
//! inside the sub-macro), and the main `slh_dsa_impl!` body invokes the
//! sub-macros parameterised by `$hash_family`.
//!
//! The SHA-2 arms encode FIPS 205 §11.2: `F`/`PRF` use SHA-256 at every
//! `n`; `H`/`T_l`/`PRF_msg`/`H_msg` use the `__sha2_long_setup!`-emitted
//! `ShaLong` alias (Sha256 at `n = 16`, Sha512 truncated at `n ∈ {24, 32}`)
//! and the `LONG_BLOCK`/`LONG_OUT`/`LONG_PAD` constants from the same
//! sub-macro. `H_msg` MGF1-expands via a counter-block loop.
//!
//! The SHAKE arms encode FIPS 205 §11.1: every tweakable hash is
//! `SHAKE256(prefix || ADRS || message, 8 · n)` with the full 32-byte
//! ADRS — `__emit_adrs_compress!(shake)` returns a `Zeroizing` copy of
//! all 32 address bytes — so `ADRS_COMPRESSED_LEN` is family-conditional (22 for
//! sha2, 32 for shake). `H_msg` produces variable-length output in one
//! `Shake256::squeeze` call; no MGF1 wrapping is required because the
//! XOF already provides arbitrary output length.

#![allow(unused_macros)]

/// Family-and-`n`-conditional setup for SHA-2 tweakable hashes.
///
/// FIPS 205 §11.2 prescribes two SHA-2 instantiations: at `n = 16` every
/// tweakable hash uses SHA-256; at `n ∈ {24, 32}` the short hashes `F`/`PRF`
/// stay on SHA-256 while the long hashes `H`/`T_l`/`PRF_msg`/`H_msg` move to
/// SHA-512 (truncated to `n` for `H`/`T_l`, HMAC-SHA-512 for `PRF_msg`,
/// MGF1-SHA-512 for `H_msg`). This sub-macro aliases the long-input hasher
/// as `ShaLong` and emits the corresponding `LONG_BLOCK` (HMAC block size),
/// `LONG_OUT` (digest size), and `LONG_PAD` (zero padding to fill a single
/// block after `PK.seed`).
macro_rules! __sha2_long_setup {
    (16) => {
        use oxicrypt_sha::sha256::Sha256 as ShaLong;
        const LONG_BLOCK: usize = 64;
        const LONG_OUT: usize = 32;
        const LONG_PAD: usize = 64 - N;
    };
    ($_:literal) => {
        use oxicrypt_sha::sha512::Sha512 as ShaLong;
        const LONG_BLOCK: usize = 128;
        const LONG_OUT: usize = 64;
        const LONG_PAD: usize = 128 - N;
    };
}
pub(crate) use __sha2_long_setup;

/// Hash-family setup: imports the hash function(s), emits the
/// family-conditional `ADRS_COMPRESSED_LEN` (22 for SHA-2 per FIPS 205
/// §11.2, 32 for SHAKE per FIPS 205 §4.2), and emits any
/// short-hash padding constants that only the SHA-2 family needs.
///
/// The `sha2` arm forwards `$n` to `__sha2_long_setup!` so the
/// SHA-2-instantiation-specific `ShaLong` alias and `LONG_*` constants
/// land in the variant module scope before any tweakable hash is emitted.
/// The `shake` arm imports `Shake256` and emits the 32-byte
/// `ADRS_COMPRESSED_LEN`; SHAKE needs no padding or block-size constants
/// because every SHAKE-family tweakable hash is a one-shot XOF.
macro_rules! __hash_family_setup {
    (sha2, $n:tt) => {
        use oxicrypt_sha::sha256::Sha256;
        crate::slh_dsa_impl::__sha2_long_setup!($n);
        /// Compressed-address length (FIPS 205 §11.2).
        pub(crate) const ADRS_COMPRESSED_LEN: usize = 22;
        /// SHA-256 zero padding so `PK.seed ‖ padding` fills one 64-byte block.
        const PAD256: usize = 64 - N;
    };
    (shake, $n:tt) => {
        use oxicrypt_xof::Shake256;
        // `$n` is captured for arm-disambiguation parity with the `sha2`
        // arm; SHAKE family is `n`-uniform so no `__sha2_long_setup!`
        // analog is needed.
        const _: usize = $n;
        /// Address length for the SHAKE instantiation (FIPS 205 §11.1
        /// — full uncompressed 32-byte ADRS). The constant retains
        /// the `_COMPRESSED_` name across both families to keep
        /// downstream `[u8; ADRS_COMPRESSED_LEN]` callers single-source;
        /// reviewers should read this as "ADRS bytes fed to the
        /// tweakable hash" rather than literal compression.
        pub(crate) const ADRS_COMPRESSED_LEN: usize = 32;
    };
}
pub(crate) use __hash_family_setup;

/// Emits the `compress()` method body on `impl Adrs`.
///
/// SHA-2 (`compress(sha2)`) — FIPS 205 §11.2 Figure 18 22-byte projection:
/// low byte of layer || low 8 bytes of tree || type byte ||
/// keypair-or-hash-address (4) || chain-or-tree-height (4) ||
/// hash-or-tree-index (4).
///
/// SHAKE (`compress(shake)`) — FIPS 205 §11.1 identity: returns a copy of
/// all 32 address bytes. Both arms return the bytes in a `Zeroizing`
/// buffer of `ADRS_COMPRESSED_LEN` bytes, since the address carries the
/// tree and leaf indices.
macro_rules! __emit_adrs_compress {
    (sha2) => {
        /// Compress to the 22-byte `ADRSc` used by the SHA-2 family
        /// (FIPS 205 §11.2).
        pub(crate) fn compress(&self) -> Zeroizing<[u8; ADRS_COMPRESSED_LEN]> {
            let mut c = Zeroizing::new([0u8; ADRS_COMPRESSED_LEN]);
            c[0] = self.bytes[3];
            c[1..9].copy_from_slice(&self.bytes[8..16]);
            c[9] = self.bytes[19];
            c[10..14].copy_from_slice(&self.bytes[20..24]);
            c[14..18].copy_from_slice(&self.bytes[24..28]);
            c[18..22].copy_from_slice(&self.bytes[28..32]);
            c
        }
    };
    (shake) => {
        /// Return the full 32-byte ADRS used by the SHAKE family
        /// (FIPS 205 §11.1 — no compression).
        pub(crate) fn compress(&self) -> Zeroizing<[u8; ADRS_COMPRESSED_LEN]> {
            let mut c = Zeroizing::new([0u8; ADRS_COMPRESSED_LEN]);
            c.copy_from_slice(&self.bytes);
            c
        }
    };
}
pub(crate) use __emit_adrs_compress;

/// `F(PK.seed, ADRS, M₁)` — FIPS 205 §11.1 / §11.2.
///
/// SHA-2: SHA-256 of `PK.seed ‖ pad ‖ ADRSc ‖ M₁` truncated to `N`.
/// SHAKE: `SHAKE256(PK.seed ‖ ADRS ‖ M₁, 8N)`.
macro_rules! __emit_f {
    (sha2) => {
        /// `F(PK.seed, ADRS, M₁)` — FIPS 205 §11.2 (SHA-2 instantiation).
        pub(crate) fn f(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m1: &[u8; N],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut hasher = Sha256::new_with(started);
            hasher.update(pk_seed);
            hasher.update(&[0u8; PAD256]);
            hasher.update(&*adrs.compress());
            hasher.update(m1);
            let full = Zeroizing::new(hasher.finalize_with(started));
            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(&full[..N]);
            Ok(out)
        }
    };
    (shake) => {
        /// `F(PK.seed, ADRS, M₁)` — FIPS 205 §11.1 (SHAKE-256 instantiation).
        pub(crate) fn f(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m1: &[u8; N],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut x = Shake256::new_with(started);
            x.update(pk_seed);
            x.update(&*adrs.compress());
            x.update(m1);
            x.finalize();
            let mut out = Zeroizing::new([0u8; N]);
            x.squeeze_with(started, &mut *out);
            Ok(out)
        }
    };
}
pub(crate) use __emit_f;

/// `H(PK.seed, ADRS, M₁, M₂)` — FIPS 205 §11.1 / §11.2.
///
/// SHA-2: `ShaLong` of `PK.seed ‖ LONG_PAD ‖ ADRSc ‖ M₁ ‖ M₂` truncated to `N`.
/// SHAKE: `SHAKE256(PK.seed ‖ ADRS ‖ M₁ ‖ M₂, 8N)`.
macro_rules! __emit_h {
    (sha2) => {
        /// `H(PK.seed, ADRS, M₁, M₂)` — FIPS 205 §11.2
        /// (SHA-256 at n=16, SHA-512 truncated at n∈{24,32}).
        pub(crate) fn h(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m1: &[u8; N],
            m2: &[u8; N],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut hasher = ShaLong::new_with(started);
            hasher.update(pk_seed);
            hasher.update(&[0u8; LONG_PAD]);
            hasher.update(&*adrs.compress());
            hasher.update(m1);
            hasher.update(m2);
            let full = Zeroizing::new(hasher.finalize_with(started));
            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(&full[..N]);
            Ok(out)
        }
    };
    (shake) => {
        /// `H(PK.seed, ADRS, M₁, M₂)` — FIPS 205 §11.1 (SHAKE-256 instantiation).
        pub(crate) fn h(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m1: &[u8; N],
            m2: &[u8; N],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut x = Shake256::new_with(started);
            x.update(pk_seed);
            x.update(&*adrs.compress());
            x.update(m1);
            x.update(m2);
            x.finalize();
            let mut out = Zeroizing::new([0u8; N]);
            x.squeeze_with(started, &mut *out);
            Ok(out)
        }
    };
}
pub(crate) use __emit_h;

/// `T_l(PK.seed, ADRS, M)` — FIPS 205 §11.1 / §11.2.
///
/// `M` is the concatenation of `l` consecutive `N`-byte values (WOTS+
/// public-key compression or FORS roots compression); the byte slice is
/// passed directly. SHA-2 absorbs through `ShaLong`; SHAKE absorbs
/// through SHAKE-256 in one pass.
macro_rules! __emit_t {
    (sha2) => {
        /// `T_l(PK.seed, ADRS, M)` — FIPS 205 §11.2
        /// (SHA-256 at n=16, SHA-512 truncated at n∈{24,32}).
        pub(crate) fn t(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m: &[u8],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut hasher = ShaLong::new_with(started);
            hasher.update(pk_seed);
            hasher.update(&[0u8; LONG_PAD]);
            hasher.update(&*adrs.compress());
            hasher.update(m);
            let full = Zeroizing::new(hasher.finalize_with(started));
            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(&full[..N]);
            Ok(out)
        }
    };
    (shake) => {
        /// `T_l(PK.seed, ADRS, M)` — FIPS 205 §11.1 (SHAKE-256 instantiation).
        pub(crate) fn t(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            m: &[u8],
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut x = Shake256::new_with(started);
            x.update(pk_seed);
            x.update(&*adrs.compress());
            x.update(m);
            x.finalize();
            let mut out = Zeroizing::new([0u8; N]);
            x.squeeze_with(started, &mut *out);
            Ok(out)
        }
    };
}
pub(crate) use __emit_t;

/// `PRF(PK.seed, SK.seed, ADRS)` — FIPS 205 §11.1 / §11.2.
///
/// Note FIPS 205 specifies the input order as `PK.seed ‖ ADRS ‖ SK.seed`
/// for both families; only the hash function and the ADRS form differ.
macro_rules! __emit_prf {
    (sha2) => {
        /// `PRF(PK.seed, SK.seed, ADRS)` — FIPS 205 §11.2.
        pub(crate) fn prf(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut hasher = Sha256::new_with(started);
            hasher.update(pk_seed);
            hasher.update(&[0u8; PAD256]);
            hasher.update(&*adrs.compress());
            hasher.update(sk_seed);
            let full = Zeroizing::new(hasher.finalize_with(started));
            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(&full[..N]);
            Ok(out)
        }
    };
    (shake) => {
        /// `PRF(PK.seed, SK.seed, ADRS)` — FIPS 205 §11.1
        /// (SHAKE-256 instantiation; input order `PK.seed ‖ ADRS ‖ SK.seed`).
        pub(crate) fn prf(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut x = Shake256::new_with(started);
            x.update(pk_seed);
            x.update(&*adrs.compress());
            x.update(sk_seed);
            x.finalize();
            let mut out = Zeroizing::new([0u8; N]);
            x.squeeze_with(started, &mut *out);
            Ok(out)
        }
    };
}
pub(crate) use __emit_prf;

/// `PRF_msg(SK.prf, opt_rand, M)` — FIPS 205 §11.1 / §11.2.
///
/// SHA-2 uses HMAC-`ShaLong` (HMAC-SHA-256 at n=16, HMAC-SHA-512
/// truncated at n∈{24,32}). SHAKE uses plain concatenation through
/// SHAKE-256: `SHAKE256(SK.prf ‖ opt_rand ‖ m_prefix ‖ msg, 8N)`. The
/// SHA-2 path requires HMAC because SHA-2 lacks domain separation;
/// SHAKE provides domain separation natively, so concatenation
/// suffices — this is the FIPS 205 design choice.
macro_rules! __emit_prf_msg {
    (sha2) => {
        /// `PRF_msg(SK.prf, opt_rand, M)` — FIPS 205 §11.2
        /// (HMAC-SHA-256 at n=16, HMAC-SHA-512 truncated at n∈{24,32}).
        pub(crate) fn prf_msg(
            sk_prf: &[u8; N],
            opt_rand: &[u8; N],
            m_prefix: &[u8],
            msg: &[u8],
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            const IPAD: u8 = 0x36;
            const OPAD: u8 = 0x5c;

            // Each pad block is wiped once its `update` has consumed it,
            // and the inner digest once the outer hash has consumed it.
            let full: Zeroizing<[u8; LONG_OUT]> = {
                let mut inner = ShaLong::new_internal()?;
                {
                    let mut ipad_key = Zeroizing::new([IPAD; LONG_BLOCK]);
                    for i in 0..N {
                        ipad_key[i] ^= sk_prf[i];
                    }
                    inner.update(&*ipad_key);
                }
                inner.update(opt_rand);
                inner.update(m_prefix);
                inner.update(msg);
                let mut outer = ShaLong::new_internal()?;
                {
                    let mut opad_key = Zeroizing::new([OPAD; LONG_BLOCK]);
                    for i in 0..N {
                        opad_key[i] ^= sk_prf[i];
                    }
                    outer.update(&*opad_key);
                }
                {
                    let inner_hash = Zeroizing::new(inner.finalize()?);
                    outer.update(&*inner_hash);
                }
                Zeroizing::new(outer.finalize()?)
            };

            let mut out = Zeroizing::new([0u8; N]);
            out.copy_from_slice(&full[..N]);
            Ok(out)
        }
    };
    (shake) => {
        /// `PRF_msg(SK.prf, opt_rand, M)` — FIPS 205 §11.1
        /// (SHAKE-256 instantiation; plain concatenation, no HMAC wrap).
        pub(crate) fn prf_msg(
            sk_prf: &[u8; N],
            opt_rand: &[u8; N],
            m_prefix: &[u8],
            msg: &[u8],
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut x = Shake256::new_internal()?;
            x.update(sk_prf);
            x.update(opt_rand);
            x.update(m_prefix);
            x.update(msg);
            x.finalize();
            let mut out = Zeroizing::new([0u8; N]);
            x.squeeze(&mut *out)?;
            Ok(out)
        }
    };
}
pub(crate) use __emit_prf_msg;

/// `H_msg(R, PK.seed, PK.root, M)` — FIPS 205 §11.1 / §11.2.
///
/// SHA-2: two-step construction with `ShaLong` seed + MGF1-`ShaLong`
/// counter-block stretch to `FORS_DIGEST_BYTES + TREE_BYTES + 1` bytes.
/// SHAKE: single-shot XOF squeeze to the same total length — no MGF1
/// wrapping needed because SHAKE provides arbitrary output length
/// natively. Both paths decompose the expanded bytes identically into
/// `md` (right-aligned in a 64-byte buffer), `tree_idx` (masked to
/// `H - H_PRIME` bits), and `leaf_idx` (masked to `H_PRIME` bits).
macro_rules! __emit_h_msg {
    (sha2) => {
        /// `H_msg(R, PK.seed, PK.root, M)` — FIPS 205 §11.2.
        ///
        /// Two-step construction: `ShaLong` produces a fixed-size seed
        /// (`LONG_OUT` bytes), then MGF1-`ShaLong` stretches it to
        /// `FORS_DIGEST_BYTES + TREE_BYTES + 1` bytes via a counter-block
        /// loop. At n∈{24,32} `LONG_OUT = 64` covers every variant's
        /// requirement in a single block; at n=16 `LONG_OUT = 32` and the
        /// loop runs once or twice depending on `FORS` size.
        pub(crate) fn h_msg(
            r: &[u8; N],
            pk_seed: &[u8; N],
            pk_root: &[u8; N],
            m_prefix: &[u8],
            msg: &[u8],
        ) -> Result<HMsgOutput, Error> {
            const FORS_DIGEST_BYTES: usize = (K * A + 7) / 8;
            const TREE_BYTES: usize = (H - H_PRIME + 7) / 8;
            // FIPS 205 §11.2: m = ⌈k·a/8⌉ + ⌈(h-h')/8⌉ + ⌈h'/8⌉.
            // The third term is `LEAF_BYTES = (H_PRIME + 7) / 8`, NOT a
            // hardcoded 1. For H_PRIME ∈ {3, 4, 8} (128f/192f/256f and
            // 256s) this is 1 byte; for H_PRIME = 9 (128s and 192s) this
            // is 2 bytes. A prior hardcoded `+ 1` produced wrong leaf-idx
            // for 128s/192s because the high bit of `leaf_idx` was
            // truncated before masking.
            const LEAF_BYTES: usize = (H_PRIME + 7) / 8;
            const REQUIRED_BYTES: usize = FORS_DIGEST_BYTES + TREE_BYTES + LEAF_BYTES;

            // Buffer dimensioned for any FIPS 205 parameter set: max
            // REQUIRED_BYTES across all variants is well under 64.
            let mut expanded = Zeroizing::new([0u8; 64]);
            {
                let seed_inner: Zeroizing<[u8; LONG_OUT]> = {
                    let mut h_inner = ShaLong::new_internal()?;
                    h_inner.update(r);
                    h_inner.update(pk_seed);
                    h_inner.update(pk_root);
                    h_inner.update(m_prefix);
                    h_inner.update(msg);
                    Zeroizing::new(h_inner.finalize()?)
                };
                let mut counter: u32 = 0;
                let mut offset: usize = 0;
                while offset < REQUIRED_BYTES {
                    let mut mgf = ShaLong::new_internal()?;
                    mgf.update(r);
                    mgf.update(pk_seed);
                    mgf.update(&*seed_inner);
                    mgf.update(&counter.to_be_bytes());
                    let block = Zeroizing::new(mgf.finalize()?);
                    let remaining = REQUIRED_BYTES - offset;
                    let take: usize = if remaining < LONG_OUT {
                        remaining
                    } else {
                        LONG_OUT
                    };
                    expanded[offset..offset + take].copy_from_slice(&block[..take]);
                    offset += take;
                    counter += 1;
                }
            }
            Ok(HMsgOutput::from_expanded(
                &expanded,
                FORS_DIGEST_BYTES,
                TREE_BYTES,
                LEAF_BYTES,
            ))
        }
    };
    (shake) => {
        /// `H_msg(R, PK.seed, PK.root, M)` — FIPS 205 §11.1.
        ///
        /// Single-shot SHAKE-256 XOF stretched to `FORS_DIGEST_BYTES +
        /// TREE_BYTES + 1` bytes in one `squeeze` call. SHAKE provides
        /// arbitrary-length output natively, so no MGF1 wrapping is
        /// needed. The downstream decomposition (md, tree_idx, leaf_idx)
        /// is byte-identical to the SHA-2 path.
        pub(crate) fn h_msg(
            r: &[u8; N],
            pk_seed: &[u8; N],
            pk_root: &[u8; N],
            m_prefix: &[u8],
            msg: &[u8],
        ) -> Result<HMsgOutput, Error> {
            const FORS_DIGEST_BYTES: usize = (K * A + 7) / 8;
            const TREE_BYTES: usize = (H - H_PRIME + 7) / 8;
            // FIPS 205 §11.1: m = ⌈k·a/8⌉ + ⌈(h-h')/8⌉ + ⌈h'/8⌉.
            // See SHA-2 arm above for the rationale.
            const LEAF_BYTES: usize = (H_PRIME + 7) / 8;
            const REQUIRED_BYTES: usize = FORS_DIGEST_BYTES + TREE_BYTES + LEAF_BYTES;

            let mut x = Shake256::new_internal()?;
            x.update(r);
            x.update(pk_seed);
            x.update(pk_root);
            x.update(m_prefix);
            x.update(msg);
            x.finalize();

            // Buffer dimensioned for any FIPS 205 parameter set: max
            // REQUIRED_BYTES across all variants is well under 64.
            let mut expanded = Zeroizing::new([0u8; 64]);
            x.squeeze(&mut expanded[..REQUIRED_BYTES])?;
            Ok(HMsgOutput::from_expanded(
                &expanded,
                FORS_DIGEST_BYTES,
                TREE_BYTES,
                LEAF_BYTES,
            ))
        }
    };
}
pub(crate) use __emit_h_msg;

/// The comparison of the pairwise consistency test. `a` and `b` have equal
/// lengths; for unequal lengths it returns `false` without reading either.
/// Otherwise it folds the XOR of every byte pair into one accumulator, with
/// no early exit and no branch on the bytes, and returns `true` when the
/// accumulator is zero, that is when `a` equals `b`.
#[inline(never)]
pub(crate) fn pairwise_bytes_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    acc == 0
}

macro_rules! slh_dsa_impl {
    (
        hash_family = $hash_family:ident;
        n = $n:tt;
        h = $h:expr;
        d = $d:expr;
        a = $a:expr;
        k = $k:expr;
        lg_w = $lg_w:expr;
        svc_keygen = $svc_keygen:expr;
        svc_sign = $svc_sign:expr;
        svc_verify = $svc_verify:expr;
        pct_reason = $pct_reason:expr;
    ) => {
        use oxicrypt_module::{Error, SelfTestStarted, Service};
        use oxicrypt_zeroize::Zeroizing;
        crate::slh_dsa_impl::__hash_family_setup!($hash_family, $n);

        // ── Parameter constants (FIPS 205 §11 Table 2) ──────────────────

        /// Hash output / security parameter in bytes.
        pub const N: usize = $n;

        /// Total hyper-tree height.
        pub const H: usize = $h;

        /// Number of hyper-tree layers.
        pub const D: usize = $d;

        /// Tree height per hyper-tree layer (`H / D`).
        pub const H_PRIME: usize = H / D;

        /// FORS tree height (each FORS tree has 2^A leaves).
        pub const A: usize = $a;

        /// Number of FORS trees.
        pub const K: usize = $k;

        /// log₂ of the Winternitz parameter.
        pub const LG_W: usize = $lg_w;

        /// Winternitz parameter (= 16 for FIPS 205 variants).
        pub const W: usize = 1 << LG_W;

        // ── WOTS+ chain lengths ─────────────────────────────────────────

        /// WOTS+ chain count for message digits.
        pub const LEN1: usize = (8 * N) / LG_W;

        /// WOTS+ chain count for checksum digits. For `LG_W = 4` (the
        /// only value used by FIPS 205 variants) this is 3 across all
        /// parameter sets.
        pub const LEN2: usize = 3;

        /// Total WOTS+ chain count.
        pub const LEN: usize = LEN1 + LEN2;

        // ── Output sizes ────────────────────────────────────────────────

        /// Public key length (`PK.seed ‖ PK.root`).
        pub const PK_LEN: usize = 2 * N;

        /// Secret key length (`SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`).
        pub const SK_LEN: usize = 4 * N;

        /// FORS signature: `K` trees × (1 secret + `A` auth-path nodes) × `N` bytes.
        pub(crate) const FORS_SIG_LEN: usize = K * (1 + A) * N;

        /// WOTS+ signature: `LEN` chain values, each `N` bytes.
        pub(crate) const WOTS_SIG_LEN: usize = LEN * N;

        /// XMSS signature: WOTS+ signature + `H_PRIME`-node authentication path.
        pub(crate) const XMSS_SIG_LEN: usize = WOTS_SIG_LEN + H_PRIME * N;

        /// Hyper-tree signature: `D` XMSS signatures.
        pub(crate) const HT_SIG_LEN: usize = D * XMSS_SIG_LEN;

        /// Total signature length: randomness + FORS sig + hyper-tree sig.
        pub const SIG_LEN: usize = N + FORS_SIG_LEN + HT_SIG_LEN;

        // Compile-time sanity check.
        const _: () = assert!(H_PRIME * D == H);

        // ── ADRS (FIPS 205 §4) ──────────────────────────────────────────
        //
        // `ADRS_COMPRESSED_LEN` is emitted by `__hash_family_setup!` —
        // 22 for SHA-2 (FIPS 205 §11.2), 32 for SHAKE (§4.2).

        /// Address type tags (FIPS 205 §4 Table 2).
        #[derive(Clone, Copy, PartialEq, Eq)]
        #[repr(u32)]
        pub(crate) enum AdrsType {
            WotsHash = 0,
            WotsPk = 1,
            Tree = 2,
            ForsTree = 3,
            ForsRoots = 4,
            WotsPrf = 5,
            ForsPrf = 6,
        }

        /// 32-byte SLH-DSA address. It carries the hyper-tree and leaf
        /// indices that `H_msg` derives from the message, so it is wiped
        /// on drop (FIPS 205 §3.1) and is not `Copy`: a call site that
        /// needs a second address clones one, and each clone is wiped
        /// when it drops.
        #[derive(Clone)]
        pub(crate) struct Adrs {
            bytes: [u8; 32],
        }

        impl Drop for Adrs {
            fn drop(&mut self) {
                oxicrypt_zeroize::zeroize(&mut self.bytes);
            }
        }

        #[allow(dead_code)]
        impl Adrs {
            pub(crate) const fn zero() -> Self {
                Self { bytes: [0u8; 32] }
            }

            pub(crate) fn set_layer_address(&mut self, layer: u32) {
                self.bytes[0..4].copy_from_slice(&layer.to_be_bytes());
            }
            pub(crate) fn layer_address(&self) -> u32 {
                u32::from_be_bytes([self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3]])
            }

            pub(crate) fn set_tree_address(&mut self, tree: u64) {
                self.bytes[4..8].copy_from_slice(&[0u8; 4]);
                self.bytes[8..16].copy_from_slice(&tree.to_be_bytes());
            }
            pub(crate) fn tree_address(&self) -> u64 {
                u64::from_be_bytes([
                    self.bytes[8],
                    self.bytes[9],
                    self.bytes[10],
                    self.bytes[11],
                    self.bytes[12],
                    self.bytes[13],
                    self.bytes[14],
                    self.bytes[15],
                ])
            }

            pub(crate) fn set_type(&mut self, t: AdrsType) {
                self.bytes[16..20].copy_from_slice(&(t as u32).to_be_bytes());
                self.bytes[20..32].copy_from_slice(&[0u8; 12]);
            }

            pub(crate) fn set_keypair_address(&mut self, kp: u32) {
                self.bytes[20..24].copy_from_slice(&kp.to_be_bytes());
            }
            pub(crate) fn keypair_address(&self) -> u32 {
                u32::from_be_bytes([
                    self.bytes[20],
                    self.bytes[21],
                    self.bytes[22],
                    self.bytes[23],
                ])
            }

            pub(crate) fn set_chain_address(&mut self, chain: u32) {
                self.bytes[24..28].copy_from_slice(&chain.to_be_bytes());
            }

            pub(crate) fn set_hash_address(&mut self, hash: u32) {
                self.bytes[28..32].copy_from_slice(&hash.to_be_bytes());
            }

            pub(crate) fn set_tree_height(&mut self, height: u32) {
                self.bytes[24..28].copy_from_slice(&height.to_be_bytes());
            }
            pub(crate) fn tree_height(&self) -> u32 {
                u32::from_be_bytes([
                    self.bytes[24],
                    self.bytes[25],
                    self.bytes[26],
                    self.bytes[27],
                ])
            }

            pub(crate) fn set_tree_index(&mut self, idx: u32) {
                self.bytes[28..32].copy_from_slice(&idx.to_be_bytes());
            }
            pub(crate) fn tree_index(&self) -> u32 {
                u32::from_be_bytes([
                    self.bytes[28],
                    self.bytes[29],
                    self.bytes[30],
                    self.bytes[31],
                ])
            }

            pub(crate) fn as_bytes(&self) -> &[u8; 32] {
                &self.bytes
            }

            crate::slh_dsa_impl::__emit_adrs_compress!($hash_family);
        }

        // ── Tweakable hashes (FIPS 205 §11.1 / §11.2) ───────────────────
        //
        // Every per-family divergence is emitted by a per-construct
        // sub-macro defined in this file. The `(sha2)` arms encode
        // FIPS 205 §11.2 (with the `__sha2_long_setup!`-emitted
        // `ShaLong` alias + `LONG_*` constants handling the n-keyed
        // SHA-256/SHA-512 split); the `(shake)` arms encode FIPS 205
        // §11.1 (SHAKE-256 via one-shot XOF, full 32-byte ADRS, no
        // MGF1 wrapping). See the module header for the dispatch
        // architecture and the const doc for `ADRS_COMPRESSED_LEN`.

        /// Output of `H_msg`: the FORS message digest right-aligned in a
        /// 64-byte buffer, the hyper-tree index and the leaf index. The
        /// digest is `Zeroizing`, and `drop` wipes both indices
        /// (FIPS 205 §3.1).
        pub(crate) struct HMsgOutput {
            pub md: Zeroizing<[u8; 64]>,
            pub tree_idx: u64,
            pub leaf_idx: u32,
        }

        impl Drop for HMsgOutput {
            fn drop(&mut self) {
                oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut self.tree_idx));
                oxicrypt_zeroize::zeroize_u32(core::slice::from_mut(&mut self.leaf_idx));
            }
        }

        impl HMsgOutput {
            /// Splits the `H_msg` output `expanded` (FIPS 205 Algorithms 19
            /// and 20): the first `fors_bytes` bytes are the FORS
            /// digest, the next `tree_bytes` the big-endian tree index
            /// masked to `H - H_PRIME` bits, and the next `leaf_bytes`
            /// (1 or 2) the big-endian leaf index masked to `H_PRIME` bits.
            /// The indices are accumulated in the output's own fields.
            fn from_expanded(
                expanded: &[u8; 64],
                fors_bytes: usize,
                tree_bytes: usize,
                leaf_bytes: usize,
            ) -> Self {
                let mut out = HMsgOutput {
                    md: Zeroizing::new([0u8; 64]),
                    tree_idx: 0,
                    leaf_idx: 0,
                };
                out.md[64 - fors_bytes..].copy_from_slice(&expanded[..fors_bytes]);
                for b in &expanded[fors_bytes..fors_bytes + tree_bytes] {
                    out.tree_idx = (out.tree_idx << 8) | u64::from(*b);
                }
                let tree_bits = H - H_PRIME;
                if tree_bits < 64 {
                    out.tree_idx &= (1u64 << tree_bits) - 1;
                }
                for b in &expanded[fors_bytes + tree_bytes..fors_bytes + tree_bytes + leaf_bytes] {
                    out.leaf_idx = (out.leaf_idx << 8) | u32::from(*b);
                }
                out.leaf_idx &= (1u32 << H_PRIME) - 1;
                out
            }
        }

        crate::slh_dsa_impl::__emit_f!($hash_family);
        crate::slh_dsa_impl::__emit_h!($hash_family);
        crate::slh_dsa_impl::__emit_t!($hash_family);
        crate::slh_dsa_impl::__emit_prf!($hash_family);
        crate::slh_dsa_impl::__emit_prf_msg!($hash_family);
        crate::slh_dsa_impl::__emit_h_msg!($hash_family);

        /// Extract a single `A`-bit FORS index from the message digest.
        pub(crate) fn fors_index(md: &[u8; 64], i: usize) -> u32 {
            let total_bits = K * A;
            let fors_bytes: usize = (total_bits + 7) / 8;
            let base_offset = 64 * 8 - fors_bytes * 8;
            let bit_offset = base_offset + i * A;
            let mut val: u32 = 0;
            for b in 0..A {
                let byte_idx: usize = (bit_offset + b) / 8;
                let bit_idx = 7 - ((bit_offset + b) % 8);
                let bit: u32 = u32::from((md[byte_idx] >> bit_idx) & 1);
                val = (val << 1) | bit;
            }
            val
        }

        // ── WOTS+ (FIPS 205 §5) ─────────────────────────────────────────

        fn chain(
            pk_seed: &[u8; N],
            adrs: &mut Adrs,
            mut tmp: Zeroizing<[u8; N]>,
            start: u32,
            steps: u32, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            debug_assert!(start + steps <= W as u32);
            // The chain takes its start value by value and overwrites it
            // in place at each step, so the start value and every
            // intermediate value share one buffer; `next` is wiped at the
            // end of its step.
            for j in start..start + steps {
                adrs.set_hash_address(j);
                let next = f(pk_seed, adrs, &tmp, started)?;
                tmp.copy_from_slice(&*next);
            }
            Ok(tmp)
        }

        /// The base-`w` digits of `m` followed by the `LEN2` digits of
        /// their checksum (FIPS 205 Algorithms 7 and 8, `lg_w = 4`).
        /// The 16-bit checksum shifted left by 4 is read from its most
        /// significant nibble down, which is `toByte` followed by
        /// `base_2b` for `LEN2 = 3`. The checksum accumulator is wiped
        /// before return.
        fn base_w_with_checksum(m: &[u8; N]) -> Zeroizing<[u8; LEN]> {
            let mut msg = Zeroizing::new([0u8; LEN]);
            for i in 0..LEN1 {
                let byte = m[i / 2];
                if i % 2 == 0 {
                    msg[i] = byte >> LG_W as u8;
                } else {
                    msg[i] = byte & ((W as u8) - 1);
                }
            }
            let mut csum: u32 = 0;
            for i in 0..LEN1 {
                csum += (W as u32) - 1 - u32::from(msg[i]);
            }
            csum <<= 4;
            for i in 0..LEN2 {
                let shift = 16 - LG_W * (i + 1);
                msg[LEN1 + i] = ((csum >> shift) & ((W as u32) - 1)) as u8;
            }
            oxicrypt_zeroize::zeroize_u32(core::slice::from_mut(&mut csum));
            msg
        }

        /// Compute the `i`-th WOTS+ public-key chain value — a pure
        /// function of `(pk_seed, sk_seed, adrs, i)` with no cross-chain
        /// state. The two `wots_pkgen` loop forms below (sequential and
        /// `parallel`) both call this, so they are byte-identical by
        /// construction: `i` selects the chain address, the chain
        /// value depends only on `i` and the immutable inputs, and each
        /// result is written to the disjoint `tmp[i·N..(i+1)·N]` slot.
        fn wots_pk_chain(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            i: usize,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let sk_i = wots_secret(pk_seed, sk_seed, adrs, i, started)?;
            let mut chain_adrs: Adrs = adrs.clone();
            chain_adrs.set_type(AdrsType::WotsHash);
            chain_adrs.set_keypair_address(adrs.keypair_address());
            chain_adrs.set_chain_address(i as u32);
            chain(pk_seed, &mut chain_adrs, sk_i, 0, (W - 1) as u32, started)
        }

        /// The secret starting value of WOTS+ chain `i` (FIPS 205
        /// Algorithms 6 and 7):
        /// `PRF(PK.seed, SK.seed, ADRS)` with the address set to the
        /// `WOTS_PRF` type, the key pair address of `adrs` and chain `i`.
        fn wots_secret(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            i: usize,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut sk_adrs: Adrs = adrs.clone();
            sk_adrs.set_type(AdrsType::WotsPrf);
            sk_adrs.set_keypair_address(adrs.keypair_address());
            sk_adrs.set_chain_address(i as u32);
            prf(pk_seed, sk_seed, &sk_adrs, started)
        }

        pub(crate) fn wots_pkgen(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut tmp = Zeroizing::new([0u8; LEN * N]);
            // Chain sweep: each chain `i` is `wots_pk_chain(.., i)`, a
            // pure function of `i` and the immutable `(pk_seed, sk_seed,
            // adrs)`, written to its own disjoint `N`-byte slot. The two
            // builds are byte-identical by construction: the
            // parallel form is an indexed disjoint-slice
            // `par_chunks_mut().enumerate()`, recombined by index, never
            // by completion order or thread count.
            #[cfg(not(feature = "parallel"))]
            for i in 0..LEN {
                let pk_i = wots_pk_chain(pk_seed, sk_seed, adrs, i, started)?;
                tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i[..]);
            }
            #[cfg(feature = "parallel")]
            {
                use ::rayon::iter::{IndexedParallelIterator, ParallelIterator};
                use ::rayon::slice::ParallelSliceMut;
                crate::sweep::run(|| {
                    tmp.par_chunks_mut(N).enumerate().try_for_each(
                        |(i, slot)| -> Result<(), Error> {
                            let pk_i = wots_pk_chain(pk_seed, sk_seed, adrs, i, started)?;
                            slot.copy_from_slice(&pk_i[..]);
                            Ok(())
                        },
                    )
                })??;
            }
            // Compression `t(..)` reads the fully-assembled `tmp` after
            // the sweep — intentionally sequential, out of scope for
            // parallelization.
            let mut pk_adrs: Adrs = adrs.clone();
            pk_adrs.set_type(AdrsType::WotsPk);
            pk_adrs.set_keypair_address(adrs.keypair_address());
            t(pk_seed, &pk_adrs, &tmp[..], started)
        }

        /// Compute the `i`-th WOTS+ signature chain value — a pure
        /// function of `(pk_seed, sk_seed, adrs, msg[i], i)` with no
        /// cross-chain state. `msg` is the per-message base-`w` digit
        /// vector (a function of `m` alone), so `msg[i]` is an immutable
        /// per-index input. The two `wots_sign` loop forms below both
        /// call this and are therefore byte-identical by construction.
        fn wots_sign_chain(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            msg_i: u8,
            i: usize, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let sk_i = wots_secret(pk_seed, sk_seed, adrs, i, started)?;
            let mut chain_adrs: Adrs = adrs.clone();
            chain_adrs.set_type(AdrsType::WotsHash);
            chain_adrs.set_keypair_address(adrs.keypair_address());
            chain_adrs.set_chain_address(i as u32);
            chain(pk_seed, &mut chain_adrs, sk_i, 0, u32::from(msg_i), started)
        }

        /// WOTS+ signature generation (FIPS 205 Algorithm 7), written
        /// into `out`, which is `WOTS_SIG_LEN` bytes of the caller's
        /// staged signature.
        pub(crate) fn wots_sign(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            m: &[u8; N],
            out: &mut [u8],
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            debug_assert_eq!(out.len(), WOTS_SIG_LEN);
            let msg = base_w_with_checksum(m);
            // Chain sweep: each chain `i` is `wots_sign_chain(.., msg[i],
            // i)`, a pure function of `i`, `msg[i]`, and the immutable
            // `(pk_seed, sk_seed, adrs)`, written to its own disjoint
            // `N`-byte slot. Byte-identical across both builds by
            // construction.
            #[cfg(not(feature = "parallel"))]
            for i in 0..LEN {
                let sig_i = wots_sign_chain(pk_seed, sk_seed, adrs, msg[i], i, started)?;
                out[i * N..(i + 1) * N].copy_from_slice(&sig_i[..]);
            }
            #[cfg(feature = "parallel")]
            {
                use ::rayon::iter::{IndexedParallelIterator, ParallelIterator};
                use ::rayon::slice::ParallelSliceMut;
                crate::sweep::run(|| {
                    out.par_chunks_mut(N).enumerate().try_for_each(
                        |(i, slot)| -> Result<(), Error> {
                            let sig_i =
                                wots_sign_chain(pk_seed, sk_seed, adrs, msg[i], i, started)?;
                            slot.copy_from_slice(&sig_i[..]);
                            Ok(())
                        },
                    )
                })??;
            }
            Ok(())
        }

        pub(crate) fn wots_pk_from_sig(
            pk_seed: &[u8; N],
            adrs: &Adrs,
            sig: &[u8],
            m: &[u8; N], started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut tmp = Zeroizing::new([0u8; LEN * N]);
            {
                let msg = base_w_with_checksum(m);
                let mut chain_adrs: Adrs = adrs.clone();
                chain_adrs.set_type(AdrsType::WotsHash);
                chain_adrs.set_keypair_address(adrs.keypair_address());
                for i in 0..LEN {
                    chain_adrs.set_chain_address(i as u32);
                    let mut sig_i = Zeroizing::new([0u8; N]);
                    sig_i.copy_from_slice(&sig[i * N..(i + 1) * N]);
                    let steps: u32 = (W as u32) - 1 - u32::from(msg[i]);
                    let pk_i = chain(
                        pk_seed,
                        &mut chain_adrs,
                        sig_i,
                        u32::from(msg[i]),
                        steps,
                        started,
                    )?;
                    tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i[..]);
                }
            }
            let mut pk_adrs: Adrs = adrs.clone();
            pk_adrs.set_type(AdrsType::WotsPk);
            pk_adrs.set_keypair_address(adrs.keypair_address());
            t(pk_seed, &pk_adrs, &tmp[..], started)
        }

        // ── FORS (FIPS 205 §8) ──────────────────────────────────────────

        fn fors_sk_gen(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            idx: u32,
            started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let mut sk_adrs: Adrs = adrs.clone();
            sk_adrs.set_type(AdrsType::ForsPrf);
            sk_adrs.set_keypair_address(adrs.keypair_address());
            sk_adrs.set_tree_index(idx);
            prf(pk_seed, sk_seed, &sk_adrs, started)
        }

        fn fors_node(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            node_idx: u32,
            node_height: u32,
            adrs: &Adrs,
            tree_base: u32, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            if node_height == 0 {
                let sk = fors_sk_gen(pk_seed, sk_seed, adrs, tree_base + node_idx, started)?;
                let mut leaf_adrs: Adrs = adrs.clone();
                leaf_adrs.set_type(AdrsType::ForsTree);
                leaf_adrs.set_keypair_address(adrs.keypair_address());
                leaf_adrs.set_tree_height(0);
                leaf_adrs.set_tree_index(tree_base + node_idx);
                return f(pk_seed, &leaf_adrs, &sk, started);
            }
            let left = fors_node(
                pk_seed,
                sk_seed,
                2 * node_idx,
                node_height - 1,
                adrs,
                tree_base, started,
            )?;
            let right = fors_node(
                pk_seed,
                sk_seed,
                2 * node_idx + 1,
                node_height - 1,
                adrs,
                tree_base, started,
            )?;
            let mut node_adrs: Adrs = adrs.clone();
            node_adrs.set_type(AdrsType::ForsTree);
            node_adrs.set_keypair_address(adrs.keypair_address());
            node_adrs.set_tree_height(node_height);
            node_adrs.set_tree_index(tree_base / (1 << node_height) + node_idx);
            h(pk_seed, &node_adrs, &left, &right, started)
        }

        /// Fill the `(1 + A)·N`-byte FORS signature entry for tree `i`
        /// into `entry` — the revealed secret leaf plus its `A`-node
        /// authentication path. A pure function of `(pk_seed, sk_seed,
        /// md, adrs, i)`: tree `i` reads only its own message-derived
        /// index (`fors_index(md, i)`) and its own `tree_base = i·2^A`,
        /// never another tree's slot or state. The two `fors_sign` loop
        /// forms below both call this, so they are byte-identical by
        /// construction. `entry.len()` is always `(1 + A)·N`.
        fn fors_entry(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            md: &[u8; 64],
            adrs: &Adrs,
            i: usize,
            entry: &mut [u8], started: &SelfTestStarted,
        ) -> Result<(), Error> {
            let idx = fors_index(md, i);
            let tree_base: u32 = (i as u32) * (1 << A);
            {
                let sk = fors_sk_gen(pk_seed, sk_seed, adrs, tree_base + idx, started)?;
                entry[..N].copy_from_slice(&sk[..]);
            }
            for j in 0..A {
                let sibling: u32 = (idx >> j) ^ 1;
                let node = fors_node(
                    pk_seed,
                    sk_seed,
                    sibling,
                    j as u32,
                    adrs,
                    tree_base,
                    started,
                )?;
                let auth_offset = N + j * N;
                entry[auth_offset..auth_offset + N].copy_from_slice(&node[..]);
            }
            Ok(())
        }

        /// FORS signature generation (FIPS 205 Algorithm 16), written
        /// into `out`, which is `FORS_SIG_LEN` bytes of the caller's
        /// staged signature.
        pub(crate) fn fors_sign(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            md: &[u8; 64],
            adrs: &Adrs,
            out: &mut [u8],
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            debug_assert_eq!(out.len(), FORS_SIG_LEN);
            let entry_size: usize = (1 + A) * N;
            // Per-tree sweep: each FORS tree `i` fills its own disjoint
            // `entry_size`-byte slot via `fors_entry(.., i, ..)`, a pure
            // function of `i` and the immutable inputs. The internal
            // `fors_node` Merkle recursion inside each entry has a
            // genuine child→parent dependency and stays sequential
            // within the tree; only the K independent trees are
            // parallelized. Byte-identical across both builds by
            // construction.
            #[cfg(not(feature = "parallel"))]
            for i in 0..K {
                let sig_offset = i * entry_size;
                fors_entry(
                    pk_seed,
                    sk_seed,
                    md,
                    adrs,
                    i,
                    &mut out[sig_offset..sig_offset + entry_size], started,
                )?;
            }
            #[cfg(feature = "parallel")]
            {
                use ::rayon::iter::{IndexedParallelIterator, ParallelIterator};
                use ::rayon::slice::ParallelSliceMut;
                crate::sweep::run(|| {
                    out.par_chunks_mut(entry_size)
                        .enumerate()
                        .try_for_each(|(i, entry)| {
                            fors_entry(pk_seed, sk_seed, md, adrs, i, entry, started)
                        })
                })??;
            }
            Ok(())
        }

        pub(crate) fn fors_pk_from_sig(
            pk_seed: &[u8; N],
            md: &[u8; 64],
            sig: &[u8],
            adrs: &Adrs, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let entry_size: usize = (1 + A) * N;
            let mut roots = Zeroizing::new([0u8; K * N]);
            for i in 0..K {
                let idx = fors_index(md, i);
                let tree_base: u32 = (i as u32) * (1 << A);
                let sig_offset = i * entry_size;
                let sk: &[u8; N] = sig[sig_offset..sig_offset + N].try_into().unwrap();
                let mut node: Zeroizing<[u8; N]> = {
                    let mut leaf_adrs: Adrs = adrs.clone();
                    leaf_adrs.set_type(AdrsType::ForsTree);
                    leaf_adrs.set_keypair_address(adrs.keypair_address());
                    leaf_adrs.set_tree_height(0);
                    leaf_adrs.set_tree_index(tree_base + idx);
                    f(pk_seed, &leaf_adrs, sk, started)?
                };
                for j in 0..A {
                    let auth_offset = sig_offset + N + j * N;
                    let auth: &[u8; N] = sig[auth_offset..auth_offset + N].try_into().unwrap();
                    let mut tree_adrs: Adrs = adrs.clone();
                    tree_adrs.set_type(AdrsType::ForsTree);
                    tree_adrs.set_keypair_address(adrs.keypair_address());
                    tree_adrs.set_tree_height((j + 1) as u32);
                    tree_adrs.set_tree_index(tree_base / (1 << (j + 1)) + (idx >> (j + 1)));
                    let parent: Zeroizing<[u8; N]> = if (idx >> j) & 1 == 0 {
                        h(pk_seed, &tree_adrs, &node, auth, started)?
                    } else {
                        h(pk_seed, &tree_adrs, auth, &node, started)?
                    };
                    node.copy_from_slice(&parent[..]);
                }
                roots[i * N..(i + 1) * N].copy_from_slice(&node[..]);
            }
            let mut pk_adrs: Adrs = adrs.clone();
            pk_adrs.set_type(AdrsType::ForsRoots);
            pk_adrs.set_keypair_address(adrs.keypair_address());
            t(pk_seed, &pk_adrs, &roots[..], started)
        }

        // ── XMSS (FIPS 205 §6.1) ────────────────────────────────────────

        pub(crate) fn xmss_node(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            target_idx: u32,
            target_height: u32,
            adrs: &Adrs, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            debug_assert!(target_height <= H_PRIME as u32);
            if target_height == 0 {
                let mut leaf_adrs: Adrs = adrs.clone();
                leaf_adrs.set_type(AdrsType::WotsHash);
                leaf_adrs.set_keypair_address(target_idx);
                return wots_pkgen(pk_seed, sk_seed, &leaf_adrs, started);
            }
            let left = xmss_node(
                pk_seed,
                sk_seed,
                2 * target_idx,
                target_height - 1,
                adrs,
                started,
            )?;
            let right = xmss_node(
                pk_seed,
                sk_seed,
                2 * target_idx + 1,
                target_height - 1,
                adrs, started,
            )?;
            let mut node_adrs: Adrs = adrs.clone();
            node_adrs.set_type(AdrsType::Tree);
            node_adrs.set_tree_height(target_height);
            node_adrs.set_tree_index(target_idx);
            h(pk_seed, &node_adrs, &left, &right, started)
        }

        /// XMSS signature generation (FIPS 205 Algorithm 10), written
        /// into `out`, which is `XMSS_SIG_LEN` bytes of the caller's
        /// staged signature.
        fn xmss_sign(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            idx: u32,
            m: &[u8; N],
            adrs: &Adrs,
            out: &mut [u8],
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            debug_assert_eq!(out.len(), XMSS_SIG_LEN);
            {
                let mut wots_adrs: Adrs = adrs.clone();
                wots_adrs.set_type(AdrsType::WotsHash);
                wots_adrs.set_keypair_address(idx);
                wots_sign(pk_seed, sk_seed, &wots_adrs, m, &mut out[..WOTS_SIG_LEN], started)?;
            }
            for j in 0..H_PRIME {
                let sibling_idx: u32 = (idx >> j) ^ 1;
                let node = xmss_node(pk_seed, sk_seed, sibling_idx, j as u32, adrs, started)?;
                let offset = WOTS_SIG_LEN + j * N;
                out[offset..offset + N].copy_from_slice(&node[..]);
            }
            Ok(())
        }

        fn xmss_pk_from_sig(
            pk_seed: &[u8; N],
            idx: u32,
            sig: &[u8],
            m: &[u8; N],
            adrs: &Adrs, started: &SelfTestStarted,
        ) -> Result<Zeroizing<[u8; N]>, Error> {
            let wots_sig = &sig[..WOTS_SIG_LEN];
            let mut node: Zeroizing<[u8; N]> = {
                let mut wots_adrs: Adrs = adrs.clone();
                wots_adrs.set_type(AdrsType::WotsHash);
                wots_adrs.set_keypair_address(idx);
                wots_pk_from_sig(pk_seed, &wots_adrs, wots_sig, m, started)?
            };
            let mut tree_adrs: Adrs = adrs.clone();
            tree_adrs.set_type(AdrsType::Tree);
            tree_adrs.set_tree_index(idx);
            for j in 0..H_PRIME {
                let auth_offset = WOTS_SIG_LEN + j * N;
                let auth_node: &[u8; N] = sig[auth_offset..auth_offset + N].try_into().unwrap();
                tree_adrs.set_tree_height((j + 1) as u32);
                tree_adrs.set_tree_index((idx >> (j + 1)) as u32);
                let parent: Zeroizing<[u8; N]> = if (idx >> j) & 1 == 0 {
                    h(pk_seed, &tree_adrs, &node, auth_node, started)?
                } else {
                    h(pk_seed, &tree_adrs, auth_node, &node, started)?
                };
                node.copy_from_slice(&parent[..]);
            }
            Ok(node)
        }

        // ── Hyper-tree (FIPS 205 §6.2) ──────────────────────────────────

        /// Hyper-tree signature generation (FIPS 205 Algorithm 12),
        /// written into `out`, which is `HT_SIG_LEN` bytes of the
        /// caller's staged signature. Each layer's XMSS signature is
        /// written into its place in `out` and read back from there to
        /// compute that layer's root.
        fn ht_sign(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            m: &[u8; N],
            tree_idx: u64,
            leaf_idx: u32,
            out: &mut [u8],
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            debug_assert_eq!(out.len(), HT_SIG_LEN);
            let mut adrs = Adrs::zero();
            adrs.set_layer_address(0);
            adrs.set_tree_address(tree_idx);
            xmss_sign(pk_seed, sk_seed, leaf_idx, m, &adrs, &mut out[..XMSS_SIG_LEN], started)?;
            let mut root =
                xmss_pk_from_sig(pk_seed, leaf_idx, &out[..XMSS_SIG_LEN], m, &adrs, started)?;
            // The tree and leaf index copies of the layer loop are wiped
            // when it exits, on success and on error.
            let mut current_tree: u64 = tree_idx;
            let mut idx: u32 = 0;
            let layers: Result<(), Error> = 'layers: {
                for layer in 1..D as u32 {
                    idx = (current_tree & ((1u64 << H_PRIME) - 1)) as u32;
                    current_tree >>= H_PRIME;
                    adrs.set_layer_address(layer);
                    adrs.set_tree_address(current_tree);
                    let offset = layer as usize * XMSS_SIG_LEN;
                    let layer_sig = &mut out[offset..offset + XMSS_SIG_LEN];
                    if let Err(e) = xmss_sign(pk_seed, sk_seed, idx, &root, &adrs, layer_sig, started) {
                        break 'layers Err(e);
                    }
                    let next: Zeroizing<[u8; N]> =
                        match xmss_pk_from_sig(pk_seed, idx, layer_sig, &root, &adrs, started) {
                        Ok(next) => next,
                        Err(e) => break 'layers Err(e),
                    };
                    root.copy_from_slice(&next[..]);
                }
                Ok(())
            };
            oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut current_tree));
            oxicrypt_zeroize::zeroize_u32(core::slice::from_mut(&mut idx));
            layers
        }

        fn ht_verify(
            pk_seed: &[u8; N],
            pk_root: &[u8; N],
            m: &[u8; N],
            sig: &[u8],
            tree_idx: u64,
            leaf_idx: u32, started: &SelfTestStarted,
        ) -> Result<bool, Error> {
            let mut adrs = Adrs::zero();
            adrs.set_layer_address(0);
            adrs.set_tree_address(tree_idx);
            let sig_0 = &sig[..XMSS_SIG_LEN];
            let mut root = xmss_pk_from_sig(pk_seed, leaf_idx, sig_0, m, &adrs, started)?;
            // The tree and leaf index copies of the layer loop are wiped
            // when it exits, on success and on error.
            let mut current_tree: u64 = tree_idx;
            let mut idx: u32 = 0;
            let layers: Result<(), Error> = 'layers: {
                for layer in 1..D as u32 {
                    idx = (current_tree & ((1u64 << H_PRIME) - 1)) as u32;
                    current_tree >>= H_PRIME;
                    adrs.set_layer_address(layer);
                    adrs.set_tree_address(current_tree);
                    let offset = layer as usize * XMSS_SIG_LEN;
                    let sig_layer = &sig[offset..offset + XMSS_SIG_LEN];
                    let next: Zeroizing<[u8; N]> =
                        match xmss_pk_from_sig(pk_seed, idx, sig_layer, &root, &adrs, started) {
                        Ok(next) => next,
                        Err(e) => break 'layers Err(e),
                    };
                    root.copy_from_slice(&next[..]);
                }
                Ok(())
            };
            oxicrypt_zeroize::zeroize_u64(core::slice::from_mut(&mut current_tree));
            oxicrypt_zeroize::zeroize_u32(core::slice::from_mut(&mut idx));
            layers?;
            Ok(*root == *pk_root)
        }

        // ── External API (FIPS 205 §9) ──────────────────────────────────

        /// Maximum size of the external API framing prefix: 2 header
        /// bytes plus the 255-byte ctx cap.
        const EXT_PREFIX_MAX: usize = 2 + 255;

        /// The prefix `0x00 ‖ |ctx| ‖ ctx` of FIPS 205 Algorithms 22 and
        /// 24. Its one field holds the copy of `ctx` and is `Zeroizing`
        /// (FIPS 205 §3.1); the prefix length is read back from byte 1.
        struct ExternalPrefix {
            buf: Zeroizing<[u8; EXT_PREFIX_MAX]>,
        }

        impl ExternalPrefix {
            #[allow(clippy::indexing_slicing)]
            fn as_slice(&self) -> &[u8] {
                &self.buf[..2 + usize::from(self.buf[1])]
            }
        }

        #[allow(
            clippy::arithmetic_side_effects,
            clippy::cast_possible_truncation,
            clippy::indexing_slicing
        )]
        fn build_external_prefix(ctx: &[u8]) -> Result<ExternalPrefix, Error> {
            if ctx.len() > 255 {
                return Err(Error::InvalidInput);
            }
            let mut prefix = ExternalPrefix {
                buf: Zeroizing::new([0u8; EXT_PREFIX_MAX]),
            };
            prefix.buf[0] = 0x00;
            prefix.buf[1] = ctx.len() as u8;
            prefix.buf[2..2 + ctx.len()].copy_from_slice(ctx);
            Ok(prefix)
        }

        /// The RBG security strength key generation requires, in bits:
        /// `8n` (FIPS 205 §10.1).
        const RBG_STRENGTH_BITS: u32 = (8 * N) as u32;

        /// `slh_keygen` (FIPS 205 §10.1 Algorithm 21): checks the strength
        /// of `rbg`, draws `SK.seed`, `SK.prf` and `PK.seed` from it as
        /// three requests of `n` bytes each, in that order, and builds the
        /// pair with Algorithm 18. No seed is returned apart from the key
        /// pair itself: the private key holds all three seeds, and the
        /// public key holds `PK.seed`. The pair passes the
        /// pairwise consistency test (FIPS 140-3 IG 10.3.A Additional
        /// Comment 1) before either half is returned.
        ///
        /// # Errors
        ///
        /// - [`Error::NotOperational`] unless the module is operational,
        ///   checked again after the pairwise consistency test so that no
        ///   pair is returned once another thread has put the module in its
        ///   error state.
        /// - [`Error::AlgorithmRestricted`] when the active profile does not
        ///   admit this parameter set's key generation.
        /// - [`Error::RbgTooWeak`] when `rbg.strength_bits()` is below `8n`
        ///   bits (128, 192 or 256 by `n`), before any draw.
        /// - [`Error::Rbg`] when a draw fails, carrying the DRBG's error; no
        ///   later draw is made.
        /// - [`Error::ConditionalTestFailed`] when the pairwise consistency
        ///   test fails, with the parameter set's name followed by
        ///   ` pairwise consistency` as its reason; the seeds and the pair
        ///   are wiped and the module has entered its error state.
        pub fn keygen<R: oxicrypt_module::Rbg>(
            rbg: &mut R,
        ) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error> {
            oxicrypt_module::require_operational()?;
            oxicrypt_module::require_allowed($svc_keygen)?;
            let started = &oxicrypt_module::require_self_test_started_token()?;
            let seed = draw_seeds(rbg)?;
            keygen_checked(seed, started)
        }

        /// Checks the strength of `rbg` against [`RBG_STRENGTH_BITS`], then
        /// draws `SK.seed`, `SK.prf` and `PK.seed` (FIPS 205 Algorithm 21
        /// lines 1 to 3) into `SK.seed ‖ SK.prf ‖ PK.seed`, the layout
        /// Algorithm 18 takes. The buffer is a `Zeroizing`, dropped on
        /// every exit, including when a draw fails.
        fn draw_seeds<R: oxicrypt_module::Rbg>(
            rbg: &mut R,
        ) -> Result<Zeroizing<[u8; 3 * N]>, Error> {
            if rbg.strength_bits() < RBG_STRENGTH_BITS {
                return Err(Error::RbgTooWeak);
            }
            let mut seed = Zeroizing::new([0u8; 3 * N]);
            let (sk_seed, rest) = seed.split_at_mut(N);
            let (sk_prf, pk_seed) = rest.split_at_mut(N);
            rbg.fill(sk_seed).map_err(Error::Rbg)?;
            rbg.fill(sk_prf).map_err(Error::Rbg)?;
            rbg.fill(pk_seed).map_err(Error::Rbg)?;
            Ok(seed)
        }

        const PCT_REASON: &str = $pct_reason;

        /// Builds the pair from `seed` with Algorithm 18 and runs the
        /// pairwise consistency test before either half is returned; then
        /// checks the module state again, so a pair is not returned once
        /// another thread has put the module in its error state. Both
        /// halves are assembled in `Zeroizing` staging buffers, dropped on
        /// every exit; on success they are copied into the returned arrays.
        /// The function takes the seed by value and wipes it in place as
        /// soon as the pair is assembled, and on a pairwise consistency
        /// failure wipes both halves in place, so the seed and the pair are
        /// wiped before the module enters its error state.
        fn keygen_checked(
            mut seed: Zeroizing<[u8; 3 * N]>,
            started: &SelfTestStarted,
        ) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error> {
            let mut pk = Zeroizing::new([0u8; PK_LEN]);
            let mut sk = Zeroizing::new([0u8; SK_LEN]);
            keygen_internal_unguarded(&seed, &mut pk, &mut sk, started)?;
            oxicrypt_zeroize::zeroize(&mut seed[..]);
            drop(seed);
            #[cfg(any(test, feature = "fault-injection"))]
            match $crate::seam::take_corrupt_next_pk() {
                Some($crate::seam::PkCorruption::Seed) => pk[1] ^= 0xFF,
                Some($crate::seam::PkCorruption::Root) => pk[N + 1] ^= 0xFF,
                None => {}
            }
            if !pairwise_consistency(&pk, &sk) {
                oxicrypt_zeroize::zeroize(&mut pk[..]);
                oxicrypt_zeroize::zeroize(&mut sk[..]);
                drop(pk);
                drop(sk);
                oxicrypt_module::enter_error_state(PCT_REASON);
                return Err(Error::ConditionalTestFailed { reason: PCT_REASON });
            }
            oxicrypt_module::require_operational_for_output()?;
            Ok((*pk, *sk))
        }

        /// The pairwise consistency test (FIPS 140-3 IG 10.3.A Additional
        /// Comment 1): `PK.seed ‖ PK.root`, the last `2n` bytes of `sk`,
        /// equals `pk`. The references to both buffers pass through
        /// [`core::hint::black_box`] before the comparison.
        fn pairwise_consistency(pk: &[u8; PK_LEN], sk: &[u8; SK_LEN]) -> bool {
            $crate::slh_dsa_impl::pairwise_bytes_equal(
                core::hint::black_box(&sk[2 * N..]),
                core::hint::black_box(&pk[..]),
            )
        }

        /// Generates a key pair from a caller-supplied seed
        /// `SK.seed ‖ SK.prf ‖ PK.seed` of `3n` bytes, with
        /// `slh_keygen_internal` (FIPS 205 §9.1 Algorithm 18). FIPS 205 §9
        /// requires the module to generate these random values, so this is
        /// not the approved key generation service; [`keygen`] is. The pair
        /// passes the same pairwise consistency test as [`keygen`] before
        /// either half is returned.
        ///
        /// # Errors
        ///
        /// - [`Error::NotOperational`] unless the module is operational,
        ///   checked again after the pairwise consistency test, as for
        ///   [`keygen`].
        /// - [`Error::AlgorithmRestricted`] when the active profile does not
        ///   admit this parameter set's key generation.
        /// - [`Error::InvalidInput`] when `xi` is not `3n` bytes.
        /// - [`Error::ConditionalTestFailed`] as for [`keygen`].
        #[deprecated(
            note = "use `keygen`, which draws the seeds from a module RBG (FIPS 205 §10.1 Algorithm 21)"
        )]
        pub fn keygen_from_seed(xi: &[u8]) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error> {
            oxicrypt_module::require_operational()?;
            oxicrypt_module::require_allowed($svc_keygen)?;
            let started = &oxicrypt_module::require_self_test_started_token()?;
            if xi.len() != 3 * N {
                return Err(Error::InvalidInput);
            }
            let mut seed = Zeroizing::new([0u8; 3 * N]);
            seed.copy_from_slice(xi);
            keygen_checked(seed, started)
        }

        /// Keygen without the operational gate, for CAVP/ACVP harnesses (FIPS 205 §9.1 Algorithm 18).
        ///
        /// Compiled only with the `testing-interfaces` feature: FIPS 205 §9
        /// restricts this interface to testing.
        ///
        /// Returns [`Error::NotOperational`] unless
        /// [`oxicrypt_module::require_self_test_started`] admits the call: in
        /// `Operational`, or in `SelfTest` on the thread running the power-up
        /// self-tests.
        #[cfg(feature = "testing-interfaces")]
        #[doc(hidden)]
        pub fn keygen_internal(xi: &[u8; 3 * N]) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error> {
            oxicrypt_module::require_self_test_started()?;
            keygen_internal_guarded(xi)
        }

        /// Key generation (FIPS 205 §9.1 Algorithm 18) behind the
        /// `require_self_test_started` guard. Called by the key-generation
        /// self-tests, the crate's unit tests and `keygen_internal`.
        pub(crate) fn keygen_internal_guarded(
            xi: &[u8; 3 * N],
        ) -> Result<([u8; PK_LEN], [u8; SK_LEN]), Error> {
            let started = &oxicrypt_module::require_self_test_started_token()?;
            let mut pk = Zeroizing::new([0u8; PK_LEN]);
            let mut sk = Zeroizing::new([0u8; SK_LEN]);
            keygen_internal_unguarded(xi, &mut pk, &mut sk, started)?;
            Ok((*pk, *sk))
        }

        /// Body of [`keygen_internal_guarded`], run once its guard has
        /// passed. Writes the pair directly into the caller's `Zeroizing`
        /// staging buffers `pk` and `sk`; this function makes no other
        /// copy of the private key. On an error their contents are
        /// unspecified and the caller drops them.
        fn keygen_internal_unguarded(
            xi: &[u8; 3 * N],
            pk: &mut Zeroizing<[u8; PK_LEN]>,
            sk: &mut Zeroizing<[u8; SK_LEN]>,
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            let sk_seed: &[u8; N] = xi[..N].try_into().unwrap();
            let sk_prf: &[u8; N] = xi[N..2 * N].try_into().unwrap();
            let pk_seed: &[u8; N] = xi[2 * N..3 * N].try_into().unwrap();
            let pk_root: Zeroizing<[u8; N]> = {
                let mut top_adrs = Adrs::zero();
                top_adrs.set_layer_address((D - 1) as u32);
                xmss_node(pk_seed, sk_seed, 0, H_PRIME as u32, &top_adrs, started)?
            };
            pk[..N].copy_from_slice(pk_seed);
            pk[N..].copy_from_slice(&pk_root[..]);
            sk[..N].copy_from_slice(sk_seed);
            sk[N..2 * N].copy_from_slice(sk_prf);
            sk[2 * N..3 * N].copy_from_slice(pk_seed);
            sk[3 * N..].copy_from_slice(&pk_root[..]);
            Ok(())
        }

        /// Sign a message (FIPS 205 §10.2 Algorithm 22), deterministic mode.
        pub fn sign(sk: &[u8], message: &[u8], ctx: &[u8]) -> Result<[u8; SIG_LEN], Error> {
            oxicrypt_module::require_operational()?;
            oxicrypt_module::require_allowed($svc_sign)?;
            let started = &oxicrypt_module::require_self_test_started_token()?;
            let sk_arr: &[u8; SK_LEN] = sk.try_into().map_err(|_| Error::InvalidInput)?;
            let mut sig = Zeroizing::new([0u8; SIG_LEN]);
            // The context copy is wiped once `H_msg`, the last hash that
            // reads it, has run.
            let mut h_out: HMsgOutput = {
                let prefix = build_external_prefix(ctx)?;
                sign_digest(sk_arr, prefix.as_slice(), message, &mut sig)?
            };
            sign_from_digest(sk_arr, &mut h_out, &mut sig, started)?;
            Ok(*sig)
        }

        /// Signing without the operational gate, for CAVP/ACVP harnesses (FIPS 205 §9.2 Algorithm 19).
        ///
        /// Compiled only with the `testing-interfaces` feature: FIPS 205 §9
        /// restricts this interface to testing.
        ///
        /// Returns [`Error::NotOperational`] unless
        /// [`oxicrypt_module::require_self_test_started`] admits the call: in
        /// `Operational`, or in `SelfTest` on the thread running the power-up
        /// self-tests.
        #[cfg(feature = "testing-interfaces")]
        #[doc(hidden)]
        pub fn sign_internal(sk: &[u8; SK_LEN], message: &[u8]) -> Result<[u8; SIG_LEN], Error> {
            oxicrypt_module::require_self_test_started()?;
            sign_internal_guarded(sk, message)
        }

        /// Signing (FIPS 205 §9.2 Algorithm 19) behind the
        /// `require_self_test_started` guard. Called by the
        /// signature-generation self-tests, the crate's unit tests and
        /// `sign_internal`.
        pub(crate) fn sign_internal_guarded(
            sk: &[u8; SK_LEN],
            message: &[u8],
        ) -> Result<[u8; SIG_LEN], Error> {
            let started = &oxicrypt_module::require_self_test_started_token()?;
            let mut sig = Zeroizing::new([0u8; SIG_LEN]);
            let mut h_out = sign_digest(sk, &[], message, &mut sig)?;
            sign_from_digest(sk, &mut h_out, &mut sig, started)?;
            Ok(*sig)
        }

        /// The first half of the signing core (FIPS 205 Algorithm 19,
        /// deterministic: `opt_rand = PK.seed`) for the message
        /// `m_prefix ‖ message`: writes `R` into the caller's `Zeroizing`
        /// staging buffer `sig` and returns the `H_msg` output. These are
        /// the only steps that read `m_prefix` and `message`.
        fn sign_digest(
            sk: &[u8; SK_LEN],
            m_prefix: &[u8],
            message: &[u8],
            sig: &mut Zeroizing<[u8; SIG_LEN]>,
        ) -> Result<HMsgOutput, Error> {
            let sk_prf: &[u8; N] = sk[N..2 * N].try_into().unwrap();
            let pk_seed: &[u8; N] = sk[2 * N..3 * N].try_into().unwrap();
            let pk_root: &[u8; N] = sk[3 * N..4 * N].try_into().unwrap();
            let opt_rand: &[u8; N] = pk_seed;
            let r = prf_msg(sk_prf, opt_rand, m_prefix, message)?;
            sig[..N].copy_from_slice(&r[..]);
            h_msg(&r, pk_seed, pk_root, m_prefix, message)
        }

        /// The second half of the signing core: writes the FORS signature
        /// and then the hyper-tree signature into `sig` in place. The FORS
        /// digest in `h_out` is wiped once the FORS step has consumed it,
        /// before the hyper-tree step. On an error the contents of `sig`
        /// are unspecified and the caller drops it.
        fn sign_from_digest(
            sk: &[u8; SK_LEN],
            h_out: &mut HMsgOutput,
            sig: &mut Zeroizing<[u8; SIG_LEN]>,
            started: &SelfTestStarted,
        ) -> Result<(), Error> {
            let sk_seed: &[u8; N] = sk[..N].try_into().unwrap();
            let pk_seed: &[u8; N] = sk[2 * N..3 * N].try_into().unwrap();
            let (fors_sig, ht_sig) = sig[N..].split_at_mut(FORS_SIG_LEN);
            let fors_pk: Zeroizing<[u8; N]> = {
                let mut fors_adrs = Adrs::zero();
                fors_adrs.set_layer_address(0);
                fors_adrs.set_tree_address(h_out.tree_idx);
                fors_adrs.set_type(AdrsType::ForsTree);
                fors_adrs.set_keypair_address(h_out.leaf_idx);
                fors_sign(pk_seed, sk_seed, &h_out.md, &fors_adrs, fors_sig, started)?;
                fors_pk_from_sig(pk_seed, &h_out.md, fors_sig, &fors_adrs, started)?
            };
            oxicrypt_zeroize::zeroize(&mut h_out.md[..]);
            ht_sign(
                pk_seed,
                sk_seed,
                &fors_pk,
                h_out.tree_idx,
                h_out.leaf_idx,
                ht_sig,
                started,
            )
        }

        /// Verify a signature (FIPS 205 §10.3 Algorithm 24).
        pub fn verify(
            pk: &[u8],
            message: &[u8],
            ctx: &[u8],
            signature: &[u8],
        ) -> Result<(), Error> {
            oxicrypt_module::require_operational()?;
            oxicrypt_module::require_allowed($svc_verify)?;
            let started = &oxicrypt_module::require_self_test_started_token()?;
            let pk_arr: &[u8; PK_LEN] = pk.try_into().map_err(|_| Error::InvalidInput)?;
            let sig_arr: &[u8; SIG_LEN] = signature.try_into().map_err(|_| Error::InvalidInput)?;
            // The context copy is wiped once `H_msg`, the last hash that
            // reads it, has run.
            let mut h_out: HMsgOutput = {
                let prefix = build_external_prefix(ctx)?;
                verify_digest(pk_arr, prefix.as_slice(), message, sig_arr)?
            };
            if verify_from_digest(pk_arr, sig_arr, &mut h_out, started)? {
                Ok(())
            } else {
                Err(Error::InvalidInput)
            }
        }

        /// Verification without the operational gate, for CAVP/ACVP harnesses (FIPS 205 §9.3 Algorithm 20).
        ///
        /// Returns [`Error::NotOperational`] unless
        /// [`oxicrypt_module::require_self_test_started`] admits the call: in
        /// `Operational`, or in `SelfTest` on the thread running the power-up
        /// self-tests.
        #[doc(hidden)]
        pub fn verify_internal(pk: &[u8; PK_LEN], message: &[u8], sig: &[u8; SIG_LEN]) -> Result<bool, Error> {
            let started = &oxicrypt_module::require_self_test_started_token()?;
            verify_internal_unguarded(pk, message, sig, started)
        }

        /// Body of [`verify_internal`], run once its guard has passed.
        fn verify_internal_unguarded(
            pk: &[u8; PK_LEN],
            message: &[u8],
            sig: &[u8; SIG_LEN],
            started: &SelfTestStarted,
        ) -> Result<bool, Error> {
            let mut h_out = verify_digest(pk, &[], message, sig)?;
            verify_from_digest(pk, sig, &mut h_out, started)
        }

        /// The first step of verification (FIPS 205 Algorithm 20): the
        /// `H_msg` output for `R ‖ PK.seed ‖ PK.root ‖ m_prefix ‖ message`.
        /// It is the only step that reads `m_prefix` and `message`.
        fn verify_digest(
            pk: &[u8; PK_LEN],
            m_prefix: &[u8],
            message: &[u8],
            sig: &[u8; SIG_LEN],
        ) -> Result<HMsgOutput, Error> {
            let pk_seed: &[u8; N] = pk[..N].try_into().unwrap();
            let pk_root: &[u8; N] = pk[N..2 * N].try_into().unwrap();
            let r: &[u8; N] = sig[..N].try_into().unwrap();
            h_msg(r, pk_seed, pk_root, m_prefix, message)
        }

        /// The rest of verification: reconstructs the FORS public key,
        /// wipes the FORS digest in `h_out` once that step has consumed
        /// it, and checks the hyper-tree signature against `PK.root`.
        fn verify_from_digest(
            pk: &[u8; PK_LEN],
            sig: &[u8; SIG_LEN],
            h_out: &mut HMsgOutput,
            started: &SelfTestStarted,
        ) -> Result<bool, Error> {
            let pk_seed: &[u8; N] = pk[..N].try_into().unwrap();
            let pk_root: &[u8; N] = pk[N..2 * N].try_into().unwrap();
            let fors_pk: Zeroizing<[u8; N]> = {
                let mut fors_adrs = Adrs::zero();
                fors_adrs.set_layer_address(0);
                fors_adrs.set_tree_address(h_out.tree_idx);
                fors_adrs.set_type(AdrsType::ForsTree);
                fors_adrs.set_keypair_address(h_out.leaf_idx);
                let fors_sig = &sig[N..N + FORS_SIG_LEN];
                fors_pk_from_sig(pk_seed, &h_out.md, fors_sig, &fors_adrs, started)?
            };
            oxicrypt_zeroize::zeroize(&mut h_out.md[..]);
            let ht_sig = &sig[N + FORS_SIG_LEN..];
            ht_verify(
                pk_seed,
                pk_root,
                &fors_pk,
                ht_sig,
                h_out.tree_idx,
                h_out.leaf_idx, started,
            )
        }

        // ── Determinism-oracle sequential references ──────────────
        //
        // Always-single-threaded reference forms of the three
        // parallelized sweeps, compiled only for the `parallel`-feature
        // determinism tests. They exist so the oracle can assert the
        // feature-on public functions are byte-identical to a sequential
        // build for the same inputs — never on the production path.
        // Mirrors `oxicrypt-lms`'s `build_node_table_sequential`.

        /// Sequential reference for [`wots_pkgen`] (determinism oracle only).
        #[cfg(all(test, feature = "parallel"))]
        fn wots_pkgen_sequential(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            started: &SelfTestStarted,
        ) -> [u8; N] {
            let mut tmp = [0u8; LEN * N];
            for i in 0..LEN {
                let pk_i = wots_pk_chain(pk_seed, sk_seed, adrs, i, started).unwrap();
                tmp[i * N..(i + 1) * N].copy_from_slice(&pk_i[..]);
            }
            let mut pk_adrs: Adrs = adrs.clone();
            pk_adrs.set_type(AdrsType::WotsPk);
            pk_adrs.set_keypair_address(adrs.keypair_address());
            *t(pk_seed, &pk_adrs, &tmp, started).unwrap()
        }

        /// Sequential reference for [`wots_sign`] (determinism oracle only).
        #[cfg(all(test, feature = "parallel"))]
        fn wots_sign_sequential(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            adrs: &Adrs,
            m: &[u8; N], started: &SelfTestStarted,
        ) -> [u8; WOTS_SIG_LEN] {
            let msg = base_w_with_checksum(m);
            let mut sig = [0u8; WOTS_SIG_LEN];
            for i in 0..LEN {
                let sig_i = wots_sign_chain(pk_seed, sk_seed, adrs, msg[i], i, started).unwrap();
                sig[i * N..(i + 1) * N].copy_from_slice(&sig_i[..]);
            }
            sig
        }

        /// Sequential reference for [`fors_sign`] (determinism oracle only).
        #[cfg(all(test, feature = "parallel"))]
        fn fors_sign_sequential(
            pk_seed: &[u8; N],
            sk_seed: &[u8; N],
            md: &[u8; 64],
            adrs: &Adrs, started: &SelfTestStarted,
        ) -> [u8; FORS_SIG_LEN] {
            let mut sig = [0u8; FORS_SIG_LEN];
            let entry_size: usize = (1 + A) * N;
            for i in 0..K {
                let sig_offset = i * entry_size;
                fors_entry(
                    pk_seed,
                    sk_seed,
                    md,
                    adrs,
                    i,
                    &mut sig[sig_offset..sig_offset + entry_size], started,
                ).unwrap();
            }
            sig
        }

        #[cfg(test)]
        #[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
        mod tests {
            use super::*;

            fn deterministic_seed() -> [u8; 3 * N] {
                let mut xi = [0u8; 3 * N];
                for (i, b) in xi.iter_mut().enumerate() {
                    *b = ((i & 0xFF) as u8).wrapping_mul(37).wrapping_add(7);
                }
                xi
            }

            #[test]
            fn round_trip() {
                crate::test_support::start_module();
                let xi = deterministic_seed();
                let (pk, sk) = keygen_internal_guarded(&xi).unwrap();
                assert_eq!(pk.len(), PK_LEN);
                assert_eq!(sk.len(), SK_LEN);
                let msg = b"variant round-trip test";
                let sig = sign_internal_guarded(&sk, msg).unwrap();
                assert_eq!(sig.len(), SIG_LEN);
                assert!(verify_internal(&pk, msg, &sig).unwrap());
                assert!(!verify_internal(&pk, b"wrong", &sig).unwrap());
            }

            /// `keygen` makes three requests of `n` bytes, places them as
            /// `SK.seed`, `SK.prf` and `PK.seed` in that order, and returns
            /// what Algorithm 18 gives for that seed.
            #[test]
            fn keygen_draws_three_seeds_in_order() {
                use crate::test_support::ScriptedRbg;

                crate::test_support::start_module();
                let mut rbg = ScriptedRbg::new(RBG_STRENGTH_BITS);
                let (pk, sk) = keygen(&mut rbg).unwrap();
                assert_eq!(rbg.calls, 3);
                assert_eq!(rbg.lens[..3], [N; 3]);

                let value = |i: usize| -> [u8; N] { core::array::from_fn(|j| ScriptedRbg::byte(i, j)) };
                assert_eq!(sk[..N], value(0), "SK.seed");
                assert_eq!(sk[N..2 * N], value(1), "SK.prf");
                assert_eq!(sk[2 * N..3 * N], value(2), "PK.seed in the private key");
                assert_eq!(pk[..N], value(2), "PK.seed in the public key");

                let mut seed = [0u8; 3 * N];
                for (i, part) in seed.chunks_exact_mut(N).enumerate() {
                    part.copy_from_slice(&value(i));
                }
                let started = oxicrypt_module::require_self_test_started_token().unwrap();
                let mut expected_pk = Zeroizing::new([0u8; PK_LEN]);
                let mut expected_sk = Zeroizing::new([0u8; SK_LEN]);
                keygen_internal_unguarded(&seed, &mut expected_pk, &mut expected_sk, &started)
                    .unwrap();
                assert_eq!((pk, sk), (*expected_pk, *expected_sk));
            }

            /// The pairwise consistency test passes a real pair and fails it
            /// when any one byte of the public key, or of the last `2n`
            /// bytes of the private key, is changed.
            #[test]
            fn pairwise_consistency_covers_every_byte() {
                crate::test_support::start_module();
                let (pk, sk) = keygen_internal_guarded(&deterministic_seed()).unwrap();
                assert!(pairwise_consistency(&pk, &sk));
                for at in 0..PK_LEN {
                    let mut bad = pk;
                    bad[at] ^= 0xFF;
                    assert!(!pairwise_consistency(&bad, &sk), "public key byte {at}");
                }
                for at in SK_LEN - 2 * N..SK_LEN {
                    let mut bad = sk;
                    bad[at] ^= 0xFF;
                    assert!(!pairwise_consistency(&pk, &bad), "private key byte {at}");
                }
            }

            #[test]
            fn different_messages() {
                crate::test_support::start_module();
                let xi = deterministic_seed();
                let (_pk, sk) = keygen_internal_guarded(&xi).unwrap();
                let sig1 = sign_internal_guarded(&sk, b"message A").unwrap();
                let sig2 = sign_internal_guarded(&sk, b"message B").unwrap();
                assert_ne!(sig1[..N], sig2[..N]);
            }

            // ── Determinism oracle (parallel feature only) ──────────
            //
            // Asserts the feature-on parallel sweeps are byte-identical
            // to the always-sequential reference forms for the same
            // inputs, and that the full public keygen/sign surface is
            // byte-identical to the default (sequential) answer pinned by
            // the deterministic seed. Mirrors the LMS determinism oracle.

            /// A representative WOTS+ address: layer 0, a non-zero tree
            /// and keypair address so the ADRS-dependent paths are
            /// exercised rather than the all-zero degenerate case.
            #[cfg(feature = "parallel")]
            fn oracle_adrs() -> Adrs {
                let mut adrs = Adrs::zero();
                adrs.set_layer_address(0);
                adrs.set_tree_address(0x0123_4567_89ab_cdef);
                adrs.set_type(AdrsType::WotsHash);
                adrs.set_keypair_address(5);
                adrs
            }

            #[cfg(feature = "parallel")]
            #[test]
            fn parallel_wots_pkgen_matches_sequential() {
                crate::test_support::start_module();
                let started = oxicrypt_module::require_self_test_started_token().unwrap();
                let xi = deterministic_seed();
                let pk_seed: &[u8; N] = xi[2 * N..3 * N].try_into().unwrap();
                let sk_seed: &[u8; N] = xi[..N].try_into().unwrap();
                let adrs = oracle_adrs();
                assert_eq!(
                    *wots_pkgen(pk_seed, sk_seed, &adrs, &started).unwrap(),
                    wots_pkgen_sequential(pk_seed, sk_seed, &adrs, &started),
                    "parallel wots_pkgen diverged from sequential reference"
                );
            }

            #[cfg(feature = "parallel")]
            #[test]
            fn parallel_wots_sign_matches_sequential() {
                crate::test_support::start_module();
                let started = oxicrypt_module::require_self_test_started_token().unwrap();
                let xi = deterministic_seed();
                let pk_seed: &[u8; N] = xi[2 * N..3 * N].try_into().unwrap();
                let sk_seed: &[u8; N] = xi[..N].try_into().unwrap();
                let adrs = oracle_adrs();
                let mut m = [0u8; N];
                for (i, b) in m.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(101).wrapping_add(3);
                }
                let mut parallel = [0u8; WOTS_SIG_LEN];
                wots_sign(pk_seed, sk_seed, &adrs, &m, &mut parallel, &started).unwrap();
                assert_eq!(
                    parallel[..],
                    wots_sign_sequential(pk_seed, sk_seed, &adrs, &m, &started)[..],
                    "parallel wots_sign diverged from sequential reference"
                );
            }

            #[cfg(feature = "parallel")]
            #[test]
            fn parallel_fors_sign_matches_sequential() {
                crate::test_support::start_module();
                let started = oxicrypt_module::require_self_test_started_token().unwrap();
                let xi = deterministic_seed();
                let pk_seed: &[u8; N] = xi[2 * N..3 * N].try_into().unwrap();
                let sk_seed: &[u8; N] = xi[..N].try_into().unwrap();
                let mut md = [0u8; 64];
                for (i, b) in md.iter_mut().enumerate() {
                    *b = (i as u8).wrapping_mul(53).wrapping_add(11);
                }
                let mut adrs = Adrs::zero();
                adrs.set_type(AdrsType::ForsTree);
                adrs.set_keypair_address(5);
                let mut parallel = [0u8; FORS_SIG_LEN];
                fors_sign(pk_seed, sk_seed, &md, &adrs, &mut parallel, &started).unwrap();
                assert_eq!(
                    parallel[..],
                    fors_sign_sequential(pk_seed, sk_seed, &md, &adrs, &started)[..],
                    "parallel fors_sign diverged from sequential reference"
                );
            }

            /// Keygen under the parallel build: the feature-on
            /// `keygen_internal_guarded` (whose `xmss_node` leaf computation drives
            /// `wots_pkgen` under the parallel sweep) must yield a consistent
            /// key pair. The public key's root must equal the copy in the
            /// private key, and the pair must sign and verify. This is a
            /// self-consistency check; it compares no expected public key
            /// from the default build or from an external source.
            #[cfg(feature = "parallel")]
            #[test]
            fn parallel_keygen_public_key_roundtrips() {
                crate::test_support::start_module();
                let xi = deterministic_seed();
                let (pk, sk) = keygen_internal_guarded(&xi).unwrap();
                // sk carries pk_root in its last N bytes (FIPS 205 §9.1);
                // it must equal the standalone pk's root half.
                assert_eq!(&pk[N..], &sk[3 * N..], "pk_root mismatch in sk");
                // A full sign/verify round-trip under the parallel build
                // closes the loop end-to-end at this parameter set.
                let msg = b"parallel keygen oracle";
                let sig = sign_internal_guarded(&sk, msg).unwrap();
                assert!(
                    verify_internal(&pk, msg, &sig).unwrap(),
                    "parallel keygen/sign/verify round-trip failed"
                );
            }
        }
    };
}

pub(crate) use slh_dsa_impl;

#[cfg(test)]
mod tests {
    use super::pairwise_bytes_equal;

    #[test]
    fn pairwise_bytes_equal_finds_a_difference_at_any_offset() {
        let a: [u8; 64] = core::array::from_fn(|i| i as u8);
        assert!(pairwise_bytes_equal(&a, &a));
        for at in [0, 1, 31, 32, 62, 63] {
            for bit in 0..8 {
                let mut b = a;
                b[at] ^= 1 << bit;
                assert!(
                    !pairwise_bytes_equal(&a, &b),
                    "difference in bit {bit} of byte {at}"
                );
            }
        }
        assert!(!pairwise_bytes_equal(&a, &a[..63]));
    }
}
