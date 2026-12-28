//! Drives every `oxi_ecdh_*` function of `oxicrypt.h` and its two ECDSA
//! verification functions over sequences of calls decoded from the input: on
//! live, NULL and other-curve key handles and on live, held, NULL, never
//! instantiated and, for P-384, too weak DRBG handles, with NULL pointers,
//! ranges that pass the end of the address space, and buffers that overlap
//! each other or a handle.
//!
//! The target predicts the exact code of every call from the order of checks
//! the header states, and fails when the call returns another. It also fails
//! when:
//!
//! - a failed call writes to an output, or any call writes to an input or
//!   outside its outputs (AddressSanitizer, built into the library as well,
//!   reports an access outside the buffers passed);
//! - a shared-secret call on a key of its curve leaves the handle live, its
//!   pointer other than NULL, or a byte of the handle not zeroized;
//! - a call or a free on a key of the other curve, a refused key generation on
//!   a DRBG handle, or a retired function changes a byte of the handle;
//! - a shared secret is returned as computed and not written, or two keys do
//!   not agree on theirs;
//! - a verification accepts anything but the known signatures.
//!
//! Whether a public key is valid is decided here, from the equation of the
//! curve, for whatever bytes the input makes. A signature is taken for a
//! mismatch when it is none of the known ones, with either of the two values
//! `s` and `n - s`. The assumption is that an input never holds another key,
//! message and signature that verify, which only arithmetic on the curve finds.
//!
//! The module runs under profile 0, Unrestricted, and stays operational. The
//! DRBG draws from a fixed seed stream, which also makes a run repeatable.
//! `README.md` lists the codes this leaves out.

#![no_main]

use core::ffi::{c_int, c_void};
use core::ptr;

use libfuzzer_sys::fuzz_target;

#[allow(dead_code)] // the other targets use the rest of it
mod shared;

use shared::{
    ARENA, Arg, BUSY, Before, FreeFn, INVALID_INPUT, Input, NULL_POINTER, OK, SENTINEL,
    SHORTEST_HANDLE, TAG_MISMATCH, UNINSTANTIATED, UNTOUCHED, Use, expect_eq, freed_bytes_zero,
    handle_bytes, handle_extent, hex, initialise, operational, oxi_drbg_free, oxi_drbg_instantiate,
    oxi_test_hold_busy, place, refusal, released, too_long, varied,
};

const ALGORITHM_RESTRICTED: c_int = 6;
const RBG_TOO_WEAK: c_int = 31;

const MAX_OPS: usize = 32;
/// An input ends once this many of its calls have generated a key, or reached
/// the arithmetic of a shared secret or a verification.
const MAX_COSTLY: usize = 4;
const MAX_KEYS: usize = 4;

type GenerateFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut *mut c_void) -> c_int;
type SharedFn = unsafe extern "C" fn(*mut *mut c_void, *const u8, *mut u8) -> c_int;
type RetiredSharedFn = unsafe extern "C" fn(*const u8, *const u8, *mut u8) -> c_int;
type RetiredGenerateFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut u8) -> c_int;
type VerifyFn = unsafe extern "C" fn(*const u8, *const u8, usize, *const u8) -> c_int;

unsafe extern "C" {
    fn oxi_ctr_drbg_aes128_new_rbg(out: *mut *mut c_void) -> c_int;
    fn oxi_hmac_drbg_sha256_new_rbg(out: *mut *mut c_void) -> c_int;
    fn oxi_hmac_drbg_sha256_new(out: *mut *mut c_void) -> c_int;
    fn oxi_hmac_drbg_sha256_free(h: *mut c_void);
    fn oxi_test_set_seed_stream(seed: *const u8, len: usize);
}

/// A public key and a signature that verifies under it.
struct Signed {
    public_key: &'static str,
    message: &'static [u8],
    signature: &'static str,
}

/// One curve: its functions, the prime and the constant `b` of its equation
/// `y² = x³ - 3x + b`, the group order, and two signatures. The first is the
/// one of the module's own self-test, which for P-256 is of the key of
/// RFC 6979 §A.2.5. The second is of the base point, whose private key is 1,
/// with the nonce 1.
struct Curve {
    name: &'static str,
    generate: GenerateFn,
    shared_secret: SharedFn,
    free: FreeFn,
    retired_shared: RetiredSharedFn,
    retired_generate: RetiredGenerateFn,
    verify: VerifyFn,
    prime: &'static str,
    b: &'static str,
    order: &'static str,
    signed: [Signed; 2],
}

/// An unsigned number, least significant word first.
type Number = [u64; 6];

fn number(big_endian: &[u8]) -> Number {
    let mut n = [0; 6];
    for (i, &byte) in big_endian.iter().rev().enumerate() {
        n[i / 8] |= u64::from(byte) << (8 * (i % 8));
    }
    n
}

fn less(a: &Number, b: &Number) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

/// `a - b`, for `b` not above `a`.
fn minus(a: &Number, b: &Number) -> Number {
    let mut borrow = false;
    core::array::from_fn(|i| {
        let (word, first) = a[i].overflowing_sub(b[i]);
        let (word, second) = word.overflowing_sub(u64::from(borrow));
        borrow = first | second;
        word
    })
}

/// `a + b` modulo `p`, for both below `p`.
fn sum_mod(a: &Number, b: &Number, p: &Number) -> Number {
    // `a - (p - b)` when that is not negative, and `p - ((p - b) - a)`.
    let rest = minus(p, b);
    if less(a, &rest) {
        minus(p, &minus(&rest, a))
    } else {
        minus(a, &rest)
    }
}

/// `a * b` modulo `p`, for both below `p`.
fn product_mod(a: &Number, b: &Number, p: &Number) -> Number {
    let mut product = [0; 6];
    for bit in (0..384).rev() {
        product = sum_mod(&product, &product, p);
        if b[bit / 64] >> (bit % 64) & 1 == 1 {
            product = sum_mod(&product, a, p);
        }
    }
    product
}

/// `n - x` for the big-endian `n` and an `x` not above it, in the bytes of `x`.
fn below(n: &str, x: &[u8]) -> Vec<u8> {
    let difference = minus(&number(&hex(n)), &number(x));
    let bytes = (0..x.len()).rev();
    bytes
        .map(|i| (difference[i / 8] >> (8 * (i % 8))) as u8)
        .collect()
}

macro_rules! curves {
    ($($name:literal: $generate:ident, $shared:ident, $free:ident, $retired_shared:ident,
       $retired_generate:ident, $verify:ident, $prime:literal, $b:literal, $order:literal,
       $public_key:literal, $signature:literal, $base:literal, $base_signature:literal;)*) => {
        unsafe extern "C" {
            $(
                fn $generate(drbg: *mut c_void, public_key: *mut u8, out: *mut *mut c_void)
                    -> c_int;
                fn $shared(key: *mut *mut c_void, peer: *const u8, out: *mut u8) -> c_int;
                fn $free(key: *mut c_void);
                fn $retired_shared(d: *const u8, peer: *const u8, out: *mut u8) -> c_int;
                fn $retired_generate(drbg: *mut c_void, d: *mut u8, public_key: *mut u8) -> c_int;
                fn $verify(key: *const u8, msg: *const u8, len: usize, sig: *const u8) -> c_int;
            )*
        }
        const CURVES: &[Curve] = &[$(
            Curve {
                name: $name,
                generate: $generate,
                shared_secret: $shared,
                free: $free,
                retired_shared: $retired_shared,
                retired_generate: $retired_generate,
                verify: $verify,
                prime: $prime,
                b: $b,
                order: $order,
                signed: [
                    Signed { public_key: $public_key, message: b"sample", signature: $signature },
                    Signed { public_key: $base, message: b"", signature: $base_signature },
                ],
            },
        )*];
    };
}

curves! {
    "P-256": oxi_ecdh_p256_private_key_new_generate_rbg, oxi_ecdh_p256_private_key_shared_secret,
        oxi_ecdh_p256_private_key_free, oxi_ecdh_p256_compute_shared_secret,
        oxi_ecdh_p256_generate_keypair, oxi_ecdsa_p256_verify,
        "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
        "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
         7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
         f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
        "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
         4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
         4ec896367a285e5b93b8dbadfd13fa16e1cac4b7eb6f2868a57d079e5488559a";
    "P-384": oxi_ecdh_p384_private_key_new_generate_rbg, oxi_ecdh_p384_private_key_shared_secret,
        oxi_ecdh_p384_private_key_free, oxi_ecdh_p384_compute_shared_secret,
        oxi_ecdh_p384_generate_keypair, oxi_ecdsa_p384_verify,
        "ffffffffffffffffffffffffffffffffffffffffffffffff\
         fffffffffffffffeffffffff0000000000000000ffffffff",
        "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe814112\
         0314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        "ffffffffffffffffffffffffffffffffffffffffffffffff\
         c7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        "04b872252d380c0daf3ce423df1e0c4a47d3921782d78b5f9cf09ed70530dc342e\
         05092aeb08e85f37a34b64f18aac3bb1\
         ce3dba74034ddfeaea4fe791a2f4cab74e2f9f07ebb8748e8a47bcefb2aa1f24\
         5fc8adf02f793d44c69d436ac216a7a8",
        "f64c887560b7b06e5bd3c30c2f82a3ae01eb6d0acf0b6afc76208c599cb10ffc\
         bb8c50c17e80a7fc25d37ff95a4ee77d\
         50963ce4a059fcb791dfa2f7bcc7602099555355a810bc5ead164366ee543cd2\
         bfc18d0267deac98fbd903e19d234f39",
        "04aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
         5502f25dbf55296c3a545e3872760ab7\
         3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0\
         0a60b1ce1d7e819d7a431d7c90ea0e5f",
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38\
         5502f25dbf55296c3a545e3872760ab7\
         e3382aca10379b6fdb8af99da4d290de901af273a065a2dba604099fe64b0c12\
         7c51d11da6c48f680f6f3129bb0ec412";
}

impl Curve {
    /// A valid public key: `known`, the point `(x, -y)` for it, `live`, or the
    /// key of one of the two signatures.
    fn some_key(&self, input: &mut Input<'_>, known: &Signed, live: Option<&Key>) -> Vec<u8> {
        let mut key = hex(known.public_key);
        match (input.byte() % 8, live) {
            (0, _) => {
                let y = 1 + self.secret_len();
                let negated = below(self.prime, &key[y..]);
                key[y..].copy_from_slice(&negated);
            }
            (1, _) => key = hex(self.signed[0].public_key),
            (2, _) => key = hex(self.signed[1].public_key),
            (3, Some(live)) => key.clone_from(&live.public_key),
            _ => {}
        }
        key
    }

    /// Whether `key` is `0x04 || x || y` with a point of the curve, whose
    /// order is prime, so every one is a valid public key.
    fn is_public_key(&self, key: &[u8]) -> bool {
        let (p, b) = (number(&hex(self.prime)), number(&hex(self.b)));
        let (x, y) = key[1..].split_at(self.secret_len());
        let (x, y) = (number(x), number(y));
        if key[0] != 4 || !less(&x, &p) || !less(&y, &p) {
            return false;
        }
        let square = product_mod(&x, &x, &p);
        let right = sum_mod(&product_mod(&square, &x, &p), &b, &p);
        let two = sum_mod(&x, &x, &p);
        let left = sum_mod(&product_mod(&y, &y, &p), &sum_mod(&two, &x, &p), &p);
        left == right
    }

    /// `signature` with `s` replaced by the group order less `s`, which
    /// verifies whenever `signature` does.
    fn other_signature(&self, signature: &[u8]) -> Vec<u8> {
        let (r, s) = signature.split_at(self.secret_len());
        [r, &below(self.order, s)].concat()
    }

    /// Whether `signature` of `message` is a known one of `key`.
    fn verifies(&self, key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        self.signed.iter().any(|known| {
            let first = hex(known.signature);
            key == hex(known.public_key)
                && message == known.message
                && (signature == first || signature == self.other_signature(&first))
        })
    }

    /// The bytes of a private key, of `Z` and of half a signature.
    fn secret_len(&self) -> usize {
        self.order.len() / 2
    }

    fn public_len(&self) -> usize {
        self.signed[0].public_key.len() / 2
    }

    /// Whether `signature` holds two numbers from 1 to one less than the
    /// group order.
    fn in_range(&self, signature: &[u8]) -> bool {
        let order = hex(self.order);
        signature
            .chunks_exact(self.secret_len())
            .all(|half| half < order.as_slice() && half.iter().any(|&b| b != 0))
    }
}

struct Key {
    curve: usize,
    h: *mut c_void,
    public_key: Vec<u8>,
}

struct State {
    arena: Vec<u8>,
    /// An instantiated `OxiDrbg`.
    drbg: *mut c_void,
    /// An instantiated one of 128 bits of strength, too few for P-384.
    weak: *mut c_void,
    /// One that was never instantiated.
    idle: *mut c_void,
    /// An `OxiHmacDrbgSha256`, which the retired functions take.
    typed: *mut c_void,
    keys: Vec<Key>,
    costly: usize,
}

/// The range of the live handle `h`, which the call writes.
fn handle_range(h: *mut c_void) -> Arg {
    Arg::in_handle(h, 0, handle_extent(h, SHORTEST_HANDLE))
}

/// Checks that the live handle `h` holds the bytes `before`, which
/// [`handle_bytes`] read, after a call that must leave it alone.
fn check_unchanged(what: &str, on: &str, h: *mut c_void, before: &[u8]) {
    assert!(
        handle_bytes(h, SHORTEST_HANDLE) == before,
        "{what} ({on}) changed a handle it must leave alone"
    );
}

impl State {
    fn new() -> Self {
        let made = |new: unsafe extern "C" fn(*mut *mut c_void) -> c_int| {
            let mut h = ptr::null_mut();
            // SAFETY: `h` is valid for a write of one pointer.
            expect_eq("a DRBG constructor", "", unsafe { new(&raw mut h) }, OK);
            h
        };
        let drbg = made(oxi_hmac_drbg_sha256_new_rbg);
        let weak = made(oxi_ctr_drbg_aes128_new_rbg);
        let seed: [u8; 256] = core::array::from_fn(|i| i as u8);
        // SAFETY: `seed` is valid for its length.
        unsafe { oxi_test_set_seed_stream(seed.as_ptr(), seed.len()) };
        for h in [drbg, weak] {
            // SAFETY: `h` is live, and NULL with a length of 0 is a documented
            // personalization string.
            let rc = unsafe { oxi_drbg_instantiate(h, ptr::null(), 0) };
            expect_eq("oxi_drbg_instantiate", "", rc, OK);
        }
        Self {
            arena: vec![SENTINEL; ARENA],
            drbg,
            weak,
            idle: made(oxi_hmac_drbg_sha256_new_rbg),
            typed: made(oxi_hmac_drbg_sha256_new),
            keys: Vec::new(),
            costly: 0,
        }
    }

    /// Generates a key, and gives it to `keys` when the call succeeds.
    fn generate(&mut self, input: &mut Input<'_>) {
        if self.keys.len() == MAX_KEYS {
            return;
        }
        let curve = usize::from(input.byte()) % CURVES.len();
        let c = &CURVES[curve];
        let (drbg, held) = match input.byte() % 8 {
            0 => (ptr::null_mut(), false),
            1 => (self.idle, false),
            2 => (self.drbg, true),
            3 => (self.weak, false),
            _ => (self.drbg, false),
        };
        let unwritten = vec![SENTINEL; c.public_len()];
        let public_key = place(input, &mut self.arena, drbg, &unwritten);
        let unwritten = UNTOUCHED.addr().to_ne_bytes();
        let slot = place(input, &mut self.arena, drbg, &unwritten);
        let range = if drbg.is_null() {
            Arg::null(1)
        } else {
            handle_range(drbg)
        };
        let ranges = [
            (&range, Use::Writes),
            (&public_key, Use::Writes),
            (&slot, Use::Writes),
        ];
        let want = refusal(&ranges).unwrap_or(if held {
            BUSY
        } else if drbg == self.idle {
            UNINSTANTIATED
        } else if drbg == self.weak && c.name == "P-384" {
            RBG_TOO_WEAK
        } else {
            OK
        });
        let args = [&public_key, &slot];
        let before = Before::of(&self.arena, &args);
        if held {
            // SAFETY: `drbg` is live, and this thread holds and releases it.
            unsafe { oxi_test_hold_busy(drbg, 1) };
        }
        let state = handle_bytes(drbg, SHORTEST_HANDLE);
        // SAFETY: `drbg` is NULL or live. Each other pointer is valid for the
        // write, or a range the function refuses before it writes.
        let rc = unsafe { (c.generate)(drbg, public_key.ptr, slot.ptr.cast()) };
        if want != OK {
            check_unchanged("key generation", c.name, drbg, &state);
        }
        if held {
            // SAFETY: as above.
            unsafe { oxi_test_hold_busy(drbg, 0) };
        }
        expect_eq("key generation", c.name, rc, want);
        before.check("key generation", &self.arena, &args, &[rc == OK; 2]);
        if rc == OK {
            self.costly += 1;
            let h = slot.contents(&self.arena);
            self.keys.push(Key {
                curve,
                h: ptr::with_exposed_provenance_mut(usize::from_ne_bytes(h.try_into().unwrap())),
                public_key: public_key.contents(&self.arena),
            });
        }
    }

    /// The pointer to `h` that a shared-secret call takes, aligned as its
    /// contract requires.
    fn key_slot(&mut self, input: &mut Input<'_>, h: *mut c_void) -> Arg {
        let bytes = h.expose_provenance().to_ne_bytes();
        let slot = match input.byte() % 16 {
            0 => Arg::null(bytes.len()),
            1..=6 => {
                let off = usize::from(input.byte() % 64) * 8;
                self.arena[off..off + bytes.len()].copy_from_slice(&bytes);
                Arg::arena(&mut self.arena, off, bytes.len())
            }
            _ => Arg::fresh(bytes.to_vec()),
        };
        assert!(slot.ptr.cast::<*mut c_void>().is_aligned());
        slot
    }

    /// Calls a curve's shared-secret function on a key of its own, one of the
    /// other curve, or none.
    fn shared_secret(&mut self, input: &mut Input<'_>) {
        let c = &CURVES[usize::from(input.byte()) % CURVES.len()];
        let key = if self.keys.is_empty() || input.one_in(16) {
            None
        } else {
            Some(usize::from(input.byte()) % self.keys.len())
        };
        let h = key.map_or(ptr::null_mut(), |i| self.keys[i].h);
        let own = key.is_some_and(|i| CURVES[self.keys[i].curve].name == c.name);
        // The key's own public key, or another of the curve, and then changed
        // or not.
        let valid = match key {
            Some(i) if own && input.one_in(2) => self.keys[i].public_key.clone(),
            _ => c.some_key(input, &c.signed[0], None),
        };
        let peer = varied(input, valid);
        let secret = place(input, &mut self.arena, h, &vec![SENTINEL; c.secret_len()]);
        let peer = place(input, &mut self.arena, h, &peer);
        let slot = self.key_slot(input, h);

        let mut consumed = false;
        let mut computed = false;
        let want = if slot.ptr.is_null() || h.is_null() {
            NULL_POINTER
        } else if !own {
            INVALID_INPUT
        } else {
            consumed = true;
            let handle = handle_range(h);
            refusal(&[
                (&slot, Use::Writes),
                (&handle, Use::Writes),
                (&peer, Use::Reads),
                (&secret, Use::Writes),
            ])
            .unwrap_or_else(|| {
                computed = c.is_public_key(&peer.contents(&self.arena));
                if computed { OK } else { INVALID_INPUT }
            })
        };
        let args = [&slot, &peer, &secret];
        let before = Before::of(&self.arena, &args);
        let state = handle_bytes(h, SHORTEST_HANDLE);
        // SAFETY: `slot` is NULL or an aligned pointer to NULL or a live key.
        // `peer` and `secret` are valid for the curve's lengths, or ranges the
        // function refuses before it reads or writes them.
        let (rc, freed) =
            released(|| unsafe { (c.shared_secret)(slot.ptr.cast(), peer.ptr, secret.ptr) });
        expect_eq("a shared secret", c.name, rc, want);
        before.check(
            "a shared secret",
            &self.arena,
            &args,
            &[consumed, false, rc == OK],
        );
        assert_eq!(
            freed,
            if consumed { 1 } else { -1 },
            "a shared secret ({}) that returned {rc}: 1 is a handle freed with every byte zero, \
             -1 one left live",
            c.name
        );
        self.costly += usize::from(computed);
        if rc == OK {
            let z = secret.contents(&self.arena);
            assert_ne!(z, vec![SENTINEL; c.secret_len()], "no secret was written");
        }
        if consumed {
            let left = slot.contents(&self.arena);
            assert_eq!(left, [0; 8], "the key's pointer is not NULL");
            self.keys.swap_remove(key.unwrap());
        } else {
            check_unchanged("a shared secret", c.name, h, &state);
        }
    }

    /// Computes the secret of two keys of one curve from both sides.
    fn agree(&mut self, input: &mut Input<'_>) {
        let c = &CURVES[usize::from(input.byte()) % CURVES.len()];
        let pair: Vec<usize> = (0..self.keys.len())
            .filter(|&i| CURVES[self.keys[i].curve].name == c.name)
            .take(2)
            .collect();
        let &[first, second] = pair.as_slice() else {
            return;
        };
        // The later one first, so that the other's index stays.
        let b = self.keys.swap_remove(second);
        let a = self.keys.swap_remove(first);
        let secret = |mut h: *mut c_void, peer: &[u8]| {
            let mut z = vec![SENTINEL; c.secret_len()];
            // SAFETY: `h` is a local that holds a live key, `peer` is a whole
            // public key and `z` has the length of the secret.
            let rc = unsafe { (c.shared_secret)(&raw mut h, peer.as_ptr(), z.as_mut_ptr()) };
            expect_eq("a shared secret", c.name, rc, OK);
            assert_ne!(z, vec![SENTINEL; c.secret_len()], "no secret was written");
            z
        };
        assert_eq!(
            secret(a.h, &b.public_key),
            secret(b.h, &a.public_key),
            "two {} keys do not agree",
            c.name
        );
        self.costly += 2;
    }

    /// Calls a curve's free function on a key of its own, one of the other
    /// curve, or NULL.
    fn free(&mut self, input: &mut Input<'_>) {
        let c = &CURVES[usize::from(input.byte()) % CURVES.len()];
        if self.keys.is_empty() || input.one_in(8) {
            // SAFETY: NULL is a documented argument.
            let freed = unsafe { freed_bytes_zero(c.free, ptr::null_mut()) };
            assert_eq!(freed, -1, "a free of NULL released a handle");
            return;
        }
        let i = usize::from(input.byte()) % self.keys.len();
        let own = CURVES[self.keys[i].curve].name == c.name;
        let h = self.keys[i].h;
        let state = handle_bytes(h, SHORTEST_HANDLE);
        // SAFETY: the key is live.
        let freed = unsafe { freed_bytes_zero(c.free, h) };
        assert_eq!(freed, if own { 1 } else { -1 }, "a {} free", c.name);
        if own {
            self.keys.swap_remove(i);
        } else {
            check_unchanged("a free", c.name, h, &state);
        }
    }

    /// Calls a retired function, which reads and writes nothing.
    fn retired(&mut self, input: &mut Input<'_>, shared: bool) {
        let c = &CURVES[usize::from(input.byte()) % CURVES.len()];
        let none = ptr::null_mut();
        let secret = vec![SENTINEL; c.secret_len()];
        let public_key = vec![SENTINEL; c.public_len()];
        let state = handle_bytes(self.typed, SHORTEST_HANDLE);
        let (rc, want, args, before);
        if shared {
            let d = place(input, &mut self.arena, none, &secret);
            let peer = place(input, &mut self.arena, none, &public_key);
            let out = place(input, &mut self.arena, none, &secret);
            want = refusal(&[(&d, Use::Reads), (&peer, Use::Reads), (&out, Use::Writes)]);
            args = [d, peer, out];
            before = Before::of(&self.arena, &args.each_ref());
            // SAFETY: the function reads and writes nothing.
            rc = unsafe { (c.retired_shared)(args[0].ptr, args[1].ptr, args[2].ptr) };
        } else {
            let drbg = if input.one_in(8) {
                Arg::null(1)
            } else {
                handle_range(self.typed)
            };
            let d = place(input, &mut self.arena, drbg.ptr.cast(), &secret);
            let out = place(input, &mut self.arena, drbg.ptr.cast(), &public_key);
            want = refusal(&[(&drbg, Use::Writes), (&d, Use::Writes), (&out, Use::Writes)]);
            args = [drbg, d, out];
            before = Before::of(&self.arena, &args.each_ref());
            // SAFETY: the function reads and writes nothing.
            rc = unsafe { (c.retired_generate)(args[0].ptr.cast(), args[1].ptr, args[2].ptr) };
        }
        let want = want.unwrap_or(ALGORITHM_RESTRICTED);
        expect_eq("a retired function", c.name, rc, want);
        let args = args.each_ref();
        before.check("a retired function", &self.arena, &args, &[false; 3]);
        check_unchanged("a retired function", c.name, self.typed, &state);
    }

    fn verify(&mut self, input: &mut Input<'_>) {
        let c = &CURVES[usize::from(input.byte()) % CURVES.len()];
        let none = ptr::null_mut();
        let known = &c.signed[usize::from(input.one_in(4))];
        let live = self.keys.iter().find(|k| CURVES[k.curve].name == c.name);
        let key = c.some_key(input, known, live);
        let key = varied(input, key);
        let key = place(input, &mut self.arena, none, &key);
        let mut sig = hex(known.signature);
        if input.one_in(4) {
            sig = c.other_signature(&sig);
        }
        let sig = varied(input, sig);
        let sig = place(input, &mut self.arena, none, &sig);
        let mut msg = match input.byte() % 4 {
            0 => {
                let len = usize::from(input.byte());
                place(input, &mut self.arena, none, &vec![0x5a; len])
            }
            1 => {
                // Never the empty message, which has no byte to change.
                let changed = varied(input, c.signed[0].message.to_vec());
                place(input, &mut self.arena, none, &changed)
            }
            _ => place(input, &mut self.arena, none, known.message),
        };
        if input.one_in(16) {
            msg = too_long(input, &mut self.arena);
        }
        // The arguments may share bytes, so what they hold is read here.
        let held = [&key, &sig, &msg].map(|a| a.contents(&self.arena));
        let mut computed = false;
        let want = refusal(&[
            (&key, Use::Reads),
            (&sig, Use::Reads),
            (&msg, Use::ReadsOptional),
        ])
        .unwrap_or_else(|| {
            if !c.is_public_key(&held[0]) || !c.in_range(&held[1]) {
                return INVALID_INPUT;
            }
            computed = true;
            if c.verifies(&held[0], &held[2], &held[1]) {
                OK
            } else {
                TAG_MISMATCH
            }
        });
        let args = [&key, &sig, &msg];
        let before = Before::of(&self.arena, &args);
        // SAFETY: each pointer is valid for the read, or a range the function
        // refuses before it reads it.
        let rc = unsafe { (c.verify)(key.ptr, msg.ptr, msg.len, sig.ptr) };
        expect_eq("a verification", c.name, rc, want);
        before.check("a verification", &self.arena, &args, &[false; 3]);
        self.costly += usize::from(computed);
    }

    /// Releases every handle, each of whose bytes must then be zero.
    fn finish(self) {
        let keys = self.keys.iter().map(|k| (CURVES[k.curve].free, k.h));
        let drbgs: [(FreeFn, *mut c_void); 4] = [
            (oxi_drbg_free, self.drbg),
            (oxi_drbg_free, self.weak),
            (oxi_drbg_free, self.idle),
            (oxi_hmac_drbg_sha256_free, self.typed),
        ];
        for (free, h) in keys.chain(drbgs) {
            // SAFETY: the handle is live and of the type `free` takes.
            let zero = unsafe { freed_bytes_zero(free, h) };
            assert_eq!(zero, 1, "a handle at the end");
        }
        assert!(operational(), "the module left its operational state");
    }
}

fuzz_target!(
    init: initialise(),
    |data: &[u8]| {
        let mut input = Input { data };
        let mut state = State::new();
        for _ in 0..MAX_OPS {
            if input.is_empty() || state.costly >= MAX_COSTLY {
                break;
            }
            match input.byte() % 10 {
                0..=2 => state.generate(&mut input),
                3 | 4 => state.shared_secret(&mut input),
                5 => state.agree(&mut input),
                6 => state.free(&mut input),
                7 => state.retired(&mut input, true),
                8 => state.retired(&mut input, false),
                _ => state.verify(&mut input),
            }
        }
        state.finish();
    }
);
