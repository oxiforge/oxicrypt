//! Each handle is freed when dropped, and that of an ECDH key also when a
//! shared-secret call ends it.
//!
//! The library allocates a handle with the process's C allocator, which this
//! test reads through glibc's `mallinfo2` (glibc 2.33 and later). Handles
//! that are kept alive must show up in the count (the positive control);
//! handles that are dropped must not remain in it. That no handle is freed
//! twice is unproven: a second free is undefined behaviour, and the count
//! does not show that there is none.
//!
//! `mallinfo2` is looked up at run time, so on an older glibc, and on every
//! other target, the test prints why it did not run instead of failing to
//! link.

#![cfg(oxicrypt_lib)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::arithmetic_side_effects, clippy::cast_possible_wrap)]
#![allow(clippy::print_stderr)]

mod common;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod census {
    use core::ffi::{c_char, c_void};

    /// `struct mallinfo2` from `<malloc.h>`.
    #[repr(C)]
    #[allow(clippy::struct_field_names, dead_code)]
    pub(crate) struct Mallinfo2 {
        arena: usize,
        ordblks: usize,
        smblks: usize,
        hblks: usize,
        pub(crate) hblkhd: usize,
        usmblks: usize,
        fsmblks: usize,
        pub(crate) uordblks: usize,
        fordblks: usize,
        keepcost: usize,
    }

    pub(crate) type Mallinfo2Fn = unsafe extern "C" fn() -> Mallinfo2;

    #[link(name = "dl")]
    unsafe extern "C" {
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    }

    unsafe extern "C" {
        fn gnu_get_libc_version() -> *const c_char;
    }

    /// Whether this glibc is 2.33 or later, and so must have `mallinfo2`.
    pub(crate) fn has_mallinfo2() -> bool {
        // SAFETY: glibc returns a static NUL-terminated version string.
        let version = unsafe { core::ffi::CStr::from_ptr(gnu_get_libc_version()) };
        let mut parts = version.to_str().unwrap_or("0.0").split('.');
        let major: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        let minor: u32 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
        (major, minor) >= (2, 33)
    }

    /// The process's definition of `name`, if it has one. `RTLD_DEFAULT` is
    /// the null handle on glibc.
    pub(crate) fn lookup(name: &core::ffi::CStr) -> Option<Mallinfo2Fn> {
        // SAFETY: `dlsym` with `RTLD_DEFAULT` and a NUL-terminated name.
        let ptr = unsafe { dlsym(core::ptr::null_mut(), name.as_ptr()) };
        if ptr.is_null() {
            None
        } else {
            // SAFETY: the symbol is glibc's `mallinfo2`, whose type this is.
            Some(unsafe { core::mem::transmute::<*mut c_void, Mallinfo2Fn>(ptr) })
        }
    }

    /// Bytes the C allocator has handed out and not taken back, in every
    /// arena.
    pub(crate) fn in_use(mallinfo2: Mallinfo2Fn) -> isize {
        // SAFETY: glibc's `mallinfo2` takes no arguments and returns the
        // structure by value.
        let info = unsafe { mallinfo2() };
        (info.uordblks + info.hblkhd) as isize
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn the_census_lookup_reports_a_missing_function() {
    assert!(census::lookup(c"oxicrypt_no_such_function").is_none());
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
#[test]
fn handles_are_freed_when_dropped() {
    eprintln!("skipped: the handle census needs glibc's mallinfo2, which this target lacks");
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
const N: usize = 2_000;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn handles_are_freed_when_dropped() {
    let Some(mallinfo2) = census::lookup(c"mallinfo2") else {
        assert!(
            !census::has_mallinfo2(),
            "glibc 2.33 or later, but mallinfo2 was not found"
        );
        eprintln!("skipped: this glibc has no mallinfo2 (glibc 2.33 and later have it)");
        return;
    };
    let in_use = || census::in_use(mallinfo2);
    let m = common::init(oxicrypt::Profile::Cnsa2).unwrap();
    // Warm up anything allocated once per process.
    drop(m.aes_gcm_key(&[1; 32]).unwrap());
    drop(m.drbg(oxicrypt::DrbgKind::HmacSha512).unwrap());

    let before = in_use();
    let kept: Vec<_> = (0..N)
        .map(|_| {
            (
                m.aes_gcm_key(&[2; 32]).unwrap(),
                m.drbg(oxicrypt::DrbgKind::HmacSha512).unwrap(),
            )
        })
        .collect();
    let alive = in_use() - before;
    // Positive control: N live pairs hold at least the AES key schedules,
    // 240 bytes each.
    assert!(
        alive >= (N * 240) as isize,
        "the census does not see the library's handles: {alive} bytes for {N} pairs"
    );

    drop(kept);
    for _ in 0..N {
        drop(m.aes_gcm_key(&[3; 32]).unwrap());
        drop(m.drbg(oxicrypt::DrbgKind::HmacSha512).unwrap());
    }
    let leaked = in_use() - before;
    assert!(
        leaked < (N * 16) as isize,
        "{leaked} bytes still allocated after dropping every handle (alive: {alive})"
    );
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn hash_family_drop() {
    common::run_in_child("hash_family_drop_child");
}

/// A missed free of one of the `N` handles of `new` leaves its allocation. A
/// handle prints `type_name` and nothing else.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn one_free_each<T: core::fmt::Debug>(
    in_use: impl Fn() -> isize,
    name: &str,
    type_name: &str,
    new: impl FnMut() -> T,
) {
    one_free_each_of(N, in_use, name, type_name, new, drop);
}

/// [`one_free_each`] for `count` handles, each of which `end` takes.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn one_free_each_of<T: core::fmt::Debug>(
    count: usize,
    in_use: impl Fn() -> isize,
    name: &str,
    type_name: &str,
    mut new: impl FnMut() -> T,
    end: impl Fn(T),
) {
    assert_eq!(format!("{:?}", new()), type_name, "{name}");
    // A first round fills glibc's per-thread cache, whose freed blocks the
    // census counts as in use.
    let mut kept: Vec<T> = (0..count).map(|_| new()).collect();
    kept.drain(..).for_each(&end);
    let before = in_use();
    kept.extend((0..count).map(|_| new()));
    let alive = in_use() - before;
    // Positive control: a handle holds at least the 28 bytes of the shortest
    // digest.
    assert!(
        alive >= (count * 28) as isize,
        "{name}: the census does not see the handles: {alive} bytes for {count}"
    );
    kept.drain(..).for_each(&end);
    let leaked = in_use() - before;
    assert!(
        leaked * (count as isize) < alive,
        "{name}: {leaked} bytes still allocated after the end of {count} handles of {alive} bytes"
    );
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn ecdh_keys_are_freed_however_they_end() {
    common::run_in_child("ecdh_keys_are_freed_however_they_end_child");
}

/// A key dropped unused, one that gave a shared secret and one whose peer
/// key was refused.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[ignore = "run by ecdh_keys_are_freed_however_they_end in a process where no other test allocates"]
fn ecdh_keys_are_freed_however_they_end_child() {
    /// Fewer than [`N`]: each key costs a key generation and its self-test.
    const KEYS: usize = 200;

    let Some(mallinfo2) = census::lookup(c"mallinfo2") else {
        assert!(
            !census::has_mallinfo2(),
            "glibc 2.33 or later, but mallinfo2 was not found"
        );
        eprintln!("skipped: this glibc has no mallinfo2 (glibc 2.33 and later have it)");
        return;
    };
    let in_use = || census::in_use(mallinfo2);
    let m = common::init(oxicrypt::Profile::Unrestricted).unwrap();
    let mut drbg = m.drbg(oxicrypt::DrbgKind::HmacSha384).unwrap();
    drbg.instantiate(b"").unwrap();
    let peer = m.ecdh_p256_generate(&mut drbg).unwrap().1;
    for (name, peer) in [
        ("P-256, not used", None),
        ("P-256, used", Some((peer, true))),
        ("P-256, refused", Some(([0; 65], false))),
    ] {
        let new = || m.ecdh_p256_generate(&mut drbg).unwrap().0;
        one_free_each_of(KEYS, in_use, name, "EcdhP256PrivateKey", new, |key| {
            if let Some((peer, serves)) = &peer {
                assert_eq!(key.ecdh_shared_secret(peer).is_ok(), *serves);
            }
        });
    }
    let peer = m.ecdh_p384_generate(&mut drbg).unwrap().1;
    for (name, peer) in [
        ("P-384, not used", None),
        ("P-384, used", Some((peer, true))),
        ("P-384, refused", Some(([0; 97], false))),
    ] {
        let new = || m.ecdh_p384_generate(&mut drbg).unwrap().0;
        one_free_each_of(KEYS, in_use, name, "EcdhP384PrivateKey", new, |key| {
            if let Some((peer, serves)) = &peer {
                assert_eq!(key.ecdh_shared_secret(peer).is_ok(), *serves);
            }
        });
    }
}

/// Each of the 19 constructors' handles, fed a secret and dropped: every
/// one's memory comes back, and none printed the secret.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
#[ignore = "run by hash_family_drop in a process initialised unrestricted, where no other test allocates"]
fn hash_family_drop_child() {
    use common::hash_family::{DIGESTS, MACS, XOFS};
    const SECRET: [u8; 200] = [0xC7; 200];

    let Some(mallinfo2) = census::lookup(c"mallinfo2") else {
        assert!(
            !census::has_mallinfo2(),
            "glibc 2.33 or later, but mallinfo2 was not found"
        );
        eprintln!("skipped: this glibc has no mallinfo2 (glibc 2.33 and later have it)");
        return;
    };
    let in_use = || census::in_use(mallinfo2);
    let m = common::init(oxicrypt::Profile::Unrestricted).unwrap();
    for row in &DIGESTS {
        one_free_each(in_use, row.name, "Hash", || {
            let mut hash = m.hash(row.kind).unwrap();
            hash.update(&SECRET).unwrap();
            hash
        });
    }
    for row in &MACS {
        one_free_each(in_use, row.name, "Hmac", || {
            let mut hmac = m.hmac(row.kind, &SECRET).unwrap();
            hmac.update(&SECRET).unwrap();
            hmac
        });
    }
    for row in &XOFS {
        one_free_each(in_use, row.name, "Shake", || {
            let mut shake = m.shake(row.kind).unwrap();
            shake.update(&SECRET).unwrap();
            shake.squeeze(&mut [0; 7]).unwrap();
            shake
        });
    }
}
