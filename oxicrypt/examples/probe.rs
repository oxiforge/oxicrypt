//! Initialises the library in one of several shapes and prints each result,
//! one line per initialisation. The crate's control tests run it against
//! modified and unsigned libraries through the loader's environment, which
//! overrides the run-time search path the crate's build gives its own
//! targets.
//!
//! ```text
//! probe init <profile>...              Module::init with each profile in turn
//! probe c-first <profile> <profile>... oxi_init called directly, as a C
//!                                      caller would, then Module::init
//! probe threads <profile> <profile>    Module::init on two threads at once
//! probe services <profile>             Module::init, then is_operational and
//!                                      one AES-256-GCM encryption
//! probe drbg-over-long <profile>       Module::init, then one DRBG generate
//!                                      one byte over the request bound on
//!                                      a handle never instantiated
//! probe aes-sizes <profile>            Module::init, then each AES method
//!                                      that takes an output, tag or MAC
//!                                      slice, with one of a wrong size
//! probe aes-empty-keys <profile>       Module::init, then each AES key
//!                                      constructor with an empty key
//! probe aes-vec-forms <profile>        Module::init, then aes_gcm_seal_vec
//!                                      and aes_gcm_open_vec, each result
//!                                      dropped before the next line
//! probe implementations <profile>      Module::init, then each entry of
//!                                      Module::implementations
//! ```
//!
//! A profile is a C ABI code, or `u<code>` for `Profile::Unknown(code)`.
//! Each `init` line names the requested profile and, on a refusal, the error code,
//! the integrity indicator and whether the library supplied detail text.
//! Exit status 0 when the last initialisation succeeded (for `threads`, when
//! exactly one did) and every step after it could be set up, 2 when the
//! example was built without the library, else 1.

#![allow(clippy::print_stdout)]

use std::process::ExitCode;

#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn parse(arg: &str) -> Option<oxicrypt::Profile> {
    match arg.strip_prefix('u') {
        Some(code) => code.parse().ok().map(oxicrypt::Profile::Unknown),
        None => arg.parse().ok().map(oxicrypt::Profile::from_code),
    }
}

#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn init(profile: oxicrypt::Profile) -> bool {
    init_module(profile).is_some()
}

#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn init_module(profile: oxicrypt::Profile) -> Option<oxicrypt::Module> {
    use oxicrypt::Module;
    #[cfg(oxicrypt_pinned)]
    let result = Module::init(profile);
    #[cfg(not(oxicrypt_pinned))]
    let result = Module::init_unpinned(profile);
    match result {
        Ok(module) => {
            println!("init {profile:?}: ok");
            Some(module)
        }
        Err(e) => {
            let detail = match e.detail {
                Ok(Some(_)) => "some",
                Ok(None) => "none",
                Err(_) => "unreadable",
            };
            println!(
                "init {profile:?}: err code={:?} integrity={:?} detail={detail}",
                e.code, e.integrity
            );
            None
        }
    }
}

/// After a successful initialisation: the live operational state, then an
/// AES-256-GCM encryption under an HMAC_DRBG-SHA-512 into a buffer filled
/// with 0xAA, and what the buffer holds after it.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn services(profile: oxicrypt::Profile) -> bool {
    let Some(module) = init_module(profile) else {
        return false;
    };
    println!("is_operational: {}", module.is_operational());
    let Ok(key) = module.aes_gcm_key(&[7; 32]) else {
        println!("aes_gcm_key: failed");
        return false;
    };
    let Ok(mut drbg) = module.drbg(oxicrypt::DrbgKind::HmacSha512) else {
        println!("drbg: failed");
        return false;
    };
    if drbg.instantiate(b"probe").is_err() {
        println!("drbg instantiate: failed");
        return false;
    }
    let mut out = [0xAAu8; 16];
    let result = module.aes_gcm_seal(&key, &mut drbg, b"", &[2; 16], &mut out);
    let held = if out.iter().all(|b| *b == 0) {
        "zeroed"
    } else if out.iter().all(|b| *b == 0xAA) {
        "untouched"
    } else {
        "written"
    };
    println!(
        "encrypt: {} output={held}",
        if result.is_ok() { "ok" } else { "err" }
    );
    if let Err(e) = result {
        println!("encrypt error: {e:?}");
    }
    true
}

/// After a successful initialisation: a generate of one byte more than
/// `HMAC_DRBG_MAX_REQUEST_LEN` from a new HMAC_DRBG-SHA-512 handle, into a
/// buffer filled with 0xAA, the error it returns and what the buffer holds
/// after it.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn drbg_over_long(profile: oxicrypt::Profile) -> bool {
    let Some(module) = init_module(profile) else {
        return false;
    };
    let Ok(mut drbg) = module.drbg(oxicrypt::DrbgKind::HmacSha512) else {
        println!("drbg: failed");
        return false;
    };
    let mut out = vec![0xAAu8; oxicrypt::HMAC_DRBG_MAX_REQUEST_LEN + 1];
    let result = drbg.generate(&[], &mut out);
    let held = if out.iter().all(|b| *b == 0) {
        "zeroed"
    } else {
        "not zeroed"
    };
    match result {
        Ok(()) => println!("generate: ok output={held}"),
        Err(e) => println!("generate: err {e:?} output={held}"),
    }
    true
}

/// Calls `call` with a buffer of `len` bytes of 0xAA and prints the error it
/// returns under `name`, and what the buffer holds after it.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn refused(name: &str, len: usize, call: impl FnOnce(&mut [u8]) -> Result<(), oxicrypt::Error>) {
    let mut out = vec![0xAAu8; len];
    let result = call(&mut out);
    let held = if out.is_empty() {
        "none"
    } else if out.iter().all(|b| *b == 0) {
        "zeroed"
    } else {
        "not zeroed"
    };
    match result {
        Ok(()) => println!("{name}: ok output={held}"),
        Err(e) => println!("{name}: {e:?} output={held}"),
    }
}

/// After a successful initialisation: each AES method that takes an output,
/// tag or MAC slice, called with one that is a byte too short, and two of
/// them, the CCM seal and the KW wrap, also
/// with one that is a byte too long. A method with two such slices is called
/// once for each. For the CCM seal the buffer reported on holds both outputs.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn aes_sizes(profile: oxicrypt::Profile) -> Result<bool, oxicrypt::Error> {
    let Some(m) = init_module(profile) else {
        return Ok(false);
    };
    let gcm = m.aes_gcm_key(&[1; 32])?;
    let ccm = m.aes_ccm_key(&[2; 32], 16)?;
    let cbc = m.aes_cbc_key(&[3; 32])?;
    let ctr = m.aes_ctr_key(&[4; 32])?;
    let xts = m.aes_xts_key(&[[9; 32], [10; 32]].concat(), 16)?;
    let kw = m.aes_kw_key(&[5; 32])?;
    let cmac = m.aes_cmac_key(&[6; 32], 16)?;
    let mut drbg = m.drbg(oxicrypt::DrbgKind::HmacSha512)?;
    let block = [7u8; 16];
    let nonce = [8u8; 12];

    refused("aes_gcm_seal", 15, |out| {
        m.aes_gcm_seal(&gcm, &mut drbg, &[], &block, out).map(drop)
    });
    refused("aes_gcm_open", 15, |out| {
        m.aes_gcm_open(&gcm, &nonce, &[], &block, &block, out)
    });
    refused("aes_ccm_seal ciphertext", 31, |out| {
        let (ciphertext, tag) = out.split_at_mut(15);
        m.aes_ccm_seal(&ccm, &nonce, &[], &block, ciphertext, tag)
    });
    refused("aes_ccm_seal tag", 31, |out| {
        let (ciphertext, tag) = out.split_at_mut(16);
        m.aes_ccm_seal(&ccm, &nonce, &[], &block, ciphertext, tag)
    });
    refused("aes_ccm_seal long ciphertext", 33, |out| {
        let (ciphertext, tag) = out.split_at_mut(17);
        m.aes_ccm_seal(&ccm, &nonce, &[], &block, ciphertext, tag)
    });
    refused("aes_ccm_seal long tag", 33, |out| {
        let (ciphertext, tag) = out.split_at_mut(16);
        m.aes_ccm_seal(&ccm, &nonce, &[], &block, ciphertext, tag)
    });
    refused("aes_ccm_open plaintext", 15, |out| {
        m.aes_ccm_open(&ccm, &nonce, &[], &block, &block, out)
    });
    refused("aes_ccm_open tag", 16, |out| {
        m.aes_ccm_open(&ccm, &nonce, &[], &block, &[0; 15], out)
    });
    refused("aes_cbc_encrypt", 15, |out| {
        m.aes_cbc_encrypt(&cbc, &block, &block, out)
    });
    refused("aes_cbc_decrypt", 15, |out| {
        m.aes_cbc_decrypt(&cbc, &block, &block, out)
    });
    refused("aes_ctr", 15, |out| m.aes_ctr(&ctr, &block, &block, out));
    refused("aes_xts_encrypt", 15, |out| {
        m.aes_xts_encrypt(&xts, 1, &block, out)
    });
    refused("aes_xts_decrypt", 15, |out| {
        m.aes_xts_decrypt(&xts, 1, &block, out)
    });
    refused("aes_kw_wrap", 23, |out| m.aes_kw_wrap(&kw, &block, out));
    refused("aes_kw_wrap long", 25, |out| {
        m.aes_kw_wrap(&kw, &block, out)
    });
    refused("aes_kw_unwrap", 15, |out| {
        m.aes_kw_unwrap(&kw, &[0; 24], out)
    });
    refused("aes_kw_wrap_inverse", 23, |out| {
        m.aes_kw_wrap_inverse(&kw, &block, out)
    });
    refused("aes_kw_unwrap_inverse", 15, |out| {
        m.aes_kw_unwrap_inverse(&kw, &[0; 24], out)
    });

    // A KWP unwrap reports its integrity check ahead of a short output, so each
    // is given a true wrap. Where the wrap is refused, so is the unwrap.
    let (mut wrapped, mut wrapped_inverse) = ([0u8; 24], [0u8; 24]);
    let _ = m.aes_kwp_wrap(&kw, &block, &mut wrapped);
    let _ = m.aes_kwp_wrap_inverse(&kw, &block, &mut wrapped_inverse);
    refused("aes_kwp_wrap", 23, |out| {
        m.aes_kwp_wrap(&kw, &block, out).map(drop)
    });
    refused("aes_kwp_unwrap", 15, |out| {
        m.aes_kwp_unwrap(&kw, &wrapped, out).map(drop)
    });
    refused("aes_kwp_wrap_inverse", 23, |out| {
        m.aes_kwp_wrap_inverse(&kw, &block, out).map(drop)
    });
    refused("aes_kwp_unwrap_inverse", 15, |out| {
        m.aes_kwp_unwrap_inverse(&kw, &wrapped_inverse, out)
            .map(drop)
    });

    refused("aes_cmac", 15, |out| m.aes_cmac(&cmac, &block, out));
    refused("aes_cmac_verify", 0, |_| {
        m.aes_cmac_verify(&cmac, &block, &[0; 15])
    });
    tls_record_sizes(m)?;
    Ok(true)
}

/// The part of [`aes_sizes`] for the seal and open of a TLS record, each
/// called with an output one byte too short.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn tls_record_sizes(m: oxicrypt::Module) -> Result<(), oxicrypt::Error> {
    let (block, nonce) = ([7u8; 16], [8u8; 12]);
    // Each record is refused before its tag is checked, so it holds no true
    // one: a header of its right length, then zero bytes.
    let mut seal13 = m.aes_tls13_seal_key(&[11; 32], &nonce)?;
    let mut open13 = m.aes_tls13_open_key(&[11; 32], &nonce, 0)?;
    let mut record13 = [0u8; 38];
    record13[..5].copy_from_slice(&[23, 3, 3, 0, 33]);
    refused("aes_tls13_seal", 37, |out| {
        m.aes_tls13_seal(&mut seal13, 23, &block, 0, out).map(drop)
    });
    refused("aes_tls13_open", 16, |out| {
        m.aes_tls13_open(&mut open13, &record13, out).map(drop)
    });
    let mut seal12 = m.aes_tls12_seal_key(&[12; 32], &[13; 4])?;
    let mut open12 = m.aes_tls12_open_key(&[12; 32], &[13; 4])?;
    let mut record12 = [0u8; 45];
    record12[..5].copy_from_slice(&[23, 3, 3, 0, 40]);
    refused("aes_tls12_seal", 44, |out| {
        m.aes_tls12_seal(&mut seal12, 23, &block, out).map(drop)
    });
    refused("aes_tls12_open", 15, |out| {
        m.aes_tls12_open(&mut open12, &record12, out).map(drop)
    });
    Ok(())
}

/// After a successful initialisation: each AES key constructor, called with
/// an empty key and otherwise valid arguments.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn aes_empty_keys(profile: oxicrypt::Profile) -> bool {
    let Some(m) = init_module(profile) else {
        return false;
    };
    refused("aes_gcm_key", 0, |_| m.aes_gcm_key(&[]).map(drop));
    refused("aes_gcm_key_with_count", 0, |_| {
        m.aes_gcm_key_with_count(&[], 0).map(drop)
    });
    refused("aes_gcm_key_with_limit", 0, |_| {
        m.aes_gcm_key_with_limit(&[], 1).map(drop)
    });
    refused("aes_ccm_key", 0, |_| m.aes_ccm_key(&[], 16).map(drop));
    refused("aes_ccm_key_with_count", 0, |_| {
        m.aes_ccm_key_with_count(&[], 16, 0).map(drop)
    });
    refused("aes_cbc_key", 0, |_| m.aes_cbc_key(&[]).map(drop));
    refused("aes_ctr_key", 0, |_| m.aes_ctr_key(&[]).map(drop));
    refused("aes_xts_key", 0, |_| m.aes_xts_key(&[], 16).map(drop));
    refused("aes_kw_key", 0, |_| m.aes_kw_key(&[]).map(drop));
    refused("aes_cmac_key", 0, |_| m.aes_cmac_key(&[], 16).map(drop));
    refused("aes_tls13_seal_key", 0, |_| {
        m.aes_tls13_seal_key(&[], &[0; 12]).map(drop)
    });
    refused("aes_tls13_open_key", 0, |_| {
        m.aes_tls13_open_key(&[], &[0; 12], 0).map(drop)
    });
    refused("aes_tls12_seal_key", 0, |_| {
        m.aes_tls12_seal_key(&[], &[0; 4]).map(drop)
    });
    refused("aes_tls12_open_key", 0, |_| {
        m.aes_tls12_open_key(&[], &[0; 4]).map(drop)
    });
    true
}

/// After a successful initialisation: a 64-byte `aes_gcm_seal_vec` and
/// `aes_gcm_open_vec`. Each result is dropped before the next call.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn aes_vec_forms(profile: oxicrypt::Profile) -> Result<bool, oxicrypt::Error> {
    let Some(m) = init_module(profile) else {
        return Ok(false);
    };
    let key = m.aes_gcm_key(&[1; 32])?;
    let mut drbg = m.drbg(oxicrypt::DrbgKind::HmacSha512)?;
    match m.aes_gcm_seal_vec(&key, &mut drbg, &[], &[2; 64]) {
        Ok(sealed) => {
            println!("aes_gcm_seal_vec: ok");
            drop(sealed);
        }
        Err(e) => println!("aes_gcm_seal_vec: {e:?}"),
    }
    match m.aes_gcm_open_vec(&key, &[3; 12], &[], &[2; 64], &[0; 16]) {
        Ok(plaintext) => {
            println!("aes_gcm_open_vec: ok");
            drop(plaintext);
        }
        Err(e) => println!("aes_gcm_open_vec: {e:?}"),
    }
    Ok(true)
}

/// After a successful initialisation: one line per entry the library lists,
/// or the error in their place.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn implementations(profile: oxicrypt::Profile) -> bool {
    let Some(module) = init_module(profile) else {
        return false;
    };
    match module.implementations() {
        Ok(list) => {
            for entry in &list {
                println!("{}: {} {:?}", entry.algorithm, entry.name, entry.status);
            }
            true
        }
        Err(e) => {
            println!("implementations: {e:?}");
            false
        }
    }
}

/// `result`'s value, or the error printed and `false`.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn completed(result: Result<bool, oxicrypt::Error>) -> bool {
    result.unwrap_or_else(|e| {
        println!("setup: err {e:?}");
        false
    })
}

/// Initialises with each profile in order; whether the last one succeeded.
#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn init_each(profiles: &[oxicrypt::Profile]) -> bool {
    let mut ok = false;
    for profile in profiles {
        ok = init(*profile);
    }
    ok
}

#[cfg(any(oxicrypt_pinned, oxicrypt_unpinned))]
fn main() -> ExitCode {
    unsafe extern "C" {
        fn oxi_init(profile: core::ffi::c_int) -> core::ffi::c_int;
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let profiles: Vec<oxicrypt::Profile> = args.iter().skip(1).filter_map(|a| parse(a)).collect();
    let ok = match (args.first().map(String::as_str), profiles.split_first()) {
        (Some("init"), Some(_)) => init_each(&profiles),
        (Some("services"), Some((profile, []))) => services(*profile),
        (Some("drbg-over-long"), Some((profile, []))) => drbg_over_long(*profile),
        (Some("aes-sizes"), Some((profile, []))) => completed(aes_sizes(*profile)),
        (Some("aes-empty-keys"), Some((profile, []))) => aes_empty_keys(*profile),
        (Some("aes-vec-forms"), Some((profile, []))) => completed(aes_vec_forms(*profile)),
        (Some("implementations"), Some((profile, []))) => implementations(*profile),
        (Some("c-first"), Some((first, rest))) => {
            let first = first.code();
            // SAFETY: the C ABI's declaration; no pointers.
            let code = unsafe { oxi_init(first) };
            println!("c oxi_init({first}): {code}");
            init_each(rest)
        }
        (Some("threads"), Some((a, [b]))) => {
            let (a, b) = (*a, *b);
            let ta = std::thread::spawn(move || init(a));
            let tb = std::thread::spawn(move || init(b));
            let oks = [ta.join(), tb.join()]
                .into_iter()
                .filter(|r| matches!(r, Ok(true)))
                .count();
            oks == 1
        }
        _ => {
            println!(
                "usage: probe init|c-first|threads|services|drbg-over-long|aes-sizes|\
                 aes-empty-keys|aes-vec-forms|implementations <profile>..."
            );
            false
        }
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(not(any(oxicrypt_pinned, oxicrypt_unpinned)))]
fn main() -> ExitCode {
    println!("built without a library; set OXICRYPT_LIB_DIR and a fingerprint");
    ExitCode::from(2)
}
