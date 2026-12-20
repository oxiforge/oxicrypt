//! The bodies of the TLS 1.2 key derivation symbols, shared by the three
//! hashes. Each makes these checks in this order, and the first that fails
//! decides the result:
//!
//! 1. Each pointer, in parameter order: a NULL fixed-size pointer, or a
//!    NULL `pre_master_secret` or `key_block_out` with a non-zero length,
//!    returns `NullPointer = 10`; a range that runs past the top of the
//!    address space, or a length above `isize::MAX`, returns
//!    `InvalidInput = 5`.
//! 2. An output that shares a byte with an input returns `InvalidInput = 5`.
//! 3. A module that is not operational returns `NotOperational = 1`.
//! 4. A service the active profile does not admit returns
//!    `AlgorithmRestricted = 6`.
//! 5. A pre-master secret shorter than 14 bytes, the empty one included, or
//!    a key block of 0 bytes, returns `InvalidInput = 5`.
//! 6. A key block of more than 256 bytes returns `OutputTooLong = 12`.
//!
//! None of these writes to the output or allocates
//! (`tls12_refusals_allocate_nothing`). The derivation then runs
//! into a staging buffer of this crate, outside the module boundary, which
//! is copied to the caller only on success, after the module state is
//! checked again. A copy refused because the module left the
//! operational state returns `NotOperational = 1` and leaves the output
//! zeroized for its full length (`tls12_copy_refused_zeroes_output`). A
//! failed derivation takes the same path through `staged_output`, which
//! zeroizes the output after any failed fill
//! (`staged_output_failed_fill_zeroizes_len_bytes`); the code it returns
//! there is unproven.

use crate::aes::{Null, disjoint, input, span};
use crate::error::{OxiResult as R, status_kdf};
use crate::pq::{admit, array};
use core::ffi::c_int;
use oxicrypt_tls_kdf::{MASTER_SECRET_LEN, Tls12Prf};

/// The longest key block, in bytes: twice the 128 bytes RFC 5246 §6.3 names
/// as the most any of its cipher suites requires, the bound
/// `oxicrypt_tls_kdf::tls12_key_expansion` applies.
const KEY_BLOCK_MAX_LEN: usize = 256;

/// The shortest pre-master secret, in bytes: it keys the PRF's HMAC, and
/// SP 800-131A Rev. 2 Table 9 disallows HMAC keys under 112 bits.
const PRE_MASTER_SECRET_MIN_LEN: usize = 14;

/// Checks 1 to 5 for [`extended_master_secret`].
fn extended_master_secret_checks<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> Result<(), R> {
    disjoint(&[
        span(
            pre_master_secret,
            pre_master_secret_len,
            false,
            Null::RequiredWithLength,
        )?,
        span(session_hash, L, false, Null::RequiredWithLength)?,
        span(
            master_secret_out,
            MASTER_SECRET_LEN,
            true,
            Null::RequiredWithLength,
        )?,
    ])?;
    admit(P::SERVICE)?;
    if pre_master_secret_len < PRE_MASTER_SECRET_MIN_LEN {
        return Err(R::InvalidInput);
    }
    Ok(())
}

/// The extended master secret (RFC 7627 §4) under `P`, written to
/// `master_secret_out`.
///
/// # Safety
///
/// `pre_master_secret` must be NULL or valid for reads of
/// `pre_master_secret_len` bytes; `session_hash` NULL or valid for reads of
/// `L` bytes; `master_secret_out` NULL or valid for writes of 48 bytes.
pub(crate) unsafe fn extended_master_secret<P: Tls12Prf<L>, const L: usize>(
    pre_master_secret: *const u8,
    pre_master_secret_len: usize,
    session_hash: *const u8,
    master_secret_out: *mut u8,
) -> c_int {
    if let Err(e) = extended_master_secret_checks::<P, L>(
        pre_master_secret,
        pre_master_secret_len,
        session_hash,
        master_secret_out,
    ) {
        return e as c_int;
    }
    // SAFETY: both inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with the output;
    // each is valid for its length by contract.
    let (pre_master_secret, session_hash) = unsafe {
        (
            input(pre_master_secret, pre_master_secret_len),
            input(session_hash, L),
        )
    };
    let Ok(session_hash) = array::<L>(session_hash) else {
        return R::Internal as c_int;
    };
    // SAFETY: `master_secret_out` passed `span` above, so it is non-NULL; it
    // is valid for writes of 48 bytes by contract and shares no byte with an
    // input.
    unsafe {
        crate::staged_output(
            master_secret_out,
            MASTER_SECRET_LEN,
            MASTER_SECRET_LEN.saturating_add(1),
            |staged| {
                let Ok(staged) = <&mut [u8; MASTER_SECRET_LEN]>::try_from(staged) else {
                    return R::Internal as c_int;
                };
                status_kdf(oxicrypt_tls_kdf::tls12_extended_master_secret::<P, L>(
                    pre_master_secret,
                    session_hash,
                    staged,
                ))
            },
        )
    }
}

/// Checks 1 to 6 for [`key_expansion`].
fn key_expansion_checks<P: Tls12Prf<L>, const L: usize>(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> Result<(), R> {
    disjoint(&[
        span(
            master_secret,
            MASTER_SECRET_LEN,
            false,
            Null::RequiredWithLength,
        )?,
        span(server_random, 32, false, Null::RequiredWithLength)?,
        span(client_random, 32, false, Null::RequiredWithLength)?,
        span(key_block_out, key_block_len, true, Null::RequiredWithLength)?,
    ])?;
    admit(P::SERVICE)?;
    if key_block_len == 0 {
        return Err(R::InvalidInput);
    }
    if key_block_len > KEY_BLOCK_MAX_LEN {
        return Err(R::OutputTooLong);
    }
    Ok(())
}

/// The key block (RFC 5246 §6.3) under `P`, `key_block_len` bytes written to
/// `key_block_out`.
///
/// # Safety
///
/// `master_secret` must be NULL or valid for reads of 48 bytes;
/// `server_random` and `client_random` NULL or valid for reads of 32 bytes;
/// `key_block_out` NULL or valid for writes of `key_block_len` bytes.
pub(crate) unsafe fn key_expansion<P: Tls12Prf<L>, const L: usize>(
    master_secret: *const u8,
    server_random: *const u8,
    client_random: *const u8,
    key_block_out: *mut u8,
    key_block_len: usize,
) -> c_int {
    if let Err(e) = key_expansion_checks::<P, L>(
        master_secret,
        server_random,
        client_random,
        key_block_out,
        key_block_len,
    ) {
        return e as c_int;
    }
    // SAFETY: the three inputs passed `span` and `disjoint` above, so each is
    // non-NULL and shares no byte with the output; each is valid for its
    // length by contract.
    let inputs = unsafe {
        (
            array::<MASTER_SECRET_LEN>(input(master_secret, MASTER_SECRET_LEN)),
            array::<32>(input(server_random, 32)),
            array::<32>(input(client_random, 32)),
        )
    };
    let (Ok(master_secret), Ok(server_random), Ok(client_random)) = inputs else {
        return R::Internal as c_int;
    };
    // SAFETY: `key_block_out` passed `span` above, so it is non-NULL for its
    // non-zero length; it is valid for writes of `key_block_len` bytes by
    // contract and shares no byte with an input.
    unsafe {
        crate::staged_output(
            key_block_out,
            key_block_len,
            KEY_BLOCK_MAX_LEN.saturating_add(1),
            |staged| {
                status_kdf(oxicrypt_tls_kdf::tls12_key_expansion::<P, L>(
                    master_secret,
                    server_random,
                    client_random,
                    staged,
                ))
            },
        )
    }
}

#[cfg(test)]
#[allow(
    clippy::panic,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::print_stdout,
    reason = "test lengths are small constants; the child process reports its count on stdout"
)]
mod tests {
    use crate::error::OxiResult as R;
    use crate::kdf::counting;
    use crate::rbg::WRITES_BEFORE_REFUSAL;
    use core::ffi::c_int;
    use core::ptr;

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[oxicrypt_module::KatEntry] = &[oxicrypt_module::KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// The byte every output buffer is filled with before a call.
    const FILL: u8 = 0xA5;

    /// Bytes past the output that must keep their fill.
    const GUARD: usize = 16;

    /// Makes the module operational.
    fn setup() {
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(oxicrypt_module::Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
    }

    type MasterSecret = unsafe extern "C" fn(*const u8, usize, *const u8, *mut u8) -> c_int;
    type KeyExpansion =
        unsafe extern "C" fn(*const u8, *const u8, *const u8, *mut u8, usize) -> c_int;

    const MASTER_SECRETS: [(&str, MasterSecret); 3] = [
        (
            "oxi_tls12_extended_master_secret_sha256",
            crate::oxi_tls12_extended_master_secret_sha256,
        ),
        (
            "oxi_tls12_extended_master_secret_sha384",
            crate::oxi_tls12_extended_master_secret_sha384,
        ),
        (
            "oxi_tls12_extended_master_secret_sha512",
            crate::oxi_tls12_extended_master_secret_sha512,
        ),
    ];

    const KEY_EXPANSIONS: [(&str, KeyExpansion); 3] = [
        (
            "oxi_tls12_key_expansion_sha256",
            crate::oxi_tls12_key_expansion_sha256,
        ),
        (
            "oxi_tls12_key_expansion_sha384",
            crate::oxi_tls12_key_expansion_sha384,
        ),
        (
            "oxi_tls12_key_expansion_sha512",
            crate::oxi_tls12_key_expansion_sha512,
        ),
    ];

    /// The output of `len` bytes at the start of `buf` after a call: zeros
    /// when the copy was refused, derived bytes otherwise, and the guard
    /// after it holding its fill either way. `left` is what the call left of
    /// the refusal it was given; a refusal it reached leaves nothing.
    fn check(name: &str, refused: bool, left: Option<u32>, code: c_int, buf: &[u8], len: usize) {
        let (out, guard) = buf.split_at(len);
        assert!(
            guard.iter().all(|&b| b == FILL),
            "{name}: bytes past the output were written"
        );
        if refused {
            assert_eq!(code, R::NotOperational as c_int, "{name}");
            assert_eq!(left, None, "{name}: the refusal was not reached");
            assert!(
                out.iter().all(|&b| b == 0),
                "{name}: the output was not zeroed: {out:?}"
            );
        } else {
            assert_eq!(code, R::Ok as c_int, "{name}");
            assert!(
                out.iter().any(|&b| b != FILL && b != 0),
                "{name}: the control wrote no output"
            );
        }
    }

    /// When the state check before the copy refuses it, each function
    /// returns `NotOperational = 1` and its output holds zeros for its full
    /// length; with no refusal, the same call writes its output. Either way a
    /// key expansion leaves `master_secret` as it was passed.
    #[test]
    fn tls12_copy_refused_zeroes_output() {
        setup();
        let pre_master_secret = [0x11_u8; 48];
        let session_hash = [0x22_u8; 64];
        let mut master_secret = [0x33_u8; 48];
        let server_random = [0x44_u8; 32];
        let client_random = [0x55_u8; 32];
        let mut ran = 0_usize;
        for refused in [true, false] {
            for (name, f) in MASTER_SECRETS {
                let mut buf = [FILL; 48 + GUARD];
                WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                // SAFETY: each input is a local at least as long as the
                // function reads, and `buf` holds the 48 bytes it writes.
                let code = unsafe {
                    f(
                        pre_master_secret.as_ptr(),
                        pre_master_secret.len(),
                        session_hash.as_ptr(),
                        buf.as_mut_ptr(),
                    )
                };
                let left = WRITES_BEFORE_REFUSAL.replace(None);
                check(name, refused, left, code, &buf, 48);
                ran += 1;
            }
            for (name, f) in KEY_EXPANSIONS {
                for len in [1_usize, 64, 256] {
                    let mut buf = [FILL; 256 + GUARD];
                    WRITES_BEFORE_REFUSAL.set(refused.then_some(0));
                    // SAFETY: each input is a local of the length the
                    // function reads, and `buf` holds at least `len` bytes.
                    // `master_secret` is passed from a mutable borrow, so a
                    // write through it would be seen by the assertion below.
                    let code = unsafe {
                        f(
                            master_secret.as_mut_ptr().cast_const(),
                            server_random.as_ptr(),
                            client_random.as_ptr(),
                            buf.as_mut_ptr(),
                            len,
                        )
                    };
                    let left = WRITES_BEFORE_REFUSAL.replace(None);
                    check(name, refused, left, code, &buf, len);
                    assert_eq!(
                        master_secret, [0x33_u8; 48],
                        "{name}: master_secret changed"
                    );
                    ran += 1;
                }
            }
        }
        assert_eq!(ran, 24, "not every case ran");
    }

    /// Set, to the state it runs in, in a child process that runs the
    /// refusals of one module state other than operational.
    const CHILD: &str = "OXICRYPT_TLS12_ALLOCATION_CHILD";

    /// A pointer whose range of 16 bytes or more runs past the top of the
    /// address space.
    fn wrap() -> *mut u8 {
        ptr::without_provenance_mut(usize::MAX - 7)
    }

    /// The key block length of a valid call.
    const KEY_BLOCK_LEN: usize = 64;

    /// The arguments of one call of one function.
    #[derive(Clone, Copy)]
    enum Call {
        MasterSecret(MasterSecret, (*const u8, usize), *const u8, *mut u8),
        KeyExpansion(
            KeyExpansion,
            *const u8,
            *const u8,
            *const u8,
            (*mut u8, usize),
        ),
    }

    /// The inputs every call reads, and the region it writes into, each
    /// allocated before any count starts.
    struct Buffers {
        pre_master_secret: [u8; 48],
        session_hash: [u8; 64],
        master_secret: [u8; 48],
        server_random: [u8; 32],
        client_random: [u8; 32],
        region: Vec<u8>,
    }

    impl Buffers {
        fn new() -> Self {
            Self {
                pre_master_secret: [0x11; 48],
                session_hash: [0x22; 64],
                master_secret: [0x33; 48],
                server_random: [0x44; 32],
                client_random: [0x55; 32],
                region: vec![FILL; 256 + 64],
            }
        }

        /// A valid extended master secret call: a 48-byte pre-master secret
        /// and the output at the start of the region.
        fn master_secret(&mut self, f: MasterSecret) -> Call {
            Call::MasterSecret(
                f,
                (self.pre_master_secret.as_ptr(), 48),
                self.session_hash.as_ptr(),
                self.region.as_mut_ptr(),
            )
        }

        /// A valid key expansion call: a key block of `KEY_BLOCK_LEN` bytes
        /// at the start of the region.
        fn key_expansion(&mut self, f: KeyExpansion) -> Call {
            Call::KeyExpansion(
                f,
                self.master_secret.as_ptr(),
                self.server_random.as_ptr(),
                self.client_random.as_ptr(),
                (self.region.as_mut_ptr(), KEY_BLOCK_LEN),
            )
        }
    }

    /// Runs `call` with the count armed and returns its code and the
    /// allocation requests it made.
    fn counted(call: Call) -> (c_int, usize) {
        counting::arm();
        // SAFETY: every pointer of `call` is NULL, points into a live local
        // buffer of at least the length the function reads or writes, or,
        // for a range past the top of the address space, is refused by its
        // span check before it is read.
        let code = unsafe {
            match call {
                Call::MasterSecret(f, (pms, pms_len), hash, out) => f(pms, pms_len, hash, out),
                Call::KeyExpansion(f, ms, sr, cr, (out, len)) => f(ms, sr, cr, out, len),
            }
        };
        (code, counting::disarm().requests)
    }

    /// The refused calls of every function, each with the code it must
    /// return, in a process whose state refuses a valid call with
    /// `state_code`, or, with `None`, in an operational process under
    /// `Unrestricted`.
    #[allow(clippy::too_many_lines, reason = "one table of refused calls")]
    fn refusals(b: &mut Buffers, state_code: Option<R>) -> Vec<(String, Call, R)> {
        let mut cases = Vec::new();
        let mut add = |name: &str, what: &str, call: Call, want: R| {
            cases.push((format!("{name}, {what}"), call, state_code.unwrap_or(want)));
        };
        let region = b.region.as_mut_ptr();
        for (name, f) in MASTER_SECRETS {
            let Call::MasterSecret(_, pms, hash, out) = b.master_secret(f) else {
                unreachable!()
            };
            let call = |pms, hash, out| Call::MasterSecret(f, pms, hash, out);
            if state_code.is_some() {
                add(name, "a valid call", call(pms, hash, out), R::Ok);
            }
            add(
                name,
                "pre_master_secret_len 13",
                call((pms.0, 13), hash, out),
                R::InvalidInput,
            );
            if state_code.is_some() {
                continue;
            }
            // The output's last byte on each input's first.
            let last = region.wrapping_add(47).cast_const();
            let cases_operational = [
                (
                    "pre_master_secret past the top",
                    call((wrap(), 16), hash, out),
                    R::InvalidInput,
                ),
                (
                    "session_hash past the top",
                    call(pms, wrap(), out),
                    R::InvalidInput,
                ),
                (
                    "master_secret_out past the top",
                    call(pms, hash, wrap()),
                    R::InvalidInput,
                ),
                (
                    "NULL pre_master_secret, length 48",
                    call((ptr::null(), 48), hash, out),
                    R::NullPointer,
                ),
                (
                    "NULL session_hash",
                    call(pms, ptr::null(), out),
                    R::NullPointer,
                ),
                (
                    "NULL master_secret_out",
                    call(pms, hash, ptr::null_mut()),
                    R::NullPointer,
                ),
                (
                    "out over the pre-master secret",
                    call((last, 14), hash, out),
                    R::InvalidInput,
                ),
                (
                    "out over the session hash",
                    call(pms, last, out),
                    R::InvalidInput,
                ),
                (
                    "NULL pre_master_secret, length 0",
                    call((ptr::null(), 0), hash, out),
                    R::InvalidInput,
                ),
                (
                    "pre_master_secret_len 0",
                    call((pms.0, 0), hash, out),
                    R::InvalidInput,
                ),
            ];
            for (what, call, want) in cases_operational {
                add(name, what, call, want);
            }
        }
        for (name, f) in KEY_EXPANSIONS {
            let Call::KeyExpansion(_, ms, sr, cr, out) = b.key_expansion(f) else {
                unreachable!()
            };
            let call = |ms, sr, cr, out| Call::KeyExpansion(f, ms, sr, cr, out);
            if state_code.is_some() {
                add(name, "a valid call", call(ms, sr, cr, out), R::Ok);
            }
            add(
                name,
                "key_block_len 0",
                call(ms, sr, cr, (out.0, 0)),
                R::InvalidInput,
            );
            add(
                name,
                "key_block_len 257",
                call(ms, sr, cr, (out.0, 257)),
                R::OutputTooLong,
            );
            if state_code.is_some() {
                continue;
            }
            let last = region.wrapping_add(KEY_BLOCK_LEN - 1).cast_const();
            // `SIZE_MAX / 2 + 1`.
            let too_long = 1_usize << (usize::BITS - 1);
            // Past the end of every input and of the region, wherever they
            // lie, so an output there overlaps no input and a refusal of its
            // length cannot come from the overlap check. Never written: every
            // call given it is refused.
            let above_inputs = ptr::without_provenance_mut(
                [
                    ms.addr() + 48,
                    sr.addr() + 32,
                    cr.addr() + 32,
                    region.addr() + b.region.len(),
                ]
                .into_iter()
                .max()
                .unwrap(),
            );
            let cases_operational = [
                (
                    "master_secret past the top",
                    call(wrap(), sr, cr, out),
                    R::InvalidInput,
                ),
                (
                    "server_random past the top",
                    call(ms, wrap(), cr, out),
                    R::InvalidInput,
                ),
                (
                    "client_random past the top",
                    call(ms, sr, wrap(), out),
                    R::InvalidInput,
                ),
                (
                    "key_block_out past the top",
                    call(ms, sr, cr, (wrap(), 16)),
                    R::InvalidInput,
                ),
                (
                    "NULL master_secret",
                    call(ptr::null(), sr, cr, out),
                    R::NullPointer,
                ),
                (
                    "NULL server_random",
                    call(ms, ptr::null(), cr, out),
                    R::NullPointer,
                ),
                (
                    "NULL client_random",
                    call(ms, sr, ptr::null(), out),
                    R::NullPointer,
                ),
                (
                    "NULL key_block_out",
                    call(ms, sr, cr, (ptr::null_mut(), 16)),
                    R::NullPointer,
                ),
                (
                    "out over the master secret",
                    call(last, sr, cr, out),
                    R::InvalidInput,
                ),
                (
                    "out over the server random",
                    call(ms, last, cr, out),
                    R::InvalidInput,
                ),
                (
                    "out over the client random",
                    call(ms, sr, last, out),
                    R::InvalidInput,
                ),
                (
                    "NULL key_block_out, length 0",
                    call(ms, sr, cr, (ptr::null_mut(), 0)),
                    R::InvalidInput,
                ),
                (
                    "key_block_len above SIZE_MAX / 2, out above every input",
                    call(ms, sr, cr, (above_inputs, too_long)),
                    R::InvalidInput,
                ),
            ];
            for (what, call, want) in cases_operational {
                add(name, what, call, want);
            }
        }
        cases
    }

    /// Runs the refusals of every function in this process and returns how
    /// many ran. Each returns its code, makes no allocation request and
    /// leaves the region as filled.
    fn run_refusals(state_code: Option<R>) -> usize {
        let mut b = Buffers::new();
        let cases = refusals(&mut b, state_code);
        for (what, call, want) in &cases {
            let (code, requests) = counted(*call);
            assert_eq!(code, *want as c_int, "{what}");
            assert_eq!(requests, 0, "{what}: {requests} allocation requests");
            assert!(
                b.region.iter().all(|&x| x == FILL),
                "{what}: the refusal wrote"
            );
        }
        cases.len()
    }

    /// Runs this test in a child process in `state` and returns the count
    /// of refused calls it printed.
    fn child(state: &str) -> usize {
        let name = "tls12::tests::tls12_refusals_allocate_nothing";
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--test-threads=1", "--nocapture"])
            .env(CHILD, state)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("test result: ok. 1 passed"),
            "{state}: the child did not pass:\n{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        stdout
            .lines()
            .find_map(|l| l.split_once("refused calls: ")?.1.parse().ok())
            .unwrap_or_else(|| panic!("{state}: the child printed no count:\n{stdout}"))
    }

    /// No refusal of the six TLS 1.2 functions makes an allocation request:
    /// a range past the top of the address space and a NULL for each
    /// pointer, the pre-master secret NULL with a non-zero length, an output
    /// over each input, the module not operational, a restricting profile, a
    /// pre-master secret under 14 bytes, and a key block of 0, of 257 and of
    /// more than `SIZE_MAX / 2` bytes, the last at an output past every
    /// input so that only its length can refuse it. The not
    /// operational and restricting profile cases each run in a process of
    /// their own. Control: an accepted call of each function makes at least
    /// one request.
    #[test]
    fn tls12_refusals_allocate_nothing() {
        match std::env::var(CHILD).as_deref() {
            Ok("poweroff") => {
                println!("refused calls: {}", run_refusals(Some(R::NotOperational)));
                return;
            }
            Ok("profile") => {
                oxicrypt_module::initialize_with_profile(
                    UNSIGNED_TEST_BINARY,
                    &[],
                    oxicrypt_module::AlgorithmProfile::Cnsa2,
                )
                .unwrap();
                println!(
                    "refused calls: {}",
                    run_refusals(Some(R::AlgorithmRestricted))
                );
                return;
            }
            _ => {}
        }
        let poweroff = child("poweroff");
        let profile = child("profile");
        setup();
        let operational = run_refusals(None);
        assert_eq!(
            poweroff, 15,
            "two refusals of each master secret, three of each key expansion"
        );
        assert_eq!(profile, 15, "the same calls under CNSA 2.0");
        assert_eq!(
            operational, 78,
            "11 refusals of each master secret, 15 of each key expansion"
        );
        let mut b = Buffers::new();
        for (name, f) in MASTER_SECRETS {
            let (code, requests) = counted(b.master_secret(f));
            assert_eq!(code, R::Ok as c_int, "{name}: the control");
            assert!(
                requests >= 1,
                "{name}: the control made no allocation request"
            );
            b.region.fill(FILL);
        }
        for (name, f) in KEY_EXPANSIONS {
            let (code, requests) = counted(b.key_expansion(f));
            assert_eq!(code, R::Ok as c_int, "{name}: the control");
            assert!(
                requests >= 1,
                "{name}: the control made no allocation request"
            );
            b.region.fill(FILL);
        }
    }
}
