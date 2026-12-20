//! The bodies of the TLS 1.3 key derivation symbols, HKDF-Expand-Label and
//! Derive-Secret (RFC 8446 §7.1), shared by the two hashes. `H` is the hash
//! length, 32 or 48 bytes. Each makes these checks in this order, and the
//! first that fails decides the result:
//!
//! 1. Each pointer, in parameter order, `out` included: NULL with a non-zero
//!    length returns `NullPointer = 10`; a range that runs past the top of
//!    the address space, or a length above `isize::MAX`, returns
//!    `InvalidInput = 5`.
//! 2. `out` sharing a byte with the secret, the label or the context returns
//!    `InvalidInput = 5`.
//! 3. A module that is not operational returns `NotOperational = 1`.
//! 4. A service the active profile does not admit returns
//!    `AlgorithmRestricted = 6`.
//! 5. A secret shorter than `H` bytes returns `InvalidInput = 5`.
//! 6. A label that is empty or longer than 249 bytes, or a context longer
//!    than 255 bytes, returns `InvalidInput = 5`; for Derive-Secret, so does
//!    a context, the transcript hash, of other than `H` bytes.
//! 7. An `out_len` of 0 returns `InvalidInput = 5`; for Derive-Secret, so
//!    does an `out_len` of other than `H`.
//! 8. For HKDF-Expand-Label, an `out_len` above 255 × `H` returns
//!    `OutputTooLong = 12`.
//!
//! None of these writes to `out` or allocates
//! (`tls13_refusals_allocate_nothing`). The derivation then runs into a
//! buffer of this crate, outside the module boundary, of `out_len` bytes,
//! which is copied to the caller only on success, after the module state is
//! checked again. A copy refused because the module left the operational
//! state returns `NotOperational = 1` and leaves `out` zeroized for its full
//! length (`tls13_copy_refused_zeroes_output`). A failed derivation takes
//! the same path through `staged_output`, which zeroizes the output after
//! any failed fill (`staged_output_failed_fill_zeroizes_len_bytes`).

use crate::aes::{Null, disjoint, input, span};
use crate::error::OxiResult as R;
use crate::kdf::{hkdf_max_out_len, staged};
use crate::pq::admit;
use core::ffi::c_int;
use oxicrypt_tls_kdf::Tls13Prf;

/// The longest label, in bytes: the `HkdfLabel` label field is at most 255
/// bytes, and `"tls13 "` takes six of them (RFC 8446 §7.1).
const LABEL_MAX_LEN: usize = 249;

/// The longest context, in bytes: the `HkdfLabel` context field is at most
/// 255 bytes (RFC 8446 §7.1).
const CONTEXT_MAX_LEN: usize = 255;

/// The derivation a TLS 1.3 symbol runs.
#[derive(Clone, Copy)]
pub(crate) enum Derivation {
    /// HKDF-Expand-Label, to 1 to 255 × `H` bytes.
    ExpandLabel,
    /// Derive-Secret, over a transcript hash of `H` bytes, to `H` bytes.
    DeriveSecret,
}

/// The inputs of one call, read once checks 1 and 2 passed.
struct Inputs<'a> {
    secret: &'a [u8],
    label: &'a [u8],
    context: &'a [u8],
}

/// Checks 1 to 7.
///
/// # Safety
///
/// `secret`, `label` and `context` must each be NULL or valid for reads of
/// their length.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
unsafe fn checks<'a, P: Tls13Prf<L>, const L: usize>(
    derivation: Derivation,
    secret: *const u8,
    secret_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> Result<Inputs<'a>, R> {
    disjoint(&[
        span(secret, secret_len, false, Null::RequiredWithLength)?,
        span(label, label_len, false, Null::RequiredWithLength)?,
        span(context, context_len, false, Null::RequiredWithLength)?,
        span(out, out_len, true, Null::RequiredWithLength)?,
    ])?;
    admit(P::SERVICE)?;
    let derive_secret = matches!(derivation, Derivation::DeriveSecret);
    if secret_len < L {
        return Err(R::InvalidInput);
    }
    let context_refused = if derive_secret {
        context_len != L
    } else {
        context_len > CONTEXT_MAX_LEN
    };
    if label_len == 0 || label_len > LABEL_MAX_LEN || context_refused {
        return Err(R::InvalidInput);
    }
    if out_len == 0 || (derive_secret && out_len != L) {
        return Err(R::InvalidInput);
    }
    // SAFETY: the three inputs passed `span` and `disjoint` above, so each is
    // non-NULL for its non-zero length and shares no byte with `out`; each is
    // valid for its length by contract.
    Ok(unsafe {
        Inputs {
            secret: input(secret, secret_len),
            label: input(label, label_len),
            context: input(context, context_len),
        }
    })
}

/// `derivation` under `P`: `out_len` bytes written to `out`.
///
/// # Safety
///
/// `secret`, `label` and `context` must each be NULL or valid for reads of
/// their length; `out` NULL or valid for writes of `out_len` bytes.
#[allow(clippy::too_many_arguments, reason = "the C signature's parameters")]
pub(crate) unsafe fn tls13<P: Tls13Prf<L>, const L: usize>(
    derivation: Derivation,
    secret: *const u8,
    secret_len: usize,
    label: *const u8,
    label_len: usize,
    context: *const u8,
    context_len: usize,
    out: *mut u8,
    out_len: usize,
) -> c_int {
    // SAFETY: every input meets `checks`'s contract, which is this
    // function's.
    let checked = unsafe {
        checks::<P, L>(
            derivation,
            secret,
            secret_len,
            label,
            label_len,
            context,
            context_len,
            out,
            out_len,
        )
    };
    let inputs = match checked {
        Ok(inputs) => inputs,
        Err(e) => return e as c_int,
    };
    let max = match derivation {
        Derivation::ExpandLabel => hkdf_max_out_len(L),
        Derivation::DeriveSecret => L,
    };
    // SAFETY: `out` passed checks 1 and 2 above and is valid for writes of
    // `out_len` bytes by contract.
    unsafe {
        staged(out, out_len, max, |buf| match derivation {
            Derivation::ExpandLabel => oxicrypt_tls_kdf::tls13_hkdf_expand_label::<P, L>(
                inputs.secret,
                inputs.label,
                inputs.context,
                buf,
            ),
            Derivation::DeriveSecret => oxicrypt_tls_kdf::tls13_derive_secret::<P, L>(
                inputs.secret,
                inputs.label,
                inputs.context,
                buf,
            ),
        })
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
    use core::ffi::c_int;
    use core::ptr;
    use oxicrypt_module::{AlgorithmProfile, Error, KatEntry};

    /// Set, to the state it runs in, in a child process that runs the
    /// refusals of one module state other than operational.
    const CHILD: &str = "OXICRYPT_TLS13_ALLOCATION_CHILD";

    /// Stands in for the pre-operational integrity test, which cannot pass
    /// in an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// The byte the buffer every call writes into is filled with.
    const FILL: u8 = 0xA5;

    /// The longest output of either hash, plus one.
    const OUT_MAX: usize = 255 * 48 + 1;

    type Tls13 = unsafe extern "C" fn(
        *const u8,
        usize,
        *const u8,
        usize,
        *const u8,
        usize,
        *mut u8,
        usize,
    ) -> c_int;

    /// Each function, its hash length `H` and whether it is Derive-Secret.
    const FUNCTIONS: [(&str, Tls13, usize, bool); 4] = [
        (
            "oxi_tls13_hkdf_expand_label_sha256",
            crate::oxi_tls13_hkdf_expand_label_sha256,
            32,
            false,
        ),
        (
            "oxi_tls13_hkdf_expand_label_sha384",
            crate::oxi_tls13_hkdf_expand_label_sha384,
            48,
            false,
        ),
        (
            "oxi_tls13_derive_secret_sha256",
            crate::oxi_tls13_derive_secret_sha256,
            32,
            true,
        ),
        (
            "oxi_tls13_derive_secret_sha384",
            crate::oxi_tls13_derive_secret_sha384,
            48,
            true,
        ),
    ];

    /// The arguments of one call.
    #[derive(Clone, Copy)]
    struct Call {
        secret: (*const u8, usize),
        label: (*const u8, usize),
        context: (*const u8, usize),
        out: (*mut u8, usize),
    }

    /// The inputs every call reads, and the region it writes into, each
    /// allocated before any count starts.
    struct Buffers {
        secret: [u8; 48],
        label: [u8; 256],
        context: [u8; 256],
        region: Vec<u8>,
    }

    impl Buffers {
        fn new() -> Self {
            Self {
                secret: [0x11; 48],
                label: [b'a'; 256],
                context: [0x22; 256],
                region: vec![FILL; OUT_MAX + 64],
            }
        }

        /// A call inside the domain of a function of hash length `h`: an
        /// `h`-byte secret, a 5-byte label, an `h`-byte context and an
        /// `h`-byte output at the start of the region.
        fn valid(&mut self, h: usize) -> Call {
            Call {
                secret: (self.secret.as_ptr(), h),
                label: (self.label.as_ptr(), 5),
                context: (self.context.as_ptr(), h),
                out: (self.region.as_mut_ptr(), h),
            }
        }
    }

    /// Runs `call` of `f` with the count armed and returns its code and the
    /// allocation requests it made.
    fn counted(f: Tls13, call: Call) -> (c_int, usize) {
        counting::arm();
        // SAFETY: every pointer of `call` is NULL with length 0, points into
        // a live local buffer of at least its length, or, for a range past
        // the top of the address space, is refused by its span check before
        // it is read.
        let code = unsafe {
            f(
                call.secret.0,
                call.secret.1,
                call.label.0,
                call.label.1,
                call.context.0,
                call.context.1,
                call.out.0,
                call.out.1,
            )
        };
        (code, counting::disarm().requests)
    }

    /// The refused calls of one function, each with the code it must
    /// return, in a process whose state refuses a valid call with
    /// `state_code`, or, with `None`, in an operational process under
    /// `Unrestricted`.
    #[allow(clippy::too_many_lines, reason = "one table of refused calls")]
    fn refusals(
        b: &mut Buffers,
        h: usize,
        derive: bool,
        state_code: Option<R>,
    ) -> Vec<(String, Call, R)> {
        let valid = b.valid(h);
        let over = if derive {
            R::InvalidInput
        } else {
            R::OutputTooLong
        };
        let mut cases = Vec::new();
        let mut add = |what: &str, call: Call, want: R| {
            cases.push((what.to_string(), call, want));
        };
        if let Some(code) = state_code {
            add("a valid call", valid, code);
            add(
                "an empty label",
                Call {
                    label: (valid.label.0, 0),
                    ..valid
                },
                code,
            );
            add(
                "a secret of 0 bytes",
                Call {
                    secret: (valid.secret.0, 0),
                    ..valid
                },
                code,
            );
            let out = (valid.out.0, OUT_MAX.min(255 * h + 1));
            add("out_len 255 × H + 1", Call { out, ..valid }, code);
            return cases;
        }
        let wrap = ptr::without_provenance::<u8>(usize::MAX - 7);
        add(
            "secret past the top",
            Call {
                secret: (wrap, 16),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "label past the top",
            Call {
                label: (wrap, 16),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "context past the top",
            Call {
                context: (wrap, 16),
                ..valid
            },
            R::InvalidInput,
        );
        let out = (ptr::without_provenance_mut::<u8>(usize::MAX - 7), 16);
        add("out past the top", Call { out, ..valid }, R::InvalidInput);
        // SAFETY: `h - 1` is inside the region, which holds more than
        // `2 * h` bytes.
        let last = unsafe { valid.out.0.add(h - 1) }.cast_const();
        add(
            "out over the secret by one byte",
            Call {
                secret: (last, h),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "out over the label by one byte",
            Call {
                label: (last, 5),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "out over the context by one byte",
            Call {
                context: (last, h),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "a secret of 0 bytes",
            Call {
                secret: (valid.secret.0, 0),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "a secret of H - 1 bytes",
            Call {
                secret: (valid.secret.0, h - 1),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "an empty label",
            Call {
                label: (valid.label.0, 0),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "a label of 250 bytes",
            Call {
                label: (valid.label.0, 250),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "a context of 256 bytes",
            Call {
                context: (valid.context.0, 256),
                ..valid
            },
            R::InvalidInput,
        );
        if derive {
            for len in [0, h - 1, h + 1] {
                let context = (valid.context.0, len);
                add(
                    &format!("a transcript hash of {len} bytes"),
                    Call { context, ..valid },
                    R::InvalidInput,
                );
            }
        }
        add(
            "out_len 0",
            Call {
                out: (valid.out.0, 0),
                ..valid
            },
            R::InvalidInput,
        );
        add(
            "out_len 255 × H + 1",
            Call {
                out: (valid.out.0, 255 * h + 1),
                ..valid
            },
            over,
        );
        if derive {
            for len in [h - 1, h + 1] {
                add(
                    &format!("out_len {len}"),
                    Call {
                        out: (valid.out.0, len),
                        ..valid
                    },
                    R::InvalidInput,
                );
            }
        }
        cases
    }

    /// Runs the refusals of every function in this process and returns how
    /// many ran. Each returns its code, makes no allocation request and
    /// leaves the region as filled.
    fn run_refusals(state_code: Option<R>) -> usize {
        let mut b = Buffers::new();
        let mut ran = 0_usize;
        for (name, f, h, derive) in FUNCTIONS {
            for (what, call, want) in refusals(&mut b, h, derive, state_code) {
                let (code, requests) = counted(f, call);
                assert_eq!(code, want as c_int, "{name}, {what}");
                assert_eq!(
                    requests, 0,
                    "{name}, {what}: {requests} allocation requests"
                );
                assert!(
                    b.region.iter().all(|&x| x == FILL),
                    "{name}, {what}: the refusal wrote"
                );
                ran += 1;
            }
        }
        ran
    }

    /// Runs this test in a child process in `state` and returns the count
    /// of refused calls it printed.
    fn child(state: &str) -> usize {
        let name = "tls13::tests::tls13_refusals_allocate_nothing";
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

    /// No refusal of the four TLS 1.3 functions makes an allocation
    /// request: a range past the top of the address space for each pointer,
    /// `out` over each input, the module not operational, a restricting
    /// profile, a short secret, each label and context refusal, an
    /// `out_len` of 0 and of 255 × `H` + 1, and for Derive-Secret a
    /// transcript hash and an `out_len` of other than `H`. The not
    /// operational and restricting profile cases each run in a process of
    /// their own. Control: an accepted call of each function makes at least
    /// one request.
    #[test]
    fn tls13_refusals_allocate_nothing() {
        match std::env::var(CHILD).as_deref() {
            Ok("poweroff") => {
                println!("refused calls: {}", run_refusals(Some(R::NotOperational)));
                return;
            }
            Ok("profile") => {
                oxicrypt_module::initialize_with_profile(
                    UNSIGNED_TEST_BINARY,
                    &[],
                    AlgorithmProfile::Cnsa2,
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
        match oxicrypt_module::initialize_with_tests(UNSIGNED_TEST_BINARY, &[]) {
            Ok(()) | Err(Error::AlreadyInitialized) => {}
            Err(e) => panic!("module failed to initialise: {e:?}"),
        }
        let operational = run_refusals(None);
        assert_eq!(
            poweroff, 16,
            "four refusals of each function before initialisation"
        );
        assert_eq!(profile, 16, "four refusals of each function under CNSA 2.0");
        assert_eq!(
            operational, 66,
            "14 refusals of each HKDF-Expand-Label, 19 of each Derive-Secret"
        );
        let mut b = Buffers::new();
        for (name, f, h, _) in FUNCTIONS {
            let (code, requests) = counted(f, b.valid(h));
            assert_eq!(code, R::Ok as c_int, "{name}: the control");
            assert!(
                requests >= 1,
                "{name}: the control made no allocation request"
            );
            b.region.fill(FILL);
        }
    }
}
