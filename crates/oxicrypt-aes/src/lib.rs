//! AES block cipher and modes per FIPS 197, SP 800-38A, 38C, 38D, 38E and
//! 38F, and IEEE Std 1619-2007.
//!
//! # Approved services
//!
//! | Service | Standard | Key | Entry point |
//! |---------|----------|-----|-------------|
//! | CBC encrypt/decrypt     | SP 800-38A §6.2 | [`CbcKey`] | [`cbc_encrypt`] / [`cbc_decrypt`] |
//! | CTR mode                | SP 800-38A §6.5 | [`CtrKey`] | [`ctr`] |
//! | GCM authenticated encrypt/decrypt | SP 800-38D (96-bit IV, 128-bit tag); encryption draws the whole IV from a caller-owned DRBG (§8.2.2) and returns it with the tag in [`GcmSealed`], the approved sources being the DRBG types of the `oxicrypt-drbg` crate, any other [`oxicrypt_module::Rbg`] implementation being outside the approved service; decryption takes the IV the encrypting party returned | [`GcmKey`] | [`gcm_encrypt`] (key, [`oxicrypt_module::Rbg`], AAD, plaintext, `ciphertext_out`) / [`gcm_decrypt`] (key, IV, AAD, ciphertext, tag, `plaintext_out`) |
//! | CCM authenticated encrypt/decrypt | SP 800-38C | [`CcmKey`] | [`ccm_encrypt`] / [`ccm_decrypt`] |
//! | Key Wrap (KW)           | SP 800-38F §6.2 / RFC 3394 | [`KwKey`] | [`kw_wrap`] (forward cipher) / [`kw_unwrap`] (inverse cipher); [`kw_wrap_inverse`] (inverse cipher) / [`kw_unwrap_inverse`] (forward cipher), §5.1 |
//! | Key Wrap with Padding (KWP) | SP 800-38F §6.3 / RFC 5649 | [`KwKey`] | [`kwp_wrap`] (forward cipher) / [`kwp_unwrap`] (inverse cipher); [`kwp_wrap_inverse`] (inverse cipher) / [`kwp_unwrap_inverse`] (forward cipher), §5.1 |
//! | XTS encrypt/decrypt of one data unit, for storage only | SP 800-38E / IEEE Std 1619-2007 §5 | [`XtsKey`] | [`xts_encrypt`] / [`xts_decrypt`] |
//! | GCM protection of the records of one direction of a TLS 1.3 connection | SP 800-38D and RFC 8446 §5.2 to §5.5; the module builds each IV from the key's IV value and its own sequence number (FIPS 140-3 IG C.H Scenario 1) | [`Tls13RecordKey`] | [`Tls13RecordKey::seal`] / [`Tls13RecordKey::open`] |
//! | GCM protection of the records of one direction of a TLS 1.2 connection | SP 800-38D, RFC 5246 §6.2.3.3 and RFC 5288 §3; the module builds the IV of each record it seals from the key's 4-byte salt and its own sequence number (FIPS 140-3 IG C.H Scenario 1) | [`Tls12RecordKey`] | [`Tls12RecordKey::seal`] / [`Tls12RecordKey::open`] |
//!
//! Each key type is bound to one mode and is not `Clone`. [`XtsKey`]
//! accepts a 32- or 64-byte key, which is two AES-128 or two AES-256 keys,
//! and [`Tls13RecordKey`] and [`Tls12RecordKey`] a 16- or 32-byte key
//! (AES-128 or AES-256). The others accept a 16-, 24- or 32-byte key
//! (AES-128, AES-192 or AES-256).
//!
//! CCM decryption accepts a ciphertext that is the tag alone
//! (`Clen = Tlen`) and decrypts it to an empty payload once the tag
//! verifies, departing from SP 800-38C §6.2 step 1, which rejects
//! `Clen ≤ Tlen`, because this crate's encryption of an empty payload
//! produces the encrypted MAC alone, `T XOR MSB_Tlen(S0)`. CCM accepts
//! associated data of at most [`ccm::CCM_MAX_AAD_LEN`] bytes,
//! 2^64 − 2^16 − 1, within the byte length `a < 2^64` of SP 800-38C
//! Appendix A.1.
//!
//! ```
//! assert_eq!(oxicrypt_aes::ccm::CCM_MAX_AAD_LEN, u64::MAX - (1 << 16));
//! ```
//!
//! KW wrap refuses a plaintext of 2^54 semiblocks or more and KW unwrap a
//! ciphertext of more than 2^54 semiblocks (SP 800-38F §5.3.1 Table 1),
//! in both cipher directions. KWP wrap accepts a plaintext of 1 to
//! 2^32 − 8 bytes and KWP unwrap a ciphertext of 16 to 2^32 bytes, in both
//! cipher directions: a longer plaintext wraps to more than the 2^29
//! semiblocks Table 1 allows a ciphertext. Every KW and KWP unwrap that
//! fails after the service gates zeroizes the caller's output buffer before
//! it returns, and every wrap that fails after them zeroizes what it wrote
//! there.
//!
//! # The `testing-interfaces` feature (default OFF)
//!
//! Seven functions compile only with a `testing-interfaces` feature, which
//! no shipped build enables: six with this crate's, and
//! `subkeys_from_l_internal` with that of `oxicrypt-cmac`.
//!
//! - `ecb_encrypt` and `ecb_decrypt` (SP 800-38A §6.1), over the hidden
//!   `EcbKey`. ECB is tested through ACVP, which the validation of CTR_DRBG
//!   relies on, and is not an approved service. CTR_DRBG, AES-CMAC and the
//!   ECB power-up self-tests do not call these functions: they run the raw
//!   block cipher of `EcbKey`.
//! - `block::mix_columns_internal`, `block::inv_mix_columns_internal`,
//!   `modes::ghash_mul_portable_internal` and `kw::kwp_check_internal`,
//!   which the constant-time harness measures.
//!
//! # Power-up self-tests
//!
//! [`KATS`] holds the algorithm self-tests of this table, 34 positive and
//! 3 negative, and after them one entry per entry of [`IMPLEMENTATIONS`]:
//!
//! | Mode | AES-128 | AES-192 | AES-256 | Entries |
//! |------|---------|---------|---------|---------|
//! | ECB | 1 | 1 | 1 | 3 |
//! | CBC | 1 | 1 | 1 | 3 |
//! | CTR | 1 | 1 | 2 | 4 |
//! | GCM | 1 | 1 | 2 + 1 negative | 5 |
//! | CCM | 1 | 1 | 2 + 1 negative | 5 |
//! | KW  | 1 | 2 | 4 + 1 negative | 8 |
//! | KWP | 0 | 2 | 1 | 3 |
//! | XTS | 0 | - | 2 | 2 |
//! | GCM, TLS 1.3 record | 2 | - | 0 | 2 |
//! | GCM, TLS 1.2 record | 0 | - | 2 | 2 |
//!
//! Each positive entry of the table but those of XTS and of the TLS records
//! encrypts (or wraps) the published plaintext, checks the ciphertext, then
//! decrypts (or unwraps) it and checks the plaintext, so a failure in either
//! direction fails the entry (FIPS 140-3 IG 10.3.A). Of the two XTS entries
//! one encrypts and the other decrypts, each a data unit that ends in a
//! partial block, where the two directions take the last two tweaks in
//! opposite orders. Of the two entries of each TLS version one seals a
//! record and compares all of it, and the other opens that record and
//! compares the content, its type and its length. That of TLS 1.3 also
//! requires a zero in the byte that held the type. They run the code that
//! `seal` and `open` of [`Tls13RecordKey`] and [`Tls12RecordKey`] run
//! between their checks. The second AES-256 CTR entry ends inside a
//! block, the second AES-256 GCM entry has a 20-byte AAD and a plaintext
//! that ends inside a block, and the second AES-256 CCM entry has a
//! 7-byte nonce and a payload that ends inside a block. The KW entries at AES-256 are three
//! RFC 3394 vectors and one inverse-cipher vector, and the AES-256 KWP
//! entry is an inverse-cipher vector. The three negative entries pass
//! only on [`ModeError::TagMismatch`]: the KW one unwraps the
//! inverse-cipher KW vector with byte 0 of its ciphertext flipped and
//! requires the output zeroed, the GCM one decrypts the 20-byte-AAD
//! vector with byte 0 of its tag flipped and requires the output
//! unwritten, and the CCM one decrypts the 7-byte-nonce vector with
//! byte 0 of its tag flipped and requires the output unwritten.
//!
//! The ECB vectors are single-block known answers; FIPS 197 Appendix C
//! prints none and refers to NIST's published example values. The CBC and
//! CTR vectors come from SP 800-38A Appendix F.2 / F.5. The others are the
//! McGrew-Viega GCM Appendix B test cases, the NIST CAVP CCM vectors,
//! the RFC 3394 §4 and RFC 5649 §6 examples, the NIST ACVP-Server KW,
//! KWP and XTS sample vectors, a TLS 1.3 record of the trace in RFC 8448
//! §3, and a TLS 1.2 record from `scripts/gen-tls12-record-vectors.py`,
//! which shares no code with the module and first reproduces three NIST
//! CAVP GCM cases.
//!
//! ```
//! use oxicrypt_aes::{IMPLEMENTATIONS, KATS};
//! let of_implementations = KATS.iter().rev().zip(IMPLEMENTATIONS.iter().rev());
//! for (test, implementation) in of_implementations {
//!     assert_eq!(test.name, implementation.self_test);
//! }
//! ```
//!
//! # Implementations and the acceleration setting
//!
//! Two operations have an accelerated and a portable implementation, which
//! compute the same function: the AES block function, in both directions,
//! under every mode, and the GHASH multiplication of GCM.
//! [`IMPLEMENTATIONS`] lists them. All are compiled into every build.
//!
//! The acceleration setting of `oxicrypt-module` selects among them and is
//! off by default: each operation then runs its portable implementation.
//! After [`oxicrypt_module::initialize_with`] with
//! [`Acceleration::On`](oxicrypt_module::Acceleration::On), an operation
//! runs its first accelerated implementation in list order whose own
//! self-test passed at power-up, and the portable one where the processor
//! supports none. A mismatch in the self-test of any implementation fails
//! the initialization.
//!
//! The entry of each block implementation encrypts and decrypts the AES-256
//! vector of the ECB row and runs McGrew-Viega test case 15 of AES-256-GCM,
//! with the portable multiplication. The entry of each multiplication runs
//! the same GCM vector with the portable block encryption. The setting takes
//! effect once every self-test has passed, so at power-up the entries of the
//! table run on the portable implementations.
//!
//! # Sensitive security parameters
//!
//! - **AES key** ([`GcmKey`], [`CcmKey`], [`CbcKey`], [`CtrKey`],
//!   [`KwKey`], [`XtsKey`], [`Tls13RecordKey`], [`Tls12RecordKey`],
//!   `EcbKey`) — CSP.
//!   The key struct stores the expanded round-key schedule, and an
//!   [`XtsKey`] two, one for each of its AES keys; the
//!   caller's original key bytes are not retained beyond the setter's
//!   call. `new()` makes a key that holds no key bytes, and each setter
//!   expands the schedule where the key lies, so no function of the module
//!   moves a key that is set. The schedule is zeroized via
//!   [`oxicrypt_zeroize`] before a setter expands another key into it, when
//!   the module fails during a setter, and when the key is dropped; each
//!   wipe is recorded under the wipe identity `RoundKeys`. The schedule is a
//!   key, not one of the intermediates in the table below. A caller who
//!   moves a key after setting it may leave a copy of the schedule at the
//!   old address, which is not zeroized, so a key is best set where it will
//!   stay. A copy the compiler makes under optimisation is outside what the
//!   module can observe.
//! - **GCM IV of an encryption** — CSP from its draw inside
//!   [`gcm_encrypt`] until the authenticated encryption consumes it, and
//!   PSP after (SP 800-38D §9.1 item 2; FIPS 140-3 IG C.H Additional
//!   Comment 10). While it is a CSP it has the protection of the other
//!   CSPs: it is held in storage that is zeroized on every exit of
//!   [`gcm_encrypt`], and it leaves the module only in [`GcmSealed`],
//!   after the encryption has run.
//! - **IV value of a TLS record key** ([`Tls13RecordKey`], and
//!   [`Tls12RecordKey`], where it is the salt) — CSP. The caller enters it
//!   with the traffic key, and the key keeps it beside the schedule and
//!   zeroizes it whenever it zeroizes the schedule, under the wipe identity
//!   `RecordIvValue`. The IV of each record, made from it and the sequence
//!   number, or the explicit bytes of a TLS 1.2 record that is opened, is
//!   zeroized on every exit of the call that made it. No function returns
//!   either of them.
//! - **Sequence number of a TLS record key** — a public parameter that only
//!   the module advances. No function sets or returns it. A TLS 1.2 seal
//!   writes it into the record.
//! - **Other IVs, counters and nonces** — public parameters: the IV
//!   passed to [`gcm_decrypt`], the CBC IV, the CTR initial counter block
//!   and the CCM nonce. The caller keeps the CCM nonce unique under a key
//!   and every CTR counter block unique across all messages under a key
//!   (SP 800-38A Appendix B), and makes each CBC IV unpredictable to an
//!   adversary before its message is encrypted (SP 800-38A Appendix C).
//!   Reusing a GCM IV or a CCM nonce under one key breaks authenticity.
//! - **XTS data unit number** — a public parameter. The caller gives each
//!   data unit of a key its own number, one after the other (IEEE Std
//!   1619-2007 §5.1).
//! - **GCM/CCM authentication tags** — public outputs; `*_decrypt`
//!   entry points return a single error variant on any mismatch (no early-return
//!   distinguisher between "wrong tag" and "wrong ciphertext").
//!
//! The secret intermediates are zeroized as follows:
//!
//! | Intermediate | Zeroized |
//! |--------------|----------|
//! | GCM: the GHASH subkey H, the pre-counter block J0, the counter block, the keystream block, the GHASH accumulator S, CIPH_K(J0) and the computed tag | on every exit of [`gcm_encrypt`] and [`gcm_decrypt`], and of a seal and an open by a TLS record key |
//! | TLS records: the IV of the record (`RecordNonce`) | on every exit of a seal and an open |
//! | TLS 1.3 record seal: the plaintext of the record (`RecordPlaintext`) | on every exit |
//! | TLS records: the caller's output buffer, over the length of the record or of its decrypted body | on a block refused after the first byte was written, and on a refusal by the final state check; and in a TLS 1.3 open, from the content type on when it succeeds, and whole when the record holds no content type |
//! | GCM encryption: the tag between the core writing it and its copy into [`GcmSealed`] (`GcmSealTag`) | on every exit of [`gcm_encrypt`] after the IV draw |
//! | CBC, CTR, GCM, CCM, XTS and, with `testing-interfaces`, ECB, in both directions: the caller's output buffer, the tag buffer of [`ccm_encrypt`] included | on a block refused after the first byte was written, and on a refusal by the final state check |
//! | GHASH multiplication: the operands V and Z, and the product of the accelerated path | on every exit of each multiplication |
//! | ECB, with `testing-interfaces`: the 16-byte working block (`EcbBlock`) | on every exit of `ecb_encrypt` and `ecb_decrypt` |
//! | CBC: the 16-byte working block (`CbcBlock`) | on every exit of [`cbc_encrypt`] and [`cbc_decrypt`] |
//! | CTR: the counter block T_j and the output block O_j | on every exit of [`ctr`] |
//! | CCM encryption: the CBC-MAC state Y, S0, the keystream block and the block holding a plaintext block for the CBC-MAC (`CcmPlaintextBlock`) | on every exit of [`ccm_encrypt`] |
//! | CCM decryption: the CBC-MAC state and the 16-byte locals holding a keystream block, a decrypted payload block, S0 or the recomputed tag | on every exit of [`ccm_decrypt`] |
//! | KW and KWP: the register A and the 16-byte working block, in wrap and unwrap | on every exit of each wrap and unwrap |
//! | KW and KWP wrap: the caller's output buffer (`KwWrapOutput`), which holds the key being wrapped before W runs | every byte the wrap wrote, on an error after the service gates and the length checks |
//! | KW and KWP unwrap: the caller's output buffer | on every refusal after the service gates |
//! | XTS: the tweak blocks (`XtsTweak`), the 16-byte working block (`XtsBlock`) and the block whose bytes are stolen (`XtsStolen`) | on every exit of [`xts_encrypt`] and [`xts_decrypt`] |
//! | Key expansion: the word `temp` (FIPS 197 §5.2) | after each expansion step |
//! | The accelerated block function and multiplication: the state, the round keys, the operands and the temporaries of the product | before each call returns |
//!
//! Copies the compiler makes of these values in registers or on the stack are
//! outside what the code can zeroize.
//!
//! # FIPS module gating
//!
//! Every public key setter and mode function calls
//! [`oxicrypt_module::require_operational`] and then
//! [`oxicrypt_module::require_allowed`] for its own mode's
//! [`oxicrypt_module::Service`] at the key's size: the setters
//! [`GcmKey::set_key`], [`GcmKey::set_key_with_count`],
//! [`GcmKey::set_key_with_limit`], [`CcmKey::set_key`],
//! [`CcmKey::set_key_with_count`], [`CbcKey::set_key`],
//! [`CtrKey::set_key`], [`KwKey::set_key`], [`XtsKey::set_key`],
//! [`Tls13RecordKey::set_seal_key`], [`Tls13RecordKey::set_open_key`],
//! [`Tls13RecordKey::set_open_key_skipping`],
//! [`Tls12RecordKey::set_seal_key`] and [`Tls12RecordKey::set_open_key`],
//! and every mode function, the seal and the open of each record key among
//! them. A setter reads the module state again once a schedule is expanded,
//! and leaves the key empty when the module has failed. `new()` on each key
//! type and the accessors [`GcmKey::invocations`], [`CcmKey::invocations`],
//! [`CcmKey::tag_len`], [`XtsKey::data_unit_len`],
//! [`Tls13RecordKey::records_left`] and [`Tls12RecordKey::records_left`]
//! have no cryptographic effect and apply neither gate.
//! Between the two gates a mode function refuses a key that is not set with
//! [`oxicrypt_module::Error::InvalidInput`], and a TLS record key also one
//! set for the other direction or by another process. The KWP functions gate on the
//! KWP service although their key is a [`KwKey`], set under the KW
//! service. The second gate of a mode function other than ECB's never
//! refuses a call: the setter passed the same gate, every profile that
//! admits KW at a key size admits KWP at it, and the profile does not
//! change once the module is initialised. Each mode function calls an ungated crate-private core, which
//! the power-up self-tests in [`KATS`] call directly during `SelfTest`.
//!
//! After that core's last computation each mode function makes the final
//! state check: it reads the module state again with
//! [`oxicrypt_module::require_operational_for_output`]. The last
//! computation of a KW unwrap is the comparison of its integrity value, and
//! of a KWP unwrap its integrity check. [`gcm_decrypt`] and
//! [`ccm_decrypt`] end with the comparison of the tag when they refuse it,
//! and with the decryption that follows it when they accept it.
//! [`Tls12RecordKey::open`] ends as [`gcm_decrypt`] does, and
//! [`Tls13RecordKey::open`] looks for the content type after it has
//! decrypted. When the module has failed it zeroizes the output and returns
//! [`oxicrypt_module::Error::NotOperational`] in place of a success, of
//! a [`ModeError::TagMismatch`] and of the refusal of a TLS 1.3 record with
//! no content type. An invocation already reserved or charged against the
//! key stays spent, and a seal that has taken its sequence number closes
//! its key. A failure after that last read is not seen, and the output is
//! released.
//!
//! The hidden setter `EcbKey::set_key` is a non-service interface: it
//! applies no algorithm-profile gate and admits the self-test state, for
//! the self-tests, CTR_DRBG and CMAC. No service takes an `EcbKey`; the
//! ECB testing interfaces do, and apply both gates. The hidden per-block
//! methods of [`BlockCipher`] check the module state again on every block,
//! so a self-test proof held across a transition to the error state drives
//! no further blocks.
//!
//! # Side-channel posture
//!
//! The portable AES uses a byte-wise S-box with no T-tables. Its
//! 256-byte S-box is indexed by secret data, the single residual
//! data-dependent memory access. GHASH multiplication (SP 800-38D §6.3
//! Algorithm 1), the GF(2^8) multiplication of MixColumns and
//! InvMixColumns, the KWP unwrap integrity scan (SP 800-38F §6.3
//! Algorithm 6), the multiplication of the XTS tweak by α (IEEE Std
//! 1619-2007 §5.2) and the CMAC subkey derivation of `oxicrypt-cmac`
//! (SP 800-38B §6.1) are branch-free on secret data at the source level,
//! on the portable path only: each conditional step is applied under a
//! mask of all ones or all zeros, and the masks of GHASH, MixColumns, the
//! XTS tweak and the CMAC subkey derivation pass through
//! `core::hint::black_box`. That
//! the compiled code keeps the property is not guaranteed; the
//! constant-time harness `tools/ct-validation` measures it with its
//! targets `ghash`, `aes_gmul`, `kwp_unwrap`, `xts_tweak` and
//! `cmac_subkey`. The scan for the content type in
//! [`Tls13RecordKey::open`] reads every byte of the plaintext and branches on
//! none at the source level, so that its time does not show how much of a
//! record is padding (RFC 8446 §5.4). The harness target `tls13_open_padding`
//! compares the time of a whole open of a record without padding with that
//! of a record of the same length that is all padding but its content type.
//! The content length it returns is no secret of the module, and what the
//! caller does with it takes its own time.
//! The tags of [`gcm_decrypt`], [`ccm_decrypt`], [`Tls13RecordKey::open`]
//! and [`Tls12RecordKey::open`], the integrity value of [`kw_unwrap`] and
//! [`kw_unwrap_inverse`], and the two halves of an [`XtsKey`] are compared
//! by `oxicrypt_module::ct_eq`, whose documentation states what is known of
//! its timing. The harness target `cmac_verify` measures that the time of a
//! refused MAC in `oxicrypt-cmac`'s `cmac_verify` does not depend on where
//! the MAC differs from the tag. The harness target `ccm_open_invalid`
//! compares the time [`ccm_decrypt`] takes to refuse a malformed input with
//! the time it takes to refuse a wrong tag over the same lengths (SP
//! 800-38C §6.2): both make the same block-cipher calls, and the S-box
//! residual remains in each.
//!
//! The accelerated implementations compute with processor instructions and
//! no table. That they run in constant time is unproven: the harness
//! measures the portable code only. A bitsliced or computed-S-box
//! portable AES would remove the S-box residual; none is implemented.
//! FIPS 140-3 Level 1 does not mandate side-channel resistance.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(any(test, feature = "fault-injection"))]
extern crate std;

pub mod block;
pub mod ccm;
mod implementations;
pub mod kat;
pub mod kw;
pub mod modes;
mod observe;
mod record_key;
mod tls12_record;
mod tls13_record;
mod wipe;
pub mod xts;
mod xts_alpha;

/// What tests observe of a key schedule and of the implementations that run,
/// and the points at which they fail the module, with the `fault-injection`
/// feature or in this crate's own tests.
#[cfg(any(test, feature = "fault-injection"))]
#[doc(hidden)]
pub mod seam {
    use core::cell::Cell;
    use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

    /// A point of a call at which [`fail_at`] fails the module. At each one
    /// the code has passed one read of the module state and not yet made
    /// the next.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum FailurePoint {
        /// A key schedule is expanded, and the state not yet read again.
        KeyExpanded = 1,
        /// A KW or KWP wrap or unwrap has passed its service gates and
        /// written nothing.
        WrapStarted,
        /// A block-cipher call begins.
        BlockCall,
        /// A mode function, a CMAC function or the setter of a CMAC key has
        /// made its last computation, and next makes its final state check.
        /// In a function that verifies the comparison has been made, and in
        /// a GCM or CCM decryption that accepts the tag the plaintext has
        /// been written. The seal and the open of a TLS record key are mode
        /// functions here.
        Computed,
    }

    /// The armed [`FailurePoint`] by its discriminant, or 0.
    static ARMED: AtomicU8 = AtomicU8::new(0);
    static SKIP: AtomicU32 = AtomicU32::new(0);

    /// Puts the module into its error state when a call in this process next
    /// reaches `point`, after letting it pass `skip` times. The error state
    /// is permanent for the process. A second call replaces the first.
    pub fn fail_at(point: FailurePoint, skip: u32) {
        SKIP.store(skip, Ordering::SeqCst);
        ARMED.store(point as u8, Ordering::SeqCst);
    }

    /// Reports that a call has reached `point`.
    pub fn reached(point: FailurePoint) {
        if ARMED.load(Ordering::SeqCst) != point as u8 {
            return;
        }
        let mut left = SKIP.load(Ordering::SeqCst);
        while let Some(next) = left.checked_sub(1) {
            match SKIP.compare_exchange_weak(left, next, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => return,
                Err(current) => left = current,
            }
        }
        ARMED.store(0, Ordering::SeqCst);
        oxicrypt_module::enter_error_state("failure injected into an AES or CMAC call");
    }

    /// The number of wipes of an AES round-key schedule in this process so
    /// far, every key type and every key size counted. A setter whose
    /// checks pass wipes once before it expands the key and once more when
    /// the module fails, and the drop of a key wipes once, whether or not a
    /// key was set, so the count is of wipes, not of populated schedules
    /// wiped. An XTS key has two schedules, so its setter wipes two before
    /// it expands the key, its drop wipes two, and a setter whose module
    /// fails wipes three more: the schedule just expanded, then both. The
    /// drop of a TLS record key wipes its one schedule twice.
    #[cfg(feature = "fault-injection")]
    pub fn schedule_wipes() -> u64 {
        crate::wipe::seam::wipes(crate::wipe::WipedBuffer::RoundKeys)
    }

    /// Whether every byte of `key`'s round-key schedule is zero, read where
    /// the key lies.
    pub fn schedule_is_zero(key: &crate::EcbKey) -> bool {
        key.schedule.bytes().iter().all(|&b| b == 0)
    }

    /// Whether every byte of `key`'s round-key schedule and of its IV value
    /// is zero, read where the key lies.
    pub fn tls13_key_is_zero(key: &crate::Tls13RecordKey) -> bool {
        let bytes = key.key.schedule.bytes().iter().chain(&key.key.iv);
        bytes.into_iter().all(|&b| b == 0)
    }

    /// Whether every byte of `key`'s round-key schedule and of its salt is
    /// zero, read where the key lies.
    pub fn tls12_key_is_zero(key: &crate::Tls12RecordKey) -> bool {
        let bytes = key.key.schedule.bytes().iter().chain(&key.key.iv);
        bytes.into_iter().all(|&b| b == 0)
    }

    /// An implementation of the block function, in one direction, or of the
    /// GHASH multiplication. An accelerated one counts here only the runs of
    /// its self-test: its own crate counts the calls it serves.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Run {
        /// The portable block encryption.
        PortableEncryption,
        /// The portable block decryption.
        PortableDecryption,
        /// An accelerated block encryption, in its self-test.
        AcceleratedEncryption,
        /// An accelerated block decryption, in its self-test.
        AcceleratedDecryption,
        /// The portable multiplication.
        PortableMultiplication,
        /// An accelerated multiplication, in its self-test.
        AcceleratedMultiplication,
    }

    const RUNS: usize = Run::AcceleratedMultiplication as usize + 1;

    std::thread_local! {
        static RAN: [Cell<u64>; RUNS] = const { [const { Cell::new(0) }; RUNS] };
    }

    pub(crate) fn count_run(run: Run) {
        RAN.with(|slots| {
            if let Some(slot) = slots.get(run as usize) {
                slot.set(slot.get().saturating_add(1));
            }
        });
    }

    /// The runs of `run` made on this thread.
    #[must_use]
    pub fn runs(run: Run) -> u64 {
        RAN.with(|slots| slots.get(run as usize).map_or(0, Cell::get))
    }
}

pub use block::{BLOCK_SIZE, EcbKey};
pub use ccm::{CcmKey, ccm_decrypt, ccm_encrypt};
pub use kat::{IMPLEMENTATIONS, KATS};
pub use kw::{
    KW_DEFAULT_IV, KWP_IV_PREFIX, KwKey, kw_unwrap, kw_unwrap_inverse, kw_wrap, kw_wrap_inverse,
    kwp_unwrap, kwp_unwrap_inverse, kwp_wrap, kwp_wrap_inverse,
};
pub use modes::{
    BlockCipher, CbcKey, CtrKey, GcmKey, GcmSealed, ModeError, cbc_decrypt, cbc_encrypt, ctr,
    gcm_decrypt, gcm_encrypt, mode_error_variants,
};
#[cfg(any(test, feature = "testing-interfaces"))]
pub use modes::{ecb_decrypt, ecb_encrypt};
pub use tls12_record::Tls12RecordKey;
pub use tls13_record::Tls13RecordKey;
pub use xts::{XtsKey, xts_decrypt, xts_encrypt};

// The shared record-key helpers name this crate as an integration test does.
#[cfg(test)]
extern crate self as oxicrypt_aes;

#[cfg(test)]
#[path = "../../oxicrypt-sha/tests/common/accel.rs"]
mod accel;
#[cfg(test)]
mod error_text_tests;
#[cfg(all(test, feature = "fault-injection"))]
mod output_tests;
#[cfg(test)]
mod profile_tests;
#[cfg(test)]
mod record_key_tests;
#[cfg(test)]
mod set_key_tests;
#[cfg(test)]
#[path = "../../oxicrypt-sha/tests/common/start.rs"]
mod start;
#[cfg(test)]
mod tls12_record_tests;
#[cfg(test)]
mod tls13_record_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]
pub(crate) mod test_support {
    pub(crate) use crate::start::UNSIGNED_TEST_BINARY;
    use crate::{BlockCipher, EcbKey, IMPLEMENTATIONS, KATS, accel, start};
    use core::cell::Cell;
    use oxicrypt_module::{Acceleration, Error, SelfTestStarted, State, require_self_test_started};
    use std::string::String;

    /// Brings the module to `Operational` under the unrestricted profile,
    /// so that a test can build keys and call the gated functions. A
    /// second call in the same process is a no-op.
    ///
    /// The acceleration setting is on in a run that names accelerated
    /// implementations to require, so that such a run repeats the algorithm
    /// tests on them. In any other run it is off, unless the test turned it
    /// on before.
    pub(crate) fn start_module() {
        start_under(start::setting());
    }

    /// [`start_module`] with the acceleration setting `setting`. With it on
    /// the self-tests run, without which no accelerated implementation
    /// serves.
    pub(crate) fn start_under(setting: Acceleration) {
        let tests = match setting {
            Acceleration::Off => &[],
            Acceleration::On => KATS,
        };
        start::start(setting, &[(tests, IMPLEMENTATIONS)]);
        assert_eq!(require_self_test_started(), Ok(()));
    }

    /// Runs `body` with the setting on in a process of its own, for the test
    /// `name`, unless the processor lacks the instructions of
    /// `implementation` and no one requires them. The two functions are its
    /// `available` and its `tested`.
    pub(crate) fn accelerated(
        name: &str,
        implementation: &str,
        [available, tested]: [fn() -> bool; 2],
        body: impl Fn(),
    ) {
        isolated(name, &[implementation], |_| {
            start_under(Acceleration::On);
            if accel::runs(implementation, available) {
                assert!(tested());
                body();
            }
        });
    }

    /// The error a block call returns once the module is in its error
    /// state, which [`FailAt`] returns for its refused call.
    pub(crate) const FAILED: Error = Error::NotOperational {
        current: State::Error,
    };

    /// A cipher that refuses its `refused_call`-th block call with
    /// [`FAILED`] and passes every other call to its key.
    pub(crate) struct FailAt {
        inner: EcbKey,
        pub(crate) calls: Cell<u64>,
        refused_call: u64,
    }

    impl FailAt {
        /// The cipher without a key.
        pub(crate) fn new(refused_call: u64) -> Self {
            Self {
                inner: EcbKey::new(),
                calls: Cell::new(0),
                refused_call,
            }
        }

        /// Sets an AES-256 key of `0x66` bytes.
        pub(crate) fn set_key(&mut self) {
            self.inner.set_key(&[0x66; 32]).unwrap();
        }

        fn call(&self) -> Result<(), Error> {
            self.calls.set(self.calls.get() + 1);
            if self.calls.get() == self.refused_call {
                Err(FAILED)
            } else {
                Ok(())
            }
        }
    }

    impl BlockCipher for FailAt {
        fn encrypt_block_with(
            &self,
            started: &SelfTestStarted,
            block: &mut [u8; 16],
        ) -> Result<(), Error> {
            self.call()?;
            self.inner.encrypt_block_with(started, block)
        }
        fn decrypt_block_with(
            &self,
            started: &SelfTestStarted,
            block: &mut [u8; 16],
        ) -> Result<(), Error> {
            self.call()?;
            self.inner.decrypt_block_with(started, block)
        }
    }

    /// Set in a child process that runs one test on its own; the value is
    /// the setting the test body runs under.
    const CHILD: &str = "OXICRYPT_AES_TEST_CHILD";

    /// Runs `body` in a fresh process of its own once for each entry of
    /// `settings`, passing the entry.
    ///
    /// The module state and profile are process-global and each
    /// transition is one-way, so a test that sets either must run where
    /// no other test observes it. The test re-executes this binary for
    /// itself alone, `name` being its full path, and checks that exactly
    /// that test ran and passed there.
    pub(crate) fn isolated(name: &str, settings: &[&str], body: impl Fn(&str)) {
        if let Some(setting) = std::env::var_os(CHILD) {
            body(&setting.to_string_lossy());
            return;
        }
        for setting in settings {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args([name, "--exact", "--test-threads=1"])
                .env(CHILD, setting)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && stdout.contains("test result: ok. 1 passed"),
                "{name} under {setting} did not pass in its own process:\n{stdout}{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
mod gate_tests {
    use crate::block::{KeySchedule, KeySize};
    use crate::profile_tests::aes128_service;
    use crate::record_key::{Direction, RecordKey};
    use crate::test_support::{UNSIGNED_TEST_BINARY, isolated, start_module};
    use crate::{
        BlockCipher, CbcKey, CcmKey, CtrKey, EcbKey, GcmKey, KwKey, ModeError, Tls12RecordKey,
        Tls13RecordKey, XtsKey, cbc_decrypt, cbc_encrypt, ccm_decrypt, ccm_encrypt, ctr,
        ecb_decrypt, ecb_encrypt, gcm_decrypt, gcm_encrypt, kw_unwrap, kw_unwrap_inverse, kw_wrap,
        kw_wrap_inverse, kwp_unwrap, kwp_unwrap_inverse, kwp_wrap, kwp_wrap_inverse, xts_decrypt,
        xts_encrypt,
    };
    use oxicrypt_module::{
        AlgorithmProfile, Error, State, enter_error_state, initialize_with_profile,
        initialize_with_tests, require_self_test_started, require_self_test_started_token,
    };
    use std::vec::Vec;

    /// An AES-128 key, which the CNSA 2.0 profile refuses in every mode.
    const KEY128: [u8; 16] = [0x2b; 16];

    /// An XTS-AES-128 key.
    const XTS_KEY128: [u8; 32] = *b"the data unit's key;its number's";

    /// A generator of one fixed byte value, reporting 256 bits.
    struct FixedRbg;

    impl oxicrypt_module::NotApprovedOutsideWorkspaceSealed for FixedRbg {}

    impl oxicrypt_module::Rbg for FixedRbg {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), oxicrypt_module::RbgError> {
            out.fill(0x5a);
            Ok(())
        }

        fn strength_bits(&self) -> u32 {
            256
        }
    }

    /// Sets [`KEY128`] in `schedule` without any setter's gate, so that a
    /// mode function's own gate is the one under test.
    fn set_ungated(schedule: &mut KeySchedule) {
        schedule
            .set(&KEY128, KeySize::Aes128, require_self_test_started)
            .unwrap();
    }

    /// [`set_ungated`] for the schedule of a record key, which is then set
    /// for `direction` by this process.
    fn set_record_key_ungated<const IV: usize>(key: &mut RecordKey<IV>, direction: Direction) {
        set_ungated(&mut key.schedule);
        key.direction = Some(direction);
        key.process = oxicrypt_platform::process_id();
    }

    /// The setters of every approved key type but [`XtsKey`],
    /// [`Tls13RecordKey`] and [`Tls12RecordKey`], whose key lengths are
    /// their own, each with any further parameter fixed.
    const SETTERS: [(&str, Setter); 8] = [
        ("GcmKey::set_key", |k| GcmKey::new().set_key(k)),
        ("GcmKey::set_key_with_count", |k| {
            GcmKey::new().set_key_with_count(k, 1)
        }),
        ("GcmKey::set_key_with_limit", |k| {
            GcmKey::new().set_key_with_limit(k, 1)
        }),
        ("CcmKey::set_key", |k| CcmKey::new().set_key(k, 16)),
        ("CcmKey::set_key_with_count", |k| {
            CcmKey::new().set_key_with_count(k, 16, 1)
        }),
        ("CbcKey::set_key", |k| CbcKey::new().set_key(k)),
        ("CtrKey::set_key", |k| CtrKey::new().set_key(k)),
        ("KwKey::set_key", |k| KwKey::new().set_key(k)),
    ];

    /// Sets a key in a fresh value of one key type, then drops it.
    type Setter = fn(&[u8]) -> Result<(), Error>;

    /// Calls every public setter and mode function once with an AES-128
    /// key and records each result by name. A decryption takes the output
    /// of the matching encryption, so each succeeds when its gates pass.
    fn every_entry_point() -> Vec<(&'static str, Result<(), ModeError>)> {
        let mut r: Vec<(&'static str, Result<(), ModeError>)> = SETTERS
            .iter()
            .map(|(name, set)| (*name, set(&KEY128).map_err(ModeError::from)))
            .collect();

        let pt = [0x11u8; 32];
        let mut ct = [0u8; 32];
        let mut back = [0u8; 32];

        let mut ecb = EcbKey::new();
        set_ungated(&mut ecb.schedule);
        r.push(("ecb_encrypt", ecb_encrypt(&ecb, &pt, &mut ct)));
        r.push(("ecb_decrypt", ecb_decrypt(&ecb, &ct, &mut back)));

        let mut cbc = CbcKey::new();
        set_ungated(&mut cbc.schedule);
        r.push(("cbc_encrypt", cbc_encrypt(&cbc, &[0u8; 16], &pt, &mut ct)));
        r.push(("cbc_decrypt", cbc_decrypt(&cbc, &[0u8; 16], &ct, &mut back)));

        let mut ctr_key = CtrKey::new();
        set_ungated(&mut ctr_key.schedule);
        r.push(("ctr", ctr(&ctr_key, &[0u8; 16], &pt, &mut ct)));

        let mut gcm = GcmKey::new();
        set_ungated(&mut gcm.schedule);
        gcm.limit = 1 << 32;
        let sealed = gcm_encrypt(&gcm, &mut FixedRbg, b"", &pt, &mut ct);
        let (iv, tag) = sealed.map_or(([0u8; 12], [0u8; 16]), |s| (s.iv, s.tag));
        r.push(("gcm_encrypt", sealed.map(|_| ())));
        r.push((
            "gcm_decrypt",
            gcm_decrypt(&gcm, &iv, b"", &ct, &tag, &mut back),
        ));

        let mut ccm = CcmKey::new();
        set_ungated(&mut ccm.schedule);
        ccm.tag_len = 16;
        let mut tag = [0u8; 16];
        r.push((
            "ccm_encrypt",
            ccm_encrypt(&ccm, &[0u8; 13], b"", &pt, &mut ct, &mut tag),
        ));
        r.push((
            "ccm_decrypt",
            ccm_decrypt(&ccm, &[0u8; 13], b"", &ct, &tag, &mut back),
        ));

        let mut kw = KwKey::new();
        set_ungated(&mut kw.schedule);
        let mut wrapped = [0u8; 40];
        let mut unwrapped = [0u8; 32];
        r.push(("kw_wrap", kw_wrap(&kw, &pt, &mut wrapped)));
        r.push(("kw_unwrap", kw_unwrap(&kw, &wrapped, &mut unwrapped)));
        r.push(("kw_wrap_inverse", kw_wrap_inverse(&kw, &pt, &mut wrapped)));
        r.push((
            "kw_unwrap_inverse",
            kw_unwrap_inverse(&kw, &wrapped, &mut unwrapped),
        ));
        r.push(("kwp_wrap", kwp_wrap(&kw, &pt, &mut wrapped).map(|_| ())));
        r.push((
            "kwp_unwrap",
            kwp_unwrap(&kw, &wrapped, &mut unwrapped).map(|_| ()),
        ));
        r.push((
            "kwp_wrap_inverse",
            kwp_wrap_inverse(&kw, &pt, &mut wrapped).map(|_| ()),
        ));
        r.push((
            "kwp_unwrap_inverse",
            kwp_unwrap_inverse(&kw, &wrapped, &mut unwrapped).map(|_| ()),
        ));

        let mut xts = XtsKey::new();
        let set = xts.set_key(&XTS_KEY128, 32).map_err(ModeError::from);
        r.push(("XtsKey::set_key", set));
        set_ungated(&mut xts.data);
        set_ungated(&mut xts.tweak);
        xts.data_unit_len = 32;
        r.push(("xts_encrypt", xts_encrypt(&xts, 1, &pt, &mut ct)));
        r.push(("xts_decrypt", xts_decrypt(&xts, 1, &ct, &mut back)));
        r.extend(record_key_entry_points());
        r
    }

    /// The part of [`every_entry_point`] for the TLS record keys.
    fn record_key_entry_points() -> Vec<(&'static str, Result<(), ModeError>)> {
        let pt = [0x5a; 32];
        let mut r = Vec::new();
        let (mut sealing, mut opening) = (Tls13RecordKey::new(), Tls13RecordKey::new());
        let set = [
            (
                "Tls13RecordKey::set_seal_key",
                sealing.set_seal_key(&KEY128, &[0; 12]),
            ),
            (
                "Tls13RecordKey::set_open_key",
                opening.set_open_key(&KEY128, &[0; 12]),
            ),
            (
                "Tls13RecordKey::set_open_key_skipping",
                opening.set_open_key_skipping(&KEY128, &[0; 12], 1),
            ),
        ];
        r.extend(set.map(|(name, result)| (name, result.map_err(ModeError::from))));
        set_record_key_ungated(&mut sealing.key, Direction::Seal);
        set_record_key_ungated(&mut opening.key, Direction::Open);
        let mut record = [0u8; 5 + 32 + 1 + 16];
        let sealed = sealing.seal(23, &pt, 0, &mut record).map(|_| ());
        r.push(("Tls13RecordKey::seal", sealed));
        let opened = opening.open(&record, &mut [0u8; 33]).map(|_| ());
        r.push(("Tls13RecordKey::open", opened));

        let (mut sealing, mut opening) = (Tls12RecordKey::new(), Tls12RecordKey::new());
        let set = [
            (
                "Tls12RecordKey::set_seal_key",
                sealing.set_seal_key(&KEY128, &[0; 4]),
            ),
            (
                "Tls12RecordKey::set_open_key",
                opening.set_open_key(&KEY128, &[0; 4]),
            ),
        ];
        r.extend(set.map(|(name, result)| (name, result.map_err(ModeError::from))));
        set_record_key_ungated(&mut sealing.key, Direction::Seal);
        set_record_key_ungated(&mut opening.key, Direction::Open);
        let mut record = [0u8; 5 + 8 + 32 + 16];
        let sealed = sealing.seal(23, &pt, &mut record).map(|_| ());
        r.push(("Tls12RecordKey::seal", sealed));
        let opened = opening.open(&record, &mut [0u8; 32]).map(|_| ());
        r.push(("Tls12RecordKey::open", opened));
        r
    }

    /// Under the CNSA 2.0 profile every entry point refuses an AES-128 key
    /// with `AlgorithmRestricted` naming its service; under the unrestricted
    /// profile each succeeds.
    #[test]
    fn forbidden_mode_refused_under_cnsa_profile() {
        isolated(
            "gate_tests::forbidden_mode_refused_under_cnsa_profile",
            &["cnsa2", "unrestricted"],
            |setting| {
                let profile = match setting {
                    "cnsa2" => AlgorithmProfile::Cnsa2,
                    _ => AlgorithmProfile::Unrestricted,
                };
                initialize_with_profile(UNSIGNED_TEST_BINARY, &[], profile).unwrap();
                let results = every_entry_point();
                assert_eq!(results.len(), 37);
                for (name, result) in results {
                    if profile == AlgorithmProfile::Cnsa2 {
                        let service = aes128_service(name);
                        assert_eq!(
                            result,
                            Err(ModeError::Module(Error::AlgorithmRestricted { service })),
                            "{name} under CNSA 2.0"
                        );
                    } else {
                        assert_eq!(result, Ok(()), "{name} without a profile");
                    }
                }
            },
        );
    }

    /// A self-test proof obtained while operational drives the hidden block
    /// methods until the module enters the error state, and none after.
    #[test]
    fn held_token_refused_after_error_state() {
        isolated(
            "gate_tests::held_token_refused_after_error_state",
            &["operational"],
            |_| {
                initialize_with_tests(UNSIGNED_TEST_BINARY, &[]).unwrap();
                let started = require_self_test_started_token().unwrap();
                let mut key = EcbKey::new();
                key.set_key(&KEY128).unwrap();
                let mut block = [0u8; 16];
                assert_eq!(key.encrypt_block_with(&started, &mut block), Ok(()));
                assert_ne!(block, [0u8; 16]);
                assert_eq!(key.decrypt_block_with(&started, &mut block), Ok(()));
                assert_eq!(block, [0u8; 16]);

                enter_error_state("held-token refusal test");
                let refused = Err(Error::NotOperational {
                    current: State::Error,
                });
                assert_eq!(key.encrypt_block_with(&started, &mut block), refused);
                assert_eq!(key.decrypt_block_with(&started, &mut block), refused);
                assert_eq!(block, [0u8; 16]);
            },
        );
    }

    /// Every key type but [`XtsKey`], [`Tls13RecordKey`] and
    /// [`Tls12RecordKey`] accepts a 16-, 24- or 32-byte key and refuses any
    /// other length with `InvalidInput`.
    #[test]
    fn key_lengths_accepted() {
        start_module();
        let bytes = [0x5au8; 33];
        let ecb: (&str, Setter) = ("EcbKey::set_key", |k| EcbKey::new().set_key(k));
        for (name, set) in SETTERS.into_iter().chain([ecb]) {
            for len in [16, 24, 32] {
                assert_eq!(set(&bytes[..len]), Ok(()), "{name} refused {len} bytes");
            }
            for len in [0, 15, 17, 31, 33] {
                assert_eq!(
                    set(&bytes[..len]),
                    Err(Error::InvalidInput),
                    "{name} accepted {len} bytes"
                );
            }
        }
    }

    /// A CCM key accepts the tag lengths 8, 10, 12, 14 and 16 and refuses
    /// every other.
    #[test]
    fn ccm_tag_lengths_accepted() {
        start_module();
        for tag_len in 0..=17 {
            let accepted = CcmKey::new().set_key(&KEY128, tag_len).is_ok();
            assert_eq!(
                accepted,
                matches!(tag_len, 8 | 10 | 12 | 14 | 16),
                "{tag_len}"
            );
        }
    }
}
