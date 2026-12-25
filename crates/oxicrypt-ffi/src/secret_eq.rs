//! The comparison of secret byte strings in the C interface.

use core::ffi::c_int;

use crate::error::OxiResult as R;
use crate::rbg::out_of_range;

/// Compare two secret byte strings of `len` bytes each, such as a received
/// MAC and the expected one.
///
/// The bytes are compared without an exit at the first difference. The
/// lengths of the two strings are not hidden. Strings of different lengths
/// are unequal, and a caller that holds two such strings rejects them
/// without this call. A `len` of 0 compares two empty strings, which are
/// equal. The function writes nothing, so the two ranges may overlap or be
/// the same range.
///
/// The comparison is not an approved security function, and every algorithm
/// profile offers it. A caller that treats every code but `0` as a rejection
/// is correct under every outcome.
///
/// Returns the first of, in this order:
/// - `NullPointer = 10`: `a` or `b` is NULL, whatever `len` is.
/// - `InvalidInput = 5`: `len` exceeds `SIZE_MAX / 2`, or a range runs past
///   the end of the address space.
/// - `NotOperational = 1`: the module is not operational. Nothing is
///   compared.
/// - `NotOperational = 1`: the module leaves the operational state while the
///   strings are compared, whichever answer it was.
/// - `Ok = 0`: the strings are equal.
/// - `TagMismatch = 22`: the strings differ.
///
/// # Safety
///
/// `a` and `b` must each be NULL or valid for reads of `len` bytes, and no
/// other thread may write either range during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_secret_eq(a: *const u8, b: *const u8, len: usize) -> c_int {
    if a.is_null() || b.is_null() {
        return R::NullPointer as c_int;
    }
    if out_of_range(a, len) || out_of_range(b, len) {
        return R::InvalidInput as c_int;
    }
    // SAFETY: both pointers are non-NULL after the first check and valid for
    // reads of `len` bytes by contract, which no thread writes meanwhile, and
    // `len` is at most `isize::MAX` after the second. Shared slices may
    // overlap, and both live only for this call.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(a, len),
            core::slice::from_raw_parts(b, len),
        )
    };
    match oxicrypt_module::secret_eq(a, b) {
        Ok(true) => R::Ok as c_int,
        Ok(false) => R::TagMismatch as c_int,
        Err(e) => R::from(e) as c_int,
    }
}

/// The refusals of a module that is not operational, which Miri can run.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_process::in_own_process;
    use core::ptr::{null, without_provenance};
    use oxicrypt_module::{State, enter_error_state, state};

    const NULL_POINTER: c_int = R::NullPointer as c_int;
    const INVALID_INPUT: c_int = R::InvalidInput as c_int;
    const NOT_OPERATIONAL: c_int = R::NotOperational as c_int;

    const TOO_LONG: usize = isize::MAX.unsigned_abs() + 1;

    static ONE: [u8; 4] = [1, 2, 3, 4];
    static SAME: [u8; 4] = [1, 2, 3, 4];
    static OTHER: [u8; 4] = [1, 2, 3, 5];

    /// Calls the function on a module that is not operational.
    fn call(a: *const u8, b: *const u8, len: usize) -> c_int {
        assert_ne!(state(), State::Operational);
        // SAFETY: every caller passes NULL, a range the function refuses
        // before it is read, or a range of an array that nothing writes.
        unsafe { oxi_secret_eq(a, b, len) }
    }

    #[test]
    fn secret_eq_refuses_null_first() {
        if !in_own_process("secret_eq::tests::secret_eq_refuses_null_first") {
            return;
        }
        assert_eq!(state(), State::PowerOff);
        for len in [0, 1, ONE.len(), TOO_LONG, usize::MAX] {
            assert_eq!(call(null(), ONE.as_ptr(), len), NULL_POINTER, "a, {len}");
            assert_eq!(call(ONE.as_ptr(), null(), len), NULL_POINTER, "b, {len}");
            assert_eq!(call(null(), null(), len), NULL_POINTER, "both, {len}");
        }
        // Four bytes from here pass the end of the address space.
        let top = without_provenance(usize::MAX - 2);
        assert_eq!(call(null(), top, 4), NULL_POINTER);
        assert_eq!(call(top, null(), 4), NULL_POINTER);
    }

    #[test]
    fn secret_eq_refuses_a_bad_range_before_the_state() {
        if !in_own_process("secret_eq::tests::secret_eq_refuses_a_bad_range_before_the_state") {
            return;
        }
        assert_eq!(state(), State::PowerOff);
        for len in [TOO_LONG, usize::MAX] {
            // At address 1 no length up to `usize::MAX - 1` passes the end of
            // the address space, so the first length is refused for itself.
            let low = without_provenance(1);
            assert_eq!(call(low, low, len), INVALID_INPUT, "{len}");
            assert_eq!(call(ONE.as_ptr(), OTHER.as_ptr(), len), INVALID_INPUT);
        }
        let top = without_provenance(usize::MAX - 2);
        assert_eq!(call(top, ONE.as_ptr(), 4), INVALID_INPUT, "a");
        assert_eq!(call(ONE.as_ptr(), top, 4), INVALID_INPUT, "b");
        assert_eq!(call(top, top, 4), INVALID_INPUT, "both");
    }

    #[test]
    fn secret_eq_refuses_before_the_module_is_operational() {
        if !in_own_process("secret_eq::tests::secret_eq_refuses_before_the_module_is_operational") {
            return;
        }
        assert_eq!(state(), State::PowerOff);
        let (one, other) = (ONE.as_ptr(), OTHER.as_ptr());
        assert_eq!(call(one, SAME.as_ptr(), 4), NOT_OPERATIONAL, "equal");
        assert_eq!(call(one, other, 4), NOT_OPERATIONAL, "different");
        assert_eq!(call(one, one, 4), NOT_OPERATIONAL, "one range");
        assert_eq!(call(one, one.wrapping_add(1), 3), NOT_OPERATIONAL);
        assert_eq!(call(one, other, 0), NOT_OPERATIONAL, "empty");
        // An empty range at the last address does not pass the end.
        let last = without_provenance(usize::MAX);
        assert_eq!(call(last, last, 0), NOT_OPERATIONAL, "empty at the end");
    }

    #[test]
    fn secret_eq_refuses_in_the_error_state() {
        if !in_own_process("secret_eq::tests::secret_eq_refuses_in_the_error_state") {
            return;
        }
        enter_error_state("test");
        assert_eq!(state(), State::Error);
        let one = ONE.as_ptr();
        // Four bytes from here pass the end of the address space.
        let top = without_provenance(usize::MAX - 2);
        for second in [SAME.as_ptr(), OTHER.as_ptr()] {
            assert_eq!(call(null(), second, 4), NULL_POINTER, "a");
            assert_eq!(call(second, null(), 4), NULL_POINTER, "b");
            assert_eq!(call(null(), second, TOO_LONG), NULL_POINTER);
            assert_eq!(call(one, second, TOO_LONG), INVALID_INPUT);
            assert_eq!(call(top, second, 4), INVALID_INPUT, "a");
            assert_eq!(call(second, top, 4), INVALID_INPUT, "b");
            assert_eq!(call(one, second, 4), NOT_OPERATIONAL);
            assert_eq!(call(one, second, 0), NOT_OPERATIONAL, "empty");
        }
        assert_eq!(call(one, one, 4), NOT_OPERATIONAL, "one range");
        assert_eq!(state(), State::Error);
    }
}

/// A module that fails while the comparison runs.
#[cfg(all(test, feature = "fault-injection"))]
mod fault_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::test_process::case_in_own_process;
    use oxicrypt_module::{
        AlgorithmProfile, KatEntry, State, initialize_with_profile, seam, state,
    };

    /// Stands in for the pre-operational integrity test, which cannot pass in
    /// an unsigned test binary.
    const UNSIGNED_TEST_BINARY: &[KatEntry] = &[KatEntry {
        name: "integrity not verifiable in an unsigned test binary",
        run: || Ok(()),
    }];

    /// The wipe of one accumulator shows that the refused call compared.
    #[test]
    fn secret_eq_release_check() {
        let test = "secret_eq::fault_tests::secret_eq_release_check";
        let cases = ["equal", "different", "empty", "one range"];
        let Some(case) = case_in_own_process(test, &cases) else {
            return;
        };
        let a = [0x5a_u8; 32];
        let same = a;
        let mut other = a;
        other[31] ^= 1;
        let (b, len, answer) = match case {
            "equal" => (&same, 32, R::Ok),
            "different" => (&other, 32, R::TagMismatch),
            "empty" => (&other, 0, R::Ok),
            "one range" => (&a, 32, R::Ok),
            _ => panic!("{case}"),
        };
        // SAFETY: both pointers are to live arrays of at least the length
        // passed, which no thread writes.
        let call = || unsafe { oxi_secret_eq(a.as_ptr(), b.as_ptr(), len) };

        initialize_with_profile(UNSIGNED_TEST_BINARY, &[], AlgorithmProfile::Unrestricted).unwrap();
        // Unarmed, the same call answers: the refusal below is the fault's.
        assert_eq!(call(), answer as c_int, "{case}");
        seam::fail_after_comparison();
        assert_eq!(state(), State::Operational);
        let before = seam::wipes();
        assert_eq!(call(), R::NotOperational as c_int, "{case}");
        assert_eq!(seam::wipes().checked_sub(before), Some(1), "{case}");
        assert_eq!(state(), State::Error);
    }
}
