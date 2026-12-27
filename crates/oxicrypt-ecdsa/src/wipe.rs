//! Zeroization of the arithmetic types of both curves and of the arrays
//! their routines work in.
//!
//! Every wipe goes through [`wipe`], which takes the identity of the
//! limbs as a [`WipedLimbs`]: the `Drop` of each field, scalar and point
//! type calls it, and so does that of [`Wiped`], the array of a routine.
//! What the compiler keeps in a register, or spills from one to the stack,
//! is outside what these wipes reach.
//!
//! With the `fault-injection` feature each wipe that leaves its limbs zero
//! also counts those limbs, per identity and per thread, so a test can
//! observe that every limb of a value was cleared.
//! Without the feature [`wipe`] is [`oxicrypt_zeroize::zeroize_u64`] and
//! nothing is recorded.

/// The limbs a [`wipe`] call clears.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WipedLimbs {
    /// A [`Fp`](crate::p256_field::Fp).
    Fp,
    /// A [`Fp384`](crate::p384_field::Fp384).
    Fp384,
    /// A [`Scalar`](crate::p256_scalar::Scalar).
    Scalar,
    /// A [`Scalar384`](crate::p384_scalar::Scalar384).
    Scalar384,
    /// One coordinate of a [`Point`](crate::p256_point::Point).
    Point,
    /// One coordinate of a [`Point384`](crate::p384_point::Point384).
    Point384,
    /// A field element or a scalar as an integer, out of Montgomery form.
    Canonical,
    /// The working array of a field or scalar routine.
    Working,
}

/// An array of `N` limbs that is wiped through [`wipe`] when it is
/// dropped, so every exit of the function that holds it clears it.
pub(crate) struct Wiped<const N: usize> {
    pub(crate) limbs: [u64; N],
    identity: WipedLimbs,
}

impl<const N: usize> Wiped<N> {
    #[inline]
    pub(crate) const fn new(identity: WipedLimbs) -> Self {
        Self {
            limbs: [0; N],
            identity,
        }
    }
}

impl<const N: usize> Drop for Wiped<N> {
    #[inline]
    fn drop(&mut self) {
        wipe(self.identity, &mut self.limbs);
    }
}

/// Zeroizes `limbs`, the contents of `identity`.
#[inline]
pub(crate) fn wipe(identity: WipedLimbs, limbs: &mut [u64]) {
    oxicrypt_zeroize::zeroize_u64(limbs);
    #[cfg(feature = "fault-injection")]
    seam::record(identity, limbs);
    #[cfg(not(feature = "fault-injection"))]
    let _ = identity;
}

/// Counters of wiped limbs per identity, per thread, so a test reads only
/// the wipes of its own values.
#[cfg(feature = "fault-injection")]
mod seam {
    use core::cell::Cell;

    use super::WipedLimbs;

    /// Counter slots; a [`WipedLimbs`] variant indexes one by its
    /// discriminant.
    pub(super) const SLOTS: usize = 8;

    const _: () = assert!((WipedLimbs::Working as usize) < SLOTS);

    std::thread_local! {
        static WIPED: [Cell<usize>; SLOTS] = const { [const { Cell::new(0) }; SLOTS] };
    }

    /// Adds the length of `limbs` to the count of `identity` when all of
    /// them read zero.
    pub(super) fn record(identity: WipedLimbs, limbs: &[u64]) {
        if limbs.iter().all(|&limb| limb == 0) {
            WIPED.with(|wiped| {
                if let Some(count) = wiped.get(identity as usize) {
                    count.set(count.get().saturating_add(limbs.len()));
                }
            });
        }
    }

    /// The counters of this thread.
    #[cfg(test)]
    pub(super) fn wiped() -> [usize; SLOTS] {
        WIPED.with(|wiped| wiped.each_ref().map(Cell::get))
    }
}

/// Fails to compile when a listed type is `Clone`, and so when it is
/// `Copy`, whose supertrait `Clone` is: the function then has two
/// candidates and its type parameter cannot be inferred.
macro_rules! assert_not_clone {
    ($($listed:ty),+ $(,)?) => {
        $(const _: fn() = {
            trait UnambiguousUnlessClone<Marker> {
                fn candidate() {}
            }
            impl<T> UnambiguousUnlessClone<()> for T {}
            struct IsClone;
            impl<T: Clone> UnambiguousUnlessClone<IsClone> for T {}
            <$listed as UnambiguousUnlessClone<_>>::candidate
        };)+
    };
}

assert_not_clone!(
    crate::p256_field::Fp,
    crate::p256_scalar::Scalar,
    crate::p256_point::Point,
    crate::p384_field::Fp384,
    crate::p384_scalar::Scalar384,
    crate::p384_point::Point384,
);

#[cfg(test)]
mod tests {
    use crate::p256_field::Fp;
    use crate::p256_point::Point;
    use crate::p256_scalar::Scalar;
    use crate::p384_field::Fp384;
    use crate::p384_point::Point384;
    use crate::p384_scalar::Scalar384;

    #[test]
    fn debug_prints_no_limb() {
        let printed: [(&dyn core::fmt::Debug, &str); 6] = [
            (&Fp::ONE, "Fp"),
            (&Scalar::ONE, "Scalar"),
            (&Point::generator(), "Point"),
            (&Fp384::ONE, "Fp384"),
            (&Scalar384::ONE, "Scalar384"),
            (&Point384::generator(), "Point384"),
        ];
        for (value, name) in printed {
            assert_eq!(std::format!("{value:?}"), name);
            assert_eq!(std::format!("{value:#?}"), name);
        }
    }

    #[cfg(feature = "fault-injection")]
    mod counted {
        use super::super::WipedLimbs::{
            self, Canonical, Fp as FpLimbs, Fp384 as Fp384Limbs, Point as PointLimbs,
            Point384 as Point384Limbs, Scalar as ScalarLimbs, Scalar384 as Scalar384Limbs, Working,
        };
        use super::super::seam::{SLOTS, wiped};
        use super::{Fp, Fp384, Point, Point384, Scalar, Scalar384};

        /// How far `call` moves each counter.
        fn moved(call: impl FnOnce()) -> [usize; SLOTS] {
            let before = wiped();
            call();
            let mut after = wiped();
            for (count, earlier) in after.iter_mut().zip(before) {
                *count = count.saturating_sub(earlier);
            }
            after
        }

        /// The counters after `count` limbs of each identity named were
        /// wiped, and none of another.
        fn only(expected: &[(WipedLimbs, usize)]) -> [usize; SLOTS] {
            core::array::from_fn(|slot| {
                expected
                    .iter()
                    .filter(|(identity, _)| *identity as usize == slot)
                    .map(|(_, count)| count)
                    .sum()
            })
        }

        /// What `Fp` would be without its `Drop`.
        struct WithoutDrop {
            limbs: [u64; 4],
        }

        #[test]
        fn arithmetic_types_wipe_on_drop() {
            let (fp, fp384) = (Fp::ONE, Fp384::ONE);
            assert_eq!(moved(|| drop(fp)), only(&[(FpLimbs, 4)]));
            assert_eq!(moved(|| drop(fp384)), only(&[(Fp384Limbs, 6)]));

            let (scalar, scalar384) = (Scalar::ONE, Scalar384::ONE);
            assert_eq!(moved(|| drop(scalar)), only(&[(ScalarLimbs, 4)]));
            assert_eq!(moved(|| drop(scalar384)), only(&[(Scalar384Limbs, 6)]));

            let (point, point384) = (Point::generator(), Point384::generator());
            assert_eq!(moved(|| drop(point)), only(&[(PointLimbs, 12)]));
            assert_eq!(moved(|| drop(point384)), only(&[(Point384Limbs, 18)]));

            let without = WithoutDrop { limbs: [1; 4] };
            let dropped = moved(|| {
                let held = without;
                assert_eq!(held.limbs, [1; 4]);
            });
            assert_eq!(dropped, only(&[]));
            assert_ne!(dropped, only(&[(FpLimbs, 4)]));
        }

        /// The arrays of each routine, in limbs. A Montgomery product works
        /// in one of `2L + 1` limbs and, for the last subtraction, in one of
        /// `L`; an integer of `L` limbs that is decoded takes one more. A
        /// result a call returns is kept past the count, so that only what
        /// the routine drops is counted.
        #[test]
        fn working_arrays_are_wiped() {
            macro_rules! check {
                ($($call:expr => $expected:expr),+ $(,)?) => {
                    $({
                        let mut kept = None;
                        let counts = moved(|| kept = Some($call));
                        assert!(kept.is_some());
                        assert_eq!(counts, only(&$expected), stringify!($call));
                    })+
                };
            }
            let (a, b) = (Fp::ONE, Fp::ONE);
            check!(
                a.mul(&b) => [(Working, 9 + 4)],
                a.add(&b) => [(Working, 4 + 4)],
                a.sub(&b) => [],
                a.to_bytes() => [(Canonical, 4), (Working, 9 + 4)],
                Fp::from_bytes(&[1; 32]) => [(Working, 4 + 9 + 4)],
                Fp::from_bytes(&[0xff; 32]) => [(Working, 4)],
            );
            let (a, b) = (Fp384::ONE, Fp384::ONE);
            check!(
                a.mul(&b) => [(Working, 13 + 6)],
                a.add(&b) => [(Working, 6 + 6)],
                a.sub(&b) => [],
                a.to_bytes() => [(Canonical, 6), (Working, 13 + 6)],
                Fp384::from_bytes(&[1; 48]) => [(Working, 6 + 13 + 6)],
                Fp384::from_bytes(&[0xff; 48]) => [(Working, 6)],
            );
            let (a, b) = (Scalar::ONE, Scalar::ONE);
            check!(
                a.mul(&b) => [(Working, 9 + 4)],
                a.add(&b) => [(Working, 4 + 4)],
                a.sub(&b) => [],
                a.to_bytes() => [(Canonical, 4), (Working, 9 + 4)],
                Scalar::from_bytes(&[1; 32]) => [(Working, 4 + 9 + 4)],
                Scalar::from_bytes(&[0xff; 32]) => [(ScalarLimbs, 4), (Working, 4)],
                Scalar::from_bytes_reduced(&[0xff; 32]) => [(Working, 4 + 4 + 4 + 9 + 4)],
            );
            let (a, b) = (Scalar384::ONE, Scalar384::ONE);
            check!(
                a.mul(&b) => [(Working, 13 + 6)],
                a.add(&b) => [(Working, 6 + 6)],
                a.sub(&b) => [],
                a.to_bytes() => [(Canonical, 6), (Working, 13 + 6)],
                Scalar384::from_bytes(&[1; 48]) => [(Working, 6 + 13 + 6)],
                Scalar384::from_bytes(&[0xff; 48]) => [(Scalar384Limbs, 6), (Working, 6)],
                Scalar384::from_bytes_reduced(&[0xff; 48]) => [(Working, 6 + 6 + 6 + 13 + 6)],
            );
        }

        /// The multiplication reads the scalar's bits from one copy of it,
        /// out of Montgomery form.
        #[test]
        fn scalar_copy_of_a_multiplication_is_wiped() {
            let (g, k) = (Point::generator(), Scalar::ONE);
            let counts = moved(|| drop(g.mul(&k)));
            assert_eq!(counts.get(Canonical as usize), Some(&4));
            let (g, k) = (Point384::generator(), Scalar384::ONE);
            let counts = moved(|| drop(g.mul(&k)));
            assert_eq!(counts.get(Canonical as usize), Some(&6));
        }
    }
}
