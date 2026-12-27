//! Straight-line field arithmetic whose every value is written where it
//! stays.
//!
//! A function that returns a field element by value can leave the element
//! in its own stack frame, where nothing zeroizes it. The point formulas
//! that a secret scalar reaches bind their intermediate values with
//! [`in_place`] instead, which passes each binding to the operation as its
//! output.

/// Binds each name, in order, to the sum, difference or product of two
/// earlier values of the field type `$field`. Each binding drops, and so
/// zeroizes its limbs, at the end of the enclosing block.
macro_rules! in_place {
    ($field:ident: $($name:ident = $a:ident $op:tt $b:ident;)+) => {
        $(
            let mut $name = $field::ZERO;
            in_place!(@ $field, $a $op $b, &mut $name);
        )+
    };
    (@ $field:ident, $a:ident + $b:ident, $out:expr) => {
        $field::add_into(&$a, &$b, $out)
    };
    (@ $field:ident, $a:ident - $b:ident, $out:expr) => {
        $field::sub_into(&$a, &$b, $out)
    };
    (@ $field:ident, $a:ident * $b:ident, $out:expr) => {
        $field::mul_into(&$a, &$b, $out)
    };
}

pub(crate) use in_place;
