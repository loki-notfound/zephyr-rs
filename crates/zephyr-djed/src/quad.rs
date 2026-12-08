//! Bit exact emulation of `boost::multiprecision::cpp_bin_float_quad`.
//!
//! The C++ price helpers `get_stable_coin_price`, `get_reserve_coin_price`,
//! and `get_yield_coin_price` compute with `cpp_bin_float_quad`, a binary
//! floating point type with a 113 bit significand. Live supplies exceed
//! `2^53`, so an IEEE-754 `f64` port drops low order bits and forks from the
//! reference (`ZEPH-RS-04`). Plain integer division is not a faithful
//! replacement either: the reference rounds after every operation, and a
//! quotient that lands just above an integer can round below it.
//!
//! This module reproduces the boost backend operation by operation for the
//! finite, non-negative values the price helpers produce:
//!
//! - every multiplication and division is rounded to 113 bits with round to
//!   nearest, ties to even, exactly like boost `copy_and_round` after
//!   `eval_multiply` and `eval_divide`,
//! - subtraction follows `do_eval_subtract`, including its shortcut that
//!   returns the larger operand unchanged when the exponents differ by more
//!   than the significand width,
//! - conversion to `uint64_t` truncates toward zero like
//!   `convert_to_unsigned_int`.
//!
//! The implementation is checked against a C++ harness built with the boost
//! headers (`tests/data/quad_harness.cpp` and `tests/data/quad_vectors.txt`).

use core::cmp::Ordering;

/// Significand width of `cpp_bin_float_quad`.
const BITS: u32 = 113;

/// A 256 bit unsigned integer, wide enough for every exact intermediate: the
/// product of two 113 bit significands and a significand shifted left by up
/// to 115 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct U256 {
    hi: u128,
    lo: u128,
}

impl U256 {
    const ZERO: Self = Self { hi: 0, lo: 0 };

    const fn from_u128(value: u128) -> Self {
        Self { hi: 0, lo: value }
    }

    const fn is_zero(self) -> bool {
        self.hi == 0 && self.lo == 0
    }

    /// Number of significant bits, zero for zero.
    const fn bits(self) -> u32 {
        if self.hi != 0 {
            256 - self.hi.leading_zeros()
        } else {
            128 - self.lo.leading_zeros()
        }
    }

    /// Index of the lowest set bit. Must not be called on zero.
    const fn trailing_zeros(self) -> u32 {
        if self.lo != 0 {
            self.lo.trailing_zeros()
        } else {
            128 + self.hi.trailing_zeros()
        }
    }

    const fn bit(self, index: u32) -> bool {
        if index >= 256 {
            false
        } else if index >= 128 {
            (self.hi >> (index - 128)) & 1 == 1
        } else {
            (self.lo >> index) & 1 == 1
        }
    }

    const fn shl(self, shift: u32) -> Self {
        if shift == 0 {
            self
        } else if shift >= 256 {
            Self::ZERO
        } else if shift >= 128 {
            Self {
                hi: self.lo << (shift - 128),
                lo: 0,
            }
        } else {
            Self {
                hi: (self.hi << shift) | (self.lo >> (128 - shift)),
                lo: self.lo << shift,
            }
        }
    }

    const fn shr(self, shift: u32) -> Self {
        if shift == 0 {
            self
        } else if shift >= 256 {
            Self::ZERO
        } else if shift >= 128 {
            Self {
                hi: 0,
                lo: self.hi >> (shift - 128),
            }
        } else {
            Self {
                hi: self.hi >> shift,
                lo: (self.lo >> shift) | (self.hi << (128 - shift)),
            }
        }
    }

    /// `self - other`, which must not underflow.
    const fn sub(self, other: Self) -> Self {
        let (lo, borrow) = self.lo.overflowing_sub(other.lo);
        let hi = self.hi.wrapping_sub(other.hi).wrapping_sub(borrow as u128);
        Self { hi, lo }
    }

    const fn add_one(self) -> Self {
        let (lo, carry) = self.lo.overflowing_add(1);
        Self {
            hi: self.hi.wrapping_add(carry as u128),
            lo,
        }
    }

    fn cmp(self, other: Self) -> Ordering {
        self.hi.cmp(&other.hi).then(self.lo.cmp(&other.lo))
    }

    /// Full 128 by 128 bit product.
    const fn mul(left: u128, right: u128) -> Self {
        const MASK: u128 = u64::MAX as u128;
        let (a1, a0) = (left >> 64, left & MASK);
        let (b1, b0) = (right >> 64, right & MASK);
        let p00 = a0 * b0;
        let p01 = a0 * b1;
        let p10 = a1 * b0;
        let p11 = a1 * b1;
        let middle = (p00 >> 64) + (p01 & MASK) + (p10 & MASK);
        let lo = (p00 & MASK) | (middle << 64);
        let hi = p11 + (p01 >> 64) + (p10 >> 64) + (middle >> 64);
        Self { hi, lo }
    }

    /// Long division by a non-zero 128 bit divisor, returning the quotient
    /// and the remainder.
    fn div_rem(self, divisor: u128) -> (Self, u128) {
        debug_assert!(divisor != 0);
        let divisor = Self::from_u128(divisor);
        let mut quotient = Self::ZERO;
        let mut remainder = Self::ZERO;
        let mut index = self.bits();
        while index > 0 {
            index -= 1;
            remainder = remainder.shl(1);
            if self.bit(index) {
                remainder.lo |= 1;
            }
            if remainder.cmp(divisor) != Ordering::Less {
                remainder = remainder.sub(divisor);
                quotient = if index >= 128 {
                    Self {
                        hi: quotient.hi | (1 << (index - 128)),
                        lo: quotient.lo,
                    }
                } else {
                    Self {
                        hi: quotient.hi,
                        lo: quotient.lo | (1 << index),
                    }
                };
            }
        }
        (quotient, remainder.lo)
    }
}

/// A finite `cpp_bin_float_quad` value, `(-1)^negative * mantissa * 2^exponent`.
///
/// A non-zero value always has bit 112 of `mantissa` set. Zero has a zero
/// mantissa, exponent zero, and a positive sign, matching boost's canonical
/// zero after `copy_and_round`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Quad {
    negative: bool,
    mantissa: u128,
    exponent: i32,
}

impl Quad {
    /// Positive zero.
    pub(crate) const ZERO: Self = Self {
        negative: false,
        mantissa: 0,
        exponent: 0,
    };

    /// `copy_and_round`: round the exact value `value * 2^exponent` to 113
    /// bits, ties to even. `sticky` marks non-zero bits below `value` that
    /// were already discarded; it only influences rounding.
    fn round(value: U256, exponent: i32, sticky: bool, negative: bool) -> Self {
        if value.is_zero() {
            return Self::ZERO;
        }
        let width = value.bits();
        if width <= BITS {
            // Exact: normalise by shifting left. `sticky` is never set on
            // this path because callers keep at least two guard bits.
            debug_assert!(!sticky);
            let shift = BITS - width;
            return Self {
                negative,
                mantissa: value.shl(shift).lo,
                exponent: exponent - shift as i32,
            };
        }
        let shift = width - BITS;
        let guard = value.bit(shift - 1);
        let below_guard = sticky || (shift >= 2 && value.trailing_zeros() < shift - 1);
        let kept_odd = value.bit(shift);
        let round_up = guard && (below_guard || kept_odd);
        let mut kept = value.shr(shift);
        let mut exponent = exponent + shift as i32;
        if round_up {
            kept = kept.add_one();
            if kept.bits() > BITS {
                kept = kept.shr(1);
                exponent += 1;
            }
        }
        Self {
            negative,
            mantissa: kept.lo,
            exponent,
        }
    }

    /// Convert an unsigned integer, rounding to 113 bits when wider.
    pub(crate) fn from_u128(value: u128) -> Self {
        Self::round(U256::from_u128(value), 0, false, false)
    }

    /// Convert a `u64`, which is always exact.
    pub(crate) fn from_u64(value: u64) -> Self {
        Self::from_u128(u128::from(value))
    }

    /// True for any value below zero.
    pub(crate) fn is_negative(self) -> bool {
        self.negative && self.mantissa != 0
    }

    /// `eval_multiply`: exact product, rounded once.
    pub(crate) fn mul(self, other: Self) -> Self {
        if self.mantissa == 0 || other.mantissa == 0 {
            return Self::ZERO;
        }
        Self::round(
            U256::mul(self.mantissa, other.mantissa),
            self.exponent + other.exponent,
            false,
            self.negative != other.negative,
        )
    }

    /// `eval_divide`: correctly rounded quotient. A zero divisor is not
    /// reachable from the price helpers and yields zero instead of infinity.
    pub(crate) fn div(self, other: Self) -> Self {
        if self.mantissa == 0 || other.mantissa == 0 {
            return Self::ZERO;
        }
        // Both significands lie in [2^112, 2^113), so shifting the dividend
        // by 115 bits leaves a 115 or 116 bit quotient: the 113 kept bits, a
        // guard bit, and at least one more bit, with the remainder as sticky.
        const SHIFT: u32 = BITS + 2;
        let (quotient, remainder) = U256::from_u128(self.mantissa)
            .shl(SHIFT)
            .div_rem(other.mantissa);
        Self::round(
            quotient,
            self.exponent - other.exponent - SHIFT as i32,
            remainder != 0,
            self.negative != other.negative,
        )
    }

    /// `do_eval_subtract` for two non-negative operands, including boost's
    /// shortcut for exponent gaps wider than the significand.
    pub(crate) fn sub(self, other: Self) -> Self {
        debug_assert!(!self.is_negative() && !other.is_negative());
        if self.mantissa == 0 {
            return Self {
                negative: other.mantissa != 0,
                ..other
            };
        }
        if other.mantissa == 0 {
            return self;
        }
        let bits = BITS as i32;
        let a_lsb = self.mantissa.trailing_zeros();
        let b_lsb = other.mantissa.trailing_zeros();
        let a_not_smaller = self.exponent > other.exponent
            || (self.exponent == other.exponent && self.mantissa >= other.mantissa);
        if a_not_smaller {
            let gap = self.exponent - other.exponent;
            if gap <= bits {
                let shifted = U256::from_u128(self.mantissa).shl(gap as u32);
                Self::round(
                    shifted.sub(U256::from_u128(other.mantissa)),
                    other.exponent,
                    false,
                    false,
                )
            } else if gap == bits + 1 && a_lsb == BITS - 1 && b_lsb != BITS - 1 {
                let value = U256::from_u128(self.mantissa)
                    .shl(1)
                    .sub(U256::from_u128(1));
                Self::round(value, self.exponent - 1, false, false)
            } else {
                self
            }
        } else {
            let gap = other.exponent - self.exponent;
            if gap <= bits {
                let shifted = U256::from_u128(other.mantissa).shl(gap as u32);
                Self::round(
                    shifted.sub(U256::from_u128(self.mantissa)),
                    self.exponent,
                    false,
                    true,
                )
            } else if gap == bits + 1 && a_lsb != BITS - 1 && b_lsb != 0 {
                let value = U256::from_u128(other.mantissa)
                    .shl(1)
                    .sub(U256::from_u128(1));
                Self::round(value, other.exponent - 1, false, true)
            } else {
                Self {
                    negative: true,
                    ..other
                }
            }
        }
    }

    /// `convert_to<uint64_t>` for a value already known to fit: truncation
    /// toward zero, zero for negative or sub-unit values.
    pub(crate) fn to_u64_truncated(self) -> u64 {
        if self.mantissa == 0 || self.negative {
            return 0;
        }
        if self.exponent >= 0 {
            // At least 2^112: callers guard with `> u64::MAX` first.
            return u64::MAX;
        }
        let shift = self.exponent.unsigned_abs();
        if shift >= BITS {
            return 0;
        }
        (self.mantissa >> shift) as u64
    }
}

impl PartialOrd for Quad {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Quad {
    fn cmp(&self, other: &Self) -> Ordering {
        let sign = |value: &Self| -> i8 {
            if value.mantissa == 0 {
                0
            } else if value.negative {
                -1
            } else {
                1
            }
        };
        let (left, right) = (sign(self), sign(other));
        if left != right || left == 0 {
            return left.cmp(&right);
        }
        let magnitude = self
            .exponent
            .cmp(&other.exponent)
            .then(self.mantissa.cmp(&other.mantissa));
        if left > 0 {
            magnitude
        } else {
            magnitude.reverse()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip_exactly() {
        for value in [1_u64, 2, 3, 10_000, 1 << 53, (1 << 53) + 1, u64::MAX] {
            assert_eq!(Quad::from_u64(value).to_u64_truncated(), value);
        }
        assert_eq!(Quad::from_u64(0), Quad::ZERO);
    }

    #[test]
    fn wide_integers_round_to_nearest_even() {
        // 2^113 + 1 is a tie between 2^113 and 2^113 + 2: even wins.
        let tie = (1_u128 << 113) + 1;
        assert_eq!(Quad::from_u128(tie), Quad::from_u128(1 << 113));
        // 2^113 + 3 is a tie between + 2 and + 4: + 4 is even.
        let tie = (1_u128 << 113) + 3;
        assert_eq!(Quad::from_u128(tie), Quad::from_u128((1 << 113) + 4));
    }

    #[test]
    fn division_truncates_like_the_reference() {
        let seven = Quad::from_u64(7);
        let two = Quad::from_u64(2);
        assert_eq!(seven.div(two).to_u64_truncated(), 3);
        assert!(Quad::from_u64(1).div(Quad::from_u64(3)) < Quad::from_u64(1));
        assert_eq!(
            Quad::from_u64(1).div(Quad::from_u64(3)).to_u64_truncated(),
            0
        );
    }

    #[test]
    fn subtraction_signs_and_ordering() {
        let five = Quad::from_u64(5);
        let eight = Quad::from_u64(8);
        assert!(five.sub(eight).is_negative());
        assert_eq!(eight.sub(five).to_u64_truncated(), 3);
        assert_eq!(five.sub(five), Quad::ZERO);
        assert!(five.sub(eight) < Quad::ZERO);
        assert!(Quad::ZERO < five);
    }
}
