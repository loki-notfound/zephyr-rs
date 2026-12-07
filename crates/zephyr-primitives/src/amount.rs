//! Atomic amount helpers.
//!
//! Zephyr uses 12 decimal places, exactly like Monero. One coin is
//! `10^12` atomic units. Both constants are copied from
//! `cryptonote_config.h` (`COIN` and `CRYPTONOTE_DISPLAY_DECIMAL_POINT`).

use core::fmt;

/// Number of decimal places used when displaying amounts.
pub const DISPLAY_DECIMAL_POINT: u32 = 12;

/// Atomic units per coin (`COIN` in `cryptonote_config.h`).
pub const COIN: u64 = 1_000_000_000_000;

/// An unsigned atomic amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AtomicAmount(pub u64);

impl AtomicAmount {
    /// Zero atomic units.
    pub const ZERO: Self = Self(0);

    /// Build an amount from atomic units.
    #[must_use]
    pub const fn from_atomic(value: u64) -> Self {
        Self(value)
    }

    /// Return the raw atomic value.
    #[must_use]
    pub const fn atomic(self) -> u64 {
        self.0
    }

    /// Convert whole coins to atomic units, returning `None` on overflow.
    #[must_use]
    pub const fn from_coins(coins: u64) -> Option<Self> {
        match coins.checked_mul(COIN) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// Split into whole coins and the fractional remainder.
    #[must_use]
    pub const fn split(self) -> (u64, u64) {
        (self.0 / COIN, self.0 % COIN)
    }
}

impl fmt::Display for AtomicAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (whole, fraction) = self.split();
        if fraction == 0 {
            write!(f, "{whole}")
        } else {
            let mut digits = [b'0'; DISPLAY_DECIMAL_POINT as usize];
            let mut value = fraction;
            let mut index = digits.len();
            while index > 0 {
                index -= 1;
                digits[index] = b'0' + u8::try_from(value % 10).unwrap_or(0);
                value /= 10;
            }
            let end = digits
                .iter()
                .rposition(|digit| *digit != b'0')
                .map_or(0, |position| position + 1);
            let text = core::str::from_utf8(&digits[..end]).map_err(|_| fmt::Error)?;
            write!(f, "{whole}.{text}")
        }
    }
}

impl From<u64> for AtomicAmount {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl From<AtomicAmount> for u64 {
    fn from(value: AtomicAmount) -> Self {
        value.0
    }
}
