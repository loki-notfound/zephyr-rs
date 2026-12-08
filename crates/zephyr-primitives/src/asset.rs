//! Multi-asset identifiers used by Zephyr Protocol.
//!
//! The C++ reference keeps two generations of asset names. The current names
//! (`ZPH`, `ZSD`, `ZRS`, `ZYS`) were introduced with the Djed rewrite while the
//! legacy names (`ZEPH`, `ZEPHUSD`, `ZEPHRSV`, `ZYIELD`) remain accepted by
//! several code paths. Both spellings map to the same asset here.

use core::fmt;
use core::str::FromStr;

/// A Zephyr asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "std", derive(serde::Serialize, serde::Deserialize))]
pub enum Asset {
    /// Native coin, legacy name `ZEPH`.
    Zph,
    /// Stable coin, legacy name `ZEPHUSD`.
    Zsd,
    /// Reserve coin, legacy name `ZEPHRSV`.
    Zrs,
    /// Yield coin, legacy name `ZYIELD`.
    Zys,
}

impl Asset {
    /// Canonical three letter ticker.
    #[must_use]
    pub const fn ticker(self) -> &'static str {
        match self {
            Self::Zph => "ZPH",
            Self::Zsd => "ZSD",
            Self::Zrs => "ZRS",
            Self::Zys => "ZYS",
        }
    }

    /// Legacy ticker accepted by the transition-era C++ code paths.
    #[must_use]
    pub const fn legacy_ticker(self) -> &'static str {
        match self {
            Self::Zph => "ZEPH",
            Self::Zsd => "ZEPHUSD",
            Self::Zrs => "ZEPHRSV",
            Self::Zys => "ZYIELD",
        }
    }

    /// Parse either the current or the legacy spelling.
    #[must_use]
    pub fn parse_any(value: &str) -> Option<Self> {
        match value {
            "ZPH" | "ZEPH" => Some(Self::Zph),
            "ZSD" | "ZEPHUSD" => Some(Self::Zsd),
            "ZRS" | "ZEPHRSV" => Some(Self::Zrs),
            "ZYS" | "ZYIELD" => Some(Self::Zys),
            _ => None,
        }
    }

    /// All assets in declaration order.
    pub const ALL: [Self; 4] = [Self::Zph, Self::Zsd, Self::Zrs, Self::Zys];
}

impl fmt::Display for Asset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.ticker())
    }
}

/// Error returned when an asset ticker is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseAssetError;

impl fmt::Display for ParseAssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown Zephyr asset ticker")
    }
}

impl FromStr for Asset {
    type Err = ParseAssetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_any(s).ok_or(ParseAssetError)
    }
}
