// SPDX-License-Identifier: GPL-3.0-only

use core::error::Error;
use core::fmt::{self, Display, Formatter};

/// A rate or burst that cannot be represented by a quota.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidQuota {
    /// A rate must replenish at least one unit per period.
    ZeroRate,
    /// Replenishing one unit would take less than one nanosecond.
    RateTooHigh,
    /// A full budget must admit at least one unit.
    ZeroBurst,
    /// The time to restore a full burst exceeds the clock range.
    BurstOverflow,
}

impl Display for InvalidQuota {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::ZeroRate => "rate must be positive",
            Self::RateTooHigh => "rate exceeds one unit per nanosecond",
            Self::ZeroBurst => "burst must be positive",
            Self::BurstOverflow => "burst duration exceeds the clock range",
        })
    }
}

impl Error for InvalidQuota {}
