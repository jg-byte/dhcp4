// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::InvalidQuota;

const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// The time to replenish one unit and the maximum accumulated credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    pub(super) interval: Duration,
    // Maximum backlog that leaves room for one more unit.
    pub(super) tolerance: Duration,
}

impl Quota {
    /// Restore `rate` units per second and allow a burst of `rate` units.
    ///
    /// Fractional nanoseconds round up so that the sustained rate never
    /// exceeds the request. Use [`Self::with_burst`] to change the burst.
    ///
    /// # Errors
    ///
    /// Rejects zero and rates above one unit per nanosecond.
    pub fn try_new_per_second(rate: u32) -> Result<Self, InvalidQuota> {
        let rate = NonZeroU32::new(rate).ok_or(InvalidQuota::ZeroRate)?;
        if rate.get() > NANOS_PER_SECOND {
            return Err(InvalidQuota::RateTooHigh);
        }
        let nanos = NANOS_PER_SECOND.div_ceil(rate.get());
        Self::new(Duration::from_nanos(u64::from(nanos)), rate).ok_or(InvalidQuota::BurstOverflow)
    }

    /// Change how many units can pass at once without changing the interval.
    ///
    /// # Errors
    ///
    /// Rejects zero and bursts whose refill time exceeds [`Duration::MAX`].
    pub fn with_burst(self, burst: u32) -> Result<Self, InvalidQuota> {
        let burst = NonZeroU32::new(burst).ok_or(InvalidQuota::ZeroBurst)?;
        Self::new(self.interval, burst).ok_or(InvalidQuota::BurstOverflow)
    }

    /// Allow up to `burst` units at once and restore one unit per `interval`.
    ///
    /// Returns `None` if the whole burst would exceed [`Duration::MAX`].
    /// A zero interval disables limiting, including the burst limit.
    #[must_use]
    pub const fn new(interval: Duration, burst: NonZeroU32) -> Option<Self> {
        let Some(tolerance) = interval.checked_mul(burst.get() - 1) else {
            return None;
        };
        if tolerance.checked_add(interval).is_none() {
            return None;
        }
        Some(Self {
            interval,
            tolerance,
        })
    }
}

#[cfg(test)]
mod tests;
