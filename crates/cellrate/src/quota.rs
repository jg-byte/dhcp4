// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

/// The time to replenish one unit and the maximum accumulated credit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quota {
    pub(super) interval: Duration,
    // Maximum backlog that leaves room for one more unit.
    pub(super) tolerance: Duration,
}

impl Quota {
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
