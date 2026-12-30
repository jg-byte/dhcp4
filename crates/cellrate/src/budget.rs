// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

/// A rate limit for one stream of events.
///
/// Copying a budget creates an independent snapshot of its current state.
/// Keep using the same instance for events that share a limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    latest: Option<Duration>,
    // Time from the last admitted event to the next theoretical arrival.
    // Keeping a relative duration avoids adding intervals to a timestamp.
    backlog: Duration,
    interval: Duration,
    tolerance: Duration,
}

impl Budget {
    /// Start with room for `burst` events. Each `interval` restores capacity
    /// for one event, up to the original burst. A zero interval admits every
    /// event. Returns `None` if `interval * burst` exceeds [`Duration::MAX`].
    #[must_use]
    pub const fn new(interval: Duration, burst: NonZeroU32) -> Option<Self> {
        let Some(tolerance) = interval.checked_mul(burst.get() - 1) else {
            return None;
        };
        if tolerance.checked_add(interval).is_none() {
            return None;
        }
        Some(Self {
            latest: None,
            backlog: Duration::ZERO,
            interval,
            tolerance,
        })
    }

    /// The same limiter with no events seen.
    #[must_use]
    pub(super) const fn fresh(self) -> Self {
        Self {
            latest: None,
            backlog: Duration::ZERO,
            ..self
        }
    }

    /// Return `true` and spend capacity for one event if it fits.
    ///
    /// Supply `now` as elapsed time since a fixed origin. A timestamp earlier
    /// than the latest admitted event counts as simultaneous with that event.
    /// A rejected event leaves the budget unchanged.
    #[must_use]
    pub fn allow(&mut self, now: Duration) -> bool {
        let pending = self.pending(now);
        if pending > self.tolerance {
            return false;
        }
        // The constructor checked that tolerance plus one interval fits.
        self.backlog = pending + self.interval;
        self.latest = Some(self.latest.map_or(now, |latest| latest.max(now)));
        true
    }

    /// Time from `now` until the next event's theoretical arrival, or zero.
    #[must_use]
    fn pending(&self, now: Duration) -> Duration {
        self.latest.map_or(Duration::ZERO, |latest| {
            self.backlog.saturating_sub(now.saturating_sub(latest))
        })
    }
}

#[cfg(test)]
mod tests;
