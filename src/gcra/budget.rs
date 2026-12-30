// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

/// A single budget with smooth pacing and a bounded burst.
///
/// The theoretical arrival time of the next event is held as `backlog`
/// after the latest arrival, so the limiter only ever measures time between
/// arrivals and its arithmetic stays within the bound checked by [`Budget::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    latest: Option<Duration>,
    backlog: Duration,
    emission: Duration,
    tolerance: Duration,
}

impl Budget {
    /// A limiter admitting one event per `emission` with at most `burst`
    /// back-to-back events, or `None` if `burst` emission intervals do not
    /// fit in a [`Duration`]. A zero interval admits every event.
    #[must_use]
    pub const fn new(emission: Duration, burst: NonZeroU32) -> Option<Self> {
        let Some(tolerance) = emission.checked_mul(burst.get() - 1) else {
            return None;
        };
        if tolerance.checked_add(emission).is_none() {
            return None;
        }
        Some(Self {
            latest: None,
            backlog: Duration::ZERO,
            emission,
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

    /// Charge one event if the budget permits it. An earlier timestamp
    /// cannot move the clock back or restore spent capacity.
    #[must_use]
    pub fn allow(&mut self, now: Duration) -> bool {
        let pending = self.pending(now);
        if pending > self.tolerance {
            return false;
        }
        // At most `tolerance + emission`, which `new` checked fits.
        self.backlog = pending + self.emission;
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
