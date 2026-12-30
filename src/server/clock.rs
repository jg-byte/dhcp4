// SPDX-License-Identifier: GPL-3.0-only

//! Points and spans on the server's monotonic clock.

use std::time::Duration;

/// A point on the server's monotonic clock, measured from an arbitrary origin
/// such as service start.
///
/// Like [`std::time::Instant`], it only measures the time between two
/// points. Nothing is ever added to it, so no time calculation can overflow.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MonoTime(Duration);

impl MonoTime {
    /// The point `since_origin` after the clock's origin.
    #[must_use]
    pub const fn new(since_origin: Duration) -> Self {
        Self(since_origin)
    }

    #[must_use]
    pub(super) const fn since_origin(self) -> Duration {
        self.0
    }

    /// Time from `earlier` to `self`, or zero if `earlier` is later.
    #[must_use]
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        self.0.saturating_sub(earlier.0)
    }
}

/// How long an offer, lease or quarantine lasts: `length` from `start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Lifetime {
    start: MonoTime,
    length: Duration,
}

impl Lifetime {
    pub(super) const fn new(start: MonoTime, length: Duration) -> Self {
        Self { start, length }
    }

    pub(super) fn passed(self, now: MonoTime) -> bool {
        now.saturating_duration_since(self.start) >= self.length
    }

    /// Time left at `now`, or zero once passed.
    pub(super) fn remaining(self, now: MonoTime) -> Duration {
        self.length
            .saturating_sub(now.saturating_duration_since(self.start))
    }
}

/// Whole seconds in `d`, rounded up, so that a saved lease never ends early
/// and a saved time is never earlier than the real one.
pub(super) fn whole_secs_rounded_up(d: Duration) -> u64 {
    d.as_secs().saturating_add(u64::from(d.subsec_nanos() > 0))
}

/// The point `n` seconds after the clock's origin.
#[cfg(test)]
pub(crate) fn secs(n: u64) -> MonoTime {
    MonoTime::new(Duration::from_secs(n))
}

/// The point `n` milliseconds after the clock's origin.
#[cfg(test)]
pub(crate) fn millis(n: u64) -> MonoTime {
    MonoTime::new(Duration::from_millis(n))
}
