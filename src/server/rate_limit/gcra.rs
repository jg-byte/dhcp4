// SPDX-License-Identifier: GPL-3.0-only

//! Apply the server's monotonic clock to a single GCRA budget.

use std::num::NonZeroU32;
use std::time::Duration;

use flowlimit::{Budget, Quota};

use crate::server::MonoTime;

/// A packet rate limiter using the Generic Cell Rate Algorithm (GCRA).
///
/// A burst of two at ten packets per second lets two packets through
/// immediately. A third must wait 100 ms.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// use dhcp4::server::{Gcra, MonoTime};
///
/// let interval = Duration::from_millis(100);
/// let burst = NonZeroU32::new(2).expect("a burst must allow at least one packet");
/// let mut limiter = Gcra::new(interval, burst).expect("200 ms fits in a duration");
/// let start = MonoTime::default();
/// assert!(limiter.allow(start));
/// assert!(limiter.allow(start));
/// assert!(!limiter.allow(MonoTime::new(Duration::from_millis(99))));
/// assert!(limiter.allow(MonoTime::new(interval)));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcra(pub(super) Budget);

impl Gcra {
    /// Restore capacity for one packet per `interval`, up to `burst` packets.
    /// A zero interval admits every packet. Returns `None` if the full burst
    /// duration exceeds [`Duration::MAX`].
    #[must_use]
    pub const fn new(interval: Duration, burst: NonZeroU32) -> Option<Self> {
        match Quota::new(interval, burst) {
            Some(quota) => Some(Self(Budget::new(quota))),
            None => None,
        }
    }

    /// Return `true` and charge one packet if the budget permits it.
    /// Rejections leave the budget unchanged. Earlier timestamps cannot
    /// move the limiter's clock back.
    #[must_use]
    pub fn allow(&mut self, now: MonoTime) -> bool {
        self.0.allow(now.since_origin())
    }
}
