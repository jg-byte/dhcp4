// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
use std::time::Duration;

use super::{Gcra, PerMacGcra};
use crate::server::MonoTime;

/// The pool admits a burst of 64 packets and recovers one packet every 15 ms.
pub const DEFAULT_GCRA: Gcra = Gcra::new(
    Duration::from_millis(15),
    NonZeroU32::new(64).expect("the pool burst is nonzero"),
)
.expect("the default burst fits in a Duration");

/// Each MAC bucket admits a burst of 8 packets and recovers one packet every 250 ms.
pub const DEFAULT_PER_MAC_GCRA: Gcra = Gcra::new(
    Duration::from_millis(250),
    NonZeroU32::new(8).expect("the per-MAC burst is nonzero"),
)
.expect("the default burst fits in a Duration");

/// Decides whether a request may be answered, charging its sender's budget.
///
/// The pool checks each incoming BOOTREQUEST once before changing leases.
/// A completed probe continues the original request without another check.
/// Implementations run on the event loop and should avoid blocking.
pub trait RateLimiter {
    /// Whether a request from `mac` arriving at `now` may be answered.
    #[must_use]
    fn admit(&mut self, mac: [u8; 6], now: MonoTime) -> bool;
}

/// Limits requests by MAC bucket and across the whole pool.
///
/// The MAC bucket is checked first. If it rejects a request, the pool
/// budget is unchanged. If it admits a request, the charge stands even
/// if the pool then rejects it.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// use dhcp4::server::{DEFAULT_GCRA, Gcra, LocalRateLimiter, MonoTime, RateLimiter};
///
/// let interval = Duration::from_secs(1);
/// let per_mac = Gcra::new(interval, NonZeroU32::MIN).expect("one second fits in a duration");
/// let mut limiter = LocalRateLimiter::new(per_mac, DEFAULT_GCRA);
/// let client = [0x02, 0, 0, 0, 0, 1];
/// let start = MonoTime::default();
/// assert!(limiter.admit(client, start));
/// assert!(!limiter.admit(client, start));
/// assert!(limiter.admit(client, MonoTime::new(interval)));
/// ```
#[derive(Clone, Debug)]
pub struct LocalRateLimiter {
    per_mac: PerMacGcra,
    pool: Gcra,
}

impl LocalRateLimiter {
    /// Start each [MAC bucket](PerMacGcra) with a full `per_mac` budget.
    /// The pool keeps any charges already made against `pool`.
    #[must_use]
    pub const fn new(per_mac: Gcra, pool: Gcra) -> Self {
        Self {
            per_mac: PerMacGcra::new(per_mac),
            pool,
        }
    }
}

impl Default for LocalRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_PER_MAC_GCRA, DEFAULT_GCRA)
    }
}

impl RateLimiter for LocalRateLimiter {
    fn admit(&mut self, mac: [u8; 6], now: MonoTime) -> bool {
        self.per_mac.allow(mac, now) && self.pool.allow(now)
    }
}

#[cfg(test)]
mod tests;
