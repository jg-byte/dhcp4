// SPDX-License-Identifier: GPL-3.0-only

//! Request admission for DHCPv4 pools.
//!
//! Supply a [`RateLimiter`] to [`Pool::try_with_rate_limiter`](super::Pool::try_with_rate_limiter)
//! or a factory to [`ServerOptions::with_rate_limiters`](crate::config::ServerOptions::with_rate_limiters).
//! The default policy keeps one fixed-size set of budgets per pool.

mod gcra;

use std::num::NonZeroU32;
use std::time::Duration;

pub use gcra::{Gcra, PerMacGcra};

use super::MonoTime;

/// Default pacing for the whole pool: a 15 ms emission interval (~66 pkt/s)
/// with a 64-packet burst.
pub const DEFAULT_GCRA: Gcra = Gcra::new(Duration::from_millis(15), NonZeroU32::new(64).unwrap())
    .expect("the default burst fits in a Duration");

/// Default interval for each MAC bucket is 250 ms (4 packets per second)
/// with an initial burst of 8 packets.
pub const DEFAULT_PER_MAC_GCRA: Gcra =
    Gcra::new(Duration::from_millis(250), NonZeroU32::new(8).unwrap())
        .expect("the default burst fits in a Duration");

/// Decides whether a request may be answered, charging its sender's budget.
///
/// The pool checks each incoming BOOTREQUEST once before changing leases.
/// A completed probe continues the original request without another check.
/// Implementations run on the event loop and should avoid blocking.
pub trait RateLimiter {
    /// Whether a request from `mac` arriving at `now` may be answered.
    fn admit(&mut self, mac: [u8; 6], now: MonoTime) -> bool;
}

/// Check the client's MAC bucket before spending the pool's budget.
#[derive(Clone, Debug)]
pub struct LocalRateLimiter {
    per_mac: PerMacGcra,
    pool: Gcra,
}

impl LocalRateLimiter {
    /// Pace each client with `per_mac` and the whole pool with `pool`.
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

#[cfg(kani)]
mod proofs;
