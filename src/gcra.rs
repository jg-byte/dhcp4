// SPDX-License-Identifier: GPL-3.0-only

//! Generic Cell Rate Algorithm (GCRA) with bounded, allocation-free budgets.
//!
//! Pass time as a duration since a fixed origin. The caller supplies the
//! clock. Only arrival times and budgets are retained, never the keys.

use core::num::NonZeroU32;
use core::time::Duration;

/// A single budget with smooth pacing and a bounded burst.
///
/// The theoretical arrival time of the next event is held as `backlog`
/// after the latest arrival, so the limiter only ever measures time between
/// arrivals and its arithmetic stays within the bound checked by [`Gcra::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcra {
    latest: Option<Duration>,
    backlog: Duration,
    emission: Duration,
    tolerance: Duration,
}

impl Gcra {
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
    const fn fresh(self) -> Self {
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
    fn pending(&self, now: Duration) -> Duration {
        self.latest.map_or(Duration::ZERO, |latest| {
            self.backlog.saturating_sub(now.saturating_sub(latest))
        })
    }
}

/// 32-bit FNV-1a offset basis.
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
const FNV_PRIME: u32 = 0x0100_0193;

/// A fixed number of independent budgets selected by hashing a byte string.
/// Keys that collide share a budget. Use this when bounded memory matters
/// more than exact per-key isolation.
#[derive(Clone, Debug)]
pub struct BucketedGcra<const N: usize> {
    buckets: [Gcra; N],
}

impl<const N: usize> BucketedGcra<N> {
    /// Start every bucket with a full burst, even if the template was used.
    /// The bucket count must be a nonzero power of two, checked at compile time.
    #[must_use]
    pub const fn new(template: Gcra) -> Self {
        const { assert!(N.is_power_of_two(), "bucket count must be a power of two") }
        Self {
            buckets: [template.fresh(); N],
        }
    }

    /// Charge the budget shared by all keys in this bucket.
    #[must_use]
    pub fn allow(&mut self, key: &[u8], now: Duration) -> bool {
        let mut hash = FNV_OFFSET_BASIS;
        for &byte in key {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        self.buckets[(hash as usize) & (N - 1)].allow(now)
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests;
