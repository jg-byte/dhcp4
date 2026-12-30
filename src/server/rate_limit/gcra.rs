// SPDX-License-Identifier: GPL-3.0-only

//! Generic Cell Rate Algorithm (GCRA) monotonic packet rate limiter.

use std::num::NonZeroU32;
use std::time::Duration;

use super::MonoTime;

/// Generic Cell Rate Algorithm (GCRA) rate limiter: smooth pacing with a
/// bounded burst and no second-boundary double-bursts.
///
/// The theoretical arrival time of the next packet is held as `backlog`
/// after the latest arrival, so the limiter only ever measures time between
/// arrivals and its arithmetic stays within the bound checked by [`Gcra::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcra {
    latest: Option<MonoTime>,
    backlog: Duration,
    emission: Duration,
    tolerance: Duration,
}

impl Gcra {
    /// A limiter admitting one packet per `emission` with at most `burst`
    /// back-to-back packets, or `None` if `burst` emission intervals do not
    /// fit in a [`Duration`].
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

    /// The same limiter with no packets seen.
    const fn fresh(self) -> Self {
        Self {
            latest: None,
            backlog: Duration::ZERO,
            ..self
        }
    }

    /// Return `true` if a packet arriving at `now` conforms to the rate/burst.
    #[must_use]
    pub fn allow(&mut self, now: MonoTime) -> bool {
        let pending = self.pending(now);
        if pending > self.tolerance {
            return false;
        }
        // At most `tolerance + emission`, which `new` checked fits.
        self.backlog = pending + self.emission;
        self.latest = Some(self.latest.map_or(now, |latest| latest.max(now)));
        true
    }

    /// Time from `now` until the next packet's theoretical arrival, or zero.
    fn pending(&self, now: MonoTime) -> Duration {
        self.latest.map_or(Duration::ZERO, |latest| {
            self.backlog
                .saturating_sub(now.saturating_duration_since(latest))
        })
    }
}

/// Number of direct-mapped per-MAC GCRA buckets (power of two).
///
/// MACs that hash to the same bucket share one limiter until it goes idle; the
/// isolation guarantee is per bucket, not per MAC.
pub const PER_MAC_GCRA_BUCKETS: usize = 64;

/// 32-bit FNV-1a offset basis.
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
const FNV_PRIME: u32 = 0x0100_0193;

/// A fixed set of budgets indexed by MAC address. Colliding senders
/// share the same budget. Each bucket regains its full burst once idle.
#[derive(Clone, Debug)]
pub struct PerMacGcra {
    buckets: [Gcra; PER_MAC_GCRA_BUCKETS],
}

impl PerMacGcra {
    /// One `limiter` per bucket, each starting with no packets seen.
    #[must_use]
    pub const fn new(limiter: Gcra) -> Self {
        Self {
            buckets: [limiter.fresh(); PER_MAC_GCRA_BUCKETS],
        }
    }

    pub(super) fn bucket(mac: [u8; 6]) -> usize {
        // FNV-1a over the six octets, masked to the power-of-two table size.
        let mut h = FNV_OFFSET_BASIS;
        for b in mac {
            h ^= u32::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        (h as usize) & (PER_MAC_GCRA_BUCKETS - 1)
    }

    /// Return `true` if `mac` conforms to its per-client rate/burst at `now`.
    #[must_use]
    pub fn allow(&mut self, mac: [u8; 6], now: MonoTime) -> bool {
        self.buckets[Self::bucket(mac)].allow(now)
    }
}
