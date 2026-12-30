// SPDX-License-Identifier: GPL-3.0-only

//! Apply the server's clock and MAC address policy to GCRA budgets.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::gcra::{BucketedGcra, Gcra as Budget};
use crate::server::MonoTime;

/// A packet rate limiter with smooth pacing and a bounded burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcra(Budget);

impl Gcra {
    /// Admit one packet per `emission` with up to `burst` packets at once.
    /// Return `None` if the burst duration would overflow.
    #[must_use]
    pub const fn new(emission: Duration, burst: NonZeroU32) -> Option<Self> {
        match Budget::new(emission, burst) {
            Some(budget) => Some(Self(budget)),
            None => None,
        }
    }

    /// Charge one packet if the budget permits it at `now`.
    #[must_use]
    pub fn allow(&mut self, now: MonoTime) -> bool {
        self.0.allow(now.since_origin())
    }
}

const PER_MAC_GCRA_BUCKETS: usize = 64;

/// A fixed set of budgets indexed by MAC address. Colliding senders
/// share the same budget. Each bucket regains its full burst once idle.
#[derive(Clone, Debug)]
pub struct PerMacGcra(BucketedGcra<PER_MAC_GCRA_BUCKETS>);

impl PerMacGcra {
    /// Start each MAC bucket with a fresh copy of the configured budget.
    #[must_use]
    pub const fn new(limiter: Gcra) -> Self {
        Self(BucketedGcra::new(limiter.0))
    }

    /// Charge the bucket selected by the six octets of `mac`.
    #[must_use]
    pub fn allow(&mut self, mac: [u8; 6], now: MonoTime) -> bool {
        self.0.allow(&mac, now.since_origin())
    }
}
