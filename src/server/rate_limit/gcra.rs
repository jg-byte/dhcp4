// SPDX-License-Identifier: GPL-3.0-only

//! Apply the server's monotonic clock to a single GCRA budget.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::gcra::Budget;
use crate::server::MonoTime;

/// A packet rate limiter with smooth pacing and a bounded burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gcra(pub(super) Budget);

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
