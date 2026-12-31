// SPDX-License-Identifier: GPL-3.0-only

use flowlimit::Buckets;

use super::Gcra;
use crate::server::MonoTime;

const MAC_BUCKETS: usize = 64;

/// Maps MAC addresses to 64 budgets without storing the addresses.
///
/// Senders that hash to the same bucket share its budget. One busy sender
/// can throttle another. Idle buckets recover without a cleanup task.
#[derive(Clone, Debug)]
pub struct PerMacGcra(Buckets<MAC_BUCKETS>);

impl PerMacGcra {
    /// Start each MAC bucket with a fresh copy of the configured budget.
    #[must_use]
    pub const fn new(limiter: Gcra) -> Self {
        let Gcra(budget) = limiter;
        Self(Buckets::new(budget.quota()))
    }

    /// Charge the bucket selected by the six octets of `mac`.
    #[must_use]
    pub fn allow(&mut self, mac: [u8; 6], now: MonoTime) -> bool {
        self.0.allow(&mac, now.since_origin())
    }
}

#[cfg(test)]
mod tests;
