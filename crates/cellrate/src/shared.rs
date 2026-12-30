// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;

use super::locked::Locked;
use super::{Budget, Quota, Rejection};

/// A thread-safe budget or group with a single monotonic clock.
///
/// Borrow the same instance across scoped threads, or use [`Arc`](std::sync::Arc)
/// when workers need shared ownership. Every operation attempts the lock
/// once. The caller decides how to handle contention.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::time::Duration;
///
/// use cellrate::{Quota, Shared};
///
/// let quota = Quota::new(Duration::from_secs(1), NonZeroU32::MIN).expect("one second fits");
/// let limiter = Shared::new(quota);
/// limiter.try_charge(NonZeroU32::MIN).expect("initial burst");
/// ```
#[derive(Debug)]
pub struct Shared<const COUNT: usize = 1> {
    budgets: Locked<[Budget; COUNT]>,
}

impl Shared {
    /// Start one shared budget with its full burst.
    #[must_use]
    pub fn new(quota: Quota) -> Self {
        Self::new_with_quotas([quota])
    }
}

impl<const COUNT: usize> Shared<COUNT> {
    /// Start a nonempty group of budgets that always charge together.
    #[must_use]
    pub fn new_with_quotas(quotas: [Quota; COUNT]) -> Self {
        const {
            assert!(COUNT > 0, "a shared limiter needs at least one quota");
        }
        Self {
            budgets: Locked::new(quotas.map(Budget::new)),
        }
    }

    /// Charge the group at a single timestamp after acquiring the lock.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Contended`] or [`Rejection::Poisoned`] on lock
    /// failure, or the rejection from [`Budget::try_charge_all`].
    pub fn try_charge(&self, cost: NonZeroU32) -> Result<(), Rejection> {
        self.budgets
            .try_update(|budgets, now| Budget::try_charge_all(budgets.each_mut(), now, cost))
    }

    /// Refund unused units to every budget at the current rates.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Contended`] or [`Rejection::Poisoned`] on lock failure.
    pub fn try_refund(&self, units: NonZeroU32) -> Result<(), Rejection> {
        self.budgets.try_update(|budgets, now| {
            for budget in budgets {
                budget.refund(now, units);
            }
            Ok(())
        })
    }

    /// Apply [`Budget::set_quota`] to every budget in order under one lock.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Contended`] or [`Rejection::Poisoned`] on lock failure.
    pub fn try_set_quotas(&self, quotas: [Quota; COUNT]) -> Result<(), Rejection> {
        self.budgets.try_update(|budgets, now| {
            let changes = budgets.iter_mut().zip(quotas);
            for (budget, quota) in changes {
                budget.set_quota(now, quota);
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
