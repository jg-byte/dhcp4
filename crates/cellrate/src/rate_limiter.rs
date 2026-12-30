// SPDX-License-Identifier: GPL-3.0-only

use std::num::NonZeroU32;
#[cfg(feature = "async-retry")]
use std::time::Duration;

use super::locked::Locked;
use super::{Budget, InvalidQuota, Quota, Rejection};

/// A thread-safe budget or group with a single monotonic clock.
///
/// Create the limiter once and reuse it across requests. Borrow it in scoped
/// threads or share it through an [`Arc`](std::sync::Arc).
///
/// ```
/// use cellrate::RateLimiter;
///
/// let limiter = RateLimiter::try_new_per_second(100)?;
/// if limiter.allow()? {
///     println!("request admitted");
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct RateLimiter<const COUNT: usize = 1> {
    budgets: Locked<[Budget; COUNT]>,
}

impl RateLimiter {
    /// Start with a burst of `rate` units and restore up to `rate` per second.
    /// See [`Quota::try_new_per_second`] for rounding and custom bursts.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidQuota`] for zero or more than a billion units per second.
    pub fn try_new_per_second(rate: u32) -> Result<Self, InvalidQuota> {
        Quota::try_new_per_second(rate).map(Self::new)
    }

    /// Start one shared budget with its full burst.
    #[must_use]
    pub fn new(quota: Quota) -> Self {
        Self::new_with_quotas([quota])
    }
}

impl<const COUNT: usize> RateLimiter<COUNT> {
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

    /// Spend one unit if every quota allows it. Returns `false` when limited.
    /// Waits for concurrent access but never sleeps to replenish capacity.
    ///
    /// # Errors
    ///
    /// Reports a poisoned lock or a retry outside the clock range.
    pub fn allow(&self) -> Result<bool, Rejection> {
        self.budgets
            .allow(|budgets, now| Budget::try_charge_all(budgets.each_mut(), now, NonZeroU32::MIN))
    }

    /// Attempt a weighted charge once without waiting for the lock or capacity.
    ///
    /// # Errors
    ///
    /// A zero cost returns [`Rejection::ZeroCost`]. Otherwise reports a
    /// lock failure or the rejection from [`Budget::try_charge_all`].
    pub fn try_charge(&self, cost: u32) -> Result<(), Rejection> {
        let cost = NonZeroU32::new(cost).ok_or(Rejection::ZeroCost)?;
        self.budgets
            .try_update(|budgets, now| Budget::try_charge_all(budgets.each_mut(), now, cost))
    }

    /// Wait for capacity in every budget and charge exactly once.
    ///
    /// Pass your runtime's sleep function. It receives the retry delay or a
    /// one millisecond backoff on lock contention. No lock is held while
    /// waiting. Dropping a pending future spends nothing. Refunds and rate
    /// changes do not wake a waiting task.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use cellrate::{RateLimiter, Rejection};
    ///
    /// async fn send_request<Sleep: Future<Output = ()>>(
    ///     limiter: &RateLimiter,
    ///     sleep: impl FnMut(Duration) -> Sleep,
    /// ) -> Result<(), Rejection> {
    ///     limiter.acquire(1, sleep).await?;
    ///     // Send the request here.
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns a rejection immediately for zero, an impossible charge, a
    /// poisoned lock or a retry outside the clock range.
    #[cfg(feature = "async-retry")]
    pub async fn acquire<Sleep: Future<Output = ()>>(
        &self,
        cost: u32,
        sleep: impl FnMut(Duration) -> Sleep,
    ) -> Result<(), Rejection> {
        super::retry::acquire(|| self.try_charge(cost), sleep).await
    }

    /// Refund unused units to every budget at the current rates.
    ///
    /// # Errors
    ///
    /// Zero units return [`Rejection::ZeroCost`]. A busy or poisoned lock
    /// prevents the refund and returns the corresponding lock error.
    pub fn try_refund(&self, units: u32) -> Result<(), Rejection> {
        let units = NonZeroU32::new(units).ok_or(Rejection::ZeroCost)?;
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
