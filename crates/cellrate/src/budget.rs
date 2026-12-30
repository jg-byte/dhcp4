// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{Quota, Rejection};

/// A rate limit for one stream of events.
///
/// Copying a budget creates an independent snapshot. Keep using the same
/// instance for events that share a limit. Supply elapsed time since a fixed
/// origin. Earlier timestamps count as simultaneous with the last update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    quota: Quota,
    latest: Duration,
    // Time until the full burst is available again, relative to latest.
    backlog: Duration,
}

impl Budget {
    /// Start with the entire burst available.
    #[must_use]
    pub const fn new(quota: Quota) -> Self {
        Self {
            quota,
            latest: Duration::ZERO,
            backlog: Duration::ZERO,
        }
    }

    /// The current rate and burst limit, independent of spent capacity.
    #[must_use]
    pub const fn quota(&self) -> Quota {
        self.quota
    }

    /// Spend one unit if available. A rejection leaves the budget unchanged.
    #[must_use]
    pub fn allow(&mut self, now: Duration) -> bool {
        let pending = self.pending(now);
        if pending > self.quota.tolerance {
            return false;
        }
        self.commit(now, pending + self.quota.interval);
        true
    }

    /// Preview a charge without reserving capacity.
    ///
    /// # Errors
    ///
    /// Returns the same [`Rejection`] as [`Self::try_charge`] at this instant.
    pub fn check(&self, now: Duration, cost: NonZeroU32) -> Result<(), Rejection> {
        self.next_backlog(now, cost).map(|_| ())
    }

    /// Spend `cost` units together.
    ///
    /// # Errors
    ///
    /// Returns the earliest retry delay, or the reason a retry cannot succeed.
    /// A rejected charge leaves the budget unchanged.
    pub fn try_charge(&mut self, now: Duration, cost: NonZeroU32) -> Result<(), Rejection> {
        let backlog = self.next_backlog(now, cost)?;
        self.commit(now, backlog);
        Ok(())
    }

    /// Charge every budget or leave all of them unchanged.
    ///
    /// Mutable borrows give the caller exclusive access for the entire decision.
    /// This stages one duration per budget. An empty group succeeds.
    ///
    /// # Errors
    ///
    /// Returns the longest required delay unless a budget cannot admit the
    /// cost at any representable time. In that case returns its rejection.
    pub fn try_charge_all<const COUNT: usize>(
        mut budgets: [&mut Self; COUNT],
        now: Duration,
        cost: NonZeroU32,
    ) -> Result<(), Rejection> {
        let mut staged = [Duration::ZERO; COUNT];
        let mut delay = Duration::ZERO;
        let proposals = budgets.iter().zip(&mut staged);
        for (budget, slot) in proposals {
            match budget.next_backlog(now, cost) {
                Ok(backlog) => *slot = backlog,
                Err(Rejection::RetryAfter(wait)) => delay = delay.max(wait),
                Err(reason) => return Err(reason),
            }
        }
        if !delay.is_zero() {
            return Err(Rejection::RetryAfter(delay));
        }
        let updates = budgets.iter_mut().zip(&staged);
        for (budget, &next) in updates {
            budget.commit(now, next);
        }
        Ok(())
    }

    /// Return unused units at the current rate, up to a full burst.
    ///
    /// The caller accounts for the unused work. This does not track individual
    /// charges. Refund before changing the quota to use the original rate.
    pub fn refund(&mut self, now: Duration, units: NonZeroU32) {
        let credit = self.quota.interval.saturating_mul(units.get());
        self.commit(now, self.pending(now).saturating_sub(credit));
    }

    /// Change the rate without discarding time already owed.
    ///
    /// A smaller burst can leave the budget over its new limit until the
    /// excess drains. Disabling the limit explicitly clears all debt.
    pub fn set_quota(&mut self, now: Duration, quota: Quota) {
        let backlog = if quota.interval.is_zero() {
            Duration::ZERO
        } else {
            self.pending(now)
        };
        self.commit(now, backlog);
        self.quota = quota;
    }

    #[must_use]
    pub(super) fn is_idle(&self, now: Duration) -> bool {
        now >= self.latest && self.pending(now).is_zero()
    }

    fn next_backlog(&self, now: Duration, cost: NonZeroU32) -> Result<Duration, Rejection> {
        // The tolerance already reserves one unit.
        let extra = self
            .quota
            .interval
            .checked_mul(cost.get() - 1)
            .ok_or(Rejection::ExceedsBurst)?;
        let room = self
            .quota
            .tolerance
            .checked_sub(extra)
            .ok_or(Rejection::ExceedsBurst)?;
        let pending = self.pending(now);
        let latest = self.latest.max(now);
        let wait = pending.saturating_sub(room);
        if !wait.is_zero() {
            let retry = latest.checked_add(wait).ok_or(Rejection::ClockExhausted)?;
            return Err(Rejection::RetryAfter(retry.saturating_sub(now)));
        }
        // pending + extra <= tolerance. The constructor checked the last addition.
        Ok(pending + extra + self.quota.interval)
    }

    fn commit(&mut self, now: Duration, backlog: Duration) {
        self.backlog = backlog;
        self.latest = self.latest.max(now);
    }

    #[must_use]
    fn pending(&self, now: Duration) -> Duration {
        self.backlog.saturating_sub(now.saturating_sub(self.latest))
    }
}

#[cfg(test)]
mod tests;
