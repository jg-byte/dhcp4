// SPDX-License-Identifier: GPL-3.0-only

use core::num::NonZeroU32;
use core::time::Duration;

use super::{Budget, Quota, Rejection};

/// Independent budgets for up to `COUNT` active keys.
///
/// The table stores keys inline and scans at most `COUNT` entries per lookup.
/// Use small, fixed-size keys to bound memory. An idle entry can be reused
/// for another key. Its replacement starts with the default quota.
///
/// Use [`Buckets`](crate::Buckets) if retaining keys is undesirable.
#[derive(Clone, Debug)]
pub struct Keyed<Key, const COUNT: usize> {
    quota: Quota,
    entries: [Option<Entry<Key>>; COUNT],
}

#[derive(Clone, Debug)]
struct Entry<Key> {
    key: Key,
    budget: Budget,
}

impl<Key: Eq, const COUNT: usize> Keyed<Key, COUNT> {
    /// Start an empty table. A zero-sized table always refuses new keys.
    #[must_use]
    pub const fn new(quota: Quota) -> Self {
        Self {
            quota,
            entries: [const { None }; COUNT],
        }
    }

    /// Spend units for one key. New keys occupy a slot only on success.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Full`] when every slot is busy with another key,
    /// or the reason the individual budget rejected the charge.
    pub fn try_charge(
        &mut self,
        key: Key,
        now: Duration,
        cost: NonZeroU32,
    ) -> Result<(), Rejection> {
        // A match later in the array takes precedence over a reusable slot.
        let mut reusable = None;
        for slot in &mut self.entries {
            if let Some(entry) = slot {
                if entry.key == key {
                    return entry.budget.try_charge(now, cost);
                }
                if !entry.budget.is_idle(now) {
                    continue;
                }
            }
            reusable = Some(slot);
        }
        let slot = reusable.ok_or(Rejection::Full)?;
        let mut budget = Budget::new(self.quota);
        budget.try_charge(now, cost)?;
        *slot = Some(Entry { key, budget });
        Ok(())
    }

    /// Borrow a resident budget for a refund or quota change. A custom quota
    /// lasts only while the entry is resident. This never creates an entry.
    #[must_use]
    pub fn budget_mut(&mut self, key: &Key) -> Option<&mut Budget> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|entry| &entry.key == key)
            .map(|entry| &mut entry.budget)
    }

    /// Drop every fully recovered key immediately, including any per-key quota.
    /// Admission never requires a periodic cleanup task.
    pub fn prune_idle(&mut self, now: Duration) {
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|entry| entry.budget.is_idle(now)) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests;
