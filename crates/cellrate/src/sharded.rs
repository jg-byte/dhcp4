// SPDX-License-Identifier: GPL-3.0-only

use std::array;
use std::hash::{Hash, RandomState};
use std::num::NonZeroU32;
#[cfg(feature = "async-retry")]
use std::time::Duration;

use super::locked::Locked;
use super::{Keyed, Quota, Rejection};

/// Exact per-key limits split across independent locks.
///
/// Each shard has `SLOTS` entries. Keys sharing a shard contend for its lock
/// and space, but have independent budgets. An uneven distribution can fill
/// one shard while others still have space. There is no global quota.
///
/// Use small fixed-size keys with inexpensive equality and stable hashes.
#[derive(Debug)]
pub struct Sharded<Key, const SHARDS: usize, const SLOTS: usize> {
    hash: RandomState,
    shards: [Locked<Keyed<Key, SLOTS>>; SHARDS],
}

impl<Key: Hash + Eq, const SHARDS: usize, const SLOTS: usize> Sharded<Key, SHARDS, SLOTS> {
    /// Start with empty shards. Both dimensions must be nonzero.
    #[must_use]
    pub fn new(quota: Quota) -> Self {
        const {
            assert!(
                SHARDS > 0 && SLOTS > 0,
                "each limiter needs a shard and each shard needs a slot"
            );
        }
        Self {
            hash: RandomState::new(),
            shards: array::from_fn(|_| Locked::new(Keyed::new(quota))),
        }
    }

    /// Spend one unit for `key` if available. Wait only for the shard lock.
    ///
    /// # Errors
    ///
    /// Reports a full shard, a poisoned lock or a retry outside the clock range.
    pub fn allow(&self, key: Key) -> Result<bool, Rejection> {
        self.shard(&key)
            .allow(|table, now| table.try_charge(key, now, NonZeroU32::MIN))
    }

    /// Charge one key without taking any other shard's lock.
    ///
    /// # Errors
    ///
    /// Rejects zero, lock failures and any failure of [`Keyed::try_charge`].
    pub fn try_charge(&self, key: Key, cost: u32) -> Result<(), Rejection> {
        let cost = NonZeroU32::new(cost).ok_or(Rejection::ZeroCost)?;
        let shard = self.shard(&key);
        shard.try_update(|table, now| table.try_charge(key, now, cost))
    }

    /// Wait for one key's quota, cloning the key for each attempt.
    /// The supplied sleep function receives the retry delay or a one
    /// millisecond backoff on lock contention. Cancellation during a wait
    /// spends no capacity.
    ///
    /// # Errors
    ///
    /// Retries delays and contention. Returns all other rejections immediately,
    /// including [`Rejection::Full`] if the shard has no reusable slots.
    #[cfg(feature = "async-retry")]
    pub async fn acquire<Sleep: Future<Output = ()>>(
        &self,
        key: Key,
        cost: u32,
        sleep: impl FnMut(Duration) -> Sleep,
    ) -> Result<(), Rejection>
    where
        Key: Clone,
    {
        super::retry::acquire(|| self.try_charge(key.clone(), cost), sleep).await
    }

    #[must_use]
    fn shard(&self, key: &Key) -> &Locked<Keyed<Key, SLOTS>> {
        use std::hash::BuildHasher;

        #[expect(
            clippy::cast_possible_truncation,
            reason = "only a native word of hash bits is needed"
        )]
        let index = self.hash.hash_one(key) as usize % SHARDS;
        &self.shards[index]
    }
}

#[cfg(test)]
mod tests;
