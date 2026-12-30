// SPDX-License-Identifier: GPL-3.0-only

use std::array;
use std::hash::{BuildHasher, Hash, RandomState};
use std::num::NonZeroU32;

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

    /// Charge one key without taking any other shard's lock.
    ///
    /// # Errors
    ///
    /// Returns [`Rejection::Contended`] or [`Rejection::Poisoned`] on lock
    /// failure, or the rejection from [`Keyed::try_charge`].
    pub fn try_charge(&self, key: Key, cost: NonZeroU32) -> Result<(), Rejection> {
        let shard = self.shard(&key);
        shard.try_update(|table, now| table.try_charge(key, now, cost))
    }

    fn shard(&self, key: &Key) -> &Locked<Keyed<Key, SLOTS>> {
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
