// SPDX-License-Identifier: GPL-3.0-only

use core::time::Duration;

use super::Budget;

/// 32-bit FNV-1a offset basis.
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
const FNV_PRIME: u32 = 0x0100_0193;

/// A fixed number of independent budgets selected by hashing a byte string.
/// Keys that collide share a budget. Use this when bounded memory matters
/// more than exact per-key isolation.
#[derive(Clone, Debug)]
pub struct Buckets<const COUNT: usize> {
    buckets: [Budget; COUNT],
}

impl<const COUNT: usize> Buckets<COUNT> {
    /// Start every bucket with a full burst, even if the template was used.
    /// The bucket count must be a nonzero power of two, checked at compile time.
    #[must_use]
    pub const fn new(template: Budget) -> Self {
        const {
            assert!(
                COUNT.is_power_of_two(),
                "masking the hash requires a power-of-two bucket count"
            );
        }
        Self {
            buckets: [template.fresh(); COUNT],
        }
    }

    /// Charge the budget shared by all keys in this bucket.
    #[must_use]
    pub fn allow(&mut self, key: &[u8], now: Duration) -> bool {
        let mut hash = FNV_OFFSET_BASIS;
        for &byte in key {
            hash ^= u32::from(byte);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
        self.buckets[(hash as usize) & (COUNT - 1)].allow(now)
    }
}

#[cfg(test)]
mod tests;
