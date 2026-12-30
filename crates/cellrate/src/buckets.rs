// SPDX-License-Identifier: GPL-3.0-only

use core::time::Duration;

use super::Budget;

/// 32-bit FNV-1a offset basis.
const FNV_OFFSET_BASIS: u32 = 0x811c_9dc5;

/// 32-bit FNV-1a prime.
const FNV_PRIME: u32 = 0x0100_0193;

/// A fixed array of rate limits indexed by byte keys.
///
/// The low bits of a 32-bit FNV-1a hash select the bucket. Different keys
/// can spend the same budget, so one busy key can cause another to be
/// throttled. For strict per-key limits, give each key its own [`Budget`].
///
/// Memory use depends on `COUNT` alone. Each call hashes the supplied bytes
/// and updates at most one bucket. Idle buckets recover on their next use.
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

    /// Spend one event in the bucket selected by `key` and return `true`,
    /// or return `false` without changing it. Time follows [`Budget::allow`].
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
