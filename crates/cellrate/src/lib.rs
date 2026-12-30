// SPDX-License-Identifier: GPL-3.0-only

//! Rate limiting with the Generic Cell Rate Algorithm (GCRA).
//!
//! Start with `RateLimiter::try_new_per_second(100)?` for a thread-safe limit.
//! Call `allow()?` on each request. A fresh limiter admits a burst of 100
//! requests and restores one unit every 10 ms. Use [`Quota::with_burst`] to
//! adjust the burst independently of the sustained rate.
//!
//! Both features are enabled by default. `std` provides `RateLimiter` and
//! `Sharded`. `async-retry` adds asynchronous retries with a caller-supplied
//! timer. No feature requires an external crate or starts a thread.
//!
//! With default features disabled, [`Budget`], [`Buckets`] and [`Keyed`]
//! work without an allocator or a system clock. Supply elapsed time on
//! each call. [`Buckets`] shares a fixed number of budgets across byte keys.
//! [`Keyed`] keeps independent budgets and reuses only idle entries.
//!
//! # Choosing a rate
//!
//! Set the interval to the time it takes to earn one event. For ten events
//! per second, use 100 ms. The burst is the maximum number of events that
//! can pass at once after an idle period.
//!
//! With a 100 ms interval and a burst of two, successive calls to
//! [`Budget::allow`] produce these results.
//!
//! | Elapsed time | Admitted | Reason |
//! | --- | --- | --- |
//! | 0 ms | Yes | The budget starts full. |
//! | 0 ms | Yes | The second event spends the rest of the burst. |
//! | 99 ms | No | Less than one interval has passed. |
//! | 100 ms | Yes | One event has become available. |
//! | 300 ms | Yes | Two idle intervals restored the full burst. |
//! | 300 ms | Yes | The second event spends the rest of the burst. |
//!
//! Supply elapsed time from the same monotonic origin on every call.
//! Admission updates the budget immediately. A rejected event leaves it
//! unchanged, so retrying early does not delay the next available event.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(any(test, kani)),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod buckets;
mod budget;
mod invalid_quota;
mod keyed;
#[cfg(feature = "std")]
mod locked;
#[cfg(kani)]
mod proofs;
mod quota;
#[cfg(feature = "std")]
mod rate_limiter;
mod rejection;
#[cfg(feature = "async-retry")]
mod retry;
#[cfg(feature = "std")]
mod sharded;

pub use buckets::Buckets;
pub use budget::Budget;
pub use invalid_quota::InvalidQuota;
pub use keyed::Keyed;
pub use quota::Quota;
#[cfg(feature = "std")]
pub use rate_limiter::RateLimiter;
pub use rejection::Rejection;
#[cfg(feature = "async-retry")]
pub use retry::retry;
#[cfg(feature = "std")]
pub use sharded::Sharded;
