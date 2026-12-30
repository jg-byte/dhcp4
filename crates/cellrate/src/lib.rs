// SPDX-License-Identifier: GPL-3.0-only

//! Rate limiting with the Generic Cell Rate Algorithm (GCRA).
//!
//! Use [`Budget`] for a single stream of events. Use [`Buckets`] to share a
//! fixed number of budgets across byte keys. For independent per-key limits,
//! [`Keyed`] retains a fixed number of keys and reuses only idle entries.
//! All three work without allocation or a system clock.
//!
//! Enable `std` for `Shared` groups and independent `Sharded` key tables.
//! Enable `async-retry` for asynchronous retries with a caller-supplied
//! wait policy. These features are independent and disabled by default.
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
mod keyed;
#[cfg(feature = "std")]
mod locked;
#[cfg(kani)]
mod proofs;
mod quota;
mod rejection;
#[cfg(feature = "async-retry")]
mod retry;
#[cfg(feature = "std")]
mod sharded;
#[cfg(feature = "std")]
mod shared;

pub use buckets::Buckets;
pub use budget::Budget;
pub use keyed::Keyed;
pub use quota::Quota;
pub use rejection::Rejection;
#[cfg(feature = "async-retry")]
pub use retry::retry;
#[cfg(feature = "std")]
pub use sharded::Sharded;
#[cfg(feature = "std")]
pub use shared::Shared;
