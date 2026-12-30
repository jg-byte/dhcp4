// SPDX-License-Identifier: GPL-3.0-only

//! Request admission for DHCPv4 pools.
//!
//! Supply a [`RateLimiter`] to [`Pool::try_with_rate_limiter`](super::Pool::try_with_rate_limiter)
//! or a factory to [`ServerOptions::try_with_rate_limiters`](crate::config::ServerOptions::try_with_rate_limiters).
//! The default policy keeps one fixed-size set of budgets per pool.

mod gcra;
mod local_rate_limiter;

pub use gcra::{Gcra, PerMacGcra};
pub use local_rate_limiter::{DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, LocalRateLimiter, RateLimiter};

use super::MonoTime;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
