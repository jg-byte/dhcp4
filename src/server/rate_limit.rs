// SPDX-License-Identifier: GPL-3.0-only

//! Request admission for DHCPv4 pools.
//!
//! Supply a [`RateLimiter`] to [`Pool::try_with_rate_limiter`](super::Pool::try_with_rate_limiter)
//! or a factory to [`ServerOptions::try_with_rate_limiters`](crate::config::ServerOptions::try_with_rate_limiters).
//! The default policy keeps one fixed-size set of budgets per pool.

mod gcra;
mod local_rate_limiter;
mod per_mac_gcra;

pub use gcra::Gcra;
pub use local_rate_limiter::{DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, LocalRateLimiter, RateLimiter};
pub use per_mac_gcra::PerMacGcra;
