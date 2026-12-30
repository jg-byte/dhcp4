// SPDX-License-Identifier: GPL-3.0-only

//! Request admission for DHCPv4 pools.
//!
//! Each pool uses a [`LocalRateLimiter`] by default. It checks a shared
//! [MAC bucket](PerMacGcra) before charging the [pool budget](Gcra).
//!
//! To change the policy, pass a [`RateLimiter`] to [`Pool::try_with_rate_limiter`][pool]
//! or a factory to [`ServerOptions::try_with_rate_limiters`][server].
//!
//! [pool]: super::Pool::try_with_rate_limiter
//! [server]: crate::config::ServerOptions::try_with_rate_limiters

mod gcra;
mod local_rate_limiter;
mod per_mac_gcra;

pub use gcra::Gcra;
pub use local_rate_limiter::{DEFAULT_GCRA, DEFAULT_PER_MAC_GCRA, LocalRateLimiter, RateLimiter};
pub use per_mac_gcra::PerMacGcra;
