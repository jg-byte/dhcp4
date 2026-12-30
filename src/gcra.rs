// SPDX-License-Identifier: GPL-3.0-only

//! Generic Cell Rate Algorithm (GCRA) with bounded, allocation-free budgets.
//!
//! Pass time as a duration since a fixed origin. The caller supplies the
//! clock. Only arrival times and budgets are retained, never the keys.

mod buckets;
mod budget;
#[cfg(kani)]
mod proofs;

pub use buckets::Buckets;
pub use budget::Budget;
