// SPDX-License-Identifier: GPL-3.0-only

//! Single-threaded Linux server. Process a bounded batch per interface
//! before servicing control connections and rebuilding the wait deadline.

mod helper;
mod management;
mod poll;
mod runner;
mod startup;

pub use startup::{run, run_with, run_with_lease_store};

#[cfg(test)]
mod tests;
