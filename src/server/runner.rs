// SPDX-License-Identifier: GPL-3.0-only

//! Per-interface lease state and the Linux event loop.

#[cfg(any(target_os = "linux", test))]
mod control;
mod detached_leases;
mod engine;
mod lane;
mod names;
mod probes;
#[cfg(any(target_os = "linux", test))]
mod reservations;

pub use engine::{ProbeRequest, ReplyDatagram, Server, ServerAction};
use lane::{CommitMode, Incoming, Lane};

#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
pub use linux::{run_with, run_with_lease_store};

/// Run from process arguments. Library callers can use [`run_with`] directly.
#[cfg(target_os = "linux")]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::server_service()? {
        Some((options, identity)) => linux::run_as(options, identity),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
