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
pub use linux::{run, run_with, run_with_lease_store};

#[cfg(test)]
mod tests;
