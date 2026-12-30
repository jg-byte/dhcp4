// SPDX-License-Identifier: GPL-3.0-only

//! Drive the DHCP state machine with Linux sockets, carrier events and timers.

mod client_runner;
mod link;
mod network;
mod poll;
mod sockets;

pub(super) use client_runner::run_as;
pub use client_runner::run_with;
