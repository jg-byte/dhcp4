// SPDX-License-Identifier: GPL-3.0-only

//! dhcp4c persistence and Linux event loop.

mod linux;
mod recovery;

pub use linux::{run, run_with};
