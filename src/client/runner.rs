// SPDX-License-Identifier: GPL-3.0-only

//! dhcp4c persistence and Linux event loop.

mod linux;
mod recovery;

pub use linux::run_with;

/// Run from process arguments. Library callers can use [`run_with`] directly.
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::client_service()? {
        Some((options, identity)) => linux::run_as(&options, identity),
        None => Ok(()),
    }
}
