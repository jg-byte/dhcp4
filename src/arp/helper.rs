// SPDX-License-Identifier: GPL-3.0-only

//! `dhcp4arp`, the ARP helper: probes addresses for conflicts on behalf of
//! `dhcp4d`, so that `dhcp4d` holds no packet socket.
//!
//! It holds one ARP packet socket per interface: inherited as `arp.<iface>`,
//! or opened at startup with `CAP_NET_RAW`, which it then gives up. The server
//! channel is either an inherited `arp-ipc` socket or a connection to a
//! named Unix listener owned by the server.
//! Its [`Engine`](super::engine::Engine) accepts [requests](super::ipc)
//! only on its own interfaces, only for exactly the addresses `dhcp4d` may
//! allocate on each, and only so many at once. It exits when `dhcp4d` closes
//! the channel, or on `SIGTERM` or `SIGINT`.

#[cfg(target_os = "linux")]
mod linux;
mod options;

pub use options::Options;

#[cfg(target_os = "linux")]
pub use linux::run_with;

/// Run from process arguments.
///
/// # Errors
///
/// Bad arguments, or any error from [`run_with`].
#[cfg(target_os = "linux")]
pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    match crate::cli::arp_helper_service()? {
        Some((options, identity)) => linux::run_as(&options, identity),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests;
