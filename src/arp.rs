// SPDX-License-Identifier: GPL-3.0-only

//! RFC 5227 / RFC 826 IPv4 Address Conflict Detection (ACD).
//!
//! Builds RFC 5227 Section 2.1.1 ARP Probes (`spa = 0.0.0.0, tpa = target_ip`) and
//! detects colliding ARP requests or replies from any other hardware address.

pub mod engine;
mod frame;
pub mod helper;
pub mod ipc;

/// Address conflict detection on Linux.
#[cfg(target_os = "linux")]
pub mod linux;

pub use frame::{
    ARP_PACKET_LEN, ETH_ARP_FRAME_LEN, PROBE_INTERVAL, PROBE_NUM, build_arp_announce,
    build_arp_announce_frame, build_arp_probe, build_arp_probe_frame, is_arp_conflict,
};

#[cfg(target_os = "linux")]
pub(crate) use frame::Observation;

#[cfg(test)]
mod tests;
