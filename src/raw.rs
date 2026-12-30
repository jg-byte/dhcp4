// SPDX-License-Identifier: GPL-3.0-only

//! RFC 791 / RFC 768 IPv4 + UDP framing for pre-IP `AF_PACKET` DHCPv4.
//!
//! Used by `dhcp4c` before an IPv4 address is bound on the WAN interface so
//! ISPs/switches that send unicast `DHCPOFFER`/`DHCPACK` frames to the offered
//! IP before assignment are still received.

mod frame;
/// The client's raw socket on Linux.
#[cfg(target_os = "linux")]
pub mod linux;

pub use frame::{
    ARP_FILTER, DHCP_CLIENT_FILTER, FilterInsn, MAX_IPV4_UDP_DHCP_FRAME_LEN, internet_checksum,
    unwrap_ipv4_udp, wrap_ipv4_udp, wrap_ipv4_udp_into,
};

#[cfg(feature = "fuzz-support")]
pub use frame::with_checksum_status;
