// SPDX-License-Identifier: GPL-3.0-only

mod command;
mod configure;
mod link_monitor;
mod sockets;

/// Original name for the WAN client's filtered ARP socket.
pub use adopt_filtered_arp as adopt_client_arp;
pub use command::{Kernel, NetlinkSocket, TransactionError, Transport};
pub use configure::{apply_ipv4, clear_ipv4, purge, set_link_up, set_mtu};
pub use link_monitor::LinkMonitor;
pub use sockets::{
    ArpSocket, BoundPacketSocket, UnboundPacketSocket, adopt_client_packet, adopt_filtered_arp,
    adopt_iface_arp, adopt_iface_udp, bind_filtered_arp, bind_iface_udp, bind_ifindex_udp,
    bound_ifindex,
};
pub(crate) use sockets::{UDP_RX_BUF_LEN, recv_dhcp_udp};

#[cfg(test)]
mod tests;
