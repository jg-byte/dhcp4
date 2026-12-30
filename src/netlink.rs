// SPDX-License-Identifier: GPL-3.0-only

//! Linux `rtnetlink` message builders and sender.
//!
//! Configures IPv4 addresses (`RTM_NEWADDR`/`RTM_DELADDR`) and default routes
//! (`RTM_NEWROUTE`/`RTM_DELROUTE`) directly over `AF_NETLINK`, without
//! running other programs.

mod interface;
mod message;

/// Linux sockets for changing and watching network interfaces.
#[cfg(target_os = "linux")]
pub mod linux;

pub use interface::{
    IfIndex, IfaceName, InvalidIfIndex, InvalidIfaceName, MAX_IFACE_NAME_LEN, is_valid_iface_name,
};

pub use message::{
    AddressChange, AddressDump, AddressInfo, CarrierUpdate, ConfigError, DEFAULT_ROUTE_METRIC,
    IFAPROT_DHCP, Ipv4Assignment, LinkInfo, LinkQuery, LinkReplyError, MAX_DUMP_ENTRIES,
    MAX_DUMP_MESSAGES, RouteDump, RouteInfo, build_addr_msg, build_default_route_msg,
    build_get_addr_msg, build_get_link_msg, build_get_route_msg, build_link_up_msg, build_mac_msg,
    build_mtu_msg, first_seq, is_off_subnet, left_partial, parse_ack, parse_addr_dump,
    parse_link_carrier_event, parse_link_removed, parse_link_reply, parse_route_dump, request_id,
};

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
