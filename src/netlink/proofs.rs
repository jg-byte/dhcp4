// SPDX-License-Identifier: GPL-3.0-only

//! Kani proof harnesses for the `netlink` module.

use std::net::Ipv4Addr;

use super::message::MAX_IPV4_PREFIX;
use super::{IfIndex, is_off_subnet, parse_link_carrier_event};

/// The gateway is off-link exactly when its first `prefix` bits differ from
/// the address's, and always for a host route.
#[kani::proof]
fn off_subnet_compares_exactly_the_prefix_bits() {
    let ip = Ipv4Addr::from(kani::any::<u32>());
    let gw = Ipv4Addr::from(kani::any::<u32>());
    let prefix: u8 = kani::any();
    let host_bits = u32::from(MAX_IPV4_PREFIX.saturating_sub(prefix));
    let network = |addr: Ipv4Addr| u64::from(u32::from(addr)) >> host_bits;
    assert_eq!(
        is_off_subnet(ip, prefix, gw),
        prefix >= MAX_IPV4_PREFIX || network(ip) != network(gw)
    );
}

/// Walking any datagram of up to 40 bytes, room for one link message, never
/// panics. Unit tests check the carrier state it reports.
#[kani::proof]
#[kani::unwind(4)]
fn netlink_carrier_parser_never_panics() {
    let Some(target) = IfIndex::new(kani::any()) else {
        return;
    };
    let event: [u8; 40] = kani::any();
    let elen = kani::any_where(|n: &usize| *n <= event.len());
    let _ = parse_link_carrier_event(&event[..elen], target);
}
