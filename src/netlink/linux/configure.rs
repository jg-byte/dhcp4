// SPDX-License-Identifier: GPL-3.0-only

//! One-shot network changes using a fresh netlink socket.

use std::io;
use std::num::NonZeroU32;

use super::NetlinkSocket;
use crate::lease::{PrefixLen, UnicastIpv4};
use crate::netlink::{IfIndex, Ipv4Assignment};
use crate::wire::Mtu;
/// Bring interface `ifindex` up (`IFF_UP`) via `AF_NETLINK` (`RTM_NEWLINK`).
pub fn set_link_up(ifindex: u32) -> io::Result<()> {
    let idx = IfIndex::new(ifindex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))?;
    Ok(NetlinkSocket::open()?.set_link_up(idx)?)
}

/// Set interface MTU (`IFLA_MTU`) via `AF_NETLINK` (`RTM_NEWLINK`).
pub fn set_mtu(ifindex: u32, mtu: Mtu) -> io::Result<()> {
    let idx = IfIndex::new(ifindex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))?;
    Ok(NetlinkSocket::open()?.set_mtu(idx, mtu)?)
}

/// Set the address, default route and MTU of a lease on an interface.
pub fn apply_ipv4(ifindex: u32, assignment: Ipv4Assignment, metric: NonZeroU32) -> io::Result<()> {
    let idx = IfIndex::new(ifindex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))?;
    Ok(NetlinkSocket::open()?.apply_ipv4(idx, assignment, metric)?)
}

/// Remove an address and its default route from an interface.
pub fn clear_ipv4(
    ifindex: u32,
    ip: UnicastIpv4,
    prefix: PrefixLen,
    gateway: Option<UnicastIpv4>,
    metric: NonZeroU32,
) -> io::Result<()> {
    let idx = IfIndex::new(ifindex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))?;
    Ok(NetlinkSocket::open()?.clear_ipv4(idx, ip, prefix, gateway, metric)?)
}

/// Remove every default route with `metric` and address on `ifindex` that
/// carries this client's marks; see [`NetlinkSocket::purge`].
pub fn purge(ifindex: u32, metric: NonZeroU32) -> io::Result<()> {
    let idx = IfIndex::new(ifindex)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid interface index"))?;
    Ok(NetlinkSocket::open()?.purge(idx, metric)?)
}
