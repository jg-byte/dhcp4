// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::num::NonZeroU32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::time::Duration;

use rustix::event::{Nsecs, PollFd, PollFlags, Secs, Timespec, poll};
use rustix::io::Errno;
use rustix::net::netlink::SocketAddrNetlink;
use rustix::net::sockopt::{
    Timeout, set_socket_broadcast, set_socket_reuseaddr, set_socket_timeout, socket_broadcast,
    socket_domain, socket_protocol, socket_type,
};
use rustix::net::{
    AddressFamily, Protocol, RecvFlags, SendFlags, SocketFlags, SocketType, bind, getpeername,
    getsockname, ipproto, recv, recvfrom, send, socket_with,
};

use crate::lease::{PrefixLen, UnicastIpv4};
use crate::sys;
use crate::wire::{Mtu, RX_BUF_LEN, UnicastMac};

use super::{CarrierUpdate, IfIndex, IfaceName, parse_link_carrier_event};

const RTMGRP_LINK: u32 = 1;
/// Room for a whole `RTM_NEWLINK` event, statistics included.
const LINK_EVENT_BUF_LEN: usize = 32 * 1024;
const MAX_LINK_DRAIN: usize = 64;

// A datagram that fills the extra byte was either oversized or truncated.
pub(crate) const UDP_RX_BUF_LEN: usize = RX_BUF_LEN + 1;

/// Receive one datagram, and where it came from, if it is complete, nonempty
/// and, given `source_port`, sent from that port.
pub(crate) fn recv_dhcp_udp<'a>(
    socket: &UdpSocket,
    buffer: &'a mut [u8; UDP_RX_BUF_LEN],
    source_port: Option<u16>,
) -> io::Result<Option<(&'a [u8], std::net::SocketAddr)>> {
    let (len, source) = socket.recv_from(buffer)?;
    let admitted = crate::resilience::udp_datagram_allowed(
        len != 0,
        len <= RX_BUF_LEN,
        source_port.is_none_or(|port| source.port() == port),
    );
    Ok(admitted.then(|| (&buffer[..len], source)))
}

/// Create a UDP socket bound to `0.0.0.0:<port>` on a specific interface.
///
/// Sets `SO_REUSEADDR`, `SO_BROADCAST`, and `SO_BINDTODEVICE` **before**
/// calling `bind()`, which is required on Linux so multiple VLAN sockets
/// can bind `:67` on distinct interfaces without `EADDRINUSE`.
pub fn bind_iface_udp(
    iface: &IfaceName,
    port: u16,
    timeout: Option<Duration>,
) -> io::Result<UdpSocket> {
    let fd = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(ipproto::UDP),
    )?;
    set_socket_reuseaddr(&fd, true)?;
    set_socket_broadcast(&fd, true)?;
    sys::bind_to_device(fd.as_fd(), iface)?;
    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    bind(&fd, &addr)?;
    let sock = UdpSocket::from(fd);
    if timeout.is_some() {
        sock.set_read_timeout(timeout)?;
    }
    Ok(sock)
}

/// Bind a UDP socket to `0.0.0.0:<port>` on the interface `ifindex` with
/// `SO_BINDTOIFINDEX`, so it stays on that interface whatever it is renamed
/// to and is never moved to another interface given its name.
pub fn bind_ifindex_udp(ifindex: IfIndex, port: u16) -> io::Result<UdpSocket> {
    let fd = socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        Some(ipproto::UDP),
    )?;
    set_socket_reuseaddr(&fd, true)?;
    set_socket_broadcast(&fd, true)?;
    sys::bind_to_ifindex(fd.as_fd(), ifindex)?;
    bind(&fd, &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))?;
    Ok(UdpSocket::from(fd))
}

/// Adopt an inherited (socket-activated) descriptor for `iface`, after checking it
/// is exactly what [`bind_iface_udp`] creates: an unconnected IPv4 UDP socket bound
/// to `0.0.0.0:<port>` on `iface` with `SO_BROADCAST` set.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_iface_udp(fd: OwnedFd, iface: &IfaceName, port: u16) -> io::Result<UdpSocket> {
    let mismatch = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
    match socket_domain(&fd) {
        Ok(AddressFamily::INET) => {}
        Ok(_) => return Err(mismatch("not an IPv4 socket".into())),
        Err(Errno::NOTSOCK) => return Err(mismatch("not a socket".into())),
        Err(e) => return Err(e.into()),
    }
    if socket_type(&fd)? != SocketType::DGRAM || socket_protocol(&fd)? != Some(ipproto::UDP) {
        return Err(mismatch("not a UDP socket".into()));
    }
    // Before the address: connecting also narrows the local address.
    if getpeername(&fd).is_ok() {
        return Err(mismatch("connected to a single peer".into()));
    }
    let expected = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
    let local = SocketAddrV4::try_from(getsockname(&fd)?)
        .map_err(|_| mismatch("local address is not IPv4".into()))?;
    if local != expected {
        return Err(mismatch(format!("bound to {local}, expected {expected}")));
    }
    let device = sys::bound_device(fd.as_fd())?;
    if device != iface.as_str().as_bytes() {
        let bound = if device.is_empty() {
            "no device".to_owned()
        } else {
            format!("device {}", String::from_utf8_lossy(&device))
        };
        return Err(mismatch(format!(
            "bound to {bound} (SO_BINDTODEVICE), expected {iface}"
        )));
    }
    if !socket_broadcast(&fd)? {
        return Err(mismatch("SO_BROADCAST is not set".into()));
    }
    Ok(UdpSocket::from(fd))
}

/// The interface `sock` is bound to (`SO_BINDTODEVICE`), if any: for a socket
/// [`adopt_iface_udp`] accepted, the index an interface's other sockets must share.
///
/// # Errors
///
/// The error from inspecting `sock`.
pub fn bound_ifindex(sock: impl AsFd) -> io::Result<Option<IfIndex>> {
    Ok(IfIndex::new(sys::bound_ifindex(sock.as_fd())?))
}

/// `ETH_P_ARP`: the one protocol an adopted ARP socket may receive.
const ETH_P_ARP: u16 = 0x0806;
/// `ETH_P_IP`: IPv4.
const ETH_P_IP: u16 = 0x0800;
/// `ARPHRD_ETHER`: Ethernet, the only link ARP probing runs on.
const ARPHRD_ETHER: u16 = 1;

/// An `AF_PACKET` socket that receives only ARP, on one Ethernet interface.
pub struct ArpSocket {
    socket: BoundPacketSocket,
    ifindex: IfIndex,
    mac: UnicastMac,
}

impl ArpSocket {
    /// The socket itself.
    #[must_use]
    pub fn socket(&self) -> &BoundPacketSocket {
        &self.socket
    }

    /// The interface the socket is bound to.
    #[must_use]
    pub fn ifindex(&self) -> IfIndex {
        self.ifindex
    }

    /// The interface's MAC address when the socket was adopted.
    #[must_use]
    pub fn mac(&self) -> UnicastMac {
        self.mac
    }
}

/// Adopt `fd` as the ARP socket for `iface`, whose index is `ifindex`, after checking
/// it is what a launcher creates for `dhcp4d`: `socket(AF_PACKET, SOCK_RAW,
/// htons(ETH_P_ARP))`, bound to that interface, which must be Ethernet. Take
/// `ifindex` from [`bound_ifindex`] on the interface's adopted DHCP socket, so
/// that checking needs no new socket.
///
/// The socket is made nonblocking. It can still send any frame on `iface`: only
/// what it receives is limited.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_iface_arp(fd: OwnedFd, iface: &IfaceName, ifindex: IfIndex) -> io::Result<ArpSocket> {
    let mismatch = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
    match socket_domain(&fd) {
        Ok(AddressFamily::PACKET) => {}
        Ok(_) => return Err(mismatch("not a packet (AF_PACKET) socket".into())),
        Err(Errno::NOTSOCK) => return Err(mismatch("not a socket".into())),
        Err(e) => return Err(e.into()),
    }
    if socket_type(&fd)? != SocketType::RAW {
        return Err(mismatch("not a raw (SOCK_RAW) packet socket".into()));
    }
    let name = sys::packet_name(fd.as_fd())?;
    if name.protocol != ETH_P_ARP {
        return Err(mismatch(format!(
            "receives protocol {:#06x}, expected ARP ({ETH_P_ARP:#06x})",
            name.protocol
        )));
    }
    let Some(bound) = u32::try_from(name.ifindex).ok().and_then(IfIndex::new) else {
        return Err(mismatch("not bound to an interface".into()));
    };
    if bound != ifindex {
        return Err(mismatch(format!(
            "bound to interface index {bound}, expected {ifindex} ({iface})"
        )));
    }
    if name.hatype != ARPHRD_ETHER {
        return Err(mismatch(format!("{iface} is not an Ethernet interface")));
    }
    let mac = name
        .mac
        .and_then(UnicastMac::new)
        .ok_or_else(|| mismatch(format!("{iface} has no unicast MAC address")))?;
    rustix::io::ioctl_fionbio(&fd, true)?;
    Ok(ArpSocket {
        socket: BoundPacketSocket { fd },
        ifindex,
        mac,
    })
}

/// Check that `fd` carries exactly the receive filter `expected`, locked, so
/// that it cannot be removed, replaced, or escaped by rebinding the socket.
fn check_locked_filter(fd: &OwnedFd, expected: &[crate::raw::FilterInsn]) -> io::Result<()> {
    let mismatch = |what: &str| io::Error::new(io::ErrorKind::InvalidInput, what.to_owned());
    let filter = sys::socket_filter(fd.as_fd())?;
    if filter.is_empty() {
        return Err(mismatch("has no receive filter (SO_ATTACH_FILTER)"));
    }
    if filter != expected {
        return Err(mismatch("unexpected receive filter"));
    }
    if !sys::filter_locked(fd.as_fd())? {
        return Err(mismatch(
            "its receive filter is not locked (SO_LOCK_FILTER)",
        ));
    }
    Ok(())
}

/// Adopt `fd` as `dhcp4c`'s DHCP packet socket on `ifindex`, after checking it
/// is what [`crate::raw::linux::PacketSocket::bind`] makes, with the filter
/// locked: `socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP))` bound to
/// `ifindex`, receiving only [`crate::raw::DHCP_CLIENT_FILTER`]'s frames.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_client_packet(fd: OwnedFd, ifindex: IfIndex) -> io::Result<BoundPacketSocket> {
    let mismatch = |what: String| io::Error::new(io::ErrorKind::InvalidInput, what);
    match socket_domain(&fd) {
        Ok(AddressFamily::PACKET) => {}
        Ok(_) => return Err(mismatch("not a packet (AF_PACKET) socket".into())),
        Err(Errno::NOTSOCK) => return Err(mismatch("not a socket".into())),
        Err(e) => return Err(e.into()),
    }
    if socket_type(&fd)? != SocketType::RAW {
        return Err(mismatch("not a raw (SOCK_RAW) packet socket".into()));
    }
    let name = sys::packet_name(fd.as_fd())?;
    if name.protocol != ETH_P_IP {
        return Err(mismatch(format!(
            "receives protocol {:#06x}, expected IPv4 ({ETH_P_IP:#06x})",
            name.protocol
        )));
    }
    if u32::try_from(name.ifindex).ok() != Some(ifindex.get()) {
        return Err(mismatch(format!(
            "bound to interface index {}, expected {ifindex}",
            name.ifindex
        )));
    }
    check_locked_filter(&fd, &crate::raw::DHCP_CLIENT_FILTER)?;
    Ok(BoundPacketSocket { fd })
}

/// Adopt a filtered ARP socket for `iface`, as [`adopt_iface_arp`]
/// does, and check that it receives only ARP frames, under
/// [`crate::raw::ARP_FILTER`], locked.
///
/// # Errors
///
/// `InvalidInput` describing the first mismatch, or the error from inspecting `fd`.
pub fn adopt_filtered_arp(
    fd: OwnedFd,
    iface: &IfaceName,
    ifindex: IfIndex,
) -> io::Result<ArpSocket> {
    check_locked_filter(&fd, &crate::raw::ARP_FILTER)?;
    adopt_iface_arp(fd, iface, ifindex)
}

/// Open the socket [`adopt_filtered_arp`] accepts, which needs `CAP_NET_RAW`.
/// The filter is locked before the socket receives anything.
///
/// # Errors
///
/// The kernel refused the socket, or `iface` is not a usable Ethernet interface.
pub fn bind_filtered_arp(ifindex: IfIndex, iface: &IfaceName) -> io::Result<ArpSocket> {
    let socket = UnboundPacketSocket::open(SocketType::RAW, rustix::net::eth::ARP)?;
    socket.attach_locked_filter(&crate::raw::ARP_FILTER)?;
    let socket = socket.bind_ifindex(ifindex, None)?;
    adopt_filtered_arp(socket.into(), iface, ifindex)
}

/// Original name for the WAN client's filtered ARP socket.
pub use adopt_filtered_arp as adopt_client_arp;

/// Typestate handle for a freshly opened `AF_PACKET` socket that has not yet
/// been bound to an interface. Only [`BoundPacketSocket`] exposes I/O.
pub struct UnboundPacketSocket {
    protocol_be: u16,
    fd: OwnedFd,
}

/// An `AF_PACKET` socket bound to a specific interface via `bind(sockaddr_ll)`.
pub struct BoundPacketSocket {
    fd: OwnedFd,
}

impl UnboundPacketSocket {
    /// Open a socket that receives nothing until it is bound.
    pub fn open(sock_type: SocketType, proto: Protocol) -> io::Result<Self> {
        let fd = socket_with(
            AddressFamily::PACKET,
            sock_type,
            SocketFlags::CLOEXEC,
            // Protocol zero prevents frames queuing across all interfaces before bind.
            None,
        )
        .map_err(io::Error::from)?;
        let protocol_be = u16::try_from(proto.as_raw().get()).map_err(io::Error::other)?;
        Ok(Self { protocol_be, fd })
    }

    /// Attach `filter` and lock it (`SO_LOCK_FILTER`), as a launcher does for
    /// the sockets it makes for `dhcp4c`, before binding.
    ///
    /// # Errors
    ///
    /// The kernel refused the filter or the lock.
    pub fn attach_locked_filter(&self, filter: &[crate::raw::FilterInsn]) -> io::Result<()> {
        sys::attach_filter(self.fd.as_fd(), filter)?;
        sys::lock_filter(self.fd.as_fd())
    }

    /// Bind to one interface and start receiving. `timeout` limits how long a
    /// receive may wait.
    pub fn bind_ifindex(
        self,
        ifindex: IfIndex,
        timeout: Option<Duration>,
    ) -> io::Result<BoundPacketSocket> {
        sys::bind_packet_iface(self.fd.as_fd(), ifindex.get(), self.protocol_be)?;
        if timeout.is_some() {
            set_socket_timeout(&self.fd, Timeout::Recv, timeout).map_err(io::Error::from)?;
        }
        Ok(BoundPacketSocket { fd: self.fd })
    }
}

/// The descriptor, for a launcher to pass on (see [`adopt_iface_arp`]).
impl From<UnboundPacketSocket> for OwnedFd {
    fn from(sock: UnboundPacketSocket) -> Self {
        sock.fd
    }
}

/// The descriptor, for a launcher to pass on (see [`adopt_iface_arp`]).
impl From<BoundPacketSocket> for OwnedFd {
    fn from(sock: BoundPacketSocket) -> Self {
        sock.fd
    }
}

impl AsFd for BoundPacketSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl BoundPacketSocket {
    pub(crate) fn enable_auxdata(&self) -> io::Result<()> {
        sys::enable_packet_auxdata(self.fd.as_fd())
    }

    pub(crate) fn recv_with_checksum_status(&self, buf: &mut [u8]) -> io::Result<(usize, bool)> {
        sys::recv_packet(self.fd.as_fd(), buf)
    }

    /// Wait for a frame and copy it to `buf`. Returns its length.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = recv(&self.fd, buf, RecvFlags::empty()).map_err(io::Error::from)?;
        Ok(n)
    }

    /// Copy a waiting frame to `buf`, or fail with `WouldBlock` if there is
    /// none.
    pub fn recv_nonblocking(&self, buf: &mut [u8]) -> io::Result<usize> {
        let (n, _) = recv(&self.fd, buf, RecvFlags::DONTWAIT).map_err(io::Error::from)?;
        Ok(n)
    }

    /// Discard stale frames without letting a busy link monopolize the caller.
    pub(crate) fn drain(&self) {
        const MAX_FRAMES: usize = 1024;
        // Packet sockets consume a whole frame even when the buffer is shorter.
        for _ in 0..MAX_FRAMES {
            if self.recv_nonblocking(&mut [0]).is_err() {
                break;
            }
        }
    }

    /// Wait up to `timeout` for a frame. Returns whether one is ready.
    pub fn poll_readable(&self, timeout: Duration) -> io::Result<bool> {
        let ts = Timespec {
            tv_sec: Secs::try_from(timeout.as_secs()).unwrap_or(Secs::MAX),
            tv_nsec: Nsecs::from(timeout.subsec_nanos()),
        };
        match poll(&mut [PollFd::new(&self.fd, PollFlags::IN)], Some(&ts)) {
            Ok(n) => Ok(n > 0),
            Err(Errno::INTR) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Send a whole frame through the bound interface.
    pub fn send(&self, frame: &[u8]) -> io::Result<usize> {
        send(&self.fd, frame, SendFlags::empty()).map_err(io::Error::from)
    }
}

mod command;

use command::from_kernel;
pub use command::{Kernel, NetlinkSocket, TransactionError, Transport};

/// Non-blocking `AF_NETLINK` `RTMGRP_LINK` multicast listener for instant
/// physical carrier changes (`IFF_LOWER_UP`).
pub struct LinkMonitor {
    fd: OwnedFd,
    ifindex: IfIndex,
}

impl AsFd for LinkMonitor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl LinkMonitor {
    /// Start listening for changes to one interface.
    pub fn open(ifindex: IfIndex) -> io::Result<Self> {
        let fd = socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )?;
        let local = SocketAddrNetlink::new(0, RTMGRP_LINK);
        bind(&fd, &local)?;
        Ok(Self { fd, ifindex })
    }

    /// Read the waiting events and summarize how the carrier changed.
    pub fn drain_carrier_update(&self) -> io::Result<CarrierUpdate> {
        let mut update = CarrierUpdate::default();
        let mut buf = vec![0u8; LINK_EVENT_BUF_LEN];
        for _ in 0..MAX_LINK_DRAIN {
            match recvfrom(&self.fd, &mut buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
                Ok((_, n, from)) => {
                    if !from_kernel(from) {
                        continue;
                    }
                    // A cut-short event may hide a carrier change: the
                    // caller asks the kernel for the carrier instead.
                    let event = buf.get(..n).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("link event of {n} bytes exceeds {LINK_EVENT_BUF_LEN}"),
                        )
                    })?;
                    update = update.merge(parse_link_carrier_event(event, self.ifindex));
                }
                Err(Errno::AGAIN) => break,
                Err(Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
        Ok(update)
    }
}

impl LinkMonitor {
    /// Read every waiting event, and say whether one reported the interface
    /// removed. An error, including events lost to a full queue (`ENOBUFS`),
    /// means a removal may have gone unseen.
    ///
    /// # Errors
    ///
    /// The error from receiving, or an event longer than any link event.
    pub fn drain_removal(&self) -> io::Result<bool> {
        let mut removed = false;
        let mut buf = vec![0u8; LINK_EVENT_BUF_LEN];
        loop {
            match recvfrom(&self.fd, &mut buf, RecvFlags::DONTWAIT | RecvFlags::TRUNC) {
                Ok((_, n, from)) => {
                    if !from_kernel(from) {
                        continue;
                    }
                    let event = buf.get(..n).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("link event of {n} bytes exceeds {LINK_EVENT_BUF_LEN}"),
                        )
                    })?;
                    removed |= crate::netlink::parse_link_removed(event, self.ifindex);
                }
                Err(Errno::AGAIN) => return Ok(removed),
                Err(Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
    }
}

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
pub fn apply_ipv4(
    ifindex: u32,
    assignment: super::Ipv4Assignment,
    metric: NonZeroU32,
) -> io::Result<()> {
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

#[cfg(test)]
mod tests;
