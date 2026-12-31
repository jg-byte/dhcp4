// SPDX-License-Identifier: GPL-3.0-only

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, BorrowedFd};

use rustix::net::{SocketType, eth};

use super::frame::{self, ETH_HEADER_LEN, ETHERTYPE_IPV4, MAX_IPV4_UDP_DHCP_FRAME_LEN};
use crate::netlink::IfIndex;
use crate::netlink::linux::{BoundPacketSocket, UnboundPacketSocket};
use crate::wire::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT};

/// Linux `AF_PACKET` `SOCK_RAW` transceiver bound via [`BoundPacketSocket`]
/// with `ETH_P_IP`, handling pre-IP broadcast TX and unicast/broadcast
/// `DHCPOFFER`/`DHCPACK` RX on one interface before IPv4 assignment.
///
/// It writes and reads whole Ethernet frames, so a send needs no
/// destination and leaves through the interface the socket is bound to:
/// a lock can then refuse every send that names one (see
/// [`crate::lockdown`]). A UDP socket cannot do this job: on an
/// interface without an address, the kernel takes another interface's
/// address as the source.
pub struct PacketSocket {
    sock: BoundPacketSocket,
}

impl AsFd for PacketSocket {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

impl PacketSocket {
    /// Open a socket on one interface that receives only DHCP replies, with
    /// the filter locked.
    pub fn bind(ifindex: IfIndex) -> io::Result<Self> {
        let unbound = UnboundPacketSocket::open(SocketType::RAW, eth::IP)?;
        unbound.attach_locked_filter(&super::DHCP_CLIENT_FILTER)?;
        let sock = unbound.bind_ifindex(ifindex, None)?;
        Self::adopt(sock)
    }

    /// Use `sock`, a socket a launcher made as [`PacketSocket::bind`]
    /// would (see [`crate::netlink::linux::adopt_client_packet`]).
    ///
    /// # Errors
    ///
    /// The error from enabling `PACKET_AUXDATA`.
    pub fn adopt(sock: BoundPacketSocket) -> io::Result<Self> {
        sock.enable_auxdata()?;
        Ok(Self { sock })
    }

    /// Discard whatever is queued: replies to exchanges already over,
    /// received while the socket was not being read.
    pub fn drain(&self) {
        self.sock.drain();
    }

    /// Receive a frame into `buf` and return its DHCP message, or `None` if
    /// it does not hold one.
    pub fn recv_dhcp<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
        let received = self.sock.recv_with_checksum_status(buf)?;
        let Some((ethernet, packet)) = received.bytes.split_at_checked(ETH_HEADER_LEN) else {
            return Ok(None);
        };
        if !ethernet.ends_with(&ETHERTYPE_IPV4) {
            return Ok(None);
        }
        Ok(frame::unwrap_received(
            packet,
            Some(DHCP_SERVER_PORT),
            DHCP_CLIENT_PORT,
            received.checksum_pending,
        ))
    }

    /// Broadcast `payload` from `source`, the interface's MAC address.
    pub fn send_dhcp_broadcast(&self, payload: &[u8], source: [u8; 6]) -> io::Result<()> {
        let mut frame = [0u8; ETH_HEADER_LEN + MAX_IPV4_UDP_DHCP_FRAME_LEN];
        frame[..6].fill(0xff);
        frame[6..12].copy_from_slice(&source);
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4);
        let len = frame::wrap_ipv4_udp_into(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            DHCP_CLIENT_PORT,
            DHCP_SERVER_PORT,
            payload,
            &mut frame[ETH_HEADER_LEN..],
        )
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "DHCP payload too large"))?;
        self.sock.send(&frame[..ETH_HEADER_LEN + len])?;
        Ok(())
    }
}
