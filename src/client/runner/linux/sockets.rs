// SPDX-License-Identifier: GPL-3.0-only

//! DHCP and ARP socket ownership across repeated acquisitions.

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

use rustix::thread::CapabilitySet;

use crate::client::State;
use crate::config::ClientOptions;
use crate::netlink::IfIndex;
use crate::netlink::linux::{
    ArpSocket, UDP_RX_BUF_LEN, adopt_client_arp, adopt_client_packet, adopt_iface_udp,
    bind_filtered_arp, bind_ifindex_udp, recv_dhcp_udp,
};
use crate::privileges::keep_only;
use crate::raw::linux::PacketSocket;
use crate::server::activation::SocketRole;
use crate::wire::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT, RX_BUF_LEN};

/// With no capabilities the client must keep its locked socket between
/// acquisitions. A standalone client can close it while bound.
enum Packets {
    Persistent(PacketSocket),
    OnDemand {
        ifindex: IfIndex,
        active: Option<PacketSocket>,
    },
}

pub(super) struct Sockets {
    udp: UdpSocket,
    pub(super) arp: Option<ArpSocket>,
    packets: Packets,
}

impl Sockets {
    /// Validate all inherited descriptors before the first network change.
    pub(super) fn inherited(
        inherited: Vec<(SocketRole, OwnedFd)>,
        args: &ClientOptions,
        ifindex: IfIndex,
    ) -> Result<Self, Box<dyn Error>> {
        let iface = args.iface;
        let (mut udp, mut packet, mut arp) = (None, None, None);
        for (role, fd) in inherited {
            let slot = match role {
                SocketRole::Dhcp(name) if name == iface => &mut udp,
                SocketRole::Packet(name) if name == iface => &mut packet,
                SocketRole::Arp(name) if name == iface && args.acd => &mut arp,
                SocketRole::Arp(name) if name == iface => {
                    return Err(
                        format!("{role}: inherited, but conflict detection (acd) is off").into(),
                    );
                }
                _ => return Err(format!("{role}: not a dhcp4c socket for {iface}").into()),
            };
            *slot = Some(fd);
        }
        let missing = |role: SocketRole| format!("{role}: missing from the inherited sockets");
        let udp = adopt_iface_udp(
            udp.ok_or_else(|| missing(SocketRole::Dhcp(iface)))?,
            &iface,
            DHCP_CLIENT_PORT,
        )
        .map_err(|e| format!("{}: {e}", SocketRole::Dhcp(iface)))?;
        let packet = adopt_client_packet(
            packet.ok_or_else(|| missing(SocketRole::Packet(iface)))?,
            ifindex,
        )
        .and_then(PacketSocket::adopt)
        .map_err(|e| format!("{}: {e}", SocketRole::Packet(iface)))?;
        let arp = match arp {
            Some(fd) => Some(
                adopt_client_arp(fd, &iface, ifindex)
                    .map_err(|e| format!("{}: {e}", SocketRole::Arp(iface)))?,
            ),
            None if args.acd => return Err(missing(SocketRole::Arp(iface)).into()),
            None => None,
        };
        Ok(Self {
            udp,
            packets: Packets::Persistent(packet),
            arp,
        })
    }

    /// Finish provisioning once the interface is up. Sockets opened here
    /// belong to the client's user, for nftables UID matching. With a helper,
    /// then drop every capability and apply the same lock used for inherited
    /// sockets. Without one, keep only `CAP_NET_ADMIN` for the client's own
    /// changes and `CAP_NET_RAW` for the packet socket of each acquisition.
    pub(super) fn start(
        inherited: Option<Self>,
        ifindex: IfIndex,
        args: &ClientOptions,
    ) -> io::Result<Self> {
        let sockets = if let Some(sockets) = inherited {
            sockets
        } else {
            let arp = args
                .acd
                .then(|| bind_filtered_arp(ifindex, &args.iface))
                .transpose()?;
            let udp = bind_ifindex_udp(ifindex, DHCP_CLIENT_PORT)?;
            let packets = if args.net_helper.is_some() {
                let packet = PacketSocket::bind(ifindex)?;
                keep_only(CapabilitySet::empty())?;
                Packets::Persistent(packet)
            } else {
                keep_only(CapabilitySet::NET_ADMIN | CapabilitySet::NET_RAW)?;
                Packets::OnDemand {
                    ifindex,
                    active: None,
                }
            };
            Self { udp, arp, packets }
        };
        sockets.udp.set_nonblocking(true)?;
        if let Packets::Persistent(packet) = &sockets.packets {
            sockets.lock(packet).map_err(|e| {
                io::Error::new(e.kind(), format!("locking the provided sockets: {e}"))
            })?;
        }
        Ok(sockets)
    }

    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    fn lock(&self, packet: &PacketSocket) -> io::Result<()> {
        crate::lockdown::ProvidedSockets {
            udp: self.udp.as_raw_fd(),
            packet: packet.as_fd().as_raw_fd(),
            arp: self
                .arp
                .as_ref()
                .map(|arp| arp.socket().as_fd().as_raw_fd()),
        }
        .lock()
    }

    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    fn lock(&self, _: &PacketSocket) -> io::Result<()> {
        Err(io::Error::other(
            "this architecture has no seccomp lock for provided sockets",
        ))
    }

    pub(super) fn begin_acquisition(&mut self) -> io::Result<()> {
        match &mut self.packets {
            Packets::Persistent(sock) => sock.drain(),
            Packets::OnDemand { ifindex, active } => *active = Some(PacketSocket::bind(*ifindex)?),
        }
        Ok(())
    }

    pub(super) fn end_acquisition(&mut self) {
        if let Packets::OnDemand { active, .. } = &mut self.packets {
            *active = None;
        }
    }

    fn packet(&self) -> Option<&PacketSocket> {
        match &self.packets {
            Packets::Persistent(sock) => Some(sock),
            Packets::OnDemand { active, .. } => active.as_ref(),
        }
    }

    /// Renew, rebind and release using the configured address.
    pub(super) fn send_udp(&self, bytes: &[u8], dst: Ipv4Addr) -> io::Result<()> {
        self.udp.send_to(bytes, (dst, DHCP_SERVER_PORT))?;
        Ok(())
    }

    /// Broadcast from 0.0.0.0 before binding. A DECLINE after deconfiguration
    /// needs a temporary socket when the client opens its own.
    pub(super) fn broadcast(&self, bytes: &[u8], mac: [u8; 6]) -> io::Result<()> {
        match &self.packets {
            Packets::Persistent(sock)
            | Packets::OnDemand {
                active: Some(sock), ..
            } => sock.send_dhcp_broadcast(bytes, mac),
            Packets::OnDemand {
                ifindex,
                active: None,
            } => PacketSocket::bind(*ifindex)?.send_dhcp_broadcast(bytes, mac),
        }
    }

    /// Only poll for packets when the state machine is expecting replies.
    pub(super) fn dhcp_fd(&self, state: State) -> Option<BorrowedFd<'_>> {
        state.active_xid()?;
        match state {
            State::Acquiring(_) => self.packet().map(AsFd::as_fd),
            State::Leased(_) => Some(self.udp.as_fd()),
        }
    }

    pub(super) fn recv<'a>(
        &self,
        state: State,
        buf: &'a mut [u8; UDP_RX_BUF_LEN],
    ) -> Option<&'a [u8]> {
        match state {
            State::Acquiring(_) => self.packet()?.recv_dhcp(&mut buf[..RX_BUF_LEN]).ok()?,
            State::Leased(_) => recv_dhcp_udp(&self.udp, buf, Some(DHCP_SERVER_PORT))
                .ok()?
                .map(|(bytes, _)| bytes),
        }
    }

    /// Discard stale datagrams before switching to UDP. The socket is
    /// nonblocking and a busy peer cannot keep the client in this loop.
    pub(super) fn drain_udp(&self) {
        for _ in 0..64 {
            if self.udp.recv_from(&mut [0]).is_err() {
                break;
            }
        }
    }
}
