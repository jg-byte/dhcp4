// SPDX-License-Identifier: GPL-3.0-only

//! RFC 5227 / RFC 826 IPv4 Address Conflict Detection (ACD).
//!
//! Builds RFC 5227 Section 2.1.1 ARP Probes (`spa = 0.0.0.0, tpa = target_ip`) and
//! detects colliding ARP requests or replies from any other hardware address.

pub mod engine;
pub mod helper;
pub mod ipc;

use std::net::Ipv4Addr;
use std::time::Duration;

use zerocopy::byteorder::big_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

/// RFC 5227 section 2.1.1 probe count.
pub const PROBE_NUM: u8 = 3;
/// The server's pre-offer check has its own latency budget. The client uses
/// the randomized RFC 5227 intervals before it takes the address.
pub const PROBE_INTERVAL: Duration = Duration::from_millis(400);

/// Length of an Ethernet + IPv4 ARP payload (RFC 826).
pub const ARP_PACKET_LEN: usize = 28;
/// Length of an Ethernet header + ARP payload (`14 + 28 = 42` bytes).
pub const ETH_ARP_FRAME_LEN: usize = 42;

const ETH_TYPE_ARP: u16 = 0x0806;
const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_HLEN_ETHERNET: u8 = 6;
const ARP_PLEN_IPV4: u8 = 4;
const ARP_OP_REQUEST: u16 = 1;
const ARP_OP_REPLY: u16 = 2;

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct ArpPacket {
    htype: U16,
    ptype: U16,
    hlen: u8,
    plen: u8,
    op: U16,
    sha: [u8; 6],
    spa: [u8; 4],
    tha: [u8; 6],
    tpa: [u8; 4],
}
const _: () = {
    assert!(size_of::<ArpPacket>() == ARP_PACKET_LEN);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct EthArpFrame {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    eth_type: U16,
    arp: ArpPacket,
}
const _: () = {
    assert!(size_of::<EthArpFrame>() == ETH_ARP_FRAME_LEN);
};

fn arp_request_packet(src_mac: [u8; 6], sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> ArpPacket {
    ArpPacket {
        htype: U16::new(ARP_HTYPE_ETHERNET),
        ptype: U16::new(ARP_PTYPE_IPV4),
        hlen: ARP_HLEN_ETHERNET,
        plen: ARP_PLEN_IPV4,
        op: U16::new(ARP_OP_REQUEST),
        sha: src_mac,
        spa: sender_ip.octets(),
        tha: [0; 6],
        tpa: target_ip.octets(),
    }
}

fn broadcast_arp_frame(src_mac: [u8; 6], arp: ArpPacket) -> [u8; ETH_ARP_FRAME_LEN] {
    let frame = EthArpFrame {
        dst_mac: [0xff; 6],
        src_mac,
        eth_type: U16::new(ETH_TYPE_ARP),
        arp,
    };
    let mut out = [0u8; ETH_ARP_FRAME_LEN];
    out.copy_from_slice(frame.as_bytes());
    out
}

/// Build a 28-byte RFC 5227 Section 2.1.1 ARP Probe payload (`spa = 0.0.0.0`,
/// `tha = 00:00:00:00:00:00`, `tpa = target_ip`).
#[must_use]
pub fn build_arp_probe(src_mac: [u8; 6], target_ip: Ipv4Addr) -> [u8; ARP_PACKET_LEN] {
    let mut out = [0u8; ARP_PACKET_LEN];
    out.copy_from_slice(arp_request_packet(src_mac, Ipv4Addr::UNSPECIFIED, target_ip).as_bytes());
    out
}

/// Wrap an ARP probe in a broadcast Ethernet II frame (`dst = ff:ff:ff:ff:ff:ff`).
#[must_use]
pub fn build_arp_probe_frame(src_mac: [u8; 6], target_ip: Ipv4Addr) -> [u8; ETH_ARP_FRAME_LEN] {
    broadcast_arp_frame(
        src_mac,
        arp_request_packet(src_mac, Ipv4Addr::UNSPECIFIED, target_ip),
    )
}

/// Build a 28-byte RFC 5227 Section 2.3 ARP Announcement payload (`spa = ip`,
/// `tha = 00:00:00:00:00:00`, `tpa = ip`).
#[must_use]
pub fn build_arp_announce(src_mac: [u8; 6], ip: Ipv4Addr) -> [u8; ARP_PACKET_LEN] {
    let mut out = [0u8; ARP_PACKET_LEN];
    out.copy_from_slice(arp_request_packet(src_mac, ip, ip).as_bytes());
    out
}

/// Wrap an ARP Announcement in a broadcast Ethernet II frame (`dst = ff:ff:ff:ff:ff:ff`).
#[must_use]
pub fn build_arp_announce_frame(src_mac: [u8; 6], ip: Ipv4Addr) -> [u8; ETH_ARP_FRAME_LEN] {
    broadcast_arp_frame(src_mac, arp_request_packet(src_mac, ip, ip))
}

/// Return `true` if `arp` (a 28+ byte ARP payload) indicates an RFC 5227 Section 2.1.1
/// address conflict for `target_ip` from a hardware address other than `our_mac`.
///
/// Conflicts occur when another host (`sha != our_mac`):
/// 1. Sends any ARP request/reply with `spa == target_ip`, OR
/// 2. Sends a simultaneous ARP Probe (`op == REQUEST`, `spa == 0.0.0.0`, `tpa == target_ip`).
#[must_use]
pub fn is_arp_conflict(arp: &[u8], our_mac: [u8; 6], target_ip: Ipv4Addr) -> bool {
    conflicts(arp, our_mac, target_ip, Observation::Probing)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Observation {
    Probing,
    #[cfg(any(target_os = "linux", test))]
    Bound,
}

fn conflicts(arp: &[u8], our_mac: [u8; 6], target_ip: Ipv4Addr, phase: Observation) -> bool {
    let Ok((pkt, _)) = ArpPacket::ref_from_prefix(arp) else {
        return false;
    };
    let op = pkt.op.get();
    if pkt.htype.get() != ARP_HTYPE_ETHERNET
        || pkt.ptype.get() != ARP_PTYPE_IPV4
        || pkt.hlen != ARP_HLEN_ETHERNET
        || pkt.plen != ARP_PLEN_IPV4
        || (op != ARP_OP_REQUEST && op != ARP_OP_REPLY)
        || pkt.sha == our_mac
    {
        return false;
    }
    let spa = Ipv4Addr::from(pkt.spa);
    let tpa = Ipv4Addr::from(pkt.tpa);
    // A probe for an address already in use is a question, not a claim.
    spa == target_ip
        || (phase == Observation::Probing
            && op == ARP_OP_REQUEST
            && spa.is_unspecified()
            && tpa == target_ip)
}

/// Address conflict detection on Linux.
#[cfg(target_os = "linux")]
pub mod linux {
    use std::io;
    use std::net::Ipv4Addr;
    use std::os::fd::BorrowedFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use rustix::event::{Nsecs, PollFd, PollFlags, Secs, Timespec, poll};
    use rustix::io::Errno;
    use rustix::net::{SocketType, eth};
    use zerocopy::{FromBytes, IntoBytes};

    use super::{
        ETH_TYPE_ARP, EthArpFrame, Observation, PROBE_NUM, build_arp_announce_frame,
        build_arp_probe_frame, conflicts,
    };
    use crate::lease::UnicastIpv4;
    use crate::netlink::IfIndex;
    use crate::netlink::linux::{BoundPacketSocket, UnboundPacketSocket};

    /// RFC 5227 Section 2.1.1 maximum initial jitter delay.
    const MAX_INITIAL_DELAY_MS: u64 = 1_000;
    const POLL_SLICE: Duration = Duration::from_millis(100);
    /// RFC 5227 Section 2.3 announcement count and interval.
    const ANNOUNCE_NUM: usize = 2;
    pub(crate) const ANNOUNCE_INTERVAL: Duration = Duration::from_secs(2);
    const ANNOUNCE_WAIT: Duration = Duration::from_secs(2);
    const PROBE_MIN: Duration = Duration::from_secs(1);

    /// Map an independent 32-bit draw into 0..=1000 milliseconds.
    pub(crate) fn probe_jitter_ms(sample: u32) -> u64 {
        (u64::from(sample) * (MAX_INITIAL_DELAY_MS + 1)) >> 32
    }

    /// Preserve atomic cancellation for library callers. The daemon can
    /// wait on the stop descriptor together with its packet socket.
    #[derive(Clone, Copy)]
    pub(crate) enum Stop<'a> {
        Flag(&'a AtomicBool),
        Signal(&'a crate::sys::Shutdown),
    }

    impl Stop<'_> {
        fn requested(self) -> bool {
            match self {
                Self::Flag(flag) => flag.load(Ordering::Relaxed),
                Self::Signal(shutdown) => shutdown.requested(),
            }
        }

        fn readable(self, sock: &BoundPacketSocket, remaining: Duration) -> io::Result<bool> {
            let Self::Signal(shutdown) = self else {
                return sock.poll_readable(remaining.min(POLL_SLICE));
            };
            let mut fds = [
                PollFd::new(shutdown, PollFlags::IN),
                PollFd::new(sock, PollFlags::IN),
            ];
            let timeout = Timespec {
                tv_sec: Secs::try_from(remaining.as_secs()).unwrap_or(Secs::MAX),
                tv_nsec: Nsecs::from(remaining.subsec_nanos()),
            };
            match poll(&mut fds, Some(&timeout)) {
                Ok(_) => Ok(fds[0].revents().is_empty() && !fds[1].revents().is_empty()),
                Err(rustix::io::Errno::INTR) => Ok(false),
                Err(e) => Err(e.into()),
            }
        }
    }

    /// Discard every frame queued on `sock`, at most a bounded number, so a
    /// flood cannot hold the caller here.
    fn drain(sock: &BoundPacketSocket) {
        let mut rx = [0u8; 128];
        for _ in 0..1024 {
            if sock.recv_nonblocking(&mut rx).is_err() {
                break;
            }
        }
    }

    /// Consume at most one frame, so the event loop can bound ARP processing.
    pub(crate) fn recv_conflict(
        sock: &BoundPacketSocket,
        our_mac: [u8; 6],
        target_ip: Ipv4Addr,
        phase: Observation,
    ) -> io::Result<bool> {
        let mut rx = [0u8; 128];
        let n = match sock.recv_nonblocking(&mut rx) {
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        let Ok((frame, _)) = EthArpFrame::ref_from_prefix(&rx[..n]) else {
            return Ok(false);
        };
        Ok(frame.eth_type.get() == ETH_TYPE_ARP
            && conflicts(frame.arp.as_bytes(), our_mac, target_ip, phase))
    }

    fn poll_for_conflict(
        sock: &BoundPacketSocket,
        window: Duration,
        our_mac: [u8; 6],
        target_ip: Ipv4Addr,
        stop: Stop<'_>,
    ) -> io::Result<bool> {
        let deadline = Instant::now() + window;
        while !stop.requested() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            match stop.readable(sock, remaining) {
                Ok(false) => {}
                Ok(true) => {
                    if recv_conflict(sock, our_mac, target_ip, Observation::Probing)? {
                        return Ok(true);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(false)
    }

    /// Send RFC 5227 ARP probes on the interface `ifindex` for `target_ip` and return `true` if
    /// another host on the link claims or probes `target_ip`.
    ///
    /// Listens during `initial_delay_ms` (clamped to 1s) and across 3 probes,
    /// using kernel-level `ETH_P_ARP` filtering and bounded poll slices so
    /// `stop` cancels promptly.
    pub fn detect_conflict(
        ifindex: IfIndex,
        our_mac: [u8; 6],
        target_ip: UnicastIpv4,
        initial_delay_ms: u64,
        stop: &AtomicBool,
    ) -> io::Result<bool> {
        Stop::Flag(stop).detect_conflict(ifindex, None, our_mac, target_ip, initial_delay_ms)
    }

    impl Stop<'_> {
        /// Probe with `provided`, a socket a launcher made, or else with a
        /// socket of its own, which needs `CAP_NET_RAW`.
        pub(crate) fn detect_conflict(
            self,
            ifindex: IfIndex,
            provided: Option<&BoundPacketSocket>,
            our_mac: [u8; 6],
            target_ip: UnicastIpv4,
            initial_delay_ms: u64,
        ) -> io::Result<bool> {
            let owned;
            let sock = if let Some(sock) = provided {
                // Frames queued since the last probe say nothing about now.
                drain(sock);
                sock
            } else {
                let socket = UnboundPacketSocket::open(SocketType::RAW, eth::ARP)?;
                socket.attach_locked_filter(&crate::raw::ARP_FILTER)?;
                owned = socket.bind_ifindex(ifindex, None)?;
                &owned
            };
            let jitter = Duration::from_millis(initial_delay_ms.min(MAX_INITIAL_DELAY_MS));
            if !jitter.is_zero() && poll_for_conflict(sock, jitter, our_mac, target_ip.get(), self)?
            {
                return Ok(true);
            }

            let frame = build_arp_probe_frame(our_mac, target_ip.get());
            for n in 1..=PROBE_NUM {
                if self.requested() {
                    return Ok(false);
                }
                sock.send(&frame)?;
                let wait = if n == PROBE_NUM {
                    ANNOUNCE_WAIT
                } else {
                    PROBE_MIN + Duration::from_millis(probe_jitter_ms(crate::sys::random_u32()?))
                };
                if poll_for_conflict(sock, wait, our_mac, target_ip.get(), self)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
    fn sleep_interruptible(
        dur: Duration,
        stop: Stop<'_>,
        sig_rx: BorrowedFd<'_>,
    ) -> io::Result<()> {
        let deadline = Instant::now() + dur;
        while !stop.requested() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let ts = Timespec {
                tv_sec: Secs::try_from(remaining.as_secs()).unwrap_or(Secs::MAX),
                tv_nsec: Nsecs::from(remaining.subsec_nanos()),
            };
            let mut fds = [PollFd::new(&sig_rx, PollFlags::IN)];
            match poll(&mut fds, Some(&ts)) {
                Ok(n) if n > 0 => break,
                Ok(_) | Err(Errno::INTR) => {}
                Err(e) => return Err(io::Error::from(e)),
            }
        }
        Ok(())
    }

    /// Broadcast RFC 5227 Section 2.3 ARP Announcements after binding `ip` so upstream
    /// routers/switches immediately refresh their neighbor tables on failover.
    pub fn announce_ip(
        ifindex: IfIndex,
        our_mac: [u8; 6],
        ip: UnicastIpv4,
        stop: &AtomicBool,
        sig_rx: BorrowedFd<'_>,
    ) -> io::Result<()> {
        Stop::Flag(stop).announce_ip(ifindex, None, our_mac, ip, sig_rx)
    }

    impl Stop<'_> {
        /// Announce with `provided`, a socket a launcher made, or else with a
        /// socket of its own, which needs `CAP_NET_RAW`.
        pub(crate) fn announce_ip(
            self,
            ifindex: IfIndex,
            provided: Option<&BoundPacketSocket>,
            our_mac: [u8; 6],
            ip: UnicastIpv4,
            sig_rx: BorrowedFd<'_>,
        ) -> io::Result<()> {
            let owned;
            let sock = if let Some(sock) = provided {
                sock
            } else {
                let socket = UnboundPacketSocket::open(SocketType::RAW, eth::ARP)?;
                socket.attach_locked_filter(&crate::raw::ARP_FILTER)?;
                owned = socket.bind_ifindex(ifindex, None)?;
                &owned
            };
            let frame = build_arp_announce_frame(our_mac, ip.get());
            for i in 0..ANNOUNCE_NUM {
                if i > 0 {
                    sleep_interruptible(ANNOUNCE_INTERVAL, self, sig_rx)?;
                }
                if self.requested() {
                    break;
                }
                sock.send(&frame)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests;
