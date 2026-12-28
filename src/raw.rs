// SPDX-License-Identifier: GPL-3.0-only

//! RFC 791 / RFC 768 IPv4 + UDP framing for pre-IP `AF_PACKET` DHCPv4.
//!
//! Used by `dhcp4c` before an IPv4 address is bound on the WAN interface so
//! ISPs/switches that send unicast `DHCPOFFER`/`DHCPACK` frames to the offered
//! IP before assignment are still received.

use std::net::Ipv4Addr;

use zerocopy::byteorder::big_endian::U16;
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

const IPV4_VERSION: u8 = 4;
const IPV4_VERSION_IHL_20: u8 = 0x45;
const IPV4_IHL_MASK: u8 = 0x0f;
const IPV4_IHL_WORD_BYTES: usize = 4;
const IPV4_HEADER_LEN: usize = 20;
const IPV4_FRAG_MASK: u16 = 0x3fff;
const IPV4_TTL: u8 = 64;
const IP_PROTO_UDP: u8 = 17;
const UDP_HEADER_LEN: usize = 8;
const UDP_NO_CHECKSUM: u16 = 0;
/// An Ethernet header: destination, source, ethertype.
#[cfg(target_os = "linux")]
const ETH_HEADER_LEN: usize = ETH_HEADER as usize;
/// Ethernet header length as a filter offset.
const ETH_HEADER: u32 = 14;
#[cfg(target_os = "linux")]
const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
/// Maximum IPv4 + UDP + DHCPv4 frame size for pre-IP `AF_PACKET` transmission.
pub const MAX_IPV4_UDP_DHCP_FRAME_LEN: usize =
    IPV4_HEADER_LEN + UDP_HEADER_LEN + crate::wire::MAX_PACKET_LEN;

/// One classic BPF instruction, as Linux's `struct sock_filter`. In JSON, such
/// as a launcher's settings, it is `[code, jt, jf, k]`, the order `tcpdump -dd`
/// prints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterInsn {
    /// Operation.
    pub code: u16,
    /// Instructions to skip if the comparison is true.
    pub jt: u8,
    /// Instructions to skip if the comparison is false.
    pub jf: u8,
    /// Operand.
    pub k: u32,
}

const fn stmt(code: u16, k: u32) -> FilterInsn {
    FilterInsn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> FilterInsn {
    FilterInsn { code, jt, jf, k }
}

// Frozen Linux `<linux/filter.h>` opcodes.
const BPF_LD_B_ABS: u16 = 0x30;
const BPF_LD_H_ABS: u16 = 0x28;
const BPF_LD_W_IND: u16 = 0x40;
const BPF_LDX_B_MSH: u16 = 0xb1;
const BPF_ALU_AND_K: u16 = 0x54;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;
const PORTS_67_TO_68: u32 =
    ((crate::wire::DHCP_SERVER_PORT as u32) << 16) | (crate::wire::DHCP_CLIENT_PORT as u32);

/// The receive filter of `dhcp4c`'s `AF_PACKET` `SOCK_RAW` `ETH_P_IP` socket:
/// Ethernet frames carrying unfragmented IPv4 UDP datagrams from port 67 to
/// port 68. The kernel drops everything else before it is queued, so other
/// traffic on the link never reaches `dhcp4c`.
pub const DHCP_CLIENT_FILTER: [FilterInsn; 14] = [
    // [0] Ethertype == IPv4
    stmt(BPF_LD_H_ABS, 12),
    jump(BPF_JEQ_K, 0x0800, 0, 11),
    // [2] IPv4 version == 4
    stmt(BPF_LD_B_ABS, ETH_HEADER),
    stmt(BPF_ALU_AND_K, 0xf0),
    jump(BPF_JEQ_K, 0x40, 0, 8),
    // [5] IPv4 protocol == UDP (17)
    stmt(BPF_LD_B_ABS, ETH_HEADER + 9),
    jump(BPF_JEQ_K, IP_PROTO_UDP as u32, 0, 6),
    // [7] Not a fragment (MF flag and fragment offset zero)
    stmt(BPF_LD_H_ABS, ETH_HEADER + 6),
    jump(BPF_JSET_K, IPV4_FRAG_MASK as u32, 4, 0),
    // [9] X = IHL * 4; load (source port << 16 | destination port) at [X + 14]
    stmt(BPF_LDX_B_MSH, ETH_HEADER),
    stmt(BPF_LD_W_IND, ETH_HEADER),
    jump(BPF_JEQ_K, PORTS_67_TO_68, 0, 1),
    // [12] Accept up to 64 KiB
    stmt(BPF_RET_K, 0x0000_ffff),
    // [13] Drop
    stmt(BPF_RET_K, 0),
];

/// The receive filter of `dhcp4c`'s `AF_PACKET` `SOCK_RAW` `ETH_P_ARP` socket,
/// for conflict detection: ARP frames only. Locked, it keeps the socket to
/// ARP even if it is rebound to another protocol.
pub const ARP_FILTER: [FilterInsn; 4] = [
    // [0] Ethertype == ARP
    stmt(BPF_LD_H_ABS, 12),
    jump(BPF_JEQ_K, 0x0806, 0, 1),
    stmt(BPF_RET_K, 0x0000_ffff),
    stmt(BPF_RET_K, 0),
];

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct Ipv4Header {
    version_ihl: u8,
    dscp_ecn: u8,
    total_len: U16,
    id: U16,
    flags_frag: U16,
    ttl: u8,
    proto: u8,
    checksum: U16,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
}
const _: () = {
    assert!(size_of::<Ipv4Header>() == IPV4_HEADER_LEN);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct UdpHeader {
    src_port: U16,
    dst_port: U16,
    len: U16,
    checksum: U16,
}
const _: () = {
    assert!(size_of::<UdpHeader>() == UDP_HEADER_LEN);
};

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
struct UdpPseudoHeader {
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    zero: u8,
    proto: u8,
    udp_len: U16,
}
const _: () = {
    assert!(size_of::<UdpPseudoHeader>() == 12);
};

/// Incremental RFC 1071 ones'-complement internet checksum accumulator.
#[derive(Clone, Copy, Default)]
struct Checksum {
    sum: u32,
    trailing: Option<u8>,
}

impl Checksum {
    const fn new() -> Self {
        Self {
            sum: 0,
            trailing: None,
        }
    }

    fn add_bytes(&mut self, mut data: &[u8]) {
        if let Some(prev) = self.trailing.take() {
            if let Some((&first, rest)) = data.split_first() {
                self.sum += u32::from(u16::from_be_bytes([prev, first]));
                data = rest;
            } else {
                self.trailing = Some(prev);
                return;
            }
        }
        let (chunks, remainder) = data.as_chunks::<2>();
        for &pair in chunks {
            self.sum += u32::from(u16::from_be_bytes(pair));
        }
        self.trailing = remainder.first().copied();
    }

    fn finish(mut self) -> u16 {
        if let Some(last) = self.trailing {
            self.sum += u32::from(last) << 8;
        }
        // Adding two 16-bit halves gives at most 0x1fffe. One more
        // end-around carry therefore fits in 16 bits.
        let folded = (self.sum & 0xffff) + (self.sum >> 16);
        #[expect(clippy::cast_possible_truncation)]
        !(((folded & 0xffff) + (folded >> 16)) as u16)
    }
}

/// RFC 1071 ones'-complement internet checksum over 16-bit big-endian words.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut csum = Checksum::new();
    csum.add_bytes(data);
    csum.finish()
}

/// RFC 768 UDP checksum over IPv4 pseudo-header + UDP segment.
#[must_use]
fn udp_checksum_raw(src_ip: [u8; 4], dst_ip: [u8; 4], udp_segment: &[u8]) -> u16 {
    let udp_len = u16::try_from(udp_segment.len()).unwrap_or(0);
    let pseudo = UdpPseudoHeader {
        src_ip,
        dst_ip,
        zero: 0,
        proto: IP_PROTO_UDP,
        udp_len: U16::new(udp_len),
    };
    let mut csum = Checksum::new();
    csum.add_bytes(pseudo.as_bytes());
    csum.add_bytes(udp_segment);
    csum.finish()
}

/// Wrap a DHCPv4 payload into caller-supplied `out`, returning the frame byte length.
#[must_use]
pub fn wrap_ipv4_udp_into(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let udp_len = u16::try_from(UDP_HEADER_LEN.checked_add(payload.len())?).ok()?;
    let total_len_u16 = u16::try_from(IPV4_HEADER_LEN.checked_add(usize::from(udp_len))?).ok()?;
    let total_len = usize::from(total_len_u16);
    if out.len() < total_len {
        return None;
    }

    let mut ip_hdr = Ipv4Header {
        version_ihl: IPV4_VERSION_IHL_20,
        dscp_ecn: 0,
        total_len: U16::new(total_len_u16),
        id: U16::ZERO,
        flags_frag: U16::ZERO,
        ttl: IPV4_TTL,
        proto: IP_PROTO_UDP,
        checksum: U16::ZERO,
        src_ip: src_ip.octets(),
        dst_ip: dst_ip.octets(),
    };
    ip_hdr.checksum = U16::new(internet_checksum(ip_hdr.as_bytes()));

    let mut udp_hdr = UdpHeader {
        src_port: U16::new(src_port),
        dst_port: U16::new(dst_port),
        len: U16::new(udp_len),
        checksum: U16::ZERO,
    };
    let pseudo = UdpPseudoHeader {
        src_ip: ip_hdr.src_ip,
        dst_ip: ip_hdr.dst_ip,
        zero: 0,
        proto: IP_PROTO_UDP,
        udp_len: U16::new(udp_len),
    };
    let mut udp_csum_calc = Checksum::new();
    udp_csum_calc.add_bytes(pseudo.as_bytes());
    udp_csum_calc.add_bytes(udp_hdr.as_bytes());
    udp_csum_calc.add_bytes(payload);
    let raw_udp_csum = udp_csum_calc.finish();
    udp_hdr.checksum = U16::new(if raw_udp_csum == 0 {
        0xffff
    } else {
        raw_udp_csum
    });

    out[..IPV4_HEADER_LEN].copy_from_slice(ip_hdr.as_bytes());
    out[IPV4_HEADER_LEN..IPV4_HEADER_LEN + UDP_HEADER_LEN].copy_from_slice(udp_hdr.as_bytes());
    out[IPV4_HEADER_LEN + UDP_HEADER_LEN..total_len].copy_from_slice(payload);
    Some(total_len)
}

/// Wrap a DHCPv4 payload in a valid IPv4 + UDP datagram (for `AF_PACKET` `SOCK_DGRAM`).
#[must_use]
pub fn wrap_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let total_len = IPV4_HEADER_LEN
        .checked_add(UDP_HEADER_LEN)?
        .checked_add(payload.len())?;
    let mut frame = vec![0u8; total_len];
    let written = wrap_ipv4_udp_into(src_ip, dst_ip, src_port, dst_port, payload, &mut frame)?;
    debug_assert_eq!(written, total_len);
    Some(frame)
}

/// Validate and unwrap an IPv4 + UDP frame arriving on `AF_PACKET` (`SOCK_DGRAM`).
///
/// Fast-path filters non-IPv4, fragmented, non-UDP, and wrong-port frames before
/// running the IPv4 header checksum and RFC 768 UDP checksum (when non-zero).
#[must_use]
pub fn unwrap_ipv4_udp(frame: &[u8], expected_dst_port: u16) -> Option<&[u8]> {
    unwrap_received(frame, None, expected_dst_port, false)
}

/// Decode a frame with the kernel checksum status supplied by the fuzz target.
#[cfg(feature = "fuzz-support")]
#[must_use]
pub fn with_checksum_status(frame: &[u8], port: u16, partial: bool) -> Option<&[u8]> {
    unwrap_received(frame, None, port, partial)
}

fn unwrap_received(
    frame: &[u8],
    expected_src_port: Option<u16>,
    expected_dst_port: u16,
    checksum_partial: bool,
) -> Option<&[u8]> {
    let (header, udp) = ipv4_udp_headers(frame, expected_src_port, expected_dst_port)?;
    if internet_checksum(header) != 0 {
        return None;
    }
    let (ip_hdr, _) = Ipv4Header::ref_from_prefix(header).ok()?;
    let (udp_hdr, payload) = UdpHeader::ref_from_prefix(udp).ok()?;
    // RFC 768: UDP checksum 0 means omitted; any non-zero checksum must verify.
    if !checksum_partial
        && udp_hdr.checksum.get() != UDP_NO_CHECKSUM
        && udp_checksum_raw(ip_hdr.src_ip, ip_hdr.dst_ip, udp) != 0
    {
        return None;
    }
    Some(payload)
}

/// Return the IPv4 header and declared UDP segment, excluding link padding.
fn ipv4_udp_headers(
    frame: &[u8],
    expected_src_port: Option<u16>,
    expected_dst_port: u16,
) -> Option<(&[u8], &[u8])> {
    let (ip_hdr, _) = Ipv4Header::ref_from_prefix(frame).ok()?;
    if (ip_hdr.version_ihl >> 4) != IPV4_VERSION || ip_hdr.proto != IP_PROTO_UDP {
        return None;
    }
    let ihl = usize::from(ip_hdr.version_ihl & IPV4_IHL_MASK) * IPV4_IHL_WORD_BYTES;
    if ihl < IPV4_HEADER_LEN || ihl > frame.len() {
        return None;
    }
    let total_len = usize::from(ip_hdr.total_len.get());
    if total_len < ihl || total_len > frame.len() {
        return None;
    }
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
    if (ip_hdr.flags_frag.get() & IPV4_FRAG_MASK) != 0 {
        return None;
    }

    let udp = &frame[ihl..total_len];
    let (udp_hdr, _) = UdpHeader::ref_from_prefix(udp).ok()?;
    // Reject wrong ports in O(1) before computing any checksums.
    if expected_src_port.is_some_and(|src| udp_hdr.src_port.get() != src)
        || udp_hdr.dst_port.get() != expected_dst_port
    {
        return None;
    }
    let udp_len = usize::from(udp_hdr.len.get());
    if udp_len < UDP_HEADER_LEN || udp_len != udp.len() {
        return None;
    }
    Some((&frame[..ihl], &udp[..udp_len]))
}

/// The client's raw socket on Linux.
#[cfg(target_os = "linux")]
pub mod linux {
    use std::io;
    use std::net::Ipv4Addr;
    use std::os::fd::{AsFd, BorrowedFd};

    use rustix::net::{SocketType, eth};

    use super::{
        ETH_HEADER_LEN, ETHERTYPE_IPV4, MAX_IPV4_UDP_DHCP_FRAME_LEN, unwrap_received,
        wrap_ipv4_udp_into,
    };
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
            // Bounded, so a flood arriving as fast as it is read cannot hold
            // the client here: what is left is read, and ignored, later.
            let mut buf = [0u8; 64];
            for _ in 0..1024 {
                if self.sock.recv_nonblocking(&mut buf).is_err() {
                    break;
                }
            }
        }

        /// Receive a frame into `buf` and return its DHCP message, or `None` if
        /// it does not hold one.
        pub fn recv_dhcp<'a>(&self, buf: &'a mut [u8]) -> io::Result<Option<&'a [u8]>> {
            let (n, partial) = self.sock.recv_with_checksum_status(buf)?;
            let Some(packet) = buf[..n]
                .get(ETH_HEADER_LEN..)
                .filter(|_| buf[12..14] == ETHERTYPE_IPV4)
            else {
                return Ok(None);
            };
            Ok(unwrap_received(
                packet,
                Some(DHCP_SERVER_PORT),
                DHCP_CLIENT_PORT,
                partial,
            ))
        }

        /// Broadcast `payload` from `source`, the interface's MAC address.
        pub fn send_dhcp_broadcast(&self, payload: &[u8], source: [u8; 6]) -> io::Result<()> {
            let mut frame = [0u8; ETH_HEADER_LEN + MAX_IPV4_UDP_DHCP_FRAME_LEN];
            frame[..6].fill(0xff);
            frame[6..12].copy_from_slice(&source);
            frame[12..14].copy_from_slice(&ETHERTYPE_IPV4);
            let len = wrap_ipv4_udp_into(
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
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
