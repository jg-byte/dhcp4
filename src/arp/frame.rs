// SPDX-License-Identifier: GPL-3.0-only

//! Ethernet ARP probes, announcements and conflict detection.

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

pub(super) const ETH_TYPE_ARP: u16 = 0x0806;
const ARP_HTYPE_ETHERNET: u16 = 1;
const ARP_PTYPE_IPV4: u16 = 0x0800;
const ARP_HLEN_ETHERNET: u8 = 6;
const ARP_PLEN_IPV4: u8 = 4;
pub(super) const ARP_OP_REQUEST: u16 = 1;
pub(super) const ARP_OP_REPLY: u16 = 2;

#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned)]
#[repr(C)]
pub(super) struct ArpPacket {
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
pub(super) struct EthArpFrame {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    pub(super) eth_type: U16,
    pub(super) arp: ArpPacket,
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

pub(super) fn conflicts(
    arp: &[u8],
    our_mac: [u8; 6],
    target_ip: Ipv4Addr,
    phase: Observation,
) -> bool {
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
