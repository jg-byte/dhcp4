// SPDX-License-Identifier: GPL-3.0-only

//! Kani proof harnesses for the `raw` module.

use std::net::Ipv4Addr;

use super::{
    IP_PROTO_UDP, IPV4_FRAG_MASK, IPV4_HEADER_LEN, IPV4_IHL_MASK, IPV4_IHL_WORD_BYTES,
    IPV4_VERSION, UDP_HEADER_LEN,
};

/// A 4-byte payload keeps symbolic frames small (32 bytes total) while still
/// spanning both lanes of the 16-bit checksum.
const PROOF_PAYLOAD_LEN: usize = 4;

/// A valid IPv4+UDP frame built from fully symbolic header fields and payload,
/// returned with its destination port and payload.
fn symbolic_frame() -> (Vec<u8>, u16, [u8; PROOF_PAYLOAD_LEN]) {
    let src_ip = Ipv4Addr::from(kani::any::<[u8; 4]>());
    let dst_ip = Ipv4Addr::from(kani::any::<[u8; 4]>());
    let src_port: u16 = kani::any();
    let dst_port: u16 = kani::any();
    let payload: [u8; PROOF_PAYLOAD_LEN] = kani::any();
    // A 32-byte frame always fits the u16 length fields, so wrap never fails.
    let frame = super::wrap_ipv4_udp(src_ip, dst_ip, src_port, dst_port, &payload).unwrap();
    (frame, dst_port, payload)
}

/// Completeness: a frame from `wrap_ipv4_udp` unwraps to exactly its payload, and
/// the same frame is rejected for the next destination port. Unit tests check
/// odd-length payloads and known checksums.
#[kani::proof]
#[kani::unwind(24)]
fn wrap_then_unwrap_recovers_the_payload() {
    let (frame, dst_port, payload) = symbolic_frame();
    assert_eq!(
        super::unwrap_ipv4_udp(&frame, dst_port),
        Some(payload.as_slice())
    );
    assert_eq!(
        super::unwrap_ipv4_udp(&frame, dst_port.wrapping_add(1)),
        None
    );
}

/// For any packet of up to 36 bytes and any destination port, an accepted packet
/// is unfragmented IPv4 and UDP to that port, and the header and segment returned
/// lie where its length fields say. Checksums and the source port are not
/// checked here.
#[kani::proof]
fn acceptance_implies_a_well_formed_frame() {
    let buf: [u8; 36] = kani::any();
    let len = kani::any_where(|n: &usize| *n <= buf.len());
    let port: u16 = kani::any();
    if let Some((header, udp)) = super::ipv4_udp_headers(&buf[..len], None, port) {
        assert_eq!(buf[0] >> 4, IPV4_VERSION);
        assert_eq!(buf[9], IP_PROTO_UDP);
        assert_eq!(u16::from_be_bytes([buf[6], buf[7]]) & IPV4_FRAG_MASK, 0);
        let ihl = usize::from(buf[0] & IPV4_IHL_MASK) * IPV4_IHL_WORD_BYTES;
        let total = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        let udp_len = usize::from(u16::from_be_bytes([buf[ihl + 4], buf[ihl + 5]]));
        assert!(ihl >= IPV4_HEADER_LEN && ihl + udp_len <= total && total <= len);
        assert!(udp_len >= UDP_HEADER_LEN);
        assert_eq!(u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]), port);
        assert!(core::ptr::eq(header, &buf[..ihl]));
        assert!(core::ptr::eq(udp, &buf[ihl..ihl + udp_len]));
        kani::cover!(
            ihl > IPV4_HEADER_LEN && ihl + udp_len < len,
            "IP options and trailing padding"
        );
    }
}
