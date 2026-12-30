// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use serde_json::Value;

use super::{
    ARP_FILTER, DHCP_CLIENT_FILTER, FilterInsn, IP_PROTO_UDP, IPV4_HEADER_LEN, IPV4_IHL_WORD_BYTES,
    IPV4_VERSION, UDP_HEADER_LEN,
};

#[test]
fn socket_activation_filters_match_the_native_programs() {
    let instructions = |program: &[FilterInsn]| {
        program
            .iter()
            .map(|i| [u32::from(i.code), u32::from(i.jt), u32::from(i.jf), i.k])
            .collect::<Vec<_>>()
    };
    let filters: Value = serde_json::from_str(include_str!("../filters.json")).unwrap();
    assert_eq!(
        filters,
        serde_json::json!({
            "dhcp": instructions(&DHCP_CLIENT_FILTER),
            "arp": instructions(&ARP_FILTER),
        })
    );
}

#[test]
fn deferred_udp_checksum_requires_kernel_metadata() {
    let mut frame =
        super::wrap_ipv4_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 67, 68, b"offer").unwrap();
    frame[IPV4_HEADER_LEN + 6..IPV4_HEADER_LEN + 8].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(super::unwrap_ipv4_udp(&frame, 68), None);
    assert_eq!(
        super::unwrap_received(&frame, Some(67), 68, true),
        Some(b"offer".as_slice())
    );
    assert_eq!(super::unwrap_received(&frame, Some(68), 68, true), None);
    assert_eq!(super::unwrap_received(&frame, None, 67, true), None);
    frame[10] ^= 1;
    assert_eq!(super::unwrap_received(&frame, Some(67), 68, true), None);

    let valid =
        super::wrap_ipv4_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 67, 68, b"offer").unwrap();
    assert_eq!(
        super::unwrap_received(&valid, Some(67), 68, false),
        Some(b"offer".as_slice())
    );
    assert_eq!(super::unwrap_received(&valid, Some(68), 68, false), None);
}

/// Checksums against values computed outside this crate: the RFC 1071
/// Section 3 example, and an IPv4/UDP frame with an odd-length payload.
/// Round trips and corruption checks alone accept a consistently wrong sum.
#[test]
fn checksums_match_known_answers() {
    let rfc1071 = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(super::internet_checksum(&rfc1071), !0xddf2);

    #[rustfmt::skip]
    let expected = [
        // IPv4: 33 bytes, TTL 64, UDP, checksum 0xb8cb, 192.0.2.1 -> broadcast.
        0x45, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0xb8, 0xcb,
        0xc0, 0x00, 0x02, 0x01, 0xff, 0xff, 0xff, 0xff,
        // UDP: 67 -> 68, 13 bytes, checksum 0xf57f.
        0x00, 0x43, 0x00, 0x44, 0x00, 0x0d, 0xf5, 0x7f,
        b'o', b'f', b'f', b'e', b'r',
    ];
    let frame = super::wrap_ipv4_udp(
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::BROADCAST,
        67,
        68,
        b"offer",
    )
    .unwrap();
    assert_eq!(frame, expected);
    assert_eq!(
        super::unwrap_ipv4_udp(&expected, 68),
        Some(b"offer".as_slice())
    );
}

/// RFC 768: a computed checksum of zero is sent as all ones, because zero
/// means that the sender computed none.
#[test]
fn a_zero_udp_checksum_is_sent_as_all_ones() {
    let checksum_of = |payload: [u8; 2]| {
        let frame =
            super::wrap_ipv4_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, &payload)
                .unwrap();
        [frame[IPV4_HEADER_LEN + 6], frame[IPV4_HEADER_LEN + 7]]
    };
    // Adding a message's own checksum to it makes the new checksum zero.
    let payload = checksum_of([0, 0]);
    assert_eq!(checksum_of(payload), [0xff, 0xff]);
}

#[test]
fn wrap_unwrap_and_corrupted_checksum_rejection() {
    let payload = b"dhcp-test-payload";
    let frame =
        super::wrap_ipv4_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 68, 67, payload).unwrap();
    assert_eq!(super::unwrap_ipv4_udp(&frame, 67), Some(payload.as_slice()));
    assert_eq!(super::unwrap_ipv4_udp(&frame, 68), None);
    // Flip a bit in the IPv4 header -> IPv4 checksum must reject it.
    let mut bad_ip = frame.clone();
    bad_ip[8] ^= 0x01;
    assert_eq!(super::unwrap_ipv4_udp(&bad_ip, 67), None);
    // Flip a bit in the UDP payload -> RFC 768 UDP checksum must reject it.
    let mut bad_udp = frame.clone();
    bad_udp[IPV4_HEADER_LEN + UDP_HEADER_LEN] ^= 0x01;
    assert_eq!(super::unwrap_ipv4_udp(&bad_udp, 67), None);

    // Fragmented IPv4 packet (MF flag set) must be rejected.
    let mut frag = frame.clone();
    frag[6] = 0x20;
    frag[10] = 0;
    frag[11] = 0;
    let csum = super::internet_checksum(&frag[..IPV4_HEADER_LEN]);
    frag[10..12].copy_from_slice(&csum.to_be_bytes());
    assert_eq!(super::unwrap_ipv4_udp(&frag, 67), None);

    // RFC 768: UDP checksum 0x0000 means omitted and is accepted.
    let mut no_csum = frame.clone();
    no_csum[IPV4_HEADER_LEN + 6] = 0;
    no_csum[IPV4_HEADER_LEN + 7] = 0;
    assert_eq!(
        super::unwrap_ipv4_udp(&no_csum, 67),
        Some(payload.as_slice())
    );

    // Zero-allocation wrap_ipv4_udp_into matches wrap_ipv4_udp and rejects undersized buffers.
    let mut exact = vec![0u8; frame.len()];
    assert_eq!(
        super::wrap_ipv4_udp_into(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            68,
            67,
            payload,
            &mut exact
        ),
        Some(frame.len())
    );
    assert_eq!(exact, frame);
    let mut short = vec![0u8; frame.len() - 1];
    assert_eq!(
        super::wrap_ipv4_udp_into(
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::BROADCAST,
            68,
            67,
            payload,
            &mut short
        ),
        None
    );
}

/// Every change to a single byte of a frame's IP header or payload, by every
/// non-zero mask, is rejected.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn corrupting_any_header_or_payload_byte_is_rejected() {
    let payload = [0xDE, 0xAD, 0xBE, 0xEF];
    let port = 67;
    let frame = super::wrap_ipv4_udp(
        Ipv4Addr::new(192, 168, 1, 2),
        Ipv4Addr::new(192, 168, 1, 1),
        68,
        port,
        &payload,
    )
    .unwrap();
    assert_eq!(
        super::unwrap_ipv4_udp(&frame, port),
        Some(payload.as_slice())
    );
    let payload_start = IPV4_HEADER_LEN + UDP_HEADER_LEN;
    let covered_bytes = (0..IPV4_HEADER_LEN).chain(payload_start..frame.len());
    for index in covered_bytes {
        for mask in 1..=u8::MAX {
            let mut corrupt = frame.clone();
            corrupt[index] ^= mask;
            assert_eq!(
                super::unwrap_ipv4_udp(&corrupt, port),
                None,
                "byte {index} ^ {mask:#04x}"
            );
        }
    }
}

/// On a frame with IP options and a wrong, non-zero UDP checksum, kernel
/// checksum metadata waives only the UDP check: the IP checksum and the
/// destination port are still checked for every port, and the payload starts
/// after the options.
#[test]
fn checksum_status_only_waives_udp_verification() {
    const OPTIONS_IHL: u8 = 6;
    const PORT: u16 = 68;
    let mut frame = [0u8; 33];
    frame[0] = (IPV4_VERSION << 4) | OPTIONS_IHL;
    frame[3] = 33;
    frame[9] = IP_PROTO_UDP;
    frame[25] = 67;
    frame[27] = 68;
    frame[29] = 9;
    frame[31] = 1;
    frame[32] = 42;
    let header_len = usize::from(OPTIONS_IHL) * IPV4_IHL_WORD_BYTES;
    let checksum = super::internet_checksum(&frame[..header_len]).to_be_bytes();
    frame[10..12].copy_from_slice(&checksum);
    let payload_start = header_len + UDP_HEADER_LEN;
    for corrupt_ip in [false, true] {
        let mut frame = frame;
        if corrupt_ip {
            frame[10] ^= 1;
        }
        let check_port = |port| {
            for partial in [false, true] {
                let out = super::unwrap_received(&frame, Some(67), port, partial);
                if partial && !corrupt_ip && port == PORT {
                    let payload = out.unwrap();
                    assert_eq!(payload.as_ptr(), frame[payload_start..].as_ptr());
                    assert_eq!(payload.len(), frame.len() - payload_start);
                } else {
                    assert!(out.is_none(), "{corrupt_ip} {port} {partial}");
                }
            }
        };
        // Exercise both sides of the port comparison under the interpreter.
        // Native tests check every destination port.
        if cfg!(miri) {
            for port in [0, PORT - 1, PORT, PORT + 1, u16::MAX] {
                check_port(port);
            }
        } else {
            for port in 0..=u16::MAX {
                check_port(port);
            }
        }
    }
    assert!(super::unwrap_received(&frame, Some(68), PORT, true).is_none());
}

#[test]
fn udp_must_fill_the_declared_ip_payload_even_with_offload_or_omitted_checksum() {
    let mut frame =
        super::wrap_ipv4_udp(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, 67, 68, b"offer").unwrap();
    frame[26..28].fill(0);
    frame.extend_from_slice(&[0; 8]); // Ethernet padding outside IP is fine.
    for len in 0u16..=24 {
        frame[24..26].copy_from_slice(&len.to_be_bytes());
        for partial in [false, true] {
            assert_eq!(
                super::unwrap_received(&frame, Some(67), 68, partial).is_some(),
                len == 13
            );
        }
    }
}
