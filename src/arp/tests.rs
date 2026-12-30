// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;

use super::frame::{self, ARP_OP_REPLY, ARP_OP_REQUEST, ARP_PACKET_LEN, Observation};

#[test]
fn detects_arp_reply_and_simultaneous_probe_conflicts() {
    let our_mac = [0x02, 0, 0, 0, 0, 1];
    let peer_mac = [0x02, 0, 0, 0, 0, 2];
    let target = Ipv4Addr::new(198, 51, 100, 10);

    let own = frame::build_arp_probe(our_mac, target);
    assert!(!frame::is_arp_conflict(&own, our_mac, target));

    let peer_probe = frame::build_arp_probe(peer_mac, target);
    assert!(frame::is_arp_conflict(&peer_probe, our_mac, target));
    assert!(!frame::conflicts(
        &peer_probe,
        our_mac,
        target,
        Observation::Bound
    ));

    // ARP reply from peer claiming target IP.
    let mut reply = frame::build_arp_probe(peer_mac, Ipv4Addr::UNSPECIFIED);
    reply[6..8].copy_from_slice(&ARP_OP_REPLY.to_be_bytes());
    reply[14..18].copy_from_slice(&target.octets());
    assert!(frame::is_arp_conflict(&reply, our_mac, target));
    assert!(frame::conflicts(
        &reply,
        our_mac,
        target,
        Observation::Bound
    ));

    // RFC 5227 Section 2.3 announcement sets spa = tpa = target, tha = 0.
    let own_ann = frame::build_arp_announce(our_mac, target);
    assert!(!frame::is_arp_conflict(&own_ann, our_mac, target));
    assert_eq!(&own_ann[14..18], &target.octets());
    assert_eq!(&own_ann[24..28], &target.octets());
    let peer_ann = frame::build_arp_announce(peer_mac, target);
    assert!(frame::is_arp_conflict(&peer_ann, our_mac, target));
    assert!(frame::conflicts(
        &peer_ann,
        our_mac,
        target,
        Observation::Bound
    ));
    assert!(!frame::conflicts(
        &own_ann,
        our_mac,
        target,
        Observation::Bound
    ));
}

/// Probes and announcements are exact RFC 5227 request payloads: Ethernet
/// and IPv4 sizes, our hardware address as sender, a zero target hardware
/// address, and sender address 0.0.0.0 (probe) or the claimed address
/// (announcement).
#[test]
fn probes_and_announcements_are_exact_rfc5227_requests() {
    let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    let ip = Ipv4Addr::new(198, 51, 100, 10);
    let header = [0, 1, 8, 0, 6, 4, 0, 1];
    for (packet, sender) in [
        (frame::build_arp_probe(mac, ip), Ipv4Addr::UNSPECIFIED),
        (frame::build_arp_announce(mac, ip), ip),
    ] {
        let mut expected = header.to_vec();
        expected.extend_from_slice(&mac);
        expected.extend_from_slice(&sender.octets());
        expected.extend_from_slice(&[0; 6]);
        expected.extend_from_slice(&ip.octets());
        assert_eq!(packet.as_slice(), expected.as_slice());
    }
}

/// Conflict detection over every combination of field classes against the
/// rule written out independently: a complete Ethernet/IPv4 request or reply
/// from another host that claims the address, or probes for it.
#[test]
fn conflicts_match_rfc5227_for_every_field_class() {
    let ours = [0x02, 0, 0, 0, 0, 1];
    let theirs = [0x02, 0, 0, 0, 0, 2];
    let target = Ipv4Addr::new(198, 51, 100, 10);
    let elsewhere = Ipv4Addr::new(198, 51, 100, 11);
    let valid_header = [0, 1, 8, 0, 6, 4];
    let headers = std::iter::once(valid_header).chain((0..valid_header.len()).map(|i| {
        let mut h = valid_header;
        h[i] ^= 1;
        h
    }));
    for header in headers {
        for op in [0u16, ARP_OP_REQUEST, ARP_OP_REPLY, 3] {
            for sender in [ours, theirs] {
                for spa in [target, Ipv4Addr::UNSPECIFIED, elsewhere] {
                    for tpa in [target, elsewhere] {
                        let mut packet = [0u8; ARP_PACKET_LEN + 4];
                        packet[..6].copy_from_slice(&header);
                        packet[6..8].copy_from_slice(&op.to_be_bytes());
                        packet[8..14].copy_from_slice(&sender);
                        packet[14..18].copy_from_slice(&spa.octets());
                        packet[24..28].copy_from_slice(&tpa.octets());
                        let claims = spa == target;
                        let probes = op == ARP_OP_REQUEST && spa.is_unspecified() && tpa == target;
                        let rule = header == valid_header
                            && (op == ARP_OP_REQUEST || op == ARP_OP_REPLY)
                            && sender != ours
                            && (claims || probes);
                        for len in [0, ARP_PACKET_LEN - 1, ARP_PACKET_LEN, packet.len()] {
                            assert_eq!(
                                frame::is_arp_conflict(&packet[..len], ours, target),
                                rule && len >= ARP_PACKET_LEN,
                                "{header:?} {op} {sender:?} {spa} {tpa} {len}"
                            );
                        }
                    }
                }
            }
        }
    }
}
