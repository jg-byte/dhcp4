// SPDX-License-Identifier: GPL-3.0-only

use std::net::Ipv4Addr;
use std::num::NonZeroU32;

use zerocopy::IntoBytes;
use zerocopy::byteorder::native_endian::{I32, U16, U32};

use super::interface::{self, IfIndex, IfaceName, MAX_IFACE_NAME_LEN};
use super::message::{
    self, AF_INET, AF_UNSPEC, AddressChange, AddressDump, AddressInfo, CarrierUpdate,
    DEFAULT_ROUTE_METRIC, IFA_CACHEINFO, IFA_LOCAL, IFA_PROTO, IFAPROT_DHCP, IFF_LOWER_UP, IFF_UP,
    IFLA_ADDRESS, IFLA_IFNAME, IFLA_MTU, IfAddrMsg, IfInfoMsg, LinkInfo, LinkQuery, LinkReplyError,
    MAX_DUMP_ENTRIES, MAX_DUMP_MESSAGES, NLM_F_ACK, NLM_F_CREATE, NLM_F_DUMP_INTR, NLM_F_EXCL,
    NLM_F_REPLACE, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, NLMSG_ERROR_MIN_LEN, NLMSG_HDR_LEN,
    RT_SCOPE_UNIVERSE, RT_TABLE_MAIN, RTA_GATEWAY, RTA_OIF, RTA_PREFSRC, RTA_PRIORITY, RTA_TABLE,
    RTM_DELADDR, RTM_DELLINK, RTM_DELROUTE, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR,
    RTM_NEWLINK, RTM_NEWROUTE, RTN_UNICAST, RTNH_F_ONLINK, RTPROT_DHCP, RouteDump, RouteInfo,
    RtMsg,
};
use crate::wire::{Mtu, UnicastMac};

#[test]
fn mac_change_sets_only_the_ethernet_address() {
    let mac: UnicastMac = "02:11:22:33:44:55".parse().unwrap();
    assert!(message::build_mac_msg(0, mac, 1).is_none());
    assert!(message::build_mac_msg(u32::MAX, mac, 1).is_none());
    let msg = message::build_mac_msg(3, mac, 17).unwrap();
    assert_eq!(msg.len(), 44);
    assert_eq!(msg[4..6], RTM_NEWLINK.to_ne_bytes());
    assert_eq!(msg[8..12], 17u32.to_ne_bytes());
    assert_eq!(msg[20..24], 3u32.to_ne_bytes());
    assert_eq!(msg[24..32], [0; 8]);
    assert_eq!(msg[32..34], 10u16.to_ne_bytes());
    assert_eq!(msg[34..36], IFLA_ADDRESS.to_ne_bytes());
    assert_eq!(msg[36..42], mac.get());
    assert_eq!(msg[42..], [0; 2]);
    let down = message::build_link_state_msg(3, false, 18).unwrap();
    assert_eq!(down[24..28], [0; 4]);
    assert_eq!(down[28..32], IFF_UP.to_ne_bytes());
}

#[test]
fn builds_address_and_route_messages_field_by_field() {
    let ip = Ipv4Addr::new(198, 51, 100, 10);
    let seconds = NonZeroU32::new(60).unwrap();
    for (add, kind, len) in [
        (AddressChange::Add(seconds), RTM_NEWADDR, 68),
        (AddressChange::Refresh(seconds), RTM_NEWADDR, 68),
        (AddressChange::Delete, RTM_DELADDR, 40),
    ] {
        let addr = message::build_addr_msg(add, 3, ip, 24, 17);
        assert_eq!(addr.len(), len);
        assert_eq!(addr[0..4], u32::try_from(len).unwrap().to_ne_bytes());
        assert_eq!(addr[4..6], kind.to_ne_bytes());
        assert_eq!(addr[8..12], 17u32.to_ne_bytes());
        assert_eq!(addr[17], 24);
        assert_eq!(addr[20..24], 3u32.to_ne_bytes());
        assert_eq!(addr[28..32], ip.octets());
        assert_eq!(addr[36..40], ip.octets());
    }

    let gw = Ipv4Addr::new(198, 51, 100, 1);
    for (gateway, len) in [(Some(gw), 16 + 12 + 8 + 8 + 8), (None, 16 + 12 + 8 + 8)] {
        for onlink in [false, true] {
            let route = message::build_default_route_msg(
                Some(ip),
                3,
                gateway,
                onlink,
                DEFAULT_ROUTE_METRIC,
                2,
            );
            let len = len + 8;
            assert_eq!(route.len(), len);
            assert_eq!(route[len - 6..len - 4], RTA_PREFSRC.to_ne_bytes());
            assert_eq!(route[len - 4..], ip.octets());
            assert_eq!(route[0..4], u32::try_from(len).unwrap().to_ne_bytes());
            let flags = if onlink { RTNH_F_ONLINK } else { 0 };
            assert_eq!(route[24..28], flags.to_ne_bytes());
        }
    }
}

#[test]
fn addresses_are_marked_and_never_take_over_another() {
    let ip = Ipv4Addr::new(198, 51, 100, 10);
    let seconds = NonZeroU32::new(90).unwrap();
    let add = message::build_addr_msg(AddressChange::Add(seconds), 3, ip, 24, 17);
    assert_eq!(
        add[6..8],
        (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL).to_ne_bytes()
    );
    // IFA_PROTO: a 5-byte attribute padded to 8.
    assert_eq!(add[40..42], 5u16.to_ne_bytes());
    assert_eq!(add[42..44], IFA_PROTO.to_ne_bytes());
    assert_eq!(add[44..48], [IFAPROT_DHCP, 0, 0, 0]);
    let refresh = message::build_addr_msg(AddressChange::Refresh(seconds), 3, ip, 24, 18);
    assert_eq!(
        refresh[6..8],
        (NLM_F_REQUEST | NLM_F_ACK | NLM_F_REPLACE).to_ne_bytes()
    );
    for msg in [add, refresh] {
        assert_eq!(msg[48..50], 20u16.to_ne_bytes());
        assert_eq!(msg[50..52], IFA_CACHEINFO.to_ne_bytes());
        assert_eq!(msg[52..56], 90u32.to_ne_bytes());
        assert_eq!(msg[56..60], 90u32.to_ne_bytes());
        assert_eq!(msg[60..], [0; 8]);
    }
    let del = message::build_addr_msg(AddressChange::Delete, 3, ip, 24, 18);
    assert_eq!(del[6..8], (NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
}

#[test]
fn default_routes_are_marked_dhcp_with_their_metric() {
    let gw = Ipv4Addr::new(198, 51, 100, 1);
    let metric = NonZeroU32::new(2048).unwrap();
    for (add, kind, nl_flags) in [
        (true, RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE),
        (false, RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK),
    ] {
        let route = message::build_default_route_msg(
            add.then_some(Ipv4Addr::new(198, 51, 100, 10)),
            3,
            Some(gw),
            false,
            metric,
            9,
        );
        assert_eq!(route[4..6], kind.to_ne_bytes());
        assert_eq!(route[6..8], nl_flags.to_ne_bytes());
        assert_eq!(route[8..12], 9u32.to_ne_bytes());
        // rtmsg: family, dst_len, src_len, tos, table, protocol, scope, type.
        assert_eq!(
            route[16..24],
            [
                AF_INET,
                0,
                0,
                0,
                RT_TABLE_MAIN,
                RTPROT_DHCP,
                RT_SCOPE_UNIVERSE,
                RTN_UNICAST
            ]
        );
        assert_eq!(route[28..30], 8u16.to_ne_bytes());
        assert_eq!(route[30..32], RTA_GATEWAY.to_ne_bytes());
        assert_eq!(route[32..36], gw.octets());
        assert_eq!(route[36..38], 8u16.to_ne_bytes());
        assert_eq!(route[38..40], RTA_OIF.to_ne_bytes());
        assert_eq!(route[40..44], 3u32.to_ne_bytes());
        assert_eq!(route[44..46], 8u16.to_ne_bytes());
        assert_eq!(route[46..48], RTA_PRIORITY.to_ne_bytes());
        assert_eq!(route[48..52], 2048u32.to_ne_bytes());
    }
    // A purge matches through any gateway: no RTA_GATEWAY.
    let purge = message::build_default_route_msg(None, 3, None, /* onlink */ false, metric, 9);
    assert_eq!(purge.len(), 16 + 12 + 8 + 8);
    assert_eq!(purge[30..32], RTA_OIF.to_ne_bytes());
    assert_eq!(purge[38..40], RTA_PRIORITY.to_ne_bytes());
}

/// An `RTM_NEWADDR` dump entry for `ip/24` on `ifindex`, marked or not.
fn dump_entry(ifindex: u32, ip: Ipv4Addr, marked: bool, seq: u32) -> Vec<u8> {
    let change = if marked {
        AddressChange::Add(NonZeroU32::new(60).unwrap())
    } else {
        AddressChange::Delete
    };
    let mut msg = message::build_addr_msg(change, ifindex, ip, 24, seq);
    msg[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg
}

fn dump_done(seq: u32) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDR_LEN + 4];
    message::finish_nlmsg(&mut msg, NLMSG_DONE, NLM_F_MULTI, seq);
    msg
}

const NLM_F_MULTI: u16 = 0x0002;

#[test]
fn address_dumps_report_this_interfaces_addresses_and_their_marks() {
    let ifindex = IfIndex::new(3).unwrap();
    let ours = Ipv4Addr::new(198, 51, 100, 10);
    let admin = Ipv4Addr::new(203, 0, 113, 5);
    let mut datagram = dump_entry(3, ours, true, 7);
    datagram.extend(dump_entry(3, admin, false, 7));
    datagram.extend(dump_entry(4, Ipv4Addr::new(192, 0, 2, 9), true, 7));
    let mut dump = AddressDump::default();
    assert_eq!(
        message::parse_addr_dump(&datagram, 7, ifindex, &mut dump),
        Ok(false)
    );
    assert_eq!(
        dump.addresses,
        [
            AddressInfo {
                ip: ours,
                prefix_len: 24,
                proto: IFAPROT_DHCP
            },
            AddressInfo {
                ip: admin,
                prefix_len: 24,
                proto: 0
            },
        ]
    );
    assert!(dump.addresses[0].is_owned() && !dump.addresses[1].is_owned());
    assert_eq!(
        message::parse_addr_dump(&dump_done(7), 7, ifindex, &mut dump),
        Ok(true)
    );
    assert_eq!(dump.addresses.len(), 2);
    assert!(!dump.interrupted);

    // A dump the kernel marks interrupted is reported so it can be repeated.
    let mut done = dump_done(7);
    done[6..8].copy_from_slice(&(NLM_F_MULTI | NLM_F_DUMP_INTR).to_ne_bytes());
    let mut interrupted = AddressDump::default();
    assert_eq!(
        message::parse_addr_dump(&done, 7, ifindex, &mut interrupted),
        Ok(true)
    );
    assert!(interrupted.interrupted);

    // Another request's reply, a cut-short message, or an attribute running
    // past its message is refused; a kernel error is returned as its errno.
    let entry = dump_entry(3, ours, true, 7);
    for bad in [
        dump_entry(3, ours, true, 8),
        entry[..entry.len() - 1].to_vec(),
        {
            let mut overrun = entry.clone();
            overrun[40..42].copy_from_slice(&64u16.to_ne_bytes());
            overrun
        },
    ] {
        assert_eq!(
            message::parse_addr_dump(&bad, 7, ifindex, &mut AddressDump::default()),
            Err(-1)
        );
    }
    // A refused dump: the error must echo the dump request's header.
    for (echoed, expected) in [(RTM_GETADDR, Err(1)), (RTM_GETLINK, Err(-1))] {
        let refused = error_msg(-1, echoed, 7);
        assert_eq!(
            message::parse_addr_dump(&refused, 7, ifindex, &mut AddressDump::default()),
            expected
        );
    }
    // An error message reporting success is not how a dump ends.
    assert_eq!(
        message::parse_addr_dump(
            &error_msg(0, RTM_GETADDR, 7),
            7,
            ifindex,
            &mut AddressDump::default()
        ),
        Err(-1)
    );
}

/// An `NLMSG_ERROR` message with `status`, echoing the header of a request of
/// `request_type` with `seq`.
fn error_msg(status: i32, request_type: u16, seq: u32) -> Vec<u8> {
    let mut echoed = [0u8; NLMSG_HDR_LEN];
    message::finish_nlmsg(&mut echoed, request_type, NLM_F_REQUEST, seq);
    message(
        NLMSG_ERROR,
        seq,
        &[&status.to_ne_bytes()[..], &echoed].concat(),
    )
}

#[test]
fn parses_acks_and_carrier_events() {
    // Pathological i32::MIN errno in NLMSG_ERROR must saturate instead of panicking.
    let err_msg = error_msg(i32::MIN, RTM_NEWLINK, 1);
    assert_eq!(message::parse_ack(&err_msg, RTM_NEWLINK, 1), Err(i32::MAX));
    assert!(Mtu::new(575).is_none());
    assert!(Mtu::new(9001).is_none());
    let mtu1500 = Mtu::new(1500).unwrap();
    assert!(message::build_link_up_msg(0, 1).is_none());
    assert!(message::build_mtu_msg(0, mtu1500, 1).is_none());
    assert!(message::build_mtu_msg(u32::MAX, mtu1500, 1).is_none());
    assert!(message::build_mtu_msg(2, mtu1500, 1).is_some());

    // parse_ack enforces NLMSG_ERROR, the sequence number, and the
    // request's header echoed.
    let mut ack_msg = error_msg(0, RTM_NEWADDR, 42);
    assert_eq!(message::parse_ack(&ack_msg, RTM_NEWADDR, 42), Ok(()));
    assert_eq!(message::parse_ack(&ack_msg, RTM_NEWADDR, 43), Err(-1));
    assert_eq!(message::parse_ack(&ack_msg, RTM_DELADDR, 42), Err(-1));
    let mut other_echo = ack_msg.clone();
    other_echo[28..32].copy_from_slice(&41u32.to_ne_bytes());
    assert_eq!(message::parse_ack(&other_echo, RTM_NEWADDR, 42), Err(-1));
    ack_msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    assert_eq!(message::parse_ack(&ack_msg, RTM_NEWADDR, 42), Err(-1));
    assert_eq!(message::parse_ack(&[0u8; 4], RTM_NEWADDR, 42), Err(-1));

    // IfIndex witness enforces 1..=i32::MAX.
    assert!(IfIndex::new(0).is_none());
    assert!(IfIndex::new(1).is_some());
    let max_valid = i32::MAX as u32;
    assert_eq!(IfIndex::new(max_valid).unwrap().as_i32(), i32::MAX);
    assert!(IfIndex::new(max_valid + 1).is_none());
    assert_eq!("3".parse::<IfIndex>().unwrap().get(), 3);
    assert!("0".parse::<IfIndex>().is_err());

    let target = IfIndex::new(3).unwrap();
    let other = IfIndex::new(7).unwrap();
    let mut link_up = [0u8; 32];
    link_up[0..4].copy_from_slice(&32u32.to_ne_bytes());
    link_up[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    link_up[20..24].copy_from_slice(&target.as_i32().to_ne_bytes());
    link_up[24..28].copy_from_slice(&IFF_LOWER_UP.to_ne_bytes());
    assert_eq!(
        message::parse_link_carrier_event(&link_up, target),
        CarrierUpdate {
            latest: Some(true),
            saw_down: false,
        }
    );
    assert_eq!(
        message::parse_link_carrier_event(&link_up, other),
        CarrierUpdate::default()
    );

    // Two packed netlink messages in one datagram: last matching message wins for `latest`.
    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&link_up);
    let mut link_down = link_up;
    link_down[24..28].copy_from_slice(&0u32.to_ne_bytes());
    combined[32..].copy_from_slice(&link_down);
    assert_eq!(
        message::parse_link_carrier_event(&combined, target),
        CarrierUpdate {
            latest: Some(false),
            saw_down: true,
        }
    );

    // Fast down -> up bounce preserves `saw_down = true` even though `latest = Some(true)`.
    let mut bounce = [0u8; 64];
    bounce[..32].copy_from_slice(&link_down);
    bounce[32..].copy_from_slice(&link_up);
    assert_eq!(
        message::parse_link_carrier_event(&bounce, target),
        CarrierUpdate {
            latest: Some(true),
            saw_down: true,
        }
    );

    let mut dellink = link_up;
    dellink[4..6].copy_from_slice(&RTM_DELLINK.to_ne_bytes());
    assert_eq!(
        message::parse_link_carrier_event(&dellink, target),
        CarrierUpdate {
            latest: Some(false),
            saw_down: true,
        }
    );
    assert_eq!(
        message::parse_link_carrier_event(&[0u8; 4], target),
        CarrierUpdate::default()
    );

    // Only a removal of this interface counts as one, wherever it is packed.
    assert!(message::parse_link_removed(&dellink, target));
    assert!(!message::parse_link_removed(&dellink, other));
    assert!(!message::parse_link_removed(&link_down, target));
    let mut removal_after_up = [0u8; 64];
    removal_after_up[..32].copy_from_slice(&link_up);
    removal_after_up[32..].copy_from_slice(&dellink);
    assert!(message::parse_link_removed(&removal_after_up, target));
    assert!(!message::parse_link_removed(&[0u8; 4], target));
}

#[test]
fn carrier_update_preserves_down_edge_across_fast_bounce() {
    let mut u = CarrierUpdate::default();
    u.record(true);
    assert_eq!(
        u,
        CarrierUpdate {
            latest: Some(true),
            saw_down: false,
        }
    );

    let mut down_only = CarrierUpdate::default();
    down_only.record(false);
    assert_eq!(
        down_only,
        CarrierUpdate {
            latest: Some(false),
            saw_down: true,
        }
    );

    let mut down_then_up = CarrierUpdate::default();
    down_then_up.record(false);
    down_then_up.record(true);
    assert_eq!(
        down_then_up,
        CarrierUpdate {
            latest: Some(true),
            saw_down: true,
        }
    );

    let mut up_down_up = CarrierUpdate::default();
    up_down_up.record(true);
    let merged = up_down_up.merge(down_then_up);
    assert_eq!(
        merged,
        CarrierUpdate {
            latest: Some(true),
            saw_down: true,
        }
    );
}

/// Every acknowledgement shape up to a word past a full error message: only
/// one whole `NLMSG_ERROR` message with the expected sequence number counts,
/// with nothing after it. Its status 0 acknowledges the request, a negative
/// one is the negated `errno` (saturating), and a positive one is malformed.
#[test]
fn acks_match_every_reply_shape() {
    const FULL: usize = NLMSG_ERROR_MIN_LEN + NLMSG_HDR_LEN;
    for kind in [NLMSG_ERROR, RTM_NEWLINK] {
        for status in [0, 1, -1, i32::MIN, i32::MAX] {
            for seq in [42u32, 43] {
                let mut reply = [0u8; FULL + 4];
                reply[16..20].copy_from_slice(&status.to_ne_bytes());
                message::finish_nlmsg(&mut reply[..FULL], kind, 0, seq);
                message::finish_nlmsg(&mut reply[20..FULL], RTM_NEWADDR, 0, 42);
                for len in 0..=reply.len() {
                    let acked = len == FULL && kind == NLMSG_ERROR && seq == 42;
                    let expected = match (acked, status) {
                        (true, 0) => Ok(()),
                        (true, i32::MIN) => Err(i32::MAX),
                        (true, status) if status < 0 => Err(-status),
                        // Not an answer, or a positive status: malformed.
                        _ => Err(-1),
                    };
                    assert_eq!(
                        message::parse_ack(&reply[..len], RTM_NEWADDR, 42),
                        expected,
                        "{kind} {status} {seq} {len}"
                    );
                }
            }
        }
    }
    // The header's length, not the datagram's, frames the message: a length
    // past the datagram, or short of a whole error message, is refused, and
    // alignment padding after an unaligned message is not a second message.
    let mut ack = [0u8; FULL + 4];
    message::finish_nlmsg(&mut ack[..FULL], NLMSG_ERROR, 0, 42);
    message::finish_nlmsg(&mut ack[20..FULL], RTM_NEWADDR, 0, 42);
    for (claimed, expected) in [(15u32, Err(-1)), (35, Err(-1)), (37, Ok(())), (41, Err(-1))] {
        ack[0..4].copy_from_slice(&claimed.to_ne_bytes());
        assert_eq!(
            message::parse_ack(&ack, RTM_NEWADDR, 42),
            expected,
            "{claimed}"
        );
    }
}

/// A netlink message of `kind` answering `seq` with `body`.
fn message(kind: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDR_LEN];
    msg.extend_from_slice(body);
    message::finish_nlmsg(&mut msg, kind, 0, seq);
    msg
}

/// The attributes `attrs`, each framed and padded.
fn attrs(attrs: &[(u16, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    for &(kind, data) in attrs {
        message::push_rta(&mut buf, kind, data);
    }
    buf
}

/// An `RTM_NEWADDR` entry for an IPv4 address on `ifindex` with `prefix_len`
/// and the attributes `attrs`.
fn address_entry(ifindex: u32, prefix_len: u8, attributes: &[(u16, &[u8])], seq: u32) -> Vec<u8> {
    let ifaddr = IfAddrMsg {
        family: AF_INET,
        prefix_len,
        flags: 0,
        scope: RT_SCOPE_UNIVERSE,
        index: U32::new(ifindex),
    };
    let mut body = ifaddr.as_bytes().to_vec();
    body.extend(attrs(attributes));
    message(RTM_NEWADDR, seq, &body)
}

#[test]
fn address_dumps_refuse_ambiguous_or_missing_attributes_and_skip_the_rest() {
    let ifindex = IfIndex::new(3).unwrap();
    let ip = [198, 51, 100, 10];
    let parse = |datagram: &[u8]| {
        let mut dump = AddressDump::default();
        message::parse_addr_dump(datagram, 7, ifindex, &mut dump).map(|_| dump.addresses)
    };
    let owned = AddressInfo {
        ip: Ipv4Addr::from(ip),
        prefix_len: 24,
        proto: IFAPROT_DHCP,
    };
    // A cut-short IFA_CACHEINFO, and attributes no one reads, are skipped.
    let entry = address_entry(
        3,
        24,
        &[
            (IFA_LOCAL, &ip),
            (6, &[0; 5]),
            (IFA_PROTO, &[IFAPROT_DHCP]),
            (99, &[]),
        ],
        7,
    );
    assert_eq!(parse(&entry), Ok(vec![owned]));
    for bad in [
        // A second IFA_LOCAL or IFA_PROTO would make the address ambiguous.
        address_entry(
            3,
            24,
            &[(IFA_LOCAL, &ip), (IFA_LOCAL, &[203, 0, 113, 5])],
            7,
        ),
        address_entry(
            3,
            24,
            &[(IFA_LOCAL, &ip), (IFA_PROTO, &[16]), (IFA_PROTO, &[0])],
            7,
        ),
        // Each has exactly its size, and IFA_LOCAL is required.
        address_entry(3, 24, &[(IFA_LOCAL, &ip[..3])], 7),
        address_entry(3, 24, &[(IFA_LOCAL, &ip), (IFA_PROTO, &[16, 0])], 7),
        address_entry(3, 24, &[(IFA_LOCAL, &ip), (IFA_PROTO, &[])], 7),
        address_entry(3, 24, &[(IFA_PROTO, &[16])], 7),
        address_entry(3, 33, &[(IFA_LOCAL, &ip)], 7),
    ] {
        assert_eq!(parse(&bad), Err(-1), "{bad:?}");
    }
    // Another interface's entry is not read at all.
    assert_eq!(
        parse(&address_entry(4, 99, &[(IFA_LOCAL, &[1])], 7)),
        Ok(vec![])
    );

    // The dump's end carries its status: 0, or the error that cut it short.
    let done = |status: i32| message(NLMSG_DONE, 7, &status.to_ne_bytes());
    let mut dump = AddressDump::default();
    assert_eq!(
        message::parse_addr_dump(&done(0), 7, ifindex, &mut dump),
        Ok(true)
    );
    assert_eq!(
        message::parse_addr_dump(&done(-16), 7, ifindex, &mut dump),
        Err(16)
    );
    assert_eq!(
        message::parse_addr_dump(&done(5), 7, ifindex, &mut dump),
        Err(-1)
    );
    assert_eq!(
        message::parse_addr_dump(&message(NLMSG_DONE, 7, &[]), 7, ifindex, &mut dump),
        Err(-1)
    );

    // An interface may report at most MAX_DUMP_ENTRIES addresses, and a dump
    // hold at most MAX_DUMP_MESSAGES messages, other interfaces' included.
    let one = address_entry(3, 24, &[(IFA_LOCAL, &ip)], 7);
    let mut dump = AddressDump::default();
    let mut datagram = one.repeat(MAX_DUMP_ENTRIES);
    assert_eq!(
        message::parse_addr_dump(&datagram, 7, ifindex, &mut dump),
        Ok(false)
    );
    datagram.extend(&one);
    assert_eq!(
        message::parse_addr_dump(&datagram, 7, ifindex, &mut AddressDump::default()),
        Err(-1)
    );
    let elsewhere = address_entry(4, 24, &[(IFA_LOCAL, &ip)], 7);
    let mut dump = AddressDump::default();
    let mut datagram = elsewhere.repeat(MAX_DUMP_MESSAGES);
    assert_eq!(
        message::parse_addr_dump(&datagram, 7, ifindex, &mut dump),
        Ok(false)
    );
    datagram.extend(&elsewhere);
    assert_eq!(
        message::parse_addr_dump(&datagram, 7, ifindex, &mut AddressDump::default()),
        Err(-1)
    );
}

/// An `RTM_NEWROUTE` entry for an IPv4 route to `/dst_len` of `protocol` in
/// `table`, with the attributes `attrs`.
fn route_entry(dst_len: u8, table: u8, protocol: u8, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let rtmsg = RtMsg {
        family: AF_INET,
        dst_len,
        src_len: 0,
        tos: 0,
        table,
        protocol,
        scope: RT_SCOPE_UNIVERSE,
        kind: RTN_UNICAST,
        flags: U32::ZERO,
    };
    let mut body = rtmsg.as_bytes().to_vec();
    body.extend(attrs(attributes));
    message(RTM_NEWROUTE, 9, &body)
}

#[test]
fn route_dumps_report_default_routes_through_this_interface_alone() {
    let ifindex = IfIndex::new(3).unwrap();
    let parse = |datagram: &[u8]| {
        let mut dump = RouteDump::default();
        message::parse_route_dump(datagram, 9, ifindex, &mut dump).map(|_| dump.routes)
    };
    let (oif, other_oif) = (3u32.to_ne_bytes(), 4u32.to_ne_bytes());
    let (gw, metric) = ([198, 51, 100, 1], 1024u32.to_ne_bytes());
    let main = u32::from(RT_TABLE_MAIN).to_ne_bytes();
    let ours = route_entry(
        0,
        RT_TABLE_MAIN,
        RTPROT_DHCP,
        &[
            (RTA_TABLE, &main),
            (RTA_OIF, &oif),
            (RTA_GATEWAY, &gw),
            (RTA_PRIORITY, &metric),
            (99, &[]),
        ],
    );
    let route = RouteInfo {
        preferred_source: None,
        gateway: Some(Ipv4Addr::from(gw)),
        metric: 1024,
        protocol: RTPROT_DHCP,
    };
    assert_eq!(parse(&ours), Ok(vec![route]));
    assert!(route.is_owned(DEFAULT_ROUTE_METRIC));
    assert!(!route.is_owned(NonZeroU32::new(2048).unwrap()));
    assert!(
        !RouteInfo {
            protocol: 4,
            ..route
        }
        .is_owned(DEFAULT_ROUTE_METRIC)
    );
    // Not a default route, another table (by RTA_TABLE, which overrides the
    // header's), another interface, or several (RTA_MULTIPATH): passed over.
    for other in [
        route_entry(24, RT_TABLE_MAIN, RTPROT_DHCP, &[(RTA_OIF, &oif)]),
        route_entry(
            0,
            RT_TABLE_MAIN,
            RTPROT_DHCP,
            &[(RTA_TABLE, &100u32.to_ne_bytes()), (RTA_OIF, &oif)],
        ),
        route_entry(0, 100, RTPROT_DHCP, &[(RTA_OIF, &oif)]),
        route_entry(0, RT_TABLE_MAIN, RTPROT_DHCP, &[(RTA_OIF, &other_oif)]),
        route_entry(0, RT_TABLE_MAIN, RTPROT_DHCP, &[(9, &[0; 8])]),
    ] {
        assert_eq!(parse(&other), Ok(vec![]), "{other:?}");
    }
    for bad in [
        route_entry(
            0,
            RT_TABLE_MAIN,
            RTPROT_DHCP,
            &[(RTA_OIF, &oif), (RTA_OIF, &oif)],
        ),
        route_entry(
            0,
            RT_TABLE_MAIN,
            RTPROT_DHCP,
            &[(RTA_OIF, &oif), (RTA_GATEWAY, &gw), (RTA_GATEWAY, &gw)],
        ),
        route_entry(
            0,
            RT_TABLE_MAIN,
            RTPROT_DHCP,
            &[(RTA_OIF, &oif), (RTA_PRIORITY, &metric[..2])],
        ),
        route_entry(0, RT_TABLE_MAIN, RTPROT_DHCP, &[(RTA_OIF, &oif[..3])]),
    ] {
        assert_eq!(parse(&bad), Err(-1), "{bad:?}");
    }
    // The request names this client's protocol and the interface, but no
    // table: Linux refuses to dump a table before its first route.
    let request = message::build_get_route_msg(ifindex, 9);
    assert_eq!(request.len(), NLMSG_HDR_LEN + 12 + 8);
    assert_eq!(
        request[NLMSG_HDR_LEN + 4..NLMSG_HDR_LEN + 6],
        [0, RTPROT_DHCP]
    );
    assert_eq!(
        request[NLMSG_HDR_LEN + 14..NLMSG_HDR_LEN + 16],
        RTA_OIF.to_ne_bytes()
    );
    let mut dump = RouteDump::default();
    let done = message(NLMSG_DONE, 9, &0i32.to_ne_bytes());
    assert_eq!(
        message::parse_route_dump(&done, 9, ifindex, &mut dump),
        Ok(true)
    );
    assert_eq!(
        message::parse_route_dump(&error_msg(-1, RTM_GETROUTE, 9), 9, ifindex, &mut dump),
        Err(1)
    );
}

/// The reply describing interface `ifindex`, with `flags` and `attrs`.
fn link_reply(seq: u32, ifindex: i32, flags: u32, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let ifinfo = IfInfoMsg {
        family: AF_UNSPEC,
        pad: 0,
        dev_type: U16::new(1),
        index: I32::new(ifindex),
        flags: U32::new(flags),
        change: U32::ZERO,
    };
    let mut body = ifinfo.as_bytes().to_vec();
    body.extend(attrs(attributes));
    message(RTM_NEWLINK, seq, &body)
}

#[test]
fn link_replies_describe_exactly_the_interface_asked_about() {
    use LinkReplyError::{Kernel, Unexpected};
    let name: IfaceName = "wan0".parse().unwrap();
    let by_name = LinkQuery::Name(&name);
    let by_index = LinkQuery::Index(IfIndex::new(3).unwrap());
    let mac = [0x02, 0, 0, 0, 0, 1];
    let mtu = 1500u32.to_ne_bytes();
    let reply = link_reply(
        5,
        3,
        IFF_UP | IFF_LOWER_UP,
        &[
            (IFLA_IFNAME, b"wan0\0"),
            (IFLA_ADDRESS, &mac),
            (IFLA_MTU, &mtu),
            (99, &[1]),
        ],
    );
    let wan = LinkInfo {
        ifindex: IfIndex::new(3).unwrap(),
        address: Some(mac),
        mtu: Some(1500),
        up: true,
        carrier: true,
    };
    assert_eq!(message::parse_link_reply(&reply, 5, by_name), Ok(wan));
    assert_eq!(message::parse_link_reply(&reply, 5, by_index), Ok(wan));
    // Only an Ethernet address is kept.
    let tunnel = link_reply(5, 3, 0, &[(IFLA_ADDRESS, &[10, 0, 0, 1])]);
    assert_eq!(
        message::parse_link_reply(&tunnel, 5, by_index),
        Ok(LinkInfo {
            address: None,
            mtu: None,
            up: false,
            carrier: false,
            ..wan
        })
    );

    let mut trailing = reply;
    trailing.extend([0u8; 4]);
    let mut overrun = link_reply(5, 3, 0, &[(IFLA_MTU, &mtu)]);
    let last = overrun.len() - 8;
    overrun[last..last + 2].copy_from_slice(&64u16.to_ne_bytes());
    for (bad, query) in [
        // Another request's reply, another interface, or more than one message.
        (link_reply(6, 3, 0, &[]), by_index),
        (link_reply(5, 4, 0, &[]), by_index),
        (link_reply(5, 3, 0, &[(IFLA_IFNAME, b"wan1\0")]), by_name),
        (link_reply(5, 3, 0, &[]), by_name),
        (trailing, by_index),
        // A second address, MTU or name is ambiguous; an MTU is four bytes.
        (
            link_reply(5, 3, 0, &[(IFLA_ADDRESS, &mac), (IFLA_ADDRESS, &mac)]),
            by_index,
        ),
        (
            link_reply(5, 3, 0, &[(IFLA_MTU, &mtu), (IFLA_MTU, &mtu)]),
            by_index,
        ),
        (
            link_reply(
                5,
                3,
                0,
                &[(IFLA_IFNAME, b"wan0\0"), (IFLA_IFNAME, b"wan0\0")],
            ),
            by_name,
        ),
        (link_reply(5, 3, 0, &[(IFLA_MTU, &mtu[..2])]), by_index),
        (overrun, by_index),
        (link_reply(5, 0, 0, &[]), by_index),
    ] {
        assert_eq!(
            message::parse_link_reply(&bad, 5, query),
            Err(Unexpected),
            "{bad:?}"
        );
    }
    let error = |status: i32| error_msg(status, RTM_GETLINK, 5);
    assert_eq!(
        message::parse_link_reply(&error(-19), 5, by_name),
        Err(Kernel(19))
    );
    assert_eq!(
        message::parse_link_reply(&error_msg(-19, RTM_GETADDR, 5), 5, by_name),
        Err(Unexpected)
    );
    assert_eq!(
        message::parse_link_reply(&error(0), 5, by_name),
        Err(Unexpected)
    );
    assert_eq!(
        message::parse_link_reply(&error(19), 5, by_name),
        Err(Unexpected)
    );
}

/// Interface names against the grammar written out independently: 1 to
/// `MAX_IFACE_NAME_LEN` bytes of ASCII letters, digits, `-`, `_` and `.`,
/// never `.` alone and never two dots in a row. Every byte value is tried at
/// each end of a name, and every string up to six bytes over one byte of each
/// class.
#[test]
#[cfg_attr(miri, ignore = "exhaustive enumeration is slow under Miri")]
fn interface_names_match_their_grammar_exhaustively() {
    fn grammar(name: &[u8]) -> bool {
        (1..=MAX_IFACE_NAME_LEN).contains(&name.len())
            && name != b"."
            && name
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(c))
            && !name.windows(2).any(|pair| pair == b"..")
    }
    for byte in 0..=u8::MAX {
        for name in [vec![byte], vec![b'a', byte], vec![byte, b'a']] {
            assert_eq!(
                interface::is_valid_iface_name_bytes(&name),
                grammar(&name),
                "{name:?}"
            );
        }
    }
    let alphabet = [b'a', b'Z', b'0', b'-', b'_', b'.', b'/', 0, b' ', 0x80];
    let mut names = vec![Vec::new()];
    for _ in 0..6 {
        for name in std::mem::take(&mut names) {
            assert_eq!(
                interface::is_valid_iface_name_bytes(&name),
                grammar(&name),
                "{name:?}"
            );
            names.extend(alphabet.iter().map(|&c| [name.as_slice(), &[c]].concat()));
        }
    }
    for len in [MAX_IFACE_NAME_LEN, MAX_IFACE_NAME_LEN + 1] {
        let name = vec![b'a'; len];
        assert_eq!(interface::is_valid_iface_name_bytes(&name), grammar(&name));
    }
}
