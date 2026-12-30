// SPDX-License-Identifier: GPL-3.0-only

//! Server pool relay, `DHCPINFORM`, and port/unicast/broadcast routing integration tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddrV4;

mod common;

use std::net::Ipv4Addr;

use common::fixtures::{self, LOOPBACKS};
use dhcp4::lease::UnicastIpv4;
use dhcp4::raw;
use dhcp4::server::{Action, Assign, Origin, Pool, ReplyTarget};
use dhcp4::wire::{
    self, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, FLAG_BROADCAST, MessageType, OP_BOOTREQUEST,
    Option82, Packet,
};

/// Loopback, multicast, and off-subnet addresses must be rejected across
/// `giaddr` relay reflection and `DHCPINFORM` `ciaddr` validation.
#[test]
fn loopback_and_offsubnet_rejected_in_giaddr_and_dhcpinform() {
    let mac = [0x02, 1, 2, 3, 4, 6];
    let mut pool = Pool::new(fixtures::base_pool_cfg()).unwrap();
    let base_req = Packet {
        op: OP_BOOTREQUEST,
        xid: 1,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Discover,
        subnet_mask: None,
        router: None,
        mtu: None,
        requested_ip: None,
        lease_time: None,
        server_id: None,
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    };

    let relays = LOOPBACKS.into_iter().enumerate();
    for (i, lb) in relays {
        let now = u64::try_from(i + 1).unwrap() * 1_000;
        let relay = Packet {
            giaddr: lb,
            ..base_req
        };
        assert!(
            pool.handle(&relay, fixtures::millis(now)).is_none(),
            "giaddr={lb} not dropped"
        );

        let inform = Packet {
            msg_type: MessageType::Inform,
            ciaddr: lb,
            ..base_req
        };
        assert!(
            pool.handle(&inform, fixtures::millis(now + 500)).is_none(),
            "DHCPINFORM ciaddr={lb} not dropped"
        );
    }

    let inform_mcast = Packet {
        msg_type: MessageType::Inform,
        ciaddr: Ipv4Addr::new(224, 0, 0, 1),
        ..base_req
    };
    assert!(
        pool.handle(&inform_mcast, fixtures::millis(10_000))
            .is_none()
    );

    let inform_offsubnet = Packet {
        ciaddr: Ipv4Addr::new(10, 0, 99, 5),
        ..inform_mcast
    };
    assert!(
        pool.handle(&inform_offsubnet, fixtures::millis(11_000))
            .is_none()
    );

    let valid_inform = Packet {
        ciaddr: Ipv4Addr::new(10, 0, 40, 20),
        ..inform_mcast
    };
    let (target, _, _) = pool
        .handle(&valid_inform, fixtures::millis(12_000))
        .unwrap();
    assert_eq!(target, ReplyTarget::Unicast(fixtures::uip(10, 0, 40, 20)));
}

/// Ports (67 vs 68, port 0, 65535), BROADCAST flag vs ciaddr unicast, and
/// RFC 2131/3046 giaddr relay routing must all obey exact RFC semantics.
#[test]
fn ports_broadcast_unicast_and_relay_routing_are_exact() {
    let payload = b"port-routing-check";
    let frame = raw::wrap_ipv4_udp(
        Ipv4Addr::new(10, 0, 40, 1),
        Ipv4Addr::new(10, 0, 40, 10),
        DHCP_SERVER_PORT,
        DHCP_CLIENT_PORT,
        payload,
    )
    .unwrap();
    assert_eq!(
        raw::unwrap_ipv4_udp(&frame, DHCP_CLIENT_PORT),
        Some(payload.as_slice())
    );
    assert_eq!(raw::unwrap_ipv4_udp(&frame, DHCP_SERVER_PORT), None);
    assert_eq!(raw::unwrap_ipv4_udp(&frame, 0), None);
    assert_eq!(raw::unwrap_ipv4_udp(&frame, u16::MAX), None);

    let mut pool = Pool::new(fixtures::base_pool_cfg()).unwrap();
    let mac = [0x02, 0, 0, 0, 0, 0x55];
    let ip = Ipv4Addr::new(10, 0, 40, 11);

    // Renew an existing lease using ciaddr and no server identifier.
    assert_eq!(
        pool.load_leases("02:00:00:00:00:55 10.0.40.11 600", fixtures::secs(0)),
        1
    );
    let mut renew = Packet {
        op: OP_BOOTREQUEST,
        xid: 10,
        secs: 0,
        flags: 0,
        ciaddr: ip,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Request,
        subnet_mask: None,
        router: None,
        mtu: None,
        requested_ip: None,
        lease_time: None,
        server_id: None,
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    };
    let (target, _, _) = pool.handle(&renew, fixtures::millis(1_000)).unwrap();
    assert_eq!(target, ReplyTarget::Unicast(UnicastIpv4::new(ip).unwrap()));

    // 2. Nonzero ciaddr takes precedence over the broadcast bit (Section 4.1).
    renew.flags = FLAG_BROADCAST;
    let (target_bcast, _, _) = pool.handle(&renew, fixtures::millis(2_000)).unwrap();
    assert_eq!(
        target_bcast,
        ReplyTarget::Unicast(UnicastIpv4::new(ip).unwrap())
    );

    // 3. Relayed Request (giaddr set) -> Relay(giaddr) even when ciaddr/BROADCAST set.
    let relay_ip = Ipv4Addr::new(10, 0, 40, 2);
    renew.giaddr = relay_ip;
    renew.relay_agent_info = Option82::from_bytes(&[1, 2, b'e', b'0']);
    let origin = Origin {
        source: SocketAddrV4::new(relay_ip, DHCP_SERVER_PORT),
        hops: 1,
    };
    assert!(pool.handle(&renew, fixtures::millis(3_000)).is_none());
    let Some(Action::Reply(target_relay, raw, len)) =
        pool.handle_from(&renew, origin, fixtures::millis(3_000), Assign::Directly)
    else {
        panic!("missing relayed reply")
    };
    assert_eq!(
        target_relay,
        ReplyTarget::Relay(UnicastIpv4::new(relay_ip).unwrap())
    );
    let decoded = wire::decode(&raw[..len]).unwrap();
    assert_eq!(decoded.giaddr, relay_ip);
    assert_eq!(
        decoded.relay_agent_info.as_ref().map(Option82::as_bytes),
        Some(&[1, 2, b'e', b'0'][..])
    );
}

#[test]
fn lan_relay_opt_in_rejects_giaddr_by_default() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let mut no_relay_cfg = fixtures::base_pool_cfg();
    no_relay_cfg.relays.clear();
    let mut no_relay_pool = Pool::new(no_relay_cfg).unwrap();
    let relayed_disc = Packet {
        op: OP_BOOTREQUEST,
        xid: 99,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::new(10, 0, 40, 2),
        mac,
        msg_type: MessageType::Discover,
        subnet_mask: None,
        router: None,
        mtu: None,
        requested_ip: None,
        lease_time: None,
        server_id: None,
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        param_req_list: None,
        relay_agent_info: None,
    };
    assert!(
        no_relay_pool
            .handle(&relayed_disc, fixtures::millis(1_000))
            .is_none()
    );
}
