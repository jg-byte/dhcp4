// SPDX-License-Identifier: GPL-3.0-only

//! Client policy integration tests: WAN CIDR denylist, Option 61 echo, and NAK pinning.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::Ipv4Addr;

use dhcp4::client::{AcquireState, Action, ClientConfig, ClientRequest, State};
use dhcp4::lease::{Ipv4Cidr, Lease, LeaseTimers, PrefixLen};
use dhcp4::wire::{ClientId, MessageType, OP_BOOTREPLY, Packet};

use common::uip;

fn offer_packet(
    mac: [u8; 6],
    yiaddr: Ipv4Addr,
    mask: Ipv4Addr,
    gw: Ipv4Addr,
    srv: Ipv4Addr,
) -> Packet {
    Packet {
        op: OP_BOOTREPLY,
        xid: 0x42,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr,
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Offer,
        subnet_mask: Some(mask),
        router: Some(gw),
        mtu: Some(1500),
        requested_ip: None,
        lease_time: Some(3600),
        server_id: Some(srv),
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        hostname: None,
        param_req_list: None,
        relay_agent_info: None,
    }
}

#[test]
fn wan_cidr_denylist_and_nak_server_id_pinning() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let deny = [
        "192.168.99.0/24".parse::<Ipv4Cidr>().unwrap(),
        "192.168.10.0/24".parse::<Ipv4Cidr>().unwrap(),
    ];

    let cfg = ClientConfig::new(mac).with_deny_cidrs(&deny);
    let colliding_offer = offer_packet(
        mac,
        Ipv4Addr::new(192, 168, 99, 50),
        Ipv4Addr::new(255, 255, 0, 0),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(192, 168, 1, 1),
    );
    let sel = State::selecting(0x42, 0);
    assert_eq!(sel.on_packet(&cfg, &colliding_offer), (sel, Action::None));

    let bad_gw_offer = offer_packet(
        mac,
        Ipv4Addr::new(100, 64, 0, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 168, 10, 1),
        Ipv4Addr::new(100, 64, 0, 1),
    );
    assert_eq!(sel.on_packet(&cfg, &bad_gw_offer), (sel, Action::None));

    let good_offer = Packet {
        router: Some(Ipv4Addr::new(100, 64, 0, 1)),
        ..bad_gw_offer
    };
    for last in [0, 10, 255] {
        let invalid = Packet {
            router: Some(Ipv4Addr::new(100, 64, 0, last)),
            ..good_offer
        };
        assert_eq!(sel.on_packet(&cfg, &invalid), (sel, Action::None));
    }
    let (req_state, act) = sel.on_packet(&cfg, &good_offer);
    assert!(matches!(act, Action::Send(ClientRequest::Request { .. })));

    let ack = Packet {
        msg_type: MessageType::Ack,
        ..good_offer
    };
    assert_eq!(sel.on_packet(&cfg, &ack), (sel, Action::None));
    for invalid in [
        good_offer,
        Packet { xid: 0x43, ..ack },
        Packet { mac: [2; 6], ..ack },
        Packet {
            server_id: Some(Ipv4Addr::new(100, 64, 0, 2)),
            ..ack
        },
        Packet {
            yiaddr: Ipv4Addr::new(100, 64, 0, 20),
            ..ack
        },
    ] {
        assert_eq!(
            req_state.on_packet(&cfg, &invalid),
            (req_state, Action::None)
        );
    }
    let spoofed_nak = Packet {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        subnet_mask: None,
        router: None,
        mtu: None,
        lease_time: None,
        server_id: Some(Ipv4Addr::new(100, 64, 0, 250)),
        ..good_offer
    };
    assert_eq!(
        req_state.on_packet(&cfg, &spoofed_nak),
        (req_state, Action::None)
    );
    let State::Acquiring(AcquireState::Requesting { offer, .. }) = req_state else {
        panic!("expected Requesting");
    };
    let ack_lease = Lease {
        ip: offer.ip,
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some(uip(100, 64, 0, 1)),
        mtu: None,
        server_id: offer.server_id,
        timers: LeaseTimers::new(3600, None, None).unwrap(),
    };
    let ren = State::renewing(0x42, ack_lease, 0);
    assert_eq!(ren.on_packet(&cfg, &spoofed_nak), (ren, Action::None));
    let real_nak = Packet {
        server_id: Some(offer.server_id.get()),
        ..spoofed_nak
    };
    assert_eq!(
        ren.on_packet(&cfg, &real_nak),
        (State::INIT, Action::Deconfig)
    );
    let reb = State::rebinding(0x42, ack_lease, 0);
    assert_eq!(
        reb.on_packet(&cfg, &spoofed_nak),
        (State::INIT, Action::Deconfig)
    );
}

#[test]
fn client_identity_echo_and_rebinding_nak_policy() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    let cid = ClientId::from_bytes(&[1, 0xaa, 0xbb]).unwrap();
    let other_cid = ClientId::from_bytes(&[1, 0xcc, 0xdd]).unwrap();
    let cfg = ClientConfig::new(mac).with_client_id(Some(&cid));
    let sel = State::selecting(0x42, 0);
    let offer = Packet {
        op: OP_BOOTREPLY,
        xid: 0x42,
        secs: 0,
        flags: 0,
        ciaddr: Ipv4Addr::UNSPECIFIED,
        yiaddr: Ipv4Addr::new(100, 64, 0, 10),
        siaddr: Ipv4Addr::UNSPECIFIED,
        giaddr: Ipv4Addr::UNSPECIFIED,
        mac,
        msg_type: MessageType::Offer,
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        router: Some(Ipv4Addr::new(100, 64, 0, 1)),
        mtu: None,
        requested_ip: None,
        lease_time: Some(3600),
        server_id: Some(Ipv4Addr::new(100, 64, 0, 1)),
        renewal_time: None,
        rebinding_time: None,
        client_id: None,
        hostname: None,
        param_req_list: None,
        relay_agent_info: None,
    };

    assert!(matches!(
        sel.on_packet(&cfg, &offer),
        (
            State::Acquiring(AcquireState::Requesting { .. }),
            Action::Send(ClientRequest::Request { .. })
        )
    ));
    let mismatch = Packet {
        client_id: Some(other_cid),
        ..offer
    };
    assert_eq!(sel.on_packet(&cfg, &mismatch), (sel, Action::None));
    let matched = Packet {
        client_id: Some(cid),
        ..offer
    };
    assert!(matches!(
        sel.on_packet(&cfg, &matched),
        (
            State::Acquiring(AcquireState::Requesting { .. }),
            Action::Send(ClientRequest::Request { .. })
        )
    ));

    let lease = Lease {
        ip: uip(100, 64, 0, 10),
        prefix_len: PrefixLen::new(24).unwrap(),
        gateway: Some(uip(100, 64, 0, 1)),
        mtu: None,
        server_id: uip(100, 64, 0, 1),
        timers: LeaseTimers::new(3600, None, None).unwrap(),
    };
    let base_cfg = ClientConfig::new(mac);
    let reb = State::rebinding(0x42, lease, 0);
    let bare_nak = Packet {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        subnet_mask: None,
        router: None,
        lease_time: None,
        server_id: None,
        ..offer
    };
    assert_eq!(reb.on_packet(&base_cfg, &bare_nak), (reb, Action::None));
}
