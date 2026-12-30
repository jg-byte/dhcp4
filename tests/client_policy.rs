// SPDX-License-Identifier: GPL-3.0-only

//! Client policy integration tests: WAN CIDR denylist, Option 61 echo, and NAK pinning.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::Ipv4Addr;

use common::fixtures;
use dhcp4::client::{ClientConfig, ClientRequest, InstallPolicy, Phase, Received, Session};
use dhcp4::lease::Ipv4Cidr;
use dhcp4::wire::{ClientId, MessageType, OP_BOOTREPLY, Packet};

fn selecting(cfg: ClientConfig<'_>) -> Session<'_> {
    let mut client = Session::new(cfg, None, InstallPolicy::default());
    let tx = fixtures::transmit(&mut client, fixtures::at(0), 0x42);
    assert!(matches!(tx.request, ClientRequest::Discover { .. }));
    assert_eq!(client.phase(), Phase::Selecting);
    client
}

fn ignored(client: &mut Session<'_>, packet: &Packet) {
    let before = (
        client.phase(),
        client.transaction_id(),
        client.offer(),
        client.applied(),
    );
    assert!(matches!(
        client.on_packet(packet, fixtures::at(0)),
        Received::Wait
    ));
    assert_eq!(
        (
            client.phase(),
            client.transaction_id(),
            client.offer(),
            client.applied()
        ),
        before
    );
}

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
    let mut client = selecting(cfg);
    ignored(&mut client, &colliding_offer);

    let bad_gw_offer = offer_packet(
        mac,
        Ipv4Addr::new(100, 64, 0, 10),
        Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 168, 10, 1),
        Ipv4Addr::new(100, 64, 0, 1),
    );
    ignored(&mut client, &bad_gw_offer);

    let good_offer = Packet {
        router: Some(Ipv4Addr::new(100, 64, 0, 1)),
        ..bad_gw_offer
    };
    for last in [0, 10, 255] {
        let invalid = Packet {
            router: Some(Ipv4Addr::new(100, 64, 0, last)),
            ..good_offer
        };
        ignored(&mut client, &invalid);
    }
    let ack = Packet {
        msg_type: MessageType::Ack,
        ..good_offer
    };
    ignored(&mut client, &ack);
    assert!(matches!(
        client.on_packet(&good_offer, fixtures::at(0)),
        Received::Send(_)
    ));
    assert_eq!(client.phase(), Phase::Requesting);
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
        ignored(&mut client, &invalid);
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
    ignored(&mut client, &spoofed_nak);
    let offer = client.offer().unwrap();
    let lease = fixtures::install(&mut client, &ack, fixtures::at(0));
    let t1 = fixtures::at(u64::from(lease.timers.t1_secs()));
    let t2 = fixtures::at(u64::from(lease.timers.t2_secs()));
    let _renew = fixtures::transmit(&mut client, t1, 0x42);
    assert_eq!(client.phase(), Phase::Renewing);
    assert!(matches!(client.on_packet(&spoofed_nak, t1), Received::Wait));
    let real_nak = Packet {
        server_id: Some(offer.server_id.get()),
        ..spoofed_nak
    };
    assert!(matches!(
        client.on_packet(&real_nak, t1),
        Received::Deconfigure(Some(old)) if old.ip() == offer.ip
    ));
    assert_eq!(client.phase(), Phase::Init);
    assert!(matches!(client.on_packet(&ack, t1), Received::Wait));

    let mut other = selecting(cfg);
    assert!(matches!(
        other.on_packet(&good_offer, fixtures::at(0)),
        Received::Send(_)
    ));
    fixtures::install(&mut other, &ack, fixtures::at(0));
    let _rebind = fixtures::transmit(&mut other, t2, 0x42);
    assert_eq!(other.phase(), Phase::Rebinding);
    assert!(matches!(
        other.on_packet(&spoofed_nak, t2),
        Received::Deconfigure(Some(_))
    ));
    assert_eq!(other.phase(), Phase::Init);
}

#[test]
fn client_identity_echo_and_rebinding_nak_policy() {
    let mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    let cid = ClientId::from_bytes(&[1, 0xaa, 0xbb]).unwrap();
    let other_cid = ClientId::from_bytes(&[1, 0xcc, 0xdd]).unwrap();
    let cfg = ClientConfig::new(mac).with_client_id(Some(&cid));
    let mut client = selecting(cfg);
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
        param_req_list: None,
        relay_agent_info: None,
    };

    assert!(matches!(
        client.on_packet(&offer, fixtures::at(0)),
        Received::Send(_)
    ));
    assert_eq!(client.phase(), Phase::Requesting);
    let mismatch = Packet {
        client_id: Some(other_cid),
        ..offer
    };
    let mut other = selecting(cfg);
    ignored(&mut other, &mismatch);
    let matched = Packet {
        client_id: Some(cid),
        ..offer
    };
    assert!(matches!(
        other.on_packet(&matched, fixtures::at(0)),
        Received::Send(_)
    ));
    assert_eq!(other.phase(), Phase::Requesting);
    let ack = Packet {
        msg_type: MessageType::Ack,
        ..matched
    };
    let lease = fixtures::install(&mut other, &ack, fixtures::at(0));
    let t2 = fixtures::at(u64::from(lease.timers.t2_secs()));
    let _rebind = fixtures::transmit(&mut other, t2, 0x42);
    assert_eq!(other.phase(), Phase::Rebinding);
    let bare_nak = Packet {
        msg_type: MessageType::Nak,
        yiaddr: Ipv4Addr::UNSPECIFIED,
        subnet_mask: None,
        router: None,
        lease_time: None,
        server_id: None,
        ..offer
    };
    assert!(matches!(other.on_packet(&bare_nak, t2), Received::Wait));
    assert_eq!(other.phase(), Phase::Rebinding);
}

#[test]
fn previous_address_and_uninstalled_ack_never_grant_ownership() {
    let mac = [2, 0, 0, 0, 0, 1];
    let ip = fixtures::uip(198, 51, 100, 7);
    let server = Ipv4Addr::new(198, 51, 100, 1);
    let mut cfg = ClientConfig::new(mac);
    cfg.require_gateway = true;
    let mut client = Session::new(cfg, Some(ip), InstallPolicy::default());
    assert_eq!(client.phase(), Phase::InitReboot);
    assert_eq!(client.previous_ip(), Some(ip));
    assert!(client.live_lease(fixtures::at(0)).is_none());
    let tx = fixtures::transmit(&mut client, fixtures::at(0), 0x42);
    assert!(matches!(tx.request, ClientRequest::RebootRequest { .. }));
    assert_eq!(client.phase(), Phase::Rebooting);
    assert_eq!(client.attempt(), Some(0));

    let ack = Packet {
        msg_type: MessageType::Ack,
        ..offer_packet(mac, ip.get(), [255, 255, 255, 0].into(), server, server)
    };
    // Mutating the original config cannot change the session's checks.
    cfg.mac[5] = 2;
    cfg.require_gateway = false;
    assert!(matches!(
        client.on_packet(
            &Packet {
                mac: cfg.mac,
                ..ack
            },
            fixtures::at(1)
        ),
        Received::Wait
    ));
    assert!(matches!(
        client.on_packet(
            &Packet {
                router: None,
                ..ack
            },
            fixtures::at(1)
        ),
        Received::Wait
    ));

    // Discard the first proposal and refuse the next. Neither commits.
    assert!(matches!(
        client.on_packet(&ack, fixtures::at(2)),
        Received::Apply(_)
    ));
    assert!(client.applied().is_none());
    let Received::Apply(proposal) = client.on_packet(&ack, fixtures::at(3)) else {
        panic!("expected a validated ACK");
    };
    assert_eq!(
        proposal.install(fixtures::at(3), |_, _| Ok::<_, ()>(false)),
        Ok(None)
    );
    assert!(client.live_lease(fixtures::at(3)).is_none());
    assert_eq!(client.phase(), Phase::Rebooting);

    let lease = fixtures::install(&mut client, &ack, fixtures::at(4));
    assert_eq!(lease.ip, ip);
    assert_eq!(client.phase(), Phase::Bound);
    assert!(client.transaction_id().is_none());
    assert_eq!(client.reset().unwrap().ip(), ip);
    assert_eq!(client.phase(), Phase::Init);
    assert!(matches!(
        client.on_packet(&ack, fixtures::at(5)),
        Received::Wait
    ));
    assert!(client.applied().is_none());
}
