// SPDX-License-Identifier: GPL-3.0-only

//! Validated wire newtypes, lease validation, and loopback `/8` rejection tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::net::Ipv4Addr;

use dhcp4::lease::{LeaseTimers, PrefixLen, UnicastIpv4, is_usable_unicast_ipv4, validate_lease};
use dhcp4::netlink::IfaceName;
use dhcp4::server::Pool;
use dhcp4::wire::{
    ClientId, DomainName, Hostname, MessageType, Mtu, OP_BOOTREPLY, Packet, VendorClass,
};

use common::{LOOPBACKS, base_pool_cfg};

/// Every address in 127.0.0.0/8 (not just 127.0.0.1/LOCALHOST) must be rejected
/// by `UnicastIpv4` and lease validation.
#[test]
fn loopback_slash8_rejected_in_unicast_type_and_lease_validation() {
    let mac = [0x02, 1, 2, 3, 4, 5];
    for lb in LOOPBACKS {
        assert!(!is_usable_unicast_ipv4(lb), "accepted loopback {lb}");
        assert!(
            UnicastIpv4::try_from(lb).is_err(),
            "UnicastIpv4 accepted {lb}"
        );

        let mut pkt = Packet {
            op: OP_BOOTREPLY,
            xid: 0x1234,
            secs: 0,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: lb,
            siaddr: Ipv4Addr::UNSPECIFIED,
            giaddr: Ipv4Addr::UNSPECIFIED,
            mac,
            msg_type: MessageType::Ack,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            router: Some(Ipv4Addr::new(198, 51, 100, 1)),
            mtu: Some(1500),
            requested_ip: None,
            lease_time: Some(3600),
            server_id: Some(Ipv4Addr::new(198, 51, 100, 1)),
            renewal_time: None,
            rebinding_time: None,
            client_id: None,
            hostname: None,
            param_req_list: None,
            relay_agent_info: None,
        };
        assert!(
            validate_lease(&pkt, 0x1234, mac, None).is_err(),
            "yiaddr={lb}"
        );

        pkt.yiaddr = Ipv4Addr::new(198, 51, 100, 10);
        pkt.server_id = Some(lb);
        assert!(
            validate_lease(&pkt, 0x1234, mac, None).is_err(),
            "server_id={lb}"
        );

        pkt.server_id = Some(Ipv4Addr::new(198, 51, 100, 1));
        pkt.router = Some(lb);
        assert!(
            validate_lease(&pkt, 0x1234, mac, None).is_err(),
            "router={lb}"
        );
    }
}

#[test]
fn newtypes_reject_non_ascii_utf8_controls_and_invalid_bounds() {
    // Copy 16-byte IfaceName without heap allocations.
    assert_eq!(std::mem::size_of::<IfaceName>(), 16);
    for bad_iface in [
        "",
        ".",
        "..",
        "../etc",
        "a/b",
        "eth0\0",
        "eth0\u{e9}",
        "vlan1\u{200b}0",
        "0123456789abcdef",
    ] {
        assert!(
            bad_iface.parse::<IfaceName>().is_err(),
            "accepted {bad_iface:?}"
        );
    }
    let iface: IfaceName = "vlan10".parse().unwrap();
    let iface_copy = iface;
    assert_eq!(iface.as_str(), "vlan10");
    assert_eq!(iface_copy.as_str(), "vlan10");

    for bad_domain in [
        "",
        ".home.arpa",
        "home.arpa.",
        "bad..arpa",
        "-bad.arpa",
        "bad-.arpa",
        "caf\u{e9}.arpa",
        "host\u{200b}.arpa",
        "x\ny.arpa",
    ] {
        assert!(
            bad_domain.parse::<DomainName>().is_err(),
            "accepted {bad_domain:?}"
        );
    }
    assert_eq!(
        "home.arpa".parse::<DomainName>().unwrap().as_str(),
        "home.arpa"
    );

    for bad_host in [
        "",
        "my_host",
        "caf\u{e9}",
        "host\u{200b}1",
        "host\x07",
        "-bad",
    ] {
        assert!(
            bad_host.parse::<Hostname>().is_err(),
            "accepted {bad_host:?}"
        );
    }
    assert_eq!(
        "router-01.home.arpa".parse::<Hostname>().unwrap().as_str(),
        "router-01.home.arpa"
    );

    for bad_vc in ["", "caf\u{e9}", "foo\r\nbar", "vc\x7f", "vc\u{200b}"] {
        assert!(
            bad_vc.parse::<VendorClass>().is_err(),
            "accepted {bad_vc:?}"
        );
    }
    assert_eq!(
        "dhcpcd-9.4.1".parse::<VendorClass>().unwrap().as_str(),
        "dhcpcd-9.4.1"
    );
    assert!("010203".parse::<ClientId>().is_ok());

    assert!("575".parse::<Mtu>().is_err());
    assert!("9001".parse::<Mtu>().is_err());
    let mtu1500: Mtu = "1500".parse().unwrap();
    assert!(!Mtu::new(576).unwrap().is_wan_safe());
    assert!(!Mtu::new(9000).unwrap().is_wan_safe());
    assert!(mtu1500.is_wan_safe());

    assert!("127.0.0.1".parse::<UnicastIpv4>().is_err());
    assert!("100.64.0.1".parse::<UnicastIpv4>().is_ok());
    assert!("7".parse::<PrefixLen>().is_err());
    assert!("33".parse::<PrefixLen>().is_err());
    let p24: PrefixLen = "24".parse().unwrap();
    assert_eq!(p24.to_mask(), Ipv4Addr::new(255, 255, 255, 0));

    let timers = LeaseTimers::new(3600, None, None).unwrap();
    assert!(timers.t1_secs() < timers.t2_secs() && timers.t2_secs() < timers.lease_secs());

    let cfg = base_pool_cfg();
    let pool = Pool::new(cfg.clone()).unwrap();
    assert_eq!(pool.config(), &cfg);
}
